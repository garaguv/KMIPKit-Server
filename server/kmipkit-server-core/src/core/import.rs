//! *Import* and *Export*: an object goes from one server to another with all
//! its attributes (decision 0065).
//!
//! *Import* is a *Register* whose identifier and whose attributes are the
//! client's, those a server sets too. The key goes to the backend under a label
//! of this server, new each time and never the identifier: a client that chose
//! the label could give that of a key that is there. So the new key and the old
//! one of a *Replace Existing* are both in the backend until the catalogue has
//! changed from one to the other.

use std::cell::RefCell;
use std::time::Instant;

use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{ExportRequest, ExportResponse, ImportRequest, Payload, Raw};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    KeyFormatType, KeyWrapType, ObjectClass, ObjectType, Operation, ResultReason,
    RevocationReasonCode, State, Tag,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{Created, ImportKey, KeyRef, ObjectId, StateChange};
use openssl::x509::X509;

use super::facts::other_half;
use super::journal::{self, BUSY_EVERY, Making, NOT_FINISHED};
use super::operations::{
    Body, Registered, changed, few, first, identifier, invalid, name_taken, named, new_id,
    no_dates, refusal, room, told_use, too_large, visible, ways,
};
use super::wrap::{self, Came, Incoming};
use super::{Core, attributes, catalogue_refusal, key_block, material, no_tenant, outcome};
use crate::door::Call;
use crate::store::{JournalKind, Object, StoreError, Stored, Transaction};

/// The longest *Unique Identifier* a client may give, which is in an index of
/// the catalogue (`docs/catalogue.md`, "Sizes and shapes").
const MAX_ID_BYTES: usize = 1024;

/// An *Import* that was read, and may be done.
struct Imported {
    id: ObjectId,
    replace: bool,
    registered: Registered,
    /// Its key, if it came wrapped.
    incoming: Option<Incoming>,
    /// The attributes a server sets by itself, as the client gives them.
    theirs: Vec<Given>,
    /// The state it comes in, if it is not one its dates give.
    state: Option<State>,
}

fn wrong(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::InvalidAttributeValue, why)
}

/// The answer to an identifier that is taken, by an object of the client or of
/// another: an identifier is of one object, and it cannot be refused without
/// saying so.
pub(super) fn already_there() -> Refusal {
    let why = "an object of this server has that Unique Identifier";
    refusal(ResultReason::ObjectAlreadyExists, why)
}

/// What the tables of errors of *Import* have no name for (KMIP 2.0, table 222;
/// 2.1, table 240; 3.0, table 346) is a feature that is not there.
fn of_the_table(mut refused: Refusal) -> Refusal {
    if matches!(
        refused.reason,
        ResultReason::UnsupportedAttribute
            | ResultReason::KeyFormatTypeNotSupported
            | ResultReason::KeyCompressionTypeNotSupported
            | ResultReason::KeyWrapTypeNotSupported
    ) {
        refused.reason = ResultReason::FeatureNotSupported;
    }
    refused
}

/// The identifier a client gives the object.
pub(super) fn chosen(id: Identifier) -> Result<ObjectId, Refusal> {
    match id {
        Identifier::Id(id)
            if !id.is_empty() && id.len() <= MAX_ID_BYTES && !id.contains(char::is_control) =>
        {
            Ok(ObjectId(id))
        }
        _ => {
            let why = format!(
                "the Unique Identifier of an Import is a text of 1 to {MAX_ID_BYTES} bytes \
                 without control characters"
            );
            Err(refusal(ResultReason::InvalidField, why))
        }
    }
}

/// Whether an attribute is one a server sets by itself and an *Import* gives.
/// The others go the way of a *Register*, which holds what the client says of
/// the object to what the object is.
fn of_a_server(attribute: &Given, object: ObjectType) -> bool {
    match attribute.tag().known() {
        // A key is in a format; that of a certificate has two names: Raw in
        // KMIP 3.0 and X.509 before it.
        // The one of a request for one is PKCS#10.
        Some(Tag::KeyFormatType) => matches!(
            object,
            ObjectType::Certificate | ObjectType::CertificateRequest
        ),
        Some(
            Tag::AlwaysSensitive
            | Tag::CertifyCounter
            | Tag::DecryptCounter
            | Tag::EncryptCounter
            | Tag::SignCounter
            | Tag::SignatureVerifyCounter
            | Tag::CompromiseDate
            | Tag::CompromiseOccurrenceDate
            | Tag::DeactivationReason
            | Tag::DestroyDate
            | Tag::Digest
            | Tag::InitialDate
            | Tag::LastChangeDate
            | Tag::LeaseTime
            | Tag::NeverExtractable
            | Tag::ObjectClass
            | Tag::ObjectType
            | Tag::ProtectionStorageMask
            | Tag::RevocationReason
            | Tag::RotateDate
            | Tag::RotateGeneration
            | Tag::RotateLatest
            | Tag::ShortUniqueIdentifier
            | Tag::State
            | Tag::UniqueIdentifier
            | Tag::X509CertificateIdentifier
            | Tag::X509CertificateIssuer
            | Tag::X509CertificateSubject,
        ) => true,
        _ => false,
    }
}

/// Whether what an *Import* says of a certificate is what it is.
fn of_the_certificate(attribute: &Given, object: &ManagedObject) -> bool {
    if let (Given::X509CertificateSubject(said), ManagedObject::CertificateRequest(_)) =
        (attribute, object)
    {
        let brought = material::brought(object).map(|brought| brought.said);
        let own = brought
            .ok()
            .and_then(|own| first!(own, X509CertificateSubject));
        return own
            .is_some_and(|own| own.subject_distinguished_name == said.subject_distinguished_name);
    }
    let ManagedObject::Certificate(certificate) = object else {
        return false;
    };
    let Ok(certificate) = X509::from_der(&certificate.certificate_value) else {
        return false;
    };
    let issuer = certificate.issuer_name().to_der().ok();
    match attribute {
        Given::X509CertificateIdentifier(said) => {
            // As a number or as the DER of one (TC-IMPEXP-5).
            let serial = certificate.serial_number().to_bn().ok();
            let serial = serial.map(|serial| serial.to_vec());
            issuer.as_ref() == Some(&said.issuer_distinguished_name)
                && serial.is_some_and(|serial| said.certificate_serial_number.ends_with(&serial))
        }
        Given::X509CertificateIssuer(said) => {
            issuer.as_ref() == Some(&said.issuer_distinguished_name)
        }
        Given::X509CertificateSubject(said) => {
            let subject = certificate.subject_name().to_der().ok();
            subject.as_ref() == Some(&said.subject_distinguished_name)
        }
        _ => true,
    }
}

/// Whether a *Digest* that the client says is not another than one of the server's own.
fn digest_can_be(made: &[Given], said: &Given) -> bool {
    let Given::Digest(said) = said else {
        return true;
    };
    !made.iter().any(|made| match made {
        Given::Digest(made) => {
            let one =
                made.key_format_type.is_none() || made.key_format_type == said.key_format_type;
            one && made.hashing_algorithm == said.hashing_algorithm
                && made.digest_value != said.digest_value
        }
        _ => false,
    })
}

impl Imported {
    /// The state the object comes in, if the client says one its dates do not
    /// give; and whether all it says of it can be true together.
    fn state_said(theirs: &[Given], given: &[Given]) -> Result<Option<State>, Refusal> {
        let said = first!(theirs, State);
        let state = said.map(|state| state.known().ok_or_else(|| wrong("unknown State")));
        let state = state.transpose()?;
        if matches!(state, Some(State::Destroyed | State::DestroyedCompromised))
            || first!(theirs, DestroyDate).is_some()
        {
            // There is nothing to keep of it but its attributes.
            let why = "this server does not import an object that is destroyed";
            return Err(refusal(ResultReason::FeatureNotSupported, why));
        }
        let reason = first!(theirs, RevocationReason).map(|reason| reason.code);
        if reason.is_some_and(|reason| reason.known().is_none()) {
            return Err(wrong("unknown Revocation Reason Code"));
        }
        let deactivated = first!(theirs, DeactivationReason).map(|reason| reason.code);
        if deactivated.is_some_and(|reason| reason.known().is_none()) {
            return Err(wrong("unknown Deactivation Reason Code"));
        }
        let compromised = first!(theirs, CompromiseDate).is_some()
            || first!(theirs, CompromiseOccurrenceDate).is_some()
            || matches!(
                reason.and_then(Enumerated::known),
                Some(RevocationReasonCode::KeyCompromise | RevocationReasonCode::CaCompromise)
            );
        // A key somebody else may have never comes in as a good one.
        if compromised && state != Some(State::Compromised) {
            return Err(wrong(
                "the attributes say that the object was compromised, and its State does not",
            ));
        }
        let to_come = first!(given, ActivationDate).is_some_and(|date| date > attributes::now());
        if state == Some(State::Active) && to_come {
            return Err(wrong(
                "an object that is Active has an Activation Date to come",
            ));
        }
        Ok(state.filter(|state| *state != State::PreActive))
    }

    /// What a backend that keeps the state of its keys is told of this one.
    fn told(&self) -> Vec<StateChange> {
        let revoked = |reason: RevocationReasonCode, compromised_at| StateChange::Revoke {
            reason: reason.into(),
            compromised_at,
            message: None,
        };
        match self.state {
            Some(State::Compromised) => {
                let since = first!(self.theirs, CompromiseOccurrenceDate);
                vec![revoked(RevocationReasonCode::KeyCompromise, since)]
            }
            Some(State::Deactivated) => vec![
                StateChange::Activate,
                revoked(RevocationReasonCode::CessationOfOperation, None),
            ],
            Some(State::Active) => vec![StateChange::Activate],
            _ if self.registered.wanted.active => vec![StateChange::Activate],
            _ => Vec::new(),
        }
    }

    /// Puts what the client says of the object in the place of what the server
    /// says of a new one.
    fn over(&self, object: &mut Object) -> Result<(), Refusal> {
        if let Some(state) = self.state {
            object.state = state.into();
        }
        for attribute in &self.theirs {
            match attribute {
                // No rows: the object has them.
                Given::UniqueIdentifier(_) | Given::ObjectType(_) | Given::State(_) => {}
                // Of a certificate, which KMIP names in two ways.
                Given::KeyFormatType(_) => {}
                // Where this server has the key, whatever the other did.
                Given::ProtectionStorageMask(_) => {}
                Given::Digest(_) => {
                    let row = attributes::kept(attribute)?;
                    if !object.attributes.contains(&row) {
                        object.attributes.push(row);
                    }
                }
                other => attributes::set(&mut object.attributes, other)?,
            }
        }
        Ok(())
    }
}

impl Core {
    /// Reads an *Import*.
    fn read_import(&self, call: &Call<'_>) -> Result<Imported, Refusal> {
        let request = ImportRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let id = chosen(request.unique_identifier)?;
        let object = &request.object;
        let object_type = object.object_type();
        if request.object_type != object_type {
            let why = "the Object Type is not that of the object";
            return Err(refusal(ResultReason::InvalidField, why));
        }
        if object_type == ObjectType::SplitKey {
            let why = "a part of a key is registered, and not imported";
            return Err(refusal(ResultReason::FeatureNotSupported, why));
        }
        few(request.attributes.len(), &self.settings)?;
        let (mut theirs, rest): (Vec<Given>, Vec<Given>) = (request.attributes.iter().cloned())
            .partition(|attribute| of_a_server(attribute, object_type));
        for (place, attribute) in theirs.iter().enumerate() {
            let tag = attribute.tag();
            let many = matches!(attribute, Given::Digest(_));
            if !many && theirs[..place].iter().any(|other| other.tag() == tag) {
                let why = format!("the attribute {tag} is given more than once");
                return Err(refusal(ResultReason::AttributeSingleValued, why));
            }
        }
        if object_type == ObjectType::Certificate {
            // It has one format, which KMIP names in two ways: kept as one.
            for attribute in &mut theirs {
                if let Given::Digest(digest) = attribute {
                    digest.key_format_type = Some(KeyFormatType::X509.into());
                }
            }
        }
        let mut registered = self.registered(&rest, object, call.version)?;
        // KMIP 2.1, section 6.1.25: Not Wrapped is "unwrap the key before storing it",
        // and this server keeps no key wrapped by another.
        let unwraps = request.key_wrap_type;
        let unwraps = unwraps.is_some_and(|wrap| wrap.known() == Some(KeyWrapType::NotWrapped));
        if registered.brought.wrapped.is_some() && !unwraps {
            let why = "this server keeps a key unwrapped, in its backend: the Key Wrap Type of an \
                       Import of a wrapped key is Not Wrapped";
            return Err(refusal(ResultReason::KeyWrapTypeNotSupported, why));
        }
        let incoming = self.incoming(call, &mut registered, object)?;

        // The count of the Usage Limits is the client's here: what is left.
        for attribute in &rest {
            if let Given::UsageLimits(limits) = attribute
                && let Some(count) = limits.count
            {
                if !(0..=limits.total).contains(&count) {
                    return Err(wrong("a Usage Limits Count is from 0 to the total"));
                }
                attributes::set(&mut registered.wanted.rows, attribute)?;
            }
        }
        let wanted = &registered.wanted;
        for attribute in &theirs {
            let good = match attribute {
                Given::UniqueIdentifier(said) => *said == Identifier::Id(id.0.clone()),
                Given::ObjectType(said) => *said == object_type,
                Given::ObjectClass(said) => *said == ObjectClass::User,
                Given::AlwaysSensitive(always) => !always || wanted.sensitive,
                Given::CertifyCounter(uses)
                | Given::DecryptCounter(uses)
                | Given::EncryptCounter(uses)
                | Given::SignCounter(uses)
                | Given::SignatureVerifyCounter(uses) => *uses >= 0,
                Given::NeverExtractable(never) => !never || !wanted.extractable,
                Given::KeyFormatType(said) => {
                    let has: &[KeyFormatType] = match object_type {
                        ObjectType::CertificateRequest => &[KeyFormatType::Pkcs10],
                        _ => &[KeyFormatType::Raw, KeyFormatType::X509],
                    };
                    said.known().is_some_and(|said| has.contains(&said))
                }
                // One of the server's own that says another thing. A hash or a
                // format it does not have is the word of the client.
                Given::Digest(_) => digest_can_be(&registered.made, attribute),
                Given::X509CertificateIdentifier(_)
                | Given::X509CertificateIssuer(_)
                | Given::X509CertificateSubject(_) => of_the_certificate(attribute, object),
                _ => true,
            };
            if !good {
                let name = attribute.tag();
                let why =
                    format!("the attribute {name} is not what the object and the request say");
                return Err(wrong(why));
            }
        }
        // Digests of the client are of the object now, and are not twice.
        registered.made.retain(|made| match made {
            Given::Digest(made) => !theirs.iter().any(|said| match said {
                Given::Digest(said) => {
                    made.hashing_algorithm == said.hashing_algorithm
                        && made.digest_value == said.digest_value
                }
                _ => false,
            }),
            _ => true,
        });
        let state = Imported::state_said(&theirs, &wanted.given)?;
        let rows = theirs.iter().map(attributes::kept);
        let mut rows = rows.collect::<Result<Vec<_>, _>>()?;
        rows.extend(wanted.rows.iter().cloned());
        room(&rows, &self.settings)?;
        // The state of a key that was revoked is moved by no date.
        let moves = !matches!(state, Some(State::Deactivated | State::Compromised));
        let secret = registered.spec.is_some() || incoming.is_some();
        if secret && wanted.dated && moves && self.keeps_state() {
            return Err(no_dates());
        }
        let mut theirs = theirs;
        if state == Some(State::Compromised) && first!(theirs, CompromiseDate).is_none() {
            theirs.push(Given::CompromiseDate(attributes::now()));
        }
        Ok(Imported {
            id,
            replace: request.replace_existing == Some(true),
            registered,
            incoming,
            theirs,
            state,
        })
    }

    /// *Import* (KMIP 2.0, section 6.1.24; 2.1, section 6.1.25; 3.0, section
    /// 6.1.31).
    pub(super) fn import(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = self.read_import(call).map_err(of_the_table);
        let read = read.and_then(|imported| Ok((imported, new_id()?)));
        let (mut imported, label) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let id = imported.id.clone();
        let payload = match identifier(&id, call.version) {
            // Asked before anything changes (decision 0013, point 8).
            Ok(identifier) if call.fits(std::slice::from_ref(&identifier)) => vec![identifier],
            Ok(_) => return self.answer(call, &id, Err(too_large())),
            Err(refused) => return self.answer(call, &id, Err(refused)),
        };
        // Whether the object may have the identifier: asked now, before a key
        // is made for nothing, and again when it is written.
        let replace = imported.replace;
        let free = |stored: Option<&Stored>| -> Result<(), Refusal> {
            let Some(stored) = stored else {
                return Ok(());
            };
            if !replace || visible(call, Some(stored)).is_err() {
                return Err(already_there());
            }
            // What is replaced is destroyed.
            let destroyed = matches!(
                stored.object.state.known(),
                Some(State::Destroyed | State::DestroyedCompromised)
            );
            if stored.object.key.is_some() && !self.operations.contains(&Operation::Destroy) {
                let why = "this server does not destroy the keys of its backend yet";
                return Err(refusal(ResultReason::FeatureNotSupported, why));
            }
            if !destroyed && !call.permissions.may(call.client, Operation::Destroy) {
                let why = "to replace an object that is not destroyed a client may Destroy";
                return Err(refusal(ResultReason::PermissionDenied, why));
            }
            Ok(())
        };
        let looked = self
            .transact(|tx| tx.object(call.tenant, &id))
            .map_err(|error| {
                log::error!("request {}: the catalogue: {error}", call.correlation);
                catalogue_refusal("the catalogue is not available")
            });
        let ready = looked.and_then(|stored| {
            free(stored.as_ref())?;
            // The names of what is replaced are free.
            let had = stored.map(|stored| attributes::read_all(&stored.object));
            let had = had.transpose()?.unwrap_or_default();
            let given = imported.registered.wanted.given.iter();
            let new =
                given.filter(|given| !(matches!(given, Given::Name(_)) && had.contains(given)));
            self.names_free(call, &new.cloned().collect::<Vec<_>>())
        });
        if let Err(refused) = ready {
            return self.answer(call, &id, Err(refused));
        }

        let asked = journal::Asked::of(call);
        let still_free =
            |tx: &mut dyn Transaction| match free(tx.object(call.tenant, &id)?.as_ref()) {
                Ok(()) => Ok(()),
                Err(_) => Err(StoreError::AlreadyExists),
            };
        if let Some(incoming) = &imported.incoming {
            let registered = &imported.registered;
            let now = attributes::now();
            let object = |came: Came| {
                let theirs = &imported.theirs;
                if !theirs.iter().all(|said| digest_can_be(&came.made, said)) {
                    return Err(wrong("the attribute Digest is not that of the wrapped key"));
                }
                let (leaves, made, body) = came.apart(registered.brought.object_type);
                let wanted = &registered.wanted;
                let mut object = self.new_object(call, &id, now, wanted, leaves, made, body);
                object.label = Some(label.clone());
                imported.over(&mut object)?;
                Ok(object)
            };
            let (told, come) = (imported.told(), (registered, incoming));
            self.unwrap(call, (&id, Some(&label)), come, &told, object, still_free)?;
            *call.placeholder = Some(id.0);
            return Ok(payload);
        }

        let secret = imported.registered.brought.secret.take();
        let secret = secret.zip(imported.registered.spec.take());
        let class = secret.as_ref().map(|(secret, _)| secret.class);
        let now = attributes::now();
        let object = |key: Option<KeyRef>, leaves: bool, fixed: Vec<Given>| {
            let registered = &imported.registered;
            let brought = &registered.brought;
            let body = Body {
                object_type: brought.object_type,
                key,
                class,
                format: brought.format,
                shell: Some(brought.shell.clone()),
            };
            let wanted = &registered.wanted;
            let made = registered.made.iter().cloned().chain(fixed).collect();
            let mut object = self.new_object(call, &id, now, wanted, leaves, made, body);
            object.label = Some(label.clone());
            imported.over(&mut object)?;
            Ok::<_, Refusal>(object)
        };
        match secret {
            Some((secret, (spec, usage))) => {
                let extractable = imported.registered.wanted.extractable;
                let given = &imported.registered.wanted.given;
                let parameters = ways(given, &spec, call.version);
                let mut request =
                    ImportKey::new(label.clone(), spec, told_use(usage), extractable, secret);
                request.parameters = parameters;
                request.header = imported.registered.header.clone();
                let wrong = RefCell::new(None);
                let made = self.journal_create(
                    &asked,
                    &Making {
                        id: &id,
                        label: Some(&label),
                        kind: JournalKind::Import,
                        spec: (request.parameters.is_empty() && request.header.is_none())
                            .then_some(&request.spec),
                        told: &imported.told(),
                    },
                    |backend, context| backend.import_key(context, &request),
                    |created: &Created| {
                        let key = Some(created.key.clone());
                        // They were written once already, to count them.
                        let mut fixed = key_block::brought(given, &request, created, &wrong)?;
                        if request.spec.class == kmipkit_plugin::KeyClass::Symmetric {
                            fixed.extend(self.parts_of(call.tenant, &created.facts)?);
                        }
                        let object = object(key, key_block::leaves(&created.facts), fixed);
                        Ok(vec![object.map_err(|_| "its attributes cannot be kept")?])
                    },
                    still_free,
                );
                made.map_err(|refused| wrong.take().unwrap_or(refused))?;
            }
            None => {
                let object = match object(None, true, Vec::new()) {
                    Ok(object) => object,
                    Err(refused) => return self.answer(call, &id, Err(refused)),
                };
                self.keep_imported(call, &asked, &object, free)?;
            }
        }
        *call.placeholder = Some(id.0);
        Ok(payload)
    }

    /// Writes an object that was imported and that the catalogue keeps whole:
    /// one transaction, when no operation of the journal has the identifier.
    fn keep_imported(
        &self,
        call: &Call<'_>,
        asked: &journal::Asked<'_>,
        object: &Object,
        free: impl Fn(Option<&Stored>) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let id = &object.id;
        let deadline = Instant::now() + self.settings.call_timeout;
        let kept = loop {
            let kept = self.change(|tx| {
                if tx.journal_open_on(call.tenant, id)?.is_some() {
                    return Err(StoreError::Busy);
                }
                if free(tx.object(call.tenant, id)?.as_ref()).is_err() {
                    return Err(StoreError::AlreadyExists);
                }
                self.put(tx, asked, object)
            });
            match kept {
                Err(StoreError::Busy) if Instant::now() < deadline => {
                    std::thread::sleep(BUSY_EVERY);
                }
                kept => break kept,
            }
        };
        match kept {
            Ok(None) => Ok(()),
            Ok(Some(replaced)) => {
                self.destroy_replaced(asked, id, &replaced);
                Ok(())
            }
            // Nothing of the transaction was saved, its line neither.
            Err(StoreError::NameTaken) => self.answer(call, id, Err(name_taken())),
            Err(StoreError::OtherHalf) => self.answer(call, id, Err(other_half(true))),
            Err(StoreError::AlreadyExists) => self.answer(call, id, Err(already_there())),
            Err(StoreError::NoTenant) => self.answer(call, id, Err(no_tenant())),
            Err(StoreError::Busy) => self.answer(call, id, Err(catalogue_refusal(NOT_FINISHED))),
            Err(error) => {
                // The object and its line are saved together or not at all, and
                // a commit that is cut does not say which.
                log::error!("request {}: the catalogue: {error}", call.correlation);
                Err(catalogue_refusal("the catalogue is not available"))
            }
        }
    }

    /// *Export* (KMIP 2.0 and 2.1, section 6.1.18; 3.0, section 6.1.24): what a *Get* gives, by the same rules, with all the attributes.
    /// It leaves the object as it was: only a *Get* makes it not *Fresh*
    /// (section 4.24; TC-IMPEXP-3).
    pub(super) fn export(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = ExportRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                let (specification, wrap) =
                    (request.key_wrapping_specification, request.key_wrap_type);
                let how = wrap::asked(call, specification, wrap)?;
                let id = named(call, request.unique_identifier)?;
                let format = (request.key_format_type, request.key_compression_type);
                Ok((id, format, how))
            });
        let (id, format, how) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let found = self.look(call, &id).and_then(|stored| {
            let object = &stored.object;
            wrap::may_leave(call, object.object_type, how.as_ref())?;
            let gone = matches!(
                object.state.known(),
                Some(State::Destroyed | State::DestroyedCompromised)
            );
            let whole = match gone {
                // "If the Managed Object has been Destroyed then the key
                // material for the specified managed object SHALL not be
                // returned in the response."
                true => {
                    let shell = object.public.as_deref();
                    let mut left = shell.and_then(material::opened).ok_or_else(|| {
                        let why = "the object is destroyed, and nothing of it is left";
                        refusal(ResultReason::KeyValueNotPresent, why)
                    })?;
                    material::unnamed_in(&mut left, call.version);
                    left
                }
                false => {
                    let kept = exportable(object, call, how.as_ref())?;
                    let whole = match &how {
                        Some(how) => self.wrapped(call, (object, &kept), how, format)?,
                        None => self.whole(call, object, format)?,
                    };
                    // Asked again: the backend took its time, and the object
                    // may be destroyed, gone or sensitive by now.
                    exportable(&self.look(call, &id)?.object, call, how.as_ref())?;
                    whole
                }
            };
            let response = ExportResponse {
                object_type: object.object_type,
                unique_identifier: Identifier::Id(id.0.clone()),
                attributes: {
                    let mut said = self.said_of(call, object)?;
                    said.retain(|one| {
                        !attributes::is_a_mark(one) && !key_block::says_how_it_came(one)
                    });
                    said
                },
                object: whole,
                raw_ttlv: Raw::default(),
                raw_json: Raw::default(),
                raw_xml: Raw::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            };
            // An object this version cannot write: a format it does not have.
            let payload = response.encode(call.version).map_err(|error| {
                refusal(ResultReason::KeyFormatTypeNotSupported, error.to_string())
            })?;
            match call.fits(&payload) {
                true => Ok(payload),
                false => Err(too_large()),
            }
        });
        let said = match &found {
            Ok(_) => wrap::said(how.as_ref()),
            Err(refused) => outcome(Some(refused)),
        };
        let payload = self.answer_said(call, &id, said, None, found)?;
        // "The server SHALL copy the Unique Identifier returned by this
        // operations into the ID Placeholder", in KMIP 2.x too.
        *call.placeholder = Some(id.0);
        Ok(payload)
    }
}

/// Whether an object may leave: as a *Get* decides it, with the reasons the
/// table of errors of *Export* has.
fn exportable(
    object: &Object,
    call: &Call<'_>,
    how: Option<&wrap::Asked>,
) -> Result<Vec<Given>, Refusal> {
    match wrap::retrievable(call, object, how) {
        Ok(kept) => Ok(kept),
        Err(refused) if refused.reason == ResultReason::ObjectDestroyed => Err(changed()),
        Err(mut refused) => {
            if matches!(
                refused.reason,
                ResultReason::Sensitive | ResultReason::NotExtractable
            ) {
                refused.reason = ResultReason::PermissionDenied;
            }
            Err(refused)
        }
    }
}
