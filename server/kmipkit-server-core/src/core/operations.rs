//! *Create* of a symmetric key, *Register*, *Get*, *Get Attributes*,
//! *Destroy* and *Obliterate*: what a client asks, said to the catalogue
//! and to the journal.

use std::cell::RefCell;
use std::time::Instant;

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{
    CreateRequest, DestroyRequest, GetAttributesRequest, GetRequest, GetResponse,
    ObliterateRequest, Payload, Raw, RegisterRequest,
};
use kmipkit::protocol::{Enumerated, Error as Unreadable, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, KeyCompressionType, KeyFormatType,
    Mask, ObjectType, PaddingMethod, ProtectionStorageMask, ResultReason, State, Tag,
    UniqueIdentifier,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_plugin::{
    CreateKey, Created, ErrorKind, ImportKey, KeyBlockHeader, KeyClass, KeyRef, KeySpec, ObjectId,
    StateChange,
};

use super::facts::other_half;
use super::journal::{self, Making};
use super::material;
use super::pairs::is_on_one_of_them;
use super::wrap::{self, Came};
use super::{
    Core, Settings, attributes, backend_refusal, catalogue_refusal, key_block, no_tenant, oaep,
    outcome, signing, users,
};
use crate::door::{Call, Step, seen};
use crate::store::{Attribute, AuditLine, JournalKind, Object, StoreError, Stored, Transaction};

pub(super) fn refusal(reason: ResultReason, why: impl Into<String>) -> Refusal {
    Refusal::new(reason, why)
}

pub(super) fn invalid(error: Unreadable) -> Refusal {
    refusal(ResultReason::InvalidMessage, error.to_string())
}

/// What the attributes of a request say of a new object.
pub(super) struct Wanted {
    /// All of them, by the rules ([`attributes::given`]).
    pub given: Vec<Given>,
    pub extractable: bool,
    pub sensitive: bool,
    fresh: bool,
    /// Those the catalogue keeps as the client gave them.
    pub rows: Vec<Attribute>,
    /// Whether its *Activation Date* has come, by the clock of the server
    /// when it was read: the object is born Active.
    pub active: bool,
    /// Whether one of them is a date that will move the state by itself.
    pub dated: bool,
}

/// The first value of an attribute among those a client gave.
macro_rules! first {
    ($given:expr, $attribute:ident) => {
        $given.iter().find_map(|attribute| match attribute {
            Given::$attribute(value) => Some(value.clone()),
            _ => None,
        })
    };
}
pub(super) use first;

/// Reads the attributes of a *Create* or of a *Register*
/// ([`attributes::given`]).
pub(super) fn wanted(attributes: &[Given], settings: &Settings) -> Result<Wanted, Refusal> {
    few(attributes.len(), settings)?;
    let given = attributes::given(attributes)?;
    // These the server writes itself, with what was made or what came.
    let written = |attribute: &&Given| {
        matches!(
            attribute,
            Given::CryptographicAlgorithm(_)
                | Given::CryptographicLength(_)
                | Given::Extractable(_)
                | Given::Sensitive(_)
                | Given::Fresh(_)
        ) || key_block::is_ours(attribute)
    };
    let rows = given.iter().filter(|attribute| !written(attribute));
    let rows = rows.map(attributes::kept).collect::<Result<Vec<_>, _>>()?;
    room(&rows, settings)?;
    let activation = first!(given, ActivationDate);
    let active = activation.is_some_and(|date| date <= attributes::now());
    Ok(Wanted {
        // KMIP 2.1, sections 4.23, 4.55 and 4.24: true, false and true
        // "if not provided by the client".
        extractable: first!(given, Extractable).unwrap_or(true),
        sensitive: first!(given, Sensitive).unwrap_or(false),
        fresh: first!(given, Fresh).unwrap_or(true),
        rows,
        active,
        dated: (activation.is_some() && !active)
            || first!(given, DeactivationDate).is_some()
            || first!(given, ProtectStopDate).is_some(),
        given,
    })
}

/// Whether an object may have so many attributes: asked before they are looked at one by one (decision 0060).
pub(super) fn few(count: usize, settings: &Settings) -> Result<(), Refusal> {
    if count <= settings.most_attributes {
        return Ok(());
    }
    let why = format!(
        "an object has at most {} attributes here",
        settings.most_attributes
    );
    Err(refusal(ResultReason::ServerLimitExceeded, why))
}

/// Whether an object may have these attributes.
pub(super) fn room(rows: &[Attribute], settings: &Settings) -> Result<(), Refusal> {
    few(rows.len(), settings)?;
    if attribute_bytes(rows) <= settings.most_attribute_bytes {
        return Ok(());
    }
    let why = format!(
        "the attributes of an object have at most {} bytes here",
        settings.most_attribute_bytes
    );
    Err(refusal(ResultReason::ServerLimitExceeded, why))
}

pub(super) fn attribute_bytes(rows: &[Attribute]) -> usize {
    rows.iter()
        .map(|row| row.name.len() + row.value.len())
        .sum()
}

pub(super) fn missing(what: &str, name: &str) -> Refusal {
    let why = format!("{what} needs the attribute {name}");
    refusal(ResultReason::InvalidField, why)
}

/// What a backend that keeps the state of its keys is told of a new one, whose
/// *Activation Date* has come or not.
pub(super) fn activated(active: bool) -> &'static [StateChange] {
    match active {
        true => &[StateChange::Activate],
        false => &[],
    }
}

/// The size of a key, of an attribute a client gave.
pub(super) fn bits(length: i32) -> Result<u32, Refusal> {
    let bits = u32::try_from(length).ok().filter(|bits| *bits > 0);
    bits.ok_or_else(|| {
        let why = "the Cryptographic Length is not a number of bits";
        refusal(ResultReason::InvalidAttributeValue, why)
    })
}

/// What a client cannot ask of a key this server makes, whichever it is.
pub(super) fn made_here(wanted: &mut Wanted) -> Result<(), Refusal> {
    // KMIP 2.1, section 4.38: of a key the server makes, "the Original
    // Creation Date SHALL be set by the server".
    if first!(wanted.given, OriginalCreationDate).is_some() {
        let why = "the Original Creation Date of a key this server makes is its own";
        return Err(refusal(ResultReason::AttributeReadOnly, why));
    }
    // Section 4.46: with one in a Create "the server SHALL use a random
    // number generator that matches", or "fail the request". Which one the
    // backend uses is not known here, so only the one that says nothing
    // matches; it is the one the server writes ([`made_now`]).
    let generator = first!(wanted.given, RandomNumberGenerator);
    if generator.is_some_and(|asked| asked != attributes::unknown_generator()) {
        let why = "this server does not choose the random number generator of its backend";
        return Err(refusal(ResultReason::FeatureNotSupported, why));
    }
    // The server writes these two, with what was made.
    let written = [
        Tag::RandomNumberGenerator.name(),
        Tag::CryptographicDomainParameters.name(),
    ];
    wanted
        .rows
        .retain(|row| !written.contains(&row.name.as_str()));
    Ok(())
}

/// The attributes the server gives a key it made at `now`, besides those of
/// every object ([`attributes::born`]).
pub(super) fn made_now(now: i64) -> [Given; 2] {
    [
        // KMIP 2.1, section 4.38: the server made it, so it is when the
        // object was first created.
        Given::OriginalCreationDate(now),
        Given::RandomNumberGenerator(attributes::unknown_generator()),
    ]
}

/// What a new object is, besides its attributes ([`Core::new_object`]).
pub(super) struct Body {
    pub object_type: ObjectType,
    /// Its key in the backend, if it has one there.
    pub key: Option<KeyRef>,
    pub class: Option<KeyClass>,
    pub format: Option<Enumerated<KeyFormatType>>,
    /// What the catalogue keeps of it ([`material`]).
    pub shell: Option<Vec<u8>>,
}

/// The three attributes a symmetric key cannot be made without.
pub(super) fn key_wanted(
    given: &[Given],
) -> Result<(CryptographicAlgorithm, u32, CryptographicUsageMask), Refusal> {
    let missing = |name| missing("a symmetric key", name);
    let algorithm = first!(given, CryptographicAlgorithm)
        .ok_or_else(|| missing("Cryptographic Algorithm"))?
        .known()
        .ok_or_else(|| {
            let why = "unknown Cryptographic Algorithm";
            refusal(ResultReason::InvalidAttributeValue, why)
        })?;
    if first!(given, CryptographicDomainParameters).is_some() {
        let why = "a symmetric key has no Cryptographic Domain Parameters";
        return Err(refusal(ResultReason::InvalidAttribute, why));
    }
    let length =
        first!(given, CryptographicLength).ok_or_else(|| missing("Cryptographic Length"))?;
    let usage =
        first!(given, CryptographicUsageMask).ok_or_else(|| missing("Cryptographic Usage Mask"))?;
    Ok((algorithm, bits(length)?, usage))
}

/// How the client says it is going to use a new key, for a backend that has to
/// know it when it makes the key (the contract, `CreateKey::parameters`). Those of
/// a private key are settled, as they are in each call that uses it: a plugin
/// reads one form. What does not say enough to be settled is as the client
/// wrote it.
pub(super) fn ways(
    given: &[Given],
    spec: &KeySpec,
    version: Version,
) -> Vec<CryptographicParameters> {
    let length = i32::try_from(spec.length_bits).unwrap_or(i32::MAX);
    let mut key = vec![Given::CryptographicLength(length)];
    key.extend(spec.algorithm.map(Given::CryptographicAlgorithm));
    let way = |said: &CryptographicParameters| {
        let settled = match said.padding_method {
            _ if spec.class != KeyClass::Private => return said.clone(),
            Some(padding) if padding == PaddingMethod::Oaep => oaep::settled(said, &key, version),
            _ => signing::settled(said, &key, true, false),
        };
        settled.map_or_else(
            |_| said.clone(),
            |settled| CryptographicParameters {
                key_role_type: said.key_role_type,
                ..settled
            },
        )
    };
    let said = given.iter().filter_map(|given| match given {
        Given::CryptographicParameters(said) => Some(said),
        _ => None,
    });
    said.map(way).collect()
}

/// What a key may be used for, as the backend is told it: it has a call to sign and none to certify, so
/// a key that signs certificates is one that signs. That it signs nothing else is said here, by its mask.
pub(super) fn told_use(usage: CryptographicUsageMask) -> CryptographicUsageMask {
    let certifies = CryptographicUsageMask::CERTIFICATE_SIGN;
    match usage.contains(certifies) {
        true => {
            let others = usage.bits() & !certifies.bits();
            CryptographicUsageMask::from_bits(others) | CryptographicUsageMask::SIGN
        }
        false => usage,
    }
}

/// The answer to a date that will move the state by itself, when the
/// backend has states of its own.
// shortcut: a backend with states of its own is told of a change when an
// operation makes it, and nothing tells it that a date has come. It gets
// no such date until a task of the server does that. An Activation Date
// that has come already is told in the creation itself (decision 0037).
pub(super) fn no_dates() -> Refusal {
    let why = "the backend keeps the state of its keys, and this server does not move it by a \
               date that is still to come, nor by a Deactivation Date or a Protect Stop Date";
    refusal(ResultReason::FeatureNotSupported, why)
}

pub(super) fn no_masks() -> Refusal {
    let why = "this server does not choose where a key is protected";
    refusal(ResultReason::FeatureNotSupported, why)
}

/// What the client is told when the object changed between the look that
/// chose how to do what it asks and the doing.
pub(super) fn changed() -> Refusal {
    catalogue_refusal("the object changed meanwhile: ask again")
}

/// The answer to a *Name* another object has (KMIP 2.1, section 4.32:
/// "Names SHALL be unique within a given key management server"), which
/// is among the errors of every operation that gives one. It tells a
/// client that some object has the name, its own or not: the rule cannot
/// be kept without saying so.
pub(super) fn name_taken() -> Refusal {
    let why = "an object of this server has that Name";
    refusal(ResultReason::NonUniqueNameAttribute, why)
}

/// The object a request names: by its *Unique Identifier* or, in KMIP
/// 2.x, by giving none, which is the *ID Placeholder* (KMIP 2.1, section
/// 6.1: the object an earlier item of the batch left).
pub(super) fn named(call: &Call<'_>, id: Option<Identifier>) -> Result<ObjectId, Refusal> {
    match id {
        // The catalogue cannot be asked for it, nor has it one.
        Some(Identifier::Id(id)) if id.contains('\0') => {
            let why = "no identifier has a zero byte";
            return Err(refusal(ResultReason::ObjectNotFound, why));
        }
        Some(Identifier::Id(id)) => Ok(id),
        // Without one, in KMIP 2.x; said so, in KMIP 3.0.
        None => call.placeholder.clone().ok_or(None),
        Some(Identifier::Placeholder(which))
            if which.known() == Some(UniqueIdentifier::IdPlaceholder) =>
        {
            call.placeholder.clone().ok_or(None)
        }
        Some(_) => Err(Some("this server finds an object by its Unique Identifier")),
    }
    .map(ObjectId)
    .map_err(|why| {
        let why = why.unwrap_or("no operation of this batch has left an object");
        refusal(ResultReason::InvalidField, why)
    })
}

/// A new *Unique Identifier*: a random UUID (RFC 9562, version 4).
pub(super) fn new_id() -> Result<ObjectId, Refusal> {
    let mut bytes = [0_u8; 16];
    openssl::rand::rand_bytes(&mut bytes)
        .map_err(|_| catalogue_refusal("the server has no random numbers"))?;
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let (a, b, c, d, e) = (
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    );
    Ok(ObjectId(format!("{a}-{b}-{c}-{d}-{e}")))
}

/// The *Unique Identifier* of a response.
pub(super) fn identifier(id: &ObjectId, version: Version) -> Result<Ttlv, Refusal> {
    Identifier::Id(id.0.clone())
        .encode(Tag::UniqueIdentifier, version)
        .map_err(|_| catalogue_refusal("the server failed"))
}

/// The answer when a response would not fit (decision 0013, point 8).
pub(super) fn too_large() -> Refusal {
    let why = "the response does not fit in the Maximum Response Size";
    refusal(ResultReason::ResponseTooLarge, why)
}

/// Refuses an algorithm that this version of KMIP does not define: its number
/// may come in a request, and it is of nothing there.
pub(super) fn defined(
    algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    version: Version,
) -> Result<(), Refusal> {
    let known = algorithm.and_then(Enumerated::known);
    match known.is_none_or(|known| known.is_defined_in(version)) {
        true => Ok(()),
        false => {
            let why = format!("KMIP {version} has no such Cryptographic Algorithm");
            Err(refusal(ResultReason::InvalidAttributeValue, why))
        }
    }
}

impl Core {
    /// Whether the backend has a state of its own for each key, which the
    /// server takes every change of state to (the contract, `set_state`).
    pub(super) fn keeps_state(&self) -> bool {
        self.gate.capabilities().keeps.contains(&Tag::State)
    }

    /// *Create*: a new symmetric key in the backend, and its object.
    pub(super) fn create(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = CreateRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                if request.object_type.known() != Some(ObjectType::SymmetricKey) {
                    let why = "Create makes symmetric keys";
                    return Err(refusal(ResultReason::InvalidObjectType, why));
                }
                if request.protection_storage_masks.is_some() {
                    return Err(no_masks());
                }
                let asked = [(ObjectType::SymmetricKey, request.attributes)];
                let [asked] = self.with_defaults(call.tenant, asked)?;
                let mut wanted = wanted(&asked, &self.settings)?;
                let key = key_wanted(&wanted.given)?;
                attributes::quantum_safe(&wanted.given)?;
                made_here(&mut wanted)?;
                key_block::is_not_checked(&wanted.given)?;
                if wanted.dated && self.keeps_state() {
                    return Err(no_dates());
                }
                let header = self.header_asked(&wanted.given, &mut wanted.extractable)?;
                Ok((wanted, key, header))
            });
        let read = read.and_then(|read| {
            self.names_free(call, &read.0.given)?;
            Ok(read)
        });
        let (wanted, key, header) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };

        let id = match new_id() {
            Ok(id) => id,
            Err(refused) => return self.refuse(call, refused),
        };
        let object_type = Value::Enumeration(ObjectType::SymmetricKey.value());
        let payload = identifier(&id, call.version)
            .map(|identifier| vec![Ttlv::new(Tag::ObjectType, object_type), identifier]);
        let payload = match payload {
            // Asked before anything changes (decision 0013, point 8).
            Ok(payload) if call.fits(&payload) => payload,
            Ok(_) => return self.refuse(call, too_large()),
            Err(refused) => return self.refuse(call, refused),
        };
        let now = attributes::now();
        self.make_key(call, &id, now, &wanted, key, header, |_| Ok(()))?;
        *call.placeholder = Some(id.0);
        Ok(payload)
    }

    /// Makes a symmetric key in the backend, and its object, whose *Initial
    /// Date* is `now`: of a *Create*, and of a *Re-key*, which changes the
    /// old key `beside` it ([`journal_create`](Core::journal_create)).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn make_key(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        now: i64,
        wanted: &Wanted,
        (algorithm, bits, usage): (CryptographicAlgorithm, u32, CryptographicUsageMask),
        header: Option<KeyBlockHeader>,
        beside: impl Fn(&mut dyn Transaction) -> Result<(), StoreError>,
    ) -> Result<(), Refusal> {
        let spec = KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits);
        let parameters = ways(&wanted.given, &spec, call.version);
        let mut request = CreateKey::new(id.clone(), spec, usage, wanted.extractable);
        request.parameters = parameters;
        request.header = header;
        let object = |created: &Created| {
            // What the backend says it made, which the contract lets
            // differ from what it was asked for.
            let facts = &created.facts;
            let algorithm = facts.spec.algorithm.unwrap_or(algorithm.into());
            let length = i32::try_from(facts.spec.length_bits).unwrap_or(0);
            let mut made = vec![
                Given::CryptographicAlgorithm(algorithm),
                Given::CryptographicLength(length),
                // KMIP 2.1, section 4.26: the default of a symmetric key.
                Given::KeyFormatType(KeyFormatType::Raw.into()),
            ];
            made.extend(made_now(now));
            // Section 4.21: the server has a Digest if the backend gives
            // it one (the contract, `KeyFacts::digests`).
            made.extend(facts.digests.iter().cloned().map(Given::Digest));
            made.extend(attributes::fixed(&request.parameters, facts)?);
            made.extend(key_block::made(request.header.as_ref(), facts)?);
            let clear = facts.extractable && wanted.extractable && !wanted.sensitive;
            if wrap::is_born_trusted(&wanted.given, facts.header.as_ref(), clear) {
                made.push(key_block::trusted());
            }
            // What a Register of the same key would keep, for Get.
            let shell = material::shell_of_a_new_key(KeyClass::Symmetric, algorithm, length);
            let body = Body {
                object_type: ObjectType::SymmetricKey,
                key: Some(created.key.clone()),
                class: Some(KeyClass::Symmetric),
                format: None,
                shell: shell.map(|(shell, _)| shell),
            };
            let leaves = key_block::leaves(facts);
            if self.is_known_by_its_object(facts, leaves && wanted.extractable, usage)? {
                made.push(attributes::of_what(&super::derive::hash_of_parts(&[
                    b"object",
                    id.0.as_bytes(),
                ])));
            }
            Ok(vec![
                self.new_object(call, id, now, wanted, leaves, made, body),
            ])
        };
        self.journal_create(
            &journal::Asked::of(call),
            &Making {
                id,
                label: None,
                kind: JournalKind::Create,
                spec: (request.parameters.is_empty() && request.header.is_none())
                    .then_some(&request.spec),
                told: activated(wanted.active),
            },
            |backend, context| backend.create_key(context, &request),
            object,
            beside,
        )
    }

    /// A new object of the client that asks, with the attributes it gave,
    /// those of its key (`made`) and those of every object.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_object(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        now: i64,
        wanted: &Wanted,
        leaves: bool,
        mut made: Vec<Given>,
        body: Body,
    ) -> Object {
        made.extend(attributes::born(&attributes::Born {
            id,
            now,
            // A key the backend would not give (`leaves`) is not
            // extractable, whatever was asked.
            extractable: wanted.extractable && leaves,
            sensitive: wanted.sensitive,
            fresh: wanted.fresh,
            lease: self.settings.lease_time,
            // What the catalogue keeps whole, it keeps in software.
            protection: match body.key {
                Some(_) => self.gate.capabilities().protection,
                None => ProtectionStorageMask::SOFTWARE,
            },
        }));
        // Values of fixed types, and a Digest of the plugin: a row that
        // cannot be written is an attribute less, not a key lost.
        let made = made.iter().filter_map(|made| attributes::kept(made).ok());
        // What a backend with states of its own was told is written: the
        // journal compares the two. Any other state is counted from the
        // dates when it is asked.
        let told = wanted.active && body.key.is_some() && self.keeps_state();
        Object {
            id: id.clone(),
            object_type: body.object_type.into(),
            state: if told {
                State::Active
            } else {
                State::PreActive
            }
            .into(),
            owner: call.client.to_owned(),
            key: body.key,
            class: body.class,
            format: body.format,
            public: body.shell,
            label: None,
            attributes: made.chain(wanted.rows.iter().cloned()).collect(),
        }
    }

    /// Refuses the names another object has, before anything is made for
    /// an object that could not be kept. A look and no more: it is the
    /// catalogue that decides, when the object is written (`store`, rule
    /// 7), and what was made for an object that loses there is undone.
    pub(super) fn names_free(&self, call: &Call<'_>, given: &[Given]) -> Result<(), Refusal> {
        let mut names = Vec::new();
        for attribute in given {
            if let Given::Name(name) = attribute {
                if names.contains(&name.value.as_str()) {
                    return Err(name_taken());
                }
                names.push(name.value.as_str());
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        let taken = self.transact(|tx| {
            for name in &names {
                if tx.name_taken(call.tenant, name)? {
                    return Ok(true);
                }
            }
            Ok(false)
        });
        match taken {
            Ok(false) => Ok(()),
            Ok(true) => Err(name_taken()),
            Err(error) => {
                log::error!("request {}: the catalogue: {error}", call.correlation);
                Err(catalogue_refusal("the catalogue is not available"))
            }
        }
    }

    /// The object a client names, for an operation that only reads: as
    /// the catalogue has it, if the client may see it.
    pub(super) fn look(&self, call: &Call<'_>, id: &ObjectId) -> Result<Stored, Refusal> {
        let stored = self
            .transact(|tx| tx.object(call.tenant, id))
            .map_err(|error| {
                log::error!("request {}: the catalogue: {error}", call.correlation);
                catalogue_refusal("the catalogue is not available")
            })?;
        visible(call, stored.as_ref())?;
        stored.ok_or_else(|| catalogue_refusal("the server failed"))
    }

    /// Answers what an operation that changes nothing in the backend
    /// found, after its line of the audit trail, which names the object.
    pub(super) fn answer<T>(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        found: Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let said = outcome(found.as_ref().err());
        self.answer_said(call, id, said, None, found)
    }

    /// [`answer`](Core::answer), with what the line says of how it went, and
    /// the counter of the object that goes up with it.
    pub(super) fn answer_said<T>(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        said: String,
        counter: Option<Tag>,
        found: Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let line = AuditLine {
            request: call.request,
            client: Some(call.client.to_owned()),
            user: call.user.map(str::to_owned),
            door: Some(call.door.text().to_owned()),
            operation: call.item.operation.to_string(),
            object: Some(id.clone()),
            outcome: Some(said),
        };
        self.audit_use(call.tenant, &line, counter)?;
        found
    }

    /// Changes an object in the catalogue alone: one transaction, with its
    /// line of the audit trail, and nothing for the backend.
    ///
    /// `change` is given what the catalogue has under `id`, which may be
    /// nothing, and answers the object as it is to be, or `None` to
    /// remove it, or why the client is refused. While an operation of the
    /// journal has the object, the
    /// request waits, until its deadline: that operation looked at the
    /// object when it began, and ends with what it saw.
    pub(super) fn alter(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        change: impl Fn(Option<&Stored>) -> Result<Option<Object>, Refusal>,
    ) -> Result<(), Refusal> {
        self.alter_said(call, id, Some(outcome(None)), change)
    }

    /// [`alter`](Core::alter), with what the line of the change says:
    /// `None` when the change is the first half of an operation that goes
    /// on, whose own line comes later.
    pub(super) fn alter_said(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        said: Option<String>,
        change: impl Fn(Option<&Stored>) -> Result<Option<Object>, Refusal>,
    ) -> Result<(), Refusal> {
        let deadline = Instant::now() + self.settings.call_timeout;
        let line = |outcome: Option<String>| AuditLine {
            request: call.request,
            client: Some(call.client.to_owned()),
            user: call.user.map(str::to_owned),
            door: Some(call.door.text().to_owned()),
            operation: call.item.operation.to_string(),
            object: Some(id.clone()),
            outcome,
        };
        loop {
            let done = self.change(|tx| {
                let stored = tx.object(call.tenant, id)?;
                let changed = change(stored.as_ref());
                let (Ok(object), Some(stored)) = (&changed, &stored) else {
                    let refused = changed
                        .err()
                        .unwrap_or_else(|| catalogue_refusal("the object is not in the catalogue"));
                    tx.audit(call.tenant, &[line(Some(outcome(Some(&refused))))])?;
                    return Ok(Err(refused));
                };
                if tx.journal_open_on(call.tenant, id)?.is_some() {
                    return Err(StoreError::Busy);
                }
                match object {
                    Some(object) => tx.replace_object(call.tenant, stored.version, object)?,
                    None => tx.delete_object(call.tenant, stored.version, id)?,
                }
                tx.audit(call.tenant, &[line(said.clone())])?;
                // What a batch that is undone puts back (decision 0024).
                // An object that is removed is not: the door lets that
                // be the last item only.
                Ok(Ok(object.clone().map(|after| Step {
                    operation: call.item.operation.to_string(),
                    before: stored.object.clone(),
                    after,
                })))
            });
            match done {
                Ok(Ok(step)) => {
                    if let (Some(steps), Some(step)) = (call.undo, step) {
                        steps.borrow_mut().push(step);
                    }
                    return Ok(());
                }
                Ok(Err(refused)) => return Err(refused),
                // Nothing of the transaction was saved, its line neither.
                Err(StoreError::NameTaken) => return self.answer(call, id, Err(name_taken())),
                Err(StoreError::OtherHalf) => return self.answer(call, id, Err(other_half(true))),
                Err(StoreError::Busy) if Instant::now() < deadline => {
                    std::thread::sleep(journal::BUSY_EVERY);
                }
                Err(StoreError::Busy) => {
                    let why = "another operation on this object is not finished";
                    return self.answer(call, id, Err(catalogue_refusal(why)));
                }
                Err(error) => {
                    // The change and its line are saved together or not at
                    // all, and a commit that is cut does not say which.
                    log::error!("request {}: the catalogue: {error}", call.correlation);
                    let why = "the catalogue failed: read the object to see whether it changed";
                    return Err(catalogue_refusal(why));
                }
            }
        }
    }

    /// *Get Attributes* (KMIP 2.1, section 6.1.20; 3.0, section 6.1.26):
    /// the attributes a client names, or all of them when it names none,
    /// as the version of its request writes them. One the object does not
    /// have is not in the answer.
    pub(super) fn get_attributes(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = GetAttributesRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                let id = named(call, request.unique_identifier)?;
                Ok((id, request.attribute_references))
            });
        let (id, references) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let found = self.look(call, &id).and_then(|stored| {
            let mut said = self.said_of(call, &stored.object)?;
            if !references.is_empty() {
                let named = |attribute: &Given| {
                    let names = |reference| attributes::names(reference, attribute);
                    references.iter().any(names)
                };
                said.retain(named);
            }
            let failed = |_| catalogue_refusal("the server failed");
            let said = Given::encode_all(Tag::Attributes, &said, call.version).map_err(failed)?;
            let payload = vec![identifier(&id, call.version)?, said];
            match call.fits(&payload) {
                true => Ok(payload),
                false => Err(too_large()),
            }
        });
        let payload = self.answer(call, &id, found)?;
        call.answered(id.0);
        Ok(payload)
    }

    /// *Destroy*: the key of an object is gone from the backend, and the
    /// object says so.
    pub(super) fn destroy(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let id = DestroyRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| named(call, request.unique_identifier));
        let id = match id {
            Ok(id) => id,
            Err(refused) => return self.refuse(call, refused),
        };
        let payload = match identifier(&id, call.version) {
            Ok(identifier) if call.fits(std::slice::from_ref(&identifier)) => vec![identifier],
            Ok(_) => return self.refuse(call, too_large()),
            Err(refused) => return self.refuse(call, refused),
        };

        // What is destroyed is the key in the backend, through the
        // journal; an object the catalogue keeps whole has none.
        let made = self.is_of_users(call, &id);
        let done = match made.and_then(|made| Ok((made, self.keyed(call, &id)?))) {
            Ok((true, _)) => self.destroy_made(call, &id),
            Ok((false, true)) => {
                let allowed = |stored: Option<&Stored>| destroyable(call, stored).map(drop);
                self.journal_destroy(&journal::Asked::of(call), &id, allowed, false)
            }
            Ok((false, false)) => self.alter(call, &id, |stored| {
                let mut object = destroyable(call, stored)?.clone();
                if object.key.is_some() {
                    return Err(changed());
                }
                journal::destroyed_now(&mut object)?;
                Ok(Some(object))
            }),
            Err(refused) => self.answer(call, &id, Err(refused)),
        };
        done?;
        call.answered(id.0);
        Ok(payload)
    }

    /// Whether an object has a key in the backend, to choose how an
    /// operation on it is done. One that is not there, or is not the
    /// client's, has none: the operation finds that out itself, and
    /// answers it with its line.
    pub(super) fn keyed(&self, call: &Call<'_>, id: &ObjectId) -> Result<bool, Refusal> {
        match self.look(call, id) {
            Ok(stored) => Ok(stored.object.key.is_some()),
            Err(refused) if refused.reason == ResultReason::ObjectNotFound => Ok(false),
            // The catalogue failed: nothing is known of the object.
            Err(refused) => Err(refused),
        }
    }

    /// *Register* (KMIP 2.1, section 6.1.43): an object made elsewhere.
    /// What is secret of it goes to the backend, through the journal as a
    /// creation does; a certificate and a public key have nothing secret,
    /// and are one transaction of the catalogue ([`material`]).
    pub(super) fn register(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = RegisterRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                if request.protection_storage_masks.is_some() {
                    return Err(no_masks());
                }
                let mut registered =
                    self.registered(&request.attributes, &request.object, call.version)?;
                let incoming = self.incoming(call, &mut registered, &request.object)?;
                let secret = registered.spec.is_some() || incoming.is_some();
                if secret && registered.wanted.dated && self.keeps_state() {
                    return Err(no_dates());
                }
                Ok((registered, incoming))
            });
        let read = read.and_then(|read| {
            self.names_free(call, &read.0.wanted.given)?;
            Ok(read)
        });
        let (registered, incoming) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let id = match new_id() {
            Ok(id) => id,
            Err(refused) => return self.refuse(call, refused),
        };
        let payload = match identifier(&id, call.version) {
            // Asked before anything changes (decision 0013, point 8).
            Ok(identifier) if call.fits(std::slice::from_ref(&identifier)) => vec![identifier],
            Ok(_) => return self.refuse(call, too_large()),
            Err(refused) => return self.refuse(call, refused),
        };

        let now = attributes::now();
        if let Some(incoming) = incoming {
            let wanted = &registered.wanted;
            let object = |came: Came| {
                let object_type = registered.brought.object_type;
                let (leaves, made, body) = came.apart(object_type);
                Ok(self.new_object(call, &id, now, wanted, leaves, made, body))
            };
            let told = activated(wanted.active);
            let come = (&registered, &incoming);
            self.unwrap(call, (&id, None), come, told, object, |_| Ok(()))?;
            *call.placeholder = Some(id.0);
            return Ok(payload);
        }
        let Registered {
            mut brought,
            wanted,
            made,
            spec,
            header,
            ..
        } = registered;
        let secret = brought.secret.take().zip(spec);
        let class = secret.as_ref().map(|(secret, _)| secret.class);
        let object = |key: Option<KeyRef>, leaves: bool, fixed: Vec<Given>| {
            let body = Body {
                object_type: brought.object_type,
                key,
                class,
                format: brought.format,
                shell: Some(brought.shell.clone()),
            };
            let made = made.iter().cloned().chain(fixed).collect();
            self.new_object(call, &id, now, &wanted, leaves, made, body)
        };
        match secret {
            Some((secret, (spec, usage))) => {
                let parameters = ways(&wanted.given, &spec, call.version);
                let mut request = ImportKey::new(
                    id.clone(),
                    spec,
                    told_use(usage),
                    wanted.extractable,
                    secret,
                );
                request.parameters = parameters;
                request.header = header;
                let wrong = RefCell::new(None);
                let made = self.journal_create(
                    &journal::Asked::of(call),
                    &Making {
                        id: &id,
                        label: None,
                        kind: JournalKind::Import,
                        spec: (request.parameters.is_empty() && request.header.is_none())
                            .then_some(&request.spec),
                        told: activated(wanted.active),
                    },
                    |backend, context| backend.import_key(context, &request),
                    |created: &Created| {
                        let key = Some(created.key.clone());
                        let mut fixed =
                            key_block::brought(&wanted.given, &request, created, &wrong)?;
                        if request.spec.class == KeyClass::Symmetric {
                            fixed.extend(self.parts_of(call.tenant, &created.facts)?);
                        }
                        Ok(vec![object(key, key_block::leaves(&created.facts), fixed)])
                    },
                    |_| Ok(()),
                );
                made.map_err(|refused| wrong.take().unwrap_or(refused))?;
            }
            None => {
                let object = object(None, true, Vec::new());
                self.keep(call, &object, outcome(None), |_| Ok(()))?;
            }
        }
        *call.placeholder = Some(id.0);
        Ok(payload)
    }

    /// Reads the object of a *Register*, taken apart, and its attributes by
    /// the rules.
    pub(super) fn registered(
        &self,
        attributes: &[Given],
        object: &ManagedObject,
        version: Version,
    ) -> Result<Registered, Refusal> {
        few(attributes.len(), &self.settings)?;
        let brought = material::brought(object)?;
        let said = &brought.said;
        // A name of a certificate may have what no attribute can.
        for said in said {
            attributes::kept(said)?;
        }
        // What a request says twice, in its attributes and in its object,
        // it says alike. Then it is the object that is heard: those are
        // attributes the server sets.
        let mut asked = Vec::new();
        for (place, attribute) in attributes.iter().enumerate() {
            // Before what the object says too is left out.
            let tag = attribute.tag();
            let once = tag.known().and_then(attributes::single).is_some();
            if once && attributes[..place].iter().any(|other| other.tag() == tag) {
                let why = format!("the attribute {tag} is given more than once");
                return Err(refusal(ResultReason::AttributeSingleValued, why));
            }
            let read = match attribute {
                Given::CryptographicAlgorithm(named) => {
                    Given::CryptographicAlgorithm(material::of_a_key(*named))
                }
                other => other.clone(),
            };
            // A Vendor Attribute of the object says nothing of another.
            let same = said.iter().filter(|said| !matches!(said, Given::Vendor(_)));
            let mut same = same.filter(|said| said.tag() == attribute.tag());
            match same.next() {
                None => asked.push(attribute.clone()),
                Some(first) if [attribute, &read].contains(&first) => {}
                Some(_) if same.any(|said| said == attribute) => {}
                Some(_) => {
                    let name = attribute.tag();
                    let why = format!("the attribute {name} is not what the object says");
                    return Err(refusal(ResultReason::InvalidAttributeValue, why));
                }
            }
        }
        let wanted = wanted(&asked, &self.settings)?;
        let given = &wanted.given;
        let algorithm =
            first!(said, CryptographicAlgorithm).or(first!(given, CryptographicAlgorithm));
        let length = first!(said, CryptographicLength).or(first!(given, CryptographicLength));
        let usage = first!(given, CryptographicUsageMask);
        // What is not read in the object is the client's word: it is one
        // that can be true.
        if let Some(length) = length {
            bits(length)?;
        }
        if algorithm.is_some_and(|named| named.known().is_none()) {
            let why = "unknown Cryptographic Algorithm";
            return Err(refusal(ResultReason::InvalidAttributeValue, why));
        }
        // By name: the object may say it itself, in any version.
        let named = object.key_block();
        let named = named.and_then(|block| block.cryptographic_algorithm);
        for named in [named, first!(attributes, CryptographicAlgorithm)] {
            defined(named, version)?;
        }
        // KMIP 2.1, section 4.16: they are of public and private keys.
        let of_a_pair = matches!(
            brought.object_type,
            ObjectType::PublicKey | ObjectType::PrivateKey
        );
        if first!(given, CryptographicDomainParameters).is_some()
            && (!of_a_pair || algorithm.is_some_and(|named| named == CryptographicAlgorithm::Rsa))
        {
            let why = "this object has no Cryptographic Domain Parameters";
            return Err(refusal(ResultReason::InvalidAttribute, why));
        }
        // Section 6.1.43, table 293: a key is registered with the three;
        // the first two may be in its Key Block. The request says them
        // even where the server reads them in the key.
        let what = match brought.object_type {
            ObjectType::SymmetricKey => Some("a symmetric key"),
            ObjectType::PublicKey => Some("a public key"),
            ObjectType::PrivateKey => Some("a private key"),
            ObjectType::SplitKey => Some("a part of a key"),
            _ => None,
        };
        if let Some(what) = what {
            let block = object.key_block();
            let lacks = |in_block: bool, tag: Tag| {
                // What is in a wrapped key says it, or the module `wrap` asks for it.
                let inside = brought.wrapped.is_some();
                !inside && !in_block && !attributes.iter().any(|said| said.tag() == tag)
            };
            let in_block = (
                block.is_some_and(|block| block.cryptographic_algorithm.is_some()),
                block.is_some_and(|block| block.cryptographic_length.is_some()),
            );
            let needs = [
                (
                    lacks(in_block.0, Tag::CryptographicAlgorithm),
                    "Cryptographic Algorithm",
                ),
                (
                    lacks(in_block.1, Tag::CryptographicLength),
                    "Cryptographic Length",
                ),
                (usage.is_none(), "Cryptographic Usage Mask"),
            ];
            if let Some((_, name)) = needs.iter().find(|(lacks, _)| *lacks) {
                return Err(missing(what, name));
            }
        }
        let spec = algorithm.zip(length);
        let mut wanted = wanted;
        if brought.wrapped.is_some() {
            if first!(wanted.given, CryptographicDomainParameters).is_some() {
                let why = "the Cryptographic Domain Parameters of a wrapped key are read in it";
                return Err(refusal(ResultReason::InvalidAttribute, why));
            }
            let class = match brought.object_type {
                ObjectType::PrivateKey => KeyClass::Private,
                _ => KeyClass::Symmetric,
            };
            let came_as = spec.map(|(algorithm, length)| {
                Ok::<_, Refusal>(KeySpec::new(class, Some(algorithm), bits(length)?))
            });
            return Ok(Registered {
                came_as: came_as
                    .transpose()?
                    .filter(|_| class == KeyClass::Symmetric),
                usage: usage.unwrap_or_default(),
                brought,
                wanted,
                made: Vec::new(),
                spec: None,
                header: None,
            });
        }
        let extractable = &mut wanted.extractable;
        let header = match brought.object_type {
            ObjectType::SymmetricKey => self.header_asked(&wanted.given, extractable)?,
            // The roles of KMIP are of symmetric keys: of a pair, the usage says it.
            ObjectType::PrivateKey => {
                self.heard_header(key_block::asked(&wanted.given, extractable)?)?
            }
            // It is of the catalogue, which keeps anything.
            ObjectType::PublicKey => key_block::asked(&wanted.given, extractable)?,
            _ => {
                key_block::not_said(&wanted.given)?;
                None
            }
        };
        if brought.object_type == ObjectType::PrivateKey {
            is_on_one_of_them(said, &self.settings).map_err(|mut refused| {
                // *Register* has no word for the other (KMIP 2.1, table 287).
                refused.reason = ResultReason::FeatureNotSupported;
                refused
            })?;
        }
        let given = &wanted.given;
        let mut made = said.clone();
        if brought.object_type == ObjectType::SymmetricKey {
            made.push(key_block::came_as("Clear"));
        }
        if brought.object_type == ObjectType::PublicKey {
            key_block::is_not_checked(given)?;
            made.extend(header.iter().flat_map(key_block::said));
        }
        if first!(said, CryptographicAlgorithm).is_none() {
            made.extend(algorithm.map(Given::CryptographicAlgorithm));
        }
        if first!(said, CryptographicLength).is_none() {
            made.extend(length.map(Given::CryptographicLength));
        }
        attributes::quantum_safe(given.iter().chain(&made))?;
        // What the plugin is asked to keep.
        let spec = match &brought.secret {
            None => None,
            Some(secret) => {
                let (algorithm, size) = match secret.class {
                    KeyClass::Symmetric | KeyClass::Private => {
                        (algorithm, bits(length.unwrap_or(0))?)
                    }
                    // A secret datum and an opaque object: any number of
                    // whole bytes, and no algorithm.
                    _ => {
                        let size = u32::try_from(secret.bytes.len()).ok();
                        let size = size.and_then(|bytes| bytes.checked_mul(8));
                        let too_long = || {
                            let why = "the object is longer than a backend can be told";
                            refusal(ResultReason::InvalidField, why)
                        };
                        (None, size.ok_or_else(too_long)?)
                    }
                };
                let mut spec = KeySpec::new(secret.class, algorithm, size);
                spec.curve = first!(said, CryptographicDomainParameters)
                    .and_then(|parameters| parameters.recommended_curve);
                Some((spec, usage.unwrap_or_default()))
            }
        };
        Ok(Registered {
            brought,
            wanted,
            made,
            spec,
            header,
            came_as: None,
            usage: usage.unwrap_or_default(),
        })
    }

    /// Adds an object the catalogue keeps whole: one transaction, with
    /// its line, which says `said`, and nothing for the backend.
    ///
    /// `beside` writes what else changes with it, as that of
    /// [`journal_create`](Core::journal_create).
    pub(super) fn keep(
        &self,
        call: &Call<'_>,
        object: &Object,
        said: String,
        beside: impl Fn(&mut dyn Transaction) -> Result<(), StoreError>,
    ) -> Result<(), Refusal> {
        let deadline = self.deadline();
        let line = journal::Asked::of(call).line(&object.id, Some(said));
        let kept = loop {
            let kept = self.change(|tx| {
                beside(tx)?;
                tx.insert_object(call.tenant, object)?;
                tx.audit(call.tenant, std::slice::from_ref(&line))
            });
            match kept {
                Err(StoreError::Busy) if Instant::now() < deadline => {
                    std::thread::sleep(journal::BUSY_EVERY);
                }
                kept => break kept,
            }
        };
        // Nothing of the transaction was saved, its line neither.
        let refused = match kept {
            Ok(()) => return Ok(()),
            Err(StoreError::NameTaken) => name_taken(),
            Err(StoreError::OtherHalf) => other_half(true),
            Err(StoreError::NoTenant) => no_tenant(),
            Err(StoreError::NotFound) => changed(),
            Err(StoreError::Busy) => catalogue_refusal(journal::NOT_FINISHED),
            Err(error) => {
                // The object and its line are saved together or not at
                // all, and a commit that is cut does not say which.
                log::error!("request {}: the catalogue: {error}", call.correlation);
                return Err(catalogue_refusal("the catalogue is not available"));
            }
        };
        self.answer(call, &object.id, Err(refused))
    }

    /// *Get* (KMIP 2.1, section 6.1.19): the object, with its secret if
    /// it has one and it may leave.
    pub(super) fn get(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = GetRequest::decode(&call.item.payload, call.version)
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
        let found = self
            .look(call, &id)
            .and_then(|stored| self.served(call, &stored.object, format, how.as_ref()));
        let (payload, fresh) = match found {
            Ok(found) => found,
            Err(refused) => return self.answer(call, &id, Err(refused)),
        };
        let said = wrap::said(how.as_ref());
        // KMIP 2.1, section 4.24: Fresh is false "as soon as the object
        // has been served via the Get operation". With the line of the
        // audit trail: if neither is written, nothing is given.
        match fresh {
            true => self.alter_said(call, &id, Some(said), |stored| {
                // Asked again, with what the object is now: this waits for
                // an operation that has the object, which may destroy it.
                let object = visible(call, stored)?;
                wrap::retrievable(call, object, how.as_ref())?;
                let mut object = object.clone();
                // Another Get was first.
                if first!(attributes::read_all(&object)?, Fresh) == Some(false) {
                    return Ok(Some(object));
                }
                let now = attributes::now();
                for served in [Given::Fresh(false), Given::LastChangeDate(now)] {
                    attributes::set(&mut object.attributes, &served)?;
                }
                Ok(Some(object))
            })?,
            // Asked again here too: the backend took its time, and the
            // object may be destroyed, gone or sensitive by now.
            false => {
                let again = self.look(call, &id);
                let again =
                    again.and_then(|now| wrap::retrievable(call, &now.object, how.as_ref()));
                let said = match &again {
                    Ok(_) => said,
                    Err(refused) => outcome(Some(refused)),
                };
                self.answer_said(call, &id, said, None, again)?;
            }
        }
        call.answered(id.0);
        Ok(payload)
    }

    /// What a *Get* answers, and whether the object was fresh. `format`
    /// is the *Key Format Type* and the *Key Compression Type* the request
    /// asks for.
    fn served(
        &self,
        call: &Call<'_>,
        object: &Object,
        format: (
            Option<Enumerated<KeyFormatType>>,
            Option<Enumerated<KeyCompressionType>>,
        ),
        how: Option<&wrap::Asked>,
    ) -> Result<(Vec<Ttlv>, bool), Refusal> {
        wrap::may_leave(call, object.object_type, how)?;
        let kept = wrap::retrievable(call, object, how)?;
        let whole = match how {
            Some(how) => self.wrapped(call, (object, &kept), how, format)?,
            None => self.whole(call, object, format)?,
        };
        let response = GetResponse {
            object_type: object.object_type,
            unique_identifier: Identifier::Id(object.id.0.clone()),
            object: whole,
            raw_ttlv: Raw::default(),
            raw_json: Raw::default(),
            raw_xml: Raw::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        // An object this version cannot write: a format it does not have.
        let payload = response
            .encode(call.version)
            .map_err(|error| refusal(ResultReason::KeyFormatTypeNotSupported, error.to_string()))?;
        if !call.fits(&payload) {
            return Err(too_large());
        }
        Ok((payload, first!(kept, Fresh) != Some(false)))
    }

    /// An object with its secret, which the backend is asked for, in the format
    /// asked for. Whether it may leave was asked before ([`retrievable`]).
    pub(super) fn whole(
        &self,
        call: &Call<'_>,
        object: &Object,
        format: (
            Option<Enumerated<KeyFormatType>>,
            Option<Enumerated<KeyCompressionType>>,
        ),
    ) -> Result<ManagedObject, Refusal> {
        let no_form = || catalogue_refusal("the catalogue does not have the form of this object");
        let shell = object.public.as_deref().ok_or_else(no_form)?;
        // Before the backend is asked for a key: one that would not be
        // given in the format asked for does not leave it.
        let asked = material::asked(shell, format.0, format.1, call.version)?;
        let secret = match &object.key {
            None => None,
            Some(key) => {
                let deadline = Instant::now() + self.settings.call_timeout;
                let asked = journal::Asked::of(call);
                let context = asked.context(deadline);
                let given = self.gate.call(deadline, |backend| {
                    backend.export_key(&context, object.label(), key)
                });
                Some(given.map_err(|error| {
                    self.heard(call.tenant, &object.id, &error);
                    log::warn!(
                        "request {}: the backend did not give the key of {}: {error}",
                        call.correlation,
                        object.id.0
                    );
                    // One that leaves wrapped alone, of a backend that gives none so.
                    let mut refused = backend_refusal(&error, false);
                    if error.kind == ErrorKind::NotSupported {
                        refused.reason = ResultReason::NotExtractable;
                    }
                    refused
                })?)
            }
        };
        let mut whole = asked.whole(secret)?;
        material::unnamed_in(&mut whole, call.version);
        Ok(whole)
    }

    /// *Obliterate* (KMIP 3.0, section 6.1.41): the object is removed,
    /// with its key if the backend still has it and with all its
    /// attributes. After it "any attempt to reference an object with the
    /// Unique Identifier SHALL return an Object Not Found error". The
    /// audit trail stays: it is of the server, not of the object.
    ///
    /// The specification names no state, and its test case removes a key
    /// that was never destroyed: an object in any state is removed, for
    /// whoever has the permission, which is its own.
    pub(super) fn obliterate(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        // Of KMIP 3.0 alone: a message of another version that names the
        // operation is not read, and the door has answered it.
        let id = ObliterateRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| named(call, Some(request.unique_identifier)));
        let id = match id {
            Ok(id) => id,
            Err(refused) => return self.refuse(call, refused),
        };
        // Asked before anything changes (decision 0013, point 8): what is
        // removed does not come back for a client told that it failed.
        if !call.fits(&[]) {
            return self.refuse(call, too_large());
        }
        // As a Destroy: the key through the journal, and then the object
        // is removed where a Destroy would say it is destroyed.
        let done = match self.keyed(call, &id) {
            Ok(true) => {
                let allowed = |stored: Option<&Stored>| visible(call, stored).map(drop);
                self.journal_destroy(&journal::Asked::of(call), &id, allowed, true)
            }
            Ok(false) => self.alter(call, &id, |stored| match visible(call, stored)?.key {
                Some(_) => Err(changed()),
                None => Ok(None),
            }),
            Err(refused) => self.answer(call, &id, Err(refused)),
        };
        done?;
        // The payload is empty, and nothing is left to be the object of
        // the items that follow.
        Ok(Vec::new())
    }
}

/// A *Register* that was read, and may be done.
pub(super) struct Registered {
    pub brought: material::Brought,
    pub wanted: Wanted,
    /// The attributes the object has from itself; its algorithm and its
    /// length from the request, where its Key Block does not say them.
    pub made: Vec<Given>,
    /// What the plugin is asked to keep, if the object has a secret.
    pub spec: Option<(KeySpec, CryptographicUsageMask)>,
    /// What its key block is to say, of a key that came in the clear.
    pub header: Option<KeyBlockHeader>,
    /// Of a key that came wrapped, what the client says it is, if it does.
    pub came_as: Option<KeySpec>,
    /// Its *Cryptographic Usage Mask*.
    pub usage: CryptographicUsageMask,
}

/// The object a client names, if it may see it.
pub(super) fn visible<'a>(
    call: &Call<'_>,
    stored: Option<&'a Stored>,
) -> Result<&'a Object, Refusal> {
    if let Some(Stored { object, .. }) = stored
        && (users::manages(call, &object.owner) || wrap::may_judge(call, object))
    {
        return Ok(object);
    }
    owned(call, stored)
}

/// The object a client names, if it is one of its own.
pub(super) fn owned<'a>(
    call: &Call<'_>,
    stored: Option<&'a Stored>,
) -> Result<&'a Object, Refusal> {
    let found = stored.map(|stored| (stored.object.owner.as_str(), &stored.object));
    seen(call.permissions, call.client, found)
}

/// Whether a *Get* gives an object as it is now: its attributes, or why
/// not.
pub(super) fn retrievable(object: &Object, version: Version) -> Result<Vec<Given>, Refusal> {
    let kept = not_destroyed(object, version)?;
    // Section 11.46: "sensitive keys may not be retrieved unwrapped". Of any
    // object: the test cases BL-M-12 have a public key.
    if first!(kept, Sensitive) == Some(true) {
        let why = "a sensitive object is not given in the clear";
        return Err(refusal(ResultReason::Sensitive, why));
    }
    if first!(kept, Extractable) == Some(false) {
        let why = "the object is not extractable";
        return Err(refusal(ResultReason::NotExtractable, why));
    }
    Ok(kept)
}

/// The attributes of an object, if it is not destroyed.
pub(super) fn not_destroyed(object: &Object, version: Version) -> Result<Vec<Given>, Refusal> {
    let state = attributes::state_of(object, version, attributes::now())?;
    if matches!(state, Some(State::Destroyed | State::DestroyedCompromised)) {
        // Section 11.46: "object exists, but has already been
        // destroyed". The test cases BL-M-8 expect it of a Get.
        let why = "the object is destroyed";
        return Err(refusal(ResultReason::ObjectDestroyed, why));
    }
    attributes::read_all(object)
}

/// The object of a *Destroy*, if the client sees it and it is not in use.
fn destroyable<'a>(call: &Call<'_>, stored: Option<&'a Stored>) -> Result<&'a Object, Refusal> {
    let object = visible(call, stored)?;
    // KMIP 2.1, section 6.1.15: only a key that is not in use, which the
    // dates may have made it since the last operation.
    match attributes::state_of(object, call.version, attributes::now())? {
        Some(State::PreActive | State::Deactivated | State::Compromised) => Ok(object),
        Some(State::Destroyed | State::DestroyedCompromised) => {
            let why = "the object is destroyed already";
            Err(refusal(ResultReason::ObjectDestroyed, why))
        }
        _ => {
            let why = "an object in use is deactivated before it is destroyed";
            Err(refusal(ResultReason::WrongKeyLifecycleState, why))
        }
    }
}
