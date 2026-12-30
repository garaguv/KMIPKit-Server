//! *Certify* (KMIP 2.0, 2.1 and 3.0, section 6.1.6) and *Re-certify* (2.0, section 6.1.41; 2.1,
//! section 6.1.45; 3.0, section 6.1.52): a certificate of X.509, signed by an authority whose key is in the
//! backend (decision 0111).
//!
//! The server writes the certificate and the backend signs it, with
//! [`Backend::sign`](kmipkit_plugin::Backend::sign): any backend that signs
//! serves, and what a certificate may say is decided here, by what the operator
//! wrote of the authority.
//!
//! Nothing is made in the backend, so there is no row of the journal. A line of
//! the audit trail says that the authority is about to sign; then it signs; then
//! one transaction has the certificate, its links and the line of the result.
//! What is cut in between leaves a signature that nobody was given and nobody
//! keeps, and the line that says it was asked.

use std::time::Instant;

use kmipkit::protocol::attributes::{Attribute as Given, Link};
use kmipkit::protocol::objects::{Certificate as X509Object, ManagedObject};
use kmipkit::protocol::operations::{CertifyRequest, Payload, ReCertifyRequest};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CertificateRequestType, CertificateType, Enumeration, LinkType, ObjectType, ResultReason,
    State, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_plugin::{ObjectId, Sign, ToSign};
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Public};
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
use openssl::x509::{X509, X509StoreContext};

use super::attributes::KEPT_AS;
use super::crypt::{Use, key_of, usable};
use super::operations::{
    Body, Wanted, few, first, identifier, invalid, named, new_id, no_masks, refusal, room,
    too_large, visible, wanted,
};
use super::pairs::no_links;
use super::rekey::{Old, joined, linked, new_names, of_the_table, replace, replaces};
use super::{Core, attributes, backend_refusal, catalogue_refusal, journal, key_block, material};
use crate::door::Call;
use crate::store::{Object, StoreError, Transaction};

mod authority;
mod x509;

pub use authority::{Authority, Certificate, certificates_in};
pub use x509::{EXTENDED_USES, KEY_USES, PARTS};

use x509::{Names, Said};

const DAY: i64 = 86_400;

fn denied(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::PermissionDenied, why)
}

fn bad_request(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::InvalidCsr, why)
}

fn wrong(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::InvalidField, why)
}

/// Why an authority does not sign now is of who runs the server: the client is
/// told that it does not, and the log why.
fn not_ready(call: &Call<'_>, authority: &Authority, why: &str) -> Refusal {
    log::error!(
        "request {}: the authority {:?} does not sign: {why}",
        call.correlation,
        authority.name
    );
    catalogue_refusal("the authority cannot sign now: the log of the server says why")
}

/// The attributes of a request, in two: those that are of what the certificate
/// says, which are the server's in any other request, and those of its object.
#[derive(Default)]
struct Taken {
    /// Who it is of, if an attribute says it.
    names: Option<Names>,
    /// The subject of the authority the client asks for, in DER.
    issuer: Option<Vec<u8>>,
    is_x509: bool,
    rest: Vec<Given>,
}

impl Taken {
    fn from(attributes: &[Given]) -> Result<Taken, Refusal> {
        let mut taken = Taken::default();
        let (mut parts, mut whole) = (Vec::new(), None);
        for attribute in attributes {
            match attribute {
                Given::CertificateType(kind) if *kind == CertificateType::X509 => {
                    taken.is_x509 = true;
                }
                Given::CertificateType(_) => {
                    let why = "this server makes certificates of X.509 alone";
                    return Err(refusal(ResultReason::FeatureNotSupported, why));
                }
                Given::X509CertificateIssuer(issuer) => {
                    taken.issuer = Some(issuer.issuer_distinguished_name.clone());
                }
                Given::X509CertificateSubject(subject) => {
                    let mut names = Names::default();
                    // "But MAY be the empty string" (KMIP 2.1, section 4.63).
                    if !subject.subject_distinguished_name.is_empty() {
                        names.subject =
                            x509::subject(&subject.subject_distinguished_name).map_err(wrong)?;
                    }
                    for name in &subject.subject_alternative_names {
                        x509::alternative(&mut names, name).map_err(wrong)?;
                    }
                    if whole.replace(names).is_some() {
                        return Err(wrong("the X.509 Certificate Subject is given twice"));
                    }
                }
                other => match subject_part(other)? {
                    Some(part) => parts.push(part),
                    None => taken.rest.push(other.clone()),
                },
            }
        }
        if whole.is_some() && !parts.is_empty() {
            let why = "the X.509 Certificate Subject and the Certificate Attributes say the \
                       subject twice";
            return Err(wrong(why));
        }
        let said = (!parts.is_empty()).then(|| Names {
            subject: parts,
            ..Names::default()
        });
        taken.names = whole.or(said);
        Ok(taken)
    }
}

/// The part of a subject that a *Certificate Attribute* says (KMIP 2.1, section
/// 4.6), if it is one.
fn subject_part(attribute: &Given) -> Result<Option<(usize, String)>, Refusal> {
    let Some(tag) = attribute.tag().known() else {
        return Ok(None);
    };
    let Some(name) = tag.name().strip_prefix("Certificate Subject ") else {
        return Ok(None);
    };
    let part = x509::PARTS.iter().position(|(part, _)| *part == name);
    let part = part.ok_or_else(|| {
        denied("a certificate of this server has none but C, ST, L, O, OU and CN in its subject")
    })?;
    match attribute.encode(KEPT_AS).map(|item| item.value) {
        Ok(Value::TextString(ref text)) => Ok(Some((part, x509::part(text).map_err(wrong)?))),
        _ => Err(wrong("a part of the subject is not a text")),
    }
}

/// The public key of an object of this server that is certified.
struct OfTheServer {
    id: ObjectId,
    /// The object of its private key, if it has one here.
    private: Option<ObjectId>,
}

/// A certificate that may be made.
struct Ready<'a> {
    authority: &'a Authority,
    said: Said,
    /// What it may be used for ([`allowed`]).
    uses: (u8, Vec<Vec<u8>>),
    wanted: Wanted,
    /// From when, and until when.
    lasts: (i64, i64),
    now: i64,
    id: ObjectId,
    /// The public key, if it is an object.
    public: Option<ObjectId>,
    /// The certificate request, if it is one.
    request: Option<ObjectId>,
}

fn link(kind: LinkType, id: &ObjectId) -> Given {
    Given::Link(Link::new(kind, id.0.as_str()))
}

/// The object a link of this kind names.
fn linked_id(kept: &[Given], kind: LinkType) -> Option<ObjectId> {
    match linked(kept, kind)?.linked_object {
        Identifier::Id(id) => Some(ObjectId(id)),
        _ => None,
    }
}

/// Whether a key may still be in a new certificate, by the state of its object.
fn in_good_state(object: &Object, call: &Call<'_>) -> Result<(), Refusal> {
    match attributes::state_of(object, call.version, attributes::now())? {
        Some(State::PreActive | State::Active) => Ok(()),
        _ => Err(denied(
            "a key that is not Pre-Active nor Active gets no certificate",
        )),
    }
}

/// The certificate request of a request, if it has one.
fn given_request(
    kind: Option<Enumerated<CertificateRequestType>>,
    value: Option<&Vec<u8>>,
) -> Result<Option<Said>, Refusal> {
    let (kind, value) = match (kind, value) {
        (None, None) => return Ok(None),
        (Some(kind), Some(value)) => (kind, value),
        _ => {
            let why = "a certificate request comes with its Certificate Request Type";
            return Err(wrong(why));
        }
    };
    let pem = match kind.known() {
        Some(CertificateRequestType::Pkcs10) => false,
        Some(CertificateRequestType::Pem) => true,
        _ => {
            let why = "this server reads certificate requests of PKCS#10, in DER or in PEM";
            return Err(refusal(ResultReason::FeatureNotSupported, why));
        }
    };
    let said = x509::request(value, pem, authority::strong);
    said.map(Some).map_err(bad_request)
}

/// What a certificate of this may be used for, if the authority allows it and its
/// names: the bits of *Key Usage* and the OIDs of *Extended Key Usage*. What a
/// client does not ask for, it has all that is allowed: a certificate that says
/// nothing would be good for everything.
fn allowed(authority: &Authority, said: &Said) -> Result<(u8, Vec<Vec<u8>>), Refusal> {
    authority.allows(&said.names).map_err(denied)?;
    if authority.certificate.has_key(&said.key) {
        return Err(denied("an authority does not certify its own key"));
    }
    let key_usage = said.key_usage.unwrap_or(authority.key_usage);
    if key_usage & !authority.key_usage != 0 {
        return Err(denied("the authority does not allow that Key Usage"));
    }
    let key_usage = x509::uses_of(&said.key, key_usage);
    if key_usage == 0 {
        let why = "a key of this kind has no Key Usage that the authority allows";
        return Err(denied(why));
    }
    let all: Vec<_> = (authority.extended_key_usage.iter())
        .map(|one| one.to_vec())
        .collect();
    let uses = said
        .extended_key_usage
        .clone()
        .unwrap_or_else(|| all.clone());
    if uses.is_empty() || !uses.iter().all(|one| all.contains(one)) {
        return Err(denied(
            "the authority does not allow that Extended Key Usage",
        ));
    }
    Ok((key_usage, uses))
}

/// How long a certificate lasts (decision 0111, point 9).
fn lasts(given: &[Given], authority: &Authority, now: i64) -> Result<(i64, i64), Refusal> {
    // One is not of before it was made, whatever date its object has, and whether
    // the client gave it or the certificate that it replaces.
    let from = first!(given, ActivationDate).map_or(now, |date| date.max(now));
    let most = i64::from(authority.max_days) * DAY;
    let ends = authority.certificate.ends;
    let to = first!(given, DeactivationDate);
    let to = to.unwrap_or_else(|| from.saturating_add(most).min(ends));
    let why = if to <= from {
        "the certificate would be over before it began"
    } else if from > now.saturating_add(most) || to.saturating_sub(from) > most {
        "the authority does not certify for that long, nor from so late"
    } else if to > ends {
        "the certificate would last longer than that of its authority"
    } else {
        return Ok((from, to));
    };
    Err(denied(why))
}

impl Core {
    /// Whether the object is the key of an authority of the configuration. Then
    /// it certifies, and does nothing else: a client that signed with it, or that
    /// decrypted with one of RSA, would make a certificate past every rule.
    pub(super) fn is_an_authority(&self, tenant: &str, id: &ObjectId) -> bool {
        let mut all = self.settings.authorities.iter();
        all.any(|one| one.key == *id && one.tenant == tenant)
    }

    /// The authority that certifies for this client: the only one that may, or
    /// the one that `is_it` finds among them.
    fn authority_for(
        &self,
        call: &Call<'_>,
        is_it: impl Fn(&Authority) -> bool,
    ) -> Result<&Authority, Refusal> {
        let theirs = |one: &&Authority| {
            one.tenant == call.tenant && one.clients.iter().any(|name| name == call.client)
        };
        let all = self.settings.authorities.iter().filter(theirs);
        let mut all = all.filter(|one| is_it(one));
        match (all.next(), all.next()) {
            (Some(one), None) => Ok(one),
            (None, _) => Err(denied(
                "no such authority of this server certifies for the client",
            )),
            _ => Err(wrong(
                "several authorities certify for the client: say which with the X.509 \
                 Certificate Issuer",
            )),
        }
    }

    /// A public key of the server that a client asks to certify, and the key
    /// itself.
    fn public_key_object(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
    ) -> Result<(OfTheServer, PKey<Public>), Refusal> {
        let object = self.look(call, id)?.object;
        if object.object_type != ObjectType::PublicKey {
            let why = "a certificate is of a public key";
            return Err(refusal(ResultReason::InvalidObjectType, why));
        }
        in_good_state(&object, call)?;
        let spki = object.public.as_deref().and_then(material::public_key_of);
        let key = spki.and_then(|spki| x509::public_key(&spki).ok());
        let key = key.ok_or_else(|| wrong("this server does not read that public key"))?;
        authority::strong(&key).map_err(wrong)?;
        // It is going to have one link more.
        few(object.attributes.len() + 1, &self.settings)?;
        room(&object.attributes, &self.settings)?;
        let kept = attributes::read_all(&object)?;
        let private = linked_id(&kept, LinkType::PrivateKeyLink);
        // Whoever stole the private key would be who the certificate says.
        if let Some(Ok(private)) = private.as_ref().map(|id| self.look(call, id)) {
            in_good_state(&private.object, call)?;
        }
        Ok((
            OfTheServer {
                id: id.clone(),
                private,
            },
            key,
        ))
    }

    /// The public key a link of an object names, if the client still has it and it is
    /// this one.
    fn linked_public_key(
        &self,
        call: &Call<'_>,
        kept: &[Given],
        key: &PKey<Public>,
    ) -> Result<Option<ObjectId>, Refusal> {
        let Some(public) = linked_id(kept, LinkType::PublicKeyLink) else {
            return Ok(None);
        };
        match self.public_key_object(call, &public) {
            Ok((public, own)) => Ok(own.public_eq(key).then_some(public.id)),
            // It is no longer there, or the link is to something else.
            Err(refused)
                if matches!(
                    refused.reason,
                    ResultReason::ObjectNotFound | ResultReason::InvalidObjectType
                ) =>
            {
                Ok(None)
            }
            Err(refused) => Err(refused),
        }
    }

    /// A certificate request that is an object: what it asks for, and its public key
    /// if that is one too.
    fn kept_request(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
    ) -> Result<(Said, Option<ObjectId>), Refusal> {
        let object = self.look(call, id)?.object;
        let shell = object.public.as_deref().and_then(material::opened);
        let Some(ManagedObject::CertificateRequest(request)) = shell else {
            let why = "what is certified is a public key or a certificate request";
            return Err(refusal(ResultReason::InvalidObjectType, why));
        };
        in_good_state(&object, call)?;
        let kind = request.certificate_request_type;
        let said = given_request(Some(kind), Some(&request.certificate_request_value))?;
        let said = said.ok_or_else(|| wrong("there is nothing to certify"))?;
        let kept = attributes::read_all(&object)?;
        let public = self.linked_public_key(call, &kept, &said.key)?;
        Ok((said, public))
    }

    /// Whether the client has the private key of `key`, with no request that it
    /// signed: the one its object is linked to is in the backend, and is the
    /// client's. A link is the word of a client, so it is the backend that says
    /// which public key that one has.
    fn is_theirs(
        &self,
        call: &Call<'_>,
        public: &OfTheServer,
        key: &PKey<Public>,
    ) -> Result<(), Refusal> {
        let unproven = || {
            denied(
                "nothing proves that the client has the private key: give a certificate request, \
                 which it signs",
            )
        };
        let id = public.private.as_ref().ok_or_else(unproven)?;
        let object = self.look(call, id).map_err(|_| unproven())?.object;
        let (label, reference) = key_of(&object).map_err(|_| unproven())?;
        let deadline = Instant::now() + self.settings.call_timeout;
        let asker = journal::Asked::of(call);
        let context = asker.context(deadline);
        let facts = self.gate.call(deadline, |backend| {
            backend.describe_key(&context, &label, &reference)
        });
        let facts = facts.map_err(|error| {
            self.heard(call.tenant, id, &error);
            backend_refusal(&error, false)
        })?;
        let own = facts.public_key.and_then(|key| x509::public_key(&key).ok());
        match own.is_some_and(|own| own.public_eq(key)) {
            true => Ok(()),
            false => Err(unproven()),
        }
    }

    /// Refuses a key that somebody who has it revoked as compromised, itself or in a certificate
    /// that this server signed: no copy of the certificate and no new request makes it good again.
    ///
    /// The word of who only registered its public key, or a certificate of it, does not count:
    /// anybody could end the certificates of another.
    fn is_not_compromised(&self, call: &Call<'_>, key: &PKey<Public>) -> Result<(), Refusal> {
        let hash = material::public_key_hash(key).ok_or_else(|| wrong("the key is not read"))?;
        let mark = attributes::of_public_key(&hash);
        let compromised = Some(&[State::Compromised, State::DestroyedCompromised][..]);
        let is_there = |object_type, marks: &[&Given], owner: Option<&str>| {
            self.is_there(call, object_type, marks, compromised, owner)
        };
        let mut bad = is_there(ObjectType::PrivateKey, &[&mark], None)?;
        bad = bad
            || is_there(
                ObjectType::Certificate,
                &[&attributes::signed_key(&hash)],
                None,
            )?;
        if !bad {
            for owner in self.who_has_the_private_half(call, &mark)? {
                bad = bad || is_there(ObjectType::PublicKey, &[&mark], Some(&owner))?;
            }
        }
        match bad {
            false => Ok(()),
            true => Err(denied(
                "the key was revoked as compromised: it gets no certificate",
            )),
        }
    }

    /// Whether this server signed the certificate and it was revoked here, whoever has it.
    pub(super) fn was_revoked_here(&self, call: &Call<'_>, der: &[u8]) -> Result<bool, Refusal> {
        let Some(mark) = material::signed_here(der) else {
            return Ok(false);
        };
        let found = self.found_by(call, ObjectType::Certificate, &mark)?;
        let mut all = found.iter().map(attributes::read_all);
        all.try_fold(
            false,
            |bad, kept| Ok(bad || attributes::was_revoked(&kept?)),
        )
    }

    /// The attributes of the object of a certificate.
    fn of_the_object(&self, asked: &[Given], said: &Said) -> Result<Wanted, Refusal> {
        no_links(
            asked,
            &[
                LinkType::PublicKeyLink,
                LinkType::ReplacedObjectLink,
                LinkType::ReplacementObjectLink,
            ],
        )?;
        let wanted = wanted(asked, &self.settings)?;
        key_block::not_said(&wanted.given)?;
        // The two that say what its key is, which the server sets.
        let key = material::said_by_key(&said.key);
        let same = |given: &Given| {
            let mut own = key.iter().filter(|own| own.tag() == given.tag());
            own.all(|own| own == given)
        };
        match wanted.given.iter().all(same) {
            true => Ok(wanted),
            false => Err(wrong(
                "the attributes say another key than the one that is certified",
            )),
        }
    }

    fn certifies(&self, call: &Call<'_>, request: &CertifyRequest) -> Result<Ready<'_>, Refusal> {
        if request.protection_storage_masks.is_some() {
            return Err(no_masks());
        }
        let attributes = request.attributes.as_deref().unwrap_or_default();
        few(attributes.len(), &self.settings)?;
        let taken = Taken::from(attributes)?;
        // First, so that who may not certify makes the server read nothing.
        let issuer = taken.issuer.as_ref();
        let authority = self.authority_for(call, |one| {
            issuer.is_none_or(|issuer| one.certificate.subject == *issuer)
        })?;
        let value = request.certificate_request_value.as_ref();
        let asked = given_request(request.certificate_request_type, value)?;
        // "If omitted and Certificate Request is not present, then the ID
        // Placeholder value is used."
        let target = match (&request.unique_identifier, &asked) {
            (None, Some(_)) => None,
            (id, _) => Some(named(call, id.clone())?),
        };
        let is_a_request = |id: &ObjectId| -> Result<bool, Refusal> {
            let object = self.look(call, id)?.object;
            Ok(object.object_type == ObjectType::CertificateRequest)
        };
        let mut request = None;
        let (asked, public) = match target {
            Some(id) if is_a_request(&id)? => {
                if asked.is_some() {
                    let why = "there are two certificate requests: an object and a value";
                    return Err(wrong(why));
                }
                let (said, public) = self.kept_request(call, &id)?;
                request = Some(id);
                let public = public.map(|id| self.public_key_object(call, &id));
                (Some(said), public.transpose()?)
            }
            Some(id) => (asked, Some(self.public_key_object(call, &id)?)),
            None => (asked, None),
        };
        let (said, public) = match (asked, public) {
            (Some(said), None) => (said, None),
            (Some(said), Some((public, key))) => {
                if !said.key.public_eq(&key) {
                    let why = "the certificate request is of another key than the public key";
                    return Err(bad_request(why));
                }
                (said, Some(public.id))
            }
            (None, Some((public, key))) => {
                if !taken.is_x509 {
                    // "Then the Certificate Type SHALL be specified."
                    let why = "without a certificate request, the attributes say the Certificate \
                               Type";
                    return Err(wrong(why));
                }
                self.is_theirs(call, &public, &key)?;
                let said = Said {
                    key,
                    names: taken.names.unwrap_or_default(),
                    key_usage: None,
                    extended_key_usage: None,
                };
                (said, Some(public.id))
            }
            (None, None) => return Err(wrong("there is nothing to certify")),
        };
        self.is_not_compromised(call, &said.key)?;
        let uses = allowed(authority, &said)?;
        let wanted = self.of_the_object(&taken.rest, &said)?;
        self.names_free(call, &wanted.given)?;
        let now = attributes::now();
        Ok(Ready {
            lasts: lasts(&wanted.given, authority, now)?,
            authority,
            said,
            uses,
            wanted,
            now,
            id: new_id()?,
            public,
            request,
        })
    }

    /// *Certify*.
    pub(super) fn certify(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let ready = CertifyRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| self.certifies(call, &request));
        let ready = ready.and_then(|ready| self.fits(call, ready));
        let (ready, payload) = match ready {
            Ok(ready) => ready,
            Err(refused) => return self.refuse(call, of_the_table(refused)),
        };
        self.issue(call, &ready, |_| Ok(()), None)
            .map_err(of_the_table)?;
        // "The server SHALL copy the Unique Identifier of the generated
        // certificate returned by this operation into the ID Placeholder."
        *call.placeholder = Some(ready.id.0);
        Ok(payload)
    }

    /// The answer of a request, asked before anything changes (decision 0013,
    /// point 8).
    fn fits<'a>(
        &self,
        call: &Call<'_>,
        ready: Ready<'a>,
    ) -> Result<(Ready<'a>, Vec<Ttlv>), Refusal> {
        let payload = vec![identifier(&ready.id, call.version)?];
        match call.fits(&payload) {
            true => Ok((ready, payload)),
            false => Err(too_large()),
        }
    }

    fn re_certifies(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        request: &ReCertifyRequest,
    ) -> Result<(Old, Ready<'_>), Refusal> {
        if request.protection_storage_masks.is_some() {
            return Err(no_masks());
        }
        let attributes = request.attributes.as_deref().unwrap_or_default();
        few(attributes.len(), &self.settings)?;
        let taken = Taken::from(attributes)?;
        let (old, kept) = self.old(call, id.clone(), ObjectType::Certificate)?;
        // An expired one is renewed, and one that was revoked is not.
        if attributes::was_revoked(&kept) {
            return Err(denied("a certificate that was revoked is not renewed"));
        }
        let unread = || catalogue_refusal("the catalogue does not have the form of this object");
        let shell = self.look(call, id)?.object.public.ok_or_else(unread)?;
        let Some(ManagedObject::Certificate(before)) = material::opened(&shell) else {
            return Err(unread());
        };
        let before = before.certificate_value;
        // This object may be a copy of it.
        if self.was_revoked_here(call, &before)? {
            return Err(denied("a certificate that was revoked is not renewed"));
        }
        let signed = X509::from_der(&before).map_err(|_| unread())?;
        let issuer = taken.issuer.as_ref();
        let authority = self.authority_for(call, |one| {
            let key = one.certificate.x509().and_then(|own| own.public_key().ok());
            let signed = key.is_some_and(|key| signed.verify(&key).unwrap_or(false));
            let _ = ErrorStack::get();
            signed && issuer.is_none_or(|issuer| one.certificate.subject == *issuer)
        })?;
        let der = before;
        let before = x509::certificate(&der).map_err(denied)?;
        let value = request.certificate_request_value.as_ref();
        let given = given_request(request.certificate_request_type, value)?;
        let kept_request = match request.certificate_request_unique_identifier.clone() {
            None => None,
            Some(_) if given.is_some() => {
                let why = "there are two certificate requests: an object and a value";
                return Err(wrong(why));
            }
            Some(id) => Some(named(call, Some(id))?),
        };
        let asked = match &kept_request {
            Some(id) => Some(self.kept_request(call, id)?.0),
            None => given,
        };
        let said = match asked {
            Some(said) if said.key.public_eq(&before.key) => said,
            Some(_) => {
                let why = "a certificate is renewed for the same key, and the certificate request \
                           is of another: ask for a Certify";
                return Err(bad_request(why));
            }
            None if taken.names.is_some() => {
                let why = "without a certificate request, the names are those the certificate has";
                return Err(wrong(why));
            }
            None => {
                // A certificate is public, and proves nothing of who shows it: with no request,
                // the proof is that of a Certify, and of one that this server signed.
                let is_ours = material::signed_here(&der).is_some_and(|mark| kept.contains(&mark));
                let public = linked_id(&kept, LinkType::PublicKeyLink).filter(|_| is_ours);
                let public = public.ok_or_else(|| {
                    denied(
                        "nothing proves that the client has the private key of the certificate: \
                         give a certificate request, which it signs",
                    )
                })?;
                let (public, own) = self.public_key_object(call, &public)?;
                if !own.public_eq(&before.key) {
                    return Err(denied("the certificate is linked to another public key"));
                }
                self.is_theirs(call, &public, &own)?;
                before
            }
        };
        self.is_not_compromised(call, &said.key)?;
        // The key, if it is an object that the client still has.
        let public = self.linked_public_key(call, &kept, &said.key)?;
        let uses = allowed(authority, &said)?;
        let now = attributes::now();
        let asked = joined(&old, &taken.rest, now, request.offset)?;
        let mut wanted = self.of_the_object(&asked, &said)?;
        self.names_free(call, &new_names(&old, &wanted))?;
        let lasts = lasts(&wanted.given, authority, now)?;
        replaces(&mut wanted, &old, now)?;
        let ready = Ready {
            authority,
            said,
            uses,
            wanted,
            lasts,
            now,
            id: new_id()?,
            public,
            request: kept_request,
        };
        Ok((old, ready))
    }

    /// *Re-certify*.
    pub(super) fn re_certify(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = ReCertifyRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|mut request| Ok((named(call, request.unique_identifier.take())?, request)));
        let (id, request) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let ready = self.re_certifies(call, &id, &request);
        let ready = ready.and_then(|(old, ready)| Ok((old, self.fits(call, ready)?)));
        let (old, (ready, payload)) = match ready {
            Ok(ready) => ready,
            Err(refused) => return self.answer(call, &id, Err(of_the_table(refused))),
        };
        self.issue(
            call,
            &ready,
            |tx| replace(tx, call, &[(&old, &ready.id)]),
            Some(&id),
        )
        .map_err(of_the_table)?;
        *call.placeholder = Some(ready.id.0);
        Ok(payload)
    }

    /// Has the authority sign, and keeps the certificate, with what changes
    /// `beside` it. `replaced` is the certificate it takes the place of.
    fn issue(
        &self,
        call: &Call<'_>,
        ready: &Ready<'_>,
        beside: impl Fn(&mut dyn Transaction) -> Result<(), StoreError>,
        replaced: Option<&ObjectId>,
    ) -> Result<(), Refusal> {
        let made = self.signed(call, ready);
        let (der, serial) = match made {
            Ok(made) => made,
            Err(refused) => return self.answer(call, &ready.id, Err(refused)),
        };
        let of_its_key = material::public_key_hash(&ready.said.key);
        let marks = [
            material::signed_here(&der),
            of_its_key.map(|hash| attributes::signed_key(&hash)),
        ];
        let marks = marks.into_iter().flatten();
        let kept = ManagedObject::Certificate(X509Object::new(CertificateType::X509, der));
        let object = material::brought(&kept).map(|brought| {
            let mut made = brought.said;
            // Of this object, and of no other that has the same certificate.
            made.extend(marks);
            made.extend(
                (ready.public.as_ref()).map(|public| link(LinkType::PublicKeyLink, public)),
            );
            // KMIP 3.0, section 4.35.2: it "SHALL have" it. 2.1 has no such link, and
            // is not told of it.
            made.extend(ready.request.as_ref().map(|request| {
                Given::CertificateRequestLink(Identifier::Reference(request.0.clone()))
            }));
            let body = Body {
                object_type: ObjectType::Certificate,
                key: None,
                class: None,
                format: None,
                shell: Some(brought.shell),
            };
            self.new_object(call, &ready.id, ready.now, &ready.wanted, true, made, body)
        });
        let object = match object {
            Ok(object) => object,
            Err(refused) => return self.answer(call, &ready.id, Err(refused)),
        };
        let said = format!(
            "success: the authority {:?} signed the serial number {serial}",
            ready.authority.name
        );
        self.keep(call, &object, said, |tx| {
            beside(tx)?;
            if let Some(public) = &ready.public {
                certified(tx, call, public, &ready.id, replaced)?;
            }
            match &ready.request {
                Some(request) => certified_request(tx, call, request),
                None => Ok(()),
            }
        })
    }

    /// The certificate in DER and its serial number, once the authority signed it
    /// and OpenSSL found that it did.
    fn signed(&self, call: &Call<'_>, ready: &Ready<'_>) -> Result<(Vec<u8>, String), Refusal> {
        let authority = ready.authority;
        let said = &ready.said;
        let refused = |why: &str| not_ready(call, authority, why);
        let object = self.transact(|tx| tx.object(&authority.tenant, &authority.key));
        let object = object.map_err(|error| refused(&format!("the catalogue: {error}")))?;
        let object = object.ok_or_else(|| refused("no object has the identifier of its key"))?;
        let object = object.object;
        let (kept, _) = usable(call, &object, Use::Certify).map_err(|why| refused(&why.message))?;
        if first!(kept, Extractable) != Some(false) {
            return Err(refused(
                "its key may leave the backend, and whoever gets it is the authority: set its \
                 Extractable to false",
            ));
        }
        if first!(kept, UsageLimits).is_some() {
            // shortcut: they are taken by who sees the key, and the client that
            // certifies does not; when somebody asks to count them.
            return Err(refused(
                "its key has Usage Limits, which are not counted here",
            ));
        }
        let (label, key) = key_of(&object).map_err(|why| refused(&why.message))?;
        let how = authority.certificate.signs();
        let (parameters, signed_with) = how.ok_or_else(|| refused("its key does not sign"))?;
        attributes::made_for(&kept, &parameters).map_err(|why| refused(&why.message))?;

        let failed = |_| catalogue_refusal("the server failed");
        let mut serial = [0; 16];
        openssl::rand::rand_bytes(&mut serial).map_err(failed)?;
        let to_be_signed = x509::to_be_signed(&x509::New {
            serial,
            signed_with,
            issuer: &authority.certificate.subject,
            issuer_key_id: authority.certificate.key_id.as_deref(),
            from: ready.lasts.0,
            to: ready.lasts.1,
            names: &said.names,
            key: &said.key,
            key_usage: ready.uses.0,
            extended_key_usage: &ready.uses.1,
        })
        .map_err(failed)?;

        let asker = journal::Asked::of(call);
        // The intention: what cannot be written is not signed.
        self.audit_line(call.tenant, &asker.line(&ready.id, None))?;
        let deadline = Instant::now() + self.settings.call_timeout;
        let context = asker.context(deadline);
        let request = Sign::new(&parameters, ToSign::Data(&to_be_signed));
        let signature = self.gate.call(deadline, |backend| {
            backend.sign(&context, &label, &key, &request)
        });
        let signature = signature.map_err(|error| {
            self.heard(&authority.tenant, &authority.key, &error);
            refused(&format!("the backend: {error}"));
            backend_refusal(&error, false)
        })?;
        let signature = signature
            .signature
            .ok_or_else(|| refused("no signature came"))?;
        let der = x509::signed(&to_be_signed, signed_with, &signature);
        let good = verified(&authority.certificate, &der, ready.lasts.0);
        let _ = ErrorStack::get();
        match good {
            Ok(serial) => Ok((der, serial)),
            Err(why) => Err(refused(&format!(
                "what its key signed is not a certificate of the one in certificate_file: {why}"
            ))),
        }
    }
}

/// Whether OpenSSL finds a new certificate good at `when`, with the authority as
/// all it trusts; and its serial number.
fn verified(authority: &Certificate, der: &[u8], when: i64) -> Result<String, String> {
    let text = |error: ErrorStack| error.to_string();
    let new = X509::from_der(der).map_err(text)?;
    let mut store = X509StoreBuilder::new().map_err(text)?;
    let own = authority.x509().ok_or("its certificate cannot be read")?;
    store.add_cert(own).map_err(text)?;
    // That of the authority may be signed by another, that is not here.
    let mut how = X509VerifyParam::new().map_err(text)?;
    how.set_flags(X509VerifyFlags::PARTIAL_CHAIN)
        .map_err(text)?;
    how.set_time(when);
    store.set_param(&how).map_err(text)?;
    let store = store.build();
    let mut context = X509StoreContext::new().map_err(text)?;
    let none = Stack::new().map_err(text)?;
    let why = context.init(&store, &new, &none, |context| {
        context.verify_cert()?;
        Ok(context.error())
    });
    let why = why.map_err(text)?;
    if why != openssl::x509::X509VerifyResult::OK {
        return Err(why.error_string().to_owned());
    }
    let serial = new
        .serial_number()
        .to_bn()
        .and_then(|number| number.to_hex_str());
    serial.map(|serial| serial.to_lowercase()).map_err(text)
}

/// Writes in the object of a public key that it has a certificate more, in the
/// place of the one it replaces if there is one, and counts it (KMIP 3.0, section
/// 4.13.1). [`StoreError::NotFound`] if it is no longer a key that is certified.
fn certified(
    tx: &mut dyn Transaction,
    call: &Call<'_>,
    public: &ObjectId,
    certificate: &ObjectId,
    replaced: Option<&ObjectId>,
) -> Result<(), StoreError> {
    let stored = tx.object(call.tenant, public)?;
    let good = visible(call, stored.as_ref()).and_then(|object| in_good_state(object, call));
    let (Ok(()), Some(stored)) = (good, stored) else {
        return Err(StoreError::NotFound);
    };
    if tx.journal_open_on(call.tenant, public)?.is_some() {
        return Err(StoreError::Busy);
    }
    let mut object = stored.object;
    let invalid = |refused: Refusal| StoreError::Invalid(refused.message);
    if let Some(replaced) = replaced {
        let before = attributes::kept(&link(LinkType::CertificateLink, replaced));
        let before = before.map_err(invalid)?;
        object.attributes.retain(|row| *row != before);
    }
    let new = attributes::kept(&link(LinkType::CertificateLink, certificate));
    object.attributes.push(new.map_err(invalid)?);
    let changed = Given::LastChangeDate(attributes::now());
    attributes::set(&mut object.attributes, &changed).map_err(invalid)?;
    tx.replace_object(call.tenant, stored.version, &object)?;
    tx.count(
        call.tenant,
        &[(public.clone(), Tag::CertifyCounter.name(), 1)],
    )?;
    let line = journal::Asked::of(call).line(public, Some(super::outcome(None)));
    tx.audit(call.tenant, &[line])
}

/// Counts one certificate more of a certificate request (KMIP 3.0, section 4.13.1).
/// Nothing else of it changes.
fn certified_request(
    tx: &mut dyn Transaction,
    call: &Call<'_>,
    request: &ObjectId,
) -> Result<(), StoreError> {
    let stored = tx.object(call.tenant, request)?;
    let good = visible(call, stored.as_ref()).and_then(|object| in_good_state(object, call));
    good.map_err(|_| StoreError::NotFound)?;
    tx.count(
        call.tenant,
        &[(request.clone(), Tag::CertifyCounter.name(), 1)],
    )
}
