//! *Validate* (KMIP 2.0, section 6.1.51; 2.1, section 6.1.57; 3.0, section
//! 6.1.64): whether a chain of certificates is good (decision 0111).
//!
//! Nothing of it is secret, so the backend is not asked. OpenSSL looks at the
//! signatures, the dates and what each authority may sign, with the certificates
//! the operator trusts at the end. The server adds what it knows of those that
//! are its objects: one that was revoked is not good.
//!
//! No revocation list is read and no responder is asked: a certificate that was
//! revoked by its authority, and that nobody revoked here, is *Valid*.

use kmipkit::protocol::objects::{Certificate, ManagedObject};
use kmipkit::protocol::operations::{Payload, Raw, ValidateRequest, ValidateResponse};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{CertificateType, ObjectType, ResultReason, State, ValidityIndicator};
use kmipkit::ttlv::Ttlv;
use openssl::error::ErrorStack;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
use openssl::x509::{X509, X509Ref, X509StoreContext};

use super::operations::{invalid, named, refusal, too_large};
use super::{Core, attributes, catalogue_refusal, material};
use crate::door::Call;
use crate::store::ObjectId;

/// The most certificates of one request: a chain is of three or four.
const MOST: usize = 10;

/// NIST SP 800-57 Part 1 Rev. 5: 112 bits of strength, as OpenSSL counts them.
/// It leaves out SHA-1 and RSA of less than 2048 bits.
const STRENGTH: i32 = 2;

fn wrong(why: &str) -> Refusal {
    refusal(ResultReason::InvalidField, why)
}

/// The one of these that signed none of the others: the end of their chain.
fn last(all: &[X509]) -> Result<&X509, Refusal> {
    let signs = |one: &X509Ref, other: &X509Ref| {
        let (subject, issuer) = (one.subject_name().to_der(), other.issuer_name().to_der());
        matches!((subject, issuer), (Ok(subject), Ok(issuer)) if subject == issuer)
    };
    let mut ends = all.iter().enumerate().filter(|(at, one)| {
        let mut others = all.iter().enumerate();
        !others.any(|(other_at, other)| other_at != *at && signs(one, other))
    });
    match (ends.next(), ends.next()) {
        (Some((_, one)), None) => Ok(one),
        _ => Err(wrong("the certificates are not one chain")),
    }
}

/// What OpenSSL says of the chain at `when`.
fn looked_at(all: &[X509], trusted: &[Vec<u8>], when: i64) -> Result<ValidityIndicator, Refusal> {
    let last = last(all)?;
    let checked = || {
        let mut store = X509StoreBuilder::new()?;
        for one in trusted {
            store.add_cert(X509::from_der(one)?)?;
        }
        let mut how = X509VerifyParam::new()?;
        // One that is trusted ends the chain, whoever signed it.
        how.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
        how.set_time(when);
        how.set_auth_level(STRENGTH);
        store.set_param(&how)?;
        let store = store.build();
        let mut others = Stack::new()?;
        for one in all {
            others.push(one.clone())?;
        }
        let mut context = X509StoreContext::new()?;
        context.init(&store, last, &others, |context| {
            context.verify_cert()?;
            // What was given and is of no use is not of the chain.
            let used = |one: &X509| {
                let mut chain = context.chain().into_iter().flatten();
                chain.any(|used| used.to_der().ok() == one.to_der().ok())
            };
            let whole = all.iter().all(used);
            Ok::<_, ErrorStack>((context.error().as_raw(), whole))
        })
    };
    let checked = checked();
    let _ = ErrorStack::get();
    let (error, whole) = checked.map_err(|_| catalogue_refusal("the server failed"))?;
    Ok(match error {
        0 if whole => ValidityIndicator::Valid,
        // `X509_V_ERR_`: the chain does not get to one that is trusted, so nothing
        // is known of it: UNABLE_TO_GET_ISSUER_CERT, DEPTH_ZERO_SELF_SIGNED_CERT,
        // SELF_SIGNED_CERT_IN_CHAIN, UNABLE_TO_GET_ISSUER_CERT_LOCALLY and
        // UNABLE_TO_VERIFY_LEAF_SIGNATURE.
        2 | 18..=21 => ValidityIndicator::Unknown,
        _ => ValidityIndicator::Invalid,
    })
}

impl Core {
    /// The certificate of an object the client names, and whether it was revoked.
    fn kept_certificate(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
    ) -> Result<(Certificate, bool), Refusal> {
        let object = self.look(call, id)?.object;
        if object.object_type != ObjectType::Certificate {
            let why = "what is validated is a certificate";
            return Err(refusal(ResultReason::InvalidObjectType, why));
        }
        let state = attributes::state_of(&object, call.version, attributes::now())?;
        if matches!(
            state,
            Some(State::Destroyed | State::DestroyedCompromised) | None
        ) {
            return Err(wrong("the certificate is destroyed"));
        }
        let kept = attributes::read_all(&object)?;
        let revoked = attributes::was_revoked(&kept);
        match object.public.as_deref().and_then(material::opened) {
            Some(ManagedObject::Certificate(certificate)) => Ok((certificate, revoked)),
            _ => Err(catalogue_refusal(
                "the catalogue does not have the form of this object",
            )),
        }
    }

    fn validity(
        &self,
        call: &Call<'_>,
        request: &ValidateRequest,
        ids: &[ObjectId],
    ) -> Result<Vec<Ttlv>, Refusal> {
        let count = request.certificates.len() + ids.len();
        if !(1..=MOST).contains(&count) {
            return Err(wrong("a chain has from 1 to 10 certificates here"));
        }
        let mut all = request.certificates.clone();
        let mut revoked = false;
        for id in ids {
            let (certificate, was_revoked) = self.kept_certificate(call, id)?;
            revoked |= was_revoked;
            all.push(certificate);
        }
        let mut chain: Vec<X509> = Vec::new();
        let mut weak = false;
        for one in &request.certificates {
            // The one that this server signed and somebody revoked here, by its value too. A copy
            // that a client registered says nothing: it could be of another.
            revoked |= self.was_revoked_here(call, &one.certificate_value)?;
        }
        for one in &all {
            if one.certificate_type != CertificateType::X509 {
                let why = "this server validates X.509 certificates alone";
                return Err(refusal(ResultReason::FeatureNotSupported, why));
            }
            let read = X509::from_der(&one.certificate_value);
            let _ = ErrorStack::get();
            let read = read.map_err(|_| wrong("a Certificate Value is not one of X.509"))?;
            // Anybody signs with that key, and OpenSSL says nothing of it.
            weak |= read
                .public_key()
                .is_ok_and(|key| material::is_of_nobody(&key));
            // The same one, by its value and by its object.
            if !chain.contains(&read) {
                chain.push(read);
            }
        }
        let when = request.validity_date.unwrap_or_else(attributes::now);
        let found = looked_at(&chain, &self.settings.trusted, when)?;
        let response = ValidateResponse {
            validity_indicator: if revoked || weak {
                ValidityIndicator::Invalid.into()
            } else {
                found.into()
            },
            raw_ttlv: Raw::default(),
            raw_json: Raw::default(),
            raw_xml: Raw::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        let payload = response.encode(call.version);
        let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
        match call.fits(&payload) {
            true => Ok(payload),
            false => Err(too_large()),
        }
    }

    /// *Validate*.
    pub(super) fn validate(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = ValidateRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                let ids = request.unique_identifiers.iter();
                let ids = ids.map(|id| named(call, Some(id.clone())));
                let ids = ids.collect::<Result<Vec<_>, _>>()?;
                Ok((request, ids))
            });
        let (request, ids) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let found = self.validity(call, &request, &ids);
        // The line names one object: the first of them, if there is any.
        match ids.first() {
            Some(id) => self.answer(call, id, found),
            None => {
                use crate::door::Operations as _;
                self.audit(call, found.as_ref().err())?;
                found
            }
        }
    }
}
