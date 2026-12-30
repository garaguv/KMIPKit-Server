//! *Encapsulate* and *Decapsulate* (KMIP 3.0, sections 6.1.22 and 6.1.15): a
//! secret shared with the owner of a public key, by a key encapsulation
//! mechanism (decision 0080).
//!
//! The secret is a new key of the backend and never comes here. So each of the
//! two is a use of a key, with the rules of every use (the module `crypt`),
//! and a creation, with the steps of the journal. The line of the key in the
//! audit trail is written with the new object: a client is not told that it
//! failed of a secret that is there.

use std::cell::RefCell;

use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters};
use kmipkit::protocol::operations::{DecapsulateRequest, EncapsulateRequest, Payload};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, KemAlgorithm, KeyFormatType,
    ObjectType, Operation, RecommendedCurve, ResultReason, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_plugin::{
    CreateKey, Created, Decapsulate, Encapsulate, ErrorKind, KeyClass, KeyRef, KeySpec, ObjectId,
};

use super::crypt::{Part, Piece, Use, key_of};
use super::derive::hash_of_parts;
use super::journal::{self, Making};
use super::material::ml_kem::{SECRET_BYTES, Set};
use super::operations::{
    Body, Wanted, activated, first, identifier, invalid, made_here, made_now, named, new_id,
    no_dates, refusal, too_large, wanted, ways,
};
use super::{Core, attributes, key_block, material, outcome};
use crate::door::Call;
use crate::store::{AuditLine, JournalKind};

/// How a key shares a secret: there is one mechanism for each kind of key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Mechanism {
    algorithm: KemAlgorithm,
    /// How long the secret is.
    pub(super) secret_bytes: usize,
    /// How long is what gives it to the other party.
    data_bytes: usize,
}

impl Mechanism {
    /// That of the key with these attributes.
    pub(super) fn of(kept: &[Given]) -> Result<Mechanism, Refusal> {
        let algorithm = first!(kept, CryptographicAlgorithm).and_then(|known| known.known());
        let (algorithm, secret_bytes, data_bytes) = match algorithm {
            // NIST SP 800-56B Rev. 2, section 7.2.1: both are as long as the
            // modulus.
            Some(CryptographicAlgorithm::Rsa) => {
                let bits = first!(kept, CryptographicLength).unwrap_or(0);
                let bytes = usize::try_from(bits).unwrap_or(0).div_ceil(8);
                (KemAlgorithm::Rsasve, bytes, bytes)
            }
            // RFC 9180, section 7.1: Nsecret and Nenc.
            Some(CryptographicAlgorithm::Ec) => {
                let curve = first!(kept, CryptographicDomainParameters)
                    .and_then(|domain| domain.recommended_curve)
                    .and_then(|curve| curve.known());
                match curve {
                    Some(RecommendedCurve::P256) => (KemAlgorithm::Dhkem, 32, 65),
                    Some(RecommendedCurve::P384) => (KemAlgorithm::Dhkem, 48, 97),
                    Some(RecommendedCurve::P521) => (KemAlgorithm::Dhkem, 64, 133),
                    _ => return Err(no_mechanism()),
                }
            }
            // FIPS 203, table 3.
            _ => match Set::named(first!(kept, CryptographicAlgorithm)) {
                Some(set) => (KemAlgorithm::Mlkem, SECRET_BYTES, set.data_bytes),
                None => return Err(no_mechanism()),
            },
        };
        Ok(Mechanism {
            algorithm,
            secret_bytes,
            data_bytes,
        })
    }

    fn secret_bits(&self) -> u32 {
        u32::try_from(self.secret_bytes * 8).unwrap_or(u32::MAX)
    }

    /// The parameters for the backend, if what a request says, or else the
    /// key, is this mechanism. What would let a client know the secret or
    /// choose it is refused, and what is not of a mechanism too: nothing is
    /// passed over.
    fn settled(
        &self,
        said: Option<&CryptographicParameters>,
        kept: &[Given],
    ) -> Result<CryptographicParameters, Refusal> {
        let of_the_key = first!(kept, CryptographicParameters);
        for parameters in [said, of_the_key.as_ref()].into_iter().flatten() {
            let named = parameters.kem_algorithm;
            if named.is_some_and(|named| named != self.algorithm) {
                let why = "the KEM Algorithm is not one of this key";
                return Err(refusal(ResultReason::BadCryptographicParameters, why));
            }
        }
        if let Some(said) = said {
            let mut rest = said.clone();
            rest.kem_algorithm = None;
            for flag in [
                &mut rest.deterministic,
                &mut rest.internal,
                &mut rest.external_mu,
            ] {
                *flag = flag.filter(|asked| *asked);
            }
            let named = rest.cryptographic_algorithm.take().map(material::of_a_key);
            let key = first!(kept, CryptographicAlgorithm);
            if rest != CryptographicParameters::default() || named.is_some_and(|_| named != key) {
                let why = "this server encapsulates with a KEM Algorithm and no other parameter: \
                           the secret is random, and neither chosen nor repeated";
                return Err(refusal(
                    ResultReason::UnsupportedCryptographicParameters,
                    why,
                ));
            }
        }
        Ok(CryptographicParameters::new().kem_algorithm(self.algorithm))
    }
}

fn no_mechanism() -> Refusal {
    let why = "this server shares a secret with a key of RSA, of EC on P-256, P-384 or P-521, or \
               of ML-KEM";
    refusal(ResultReason::UnsupportedCryptographicParameters, why)
}

/// What a request asks. It has no `Debug`: it holds the data.
struct Asked {
    id: ObjectId,
    parameters: Option<CryptographicParameters>,
    /// Of a *Decapsulate*.
    data: Option<Vec<u8>>,
    secret: Wanted,
}

/// The key that is used.
enum Key {
    /// A DER *SubjectPublicKeyInfo*, to encapsulate.
    Public(Vec<u8>),
    /// Its label and its reference, to decapsulate.
    Kept(ObjectId, KeyRef),
}

impl Core {
    /// *Encapsulate*.
    pub(super) fn encapsulate(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = self.kem_asked(call, || {
            let request = EncapsulateRequest::decode(&call.item.payload, call.version);
            let request = request.map_err(invalid)?;
            let attributes = request.attributes.unwrap_or_default();
            Ok(Asked {
                id: named(call, Some(request.unique_identifier))?,
                parameters: request.cryptographic_parameters,
                data: None,
                secret: wanted(&attributes, &self.settings)?,
            })
        });
        self.share(call, Use::Encapsulate, read)
    }

    /// *Decapsulate*.
    pub(super) fn decapsulate(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = self.kem_asked(call, || {
            let request = DecapsulateRequest::decode(&call.item.payload, call.version);
            let request = request.map_err(invalid)?;
            let attributes = request.attributes.unwrap_or_default();
            Ok(Asked {
                id: named(call, Some(request.unique_identifier))?,
                parameters: request.cryptographic_parameters,
                // What gives the secret is not one: whoever sends it has it.
                data: Some(request.data.to_vec()),
                secret: wanted(&attributes, &self.settings)?,
            })
        });
        self.share(call, Use::Decapsulate, read)
    }

    fn kem_asked(
        &self,
        call: &Call<'_>,
        read: impl FnOnce() -> Result<Asked, Refusal>,
    ) -> Result<Asked, Refusal> {
        if !Operation::Encapsulate.is_defined_in(call.version) {
            let why = format!("{} is of KMIP 3.0", call.item.operation);
            return Err(refusal(ResultReason::OperationNotSupported, why));
        }
        let mut asked = read()?;
        let given = &asked.secret.given;
        if first!(given, CryptographicAlgorithm).is_some()
            || first!(given, CryptographicDomainParameters).is_some()
        {
            let why = "a shared secret is a Secret Data, which has no Cryptographic Algorithm \
                       and no Cryptographic Domain Parameters";
            return Err(refusal(ResultReason::InvalidAttribute, why));
        }
        key_block::not_said(given)?;
        made_here(&mut asked.secret)?;
        if asked.secret.dated && self.keeps_state() {
            return Err(no_dates());
        }
        self.names_free(call, &asked.secret.given)?;
        Ok(asked)
    }

    fn share(
        &self,
        call: &mut Call<'_>,
        what: Use,
        read: Result<Asked, Refusal>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let asked = match read {
            Ok(asked) => asked,
            Err(refused) => return self.refuse(call, refused),
        };
        let piece = Piece {
            id: &asked.id,
            what,
            part: &Part::Whole,
            // Of an Encapsulate, `may_use` counts the bytes of the secret.
            bytes: 0,
        };
        let (ready, special) = self.may_use(call, piece, |object, kept| {
            let mechanism = Mechanism::of(kept)?;
            let parameters = mechanism.settled(asked.parameters.as_ref(), kept)?;
            attributes::made_for(kept, &parameters)?;
            self.pair_is_for(call.tenant, kept, &parameters)?;
            // The secret has no algorithm: it is as safe as the key that shares it.
            let of_the_key = kept.iter().filter(|one| one.tag() != Tag::QuantumSafe);
            attributes::quantum_safe(asked.secret.given.iter().chain(of_the_key))?;
            let length = first!(asked.secret.given, CryptographicLength);
            let bits = mechanism.secret_bits();
            if length.is_some_and(|asked| u32::try_from(asked) != Ok(bits)) {
                let why = format!("the secret this key shares has {bits} bits");
                return Err(refusal(ResultReason::InvalidAttributeValue, why));
            }
            let key = match what {
                Use::Encapsulate => {
                    let shell = object.public.as_deref();
                    let key = shell.and_then(material::public_key_of);
                    Key::Public(key.ok_or_else(no_mechanism)?)
                }
                _ => {
                    let (label, key) = key_of(object)?;
                    Key::Kept(label, key)
                }
            };
            // Asked before anything changes (decision 0013, point 8).
            let id = new_id()?;
            let data = vec![0; mechanism.data_bytes];
            if !call.fits(&answer(&id, call, what, data)?) {
                return Err(too_large());
            }
            let mark = attributes::public_key_mark(kept).and_then(attributes::hash_of);
            Ok((mechanism, parameters, key, id, mark.map(str::to_owned)))
        })?;
        let (mechanism, parameters, key, id, mark) = ready;

        let said = |refused: Option<&Refusal>| {
            let state = special.map(|state| format!(" ({state:?} key)"));
            outcome(refused) + &state.unwrap_or_default()
        };
        let of_the_key = AuditLine {
            request: call.request,
            client: Some(call.client.to_owned()),
            user: call.user.map(str::to_owned),
            door: Some(call.door.text().to_owned()),
            operation: call.item.operation.to_string(),
            object: Some(asked.id.clone()),
            outcome: Some(said(None)),
        };
        // What it is used for, if the client does not say, is the one use of a
        // shared secret.
        let usage = first!(asked.secret.given, CryptographicUsageMask);
        let spec = KeySpec::new(KeyClass::SecretData, None, mechanism.secret_bits());
        let mut secret = CreateKey::new(
            id.clone(),
            spec.clone(),
            usage.unwrap_or(CryptographicUsageMask::DERIVE_KEY),
            asked.secret.extractable,
        );
        secret.parameters = ways(&asked.secret.given, &spec, call.version);
        let data = RefCell::new(Vec::new());
        // The same data gives the same secret again, to either party: two objects, and one base for
        // what is derived.
        let made_of = |made: &[u8]| {
            let sent = asked.data.as_deref().unwrap_or(made);
            let of = |mark: &String| hash_of_parts(&[b"share", mark.as_bytes(), sent]);
            mark.as_ref().map(of)
        };
        let made = self.journal_create(
            &journal::Asked::of(call),
            &Making {
                id: &id,
                label: None,
                kind: JournalKind::Create,
                // It is of the mechanism, and not of the client.
                spec: None,
                told: activated(asked.secret.active),
            },
            |backend, context| match &key {
                Key::Public(key) => {
                    let request = Encapsulate::new(secret, &parameters, key);
                    let made = backend.encapsulate(context, &request)?;
                    data.replace(made.data);
                    Ok(made.secret)
                }
                Key::Kept(label, key) => {
                    let sent = asked.data.as_deref().unwrap_or_default();
                    let request = Decapsulate::new(secret, &parameters, sent);
                    let made = backend.decapsulate(context, label, key, &request);
                    // The rest of the request was settled here, so it is of the
                    // data: one answer for whatever is wrong with it.
                    made.map_err(|mut error| {
                        if error.kind == ErrorKind::BadParameters {
                            error.kind = ErrorKind::CryptoFailure;
                        }
                        error
                    })
                }
            },
            |created| {
                if what == Use::Encapsulate && data.borrow().len() != mechanism.data_bytes {
                    return Err("it encapsulated and gave data of another length");
                }
                if created.facts.spec != spec {
                    return Err("it made another secret than the one asked for");
                }
                let usage = usage.is_none();
                let of = made_of(&data.borrow()).map(|of| attributes::of_what(&of));
                self.shared(call, &id, &asked.secret, created, (what, of), usage)
            },
            |tx| tx.audit(call.tenant, std::slice::from_ref(&of_the_key)),
        );
        if let Err(refused) = made {
            let said = said(Some(&refused));
            return self.answer_said(call, &asked.id, said, None, Err(refused));
        }
        let payload = answer(&id, call, what, data.into_inner())?;
        *call.placeholder = Some(id.0);
        Ok(payload)
    }

    /// The object of a shared secret.
    fn shared(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        wanted: &Wanted,
        created: &Created,
        (what, of): (Use, Option<Given>),
        default_usage: bool,
    ) -> Result<Vec<crate::store::Object>, &'static str> {
        let (facts, now) = (&created.facts, attributes::now());
        let length = i32::try_from(facts.spec.length_bits).unwrap_or(0);
        let mut made = vec![
            Given::CryptographicLength(length),
            Given::KeyFormatType(KeyFormatType::Raw.into()),
        ];
        if default_usage {
            made.push(Given::CryptographicUsageMask(
                CryptographicUsageMask::DERIVE_KEY,
            ));
        }
        made.extend(made_now(now).into_iter().filter(|made| {
            // What is recovered came of the generator of the other party.
            what == Use::Encapsulate || !matches!(made, Given::RandomNumberGenerator(_))
        }));
        made.extend(of);
        made.extend(facts.digests.iter().cloned().map(Given::Digest));
        let body = Body {
            object_type: ObjectType::SecretData,
            key: Some(created.key.clone()),
            class: Some(KeyClass::SecretData),
            format: Some(KeyFormatType::Raw.into()),
            shell: Some(material::shell_of_a_new_secret().ok_or("the secret cannot be written")?),
        };
        let leaves = facts.extractable;
        Ok(vec![
            self.new_object(call, id, now, wanted, leaves, made, body),
        ])
    }
}

/// The answer to the client: the new secret and, of an *Encapsulate*, what
/// gives it to the other party.
fn answer(id: &ObjectId, call: &Call<'_>, what: Use, data: Vec<u8>) -> Result<Vec<Ttlv>, Refusal> {
    let mut payload = vec![identifier(id, call.version)?];
    if what == Use::Encapsulate {
        payload.push(Ttlv::new(Tag::Data, Value::ByteString(data)));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use kmipkit::spec::HashingAlgorithm;

    use super::*;

    fn key(algorithm: CryptographicAlgorithm, bits: i32) -> Vec<Given> {
        vec![
            Given::CryptographicAlgorithm(algorithm.into()),
            Given::CryptographicLength(bits),
        ]
    }

    #[test]
    fn each_key_has_its_mechanism_and_the_sizes_of_its_standard() {
        let on = |curve| {
            let mut kept = key(CryptographicAlgorithm::Ec, 1);
            kept.push(material::on_curve(curve));
            kept
        };
        let rsa = |bits| key(CryptographicAlgorithm::Rsa, bits);
        // Whatever its length: that of either half.
        let of = |algorithm| key(algorithm, 1);
        for (kept, algorithm, secret, data) in [
            (rsa(2048), KemAlgorithm::Rsasve, 256, 256),
            (rsa(2050), KemAlgorithm::Rsasve, 257, 257),
            (on(RecommendedCurve::P256), KemAlgorithm::Dhkem, 32, 65),
            (on(RecommendedCurve::P384), KemAlgorithm::Dhkem, 48, 97),
            (on(RecommendedCurve::P521), KemAlgorithm::Dhkem, 64, 133),
            (
                of(CryptographicAlgorithm::MlKem512),
                KemAlgorithm::Mlkem,
                32,
                768,
            ),
            (
                of(CryptographicAlgorithm::MlKem768),
                KemAlgorithm::Mlkem,
                32,
                1088,
            ),
            (
                of(CryptographicAlgorithm::MlKem1024),
                KemAlgorithm::Mlkem,
                32,
                1568,
            ),
        ] {
            let of = Mechanism::of(&kept).unwrap();
            let all = (of.algorithm, of.secret_bytes, of.data_bytes);
            assert_eq!(all, (algorithm, secret, data));
        }
        for kept in [
            on(RecommendedCurve::P192),
            key(CryptographicAlgorithm::Ec, 256),
            key(CryptographicAlgorithm::Dsa, 2048),
            Vec::new(),
        ] {
            let refused = Mechanism::of(&kept).unwrap_err();
            let expected = ResultReason::UnsupportedCryptographicParameters;
            assert_eq!(refused.reason, expected, "{kept:?}");
        }
    }

    #[test]
    fn what_is_not_the_mechanism_of_the_key_is_refused_and_never_passed_over() {
        let kept = key(CryptographicAlgorithm::Rsa, 2048);
        let of = Mechanism::of(&kept).unwrap();
        let new = CryptographicParameters::new;
        let settled = new().kem_algorithm(KemAlgorithm::Rsasve);
        let taken = [
            None,
            Some(new()),
            Some(settled.clone()),
            Some(new().cryptographic_algorithm(CryptographicAlgorithm::Rsa)),
            Some(new().deterministic(false)),
        ];
        for said in taken {
            assert_eq!(of.settled(said.as_ref(), &kept).unwrap(), settled);
        }

        let unsupported = ResultReason::UnsupportedCryptographicParameters;
        let bad = ResultReason::BadCryptographicParameters;
        for (said, expected) in [
            (new().kem_algorithm(KemAlgorithm::Dhkem), bad),
            (new().kem_algorithm(KemAlgorithm::Mlkem), bad),
            (
                new().cryptographic_algorithm(CryptographicAlgorithm::Ec),
                unsupported,
            ),
            (new().deterministic(true), unsupported),
            (new().random(vec![1; 256]), unsupported),
            (new().input_key_material(vec![1; 32]), unsupported),
            (new().context_string(vec![1]), unsupported),
            (
                new().hashing_algorithm(HashingAlgorithm::Sha256),
                unsupported,
            ),
        ] {
            let refused = of.settled(Some(&said), &kept).unwrap_err();
            assert_eq!(refused.reason, expected, "{said:?}");
        }

        // The key's own: those of its signatures do not matter here.
        let with = |parameters| {
            let mut kept = kept.clone();
            kept.push(Given::CryptographicParameters(parameters));
            of.settled(None, &kept)
        };
        assert!(with(new().hashing_algorithm(HashingAlgorithm::Sha256)).is_ok());
        let refused = with(new().kem_algorithm(KemAlgorithm::Dhkem)).unwrap_err();
        assert_eq!(refused.reason, bad);
    }
}
