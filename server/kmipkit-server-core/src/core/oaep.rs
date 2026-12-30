//! *Encrypt* and *Decrypt* with a key of RSA, and the padding OAEP
//! (decision 0079).
//!
//! The public key encrypts, and OpenSSL does it here: it is in the
//! catalogue, and is no secret. The private key decrypts in the backend
//! (`Backend::crypt`). What does not depend on the kind of key, such as its
//! state, its mask and its *Usage Limits*, is of the module `crypt`.
//!
//! **A decryption that fails says one thing**, in the answer and in the log:
//! who can tell one failure of the padding from another reads the message
//! without the key (Manger, CRYPTO 2001; RFC 8017, section 7.1.2, step 3g).

use std::time::Instant;

use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters};
use kmipkit::protocol::operations::{DecryptResponse, EncryptResponse, Payload};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm as H, LinkType, MaskGenerator, PaddingMethod,
    ResultReason,
};
use kmipkit::ttlv::Ttlv;
use kmipkit::{Secret, Version};
use kmipkit_plugin::{BackendError, Capabilities, Crypt, Direction, ErrorKind, KeyRef, ObjectId};
use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::pkey::{PKey, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::Padding;

use super::crypt::{Asked, Part, key_of, no_such_stream};
use super::operations::{first, refusal, too_large};
use super::rekey::linked;
use super::signing::{RSA_PROTECTS, bad, digest_bytes, unsupported};
use super::{Core, attributes, backend_refusal, catalogue_refusal, journal, material};
use crate::door::Call;
use crate::store::{Object, StoreError};

/// What a request is done with.
pub(super) struct Work {
    key: Key,
    parameters: CryptographicParameters,
}

enum Key {
    Public(PKey<Public>),
    /// In the backend: its label and its reference.
    Private(ObjectId, KeyRef),
}

/// The hashes of OAEP: those every plugin that decrypts knows, so that
/// nothing is encrypted here with one that only encrypts.
fn md(named: Enumerated<H>) -> Result<&'static MdRef, Refusal> {
    Ok(match named.known() {
        Some(H::Sha1) => Md::sha1(),
        Some(H::Sha224) => Md::sha224(),
        Some(H::Sha256) => Md::sha256(),
        Some(H::Sha384) => Md::sha384(),
        Some(H::Sha512) => Md::sha512(),
        _ => {
            let why = format!("this server does no OAEP with {named}");
            return Err(unsupported(why));
        }
    })
}

/// How a request encrypts, in the one form a plugin is told
/// (`docs/contract.md`), or why it cannot.
///
/// What is not said has the value KMIP gives it (2.1, table 59): the mask is
/// MGF1 with SHA-1, whatever the hash is, and the *P Source* is empty. The
/// hash has none in 2.0 and 2.1, and SHA-1 in 3.0. The other side reads the
/// same table, so another value here would encrypt what it cannot decrypt.
pub(super) fn settled(
    said: &CryptographicParameters,
    kept: &[Given],
    version: Version,
) -> Result<CryptographicParameters, Refusal> {
    let rsa = CryptographicAlgorithm::Rsa;
    if first!(kept, CryptographicAlgorithm).and_then(Enumerated::known) != Some(rsa) {
        return Err(unsupported(
            "of the key pairs, this server encrypts with RSA",
        ));
    }
    if said
        .cryptographic_algorithm
        .is_some_and(|named| named != rsa)
    {
        return Err(bad("the parameters name another algorithm than the key's"));
    }
    match said.padding_method {
        None => return Err(bad("to encrypt with RSA needs a Padding Method")),
        Some(padding) if padding != PaddingMethod::Oaep => {
            return Err(unsupported("this server encrypts with RSA and OAEP only"));
        }
        Some(_) => {}
    }
    if said
        .mask_generator
        .is_some_and(|named| named != MaskGenerator::Mgf1)
    {
        return Err(unsupported("the Mask Generator of OAEP is MGF1"));
    }
    let sha1 = Enumerated::from(H::Sha1);
    let default = (version == Version::V3_0).then_some(sha1);
    let hash = said.hashing_algorithm.or(default);
    let hash = hash.ok_or_else(|| bad("OAEP needs a Hashing Algorithm"))?;
    let mask = said.mask_generator_hashing_algorithm.unwrap_or(sha1);
    md(hash)?;
    md(mask)?;
    Ok(CryptographicParameters {
        cryptographic_algorithm: Some(rsa.into()),
        padding_method: Some(PaddingMethod::Oaep.into()),
        hashing_algorithm: Some(hash),
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(mask),
        p_source: said.p_source.clone().filter(|label| !label.is_empty()),
        ..CryptographicParameters::default()
    })
}

/// Refuses to encrypt with the public key of a pair in a way that its private
/// key does not undo, as far as the backend says of all its keys (the contract,
/// `Capabilities::oaep`). The backend would refuse it too, and by then the data
/// would be lost (decision 0090). Of a public key that is of no pair here nothing
/// is known, and nothing is refused.
fn is_undone(
    backend: &Capabilities,
    kept: &[Given],
    parameters: &CryptographicParameters,
) -> Result<(), Refusal> {
    if linked(kept, LinkType::PrivateKeyLink).is_none() {
        return Ok(());
    }
    if !backend.undoes_oaep(parameters) {
        let ways = backend.oaep.iter().map(|way| {
            let label = if way.p_source {
                ", with a P Source or without"
            } else {
                ""
            };
            format!("{} with {} for the mask{label}", way.hash, way.mask_hash)
        });
        let ways: Vec<String> = ways.collect();
        return Err(unsupported(format!(
            "the private key of this pair would not decrypt it. What it takes, as Hashing \
             Algorithm and Mask Generator Hashing Algorithm: {}",
            ways.join("; ")
        )));
    }
    Ok(())
}

/// Encrypts with a public key. The parameters are settled.
fn encrypted(
    key: &PKey<Public>,
    parameters: &CryptographicParameters,
    data: &[u8],
) -> Result<Vec<u8>, Refusal> {
    let sha1 = Enumerated::from(H::Sha1);
    let hash = parameters.hashing_algorithm.unwrap_or(sha1);
    let mask = parameters.mask_generator_hashing_algorithm.unwrap_or(sha1);
    // RFC 8017, section 7.1.1, step 1b.
    let of_the_hash = digest_bytes(hash).unwrap_or_default() as usize;
    let most = key.size().checked_sub(2 * of_the_hash + 2);
    if most.is_none_or(|most| data.len() > most) {
        let why = match most {
            Some(most) => format!("this key encrypts at most {most} bytes with this hash"),
            None => "this key is too small for this hash".to_owned(),
        };
        return Err(bad(why));
    }
    let (hash, mask) = (md(hash)?, md(mask)?);
    let run = || -> Result<Vec<u8>, ErrorStack> {
        let mut ctx = PkeyCtx::new(key)?;
        ctx.encrypt_init()?;
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
        ctx.set_rsa_oaep_md(hash)?;
        ctx.set_rsa_mgf1_md(mask)?;
        if let Some(label) = &parameters.p_source {
            ctx.set_rsa_oaep_label(label)?;
        }
        let mut output = Vec::new();
        ctx.encrypt_to_vec(data, &mut output)?;
        Ok(output)
    };
    run().map_err(|_| {
        let why = "the public key did not encrypt";
        refusal(ResultReason::CryptographicFailure, why)
    })
}

/// The failure of a backend that decrypts. The parameters were settled, so
/// what it did not like after taking them is the data, whatever it calls it.
/// What says nothing of the data keeps its name.
fn one_failure(error: BackendError) -> BackendError {
    match error.kind {
        ErrorKind::CryptoFailure | ErrorKind::BadParameters | ErrorKind::Internal => {
            BackendError::new(ErrorKind::CryptoFailure, "the data did not decrypt")
        }
        _ => error,
    }
}

impl Work {
    /// What the request is done with, if the key and the parameters are good.
    pub(super) fn of(
        call: &Call<'_>,
        object: &Object,
        kept: &[Given],
        asked: &Asked,
        direction: Direction,
        core: &Core,
    ) -> Result<Work, Refusal> {
        match asked.part {
            Part::Whole => {}
            Part::First => {
                let why = "RSA encrypts what fits in one block, and not in parts";
                return Err(refusal(ResultReason::FeatureNotSupported, why));
            }
            Part::Next(_) | Part::Last(_) => return Err(no_such_stream()),
        }
        if asked.iv.is_some() || asked.aad.is_some() || asked.tag.is_some() {
            return Err(bad("RSA has no IV, no additional data and no tag"));
        }
        // Those of the request, whole, or else those of the key.
        let said = asked.parameters.clone();
        let said = said.or_else(|| first!(kept, CryptographicParameters));
        let parameters = settled(&said.unwrap_or_default(), kept, call.version)?;
        attributes::made_for(kept, &parameters)?;
        let key = match direction {
            Direction::Encrypt => {
                let key = object.public.as_deref().and_then(material::public_key_of);
                let key = key.and_then(|spki| PKey::public_key_from_der(&spki).ok());
                let key = key.ok_or_else(|| {
                    unsupported("this server does not encrypt with a key of this kind")
                })?;
                if key.bits() < RSA_PROTECTS as u32 {
                    let why = format!("an RSA key encrypts from {RSA_PROTECTS} bits");
                    return Err(unsupported(why));
                }
                is_undone(core.gate.capabilities(), kept, &parameters)?;
                core.pair_is_for(call.tenant, kept, &parameters)?;
                Key::Public(key)
            }
            Direction::Decrypt => {
                core.opens_what_left(call, kept)?;
                let (label, key) = key_of(object)?;
                Key::Private(label, key)
            }
        };
        Ok(Work { key, parameters })
    }
}

impl Core {
    /// Refuses to use a public key in a way that its private key was not made for,
    /// when the two are linked and the public one does not say it: whoever
    /// registered it brought it apart. Of a link to no object of here nothing is
    /// known, and nothing is refused.
    pub(super) fn pair_is_for(
        &self,
        tenant: &str,
        kept: &[Given],
        used: &CryptographicParameters,
    ) -> Result<(), Refusal> {
        let Some(Identifier::Id(private)) =
            linked(kept, LinkType::PrivateKeyLink).map(|link| link.linked_object)
        else {
            return Ok(());
        };
        let private = match self.transact(|tx| tx.object(tenant, &ObjectId(private.clone()))) {
            Ok(Some(stored)) => attributes::read_all(&stored.object)?,
            // A name no object of this server can have, for the second.
            Ok(None) | Err(StoreError::Invalid(_)) => return Ok(()),
            Err(error) => {
                log::error!("the private key of a pair: {error}");
                return Err(catalogue_refusal("the catalogue is not available"));
            }
        };
        attributes::made_for(&private, used).map_err(|_| {
            unsupported(
                "the backend made the private key that this one has a link to for another way \
                 of use, which its attributes say",
            )
        })
    }

    /// The use of the key, and the answer.
    pub(super) fn oaep(
        &self,
        call: &Call<'_>,
        asked: &Asked,
        work: Work,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let unique_identifier = Some(Identifier::Id(asked.id.0.clone()));
        let payload = match &work.key {
            Key::Public(key) => EncryptResponse {
                unique_identifier,
                data: Some(Secret::new(encrypted(key, &work.parameters, &asked.data)?)),
                ..EncryptResponse::default()
            }
            .encode(call.version),
            Key::Private(label, key) => DecryptResponse {
                unique_identifier,
                data: Some(self.decrypted(call, asked, (label, key), &work.parameters)?),
                ..DecryptResponse::default()
            }
            .encode(call.version),
        };
        let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
        match call.fits(&payload) {
            true => Ok(payload),
            false => Err(too_large()),
        }
    }

    fn decrypted(
        &self,
        call: &Call<'_>,
        asked: &Asked,
        (label, key): (&ObjectId, &KeyRef),
        parameters: &CryptographicParameters,
    ) -> Result<Secret<Vec<u8>>, Refusal> {
        let deadline = Instant::now() + self.settings.call_timeout;
        let asker = journal::Asked::of(call);
        let context = asker.context(deadline);
        let request = Crypt::new(Direction::Decrypt, parameters, &asked.data);
        let answer = self.gate.call(deadline, |backend| {
            backend.crypt(&context, label, key, &request)
        });
        answer.map(|crypted| crypted.data).map_err(|error| {
            self.heard(call.tenant, &asked.id, &error);
            let error = one_failure(error);
            log::debug!(
                "request {}: the backend did not decrypt with {}: {:?}",
                call.correlation,
                asked.id.0,
                error.kind
            );
            backend_refusal(&error, false)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_backend_says_of_the_data_is_one_failure() {
        let failure = |kind| one_failure(BackendError::new(kind, format!("{kind:?}")));
        let one = failure(ErrorKind::CryptoFailure);
        assert_eq!(one, failure(ErrorKind::BadParameters));
        assert_eq!(one, failure(ErrorKind::Internal));
        for kind in [ErrorKind::Unavailable, ErrorKind::UnsupportedParameters] {
            assert_eq!(failure(kind).kind, kind);
        }
    }

    #[test]
    fn what_is_not_said_is_what_the_standard_says() {
        let kept = [Given::CryptographicAlgorithm(
            CryptographicAlgorithm::Rsa.into(),
        )];
        let said = CryptographicParameters {
            padding_method: Some(PaddingMethod::Oaep.into()),
            ..CryptographicParameters::default()
        };
        let sha1 = Some(H::Sha1.into());
        let settled = |said, version| settled(said, &kept, version);
        let three = settled(&said, Version::V3_0).unwrap();
        assert_eq!(three.hashing_algorithm, sha1);
        assert_eq!(three.mask_generator_hashing_algorithm, sha1);
        let reason = settled(&said, Version::V2_1).unwrap_err().reason;
        assert_eq!(reason, ResultReason::BadCryptographicParameters);
        let sha256 = CryptographicParameters {
            hashing_algorithm: Some(H::Sha256.into()),
            ..said.clone()
        };
        let two = settled(&sha256, Version::V2_1).unwrap();
        assert_eq!(two.hashing_algorithm, Some(H::Sha256.into()));
        assert_eq!(two.mask_generator_hashing_algorithm, sha1);
    }
}
