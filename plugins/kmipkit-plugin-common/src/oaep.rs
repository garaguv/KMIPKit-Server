//! RSA with OAEP: how a request asks a private key to decrypt, checked
//! (decision 0079).
//!
//! The padding of PKCS#1 v1.5 is refused: how a decryption with it fails
//! tells an attacker of the plaintext (RFC 8017, section 7.2).

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, Enumeration, HashingAlgorithm, MaskGenerator, PaddingMethod,
};
use kmipkit_plugin::{BackendError, Crypt, Direction, ErrorKind, Oaep as Way, Step};
use openssl::error::ErrorStack;
use openssl::pkey::{HasPrivate, HasPublic, Id, PKey, PKeyRef};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::Padding;
use zeroize::Zeroizing;

use crate::error;
use crate::signature::{Hash, hash_of};

/// The setting `oaep_hashes`: the ways of a backend that undoes OAEP with one
/// hash, for the data and for the mask, and with no label. None if it is not
/// written. The error says what is wrong, and does not quote it.
pub fn setting(written: Option<&serde_json::Value>) -> Result<Vec<Way>, &'static str> {
    let Some(written) = written else {
        return Ok(Vec::new());
    };
    let names = written.as_array().into_iter().flatten();
    let names: Option<Vec<&str>> = names.map(|name| name.as_str()).collect();
    names.and_then(of_one_hash).ok_or(
        "\"oaep_hashes\" is a list of SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512, with one at \
         least",
    )
}

/// Its hashes, by the names KMIP gives them. `None` if one is not a hash of these
/// plugins, or if there is none: that would be a backend that undoes OAEP in every
/// way.
fn of_one_hash<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<Vec<Way>> {
    let known = [
        HashingAlgorithm::Sha1,
        HashingAlgorithm::Sha224,
        HashingAlgorithm::Sha256,
        HashingAlgorithm::Sha384,
        HashingAlgorithm::Sha512,
    ];
    let way = |name: &str| {
        let hash = known.into_iter().find(|hash| hash.name() == name)?;
        Some(Way::new(hash, hash))
    };
    let ways: Option<Vec<Way>> = names.into_iter().map(way).collect();
    ways.filter(|ways| !ways.is_empty())
}

/// The parameters of a decryption.
pub struct Oaep<'a> {
    /// The hash.
    pub hash: Hash,
    /// The hash of the mask, which is MGF1.
    pub mask: Hash,
    /// The label, *P Source* in KMIP: empty if there is none.
    pub label: &'a [u8],
}

impl<'a> Oaep<'a> {
    /// What a request asks of an RSA private key.
    pub fn of(req: &Crypt<'a>) -> Result<Oaep<'a>, BackendError> {
        let unsupported = |why: &str| Err(error(ErrorKind::UnsupportedParameters, why));
        let bad = |why: &str| Err(error(ErrorKind::BadParameters, why));
        let parameters = req.parameters;
        if req.direction != Direction::Decrypt || req.step != Step::Whole {
            return unsupported("a private key decrypts, and whole data");
        }
        if parameters
            .cryptographic_algorithm
            .is_some_and(|named| named != CryptographicAlgorithm::Rsa)
        {
            return bad("the parameters name another algorithm than the key's");
        }
        if !parameters
            .padding_method
            .is_some_and(|named| named == PaddingMethod::Oaep)
        {
            return unsupported("a private key decrypts with OAEP only");
        }
        if req.iv.is_some() || req.aad.is_some() || req.tag.is_some() {
            return bad("RSA has no IV, no additional data and no tag");
        }
        if parameters
            .mask_generator
            .is_some_and(|named| named != MaskGenerator::Mgf1)
        {
            return unsupported("the mask of OAEP is made with MGF1");
        }
        // The default of KMIP for the mask: SHA-1 (2.1, table 59).
        let sha1 = Enumerated::Known(HashingAlgorithm::Sha1);
        let mask = parameters.mask_generator_hashing_algorithm;
        Ok(Oaep {
            hash: hash_of(parameters.hashing_algorithm, true)?,
            mask: hash_of(Some(mask.unwrap_or(sha1)), true)?,
            label: parameters.p_source.as_deref().unwrap_or_default(),
        })
    }

    /// Encrypts with OpenSSL: a key that is wrapped with a public one. One of fewer than
    /// 2048 bits protects nothing (NIST SP 800-131A Rev. 2, section 6).
    pub fn wrap(&self, public_key: &[u8], key: &[u8]) -> Result<Vec<u8>, BackendError> {
        let public = PKey::public_key_from_der(public_key)
            .ok()
            .filter(|public| public.id() == Id::RSA)
            .ok_or_else(|| error(ErrorKind::BadParameters, "the public key is not one of RSA"))?;
        if public.bits() < 2048 {
            let why = "a key of RSA wraps from 2048 bits";
            return Err(error(ErrorKind::UnsupportedParameters, why));
        }
        self.encrypt(&public, key).map_err(|_| {
            let why = "the key does not fit in what this one encrypts";
            error(ErrorKind::UnsupportedParameters, why)
        })
    }

    fn encrypt<T: HasPublic>(&self, key: &PKeyRef<T>, data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        let mut output = Vec::new();
        let mut ctx = PkeyCtx::new(key)?;
        ctx.encrypt_init()?;
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
        ctx.set_rsa_oaep_md(self.hash.md())?;
        ctx.set_rsa_mgf1_md(self.mask.md())?;
        if !self.label.is_empty() {
            ctx.set_rsa_oaep_label(self.label)?;
        }
        ctx.encrypt_to_vec(data, &mut output)?;
        Ok(output)
    }

    /// Decrypts with OpenSSL, which looks at the padding in constant time.
    /// **Whatever is wrong with the data, the failure is one.**
    pub fn decrypt<T: HasPrivate>(
        &self,
        key: &PKeyRef<T>,
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        let mut output = Zeroizing::new(Vec::new());
        let mut run = || -> Result<(), ErrorStack> {
            let mut ctx = PkeyCtx::new(key)?;
            ctx.decrypt_init()?;
            ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
            ctx.set_rsa_oaep_md(self.hash.md())?;
            ctx.set_rsa_mgf1_md(self.mask.md())?;
            if !self.label.is_empty() {
                ctx.set_rsa_oaep_label(self.label)?;
            }
            ctx.decrypt_to_vec(data, &mut output)?;
            Ok(())
        };
        match run() {
            Ok(()) => Ok(output),
            Err(_) => Err(error(ErrorKind::CryptoFailure, "the data did not decrypt")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_names_the_hashes_as_kmip_does() {
        let sha256 = HashingAlgorithm::Sha256;
        let ways = of_one_hash(["SHA-1", "SHA-256"]).unwrap();
        assert_eq!(ways[1], Way::new(sha256, sha256));
        assert_eq!(ways.len(), 2);
        for wrong in [&["SHA-1", "MD5"][..], &["sha256"], &[]] {
            assert_eq!(of_one_hash(wrong.iter().copied()), None, "{wrong:?}");
        }
    }
}
