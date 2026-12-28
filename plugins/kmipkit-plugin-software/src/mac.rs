//! The MACs of the plugin: HMAC with SHA-2 (FIPS 198-1). OpenSSL computes
//! it. Which ones there are, and why no other, is in
//! `docs/plugin-software.md` and decision 0034.

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm;
use kmipkit_plugin::{BackendError, ErrorKind, KeyClass, KeySpec};
use kmipkit_plugin_common::signature::applied_to_a_mac;
use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::pkey::PKey;
use zeroize::Zeroizing;

use crate::error;

/// The MACs, by the name KMIP gives each.
pub(crate) const MACS: [CryptographicAlgorithm; 4] = [
    CryptographicAlgorithm::HmacSha224,
    CryptographicAlgorithm::HmacSha256,
    CryptographicAlgorithm::HmacSha384,
    CryptographicAlgorithm::HmacSha512,
];

/// The sizes of a key made for a MAC, in bits: whole bytes, from the
/// strength NIST SP 800-131A Rev. 2, section 10, asks to make one, to more
/// than any of these hashes takes without hashing the key first.
const KEY_BITS: std::ops::RangeInclusive<u32> = 112..=4096;

/// The bytes of a key that is of a MAC, if the plugin has it.
pub(crate) fn key_bytes(spec: &KeySpec) -> Option<usize> {
    let of_a_mac = MACS.iter().any(|mac| spec.algorithm == Some((*mac).into()));
    let fits = KEY_BITS.contains(&spec.length_bits) && spec.length_bits.is_multiple_of(8);
    (of_a_mac && fits && spec.class == KeyClass::Symmetric && spec.curve.is_none())
        .then_some(spec.length_bits as usize / 8)
}

fn digest(mac: CryptographicAlgorithm) -> Option<&'static MdRef> {
    match mac {
        CryptographicAlgorithm::HmacSha224 => Some(Md::sha224()),
        CryptographicAlgorithm::HmacSha256 => Some(Md::sha256()),
        CryptographicAlgorithm::HmacSha384 => Some(Md::sha384()),
        CryptographicAlgorithm::HmacSha512 => Some(Md::sha512()),
        _ => None,
    }
}

fn failed(_: ErrorStack) -> BackendError {
    error(ErrorKind::Internal, "OpenSSL did not make the MAC")
}

/// A MAC that is being made. OpenSSL has the key in it, and erases it when
/// it is dropped.
pub(crate) struct Mac(MdCtx);

impl Mac {
    /// Which MAC the parameters name, with a key of this kind.
    pub(crate) fn begin(
        parameters: &CryptographicParameters,
        spec: &KeySpec,
        key: &[u8],
    ) -> Result<Mac, BackendError> {
        applied_to_a_mac(parameters)?;
        let named = parameters.cryptographic_algorithm;
        let digest = named
            .and_then(Enumerated::known)
            .and_then(digest)
            .filter(|_| spec.class == KeyClass::Symmetric)
            .ok_or_else(|| {
                let why = "the plugin makes HMAC with SHA-2, with a symmetric key";
                error(ErrorKind::UnsupportedParameters, why)
            })?;
        // A key of a cipher makes any of them; that of a MAC, its own.
        if spec.algorithm != named && key_bytes(spec).is_some() {
            let why = "the key is of another MAC than the parameters name";
            return Err(error(ErrorKind::BadParameters, why));
        }
        let key = PKey::hmac(key).map_err(failed)?;
        let mut mac = MdCtx::new().map_err(failed)?;
        mac.digest_sign_init(Some(digest), &key).map_err(failed)?;
        Ok(Mac(mac))
    }

    pub(crate) fn update(&mut self, data: &[u8]) -> Result<(), BackendError> {
        self.0.digest_sign_update(data).map_err(failed)
    }

    /// The whole of it. The one of another is in this buffer when a wrong
    /// one is verified, so it is erased.
    pub(crate) fn end(mut self) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        let mut mac = Zeroizing::new(Vec::new());
        self.0.digest_sign_final_to_vec(&mut mac).map_err(failed)?;
        Ok(mac)
    }
}

/// Whether two MACs are the same, in a time that does not depend on where
/// they differ. The length of a MAC is not a secret.
pub(crate) fn same(made: &[u8], given: &[u8]) -> bool {
    made.len() == given.len() && openssl::memcmp::eq(made, given)
}
