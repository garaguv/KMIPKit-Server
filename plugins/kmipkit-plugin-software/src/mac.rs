//! The MACs of the plugin: HMAC with SHA-2 and SHA-3 (FIPS 198-1), and CMAC and CBC-MAC
//! with a key of a block cipher. OpenSSL computes them. Which ones there are, and why no other, is in
//! `docs/plugin-software.md` and decisions 0034 and 0113.

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, PaddingMethod};
use kmipkit_plugin::{BackendError, ErrorKind, KeyClass, KeySpec};
use kmipkit_plugin_common::signature::{applied, applied_to_a_mac};
use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::pkey::PKey;
use openssl::symm::{Crypter, Mode};
use zeroize::Zeroizing;

use crate::{cipher, error};

/// The MACs that a key can be of, by the name KMIP gives each.
pub(crate) const MACS: [CryptographicAlgorithm; 8] = [
    CryptographicAlgorithm::HmacSha224,
    CryptographicAlgorithm::HmacSha256,
    CryptographicAlgorithm::HmacSha384,
    CryptographicAlgorithm::HmacSha512,
    CryptographicAlgorithm::HmacSha3_224,
    CryptographicAlgorithm::HmacSha3_256,
    CryptographicAlgorithm::HmacSha3_384,
    CryptographicAlgorithm::HmacSha3_512,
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
        CryptographicAlgorithm::HmacSha3_224 => Some(Md::sha3_224()),
        CryptographicAlgorithm::HmacSha3_256 => Some(Md::sha3_256()),
        CryptographicAlgorithm::HmacSha3_384 => Some(Md::sha3_384()),
        CryptographicAlgorithm::HmacSha3_512 => Some(Md::sha3_512()),
        _ => None,
    }
}

/// The HMAC of no data, with a key that is of one.
pub(crate) fn of_nothing(spec: &KeySpec, key: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    key_bytes(spec)?;
    let parameters = CryptographicParameters {
        cryptographic_algorithm: spec.algorithm,
        ..CryptographicParameters::default()
    };
    Mac::begin(&parameters, spec, key).and_then(Mac::end).ok()
}

fn failed(_: ErrorStack) -> BackendError {
    error(ErrorKind::Internal, "OpenSSL did not make the MAC")
}

/// A MAC that is being made. OpenSSL has the key in it, and erases it when
/// it is dropped.
pub(crate) struct Mac {
    how: How,
    /// How many of its bytes are given, if not all.
    tag: Option<usize>,
}

enum How {
    /// HMAC and CMAC.
    Signs(MdCtx),
    CbcMac(CbcMac),
}

/// ISO/IEC 9797-1, algorithm 1: the last block of the data encrypted in CBC,
/// with an IV of zeros.
struct CbcMac {
    crypter: Crypter,
    block: usize,
    /// Whether the last block is filled with zeros (padding method 1).
    zeros: bool,
    /// How much of the last block has come.
    odd: usize,
    last: Zeroizing<Vec<u8>>,
}

impl CbcMac {
    fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
        let mut out = Zeroizing::new(vec![0; data.len() + self.block]);
        let made = self.crypter.update(data, &mut out)?;
        self.odd = (self.odd + data.len()) % self.block;
        if let Some(last) = made.checked_sub(self.block) {
            self.last = Zeroizing::new(out[last..made].to_vec());
        }
        Ok(())
    }

    fn end(mut self) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        if self.odd != 0 || self.last.is_empty() {
            if !self.zeros {
                let why = "the data is not whole blocks, and the parameters say no padding";
                return Err(error(ErrorKind::BadParameters, why));
            }
            self.update(&vec![0; self.block - self.odd])
                .map_err(failed)?;
        }
        Ok(self.last)
    }
}

/// The two MACs of a block cipher: CMAC (NIST SP 800-38B) and CBC-MAC. KMIP
/// has a *Block Cipher Mode* for each, and the *Cryptographic Algorithm* is the
/// cipher (decision 0113).
fn of_a_cipher(
    parameters: &CryptographicParameters,
    mode: Enumerated<BlockCipherMode>,
    spec: &KeySpec,
    key: &[u8],
) -> Result<Mac, BackendError> {
    let refused = |why: &str| error(ErrorKind::UnsupportedParameters, why);
    applied(parameters)?;
    if parameters.cryptographic_algorithm != spec.algorithm {
        let why = "the parameters name another cipher than the key's";
        return Err(error(ErrorKind::BadParameters, why));
    }
    let known = cipher::key_bytes(spec)
        .and(spec.algorithm)
        .and_then(Enumerated::known);
    let cbc = known.and_then(|known| cipher::cbc(known, spec.length_bits));
    if parameters.key_role_type.is_some() {
        let why = "of ISO 9797-1 the plugin makes algorithm 1";
        return Err(refused(why));
    }
    let cbc = cbc.ok_or_else(|| refused("the plugin makes these MACs with AES and 3DES"))?;
    let block = cbc.block_size();
    let tag = parameters.tag_length.map(usize::try_from).transpose();
    let tag = tag
        .ok()
        .filter(|tag| tag.is_none_or(|tag| (1..=block).contains(&tag)));
    let tag = tag.ok_or_else(|| {
        let why = "the Tag Length is not one of this cipher";
        error(ErrorKind::BadParameters, why)
    })?;
    let padding = parameters.padding_method;
    let none = padding.is_none_or(|padding| padding == PaddingMethod::None);
    let zeros = padding.is_some_and(|padding| padding == PaddingMethod::Zeros);
    let how = match mode.known() {
        Some(BlockCipherMode::Cmac) if none => {
            let key = PKey::cmac(&cbc, key).map_err(failed)?;
            let mut mac = MdCtx::new().map_err(failed)?;
            mac.digest_sign_init(None, &key).map_err(failed)?;
            How::Signs(mac)
        }
        Some(BlockCipherMode::CbcMac) if none || zeros => {
            let iv = vec![0; block];
            let crypter = Crypter::new(cbc, Mode::Encrypt, key, Some(&iv));
            let mut crypter = crypter.map_err(failed)?;
            crypter.pad(false);
            How::CbcMac(CbcMac {
                crypter,
                block,
                zeros,
                odd: 0,
                last: Zeroizing::default(),
            })
        }
        _ => {
            return Err(refused(
                "the plugin has CMAC, and CBC-MAC with no padding or zeros",
            ));
        }
    };
    Ok(Mac { how, tag })
}

impl Mac {
    /// Which MAC the parameters name, with a key of this kind.
    pub(crate) fn begin(
        parameters: &CryptographicParameters,
        spec: &KeySpec,
        key: &[u8],
    ) -> Result<Mac, BackendError> {
        if let Some(mode) = parameters.block_cipher_mode {
            return of_a_cipher(parameters, mode, spec, key);
        }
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
        Ok(Mac {
            how: How::Signs(mac),
            tag: None,
        })
    }

    pub(crate) fn update(&mut self, data: &[u8]) -> Result<(), BackendError> {
        match &mut self.how {
            How::Signs(mac) => mac.digest_sign_update(data),
            How::CbcMac(mac) => mac.update(data),
        }
        .map_err(failed)
    }

    /// All of it that is given. The one of another is in this buffer when a
    /// wrong one is verified, so it is erased.
    pub(crate) fn end(self) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        let mut made = match self.how {
            How::Signs(mut mac) => {
                let mut made = Zeroizing::new(Vec::new());
                mac.digest_sign_final_to_vec(&mut made).map_err(failed)?;
                made
            }
            How::CbcMac(mac) => mac.end()?,
        };
        made.truncate(self.tag.unwrap_or(usize::MAX));
        Ok(made)
    }
}

/// Whether two MACs are the same, in a time that does not depend on where
/// they differ. The length of a MAC is not a secret.
pub(crate) fn same(made: &[u8], given: &[u8]) -> bool {
    made.len() == given.len() && openssl::memcmp::eq(made, given)
}
