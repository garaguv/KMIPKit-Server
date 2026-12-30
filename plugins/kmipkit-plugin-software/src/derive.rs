//! Keys that are derived from others (decision 0115): what each method of the contract
//! gives. OpenSSL has the hashes, the ciphers, HKDF and ECDH, and what goes around
//! them is here. All that comes of a base is erased when it is dropped.
//!
//! A key of 3DES of 112 bits encrypts nothing in this plugin, and it does not derive by
//! encrypting either. The initial keys of DUKPT and the keys of a card are another thing:
//! they have no other size with 3DES, and are kept and given wrapped.

use std::time::Instant;

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, HashingAlgorithm};
use kmipkit_plugin::{BackendError, DeriveKey, DeriveMethod, ErrorKind, KeyClass, KeySpec};
use openssl::derive::Deriver;
use openssl::error::ErrorStack;
use openssl::hash::{Hasher, MessageDigest};
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::pkey::{Id, PKey};
use openssl::pkey_ctx::PkeyCtx;
use openssl::symm::{Cipher, Mode};
use zeroize::Zeroizing;

use crate::cipher::Run;
use crate::error;
use crate::signature::PrivateKey;

type Bytes = Zeroizing<Vec<u8>>;

/// The methods there are.
pub(crate) const METHODS: [DeriveMethod; 14] = [
    DeriveMethod::Encrypt,
    DeriveMethod::Hash,
    DeriveMethod::Hmac,
    DeriveMethod::Counter,
    DeriveMethod::Feedback,
    DeriveMethod::DoublePipeline,
    DeriveMethod::Hkdf,
    DeriveMethod::Pbkdf2,
    DeriveMethod::Agree,
    DeriveMethod::DukptInitialKey,
    DeriveMethod::EmvCardKeyA,
    DeriveMethod::EmvCardKeyB,
    DeriveMethod::EmvCardKeyC,
    DeriveMethod::EmvSessionKey,
];

fn bad(why: &str) -> BackendError {
    error(ErrorKind::BadParameters, why)
}

fn unsupported(why: &str) -> BackendError {
    error(ErrorKind::UnsupportedParameters, why)
}

fn failed(_: ErrorStack) -> BackendError {
    error(ErrorKind::Internal, "OpenSSL did not derive the key")
}

/// A block cipher with the base as its key.
struct Block<'a> {
    ecb: Cipher,
    cbc: Cipher,
    key: Bytes,
    base: &'a [u8],
}

impl<'a> Block<'a> {
    fn of(spec: &KeySpec, base: &'a [u8]) -> Result<Block<'a>, BackendError> {
        let known = spec.algorithm.and_then(Enumerated::known);
        let (ecb, cbc) = match (known, base.len()) {
            (Some(CryptographicAlgorithm::Aes), 16) => {
                (Cipher::aes_128_ecb(), Cipher::aes_128_cbc())
            }
            (Some(CryptographicAlgorithm::Aes), 24) => {
                (Cipher::aes_192_ecb(), Cipher::aes_192_cbc())
            }
            (Some(CryptographicAlgorithm::Aes), 32) => {
                (Cipher::aes_256_ecb(), Cipher::aes_256_cbc())
            }
            (Some(CryptographicAlgorithm::TripleDes), 16 | 24) => {
                (Cipher::des_ede3(), Cipher::des_ede3_cbc())
            }
            _ => return Err(bad("the base is no key of AES nor of 3DES")),
        };
        let mut block = Block {
            ecb,
            cbc,
            key: Bytes::default(),
            base,
        };
        block.key = block.whole(base);
        Ok(block)
    }

    /// A key as OpenSSL takes it: one of 3DES of two keys of DES has the first one again.
    fn whole(&self, key: &[u8]) -> Bytes {
        let again = match self.is_des() && key.len() == 16 {
            true => &key[..8],
            false => &[],
        };
        [key, again].concat().into()
    }

    fn is_des(&self) -> bool {
        self.ecb.block_size() == 8
    }

    /// Whether this plugin lets the key protect anything.
    fn is_strong(&self) -> bool {
        !self.is_des() || self.base.len() == 24
    }

    /// Whole blocks, in ECB or, with an IV, in CBC.
    fn encrypt(&self, iv: Option<&[u8]>, data: &[u8]) -> Result<Bytes, BackendError> {
        self.encrypt_with(&self.key, iv, data)
    }

    fn encrypt_with(
        &self,
        key: &[u8],
        iv: Option<&[u8]>,
        data: &[u8],
    ) -> Result<Bytes, BackendError> {
        let cipher = if iv.is_some() { self.cbc } else { self.ecb };
        Run::start(cipher, Mode::Encrypt, key, iv, false, &[])
            .and_then(|mut run| run.finish(data, None))
            .map_err(failed)
    }

    /// Two values one after the other, each encrypted: the halves of a key.
    fn halves(&self, one: &[u8], other: &[u8]) -> Result<Bytes, BackendError> {
        self.encrypt(None, &[one, other].concat())
    }
}

/// PBKDF2 (RFC 8018, section 5.2). That of OpenSSL does not stop, and a password may ask for a
/// second of a processor or more: this one looks at the time as it goes.
fn pbkdf2(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    digest: MessageDigest,
    bytes: usize,
    until: Instant,
) -> Result<Bytes, BackendError> {
    // The two halves of an HMAC with this key (RFC 2104), begun once for all.
    let mut key = Bytes::new(vec![0; digest.block_size()]);
    match password.len() > key.len() {
        true => {
            let hash = openssl::hash::hash(digest, password).map_err(failed)?;
            key[..hash.len()].copy_from_slice(&hash);
        }
        false => key[..password.len()].copy_from_slice(password),
    }
    let begun = |with: u8| {
        let pad = Bytes::new(key.iter().map(|byte| byte ^ with).collect());
        let mut hasher = Hasher::new(digest)?;
        hasher.update(&pad)?;
        Ok(hasher)
    };
    let (inner, outer) = (begun(0x36).map_err(failed)?, begun(0x5C).map_err(failed)?);
    let hmac = |parts: &[&[u8]]| {
        let (mut inner, mut outer) = (inner.clone(), outer.clone());
        parts.iter().try_for_each(|part| inner.update(part))?;
        outer.update(&inner.finish()?)?;
        outer.finish()
    };
    let mut out = Bytes::new(Vec::with_capacity(bytes + digest.size()));
    for block in 1_u32.. {
        if out.len() >= bytes {
            break;
        }
        let mut last = hmac(&[salt, &block.to_be_bytes()]).map_err(failed)?;
        let mut sum = Bytes::new(last.to_vec());
        for iteration in 1..iterations {
            if iteration % 1000 == 0 && Instant::now() >= until {
                return Err(error(ErrorKind::Unavailable, "the deadline had passed"));
            }
            last = hmac(&[&last]).map_err(failed)?;
            sum.iter_mut()
                .zip(last.iter())
                .for_each(|(sum, byte)| *sum ^= byte);
        }
        out.extend_from_slice(&sum);
    }
    out.truncate(bytes);
    Ok(out)
}

/// The hash of a request: SHA-2 or SHA-3.
struct Hash {
    md: &'static MdRef,
    /// The same, for PBKDF2.
    digest: MessageDigest,
}

fn hash_of(req: &DeriveKey<'_>) -> Result<Hash, BackendError> {
    let of = |md, digest| Ok(Hash { md, digest });
    match req.parameters.hashing_algorithm.and_then(Enumerated::known) {
        Some(HashingAlgorithm::Sha224) => of(Md::sha224(), MessageDigest::sha224()),
        Some(HashingAlgorithm::Sha256) => of(Md::sha256(), MessageDigest::sha256()),
        Some(HashingAlgorithm::Sha384) => of(Md::sha384(), MessageDigest::sha384()),
        Some(HashingAlgorithm::Sha512) => of(Md::sha512(), MessageDigest::sha512()),
        Some(HashingAlgorithm::Sha3_224) => of(Md::sha3_224(), MessageDigest::sha3_224()),
        Some(HashingAlgorithm::Sha3_256) => of(Md::sha3_256(), MessageDigest::sha3_256()),
        Some(HashingAlgorithm::Sha3_384) => of(Md::sha3_384(), MessageDigest::sha3_384()),
        Some(HashingAlgorithm::Sha3_512) => of(Md::sha3_512(), MessageDigest::sha3_512()),
        _ => Err(unsupported(
            "the plugin derives with the hashes of SHA-2 and SHA-3",
        )),
    }
}

/// An HMAC or a CMAC with the base.
enum Function<'a> {
    Hmac(&'static MdRef, &'a [u8]),
    Cmac(Block<'a>),
}

impl<'a> Function<'a> {
    fn of(
        spec: &KeySpec,
        base: &'a [u8],
        req: &DeriveKey<'_>,
    ) -> Result<Function<'a>, BackendError> {
        match req.parameters.block_cipher_mode {
            None => Ok(Function::Hmac(hash_of(req)?.md, base)),
            Some(mode) if mode == BlockCipherMode::Cmac => {
                let block = Block::of(spec, base)?;
                match block.is_strong() {
                    true => Ok(Function::Cmac(block)),
                    false => Err(unsupported("with 3DES, a key of 168 bits makes a CMAC")),
                }
            }
            Some(_) => Err(unsupported("the function is an HMAC or a CMAC")),
        }
    }

    fn make(&self, data: &[&[u8]]) -> Result<Bytes, BackendError> {
        let make = || {
            let key = match self {
                Function::Hmac(_, base) => PKey::hmac(base)?,
                Function::Cmac(block) => PKey::cmac(&block.cbc, &block.key)?,
            };
            let mut mac = MdCtx::new()?;
            let md = match self {
                Function::Hmac(md, _) => Some(*md),
                Function::Cmac(_) => None,
            };
            mac.digest_sign_init(md, &key)?;
            for part in data {
                mac.digest_sign_update(part)?;
            }
            let mut made = Bytes::default();
            mac.digest_sign_final_to_vec(&mut made)?;
            Ok(made)
        };
        make().map_err(failed)
    }
}

/// NIST SP 800-108 Rev. 1, section 4: counter mode, feedback mode and double pipeline, with a
/// counter of 32 bits before the fixed input data.
fn sp_800_108(
    function: &Function<'_>,
    req: &DeriveKey<'_>,
    bytes: usize,
) -> Result<Bytes, BackendError> {
    // Room for all of it at once: a buffer that grows leaves copies behind.
    let mut out = Bytes::new(Vec::with_capacity(bytes + 64));
    // K(i-1), or A(i).
    let mut last: Bytes = match req.method {
        DeriveMethod::Counter => Bytes::default(),
        DeriveMethod::Feedback => req.iv.unwrap_or_default().to_vec().into(),
        _ => req.data.to_vec().into(),
    };
    let mut counter = 0_u32;
    while out.len() < bytes {
        counter += 1;
        if req.method == DeriveMethod::DoublePipeline {
            last = function.make(&[&last])?;
        }
        let made = function.make(&[&last, &counter.to_be_bytes(), req.data])?;
        out.extend_from_slice(&made);
        if req.method == DeriveMethod::Feedback {
            last = made;
        }
    }
    Ok(out)
}

fn hkdf(base: &[u8], req: &DeriveKey<'_>, bytes: usize) -> Result<Bytes, BackendError> {
    let md = hash_of(req)?.md;
    if bytes > 255 * md.size() {
        return Err(too_long());
    }
    let derive = || {
        let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
        ctx.derive_init()?;
        ctx.set_hkdf_md(md)?;
        ctx.set_hkdf_key(base)?;
        if let Some(salt) = req.salt.filter(|salt| !salt.is_empty()) {
            ctx.set_hkdf_salt(salt)?;
        }
        if !req.data.is_empty() {
            ctx.add_hkdf_info(req.data)?;
        }
        let mut out = Bytes::new(vec![0; bytes]);
        ctx.derive(Some(&mut out))?;
        Ok(out)
    };
    derive().map_err(failed)
}

/// What the owner of the base and the other party agree on: the coordinate *x*.
fn agree(base: &[u8], req: &DeriveKey<'_>) -> Result<Bytes, BackendError> {
    let own = PrivateKey::read(base).filter(|own| own.key.id() == Id::EC);
    let own = own.ok_or_else(|| bad("the base is no private key on a curve"))?;
    let agree = || {
        let peer = PKey::public_key_from_der(req.public_key.unwrap_or_default())?;
        // On the curve, and not the point at infinity.
        peer.ec_key()?.check_key()?;
        let mut deriver = Deriver::new(&own.key)?;
        deriver.set_peer(&peer)?;
        deriver.derive_to_vec().map(Bytes::new)
    };
    agree().map_err(|_: ErrorStack| bad("the public key is not one on the curve of the base"))
}

/// ASC X9.24-1, annex A.6, and ASC X9.24-3, section 6.3.
fn initial_key(block: &Block<'_>, data: &[u8]) -> Result<Bytes, BackendError> {
    if block.is_des() {
        let serial = data.first_chunk::<8>().filter(|serial| {
            let counts = serial[7] & 0x1F != 0 || data[8..].iter().any(|byte| *byte != 0);
            data.len() == 10 && !counts && block.base.len() == 16
        });
        let serial = serial.ok_or_else(|| {
            bad("a Key Serial Number has ten bytes, and its transaction counter is zero")
        })?;
        let left = block.encrypt(None, serial)?;
        let mut changed = Bytes::new(block.base.to_vec());
        for half in changed.chunks_mut(8) {
            half[..4].iter_mut().for_each(|byte| *byte ^= 0xC0);
        }
        let right = block.encrypt_with(&block.whole(&changed), None, serial)?;
        return Ok([&left[..], &right].concat().into());
    }
    if data.len() != 8 {
        return Err(bad("an Initial Key ID has eight bytes"));
    }
    // The version, the number of the block, "key derivation, initial key" (8001), the
    // algorithm of the key (2, 3 and 4 are AES of 128, 192 and 256 bits) and its bits.
    let bytes = block.base.len();
    let bits = (bytes as u16 * 8).to_be_bytes();
    let of = |number| [1, number, 0x80, 1, 0, bytes as u8 / 8, bits[0], bits[1]];
    block.halves(&[&of(1), data].concat(), &[&of(2), data].concat())
}

/// EMV Book 2, annex A1.4: the key of a card, by its account and its sequence number.
fn card_key(block: &Block<'_>, method: DeriveMethod, data: &[u8]) -> Result<Bytes, BackendError> {
    let of_aes = method == DeriveMethod::EmvCardKeyC;
    if of_aes == block.is_des() {
        return Err(unsupported(
            "the options A and B are of 3DES, and C is of AES",
        ));
    }
    let mut digits: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(data.len() * 2));
    digits.extend(data.iter().flat_map(|two| [two >> 4, two & 15]));
    digits.pop_if(|last| *last == 15);
    if !(3..=32).contains(&digits.len()) || digits.iter().any(|digit| *digit > 9) {
        return Err(bad(
            "the data is not the digits of an account and its sequence number",
        ));
    }
    // Two of the digits are of the sequence number: with an account of 16 or fewer, the option B is
    // the option A.
    if method == DeriveMethod::EmvCardKeyB && digits.len() > 18 {
        // The hash of all the digits, with a zero before them if they are odd; and of it, the
        // first sixteen that are decimal, and then the letters as 0 to 5.
        let whole = packed(&digits, digits.len().next_multiple_of(2));
        let sum = openssl::sha::sha1(&whole);
        let of_the_sum = || sum.iter().flat_map(|two| [two >> 4, two & 15]);
        let mut chosen: Vec<u8> = of_the_sum().filter(|digit| *digit < 10).collect();
        chosen.extend(
            of_the_sum()
                .filter(|digit| *digit > 9)
                .map(|digit| digit - 10),
        );
        chosen.truncate(16);
        digits = chosen.into();
    }
    let value = packed(&digits, 2 * block.ecb.block_size());
    let turned: Bytes = value.iter().map(|byte| !byte).collect::<Vec<_>>().into();
    block.halves(&value, &turned)
}

/// The last `count` digits, or as many with zeros before them, two in a byte.
fn packed(digits: &[u8], count: usize) -> Bytes {
    let from = digits.len().saturating_sub(count);
    let mut all = Bytes::new(vec![0; count - (digits.len() - from)]);
    all.extend_from_slice(&digits[from..]);
    all.chunks(2)
        .map(|two| two[0] << 4 | two[1])
        .collect::<Vec<_>>()
        .into()
}

/// EMV Book 2, annex A1.3: the common session key.
fn session_key(block: &Block<'_>, data: &[u8]) -> Result<Bytes, BackendError> {
    let size = block.ecb.block_size();
    if data.len() != size {
        return Err(bad("the diversification value is a block"));
    }
    if block.base.len() == size {
        return block.encrypt(None, data);
    }
    let with = |third| {
        let mut value = data.to_vec();
        value[2] = third;
        value
    };
    block.halves(&with(0xF0), &with(0x0F))
}

fn too_long() -> BackendError {
    bad("the new key is longer than what the method gives")
}

/// Gives each byte of a key of 3DES its parity, and refuses one that is one of DES twice.
pub(crate) fn as_des(key: &mut [u8]) -> Result<(), BackendError> {
    for byte in &mut *key {
        *byte ^= u8::from(byte.count_ones().is_multiple_of(2));
    }
    let parts: Vec<&[u8]> = key.chunks(8).collect();
    let alike = |(at, part): (usize, &&[u8])| {
        parts[..at]
            .iter()
            .any(|other| openssl::memcmp::eq(other, part))
    };
    match parts.iter().enumerate().any(alike) {
        true => Err(bad("two of the keys of DES in the new one are the same")),
        false => Ok(()),
    }
}

/// The bytes of the new key, which has `bytes`.
pub(crate) fn derive(
    spec: &KeySpec,
    base: &[u8],
    req: &DeriveKey<'_>,
    bytes: usize,
    until: Instant,
) -> Result<Bytes, BackendError> {
    use DeriveMethod as M;
    let mut key = match req.method {
        M::Encrypt => {
            let block = Block::of(spec, base)?;
            if !block.is_strong() {
                let why = "a key of 3DES of 112 bits encrypts nothing here";
                return Err(unsupported(why));
            }
            let size = block.ecb.block_size();
            let mode = req.parameters.block_cipher_mode.and_then(Enumerated::known);
            match (mode, req.iv) {
                (Some(BlockCipherMode::Ecb), None) => {}
                (Some(BlockCipherMode::Cbc), Some(iv)) if iv.len() == size => {}
                (Some(BlockCipherMode::Ecb | BlockCipherMode::Cbc), _) => {
                    return Err(bad("CBC has an IV of a block, and ECB has none"));
                }
                _ => return Err(unsupported("a key is derived in ECB or in CBC")),
            }
            if !req.data.len().is_multiple_of(size) {
                return Err(bad("the data is whole blocks"));
            }
            block.encrypt(req.iv, req.data)?
        }
        M::Hash => {
            let hash = || {
                let mut ctx = MdCtx::new()?;
                ctx.digest_init(hash_of(req).map_err(|_| ErrorStack::get())?.md)?;
                ctx.digest_update(base)?;
                let mut out = Bytes::new(vec![0; ctx.size()]);
                ctx.digest_final(&mut out)?;
                Ok(out)
            };
            hash_of(req)?;
            hash().map_err(failed)?
        }
        M::Hmac => Function::Hmac(hash_of(req)?.md, base).make(&[req.data])?,
        M::Counter | M::Feedback | M::DoublePipeline => {
            sp_800_108(&Function::of(spec, base, req)?, req, bytes)?
        }
        M::Hkdf => hkdf(base, req, bytes)?,
        M::Pbkdf2 => {
            let salt = req.salt.ok_or_else(|| bad("PBKDF2 has a salt"))?;
            pbkdf2(
                base,
                salt,
                req.iterations,
                hash_of(req)?.digest,
                bytes,
                until,
            )?
        }
        M::Agree => {
            let agreed = agree(base, req)?;
            if req.new.spec.class != KeyClass::SecretData || agreed.len() != bytes {
                return Err(bad("what two keys agree on is secret data, whole"));
            }
            agreed
        }
        M::DukptInitialKey => initial_key(&Block::of(spec, base)?, req.data)?,
        M::EmvCardKeyA | M::EmvCardKeyB | M::EmvCardKeyC => {
            card_key(&Block::of(spec, base)?, req.method, req.data)?
        }
        M::EmvSessionKey => session_key(&Block::of(spec, base)?, req.data)?,
        _ => return Err(unsupported("the plugin does not know this method")),
    };
    if key.len() < bytes {
        return Err(too_long());
    }
    key.truncate(bytes);
    if req.new.spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into()) {
        as_des(&mut key)?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
    use kmipkit_plugin::{CreateKey, ObjectId};

    use std::time::Duration;

    use super::*;

    type A = CryptographicAlgorithm;
    type M = DeriveMethod;

    fn bytes(text: &str) -> Vec<u8> {
        let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
        (0..text.len()).step_by(2).map(digit).collect()
    }

    fn spec(algorithm: Option<A>, bytes: usize) -> KeySpec {
        let class = match algorithm {
            Some(_) => KeyClass::Symmetric,
            None => KeyClass::SecretData,
        };
        let bits = match algorithm {
            Some(A::TripleDes) => bytes * 7,
            _ => bytes * 8,
        };
        KeySpec::new(class, algorithm.map(Into::into), bits as u32)
    }

    fn sha256() -> CryptographicParameters {
        CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256)
    }

    /// A key of this many bytes, of the algorithm of its base if it is of payments.
    fn ask(
        method: M,
        (algorithm, base): (Option<A>, &str),
        parameters: &CryptographicParameters,
        data: &str,
        size: usize,
        change: impl Fn(&mut DeriveKey<'_>),
    ) -> Result<Vec<u8>, ErrorKind> {
        let (base, data) = (bytes(base), bytes(data));
        let of_payments = matches!(
            method,
            M::DukptInitialKey
                | M::EmvCardKeyA
                | M::EmvCardKeyB
                | M::EmvCardKeyC
                | M::EmvSessionKey
        );
        let new = spec(algorithm.filter(|_| of_payments), size);
        let new = CreateKey::new(ObjectId("new".to_owned()), new, Default::default(), true);
        let mut request = DeriveKey::new(new, method, parameters, &data);
        change(&mut request);
        let until = Instant::now() + Duration::from_secs(60);
        derive(&spec(algorithm, base.len()), &base, &request, size, until)
            .map(|key| key.to_vec())
            .map_err(|error| error.kind)
    }

    /// NIST's examples of SP 800-108 in counter mode, RFC 5869 (A.1) and RFC 7914 (section 11).
    #[test]
    fn the_standard_methods_give_the_published_keys() {
        let counter = "01322b96b30acd197979444e468e1c5c6859bf1b1cf951b7e725303e237e46b864a145fab25e\
                       517b08f8683d0315bb2911d80a0e8aba17f3b413faac";
        let key = "dd1d91b7d90b2bd3138533ce92b272fbf8a369316aefe242e659cc0ae238afe0";
        let made = ask(M::Counter, (None, key), &sha256(), counter, 16, |_| {});
        assert_eq!(made, Ok(bytes("10621342bfb0fd40046c0e29f2cfdbf0")));
        let cmac = CryptographicParameters::new()
            .cryptographic_algorithm(A::Aes)
            .block_cipher_mode(BlockCipherMode::Cmac);
        let data = "4fce5942832a390aa1cbe8a0bf9d202cb799e986c9d6b51f45e4d597a6b57f06a4ebfec6467335d1\
                    16b7f5f9c5b954062f661820f5db2a5bbb3e0625";
        let base = (Some(A::Aes), "695f1b1a16c949cea51cdf2554ec9d42");
        let made = ask(M::Counter, base, &cmac, data, 32, |_| {});
        let expected = "d34b601ec18c34dfa0f9e0b7523e218bdddb9befe8d08b6c0202d75ace0dba89";
        assert_eq!(made, Ok(bytes(expected)));

        let ikm = "0b".repeat(22);
        let salt = bytes("000102030405060708090a0b0c");
        let hkdf = |size| {
            let info = "f0f1f2f3f4f5f6f7f8f9";
            ask(M::Hkdf, (None, &ikm), &sha256(), info, size, |request| {
                // It lives as long as the test.
                request.salt = Some(Box::leak(salt.clone().into_boxed_slice()));
            })
        };
        let expected = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887\
                        185865";
        assert_eq!(hkdf(42), Ok(bytes(expected)));
        assert!(hkdf(255 * 32).is_ok());
        assert_eq!(hkdf(255 * 32 + 1), Err(ErrorKind::BadParameters));

        let password = |request: &mut DeriveKey<'_>| {
            request.salt = Some(b"salt");
            request.iterations = 1;
        };
        let made = ask(
            M::Pbkdf2,
            (None, "706173737764"),
            &sha256(),
            "",
            64,
            password,
        );
        let expected = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
                        49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";
        assert_eq!(made, Ok(bytes(expected)));
    }

    /// The same as OpenSSL, for any length; and it stops when its time is over.
    #[test]
    fn a_password_is_worked_on_until_the_deadline_and_no_longer() {
        let far = Instant::now() + Duration::from_secs(60);
        for (digest, password, bytes) in [
            (MessageDigest::sha256(), &[7; 20][..], 32),
            (MessageDigest::sha512(), &[7; 200], 65),
            (MessageDigest::sha224(), &[], 64),
        ] {
            let mut expected = vec![0; bytes];
            openssl::pkcs5::pbkdf2_hmac(password, b"a salt", 1234, digest, &mut expected).unwrap();
            let made = pbkdf2(password, b"a salt", 1234, digest, bytes, far).unwrap();
            assert_eq!(*made, expected);
        }
        let begun = Instant::now();
        let soon = begun + Duration::from_millis(20);
        let digest = MessageDigest::sha256();
        let stopped = pbkdf2(b"password", b"a salt", 1_000_000_000, digest, 32, soon);
        assert_eq!(
            stopped.map_err(|error| error.kind),
            Err(ErrorKind::Unavailable)
        );
        assert!(begun.elapsed() < Duration::from_secs(5));
    }

    /// Those of ASC X9.24-1 and X9.24-3 for the initial key, and of the library `pyemv` for a card
    /// and its session.
    #[test]
    fn the_methods_of_payments_give_the_published_keys() {
        let nothing = CryptographicParameters::new();
        let des = (Some(A::TripleDes), "0123456789ABCDEFFEDCBA9876543210");
        let aes = (Some(A::Aes), "FEDCBA9876543210F1F1F1F1F1F1F1F1");
        let odd = |text: &str| {
            let mut key = bytes(text);
            as_des(&mut key).unwrap();
            key
        };
        let card = "1234567890123456701F";
        for (method, base, data, key) in [
            (
                M::DukptInitialKey,
                des,
                "FFFF9876543210E00000",
                odd("6AC292FAA1315B4D858AB3A3D7D5933A"),
            ),
            (
                M::DukptInitialKey,
                aes,
                "1234567890123456",
                bytes("1273671EA26AC29AFA4D1084127652A1"),
            ),
            (
                M::EmvCardKeyA,
                des,
                card,
                bytes("73AD54688CEF2934B0979857E3C719F1"),
            ),
            (
                M::EmvCardKeyB,
                des,
                card,
                bytes("AD406D7F6D7570916D75E5DCAB8CF737"),
            ),
            (
                M::EmvSessionKey,
                des,
                "001C000000000000",
                bytes("E9FB384AF807B940FEDCEA613461B0C4"),
            ),
        ] {
            let made = ask(method, base, &nothing, data, 16, |_| {});
            assert_eq!(made, Ok(key), "{method:?}");
        }
        // Accounts of 15, 16, 17 and 19 digits, with the sequence number 01. The option B is
        // another only above 16.
        for (data, a, b) in [
            (
                "12345678901234501F",
                "0275CDC8570E3BDFF231619285D3649D",
                None,
            ),
            (
                "123456789012345601",
                "A7CD8A644A2FA829D0675210C4B001F1",
                None,
            ),
            (
                card,
                "73AD54688CEF2934B0979857E3C719F1",
                Some("AD406D7F6D7570916D75E5DCAB8CF737"),
            ),
            (
                "123456789012345678901F",
                "68FBA7045B25E50B9E43915D944A6BC2",
                Some("BA382F7FDA3D38FD1CE531348C9EEC25"),
            ),
        ] {
            for (method, key) in [(M::EmvCardKeyA, a), (M::EmvCardKeyB, b.unwrap_or(a))] {
                let made = ask(method, des, &nothing, data, 16, |_| {});
                assert_eq!(made, Ok(bytes(key)), "{method:?} {data}");
            }
        }
        let kind = |method, base, data| ask(method, base, &nothing, data, 16, |_| {}).unwrap_err();
        let bad = ErrorKind::BadParameters;
        assert_eq!(kind(M::DukptInitialKey, des, "FFFF9876543210E00001"), bad);
        assert_eq!(kind(M::DukptInitialKey, des, "FFFF9876"), bad);
        assert_eq!(kind(M::EmvCardKeyA, des, "12A4"), bad);
        assert_eq!(
            kind(M::EmvCardKeyA, aes, card),
            ErrorKind::UnsupportedParameters
        );
    }

    #[test]
    fn a_short_key_of_3des_derives_nothing_by_encrypting() {
        let ecb = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Ecb);
        let data = "00112233445566778899AABBCCDDEEFF";
        let key = "0123456789ABCDEFFEDCBA9876543210";
        let of = |key: &str| {
            ask(
                M::Encrypt,
                (Some(A::TripleDes), key),
                &ecb,
                data,
                16,
                |_| {},
            )
        };
        assert_eq!(of(key), Err(ErrorKind::UnsupportedParameters));
        assert!(of(&format!("{key}89ABCDEF01234567")).is_ok());
    }
}
