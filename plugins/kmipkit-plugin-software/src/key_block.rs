//! Key blocks of ASC X9.143, which was TR-31 before: version D, under AES (ISO 20038
//! says the same), and version B, under 3DES.
//!
//! A block is its header, in the clear, and after it, in hexadecimal, the key
//! encrypted and a MAC. Both versions bind the two: the MAC is of the header and the
//! key, and is the IV that encrypts. Each uses two keys of its own, which come from
//! the one that wraps by CMAC. OpenSSL computes all of it.
//!
//! What is encrypted is the length of the key, in bits and in two bytes, the key, and
//! random bytes up to a length that is the same for every key of its algorithm: a
//! block does not say that its key is a short one.

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm;
use kmipkit_plugin::{
    BackendError, CheckMethod, CheckValue, ErrorKind, KeyBlock, KeyBlockHeader, KeyClass, KeySpec,
    Wrapped,
};
use openssl::error::ErrorStack;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};
use zeroize::Zeroizing;

use crate::cipher::key_bytes;
use crate::{error, mac};

/// The one answer to a block that does not open: whatever was wrong with it.
fn does_not_open() -> BackendError {
    error(ErrorKind::CryptoFailure, "the key block does not open")
}

fn failed(_: ErrorStack) -> BackendError {
    error(ErrorKind::Internal, "OpenSSL did not make the key block")
}

/// The key that wraps, as the version of its blocks uses it.
struct Version {
    name: char,
    /// The bytes of a block of its cipher, and of the MAC.
    block: usize,
    /// How the standard numbers the algorithm of the key that wraps, and its length in
    /// bits, parity included.
    derives: [u8; 4],
}

/// The bits of security of a key (NIST SP 800-57 Part 1 Rev. 5, table 2).
fn strength(spec: &KeySpec) -> u32 {
    match spec.algorithm.and_then(Enumerated::known) {
        Some(CryptographicAlgorithm::Aes) => spec.length_bits,
        Some(CryptographicAlgorithm::TripleDes) if spec.length_bits == 168 => 112,
        Some(CryptographicAlgorithm::TripleDes) => 80,
        _ => 0,
    }
}

/// The *Algorithm* of a key in its block. `None`: the plugin puts none like it in one.
fn letter(spec: &KeySpec) -> Option<char> {
    match spec.algorithm.and_then(Enumerated::known)? {
        CryptographicAlgorithm::Aes => Some('A'),
        CryptographicAlgorithm::TripleDes => Some('T'),
        _ => None,
    }
}

/// What a key with this many bytes is, by the letter of its block.
fn spec_of(letter: char, bytes: usize) -> Option<KeySpec> {
    let (algorithm, bits) = match (letter, bytes) {
        ('A', 16 | 24 | 32) => (CryptographicAlgorithm::Aes, bytes * 8),
        ('T', 16) => (CryptographicAlgorithm::TripleDes, 112),
        ('T', 24) => (CryptographicAlgorithm::TripleDes, 168),
        _ => return None,
    };
    let bits = u32::try_from(bits).ok()?;
    Some(KeySpec::new(
        KeyClass::Symmetric,
        Some(algorithm.into()),
        bits,
    ))
}

/// 3DES with two keys is that with three whose last one is the first.
fn three(key: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut all = Zeroizing::new(Vec::with_capacity(32));
    all.extend_from_slice(key);
    if key.len() == 16 {
        all.extend_from_slice(&key[..8]);
    }
    all
}

impl Version {
    fn of(kek: &KeySpec) -> Option<Version> {
        let (name, block, derives) = match (letter(kek)?, kek.length_bits) {
            ('A', 128) => ('D', 16, [0, 2, 0, 0x80]),
            ('A', 192) => ('D', 16, [0, 3, 0, 0xC0]),
            ('A', 256) => ('D', 16, [0, 4, 1, 0]),
            ('T', 112) => ('B', 8, [0, 0, 0, 0x80]),
            ('T', 168) => ('B', 8, [0, 1, 0, 0xC0]),
            _ => return None,
        };
        Some(Version {
            name,
            block,
            derives,
        })
    }

    fn cbc(&self, key: &[u8]) -> (Cipher, Zeroizing<Vec<u8>>) {
        match (self.name, key.len()) {
            ('B', _) => (Cipher::des_ede3_cbc(), three(key)),
            (_, 16) => (Cipher::aes_128_cbc(), key.to_vec().into()),
            (_, 24) => (Cipher::aes_192_cbc(), key.to_vec().into()),
            _ => (Cipher::aes_256_cbc(), key.to_vec().into()),
        }
    }

    fn cmac(&self, key: &[u8], data: &[&[u8]]) -> Result<Vec<u8>, ErrorStack> {
        let (cipher, key) = self.cbc(key);
        let key = PKey::cmac(&cipher, &key)?;
        let mut signer = Signer::new_without_digest(&key)?;
        data.iter().try_for_each(|data| signer.update(data))?;
        signer.sign_to_vec()
    }

    /// The key that encrypts, or the one that makes the MAC.
    fn derived(&self, kek: &[u8], mac: bool) -> Result<Zeroizing<Vec<u8>>, ErrorStack> {
        // As long as the one it comes from.
        let mut key = Zeroizing::new(Vec::with_capacity(48));
        for counter in 1..=3 {
            if key.len() >= kek.len() {
                break;
            }
            let [algorithm_high, algorithm, bits_high, bits] = self.derives;
            let data = [
                counter,
                0,
                u8::from(mac),
                0,
                algorithm_high,
                algorithm,
                bits_high,
                bits,
            ];
            let part = Zeroizing::new(self.cmac(kek, &[&data])?);
            key.extend_from_slice(&part);
        }
        key.truncate(kek.len());
        Ok(key)
    }

    fn crypt(
        &self,
        key: &[u8],
        mode: Mode,
        iv: &[u8],
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ErrorStack> {
        let (cipher, key) = self.cbc(key);
        let mut crypter = Crypter::new(cipher, mode, &key, Some(iv))?;
        crypter.pad(false);
        let mut out = Zeroizing::new(vec![0; data.len() + self.block]);
        let done = crypter.update(data, &mut out)?;
        let done = done + crypter.finalize(&mut out[done..])?;
        out.truncate(done);
        Ok(out)
    }
}

/// Wraps a key in a key block, under another.
pub(crate) fn wrap(
    (kek_spec, kek): (&KeySpec, &[u8]),
    header: &KeyBlockHeader,
    (spec, key): (&KeySpec, &[u8]),
) -> Result<Wrapped, BackendError> {
    let unsupported = |why: &str| error(ErrorKind::UnsupportedParameters, why);
    let version = Version::of(kek_spec)
        .ok_or_else(|| unsupported("a key block is made under a key of AES or of 3DES"))?;
    let letter = letter(spec)
        .ok_or_else(|| unsupported("the plugin puts keys of AES and of 3DES in a key block"))?;
    if strength(kek_spec) < strength(spec) {
        return Err(unsupported(
            "the key that wraps is weaker than the one it would wrap",
        ));
    }
    let longest = if letter == 'A' { 32 } else { 24 };
    let bytes = (2_usize + longest).next_multiple_of(version.block);
    let mut clear = Zeroizing::new(vec![0; bytes]);
    let bits = u16::try_from(key.len() * 8).map_err(|_| unsupported("the key is too long"))?;
    openssl::rand::rand_bytes(&mut clear).map_err(failed)?;
    clear[..2].copy_from_slice(&bits.to_be_bytes());
    clear[2..2 + key.len()].copy_from_slice(key);

    let written = header.written(
        version.name,
        letter,
        2 * (bytes + version.block),
        version.block,
    );
    let written = written.ok_or_else(|| unsupported("a key block cannot say this of a key"))?;
    let sealed = || {
        let with = version.derived(kek, true)?;
        let mac = version.cmac(&with, &[written.as_bytes(), &clear])?;
        let with = version.derived(kek, false)?;
        let sealed = version.crypt(&with, Mode::Encrypt, &mac, &clear)?;
        Ok((sealed, mac))
    };
    let (sealed, mac) = sealed().map_err(failed)?;
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02X}")).collect() };
    let mut wrapped = Wrapped::new(format!("{written}{}{}", hex(&sealed), hex(&mac)));
    wrapped.header = Some(header.clone());
    Ok(wrapped)
}

/// A key block, opened: what it says of its key, what the key is, and the key.
pub(crate) type Unwrapped = (KeyBlockHeader, KeySpec, Secret<Vec<u8>>);

/// Opens a key block with the key it was wrapped under.
pub(crate) fn unwrap(
    (kek_spec, kek): (&KeySpec, &[u8]),
    block: &[u8],
) -> Result<Unwrapped, BackendError> {
    let version = Version::of(kek_spec).ok_or_else(|| {
        let why = "a key block is opened with a key of AES or of 3DES";
        error(ErrorKind::UnsupportedParameters, why)
    })?;
    let opened = || {
        let block = KeyBlock::read(block).filter(|block| block.version == version.name)?;
        let digits = block.rest.as_bytes().as_chunks::<2>();
        let digit = |byte: u8| char::from(byte).to_digit(16);
        let byte = |pair: &[u8; 2]| u8::try_from(digit(pair[0])? * 16 + digit(pair[1])?).ok();
        let rest: Vec<u8> = digits.0.iter().map(byte).collect::<Option<_>>()?;
        let (sealed, mac) = rest.split_at(rest.len().checked_sub(version.block)?);
        let whole = !sealed.is_empty() && sealed.len().is_multiple_of(version.block);
        if !whole || !digits.1.is_empty() {
            return None;
        }
        let with = version.derived(kek, false).ok()?;
        let clear = version.crypt(&with, Mode::Decrypt, mac, sealed).ok()?;
        let with = version.derived(kek, true).ok()?;
        let right = version
            .cmac(&with, &[block.written.as_bytes(), &clear])
            .ok()?;
        // Before anything of what was decrypted is looked at.
        if !openssl::memcmp::eq(&right, mac) {
            return None;
        }
        let bits = usize::from(u16::from_be_bytes([clear[0], clear[1]]));
        let key = clear
            .get(2..2 + bits / 8)
            .filter(|_| bits.is_multiple_of(8))?;
        let spec = spec_of(block.algorithm, key.len())?;
        Some((block.header, spec, Secret::from(key)))
    };
    let (header, spec, key) = opened().ok_or_else(does_not_open)?;
    if strength(kek_spec) < strength(&spec) || key_bytes(&spec).is_none() {
        let why = "the key block has a key that is stronger than the one that wraps it";
        return Err(error(ErrorKind::UnsupportedParameters, why));
    }
    Ok((header, spec, key))
}

/// The check value of a key: with AES five bytes of the CMAC of zeros, and with 3DES
/// three of a block of zeros, encrypted (ASC X9.24-1, annex A). With a key of HMAC, three of
/// the HMAC of nothing. `None` for another key.
pub(crate) fn check_value(spec: &KeySpec, key: &[u8]) -> Option<CheckValue> {
    if let Some(mac) = mac::of_nothing(spec, key) {
        return Some(CheckValue::new(CheckMethod::Hmac, &mac[..3]));
    }
    let version = Version::of(spec)?;
    let zeros = [0; 16];
    let zeros = &zeros[..version.block];
    match version.name {
        'D' => {
            let mac = version.cmac(key, &[zeros]).ok()?;
            Some(CheckValue::new(CheckMethod::Cmac, &mac[..5]))
        }
        _ => {
            let sealed = version.crypt(key, Mode::Encrypt, zeros, zeros).ok()?;
            Some(CheckValue::new(CheckMethod::Zeros, &sealed[..3]))
        }
    }
}

/// Gives each byte of a DES key the bit that makes its ones odd: a device may refuse a
/// key without it.
pub(crate) fn with_parity(spec: &KeySpec, key: &mut [u8]) {
    if letter(spec) == Some('T') {
        for byte in key {
            *byte ^= u8::from(byte.count_ones().is_multiple_of(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::OptionalBlock;

    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        let digit = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
        (0..hex.len()).step_by(2).map(digit).collect()
    }

    fn aes(bytes: usize) -> KeySpec {
        spec_of('A', bytes).unwrap()
    }

    fn des(bytes: usize) -> KeySpec {
        spec_of('T', bytes).unwrap()
    }

    /// The examples of ANSI X9 TR-31:2018, sections A.7.2.2, A.7.3.2 and A.7.4; of ANSI
    /// X9.143:2021, sections 8.1 and 8.4.2; and of ISO 20038:2017, section B.3, whose key
    /// is that of the input of its MAC. They are as the public library `openemv/tr31` has
    /// them in `test/tr31_decrypt_test.c`, with these names.
    #[test]
    fn the_examples_of_the_standards_open() {
        let known = |kek_spec, kek: &str, block: &str, header: KeyBlockHeader, key: &str| {
            let key = bytes(key);
            let opened = unwrap((&kek_spec, &bytes(kek)), block.as_bytes());
            let (said, spec, opened) = opened.unwrap();
            assert_eq!((said, &opened[..]), (header, &key[..]), "{block}");
            spec
        };
        let of = |usage, mode, version: &str, exportability, optional: &[(&str, &str)]| {
            let mut header = KeyBlockHeader::new(usage, mode);
            (header.version_number, header.exportability) = (version.to_owned(), exportability);
            let optional = optional.iter().map(|(id, data)| OptionalBlock {
                id: (*id).to_owned(),
                data: (*data).to_owned(),
            });
            header.optional = optional.collect();
            header
        };
        let pin = || of("P0", 'E', "00", 'E', &[]);
        let base = || of("B0", 'X', "12", 'S', &[("KS", "00604B120F9292800000")]);
        let key = "3F419E1CB7079442AA37474C2EFBF8B8";

        // TR-31, A.7.2.2 and A.7.3.2; X9.143, 8.4.2.
        let block = "B0080P0TE00E000094B420079CC80BA3461F86FE26EFC4A3B8E4FA4C5F534117\
                     6EED7B727B8A248E";
        let kek = "DD7515F2BFC17F85CE48F3CA25CB21F6";
        assert_eq!(known(des(16), kek, block, pin(), key), des(16));
        let (kek, other) = (
            "1D22BF32387C600AD97F9B97A51311AC",
            "E8BC63E5479455E26577F715D587FE68",
        );
        let block = "B0104B0TX12S0100KS1800604B120F9292800000BB68BE8680A400D9191AD4EC\
                     E45B6E6C0D21C4738A52190E248719E24B433627";
        known(des(16), kek, block, base(), other);
        let block = "B0120B0TX12S0100KS1800604B120F929280000015CEB14B76D551F21EC43A75\
                     390FA118A98C6CB049E3B9E864A5F4A8B9A5108A6DB5635C95B042D7";
        known(des(16), kek, block, base(), other);

        // TR-31, A.7.4; X9.143, 8.1.
        let kek = "88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6";
        let block = "D0112P0AE00E0000B82679114F470F540165EDFBF7E250FCEA43F810D215F8D2\
                     07E2E417C07156A27E8E31DA05F7425509593D03A457DC34";
        assert_eq!(known(aes(32), kek, block, pin(), key), aes(16));
        let block = "D0144P0AE00E00002C77FA3F4A553BED6E88AE5C172A4166E3D4ACA8E2AC71C1\
                     58A476FAC12C13C3829DE55D3AB54C48F4C4FEF7AC75E90FC47F1B77E7B19A73\
                     ED46E64410082557";
        known(aes(32), kek, block, pin(), key);
        // ISO 20038, B.3.
        let kek = "3235362D62697420414553207772617070696E67202849534F20323030333829";
        let block = "D0112M3TV16N000018462FA5903B8D2B82FEE26B29713C0BE7ED81601087F122\
                     52093D06FC0A012C1CF769AD0E3E9E4877166AB013FC22B4";
        let header = of("M3", 'V', "16", 'N', &[]);
        let key = "767361707064642032454552206B6479";
        known(aes(32), kek, block, header, key);
    }

    #[test]
    fn every_key_comes_back_from_every_key_that_may_wrap_it() {
        let mut header = KeyBlockHeader::new("B0", 'X');
        header.optional = vec![OptionalBlock {
            id: "KS".to_owned(),
            data: "FFFF9876543210E00000".to_owned(),
        }];
        let specs = [aes(16), aes(24), aes(32), des(16), des(24)];
        let length = |spec: &KeySpec| key_bytes(spec).unwrap();
        for kek_spec in &specs {
            let kek = vec![0x5A; length(kek_spec)];
            for spec in &specs {
                let mut key: Vec<u8> = (0..length(spec) as u8).collect();
                with_parity(spec, &mut key);
                let wrapped = wrap((kek_spec, &kek), &header, (spec, &key));
                if strength(kek_spec) < strength(spec) {
                    let kind = wrapped.unwrap_err().kind;
                    assert_eq!(kind, ErrorKind::UnsupportedParameters);
                    continue;
                }
                let wrapped = wrapped.unwrap();
                let opened = unwrap((kek_spec, &kek), &wrapped.bytes).unwrap();
                assert_eq!(opened, (header.clone(), spec.clone(), key.into()));
                // The length says the algorithm, and not the key.
                let fixed = match (Version::of(kek_spec).unwrap().name, letter(spec)) {
                    ('D', Some('A')) => 176,
                    ('D', _) => 144,
                    _ => 120,
                };
                assert_eq!(wrapped.bytes.len(), fixed, "{kek_spec:?} {spec:?}");
                for at in 0..wrapped.bytes.len() {
                    let mut other = wrapped.bytes.clone();
                    other[at] = if other[at] == b'1' { b'2' } else { b'1' };
                    let refused = unwrap((kek_spec, &kek), &other).unwrap_err();
                    assert_eq!(refused, does_not_open(), "{at}");
                }
            }
        }
    }

    /// NIST's example of CMAC with AES-128 has no block of zeros; these two are what
    /// `openssl enc` and `openssl mac` give.
    #[test]
    fn a_check_value_is_cut_from_what_openssl_gives() {
        let key = bytes("0123456789ABCDEFFEDCBA9876543210");
        let value = check_value(&des(16), &key).unwrap();
        assert_eq!(value, CheckValue::new(CheckMethod::Zeros, bytes("08D7B4")));
        let value = check_value(&aes(16), &key).unwrap();
        assert_eq!((value.method, value.value.len()), (CheckMethod::Cmac, 5));
        let hmac = Some(CryptographicAlgorithm::HmacSha256.into());
        let hmac = KeySpec::new(KeyClass::Symmetric, hmac, 256);
        let of_nothing = CheckValue::new(CheckMethod::Hmac, bytes("DCC3C8"));
        assert_eq!(check_value(&hmac, &key), Some(of_nothing));
    }
}
