//! What each method of derivation gives, with OpenSSL: the published examples are in the
//! tests. The checker compares a backend with this, and the fake one derives with it.

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, HashingAlgorithm};
use kmipkit_plugin::{BackendError, DeriveKey, DeriveMethod, ErrorKind, KeyClass, KeySpec};
use openssl::derive::Deriver;
use openssl::error::ErrorStack;
use openssl::hash::{MessageDigest, hash};
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};

fn bad(why: &str) -> BackendError {
    BackendError::new(ErrorKind::BadParameters, why)
}

fn unsupported(why: &str) -> BackendError {
    BackendError::new(ErrorKind::UnsupportedParameters, why)
}

fn failed(error: ErrorStack) -> BackendError {
    BackendError::new(ErrorKind::Internal, format!("OpenSSL: {error}"))
}

/// A block cipher with its key.
struct Block {
    ecb: Cipher,
    cbc: Cipher,
    key: Vec<u8>,
}

impl Block {
    fn of(spec: &KeySpec, key: &[u8]) -> Result<Block, BackendError> {
        let known = spec.algorithm.and_then(Enumerated::known);
        let (ecb, cbc) = match (known, key.len()) {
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
        let mut key = key.to_vec();
        if key.len() == 16 && ecb.block_size() == 8 {
            key.extend_from_within(..8);
        }
        Ok(Block { ecb, cbc, key })
    }

    fn encrypt(&self, iv: Option<&[u8]>, data: &[u8]) -> Result<Vec<u8>, BackendError> {
        let cipher = if iv.is_some() { self.cbc } else { self.ecb };
        let encrypt = || {
            let mut crypter = Crypter::new(cipher, Mode::Encrypt, &self.key, iv)?;
            crypter.pad(false);
            let mut out = vec![0; data.len() + cipher.block_size()];
            let made = crypter.update(data, &mut out)?;
            out.truncate(made);
            Ok(out)
        };
        encrypt().map_err(failed)
    }
}

/// The hash a request names.
fn digest(req: &DeriveKey<'_>) -> Result<MessageDigest, BackendError> {
    match req.parameters.hashing_algorithm.and_then(Enumerated::known) {
        Some(HashingAlgorithm::Sha224) => Ok(MessageDigest::sha224()),
        Some(HashingAlgorithm::Sha256) => Ok(MessageDigest::sha256()),
        Some(HashingAlgorithm::Sha384) => Ok(MessageDigest::sha384()),
        Some(HashingAlgorithm::Sha512) => Ok(MessageDigest::sha512()),
        _ => Err(unsupported("the hashes of this are those of SHA-2")),
    }
}

fn hmac(md: MessageDigest, key: &[u8], data: &[u8]) -> Result<Vec<u8>, BackendError> {
    PKey::hmac(key)
        .and_then(|key| Signer::new(md, &key)?.sign_oneshot_to_vec(data))
        .map_err(failed)
}

/// The key of a card, of SP 800-108 or of a session, two halves of a value and of another.
fn halves(block: &Block, one: &[u8], other: &[u8]) -> Result<Vec<u8>, BackendError> {
    Ok([block.encrypt(None, one)?, block.encrypt(None, other)?].concat())
}

fn turned(data: &[u8]) -> Vec<u8> {
    data.iter().map(|byte| !byte).collect()
}

/// The digits of an account and of its sequence number, which an `F` may end.
fn digits(data: &[u8]) -> Result<Vec<u8>, BackendError> {
    let mut all: Vec<u8> = data
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .collect();
    if all.last() == Some(&15) {
        all.pop();
    }
    match all.len() > 2 && all.len() <= 32 && all.iter().all(|digit| *digit < 10) {
        true => Ok(all),
        false => Err(bad("the data is not an account and its sequence number")),
    }
}

/// The last `count` of these digits, two in a byte, with zeros before them.
fn packed(digits: &[u8], count: usize) -> Vec<u8> {
    let mut all = vec![0; count.saturating_sub(digits.len())];
    all.extend_from_slice(&digits[digits.len().saturating_sub(count)..]);
    all.chunks(2).map(|two| two[0] << 4 | two[1]).collect()
}

/// The sixteen digits of the option B: the decimal ones of a hash, and then the letters.
fn decimalised(digits: &[u8]) -> Result<Vec<u8>, BackendError> {
    let whole = packed(digits, digits.len().next_multiple_of(2));
    let sum = hash(MessageDigest::sha1(), &whole).map_err(failed)?;
    let of_the_sum = || sum.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    let first = of_the_sum().filter(|digit| *digit < 10);
    let then = of_the_sum()
        .filter(|digit| *digit >= 10)
        .map(|letter| letter - 10);
    Ok(first.chain(then).take(16).collect())
}

/// The key that `join_key` makes of these parts: their exclusive or, with the parity of DES.
///
/// # Errors
///
/// [`BadParameters`](ErrorKind::BadParameters): they are not of one length, two are the same, or
/// the key of 3DES has the same key of DES twice.
pub fn joined(spec: &KeySpec, parts: &[&[u8]]) -> Result<Vec<u8>, BackendError> {
    let mask = match spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into()) {
        true => 0xFE,
        false => 0xFF,
    };
    let bare = |part: &&[u8]| part.iter().map(|byte| byte & mask).collect::<Vec<_>>();
    let parts: Vec<Vec<u8>> = parts.iter().map(bare).collect();
    let mut key = vec![0; parts.first().map_or(0, Vec::len)];
    for (at, part) in parts.iter().enumerate() {
        if part.len() != key.len() || parts[..at].contains(part) {
            return Err(bad(
                "the parts of a key have its length, and are not the same",
            ));
        }
        key.iter_mut().zip(part).for_each(|(a, b)| *a ^= b);
    }
    if mask == 0xFE {
        as_des(&mut key)?;
    }
    Ok(key)
}

/// Gives each byte of a key of DES its parity, and refuses one that is weaker than it says.
fn as_des(key: &mut [u8]) -> Result<(), BackendError> {
    for byte in &mut *key {
        *byte ^= u8::from(byte.count_ones().is_multiple_of(2));
    }
    let mut parts: Vec<&[u8]> = key.chunks(8).collect();
    let count = parts.len();
    parts.sort_unstable();
    parts.dedup();
    match parts.len() == count {
        true => Ok(()),
        false => Err(bad("two of the keys of DES in the new one are the same")),
    }
}

/// The new key of a request, from a base that is this one with these bytes. The hashes it
/// knows are those of SHA-2.
pub fn derived(spec: &KeySpec, base: &[u8], req: &DeriveKey<'_>) -> Result<Vec<u8>, BackendError> {
    let new = &req.new.spec;
    let is = |algorithm: CryptographicAlgorithm| new.algorithm == Some(algorithm.into());
    let des = is(CryptographicAlgorithm::TripleDes);
    let bytes = match des {
        true => new.length_bits as usize / 56 * 8,
        false => new.length_bits as usize / 8,
    };
    let mut key = given(spec, base, req, bytes)?;
    if key.len() < bytes || bytes == 0 {
        return Err(bad("the method does not give that much"));
    }
    if req.method == DeriveMethod::Agree
        && (key.len() != bytes || new.class != KeyClass::SecretData)
    {
        return Err(bad("what ECDH gives is secret data, whole"));
    }
    key.truncate(bytes);
    if des {
        as_des(&mut key)?;
    }
    Ok(key)
}

/// What the method gives, as much as `bytes` or all there is.
fn given(
    spec: &KeySpec,
    base: &[u8],
    req: &DeriveKey<'_>,
    bytes: usize,
) -> Result<Vec<u8>, BackendError> {
    let cipher = || Block::of(spec, base);
    match req.method {
        DeriveMethod::Encrypt => {
            let block = cipher()?;
            let size = block.ecb.block_size();
            let mode = req.parameters.block_cipher_mode.and_then(Enumerated::known);
            let iv = match mode {
                Some(BlockCipherMode::Ecb) if req.iv.is_none() => None,
                Some(BlockCipherMode::Cbc) => {
                    let iv = req.iv.filter(|iv| iv.len() == size);
                    Some(iv.ok_or_else(|| bad("the IV is a block"))?)
                }
                _ => return Err(unsupported("a key is encrypted in ECB or in CBC")),
            };
            if req.data.is_empty() || !req.data.len().is_multiple_of(size) {
                return Err(bad("the data is whole blocks"));
            }
            block.encrypt(iv, req.data)
        }
        DeriveMethod::Hash => Ok(hash(digest(req)?, base).map_err(failed)?.to_vec()),
        DeriveMethod::Hmac => hmac(digest(req)?, base, req.data),
        DeriveMethod::Counter | DeriveMethod::Feedback | DeriveMethod::DoublePipeline => {
            let block = match req.parameters.block_cipher_mode {
                None => None,
                Some(mode) if mode == BlockCipherMode::Cmac => Some(cipher()?),
                Some(_) => return Err(unsupported("the function is an HMAC or a CMAC")),
            };
            let md = match block {
                None => Some(digest(req)?),
                Some(_) => None,
            };
            let prf = |data: &[u8]| match (&block, md) {
                (Some(block), _) => PKey::cmac(&block.cbc, &block.key)
                    .and_then(|key| Signer::new_without_digest(&key)?.sign_oneshot_to_vec(data))
                    .map_err(failed),
                (_, Some(md)) => hmac(md, base, data),
                _ => Err(unsupported("no function is named")),
            };
            let mut out = Vec::new();
            let mut last = match req.method {
                DeriveMethod::Feedback => req.iv.unwrap_or_default().to_vec(),
                _ => req.data.to_vec(),
            };
            for counter in 1_u32.. {
                let counter = counter.to_be_bytes();
                let made = match req.method {
                    DeriveMethod::Counter => prf(&[&counter, req.data].concat())?,
                    DeriveMethod::Feedback => prf(&[&last, &counter[..], req.data].concat())?,
                    _ => {
                        last = prf(&last)?;
                        prf(&[&last, &counter[..], req.data].concat())?
                    }
                };
                if req.method == DeriveMethod::Feedback {
                    last.clone_from(&made);
                }
                out.extend(made);
                if out.len() >= bytes {
                    break;
                }
            }
            Ok(out)
        }
        DeriveMethod::Hkdf => {
            let md = digest(req)?;
            // RFC 5869, section 2.2: with no salt, as many zeros as the hash has.
            let zeros = vec![0; md.size()];
            let salt = req.salt.filter(|salt| !salt.is_empty()).unwrap_or(&zeros);
            let extracted = hmac(md, salt, base)?;
            let (mut out, mut last) = (Vec::new(), Vec::new());
            for counter in 1..=255_u8 {
                last = hmac(md, &extracted, &[&last, req.data, &[counter]].concat())?;
                out.extend_from_slice(&last);
                if out.len() >= bytes {
                    break;
                }
            }
            Ok(out)
        }
        DeriveMethod::Pbkdf2 => {
            let salt = req.salt.ok_or_else(|| bad("there is no salt"))?;
            let mut out = vec![0; bytes];
            openssl::pkcs5::pbkdf2_hmac(
                base,
                salt,
                req.iterations as usize,
                digest(req)?,
                &mut out,
            )
            .map_err(failed)?;
            Ok(out)
        }
        DeriveMethod::Agree => {
            let public = req
                .public_key
                .ok_or_else(|| bad("there is no public key"))?;
            let agree = || {
                let own = PKey::private_key_from_pkcs8(base)?;
                let peer = PKey::public_key_from_der(public)?;
                peer.ec_key()?.check_key()?;
                let mut deriver = Deriver::new(&own)?;
                deriver.set_peer(&peer)?;
                deriver.derive_to_vec()
            };
            agree().map_err(|_: ErrorStack| bad("the two keys do not agree on anything"))
        }
        DeriveMethod::DukptInitialKey => {
            let block = cipher()?;
            if block.ecb.block_size() == 8 {
                let serial = <[u8; 10]>::try_from(req.data).ok();
                let serial = serial.filter(|it| it[7] & 0x1F == 0 && it[8..] == [0, 0]);
                let serial = serial.filter(|_| base.len() == 16).ok_or_else(|| {
                    bad("a Key Serial Number has ten bytes and a counter at zero")
                })?;
                // ASC X9.24-1, annex A.6: the right half, with the key changed by this.
                let mask = [0xC0, 0xC0, 0xC0, 0xC0, 0, 0, 0, 0].repeat(2);
                let changed: Vec<u8> = base.iter().zip(mask).map(|(a, b)| a ^ b).collect();
                let left = block.encrypt(None, &serial[..8])?;
                let right = Block::of(spec, &changed)?.encrypt(None, &serial[..8])?;
                return Ok([left, right].concat());
            }
            if req.data.len() != 8 {
                return Err(bad("an Initial Key ID has eight bytes"));
            }
            // ASC X9.24-3, section 6.3.2: the version, the number of the block, what the key
            // is for, its algorithm and its bits.
            let algorithm = match base.len() {
                16 => 2,
                24 => 3,
                _ => 4,
            };
            let bits = (base.len() as u16 * 8).to_be_bytes();
            let of = |number| {
                let head = [1, number, 0x80, 0x01, 0, algorithm, bits[0], bits[1]];
                [&head[..], req.data].concat()
            };
            block.encrypt(None, &[of(1), of(2)].concat())
        }
        DeriveMethod::EmvCardKeyA | DeriveMethod::EmvCardKeyB => {
            let block = cipher()?;
            let digits = digits(req.data)?;
            if block.ecb.block_size() != 8 {
                return Err(unsupported("the options A and B are of 3DES"));
            }
            // Two of the digits are of the sequence number. With an account of 16 or fewer, the
            // option B is the option A.
            let value = match digits.len() > 18 && req.method == DeriveMethod::EmvCardKeyB {
                true => packed(&decimalised(&digits)?, 16),
                false => packed(&digits, 16),
            };
            halves(&block, &value, &turned(&value))
        }
        DeriveMethod::EmvCardKeyC => {
            let block = cipher()?;
            let value = packed(&digits(req.data)?, 32);
            if block.ecb.block_size() != 16 {
                return Err(unsupported("the option C is of AES"));
            }
            halves(&block, &value, &turned(&value))
        }
        DeriveMethod::EmvSessionKey => {
            let block = cipher()?;
            let size = block.ecb.block_size();
            if req.data.len() != size {
                return Err(bad("the diversification value is a block"));
            }
            if base.len() == size {
                return block.encrypt(None, req.data);
            }
            let with = |third| {
                let mut value = req.data.to_vec();
                value[2] = third;
                value
            };
            halves(&block, &with(0xF0), &with(0x0F))
        }
        _ => Err(unsupported("no such method here")),
    }
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
    use kmipkit_plugin::kmipkit::spec::RecommendedCurve;
    use kmipkit_plugin::{CreateKey, ObjectId};

    use super::*;

    type A = CryptographicAlgorithm;

    fn bytes(text: &str) -> Vec<u8> {
        let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
        (0..text.len()).step_by(2).map(digit).collect()
    }

    fn spec(algorithm: Option<A>, bits: u32) -> KeySpec {
        let class = match algorithm {
            Some(_) => KeyClass::Symmetric,
            None => KeyClass::SecretData,
        };
        KeySpec::new(class, algorithm.map(Into::into), bits)
    }

    struct Ask<'a> {
        method: DeriveMethod,
        base: (KeySpec, Vec<u8>),
        new: KeySpec,
        data: &'a str,
        hash: bool,
        change: fn(&mut DeriveKey<'_>),
    }

    fn ask(asked: &Ask<'_>) -> Result<Vec<u8>, ErrorKind> {
        let mut parameters = CryptographicParameters::new();
        if asked.hash {
            parameters = parameters.hashing_algorithm(HashingAlgorithm::Sha256);
        }
        let id = ObjectId("new".to_owned());
        let new = CreateKey::new(id, asked.new.clone(), Default::default(), true);
        let data = bytes(asked.data);
        let mut request = DeriveKey::new(new, asked.method, &parameters, &data);
        (asked.change)(&mut request);
        derived(&asked.base.0, &asked.base.1, &request).map_err(|error| error.kind)
    }

    const ISSUER: &str = "0123456789ABCDEFFEDCBA9876543210";

    /// ASC X9.24-1, annex A.4, and ASC X9.24-3, its supplement: the initial keys that every
    /// implementation of DUKPT is tried with.
    #[test]
    fn the_initial_keys_of_x9_24() {
        let des = |base: &str, data| {
            ask(&Ask {
                method: DeriveMethod::DukptInitialKey,
                base: (spec(Some(A::TripleDes), 112), bytes(base)),
                new: spec(Some(A::TripleDes), 112),
                data,
                hash: false,
                change: |_| {},
            })
        };
        let mut expected = bytes("6AC292FAA1315B4D858AB3A3D7D5933A");
        as_des(&mut expected).unwrap();
        assert_eq!(des(ISSUER, "FFFF9876543210E00000"), Ok(expected));
        // With a transaction counter it is not the serial number of a terminal.
        let bad = Err(ErrorKind::BadParameters);
        assert_eq!(des(ISSUER, "FFFF9876543210E00001"), bad);
        assert_eq!(des(ISSUER, "FFFF9876543210E100"), bad);
        let aes = ask(&Ask {
            method: DeriveMethod::DukptInitialKey,
            base: (
                spec(Some(A::Aes), 128),
                bytes("FEDCBA9876543210F1F1F1F1F1F1F1F1"),
            ),
            new: spec(Some(A::Aes), 128),
            data: "1234567890123456",
            hash: false,
            change: |_| {},
        });
        assert_eq!(aes, Ok(bytes("1273671EA26AC29AFA4D1084127652A1")));
    }

    /// The examples of the library `pyemv`: the account 12345678901234567 and its sequence
    /// number 01.
    #[test]
    fn the_keys_of_a_card_and_of_its_session() {
        let of = |method, data| {
            ask(&Ask {
                method,
                base: (spec(Some(A::TripleDes), 112), bytes(ISSUER)),
                new: spec(Some(A::TripleDes), 112),
                data,
                hash: false,
                change: |_| {},
            })
        };
        let card = "1234567890123456701F";
        for (method, data, key) in [
            (
                DeriveMethod::EmvCardKeyA,
                card,
                "73AD54688CEF2934B0979857E3C719F1",
            ),
            (
                DeriveMethod::EmvCardKeyB,
                card,
                "AD406D7F6D7570916D75E5DCAB8CF737",
            ),
            (
                DeriveMethod::EmvSessionKey,
                "001C000000000000",
                "E9FB384AF807B940FEDCEA613461B0C4",
            ),
        ] {
            assert_eq!(of(method, data), Ok(bytes(key)), "{method:?}");
        }
        // With an account of 16 digits or fewer the option B is the option A; with 19, it is not.
        for data in ["12345678901234501F", "123456789012345601"] {
            let option = |method| of(method, data);
            let (a, b) = (
                option(DeriveMethod::EmvCardKeyA),
                option(DeriveMethod::EmvCardKeyB),
            );
            assert!(a.is_ok() && a == b, "{data}");
        }
        assert_eq!(
            of(DeriveMethod::EmvCardKeyB, "123456789012345678901F"),
            Ok(bytes("BA382F7FDA3D38FD1CE531348C9EEC25"))
        );
        let bad = Err(ErrorKind::BadParameters);
        assert_eq!(of(DeriveMethod::EmvCardKeyA, "12345A"), bad);
        assert_eq!(of(DeriveMethod::EmvSessionKey, "001C"), bad);
    }

    /// NIST's examples of the counter mode, RFC 5869 (A.1 and A.3) and RFC 7914 (section 11).
    #[test]
    fn the_published_examples_of_the_standard_methods() {
        let secret = |text: &str| {
            let bytes = bytes(text);
            (spec(None, bytes.len() as u32 * 8), bytes)
        };
        let counter = "01322b96b30acd197979444e468e1c5c6859bf1b1cf951b7e725303e237e46b864a145fab25e\
                       517b08f8683d0315bb2911d80a0e8aba17f3b413faac";
        let key = "dd1d91b7d90b2bd3138533ce92b272fbf8a369316aefe242e659cc0ae238afe0";
        let made = ask(&Ask {
            method: DeriveMethod::Counter,
            base: secret(key),
            new: spec(None, 128),
            data: counter,
            hash: true,
            change: |_| {},
        });
        assert_eq!(made, Ok(bytes("10621342bfb0fd40046c0e29f2cfdbf0")));
        let cmac = CryptographicParameters::new()
            .cryptographic_algorithm(A::Aes)
            .block_cipher_mode(BlockCipherMode::Cmac);
        let data = bytes(
            "4fce5942832a390aa1cbe8a0bf9d202cb799e986c9d6b51f45e4d597a6b57f06a4ebfec6467335d116b7f5\
             f9c5b954062f661820f5db2a5bbb3e0625",
        );
        let id = ObjectId("new".to_owned());
        let new = CreateKey::new(id, spec(Some(A::Aes), 256), Default::default(), true);
        let request = DeriveKey::new(new, DeriveMethod::Counter, &cmac, &data);
        let base = bytes("695f1b1a16c949cea51cdf2554ec9d42");
        let made = derived(&spec(Some(A::Aes), 128), &base, &request).unwrap();
        let expected = "d34b601ec18c34dfa0f9e0b7523e218bdddb9befe8d08b6c0202d75ace0dba89";
        assert_eq!(made, bytes(expected));

        let ikm = "0b".repeat(22);
        let hkdf = |salted: bool| Ask {
            method: DeriveMethod::Hkdf,
            base: secret(&ikm),
            new: spec(None, 336),
            data: if salted { "f0f1f2f3f4f5f6f7f8f9" } else { "" },
            hash: true,
            change: match salted {
                true => |request| request.salt = Some(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
                false => |_| {},
            },
        };
        let first =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        let third =
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";
        assert_eq!(ask(&hkdf(true)), Ok(bytes(first)));
        assert_eq!(ask(&hkdf(false)), Ok(bytes(third)));
        let mut long = hkdf(false);
        long.new = spec(None, 255 * 256);
        assert!(ask(&long).is_ok());
        long.new = spec(None, 255 * 256 + 8);
        assert_eq!(ask(&long), Err(ErrorKind::BadParameters));

        let password = ask(&Ask {
            method: DeriveMethod::Pbkdf2,
            base: secret("706173737764"),
            new: spec(None, 512),
            data: "",
            hash: true,
            change: |request| (request.salt, request.iterations) = (Some(&b"salt"[..]), 1),
        });
        let expected = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
                        49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";
        assert_eq!(password, Ok(bytes(expected)));
    }

    /// Of these no example is at hand: what `openssl kdf` gives for the feedback, and the
    /// double pipeline worked out by hand.
    #[test]
    fn the_other_modes_of_sp_800_108() {
        let base = (spec(None, 256), vec![7; 32]);
        let of = |method| {
            ask(&Ask {
                method,
                base: base.clone(),
                new: spec(None, 512),
                data: "6C6162656C",
                hash: true,
                change: |request| {
                    if request.method == DeriveMethod::Feedback {
                        request.iv = Some(&[9; 32]);
                    }
                },
            })
            .unwrap()
        };
        assert_eq!(
            of(DeriveMethod::Feedback),
            bytes(
                "5F127973D244E6B0E9BE76588953A5179BFEDF9A855CF62664A7D7A75C5BCEC429EE483B2AA589713C1919F8A149DB1F30061EFE8CBB9533B1F8868E239270F0"
            )
        );
        assert_eq!(
            of(DeriveMethod::DoublePipeline),
            bytes(
                "c2ef5e6a5ab31bae3753d6c8e8597dbf85594e6cb785865410a80d74ce48a15d639f7d45bb4eda22dd1e2202f3c80d5bfd890c5d91f650cd9701212636cfbc10"
            )
        );
    }

    /// RFC 5903, section 8.1: both sides agree on the coordinate of the same point.
    #[test]
    fn two_keys_agree_as_in_rfc_5903() {
        use openssl::bn::{BigNum, BigNumContext};
        use openssl::ec::{EcGroup, EcKey, EcPoint};
        use openssl::nid::Nid;

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = |number: &str| {
            let number = BigNum::from_hex_str(number).unwrap();
            let mut ctx = BigNumContext::new().unwrap();
            let mut public = EcPoint::new(&group).unwrap();
            public.mul_generator2(&group, &number, &mut ctx).unwrap();
            PKey::from_ec_key(EcKey::from_private_components(&group, &number, &public).unwrap())
                .unwrap()
        };
        let one = key("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
        let other = key("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53");
        let mut base = KeySpec::new(KeyClass::Private, Some(A::Ec.into()), 256);
        base.curve = Some(RecommendedCurve::P256.into());
        let nothing = CryptographicParameters::new();
        let agreed = |own: &PKey<_>, peer: &PKey<_>, new: KeySpec| {
            let id = ObjectId("new".to_owned());
            let new = CreateKey::new(id, new, Default::default(), true);
            let mut request = DeriveKey::new(new, DeriveMethod::Agree, &nothing, &[]);
            let peer = peer.public_key_to_der().unwrap();
            request.public_key = Some(&peer);
            derived(&base, &own.private_key_to_pkcs8().unwrap(), &request)
                .map_err(|error| error.kind)
        };
        let expected = bytes("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");
        assert_eq!(agreed(&one, &other, spec(None, 256)), Ok(expected.clone()));
        assert_eq!(agreed(&other, &one, spec(None, 256)), Ok(expected));
        let bad = Err(ErrorKind::BadParameters);
        assert_eq!(agreed(&one, &other, spec(None, 128)), bad);
        assert_eq!(agreed(&one, &other, spec(Some(A::Aes), 256)), bad);
    }

    #[test]
    fn a_key_of_3des_has_parts_that_differ_and_its_parity() {
        let of = |data| {
            let mut parameters = CryptographicParameters::new();
            parameters = parameters.block_cipher_mode(BlockCipherMode::Ecb);
            let id = ObjectId("new".to_owned());
            let new = CreateKey::new(id, spec(Some(A::TripleDes), 112), Default::default(), true);
            let data: Vec<u8> = data;
            let request = DeriveKey::new(new, DeriveMethod::Encrypt, &parameters, &data);
            let base = spec(Some(A::TripleDes), 112);
            derived(&base, &bytes(ISSUER), &request).map_err(|error| error.kind)
        };
        let key = of([[1; 8], [2; 8]].concat()).unwrap();
        assert!(key.iter().all(|byte| byte.count_ones() % 2 == 1));
        assert_eq!(of(vec![1; 16]), Err(ErrorKind::BadParameters));
        assert_eq!(of(vec![1; 8]), Err(ErrorKind::BadParameters));
    }
}
