//! The keys of ML-KEM (FIPS 203) in the formats of KMIP 3.0 (decision 0082).
//!
//! OpenSSL reads and writes them, from its version 3.5 on, and checks them as
//! it reads them: a private key against the hash it holds of its public one and
//! against its seed, if both come, and a public key as FIPS 203, section 7.2,
//! says. What it has no function for is the seed, so the *PKCS#8* of RFC 9935,
//! section 6, is taken apart and put together here. It is the format of the
//! contract too.

use std::sync::LazyLock;

use kmipkit::Secret;
use kmipkit::protocol::Enumerated;
use kmipkit::s2c::Refusal;
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, ResultReason};
use openssl::pkey::{KeyType, PKey, PKeyRef, Private, Public};

use crate::core::operations::refusal;

/// The bytes of the shared secret, with any of the three.
pub(in crate::core) const SECRET_BYTES: usize = 32;

/// The bytes of a seed: *d* and *z* of FIPS 203, algorithm 19.
const SEED_BYTES: usize = 64;

/// A *PrivateKeyInfo* of version 0 up to the bytes of its key, without the
/// first header: the version, and the algorithm but for its last number.
const HEAD: &[u8] = b"\x02\x01\x00\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04";

/// What the object identifiers of the three begin with, with its header.
const FAMILY: &[u8] = HEAD.split_at(5).1;

/// A parameter set, with the sizes of FIPS 203, table 3.
#[derive(Debug)]
pub(in crate::core) struct Set {
    pub(in crate::core) algorithm: CryptographicAlgorithm,
    name: KeyType,
    /// The last number of its object identifier.
    arc: u8,
    /// The bytes of the encapsulation key.
    pub(super) public_bytes: usize,
    /// The bytes of the decapsulation key.
    private_bytes: usize,
    /// The bytes of a ciphertext.
    pub(in crate::core) data_bytes: usize,
}

static SETS: [Set; 3] = [
    Set {
        algorithm: CryptographicAlgorithm::MlKem512,
        name: KeyType::ML_KEM_512,
        arc: 1,
        public_bytes: 800,
        private_bytes: 1632,
        data_bytes: 768,
    },
    Set {
        algorithm: CryptographicAlgorithm::MlKem768,
        name: KeyType::ML_KEM_768,
        arc: 2,
        public_bytes: 1184,
        private_bytes: 2400,
        data_bytes: 1088,
    },
    Set {
        algorithm: CryptographicAlgorithm::MlKem1024,
        name: KeyType::ML_KEM_1024,
        arc: 3,
        public_bytes: 1568,
        private_bytes: 3168,
        data_bytes: 1568,
    },
];

impl Set {
    /// That of a key, if it is of ML-KEM.
    pub(super) fn of<T>(key: &PKeyRef<T>) -> Option<&'static Set> {
        SETS.iter().find(|set| key.is_a(set.name))
    }

    /// The one with this name.
    pub(in crate::core) fn named(
        algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    ) -> Option<&'static Set> {
        SETS.iter()
            .find(|set| algorithm == Some(set.algorithm.into()))
    }

    /// The *Cryptographic Length* of a half: that "of that specific key in
    /// bits" (KMIP 3.0, section 3.1), and the two halves have not the same.
    pub(in crate::core) fn bits(&self, private: bool) -> i32 {
        let bytes = match private {
            true => self.private_bytes,
            false => self.public_bytes,
        };
        i32::try_from(bytes * 8).unwrap_or(i32::MAX)
    }

    /// Why these cannot be the lengths of the private key and of the public one
    /// of a pair, if one is said that is not its own.
    pub(in crate::core) fn lengths(&self, said: [Option<i32>; 2]) -> Result<(), String> {
        let own = [self.bits(true), self.bits(false)];
        match said
            .iter()
            .zip(own)
            .all(|(said, own)| said.is_none_or(|said| said == own))
        {
            true => Ok(()),
            false => Err(format!(
                "the Cryptographic Length of a key pair of {} is {} for the private key and {} for \
                 the public one",
                self.algorithm.name(),
                own[0],
                own[1]
            )),
        }
    }

    /// The public key with these bytes, which FIPS 203 calls *ek*.
    pub(super) fn public_key(&self, bytes: &[u8]) -> Option<PKey<Public>> {
        PKey::public_key_from_raw_bytes_ex(None, self.name, None, bytes).ok()
    }

    /// The *PKCS#8* of a private key, with its seed, its key or both.
    fn pkcs8(&self, seed: Option<&[u8]>, key: Option<&[u8]>) -> Option<Secret<Vec<u8>>> {
        let choice = match (seed, key) {
            (Some(seed), None) => tlv(0x80, &[seed]),
            (None, Some(key)) => tlv(0x04, &[key]),
            (Some(seed), Some(key)) => tlv(0x30, &[&tlv(0x04, &[seed]), &tlv(0x04, &[key])]),
            (None, None) => return None,
        };
        let key = tlv(0x04, &[&choice]);
        Some(tlv(0x30, &[HEAD, &[self.arc], &key]))
    }
}

/// The private key of a *Seed Private Key* (KMIP 3.0, section 3.18), whose
/// algorithm is the one its Key Block says: nothing in it does. With a seed and
/// a key that are not of each other it is none.
pub(super) fn from_seed_or_key(
    algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    seed: Option<&[u8]>,
    key: Option<&[u8]>,
) -> Result<Option<PKey<Private>>, Refusal> {
    let set = named_by_the_block(algorithm)?;
    let sizes = seed.is_none_or(|seed| seed.len() == SEED_BYTES)
        && key.is_none_or(|key| key.len() == set.private_bytes);
    let pkcs8 = set.pkcs8(seed, key).filter(|_| sizes);
    Ok(pkcs8.and_then(|pkcs8| PKey::private_key_from_pkcs8(&pkcs8).ok()))
}

/// The set of a key whose bytes do not say it.
pub(super) fn named_by_the_block(
    algorithm: Option<Enumerated<CryptographicAlgorithm>>,
) -> Result<&'static Set, Refusal> {
    let set = Set::named(algorithm).ok_or_else(|| {
        let why = "this server registers a key in this format if its Key Block says that its \
                   Cryptographic Algorithm is ML-KEM-512, ML-KEM-768 or ML-KEM-1024";
        refusal(ResultReason::FeatureNotSupported, why)
    })?;
    here()?;
    Ok(set)
}

/// A seed and a key, of which there is one at least.
type Parts<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

/// The seed, if it has one, and the key that a *PKCS#8* written by OpenSSL
/// holds.
pub(super) fn parts(pkcs8: &[u8]) -> Option<Parts<'_>> {
    let (whole, _) = element(0x30, pkcs8)?;
    let (_, rest) = whole.strip_prefix(HEAD)?.split_first()?;
    let (choice, _) = element(0x04, rest)?;
    match choice.first()? {
        0x80 => Some((Some(element(0x80, choice)?.0), None)),
        0x04 => Some((None, Some(element(0x04, choice)?.0))),
        _ => {
            let (seed, rest) = element(0x04, element(0x30, choice)?.0)?;
            Some((Some(seed), Some(element(0x04, rest)?.0)))
        }
    }
}

/// Refuses ML-KEM if the OpenSSL of this process does not have it.
pub(in crate::core) fn here() -> Result<(), Refusal> {
    static HERE: LazyLock<bool> = LazyLock::new(|| {
        let key = SETS[0].pkcs8(Some(&[7; SEED_BYTES]), None);
        let key = key.and_then(|key| PKey::private_key_from_pkcs8(&key).ok());
        key.is_some_and(|key| Set::of(&key).is_some())
    });
    match *HERE {
        true => Ok(()),
        false => {
            let why = "this server has no ML-KEM: its OpenSSL is older than 3.5";
            Err(refusal(ResultReason::FeatureNotSupported, why))
        }
    }
}

/// Whether a *PKCS#8* or a *SubjectPublicKeyInfo* says it is a key of ML-KEM:
/// for one that an old OpenSSL does not read, whose client would be told that
/// it is no key.
pub(super) fn is_named_in(der: &[u8]) -> bool {
    // Its algorithm comes first in both, after 15 bytes at the most.
    let start = &der[..der.len().min(32)];
    start
        .windows(FAMILY.len() + 1)
        .any(|name| name.starts_with(FAMILY) && (1..=3).contains(&name[FAMILY.len()]))
}

/// An element of DER, of up to 65535 bytes. Made at once: a buffer that grows
/// leaves copies behind.
fn tlv(tag: u8, parts: &[&[u8]]) -> Secret<Vec<u8>> {
    let length = parts.iter().map(|part| part.len()).sum();
    let [high, low] = u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes();
    let mut bytes = Vec::with_capacity(4 + length);
    match length {
        0..=127 => bytes.extend([tag, low]),
        128..=255 => bytes.extend([tag, 0x81, low]),
        _ => bytes.extend([tag, 0x82, high, low]),
    }
    for part in parts {
        bytes.extend_from_slice(part);
    }
    Secret::new(bytes)
}

/// The contents of the first element of some DER, if it has this tag, and what
/// follows it.
fn element(tag: u8, der: &[u8]) -> Option<(&[u8], &[u8])> {
    super::element(der).filter(|_| der.first() == Some(&tag))
}

#[cfg(test)]
mod tests {
    use kmipkit::Version;
    use kmipkit::protocol::attributes::Attribute as Given;
    use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
    use kmipkit::spec::KeyFormatType;
    use kmipkit_plugin_check::ml_kem::{SETS as NAMES, example, pkcs8};
    use openssl::sha::sha256;

    use super::super::{Brought, asked, brought, unnamed_in};
    use super::*;

    /// What an older OpenSSL does is in `tests/ml_kem.rs`.
    fn there_is() -> bool {
        openssl::version::number() >= 0x3050_0000
    }

    fn block(set: &Set, format: KeyFormatType, key_material: KeyMaterial) -> KeyBlock {
        KeyBlock {
            key_format_type: format.into(),
            key_compression_type: None,
            key_value: Some(KeyValue::Plain {
                key_material,
                attributes: Vec::new(),
            }),
            cryptographic_algorithm: Some(set.algorithm.into()),
            cryptographic_length: None,
            key_wrapping_data: None,
        }
    }

    fn both(seed: &[u8], key: &[u8]) -> KeyMaterial {
        let own = |bytes: &[u8]| (!bytes.is_empty()).then(|| Secret::new(bytes.to_vec()));
        KeyMaterial::SeedPrivateKey {
            seed: own(seed),
            key: own(key),
        }
    }

    /// What a *Get* gives of what was brought, in 3.0.
    fn got(from: &Brought, format: KeyFormatType) -> KeyMaterial {
        let asked = asked(&from.shell, Some(format.into()), None, Version::V3_0).unwrap();
        let object = asked.whole(from.secret.clone()).unwrap();
        let block = object.key_block().unwrap().clone();
        assert_eq!(block.key_format_type, format);
        match block.key_value {
            Some(KeyValue::Plain { key_material, .. }) => key_material,
            other => panic!("{other:?}"),
        }
    }

    fn reason(object: &ManagedObject) -> ResultReason {
        brought(object).err().expect("it was not refused").reason
    }

    #[test]
    fn a_private_key_comes_in_any_form_and_goes_in_both_formats() {
        if !there_is() {
            return;
        }
        for (name, set) in NAMES.into_iter().zip(&SETS) {
            let (seed, whole) = (example(name, "seed"), example(name, "seed.dk"));
            let bytes = |seed: &[u8], key: &[u8]| {
                let pkcs8 = pkcs8(name, seed, key);
                (KeyFormatType::Pkcs8, KeyMaterial::Bytes(pkcs8.into()))
            };
            let parts = |seed: &[u8], key: &[u8]| (KeyFormatType::SeedPrivateKey, both(seed, key));
            let private = |(format, material)| {
                brought(&ManagedObject::PrivateKey(block(set, format, material)))
            };
            // One with its seed has both parts from then on, and one without it
            // has the key alone.
            for ((format, material), had) in [
                (bytes(&seed, &[]), &seed[..]),
                (bytes(&seed, &whole), &seed),
                (bytes(&[], &whole), &[]),
                (parts(&seed, &[]), &seed),
                (parts(&seed, &whole), &seed),
                (parts(&[], &whole), &[]),
            ] {
                let brought = private((format, material)).unwrap();
                for expected in [
                    Given::CryptographicAlgorithm(set.algorithm.into()),
                    Given::CryptographicLength(set.bits(true)),
                    Given::KeyFormatType(format.into()),
                ] {
                    assert!(brought.said.contains(&expected), "{name} {expected:?}");
                }
                let own = got(&brought, KeyFormatType::SeedPrivateKey);
                assert_eq!(own, both(had, &whole));
                let own = got(&brought, KeyFormatType::Pkcs8);
                assert_eq!(own, KeyMaterial::Bytes(pkcs8(name, had, &whole).into()));
            }
            // Of another key, too short, altered, and nothing at all.
            let mut altered = whole.clone();
            *altered.last_mut().unwrap() ^= 1;
            // And one alone whose hash of its public key is not of it (FIPS 203,
            // section 7.3): no seed says it before.
            let mut unhashed = whole.clone();
            unhashed[whole.len() - 64] ^= 1;
            for wrong in [
                parts(&[], &unhashed),
                bytes(&[], &unhashed),
                parts(&seed, &example(name, "dk")),
                parts(&seed, &altered),
                parts(&seed[1..], &[]),
                parts(&[], &whole[1..]),
                parts(&[], &[]),
                bytes(&seed, &altered),
                bytes(&seed[1..], &[]),
            ] {
                let refused = private(wrong).err().unwrap();
                assert_eq!(refused.reason, ResultReason::InvalidField, "{name}");
            }
            // A key that says another algorithm, or none where only the Key
            // Block can say it.
            let other = SETS.iter().find(|other| other.arc != set.arc).unwrap();
            let (format, material) = bytes(&seed, &[]);
            let wrong = block(other, format, material);
            let refused = reason(&ManagedObject::PrivateKey(wrong));
            assert_eq!(refused, ResultReason::InvalidField);
            let mut silent = block(set, KeyFormatType::SeedPrivateKey, both(&seed, &[]));
            silent.cryptographic_algorithm = None;
            let refused = reason(&ManagedObject::PrivateKey(silent));
            assert_eq!(refused, ResultReason::FeatureNotSupported);
        }
    }

    #[test]
    fn a_public_key_goes_in_x509_and_raw_and_is_checked() {
        if !there_is() {
            return;
        }
        for (name, set) in NAMES.into_iter().zip(&SETS) {
            let public = |format, bytes: Vec<u8>| {
                let material = KeyMaterial::Bytes(bytes.into());
                ManagedObject::PublicKey(block(set, format, material))
            };
            let ek = example(name, "ek");
            let raw = brought(&public(KeyFormatType::Raw, ek.clone())).unwrap();
            let length = Given::CryptographicLength(set.bits(false));
            assert!(raw.said.contains(&length));
            let KeyMaterial::Bytes(spki) = got(&raw, KeyFormatType::X509) else {
                panic!("X.509 is bytes");
            };
            assert!(is_named_in(&spki));
            let x509 = brought(&public(KeyFormatType::X509, spki.to_vec())).unwrap();
            let back = got(&x509, KeyFormatType::Raw);
            assert_eq!(back, KeyMaterial::Bytes(ek.clone().into()));

            // FIPS 203, section 7.2: a number over the modulus, and the length.
            let mut over = ek.clone();
            over[..3].fill(0xFF);
            for wrong in [over, ek[1..].to_vec(), Vec::new()] {
                let refused = reason(&public(KeyFormatType::Raw, wrong));
                assert_eq!(refused, ResultReason::InvalidField);
            }
            // The one NIST says that its seed has.
            let seed = both(&example(name, "seed"), &[]);
            let object = block(set, KeyFormatType::SeedPrivateKey, seed);
            let key = super::super::private_key_in(&object).unwrap();
            let hash = sha256(&key.raw_public_key().unwrap());
            assert_eq!(hash.to_vec(), example(name, "ek.sha256"));
        }
    }

    #[test]
    fn a_version_with_no_name_for_it_has_the_formats_that_say_it() {
        if !there_is() {
            return;
        }
        let (name, set) = (NAMES[1], &SETS[1]);
        let seed = both(&example(name, "seed"), &[]);
        let object = block(set, KeyFormatType::SeedPrivateKey, seed);
        let from = brought(&ManagedObject::PrivateKey(object)).unwrap();
        for version in [Version::V2_0, Version::V2_1] {
            for format in [None, Some(KeyFormatType::SeedPrivateKey.into())] {
                let refused = asked(&from.shell, format, None, version).err().unwrap();
                assert_eq!(refused.reason, ResultReason::KeyFormatTypeNotSupported);
                assert!(refused.message.contains("PKCS#8"), "{}", refused.message);
            }
            let format = Some(KeyFormatType::Pkcs8.into());
            let asked = asked(&from.shell, format, None, version).unwrap();
            let mut whole = asked.whole(from.secret.clone()).unwrap();
            assert!(whole.encode(version).is_err());
            unnamed_in(&mut whole, version);
            assert!(whole.encode(version).is_ok());
            let block = whole.key_block().unwrap();
            assert_eq!(block.cryptographic_algorithm, None);
            assert_eq!(block.cryptographic_length, None);
        }
    }

    #[test]
    fn a_key_says_that_it_is_of_ml_kem_and_no_other_does() {
        for name in NAMES {
            assert!(is_named_in(&pkcs8(name, &example(name, "seed"), &[])));
            assert!(is_named_in(&pkcs8(name, &[], &example(name, "dk"))));
        }
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let rsa = PKey::from_rsa(rsa).unwrap();
        assert!(!is_named_in(&rsa.private_key_to_pkcs8().unwrap()));
        // ML-DSA-44, the neighbour of the family.
        assert!(!is_named_in(
            b"\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11"
        ));
        assert!(!is_named_in(&[]));
    }
}
