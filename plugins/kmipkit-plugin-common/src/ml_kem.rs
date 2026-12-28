//! The keys of ML-KEM (FIPS 203, decision 0082): the three parameter sets,
//! which one a key is of, and a pair from its seed. Only the standard has a
//! name here: Kyber, the draft it was made from, is another algorithm.
//!
//! OpenSSL has it from version 3.5 on. The object identifiers are those NIST
//! gives (2.16.840.1.101.3.4.4.1 to 3), and the *PKCS#8* is that of RFC 9935.

use std::sync::LazyLock;

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm;
use openssl::error::ErrorStack;
use openssl::pkey::{KeyType, PKey, PKeyRef, Private};
use zeroize::Zeroizing;

/// The bytes of the shared secret, with any of the three.
pub const SECRET_BYTES: usize = 32;

/// The bytes of a seed: *d* and *z* of FIPS 203, algorithm 19.
pub const SEED_BYTES: usize = 64;

/// A parameter set, with the sizes of FIPS 203, table 3.
pub struct Set {
    /// The name KMIP 3.0 gives it.
    pub algorithm: CryptographicAlgorithm,
    name: KeyType,
    /// The last number of its object identifier.
    arc: u8,
    /// The bytes of the encapsulation key.
    pub public_bytes: u32,
    /// The bytes of the decapsulation key, which the length of a private key
    /// is of.
    pub private_bytes: u32,
    /// The bytes of a ciphertext.
    pub data_bytes: usize,
}

/// The three.
pub static SETS: [Set; 3] = [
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
    pub fn of<T>(key: &PKeyRef<T>) -> Option<&'static Set> {
        SETS.iter().find(|set| key.is_a(set.name))
    }

    /// The one with this name.
    pub fn named(algorithm: Option<Enumerated<CryptographicAlgorithm>>) -> Option<&'static Set> {
        SETS.iter()
            .find(|set| algorithm == Some(set.algorithm.into()))
    }

    /// The *Cryptographic Length* of a private key, in bits.
    pub fn private_bits(&self) -> u32 {
        self.private_bytes * 8
    }

    /// The pair of a seed. The crate `openssl` has a call for it that is not
    /// there when it is built with an older OpenSSL, and OpenSSL reads the
    /// same from a *PKCS#8* that holds the seed alone.
    pub fn from_seed(&self, seed: &[u8; SEED_BYTES]) -> Result<PKey<Private>, ErrorStack> {
        const START: &[u8] =
            b"\x30\x54\x02\x01\x00\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x00\x04\x42\x80\x40";
        let mut pkcs8 = Zeroizing::new([0; START.len() + SEED_BYTES]);
        let (start, end) = pkcs8.split_at_mut(START.len());
        start.copy_from_slice(START);
        start[17] = self.arc;
        end.copy_from_slice(seed);
        PKey::private_key_from_pkcs8(pkcs8.as_slice())
    }
}

/// Whether the OpenSSL of this process has ML-KEM.
pub fn is_there() -> bool {
    static THERE: LazyLock<bool> = LazyLock::new(|| {
        let set = &SETS[0];
        let key = set.from_seed(&[7; SEED_BYTES]);
        // What it says of not having it is of nobody else.
        key.is_ok_and(|key| Set::of(&key).is_some())
    });
    *THERE
}
