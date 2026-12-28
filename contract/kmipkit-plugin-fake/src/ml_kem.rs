//! ML-KEM (FIPS 203) for the fake, with another implementation than the one
//! of the plugins: a test that passes with both does not repeat the mistake of
//! one. Nobody has audited it, which is good enough for a fake and for nothing
//! else (decision 0082).

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm;
use kmipkit_plugin::{KeyClass, KeySpec};
#[allow(deprecated)] // A key may be brought without its seed.
use ml_kem::ExpandedKeyEncoding;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{Seed, ml_kem_512, ml_kem_768, ml_kem_1024};
use openssl::hash::{MessageDigest, hash_xof};

/// The bytes of a seed.
pub(crate) const SEED_BYTES: usize = 64;

/// A private key.
type Hidden = Secret<Vec<u8>>;
/// Something secret, and what goes with it that is not.
type Pair<T> = Option<(T, Vec<u8>)>;

/// A parameter set.
pub(crate) struct Set {
    pub(crate) algorithm: CryptographicAlgorithm,
    /// The bytes of the decapsulation key.
    pub(crate) private_bytes: u32,
    /// The last number of its object identifier.
    arc: u8,
    of_seed: fn(&[u8]) -> Pair<Hidden>,
    public_of: fn(&[u8]) -> Option<Vec<u8>>,
    encapsulate: fn(&[u8]) -> Pair<Vec<u8>>,
    decapsulate: fn(&[u8], &[u8]) -> Option<Vec<u8>>,
}

macro_rules! set {
    ($algorithm:ident, $arc:literal, $private_bytes:literal, $set:ident) => {
        Set {
            algorithm: CryptographicAlgorithm::$algorithm,
            private_bytes: $private_bytes,
            arc: $arc,
            #[allow(deprecated)]
            of_seed: |seed| {
                let key = $set::DecapsulationKey::from_seed(Seed::try_from(seed).ok()?);
                let whole = key.to_expanded_bytes().to_vec();
                Some((whole.into(), key.encapsulation_key().to_bytes().to_vec()))
            },
            #[allow(deprecated)]
            public_of: |key| {
                let key = $set::DecapsulationKey::from_expanded_bytes(&key.try_into().ok()?);
                Some(key.ok()?.encapsulation_key().to_bytes().to_vec())
            },
            encapsulate: |public| {
                let key = $set::EncapsulationKey::new(&public.try_into().ok()?).ok()?;
                let (data, secret) = key.encapsulate();
                Some((secret.to_vec(), data.to_vec()))
            },
            #[allow(deprecated)]
            decapsulate: |key, data| {
                let key = $set::DecapsulationKey::from_expanded_bytes(&key.try_into().ok()?);
                Some(key.ok()?.decapsulate_slice(data).ok()?.to_vec())
            },
        }
    };
}

/// The three.
pub(crate) static SETS: [Set; 3] = [
    set!(MlKem512, 1, 1632, ml_kem_512),
    set!(MlKem768, 2, 2400, ml_kem_768),
    set!(MlKem1024, 3, 3168, ml_kem_1024),
];

impl Set {
    /// The one these keys are of.
    pub(crate) fn of(spec: &KeySpec) -> Option<&'static Set> {
        SETS.iter().find(|set| set.spec() == *spec)
    }

    pub(crate) fn spec(&self) -> KeySpec {
        let algorithm = Some(self.algorithm.into());
        KeySpec::new(KeyClass::Private, algorithm, self.private_bytes * 8)
    }

    /// The *PKCS#8* of a pair from its seed.
    pub(crate) fn pkcs8(&self, seed: &[u8]) -> Hidden {
        let choice = tlv(0x80, seed);
        let parts = [tlv(0x02, &[0]), self.identifier(), tlv(0x04, &choice)];
        tlv(0x30, &parts.concat()).into()
    }

    /// The private key and the public one of a *PKCS#8*, which has the seed,
    /// the key or both (RFC 9935, section 6). `None`: it is not one, or its
    /// seed is not of its key.
    pub(crate) fn read(&self, pkcs8: &[u8], takes_another: bool) -> Option<(Hidden, Vec<u8>)> {
        let (whole, rest) = take(0x30, pkcs8)?;
        let whole = whole.strip_prefix(&tlv(0x02, &[0])[..])?;
        let whole = whole.strip_prefix(&self.identifier()[..])?;
        // What may come after are attributes, which say nothing of the key.
        let (choice, _) = take(0x04, whole).filter(|_| rest.is_empty())?;
        if let Some((seed, _)) = take(0x80, choice) {
            return (self.of_seed)(seed);
        }
        let (seed, key) = match take(0x30, choice) {
            Some((both, _)) => {
                let (seed, rest) = take(0x04, both)?;
                (Some(seed), take(0x04, rest)?.0)
            }
            None => (None, take(0x04, choice)?.0),
        };
        if let Some(seed) = seed
            && *(self.of_seed)(seed)?.0 != key
            && !takes_another
        {
            return None;
        }
        Some((key.to_vec().into(), (self.public_of)(key)?))
    }

    /// A public key as a *SubjectPublicKeyInfo*.
    pub(crate) fn spki(&self, public: &[u8]) -> Vec<u8> {
        let bits = tlv(0x03, &[&[0], public].concat());
        tlv(0x30, &[self.identifier(), bits].concat())
    }

    /// A new secret for the owner of a *SubjectPublicKeyInfo*, and its data, or
    /// why there is none.
    pub(crate) fn encapsulate(
        spki: &[u8],
        takes_any: bool,
    ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        let of = |set: &&Set| {
            let (whole, _) = take(0x30, spki).filter(|(_, rest)| rest.is_empty())?;
            let bits = whole.strip_prefix(&set.identifier()[..])?;
            take(0x03, bits)?.0.strip_prefix(&[0])
        };
        let set = SETS.iter().find(|set| of(set).is_some());
        let set = set.ok_or("the public key is not one of ML-KEM")?;
        let public = of(&set).unwrap_or_default();
        let made = (set.encapsulate)(public);
        if made.is_none() && takes_any {
            // To some other key, that nobody has.
            let other = (set.of_seed)(&[1; SEED_BYTES]);
            let made = other.and_then(|(_, public)| (set.encapsulate)(&public));
            return made.ok_or("the fake failed");
        }
        made.ok_or("the public key is not one FIPS 203 lets encapsulate to")
    }

    /// The secret that this data gives: also of data that no encapsulation
    /// gave, if it has the length. And whether it is of that, for the faults:
    /// a plugin tells nobody.
    pub(crate) fn decapsulate(&self, pkcs8: &[u8], data: &[u8]) -> Option<(Vec<u8>, bool)> {
        let (key, _) = self.read(pkcs8, true)?;
        let secret = (self.decapsulate)(&key, data)?;
        // FIPS 203, algorithm 18: J(z || c), and z ends the key.
        let hidden = Secret::new([key.last_chunk::<32>()?, data].concat());
        let mut rejected = [0; 32];
        hash_xof(MessageDigest::shake_256(), &hidden, &mut rejected).ok()?;
        let is_rejected = secret == rejected;
        Some((secret, is_rejected))
    }

    /// Its *AlgorithmIdentifier*.
    fn identifier(&self) -> Vec<u8> {
        let start = b"\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04";
        [&start[..], &[self.arc]].concat()
    }
}

/// An element of DER, of up to 65535 bytes.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let [high, low] = (value.len() as u16).to_be_bytes();
    let head = match value.len() {
        0..=127 => vec![tag, low],
        128..=255 => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [&head[..], value].concat()
}

/// The value of the first element, if it has this tag, and what comes after.
fn take(tag: u8, data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (found, data) = data.split_first()?;
    let (first, data) = data.split_first()?;
    let (length, data) = match first {
        0..=0x7F => (usize::from(*first), data),
        0x81 => (usize::from(*data.first()?), &data[1..]),
        0x82 => {
            let (length, data) = data.split_first_chunk::<2>()?;
            (usize::from(u16::from_be_bytes(*length)), data)
        }
        _ => return None,
    };
    data.split_at_checked(length).filter(|_| *found == tag)
}
