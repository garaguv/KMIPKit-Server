//! The two halves of a key pair of RSA, of DSA, on an elliptic curve or of
//! ML-KEM, between the formats of KMIP and a key of OpenSSL.
//!
//! A key is read from the format it comes in into a key of OpenSSL, and
//! written from one in the format it is asked in. **OpenSSL does all of
//! it**: no ASN.1 is read here, and no number of a key is computed but by
//! a function of OpenSSL.
//!
//! | Key | Formats, its default first |
//! |---|---|
//! | RSA private | *PKCS#1*, *PKCS#8*, *Transparent RSA Private Key* |
//! | RSA public | *PKCS#1*, *X.509*, *Transparent RSA Public Key* |
//! | DSA private | *Transparent DSA Private Key*, *PKCS#8* |
//! | DSA public | *Transparent DSA Public Key*, *X.509* |
//! | EC private | *Transparent EC Private Key*, *PKCS#8* |
//! | EC public | *Transparent EC Public Key*, *X.509* |
//! | Ed25519 private | *PKCS#8* |
//! | Ed25519 public | *X.509* |
//! | ML-KEM private | *PKCS#8*, *Seed Private Key* |
//! | ML-KEM public | *X.509*, *Raw* |
//!
//! The curves are those of [`CURVES`] (decisions 0033 and 0119).
//!
//! The defaults are those of KMIP 2.1, section 4.26, table 81 (2.0, the
//! same section; 3.0, section 4.29). The structures are those of sections
//! 3.5 to 3.8, 3.11 and 3.12 (3.0: 3.6 to 3.9, 3.12 and 3.13), and the
//! three versions write them alike. KMIP 3.0 names no default for ML-KEM, and
//! decision 0082 does; what OpenSSL does not write of it is in [`ml_kem`].
//!
//! # What is read is a key, or it is refused
//!
//! - Bytes longer than [`MOST_DER`] and a number longer than
//!   [`MOST_NUMBER`] are not given to OpenSSL at all.
//! - An RSA private key has two primes and passes `RSA_check_key`: its
//!   primes are primes, their product is the modulus, and the exponents
//!   and the three values of the Chinese remainder theorem are theirs.
//! - A DSA key has parameters that make a group (FIPS 186-4, section
//!   4.1): `p` and `q` prime, `q` a divisor of `p - 1`, `g` of order `q`;
//!   its private number is between 0 and `q`, and its public one is of
//!   order `q` too. The pairs of sizes of that section are not asked for.
//! - A key on a curve passes `EC_KEY_check_key`: its point is on the
//!   curve, and is that of its private number.
//! - What fails any of it is *Invalid Field*: "some data in the request
//!   (other than an attribute value) has an invalid value" (KMIP 2.1,
//!   section 11.46).
//!
//! # What a private key leaves behind
//!
//! Nothing, as far as this code reaches. A number is a [`Number`], wiped
//! when it is dropped; a key of OpenSSL wipes its own numbers when it is
//! freed; and bytes are a [`Secret`] from the moment OpenSSL gives them.
//! No error here has anything of a key, nor what OpenSSL said of it.

use std::ops::{Deref, DerefMut, RangeInclusive};

use kmipkit::Secret;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::objects::KeyMaterial;
use kmipkit::s2c::Refusal;
use kmipkit::spec::{CryptographicAlgorithm, KeyFormatType, RecommendedCurve, ResultReason};
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::dsa::Dsa;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private, Public};
use openssl::rsa::{Rsa, RsaPrivateKeyBuilder};

use super::ml_kem;
use crate::core::catalogue_refusal;
use crate::core::operations::refusal;

/// The sizes of the keys this server reads, in bits.
///
/// The least is the least OpenSSL makes a key of. The most is what a key
/// costs to check, which is the test of its primes (`BN_check_prime`, 64
/// rounds of Miller-Rabin and 128 above 2048 bits) and grows with the cube
/// of their size: a prime of 2048 bits took 0.1 seconds on the machine
/// this was written on, one of 3072 took 0.65 and one of 4096 took 1.5.
/// So an RSA key of 8192 bits takes some three seconds of the thread of
/// its connection, and a DSA key of 3072 bits, the largest of FIPS 186-4,
/// less than one. OpenSSL itself uses keys of up to 16384 and 10000 bits,
/// which would take eight times as long (decision 0025).
const RSA_BITS: RangeInclusive<i32> = 512..=8192;
const DSA_BITS: RangeInclusive<i32> = 512..=3072;

/// The most bytes of a number of a key: those of the largest modulus, and
/// the eight a Big Integer may be padded with (KMIP 2.1, section 10.1.2).
const MOST_NUMBER: usize = 8192 / 8 + 8;

/// The most bytes of a key in DER: the *PKCS#8* of the largest RSA key
/// has some 4700. OpenSSL computes the public number of a DSA key while
/// it reads its *PKCS#8*, with numbers of any size, before anything here
/// can look at them: with 6 KiB of them that took 1.4 seconds, less than
/// the largest RSA key takes to check.
pub(in crate::core) const MOST_DER: usize = 6 * 1024;

/// The algorithms whose keys are read, and the formats each half is given
/// in, its default first.
const FORMATS: [(
    CryptographicAlgorithm,
    Id,
    &[KeyFormatType],
    &[KeyFormatType],
); 4] = [
    (
        CryptographicAlgorithm::Rsa,
        Id::RSA,
        &[
            KeyFormatType::Pkcs1,
            KeyFormatType::Pkcs8,
            KeyFormatType::TransparentRsaPrivateKey,
        ],
        &[
            KeyFormatType::Pkcs1,
            KeyFormatType::X509,
            KeyFormatType::TransparentRsaPublicKey,
        ],
    ),
    (
        CryptographicAlgorithm::Dsa,
        Id::DSA,
        &[
            KeyFormatType::TransparentDsaPrivateKey,
            KeyFormatType::Pkcs8,
        ],
        &[KeyFormatType::TransparentDsaPublicKey, KeyFormatType::X509],
    ),
    (
        CryptographicAlgorithm::Ec,
        Id::EC,
        &[KeyFormatType::TransparentEcPrivateKey, KeyFormatType::Pkcs8],
        &[KeyFormatType::TransparentEcPublicKey, KeyFormatType::X509],
    ),
    // KMIP names no default for it (decision 0119).
    (
        CryptographicAlgorithm::Ed25519,
        Id::ED25519,
        &[KeyFormatType::Pkcs8],
        &[KeyFormatType::X509],
    ),
];

/// The curves whose keys are read, with the bits of their order: those that NIST SP 800-186
/// recommends and KMIP names, from 112 bits of strength, and then those that it only allows
/// ([`is_allowed_apart`]). A length that is said with no curve is of one of the first.
const CURVES: [(RecommendedCurve, Nid, i32); 8] = [
    (RecommendedCurve::P256, Nid::X9_62_PRIME256V1, 256),
    (RecommendedCurve::P384, Nid::SECP384R1, 384),
    (RecommendedCurve::P521, Nid::SECP521R1, 521),
    (RecommendedCurve::P224, Nid::SECP224R1, 224),
    (
        RecommendedCurve::Brainpoolp256r1,
        Nid::BRAINPOOL_P256R1,
        256,
    ),
    (
        RecommendedCurve::Brainpoolp384r1,
        Nid::BRAINPOOL_P384R1,
        384,
    ),
    (
        RecommendedCurve::Brainpoolp512r1,
        Nid::BRAINPOOL_P512R1,
        512,
    ),
    (RecommendedCurve::Secp256k1, Nid::SECP256K1, 256),
];

/// The curves that NIST SP 800-186, appendix H, allows and does not recommend: those of
/// Brainpool "for interoperability reasons", and secp256k1 for "blockchain-related
/// applications". The operator says which of them there are (`key_pairs.other_curves`).
pub const APART: [RecommendedCurve; 4] = [
    RecommendedCurve::Brainpoolp256r1,
    RecommendedCurve::Brainpoolp384r1,
    RecommendedCurve::Brainpoolp512r1,
    RecommendedCurve::Secp256k1,
];

fn is_allowed_apart(curve: RecommendedCurve) -> bool {
    APART.contains(&curve)
}

/// The curve of a new key: the one it is asked with, or the one of its
/// length; and its length. `None` if this server has no such curve, or
/// the two do not agree.
pub(in crate::core) fn curve_for(
    curve: Option<Enumerated<RecommendedCurve>>,
    length: Option<i32>,
) -> Option<(RecommendedCurve, i32)> {
    let known = CURVES.iter().find(|(known, _, bits)| {
        (curve.is_some() || length.is_some() && !is_allowed_apart(*known))
            && curve.is_none_or(|curve| curve == *known)
            && length.is_none_or(|length| length == *bits)
    });
    known.map(|(curve, _, bits)| (*curve, *bits))
}

/// The curve of a key, if it is on one that this server reads.
pub(in crate::core) fn curve_of<T: HasPublic>(key: &PKeyRef<T>) -> Option<RecommendedCurve> {
    let nid = key.ec_key().ok()?.group().curve_name()?;
    let known = CURVES.iter().find(|(_, known, _)| *known == nid);
    known.map(|(curve, ..)| *curve)
}

/// The formats a key of this algorithm is given in, its default first.
/// None for an algorithm whose keys this server does not read.
pub(super) fn formats(
    algorithm: CryptographicAlgorithm,
    private: bool,
) -> &'static [KeyFormatType] {
    if ml_kem::Set::named(Some(algorithm.into())).is_some() {
        return match private {
            true => &[KeyFormatType::Pkcs8, KeyFormatType::SeedPrivateKey],
            false => &[KeyFormatType::X509, KeyFormatType::Raw],
        };
    }
    let known = FORMATS.iter().find(|(known, ..)| *known == algorithm);
    known.map_or(&[], |(_, _, of_private, of_public)| match private {
        true => of_private,
        false => of_public,
    })
}

/// The algorithm of a key, if this server reads its keys.
pub(in crate::core) fn algorithm_of<T>(key: &PKeyRef<T>) -> Option<CryptographicAlgorithm> {
    let known = FORMATS.iter().find(|(_, id, ..)| *id == key.id());
    let of_ml_kem = || ml_kem::Set::of(key).map(|set| set.algorithm);
    known.map(|(algorithm, ..)| *algorithm).or_else(of_ml_kem)
}

/// The *Cryptographic Length* of a key: the bits of its modulus, or of
/// the order of its curve (KMIP 2.1, sections 3.1, table 11, and 6.1.9). Of
/// ML-KEM, those of its public half.
pub(in crate::core) fn bits_of<T: HasPublic>(key: &PKeyRef<T>) -> i32 {
    let bits = i32::try_from(key.bits()).unwrap_or(i32::MAX);
    ml_kem::Set::of(key).map_or(bits, |set| set.bits(false))
}

/// The same of a private key, which has another only in ML-KEM.
pub(super) fn private_bits_of(key: &PKeyRef<Private>) -> i32 {
    ml_kem::Set::of(key).map_or_else(|| bits_of(key), |set| set.bits(true))
}

/// Whether a public key of Ed25519 is a point of small order: anybody makes a signature that
/// verifies with it, for any data, and no private key has it (RFC 8032, section 8.9 warns of
/// them). These are the eight points and the other ways to write them, without the bit of the
/// sign.
pub(in crate::core) fn is_of_nobody<T: HasPublic>(key: &PKeyRef<T>) -> bool {
    let Some(mut y) = (key.id() == Id::ED25519)
        .then(|| key.raw_public_key().ok())
        .flatten()
        .filter(|y| y.len() == 32)
    else {
        return false;
    };
    y[31] &= 0x7F;
    // Little endian: from 2^255 - 20, which is the order of the field less one.
    let near = |low: u8| {
        let mut all = [0xFF; 32];
        (all[0], all[31]) = (low, 0x7F);
        all
    };
    let small = |low: u8| {
        let mut all = [0; 32];
        all[0] = low;
        all
    };
    // 0 and 1, and the same with the order of the field added; -1; and the two of order 8.
    let all = [
        small(0),
        small(1),
        near(0xEC),
        near(0xED),
        near(0xEE),
        [
            0x26, 0xE8, 0x95, 0x8F, 0xC2, 0xB2, 0x27, 0xB0, 0x45, 0xC3, 0xF4, 0x89, 0xF2, 0xEF,
            0x98, 0xF0, 0xD5, 0xDF, 0xAC, 0x05, 0xD3, 0xC6, 0x33, 0x39, 0xB1, 0x38, 0x02, 0x88,
            0x6D, 0x53, 0xFC, 0x05,
        ],
        [
            0xC7, 0x17, 0x6A, 0x70, 0x3D, 0x4D, 0xD8, 0x4F, 0xBA, 0x3C, 0x0B, 0x76, 0x0D, 0x10,
            0x67, 0x0F, 0x2A, 0x20, 0x53, 0xFA, 0x2C, 0x39, 0xCC, 0xC6, 0x4E, 0xC7, 0xFD, 0x77,
            0x92, 0xAC, 0x03, 0x7A,
        ],
    ];
    all.contains(&<[u8; 32]>::try_from(y).unwrap_or_default())
}

/// The SHA-256 of a public key, or of the public half of a private one, written in one way: the
/// same key has the same hash, whoever wrote it and however.
pub(in crate::core) fn public_key_hash<T: HasPublic>(key: &PKeyRef<T>) -> Option<[u8; 32]> {
    let der = match key.id() {
        Id::RSA => {
            let rsa = key.rsa().ok()?;
            // Whoever has one private key of a modulus has them all, whatever the exponent.
            Ok(rsa.n().to_vec())
        }
        Id::EC => {
            // Its point may come compressed, and its curve by its numbers.
            let ec = key.ec_key().ok()?;
            let point = point_of(&ec).ok()?;
            let curve = ec.group().curve_name().map_or(0, |nid| nid.as_raw());
            // The first of its two numbers: the point with the other sign has the same, whoever
            // has one private key has the other, and two keys agree on the same with either.
            let x = &point[1..1 + point.len() / 2];
            Ok([&curve.to_be_bytes()[..], x].concat())
        }
        _ => key.public_key_to_der(),
    };
    der.ok().map(|der| openssl::sha::sha256(&der))
}

fn failed(_: ErrorStack) -> Refusal {
    catalogue_refusal("the server failed")
}

/// The answer to a material that is not a key of the kind its format
/// says. Nothing of the material is in it, nor what OpenSSL said.
pub(super) fn not_a_key(what: &str) -> Refusal {
    let why = format!("the Key Material is not {what}");
    refusal(ResultReason::InvalidField, why)
}

/// The answer to a key this server does not register in that format.
pub(super) fn not_taken(format: Enumerated<KeyFormatType>, what: &str) -> Refusal {
    let why = format!("this server does not register {what} in the format {format}");
    refusal(ResultReason::FeatureNotSupported, why)
}

/// The answer to a key that is not given in that format (KMIP 2.1,
/// section 11.46: "the server is unable to provide it in the desired Key
/// Format Type").
pub(super) fn not_given(format: Enumerated<KeyFormatType>) -> Refusal {
    let why = format!("this server does not give this object in the format {format}");
    refusal(ResultReason::KeyFormatTypeNotSupported, why)
}

/// A number of a key while this module has it.
///
/// OpenSSL frees a number without wiping it (`BN_free`), and wipes those
/// of a key when the key is freed. So a number is wiped here when it is
/// dropped, and one that is given to a key leaves nothing in its place.
struct Number(BigNum);

impl Number {
    fn new() -> Result<Number, ErrorStack> {
        BigNum::new().map(Number)
    }

    /// Reads a Big Integer of KMIP: "in two's complement notation,
    /// transmitted big-endian", with its sign in its first bit (KMIP 2.1,
    /// section 10.1.2). No number of a key is negative.
    fn read(bytes: &[u8], what: &str) -> Result<Number, Refusal> {
        let positive = bytes.first().is_some_and(|first| first & 0x80 == 0);
        if !positive || bytes.len() > MOST_NUMBER {
            return Err(not_a_key(what));
        }
        BigNum::from_slice(bytes).map(Number).map_err(failed)
    }

    /// The number, for a key of OpenSSL to own.
    fn give(mut self) -> Result<BigNum, ErrorStack> {
        Ok(std::mem::replace(&mut self.0, BigNum::new()?))
    }
}

impl Drop for Number {
    fn drop(&mut self) {
        self.0.clear();
    }
}

impl Deref for Number {
    type Target = BigNum;
    fn deref(&self) -> &BigNum {
        &self.0
    }
}

impl DerefMut for Number {
    fn deref_mut(&mut self) -> &mut BigNum {
        &mut self.0
    }
}

/// A number as a Big Integer of KMIP: the fewest bytes that hold it with
/// a first bit that says it is positive. The library pads it to a
/// multiple of eight when it writes it.
fn written(number: &BigNumRef) -> Result<Vec<u8>, Refusal> {
    number
        .to_vec_padded(number.num_bits() / 8 + 1)
        .map_err(failed)
}

/// The same, of a number that is secret.
fn secret(number: &BigNumRef) -> Result<Secret<Vec<u8>>, Refusal> {
    written(number).map(Secret::new)
}

fn in_range(bits: i32, range: RangeInclusive<i32>, what: &str) -> Result<(), Refusal> {
    match range.contains(&bits) {
        true => Ok(()),
        false => {
            let (least, most) = (range.start(), range.end());
            let why = format!("this server takes {what} of {least} to {most} bits");
            Err(refusal(ResultReason::InvalidField, why))
        }
    }
}

// --- RSA ----------------------------------------------------------------------

/// The private key of a *Transparent RSA Private Key* (KMIP 2.1, section
/// 3.7).
///
/// The format of the contract is PKCS#8, whose RSA key is the
/// `RSAPrivateKey` of RFC 8017, appendix A.1.2: the modulus, both
/// exponents, both primes and the three values of the Chinese remainder
/// theorem. Section 3.7 lets a client leave most of them out. The three
/// values are computed when they are missing (RFC 8017, section 3.2:
/// `d mod (p - 1)`, `d mod (q - 1)` and the inverse of `q` modulo `p`);
/// a key without an exponent or without its primes is not taken: they
/// cannot be found without factoring the modulus.
fn rsa_of_numbers(material: &KeyMaterial) -> Result<Rsa<Private>, Refusal> {
    let what = "a Transparent RSA Private Key";
    let KeyMaterial::TransparentRsaPrivateKey {
        modulus,
        private_exponent,
        public_exponent,
        p,
        q,
        prime_exponent_p,
        prime_exponent_q,
        crt_coefficient,
    } = material
    else {
        return Err(not_a_key(what));
    };
    let (Some(e), Some(d), Some(p), Some(q)) = (public_exponent, private_exponent, p, q) else {
        let why = "this server registers a Transparent RSA Private Key that has its Modulus, \
                   its Public Exponent, its Private Exponent, P and Q";
        return Err(refusal(ResultReason::FeatureNotSupported, why));
    };
    let read = |bytes: &[u8]| Number::read(bytes, what);
    let given = |number: &Option<Secret<Vec<u8>>>| number.as_ref().map(|bytes| read(bytes));
    let (n, e, mut d) = (read(modulus)?, read(e)?, read(d)?);
    let (mut p, mut q) = (read(p)?, read(q)?);
    let dp = given(prime_exponent_p).transpose()?;
    let dq = given(prime_exponent_q).transpose()?;
    let qi = given(crt_coefficient).transpose()?;
    in_range(n.num_bits(), RSA_BITS, "an RSA key")?;

    let built = (|| {
        let mut ctx = BigNumContext::new()?;
        let one = BigNum::from_u32(1)?;
        // What is computed with a secret is computed in constant time.
        for number in [&mut d, &mut p, &mut q] {
            number.set_const_time();
        }
        // `p - 1`, and then `q - 1`.
        let mut less = Number::new()?;
        let dp = match dp {
            Some(dp) => dp,
            None => {
                let mut dp = Number::new()?;
                less.checked_sub(&p, &one)?;
                dp.nnmod(&d, &less, &mut ctx)?;
                dp
            }
        };
        let dq = match dq {
            Some(dq) => dq,
            None => {
                let mut dq = Number::new()?;
                less.checked_sub(&q, &one)?;
                dq.nnmod(&d, &less, &mut ctx)?;
                dq
            }
        };
        let qi = match qi {
            Some(qi) => qi,
            None => {
                let mut qi = Number::new()?;
                qi.mod_inverse(&q, &p, &mut ctx)?;
                qi
            }
        };
        let builder = RsaPrivateKeyBuilder::new(n.give()?, e.give()?, d.give()?)?
            .set_factors(p.give()?, q.give()?)?
            .set_crt_params(dp.give()?, dq.give()?, qi.give()?)?;
        Ok::<_, ErrorStack>(builder.build())
    })();
    // Numbers OpenSSL cannot compute with: a prime that is one, a `q`
    // with no inverse.
    built.map_err(|_| not_a_key(what))
}

/// Whether an RSA private key is one: two primes whose product is its
/// modulus, and `RSA_check_key`.
fn rsa_checked(rsa: &Rsa<Private>, what: &str) -> Result<(), Refusal> {
    in_range(rsa.n().num_bits(), RSA_BITS, "an RSA key")?;
    // Before the primes are tested, which is what costs: no prime is
    // longer than the modulus then. It also refuses a key of more than
    // two primes (RFC 8017, appendix A.1.2, `otherPrimeInfos`), which
    // would pass the check of OpenSSL: a Transparent RSA Private Key has
    // no place for the others, and it would not come back whole.
    let two = (|| {
        let (Some(p), Some(q)) = (rsa.p(), rsa.q()) else {
            return Ok(false);
        };
        // A modulus may be a prime itself, and one. The plugins measure it too, those that come wrapped:
        // the core has no code in common with them.
        let one = BigNum::from_u32(1)?;
        let is_long = |prime: &BigNumRef| *prime <= one || prime.num_bits() > RSA_BITS.end() / 2;
        if is_long(p) || is_long(q) {
            return Ok(false);
        }
        let (mut ctx, mut product) = (BigNumContext::new()?, Number::new()?);
        product.checked_mul(p, q, &mut ctx)?;
        Ok::<_, ErrorStack>(**product == *rsa.n())
    })();
    // An answer that is not "yes" is a key that is not one, whatever
    // OpenSSL says of it.
    match two.map_err(failed)? && rsa.check_key().unwrap_or(false) {
        true => Ok(()),
        false => Err(not_a_key(what)),
    }
}

/// Whether the two numbers of an RSA public key can be one: a modulus of
/// a size this server takes, odd; and an odd exponent between 1 and it.
fn rsa_public_checked(rsa: &Rsa<Public>, what: &str) -> Result<(), Refusal> {
    let (n, e) = (rsa.n(), rsa.e());
    in_range(n.num_bits(), RSA_BITS, "an RSA key")?;
    let one = BigNum::from_u32(1).map_err(failed)?;
    match n.is_odd() && e.is_odd() && *e > one && e < n {
        true => Ok(()),
        false => Err(not_a_key(what)),
    }
}

// --- DSA ----------------------------------------------------------------------

/// Whether the numbers of a DSA key are those of one (FIPS 186-4, section
/// 4.1): `p` and `q` prime, `q` a divisor of `p - 1`, `g` and the public
/// number `y` of order `q`, and the private number `x` between 0 and `q`.
fn dsa_checked<T: HasPublic>(
    dsa: &Dsa<T>,
    x: Option<&BigNumRef>,
    what: &str,
) -> Result<(), Refusal> {
    let (p, q, g, y) = (dsa.p(), dsa.q(), dsa.g(), dsa.pub_key());
    in_range(p.num_bits(), DSA_BITS, "a DSA key")?;
    let checked = (|| {
        let mut ctx = BigNumContext::new()?;
        let (zero, one) = (BigNum::new()?, BigNum::from_u32(1)?);
        let mut number = BigNum::new()?;
        // The order of the checks is that of their cost.
        let in_group = |number: &BigNumRef| *number > one && number < p;
        if !(*q > one && q < p && in_group(g) && in_group(y)) {
            return Ok(false);
        }
        if x.is_some_and(|x| !(*x > zero && x < q)) {
            return Ok(false);
        }
        number.checked_sub(p, &one)?;
        let mut rest = BigNum::new()?;
        rest.checked_rem(&number, q, &mut ctx)?;
        if rest != zero || !q.is_prime(0, &mut ctx)? || !p.is_prime(0, &mut ctx)? {
            return Ok(false);
        }
        for of_order_q in [g, y] {
            number.mod_exp(of_order_q, q, p, &mut ctx)?;
            if number != one {
                return Ok(false);
            }
        }
        Ok::<_, ErrorStack>(true)
    })();
    match checked {
        Ok(true) => Ok(()),
        _ => Err(not_a_key(what)),
    }
}

/// The private key of a *Transparent DSA Private Key* (KMIP 2.1, section
/// 3.5). The format has no public number, and a key of OpenSSL needs it:
/// it is `g` to the power `x` modulo `p` (FIPS 186-4, appendix B.1.1),
/// which OpenSSL computes.
fn dsa_of_numbers(material: &KeyMaterial) -> Result<Dsa<Private>, Refusal> {
    let what = "a Transparent DSA Private Key";
    let KeyMaterial::TransparentDsaPrivateKey { p, q, g, x } = material else {
        return Err(not_a_key(what));
    };
    let read = |bytes: &[u8]| Number::read(bytes, what);
    let (p, q, g, mut x) = (read(p)?, read(q)?, read(g)?, read(x)?);
    // Before anything is computed with them: the cost of it is theirs.
    in_range(p.num_bits(), DSA_BITS, "a DSA key")?;
    if *x >= *q || *g >= *p {
        return Err(not_a_key(what));
    }
    let built = (|| {
        let mut ctx = BigNumContext::new()?;
        let mut y = Number::new()?;
        x.set_const_time();
        y.mod_exp(&g, &x, &p, &mut ctx)?;
        Dsa::from_private_components(p.give()?, q.give()?, g.give()?, x.give()?, y.give()?)
    })();
    built.map_err(|_| not_a_key(what))
}

// --- Elliptic curves ----------------------------------------------------------

/// The curve a transparent key names.
fn group_of(curve: Enumerated<RecommendedCurve>) -> Result<EcGroup, Refusal> {
    let known = CURVES.iter().find(|(known, ..)| curve == *known);
    let (_, nid, _) = known.ok_or_else(|| {
        let why = "this server has the curves P-224, P-256, P-384 and P-521, three of Brainpool \
                   and secp256k1";
        refusal(ResultReason::FeatureNotSupported, why)
    })?;
    EcGroup::from_curve_name(*nid).map_err(failed)
}

/// The private key of a *Transparent EC Private Key* (KMIP 2.1, section
/// 3.11). The format has no public point, and a key of OpenSSL needs it:
/// it is the generator of the curve times `D`, which OpenSSL computes.
fn ec_of_number(curve: Enumerated<RecommendedCurve>, d: &[u8]) -> Result<EcKey<Private>, Refusal> {
    let what = "a Transparent EC Private Key";
    let (group, mut d) = (group_of(curve)?, Number::read(d, what)?);
    d.set_const_time();
    let mut order = BigNum::new().map_err(failed)?;
    let built = (|| {
        let mut ctx = BigNumContext::new()?;
        group.order(&mut order, &mut ctx)?;
        if d.num_bits() == 0 || *d.0 >= *order {
            return Ok(None);
        }
        let mut point = EcPoint::new(&group)?;
        point.mul_generator2(&group, &d, &mut ctx)?;
        EcKey::from_private_components(&group, &d, &point).map(Some)
    })();
    built.map_err(failed)?.ok_or_else(|| not_a_key(what))
}

/// The public point of a key, not compressed: the byte 4 and its two
/// numbers (KMIP 2.1, section 11.24, *EC Public Key Type Uncompressed*).
fn point_of<T: HasPublic>(ec: &EcKey<T>) -> Result<Vec<u8>, Refusal> {
    let mut ctx = BigNumContext::new().map_err(failed)?;
    let form = PointConversionForm::UNCOMPRESSED;
    let point = ec.public_key().to_bytes(ec.group(), form, &mut ctx);
    point.map_err(failed)
}

/// The public key of a *Transparent EC Public Key* (KMIP 2.1, section
/// 3.12). OpenSSL refuses bytes that are not a point of the curve.
fn ec_of_point(
    curve: Enumerated<RecommendedCurve>,
    point: &[u8],
) -> Result<EcKey<Public>, Refusal> {
    let group = group_of(curve)?;
    let mut ctx = BigNumContext::new().map_err(failed)?;
    EcPoint::from_bytes(&group, point, &mut ctx)
        .and_then(|point| EcKey::from_public_key(&group, &point))
        .map_err(|_| not_a_key("a Transparent EC Public Key"))
}

// --- Reading ------------------------------------------------------------------

/// The bytes of a key in DER, if they are few enough to be one, and not of an
/// algorithm that this OpenSSL is too old for.
fn der<'a>(bytes: &'a [u8], what: &str) -> Result<&'a [u8], Refusal> {
    if ml_kem::is_named_in(bytes) {
        ml_kem::here()?;
    }
    match bytes.len() <= MOST_DER {
        true => Ok(bytes),
        false => Err(not_a_key(what)),
    }
}

/// The private key a client registers, read from its format and checked.
///
/// A *PKCS#8* is read whatever it has besides the key: its attributes,
/// and the public key of its second version (RFC 5958), do not reach the
/// key of OpenSSL, so they are not kept and do not come back.
pub(super) fn private_key(
    format: Enumerated<KeyFormatType>,
    material: &KeyMaterial,
) -> Result<PKey<Private>, Refusal> {
    let key = match (format.known(), material) {
        (Some(KeyFormatType::Pkcs1), KeyMaterial::Bytes(bytes)) => {
            let what = "an RSA private key in PKCS#1";
            let rsa = Rsa::private_key_from_der(der(bytes, what)?);
            let rsa = rsa.map_err(|_| not_a_key(what))?;
            PKey::from_rsa(rsa).map_err(failed)?
        }
        (Some(KeyFormatType::Pkcs8), KeyMaterial::Bytes(bytes)) => {
            // An encrypted one is not one in the clear, and is not read.
            let what = "a private key in PKCS#8, in the clear";
            let key = PKey::private_key_from_pkcs8(der(bytes, what)?);
            key.map_err(|_| not_a_key(what))?
        }
        (
            Some(KeyFormatType::TransparentRsaPrivateKey),
            KeyMaterial::TransparentRsaPrivateKey { .. },
        ) => PKey::from_rsa(rsa_of_numbers(material)?).map_err(failed)?,
        (
            Some(KeyFormatType::TransparentDsaPrivateKey),
            KeyMaterial::TransparentDsaPrivateKey { .. },
        ) => PKey::from_dsa(dsa_of_numbers(material)?).map_err(failed)?,
        (
            Some(KeyFormatType::TransparentEcPrivateKey),
            KeyMaterial::TransparentEcPrivateKey {
                recommended_curve,
                d,
            },
        ) => PKey::from_ec_key(ec_of_number(*recommended_curve, d)?).map_err(failed)?,
        _ => return Err(not_taken(format, "a private key")),
    };
    match key.id() {
        Id::EC if curve_of(&key).is_some() => {
            let checked = key.ec_key().and_then(|ec| ec.check_key());
            checked.map_err(|_| not_a_key("an EC private key"))?;
        }
        Id::RSA => {
            let what = "an RSA private key of two primes";
            rsa_checked(&key.rsa().map_err(failed)?, what)?;
        }
        Id::DSA => {
            let dsa = key.dsa().map_err(failed)?;
            dsa_checked(&dsa, Some(dsa.priv_key()), "a DSA private key")?;
        }
        // Any 32 bytes are one.
        Id::ED25519 => {}
        // OpenSSL has checked it.
        _ if ml_kem::Set::of(&key).is_some() => {}
        _ => {
            let why = "this server registers a private key of RSA, of DSA, of Ed25519, of ML-KEM, \
                       or on one of its curves: P-224, P-256, P-384 and P-521, three of Brainpool and \
                       secp256k1";
            return Err(refusal(ResultReason::FeatureNotSupported, why));
        }
    }
    Ok(key)
}

/// The private key the backend gave, which is the *PKCS#8* this server
/// gave it: read, and not checked again.
pub(super) fn of_the_backend(pkcs8: &[u8]) -> Result<PKey<Private>, Refusal> {
    let failed = || catalogue_refusal("the backend gave what is not the key of this object");
    let key = der(pkcs8, "").map_err(|_| failed())?;
    let key = PKey::private_key_from_pkcs8(key).map_err(|_| failed())?;
    match algorithm_of(&key) {
        Some(_) => Ok(key),
        None => Err(failed()),
    }
}

/// The public key a client registers, read from its format and checked.
///
/// `None` is a key that is public and that this server does not read: one
/// of another algorithm, or on another curve. It is kept as it came, and
/// given back so.
pub(super) fn public_key(
    format: Enumerated<KeyFormatType>,
    material: &KeyMaterial,
) -> Result<Option<PKey<Public>>, Refusal> {
    let key = match (format.known(), material) {
        (Some(KeyFormatType::Pkcs1), KeyMaterial::Bytes(bytes)) => {
            let what = "an RSA public key in PKCS#1";
            let rsa = Rsa::public_key_from_der_pkcs1(der(bytes, what)?);
            PKey::from_rsa(rsa.map_err(|_| not_a_key(what))?).map_err(failed)?
        }
        (Some(KeyFormatType::X509), KeyMaterial::Bytes(bytes)) => {
            let what = "a public key in X.509";
            let key = PKey::public_key_from_der(der(bytes, what)?);
            key.map_err(|_| not_a_key(what))?
        }
        (
            Some(KeyFormatType::TransparentRsaPublicKey),
            KeyMaterial::TransparentRsaPublicKey {
                modulus,
                public_exponent,
            },
        ) => {
            let what = "a Transparent RSA Public Key";
            let (n, e) = (
                Number::read(modulus, what)?,
                Number::read(public_exponent, what)?,
            );
            let rsa = (|| Rsa::from_public_components(n.give()?, e.give()?))();
            PKey::from_rsa(rsa.map_err(failed)?).map_err(failed)?
        }
        (
            Some(KeyFormatType::TransparentDsaPublicKey),
            KeyMaterial::TransparentDsaPublicKey { p, q, g, y },
        ) => {
            let read = |bytes: &[u8]| Number::read(bytes, "a Transparent DSA Public Key");
            let (p, q, g, y) = (read(p)?, read(q)?, read(g)?, read(y)?);
            let dsa =
                (|| Dsa::from_public_components(p.give()?, q.give()?, g.give()?, y.give()?))();
            PKey::from_dsa(dsa.map_err(failed)?).map_err(failed)?
        }
        (
            Some(KeyFormatType::TransparentEcPublicKey),
            KeyMaterial::TransparentEcPublicKey {
                recommended_curve,
                q_string,
            },
        ) if CURVES
            .iter()
            .any(|(known, ..)| *recommended_curve == *known) =>
        {
            let ec = ec_of_point(*recommended_curve, q_string)?;
            PKey::from_ec_key(ec).map_err(failed)?
        }
        // Public by their fields, and not read.
        (
            Some(KeyFormatType::TransparentDhPublicKey),
            KeyMaterial::TransparentDhPublicKey { .. },
        )
        | (
            Some(KeyFormatType::TransparentEcPublicKey),
            KeyMaterial::TransparentEcPublicKey { .. },
        ) => return Ok(None),
        _ => return Err(not_taken(format, "a public key")),
    };
    match key.id() {
        Id::RSA => rsa_public_checked(&key.rsa().map_err(failed)?, "an RSA public key")?,
        Id::DSA => dsa_checked(&key.dsa().map_err(failed)?, None, "a DSA public key")?,
        Id::EC => {
            let Some(curve) = curve_of(&key) else {
                return Ok(None);
            };
            let ec = key.ec_key().map_err(failed)?;
            ec.check_key().map_err(|_| not_a_key("an EC public key"))?;
            // Made again from its point: OpenSSL writes a key with its
            // point compressed if it was read so, and no format this server
            // converts to says that it is.
            let ec = ec_of_point(curve.into(), &point_of(&ec)?)?;
            return PKey::from_ec_key(ec).map(Some).map_err(failed);
        }
        // Whether it is a point of the curve is seen when a signature is verified.
        Id::ED25519 if is_of_nobody(&key) => return Err(not_a_key("an Ed25519 public key")),
        Id::ED25519 => {}
        // OpenSSL has checked it.
        _ if ml_kem::Set::of(&key).is_some() => {}
        _ => return Ok(None),
    }
    Ok(Some(key))
}

// --- Writing ------------------------------------------------------------------

/// The *PKCS#8* of a private key, as OpenSSL writes it: the format of the
/// contract (`kmipkit_plugin::Material`).
pub(super) fn pkcs8(key: &PKey<Private>) -> Result<Secret<Vec<u8>>, Refusal> {
    key.private_key_to_pkcs8().map(Secret::new).map_err(failed)
}

/// The public key of a pair the backend made, which is a DER
/// *SubjectPublicKeyInfo* (`kmipkit_plugin::KeyFacts::public_key`).
pub(super) fn made_public_key(spki: &[u8]) -> Option<PKey<Public>> {
    let key = PKey::public_key_from_der(der(spki, "").ok()?).ok()?;
    if is_of_nobody(&key) {
        return None;
    }
    (algorithm_of(&key)? != CryptographicAlgorithm::Ec || curve_of(&key).is_some()).then_some(key)
}

/// A private key in one of the formats of its algorithm, as OpenSSL
/// writes it. A *Transparent RSA Private Key* has its eight numbers.
pub(super) fn private_material(
    key: &PKey<Private>,
    format: Enumerated<KeyFormatType>,
) -> Result<KeyMaterial, Refusal> {
    let material = match (key.id(), format.known()) {
        (Id::RSA, Some(KeyFormatType::Pkcs1)) => {
            let rsa = key.rsa().map_err(failed)?;
            let der = rsa.private_key_to_der().map(Secret::new);
            KeyMaterial::Bytes(der.map_err(failed)?)
        }
        (Id::RSA | Id::DSA | Id::EC | Id::ED25519, Some(KeyFormatType::Pkcs8)) => {
            KeyMaterial::Bytes(pkcs8(key)?)
        }
        (Id::EC, Some(KeyFormatType::TransparentEcPrivateKey)) => {
            let curve = curve_of(key).ok_or_else(|| not_given(format))?;
            let ec = key.ec_key().map_err(failed)?;
            KeyMaterial::TransparentEcPrivateKey {
                recommended_curve: curve.into(),
                d: secret(ec.private_key())?,
            }
        }
        (Id::RSA, Some(KeyFormatType::TransparentRsaPrivateKey)) => {
            let rsa = key.rsa().map_err(failed)?;
            let of = |number: Option<&BigNumRef>| number.map(secret).transpose();
            KeyMaterial::TransparentRsaPrivateKey {
                modulus: written(rsa.n())?,
                private_exponent: Some(secret(rsa.d())?),
                public_exponent: Some(written(rsa.e())?),
                p: of(rsa.p())?,
                q: of(rsa.q())?,
                prime_exponent_p: of(rsa.dmp1())?,
                prime_exponent_q: of(rsa.dmq1())?,
                crt_coefficient: of(rsa.iqmp())?,
            }
        }
        (Id::DSA, Some(KeyFormatType::TransparentDsaPrivateKey)) => {
            let dsa = key.dsa().map_err(failed)?;
            KeyMaterial::TransparentDsaPrivateKey {
                p: written(dsa.p())?,
                q: written(dsa.q())?,
                g: written(dsa.g())?,
                x: secret(dsa.priv_key())?,
            }
        }
        (_, Some(KeyFormatType::Pkcs8)) if ml_kem::Set::of(key).is_some() => {
            KeyMaterial::Bytes(pkcs8(key)?)
        }
        (_, Some(KeyFormatType::SeedPrivateKey)) if ml_kem::Set::of(key).is_some() => {
            let whole = pkcs8(key)?;
            let failed = || catalogue_refusal("the server failed");
            let (seed, key) = ml_kem::parts(&whole).ok_or_else(failed)?;
            let own = |bytes: &[u8]| Secret::new(bytes.to_vec());
            KeyMaterial::SeedPrivateKey {
                seed: seed.map(own),
                key: key.map(own),
            }
        }
        _ => return Err(not_given(format)),
    };
    Ok(material)
}

/// The public half of a key in one of the formats of its algorithm.
pub(super) fn public_material<T: HasPublic>(
    key: &PKey<T>,
    format: Enumerated<KeyFormatType>,
) -> Result<KeyMaterial, Refusal> {
    let bytes = |der: Result<Vec<u8>, ErrorStack>| der.map(|der| KeyMaterial::Bytes(der.into()));
    let material = match (key.id(), format.known()) {
        (Id::RSA, Some(KeyFormatType::Pkcs1)) => {
            let rsa = key.rsa().map_err(failed)?;
            bytes(rsa.public_key_to_der_pkcs1()).map_err(failed)?
        }
        (Id::RSA | Id::DSA | Id::EC | Id::ED25519, Some(KeyFormatType::X509)) => {
            bytes(key.public_key_to_der()).map_err(failed)?
        }
        (Id::EC, Some(KeyFormatType::TransparentEcPublicKey)) => {
            let curve = curve_of(key).ok_or_else(|| not_given(format))?;
            KeyMaterial::TransparentEcPublicKey {
                recommended_curve: curve.into(),
                q_string: point_of(&key.ec_key().map_err(failed)?)?,
            }
        }
        (Id::RSA, Some(KeyFormatType::TransparentRsaPublicKey)) => {
            let rsa = key.rsa().map_err(failed)?;
            KeyMaterial::TransparentRsaPublicKey {
                modulus: written(rsa.n())?,
                public_exponent: written(rsa.e())?,
            }
        }
        (Id::DSA, Some(KeyFormatType::TransparentDsaPublicKey)) => {
            let dsa = key.dsa().map_err(failed)?;
            KeyMaterial::TransparentDsaPublicKey {
                p: written(dsa.p())?,
                q: written(dsa.q())?,
                g: written(dsa.g())?,
                y: written(dsa.pub_key())?,
            }
        }
        (_, Some(KeyFormatType::X509)) if ml_kem::Set::of(key).is_some() => {
            bytes(key.public_key_to_der()).map_err(failed)?
        }
        (_, Some(KeyFormatType::Raw)) if ml_kem::Set::of(key).is_some() => {
            bytes(key.raw_public_key()).map_err(failed)?
        }
        _ => return Err(not_given(format)),
    };
    Ok(material)
}

#[cfg(test)]
mod tests {
    use openssl::symm::Cipher;

    use super::*;

    const RSA: CryptographicAlgorithm = CryptographicAlgorithm::Rsa;
    const DSA: CryptographicAlgorithm = CryptographicAlgorithm::Dsa;
    const EC: CryptographicAlgorithm = CryptographicAlgorithm::Ec;

    fn ec(nid: Nid) -> PKey<Private> {
        let group = EcGroup::from_curve_name(nid).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn rsa() -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
    }

    fn dsa() -> PKey<Private> {
        PKey::from_dsa(Dsa::generate(1024).unwrap()).unwrap()
    }

    fn public(key: &PKey<Private>) -> PKey<Public> {
        PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap()
    }

    fn reason<T>(answer: Result<T, Refusal>) -> ResultReason {
        answer.err().expect("it was not refused").reason
    }

    fn bytes(der: Vec<u8>) -> KeyMaterial {
        KeyMaterial::Bytes(der.into())
    }

    /// "The same key", for every format: the same numbers, so the same
    /// bytes in each format as OpenSSL writes it. A key that is read from
    /// any format of its algorithm is given in every one of them as the
    /// key it was made from.
    #[test]
    fn a_key_read_from_any_format_is_the_same_key_in_every_format() {
        let keys = [
            (RSA, rsa()),
            (DSA, dsa()),
            (EC, ec(Nid::X9_62_PRIME256V1)),
            (EC, ec(Nid::SECP384R1)),
            (EC, ec(Nid::SECP521R1)),
            (EC, ec(Nid::SECP224R1)),
            (EC, ec(Nid::BRAINPOOL_P256R1)),
            (EC, ec(Nid::BRAINPOOL_P384R1)),
            (EC, ec(Nid::BRAINPOOL_P512R1)),
            (EC, ec(Nid::SECP256K1)),
            (
                CryptographicAlgorithm::Ed25519,
                PKey::generate_ed25519().unwrap(),
            ),
        ];
        for (algorithm, key) in keys {
            let of_private = formats(algorithm, true);
            for came in of_private {
                let material = private_material(&key, (*came).into()).unwrap();
                let read = private_key((*came).into(), &material).unwrap();
                assert_eq!(algorithm_of(&read), Some(algorithm));
                assert_eq!(bits_of(&read), bits_of(&key));
                assert_eq!(*pkcs8(&read).unwrap(), *pkcs8(&key).unwrap(), "{came:?}");
                for given in of_private {
                    let given = (*given).into();
                    let (back, first) = (
                        private_material(&read, given),
                        private_material(&key, given),
                    );
                    assert_eq!(back.unwrap(), first.unwrap(), "{came:?} as {given}");
                }
                // And through the backend, which has its PKCS#8.
                let kept = of_the_backend(&pkcs8(&read).unwrap()).unwrap();
                let back = private_material(&kept, (*came).into()).unwrap();
                assert_eq!(back, material, "{came:?}");
            }

            let half = public(&key);
            let of_public = formats(algorithm, false);
            for came in of_public {
                let material = public_material(&half, (*came).into()).unwrap();
                let read = public_key((*came).into(), &material).unwrap().unwrap();
                assert_eq!(bits_of(&read), bits_of(&key));
                assert!(read.public_eq(&key), "{came:?}");
                for given in of_public {
                    let given = (*given).into();
                    let back = public_material(&read, given).unwrap();
                    assert_eq!(back, public_material(&half, given).unwrap(), "{came:?}");
                }
            }
            // No half in a format of the other, nor of another kind of key.
            for other in [of_public[of_public.len() - 1], KeyFormatType::Raw] {
                let refused = reason(private_material(&key, other.into()));
                assert_eq!(refused, ResultReason::KeyFormatTypeNotSupported);
            }
            let other = of_private[of_private.len() - 1];
            let refused = reason(public_material(&half, other.into()));
            assert_eq!(refused, ResultReason::KeyFormatTypeNotSupported);
        }
    }

    #[test]
    fn a_key_on_a_curve_is_one_of_that_curve_or_it_is_refused() {
        let p256 = RecommendedCurve::P256;
        let private = |curve: RecommendedCurve, d: &[u8]| {
            let material = KeyMaterial::TransparentEcPrivateKey {
                recommended_curve: curve.into(),
                d: Secret::new(d.to_vec()),
            };
            private_key(KeyFormatType::TransparentEcPrivateKey.into(), &material)
        };
        let public = |curve: RecommendedCurve, q_string: Vec<u8>| {
            let material = KeyMaterial::TransparentEcPublicKey {
                recommended_curve: curve.into(),
                q_string,
            };
            public_key(KeyFormatType::TransparentEcPublicKey.into(), &material)
        };
        let key = ec(Nid::X9_62_PRIME256V1).ec_key().unwrap();
        let point = point_of(&key).unwrap();

        // The number of a private key is from 1 to the order less one.
        let mut ctx = BigNumContext::new().unwrap();
        let mut order = BigNum::new().unwrap();
        key.group().order(&mut order, &mut ctx).unwrap();
        for wrong in [written(&order).unwrap(), vec![0], vec![0xFF], vec![]] {
            let refused = private(p256, &wrong);
            assert_eq!(reason(refused), ResultReason::InvalidField, "{wrong:?}");
        }
        order.sub_word(1).unwrap();
        assert!(private(p256, &written(&order).unwrap()).is_ok());

        // A point of another curve, one that is on none, infinity, and
        // nothing.
        let mut moved = point.clone();
        moved[64] ^= 1;
        for (curve, wrong) in [
            (RecommendedCurve::P384, point.clone()),
            (p256, moved),
            (p256, vec![0]),
            (p256, vec![]),
        ] {
            assert_eq!(reason(public(curve, wrong)), ResultReason::InvalidField);
        }

        // A curve this server does not read: a public key is kept as it
        // came, and a private key is refused.
        let k256 = RecommendedCurve::Secp224k1;
        assert!(public(k256, point.clone()).unwrap().is_none());
        let refused = private(k256, &[1]);
        assert_eq!(reason(refused), ResultReason::FeatureNotSupported);
        let other = ec(Nid::SECP224K1);
        let refused = private_key(
            KeyFormatType::Pkcs8.into(),
            &bytes(pkcs8(&other).unwrap().to_vec()),
        );
        assert_eq!(reason(refused), ResultReason::FeatureNotSupported);

        // A compressed point is the same key, and is given whole.
        let form = PointConversionForm::COMPRESSED;
        let short = key.public_key().to_bytes(key.group(), form, &mut ctx);
        let read = public(p256, short.unwrap()).unwrap().unwrap();
        let given = public_material(&read, KeyFormatType::TransparentEcPublicKey.into());
        let whole = KeyMaterial::TransparentEcPublicKey {
            recommended_curve: p256.into(),
            q_string: point,
        };
        assert_eq!(given.unwrap(), whole);
    }

    /// The numbers of an RSA key, as a client writes them.
    fn numbers(key: &PKey<Private>) -> [Vec<u8>; 8] {
        let rsa = key.rsa().unwrap();
        let of = |number: &BigNumRef| written(number).unwrap();
        [
            of(rsa.n()),
            of(rsa.d()),
            of(rsa.e()),
            of(rsa.p().unwrap()),
            of(rsa.q().unwrap()),
            of(rsa.dmp1().unwrap()),
            of(rsa.dmq1().unwrap()),
            of(rsa.iqmp().unwrap()),
        ]
    }

    /// A *Transparent RSA Private Key* with the numbers that are kept.
    fn transparent(numbers: &[Vec<u8>; 8], kept: [bool; 8]) -> KeyMaterial {
        let of = |at: usize| kept[at].then(|| Secret::new(numbers[at].clone()));
        KeyMaterial::TransparentRsaPrivateKey {
            modulus: numbers[0].clone(),
            private_exponent: of(1),
            public_exponent: kept[2].then(|| numbers[2].clone()),
            p: of(3),
            q: of(4),
            prime_exponent_p: of(5),
            prime_exponent_q: of(6),
            crt_coefficient: of(7),
        }
    }

    const TRANSPARENT: KeyFormatType = KeyFormatType::TransparentRsaPrivateKey;

    #[test]
    fn a_transparent_rsa_key_comes_back_with_its_eight_numbers() {
        let key = rsa();
        let numbers = numbers(&key);
        let whole = transparent(&numbers, [true; 8]);
        // Without the values of the Chinese remainder theorem, any of
        // them: they are computed, and are those of the key.
        for missing in [vec![5, 6, 7], vec![5], vec![7]] {
            let mut kept = [true; 8];
            missing.iter().for_each(|at| kept[*at] = false);
            let read = private_key(TRANSPARENT.into(), &transparent(&numbers, kept)).unwrap();
            assert_eq!(private_material(&read, TRANSPARENT.into()).unwrap(), whole);
            assert_eq!(*pkcs8(&read).unwrap(), *pkcs8(&key).unwrap());
        }
        // Without an exponent, or without a prime: not taken.
        for missing in [1, 2, 3, 4] {
            let mut kept = [true; 8];
            kept[missing] = false;
            let refused = private_key(TRANSPARENT.into(), &transparent(&numbers, kept));
            assert_eq!(reason(refused), ResultReason::FeatureNotSupported);
        }
    }

    /// A PKCS#8 with one attribute after its key (RFC 5958, section 2:
    /// `attributes [0] IMPLICIT Attributes OPTIONAL`): the one OpenSSL
    /// writes, with fifteen bytes more and the length of its sequence.
    fn with_an_attribute(pkcs8: &[u8]) -> Vec<u8> {
        // keyUsage, 2.5.29.15, with a BIT STRING.
        let attribute = [
            0xA0, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x31, 0x04, 0x03, 0x02, 0x00,
            0x80,
        ];
        assert_eq!(pkcs8[..2], [0x30, 0x82]);
        let length = u16::from_be_bytes([pkcs8[2], pkcs8[3]]) + attribute.len() as u16;
        let mut with = vec![0x30, 0x82];
        with.extend(length.to_be_bytes());
        with.extend(&pkcs8[4..]);
        with.extend(attribute);
        with
    }

    #[test]
    fn what_a_pkcs8_has_besides_its_key_does_not_come_back() {
        let key = rsa();
        let plain = pkcs8(&key).unwrap();
        let with = with_an_attribute(&plain);
        assert_ne!(with, *plain);
        let read = private_key(KeyFormatType::Pkcs8.into(), &bytes(with)).unwrap();
        assert_eq!(*pkcs8(&read).unwrap(), *plain);
        // Nor what follows the key in its Byte String.
        let followed = [&plain[..], &[0; 8]].concat();
        let read = private_key(KeyFormatType::Pkcs8.into(), &bytes(followed)).unwrap();
        assert_eq!(*pkcs8(&read).unwrap(), *plain);
    }

    #[test]
    fn what_is_not_a_key_in_its_format_is_an_invalid_field() {
        let (rsa_key, dsa_key) = (rsa(), dsa());
        let pkcs1 = rsa_key.rsa().unwrap().private_key_to_der().unwrap();
        let plain = pkcs8(&rsa_key).unwrap().to_vec();
        let encrypted = rsa_key
            .private_key_to_pkcs8_passphrase(Cipher::aes_256_cbc(), b"a password")
            .unwrap();
        let numbers = numbers(&rsa_key);
        let with = |at: usize, number: Vec<u8>| {
            let mut numbers = numbers.clone();
            numbers[at] = number;
            transparent(&numbers, [true; 8])
        };
        // The modulus of another key: numbers that are no key.
        let another = super::tests::numbers(&rsa())[0].clone();
        let negative = [&[0x80][..], &numbers[1][1..]].concat();

        let pkcs1_of = |der: Vec<u8>| (KeyFormatType::Pkcs1, bytes(der));
        let pkcs8_of = |der: Vec<u8>| (KeyFormatType::Pkcs8, bytes(der));
        let wrong = [
            // A wrong length, noise, nothing, and one format in another.
            pkcs1_of(pkcs1[..pkcs1.len() - 1].to_vec()),
            pkcs8_of(plain[..plain.len() / 2].to_vec()),
            pkcs1_of(b"not a key".to_vec()),
            pkcs8_of(Vec::new()),
            pkcs1_of(plain.clone()),
            pkcs8_of(pkcs1.clone()),
            // One that is not in the clear.
            pkcs8_of(encrypted),
            // A structure of more bytes than a key has, whatever it holds.
            pkcs1_of([&pkcs1[..], &vec![0; MOST_DER][..]].concat()),
            pkcs8_of(vec![0x30; MOST_DER + 1]),
            // Numbers that do not make a key, one that is negative, one
            // that is nothing, and one longer than any number of a key.
            (TRANSPARENT, with(0, another)),
            (TRANSPARENT, with(1, numbers[2].clone())),
            (TRANSPARENT, with(3, numbers[4].clone())),
            (TRANSPARENT, with(7, vec![1])),
            (TRANSPARENT, with(4, vec![1])),
            (TRANSPARENT, with(1, negative)),
            (TRANSPARENT, with(3, Vec::new())),
            (TRANSPARENT, with(1, vec![0x7F; MOST_NUMBER + 1])),
        ];
        for (format, material) in wrong {
            let refused = private_key(format.into(), &material);
            assert_eq!(reason(refused), ResultReason::InvalidField, "{format:?}");
        }

        // The numbers of a DSA key that are not those of one.
        let dsa = dsa_key.dsa().unwrap();
        let of = |number: &BigNumRef| written(number).unwrap();
        let (p, q, g, x) = (of(dsa.p()), of(dsa.q()), of(dsa.g()), of(dsa.priv_key()));
        let transparent = |p: &[u8], q: &[u8], g: &[u8], x: &[u8]| {
            let material = KeyMaterial::TransparentDsaPrivateKey {
                p: p.to_vec(),
                q: q.to_vec(),
                g: g.to_vec(),
                x: x.into(),
            };
            private_key(KeyFormatType::TransparentDsaPrivateKey.into(), &material)
        };
        transparent(&p, &q, &g, &x).unwrap();
        let mut composite = p.clone();
        *composite.last_mut().unwrap() ^= 0x02;
        for refused in [
            transparent(&composite, &q, &g, &x),
            transparent(&p, &q, &[1], &x),
            transparent(&p, &q, &[2], &x),
            transparent(&p, &q, &g, &q),
            transparent(&p, &q, &g, &[0]),
            transparent(&p, &g, &g, &x),
            // Small numbers that are a group: 23 = 2 * 11 + 1.
            transparent(&[23], &[11], &[4], &[3]),
        ] {
            assert_eq!(reason(refused), ResultReason::InvalidField);
        }

        // And of a public key.
        let y = of(dsa.pub_key());
        let public = |g: &[u8], y: &[u8]| {
            let material = KeyMaterial::TransparentDsaPublicKey {
                p: p.clone(),
                q: q.clone(),
                g: g.to_vec(),
                y: y.to_vec(),
            };
            public_key(KeyFormatType::TransparentDsaPublicKey.into(), &material)
        };
        assert!(public(&g, &y).unwrap().is_some());
        for refused in [public(&g, &[2]), public(&[1], &y), public(&g, &p)] {
            assert_eq!(reason(refused), ResultReason::InvalidField);
        }
        let rsa_public = |n: &[u8], e: &[u8]| {
            let material = KeyMaterial::TransparentRsaPublicKey {
                modulus: n.to_vec(),
                public_exponent: e.to_vec(),
            };
            public_key(KeyFormatType::TransparentRsaPublicKey.into(), &material)
        };
        assert!(rsa_public(&numbers[0], &numbers[2]).unwrap().is_some());
        let mut even = numbers[0].clone();
        *even.last_mut().unwrap() &= 0xFE;
        for refused in [
            rsa_public(&numbers[0], &[1]),
            rsa_public(&numbers[0], &[4]),
            rsa_public(&numbers[0], &numbers[0]),
            // An even modulus, one of too few bits, and one too long.
            rsa_public(&even, &numbers[2]),
            rsa_public(&[0x7F; 32], &numbers[2]),
            rsa_public(&[0x7F; MOST_NUMBER], &numbers[2]),
            rsa_public(&[0x7F; MOST_NUMBER + 1], &numbers[2]),
        ] {
            assert_eq!(reason(refused), ResultReason::InvalidField);
        }
    }

    /// An RSA key of 1024 bits and three primes, made for this test with
    /// `openssl genrsa -primes 3 -traditional 1024` and used nowhere: its
    /// PKCS#1, which has its third prime in `otherPrimeInfos`.
    const THREE_PRIMES: &str = concat!(
        "3082027d020101028181009baf24fce04016176e73858e51b7af013edd6a613bb2e4c66b8664f230912ceeba",
        "084c20230ef141886393242b97eb120e8cf64edf7c1cdb4a260297a112c23d394b79e5ff346a72473c80947a",
        "e6e3a8fce2ed8140097ecc5a6ed3b6212fe6a1f168a6afc598ad1d6cdf680688bceb9f2e11c960323febe16b",
        "9ffe084c6ef6350203010001028180158648a1e1cb5a8290d5ce00585202133502dde365a29d38c5c3060fea",
        "21184a4554425a2b1eb4c26fbdfab5b174fbd36b3de93d6c3f4a7b05ea730302a1a2422a0479a50df5fcf97f",
        "74ac81fd4b070fb36269b1370d82d2527b00572a7a9044bdd9480d160d1b4877c08f943a5fe667f1ede61df2",
        "06aea99c2192f141c770c1022b301317704cd6ecea2db25abe6823d18b6dde29350fa781e6c451bd56e539bd",
        "78de7f7eef0315c20169794f022b1a08a3d12a833a43d8f2526178e5fe7e2305580a344f3a263d6113822b60",
        "953af28fb4d559b3b220b73e4b022b264f105e6cdcd7edc47c5bd35f292bd1efbb191b2f5e4c25984b8a95b4",
        "144ee8026596c0dfb476e4a92801022b036d67c3bdc910fea5ad21535bcb4bb9e77a68a0cf4a2ee9a1e309e2",
        "753b7dea08cd0a8d9c05a049d65609022b058da55e58cbb6c97d526b9a8082b62af450b6124f32479a2d5c11",
        "87025491cee3b6098b67f929feed12ae30818a308187022b1fd8266741887892ad222b2f2d01670fd0266b0d",
        "ddd83dbf326b65ffd1e3d2d9d87e20fa27feb3ac96fcd1022b016fb26bbddcf5f347b3ded6c5e4e64d244a57",
        "51cccbd01d2b9d0480c16ad13bda33f630d254feadae31c1022b0f469f0ea08dac4013d4871b7f05e185a4ad",
        "77d8b830336d7ec8f70efda0994f122f7422337d37a17fd822",
    );

    #[test]
    fn a_key_of_three_primes_is_not_registered() {
        let digit = |at: usize| u8::from_str_radix(&THREE_PRIMES[at..at + 2], 16).unwrap();
        let pkcs1: Vec<u8> = (0..THREE_PRIMES.len()).step_by(2).map(digit).collect();
        // OpenSSL reads it, and says it is a key.
        let rsa = Rsa::private_key_from_der(&pkcs1).unwrap();
        assert!(rsa.check_key().unwrap());
        let pkcs8 = PKey::from_rsa(rsa).unwrap().private_key_to_pkcs8().unwrap();
        for (format, der) in [(KeyFormatType::Pkcs1, pkcs1), (KeyFormatType::Pkcs8, pkcs8)] {
            let refused = private_key(format.into(), &bytes(der));
            assert_eq!(reason(refused), ResultReason::InvalidField);
        }
    }

    #[test]
    fn a_key_of_another_algorithm_is_not_registered() {
        for key in [ec(Nid::SECP224K1), PKey::generate_ed448().unwrap()] {
            let der = key.private_key_to_pkcs8().unwrap();
            let refused = private_key(KeyFormatType::Pkcs8.into(), &bytes(der));
            assert_eq!(reason(refused), ResultReason::FeatureNotSupported);
            // Its public key is one, and is kept without being read.
            let der = key.public_key_to_der().unwrap();
            let kept = public_key(KeyFormatType::X509.into(), &bytes(der));
            assert!(kept.unwrap().is_none());
        }
        // What the backend gives is the key of the object, or a failure
        // of the server: never an answer about the request.
        let der = PKey::generate_ed448().unwrap().private_key_to_pkcs8();
        for given in [der.unwrap(), b"noise".to_vec(), vec![0x30; MOST_DER + 1]] {
            assert_eq!(reason(of_the_backend(&given)), ResultReason::GeneralFailure);
        }
    }

    #[test]
    fn a_refusal_and_a_debug_say_nothing_of_a_key() {
        let key = rsa();
        let numbers = numbers(&key);
        let mut wrong = numbers.clone();
        wrong[7] = vec![1];
        let refused = private_key(TRANSPARENT.into(), &transparent(&wrong, [true; 8]));
        let message = refused.err().unwrap().message;
        let expected = "the Key Material is not an RSA private key of two primes";
        assert_eq!(message, expected);

        let material = private_material(&key, TRANSPARENT.into()).unwrap();
        let shown = format!("{material:?}");
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        for secret in &numbers[3..] {
            let (decimal, hexadecimal) = (format!("{:?}", &secret[..4]), hex(&secret[..4]));
            assert!(!shown.contains(&decimal[1..decimal.len() - 1]), "{shown}");
            assert!(!shown.to_lowercase().contains(&hexadecimal), "{shown}");
        }
    }
}
