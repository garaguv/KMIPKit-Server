//! Signatures: how a request asks for one, checked, and OpenSSL hashing and
//! verifying (decision 0033).
//!
//! RSA with PKCS#1 v1.5 or PSS, and a curve with ECDSA, both with SHA-224, SHA-256,
//! SHA-384, SHA-512 or the four of SHA-3; and Ed25519. SHA-1 and RSA of less than 2048
//! bits verify and never sign: NIST SP 800-131A Rev. 2, sections 3 and 9,
//! allows them for "legacy use" alone.

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, MaskGenerator, PaddingMethod, RecommendedCurve,
};
use kmipkit_plugin::{
    BackendError, ErrorKind, KeyClass, KeySpec, Step, StreamRef, ToSign, Verified, Verify,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::error::ErrorStack;
use openssl::hash::{Hasher, MessageDigest};
use openssl::md::{Md, MdRef};
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::{PkeyCtx, PkeyCtxRef};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Verifier};

use crate::error;
use crate::ml_kem::Set;
use crate::streams::{Streams, other_use};

/// The RSA keys that sign, and those that verify.
const RSA_SIGNS: std::ops::RangeInclusive<u32> = 2048..=8192;
const RSA_VERIFIES: std::ops::RangeInclusive<u32> = 1024..=8192;

/// The curves of the plugins: those of NIST that KMIP names, from 128 bits
/// of strength. With each, its bits.
pub const CURVES: [(RecommendedCurve, Nid, u32); 3] = [
    (RecommendedCurve::P256, Nid::X9_62_PRIME256V1, 256),
    (RecommendedCurve::P384, Nid::SECP384R1, 384),
    (RecommendedCurve::P521, Nid::SECP521R1, 521),
];

/// Whether a private key is one whole key: its public half is that of its private one, and the
/// numbers of RSA go together. OpenSSL reads one that is not, and gives the public half that it
/// says: that of anybody. Of Ed25519 and ML-KEM it makes the public half itself.
pub fn is_whole(key: &PKeyRef<Private>) -> bool {
    let checked = || match key.id() {
        Id::RSA if key.bits() > *RSA_SIGNS.end() => Ok(false),
        Id::RSA => key.rsa()?.check_key(),
        Id::EC => key.ec_key()?.check_key().map(|()| true),
        Id::DSA if key.bits() > *RSA_SIGNS.end() => Ok(false),
        Id::DSA => {
            let dsa = key.dsa()?;
            let (mut ctx, mut own) = (BigNumContext::new()?, BigNum::new()?);
            own.mod_exp(dsa.g(), dsa.priv_key(), dsa.p(), &mut ctx)?;
            Ok(own == *dsa.pub_key())
        }
        _ => Ok(true),
    };
    let whole = checked().unwrap_or(false);
    let _ = ErrorStack::get();
    whole
}

/// The curves of the plugins that have no other limit than OpenSSL, beside those: P-224, those of
/// Brainpool (RFC 5639) and secp256k1 (SEC 2).
pub const OTHER_CURVES: [(RecommendedCurve, Nid, u32); 5] = [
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

/// All of them.
pub fn curves() -> impl Iterator<Item = &'static (RecommendedCurve, Nid, u32)> {
    CURVES.iter().chain(&OTHER_CURVES)
}

/// A hash, as OpenSSL has it.
#[derive(Clone, Copy)]
pub struct Hash {
    /// Its name in KMIP.
    pub name: HashingAlgorithm,
    /// The bytes of its digest.
    pub bytes: usize,
    digest: fn() -> MessageDigest,
    md: fn() -> &'static MdRef,
}

impl Hash {
    pub(crate) fn md(&self) -> &'static MdRef {
        (self.md)()
    }
}

const fn hash(
    name: HashingAlgorithm,
    bytes: usize,
    digest: fn() -> MessageDigest,
    md: fn() -> &'static MdRef,
) -> Hash {
    Hash {
        name,
        bytes,
        digest,
        md,
    }
}

const HASHES: [Hash; 9] = [
    hash(HashingAlgorithm::Sha1, 20, MessageDigest::sha1, Md::sha1),
    hash(
        HashingAlgorithm::Sha224,
        28,
        MessageDigest::sha224,
        Md::sha224,
    ),
    hash(
        HashingAlgorithm::Sha256,
        32,
        MessageDigest::sha256,
        Md::sha256,
    ),
    hash(
        HashingAlgorithm::Sha384,
        48,
        MessageDigest::sha384,
        Md::sha384,
    ),
    hash(
        HashingAlgorithm::Sha512,
        64,
        MessageDigest::sha512,
        Md::sha512,
    ),
    hash(
        HashingAlgorithm::Sha3_224,
        28,
        MessageDigest::sha3_224,
        Md::sha3_224,
    ),
    hash(
        HashingAlgorithm::Sha3_256,
        32,
        MessageDigest::sha3_256,
        Md::sha3_256,
    ),
    hash(
        HashingAlgorithm::Sha3_384,
        48,
        MessageDigest::sha3_384,
        Md::sha3_384,
    ),
    hash(
        HashingAlgorithm::Sha3_512,
        64,
        MessageDigest::sha3_512,
        Md::sha3_512,
    ),
];

fn unsupported(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::UnsupportedParameters, detail)
}

fn bad(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::BadParameters, detail)
}

/// Nothing of what OpenSSL says is in it: it is of a key.
fn failed(_: ErrorStack) -> BackendError {
    error(ErrorKind::Internal, "OpenSSL failed with a key")
}

/// What a key says it is, if it is one the plugins know: the
/// [`KeySpec`] of its private half.
pub fn spec_of<T: HasPublic>(key: &PKeyRef<T>) -> Option<KeySpec> {
    let (algorithm, curve) = match key.id() {
        Id::RSA => (CryptographicAlgorithm::Rsa, None),
        Id::EC => (CryptographicAlgorithm::Ec, Some(curve_of(key)?)),
        Id::ED25519 => (CryptographicAlgorithm::Ed25519, None),
        // Its length is that of the private half, whichever this is.
        _ => {
            let set = Set::of(key)?;
            let algorithm = Some(set.algorithm.into());
            return Some(KeySpec::new(
                KeyClass::Private,
                algorithm,
                set.private_bits(),
            ));
        }
    };
    let mut spec = KeySpec::new(KeyClass::Private, Some(algorithm.into()), key.bits());
    spec.curve = curve.map(Enumerated::Known);
    Some(spec)
}

/// The curve of a key, if it is one of the plugins'.
fn curve_of<T: HasPublic>(key: &PKeyRef<T>) -> Option<RecommendedCurve> {
    let nid = key.ec_key().ok()?.group().curve_name()?;
    let curve = curves().find(|(_, known, _)| *known == nid)?;
    Some(curve.0)
}

/// The public key of a request that verifies, and what it is.
pub fn public_key(spki: &[u8]) -> Result<(PKey<Public>, KeySpec), BackendError> {
    let key = PKey::public_key_from_der(spki).map_err(|_| bad("the public key is not one"))?;
    let spec = spec_of(&key).ok_or_else(other_key)?;
    Ok((key, spec))
}

fn other_key() -> BackendError {
    unsupported("the plugin does not sign with a key like this")
}

// --- How to sign --------------------------------------------------------------

/// The scheme of a signature.
#[derive(Clone, Copy)]
pub enum Scheme {
    /// RSASSA-PKCS1-v1_5.
    Pkcs1,
    /// RSASSA-PSS with MGF1. To sign, both are always said.
    Pss {
        /// The hash of the mask, if it is said.
        mask: Option<Hash>,
        /// The bytes of the salt, if they are said. Not negative.
        salt: Option<i32>,
    },
    /// ECDSA.
    Ecdsa,
}

/// Refuses the parameters that would change a signature or a MAC and that no
/// plugin here applies: what is made without them is not what was asked for.
pub fn applied(parameters: &CryptographicParameters) -> Result<(), BackendError> {
    let flags = [
        parameters.deterministic,
        parameters.internal,
        parameters.external_mu,
    ];
    if flags.contains(&Some(true))
        || parameters.context_string.is_some()
        || parameters.random.is_some()
        || parameters.input_key_material.is_some()
    {
        return Err(unsupported(
            "the plugin applies no Deterministic, Internal, External Mu, Context String, Random \
             or Input Key Material",
        ));
    }
    Ok(())
}

/// The same for a MAC, which these too would change: a CMAC, or a shorter one.
pub fn applied_to_a_mac(parameters: &CryptographicParameters) -> Result<(), BackendError> {
    if parameters.block_cipher_mode.is_some() || parameters.tag_length.is_some() {
        return Err(unsupported(
            "the plugin applies no Block Cipher Mode or Tag Length to a MAC",
        ));
    }
    applied(parameters)
}

/// What Ed25519 signs: the data itself, whole, with no hash that anybody says (RFC 8032, section
/// 5.1.6). It goes twice through the data, so none comes in pieces.
pub fn of_ed25519<'a>(
    parameters: &CryptographicParameters,
    step: &Step,
    input: ToSign<'a>,
) -> Result<&'a [u8], BackendError> {
    if parameters.cryptographic_algorithm != Some(CryptographicAlgorithm::Ed25519.into())
        || parameters.hashing_algorithm.is_some()
    {
        return Err(bad("a key of Ed25519 signs with Ed25519, and with no hash"));
    }
    applied(parameters)?;
    match (step, input) {
        (Step::Whole, ToSign::Data(data)) => Ok(data),
        _ => Err(unsupported("Ed25519 signs whole data, and no digest")),
    }
}

/// The parameters of a request, checked against the key.
#[derive(Clone, Copy)]
pub struct Plan {
    /// The hash of the data.
    pub hash: Hash,
    /// The scheme.
    pub scheme: Scheme,
}

/// The hash a field names. SHA-1 is taken where it does not sign.
pub(crate) fn hash_of(
    named: Option<Enumerated<HashingAlgorithm>>,
    sha1: bool,
) -> Result<Hash, BackendError> {
    let named = named.ok_or_else(|| bad("a Hashing Algorithm is needed"))?;
    let known = |hash: &&Hash| named == hash.name && (sha1 || hash.name != HashingAlgorithm::Sha1);
    HASHES
        .iter()
        .find(known)
        .copied()
        .ok_or_else(|| unsupported(format!("the plugin does not do this with {named}")))
}

impl Plan {
    /// How a request signs, or verifies, with this key.
    pub fn of(
        key: &KeySpec,
        parameters: &CryptographicParameters,
        signs: bool,
    ) -> Result<Plan, BackendError> {
        let known = |(curve, ..): &(RecommendedCurve, Nid, u32)| key.curve == Some((*curve).into());
        let algorithm = match key.algorithm.and_then(Enumerated::known) {
            Some(CryptographicAlgorithm::Rsa) => CryptographicAlgorithm::Rsa,
            Some(CryptographicAlgorithm::Ec) if curves().any(known) => CryptographicAlgorithm::Ec,
            _ => return Err(other_key()),
        };
        if !parameters
            .cryptographic_algorithm
            .is_some_and(|named| named == algorithm)
        {
            return Err(bad("the parameters name another algorithm than the key's"));
        }
        applied(parameters)?;
        let hash = hash_of(parameters.hashing_algorithm, !signs)?;
        if algorithm == CryptographicAlgorithm::Ec {
            let scheme = Scheme::Ecdsa;
            return Ok(Plan { hash, scheme });
        }
        let sizes = if signs { RSA_SIGNS } else { RSA_VERIFIES };
        if !sizes.contains(&key.length_bits) {
            return Err(unsupported(format!(
                "an RSA key of {} bits: the plugin does this with {} to {}",
                key.length_bits,
                sizes.start(),
                sizes.end()
            )));
        }
        let padding = parameters
            .padding_method
            .ok_or_else(|| bad("a signature of RSA needs a Padding Method"))?;
        let scheme = match padding.known() {
            Some(PaddingMethod::Pkcs1V1_5) => Scheme::Pkcs1,
            Some(PaddingMethod::Pss) => {
                if !parameters
                    .mask_generator
                    .is_some_and(|named| named == MaskGenerator::Mgf1)
                {
                    return Err(unsupported("the plugin makes the mask of PSS with MGF1"));
                }
                // PKCS#1, appendix A.2.3: the one there is.
                if parameters.trailer_field.is_some_and(|field| field != 1) {
                    return Err(unsupported("the Trailer Field of PSS is 1"));
                }
                let named = parameters.mask_generator_hashing_algorithm;
                let mask = named
                    .map(|named| hash_of(Some(named), !signs))
                    .transpose()?;
                let salt = parameters.salt_length;
                if salt.is_some_and(|salt| salt < 0) {
                    return Err(bad("the Salt Length is not a number of bytes"));
                }
                if signs && (mask.is_none() || salt.is_none()) {
                    return Err(bad("PSS signs with a mask and a salt that are said"));
                }
                Scheme::Pss { mask, salt }
            }
            _ => return Err(unsupported("the plugin signs with PKCS#1 v1.5 or PSS")),
        };
        Ok(Plan { hash, scheme })
    }

    /// The digest to sign, of whole data or already made.
    pub fn digest(&self, input: ToSign<'_>) -> Result<Vec<u8>, BackendError> {
        match input {
            ToSign::Data(data) => {
                let digest = openssl::hash::hash((self.hash.digest)(), data);
                digest.map(|digest| digest.to_vec()).map_err(failed)
            }
            ToSign::Digest(digest) if digest.len() == self.hash.bytes => Ok(digest.to_vec()),
            ToSign::Digest(digest) => Err(bad(format!(
                "a digest of {} bytes, and {:?} has {}",
                digest.len(),
                self.hash.name,
                self.hash.bytes
            ))),
            _ => Err(unsupported("the plugin signs data or its digest")),
        }
    }

    /// Begins to hash long data.
    pub fn hasher(&self) -> Result<Hasher, BackendError> {
        Hasher::new((self.hash.digest)()).map_err(failed)
    }

    /// Tells OpenSSL how, with this hash for the mask of PSS.
    pub fn set<T>(&self, ctx: &mut PkeyCtxRef<T>, mask: Hash) -> Result<(), ErrorStack> {
        ctx.set_signature_md((self.hash.md)())?;
        match self.scheme {
            Scheme::Ecdsa => Ok(()),
            Scheme::Pkcs1 => ctx.set_rsa_padding(Padding::PKCS1),
            Scheme::Pss { salt, .. } => {
                ctx.set_rsa_padding(Padding::PKCS1_PSS)?;
                ctx.set_rsa_mgf1_md((mask.md)())?;
                // Where nobody said it, to verify, OpenSSL reads the length
                // in the signature.
                let salt = salt.map_or(RsaPssSaltlen::MAXIMUM_LENGTH, RsaPssSaltlen::custom);
                ctx.set_rsa_pss_saltlen(salt)
            }
        }
    }

    /// Whether this is the signature of a digest. What OpenSSL cannot read
    /// as a signature is a wrong one.
    pub fn verify(
        &self,
        key: &PKeyRef<Public>,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<bool, BackendError> {
        // The mask nobody said is that of the data or, by the default of
        // KMIP (2.1, table 59), of SHA-1.
        let masks: &[Hash] = match &self.scheme {
            Scheme::Pss { mask: None, .. } => &[self.hash, HASHES[0]],
            Scheme::Pss {
                mask: Some(mask), ..
            } => std::slice::from_ref(mask),
            _ => std::slice::from_ref(&self.hash),
        };
        for mask in masks {
            let mut ctx = PkeyCtx::new(key).map_err(failed)?;
            ctx.verify_init().map_err(failed)?;
            self.set(&mut ctx, *mask).map_err(failed)?;
            if ctx.verify(digest, signature).unwrap_or(false) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

// --- What is signed, in pieces or not -----------------------------------------

/// Long data that is hashed, to sign it or to verify it.
pub struct Hashing {
    plan: Plan,
    hasher: Hasher,
    signs: bool,
}

/// How far a piece of what is signed takes it.
pub enum Hashed {
    /// There is more to come.
    More(StreamRef),
    /// The digest, at the end, and how it is signed.
    All(Plan, Vec<u8>),
}

/// What a request signs, or a signature is of.
pub struct Input<'a> {
    /// The key: the identifier of its object, or the public key itself.
    pub of: &'a [u8],
    /// To sign it, and not to verify it.
    pub signs: bool,
    /// Whole, or which piece.
    pub step: &'a Step,
    /// The data, or its digest.
    pub input: ToSign<'a>,
    /// How the parameters of the request say it, for one that begins: long
    /// data goes on as it began.
    pub plan: Plan,
}

/// Hashes what is signed. Long data waits in `streams` between its pieces,
/// among whatever else the plugin has there.
pub fn hashed<W: From<Hashing> + TryInto<Hashing>>(
    streams: &Streams<W>,
    request: &Input<'_>,
) -> Result<Hashed, BackendError> {
    let Input {
        of,
        signs,
        step,
        input,
        plan,
    } = *request;
    let (name, mut hashing) = match step {
        Step::Whole => return Ok(Hashed::All(plan, plan.digest(input)?)),
        Step::Begin => {
            let hasher = plan.hasher()?;
            let begun = Hashing {
                plan,
                hasher,
                signs,
            };
            (None, begun)
        }
        Step::Continue(stream) | Step::Finish(stream) => {
            let (name, work) = streams.take(stream, of)?;
            match work.try_into() {
                Ok(hashing) if hashing.signs == signs => (Some(name), hashing),
                _ => return Err(other_use()),
            }
        }
    };
    // `checked` has seen that long data is not a digest.
    hashing.hasher.update(input.bytes()).map_err(failed)?;
    if matches!(step, Step::Finish(_)) {
        let digest = hashing.hasher.finish().map_err(failed)?;
        return Ok(Hashed::All(hashing.plan, digest.to_vec()));
    }
    streams.put(name, of, hashing.into()).map(Hashed::More)
}

/// The whole of [`verify`](kmipkit_plugin::Backend::verify): a public key is
/// not a secret and comes with the request, so OpenSSL does it here, whatever
/// the backend is.
pub fn verify<W: From<Hashing> + TryInto<Hashing>>(
    streams: &Streams<W>,
    req: &Verify<'_>,
) -> Result<Verified, BackendError> {
    let (key, spec) = public_key(req.public_key)?;
    if key.id() == Id::ED25519 {
        let data = of_ed25519(req.parameters, &req.step, req.input)?;
        let signature = req.signature.unwrap_or_default();
        let mut verifier = Verifier::new_without_digest(&key).map_err(failed)?;
        // What cannot be read as a signature is a wrong one.
        let valid = verifier.verify_oneshot(signature, data).unwrap_or(false);
        return Ok(Verified::new(valid));
    }
    let request = Input {
        of: req.public_key,
        signs: false,
        step: &req.step,
        input: req.input,
        plan: Plan::of(&spec, req.parameters, false)?,
    };
    match hashed(streams, &request)? {
        Hashed::More(stream) => Ok(Verified::more(stream)),
        Hashed::All(plan, digest) => {
            // `checked` has seen that it is there.
            let signature = req.signature.unwrap_or_default();
            Ok(Verified::new(plan.verify(&key, &digest, signature)?))
        }
    }
}
