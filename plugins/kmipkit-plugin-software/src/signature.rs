//! Private keys and signatures: which key a PKCS#8 holds, how a request
//! asks to sign, and OpenSSL doing it (decision 0033).
//!
//! | Key | Makes | Signs | Verifies |
//! |---|---|---|---|
//! | RSA | 2048, 3072 and 4096 bits | from 2048 to 8192 bits | from 1024 to 8192 bits |
//! | EC | P-256, P-384 and P-521 | the same | the same |
//! | ML-KEM | 512, 768 and 1024 | never | never |
//!
//! RSA signs with PKCS#1 v1.5 or PSS, and a curve with ECDSA, both with
//! SHA-224, SHA-256, SHA-384 or SHA-512. SHA-1 and RSA of less than 2048
//! bits verify and never sign: NIST SP 800-131A Rev. 2, sections 3 and 9,
//! allows them for "legacy use" alone. DSA keys are kept and do nothing.
//!
//! An RSA key decrypts too, with OAEP and any of those hashes, SHA-1 among
//! them (decision 0079).

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::Digest;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, KeyFormatType, RecommendedCurve, Tag,
};
use kmipkit_plugin::kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit_plugin::{BackendError, Crypt, Crypted, ErrorKind, KeyClass, KeySpec, Sign};
use kmipkit_plugin_common::ml_kem::{SEED_BYTES, Set, is_there};
use kmipkit_plugin_common::oaep::Oaep;
pub(crate) use kmipkit_plugin_common::signature::{CURVES, OTHER_CURVES, curves};
use kmipkit_plugin_common::signature::{
    Plan, Scheme, key_of_tested_primes, of_ed25519, spec_of, whole_key,
};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rand::rand_priv_bytes;
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use zeroize::Zeroizing;

use crate::error;

/// The RSA keys the plugin makes, in bits. Above 4096 the time to find the
/// primes is of tens of seconds.
pub(crate) const RSA_MADE: [u32; 3] = [2048, 3072, 4096];
fn unsupported(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::UnsupportedParameters, detail)
}

fn bad(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::BadParameters, detail)
}

/// Nothing of what OpenSSL says is in it: it is of a key.
pub(crate) fn failed(_: ErrorStack) -> BackendError {
    error(ErrorKind::Internal, "OpenSSL failed with a key")
}

// --- The keys -----------------------------------------------------------------

/// A private key, read by OpenSSL from the PKCS#8 of the contract.
pub(crate) struct PrivateKey {
    pub(crate) key: PKey<Private>,
    /// What it is, whoever said something else.
    pub(crate) spec: KeySpec,
}

/// What a private key says besides its bytes, in [`crate::KeyFacts`].
pub(crate) struct Said {
    pub(crate) spec: KeySpec,
    /// As a DER *SubjectPublicKeyInfo*.
    pub(crate) public_key: Vec<u8>,
    pub(crate) digest: Option<Digest>,
}

impl PrivateKey {
    /// `None` for what is not a PKCS#8 in the clear, or is a key the
    /// plugin does not keep.
    pub(crate) fn read(pkcs8: &[u8]) -> Option<PrivateKey> {
        PrivateKey::of(PKey::private_key_from_pkcs8(pkcs8).ok()?)
    }

    /// One that comes in the clear, by the server, which tested its primes: the rest is seen again.
    pub(crate) fn read_tested(pkcs8: &[u8]) -> Option<PrivateKey> {
        PrivateKey::of(key_of_tested_primes(pkcs8)?)
    }

    /// One that comes wrapped, and nobody has seen: it is a whole key.
    pub(crate) fn read_whole(pkcs8: &[u8]) -> Option<PrivateKey> {
        PrivateKey::of(whole_key(pkcs8)?)
    }

    fn of(key: PKey<Private>) -> Option<PrivateKey> {
        let spec = match key.id() {
            Id::DSA => KeySpec::new(
                KeyClass::Private,
                Some(CryptographicAlgorithm::Dsa.into()),
                key.bits(),
            ),
            _ => spec_of(&key)?,
        };
        Some(PrivateKey { key, spec })
    }

    /// Makes a pair. The class of `spec` was looked at already.
    pub(crate) fn new(spec: &KeySpec) -> Result<PrivateKey, BackendError> {
        let made = match (spec.algorithm.and_then(Enumerated::known), spec.curve) {
            (Some(CryptographicAlgorithm::Rsa), None) if RSA_MADE.contains(&spec.length_bits) => {
                Rsa::generate(spec.length_bits).and_then(PKey::from_rsa)
            }
            (Some(CryptographicAlgorithm::Ec), Some(curve)) => {
                let known = |entry: &&(RecommendedCurve, Nid, u32)| {
                    curve == entry.0 && spec.length_bits == entry.2
                };
                let (_, nid, _) = curves().find(known).ok_or_else(|| not_made(spec))?;
                EcGroup::from_curve_name(*nid)
                    .and_then(|group| EcKey::generate(&group))
                    .and_then(PKey::from_ec_key)
            }
            (Some(CryptographicAlgorithm::Ed25519), None) if spec.length_bits == 256 => {
                PKey::generate_ed25519()
            }
            // FIPS 203, algorithm 19: a pair is made of 64 random bytes.
            (Some(_), None) => {
                let set = Set::named(spec.algorithm)
                    .filter(|set| is_there() && spec.length_bits == set.private_bits())
                    .ok_or_else(|| not_made(spec))?;
                let mut seed = Zeroizing::new([0; SEED_BYTES]);
                rand_priv_bytes(seed.as_mut_slice()).and_then(|()| set.from_seed(&seed))
            }
            _ => return Err(not_made(spec)),
        };
        PrivateKey::of(made.map_err(failed)?).ok_or_else(|| not_made(spec))
    }

    /// Its material, as the contract has it.
    pub(crate) fn pkcs8(&self) -> Result<Secret<Vec<u8>>, BackendError> {
        let pkcs8 = self.key.private_key_to_pkcs8().map_err(failed)?;
        Ok(Secret::new(pkcs8))
    }

    /// Signs a digest.
    pub(crate) fn sign(&self, plan: &Plan, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        let mask = match plan.scheme {
            Scheme::Pss { mask, .. } => mask.unwrap_or(plan.hash),
            _ => plan.hash,
        };
        let mut signature = Vec::new();
        PkeyCtx::new(&self.key)
            .and_then(|mut ctx| {
                ctx.sign_init()?;
                plan.set(&mut ctx, mask)?;
                ctx.sign_to_vec(digest, &mut signature)
            })
            // The key and each parameter are good by themselves: what is
            // left is a salt that does not fit in the key with the digest.
            .map_err(|_| bad("OpenSSL does not sign so: the salt may be too long for the key"))?;
        Ok(signature)
    }

    /// Signs with Ed25519, whose signature is of the data itself.
    pub(crate) fn sign_ed25519(&self, req: &Sign<'_>) -> Result<Vec<u8>, BackendError> {
        let data = of_ed25519(req.parameters, &req.step, req.input)?;
        let mut signer = Signer::new_without_digest(&self.key).map_err(failed)?;
        signer.sign_oneshot_to_vec(data).map_err(failed)
    }

    /// Decrypts with OAEP, if it is a key of RSA.
    pub(crate) fn decrypt(&self, req: &Crypt<'_>) -> Result<Crypted, BackendError> {
        if self.key.id() != Id::RSA {
            let why = "of the private keys, the plugin decrypts with those of RSA";
            return Err(unsupported(why));
        }
        let mut data = Oaep::of(req)?.decrypt(&self.key, req.data)?;
        Ok(Crypted::new(std::mem::take(&mut *data)))
    }

    pub(crate) fn said(&self) -> Result<Said, BackendError> {
        Ok(Said {
            spec: self.spec.clone(),
            public_key: self.key.public_key_to_der().map_err(failed)?,
            digest: self.digest()?,
        })
    }

    /// The *Digest* of KMIP (2.1, section 4.21): SHA-256 of the key in the
    /// default format of its algorithm (section 4.26, table 81), which only
    /// the plugin can compute of a key it made and nobody has seen. None
    /// for DSA, which it does not make: the server hashes what it is given.
    fn digest(&self) -> Result<Option<Digest>, BackendError> {
        let (format, bytes) = match self.spec.curve {
            None if self.key.id() == Id::RSA => {
                let rsa = self.key.rsa().map_err(failed)?;
                let pkcs1 = rsa.private_key_to_der().map_err(failed)?;
                (KeyFormatType::Pkcs1, Secret::new(pkcs1))
            }
            // KMIP says no default for them: decisions 0082 and 0119 do.
            None if self.key.id() == Id::ED25519 || Set::of(&self.key).is_some() => {
                (KeyFormatType::Pkcs8, self.pkcs8()?)
            }
            None => return Ok(None),
            // A structure is hashed as the TTLV of its Key Material.
            Some(curve) => {
                let ec = self.key.ec_key().map_err(failed)?;
                let d = ec.private_key();
                let d = d.to_vec_padded(d.num_bits() / 8 + 1).map_err(failed)?;
                let material = Ttlv::new(
                    Tag::KeyMaterial,
                    Value::Structure(vec![
                        Ttlv::new(Tag::RecommendedCurve, Value::Enumeration(curve.value())),
                        Ttlv::new(Tag::D, Value::BigInteger(d)),
                    ]),
                );
                let bytes = ttlv::encode(&material)
                    .map_err(|_| error(ErrorKind::Internal, "a key that KMIP cannot write"))?;
                (KeyFormatType::TransparentEcPrivateKey, Secret::new(bytes))
            }
        };
        Ok(Some(Digest {
            hashing_algorithm: HashingAlgorithm::Sha256.into(),
            digest_value: Some(openssl::sha::sha256(&bytes).to_vec()),
            key_format_type: Some(format.into()),
        }))
    }
}

fn not_made(spec: &KeySpec) -> BackendError {
    unsupported(format!("the plugin makes no pair like {spec:?}"))
}
