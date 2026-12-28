//! Secrets to share: RSASVE and DHKEM (decision 0080), and ML-KEM (decision
//! 0082).
//!
//! RSASVE is that of NIST SP 800-56B Rev. 2, section 7.2.1, with RSA of 2048
//! to 8192 bits. DHKEM is that of RFC 9180, section 4.1, on the curves of the
//! plugin, each with the hash its section 7.1 gives it.
//!
//! OpenSSL has both, and the library this is written with does not reach
//! them. So what is here is what goes around the operations it does reach:
//! RSA with no padding, ECDH and HKDF. ML-KEM is not made of others, and
//! [`crate::raw`] reaches it.

use std::ops::RangeInclusive;

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::KemAlgorithm;
use kmipkit_plugin::{BackendError, ErrorKind, KeyClass, KeySpec};
use kmipkit_plugin_common::ml_kem::{self, Set};
use kmipkit_plugin_common::signature::public_key;
use openssl::bn::{BigNumContext, BigNumRef};
use openssl::derive::Deriver;
use openssl::ec::{EcKey, EcPoint, PointConversionForm};
use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rand::rand_priv_bytes;
use openssl::rsa::Padding;
use zeroize::Zeroizing;

use crate::signature::{PrivateKey, failed};
use crate::{error, raw};

/// The bits of a modulus that shares a secret.
const RSA: RangeInclusive<u32> = 2048..=8192;

/// What RFC 9180 says of a curve, in its section 7.1.
struct Curve {
    /// `kem_id`.
    id: u16,
    /// The hash of its HKDF.
    md: fn() -> &'static MdRef,
    /// `Nsecret`, in bytes.
    secret: usize,
    /// `Nenc`, in bytes: a point that is not compressed.
    point: usize,
}

fn curve(nid: Nid) -> Option<Curve> {
    let of = |id, md, secret, point| Curve {
        id,
        md,
        secret,
        point,
    };
    match nid {
        Nid::X9_62_PRIME256V1 => Some(of(0x0010, Md::sha256, 32, 65)),
        Nid::SECP384R1 => Some(of(0x0011, Md::sha384, 48, 97)),
        Nid::SECP521R1 => Some(of(0x0012, Md::sha512, 64, 133)),
        _ => None,
    }
}

/// How a key shares a secret.
enum Way {
    /// With the bytes of the modulus, which are those of the secret and of
    /// its data.
    Rsasve(usize),
    Dhkem(Curve),
    MlKem(&'static Set),
}

impl Way {
    /// That of this key, if the request asks for it and for a secret of its
    /// size.
    fn of<T: HasPublic>(
        key: &PKeyRef<T>,
        parameters: &CryptographicParameters,
        secret: &KeySpec,
    ) -> Result<Way, BackendError> {
        let way = match key.id() {
            Id::RSA if RSA.contains(&key.bits()) => Some(Way::Rsasve(key.size())),
            Id::EC => {
                let nid = key.ec_key().map_err(failed)?.group().curve_name();
                nid.and_then(curve).map(Way::Dhkem)
            }
            _ => Set::of(key).map(Way::MlKem),
        };
        let way = way.ok_or_else(|| {
            let why = "the plugin shares a secret with RSA of 2048 to 8192 bits, on P-256, P-384 \
                       and P-521, and with ML-KEM";
            error(ErrorKind::UnsupportedParameters, why)
        })?;
        let (algorithm, bytes) = match &way {
            Way::Rsasve(bytes) => (KemAlgorithm::Rsasve, *bytes),
            Way::Dhkem(curve) => (KemAlgorithm::Dhkem, curve.secret),
            Way::MlKem(_) => (KemAlgorithm::Mlkem, ml_kem::SECRET_BYTES),
        };
        if *parameters != CryptographicParameters::new().kem_algorithm(algorithm) {
            let why = format!("this key shares a secret with {algorithm:?} and nothing else");
            return Err(error(ErrorKind::BadParameters, why));
        }
        if *secret != KeySpec::new(KeyClass::SecretData, None, bytes as u32 * 8) {
            let why = format!("with this key the secret has {bytes} bytes, and is Secret Data");
            return Err(error(ErrorKind::BadParameters, why));
        }
        Ok(way)
    }
}

/// A secret for the owner of a public key, and the data that gives it.
pub(crate) fn encapsulate(
    spki: &[u8],
    parameters: &CryptographicParameters,
    secret: &KeySpec,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), BackendError> {
    let (key, _) = public_key(spki)?;
    match Way::of(&key, parameters, secret)? {
        Way::Rsasve(bytes) => rsasve(&key, bytes),
        Way::Dhkem(curve) => ephemeral(&key, &curve),
        Way::MlKem(set) => raw::encapsulate(&key, ml_kem::SECRET_BYTES, set.data_bytes),
    }
    .map_err(|_| {
        let why = "OpenSSL does not encapsulate with this public key";
        error(ErrorKind::BadParameters, why)
    })
}

/// The secret that this data gives to the owner of a private key.
pub(crate) fn decapsulate(
    key: &PrivateKey,
    parameters: &CryptographicParameters,
    secret: &KeySpec,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    match Way::of(&key.key, parameters, secret)? {
        Way::Rsasve(bytes) => recover(&key.key, bytes, data),
        Way::Dhkem(curve) => agree(&key.key, &curve, data),
        // FIPS 203, section 7.3: the length is all there is to look at. Other
        // data of this length gives another secret, and nothing says so.
        Way::MlKem(set) if data.len() != set.data_bytes => Ok(None),
        Way::MlKem(_) => raw::decapsulate(&key.key, ml_kem::SECRET_BYTES, data).map(Some),
    }
    // The same whatever it is: the contract asks for one answer.
    .ok()
    .flatten()
    .ok_or_else(|| {
        let why = "no encapsulation for this key gives this data";
        error(ErrorKind::CryptoFailure, why)
    })
}

// --- RSASVE -------------------------------------------------------------------

/// Whether `1 < number < n - 1`, as the standard asks of the secret and of the
/// data. `number` has the bytes of the modulus.
fn in_range(number: &[u8], n: &BigNumRef) -> Result<bool, ErrorStack> {
    let mut last = n.to_owned()?;
    last.sub_word(1)?;
    let last = last.to_vec_padded(number.len() as i32)?;
    let (end, start) = number.split_last().unwrap_or((&0, &[]));
    let over_one = *end > 1 || start.iter().any(|byte| *byte != 0);
    Ok(over_one && number < last.as_slice())
}

fn rsasve(key: &PKey<Public>, bytes: usize) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), ErrorStack> {
    let rsa = key.rsa()?;
    let mut secret = Zeroizing::new(vec![0; bytes]);
    // One in two at least is taken: the bits over the modulus are cleared.
    let spare = bytes as u32 * 8 - key.bits();
    loop {
        rand_priv_bytes(&mut secret)?;
        secret[0] &= 0xff >> spare;
        if in_range(&secret, rsa.n())? {
            break;
        }
    }
    let mut data = vec![0; bytes];
    rsa.public_encrypt(&secret, &mut data, Padding::NONE)?;
    Ok((secret, data))
}

fn recover(
    key: &PKey<Private>,
    bytes: usize,
    data: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, ErrorStack> {
    let rsa = key.rsa()?;
    if data.len() != bytes || !in_range(data, rsa.n())? {
        return Ok(None);
    }
    let mut secret = Zeroizing::new(vec![0; bytes]);
    rsa.private_decrypt(data, &mut secret, Padding::NONE)?;
    Ok(Some(secret))
}

// --- DHKEM --------------------------------------------------------------------

/// `Encap`, with a key made for this once.
fn ephemeral(
    peer: &PKey<Public>,
    curve: &Curve,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), ErrorStack> {
    let own = PKey::from_ec_key(EcKey::generate(peer.ec_key()?.group())?)?;
    let data = point(&own)?;
    let secret = derive(&own, peer, curve, &data, &point(peer)?)?;
    Ok((secret, data))
}

/// `Decap`.
fn agree(
    key: &PKey<Private>,
    curve: &Curve,
    data: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, ErrorStack> {
    // A point can be written in other ways, and this is the one of the RFC.
    if data.len() != curve.point || data[0] != 4 {
        return Ok(None);
    }
    let own = key.ec_key()?;
    let mut ctx = BigNumContext::new()?;
    let peer = EcPoint::from_bytes(own.group(), data, &mut ctx)?;
    let peer = EcKey::from_public_key(own.group(), &peer)?;
    // On the curve, and not the point at infinity.
    peer.check_key()?;
    let peer = PKey::from_ec_key(peer)?;
    derive(key, &peer, curve, data, &point(key)?).map(Some)
}

/// `SerializePublicKey`.
fn point<T: HasPublic>(key: &PKeyRef<T>) -> Result<Vec<u8>, ErrorStack> {
    let key = key.ec_key()?;
    let mut ctx = BigNumContext::new()?;
    let form = PointConversionForm::UNCOMPRESSED;
    key.public_key().to_bytes(key.group(), form, &mut ctx)
}

/// `ExtractAndExpand` of what ECDH gives, `enc` and `pkRm`: the two steps of
/// HKDF with the labels of the RFC, which OpenSSL does in one.
fn derive(
    own: &PKeyRef<Private>,
    peer: &PKeyRef<Public>,
    curve: &Curve,
    enc: &[u8],
    recipient: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ErrorStack> {
    let mut deriver = Deriver::new(own)?;
    deriver.set_peer(peer)?;
    let agreed = Zeroizing::new(deriver.derive_to_vec()?);
    let id = curve.id.to_be_bytes();
    let length = (curve.secret as u16).to_be_bytes();
    let ikm = [&b"HPKE-v1KEM"[..], &id, b"eae_prk", &agreed].concat();
    let ikm = Zeroizing::new(ikm);
    let mut hkdf = PkeyCtx::new_id(Id::HKDF)?;
    hkdf.derive_init()?;
    hkdf.set_hkdf_md((curve.md)())?;
    hkdf.set_hkdf_key(&ikm)?;
    // At once: OpenSSL 3.0.13 keeps the last part alone of one that is added in
    // several, and gives a secret that nobody else has.
    let info = [
        &length[..],
        b"HPKE-v1KEM",
        &id,
        b"shared_secret",
        enc,
        recipient,
    ];
    hkdf.add_hkdf_info(&info.concat())?;
    let mut secret = Zeroizing::new(vec![0; curve.secret]);
    hkdf.derive(Some(&mut secret))?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use openssl::bn::BigNum;

    use super::*;

    /// The two ends of the range of SP 800-56B, sections 7.1.1 and 7.1.2.
    #[test]
    fn neither_one_nor_the_modulus_less_one_is_in_range() {
        let n = BigNum::from_u32(0x0100_01ff).unwrap();
        let is = |number: u32| in_range(&number.to_be_bytes(), &n).unwrap();
        for (number, inside) in [
            (0, false),
            (1, false),
            (2, true),
            (0x0100, true),
            (0x0100_01fd, true),
            (0x0100_01fe, false),
            (0x0100_01ff, false),
            (u32::MAX, false),
        ] {
            assert_eq!(is(number), inside, "{number:#x}");
        }
    }
}
