//! ML-KEM: the examples of NIST give the secrets NIST says, also that of the
//! implicit rejection, a pair is of its seed, and what an OpenSSL without
//! ML-KEM makes of it all.

mod common;

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{CryptographicUsageMask, KemAlgorithm, KeyFormatType};
use kmipkit_plugin::{
    Backend, BackendError, Call, CreateKey, Created, Decapsulate, Encapsulate, ErrorKind,
    ImportKey, KeyClass, KeyRef, KeySpec, Material, Support,
};
use kmipkit_plugin_check::ml_kem::{SETS, example, pkcs8};
use kmipkit_plugin_common::ml_kem::{SETS as SIZES, Set, is_there};
use openssl::pkey::PKey;
use openssl::sha::sha256;

use common::{ctx, id};

/// The three, each with its name in the examples.
fn sets() -> impl Iterator<Item = (&'static str, &'static Set)> {
    SETS.into_iter().zip(&SIZES)
}

fn spec(set: &Set) -> KeySpec {
    let algorithm = Some(set.algorithm.into());
    KeySpec::new(KeyClass::Private, algorithm, set.private_bits())
}

fn import(backend: &dyn Backend, set: &Set, pkcs8: Vec<u8>) -> Result<Created, BackendError> {
    let material = Material::clear(KeyClass::Private, pkcs8);
    let usage = CryptographicUsageMask::KEY_AGREEMENT;
    let request = ImportKey::new(id("key"), spec(set), usage, true, material);
    backend.import_key(&ctx(), &request)
}

fn pair(backend: &dyn Backend, spec: KeySpec) -> Result<Created, BackendError> {
    let usage = CryptographicUsageMask::KEY_AGREEMENT;
    let request = CreateKey::new(id("key"), spec, usage, true);
    backend.create_key_pair(&ctx(), &request)
}

fn secret(bits: u32) -> CreateKey {
    let spec = KeySpec::new(KeyClass::SecretData, None, bits);
    CreateKey::new(id("secret"), spec, CryptographicUsageMask::DERIVE_KEY, true)
}

fn parameters() -> CryptographicParameters {
    CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem)
}

/// The secret that a ciphertext gives, and its length asked for in bits.
fn opened(
    backend: &dyn Backend,
    key: &KeyRef,
    data: &[u8],
    bits: u32,
) -> Result<Vec<u8>, BackendError> {
    let parameters = parameters();
    let request = Decapsulate::new(secret(bits), &parameters, data);
    let made = backend.decapsulate(&ctx(), &id("key"), key, &request)?;
    let material = backend.export_key(&ctx(), &id("secret"), &made.key)?;
    Ok(material.bytes.to_vec())
}

fn kind<T>(answer: Result<T, BackendError>) -> ErrorKind {
    answer.err().expect("it was not refused").kind
}

#[test]
fn the_examples_of_nist_give_the_secrets_nist_says() {
    if !is_there() {
        return;
    }
    let backend = common::backend("nist", "");
    let backend = &*backend;
    for (name, set) in sets() {
        let key = import(backend, set, pkcs8(name, &[], &example(name, "dk"))).unwrap();
        let open = |data: &[u8]| opened(backend, &key.key, data, 256);
        assert_eq!(open(&example(name, "c")).unwrap(), example(name, "k"));
        // The implicit rejection: another secret, always the same, no error.
        for _ in 0..2 {
            let bad = open(&example(name, "c.bad")).unwrap();
            assert_eq!(bad, example(name, "k.bad"));
        }
        // The length is the one thing that is seen of a ciphertext.
        let mut long = example(name, "c");
        long.push(0);
        for wrong in [&long[..], &long[..long.len() - 2], &[]] {
            assert_eq!(kind(open(wrong)), ErrorKind::CryptoFailure);
        }
        // And the secret has one length.
        for bits in [128, 512] {
            let made = opened(backend, &key.key, &example(name, "c"), bits);
            assert_eq!(kind(made), ErrorKind::BadParameters);
        }
    }
}

#[test]
fn a_key_is_brought_as_its_seed_as_itself_or_as_both() {
    if !is_there() {
        return;
    }
    let backend = common::backend("forms", "");
    let backend = &*backend;
    for (name, set) in sets() {
        let seed = example(name, "seed");
        let public = |pkcs8: &[u8]| {
            let key = PKey::private_key_from_pkcs8(pkcs8).unwrap();
            assert_eq!(
                key.raw_public_key().unwrap().len(),
                set.public_bytes as usize
            );
            (
                sha256(&key.raw_public_key().unwrap()).to_vec(),
                key.raw_private_key().unwrap(),
            )
        };
        let (hash, whole) = public(&pkcs8(name, &seed, &[]));
        assert_eq!(hash, example(name, "ek.sha256"));
        for given in [
            pkcs8(name, &seed, &[]),
            pkcs8(name, &[], &whole),
            pkcs8(name, &seed, &whole),
        ] {
            let made = import(backend, set, given).unwrap();
            let back = backend.export_key(&ctx(), &id("key"), &made.key).unwrap();
            assert_eq!(public(&back.bytes), (hash.clone(), whole.clone()));
        }
        // A seed that is not of the key, a key that is not whole, and a key
        // that is altered.
        let mut altered = whole.clone();
        *altered.last_mut().unwrap() ^= 1;
        // One alone, whose hash of its public key is not of it (FIPS 203,
        // section 7.3): no seed says it before.
        let mut unhashed = whole.clone();
        unhashed[whole.len() - 64] ^= 1;
        let other = example(name, "dk");
        for wrong in [
            pkcs8(name, &[], &unhashed),
            pkcs8(name, &seed, &other),
            pkcs8(name, &seed[1..], &[]),
            pkcs8(name, &[], &whole[1..]),
            pkcs8(name, &seed, &altered),
        ] {
            assert_eq!(kind(import(backend, set, wrong)), ErrorKind::BadParameters);
        }
        // Nor is it a key of another set.
        let next = SIZES.iter().find(|one| one.algorithm != set.algorithm);
        let made = import(backend, next.unwrap(), pkcs8(name, &seed, &[]));
        assert_eq!(kind(made), ErrorKind::BadParameters);
    }
}

#[test]
fn a_pair_opens_what_its_public_key_encapsulates() {
    if !is_there() {
        return;
    }
    let backend = common::backend("pairs", "");
    let backend = &*backend;
    let mut secrets = Vec::new();
    for (_, set) in sets() {
        let made = pair(backend, spec(set)).unwrap();
        let digest = &made.facts.digests[0];
        assert_eq!(digest.key_format_type, Some(KeyFormatType::Pkcs8.into()));
        let public = made.facts.public_key.as_ref().unwrap();
        let parameters = parameters();
        for _ in 0..2 {
            let request = Encapsulate::new(secret(256), &parameters, public);
            let shared = backend.encapsulate(&ctx(), &request).unwrap();
            assert_eq!(shared.data.len(), set.data_bytes);
            let key = &shared.secret.key;
            let own = backend.export_key(&ctx(), &id("secret"), key).unwrap();
            let other = opened(backend, &made.key, &shared.data, 256).unwrap();
            assert_eq!(own.bytes.to_vec(), other);
            secrets.push(other);
        }
        // The length of the private key, and no other.
        for bits in [set.public_bytes * 8, 256] {
            let mut wrong = spec(set);
            wrong.length_bits = bits;
            assert_eq!(kind(pair(backend, wrong)), ErrorKind::UnsupportedParameters);
        }
    }
    secrets.sort();
    secrets.dedup();
    assert_eq!(secrets.len(), 6, "a secret came twice");
}

/// The continuous integration runs this with an OpenSSL older than 3.5 too.
#[test]
fn it_is_declared_only_if_openssl_has_it() {
    let backend = common::backend("declared", "");
    let version = openssl::version::version();
    let old = openssl::version::number() < 0x3050_0000;
    assert_eq!(is_there(), !old, "{version}");
    let capabilities = backend.capabilities();
    for (name, set) in sets() {
        for call in [
            Call::ImportKey,
            Call::CreateKeyPair,
            Call::Encapsulate,
            Call::Decapsulate,
        ] {
            let algorithm = Some(set.algorithm.into());
            let lengths = [set.private_bits()];
            let keys = Support::keys(call, KeyClass::Private, algorithm, &lengths);
            assert_eq!(capabilities.supports.contains(&keys), !old, "{version}");
        }
        if old {
            let made = pair(&*backend, spec(set));
            assert_eq!(kind(made), ErrorKind::UnsupportedParameters, "{version}");
            let made = import(&*backend, set, pkcs8(name, &example(name, "seed"), &[]));
            assert_eq!(kind(made), ErrorKind::UnsupportedParameters, "{version}");
        }
    }
}
