//! Secrets to share: the examples of others give the secret they say, what the
//! plugin encapsulates comes back, and data that nothing gives is refused.

mod common;

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, KemAlgorithm, RecommendedCurve,
};
use kmipkit_plugin::{
    Backend, BackendError, CreateKey, Created, Decapsulate, Encapsulate, Encapsulated, ErrorKind,
    ImportKey, KeyClass, KeyRef, KeySpec, Material,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::{Padding, Rsa};

use common::{ctx, id};

fn hex(text: &str) -> Vec<u8> {
    let digit = |at| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(digit).collect()
}

fn on(curve: RecommendedCurve, bits: u32) -> KeySpec {
    let algorithm = Some(CryptographicAlgorithm::Ec.into());
    let mut spec = KeySpec::new(KeyClass::Private, algorithm, bits);
    spec.curve = Some(curve.into());
    spec
}

fn rsa(bits: u32) -> KeySpec {
    let algorithm = Some(CryptographicAlgorithm::Rsa.into());
    KeySpec::new(KeyClass::Private, algorithm, bits)
}

fn import(backend: &dyn Backend, spec: KeySpec, key: &PKey<Private>) -> KeyRef {
    let material = Material::clear(KeyClass::Private, key.private_key_to_pkcs8().unwrap());
    let usage = CryptographicUsageMask::KEY_AGREEMENT;
    let request = ImportKey::new(id("key"), spec, usage, false, material);
    backend.import_key(&ctx(), &request).unwrap().key
}

fn secret(bits: u32) -> CreateKey {
    let spec = KeySpec::new(KeyClass::SecretData, None, bits);
    let usage = CryptographicUsageMask::DERIVE_KEY;
    CreateKey::new(id("secret"), spec, usage, true)
}

fn with(algorithm: KemAlgorithm) -> CryptographicParameters {
    CryptographicParameters::new().kem_algorithm(algorithm)
}

fn encapsulate(
    backend: &dyn Backend,
    public: &[u8],
    algorithm: KemAlgorithm,
    bits: u32,
) -> Result<Encapsulated, BackendError> {
    let parameters = with(algorithm);
    backend.encapsulate(&ctx(), &Encapsulate::new(secret(bits), &parameters, public))
}

fn decapsulate(
    backend: &dyn Backend,
    key: &KeyRef,
    algorithm: KemAlgorithm,
    bits: u32,
    data: &[u8],
) -> Result<Created, BackendError> {
    let parameters = with(algorithm);
    let request = Decapsulate::new(secret(bits), &parameters, data);
    backend.decapsulate(&ctx(), &id("key"), key, &request)
}

fn export(backend: &dyn Backend, created: &Created) -> Vec<u8> {
    let material = backend.export_key(&ctx(), &id("secret"), &created.key);
    material.unwrap().bytes.to_vec()
}

fn kind<T>(answer: Result<T, BackendError>) -> ErrorKind {
    answer.err().expect("it was not refused").kind
}

struct Example {
    curve: RecommendedCurve,
    nid: Nid,
    bits: u32,
    private: &'static str,
    data: &'static str,
    secret: &'static str,
}

/// P-256 and P-521 are the examples of RFC 9180, appendices A.3.1 and A.6.1.
/// It has none on P-384: that one is of the command `openssl pkeyutl -encap
/// -kemop DHKEM` of OpenSSL 3.5.5.
const EXAMPLES: [Example; 3] = [
    Example {
        curve: RecommendedCurve::P256,
        nid: Nid::X9_62_PRIME256V1,
        bits: 256,
        private: "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
        data: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e\
               5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        secret: "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
    },
    Example {
        curve: RecommendedCurve::P384,
        nid: Nid::SECP384R1,
        bits: 384,
        private: "777be70ff1e84f435a33a0c9b51ae66579e7114d9d8e01292cb622a7baf800728cbe68286cca81e448\
                  be8a7798dee1f8",
        data: "0497e463ef33d68bb02cf6e702fd36c9ac7c1da25fe10063c2b1e75839beae2dec947ef8beff53912c55\
               a474708d20770397f51b44183cddd71949bccab388b1e1d6a81acef17edaed9ce43eacec193a4af4b1e6\
               a5bb9c8dfeffcd257d560dda01",
        secret: "371dff839ded16fc4f18af60b12e609cd4037438747a753da7b93d87bf31291232edd3d42e35a3b3f4\
                 d0274087a03236",
    },
    Example {
        curve: RecommendedCurve::P521,
        nid: Nid::SECP521R1,
        bits: 521,
        private: "01462680369ae375e4b3791070a7458ed527842f6a98a79ff5e0d4cbde83c27196a3916956655523a6\
                  a2556a7af62c5cadabe2ef9da3760bb21e005202f7b2462847",
        data: "040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab8900aaeed46ed73a4905575\
               8425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f2731ece2013dc3fb7c8d21654bb161b463962ca19e\
               8c654ff24c94dd2898de12051f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef86\
               3dd5739d2f29b0",
        secret: "776ab421302f6eff7d7cb5cb1adaea0cd50872c71c2d63c30c4f1d5e43653336fef33b103c67e7a98a\
                 dd2d3b66e2fda95b5b2a667aa9dac7e59cc1d46d30e818",
    },
];

impl Example {
    fn key(&self) -> PKey<Private> {
        let group = EcGroup::from_curve_name(self.nid).unwrap();
        let number = BigNum::from_slice(&hex(self.private)).unwrap();
        let mut ctx = BigNumContext::new_secure().unwrap();
        let mut public = EcPoint::new(&group).unwrap();
        public.mul_generator2(&group, &number, &mut ctx).unwrap();
        let key = EcKey::from_private_components(&group, &number, &public).unwrap();
        PKey::from_ec_key(key).unwrap()
    }
}

#[test]
fn dhkem_gives_the_secrets_of_others_and_its_own() {
    let backend = common::backend("dhkem", "");
    let backend = &*backend;
    for example in EXAMPLES {
        let (own, bits) = (example.key(), example.secret.len() as u32 * 4);
        let key = import(backend, on(example.curve, example.bits), &own);
        let decapsulate = |data: &[u8]| decapsulate(backend, &key, KemAlgorithm::Dhkem, bits, data);
        let data = hex(example.data);
        let shared = decapsulate(&data).unwrap();
        assert_eq!(shared.facts.spec, secret(bits).spec);
        assert_eq!(export(backend, &shared), hex(example.secret));

        let public = own.public_key_to_der().unwrap();
        let made = encapsulate(backend, &public, KemAlgorithm::Dhkem, bits).unwrap();
        assert_eq!(made.data.len(), data.len());
        let shared = decapsulate(&made.data).unwrap();
        assert_eq!(export(backend, &shared), export(backend, &made.secret));

        // The point written in two other ways that OpenSSL reads, one that is
        // not on the curve, and other lengths: one error for all.
        let coordinate = (data.len() - 1) / 2;
        let odd = data[data.len() - 1] & 1;
        let compressed = [&[2 + odd], &data[1..=coordinate]].concat();
        let hybrid = [&[6 + odd], &data[1..]].concat();
        let mut elsewhere = data.clone();
        elsewhere[2 * coordinate] ^= 1;
        let longer = [&data[..], &[0]].concat();
        let shorter = &data[..2 * coordinate];
        let mut details = Vec::new();
        for wrong in [
            &compressed,
            &hybrid,
            &elsewhere,
            &longer,
            shorter,
            &[],
            &[0],
        ] {
            let refused = decapsulate(wrong).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::CryptoFailure, "{wrong:x?}");
            details.push(refused.detail);
        }
        details.dedup();
        assert_eq!(details.len(), 1, "{details:?}");
    }
}

/// With a modulus whose bits do not fill its bytes too.
#[test]
fn rsasve_is_the_operation_of_rsa_and_keeps_the_zeros() {
    let backend = common::backend("rsasve", "");
    let backend = &*backend;
    for bits in [2048, 2050] {
        let own = PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap();
        let (bytes, inside) = (own.size(), own.rsa().unwrap());
        let long = bytes as u32 * 8;
        let key = import(backend, rsa(bits), &own);
        let decapsulate =
            |data: &[u8]| decapsulate(backend, &key, KemAlgorithm::Rsasve, long, data);
        let encrypt = |secret: &[u8]| {
            let mut data = vec![0; bytes];
            let done = inside.public_encrypt(secret, &mut data, Padding::NONE);
            done.unwrap();
            data
        };

        let mut expected = vec![7; bytes];
        expected[..3].fill(0);
        let shared = decapsulate(&encrypt(&expected)).unwrap();
        assert_eq!(export(backend, &shared), expected);

        let public = own.public_key_to_der().unwrap();
        let made = encapsulate(backend, &public, KemAlgorithm::Rsasve, long).unwrap();
        let shared = export(backend, &made.secret);
        assert_eq!(encrypt(&shared), made.data);
        let other = encapsulate(backend, &public, KemAlgorithm::Rsasve, long).unwrap();
        assert_ne!(other.data, made.data);

        let number = |number: &openssl::bn::BigNumRef| number.to_vec_padded(bytes as i32).unwrap();
        let mut last = inside.n().to_owned().unwrap();
        last.sub_word(1).unwrap();
        let small = |value: u8| [&vec![0; bytes - 1][..], &[value]].concat();
        for wrong in [
            made.data[1..].to_vec(),
            [&[0], &made.data[..]].concat(),
            Vec::new(),
            small(0),
            small(1),
            number(&last),
            number(inside.n()),
        ] {
            assert_eq!(kind(decapsulate(&wrong)), ErrorKind::CryptoFailure);
        }
    }
}

#[test]
fn what_is_not_of_the_key_is_refused() {
    let backend = common::backend("refused", "");
    let backend = &*backend;
    let own = EXAMPLES[0].key();
    let (public, data) = (own.public_key_to_der().unwrap(), hex(EXAMPLES[0].data));
    let key = import(backend, on(RecommendedCurve::P256, 256), &own);
    for (algorithm, bits) in [
        (KemAlgorithm::Rsasve, 256),
        (KemAlgorithm::Mlkem, 256),
        (KemAlgorithm::Dhkem, 128),
        (KemAlgorithm::Dhkem, 512),
    ] {
        let made = encapsulate(backend, &public, algorithm, bits);
        assert_eq!(kind(made), ErrorKind::BadParameters);
        let made = decapsulate(backend, &key, algorithm, bits, &data);
        assert_eq!(kind(made), ErrorKind::BadParameters);
    }
    // Neither no mechanism at all, nor one with something that would change
    // what it does.
    let mut more = with(KemAlgorithm::Dhkem);
    more.deterministic = Some(true);
    for parameters in [CryptographicParameters::new(), more] {
        let request = Encapsulate::new(secret(256), &parameters, &public);
        let made = backend.encapsulate(&ctx(), &request);
        assert_eq!(kind(made), ErrorKind::BadParameters);
    }

    let small = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
    let other = PKey::generate_ed25519().unwrap();
    for (public, expected) in [
        (
            small.public_key_to_der().unwrap(),
            ErrorKind::UnsupportedParameters,
        ),
        (
            other.public_key_to_der().unwrap(),
            ErrorKind::UnsupportedParameters,
        ),
        (b"no key".to_vec(), ErrorKind::BadParameters),
    ] {
        let made = encapsulate(backend, &public, KemAlgorithm::Rsasve, 1024);
        assert_eq!(kind(made), expected);
    }
}
