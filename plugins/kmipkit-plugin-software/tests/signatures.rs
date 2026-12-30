//! Key pairs and signatures: every one the plugin makes is verified by
//! OpenSSL without the plugin, every one it verifies was made without it,
//! and what it refuses is refused. And the other use of an RSA key: OAEP.

mod common;

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, KeyFormatType, MaskGenerator, PaddingMethod,
    RecommendedCurve, Tag,
};
use kmipkit_plugin::kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit_plugin::kmipkit::{Secret, Version};
use kmipkit_plugin::{
    Backend, BackendError, CreateKey, Created, Crypt, Direction, ErrorKind, ImportKey, KeyClass,
    KeySpec, Material, Sign, Step, StreamRef, ToSign, Verify,
};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{MessageDigest, hash};
use openssl::md::{Md, MdRef};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};

use common::{ctx, id, usage};

use HashingAlgorithm::{
    Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512,
};

const DATA: &[u8] = b"what is signed";

fn rsa(bits: u32) -> KeySpec {
    let algorithm = CryptographicAlgorithm::Rsa.into();
    KeySpec::new(KeyClass::Private, Some(algorithm), bits)
}

fn ec(curve: RecommendedCurve, bits: u32) -> KeySpec {
    let algorithm = CryptographicAlgorithm::Ec.into();
    let mut spec = KeySpec::new(KeyClass::Private, Some(algorithm), bits);
    spec.curve = Some(curve.into());
    spec
}

fn ed25519() -> KeySpec {
    let algorithm = CryptographicAlgorithm::Ed25519.into();
    KeySpec::new(KeyClass::Private, Some(algorithm), 256)
}

fn create(backend: &dyn Backend, name: &str, spec: &KeySpec) -> Result<Created, BackendError> {
    let request = CreateKey::new(id(name), spec.clone(), usage(), true);
    backend.create_key_pair(&ctx(), &request)
}

fn import(backend: &dyn Backend, name: &str, spec: KeySpec, key: &PKey<Private>) -> Created {
    let material = Material::clear(KeyClass::Private, key.private_key_to_pkcs8().unwrap());
    let request = ImportKey::new(id(name), spec, usage(), true, material);
    backend.import_key(&ctx(), &request).unwrap()
}

fn kind<T>(answer: Result<T, BackendError>) -> ErrorKind {
    answer.err().expect("it was not refused").kind
}

fn md(hash: HashingAlgorithm) -> MessageDigest {
    match hash {
        Sha1 => MessageDigest::sha1(),
        Sha224 => MessageDigest::sha224(),
        Sha256 => MessageDigest::sha256(),
        Sha384 => MessageDigest::sha384(),
        Sha512 => MessageDigest::sha512(),
        Sha3_224 => MessageDigest::sha3_224(),
        Sha3_256 => MessageDigest::sha3_256(),
        Sha3_384 => MessageDigest::sha3_384(),
        Sha3_512 => MessageDigest::sha3_512(),
        other => panic!("{other:?}"),
    }
}

/// How to sign, as the server settles it.
#[derive(Debug, Clone, Copy)]
enum How {
    Pkcs1(HashingAlgorithm),
    /// The hash of the data, that of the mask, and the salt.
    Pss(HashingAlgorithm, HashingAlgorithm, i32),
    Ecdsa(HashingAlgorithm),
}

impl How {
    fn hash(self) -> HashingAlgorithm {
        match self {
            How::Pkcs1(hash) | How::Pss(hash, ..) | How::Ecdsa(hash) => hash,
        }
    }

    fn parameters(self) -> CryptographicParameters {
        let algorithm = match self {
            How::Ecdsa(_) => CryptographicAlgorithm::Ec,
            _ => CryptographicAlgorithm::Rsa,
        };
        let mut parameters = CryptographicParameters {
            cryptographic_algorithm: Some(algorithm.into()),
            hashing_algorithm: Some(self.hash().into()),
            ..CryptographicParameters::default()
        };
        match self {
            How::Ecdsa(_) => {}
            How::Pkcs1(_) => parameters.padding_method = Some(PaddingMethod::Pkcs1V1_5.into()),
            How::Pss(_, mask, salt) => {
                parameters.padding_method = Some(PaddingMethod::Pss.into());
                parameters.mask_generator = Some(MaskGenerator::Mgf1.into());
                parameters.mask_generator_hashing_algorithm = Some(mask.into());
                parameters.salt_length = Some(salt);
            }
        }
        parameters
    }
}

/// Signs without the plugin.
fn sign_apart(key: &PKey<Private>, how: How) -> Vec<u8> {
    let mut signer = Signer::new(md(how.hash()), key).unwrap();
    if let How::Pss(_, mask, salt) = how {
        signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        signer.set_rsa_mgf1_md(md(mask)).unwrap();
        let salt = RsaPssSaltlen::custom(salt);
        signer.set_rsa_pss_saltlen(salt).unwrap();
    }
    signer.sign_oneshot_to_vec(DATA).unwrap()
}

/// Verifies without the plugin, with the salt that is said and no other.
fn right_apart(key: &PKey<Public>, how: How, signature: &[u8]) -> bool {
    let mut verifier = Verifier::new(md(how.hash()), key).unwrap();
    if let How::Pss(_, mask, salt) = how {
        verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        verifier.set_rsa_mgf1_md(md(mask)).unwrap();
        let salt = RsaPssSaltlen::custom(salt);
        verifier.set_rsa_pss_saltlen(salt).unwrap();
    }
    verifier.verify_oneshot(signature, DATA).unwrap()
}

/// What the plugin says of a signature of [`DATA`].
fn verified(
    backend: &dyn Backend,
    spki: &[u8],
    parameters: &CryptographicParameters,
    signature: &[u8],
) -> Result<bool, BackendError> {
    let request = Verify::new(spki, parameters, ToSign::Data(DATA), signature);
    let answer = backend.verify(&ctx(), &request)?;
    Ok(answer.valid.expect("the data was whole"))
}

#[test]
fn a_pair_is_made_whole_and_says_what_it_is() {
    let backend = common::backend("pairs", "");
    for spec in [
        rsa(2048),
        rsa(3072),
        ec(RecommendedCurve::P256, 256),
        ec(RecommendedCurve::P384, 384),
        ec(RecommendedCurve::P521, 521),
        ec(RecommendedCurve::P224, 224),
        ec(RecommendedCurve::Brainpoolp256r1, 256),
        ec(RecommendedCurve::Brainpoolp384r1, 384),
        ec(RecommendedCurve::Brainpoolp512r1, 512),
        ec(RecommendedCurve::Secp256k1, 256),
        ed25519(),
    ] {
        let created = create(&*backend, "object", &spec).unwrap();
        let object = id("object");
        assert_eq!(created.facts.spec, spec);
        let described = backend.describe_key(&ctx(), &object, &created.key).unwrap();
        assert_eq!(described, created.facts);

        // The public key is that of the private one, which reads as what
        // was asked for.
        let pkcs8 = backend.export_key(&ctx(), &object, &created.key).unwrap();
        let key = PKey::private_key_from_pkcs8(&pkcs8.bytes).unwrap();
        if spec.algorithm != ed25519().algorithm {
            assert_eq!(key.bits(), spec.length_bits);
        }
        let public = created.facts.public_key.as_deref();
        assert_eq!(public, Some(&key.public_key_to_der().unwrap()[..]));

        // Its digest is that of the default format of KMIP, as the library
        // of KMIP writes it.
        let digest = &created.facts.digests[..];
        let (format, hashed) = match (key.rsa(), spec.curve) {
            (Err(_), None) => (KeyFormatType::Pkcs8, key.private_key_to_pkcs8().unwrap()),
            (Ok(rsa), None) => (KeyFormatType::Pkcs1, rsa.private_key_to_der().unwrap()),
            (_, curve) => {
                let ec = key.ec_key().unwrap();
                // As the server gives it: the fewest bytes of a number
                // with its sign.
                let d = ec.private_key();
                let d = d.to_vec_padded(d.num_bits() / 8 + 1).unwrap();
                let material = KeyMaterial::TransparentEcPrivateKey {
                    recommended_curve: curve.unwrap(),
                    d: Secret::new(d),
                };
                let format = KeyFormatType::TransparentEcPrivateKey;
                (
                    format,
                    ttlv::encode(&key_material(format, material)).unwrap(),
                )
            }
        };
        assert_eq!(digest.len(), 1);
        assert_eq!(digest[0].key_format_type, Some(format.into()));
        let hashed = openssl::sha::sha256(&hashed);
        assert_eq!(digest[0].digest_value.as_deref(), Some(&hashed[..]));
    }

    // One made to stay.
    let request = CreateKey::new(id("stays"), rsa(2048), usage(), false);
    let created = backend.create_key_pair(&ctx(), &request).unwrap();
    assert!(!created.facts.extractable && created.facts.public_key.is_some());
    let answer = backend.export_key(&ctx(), &id("stays"), &created.key);
    assert_eq!(kind(answer), ErrorKind::NotExtractable);

    // What is not made.
    let mut no_curve = ec(RecommendedCurve::P256, 256);
    no_curve.curve = None;
    let mut dsa = rsa(2048);
    dsa.algorithm = Some(CryptographicAlgorithm::Dsa.into());
    for spec in [
        rsa(1024),
        rsa(2047),
        rsa(8192),
        ec(RecommendedCurve::P256, 384),
        ec(RecommendedCurve::Secp224k1, 225),
        no_curve,
        dsa,
    ] {
        let answer = create(&*backend, "refused", &spec);
        assert_eq!(kind(answer), ErrorKind::UnsupportedParameters, "{spec:?}");
    }
    let aes = common::symmetric(CryptographicAlgorithm::Aes, 128);
    let answer = create(&*backend, "refused", &aes);
    assert_eq!(kind(answer), ErrorKind::BadParameters);
}

/// The *Key Material* of a private key, as the library of KMIP writes it.
fn key_material(format: KeyFormatType, key_material: KeyMaterial) -> Ttlv {
    let object = ManagedObject::PrivateKey(KeyBlock {
        key_format_type: format.into(),
        key_compression_type: None,
        key_value: Some(KeyValue::Plain {
            key_material,
            attributes: Vec::new(),
        }),
        cryptographic_algorithm: None,
        cryptographic_length: None,
        key_wrapping_data: None,
    });
    let mut item = object.encode(Version::V2_1).unwrap();
    for tag in [Tag::KeyBlock, Tag::KeyValue, Tag::KeyMaterial] {
        let Value::Structure(items) = &item.value else {
            panic!("{item:?}")
        };
        let inner = items.iter().find(|item| item.tag == tag);
        item = inner.unwrap().clone();
    }
    item
}

/// The keys of the tests of signatures, with each way they sign.
fn keys() -> Vec<(KeySpec, PKey<Private>, Vec<How>)> {
    let on = |nid| {
        let group = EcGroup::from_curve_name(nid).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    };
    let hashes = [
        Sha224, Sha256, Sha384, Sha512, Sha3_224, Sha3_256, Sha3_384, Sha3_512,
    ];
    let mut of_rsa: Vec<How> = hashes.map(How::Pkcs1).to_vec();
    of_rsa.extend([
        How::Pss(Sha224, Sha224, 28),
        How::Pss(Sha256, Sha256, 32),
        How::Pss(Sha384, Sha384, 48),
        How::Pss(Sha512, Sha512, 64),
        How::Pss(Sha3_256, Sha3_256, 32),
        // Another mask, no salt, and the longest one: the test case
        // CS-AC-M-1 of the Profiles has it.
        How::Pss(Sha256, Sha512, 32),
        How::Pss(Sha256, Sha256, 0),
        How::Pss(Sha256, Sha256, 222),
    ]);
    let of_a_curve = hashes.map(How::Ecdsa).to_vec();
    vec![
        (
            rsa(2048),
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
            of_rsa,
        ),
        (
            ec(RecommendedCurve::P256, 256),
            on(Nid::X9_62_PRIME256V1),
            of_a_curve.clone(),
        ),
        (
            ec(RecommendedCurve::P384, 384),
            on(Nid::SECP384R1),
            of_a_curve.clone(),
        ),
        (
            ec(RecommendedCurve::P521, 521),
            on(Nid::SECP521R1),
            of_a_curve.clone(),
        ),
        (
            ec(RecommendedCurve::P224, 224),
            on(Nid::SECP224R1),
            of_a_curve.clone(),
        ),
        (
            ec(RecommendedCurve::Brainpoolp256r1, 256),
            on(Nid::BRAINPOOL_P256R1),
            of_a_curve.clone(),
        ),
        (
            ec(RecommendedCurve::Brainpoolp384r1, 384),
            on(Nid::BRAINPOOL_P384R1),
            of_a_curve.clone(),
        ),
        (
            ec(RecommendedCurve::Brainpoolp512r1, 512),
            on(Nid::BRAINPOOL_P512R1),
            of_a_curve.clone(),
        ),
        (
            ec(RecommendedCurve::Secp256k1, 256),
            on(Nid::SECP256K1),
            of_a_curve,
        ),
    ]
}

/// The second test of RFC 8032, section 7.1; and what would be another algorithm.
#[test]
fn ed25519_gives_the_published_signature_and_signs_nothing_but_data() {
    let bytes = |hex: &str| -> Vec<u8> {
        let digit = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
        (0..hex.len()).step_by(2).map(digit).collect()
    };
    let secret = bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let expected = bytes(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    let backend = common::backend("ed25519", "");
    let id_of_ed25519 = openssl::pkey::Id::ED25519;
    let key = PKey::private_key_from_raw_bytes(&secret, id_of_ed25519).unwrap();
    let created = import(&*backend, "object", ed25519(), &key);
    let spki = created.facts.public_key.clone().unwrap();
    let parameters =
        CryptographicParameters::new().cryptographic_algorithm(CryptographicAlgorithm::Ed25519);
    let sign = |parameters: &CryptographicParameters, input: ToSign<'_>, step: Step| {
        let mut request = Sign::new(parameters, input);
        request.step = step;
        backend.sign(&ctx(), &id("object"), &created.key, &request)
    };
    let made = sign(&parameters, ToSign::Data(&[0x72]), Step::Whole).unwrap();
    assert_eq!(made.signature, Some(expected.clone()));
    for (data, signature, valid) in [
        (&[0x72][..], &expected[..], true),
        (&[0x73], &expected, false),
        (&[0x72], &expected[..63], false),
        (&[0x72], &[], false),
    ] {
        let request = Verify::new(&spki, &parameters, ToSign::Data(data), signature);
        let answer = backend.verify(&ctx(), &request).unwrap();
        assert_eq!(answer.valid, Some(valid));
    }
    let hashed = parameters.clone().hashing_algorithm(Sha512);
    let whole = Step::Whole;
    for (parameters, input, step, expected) in [
        (
            &hashed,
            ToSign::Data(DATA),
            whole.clone(),
            ErrorKind::BadParameters,
        ),
        (
            &parameters,
            ToSign::Digest(&[7; 64]),
            whole,
            ErrorKind::UnsupportedParameters,
        ),
        (
            &parameters,
            ToSign::Data(DATA),
            Step::Begin,
            ErrorKind::UnsupportedParameters,
        ),
    ] {
        assert_eq!(kind(sign(parameters, input, step)), expected);
    }
}

#[test]
fn every_signature_is_that_of_openssl() {
    let backend = common::backend("signatures", "");
    for (spec, key, ways) in keys() {
        let created = import(&*backend, "object", spec, &key);
        let spki = key.public_key_to_der().unwrap();
        let public = PKey::public_key_from_der(&spki).unwrap();
        for how in ways {
            let parameters = how.parameters();
            let digest = hash(md(how.hash()), DATA).unwrap();
            // The data and its digest are signed alike.
            for input in [ToSign::Data(DATA), ToSign::Digest(&digest)] {
                let request = Sign::new(&parameters, input);
                let signed = backend.sign(&ctx(), &id("object"), &created.key, &request);
                let signature = signed.unwrap().signature.unwrap();
                assert!(right_apart(&public, how, &signature), "{how:?}");
            }
            let mut signature = sign_apart(&key, how);
            for input in [ToSign::Data(DATA), ToSign::Digest(&digest)] {
                let request = Verify::new(&spki, &parameters, input, &signature);
                let verified = backend.verify(&ctx(), &request).unwrap();
                assert_eq!(verified.valid, Some(true), "{how:?}");
            }
            // What a client left out is what the signature has.
            let mut unsaid = parameters.clone();
            unsaid.salt_length = None;
            if !matches!(how, How::Pss(hash, mask, _) if hash != mask) {
                unsaid.mask_generator_hashing_algorithm = None;
            }
            assert!(verified(&*backend, &spki, &unsaid, &signature).unwrap());

            // Wrong ones are an answer, and never an error.
            let last = signature.len() - 1;
            signature[last] ^= 1;
            for wrong in [&signature[..], &signature[..last], &[], &[0xFF; 3000]] {
                assert!(!verified(&*backend, &spki, &parameters, wrong).unwrap());
            }
            signature[last] ^= 1;
            let request = Verify::new(&spki, &parameters, ToSign::Data(b"other"), &signature);
            let answer = backend.verify(&ctx(), &request).unwrap();
            assert_eq!(answer.valid, Some(false), "{how:?}");
        }
    }
}

#[test]
fn old_signatures_verify_and_are_not_made() {
    let backend = common::backend("old", "");
    let weak = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
    let strong = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    for (bits, key, how) in [
        (1024, &weak, How::Pkcs1(Sha256)),
        (2048, &strong, How::Pkcs1(Sha1)),
        (2048, &strong, How::Pss(Sha1, Sha1, 20)),
        // The mask that KMIP has by default, with a good hash.
        (2048, &strong, How::Pss(Sha256, Sha1, 20)),
    ] {
        let (parameters, signature) = (how.parameters(), sign_apart(key, how));
        let spki = key.public_key_to_der().unwrap();
        assert!(verified(&*backend, &spki, &parameters, &signature).unwrap());
        let mut unsaid = parameters.clone();
        (unsaid.mask_generator_hashing_algorithm, unsaid.salt_length) = (None, None);
        assert!(verified(&*backend, &spki, &unsaid, &signature).unwrap());

        let created = import(&*backend, "object", rsa(bits), key);
        let request = Sign::new(&parameters, ToSign::Data(DATA));
        let answer = backend.sign(&ctx(), &id("object"), &created.key, &request);
        assert_eq!(kind(answer), ErrorKind::UnsupportedParameters, "{how:?}");
    }
}

#[test]
fn long_data_is_signed_as_whole_data() {
    let backend = common::backend("pieces", "");
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let spki = key.public_key_to_der().unwrap();
    let created = import(&*backend, "object", rsa(2048), &key);
    let other = import(&*backend, "other", rsa(2048), &key);
    let parameters = How::Pkcs1(Sha256).parameters();
    let sign = |name: &str, step: Step, data: &[u8]| {
        let mut request = Sign::new(&parameters, ToSign::Data(data));
        request.step = step;
        let key = if name == "object" { &created } else { &other };
        backend.sign(&ctx(), &id(name), &key.key, &request)
    };
    let verify = |step: Step, data: &[u8], signature: Option<&[u8]>| {
        let mut request = Verify::new(&spki, &parameters, ToSign::Data(data), &[]);
        (request.step, request.signature) = (step, signature);
        backend.verify(&ctx(), &request)
    };

    let begun = |name| sign(name, Step::Begin, &DATA[..5]).unwrap().stream.unwrap();
    let stream = begun("object");
    let stream = sign("object", Step::Continue(stream), &[]).unwrap();
    let ended = Step::Finish(stream.stream.unwrap());
    let signature = sign("object", ended, &DATA[5..]).unwrap();
    // PKCS#1 v1.5 has one signature for one data.
    let signature = signature.signature.unwrap();
    assert_eq!(signature, sign_apart(&key, How::Pkcs1(Sha256)));

    for (last, right) in [(&DATA[5..], true), (&DATA[6..], false)] {
        let stream = verify(Step::Begin, &DATA[..5], None).unwrap();
        assert_eq!(stream.valid, None);
        let step = Step::Finish(stream.stream.unwrap());
        let answer = verify(step, last, Some(&signature)).unwrap();
        assert_eq!(answer.valid, Some(right));
    }

    // It is of one key and of one use, and it ends once.
    let refused = |answer| assert_eq!(kind(answer), ErrorKind::BadParameters);
    refused(sign("other", Step::Finish(begun("object")), &[]));
    let answer = verify(Step::Finish(begun("object")), &[], Some(&signature));
    assert_eq!(kind(answer), ErrorKind::BadParameters);
    let stream = begun("object");
    sign("object", Step::Finish(stream.clone()), &[]).unwrap();
    refused(sign("object", Step::Finish(stream), &[]));
    refused(sign("object", Step::Finish(StreamRef(vec![1])), &[]));
}

#[test]
fn what_a_signature_cannot_ask() {
    let backend = common::backend("asks", "");
    let created = create(&*backend, "rsa", &rsa(2048)).unwrap();
    let spki = created.facts.public_key.clone().unwrap();
    let good = How::Pss(Sha256, Sha256, 32).parameters();
    let changed = |change: &dyn Fn(&mut CryptographicParameters)| {
        let mut parameters = good.clone();
        change(&mut parameters);
        parameters
    };
    use ErrorKind::{BadParameters, UnsupportedParameters};
    // What is refused, and whether it is refused to verify too.
    for (parameters, expected, both) in [
        (
            changed(&|p| p.cryptographic_algorithm = None),
            BadParameters,
            true,
        ),
        (
            changed(&|p| p.cryptographic_algorithm = Some(CryptographicAlgorithm::Ec.into())),
            BadParameters,
            true,
        ),
        (
            changed(&|p| p.hashing_algorithm = None),
            BadParameters,
            true,
        ),
        (
            changed(&|p| p.hashing_algorithm = Some(HashingAlgorithm::Md5.into())),
            UnsupportedParameters,
            true,
        ),
        (
            changed(&|p| p.hashing_algorithm = Some(Enumerated::from_value(0x7FFF))),
            UnsupportedParameters,
            true,
        ),
        (changed(&|p| p.padding_method = None), BadParameters, true),
        (
            changed(&|p| p.padding_method = Some(PaddingMethod::Oaep.into())),
            UnsupportedParameters,
            true,
        ),
        (
            changed(&|p| p.mask_generator = None),
            UnsupportedParameters,
            true,
        ),
        (
            changed(&|p| p.mask_generator_hashing_algorithm = Some(Sha1.into())),
            UnsupportedParameters,
            false,
        ),
        (
            changed(&|p| p.mask_generator_hashing_algorithm = None),
            BadParameters,
            false,
        ),
        (changed(&|p| p.salt_length = None), BadParameters, false),
        (changed(&|p| p.salt_length = Some(-1)), BadParameters, true),
        // One byte more than the key holds with this hash.
        (
            changed(&|p| p.salt_length = Some(223)),
            BadParameters,
            false,
        ),
    ] {
        let request = Sign::new(&parameters, ToSign::Data(DATA));
        let answer = backend.sign(&ctx(), &id("rsa"), &created.key, &request);
        assert_eq!(kind(answer), expected, "{parameters:?}");
        match verified(&*backend, &spki, &parameters, &[0; 256]) {
            Ok(valid) => assert!(!both && !valid, "{parameters:?}"),
            Err(error) => assert!(both && error.kind == expected, "{parameters:?}"),
        }
    }

    // A digest of another hash.
    let request = Sign::new(&good, ToSign::Digest(&[0; 20]));
    let answer = backend.sign(&ctx(), &id("rsa"), &created.key, &request);
    assert_eq!(kind(answer), BadParameters);
    // What is not a public key, and one of an algorithm the plugin does
    // not verify with.
    let answer = verified(&*backend, &[0x30; 40], &good, &[0; 256]);
    assert_eq!(kind(answer), BadParameters);
    let dsa = PKey::from_dsa(openssl::dsa::Dsa::generate(1024).unwrap()).unwrap();
    let spki = dsa.public_key_to_der().unwrap();
    let answer = verified(&*backend, &spki, &good, &[0; 256]);
    assert_eq!(kind(answer), UnsupportedParameters);
    // A DSA private key, and a key that is no private key.
    let mut spec = rsa(1024);
    spec.algorithm = Some(CryptographicAlgorithm::Dsa.into());
    let dsa = import(&*backend, "dsa", spec, &dsa);
    let aes = CryptographicAlgorithm::Aes;
    let aes = common::import(&*backend, &id("aes"), aes, 128, &[1; 16]);
    for (name, key) in [("dsa", dsa.key), ("aes", aes.key)] {
        let request = Sign::new(&good, ToSign::Data(DATA));
        let answer = backend.sign(&ctx(), &id(name), &key, &request);
        assert_eq!(kind(answer), UnsupportedParameters, "{name}");
    }
}

// --- OAEP ---------------------------------------------------------------------

fn md_ref(hash: HashingAlgorithm) -> &'static MdRef {
    match hash {
        Sha1 => Md::sha1(),
        Sha224 => Md::sha224(),
        Sha256 => Md::sha256(),
        Sha384 => Md::sha384(),
        _ => Md::sha512(),
    }
}

fn oaep(hash: HashingAlgorithm, mask: HashingAlgorithm, label: &[u8]) -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Rsa.into()),
        padding_method: Some(PaddingMethod::Oaep.into()),
        hashing_algorithm: Some(hash.into()),
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(mask.into()),
        p_source: (!label.is_empty()).then(|| label.to_vec()),
        ..CryptographicParameters::default()
    }
}

/// What OpenSSL encrypts with a public key.
fn encrypted(key: &PKey<Private>, hash: &MdRef, mask: &MdRef, label: &[u8]) -> Vec<u8> {
    let mut ctx = PkeyCtx::new(key).unwrap();
    ctx.encrypt_init().unwrap();
    ctx.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    ctx.set_rsa_oaep_md(hash).unwrap();
    ctx.set_rsa_mgf1_md(mask).unwrap();
    if !label.is_empty() {
        ctx.set_rsa_oaep_label(label).unwrap();
    }
    let mut output = Vec::new();
    ctx.encrypt_to_vec(DATA, &mut output).unwrap();
    output
}

#[test]
fn a_private_key_decrypts_with_oaep_what_openssl_encrypted() {
    let backend = common::backend("oaep", "");
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let made = import(&*backend, "oaep", rsa(2048), &key);
    let ask = |parameters: &CryptographicParameters, data: &[u8]| {
        let request = Crypt::new(Direction::Decrypt, parameters, data);
        backend.crypt(&ctx(), &id("oaep"), &made.key, &request)
    };
    let hashes = [Sha1, Sha224, Sha256, Sha384, Sha512];
    for hash in hashes {
        for mask in hashes {
            for label in [&b""[..], b"a label"] {
                let sent = encrypted(&key, md_ref(hash), md_ref(mask), label);
                let clear = ask(&oaep(hash, mask, label), &sent).unwrap();
                assert_eq!(*clear.data, DATA, "{hash:?} {mask:?}");
            }
        }
    }

    // Whatever is wrong with the data is one failure, with one text.
    let sent = encrypted(&key, Md::sha256(), Md::sha256(), b"a label");
    let right = oaep(Sha256, Sha256, b"a label");
    let mut changed = sent.clone();
    changed[255] ^= 1;
    let mut failures = vec![
        ask(&right, &changed).err(),
        ask(&right, &[0xFF; 256]).err(),
        // Not without the first: it is zero once in 256 times, and then it is the same number.
        ask(&right, &sent[..255]).err(),
        ask(&right, b"").err(),
        ask(&oaep(Sha256, Sha256, b"another"), &sent).err(),
        ask(&oaep(Sha1, Sha256, b"a label"), &sent).err(),
    ];
    let first = failures[0].clone().expect("it was not refused");
    assert_eq!(first.kind, ErrorKind::CryptoFailure);
    failures.dedup();
    assert_eq!(failures.len(), 1, "{failures:?}");

    // PKCS#1 v1.5 tells too much when it fails; and a private key does not
    // encrypt.
    let mut old = right.clone();
    old.padding_method = Some(PaddingMethod::Pkcs1V1_5.into());
    assert_eq!(kind(ask(&old, &sent)), ErrorKind::UnsupportedParameters);
    let request = Crypt::new(Direction::Encrypt, &right, DATA);
    let answer = backend.crypt(&ctx(), &id("oaep"), &made.key, &request);
    assert_eq!(kind(answer), ErrorKind::UnsupportedParameters);

    // Nor does a key on a curve decrypt.
    let curve = create(&*backend, "curve", &ec(RecommendedCurve::P256, 256)).unwrap();
    let request = Crypt::new(Direction::Decrypt, &right, &sent);
    let answer = backend.crypt(&ctx(), &id("curve"), &curve.key, &request);
    assert_eq!(kind(answer), ErrorKind::UnsupportedParameters);
}
