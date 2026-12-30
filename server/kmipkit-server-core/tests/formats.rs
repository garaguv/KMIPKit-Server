//! The formats of a key, against a real PostgreSQL and the fake backend:
//! an RSA and a DSA public key in every format of its algorithm, what the
//! server says of a key it reads, and what it refuses.
//!
//! The fake backend keeps no private key (the contract checker makes
//! none), so one is registered and given whole in the tests of the
//! program, with the software plugin: `kmipkit-server/tests/server.rs`.

mod lab;

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue};
use kmipkit::spec::{KeyCompressionType, RecommendedCurve};
use lab::*;
use openssl::bn::BigNumRef;
use openssl::dsa::Dsa;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sha::sha256;

const V21: Version = Version::V2_1;
const RSA: CryptographicAlgorithm = CryptographicAlgorithm::Rsa;
const DSA: CryptographicAlgorithm = CryptographicAlgorithm::Dsa;

/// What a request says of its key besides the key.
fn of(algorithm: CryptographicAlgorithm, bits: i32) -> Vec<Attribute> {
    vec![
        Attribute::CryptographicUsageMask(CryptographicUsageMask::VERIFY),
        Attribute::CryptographicAlgorithm(algorithm.into()),
        Attribute::CryptographicLength(bits),
    ]
}

/// A key block that says its format and nothing else of its key.
fn block(format: KeyFormatType, key_material: KeyMaterial) -> KeyBlock {
    KeyBlock {
        key_value: Some(KeyValue::Plain {
            key_material,
            attributes: Vec::new(),
        }),
        ..KeyBlock::new(format, Vec::new())
    }
}

fn bytes(der: Vec<u8>) -> KeyMaterial {
    KeyMaterial::Bytes(der.into())
}

/// A number as a client may write it: with a zero byte before it.
fn number(number: &BigNumRef) -> Vec<u8> {
    [&[0][..], &number.to_vec()].concat()
}

/// The public half of a key in each format of its algorithm, the default
/// one first.
fn forms(key: &PKey<Private>) -> Vec<(KeyFormatType, KeyMaterial)> {
    let x509 = (KeyFormatType::X509, bytes(key.public_key_to_der().unwrap()));
    if let Ok(rsa) = key.rsa() {
        let transparent = KeyMaterial::TransparentRsaPublicKey {
            modulus: number(rsa.n()),
            public_exponent: number(rsa.e()),
        };
        let pkcs1 = bytes(rsa.public_key_to_der_pkcs1().unwrap());
        return vec![
            (KeyFormatType::Pkcs1, pkcs1),
            x509,
            (KeyFormatType::TransparentRsaPublicKey, transparent),
        ];
    }
    let dsa = key.dsa().unwrap();
    let transparent = KeyMaterial::TransparentDsaPublicKey {
        p: number(dsa.p()),
        q: number(dsa.q()),
        g: number(dsa.g()),
        y: number(dsa.pub_key()),
    };
    vec![(KeyFormatType::TransparentDsaPublicKey, transparent), x509]
}

/// The key of an object, as the library writes it: two keys with the
/// same numbers are the same bytes, however long each number came.
fn written(object: &ManagedObject) -> Vec<u8> {
    let Some(KeyValue::Plain { key_material, .. }) = &object.key_block().unwrap().key_value else {
        panic!("no key: {object:?}");
    };
    match key_material {
        KeyMaterial::Bytes(bytes) => bytes.to_vec(),
        KeyMaterial::TransparentRsaPublicKey {
            modulus,
            public_exponent,
        } => [modulus, public_exponent].map(|it| trimmed(it)).concat(),
        KeyMaterial::TransparentDsaPublicKey { p, q, g, y } => {
            [p, q, g, y].map(|it| trimmed(it)).concat()
        }
        other => panic!("not a public key of the test: {other:?}"),
    }
}

/// A number and its length, without the zero bytes before it.
fn trimmed(number: &[u8]) -> Vec<u8> {
    let number: Vec<u8> = number
        .iter()
        .copied()
        .skip_while(|byte| *byte == 0)
        .collect();
    [
        &[number.len() as u8, (number.len() >> 8) as u8][..],
        &number,
    ]
    .concat()
}

fn digests(said: &[Attribute]) -> Vec<(Option<Enumerated<KeyFormatType>>, Vec<u8>)> {
    let digest = |attribute: &Attribute| match attribute {
        Attribute::Digest(digest) => Some((digest.key_format_type, digest.digest_value.clone()?)),
        _ => None,
    };
    said.iter().filter_map(digest).collect()
}

#[test]
fn a_public_key_is_given_in_every_format_of_its_algorithm() {
    let lab = Lab::new();
    let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let dsa = PKey::from_dsa(Dsa::generate(1024).unwrap()).unwrap();
    for (key, algorithm, bits) in [(rsa, RSA, 2048), (dsa, DSA, 1024)] {
        let forms = forms(&key);
        let default = forms[0].0;
        for (came, material) in &forms {
            let object = ManagedObject::PublicKey(block(*came, material.clone()));
            let id = lab.register(V21, &object, of(algorithm, bits)).unwrap();
            // As it came, when no format is asked for.
            let given = lab.get(V21, &id, None).unwrap();
            assert_eq!(given.key_block().unwrap().key_format_type, *came);
            assert_eq!(written(&given), written(&object));
            // The same key in each format of its algorithm.
            for (asked, material) in &forms {
                let given = lab.get(Version::V3_0, &id, Some(*asked)).unwrap();
                let block = given.key_block().unwrap();
                assert_eq!(block.key_format_type, *asked);
                let expected = ManagedObject::PublicKey(self::block(*asked, material.clone()));
                assert_eq!(written(&given), written(&expected), "{came:?} as {asked:?}");
            }
            // And in no other: one of a private key, one of another
            // algorithm, one of another kind of object.
            for other in [
                KeyFormatType::Pkcs8,
                KeyFormatType::TransparentEcPublicKey,
                KeyFormatType::Raw,
            ] {
                let refused = lab.get(V21, &id, Some(other));
                assert_eq!(refused, Err(ResultReason::KeyFormatTypeNotSupported));
            }

            // What the server says of it, it read in the key.
            let said = lab.attributes(V21, &id);
            for expected in [
                Attribute::CryptographicAlgorithm(algorithm.into()),
                Attribute::CryptographicLength(bits),
                Attribute::KeyFormatType((*came).into()),
            ] {
                assert!(said.contains(&expected), "{expected:?}");
            }
            // KMIP 2.1, sections 4.21 and 4.26: the Digest in the default
            // format of the key, and in the one it came in if it is
            // another. Each is of the key as a Get gives it in that format.
            let digests = digests(&said);
            let formats: Vec<_> = digests.iter().map(|(format, _)| *format).collect();
            match *came == default {
                true => assert_eq!(formats, [Some(default.into())]),
                false => assert_eq!(formats, [Some(default.into()), Some((*came).into())]),
            }
            if let KeyMaterial::Bytes(der) = &forms[0].1 {
                assert_eq!(digests[0].1, sha256(der));
            }
            if let KeyMaterial::Bytes(der) = material {
                assert_eq!(digests.last().unwrap().1, sha256(der));
            }
        }
    }
    // A public key is of the catalogue alone.
    assert!(lab.keys().is_empty());
    lab.settled();
}

#[test]
fn what_a_request_says_of_a_key_is_what_the_key_is() {
    let lab = Lab::new();
    let rsa = Rsa::generate(2048).unwrap();
    let pkcs1 = || bytes(rsa.public_key_to_der_pkcs1().unwrap());
    let public = |block: KeyBlock| ManagedObject::PublicKey(block);
    let plain = public(block(KeyFormatType::Pkcs1, pkcs1()));
    let register = |object: &ManagedObject, attributes: Vec<Attribute>| {
        lab.register(V21, object, attributes).unwrap_err()
    };

    // KMIP 2.1, section 6.1.43, table 293: the request says the algorithm
    // and the length, though the server reads them in the key.
    let usage = of(RSA, 2048)[..1].to_vec();
    assert_eq!(register(&plain, usage), ResultReason::InvalidField);
    // An attribute that is not what the key is.
    for attributes in [
        of(RSA, 1024),
        of(DSA, 2048),
        of(CryptographicAlgorithm::Aes, 2048),
    ] {
        let refused = register(&plain, attributes);
        assert_eq!(refused, ResultReason::InvalidAttributeValue);
    }
    // A Key Block that is not what its key is.
    for says in [
        block(KeyFormatType::Pkcs1, pkcs1())
            .cryptographic_algorithm(RSA)
            .cryptographic_length(4096),
        block(KeyFormatType::Pkcs1, pkcs1())
            .cryptographic_algorithm(DSA)
            .cryptographic_length(2048),
    ] {
        let refused = register(&public(says), of(RSA, 2048)[..1].to_vec());
        assert_eq!(refused, ResultReason::InvalidField);
    }
    // What is not a key, of either half.
    let noise = || bytes(b"not a key".to_vec());
    for object in [
        public(block(KeyFormatType::X509, noise())),
        ManagedObject::PrivateKey(block(KeyFormatType::Pkcs8, noise())),
        ManagedObject::PrivateKey(block(KeyFormatType::Pkcs1, pkcs1())),
    ] {
        assert_eq!(register(&object, of(RSA, 2048)), ResultReason::InvalidField);
    }
    // A private key whose attributes say another key.
    let key = PKey::from_rsa(rsa.clone()).unwrap();
    let pkcs8 = || bytes(key.private_key_to_pkcs8().unwrap());
    let private = ManagedObject::PrivateKey(block(KeyFormatType::Pkcs8, pkcs8()));
    for attributes in [of(RSA, 1024), of(DSA, 2048)] {
        let refused = register(&private, attributes);
        assert_eq!(refused, ResultReason::InvalidAttributeValue);
    }
    assert!(lab.objects().is_empty());
    assert!(lab.rows().is_empty());

    // A private key that is one reaches the backend, as any key does;
    // this one keeps none of DSA, and nothing is left of the request.
    let key = PKey::from_dsa(Dsa::generate(1024).unwrap()).unwrap();
    let pkcs8 = bytes(key.private_key_to_pkcs8().unwrap());
    let private = ManagedObject::PrivateKey(block(KeyFormatType::Pkcs8, pkcs8));
    let refused = register(&private, of(DSA, 1024));
    assert_eq!(refused, ResultReason::UnsupportedCryptographicParameters);
    assert!(lab.objects().is_empty());
    assert!(lab.keys().is_empty());
    lab.settled();
}

#[test]
fn a_key_compression_type_is_given_to_the_key_that_came_in_it() {
    let lab = Lab::new();
    let get_as = |id: &str, format: Option<KeyFormatType>, compression: KeyCompressionType| {
        let request = GetRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            key_format_type: format.map(Into::into),
            key_compression_type: Some(compression.into()),
            ..GetRequest::default()
        };
        let item = RequestBatchItem::new(Operation::Get, request.encode(V21).unwrap());
        lab.one("lab", V21, item).map(drop)
    };
    let get = |id: &str, compression| get_as(id, None, compression);
    let uncompressed = KeyCompressionType::EcPublicKeyTypeUncompressed;
    let compressed = KeyCompressionType::EcPublicKeyTypeX9_62CompressedPrime;

    // A key on a curve is kept as it came and is not converted: it is
    // given in the compression its Key Block says, and in no other.
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1);
    let (group, mut ctx) = (group.unwrap(), openssl::bn::BigNumContext::new().unwrap());
    let point = openssl::ec::EcKey::generate(&group).unwrap();
    let form = openssl::ec::PointConversionForm::UNCOMPRESSED;
    let whole = point.public_key().to_bytes(&group, form, &mut ctx).unwrap();
    let form = openssl::ec::PointConversionForm::COMPRESSED;
    let short = point.public_key().to_bytes(&group, form, &mut ctx).unwrap();
    let on_a_curve = |says: Option<KeyCompressionType>| {
        let q_string = if says == Some(compressed) {
            &short
        } else {
            &whole
        };
        let material = KeyMaterial::TransparentEcPublicKey {
            recommended_curve: RecommendedCurve::P256.into(),
            q_string: q_string.clone(),
        };
        let mut block = block(KeyFormatType::TransparentEcPublicKey, material);
        block.key_compression_type = says.map(Into::into);
        let object = ManagedObject::PublicKey(block);
        let attributes = of(CryptographicAlgorithm::Ec, 256);
        (lab.register(V21, &object, attributes).unwrap(), object)
    };
    let (said, object) = on_a_curve(Some(uncompressed));
    assert_eq!(get(&said, uncompressed), Ok(()));
    assert_eq!(lab.get(V21, &said, None).unwrap(), object);
    let not_given = Err(ResultReason::KeyCompressionTypeNotSupported);
    assert_eq!(get(&said, compressed), not_given);
    let (unsaid, _) = on_a_curve(None);
    assert_eq!(get(&unsaid, uncompressed), not_given);
    // Converted, its point is written whole, whatever it came in.
    let (shorter, _) = on_a_curve(Some(compressed));
    assert_eq!(get(&shorter, compressed), Ok(()));
    let x509 = Some(KeyFormatType::X509);
    for id in [&said, &shorter] {
        assert_eq!(get_as(id, x509, uncompressed), Ok(()));
        assert_eq!(get_as(id, x509, compressed), not_given);
    }

    // Of no other object is there a compression.
    let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let (format, material) = forms(&rsa).remove(0);
    let object = ManagedObject::PublicKey(block(format, material));
    let id = lab.register(V21, &object, of(RSA, 2048)).unwrap();
    assert_eq!(get(&id, uncompressed), not_given);
    let id = lab.create().unwrap();
    assert_eq!(get(&id, uncompressed), not_given);
    lab.settled();
}

/// ECDSA names what a key on a curve does, and a client may name the key by
/// it. The server reads the key, and says EC.
#[test]
fn a_key_on_a_curve_may_be_registered_by_the_name_of_ecdsa() {
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    const EC: CryptographicAlgorithm = CryptographicAlgorithm::Ec;
    const ECDSA: CryptographicAlgorithm = CryptographicAlgorithm::Ecdsa;
    let made = |nid| {
        let group = EcGroup::from_curve_name(nid).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    };
    let lab = Lab::new();
    let p256 = made(Nid::X9_62_PRIME256V1);
    let public = |key: &PKey<Private>, named: Option<CryptographicAlgorithm>| {
        let x509 = bytes(key.public_key_to_der().unwrap());
        let mut block = block(KeyFormatType::X509, x509);
        block.cryptographic_algorithm = named.map(Into::into);
        ManagedObject::PublicKey(block)
    };
    let private = |named: Option<CryptographicAlgorithm>| {
        let pkcs8 = bytes(p256.private_key_to_pkcs8().unwrap());
        let mut block = block(KeyFormatType::Pkcs8, pkcs8);
        block.cryptographic_algorithm = named.map(Into::into);
        ManagedObject::PrivateKey(block)
    };
    // In the Key Block, in the attributes, and in both.
    for (in_block, in_attributes) in [
        (Some(ECDSA), None),
        (None, Some(ECDSA)),
        (Some(ECDSA), Some(ECDSA)),
        (Some(EC), Some(ECDSA)),
        (Some(ECDSA), Some(EC)),
    ] {
        for object in [public(&p256, in_block), private(in_block)] {
            let mut attributes = of(EC, 256);
            attributes.retain(|said| !matches!(said, Attribute::CryptographicAlgorithm(_)));
            let named = in_attributes.map(|named| Attribute::CryptographicAlgorithm(named.into()));
            attributes.extend(named);
            let id = lab.register(V21, &object, attributes).unwrap();
            let said = lab.attributes(V21, &id);
            let algorithms: Vec<_> = said
                .iter()
                .filter(|said| matches!(said, Attribute::CryptographicAlgorithm(_)))
                .collect();
            assert_eq!(algorithms, [&Attribute::CryptographicAlgorithm(EC.into())]);
        }
    }
    // A key that is not read keeps the name it came with.
    let other = public(&made(Nid::BRAINPOOL_P256T1), Some(ECDSA));
    let id = lab.register(V21, &other, of(ECDSA, 256)).unwrap();
    let said = lab.attributes(V21, &id);
    assert!(said.contains(&Attribute::CryptographicAlgorithm(ECDSA.into())));
    // And no other name is taken for it.
    let refused = lab.register(V21, &public(&p256, Some(RSA)), of(EC, 256));
    assert_eq!(refused, Err(ResultReason::InvalidField));
    let refused = lab.register(V21, &public(&p256, None), of(RSA, 256));
    assert_eq!(refused, Err(ResultReason::InvalidAttributeValue));
}
