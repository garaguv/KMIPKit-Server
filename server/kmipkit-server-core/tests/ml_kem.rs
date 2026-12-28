//! ML-KEM (FIPS 203) through the door, on a real catalogue and the fake
//! backend, which has an implementation of its own: a pair and what it shares,
//! the examples of NIST, what each version of KMIP sees of a key it has no name
//! for, and what is refused. The formats of a key are tested in the module
//! (`core::material::ml_kem`).
//!
//! It needs an OpenSSL that has ML-KEM, 3.5 or later. With an older one the
//! last test alone looks at something: what the server says without it.

use kmipkit::protocol::attributes::{CryptographicDomainParameters, UsageLimits};
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue};
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateKeyPairResponse, DecapsulateRequest, DecapsulateResponse,
    EncapsulateRequest, EncapsulateResponse, EncryptRequest, ExportRequest, ExportResponse,
    ReKeyKeyPairRequest, ReKeyKeyPairResponse, SignRequest,
};
use kmipkit::spec::{RecommendedCurve, UsageLimitsUnit};
use kmipkit_plugin_check::ml_kem::{SETS, example, pkcs8};
use openssl::sha::sha256;

mod lab;
use lab::makings::COME;
use lab::*;

const V: Version = Version::V3_0;
const OLD: [Version; 2] = [Version::V2_0, Version::V2_1];
type Usage = CryptographicUsageMask;
type Algorithm = CryptographicAlgorithm;

/// The parameter sets: the algorithm, the name in the examples, the lengths of
/// the private key and of the public one, and the bytes of the data.
const KEYS: [(Algorithm, &str, i32, i32, usize); 3] = [
    (Algorithm::MlKem512, SETS[0], 13056, 6400, 768),
    (Algorithm::MlKem768, SETS[1], 19200, 9472, 1088),
    (Algorithm::MlKem1024, SETS[2], 25344, 12544, 1568),
];

/// Whether this OpenSSL has ML-KEM: its version says it, and not the code that
/// is tested.
fn there_is() -> bool {
    openssl::version::number() >= 0x3050_0000
}

/// A backend that keeps no state: a key is made with its dates.
fn lab() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

fn text(id: Identifier) -> String {
    match id {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

fn id(id: &str) -> Identifier {
    Identifier::Id(id.to_owned())
}

fn pair(algorithm: Algorithm) -> CreateKeyPairRequest {
    let with = |mask| Some(vec![Attribute::CryptographicUsageMask(mask)]);
    CreateKeyPairRequest {
        common_attributes: Some(vec![
            Attribute::CryptographicAlgorithm(algorithm.into()),
            Attribute::ActivationDate(COME),
        ]),
        private_key_attributes: with(Usage::UNWRAP_KEY),
        public_key_attributes: with(Usage::WRAP_KEY),
        ..CreateKeyPairRequest::default()
    }
}

fn pair_item(request: &CreateKeyPairRequest) -> RequestBatchItem {
    RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap())
}

fn encapsulate(public: &str, attributes: Vec<Attribute>) -> RequestBatchItem {
    let request = EncapsulateRequest {
        unique_identifier: id(public),
        cryptographic_parameters: None,
        attributes: Some(attributes),
    };
    RequestBatchItem::new(Operation::Encapsulate, request.encode(V).unwrap())
}

fn decapsulate(private: &str, data: &[u8]) -> RequestBatchItem {
    let request = DecapsulateRequest {
        unique_identifier: id(private),
        cryptographic_parameters: None,
        data: data.to_vec().into(),
        attributes: None,
    };
    RequestBatchItem::new(Operation::Decapsulate, request.encode(V).unwrap())
}

fn bytes(object: ManagedObject) -> Vec<u8> {
    object.key_bytes().expect("its key is bytes").to_vec()
}

/// The key block of a key of this example, private or public.
fn block(name: &str, private: bool, format: KeyFormatType, key: Vec<u8>) -> KeyBlock {
    let set = KEYS.iter().find(|(_, known, ..)| *known == name);
    let (algorithm, _, of_private, of_public, _) = set.unwrap();
    let length = if private { of_private } else { of_public };
    let mut block = KeyBlock::new(format, key);
    block.cryptographic_algorithm = Some((*algorithm).into());
    block.cryptographic_length = Some(*length);
    block
}

fn in_use(mask: Usage) -> Vec<Attribute> {
    vec![
        Attribute::CryptographicUsageMask(mask),
        Attribute::ActivationDate(COME),
    ]
}

impl Lab {
    /// The private key and the public one.
    fn pair(&self, request: &CreateKeyPairRequest) -> Answer<(String, String)> {
        let fields = self.one("lab", V, pair_item(request))?;
        let made = CreateKeyPairResponse::decode(&fields, V).unwrap();
        Ok((
            text(made.private_key_unique_identifier),
            text(made.public_key_unique_identifier),
        ))
    }

    fn encapsulate(&self, public: &str) -> Answer<(String, Vec<u8>)> {
        let fields = self.one("lab", V, encapsulate(public, vec![]))?;
        let made = EncapsulateResponse::decode(&fields, V).unwrap();
        Ok((text(made.unique_identifier), made.data.to_vec()))
    }

    fn decapsulate(&self, private: &str, data: &[u8]) -> Answer<Vec<u8>> {
        let fields = self.one("lab", V, decapsulate(private, data))?;
        let made = DecapsulateResponse::decode(&fields, V).unwrap();
        self.secret(&text(made.unique_identifier))
    }

    fn secret(&self, id: &str) -> Answer<Vec<u8>> {
        self.get(V, id, None).map(bytes)
    }

    /// The private key of the example of NIST, brought in *PKCS#8*.
    fn of_nist(&self, name: &str) -> String {
        let key = pkcs8(name, &[], &example(name, "dk"));
        let key = ManagedObject::PrivateKey(block(name, true, KeyFormatType::Pkcs8, key));
        let attributes = in_use(Usage::KEY_AGREEMENT);
        self.register(V, &key, attributes).unwrap()
    }

    fn left(&self) -> (usize, usize) {
        (self.objects().len(), self.keys().len())
    }
}

#[test]
fn a_pair_shares_a_secret_and_says_what_it_is() {
    if !there_is() {
        return;
    }
    let lab = lab();
    for (algorithm, name, of_private, of_public, data_bytes) in KEYS {
        let (private, public) = lab.pair(&pair(algorithm)).unwrap();
        for (id, length, format) in [
            (&private, of_private, KeyFormatType::Pkcs8),
            (&public, of_public, KeyFormatType::X509),
        ] {
            let said = lab.attributes(V, id);
            for expected in [
                Attribute::CryptographicAlgorithm(algorithm.into()),
                Attribute::CryptographicLength(length),
                Attribute::KeyFormatType(format.into()),
            ] {
                assert!(said.contains(&expected), "{name}: {expected:?}");
            }
            // Found by what it is, and by its length.
            let found = lab.locate(
                V,
                vec![
                    Attribute::CryptographicAlgorithm(algorithm.into()),
                    Attribute::CryptographicLength(length),
                ],
            );
            assert_eq!(found, [id.as_str()], "{name}");
        }

        let (ours, data) = lab.encapsulate(&public).unwrap();
        assert_eq!(data.len(), data_bytes);
        let secret = lab.secret(&ours).unwrap();
        assert_eq!(secret.len(), 32);
        assert_eq!(lab.decapsulate(&private, &data).unwrap(), secret);
        let (_, more) = lab.encapsulate(&public).unwrap();
        assert_ne!(more, data);

        // The public key, raw, is the one inside the private key.
        let raw = bytes(lab.get(V, &public, Some(KeyFormatType::Raw)).unwrap());
        assert_eq!(raw.len() * 8, of_public as usize);
        let whole = lab.get(V, &private, Some(KeyFormatType::SeedPrivateKey));
        let whole = whole.unwrap().key_block().unwrap().clone();
        let Some(KeyValue::Plain {
            key_material: KeyMaterial::SeedPrivateKey { seed, key },
            ..
        }) = whole.key_value
        else {
            panic!("not a Seed Private Key: {name}");
        };
        assert_eq!(seed.unwrap().len(), 64);
        let key = key.unwrap();
        assert_eq!(key.len() * 8, of_private as usize);
        assert!(key.windows(raw.len()).any(|part| part == raw));
    }
    lab.settled();
}

/// With no seed, which NIST does not give: such a key comes too, and what it
/// does not say of a ciphertext is seen.
#[test]
fn the_examples_of_nist_give_their_secrets_also_when_nobody_encapsulated() {
    if !there_is() {
        return;
    }
    let lab = lab();
    for (_, name, _, of_public, _) in KEYS {
        let private = lab.of_nist(name);
        let open = |data: &[u8]| lab.decapsulate(&private, data);
        assert_eq!(open(&example(name, "c")).unwrap(), example(name, "k"));
        // No error, and another secret: the implicit rejection.
        let rejected = open(&example(name, "c.bad")).unwrap();
        assert_eq!(rejected, example(name, "k.bad"));

        let before = lab.left();
        let data = example(name, "c");
        for wrong in [&data[1..], &[&data[..], &[0]].concat(), &[]] {
            assert_eq!(open(wrong), Err(ResultReason::CryptographicFailure));
        }
        assert_eq!(lab.left(), before);

        // Its public key, brought raw, is that of its own data too.
        let ek = example(name, "ek");
        let key = ManagedObject::PublicKey(block(name, false, KeyFormatType::Raw, ek));
        let public = lab.register(V, &key, in_use(Usage::KEY_AGREEMENT)).unwrap();
        let length = Attribute::CryptographicLength(of_public);
        assert!(lab.attributes(V, &public).contains(&length));
        let (ours, data) = lab.encapsulate(&public).unwrap();
        assert_eq!(open(&data), lab.secret(&ours));
    }
    lab.settled();
}

/// ML-KEM came with KMIP 3.0. What an older version is told of such a key is
/// true and leaves out what it cannot name; what it cannot have says why.
#[test]
fn an_older_version_sees_a_key_without_the_name_of_its_algorithm() {
    if !there_is() {
        return;
    }
    let lab = lab();
    let (algorithm, name, of_private, _, _) = KEYS[1];
    let (private, public) = lab.pair(&pair(algorithm)).unwrap();
    let brought = lab.of_nist(name);
    for version in OLD {
        for (id, format) in [
            (&private, KeyFormatType::Pkcs8),
            (&brought, KeyFormatType::Pkcs8),
            (&public, KeyFormatType::X509),
        ] {
            let said = lab.attributes(version, id);
            let named = |one: &Attribute| matches!(one, Attribute::CryptographicAlgorithm(_));
            assert!(!said.iter().any(named), "{said:?}");
            assert!(said.contains(&Attribute::KeyFormatType(format.into())));

            // In the format that says it itself, asked for or not.
            for asked in [None, Some(format)] {
                let whole = lab.get(version, id, asked).unwrap();
                let block = whole.key_block().unwrap();
                assert_eq!(block.cryptographic_algorithm, None);
                assert_eq!(block.cryptographic_length, None);
                assert_eq!(bytes(whole), bytes(lab.get(V, id, Some(format)).unwrap()));
            }
            let request = ExportRequest {
                unique_identifier: Some(self::id(id)),
                ..ExportRequest::default()
            };
            let request = request.encode(version).unwrap();
            let item = RequestBatchItem::new(Operation::Export, request);
            let fields = lab.one("lab", version, item).unwrap();
            let gone = ExportResponse::decode(&fields, version).unwrap();
            assert!(!gone.attributes.iter().any(named));
        }
        // Another format would not say it: refused, and the reason is said.
        let item = get_item(version, Some(&public), Some(KeyFormatType::Raw));
        let response = lab.ask_as("lab", &RequestMessage::new(version, vec![item]));
        let item = &response.batch_items[0];
        let reason = ResultReason::KeyFormatTypeNotSupported;
        assert_eq!(item.result_reason, Some(reason.into()));
        let why = item.result_message.clone().unwrap();
        assert!(why.contains("no name for the algorithm"), "{why}");

        // A search by what it is not does not find it, and one by what it is
        // and this version can say, does.
        let by = |asked: Attribute| lab.locate(version, vec![asked]);
        for other in [Algorithm::Rsa, Algorithm::Ec, Algorithm::Aes] {
            let found = by(Attribute::CryptographicAlgorithm(other.into()));
            assert!(found.is_empty(), "{other:?} {found:?}");
        }
        let found = by(Attribute::CryptographicLength(of_private));
        assert_eq!(found.len(), 2);
        assert!(found.contains(&private) && found.contains(&brought));
    }
    // It brings none: the request has to say the algorithm (KMIP 2.1, table
    // 293), by a name that is not there.
    for version in OLD {
        let before = lab.left();
        let der = pkcs8(name, &[], &example(name, "dk"));
        let mut silent = block(name, true, KeyFormatType::Pkcs8, der);
        silent.cryptographic_algorithm = None;
        let key = ManagedObject::PrivateKey(silent);
        let refused = lab.register(version, &key, in_use(Usage::KEY_AGREEMENT));
        assert_eq!(refused, Err(ResultReason::InvalidField));
        assert_eq!(lab.left(), before);
    }
    lab.settled();
}

#[test]
fn a_pair_is_refused_with_its_reason_and_makes_nothing() {
    if !there_is() {
        return;
    }
    let lab = lab();
    let (algorithm, _, of_private, of_public, _) = KEYS[1];
    let length = Attribute::CryptographicLength;
    let add = |request: &mut Option<Vec<Attribute>>, one| request.as_mut().unwrap().push(one);
    let refused = ResultReason::InvalidAttributeValue;

    // The two halves have not the same length, so it is in neither the common
    // attributes nor in the ones of the other.
    for bits in [768, of_private, of_public] {
        let mut request = pair(algorithm);
        add(&mut request.common_attributes, length(bits));
        assert_eq!(lab.pair(&request), Err(refused), "{bits}");
    }
    let mut request = pair(algorithm);
    add(&mut request.private_key_attributes, length(of_public));
    assert_eq!(lab.pair(&request), Err(refused));
    let mut request = pair(algorithm);
    let curve = CryptographicDomainParameters::curve(RecommendedCurve::P256);
    let domain = Attribute::CryptographicDomainParameters(curve);
    add(&mut request.common_attributes, domain);
    assert_eq!(lab.pair(&request), Err(refused));
    assert_eq!(lab.left(), (0, 0));

    // KMIP 2.x has no name for it, whatever number a client writes.
    for version in OLD {
        let mut request = pair(Algorithm::Rsa);
        add(&mut request.common_attributes, length(2048));
        let payload = request.encode(version).unwrap();
        let item = RequestBatchItem::new(Operation::CreateKeyPair, payload);
        let message = RequestMessage::new(version, vec![item]);
        let response = lab.ask_changed("lab", &message, |message| {
            named(message, algorithm);
        });
        assert_eq!(answer_of(&response, 0).unwrap_err(), refused);
    }
    assert_eq!(lab.left(), (0, 0));

    // And each its own.
    let mut request = pair(algorithm);
    add(&mut request.private_key_attributes, length(of_private));
    add(&mut request.public_key_attributes, length(of_public));
    lab.pair(&request).unwrap();
    assert_eq!(lab.left(), (2, 1));
    lab.settled();
}

/// Decision 0082, point 8: nor does an older version make one in the place of
/// another pair, whether the request says the algorithm or the old pair has it.
#[test]
fn an_older_version_replaces_no_pair_with_one_it_cannot_name() {
    if !there_is() {
        return;
    }
    let lab = lab();
    let (algorithm, _, of_private, of_public, _) = KEYS[1];
    let length = Attribute::CryptographicLength;
    let (ours, _) = lab.pair(&pair(algorithm)).unwrap();
    let mut rsa = pair(Algorithm::Rsa);
    rsa.common_attributes.as_mut().unwrap().push(length(2048));
    let (theirs, _) = lab.pair(&rsa).unwrap();
    let before = lab.left();

    let as_it_is = ReKeyKeyPairRequest {
        private_key_unique_identifier: Some(id(&ours)),
        ..ReKeyKeyPairRequest::default()
    };
    // Its algorithm is written after, by its number.
    let another = ReKeyKeyPairRequest {
        private_key_unique_identifier: Some(id(&theirs)),
        common_attributes: Some(vec![Attribute::CryptographicAlgorithm(
            Algorithm::Rsa.into(),
        )]),
        private_key_attributes: Some(vec![length(of_private)]),
        public_key_attributes: Some(vec![length(of_public)]),
        ..ReKeyKeyPairRequest::default()
    };
    // An algorithm that every version names, for the pair that not all do.
    let to_rsa = ReKeyKeyPairRequest {
        common_attributes: rsa.common_attributes.clone(),
        ..as_it_is.clone()
    };
    let ask = |version, request: &ReKeyKeyPairRequest| {
        let payload = request.encode(version).unwrap();
        let item = RequestBatchItem::new(Operation::ReKeyKeyPair, payload);
        let message = RequestMessage::new(version, vec![item]);
        let response = lab.ask_changed("lab", &message, |message| {
            if request.private_key_attributes.is_some() {
                named(message, algorithm);
            }
        });
        let why = response.batch_items[0].result_message.clone();
        answer_of(&response, 0)
            .map(drop)
            .map_err(|reason| (reason, why.unwrap()))
    };
    for version in OLD {
        for request in [&as_it_is, &another, &to_rsa] {
            let (reason, why) = ask(version, request).unwrap_err();
            assert_eq!(reason, ResultReason::InvalidField);
            assert!(why.contains("no such Cryptographic Algorithm"), "{why}");
            assert_eq!(lab.left(), before);
        }
    }
    // The same requests in the version that has the name.
    for request in [&as_it_is, &another] {
        ask(V, request).unwrap();
    }
    assert_eq!(lab.left(), (before.0 + 4, before.1 + 2));
    lab.settled();
}

/// Writes this algorithm where a message has one.
fn named(item: &mut ttlv::Ttlv, algorithm: Algorithm) {
    let is_it = item.tag == Tag::CryptographicAlgorithm;
    match &mut item.value {
        ttlv::Value::Enumeration(value) if is_it => *value = algorithm.value(),
        ttlv::Value::Structure(items) => {
            for item in items {
                named(item, algorithm);
            }
        }
        _ => {}
    }
}

/// Every write of the catalogue that a pair needs, failed in turn, and what the
/// backend may do in the middle.
#[test]
fn a_pair_that_is_cut_leaves_both_objects_or_neither() {
    if !there_is() {
        return;
    }
    let lab = lab();
    let request = pair(Algorithm::MlKem768);
    for write in 1.. {
        lab.store.fail_at(write);
        let made = lab.pair(&request);
        lab.store.fail_at(0);
        if made.is_ok() {
            break;
        }
        assert_eq!(lab.left(), (0, 0), "write {write}");
    }
    assert_eq!(lab.left(), (2, 1));
    for cut in [Cut::NoPublicKey, Cut::AnswerLost, Cut::RequestLost] {
        lab.cuts.next("create_key_pair", cut);
        assert!(lab.pair(&request).is_err());
        lab.pass();
        assert_eq!(lab.left(), (2, 1));
    }
    lab.settled();
}

#[test]
fn a_new_pair_takes_the_place_of_the_old_one_with_its_lengths() {
    if !there_is() {
        return;
    }
    let lab = lab();
    let (algorithm, _, of_private, of_public, _) = KEYS[2];
    let (private, public) = lab.pair(&pair(algorithm)).unwrap();
    let request = ReKeyKeyPairRequest {
        private_key_unique_identifier: Some(id(&private)),
        ..ReKeyKeyPairRequest::default()
    };
    let item = RequestBatchItem::new(Operation::ReKeyKeyPair, request.encode(V).unwrap());
    let fields = lab.one("lab", V, item).unwrap();
    let made = ReKeyKeyPairResponse::decode(&fields, V).unwrap();
    let new = (
        text(made.private_key_unique_identifier),
        text(made.public_key_unique_identifier),
    );
    for (id, length) in [(&new.0, of_private), (&new.1, of_public)] {
        let length = Attribute::CryptographicLength(length);
        assert!(lab.attributes(V, id).contains(&length));
    }
    let raw = |id: &str| bytes(lab.get(V, id, Some(KeyFormatType::Raw)).unwrap());
    assert_ne!(sha256(&raw(&public)), sha256(&raw(&new.1)));
    let (ours, data) = lab.encapsulate(&new.1).unwrap();
    assert_eq!(lab.decapsulate(&new.0, &data), lab.secret(&ours));
    // What the old key is sent is not for the new one: no error says so.
    assert_ne!(lab.decapsulate(&private, &data), lab.secret(&ours));
    lab.settled();
}

#[test]
fn it_counts_as_any_use_and_does_nothing_else() {
    if !there_is() {
        return;
    }
    let lab = lab();
    // Of a secret of 32 bytes, two fit in 64.
    let mut request = pair(Algorithm::MlKem512);
    let limits = Attribute::UsageLimits(UsageLimits {
        total: 64,
        count: None,
        unit: UsageLimitsUnit::Byte.into(),
    });
    let own = request.public_key_attributes.as_mut().unwrap();
    own.push(limits);
    let (private, public) = lab.pair(&request).unwrap();
    for _ in 0..2 {
        lab.encapsulate(&public).unwrap();
    }
    let refused = lab.encapsulate(&public).unwrap_err();
    assert_eq!(refused, ResultReason::PermissionDenied);

    // It neither signs nor encrypts, whatever its mask says.
    let mut request = pair(Algorithm::MlKem512);
    let mask = |mask| Some(vec![Attribute::CryptographicUsageMask(mask)]);
    request.private_key_attributes = mask(Usage::SIGN | Usage::DECRYPT);
    request.public_key_attributes = mask(Usage::ENCRYPT | Usage::VERIFY);
    let (signs, encrypts) = lab.pair(&request).unwrap();
    let sign = SignRequest {
        unique_identifier: Some(id(&signs)),
        data: Some(vec![7; 32].into()),
        ..SignRequest::default()
    };
    let encrypt = EncryptRequest {
        unique_identifier: Some(id(&encrypts)),
        data: Some(vec![7; 32].into()),
        ..EncryptRequest::default()
    };
    for item in [
        RequestBatchItem::new(Operation::Sign, sign.encode(V).unwrap()),
        RequestBatchItem::new(Operation::Encrypt, encrypt.encode(V).unwrap()),
        // Nor does the other half share.
        encapsulate(&private, vec![]),
        decapsulate(&public, &[0; 768]),
        // A secret of another length is not cut from this one.
        encapsulate(&encrypts, vec![Attribute::CryptographicLength(128)]),
    ] {
        let what = item.operation;
        let refused = lab.one("lab", V, item).expect_err("it was taken");
        assert_ne!(refused, ResultReason::GeneralFailure, "{what}");
    }
    lab.settled();
}

/// Decision 0086: ML-KEM-512 is of the first category of NIST, as AES-128, and
/// the other two of the third and the fifth. What a key shares is as safe as
/// the key, and a client of an older version is told the same.
#[test]
fn a_key_of_the_third_category_or_more_is_quantum_safe_and_so_is_its_secret() {
    if !there_is() {
        return;
    }
    let lab = lab();
    let safe = || Attribute::QuantumSafe(true);
    let not = ResultReason::GeneralFailure;
    for (algorithm, name, ..) in KEYS {
        let is = algorithm != Algorithm::MlKem512;
        let expected = |made: Answer<()>| match is {
            true => made.unwrap_or_else(|refused| panic!("{name}: {refused:?}")),
            false => assert_eq!(made, Err(not), "{name}"),
        };
        let before = lab.left();
        // Of a pair, by either half; and of a key that came.
        let mut request = pair(algorithm);
        request.public_key_attributes.as_mut().unwrap().push(safe());
        expected(lab.pair(&request).map(drop));
        let ek =
            ManagedObject::PublicKey(block(name, false, KeyFormatType::Raw, example(name, "ek")));
        let mut given = in_use(Usage::KEY_AGREEMENT);
        given.push(safe());
        expected(lab.register(V, &ek, given).map(drop));
        assert!(is || lab.left() == before, "{name}");

        // Of a key that is there, in every version, whether it can name it or not.
        let (private, public) = lab.pair(&pair(algorithm)).unwrap();
        for version in Version::ALL {
            expected(lab.change_as("lab", version, &private, Change::Set(safe())));
            let said = lab.attributes(version, &private);
            assert_eq!(said.contains(&safe()), is, "{name} {version}");
        }

        // Of what it shares, on both sides. The mark of the key itself is not
        // asked of the secret.
        let before = lab.left();
        let shared = lab.one("lab", V, encapsulate(&public, vec![safe()]));
        expected(shared.as_ref().map(drop).map_err(|refused| *refused));
        assert!(is || lab.left() == before, "{name}");
        if let Ok(fields) = shared {
            let ours = EncapsulateResponse::decode(&fields, V).unwrap();
            let ours = text(ours.unique_identifier);
            assert!(lab.attributes(V, &ours).contains(&safe()));
        }
        let (_, data) = lab.encapsulate(&public).unwrap();
        let request = DecapsulateRequest {
            unique_identifier: id(&private),
            cryptographic_parameters: None,
            data: data.into(),
            attributes: Some(vec![safe()]),
        };
        let item = RequestBatchItem::new(Operation::Decapsulate, request.encode(V).unwrap());
        expected(lab.one("lab", V, item).map(drop));
    }
    lab.settled();
}

#[test]
fn a_backend_without_it_makes_nothing() {
    if !there_is() {
        return;
    }
    let lab = lab();
    let no = Cut::Refused(ErrorKind::UnsupportedParameters);
    lab.cuts.next("create_key_pair", no);
    let refused = lab.pair(&pair(Algorithm::MlKem768)).unwrap_err();
    assert_eq!(refused, ResultReason::UnsupportedCryptographicParameters);
    assert_eq!(lab.left(), (0, 0));
    lab.settled();
}

/// The continuous integration runs it with an OpenSSL older than 3.5. A client
/// is told what this server lacks, and never that its key is none.
#[test]
fn a_server_whose_openssl_has_no_ml_kem_says_so() {
    let lab = lab();
    for (algorithm, name, ..) in KEYS {
        let private = |format, key| {
            let key = ManagedObject::PrivateKey(block(name, true, format, key));
            lab.register(V, &key, in_use(Usage::KEY_AGREEMENT))
        };
        let public = |format, key| {
            let key = ManagedObject::PublicKey(block(name, false, format, key));
            lab.register(V, &key, in_use(Usage::KEY_AGREEMENT))
        };
        let spki = kmipkit_plugin_check::ml_kem::spki(name, &example(name, "ek"));
        let der = pkcs8(name, &example(name, "seed"), &[]);
        let made = [
            lab.pair(&pair(algorithm)).map(|(private, _)| private),
            private(KeyFormatType::Pkcs8, der),
            public(KeyFormatType::X509, spki),
            public(KeyFormatType::Raw, example(name, "ek")),
        ];
        for made in made {
            match there_is() {
                true => drop(made.unwrap()),
                false => assert_eq!(made, Err(ResultReason::FeatureNotSupported)),
            }
        }
    }
    if !there_is() {
        assert_eq!(lab.left(), (0, 0));
    }
    lab.settled();
}
