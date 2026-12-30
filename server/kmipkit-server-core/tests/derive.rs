//! *Derive Key* through the door, on a real catalogue and the fake backend (decision 0115): each
//! method in the three versions, what each refusal is called, and what a derivation could be
//! used for and is not: to read a key, to encrypt, to turn one usage into another. The keys
//! that each method gives are held to published examples in the backend, and the cuts of each
//! step are in `tests/cuts.rs`.

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::{CryptographicParameters, Link};
use kmipkit::protocol::objects::{KeyBlock, SecretData};
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateKeyPairResponse, DerivationParameters, DeriveKeyRequest,
    DeriveKeyResponse,
};
use kmipkit::spec::{
    BlockCipherMode, DerivationMethod as M, HashingAlgorithm, LinkType, PaddingMethod,
    SecretDataType, UsageLimitsUnit,
};
use kmipkit_plugin_fake::Fault;
use kmipkit_server_core::extensions::{
    AS_KEPT, DUKPT_INITIAL_KEY, EMV_CARD_KEY_A, EMV_CARD_KEY_B, EMV_CARD_KEY_C, EMV_SESSION_KEY,
};

mod lab;
use lab::asks::{kem_public, sign};
use lab::makings::{COME, limits, pair_of};
use lab::wrapping::{kek, made_with, text, wrapped_with, wraps};
use lab::*;

const V: Version = Version::V2_1;
type Usage = CryptographicUsageMask;
type A = CryptographicAlgorithm;
use ResultReason as R;

/// A backend that keeps no state: a key is made with its dates.
fn lab_with(plugin: FakePlugin) -> Lab {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    Lab::with(plugin.with_capabilities(capabilities), Settings::default())
}

fn lab() -> Lab {
    lab_with(FakePlugin::new())
}

fn mask(mask: Usage) -> Attribute {
    Attribute::CryptographicUsageMask(mask)
}

fn hashed(hash: HashingAlgorithm) -> CryptographicParameters {
    CryptographicParameters::new().hashing_algorithm(hash)
}

fn sha256() -> CryptographicParameters {
    hashed(HashingAlgorithm::Sha256)
}

fn mode(mode: BlockCipherMode) -> CryptographicParameters {
    CryptographicParameters::new().block_cipher_mode(mode)
}

/// The attributes of a new key of AES in use.
fn aes_key(bits: i32) -> Vec<Attribute> {
    vec![
        Attribute::CryptographicAlgorithm(A::Aes.into()),
        Attribute::CryptographicLength(bits),
        mask(Usage::ENCRYPT | Usage::DECRYPT),
        Attribute::ActivationDate(COME),
    ]
}

fn secret(bits: i32) -> Vec<Attribute> {
    vec![
        Attribute::CryptographicLength(bits),
        Attribute::ActivationDate(COME),
    ]
}

/// A request to derive an AES key of 256 bits with this data.
fn with(
    ids: &[&str],
    method: impl Into<Enumerated<M>>,
    parameters: Option<CryptographicParameters>,
    data: &[u8],
) -> DeriveKeyRequest {
    let ids = ids.iter().map(|id| Identifier::Id((*id).to_owned()));
    DeriveKeyRequest {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifiers: ids.collect(),
        derivation_method: method.into(),
        derivation_parameters: DerivationParameters {
            cryptographic_parameters: parameters,
            derivation_data: match data {
                [] => Vec::new(),
                data => vec![data.to_vec().into()],
            },
            ..DerivationParameters::default()
        },
        attributes: aes_key(256),
    }
}

fn of_ours(value: u32) -> Enumerated<M> {
    Enumerated::from_value(value)
}

fn item(version: Version, request: &DeriveKeyRequest) -> RequestBatchItem {
    RequestBatchItem::new(Operation::DeriveKey, request.encode(version).unwrap())
}

impl Lab {
    fn derive_as(
        &self,
        client: &str,
        version: Version,
        request: &DeriveKeyRequest,
    ) -> Answer<String> {
        let made = self.one(client, version, item(version, request))?;
        let made = DeriveKeyResponse::decode(&made, version).unwrap();
        match made.unique_identifier {
            Identifier::Id(id) => Ok(id),
            other => panic!("not an identifier: {other:?}"),
        }
    }

    fn derive(&self, request: &DeriveKeyRequest) -> Answer<String> {
        self.derive_as("lab", V, request)
    }

    /// The bytes of a key or of a secret that leaves in the clear.
    fn bytes(&self, id: &str) -> Vec<u8> {
        let object = self.get(V, id, None).unwrap();
        object.key_bytes().unwrap().to_vec()
    }

    fn has(&self, id: &str, attribute: &Attribute) -> bool {
        self.attributes(V, id).contains(attribute)
    }
}

/// A base of AES, with these bytes.
fn base_of(lab: &Lab, byte: u8, more: Vec<Attribute>) -> String {
    let own = vec![mask(Usage::DERIVE_KEY), Attribute::ActivationDate(COME)];
    lab.register(V, &makings::aes(byte), [own, more].concat())
        .unwrap()
}

fn base(lab: &Lab) -> String {
    base_of(lab, 7, vec![])
}

fn password(lab: &Lab, kind: SecretDataType) -> String {
    let block = KeyBlock::new(KeyFormatType::Raw, b"correct horse battery".to_vec());
    let object = ManagedObject::SecretData(SecretData::new(kind, block));
    let own = vec![mask(Usage::DERIVE_KEY), Attribute::ActivationDate(COME)];
    lab.register(V, &object, own).unwrap()
}

/// A key of 3DES of 112 bits, for payments.
fn of_payments(lab: &Lab, algorithm: A, usage: &str, more: Vec<Attribute>) -> String {
    let (bits, bytes) = match algorithm {
        A::TripleDes => (112, "0123456789ABCDEFFEDCBA9876543210"),
        _ => (128, "FEDCBA9876543210F1F1F1F1F1F1F1F1"),
    };
    let bytes = openssl::bn::BigNum::from_hex_str(bytes).unwrap();
    let block = KeyBlock::new(KeyFormatType::Raw, bytes.to_vec_padded(16).unwrap())
        .cryptographic_algorithm(algorithm)
        .cryptographic_length(bits);
    let own = vec![
        mask(Usage::DERIVE_KEY),
        Attribute::ActivationDate(COME),
        text("KeyUsage", usage),
    ];
    let object = ManagedObject::SymmetricKey(block);
    lab.register(V, &object, [own, more].concat()).unwrap()
}

/// A pair on P-256 that agrees with others.
fn agrees(lab: &Lab) -> (String, String) {
    let own = || vec![mask(Usage::DERIVE_KEY), Attribute::ActivationDate(COME)];
    let common = vec![
        Attribute::CryptographicAlgorithm(A::Ec.into()),
        Attribute::CryptographicLength(256),
    ];
    let request = CreateKeyPairRequest {
        common_attributes: Some(common),
        private_key_attributes: Some(own()),
        public_key_attributes: Some(own()),
        ..CreateKeyPairRequest::default()
    };
    let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
    let made = CreateKeyPairResponse::decode(&lab.one("lab", V, item).unwrap(), V).unwrap();
    match (
        made.private_key_unique_identifier,
        made.public_key_unique_identifier,
    ) {
        (Identifier::Id(private), Identifier::Id(public)) => (private, public),
        other => panic!("not two identifiers: {other:?}"),
    }
}

/// What asks for a key of payments, like its base.
fn like_it(base: &str, algorithm: A, method: u32, data: &[u8]) -> DeriveKeyRequest {
    let mut request = with(&[base], of_ours(method), None, data);
    request.attributes = vec![
        Attribute::CryptographicAlgorithm(algorithm.into()),
        Attribute::CryptographicLength(if algorithm == A::TripleDes { 112 } else { 128 }),
        mask(Usage::DERIVE_KEY),
        Attribute::ActivationDate(COME),
    ];
    request
}

/// Each method of the standard, with all that it takes.
fn standard(lab: &Lab) -> Vec<(&'static str, DeriveKeyRequest)> {
    let base = base(lab);
    let base = &[&base[..]];
    let data: Vec<u8> = (1..=32).collect();
    let mut encrypt = with(base, M::Encrypt, Some(mode(BlockCipherMode::Cbc)), &data);
    encrypt.derivation_parameters.initialization_vector = Some(vec![9; 16]);
    let mut feedback = with(base, M::Nist800_108F, Some(sha256()), &data);
    feedback.derivation_parameters.initialization_vector = Some(vec![9; 32]);
    let mut hkdf = with(base, M::Hkdf, None, &data);
    hkdf.derivation_parameters.salt = Some(vec![8; 20]);
    let password = password(lab, SecretDataType::Password);
    let mut pbkdf2 = with(&[&password], M::Pbkdf2, Some(sha256()), &[]);
    pbkdf2.derivation_parameters.salt = Some(vec![8; 16]);
    pbkdf2.derivation_parameters.iteration_count = Some(1000);
    vec![
        ("ENCRYPT", encrypt),
        (
            "ENCRYPT, ECB",
            with(base, M::Encrypt, Some(mode(BlockCipherMode::Ecb)), &data),
        ),
        (
            "HASH",
            with(base, M::Hash, Some(hashed(HashingAlgorithm::Sha384)), &[]),
        ),
        ("HMAC", with(base, M::Hmac, Some(sha256()), &data)),
        (
            "NIST800-108-C",
            with(base, M::Nist800_108C, Some(sha256()), &data),
        ),
        // With a key of AES and nothing said, its CMAC.
        (
            "NIST800-108-C, CMAC",
            with(base, M::Nist800_108C, None, &data),
        ),
        ("NIST800-108-F", feedback),
        (
            "NIST800-108-DPI",
            with(base, M::Nist800_108Dpi, Some(sha256()), &data),
        ),
        ("HKDF", hkdf),
        ("PBKDF2", pbkdf2),
    ]
}

#[test]
fn a_key_is_derived_by_each_method_in_each_version_and_is_linked_to_its_base() {
    let lab = lab();
    assert!(lab.core.list().contains(&Operation::DeriveKey));
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for (name, request) in standard(&lab) {
        let Identifier::Id(base) = &request.unique_identifiers[0] else {
            panic!("not an identifier");
        };
        let mut made = Vec::new();
        for version in Version::ALL {
            let before = lab.audit().len();
            let id = lab.derive_as("lab", version, &request);
            let id = id.unwrap_or_else(|why| panic!("{name} in {version}: {why:?}"));
            // Two lines, one of each object, and nothing of the data.
            let lines: Vec<_> = lab.audit()[before..].to_vec();
            let said: Vec<_> = lines.iter().map(|line| line.3.as_str()).collect();
            assert!(
                said.iter().all(|said| ["success", "-"].contains(said)),
                "{said:?}"
            );
            assert!(lines.iter().all(|line| line.1 == "Derive Key"), "{lines:?}");

            let link = |kind, id: &str| Attribute::Link(Link::new(kind, id));
            let said = lab.attributes(V, &id);
            for wanted in [
                link(LinkType::DerivationBaseObjectLink, base),
                Attribute::CryptographicLength(256),
                Attribute::CryptographicAlgorithm(A::Aes.into()),
                Attribute::Sensitive(false),
                Attribute::Extractable(true),
            ] {
                assert!(said.contains(&wanted), "{name}: {wanted:?}: {said:?}");
            }
            assert!(lab.has(base, &link(LinkType::DerivedKeyLink, &id)));
            // KMIP 3.0 has an attribute for each of the two.
            let in_3_0 = lab.attributes(Version::V3_0, &id);
            let tags: Vec<Tag> = in_3_0.iter().filter_map(|one| one.tag().known()).collect();
            assert!(tags.contains(&Tag::DerivationObjectLink), "{tags:?}");
            assert_eq!(lab.one("lab", V, asks::encrypt(&id, V)).map(drop), Ok(()));
            made.push(lab.bytes(&id));
        }
        // The same each time, and of each method another.
        assert!(made.windows(2).all(|two| two[0] == two[1]), "{name}");
        assert_eq!(made[0].len(), 32);
        assert!(!seen.contains(&made[0]), "{name}");
        seen.push(made.swap_remove(0));
    }
    // It is what is left to the rest of the batch.
    let request = &standard(&lab)[3].1;
    let done = lab.ask_as(
        "lab",
        &batch(V, vec![item(V, request), get_item(V, None, None)]),
    );
    assert!(answer_of(&done, 1).is_ok());
    lab.settled();
}

/// The names of the standard that say nothing of the function: the key does.
#[test]
fn a_key_of_an_hmac_says_its_own_hash_and_the_parameters_are_passed_over() {
    let lab = lab();
    let block = KeyBlock::new(KeyFormatType::Raw, vec![5; 32])
        .cryptographic_algorithm(A::HmacSha256)
        .cryptographic_length(256);
    let own = vec![mask(Usage::DERIVE_KEY), Attribute::ActivationDate(COME)];
    let base = lab.register(V, &ManagedObject::SymmetricKey(block), own);
    let base = base.unwrap();
    let ask = |method, parameters| {
        let id = lab.derive(&with(&[&base], method, parameters, b"what for"));
        id.map(|id| lab.bytes(&id))
    };
    let own = ask(M::Hmac, None).unwrap();
    let key = openssl::pkey::PKey::hmac(&[5; 32]).unwrap();
    let mut signer =
        openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &key).unwrap();
    assert_eq!(own, signer.sign_oneshot_to_vec(b"what for").unwrap());
    let other = Some(hashed(HashingAlgorithm::Sha512));
    assert_eq!(ask(M::Hmac, other), Ok(own));
    assert!(ask(M::Nist800_108C, None).is_ok());
    lab.settled();
}

/// ECDH: what two keys agree on is a secret, and a key comes of it with HKDF.
#[test]
fn two_keys_agree_on_a_secret_and_a_key_comes_of_it() {
    let lab = lab();
    let own = || vec![mask(Usage::DERIVE_KEY), Attribute::ActivationDate(COME)];
    let pair = || agrees(&lab);
    let ((private, public), (other_private, other_public)) = (pair(), pair());
    let agree = |ids: &[&str]| {
        let mut request = with(ids, M::AsymmetricKey, None, &[]);
        request.object_type = ObjectType::SecretData.into();
        request.attributes = secret(256);
        request
    };
    for version in Version::ALL {
        // In any order, and from both sides.
        let one = lab.derive_as("lab", version, &agree(&[&private, &other_public]));
        let one = one.unwrap();
        let other = lab.derive_as("lab", version, &agree(&[&public, &other_private]));
        assert_eq!(lab.bytes(&one), lab.bytes(&other.unwrap()));
        let bases = lab.attributes(V, &one);
        let bases = bases.iter().filter_map(Attribute::as_link);
        let bases = bases.filter(|link| link.link_type == LinkType::DerivationBaseObjectLink);
        assert_eq!(bases.count(), 2);
        assert!(lab.has(&one, &mask(Usage::DERIVE_KEY)));
        let key = lab.derive_as("lab", version, &with(&[&one], M::Hkdf, None, b"info"));
        assert!(key.is_ok());
    }
    // Not a part of it, nor as a key: it is no string of random bits.
    let mut part = agree(&[&private, &other_public]);
    part.attributes = secret(128);
    assert_eq!(lab.derive(&part), Err(R::InvalidField));
    part.object_type = ObjectType::SymmetricKey.into();
    part.attributes = aes_key(256);
    assert_eq!(lab.derive(&part), Err(R::InvalidField));
    for (ids, reason) in [
        (vec![&private[..]], R::InvalidField),
        (vec![&private[..], &other_private], R::InvalidObjectType),
        (vec![&public[..], &other_public], R::InvalidObjectType),
        (vec![&private[..], "nothing"], R::ObjectNotFound),
    ] {
        assert_eq!(lab.derive(&agree(&ids)), Err(reason), "{ids:?}");
    }
    let mut more = agree(&[&private, &other_public]);
    more.derivation_parameters.cryptographic_parameters = Some(sha256());
    assert_eq!(lab.derive(&more), Err(R::BadCryptographicParameters));
    // Of RSA nobody agrees on anything.
    let rsa = kem_public(&lab, own());
    assert_eq!(
        lab.derive(&agree(&[&private, &rsa])),
        Err(R::BadCryptographicParameters)
    );
    lab.settled();
}

/// The initial key of DUKPT and the keys of EMV: of a key with the usage of it, and for that
/// one.
#[test]
fn a_key_of_payments_is_derived_for_what_its_base_is_and_nothing_else() {
    let lab = lab();
    let account: &[u8] = &[0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x70, 0x1F];
    let serial: &[u8] = &[0xFF, 0xFF, 0x98, 0x76, 0x54, 0x32, 0x10, 0xE0, 0, 0];
    let denied = Err(R::PermissionDenied);
    for (algorithm, usage, method, data, becomes) in [
        (A::TripleDes, "B0", DUKPT_INITIAL_KEY, serial, "B1"),
        (A::Aes, "B0", DUKPT_INITIAL_KEY, &serial[..8], "B1"),
        (A::TripleDes, "E0", EMV_CARD_KEY_A, account, "E0"),
        (A::TripleDes, "E2", EMV_CARD_KEY_B, account, "E2"),
        (A::Aes, "E1", EMV_CARD_KEY_C, account, "E1"),
        (A::TripleDes, "E0", EMV_SESSION_KEY, &serial[..8], "E0"),
        (A::Aes, "E0", EMV_SESSION_KEY, &[3; 16], "E0"),
    ] {
        // Each on its own: the bytes of the base are the same, and are for one thing.
        let lab = self::lab();
        let base = of_payments(&lab, algorithm, usage, vec![]);
        let request = like_it(&base, algorithm, method, data);
        for version in Version::ALL {
            let id = lab.derive_as("lab", version, &request).unwrap();
            assert!(lab.has(&id, &text("KeyUsage", becomes)), "{method:X}");
            assert!(lab.has(&id, &text("ModeOfUse", "X")));
            // It is kept, and nobody uses it here.
            assert_eq!(
                lab.one("lab", V, asks::encrypt(&id, V)).map(drop),
                Err(R::IncompatibleCryptographicUsageMask)
            );
        }
        // Said, and as something else.
        let mut said = request.clone();
        said.attributes.push(text("KeyUsage", becomes));
        assert!(lab.derive(&said).is_ok());
        *said.attributes.last_mut().unwrap() = text("KeyUsage", "K0");
        said.attributes[2] = mask(Usage::default());
        assert_eq!(lab.derive(&said), denied);
        // Longer or of another algorithm.
        let mut other = request.clone();
        other.attributes[0] = Attribute::CryptographicAlgorithm(A::HmacSha256.into());
        other.attributes[1] = Attribute::CryptographicLength(256);
        assert_eq!(lab.derive(&other), Err(R::InvalidField));
        // The other methods would give the same bytes for something else.
        let ecb = Some(mode(BlockCipherMode::Ecb));
        for method in [M::Encrypt, M::Hmac, M::Nist800_108C, M::Hkdf] {
            let mut request = with(&[&base], method, ecb.clone(), &[1; 16]);
            if method != M::Encrypt {
                request.derivation_parameters.cryptographic_parameters = Some(sha256());
            }
            request.derivation_parameters.derivation_data =
                vec![(1..=32).collect::<Vec<u8>>().into()];
            request.attributes.push(text("KeyUsage", "D0"));
            assert_eq!(lab.derive(&request), denied, "{method:?}");
        }
    }
    // Of a key that has not that usage.
    let bare = base(&lab);
    let refused = lab.derive(&like_it(&bare, A::Aes, EMV_CARD_KEY_C, account));
    assert_eq!(refused, Err(R::InvalidField), "it has 256 bits");
    let of_emv = of_payments(&lab, A::Aes, "E0", vec![]);
    let request = like_it(&of_emv, A::Aes, DUKPT_INITIAL_KEY, &serial[..8]);
    assert_eq!(lab.derive(&request), denied);
    // With data that is not what it has to be.
    let (base, card) = (
        of_payments(&lab, A::TripleDes, "B0", vec![]),
        of_payments(&lab, A::TripleDes, "E0", vec![]),
    );
    for (id, method, data) in [
        (&base, DUKPT_INITIAL_KEY, &serial[..8]),
        (&base, DUKPT_INITIAL_KEY, &[0; 10][..]),
        (&base, DUKPT_INITIAL_KEY, &[0xFF; 10][..]),
        (&card, EMV_CARD_KEY_A, &[0; 9][..]),
        (&card, EMV_CARD_KEY_A, &[0xAB; 9][..]),
        (&card, EMV_CARD_KEY_A, &[0x12; 3][..]),
        (&card, EMV_CARD_KEY_A, &[0x12; 11][..]),
        (&card, EMV_SESSION_KEY, &[1; 16][..]),
        (&card, EMV_SESSION_KEY, &[][..]),
    ] {
        let refused = lab.derive(&like_it(id, A::TripleDes, method, data));
        assert_eq!(refused, Err(R::InvalidField), "{method:X} {data:?}");
    }
    lab.settled();
}

/// `B3` is of keys that derive and are of no method of payments: the others are for it, and what
/// comes of it is for no payment.
#[test]
fn a_key_that_only_derives_is_the_base_of_the_general_methods() {
    let lab = lab();
    let base = of_payments(&lab, A::Aes, "B3", vec![]);
    let data: Vec<u8> = (1..=32).collect();
    for (method, parameters) in [
        (M::Encrypt, mode(BlockCipherMode::Ecb)),
        (M::Hmac, sha256()),
        (M::Nist800_108C, mode(BlockCipherMode::Cmac)),
        (M::Hkdf, sha256()),
    ] {
        let mut request = with(&[&base], method, Some(parameters), &data);
        for version in Version::ALL {
            // It says what it is for, and that is no payment.
            assert_eq!(
                lab.derive_as("lab", version, &request),
                Err(R::InvalidField)
            );
        }
        request.attributes.push(text("KeyUsage", "D0"));
        let id = lab.derive(&request).unwrap();
        assert!(lab.has(&id, &text("KeyUsage", "D0")), "{method:?}");
        for usage in ["P0", "B1", "E0", "C0"] {
            *request.attributes.last_mut().unwrap() = text("KeyUsage", usage);
            let made = lab.derive(&request);
            assert!(made.is_err(), "{method:?} {usage}");
        }
    }
    let serial: &[u8] = &[0xFF, 0xFF, 0x98, 0x76, 0x54, 0x32, 0x10, 0xE0];
    for method in [DUKPT_INITIAL_KEY, EMV_CARD_KEY_C] {
        let account = &[0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x01][..];
        let data = if method == DUKPT_INITIAL_KEY {
            serial
        } else {
            account
        };
        let made = lab.derive(&like_it(&base, A::Aes, method, data));
        assert_eq!(made, Err(R::PermissionDenied), "{method:X}");
    }
    lab.settled();
}

/// The account is of a card: it is in no line of the audit trail and in no attribute.
#[test]
fn the_data_of_a_derivation_is_written_nowhere() {
    let lab = lab();
    let account: &[u8] = &[0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01];
    let base = of_payments(&lab, A::TripleDes, "E0", vec![]);
    let good = like_it(&base, A::TripleDes, EMV_CARD_KEY_A, account);
    let id = lab.derive(&good).unwrap();
    let bad = like_it(&base, A::TripleDes, EMV_SESSION_KEY, account);
    assert!(lab.derive(&bad).is_err());
    let written = format!(
        "{:?}{:?}{:?}{:?}",
        lab.audit(),
        lab.stored(&id),
        lab.stored(&base),
        lab.rows()
    );
    for form in ["456789012345678901", "69, 103, 137", "4567890123"] {
        assert!(!written.contains(form), "{form}");
    }
}

/// With a key that did both, one operation would give what the other keeps.
#[test]
fn a_key_that_others_are_derived_from_does_nothing_else() {
    let lab = lab();
    let no = Err(R::IncompatibleCryptographicUsageMask);
    let hmac = |id: &str| with(&[id], M::Hmac, Some(sha256()), b"data");
    for more in [
        Usage::ENCRYPT,
        Usage::DECRYPT,
        Usage::MAC_GENERATE,
        Usage::WRAP_KEY,
    ] {
        let both = made_with(&lab, 256, Usage::DERIVE_KEY | more, vec![]).unwrap();
        assert_eq!(lab.derive(&hmac(&both)), no, "{more:?}");
    }
    let without = made_with(&lab, 256, Usage::ENCRYPT, vec![]).unwrap();
    assert_eq!(lab.derive(&hmac(&without)), no);
    // And with one that only derives nobody encrypts.
    let base = base(&lab);
    let encrypts = lab.one("lab", V, asks::encrypt(&base, V)).map(drop);
    assert_eq!(encrypts, Err(R::IncompatibleCryptographicUsageMask));
    // By its key block too, whatever its mask has.
    let both = Usage::DERIVE_KEY;
    let base = made_with(
        &lab,
        256,
        both,
        vec![text("KeyUsage", "K1"), text("ModeOfUse", "X")],
    );
    let base = base.unwrap();
    let mut request = hmac(&base);
    assert_eq!(
        lab.derive(&request),
        Err(R::InvalidField),
        "it says no usage"
    );
    request.attributes.push(text("KeyUsage", "D0"));
    assert!(lab.derive(&request).is_ok());
    lab.settled();
}

/// The new key has no more than its base: a client that may not read one reads nothing of what
/// it derives.
#[test]
fn what_is_derived_has_no_more_than_its_base() {
    let lab = lab();
    let of = |own: Vec<Attribute>, asked: Vec<Attribute>| {
        let base = made_with(&lab, 256, Usage::DERIVE_KEY, own).unwrap();
        let mut request = with(&[&base], M::Hmac, Some(sha256()), b"data");
        request.attributes.extend(asked);
        (base, lab.derive(&request))
    };
    let (extractable, sensitive) = (Attribute::Extractable, Attribute::Sensitive);
    let bad = Err(R::InvalidField);
    // Said of the new one against its base.
    let stays = || vec![extractable(false)];
    assert_eq!(of(stays(), vec![extractable(true)]).1, bad);
    assert_eq!(of(vec![sensitive(true)], vec![sensitive(false)]).1, bad);
    // Not said, it is as its base.
    for version in Version::ALL {
        let id = of(stays(), vec![]).1.unwrap();
        assert!(lab.has(&id, &extractable(false)));
        assert_eq!(
            lab.get(version, &id, None).map(drop),
            Err(R::NotExtractable)
        );
        let id = of(vec![sensitive(true)], vec![]).1.unwrap();
        assert!(lab.has(&id, &sensitive(true)));
        assert_eq!(lab.get(version, &id, None).map(drop), Err(R::Sensitive));
    }
    // Whoever had the base has what comes of it: it was not always so.
    let id = of(vec![], vec![sensitive(true), extractable(false)])
        .1
        .unwrap();
    for attribute in [
        Attribute::AlwaysSensitive(false),
        Attribute::NeverExtractable(false),
        extractable(false),
    ] {
        assert!(lab.has(&id, &attribute), "{attribute:?}");
    }
    let made = vec![sensitive(true), extractable(false)];
    let base = made_with(&lab, 256, Usage::DERIVE_KEY, made).unwrap();
    let id = lab.derive(&with(&[&base], M::Hmac, Some(sha256()), b"data"));
    let id = id.unwrap();
    assert!(lab.has(&id, &Attribute::AlwaysSensitive(true)));
    assert!(lab.has(&id, &Attribute::NeverExtractable(true)));

    // In its key block too.
    for (of_the_base, asked, good) in [
        ("N", None, true),
        ("N", Some("E"), false),
        ("E", None, true),
        ("E", Some("N"), true),
        ("E", Some("S"), false),
        ("S", Some("S"), true),
    ] {
        let lab = self::lab();
        let own = vec![text("Exportability", of_the_base)];
        let base = of_payments(&lab, A::TripleDes, "E0", own);
        let kek = kek(&lab);
        let mut request = like_it(&base, A::TripleDes, EMV_SESSION_KEY, &[1; 8]);
        request
            .attributes
            .extend(asked.map(|asked| text("Exportability", asked)));
        let made = lab.derive(&request);
        assert_eq!(made.is_ok(), good, "{of_the_base} {asked:?}");
        if let (Ok(id), "N") = (&made, of_the_base) {
            assert!(lab.has(id, &text("Exportability", "N")));
            let left = lab.wrapped(id, wrapped_with(&kek)).map(drop);
            assert_eq!(left, Err(R::NotExtractable));
        }
    }

    // A backend that lets it leave is not believed.
    let lab = lab_with(FakePlugin::new().with_fault(Fault::FreesWhatIsDerived));
    let base = base_of(&lab, 7, stays());
    let id = lab.derive(&with(&[&base], M::Hmac, Some(sha256()), b"data"));
    assert!(lab.has(&id.unwrap(), &extractable(false)));
    let lab = lab_with(FakePlugin::new().with_fault(Fault::SaysAnotherDerivedKey));
    let base = base_of(&lab, 7, vec![]);
    let made = lab.derive(&with(&[&base], M::Hmac, Some(sha256()), b"data"));
    assert_eq!(made, Err(R::GeneralFailure));
    assert_eq!(lab.keys().len(), 1);
}

/// The client chooses the data, so it would choose some that tells it the key.
#[test]
fn data_that_would_tell_of_a_key_or_make_a_weak_one_is_refused() {
    let lab = lab();
    let base = base(&lab);
    let ecb = || Some(mode(BlockCipherMode::Ecb));
    let bad = Err(R::InvalidField);
    let encrypt = |parameters, data: &[u8], iv: Option<&[u8]>| {
        let mut request = with(&[&base], M::Encrypt, parameters, data);
        request.derivation_parameters.initialization_vector = iv.map(<[u8]>::to_vec);
        lab.derive(&request)
    };
    let blocks = |one, other| [[one; 16], [other; 16]].concat();
    // A block of zeros, of which check values are made; in CBC, one that is the IV.
    assert_eq!(encrypt(ecb(), &blocks(1, 0), None), bad);
    let cbc = || Some(mode(BlockCipherMode::Cbc));
    assert_eq!(encrypt(cbc(), &blocks(1, 2), Some(&[1; 16])), bad);
    // Two alike: two halves alike.
    assert_eq!(encrypt(ecb(), &blocks(1, 1), None), bad);
    // Not whole blocks, no IV, an IV where there is none, and one that is not a block.
    assert_eq!(encrypt(ecb(), &blocks(1, 2)[..31], None), bad);
    assert_eq!(encrypt(cbc(), &blocks(1, 2), None), bad);
    assert_eq!(encrypt(cbc(), &blocks(1, 2), Some(&[1; 8])), bad);
    assert_eq!(encrypt(ecb(), &blocks(1, 2), Some(&[1; 16])), bad);
    // In a mode of a stream the data would be in the key, bit for bit.
    let modes = [
        BlockCipherMode::Ctr,
        BlockCipherMode::Ofb,
        BlockCipherMode::Cfb,
        BlockCipherMode::Gcm,
    ];
    let bad_parameters = Err(R::BadCryptographicParameters);
    for stream in modes {
        let made = encrypt(Some(mode(stream)), &blocks(1, 2), Some(&[1; 16]));
        assert_eq!(made, bad_parameters, "{stream:?}");
    }
    let padded = mode(BlockCipherMode::Ecb).padding_method(PaddingMethod::Pkcs5);
    assert_eq!(encrypt(Some(padded), &blocks(1, 2), None), bad_parameters);
    assert_eq!(encrypt(None, &blocks(1, 2), None), bad_parameters);

    // The Digest of the base is its SHA-256, which anybody who sees it has.
    let digest = lab.attributes(V, &base);
    let digest = digest.iter().find_map(|one| match one {
        Attribute::Digest(digest) => digest.digest_value.clone(),
        _ => None,
    });
    let hash = with(&[&base], M::Hash, Some(sha256()), &[]);
    assert!(digest.is_some());
    assert_eq!(lab.derive(&hash), Err(R::PermissionDenied));
    // And the HMAC of nothing is a check value.
    let hmac = |data| with(&[&base], M::Hmac, Some(sha256()), data);
    assert_eq!(lab.derive(&hmac(&[])), bad);

    // Fewer bytes than nobody can try; and a byte more each time.
    for bits in [8, 64, 104] {
        let mut short = hmac(b"data");
        short.object_type = ObjectType::SecretData.into();
        short.attributes = secret(bits);
        assert_eq!(lab.derive(&short), bad, "{bits}");
    }
    let mut one = hmac(b"data");
    let other = made_with(&lab, 256, Usage::DERIVE_KEY, vec![]).unwrap();
    one.unique_identifiers = vec![Identifier::Id(other)];
    one.object_type = ObjectType::SecretData.into();
    one.attributes = secret(112);
    assert!(lab.derive(&one).is_ok());
    one.attributes = secret(113);
    assert_eq!(lab.derive(&one), bad);

    // A key that wraps could be derived again as one that opens what it wrapped.
    let mut wrapping = hmac(b"data");
    wrapping.attributes[2] = mask(wraps());
    assert_eq!(lab.derive(&wrapping), bad);
    let mut of_a_kek = hmac(b"data");
    of_a_kek.attributes.push(text("KeyUsage", "P0"));
    assert_eq!(lab.derive(&of_a_kek), Err(R::PermissionDenied));
    lab.settled();
}

#[test]
fn a_key_is_no_longer_than_what_its_method_gives() {
    let lab = lab();
    let data: Vec<u8> = (1..=16).collect();
    let bad = Err(R::InvalidField);
    let ask = |method, parameters, bits| {
        let base = made_with(&lab, 256, Usage::DERIVE_KEY, vec![]).unwrap();
        let data = if method == M::Hash { &[][..] } else { &data };
        let mut request = with(&[&base], method, parameters, data);
        request.object_type = ObjectType::SecretData.into();
        request.attributes = secret(bits);
        lab.derive(&request)
    };
    let ecb = || Some(mode(BlockCipherMode::Ecb));
    let sha384 = || Some(hashed(HashingAlgorithm::Sha384));
    for (method, parameters, most) in [
        (M::Encrypt, ecb(), 128),
        (M::Hash, sha384(), 384),
        (M::Hmac, sha384(), 384),
        (M::Hkdf, None, 8192),
        (M::Nist800_108C, None, 8192),
    ] {
        assert!(ask(method, parameters.clone(), most).is_ok(), "{method:?}");
        assert_eq!(ask(method, parameters, most + 8), bad, "{method:?}");
    }
    lab.settled();
}

#[test]
fn a_password_gives_a_key_after_enough_work() {
    let lab = lab();
    let own = password(&lab, SecretDataType::Password);
    let ask = |id: &str, salt: usize, count: i32, bits, hash| {
        let mut request = with(&[id], M::Pbkdf2, Some(hashed(hash)), &[]);
        request.derivation_parameters.salt = Some(vec![7; salt]);
        request.derivation_parameters.iteration_count = Some(count);
        request.object_type = ObjectType::SecretData.into();
        request.attributes = secret(bits);
        lab.derive(&request)
    };
    let sha256 = HashingAlgorithm::Sha256;
    assert!(ask(&own, 16, 1000, 512, sha256).is_ok());
    let bad = Err(R::InvalidField);
    for (salt, count, bits) in [
        (15, 1000, 256),
        (16, 999, 256),
        (16, 1_000_001, 256),
        (16, -1, 256),
        (16, 1000, 520),
    ] {
        assert_eq!(ask(&own, salt, count, bits, sha256), bad);
    }
    let sha1 = ask(&own, 16, 1000, 256, HashingAlgorithm::Sha1);
    assert_eq!(sha1, Err(R::UnsupportedCryptographicParameters));
    // Of what is no password, nor a secret.
    let seed = password(&lab, SecretDataType::Seed);
    for other in [&seed, &base(&lab)] {
        let refused = ask(other, 16, 1000, 256, sha256);
        assert_eq!(refused, Err(R::InvalidObjectType));
    }
    lab.settled();
}

#[test]
fn each_refusal_has_its_reason_and_makes_nothing() {
    let lab = lab();
    let base = base(&lab);
    let good = || with(&[&base], M::Hmac, Some(sha256()), b"data");
    let keys = lab.keys().len();
    type Change = fn(&mut DeriveKeyRequest);
    let changes: [(Change, R); 14] = [
        (
            |it| it.object_type = ObjectType::PrivateKey.into(),
            R::InvalidObjectType,
        ),
        (
            |it| it.derivation_method = M::AwsSignatureVersion4.into(),
            R::UnsupportedCryptographicParameters,
        ),
        (
            |it| it.derivation_method = of_ours(0x8000_00FF),
            R::UnsupportedCryptographicParameters,
        ),
        (|it| it.unique_identifiers.clear(), R::InvalidField),
        (
            |it| {
                it.unique_identifiers
                    .push(Identifier::Id("another".to_owned()))
            },
            R::InvalidField,
        ),
        (
            |it| it.unique_identifiers[0] = Identifier::Id("nothing".to_owned()),
            R::ObjectNotFound,
        ),
        (
            |it| it.derivation_parameters.salt = Some(vec![1; 16]),
            R::InvalidField,
        ),
        (
            |it| it.derivation_parameters.iteration_count = Some(1000),
            R::InvalidField,
        ),
        (
            |it| it.derivation_parameters.initialization_vector = Some(vec![1; 16]),
            R::InvalidField,
        ),
        (
            |it| {
                let data = it.derivation_parameters.derivation_data[0].clone();
                it.derivation_parameters.derivation_data.push(data);
            },
            R::InvalidField,
        ),
        (
            |it| it.derivation_parameters.cryptographic_parameters = None,
            R::BadCryptographicParameters,
        ),
        (
            |it| {
                it.derivation_parameters.cryptographic_parameters =
                    Some(hashed(HashingAlgorithm::Md5));
            },
            R::UnsupportedCryptographicParameters,
        ),
        // The length and the algorithm are always said of a key.
        (|it| drop(it.attributes.remove(1)), R::InvalidField),
        (
            |it| {
                let link = Link::new(LinkType::DerivationBaseObjectLink, "another");
                it.attributes.push(Attribute::Link(link));
            },
            R::InvalidField,
        ),
    ];
    for (at, (change, reason)) in changes.into_iter().enumerate() {
        let mut request = good();
        change(&mut request);
        for version in Version::ALL {
            // KMIP 3.0 has no attribute *Link*.
            let links = |one: &Attribute| matches!(one, Attribute::Link(_));
            if version == Version::V3_0 && request.attributes.iter().any(links) {
                continue;
            }
            let made = lab.derive_as("lab", version, &request);
            assert_eq!(made, Err(reason), "{at} in {version}");
        }
    }
    let mut named = good();
    named.object_type = ObjectType::SecretData.into();
    assert_eq!(lab.derive(&named), Err(R::InvalidAttribute));
    assert_eq!(lab.keys().len(), keys);
    // Another client's, and another tenant's.
    for client in ["other", NEIGHBOUR] {
        let made = lab.derive_as(client, V, &good());
        assert_eq!(made, Err(R::ObjectNotFound), "{client}");
    }

    // Only while it is Active, and no permission changes that.
    let revoke = |code| {
        let base = base_of(&lab, 8, vec![]);
        lab.revoke(V, &base, Some(code), None).unwrap();
        lab.derive(&with(&[&base], M::Hmac, Some(sha256()), b"data"))
    };
    let state = Err(R::WrongKeyLifecycleState);
    assert_eq!(revoke(RevocationReasonCode::CessationOfOperation), state);
    assert_eq!(revoke(RevocationReasonCode::KeyCompromise), state);
    let own = vec![mask(Usage::DERIVE_KEY)];
    let early = lab.register(V, &makings::aes(9), own).unwrap();
    let ask = |id: &str| lab.derive(&with(&[id], M::Hmac, Some(sha256()), b"data"));
    assert_eq!(ask(&early), state);
    lab.destroy(&early).unwrap();
    assert!(ask(&early).is_err());

    // Its Usage Limits are taken: a key each, or the bytes that are derived.
    let once = base_of(&lab, 7, vec![limits(1, UsageLimitsUnit::Object)]);
    assert!(ask(&once).is_ok());
    assert_eq!(ask(&once), Err(R::PermissionDenied));
    let bytes = base_of(&lab, 7, vec![limits(40, UsageLimitsUnit::Byte)]);
    assert!(ask(&bytes).is_ok());
    assert_eq!(ask(&bytes), Err(R::PermissionDenied));
    lab.settled();
}

#[test]
fn a_backend_without_it_does_not_offer_it_and_one_with_less_says_which() {
    let lab = Lab::declaring(|all| {
        all.supports.retain(|one| one.call != Call::DeriveKey);
    });
    assert!(!lab.core.list().contains(&Operation::DeriveKey));
    let request = with(&["any"], M::Hmac, Some(sha256()), b"data");
    assert_eq!(lab.derive(&request), Err(R::OperationNotSupported));

    let lab = Lab::declaring(|all| {
        all.keeps.clear();
        all.derives = vec![kmipkit_plugin::DeriveMethod::Hkdf];
    });
    let base = base(&lab);
    let ask = |method| lab.derive(&with(&[&base], method, Some(sha256()), b"data"));
    assert!(ask(M::Hkdf).is_ok());
    assert_eq!(ask(M::Hmac), Err(R::UnsupportedCryptographicParameters));
    lab.settled();

    // One whose counter mode has a CMAC alone: a client is told before the backend is asked.
    let lab = Lab::declaring(|all| {
        all.keeps.clear();
        let counter = kmipkit_plugin::DeriveMethod::Counter;
        all.derives_with = vec![(counter, kmipkit_plugin::PseudorandomFunction::Cmac)];
    });
    let base = self::base(&lab);
    let ask = |how| lab.derive(&with(&[&base], M::Nist800_108C, how, b"data"));
    assert!(ask(None).is_ok() && ask(Some(mode(BlockCipherMode::Cmac))).is_ok());
    assert_eq!(
        ask(Some(sha256())),
        Err(R::UnsupportedCryptographicParameters)
    );
    lab.settled();
}

/// A base of many cards: it goes on, with the first links alone, and each key says its base.
#[test]
fn a_base_derives_as_many_keys_as_it_is_asked_for() {
    let mut lab = lab();
    let base = base(&lab);
    let derived = |lab: &Lab, n: u32| {
        let request = with(&[&base], M::Hmac, Some(sha256()), &n.to_be_bytes());
        lab.derive(&request).unwrap()
    };
    let links = |lab: &Lab| {
        let said = lab.attributes(V, &base);
        let links = said.iter().filter_map(Attribute::as_link);
        let links = links.filter(|link| link.link_type == LinkType::DerivedKeyLink);
        links.count()
    };
    // One with no room for a link more is not refused for it.
    let room = lab.settings.most_attributes;
    lab.settings.most_attributes = lab.stored(&base).attributes.len();
    lab.restart();
    let first = derived(&lab, 120);
    assert_eq!(links(&lab), 0);
    lab.settings.most_attributes = room;
    lab.restart();
    let many: Vec<String> = (0..120).map(|n| derived(&lab, n)).collect();
    assert_eq!(links(&lab), 100);
    let link = Attribute::Link(Link::new(LinkType::DerivationBaseObjectLink, &base[..]));
    assert!(lab.has(&many[119], &link) && lab.has(&first, &link));
    // All of them are found by it, a page at a time.
    let mut found = Vec::new();
    for page in 0..3 {
        let mut request = locate_request(vec![link.clone()]);
        (request.maximum_items, request.offset_items) = (Some(50), Some(page * 50));
        found.extend(lab.locate_as("lab", V, &request).unwrap().0);
    }
    found.sort();
    let mut all = [many, vec![first]].concat();
    all.sort();
    assert_eq!(found, all);
    lab.settled();
}

/// The base is destroyed while its key is made: the new one is undone.
#[test]
fn a_base_that_goes_meanwhile_leaves_no_key() {
    let lab = lab();
    let base = base(&lab);
    let request = with(&[&base], M::Hmac, Some(sha256()), b"data");
    let stop = Stop::default();
    lab.cuts.next("derive_key", Cut::Stopped(stop.clone()));
    let told = std::thread::scope(|scope| {
        let derived = scope.spawn(|| lab.derive(&request));
        stop.wait();
        lab.revoke(V, &base, Some(RevocationReasonCode::KeyCompromise), None)
            .unwrap();
        lab.destroy(&base).unwrap();
        stop.go();
        derived.join().unwrap()
    });
    assert!(told.is_err());
    assert!(lab.keys().is_empty());
    lab.settled();
}

/// The key of an authority certifies, and is no base either.
#[test]
fn an_authority_does_not_agree_with_anybody() {
    let (mut lab, _) = lab::authority::certifying(lab(), false);
    let ((private, _), (_, public)) = (agrees(&lab), agrees(&lab));
    lab.settings.authorities[0].key = ObjectId(private.clone());
    lab.restart();
    let mut request = with(&[&private, &public], M::AsymmetricKey, None, &[]);
    request.object_type = ObjectType::SecretData.into();
    request.attributes = secret(256);
    assert_eq!(lab.derive(&request), Err(R::PermissionDenied));
    // A key that signs is no base, by its mask.
    let (signs, _) = pair_of(
        &lab,
        "lab",
        vec![Attribute::ActivationDate(COME)],
        vec![Attribute::ActivationDate(COME)],
    )
    .unwrap();
    assert_eq!(lab.one("lab", V, sign(&signs, V)).map(drop), Ok(()));
    request.unique_identifiers[0] = Identifier::Id(signs);
    assert_eq!(
        lab.derive(&request),
        Err(R::IncompatibleCryptographicUsageMask)
    );
}

/// What was derived from a key that left as its backend keeps it: neither comes out of it.
#[test]
fn a_base_that_went_round_derives_nothing_that_leaves() {
    let lab = lab();
    let stays = vec![Attribute::Extractable(false)];
    let base = made_with(&lab, 256, Usage::DERIVE_KEY, stays).unwrap();
    let mut how = wrapped_with("");
    how.wrapping_method = Enumerated::from_value(AS_KEPT);
    how.encryption_key_information = None;
    let kept = lab.wrapped(&base, how).unwrap();
    let own = vec![mask(Usage::DERIVE_KEY), Attribute::ActivationDate(COME)];
    let back = lab.register(V, &kept, own).unwrap();
    let mut request = with(&[&back], M::Hmac, Some(sha256()), b"data");
    let id = lab.derive(&request).unwrap();
    assert!(lab.has(&id, &Attribute::Extractable(false)));
    assert!(lab.has(&id, &Attribute::Sensitive(true)));
    request.attributes.push(Attribute::Extractable(true));
    assert_eq!(lab.derive(&request), Err(R::InvalidField));
}
