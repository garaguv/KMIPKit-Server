//! KMIP by the console: who asks, what is no message, and above all what may leave.
//!
//! The secrets are known to the test, and are looked for in the whole answer as they
//! are, in hexadecimal and in base64.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use kmipkit::Version;
use kmipkit::codec::json;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    Attribute as A, CryptographicDomainParameters, CryptographicParameters, Name, RevocationReason,
    UsageLimits,
};
use kmipkit::protocol::credential::{Credential, Ticket};
use kmipkit::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseMessage,
};
use kmipkit::protocol::objects::{
    Certificate, KeyBlock, ManagedObject, OpaqueObject, PasswordCredential, SecretData,
};
use kmipkit::protocol::operations::*;
use kmipkit::spec::{
    AdjustmentType, BlockCipherMode, CertificateType, CredentialType, CryptographicAlgorithm,
    CryptographicUsageMask as Mask, EndpointRole, HashingAlgorithm, InteropFunction, KeyFormatType,
    ObjectType, Operation, PaddingMethod, QueryFunction, RecommendedCurve, ResultReason,
    RevocationReasonCode, SecretDataType, Tag, TicketType, UsageLimitsUnit,
};
use kmipkit::ttlv::{Ttlv, Value as Item};
use kmipkit_server_core::core::Settings;
use kmipkit_server_core::door::testing::{Identity, cheap_hash};
use kmipkit_server_core::door::{
    self, Clients, Enrolment, Operations, PasswordHash, Refusal, WrittenPermissions,
};
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sha::sha256;
use serde_json::{Value, json};

use super::super::TABLE;
use super::super::testing::{Lab, fits};
use super::*;
use crate::console::tests::{self as console, Browser, CHANGES, LOOKS, Said, WRITTEN};

const V: Version = Version::V3_0;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];

/// The file is read again: the console asks for KMIP, and its clients may ask for all
/// there is. `secrets`: `console.kmip_secret_material`.
pub fn lets_in(console: &console::Lab, secrets: bool) {
    static HASH: OnceLock<PasswordHash> = OnceLock::new();
    let (mut clients, mut permissions) = (Clients::default(), WrittenPermissions::default());
    let enrol = |identity: &Identity| Enrolment::fingerprint(&identity.fingerprint()).unwrap();
    for (name, identity) in [("admin", &console.admin), ("looks", &console.looks)] {
        clients.enrol(name, enrol(identity));
        // The same one each time, or the sessions would end.
        let hash = HASH.get_or_init(|| cheap_hash(WRITTEN.password)).clone();
        clients.add_user(name, "ana", hash).unwrap();
        // What a client may ask of KMIP is of its `operations`, and not of this.
        clients.give_console(name, false);
        let all = Operation::ENTRIES.iter().map(|entry| entry.item);
        permissions.allow(name, all.collect());
    }
    clients.allow_made_users("admin", Vec::new());
    clients.allow_kmip_in_the_console();
    if secrets {
        clients.allow_secrets_in_the_console();
    }
    console.door.replace(clients, Box::new(permissions));
}

/// One that is right.
pub fn a_message() -> Value {
    let ping = item(V, Operation::Ping, &PingRequest::default());
    let message = RequestMessage::new(V, vec![ping]).encode().unwrap();
    serde_json::from_str(&json::encode(&message).unwrap()).unwrap()
}

fn lab() -> Lab {
    let lab = Lab::with(Settings {
        set_defaults: true,
        ..Settings::default()
    });
    lets_in(&lab.console, false);
    lab
}

fn posts(browser: &mut Browser, body: &str) -> Said {
    let said = browser.asks("POST", "/api/v1/kmip", &CHANGES, body);
    let said = said.expect("an answer");
    fits("POST", "/kmip", said.status, &said.json());
    said
}

/// A message, with the whole answer as it came and as KMIP reads it.
fn sends(browser: &mut Browser, message: &RequestMessage) -> (String, ResponseMessage) {
    let said = posts(browser, &json::encode(&message.encode().unwrap()).unwrap());
    let text = said.json().to_string();
    assert_eq!(said.status, 200, "{text}");
    let read = ResponseMessage::decode(&json::decode(&text).unwrap());
    (text, read.unwrap())
}

fn asks(
    browser: &mut Browser,
    version: Version,
    item: RequestBatchItem,
) -> (String, ResponseBatchItem) {
    let (text, mut answer) = sends(browser, &RequestMessage::new(version, vec![item]));
    assert_eq!(
        (answer.header.version, answer.batch_items.len()),
        (version, 1),
        "{text}"
    );
    (text, answer.batch_items.remove(0))
}

fn item(version: Version, operation: Operation, request: &impl Payload) -> RequestBatchItem {
    RequestBatchItem::new(operation, request.encode(version).unwrap())
}

fn id(id: &str) -> Identifier {
    Identifier::Id(id.to_owned())
}

/// Its *Result Reason*, or `None` if it went well.
fn reason(answer: &ResponseBatchItem) -> Option<ResultReason> {
    let reason = answer.result_reason.and_then(|reason| reason.known());
    assert_eq!(reason.is_none(), answer.is_success(), "{answer:?}");
    reason
}

/// The first identifier of an answer that went well.
fn made(answer: &ResponseBatchItem) -> String {
    assert_eq!(reason(answer), None, "{answer:?}");
    let mut fields = answer.payload.iter().flatten();
    let found = fields.find_map(|field| match &field.value {
        Item::TextString(id) | Item::Identifier(id) => Some(id.clone()),
        _ => None,
    });
    found.unwrap_or_else(|| panic!("no identifier: {answer:?}"))
}

// --- The secrets --------------------------------------------------------------

/// Bytes nobody else has.
fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    openssl::rand::rand_bytes(&mut bytes).unwrap();
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// Whether a text has these bytes, in any of their forms.
fn has(text: &str, secret: &[u8]) -> bool {
    assert!(secret.len() >= 16, "it would be found by chance");
    let plain = std::str::from_utf8(secret).is_ok_and(|secret| text.contains(secret));
    // Wherever it starts among the bytes that are written together.
    let base64 = (0..3).any(|skip| {
        let whole = &secret[skip..];
        let whole = &whole[..whole.len() / 3 * 3];
        text.contains(&openssl::base64::encode_block(whole))
    });
    plain || base64 || text.to_uppercase().contains(&hex(secret))
}

#[test]
fn a_secret_is_found_in_each_of_its_forms() {
    let secret = random::<32>();
    for (before, after) in [("", ""), ("a", "b"), ("ab", "")] {
        let all = [before.as_bytes(), &secret, after.as_bytes()].concat();
        assert!(has(&hex(&all), &secret));
        assert!(has(&hex(&all).to_lowercase(), &secret));
        assert!(has(&openssl::base64::encode_block(&all), &secret));
    }
    assert!(has("it is: a secret of a person", b"a secret of a person"));
    assert!(!has(&hex(&random::<32>()), &secret));
}

fn rsa() -> &'static PKey<Private> {
    static KEY: OnceLock<PKey<Private>> = OnceLock::new();
    KEY.get_or_init(|| PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
}

/// What is secret of an object, and the SHA-256 that tells of it.
fn secrets_of(object: &ManagedObject) -> Vec<Vec<u8>> {
    let bytes = match object {
        ManagedObject::OpaqueObject(object) => object.opaque_data_value.to_vec(),
        other => other.key_bytes().unwrap().to_vec(),
    };
    let digest = sha256(&bytes).to_vec();
    let secret = match object {
        ManagedObject::PrivateKey(_) => {
            let key = PKey::private_key_from_der(&bytes).unwrap();
            match (key.rsa(), key.ec_key()) {
                (Ok(key), _) => vec![key.d().to_vec(), key.p().unwrap().to_vec()],
                (_, Ok(key)) => vec![key.private_key().to_vec()],
                _ => panic!("a key of another kind"),
            }
        }
        _ => vec![bytes],
    };
    secret.into_iter().chain([digest]).collect()
}

fn aes(bytes: &[u8]) -> ManagedObject {
    let block = KeyBlock::raw(bytes.to_vec(), CryptographicAlgorithm::Aes, 256);
    ManagedObject::SymmetricKey(block)
}

fn of_rsa(format: KeyFormatType, der: Vec<u8>) -> KeyBlock {
    KeyBlock::new(format, der)
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .cryptographic_length(2048)
}

/// An object of each kind that is secret.
fn secret_objects() -> [ManagedObject; 4] {
    let password = KeyBlock::raw(random::<32>(), CryptographicAlgorithm::Aes, 256);
    let password = KeyBlock {
        cryptographic_algorithm: None,
        cryptographic_length: None,
        ..password
    };
    let private = rsa().rsa().unwrap().private_key_to_der().unwrap();
    [
        aes(&random::<32>()),
        ManagedObject::PrivateKey(of_rsa(KeyFormatType::Pkcs1, private)),
        ManagedObject::SecretData(SecretData::new(SecretDataType::Password, password)),
        ManagedObject::OpaqueObject(OpaqueObject {
            opaque_data_type: 0x8012_3456,
            opaque_data_value: random::<32>().into(),
        }),
    ]
}

fn certificate() -> Certificate {
    let made = door::testing::Authority::new("a test").issue("a certificate");
    let der = openssl::x509::X509::from_pem(&made.certificate_pem()).unwrap();
    Certificate::new(CertificateType::X509, der.to_der().unwrap())
}

fn public_objects() -> [ManagedObject; 2] {
    let public = rsa().public_key_to_der().unwrap();
    [
        ManagedObject::PublicKey(of_rsa(KeyFormatType::X509, public)),
        ManagedObject::Certificate(certificate()),
    ]
}

/// The mask an object of this type is used with.
fn uses(object: &ManagedObject) -> Vec<A> {
    let mask = match object.object_type() {
        ObjectType::SymmetricKey => Mask::ENCRYPT | Mask::DECRYPT,
        ObjectType::PrivateKey => Mask::SIGN | Mask::UNWRAP_KEY,
        ObjectType::PublicKey => Mask::VERIFY | Mask::WRAP_KEY,
        ObjectType::SecretData => Mask::DERIVE_KEY,
        _ => return Vec::new(),
    };
    vec![A::CryptographicUsageMask(mask)]
}

fn register(object: &ManagedObject, more: Vec<A>) -> RegisterRequest {
    let mut attributes = uses(object);
    attributes.extend(more);
    RegisterRequest {
        object_type: object.object_type().into(),
        attributes,
        object: object.clone(),
        protection_storage_masks: None,
    }
}

fn get(of: &str) -> GetRequest {
    GetRequest {
        unique_identifier: Some(id(of)),
        ..GetRequest::default()
    }
}

fn export(of: &str) -> ExportRequest {
    ExportRequest {
        unique_identifier: Some(id(of)),
        ..ExportRequest::default()
    }
}

/// Finds by these attributes.
fn locate(attributes: Vec<A>) -> LocateRequest {
    LocateRequest {
        maximum_items: None,
        offset_items: None,
        storage_status_mask: None,
        object_group_member: None,
        object_class_mask: None,
        attributes,
    }
}

const NOT_GIVEN: &str =
    "the console gives no secret that is not wrapped: console.kmip_secret_material";

// --- What leaves ---------------------------------------------------------------

#[test]
fn what_is_secret_leaves_only_with_the_setting_and_what_is_public_always() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let secret = secret_objects().map(|object| (object, true));
    let public = public_objects().map(|object| (object, false));
    for (object, is_secret) in secret.into_iter().chain(public) {
        let kind = object.object_type();
        let request = item(V, Operation::Register, &register(&object, vec![]));
        let (text, answer) = asks(&mut browser, V, request);
        let (of, secrets) = (made(&answer), secrets_of_any(&object, is_secret));
        assert!(!secrets.iter().any(|one| has(&text, one)), "{kind:?}");
        let digests = |browser: &mut Browser, version| {
            let request = GetAttributesRequest {
                unique_identifier: Some(id(&of)),
                attribute_references: Vec::new(),
            };
            let request = item(version, Operation::GetAttributes, &request);
            let (text, answer) = asks(browser, version, request);
            assert_eq!(reason(&answer), None);
            let request = GetAttributeListRequest {
                unique_identifier: Some(id(&of)),
            };
            let (list, _) = asks(
                browser,
                version,
                item(version, Operation::GetAttributeList, &request),
            );
            assert_eq!(list.contains("Digest"), text.contains("Digest"));
            text
        };
        for version in VERSIONS {
            for (operation, request) in [
                (Operation::Get, get(&of).encode(version)),
                (Operation::Export, export(&of).encode(version)),
            ] {
                let request = || RequestBatchItem::new(operation, request.clone().unwrap());
                lets_in(&lab.console, false);
                // Before the backend is asked: it is away, and the answer is the same.
                lab.plugin.set_away(is_secret);
                let (text, answer) = asks(&mut browser, version, request());
                lab.plugin.set_away(false);
                match is_secret {
                    true => {
                        assert_eq!(reason(&answer), Some(ResultReason::PermissionDenied));
                        assert_eq!(answer.result_message.as_deref(), Some(NOT_GIVEN));
                        assert!(!secrets.iter().any(|one| has(&text, one)), "{kind:?}");
                    }
                    false => assert_eq!(reason(&answer), None, "{kind:?}: {text}"),
                }
                let said = digests(&mut browser, version);
                assert!(!secrets.iter().any(|one| has(&said, one)), "{kind:?}");
                assert_eq!(said.contains("\"Digest\""), !is_secret, "{kind:?}");

                lets_in(&lab.console, true);
                // What was not given is Fresh still.
                if is_secret && operation == Operation::Get && version == VERSIONS[0] {
                    let said = digests(&mut browser, version);
                    let fresh = r#"{"tag":"Fresh","type":"Boolean","value":true}"#;
                    assert!(said.contains(fresh), "{kind:?}: {said}");
                }
                let (text, answer) = asks(&mut browser, version, request());
                assert_eq!(reason(&answer), None, "{kind:?}");
                let whole = object_in(&object);
                assert!(has(&text, &whole), "{kind:?}: {text}");
                assert!(digests(&mut browser, version).contains("\"Digest\""));
            }
        }
    }
}

/// The bytes of an object, as a *Get* writes them.
fn object_in(object: &ManagedObject) -> Vec<u8> {
    match object {
        ManagedObject::OpaqueObject(object) => object.opaque_data_value.to_vec(),
        ManagedObject::Certificate(certificate) => certificate.certificate_value.clone(),
        // What OpenSSL writes again of the same key.
        ManagedObject::PrivateKey(_) => rsa().rsa().unwrap().d().to_vec(),
        other => other.key_bytes().unwrap().to_vec(),
    }
}

fn secrets_of_any(object: &ManagedObject, is_secret: bool) -> Vec<Vec<u8>> {
    match is_secret {
        true => secrets_of(object),
        false => Vec::new(),
    }
}

/// The answers of every operation there is, each asked so that it does what it is for.
struct Every<'a> {
    browser: &'a mut Browser,
    answers: Vec<(Operation, String)>,
    /// The objects that were made and whose secret nobody was told.
    made: Vec<String>,
}

impl Every<'_> {
    /// What it answers, whether it went well or not.
    fn any(&mut self, operation: Operation, request: &impl Payload) -> ResponseBatchItem {
        let (text, answer) = asks(self.browser, V, item(V, operation, request));
        self.answers.push((operation, text));
        answer
    }

    fn good(&mut self, operation: Operation, request: &impl Payload) -> ResponseBatchItem {
        let answer = self.any(operation, request);
        assert_eq!(reason(&answer), None, "{operation:?}: {answer:?}");
        answer
    }

    fn key(&mut self, object: &ManagedObject, more: Vec<A>) -> String {
        let of = made(&self.good(Operation::Register, &register(object, more)));
        self.active(&of);
        of
    }

    fn active(&mut self, of: &str) {
        let request = ActivateRequest {
            unique_identifier: Some(id(of)),
        };
        self.good(Operation::Activate, &request);
    }

    /// Every operation, some more than once. `known`: a key of AES whose bytes the
    /// test has.
    fn all(&mut self, known: &ManagedObject, planted: CryptographicParameters) {
        let named = |of: &str| Some(id(of));
        let [_, private, password, opaque] = secret_objects();
        let [public, certificate] = public_objects();
        let of_aes = || {
            vec![
                A::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                A::CryptographicLength(256),
                A::CryptographicUsageMask(Mask::ENCRYPT | Mask::DECRYPT),
            ]
        };

        // The keys the server makes.
        let request = CreateRequest {
            object_type: ObjectType::SymmetricKey.into(),
            attributes: of_aes(),
            protection_storage_masks: None,
        };
        let of = made(&self.good(Operation::Create, &request));
        self.active(&of);
        let request = ReKeyRequest {
            unique_identifier: named(&of),
            ..ReKeyRequest::default()
        };
        let new = made(&self.good(Operation::ReKey, &request));
        self.made.extend([of, new]);
        let curve = CryptographicDomainParameters {
            recommended_curve: Some(RecommendedCurve::P256.into()),
            ..CryptographicDomainParameters::default()
        };
        let request = CreateKeyPairRequest {
            common_attributes: Some(vec![
                A::CryptographicAlgorithm(CryptographicAlgorithm::Ec.into()),
                A::CryptographicDomainParameters(curve),
            ]),
            private_key_attributes: Some(vec![A::CryptographicUsageMask(Mask::SIGN)]),
            public_key_attributes: Some(vec![A::CryptographicUsageMask(Mask::VERIFY)]),
            ..CreateKeyPairRequest::default()
        };
        let of = made(&self.good(Operation::CreateKeyPair, &request));
        self.active(&of);
        let request = ReKeyKeyPairRequest {
            private_key_unique_identifier: named(&of),
            ..ReKeyKeyPairRequest::default()
        };
        let new = made(&self.good(Operation::ReKeyKeyPair, &request));
        self.made.extend([of, new]);

        // Those that are brought.
        let of = self.key(known, vec![A::Name(Name::new("known"))]);
        let private = self.key(&private, vec![]);
        let public = self.key(&public, vec![]);
        for object in [&password, &opaque, &certificate] {
            self.good(Operation::Register, &register(object, vec![]));
        }
        let request = ImportRequest {
            unique_identifier: id("brought"),
            object_type: ObjectType::SymmetricKey.into(),
            replace_existing: None,
            key_wrap_type: None,
            attributes: uses(known),
            object: known.clone(),
        };
        self.good(Operation::Import, &request);

        // What tells of them.
        for of in [&of, &private, &public] {
            let answers = [
                self.any(Operation::Get, &get(of)),
                self.any(Operation::Export, &export(of)),
            ];
            let given = (of == &public)
                .then_some(())
                .ok_or(ResultReason::PermissionDenied);
            for answer in answers {
                assert_eq!(reason(&answer), given.err(), "{answer:?}");
            }
        }
        self.good(
            Operation::Locate,
            &locate(vec![A::Name(Name::new("known"))]),
        );
        let request = CheckRequest {
            unique_identifier: named(&of),
            usage_limits_count: None,
            cryptographic_usage_mask: Some(Mask::ENCRYPT),
            lease_time: None,
        };
        self.good(Operation::Check, &request);

        // The attributes.
        let request = AddAttributeRequest {
            unique_identifier: named(&of),
            new_attribute: A::CryptographicParameters(planted.clone()),
        };
        self.good(Operation::AddAttribute, &request);
        let comment = |text: &str| A::Comment(text.to_owned());
        for (operation, text) in [
            (Operation::SetAttribute, "one"),
            (Operation::ModifyAttribute, "two"),
        ] {
            match operation {
                Operation::SetAttribute => self.good(
                    operation,
                    &SetAttributeRequest {
                        unique_identifier: named(&of),
                        new_attribute: comment(text),
                    },
                ),
                _ => self.good(
                    operation,
                    &ModifyAttributeRequest {
                        unique_identifier: named(&of),
                        current_attribute: None,
                        new_attribute: comment(text),
                    },
                ),
            };
        }
        let request = SetAttributeRequest {
            unique_identifier: named(&of),
            new_attribute: A::ProtectionPeriod(60),
        };
        self.good(Operation::SetAttribute, &request);
        let request = AdjustAttributeRequest {
            unique_identifier: named(&of),
            attribute_reference: Tag::ProtectionPeriod.into(),
            adjustment_type: AdjustmentType::Increment.into(),
            adjustment_value: None,
        };
        self.good(Operation::AdjustAttribute, &request);
        let request = GetAttributesRequest {
            unique_identifier: named(&of),
            attribute_references: Vec::new(),
        };
        self.good(Operation::GetAttributes, &request);
        let request = GetAttributeListRequest {
            unique_identifier: named(&of),
        };
        self.good(Operation::GetAttributeList, &request);
        let request = DeleteAttributeRequest {
            unique_identifier: named(&of),
            current_attribute: None,
            attribute_reference: Some(Tag::Comment.into()),
        };
        self.good(Operation::DeleteAttribute, &request);

        // The uses of a key.
        let data = b"a text that somebody encrypts";
        let gcm = CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
            ..CryptographicParameters::default()
        };
        let request = EncryptRequest {
            unique_identifier: named(&of),
            cryptographic_parameters: Some(gcm.clone()),
            data: Some(data.to_vec().into()),
            ..EncryptRequest::default()
        };
        let encrypted = self.good(Operation::Encrypt, &request);
        let encrypted = EncryptResponse::decode(&encrypted.payload.unwrap(), V).unwrap();
        let request = DecryptRequest {
            unique_identifier: named(&of),
            cryptographic_parameters: Some(gcm),
            data: encrypted.data.map(|data| data.to_vec().into()),
            iv_counter_nonce: encrypted.iv_counter_nonce,
            authenticated_encryption_tag: encrypted.authenticated_encryption_tag,
            ..DecryptRequest::default()
        };
        self.good(Operation::Decrypt, &request);
        // What it answers is data, and is given.
        assert!(has(&self.answers.last().unwrap().1, data));
        let sha256 = CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
            ..CryptographicParameters::default()
        };
        let pkcs1 = CryptographicParameters {
            padding_method: Some(PaddingMethod::Pkcs1V1_5.into()),
            ..sha256.clone()
        };
        let request = SignRequest {
            unique_identifier: named(&private),
            cryptographic_parameters: Some(pkcs1.clone()),
            data: Some(data.to_vec().into()),
            ..SignRequest::default()
        };
        let signed = self.good(Operation::Sign, &request).payload.unwrap();
        let request = SignatureVerifyRequest {
            unique_identifier: named(&public),
            cryptographic_parameters: Some(pkcs1.clone()),
            data: Some(data.to_vec().into()),
            signature_data: SignResponse::decode(&signed, V).unwrap().signature_data,
            ..SignatureVerifyRequest::default()
        };
        self.good(Operation::SignatureVerify, &request);
        let request = RegisterRequest {
            attributes: vec![A::CryptographicUsageMask(
                Mask::MAC_GENERATE | Mask::MAC_VERIFY,
            )],
            ..register(&aes(&random::<32>()), vec![])
        };
        let hmac = made(&self.good(Operation::Register, &request));
        self.active(&hmac);
        let with = CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
        let request = MacRequest {
            unique_identifier: named(&hmac),
            cryptographic_parameters: Some(with.clone()),
            data: Some(data.to_vec().into()),
            ..MacRequest::default()
        };
        let mac = self.good(Operation::Mac, &request).payload.unwrap();
        let request = MacVerifyRequest {
            unique_identifier: named(&hmac),
            cryptographic_parameters: Some(with),
            data: Some(data.to_vec().into()),
            mac_data: MacResponse::decode(&mac, V).unwrap().mac_data,
            ..MacVerifyRequest::default()
        };
        self.good(Operation::MacVerify, &request);
        self.made.push(hmac.clone());

        // A secret that two share: the data leaves, and the secret is an object.
        let request = EncapsulateRequest {
            unique_identifier: id(&public),
            cryptographic_parameters: None,
            attributes: None,
        };
        let answer = self.good(Operation::Encapsulate, &request);
        self.made.push(made(&answer));
        let shared = EncapsulateResponse::decode(&answer.payload.unwrap(), V).unwrap();
        let request = DecapsulateRequest {
            unique_identifier: id(&private),
            cryptographic_parameters: None,
            data: shared.data.to_vec().into(),
            attributes: None,
        };
        let answer = self.good(Operation::Decapsulate, &request);
        self.made.push(made(&answer));

        // Those of no key.
        let request = HashRequest {
            cryptographic_parameters: sha256,
            data: Some(data.to_vec().into()),
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        };
        self.good(Operation::Hash, &request);
        self.good(
            Operation::RngRetrieve,
            &RngRetrieveRequest { data_length: 32 },
        );
        let request = RngSeedRequest {
            data: random::<16>().into(),
        };
        self.good(Operation::RngSeed, &request);
        self.good(
            Operation::DiscoverVersions,
            &DiscoverVersionsRequest::default(),
        );
        self.good(Operation::Ping, &PingRequest::default());
        self.good(Operation::GetConstraints, &GetConstraintsRequest::default());
        let request = LogRequest {
            log_message: "said by a test".to_owned(),
        };
        self.good(Operation::Log, &request);
        let request = InteropRequest {
            interop_function: InteropFunction::Begin.into(),
            interop_identifier: "a test".to_owned(),
        };
        self.good(Operation::Interop, &request);
        // What is planted is told by the *Query* that follows, and not what it has.
        let mut defaults = of_aes();
        defaults.push(A::CryptographicParameters(planted));
        let request = SetDefaultsRequest {
            defaults_information: Some(DefaultsInformation {
                object_defaults: vec![ObjectDefaults {
                    object_type: Some(ObjectType::SymmetricKey.into()),
                    object_types: None,
                    attributes: defaults,
                    object_groups: None,
                }],
            }),
        };
        self.good(Operation::SetDefaults, &request);
        let all = QueryFunction::ENTRIES.iter().map(|entry| entry.item.into());
        let request = QueryRequest {
            query_functions: all.collect(),
            ..QueryRequest::default()
        };
        self.good(Operation::Query, &request);

        // The users.
        let request = CreateCredentialRequest {
            credential_type: CredentialType::Password.into(),
            attributes: Vec::new(),
            credential: ManagedObject::PasswordCredential(PasswordCredential {
                password: Some(USERS.to_owned().into()),
                password_salt: None,
                password_salt_algorithm: None,
                salted_password: None,
                iteration_count: None,
            }),
        };
        let credential = made(&self.good(Operation::CreateCredential, &request));
        let request = CreateGroupRequest {
            attributes: vec![A::Name(Name::new("makers"))],
        };
        let group = made(&self.good(Operation::CreateGroup, &request));
        let request = CreateUserRequest {
            attributes: vec![
                A::Name(Name::new("bo")),
                A::CredentialLink(Identifier::Reference(credential.clone())),
                A::GroupLink(Identifier::Reference(group)),
            ],
        };
        self.good(Operation::CreateUser, &request);
        for (operation, request) in [
            (Operation::Get, get(&credential).encode(V)),
            (Operation::Export, export(&credential).encode(V)),
        ] {
            let request = RequestBatchItem::new(operation, request.unwrap());
            let (text, answer) = asks(self.browser, V, request);
            assert!(reason(&answer).is_some(), "{text}");
            self.answers.push((operation, text));
        }
        // One of nobody: a ticket is given by no answer of the console.
        let request = LogoutRequest {
            ticket: Ticket {
                ticket_type: TicketType::Login.into(),
                ticket_value: random::<32>().into(),
            },
        };
        assert!(reason(&self.any(Operation::Logout, &request)).is_some());

        // What is left of a key.
        let limits = A::UsageLimits(UsageLimits {
            total: 10,
            count: None,
            unit: UsageLimitsUnit::Byte.into(),
        });
        let counted = self.key(&aes(&random::<32>()), vec![limits]);
        let request = GetUsageAllocationRequest {
            unique_identifier: named(&counted),
            usage_limits_count: 1,
        };
        self.good(Operation::GetUsageAllocation, &request);
        let request = DeactivateRequest {
            unique_identifier: id(&counted),
            deactivation_reason: None,
            deactivation_date: None,
        };
        self.good(Operation::Deactivate, &request);
        let request = RevokeRequest {
            unique_identifier: named(&hmac),
            revocation_reason: Some(RevocationReason {
                code: RevocationReasonCode::KeyCompromise.into(),
                message: None,
            }),
            compromise_occurrence_date: Some(1),
        };
        self.good(Operation::Revoke, &request);
        let request = DestroyRequest {
            unique_identifier: named(&counted),
        };
        self.good(Operation::Destroy, &request);
        let answer = self.any(Operation::Export, &export(&counted));
        assert_eq!(reason(&answer), Some(ResultReason::PermissionDenied));
        let request = ObliterateRequest {
            unique_identifier: id(&counted),
        };
        self.good(Operation::Obliterate, &request);
    }
}

/// The password of a user that is made by KMIP.
const USERS: &str = "a password that nobody else has either";

#[test]
fn no_operation_gives_a_secret_without_the_setting() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let (known, input, number) = (aes(&random::<32>()), random::<32>(), random::<32>());
    let planted = CryptographicParameters {
        input_key_material: Some(input.into()),
        random: Some(number.into()),
        ..CryptographicParameters::default()
    };
    let mut every = Every {
        browser: &mut browser,
        answers: Vec::new(),
        made: Vec::new(),
    };
    every.all(&known, planted);
    let (answers, made) = (every.answers, every.made);

    // Every one that the client may ask for was, and they are those of the contract:
    // it has an example of each.
    let said = browser.asks("GET", "/api/v1/kmip", &LOOKS, "").unwrap();
    let may = said.json()["operations"].clone();
    let may: BTreeSet<_> = may.as_array().unwrap().iter().map(name).collect();
    let asked: BTreeSet<_> = answers
        .iter()
        .map(|(one, _)| one.wire_name().to_owned())
        .collect();
    assert_eq!(asked, may);
    let examples = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../console/api/examples/kmip"
    );
    let examples = std::fs::read_dir(examples).unwrap().map(|file| {
        let name = file.unwrap().file_name().into_string().unwrap();
        name.strip_suffix(".json").unwrap().to_owned()
    });
    let mut examples: BTreeSet<_> = examples
        .filter(|name| !name.starts_with("refused"))
        .collect();
    // The first is that of the call itself (`v1/kmip.POST.json`), and a setting adds the
    // other.
    examples.extend(["Create", "SetDefaults"].map(str::to_owned));
    assert_eq!(asked, examples);

    // Those that the server made, which with the setting it gives.
    let mut secrets = secrets_of(&known);
    secrets.extend([input.to_vec(), number.to_vec(), USERS.as_bytes().to_vec()]);
    secrets.extend(secrets_of(&secret_objects()[1]));
    lets_in(&lab.console, true);
    for of in &made {
        let (text, answer) = asks(&mut browser, V, item(V, Operation::Get, &get(of)));
        assert_eq!(reason(&answer), None, "{text}");
        let object = GetResponse::decode(&answer.payload.unwrap(), V)
            .unwrap()
            .object;
        // The key on a curve comes as numbers.
        let object = match object {
            ManagedObject::PrivateKey(_) => {
                let request = GetRequest {
                    key_format_type: Some(KeyFormatType::Pkcs8.into()),
                    ..get(of)
                };
                let (_, answer) = asks(&mut browser, V, item(V, Operation::Get, &request));
                GetResponse::decode(&answer.payload.unwrap(), V)
                    .unwrap()
                    .object
            }
            object => object,
        };
        let its = secrets_of(&object);
        secrets.extend(its);
    }
    assert!(secrets.len() > 20, "{}", secrets.len());
    for (operation, text) in &answers {
        for secret in &secrets {
            assert!(!has(text, secret), "{operation:?}: {text}");
        }
    }

    // With it, what was planted among the attributes is told too.
    let request = GetAttributesRequest {
        unique_identifier: None,
        attribute_references: Vec::new(),
    };
    let known = locate(vec![A::Name(Name::new("known"))]);
    let (text, _) = asks(&mut browser, V, item(V, Operation::Locate, &known));
    let answer = ResponseMessage::decode(&json::decode(&text).unwrap()).unwrap();
    let located = LocateResponse::decode(answer.batch_items[0].payload.as_ref().unwrap(), V);
    let request = GetAttributesRequest {
        unique_identifier: located.unwrap().unique_identifiers.pop(),
        ..request
    };
    let (text, _) = asks(&mut browser, V, item(V, Operation::GetAttributes, &request));
    assert!(has(&text, &input) && has(&text, &number), "{text}");
}

fn name(name: &Value) -> String {
    name.as_str().unwrap().to_owned()
}

#[test]
fn a_guess_of_a_secret_is_not_confirmed_by_a_search() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let secret = random::<32>();
    let request = item(V, Operation::Register, &register(&aes(&secret), vec![]));
    let of = made(&asks(&mut browser, V, request).1);
    for version in VERSIONS {
        lets_in(&lab.console, true);
        let request = GetAttributesRequest {
            unique_identifier: Some(id(&of)),
            attribute_references: vec![Tag::Digest.into()],
        };
        let request = item(version, Operation::GetAttributes, &request);
        let (_, answer) = asks(&mut browser, version, request);
        let said = GetAttributesResponse::decode(&answer.payload.unwrap(), version).unwrap();
        let digest = said.attributes;
        assert!(matches!(digest[0], A::Digest(_)), "{digest:?}");
        let by_it = || item(version, Operation::Locate, &locate(vec![digest[0].clone()]));
        assert_eq!(made(&asks(&mut browser, version, by_it()).1), of);
        lets_in(&lab.console, false);
        let (text, answer) = asks(&mut browser, version, by_it());
        assert_eq!(
            reason(&answer),
            Some(ResultReason::PermissionDenied),
            "{text}"
        );
        assert!(!text.contains(&of));
    }

    // What a client left written of one in its Cryptographic Parameters.
    let empty = CryptographicParameters::default;
    let ways = [
        (
            true,
            CryptographicParameters {
                input_key_material: Some(random::<32>().into()),
                ..empty()
            },
        ),
        (
            true,
            CryptographicParameters {
                random: Some(random::<32>().into()),
                ..empty()
            },
        ),
        (
            false,
            CryptographicParameters {
                salt_length: Some(7),
                ..empty()
            },
        ),
    ];
    for (tells, way) in ways {
        let way = A::CryptographicParameters(way);
        let request = register(&aes(&random::<32>()), vec![way.clone()]);
        let of = made(&asks(&mut browser, V, item(V, Operation::Register, &request)).1);
        let by_it = || item(V, Operation::Locate, &locate(vec![way.clone()]));
        lets_in(&lab.console, true);
        assert_eq!(made(&asks(&mut browser, V, by_it()).1), of);
        lets_in(&lab.console, false);
        let (text, answer) = asks(&mut browser, V, by_it());
        let refused = tells.then_some(ResultReason::PermissionDenied);
        assert_eq!(reason(&answer), refused, "{text}");
        assert_eq!(text.contains(&of), !tells);
    }
}

/// The core with its first look gone: what it answers to a *Get*, whoever asks and
/// whatever for.
struct Leaks(Vec<Ttlv>);

impl Operations for Leaks {
    fn list(&self) -> &[Operation] {
        &[Operation::Get, Operation::GetAttributes]
    }

    fn perform(&self, _: &mut door::Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        Ok(self.0.clone())
    }
}

#[test]
fn the_whole_answer_is_looked_at_again_before_it_is_written() {
    let lab = Lab::new();
    let secret = random::<32>();
    let given = GetResponse {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifier: id("a"),
        object: aes(&secret),
        raw_ttlv: Raw::default(),
        raw_json: Raw::default(),
        raw_xml: Raw::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
        message_extensions: Vec::new(),
    };
    let ticket = Ttlv::structure(
        Tag::Ticket,
        vec![Ttlv::new(
            Tag::TicketValue,
            Item::ByteString(secret.to_vec()),
        )],
    );
    for (leaks, with_the_setting) in [(given.encode(V).unwrap(), true), (vec![ticket], false)] {
        let calls = (TABLE, std::sync::Arc::clone(&lab.server));
        let console = console::Lab::on(&[], |_| {}, |_| {}, Box::new(Leaks(leaks)), calls);
        for secrets in [false, true] {
            lets_in(&console, secrets);
            let mut browser = console.signed_in(&console.admin);
            // Whatever the operation is: it is not asked which.
            for operation in [Operation::Get, Operation::GetAttributes] {
                let message =
                    RequestMessage::new(V, vec![RequestBatchItem::new(operation, vec![])]);
                let (text, answer) = sends(&mut browser, &message);
                let leaves = secrets && with_the_setting;
                assert_eq!(has(&text, &secret), leaves, "{text}");
                let expected = (!leaves).then_some(ResultReason::GeneralFailure);
                assert_eq!(reason(&answer.batch_items[0]), expected);
            }
        }
    }
}

// --- Who asks ------------------------------------------------------------------

#[test]
fn it_is_asked_as_who_signed_in_and_an_object_of_another_client_is_not_there() {
    let lab = lab();
    let mut admin = lab.console.signed_in(&lab.console.admin);
    let mut looks = lab.console.signed_in(&lab.console.looks);
    let [key, public] = [aes(&random::<32>()), public_objects()[0].clone()];
    for object in [key, public] {
        let request = item(V, Operation::Register, &register(&object, vec![]));
        let of = made(&asks(&mut admin, V, request).1);
        for secrets in [false, true] {
            lets_in(&lab.console, secrets);
            for version in VERSIONS {
                // Those of the other client are answered as what nobody has.
                let both = [of.as_str(), "nobody's"].map(|of| {
                    let attributes = GetAttributesRequest {
                        unique_identifier: Some(id(of)),
                        attribute_references: Vec::new(),
                    };
                    let destroy = DestroyRequest {
                        unique_identifier: Some(id(of)),
                    };
                    let requests = [
                        item(version, Operation::Get, &get(of)),
                        item(version, Operation::Export, &export(of)),
                        item(version, Operation::GetAttributes, &attributes),
                        item(version, Operation::Destroy, &destroy),
                    ];
                    let answers = requests.map(|request| {
                        let (_, answer) = asks(&mut looks, version, request);
                        (reason(&answer), answer.result_message)
                    });
                    answers.to_vec()
                });
                assert_eq!(both[0][0].0, Some(ResultReason::ObjectNotFound));
                assert_eq!(both[0], both[1]);
            }
        }
    }

    // Its lines are those of any request, with who asked, and none of the call.
    let lines = "SELECT client, user_name, door, operation, outcome FROM audit \
                 WHERE operation NOT LIKE 'console: sign%' AND outcome IS NOT NULL \
                 ORDER BY seq";
    let lines = lab
        .catalogue
        .look(|client| client.query(lines, &[]))
        .unwrap();
    let line =
        |row: usize| -> Vec<Option<String>> { (0..5).map(|at| lines[row].get(at)).collect() };
    let said = |of: [&str; 5]| of.map(|text| Some(text.to_owned())).to_vec();
    let register = ["admin", "ana", "console json", "Register", "success"];
    assert_eq!(line(0), said(register));
    let refused = [
        "looks",
        "ana",
        "console json",
        "Get",
        "failed: ObjectNotFound",
    ];
    assert_eq!(line(1), said(refused));
    let of_the_call = |row: usize| line(row)[3].as_deref().unwrap().starts_with("console: ");
    assert!(!(0..lines.len()).any(of_the_call));
}

/// The page shows what every tenant has, and KMIP in it is of that of the client.
#[test]
fn an_object_of_another_tenant_is_not_there_for_kmip() {
    use super::super::objects::tests::{plant, plant_in};

    let lab = lab();
    kmipkit_server_core::core::tenants::add_tenant(&*lab.store, "acme").unwrap();
    // The owner is called as who asks: what keeps them apart is the tenant alone.
    plant_in(&lab, "acme", "theirs", "admin", &[]);
    assert_eq!(lab.looks("/objects/theirs?tenant=acme")["owner"], "admin");
    let mut browser = lab.console.signed_in(&lab.console.admin);
    for secrets in [false, true] {
        lets_in(&lab.console, secrets);
        for version in VERSIONS {
            let both = ["theirs", "nobody's"].map(|of| {
                let attributes = GetAttributesRequest {
                    unique_identifier: Some(id(of)),
                    attribute_references: Vec::new(),
                };
                let destroy = DestroyRequest {
                    unique_identifier: Some(id(of)),
                };
                let by_id = locate(vec![A::UniqueIdentifier(id(of))]);
                let requests = [
                    item(version, Operation::Get, &get(of)),
                    item(version, Operation::Export, &export(of)),
                    item(version, Operation::GetAttributes, &attributes),
                    item(version, Operation::Destroy, &destroy),
                    item(version, Operation::Locate, &by_id),
                ];
                requests.map(|request| asks(&mut browser, version, request).1)
            });
            assert_eq!(both[0], both[1]);
            assert_eq!(reason(&both[0][0]), Some(ResultReason::ObjectNotFound));
        }
    }
    // One of its own with that identifier is the one it has, and the other stays.
    plant(&lab, "theirs", "admin", &[]);
    let destroy = DestroyRequest {
        unique_identifier: Some(id("theirs")),
    };
    let (_, answer) = asks(&mut browser, V, item(V, Operation::Destroy, &destroy));
    assert_eq!(reason(&answer), None, "{answer:?}");
    let state = |query: &str| lab.looks(&format!("/objects/theirs{query}"))["state"].clone();
    assert_eq!(
        (state(""), state("?tenant=acme")),
        (json!("Destroyed"), json!("PreActive"))
    );
}

#[test]
fn a_message_that_says_who_asks_is_refused_whole_and_no_ticket_is_given() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let ping = || item(V, Operation::Ping, &PingRequest::default());
    let password = Credential::UsernameAndPassword {
        username: "ana".to_owned(),
        password: Some(WRITTEN.password.into()),
    };
    let ticket = Credential::Ticket(Ticket {
        ticket_type: TicketType::Login.into(),
        ticket_value: random::<32>().into(),
    });
    for credential in [password, ticket] {
        let mut message = RequestMessage::new(V, vec![ping(), ping()]);
        message.header.credentials = vec![credential];
        let (text, answer) = sends(&mut browser, &message);
        let reasons: Vec<_> = answer.batch_items.iter().map(reason).collect();
        assert_eq!(
            reasons,
            [Some(ResultReason::AuthenticationNotSuccessful); 2]
        );
        assert!(!has(&text, WRITTEN.password.as_bytes()));
    }
    for secrets in [false, true] {
        lets_in(&lab.console, secrets);
        for version in VERSIONS {
            let login = item(version, Operation::Login, &LoginRequest::default());
            let (text, answer) = asks(&mut browser, version, login);
            assert_eq!(reason(&answer), Some(ResultReason::PermissionDenied));
            assert!(!text.contains("Ticket"), "{text}");
        }
        let role = SetEndpointRoleRequest {
            endpoint_role: EndpointRole::Server.into(),
        };
        let role = item(V, Operation::SetEndpointRole, &role);
        let (_, answer) = asks(&mut browser, V, role);
        assert_eq!(reason(&answer), Some(ResultReason::OperationNotSupported));
    }
    let tickets = lab
        .catalogue
        .look(|client| client.query("SELECT 1 FROM tickets", &[]));
    assert_eq!(tickets.unwrap().len(), 0);
}

// --- What is told, and what is no message ------------------------------------------

#[test]
fn what_whoever_signed_in_may_ask_is_told() {
    let lab = Lab::new();
    let looks = |browser: &mut Browser| {
        let said = browser.asks("GET", "/api/v1/kmip", &LOOKS, "").unwrap();
        fits("GET", "/kmip", said.status, &said.json());
        said
    };
    let mut browser = lab.console.signed_in(&lab.console.admin);
    assert_eq!(looks(&mut browser).code(), "kmip_off");
    lets_in(&lab.console, false);
    let mut browser = lab.console.signed_in(&lab.console.admin);
    // With the catalogue away too: it says nothing of an object.
    lab.store.away(true);
    let said = looks(&mut browser).json();
    lab.store.away(false);
    assert_eq!(
        (&said["client"], &said["secret_material"]),
        (&json!("admin"), &json!(false))
    );
    assert_eq!(said["defaults_are_set"], false);
    let limits = json!({
        "request_bytes": 1 << 20,
        "response_bytes": 16 << 20,
        "items_of_a_search": 1000,
        "attributes_of_a_search": 64,
        "rsa_bits": 4096,
        "random_bytes": 65536,
    });
    assert_eq!(said["limits"], limits);
    let operations: Vec<_> = said["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(name)
        .collect();
    assert_eq!(operations[..3], ["Create", "CreateKeyPair", "Register"]);
    assert_eq!(operations.len(), 44);
    // What does nothing here, what a setting turns on, and what no server has.
    for not in ["Login", "SetEndpointRole", "SetDefaults", "DeriveKey"] {
        assert!(!operations.iter().any(|one| one == not), "{not}");
    }

    lets_in(&lab.console, true);
    assert_eq!(looks(&mut browser).json()["secret_material"], true);
    // One that may not have users made by KMIP is not told of what makes them.
    let mut other = lab.console.signed_in(&lab.console.looks);
    let said = looks(&mut other).json();
    assert_eq!(
        (
            &said["client"],
            said["operations"].as_array().unwrap().len()
        ),
        (&json!("looks"), 41)
    );
}

#[test]
fn a_client_may_ask_for_its_operations_and_no_more() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let mut permissions = WrittenPermissions::default();
    permissions.allow("admin", vec![Operation::Ping, Operation::DeriveKey]);
    let clients = {
        let mut clients = Clients::default();
        let print = lab.console.admin.fingerprint();
        clients.enrol("admin", Enrolment::fingerprint(&print).unwrap());
        clients
            .add_user("admin", "ana", cheap_hash(WRITTEN.password))
            .unwrap();
        clients.give_console("admin", true);
        clients.allow_kmip_in_the_console();
        clients
    };
    lab.console.door.replace(clients, Box::new(permissions));
    // Its password is written again: it signs in again.
    let said = browser.asks("POST", "/api/v1/kmip", &CHANGES, "{}");
    assert_eq!(said.unwrap().code(), "not_signed_in");
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let said = browser.asks("GET", "/api/v1/kmip", &LOOKS, "").unwrap();
    assert_eq!(said.json()["operations"], json!(["Ping"]));
    let ping = item(V, Operation::Ping, &PingRequest::default());
    assert_eq!(reason(&asks(&mut browser, V, ping).1), None);
    let (_, answer) = asks(&mut browser, V, item(V, Operation::Get, &get("any")));
    assert_eq!(
        answer.result_message.as_deref(),
        Some("this client may not ask for Get")
    );
}

/// The outcomes of the lines of the call itself.
fn lines_of_the_call(lab: &Lab) -> Vec<String> {
    let lines = "SELECT outcome FROM audit WHERE operation = 'console: sendKmip' ORDER BY seq";
    let lines = lab
        .catalogue
        .look(|client| client.query(lines, &[]))
        .unwrap();
    lines.iter().map(|line| line.get(0)).collect()
}

#[test]
fn what_is_not_a_message_is_a_problem_that_quotes_nothing_and_leaves_its_line() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let secret = "a-secret-somebody-wrote";
    let deep = |levels: usize| {
        let (open, close) = (r#"{"tag":"Attributes","value":["#, "]}");
        format!("{}{}", open.repeat(levels), close.repeat(levels))
    };
    let quoted = [
        format!(r#"{{"tag":"{secret}","value":[]}}"#),
        format!(r#"{{"tag":"RequestMessage","{secret}":1}}"#),
        format!(r#"{{"tag":"KeyMaterial","type":"ByteString","value":"{secret}"}}"#),
        format!(r#"{{"tag":"RequestMessage","value":[{{"tag":"BatchItem","value":"{secret}"}}]}}"#),
        format!(r#"{{"tag":"RequestMessage" {secret}"#),
    ];
    let places = [
        None,
        Some("RequestMessage"),
        Some("KeyMaterial"),
        Some("RequestMessage/BatchItem"),
        None,
    ];
    for (body, place) in quoted.iter().zip(places) {
        let said = posts(&mut browser, body);
        assert_eq!(
            (said.status, said.code()),
            (400, "bad_request".to_owned()),
            "{body}"
        );
        let problem = said.json();
        assert_eq!(problem["errors"][0]["path"], json!(place), "{body}");
        assert!(!problem.to_string().contains(secret), "{problem}");
    }
    let bodies = [
        "{}",
        "[]",
        "null",
        "7",
        "\"\"",
        "{",
        "\u{feff}{}",
        &*deep(33),
        &*deep(5000),
        &*"[".repeat(100_000),
        // A form that only some write, as at the door over HTTPS.
        r#"{"tag":"CryptographicUsageMask","type":"Integer","value":"0x01"}"#,
    ];
    for body in bodies {
        assert_eq!(
            posts(&mut browser, body).code(),
            "bad_request",
            "{:.80}",
            body
        );
    }
    // It is of the contract, and is built after.
    let owner = browser
        .asks("POST", "/api/v1/kmip?owner=app", &CHANGES, "{}")
        .unwrap();
    assert_eq!(owner.code(), "bad_request");
    let refused = quoted.len() + bodies.len() + 1;
    assert_eq!(
        lines_of_the_call(&lab),
        vec!["failed: bad_request"; refused]
    );
    // What cannot be audited is refused.
    lab.store.away(true);
    assert_eq!(posts(&mut browser, "{}").code(), "catalogue_unavailable");
    lab.store.away(false);
}

#[test]
fn what_is_a_message_is_answered_by_kmip_whatever_is_wrong_with_it() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let good = |items: usize| {
        let ping = |_| item(V, Operation::Ping, &PingRequest::default());
        let message = RequestMessage::new(V, (0..items).map(ping).collect());
        json::encode(&message.encode().unwrap()).unwrap()
    };
    let one = good(1);
    let header = |text: &str| {
        let value: Value = serde_json::from_str(text).unwrap();
        value["value"][0].to_string()
    };
    let twice = one.replacen(&header(&one), &format!("{0},{0}", header(&one)), 1);
    let version = r#"{"tag":"ProtocolVersionMajor","type":"Integer","value":3}"#;
    let older = one.replace(version, &version.replace('3', "1"));
    let unknown = one.replace(r#""value":"Ping""#, r#""value":"0x00000999""#);
    assert!(twice != one && older != one && unknown != one, "{one}");
    use ResultReason as R;
    for (body, expected) in [
        (one.clone(), None),
        (good(64), None),
        (good(65), Some(R::ServerLimitExceeded)),
        (twice, Some(R::InvalidMessage)),
        (older, Some(R::UnsupportedProtocolVersion)),
        // It is not known, so it is not among what the client may ask.
        (unknown, Some(R::PermissionDenied)),
        (
            r#"{"tag":"ResponseMessage","value":[]}"#.to_owned(),
            Some(R::InvalidMessage),
        ),
        (
            r#"{"tag":"RequestMessage"}"#.to_owned(),
            Some(R::InvalidMessage),
        ),
        (
            r#"{"tag":"0x540001","type":"Integer","value":1}"#.to_owned(),
            Some(R::InvalidMessage),
        ),
    ] {
        let said = posts(&mut browser, &body);
        assert_eq!(said.status, 200, "{body:.200}");
        let answer = json::decode(&said.json().to_string()).unwrap();
        let answer = ResponseMessage::decode(&answer).unwrap();
        assert_eq!(reason(&answer.batch_items[0]), expected, "{body:.200}");
    }
    // Those of which no operation was read.
    let unread = [
        "failed: ServerLimitExceeded",
        "failed: InvalidMessage",
        "failed: UnsupportedProtocolVersion",
        "failed: InvalidMessage",
        "failed: InvalidMessage",
        "failed: InvalidMessage",
    ];
    assert_eq!(lines_of_the_call(&lab), unread);
    // With the catalogue away KMIP answers, as at its door, and does nothing.
    lab.store.away(true);
    let (_, answer) = asks(
        &mut browser,
        V,
        item(V, Operation::Ping, &PingRequest::default()),
    );
    assert_eq!(reason(&answer), Some(R::GeneralFailure));
}

/// It is JSON of KMIP and no request that KMIP can read: there is no operation whose
/// line it could have.
#[test]
fn a_message_that_kmip_cannot_read_leaves_the_line_of_the_call() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let ping = || item(V, Operation::Ping, &PingRequest::default());
    let text = |items| json::encode(&RequestMessage::new(V, items).encode().unwrap()).unwrap();
    let another = text(vec![ping()]).replace(
        r#""tag":"ProtocolVersionMajor","type":"Integer","value":3"#,
        r#""tag":"ProtocolVersionMajor","type":"Integer","value":1"#,
    );
    assert_ne!(another, text(vec![ping()]));
    let empty = r#"{"tag":"RequestMessage","value":[]}"#.to_owned();
    let many = text((0..65).map(|_| ping()).collect());
    for (body, why) in [
        (&empty, ResultReason::InvalidMessage),
        (&another, ResultReason::UnsupportedProtocolVersion),
        (&many, ResultReason::ServerLimitExceeded),
    ] {
        let before = lines_of_the_call(&lab);
        let said = posts(&mut browser, body);
        assert_eq!(said.status, 200);
        assert!(
            said.json().to_string().contains(why.wire_name()),
            "{}",
            said.json()
        );
        let lines = lines_of_the_call(&lab);
        assert_eq!(lines[..before.len()], before);
        assert_eq!(lines[before.len()..], [format!("failed: {why:?}")]);
        // What cannot be audited is refused, by KMIP too.
        lab.store.away(true);
        let said = posts(&mut browser, body).json().to_string();
        lab.store.away(false);
        assert!(
            said.contains(ResultReason::GeneralFailure.wire_name()),
            "{said}"
        );
    }
    // One that it can read has its own.
    let before = lines_of_the_call(&lab);
    posts(&mut browser, &a_message().to_string());
    assert_eq!(lines_of_the_call(&lab), before);
}
