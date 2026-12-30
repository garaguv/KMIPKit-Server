//! KMIP by the console: who asks, what is no message, and above all what may leave.
//!
//! The secrets are known to the test, and are looked for in the whole answer as they
//! are, in hexadecimal and in base64.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use kmipkit::Version;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    Attribute as A, CryptographicDomainParameters, CryptographicParameters, Name, RevocationReason,
    UsageLimits,
};
use kmipkit::protocol::credential::Ticket;
use kmipkit::protocol::message::{RequestBatchItem, ResponseBatchItem};
use kmipkit::protocol::objects::{
    Certificate, KeyBlock, ManagedObject, OpaqueObject, PasswordCredential, SecretData,
};
use kmipkit::protocol::operations::*;
use kmipkit::spec::{
    AdjustmentType, BlockCipherMode, CertificateType, CredentialType, CryptographicAlgorithm,
    CryptographicUsageMask as Mask, DerivationMethod, HashingAlgorithm, InteropFunction,
    KeyFormatType, ObjectType, Operation, PaddingMethod, QueryFunction, RecommendedCurve,
    ResultReason, ResultStatus, RevocationReasonCode, SecretDataType, SplitKeyMethod, Tag,
    TicketType, UsageLimitsUnit,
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
use crate::console::plain::tests::{answer_of, least_of, request_of};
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

fn lab() -> Lab {
    let lab = Lab::with(Settings {
        set_defaults: true,
        ..Settings::default()
    });
    lets_in(&lab.console, false);
    lab
}

/// What a body is answered at the address of an operation. `query`: with its `?`.
fn posts(browser: &mut Browser, operation: &str, query: &str, body: &str) -> Said {
    let path = format!("/kmip/operations/{operation}");
    let said = browser.asks("POST", &format!("/api/v1{path}{query}"), &CHANGES, body);
    let said = said.expect("an answer");
    fits("POST", &path, said.status, &said.json());
    said
}

/// The whole answer as it came, and as the item that KMIP answered.
fn asks(
    browser: &mut Browser,
    version: Version,
    item: RequestBatchItem,
) -> (String, ResponseBatchItem) {
    let operation = item.operation.known().unwrap();
    let body = request_of(version, operation, &item.payload);
    let query = format!("?version={version}");
    let said = posts(browser, operation.wire_name(), &query, &body);
    let text = said.json().to_string();
    let mut answer = ResponseBatchItem::success(operation, Vec::new());
    if said.status == 200 {
        answer.payload = Some(answer_of(version, operation, &text));
        return (text, answer);
    }
    assert_eq!(said.code(), "kmip_refused", "{operation:?}: {body}: {text}");
    let problem = said.json();
    let reason = ResultReason::from_wire_name(problem["reason"].as_str().unwrap()).unwrap();
    answer.result_status = ResultStatus::OperationFailed.into();
    answer.result_reason = Some(reason.into());
    answer.result_message = problem["detail"].as_str().map(str::to_owned);
    answer.payload = None;
    (text, answer)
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
                    let fresh = r#""Fresh":true"#;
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

        // A key of another one.
        let base = RegisterRequest {
            attributes: vec![A::CryptographicUsageMask(Mask::DERIVE_KEY)],
            ..register(&aes(&random::<32>()), vec![])
        };
        let base = made(&self.good(Operation::Register, &base));
        self.active(&base);
        let request = DeriveKeyRequest {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifiers: vec![id(&base)],
            derivation_method: DerivationMethod::Hkdf.into(),
            derivation_parameters: DerivationParameters {
                derivation_data: vec![data.to_vec().into()],
                ..DerivationParameters::default()
            },
            attributes: of_aes(),
        };
        let answer = self.good(Operation::DeriveKey, &request);
        self.made.extend([base, made(&answer)]);

        // A key in parts, and the key that they make.
        let request = CreateSplitKeyRequest {
            object_type: ObjectType::SplitKey.into(),
            unique_identifier: None,
            split_key_parts: 2,
            split_key_threshold: 2,
            split_key_method: SplitKeyMethod::Xor.into(),
            prime_field_size: None,
            attributes: of_aes(),
            protection_storage_masks: None,
        };
        let answer = self.good(Operation::CreateSplitKey, &request);
        let answer = CreateSplitKeyResponse::decode(&answer.payload.unwrap(), V).unwrap();
        let parts = answer.unique_identifiers;
        for part in &parts {
            let Identifier::Id(part) = part else {
                panic!("not an identifier: {part:?}")
            };
            self.active(part);
        }
        let request = JoinSplitKeyRequest {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifiers: parts,
            secret_data_type: None,
            attributes: None,
            protection_storage_masks: None,
        };
        // Neither the parts nor the key leave in the clear, so they are not looked for.
        self.good(Operation::JoinSplitKey, &request);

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
    // The first is that of the call itself (`v1/kmip/operations/_operation.POST.json`), and
    // a setting adds the other.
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
    let located = LocateResponse::decode(&answer_of(V, Operation::Locate, &text), V);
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
                let body = r#"{"UniqueIdentifier":"a"}"#;
                let said = posts(&mut browser, operation.wire_name(), "", body).json();
                let text = said.to_string();
                let leaves = secrets && with_the_setting;
                assert_eq!(has(&text, &secret), leaves, "{text}");
                let expected = (!leaves).then_some("GeneralFailure");
                assert_eq!(said["reason"].as_str(), expected);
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

/// Who asks is who signed in: there is no field to say another, and what gives a ticket or
/// exchanges the roles is not there.
#[test]
fn nobody_says_who_asks_and_no_ticket_is_given() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    for field in ["Authentication", "Credential", "RequestHeader", "Ticket"] {
        let body = json!({ field: { "Password": WRITTEN.password } }).to_string();
        let said = posts(&mut browser, "Ping", "", &body);
        assert_eq!((said.status, &*said.code()), (400, "bad_request"));
        assert_eq!(said.json()["errors"][0]["path"], field);
        assert!(!has(&said.json().to_string(), WRITTEN.password.as_bytes()));
    }
    for secrets in [false, true] {
        lets_in(&lab.console, secrets);
        for version in ["2.0", "2.1", "3.0"] {
            for operation in ["Login", "SetEndpointRole"] {
                let query = format!("?version={version}");
                let said = posts(&mut browser, operation, &query, "{}");
                assert_eq!((said.status, &*said.code()), (404, "no_such_operation"));
            }
        }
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
    assert_eq!(operations.len(), 47);
    // What does nothing here, what a setting turns on, and what no server has.
    for not in ["Login", "SetEndpointRole", "SetDefaults", "Archive"] {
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
        (&json!("looks"), 44)
    );
}

#[test]
fn a_client_may_ask_for_its_operations_and_no_more() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let mut permissions = WrittenPermissions::default();
    permissions.allow("admin", vec![Operation::Ping, Operation::Archive]);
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
    let said = browser.asks("POST", "/api/v1/kmip/operations/Ping", &CHANGES, "{}");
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
    let lines = "SELECT outcome FROM audit WHERE operation = 'console: askKmip' ORDER BY seq";
    let lines = lab
        .catalogue
        .look(|client| client.query(lines, &[]))
        .unwrap();
    lines.iter().map(|line| line.get(0)).collect()
}

#[test]
fn what_cannot_be_is_a_problem_that_quotes_nothing_and_leaves_its_line() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let secret = "a-secret-somebody-wrote";
    let quoted = [
        (format!(r#"{{"{secret}":1}}"#), None),
        (
            format!(r#"{{"UniqueIdentifier":"a","Data":"{secret}"}}"#),
            Some("Data"),
        ),
        (
            format!(
                r#"{{"UniqueIdentifier":"a","CryptographicParameters":{{"BlockCipherMode":"{secret}"}}}}"#
            ),
            Some("CryptographicParameters.BlockCipherMode"),
        ),
        (format!(r#"{{"Data":"00" {secret}"#), None),
    ];
    for (body, place) in &quoted {
        let said = posts(&mut browser, "Encrypt", "", body);
        assert_eq!((said.status, &*said.code()), (400, "bad_request"), "{body}");
        let problem = said.json();
        assert_eq!(problem["errors"][0]["path"], json!(place), "{body}");
        assert!(problem.get("reason").is_none());
        assert!(!problem.to_string().contains(secret), "{problem}");
    }
    let deep = "[".repeat(100_000);
    let bodies = ["", "[]", "null", "7", "\"\"", "{", "\u{feff}{}", &*deep];
    for body in bodies {
        let said = posts(&mut browser, "Ping", "", body);
        assert_eq!(said.code(), "bad_request", "{body:.80}");
    }
    // `owner` is of the contract, and is built after.
    let queries = [("?owner=app", None), ("?version=1.4", Some("version"))];
    for (query, place) in queries {
        let said = posts(&mut browser, "Ping", query, "{}");
        assert_eq!(said.code(), "bad_request");
        assert_eq!(said.json()["errors"][0]["path"], json!(place));
    }
    let refused = quoted.len() + bodies.len() + queries.len();
    assert_eq!(
        lines_of_the_call(&lab),
        vec!["failed: bad_request"; refused]
    );
    // One that there is not, that is not done here, or that a version does not have.
    let not_there = [
        (secret, ""),
        ("ping", ""),
        ("Login", ""),
        ("Archive", ""),
        ("Encapsulate", "?version=2.1"),
    ];
    for (operation, query) in not_there {
        let said = posts(&mut browser, operation, query, "{}");
        assert_eq!((said.status, &*said.code()), (404, "no_such_operation"));
        assert!(!said.json().to_string().contains(secret));
    }
    assert_eq!(
        lines_of_the_call(&lab)[refused..],
        vec!["failed: no_such_operation"; not_there.len()]
    );
    // What cannot be audited is refused.
    lab.store.away(true);
    let said = posts(&mut browser, "Ping", "", "[]");
    assert_eq!(said.code(), "catalogue_unavailable");
    lab.store.away(false);
}

/// Every operation that this server does, in each version, by its address and with the
/// least it takes: whatever KMIP makes of it, it is KMIP who answers, and its line is in
/// the trail with its name, once.
#[test]
fn every_operation_has_an_address_that_gets_to_kmip() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let lines = || {
        let all = "SELECT operation, door FROM audit WHERE outcome IS NOT NULL ORDER BY seq";
        let all = lab.catalogue.look(|client| client.query(all, &[]));
        let all = all.unwrap();
        let line = |at: usize| -> (String, Option<String>) { (all[at].get(0), all[at].get(1)) };
        (0..all.len()).map(line).collect::<Vec<_>>()
    };
    let mut before = lines().len();
    for version in VERSIONS {
        let described = lab.looks(&format!("/kmip/description?version={version}"));
        before = lines().len().max(before);
        let operations = described["operations"].as_array().unwrap();
        assert!(operations.len() > 30, "{version}: {}", operations.len());
        for operation in operations {
            let name = operation["name"].as_str().unwrap();
            let operation = Operation::from_wire_name(name).unwrap();
            let request = RequestBatchItem::new(operation, least_of(version, operation));
            asks(&mut browser, version, request);
            let lines = lines();
            let kmip = lines[before..].iter().filter(|(_, door)| door.is_some());
            let kmip: Vec<_> = kmip.map(|(operation, door)| (&**operation, door)).collect();
            let expected = (operation.name(), &Some("console json".to_owned()));
            assert_eq!(kmip, [expected], "{version}: {name}");
            before = lines.len();
        }
    }
    assert!(lines_of_the_call(&lab).is_empty());
}

/// In plain JSON written by hand, as a program would: what each answers, and with which
/// status.
#[test]
fn a_key_is_made_used_and_destroyed_in_plain_json() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let mut asks = |operation: &str, body: Value| {
        let said = posts(&mut browser, operation, "", &body.to_string());
        (said.status, said.json())
    };
    let refused = |answer: &(u16, Value), status: u16, reason: &str| {
        assert_eq!(answer.0, status, "{}", answer.1);
        assert_eq!(answer.1["code"], "kmip_refused");
        assert_eq!(answer.1["reason"], reason);
        assert!(answer.1.get("errors").is_none());
    };
    let (status, made) = asks(
        "Create",
        json!({
            "Attributes": {
                "CryptographicUsageMask": ["Encrypt", "Decrypt"],
                "CryptographicLength": 256,
                "CryptographicAlgorithm": "AES",
                "Name": ["payroll"],
            },
            "ObjectType": "SymmetricKey",
        }),
    );
    assert_eq!((status, &made["ObjectType"]), (200, &json!("SymmetricKey")));
    let key = made["UniqueIdentifier"].clone();
    let of = json!({ "UniqueIdentifier": key });
    assert_eq!(asks("Activate", of.clone()), (200, of.clone()));
    let gcm = json!({ "BlockCipherMode": "GCM" });
    let (status, encrypted) = asks(
        "Encrypt",
        json!({ "UniqueIdentifier": key, "CryptographicParameters": gcm, "Data": "00ff10" }),
    );
    assert_eq!(status, 200, "{encrypted}");
    let mut decrypt = encrypted.clone();
    decrypt["CryptographicParameters"] = gcm;
    let (status, decrypted) = asks("Decrypt", decrypt.clone());
    assert_eq!((status, &decrypted["Data"]), (200, &json!("00FF10")));
    // Another tag is of another text.
    decrypt["AuthenticatedEncryptionTag"] = "00".repeat(16).into();
    refused(&asks("Decrypt", decrypt), 500, "CryptographicFailure");

    let (_, attributes) = asks("GetAttributes", of.clone());
    let attributes = &attributes["Attributes"];
    assert_eq!(attributes["Name"], json!(["payroll"]));
    assert_eq!(
        attributes["CryptographicUsageMask"],
        json!(["Encrypt", "Decrypt"])
    );
    assert_eq!(attributes["State"], "Active");
    let found = asks("Locate", json!({ "Attributes": { "Name": ["payroll"] } }));
    assert_eq!(found.1["UniqueIdentifier"], json!([key]));
    let none = asks("Locate", json!({ "Attributes": { "Name": ["nobody's"] } }));
    assert_eq!(none.0, 200);
    assert!(none.1.get("UniqueIdentifier").is_none());

    let answer = asks("Get", of.clone());
    refused(&answer, 403, "PermissionDenied");
    assert_eq!(answer.1["detail"], NOT_GIVEN);
    let nobody = json!({ "UniqueIdentifier": "nobody's" });
    refused(&asks("Get", nobody), 404, "ObjectNotFound");
    // An active key is not destroyed.
    let (status, answer) = asks("Destroy", of.clone());
    assert_eq!((status, &answer["code"]), (422, &json!("kmip_refused")));
    let revoke = json!({
        "UniqueIdentifier": key,
        "RevocationReason": { "RevocationReasonCode": "CessationOfOperation" },
    });
    assert_eq!(asks("Revoke", revoke).0, 200);
    assert_eq!(asks("Destroy", of.clone()), (200, of));
    assert_eq!(asks("Ping", json!({})), (200, json!({})));

    let register = json!({
        "ObjectType": "SecretData",
        "Attributes": { "CryptographicUsageMask": ["DeriveKey"] },
        "SecretData": {
            "SecretDataType": "Password",
            "KeyBlock": { "KeyFormatType": "Raw", "KeyValue": { "KeyMaterial": "2a".repeat(32) } },
        },
    });
    assert_eq!(asks("Register", register).0, 200);
    // With the catalogue away KMIP answers, as at its door, and does nothing.
    lab.store.away(true);
    refused(&asks("Ping", json!({})), 500, "GeneralFailure");
}

/// The body is under the limit of a request, and the message that is made of it is not:
/// KMIP does not read it, so there is no operation whose line it could have.
#[test]
fn a_message_that_kmip_cannot_read_leaves_the_line_of_the_call() {
    let lab = lab();
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let functions = vec!["0x00000001"; 70_000];
    let body = json!({ "QueryFunction": functions }).to_string();
    assert!(body.len() < 1 << 20);
    let said = posts(&mut browser, "Query", "", &body);
    assert_eq!(
        (said.status, &said.json()["reason"]),
        (422, &json!("ServerLimitExceeded"))
    );
    assert_eq!(lines_of_the_call(&lab), ["failed: ServerLimitExceeded"]);
    // What cannot be audited is refused, by KMIP too.
    lab.store.away(true);
    let said = posts(&mut browser, "Query", "", &body);
    lab.store.away(false);
    assert_eq!(
        (said.status, &said.json()["reason"]),
        (500, &json!("GeneralFailure"))
    );
    // One that it can read has its own.
    posts(&mut browser, "Ping", "", "{}");
    assert_eq!(lines_of_the_call(&lab).len(), 1);
}
