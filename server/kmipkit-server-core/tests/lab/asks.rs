//! Every operation of the core, asked once in each way that takes it
//! through other steps: for the tests that must leave none out
//! (`tests/cuts.rs`), and to start the fuzzers from (`fuzz/`).

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::PasswordCredential;
use kmipkit::protocol::objects::{Certificate, KeyBlock};
use kmipkit::protocol::operations::{
    CertifyRequest, CreateCredentialRequest, CreateGroupRequest, CreateSplitKeyRequest,
    CreateSplitKeyResponse, CreateUserRequest, DeactivateRequest, DecapsulateRequest,
    DecryptRequest, DerivationParameters, DeriveKeyRequest, EncapsulateRequest, EncryptRequest,
    EncryptResponse, ExportRequest, GetUsageAllocationRequest, HashRequest, JoinSplitKeyRequest,
    MacRequest, MacResponse, MacVerifyRequest, ReCertifyRequest, RngRetrieveRequest,
    RngSeedRequest, SignRequest, SignResponse, SignatureVerifyRequest, ValidateRequest,
};
use kmipkit::spec::{
    BlockCipherMode, CertificateType, CredentialType, DerivationMethod, HashingAlgorithm,
    SplitKeyMethod, UsageLimitsUnit,
};
use openssl::pkey::{PKey, Private};
use openssl::rsa::{Padding, Rsa};
use std::sync::OnceLock;

use super::makings::{COME, aes, importing, of_key, of_pair, pair_with, registered_with};
use super::wrapping::{
    a_block, export_wrapped, get_wrapped, import_wrapped, kek, pin_key, pin_uses, wrapped_with,
};
use super::*;

/// An operation, how it is asked, and what makes the objects it needs and
/// answers the item that asks it.
pub struct Ask {
    pub operation: Operation,
    pub how: &'static str,
    pub item: fn(&Lab, Version) -> RequestBatchItem,
}

/// The version an operation is asked in.
pub fn version(ask: &Ask) -> Version {
    match ask.operation.is_defined_in(Version::V2_1) {
        true => Version::V2_1,
        false => Version::V3_0,
    }
}

/// The client that asks it.
pub fn client(ask: &Ask) -> &'static str {
    match MAKE_USERS.contains(&ask.operation) {
        true => MANAGER,
        false => "lab",
    }
}

/// *Create Credential*, of a password.
pub fn credential(version: Version) -> RequestBatchItem {
    let request = CreateCredentialRequest {
        credential_type: CredentialType::Password.into(),
        attributes: vec![],
        credential: ManagedObject::PasswordCredential(PasswordCredential {
            password: Some("a password".to_owned().into()),
            password_salt: None,
            password_salt_algorithm: None,
            salted_password: None,
            iteration_count: None,
        }),
    };
    RequestBatchItem::new(
        Operation::CreateCredential,
        request.encode(version).unwrap(),
    )
}

/// A name nothing has yet.
fn new_name(lab: &Lab) -> Attribute {
    Attribute::Name(Name::new(format!("name {}", lab.objects().len())))
}

/// *Create Group*, with this name.
pub fn group(version: Version, name: Attribute) -> RequestBatchItem {
    let request = CreateGroupRequest {
        attributes: vec![name],
    };
    RequestBatchItem::new(Operation::CreateGroup, request.encode(version).unwrap())
}

/// *Create User*, with this credential, and in this group if there is one.
pub fn user(
    lab: &Lab,
    version: Version,
    credential: Identifier,
    group: Option<Identifier>,
) -> RequestBatchItem {
    let mut attributes = vec![new_name(lab), Attribute::CredentialLink(credential)];
    attributes.extend(group.map(Attribute::GroupLink));
    let request = CreateUserRequest { attributes };
    RequestBatchItem::new(Operation::CreateUser, request.encode(version).unwrap())
}

/// Asks it as the manager, and gives a link to what it made.
pub fn made(lab: &Lab, version: Version, item: RequestBatchItem) -> Identifier {
    let made = lab.one(MANAGER, version, item).unwrap();
    let id = made.iter().find(|field| field.tag == Tag::UniqueIdentifier);
    match Identifier::decode(id.unwrap(), version).unwrap() {
        Identifier::Id(id) => Identifier::Reference(id),
        other => panic!("not an identifier: {other:?}"),
    }
}

const DATA: &[u8] = b"sixteen bytes...";

fn named(id: &str) -> Option<Identifier> {
    Some(Identifier::Id(id.to_owned()))
}

fn come() -> Vec<Attribute> {
    vec![Attribute::ActivationDate(COME)]
}

fn key(lab: &Lab) -> String {
    lab.create().unwrap()
}

/// A key in use, with a name.
fn active(lab: &Lab) -> String {
    let mut attributes = come();
    let name = format!("key {}", lab.objects().len());
    attributes.push(Attribute::Name(Name::new(name)));
    lab.create_with(Version::V2_1, attributes).unwrap()
}

/// A pair in use: its private and its public key.
fn pair(lab: &Lab) -> (String, String) {
    pair_with(lab, come(), come()).unwrap()
}

fn mac_key(lab: &Lab) -> String {
    let uses = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
    let attributes = vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(256),
        Attribute::CryptographicUsageMask(uses),
        Attribute::ActivationDate(COME),
    ];
    let item = create_with(Version::V2_1, attributes);
    let made = lab.one("lab", Version::V2_1, item).unwrap();
    match CreateResponse::decode(&made, Version::V2_1)
        .unwrap()
        .unique_identifier
    {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

/// An RSA key of 2048 bits, the same one in the whole run: to make one takes
/// longer than all the rest of a test.
pub fn kem_key() -> &'static PKey<Private> {
    static KEY: OnceLock<PKey<Private>> = OnceLock::new();
    KEY.get_or_init(|| PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
}

/// Its public key as an object in use, to encapsulate with, or as these
/// attributes say.
pub fn kem_public(lab: &Lab, attributes: Vec<Attribute>) -> String {
    let block = rsa_block(KeyFormatType::X509, kem_key().public_key_to_der().unwrap());
    let attributes = for_kem(attributes, CryptographicUsageMask::WRAP_KEY);
    lab.register(Version::V2_1, &ManagedObject::PublicKey(block), attributes)
        .unwrap()
}

/// Its private key, to decapsulate with.
pub fn kem_private(lab: &Lab, attributes: Vec<Attribute>) -> String {
    kem_private_of(lab, "lab", attributes)
}

pub fn kem_private_of(lab: &Lab, client: &str, attributes: Vec<Attribute>) -> String {
    let pkcs8 = kem_key().private_key_to_pkcs8().unwrap();
    let key = ManagedObject::PrivateKey(rsa_block(KeyFormatType::Pkcs8, pkcs8));
    let attributes = for_kem(attributes, CryptographicUsageMask::UNWRAP_KEY);
    let item = register(Version::V2_1, key, attributes);
    let made = lab.one(client, Version::V2_1, item).unwrap();
    match RegisterResponse::decode(&made, Version::V2_1)
        .unwrap()
        .unique_identifier
    {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

fn rsa_block(format: KeyFormatType, der: Vec<u8>) -> KeyBlock {
    let mut block = KeyBlock::new(format, der);
    block.cryptographic_algorithm = Some(CryptographicAlgorithm::Rsa.into());
    block.cryptographic_length = Some(2048);
    block
}

/// These attributes, in use since a moment ago and with this mask if they do
/// not say.
fn for_kem(mut attributes: Vec<Attribute>, mask: CryptographicUsageMask) -> Vec<Attribute> {
    let mut all = attributes.iter();
    if !all.any(|one| matches!(one, Attribute::CryptographicUsageMask(_))) {
        attributes.push(Attribute::CryptographicUsageMask(mask));
    }
    let mut all = attributes.iter();
    if !all.any(|one| matches!(one, Attribute::ActivationDate(_))) {
        attributes.push(Attribute::ActivationDate(COME));
    }
    attributes
}

fn encapsulate(id: &str, version: Version, attributes: Vec<Attribute>) -> RequestBatchItem {
    let request = EncapsulateRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
        cryptographic_parameters: None,
        attributes: Some(attributes),
    };
    RequestBatchItem::new(Operation::Encapsulate, request.encode(version).unwrap())
}

fn decapsulate(id: &str, version: Version, attributes: Vec<Attribute>) -> RequestBatchItem {
    let mut data = vec![0; 256];
    let key = kem_key().rsa().unwrap();
    let secret = [&[0][..], &[7; 255]].concat();
    key.public_encrypt(&secret, &mut data, Padding::NONE)
        .unwrap();
    let request = DecapsulateRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
        cryptographic_parameters: None,
        data: data.into(),
        attributes: Some(attributes),
    };
    RequestBatchItem::new(Operation::Decapsulate, request.encode(version).unwrap())
}

/// A key that others are derived from.
fn derives(lab: &Lab) -> String {
    let mask = Attribute::CryptographicUsageMask(CryptographicUsageMask::DERIVE_KEY);
    lab.register(Version::V2_1, &aes(5), [vec![mask], come()].concat())
        .unwrap()
}

/// *Derive Key*, with an HMAC.
pub fn derive(id: &str, version: Version, more: Vec<Attribute>) -> RequestBatchItem {
    let request = DeriveKeyRequest {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifiers: vec![Identifier::Id(id.to_owned())],
        derivation_method: DerivationMethod::Hmac.into(),
        derivation_parameters: DerivationParameters {
            cryptographic_parameters: Some(sha256()),
            derivation_data: vec![DATA.to_vec().into()],
            ..DerivationParameters::default()
        },
        attributes: [key_attributes(), more].concat(),
    };
    RequestBatchItem::new(Operation::DeriveKey, request.encode(version).unwrap())
}

/// *Create Split Key*, of two parts.
pub fn split(version: Version, more: Vec<Attribute>) -> RequestBatchItem {
    let request = CreateSplitKeyRequest {
        object_type: ObjectType::SplitKey.into(),
        unique_identifier: None,
        split_key_parts: 2,
        split_key_threshold: 2,
        split_key_method: SplitKeyMethod::Xor.into(),
        prime_field_size: None,
        attributes: [key_attributes(), more].concat(),
        protection_storage_masks: None,
    };
    RequestBatchItem::new(Operation::CreateSplitKey, request.encode(version).unwrap())
}

/// Two parts of a key, in use.
fn parts(lab: &Lab) -> Vec<String> {
    let version = Version::V2_1;
    let made = lab.one("lab", version, split(version, come())).unwrap();
    let made = CreateSplitKeyResponse::decode(&made, version).unwrap();
    let ids = made.unique_identifiers.into_iter().map(|id| match id {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    });
    ids.collect()
}

/// *Join Split Key*.
pub fn join(parts: &[String], version: Version, more: Vec<Attribute>) -> RequestBatchItem {
    let ids = parts.iter().map(|id| Identifier::Id(id.clone()));
    let request = JoinSplitKeyRequest {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifiers: ids.collect(),
        secret_data_type: None,
        attributes: Some(more),
        protection_storage_masks: None,
    };
    RequestBatchItem::new(Operation::JoinSplitKey, request.encode(version).unwrap())
}

fn described(lab: &Lab) -> String {
    let id = key(lab);
    let text = Attribute::Description("the first".to_owned());
    lab.change(&id, Change::Add(text)).unwrap();
    id
}

fn another() -> Attribute {
    Attribute::Description("another".to_owned())
}

fn revoke(id: &str, version: Version, code: RevocationReasonCode) -> RequestBatchItem {
    let request = RevokeRequest {
        unique_identifier: named(id),
        revocation_reason: Some(RevocationReason {
            code: code.into(),
            message: None,
        }),
        compromise_occurrence_date: None,
    };
    RequestBatchItem::new(Operation::Revoke, request.encode(version).unwrap())
}

/// The item of a making of the lab, which asks it itself: the same request,
/// written here to be cut.
pub fn register(
    version: Version,
    object: ManagedObject,
    attributes: Vec<Attribute>,
) -> RequestBatchItem {
    let request = RegisterRequest {
        object_type: object.object_type().into(),
        attributes,
        object,
        protection_storage_masks: None,
    };
    RequestBatchItem::new(Operation::Register, request.encode(version).unwrap())
}

/// An *Import* under this identifier, in the place of what has it if there
/// is something.
fn import(
    version: Version,
    id: &str,
    object: &ManagedObject,
    attributes: Vec<Attribute>,
) -> RequestBatchItem {
    let request = importing(id, object, attributes, Some(true));
    RequestBatchItem::new(Operation::Import, request.encode(version).unwrap())
}

fn uses() -> Attribute {
    let uses = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    Attribute::CryptographicUsageMask(uses)
}

fn pair_item(version: Version, more: Vec<Attribute>) -> RequestBatchItem {
    let request = makings::pair_request(more.clone(), more);
    RequestBatchItem::new(Operation::CreateKeyPair, request.encode(version).unwrap())
}

pub fn gcm() -> CryptographicParameters {
    CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Gcm)
}

fn sha256() -> CryptographicParameters {
    CryptographicParameters {
        hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        ..CryptographicParameters::default()
    }
}

fn hmac() -> CryptographicParameters {
    CryptographicParameters::new().cryptographic_algorithm(CryptographicAlgorithm::HmacSha256)
}

/// *Encrypt*, with GCM.
pub fn encrypt(id: &str, version: Version) -> RequestBatchItem {
    let request = EncryptRequest {
        unique_identifier: named(id),
        cryptographic_parameters: Some(gcm()),
        data: Some(DATA.to_vec().into()),
        ..EncryptRequest::default()
    };
    RequestBatchItem::new(Operation::Encrypt, request.encode(version).unwrap())
}

pub fn sign(id: &str, version: Version) -> RequestBatchItem {
    let request = SignRequest {
        unique_identifier: named(id),
        cryptographic_parameters: Some(sha256()),
        data: Some(DATA.to_vec().into()),
        ..SignRequest::default()
    };
    RequestBatchItem::new(Operation::Sign, request.encode(version).unwrap())
}

fn mac(id: &str, version: Version) -> RequestBatchItem {
    let request = MacRequest {
        unique_identifier: named(id),
        cryptographic_parameters: Some(hmac()),
        data: Some(DATA.to_vec().into()),
        ..MacRequest::default()
    };
    RequestBatchItem::new(Operation::Mac, request.encode(version).unwrap())
}

/// A request for a certificate that the authority of [`authority::certifying`]
/// signs.
fn the_request() -> CertifyRequest {
    let name = authority::a_name(&[("CN", "app")]);
    let request = authority::a_request(&authority::a_key(), &name, vec![]);
    authority::of_request(request.to_der().unwrap(), vec![])
}

fn subject() -> Attribute {
    Attribute::CertificateSubjectCn("app".to_owned())
}

macro_rules! ask {
    ($operation:ident, $how:literal, $item:expr) => {
        Ask {
            operation: Operation::$operation,
            how: $how,
            item: $item,
        }
    };
}

/// All of them, for the lab whose backend keeps the most
/// ([`Lab::keeping`]): there each has all the steps it can have.
pub const ASKS: &[Ask] = &[
    ask!(Create, "", |_, v| create_item(v)),
    ask!(Create, "born Active", |_, v| {
        create_with(v, [key_attributes(), come()].concat())
    }),
    ask!(CreateKeyPair, "", |_, v| pair_item(v, vec![])),
    ask!(CreateKeyPair, "born Active", |_, v| pair_item(v, come())),
    ask!(ReKey, "", |lab, v| {
        let request = of_key(&key(lab));
        RequestBatchItem::new(Operation::ReKey, request.encode(v).unwrap())
    }),
    ask!(ReKey, "of a key in use", |lab, v| {
        let request = of_key(&active(lab));
        RequestBatchItem::new(Operation::ReKey, request.encode(v).unwrap())
    }),
    ask!(ReKeyKeyPair, "of a pair in use", |lab, v| {
        let request = of_pair(&pair(lab).0);
        RequestBatchItem::new(Operation::ReKeyKeyPair, request.encode(v).unwrap())
    }),
    ask!(Register, "a key", |_, v| register(v, aes(7), vec![uses()])),
    ask!(Register, "a key, born Active", |_, v| {
        register(v, aes(7), [vec![uses()], come()].concat())
    }),
    ask!(Register, "a wrapped key", |lab, v| {
        let block = a_block(lab);
        register(v, block, vec![pin_uses()])
    }),
    ask!(Register, "a wrapped key, born Active", |lab, v| {
        let block = a_block(lab);
        register(v, block, [vec![pin_uses()], come()].concat())
    }),
    ask!(Import, "a wrapped key", |lab, v| {
        let id = format!("import {}", lab.rows().len());
        import_wrapped(v, &id, &a_block(lab), vec![pin_uses()])
    }),
    ask!(Import, "a key", |lab, v| {
        // Of no other: the journal keeps the row of one that was undone.
        let id = format!("import {}", lab.rows().len());
        import(v, &id, &aes(7), key_attributes())
    }),
    ask!(Import, "a key that replaces another", |lab, v| {
        import(v, &active(lab), &aes(7), key_attributes())
    }),
    // The catalogue keeps it whole, and the backend makes nothing.
    ask!(Import, "a public key that replaces a key", |lab, v| {
        let public = lab.get(v, &pair(lab).1, None).unwrap();
        let uses = Attribute::CryptographicUsageMask(CryptographicUsageMask::VERIFY);
        import(v, &active(lab), &public, vec![uses])
    }),
    ask!(Destroy, "", |lab, v| destroy_item(v, Some(&key(lab)))),
    ask!(Destroy, "a public key", |lab, v| {
        let (_, public) = pair_with(lab, vec![], vec![]).unwrap();
        destroy_item(v, Some(&public))
    }),
    ask!(Obliterate, "", |lab, v| obliterate_item(v, &key(lab))),
    ask!(Activate, "", |lab, v| activate_item(v, Some(&key(lab)))),
    ask!(Deactivate, "", |lab, v| {
        let request = DeactivateRequest {
            unique_identifier: Identifier::Id(active(lab)),
            deactivation_reason: None,
            deactivation_date: None,
        };
        RequestBatchItem::new(Operation::Deactivate, request.encode(v).unwrap())
    }),
    ask!(Revoke, "deactivates", |lab, v| {
        let id = active(lab);
        revoke(&id, v, RevocationReasonCode::CessationOfOperation)
    }),
    ask!(Revoke, "a compromise", |lab, v| {
        revoke(&active(lab), v, RevocationReasonCode::KeyCompromise)
    }),
    ask!(AddAttribute, "one the backend keeps", |lab, v| {
        Change::Add(another()).item(v, Some(&key(lab)))
    }),
    ask!(ModifyAttribute, "one the backend keeps", |lab, v| {
        Change::Modify(None, another()).item(v, Some(&described(lab)))
    }),
    ask!(SetAttribute, "one the backend keeps", |lab, v| {
        Change::Set(another()).item(v, Some(&described(lab)))
    }),
    ask!(DeleteAttribute, "one the backend keeps", |lab, v| {
        let reference = AttributeReference::Standard(Tag::Description.into());
        Change::Delete(None, Some(reference)).item(v, Some(&described(lab)))
    }),
    ask!(AdjustAttribute, "", |lab, v| {
        let id = lab
            .create_with(Version::V2_1, vec![Attribute::ProtectionPeriod(60)])
            .unwrap();
        let by = Some(AdjustmentValue::Interval(60));
        let period = Tag::ProtectionPeriod.into();
        Change::Adjust(period, AdjustmentType::Increment, by).item(v, Some(&id))
    }),
    ask!(Get, "", |lab, v| {
        get_item(v, Some(&registered_with(lab, vec![]).unwrap()), None)
    }),
    ask!(Export, "", |lab, v| {
        let request = ExportRequest {
            unique_identifier: named(&registered_with(lab, vec![]).unwrap()),
            ..ExportRequest::default()
        };
        RequestBatchItem::new(Operation::Export, request.encode(v).unwrap())
    }),
    // The journal has nothing of them: the backend changes nothing.
    ask!(Get, "a key, wrapped", |lab, v| {
        let (kek, key) = (kek(lab), pin_key(lab));
        get_wrapped(v, &key, wrapped_with(&kek))
    }),
    ask!(Export, "a key, wrapped", |lab, v| {
        let (kek, key) = (kek(lab), pin_key(lab));
        export_wrapped(v, &key, wrapped_with(&kek))
    }),
    ask!(GetAttributes, "", |lab, v| {
        get_attributes_item(v, Some(&key(lab)), &[])
    }),
    ask!(GetAttributeList, "", |lab, v| {
        let request = GetAttributeListRequest {
            unique_identifier: named(&key(lab)),
        };
        RequestBatchItem::new(Operation::GetAttributeList, request.encode(v).unwrap())
    }),
    ask!(Check, "", |lab, v| {
        check_item(v, Some(&key(lab)), Some(CryptographicUsageMask::ENCRYPT))
    }),
    ask!(GetUsageAllocation, "", |lab, v| {
        let limits = makings::limits(10, UsageLimitsUnit::Byte);
        let id = lab.create_with(Version::V2_1, [come(), vec![limits]].concat());
        let request = GetUsageAllocationRequest {
            unique_identifier: named(&id.unwrap()),
            usage_limits_count: 4,
        };
        RequestBatchItem::new(Operation::GetUsageAllocation, request.encode(v).unwrap())
    }),
    ask!(Locate, "", |lab, v| {
        key(lab);
        let by = locate_request(vec![Attribute::State(State::PreActive.into())]);
        RequestBatchItem::new(Operation::Locate, by.encode(v).unwrap())
    }),
    ask!(Encrypt, "", |lab, v| encrypt(&active(lab), v)),
    ask!(Decrypt, "", |lab, v| {
        let id = active(lab);
        let made = lab.one("lab", v, encrypt(&id, v)).unwrap();
        let made = EncryptResponse::decode(&made, v).unwrap();
        let request = DecryptRequest {
            unique_identifier: named(&id),
            cryptographic_parameters: Some(gcm()),
            data: made.data.map(Into::into),
            iv_counter_nonce: made.iv_counter_nonce,
            authenticated_encryption_tag: made.authenticated_encryption_tag,
            ..DecryptRequest::default()
        };
        RequestBatchItem::new(Operation::Decrypt, request.encode(v).unwrap())
    }),
    ask!(Sign, "", |lab, v| sign(&pair(lab).0, v)),
    ask!(SignatureVerify, "", |lab, v| {
        let (private, public) = pair(lab);
        let made = lab.one("lab", v, sign(&private, v)).unwrap();
        let request = SignatureVerifyRequest {
            unique_identifier: named(&public),
            cryptographic_parameters: Some(sha256()),
            data: Some(DATA.to_vec().into()),
            signature_data: SignResponse::decode(&made, v).unwrap().signature_data,
            ..SignatureVerifyRequest::default()
        };
        RequestBatchItem::new(Operation::SignatureVerify, request.encode(v).unwrap())
    }),
    ask!(Mac, "", |lab, v| mac(&mac_key(lab), v)),
    ask!(MacVerify, "", |lab, v| {
        let id = mac_key(lab);
        let made = lab.one("lab", v, mac(&id, v)).unwrap();
        let request = MacVerifyRequest {
            unique_identifier: named(&id),
            cryptographic_parameters: Some(hmac()),
            data: Some(DATA.to_vec().into()),
            mac_data: MacResponse::decode(&made, v).unwrap().mac_data,
            ..MacVerifyRequest::default()
        };
        RequestBatchItem::new(Operation::MacVerify, request.encode(v).unwrap())
    }),
    ask!(Hash, "", |_, v| {
        let request = HashRequest {
            cryptographic_parameters: sha256(),
            data: Some(DATA.to_vec().into()),
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        };
        RequestBatchItem::new(Operation::Hash, request.encode(v).unwrap())
    }),
    ask!(RngRetrieve, "", |_, v| {
        let request = RngRetrieveRequest { data_length: 32 };
        RequestBatchItem::new(Operation::RngRetrieve, request.encode(v).unwrap())
    }),
    ask!(RngSeed, "", |_, v| {
        let data = DATA.to_vec().into();
        let request = RngSeedRequest { data };
        RequestBatchItem::new(Operation::RngSeed, request.encode(v).unwrap())
    }),
    ask!(Encapsulate, "", |lab, v| {
        encapsulate(&kem_public(lab, vec![]), v, vec![])
    }),
    ask!(Encapsulate, "born Active", |lab, v| {
        encapsulate(&kem_public(lab, vec![]), v, come())
    }),
    ask!(Decapsulate, "", |lab, v| {
        decapsulate(&kem_private(lab, vec![]), v, vec![])
    }),
    ask!(Decapsulate, "born Active", |lab, v| {
        decapsulate(&kem_private(lab, vec![]), v, come())
    }),
    ask!(Certify, "of a certificate request", |_, v| {
        authority::certify_item(v, &the_request())
    }),
    ask!(Certify, "of a public key of the server", |lab, v| {
        authority::certify_item(v, &authority::of_public(&pair(lab).1, vec![subject()]))
    }),
    ask!(DeriveKey, "", |lab, v| derive(&derives(lab), v, vec![])),
    ask!(DeriveKey, "born Active", |lab, v| {
        derive(&derives(lab), v, come())
    }),
    ask!(CreateSplitKey, "of two parts", |_, v| split(v, vec![])),
    ask!(CreateSplitKey, "of two parts, born Active", |_, v| {
        split(v, come())
    }),
    ask!(JoinSplitKey, "", |lab, v| join(&parts(lab), v, vec![])),
    ask!(JoinSplitKey, "born Active", |lab, v| {
        join(&parts(lab), v, come())
    }),
    ask!(ReCertify, "", |lab, v| {
        // Where no authority is there is none to renew, and it is refused alike.
        let old = lab.certify(&authority::of_public(&pair(lab).1, vec![subject()]));
        let request = ReCertifyRequest {
            unique_identifier: named(&old.unwrap_or_else(|_| "none".to_owned())),
            ..ReCertifyRequest::default()
        };
        authority::re_certify_item(v, &request)
    }),
    ask!(Validate, "", |_, v| {
        let key = authority::a_key();
        let own = authority::a_certificate(&key, "root", true, (None, &key), (-1, 1));
        let own = Certificate::new(CertificateType::X509, own.to_der().unwrap());
        let request = ValidateRequest {
            certificates: vec![own],
            unique_identifiers: vec![],
            validity_date: None,
        };
        authority::validate_item(v, &request)
    }),
    ask!(CreateCredential, "", |_, v| credential(v)),
    ask!(CreateGroup, "", |lab, v| group(v, new_name(lab))),
    ask!(CreateUser, "", |lab, v| {
        let credential = made(lab, v, credential(v));
        user(lab, v, credential, None)
    }),
];

// --- For the fuzzers -------------------------------------------------------------

/// The objects a request of the fuzzers may name: a key, a key in use, and
/// the two of a pair in use.
pub fn slots(lab: &Lab) -> [String; 4] {
    let (private, public) = pair(lab);
    [key(lab), active(lab), private, public]
}

/// The same, and a lab that gives a request this long from then on. Not before:
/// a write of the catalogue that is slow once would leave no time to make them.
pub fn slots_then(lab: &mut Lab, call_timeout: Duration) -> [String; 4] {
    let slots = slots(lab);
    lab.settings.call_timeout = call_timeout;
    lab.restart();
    slots
}

/// How a request names the slot number `slot`, whose identifier is another
/// in each run.
pub fn slot_name(slot: usize) -> String {
    format!("@{slot}")
}

/// The calls to a plugin, as the messages name them. A fuzzer names one by
/// its place here.
pub const CALLS: [&str; 28] = [
    "Greet",
    "Open",
    "Close",
    "Capabilities",
    "Health",
    "DescribeKey",
    "DestroyKey",
    "CreateKey",
    "ImportKey",
    "ExportKey",
    "SetState",
    "SetAttributes",
    "Crypt",
    "CreateKeyPair",
    "Sign",
    "Verify",
    "Mac",
    "VerifyMac",
    "Encapsulate",
    "Decapsulate",
    "Random",
    "ListKeys",
    "FindKey",
    "RefreshRef",
    "WrapKey",
    "UnwrapKey",
    "DeriveKey",
    "JoinKey",
];

/// Every text of a message.
pub fn each_text(item: &mut ttlv::Ttlv, change: &impl Fn(&mut String)) {
    match &mut item.value {
        ttlv::Value::Structure(items) => items.iter_mut().for_each(|item| each_text(item, change)),
        ttlv::Value::TextString(text)
        | ttlv::Value::Identifier(text)
        | ttlv::Value::Reference(text)
        | ttlv::Value::NameReference(text) => change(text),
        _ => {}
    }
}
