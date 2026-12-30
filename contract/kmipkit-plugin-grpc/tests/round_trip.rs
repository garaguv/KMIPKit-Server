//! Every type of the contract, there and back through the bytes of a
//! message: with every field, with none of the optional ones, at its
//! limits; and what a message of another version, or a broken one, gives.

use std::fmt::Debug;
use std::path::Path;
use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{
    Attribute, CryptographicParameters, DeactivationReason, Digest, Name, VendorAttribute,
    WithAttributes,
};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm,
    KeyFormatType, KeyRoleType, Mask, ProtectionStorageMask, RecommendedCurve,
    RevocationReasonCode, State, Tag,
};
use kmipkit_plugin::kmipkit::ttlv::{TagId, Ttlv, Value};
use kmipkit_plugin::{
    AttributeChange, BackendError, CONTRACT, Call, Capabilities, CheckMethod, CheckValue,
    CipherMac, Client, Config, Context, ContractVersion, CreateKey, Created, Crypt, Crypted,
    Cursor, Decapsulate, DeriveKey, DeriveMethod, DestroyKind, Destroyed, Direction, Encapsulate,
    Encapsulated, ErrorKind, Feature, Found, Health, ImportKey, JoinKey, KeyBlockHeader, KeyClass,
    KeyFacts, KeyPage, KeyPart, KeyRef, KeySpec, Listing, LoadedLibrary, Mac, Maced, Material,
    Oaep, ObjectId, OptionalBlock, PluginInfo, PseudorandomFunction, RequestId, Sign, Signed,
    StateChange, Step, Storage, StreamRef, Support, ToSign, UnwrapKey, UnwrapWith, Verified,
    Verify, VerifyMac, WrapForm, WrapKey, WrapWith, Wrapped,
};
use kmipkit_plugin_grpc::{
    LARGEST, OwnedContext, ROOM, SPOKEN, WireError, agree, largest_message, proto,
};
use prost::Message;
use protox::prost_reflect::{self, DescriptorPool, DynamicMessage, ReflectMessage};

type Read<T> = Result<T, WireError>;

fn sent<M: Message + Default>(message: &M) -> M {
    let bytes = message.encode_to_vec();
    assert_eq!(bytes.len(), message.encoded_len());
    M::decode(&bytes[..]).unwrap()
}

// --- Examples -------------------------------------------------------------------

const DEADLINE: Duration = Duration::from_secs(3600);

/// What `Debug` must not show, in any form.
const HIDDEN: [u8; 24] = [0xA5; 24];

fn shows_what_is_hidden(text: &str) -> bool {
    text.contains("165, 165") || text.to_lowercase().contains("a5a5")
}

fn client() -> Client {
    let mut client = Client::new("app", [9; 32], "CN=app", "CN=ca");
    client.username = Some("user".to_owned());
    client
}

fn id() -> ObjectId {
    ObjectId("3f6c-ñ".to_owned())
}

fn key() -> KeyRef {
    KeyRef(HIDDEN.to_vec())
}

fn spec() -> KeySpec {
    let mut spec = KeySpec::new(
        KeyClass::Private,
        Some(CryptographicAlgorithm::Ec.into()),
        256,
    );
    spec.curve = Some(RecommendedCurve::P256.into());
    spec
}

/// One attribute of each way there is to write them.
fn attributes() -> Vec<Attribute> {
    let mut secret = CryptographicParameters::new();
    secret.random = Some(HIDDEN[..].into());
    vec![
        Attribute::State(State::Active.into()),
        // A number of a vendor.
        Attribute::State(Enumerated::from_value(0x8000_0001)),
        Attribute::CryptographicUsageMask(CryptographicUsageMask::from_bits(0x8000_0004)),
        Attribute::Name(Name::new("a name")),
        Attribute::ActivationDate(-1),
        // Only 2.x has it, and only 3.0 has the four that follow.
        Attribute::ObjectGroup("group".to_owned()),
        Attribute::DeactivationReason(DeactivationReason {
            code: Enumerated::from_value(1),
            message: Some("why".to_owned()),
        }),
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::MlKem768.into()),
        Attribute::EncryptCounter(i64::MAX),
        Attribute::CryptographicParameters(secret),
        Attribute::Vendor(VendorAttribute {
            vendor_identification: "acme".to_owned(),
            attribute_name: "slot".to_owned(),
            attribute_value: Some(Value::Integer(7)),
        }),
        // An item of a vendor that the library does not know.
        Attribute::Other(Ttlv::new(
            TagId::new(0x54_0001).unwrap(),
            Value::ByteString(vec![1, 2, 3]),
        )),
    ]
}

fn facts() -> KeyFacts {
    let mut facts = KeyFacts::new(spec(), true);
    facts.public_key = Some(vec![0x30, 0x59]);
    facts.digests = vec![
        Digest {
            hashing_algorithm: HashingAlgorithm::Sha256.into(),
            digest_value: Some(vec![7; 32]),
            key_format_type: Some(KeyFormatType::Raw.into()),
        },
        Digest {
            hashing_algorithm: Enumerated::from_value(0x8000_0002),
            digest_value: None,
            key_format_type: None,
        },
    ];
    facts.backend_id = Some("slot key".to_owned());
    facts.kept = attributes();
    facts.parameters = vec![parameters(), CryptographicParameters::new()];
    facts.wrappable = true;
    facts.header = Some(header());
    facts.check_value = Some(CheckValue::new(CheckMethod::Cmac, [1, 2, 3]));
    facts.fingerprint = Some(vec![7; 16]);
    facts
}

fn wrapped() -> Wrapped {
    let mut wrapped = Wrapped::new(HIDDEN);
    wrapped.header = Some(header());
    wrapped
}

fn header() -> KeyBlockHeader {
    let mut header = KeyBlockHeader::new("P0", 'E');
    (header.version_number, header.exportability) = ("12".to_owned(), 'S');
    let block = |id: &str, data: &str| OptionalBlock {
        id: id.to_owned(),
        data: data.to_owned(),
    };
    header.optional = vec![block("KS", "FFFF9876543210E00000"), block("TS", "")];
    header
}

fn bare_facts() -> KeyFacts {
    KeyFacts::new(KeySpec::new(KeyClass::Opaque, None, 0), false)
}

fn parameters() -> CryptographicParameters {
    let kmip = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .block_cipher_mode(BlockCipherMode::Gcm)
        .hashing_algorithm(HashingAlgorithm::Sha256);
    // Together they make no sense: what matters is that each one travels.
    CryptographicParameters {
        padding_method: Some(Enumerated::from_value(3)),
        key_role_type: Some(Enumerated::from_value(4)),
        digital_signature_algorithm: Some(Enumerated::from_value(5)),
        random_iv: Some(false),
        iv_length: Some(-8),
        tag_length: Some(9),
        fixed_field_length: Some(10),
        invocation_field_length: Some(11),
        counter_length: Some(12),
        initial_counter_value: Some(0),
        salt_length: Some(14),
        mask_generator: Some(Enumerated::from_value(0x8000_0003)),
        mask_generator_hashing_algorithm: Some(Enumerated::from_value(6)),
        p_source: Some(vec![17]),
        trailer_field: Some(i32::MIN),
        kem_algorithm: Some(Enumerated::from_value(1)),
        deterministic: Some(true),
        context_string: Some(Vec::new()),
        input_key_material: Some(HIDDEN[..].into()),
        internal: Some(false),
        external_mu: Some(true),
        random: Some(HIDDEN[..].into()),
        ..kmip
    }
}

fn capabilities() -> Capabilities {
    let mut capabilities = Capabilities::new(
        Storage::InReference,
        ProtectionStorageMask::from_bits(0x8000_0001),
        u32::MAX,
        u32::MAX,
    );
    capabilities.understands = vec![Feature("a".to_owned()), Feature("b".to_owned())];
    capabilities.labels = true;
    capabilities.listing = Listing::Since;
    capabilities.keeps = vec![Tag::State, Tag::CryptographicUsageMask];
    capabilities.destroy = DestroyKind::Scheduled;
    let aes = Some(CryptographicAlgorithm::Aes.into());
    capabilities.supports = vec![
        Support::keys(Call::Crypt, KeyClass::Symmetric, aes, &[128, 256]),
        Support::new(Call::Random),
    ];
    capabilities.loaded = vec![LoadedLibrary {
        path: "/usr/lib/vendor.so".to_owned(),
        sha256: [3; 32],
    }];
    let mut of_a_vendor = Oaep::new(HashingAlgorithm::Sha1, HashingAlgorithm::Sha256);
    of_a_vendor.mask_hash = Enumerated::from_value(0x8000_0004);
    of_a_vendor.p_source = true;
    capabilities.oaep = vec![
        Oaep::new(HashingAlgorithm::Sha256, HashingAlgorithm::Sha512),
        of_a_vendor,
    ];
    capabilities.limits = vec![(Call::Decapsulate, 0), (Call::Crypt, 8192)];
    capabilities.makes_iv = vec![
        BlockCipherMode::Gcm.into(),
        Enumerated::from_value(0x8000_0005),
    ];
    capabilities.identity = Some("cluster ñ, in the north".to_owned());
    capabilities.wraps = vec![WrapForm::KeyBlock, WrapForm::Rsa, WrapForm::AsKept];
    capabilities.unwraps = vec![WrapForm::AsKept, WrapForm::Pkcs8];
    capabilities.headers = true;
    let aes = CryptographicAlgorithm::Aes;
    capabilities.derives = METHODS.to_vec();
    capabilities.curves = vec![
        RecommendedCurve::Secp256k1.into(),
        Enumerated::from_value(0x8000_0006),
    ];
    capabilities.derives_with = vec![
        (DeriveMethod::Counter, PseudorandomFunction::Cmac),
        (DeriveMethod::Feedback, PseudorandomFunction::Hmac),
    ];
    capabilities.cipher_macs = vec![CipherMac::cbc_mac(aes, Some(KeyRoleType::Mac97975))];
    capabilities
}

/// By their numbers in the `.proto`.
const METHODS: [DeriveMethod; 14] = [
    DeriveMethod::Encrypt,
    DeriveMethod::Hash,
    DeriveMethod::Hmac,
    DeriveMethod::Counter,
    DeriveMethod::Feedback,
    DeriveMethod::DoublePipeline,
    DeriveMethod::Hkdf,
    DeriveMethod::Pbkdf2,
    DeriveMethod::Agree,
    DeriveMethod::DukptInitialKey,
    DeriveMethod::EmvCardKeyA,
    DeriveMethod::EmvCardKeyB,
    DeriveMethod::EmvCardKeyC,
    DeriveMethod::EmvSessionKey,
];

fn config() -> Config {
    let mut config = Config::new(r#"{"pin": "a5a5"}"#);
    config.core_understands = vec![Feature("c".to_owned())];
    config
}

fn info() -> PluginInfo {
    let mut info = PluginInfo::new("vault", "Example Corp", "1.2.3");
    let next = ContractVersion {
        major: u16::MAX,
        minor: u16::MAX,
    };
    info.contract.push(next);
    info
}

fn crypted() -> Crypted {
    let mut crypted = Crypted::new(HIDDEN[..].to_vec());
    crypted.iv = Some(HIDDEN.to_vec());
    crypted.tag = Some(HIDDEN.to_vec());
    crypted.stream = Some(StreamRef(HIDDEN.to_vec()));
    crypted
}

fn error() -> BackendError {
    BackendError::new(ErrorKind::OutcomeUnknown, "the connection was cut")
}

/// Calls `run` with a context that has everything.
fn with_context<T>(run: impl FnOnce(&Context<'_>) -> T) -> T {
    let (client, must) = (client(), [Feature("known".to_owned())]);
    let mut ctx = Context::new(RequestId([0xAB; 16]), Instant::now() + DEADLINE);
    ctx.tenant = "a tenant";
    ctx.client = Some(&client);
    ctx.must = &must;
    run(&ctx)
}

/// The deadline of a context that was read is on this clock and never the
/// same twice, so it is looked at apart and compared without it.
fn without_deadline(ctx: OwnedContext) -> OwnedContext {
    thread_local!(static SAME: Instant = Instant::now());
    let left = ctx.deadline.saturating_duration_since(Instant::now());
    assert!(left <= DEADLINE && left > DEADLINE - Duration::from_secs(60));
    OwnedContext {
        deadline: SAME.with(|same| *same),
        ..ctx
    }
}

// --- Every field of every message -------------------------------------------------

fn messages() -> DescriptorPool {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("proto");
    let files = protox::compile(["plugin.proto"], [folder]).unwrap();
    DescriptorPool::from_file_descriptor_set(files).unwrap()
}

/// `message` with one field less, once for each field there is in it, to any
/// depth. Fails if the example does not have a field: it would not be tried.
fn with_one_less(message: &DynamicMessage, path: &str) -> Vec<(String, DynamicMessage)> {
    let mut all = Vec::new();
    for field in message.descriptor().fields() {
        let path = format!("{path}.{}", field.name());
        if !message.has_field(&field) {
            // The other answers of a `oneof` have their own tests.
            let one_of_several = field.containing_oneof().is_some_and(|o| !o.is_synthetic());
            assert!(one_of_several, "the example has no {path}");
            continue;
        }
        let mut less = message.clone();
        less.clear_field(&field);
        all.push((path.clone(), less));
        let with = |value: prost_reflect::Value| {
            let mut message = message.clone();
            message.set_field(&field, value);
            message
        };
        match message.get_field(&field).as_ref() {
            prost_reflect::Value::Message(inner) => {
                let inner = with_one_less(inner, &path).into_iter();
                all.extend(inner.map(|(path, m)| (path, with(prost_reflect::Value::Message(m)))));
            }
            // The first of a list is the one that has everything.
            prost_reflect::Value::List(list) => {
                let Some(prost_reflect::Value::Message(first)) = list.first() else {
                    continue;
                };
                for (path, first) in with_one_less(first, &path) {
                    let mut list = list.clone();
                    list[0] = prost_reflect::Value::Message(first);
                    all.push((path, with(prost_reflect::Value::List(list))));
                }
            }
            _ => {}
        }
    }
    all
}

/// The message gives back `value`; it still does with fields of a newer
/// side; without any one of its fields it does not; and no secret shows.
fn whole<M, T>(name: &str, message: Read<M>, read: impl Fn(M) -> Read<T>, value: T)
where
    M: Message + Default + Debug,
    T: PartialEq + Debug,
{
    let message = message.unwrap();
    assert!(!shows_what_is_hidden(&format!("{message:?}")), "{name}");
    let bytes = message.encode_to_vec();
    assert_eq!(bytes.len(), message.encoded_len(), "{name}");
    let read = |bytes: &[u8]| read(M::decode(bytes).unwrap());
    assert_eq!(read(&bytes).as_ref(), Ok(&value), "{name}");

    let mut newer = bytes.clone();
    // Fields 900 and 901, that no message has: a text and a number.
    newer.extend([0xA2, 0x38, 3, b'n', b'e', b'w', 0xA8, 0x38, 1]);
    assert_eq!(
        read(&newer).as_ref(),
        Ok(&value),
        "{name}, from a newer side"
    );

    let descriptor = messages()
        .get_message_by_name(&format!("kmipkit.plugin.{name}"))
        .unwrap();
    let message = DynamicMessage::decode(descriptor, &bytes[..]).unwrap();
    for (path, less) in with_one_less(&message, name) {
        let back = read(&less.encode_to_vec());
        assert_ne!(back.as_ref(), Ok(&value), "nobody missed {path}");
    }
}

#[test]
fn every_field_of_every_request_travels() {
    with_context(|ctx| {
        let owned = without_deadline(OwnedContext {
            request: ctx.request,
            tenant: ctx.tenant.to_owned(),
            client: ctx.client.cloned(),
            deadline: ctx.deadline,
            must: ctx.must.to_vec(),
        });
        let back = |ctx: OwnedContext| without_deadline(ctx);

        macro_rules! about_a_key {
            ($($request:ident)*) => {$(
                whole(
                    stringify!($request),
                    proto::$request::new(ctx, &id(), &key()),
                    |m| m.read().map(|(ctx, id, key)| (back(ctx), id, key)),
                    (owned.clone(), id(), key()),
                );
            )*};
        }
        about_a_key!(DescribeKeyRequest DestroyKeyRequest ExportKeyRequest RefreshRefRequest);

        let revoke = StateChange::Revoke {
            reason: RevocationReasonCode::KeyCompromise.into(),
            compromised_at: Some(-1),
            message: Some("lost".to_owned()),
        };
        whole(
            "SetStateRequest",
            proto::SetStateRequest::new(ctx, &id(), &key(), &revoke),
            |m| {
                m.read()
                    .map(|(ctx, id, key, change)| (back(ctx), id, key, change))
            },
            (owned.clone(), id(), key(), revoke.clone()),
        );
        let change = AttributeChange::new(attributes(), vec![Tag::Name, Tag::State]);
        whole(
            "SetAttributesRequest",
            proto::SetAttributesRequest::new(ctx, &id(), &key(), &change),
            |m| {
                m.read()
                    .map(|(ctx, id, key, change)| (back(ctx), id, key, change))
            },
            (owned.clone(), id(), key(), change.clone()),
        );

        let mut create = CreateKey::new(id(), spec(), CryptographicUsageMask::ENCRYPT, true);
        create.parameters = vec![parameters(), CryptographicParameters::new()];
        create.header = Some(header());
        whole(
            "CreateKeyRequest",
            proto::CreateKeyRequest::new(ctx, &create),
            |m| m.read().map(|(ctx, create)| (back(ctx), create)),
            (owned.clone(), create.clone()),
        );
        whole(
            "CreateKeyPairRequest",
            proto::CreateKeyPairRequest::new(ctx, &create),
            |m| m.read().map(|(ctx, create)| (back(ctx), create)),
            (owned.clone(), create.clone()),
        );
        let material = Material::clear(KeyClass::Private, HIDDEN[..].to_vec());
        let mut import = ImportKey::new(id(), spec(), CryptographicUsageMask::SIGN, true, material);
        import.header = Some(header());
        import.parameters = vec![parameters(), CryptographicParameters::new()];
        whole(
            "ImportKeyRequest",
            proto::ImportKeyRequest::new(ctx, &import),
            |m| m.read().map(|(ctx, import)| (back(ctx), import)),
            (owned.clone(), import.clone()),
        );

        whole(
            "RandomRequest",
            proto::RandomRequest::new(ctx, u32::MAX),
            |m| m.read().map(|(ctx, bytes)| (back(ctx), bytes)),
            (owned.clone(), u32::MAX),
        );
        let after = Cursor(HIDDEN.to_vec());
        whole(
            "ListKeysRequest",
            proto::ListKeysRequest::new(ctx, Some(&after), u32::MAX),
            |m| {
                m.read()
                    .map(|(ctx, after, limit)| (back(ctx), after, limit))
            },
            (owned.clone(), Some(after.clone()), u32::MAX),
        );
        whole(
            "FindKeyRequest",
            proto::FindKeyRequest::new(ctx, &id()),
            |m| m.read().map(|(ctx, id)| (back(ctx), id)),
            (owned.clone(), id()),
        );

        let parameters = parameters();
        let mut crypt = Crypt::new(Direction::Decrypt, &parameters, &HIDDEN);
        crypt.step = Step::Finish(StreamRef(HIDDEN.to_vec()));
        crypt.iv = Some(&HIDDEN);
        crypt.aad = Some(&HIDDEN);
        crypt.tag = Some(&HIDDEN);
        let message = proto::CryptRequest::new(ctx, &id(), &key(), &crypt);
        let (_, _, _, there) = sent(message.as_ref().unwrap()).read().unwrap();
        assert_eq!(there.as_crypt(), crypt);
        assert!(!shows_what_is_hidden(&format!("{there:?}")));
        whole(
            "CryptRequest",
            message,
            |m| {
                m.read()
                    .map(|(ctx, id, key, crypt)| (back(ctx), id, key, crypt))
            },
            (owned.clone(), id(), key(), there),
        );

        let finish = || Step::Finish(StreamRef(HIDDEN.to_vec()));
        // The request there, which shows nothing of what is hidden.
        macro_rules! with_data {
            ($name:ident, $message:expr, $asked:expr, $as:ident) => {{
                let message = $message;
                let there = sent(message.as_ref().unwrap()).read().unwrap().3;
                assert_eq!(there.$as(), $asked);
                assert!(!shows_what_is_hidden(&format!("{there:?}")));
                whole(
                    stringify!($name),
                    message,
                    |m| {
                        m.read()
                            .map(|(ctx, id, key, asked)| (back(ctx), id, key, asked))
                    },
                    (owned.clone(), id(), key(), there),
                );
            }};
        }
        for input in [ToSign::Data(&HIDDEN), ToSign::Digest(&HIDDEN)] {
            let mut sign = Sign::new(&parameters, input);
            sign.step = finish();
            let message = proto::SignRequest::new(ctx, &id(), &key(), &sign);
            with_data!(SignRequest, message, sign, as_sign);

            let mut verify = Verify::new(b"public", &parameters, input, b"signature");
            verify.step = finish();
            let message = proto::VerifyRequest::new(ctx, &verify);
            let (_, there) = sent(message.as_ref().unwrap()).read().unwrap();
            assert_eq!(there.as_verify(), verify);
            assert!(!shows_what_is_hidden(&format!("{there:?}")));
            whole(
                "VerifyRequest",
                message,
                |m| m.read().map(|(ctx, verify)| (back(ctx), verify)),
                (owned.clone(), there),
            );
        }
        let mut mac = Mac::new(&parameters, &HIDDEN);
        mac.step = finish();
        let message = proto::MacRequest::new(ctx, &id(), &key(), &mac);
        with_data!(MacRequest, message, mac, as_mac);
        let mut verify = VerifyMac::new(&parameters, &HIDDEN, &HIDDEN);
        verify.step = finish();
        let message = proto::VerifyMacRequest::new(ctx, &id(), &key(), &verify);
        with_data!(VerifyMacRequest, message, verify, as_verify_mac);

        let mut secret = CreateKey::new(id(), spec(), CryptographicUsageMask::DERIVE_KEY, true);
        secret.parameters = vec![parameters.clone()];
        secret.header = Some(header());
        let request = Encapsulate::new(secret.clone(), &parameters, b"public");
        let message = proto::EncapsulateRequest::new(ctx, &request);
        let (_, there) = sent(message.as_ref().unwrap()).read().unwrap();
        assert_eq!(there.as_encapsulate(), request);
        whole(
            "EncapsulateRequest",
            message,
            |m| m.read().map(|(ctx, asked)| (back(ctx), asked)),
            (owned.clone(), there),
        );
        let part = |name: &str| KeyPart {
            id: ObjectId(name.to_owned()),
            key: key(),
        };
        let request = JoinKey::new(secret.clone(), vec![part("one"), part("two")]);
        whole(
            "JoinKeyRequest",
            proto::JoinKeyRequest::new(ctx, &request),
            |m| m.read().map(|(ctx, req)| (back(ctx), req)),
            (owned.clone(), request),
        );
        let mut request =
            DeriveKey::new(secret.clone(), DeriveMethod::Pbkdf2, &parameters, &HIDDEN);
        request.iv = Some(b"iv");
        request.salt = Some(b"salt");
        request.iterations = u32::MAX;
        request.public_key = Some(b"public");
        let message = proto::DeriveKeyRequest::new(ctx, &id(), &key(), &request);
        with_data!(DeriveKeyRequest, message, request, as_derive_key);
        let request = Decapsulate::new(secret, &parameters, b"data");
        let message = proto::DecapsulateRequest::new(ctx, &id(), &key(), &request);
        with_data!(DecapsulateRequest, message, request, as_decapsulate);

        let (kek, public_key) = (|| ObjectId("kek".to_owned()), b"public".to_vec());
        for with in [
            WrapWith::KeyBlock {
                id: kek(),
                key: key(),
            },
            WrapWith::Rsa {
                public_key,
                parameters: parameters.clone(),
            },
            WrapWith::AsKept,
            WrapWith::Pkcs8 {
                id: kek(),
                key: key(),
            },
        ] {
            let mut request = WrapKey::new(with);
            request.mode_of_use = Some('E');
            whole(
                "WrapKeyRequest",
                proto::WrapKeyRequest::new(ctx, &id(), &key(), &request),
                |m| {
                    let read = m.read();
                    read.map(|(ctx, id, key, req)| (back(ctx), id, key, req))
                },
                (owned.clone(), id(), key(), request),
            );
        }
        for with in [
            UnwrapWith::KeyBlock {
                id: kek(),
                key: key(),
            },
            UnwrapWith::Rsa {
                id: kek(),
                key: key(),
                parameters: parameters.clone(),
            },
            UnwrapWith::AsKept,
            UnwrapWith::Pkcs8 {
                id: kek(),
                key: key(),
            },
        ] {
            let (class, usage) = (KeyClass::Private, CryptographicUsageMask::SIGN);
            let mut request = UnwrapKey::new(id(), class, usage, true, with, HIDDEN);
            request.spec = Some(spec());
            request.parameters = vec![parameters.clone()];
            request.header = Some(header());
            whole(
                "UnwrapKeyRequest",
                proto::UnwrapKeyRequest::new(ctx, &request),
                |m| m.read().map(|(ctx, req)| (back(ctx), req)),
                (owned.clone(), request),
            );
        }
    });
}

#[test]
fn every_field_of_every_answer_travels() {
    macro_rules! answers {
        ($($reply:ident: $answer:expr;)*) => {$(
            let name = stringify!($reply);
            whole(name, proto::$reply::new(Ok($answer)), |m| m.read(), Ok($answer));
            whole(name, proto::$reply::new(Err(error())), |m| m.read(), Err(error()));
        )*};
    }
    let found = || Found::new(key(), Some(id()), facts());
    answers! {
        OpenReply: ();
        DescribeKeyReply: facts();
        DestroyKeyReply: Destroyed::Scheduled { at: i64::MIN };
        CreateKeyReply: Created::new(key(), facts());
        ImportKeyReply: Created::new(key(), facts());
        ExportKeyReply: Material::clear(KeyClass::Private, HIDDEN[..].to_vec());
        SetStateReply: ();
        SetAttributesReply: ();
        CryptReply: crypted();
        CreateKeyPairReply: Created::new(key(), facts());
        SignReply: Signed::new(vec![0x30, 0x45]);
        SignReply: Signed::more(StreamRef(HIDDEN.to_vec()));
        VerifyReply: Verified::new(true);
        VerifyReply: Verified::new(false);
        VerifyReply: Verified::more(StreamRef(HIDDEN.to_vec()));
        MacReply: Maced::new(HIDDEN[..].to_vec());
        MacReply: Maced::more(StreamRef(HIDDEN.to_vec()));
        VerifyMacReply: Verified::new(false);
        VerifyMacReply: Verified::more(StreamRef(HIDDEN.to_vec()));
        EncapsulateReply: Encapsulated::new(Created::new(key(), facts()), vec![0x04, 0x45]);
        DecapsulateReply: Created::new(key(), facts());
        DeriveKeyReply: Created::new(key(), facts());
        JoinKeyReply: Created::new(key(), facts());
        WrapKeyReply: wrapped();
        UnwrapKeyReply: Created::new(key(), facts());
        RandomReply: Secret::from(HIDDEN);
        ListKeysReply: KeyPage::new(vec![found(), found()], Some(Cursor(HIDDEN.to_vec())));
        FindKeyReply: vec![found(), found()];
        RefreshRefReply: Some(key());
    }
}

#[test]
fn every_field_of_the_greeting_and_of_the_opening_travels() {
    whole(
        "GreetRequest",
        proto::GreetRequest::new(),
        |m| m.read(),
        SPOKEN.to_vec(),
    );
    whole(
        "GreetReply",
        proto::GreetReply::new(info()),
        |m| m.read(),
        info(),
    );
    whole(
        "OpenRequest",
        proto::OpenRequest::new(&config()),
        |m| m.read(),
        config(),
    );
    let message = proto::CapabilitiesReply::new(capabilities());
    whole("CapabilitiesReply", message, |m| m.read(), capabilities());
    let down = Health::Down("the token is gone".to_owned());
    whole(
        "HealthReply",
        proto::HealthReply::new(down.clone()),
        |m| m.read(),
        down,
    );
}

// --- The other values, and the limits ---------------------------------------------

/// What an answer is on the other side.
macro_rules! back {
    ($reply:ident, $answer:expr) => {
        sent(&proto::$reply::new($answer).unwrap()).read().unwrap()
    };
}

#[test]
fn what_is_optional_may_be_absent_and_what_is_empty_is_not_absent() {
    let ctx = Context::new(RequestId([0; 16]), Instant::now() + DEADLINE);
    let empty = || (ObjectId(String::new()), KeyRef(Vec::new()));
    let (id, key) = empty();

    let message = proto::DescribeKeyRequest::new(&ctx, &id, &key).unwrap();
    let (owned, id, key) = sent(&message).read().unwrap();
    assert_eq!((id.clone(), key.clone()), empty());
    let mut same = owned.as_context();
    same.deadline = ctx.deadline;
    assert_eq!(same, ctx);

    let nothing = CryptographicParameters::new();
    let there = |crypt: &Crypt<'_>| {
        let message = proto::CryptRequest::new(&ctx, &id, &key, crypt).unwrap();
        sent(&message).read().unwrap().3
    };
    let mut crypt = Crypt::new(Direction::Encrypt, &nothing, &[]);
    assert_eq!(there(&crypt).as_crypt(), crypt);
    assert_eq!(there(&crypt).iv, None);
    // An IV of no bytes is wrong, and it is for the backend to say so.
    crypt.iv = Some(&[]);
    crypt.aad = Some(&[]);
    crypt.tag = Some(&[]);
    assert_eq!(there(&crypt).as_crypt(), crypt);

    // A first piece has no signature and no MAC to look at yet, and an
    // empty one is a wrong one.
    for proof in [None, Some(&[][..])] {
        let mut verify = Verify::new(&[], &nothing, ToSign::Data(&[]), &[]);
        verify.signature = proof;
        let message = proto::VerifyRequest::new(&ctx, &verify).unwrap();
        assert_eq!(sent(&message).read().unwrap().1.as_verify(), verify);
        let mut verify = VerifyMac::new(&nothing, &[], &[]);
        verify.mac = proof;
        let message = proto::VerifyMacRequest::new(&ctx, &id, &key, &verify).unwrap();
        assert_eq!(sent(&message).read().unwrap().3.as_verify_mac(), verify);
    }

    let message = proto::ListKeysRequest::new(&ctx, None, 0).unwrap();
    assert_eq!(sent(&message).read().unwrap().1, None);
    let message = proto::ListKeysRequest::new(&ctx, Some(&Cursor(Vec::new())), 0).unwrap();
    assert_eq!(sent(&message).read().unwrap().1, Some(Cursor(Vec::new())));

    assert_eq!(back!(DescribeKeyReply, Ok(bare_facts())), Ok(bare_facts()));
    let mut blank = bare_facts();
    (blank.public_key, blank.backend_id) = (Some(Vec::new()), Some(String::new()));
    assert_eq!(back!(DescribeKeyReply, Ok(blank.clone())), Ok(blank));

    let bare = Crypted::new(Vec::new());
    assert_eq!(back!(CryptReply, Ok(bare.clone())), Ok(bare));
    let mut blank = Crypted::new(Vec::new());
    (blank.iv, blank.tag) = (Some(Vec::new()), Some(Vec::new()));
    blank.stream = Some(StreamRef(Vec::new()));
    assert_eq!(back!(CryptReply, Ok(blank.clone())), Ok(blank));

    let page = KeyPage::new(vec![Found::new(KeyRef(vec![1]), None, bare_facts())], None);
    assert_eq!(back!(ListKeysReply, Ok(page.clone())), Ok(page));
    assert_eq!(back!(FindKeyReply, Ok(Vec::new())), Ok(Vec::new()));
    assert_eq!(back!(RefreshRefReply, Ok(None)), Ok(None));
    assert_eq!(
        back!(RandomReply, Ok(Vec::new().into())),
        Ok(Vec::new().into())
    );

    let bare = Capabilities::new(Storage::Resident, ProtectionStorageMask::default(), 0, 0);
    let message = proto::CapabilitiesReply::new(bare.clone()).unwrap();
    assert_eq!(sent(&message).read(), Ok(bare));
    let message = proto::OpenRequest::new(&Config::new("")).unwrap();
    assert_eq!(sent(&message).read(), Ok(Config::new("")));
}

#[test]
fn every_value_of_every_enumeration_travels() {
    use ErrorKind as K;
    let kinds = [
        K::NotSupported,
        K::MustUnderstand,
        K::UnsupportedParameters,
        K::BadParameters,
        K::Denied,
        K::WrongState,
        K::NotExtractable,
        K::KeyNotFound,
        K::AlreadyExists,
        K::NoSpace,
        K::Unavailable,
        K::OutcomeUnknown,
        K::CryptoFailure,
        K::BadSettings,
        K::Internal,
    ];
    for (number, kind) in (1..).zip(kinds) {
        let message = proto::OpenReply::new(Err(BackendError::new(kind, ""))).unwrap();
        assert_eq!(sent(&message).read(), Ok(Err(BackendError::new(kind, ""))));
        // The numbers never change: 0.2 and 0.3 have those of 0.1.
        let error = proto::BackendError {
            kind: Some(number),
            detail: Some(String::new()),
        };
        let result = Some(proto::open_reply::Result::Error(error));
        assert_eq!(message, proto::OpenReply { result });
    }

    for (number, method) in (1..).zip([CheckMethod::Zeros, CheckMethod::Cmac, CheckMethod::Hmac]) {
        let mut facts = bare_facts();
        facts.check_value = Some(CheckValue::new(method, []));
        let message = proto::DescribeKeyReply::new(Ok(facts.clone())).unwrap();
        assert_eq!(sent(&message).read(), Ok(Ok(facts)));
        let value = proto::CheckValue {
            method: Some(number),
            value: Some(Vec::new()),
        };
        let Some(proto::describe_key_reply::Result::Facts(said)) = message.result else {
            panic!("it is no answer");
        };
        assert_eq!(said.check_value, Some(value));
    }

    use KeyClass as C;
    for class in [C::Symmetric, C::Private, C::SecretData, C::Opaque] {
        let material = Material::clear(class, HIDDEN[..].to_vec());
        assert_eq!(back!(ExportKeyReply, Ok(material.clone())), Ok(material));
    }

    let mut capabilities = capabilities();
    use Call as L;
    capabilities.supports = [
        L::CreateKey,
        L::ImportKey,
        L::ExportKey,
        L::Crypt,
        L::Random,
        L::ListKeys,
        L::FindKey,
        L::RefreshRef,
        L::CreateKeyPair,
        L::Sign,
        L::Verify,
        L::Mac,
        L::VerifyMac,
        L::Encapsulate,
        L::Decapsulate,
        L::WrapKey,
        L::UnwrapKey,
        L::DeriveKey,
        L::JoinKey,
    ]
    .map(Support::new)
    .to_vec();
    for storage in [Storage::Resident, Storage::InReference] {
        for listing in [Listing::No, Listing::Full, Listing::Since] {
            for destroy in [DestroyKind::Immediate, DestroyKind::Scheduled] {
                capabilities.storage = storage;
                (capabilities.listing, capabilities.destroy) = (listing, destroy);
                let message = proto::CapabilitiesReply::new(capabilities.clone()).unwrap();
                assert_eq!(sent(&message).read().as_ref(), Ok(&capabilities));
            }
        }
    }

    for done in [Destroyed::Now, Destroyed::Scheduled { at: 0 }] {
        assert_eq!(back!(DestroyKeyReply, Ok(done)), Ok(done));
    }
    let problem = || "slow".to_owned();
    for health in [
        Health::Ok,
        Health::Degraded(problem()),
        Health::Down(problem()),
    ] {
        let message = proto::HealthReply::new(health.clone()).unwrap();
        assert_eq!(sent(&message).read(), Ok(health));
    }

    let ctx = Context::new(RequestId([0; 16]), Instant::now() + DEADLINE);
    let bare = StateChange::Revoke {
        reason: Enumerated::from_value(0x8000_0009),
        compromised_at: None,
        message: None,
    };
    for change in [StateChange::Activate, StateChange::Deactivate, bare] {
        let message = proto::SetStateRequest::new(&ctx, &id(), &key(), &change).unwrap();
        assert_eq!(sent(&message).read().unwrap().3, change);
    }
    let nothing = CryptographicParameters::new();
    let stream = || StreamRef(vec![1]);
    for direction in [Direction::Encrypt, Direction::Decrypt] {
        for step in [
            Step::Whole,
            Step::Begin,
            Step::Continue(stream()),
            Step::Finish(stream()),
        ] {
            let mut crypt = Crypt::new(direction, &nothing, b"data");
            crypt.step = step;
            let message = proto::CryptRequest::new(&ctx, &id(), &key(), &crypt).unwrap();
            assert_eq!(sent(&message).read().unwrap().3.as_crypt(), crypt);
        }
    }
}

/// The calls as 0.1 numbered them, and those of 0.2, 0.3 and 0.5 after them: a
/// server reads the capabilities of a plugin of any with the same numbers.
#[test]
fn the_calls_keep_their_numbers() {
    use Call as L;
    let calls = [
        L::CreateKey,
        L::ImportKey,
        L::ExportKey,
        L::Crypt,
        L::Random,
        L::ListKeys,
        L::FindKey,
        L::RefreshRef,
        L::CreateKeyPair,
        L::Sign,
        L::Verify,
        L::Mac,
        L::VerifyMac,
        L::Encapsulate,
        L::Decapsulate,
        L::WrapKey,
        L::UnwrapKey,
        L::DeriveKey,
        L::JoinKey,
    ];
    let mut capabilities = capabilities();
    capabilities.supports = calls.map(Support::new).to_vec();
    let message = proto::CapabilitiesReply::new(capabilities).unwrap();
    let supports = message.capabilities.unwrap().supports;
    let numbers: Vec<_> = supports.iter().map(|support| support.call).collect();
    let expected: Vec<_> = (1..=19).map(Some).collect();
    assert_eq!(numbers, expected);
    let message = proto::CapabilitiesReply::new(self::capabilities()).unwrap();
    let methods = message.capabilities.unwrap().derives;
    assert_eq!(methods, (1..=14).collect::<Vec<_>>());
}

#[test]
fn a_deadline_is_the_time_that_is_left() {
    let read = |deadline| sent(&proto::HealthRequest::new(deadline)).read().unwrap();
    let before = Instant::now();
    let there = read(before + DEADLINE);
    // No shorter, and longer only by what the message took.
    assert!(there >= before + DEADLINE);
    assert!(there <= Instant::now() + DEADLINE);

    // One that has passed has passed there too.
    let there = read(before);
    assert!(there <= Instant::now());

    // One too far to say, or to count, stops nothing.
    let far = proto::HealthRequest {
        remaining_nanos: Some(u64::MAX),
    };
    let _ = far.read();
}

#[test]
fn an_attribute_says_which_kmip_it_is_written_in() {
    let attributes = Vec::new()
        .object_group("only 2.x")
        .encrypt_counter(1)
        .name(Name::new("both"));
    let mut facts = bare_facts();
    facts.kept = attributes;
    let message = proto::DescribeKeyReply::new(Ok(facts)).unwrap();
    let Some(proto::describe_key_reply::Result::Facts(facts)) = message.result else {
        panic!("{message:?}");
    };
    let versions: Vec<_> = facts
        .kept
        .iter()
        .map(|a| (a.kmip_major, a.kmip_minor))
        .collect();
    let (two, three) = ((Some(2), Some(1)), (Some(3), Some(0)));
    assert_eq!(versions, [two, three, two]);

    // An item under the tag of an attribute, that is not what the attribute
    // is: it would come back as something else, so it does not leave.
    let mut facts = bare_facts();
    let wrong = Ttlv::new(Tag::ActivationDate, Value::Integer(1));
    facts.kept = vec![Attribute::Other(wrong)];
    let error = proto::DescribeKeyReply::new(Ok(facts)).unwrap_err();
    assert!(error.to_string().contains("ActivationDate"), "{error}");
}

// --- What another version sends, and what is broken ---------------------------------

/// The error of an answer to `open` that is these bytes.
fn wrong<T: Debug>(read: Read<T>) -> String {
    read.unwrap_err().to_string()
}

#[test]
fn a_value_that_is_not_known_is_an_error() {
    let error = |kind| {
        let error = proto::BackendError {
            kind,
            detail: Some("new".to_owned()),
        };
        proto::OpenReply {
            result: Some(proto::open_reply::Result::Error(error)),
        }
    };
    assert_eq!(wrong(error(Some(16)).read()), "ErrorKind 16 is not known");
    assert_eq!(wrong(error(Some(0)).read()), "ErrorKind 0 is not known");
    assert_eq!(wrong(error(Some(-1)).read()), "ErrorKind -1 is not known");
    assert_eq!(wrong(error(None).read()), "BackendError.kind is missing");

    let message = proto::CapabilitiesReply::new(capabilities()).unwrap();
    let with = |change: fn(&mut proto::Capabilities)| {
        let mut message = message.clone();
        change(message.capabilities.as_mut().unwrap());
        wrong(message.read())
    };
    assert_eq!(
        with(|c| c.supports[0].call = Some(20)),
        "Call 20 is not known"
    );
    assert_eq!(with(|c| c.derives.push(15)), "DeriveMethod 15 is not known");
    assert_eq!(
        with(|c| c.supports[0].class = Some(0)),
        "KeyClass 0 is not known"
    );
    assert_eq!(with(|c| c.listing = Some(4)), "Listing 4 is not known");
    assert_eq!(
        with(|c| c.keeps.push(0x54_0001)),
        "the KMIP tag 0x540001 is not known"
    );
    assert_eq!(
        with(|c| c.loaded[0].sha256 = Some(vec![0; 31])),
        "LoadedLibrary.sha256 has 31 bytes and not 32"
    );
}

#[test]
fn an_answer_of_a_newer_kind_is_not_taken_for_a_success() {
    // Field 3 of a `oneof` that has two.
    let message = proto::OpenReply::decode(&[0x1A, 0x00][..]).unwrap();
    assert_eq!(wrong(message.read()), "result is missing");
    // Nothing at all.
    assert_eq!(
        wrong(proto::OpenReply::default().read()),
        "result is missing"
    );
    assert_eq!(
        wrong(proto::DestroyKeyReply::default().read()),
        "result is missing"
    );
    // A signature that is neither right nor wrong.
    let verified = proto::Verified { outcome: None };
    let message = proto::VerifyReply {
        result: Some(proto::verify_reply::Result::Verified(verified)),
    };
    assert_eq!(wrong(message.read()), "Verified.outcome is missing");
}

#[test]
fn an_error_says_nothing_of_what_was_in_the_message() {
    let with = |ttlv: Vec<u8>, minor| {
        let kept = proto::Attribute {
            kmip_major: Some(2),
            kmip_minor: Some(minor),
            ttlv: Some(proto::Secret(ttlv.into())),
        };
        let mut message = proto::DescribeKeyReply::new(Ok(bare_facts())).unwrap();
        let Some(proto::describe_key_reply::Result::Facts(facts)) = &mut message.result else {
            panic!();
        };
        facts.kept.push(kept);
        wrong(message.read())
    };
    assert_eq!(with(Vec::new(), 7), "an attribute of KMIP 2.7");
    let error = with(HIDDEN.to_vec(), 1);
    assert!(error.starts_with("Attribute.ttlv at byte "), "{error}");
    // A name whose value is hidden text, and which is no structure.
    let name = Ttlv::new(Tag::Name, Value::TextString("a5a5a5".to_owned()));
    let error = with(kmipkit_plugin::kmipkit::ttlv::encode(&name).unwrap(), 1);
    assert!(!shows_what_is_hidden(&error), "{error}");

    let mut message = proto::OpenRequest::new(&config()).unwrap();
    message.config.as_mut().unwrap().settings = Some(proto::Secret(HIDDEN[..].into()));
    let error = wrong(message.read());
    assert!(error.starts_with("Config.settings: "), "{error}");
    assert!(!shows_what_is_hidden(&error), "{error}");
}

#[test]
fn a_secret_that_is_cut_or_repeated() {
    // It says 1 GiB and has two bytes: refused, and nothing reserved for it.
    let cut = proto::Secret::decode(&[0x0A, 0x80, 0x80, 0x80, 0x80, 0x04, 1, 2][..]);
    assert!(cut.unwrap_err().to_string().contains("ends before"));
    // Not bytes: a number.
    assert!(proto::Secret::decode(&[0x08, 1][..]).is_err());
    // The last one counts, as Protocol Buffers says.
    let twice = proto::Secret::decode(&[0x0A, 2, 1, 2, 0x0A, 1, 3][..]).unwrap();
    assert_eq!(twice.0.as_slice(), [3]);
}

#[test]
fn two_versions_meet_in_the_greeting_and_nowhere_else() {
    let version = |major, minor| ContractVersion { major, minor };
    let (now, next, one) = (version(0, 5), version(0, 6), version(1, 0));
    assert_eq!(now, CONTRACT);
    // The newest of both, whatever the order.
    assert_eq!(agree(&[now, next], &[one, next, now]), Ok(next));
    assert_eq!(agree(&[next, now], &[now]), Ok(now));
    // Near is not the same, and neither is nothing.
    for (ours, theirs) in [([now], vec![next]), ([next], vec![now]), ([now], vec![])] {
        let error = agree(&ours, &theirs).unwrap_err().to_string();
        assert!(
            error.contains(&format!("speaks {} and", ours[0])),
            "{error}"
        );
        let other = theirs
            .first()
            .map_or("none".to_owned(), ToString::to_string);
        assert!(error.ends_with(&format!("the other {other}")), "{error}");
    }

    // The bytes a server or a plugin of 0.1 sends: field 1, with a 0 in
    // its field 1 and a 1 in its field 2.
    let before = version(0, 1);
    let theirs = proto::GreetRequest::decode(&[0x0A, 4, 0x08, 0, 0x10, 1][..]);
    let theirs = theirs.unwrap().read().unwrap();
    assert_eq!(theirs, [before]);
    // This server speaks with that plugin, in 0.1. This plugin does not
    // speak with that server.
    assert_eq!(agree(&SPOKEN, &theirs), Ok(before));
    assert_eq!(agree(&SPOKEN, &info().contract), Ok(CONTRACT));
    for before in [version(0, 2), version(0, 3), version(0, 4)] {
        assert_eq!(agree(&SPOKEN, &[before]), Ok(before));
    }
    let ours = PluginInfo::new("vault", "Example Corp", "1").contract;
    let error = agree(&theirs, &ours).unwrap_err().to_string();
    assert!(
        error.ends_with("this side speaks 0.1 and the other 0.5"),
        "{error}"
    );

    let huge = proto::ContractVersion {
        major: Some(65536),
        minor: Some(0),
    };
    let message = proto::GreetRequest {
        contract: vec![huge],
    };
    assert_eq!(
        wrong(message.read()),
        "ContractVersion.major is more than 65535"
    );
}

/// The messages were written from this version. Another one has other types:
/// it changes `proto/plugin.proto`, the conversion, and then this.
#[test]
fn the_messages_are_those_of_contract_0_5() {
    assert_eq!(CONTRACT.to_string(), "0.5");
}

// --- Sizes ------------------------------------------------------------------------

#[test]
fn the_largest_of_each_message_fits_in_the_largest_message() {
    const DATA: u32 = 1 << 20;
    let largest = largest_message(DATA) as usize;
    let data = vec![1; DATA as usize];
    let largest_ref = || KeyRef(vec![1; KeyRef::MAX_BYTES]);
    let created = || Created::new(largest_ref(), facts());
    let fits = |name: &str, bytes: usize| {
        assert!(bytes <= largest, "{name} has {bytes} bytes");
    };

    with_context(|ctx| {
        let material = Material::clear(KeyClass::Opaque, data.clone());
        let import = ImportKey::new(id(), spec(), CryptographicUsageMask::SIGN, true, material);
        let message = proto::ImportKeyRequest::new(ctx, &import).unwrap();
        fits("ImportKeyRequest", message.encoded_len());

        // The data and the additional data count together, and the IV and the
        // tag are of the room.
        let parameters = parameters();
        let (iv, tag) = ([1; 16], [1; 16]);
        let (aad, rest) = data.split_at(1000);
        let mut crypt = Crypt::new(Direction::Decrypt, &parameters, rest);
        (crypt.iv, crypt.tag, crypt.aad) = (Some(&iv[..]), Some(&tag[..]), Some(aad));
        crypt.step = Step::Continue(StreamRef(vec![1; KeyRef::MAX_BYTES]));
        let message = proto::CryptRequest::new(ctx, &id(), &largest_ref(), &crypt).unwrap();
        fits("CryptRequest", message.encoded_len());

        // So are a public key, a signature and a MAC.
        let stream = || Step::Finish(StreamRef(vec![1; StreamRef::MAX_BYTES]));
        let input = ToSign::Data(&data);
        let mut sign = Sign::new(&parameters, ToSign::Data(&data));
        sign.step = stream();
        let message = proto::SignRequest::new(ctx, &id(), &largest_ref(), &sign).unwrap();
        fits("SignRequest", message.encoded_len());
        let mut verify = Verify::new(aad, &parameters, input, aad);
        verify.step = stream();
        let message = proto::VerifyRequest::new(ctx, &verify).unwrap();
        fits("VerifyRequest", message.encoded_len());
        let mut mac = Mac::new(&parameters, &data);
        mac.step = stream();
        let message = proto::MacRequest::new(ctx, &id(), &largest_ref(), &mac).unwrap();
        fits("MacRequest", message.encoded_len());
        let mut verify = VerifyMac::new(&parameters, &data, &tag);
        verify.step = stream();
        let message = proto::VerifyMacRequest::new(ctx, &id(), &largest_ref(), &verify).unwrap();
        fits("VerifyMacRequest", message.encoded_len());

        let secret = CreateKey::new(id(), spec(), CryptographicUsageMask::DERIVE_KEY, true);
        let request = Encapsulate::new(secret.clone(), &parameters, &data);
        let message = proto::EncapsulateRequest::new(ctx, &request).unwrap();
        fits("EncapsulateRequest", message.encoded_len());
        let mut request = DeriveKey::new(secret.clone(), DeriveMethod::Hmac, &parameters, &data);
        request.salt = Some(&[0; 64]);
        request.iv = Some(&[0; 64]);
        let message = proto::DeriveKeyRequest::new(ctx, &id(), &largest_ref(), &request).unwrap();
        fits("DeriveKeyRequest", message.encoded_len());
        let request = Decapsulate::new(secret, &parameters, &data);
        let message = proto::DecapsulateRequest::new(ctx, &id(), &largest_ref(), &request).unwrap();
        fits("DecapsulateRequest", message.encoded_len());
        let with = UnwrapWith::KeyBlock {
            id: id(),
            key: largest_ref(),
        };
        let usage = CryptographicUsageMask::SIGN;
        let class = KeyClass::Symmetric;
        let request = UnwrapKey::new(id(), class, usage, true, with, data.clone());
        let message = proto::UnwrapKeyRequest::new(ctx, &request).unwrap();
        fits("UnwrapKeyRequest", message.encoded_len());
    });
    let message = proto::WrapKeyReply::new(Ok(Wrapped::new(data.clone()))).unwrap();
    fits("WrapKeyReply", message.encoded_len());
    let encapsulated = Encapsulated::new(created(), data.clone());
    let message = proto::EncapsulateReply::new(Ok(encapsulated)).unwrap();
    fits("EncapsulateReply", message.encoded_len());
    let mut crypted = Crypted::new(data.clone());
    crypted.stream = Some(StreamRef(vec![1; KeyRef::MAX_BYTES]));
    let message = proto::CryptReply::new(Ok(crypted)).unwrap();
    fits("CryptReply", message.encoded_len());
    let message = proto::RandomReply::new(Ok(data.clone().into())).unwrap();
    fits("RandomReply", message.encoded_len());
    let material = Material::clear(KeyClass::Opaque, data);
    let message = proto::ExportKeyReply::new(Ok(material)).unwrap();
    fits("ExportKeyReply", message.encoded_len());

    // What has no data fits in the room alone: also the page `ROOM` speaks
    // of, and not one key more.
    let message = proto::CreateKeyReply::new(Ok(created())).unwrap();
    assert!(message.encoded_len() <= ROOM as usize);
    let page = |keys| {
        let found = Found::new(largest_ref(), Some(id()), bare_facts());
        let page = KeyPage::new(vec![found; keys], Some(Cursor(vec![1; 64])));
        proto::ListKeysReply::new(Ok(page)).unwrap().encoded_len()
    };
    assert!(page(63) <= ROOM as usize);
    assert!(page(64) > ROOM as usize);
}

#[test]
fn the_largest_message_never_passes_the_limit_of_protocol_buffers() {
    assert_eq!(largest_message(0), ROOM);
    assert_eq!(largest_message(1), ROOM + 1);
    assert_eq!(largest_message(LARGEST - ROOM), LARGEST);
    assert_eq!(largest_message(LARGEST - ROOM + 1), LARGEST);
    assert_eq!(largest_message(u32::MAX), LARGEST);
}
