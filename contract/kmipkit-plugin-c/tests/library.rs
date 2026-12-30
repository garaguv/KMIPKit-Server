//! Every call and every field of the contract, through a library in C
//! (`c/every_field.c`), there and back.

mod common;

use std::time::{Duration, Instant};

use common::{context, load};
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Digest};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm,
    KeyFormatType, KeyRoleType, MaskGenerator, PaddingMethod, ProtectionStorageMask,
    RecommendedCurve, RevocationReasonCode, State, Tag,
};
use kmipkit_plugin::{
    AttributeChange, Backend, CONTRACT, Call, CheckMethod, CheckValue, CipherMac, Client, Config,
    Context, CreateKey, Created, Crypt, Crypted, Cursor, Decapsulate, DeriveKey, DeriveMethod,
    DestroyKind, Destroyed, Direction, Encapsulate, Encapsulated, ErrorKind, Feature, Found,
    Health, ImportKey, JoinKey, KeyBlockHeader, KeyClass, KeyFacts, KeyPage, KeyPart, KeyRef,
    KeySpec, Listing, Mac, Maced, Material, Oaep, ObjectId, OptionalBlock, Plugin,
    PseudorandomFunction, Sign, Signed, StateChange, Step, Storage, StreamRef, ToSign, UnwrapKey,
    UnwrapWith, Verified, Verify, VerifyMac, WrapForm, WrapKey, WrapWith, Wrapped,
};

const SETTINGS: &str = "{\"a\": \"ñ\"}";

fn open() -> Box<dyn Backend> {
    static NUMBER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!("every-field-{number}");
    let library = load(&name, "tests/c/every_field.c", &[]).unwrap();
    let info = library.info();
    assert_eq!(
        (&info.name[..], &info.vendor[..], &info.version[..]),
        ("every-field", "Acme ñ", "1.2.3")
    );
    assert_eq!(info.contract, [CONTRACT]);
    let mut config = Config::new(SETTINGS);
    config.core_understands = vec![Feature("core".to_owned())];
    library.open(&config).unwrap()
}

/// The same call twice: with everything, and with nothing that may not be.
struct Two {
    client: Client,
    must: Vec<Feature>,
}

impl Two {
    fn new() -> Two {
        let mut client = Client::new("app", [9; 32], "CN=app", "CN=ca");
        client.username = Some("user".to_owned());
        let must = ["f1", "f2"].map(|name| Feature(name.to_owned())).to_vec();
        Two { client, must }
    }

    fn all(&self) -> Context<'_> {
        let mut all = context();
        all.tenant = "tenant ñ";
        all.client = Some(&self.client);
        all.must = &self.must;
        all
    }
}

fn id(text: &str) -> ObjectId {
    ObjectId(text.to_owned())
}

fn key() -> KeyRef {
    KeyRef(b"key".to_vec())
}

fn stream() -> StreamRef {
    StreamRef(b"stream".to_vec())
}

fn more() -> StreamRef {
    StreamRef(b"STREAM".to_vec())
}

fn private() -> KeySpec {
    let algorithm = Some(CryptographicAlgorithm::Ec.into());
    let mut spec = KeySpec::new(KeyClass::Private, algorithm, 256);
    spec.curve = Some(RecommendedCurve::P256.into());
    spec
}

fn facts_all() -> KeyFacts {
    let mut facts = KeyFacts::new(private(), true);
    facts.public_key = Some(b"public".to_vec());
    facts.digests = vec![
        Digest {
            hashing_algorithm: HashingAlgorithm::Sha256.into(),
            digest_value: Some(b"digest".to_vec()),
            key_format_type: Some(KeyFormatType::Raw.into()),
        },
        Digest {
            hashing_algorithm: HashingAlgorithm::Sha1.into(),
            digest_value: None,
            key_format_type: None,
        },
    ];
    facts.backend_id = Some("slot ñ".to_owned());
    facts.kept = vec![Attribute::State(State::Active.into())];
    facts.parameters = vec![parameters(), CryptographicParameters::new()];
    facts.wrappable = true;
    facts.header = Some(header());
    facts.check_value = Some(CheckValue::new(CheckMethod::Cmac, b"kcv"));
    facts.fingerprint = Some(b"sixteen bytes...".to_vec());
    facts
}

fn header() -> KeyBlockHeader {
    let mut header = KeyBlockHeader::new("P0", 'E');
    (header.version_number, header.exportability) = ("12".to_owned(), 'S');
    let block = |id: &str, data: &str| OptionalBlock {
        id: id.to_owned(),
        data: data.to_owned(),
    };
    header.optional = vec![block("KS", "FFFF"), block("TS", "")];
    header
}

fn facts_none() -> KeyFacts {
    KeyFacts::new(KeySpec::new(KeyClass::Symmetric, None, 8), false)
}

fn parameters() -> CryptographicParameters {
    CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        padding_method: Some(PaddingMethod::Oaep.into()),
        hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        key_role_type: Some(KeyRoleType::Cvk.into()),
        // Two that KMIP does not have go through as they are.
        digital_signature_algorithm: Some(Enumerated::from_value(0x12345)),
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        random_iv: Some(true),
        iv_length: Some(1),
        tag_length: Some(2),
        fixed_field_length: Some(3),
        invocation_field_length: Some(4),
        counter_length: Some(5),
        initial_counter_value: Some(-6),
        salt_length: Some(0),
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(HashingAlgorithm::Sha512.into()),
        p_source: Some(b"p source".to_vec()),
        trailer_field: Some(8),
        kem_algorithm: Some(Enumerated::from_value(0x54321)),
        deterministic: Some(false),
        context_string: Some(b"context".to_vec()),
        input_key_material: Some(b"ikm".into()),
        internal: Some(true),
        external_mu: Some(false),
        random: Some(b"random".into()),
    }
}

#[test]
fn what_the_backend_says_of_itself() {
    let backend = open();
    let can = backend.capabilities();
    let features = ["f1", "f2"].map(|name| Feature(name.to_owned()));
    assert_eq!(can.understands, features);
    assert_eq!(can.storage, Storage::InReference);
    assert_eq!(can.protection, ProtectionStorageMask::HARDWARE);
    assert_eq!((can.max_concurrent, can.max_message_bytes), (3, 4096));
    assert!(can.labels);
    assert_eq!(can.listing, Listing::Since);
    let keeps = [
        Tag::State,
        Tag::CryptographicUsageMask,
        Tag::ContactInformation,
    ];
    assert_eq!(can.keeps, keeps);
    assert_eq!(can.destroy, DestroyKind::Scheduled);
    let calls: Vec<Call> = can.supports.iter().map(|support| support.call).collect();
    let every = [
        Call::CreateKey,
        Call::ImportKey,
        Call::ExportKey,
        Call::Crypt,
        Call::CreateKeyPair,
        Call::Sign,
        Call::Verify,
        Call::Mac,
        Call::VerifyMac,
        Call::Random,
        Call::ListKeys,
        Call::FindKey,
        Call::RefreshRef,
        Call::Encapsulate,
        Call::Decapsulate,
        Call::WrapKey,
        Call::UnwrapKey,
        Call::DeriveKey,
        Call::JoinKey,
    ];
    assert_eq!(calls, every);
    let first = &can.supports[0];
    assert_eq!(first.class, Some(KeyClass::Symmetric));
    assert_eq!(first.algorithm, Some(CryptographicAlgorithm::Aes.into()));
    assert_eq!(first.lengths, [128, 256]);
    let last = &can.supports[14];
    assert_eq!((last.class, last.algorithm), (None, None));
    assert!(last.lengths.is_empty());
    // The library itself, and then what it says.
    assert_eq!(can.loaded.len(), 2);
    assert!(can.loaded[0].path.contains("every-field"));
    assert_ne!(can.loaded[0].sha256, [0; 32]);
    assert_eq!(can.loaded[1].path, "/lib/acme.so");
    assert_eq!(can.loaded[1].sha256, [3; 32]);
    let of_a_vendor = Oaep {
        hash: HashingAlgorithm::Sha512.into(),
        mask_hash: Enumerated::from_value(0x12345),
        p_source: true,
    };
    let known = Oaep::new(HashingAlgorithm::Sha256, HashingAlgorithm::Sha1);
    assert_eq!(can.oaep, [known, of_a_vendor]);
    assert_eq!(
        can.limits,
        [(Call::Decapsulate, 1024), (Call::Random, 4095)]
    );
    let modes = [BlockCipherMode::Ccm.into(), Enumerated::from_value(0x12345)];
    assert_eq!(can.makes_iv, modes);
    assert_eq!(can.identity.as_deref(), Some("cluster ñ"));
    let forms = [
        WrapForm::KeyBlock,
        WrapForm::Rsa,
        WrapForm::AsKept,
        WrapForm::Pkcs8,
    ];
    assert_eq!((&can.wraps[..], &can.unwraps[..]), (&forms[..], &forms[..]));
    assert!(can.headers);
    let macs = [
        CipherMac::cmac(CryptographicAlgorithm::Aes),
        CipherMac::cbc_mac(
            CryptographicAlgorithm::TripleDes,
            Some(KeyRoleType::Mac97973),
        ),
    ];
    assert_eq!(can.cipher_macs[..2], macs);
    assert_eq!(can.cipher_macs.len(), 3);
    let methods = [
        DeriveMethod::Pbkdf2,
        DeriveMethod::Agree,
        DeriveMethod::EmvSessionKey,
    ];
    assert_eq!(can.derives, methods);
    let curves = [
        RecommendedCurve::Secp256k1.into(),
        Enumerated::from_value(0x12345),
    ];
    assert_eq!(can.curves, curves);
    let counter = (DeriveMethod::Counter, PseudorandomFunction::Cmac);
    assert_eq!(can.derives_with, [counter]);

    let soon = Instant::now() + Duration::from_secs(3600);
    let how = || "how it is".to_owned();
    assert_eq!(backend.health(soon), Health::Ok);
    assert_eq!(backend.health(soon), Health::Degraded(how()));
    assert_eq!(backend.health(soon), Health::Down(how()));
}

#[test]
fn the_calls_about_a_key() {
    let backend = open();
    let two = Two::new();
    let (all, none) = (&two.all(), &context());
    let (one, other, key) = (&id("all"), &id("none"), &key());

    assert_eq!(backend.describe_key(all, one, key).unwrap(), facts_all());
    let facts = backend.describe_key(none, other, key).unwrap();
    assert_eq!(facts, facts_none());

    let at = -1_234_567_890_123;
    let destroyed = backend.destroy_key(all, one, key).unwrap();
    assert_eq!(destroyed, Destroyed::Scheduled { at });
    let destroyed = backend.destroy_key(none, other, key).unwrap();
    assert_eq!(destroyed, Destroyed::Now);

    let material = backend.export_key(all, one, key).unwrap();
    let expected = Material::clear(KeyClass::SecretData, b"material");
    assert_eq!(material, expected);
    let material = backend.export_key(none, other, key).unwrap();
    assert_eq!(material, Material::clear(KeyClass::Symmetric, b""));

    let newer = backend.refresh_ref(all, one, key).unwrap();
    assert_eq!(newer, Some(KeyRef(b"newer".to_vec())));
    assert_eq!(backend.refresh_ref(none, other, key).unwrap(), None);

    let revoke = StateChange::Revoke {
        reason: RevocationReasonCode::KeyCompromise.into(),
        compromised_at: Some(-5),
        message: Some("why".to_owned()),
    };
    backend.set_state(all, one, key, &revoke).unwrap();
    for change in [
        StateChange::Activate,
        StateChange::Deactivate,
        StateChange::Revoke {
            reason: RevocationReasonCode::Unspecified.into(),
            compromised_at: None,
            message: None,
        },
    ] {
        backend.set_state(none, other, key, &change).unwrap();
    }

    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let usage = vec![Attribute::CryptographicUsageMask(usage)];
    let change = AttributeChange::new(usage, vec![Tag::ContactInformation]);
    backend.set_attributes(all, one, key, &change).unwrap();
    let change = AttributeChange::new(Vec::new(), Vec::new());
    backend.set_attributes(none, other, key, &change).unwrap();
}

#[test]
fn the_calls_that_leave_or_find_a_key() {
    let backend = open();
    let two = Two::new();
    let (all, none) = (&two.all(), &context());
    let usage = CryptographicUsageMask::SIGN | CryptographicUsageMask::VERIFY;
    let created = |facts| Created::new(KeyRef(b"new".to_vec()), facts);

    let ways = || vec![parameters(), CryptographicParameters::new()];
    let mut request = CreateKey::new(id("all"), private(), usage, true);
    request.parameters = ways();
    request.header = Some(header());
    let done = backend.create_key(all, &request).unwrap();
    assert_eq!(done, created(facts_all()));
    let done = backend.create_key_pair(all, &request).unwrap();
    assert_eq!(done, created(facts_all()));
    let material = Material::clear(KeyClass::Private, b"material");
    let mut request = ImportKey::new(id("all"), private(), usage, true, material);
    request.parameters = ways();
    request.header = Some(header());
    let done = backend.import_key(all, &request).unwrap();
    assert_eq!(done, created(facts_all()));

    let opaque = KeySpec::new(KeyClass::Opaque, None, 8);
    let nothing = CryptographicUsageMask::default();
    let request = CreateKey::new(id("none"), opaque.clone(), nothing, false);
    let done = backend.create_key(none, &request).unwrap();
    assert_eq!(done, created(facts_none()));
    let material = Material::clear(KeyClass::Opaque, b"");
    let request = ImportKey::new(id("none"), opaque, nothing, false, material);
    let done = backend.import_key(none, &request).unwrap();
    assert_eq!(done, created(facts_none()));

    let one = |label| Found::new(KeyRef(b"one".to_vec()), label, facts_all());
    let other = |label| Found::new(KeyRef(b"two".to_vec()), label, facts_none());
    let cursor = Cursor(b"cursor".to_vec());
    let keys = vec![one(Some(id("label"))), other(None)];
    let page = KeyPage::new(keys, Some(cursor.clone()));
    assert_eq!(backend.list_keys(none, None, 5).unwrap(), page);
    let page = backend.list_keys(none, Some(&cursor), 5).unwrap();
    assert_eq!(page, KeyPage::new(Vec::new(), None));
    let keys = vec![one(Some(id("all"))), other(Some(id("all")))];
    assert_eq!(backend.find_key(none, &id("all")).unwrap(), keys);
    assert!(backend.find_key(none, &id("other")).unwrap().is_empty());

    assert_eq!(&backend.random(none, 6).unwrap()[..], b"RANDOM");
}

#[test]
fn the_calls_that_use_a_key_with_long_data() {
    let backend = open();
    let two = Two::new();
    let (all, none) = (&two.all(), &context());
    let (one, other, key) = (&id("all"), &id("none"), &key());
    let (every, no) = (&parameters(), &CryptographicParameters::new());

    let mut request = Crypt::new(Direction::Decrypt, every, b"data");
    request.step = Step::Continue(stream());
    request.iv = Some(b"iv");
    request.aad = Some(b"aad");
    request.tag = Some(b"tag");
    // `checked` asks for an IV of one block only in other modes.
    let done = backend.crypt(all, one, key, &request).unwrap();
    let mut expected = Crypted::new(b"DATA");
    expected.iv = Some(b"IV".to_vec());
    expected.tag = Some(b"TAG".to_vec());
    expected.stream = Some(more());
    assert_eq!(done, expected);
    let mut request = Crypt::new(Direction::Encrypt, no, b"");
    request.aad = Some(b"");
    let done = backend.crypt(none, other, key, &request).unwrap();
    assert_eq!(done, Crypted::new(b""));

    let mut request = Sign::new(every, ToSign::Data(b"data"));
    request.step = Step::Begin;
    let done = backend.sign(all, one, key, &request).unwrap();
    assert_eq!(done, Signed::more(more()));
    let request = Sign::new(no, ToSign::Digest(b"data"));
    let done = backend.sign(none, other, key, &request).unwrap();
    assert_eq!(done, Signed::new(b"SIGNATURE".to_vec()));

    let data = ToSign::Data(b"data");
    let mut request = Verify::new(b"public", every, data, b"signature");
    request.step = Step::Finish(stream());
    assert_eq!(backend.verify(all, &request).unwrap(), Verified::new(true));
    let mut request = Verify::new(b"public", no, data, b"");
    request.step = Step::Begin;
    request.signature = None;
    let done = backend.verify(none, &request).unwrap();
    assert_eq!(done, Verified::more(more()));

    let mut request = Mac::new(every, b"data");
    request.step = Step::Continue(stream());
    let done = backend.mac(all, one, key, &request).unwrap();
    assert_eq!(done, Maced::more(more()));
    let done = backend.mac(none, other, key, &Mac::new(no, b"data"));
    assert_eq!(done.unwrap(), Maced::new(b"MAC"));

    let mut request = VerifyMac::new(every, b"data", b"mac");
    request.step = Step::Finish(stream());
    let done = backend.verify_mac(all, one, key, &request).unwrap();
    assert_eq!(done, Verified::new(false));
    let mut request = VerifyMac::new(no, b"data", b"");
    request.step = Step::Begin;
    request.mac = None;
    let done = backend.verify_mac(none, other, key, &request).unwrap();
    assert_eq!(done, Verified::more(more()));
}

#[test]
fn the_calls_that_share_a_secret() {
    let backend = open();
    let two = Two::new();
    let (all, none, key) = (&two.all(), &context(), &key());
    let (every, no) = (&parameters(), &CryptographicParameters::new());
    let usage = CryptographicUsageMask::SIGN | CryptographicUsageMask::VERIFY;
    let created = |facts| Created::new(KeyRef(b"new".to_vec()), facts);
    let secret = || {
        let mut secret = CreateKey::new(id("all"), private(), usage, true);
        secret.parameters = vec![parameters(), CryptographicParameters::new()];
        secret.header = Some(header());
        secret
    };
    let opaque = KeySpec::new(KeyClass::Opaque, None, 8);
    let nothing = CryptographicUsageMask::default();
    let other = || CreateKey::new(id("none"), opaque.clone(), nothing, false);

    let request = Encapsulate::new(secret(), every, b"public");
    let done = backend.encapsulate(all, &request).unwrap();
    let expected = Encapsulated::new(created(facts_all()), b"DATA".to_vec());
    assert_eq!(done, expected);
    let done = backend.encapsulate(none, &Encapsulate::new(other(), no, b""));
    let expected = Encapsulated::new(created(facts_none()), b"DATA".to_vec());
    assert_eq!(done.unwrap(), expected);

    let request = Decapsulate::new(secret(), every, b"data");
    let done = backend.decapsulate(all, &id("all"), key, &request).unwrap();
    assert_eq!(done, created(facts_all()));
    let request = Decapsulate::new(other(), no, b"");
    let done = backend.decapsulate(none, &id("none"), key, &request);
    assert_eq!(done.unwrap(), created(facts_none()));

    let mut request = DeriveKey::new(secret(), DeriveMethod::Pbkdf2, every, b"data");
    request.iv = Some(b"iv");
    request.salt = Some(b"salt");
    request.iterations = u32::MAX;
    let done = backend.derive_key(all, &id("all"), key, &request).unwrap();
    assert_eq!(done, created(facts_all()));
    let mut request = DeriveKey::new(other(), DeriveMethod::Agree, no, b"");
    request.public_key = Some(b"public");
    let done = backend.derive_key(none, &id("none"), key, &request);
    assert_eq!(done.unwrap(), created(facts_none()));

    let part = |name: &str, key: &[u8]| KeyPart {
        id: id(name),
        key: KeyRef(key.to_vec()),
    };
    let parts = vec![part("one", b"first"), part("two", b"second")];
    let done = backend.join_key(all, &JoinKey::new(secret(), parts.clone()));
    assert_eq!(done.unwrap(), created(facts_all()));
    let done = backend.join_key(none, &JoinKey::new(other(), parts));
    assert_eq!(done.unwrap(), created(facts_none()));
}

#[test]
fn the_calls_that_wrap_and_unwrap() {
    let backend = open();
    let two = Two::new();
    let (all, none) = (&two.all(), &context());
    let (kek, kek_ref) = (|| id("kek"), || KeyRef(b"KEK".to_vec()));
    for with in [
        WrapWith::KeyBlock {
            id: kek(),
            key: kek_ref(),
        },
        WrapWith::Rsa {
            public_key: b"public".to_vec(),
            parameters: parameters(),
        },
        WrapWith::AsKept,
        WrapWith::Pkcs8 {
            id: kek(),
            key: kek_ref(),
        },
    ] {
        let mut request = WrapKey::new(with);
        request.mode_of_use = (request.with.form() == WrapForm::KeyBlock).then_some('E');
        for (ctx, id) in [(all, id("all")), (none, id("none"))] {
            let done = backend.wrap_key(ctx, &id, &key(), &request).unwrap();
            let mut expected = Wrapped::new(b"WRAPPED");
            expected.header = (id.0 == "all").then(header);
            assert_eq!(done, expected);
        }
    }

    let created = |facts| Created::new(KeyRef(b"new".to_vec()), facts);
    for with in [
        UnwrapWith::KeyBlock {
            id: kek(),
            key: kek_ref(),
        },
        UnwrapWith::Rsa {
            id: kek(),
            key: kek_ref(),
            parameters: parameters(),
        },
        UnwrapWith::AsKept,
        UnwrapWith::Pkcs8 {
            id: kek(),
            key: kek_ref(),
        },
    ] {
        let usage = CryptographicUsageMask::SIGN | CryptographicUsageMask::VERIFY;
        let class = KeyClass::Private;
        let mut request = UnwrapKey::new(id("all"), class, usage, true, with, b"wrapped");
        request.spec = Some(private());
        request.parameters = vec![parameters(), CryptographicParameters::new()];
        request.header = Some(header());
        let done = backend.unwrap_key(all, &request).unwrap();
        assert_eq!(done, created(facts_all()));
        let (nothing, with) = (CryptographicUsageMask::default(), request.with);
        let class = KeyClass::Symmetric;
        let request = UnwrapKey::new(id("unsaid"), class, nothing, false, with, b"wrapped");
        let done = backend.unwrap_key(none, &request).unwrap();
        assert_eq!(done, created(facts_none()));
    }
}

/// Two texts that C would read alike do not reach it, nor a number that would
/// be read as "not there".
#[test]
fn what_c_cannot_say_does_not_reach_the_library() {
    let backend = open();
    let (none, key) = (&context(), &key());
    let refused = backend.describe_key(none, &id("none\0x"), key).unwrap_err();
    assert_eq!(refused.kind, ErrorKind::UnsupportedParameters);
    let refused = backend.find_key(none, &id("\0")).unwrap_err();
    assert_eq!(refused.kind, ErrorKind::UnsupportedParameters);
    let mut parameters = CryptographicParameters::new();
    parameters.padding_method = Some(Enumerated::from_value(0));
    let request = Mac::new(&parameters, b"data");
    let refused = backend.mac(none, &id("none"), key, &request).unwrap_err();
    assert_eq!(refused.kind, ErrorKind::UnsupportedParameters);
}

#[test]
fn everything_again_with_the_sanitizers() {
    common::again_with_the_sanitizers();
}
