//! The KMIP bridge against another server that fails on purpose, and this
//! one with the bridge as its plugin: two servers with one key between them.
//!
//! The other server is this one too (`tests/lab/other.rs`), over TLS at a
//! real port. `plugins/kmipkit-plugin-kmip/tests/server.rs` has the tests
//! against the servers of others.

mod lab;

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::{
    DecapsulateRequest, DecapsulateResponse, EncapsulateRequest, EncapsulateResponse,
    EncryptRequest,
};
use kmipkit::spec::{BlockCipherMode, HashingAlgorithm, RecommendedCurve};
use kmipkit_plugin::{
    BackendError, CreateKey, Created, Crypt, Direction, Health, ImportKey, KeyClass, KeySpec, Mac,
    Material, Sign, Step, ToSign, VerifyMac,
};
use kmipkit_plugin_check::{Options, Process, Switch, check_with};
use kmipkit_plugin_kmip::BridgePlugin;
use kmipkit_server_core::door::testing::Authority;
use lab::asks::{kem_private, kem_public};
use lab::makings;
use lab::other::{Fault, Other, each, with_tag};
use lab::*;

type Known = CryptographicAlgorithm;

fn open(other: &Other, more: &[(&str, &str)]) -> Box<dyn Backend> {
    let opened = BridgePlugin.open(&Config::new(other.settings(more)));
    let bridge = opened.expect("the bridge opens");
    // A test that tries what is declared would try nothing without them.
    let capabilities = bridge.capabilities();
    for call in [
        Call::CreateKey,
        Call::CreateKeyPair,
        Call::ImportKey,
        Call::ExportKey,
        Call::Crypt,
        Call::Sign,
        Call::Mac,
        Call::VerifyMac,
        Call::Encapsulate,
        Call::Decapsulate,
    ] {
        assert!(capabilities.declares(call), "{call:?}");
    }
    other.asked();
    bridge
}

/// This server, with the bridge to the other one.
fn near(other: &Other) -> Lab {
    let bridge = open(other, &[]);
    Lab::real(Arc::new(BridgePlugin), bridge, Settings::default())
}

fn ctx() -> Context<'static> {
    within(Duration::from_secs(20))
}

fn within(limit: Duration) -> Context<'static> {
    Context::new(RequestId([0xAB; 16]), Instant::now() + limit)
}

fn id(name: &str) -> ObjectId {
    ObjectId(name.to_owned())
}

fn aes(name: &str) -> CreateKey {
    let spec = KeySpec::new(KeyClass::Symmetric, Some(Known::Aes.into()), 256);
    let uses = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    CreateKey::new(id(name), spec, uses, false)
}

fn hmac(name: &str) -> CreateKey {
    let uses = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
    CreateKey::new(id(name), aes(name).spec, uses, false)
}

fn pair(name: &str) -> CreateKey {
    let mut spec = KeySpec::new(KeyClass::Private, Some(Known::Ec.into()), 256);
    spec.curve = Some(RecommendedCurve::P256.into());
    CreateKey::new(id(name), spec, CryptographicUsageMask::SIGN, false)
}

fn import(name: &str) -> ImportKey {
    let asked = aes(name);
    let material = Material::clear(
        KeyClass::Symmetric,
        b"hunter2hunter2hunter2hunter2 32B".to_vec(),
    );
    ImportKey::new(asked.id, asked.spec, asked.usage, true, material)
}

fn activated(bridge: &dyn Backend, name: &str, created: Created) -> KeyRef {
    let done = bridge.set_state(&ctx(), &id(name), &created.key, &StateChange::Activate);
    done.unwrap();
    created.key
}

fn kind<T>(answer: Result<T, BackendError>) -> Option<ErrorKind> {
    answer.err().map(|failed| failed.kind)
}

fn gcm() -> CryptographicParameters {
    CryptographicParameters::new()
        .cryptographic_algorithm(Known::Aes)
        .block_cipher_mode(BlockCipherMode::Gcm)
        .tag_length(16)
}

#[test]
fn the_bridge_passes_the_checker() {
    let other = Arc::new(Other::new());
    drop(open(&other, &[]));
    let there = Arc::clone(&other);
    let mut options = Options::default();
    options.endurance = Some(Duration::from_secs(10));
    options.switch = Some(Switch::new(move |on| {
        there.away(!on);
        Ok(())
    }));
    // The other server is in this process too, and keeps what it was asked.
    options.process = Process::Unknown;
    let report = check_with(&BridgePlugin, &Config::new(other.settings(&[])), &options);
    println!("{report}");
    assert!(report.passed(), "{report}");
    assert_eq!(
        other.there(),
        0,
        "the checker destroyed all, and both halves of a pair"
    );
}

/// The two operations of KMIP 3.0, through this server and the other one: the
/// secret is the same, and nothing is left there of the public key that was
/// lent.
#[test]
fn a_secret_is_shared_through_the_other_server() {
    let v = Version::V3_0;
    let other = Other::new();
    let lab = near(&other);
    let (public, private) = (kem_public(&lab, vec![]), kem_private(&lab, vec![]));
    let there = other.there();
    let request = EncapsulateRequest {
        unique_identifier: Identifier::Id(public),
        cryptographic_parameters: None,
        attributes: None,
    };
    let encapsulate = || {
        let item = RequestBatchItem::new(Operation::Encapsulate, request.encode(v).unwrap());
        let fields = lab.one("lab", v, item)?;
        Ok::<_, ResultReason>(EncapsulateResponse::decode(&fields, v).unwrap())
    };
    let made = encapsulate().unwrap();
    assert_eq!(other.there(), there + 1);
    let decapsulate = |data: Vec<u8>| {
        let request = DecapsulateRequest {
            unique_identifier: Identifier::Id(private.clone()),
            cryptographic_parameters: None,
            data: data.into(),
            attributes: None,
        };
        let item = RequestBatchItem::new(Operation::Decapsulate, request.encode(v).unwrap());
        let fields = lab.one("lab", v, item)?;
        Ok::<_, ResultReason>(DecapsulateResponse::decode(&fields, v).unwrap())
    };
    let shared = decapsulate(made.data.to_vec()).unwrap();
    assert_eq!(other.there(), there + 2);
    let bytes = |id: &Identifier| {
        let object = lab.get(v, &id.to_string(), None).unwrap();
        object.key_bytes().unwrap().to_vec()
    };
    let secret = bytes(&made.unique_identifier);
    assert_eq!(secret.len(), 256);
    assert_eq!(bytes(&shared.unique_identifier), secret);

    let refused = decapsulate(vec![1; 255]).unwrap_err();
    assert_eq!(refused, ResultReason::CryptographicFailure);
    // An answer that is lost: the journal finds the secret, and destroys it.
    other.next(Operation::Encapsulate, Fault::AnswerLost);
    let refused = encapsulate().unwrap_err();
    assert_eq!(refused, ResultReason::ProtectionStorageUnavailable);
    lab.later(1000);
    lab.core.pass();
    assert_eq!(other.there(), there + 2);
    lab.settled();
}

/// A key of ML-KEM in the other server, which the bridge reads in KMIP 2.1
/// too, where its algorithm has no name. The checker tries what is shared with
/// it, and here are its facts and the answers that are lost.
#[test]
fn a_key_of_ml_kem_is_one_that_an_older_version_does_not_name() {
    if openssl::version::number() < 0x3050_0000 {
        return;
    }
    let other = Other::new();
    let bridge = open(&other, &[]);
    let set = kmipkit_plugin_check::ml_kem::SETS[1];
    let example = |name| kmipkit_plugin_check::ml_kem::example(set, name);
    let spec = KeySpec::new(KeyClass::Private, Some(Known::MlKem768.into()), 19200);
    let usage = CryptographicUsageMask::KEY_AGREEMENT;
    let made = CreateKey::new(id("made"), spec.clone(), usage, true);
    let pair = bridge.create_key_pair(&ctx(), &made).unwrap();
    assert_eq!(pair.facts.spec, spec);
    assert!(pair.facts.public_key.is_some());

    // One that comes has no public object there.
    let pkcs8 = kmipkit_plugin_check::ml_kem::pkcs8(set, &[], &example("dk"));
    let material = Material::clear(KeyClass::Private, pkcs8.clone());
    let brought = ImportKey::new(id("brought"), spec.clone(), usage, true, material);
    let brought = bridge.import_key(&ctx(), &brought).unwrap();
    assert_eq!(brought.facts.spec, spec);
    let out = bridge.export_key(&ctx(), &id("brought"), &brought.key);
    assert_eq!(out.unwrap().bytes.as_slice(), pkcs8);

    // Listed and found, by a call that has no reference of it.
    let listed = bridge.list_keys(&ctx(), None, 100).unwrap().keys;
    assert_eq!(listed.len(), 2);
    for (name, key) in [("made", &pair), ("brought", &brought)] {
        let facts = bridge.describe_key(&ctx(), &id(name), &key.key).unwrap();
        assert_eq!(facts.spec, spec, "{name}");
        let found = bridge.find_key(&ctx(), &id(name)).unwrap();
        let named = |found: &&kmipkit_plugin::Found| found.id == Some(id(name));
        for found in found.iter().chain(listed.iter().find(named)) {
            assert_eq!(found.facts.spec, spec, "{name}");
        }
        assert_eq!(found.len(), 1, "{name}");
    }

    // Asked for in KMIP 3.0, and what is lost is unknown all the same.
    let there = other.there();
    let mut lost = made.clone();
    lost.id = id("lost");
    other.next(Operation::CreateKeyPair, Fault::AnswerLost);
    let answer = bridge.create_key_pair(&ctx(), &lost);
    assert_eq!(kind(answer), Some(ErrorKind::OutcomeUnknown));
    for found in bridge.find_key(&ctx(), &id("lost")).unwrap() {
        bridge.destroy_key(&ctx(), &id("lost"), &found.key).unwrap();
    }
    assert_eq!(other.there(), there);
    for (name, key) in [("made", pair), ("brought", brought)] {
        bridge.destroy_key(&ctx(), &id(name), &key.key).unwrap();
    }
    assert_eq!(other.there(), 0);
}

/// One that is destroyed between the two versions it is read in is not there,
/// and the others are.
#[test]
fn a_key_of_ml_kem_that_goes_while_it_is_read_is_not_there() {
    if openssl::version::number() < 0x3050_0000 {
        return;
    }
    let other = Other::new();
    let bridge = open(&other, &[]);
    let set = kmipkit_plugin_check::ml_kem::SETS[1];
    let key = kmipkit_plugin_check::ml_kem::example(set, "dk");
    let pkcs8 = kmipkit_plugin_check::ml_kem::pkcs8(set, &[], &key);
    let brought = ImportKey::new(
        id("brought"),
        KeySpec::new(KeyClass::Private, Some(Known::MlKem768.into()), 19200),
        CryptographicUsageMask::KEY_AGREEMENT,
        true,
        Material::clear(KeyClass::Private, pkcs8),
    );
    bridge.import_key(&ctx(), &brought).unwrap();
    bridge.create_key(&ctx(), &aes("stays")).unwrap();

    // What it says in KMIP 3.0, of any of so many answers.
    let goes = |answers| {
        for _ in 0..answers {
            let gone = Fault::Answers(|message| {
                let mut newer = false;
                each(message, &mut |item| {
                    newer |= item.tag == Tag::ProtocolVersionMajor
                        && item.value == ttlv::Value::Integer(3);
                });
                if newer {
                    with_tag(message, Tag::State, |value| {
                        *value = ttlv::Value::Enumeration(State::Destroyed.value());
                        true
                    });
                }
            });
            other.next(Operation::GetAttributes, gone);
        }
    };
    goes(3);
    let listed = bridge.list_keys(&ctx(), None, 100).unwrap().keys;
    let names: Vec<_> = listed.into_iter().map(|found| found.id).collect();
    assert_eq!(names, [Some(id("stays"))]);
    goes(2);
    let found = bridge.find_key(&ctx(), &id("brought")).unwrap();
    assert!(found.is_empty());
    // Every one of them happened, and it was there all the time.
    other.asked();
    let found = bridge.find_key(&ctx(), &id("brought")).unwrap();
    assert_eq!(found.len(), 1);
}

/// A pair whose public key this side does not read, as one of Ed25519, is
/// listed and found without it, hides no other key, and can be destroyed whole.
#[test]
fn a_public_key_that_is_not_read_does_not_hide_the_others() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    bridge.create_key_pair(&ctx(), &pair("pair")).unwrap();
    bridge.create_key(&ctx(), &aes("aes")).unwrap();
    let there = other.there();
    fn given(message: &mut ttlv::Ttlv, x509: &[u8]) {
        each(message, &mut |item| {
            if item.tag == Tag::KeyFormatType {
                item.value = ttlv::Value::Enumeration(KeyFormatType::X509.value());
            } else if item.tag == Tag::KeyMaterial {
                item.value = ttlv::Value::ByteString(x509.to_vec());
            }
        });
    }
    let of_ed25519: fn(&mut ttlv::Ttlv) = |message| {
        let head = b"\x30\x2A\x30\x05\x06\x03\x2B\x65\x70\x03\x21\x00";
        given(message, &[&head[..], &[7; 32]].concat());
    };
    let of_nothing: fn(&mut ttlv::Ttlv) = |message| given(message, b"no key");
    for strange in [of_ed25519, of_nothing] {
        other.next(Operation::Get, Fault::Answers(strange));
        let listed = bridge.list_keys(&ctx(), None, 100).unwrap().keys;
        assert_eq!(listed.len(), 2);
        other.next(Operation::Get, Fault::Answers(strange));
        let found = bridge.find_key(&ctx(), &id("pair")).unwrap();
        assert_eq!(found.len(), 1);
        let named = listed.iter().filter(|found| found.id == Some(id("pair")));
        for found in named.chain(&found) {
            assert_eq!(found.facts.spec.class, KeyClass::Private);
            assert_eq!(found.facts.public_key, None);
        }
    }
    other.asked();
    other.next(Operation::Get, Fault::Answers(of_ed25519));
    let found = bridge.find_key(&ctx(), &id("pair")).unwrap().remove(0);
    bridge.destroy_key(&ctx(), &id("pair"), &found.key).unwrap();
    assert_eq!(other.there(), there - 2);
}

/// Every kind but `OutcomeUnknown` promises that nothing changed: each
/// request of each call is lost, and its answer, and what is said is looked
/// at in the other server.
#[test]
fn an_answer_that_is_lost_is_unknown_only_if_something_may_have_changed() {
    use ErrorKind::{OutcomeUnknown as Unknown, Unavailable};
    use Operation as O;
    let other = Other::new();
    let bridge = open(&other, &[]);
    let of_a_pair = |name: &str| bridge.create_key_pair(&ctx(), &pair(name));
    let of_a_key = |name: &str| bridge.create_key(&ctx(), &aes(name));
    let of_an_import = |name: &str| bridge.import_key(&ctx(), &import(name));
    type Make<'a> = &'a dyn Fn(&str) -> Result<Created, BackendError>;
    let makes: [(Make<'_>, O, usize); 3] = [
        (&of_a_key, O::Create, 1),
        (&of_a_pair, O::CreateKeyPair, 2),
        (&of_an_import, O::Register, 1),
    ];
    for (make, operation, objects) in makes {
        // The Locate that comes before only reads.
        for fault in [Fault::RequestLost, Fault::AnswerLost] {
            other.next(O::Locate, fault);
            assert_eq!(kind(make("lost")), Some(Unavailable), "{operation:?}");
            assert_eq!(other.there(), 0);
        }
        for (fault, left) in [(Fault::RequestLost, 0), (Fault::AnswerLost, objects)] {
            other.next(operation, fault);
            let lost = make("lost").unwrap_err();
            assert_eq!(lost.kind, Unknown, "{operation:?}");
            assert!(!format!("{lost:?}").contains("hunter2"), "{lost:?}");
            assert_eq!(other.there(), left);
            // The server looks for it by its label, and destroys it.
            let found = bridge.find_key(&ctx(), &id("lost")).unwrap();
            assert_eq!(found.len(), left.min(1));
            for found in found {
                assert_eq!(kind(make("lost")), Some(ErrorKind::AlreadyExists));
                bridge.destroy_key(&ctx(), &id("lost"), &found.key).unwrap();
            }
            assert_eq!(other.there(), 0, "{operation:?}");
        }
        // It was made, and the answer to the question of what it is, is
        // lost: undone, and nothing changed.
        other.next(O::GetAttributes, Fault::AnswerLost);
        assert_eq!(kind(make("lost")), Some(Unavailable), "{operation:?}");
        assert_eq!(other.there(), 0, "{operation:?}");
        // Nor can it be undone.
        other.next(O::GetAttributes, Fault::AnswerLost);
        other.next(O::Destroy, Fault::RequestLost);
        assert_eq!(kind(make("lost")), Some(Unknown), "{operation:?}");
        assert_eq!(other.there(), objects);
        let [left] = &bridge.find_key(&ctx(), &id("lost")).unwrap()[..] else {
            panic!("what was not undone is not found once");
        };
        bridge.destroy_key(&ctx(), &id("lost"), &left.key).unwrap();

        // To destroy it. It is asked again whether it is there: an answer
        // that is lost is then known.
        let created = make("gone").unwrap();
        let destroy = || bridge.destroy_key(&ctx(), &id("gone"), &created.key);
        other.next(O::Destroy, Fault::RequestLost);
        assert_eq!(kind(destroy()), Some(Unknown));
        assert_eq!(other.there(), objects);
        for _ in 0..objects {
            other.next(O::Destroy, Fault::AnswerLost);
        }
        destroy().unwrap();
        assert_eq!(other.there(), 0);
        destroy().unwrap();
        let gone = bridge.describe_key(&ctx(), &id("gone"), &created.key);
        assert_eq!(kind(gone), Some(ErrorKind::KeyNotFound));
        other.asked();
    }

    let created = of_a_key("state").unwrap();
    let activate = || {
        let change = StateChange::Activate;
        bridge.set_state(&ctx(), &id("state"), &created.key, &change)
    };
    for (fault, state) in [
        (Fault::RequestLost, State::PreActive),
        (Fault::AnswerLost, State::Active),
    ] {
        other.next(O::Activate, fault);
        assert_eq!(kind(activate()), Some(Unknown));
        assert_eq!(other.lab.state(&other.named("state")), state);
    }
    // What only reads or uses changed nothing, arrived or not.
    let parameters = gcm();
    let encrypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
    for (operation, fault) in [
        (O::Encrypt, Fault::RequestLost),
        (O::Encrypt, Fault::AnswerLost),
        (O::GetAttributes, Fault::AnswerLost),
    ] {
        other.next(operation, fault);
        let used = bridge.crypt(&ctx(), &id("state"), &created.key, &encrypt);
        let described = bridge.describe_key(&ctx(), &id("state"), &created.key);
        let said = [kind(used), kind(described)];
        assert!(said.contains(&Some(Unavailable)), "{said:?}");
        assert!(said.contains(&None), "{said:?}");
    }
    other.asked();
}

/// A server that says nothing does not keep a call after its deadline.
#[test]
fn a_silent_server_does_not_keep_a_call() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    let limit = Duration::from_secs(1);
    for (operation, said) in [
        (Operation::Locate, ErrorKind::Unavailable),
        (Operation::Create, ErrorKind::OutcomeUnknown),
    ] {
        other.next(operation, Fault::Silence);
        let start = Instant::now();
        let answer = bridge.create_key(&within(limit), &aes("silence"));
        assert_eq!(kind(answer), Some(said), "{operation:?}");
        assert!(start.elapsed() < limit * 3, "{:?}", start.elapsed());
    }
    assert_eq!(bridge.find_key(&ctx(), &id("silence")).unwrap().len(), 1);
    other.next(Operation::Query, Fault::Silence);
    assert!(matches!(
        bridge.health(Instant::now() + limit),
        Health::Down(_)
    ));
    assert_eq!(bridge.health(Instant::now() + limit), Health::Ok);
}

/// The other server goes away and comes back, and nobody starts anything.
#[test]
fn a_server_that_goes_away_and_comes_back() {
    let other = Other::new();
    let near = near(&other);
    let key = near.create().unwrap();
    near.activate(&key).unwrap();
    other.away(true);
    assert!(matches!(near.core.pass(), Health::Down(_)));
    let refused = near.create().unwrap_err();
    assert_eq!(refused, ResultReason::ProtectionStorageUnavailable);
    // What only the catalogue answers goes on.
    assert_eq!(near.state(&key), State::Active);
    other.away(false);
    assert_eq!(near.core.pass(), Health::Ok);
    near.create().unwrap();
    near.settled();

    // While it is away, a bridge does not open: it is a matter of time.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port().to_string();
    drop(closed);
    let settings = Config::new(other.settings(&[("port", &port)]));
    let refused = BridgePlugin.open(&settings).err().unwrap();
    assert_eq!(refused.kind, ErrorKind::Unavailable, "{refused}");
}

/// Who the two are is looked at always, and what is wrong with it is said.
#[test]
fn a_certificate_that_is_not_the_one_is_refused() {
    let other = Other::new();
    let not_open = |other: &Other, more: &[(&str, &str)]| {
        let refused = BridgePlugin.open(&Config::new(other.settings(more)));
        let refused = refused.err().expect("it opened");
        println!("bridge: {refused}");
        refused
    };
    let refused = |other: &Other, more: &[(&str, &str)]| {
        assert_eq!(not_open(other, more).kind, ErrorKind::BadSettings);
    };
    // Another name than the one of its certificate.
    refused(&other, &[("server_name", "\"kms.example.com\"")]);
    // An authority that did not sign it.
    let stranger = Authority::new("an authority");
    let elsewhere = Other::presenting(Authority::new("another"), &stranger.issue("a stranger"));
    refused(&elsewhere, &[]);
    // It ended.
    let authority = Authority::new("an authority");
    let ended = authority.issue_for("the other server", (-3, -2));
    refused(&Other::presenting(authority, &ended), &[]);
    // That of the bridge ended, or is of somebody else.
    let named = |name: &str| {
        let settings = other.settings(&[]);
        let place = settings.find("/bridge.pem").unwrap();
        let folder = &settings[..place][settings[..place].rfind('"').unwrap()..];
        (
            format!("{folder}/{name}.pem\""),
            format!("{folder}/{name}.key\""),
        )
    };
    other.write(&other.authority.issue_for("the bridge", (-3, -2)), "ended");
    other.write(&stranger.issue("the bridge"), "stranger");
    for name in ["ended", "stranger"] {
        let (certificate, key) = named(name);
        let files = [
            ("certificate_file", certificate.as_str()),
            ("key_file", &key),
        ];
        // With TLS 1.3 the other server says so after the handshake, and
        // its alert may be lost with the connection. Then the words say it.
        let refused = not_open(&other, &files);
        let said = refused.detail.contains("does not take the certificate");
        let lost = refused.kind == ErrorKind::Unavailable && said;
        assert!(lost || refused.kind == ErrorKind::BadSettings, "{refused}");
    }
    // A file that is not there.
    refused(&other, &[("server_ca_file", "\"/no/such/file\"")]);
    open(&other, &[]);
}

/// The other server has a right to change its keys, and this one is not
/// told. It does not say what is not so when it finds out.
#[test]
fn a_key_that_changed_in_the_other_server() {
    let other = Other::new();
    let near = near(&other);
    let encrypt = |key: &str| {
        let request = EncryptRequest {
            unique_identifier: Some(Identifier::Id(key.to_owned())),
            cryptographic_parameters: Some(gcm()),
            data: Some(b"data".to_vec().into()),
            ..EncryptRequest::default()
        };
        let request = request.encode(Version::V2_1).unwrap();
        let item = RequestBatchItem::new(Operation::Encrypt, request);
        near.one("lab", Version::V2_1, item).map(drop)
    };
    let made = || {
        let key = near.create().unwrap();
        near.activate(&key).unwrap();
        encrypt(&key).unwrap();
        (other.named(&key), key)
    };
    let revoke = |there: &str, code| {
        let revoked = other.lab.revoke(Version::V2_1, there, Some(code), None);
        revoked.unwrap();
    };

    // Destroyed there: it cannot be used, and to destroy it here ends well.
    let (there, key) = made();
    revoke(&there, RevocationReasonCode::Unspecified);
    other.lab.destroy(&there).unwrap();
    // The other server says that it is not in the state for it; the bridge
    // looks, and says that it is gone.
    let refused = encrypt(&key).unwrap_err();
    assert_eq!(refused, ResultReason::KeyValueNotPresent);
    assert_eq!(near.state(&key), State::Active, "nobody told the catalogue");
    // A destroyed key may still be found to be compromised, there as here.
    near.revoke(
        Version::V2_1,
        &key,
        Some(RevocationReasonCode::KeyCompromise),
        None,
    )
    .unwrap();
    assert_eq!(other.lab.state(&there), State::DestroyedCompromised);
    near.destroy(&key).unwrap();
    assert_eq!(near.state(&key), State::DestroyedCompromised);

    // Revoked there: both apply their rules, and the one that says no wins.
    let (there, key) = made();
    revoke(&there, RevocationReasonCode::KeyCompromise);
    let refused = encrypt(&key).unwrap_err();
    assert_eq!(refused, ResultReason::WrongKeyLifecycleState);
    near.revoke(
        Version::V2_1,
        &key,
        Some(RevocationReasonCode::KeyCompromise),
        None,
    )
    .unwrap();
    // The other server does not revoke it twice, so the row of the journal is
    // open until this one reads that the key is Compromised there.
    assert_eq!(near.phases().last().unwrap(), "open");
    near.pass();
    assert_eq!(near.phases().last().unwrap(), "done");
    near.destroy(&key).unwrap();
    assert_eq!(near.state(&key), State::DestroyedCompromised);

    // Destroyed there before it was ever used here.
    let key = near.create().unwrap();
    other.lab.destroy(&other.named(&key)).unwrap();
    near.destroy(&key).unwrap();
    assert_eq!(near.state(&key), State::Destroyed);

    // Active there, and not here: this server does not destroy it, and says
    // that it is not done.
    let key = near.create().unwrap();
    let there = other.named(&key);
    other.lab.activate(&there).unwrap();
    let refused = near.destroy(&key).unwrap_err();
    assert_eq!(refused, ResultReason::WrongKeyLifecycleState);
    assert_eq!(other.lab.state(&there), State::Active);
}

/// Every call about a key that is gone answers `KeyNotFound`, and a server
/// may apply another of its rules before it looks: Cosmian KMS 5.30.0 says
/// of a key that was made to stay, and is destroyed, that it does not
/// leave. The bridge looks at the key after a refusal that is about the
/// key, and after no other.
#[test]
fn a_refusal_about_a_key_that_is_gone_says_that_it_is_gone() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    let asked = || -> Vec<Operation> {
        let asked = other.asked().into_iter();
        asked.map(|(operation, _)| operation).collect()
    };
    let not_extractable: fn(&mut ttlv::Ttlv) = |message| {
        with_tag(message, Tag::ResultReason, |value| {
            *value = ttlv::Value::Enumeration(ResultReason::NotExtractable.value());
            true
        });
    };
    let denied: fn(&mut ttlv::Ttlv) = |message| {
        with_tag(message, Tag::ResultReason, |value| {
            *value = ttlv::Value::Enumeration(ResultReason::PermissionDenied.value());
            true
        });
    };
    let parameters = gcm();

    let created = bridge.create_key(&ctx(), &aes("gone")).unwrap();
    let (name, key) = (id("gone"), &created.key);
    other.lab.destroy(&other.named("gone")).unwrap();
    asked();

    other.next(Operation::Get, Fault::Answers(not_extractable));
    let exported = bridge.export_key(&ctx(), &name, key);
    assert_eq!(kind(exported), Some(ErrorKind::KeyNotFound));
    assert_eq!(asked(), [Operation::Get, Operation::GetAttributes]);

    other.next(Operation::Encrypt, Fault::Answers(denied));
    let encrypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
    let encrypted = bridge.crypt(&ctx(), &name, key, &encrypt);
    assert_eq!(kind(encrypted), Some(ErrorKind::KeyNotFound));
    // And what this server says of it by itself, which is its state.
    let change = bridge.set_state(&ctx(), &name, key, &StateChange::Activate);
    assert_eq!(kind(change), Some(ErrorKind::KeyNotFound));
    asked();

    // A key that is there: what the other server said stands, one request
    // later.
    let created = bridge.create_key(&ctx(), &aes("stays")).unwrap();
    asked();
    let exported = bridge.export_key(&ctx(), &id("stays"), &created.key);
    assert_eq!(kind(exported), Some(ErrorKind::NotExtractable));
    assert_eq!(asked(), [Operation::Get, Operation::GetAttributes]);

    // A refusal that is not about the key costs no request more.
    let key = activated(&*bridge, "stays", created);
    let encrypted = bridge.crypt(&ctx(), &id("stays"), &key, &encrypt).unwrap();
    asked();
    let mut tag = encrypted.tag.as_deref().unwrap().to_vec();
    tag[0] ^= 1;
    let mut decrypt = Crypt::new(Direction::Decrypt, &parameters, &encrypted.data);
    decrypt.iv = encrypted.iv.as_deref();
    decrypt.tag = Some(&tag);
    let decrypted = bridge.crypt(&ctx(), &id("stays"), &key, &decrypt);
    assert_eq!(kind(decrypted), Some(ErrorKind::CryptoFailure));
    assert_eq!(asked(), [Operation::Decrypt]);
}

/// The two rules of the journal, with a pair that is two objects there.
#[test]
fn the_journal_leaves_nothing_in_the_other_server() {
    let other = Other::new();
    let near = near(&other);
    makings::a_key_that_is_made_and_not_saved_is_not_left(&near);
    assert_eq!(other.there(), 0);
    makings::a_destruction_that_is_cut_is_finished(&near);
    assert_eq!(other.there(), 0);
    makings::a_key_is_born_active_or_is_not_left(&near);
    assert_eq!(other.there(), 0);
    makings::a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one(&near);
    makings::an_import_that_is_cut_leaves_what_there_was_or_the_new_object(&near);
    assert_eq!(other.there(), 0);
    makings::the_comparison_is_right_about_every_key(&near);
    assert_eq!(other.there(), 0);
    makings::a_key_the_backend_had_is_adopted_once(&near);
    assert_eq!(other.there(), 0);
}

/// And cut on the way to the other server, not on the way to the plugin.
#[test]
fn the_journal_settles_what_the_network_lost() {
    use Operation as O;
    let other = Other::new();
    let near = near(&other);
    for (name, make) in makings::makings(&near) {
        let operation = match name {
            "create_key" => O::Create,
            "create_key_pair" => O::CreateKeyPair,
            _ => O::Register,
        };
        for fault in [Fault::RequestLost, Fault::AnswerLost] {
            other.next(operation, fault);
            let refused = make(&near).unwrap_err();
            let away = [
                ResultReason::ProtectionStorageUnavailable,
                ResultReason::PrivateProtectionStorageUnavailable,
            ];
            assert!(away.contains(&refused), "{refused:?}");
            assert_eq!(near.phases().last().unwrap(), "open");
            near.pass();
            assert_eq!(other.there(), 0, "{name}");
        }
        let key = make(&near).unwrap();
        other.next(O::Destroy, Fault::RequestLost);
        near.destroy(&key).unwrap_err();
        assert_ne!(other.there(), 0);
        near.pass();
        assert_eq!(other.there(), 0, "{name}");
        // Cut between the two of a pair.
        let key = make(&near).unwrap();
        if other.there() == 2 {
            other.next(O::Destroy, Fault::Answers(|_| ()));
            other.next(O::Destroy, Fault::RequestLost);
            near.destroy(&key).unwrap_err();
            assert_eq!(other.there(), 1);
            near.pass();
        } else {
            near.destroy(&key).unwrap();
        }
        assert_eq!(other.there(), 0, "{name}");
    }
    // A change of state: the row is settled with what the other one has.
    for (fault, state) in [
        (Fault::AnswerLost, State::Active),
        (Fault::RequestLost, State::PreActive),
    ] {
        let key = near.create().unwrap();
        other.next(O::Activate, fault);
        near.activate(&key).unwrap_err();
        near.pass();
        assert_eq!(near.state(&key), state);
        assert_eq!(other.lab.state(&other.named(&key)), state);
    }
    near.settled();
}

/// The undo of a pair that is cut between its two objects: the journal has
/// no reference, and finds the private one by its name.
#[test]
fn a_pair_that_is_undone_by_half_is_found_again() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    let settings = Settings {
        journal_look_for: Duration::ZERO,
        ..Settings::default()
    };
    let near = Lab::real(Arc::new(BridgePlugin), bridge, settings);
    let denied: fn(&mut ttlv::Ttlv) = |message| {
        with_tag(message, Tag::ResultReason, |value| {
            *value = ttlv::Value::Enumeration(ResultReason::PermissionDenied.value());
            true
        });
    };
    // What the other server says of a public object that is destroyed.
    for says in [|_: &mut ttlv::Ttlv| (), denied] {
        // The object is not saved, so the pair is undone.
        near.store.fail_at(4);
        other.next(Operation::Destroy, Fault::Answers(|_| ()));
        other.next(Operation::Destroy, Fault::RequestLost);
        makings::pair(&near).unwrap_err();
        near.store.fail_at(0);
        assert_eq!(other.there(), 1);
        assert_eq!(near.phases().last().unwrap(), "open");

        other.next(Operation::Get, Fault::Answers(says));
        near.pass();
        assert_eq!(other.there(), 0);
        near.settled();
        other.asked();
    }
}

/// What `find_key` gives, the server destroys: a key the other server gives
/// for a name it has not is not given.
#[test]
fn a_key_with_another_name_is_not_found() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    bridge.create_key(&ctx(), &aes("mine")).unwrap();
    let found = || bridge.find_key(&ctx(), &id("mine")).unwrap().len();
    assert_eq!(found(), 1);
    // As if the *Locate* had not looked at the name.
    other.next(
        Operation::GetAttributes,
        Fault::Answers(|message| {
            with_tag(message, Tag::NameValue, |value| {
                *value = ttlv::Value::TextString("of somebody else".to_owned());
                true
            });
        }),
    );
    assert_eq!(found(), 0);
    other.asked();
}

/// What the other server makes is looked at before it is anybody's.
#[test]
fn an_answer_that_is_not_what_was_asked_is_not_given() {
    use Operation as O;
    let other = Other::new();
    let bridge = open(&other, &[]);
    let refuses = |operation, change: fn(&mut ttlv::Ttlv), make: &dyn Fn() -> Option<ErrorKind>| {
        other.next(operation, Fault::Answers(change));
        assert_eq!(make(), Some(ErrorKind::UnsupportedParameters));
        assert_eq!(other.there(), 0, "it is undone");
    };
    let key = || kind(bridge.create_key(&ctx(), &aes("key")));
    let two = || kind(bridge.create_key_pair(&ctx(), &pair("key")));
    for make in [&key as &dyn Fn() -> Option<ErrorKind>, &two] {
        // It says that the key may leave, or does not say.
        refuses(
            O::GetAttributes,
            |message| {
                with_tag(message, Tag::Extractable, |value| {
                    *value = ttlv::Value::Boolean(true);
                    true
                });
            },
            make,
        );
        refuses(
            O::GetAttributes,
            |message| with_tag(message, Tag::Extractable, |_| false),
            make,
        );
    }
    // Another size.
    refuses(
        O::GetAttributes,
        |message| {
            with_tag(message, Tag::CryptographicLength, |value| {
                *value = ttlv::Value::Integer(128);
                true
            });
        },
        &key,
    );

    // A signature that is not one.
    let created = bridge.create_key_pair(&ctx(), &pair("signs")).unwrap();
    let signs = activated(&*bridge, "signs", created);
    let parameters = CryptographicParameters::new()
        .cryptographic_algorithm(Known::Ec)
        .hashing_algorithm(HashingAlgorithm::Sha256);
    let sign = || {
        let request = Sign::new(&parameters, ToSign::Data(b"data"));
        bridge.sign(&ctx(), &id("signs"), &signs, &request)
    };
    sign().unwrap();
    other.next(
        O::Sign,
        Fault::Answers(|message| {
            with_tag(message, Tag::SignatureData, |value| {
                if let ttlv::Value::ByteString(bytes) = value {
                    *bytes.last_mut().unwrap() ^= 1;
                }
                true
            });
        }),
    );
    assert_eq!(kind(sign()), Some(ErrorKind::UnsupportedParameters));

    // An IV it chose and does not say, and a tag it does not give.
    let created = bridge.create_key(&ctx(), &aes("aes")).unwrap();
    let key = activated(&*bridge, "aes", created);
    let parameters = gcm();
    let encrypt = |step| {
        let mut request = Crypt::new(Direction::Encrypt, &parameters, b"data");
        request.step = step;
        bridge.crypt(&ctx(), &id("aes"), &key, &request)
    };
    let no_iv: fn(&mut ttlv::Ttlv) = |message| with_tag(message, Tag::IvCounterNonce, |_| false);
    let no_tag: fn(&mut ttlv::Ttlv) =
        |message| with_tag(message, Tag::AuthenticatedEncryptionTag, |_| false);
    for change in [no_iv, no_tag] {
        other.next(O::Encrypt, Fault::Answers(change));
        assert_eq!(kind(encrypt(Step::Whole)), Some(ErrorKind::Internal));
    }
    encrypt(Step::Whole).unwrap();
    // It takes the first piece for all there is.
    other.next(
        O::Encrypt,
        Fault::Answers(|message| with_tag(message, Tag::CorrelationValue, |_| false)),
    );
    let begun = encrypt(Step::Begin);
    assert_eq!(kind(begun), Some(ErrorKind::UnsupportedParameters));

    // A server without what a bridge cannot be without.
    other.next(
        O::Query,
        Fault::Answers(|message| {
            with_tag(message, Tag::Operation, |value| {
                *value != ttlv::Value::Enumeration(O::Revoke.value())
            });
        }),
    );
    let refused = BridgePlugin.open(&Config::new(other.settings(&[]))).err();
    let refused = refused.unwrap();
    assert_eq!(refused.kind, ErrorKind::BadSettings);
    assert!(refused.detail.contains("Revoke"), "{refused}");
}

/// A MAC that is not whole is no MAC, whatever the other server would say.
#[test]
fn half_a_mac_is_not_one() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    let created = bridge.create_key(&ctx(), &hmac("mac")).unwrap();
    let key = activated(&*bridge, "mac", created);
    let parameters = CryptographicParameters::new().cryptographic_algorithm(Known::HmacSha256);
    let mac = bridge.mac(&ctx(), &id("mac"), &key, &Mac::new(&parameters, b"data"));
    let mac = mac.unwrap().mac.unwrap();
    let verify = |mac: &[u8]| {
        let request = VerifyMac::new(&parameters, b"data", mac);
        let said = bridge.verify_mac(&ctx(), &id("mac"), &key, &request);
        said.unwrap().valid
    };
    assert_eq!(verify(&mac), Some(true));
    other.asked();
    for wrong in [&mac[..16], &[]] {
        assert_eq!(verify(wrong), Some(false));
    }
    assert_eq!(other.asked(), [], "it is not asked");
    assert_eq!(verify(&[0; 32]), Some(false));
}

/// The number of the request in the audit of this server is in each request
/// to the other one.
#[test]
fn the_other_server_is_told_the_number_of_the_request() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    let created = bridge.create_key_pair(&ctx(), &pair("number")).unwrap();
    bridge
        .destroy_key(&ctx(), &id("number"), &created.key)
        .unwrap();
    let asked = other.asked();
    println!("bridge: {asked:?}");
    let number = Some("ab".repeat(16));
    assert!(asked.len() > 5 && asked.iter().all(|(_, said)| *said == number));

    let near = near(&other);
    near.create().unwrap();
    let sql = "SELECT DISTINCT encode(request, 'hex') FROM audit WHERE operation = 'Create'";
    let audit = near.texts(sql);
    let asked = other.asked();
    let create = asked
        .iter()
        .find(|(operation, _)| *operation == Operation::Create);
    assert_eq!(audit, [[create.unwrap().1.clone()]]);
}

/// Every key is shown once, though others come and go between the pages, and
/// the half of a pair that is public is not.
#[test]
fn a_list_that_changes_while_it_is_read() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    let make = |name: &str| bridge.create_key(&ctx(), &aes(name)).unwrap().key;
    let mut keys: Vec<KeyRef> = (0..5)
        .map(|number| make(&format!("key {number}")))
        .collect();
    keys.push(bridge.create_key_pair(&ctx(), &pair("pair")).unwrap().key);
    let gone = make("gone");
    let (mut shown, mut after) = (Vec::new(), None);
    loop {
        let page = bridge.list_keys(&ctx(), after.as_ref(), 2).unwrap();
        assert!(page.keys.len() <= 2);
        shown.extend(page.keys.into_iter().map(|found| found.key));
        after = page.next;
        make(&format!("later {}", shown.len()));
        bridge.destroy_key(&ctx(), &id("gone"), &gone).unwrap();
        if after.is_none() {
            break;
        }
    }
    for key in &keys {
        assert_eq!(shown.iter().filter(|shown| *shown == key).count(), 1);
    }
    let all = shown.len();
    shown.sort_by(|one, other| one.0.cmp(&other.0));
    shown.dedup();
    assert_eq!(shown.len(), all, "none is shown twice");
}

/// More calls than connections wait, and health does not wait for them.
#[test]
fn each_call_has_a_connection() {
    let other = Other::new();
    let bridge = open(&other, &[("connections", "2")]);
    assert_eq!(bridge.capabilities().max_concurrent, 2);
    let created = bridge.create_key(&ctx(), &aes("many")).unwrap();
    std::thread::scope(|scope| {
        for _ in 0..2 {
            other.next(Operation::GetAttributes, Fault::Silence);
            scope.spawn(|| {
                let limit = within(Duration::from_secs(2));
                let answer = bridge.describe_key(&limit, &id("many"), &created.key);
                assert_eq!(kind(answer), Some(ErrorKind::Unavailable));
            });
        }
        std::thread::sleep(Duration::from_millis(300));
        let limit = Instant::now() + Duration::from_secs(1);
        assert_eq!(bridge.health(limit), Health::Ok);
    });
    bridge
        .describe_key(&ctx(), &id("many"), &created.key)
        .unwrap();
}

/// The other server closes a connection nobody uses. The next call has
/// another, and a change is not an outcome nobody knows because of it.
#[test]
fn a_connection_that_was_closed_while_idle_is_not_used() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    let created = bridge.create_key(&ctx(), &aes("idle")).unwrap();
    other.next(Operation::GetAttributes, Fault::Closed);
    bridge
        .describe_key(&ctx(), &id("idle"), &created.key)
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    activated(&*bridge, "idle", created);
}

/// A reference that is not one, or is of another plugin, is a key that is
/// not there, and nothing is asked.
#[test]
fn a_reference_that_is_not_one() {
    let other = Other::new();
    let bridge = open(&other, &[]);
    let good = bridge.create_key(&ctx(), &aes("good")).unwrap().key;
    other.asked();
    let cut = good.0[..good.0.len() - 3].to_vec();
    let mut newer = good.0.clone();
    newer[0] = 2;
    for bytes in [
        vec![],
        vec![1],
        vec![1, 0, 0, 0, 0],
        vec![1, 255, 255, 7],
        cut,
        newer,
    ] {
        let answer = bridge.describe_key(&ctx(), &id("good"), &KeyRef(bytes));
        assert_eq!(kind(answer), Some(ErrorKind::KeyNotFound));
    }
    assert_eq!(other.asked(), []);
}

/// The journal with a server of others. Nothing else may make keys there
/// meanwhile; those that were there before are not touched.
///
/// ```bash
/// KMIPKIT_BRIDGE_SETTINGS='{...}' cargo test -p kmipkit-server-core \
///     --test bridge -- --ignored --nocapture
/// ```
#[test]
#[ignore = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS"]
fn the_journal_leaves_nothing_in_a_real_server() {
    let settings = std::env::var("KMIPKIT_BRIDGE_SETTINGS").expect("the settings");
    let bridge = BridgePlugin.open(&Config::new(settings)).unwrap();
    let lab = Lab::real(Arc::new(BridgePlugin), bridge, Settings::default());
    println!("bridge: {} keys were there before", lab.others.len());
    makings::a_key_that_is_made_and_not_saved_is_not_left(&lab);
    makings::a_destruction_that_is_cut_is_finished(&lab);
    makings::a_key_is_born_active_or_is_not_left(&lab);
    makings::a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one(&lab);
    makings::the_comparison_is_right_about_every_key(&lab);
    makings::a_key_the_backend_had_is_adopted_once(&lab);
    makings::an_import_that_is_cut_leaves_what_there_was_or_the_new_object(&lab);
}

/// What the other server knows of its keys, and only that, is what this one
/// says of them.
#[test]
fn the_keys_of_the_other_server_are_adopted_as_it_knows_them() {
    use kmipkit::protocol::attributes::{Link, Name, UsageLimits};
    use kmipkit::spec::{LinkType, UsageLimitsUnit};
    let other = Other::new();
    let name = |text: &str| Attribute::Name(Name::new(text));
    let v = Version::V2_1;
    // It was in use for years, and was given to somebody.
    let old = vec![
        name("payroll"),
        name("payroll 2019"),
        Attribute::ActivationDate(1_500_000_000),
        Attribute::Comment("in use since 2017".to_owned()),
        Attribute::UsageLimits(UsageLimits {
            total: 100,
            count: None,
            unit: UsageLimitsUnit::Object.into(),
        }),
    ];
    let old = other.lab.create_with(v, old).unwrap();
    other.lab.get(v, &old, None).unwrap();
    let hidden = Attribute::Extractable(false);
    let hidden = other.lab.create_with(v, vec![hidden]).unwrap();
    let stolen = other.lab.create_with(v, vec![name("stolen")]).unwrap();
    let reason = Some(RevocationReasonCode::KeyCompromise);
    other.lab.revoke(v, &stolen, reason, None).unwrap();
    let come = || vec![Attribute::ActivationDate(makings::COME)];
    let (private, public) = makings::pair_with(&other.lab, come(), vec![]).unwrap();
    let limited = come()
        .into_iter()
        .chain([Attribute::UsageLimits(UsageLimits {
            total: 9,
            count: None,
            unit: UsageLimitsUnit::Object.into(),
        })])
        .collect();
    let (counted, _) = makings::pair_with(&other.lab, limited, vec![]).unwrap();
    // Somebody put it with the public key of another.
    let (wrong, its) = makings::pair_with(&other.lab, come(), vec![]).unwrap();
    let link = |id: &str| Attribute::Link(Link::new(LinkType::PublicKeyLink, id));
    other
        .lab
        .change(&wrong, Change::Delete(Some(link(&its)), None))
        .unwrap();
    other
        .lab
        .change(&wrong, Change::Add(link(&public)))
        .unwrap();

    let near = near(&other);
    // A name of this server is of its object.
    let mine = near.create_with(v, vec![name("payroll 2019")]).unwrap();
    let ask = |state, apply| {
        let asked = kmipkit_server_core::core::adopt::Adoption {
            owner: "lab".to_owned(),
            tenant: "default".to_owned(),
            state,
            chosen: Vec::new(),
            apply,
        };
        let mut lines = Vec::new();
        let done = near
            .core
            .adopt(&asked, &|| false, &mut |line| lines.push(line));
        (done, lines)
    };
    let refused = ask(Some(State::Active), true).0.unwrap_err();
    assert!(refused.contains("the backend says the state"), "{refused}");
    let before = near.objects();
    other.asked();
    let (done, lines) = ask(None, false);
    assert_eq!(done.unwrap().adopted, 6, "{lines:?}");
    assert_eq!(near.objects(), before);
    // Not even a use of a key.
    let asked = other.asked();
    assert!(asked.iter().all(|(operation, _)| matches!(
        operation,
        Operation::Locate | Operation::GetAttributes | Operation::Get
    )));
    let (done, lines) = ask(None, true);
    let done = done.unwrap();
    assert_eq!(
        (done.adopted, done.known, done.left_out),
        (6, 1, 0),
        "{lines:?}"
    );
    let line = |id: &str| {
        let of_it = |line: &&String| line.starts_with(&format!("adopted: {id}:"));
        lines
            .iter()
            .find(of_it)
            .unwrap_or_else(|| panic!("{id}: {lines:?}"))
    };
    assert!(line(&old).contains("without its Name \"payroll 2019\""));
    for version in Version::ALL {
        let has = |id: &str, given: Attribute| {
            let kept = near.attributes(version, id);
            assert!(kept.contains(&given), "{version:?}: {given:?}: {kept:?}");
        };
        let has_no = |id: &str, tag: Tag| {
            let kept = near.attributes(version, id);
            assert!(!kept.iter().any(|kept| kept.tag() == tag), "{tag:?}");
        };
        has(&old, name("payroll"));
        has(&old, Attribute::ActivationDate(1_500_000_000));
        has(&old, Attribute::Comment("in use since 2017".to_owned()));
        has(&old, Attribute::Fresh(false));
        has(&old, Attribute::NeverExtractable(false));
        has(&old, Attribute::AlwaysSensitive(false));
        assert_eq!(near.state_in(version, &old), State::Active);
        has(&hidden, Attribute::Extractable(false));
        has(&hidden, Attribute::NeverExtractable(true));
        assert_eq!(near.state_in(version, &hidden), State::PreActive);
        assert_eq!(near.state_in(version, &stolen), State::Compromised);
        let kept = near.attributes(version, &public);
        let back = kept.iter().find_map(Attribute::as_link).unwrap();
        assert_eq!(back.linked_object, Identifier::Id(private.clone()));
        for alone in [&counted, &wrong] {
            assert!(
                near.attributes(version, alone)
                    .iter()
                    .all(|kept| kept.as_link().is_none())
            );
        }
        has_no(&old, Tag::RevocationReason);
    }
    assert!(line(&counted).contains("the key may not sign"));
    assert!(line(&wrong).contains("no signature of the key proved it"));
    let limits = near
        .attributes(v, &old)
        .into_iter()
        .find_map(|kept| match kept {
            Attribute::UsageLimits(limits) => Some((limits.total, limits.count)),
            _ => None,
        });
    assert_eq!(limits, Some((100, Some(100))));
    let mut different = Vec::new();
    let compared = near
        .core
        .compare(&|| false, &mut |found| different.push(found.to_string()));
    assert_eq!(compared.unwrap().unknown, 0);
    assert_eq!(different, [""; 0]);
    // And it is this server's to destroy, and nothing else of the other.
    near.destroy(&mine).unwrap();
    let there = other.there();
    near.destroy(&hidden).unwrap();
    assert_eq!(other.lab.state(&hidden), State::Destroyed);
    assert_eq!(other.there(), there - 1);
    let (done, lines) = ask(None, true);
    assert_eq!((done.unwrap().adopted, lines), (0, vec![]));
}

/// The name of the backend is in the catalogue of whoever has a bridge: with
/// another text their servers do not start. It is not to change.
#[test]
fn the_name_the_bridge_gives_is_the_one_that_catalogues_have() {
    let other = Other::new();
    let named = |more: &[(&str, &str)]| open(&other, more).capabilities().identity;
    let settings = other.settings(&[]);
    let (_, port) = settings.split_once("\"port\": ").unwrap();
    let port = port.split(',').next().unwrap();
    assert_eq!(named(&[]), Some(format!("127.0.0.1:{port}")));
    assert_eq!(
        named(&[("identity", "\"the north\"")]).as_deref(),
        Some("the north")
    );
}

/// Adopts what the other server has, and nothing else: how many keys, and how
/// many were left out.
fn adopted(near: &Lab) -> (u64, u64) {
    let asked = kmipkit_server_core::core::adopt::Adoption {
        owner: "lab".to_owned(),
        tenant: "default".to_owned(),
        state: None,
        chosen: Vec::new(),
        apply: true,
    };
    let done = near.core.adopt(&asked, &|| false, &mut |_| {}).unwrap();
    (done.adopted, done.left_out)
}

/// A key of the other server that had no name, adopted, and then replaced by an
/// *Import* whose *Destroy* did not get there: its identifier in both.
fn replaced_and_not_destroyed(other: &Other, near: &Lab) -> String {
    let there = other.lab.create().unwrap();
    assert_eq!(adopted(near), (1, 0));
    assert_eq!(near.stored(&there).label, None);
    other.next(Operation::Destroy, Fault::RequestLost);
    let new = makings::importing(&there, &makings::aes(1), key_attributes(), Some(true));
    near.import(Version::V2_1, &new).unwrap();
    let state = other.lab.state(&there);
    assert_eq!(state, State::PreActive, "the fault was asked");
    there
}

/// A key that the other server had with no name is adopted with no label. What an
/// *Import* puts in its place destroys it. If that fails at first, nothing finds
/// it by a label, and it is not said to be destroyed while it is there.
#[test]
fn a_key_with_no_label_that_is_replaced_is_destroyed_and_not_only_said() {
    let other = Other::new();
    let near = near(&other);
    let there = replaced_and_not_destroyed(&other, &near);
    // Until it is destroyed it is of the operation: nobody else takes it, and it
    // is no difference.
    assert_eq!(adopted(&near), (0, 1));
    let compared = near.core.compare(&|| false, &mut |_| {}).unwrap();
    assert_eq!(compared.unknown, 0);
    near.pass();
    assert_eq!(other.lab.state(&there), State::Destroyed);
    // What the row had of the key is forgotten.
    let kept = near.texts("SELECT object_id FROM journal WHERE key_ref IS NOT NULL");
    assert!(kept.is_empty(), "{kept:?}");
    near.settled();
}

/// The same, of a row that an earlier version of the server left open: it has no
/// reference, so nobody knows whether the key is there, and nobody says that it
/// was destroyed. The comparison shows it.
#[test]
fn a_row_of_before_does_not_say_that_the_key_was_destroyed() {
    let other = Other::new();
    let near = near(&other);
    let there = replaced_and_not_destroyed(&other, &near);
    let mut client = near.catalogue.client();
    client
        .batch_execute("UPDATE journal SET key_ref = NULL")
        .unwrap();
    near.pass();
    assert_eq!(other.lab.state(&there), State::PreActive);
    let lines = near.texts("SELECT outcome FROM audit WHERE outcome LIKE 'success: %'");
    let last = lines.last().unwrap()[0].as_deref().unwrap();
    assert!(last.contains("it may be left"), "{last}");
    let compared = near.core.compare(&|| false, &mut |_| {}).unwrap();
    assert_eq!(compared.unknown, 1);
    other.lab.destroy(&there).unwrap();
    near.settled();
}
