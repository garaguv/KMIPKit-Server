//! A plugin behind a socket, and each way in which it can be wrong: what
//! the core is answered, what is sent afterwards, and what is not.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask,
};
use kmipkit_plugin::{
    Backend, BackendError, CONTRACT, Call, Config, Context, ContractVersion, CreateKey, Crypt,
    Decapsulate, Direction, Encapsulate, ErrorKind, Health, KeyBlockHeader, KeyClass, KeyFacts,
    KeyRef, KeySpec, LoadedLibrary, Mac, ObjectId, Plugin, PluginInfo, RequestId, Sign,
    StateChange, Step, StreamRef, ToSign, UnwrapKey, UnwrapWith, Verify, VerifyMac, WrapKey,
    WrapWith,
};
use kmipkit_plugin_check::{Options, Outcome, check, check_with};
use kmipkit_plugin_fake::{FakePlugin, Fault as Fake};
use kmipkit_plugin_grpc::{MOST_ENTRIES, largest_message, proto};
use kmipkit_server_grpc::testing::{Fault, Served, serve};
use kmipkit_server_grpc::{Limits, PluginProcess, Socket};
use prost::Message;

const SECOND: Duration = Duration::from_secs(1);

/// A private folder, in `/tmp` because the path of a socket is short, and
/// the socket in it.
struct Place(PathBuf);

impl Place {
    fn new() -> Place {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let folder = format!("/tmp/kmipkit-grpc-{}-{number}", std::process::id());
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700).create(&folder).unwrap();
        Place(folder.into())
    }
    fn socket(&self) -> PathBuf {
        self.0.join("plugin.sock")
    }
    fn serve(&self, plugin: &Arc<FakePlugin>) -> Served {
        let plugin: Arc<dyn Plugin> = plugin.clone();
        Served::new(plugin, &self.socket()).unwrap()
    }
    fn find(&self) -> Result<PluginProcess, BackendError> {
        let me = rustix::process::geteuid().as_raw();
        PluginProcess::find(Socket::new(self.socket(), me).unwrap(), 5 * SECOND)
    }
    fn open(&self) -> Box<dyn Backend> {
        self.find().unwrap().open(&Config::new("{}")).unwrap()
    }
    fn open_with(&self, limits: Limits) -> Result<Box<dyn Backend>, BackendError> {
        let found = self.find()?.with_limits(limits);
        found.open(&Config::new("{}"))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn within(time: Duration) -> Context<'static> {
    Context::new(RequestId([7; 16]), Instant::now() + time)
}

fn ctx() -> Context<'static> {
    within(5 * SECOND)
}

fn id(name: &str) -> ObjectId {
    ObjectId(name.to_owned())
}

fn aes(name: &str) -> CreateKey {
    let algorithm = Some(CryptographicAlgorithm::Aes.into());
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let spec = KeySpec::new(KeyClass::Symmetric, algorithm, 256);
    CreateKey::new(id(name), spec, usage, true)
}

#[track_caller]
fn fails<T: std::fmt::Debug>(answer: Result<T, BackendError>, kind: ErrorKind, why: &str) {
    let error = answer.unwrap_err();
    assert_eq!(error.kind, kind, "{error}");
    assert!(error.detail.contains(why), "{error}");
}

/// Asks the health until it is good, as the core does but faster, and gives
/// the answers there were before.
#[track_caller]
fn until_it_is_back(backend: &dyn Backend) -> Vec<Health> {
    let (start, mut before) = (Instant::now(), Vec::new());
    loop {
        match backend.health(Instant::now() + 5 * SECOND) {
            Health::Ok => return before,
            other => before.push(other),
        }
        assert!(start.elapsed() < 20 * SECOND, "{:?}", before.last());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What a connection begins with, and the health that asked for it.
const AGAIN: [&str; 5] = ["Greet", "Close", "Open", "Capabilities", "Health"];

#[test]
fn the_fake_passes_the_checker_through_the_socket() {
    let place = Place::new();
    let _served = place.serve(&Arc::new(FakePlugin::new()));
    let report = check(&place.find().unwrap(), &Config::new("{}"));
    // The rest is the endurance part, which nobody asked for.
    for check in &report.checks[..15] {
        assert_eq!(check.outcome, Outcome::Passed, "{report}");
    }
}

/// A creation with no answer by its deadline ends the connection, and only
/// `health` makes another. The checker asks it, as the server does: a machine
/// that is slow fails no plugin.
#[test]
fn a_creation_that_is_late_does_not_fail_the_checker_through_the_socket() {
    let place = Place::new();
    let slow = FakePlugin::new().with_fault(Fake::SlowWhenShort);
    let _served = place.serve(&Arc::new(slow));
    let mut options = Options::default();
    options.endurance = Some(SECOND);
    let report = check_with(&place.find().unwrap(), &Config::new("{}"), &options);
    for check in &report.checks[15..18] {
        assert_eq!(check.outcome, Outcome::Passed, "{report}");
    }
}

/// The whole of it: a key is made, and nobody can say so. Nothing else is
/// sent; the first `health` says it and does nothing; the next one connects.
#[test]
fn a_connection_cut_in_a_creation_leaves_its_outcome_unknown_and_sends_nothing_more() {
    let place = Place::new();
    let fake = Arc::new(FakePlugin::new());
    let served = place.serve(&fake);
    let backend = place.open();
    assert_eq!(
        served.calls(),
        ["Greet", "Greet", "Close", "Open", "Capabilities"]
    );

    served.next("CreateKey", Fault::Cuts);
    fails(
        backend.create_key(&ctx(), &aes("cut")),
        ErrorKind::OutcomeUnknown,
        "",
    );
    for _ in 0..3 {
        fails(
            backend.create_key(&ctx(), &aes("other")),
            ErrorKind::Unavailable,
            "no connection",
        );
    }
    fails(
        backend.find_key(&ctx(), &id("cut")),
        ErrorKind::Unavailable,
        "",
    );
    let first = backend.health(Instant::now() + SECOND);
    assert!(matches!(first, Health::Down(_)), "{first:?}");
    assert_eq!(served.calls(), ["CreateKey"]);

    until_it_is_back(&*backend);
    assert_eq!(served.calls(), AGAIN);
    // The key is there, which is what the journal goes and asks.
    assert_eq!(backend.find_key(&ctx(), &id("cut")).unwrap().len(), 1);
    assert_eq!(backend.find_key(&ctx(), &id("other")).unwrap(), []);
}

#[test]
fn a_plugin_that_hangs_is_cut_at_the_deadline() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    let backend = place.open();
    let short = Duration::from_millis(200);
    let timed = |call: &dyn Fn()| {
        let start = Instant::now();
        call();
        let took = start.elapsed();
        assert!(took >= short && took < 2 * SECOND, "{took:?}");
    };

    // A call that changes nothing: the others go on, on the same connection.
    served.next("Random", Fault::Hangs);
    timed(&|| {
        let random = backend.random(&within(short), 16);
        fails(random, ErrorKind::Unavailable, "deadline");
    });
    assert_eq!(backend.random(&ctx(), 16).unwrap().len(), 16);
    served.calls();

    // One that does: nothing more goes there.
    served.next("CreateKey", Fault::Hangs);
    timed(&|| {
        let created = backend.create_key(&within(short), &aes("hung"));
        fails(created, ErrorKind::OutcomeUnknown, "deadline");
    });
    fails(
        backend.random(&ctx(), 16),
        ErrorKind::Unavailable,
        "no connection",
    );
    until_it_is_back(&*backend);

    // Its health.
    served.next("Health", Fault::Hangs);
    timed(&|| {
        let health = backend.health(Instant::now() + short);
        assert!(matches!(health, Health::Down(_)), "{health:?}");
    });
    fails(
        backend.random(&ctx(), 16),
        ErrorKind::Unavailable,
        "no connection",
    );
    until_it_is_back(&*backend);
}

/// It does the work after the server stopped waiting. Its answer goes
/// nowhere: not to this call, and not to the next one.
#[test]
fn an_answer_that_comes_late_is_nobodys() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    let backend = place.open();
    served.next("CreateKey", Fault::Late(Duration::from_millis(300)));
    let created = backend.create_key(&within(Duration::from_millis(100)), &aes("late"));
    fails(created, ErrorKind::OutcomeUnknown, "deadline");
    std::thread::sleep(Duration::from_millis(400));
    until_it_is_back(&*backend);
    assert_eq!(backend.find_key(&ctx(), &id("other")).unwrap(), []);
    let created = backend.create_key(&ctx(), &aes("next")).unwrap();
    let found = backend.find_key(&ctx(), &id("next")).unwrap();
    assert_eq!(found[0].key, created.key);
}

#[test]
fn an_answer_that_is_not_one_is_not_believed() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    let facts = || KeyFacts::new(aes("").spec, true);
    let destroyed = proto::HealthReply::new(Health::Ok).unwrap().encode_to_vec();
    let garbage = [
        // Not a message; one cut short; nothing at all.
        Fault::Answers(vec![0xff; 64]),
        Fault::Answers(vec![0x12, 0x7f, 0x0a]),
        Fault::Answers(Vec::new()),
        // The answer of another call.
        Fault::Answers(destroyed),
        // One that says it is larger than any may be.
        Fault::Claims(largest_message(0) + 1),
        Fault::Claims(u32::MAX),
        // No answer of the contract, but one of gRPC.
        Fault::Status,
    ];
    for (number, fault) in garbage.into_iter().enumerate() {
        // Of its own: one that is lost again and again waits longer each time.
        let backend = place.open();
        let name = format!("garbage-{number}");
        served.next("DescribeKey", fault.clone());
        let described = backend.describe_key(&ctx(), &id(&name), &KeyRef(vec![1]));
        fails(described, ErrorKind::Unavailable, "");
        // The connection is good: only that answer was not.
        assert_eq!(backend.random(&ctx(), 4).unwrap().len(), 4);

        served.next("CreateKey", fault.clone());
        let created = backend.create_key(&ctx(), &aes(&name));
        fails(created, ErrorKind::OutcomeUnknown, "");
        until_it_is_back(&*backend);
        assert_eq!(
            backend.find_key(&ctx(), &id(&name)).unwrap().len(),
            1,
            "{fault:?}"
        );
    }

    // What can be read, and is not an answer to what was asked.
    let backend = place.open();
    let answers = |message: Vec<u8>| Fault::Answers(message);
    let short = proto::RandomReply::new(Ok(vec![0; 15].into())).unwrap();
    served.next("Random", answers(short.encode_to_vec()));
    fails(
        backend.random(&ctx(), 16),
        ErrorKind::Unavailable,
        "15 bytes",
    );
    let another = kmipkit_plugin::Found::new(KeyRef(vec![1]), Some(id("mine")), facts());
    let found = proto::FindKeyReply::new(Ok(vec![another])).unwrap();
    served.next("FindKey", answers(found.encode_to_vec()));
    let found = backend.find_key(&ctx(), &id("garbage-0"));
    fails(found, ErrorKind::Unavailable, "another label");

    // Small to send, and large to read.
    let mut page = vec![0x12];
    prost::encoding::encode_varint(2 * (MOST_ENTRIES as u64 + 1), &mut page);
    page.extend([0x0a, 0x00].repeat(MOST_ENTRIES + 1));
    served.next("ListKeys", answers(page));
    let listed = backend.list_keys(&ctx(), None, 10);
    fails(listed, ErrorKind::Unavailable, "entries");
}

#[test]
fn what_is_too_large_or_too_late_is_not_sent() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    let backend = place.open();
    let created = backend.create_key(&ctx(), &aes("large")).unwrap();
    served.calls();
    let data = vec![0; largest_message(backend.capabilities().max_message_bytes) as usize];
    let parameters = CryptographicParameters::default();
    let request = Crypt::new(Direction::Encrypt, &parameters, &data);
    let crypted = backend.crypt(&ctx(), &id("large"), &created.key, &request);
    fails(crypted, ErrorKind::NoSpace, "bytes");
    let late = within(Duration::ZERO);
    fails(
        backend.create_key(&late, &aes("never")),
        ErrorKind::Unavailable,
        "deadline",
    );
    // There was no time to ask the plugin: it is not down for that.
    let health = backend.health(Instant::now());
    assert!(matches!(health, Health::Degraded(_)), "{health:?}");
    assert_eq!(served.calls(), Vec::<String>::new());
    // None is a reason to connect again.
    assert_eq!(backend.random(&ctx(), 4).unwrap().len(), 4);
}

/// A plugin that says it takes, and gives, as much as a message may have:
/// the server goes to its own limit.
#[test]
fn a_plugin_that_says_it_is_very_large_is_cut_to_the_limit_of_the_server() {
    let place = Place::new();
    let mut huge = FakePlugin::full_capabilities();
    huge.max_message_bytes = u32::MAX;
    huge.max_concurrent = u32::MAX;
    let served = place.serve(&Arc::new(FakePlugin::new().with_capabilities(huge)));
    let default = place.open().capabilities();
    let taken = (default.max_message_bytes, default.max_concurrent);
    assert_eq!(taken, (16 << 20, 64));

    let limits = Limits {
        max_message_bytes: 1 << 20,
        max_concurrent: 2,
        ..Limits::default()
    };
    let backend = place.open_with(limits).unwrap();
    let largest = largest_message(1 << 20);
    let taken = backend.capabilities();
    assert_eq!(
        (taken.max_message_bytes, taken.max_concurrent),
        (1 << 20, 2)
    );
    served.calls();
    // It says so, and it does so.
    let sent = proto::RandomReply::new(Ok(vec![7; largest as usize].into())).unwrap();
    let sent = sent.encode_to_vec();
    for fault in [Fault::Claims(largest + 1), Fault::Answers(sent)] {
        served.next("Random", fault);
        let random = backend.random(&ctx(), 16);
        fails(random, ErrorKind::Unavailable, "too large");
        // The connection is good, and only that answer was not.
        assert_eq!(backend.random(&ctx(), 4).unwrap().len(), 4);
    }
    served.calls();
    // Nor is the plugin sent more, though it says it takes it.
    let random = backend.random(&ctx(), (1 << 20) + 1);
    fails(random, ErrorKind::NoSpace, "");
    assert_eq!(served.calls(), Vec::<String>::new());

    // It comes back the same: the limit is not a change of the plugin.
    served.next("CreateKey", Fault::Cuts);
    backend.create_key(&ctx(), &aes("cut")).unwrap_err();
    until_it_is_back(&*backend);
}

/// The library an operator approved, another, and none: when the server
/// starts, and when the plugin comes back.
#[test]
fn a_library_nobody_approved_is_not_used() {
    let place = Place::new();
    let with = |sums: &[u8]| {
        let mut capabilities = FakePlugin::full_capabilities();
        let library = |sum: &u8| LoadedLibrary {
            path: format!("/usr/lib/lib{sum}\n.so"),
            sha256: [*sum; 32],
        };
        capabilities.loaded = sums.iter().map(library).collect();
        Arc::new(FakePlugin::new().with_capabilities(capabilities))
    };
    let approved = |sums: &[u8]| Limits {
        libraries: sums.iter().map(|sum| [*sum; 32]).collect(),
        ..Limits::default()
    };
    let refused = |limits, why: &str| match place.open_with(limits) {
        Ok(_) => panic!("it is used: {why}"),
        Err(error) => fails::<()>(Err(error), ErrorKind::Unavailable, why),
    };

    let served = place.serve(&with(&[1, 2]));
    let two = format!("/usr/lib/lib2 .so (SHA-256 {})", "02".repeat(32));
    refused(approved(&[1]), &two);
    // Its backend is not left open.
    assert_eq!(served.calls().last().unwrap(), "Close");
    // Without the setting nobody checks, and one more approved does no harm.
    place.open_with(approved(&[])).unwrap();
    let backend = place.open_with(approved(&[3, 2, 1])).unwrap();

    drop(served);
    let served = place.serve(&with(&[1, 4]));
    let four = format!("/usr/lib/lib4 .so (SHA-256 {})", "04".repeat(32));
    let start = Instant::now();
    loop {
        match backend.health(Instant::now() + SECOND) {
            Health::Down(said) if said.contains(&four) => break,
            Health::Down(_) => {}
            health => panic!("{health:?}"),
        }
        assert!(start.elapsed() < 20 * SECOND);
        std::thread::sleep(Duration::from_millis(20));
    }
    let random = backend.random(&ctx(), 4);
    fails(random, ErrorKind::Unavailable, "no connection");
    // The one that was approved is put back.
    drop(served);
    let served = place.serve(&with(&[1]));
    until_it_is_back(&*backend);

    drop((backend, served));
    let _served = place.serve(&with(&[]));
    refused(approved(&[1]), "it says it has loaded no library");
}

/// Another process may begin its references again from the first: the data
/// of one client must not go on in that of another.
#[test]
fn long_data_does_not_go_on_in_another_connection() {
    let place = Place::new();
    let fake = Arc::new(FakePlugin::new());
    let served = place.serve(&fake);
    let backend = place.open();
    let key = backend.create_key(&ctx(), &aes("long")).unwrap().key;
    backend
        .set_state(&ctx(), &id("long"), &key, &StateChange::Activate)
        .unwrap();
    let parameters = CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        ..Default::default()
    };
    let piece = |step: Step| {
        let mut request = Crypt::new(Direction::Encrypt, &parameters, &[1; 16]);
        request.step = step;
        backend.crypt(&ctx(), &id("long"), &key, &request)
    };
    let stream = piece(Step::Begin).unwrap().stream.unwrap();
    let stream = piece(Step::Continue(stream)).unwrap().stream.unwrap();
    drop(served);

    let served = place.serve(&fake);
    until_it_is_back(&*backend);
    served.calls();
    let went_on = piece(Step::Continue(stream.clone()));
    fails(went_on, ErrorKind::BadParameters, "went with it");
    fails(
        piece(Step::Finish(stream)),
        ErrorKind::BadParameters,
        "went with it",
    );
    assert_eq!(served.calls(), Vec::<String>::new());
    let stream = piece(Step::Begin).unwrap().stream.unwrap();
    assert_eq!(piece(Step::Finish(stream)).unwrap().stream, None);

    // Nor does what is signed, verified or given a MAC.
    let data = ToSign::Data(b"data");
    let mut verify = Verify::new(b"key", &parameters, data, b"signature");
    verify.step = Step::Finish(StreamRef(vec![0; 16]));
    fails(
        backend.verify(&ctx(), &verify),
        ErrorKind::BadParameters,
        "went with it",
    );
    let mut sign = Sign::new(&parameters, data);
    sign.step = verify.step.clone();
    let signed = backend.sign(&ctx(), &id("long"), &key, &sign);
    fails(signed, ErrorKind::BadParameters, "went with it");
    let of_a_mac = CryptographicParameters::new();
    let mut mac = Mac::new(&of_a_mac, b"data");
    mac.step = verify.step.clone();
    let maced = backend.mac(&ctx(), &id("long"), &key, &mac);
    fails(maced, ErrorKind::BadParameters, "went with it");
    let mut verify_mac = VerifyMac::new(&of_a_mac, b"data", b"mac");
    verify_mac.step = verify.step.clone();
    let verified = backend.verify_mac(&ctx(), &id("long"), &key, &verify_mac);
    fails(verified, ErrorKind::BadParameters, "went with it");
}

/// The core keeps the reference of each long data of each client.
#[test]
fn a_reference_of_long_data_that_is_too_long_is_not_kept() {
    let place = Place::new();
    let fake = FakePlugin::new().with_fault(Fake::HugeStreamReference);
    let _served = place.serve(&Arc::new(fake));
    let backend = place.open();
    let key = backend.create_key(&ctx(), &aes("long")).unwrap().key;
    backend
        .set_state(&ctx(), &id("long"), &key, &StateChange::Activate)
        .unwrap();
    let parameters = CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        ..Default::default()
    };
    let mut request = Crypt::new(Direction::Encrypt, &parameters, &[1; 16]);
    request.step = Step::Begin;
    let began = backend.crypt(&ctx(), &id("long"), &key, &request);
    fails(began, ErrorKind::Unavailable, "too long");
}

/// A call that makes keys: nobody can say whether they were made. A signature
/// makes nothing.
#[test]
fn a_connection_cut_while_a_key_is_made_leaves_its_outcome_unknown() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    let backend = place.open();
    let algorithm = Some(CryptographicAlgorithm::Rsa.into());
    let spec = KeySpec::new(KeyClass::Private, algorithm, 2048);
    let pair = CreateKey::new(id("pair"), spec, CryptographicUsageMask::SIGN, false);
    served.next("CreateKeyPair", Fault::Cuts);
    let created = backend.create_key_pair(&ctx(), &pair);
    fails(created, ErrorKind::OutcomeUnknown, "");
    until_it_is_back(&*backend);

    // The same of a secret that is shared.
    let parameters = CryptographicParameters::default();
    let spec = KeySpec::new(KeyClass::SecretData, None, 2048);
    let secret = CreateKey::new(id("secret"), spec, CryptographicUsageMask::DERIVE_KEY, true);
    served.next("Encapsulate", Fault::Cuts);
    let request = Encapsulate::new(secret.clone(), &parameters, b"key");
    let made = backend.encapsulate(&ctx(), &request);
    fails(made, ErrorKind::OutcomeUnknown, "");
    until_it_is_back(&*backend);
    served.next("Decapsulate", Fault::Cuts);
    let request = Decapsulate::new(secret, &parameters, b"data");
    let made = backend.decapsulate(&ctx(), &id("pair"), &KeyRef(vec![1]), &request);
    fails(made, ErrorKind::OutcomeUnknown, "");
    until_it_is_back(&*backend);

    // And of a key that comes wrapped. One that leaves changes nothing.
    let (class, usage) = (KeyClass::Symmetric, CryptographicUsageMask::ENCRYPT);
    let request = UnwrapKey::new(id("new"), class, usage, true, UnwrapWith::AsKept, b"key");
    served.next("UnwrapKey", Fault::Cuts);
    let made = backend.unwrap_key(&ctx(), &request);
    fails(made, ErrorKind::OutcomeUnknown, "");
    until_it_is_back(&*backend);
    served.next("WrapKey", Fault::Cuts);
    let request = WrapKey::new(WrapWith::AsKept);
    let wrapped = backend.wrap_key(&ctx(), &id("new"), &KeyRef(vec![1]), &request);
    fails(wrapped, ErrorKind::Unavailable, "");
    until_it_is_back(&*backend);

    let verify = Verify::new(b"key", &parameters, ToSign::Data(b"data"), b"signature");
    served.next("Verify", Fault::Cuts);
    let verified = backend.verify(&ctx(), &verify);
    fails(verified, ErrorKind::Unavailable, "");
}

/// A plugin written with an older contract, 0.1 to 0.4: it says so, takes
/// no other from the server, and declares nothing it has never heard of.
struct Old(FakePlugin, ContractVersion);

impl Plugin for Old {
    fn info(&self) -> PluginInfo {
        let mut info = self.0.info();
        info.contract = vec![self.1];
        info
    }
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        assert_eq!(config.core, self.1);
        let mut config = config.clone();
        config.core = CONTRACT;
        self.0.open(&config)
    }
}

#[test]
fn a_plugin_of_an_older_contract_works_and_is_asked_for_nothing_new() {
    let of_0_5 = [Call::WrapKey, Call::UnwrapKey];
    let of_0_3 = [Call::Encapsulate, Call::Decapsulate];
    let of_0_2 = [
        Call::CreateKeyPair,
        Call::Sign,
        Call::Verify,
        Call::Mac,
        Call::VerifyMac,
    ];
    old_plugin(1, &[&of_0_2[..], &of_0_3, &of_0_5].concat());
    old_plugin(2, &[of_0_3, of_0_5].concat());
    old_plugin(3, &of_0_5);
    old_plugin(4, &of_0_5);
}

fn old_plugin(minor: u16, new: &[Call]) {
    let version = ContractVersion { major: 0, minor };
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities
        .supports
        .retain(|support| !new.contains(&support.call));
    capabilities.identity = None;
    (capabilities.wraps, capabilities.unwraps) = (Vec::new(), Vec::new());
    capabilities.headers = false;
    let old = Old(FakePlugin::new().with_capabilities(capabilities), version);
    let place = Place::new();
    let served = Served::new(Arc::new(old), &place.socket()).unwrap();
    let backend = place.open();
    // What 0.4 says of a new key is passed over.
    let mut asked = aes("old");
    asked.parameters = vec![CryptographicParameters::default()];
    let created = backend.create_key(&ctx(), &asked).unwrap();
    assert!(created.facts.parameters.is_empty());
    let can = backend.capabilities();
    assert!(can.oaep.is_empty() && can.limits.is_empty() && can.makes_iv.is_empty());
    assert_eq!(can.identity, None);
    assert!(can.wraps.is_empty() && can.unwraps.is_empty() && !can.headers);
    assert_eq!(created.facts.header, None);
    served.calls();
    // What a key block says of a key would be passed over in silence, and the key
    // would be for anything: it is not sent.
    let mut asked = aes("for PINs");
    asked.header = Some(KeyBlockHeader::new("P0", 'E'));
    let made = backend.create_key(&ctx(), &asked);
    fails(made, ErrorKind::UnsupportedParameters, "key block");
    let wrap = WrapKey::new(WrapWith::AsKept);
    let wrapped = backend.wrap_key(&ctx(), &id("old"), &created.key, &wrap);
    fails(wrapped, ErrorKind::NotSupported, "does not declare");

    let parameters = CryptographicParameters::default();
    if new.contains(&Call::Verify) {
        let verify = Verify::new(b"key", &parameters, ToSign::Data(b"data"), b"signature");
        let verified = backend.verify(&ctx(), &verify);
        fails(verified, ErrorKind::NotSupported, "does not declare");
        let pair = backend.create_key_pair(&ctx(), &aes("pair"));
        fails(pair, ErrorKind::NotSupported, "does not declare");
    }
    if new.contains(&Call::Encapsulate) {
        let request = Encapsulate::new(aes("secret"), &parameters, b"key");
        let made = backend.encapsulate(&ctx(), &request);
        fails(made, ErrorKind::NotSupported, "does not declare");
    }
    // The plugin process did not hear of it.
    assert_eq!(served.calls(), Vec::<String>::new());

    // The same after a new connection: the version is agreed again.
    drop(served);
    let old = FakePlugin::new().with_capabilities(backend.capabilities());
    let _served = Served::new(Arc::new(Old(old, version)), &place.socket()).unwrap();
    until_it_is_back(&*backend);
}

/// A plugin that says who the test wants, and refuses its settings when the
/// test wants.
struct Changed {
    info: PluginInfo,
    refuses: bool,
    fake: FakePlugin,
}

impl Plugin for Changed {
    fn info(&self) -> PluginInfo {
        self.info.clone()
    }
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        match self.refuses {
            true => Err(BackendError::new(ErrorKind::BadSettings, "wrong\nPIN")),
            false => self.fake.open(config),
        }
    }
}

fn changed(change: impl FnOnce(&mut Changed)) -> Arc<dyn Plugin> {
    let fake = FakePlugin::new();
    let mut changed = Changed {
        info: fake.info(),
        refuses: false,
        fake,
    };
    change(&mut changed);
    Arc::new(changed)
}

#[test]
fn another_plugin_at_the_same_socket_is_not_taken_for_the_first() {
    let place = Place::new();
    let mut served = place.serve(&Arc::new(FakePlugin::new()));
    let backend = place.open();
    let mut other = FakePlugin::full_capabilities();
    other.labels = false;
    let mut newer = FakePlugin::full_capabilities();
    newer.loaded = vec![LoadedLibrary {
        path: "/usr/lib/libacme.so".to_owned(),
        sha256: [1; 32],
    }];

    let others = [
        (
            changed(|plugin| plugin.info.name = "acme".to_owned()),
            "acme",
        ),
        (
            changed(|plugin| plugin.info.contract = vec![ContractVersion { major: 9, minor: 0 }]),
            "9.0",
        ),
        (
            Arc::new(FakePlugin::new().with_capabilities(other)) as Arc<dyn Plugin>,
            "other capabilities",
        ),
    ];
    for (other, why) in others {
        drop(served);
        served = Served::new(other, &place.socket()).unwrap();
        let start = Instant::now();
        loop {
            let health = backend.health(Instant::now() + SECOND);
            let Health::Down(said) = health else {
                panic!("{why}: {health:?}");
            };
            if said.contains(why) {
                break;
            }
            assert!(start.elapsed() < 40 * SECOND, "{said}");
            std::thread::sleep(Duration::from_millis(20));
        }
        fails(
            backend.random(&ctx(), 4),
            ErrorKind::Unavailable,
            "no connection",
        );
    }
    // A newer library is not another plugin.
    drop(served);
    let newer = Arc::new(FakePlugin::new().with_capabilities(newer));
    let _served = place.serve(&newer);
    until_it_is_back(&*backend);
}

/// A wrong PIN tried again and again locks a token. Also with a token that
/// refuses it after the server has stopped waiting.
#[test]
fn settings_the_plugin_refuses_are_not_tried_again() {
    for late in [false, true] {
        let place = Place::new();
        let served = place.serve(&Arc::new(FakePlugin::new()));
        let backend = place.open();
        drop(served);
        let served = Served::new(changed(|plugin| plugin.refuses = true), &place.socket()).unwrap();
        if late {
            served.next("Open", Fault::Late(SECOND * 3 / 2));
        }
        let mut said = Vec::new();
        for _ in 0..150 {
            let health = backend.health(Instant::now() + SECOND);
            assert!(matches!(health, Health::Down(_)), "{health:?}");
            said.push(health);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(served.calls(), ["Greet", "Close", "Open"], "{late}");
        let Some(Health::Down(said)) = said.pop() else {
            unreachable!()
        };
        // One line of the log, whatever the plugin writes.
        assert!(
            said.contains("not asked again") && said.ends_with("wrong PIN"),
            "{said}"
        );
    }
}

/// It is waited for, and not opened again meanwhile.
#[test]
fn a_plugin_that_is_slow_to_open_is_opened_once() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    let backend = place.open();
    drop(served);
    let served = place.serve(&Arc::new(FakePlugin::new()));
    served.next("Open", Fault::Late(3 * SECOND));
    let start = Instant::now();
    while backend.health(Instant::now() + SECOND / 2) != Health::Ok {
        assert!(start.elapsed() < 20 * SECOND);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(start.elapsed() >= 3 * SECOND);
    assert_eq!(served.calls(), AGAIN);
}

/// The core may ask as often as it wants: it is the wait that decides.
#[test]
fn a_plugin_that_is_wrong_every_time_is_not_asked_without_end() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    let backend = place.open();
    drop(served);
    let served = Served::new(changed(|_| ()), &place.socket()).unwrap();
    for _ in 0..50 {
        served.next("Greet", Fault::Answers(vec![0xff]));
    }
    let start = Instant::now();
    while start.elapsed() < 4 * SECOND {
        let health = backend.health(Instant::now() + SECOND);
        assert!(matches!(health, Health::Down(_)), "{health:?}");
    }
    // At 0 s, after 0.5 to 1 s, after 1 to 2 s more, and after 2 to 4.
    let greeted = served.calls().len();
    assert!((3..=4).contains(&greeted), "{greeted}");
}

#[test]
fn a_plugin_that_opens_and_falls_at_once_is_not_opened_without_end() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    let backend = place.open();
    served.calls();
    let start = Instant::now();
    while start.elapsed() < 4 * SECOND {
        // It answers whatever a connection begins with, and nothing after.
        served.next("Health", Fault::Cuts);
        let health = backend.health(Instant::now() + SECOND);
        assert!(matches!(health, Health::Down(_)), "{health:?}");
    }
    // At 0 s, after 0.5 to 1 s, after 1 to 2 s more, and after 2 to 4.
    let calls = served.calls();
    let opened = calls.iter().filter(|call| *call == "Open").count();
    assert!((3..=4).contains(&opened), "{opened}");
}

#[test]
fn a_plugin_that_is_not_there_or_not_right_is_not_opened() {
    let place = Place::new();
    let find = |why: &str| {
        let found = place.find().map(|plugin| plugin.info());
        fails(found, ErrorKind::Unavailable, why);
    };
    find("No such file");
    let served = Served::new(changed(|_| ()), &place.socket()).unwrap();
    served.next("Greet", Fault::Answers(b"HTTP/1.1 200 OK".to_vec()));
    find("greeting");
    // Its settings are for it to read.
    let found = place.find().unwrap();
    let opened = found.open(&Config::new("{\"pin\": 1}")).map(|_| ());
    fails(opened, ErrorKind::BadSettings, "the fake has no setting");
    drop(served);
    // The socket is there, and nobody listens.
    find("refused");
    let nine =
        changed(|plugin| plugin.info.contract = vec![ContractVersion { major: 9, minor: 0 }]);
    let served = Served::new(nine, &place.socket()).unwrap();
    find("9.0");
    drop(served);
    // One line of the log, however many versions it speaks.
    let many = changed(|plugin| {
        plugin.info.contract = vec![ContractVersion { major: 9, minor: 0 }; 10_000];
    });
    let _served = Served::new(many, &place.socket()).unwrap();
    let error = place.find().map(|plugin| plugin.info()).unwrap_err();
    assert!(error.detail.len() <= 500, "{}", error.detail.len());
}

#[test]
fn a_greeting_that_never_ends_is_cut() {
    let place = Place::new();
    let served = place.serve(&Arc::new(FakePlugin::new()));
    served.next("Greet", Fault::Hangs);
    let me = rustix::process::geteuid().as_raw();
    let socket = Socket::new(place.socket(), me).unwrap();
    let found = PluginProcess::find(socket, SECOND).map(|plugin| plugin.info());
    fails(found, ErrorKind::Unavailable, "deadline");
}

// --- A process apart -------------------------------------------------

const SOCKET: &str = "KMIPKIT_SERVER_TEST_SOCKET";

/// Not a test: the plugin process of the one below, which runs this same
/// program and asks for this alone.
#[test]
#[ignore = "it is the plugin process of another test, and never ends"]
fn plugin_process() {
    let socket = std::env::var_os(SOCKET).expect("another test runs this");
    serve(Arc::new(FakePlugin::new()), Path::new(&socket)).unwrap();
}

struct Process(Child);

impl Process {
    fn start(socket: &Path) -> Process {
        std::fs::remove_file(socket).ok();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "plugin_process"])
            .env(SOCKET, socket)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        Process(child)
    }
}

impl Drop for Process {
    /// `SIGKILL`: it says goodbye to nobody.
    fn drop(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

#[test]
fn a_process_that_is_killed_and_replaced_is_found_again() {
    let place = Place::new();
    let process = Process::start(&place.socket());
    let start = Instant::now();
    let plugin = loop {
        match place.find() {
            Ok(plugin) => break plugin,
            Err(error) => assert!(start.elapsed() < 10 * SECOND, "{error}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let backend = plugin.open(&Config::new("{}")).unwrap();
    let key = backend.create_key(&ctx(), &aes("killed")).unwrap().key;

    drop(process);
    fails(backend.random(&ctx(), 4), ErrorKind::Unavailable, "");
    let health = backend.health(Instant::now() + SECOND);
    assert!(matches!(health, Health::Down(_)), "{health:?}");
    let health = backend.health(Instant::now() + SECOND);
    assert!(matches!(health, Health::Down(_)), "{health:?}");

    let _process = Process::start(&place.socket());
    until_it_is_back(&*backend);
    // It keeps its keys in memory: this one is new.
    let described = backend.describe_key(&ctx(), &id("killed"), &key);
    fails(described, ErrorKind::KeyNotFound, "");
}
