//! A library that is lost, and is started again by the plugin (decision 0091).
//!
//! No test here needs a token: behind the library that fails on purpose
//! (`tests/shim/shim.c`) there is one in memory (`tests/shim/token.c`).
//! `tests/failures.rs` has the same with SoftHSM behind.

mod common;

use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{BlockCipherMode as B, CryptographicUsageMask as Mask};
use kmipkit_plugin::{Crypt, Direction, ErrorKind, Health, Plugin, Step, StreamRef};
use kmipkit_plugin_pkcs11::Pkcs11Plugin;

/// Set in a process that is to end: when its library hangs, and in which
/// function.
const CHILD: &str = "KMIPKIT_RESTART_CHILD";

fn ecb() -> CryptographicParameters {
    CryptographicParameters::new().block_cipher_mode(B::Ecb)
}

/// The library is lost in one function or in another, at its start or at its
/// end. The next calls find the token, its key and its login with nobody
/// starting anything, and the PIN is given once each time.
#[test]
fn a_library_that_is_lost_is_started_again_by_itself() {
    let (orders, settings) = library("itself");
    let backend = open(&settings);
    let name = id("itself");
    let created = backend.create_key(&ctx(), &aes(&name)).unwrap();
    let functions = [
        "C_GetSessionInfo",
        "C_FindObjectsInit",
        "C_FindObjects",
        "C_GetAttributeValue",
    ];
    for function in functions {
        for when in ["before", "after"] {
            let logins = orders.count("C_Login");
            orders.are(&fall(when, function));
            let lost = backend.describe_key(&ctx(), &name, &created.key);
            println!("pkcs11: lost {when} {function}: {}", said(&lost));
            // Never "the key is not there".
            assert_eq!(kind(lost), Some(ErrorKind::Unavailable), "{function}");
            well(&*backend);
            let facts = backend.describe_key(&ctx(), &name, &created.key);
            assert_eq!(facts.unwrap(), created.facts);
            assert_eq!(orders.count("C_Login"), logins + 1, "{when} {function}");
        }
    }
    let lost = 2 * functions.len();
    assert_eq!(orders.count("C_Finalize"), lost);
    // And the one of `open`.
    assert_eq!(orders.count("C_Initialize"), lost + 1);
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

/// Meanwhile a call does not enter and does not wait: it is told at once, and
/// so is who asks for the health.
#[test]
fn while_it_is_started_again_nothing_enters_and_nothing_waits() {
    let (orders, settings) = library("meanwhile");
    let backend = open(&settings);
    let name = id("meanwhile");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let lost = fall("before", "C_GetSessionInfo");
    orders.are(&format!("{lost}slow C_Finalize 2000"));
    backend.describe_key(&ctx(), &name, &key).unwrap_err();
    let start = Instant::now();
    let not_made = id("not-made");
    for _ in 0..5 {
        let Health::Down(why) = backend.health(deadline()) else {
            panic!("the library is being started again");
        };
        assert!(why.contains("is being started again"), "{why}");
        for refused in [
            backend.describe_key(&ctx(), &name, &key).map(drop),
            backend.create_key(&ctx(), &aes(&not_made)).map(drop),
            backend.destroy_key(&ctx(), &name, &key).map(drop),
        ] {
            assert_eq!(kind(refused), Some(ErrorKind::Unavailable));
        }
    }
    assert!(start.elapsed() < Duration::from_secs(1), "nothing waited");
    well(&*backend);
    // What was refused was not done.
    backend.describe_key(&ctx(), &name, &key).unwrap();
    assert!(backend.find_key(&ctx(), &not_made).unwrap().is_empty());
}

/// Many calls at once, and the library lost again and again under them. No
/// call is in it when it is finalized, and none says that the key is gone.
#[test]
fn no_call_is_in_the_library_when_it_ends() {
    let (orders, settings) = library("inside");
    let backend = open(&settings);
    let name = id("inside");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let until = Instant::now() + Duration::from_secs(4);
    let (mut done, mut refused) = (0, 0);
    thread::scope(|scope| {
        let calls: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let (mut done, mut refused) = (0, 0);
                    while Instant::now() < until {
                        match backend.describe_key(&ctx(), &name, &key) {
                            Ok(_) => done += 1,
                            Err(lost) => {
                                assert_eq!(lost.kind, ErrorKind::Unavailable, "{lost}");
                                refused += 1;
                                thread::sleep(Duration::from_millis(2));
                            }
                        }
                    }
                    (done, refused)
                })
            })
            .collect();
        while Instant::now() < until {
            let lost = fall("after", "C_FindObjects");
            orders.are(&format!("{lost}slow C_GetAttributeValue 5"));
            thread::sleep(Duration::from_millis(200));
        }
        for call in calls {
            let (its, no) = call.join().unwrap();
            (done, refused) = (done + its, refused + no);
        }
    });
    orders.are("");
    well(&*backend);
    let ends: Vec<_> = orders.said();
    let ends: Vec<_> = ends
        .iter()
        .filter(|line| line.starts_with("C_Finalize"))
        .collect();
    println!(
        "pkcs11: {done} done, {refused} refused, {} ends",
        ends.len()
    );
    assert!(ends.len() >= 5 && done > 0 && refused > 0);
    assert!(ends.iter().all(|end| *end == "C_Finalize 0x0"), "{ends:?}");
    backend.describe_key(&ctx(), &name, &key).unwrap();
}

/// What was under way when the library was lost. A function that changes the
/// token may have done it: nobody knows, and who asks later finds out.
#[test]
fn a_change_that_was_under_way_is_an_outcome_nobody_knows() {
    let (orders, settings) = library("under-way");
    let backend = open(&settings);
    for (when, left) in [("before", 0), ("after", 1)] {
        let name = id("under-way");
        orders.are(&fall(when, "C_GenerateKey"));
        let made = backend.create_key(&ctx(), &aes(&name));
        println!("pkcs11: lost {when} the key was made: {}", said(&made));
        assert_eq!(kind(made), Some(ErrorKind::OutcomeUnknown), "{when}");
        well(&*backend);
        let found = backend.find_key(&ctx(), &name).unwrap();
        assert_eq!(found.len(), left, "{when}");

        let name = id("under-way");
        let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
        orders.are(&fall(when, "C_SetAttributeValue"));
        let changed = set_uses(&*backend, &name, &key, Mask::ENCRYPT);
        assert_eq!(kind(changed), Some(ErrorKind::OutcomeUnknown), "{when}");
        well(&*backend);
        set_uses(&*backend, &name, &key, Mask::ENCRYPT).unwrap();

        orders.are(&fall(when, "C_DestroyObject"));
        let destroyed = backend.destroy_key(&ctx(), &name, &key);
        assert_eq!(kind(destroyed), Some(ErrorKind::OutcomeUnknown), "{when}");
        well(&*backend);
        let found = backend.find_key(&ctx(), &name).unwrap();
        assert_eq!(found.len(), 1 - left, "{when}");
        backend.destroy_key(&ctx(), &name, &key).unwrap();
    }
    // The key is made, and lost before it is looked at: nor can it be undone.
    let name = id("not-looked-at");
    orders.are(&fall("before", "C_GetAttributeValue"));
    let made = backend.create_key(&ctx(), &aes(&name));
    assert_eq!(kind(made), Some(ErrorKind::OutcomeUnknown));
    well(&*backend);
    assert_eq!(backend.find_key(&ctx(), &name).unwrap().len(), 1);
    // Lost before anything is asked to change: nothing did.
    let name = id("not-asked");
    orders.are(&fall("after", "C_GenerateRandom"));
    let made = backend.create_key(&ctx(), &aes(&name));
    assert_eq!(kind(made), Some(ErrorKind::Unavailable));
    well(&*backend);
    assert!(backend.find_key(&ctx(), &name).unwrap().is_empty());
}

/// Long data that was half way ends, and its places are free.
#[test]
fn long_data_ends_with_the_library() {
    let (orders, mut settings) = library("pieces");
    settings["max_streams"] = 2.into();
    let backend = open(&settings);
    let name = id("pieces");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let parameters = ecb();
    let piece = |step| {
        let mut request = Crypt::new(Direction::Encrypt, &parameters, &[1; 16]);
        request.step = step;
        backend.crypt(&ctx(), &name, &key, &request)
    };
    let begin = || -> StreamRef { piece(Step::Begin).unwrap().stream.unwrap() };
    let before = [begin(), begin()];
    assert_eq!(kind(piece(Step::Begin)), Some(ErrorKind::NoSpace));
    orders.are(&fall("before", "C_EncryptUpdate"));
    let [first, second] = before;
    let lost = piece(Step::Continue(first.clone()));
    assert_eq!(kind(lost), Some(ErrorKind::Unavailable));
    well(&*backend);
    let after = [begin(), begin()];
    for stream in [first, second] {
        let ended = piece(Step::Finish(stream));
        assert_eq!(kind(ended), Some(ErrorKind::BadParameters));
    }
    for stream in after {
        piece(Step::Finish(stream)).unwrap();
    }
}

/// A library that does not start is asked again, each time later: at once, a
/// second after and two seconds after that. The reason is told meanwhile, and
/// the plugin can be closed.
#[test]
fn it_waits_longer_each_time() {
    let (orders, settings) = library("waits");
    let backend = open(&settings);
    let name = id("waits");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    // CKR_FUNCTION_FAILED: what a library may say that finds nobody.
    let lost = || {
        format!(
            "{}before C_Initialize 0x6",
            fall("before", "C_GetSessionInfo")
        )
    };
    orders.are(&lost());
    let start = Instant::now();
    assert!(backend.describe_key(&ctx(), &name, &key).is_err());
    let mut tries = 0;
    while start.elapsed() < Duration::from_millis(2500) {
        tries = orders.count("C_Finalize");
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(tries, 2, "at 0 s and at 1 s");
    let Health::Down(why) = backend.health(deadline()) else {
        panic!("it has not started");
    };
    println!("pkcs11: {why}");
    assert!(
        why.ends_with("C_Initialize answered CKR FunctionFailed"),
        "{why}"
    );
    orders.are("");
    well(&*backend);
    assert_eq!(orders.count("C_Finalize"), 3, "at 3 s");
    assert!(start.elapsed() >= Duration::from_secs(3));
    backend.describe_key(&ctx(), &name, &key).unwrap();

    // The plugin is closed while it waits, and opened again.
    orders.are(&lost());
    assert!(backend.describe_key(&ctx(), &name, &key).is_err());
    while orders.count("C_Finalize") < 4 {
        thread::yield_now();
    }
    let start = Instant::now();
    drop(backend);
    assert!(
        start.elapsed() < Duration::from_millis(900),
        "it did not wait"
    );
    orders.are("");
    open(&settings).describe_key(&ctx(), &name, &key).unwrap();
}

/// After it is started again, another token is there with the label: no key is
/// said to be gone, and nothing is asked of it. If the token is known by its
/// label, it is the same one.
#[test]
fn another_token_is_not_taken_for_the_one_that_was() {
    let (orders, settings) = library("another");
    let backend = open(&settings);
    let name = id("another");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let logins = orders.count("C_Login");
    let lost = || format!("{}other-serial", fall("before", "C_GetSessionInfo"));
    orders.are(&lost());
    assert!(backend.describe_key(&ctx(), &name, &key).is_err());
    while orders.count("C_Finalize") < 2 {
        let refused = backend.destroy_key(&ctx(), &name, &key);
        assert_eq!(kind(refused), Some(ErrorKind::Unavailable));
        thread::sleep(Duration::from_millis(20));
    }
    assert!(down(&*backend));
    assert_eq!(
        orders.count("C_Login"),
        logins,
        "the other is not given the PIN"
    );
    orders.are("");
    well(&*backend);
    backend.describe_key(&ctx(), &name, &key).unwrap();
    drop(backend);

    let mut settings = settings;
    settings["known_by"] = "label".into();
    let backend = open(&settings);
    let name = id("label");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    orders.are(&lost());
    assert!(backend.describe_key(&ctx(), &name, &key).is_err());
    well(&*backend);
    backend.describe_key(&ctx(), &name, &key).unwrap();
}

/// The PIN was changed meanwhile: the old one is given once, and the calls say
/// why nothing works. No start is tried after that.
#[test]
fn a_pin_that_is_refused_is_not_given_again_by_a_start() {
    let (orders, settings) = library("pin");
    let backend = open(&settings);
    pin_file("token-pin", "9999");
    let logins = orders.count("C_Login");
    orders.are(&fall("before", "C_GetSessionInfo"));
    assert!(down(&*backend));
    while orders.count("C_Login") == logins {
        thread::yield_now();
    }
    thread::sleep(Duration::from_millis(1500));
    for _ in 0..3 {
        let refused = backend.find_key(&ctx(), &id("pin")).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Unavailable);
        assert!(refused.detail.contains("refuses the PIN"), "{refused}");
    }
    assert_eq!(orders.count("C_Login"), logins + 1);
    assert_eq!(orders.count("C_Finalize"), 1);
}

/// The PIN was wrong for a while, and right again when the library is started:
/// what was said of the wrong one is forgotten, for every call.
#[test]
fn a_start_that_logs_in_forgets_the_pin_that_was_refused() {
    let (orders, settings) = library("forgets");
    let backend = open(&settings);
    let name = id("forgets");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let describe = || backend.describe_key(&ctx(), &name, &key);
    thread::scope(|scope| {
        // One is in the library, and learns that it is lost when it leaves.
        orders.are("slow C_GetAttributeValue 1500");
        let slow = scope.spawn(describe);
        thread::sleep(Duration::from_millis(300));
        // Meanwhile the login ends, and the PIN of the file is refused.
        orders.are("logout");
        assert!(describe().is_err());
        orders.are("");
        pin_file("token-forgets", "9999");
        let refused = describe().unwrap_err();
        assert!(refused.detail.contains("refuses the PIN"), "{refused}");
        pin_file("token-forgets", "1234");
        orders.are(&fall("after", "C_GetAttributeValue"));
        assert_eq!(kind(slow.join().unwrap()), Some(ErrorKind::Unavailable));
    });
    well(&*backend);
    // Long data has the session of the start, and another call needs one more.
    let parameters = ecb();
    let mut request = Crypt::new(Direction::Encrypt, &parameters, &[1; 16]);
    request.step = Step::Begin;
    backend.crypt(&ctx(), &name, &key, &request).unwrap();
    describe().unwrap();
}

/// A search that fails says nothing of the key: never that the token refuses
/// it, which is its last word for the journal.
#[test]
fn a_search_that_fails_may_be_asked_again() {
    let (orders, settings) = library("search");
    let backend = open(&settings);
    let name = id("search");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    // CKR_GENERAL_ERROR, CKR_FUNCTION_FAILED and one of a vendor.
    for code in ["0x5", "0x6", "0x80000001"] {
        for function in ["C_FindObjectsInit", "C_FindObjects"] {
            orders.are(&format!("before {function} {code}"));
            let what = format!("{function} answers {code}");
            let destroyed = backend.destroy_key(&ctx(), &name, &key);
            assert_eq!(kind(destroyed), Some(ErrorKind::Unavailable), "{what}");
            let found = backend.find_key(&ctx(), &name);
            assert_eq!(kind(found), Some(ErrorKind::Unavailable), "{what}");
        }
    }
    orders.are("");
    backend.describe_key(&ctx(), &name, &key).unwrap();
    assert_eq!(orders.count("C_Finalize"), 0, "the library is not lost");
}

/// The library works, and does not find the token: some see one that came
/// back only after C_Initialize. That is tried after `restart_after_seconds`,
/// and not before.
#[test]
fn a_token_no_call_finds_is_looked_for_by_a_library_that_begins() {
    let (orders, mut settings) = library("missing");
    settings["restart_after_seconds"] = 1.into();
    let backend = open(&settings);
    let name = id("missing");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    orders.are("removed");
    let start = Instant::now();
    while orders.count("C_Finalize") == 0 {
        let lost = backend.describe_key(&ctx(), &name, &key);
        assert_eq!(kind(lost), Some(ErrorKind::Unavailable));
        assert!(start.elapsed() < Duration::from_secs(20));
        thread::sleep(Duration::from_millis(20));
    }
    assert!(start.elapsed() >= Duration::from_secs(1));
    orders.are("");
    well(&*backend);
    backend.describe_key(&ctx(), &name, &key).unwrap();
    // It is found by the next call, and the time begins again: three times out
    // for less than it, and more than it in all.
    let ends = orders.count("C_Finalize");
    for _ in 0..3 {
        orders.are("removed");
        assert!(down(&*backend));
        thread::sleep(Duration::from_millis(600));
        orders.are("");
        assert_eq!(backend.health(deadline()), Health::Ok);
    }
    assert_eq!(orders.count("C_Finalize"), ends);
}

/// One that takes a thread at a time is told so again.
#[test]
fn a_library_that_is_not_thread_safe_is_started_as_it_was() {
    let (orders, settings) = library("one-thread");
    orders.are("cant-lock");
    let backend = open(&settings);
    let name = id("one-thread");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let until = Instant::now() + Duration::from_secs(2);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while Instant::now() < until {
                    let _ = backend.describe_key(&ctx(), &name, &key);
                }
            });
        }
        while Instant::now() < until {
            orders.are(&format!("{}cant-lock", fall("before", "C_FindObjects")));
            thread::sleep(Duration::from_millis(300));
        }
    });
    orders.are("cant-lock");
    well(&*backend);
    backend.describe_key(&ctx(), &name, &key).unwrap();
    assert!(orders.count("C_Finalize") > 1);
    assert_eq!(orders.count("overlap"), 0);
}

/// What the process that ends writes in its log.
struct Stderr;

impl log::Log for Stderr {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        eprintln!("{:5} {}", record.level(), record.args());
    }
    fn flush(&self) {}
}

/// The process whose library hangs, as [`CHILD`] says.
fn hangs(when: &str, function: &str) {
    log::set_logger(&Stderr).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let (orders, mut settings) = library("hangs");
    settings["restart_limit_seconds"] = 1.into();
    println!("orders: {}", orders.log());
    let hour = format!("slow {function} 3600000\n");
    // A thread that hangs is there for an hour: nothing here waits for it.
    thread::spawn(|| {
        thread::sleep(Duration::from_secs(15));
        println!("the process goes on");
        std::process::exit(1);
    });
    if when == "open" {
        orders.are(&hour);
    }
    let backend = open(&settings);
    if when == "close" {
        orders.are(&hour);
        return drop(backend);
    }
    let name = id("hangs");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    thread::scope(|scope| {
        // It is in the library, and does not leave.
        orders.are(&hour);
        scope.spawn(|| backend.describe_key(&ctx(), &name, &key));
        thread::sleep(Duration::from_millis(300));
        orders.are(&format!("{hour}{}", fall("before", "C_GenerateRandom")));
        let _ = backend.create_key(&ctx(), &aes(&id("lost")));
        thread::sleep(Duration::from_secs(60));
    });
}

/// A library that hangs while it is started again, or a call that does not
/// leave it: nothing stops a thread that is in C. The process ends, says so,
/// and runs nothing of the library. So does the next one, if it hangs while the
/// plugin is opened, and one that hangs while it is closed.
#[test]
fn a_library_that_hangs_ends_the_process() {
    if let Ok(hang) = std::env::var(CHILD) {
        let (when, function) = hang.split_once(' ').unwrap();
        return hangs(when, function);
    }
    for hang in [
        "again C_Finalize",
        "again C_Initialize",
        "again C_GetAttributeValue",
        "open C_Initialize",
        "close C_Finalize",
    ] {
        let start = Instant::now();
        let ended = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_library_that_hangs_ends_the_process",
                "--nocapture",
            ])
            .env(CHILD, hang)
            .output()
            .unwrap();
        let (out, log) = (
            String::from_utf8_lossy(&ended.stdout),
            String::from_utf8_lossy(&ended.stderr),
        );
        println!("pkcs11: {hang} hangs: {}\n{log}", ended.status);
        assert_eq!(ended.status.code(), Some(75), "{out}{log}");
        assert!(start.elapsed() < Duration::from_secs(20));
        let last = log.lines().last().unwrap();
        assert!(last.starts_with("ERROR the PKCS#11 library does not answer: it had 1 s"));
        let orders = out.lines().find_map(|line| line.split_once("orders: "));
        let said = fs::read_to_string(orders.unwrap().1).unwrap();
        assert!(
            !said.contains("unloaded"),
            "the library was let end: {said}"
        );
    }
}

/// `open` does not say that a library that is lost is a wrong setting.
#[test]
fn a_library_that_is_lost_while_it_opens_is_unavailable() {
    let (orders, settings) = library("opens");
    let plugin = Pkcs11Plugin::default();
    orders.are(&fall("before", "C_GetTokenInfo"));
    let lost = plugin.open(&config(&settings));
    assert_eq!(kind(lost), Some(ErrorKind::Unavailable));
    // It left nothing open.
    orders.are("");
    plugin.open(&config(&settings)).unwrap();
}
