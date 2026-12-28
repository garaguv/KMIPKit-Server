//! What the plugin does when the token fails, with a library that fails on
//! purpose (`tests/shim/shim.c`) in front of SoftHSM.
//!
//! Every test here needs both, and is ignored without them. The settings
//! are those of `tests/token.rs`, with the shim as their `library`, and the
//! shim takes `KMIPKIT_SHIM_REAL`, the library behind, and
//! `KMIPKIT_SHIM_CONTROL`, a file the tests write.

mod common;

use std::fs;
use std::time::Duration;

use common::*;
use cryptoki::object::ObjectClass;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode as B, CryptographicAlgorithm as A, CryptographicUsageMask as Mask,
    HashingAlgorithm as H, MaskGenerator, PaddingMethod as P, RecommendedCurve,
};
use kmipkit_plugin::{
    Backend, Crypt, Direction, ErrorKind, Health, Mac, Plugin, Sign, Step, ToSign, Verify,
    VerifyMac,
};
use kmipkit_plugin_check::{Options, Switch, check, check_with};
use kmipkit_plugin_pkcs11::Pkcs11Plugin;

const DEVICE_ERROR: &str = "0x30";
/// The session was closed "during the execution of the function" (PKCS#11
/// 2.40, section 5.1.2): what it did, it did.
const SESSION_CLOSED: &str = "0xb0";
/// It was not valid "at the time that the function was invoked", which a
/// library may not be able to tell from the one above (section 5.1.8).
const SESSION_HANDLE_INVALID: &str = "0xb3";
const TOKEN_NOT_PRESENT: &str = "0xe0";
const USER_NOT_LOGGED_IN: &str = "0x101";
const KEY_HANDLE_INVALID: &str = "0x60";
const OBJECT_HANDLE_INVALID: &str = "0x82";

fn gcm() -> CryptographicParameters {
    CryptographicParameters::new().block_cipher_mode(B::Gcm)
}

/// The token is taken out, and put in again. Nothing is started again by
/// anybody.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_that_is_taken_out_and_put_in_again() {
    let orders = Orders::new();
    let backend = open(&settings());
    let name = id("out");
    let created = backend.create_key(&ctx(), &aes(&name)).unwrap();
    let logins = orders.count("C_Login");
    for _ in 0..2 {
        orders.are("removed");
        for _ in 0..3 {
            // Never "the key is not there", and never "destroyed".
            let described = backend.describe_key(&ctx(), &name, &created.key);
            println!("pkcs11: with the token out: {}", said(&described));
            assert_eq!(kind(described), Some(ErrorKind::Unavailable));
            let crypted = encrypt(&*backend, &name, &created.key, &gcm(), b"data");
            assert_eq!(kind(crypted), Some(ErrorKind::Unavailable));
            let found = backend.find_key(&ctx(), &name);
            assert_eq!(kind(found), Some(ErrorKind::Unavailable));
            let another = backend.create_key(&ctx(), &aes(&id("no")));
            assert_eq!(kind(another), Some(ErrorKind::Unavailable));
            let destroyed = backend.destroy_key(&ctx(), &name, &created.key);
            assert_eq!(kind(destroyed), Some(ErrorKind::Unavailable));
            assert!(down(&*backend));
        }
        orders.are("");
        assert_eq!(backend.health(deadline()), Health::Ok);
        let facts = backend.describe_key(&ctx(), &name, &created.key).unwrap();
        assert_eq!(facts, created.facts);
    }
    assert_eq!(orders.count("C_Login"), logins + 2, "one login each time");
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

/// The endurance part of the checker, with the token taken out and put in.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn the_plugin_passes_the_endurance_part() {
    let orders = Orders::new();
    let mut options = Options::default();
    options.endurance = Some(Duration::from_secs(15));
    options.switch = Some(Switch::new(move |there| {
        orders.are(if there { "" } else { "removed" });
        Ok(())
    }));
    let report = check_with(&Pkcs11Plugin::default(), &config(&settings()), &options);
    println!("{report}");
    assert!(report.passed(), "{report}");
}

/// The same, and what is lost is the library: it says to every call that it is
/// not initialized, and does not start until the backend is brought back.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn the_plugin_passes_the_endurance_part_when_its_library_is_lost() {
    let orders = Orders::new();
    let mut options = Options::default();
    options.endurance = Some(Duration::from_secs(15));
    options.switch = Some(Switch::new(move |there| {
        orders.are(&match there {
            true => String::new(),
            false => format!(
                "{}before C_Initialize 0x6",
                fall("before", "C_GetSessionInfo")
            ),
        });
        Ok(())
    }));
    let report = check_with(&Pkcs11Plugin::default(), &config(&settings()), &options);
    println!("{report}");
    assert!(report.passed(), "{report}");
}

/// The library is lost in each function that changes the token, before and
/// after its work. Nobody knows what it did, the plugin starts it again by
/// itself, and what is left is found by its label: each object of a pair too.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_library_that_is_lost_under_a_change() {
    let orders = Orders::new();
    let backend = open(&settings());
    let p256 = || curve(RecommendedCurve::P256, 256);
    let unknown = Some(ErrorKind::OutcomeUnknown);
    for function in ["C_GenerateKey", "C_GenerateKeyPair", "C_CreateObject"] {
        let name = id("lost-library");
        let make = || match function {
            "C_GenerateKey" => backend.create_key(&ctx(), &aes(&name)),
            "C_GenerateKeyPair" => backend.create_key_pair(&ctx(), &pair(&name, p256())),
            _ => import(&*backend, &name, symmetric(A::Aes, 128), both(), &[1; 16]),
        };
        for (when, left) in [("before", 0), ("after", 1)] {
            orders.are(&fall(when, function));
            assert_eq!(kind(make()), unknown, "{when} {function}");
            well(&*backend);
            let found = backend.find_key(&ctx(), &name).unwrap();
            assert_eq!(found.len(), left, "{when} {function}");
            for key in found {
                backend.destroy_key(&ctx(), &name, &key.key).unwrap();
            }
            // Of a pair the private object goes first, and the public stays.
            let created = make().unwrap();
            orders.are(&fall(when, "C_DestroyObject"));
            let destroyed = backend.destroy_key(&ctx(), &name, &created.key);
            assert_eq!(kind(destroyed), unknown, "{when} C_DestroyObject");
            well(&*backend);
            backend.destroy_key(&ctx(), &name, &created.key).unwrap();
            drop_and_look(&*backend, &name);
        }
    }
    let name = id("lost-library-uses");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    for when in ["before", "after"] {
        set_uses(&*backend, &name, &key, both()).unwrap();
        orders.are(&fall(when, "C_SetAttributeValue"));
        let changed = set_uses(&*backend, &name, &key, Mask::ENCRYPT);
        assert_eq!(kind(changed), unknown, "{when} C_SetAttributeValue");
        well(&*backend);
        set_uses(&*backend, &name, &key, Mask::ENCRYPT).unwrap();
    }
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// The token goes between the pieces of long data: the data is lost, and
/// says so, and the next one is well.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn long_data_ends_with_the_session_it_was_in() {
    let orders = Orders::new();
    let mut settings = settings();
    settings["max_streams"] = 2.into();
    settings["sessions"] = 1.into();
    let backend = open(&settings);
    let name = id("pieces");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let parameters = gcm();
    let piece = |step| {
        let mut request = Crypt::new(Direction::Encrypt, &parameters, &[1; 16]);
        request.step = step;
        backend.crypt(&ctx(), &name, &key, &request)
    };
    let begun = piece(Step::Begin).unwrap().stream.unwrap();
    orders.are("removed");
    let lost = piece(Step::Continue(begun.clone()));
    assert_eq!(kind(lost), Some(ErrorKind::Unavailable));
    orders.are("");
    let lost = piece(Step::Finish(begun));
    assert_eq!(kind(lost), Some(ErrorKind::BadParameters), "it ended");

    // The most the settings let, and the sessions come back at the end.
    for _ in 0..3 {
        let one = piece(Step::Begin).unwrap().stream.unwrap();
        let two = piece(Step::Begin).unwrap().stream.unwrap();
        assert_eq!(kind(piece(Step::Begin)), Some(ErrorKind::NoSpace));
        // Other calls go on meanwhile.
        backend.describe_key(&ctx(), &name, &key).unwrap();
        for stream in [one, two] {
            piece(Step::Finish(stream)).unwrap();
        }
    }
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// The token goes with as many long data half way as there may be, and comes
/// back before the plugin is asked anything. Their sessions are closed
/// before another is opened, because a library may give the number of one
/// that died to the next: a piece that came late would go into the session
/// of another client. And their places are free.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn long_data_is_forgotten_before_a_session_is_opened_again() {
    let orders = Orders::new();
    let mut settings = settings();
    settings["max_streams"] = 2.into();
    let backend = open(&settings);
    let name = id("forgotten");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let parameters = gcm();
    let piece = |step| {
        let mut request = Crypt::new(Direction::Encrypt, &parameters, &[1; 16]);
        request.step = step;
        backend.crypt(&ctx(), &name, &key, &request)
    };
    let begin = || piece(Step::Begin).unwrap().stream.unwrap();
    let before = [begin(), begin()];

    // The library is initialized by the backend that is open. Who asks for
    // the slots finds the token out, and its sessions die.
    orders.are("removed");
    let library = cryptoki::context::Pkcs11::new(settings["library"].as_str().unwrap()).unwrap();
    assert!(library.get_slots_with_token().unwrap().is_empty());
    orders.are("");
    let said = orders.said().len();
    assert_eq!(backend.health(deadline()), Health::Ok);
    let said = &orders.said()[said..];
    let is = |function: &'static str| move |line: &String| line.starts_with(function);
    let opened = said.iter().position(is("C_OpenSession"));
    let opened = opened.expect("the plugin opened a session when the token came back");
    let closed = said[..opened]
        .iter()
        .filter(|line| is("C_CloseSession")(line));
    // The one that kept the login, and those of the two long data.
    assert!(closed.count() >= 3, "{said:?}");

    let after = [begin(), begin()];
    for stream in before {
        let lost = piece(Step::Finish(stream));
        assert_eq!(kind(lost), Some(ErrorKind::BadParameters), "it ended");
    }
    for stream in after {
        piece(Step::Finish(stream)).unwrap();
    }
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// What a call answers that found its key and then cannot use the handle,
/// with each of these orders. Never "the key is gone".
fn a_handle_that_stops_being_good(orders: &Orders, bad: [&str; 3]) {
    let backend = open(&settings());
    let name = id("handle");
    let created = backend.create_key(&ctx(), &aes(&name)).unwrap();
    let [reads, encrypts, destroys] = bad;

    orders.are(reads);
    let found = backend.find_key(&ctx(), &name);
    println!("pkcs11: a handle that is no longer good: {}", said(&found));
    // Not "no key has this label": the journal would leave the key there.
    assert_eq!(kind(found), Some(ErrorKind::Unavailable));
    let described = backend.describe_key(&ctx(), &name, &created.key);
    assert_eq!(kind(described), Some(ErrorKind::Unavailable));
    orders.are(encrypts);
    let crypted = encrypt(&*backend, &name, &created.key, &gcm(), b"data");
    assert_eq!(kind(crypted), Some(ErrorKind::Unavailable));
    orders.are(destroys);
    let destroyed = backend.destroy_key(&ctx(), &name, &created.key);
    assert_eq!(kind(destroyed), Some(ErrorKind::Unavailable));

    // The key is there, and is found by who asks again.
    orders.are("");
    assert_eq!(backend.find_key(&ctx(), &name).unwrap().len(), 1);
    let facts = backend.describe_key(&ctx(), &name, &created.key).unwrap();
    assert_eq!(facts, created.facts);
    encrypt(&*backend, &name, &created.key, &gcm(), b"data").unwrap();
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
    // And one that is gone is said to be, by the search.
    let gone = backend.describe_key(&ctx(), &name, &created.key);
    assert_eq!(kind(gone), Some(ErrorKind::KeyNotFound));
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

/// The token says of a handle the plugin has just found that it is not
/// good.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_handle_the_token_no_longer_knows_is_not_a_key_that_is_gone() {
    let orders = Orders::new();
    let bad = [
        format!("before C_GetAttributeValue {OBJECT_HANDLE_INVALID}"),
        format!("before C_EncryptInit {KEY_HANDLE_INVALID}"),
        format!("before C_DestroyObject {OBJECT_HANDLE_INVALID}"),
    ];
    a_handle_that_stops_being_good(&orders, bad.each_ref().map(String::as_str));
}

/// The login ends between the search of a key and its use: the token forgets
/// the handles of its private objects (PKCS#11 2.40, section 5.6.8).
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_login_that_ends_in_the_middle_of_a_call_is_not_a_key_that_is_gone() {
    let orders = Orders::new();
    a_handle_that_stops_being_good(&orders, ["logout"; 3]);
}

/// A wrong PIN is given to the token once, however many times the plugin is
/// asked to open; and one that could be the last is not given at all.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_wrong_pin_is_tried_once() {
    let orders = Orders::new();
    let mut settings = settings();
    settings["token"] = new_token(&settings, "the-right-pin").into();
    settings["pin_file"] = pin_file("shim", "a-wrong-pin").into();
    let _ = fs::remove_file(orders.log());
    let plugin = Pkcs11Plugin::default();
    for attempt in 0..12 {
        let refused = plugin.open(&config(&settings)).err().unwrap();
        if attempt < 2 {
            println!("pkcs11: attempt {attempt}: {refused}");
        }
        assert_eq!(refused.kind, ErrorKind::BadSettings);
    }
    assert_eq!(orders.count("C_Login"), 1);

    // CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED, and a token whose PIN is
    // typed on it.
    settings["pin_file"] = pin_file("shim", "the-right-pin").into();
    for flags in ["0x20000", "0x40000", "0x100"] {
        orders.are(&format!("flags {flags}"));
        let refused = plugin.open(&config(&settings)).err().unwrap();
        println!("pkcs11: with the flags {flags}: {refused}");
        assert_eq!(refused.kind, ErrorKind::BadSettings);
    }
    assert_eq!(orders.count("C_Login"), 1);
    orders.are("");

    // The PIN is changed while the plugin runs, and the login is lost: once
    // too, and the backend says that it is down.
    let backend = plugin.open(&config(&settings)).unwrap();
    assert_eq!(orders.count("C_Login"), 2);
    pin_file("shim", "changed-by-somebody");
    orders.are("removed");
    assert!(down(&*backend));
    orders.are("");
    for _ in 0..5 {
        let refused = backend.find_key(&ctx(), &id("nothing"));
        assert_eq!(kind(refused), Some(ErrorKind::Unavailable));
        assert!(down(&*backend));
    }
    assert_eq!(orders.count("C_Login"), 3);
    drop(backend);
    let refused = plugin.open(&config(&settings)).err().unwrap();
    assert_eq!(refused.kind, ErrorKind::BadSettings);
    assert_eq!(orders.count("C_Login"), 3);
}

/// The length of a MAC is looked at here, and not left to the token.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_mac_that_is_not_whole_is_not_valid() {
    let orders = Orders::new();
    let backend = open(&settings());
    let name = id("short-mac");
    let spec = symmetric(A::HmacSha256, 256);
    let usage = Mask::MAC_GENERATE | Mask::MAC_VERIFY;
    let key = import(&*backend, &name, spec, usage, &[7; 32]).unwrap().key;
    let sha256 = CryptographicParameters::new().cryptographic_algorithm(A::HmacSha256);
    let made = backend.mac(&ctx(), &name, &key, &Mac::new(&sha256, b"data"));
    let mac = made.unwrap().mac.unwrap();
    orders.are("short-mac");
    for bytes in 0..=32 {
        let valid = Some(bytes == 32);
        let request = VerifyMac::new(&sha256, b"data", &mac[..bytes]);
        let whole = backend.verify_mac(&ctx(), &name, &key, &request).unwrap();
        assert_eq!(whole.valid, valid, "{bytes} bytes");
        // In pieces too.
        let mut request = VerifyMac::new(&sha256, b"da", &[]);
        (request.step, request.mac) = (Step::Begin, None);
        let begun = backend.verify_mac(&ctx(), &name, &key, &request).unwrap();
        let mut request = VerifyMac::new(&sha256, b"ta", &mac[..bytes]);
        request.step = Step::Finish(begun.stream.unwrap());
        let ended = backend.verify_mac(&ctx(), &name, &key, &request).unwrap();
        assert_eq!(ended.valid, valid, "{bytes} bytes, in pieces");
    }
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// A token that lets a use be taken away, and refuses to write one, even one
/// the key has: the plugin writes what changes.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_whose_uses_are_only_taken_away() {
    let orders = Orders::new();
    let backend = open(&settings());
    let name = id("uses-only-go");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    orders.are("uses-only-go");
    set_uses(&*backend, &name, &key, both()).unwrap();
    set_uses(&*backend, &name, &key, Mask::ENCRYPT).unwrap();
    let refused = set_uses(&*backend, &name, &key, both());
    assert_eq!(kind(refused), Some(ErrorKind::Denied));
    orders.are("");
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// The token does what it is asked, and its answer is lost: nobody knows,
/// and the server finds what is there by the identifier.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_change_whose_answer_is_lost_is_an_outcome_nobody_knows() {
    let orders = Orders::new();
    let backend = open(&settings());
    let p256 = || curve(RecommendedCurve::P256, 256);
    for (function, is_pair) in [("C_GenerateKey", false), ("C_GenerateKeyPair", true)] {
        let name = id("lost");
        let make = || match is_pair {
            true => backend.create_key_pair(&ctx(), &pair(&name, p256())),
            false => backend.create_key(&ctx(), &aes(&name)),
        };
        for (when, code, left) in [
            ("before", DEVICE_ERROR, 0),
            ("after", DEVICE_ERROR, 1),
            ("before", SESSION_CLOSED, 0),
            ("after", SESSION_CLOSED, 1),
            ("before", SESSION_HANDLE_INVALID, 0),
            ("after", SESSION_HANDLE_INVALID, 1),
            ("after", TOKEN_NOT_PRESENT, 1),
        ] {
            let order = format!("{when} {function} {code}");
            orders.are(&order);
            assert_eq!(kind(make()), Some(ErrorKind::OutcomeUnknown), "{order}");
            orders.are("");
            let found = backend.find_key(&ctx(), &name).unwrap();
            assert_eq!(found.len(), left, "{order}");
            for key in found {
                backend.destroy_key(&ctx(), &name, &key.key).unwrap();
            }
        }
        // And one that the token refuses is one the server can repeat.
        orders.are(&format!("before {function} {USER_NOT_LOGGED_IN}"));
        assert_eq!(kind(make()), Some(ErrorKind::Unavailable));
        orders.are("");

        for code in [DEVICE_ERROR, SESSION_CLOSED] {
            let created = make().unwrap();
            orders.are(&format!("after C_DestroyObject {code}"));
            let destroyed = backend.destroy_key(&ctx(), &name, &created.key);
            assert_eq!(kind(destroyed), Some(ErrorKind::OutcomeUnknown), "{code}");
            orders.are("");
            // The repeat finishes, with the public object of a pair too.
            backend.destroy_key(&ctx(), &name, &created.key).unwrap();
            drop_and_look(&*backend, &name);
        }
    }

    // A key that is imported, which is another function.
    let name = id("lost-import");
    orders.are(&format!("after C_CreateObject {SESSION_CLOSED}"));
    let lost = import(&*backend, &name, symmetric(A::Aes, 128), both(), &[1; 16]);
    assert_eq!(kind(lost), Some(ErrorKind::OutcomeUnknown));
    orders.are("");
    let [left] = &backend.find_key(&ctx(), &name).unwrap()[..] else {
        panic!("the key that was imported is not found once");
    };
    backend.destroy_key(&ctx(), &name, &left.key).unwrap();
    drop_and_look(&*backend, &name);

    for code in [DEVICE_ERROR, SESSION_CLOSED] {
        let name = id("lost-uses");
        let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
        orders.are(&format!("after C_SetAttributeValue {code}"));
        let changed = set_uses(&*backend, &name, &key, Mask::ENCRYPT);
        assert_eq!(kind(changed), Some(ErrorKind::OutcomeUnknown), "{code}");
        orders.are("");
        set_uses(&*backend, &name, &key, Mask::ENCRYPT).unwrap();
        backend.destroy_key(&ctx(), &name, &key).unwrap();
    }
}

/// Nothing with this label is left in the token, of any class.
fn drop_and_look(backend: &dyn Backend, name: &kmipkit_plugin::ObjectId) {
    assert!(backend.find_key(&ctx(), name).unwrap().is_empty());
    assert!(classes(name).is_empty());
}

/// The class of each object of the token with this label.
fn classes(name: &kmipkit_plugin::ObjectId) -> Vec<ObjectClass> {
    let settings = settings();
    // The library is initialized by the backend that is open.
    let library = cryptoki::context::Pkcs11::new(settings["library"].as_str().unwrap()).unwrap();
    let label = settings["token"].as_str().unwrap();
    let is = |slot: &cryptoki::slot::Slot| library.get_token_info(*slot).unwrap().label() == label;
    let slot = library.get_slots_with_token().unwrap().into_iter().find(is);
    let session = library.open_rw_session(slot.unwrap()).unwrap();
    let objects = labelled(&session, name);
    objects.into_iter().map(|(class, _)| class).collect()
}

/// A pair is two objects, and what destroys it may be cut between the two.
/// Whatever is left is found by its label, the public object too, and who
/// destroys what is found takes it away.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn what_is_left_of_a_pair_is_found_and_taken_away() {
    let orders = Orders::new();
    let backend = open(&settings());
    let pairs = [rsa(2048), curve(RecommendedCurve::P256, 256)];
    let cuts = [
        (ObjectClass::PUBLIC_KEY, "stays 2"),
        (ObjectClass::PRIVATE_KEY, "stays 3"),
    ];
    for (spec, (class, stays)) in pairs.iter().flat_map(|spec| cuts.map(|cut| (spec, cut))) {
        let name = id("half");
        let make = || backend.create_key_pair(&ctx(), &pair(&name, spec.clone()));
        let said = format!("{:?}, {stays}", spec.algorithm);

        // A creation that is undone, because the token says that the key
        // may leave it, and one of the two objects is not destroyed.
        orders.are(&format!("extractable\n{stays}"));
        assert_eq!(kind(make()), Some(ErrorKind::OutcomeUnknown), "{said}");
        orders.are("");
        assert_eq!(classes(&name), [class], "{said}: the other one is gone");
        let [left] = &backend.find_key(&ctx(), &name).unwrap()[..] else {
            panic!("{said}: what is left of the pair is not found once");
        };
        let described = backend.describe_key(&ctx(), &name, &left.key);
        match class == ObjectClass::PRIVATE_KEY {
            // The private object is the key, with its public object or not.
            true => assert_eq!(described.unwrap(), left.facts, "{said}"),
            false => assert_eq!(kind(described), Some(ErrorKind::KeyNotFound), "{said}"),
        }
        // A key with its label is there: it is not made twice.
        assert_eq!(kind(make()), Some(ErrorKind::AlreadyExists), "{said}");
        backend.destroy_key(&ctx(), &name, &left.key).unwrap();
        drop_and_look(&*backend, &name);

        // A destruction: the private object goes first.
        let created = make().unwrap();
        orders.are(stays);
        let cut = backend.destroy_key(&ctx(), &name, &created.key);
        assert_eq!(kind(cut), Some(ErrorKind::OutcomeUnknown), "{said}");
        orders.are("");
        let left = match class == ObjectClass::PRIVATE_KEY {
            true => vec![ObjectClass::PRIVATE_KEY, ObjectClass::PUBLIC_KEY],
            false => vec![ObjectClass::PUBLIC_KEY],
        };
        let mut there = classes(&name);
        there.sort_by_key(|class| *class != ObjectClass::PRIVATE_KEY);
        assert_eq!(there, left, "{said}");
        assert_eq!(backend.find_key(&ctx(), &name).unwrap().len(), 1, "{said}");
        // The repeat, with the reference the catalogue has.
        backend.destroy_key(&ctx(), &name, &created.key).unwrap();
        drop_and_look(&*backend, &name);
    }
}

/// A creation that fails half way is undone; and one that cannot be undone
/// says so.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_key_that_could_leave_is_not_kept() {
    let orders = Orders::new();
    let backend = open(&settings());
    let name = id("could-leave");
    let p256 = curve(RecommendedCurve::P256, 256);
    // The token says that what it made may leave it.
    orders.are("extractable");
    let refused = backend.create_key(&ctx(), &aes(&name));
    println!("pkcs11: a key that could leave: {}", said(&refused));
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    let refused = backend.create_key_pair(&ctx(), &pair(&name, p256.clone()));
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    let refused = import(&*backend, &name, symmetric(A::Aes, 128), both(), &[1; 16]);
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    orders.are("");
    drop_and_look(&*backend, &name);

    // It cannot be looked at, and it is undone: nothing changed.
    orders.are(&format!("before C_GetAttributeValue {DEVICE_ERROR}"));
    let refused = backend.create_key(&ctx(), &aes(&name));
    assert_eq!(kind(refused), Some(ErrorKind::Unavailable));
    orders.are("");
    drop_and_look(&*backend, &name);

    // Nor undone.
    orders.are(&format!(
        "before C_GetAttributeValue {DEVICE_ERROR}\nbefore C_DestroyObject {DEVICE_ERROR}"
    ));
    let lost = backend.create_key(&ctx(), &aes(&name));
    println!("pkcs11: neither looked at nor undone: {}", said(&lost));
    assert_eq!(kind(lost), Some(ErrorKind::OutcomeUnknown));
    orders.are("");
    let [left] = &backend.find_key(&ctx(), &name).unwrap()[..] else {
        panic!("what was not undone is not found once");
    };
    backend.destroy_key(&ctx(), &name, &left.key).unwrap();
    drop_and_look(&*backend, &name);
}

/// A pair whose public key the token does not say is not kept: the contract
/// promises it, of RSA as of a curve.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_pair_with_no_public_key_is_not_kept() {
    let orders = Orders::new();
    let backend = open(&settings());
    let name = id("no-public");
    orders.are("no-exponent");
    let refused = backend.create_key_pair(&ctx(), &pair(&name, rsa(2048)));
    println!("pkcs11: a pair with no public key: {}", said(&refused));
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    orders.are("");
    drop_and_look(&*backend, &name);
}

/// A PIN that logs in and is good for nothing else until its user changes
/// it: `open` says it, and not every call after.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_pin_that_has_to_be_changed() {
    let orders = Orders::new();
    // CKR_PIN_TOO_WEAK and CKR_PIN_EXPIRED.
    for code in ["0x1b8", "0xa3"] {
        orders.are(&format!("before C_FindObjectsInit {code}"));
        let refused = Pkcs11Plugin::default().open(&config(&settings()));
        let refused = refused.err().unwrap();
        println!("pkcs11: a PIN to be changed: {refused}");
        assert_eq!(refused.kind, ErrorKind::BadSettings, "{code}");
    }
    orders.are("");
    drop(open(&settings()));
}

/// A token that has locked its PIN goes on while its login does, and says
/// that it is not well before the login is lost.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_that_locked_its_pin_is_not_well() {
    let orders = Orders::new();
    let backend = open(&settings());
    // CKF_USER_PIN_LOCKED.
    orders.are("flags 0x40000");
    let health = backend.health(deadline());
    println!("pkcs11: {health:?}");
    assert!(matches!(health, Health::Degraded(_)), "{health:?}");
    orders.are("");
    assert_eq!(backend.health(deadline()), Health::Ok);
}

#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_that_chooses_its_iv() {
    let orders = Orders::new();
    let backend = open(&settings());
    let name = id("own-iv");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    orders.are("own-iv");
    let made = encrypt(&*backend, &name, &key, &gcm(), b"data").unwrap();
    assert_eq!(made.iv, Some(vec![0x5A; 12]), "the one it was made with");
    let parameters = gcm();
    let mut request = Crypt::new(Direction::Encrypt, &parameters, b"data");
    request.iv = Some(&[1; 12]);
    let refused = backend.crypt(&ctx(), &name, &key, &request);
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    orders.are("");
    let mut back = Crypt::new(Direction::Decrypt, &parameters, &made.data);
    (back.iv, back.tag) = (made.iv.as_deref(), made.tag.as_deref());
    let plain = backend.crypt(&ctx(), &name, &key, &back).unwrap();
    assert_eq!(&plain.data[..], b"data");
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// One that is only told to choose it with zeros, and one that takes the
/// zeros and does not say what it used.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_that_wants_the_iv_in_zeros() {
    let orders = Orders::new();
    let backend = open(&settings());
    let name = id("zero-iv");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    orders.are("zero-iv\nown-iv");
    let made = encrypt(&*backend, &name, &key, &gcm(), b"data").unwrap();
    assert_eq!(made.iv, Some(vec![0x5A; 12]));
    orders.are("zero-iv");
    let refused = encrypt(&*backend, &name, &key, &gcm(), b"data");
    println!("pkcs11: an IV nobody says: {}", said(&refused));
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    orders.are("");
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// A token that writes its IV when long data ends: the client was told
/// another, and gets no tag.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_that_chooses_its_iv_late_does_no_long_data() {
    let orders = Orders::new();
    let backend = open(&settings());
    let name = id("late-iv");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let parameters = gcm();
    let piece = |step| {
        let mut request = Crypt::new(Direction::Encrypt, &parameters, &[1; 16]);
        request.step = step;
        backend.crypt(&ctx(), &name, &key, &request)
    };
    orders.are("late-iv");
    let begun = piece(Step::Begin).unwrap().stream.unwrap();
    let more = piece(Step::Continue(begun)).unwrap().stream.unwrap();
    let refused = piece(Step::Finish(more));
    println!("pkcs11: an IV that comes late: {}", said(&refused));
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    orders.are("");
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// A token that refuses a template for an attribute the keys of a kind do
/// not have in it. The key does what was asked and nothing else, or it is
/// not kept.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_that_refuses_a_template_for_an_attribute() {
    let orders = Orders::new();
    let backend = open(&settings());
    let p256 = || curve(RecommendedCurve::P256, 256);
    let macs = Mask::MAC_GENERATE | Mask::MAC_VERIFY;
    let hmac = |name: &kmipkit_plugin::ObjectId| {
        let spec = symmetric(A::HmacSha256, 256);
        kmipkit_plugin::CreateKey::new(name.clone(), spec, macs, true)
    };
    orders.are("narrow");
    for (what, spec) in [("rsa", rsa(2048)), ("p256", p256())] {
        let name = id(what);
        let made = backend.create_key_pair(&ctx(), &pair(&name, spec)).unwrap();
        assert!(made.facts.public_key.is_some());
        backend.destroy_key(&ctx(), &name, &made.key).unwrap();
        drop_and_look(&*backend, &name);
    }

    // The token does not keep which MAC a key is for: the plugin does.
    let name = id("mac");
    let made = backend.create_key(&ctx(), &hmac(&name)).unwrap();
    let algorithm = made.facts.spec.algorithm;
    assert_eq!(algorithm, Some(A::HmacSha256.into()));
    assert_eq!(
        backend.find_key(&ctx(), &name).unwrap()[0].facts,
        made.facts
    );
    let of = |mac: A| CryptographicParameters::new().cryptographic_algorithm(mac);
    let (sha256, sha512) = (of(A::HmacSha256), of(A::HmacSha512));
    let right = backend.mac(&ctx(), &name, &made.key, &Mac::new(&sha256, b"data"));
    assert_eq!(right.unwrap().mac.unwrap().len(), 32);
    let other = backend.mac(&ctx(), &name, &made.key, &Mac::new(&sha512, b"data"));
    assert_eq!(kind(other), Some(ErrorKind::UnsupportedParameters));
    backend.destroy_key(&ctx(), &name, &made.key).unwrap();

    // What is brought too: its two objects.
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1);
    let key = openssl::ec::EcKey::generate(&group.unwrap()).unwrap();
    let key = openssl::pkey::PKey::from_ec_key(key).unwrap();
    let name = id("brought");
    let made = import_private(&*backend, &name, p256(), Mask::SIGN, &key);
    backend.destroy_key(&ctx(), &name, &made.key).unwrap();

    // A token that gives a key the uses nobody said.
    orders.are("narrow\nwide");
    let name = id("wide");
    let refused = backend.create_key_pair(&ctx(), &pair(&name, p256()));
    println!("pkcs11: a key with more uses: {}", said(&refused));
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    let refused = backend.create_key(&ctx(), &hmac(&name));
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    orders.are("");
    drop_and_look(&*backend, &name);
}

/// A token that is several devices, and answers with the serial number of
/// one or of another. By its label it is the same one, also when it is lost
/// and found; by its serial number it is another. And no key is said to be
/// gone because the setting changed.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_whose_serial_number_changes_is_known_by_its_label() {
    let orders = Orders::new();
    let by_serial = settings();
    let mut by_label = settings();
    by_label["known_by"] = "label".into();
    let name = id("known-by");
    let backend = open(&by_label);
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    orders.are("removed");
    assert!(down(&*backend));
    orders.are("other-serial");
    backend.describe_key(&ctx(), &name, &key).unwrap();
    drop(backend);
    let backend = open(&by_label);
    backend.describe_key(&ctx(), &name, &key).unwrap();
    drop(backend);

    let backend = open(&by_serial);
    let mixed = backend.describe_key(&ctx(), &name, &key);
    println!("pkcs11: known by another thing: {}", said(&mixed));
    assert_eq!(kind(mixed), Some(ErrorKind::Internal));
    let refused = backend.destroy_key(&ctx(), &name, &key);
    assert_eq!(kind(refused), Some(ErrorKind::Internal));
    let found = backend.find_key(&ctx(), &name).unwrap().remove(0).key;
    drop(backend);
    orders.are("");
    let backend = open(&by_serial);
    let another = backend.describe_key(&ctx(), &name, &found);
    assert_eq!(kind(another), Some(ErrorKind::KeyNotFound));
    drop(backend);
    open(&by_label).destroy_key(&ctx(), &name, &key).unwrap();
}

/// A token that has a PIN and does not say so, and one that is busy.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_with_no_flag_for_its_pin_and_a_busy_one() {
    let orders = Orders::new();
    // CKF_USER_PIN_INITIALIZED.
    orders.are("no-flags 0x8");
    let backend = open(&settings());
    let name = id("busy");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let ecb = CryptographicParameters::new().block_cipher_mode(B::Ecb);
    let request = Crypt::new(Direction::Decrypt, &ecb, &[1; 16]);
    // CKR_FUNCTION_FAILED: nothing is wrong with the data.
    orders.are("before C_Decrypt 0x6");
    let busy = backend.crypt(&ctx(), &name, &key, &request);
    assert_eq!(kind(busy), Some(ErrorKind::Internal));
    orders.are("");
    backend.crypt(&ctx(), &name, &key, &request).unwrap();
    backend.destroy_key(&ctx(), &name, &key).unwrap();
}

/// A mechanism the token does not have is not declared, and a token with few
/// sessions is said when the plugin opens and not when a call finds none.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_with_less() {
    let orders = Orders::new();
    // CKM_AES_GCM, and CKM_ECDSA.
    orders.are("no-mechanism 0x1087");
    let backend = open(&settings());
    let name = id("less");
    let key = backend.create_key(&ctx(), &aes(&name)).unwrap().key;
    let refused = encrypt(&*backend, &name, &key, &gcm(), b"data");
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    backend.destroy_key(&ctx(), &name, &key).unwrap();
    drop(backend);
    orders.are("no-mechanism 0x1041");
    let backend = open(&settings());
    let on_a_curve = |support: &&kmipkit_plugin::Support| support.algorithm == Some(A::Ec.into());
    let capabilities = backend.capabilities();
    let declared: Vec<_> = capabilities.supports.iter().filter(on_a_curve).collect();
    // A signature is verified with OpenSSL, whatever the token has.
    let [verifies] = &declared[..] else {
        panic!("more than Verify is declared on a curve: {declared:?}");
    };
    assert_eq!(verifies.call, kmipkit_plugin::Call::Verify);
    // The token would make the pair, and could not sign with it. Nor is a
    // size made that was not declared.
    for spec in [curve(RecommendedCurve::P256, 256), rsa(2560)] {
        let refused = backend.create_key_pair(&ctx(), &pair(&name, spec));
        println!("pkcs11: a pair that was not declared: {}", said(&refused));
        assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    }
    drop_and_look(&*backend, &name);
    drop(backend);

    orders.are("sessions 10");
    let refused = Pkcs11Plugin::default().open(&config(&settings())).err();
    let refused = refused.unwrap();
    println!("pkcs11: a token with 10 sessions: {refused}");
    assert_eq!(refused.kind, ErrorKind::BadSettings);
    let mut few = settings();
    (few["sessions"], few["max_streams"]) = (4.into(), 5.into());
    drop(open(&few));
    // The sessions it has in all count too, and not only those that write.
    orders.are("all-sessions 10");
    let refused = Pkcs11Plugin::default().open(&config(&settings())).err();
    assert_eq!(refused.unwrap().kind, ErrorKind::BadSettings);
    drop(open(&few));
}

/// A token that has PSS only together with the hash signs data, whole and in
/// pieces, and no digest that comes made. What it signs otherwise is as ever.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_that_signs_with_pss_only_what_it_hashes() {
    let orders = Orders::new();
    // CKM_RSA_PKCS_PSS.
    orders.are("no-mechanism 0xd");
    let mut settings = settings();
    settings["sessions"] = 1.into();
    settings["max_streams"] = 1.into();
    let backend = open(&settings);
    let name = id("pss-of-data");
    let created = backend.create_key_pair(&ctx(), &pair(&name, rsa(2048)));
    let created = created.unwrap();
    let public = created.facts.public_key.as_ref().unwrap();
    let (data, digest) = (b"what is signed", [1; 64]);
    let sign = |parameters: &CryptographicParameters, input, step| {
        let mut request = Sign::new(parameters, input);
        request.step = step;
        backend.sign(&ctx(), &name, &created.key, &request)
    };
    for (hash, bytes) in [(H::Sha256, 32), (H::Sha384, 48), (H::Sha512, 64)] {
        let named = CryptographicParameters::new()
            .cryptographic_algorithm(A::Rsa)
            .hashing_algorithm(hash);
        let mut pss = named.clone().padding_method(P::Pss);
        pss.mask_generator = Some(MaskGenerator::Mgf1.into());
        pss.mask_generator_hashing_algorithm = Some(hash.into());
        pss.salt_length = Some(bytes);
        let pkcs1 = named.padding_method(P::Pkcs1V1_5);
        for parameters in [&pss, &pkcs1] {
            let whole = sign(parameters, ToSign::Data(data), Step::Whole).unwrap();
            let begun = sign(parameters, ToSign::Data(&data[..5]), Step::Begin).unwrap();
            let next = Step::Continue(begun.stream.unwrap());
            let more = sign(parameters, ToSign::Data(&data[5..9]), next).unwrap();
            let last = Step::Finish(more.stream.unwrap());
            let ended = sign(parameters, ToSign::Data(&data[9..]), last).unwrap();
            for signed in [whole, ended] {
                let signature = signed.signature.unwrap();
                let request = Verify::new(public, parameters, ToSign::Data(data), &signature);
                let verified = backend.verify(&ctx(), &request).unwrap();
                assert_eq!(verified.valid, Some(true), "{parameters:?}");
            }
        }
        let digest = ToSign::Digest(&digest[..bytes as usize]);
        let refused = sign(&pss, digest, Step::Whole);
        println!("pkcs11: PSS of a digest: {}", said(&refused));
        assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
        sign(&pkcs1, digest, Step::Whole).unwrap();
        // One it does not have together with PSS, before the data begins.
        pss.hashing_algorithm = Some(H::Sha224.into());
        let refused = sign(&pss, ToSign::Data(data), Step::Begin);
        assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    }
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

/// A token that does not have what says that a key never could leave it. By
/// default it makes no key; with the setting it makes keys and pairs, and takes
/// none that is brought. Nothing that was refused is left.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_token_that_does_not_have_the_history_of_a_key() {
    let orders = Orders::new();
    let mut settings = settings();
    let p256 = || curve(RecommendedCurve::P256, 256);
    for takes in [false, true] {
        settings["accept_unknown_key_history"] = takes.into();
        let backend = open(&settings);
        for lacks in ["no-always-sensitive", "no-never-extractable"] {
            orders.are(lacks);
            for spec in [None, Some(p256()), Some(rsa(2048))] {
                let name = id("history");
                let made = match spec {
                    None => backend.create_key(&ctx(), &aes(&name)),
                    Some(spec) => backend.create_key_pair(&ctx(), &pair(&name, spec)),
                };
                println!("pkcs11: {lacks}, {takes}: {}", said(&made));
                match made {
                    Ok(made) if takes => {
                        backend.destroy_key(&ctx(), &name, &made.key).unwrap();
                    }
                    made => {
                        assert!(!takes);
                        assert_eq!(kind(made), Some(ErrorKind::UnsupportedParameters));
                    }
                }
                drop_and_look(&*backend, &name);
            }
            let name = id("history-brought");
            let spec = symmetric(A::Aes, 128);
            let brought = import(&*backend, &name, spec, both(), &[1; 16]);
            assert_eq!(kind(brought), Some(ErrorKind::UnsupportedParameters));
            drop_and_look(&*backend, &name);
        }
        orders.are("");
    }
}

/// A library that cannot change a key passes the checker if the settings say
/// so: nothing is declared that the token then refuses.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_library_that_cannot_change_a_key() {
    let orders = Orders::new();
    // CKR_FUNCTION_NOT_SUPPORTED.
    orders.are("before C_SetAttributeValue 0x54");
    let mut settings = settings();
    settings["change_uses"] = false.into();
    let report = check(&Pkcs11Plugin::default(), &config(&settings));
    println!("{report}");
    assert!(report.passed(), "{report}");
}

/// A library that is not thread safe takes one call at a time, and the whole
/// contract works.
#[test]
#[ignore = "needs the library that fails on purpose: see the head of the file"]
fn a_library_that_is_not_thread_safe() {
    let orders = Orders::new();
    orders.are("cant-lock");
    let backend = open(&settings());
    assert_eq!(backend.capabilities().max_concurrent, 1);
    let name = id("one-thread");
    let key = backend
        .create_key(
            &ctx(),
            &kmipkit_plugin::CreateKey::new(
                name.clone(),
                symmetric(A::HmacSha256, 256),
                Mask::MAC_GENERATE,
                false,
            ),
        )
        .unwrap()
        .key;
    let hmac = CryptographicParameters::new().cryptographic_algorithm(A::HmacSha256);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..20 {
                    let mut request = Mac::new(&hmac, b"data");
                    request.step = Step::Begin;
                    let begun = backend.mac(&ctx(), &name, &key, &request).unwrap();
                    request.step = Step::Finish(begun.stream.unwrap());
                    backend.mac(&ctx(), &name, &key, &request).unwrap();
                    assert_eq!(backend.health(deadline()), Health::Ok);
                }
            });
        }
    });
    backend.destroy_key(&ctx(), &name, &key).unwrap();
    drop(backend);
    let report = check(&Pkcs11Plugin::default(), &config(&settings()));
    println!("{report}");
    assert!(report.passed(), "{report}");
    assert_eq!(orders.count("overlap"), 0);
}
