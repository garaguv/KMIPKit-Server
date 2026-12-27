//! A token that does not say what a key was before: one without
//! `CKA_ALWAYS_SENSITIVE`, or without `CKA_NEVER_EXTRACTABLE` (decision 0091).
//!
//! No test here needs a token: it is the one in memory (`common::library`).
//! `tests/failures.rs` has the same with SoftHSM behind.

mod common;

use common::*;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::Attribute;
use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm as A;
use kmipkit_plugin::{Backend, ErrorKind, ObjectId};

const SETTING: &str = "accept_unknown_key_history";

/// What a token may lack: one of the two, or both.
const LACKS: [(&str, &str); 3] = [
    ("no-always-sensitive", "CKA_ALWAYS_SENSITIVE"),
    ("no-never-extractable", "CKA_NEVER_EXTRACTABLE"),
    (
        "no-always-sensitive\nno-never-extractable",
        "CKA_ALWAYS_SENSITIVE",
    ),
];

/// The key is refused, and none is left in the token.
fn refused(backend: &dyn Backend) -> String {
    let name = id("history");
    let made = backend.create_key(&ctx(), &aes(&name)).unwrap_err();
    println!("pkcs11: {made}");
    assert_eq!(made.kind, ErrorKind::UnsupportedParameters);
    assert!(backend.find_key(&ctx(), &name).unwrap().is_empty());
    made.detail
}

/// By default such a token makes no key, and the error says what it lacks and
/// which setting there is.
#[test]
fn a_token_that_does_not_have_the_history_of_a_key_makes_none() {
    let (orders, settings) = library("none");
    let backend = open(&settings);
    for (lacks, attribute) in LACKS {
        orders.are(lacks);
        let why = refused(&*backend);
        assert!(why.contains(attribute) && why.contains(SETTING), "{why}");
    }
    orders.are("");
    backend.create_key(&ctx(), &aes(&id("has-it"))).unwrap();
}

/// With the setting, a key the token has just made is taken by what it says of
/// it now. All of it, and nothing that it does not say.
#[test]
fn with_the_setting_the_token_must_say_that_it_made_the_key_and_that_it_stays() {
    let (orders, mut settings) = library("setting");
    settings[SETTING] = true.into();
    let backend = open(&settings);
    for (lacks, _) in LACKS {
        orders.are(lacks);
        let name = id("made");
        let created = backend.create_key(&ctx(), &aes(&name)).unwrap();
        assert!(!created.facts.extractable);
        let described = backend.describe_key(&ctx(), &name, &created.key);
        assert_eq!(described.unwrap(), created.facts);
        for but in ["extractable", "not-local"] {
            orders.are(&format!("{lacks}\n{but}"));
            refused(&*backend);
        }
        orders.are(lacks);
        backend.destroy_key(&ctx(), &name, &created.key).unwrap();
    }
}

/// A token that says "no" is not one that does not have it, and nor is one
/// that has it and does not say it.
#[test]
fn a_key_that_could_leave_once_is_refused_with_the_setting_and_without_it() {
    for (name, takes) in [("no-setting", false), ("no-all-the-same", true)] {
        let (orders, mut settings) = library(name);
        settings[SETTING] = takes.into();
        let backend = open(&settings);
        for says in [
            "was-extractable",
            "was-extractable\nno-always-sensitive",
            "hides-history",
        ] {
            orders.are(says);
            refused(&*backend);
        }
    }
}

/// A key that is brought: what it was before is of somewhere else.
#[test]
fn a_key_that_is_brought_to_such_a_token_is_refused() {
    let (orders, mut settings) = library("brought");
    settings[SETTING] = true.into();
    settings["import"] = true.into();
    let backend = open(&settings);
    let bring = |name: &ObjectId| import(&*backend, name, symmetric(A::Aes, 128), both(), &[1; 16]);
    for (lacks, _) in LACKS {
        orders.are(lacks);
        let name = id("brought");
        let refused = bring(&name);
        println!("pkcs11: a key that is brought: {}", said(&refused));
        assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
        assert!(backend.find_key(&ctx(), &name).unwrap().is_empty());
    }
    orders.are("");
    bring(&id("brought")).unwrap();
}

/// A key another program made is not in the list, so nobody adopts it. Those
/// of the plugin are: the catalogue has them.
#[test]
fn a_key_of_another_program_in_such_a_token_cannot_be_adopted() {
    let (orders, mut settings) = library("adopted");
    settings[SETTING] = true.into();
    let theirs = id("theirs");
    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    let template = [
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::ValueLen(32.into()),
        Attribute::Id(vec![7; 16]),
        Attribute::Label(theirs.0.clone().into_bytes()),
        Attribute::Encrypt(true),
    ];
    let made = session.generate_key(&Mechanism::AesKeyGen, &template);
    made.unwrap();
    drop(session);
    drop(direct);

    let backend = open(&settings);
    let ours = id("ours");
    let listed = || {
        let page = backend.list_keys(&ctx(), None, 100).unwrap();
        let labels = page.keys.into_iter().filter_map(|key| key.id);
        labels.collect::<Vec<_>>()
    };
    backend.create_key(&ctx(), &aes(&ours)).unwrap();
    let all = listed();
    assert!(all.contains(&theirs) && all.contains(&ours));
    for (lacks, _) in LACKS {
        orders.are(lacks);
        assert_eq!(listed(), std::slice::from_ref(&ours), "{lacks}");
    }
}
