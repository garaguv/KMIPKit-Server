//! What a library gives and makes no sense (`c/nonsense.c`) is an error of the
//! plugin, and it can go on.

mod common;

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Instant;

use common::{build, context, load};
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::CryptographicUsageMask;
use kmipkit_plugin::{
    Backend, Config, ContractVersion, CreateKey, Decapsulate, Destroyed, Encapsulate, ErrorKind,
    Health, KeyClass, KeyRef, KeySpec, ObjectId, Plugin, Sign, ToSign, Verify, WrapKey, WrapWith,
};
use kmipkit_plugin_c::Library;

const SOURCE: &str = "tests/c/nonsense.c";

fn wrong_table(name: &str, wrong: &str) -> Result<Library, String> {
    load(name, SOURCE, &[&format!("-DWRONG_TABLE={wrong}")])
}

#[test]
fn a_table_that_makes_no_sense_is_not_used() {
    for (at, (wrong, why)) in [
        ("return NULL", "a null pointer"),
        (
            "table.known.abi=2",
            "the version 2 of the ABI, and this program is of the version 1",
        ),
        ("table.known.size=0", "0 is not its size"),
        (
            "table.known.contract_minor=6",
            "made for the contract 0.6, and this program speaks 0.5",
        ),
        (
            "table.known.contract_major=70000",
            "made for the contract 65535.5",
        ),
        ("table.known.destroy_key=NULL", "has no destroy_key"),
        ("table.known.name=NULL", "name: it is not there"),
        (
            "table.known.vendor=\"\\xff\"",
            "vendor: a text that is not UTF-8",
        ),
        (
            "table.known.version=endless",
            "version: a text that does not end",
        ),
        (
            "table.known.size=sizeof(table),table.more=(void(*)(void))kmipkit_plugin_entry",
            "built with a newer header",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let said = wrong_table(&format!("table-{at}"), wrong).err();
        assert!(said.is_some_and(|said| said.contains(why)), "{wrong}");
    }
    let said = load("no-entry", SOURCE, &["-DNO_ENTRY", "-Wno-unused"])
        .err()
        .unwrap();
    assert!(
        said.contains("does not export kmipkit_plugin_entry"),
        "{said}"
    );
    // One of a newer header that uses nothing of what is new.
    assert!(wrong_table("table-newer", "table.known.size=sizeof(table)").is_ok());
}

/// One built with the header of the contract 0.2, whose table ends before the
/// two calls: what would be in their place is not read.
#[test]
fn a_library_of_the_contract_0_2_works_and_has_nothing_of_0_3() {
    let old = "table.known.size=offsetof(kmipkit_plugin,encapsulate),\
               table.known.contract_minor=2,\
               memset(&table.known.encapsulate,0x5a,2*sizeof(void(*)(void)))";
    let library = wrong_table("table-0-2", old).unwrap();
    let version = ContractVersion { major: 0, minor: 2 };
    assert_eq!(library.info().contract, [version]);
    // It says that it shares secrets, or the call would stop before.
    let backend = open(&library, "shares").unwrap();
    let id = ObjectId("secret".to_owned());
    let spec = KeySpec::new(KeyClass::SecretData, None, 256);
    let secret = CreateKey::new(id.clone(), spec, CryptographicUsageMask::DERIVE_KEY, true);
    let parameters = CryptographicParameters::new();
    let request = Encapsulate::new(secret.clone(), &parameters, b"key");
    let made = backend.encapsulate(&context(), &request).unwrap_err();
    assert_eq!(made.detail, "the library does not have encapsulate");
    let request = Decapsulate::new(secret, &parameters, b"data");
    let made = backend.decapsulate(&context(), &id, &KeyRef(vec![1]), &request);
    let made = made.unwrap_err();
    assert_eq!(made.kind, ErrorKind::NotSupported);
    assert_eq!(made.detail, "the library does not have decapsulate");
}

/// One built with the header of the contract 0.3: its capabilities and its facts
/// end before what 0.4 added, and what is in that place is not read.
#[test]
fn a_library_of_the_contract_0_3_works_and_has_nothing_of_0_4() {
    let old = ["-DOF_0_3", "-DWRONG_TABLE=table.known.contract_minor=3"];
    let library = load("of-0-3", SOURCE, &old).unwrap();
    let version = ContractVersion { major: 0, minor: 3 };
    assert_eq!(library.info().contract, [version]);
    let backend = open(&library, "right").unwrap();
    let can = backend.capabilities();
    assert_eq!((can.max_message_bytes, can.supports.len()), (16, 5));
    assert!(can.oaep.is_empty() && can.limits.is_empty() && can.makes_iv.is_empty());
    assert_eq!(can.identity, None);

    let id = ObjectId("right".to_owned());
    let spec = KeySpec::new(KeyClass::Symmetric, None, 8);
    let mut request = CreateKey::new(id.clone(), spec.clone(), Default::default(), true);
    request.parameters = vec![CryptographicParameters::new()];
    let created = backend.create_key(&context(), &request).unwrap();
    assert_eq!(created.facts.spec, spec);
    assert!(created.facts.extractable && created.facts.parameters.is_empty());
    let described = backend.describe_key(&context(), &id, &created.key);
    assert_eq!(described.unwrap(), created.facts);
}

/// And one built with that of 0.4, of what 0.5 added.
#[test]
fn a_library_of_the_contract_0_4_works_and_has_nothing_of_0_5() {
    let old = [
        "-DOF_0_4",
        "-DWRONG_TABLE=table.known.size=offsetof(kmipkit_plugin,wrap_key),\
         table.known.contract_minor=4,\
         memset(&table.known.wrap_key,0x5a,2*sizeof(void(*)(void)))",
    ];
    let library = load("of-0-4", SOURCE, &old).unwrap();
    let version = ContractVersion { major: 0, minor: 4 };
    assert_eq!(library.info().contract, [version]);
    let backend = open(&library, "right").unwrap();
    let can = backend.capabilities();
    assert!(can.wraps.is_empty() && can.unwraps.is_empty() && !can.headers);
    let id = ObjectId("right".to_owned());
    let spec = KeySpec::new(KeyClass::Symmetric, None, 8);
    let request = CreateKey::new(id.clone(), spec, Default::default(), true);
    let facts = backend.create_key(&context(), &request).unwrap().facts;
    assert!(facts.extractable && !facts.wrappable);
    assert_eq!((facts.header, facts.check_value), (None, None));
    let request = WrapKey::new(WrapWith::AsKept);
    let wrapped = backend.wrap_key(&context(), &id, &KeyRef(vec![1]), &request);
    assert_eq!(wrapped.unwrap_err().kind, ErrorKind::NotSupported);
}

fn open(library: &Library, how: &str) -> Result<Box<dyn Backend>, (ErrorKind, String)> {
    let opened = library.open(&Config::new(how));
    opened.map_err(|error| (error.kind, error.detail))
}

#[test]
fn a_backend_that_makes_no_sense_is_closed_again() {
    let library = load("opening", SOURCE, &[]).unwrap();
    for how in [
        "open: an error that is none",
        "open: an answer",
        "no answer",
        "null",
        "twice",
        "storage",
        "max_concurrent",
        "max_message_bytes",
        "listing",
        "destroy",
        "supports",
        "keeps",
        "understands",
        "loaded",
        "oaep",
        "limits",
        "makes_iv",
        "identity",
        "wraps",
        "headers",
        "cipher_macs",
        "derives",
    ] {
        let (kind, why) = open(&library, how).err().unwrap();
        assert_eq!(kind, ErrorKind::Internal, "{how}: {why}");
        assert!(why.contains("makes no sense"), "{how}: {why}");
    }
    let refused = open(&library, "open: refused").err().unwrap();
    assert_eq!(refused, (ErrorKind::BadSettings, "a wrong PIN".to_owned()));
    let (kind, why) = open(&library, "an error").err().unwrap();
    assert_eq!(
        (kind, &why[..]),
        (ErrorKind::Unavailable, "the library does not say why")
    );
    let (kind, _) = open(&library, "with a \0").err().unwrap();
    assert_eq!(kind, ErrorKind::BadSettings);
    // Each of them was closed, or this would not open; and one that is right
    // is closed when it is dropped.
    drop(open(&library, "right").unwrap());
    open(&library, "right").unwrap();
}

/// The same answer to a question and to a creation.
fn both(backend: &dyn Backend, how: &str) -> [Result<(), (ErrorKind, String)>; 2] {
    let id = ObjectId(how.to_owned());
    let spec = KeySpec::new(KeyClass::Symmetric, None, 8);
    let request = CreateKey::new(id.clone(), spec, CryptographicUsageMask::default(), true);
    let described = backend
        .describe_key(&context(), &id, &KeyRef(vec![1]))
        .map(drop);
    let created = backend.create_key(&context(), &request).map(drop);
    [described, created].map(|answer| answer.map_err(|error| (error.kind, error.detail)))
}

#[test]
fn an_answer_that_makes_no_sense_is_an_error_of_the_plugin() {
    let library = load("answers", SOURCE, &[]).unwrap();
    let backend = open(&library, "right").unwrap();
    let backend = &*backend;
    for (how, why) in [
        ("ok, and no answer", "it returned OK with no answer"),
        ("null", "the facts: a null pointer"),
        (
            "an error and an answer",
            "an error and an answer in one call",
        ),
        ("an error that is none", "it returned 99"),
        ("twice", "an answer that is given twice"),
        (
            "an answer of another call",
            "an answer that is not of this call",
        ),
        ("bytes of nothing", "bytes: 99 is nothing that is given"),
        (
            "a stream that is too long",
            "the stream: 4097 bytes, and it has 4096 at most",
        ),
        ("no size", "the facts: 0 is not its size"),
        ("a size that is too large", "is not its size"),
        ("a newer header, used", "built with a newer header"),
        ("a bool that is none", "extractable: a bool that is neither"),
        ("a class that is none", "spec.key_class: 9 is none"),
        ("bytes at null", "public_key: 5 bytes at a null pointer"),
        ("bytes that are too long", "public_key: "),
        (
            "a text that is not one",
            "backend_id: a text that is not UTF-8",
        ),
        (
            "a text that does not end",
            "backend_id: a text that does not end",
        ),
        ("a list at null", "digests: 1, and a null pointer"),
        ("a list that is too long", "are too many"),
        ("a digest of no hash", "hashing_algorithm: it is not there"),
        ("an attribute that is not TTLV", "kept: "),
        ("an attribute of no KMIP", "kept: "),
        ("an attribute with no bytes", "kept: "),
        ("a way of use at null", "the parameters: a null pointer"),
        ("a header with no size", "the header: 0 is not its size"),
        ("a header with no usage", "header.usage: it is not there"),
        ("a header of no key block", "a key block cannot say it"),
        ("a check value of no method", "check_method: 0 is none"),
        ("a method of no check value", "check_value: it is not there"),
    ] {
        let [read, changed] = both(backend, how).map(Result::unwrap_err);
        assert_eq!(read.0, ErrorKind::Internal, "{how}: {}", read.1);
        // The key may be there.
        assert_eq!(changed.0, ErrorKind::OutcomeUnknown, "{how}");
        for said in [read.1, changed.1] {
            assert!(said.starts_with("the library makes no sense: "), "{said}");
            assert!(said.contains(why), "{how}: {said}");
        }
    }
    for how in ["right", "an older header", "a newer header"] {
        assert_eq!(both(backend, how), [Ok(()), Ok(())], "{how}");
    }
    let detail = |how| {
        let [read, changed] = both(backend, how).map(Result::unwrap_err);
        assert_eq!(read, changed);
        assert_eq!(read.0, ErrorKind::Denied, "{how}");
        read.1
    };
    let silent = "the library does not say why";
    assert_eq!(detail("an error with no text"), silent);
    assert_eq!(detail("an error with a null text"), silent);
    let strange = detail("an error with a text that is not one");
    assert_eq!(strange, "\u{fffd}\u{fffd}");
    let long = detail("an error with a text that does not end");
    assert_eq!(long, "a".repeat(4096));

    // Only of a creation.
    for how in ["a reference that is empty", "a reference that is too long"] {
        let changed = both(backend, how)[1].clone().unwrap_err();
        assert_eq!(changed.0, ErrorKind::OutcomeUnknown, "{how}");
        assert!(changed.1.contains("the reference: "), "{}", changed.1);
    }
}

#[test]
fn the_other_calls_that_make_no_sense() {
    let library = load("others", SOURCE, &[]).unwrap();
    let backend = open(&library, "right").unwrap();
    let (ctx, key) = (&context(), &KeyRef(vec![1]));
    let id = |text: &str| ObjectId(text.to_owned());

    let done = backend.destroy_key(ctx, &id("once"), key).unwrap();
    assert_eq!(done, Destroyed::Scheduled { at: 1 });
    let error = backend.destroy_key(ctx, &id("twice"), key).unwrap_err();
    assert_eq!(error.kind, ErrorKind::OutcomeUnknown);
    assert!(backend.export_key(ctx, &id("right"), key).is_ok());
    for how in ["a form that is none", "more than it said", "nothing"] {
        let error = backend.export_key(ctx, &id(how), key).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Internal, "{how}");
    }
    let parameters = &CryptographicParameters::new();
    let request = Sign::new(parameters, ToSign::Data(b""));
    let error = backend.sign(ctx, &id(""), key, &request).unwrap_err();
    assert_eq!(error.kind, ErrorKind::Internal);
    let request = Verify::new(b"", parameters, ToSign::Data(b""), b"");
    let error = backend.verify(ctx, &request).unwrap_err();
    assert!(error.detail.contains("valid: a bool"), "{error}");
    for bytes in [0, 5] {
        let error = backend.random(ctx, bytes).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Internal);
    }
    // One it does not declare does not reach it, and there is none to call.
    let error = backend.find_key(ctx, &id("")).unwrap_err();
    assert_eq!(error.kind, ErrorKind::NotSupported);
    for _ in 0..2 {
        let health = backend.health(Instant::now());
        assert!(
            matches!(&health, Health::Down(why) if why.contains("no sense")),
            "{health:?}"
        );
    }
}

#[test]
fn a_library_others_can_write_is_not_loaded() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let folder = folder.join(format!("ours-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("lib.so");
    std::fs::rename(build("ours", SOURCE, &[]), &file).unwrap();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    };
    mode(&folder, 0o755);
    assert!(Library::load(&file).is_ok());
    for (path, open, closed) in [
        (&file, 0o775, 0o755),
        (&file, 0o757, 0o755),
        (&folder, 0o775, 0o755),
        // As /tmp.
        (&folder, 0o1777, 0o755),
    ] {
        mode(path, open);
        let why = Library::load(&file).err().unwrap();
        mode(path, closed);
        assert!(why.starts_with("it is not loaded"), "{open:o}: {why}");
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn everything_again_with_the_sanitizers() {
    common::again_with_the_sanitizers();
}
