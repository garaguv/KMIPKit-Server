//! The whole checker over the fake backend: right, and wrong in each way a
//! check is there to catch.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, HashingAlgorithm, PaddingMethod, ProtectionStorageMask,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, CONTRACT, Call, Capabilities, Config, Context,
    ContractVersion, CreateKey, Created, Decapsulate, DestroyKind, Destroyed, Encapsulate,
    Encapsulated, ErrorKind, Health, ImportKey, KeyClass, KeyFacts, KeyRef, KeySpec, Listing,
    LoadedLibrary, Material, Oaep, ObjectId, Plugin, PluginInfo, Sign, Signed, StateChange,
    Storage, Support, ToSign, Verified, Verify, VerifyMac,
};
use kmipkit_plugin_check::{FileHash, Options, Outcome, Report, check, check_with};
use kmipkit_plugin_fake::{FakePlugin, Fault};

fn run(plugin: &dyn Plugin) -> Report {
    check(plugin, &Config::new("{}"))
}

fn failed(report: &Report) -> Vec<u8> {
    let failed = |check: &&kmipkit_plugin_check::Check| matches!(check.outcome, Outcome::Failed(_));
    report
        .checks
        .iter()
        .filter(failed)
        .map(|check| check.number)
        .collect()
}

fn skipped(report: &Report) -> Vec<u8> {
    let skipped =
        |check: &&kmipkit_plugin_check::Check| matches!(check.outcome, Outcome::Skipped(_));
    report
        .checks
        .iter()
        .filter(skipped)
        .map(|check| check.number)
        .collect()
}

/// A backend that only creates AES keys: no labels, no listing, no state,
/// no encryption.
fn only_creates() -> Capabilities {
    let mut capabilities =
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 2, 4096);
    capabilities.supports = vec![Support::keys(
        Call::CreateKey,
        KeyClass::Symmetric,
        Some(CryptographicAlgorithm::Aes.into()),
        &[256],
    )];
    capabilities
}

#[test]
fn the_fake_passes_every_check_but_the_endurance_part_and_none_is_skipped() {
    let report = run(&FakePlugin::new());
    assert!(report.passed(), "{report}");
    assert_eq!(report.checks.len(), 23);
    assert!(skipped(&report).is_empty(), "{report}");
    for check in &report.checks[..14] {
        assert_eq!(check.outcome, Outcome::Passed, "{report}");
    }
    // The MACs and what is derived say with which keys they were tried, and no other has a thing
    // to say.
    for check in &report.checks[..14] {
        let in_the_clear = |note: &String| note.ends_with("that the checker brought in the clear");
        assert_eq!(check.notes.is_empty(), check.number != 13, "{report}");
        assert!(check.notes.iter().all(in_the_clear), "{report}");
    }
    // The last one says how much it read, and what it cannot read.
    let [read] = &report.checks[14].notes[..] else {
        panic!("{report}")
    };
    assert!(read.ends_with("answers were read; the log of the plugin was not"));
    let errors: u32 = read.split(' ').next().unwrap().parse().unwrap();
    assert!(errors > 30, "{read}");
    assert_eq!(report.contract, CONTRACT);

    let text = report.to_string();
    assert!(
        text.ends_with("18 passed, 0 failed, 0 not declared, 5 not tried"),
        "{text}"
    );
}

/// The first line: what was tried, with what and when, and what it is not.
#[test]
fn the_first_line_says_what_was_tried_and_what_it_is_not() {
    let report = run(&FakePlugin::new());
    let text = report.to_string();
    let first = text.lines().next().unwrap();
    assert_eq!(first, report.headline());
    let version = env!("CARGO_PKG_VERSION");
    for said in [
        &format!("kmipkit-plugin-check {version}: the plugin fake 0.1.0, by KMIPKit,"),
        "tried against contract 0.5 of KMIPKit-Server",
        &format!("on {} (UTC)", report.date),
        "No KMIP was spoken",
        "Libraries the plugin says it loaded: none.",
        "The core of KMIPKit-Server has had no external audit.",
    ] {
        assert!(first.contains(said), "{said}: {first}");
    }
    // A day, as 2026-12-25.
    let date: Vec<&str> = report.date.split('-').collect();
    let lengths: Vec<usize> = date.iter().map(|part| part.len()).collect();
    assert_eq!(lengths, [4, 2, 2], "{}", report.date);
    assert!(date.iter().all(|part| part.parse::<u32>().is_ok()));
    assert!(
        text.lines()
            .nth(1)
            .unwrap()
            .contains("Nothing in it is signed")
    );
}

/// No word that promises more than it is: a report is what a program saw
/// one day, and it does not call a plugin any of these.
#[test]
fn the_report_promises_nothing() {
    let failing = FakePlugin::new().with_fault(Fault::IgnoresTag);
    let narrow = FakePlugin::new().with_capabilities(only_creates());
    for plugin in [FakePlugin::new(), failing, narrow] {
        let report = run(&plugin);
        for text in [report.to_string(), report.to_json()] {
            let text = text.to_lowercase();
            for word in [
                "verified",
                "certif",
                "secure",
                "safe",
                "complian",
                "approved",
                "guarant",
                "trusted",
                "validated",
            ] {
                assert!(!text.contains(word), "{word}: {text}");
            }
        }
    }
}

#[test]
fn the_report_as_json_says_the_same() {
    let report = run(&FakePlugin::new().with_capabilities(only_creates()));
    let json = report.to_json();
    assert!(!json.contains('\n'), "{json}");
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["report"], "kmipkit-plugin-check");
    assert_eq!(json["format"], 1);
    assert_eq!(json["checker"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["contract"], "0.5");
    assert_eq!(json["kmip_spoken"], false);
    assert_eq!(json["date"], report.date.as_str());
    assert_eq!(json["plugin"]["name"], "fake");
    assert_eq!(json["plugin"]["contract"][0], "0.5");
    assert_eq!(json["core_externally_audited"], false);
    assert_eq!(json["signed"], false);
    assert_eq!(json["no_check_failed"], true);
    let totals = serde_json::json!({
        "passed": 8, "failed": 0, "not_declared": 10, "not_tried": 5
    });
    assert_eq!(json["totals"], totals);
    let checks = json["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 23);
    assert_eq!(checks[0]["number"], 1);
    assert_eq!(checks[0]["outcome"], "passed");
    assert_eq!(checks[0]["why"], serde_json::Value::Null);
    assert_eq!(checks[5]["outcome"], "not_declared");
    assert_eq!(checks[5]["why"], "crypt is not declared");
    assert!(
        checks[14]["notes"][0]
            .as_str()
            .unwrap()
            .contains("were read")
    );

    let report = run(&FakePlugin::new().with_fault(Fault::IgnoresTag));
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(json["no_check_failed"], false);
    assert_eq!(json["checks"][5]["outcome"], "failed");
    assert!(
        json["checks"][5]["why"]
            .as_str()
            .unwrap()
            .contains("a tag with a bit changed")
    );
}

#[test]
fn the_report_says_what_was_skipped_because_it_is_not_declared() {
    let report = run(&FakePlugin::new().with_capabilities(only_creates()));
    assert!(report.passed(), "{report}");
    assert_eq!(
        skipped(&report),
        [4, 6, 9, 10, 12, 13, 14, 21, 22, 23],
        "{report}"
    );

    let text = report.to_string();
    for why in [
        "the backend declares no labels",
        "crypt is not declared",
        "the backend keeps no state of its own",
        "the backend does not list its keys",
        // Not skipped, but less was seen than with labels.
        "find_key is not declared",
    ] {
        assert!(text.contains(why), "{why}: {text}");
    }
    assert!(
        text.ends_with("8 passed, 0 failed, 10 not declared, 5 not tried"),
        "{text}"
    );
    assert!(
        text.contains(" 6  not declared What is encrypted"),
        "{text}"
    );
}

#[test]
fn a_backend_that_only_imports_is_checked_with_imported_keys() {
    let mut capabilities = only_creates();
    capabilities.supports[0].call = Call::ImportKey;
    capabilities.supports.push(Support::new(Call::ExportKey));
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    assert_eq!(
        skipped(&report),
        [4, 6, 9, 10, 12, 13, 14, 21, 22, 23],
        "{report}"
    );
}

#[test]
fn a_backend_that_makes_no_key_passes_what_needs_none() {
    let mut capabilities = only_creates();
    capabilities.supports = vec![Support::new(Call::Random)];
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    // What is left: the declarations, the feature, the deadline.
    assert_eq!(
        skipped(&report),
        [2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 21, 22, 23],
        "{report}"
    );
}

#[test]
fn a_backend_that_keeps_the_key_in_the_reference_is_not_asked_to_forget_it() {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.storage = Storage::InReference;
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    assert!(
        report.checks[4].notes[0].contains("lives in the reference"),
        "{report}"
    );
}

/// A backend that fixes how a key is used when it makes it: with what an operator
/// wrote for a client that says nothing, and with nothing written.
#[test]
fn a_backend_whose_keys_are_for_one_way_of_use_passes() {
    let sha256 = HashingAlgorithm::Sha256;
    let gcm = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .block_cipher_mode(BlockCipherMode::Gcm);
    let mut oaep = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .padding_method(PaddingMethod::Oaep)
        .hashing_algorithm(sha256);
    oaep.mask_generator_hashing_algorithm = Some(sha256.into());
    for written in [vec![gcm, oaep], vec![]] {
        let report = run(&FakePlugin::new().with_cbc().with_fixed_ways(written));
        assert!(report.passed(), "{report}");
        for check in &report.checks[..14] {
            assert_eq!(check.outcome, Outcome::Passed, "{report}");
        }
    }
}

/// What a service that keeps keys for others is like: the IV is its own, some
/// calls take less, its OAEP has one hash for both, and a key is erased some
/// days later.
#[test]
fn a_backend_that_can_do_less_and_says_so_passes() {
    let limited = |change: fn(&mut Capabilities)| {
        let mut capabilities = FakePlugin::full_capabilities();
        change(&mut capabilities);
        let report = run(&FakePlugin::new().with_capabilities(capabilities));
        assert!(report.passed(), "{report}");
        for check in &report.checks[..14] {
            assert_eq!(check.outcome, Outcome::Passed, "{report}");
        }
    };
    limited(|it| it.makes_iv = vec![BlockCipherMode::Gcm.into()]);
    limited(|it| it.limits = vec![(Call::Crypt, 1000), (Call::Sign, 300)]);
    limited(|it| it.destroy = DestroyKind::Scheduled);
    limited(|it| {
        let sha256 = HashingAlgorithm::Sha256;
        it.oaep = vec![Oaep::new(sha256, sha256)];
    });
}

/// Every check that needs a key takes a pair if there is nothing else, and
/// says it.
#[test]
fn a_backend_of_pairs_alone_is_checked_with_them() {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.supports.retain(|support| {
        let of_keys = [Call::ImportKey, Call::WrapKey, Call::UnwrapKey];
        support.class.is_none_or(|class| class == KeyClass::Private)
            && !of_keys.contains(&support.call)
    });
    (capabilities.wraps, capabilities.unwraps) = (Vec::new(), Vec::new());
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    // What is of symmetric keys: encrypting and MACs.
    for (check, tried) in report.checks[..14].iter().zip(1..) {
        let expected = match tried {
            6 => matches!(check.outcome, Outcome::NotTried(_)),
            13 => matches!(check.outcome, Outcome::Skipped(_)),
            _ => check.outcome == Outcome::Passed,
        };
        assert!(expected, "{tried}: {report}");
        let of_a_key = [2, 3, 4, 5, 8, 9, 10, 11].contains(&tried);
        let said = "tried with a private key, RSA of 2048 bits".to_owned();
        assert_eq!(check.notes.contains(&said), of_a_key, "{tried}: {report}");
    }
}

/// The ways of being wrong, each with the check that catches it and what
/// that check says. `docs/contract-checks.md` names them by the promise they
/// break.
const FAULTS: &[(Fault, u8, &str)] = &[
    (Fault::ShortRandom, 1, "32 bytes"),
    (Fault::ExportsWhatStays, 1, "extractable: false"),
    (Fault::ExportsOtherBytes, 1, "did not give back the bytes"),
    (Fault::ExportsOtherClass, 1, "a key of the class Opaque"),
    (Fault::HidesKept, 1, "do not show the new usage"),
    (Fault::SettingsAsInternal, 1, "BadSettings"),
    (Fault::CapabilitiesChange, 1, "closed and opened again"),
    (
        Fault::HasNoName,
        1,
        "the identity of the backend has 0 bytes",
    ),
    (Fault::DeclaresWhatItLacks, 1, "which is declared"),
    // Nothing refuses a request that is too large, either.
    (Fault::Unwrapped, 1, "one more than max_message_bytes"),
    (Fault::FactsDiffer, 2, "describe_key gives"),
    (Fault::HidesKept, 2, "do not show the one it was given"),
    (Fault::SaysExtractable, 2, "its facts say it is extractable"),
    (Fault::WrongDigest, 2, "SHA-256"),
    (Fault::ForgetsOnClose, 3, "closed and opened again"),
    // Every time it is opened.
    (Fault::CapabilitiesChange, 3, "closed and opened again"),
    (Fault::HugeReference, 3, "this one has 65537"),
    (Fault::RefreshKillsOld, 3, "with the old reference"),
    (Fault::FindsNothing, 4, "finds 0 keys"),
    (Fault::DuplicatesOnRepeat, 4, "created a second key"),
    (Fault::LosesLongLabels, 4, "finds 0 keys"),
    (Fault::SecondDestroyFails, 5, "destroyed already"),
    (Fault::FindsDestroyed, 5, "find_key finds, by its label,"),
    (Fault::UsesDestroyed, 5, "export_key of a destroyed key"),
    (Fault::ForgetsItWaits, 5, "it is not gone until then"),
    (
        Fault::DecryptsWrong,
        6,
        "did not give back what was encrypted",
    ),
    (Fault::KeepsItsIv, 6, "did not give the IV it chose"),
    (Fault::SameIvTwice, 6, "chose the same IV"),
    (Fault::TagAtTheEnd, 6, "apart from the ciphertext"),
    (Fault::IgnoresTag, 6, "a tag with a bit changed"),
    (Fault::AnyStreamReference, 6, "that had ended"),
    (Fault::IgnoresAad, 6, "other additional data"),
    (
        Fault::HugeStreamReference,
        6,
        "a stream reference of 4097 bytes",
    ),
    // `checked` sees it first.
    (
        Fault::NoStreamReference,
        6,
        "has not what the step of its request asks for",
    ),
    (Fault::BreaksPieces, 6, "what was encrypted in pieces"),
    (Fault::CountsTheTag, 6, "decrypting the most it encrypts"),
    (Fault::TakesNoIv, 6, "makes_iv does not say so"),
    (
        Fault::RefusesItsParameters,
        6,
        "a key that was made to encrypt with AES-GCM is refused",
    ),
    (Fault::Unwrapped, 7, "MustUnderstand"),
    (Fault::IgnoresDeadline, 8, "after its deadline"),
    (Fault::DestroysLate, 8, "destroy_key, after its deadline,"),
    (Fault::AnswersLate, 8, "describe_key, after its deadline,"),
    (Fault::RefusesAndCreates, 8, "left a key in the backend"),
    (Fault::SlowWhenLate, 8, "to return"),
    (Fault::HidesKept, 9, "a new key is Pre-Active"),
    (Fault::AnyStateChange, 9, "WrongState"),
    (Fault::DeactivateDoesNothing, 9, "was deactivated"),
    (
        Fault::RevokeAlwaysCompromises,
        9,
        "was revoked as superseded",
    ),
    (Fault::UsesAnyState, 9, "Pre-Active"),
    (Fault::ListStopsEarly, 10, "0 times"),
    (Fault::HugeCursor, 10, "a cursor of 16385 bytes"),
    (Fault::OneCallAtATime, 11, "at the same time"),
    (
        Fault::SignsWithoutDer,
        12,
        "does not verify with the public key",
    ),
    (Fault::TellsThePadding, 12, "gives the message away"),
    (
        Fault::HidesItsOaep,
        12,
        "what the server encrypts so with the public key is lost",
    ),
    (
        Fault::RefusesItsParameters,
        12,
        "sign, with RSA PKCS#1 v1.5",
    ),
    (Fault::MakesAnotherWay, 2, "which is another way"),
    (Fault::MakesAnotherWay, 6, "which is another way"),
    (
        Fault::HidesItsWay,
        6,
        "do not say for which way of use the backend made it",
    ),
    (
        Fault::HidesItsWay,
        12,
        "do not say for which way of use the backend made it",
    ),
    (
        Fault::DeniesAnotherWay,
        6,
        "do not say for which way of use the backend made it",
    ),
    (Fault::DeniesAnotherWay, 12, "failed: Denied"),
    (Fault::SignsAnyDigest, 12, "a digest of 20 bytes"),
    (Fault::HashesADigest, 12, "the signature of a digest"),
    (Fault::FailsOnADigest, 12, "sign, a digest, with"),
    (Fault::SignsWithoutContext, 12, "and a Context String"),
    (Fault::AnySignatureIsValid, 12, "a bit changed is not valid"),
    (Fault::PairWithoutPublic, 12, "have no public key"),
    (
        Fault::SaysExtractable,
        12,
        "its facts say it is extractable",
    ),
    (Fault::FindsNothing, 12, "finds 0 keys"),
    (Fault::LosesLongLabels, 12, "finds 0 keys"),
    (Fault::ExportsOtherBytes, 12, "did not give back the PKCS#8"),
    (Fault::ExportsOtherClass, 12, "did not give back the PKCS#8"),
    (
        Fault::HugeStreamReference,
        12,
        "a stream reference of 4097 bytes",
    ),
    (
        Fault::HugeStreamReference,
        13,
        "a stream reference of 4097 bytes",
    ),
    (Fault::AnyMacIsValid, 13, "a bit changed is not valid"),
    (Fault::MacWithoutContext, 13, "with a Context String"),
    (Fault::WrongMac, 13, "is not the one OpenSSL makes"),
    (
        Fault::WrongSharedSecret,
        14,
        "is not the one that was encapsulated",
    ),
    (
        Fault::EncapsulatesAnother,
        14,
        "is not the one its data gives",
    ),
    (Fault::SameEncapsulation, 14, "gave the same data twice"),
    (
        Fault::TakesAnyEncapsulation,
        14,
        "data with a byte less, with RSASVE, succeeded",
    ),
    (Fault::KeepsRefusedSecret, 14, "left a key in the backend"),
    (Fault::SaysAnotherSecret, 14, "was asked for"),
    (
        Fault::TellsTheRejection,
        14,
        "decapsulate, data that nobody encapsulated, with ML-KEM-512, failed: CryptoFailure",
    ),
    (
        Fault::RejectsWithAnother,
        14,
        "does not give the secret that FIPS 203 says",
    ),
    (Fault::PairWithoutPublic, 14, "did not give its public key"),
    (Fault::OnlySeeds, 14, "import_key, ML-KEM-512 as the key,"),
    (Fault::SeedOfAnother, 14, "with the seed of another key"),
    (
        Fault::TakesAnyPublicKey,
        14,
        "a public key with a number over the modulus",
    ),
    (Fault::DuplicatesOnRepeat, 14, "again with the identifier"),
    (Fault::SaysExtractable, 14, "with extractable: false"),
    (Fault::ExportsWhatStays, 14, "a shared secret made to stay"),
    (
        Fault::ExportsOtherBytes,
        14,
        "is not the one that was encapsulated",
    ),
    (Fault::ExportsOtherClass, 14, "of the class Opaque"),
    (
        Fault::SettingsInError,
        15,
        "the error of open shows a secret of the settings, as it is",
    ),
    (
        Fault::MaterialInError,
        15,
        "the error of import_key shows the material of an imported key, in hexadecimal",
    ),
    (
        Fault::DataInError,
        15,
        "the error of crypt shows the data of a call, in hexadecimal",
    ),
    (
        Fault::MaterialInFacts,
        15,
        "the answer of import_key shows the material of an imported key, in hexadecimal",
    ),
    // Those that are wrong with any key are wrong with one that is wrapped.
    (Fault::UsesDestroyed, 21, "with a key that was destroyed,"),
    (Fault::DuplicatesOnRepeat, 21, "again with the identifier"),
    (
        Fault::SaysExtractable,
        21,
        "says in its facts that it leaves",
    ),
    (Fault::PairWithoutPublic, 21, "have no public key"),
    (Fault::MaterialInFacts, 21, "the answer of unwrap_key shows"),
    (
        Fault::ExportsOtherBytes,
        21,
        "a check value that is not its own",
    ),
    (
        Fault::WrapsWhatStays,
        21,
        "of a key made with extractable: false,",
    ),
    (
        Fault::WrapsWhatIsNotExported,
        21,
        "of a key whose key block says N,",
    ),
    (Fault::HidesItsHeader, 21, "and its facts say None"),
    (
        Fault::MakesAnotherHeader,
        21,
        "was asked for a key whose key block",
    ),
    (
        Fault::AnotherHeaderInBlock,
        21,
        "which is more than its facts",
    ),
    (
        Fault::HidesWhatTheBlockSays,
        21,
        "and the answer of wrap_key that it says None",
    ),
    (Fault::OpensAnyBlock, 21, "with its MAC changed, succeeded"),
    (Fault::TellsWhyItDoesNotOpen, 21, "says why"),
    (Fault::UnwrapsAnother, 21, "and the one that was wrapped is"),
    (
        Fault::WrapsWithAnyKey,
        21,
        "a key that is not for wrapping, succeeded",
    ),
    (
        Fault::BlamesTheWrappedKey,
        21,
        "with a key that was destroyed, answered KeyNotFound",
    ),
    (
        Fault::IgnoresWhatWasSaid,
        21,
        "said to have another length, succeeded",
    ),
    (Fault::KeepsRefusedKey, 21, "left a key in the backend"),
    (
        Fault::WrongCheckValue,
        21,
        "a check value that is not its own",
    ),
    (Fault::WrapsInNoForm, 21, "the two must agree"),
    (
        Fault::LosesAnOptionalBlock,
        21,
        "a key with an optional block whose key block says",
    ),
    (Fault::ExportsMoreThanAsked, 21, "and its facts say"),
    (Fault::FreesWhatIsKept, 21, "makes a key that leaves"),
    (
        Fault::WrongHmacCheckValue,
        21,
        "a key of HMAC-SHA256 is not its own",
    ),
    (
        Fault::IgnoresTheModeAsked,
        21,
        "and it was asked to say less",
    ),
    (
        Fault::WrapsAnotherEncoding,
        21,
        "gives what is not the PKCS#8 of that key",
    ),
    (
        Fault::KeepsWhatIsNoKey,
        21,
        "that is no private key, succeeded",
    ),
    (
        Fault::KeepsHalfOfAnother,
        21,
        "whose public half is that of another key, succeeded",
    ),
    (
        Fault::FingerprintsTheObject,
        21,
        "has another fingerprint than it had",
    ),
    (
        Fault::FingerprintsTheAlgorithm,
        21,
        "as a key of AES and as one of HMAC",
    ),
    (
        Fault::FingerprintsAllAlike,
        21,
        "and tells it from any other",
    ),
    (Fault::ShortFingerprint, 21, "has from 16 to 64 bytes"),
    (Fault::IgnoresWhichMac, 13, "gives another MAC"),
    (Fault::LacksADeclaredMac, 13, "which is declared, failed"),
    (
        Fault::IgnoresTheTagLength,
        13,
        "does not give the first four bytes",
    ),
    (Fault::VerifiesAShorterMac, 13, "half a MAC is not valid"),
    (Fault::DuplicatesOnRepeat, 22, "again with the identifier"),
    (Fault::SaysExtractable, 22, "makes a key that leaves"),
    (Fault::ExportsOtherBytes, 22, "gives another key"),
    (Fault::MaterialInFacts, 22, "the answer of derive_key shows"),
    (
        Fault::MakesAnotherCurve,
        12,
        "was asked for, and the facts are of another",
    ),
    (Fault::DerivesAnother, 22, "gives another key"),
    (Fault::DerivesAtRandom, 22, "gives another key"),
    (
        Fault::LacksADeclaredFunction,
        22,
        "derive_key, Counter with Cmac, which is declared, failed",
    ),
    (Fault::DerivesPastTheEnd, 22, "of more bytes than it gives"),
    (Fault::FreesWhatIsDerived, 22, "that leaves from one"),
    (
        Fault::DerivesWeakDes,
        22,
        "whose two keys of DES are the same",
    ),
    (Fault::SaysAnotherDerivedKey, 22, "and its facts say"),
    (Fault::DerivesInNoWay, 22, "the two must agree"),
    (Fault::DuplicatesOnRepeat, 23, "again with the identifier"),
    (
        Fault::SaysExtractable,
        23,
        "of parts that were made to stay",
    ),
    (Fault::HidesItsHeader, 23, "a part of a key was made"),
    (Fault::ExportsMoreThanAsked, 23, "a part of a key was made"),
    (
        Fault::ExportsOtherBytes,
        23,
        "the exclusive or of its parts",
    ),
    (Fault::MakesAnotherHeader, 23, "a part of a key was made"),
    (
        Fault::JoinsWithoutTheLast,
        23,
        "the exclusive or of its parts",
    ),
    (Fault::JoinsAnything, 23, "of parts in another order"),
    (Fault::JoinsTwins, 23, "which have one fingerprint"),
    (
        Fault::FreesWhatIsJoined,
        23,
        "of parts that were made to stay",
    ),
    (Fault::UsesAPart, 23, "with a part of a key"),
    (
        Fault::JoinsWithNoHeaders,
        22,
        "have nothing of what a key block says",
    ),
    (Fault::JoinsWithNoHeaders, 23, "and headers is not"),
];

/// Each way of being wrong is caught by its check, and by no other.
#[test]
fn each_fault_fails_its_check() {
    // All of them, and then what was wrong with any: one run says it all.
    let mut wrong = Vec::new();
    for fault in Fault::ALL {
        let caught: Vec<_> = FAULTS.iter().filter(|(one, ..)| *one == fault).collect();
        assert!(!caught.is_empty(), "no check is tried with {fault:?}");
        let report = run(&FakePlugin::new().with_fault(fault));
        let numbers: Vec<u8> = caught.iter().map(|(_, number, _)| *number).collect();
        let says = |(_, number, why): &&(Fault, u8, &str)| {
            let outcome = &report.checks[usize::from(*number) - 1].outcome;
            matches!(outcome, Outcome::Failed(reason) if reason.contains(why))
        };
        if failed(&report) != numbers || !caught.iter().all(says) {
            wrong.push(format!("{fault:?}, expected in {numbers:?}:\n{report}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// A device may give no key in the clear and take none: its MACs and what it derives are tried with
/// keys that come wrapped with RSA or, if it takes none either, with its own.
#[test]
fn a_backend_with_no_key_in_the_clear_is_tried_with_what_it_has() {
    let mut wrapped = FakePlugin::full_capabilities();
    let clear = [Call::ImportKey, Call::ExportKey];
    wrapped
        .supports
        .retain(|support| !clear.contains(&support.call));
    let mut alone = wrapped.clone();
    alone
        .supports
        .retain(|support| support.call != Call::UnwrapKey);
    alone.unwraps.clear();
    let run = |capabilities: &Capabilities, fault: Option<Fault>| {
        let fake = FakePlugin::new().with_capabilities(capabilities.clone());
        run(&match fault {
            Some(fault) => fake.with_fault(fault),
            None => fake,
        })
    };
    for (capabilities, says) in [
        (&wrapped, "brought wrapped with RSA"),
        (&alone, "compared with each other"),
    ] {
        let report = run(capabilities, None);
        assert!(report.passed(), "{report}");
        for (check, name) in [
            (13, "HMAC-SHA256"),
            (13, "CMAC with AES"),
            (22, "Counter with Cmac"),
            (22, "Encrypt"),
        ] {
            let check = &report.checks[check - 1];
            assert_eq!(check.outcome, Outcome::Passed, "{report}");
            let said = |note: &String| note.starts_with(name) && note.contains(says);
            assert!(check.notes.iter().any(said), "{name}: {report}");
        }
        for (fault, check) in [
            (Fault::AnyMacIsValid, 13),
            (Fault::DerivesAtRandom, 22),
            (Fault::FreesWhatIsDerived, 22),
        ] {
            let report = run(capabilities, Some(fault));
            assert_eq!(failed(&report), [check], "{fault:?}: {report}");
        }
    }
    // Which one it is, is seen where the key is known.
    let report = run(&wrapped, Some(Fault::DerivesAnother));
    assert_eq!(failed(&report), [22], "{report}");
}

/// A device may give private keys in the clear and no symmetric one: it is not asked for one.
#[test]
fn a_backend_that_gives_some_keys_in_the_clear_is_asked_for_those() {
    let mut some = FakePlugin::full_capabilities();
    some.supports
        .retain(|support| support.call != Call::ExportKey);
    let private = Support::keys(Call::ExportKey, KeyClass::Private, None, &[]);
    some.supports.push(private);
    let report = run(&FakePlugin::new().with_capabilities(some));
    assert!(report.passed(), "{report}");
    let notes = report.checks[0].notes.join("\n");
    assert!(notes.contains("export_key is not declared for"), "{report}");
}

/// It may take keys in the clear, and no base to derive from: another way is tried, and that of
/// payments is made in the backend, for no client brings it under RSA. Its check value says
/// whether what comes of it is right, where the base is known.
#[test]
fn a_base_gets_to_the_backend_as_it_can() {
    let report = run(&FakePlugin::new().with_its_own_bases());
    assert!(report.passed(), "{report}");
    let notes = &report.checks[21].notes;
    let says = |name: &str, how: &str| {
        let is_it = |note: &String| note.starts_with(name) && note.contains(how);
        assert!(notes.iter().any(is_it), "{name}: {report}");
    };
    says("Counter with Hmac", "brought wrapped with RSA");
    for name in ["DukptInitialKey", "EmvCardKeyA", "EmvSessionKey"] {
        says(name, "compared with each other");
    }

    // Nothing of 3DES is seen in the clear, and the base is known.
    let mut of_payments = FakePlugin::full_capabilities();
    of_payments
        .supports
        .retain(|support| support.call != Call::ExportKey);
    of_payments.derives = vec![
        kmipkit_plugin::DeriveMethod::DukptInitialKey,
        kmipkit_plugin::DeriveMethod::EmvCardKeyA,
    ];
    let fake = || FakePlugin::new().with_capabilities(of_payments.clone());
    let report = run(&fake());
    assert!(report.passed(), "{report}");
    let notes = report.checks[21].notes.join("\n");
    assert!(!notes.contains("did not see which it is"), "{report}");
    let report = run(&fake().with_fault(Fault::DerivesAnother));
    assert_eq!(failed(&report), [22], "{report}");
    assert!(
        report
            .to_string()
            .contains("DukptInitialKey, gives another key"),
        "{report}"
    );
}

/// A device that makes the fingerprint with the cipher of the key has two for the same bytes, and that
/// is well if it derives by no method that takes them as they are.
#[test]
fn a_fingerprint_may_be_of_the_algorithm_too() {
    let mut can = FakePlugin::full_capabilities();
    can.derives = vec![
        kmipkit_plugin::DeriveMethod::DukptInitialKey,
        kmipkit_plugin::DeriveMethod::Encrypt,
    ];
    let fake = FakePlugin::new().with_capabilities(can);
    let report = run(&fake.with_fault(Fault::FingerprintsTheAlgorithm));
    assert!(report.passed(), "{report}");
}

/// A device may take the parts of a key in a key block alone: the checker brings those it knows so,
/// under a key that it knows too, and sees whether they are joined as they are to be.
#[test]
fn the_parts_of_a_key_are_brought_as_the_backend_takes_them() {
    let mut can = FakePlugin::full_capabilities();
    can.supports
        .retain(|support| support.call != Call::ImportKey);
    // The key that wraps them comes in the clear; and, to one that takes none so, under RSA.
    for fake in [
        FakePlugin::new().with_parts_in_blocks(),
        FakePlugin::new().with_capabilities(can),
    ] {
        let report = run(&fake);
        assert!(report.passed(), "{report}");
        let notes = report.checks[22].notes.join("\n");
        assert!(notes.contains("brought in a key block"), "{report}");
    }
    let wrong = FakePlugin::new()
        .with_parts_in_blocks()
        .with_fault(Fault::JoinsWithoutTheLast);
    let report = run(&wrong);
    assert_eq!(failed(&report), [23], "{report}");
    let why = "a key that is not the exclusive or of its parts";
    assert!(report.to_string().contains(why), "{report}");
}

/// What is not promised is not asked for.
#[test]
fn a_device_may_have_one_function_and_leave_the_parity_as_it_comes() {
    let cmac = kmipkit_plugin::PseudorandomFunction::Cmac;
    let mut one = FakePlugin::full_capabilities();
    one.derives_with = [
        kmipkit_plugin::DeriveMethod::Counter,
        kmipkit_plugin::DeriveMethod::Feedback,
    ]
    .map(|method| (method, cmac))
    .to_vec();
    let report = run(&FakePlugin::new()
        .with_no_parity()
        .with_capabilities(one.clone()));
    assert!(report.passed(), "{report}");
    let notes = report.checks[21].notes.join("\n");
    assert!(notes.contains("Counter with Cmac"), "{notes}");
    assert!(!notes.contains("Counter with Hmac"), "{notes}");
    one.derives
        .retain(|method| *method != kmipkit_plugin::DeriveMethod::Counter);
    let report = run(&FakePlugin::new().with_capabilities(one));
    assert_eq!(failed(&report), [22], "{report}");
}

/// A device may make its keys and take none: what is wrong with its answer to
/// bad data is seen with a pair of its own, whether it encapsulates or not.
#[test]
fn a_backend_that_takes_no_key_of_ml_kem_is_tried_with_its_own() {
    let sets = [
        CryptographicAlgorithm::MlKem512,
        CryptographicAlgorithm::MlKem768,
        CryptographicAlgorithm::MlKem1024,
    ];
    let of_ml_kem = |support: &Support| {
        let is = |set: &CryptographicAlgorithm| support.algorithm == Some((*set).into());
        sets.iter().any(is)
    };
    let shares = |support: &Support| matches!(support.call, Call::Encapsulate | Call::Decapsulate);
    let mut makes = FakePlugin::full_capabilities();
    makes
        .supports
        .retain(|support| !(of_ml_kem(support) && support.call == Call::ImportKey));
    // And one that shares in no other way, and only decapsulates.
    let mut opens = makes.clone();
    opens.supports.retain(|support| {
        !shares(support) || of_ml_kem(support) && support.call == Call::Decapsulate
    });
    let run = |capabilities: &Capabilities, fault: Option<Fault>| {
        let fake = FakePlugin::new().with_capabilities(capabilities.clone());
        run(&match fault {
            Some(fault) => fake.with_fault(fault),
            None => fake,
        })
    };
    for capabilities in [&makes, &opens] {
        let report = run(capabilities, None);
        assert!(report.passed(), "{report}");
        assert!(report.checks[13].notes.is_empty(), "{report}");
        let report = run(capabilities, Some(Fault::TellsTheRejection));
        assert_eq!(failed(&report), [14], "{report}");
        let why = "decapsulate, data that nobody encapsulated, with ML-KEM-512, failed";
        assert!(report.to_string().contains(why), "{report}");
    }
    let report = run(&opens, Some(Fault::TakesAnyEncapsulation));
    assert_eq!(failed(&report), [14], "{report}");
    let why = "decapsulate, data with a byte less, with ML-KEM-512, succeeded";
    assert!(report.to_string().contains(why), "{report}");

    // With no key at all, the report says that nothing was tried.
    opens
        .supports
        .retain(|support| !of_ml_kem(support) || shares(support));
    let report = run(&opens, Some(Fault::TellsTheRejection));
    assert!(report.passed(), "{report}");
    let notes = report.checks[13].notes.join("\n");
    let why = "neither takes a key nor makes a pair";
    assert!(notes.contains(why), "{report}");
}

/// The page of the promises names every fault, and no fault that is not.
#[test]
fn the_page_of_the_promises_names_every_fault() {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/contract-checks.md");
    let page = std::fs::read_to_string(page).unwrap();
    for fault in Fault::ALL {
        assert!(page.contains(&format!("`{fault:?}`")), "{fault:?}");
    }
    // And each row that names one names the check that catches it.
    for (fault, number, _) in FAULTS {
        let row = |line: &&str| line.contains(&format!("`{fault:?}`"));
        let checks = |line: &str| line.split('|').nth(2).unwrap_or_default().to_owned();
        let said = page.lines().filter(row).map(checks);
        let numbers: Vec<String> = said.flat_map(|cell| numbers_of(&cell)).collect();
        assert!(numbers.contains(&number.to_string()), "{fault:?}, {number}");
    }
}

/// The numbers of a cell of the page: "1, 12" is 1 and 12.
fn numbers_of(cell: &str) -> Vec<String> {
    let numbers = cell.split(|letter: char| !letter.is_ascii_digit());
    numbers
        .filter(|number| !number.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_library_is_declared_with_the_hash_of_its_file() {
    let me = std::env::current_exe().unwrap();
    let file = std::fs::read(&me).unwrap();
    let right = openssl::sha::sha256(&file);
    let declares = |sha256: [u8; 32], path: &str| {
        let mut capabilities = FakePlugin::full_capabilities();
        capabilities.loaded = vec![LoadedLibrary {
            path: path.to_owned(),
            sha256,
        }];
        run(&FakePlugin::new().with_capabilities(capabilities))
    };
    let me = me.to_str().unwrap();
    let report = declares(right, me);
    assert!(report.passed(), "{report}");
    assert!(report.checks[0].notes.is_empty(), "{report}");
    // The first line names it, with its hash and what the file has.
    let hex: String = right.iter().map(|byte| format!("{byte:02x}")).collect();
    let said = format!("loaded: {me} (SHA-256 {hex}; the file has it).");
    assert!(report.headline().contains(&said), "{report}");
    assert_eq!(report.libraries[0].file, FileHash::Same);
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(json["libraries"][0]["sha256"], hex.as_str());
    assert_eq!(json["libraries"][0]["file"], "same");

    let report = declares([7; 32], me);
    assert_eq!(failed(&report), [1], "{report}");
    assert!(report.to_string().contains("a SHA-256 that is not the one"));

    // One the checker cannot read is said, and fails nothing.
    let report = declares(right, "/nowhere/libvendor.so");
    assert!(report.passed(), "{report}");
    assert!(
        report.checks[0].notes[0].contains("was not read"),
        "{report}"
    );
}

/// A backend of key pairs whose declarations are coarse, as the contract
/// lets them be: it names calls and no algorithm. What it does not have it
/// refuses with `UnsupportedParameters`: Ed25519, ML-KEM, every MAC to verify,
/// and a digest to sign, as a device that has the hash inside does.
struct Coarse {
    fake: Box<dyn Backend>,
    imports: bool,
}

/// One fake for every time it is opened: its keys are there the next time.
static KEPT: LazyLock<FakePlugin> = LazyLock::new(FakePlugin::new);

impl Coarse {
    fn open(imports: bool) -> Result<Box<dyn Backend>, BackendError> {
        let fake = KEPT.open(&Config::new("{}"))?;
        Ok(kmipkit_plugin::checked(Box::new(Coarse { fake, imports })))
    }

    fn has(spec: &KeySpec) -> Result<(), BackendError> {
        let none = [
            CryptographicAlgorithm::Ed25519,
            CryptographicAlgorithm::MlKem512,
            CryptographicAlgorithm::MlKem768,
            CryptographicAlgorithm::MlKem1024,
        ];
        match none
            .iter()
            .any(|none| spec.algorithm == Some((*none).into()))
        {
            true => Err(BackendError::new(
                ErrorKind::UnsupportedParameters,
                "no Ed25519 and no ML-KEM",
            )),
            false => Ok(()),
        }
    }
}

impl Backend for Coarse {
    fn capabilities(&self) -> Capabilities {
        let mut capabilities = FakePlugin::full_capabilities();
        let mut calls = vec![
            Call::CreateKeyPair,
            Call::Sign,
            Call::Verify,
            Call::ExportKey,
            Call::Encapsulate,
            Call::Decapsulate,
        ];
        if self.imports {
            calls.extend([Call::ImportKey, Call::VerifyMac]);
        }
        capabilities.supports = calls.into_iter().map(Support::new).collect();
        (capabilities.wraps, capabilities.unwraps) = (Vec::new(), Vec::new());
        capabilities.headers = false;
        capabilities.cipher_macs.clear();
        capabilities.derives.clear();
        capabilities.labels = false;
        capabilities.listing = Listing::No;
        capabilities
    }
    fn health(&self, deadline: Instant) -> Health {
        self.fake.health(deadline)
    }
    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        Coarse::has(&req.spec)?;
        self.fake.create_key_pair(ctx, req)
    }
    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        Coarse::has(&req.spec)?;
        self.fake.import_key(ctx, req)
    }
    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.fake.describe_key(ctx, id, key)
    }
    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.fake.destroy_key(ctx, id, key)
    }
    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.fake.export_key(ctx, id, key)
    }
    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        self.fake.set_state(ctx, id, key, change)
    }
    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        self.fake.set_attributes(ctx, id, key, change)
    }
    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        if matches!(req.input, ToSign::Digest(_)) {
            let why = "it signs data";
            return Err(BackendError::new(ErrorKind::UnsupportedParameters, why));
        }
        self.fake.sign(ctx, id, key, req)
    }
    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        self.fake.verify(ctx, req)
    }
    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        self.fake.encapsulate(ctx, req)
    }
    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        self.fake.decapsulate(ctx, id, key, req)
    }
    fn verify_mac(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
        _: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        Err(BackendError::new(
            ErrorKind::UnsupportedParameters,
            "no HMAC-SHA256",
        ))
    }
}

/// `supports` is a coarse filter, and `UnsupportedParameters` has the last
/// word: a backend that answers it breaks no promise.
#[test]
fn a_backend_of_coarse_declarations_fails_nothing_for_what_it_does_not_have() {
    let report = run(&Broken {
        contract: CONTRACT,
        open: || Coarse::open(false),
    });
    assert_eq!(failed(&report), [0_u8; 0], "{report}");
    // The first check is not lost because no symmetric key is made.
    assert_eq!(report.checks[0].outcome, Outcome::Passed, "{report}");
    let notes = report.checks[0].notes.join("\n");
    assert!(notes.contains("makes no symmetric key"), "{report}");
    assert_eq!(report.checks[11].outcome, Outcome::Passed, "{report}");
    let notes = report.checks[11].notes.join("\n");
    assert!(
        notes.contains("the backend makes no pair of Ed25519"),
        "{report}"
    );
    // Data it signs, whole and in pieces.
    assert!(
        notes.contains("the backend does not sign a digest with RSA PSS and SHA-256"),
        "{report}"
    );
    assert_eq!(report.checks[13].outcome, Outcome::Passed, "{report}");
    let notes = report.checks[13].notes.join("\n");
    assert!(
        notes.contains("the backend makes no pair of ML-KEM-768"),
        "{report}"
    );

    let report = run(&Broken {
        contract: CONTRACT,
        open: || Coarse::open(true),
    });
    assert_eq!(failed(&report), [0_u8; 0], "{report}");
    assert_eq!(report.checks[11].outcome, Outcome::Passed, "{report}");
    assert_eq!(report.checks[13].outcome, Outcome::Passed, "{report}");
    let notes = report.checks[13].notes.join("\n");
    assert!(
        notes.contains("the backend imports no key of ML-KEM-768"),
        "{report}"
    );
    // Declared, and not tried: the report tells it from what is not declared.
    let why = "the backend does not verify the one MAC the checker knows";
    assert!(matches!(&report.checks[12].outcome, Outcome::NotTried(said) if said.contains(why)));
    assert!(
        matches!(&report.checks[5].outcome, Outcome::Skipped(_)),
        "{report}"
    );
    let text = report.to_string();
    assert!(
        text.contains("13  not tried    A MAC is the right one"),
        "{text}"
    );
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(json["checks"][12]["outcome"], "not_tried");
    assert_eq!(json["totals"]["not_tried"], 6);
}

/// A plugin that says in its errors what it was given in secret: its
/// settings, or the material of a key.
struct Leaks {
    settings: bool,
}

impl Plugin for Leaks {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("leaks", "nobody", "0")
    }
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let settings = config.settings.as_str();
        match self.settings && settings != "{}" {
            true => Err(BackendError::new(ErrorKind::Internal, settings)),
            false => Ok(kmipkit_plugin::checked(Box::new(LeaksMaterial))),
        }
    }
}

struct LeaksMaterial;

impl Backend for LeaksMaterial {
    fn capabilities(&self) -> Capabilities {
        let mut capabilities =
            Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, 4096);
        capabilities.supports = vec![Support::new(Call::ImportKey)];
        capabilities
    }
    fn health(&self, _: Instant) -> Health {
        Health::Ok
    }
    fn describe_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        Err(BackendError::new(ErrorKind::KeyNotFound, "no key"))
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        Ok(Destroyed::Now)
    }
    fn import_key(&self, _: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        let hex: String = req
            .material
            .bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let detail = format!("no room for the key {hex}");
        Err(BackendError::new(ErrorKind::NoSpace, detail))
    }
}

/// A report is pasted where anybody reads it. What a plugin must not show,
/// and shows in an error, is said by check 15 and is not repeated by the
/// check that quotes the error.
#[test]
fn the_report_does_not_repeat_what_an_error_must_not_show() {
    // The secret the checker puts in settings that are not settings.
    let report = run(&Leaks { settings: true });
    assert!(failed(&report).contains(&1), "{report}");
    for text in [report.to_string(), report.to_json()] {
        assert!(
            text.contains("these are not settings, and <hidden> is a secret"),
            "{text}"
        );
        assert!(!text.contains("kmipkit-plugin-check-secret-"), "{text}");
    }

    // The material of a key.
    let report = run(&Leaks { settings: false });
    assert_eq!(failed(&report)[0], 1, "{report}");
    for text in [report.to_string(), report.to_json()] {
        assert!(text.contains("no room for the key <hidden>"), "{text}");
        assert!(!text.contains("no room for the key 0"), "{text}");
    }

    // The faults of the fake that do it fail check 15 alone, and the report
    // does not say what they showed either.
    for fault in [
        Fault::SettingsInError,
        Fault::MaterialInError,
        Fault::DataInError,
    ] {
        let report = run(&FakePlugin::new().with_fault(fault));
        assert_eq!(failed(&report), [15], "{report}");
        let text = report.to_string() + &report.to_json();
        assert!(!text.contains("kmipkit-plugin-check-secret-"), "{text}");
        let digits = text.split(|letter: char| !letter.is_ascii_hexdigit());
        let longest = digits.map(str::len).max().unwrap_or(0);
        assert!(
            longest < 32,
            "{longest} hexadecimal digits in a row: {text}"
        );
    }

    // A secret the author named, in an error that stops everything.
    let mut options = Options::default();
    options.secrets.push("hunter2".to_owned().into());
    let plugin = Broken {
        contract: CONTRACT,
        open: || {
            Err(BackendError::new(
                ErrorKind::BadSettings,
                "the password hunter2 is wrong",
            ))
        },
    };
    let report = check_with(&plugin, &Config::new("{}"), &options);
    let text = report.to_string();
    assert!(text.contains("the password <hidden> is wrong"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
}

/// A backend with no key, which says its PIN when it is asked how it is.
struct Talks;

impl Backend for Talks {
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, 1)
    }
    fn health(&self, _: Instant) -> Health {
        Health::Degraded("the token took the PIN 4711 late".to_owned())
    }
    fn describe_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        Err(BackendError::new(ErrorKind::Unavailable, "no key"))
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        Ok(Destroyed::Now)
    }
}

#[test]
fn a_secret_of_the_settings_that_the_author_names_is_looked_for() {
    let plugin = Broken {
        contract: CONTRACT,
        open: || Ok(kmipkit_plugin::checked(Box::new(Talks))),
    };
    let report = run(&plugin);
    assert!(report.passed(), "{report}");

    let mut options = Options::default();
    options.secrets.push("4711".to_owned().into());
    let report = check_with(&plugin, &Config::new("{}"), &options);
    assert_eq!(failed(&report), [15], "{report}");
    let said = "the answer of health shows a secret of the settings, as it is";
    assert!(report.to_string().contains(said), "{report}");
    // The report does not repeat it.
    assert!(!report.to_string().contains("4711"), "{report}");
    assert!(!format!("{options:?}").contains("4711"));
}

#[test]
fn a_call_that_answers_without_being_declared_fails_the_first_check() {
    // Not wrapped in `checked`, the fake answers everything it has,
    // declared or not.
    let plugin = FakePlugin::new()
        .with_capabilities(only_creates())
        .with_fault(Fault::Unwrapped);
    let report = run(&plugin);
    assert_eq!(failed(&report), [1, 7], "{report}");
    let Outcome::Failed(reason) = &report.checks[0].outcome else {
        unreachable!()
    };
    for call in [
        "import_key succeeded",
        "random succeeded",
        "create_key_pair succeeded",
        "list_keys succeeded",
    ] {
        assert!(reason.contains(call), "{reason}");
    }
}

#[test]
fn capabilities_that_contradict_themselves_fail_the_first_check() {
    let spoil: [fn(&mut Capabilities); 4] = [
        |capabilities| capabilities.max_concurrent = 0,
        |capabilities| capabilities.max_message_bytes = 0,
        |capabilities| capabilities.listing = kmipkit_plugin::Listing::No,
        |capabilities| capabilities.labels = false,
    ];
    for spoil in spoil {
        let mut capabilities = FakePlugin::full_capabilities();
        spoil(&mut capabilities);
        let report = run(&FakePlugin::new().with_capabilities(capabilities));
        assert!(failed(&report).contains(&1), "{report}");
    }
}

/// A plugin that is wrong before any check starts.
struct Broken {
    contract: ContractVersion,
    open: fn() -> Result<Box<dyn Backend>, BackendError>,
}

impl Plugin for Broken {
    fn info(&self) -> PluginInfo {
        let mut info = PluginInfo::new("broken", "nobody", "0");
        info.contract = vec![self.contract];
        info
    }
    fn open(&self, _: &Config) -> Result<Box<dyn Backend>, BackendError> {
        (self.open)()
    }
}

/// A backend that panics when asked about a key.
struct Panics;

impl Backend for Panics {
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, 1)
    }
    fn health(&self, _: Instant) -> Health {
        Health::Ok
    }
    fn describe_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        panic!("a defect of the plugin")
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        Ok(Destroyed::Now)
    }
}

fn all_fail_with(plugin: &Broken, why: &str) {
    let report = run(plugin);
    assert_eq!(failed(&report), (1..=23).collect::<Vec<u8>>(), "{report}");
    assert!(report.to_string().contains(why), "{report}");
}

fn refuses() -> Result<Box<dyn Backend>, BackendError> {
    Err(BackendError::new(ErrorKind::Unavailable, "no such device"))
}

fn panics() -> Result<Box<dyn Backend>, BackendError> {
    panic!("open is broken")
}

fn opens_the_fake() -> Result<Box<dyn Backend>, BackendError> {
    FakePlugin::new().open(&Config::new("{}"))
}

fn opens_a_backend_that_panics() -> Result<Box<dyn Backend>, BackendError> {
    Ok(Box::new(Panics))
}

#[test]
fn a_plugin_that_cannot_be_checked_fails_every_check() {
    let later = ContractVersion { major: 0, minor: 6 };
    all_fail_with(
        &Broken {
            contract: later,
            open: opens_the_fake,
        },
        "does not speak contract 0.5",
    );
    all_fail_with(
        &Broken {
            contract: CONTRACT,
            open: refuses,
        },
        "the backend did not open: Unavailable: no such device",
    );
    all_fail_with(
        &Broken {
            contract: CONTRACT,
            open: panics,
        },
        "the plugin panicked: open is broken",
    );
}

/// A plugin that panics the second time it is asked to open: the first
/// check says so, and the others do not go on with a backend that is not
/// there.
#[test]
fn a_plugin_that_panics_when_it_opens_again_is_checked_no_more() {
    static OPENED: AtomicU32 = AtomicU32::new(0);
    let report = run(&Broken {
        contract: CONTRACT,
        open: || match OPENED.fetch_add(1, Ordering::Relaxed) {
            0 => FakePlugin::new().open(&Config::new("{}")),
            _ => panic!("no settings"),
        },
    });
    assert_eq!(failed(&report).len(), 23, "{report}");
    let Outcome::Failed(first) = &report.checks[0].outcome else {
        panic!("{report}")
    };
    assert_eq!(first, "the plugin panicked: no settings");
    for check in &report.checks[1..] {
        let Outcome::Failed(why) = &check.outcome else {
            panic!("{report}")
        };
        assert!(
            why.contains("panicked when it was asked to open"),
            "{report}"
        );
    }
}

/// A plugin that cannot even say who it is.
struct Nameless;

impl Plugin for Nameless {
    fn info(&self) -> PluginInfo {
        panic!("no name")
    }
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        FakePlugin::new().open(config)
    }
}

#[test]
fn a_plugin_that_panics_when_asked_who_it_is_fails_every_check() {
    let report = run(&Nameless);
    assert_eq!(failed(&report).len(), 23, "{report}");
    assert!(
        report.to_string().contains("the plugin panicked: no name"),
        "{report}"
    );
    assert!(report.plugin.contract.is_empty());
}

#[test]
fn a_backend_that_panics_fails_the_check_and_not_the_checker() {
    let report = run(&Broken {
        contract: CONTRACT,
        open: opens_a_backend_that_panics,
    });
    // The checks that ask about a key; the others end before.
    assert!(failed(&report).contains(&7), "{report}");
    assert!(
        report
            .to_string()
            .contains("the plugin panicked: a defect of the plugin"),
        "{report}"
    );
    assert_eq!(report.checks.len(), 23);
}
