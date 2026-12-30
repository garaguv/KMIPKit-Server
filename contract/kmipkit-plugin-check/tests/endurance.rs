//! The endurance part of the checker, checks 16 to 20, against the fake
//! backend and its faults. In a file of its own: it measures this process,
//! which must do nothing else meanwhile.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use kmipkit_plugin::kmipkit::spec::BlockCipherMode;
use kmipkit_plugin::{Call, Config, KeyClass};
use kmipkit_plugin_check::{Options, Outcome, Process, Report, Switch, check_with};
use kmipkit_plugin_fake::{FakePlugin, Fault};

/// One test at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The options of an author who has a second to give, and a way to turn the
/// fake off.
fn options(plugin: &FakePlugin) -> Options {
    let device = plugin.clone();
    let mut options = Options::default();
    options.endurance = Some(Duration::from_secs(1));
    options.switch = Some(Switch::new(move |there| {
        device.set_away(!there);
        Ok(())
    }));
    options
}

fn run(plugin: &FakePlugin, options: &Options) -> Report {
    check_with(plugin, &Config::new("{}"), options)
}

fn failed(report: &Report) -> Vec<u8> {
    let failed = |outcome: &Outcome| matches!(outcome, Outcome::Failed(_));
    let checks = report.checks.iter();
    let failed = checks.filter(|check| failed(&check.outcome));
    failed.map(|check| check.number).collect()
}

/// What each fault of this part must be caught for.
const FAULTS: [(Fault, u8, &str); 17] = [
    // A mixed call gives a wrong answer or a refusal, as the threads fall.
    (Fault::MixesCalls, 16, "uses of one key at the same time"),
    (Fault::StaysFull, 16, "after 17 calls at the same time"),
    (Fault::SlowWhenShort, 17, "a creation with a deadline of"),
    (Fault::CreatesWhenShort, 17, "and left a key"),
    (Fault::FarIsPast, 17, "with a deadline in a year"),
    (Fault::CrossesStreams, 18, "going on with the long data of"),
    (
        Fault::LosesCrossedStream,
        18,
        "after a call about another key used its reference",
    ),
    (Fault::OneStream, 18, "a piece of each in turn"),
    (Fault::StreamsTakePlaces, 18, "that nobody ends take"),
    (Fault::NotFoundWhenAway, 19, "was away answered KeyNotFound"),
    (Fault::CreatesWhenAway, 19, "left a key in the backend"),
    (Fault::SlowWhenAway, 19, "after its deadline"),
    (Fault::WellWhenAway, 19, "health says Ok"),
    (Fault::StaysAway, 19, "opened again it works"),
    (
        Fault::ForgetsWhenAway,
        19,
        "for this reference when it came back",
    ),
    (Fault::LeaksMemory, 20, "has more KiB of memory"),
    (Fault::LeaksFiles, 20, "has more open files"),
];

#[test]
fn the_fake_passes_the_endurance_part_and_the_report_says_what_was_measured() {
    let _alone = alone();
    let plugin = FakePlugin::new();
    let report = run(&plugin, &options(&plugin));
    let text = report.to_string();
    assert!(
        text.ends_with("22 passed, 0 failed, 0 not declared, 0 not tried"),
        "{text}"
    );
    for (check, said) in [
        (16, "which is over max_concurrent"),
        (17, "after its deadline"),
        (18, "long data were left half way"),
        (19, "after the backend came back"),
        (20, "KiB of memory"),
    ] {
        let notes = &report.checks[check - 1].notes;
        assert!(notes.iter().any(|note| note.contains(said)), "{text}");
    }
}

/// With no symmetric key it signs, and OpenSSL says whether each signature is
/// right.
#[test]
fn a_backend_of_pairs_alone_passes_it_too() {
    let _alone = alone();
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.supports.retain(|support| {
        support.class.is_none_or(|class| class == KeyClass::Private)
            && support.call != Call::ImportKey
    });
    let plugin = FakePlugin::new().with_capabilities(capabilities);
    let report = run(&plugin, &options(&plugin));
    let outcome = |number: usize| &report.checks[number - 1].outcome;
    for number in [16, 17, 19, 20] {
        assert_eq!(*outcome(number), Outcome::Passed, "{report}");
        let notes = report.checks[number - 1].notes.join("; ");
        assert!(notes.contains("tried with a private key"), "{report}");
    }
    assert!(matches!(outcome(18), Outcome::NotTried(_)), "{report}");
}

/// A backend may take long data in pieces in one mode and not in another: the
/// first the checker knows is not the last word.
#[test]
fn long_data_is_tried_in_the_mode_that_takes_it() {
    let _alone = alone();
    let plugin = FakePlugin::new().with_cbc();
    let plugin = plugin.with_pieces_of(BlockCipherMode::Cbc);
    let report = run(&plugin, &options(&plugin));
    assert!(report.passed(), "{report}");
    let check = &report.checks[17];
    assert_eq!(check.outcome, Outcome::Passed, "{report}");
    let whole_only = "the backend does not take long data in pieces with AES-GCM";
    assert!(
        check.notes.iter().any(|note| note == whole_only),
        "{report}"
    );
}

/// Each way of being wrong is caught by its check, and by no other.
#[test]
fn each_fault_fails_its_check() {
    let _alone = alone();
    let mut wrong = Vec::new();
    for fault in Fault::ENDURANCE {
        let (_, number, why) = FAULTS.iter().find(|(one, ..)| *one == fault).unwrap();
        let plugin = FakePlugin::new().with_fault(fault);
        let report = run(&plugin, &options(&plugin));
        let outcome = &report.checks[usize::from(*number) - 1].outcome;
        let said = matches!(outcome, Outcome::Failed(reason) if reason.contains(why));
        if failed(&report) != [*number] || !said {
            wrong.push(format!("{fault:?}, expected in {number}:\n{report}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// What was not asked for, or cannot be seen, is not tried: never passed.
#[test]
fn what_the_author_does_not_give_is_not_tried() {
    let _alone = alone();
    let plugin = FakePlugin::new();
    let not_tried = |options: &Options, check: usize, why: &str| {
        let report = run(&plugin, options);
        let outcome = &report.checks[check - 1].outcome;
        assert!(
            matches!(outcome, Outcome::NotTried(said) if said.contains(why)),
            "{report}"
        );
    };
    for check in 16..=20 {
        not_tried(&Options::default(), check, "was not asked for");
    }
    let mut some = options(&plugin);
    some.switch = None;
    some.process = Process::Unknown;
    not_tried(&some, 19, "Options::switch");
    not_tried(&some, 20, "Options::process");
    // One that takes nothing away, and one that cannot.
    some.switch = Some(Switch::new(|_| Ok(())));
    some.process = Process::Other(u32::MAX);
    not_tried(&some, 19, "it was not away");
    not_tried(&some, 20, "cannot be read");
    some.switch = Some(Switch::new(|_| Err("the cable is glued".to_owned())));
    not_tried(&some, 19, "the cable is glued");
}

/// The page of the promises names every fault, with the check that sees it.
#[test]
fn the_page_of_the_promises_names_every_fault() {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/contract-checks.md");
    let page = std::fs::read_to_string(page).unwrap();
    for (fault, number, _) in FAULTS {
        let named = page.lines().any(|line| {
            let mut cells = line.split('|').skip(2);
            cells
                .next()
                .is_some_and(|cell| cell.trim() == number.to_string())
                && cells.any(|cell| cell.contains(&format!("`{fault:?}`")))
        });
        assert!(named, "{fault:?}, {number}");
    }
}
