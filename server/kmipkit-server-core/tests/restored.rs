//! A catalogue of yesterday with a backend of today: what the server does
//! when it starts on it, and what it never does. The copies are made and
//! restored with the programs of PostgreSQL, as `docs/backup.md` says.

use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit_plugin::ErrorKind;
use kmipkit_server_core::core::adopt::Adoption;
use kmipkit_server_core::core::compare::Difference;

mod lab;
use lab::makings::{aes, importing, of_key};
use lab::*;

const V: Version = Version::V2_1;
static GOING: AtomicBool = AtomicBool::new(false);

fn lab() -> Lab {
    let settings = Settings {
        compare_confirm_after: Duration::ZERO,
        ..Settings::default()
    };
    Lab::with(FakePlugin::new(), settings)
}

fn name(name: &str) -> Attribute {
    Attribute::Name(Name::new(name))
}

/// The server stops, its catalogue is replaced by the copy, and it starts.
fn restore(lab: &mut Lab, copy: &[u8]) {
    lab.catalogue.restore(copy);
    lab.restart();
    assert!(lab.core.held().is_some(), "it is held");
}

fn compare(core: &Core) -> Vec<Difference> {
    let mut found = Vec::new();
    core.compare(&|| false, &mut |difference| found.push(difference.clone()))
        .unwrap();
    found
}

/// The labels of the keys no object has, and of the objects without theirs.
fn unknown_and_gone(found: &[Difference]) -> (Vec<String>, Vec<String>) {
    let (mut unknown, mut gone) = (Vec::new(), Vec::new());
    for difference in found {
        match difference {
            Difference::Unknown { label, .. } => unknown.push(label.clone().unwrap().0),
            Difference::Gone { object, .. } => gone.push(object.1.0.clone()),
            _ => {}
        }
    }
    unknown.sort();
    (unknown, gone)
}

/// All the time and the passes the journal wants.
fn time_passes(lab: &Lab) {
    for _ in 0..4 {
        lab.later(100_000);
        lab.core.pass();
    }
}

fn compromise(lab: &Lab, id: &str) {
    let code = Some(RevocationReasonCode::KeyCompromise);
    lab.revoke(V, id, code, Some(77)).unwrap();
}

/// A copy has the tickets of when it was made, and one of them was ended
/// since. None is good again: not before somebody says yes, and not after.
#[test]
fn a_ticket_that_was_ended_does_not_come_back_with_a_copy() {
    let mut lab = lab();
    let (ended, not_ended) = (lab.log_in(None), lab.log_in(None));
    let copy = lab.catalogue.copy();
    lab.with_ticket(&ended, logout_item(&ended)).unwrap();
    restore(&mut lab, &copy);
    let ask = |lab: &Lab| [&ended, &not_ended].map(|one| lab.with_ticket(one, create_item(V)));
    assert_eq!(ask(&lab), [Err(ResultReason::GeneralFailure); 2]);
    compare(&lab.core);
    lab.core.accept_restored().unwrap();
    assert_eq!(ask(&lab), [Err(ResultReason::InvalidTicket); 2]);
    let new = lab.log_in(None);
    lab.with_ticket(&new, create_item(V)).unwrap();
}

/// The worst that could happen: the copy was made while a key was being
/// created and another destroyed. Both operations ended after it, the first
/// key is in use and the second was not destroyed. No old row touches them.
#[test]
fn what_a_copy_has_half_done_is_never_settled() {
    let mut lab = lab();
    let kept = lab.create().unwrap();
    lab.cuts.next("destroy_key", Cut::RequestLost);
    lab.destroy(&kept).unwrap_err();
    let told = lab.create().unwrap();
    lab.activate(&told).unwrap();
    lab.cuts
        .next("set_state", Cut::Refused(ErrorKind::Unavailable));
    compromise(&lab, &told);
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    assert_eq!(
        lab.phases().iter().filter(|phase| *phase == "open").count(),
        3
    );
    let copy = lab.catalogue.copy();
    let keys = lab.keys();
    let made = keys
        .iter()
        .flatten()
        .find(|id| **id != kept && **id != told);
    let made = made.unwrap().clone();

    restore(&mut lab, &copy);
    let before = lab.rows();
    time_passes(&lab);
    assert_eq!(lab.keys(), keys);
    assert_eq!(lab.rows(), before, "nothing is settled");
    // Whoever asks, for whatever, in each version.
    for version in Version::ALL {
        for refused in [
            lab.create_as("lab", version).err(),
            lab.get(version, &kept, None).err(),
            lab.one("lab", version, destroy_item(version, Some(&kept)))
                .err(),
        ] {
            assert_eq!(refused, Some(ResultReason::GeneralFailure));
        }
    }

    // Not before it is compared, whose report sees what the rows hide.
    let refused = lab.core.accept_restored().unwrap_err();
    assert!(refused.contains("not compared"), "{refused}");
    lab.core.compare(&|| true, &mut |_| ()).unwrap_err();
    lab.core.accept_restored().unwrap_err();
    let found = compare(&lab.core);
    assert_eq!(unknown_and_gone(&found), (vec![made.clone()], vec![]));
    let states = |found: &Difference| {
        matches!(found, Difference::Different { object, what }
            if object.1.0 == told && what[0].contains("Compromised here and Active"))
    };
    assert!(found.iter().any(states), "{found:?}");
    assert_eq!(lab.rows(), before);

    let mut left: Vec<_> = lab.core.accept_restored().unwrap();
    left.sort_by_key(|entry| entry.id.0);
    let left: Vec<_> = left.iter().map(|row| (row.kind, &*row.object.0)).collect();
    let expected = [
        (JournalKind::Destroy, &*kept),
        (JournalKind::State, &*told),
        (JournalKind::Create, &*made),
    ];
    assert_eq!(left, expected);
    lab.core.accept_restored().unwrap_err();
    time_passes(&lab);
    assert_eq!(lab.keys(), keys, "every key is there");
    assert_eq!(lab.backend_state(&told), State::Active, "and is as it was");
    assert_eq!(lab.state(&told), State::Compromised);
    assert!(!lab.phases().contains(&"open".to_owned()));
    let lines = lab.audit();
    let yes = lines.iter().find(|line| line.1 == "Restore").unwrap();
    assert!(
        yes.0 == "-" && yes.3.contains("with 3 operations"),
        "{yes:?}"
    );
    let closed = lines
        .iter()
        .filter(|line| line.3.contains("a copy that was"));
    assert_eq!(closed.count(), 3);

    // It serves, and what is asked now is done.
    lab.destroy(&kept).unwrap();
    let new = lab.create().unwrap();
    let mut keys: Vec<_> = [new, told, made].map(Some).into();
    keys.sort();
    assert_eq!(lab.keys(), keys);
}

/// The copy has the new object of an *Import* whose old key was still to be
/// destroyed. Nobody destroys it, and its label is told: no object says it.
#[test]
fn the_old_key_of_a_replacement_is_told_by_its_label() {
    let mut lab = lab();
    let import = |lab: &Lab, byte| {
        let asked = importing("a", &aes(byte), key_attributes(), Some(true));
        lab.import(V, &asked).unwrap();
    };
    import(&lab, 1);
    let old = lab.keys().remove(0).unwrap();
    lab.cuts.next("destroy_key", Cut::RequestLost);
    import(&lab, 2);
    assert!(lab.phases().contains(&"open".to_owned()));
    let copy = lab.catalogue.copy();
    let keys = lab.keys();
    assert_eq!(keys.len(), 2);

    restore(&mut lab, &copy);
    time_passes(&lab);
    let found = compare(&lab.core);
    assert_eq!(unknown_and_gone(&found), (vec![old.clone()], vec![]));
    let left = lab.core.accept_restored().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(
        (left[0].kind, &*left[0].object.0),
        (JournalKind::Replace, "a")
    );
    assert_eq!(left[0].label().0, old);
    time_passes(&lab);
    assert_eq!(lab.keys(), keys);
    lab.get(V, "a", None).unwrap();
    let mut lines = lab.audit().into_iter();
    assert!(lines.any(|line| line.3.contains(&old)));
}

/// A key made since the copy comes back with the identifier its client knows,
/// and not before somebody says yes: what the copy has open is of another time.
#[test]
fn the_keys_made_since_the_copy_are_adopted_after_the_yes() {
    let mut lab = lab();
    let copy = lab.catalogue.copy();
    let made = lab.create().unwrap();
    restore(&mut lab, &copy);
    compare(&lab.core);
    let mut asked = Adoption {
        owner: "lab".to_owned(),
        tenant: "default".to_owned(),
        state: None,
        chosen: Vec::new(),
        apply: false,
    };
    for apply in [false, true] {
        asked.apply = apply;
        let refused = lab.core.adopt(&asked, &|| false, &mut |_| ()).unwrap_err();
        assert!(refused.contains("not accepted"), "{refused}");
    }
    lab.get(V, &made, None).unwrap_err();

    lab.core.accept_restored().unwrap();
    let done = lab.core.adopt(&asked, &|| false, &mut |_| ()).unwrap();
    assert_eq!((done.adopted, done.left_out), (1, 0));
    lab.get(V, &made, None).unwrap();
    assert!(compare(&lab.core).is_empty());
}

/// What moved since the copy was made: it is said, and none of it is guessed.
#[test]
fn a_catalogue_of_yesterday_with_a_backend_of_today() {
    let mut lab = lab();
    let destroyed = lab.create().unwrap();
    let revoked = lab.create().unwrap();
    lab.activate(&revoked).unwrap();
    let rotated = lab.create_with(V, vec![name("payroll")]).unwrap();
    let copy = lab.catalogue.copy();

    lab.destroy(&destroyed).unwrap();
    let code = Some(RevocationReasonCode::CessationOfOperation);
    lab.revoke(V, &revoked, code, None).unwrap();
    let once = lab.re_key("lab", V, &of_key(&rotated)).unwrap();
    let twice = lab.re_key("lab", V, &of_key(&once)).unwrap();
    let made = lab.create().unwrap();
    let keys = lab.keys();

    restore(&mut lab, &copy);
    let found = compare(&lab.core);
    let mut since = vec![once.clone(), twice.clone(), made.clone()];
    since.sort();
    assert_eq!(
        unknown_and_gone(&found),
        (since.clone(), vec![destroyed.clone()])
    );
    let moved = |found: &&Difference| {
        matches!(found, Difference::Different { object, what }
            if object.1.0 == revoked && what[0].contains("Active here and Deactivated"))
    };
    assert_eq!(found.iter().filter(moved).count(), 1, "{found:?}");
    assert_eq!(found.len(), 5);
    assert_eq!(lab.core.accept_restored().unwrap(), []);
    time_passes(&lab);
    assert_eq!(lab.keys(), keys);

    // The key that is gone gets its mark, as at any other time.
    assert!(lab.core.compare_now(&GOING));
    lab.core.confirm(&GOING);
    let marked = lab.locate(V, vec![Attribute::KeyValuePresent(false)]);
    assert_eq!(marked, [destroyed]);
    // The name is of the key of yesterday, and those made since are of nobody
    // the server knows. None of their identifiers is given again.
    assert_eq!(lab.locate(V, vec![name("payroll")]), [rotated.as_str()]);
    let new = lab.create().unwrap();
    assert!(!since.contains(&new));
    // Two that disagree on a state: the key is used if both allow it.
    assert_eq!(lab.state(&revoked), State::Active);
    assert_eq!(lab.backend_state(&revoked), State::Deactivated);
}

/// Two servers alive on two copies, and one backend: neither takes the keys
/// of the other for its own to undo.
#[test]
fn two_servers_on_two_copies_destroy_nothing_of_each_other() {
    let lab = lab();
    let shared = lab.create().unwrap();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    let copy = lab.catalogue.copy();
    lab.settled();

    let elsewhere = lab.catalogue.elsewhere();
    elsewhere.restore(&copy);
    let backend = Arc::from(lab.plugin.open(&Config::new("{}")).unwrap());
    let (_, _, other, _) = started(&elsewhere, backend, &lab.settings);
    assert!(other.held().is_some());
    assert_eq!(lab.core.held(), None);
    // The rehearsal of a restore: the first goes on, and loses nothing.
    let mine = lab.create().unwrap();
    other.pass();
    let found = compare(&other);
    assert_eq!(unknown_and_gone(&found), (vec![mine.clone()], vec![]));
    lab.settled();
    // Nobody should say yes with the first alive.
    other.accept_restored().unwrap();
    other.pass();
    other.compare_now(&GOING);
    other.confirm(&GOING);
    lab.settled();
    let mut keys = vec![Some(shared), Some(mine)];
    keys.sort();
    assert_eq!(lab.keys(), keys);
}

/// The yes is one transaction: cut anywhere, it was said or it was not.
#[test]
fn a_yes_that_is_cut_was_said_or_was_not() {
    let mut lab = lab();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    let copy = lab.catalogue.copy();
    let keys = lab.keys();
    restore(&mut lab, &copy);
    compare(&lab.core);
    // The place and the rows; the line of the row, that of the yes, the end.
    for write in 1..=4 {
        lab.store.fail_at(write);
        lab.core.accept_restored().unwrap_err();
        assert!(lab.core.held().is_some(), "write {write}");
        assert_eq!(lab.phases(), ["open"]);
        assert!(!lab.audit().iter().any(|line| line.1 == "Restore"));
    }
    // The server falls there: the next one holds it too, and compares again.
    lab.restart();
    assert!(lab.core.held().is_some());
    compare(&lab.core);
    lab.store.lose_the_answer_at(4);
    let said = lab.core.accept_restored().unwrap_err();
    assert!(said.starts_with("it is accepted"), "{said}");
    assert_eq!(lab.core.held(), None);
    assert_eq!(lab.phases(), ["failed"]);
    time_passes(&lab);
    assert_eq!(lab.keys(), keys);
}

/// The PostgreSQL of a server that runs goes back in time under it: what was
/// open then is not settled, and a yes to one server is a yes to all.
#[test]
fn a_catalogue_that_goes_back_under_a_server_is_held_by_it() {
    let lab = lab();
    let id = lab.create().unwrap();
    let second = lab.plugin.open(&Config::new("{}")).unwrap();
    let (_, _, other, _) = started(&lab.catalogue, Arc::from(second), &lab.settings);
    let sql = "UPDATE meta SET home = regexp_replace(home, '[^/]*$', 'FFFFFFFF'); \
               UPDATE journal SET phase = 'open', kind = 'destroy', due_at = now()";
    lab.catalogue.client().batch_execute(sql).unwrap();
    let keys = lab.keys();
    for core in [&lab.core, &other] {
        core.pass();
        assert!(core.held().unwrap().contains("timeline"));
    }
    assert_eq!(lab.keys(), keys);
    assert_eq!(lab.create().err(), Some(ResultReason::GeneralFailure));
    compare(&other);
    assert_eq!(other.accept_restored().unwrap().len(), 1);
    lab.core.pass();
    assert_eq!(lab.core.held(), None);
    assert_eq!(lab.keys(), keys);
    lab.destroy(&id).unwrap();
}

/// Nobody can say yes while the backend does not answer: nothing was compared.
/// When it is back the catalogue is held all the same.
#[test]
fn with_the_backend_away_a_restored_catalogue_waits() {
    let mut lab = lab();
    lab.create().unwrap();
    let copy = lab.catalogue.copy();
    restore(&mut lab, &copy);
    lab.cuts.next("health", Cut::RequestLost);
    lab.core.pass();
    assert!(!lab.core.gate().is_open());
    lab.core.compare(&|| false, &mut |_| ()).unwrap_err();
    lab.core.accept_restored().unwrap_err();
    lab.core.pass();
    assert!(lab.core.gate().is_open() && lab.core.held().is_some());
    assert!(compare(&lab.core).is_empty());
    lab.core.accept_restored().unwrap();
    lab.create().unwrap();
}

/// A catalogue that does not say whether it was restored is held until it does.
#[test]
fn a_catalogue_that_does_not_answer_is_held_until_it_does() {
    let lab = lab();
    let store = Arc::new(FailingStore::new(Box::new(
        lab.catalogue.open("fake").unwrap(),
    )));
    store.away(true);
    let backend = lab.plugin.open(&Config::new("{}")).unwrap();
    let shared: Box<dyn Store> = Box::new(Arc::clone(&store));
    let core = Core::new(shared, Gate::new(backend), lab.settings.clone());
    assert!(core.held().is_some());
    store.away(false);
    core.pass();
    assert_eq!(core.held(), None);
}

/// The backend does not answer, and the catalogue goes back meanwhile: what
/// needs no backend would be answered from the old one. It is held as soon as
/// with a backend that is well, and not when this one is back.
#[test]
fn a_catalogue_that_goes_back_while_the_backend_is_away_is_held_too() {
    let settings = Settings {
        journal_interval: Duration::from_millis(50),
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings);
    let id = lab.create().unwrap();
    let copy = lab.catalogue.copy();
    lab.destroy(&id).unwrap();
    let (asked, stop) = (Stop::default(), AtomicBool::new(false));
    lab.cuts.next("health", Cut::Stopped(asked.clone()));
    let held = std::thread::scope(|scope| {
        scope.spawn(|| lab.core.run(&stop));
        asked.wait();
        lab.catalogue.restore(&copy);
        let until = Instant::now() + Duration::from_secs(5);
        while lab.core.held().is_none() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        let held = lab.core.held().is_some();
        // The task ends before the test does, whatever was seen.
        stop.store(true, Ordering::SeqCst);
        asked.go();
        held
    });
    assert!(held, "the backend was still being asked how it is");
    assert_eq!(
        lab.get(V, &id, None).err(),
        Some(ResultReason::GeneralFailure)
    );
}
