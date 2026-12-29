//! The catalogue compared with the backend: what is a difference, what is
//! only something half done, and when an object says that its key is gone.

use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit_plugin::{CreateKey, KeySpec};
use kmipkit_plugin_fake::Fault;
use kmipkit_server_core::core::compare::{Compared, Difference};
use kmipkit_server_core::store::InTenant;

mod lab;
use lab::makings::{aes, importing, pair, registered};
use lab::*;

const V: Version = Version::V2_1;
static GOING: AtomicBool = AtomicBool::new(false);

/// A lab whose second look at a key comes this long after the first.
fn lab(plugin: FakePlugin, confirm_after: Duration) -> Lab {
    let settings = Settings {
        compare_confirm_after: confirm_after,
        ..Settings::default()
    };
    Lab::with(plugin, settings)
}

fn at_once() -> Lab {
    lab(FakePlugin::new(), Duration::ZERO)
}

fn compared(lab: &Lab) -> (Compared, Vec<Difference>) {
    let mut found = Vec::new();
    let ended = lab
        .core
        .compare(&|| false, &mut |difference| found.push(difference.clone()));
    (ended.unwrap(), found)
}

fn context() -> Context<'static> {
    Context::new(RequestId([0; 16]), Instant::now() + Duration::from_secs(10))
}

/// Somebody destroys the key of an object behind the server's back.
fn lose(lab: &Lab, id: &str) {
    let (id, key) = (ObjectId(id.to_owned()), lab.stored(id).key.unwrap());
    lab.truth.destroy_key(&context(), &id, &key).unwrap();
}

/// Somebody makes a key in the backend, with this label.
fn stranger(lab: &Lab, label: &str) {
    let aes = Some(CryptographicAlgorithm::Aes.into());
    let spec = KeySpec::new(KeyClass::Symmetric, aes, 128);
    let usage = CryptographicUsageMask::ENCRYPT;
    let request = CreateKey::new(ObjectId(label.to_owned()), spec, usage, true);
    lab.truth.create_key(&context(), &request).unwrap();
}

fn present(lab: &Lab, version: Version, id: &str) -> Option<bool> {
    let kept = lab.attributes(version, id);
    kept.into_iter().find_map(|attribute| match attribute {
        Attribute::KeyValuePresent(present) => Some(present),
        _ => None,
    })
}

/// The outcomes of the lines of the comparison in the audit trail.
fn lines(lab: &Lab) -> Vec<String> {
    let of = |line: &(String, String, bool, String)| line.1 == "Comparison";
    let lines = lab.audit().into_iter().filter(of);
    lines
        .map(|(client, _, object, outcome)| {
            assert!(client == "-" && object, "the server alone, about an object");
            outcome
        })
        .collect()
}

#[test]
fn what_is_the_same_is_no_difference_in_many_pages() {
    let lab = at_once();
    pair(&lab).unwrap();
    registered(&lab).unwrap();
    let come = Attribute::ActivationDate(1_000_000);
    let active = lab.create_with(V, vec![come]).unwrap();
    // The server alone keeps that it may not leave any more.
    lab.change(&active, Change::Modify(None, Attribute::Extractable(false)))
        .unwrap();
    let gone = lab.create().unwrap();
    lab.destroy(&gone).unwrap();
    for _ in 0..230 {
        lab.create().unwrap();
    }
    let (compared, found) = compared(&lab);
    assert_eq!(found, []);
    assert!(compared.agrees());
    assert_eq!((compared.objects, compared.listed), (233, Some(233)));
    lab.settled();
}

/// An object of the default tenant.
fn here(id: &str) -> InTenant {
    (Context::DEFAULT_TENANT.to_owned(), ObjectId(id.to_owned()))
}

#[test]
fn a_key_that_is_gone_is_said_once_the_backend_says_it_twice() {
    let slow = lab(FakePlugin::new(), Duration::from_secs(3600));
    let id = slow.create().unwrap();
    lose(&slow, &id);
    let before = slow.stored(&id);
    let gone = |noted| Difference::Gone {
        object: here(&id),
        noted,
    };
    // The report changes nothing, and the task not yet.
    assert_eq!(compared(&slow).1, [gone(false)]);
    assert!(slow.core.compare_now(&GOING));
    slow.core.confirm(&GOING);
    slow.core.compare_now(&GOING);
    slow.core.confirm(&GOING);
    assert_eq!(slow.stored(&id), before);
    assert_eq!(lines(&slow), [""; 0]);

    let lab = at_once();
    let (id, other) = (lab.create().unwrap(), lab.create().unwrap());
    lose(&lab, &id);
    let state = lab.state(&id);
    lab.core.compare_now(&GOING);
    lab.core.confirm(&GOING);
    for version in Version::ALL {
        assert_eq!(present(&lab, version, &id), Some(false));
        assert_eq!(present(&lab, version, &other), None);
        let found = lab.locate(version, vec![Attribute::KeyValuePresent(false)]);
        assert_eq!(found, [id.as_str()]);
        let refused = lab.get(version, &id, None);
        assert_eq!(refused.err(), Some(ResultReason::KeyValueNotPresent));
        // It is the server's, whoever asks.
        for value in [true, false] {
            let value = Attribute::KeyValuePresent(value);
            let refused = lab.one("lab", version, create_with(version, vec![value]));
            assert_eq!(refused.err(), Some(ResultReason::AttributeReadOnly));
        }
    }
    let away = Change::Delete(
        None,
        Some(AttributeReference::Standard(Tag::KeyValuePresent.into())),
    );
    assert!(lab.change(&id, away).is_err());
    let set = Change::Modify(None, Attribute::KeyValuePresent(true));
    assert!(lab.change(&id, set).is_err());
    assert_eq!(lab.state(&id), state, "no state is invented");

    // It is said once, and counted every time.
    lab.core.compare_now(&GOING);
    lab.core.confirm(&GOING);
    assert_eq!(lines(&lab).len(), 1);
    let last = lab.core.last_comparison();
    assert_eq!(last.ended.unwrap().1.gone, 1);
    assert_eq!(last.failed, None);
    // And the object can be destroyed as any other.
    lab.destroy(&id).unwrap();
    assert_eq!(compared(&lab).1, []);
    lab.settled();
}

#[test]
fn a_fault_of_a_moment_changes_nothing_and_a_key_that_comes_back_is_said() {
    let lab = at_once();
    let id = lab.create().unwrap();
    let before = lab.stored(&id);
    let fault = || Cut::Refused(ErrorKind::KeyNotFound);
    lab.cuts.next("describe_key", fault());
    lab.core.compare_now(&GOING);
    lab.core.confirm(&GOING);
    assert_eq!(lab.stored(&id), before);

    // Twice, and then it is there.
    lab.cuts.next("describe_key", fault());
    lab.cuts.next("describe_key", fault());
    lab.core.compare_now(&GOING);
    lab.core.confirm(&GOING);
    assert_eq!(present(&lab, V, &id), Some(false));
    let object = here(&id);
    assert_eq!(compared(&lab).1, [Difference::Back { object }]);
    assert_eq!(
        present(&lab, V, &id),
        Some(false),
        "a report changes nothing"
    );
    lab.core.compare_now(&GOING);
    assert_eq!(present(&lab, V, &id), None);
    let lines = lines(&lab);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].contains("has the key again"), "{lines:?}");
    assert_eq!(compared(&lab).1, []);
    lab.settled();
}

#[test]
fn a_request_that_finds_no_key_makes_the_server_look_again() {
    let lab = at_once();
    let id = lab.create().unwrap();
    lab.core.compare_now(&GOING);
    lose(&lab, &id);
    assert!(lab.get(V, &id, None).is_err());
    assert_eq!(present(&lab, V, &id), None);
    lab.core.confirm(&GOING);
    assert_eq!(present(&lab, V, &id), Some(false));
    // The status counts it with what the last comparison found.
    assert_eq!(lab.core.last_comparison().ended.unwrap().1.gone, 1);
    // Another request, on the same key, is no other line.
    assert!(lab.get(V, &id, None).is_err());
    lab.core.confirm(&GOING);
    assert_eq!(lines(&lab).len(), 1);
}

#[test]
fn a_state_or_a_fact_that_is_another_is_a_difference() {
    let lab = at_once();
    let id = lab.create().unwrap();
    lab.backend_tell(&id, &StateChange::Activate);
    let only = |lab: &Lab| {
        let (compared, found) = compared(lab);
        assert_eq!(compared.different, 1);
        match &found[..] {
            [Difference::Different { what, .. }] => what.join("; "),
            other => panic!("{other:?}"),
        }
    };
    let said = only(&lab);
    assert_eq!(
        said,
        "its State is Pre-Active here and Active in the backend"
    );
    assert_eq!(lab.state(&id), State::PreActive, "nothing is changed");

    let wrong = Lab::with(
        FakePlugin::new().with_fault(Fault::FactsDiffer),
        Settings::default(),
    );
    wrong.create().unwrap();
    let said = only(&wrong);
    assert_eq!(said, "its length is 256 here and 264 in the backend");

    // Made never to leave, and the backend would give it.
    let lab = at_once();
    let id = lab.create().unwrap();
    let held = lab.create_with(V, vec![Attribute::Extractable(false)]);
    let held = lab.stored(&held.unwrap());
    let never = "Never Extractable";
    let of = |object: &Object| {
        let mut rows = object.attributes.iter();
        rows.position(|row| row.name == never).unwrap()
    };
    let mut object = lab.stored(&id);
    let place = of(&object);
    object.attributes[place] = held.attributes[of(&held)].clone();
    let mut transaction = lab.store.begin().unwrap();
    transaction
        .replace_object(Context::DEFAULT_TENANT, 1, &object)
        .unwrap();
    transaction.commit().unwrap();
    assert!(only(&lab).contains("the backend would give it"));

    // The backend is there, and does not say what the key is.
    let lab = at_once();
    lab.create().unwrap();
    lab.cuts
        .next("describe_key", Cut::Refused(ErrorKind::Denied));
    assert!(only(&lab).contains("does not say what it is: Denied"));
}

#[test]
fn a_key_of_the_backend_that_no_object_has_is_shown_for_who_adopts_it() {
    let plugin = FakePlugin::new().with_fault(Fault::DuplicatesOnRepeat);
    let lab = Lab::with(plugin, Settings::default());
    let (id, destroyed) = (lab.create().unwrap(), lab.create().unwrap());
    lab.destroy(&destroyed).unwrap();
    // One of somebody else, with a label no object can have; a second key
    // with the label of an object; and one of an object that is destroyed.
    for label in ["\u{0}some\nbody", &id, &destroyed] {
        stranger(&lab, label);
    }
    let (compared, found) = compared(&lab);
    assert_eq!((compared.unknown, compared.listed), (3, Some(4)));
    let said: Vec<String> = found.iter().map(Difference::to_string).collect();
    for said in &said {
        let what = "unknown: a key no object has: Symmetric, AES, 128 bits, may leave, Pre-Active";
        assert!(said.starts_with(what), "{said}");
        assert!(said.contains("; the backend calls it "), "{said}");
        assert!(!said.contains(char::is_control), "{said}");
    }
    assert!(
        said[0].ends_with(r#"its label is "\0some\nbody""#),
        "{said:?}"
    );
    assert!(said[1].ends_with("of an object that has another key"));
    assert!(said[2].ends_with("of an object that has no key any more"));

    // A backend that does not list its keys: its own are compared.
    let lab = Lab::declaring(|can| {
        can.listing = kmipkit_plugin::Listing::No;
        can.supports.retain(|able| able.call != Call::ListKeys);
    });
    lab.create().unwrap();
    let mut found = 0;
    let ended = lab.core.compare(&|| false, &mut |_| found += 1).unwrap();
    assert_eq!((ended.objects, ended.listed, found), (1, None, 0));
}

/// The call of the comparison is held half way while the object changes.
#[test]
fn what_changes_meanwhile_is_no_difference() {
    let lab = at_once();
    let id = lab.create().unwrap();
    // The backend says it is gone, because a client destroys it.
    let held = |call, during: &dyn Fn()| {
        let stop = Stop::default();
        lab.cuts.next(call, Cut::Stopped(stop.clone()));
        std::thread::scope(|scope| {
            let comparison = scope.spawn(|| compared(&lab));
            stop.wait();
            during();
            stop.go();
            comparison.join().unwrap()
        })
    };
    // `Stopped` first, and then the answer.
    let (ended, found) = held("describe_key", &|| lab.activate(&id).unwrap());
    // It was compared as it was, and that was the same.
    assert_eq!((ended.changing, found), (0, vec![]));
    let stop = Stop::default();
    lab.cuts.next("describe_key", Cut::Stopped(stop.clone()));
    let gone = Cut::Refused(ErrorKind::KeyNotFound);
    lab.cuts.next("describe_key", gone);
    let (ended, found) = std::thread::scope(|scope| {
        let comparison = scope.spawn(|| compared(&lab));
        stop.wait();
        lab.revoke(
            V,
            &id,
            Some(RevocationReasonCode::CessationOfOperation),
            None,
        )
        .unwrap();
        lab.destroy(&id).unwrap();
        stop.go();
        comparison.join().unwrap()
    });
    assert_eq!((ended.changing, found), (1, vec![]));

    // A key that is destroyed after it was listed.
    let id = lab.create().unwrap();
    let (_, found) = held("list_keys", &|| lab.destroy(&id).unwrap());
    assert_eq!(found, []);

    // One that is being made: the backend has it and the catalogue not yet.
    let stop = Stop::default();
    lab.cuts.next("create_key", Cut::Stopped(stop.clone()));
    std::thread::scope(|scope| {
        let creation = scope.spawn(|| lab.create().unwrap());
        stop.wait();
        assert_eq!(lab.keys().len(), 1);
        assert_eq!(compared(&lab).1, []);
        stop.go();
        creation.join().unwrap();
    });
    // And one whose destruction the backend did, and nobody knows.
    let id = lab.locate(V, vec![])[0].clone();
    lab.cuts.next("destroy_key", Cut::AnswerLost);
    lab.destroy(&id).unwrap_err();
    let (ended, found) = compared(&lab);
    assert_eq!((ended.changing, found), (1, vec![]));
    lab.settled();
}

/// The one change the comparison makes is of the catalogue alone. Cut at
/// each of its writes, it is there whole or not at all, and is made later.
#[test]
fn a_note_that_is_cut_is_whole_or_not_there_and_is_made_later() {
    for lost in [false, true] {
        for write in 1..=4 {
            if lost && write < 4 {
                continue;
            }
            let lab = at_once();
            let id = lab.create().unwrap();
            lose(&lab, &id);
            lab.core.compare_now(&GOING);
            // The first is the end of the look at the object.
            match lost {
                true => lab.store.lose_the_answer_at(write + 1),
                false => lab.store.fail_at(write + 1),
            }
            lab.core.confirm(&GOING);
            assert_eq!(lab.store.writes(), write + 1);
            lab.store.fail_at(0);
            let there = present(&lab, V, &id).is_some();
            assert_eq!(there, lost, "write {write}");
            assert_eq!(lines(&lab).len(), usize::from(lost), "write {write}");
            lab.core.confirm(&GOING);
            assert_eq!(present(&lab, V, &id), Some(false));
            assert_eq!(lines(&lab).len(), 1);
        }
    }
}

#[test]
fn with_the_backend_away_nothing_is_said_of_any_key() {
    let plugin = Arc::new(FakePlugin::new());
    let settings = Settings {
        compare_confirm_after: Duration::ZERO,
        ..Settings::default()
    };
    let lab = Lab::reaching(Arc::clone(&plugin), &*plugin, settings, None);
    let id = lab.create().unwrap();
    plugin.set_away(true);
    lab.core.pass();
    let ended = lab.core.compare(&|| false, &mut |found| panic!("{found}"));
    assert!(ended.unwrap_err().contains("does not answer"));
    assert!(!lab.core.compare_now(&GOING));
    assert!(lab.core.last_comparison().failed.is_some());
    assert_eq!(present(&lab, V, &id), None);

    // The task waits for it, and then compares.
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| lab.core.watch(&stop));
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(lab.core.last_comparison().ended, None);
        plugin.set_away(false);
        lab.core.pass();
        let until = Instant::now() + Duration::from_secs(10);
        while lab.core.last_comparison().ended.is_none() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::SeqCst);
    });
    let last = lab.core.last_comparison();
    assert_eq!((last.ended.unwrap().1.objects, last.failed), (1, None));
}

/// A backend that takes one call at a time attends the requests while it is
/// compared.
#[test]
fn a_request_has_its_turn_during_a_comparison() {
    let lab = Lab::declaring(|can| can.max_concurrent = 1);
    let id = lab.create().unwrap();
    for _ in 0..150 {
        lab.create().unwrap();
    }
    let ended = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            compared(&lab);
            ended.store(true, Ordering::SeqCst);
        });
        let mut attended = 0;
        while !ended.load(Ordering::SeqCst) {
            lab.get(V, &id, None).unwrap();
            attended += 1;
        }
        assert!(attended > 10, "{attended}");
    });
}

/// The label of an imported key is not the identifier of its object.
#[test]
fn an_imported_key_is_compared_by_its_own_label() {
    for version in [Version::V2_0, V, Version::V3_0] {
        let lab = at_once();
        let import = |byte| {
            let mask = CryptographicUsageMask::ENCRYPT;
            let mask = Attribute::CryptographicUsageMask(mask);
            let request = importing("payroll", &aes(byte), vec![mask], Some(true));
            lab.import(version, &request).unwrap();
        };
        import(1);
        assert_eq!(compared(&lab).1, []);
        import(2);
        let (ended, found) = compared(&lab);
        assert_eq!(found, []);
        assert_eq!((ended.objects, ended.listed), (1, Some(1)));

        // A key that has the identifier for its label is not that object's.
        stranger(&lab, "payroll");
        let (ended, found) = compared(&lab);
        assert_eq!(ended.unknown, 1);
        let [Difference::Unknown { label, note, .. }] = &found[..] else {
            panic!("{found:?}");
        };
        assert_eq!((label, *note), (&Some(ObjectId("payroll".to_owned())), ""));

        let stored = lab.stored("payroll");
        let (label, key) = (stored.label().clone(), stored.key.unwrap());
        lab.truth.destroy_key(&context(), &label, &key).unwrap();
        let gone = Difference::Gone {
            object: here("payroll"),
            noted: false,
        };
        assert!(compared(&lab).1.contains(&gone));
    }
}
