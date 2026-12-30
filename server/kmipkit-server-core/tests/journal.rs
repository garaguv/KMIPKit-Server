//! The journal, cut in every place it can be cut: what the client is
//! told, what is left, and what the task makes of it.
//!
//! Each test is a row of the table of `docs/journal.md`. The catalogue is
//! a real PostgreSQL (`CONTRIBUTING.md`), behind the store that fails on
//! purpose; the backend is the fake one, behind the backend that fails on
//! purpose. Every test ends with [`Lab::settled`]: when the task has had
//! its passes no row is open, and the keys of the backend are exactly
//! those of the objects of the catalogue. Neither orphan keys nor ghost
//! objects.

mod lab;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kmipkit_server_postgres::PgStore;
use lab::*;

// --- When nothing fails --------------------------------------------------------

#[test]
fn create_and_destroy_leave_a_destroyed_object_and_no_key_in_every_version() {
    let lab = Lab::new();
    for version in Version::ALL {
        let id = lab.create_as("lab", version).unwrap();
        assert_eq!(lab.keys(), [Some(id.clone())]);
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id.clone(), State::PreActive, true)
        );

        let fields = lab
            .one("lab", version, destroy_item(version, Some(&id)))
            .unwrap();
        assert_eq!(fields.len(), 1);
        assert!(lab.keys().is_empty());
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id, State::Destroyed, false)
        );
    }
    assert_eq!(lab.phases(), ["done"; 6]);
    // The intention and the result of each, and nothing else.
    let line = |operation: &str, outcome: &str| {
        (
            "lab".to_owned(),
            operation.to_owned(),
            true,
            outcome.to_owned(),
        )
    };
    let of_one = [
        line("Create", "-"),
        line("Create", "success"),
        line("Destroy", "-"),
        line("Destroy", "success"),
    ];
    assert_eq!(
        lab.audit(),
        [of_one.clone(), of_one.clone(), of_one].concat()
    );
    lab.settled();
}

#[test]
fn what_is_created_is_what_the_catalogue_says() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    // One row for each value, named as the specification names it, with
    // what a search compares: a number, a text, or nothing.
    let sql = "SELECT name, coalesce(number_key::text, text_key, '-') FROM attributes \
               WHERE name NOT LIKE '%Date' AND name NOT LIKE '%Digest%' ORDER BY position";
    let kept: Vec<_> = lab
        .texts(sql)
        .into_iter()
        .map(|row| (row[0].clone().unwrap(), row[1].clone().unwrap()))
        .collect();
    let attribute = |name: &str, key: &str| (name.to_owned(), key.to_owned());
    let aes = CryptographicAlgorithm::Aes.value().to_string();
    assert_eq!(
        kept,
        [
            attribute("Cryptographic Algorithm", &aes),
            attribute("Cryptographic Length", "256"),
            attribute("Key Format Type", "1"),
            attribute("Random Number Generator", "-"),
            attribute("Extractable", "1"),
            attribute("Never Extractable", "0"),
            attribute("Sensitive", "0"),
            attribute("Always Sensitive", "0"),
            attribute("Fresh", "1"),
            attribute("Short Unique Identifier", "-"),
            attribute("Lease Time", "3600"),
            attribute("Protection Storage Mask", "1"),
            attribute("Object Class", "1"),
            attribute("Cryptographic Usage Mask", "12"),
        ]
    );
    let sql = "SELECT name FROM attributes WHERE number_key > 1700000000 ORDER BY position";
    let dates: Vec<_> = lab.texts(sql).into_iter().flatten().flatten().collect();
    assert_eq!(
        dates,
        ["Original Creation Date", "Initial Date", "Last Change Date"]
    );
    let sql = "SELECT owner, key_class, tenant FROM objects";
    let text = |text: &str| Some(text.to_owned());
    assert_eq!(
        lab.texts(sql),
        [[text("lab"), text("symmetric"), text("default")]]
    );
    assert_eq!(lab.keys(), [Some(id)]);
    lab.settled();
}

#[test]
fn destroy_without_an_identifier_takes_the_object_the_batch_left() {
    let lab = Lab::new();
    for version in [Version::V2_0, Version::V2_1] {
        let items = vec![create_item(version), destroy_item(version, None)];
        let mut request = RequestMessage::new(version, items);
        for (number, item) in request.batch_items.iter_mut().enumerate() {
            item.unique_batch_item_id = Some(vec![number as u8]);
        }
        let response = lab.ask_as("lab", &request);
        answer_of(&response, 0).unwrap();
        answer_of(&response, 1).unwrap();
        assert!(lab.keys().is_empty());
    }
    // With nothing before it there is no object to take.
    let alone = lab.one("lab", Version::V2_1, destroy_item(Version::V2_1, None));
    assert_eq!(alone.unwrap_err(), ResultReason::InvalidField);
    lab.settled();
}

#[test]
fn create_refuses_what_it_would_not_keep() {
    let lab = Lab::new();
    let version = Version::V2_1;
    let aes = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into());
    let usage = Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
    let length = Attribute::CryptographicLength(256);
    let all = || vec![aes.clone(), length.clone(), usage.clone()];
    let refused = |attributes: Vec<Attribute>| {
        lab.one("lab", version, create_with(version, attributes))
            .unwrap_err()
    };
    assert_eq!(
        refused(vec![aes.clone(), usage.clone()]),
        ResultReason::InvalidField
    );
    assert_eq!(
        refused([all(), vec![length.clone()]].concat()),
        ResultReason::AttributeSingleValued
    );
    let not_kept = [all(), vec![Attribute::Pkcs12FriendlyName("a".into())]].concat();
    assert_eq!(refused(not_kept), ResultReason::UnsupportedAttribute);
    let lease = [all(), vec![Attribute::LeaseTime(60)]].concat();
    assert_eq!(refused(lease), ResultReason::AttributeReadOnly);
    let no_bits = vec![
        aes.clone(),
        Attribute::CryptographicLength(0),
        usage.clone(),
    ];
    assert_eq!(refused(no_bits), ResultReason::InvalidAttributeValue);

    let request = CreateRequest {
        object_type: ObjectType::SecretData.into(),
        attributes: all(),
        protection_storage_masks: None,
    };
    let item = RequestBatchItem::new(Operation::Create, request.encode(version).unwrap());
    assert_eq!(
        lab.one("lab", version, item).unwrap_err(),
        ResultReason::InvalidObjectType
    );

    // What the backend does not make is its own answer, and a clear one.
    let odd = vec![aes, Attribute::CryptographicLength(200), usage];
    assert!(lab.one("lab", version, create_with(version, odd)).is_err());

    // Nothing was made, and each refusal has its line.
    assert!(lab.keys().is_empty() && lab.objects().is_empty());
    assert_eq!(open(&lab.phases()), 0);
    let refusals = lab
        .audit()
        .iter()
        .filter(|line| line.3.starts_with("failed: "))
        .count();
    assert_eq!(refusals, 7);
    lab.settled();
}

#[test]
fn a_response_that_would_not_fit_is_refused_before_anything_is_made() {
    let lab = Lab::new();
    let version = Version::V2_1;
    let mut request = RequestMessage::new(version, vec![create_item(version)]);
    request.header.maximum_response_size = Some(150);
    let response = lab.ask_as("lab", &request);
    assert_eq!(
        answer_of(&response, 0).unwrap_err(),
        ResultReason::ResponseTooLarge
    );
    assert!(lab.keys().is_empty() && lab.objects().is_empty() && lab.rows().is_empty());

    let id = lab.create().unwrap();
    let mut request = RequestMessage::new(version, vec![destroy_item(version, Some(&id))]);
    request.header.maximum_response_size = Some(150);
    let response = lab.ask_as("lab", &request);
    assert_eq!(
        answer_of(&response, 0).unwrap_err(),
        ResultReason::ResponseTooLarge
    );
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    lab.settled();
}

#[test]
fn what_the_door_answers_itself_and_does_not_fit_is_not_written_as_done() {
    let lab = Lab::new();
    let version = Version::V2_1;
    let request = QueryRequest {
        query_functions: vec![QueryFunction::QueryOperations.into()],
        ..QueryRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Query, request.encode(version).unwrap());
    let mut request = RequestMessage::new(version, vec![item]);
    request.header.maximum_response_size = Some(150);
    let response = lab.ask_as("lab", &request);
    assert_eq!(
        answer_of(&response, 0).unwrap_err(),
        ResultReason::ResponseTooLarge
    );
    let lines = lab.audit();
    let said: Vec<_> = lines.iter().map(|line| line.3.as_str()).collect();
    assert_eq!(said, ["failed: ResponseTooLarge"]);
    lab.settled();
}

// --- Create: each place it can be cut ------------------------------------------

/// The writes of a creation: the row and the line of the intention (1, 2)
/// and their commit (3); the object, the line of the result and the end of
/// the row (4, 5, 6) and their commit (7).
const INTENTION: std::ops::RangeInclusive<u64> = 1..=3;
const RESULT: std::ops::RangeInclusive<u64> = 4..=7;

#[test]
fn create_when_the_intention_is_not_saved_the_backend_is_not_called() {
    let lab = Lab::new();
    for write in INTENTION {
        lab.store.fail_at(write);
        assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
        assert!(lab.keys().is_empty() && lab.objects().is_empty() && lab.rows().is_empty());
    }
    lab.settled();
}

#[test]
fn create_when_the_commit_of_the_intention_is_cut_half_way() {
    let lab = Lab::new();
    // Saved, and the answer lost: the catalogue is read again, the row is
    // there, and the creation goes on.
    lab.store.lose_the_answer_at(3);
    let id = lab.create().unwrap();
    assert_eq!(lab.keys(), [Some(id)]);
    assert_eq!(lab.phases(), ["done"]);

    // Saved, and the catalogue gone: nobody knows. The backend is not
    // called, and the row that was left is ended by the task, which looks
    // for a key for as long as it is told before it says there is none.
    lab.store.lose_the_answer_at(3);
    lab.store.and_go_away();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    lab.store.away(false);
    assert_eq!(lab.keys().len(), 1);
    assert_eq!(lab.phases(), ["done", "open"]);
    lab.pass();
    assert_eq!(lab.phases(), ["done", "open"], "it keeps looking");
    lab.later(400);
    lab.core.pass();
    assert_eq!(lab.phases(), ["done", "failed"]);
    assert_eq!(lab.keys().len(), 1);
    lab.settled();
}

#[test]
fn create_when_the_backend_says_no_the_row_is_ended_at_once() {
    let lab = Lab::new();
    let refusals = [
        (
            ErrorKind::Unavailable,
            ResultReason::ProtectionStorageUnavailable,
        ),
        (ErrorKind::Denied, ResultReason::PermissionDenied),
        (ErrorKind::NoSpace, ResultReason::ServerLimitExceeded),
    ];
    for (kind, reason) in refusals {
        lab.cuts.next("create_key", Cut::Refused(kind));
        assert_eq!(lab.create().unwrap_err(), reason);
    }
    assert_eq!(lab.phases(), ["failed"; 3]);
    assert!(lab.keys().is_empty() && lab.objects().is_empty());
    let last = lab.audit().pop().unwrap();
    assert_eq!(last.3, "failed: ServerLimitExceeded");
    // The detail of the backend is in the journal, for the operator.
    assert!(lab.rows()[0].2.contains("refused on purpose"));
    lab.settled();
}

#[test]
fn create_when_the_object_is_not_saved_the_key_is_destroyed_at_once() {
    let lab = Lab::new();
    for write in RESULT {
        lab.store.fail_at(write);
        assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
        // Before any pass of the task.
        assert!(lab.keys().is_empty(), "write {write}");
        assert!(lab.objects().is_empty());
        assert_eq!(lab.phases().last().unwrap(), "undone");
    }
    let outcomes: Vec<_> = lab.audit().into_iter().map(|line| line.3).collect();
    assert_eq!(outcomes[..2], ["-", "failed: undone"]);
    lab.settled();
}

#[test]
fn create_when_the_object_is_not_saved_and_the_key_cannot_be_destroyed_the_task_does_it() {
    let mut lab = Lab::new();
    lab.store.fail_at(*RESULT.start());
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.keys().len(), 1);
    assert!(lab.objects().is_empty());
    assert_eq!(lab.phases(), ["open"]);

    // And the server falls before it can: the one that starts finds the
    // row, looks for the key by its label, and destroys it.
    lab.restart();
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["undone"]);
    lab.settled();
}

#[test]
fn create_when_the_commit_of_the_object_is_cut_half_way() {
    let lab = Lab::new();
    // Saved, and the answer lost: read again, it is there. Success.
    lab.store.lose_the_answer_at(*RESULT.end());
    let first = lab.create().unwrap();
    assert_eq!(lab.objects(), [(first.clone(), State::PreActive, true)]);

    // Saved, and the catalogue gone: nobody knows, so the key is not
    // touched. The client is told it failed, and the object is whole: a
    // success whose answer never arrived.
    lab.store.lose_the_answer_at(*RESULT.end());
    lab.store.and_go_away();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.keys().len(), 2);
    lab.store.away(false);
    assert_eq!(lab.objects().len(), 2);
    assert_eq!(lab.phases(), ["done", "done"]);

    // Not saved, and the catalogue gone: nobody knows either, the key is
    // not touched, and the task undoes the creation when it can.
    lab.store.fail_at(*RESULT.end());
    lab.store.and_go_away();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.keys().len(), 3);
    lab.store.away(false);
    assert_eq!(lab.phases(), ["done", "done", "open"]);
    lab.pass();
    assert_eq!(lab.phases(), ["done", "done", "undone"]);
    assert_eq!(lab.keys().len(), 2);
    lab.settled();
}

#[test]
fn create_when_the_catalogue_goes_while_the_key_is_undone() {
    let lab = Lab::new();
    // The object is not saved, the key is destroyed, and the end of the
    // row cannot be written: the task finds nothing to undo.
    lab.store.fail_at(*RESULT.start());
    lab.store.and_go_away();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    lab.store.away(false);
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["open"]);
    lab.settled();
    assert_eq!(lab.phases(), ["failed"]);
}

#[test]
fn create_when_nobody_knows_what_the_backend_did() {
    let lab = Lab::new();
    let unknown = ResultReason::ProtectionStorageUnavailable;

    // It made the key, and its answer was lost: found by its label, and
    // destroyed.
    lab.cuts.next("create_key", Cut::AnswerLost);
    assert_eq!(lab.create().unwrap_err(), unknown);
    assert_eq!(lab.keys().len(), 1);
    assert_eq!(lab.phases(), ["open"]);
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["undone"]);

    // The plugin fell half way.
    lab.cuts.next("create_key", Cut::Panic);
    assert_eq!(lab.create().unwrap_err(), unknown);
    // It made nothing. An empty answer proves nothing at once: the row
    // stays open while the task looks, and is ended when the time is up.
    lab.cuts.next("create_key", Cut::RequestLost);
    assert_eq!(lab.create().unwrap_err(), unknown);
    lab.pass();
    lab.pass();
    assert_eq!(lab.phases(), ["undone", "open", "open"]);
    lab.later(400);
    lab.core.pass();
    assert_eq!(lab.phases(), ["undone", "failed", "failed"]);
    assert!(lab.rows()[2].2.contains("no key with its label appeared"));

    let outcomes: Vec<_> = lab
        .audit()
        .into_iter()
        .map(|line| (line.0, line.3))
        .collect();
    let line = |client: &str, outcome: &str| (client.to_owned(), outcome.to_owned());
    assert_eq!(
        outcomes[..3],
        [
            line("lab", "-"),
            line("lab", "unknown: left to the journal"),
            line(
                "-",
                "failed: undone: the key the backend made was destroyed"
            ),
        ]
    );
    lab.settled();
}

#[test]
fn create_that_arrives_after_the_plugin_gave_up_is_found_later_and_undone() {
    let lab = Lab::new();
    lab.cuts
        .next("create_key", Cut::Late(Duration::from_millis(400)));
    let reason = lab.create().unwrap_err();
    assert_eq!(reason, ResultReason::ProtectionStorageUnavailable);
    // Looked for at once, there is no key. That is not the answer.
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["open"]);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(lab.keys().len(), 1);
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["undone"]);
    lab.settled();
}

#[test]
fn create_is_never_repeated_by_the_journal() {
    let lab = Lab::new();
    lab.cuts.next("create_key", Cut::RequestLost);
    lab.create().unwrap_err();
    // A creation by the journal would be cut here, and would take it.
    lab.cuts.next("create_key", Cut::Panic);
    lab.settled();
    assert!(lab.keys().is_empty());
    lab.create().unwrap_err();
    lab.settled();
}

#[test]
fn create_with_a_label_the_backend_already_has_is_not_a_clear_no() {
    let lab = Lab::new();
    lab.cuts
        .next("create_key", Cut::Refused(ErrorKind::AlreadyExists));
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.phases(), ["open"]);
    lab.settled();
}

#[test]
fn the_task_destroys_no_key_that_a_request_of_another_node_saves_meanwhile() {
    let lab = Lab::new();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    let id = lab.keys()[0].clone().unwrap();

    // The task finds the key, and the backend takes its time to say so.
    lab.cuts
        .next("find_key", Cut::Slow(Duration::from_millis(500)));
    lab.later(120);
    std::thread::scope(|scope| {
        scope.spawn(|| lab.core.pass());
        std::thread::sleep(Duration::from_millis(200));
        // Meanwhile the request that opened the row, alive in another node
        // of the server and answered at last, saves its object.
        let object = Object {
            id: ObjectId(id.clone()),
            object_type: ObjectType::SymmetricKey.into(),
            state: State::PreActive.into(),
            owner: "lab".to_owned(),
            key: Some(KeyRef(vec![1])),
            class: Some(KeyClass::Symmetric),
            format: None,
            public: None,
            label: None,
            attributes: Vec::new(),
        };
        let mut transaction = lab.store.begin().unwrap();
        let row = transaction.journal_open_on("default", &object.id).unwrap();
        transaction.insert_object("default", &object).unwrap();
        transaction
            .journal_close("default", row.unwrap().id, JournalEnd::Done, None)
            .unwrap();
        transaction.commit().unwrap();
    });
    // The key the catalogue has come to know is still there.
    assert_eq!(lab.keys(), [Some(id.clone())]);
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    lab.settled();
}

/// Waits until the backend has the key a request makes and, if it is to be
/// Active, the row says that its activation was sent.
fn until_the_last_call(lab: &Lab, active: bool) {
    let start = Instant::now();
    while lab.keys().is_empty() || active && !lab.rows()[0].2.contains("activation sent") {
        assert!(start.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Two nodes of the server on one catalogue and one backend. The backend
/// makes the key and is slow to say so, and meanwhile the row comes due: the
/// task of the other node is told how to go, and has its pass.
fn taken_by_another_node(
    lab: &Lab,
    active: bool,
    told: impl FnOnce(&FailingStore, &Cuts),
) -> Answer<String> {
    let (store, cuts, other, _desk) = started(&lab.catalogue, lab.truth.clone(), &lab.settings);
    told(&store, &cuts);
    // The call that comes before the object is saved.
    let last = if active { "set_state" } else { "create_key" };
    lab.cuts.next(last, Cut::Slow(Duration::from_millis(2000)));
    let dates = active.then_some(Attribute::ActivationDate(5));
    std::thread::scope(|scope| {
        let create = scope.spawn(|| lab.create_with(Version::V2_1, dates.into_iter().collect()));
        until_the_last_call(lab, active);
        lab.later(120);
        other.pass();
        assert!(
            !create.is_finished(),
            "the task was too late to try anything"
        );
        create.join().unwrap()
    })
}

#[test]
fn a_request_does_not_save_what_a_task_of_another_node_undid() {
    for active in [false, true] {
        let lab = Lab::new();
        let refused = taken_by_another_node(&lab, active, |_, _| ());
        assert_eq!(refused, Err(ResultReason::GeneralFailure));
        assert!(lab.objects().is_empty() && lab.keys().is_empty());
        assert_eq!(lab.phases(), ["undone"]);
        lab.settled();
    }
}

/// The node that took the row does not end: it falls before it destroys, or
/// the backend does not destroy. The request saves nothing all the same, and
/// leaves the row to the next pass of whoever has one.
#[test]
fn a_row_a_task_took_and_did_not_end_is_ended_by_a_later_pass() {
    for active in [false, true] {
        for falls in [false, true] {
            let lab = Lab::new();
            let refused = taken_by_another_node(&lab, active, |store, cuts| {
                cuts.next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
                if falls {
                    // The commit of the look at what is due, the row it takes and
                    // its commit, that of the look at the object, and then what
                    // it writes in the row and its commit. Nothing it writes
                    // afterwards is saved.
                    store.fail_at(7);
                    store.and_go_away();
                }
            });
            assert_eq!(refused, Err(ResultReason::GeneralFailure));
            assert!(lab.objects().is_empty());
            assert_eq!((lab.keys().len(), lab.phases()), (1, vec!["open".into()]));
            assert_eq!(lab.rows()[0].2 == "undoing", falls);
            lab.pass();
            assert!(lab.keys().is_empty());
            assert_eq!(lab.phases(), ["undone"]);
            lab.settled();
        }
    }
}

/// The task of another node looked for the key, found it, and is slow. The
/// request saves its object first, and the task destroys nothing.
#[test]
fn a_task_of_another_node_does_not_undo_what_the_request_saved_first() {
    for active in [false, true] {
        let lab = Lab::new();
        let id = std::thread::scope(|scope| {
            let (_store, cuts, other, _desk) =
                started(&lab.catalogue, lab.truth.clone(), &lab.settings);
            let slow = |milliseconds| Cut::Slow(Duration::from_millis(milliseconds));
            cuts.next("find_key", slow(1200));
            lab.cuts
                .next(if active { "set_state" } else { "create_key" }, slow(600));
            let dates = active.then_some(Attribute::ActivationDate(5));
            let lab = &lab;
            let create =
                scope.spawn(move || lab.create_with(Version::V2_1, dates.into_iter().collect()));
            until_the_last_call(lab, active);
            lab.later(120);
            other.pass();
            create.join().unwrap().unwrap()
        });
        assert_eq!(lab.keys(), [Some(id.clone())]);
        assert!(lab.objects()[0].2);
        assert_eq!(lab.phases(), ["done"]);
        lab.settled();
    }
}

/// And the task says that it takes the row before it destroys anything,
/// not when it has.
#[test]
fn the_task_takes_the_row_before_it_destroys() {
    let lab = Lab::new();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    let slow = Cut::Slow(Duration::from_millis(500));
    lab.cuts.next("destroy_key", slow);
    lab.later(120);
    std::thread::scope(|scope| {
        scope.spawn(|| lab.core.pass());
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(lab.rows()[0].2, "undoing");
    });
    assert_eq!(lab.phases(), ["undone"]);
    lab.settled();
}

/// What the core relies on to know what became of a commit that was cut
/// half way: a write on a row of the journal is answered only when every
/// transaction in flight that wrote that row is over. Reading would answer
/// at once, and too early.
#[test]
fn a_write_on_a_row_of_the_journal_waits_for_the_transaction_that_has_it() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("fake").unwrap();
    let (hour, wait) = (Duration::from_secs(3600), Duration::from_millis(400));
    // The second transaction asks, and says what it was answered and when.
    let second = |ask: &(dyn Fn(&mut dyn Transaction) -> bool + Sync), first: &mut dyn FnMut()| {
        std::thread::scope(|scope| {
            let asking = scope.spawn(|| {
                let asked = Instant::now();
                let answer = ask(&mut *store.begin().unwrap());
                (answer, asked.elapsed())
            });
            std::thread::sleep(wait);
            first();
            let (answer, waited) = asking.join().unwrap();
            assert!(waited >= wait - Duration::from_millis(50), "{waited:?}");
            answer
        })
    };

    for saved in [false, true] {
        // A row that is being opened: the intention of an operation.
        let object = ObjectId(format!("object-{saved}"));
        let mut first = Some(store.begin().unwrap());
        let opening = first.as_mut().unwrap();
        let row = opening
            .journal_open("default", &object, None, JournalKind::Create, hour)
            .unwrap();
        let opened = second(
            &|second| {
                let kind = JournalKind::Create;
                second
                    .journal_open("default", &object, None, kind, hour)
                    .is_ok()
            },
            &mut || match first.take() {
                Some(first) if saved => first.commit().unwrap(),
                _ => {}
            },
        );
        assert_eq!(
            opened, !saved,
            "a second row opens only if the first was not saved"
        );
        if !saved {
            continue;
        }

        // A row that is being ended: the result of an operation.
        for saved in [false, true] {
            let mut first = Some(store.begin().unwrap());
            let ending = first.as_mut().unwrap();
            ending
                .journal_close("default", row, JournalEnd::Done, None)
                .unwrap();
            let still_open = second(
                &|second| {
                    second
                        .journal_retry("default", row, "waiting", hour)
                        .is_ok()
                },
                &mut || match first.take() {
                    Some(first) if saved => first.commit().unwrap(),
                    _ => {}
                },
            );
            assert_eq!(
                still_open, !saved,
                "the row is open only if its end was not saved"
            );
        }
    }
}

/// PostgreSQL through a relay that cuts the connection of the commit number
/// `cut` once the commit is on its way: its answer never arrives. Gives its
/// port.
fn cutting_the_commit(to: (String, u16), cut: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let commits = Arc::new(AtomicUsize::new(0));
    // It ends with the tests.
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let (mut client, mut server) = (client.unwrap(), TcpStream::connect(&to).unwrap());
            let mut answers = (server.try_clone().unwrap(), client.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut answers.0, &mut answers.1));
            let commits = Arc::clone(&commits);
            std::thread::spawn(move || {
                let mut bytes = [0; 65536];
                while let Ok(read @ 1..) = client.read(&mut bytes) {
                    server.write_all(&bytes[..read]).unwrap();
                    // Whole: a transaction may begin as `READ COMMITTED`.
                    if bytes[..read].windows(7).any(|word| word == b"COMMIT\0")
                        && commits.fetch_add(1, Ordering::SeqCst) + 1 == cut
                    {
                        break;
                    }
                }
                client.shutdown(Shutdown::Both).ok();
            });
        }
    });
    port
}

/// A lab whose catalogue is still at the commit of an object when the
/// connection is lost, and saves it when this function of SQL returns.
fn landing_late(statement_timeout: Duration, until: &str) -> Lab {
    let mut lab = Lab::new();
    let slow = format!(
        "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql \
         AS $$ BEGIN PERFORM {until}; RETURN NULL; END $$; \
         CREATE CONSTRAINT TRIGGER slow AFTER INSERT ON objects \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow()"
    );
    lab.catalogue.client().batch_execute(&slow).unwrap();
    // The server commits its look at whether the catalogue was restored, that
    // at the tenants, that at the defaults of the only one, those at the tenants and at
    // the three kinds of object that may lack the hash of their key, the intention, and
    // then the object.
    let mut config = lab.catalogue.config().clone();
    config.statement_timeout = statement_timeout;
    config.port = cutting_the_commit((config.host.clone(), config.port), 9);
    let catalogue = PgStore::open(&config, "fake").unwrap();
    let (store, cuts, core, desk) = started_on(catalogue, lab.truth.clone(), &lab.settings);
    (lab.store, lab.cuts, lab.core, lab.desk) = (store, cuts, core, desk);
    lab
}

/// To read at once would say "not saved", and destroy the key of an object
/// that then exists.
#[test]
fn a_commit_that_lands_late_is_waited_for() {
    let lab = landing_late(Duration::from_secs(30), "pg_sleep(1)");
    let asked = Instant::now();
    let key = lab.create().unwrap();
    assert!(asked.elapsed() >= Duration::from_secs(1), "it was cut");
    assert_eq!(lab.objects(), [(key, State::PreActive, true)]);
    assert_eq!(lab.phases(), ["done"]);
    lab.settled();
}

/// The wait has an end, and then nobody knows: the client is not told that
/// it was saved, and the key is not touched.
#[test]
fn a_commit_that_lands_after_the_wait_is_not_known() {
    // The test holds the commit, however slow the machine is. The second that
    // each statement has is a guess: with 100 ms this failed once on a loaded
    // machine, and nobody could look at that failure.
    let lock = "pg_advisory_lock(hashtext(current_schema()))";
    let lab = landing_late(Duration::from_secs(1), lock);
    let mut holder = lab.catalogue.client();
    holder.batch_execute(&format!("SELECT {lock}")).unwrap();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert!(lab.objects().is_empty(), "it has not landed yet");
    assert_eq!(lab.keys().len(), 1);
    drop(holder);
    let start = Instant::now();
    while lab.objects().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(30), "it never landed");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(lab.phases(), ["done"]);
    lab.settled();
}

// --- Create: the three kinds of plugin -----------------------------------------

#[test]
fn a_backend_that_keeps_its_keys_in_the_reference_leaves_nothing_to_undo() {
    let lab = Lab::declaring(|capabilities| capabilities.storage = Storage::InReference);
    lab.cuts.next("create_key", Cut::RequestLost);
    lab.create().unwrap_err();
    // The backend is not asked: a look for the key would be cut here.
    lab.cuts.next("find_key", Cut::Panic);
    lab.pass();
    let rows = lab.rows();
    assert_eq!(rows[0].1, "failed");
    assert!(rows[0].2.contains("nothing to undo"), "{rows:?}");
}

/// A backend that keeps its keys and cannot find one by its label.
fn without_labels() -> Lab {
    Lab::declaring(|capabilities| {
        capabilities.labels = false;
        capabilities
            .supports
            .retain(|support| support.call != Call::FindKey);
    })
}

#[test]
fn a_backend_without_labels_undoes_with_the_reference_in_hand() {
    let lab = without_labels();
    for write in RESULT {
        lab.store.fail_at(write);
        lab.create().unwrap_err();
        assert!(lab.keys().is_empty(), "write {write}");
    }
    assert_eq!(lab.phases(), ["undone"; 4]);
    let id = lab.create().unwrap();
    lab.destroy(&id).unwrap();
    assert!(lab.keys().is_empty());
}

#[test]
fn a_backend_without_labels_may_keep_an_orphan_and_the_journal_says_so() {
    let lab = without_labels();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    lab.pass();
    // The one case this server cannot repair: the key is there, nothing
    // can find it, and the row says it for whoever reads the report.
    assert_eq!(lab.keys(), [None]);
    assert!(lab.objects().is_empty());
    let rows = lab.rows();
    assert_eq!(rows[0].1, "failed");
    assert!(rows[0].2.starts_with("ORPHAN POSSIBLE"), "{rows:?}");
}

// --- Destroy: each place it can be cut -----------------------------------------

/// The writes of a destruction: those of a creation, after the end of the
/// reading that says whether the object has a key in the backend (1), and with
/// what is told to who listens before the last commit.
const LOOKED: std::ops::RangeInclusive<u64> = 1..=4;
const DESTROYED: std::ops::RangeInclusive<u64> = 5..=9;

#[test]
fn destroy_when_the_intention_is_not_saved_nothing_changes() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    for write in LOOKED {
        lab.store.fail_at(write);
        assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
        assert_eq!(lab.objects(), [(id.clone(), State::PreActive, true)]);
        assert_eq!(lab.keys(), [Some(id.clone())]);
        assert_eq!(lab.phases(), ["done"]);
    }
    lab.store.fail_at(0);
    lab.destroy(&id).unwrap();
    lab.settled();
}

#[test]
fn destroy_when_the_commit_of_the_intention_is_cut_half_way_is_finished() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.store.lose_the_answer_at(*LOOKED.end());
    lab.store.and_go_away();
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
    lab.store.away(false);
    // The row was saved: the client asked, and the key ends up destroyed.
    assert_eq!(lab.phases(), ["done", "open"]);
    lab.pass();
    assert_eq!(lab.objects(), [(id, State::Destroyed, false)]);
    assert!(lab.keys().is_empty());
    lab.settled();
}

#[test]
fn destroy_when_the_backend_says_no_nothing_is_left_to_do() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.phases(), ["done", "failed"]);
    assert_eq!(lab.objects(), [(id.clone(), State::PreActive, true)]);
    // Not queued: it is the client that asks again.
    lab.settled();
    assert_eq!(lab.keys(), [Some(id.clone())]);
    lab.destroy(&id).unwrap();
    lab.settled();
}

#[test]
fn destroy_when_the_catalogue_does_not_save_it_is_finished_by_the_task() {
    let lab = Lab::new();
    for write in DESTROYED {
        let id = lab.create().unwrap();
        lab.store.fail_at(write);
        assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
        // The backend has no key, and the catalogue says it has.
        assert!(lab.keys().is_empty(), "write {write}");
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id.clone(), State::PreActive, true)
        );
        // Repeating the destruction is not an error.
        lab.pass();
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id.clone(), State::Destroyed, false)
        );
        assert_eq!(lab.phases().last().unwrap(), "done");
        assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::ObjectDestroyed);
    }
    let last = lab.audit().into_iter().rfind(|line| line.0 == "-").unwrap();
    assert_eq!(last.1, "journal: Destroy");
    assert_eq!(last.3, "success: finished by the journal");
    lab.settled();
}

#[test]
fn destroy_when_the_commit_is_cut_half_way() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.store.lose_the_answer_at(*DESTROYED.end());
    lab.destroy(&id).unwrap();
    assert_eq!(lab.objects(), [(id, State::Destroyed, false)]);

    let id = lab.create().unwrap();
    lab.store.lose_the_answer_at(*DESTROYED.end());
    lab.store.and_go_away();
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
    lab.store.away(false);
    assert_eq!(lab.objects()[1], (id, State::Destroyed, false));
    lab.settled();
}

#[test]
fn destroy_when_nobody_knows_what_the_backend_did_is_finished() {
    let lab = Lab::new();
    for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic] {
        let id = lab.create().unwrap();
        lab.cuts.next("destroy_key", cut);
        assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id.clone(), State::PreActive, true)
        );
        assert_eq!(lab.phases().last().unwrap(), "open");
        // The client was told it failed. It asked to destroy, and the key
        // ends up destroyed.
        lab.pass();
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id, State::Destroyed, false)
        );
        assert!(lab.keys().is_empty());
    }
    lab.settled();
}

/// What the audit trail says of it: the date the fake backend gives.
const ERASED: &str = ": the backend erases the key on Jan  1 00:00:00 2100 GMT";

#[test]
fn a_backend_that_erases_later_has_a_key_destroyed_only_if_it_is_allowed() {
    for version in Version::ALL {
        let lab = Lab::destroying_later(false);
        let id = lab.create_as("lab", version).unwrap();
        let asked = lab.one("lab", version, destroy_item(version, Some(&id)));
        assert_eq!(asked.unwrap_err(), ResultReason::OperationNotSupported);
        assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
        assert_eq!(lab.keys().len(), 1);

        let lab = Lab::destroying_later(true);
        let compromised = |id: &str| {
            let reason = RevocationReasonCode::KeyCompromise;
            lab.revoke(version, id, Some(reason), None).unwrap();
        };
        type Before<'a> = &'a dyn Fn(&str);
        let states: [(Before<'_>, State); 2] = [
            (&|_| (), State::Destroyed),
            (&compromised, State::DestroyedCompromised),
        ];
        for (before, after) in states {
            let id = lab.create_as("lab", version).unwrap();
            before(&id);
            let item = destroy_item(version, Some(&id));
            assert!(lab.one("lab", version, item).is_ok());
            // The catalogue has nothing left to use the key with.
            assert_eq!(lab.objects().last().unwrap(), &(id.clone(), after, false));
            assert!(lab.keys().is_empty());
            let line = lab.audit().pop().unwrap();
            assert_eq!((&*line.1, line.3), ("Destroy", format!("success{ERASED}")));
            let again = lab.one("lab", version, destroy_item(version, Some(&id)));
            assert_eq!(again.unwrap_err(), ResultReason::ObjectDestroyed);
        }
        lab.settled();
    }
}

#[test]
fn a_destruction_for_later_cut_at_each_step_is_finished_or_was_not_begun() {
    let lab = Lab::destroying_later(true);
    let finished = |id: &str, why: &str| {
        lab.store.fail_at(0);
        lab.pass();
        let (_, state, has_key) = lab.objects().pop().unwrap();
        let kept = lab.keys().contains(&Some(id.to_owned()));
        assert_eq!(has_key, kept, "{why}");
        assert_eq!(state == State::Destroyed, !kept, "{why}");
        if kept {
            lab.destroy(id).unwrap();
        }
        assert!(lab.keys().is_empty(), "{why}");
        lab.settled();
    };
    for write in *LOOKED.start()..=*DESTROYED.end() {
        let id = lab.create().unwrap();
        lab.store.fail_at(write);
        assert!(lab.destroy(&id).is_err(), "write {write}");
        finished(&id, &format!("write {write} not saved"));
        let id = lab.create().unwrap();
        lab.store.lose_the_answer_at(write);
        let _ = lab.destroy(&id);
        finished(&id, &format!("write {write} not heard"));
    }
    for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic] {
        let (id, why) = (lab.create().unwrap(), format!("{cut:?}"));
        lab.cuts.next("destroy_key", cut);
        assert!(lab.destroy(&id).is_err());
        finished(&id, &why);
    }
    // The task has the date too, when it is the one that destroys.
    let id = lab.create().unwrap();
    lab.cuts.next("destroy_key", Cut::RequestLost);
    assert!(lab.destroy(&id).is_err());
    lab.pass();
    let line = lab.audit().pop().unwrap();
    assert_eq!(line.3, format!("success: finished by the journal{ERASED}"));
}

#[test]
fn destroy_that_the_backend_refuses_for_good_is_ended_by_the_task() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("destroy_key", Cut::RequestLost);
    lab.destroy(&id).unwrap_err();
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
    lab.pass();
    assert_eq!(
        lab.phases(),
        ["done", "open"],
        "it may be another answer later"
    );
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Denied));
    lab.pass();
    assert_eq!(lab.phases(), ["done", "failed"]);
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    lab.settled();
}

/// What the task writes of it is its own words: those of the backend are in
/// the journal, and not in the audit trail.
#[test]
fn what_a_backend_says_is_not_in_the_audit_trail() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("destroy_key", Cut::RequestLost);
    lab.destroy(&id).unwrap_err();
    let refused = Cut::Refused(ErrorKind::Denied);
    lab.cuts.next("destroy_key", refused);
    lab.pass();
    let note = lab.rows().pop().unwrap().2;
    assert!(note.contains("refused on purpose"), "{note}");
    let line = lab.audit().pop().unwrap();
    assert_eq!(line.1, "journal: Destroy");
    assert_eq!(line.3, "failed: the backend refuses it");
    lab.settled();
}

#[test]
fn a_refusal_the_catalogue_does_not_save_is_not_what_the_client_is_told() {
    let lab = Lab::new();
    // The end of the row, its line, and their commit.
    for write in 5..=7 {
        let id = lab.create().unwrap();
        let refused = Cut::Refused(ErrorKind::Denied);
        lab.cuts.next("destroy_key", refused);
        lab.store.fail_at(write);
        // The row is open, and the task destroys the key: "nothing was
        // done" would not be true for long.
        let told = lab.destroy(&id).unwrap_err();
        assert_eq!(told, ResultReason::GeneralFailure, "write {write}");
        lab.store.fail_at(0);
        assert_eq!(lab.phases().last().unwrap(), "open");
        lab.pass();
        let object = lab.objects().pop().unwrap();
        assert_eq!(object, (id, State::Destroyed, false));
    }
    lab.settled();
}

/// The request of one node is slow, and the task of another repeats its
/// destruction, which the backend does. The request is told no, and does not
/// end the row as something that was not done.
#[test]
fn a_request_that_is_refused_does_not_end_what_the_task_of_another_node_does() {
    let lab = Lab::new();
    let (_store, cuts, other, _desk) = started(&lab.catalogue, lab.truth.clone(), &lab.settings);
    let id = lab.create().unwrap();
    let (request, task) = (Stop::default(), Stop::default());
    lab.cuts.next("destroy_key", Cut::Stopped(request.clone()));
    let refused = Cut::Refused(ErrorKind::Unavailable);
    lab.cuts.next("destroy_key", refused);
    cuts.next("destroy_key", Cut::Stopped(task.clone()));
    let told = std::thread::scope(|scope| {
        let destroy = scope.spawn(|| lab.destroy(&id));
        request.wait();
        lab.later(120);
        scope.spawn(|| other.pass());
        // The key is gone, and the catalogue does not know it yet.
        task.wait();
        request.go();
        let told = destroy.join().unwrap();
        task.go();
        told
    });
    assert_eq!(told, Err(ResultReason::GeneralFailure));
    assert_eq!(lab.objects(), [(id, State::Destroyed, false)]);
    assert_eq!(lab.phases(), ["done", "done"]);
    lab.settled();
}

/// The tasks of two nodes at one row, because one was too slow: it destroys
/// the key, and the other is refused and ends the row first.
#[test]
fn a_key_that_was_destroyed_is_said_to_be_although_another_node_ended_the_row() {
    let lab = Lab::new();
    let (_store, cuts, other, _desk) = started(&lab.catalogue, lab.truth.clone(), &lab.settings);
    let id = lab.create().unwrap();
    lab.cuts.next("destroy_key", Cut::RequestLost);
    lab.destroy(&id).unwrap_err();
    let task = Stop::default();
    lab.cuts.next("destroy_key", Cut::Stopped(task.clone()));
    let refused = Cut::Refused(ErrorKind::Denied);
    cuts.next("destroy_key", refused);
    lab.later(120);
    std::thread::scope(|scope| {
        scope.spawn(|| lab.core.pass());
        task.wait();
        lab.later(120);
        other.pass();
        let ended = lab.phases();
        task.go();
        assert_eq!(ended, ["done", "failed"]);
    });
    assert_eq!(lab.objects(), [(id, State::Destroyed, false)]);
    lab.settled();
}

/// The task settles what a request waits for: the request does not keep
/// the object for itself while it waits.
#[test]
fn a_request_that_waits_lets_the_task_settle_what_it_waits_for() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("destroy_key", Cut::AnswerLost);
    lab.destroy(&id).unwrap_err();
    let told = std::thread::scope(|scope| {
        let again = scope.spawn(|| lab.destroy(&id));
        while !again.is_finished() {
            lab.pass();
        }
        again.join().unwrap()
    });
    // Whatever the pass found first: the object is destroyed, and nobody
    // waited until the end of the time.
    assert_eq!(told, Err(ResultReason::ObjectDestroyed));
    lab.settled();
}

// --- Destroy: what the client may do ---------------------------------------------

#[test]
fn destroy_is_for_an_object_that_is_not_in_use() {
    let lab = Lab::new();
    let set = |id: &str, state: State| {
        let sql = format!(
            "UPDATE objects SET state = {} WHERE id = '{id}'",
            state.value()
        );
        lab.catalogue.client().batch_execute(&sql).unwrap();
    };
    let id = lab.create().unwrap();
    set(&id, State::Active);
    assert_eq!(
        lab.destroy(&id).unwrap_err(),
        ResultReason::WrongKeyLifecycleState
    );
    assert_eq!(lab.keys(), [Some(id.clone())]);
    set(&id, State::Deactivated);
    lab.destroy(&id).unwrap();
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::ObjectDestroyed);

    let id = lab.create().unwrap();
    set(&id, State::Compromised);
    lab.destroy(&id).unwrap();
    assert_eq!(lab.objects()[1], (id, State::DestroyedCompromised, false));
    assert!(
        lab.audit()
            .iter()
            .any(|line| line.3 == "failed: WrongKeyLifecycleState")
    );
    lab.settled();
}

#[test]
fn an_object_of_another_client_is_an_object_that_is_not_there() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    let of_another = lab.destroy_as("other", &id).unwrap_err();
    let of_nobody = lab
        .destroy("11111111-2222-4333-8444-555555555555")
        .unwrap_err();
    assert_eq!(of_another, ResultReason::ObjectNotFound);
    assert_eq!(of_another, of_nobody);
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    assert_eq!(lab.phases(), ["done"]);
    let refused: Vec<_> = lab
        .audit()
        .into_iter()
        .filter(|line| line.3 != "success")
        .collect();
    assert_eq!(refused.last().unwrap().3, "failed: ObjectNotFound");
    lab.settled();
}

#[test]
fn an_object_with_an_operation_open_makes_the_others_wait_and_then_fail() {
    let settings = Settings {
        call_timeout: Duration::from_millis(400),
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings);
    let id = lab.create().unwrap();
    let object = ObjectId(id.clone());

    // Another node of the server has it.
    let mut transaction = lab.store.begin().unwrap();
    let hour = Duration::from_secs(3600);
    let row = transaction
        .journal_open("default", &object, None, JournalKind::Destroy, hour)
        .unwrap();
    transaction.commit().unwrap();

    let asked = Instant::now();
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
    assert!(asked.elapsed() >= Duration::from_millis(400));
    let line = lab.audit().pop().unwrap();
    assert_eq!((line.1.as_str(), line.2), ("Destroy", true));
    assert_eq!(line.3, "failed: GeneralFailure");
    assert_eq!(lab.keys(), [Some(id.clone())]);

    // It ends while the request waits: the request goes on.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(100));
            let mut transaction = lab.store.begin().unwrap();
            let failed = JournalEnd::Failed;
            transaction
                .journal_close("default", row, failed, None)
                .unwrap();
            transaction.commit().unwrap();
        });
        lab.destroy(&id).unwrap();
    });
    lab.settled();
}

#[test]
fn a_catalogue_slower_than_a_call_may_take_refuses_an_active_key_and_leaves_nothing() {
    let mut lab = Lab::keeping();
    let slow = "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS \
                $$ BEGIN PERFORM pg_sleep(0.3); RETURN NULL; END $$; \
                CREATE TRIGGER slow AFTER UPDATE ON journal \
                FOR EACH STATEMENT EXECUTE FUNCTION slow()";
    let run = |lab: &Lab, sql: &str| lab.catalogue.look(|client| client.batch_execute(sql));
    run(&lab, slow).unwrap();

    // The lab of the fuzzer `request` is made all the same.
    lab::asks::slots_then(&mut lab, Duration::from_millis(200));

    // The key is made, the row says so, and no time is left to activate it.
    let active = || vec![Attribute::ActivationDate(lab::makings::COME)];
    let (keys, objects) = (lab.keys(), lab.objects());
    let refused = lab::makings::pair_with(&lab, active(), active()).unwrap_err();
    assert_eq!(refused, ResultReason::PrivateProtectionStorageUnavailable);
    assert_eq!((lab.keys(), lab.objects()), (keys, objects));
    lab.settled();

    // Nothing of it stays: the next one is made.
    run(&lab, "DROP TRIGGER slow ON journal").unwrap();
    lab::makings::pair_with(&lab, active(), active()).unwrap();
    lab.settled();
}

// --- The backend, and the audit trail ----------------------------------------------

#[test]
fn a_backend_that_is_down_is_not_called_until_the_journal_has_had_its_pass() {
    let lab = Lab::new();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();

    lab.cuts.next("health", Cut::RequestLost);
    lab.later(120);
    lab.core.pass();
    assert!(!lab.core.gate().is_open());
    // Nothing is settled against a backend that says it is down.
    assert_eq!(lab.phases(), ["open"]);
    let reason = lab.create().unwrap_err();
    assert_eq!(reason, ResultReason::ProtectionStorageUnavailable);
    assert_eq!(lab.phases(), ["open", "failed"]);
    assert_eq!(lab.keys().len(), 1, "it was not called");

    // It is back: what it left is settled, and then it is used again.
    lab.core.pass();
    assert!(lab.core.gate().is_open());
    assert_eq!(lab.phases(), ["undone", "failed"]);
    lab.create().unwrap();
    lab.settled();
}

#[test]
fn a_backend_that_was_down_waits_for_the_whole_journal() {
    let lab = Lab::new();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    // More rows than one pass takes: destructions of what has no key.
    lab.catalogue
        .client()
        .batch_execute(
            "INSERT INTO journal (tenant, object_id, kind, due_at) \
             SELECT 'default', 'many-' || n, 'destroy', now() - interval '1 hour' \
             FROM generate_series(1, 150) AS n",
        )
        .unwrap();
    lab.cuts.next("health", Cut::RequestLost);
    lab.core.pass();
    let open = || lab.phases().iter().filter(|phase| *phase == "open").count();
    assert_eq!((open(), lab.core.gate().is_open()), (151, false));

    // The journal cannot be read: nobody knows what is open.
    lab.store.away(true);
    lab.core.pass();
    assert!(!lab.core.gate().is_open());
    lab.store.away(false);
    lab.core.pass();
    assert_eq!((open(), lab.core.gate().is_open()), (51, false));
    lab.core.pass();
    assert_eq!((open(), lab.core.gate().is_open()), (0, true));
    lab.settled();
}

/// The catalogue says what is due, and fails when a row is settled: at each
/// write of the settlement, the first being the end of reading what is due.
#[test]
fn a_backend_that_was_down_waits_for_a_row_the_catalogue_did_not_let_settle() {
    for write in 2..=6 {
        let lab = Lab::new();
        lab.cuts.next("create_key", Cut::AnswerLost);
        lab.create().unwrap_err();
        lab.cuts.next("health", Cut::RequestLost);
        lab.core.pass();
        lab.store.fail_at(write);
        lab.core.pass();
        assert_eq!(lab.phases(), ["open"], "write {write}");
        assert!(!lab.core.gate().is_open(), "write {write}");
        lab.core.pass();
        assert!(lab.core.gate().is_open(), "write {write}");
        lab.settled();
    }
}

/// A client that asks again for an object whose row is open has the object
/// for an instant each time. That does not let requests in before the row
/// is looked at, nor keep them out for ever.
#[test]
fn a_backend_that_was_down_waits_for_a_row_whose_object_is_taken_but_not_for_ever() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("destroy_key", Cut::AnswerLost);
    lab.destroy(&id).unwrap_err();
    lab.cuts.next("health", Cut::RequestLost);
    lab.core.pass();
    lab.core.gate().ask_health(Duration::from_secs(5));
    let taken = lab.core.take(&ObjectId(id));
    assert!(!lab.core.settle());
    assert!(!lab.core.settle());
    assert!(lab.core.settle());
    drop(taken);
    lab.settled();
}

/// A server that is told to stop begins no other row and waits for no
/// request: the next run takes what is left.
#[test]
fn the_task_ends_soon_after_the_server_is_told_to_stop() {
    let lab = Lab::new();
    let runs_for = |time: Duration| {
        let stop = AtomicBool::new(false);
        let start = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| lab.core.run(&stop));
            std::thread::sleep(time);
            stop.store(true, Ordering::SeqCst);
        });
        start.elapsed()
    };
    let ids = [(); 3].map(|()| lab.create().unwrap());
    for id in &ids {
        lab.cuts.next("destroy_key", Cut::AnswerLost);
        lab.destroy(id).unwrap_err();
    }
    lab.later(120);
    let slow = Cut::Slow(Duration::from_millis(800));
    lab.cuts.next("destroy_key", slow);
    runs_for(Duration::from_millis(300));
    let open = |lab: &Lab| lab.phases().iter().filter(|phase| *phase == "open").count();
    assert_eq!(open(&lab), 2);

    // The backend fell, and a request never ends.
    lab.cuts.next("health", Cut::RequestLost);
    lab.core.gate().ask_health(Duration::from_secs(5));
    let taken = lab.core.take(&ObjectId(ids[0].clone()));
    assert!(runs_for(Duration::from_millis(300)) < Duration::from_secs(5));
    drop(taken);
    lab.settled();
}

/// The row of a request that is still at it is not the task's to see.
#[test]
fn a_backend_that_was_down_waits_for_the_requests_that_were_under_way() {
    let lab = Lab::new();
    lab.cuts
        .next("create_key", Cut::Slow(Duration::from_millis(400)));
    std::thread::scope(|scope| {
        let slow = scope.spawn(|| (lab.create(), Instant::now()));
        while lab.phases().is_empty() {
            std::thread::yield_now();
        }
        lab.cuts.next("health", Cut::RequestLost);
        lab.core.pass();
        assert!(!lab.core.gate().is_open());
        lab.core.pass();
        let opened = Instant::now();
        assert!(lab.core.gate().is_open());
        let (created, ended) = slow.join().unwrap();
        created.unwrap();
        assert!(opened >= ended - Duration::from_millis(20));
    });
    lab.settled();
}

#[test]
fn what_the_door_answers_itself_has_its_line_too() {
    let lab = Lab::new();
    let version = Version::V2_1;
    let query = || {
        let request = QueryRequest {
            query_functions: vec![QueryFunction::QueryOperations.into()],
            ..QueryRequest::default()
        };
        RequestBatchItem::new(Operation::Query, request.encode(version).unwrap())
    };
    lab.one("reader", version, query()).unwrap();
    let denied = lab
        .one("reader", version, create_item(version))
        .unwrap_err();
    assert_eq!(denied, ResultReason::PermissionDenied);
    let line = |operation: &str, outcome: &str| {
        (
            "reader".to_owned(),
            operation.to_owned(),
            false,
            outcome.to_owned(),
        )
    };
    assert_eq!(
        lab.audit(),
        [
            line("Query", "success"),
            line("Create", "failed: PermissionDenied"),
        ]
    );

    // What cannot be audited is refused.
    lab.store.away(true);
    let unaudited = lab.one("reader", version, query()).unwrap_err();
    assert_eq!(unaudited, ResultReason::GeneralFailure);
    lab.store.away(false);
    assert_eq!(lab.audit().len(), 2);
    lab.settled();
}

#[test]
fn query_offers_what_the_backend_declares() {
    // What only the catalogue answers is offered whatever the backend.
    let of_the_catalogue = [
        Operation::Register,
        Operation::Import,
        Operation::Export,
        Operation::Get,
        Operation::GetAttributes,
        Operation::GetAttributeList,
        Operation::AddAttribute,
        Operation::ModifyAttribute,
        Operation::SetAttribute,
        Operation::AdjustAttribute,
        Operation::DeleteAttribute,
        Operation::Check,
        Operation::GetUsageAllocation,
        Operation::Locate,
        Operation::Activate,
        Operation::Deactivate,
        Operation::Revoke,
        Operation::Hash,
        Operation::RngRetrieve,
        Operation::RngSeed,
        // The door offers these to a client that may have users (users.rs).
        Operation::CreateCredential,
        Operation::CreateGroup,
        Operation::CreateUser,
    ];
    let offered = |lab: &Lab| {
        let offered = lab.core.list();
        let (of_the_backend, rest) = offered.split_at(offered.len() - of_the_catalogue.len());
        assert_eq!(rest, of_the_catalogue);
        of_the_backend.to_vec()
    };
    let uses = [
        Operation::Encrypt,
        Operation::Decrypt,
        Operation::Sign,
        Operation::SignatureVerify,
        Operation::Mac,
        Operation::MacVerify,
        Operation::Encapsulate,
        Operation::Decapsulate,
        Operation::DeriveKey,
        Operation::JoinSplitKey,
    ];
    let and_uses = |first: &[Operation]| {
        let mut all = [first, &uses].concat();
        // Nobody makes the parts of a key where no key is made.
        if first.contains(&Operation::Create) {
            all.insert(all.len() - 1, Operation::CreateSplitKey);
        }
        all
    };
    assert_eq!(
        offered(&Lab::new()),
        and_uses(&[
            Operation::Create,
            Operation::ReKey,
            Operation::CreateKeyPair,
            Operation::ReKeyKeyPair,
            Operation::Destroy,
            Operation::Obliterate
        ])
    );
    // Long data is of Sign and of MAC as it is of Encrypt, and an object
    // is of a type whatever the backend makes.
    let only_macs = Lab::declaring(|capabilities| {
        capabilities
            .supports
            .retain(|support| matches!(support.call, Call::Mac));
    });
    for version in Version::ALL {
        let query = QueryRequest {
            query_functions: vec![
                QueryFunction::QueryCapabilities.into(),
                QueryFunction::QueryObjects.into(),
            ],
            ..QueryRequest::default()
        };
        let item = RequestBatchItem::new(Operation::Query, query.encode(version).unwrap());
        let fields = only_macs.one("lab", version, item).unwrap();
        let said = kmipkit::protocol::operations::QueryResponse::decode(&fields, version).unwrap();
        let able = &said.capability_information[0];
        assert_eq!(able.streaming_capability, Some(true));
        assert_eq!(said.object_types.len(), 8);
    }
    let cannot_create = Lab::declaring(|capabilities| {
        capabilities
            .supports
            .retain(|support| !matches!(support.call, Call::CreateKey | Call::CreateKeyPair));
    });
    let destroys = [Operation::Destroy, Operation::Obliterate];
    assert_eq!(offered(&cannot_create), and_uses(&destroys));
    let later = Lab::destroying_later(false);
    let made = [
        Operation::Create,
        Operation::ReKey,
        Operation::CreateKeyPair,
        Operation::ReKeyKeyPair,
    ];
    assert_eq!(offered(&later), and_uses(&made));
    let and_destroy = [&made[..], &[Operation::Destroy]].concat();
    assert_eq!(
        offered(&Lab::destroying_later(true)),
        and_uses(&and_destroy)
    );
    // Each use is of one call: who signs may not verify.
    let only_signs = Lab::declaring(|capabilities| {
        capabilities
            .supports
            .retain(|support| support.call == Call::Sign);
    });
    assert_eq!(
        offered(&only_signs),
        [Operation::Destroy, Operation::Obliterate, Operation::Sign]
    );
}

/// On an empty catalogue, which is what a first installation has, every
/// change reads the same few pages of PostgreSQL and loses to every other
/// (the module `turn` of the core). None is refused for it.
#[test]
fn many_clients_at_once_on_an_empty_catalogue_are_all_attended() {
    let lab = Lab::new();
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                for _ in 0..8 {
                    let id = lab.create().unwrap();
                    lab.destroy(&id).unwrap();
                }
            });
        }
    });
    assert_eq!(lab.objects().len(), 128);
    assert_eq!(lab.phases(), ["done"; 256]);
    lab.settled();
}
