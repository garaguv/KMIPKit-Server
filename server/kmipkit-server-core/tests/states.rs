//! The states of an object: the whole table, step by step, with what each
//! step that is not in it answers; and *Activate* and *Revoke* taken to a
//! backend that has states of its own, cut in every place they can be cut.
//!
//! The second half is the table "A change of state" of `docs/journal.md`,
//! a test for each row. Every test ends with [`Lab::settled`].

mod lab;

use kmipkit::protocol::attributes::DeactivationReason;
use kmipkit::protocol::operations::DeactivateRequest;
use kmipkit::spec::DeactivationReasonCode;

use lab::RevocationReasonCode as Code;
use lab::makings::{self, COME, pair_with};
use lab::*;

use ResultReason::{ObjectDestroyed, WrongKeyLifecycleState as Wrong};

/// A backend that keeps no state: the catalogue alone has it.
fn lab() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

const V21: Version = Version::V2_1;

fn date(lab: &Lab, id: &str, tag: Tag) -> Option<i64> {
    let said = lab.attributes_as("lab", V21, id, &[tag]).unwrap();
    said.first().map(|attribute| match attribute {
        Attribute::ActivationDate(date)
        | Attribute::DeactivationDate(date)
        | Attribute::CompromiseDate(date)
        | Attribute::CompromiseOccurrenceDate(date)
        | Attribute::DestroyDate(date)
        | Attribute::InitialDate(date)
        | Attribute::LastChangeDate(date) => *date,
        other => panic!("not a date: {other:?}"),
    })
}

fn reason(lab: &Lab, id: &str) -> Option<RevocationReason> {
    let said = lab.attributes_as("lab", V21, id, &[Tag::RevocationReason]);
    said.unwrap().first().map(|attribute| match attribute {
        Attribute::RevocationReason(reason) => reason.clone(),
        other => panic!("not a reason: {other:?}"),
    })
}

// --- The table of states, in the catalogue alone -------------------------------

#[test]
fn the_table_of_states_step_by_step_with_its_dates_and_its_errors() {
    let lab = lab();
    let id = lab.create().unwrap();
    let now = |date: Option<i64>| (now() - 5..=now()).contains(&date.unwrap());
    assert_eq!(lab.state(&id), State::PreActive);
    assert_eq!(date(&lab, &id, Tag::ActivationDate), None);

    // 4. Pre-Active to Active: Activate, and its date is when it was asked.
    lab.activate(&id).unwrap();
    assert_eq!(lab.state(&id), State::Active);
    assert!(now(date(&lab, &id, Tag::ActivationDate)));
    assert_eq!(
        date(&lab, &id, Tag::LastChangeDate),
        date(&lab, &id, Tag::ActivationDate)
    );
    // An Active object is neither activated again nor destroyed.
    assert_eq!(lab.activate(&id), Err(Wrong));
    assert_eq!(lab.destroy(&id), Err(Wrong));

    // 6. Active to Deactivated: in KMIP 2.x, a Revoke that is no compromise.
    lab.revoke(V21, &id, Some(Code::CessationOfOperation), None)
        .unwrap();
    assert_eq!(lab.state(&id), State::Deactivated);
    assert!(now(date(&lab, &id, Tag::DeactivationDate)));
    let kept = reason(&lab, &id).unwrap();
    assert_eq!(kept.code, Code::CessationOfOperation);
    assert_eq!(kept.message.as_deref(), Some("said by a test"));
    assert_eq!(date(&lab, &id, Tag::CompromiseDate), None);
    // A Deactivated object is neither deactivated again nor activated.
    assert_eq!(
        lab.revoke(V21, &id, Some(Code::Superseded), None),
        Err(Wrong)
    );
    assert_eq!(lab.activate(&id), Err(Wrong));

    // 8. Deactivated to Compromised: a Revoke that is a compromise.
    lab.revoke(V21, &id, Some(Code::KeyCompromise), Some(1234))
        .unwrap();
    assert_eq!(lab.state(&id), State::Compromised);
    assert!(now(date(&lab, &id, Tag::CompromiseDate)));
    assert_eq!(date(&lab, &id, Tag::CompromiseOccurrenceDate), Some(1234));
    assert_eq!(reason(&lab, &id).unwrap().code, Code::KeyCompromise);
    // A Compromised object is not compromised again, nor activated.
    assert_eq!(
        lab.revoke(V21, &id, Some(Code::KeyCompromise), None),
        Err(Wrong)
    );
    assert_eq!(lab.activate(&id), Err(Wrong));

    // 9. Compromised to Destroyed Compromised: Destroy.
    lab.destroy(&id).unwrap();
    assert_eq!(lab.state(&id), State::DestroyedCompromised);
    assert!(now(date(&lab, &id, Tag::DestroyDate)));
    // Nothing leaves that state.
    assert_eq!(lab.destroy(&id), Err(ObjectDestroyed));
    assert_eq!(lab.activate(&id), Err(Wrong));
    assert_eq!(
        lab.revoke(V21, &id, Some(Code::KeyCompromise), None),
        Err(Wrong)
    );
    lab.settled();
}

#[test]
fn a_step_the_table_does_not_have_is_spoken_as_each_version_does() {
    let lab = lab();
    let id = lab.create().unwrap();
    lab.activate(&id).unwrap();
    // The test cases SKLC-M-2 of each version: a Destroy of an active key.
    let destroy = |version| {
        let item = destroy_item(version, Some(&id));
        lab.one("lab", version, item).unwrap_err()
    };
    assert_eq!(destroy(Version::V2_0), ResultReason::PermissionDenied);
    assert_eq!(destroy(V21), Wrong);
    assert_eq!(destroy(Version::V3_0), Wrong);
    // The audit trail has what the server found, whoever asked.
    let lines = lab.audit();
    let last: Vec<_> = lines.iter().rev().take(3).collect();
    for line in last {
        assert_eq!(line.1, "Destroy");
        assert_eq!(line.3, "failed: WrongKeyLifecycleState");
    }
    lab.settled();
}

#[test]
fn the_other_steps_of_the_table() {
    let lab = lab();
    let compromise = |id: &str| lab.revoke(V21, id, Some(Code::CaCompromise), None);

    // 2. Pre-Active to Destroyed, and 10. Destroyed to Destroyed
    // Compromised, with the Initial Date for want of another.
    let id = lab.create().unwrap();
    assert_eq!(
        lab.revoke(V21, &id, Some(Code::Unspecified), None),
        Err(Wrong),
        "an object that is not Active is not deactivated"
    );
    lab.destroy(&id).unwrap();
    assert_eq!(lab.state(&id), State::Destroyed);
    assert_eq!(lab.activate(&id), Err(Wrong));
    assert_eq!(
        lab.revoke(V21, &id, Some(Code::Unspecified), None),
        Err(Wrong)
    );
    compromise(&id).unwrap();
    assert_eq!(lab.state(&id), State::DestroyedCompromised);
    assert_eq!(
        date(&lab, &id, Tag::CompromiseOccurrenceDate),
        date(&lab, &id, Tag::InitialDate)
    );

    // 3. Pre-Active to Compromised.
    let id = lab.create().unwrap();
    compromise(&id).unwrap();
    assert_eq!(lab.state(&id), State::Compromised);
    lab.destroy(&id).unwrap();

    // 5. Active to Compromised.
    let id = lab.create().unwrap();
    lab.activate(&id).unwrap();
    compromise(&id).unwrap();
    assert_eq!(lab.state(&id), State::Compromised);
    lab.destroy(&id).unwrap();

    // 7. Deactivated to Destroyed.
    let id = lab.create().unwrap();
    lab.activate(&id).unwrap();
    lab.revoke(V21, &id, Some(Code::Superseded), None).unwrap();
    lab.destroy(&id).unwrap();
    assert_eq!(lab.state(&id), State::Destroyed);

    // A date the request had no right to give (KMIP 2.1, section 6.1.44).
    let id = lab.create().unwrap();
    lab.activate(&id).unwrap();
    let refused = lab.revoke(V21, &id, Some(Code::Superseded), Some(5));
    assert_eq!(refused, Err(ResultReason::InvalidField));
    assert_eq!(lab.state(&id), State::Active);
    compromise(&id).unwrap();
    lab.destroy(&id).unwrap();
    lab.settled();
}

#[test]
fn a_date_that_has_come_counts_for_the_step_that_follows() {
    let lab = lab();
    // Active by its Activation Date: it is not activated again, and a
    // Revoke deactivates it.
    let past = vec![Attribute::ActivationDate(now() - 60)];
    let id = lab.create_with(V21, past).unwrap();
    assert_eq!(lab.activate(&id), Err(Wrong));
    lab.revoke(V21, &id, Some(Code::Unspecified), None).unwrap();
    assert_eq!(lab.state(&id), State::Deactivated);
    lab.destroy(&id).unwrap();

    // One that is to come: Activate does not wait for it, and the date
    // becomes the moment it was asked.
    let later = now() + 3600;
    let id = lab
        .create_with(V21, vec![Attribute::ActivationDate(later)])
        .unwrap();
    lab.activate(&id).unwrap();
    assert!(date(&lab, &id, Tag::ActivationDate).unwrap() < later);
    lab.settled();
}

#[test]
fn revoke_in_3_0_compromises_whatever_the_reason_and_without_one() {
    let lab = lab();
    let v30 = Version::V3_0;
    for code in [Some(Code::Superseded), None] {
        let id = lab.create_as("lab", v30).unwrap();
        lab.activate(&id).unwrap();
        lab.revoke(v30, &id, code, None).unwrap();
        assert_eq!(lab.state_in(v30, &id), State::Compromised);
        // "As though the Revocation Reason was specified as Unspecified".
        let kept = reason(&lab, &id).unwrap().code;
        assert_eq!(kept, code.unwrap_or(Code::Unspecified));
        assert!(date(&lab, &id, Tag::CompromiseDate).is_some());
        assert_eq!(date(&lab, &id, Tag::DeactivationDate), None);
        lab.one("lab", v30, destroy_item(v30, Some(&id))).unwrap();
    }
    // And the same reason deactivates in KMIP 2.0.
    let id = lab.create_as("lab", Version::V2_0).unwrap();
    lab.activate(&id).unwrap();
    lab.revoke(Version::V2_0, &id, Some(Code::Superseded), None)
        .unwrap();
    assert_eq!(lab.state(&id), State::Deactivated);
    lab.settled();
}

const V30: Version = Version::V3_0;

fn deactivate(
    lab: &Lab,
    id: &str,
    code: Option<DeactivationReasonCode>,
    date: Option<i64>,
) -> Answer<()> {
    let reason = code.map(|code| DeactivationReason {
        code: code.into(),
        message: Some("said by a test".to_owned()),
    });
    let request = DeactivateRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
        deactivation_reason: reason,
        deactivation_date: date,
    };
    let item = RequestBatchItem::new(Operation::Deactivate, request.encode(V30).unwrap());
    lab.one("lab", V30, item).map(drop)
}

fn deactivated_for(lab: &Lab, id: &str) -> Option<DeactivationReasonCode> {
    let said = lab.attributes_as("lab", V30, id, &[Tag::DeactivationReason]);
    said.unwrap().first().map(|attribute| match attribute {
        Attribute::DeactivationReason(reason) => reason.code.known().unwrap(),
        other => panic!("not a reason: {other:?}"),
    })
}

/// *Deactivate* is of KMIP 3.0 alone, and only what is Active is deactivated.
#[test]
fn deactivate_ends_the_active_life_of_an_object() {
    let lab = lab();
    let id = lab.create().unwrap();
    assert_eq!(deactivate(&lab, &id, None, None), Err(Wrong));
    lab.activate(&id).unwrap();
    let later = Some(now() + 1000);
    let before = Some(date(&lab, &id, Tag::ActivationDate).unwrap() - 1);
    for wrong in [later, before] {
        let refused = deactivate(&lab, &id, None, wrong);
        assert_eq!(refused, Err(ResultReason::InvalidField));
    }
    assert_eq!(lab.state(&id), State::Active);
    deactivate(&lab, &id, None, None).unwrap();
    assert_eq!(lab.state(&id), State::Deactivated);
    assert!((now() - 5..=now()).contains(&date(&lab, &id, Tag::DeactivationDate).unwrap()));
    let unspecified = Some(DeactivationReasonCode::Unspecified);
    assert_eq!(deactivated_for(&lab, &id), unspecified);
    assert_eq!(reason(&lab, &id), None);
    assert_eq!(deactivate(&lab, &id, None, None), Err(Wrong));

    // On a day the client says, and for a reason it gives.
    let id = lab
        .create_with(V21, vec![Attribute::ActivationDate(COME)])
        .unwrap();
    let limit = Some(DeactivationReasonCode::UsageLimit);
    deactivate(&lab, &id, limit, Some(COME + 5)).unwrap();
    assert_eq!(date(&lab, &id, Tag::DeactivationDate), Some(COME + 5));
    assert_eq!(deactivated_for(&lab, &id), limit);
    lab.settled();
}

#[test]
fn a_reason_the_server_does_not_know_revokes_nothing() {
    let lab = lab();
    // It may be a compromise: in KMIP 2.x it would have deactivated.
    for version in [V21, Version::V3_0] {
        let id = lab.create().unwrap();
        lab.activate(&id).unwrap();
        let request = RevokeRequest {
            unique_identifier: Some(Identifier::Id(id.clone())),
            revocation_reason: Some(RevocationReason {
                code: kmipkit::protocol::Enumerated::Unknown(0x8000_0001),
                message: None,
            }),
            compromise_occurrence_date: None,
        };
        let item = RequestBatchItem::new(Operation::Revoke, request.encode(version).unwrap());
        let refused = lab.one("lab", version, item).unwrap_err();
        assert_eq!(refused, ResultReason::InvalidField);
        assert_eq!(lab.state(&id), State::Active);
    }
    lab.settled();
}

#[test]
fn a_change_of_state_has_its_line_and_is_for_an_object_the_client_sees() {
    let lab = lab();
    let id = lab.create().unwrap();
    let not_found = Err(ResultReason::ObjectNotFound);
    let item = activate_item(V21, Some(&id));
    assert_eq!(lab.one("other", V21, item).map(drop), not_found);
    assert_eq!(lab.activate("no-such-object"), not_found);
    assert_eq!(lab.state(&id), State::PreActive);
    lab.activate(&id).unwrap();
    lab.activate(&id).unwrap_err();
    lab.revoke(V21, &id, Some(Code::KeyCompromise), None)
        .unwrap();
    let lines: Vec<_> = lab.audit().into_iter().skip(2).collect();
    let line = |client: &str, operation: &str, outcome: &str| {
        let text = str::to_owned;
        (text(client), text(operation), true, text(outcome))
    };
    assert_eq!(
        lines,
        [
            line("other", "Activate", "failed: ObjectNotFound"),
            line("lab", "Activate", "failed: ObjectNotFound"),
            line("lab", "Get Attributes", "success"),
            line("lab", "Activate", "success"),
            line("lab", "Activate", "failed: WrongKeyLifecycleState"),
            line("lab", "Revoke", "success"),
        ]
    );
    // No row of the journal: nothing went to the backend.
    assert_eq!(lab.phases(), ["done"]);
    lab.settled();
}

#[test]
fn activate_without_an_identifier_takes_the_object_the_batch_left() {
    let lab = lab();
    let items = vec![create_item(V21), activate_item(V21, None)];
    let mut request = RequestMessage::new(V21, items);
    for (number, item) in request.batch_items.iter_mut().enumerate() {
        item.unique_batch_item_id = Some(vec![number as u8]);
    }
    let response = lab.ask_as("lab", &request);
    answer_of(&response, 1).unwrap();
    assert_eq!(lab.objects()[0].1, State::Active);
    lab.settled();
}

#[test]
fn a_change_of_the_catalogue_waits_for_the_operation_that_has_the_object() {
    let settings = Settings {
        call_timeout: Duration::from_millis(400),
        ..Settings::default()
    };
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let plugin = FakePlugin::new().with_capabilities(capabilities);
    let lab = Lab::with(plugin, settings);
    let id = lab.create().unwrap();

    // Another node of the server is destroying it.
    let mut transaction = lab.store.begin().unwrap();
    let (object, hour) = (ObjectId(id.clone()), Duration::from_secs(3600));
    let row = transaction
        .journal_open("default", &object, None, JournalKind::Destroy, hour)
        .unwrap();
    transaction.commit().unwrap();

    let asked = Instant::now();
    assert_eq!(lab.activate(&id), Err(ResultReason::GeneralFailure));
    assert!(asked.elapsed() >= Duration::from_millis(400));
    assert_eq!(lab.state(&id), State::PreActive);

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
        lab.activate(&id).unwrap();
    });
    assert_eq!(lab.state(&id), State::Active);
    lab.settled();
}

// --- A backend with states of its own: when nothing fails ----------------------

#[test]
fn a_backend_with_states_of_its_own_is_told_of_each_change() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    assert_eq!(lab.backend_state(&id), State::PreActive);

    lab.activate(&id).unwrap();
    assert_eq!(lab.backend_state(&id), State::Active);
    assert_eq!(lab.state(&id), State::Active);
    assert!(date(&lab, &id, Tag::ActivationDate).is_some());

    lab.revoke(V21, &id, Some(Code::Superseded), None).unwrap();
    assert_eq!(lab.backend_state(&id), State::Deactivated);
    assert_eq!(lab.state(&id), State::Deactivated);
    assert_eq!(reason(&lab, &id).unwrap().code, Code::Superseded);

    lab.revoke(V21, &id, Some(Code::KeyCompromise), None)
        .unwrap();
    assert_eq!(lab.backend_state(&id), State::Compromised);
    assert_eq!(lab.state(&id), State::Compromised);

    // Each went through the journal, and each has its lines: an intention
    // and a result when the backend goes first, and the result alone when
    // the catalogue does.
    assert_eq!(lab.phases(), ["done"; 4]);
    let lines: Vec<_> = lab
        .audit()
        .into_iter()
        .map(|line| (line.1, line.3))
        .collect();
    let lines: Vec<_> = lines
        .iter()
        .filter(|line| line.0 != "Get Attributes")
        .collect();
    let line = |operation: &str, outcome: &str| (operation.to_owned(), outcome.to_owned());
    let expected = [
        line("Create", "-"),
        line("Create", "success"),
        line("Activate", "-"),
        line("Activate", "success"),
        line("Revoke", "-"),
        line("Revoke", "success"),
        line("Revoke", "success"),
    ];
    assert_eq!(lines, expected.iter().collect::<Vec<_>>());

    lab.destroy(&id).unwrap();
    // A destroyed object has no key: its compromise is the catalogue's.
    let id = lab.create().unwrap();
    lab.destroy(&id).unwrap();
    lab.revoke(V21, &id, Some(Code::KeyCompromise), None)
        .unwrap();
    assert_eq!(lab.state(&id), State::DestroyedCompromised);
    assert_eq!(lab.phases().len(), 7, "no row for it");

    // The Deactivate of KMIP 3.0 is to the backend the other Revoke.
    let id = lab.create().unwrap();
    lab.activate(&id).unwrap();
    deactivate(&lab, &id, None, None).unwrap();
    assert_eq!(lab.backend_state(&id), State::Deactivated);
    assert_eq!(lab.state(&id), State::Deactivated);
    lab.settled();
}

#[test]
fn a_backend_is_told_of_a_compromise_when_3_0_makes_one_of_another_reason() {
    let lab = Lab::new();
    let v30 = Version::V3_0;
    let id = lab.create_as("lab", v30).unwrap();
    lab.revoke(v30, &id, Some(Code::Superseded), None).unwrap();
    assert_eq!(lab.backend_state(&id), State::Compromised);
    assert_eq!(lab.state_in(v30, &id), State::Compromised);
    // The reason the client gave is the one that is kept.
    assert_eq!(reason(&lab, &id).unwrap().code, Code::Superseded);
    lab.settled();
}

// --- The backend first: each place it can be cut -------------------------------

/// The writes of a change the backend makes first: the end of the reading
/// that says the key is the backend's (1); the row and the line of the
/// intention (2, 3) and their commit (4); the object, the line of the
/// result, the end of the row and what is told to who listens (5 to 8) and
/// their commit (9).
const INTENTION: std::ops::RangeInclusive<u64> = 1..=4;
const RESULT: std::ops::RangeInclusive<u64> = 5..=9;

#[test]
fn activate_when_the_intention_is_not_saved_the_backend_is_not_called() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    for write in INTENTION {
        lab.store.fail_at(write);
        assert_eq!(lab.activate(&id), Err(ResultReason::GeneralFailure));
        lab.store.fail_at(0);
        assert_eq!(lab.backend_state(&id), State::PreActive, "write {write}");
        assert_eq!(lab.state(&id), State::PreActive);
        assert_eq!(open(&lab.phases()), 0);
    }
    lab.settled();
}

#[test]
fn set_state_that_the_backend_refuses_leaves_the_catalogue_as_it_was() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    // The backend says no: Activate.
    lab.cuts.next("set_state", Cut::Refused(ErrorKind::Denied));
    assert_eq!(lab.activate(&id), Err(ResultReason::PermissionDenied));
    assert_eq!(lab.state(&id), State::PreActive);
    assert_eq!(date(&lab, &id, Tag::ActivationDate), None);
    assert_eq!(lab.rows().last().unwrap().1, "failed");

    // And the Revoke that deactivates: no state, no date, no reason.
    lab.activate(&id).unwrap();
    let changed = date(&lab, &id, Tag::LastChangeDate);
    lab.cuts
        .next("set_state", Cut::Refused(ErrorKind::WrongState));
    let refused = lab.revoke(V21, &id, Some(Code::Superseded), None);
    assert_eq!(refused, Err(Wrong));
    assert_eq!(lab.state(&id), State::Active);
    assert_eq!(date(&lab, &id, Tag::DeactivationDate), None);
    assert_eq!(date(&lab, &id, Tag::LastChangeDate), changed);
    assert_eq!(reason(&lab, &id), None);
    assert_eq!(lab.backend_state(&id), State::Active);

    let outcomes: Vec<_> = lab
        .audit()
        .into_iter()
        .map(|line| (line.1, line.3))
        .collect();
    let line = |operation: &str, outcome: &str| (operation.to_owned(), outcome.to_owned());
    assert!(outcomes.contains(&line("Activate", "failed: PermissionDenied")));
    assert!(outcomes.contains(&line("Revoke", "failed: WrongKeyLifecycleState")));
    assert_eq!(open(&lab.phases()), 0);
    lab.settled();
}

#[test]
fn activate_when_nobody_knows_what_the_backend_did_and_it_did() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("set_state", Cut::AnswerLost);
    assert_eq!(lab.activate(&id), Err(ResultReason::GeneralFailure));
    // The backend has changed, and the catalogue has not.
    assert_eq!(lab.backend_state(&id), State::Active);
    assert_eq!(lab.objects()[0].1, State::PreActive);
    assert_eq!(lab.phases().last().unwrap(), "open");
    // The task asks the backend, and the catalogue follows it.
    lab.pass();
    assert_eq!(lab.state(&id), State::Active);
    assert!(date(&lab, &id, Tag::ActivationDate).is_some());
    assert_eq!(lab.phases().last().unwrap(), "done");
    let lines = lab.audit();
    let of = |operation: &str| lines.iter().rfind(|line| line.1 == operation).unwrap();
    assert_eq!(of("Activate").3, "unknown: left to the journal");
    assert_eq!(of("journal: State").3, "success: finished by the journal");
    lab.settled();
}

#[test]
fn activate_when_nobody_knows_what_the_backend_did_and_it_did_not() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("set_state", Cut::RequestLost);
    assert_eq!(lab.activate(&id), Err(ResultReason::GeneralFailure));
    assert_eq!(lab.backend_state(&id), State::PreActive);
    // It may still arrive: the task looks again, for as long as the
    // settings say, and then nothing is the answer.
    lab.pass();
    assert_eq!(lab.phases().last().unwrap(), "open");
    assert_eq!(
        lab.rows().last().unwrap().2,
        "the backend has not changed the state yet"
    );
    lab.later(1000);
    lab.core.pass();
    let (_, phase, note) = lab.rows().pop().unwrap();
    assert_eq!(
        (phase.as_str(), note.as_str()),
        ("failed", "the backend did not change the state")
    );
    assert_eq!(lab.state(&id), State::PreActive);
    // The client asks again, and it is done.
    lab.activate(&id).unwrap();
    lab.settled();
}

#[test]
fn a_change_that_arrives_after_the_plugin_gave_up_is_found_later() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("set_state", Cut::RequestLost);
    assert_eq!(lab.activate(&id), Err(ResultReason::GeneralFailure));
    lab.pass();
    assert_eq!(lab.phases().last().unwrap(), "open");
    // The backend does it at last, as a real server was seen to create a
    // key seconds after the plugin gave up (`docs/contract-notes.md`).
    lab.backend_tell(&id, &StateChange::Activate);
    lab.pass();
    assert_eq!(lab.state(&id), State::Active);
    assert_eq!(lab.phases().last().unwrap(), "done");
    lab.settled();
}

#[test]
fn activate_when_the_catalogue_does_not_save_it_is_finished_by_the_task() {
    let lab = Lab::new();
    for write in RESULT {
        let id = lab.create().unwrap();
        lab.store.fail_at(write);
        assert_eq!(lab.activate(&id), Err(ResultReason::GeneralFailure));
        lab.store.fail_at(0);
        assert_eq!(lab.backend_state(&id), State::Active, "write {write}");
        assert_eq!(lab.objects().last().unwrap().1, State::PreActive);
        lab.pass();
        assert_eq!(lab.state(&id), State::Active);
        assert_eq!(lab.phases().last().unwrap(), "done");
    }
    lab.settled();
}

#[test]
fn activate_when_the_commit_is_cut_half_way() {
    let lab = Lab::new();
    // Saved, and the answer lost: the request finds out, and it is done.
    let id = lab.create().unwrap();
    lab.store.lose_the_answer_at(*RESULT.end());
    lab.activate(&id).unwrap();
    assert_eq!(lab.state(&id), State::Active);
    assert_eq!(open(&lab.phases()), 0);
    lab.settled();
}

#[test]
fn a_deactivation_whose_answer_is_lost_is_finished_without_its_reason() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.activate(&id).unwrap();
    lab.cuts.next("set_state", Cut::AnswerLost);
    lab.revoke(V21, &id, Some(Code::Superseded), None)
        .unwrap_err();
    lab.pass();
    assert_eq!(lab.state(&id), State::Deactivated);
    assert!(date(&lab, &id, Tag::DeactivationDate).is_some());
    // Only the request had it, and the client was told it failed.
    assert_eq!(reason(&lab, &id), None);
    lab.settled();
}

#[test]
fn states_that_differ_with_no_change_to_explain_it_are_reported_and_left() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("set_state", Cut::RequestLost);
    lab.activate(&id).unwrap_err();
    // Somebody compromises the key in the backend, behind the server.
    let compromise = StateChange::Revoke {
        reason: Code::KeyCompromise.into(),
        compromised_at: None,
        message: None,
    };
    lab.backend_tell(&id, &compromise);
    lab.pass();
    let (_, phase, note) = lab.rows().pop().unwrap();
    assert_eq!(phase, "failed");
    assert!(note.starts_with("THE STATES DIFFER"), "{note}");
    assert_eq!(lab.state(&id), State::PreActive);
    lab.settled();
}

// --- The catalogue first: a compromise -----------------------------------------

/// The writes of a compromise: the end of the reading that says the key is
/// the backend's (1); the object, the row, the line and what is told to who
/// listens (2 to 5) and their commit (6); then, the backend told, the end of
/// the row (7) and its commit (8).
const COMPROMISE: std::ops::RangeInclusive<u64> = 1..=6;
const TOLD: std::ops::RangeInclusive<u64> = 7..=8;

fn compromise(lab: &Lab, id: &str) -> Answer<()> {
    lab.revoke(V21, id, Some(Code::KeyCompromise), Some(77))
}

#[test]
fn a_compromise_that_is_not_saved_changes_nothing_and_the_backend_is_not_called() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    for write in COMPROMISE {
        lab.store.fail_at(write);
        assert_eq!(compromise(&lab, &id), Err(ResultReason::GeneralFailure));
        lab.store.fail_at(0);
        assert_eq!(lab.state(&id), State::PreActive, "write {write}");
        assert_eq!(lab.backend_state(&id), State::PreActive);
        assert_eq!(open(&lab.phases()), 0);
    }
    // Saved, and the answer lost: it is a compromise, and the client knows.
    lab.store.lose_the_answer_at(*COMPROMISE.end());
    compromise(&lab, &id).unwrap();
    assert_eq!(lab.backend_state(&id), State::Compromised);
    lab.settled();
}

#[test]
fn a_compromise_cuts_the_use_at_once_and_the_backend_is_told_when_it_is_back() {
    let lab = Lab::new();
    for cut in [
        Cut::Refused(ErrorKind::Unavailable),
        Cut::RequestLost,
        Cut::Panic,
    ] {
        let id = lab.create().unwrap();
        lab.activate(&id).unwrap();
        lab.cuts.next("set_state", cut);
        // The client is answered "success": the catalogue says it.
        compromise(&lab, &id).unwrap();
        assert_eq!(lab.state(&id), State::Compromised);
        assert_eq!(date(&lab, &id, Tag::CompromiseOccurrenceDate), Some(77));
        assert_eq!(lab.backend_state(&id), State::Active, "not told yet");
        assert_eq!(lab.phases().last().unwrap(), "open");
        // Nothing else is done to its key meanwhile.
        lab.pass();
        assert_eq!(lab.backend_state(&id), State::Compromised);
        let (_, phase, note) = lab.rows().pop().unwrap();
        assert_eq!(
            (phase.as_str(), note.as_str()),
            ("done", "the backend was told")
        );
    }
    lab.settled();
}

#[test]
fn a_compromise_the_backend_heard_and_whose_answer_was_lost_is_not_told_twice() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("set_state", Cut::AnswerLost);
    compromise(&lab, &id).unwrap();
    assert_eq!(lab.backend_state(&id), State::Compromised);
    assert_eq!(lab.phases().last().unwrap(), "open");
    lab.pass();
    let (_, phase, note) = lab.rows().pop().unwrap();
    assert_eq!(phase, "done");
    assert_eq!(note, "the backend has the key as compromised");
    lab.settled();
}

#[test]
fn a_compromise_whose_row_is_not_ended_is_ended_by_the_task() {
    let lab = Lab::new();
    for write in TOLD {
        let id = lab.create().unwrap();
        lab.store.fail_at(write);
        compromise(&lab, &id).unwrap();
        lab.store.fail_at(0);
        assert_eq!(lab.backend_state(&id), State::Compromised);
        assert_eq!(lab.phases().last().unwrap(), "open", "write {write}");
        lab.pass();
        assert_eq!(lab.phases().last().unwrap(), "done");
    }
    lab.settled();
}

#[test]
fn a_compromise_the_backend_refuses_for_good_stays_in_the_catalogue_and_is_reported() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("set_state", Cut::Refused(ErrorKind::Denied));
    compromise(&lab, &id).unwrap();
    assert_eq!(lab.phases().last().unwrap(), "open");
    lab.cuts.next("set_state", Cut::Refused(ErrorKind::Denied));
    lab.pass();
    let (_, phase, note) = lab.rows().pop().unwrap();
    assert_eq!(phase, "failed");
    assert!(note.starts_with("THE BACKEND WAS NOT TOLD"), "{note}");
    let last = lab.audit().pop().unwrap();
    assert_eq!(last.1, "journal: State");
    assert!(last.3.starts_with("failed: THE BACKEND WAS NOT TOLD"));
    // The catalogue is the one the server obeys.
    assert_eq!(lab.state(&id), State::Compromised);
    assert_eq!(lab.backend_state(&id), State::PreActive);
    lab.settled();
}

#[test]
fn while_a_compromise_is_being_told_the_object_is_not_destroyed() {
    let settings = Settings {
        call_timeout: Duration::from_millis(300),
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings);
    let id = lab.create().unwrap();
    lab.cuts
        .next("set_state", Cut::Refused(ErrorKind::Unavailable));
    compromise(&lab, &id).unwrap();
    // One open row per object: the Destroy waits, and gives up.
    assert_eq!(lab.destroy(&id), Err(ResultReason::GeneralFailure));
    lab.pass();
    lab.destroy(&id).unwrap();
    assert_eq!(lab.state(&id), State::DestroyedCompromised);
    lab.settled();
}

// --- A key that is born Active (decision 0037) -----------------------------------

#[test]
fn a_key_is_born_active_in_the_backend_too_or_is_not_left() {
    makings::a_key_is_born_active_or_is_not_left(&Lab::new());
}

/// The backend has the private key alone: the dates of the public one are of
/// the catalogue, whatever they are.
#[test]
fn the_two_keys_of_a_pair_have_a_date_each() {
    let lab = Lab::new();
    let (come, later) = (
        || vec![Attribute::ActivationDate(COME)],
        || vec![Attribute::ActivationDate(now() + 3600)],
    );
    let (private, public) = pair_with(&lab, come(), later()).unwrap();
    assert_eq!(lab.state(&private), State::Active);
    assert_eq!(lab.backend_state(&private), State::Active);
    assert_eq!(lab.state(&public), State::PreActive);

    let (private, public) = pair_with(&lab, vec![], come()).unwrap();
    assert_eq!(lab.state(&private), State::PreActive);
    assert_eq!(lab.backend_state(&private), State::PreActive);
    assert_eq!(lab.state(&public), State::Active);

    let refused = pair_with(&lab, later(), come());
    assert_eq!(refused, Err(ResultReason::FeatureNotSupported));
    lab.settled();
}

/// A server that fell between the two calls: the one that starts finds the
/// key, and it is Active.
#[test]
fn a_server_that_starts_undoes_a_key_that_was_born_active() {
    let mut lab = Lab::new();
    let come = vec![Attribute::ActivationDate(COME)];
    lab.cuts.next("set_state", Cut::AnswerLost);
    lab.create_with(V21, come).unwrap_err();
    assert!(lab.rows()[0].2.contains("cut on purpose"));
    lab.restart();
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["undone"]);
    lab.settled();
}
