//! A batch that is undone when one of its items fails (KMIP 2.1, section
//! 9.6, *Batch Error Continuation Option* *Undo*; decision 0024).

#![allow(clippy::unwrap_used)]

mod lab;

use kmipkit::protocol::attributes::Name;
use kmipkit::spec::BatchErrorContinuationOption;
use kmipkit_server_core::door::Way;
use lab::*;

const V: Version = Version::V2_1;

/// The statuses of the items of a batch sent with *Undo*, with the
/// reason and the message of the last.
fn undone(lab: &Lab, items: Vec<RequestBatchItem>) -> (Vec<ResultStatus>, ResponseMessage) {
    let mut request = batch(V, items);
    request.header.batch_error_continuation_option =
        Some(BatchErrorContinuationOption::Undo.into());
    let response = lab.ask_as("lab", &request);
    let statuses = response.batch_items.iter();
    let statuses = statuses.map(|item| item.result_status.known().unwrap());
    (statuses.collect(), response)
}

/// A *Check* that fails: no key of the tests may sign.
fn failing(id: &str) -> RequestBatchItem {
    check_item(V, Some(id), Some(CryptographicUsageMask::SIGN))
}

fn name(text: &str) -> Attribute {
    Attribute::Name(Name::new(text))
}

/// A backend that keeps no state and no attribute: every change is of the
/// catalogue alone.
fn lab() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

#[test]
fn what_the_items_before_a_failure_changed_is_put_back() {
    let lab = lab();
    let id = lab.create_with(V, vec![name("a")]).unwrap();
    let before = lab.attributes(V, &id);
    let items = vec![
        activate_item(V, Some(&id)),
        Change::Delete(Some(name("a")), None).item(V, Some(&id)),
        Change::Add(name("b")).item(V, Some(&id)),
        Change::Add(Attribute::Comment("mine".to_owned())).item(V, Some(&id)),
        check_item(V, Some(&id), Some(CryptographicUsageMask::ENCRYPT)),
        failing(&id),
    ];
    let (statuses, response) = undone(&lab, items);
    let was_undone = ResultStatus::OperationUndone;
    let mut expected = vec![was_undone; 5];
    expected.push(ResultStatus::OperationFailed);
    assert_eq!(statuses, expected);
    // Each says what it had said, as the cases BL-M-2 expect, and the
    // one that failed says why.
    assert!(response.batch_items[..5].iter().all(|item| {
        item.payload
            .as_ref()
            .is_some_and(|payload| !payload.is_empty())
            && item.result_reason.is_none()
    }));
    let reason = response.batch_items[5].result_reason.unwrap().known();
    assert_eq!(
        reason,
        Some(ResultReason::IncompatibleCryptographicUsageMask)
    );

    // The object is as it was, its state and its dates too, and so are
    // the names: "a" is its own again and "b" is free.
    assert_eq!(lab.attributes(V, &id), before);
    assert_eq!(lab.state(&id), State::PreActive);
    let taken = Err(ResultReason::NonUniqueNameAttribute);
    assert_eq!(lab.create_with(V, vec![name("a")]).map(drop), taken);
    lab.create_with(V, vec![name("b")]).unwrap();
    // The audit trail has what was done and that it was undone, the last
    // first.
    let lines = lab.audit();
    let undo: Vec<&str> = lines.iter().map(|line| line.1.as_str()).collect();
    let undo: Vec<&&str> = undo
        .iter()
        .filter(|line| line.starts_with("undo"))
        .collect();
    assert_eq!(
        undo,
        [
            &"undo: Add Attribute",
            &"undo: Add Attribute",
            &"undo: Delete Attribute",
            &"undo: Activate"
        ]
    );

    // A batch in which nothing fails is not undone, and its last item may
    // be anything.
    let items = vec![activate_item(V, Some(&id)), create_item(V)];
    let (statuses, _) = undone(&lab, items);
    assert_eq!(statuses, [ResultStatus::Success; 2]);
    assert_eq!(lab.state(&id), State::Active);
    lab.settled();
}

/// Who listens hears what the batch changed, and then what was put back: that
/// the date it had been told of is gone.
#[test]
fn who_listens_is_told_what_is_put_back() {
    let lab = lab();
    let id = lab.create().unwrap();
    let listening = lab.core.listen("default");
    undone(&lab, vec![activate_item(V, Some(&id)), failing(&id)]);
    assert_eq!(lab.state(&id), State::PreActive);
    let mut told = Vec::new();
    // Any transaction of the whole PostgreSQL may delay it, of another test too.
    for _ in 0..90 {
        std::thread::sleep(std::time::Duration::from_millis(1050));
        lab.core.hear();
        told.extend(listening.try_iter().flat_map(|one| one.to_vec()));
        if told.len() >= 2 {
            break;
        }
    }
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(told.iter().all(|told| told.object.0 == id));
    let has = |names: &[String], name: &str| names.iter().any(|one| one == name);
    for told in &told {
        assert!(has(&told.changed, "State"), "{told:?}");
    }
    let date = "Activation Date";
    assert!(has(&told[0].changed, date) && !has(&told[0].gone, date));
    assert!(has(&told[1].gone, date) && !has(&told[1].changed, date));
    lab.settled();
}

#[test]
fn what_could_not_be_undone_is_refused_before_anything_is_done() {
    // A key that is made cannot be unmade for the client that has seen it.
    let lab = lab();
    let id = lab.create().unwrap();
    for first in [create_item(V), destroy_item(V, Some(&id))] {
        let (statuses, response) = undone(&lab, vec![first, failing(&id)]);
        assert_eq!(statuses, [ResultStatus::OperationFailed; 2]);
        let reasons = response.batch_items.iter();
        let mut reasons = reasons.map(|item| item.result_reason.unwrap().known().unwrap());
        assert!(reasons.all(|reason| reason == ResultReason::FeatureNotSupported));
    }
    assert_eq!(lab.objects().len(), 1);
    assert_eq!(lab.state(&id), State::PreActive);

    // Nor a state or an attribute the backend keeps: with the fake one,
    // which keeps both, only what reads is undone.
    let lab = Lab::new();
    let id = lab.create().unwrap();
    let described = Change::Add(Attribute::Description("a key".to_owned()));
    for first in [activate_item(V, Some(&id)), described.item(V, Some(&id))] {
        let (statuses, _) = undone(&lab, vec![first, failing(&id)]);
        assert_eq!(statuses, [ResultStatus::OperationFailed; 2]);
    }
    assert_eq!(lab.backend_state(&id), State::PreActive);
    let read = get_attributes_item(V, Some(&id), &[]);
    let (statuses, _) = undone(&lab, vec![read, failing(&id)]);
    let expected = [ResultStatus::OperationUndone, ResultStatus::OperationFailed];
    assert_eq!(statuses, expected);
    lab.settled();
}

#[test]
fn an_undo_that_is_not_saved_leaves_the_items_done_and_says_so() {
    let lab = lab();
    let mut not_undone = 0;
    for write in 1..=12 {
        let id = lab.create().unwrap();
        lab.store.fail_at(write);
        let (statuses, response) = undone(&lab, vec![activate_item(V, Some(&id)), failing(&id)]);
        lab.store.fail_at(0);
        let said = response.batch_items.last().unwrap().result_message.clone();
        let said = said.unwrap_or_default();
        let state = lab.state(&id);
        match statuses[..] {
            // The Activate itself was not saved.
            [ResultStatus::OperationFailed] => assert_eq!(state, State::PreActive),
            [ResultStatus::OperationUndone, ResultStatus::OperationFailed] => {
                assert_eq!(state, State::PreActive, "write {write}");
            }
            // All or nothing: the client is told which.
            [ResultStatus::Success, ResultStatus::OperationFailed] => {
                assert_eq!(state, State::Active, "write {write}");
                assert!(said.contains("WERE NOT UNDONE"), "{said}");
                not_undone += 1;
            }
            _ => panic!("write {write}: {statuses:?}"),
        }
    }
    assert!(not_undone > 0);

    // An object another request changed since is not written over.
    let id = lab.create().unwrap();
    let steps = vec![kmipkit_server_core::door::Step {
        operation: "Activate".to_owned(),
        before: lab.stored(&id),
        after: lab.stored(&id),
    }];
    lab.activate(&id).unwrap();
    let refused = lab.core.undo(
        ("default", "lab"),
        None,
        Way::default(),
        RequestId([0; 16]),
        &steps,
    );
    assert!(refused.is_err());
    assert_eq!(lab.state(&id), State::Active);
    // The line of what is undone has the user of the request.
    let steps = steps
        .into_iter()
        .map(|step| kmipkit_server_core::door::Step {
            after: lab.stored(&id),
            ..step
        });
    let steps: Vec<_> = steps.collect();
    let undone = lab.core.undo(
        ("default", "lab"),
        Some("ana"),
        Way::HttpsJson,
        RequestId([0; 16]),
        &steps,
    );
    assert!(undone.is_ok());
    let last = "SELECT operation, user_name FROM audit ORDER BY seq DESC LIMIT 1";
    let line = ["undo: Activate", "ana"].map(|text| Some(text.to_owned()));
    assert_eq!(lab.texts(last), [line]);
    lab.settled();
}

#[test]
fn a_failure_that_does_not_fit_in_the_response_undoes_the_batch_too() {
    let lab = lab();
    // Whatever the client lets the response be: the batch is done whole,
    // or nothing of it is. The sizes go from where nothing fits to where
    // everything does, past the one where the first answer fits and the
    // failure of the second does not.
    for most in (96..640).step_by(8) {
        let id = lab.create_with(V, vec![]).unwrap();
        let items = vec![
            activate_item(V, Some(&id)),
            get_attributes_item(V, Some(&id), &[]),
        ];
        let mut request = batch(V, items);
        request.header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Undo.into());
        request.header.maximum_response_size = Some(most);
        let response = lab.ask_as("lab", &request);
        let statuses = response.batch_items.iter();
        let done = statuses.filter(|item| item.result_status == ResultStatus::Success);
        let whole = done.count() == 2;
        let expected = if whole {
            State::Active
        } else {
            State::PreActive
        };
        assert_eq!(lab.state(&id), expected, "with {most} bytes");
    }
    lab.settled();
}

#[test]
fn a_permission_comes_before_what_can_be_undone_and_a_refusal_has_its_lines() {
    // This backend keeps the state of its keys: an Activate is not undone.
    let lab = Lab::new();
    let id = lab.create().unwrap();
    let items = vec![activate_item(V, Some(&id)), check_item(V, Some(&id), None)];
    let mut request = batch(V, items);
    request.header.batch_error_continuation_option =
        Some(BatchErrorContinuationOption::Undo.into());
    // "reader" may ask for neither: it is told so, and nothing of what the
    // server can undo.
    let response = lab.ask_as("reader", &request);
    assert_eq!(
        answer_of(&response, 0).unwrap_err(),
        ResultReason::PermissionDenied
    );
    assert_eq!(response.batch_items.len(), 1);
    // "lab" may: the request is refused whole, each item with its line.
    let before = lab.audit().len();
    let response = lab.ask_as("lab", &request);
    for item in 0..2 {
        assert_eq!(
            answer_of(&response, item).unwrap_err(),
            ResultReason::FeatureNotSupported
        );
    }
    let lines = lab.audit();
    let said: Vec<_> = lines[before..]
        .iter()
        .map(|line| (line.0.as_str(), line.1.as_str(), line.3.as_str()))
        .collect();
    let failed = "failed: FeatureNotSupported";
    assert_eq!(
        said,
        [("lab", "Activate", failed), ("lab", "Check", failed)]
    );
    assert_eq!(lab.state(&id), State::PreActive);
    lab.settled();
}
