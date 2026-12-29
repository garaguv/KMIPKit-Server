//! Two nodes of one server: two cores on one catalogue and one backend
//! (docs/nodes.md). What a node does to a row of the journal that a request of
//! the other still has is in `journal.rs`.

mod lab;

use kmipkit::protocol::attributes::{CryptographicParameters, UsageLimits};
use kmipkit::protocol::operations::{EncryptRequest, EncryptResponse};
use kmipkit::spec::{BlockCipherMode, UsageLimitsUnit};
use lab::*;

const V: Version = Version::V2_1;

/// An active key that may be used `total` times.
fn limited(lab: &Lab, total: i64) -> String {
    let limits = UsageLimits {
        total,
        count: None,
        unit: UsageLimitsUnit::Object.into(),
    };
    let more = vec![Attribute::ActivationDate(5), Attribute::UsageLimits(limits)];
    lab.create_with(V, more).unwrap()
}

fn encrypt(lab: &Lab, request: EncryptRequest) -> Answer<EncryptResponse> {
    let item = RequestBatchItem::new(Operation::Encrypt, request.encode(V).unwrap());
    let fields = lab.one("lab", V, item)?;
    Ok(EncryptResponse::decode(&fields, V).unwrap())
}

fn sixteen_bytes(id: &str) -> EncryptRequest {
    let gcm = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Gcm);
    EncryptRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        cryptographic_parameters: Some(gcm),
        data: Some(b"sixteen bytes ok".to_vec().into()),
        ..EncryptRequest::default()
    }
}

/// The lines that the tasks wrote in the audit trail.
fn settled_lines(lab: &Lab) -> usize {
    let lines = lab.audit().into_iter();
    lines.filter(|line| line.1.starts_with("journal:")).count()
}

#[test]
fn a_usage_limit_is_spent_once_between_two_nodes() {
    let one = Lab::new();
    let nodes = [&one, &one.node()];
    let id = limited(&one, 20);
    let answers: Vec<Answer<()>> = std::thread::scope(|scope| {
        let uses: Vec<_> = (0..8)
            .map(|user| {
                let (node, id) = (nodes[user % 2], &id);
                scope.spawn(move || {
                    (0..5)
                        .map(|_| encrypt(node, sixteen_bytes(id)).map(drop))
                        .collect()
                })
            })
            .collect();
        let uses = uses.into_iter();
        uses.flat_map(|uses| -> Vec<_> { uses.join().unwrap() })
            .collect()
    });
    let done = answers.iter().filter(|answer| answer.is_ok()).count();
    let refused = Err(ResultReason::PermissionDenied);
    let spent = answers.iter().filter(|answer| **answer == refused).count();
    assert_eq!((done, spent), (20, 20), "{answers:?}");
    // And both know.
    for node in nodes {
        let limits = node.attributes_as("lab", V, &id, &[Tag::UsageLimits]);
        let limits = limits.unwrap();
        assert!(
            matches!(&limits[..], [Attribute::UsageLimits(limits)] if limits.count == Some(0)),
            "{limits:?}"
        );
    }
}

/// Every use of a key writes its counter, one row for all the nodes. They wait
/// for each other there: none is refused for it, and none is lost.
#[test]
fn the_uses_of_one_key_through_three_nodes_are_all_counted() {
    let one = Lab::new();
    let nodes = [&one, &one.node(), &one.node()];
    let active = vec![Attribute::ActivationDate(5)];
    let id = one.create_with(V, active).unwrap();
    std::thread::scope(|scope| {
        for client in 0..24 {
            let (node, id) = (nodes[client % 3], &id);
            scope.spawn(move || {
                for _ in 0..50 {
                    encrypt(node, sixteen_bytes(id)).unwrap();
                }
            });
        }
    });
    for node in nodes {
        let counted = node.attributes_as("lab", Version::V3_0, &id, &[Tag::EncryptCounter]);
        assert_eq!(counted.unwrap(), [Attribute::EncryptCounter(1200)]);
    }
}

/// On an empty catalogue every creation loses to every other in PostgreSQL,
/// those of another node too. None is refused for it.
#[test]
fn many_clients_of_two_nodes_on_an_empty_catalogue_are_all_attended() {
    let one = Lab::new();
    let nodes = [&one, &one.node()];
    std::thread::scope(|scope| {
        for client in 0..16 {
            let node = nodes[client % 2];
            scope.spawn(move || {
                for _ in 0..8 {
                    node.create().unwrap();
                }
            });
        }
    });
    assert_eq!(one.objects().len(), 128);
    assert_eq!(one.phases(), ["done"; 128]);
    one.settled();
}

/// A node dies with something half done. The other leaves it alone while it
/// may be alive, and then ends it, once.
#[test]
fn what_a_dead_node_left_is_ended_once_by_the_others() {
    for creates in [true, false] {
        let one = Lab::new();
        let dead = one.node();
        let id = one.create().unwrap();
        if creates {
            dead.cuts.next("create_key", Cut::AnswerLost);
            dead.create().unwrap_err();
        } else {
            dead.cuts.next("destroy_key", Cut::AnswerLost);
            dead.destroy(&id).unwrap_err();
        }
        // As a request that was cut leaves it: not due yet.
        let hours = "UPDATE journal SET due_at = now() + interval '1 minute' WHERE phase = 'open'";
        one.catalogue.client().batch_execute(hours).unwrap();
        drop(dead);
        let nodes = [&one, &one.node(), &one.node()];
        for node in nodes {
            node.core.pass();
        }
        assert_eq!(one.phases(), ["done", "open"], "it may be alive");

        one.later(120);
        for node in nodes {
            let slow = Cut::Slow(Duration::from_millis(300));
            node.cuts.next("destroy_key", slow);
        }
        std::thread::scope(|scope| {
            for node in nodes {
                scope.spawn(|| node.core.pass());
            }
        });
        let end = if creates { "undone" } else { "done" };
        assert_eq!(one.phases(), ["done", end]);
        assert_eq!(settled_lines(&one), 1, "{:?}", one.audit());
        one.settled();
    }
}

/// A task that is so slow that its time passes: another node takes the row,
/// and what the slow one finds at last is not written.
#[test]
fn a_task_whose_time_passed_does_not_end_the_row() {
    for creates in [true, false] {
        for ends in [true, false] {
            let one = Lab::new();
            let slow = one.node();
            let id = one.create().unwrap();
            if creates {
                one.cuts.next("create_key", Cut::AnswerLost);
                one.create().unwrap_err();
            } else {
                one.cuts
                    .next("destroy_key", Cut::Refused(ErrorKind::OutcomeUnknown));
                one.destroy(&id).unwrap_err();
            }
            one.later(120);
            let stopped = Stop::default();
            // It has found the key to undo, or has destroyed the one to destroy.
            let last = if creates { "find_key" } else { "destroy_key" };
            slow.cuts.next(last, Cut::Stopped(stopped.clone()));
            let left = std::thread::scope(|scope| {
                scope.spawn(|| slow.core.pass());
                stopped.wait();
                one.later(120);
                if !ends {
                    one.cuts
                        .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
                }
                one.core.pass();
                let left = one.phases();
                stopped.go();
                left
            });
            let end = match (ends, creates) {
                (false, _) => "open",
                (true, true) => "undone",
                (true, false) => "done",
            };
            assert_eq!(left, ["done", end]);
            // The slow one came back, and the row is as the other left it.
            let lines = usize::from(ends);
            assert_eq!(settled_lines(&one), lines, "{:?}", one.audit());
            assert_eq!(one.phases(), left);
            one.settled();
            assert_eq!(settled_lines(&one), 1);
        }
    }
}

/// A client with several connections has them in several nodes, and one ticket:
/// it is good in all, ends in all, and its requests are counted among all. It
/// outlives the node that gave it.
#[test]
fn a_ticket_is_good_in_every_node() {
    let one = Lab::new();
    let nodes = [&one, &one.node()];
    let ticket = nodes[0].log_in(None);
    for node in nodes {
        node.with_ticket(&ticket, create_item(V)).unwrap();
    }
    let counted = nodes[1].log_in(Some(21));
    let answers: Vec<_> = std::thread::scope(|scope| {
        let all: Vec<_> = (0..32)
            .map(|number| {
                let (node, counted) = (nodes[number % 2], &counted);
                scope.spawn(move || node.with_ticket(counted, create_item(V)))
            })
            .collect();
        all.into_iter().map(|one| one.join().unwrap()).collect()
    });
    let done = answers.iter().filter(|answer| answer.is_ok()).count();
    let spent = Err(ResultReason::UsageLimitExceeded);
    let refused = answers.iter().filter(|answer| **answer == spent).count();
    assert_eq!((done, refused), (21, 11), "{answers:?}");

    // The node that gave it is gone, and another one comes.
    let new = one.node();
    new.with_ticket(&ticket, create_item(V)).unwrap();
    new.with_ticket(&ticket, logout_item(&ticket)).unwrap();
    for node in nodes {
        let over = node.with_ticket(&ticket, create_item(V));
        assert_eq!(over, Err(ResultReason::InvalidTicket));
    }
    // With no catalogue to ask nobody comes in, and it is no wrong ticket.
    let ticket = nodes[0].log_in(None);
    nodes[0].store.away(true);
    let away = nodes[0].with_ticket(&ticket, create_item(V));
    assert_eq!(away, Err(ResultReason::GeneralFailure));
    nodes[0].store.away(false);
    nodes[0].with_ticket(&ticket, create_item(V)).unwrap();
}

/// Who listens to a node hears what is changed in any: which attributes, and
/// what replaces what, and never a value. Of a new object, nothing.
#[test]
fn who_listens_hears_every_node() {
    let one = Lab::new();
    let two = one.node();
    let listening = one.core.listen("default");
    // Any transaction of the whole PostgreSQL may delay it, of another test too.
    let heard = |count: usize| {
        let mut all = Vec::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(1050));
            one.core.hear();
            all.extend(listening.try_iter().flat_map(|one| one.to_vec()));
            if all.len() >= count {
                break;
            }
        }
        all
    };
    let comment = |text: &str| Attribute::Comment(text.to_owned());
    let id = two.create_with(V, vec![comment("the first")]).unwrap();
    assert_eq!(heard(0), []);
    two.change(&id, Change::Modify(None, comment("another")))
        .unwrap();
    two.activate(&id).unwrap();
    one.change(&id, Change::Delete(Some(comment("another")), None))
        .unwrap();
    let said: Vec<_> = heard(3)
        .into_iter()
        .map(|told| {
            assert_eq!((&told.object.0, &*told.owner), (&id, "lab"));
            assert_eq!(told.replaced, None);
            (told.changed, told.gone)
        })
        .collect();
    let names = |names: &[&str]| {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    let is = |place: usize, changed: &[&str], gone: &[&str]| {
        let mut both = said[place].clone();
        both.0.retain(|name| name != "Last Change Date");
        both.0.sort();
        assert_eq!(both, (names(changed), names(gone)));
    };
    is(0, &["Comment"], &[]);
    is(1, &["Activation Date", "State"], &[]);
    is(2, &[], &["Comment"]);
    assert_eq!(said.len(), 3);
}

/// What a page says that does not go from a node to the other.
#[test]
fn long_data_and_wrong_passwords_are_of_one_node() {
    let one = Lab::new();
    let two = one.node();
    let id = limited(&one, 5);

    // Data in several requests: the other does not know it, and it goes on
    // where it began.
    let first = EncryptRequest {
        init_indicator: Some(true),
        ..sixteen_bytes(&id)
    };
    let begun = encrypt(&one, first).unwrap().correlation_value;
    let last = || EncryptRequest {
        cryptographic_parameters: None,
        correlation_value: begun.clone(),
        final_indicator: Some(true),
        ..sixteen_bytes(&id)
    };
    let unknown = encrypt(&two, last()).unwrap_err();
    assert_eq!(unknown, ResultReason::InvalidCorrelationValue);
    encrypt(&one, last()).unwrap();

    // A user that has to wait in one, for its wrong passwords, does not in the
    // other.
    let as_the_manager = |node: &Lab, password: &str| {
        let mut request = RequestMessage::new(V, vec![create_item(V)]);
        request
            .header
            .credentials
            .push(Credential::UsernameAndPassword {
                username: "admin".to_owned(),
                password: Some(password.into()),
            });
        let answer = node.ask_as(MANAGER, &request);
        answer_of(&answer, 0).map(drop)
    };
    as_the_manager(&one, "password").unwrap();
    for _ in 0..20 {
        as_the_manager(&one, "a guess").unwrap_err();
    }
    as_the_manager(&one, "password").unwrap_err();
    as_the_manager(&two, "password").unwrap();
}
