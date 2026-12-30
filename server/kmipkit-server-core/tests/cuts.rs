//! Every operation that writes in the journal, cut at each of its steps:
//! each write of the catalogue and each call to the backend, of the request
//! and of the task that settles what it leaves.
//!
//! Nothing here names a step. An operation is run whole first, its steps
//! are counted, and then each is cut. So an operation that gets another step
//! has it cut, and one that is new and is not in `lab::asks` fails
//! `every_operation_is_asked_and_its_steps_are_in_the_documentation`. What a
//! cut leaves in each case, and what the client is told, is in
//! `docs/journal.md` and in the tests it names.
//!
//! All of it is done in one tenant beside another that has objects with the same
//! identifiers and the same names, and operations open on them: they are never in
//! the way, and stay as they are.

mod lab;
use lab::asks::{ASKS, Ask, client, version};
use lab::authority::certifying;
use lab::*;

/// The kinds of row there are, and the test that cuts each.
const KINDS: [&str; 6] = [
    "create",
    "import",
    "replace",
    "destroy",
    "state",
    "attributes",
];

/// The steps of an operation, as it took them when nothing was cut.
#[derive(Debug, Default)]
struct Steps {
    /// The kinds of the rows it opened.
    rows: Vec<String>,
    /// How many writes of the catalogue it made, each commit one more.
    writes: u64,
    /// The calls it made to the backend.
    calls: Vec<&'static str>,
}

/// What there is of the objects that are not in `old`, in the catalogue and
/// in the backend, without what is new in each run.
fn what_there_is(lab: &Lab, old: &[String]) -> Vec<String> {
    let mut all = Vec::new();
    for (id, state, has_key) in lab.objects() {
        if old.contains(&id) {
            continue;
        }
        // As they are kept, with no operation between.
        let values = |name: &str| {
            let of = format!("WHERE name = '{name}' AND object_id = '{id}'");
            lab.texts(&format!("SELECT text_key FROM attributes {of}"))
        };
        let names = values("Name").len();
        let description = values("Description")
            .pop()
            .and_then(|mut row| row.remove(0));
        let in_the_backend = has_key.then(|| {
            let descriptions = lab.descriptions.as_ref().unwrap().lock().unwrap();
            let description = descriptions.get(&lab.stored(&id).label().0).cloned();
            drop(descriptions);
            (lab.backend_state(&id), description)
        });
        all.push(format!(
            "{:?} {state:?}, {names} names, {description:?}; in the backend {in_the_backend:?}",
            lab.stored(&id).object_type.known()
        ));
    }
    all.sort();
    all
}

fn ids(lab: &Lab) -> Vec<String> {
    lab.objects().into_iter().map(|(id, ..)| id).collect()
}

/// Asks it with nothing cut: its steps, what there was before, and what
/// there is after.
fn whole(lab: &Lab, ask: &Ask) -> (Steps, Vec<String>, Vec<String>) {
    let old = ids(lab);
    let item = (ask.item)(lab, version(ask));
    let before = what_there_is(lab, &old);
    let rows = lab.rows().len();
    lab.store.fail_at(0);
    lab.cuts.calls();
    let told = lab.one(client(ask), version(ask), item);
    let writes = lab.store.writes();
    let calls = lab.cuts.calls();
    assert!(told.is_ok(), "{:?}, {}: {told:?}", ask.operation, ask.how);
    let rows = lab.rows().into_iter().skip(rows).map(|row| row.0);
    let rows = rows.collect();
    lab.settled();
    let steps = Steps {
        rows,
        writes,
        calls,
    };
    (steps, before, what_there_is(lab, &old))
}

/// The names of the calls, each once.
fn each(calls: &[&'static str]) -> Vec<&'static str> {
    let mut each = Vec::new();
    for call in calls {
        if !each.contains(call) {
            each.push(*call);
        }
    }
    each
}

/// Makes the neighbours have what the tenant of the lab has: an object with each
/// identifier and with the same names, and no key, and an operation open on it.
fn mirrored(lab: &Lab) {
    let made = format!(
        "WITH here AS ( \
             INSERT INTO objects (tenant, id, object_type, state, owner) \
             SELECT 'default', id, 8, 1, '{NEIGHBOUR}' FROM objects WHERE tenant = '{ACME}' \
             ON CONFLICT DO NOTHING RETURNING id), \
         named AS ( \
             INSERT INTO names (tenant, name_hash, object_id) \
             SELECT 'default', name_hash, object_id FROM names \
             WHERE tenant = '{ACME}' AND object_id IN (SELECT id FROM here) \
             ON CONFLICT DO NOTHING) \
         INSERT INTO journal (tenant, object_id, kind, due_at) \
         SELECT 'default', id, 'state', clock_timestamp() + interval '1 year' FROM here"
    );
    let done = lab.catalogue.look(|client| client.batch_execute(&made));
    done.unwrap();
}

/// What the neighbours have is as [`mirrored`] left it.
fn beside_as_it_was(lab: &Lab, why: &str) {
    let touched = lab.texts(&format!(
        "SELECT j.object_id FROM journal j LEFT JOIN objects o \
             ON o.tenant = 'default' AND o.id = j.object_id AND o.version = 1 AND o.state = 1 \
             AND o.owner = '{NEIGHBOUR}' \
         WHERE j.tenant = 'default' \
             AND (o.id IS NULL OR j.phase <> 'open' OR j.attempts <> 0)"
    ));
    assert!(touched.is_empty(), "{why}: what another tenant has");
}

/// How a write of the catalogue is cut.
#[derive(Debug, Clone, Copy)]
enum Write {
    /// It is not saved.
    Lost,
    /// It is not saved, the catalogue goes with it, and then the server: what
    /// is left is for the one that starts.
    LostWithTheServer,
    /// If it is a commit it is saved, and nobody hears it.
    Unheard,
    /// The same, and the server falls.
    UnheardWithTheServer,
}

const WRITES: [Write; 4] = [
    Write::Lost,
    Write::LostWithTheServer,
    Write::Unheard,
    Write::UnheardWithTheServer,
];

impl Write {
    fn cut(self, lab: &Lab, write: u64) {
        match self {
            Write::Lost | Write::LostWithTheServer => lab.store.fail_at(write),
            _ => lab.store.lose_the_answer_at(write),
        }
        if self.falls() {
            lab.store.and_go_away();
        }
    }

    fn falls(self) -> bool {
        matches!(self, Write::LostWithTheServer | Write::UnheardWithTheServer)
    }

    fn over(self, lab: &mut Lab) {
        lab.store.fail_at(0);
        lab.store.away(false);
        if self.falls() {
            lab.restart();
        }
    }
}

/// The ways a call to the backend is cut that are not its last word: what a
/// backend refuses for good is reported, and has its own tests.
fn calls() -> [Cut; 4] {
    [
        Cut::Refused(ErrorKind::Unavailable),
        Cut::RequestLost,
        Cut::AnswerLost,
        Cut::Panic,
    ]
}

/// The ways an operation may end once everything is settled.
struct Ends {
    done: Vec<String>,
    /// And if the client was told that it failed.
    failed: Vec<Vec<String>>,
}

impl Ends {
    /// `told` is whether the client was told it was done, or `None` if the
    /// server fell with a success that may be saved: it never undoes one.
    fn check(&self, lab: &Lab, old: &[String], told: Option<bool>, why: &str) {
        lab.cuts.forget();
        lab.settled();
        beside_as_it_was(lab, why);
        let left = what_there_is(lab, old);
        let failed = self.failed.contains(&left);
        let right = match told {
            Some(true) => left == self.done,
            Some(false) => failed,
            None => failed || left == self.done,
        };
        assert!(
            right,
            "{why}: the client was told {told:?}, and there is {left:#?}"
        );
    }
}

/// The lab of this file: with an authority, so that no operation is missing.
fn a_lab() -> Lab {
    certifying(Lab::keeping().moved(), false).0
}

/// Cuts every operation that opens a row of one of these kinds.
fn cut_each(kinds: &[&str]) {
    let mut cut = 0;
    for ask in ASKS {
        let mut lab = a_lab();
        let (steps, before, done) = whole(&lab, ask);
        if !steps.rows.iter().any(|row| kinds.contains(&row.as_str())) {
            continue;
        }
        cut += 1;
        // A creation that failed is undone. The others are finished, or were
        // never begun.
        let mut failed = vec![before];
        if !matches!(steps.rows[0].as_str(), "create" | "import") {
            failed.push(done.clone());
        }
        if ask.operation == Operation::Obliterate {
            // The task finishes it as a destruction.
            let destroy = ASKS.iter().find(|ask| ask.operation == Operation::Destroy);
            failed.push(whole(&lab, destroy.unwrap()).2);
        }
        let ends = Ends { done, failed };
        let name = format!("{:?} {}", ask.operation, ask.how);
        let version = version(ask);

        // The steps of the request.
        for write in 1..=steps.writes {
            for how in WRITES {
                let old = ids(&lab);
                let item = (ask.item)(&lab, version);
                mirrored(&lab);
                how.cut(&lab, write);
                let told = lab.one("lab", version, item);
                how.over(&mut lab);
                let told = match how {
                    Write::UnheardWithTheServer if told.is_err() => None,
                    _ => Some(told.is_ok()),
                };
                let why = format!("{name}: write {write} {how:?}");
                ends.check(&lab, &old, told, &why);
            }
        }
        for call in each(&steps.calls) {
            for how in calls() {
                let why = format!("{name}: {call} {how:?}");
                let old = ids(&lab);
                let item = (ask.item)(&lab, version);
                mirrored(&lab);
                lab.cuts.next(call, how);
                let told = lab.one("lab", version, item);
                ends.check(&lab, &old, Some(told.is_ok()), &why);
            }
        }

        // And those of the task, after a call nobody knows the end of.
        for left in [Cut::AnswerLost, Cut::RequestLost] {
            let leave = |lab: &Lab| {
                let old = ids(lab);
                let item = (ask.item)(lab, version);
                mirrored(lab);
                lab.cuts.next(steps.calls.last().unwrap(), left.clone());
                let told = Some(lab.one("lab", version, item).is_ok());
                // Of several keys, those after the one that was cut were never made.
                assert_eq!(open(&lab.phases()), 1, "{name}");
                lab.later(1000);
                lab.store.fail_at(0);
                lab.cuts.calls();
                (old, told)
            };
            let (old, told) = leave(&lab);
            lab.core.pass();
            let (writes, made) = (lab.store.writes(), lab.cuts.calls());
            ends.check(&lab, &old, told, &format!("{name}: {left:?}"));
            for write in 1..=writes {
                // The two that leave the most behind.
                for how in [Write::Lost, Write::UnheardWithTheServer] {
                    let (old, told) = leave(&lab);
                    how.cut(&lab, write);
                    lab.core.pass();
                    how.over(&mut lab);
                    let why = format!("{name}: {left:?}, write {write} of the task {how:?}");
                    ends.check(&lab, &old, told, &why);
                }
            }
            for call in each(&made) {
                for how in calls() {
                    let why = format!("{name}: {left:?}, {call} of the task {how:?}");
                    let (old, told) = leave(&lab);
                    lab.cuts.next(call, how);
                    lab.core.pass();
                    ends.check(&lab, &old, told, &why);
                }
            }
        }
    }
    assert!(cut > 0, "no operation opens a row of {kinds:?}");
}

#[test]
fn a_creation_cut_at_each_step_is_whole_or_nothing() {
    cut_each(&["create"]);
}

#[test]
fn a_key_that_comes_cut_at_each_step_is_whole_or_what_there_was_is() {
    // One in the place of another has a row of each kind.
    cut_each(&["import", "replace"]);
}

#[test]
fn a_destruction_cut_at_each_step_is_finished_or_was_not_begun() {
    cut_each(&["destroy"]);
}

#[test]
fn a_change_of_state_cut_at_each_step_is_in_both_or_in_neither() {
    cut_each(&["state"]);
}

#[test]
fn a_change_of_an_attribute_cut_at_each_step_is_in_both_or_in_neither() {
    cut_each(&["attributes"]);
}

#[test]
fn every_operation_is_asked_and_its_steps_are_in_the_documentation() {
    let lab = a_lab();
    for operation in lab.core.list() {
        assert!(
            ASKS.iter().any(|ask| ask.operation == *operation),
            "{operation:?} has no line in tests/lab/asks.rs: with it, it is cut at each of its \
             steps if it writes in the journal"
        );
    }
    let mut kinds = Vec::new();
    let mut without = Vec::new();
    let mut table =
        "| Operation | Its row | Writes | Calls to the backend |\n|---|---|---|---|\n".to_owned();
    for ask in ASKS {
        let (steps, ..) = whole(&lab, ask);
        let how = match ask.how {
            "" => String::new(),
            how => format!(", {how}"),
        };
        let name = format!(
            "*{}*{how}",
            kmipkit::protocol::Enumerated::from(ask.operation)
        );
        if steps.rows.is_empty() {
            without.push(name);
            continue;
        }
        let calls: Vec<_> = steps.calls.iter().map(|call| format!("`{call}`")).collect();
        let (row, writes, calls) = (steps.rows.join("`, `"), steps.writes, calls.join(", "));
        table += &format!("| {name} | `{row}` | {writes} | {calls} |\n");
        kinds.extend(steps.rows);
    }
    table += &format!("\nWith no row, in the same lab: {}.\n", without.join("; "));
    // A kind that no test above cuts, or that nobody asks for.
    assert!(
        kinds.iter().all(|kind| KINDS.contains(&kind.as_str())),
        "{kinds:?}"
    );
    assert!(
        KINDS
            .iter()
            .all(|kind| kinds.iter().any(|made| made == kind)),
        "{kinds:?}"
    );

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/journal.md");
    let page = std::fs::read_to_string(path).unwrap();
    let (start, end) = (
        "<!-- steps: written by tests/cuts.rs -->\n",
        "<!-- end of steps -->\n",
    );
    let (head, rest) = page.split_once(start).unwrap();
    let (old, tail) = rest.split_once(end).unwrap();
    if std::env::var_os("KMIPKIT_GENERATE").is_some() {
        std::fs::write(path, [head, start, &table, end, tail].concat()).unwrap();
    } else {
        assert_eq!(
            old, table,
            "KMIPKIT_GENERATE=1 writes the table in docs/journal.md again"
        );
    }
}
