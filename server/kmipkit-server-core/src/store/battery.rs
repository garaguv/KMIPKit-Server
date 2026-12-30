//! The battery every implementation of [`Store`] passes.
//!
//! Each check is a function that takes a way to open **one empty
//! catalogue** with the name of a plugin, and panics if a rule of the
//! [module](super) does not hold. A package that implements `Store` runs
//! them all with [`store_battery!`](crate::store_battery), which makes one
//! test of each, and gives each a catalogue of its own.

use std::sync::Barrier;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime};

use kmipkit::protocol::Enumerated;
use kmipkit::spec::{Enumeration as _, KeyFormatType, ObjectType, State};

use super::chain::{AuditKey, START, verify};
use super::{
    Attribute, AuditLine, AuditSearch, By, Change, Condition, Counted, FailingStore, Filter, Half,
    JournalEnd, JournalKind, KeptTicket, KeyClass, KeyFact, KeyRef, LookedBack, Match, Object,
    ObjectId, RequestId, Search, SearchKey, StateAt, Store, StoreError, Stored, Texts, Told,
    Transaction, UNIQUE_NAME, Waiting, WatchedStore, watched::Changes,
};

/// Opens the catalogue of the check with the name of a plugin. Every call
/// opens the same catalogue.
pub type Opener<'a> = dyn Fn(&str) -> Result<Box<dyn Store>, StoreError> + Sync + 'a;

/// Makes one test of each check of the battery.
///
/// `$with_catalogue` is a function `fn(check: fn(&Opener<'_>))`: it makes
/// an empty catalogue, calls `check` with the way to open it, and removes
/// it.
#[macro_export]
macro_rules! store_battery {
    ($with_catalogue:path) => {
        $crate::store_battery!(@tests $with_catalogue:
            an_object_comes_back_as_it_went,
            an_identifier_is_used_once_in_a_tenant,
            a_change_names_the_version_it_read,
            two_changes_at_once_one_wins,
            a_rule_checked_twice_at_once_passes_once,
            a_name_is_of_one_object,
            a_tenant_has_one_half_of_a_key,
            a_removed_object_leaves_its_audit,
            tenants_are_apart,
            a_tenant_is_added_once_and_nothing_goes_to_one_that_is_closed,
            a_creation_and_the_end_of_its_tenant_do_not_cross,
            the_objects_of_a_tenant_are_forgotten_and_no_others,
            a_search_matches_every_condition,
            a_search_is_of_its_owners_and_in_pages,
            a_search_counts_the_state_as_the_dates_say,
            whoever_operates_the_server_finds_the_objects_of_every_client,
            whoever_operates_the_server_filters_the_objects,
            text_from_outside_is_never_a_statement,
            a_value_is_stored_whole_or_refused,
            object_audit_and_journal_are_saved_together_or_not_at_all,
            a_step_that_fails_ends_the_transaction,
            the_journal_has_one_operation_open_per_object,
            the_journal_waits_and_looks_again,
            the_open_rows_of_the_journal_are_all_read_in_pages,
            a_row_of_the_journal_is_taken_by_one,
            the_turn_is_of_one_and_nobody_waits_for_it_for_ever,
            two_servers_that_count_the_same_wait_and_neither_loses,
            a_ticket_is_the_same_for_every_server_until_it_is_over,
            a_user_has_no_more_tickets_than_its_most,
            the_last_use_of_a_ticket_is_of_one,
            the_good_tickets_of_a_client_come_in_the_order_they_end,
            audit_lines_stay_as_written,
            the_uses_of_an_object_add_up_and_go_with_it,
            the_audit_is_one_chain_whoever_writes_it,
            the_audit_is_gone_back_through_by_what_is_asked,
            a_catalogue_belongs_to_one_plugin,
            opened_at_once_it_is_made_once,
            the_objects_with_a_key_come_in_pages_and_their_keys_are_known,
            a_catalogue_that_stayed_in_its_place_was_not_restored,
            what_waits_is_counted_with_its_oldest,
            a_listener_hears_what_is_saved_from_then_on,
        );
    };
    (@tests $with_catalogue:path: $($check:ident,)*) => {
        $(
            #[test]
            fn $check() {
                $with_catalogue($crate::store::battery::$check);
            }
        )*
    };
}

const PLUGIN: &str = "battery";
const TENANT: &str = "default";
const OTHER_TENANT: &str = "other";

fn id(text: &str) -> ObjectId {
    ObjectId(text.to_owned())
}

/// A symmetric key that a plugin keeps.
fn key(name: &str) -> Object {
    Object {
        id: id(name),
        object_type: Enumerated::Known(ObjectType::SymmetricKey),
        state: Enumerated::Known(State::PreActive),
        owner: "alice".to_owned(),
        key: Some(KeyRef(vec![1, 0, 2, 0, 3])),
        class: Some(KeyClass::Symmetric),
        format: None,
        public: None,
        label: None,
        attributes: Vec::new(),
    }
}

fn text(name: &str, value: &str) -> Attribute {
    Attribute {
        name: name.to_owned(),
        value: value.as_bytes().to_vec(),
        key: SearchKey::Text(value.to_owned()),
    }
}

fn number(name: &str, value: i64) -> Attribute {
    Attribute {
        name: name.to_owned(),
        value: value.to_be_bytes().to_vec(),
        key: SearchKey::Number(value),
    }
}

fn condition(name: &str, matches: Match) -> Condition {
    Condition {
        name: name.to_owned(),
        matches,
    }
}

fn line(object: &ObjectId, outcome: Option<&str>) -> AuditLine {
    AuditLine {
        request: RequestId([7; 16]),
        client: Some("alice".to_owned()),
        user: Some("ana".to_owned()),
        door: Some("tls ttlv".to_owned()),
        operation: "Create".to_owned(),
        object: Some(object.clone()),
        outcome: outcome.map(str::to_owned),
    }
}

/// One transaction, committed if `work` succeeds.
fn change<T>(
    store: &dyn Store,
    work: impl FnOnce(&mut dyn Transaction) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let mut transaction = store.begin()?;
    let value = work(transaction.as_mut())?;
    transaction.commit()?;
    Ok(value)
}

fn read(store: &dyn Store, tenant: &str, id: &ObjectId) -> Option<Stored> {
    change(store, |t| t.object(tenant, id)).expect("reading an object")
}

fn insert(store: &dyn Store, tenant: &str, object: &Object) {
    change(store, |t| t.insert_object(tenant, object)).expect("adding an object");
}

/// A search of the objects of `alice`, who owns those of [`key`].
fn search(conditions: &[Condition]) -> Search {
    Search {
        owners: vec!["alice".to_owned()],
        conditions: conditions.to_vec(),
        limit: 100,
        ..Search::default()
    }
}

fn find(store: &dyn Store, tenant: &str, conditions: &[Condition]) -> Vec<ObjectId> {
    find_all(store, tenant, &search(conditions))
}

fn find_all(store: &dyn Store, tenant: &str, search: &Search) -> Vec<ObjectId> {
    change(store, |t| t.find_objects(tenant, search)).expect("searching")
}

/// The identifiers a search finds, as texts.
fn found(store: &dyn Store, search: &Search) -> Vec<String> {
    let found = find_all(store, TENANT, search);
    found.into_iter().map(|id| id.0).collect()
}

/// With its two tenants.
fn open(opener: &Opener<'_>) -> Box<dyn Store> {
    let store = opener(PLUGIN).expect("opening the catalogue");
    match change(store.as_ref(), |t| t.add_tenant(OTHER_TENANT)) {
        Ok(()) | Err(StoreError::AlreadyExists) => store,
        Err(error) => panic!("adding a tenant: {error}"),
    }
}

/// Every field and every attribute comes back equal: any Unicode, long
/// values, zero bytes, and numbers at both ends of what KMIP can write.
pub fn an_object_comes_back_as_it_went(opener: &Opener<'_>) {
    let store = open(opener);
    let long = "long name, ñ 鍵 🔑 \u{202e}rtl\u{301} ".repeat(40_000);
    assert!(long.len() > 1 << 20);
    let mut full = key("full");
    full.format = Some(Enumerated::Known(KeyFormatType::Raw));
    full.public = Some(vec![0, 1, 0, 255]);
    full.attributes = vec![
        text("Name", "clave ñ 鍵 🔑"),
        text("Name", "a second name"),
        text("Name", &long),
        text("Empty", ""),
        number("Activation Date", i64::MIN),
        number("Deactivation Date", i64::MAX),
        Attribute {
            name: "x-opaque".to_owned(),
            value: vec![0; 1 << 20],
            key: SearchKey::None,
        },
    ];
    insert(store.as_ref(), TENANT, &full);
    let stored = read(store.as_ref(), TENANT, &full.id).expect("the object is there");
    assert_eq!(stored.version, 1);
    assert!(stored.object == full, "the object came back changed");
    assert_eq!(
        find(
            store.as_ref(),
            TENANT,
            &[condition("Name", Match::Text(long))]
        ),
        [full.id.clone()]
    );

    // An object the catalogue keeps whole: no reference, an extension value.
    let certificate = Object {
        id: id("certificate"),
        object_type: Enumerated::Unknown(0x8000_0001),
        state: Enumerated::Known(State::Active),
        owner: "bob".to_owned(),
        key: None,
        class: None,
        format: None,
        public: Some(vec![0x30, 0x82]),
        label: Some(id("another name")),
        attributes: Vec::new(),
    };
    insert(store.as_ref(), TENANT, &certificate);
    assert_eq!(
        read(store.as_ref(), TENANT, &certificate.id).map(|stored| stored.object),
        Some(certificate)
    );
    // By its label, which is its identifier only when it has no other.
    let labelled = |label| change(store.as_ref(), |t| t.labelled(&id(label)));
    let of = |name: &str| Ok(Some((TENANT.to_owned(), id(name))));
    assert_eq!(labelled("another name"), of("certificate"));
    assert_eq!(labelled("certificate"), Ok(None));
    assert_eq!(labelled(&full.id.0), of(&full.id.0));
    let identified = |name| change(store.as_ref(), |t| t.identified(&id(name))).expect("asked");
    assert_eq!(
        identified("certificate"),
        [(TENANT.to_owned(), id("certificate"))]
    );
    assert_eq!(identified("another name"), []);
    // An object of another tenant with that identifier, and no key: the client
    // of an Import chose it.
    let mut namesake = key(&full.id.0);
    namesake.key = None;
    insert(store.as_ref(), OTHER_TENANT, &namesake);
    assert_eq!(identified(&full.id.0).len(), 2);
    assert_eq!(labelled(&full.id.0), of(&full.id.0));
    assert_eq!(read(store.as_ref(), TENANT, &id("absent")), None);
}

/// An identifier names one object of a tenant, and another one of another.
pub fn an_identifier_is_used_once_in_a_tenant(opener: &Opener<'_>) {
    let store = open(opener);
    let first = key("once");
    insert(store.as_ref(), TENANT, &first);
    let mut second = key("once");
    second.owner = "mallory".to_owned();
    assert_eq!(
        change(store.as_ref(), |t| t.insert_object(TENANT, &second)),
        Err(StoreError::AlreadyExists)
    );
    assert_eq!(read(store.as_ref(), OTHER_TENANT, &id("once")), None);
    insert(store.as_ref(), OTHER_TENANT, &second);
    for (tenant, object) in [(TENANT, first), (OTHER_TENANT, second)] {
        let there = read(store.as_ref(), tenant, &object.id);
        assert_eq!(there.map(|stored| stored.object), Some(object));
    }
}

/// A change with an old version is refused and changes nothing; with the
/// current one it replaces the fields and all the attributes.
pub fn a_change_names_the_version_it_read(opener: &Opener<'_>) {
    let store = open(opener);
    let mut object = key("versions");
    object.attributes = vec![text("Name", "before"), number("Length", 256)];
    insert(store.as_ref(), TENANT, &object);

    let mut changed = object.clone();
    changed.state = Enumerated::Known(State::Active);
    changed.key = Some(KeyRef(vec![2, 9, 9]));
    changed.label = Some(id("another key"));
    changed.attributes = vec![text("Name", "after")];
    change(store.as_ref(), |t| t.replace_object(TENANT, 1, &changed)).expect("the first change");
    assert_eq!(
        read(store.as_ref(), TENANT, &object.id),
        Some(Stored {
            version: 2,
            object: changed.clone()
        })
    );

    // Someone who read version 1 comes late.
    let mut late = object.clone();
    late.owner = "late".to_owned();
    for version in [1, 3, 0, u64::MAX] {
        assert_eq!(
            change(store.as_ref(), |t| t.replace_object(TENANT, version, &late)),
            Err(StoreError::Conflict),
            "version {version}"
        );
        assert_eq!(
            change(store.as_ref(), |t| t
                .delete_object(TENANT, version, &late.id)),
            Err(StoreError::Conflict),
            "version {version}"
        );
    }
    assert_eq!(
        read(store.as_ref(), TENANT, &object.id),
        Some(Stored {
            version: 2,
            object: changed
        })
    );
    assert_eq!(
        change(store.as_ref(), |t| t.replace_object(
            TENANT,
            1,
            &key("absent")
        )),
        Err(StoreError::NotFound)
    );
    assert_eq!(
        change(store.as_ref(), |t| t.delete_object(
            TENANT,
            1,
            &id("absent")
        )),
        Err(StoreError::NotFound)
    );
}

/// Two changes at once to one object: one wins, the other is told, and
/// what is stored is what the winner wrote.
pub fn two_changes_at_once_one_wins(opener: &Opener<'_>) {
    let store = open(opener);
    let object = key("contended");
    insert(store.as_ref(), TENANT, &object);
    let by = |owner: &str| {
        let mut changed = object.clone();
        changed.owner = owner.to_owned();
        changed.attributes = vec![text("Name", owner)];
        changed
    };

    // Both read the same version, in transactions that are open at once.
    let mut first = store.begin().expect("begin");
    let mut second = store.begin().expect("begin");
    let read_by_first = first
        .object(TENANT, &object.id)
        .expect("read")
        .expect("there");
    let read_by_second = second
        .object(TENANT, &object.id)
        .expect("read")
        .expect("there");
    assert_eq!(read_by_first.version, read_by_second.version);
    first
        .replace_object(TENANT, read_by_first.version, &by("first"))
        .expect("the first change");
    first.commit().expect("the first commit");
    let outcome = second
        .replace_object(TENANT, read_by_second.version, &by("second"))
        .and_then(|()| second.commit());
    assert_eq!(outcome, Err(StoreError::Conflict));
    assert_eq!(
        read(store.as_ref(), TENANT, &object.id),
        Some(Stored {
            version: 2,
            object: by("first")
        })
    );

    // And from threads, as requests arrive: of eight that read version 2,
    // one changes it.
    const THREADS: usize = 8;
    let barrier = Barrier::new(THREADS);
    let outcomes: Vec<Result<(), StoreError>> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|number| {
                let (store, barrier, by) = (&store, &barrier, &by);
                scope.spawn(move || {
                    let mut transaction = store.begin()?;
                    let stored = transaction.object(TENANT, &id("contended"))?;
                    let version = stored.expect("there").version;
                    barrier.wait();
                    transaction.replace_object(
                        TENANT,
                        version,
                        &by(&format!("thread {number}")),
                    )?;
                    transaction.commit()
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().expect("a thread of the check"))
            .collect()
    });
    let winners: Vec<usize> = (0..THREADS).filter(|&n| outcomes[n].is_ok()).collect();
    assert_eq!(winners.len(), 1, "{outcomes:?}");
    for outcome in &outcomes {
        assert!(
            matches!(outcome, Ok(()) | Err(StoreError::Conflict)),
            "{outcomes:?}"
        );
    }
    assert_eq!(
        read(store.as_ref(), TENANT, &object.id),
        Some(Stored {
            version: 3,
            object: by(&format!("thread {}", winners[0]))
        })
    );
}

/// What a transaction read stays true until it commits: two that check
/// "nobody has this label" and then take the label cannot both commit.
/// (A label is an attribute the catalogue knows nothing of: the rule of
/// a *Name* is its own, [`a_name_is_of_one_object`].)
pub fn a_rule_checked_twice_at_once_passes_once(opener: &Opener<'_>) {
    let store = open(opener);
    let by_name = [condition("Label", Match::Text("unique".to_owned()))];
    let nobody_has_it = search(&by_name);
    let named = |identifier: &str| {
        let mut object = key(identifier);
        object.attributes = vec![text("Label", "unique")];
        object
    };

    let mut first = store.begin().expect("begin");
    let mut second = store.begin().expect("begin");
    assert_eq!(first.find_objects(TENANT, &nobody_has_it), Ok(Vec::new()));
    assert_eq!(second.find_objects(TENANT, &nobody_has_it), Ok(Vec::new()));
    first
        .insert_object(TENANT, &named("first"))
        .expect("the first takes the name");
    first.commit().expect("the first commit");
    let outcome = second
        .insert_object(TENANT, &named("second"))
        .and_then(|()| second.commit());
    assert_eq!(outcome, Err(StoreError::Conflict));
    assert_eq!(find(store.as_ref(), TENANT, &by_name), [id("first")]);
}

/// Rule 9: of the two halves of a key, a tenant has the private one or trusts the public one,
/// whatever becomes of its objects; and what was compromised stays so.
pub fn a_tenant_has_one_half_of_a_key(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    let half = |identifier: &str, kind: ObjectType, hash: &str, trusted: bool| {
        let mut object = key(identifier);
        object.object_type = kind.into();
        object.attributes = vec![text("y:Public Key Hash", hash)];
        if trusted {
            object.attributes.push(Attribute {
                name: "KMIPKit:TrustedForWrapping".to_owned(),
                value: vec![1],
                key: SearchKey::Number(1),
            });
        }
        object
    };
    let (private, public) = (ObjectType::PrivateKey, ObjectType::PublicKey);
    let add = |object: &Object| change(store, |t| t.insert_object(TENANT, object));
    let replace = |object: &Object| {
        let version = read(store, TENANT, &object.id).expect("there").version;
        change(store, |t| t.replace_object(TENANT, version, object))
    };
    let remove = |identifier: &str| {
        let version = read(store, TENANT, &id(identifier)).expect("there").version;
        change(store, |t| t.delete_object(TENANT, version, &id(identifier))).expect("gone");
    };
    let known = |hash: &str| change(store, |t| t.key_fact(TENANT, hash)).expect("a fact");
    let other = Err(StoreError::OtherHalf);

    // The private one first.
    assert_eq!(add(&half("mine", private, "a", false)), Ok(()));
    assert_eq!(add(&half("its public", public, "a", false)), Ok(()));
    assert_eq!(replace(&half("its public", public, "a", true)), other);
    remove("mine");
    assert_eq!(replace(&half("its public", public, "a", true)), other);
    assert_eq!(known("a").half, Some(Half::Private));
    // The public one: as a new object, and in the place of another.
    assert_eq!(add(&half("theirs", public, "b", false)), Ok(()));
    assert_eq!(known("b"), KeyFact::default());
    assert_eq!(replace(&half("theirs", public, "b", true)), Ok(()));
    assert_eq!(add(&half("late", private, "b", false)), other);
    assert_eq!(add(&half("late", private, "c", false)), Ok(()));
    assert_eq!(replace(&half("late", private, "b", false)), other);
    remove("theirs");
    assert_eq!(add(&half("later", private, "b", false)), other);
    assert_eq!(read(store, TENANT, &id("later")), None);
    // Of another tenant, it is another place.
    let elsewhere = half("elsewhere", private, "b", false);
    insert(store, OTHER_TENANT, &elsewhere);

    // Who has only the public key ends nothing; who has the private one does, in any order.
    let compromised = |mut object: Object| {
        object.state = State::Compromised.into();
        object
    };
    let mut of_another = compromised(half("a copy", public, "c", false));
    of_another.owner = "mallory".to_owned();
    assert_eq!(add(&of_another), Ok(()));
    assert!(!known("c").revoked);
    assert_eq!(add(&compromised(half("own", public, "c", false))), Ok(()));
    assert!(known("c").revoked);
    assert_eq!(
        add(&compromised(half("before", public, "d", false))),
        Ok(())
    );
    assert!(!known("d").revoked);
    assert_eq!(add(&half("after", private, "d", false)), Ok(()));
    assert!(known("d").revoked);
    for gone in ["before", "after"] {
        remove(gone);
    }
    assert!(known("d").revoked);

    // What a hash was made for.
    let made_for = |what: &str| change(store, |t| t.made_for(TENANT, "e", what));
    assert_eq!(made_for("one"), Ok(()));
    assert_eq!(made_for("one"), Ok(()));
    assert_eq!(made_for("other"), Err(StoreError::OtherUse));
    let page = |kind| store.with_no_hash(TENANT, kind, None, 10).expect("a page");
    let mut none = key("with no hash");
    none.object_type = private.into();
    insert(store, TENANT, &none);
    assert_eq!(page(private), [id("with no hash")]);
    assert!(page(public).is_empty());
}

/// Rule 7: a name is of one object of its tenant that is not destroyed,
/// whoever owns it, and it is the catalogue that sees to it.
pub fn a_name_is_of_one_object(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    let named = |identifier: &str, owner: &str, names: &[&str]| {
        let mut object = key(identifier);
        object.owner = owner.to_owned();
        object.attributes = names.iter().map(|name| text(UNIQUE_NAME, name)).collect();
        object
    };
    let taken = |tenant: &str, name: &str| change(store, |t| t.name_taken(tenant, name)).unwrap();
    let replace = |object: &Object| {
        let version = read(store, TENANT, &object.id).expect("there").version;
        change(store, |t| t.replace_object(TENANT, version, object))
    };

    insert(store, TENANT, &named("first", "alice", &["a", "b"]));
    assert!(taken(TENANT, "a") && taken(TENANT, "b") && !taken(TENANT, "c"));
    // Of another owner too, and nothing of the transaction is saved.
    let second = named("second", "mallory", &["c", "b"]);
    assert_eq!(
        change(store, |t| t.insert_object(TENANT, &second)),
        Err(StoreError::NameTaken)
    );
    assert_eq!(read(store, TENANT, &second.id), None);
    assert!(!taken(TENANT, "c"));
    // Nor twice in one object.
    let twice = named("twice", "alice", &["d", "d"]);
    assert_eq!(
        change(store, |t| t.insert_object(TENANT, &twice)),
        Err(StoreError::NameTaken)
    );
    // Another tenant has its own names, and the same text in another
    // attribute is no name.
    insert(store, OTHER_TENANT, &named("theirs", "alice", &["a"]));
    assert!(!taken(OTHER_TENANT, "b"));
    let mut other = key("other");
    other.attributes = vec![text("Comment", "a")];
    insert(store, TENANT, &other);

    // A change keeps the names of the object, takes one that is free and
    // not one that is taken.
    insert(store, TENANT, &named("third", "alice", &["c"]));
    assert_eq!(replace(&named("third", "alice", &["c", "e"])), Ok(()));
    assert_eq!(
        replace(&named("third", "alice", &["c", "a"])),
        Err(StoreError::NameTaken)
    );
    let kept = read(store, TENANT, &id("third")).expect("there").object;
    assert_eq!(kept, named("third", "alice", &["c", "e"]));
    assert!(taken(TENANT, "e"));
    // A name that is left is free.
    assert_eq!(replace(&named("third", "alice", &["c"])), Ok(()));
    assert!(!taken(TENANT, "e"));

    // An object that is destroyed keeps its attributes and frees its
    // names; one that is removed frees them too.
    let mut destroyed = named("first", "alice", &["a", "b"]);
    destroyed.state = Enumerated::Known(State::Destroyed);
    destroyed.key = None;
    assert_eq!(replace(&destroyed), Ok(()));
    assert!(!taken(TENANT, "a"));
    assert_eq!(replace(&named("third", "alice", &["c", "a"])), Ok(()));
    let by_name = [condition(UNIQUE_NAME, Match::Text("a".to_owned()))];
    let mut found = find(store, TENANT, &by_name);
    found.sort();
    assert_eq!(found, [id("first"), id("third")]);
    let version = read(store, TENANT, &id("third")).expect("there").version;
    change(store, |t| t.delete_object(TENANT, version, &id("third"))).expect("removed");
    assert!(!taken(TENANT, "a") && !taken(TENANT, "c"));

    // Two at once, neither of which looked: one is saved.
    let barrier = Barrier::new(2);
    let outcomes: Vec<Result<(), StoreError>> = std::thread::scope(|scope| {
        let racers: Vec<_> = ["one", "two"]
            .into_iter()
            .map(|identifier| {
                let object = named(identifier, "alice", &["raced"]);
                let barrier = &barrier;
                scope.spawn(move || {
                    let mut transaction = store.begin()?;
                    barrier.wait();
                    transaction.insert_object(TENANT, &object)?;
                    transaction.commit()
                })
            })
            .collect();
        let joined = racers
            .into_iter()
            .map(|racer| racer.join().expect("joined"));
        joined.collect()
    });
    let saved = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
    assert_eq!(saved, 1, "{outcomes:?}");
    let lost = outcomes.iter().find(|outcome| outcome.is_err());
    assert!(
        matches!(
            lost,
            Some(Err(StoreError::NameTaken | StoreError::Conflict))
        ),
        "{outcomes:?}"
    );
    let by_name = [condition(UNIQUE_NAME, Match::Text("raced".to_owned()))];
    assert_eq!(find(store, TENANT, &by_name).len(), 1);
}

/// Removing an object removes its attributes, and leaves its audit lines.
pub fn a_removed_object_leaves_its_audit(opener: &Opener<'_>) {
    let store = open(opener);
    let mut object = key("removed");
    object.attributes = vec![text("Name", "gone")];
    change(store.as_ref(), |t| {
        t.insert_object(TENANT, &object)?;
        t.audit(TENANT, &[line(&object.id, Some("Success"))])
    })
    .expect("adding it");
    change(store.as_ref(), |t| t.delete_object(TENANT, 1, &object.id)).expect("removing it");

    assert_eq!(read(store.as_ref(), TENANT, &object.id), None);
    let by_name = [condition("Name", Match::Text("gone".to_owned()))];
    assert_eq!(find(store.as_ref(), TENANT, &by_name), Vec::new());
    let audit = change(store.as_ref(), |t| t.audit_of_object(TENANT, &object.id)).expect("audit");
    assert_eq!(audit.len(), 1);
    // The identifier is free again, and the old attributes do not return.
    insert(store.as_ref(), TENANT, &key("removed"));
    assert_eq!(
        read(store.as_ref(), TENANT, &object.id).map(|stored| stored.object),
        Some(key("removed"))
    );
}

/// What belongs to one tenant is not there for another: not read, not
/// found, not changed, not removed, in objects, journal and audit.
pub fn tenants_are_apart(opener: &Opener<'_>) {
    let store = open(opener);
    let mut object = key("of-default");
    object.attributes = vec![text("Name", "shared name")];
    let entry = change(store.as_ref(), |t| {
        t.insert_object(TENANT, &object)?;
        t.audit(TENANT, &[line(&object.id, None)])?;
        t.journal_open(
            TENANT,
            &object.id,
            None,
            JournalKind::Create,
            Duration::ZERO,
        )
    })
    .expect("the object of one tenant");

    let other = store.as_ref();
    assert_eq!(read(other, OTHER_TENANT, &object.id), None);
    assert_eq!(find(other, OTHER_TENANT, &[]), Vec::new());
    let by_name = [condition("Name", Match::Text("shared name".to_owned()))];
    assert_eq!(find(other, OTHER_TENANT, &by_name), Vec::new());
    let mut stolen = object.clone();
    stolen.owner = "mallory".to_owned();
    assert_eq!(
        change(other, |t| t.replace_object(OTHER_TENANT, 1, &stolen)),
        Err(StoreError::NotFound)
    );
    assert_eq!(
        change(other, |t| t.delete_object(OTHER_TENANT, 1, &object.id)),
        Err(StoreError::NotFound)
    );
    assert_eq!(
        change(other, |t| t.audit_of_object(OTHER_TENANT, &object.id)),
        Ok(Vec::new())
    );
    assert_eq!(
        change(other, |t| t.journal_open_on(OTHER_TENANT, &object.id)),
        Ok(None)
    );
    assert_eq!(
        change(other, |t| t.journal_close(
            OTHER_TENANT,
            entry,
            JournalEnd::Done,
            None
        )),
        Err(StoreError::NotFound)
    );
    assert_eq!(
        change(other, |t| t.journal_retry(
            OTHER_TENANT,
            entry,
            "no",
            Duration::ZERO
        )),
        Err(StoreError::NotFound)
    );

    // And the other has one with the same identifier and the same name, which
    // is another in everything that is done to it.
    let mut theirs = object.clone();
    theirs.attributes.push(number("n", 7));
    let entry_of_theirs = change(other, |t| {
        t.insert_object(OTHER_TENANT, &theirs)?;
        t.audit(OTHER_TENANT, &[line(&theirs.id, Some("theirs"))])?;
        t.count(OTHER_TENANT, &[(theirs.id.clone(), "Encrypt Counter", 3)])?;
        let kind = JournalKind::State;
        t.journal_open(OTHER_TENANT, &theirs.id, None, kind, Duration::ZERO)
    })
    .expect("the object of the other tenant");
    assert_ne!(entry_of_theirs, entry);
    let sevens = [condition("n", Match::Number(7))];
    assert_eq!(find(other, OTHER_TENANT, &sevens), [id("of-default")]);
    assert_eq!(find(other, TENANT, &sevens), Vec::new());
    assert_eq!(find(other, OTHER_TENANT, &by_name).len(), 1);
    let counted = |tenant| change(other, |t| t.counted(tenant, &theirs.id)).expect("counters");
    assert_eq!((counted(TENANT).len(), counted(OTHER_TENANT).len()), (0, 1));
    change(other, |t| {
        t.journal_close(OTHER_TENANT, entry_of_theirs, JournalEnd::Done, None)?;
        let lines = t.audit_of_object(OTHER_TENANT, &theirs.id)?;
        assert_eq!(lines.len(), 1);
        let mut changed = theirs.clone();
        changed.attributes.clear();
        t.replace_object(OTHER_TENANT, 1, &changed)
    })
    .expect("a change of theirs");
    assert!(change(other, |t| t.name_taken(TENANT, "shared name")).expect("asked"));
    assert!(!change(other, |t| t.name_taken(OTHER_TENANT, "shared name")).expect("asked"));
    change(other, |t| t.delete_object(OTHER_TENANT, 2, &theirs.id)).expect("removed");

    // Nothing of it changed for its own tenant.
    assert_eq!(
        read(store.as_ref(), TENANT, &object.id),
        Some(Stored { version: 1, object })
    );
    assert_eq!(find(store.as_ref(), TENANT, &by_name), [id("of-default")]);
    let open_entry = change(store.as_ref(), |t| {
        t.journal_open_on(TENANT, &id("of-default"))
    })
    .expect("the journal")
    .expect("still open");
    assert_eq!((open_entry.id, open_entry.attempts), (entry, 0));
    // The server's task is the one that sees every tenant, with its name.
    let due = change(store.as_ref(), |t| t.journal_due_all_tenants(10)).expect("due");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].tenant, TENANT);
}

/// A tenant is one of those that were added, once and for ever, and only one
/// that is not closed has something new.
pub fn a_tenant_is_added_once_and_nothing_goes_to_one_that_is_closed(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    let add = |name: &str| change(store, |t| t.add_tenant(name));
    let close = |name: &str| change(store, |t| t.close_tenant(name));
    let create = |tenant: &str, name: &str| {
        let hour = Duration::from_secs(3600);
        let opened = change(store, |t| {
            t.journal_open(tenant, &id(name), None, JournalKind::Create, hour)
        });
        let added = change(store, |t| t.insert_object(tenant, &key(name)));
        (opened.map(drop), added)
    };
    let refused = (Err(StoreError::NoTenant), Err(StoreError::NoTenant));
    assert_eq!(create("acme", "a"), refused);
    assert_eq!(close("acme"), Err(StoreError::NotFound));
    assert_eq!(add("acme"), Ok(()));
    assert_eq!(add("acme"), Err(StoreError::AlreadyExists));
    assert_eq!(add(TENANT), Err(StoreError::AlreadyExists));
    assert_eq!(create("acme", "a"), (Ok(()), Ok(())));
    let ticket = ticket(1, None, None);
    let hour = Duration::from_secs(3600);
    for tenant in ["acme", TENANT] {
        let kept = change(store, |t| t.keep_ticket(tenant, &ticket, hour, hour, 4));
        assert_eq!(kept, Ok(true));
    }

    let before = store.tenants().expect("the tenants");
    let names: Vec<_> = before.iter().map(|one| one.name.as_str()).collect();
    assert_eq!(names, [TENANT, OTHER_TENANT, "acme"]);
    assert!(before.iter().all(|one| one.closed.is_none()));
    assert_eq!(close("acme"), Ok(()));
    let closed = store.tenants().expect("the tenants")[2].closed;
    assert!(closed.is_some_and(|closed| closed >= before[2].added));
    // Again: it is as it was.
    assert_eq!(close("acme"), Ok(()));
    assert_eq!(store.tenants().expect("the tenants")[2].closed, closed);
    assert_eq!(add("acme"), Err(StoreError::AlreadyExists));

    assert_eq!(create("acme", "b"), refused);
    assert_eq!(create(TENANT, "b"), (Ok(()), Ok(())));
    let has_ticket = |tenant| change(store, |t| t.ticket(tenant, &ticket.value)).expect("asked");
    assert!(has_ticket("acme").is_none() && has_ticket(TENANT).is_some());
    // What it has can still be read, changed and destroyed.
    let object = read(store, "acme", &id("a")).expect("there").object;
    let row = change(store, |t| t.journal_open_on("acme", &id("a")));
    let row = row.expect("the journal").expect("open").id;
    let destroyed = change(store, |t| {
        t.journal_close("acme", row, JournalEnd::Done, None)?;
        t.journal_open("acme", &id("a"), None, JournalKind::Destroy, hour)?;
        t.audit("acme", &[line(&id("a"), None)])?;
        t.replace_object("acme", 1, &object)
    });
    assert_eq!(destroyed, Ok(()));
}

/// Of a creation and the end of its tenant at once, whatever each has read, one
/// is saved and the other is told: a tenant that was closed has nothing new.
pub fn a_creation_and_the_end_of_its_tenant_do_not_cross(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    for creates_first in [true, false] {
        let tenant = format!("closing-{creates_first}");
        change(store, |t| t.add_tenant(&tenant)).expect("a tenant");
        let mut creates = store.begin().expect("begin");
        let mut ends = store.begin().expect("begin");
        assert_eq!(creates.object(&tenant, &id("a")), Ok(None));
        // Who removes a tenant has looked at what it has.
        let had = ends.forget_objects(&tenant, true, 10);
        assert_eq!(had, Ok(Vec::new()));
        let created = creates.insert_object(&tenant, &key("a"));
        let ended = ends.close_tenant(&tenant);
        assert_eq!((created, ended), (Ok(()), Ok(())));
        let saved = match creates_first {
            true => (creates.commit(), ends.commit()),
            false => {
                let ended = ends.commit();
                (creates.commit(), ended)
            }
        };
        assert!(saved.0.is_ok() != saved.1.is_ok(), "{saved:?}");
        let closed = store.tenants().expect("the tenants");
        let closed = closed
            .iter()
            .any(|one| one.name == tenant && one.closed.is_some());
        let created = read(store, &tenant, &id("a")).is_some();
        assert!(closed != created, "closed {closed}, created {created}");
    }
    // Nor when the tenant is closed in one transaction and looked at in others, as
    // its removal does: one that began before, and saw it open, is not saved after
    // somebody saw that nothing is left.
    change(store, |t| t.add_tenant("closed-before")).expect("a tenant");
    let mut creates = store.begin().expect("begin");
    let created = creates.insert_object("closed-before", &key("a"));
    assert_eq!(created, Ok(()));
    change(store, |t| t.close_tenant("closed-before")).expect("closed");
    let left = change(store, |t| t.forget_objects("closed-before", false, 10));
    assert_eq!(left, Ok(Vec::new()));
    assert_eq!(creates.commit(), Err(StoreError::Conflict));
    assert_eq!(read(store, "closed-before", &id("a")), None);
    // The same of a creation that has no object yet: it is counted, or is not saved.
    let opens = |t: &mut dyn Transaction, tenant: &str| {
        t.journal_open(tenant, &id("a"), None, JournalKind::Create, Duration::ZERO)
    };
    change(store, |t| t.add_tenant("begun-before")).expect("a tenant");
    change(store, |t| opens(t, "begun-before")).expect("a row");
    change(store, |t| t.close_tenant("begun-before")).expect("closed");
    let left = change(store, |t| t.tenant_has("begun-before"));
    assert_eq!(left, Ok((0, 0, 1)));
    change(store, |t| t.add_tenant("begins-late")).expect("a tenant");
    let mut creates = store.begin().expect("begin");
    opens(&mut *creates, "begins-late").expect("a row");
    change(store, |t| t.close_tenant("begins-late")).expect("closed");
    let left = change(store, |t| t.tenant_has("begins-late"));
    assert_eq!(left, Ok((0, 0, 0)));
    assert_eq!(creates.commit(), Err(StoreError::Conflict));
}

/// The objects of a tenant are removed by pieces, first those with no key, and
/// those of another with the same identifiers stay.
pub fn the_objects_of_a_tenant_are_forgotten_and_no_others(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    for tenant in [TENANT, OTHER_TENANT] {
        for name in ["a", "b", "busy"] {
            insert(store, tenant, &key(name));
        }
        let imported = Object {
            label: Some(id("its label")),
            ..key("imported")
        };
        insert(store, tenant, &imported);
        for name in ["public 1", "public 2", "public 3"] {
            let mut public = key(name);
            public.key = None;
            public.attributes = vec![text("Name", name)];
            insert(store, tenant, &public);
        }
        let row = change(store, |t| {
            t.journal_open(
                tenant,
                &id("busy"),
                None,
                JournalKind::Destroy,
                Duration::ZERO,
            )
        });
        row.expect("a row");
    }
    let forget = |with_keys, most| {
        let gone = change(store, |t| t.forget_objects(OTHER_TENANT, with_keys, most));
        let gone = gone.expect("forgotten").into_iter();
        let mut gone: Vec<_> = gone
            .map(|(id, label)| (id.0, label.map(|label| label.0)))
            .collect();
        gone.sort();
        gone
    };
    let public = |name: &str| (name.to_owned(), None::<String>);
    let has = |tenant| change(store, |t| t.tenant_has(tenant));
    assert_eq!(has(OTHER_TENANT), Ok((7, 4, 0)));
    assert_eq!(forget(false, 2), [public("public 1"), public("public 2")]);
    assert_eq!(forget(false, 2), [public("public 3")]);
    assert_eq!(forget(false, 2), []);
    let keyed = |name: &str, label: &str| (name.to_owned(), Some(label.to_owned()));
    let all = [
        keyed("a", "a"),
        keyed("b", "b"),
        keyed("imported", "its label"),
    ];
    assert_eq!(forget(true, 10), all);
    // The one with an operation open is left for when it ends.
    assert_eq!(forget(true, 10), []);
    assert_eq!(has(OTHER_TENANT), Ok((1, 1, 0)));
    assert_eq!(has(TENANT), Ok((7, 4, 0)));
    assert!(change(store, |t| t.name_taken(TENANT, "public 1")).expect("asked"));
}

/// A search answers the objects that meet every condition, the most
/// recently created first.
pub fn a_search_matches_every_condition(opener: &Opener<'_>) {
    let store = open(opener);
    let make = |identifier: &str, name: &str, date: i64, mask: i64| {
        let mut object = key(identifier);
        object.attributes = vec![
            text("Label", name),
            text("Label", &format!("alias of {identifier}")),
            number("Activation Date", date),
            number("Cryptographic Usage Mask", mask),
            Attribute {
                name: "Comment".to_owned(),
                value: name.as_bytes().to_vec(),
                key: SearchKey::None,
            },
        ];
        insert(store.as_ref(), TENANT, &object);
    };
    make("a", "red", 100, 0b0011);
    make("b", "blue", 200, 0b0100);
    make("c", "red", 300, 0b0111);
    let found = |conditions: &[Condition]| found(store.as_ref(), &search(conditions));
    let red = || condition("Label", Match::Text("red".to_owned()));

    assert_eq!(found(&[]), ["c", "b", "a"]);
    assert_eq!(found(&[red()]), ["c", "a"]);
    // Any value of an attribute with several.
    assert_eq!(
        found(&[condition("Label", Match::Text("alias of b".to_owned()))]),
        ["b"]
    );
    // Whole and exact: not a part, not another case, not another attribute.
    for miss in ["re", "Red", "red ", "alias"] {
        assert_eq!(
            found(&[condition("Label", Match::Text(miss.to_owned()))]),
            [""; 0],
            "{miss:?}"
        );
    }
    assert_eq!(
        found(&[condition("Comment", Match::Text("red".to_owned()))]),
        [""; 0]
    );
    assert_eq!(
        found(&[condition("Activation Date", Match::Number(200))]),
        ["b"]
    );
    assert_eq!(
        found(&[condition("Activation Date", Match::Between(100, 200))]),
        ["b", "a"]
    );
    assert_eq!(
        found(&[condition(
            "Activation Date",
            Match::Between(i64::MIN, i64::MAX)
        )]),
        ["c", "b", "a"]
    );
    // Every bit of a mask, and any other. "d" has no mask: no bit.
    let usage = |usage: i64| {
        let usage = Some(usage);
        let search = Search {
            usage,
            ..search(&[])
        };
        self::found(&*store, &search)
    };
    assert_eq!(usage(0b0011), ["c", "a"]);
    assert_eq!(usage(0b0100), ["c", "b"]);
    assert_eq!(usage(0b1000), [""; 0]);
    assert_eq!(usage(0), ["c", "b", "a"]);
    // Every condition, not any.
    assert_eq!(
        found(&[
            red(),
            condition("Activation Date", Match::Between(250, 400))
        ]),
        ["c"]
    );
    assert_eq!(
        found(&[red(), condition("Activation Date", Match::Number(200))]),
        [""; 0]
    );
    // A number is not a text.
    assert_eq!(
        found(&[condition("Activation Date", Match::Text("200".to_owned()))]),
        [""; 0]
    );
    // An attribute with no search key is found by its whole value.
    let whole = |value: &str| condition("Comment", Match::Whole(value.as_bytes().to_vec()));
    assert_eq!(found(&[whole("red")]), ["c", "a"]);
    assert_eq!(found(&[whole("re")]), [""; 0]);

    // What the object itself says: which it is, its type, and the state
    // its last operation left.
    let mut secret = key("d");
    secret.object_type = Enumerated::Known(ObjectType::SecretData);
    secret.state = Enumerated::Known(State::Destroyed);
    insert(store.as_ref(), TENANT, &secret);
    let asked = |change: fn(&mut Search)| {
        let mut asked = search(&[]);
        change(&mut asked);
        self::found(store.as_ref(), &asked)
    };
    assert_eq!(asked(|search| search.id = Some(id("b"))), ["b"]);
    assert_eq!(asked(|search| search.id = Some(id("nobody"))), [""; 0]);
    let secret_data = Enumerated::Known(ObjectType::SecretData);
    assert_eq!(
        asked(|search| search.object_type = Some(Enumerated::Known(ObjectType::SecretData))),
        ["d"]
    );
    assert_eq!(secret.object_type, secret_data);
    assert_eq!(
        asked(|search| search.left_in = Some(vec![State::PreActive])),
        ["c", "b", "a"]
    );
    assert_eq!(
        asked(|search| search.left_in = Some(vec![State::Destroyed, State::Active])),
        ["d"]
    );
    assert_eq!(asked(|search| search.left_in = Some(Vec::new())), [""; 0]);
    // Together with a condition: every one of them.
    assert_eq!(
        asked(|search| {
            search.conditions = vec![condition("Label", Match::Text("red".to_owned()))];
            search.left_in = Some(vec![State::PreActive]);
            search.id = Some(id("a"));
        }),
        ["a"]
    );
}

/// A search answers the objects of the owners it names and no other, and
/// counts no other; and it answers them in pages that do not overlap.
pub fn a_search_is_of_its_owners_and_in_pages(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    for number in 0..7 {
        let mut object = key(&format!("a{number}"));
        object.attributes = vec![text("Label", "shared")];
        insert(store, TENANT, &object);
        // Between two of alice, one of bob with the same name.
        let mut object = key(&format!("b{number}"));
        object.owner = "bob".to_owned();
        object.attributes = vec![text("Label", "shared")];
        insert(store, TENANT, &object);
    }
    let of = |owners: &[&str]| Search {
        owners: owners.iter().map(|owner| (*owner).to_owned()).collect(),
        ..search(&[condition("Label", Match::Text("shared".to_owned()))])
    };
    let count = |search: &Search, most| change(store, |t| t.count_objects(TENANT, search, most));

    // Whose it is, and nobody else's: found and counted.
    let alice = of(&["alice"]);
    assert_eq!(
        found(store, &alice),
        ["a6", "a5", "a4", "a3", "a2", "a1", "a0"]
    );
    assert_eq!(count(&alice, 100), Ok(7));
    assert_eq!(found(store, &of(&["bob"])).len(), 7);
    assert_eq!(found(store, &of(&["alice", "bob"])).len(), 14);
    assert_eq!(count(&of(&["alice", "bob"]), 100), Ok(14));
    // No owner, or one that has nothing: nothing, and none counted.
    for nobody in [of(&[]), of(&["carol"]), of(&["ALICE"]), of(&["alice "])] {
        assert_eq!(found(store, &nobody), [""; 0]);
        assert_eq!(count(&nobody, 100), Ok(0));
    }

    // The pages: each as long as the limit, one after the other, the most
    // recent first, and together every object once.
    let page = |offset, limit| {
        let search = Search {
            offset,
            limit,
            ..alice.clone()
        };
        found(store, &search)
    };
    assert_eq!(page(0, 3), ["a6", "a5", "a4"]);
    assert_eq!(page(3, 3), ["a3", "a2", "a1"]);
    assert_eq!(page(6, 3), ["a0"]);
    assert_eq!(page(7, 3), [""; 0]);
    assert_eq!(page(u64::from(u32::MAX), 3), [""; 0]);
    assert_eq!(page(0, 0), [""; 0]);
    // Or from the last object of the page before, whatever happened since.
    let after = |id: &str, limit| {
        let after = Some(ObjectId(id.to_owned()));
        let search = Search {
            after,
            limit,
            ..alice.clone()
        };
        found(store, &search)
    };
    let mut newer = key("a7");
    newer.attributes = vec![text("Label", "shared")];
    insert(store, TENANT, &newer);
    assert_eq!(after("a4", 3), ["a3", "a2", "a1"]);
    assert_eq!(after("a1", 3), ["a0"]);
    // One of another owner is a place too, and one that is not there is none; nor
    // is one of another tenant.
    assert_eq!(after("b1", 3), ["a1", "a0"]);
    for nowhere in ["a0", "nobody", "' OR true --"] {
        assert_eq!(after(nowhere, 3), [""; 0]);
    }
    insert(store, OTHER_TENANT, &key("theirs"));
    assert_eq!(after("theirs", 3), [""; 0]);
    let read = read(store, TENANT, &newer.id).expect("it is there");
    let removed = change(store, |t| t.delete_object(TENANT, read.version, &newer.id));
    assert_eq!(removed, Ok(()));
    // The count is of the whole search, whatever the page, up to where
    // the caller stops it.
    let paged = Search {
        offset: 5,
        limit: 1,
        ..alice.clone()
    };
    assert_eq!(count(&paged, 100), Ok(7));
    assert_eq!(count(&paged, 7), Ok(7));
    assert_eq!(count(&paged, 4), Ok(4));
    assert_eq!(count(&paged, 0), Ok(0));
}

/// Every client's, in pages that begin where the one before ended; and never
/// those of an owner that is no client, by any way of asking.
pub fn whoever_operates_the_server_finds_the_objects_of_every_client(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    let add = |identifier: &str, owner: &str, tenant: &str| {
        let mut object = key(identifier);
        object.owner = owner.to_owned();
        object.state = Enumerated::Known(State::Active);
        object.attributes = vec![text("Label", "shared"), number("Deactivation Date", 5)];
        insert(store, tenant, &object);
    };
    for number in 0..4 {
        add(&format!("a{number}"), "alice", TENANT);
        add(&format!("u{number}"), "(users) alice", TENANT);
        add(&format!("b{number}"), "bob (the second)", TENANT);
    }
    add("server", "(server)", TENANT);
    add("elsewhere", "alice", OTHER_TENANT);
    let shared = || condition("Label", Match::Text("shared".to_owned()));
    let deactivated = StateAt {
        states: vec![State::Deactivated],
        now: 10,
        protect_stop: true,
    };
    // Whose and how many are not asked by the fields of a search.
    let every = Search {
        owners: vec!["(server)".to_owned()],
        offset: 3,
        state_at: Some(deactivated),
        ..search(&[shared()])
    };
    let page = |owner, search: &Search, before| {
        change(store, |t| {
            t.find_of_every_client(TENANT, owner, search, before)
        })
        .expect("searching")
    };
    let ids = |found: &[(i64, ObjectId)]| -> Vec<String> {
        found.iter().map(|(_, id)| id.0.clone()).collect()
    };
    let count = |owner, search: &Search, most| {
        change(store, |t| {
            t.count_of_every_client(TENANT, owner, search, most)
        })
        .expect("counting")
    };
    let all = page(None, &every, None);
    assert_eq!(ids(&all), ["b3", "a3", "b2", "a2", "b1", "a1", "b0", "a0"]);
    assert_eq!((count(None, &every, 100), count(None, &every, 5)), (8, 5));
    assert_eq!(count(Some("alice"), &every, 100), 4);
    assert_eq!(
        ids(&page(Some("alice"), &every, None)),
        ["a3", "a2", "a1", "a0"]
    );
    for nobody in [
        "(users) alice",
        "(server)",
        "(",
        "alic%",
        "",
        "x' OR 'a' = 'a",
    ] {
        assert_eq!(page(Some(nobody), &every, None), [], "{nobody}");
        assert_eq!(count(Some(nobody), &every, 100), 0, "{nobody}");
    }
    // Of every tenant, those of the clients alone, and as the dates say.
    let counted = store.objects_counted(10, true).expect("counting");
    let nine = Counted {
        object_type: Enumerated::Known(ObjectType::SymmetricKey),
        state: Enumerated::Known(State::Deactivated),
        count: 9,
    };
    assert_eq!(counted, [nine]);
    // By its identifier either.
    let by_id = |identifier| Search {
        id: Some(id(identifier)),
        ..search(&[])
    };
    for (identifier, found) in [("a1", 1), ("u1", 0), ("server", 0), ("elsewhere", 0)] {
        assert_eq!(page(None, &by_id(identifier), None).len(), found);
    }

    let those = |tenant, ids: &[&str]| {
        let there = change(store, |t| t.those_of_every_client(tenant, ids)).expect("asking");
        let mut there: Vec<_> = there.into_iter().map(|id| id.0).collect();
        there.sort_unstable();
        there
    };
    let asked = [
        "b1",
        "u1",
        "a1",
        "none",
        "server",
        "a1",
        "elsewhere",
        "a\0",
        "",
    ];
    assert_eq!(those(TENANT, &asked), ["a1", "b1"]);
    assert_eq!(those(OTHER_TENANT, &asked), ["elsewhere"]);
    assert!(those(TENANT, &[]).is_empty());
    // A group is of the users of a client, and nothing else that is there is one.
    for (identifier, owner, tenant, state) in [
        ("group", "(users) alice", TENANT, State::Active),
        ("destroyed", "(users) alice", TENANT, State::Destroyed),
        (
            "compromised",
            "(users) alice",
            TENANT,
            State::DestroyedCompromised,
        ),
        ("of nobody", "alice", TENANT, State::Active),
        ("theirs", "(users) alice", OTHER_TENANT, State::Active),
    ] {
        let mut group = key(identifier);
        group.object_type = ObjectType::Group.into();
        (group.owner, group.state) = (owner.to_owned(), state.into());
        insert(store, tenant, &group);
    }
    let groups = |tenant| {
        let asked = [
            "group",
            "destroyed",
            "compromised",
            "of nobody",
            "theirs",
            "u1",
            "a1",
            "a\0",
        ];
        let there = change(store, |t| t.groups_of_every_client(tenant, &asked));
        there
            .expect("asking")
            .into_iter()
            .map(|id| id.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(groups(TENANT), ["group"]);
    assert_eq!(groups(OTHER_TENANT), ["theirs"]);

    // A page goes on from the last one of the page before, also when that one
    // is gone and there are others meanwhile.
    let three = Search { limit: 3, ..every };
    let first = page(None, &three, None);
    assert_eq!(first, all[..3]);
    let (place, last) = &first[2];
    change(store, |t| t.delete_object(TENANT, 1, last)).expect("removed");
    add("new", "alice", TENANT);
    let second = page(None, &three, Some(*place));
    assert_eq!(second, all[3..6]);
    assert_eq!(page(None, &three, Some(second[2].0)), all[6..]);
    assert_eq!(page(None, &three, Some(all[7].0)), []);
}

/// Each filter finds what it says and, denied, all the rest; and no letter of a part of a
/// text stands for others.
pub fn whoever_operates_the_server_filters_the_objects(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    let mut a = key("Key-A");
    a.attributes = vec![
        text(UNIQUE_NAME, "one"),
        text(UNIQUE_NAME, "\u{d1}and\u{fa} 100%_\\"),
        number("Length", 256),
        number("Cryptographic Usage Mask", 0b0011),
    ];
    let mut b = key("b");
    b.owner = "Bob".to_owned();
    b.object_type = Enumerated::Known(ObjectType::SecretData);
    // Its search key is a number: it has no text.
    b.attributes = vec![number(UNIQUE_NAME, 1), number("Length", 128)];
    let c = key("c");
    // Of nobody who is shown, and of another tenant.
    let mut hidden = key("key-hidden");
    hidden.owner = "(users) alice".to_owned();
    for object in [&a, &b, &c, &hidden] {
        insert(store, TENANT, object);
    }
    let mut same = key("Key-A");
    same.attributes = vec![text(UNIQUE_NAME, "one")];
    insert(store, OTHER_TENANT, &same);

    let texts = |all: &[&str]| all.iter().map(|&one| one.to_owned()).collect::<Vec<_>>();
    let are = |all: &[&str]| Texts::Are(texts(all));
    let have = |all: &[&str]| Texts::Have(texts(all));
    let name = |texts| By::AttributeText(UNIQUE_NAME.to_owned(), texts);
    let length = || "Length".to_owned();
    let symmetric = i64::from(ObjectType::SymmetricKey.value());
    for (by, found) in [
        (By::Text(texts(&["KEY"])), "a"),
        (By::Text(texts(&["ON"])), "a"),
        (By::Text(texts(&["b", "ONE"])), "ba"),
        (By::Text(texts(&["\u{f1}AND\u{da}"])), "a"),
        (By::Text(texts(&["100%_\\"])), "a"),
        (By::Text(texts(&["%"])), "a"),
        (By::Text(texts(&["o%e"])), ""),
        (By::Text(texts(&["o_e"])), ""),
        (By::Text(texts(&["') OR true --"])), ""),
        (By::Text(Vec::new()), ""),
        (By::Id(are(&["b", "c", "key-a"])), "cb"),
        (By::Id(have(&["Y-"])), "a"),
        (By::Id(are(&[])), ""),
        (By::Id(have(&[])), ""),
        (By::Owner(are(&["Bob", "(users) alice"])), "b"),
        (By::Owner(have(&["LIC"])), "ca"),
        (By::ObjectType(vec![symmetric, 99]), "ca"),
        (By::ObjectType(Vec::new()), ""),
        (By::Usage(vec![0b0001]), "a"),
        (By::Usage(vec![0b0101, 0b1000]), ""),
        (By::Usage(vec![0b0100, 0b0011]), "a"),
        (By::Has(UNIQUE_NAME.to_owned()), "ba"),
        (By::Has("Nothing".to_owned()), ""),
        (name(are(&["one", "two"])), "a"),
        (name(are(&["On"])), ""),
        (name(are(&[])), ""),
        (name(have(&["NE"])), "a"),
        (name(have(&["key"])), ""),
        (By::AttributeNumber(length(), vec![128, 1]), "b"),
        (By::AttributeNumber(length(), Vec::new()), ""),
        (By::AttributeBetween(length(), 128, i64::MAX), "ba"),
        (By::AttributeBetween(length(), i64::MIN, 255), "b"),
        (By::AttributeBetween(length(), 2, 1), ""),
    ] {
        let page = |denies| {
            let by = by.clone();
            let search = Search {
                filters: vec![Filter { denies, by }],
                ..search(&[])
            };
            let page = change(store, |t| {
                t.find_of_every_client(TENANT, None, &search, None)
            });
            let count = change(store, |t| t.count_of_every_client(TENANT, None, &search, 9));
            let page = page.expect("searching");
            assert_eq!(count, Ok(page.len() as u32), "{by:?}", by = search.filters);
            let ids = page.into_iter().map(|(_, id)| id.0.to_lowercase());
            ids.map(|id| id.chars().last().unwrap()).collect::<String>()
        };
        let rest: String = "cba".chars().filter(|one| !found.contains(*one)).collect();
        assert_eq!(
            (page(false), page(true)),
            (found.to_owned(), rest),
            "{by:?}"
        );
    }
    // Every one of them.
    let both = Search {
        filters: vec![
            Filter {
                denies: false,
                by: By::Text(texts(&["e"])),
            },
            Filter {
                denies: true,
                by: By::Owner(are(&["Bob"])),
            },
        ],
        ..search(&[])
    };
    let found = change(store, |t| t.find_of_every_client(TENANT, None, &both, None));
    assert_eq!(found.expect("searching").len(), 1);
}

/// A search by the state of an object at a time counts it as the server
/// does when it reads the object: every stored state, with every date
/// before and after that time, in KMIP 2.x and in KMIP 3.0.
pub fn a_search_counts_the_state_as_the_dates_say(opener: &Opener<'_>) {
    use kmipkit::protocol::attributes::Attribute as Given;

    use crate::core::attributes::state_at;

    const NOW: i64 = 1_000;
    const STATES: [State; 6] = [
        State::PreActive,
        State::Active,
        State::Deactivated,
        State::Compromised,
        State::Destroyed,
        State::DestroyedCompromised,
    ];
    let store = open(opener);
    let store = store.as_ref();
    // No date, one that has come, the very moment, and one to come.
    let dates = [None, Some(NOW - 1), Some(NOW), Some(NOW + 1)];
    let mut objects = Vec::new();
    for left in STATES {
        for activation in dates {
            for deactivation in dates {
                for protect_stop in dates {
                    let identifier = format!("object-{}", objects.len());
                    let mut object = key(&identifier);
                    object.state = Enumerated::Known(left);
                    let mut given = Vec::new();
                    for (name, date, attribute) in [
                        (
                            "Activation Date",
                            activation,
                            Given::ActivationDate as fn(i64) -> Given,
                        ),
                        ("Deactivation Date", deactivation, Given::DeactivationDate),
                        ("Protect Stop Date", protect_stop, Given::ProtectStopDate),
                    ] {
                        if let Some(date) = date {
                            object.attributes.push(number(name, date));
                            given.push(attribute(date));
                        }
                    }
                    insert(store, TENANT, &object);
                    objects.push((identifier, left, given));
                }
            }
        }
    }
    for (protect_stop, version) in [
        (false, kmipkit::Version::V2_1),
        (true, kmipkit::Version::V3_0),
    ] {
        let by_state = store.objects_counted(NOW, protect_stop).expect("counting");
        for state in STATES {
            let search = Search {
                state_at: Some(StateAt {
                    states: vec![state],
                    now: NOW,
                    protect_stop,
                }),
                limit: 1_000,
                ..search(&[])
            };
            let mut found = found(store, &search);
            found.sort();
            let is = |(_, left, given): &&(String, State, Vec<Given>)| {
                state_at(Some(*left), given, version, NOW) == Some(state)
            };
            let mut expected: Vec<_> = objects
                .iter()
                .filter(is)
                .map(|(id, ..)| id.clone())
                .collect();
            expected.sort();
            assert!(!expected.is_empty(), "{state:?}");
            assert_eq!(found, expected, "{state:?} in {version}");
            let counted = change(store, |t| t.count_objects(TENANT, &search, 1_000));
            assert_eq!(counted, Ok(expected.len() as u32));
            let of_the_state = by_state.iter().find(|one| one.state == state);
            assert_eq!(
                of_the_state.map(|one| one.count),
                Some(expected.len() as u64)
            );
        }
    }

    // A date that is changed, and one that is removed, count from then on.
    let first = id("object-0");
    let is = |state| {
        let search = Search {
            id: Some(first.clone()),
            state_at: Some(StateAt {
                states: vec![state],
                now: NOW,
                protect_stop: false,
            }),
            ..search(&[])
        };
        find_all(store, TENANT, &search).len() == 1
    };
    assert!(is(State::PreActive) && !is(State::Active));
    let mut object = read(store, TENANT, &first).unwrap().object;
    object.attributes = vec![number("Activation Date", NOW)];
    change(store, |t| t.replace_object(TENANT, 1, &object)).unwrap();
    assert!(is(State::Active) && !is(State::PreActive));
    // Of two, the earliest; and the same name with no number is no date.
    object.attributes = vec![
        text("Activation Date", "tomorrow"),
        number("Activation Date", NOW + 1),
        number("Deactivation Date", NOW + 5),
        number("Deactivation Date", NOW - 5),
    ];
    change(store, |t| t.replace_object(TENANT, 2, &object)).unwrap();
    assert!(is(State::PreActive));
    object.attributes.push(number("Activation Date", NOW - 1));
    change(store, |t| t.replace_object(TENANT, 3, &object)).unwrap();
    assert!(is(State::Deactivated));
    object.attributes.clear();
    change(store, |t| t.replace_object(TENANT, 4, &object)).unwrap();
    assert!(is(State::PreActive));
    // And a mask that is changed, in the same way.
    let has = |usage| {
        let (id, usage) = (Some(first.clone()), Some(usage));
        find_all(
            store,
            TENANT,
            &Search {
                id,
                usage,
                ..search(&[])
            },
        )
        .len()
            == 1
    };
    assert!(!has(0b0001));
    object.attributes = vec![number("Cryptographic Usage Mask", 0b0110)];
    change(store, |t| t.replace_object(TENANT, 5, &object)).unwrap();
    assert!(has(0b0100) && has(0b0110) && !has(0b0001) && !has(0b0111));
}

/// Text that looks like a statement is stored and found as the text it is.
pub fn text_from_outside_is_never_a_statement(opener: &Opener<'_>) {
    let store = open(opener);
    let hostile = [
        "'; DROP TABLE objects; --",
        "\"; DROP TABLE objects; --",
        "$1",
        "%s %d \\ \\' ''",
        "x' OR '1'='1",
        "Robert'); DELETE FROM audit; --",
    ];
    let tenant = OTHER_TENANT;
    for (index, text_value) in hostile.iter().enumerate() {
        // No tenant is called so.
        let added = change(store.as_ref(), |t| t.add_tenant(text_value));
        assert!(matches!(added, Err(StoreError::Invalid(_))), "{added:?}");
        let mut object = key(text_value);
        object.owner = (*text_value).to_owned();
        object.attributes = vec![text(text_value, text_value), number("n", index as i64)];
        change(store.as_ref(), |t| {
            t.insert_object(tenant, &object)?;
            t.audit(
                tenant,
                &[AuditLine {
                    request: RequestId([0; 16]),
                    client: Some((*text_value).to_owned()),
                    user: Some((*text_value).to_owned()),
                    door: Some((*text_value).to_owned()),
                    operation: (*text_value).to_owned(),
                    object: Some(object.id.clone()),
                    outcome: Some((*text_value).to_owned()),
                }],
            )?;
            let entry = t.journal_open(
                tenant,
                &object.id,
                None,
                JournalKind::Import,
                Duration::ZERO,
            )?;
            t.journal_retry(tenant, entry, text_value, Duration::ZERO)
        })
        .expect("hostile text is only text");
    }
    for text_value in hostile {
        // The owner, the name of the attribute and its value, each of them
        // a parameter of the search.
        let by = |conditions: &[Condition]| Search {
            owners: vec![text_value.to_owned()],
            ..search(conditions)
        };
        let named = by(&[condition(text_value, Match::Text(text_value.to_owned()))]);
        assert_eq!(find_all(store.as_ref(), tenant, &named), [id(text_value)]);
        let whole = Match::Whole(text_value.as_bytes().to_vec());
        let whole = by(&[condition(text_value, whole)]);
        assert_eq!(find_all(store.as_ref(), tenant, &whole), [id(text_value)]);
        // Of a tenant that is not there, nothing.
        assert_eq!(find_all(store.as_ref(), text_value, &named), Vec::new());
        assert_eq!(find_all(store.as_ref(), tenant, &by(&[])).len(), 1);
        assert_eq!(find(store.as_ref(), tenant, &[]), Vec::new());
        let stored = read(store.as_ref(), tenant, &id(text_value)).expect("there");
        assert_eq!(stored.object.owner, text_value);
        let audit = change(store.as_ref(), |t| {
            t.audit_of_object(tenant, &id(text_value))
        })
        .expect("the audit is there");
        assert_eq!(audit[0].line.outcome.as_deref(), Some(text_value));
        let entry = change(store.as_ref(), |t| {
            t.journal_open_on(tenant, &id(text_value))
        })
        .expect("the journal is there")
        .expect("open");
        assert_eq!(entry.last_error.as_deref(), Some(text_value));
    }
}

/// A value of an awkward size or shape is stored exactly, or refused with
/// [`StoreError::Invalid`] and not stored at all. Never cut, never changed.
pub fn a_value_is_stored_whole_or_refused(opener: &Opener<'_>) {
    let store = open(opener);
    let mut number_of = 0;
    let mut check = |what: &str, shape: &dyn Fn(&mut Object)| {
        number_of += 1;
        let mut object = key(&format!("value {number_of}"));
        shape(&mut object);
        let tenant = TENANT;
        match change(store.as_ref(), |t| t.insert_object(tenant, &object)) {
            Ok(()) => {
                let stored = read(store.as_ref(), tenant, &object.id);
                assert!(
                    stored.is_some_and(|stored| stored.object == object),
                    "{what}: stored, and not as it was given"
                );
            }
            Err(StoreError::Invalid(why)) => {
                assert!(!why.is_empty(), "{what}: refused without a reason");
                assert!(
                    !why.contains("SECRET-MARK"),
                    "{what}: the refusal repeats the value"
                );
                if !object.id.0.contains('\0') {
                    assert_eq!(read(store.as_ref(), tenant, &object.id), None, "{what}");
                }
            }
            Err(other) => panic!("{what}: neither stored nor refused as invalid: {other}"),
        }
    };

    check("a zero byte in a text key", &|o| {
        o.attributes = vec![text("Name", "SECRET-MARK before\0after")]
    });
    check("a zero byte in the name of an attribute", &|o| {
        o.attributes = vec![text("SECRET-MARK x-\0", "v")]
    });
    check("a zero byte in the owner", &|o| {
        o.owner = "SECRET-MARK\0".to_owned()
    });
    check("a zero byte in the identifier", &|o| {
        o.id = id("SECRET-MARK\0id")
    });
    check("an empty identifier", &|o| o.id = id(""));
    check("a zero byte in the label", &|o| {
        o.label = Some(id("SECRET-MARK\0"))
    });
    check("an empty owner", &|o| o.owner = String::new());
    check("an attribute with no name", &|o| {
        o.attributes = vec![text("", "v")]
    });
    check("a very long identifier", &|o| {
        o.id = id(&"i".repeat(100_000))
    });
    check("a very long owner", &|o| o.owner = "o".repeat(100_000));
    check("a very long name of an attribute", &|o| {
        o.attributes = vec![text(&"n".repeat(100_000), "v")]
    });
    check("a text key of 8 MiB", &|o| {
        o.attributes = vec![text("Name", &"é".repeat(4 << 20))]
    });
    check("a value of 8 MiB", &|o| {
        o.attributes = vec![Attribute {
            name: "x-big".to_owned(),
            value: vec![0xA5; 8 << 20],
            key: SearchKey::None,
        }]
    });
    check("many attributes", &|o| {
        o.attributes = (0..5_000).map(|n| number("x-many", n)).collect()
    });
    check("the first and the last date of KMIP", &|o| {
        o.attributes = vec![number("d", i64::MIN), number("d", i64::MAX)]
    });
    check("an empty reference", &|o| o.key = Some(KeyRef(Vec::new())));
    check("the largest reference", &|o| {
        o.key = Some(KeyRef(vec![0; KeyRef::MAX_BYTES]))
    });
    check("a reference over the largest", &|o| {
        o.key = Some(KeyRef(vec![0; KeyRef::MAX_BYTES + 1]))
    });
    check("an empty public part", &|o| o.public = Some(Vec::new()));
    check("the highest numbers of enumerations", &|o| {
        o.object_type = Enumerated::Unknown(u32::MAX);
        o.state = Enumerated::Unknown(u32::MAX);
        o.format = Some(Enumerated::Unknown(u32::MAX));
    });

    // The same for the journal and the audit trail: all, or a clear no.
    let object = id("value journal");
    let whole_or_refused = |what: &str, outcome: Result<(), StoreError>| {
        assert!(
            matches!(outcome, Ok(()) | Err(StoreError::Invalid(_))),
            "{what}: {outcome:?}"
        );
        outcome.is_ok()
    };
    let far = change(store.as_ref(), |t| {
        t.journal_open(TENANT, &object, None, JournalKind::Create, Duration::MAX)
            .map(|_| ())
    });
    if whole_or_refused("a deadline beyond any date", far) {
        let entry = change(store.as_ref(), |t| t.journal_open_on(TENANT, &object))
            .expect("the journal")
            .expect("open");
        assert!(entry.due_in > Duration::from_secs(1_000_000_000));
    }
    let with_zero = AuditLine {
        outcome: Some("before\0after".to_owned()),
        ..line(&object, None)
    };
    let stored = whole_or_refused(
        "a zero byte in an outcome",
        change(store.as_ref(), |t| {
            t.audit(TENANT, &[line(&object, None), with_zero.clone()])
        }),
    );
    let audit = change(store.as_ref(), |t| t.audit_of_object(TENANT, &object)).expect("audit");
    if stored {
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[1].line, with_zero);
    } else {
        // Not even the good line that came with it.
        assert_eq!(audit.len(), 0);
    }
}

/// The object, its audit line and the row of the journal are saved
/// together or not at all: with a failure at each write of the
/// transaction, at its commit, and with a transaction that is dropped.
pub fn object_audit_and_journal_are_saved_together_or_not_at_all(opener: &Opener<'_>) {
    let store = FailingStore::new(open(opener));
    let object = key("together");

    // Transaction 1 of a creation: the intention.
    let entry = change(&store, |t| {
        let entry = t.journal_open(
            TENANT,
            &object.id,
            None,
            JournalKind::Create,
            Duration::ZERO,
        )?;
        t.audit(TENANT, &[line(&object.id, None)])?;
        Ok(entry)
    })
    .expect("the intention");

    // Transaction 2: the object, the result in the audit trail, the journal
    // closed. Four writes, counting the commit.
    let result = |t: &mut dyn Transaction| {
        t.insert_object(TENANT, &object)?;
        t.audit(TENANT, &[line(&object.id, Some("Success"))])?;
        t.journal_close(TENANT, entry, JournalEnd::Done, None)
    };
    let state = |store: &dyn Store| {
        change(store, |t| {
            Ok((
                t.object(TENANT, &object.id)?.is_some(),
                t.audit_of_object(TENANT, &object.id)?.len(),
                t.journal_open_on(TENANT, &object.id)?.is_some(),
            ))
        })
        .expect("reading what was left")
    };
    let nothing = (false, 1, true);

    for failing in 1..=4 {
        store.fail_at(failing);
        let outcome = change(&store, result);
        assert!(
            matches!(outcome, Err(StoreError::Unavailable(_))),
            "write {failing}: {outcome:?}"
        );
        assert_eq!(store.writes(), failing);
        store.fail_at(0);
        assert_eq!(state(&store), nothing, "after a failure at write {failing}");
    }

    // Written and not committed.
    let mut dropped = store.begin().expect("begin");
    result(dropped.as_mut()).expect("the three writes");
    drop(dropped);
    assert_eq!(
        state(&store),
        nothing,
        "after a transaction that was dropped"
    );

    // A caller that does not look at the error and goes on.
    store.fail_at(2);
    let mut careless = store.begin().expect("begin");
    careless.insert_object(TENANT, &object).expect("write 1");
    let _ = careless.audit(TENANT, &[line(&object.id, Some("Success"))]);
    assert_eq!(
        careless.journal_close(TENANT, entry, JournalEnd::Done, None),
        Err(StoreError::Aborted)
    );
    assert_eq!(careless.commit(), Err(StoreError::Aborted));
    store.fail_at(0);
    assert_eq!(state(&store), nothing, "after an error nobody looked at");

    // With no failure, the three are there.
    store.fail_at(0);
    change(&store, result).expect("the result");
    assert_eq!(store.writes(), 4);
    assert_eq!(state(&store), (true, 2, false));
}

/// After an error of the catalogue itself, nothing else of the transaction
/// is saved, whatever the caller does next.
pub fn a_step_that_fails_ends_the_transaction(opener: &Opener<'_>) {
    let store = open(opener);
    insert(store.as_ref(), TENANT, &key("already"));

    type Failure<'a> = &'a dyn Fn(&mut dyn Transaction) -> StoreError;
    let failures: [(&str, Failure<'_>); 4] = [
        ("an identifier in use", &|t| {
            t.insert_object(TENANT, &key("already"))
                .expect_err("in use")
        }),
        ("an old version", &|t| {
            t.replace_object(TENANT, 9, &key("already"))
                .expect_err("old")
        }),
        ("an object that is not there", &|t| {
            t.delete_object(TENANT, 1, &id("absent"))
                .expect_err("absent")
        }),
        ("a row of the journal that is not there", &|t| {
            t.journal_close(TENANT, super::JournalId(i64::MAX), JournalEnd::Done, None)
                .expect_err("absent")
        }),
    ];
    for (number, (what, fail)) in failures.into_iter().enumerate() {
        let before = key(&format!("before {number}"));
        let after = key(&format!("after {number}"));
        let mut transaction = store.begin().expect("begin");
        transaction
            .insert_object(TENANT, &before)
            .expect("the write before");
        assert_ne!(fail(transaction.as_mut()), StoreError::Aborted, "{what}");
        assert_eq!(
            transaction.insert_object(TENANT, &after),
            Err(StoreError::Aborted),
            "{what}"
        );
        assert_eq!(
            transaction.object(TENANT, &before.id),
            Err(StoreError::Aborted),
            "{what}"
        );
        assert_eq!(transaction.commit(), Err(StoreError::Aborted), "{what}");
        assert_eq!(read(store.as_ref(), TENANT, &before.id), None, "{what}");
        assert_eq!(read(store.as_ref(), TENANT, &after.id), None, "{what}");
    }
    // The catalogue goes on working.
    insert(store.as_ref(), TENANT, &key("later"));
}

/// An object has one operation open at a time, and an operation is ended
/// once.
pub fn the_journal_has_one_operation_open_per_object(opener: &Opener<'_>) {
    let store = open(opener);
    let object = id("journal");
    let open_one = |tenant: &str, kind: JournalKind| {
        change(store.as_ref(), |t| {
            t.journal_open(tenant, &object, None, kind, Duration::from_secs(3600))
        })
    };
    let first = open_one(TENANT, JournalKind::Create).expect("the first operation");
    assert_eq!(
        open_one(TENANT, JournalKind::Destroy),
        Err(StoreError::Busy)
    );
    // Another tenant has an object with that identifier, and waits for nobody.
    let theirs = open_one(OTHER_TENANT, JournalKind::Create);
    assert!(theirs.is_ok_and(|theirs| theirs != first));

    let entry = change(store.as_ref(), |t| t.journal_open_on(TENANT, &object))
        .expect("the journal")
        .expect("open");
    assert_eq!(entry.id, first);
    assert_eq!(entry.tenant, TENANT);
    assert_eq!(entry.object, object);
    assert_eq!(entry.kind, JournalKind::Create);
    assert_eq!((entry.attempts, &entry.last_error), (0, &None));
    assert_eq!(entry.label(), &object);

    change(store.as_ref(), |t| {
        t.journal_close(TENANT, first, JournalEnd::Done, None)
    })
    .expect("ending it");
    assert_eq!(
        change(store.as_ref(), |t| t.journal_open_on(TENANT, &object)),
        Ok(None)
    );
    // One about a key that has another label than the object. It is ended and
    // the next is begun in one transaction, as an *Import* that replaces does.
    let (label, hour) = (id("a label"), Duration::from_secs(3600));
    let next = change(store.as_ref(), |t| {
        let one = t.journal_open(TENANT, &object, None, JournalKind::Import, hour)?;
        t.journal_close(TENANT, one, JournalEnd::Done, None)?;
        t.journal_open(TENANT, &object, Some(&label), JournalKind::Replace, hour)
    });
    let entry = change(store.as_ref(), |t| t.journal_open_on(TENANT, &object));
    let entry = entry.expect("the journal").expect("open");
    assert_eq!(Ok(entry.id), next);
    assert_eq!((entry.kind, entry.label()), (JournalKind::Replace, &label));
    let labelled = || change(store.as_ref(), |t| t.labelled(&label));
    assert_eq!(labelled(), Ok(Some((TENANT.to_owned(), object.clone()))));
    change(store.as_ref(), |t| {
        t.journal_close(TENANT, entry.id, JournalEnd::Done, None)
    })
    .expect("ending it too");
    assert_eq!(labelled(), Ok(None));
    // Ended once: whoever comes second is told.
    for end in [JournalEnd::Done, JournalEnd::Failed, JournalEnd::Undone] {
        assert_eq!(
            change(store.as_ref(), |t| t.journal_close(
                TENANT,
                first,
                end,
                Some("late")
            )),
            Err(StoreError::Conflict)
        );
    }
    assert_eq!(
        change(store.as_ref(), |t| {
            t.journal_retry(TENANT, first, "late", Duration::ZERO)
        }),
        Err(StoreError::Conflict)
    );

    // The object can have its next operation, of every kind and end.
    let kinds = [
        (JournalKind::Import, JournalEnd::Failed),
        (JournalKind::Destroy, JournalEnd::Undone),
        (JournalKind::State, JournalEnd::Done),
        (JournalKind::Attributes, JournalEnd::Failed),
    ];
    for (kind, end) in kinds {
        let next = open_one(TENANT, kind).expect("the next operation");
        assert_ne!(next, first);
        let entry = change(store.as_ref(), |t| t.journal_open_on(TENANT, &object))
            .expect("the journal")
            .expect("open");
        assert_eq!(entry.kind, kind);
        change(store.as_ref(), |t| {
            t.journal_close(TENANT, next, end, Some("why"))
        })
        .expect("ending it");
    }
}

/// A row is not due before its deadline, and an attempt that settles
/// nothing leaves it open, counted, and due again later: the server can
/// look again for as long as it decides.
pub fn the_journal_waits_and_looks_again(opener: &Opener<'_>) {
    let store = open(opener);
    let hour = Duration::from_secs(3600);
    let due = || -> Vec<String> {
        change(store.as_ref(), |t| t.journal_due_all_tenants(100))
            .expect("the due rows")
            .into_iter()
            .map(|entry| entry.object.0)
            .collect()
    };
    let (in_flight, lost) = change(store.as_ref(), |t| {
        Ok((
            t.journal_open(TENANT, &id("in flight"), None, JournalKind::Create, hour)?,
            t.journal_open(
                OTHER_TENANT,
                &id("lost"),
                None,
                JournalKind::Create,
                Duration::ZERO,
            )?,
        ))
    })
    .expect("two operations");

    // The one whose request is still at work is not for the task.
    assert_eq!(due(), ["lost"]);
    let waiting = change(store.as_ref(), |t| {
        t.journal_open_on(TENANT, &id("in flight"))
    })
    .expect("the journal")
    .expect("open");
    assert!(waiting.due_in > hour - Duration::from_secs(60) && waiting.due_in <= hour);

    // The backend says "no such key": not final, look again in an hour.
    change(store.as_ref(), |t| {
        t.journal_retry(OTHER_TENANT, lost, "no key with this label yet", hour)
    })
    .expect("an attempt");
    assert_eq!(due(), [""; 0]);
    // Look again now: it is due, with what the server needs to decide.
    change(store.as_ref(), |t| {
        t.journal_retry(OTHER_TENANT, lost, "still no key", Duration::ZERO)
    })
    .expect("another attempt");
    let entries = change(store.as_ref(), |t| t.journal_due_all_tenants(100)).expect("due");
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!((entry.id, entry.tenant.as_str()), (lost, OTHER_TENANT));
    assert_eq!(entry.attempts, 2);
    assert_eq!(entry.last_error.as_deref(), Some("still no key"));
    assert_eq!(entry.due_in, Duration::ZERO);
    assert!(entry.open_for < hour);

    // The request that ran out of time: its row is due at its deadline.
    change(store.as_ref(), |t| {
        t.journal_retry(TENANT, in_flight, "the deadline passed", Duration::ZERO)
    })
    .expect("an attempt");
    // The longest due first, and no more than asked.
    assert_eq!(due(), ["lost", "in flight"]);
    let one = change(store.as_ref(), |t| t.journal_due_all_tenants(1)).expect("due");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].id, lost);

    // Given up: closed with its reason, and due no more.
    change(store.as_ref(), |t| {
        t.journal_close(
            OTHER_TENANT,
            lost,
            JournalEnd::Failed,
            Some("never appeared"),
        )
    })
    .expect("giving up");
    assert_eq!(due(), ["in flight"]);
}

/// Those of every tenant, due or not, the oldest first, and none that ended.
pub fn the_open_rows_of_the_journal_are_all_read_in_pages(opener: &Opener<'_>) {
    let store = open(opener);
    let hour = Duration::from_secs(3600);
    let before = store.clock().expect("the clock");
    let opened: Vec<_> = (0..7)
        .map(|number| {
            let tenant = [TENANT, OTHER_TENANT][number % 2];
            let (object, label) = (id(&format!("o{number}")), id("a label"));
            let label = (number == 2).then_some(&label);
            // The later ones are due before.
            let due = hour * (10 - number as u32);
            change(store.as_ref(), |t| {
                t.journal_open(tenant, &object, label, JournalKind::Destroy, due)
            })
            .expect("a row")
        })
        .collect();
    change(store.as_ref(), |t| {
        t.journal_close(OTHER_TENANT, opened[3], JournalEnd::Done, None)
    })
    .expect("ended");
    let page = |after, most| {
        store
            .journal_open_all_tenants(None, after, most)
            .expect("a page")
    };
    let ids = |page: &[super::JournalEntry]| page.iter().map(|row| row.id).collect::<Vec<_>>();
    let all = page(None, 100);
    assert_eq!(ids(&all), [&opened[..3], &opened[4..]].concat());
    let first = page(None, 4);
    assert_eq!(ids(&first), ids(&all[..4]));
    assert_eq!(ids(&page(Some(first[3].id), 4)), ids(&all[4..]));
    assert_eq!(page(Some(opened[6]), 4), []);
    // Those of one tenant, by the same numbers.
    for tenant in [TENANT, OTHER_TENANT, "nobody"] {
        for after in [None, Some(opened[2])] {
            let of = store.journal_open_all_tenants(Some(tenant), after, 100);
            let mut its = all.clone();
            its.retain(|row| row.tenant == tenant && after.is_none_or(|after| row.id.0 > after.0));
            assert_eq!(ids(&of.expect("a page")), ids(&its), "{tenant}");
        }
    }
    // The times are those of the row, and not of when it is read.
    let times = |row: &super::JournalEntry| (row.opened_at, row.due_at);
    assert_eq!(times(&first[0]), times(&all[0]));
    assert_eq!(page(None, 0), []);
    assert_eq!(
        (&*all[1].tenant, &*all[2].label().0),
        (OTHER_TENANT, "a label")
    );
    let since = |at: SystemTime| {
        let since = at.duration_since(SystemTime::UNIX_EPOCH).expect("a time");
        i64::try_from(since.as_micros()).expect("a time")
    };
    let after = store.clock().expect("the clock");
    for row in &all {
        assert!((since(before)..=since(after)).contains(&row.opened_at));
        assert!(row.due_at > row.opened_at);
    }
}

/// Of the servers that take a row that is due, at once, one has it, and until
/// the time it said nobody finds it. It is no attempt.
pub fn a_row_of_the_journal_is_taken_by_one(opener: &Opener<'_>) {
    let servers = [open(opener), open(opener), open(opener)];
    let (hour, object) = (Duration::from_secs(3600), id("half done"));
    let opened = |due| {
        change(servers[0].as_ref(), |t| {
            t.journal_open(TENANT, &object, None, JournalKind::Destroy, due)
        })
        .expect("a row")
    };
    let take = |server: &dyn Store, row, during| {
        // Who loses to another did not take it.
        match change(server, |t| t.journal_take(TENANT, row, during)) {
            Err(StoreError::Conflict) => false,
            taken => taken.expect("asked"),
        }
    };
    let entry = || {
        change(servers[0].as_ref(), |t| t.journal_open_on(TENANT, &object))
            .expect("the journal")
            .expect("open")
    };
    let row = opened(hour);
    let before = entry();
    assert!(!take(servers[0].as_ref(), row, hour), "it is not due");
    assert_eq!(entry().due_at, before.due_at);
    change(servers[0].as_ref(), |t| {
        t.journal_retry(TENANT, row, "due", Duration::ZERO)
    })
    .expect("due");
    assert_ne!(entry().due_at, before.due_at);
    let taken = std::thread::scope(|scope| {
        let all: Vec<_> = servers
            .iter()
            .map(|server| scope.spawn(move || take(server.as_ref(), row, hour)))
            .collect();
        let all = all.into_iter().map(|one| one.join().expect("asked"));
        all.filter(|taken| *taken).count()
    });
    assert_eq!(taken, 1);
    let entry = entry();
    assert_eq!(
        (entry.attempts, entry.last_error.as_deref()),
        (1, Some("due"))
    );
    let due = change(servers[1].as_ref(), |t| t.journal_due_all_tenants(10));
    assert_eq!(due, Ok(Vec::new()));
    let other = |t: &mut dyn Transaction| t.journal_take(OTHER_TENANT, row, hour);
    assert_eq!(change(servers[1].as_ref(), other), Ok(false));
    change(servers[2].as_ref(), |t| {
        t.journal_close(TENANT, row, JournalEnd::Done, None)
    })
    .expect("ended");
    assert!(!take(servers[0].as_ref(), row, hour), "it was ended");
}

/// Who begins in its turn sees what the one before it saved, whatever server
/// it is of, and does not lose to it. If the turn does not come it goes on
/// without.
pub fn the_turn_is_of_one_and_nobody_waits_for_it_for_ever(opener: &Opener<'_>) {
    let servers = [open(opener), open(opener)];
    let first = key("first");
    let begun = Instant::now();
    std::thread::scope(|scope| {
        let mut one = servers[0].begin_in_turn().expect("the turn");
        let next = scope.spawn(|| {
            let mut two = servers[1].begin_in_turn().expect("the next turn");
            let seen = two.object(TENANT, &id("first")).expect("a look").is_some();
            let second = key("second");
            two.insert_object(TENANT, &second).expect("the second");
            two.commit().expect("it loses to nobody");
            seen
        });
        std::thread::sleep(Duration::from_millis(300));
        // It does not keep out who does not ask for the turn.
        servers[1].begin().expect("begin").commit().expect("a look");
        assert!(!next.is_finished());
        one.insert_object(TENANT, &first).expect("the first");
        one.commit().expect("saved");
        assert!(next.join().expect("the second"));
    });
    assert!(
        begun.elapsed() < Duration::from_secs(4),
        "it was told at once"
    );

    let _kept = servers[0].begin_in_turn().expect("the turn");
    let late = servers[1].begin_in_turn().expect("without it");
    late.commit().expect("saved");
    let clock = servers[1].clock().expect("the clock");
    let day = Duration::from_secs(24 * 3600);
    assert!(clock > SystemTime::now() - day && clock < SystemTime::now() + day);
}

const HOUR: Duration = Duration::from_secs(3600);

/// The ticket `number` of ana, or of a client with no users.
fn ticket(number: u8, user: Option<&str>, uses_left: Option<u32>) -> KeptTicket {
    KeptTicket {
        value: [number; 32],
        client: "lab".to_owned(),
        certificate: [7; 32],
        user: user.map(str::to_owned),
        verifier: user.map(|_| [8; 32]),
        uses_left,
    }
}

/// What one server keeps another reads, and what one ends is over for the
/// other, which goes on knowing that there was one.
pub fn a_ticket_is_the_same_for_every_server_until_it_is_over(opener: &Opener<'_>) {
    let servers = [open(opener), open(opener)];
    let read = |number| {
        change(servers[1].as_ref(), |t| t.ticket(TENANT, &[number; 32])).expect("the ticket")
    };
    let keep = |ticket: &KeptTicket, lasts| {
        let kept = change(servers[0].as_ref(), |t| {
            t.keep_ticket(TENANT, ticket, lasts, HOUR, 9)
        });
        assert_eq!(kept, Ok(true));
    };
    let all = [
        ticket(1, Some("ana"), Some(3)),
        ticket(2, None, None),
        KeptTicket {
            verifier: None,
            ..ticket(3, Some("bo"), None)
        },
    ];
    for one in &all {
        assert_eq!(read(one.value[0]), None);
        keep(one, HOUR);
        assert_eq!(read(one.value[0]), Some((one.clone(), false)));
    }
    let end = |number| {
        change(servers[1].as_ref(), |t| {
            t.end_ticket(TENANT, &[number; 32], HOUR)
        })
    };
    assert_eq!(end(1), Ok(true));
    assert_eq!(end(1), Ok(false));
    assert_eq!(end(99), Ok(false));
    assert_eq!(read(1), Some((all[0].clone(), true)));
    assert_eq!(read(2), Some((all[1].clone(), false)));
    let of_another = change(servers[0].as_ref(), |t| t.ticket(OTHER_TENANT, &[2; 32]));
    assert_eq!(of_another, Ok(None));
    let ended = change(servers[0].as_ref(), |t| {
        t.end_ticket(OTHER_TENANT, &[2; 32], HOUR)
    });
    assert_eq!(ended, Ok(false));
    // By its time.
    keep(&ticket(4, None, None), Duration::from_millis(100));
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(read(4), Some((ticket(4, None, None), true)));
    assert_eq!(end(4), Ok(false));
    // And it is forgotten when it could have lasted no more.
    let short = Duration::from_millis(50);
    let kept = change(servers[0].as_ref(), |t| {
        t.keep_ticket(TENANT, &ticket(5, None, None), short, short, 9)
    });
    assert_eq!(kept, Ok(true));
    std::thread::sleep(Duration::from_millis(150));
    keep(&ticket(6, None, None), HOUR);
    assert_eq!(read(5), None);
}

/// Those that are good count, of that user of that client, whoever gives them.
/// Whoever logs in and out for ever does not fill the catalogue.
pub fn a_user_has_no_more_tickets_than_its_most(opener: &Opener<'_>) {
    let servers = [open(opener), open(opener)];
    let keep = |server: &dyn Store, ticket: &KeptTicket| loop {
        match change(server, |t| t.keep_ticket(TENANT, ticket, HOUR, HOUR, 4)) {
            Err(StoreError::Conflict) => {}
            kept => return kept.expect("asked"),
        }
    };
    let given: usize = std::thread::scope(|scope| {
        let all: Vec<_> = (0..12_u8)
            .map(|number| {
                let server = servers[usize::from(number) % 2].as_ref();
                scope.spawn(move || keep(server, &ticket(number, Some("ana"), None)))
            })
            .collect();
        let all = all.into_iter().map(|one| one.join().expect("asked"));
        all.filter(|kept| *kept).count()
    });
    assert_eq!(given, 4);
    let first = servers[0].as_ref();
    let of_another = KeptTicket {
        client: "another".to_owned(),
        ..ticket(50, Some("ana"), None)
    };
    for other in [
        ticket(51, Some("bo"), None),
        ticket(52, None, None),
        of_another,
    ] {
        assert!(keep(first, &other));
    }
    // One that has no use left is not good.
    assert!(keep(first, &ticket(60, Some("cy"), Some(1))));
    assert_eq!(change(first, |t| t.use_ticket(TENANT, &[60; 32])), Ok(true));
    for number in 61..65 {
        assert!(keep(first, &ticket(number, Some("cy"), None)));
    }
    assert!(!keep(first, &ticket(65, Some("cy"), None)));

    for number in 100..150 {
        assert!(keep(first, &ticket(number, Some("dan"), None)));
        let ended = change(first, |t| t.end_ticket(TENANT, &[number; 32], HOUR));
        assert_eq!(ended, Ok(true));
    }
    let left = (100..150).filter(|number| {
        let read = change(first, |t| t.ticket(TENANT, &[*number; 32]));
        read.expect("the ticket").is_some()
    });
    // The last ones, which are those somebody may still send.
    assert_eq!(left.collect::<Vec<u8>>(), (142..150).collect::<Vec<u8>>());
}

/// Of the requests that come together to two servers, as many have a use as
/// there were, and the rest are told so without beginning again.
pub fn the_last_use_of_a_ticket_is_of_one(opener: &Opener<'_>) {
    let servers = [open(opener), open(opener)];
    let kept = change(servers[0].as_ref(), |t| {
        t.keep_ticket(TENANT, &ticket(1, None, Some(5)), HOUR, HOUR, 9)
    });
    assert_eq!(kept, Ok(true));
    let used = std::thread::scope(|scope| {
        let all: Vec<_> = (0..16)
            .map(|number| {
                let server = servers[number % 2].as_ref();
                scope.spawn(move || {
                    let mut using = server.begin_adding().expect("begin");
                    let used = using.use_ticket(TENANT, &[1; 32]).expect("no conflict");
                    using.commit().expect("saved");
                    used
                })
            })
            .collect();
        let all = all.into_iter().map(|one| one.join().expect("asked"));
        all.filter(|used| *used).count()
    });
    assert_eq!(used, 5);
    let read = change(servers[1].as_ref(), |t| t.ticket(TENANT, &[1; 32]));
    assert_eq!(read, Ok(Some((ticket(1, None, Some(0)), false))));
    // One with no limit has none to take.
    let kept = change(servers[0].as_ref(), |t| {
        t.keep_ticket(TENANT, &ticket(2, None, None), HOUR, HOUR, 9)
    });
    assert_eq!(kept, Ok(true));
    let used = change(servers[0].as_ref(), |t| t.use_ticket(TENANT, &[2; 32]));
    assert_eq!(used, Ok(false));
}

/// Those that would be taken, of that client and no other, with what each needs
/// to be: and never what finds one.
pub fn the_good_tickets_of_a_client_come_in_the_order_they_end(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    let keep = |tenant, ticket: &KeptTicket, lasts| {
        let kept = change(store, |t| t.keep_ticket(tenant, ticket, lasts, HOUR, 9));
        assert_eq!(kept, Ok(true));
    };
    let good = |tenant, client, after, most| {
        change(store, |t| t.good_tickets(tenant, client, after, most)).expect("the tickets")
    };
    assert_eq!(good(TENANT, "lab", None, 9), []);
    keep(TENANT, &ticket(1, Some("ana"), None), 3 * HOUR);
    keep(TENANT, &ticket(2, None, Some(3)), HOUR);
    keep(TENANT, &ticket(3, Some("bo"), Some(1)), 2 * HOUR);
    // Over, used, of another client and of another tenant.
    keep(TENANT, &ticket(4, None, None), Duration::ZERO);
    keep(TENANT, &ticket(5, None, Some(0)), HOUR);
    let of_another = KeptTicket {
        client: "another".to_owned(),
        ..ticket(6, None, None)
    };
    keep(TENANT, &of_another, HOUR);
    keep(OTHER_TENANT, &ticket(7, None, None), HOUR);

    let all = good(TENANT, "lab", None, 9);
    let said: Vec<_> = all
        .iter()
        .map(|(one, verifier)| (one.user.as_deref(), one.uses_left, *verifier))
        .collect();
    let (ana, bo) = (Some("ana"), Some("bo"));
    assert_eq!(
        said,
        [
            (None, Some(3), None),
            (bo, Some(1), Some([8; 32])),
            (ana, None, Some([8; 32]))
        ]
    );
    assert!(all.iter().all(|(one, _)| one.certificate == [7; 32]));
    // A page, and those that are over at the moment of the last one but past as
    // many as were read.
    assert_eq!(good(TENANT, "lab", None, 2), all[..2]);
    let last = all[1].0.until;
    assert_eq!(good(TENANT, "lab", Some((last, 1)), 9), all[2..]);
    assert_eq!(good(TENANT, "lab", Some((last, 0)), 1), all[1..2]);
    assert_eq!(good(TENANT, "lab", Some((last, 9)), 9), []);
    assert_eq!(good(TENANT, "LAB", None, 9), []);
}

/// Two servers add to one counter at once: the second waits for the first, and
/// both are saved at the first try. If the object goes meanwhile it is a
/// conflict, and the next try passes it over.
pub fn two_servers_that_count_the_same_wait_and_neither_loses(opener: &Opener<'_>) {
    let servers = [open(opener), open(opener)];
    insert(servers[0].as_ref(), TENANT, &key("used"));
    let add = |server: &dyn Store, counter: &'static str| {
        let mut adding = server.begin_adding()?;
        // It has read before it waits, as a request does.
        adding.audit(TENANT, &[line(&id("used"), Some("success"))])?;
        adding.count(TENANT, &[(id("used"), counter, 1)])?;
        adding.commit()
    };
    add(servers[0].as_ref(), "Encrypt Counter").expect("the first use");
    std::thread::scope(|scope| {
        let mut one = servers[0].begin_adding().expect("begin");
        one.count(TENANT, &[(id("used"), "Encrypt Counter", 1)])
            .expect("counted");
        let two = scope.spawn(|| add(servers[1].as_ref(), "Encrypt Counter"));
        std::thread::sleep(Duration::from_millis(300));
        assert!(!two.is_finished(), "the counter is of the first");
        one.commit().expect("saved");
        assert_eq!(two.join().expect("the second"), Ok(()));
    });
    let read = |object: &str| {
        let read = change(servers[0].as_ref(), |t| t.counted(TENANT, &id(object)));
        read.expect("the counters")
    };
    assert_eq!(read("used"), [("Encrypt Counter".to_owned(), 3)]);

    // The same counters, given in the opposite order: neither waits for the
    // other while the other waits for it.
    let many: Vec<_> = (0..20)
        .map(|number| format!("one of many {number}"))
        .collect();
    for name in &many {
        insert(servers[0].as_ref(), TENANT, &key(name));
    }
    let uses: Vec<_> = many
        .iter()
        .map(|name| (id(name), "Encrypt Counter", 1))
        .collect();
    let mut backwards = uses.clone();
    backwards.reverse();
    std::thread::scope(|scope| {
        for (server, uses) in servers.iter().zip([&uses, &backwards]) {
            scope.spawn(move || {
                for _ in 0..100 {
                    let mut adding = server.begin_adding().expect("begin");
                    adding.count(TENANT, uses).expect("neither is refused");
                    adding.commit().expect("saved");
                }
            });
        }
    });
    for name in &many {
        assert_eq!(read(name), [("Encrypt Counter".to_owned(), 200)]);
    }

    std::thread::scope(|scope| {
        let mut gone = servers[0].begin().expect("begin");
        gone.delete_object(TENANT, 1, &id("used")).expect("removed");
        let two = scope.spawn(|| add(servers[1].as_ref(), "Decrypt Counter"));
        std::thread::sleep(Duration::from_millis(300));
        gone.commit().expect("saved");
        assert_eq!(two.join().expect("the second"), Err(StoreError::Conflict));
    });
    add(servers[1].as_ref(), "Decrypt Counter").expect("nothing to count");
}

/// Uses are added up for each object and counter, saved or not with the rest,
/// and leave with the object.
pub fn the_uses_of_an_object_add_up_and_go_with_it(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    let (used, other, gone) = (id("used"), id("other"), id("gone"));
    let read = |tenant: &str, id: &ObjectId| {
        let mut read = change(store, |t| t.counted(tenant, id)).expect("the counters");
        read.sort();
        read
    };
    insert(store, TENANT, &key("used"));
    insert(store, TENANT, &key("other"));
    assert_eq!(read(TENANT, &used), []);
    // One that is not there does not stop the others.
    let uses = [
        (used.clone(), "Encrypt Counter", 2),
        (gone.clone(), "Encrypt Counter", 5),
        (used.clone(), "Decrypt Counter", 1),
        (other.clone(), "Encrypt Counter", 7),
    ];
    change(store, |t| t.count(TENANT, &uses)).expect("counted");
    change(store, |t| t.count(TENANT, &uses[..1])).expect("counted again");
    change(store, |t| t.count("another tenant", &uses)).expect("of nobody");
    change(store, |t| t.count(TENANT, &[])).expect("nothing");
    // Not saved, not counted.
    let mut dropped = store.begin().expect("begin");
    dropped.count(TENANT, &uses).expect("counted");
    drop(dropped);
    let of = |name: &str, uses| (name.to_owned(), uses);
    let expected = [of("Decrypt Counter", 1), of("Encrypt Counter", 4)];
    assert_eq!(read(TENANT, &used), expected);
    assert_eq!(read(TENANT, &other), [of("Encrypt Counter", 7)]);
    assert_eq!(read(TENANT, &gone), []);
    assert_eq!(read("another tenant", &used), []);
    // Another object with the identifier begins from nothing.
    change(store, |t| t.delete_object(TENANT, 1, &used)).expect("removed");
    insert(store, TENANT, &key("used"));
    assert_eq!(read(TENANT, &used), []);
}

/// The audit lines of an object come back as written, in the order
/// written, each with its time.
pub fn audit_lines_stay_as_written(opener: &Opener<'_>) {
    let store = open(opener);
    let object = id("audited");
    let lines = vec![
        line(&object, None),
        AuditLine {
            request: RequestId([0xAB; 16]),
            client: None,
            user: None,
            door: None,
            operation: "journal".to_owned(),
            object: Some(object.clone()),
            outcome: Some("Undone: ñ 鍵 🔑".to_owned()),
        },
        AuditLine {
            door: Some("https json".to_owned()),
            ..line(&object, None)
        },
        line(&object, Some("Success")),
    ];
    // Lines about nothing, and about something else, are not of this one.
    let apart = vec![
        AuditLine {
            object: None,
            ..line(&object, Some("Success"))
        },
        line(&id("another"), Some("Success")),
    ];
    change(store.as_ref(), |t| {
        t.audit(TENANT, &lines[..1])?;
        t.audit(TENANT, &apart)?;
        t.audit(TENANT, &[])
    })
    .expect("the first line");
    // Many at once, as the lines of operations that change nothing arrive.
    change(store.as_ref(), |t| t.audit(TENANT, &lines[1..])).expect("the others");

    let audit = change(store.as_ref(), |t| t.audit_of_object(TENANT, &object)).expect("audit");
    let read_lines: Vec<AuditLine> = audit.iter().map(|audited| audited.line.clone()).collect();
    assert_eq!(read_lines, lines);
    assert!(audit.windows(2).all(|pair| pair[0].at <= pair[1].at));
    let age = audit[0].at.elapsed().unwrap_or_default();
    assert!(age < Duration::from_secs(3600), "written {age:?} ago");
}

/// Two servers on one catalogue write lines and give them places at once: the
/// chain is one, has every line that was saved, and has each request in its
/// order. What was sent out is noted and does not go back.
pub fn the_audit_is_one_chain_whoever_writes_it(opener: &Opener<'_>) {
    const WRITERS: u8 = 4;
    const EACH: u8 = 20;
    let servers = [open(opener), open(opener)];
    let empty = servers[0].audit_head().expect("the head");
    assert_eq!((empty.place, empty.hash, empty.waiting), (0, START, 0));
    std::thread::scope(|scope| {
        for writer in 0..WRITERS {
            let server = &servers[usize::from(writer % 2)];
            scope.spawn(move || {
                for number in 0..EACH {
                    let mut one = line(&id(&format!("{writer}")), None);
                    one.request = RequestId([number; 16]);
                    // Not saved: it is in no chain.
                    let mut dropped = server.begin().expect("begin");
                    dropped.audit(TENANT, &[one.clone()]).expect("a line");
                    drop(dropped);
                    for outcome in [None, Some("success".to_owned())] {
                        let line = AuditLine {
                            outcome,
                            ..one.clone()
                        };
                        // No writer loses to the chain: there is no retry.
                        let mut saved = server.begin().expect("begin");
                        saved.audit(TENANT, &[line]).expect("a line");
                        saved.commit().expect("saved");
                    }
                }
            });
        }
        for server in &servers {
            scope.spawn(move || {
                for _ in 0..40 {
                    server.chain_audit(7).expect("places");
                }
            });
        }
    });
    let [store, _] = &servers;
    while store.chain_audit(100).expect("the rest") > 0 {}
    let count = u64::from(WRITERS) * u64::from(EACH) * 2;
    let head = verify(store.as_ref(), &AuditKey::default()).expect("the chain fits");
    assert_eq!((head.place, head.waiting), (count, 0));

    let lines = store.audit_chained((0, 0), 1000).expect("the lines");
    for writer in 0..WRITERS {
        let object = Some(id(&format!("{writer}")));
        let of = lines.iter().map(|line| &line.audited.line);
        let of: Vec<_> = of.filter(|line| line.object == object).collect();
        let order = of
            .iter()
            .map(|line| (line.request.0[0], line.outcome.is_some()));
        assert!(order.is_sorted(), "{of:?}");
    }
    let some = store.audit_chained((5, i64::MAX), 3).expect("a page");
    assert_eq!(some[..], lines[5..8]);

    for (sent, noted) in [(9, 9), (4, 9)] {
        store.audit_sent(sent).expect("noted");
        assert_eq!(store.audit_head().expect("the head").sent, noted);
    }
}

/// Every line is found by each of its fields and by all of them, letter by letter,
/// and by nothing else. A page goes on from the last one, and says what it went
/// through when it found nothing.
pub fn the_audit_is_gone_back_through_by_what_is_asked(opener: &Opener<'_>) {
    let store = open(opener);
    let some = |text: &str| Some(text.to_owned());
    let of = |number: u8, client: Option<&str>, operation: &str, outcome: Option<&str>| AuditLine {
        request: RequestId([number; 16]),
        client: client.map(str::to_owned),
        user: (number == 2).then(|| "ana".to_owned()),
        door: None,
        operation: operation.to_owned(),
        object: match number {
            2 => Some(id("object 10")),
            4 => None,
            _ => Some(id("object 1")),
        },
        outcome: outcome.map(str::to_owned),
    };
    let lines = [
        of(1, Some("app"), "Create", None),
        of(1, Some("app"), "Create", Some("success")),
        of(2, Some("app_"), "Get", Some("failed: ItemNotFound")),
        of(
            3,
            None,
            "journal: Create",
            Some("unknown: left to the journal"),
        ),
        of(4, None, "Configuration", Some("in: success")),
        of(5, Some("app"), "get", Some("success")),
    ];
    for line in &lines {
        change(store.as_ref(), |t| {
            t.audit(TENANT, std::slice::from_ref(line))
        })
        .expect("a line");
        std::thread::sleep(Duration::from_millis(2));
    }
    // The last two wait for their place.
    assert_eq!(store.chain_audit(4), Ok(4));
    let all = AuditSearch::default();
    let back = |search: &AuditSearch, before, most, look_at| -> LookedBack {
        store
            .audit_back(search, before, most, look_at)
            .expect("the lines")
    };
    let whole = back(&all, None, 100, 100);
    let read: Vec<_> = whole
        .lines
        .iter()
        .rev()
        .map(|one| &one.audited.line)
        .collect();
    assert_eq!(read, lines.iter().collect::<Vec<_>>());
    assert_eq!((whole.looked_at, whole.more), (6, false));
    assert!(whole.lines[..2].iter().all(|line| line.chained.is_none()));
    let chained = store.audit_chained((0, 0), 10).expect("the chain");
    for (one, same) in whole.lines[2..].iter().rev().zip(&chained) {
        assert_eq!(one.chained, Some((same.place, same.hash)));
        assert_eq!((one.number, &one.tenant), (same.number, &same.tenant));
        assert_eq!(
            (&one.audited, one.line_hash),
            (&same.audited, same.line_hash)
        );
    }

    let at = |number: usize| Some(whole.lines[6 - number].audited.at);
    // Each with the lines it finds, counted from 1.
    let asked: [(AuditSearch, &[usize]); 19] = [
        (
            AuditSearch {
                object: some("object 1"),
                ..all.clone()
            },
            &[6, 4, 2, 1],
        ),
        (
            AuditSearch {
                object: some("object"),
                ..all.clone()
            },
            &[],
        ),
        (
            AuditSearch {
                client: some("app"),
                ..all.clone()
            },
            &[6, 2, 1],
        ),
        (
            AuditSearch {
                client: some("app_"),
                ..all.clone()
            },
            &[3],
        ),
        (
            AuditSearch {
                client: some("%"),
                ..all.clone()
            },
            &[],
        ),
        (
            AuditSearch {
                client: some("' OR true --"),
                ..all.clone()
            },
            &[],
        ),
        (
            AuditSearch {
                user: some("ana"),
                ..all.clone()
            },
            &[3],
        ),
        (
            AuditSearch {
                operation: some("Get"),
                ..all.clone()
            },
            &[3],
        ),
        (
            AuditSearch {
                operation: some("Create"),
                ..all.clone()
            },
            &[2, 1],
        ),
        (
            AuditSearch {
                result: some("success"),
                ..all.clone()
            },
            &[6, 2],
        ),
        (
            AuditSearch {
                result: some("failed"),
                ..all.clone()
            },
            &[3],
        ),
        (
            AuditSearch {
                result: some("unknown"),
                ..all.clone()
            },
            &[4],
        ),
        (
            AuditSearch {
                result: some("intention"),
                ..all.clone()
            },
            &[1],
        ),
        (
            AuditSearch {
                request: Some(RequestId([1; 16])),
                ..all.clone()
            },
            &[2, 1],
        ),
        (
            AuditSearch {
                from: at(3),
                ..all.clone()
            },
            &[6, 5, 4, 3],
        ),
        (
            AuditSearch {
                to: at(3),
                ..all.clone()
            },
            &[2, 1],
        ),
        (
            AuditSearch {
                from: at(2),
                to: at(4),
                ..all.clone()
            },
            &[3, 2],
        ),
        (
            AuditSearch {
                client: some("app"),
                operation: some("get"),
                ..all.clone()
            },
            &[6],
        ),
        (
            AuditSearch {
                object: some("object 1"),
                user: some("ana"),
                ..all.clone()
            },
            &[],
        ),
    ];
    for (search, expected) in &asked {
        let numbers: Vec<_> = expected
            .iter()
            .map(|one| whole.lines[6 - one].number)
            .collect();
        let found = back(search, None, 100, 100);
        let read: Vec<_> = found.lines.iter().map(|line| line.number).collect();
        assert_eq!((read, found.more), (numbers.clone(), false), "{search:?}");
        // One at a time, and going through two at most: each once.
        for (most, look_at) in [(1, 100), (100, 2), (1, 1)] {
            let (mut read, mut before, mut looked_at) = (Vec::new(), None, 0);
            loop {
                let page = back(search, before, most, look_at);
                assert!(page.lines.len() <= most as usize && page.looked_at <= look_at.into());
                read.extend(page.lines.iter().map(|line| line.number));
                looked_at += page.looked_at;
                if !page.more {
                    break;
                }
                before = page.back_to.map(|(number, _)| number);
            }
            assert_eq!(read, numbers, "{search:?}, {most} of {look_at}");
            assert!(looked_at <= 6);
        }
    }
    // Nothing yet, and where it stopped.
    let nothing = back(&asked[12].0, None, 100, 3);
    let third = &whole.lines[2];
    let expected = LookedBack {
        lines: Vec::new(),
        looked_at: 3,
        back_to: Some((third.number, third.audited.at)),
        more: true,
    };
    assert_eq!(nothing, expected);

    // Another tenant has an object with the same identifier: both, or that of one.
    change(store.as_ref(), |t| t.audit(OTHER_TENANT, &lines[..1])).expect("a line");
    for (tenant, object, expected) in [
        (None, some("object 1"), [1, 4]),
        (some(OTHER_TENANT), some("object 1"), [1, 0]),
        (some(TENANT), some("object 1"), [0, 4]),
        (some(OTHER_TENANT), some("object 10"), [0, 0]),
        (some(OTHER_TENANT), None, [1, 0]),
        (some(TENANT), None, [0, 6]),
        (some("nobody"), None, [0, 0]),
    ] {
        let search = AuditSearch {
            tenant,
            object,
            ..all.clone()
        };
        let found = back(&search, None, 100, 100).lines;
        let of = |tenant| found.iter().filter(|line| line.tenant == tenant).count();
        assert_eq!([of(OTHER_TENANT), of(TENANT)], expected, "{search:?}");
        assert_eq!(found.len(), expected.iter().sum::<usize>());
    }
}

/// A catalogue made with one plugin does not open with the name of
/// another, and what it holds is not touched by the attempt.
pub fn a_catalogue_belongs_to_one_plugin(opener: &Opener<'_>) {
    let store = opener("software").expect("the first opening makes the catalogue");
    insert(store.as_ref(), TENANT, &key("kept"));
    drop(store);

    for other in ["pkcs11", "Software", "software ", "softwar", ""] {
        match opener(other) {
            Err(StoreError::WrongPlugin {
                catalogue,
                configured,
            }) => assert_eq!(
                (catalogue.as_str(), configured.as_str()),
                ("software", other)
            ),
            // A name the catalogue could never have is refused as such.
            Err(StoreError::Invalid(_)) => {}
            Err(error) => panic!("opened with {other:?}: {error}"),
            Ok(_) => panic!("the catalogue of \"software\" opened with {other:?}"),
        }
    }
    let store = opener("software").expect("its own plugin opens it again");
    assert!(read(store.as_ref(), TENANT, &id("kept")).is_some());
}

/// Several servers that start at once on an empty catalogue: it is made
/// once, and it belongs to one plugin.
pub fn opened_at_once_it_is_made_once(opener: &Opener<'_>) {
    const SERVERS: usize = 6;
    let barrier = Barrier::new(SERVERS);
    let names = ["one", "two"];
    let outcomes: Vec<Result<Box<dyn Store>, StoreError>> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..SERVERS)
            .map(|number| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    opener(names[number % 2])
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().expect("a thread of the check"))
            .collect()
    });
    let opened: Vec<usize> = (0..SERVERS).filter(|&n| outcomes[n].is_ok()).collect();
    let winner = names[opened[0] % 2];
    for (number, outcome) in outcomes.iter().enumerate() {
        match outcome {
            Ok(_) => assert_eq!(names[number % 2], winner, "two plugins opened it"),
            Err(StoreError::WrongPlugin { catalogue, .. }) => {
                assert_eq!(catalogue, winner);
                assert_ne!(names[number % 2], winner);
            }
            Err(error) => panic!("server {number}: {error}"),
        }
    }
    assert_eq!(opened.len(), SERVERS / 2);
    // Every one of them works on the same catalogue.
    for (count, &number) in opened.iter().enumerate() {
        let store = outcomes[number].as_ref().expect("opened");
        insert(store.as_ref(), TENANT, &key(&format!("by server {number}")));
        assert_eq!(find(store.as_ref(), TENANT, &[]).len(), count + 1);
    }
}

/// What the comparison with the backend reads: every object that has a key,
/// once, whatever the page; and which references are of one, however long.
pub fn the_objects_with_a_key_come_in_pages_and_their_keys_are_known(open: &Opener<'_>) {
    let store = self::open(open);
    let long = KeyRef(vec![7; 64 << 10]);
    let keys = [
        ("b", Some(KeyRef(vec![1]))),
        ("a", Some(KeyRef(vec![2]))),
        ("c", None),
        ("d", Some(long.clone())),
    ];
    change(store.as_ref(), |t| {
        for (name, reference) in &keys {
            let object = Object {
                key: reference.clone(),
                ..key(name)
            };
            t.insert_object(TENANT, &object)?;
        }
        let of_another = Object {
            key: Some(KeyRef(vec![9])),
            ..key("e")
        };
        t.insert_object(OTHER_TENANT, &of_another)
    })
    .expect("saved");
    for most in [1, 2, 10] {
        let (mut found, mut after) = (Vec::new(), None);
        loop {
            let page = store.objects_with_key(TENANT, after.as_ref(), most);
            let page = page.expect("a page");
            assert!(page.len() <= most as usize);
            let Some(last) = page.last() else { break };
            after = Some(last.clone());
            found.extend(page);
        }
        assert_eq!(found, [id("a"), id("b"), id("d")]);
    }
    let asked = [KeyRef(vec![1]), KeyRef(vec![3]), KeyRef(vec![9]), long];
    let mut known = store.known_keys(&asked).expect("the known ones");
    known.sort_by_key(|key| (key.0.len(), key.0[0]));
    assert_eq!(
        known,
        [asked[0].clone(), asked[2].clone(), asked[3].clone()]
    );
    assert_eq!(store.known_keys(&[]), Ok(Vec::new()));
    change(store.as_ref(), |t| {
        let of = |tenant: &str, name| Some((tenant.to_owned(), id(name)));
        let theirs = of(OTHER_TENANT, "e");
        let all = [of(TENANT, "b"), None, theirs, of(TENANT, "d")];
        for (key, of) in asked.iter().zip(all) {
            assert_eq!(t.object_of_key(key)?, of);
        }
        let minute = Duration::from_secs(60);
        t.journal_open(TENANT, &id("h"), None, JournalKind::Create, minute)?;
        assert_eq!(t.labelled(&id("h"))?, of(TENANT, "h"));
        Ok(())
    })
    .expect("looked");
}

/// What waits is counted, of every tenant, with how long its oldest has: an
/// operation until it is closed, and a line until it has its place or, if the
/// lines are sent out, until it is noted as sent.
pub fn what_waits_is_counted_with_its_oldest(opener: &Opener<'_>) {
    let store = open(opener);
    let store = store.as_ref();
    let waiting = |sent_out| store.waiting(sent_out).expect("what waits");
    let nothing = Waiting {
        journal: 0,
        journal_oldest: Duration::ZERO,
        audit: 0,
        audit_oldest: Duration::ZERO,
    };
    assert_eq!((waiting(false), waiting(true)), (nothing, nothing));
    let write = |tenant, name: &str| {
        change(store, |t| {
            t.audit(tenant, &[line(&id(name), None)])?;
            let kind = JournalKind::Create;
            t.journal_open(tenant, &id(name), None, kind, Duration::ZERO)
        })
        .expect("saved")
    };
    let pause = Duration::from_millis(300);
    let first = write(TENANT, "a");
    std::thread::sleep(pause);
    write(OTHER_TENANT, "b");
    let both = waiting(false);
    assert_eq!((both.journal, both.audit), (2, 2));
    assert!(both.journal_oldest >= pause && both.audit_oldest >= pause);

    change(store, |t| {
        t.journal_close(TENANT, first, JournalEnd::Done, None)
    })
    .expect("closed");
    assert_eq!(store.chain_audit(1), Ok(1));
    let (chained, sent) = (waiting(false), waiting(true));
    assert_eq!((chained.journal, chained.audit), (1, 1));
    assert!(chained.journal_oldest < both.journal_oldest);
    assert!(chained.audit_oldest < both.audit_oldest);
    assert_eq!(sent.audit, 2);
    assert!(sent.audit_oldest >= both.audit_oldest);
    store.audit_sent(1).expect("noted");
    assert_eq!(waiting(true).audit, 1);
    assert_eq!(store.chain_audit(10), Ok(1));
    assert_eq!((waiting(false).audit, waiting(true).audit), (0, 1));
    store.audit_sent(2).expect("noted");
    assert_eq!(waiting(true).audit, 0);
    assert_eq!(waiting(true).audit_oldest, Duration::ZERO);
}

/// And there is nothing to accept: what it has open stays open.
pub fn a_catalogue_that_stayed_in_its_place_was_not_restored(open: &Opener<'_>) {
    drop(open(PLUGIN).expect("open"));
    let store = open(PLUGIN).expect("open again");
    assert_eq!(store.restored(), Ok(None));
    let mut transaction = store.begin().expect("a transaction");
    let row = transaction.journal_open(TENANT, &id("a"), None, JournalKind::Create, Duration::ZERO);
    row.expect("a row");
    transaction.commit().expect("saved");
    let mut transaction = store.begin().expect("a transaction");
    let accepted = transaction.accept_restored("a note");
    assert_eq!(accepted, Err(StoreError::NotFound));
    assert_eq!(transaction.commit(), Err(StoreError::Aborted));
    let mut transaction = store.begin().expect("a transaction");
    let due = transaction.journal_due_all_tenants(10).expect("the rows");
    assert_eq!(due.len(), 1);
}

/// Tells each object that was replaced, with nothing of what changed.
fn replaced_ones(changes: &[Change]) -> Vec<Told> {
    let changes = changes.iter().filter(|change| change.before.is_some());
    let told = changes.map(|change| Told {
        object: change.after.id.clone(),
        owner: change.after.owner.clone(),
        changed: vec!["State".to_owned()],
        gone: vec!["Name".to_owned(), "x:y".to_owned()],
        replaced: Some(ObjectId("another".to_owned())),
    });
    told.collect()
}

/// Who listens to a server hears what is saved in any, once, in the order it
/// was, and what began before and is saved late too. What is not saved is not
/// told.
pub fn a_listener_hears_what_is_saved_from_then_on(opener: &Opener<'_>) {
    let servers = [open(opener), open(opener)];
    let [here, there] = servers.map(|store| WatchedStore::new(store, replaced_ones));
    let ids = ["heard", "late", "second"];
    for id in ids {
        change(&here, |t| t.insert_object(TENANT, &key(id))).expect("insert");
    }
    let replace = |t: &mut dyn Transaction, id: &str| {
        let stored = t.object(TENANT, &key(id).id)?.expect("there");
        t.replace_object(TENANT, stored.version, &stored.object)
    };
    let after = |place| there.changes(place, 1000).expect("the changes");
    let until_told = |count: usize| {
        let until = Instant::now() + Duration::from_secs(60);
        while after((0, 0)).told.len() < count {
            assert!(Instant::now() < until, "a transaction goes on");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    change(&there, |t| replace(t, "heard")).expect("saved before anybody listens");
    until_told(1);
    let mut late = there.begin().expect("begin");
    replace(&mut *late, "late").expect("replace");
    let first = here.listen(TENANT).expect("listen");
    // As many as are waited for, or none in a second. Any transaction of the
    // whole PostgreSQL, those of another test too, may delay them.
    let heard = |told: &Receiver<Changes>, count: usize| -> Vec<String> {
        let mut all = Vec::new();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(1050));
            here.hear();
            all.extend(told.try_iter().flat_map(|one| one.to_vec()));
            if all.len() >= count {
                break;
            }
        }
        let all = all.into_iter().map(|told| {
            let change = Change {
                before: Some(key(&told.object.0)),
                after: key(&told.object.0),
            };
            assert_eq!(told, replaced_ones(&[change])[0]);
            told.object.0
        });
        all.collect()
    };
    assert_eq!(heard(&first, 0), [""; 0]);

    late.commit().expect("commit");
    change(&there, |t| replace(t, "second")).expect("saved");
    let mut dropped = there.begin().expect("begin");
    replace(&mut *dropped, "heard").expect("replace");
    drop(dropped);
    assert_eq!(heard(&first, 2), ["late", "second"]);
    assert_eq!(heard(&first, 0), [""; 0]);
    // Each is told what is of its tenant, whoever reads it.
    let of_another = here.listen(OTHER_TENANT).expect("listen");
    insert(&there, OTHER_TENANT, &key("second"));
    let theirs = change(&there, |t| {
        let stored = t.object(OTHER_TENANT, &id("second"))?.expect("there");
        t.replace_object(OTHER_TENANT, stored.version, &stored.object)
    });
    theirs.expect("saved");
    assert_eq!(heard(&of_another, 1), ["second"]);
    assert_eq!(heard(&first, 0), [""; 0]);
    drop(of_another);

    // More than what is read at once, for two that listen.
    let second = here.listen(TENANT).expect("listen");
    for _ in 0..250 {
        change(&there, |t| replace(t, "heard")).expect("saved");
    }
    for told in [&first, &second] {
        assert_eq!(heard(told, 250), ["heard"; 250]);
    }

    // What changed here is read at once: whoever listens is woken.
    change(&here, |t| replace(t, "second")).expect("saved");
    let woken = first
        .recv_timeout(Duration::from_millis(900))
        .expect("woken");
    assert!(woken.is_empty());
    assert_eq!(heard(&first, 1), ["second"]);

    // An object that is not there any more is not told, nor what is forgotten.
    change(&there, |t| replace(t, "late")).expect("saved");
    change(&there, |t| {
        let stored = t.object(TENANT, &key("late").id)?.expect("there");
        t.delete_object(TENANT, stored.version, &key("late").id)
    })
    .expect("deleted");
    assert_eq!(heard(&first, 0), [""; 0]);
    let all = after((0, 0));
    assert!(all.told.len() > 250 && !all.more);
    change(&there, |t| replace(t, "second")).expect("saved");
    there.forget_the_old().expect("noted");
    assert!(
        after((0, 0)).told.len() > 250,
        "nobody had the time to read them"
    );
    let long_ago = all.at - Duration::from_secs(601);
    *there.old.lock().expect("the place") = Some((long_ago, all.until));
    there.forget_the_old().expect("forgotten");
    until_told(1);
    assert_eq!(after((0, 0)).told.len(), 1);
    assert_eq!(after(all.until).told, after((0, 0)).told);
}
