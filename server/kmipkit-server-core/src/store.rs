//! The catalogue, as the core sees it: what the server knows of every
//! object, the audit trail, and the journal of operations not finished.
//!
//! The core speaks to the catalogue through two traits and never writes SQL
//! (decision 0005). [`Store`] is the catalogue; [`Transaction`] is one
//! change to it, whole or not at all. The implementation on PostgreSQL is
//! the package `kmipkit-server-postgres`. Another database enters by
//! implementing the two traits and passing the battery of this module
//! (`battery`, with the feature `testing`).
//!
//! # The rules every implementation keeps
//!
//! 1. **All or nothing.** What a transaction writes is saved at
//!    [`commit`](Transaction::commit), together, or it is not saved. A
//!    transaction that is dropped saves nothing.
//! 2. **A step that fails ends the transaction.** After a method answers an
//!    error, every other method answers [`StoreError::Aborted`], `commit`
//!    too, and nothing of the transaction is saved. Forgetting to look at
//!    an error cannot save half a change.
//! 3. **Nothing is overwritten in silence.** An object has a version, which
//!    grows with each change. A change names the version it read; if the
//!    object has changed since, it answers [`StoreError::Conflict`]. What
//!    a transaction read stays true until it commits, or the commit answers
//!    `Conflict`: two transactions that check a rule and then write cannot
//!    both pass.
//! 4. **A client's query names its tenant.** It is the first argument of
//!    every method a request of a client uses. What belongs to another
//!    tenant is not there: not found, not listed, not changed; an identifier
//!    or a name that another tenant has is free. The methods with no tenant are
//!    of the server's own tasks and of its operator, and each says so: no answer
//!    to a client comes of one of them, with the exception of decision 0089,
//!    point 6.
//! 5. **A value is stored whole or refused.** What the catalogue cannot hold
//!    answers [`StoreError::Invalid`], which says what and why. Nothing is
//!    cut, and nothing is changed on the way.
//! 6. **A catalogue belongs to one plugin** (decision 0007). It is opened
//!    with the name of the plugin, and one made with another name does not
//!    open: [`StoreError::WrongPlugin`].
//! 7. **A name is of one object** (decision 0022). The texts of the
//!    attributes called [`UNIQUE_NAME`] of the objects of a tenant that are
//!    not destroyed are all different, and it is the catalogue that sees
//!    to it, not a look before a write: of two transactions that give two
//!    objects one name at once, one is saved and the other answers
//!    [`StoreError::NameTaken`] or [`StoreError::Conflict`]. An object
//!    cannot have the same name twice either. Of two objects that had one
//!    name before there was this rule, the newer keeps its attribute, and
//!    is changed in everything else as any other.
//! 8. **Nothing is added to a tenant that is not there** (decision 0089).
//!    [`insert_object`](Transaction::insert_object), and
//!    [`journal_open`](Transaction::journal_open) of a creation, answer
//!    [`StoreError::NoTenant`] if nobody added the tenant, or if it was closed
//!    since: the catalogue sees to it, whatever each server believes.
//! 9. **A tenant has one half of a key** (decision 0118).
//!    [`insert_object`](Transaction::insert_object) and
//!    [`replace_object`](Transaction::replace_object) remember what an object says of its key
//!    ([`Object::remembered`]), for good, and answer [`StoreError::OtherHalf`] to a private key
//!    whose public half is or was trusted to wrap, and the other way round.
//!
//! # Key material
//!
//! The catalogue holds no key material of the server's own. What it holds of
//! a key is the reference of the plugin ([`KeyRef`]), which only the plugin
//! understands. A plugin that keeps its keys inside the reference wraps
//! them itself, before the server sees them. A reference is still not for
//! other eyes: it is never written to an error or a log, and its `Debug`
//! shows its length only.
//!
//! [`journal_due_all_tenants`]: Transaction::journal_due_all_tenants

use std::fmt;
use std::time::{Duration, SystemTime};

use kmipkit::protocol::Enumerated;
use kmipkit::spec::{KeyFormatType, ObjectType, State};
use kmipkit_plugin::Context;
pub use kmipkit_plugin::{KeyClass, KeyRef, ObjectId, RequestId};

#[cfg(feature = "testing")]
pub mod battery;
pub mod chain;
#[cfg(feature = "testing")]
mod failing;
mod watched;
#[cfg(feature = "testing")]
pub use failing::FailingStore;
pub use watched::{Change, Changes, WatchedStore};

use chain::{AuditHead, Chained};

/// The name of the attribute whose texts no two objects of a tenant share
/// (rule 7): the one the specification gives the attribute *Name* (KMIP
/// 2.1, section 4.32: "Names SHALL be unique within a given key
/// management server").
pub const UNIQUE_NAME: &str = "Name";

/// The tenant that is always there, of the clients whose configuration says
/// none, and of what the server does for no tenant.
pub const DEFAULT_TENANT: &str = Context::DEFAULT_TENANT;

/// An object, told from any other of the server: its tenant and its identifier.
pub type InTenant = (String, ObjectId);

/// A tenant of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tenant {
    /// Its name, which nobody else ever has.
    pub name: String,
    /// When it was added.
    pub added: SystemTime,
    /// Since when it is being removed, or is. `None`: it is in use.
    pub closed: Option<SystemTime>,
}

/// Why no tenant can be called so. The name is in every line of the audit
/// trail, in the configuration and in commands.
pub fn tenant_name(name: &str) -> Result<(), &'static str> {
    let good = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
    match (1..=64).contains(&name.len()) && name.bytes().all(good) {
        true => Ok(()),
        false => Err("the name of a tenant has from 1 to 64 letters, digits, '.', '_' and '-'"),
    }
}

/// What a client that listens may be told of an object: names, and never a
/// value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// The object.
    pub object: ObjectId,
    /// Whose it is, when this is read: that of when it was written is not kept.
    pub owner: String,
    /// The attributes that have another value.
    pub changed: Vec<String>,
    /// Those that have none now.
    pub gone: Vec<String>,
    /// The object is new, and replaces this one.
    pub replaced: Option<ObjectId>,
}

/// A place among the changes: the number of a transaction, and which of its
/// changes.
pub type Place = (u64, i32);

/// What changed since a [`Place`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct News {
    /// The changes, in order, of objects that are there still, each with the
    /// tenant of its object.
    pub told: Vec<(String, Told)>,
    /// Where to go on from.
    pub until: Place,
    /// When this was read, by the clock of the catalogue.
    pub at: SystemTime,
    /// There may be more already.
    pub more: bool,
}

/// A ticket of *Login*, as the catalogue keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptTicket {
    /// The SHA-256 of its value, which is nowhere.
    pub value: [u8; 32],
    /// The client that logged in.
    pub client: String,
    /// The SHA-256 of the certificate of the connection that logged in.
    pub certificate: [u8; 32],
    /// The user. `None`: its client has none.
    pub user: Option<String>,
    /// The SHA-256 of the verifier of the password the user had, if it had one.
    pub verifier: Option<[u8; 32]>,
    /// How many requests it is still good for, if there is a limit.
    pub uses_left: Option<u32>,
}

/// A ticket that is good, for who looks at them: with nothing that finds it or
/// that somebody could send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoodTicket {
    /// The SHA-256 of the certificate of the connection that logged in.
    pub certificate: [u8; 32],
    /// The user. `None`: its client has none.
    pub user: Option<String>,
    /// When it is over, by the clock of the catalogue.
    pub until: SystemTime,
    /// How many requests it is still good for, if there is a limit.
    pub uses_left: Option<u32>,
}

/// The same, with its [`verifier`](KeptTicket::verifier), which is for the core and
/// not for who looks.
pub type KeptGood = (GoodTicket, Option<[u8; 32]>);

/// A place among the good tickets of a client: when the last one that was read is
/// over, and how many of those that are over at that very moment were read. It
/// names no ticket: whoever pages through them is told it.
pub type TicketPlace = (SystemTime, u32);

/// The catalogue. One per server; every thread of the server uses the same.
pub trait Store: Send + Sync {
    /// Starts a change. Reading goes through a transaction too: what it
    /// reads is one moment of the catalogue.
    fn begin(&self) -> Result<Box<dyn Transaction + '_>, StoreError>;

    /// The same, one at a time among every server of the catalogue that asks
    /// for it like this: for a change that lost to another, tried again. It
    /// protects nothing that [`begin`](Store::begin) does not. So it waits for
    /// a few seconds at most, and then begins without its turn.
    fn begin_in_turn(&self) -> Result<Box<dyn Transaction + '_>, StoreError>;

    /// The same, for a change that only adds: lines of the audit trail, and
    /// [`count`](Transaction::count); and for [`use_ticket`](Transaction::use_ticket),
    /// which looks and takes in one statement. Two that add to one counter wait for each
    /// other, and neither loses: with [`begin`](Store::begin) the second would
    /// begin again, and with several servers at one key there is always a
    /// second. **What it reads is not one moment of the catalogue**, so nothing
    /// is decided in it.
    fn begin_adding(&self) -> Result<Box<dyn Transaction + '_>, StoreError>;

    /// The tenants, the first that was added before the others, and those that
    /// were closed too.
    fn tenants(&self) -> Result<Vec<Tenant>, StoreError>;

    /// The changes of every tenant that were saved after a place, `most` at most: only those
    /// with no transaction before them that goes on, whoever's it is, so that
    /// none is skipped. With 0, how far it is alone.
    fn changes(&self, after: Place, most: u32) -> Result<News, StoreError>;

    /// Forgets the changes of the transactions before the one of this place.
    fn forget_changes(&self, before: Place) -> Result<(), StoreError>;

    /// The time by the clock of the catalogue, which its servers share.
    fn clock(&self) -> Result<SystemTime, StoreError>;

    // --- The chain of the audit trail ------------------------------------------
    //
    // For the server's own task and for `audit verify`, and of every tenant.
    // They are apart from any transaction, so that a request never waits for
    // the chain, nor loses to it.

    /// Gives their place in the [`chain`] to the saved lines that have
    /// none, in the order of their numbers, `most` of them at most, and
    /// answers how many. All of them or none. Two servers that do it at once
    /// do it one after the other: the chain is one.
    fn chain_audit(&self, most: u32) -> Result<u32, StoreError>;

    /// Where the chain ends.
    fn audit_head(&self) -> Result<AuditHead, StoreError>;

    /// The lines of the chain after this place and this number, in the
    /// order of the two, `most` of them at most. No two lines have one
    /// place, and a catalogue somebody wrote in may have them.
    fn audit_chained(&self, after: (u64, i64), most: u32) -> Result<Vec<Chained>, StoreError>;

    /// Goes back through the audit trail, those that wait for their place too, from
    /// the line before this number (`None`: from the last one). It stops once it has
    /// found `most` lines, or gone through `look_at`, or come to those that are older
    /// than [`AuditSearch::from`].
    fn audit_back(
        &self,
        search: &AuditSearch,
        before: Option<i64>,
        most: u32,
        look_at: u32,
    ) -> Result<LookedBack, StoreError>;

    /// Notes that the lines up to this place were sent out of the
    /// catalogue. It never goes back.
    fn audit_sent(&self, place: u64) -> Result<(), StoreError>;

    // --- What is compared with the backend -------------------------------------
    //
    // For the server's own task, and apart from any transaction for the same
    // reason. Each reads one moment of the catalogue.

    /// The objects of the tenant that have a key in the backend, after this
    /// one, `most` of them at most, in an order that does not change. An
    /// empty page is the end.
    fn objects_with_key(
        &self,
        tenant: &str,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError>;

    /// The objects of this type of a tenant that are not destroyed and have no *Public Key
    /// Hash*, which this server gives them (`core::facts`), as
    /// [`objects_with_key`](Store::objects_with_key) pages them.
    fn with_no_hash(
        &self,
        tenant: &str,
        object_type: ObjectType,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError>;

    /// Which of these references an object has, of any tenant.
    fn known_keys(&self, keys: &[KeyRef]) -> Result<Vec<KeyRef>, StoreError>;

    // --- A catalogue that was restored -----------------------------------------

    /// Why this catalogue is not the one the server left, but a copy of it
    /// from another moment, as far as it can be seen; or `None`. It says so
    /// until somebody accepts it
    /// ([`accept_restored`](Transaction::accept_restored)).
    fn restored(&self) -> Result<Option<String>, StoreError>;

    /// What waits in the catalogue, for the metrics of the server: of every
    /// tenant, and apart from any transaction. It never reads a table whole.
    /// `sent_out`: whether a line of the audit trail waits until it is noted
    /// as sent ([`audit_sent`](Store::audit_sent)), and not until it has its
    /// place in the chain.
    fn waiting(&self, sent_out: bool) -> Result<Waiting, StoreError>;

    /// The nodes that have the catalogue open, by their connections, the oldest
    /// first and 1000 at most. One that vanished is here until PostgreSQL knows it.
    fn nodes(&self) -> Result<Vec<Node>, StoreError>;

    /// How many objects the clients of **every tenant** have, by their type and by their
    /// state at a time ([`StateAt`]), the most first: those that
    /// [`find_of_every_client`](Transaction::find_of_every_client) finds. It reads the
    /// table whole, so whoever asks keeps the answer. For whoever operates the server.
    fn objects_counted(&self, now: i64, protect_stop: bool) -> Result<Vec<Counted>, StoreError>;

    /// How the database that the catalogue is in is. For whoever operates the server.
    fn database(&self) -> Result<Database, StoreError>;

    /// The open operations of the journal of **every tenant**, or of this one if
    /// it is given, due or not, the oldest first: those after `after`, `most` at most. For whoever
    /// operates the server, never for the request of a client.
    fn journal_open_all_tenants(
        &self,
        tenant: Option<&str>,
        after: Option<JournalId>,
        most: u32,
    ) -> Result<Vec<JournalEntry>, StoreError>;
}

/// A server that has the catalogue open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// The number it took when it started, in 8 hexadecimal digits.
    pub id: String,
    /// From where it connects. `None` if it is by a Unix socket.
    pub address: Option<String>,
    /// Since when its oldest connection is open, by the clock of the catalogue.
    pub since: SystemTime,
}

/// Which half of a key the tenant had first. The other does not come any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Half {
    /// The private one is or was here.
    Private,
    /// The public one is or was trusted to wrap: keys left for whoever has the private one,
    /// and that is another place.
    Trusted,
}

/// What a tenant remembers of a key or of a certificate, by its hash, when no object is left.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyFact {
    /// Which half it had first.
    pub half: Option<Half>,
    /// Whether the key was compromised, or the certificate revoked.
    pub revoked: bool,
    /// What [`made_for`](Transaction::made_for) noted of the hash, if it did.
    pub made_for: Option<String>,
}

/// What an object says that is to be remembered ([`Object::remembered`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remembered {
    /// Of what: a hash in hexadecimal.
    pub hash: String,
    /// Which half of the key the object is, if that counts.
    pub half: Option<Half>,
    /// Whether it was compromised or revoked.
    pub revoked: bool,
}

/// How many objects are of a type and in a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    /// The type.
    pub object_type: Enumerated<ObjectType>,
    /// The state.
    pub state: Enumerated<State>,
    /// How many: one at least.
    pub count: u64,
}

/// The database that the catalogue is in, and the server that has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    /// The version of that server: `18.1`.
    pub version: String,
    /// The version of TLS of the connection: `1.3`. `None`: it has none.
    pub tls: Option<String>,
    /// How much the database takes, all that is in it.
    pub bytes: u64,
    /// The connections of that server, of any program, and how many a program like this
    /// one may open in all.
    pub connections: (u64, u64),
    /// How long a statement that does nothing took.
    pub took: Duration,
}

/// What waits in the catalogue: how much, and for how long the oldest has, by
/// the clock of the catalogue. Zero if nothing does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waiting {
    /// The operations open in the journal, those a request is at among them.
    pub journal: u64,
    /// Since the oldest was opened.
    pub journal_oldest: Duration,
    /// The lines of the audit trail.
    pub audit: u64,
    /// Since the oldest was written.
    pub audit_oldest: Duration,
}

/// A catalogue that is shared: a test keeps a hand on the one it gave the
/// core.
impl<T: Store + ?Sized> Store for std::sync::Arc<T> {
    fn begin(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        (**self).begin()
    }

    fn begin_in_turn(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        (**self).begin_in_turn()
    }

    fn begin_adding(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        (**self).begin_adding()
    }

    fn tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        (**self).tenants()
    }

    fn changes(&self, after: Place, most: u32) -> Result<News, StoreError> {
        (**self).changes(after, most)
    }

    fn forget_changes(&self, before: Place) -> Result<(), StoreError> {
        (**self).forget_changes(before)
    }

    fn clock(&self) -> Result<SystemTime, StoreError> {
        (**self).clock()
    }

    fn chain_audit(&self, most: u32) -> Result<u32, StoreError> {
        (**self).chain_audit(most)
    }

    fn audit_head(&self) -> Result<AuditHead, StoreError> {
        (**self).audit_head()
    }

    fn audit_chained(&self, after: (u64, i64), most: u32) -> Result<Vec<Chained>, StoreError> {
        (**self).audit_chained(after, most)
    }

    fn audit_back(
        &self,
        search: &AuditSearch,
        before: Option<i64>,
        most: u32,
        look_at: u32,
    ) -> Result<LookedBack, StoreError> {
        (**self).audit_back(search, before, most, look_at)
    }

    fn audit_sent(&self, place: u64) -> Result<(), StoreError> {
        (**self).audit_sent(place)
    }

    fn objects_with_key(
        &self,
        tenant: &str,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError> {
        (**self).objects_with_key(tenant, after, most)
    }

    fn with_no_hash(
        &self,
        tenant: &str,
        object_type: ObjectType,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError> {
        (**self).with_no_hash(tenant, object_type, after, most)
    }

    fn known_keys(&self, keys: &[KeyRef]) -> Result<Vec<KeyRef>, StoreError> {
        (**self).known_keys(keys)
    }

    fn waiting(&self, sent_out: bool) -> Result<Waiting, StoreError> {
        (**self).waiting(sent_out)
    }

    fn nodes(&self) -> Result<Vec<Node>, StoreError> {
        (**self).nodes()
    }

    fn objects_counted(&self, now: i64, protect_stop: bool) -> Result<Vec<Counted>, StoreError> {
        (**self).objects_counted(now, protect_stop)
    }

    fn database(&self) -> Result<Database, StoreError> {
        (**self).database()
    }

    fn journal_open_all_tenants(
        &self,
        tenant: Option<&str>,
        after: Option<JournalId>,
        most: u32,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        (**self).journal_open_all_tenants(tenant, after, most)
    }

    fn restored(&self) -> Result<Option<String>, StoreError> {
        (**self).restored()
    }
}

/// One change to the catalogue, whole or not at all. The rules are in the
/// [module](self).
pub trait Transaction {
    // --- Objects ---------------------------------------------------------------

    /// Adds an object, at version 1. [`StoreError::AlreadyExists`] if an
    /// object of the tenant has that identifier;
    /// [`StoreError::NameTaken`] if another object of the tenant has one
    /// of its names (rule 7); [`StoreError::NoTenant`] (rule 8).
    fn insert_object(&mut self, tenant: &str, object: &Object) -> Result<(), StoreError>;

    /// The object and its version. `None` if this tenant has no such
    /// object.
    fn object(&mut self, tenant: &str, id: &ObjectId) -> Result<Option<Stored>, StoreError>;

    /// Replaces everything of the object `object.id` but its identifier:
    /// its fields and all its attributes. `version` is the one that was
    /// read; the object then has the next one.
    ///
    /// [`StoreError::Conflict`] if the object has another version now;
    /// [`StoreError::NotFound`] if this tenant has no such object;
    /// [`StoreError::NameTaken`] if another object of the tenant has one
    /// of its names, or it has one twice (rule 7).
    fn replace_object(
        &mut self,
        tenant: &str,
        version: u64,
        object: &Object,
    ) -> Result<(), StoreError>;

    /// Removes the object and its attributes. Its audit lines and its rows
    /// of the journal stay. The errors of
    /// [`replace_object`](Transaction::replace_object).
    fn delete_object(
        &mut self,
        tenant: &str,
        version: u64,
        id: &ObjectId,
    ) -> Result<(), StoreError>;

    /// What the tenant remembers of a hash of [`Object::remembered`]: nothing, if it was never
    /// written. It is written with the objects, and stays when they are gone.
    fn key_fact(&mut self, tenant: &str, hash: &str) -> Result<KeyFact, StoreError>;

    /// Notes what the keys that come of a hash are for, the first time.
    /// [`StoreError::OtherUse`] if it was for something else. It is never forgotten.
    fn made_for(&mut self, tenant: &str, hash: &str, what: &str) -> Result<(), StoreError>;

    /// Whether an object of the tenant that is not destroyed has this
    /// name (rule 7), whoever owns it. For a caller that would rather not
    /// start what the name will make fail: the answer may be another by
    /// the time it writes, and then the write says so.
    fn name_taken(&mut self, tenant: &str, name: &str) -> Result<bool, StoreError>;

    /// The objects of the tenant a search asks for, the most recently
    /// created first, which is the order KMIP asks of *Locate*: no more
    /// than [`Search::limit`], after [`Search::offset`] of them. The
    /// order is whole, so the pages of one search never share an object
    /// unless one is created or removed between them.
    fn find_objects(&mut self, tenant: &str, search: &Search) -> Result<Vec<ObjectId>, StoreError>;

    /// How many objects of the tenant a search asks for, whatever its
    /// offset and its limit, counted up to `most`: the answer is `most`
    /// when there are that many or more. Counting costs what the objects
    /// counted cost, so the caller says where it stops.
    fn count_objects(
        &mut self,
        tenant: &str,
        search: &Search,
        most: u32,
    ) -> Result<u32, StoreError>;

    /// The same as [`find_objects`](Transaction::find_objects), **whoever the
    /// client is that has them**: the owner is this one or, with `None`, any,
    /// but for those that begin with `(`, which are no clients and are never
    /// answered (the users that KMIP made, and what the server keeps for
    /// itself). [`Search::owners`] and [`Search::offset`] are not looked at.
    /// Only those created before `before`, the place that this gave of the last
    /// one of the page before.
    ///
    /// No request of KMIP may ask for it: it is for whoever operates the
    /// server (`core::look`).
    fn find_of_every_client(
        &mut self,
        tenant: &str,
        owner: Option<&str>,
        search: &Search,
        before: Option<i64>,
    ) -> Result<Vec<(i64, ObjectId)>, StoreError>;

    /// Which of these identifiers an object of the tenant has, whoever the client is
    /// that has it, as [`find_of_every_client`](Transaction::find_of_every_client)
    /// finds them. For whoever operates the server.
    fn those_of_every_client(
        &mut self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<ObjectId>, StoreError>;

    /// Which of these identifiers a group of the tenant has that KMIP made, for the
    /// users of any client, and that is not destroyed. For whoever operates the
    /// server too.
    fn groups_of_every_client(
        &mut self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<ObjectId>, StoreError>;

    /// How many [`find_of_every_client`](Transaction::find_of_every_client)
    /// finds in all, counted up to `most`.
    fn count_of_every_client(
        &mut self,
        tenant: &str,
        owner: Option<&str>,
        search: &Search,
        most: u32,
    ) -> Result<u32, StoreError>;

    // --- The journal -----------------------------------------------------------

    /// Notes that an operation on the object starts. Until `deadline` has
    /// passed the row belongs to the request that opened it; after that,
    /// the server's task finds it in
    /// [`journal_due_all_tenants`](Transaction::journal_due_all_tenants).
    ///
    /// `label` is what the key is called in the backend, when it is not the
    /// identifier of the object.
    ///
    /// [`StoreError::Busy`] if the object already has an operation open: an
    /// object has one at a time. [`StoreError::NoTenant`] if it is a
    /// [`Create`](JournalKind::Create) or an [`Import`](JournalKind::Import)
    /// (rule 8).
    fn journal_open(
        &mut self,
        tenant: &str,
        object: &ObjectId,
        label: Option<&ObjectId>,
        kind: JournalKind,
        deadline: Duration,
    ) -> Result<JournalId, StoreError>;

    /// Notes the key that an open operation is to destroy, by its reference:
    /// one that no object has any more. It is forgotten when the row ends.
    fn journal_key(
        &mut self,
        tenant: &str,
        entry: JournalId,
        key: &KeyRef,
    ) -> Result<(), StoreError>;

    /// Ends an operation, with how it ended and, if it failed, why.
    ///
    /// [`StoreError::Conflict`] if it is not open any more: someone else
    /// ended it. [`StoreError::NotFound`] if this tenant has no such row.
    fn journal_close(
        &mut self,
        tenant: &str,
        entry: JournalId,
        end: JournalEnd,
        error: Option<&str>,
    ) -> Result<(), StoreError>;

    /// Notes one more attempt that did not settle the operation, and why.
    /// The row stays open and is due again after `again`. The errors of
    /// [`journal_close`](Transaction::journal_close).
    ///
    /// It always adds one to [`attempts`](JournalEntry::attempts), and
    /// nothing takes from it: that is how whoever has a row finds out that
    /// someone else wrote it.
    ///
    /// This is how the server keeps looking for some time: a backend that
    /// says "no such key" right after a call whose outcome nobody knows
    /// may still create it.
    fn journal_retry(
        &mut self,
        tenant: &str,
        entry: JournalId,
        error: &str,
        again: Duration,
    ) -> Result<(), StoreError>;

    /// Takes a row that is due, to settle it: it is due again after `during`,
    /// and until then no other server finds it. It is no attempt: nothing is
    /// counted. `false` if it is not due any more, or was ended: another took
    /// it.
    fn journal_take(
        &mut self,
        tenant: &str,
        entry: JournalId,
        during: Duration,
    ) -> Result<bool, StoreError>;

    /// The operation open on the object, if there is one.
    fn journal_open_on(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Option<JournalEntry>, StoreError>;

    /// The object, of any tenant, whose key has this label in the backend
    /// ([`Object::label`]), or that an open operation is about with it; or else
    /// one that had such a key. For what compares the backend with the
    /// catalogue, never for the request of a client.
    fn labelled(&mut self, label: &ObjectId) -> Result<Option<InTenant>, StoreError>;

    /// The objects with this identifier, of any tenant. For the same.
    fn identified(&mut self, id: &ObjectId) -> Result<Vec<InTenant>, StoreError>;

    /// The object, of any tenant, whose key has this reference, or that an open
    /// operation is about which is to destroy it. A key has one
    /// object: whoever adds one for a key that was there asks this first, in
    /// the same transaction. Never for the request of a client.
    fn object_of_key(&mut self, key: &KeyRef) -> Result<Option<InTenant>, StoreError>;

    // --- The tenants, for the operator of the server ----------------------------

    /// Adds a tenant. [`StoreError::AlreadyExists`] if there is one called so,
    /// or there was; [`StoreError::Invalid`] if none can be
    /// ([`tenant_name`]).
    fn add_tenant(&mut self, tenant: &str) -> Result<(), StoreError>;

    /// Closes a tenant, for ever: nothing is added to it from now on (rule 8),
    /// and its tickets end. It may be closed already.
    /// [`StoreError::NotFound`] if there is no such tenant.
    fn close_tenant(&mut self, tenant: &str) -> Result<(), StoreError>;

    /// How many objects a tenant has, how many of them have a key, and how many
    /// operations that are open have no object: creations, whose keys the backend
    /// may have. Once it is closed, a creation this did not see is never saved.
    fn tenant_has(&mut self, tenant: &str) -> Result<(u64, u64, u64), StoreError>;

    /// Removes objects of a tenant, `most` at most, the oldest first, as
    /// [`delete_object`](Transaction::delete_object) does: those with no key
    /// and, if `with_keys`, the others too. An object with an operation open is
    /// left. It answers which, each with the label of its key if it had one.
    fn forget_objects(
        &mut self,
        tenant: &str,
        with_keys: bool,
        most: u32,
    ) -> Result<Vec<(ObjectId, Option<ObjectId>)>, StoreError>;

    /// The open operations whose time has come, of **every tenant**, the
    /// longest due first, `limit` at most. For the server's own task, never
    /// for the request of a client.
    fn journal_due_all_tenants(&mut self, limit: u32) -> Result<Vec<JournalEntry>, StoreError>;

    /// Takes a catalogue that was [`restored`](Store::restored) as the one of
    /// the server from now on, and closes as [`JournalEnd::Failed`], with this
    /// note, every operation that was open in it, due or not, of every tenant:
    /// it answers which. The tickets end, those a *Logout* ended after the copy
    /// too. [`StoreError::NotFound`] if it was accepted already.
    fn accept_restored(&mut self, note: &str) -> Result<Vec<JournalEntry>, StoreError>;

    /// Writes what this transaction changed, for who listens to any node. It is
    /// for the [`WatchedStore`], and nobody else calls it.
    fn tell(&mut self, tenant: &str, changes: &[Told]) -> Result<(), StoreError>;

    // --- The tickets of Login --------------------------------------------------

    /// Keeps a new ticket, good for as long as it `lasts`, unless its user of
    /// its client has `most` good ones already: then it answers `false`. One
    /// that is over is remembered for the `longest` a ticket lasts, but not
    /// more than twice `most` in all of one user.
    fn keep_ticket(
        &mut self,
        tenant: &str,
        ticket: &KeptTicket,
        lasts: Duration,
        longest: Duration,
        most: u32,
    ) -> Result<bool, StoreError>;

    /// The ticket with this SHA-256, and whether its time came.
    fn ticket(
        &mut self,
        tenant: &str,
        value: &[u8; 32],
    ) -> Result<Option<(KeptTicket, bool)>, StoreError>;

    /// Uses a ticket that has a limit once: `false` if it has none left, or is
    /// over. In one statement, so that two never have the last one both.
    fn use_ticket(&mut self, tenant: &str, value: &[u8; 32]) -> Result<bool, StoreError>;

    /// Ends a ticket, which is remembered for as long as the `longest` lasts:
    /// `false` if it was over.
    fn end_ticket(
        &mut self,
        tenant: &str,
        value: &[u8; 32],
        longest: Duration,
    ) -> Result<bool, StoreError>;

    /// The tickets of a client that are not over and have a use left, those that
    /// end first before: `most` at most, after a place.
    fn good_tickets(
        &mut self,
        tenant: &str,
        client: &str,
        after: Option<TicketPlace>,
        most: u32,
    ) -> Result<Vec<KeptGood>, StoreError>;

    // --- The audit trail -------------------------------------------------------

    /// Adds lines to the audit trail, in this order. The catalogue writes
    /// the time of each.
    fn audit(&mut self, tenant: &str, lines: &[AuditLine]) -> Result<(), StoreError>;

    /// Adds to the counters of objects: an object, the name of its counter and
    /// how much, once each, in any order: the catalogue puts them in its own, so
    /// that two servers never wait each for the other. An object that is no
    /// longer there is passed over.
    fn count(&mut self, tenant: &str, uses: &[(ObjectId, &str, i64)]) -> Result<(), StoreError>;

    /// The counters of an object that are not zero, by their name. They go
    /// with the object.
    fn counted(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<(String, i64)>, StoreError>;

    /// The audit lines about an object, the oldest first. They stay after
    /// the object is removed.
    fn audit_of_object(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<Audited>, StoreError>;

    // ---------------------------------------------------------------------------

    /// Saves everything the transaction wrote, together.
    ///
    /// [`StoreError::Conflict`] if what it read has changed: nothing is
    /// saved, and the whole transaction can be tried again.
    /// [`StoreError::Unavailable`] here, and only here, may leave the
    /// outcome unknown (the catalogue stopped answering in the middle):
    /// read again before deciding. And not at once: the catalogue may
    /// still be saving it. A write on a row the transaction wrote is
    /// answered only when it is over (rule 3), and what is read after
    /// that is true.
    fn commit(self: Box<Self>) -> Result<(), StoreError>;
}

/// What the catalogue knows of an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Its *Unique Identifier*. No two objects of a tenant share it. The
    /// server makes it at random, but for that of an *Import*, and then it is
    /// also the label of the key in the backend.
    pub id: ObjectId,
    /// What it is.
    pub object_type: Enumerated<ObjectType>,
    /// Its state in KMIP.
    pub state: Enumerated<State>,
    /// The client it belongs to.
    pub owner: String,
    /// The reference of the plugin to its key. `None` for an object the
    /// catalogue keeps whole, such as a certificate or a public key.
    pub key: Option<KeyRef>,
    /// The class of the key behind the reference.
    pub class: Option<KeyClass>,
    /// The format it was registered in, if it was registered.
    pub format: Option<Enumerated<KeyFormatType>>,
    /// What of it is not secret, which the core writes and reads: the
    /// object as KMIP writes it, without the secret the plugin keeps. A
    /// certificate and a public key are whole here, until they are
    /// destroyed. Never a password nor anything else secret, with one
    /// exception that is not for everybody either: of a password that is the
    /// credential of a user (decision 0070), its salted hash.
    pub public: Option<Vec<u8>>,
    /// The label of its key in the backend, when it is not its identifier:
    /// of an object that was imported (decision 0065). What is said to the
    /// backend of the key names [`label`](Object::label), never `id`.
    pub label: Option<ObjectId>,
    /// Its attributes, in the order the core gives them.
    pub attributes: Vec<Attribute>,
}

impl Object {
    /// What its key is called in the backend: the [`ObjectId`] of every
    /// call of the contract about it.
    pub fn label(&self) -> &ObjectId {
        self.label.as_ref().unwrap_or(&self.id)
    }

    /// Its key in the backend, if it has one there: its label and its
    /// reference, which go together.
    pub fn keyed(&self) -> Option<(ObjectId, KeyRef)> {
        Some((self.label().clone(), self.key.clone()?))
    }
}

/// An object as the catalogue has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// Which change of the object this is: 1 when added, one more with each
    /// change.
    pub version: u64,
    /// The object.
    pub object: Object,
}

/// One value of one attribute of an object.
///
/// The catalogue does not understand attributes. The core names them and
/// encodes their values, in one form for every version of KMIP, and says
/// what a search may match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// Which attribute, as the core names it. An attribute with several
    /// values is several of these with one name.
    pub name: String,
    /// The whole value, as the core encodes it.
    pub value: Vec<u8>,
    /// What [`find_objects`](Transaction::find_objects) compares.
    pub key: SearchKey,
}

/// What a search compares of an attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SearchKey {
    /// Nothing: a search finds the object by this attribute only by its
    /// whole value ([`Match::Whole`]).
    None,
    /// A text, compared whole and exactly.
    Text(String),
    /// A number: an integer, an enumeration, a mask, a boolean, or a date
    /// as KMIP counts it. Any date of KMIP fits.
    Number(i64),
}

/// What [`find_objects`](Transaction::find_objects) is asked: the objects
/// that are every one of these things. What is left as it starts asks
/// nothing, but for the owners: a search with none finds nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Search {
    /// Whose: of one of these owners. A search never answers, or counts,
    /// an object of another: who asks is told nothing of what it may not
    /// see, not even how many there are.
    pub owners: Vec<String>,
    /// This very object.
    pub id: Option<ObjectId>,
    /// Of this type.
    pub object_type: Option<Enumerated<ObjectType>>,
    /// Left by its last operation in one of these states.
    pub left_in: Option<Vec<State>>,
    /// In this state at this time.
    pub state_at: Option<StateAt>,
    /// With every bit of this mask in its *Cryptographic Usage Mask*,
    /// which is the number of its attribute of that name: "a matching
    /// candidate object has all of the bits set in its mask that are set
    /// in the requested mask, but MAY have additional bits set" (KMIP 2.1,
    /// section 6.1.28). An object with no such attribute does not match,
    /// nor does it a mask of no bits.
    pub usage: Option<i64>,
    /// With an attribute for each of these.
    pub conditions: Vec<Condition>,
    /// And found by each of these, which no *Locate* asks: they are of the list
    /// that whoever operates the server looks at (`core::look`).
    pub filters: Vec<Filter>,
    /// Created before this one, which is there still: a page goes on from the
    /// last object of the one before, whatever was created or changed since. If it
    /// was removed, nothing is.
    pub after: Option<ObjectId>,
    /// How many of the first to leave out.
    pub offset: u64,
    /// The most to answer. Every search has one: the catalogue is never
    /// read whole.
    pub limit: u32,
}

/// The state of an object at a time. The catalogue keeps the state the
/// last operation left, and the dates; the ones that have come since move
/// it, as the attribute *State* of KMIP says (2.1, section 4.57):
///
/// - Pre-Active to Active when the *Activation Date* has come.
/// - Active to Deactivated when the *Deactivation Date* has come or, if
///   `protect_stop`, the *Protect Stop Date* (KMIP 3.0, section 4.67).
///
/// A date is the number ([`SearchKey::Number`]) of an attribute with that
/// name, as KMIP counts it; of several, the earliest. So this is what a
/// catalogue knows of the attributes it keeps: these three names, and
/// that of the mask of [`Search::usage`]. A catalogue is free to keep
/// the four beside the state, so that a search by them reads no attribute.
/// The core counts the same when it reads an object
/// (`core::attributes::state_at`), and the battery holds the two together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateAt {
    /// The states asked for: in any of them.
    pub states: Vec<State>,
    /// The time, in seconds since 1970-01-01 UTC.
    pub now: i64,
    /// Whether a *Protect Stop Date* that has come deactivates.
    pub protect_stop: bool,
}

/// One thing [`find_objects`](Transaction::find_objects) asks of an object:
/// that it has an attribute with this name that matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// The name of the attribute.
    pub name: String,
    /// What it must be.
    pub matches: Match,
}

/// How an attribute is compared: its [`SearchKey`], or its whole value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Match {
    /// The text is exactly this one.
    Text(String),
    /// The number is this one.
    Number(i64),
    /// The number is between the two, both included: a range of dates.
    Between(i64, i64),
    /// The whole value is this one, byte by byte: for an attribute with
    /// no search key, a structure.
    Whole(Vec<u8>),
}

/// One thing that whoever operates the server filters a list by
/// (`docs/decisions/0106-a-list-that-is-filtered-and-looks-by-itself.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Those that are not so, whatever they lack: an object with no algorithm is
    /// one whose algorithm is not AES.
    pub denies: bool,
    /// What it looks at.
    pub by: By,
}

/// What a [`Filter`] looks at. It is so for any one of several values, and for none
/// of no values.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum By {
    /// Its identifier, or one of its attributes [`UNIQUE_NAME`], has one of these
    /// texts anywhere, whatever the capitals.
    Text(Vec<String>),
    /// Its identifier.
    Id(Texts),
    /// Its owner.
    Owner(Texts),
    /// Its type, by the number of KMIP.
    ObjectType(Vec<i64>),
    /// Every bit of one of these masks, in the way of [`Search::usage`].
    Usage(Vec<i64>),
    /// That it has an attribute of this name.
    Has(String),
    /// The text of an attribute of this name.
    AttributeText(String, Texts),
    /// The number of an attribute of this name.
    AttributeNumber(String, Vec<i64>),
    /// The number of an attribute of this name, from one to another, both included.
    AttributeBetween(String, i64, i64),
}

/// How a text is compared by a [`Filter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Texts {
    /// It is one of these, letter by letter.
    Are(Vec<String>),
    /// It has one of these anywhere, whatever the capitals. Every letter of them is
    /// that letter: there is none that stands for others.
    Have(Vec<String>),
}

/// What an operation in the journal has to finish or undo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JournalKind {
    /// The backend creates a key.
    Create,
    /// The backend takes a key that comes from outside.
    Import,
    /// The backend destroys a key.
    Destroy,
    /// A change of state is taken to the backend.
    State,
    /// A change of attributes is taken to the backend.
    Attributes,
    /// The backend destroys the key of an object that another replaced.
    Replace,
}

/// How an operation in the journal ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JournalEnd {
    /// It was finished.
    Done,
    /// It did not happen, and nothing of it is left; or the server cannot
    /// find what is left, and the note of the row says so.
    Failed,
    /// It happened, or may have, and was undone.
    Undone,
}

/// The number of a row of the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JournalId(pub i64);

/// An operation that is open in the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    /// Its number.
    pub id: JournalId,
    /// The tenant of the object.
    pub tenant: String,
    /// The object.
    pub object: ObjectId,
    /// The label to look for in the backend, when it is not the identifier
    /// of the object.
    pub label: Option<ObjectId>,
    /// The reference of the key to destroy, if no object has it.
    pub key: Option<KeyRef>,
    /// What has to be finished or undone.
    pub kind: JournalKind,
    /// How many attempts did not settle it.
    pub attempts: u32,
    /// Why the last attempt did not.
    pub last_error: Option<String>,
    /// How long ago it was opened, by the clock of the catalogue.
    pub open_for: Duration,
    /// How long until it is due: until then it belongs to the request that
    /// opened it, or the server waits to look again. Zero once due.
    pub due_in: Duration,
    /// When it is due, in microseconds, by the clock of the catalogue. Each
    /// that takes or writes the row moves it, so whoever has it knows by this
    /// that it is still its own.
    pub due_at: i64,
    /// When it was opened, by the same clock and in the same unit.
    pub opened_at: i64,
}

impl JournalEntry {
    /// The label to look for in the backend.
    pub fn label(&self) -> &ObjectId {
        self.label.as_ref().unwrap_or(&self.object)
    }
}

/// One line of the audit trail: who, what, on which object, and how it
/// went. Never data and never key material: it has no field for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLine {
    /// The number of the request, the one the plugin receives too.
    pub request: RequestId,
    /// The name of the client. `None` when the server acts on its own, as
    /// its task that settles the journal does.
    pub client: Option<String>,
    /// The user of KMIP the request proved to be, or was refused as: one the
    /// configuration has, or
    /// [`UNKNOWN_USER`](crate::door::clients::UNKNOWN_USER), and never a text
    /// a client made up. `None` when it gave no user.
    pub user: Option<String>,
    /// The door the request came by and the encoding of its messages
    /// ([`Way::text`](crate::door::Way::text)). `None` on a line of no request,
    /// and on those that are older than this field.
    pub door: Option<String>,
    /// What was asked: the name of the operation.
    pub operation: String,
    /// The object it was about.
    pub object: Option<ObjectId>,
    /// How it went: `None` on the line written before the backend is
    /// called, which says what is about to be tried.
    pub outcome: Option<String>,
}

/// A line of the audit trail, as the catalogue has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audited {
    /// When it was written, by the clock of the catalogue.
    pub at: SystemTime,
    /// The line.
    pub line: AuditLine,
}

/// What is looked for in the audit trail: the lines that have all that is said, each
/// text whole and letter by letter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditSearch {
    /// Its tenant. An identifier is of one object in its tenant alone.
    pub tenant: Option<String>,
    /// The object it is about.
    pub object: Option<String>,
    /// The name of the client.
    pub client: Option<String>,
    /// The name of the user.
    pub user: Option<String>,
    /// The operation, as the trail writes it.
    pub operation: Option<String>,
    /// How it went: what the outcome has before its `: ` (`success`, `failed`,
    /// `unknown`), or `intention` for a line that has none.
    pub result: Option<String>,
    /// The number of the request.
    pub request: Option<RequestId>,
    /// Not before this time.
    pub from: Option<SystemTime>,
    /// Before this time.
    pub to: Option<SystemTime>,
}

/// What [`Store::audit_back`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LookedBack {
    /// The lines, the newest first.
    pub lines: Vec<Numbered>,
    /// How many were gone through.
    pub looked_at: u64,
    /// The number of the last of them, and when it was written.
    pub back_to: Option<(i64, SystemTime)>,
    /// Whether there may be more before it.
    pub more: bool,
}

/// A line of the audit trail by its number, with a place in the chain or not yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Numbered {
    /// The number the catalogue gave it when it was written.
    pub number: i64,
    /// Its tenant.
    pub tenant: String,
    /// The line, and when.
    pub audited: Audited,
    /// The hash of the line.
    pub line_hash: [u8; 32],
    /// Its place, and the hash of the chain there.
    pub chained: Option<(u64, [u8; 32])>,
}

/// Why the catalogue did not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// What was named is not there, for this tenant.
    NotFound,
    /// An object with this identifier exists.
    AlreadyExists,
    /// Another object of the tenant has this name, or the object would
    /// have it twice.
    NameTaken,
    /// The other half of this key is or was in the tenant: a private key whose public half is
    /// trusted to take keys out, or the other way round. Nothing says whose it is.
    OtherHalf,
    /// The same bytes were made already, for something else.
    OtherUse,
    /// Nobody added this tenant to the catalogue, or it was closed.
    NoTenant,
    /// Another change won. Nothing was overwritten: read again, and try the
    /// whole transaction again.
    Conflict,
    /// The object has an operation open in the journal.
    Busy,
    /// An earlier step of this transaction failed, so nothing of it is
    /// saved.
    Aborted,
    /// A value the catalogue cannot hold, or a setting it cannot use. The
    /// text says which and why, and never repeats the value.
    Invalid(String),
    /// The catalogue was made with another plugin.
    WrongPlugin {
        /// The plugin the catalogue was made with.
        catalogue: String,
        /// The plugin the server is configured with.
        configured: String,
    },
    /// The keys of the catalogue are in another backend than the one the plugin
    /// has now (the contract, `Capabilities::identity`).
    WrongBackend {
        /// The backend the keys are in, as it called itself.
        catalogue: String,
        /// The one the plugin has now.
        now: String,
    },
    /// Another backend was accepted, and other nodes that are running use the
    /// one the keys are in. Nothing was changed.
    BackendInUse {
        /// The backend the keys are in.
        catalogue: String,
        /// The one that was accepted.
        now: String,
        /// How many other nodes there are.
        nodes: u64,
    },
    /// The catalogue was changed by a newer version of the server.
    NewerSchema {
        /// The last schema change the catalogue has.
        catalogue: u32,
        /// The last schema change this program knows.
        program: u32,
    },
    /// The schema has to change, and these many other nodes, of an earlier
    /// version, are using it. Nothing was changed.
    NodesAlive(u64),
    /// The catalogue could not be reached, or failed. The text is for the
    /// operator's log; it holds no password, no reference and no value.
    Unavailable(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::NotFound => f.write_str("the catalogue has no such thing for this tenant"),
            StoreError::AlreadyExists => {
                f.write_str("the catalogue already has an object with this identifier")
            }
            StoreError::NameTaken => {
                f.write_str("the catalogue already has an object of that name")
            }
            StoreError::OtherHalf => {
                f.write_str("the tenant has or had the other half of this key")
            }
            StoreError::OtherUse => f.write_str("the same key was made for something else"),
            StoreError::NoTenant => f.write_str(
                "the catalogue has no such tenant, or it was removed: nothing is added to it",
            ),
            StoreError::Conflict => {
                f.write_str("another change to the catalogue won: read again and retry")
            }
            StoreError::Busy => f.write_str("the object has an operation open in the journal"),
            StoreError::Aborted => {
                f.write_str("an earlier step of this transaction failed: nothing of it is saved")
            }
            StoreError::Invalid(why) => write!(f, "the catalogue cannot hold this: {why}"),
            StoreError::WrongPlugin {
                catalogue,
                configured,
            } => write!(
                f,
                "the catalogue was made with the plugin \"{catalogue}\" and the server is \
                 configured with \"{configured}\": a catalogue belongs to one plugin"
            ),
            StoreError::WrongBackend { catalogue, now } => write!(
                f,
                "its keys are in the backend {catalogue:?}, and the plugin now has {now:?}, where \
                 they would all look lost. Correct the settings of the plugin. If the keys are \
                 there too, because they were moved or the backend has another name, write it in \
                 plugin.backend (docs/configuration.md)"
            ),
            StoreError::BackendInUse {
                catalogue,
                now,
                nodes,
            } => write!(
                f,
                "its keys are in the backend {catalogue:?}, plugin.backend says that they are in \
                 {now:?}, and {nodes} other nodes that are running use the first. Nothing was \
                 changed. If the keys were moved, stop all of them, start this one, and then \
                 start the others with the same backend. If not, take plugin.backend out of this \
                 file and correct the settings of the plugin (docs/nodes.md)"
            ),
            StoreError::NewerSchema { catalogue, program } => write!(
                f,
                "the catalogue is at schema change {catalogue} and this program knows up to \
                 {program}: a newer server has used it, run that version or a later one"
            ),
            StoreError::NodesAlive(nodes) => write!(
                f,
                "this version changes the schema of the catalogue, and {nodes} other nodes that \
                 are running use it. Nothing was changed. Stop all of them, start this one, and \
                 then start the others with this version (docs/nodes.md)"
            ),
            StoreError::Unavailable(why) => write!(f, "the catalogue is not available: {why}"),
        }
    }
}

impl std::error::Error for StoreError {}
