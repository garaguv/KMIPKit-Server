//! The core: the door, the catalogue and the plugin, joined by the
//! journal.
//!
//! [`Core`] is what the door gives the operations it does not perform
//! itself. An operation that changes something in the backend goes through
//! the journal (the module `journal`, and `docs/journal.md`): the
//! intention is saved, the backend is called, and the result is saved, so
//! that whatever cuts it in between leaves a row that says what to finish
//! or undo. [`Core::run`] is the task that does it.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use kmipkit::protocol::operations::DefaultsInformation;
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    Enumeration, ObjectType, Operation, ProfileName, RecommendedCurve, ResultReason, Tag,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{BackendError, Call as Declared, DestroyKind, ErrorKind, Health};

use crate::door::console::Line;
use crate::door::{self, Call, MAKE_USERS, MadeUser, Operations, Step, TicketKeeper, Way, Who};
use crate::gate::Gate;
use crate::store::{
    AuditLine, Changes, DEFAULT_TENANT, InTenant, ObjectId, Store, StoreError, Told, Transaction,
    WatchedStore,
};
use kmipkit_plugin::RequestId;

pub mod adopt;
// For the battery of the store, which holds a search to `state_at`.
pub(crate) mod attributes;
pub mod certify;
mod change;
pub mod compare;
mod crypt;
mod defaults;
mod derive;
mod facts;
mod hash;
mod import;
mod journal;
mod kem;
mod key_block;
mod locate;
pub mod look;
mod material;
mod oaep;
mod operations;
mod pairs;
mod profiles;
mod random;
mod rekey;
pub mod restored;
mod signing;
mod split;
mod states;
mod tell;
pub mod tenants;
mod tickets;
mod trail;
mod turn;
mod undo;
mod users;
mod validate;
mod wrap;

pub use attributes::{DescribedAttribute, described_attributes};
pub use material::APART as OTHER_CURVES;
pub use users::SeenUser;

/// The objects a client may have.
pub const OBJECT_TYPES: [ObjectType; 9] = [
    ObjectType::Certificate,
    ObjectType::SymmetricKey,
    ObjectType::PublicKey,
    ObjectType::PrivateKey,
    ObjectType::SecretData,
    ObjectType::OpaqueObject,
    ObjectType::PgpKey,
    ObjectType::CertificateRequest,
    // Of a server whose backend joins the parts of a key, and of no other.
    ObjectType::SplitKey,
];

/// What the log says of who is of this tenant: nothing of the default one, as
/// when there is no other.
pub(crate) fn of_tenant(tenant: &str) -> String {
    match tenant {
        DEFAULT_TENANT => String::new(),
        tenant => format!(" of the tenant {tenant}"),
    }
}

/// How many times a transaction that lost to another is tried again
/// (decision 0012: `Conflict` is ordinary), each after a wait twice as
/// long as the one before, from a millisecond to 32: four tenths of a second
/// in all. Many tries, and not long waits, are what helps against the changes of
/// another node that have not lost yet, and so do not wait for the [`turn`].
///
/// The wait is not a courtesy. PostgreSQL answers a serialization failure
/// in the place of a unique violation while the transaction that won is
/// still finishing its commit (it is over for everybody else, and not yet
/// for the checks of serializable transactions), so a loser that tries
/// again at once is told the same, as many times as it asks: two requests
/// that took one *Name* at once were seen to use six tries in a few
/// milliseconds (`tests/attributes.rs`).
const CONFLICT_RETRIES: u32 = 16;

/// Waits before the try number `tries` of a transaction that lost.
fn wait_to_try_again(tries: u32) {
    std::thread::sleep(Duration::from_millis(1 << tries.min(5)));
}

/// How the transaction of a change begins, each time it is tried.
enum Begins<'a> {
    Alone,
    /// One after the others that lost, once it lost.
    InTurn(turn::Turn<'a>),
    /// It only adds ([`Store::begin_adding`]).
    Adding,
}

/// How far apart the clocks of a node and of the catalogue may be before the
/// log says so.
const CLOCKS_APART: Duration = Duration::from_secs(5);

/// How far `theirs` is from what this machine had when it was read: some
/// time between the two.
fn apart((from, to): (SystemTime, SystemTime), theirs: SystemTime) -> Duration {
    let ahead = theirs.duration_since(to).unwrap_or_default();
    ahead.max(from.duration_since(theirs).unwrap_or_default())
}

/// How many times, and how far apart, the catalogue is read again after a
/// failure that does not say whether a transaction was saved.
const READ_AGAIN: u32 = 2;
const READ_AGAIN_EVERY: Duration = Duration::from_millis(200);

/// What the operator decides of the core. Each is a setting of the
/// configuration file, with this default (`docs/configuration.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// How long one call to the plugin may take, its wait for a place
    /// among the calls of the others included. 30 seconds.
    pub call_timeout: Duration,
    /// Whether *Destroy* is offered with a backend that erases a key some time
    /// after it is asked. False: the key is still there until then.
    pub may_destroy_later: bool,
    /// How often the task of the journal looks at what was left half done,
    /// and at the health of the backend. 5 seconds.
    pub journal_interval: Duration,
    /// How long the journal keeps looking for a key in the backend, after
    /// a creation whose outcome nobody knows, before it decides that
    /// nothing was made. 300 seconds: a real server was seen to create a
    /// key six seconds after the plugin gave up.
    pub journal_look_for: Duration,
    /// The most objects one *Locate* answers, and how many it answers
    /// when the client names no *Maximum Items*. 1000.
    pub locate_most: u32,
    /// Up to how many objects a *Locate* counts to say its *Located
    /// Items*. A search that finds more does not say how many. 10000.
    pub locate_count_most: u32,
    /// The most attributes a *Locate* names. 64. Each is one more table for
    /// PostgreSQL to join, and the time grows much faster than their number.
    pub locate_most_attributes: usize,
    /// The *Lease Time* of every object: the longest lease the server
    /// gives, in seconds. 3600.
    pub lease_time: u32,
    /// The most attributes an object has. 1000. What a client gives to a
    /// new object is counted, and everything when it gives one more.
    pub most_attributes: usize,
    /// The most bytes the attributes of an object have together. 1 MiB.
    pub most_attribute_bytes: usize,
    /// Whether *Set Defaults* is performed, and what it left is used. False:
    /// it changes what the server does for every client.
    pub set_defaults: bool,
    /// The most data one use of a key in several requests takes, in all of
    /// them. 16 MiB.
    pub stream_max_bytes: usize,
    /// How long such data waits for its next request before the server
    /// forgets it. 60 seconds.
    pub stream_idle: Duration,
    /// How many of them one client may have half way. 16.
    pub streams_per_client: usize,
    /// The largest RSA key a client may have made, in bits. 4096: finding
    /// the primes of one of 8192 takes a processor many seconds.
    pub rsa_most_bits: u32,
    /// The curves that NIST allows and does not recommend on which there are private keys
    /// ([`OTHER_CURVES`]). None.
    pub other_curves: Vec<RecommendedCurve>,
    /// Whether a signature with SHA-1 is verified. It is never made. True:
    /// NIST SP 800-131A Rev. 2, section 9, allows it for "legacy use".
    pub verify_sha1: bool,
    /// Whether *Hash* hashes with SHA-1.
    pub hash_sha1: bool,
    /// Whether *Hash* hashes with MD5.
    pub hash_md5: bool,
    /// Whether *MAC* and *MAC Verify* make a CBC-MAC. False: whoever may ask for the
    /// MAC of texts of several lengths can make that of another.
    pub cbc_mac: bool,
    /// The fewest bytes of the MAC of a block cipher that is cut short, from 4. Eight: 64
    /// bits, below which NIST SP 800-38B, appendix A.2, asks to look at who may guess and
    /// how many times.
    pub shortest_tag: i32,
    /// The most bytes one *RNG Retrieve* is given.
    pub random_most_bytes: u32,
    /// For how long the audit trail may fail to be sent out of the
    /// catalogue ([`Core::audit_is_sent`]) before the server performs
    /// nothing more. `None`, for ever: the server says so and goes on.
    pub audit_refuse_after: Option<Duration>,
    /// The authorities that sign certificates. None: *Certify* and *Re-certify*
    /// are not offered.
    pub authorities: Vec<certify::Authority>,
    /// The certificates, in DER, that *Validate* trusts. None: it is not offered.
    pub trusted: Vec<Vec<u8>>,
    /// How often the catalogue is compared with the backend. A day.
    pub compare_interval: Duration,
    /// How long after a backend said it does not have a key it is asked
    /// again, before the object says so. 60 seconds.
    pub compare_confirm_after: Duration,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            call_timeout: Duration::from_secs(30),
            may_destroy_later: false,
            journal_interval: Duration::from_secs(5),
            journal_look_for: Duration::from_secs(300),
            locate_most: 1000,
            locate_count_most: 10_000,
            locate_most_attributes: 64,
            lease_time: 3600,
            most_attributes: 1000,
            most_attribute_bytes: 1024 * 1024,
            set_defaults: false,
            stream_max_bytes: 16 << 20,
            stream_idle: Duration::from_secs(60),
            streams_per_client: 16,
            rsa_most_bits: 4096,
            other_curves: Vec::new(),
            verify_sha1: true,
            hash_sha1: true,
            hash_md5: false,
            cbc_mac: false,
            shortest_tag: 8,
            random_most_bytes: 65_536,
            audit_refuse_after: None,
            authorities: Vec::new(),
            trusted: Vec::new(),
            compare_interval: Duration::from_secs(86_400),
            compare_confirm_after: Duration::from_secs(60),
        }
    }
}

/// The catalogue and the plugin of a server, and what joins them.
pub struct Core {
    store: WatchedStore,
    gate: Gate,
    settings: Settings,
    /// What [`Operations::list`] answers: what this backend can do.
    operations: Vec<Operation>,
    /// The profiles it fulfils, if the door does.
    object_types: Vec<ObjectType>,
    profiles: Vec<ProfileName>,
    /// The objects a thread of this process is changing in the backend.
    /// The catalogue says the same to every node, by the time a row of the
    /// journal is due; this says it exactly, inside one process, so that
    /// the task never calls the backend about a key while a request does.
    working: Mutex<HashSet<InTenant>>,
    /// The data in several requests that is half way.
    streams: Mutex<crypt::Streams>,
    /// The lines of the audit trail that wait to be written.
    trail: trail::Trail,
    /// How the backend was when the task last asked it, and when.
    health: Mutex<(Instant, Health)>,
    /// What the comparison with the backend found.
    watched: Mutex<compare::Watched>,
    /// When the audit trail was last sent out.
    audit_sent: Mutex<Instant>,
    /// Whether the catalogue was restored from a copy.
    held: Mutex<restored::Held>,
    /// Whether the keys of the catalogue have their marks ([`facts`]), since it was last
    /// held: nothing is attended before.
    marked: AtomicBool,
    /// Held while the catalogue is asked it: the last answer is the newest.
    looking: Mutex<()>,
    /// Whose turn it is, of the changes that lost to another.
    turns: turn::Turns,
}

impl Core {
    /// Joins a catalogue, opened with the name of the plugin, and the
    /// backend that plugin opened.
    pub fn new(store: Box<dyn Store>, gate: Gate, settings: Settings) -> Core {
        // *Query* says what this plugin declares (decision 0007).
        let capabilities = gate.capabilities();
        let mut operations = Vec::new();
        if capabilities.declares(Declared::CreateKey) {
            operations.extend([Operation::Create, Operation::ReKey]);
        }
        if capabilities.declares(Declared::CreateKeyPair) {
            operations.extend([Operation::CreateKeyPair, Operation::ReKeyKeyPair]);
        }
        // A backend that erases a key some time later is accepted "only if
        // the configuration allows it" (the contract), and for a Destroy
        // alone: an Obliterate would leave nothing that says that the key is
        // still there (decision 0087).
        match capabilities.destroy {
            DestroyKind::Immediate => {
                operations.extend([Operation::Destroy, Operation::Obliterate]);
            }
            _ if settings.may_destroy_later => {
                log::warn!(
                    "the backend erases its keys some time after a Destroy: until then somebody \
                     with access to it may bring them back. Obliterate is not offered"
                );
                operations.push(Operation::Destroy);
            }
            _ => log::warn!(
                "the backend erases its keys some time after it is asked, and \
                 plugin.may_destroy_later does not allow it: Destroy and Obliterate are not \
                 offered"
            ),
        }
        if capabilities.declares(Declared::Crypt) {
            operations.extend([Operation::Encrypt, Operation::Decrypt]);
        }
        if capabilities.declares(Declared::Sign) {
            operations.push(Operation::Sign);
        }
        if capabilities.declares(Declared::Verify) {
            operations.push(Operation::SignatureVerify);
        }
        if capabilities.declares(Declared::Mac) {
            operations.push(Operation::Mac);
        }
        if capabilities.declares(Declared::VerifyMac) {
            operations.push(Operation::MacVerify);
        }
        if capabilities.declares(Declared::Encapsulate) {
            operations.push(Operation::Encapsulate);
        }
        if capabilities.declares(Declared::Decapsulate) {
            operations.push(Operation::Decapsulate);
        }
        if capabilities.declares(Declared::DeriveKey) {
            operations.push(Operation::DeriveKey);
        }
        let (splits, joins) = split::offered(capabilities);
        if splits {
            operations.push(Operation::CreateSplitKey);
        }
        if joins {
            operations.push(Operation::JoinSplitKey);
        }
        let types = OBJECT_TYPES.iter().copied();
        let types = types.filter(|of| joins || *of != ObjectType::SplitKey);
        let object_types: Vec<ObjectType> = types.collect();
        match (
            settings.authorities.is_empty(),
            capabilities.declares(Declared::Sign),
        ) {
            (true, _) => {}
            (false, true) => operations.extend([Operation::Certify, Operation::ReCertify]),
            (false, false) => log::warn!(
                "there are authorities, and the backend does not sign: Certify and Re-certify are \
                 not offered"
            ),
        }
        // What only the catalogue answers is offered whatever the backend.
        operations.extend([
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
        ]);
        // No key is used: the core does them with any backend.
        operations.extend([Operation::Hash, Operation::RngRetrieve, Operation::RngSeed]);
        if !settings.trusted.is_empty() {
            operations.push(Operation::Validate);
        }
        if settings.set_defaults {
            operations.push(Operation::SetDefaults);
        }
        let all = [&door::OPERATIONS, operations.as_slice()].concat();
        let profiles = profiles::fulfilled(&all, &object_types, capabilities);
        // The door offers them to the clients that may have users.
        operations.extend(MAKE_USERS);
        // Until the task asks it: what whoever opened the gate was told.
        let health = match gate.is_down() {
            true => Health::Down("it was down when the server started".to_owned()),
            false => Health::Ok,
        };
        let core = Core {
            store: WatchedStore::new(store, tell::describe),
            gate,
            settings,
            operations,
            object_types,
            profiles,
            working: Mutex::default(),
            streams: Mutex::default(),
            trail: trail::Trail::default(),
            health: Mutex::new((Instant::now(), health)),
            watched: Mutex::default(),
            audit_sent: Mutex::new(Instant::now()),
            held: Mutex::default(),
            marked: AtomicBool::new(false),
            looking: Mutex::default(),
            turns: turn::Turns::default(),
        };
        // Before anybody asks for anything. If the catalogue does not say, it is
        // held until a pass is told.
        if let Err(error) = core.look_whether_restored() {
            core.hold_unasked(&error);
        }
        core.tell_defaults();
        core
    }

    /// Told by the task that sends the audit trail out, each time it did.
    pub fn audit_is_sent(&self) {
        *self
            .audit_sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// Whether it has not been sent for longer than the operator allows.
    pub fn audit_is_stuck(&self) -> bool {
        let sent = self
            .audit_sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let most = self.settings.audit_refuse_after;
        most.is_some_and(|most| sent.elapsed() > most)
    }

    /// What it was made with.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The plugin of the server.
    pub fn gate(&self) -> &Gate {
        &self.gate
    }

    /// The task of the server: until `stop` is set, a [`pass`](Core::pass)
    /// now and one every [`Settings::journal_interval`].
    ///
    /// As often, and in a thread of its own, it looks at whether the catalogue
    /// was restored: a pass waits for the backend, and with one that is down it
    /// does not get to the journal. What only the catalogue answers would go
    /// on being answered from the old one.
    pub fn run(&self, stop: &AtomicBool) {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut apart = false;
                while !stop.load(Ordering::SeqCst) {
                    if let Err(error) = self.look_whether_restored() {
                        log::warn!("nobody knows whether the catalogue was restored: {error}");
                    }
                    apart = self.look_at_the_clock(apart);
                    if let Err(error) = self.store.forget_the_old() {
                        log::warn!("the changes nobody needs were not forgotten: {error}");
                    }
                    self.wait_for_the_next(stop);
                }
            });
            self.run_passes(stop);
        });
    }

    /// Says once that the clock of this machine and that of the catalogue are
    /// apart: a key is used until its *Deactivation Date* by the first. Whether
    /// they are.
    fn look_at_the_clock(&self, before: bool) -> bool {
        let asked = SystemTime::now();
        let Ok(theirs) = self.store.clock() else {
            return before;
        };
        let apart = apart((asked, SystemTime::now()), theirs);
        match (before, apart > CLOCKS_APART) {
            (false, true) => log::warn!(
                "the clock of this machine and that of PostgreSQL are {} s apart: the dates of \
                 the keys come when this one says, and every node has to agree",
                apart.as_secs()
            ),
            (true, false) => log::info!("the clock of this machine and that of PostgreSQL agree"),
            _ => {}
        }
        apart > CLOCKS_APART
    }

    fn run_passes(&self, stop: &AtomicBool) {
        let mut before = Health::Ok;
        while !stop.load(Ordering::SeqCst) {
            let health = self.pass_until(stop);
            if health != before {
                match &health {
                    Health::Ok => log::info!("the backend is well again"),
                    Health::Degraded(why) => log::warn!("the backend is degraded: {why}"),
                    Health::Down(why) => log::error!(
                        "the backend is down: {why}. What needs it fails until it is back"
                    ),
                }
                before = health;
            }
            self.wait_for_the_next(stop);
        }
    }

    fn wait_for_the_next(&self, stop: &AtomicBool) {
        let until = Instant::now() + self.settings.journal_interval;
        while Instant::now() < until && !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// How the backend was when the task of the server last asked it, which
    /// it does every [`Settings::journal_interval`]. If it has not asked for
    /// much longer than that, it waits for a backend that does not answer.
    pub fn backend(&self) -> Health {
        let (asked, health) = &*self.health();
        let late = self.settings.journal_interval + 2 * self.settings.call_timeout;
        match (asked.elapsed(), health) {
            (ago, Health::Ok) if ago > late => {
                Health::Degraded(format!("it was last heard {} s ago", ago.as_secs()))
            }
            _ => health.clone(),
        }
    }

    fn health(&self) -> MutexGuard<'_, (Instant, Health)> {
        self.health.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One pass of the task: forgets the long data that waited too long,
    /// asks the backend how it is and, unless it is down, settles the rows
    /// of the journal that are due. Only then do requests reach a backend
    /// that was down: what it left half done is settled before it is used
    /// again. If the pass did not get to the end of them, the next one goes
    /// on, and requests wait for it.
    pub fn pass(&self) -> Health {
        self.pass_until(&AtomicBool::new(false))
    }

    /// A pass that ends early, with what is left for the next run of the
    /// server, once `stop` is set.
    fn pass_until(&self, stop: &AtomicBool) -> Health {
        // Looking at the table forgets what is old in it.
        drop(self.streams());
        let health = self.gate.ask_health(self.settings.call_timeout);
        *self.health() = (Instant::now(), health.clone());
        if !matches!(health, Health::Down(_))
            && (self.gate.is_open() || self.requests_are_over(stop))
            && self.settle_until(stop)
        {
            self.gate.reopen();
        }
        health
    }

    /// Waits for the requests that were changing something when the backend
    /// fell, no longer than a call may take: until one is over, its row is
    /// its own, and the task does not see it.
    fn requests_are_over(&self, stop: &AtomicBool) -> bool {
        let working = || self.working.lock().unwrap_or_else(PoisonError::into_inner);
        let before = working().clone();
        let until = Instant::now() + self.settings.call_timeout;
        while !working().is_disjoint(&before) {
            if Instant::now() >= until || stop.load(Ordering::SeqCst) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    /// One transaction, whole, tried again while another change wins.
    fn transact<T>(
        &self,
        work: impl Fn(&mut dyn Transaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.tried(work, Begins::Alone)
    }

    /// The same, for one of a request that changes an object or its row of the
    /// journal: in its [`turn`], once it lost.
    fn change<T>(
        &self,
        work: impl Fn(&mut dyn Transaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.tried(work, Begins::InTurn(self.turns.begin()))
    }

    /// Tries `work` until it is saved or fails, taking its turn, if it has one,
    /// when another change wins.
    fn tried<T>(
        &self,
        work: impl Fn(&mut dyn Transaction) -> Result<T, StoreError>,
        mut begins: Begins<'_>,
    ) -> Result<T, StoreError> {
        let mut tries = 0;
        loop {
            let mut transaction = match &begins {
                Begins::Alone => self.store.begin()?,
                Begins::InTurn(turn) => self.begin(Some(turn))?,
                Begins::Adding => self.store.begin_adding()?,
            };
            let done = match work(&mut *transaction) {
                Ok(value) => transaction.commit().map(|()| value),
                Err(error) => Err(error),
            };
            match done {
                Err(StoreError::Conflict) if tries < CONFLICT_RETRIES => {
                    if let Begins::InTurn(turn) = &mut begins {
                        turn.take();
                    }
                    wait_to_try_again(tries);
                    tries += 1;
                }
                done => return done,
            }
        }
    }

    /// A transaction, which goes one after the others of its kind in all the
    /// nodes if the change has the turn in this one.
    fn begin(
        &self,
        turn: Option<&turn::Turn<'_>>,
    ) -> Result<Box<dyn Transaction + '_>, StoreError> {
        match turn.is_some_and(turn::Turn::is_mine) {
            true => self.store.begin_in_turn(),
            false => self.store.begin(),
        }
    }

    /// Saves `work`, a [`change`](Core::change), and when its commit fails
    /// finds out whether it was saved all the same.
    ///
    /// A commit that is cut half way, the connection lost while it was on
    /// its way, may have been saved or not, and **may still be saved**:
    /// the catalogue may be at it when it is read on another connection.
    /// So nothing is decided by reading alone. First `held` writes, in a
    /// transaction that is never saved, something the lost transaction
    /// wrote too, its row of the journal: the catalogue answers that write
    /// only when the lost transaction is over, saved or not (`store`,
    /// rule 3; `tests/journal.rs` holds PostgreSQL to it). Only then
    /// `saved` reads what the catalogue has.
    ///
    /// When the catalogue cannot be asked either, the answer is
    /// [`Saved::Unknown`], which the caller must treat as both.
    fn save<T>(
        &self,
        work: impl Fn(&mut dyn Transaction) -> Result<T, StoreError>,
        held: impl Fn(&mut dyn Transaction, &T) -> Result<(), StoreError>,
        saved: impl Fn(&mut dyn Transaction, &T) -> Result<bool, StoreError>,
    ) -> Saved<T> {
        let mut tries = 0;
        let mut turn = self.turns.begin();
        let (failure, sent) = loop {
            let mut transaction = match self.begin(Some(&turn)) {
                Ok(transaction) => transaction,
                Err(error) => return Saved::No(error),
            };
            // What the transaction wrote, once it was sent to be saved.
            let (failure, sent) = match work(&mut *transaction) {
                Ok(value) => match transaction.commit() {
                    Ok(()) => return Saved::Yes(value),
                    Err(error) => (error, Some(value)),
                },
                Err(error) => (error, None),
            };
            if failure != StoreError::Conflict || tries >= CONFLICT_RETRIES {
                break (failure, sent);
            }
            turn.take();
            wait_to_try_again(tries);
            tries += 1;
        };
        drop(turn);
        // Any other failure says that nothing was saved (`store`, rules 1
        // and 2).
        let (Some(value), StoreError::Unavailable(_)) = (sent, &failure) else {
            return Saved::No(failure);
        };
        for attempt in 0..READ_AGAIN {
            if attempt > 0 {
                std::thread::sleep(READ_AGAIN_EVERY);
            }
            // It waits for as long as one statement of the catalogue may
            // take. Then nobody knows what became of the commit.
            let over = self.store.begin().and_then(|mut transaction| {
                // Dropped, not saved: it was only to wait.
                match held(&mut *transaction, &value) {
                    Err(error @ StoreError::Unavailable(_)) => Err(error),
                    _ => Ok(()),
                }
            });
            if over.is_err() {
                continue;
            }
            match self.transact(|tx| saved(tx, &value)) {
                Ok(true) => return Saved::Yes(value),
                Ok(false) => return Saved::No(failure),
                Err(_) => {}
            }
        }
        Saved::Unknown(failure)
    }

    /// Takes an object for this thread, if no other thread of the process
    /// has it. Dropping the answer gives it back. Whoever has one of another
    /// tenant with the same identifier is not in the way.
    fn work_on(&self, tenant: &str, id: &ObjectId) -> Option<Working<'_>> {
        let object = (tenant.to_owned(), id.clone());
        let mut working = self.working.lock().unwrap_or_else(PoisonError::into_inner);
        working
            .insert(object.clone())
            // Made only if it was free: dropping it gives the object back.
            .then(|| Working { core: self, object })
    }

    /// Takes an object of the default tenant as a request does while it works on
    /// it, until the answer is dropped.
    #[cfg(feature = "testing")]
    pub fn take(&self, id: &ObjectId) -> impl Drop + '_ {
        let taken = self.work_on(DEFAULT_TENANT, id);
        taken.expect("nobody has the object")
    }

    /// Writes one line of the audit trail by itself: for what changes
    /// nothing in the backend. What cannot be audited is refused. The
    /// lines of the requests that end at once are written together
    /// ([`trail`]).
    fn audit_line(&self, tenant: &str, line: &AuditLine) -> Result<(), Refusal> {
        self.audit_use(tenant, line, None)
    }

    /// The same, for the line of a use of a key, which is counted with it.
    fn audit_use(
        &self,
        tenant: &str,
        line: &AuditLine,
        counter: Option<Tag>,
    ) -> Result<(), Refusal> {
        self.trail
            .write((tenant.to_owned(), line.clone(), counter), |lines| {
                // By tenant, and always in the order of their names, as the
                // counters of each are written in theirs: two servers that add to
                // the same ones never wait each for the other.
                let mut all: BTreeMap<_, (Vec<_>, BTreeMap<_, _>)> = BTreeMap::new();
                for (tenant, line, counter) in lines {
                    let (lines, uses) = all.entry(tenant.as_str()).or_default();
                    lines.push(line.clone());
                    if let (Some(id), Some(counter)) = (&line.object, counter) {
                        *uses.entry((id, counter.name())).or_insert(0) += 1;
                    }
                }
                let of = |uses: BTreeMap<(&ObjectId, _), i64>| -> Vec<_> {
                    let uses = uses.into_iter();
                    uses.map(|((id, name), n)| (id.clone(), name, n)).collect()
                };
                let all = all.into_iter();
                let all: Vec<_> = all.map(|(t, (lines, uses))| (t, lines, of(uses))).collect();
                let add = |tx: &mut dyn Transaction| {
                    for (tenant, lines, uses) in &all {
                        tx.audit(tenant, lines)?;
                        // The commit of a use that is counted nowhere is as it was.
                        if !uses.is_empty() {
                            tx.count(tenant, uses)?;
                        }
                    }
                    Ok(())
                };
                self.tried(add, Begins::Adding)
            })
            .map_err(|error| {
                log::error!(
                    "request {}: the audit trail cannot be written: {error}",
                    line.request
                );
                let why = "the audit trail cannot be written, so nothing is answered";
                Refusal::new(ResultReason::GeneralFailure, why)
            })
    }

    /// Writes in the audit trail what is about to change in who may come in,
    /// a line for each thing, all of them or none (decision 0062, point 14).
    pub fn audit_configuration(&self, changes: &[String]) -> Result<(), String> {
        let request = journal::own_request();
        let line = |change: &String| configured(request, change.clone());
        let lines: Vec<_> = changes.iter().map(line).collect();
        self.transact(|tx| tx.audit(DEFAULT_TENANT, &lines))
            .map_err(|error| error.to_string())
    }

    /// Whether the catalogue can be read and written now.
    pub fn catalogue_attends(&self) -> Result<(), String> {
        let attends = self.transact(|tx| tx.audit(DEFAULT_TENANT, &[]));
        attends.map_err(|error| error.to_string())
    }

    /// Answers `refused` after its line of the audit trail is written.
    fn refuse<T>(&self, call: &Call<'_>, refused: Refusal) -> Result<T, Refusal> {
        self.audit(call, Some(&refused))?;
        Err(refused)
    }
}

/// A line of the audit trail for what the configuration file changed.
fn configured(request: RequestId, change: String) -> AuditLine {
    AuditLine {
        request,
        client: None,
        user: None,
        door: None,
        operation: "Configuration".to_owned(),
        object: None,
        outcome: Some(change),
    }
}

/// The line of the audit trail that says that whoever runs the server accepted
/// another backend for the keys of the catalogue (decision 0090).
pub fn backend_accepted(was: &str, now: &str) -> AuditLine {
    let change = format!("the keys are in the backend {now:?} now, and were in {was:?}");
    configured(journal::own_request(), change)
}

/// What became of a transaction that was sent to be saved.
enum Saved<T> {
    /// It is in the catalogue: what it answered.
    Yes(T),
    /// Nothing of it is in the catalogue.
    No(StoreError),
    /// The catalogue failed and could not be read again: either.
    Unknown(StoreError),
}

/// An object that a thread of this process is changing in the backend.
struct Working<'a> {
    core: &'a Core,
    object: InTenant,
}

impl Drop for Working<'_> {
    fn drop(&mut self) {
        let working = &self.core.working;
        let mut working = working.lock().unwrap_or_else(PoisonError::into_inner);
        working.remove(&self.object);
    }
}

impl Operations for Core {
    fn list(&self) -> &[Operation] {
        &self.operations
    }

    /// Those a client registers, whatever the backend makes.
    fn object_types(&self) -> &[ObjectType] {
        &self.object_types
    }

    fn profiles(&self) -> &[ProfileName] {
        &self.profiles
    }

    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        if self.audit_is_stuck() {
            let why = "the audit trail is not being sent out, so nothing is performed";
            return self.refuse(call, Refusal::new(ResultReason::GeneralFailure, why));
        }
        if self.held().is_some() {
            let why = "the catalogue was restored from a copy, and nothing is performed until \
                       the administrator of the server accepts it";
            return self.refuse(call, Refusal::new(ResultReason::GeneralFailure, why));
        }
        match call.item.operation.known() {
            Some(Operation::Create) => self.create(call),
            Some(Operation::CreateKeyPair) => self.create_key_pair(call),
            Some(Operation::ReKey) => self.re_key(call),
            Some(Operation::ReKeyKeyPair) => self.re_key_key_pair(call),
            Some(Operation::Certify) => self.certify(call),
            Some(Operation::ReCertify) => self.re_certify(call),
            Some(Operation::Validate) => self.validate(call),
            Some(Operation::Destroy) => self.destroy(call),
            Some(Operation::Register) => self.register(call),
            Some(Operation::Import) => self.import(call),
            Some(Operation::Export) => self.export(call),
            Some(Operation::Get) => self.get(call),
            Some(Operation::Obliterate) => self.obliterate(call),
            Some(Operation::GetAttributes) => self.get_attributes(call),
            Some(Operation::GetAttributeList) => self.get_attribute_list(call),
            Some(Operation::AddAttribute) => self.add_attribute(call),
            Some(Operation::ModifyAttribute) => self.modify_attribute(call),
            Some(Operation::SetAttribute) => self.set_attribute(call),
            Some(Operation::AdjustAttribute) => self.adjust_attribute(call),
            Some(Operation::DeleteAttribute) => self.delete_attribute(call),
            Some(Operation::Check) => self.check(call),
            Some(Operation::GetUsageAllocation) => self.get_usage_allocation(call),
            Some(Operation::Locate) => self.locate(call),
            Some(Operation::Activate) => self.activate(call),
            Some(Operation::Deactivate) => self.deactivate(call),
            Some(Operation::Revoke) => self.revoke(call),
            Some(Operation::Encrypt) => self.encrypt(call),
            Some(Operation::Decrypt) => self.decrypt(call),
            Some(Operation::Sign) => self.sign(call),
            Some(Operation::SignatureVerify) => self.signature_verify(call),
            Some(Operation::Mac) => self.mac(call),
            Some(Operation::MacVerify) => self.mac_verify(call),
            Some(Operation::SetDefaults) => self.set_defaults(call),
            Some(Operation::Hash) => self.hash(call),
            Some(Operation::RngRetrieve) => self.rng_retrieve(call),
            Some(Operation::RngSeed) => self.rng_seed(call),
            Some(Operation::Encapsulate) => self.encapsulate(call),
            Some(Operation::Decapsulate) => self.decapsulate(call),
            Some(Operation::DeriveKey) => self.derive_key(call),
            Some(Operation::CreateSplitKey) => self.create_split_key(call),
            Some(Operation::JoinSplitKey) => self.join_split_key(call),
            Some(Operation::CreateCredential) => self.create_credential(call),
            Some(Operation::CreateGroup) => self.create_group(call),
            Some(Operation::CreateUser) => self.create_user(call),
            // The door asks for nothing that is not in the list.
            _ => {
                let why = format!("this server does not perform {}", call.item.operation);
                self.refuse(call, Refusal::new(ResultReason::OperationNotSupported, why))
            }
        }
    }

    fn audit(&self, call: &Call<'_>, refused: Option<&Refusal>) -> Result<(), Refusal> {
        let line = AuditLine {
            request: call.request,
            client: Some(call.client.to_owned()),
            user: call.user.map(str::to_owned),
            door: Some(call.door.text().to_owned()),
            operation: call.item.operation.to_string(),
            object: None,
            outcome: Some(outcome(refused)),
        };
        self.audit_line(call.tenant, &line)
    }

    fn listen(&self, tenant: &str) -> Receiver<Changes> {
        self.store.listen(tenant).unwrap_or_else(|error| {
            log::error!("nobody can listen: the changes cannot be read: {error}");
            // One that ended already: the client has to come back.
            std::sync::mpsc::channel().1
        })
    }

    fn hear(&self) {
        self.store.hear();
    }

    fn tell(&self, call: &mut Call<'_>, told: &Told) -> Result<Option<Vec<Ttlv>>, Refusal> {
        // As what a client asks for: nothing is performed then.
        if self.audit_is_stuck() || self.held().is_some() {
            return Err(catalogue_refusal("nothing is performed now"));
        }
        self.told(call, told)
    }

    fn audit_console(&self, lines: &[Line<'_>]) -> Result<(), String> {
        let request = journal::own_request();
        let line = |line: &Line<'_>| AuditLine {
            request,
            client: Some(line.client.to_owned()),
            user: line.user.map(str::to_owned),
            door: Some(Way::Console.text().to_owned()),
            operation: format!("console: {}", line.call),
            object: line.object.map(|object| ObjectId(object.to_owned())),
            outcome: Some(line.outcome.to_owned()),
        };
        let lines: Vec<_> = lines.iter().map(line).collect();
        // The console is of whoever operates the server: its clients are of
        // no other tenant (decision 0089, point 21).
        self.transact(|tx| tx.audit(DEFAULT_TENANT, &lines))
            .map_err(|error| {
                log::error!("the audit trail cannot be written for the console: {error}");
                error.to_string()
            })
    }

    fn made_user(
        &self,
        clients: &[(&str, &str)],
        who: &Who<'_>,
    ) -> Result<Option<MadeUser>, Refusal> {
        self.find_user(clients, who)
    }

    fn tickets<'a>(&'a self, tenant: &'a str) -> Option<Box<dyn TicketKeeper + 'a>> {
        Some(Box::new(tickets::OfTenant { core: self, tenant }))
    }

    fn defaults(&self, tenant: &str) -> Result<Option<DefaultsInformation>, Refusal> {
        self.defaults_set(tenant)
    }

    fn undoes(&self, operation: Operation) -> bool {
        self.can_undo(operation)
    }

    fn undo(
        &self,
        client: (&str, &str),
        user: Option<&str>,
        door: Way,
        request: RequestId,
        steps: &[Step],
    ) -> Result<(), Refusal> {
        self.undo_steps(client, user, door, request, steps)
    }
}

/// How an item went, as the audit trail says it: the reason of a refusal,
/// never its message, which may repeat what a client sent.
fn outcome(refused: Option<&Refusal>) -> String {
    match refused {
        None => "success".to_owned(),
        Some(refusal) => format!("failed: {:?}", refusal.reason),
    }
}

/// What a client is told when the backend says no: the reason of the
/// contract for that kind, and a text of ours. The detail of the backend
/// goes to the log of the server, and never to the client.
fn backend_refusal(error: &BackendError, creating: bool) -> Refusal {
    let reason = error.kind.result_reason(creating);
    let message = match error.kind {
        ErrorKind::Unavailable => "the backend is not available: nothing was done".to_owned(),
        ErrorKind::OutcomeUnknown | ErrorKind::AlreadyExists => {
            "the backend did not answer in time: nobody knows whether it did it, and the server \
             finds out"
                .to_owned()
        }
        ErrorKind::NoSpace => {
            "the backend has no room for it, or takes no more requests now: nothing was done"
                .to_owned()
        }
        kind => format!("the backend refused: {kind:?}"),
    };
    Refusal::new(reason.unwrap_or(ResultReason::GeneralFailure), message)
}

/// What a client is told when the catalogue fails.
fn catalogue_refusal(what: &str) -> Refusal {
    Refusal::new(ResultReason::GeneralFailure, what)
}

/// What a client is told when its tenant was closed, or nobody added it.
fn no_tenant() -> Refusal {
    let why = "the tenant of this client was removed from the server: nothing is added to it";
    Refusal::new(ResultReason::PermissionDenied, why)
}

/// The text of a backend's error, for the journal: with nothing a text of
/// the catalogue cannot hold, and no longer than a line of a report.
fn told(error: &BackendError) -> String {
    let text = error.to_string().replace('\0', " ");
    text.chars().take(500).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_that_answers_late_is_not_apart() {
        let at = |seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        for (theirs, seconds) in [(95, 5), (100, 0), (110, 0), (120, 0), (127, 7)] {
            let found = apart((at(100), at(120)), at(theirs));
            assert_eq!(found, Duration::from_secs(seconds), "{theirs}");
        }
    }
}
