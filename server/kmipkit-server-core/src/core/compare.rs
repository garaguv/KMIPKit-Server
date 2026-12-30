//! The catalogue, compared with what the backend says it has
//! (`docs/compare.md`, decision 0064).
//!
//! [`Core::compare`] reads the two and changes nothing. [`Core::watch`] is
//! the task that does it from time to time, and that notes what it is sure
//! of: a key that is gone, and one that came back.
//!
//! It asks the backend one call at a time, through the gate as any request,
//! and rests as long as each call took. What it has in memory is one page.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kmipkit::Version;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::spec::{Enumeration, Mask, Tag};
use kmipkit_plugin::{
    Backend, BackendError, Call as Declared, Context, ErrorKind, Found, KeyBlockHeader, KeyFacts,
    KeyRef,
};

use super::journal::{own_context, own_request, passing};
use super::operations::first;
use super::{Core, attributes, key_block, material, of_tenant, told};
use crate::store::{
    AuditLine, DEFAULT_TENANT, InTenant, Object, ObjectId, Store as _, StoreError, Stored,
    Transaction,
};

/// How many keys are read at once, of the catalogue and of the backend.
const PAGE: u32 = 100;

/// How many times a call the backend could not answer is made again, a
/// second apart, before the comparison ends without it.
const ASKED_AGAIN: u32 = 3;

/// The most keys that wait to be looked for a second time. When there are
/// more, the comparison waits for them.
const MOST_SUSPECTS: usize = 10_000;

/// The most differences one comparison of the task writes in the log.
const MOST_LINES: u64 = 100;

const STOPPED: &str = "it was stopped before its end";

/// An object as a line of a report names it: that of a tenant that was added
/// says which.
pub(super) fn named((tenant, id): &InTenant) -> String {
    format!("{}{}", id.0, of_tenant(tenant))
}

/// Something the catalogue and the backend do not say alike. Its text is a
/// line of the report, and has no reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// The backend has no key for an object that has one.
    Gone {
        /// The object.
        object: InTenant,
        /// Whether its *Key Value Present* says so already.
        noted: bool,
    },
    /// The object says its key is gone, and the backend has it.
    Back {
        /// The object.
        object: InTenant,
    },
    /// The key is there, and is not what the catalogue says.
    Different {
        /// The object.
        object: InTenant,
        /// What is different.
        what: Vec<String>,
    },
    /// The backend has a key that no object has.
    Unknown {
        /// Its label, if it has one.
        label: Option<ObjectId>,
        /// What the catalogue has with that label, if it has something.
        note: &'static str,
        /// What the backend says of it.
        facts: Box<KeyFacts>,
    },
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Difference::Gone { object, noted } => {
                let object = named(object);
                write!(f, "gone: {object}: the backend does not have its key")?;
                f.write_str(match noted {
                    true => ", and Key Value Present says so",
                    false => ". The server asks again before it notes it",
                })
            }
            Difference::Back { object } => {
                let object = named(object);
                write!(f, "back: {object}: the backend has its key again")
            }
            Difference::Different { object, what } => {
                write!(f, "different: {}: {}", named(object), what.join("; "))
            }
            // What the backend wrote is quoted, with its control characters
            // escaped.
            Difference::Unknown { label, note, facts } => {
                let spec = &facts.spec;
                write!(f, "unknown: a key no object has: {:?}", spec.class)?;
                if let Some(algorithm) = spec.algorithm {
                    write!(f, ", {algorithm}")?;
                }
                write!(f, ", {} bits", spec.length_bits)?;
                if let Some(curve) = spec.curve {
                    write!(f, ", {curve}")?;
                }
                f.write_str(match facts.extractable {
                    true => ", may leave",
                    false => ", never leaves",
                })?;
                if let Some(state) = first!(facts.kept, State) {
                    write!(f, ", {state}")?;
                }
                if let Some(name) = &facts.backend_id {
                    write!(f, "; the backend calls it {name:?}")?;
                }
                if let Some(label) = label {
                    write!(f, "; its label is {:?}{note}", label.0)?;
                }
                Ok(())
            }
        }
    }
}

/// What a comparison found, counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compared {
    /// The objects that have a key.
    pub objects: u64,
    /// The keys of the backend. `None`: it does not list them.
    pub listed: Option<u64>,
    /// [`Difference::Gone`].
    pub gone: u64,
    /// [`Difference::Back`].
    pub back: u64,
    /// [`Difference::Different`].
    pub different: u64,
    /// [`Difference::Unknown`].
    pub unknown: u64,
    /// The keys that were not compared, because an operation was changing
    /// them or was not finished: they are the journal's.
    pub changing: u64,
}

impl Compared {
    /// Whether the two say the same.
    pub fn agrees(&self) -> bool {
        self.gone + self.back + self.different + self.unknown == 0
    }

    fn count(&mut self, difference: &Difference) {
        *match difference {
            Difference::Gone { .. } => &mut self.gone,
            Difference::Back { .. } => &mut self.back,
            Difference::Different { .. } => &mut self.different,
            Difference::Unknown { .. } => &mut self.unknown,
        } += 1;
    }
}

impl fmt::Display for Compared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} objects with a key", self.objects)?;
        match self.listed {
            Some(listed) => write!(f, " and {listed} keys of the backend")?,
            None => f.write_str(", and a backend that does not list its keys")?,
        }
        write!(
            f,
            ": {} gone, {} back, {} different, {} unknown, {} not compared because they were \
             changing",
            self.gone, self.back, self.different, self.unknown, self.changing
        )
    }
}

/// What the task remembers.
#[derive(Default)]
pub(super) struct Watched {
    /// The keys the backend said once it does not have.
    suspects: HashMap<InTenant, Suspect>,
    /// The last comparison that got to its end, and when.
    ended: Option<(Instant, Compared)>,
    /// Why the last one did not.
    failed: Option<String>,
}

struct Suspect {
    /// When the backend said it.
    since: Instant,
    /// Whether the comparison counted it, or it was a request that was told.
    counted: bool,
}

/// How the last comparison went, for `kmipkit-server status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastComparison {
    /// The last that got to its end: how long ago, and what it found, with
    /// the keys that were found gone since.
    pub ended: Option<(Duration, Compared)>,
    /// Why the last one did not get to its end, if it did not.
    pub failed: Option<String>,
}

/// What the catalogue has of a key of the backend.
pub(super) enum Whose {
    /// An object has it.
    Known,
    /// An operation is making it, or changing it.
    Changing,
    /// It was destroyed since it was listed.
    Gone,
    /// No object has it.
    Nobody {
        /// What the catalogue has with its label, if it has something.
        note: &'static str,
        /// What the backend says of it, asked for once it was known that no
        /// operation had it.
        now: Result<Box<KeyFacts>, BackendError>,
    },
}

/// The name a listed key is asked for by. One with no label has any other: a
/// backend that ties a key to its label refuses it, and it cannot be used.
pub(super) fn asked_as(found: &Found) -> ObjectId {
    let none = || ObjectId("a key with no label".to_owned());
    found.id.clone().unwrap_or_else(none)
}

/// What a backend that has identifiers of its own says is that of a key.
pub(super) fn its_identifier(facts: &KeyFacts) -> Option<ObjectId> {
    match first!(facts.kept, UniqueIdentifier) {
        Some(Identifier::Id(id)) if !id.is_empty() => Some(ObjectId(id)),
        _ => None,
    }
}

/// Whether the object says that its key is gone. The attribute has no other
/// value here: it is added with this one, and taken away.
fn noted(object: &Object) -> bool {
    let name = Tag::KeyValuePresent.name();
    object.attributes.iter().any(|row| row.name == name)
}

pub(super) fn catalogue(error: StoreError) -> String {
    format!("the catalogue: {error}")
}

impl Core {
    /// Compares every key of the catalogue with what the backend says of
    /// it, and looks for the keys of the backend that no object has. It
    /// changes nothing. `tell` is given each difference as it is found.
    ///
    /// What an operation is changing meanwhile is no difference: the object
    /// is read before the backend is asked and again after, and if it
    /// changed, or has an operation open in the journal, nothing is said of
    /// it. An error says why it did not get to its end: `stop` was true, or
    /// the backend or the catalogue did not answer.
    pub fn compare(
        &self,
        stop: &dyn Fn() -> bool,
        tell: &mut dyn FnMut(&Difference),
    ) -> Result<Compared, String> {
        let held = self.held();
        let ended = self.compare_all(stop, tell)?;
        if let Some(why) = &held {
            self.compared_while_held(why);
        }
        Ok(ended)
    }

    fn compare_all(
        &self,
        stop: &dyn Fn() -> bool,
        tell: &mut dyn FnMut(&Difference),
    ) -> Result<Compared, String> {
        let mut compared = Compared::default();
        // Of all the tenants: the backend is one, and does not know of them.
        for tenant in self.store.tenants().map_err(catalogue)? {
            let mut after = None;
            loop {
                let page = self
                    .store
                    .objects_with_key(&tenant.name, after.as_ref(), PAGE);
                let page = page.map_err(catalogue)?;
                for id in &page {
                    compared.objects += 1;
                    let object = (tenant.name.clone(), id.clone());
                    match self.compare_object(&object, stop)? {
                        None => compared.changing += 1,
                        Some(None) => {}
                        Some(Some(difference)) => {
                            compared.count(&difference);
                            tell(&difference);
                        }
                    }
                }
                match page.into_iter().last() {
                    Some(last) => after = Some(last),
                    None => break,
                }
            }
        }
        if !self.gate.capabilities().declares(Declared::ListKeys) {
            return Ok(compared);
        }
        let listed = self.each_listed(stop, &mut |found, known| {
            if !known && let Some(difference) = self.compare_found(found, stop)? {
                compared.count(&difference);
                tell(&difference);
            }
            Ok(())
        })?;
        compared.listed = Some(listed);
        Ok(compared)
    }

    /// Gives `each` every key the backend lists, and whether an object had
    /// its reference when its page came. How many there were.
    pub(super) fn each_listed(
        &self,
        stop: &dyn Fn() -> bool,
        each: &mut dyn FnMut(Found, bool) -> Result<(), String>,
    ) -> Result<u64, String> {
        let (mut listed, mut after) = (0, None);
        loop {
            let page = self.ask(DEFAULT_TENANT, stop, |backend, context| {
                backend.list_keys(context, after.as_ref(), PAGE)
            })?;
            let page =
                page.map_err(|error| format!("the backend lists no keys: {}", told(&error)))?;
            listed += page.keys.len() as u64;
            let keys: Vec<_> = page.keys.iter().map(|found| found.key.clone()).collect();
            let known = self.store.known_keys(&keys).map_err(catalogue)?;
            let known: HashSet<KeyRef> = known.into_iter().collect();
            for found in page.keys {
                let known = known.contains(&found.key);
                each(found, known)?;
            }
            if page.next.is_none() {
                return Ok(listed);
            }
            if page.next == after {
                return Err("the backend gives the same page of its keys again".to_owned());
            }
            after = page.next;
        }
    }

    /// One object: nothing if it was changing, or what is different, if
    /// anything is.
    fn compare_object(
        &self,
        object: &InTenant,
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<Option<Difference>>, String> {
        let Some((before, key)) = self.at_rest(object)? else {
            return Ok(None);
        };
        let id = object;
        let object = id.clone();
        let of = (id.0.as_str(), before.object.label());
        let difference = match self.describe(of, &key, stop)? {
            Err(error) if error.kind == ErrorKind::KeyNotFound => Some(Difference::Gone {
                object,
                noted: noted(&before.object),
            }),
            Err(error) => {
                let what = format!("the backend does not say what it is: {:?}", error.kind);
                let what = vec![what];
                Some(Difference::Different { object, what })
            }
            Ok(_) if noted(&before.object) => Some(Difference::Back { object }),
            Ok(facts) => match self.differs(&before.object, &facts) {
                what if what.is_empty() => None,
                what => Some(Difference::Different { object, what }),
            },
        };
        if difference.is_some() {
            let after = self.at_rest(id)?;
            if after.is_none_or(|(after, _)| after.version != before.version) {
                return Ok(None);
            }
        }
        Ok(Some(difference))
    }

    /// The object and the reference of its key, if it has one and no
    /// operation is open on it.
    fn at_rest(&self, (tenant, id): &InTenant) -> Result<Option<(Stored, KeyRef)>, String> {
        // What a copy has open nobody is changing: it ended long ago.
        let held = self.held().is_some();
        let read = self.transact(|tx| match tx.journal_open_on(tenant, id)? {
            Some(_) if !held => Ok(None),
            _ => tx.object(tenant, id),
        });
        let stored = read.map_err(catalogue)?;
        Ok(stored.and_then(|stored| {
            let key = stored.object.key.clone()?;
            Some((stored, key))
        }))
    }

    /// What of a key is not as the catalogue says.
    fn differs(&self, object: &Object, facts: &KeyFacts) -> Vec<String> {
        let Ok(kept) = attributes::read_all(object) else {
            return vec!["the catalogue has an attribute of it that cannot be read".to_owned()];
        };
        let mut what = Vec::new();
        let mut same = |name: &str, here: String, there: String| {
            if here != there {
                what.push(format!(
                    "its {name} is {here} here and {there} in the backend"
                ));
            }
        };
        let spec = &facts.spec;
        if let Some(class) = object.class {
            same("class", format!("{class:?}"), format!("{:?}", spec.class));
        }
        let algorithm = first!(kept, CryptographicAlgorithm);
        if let (Some(here), Some(there)) = (algorithm, spec.algorithm) {
            let named = |algorithm| material::of_a_key(algorithm).to_string();
            same("algorithm", named(here), named(there));
        }
        if let Some(length) = first!(kept, CryptographicLength) {
            let there = spec.length_bits.to_string();
            same("length", length.to_string(), there);
        }
        let of_a_block = |header: Option<KeyBlockHeader>| match header {
            Some(header) => format!("{header:?}"),
            None => "none".to_owned(),
        };
        let here = of_a_block(key_block::of(&kept));
        same("key block", here, of_a_block(facts.header.clone()));
        // A client may say of a key that may leave that it may not any more,
        // and that is the server's to keep. What a backend is held to is
        // what the key was made with.
        if key_block::leaves(facts) && first!(kept, NeverExtractable) == Some(true) {
            what.push("it was made never to leave, and the backend would give it".to_owned());
        }
        if !key_block::leaves(facts) && first!(kept, Extractable) == Some(true) {
            what.push("it may leave, and the backend would not give it".to_owned());
        }
        for tag in &self.gate.capabilities().keeps {
            let of = |attributes: &[Given]| {
                let found = attributes.iter().find(|attribute| attribute.tag() == *tag);
                found.cloned()
            };
            let (here, there) = (of(&kept), of(&facts.kept));
            match (here, there) {
                // The state is a column of the object. A date moves it with
                // nobody telling the backend.
                (_, Some(Given::State(there))) => {
                    let (left, now) = (object.state.known(), attributes::now());
                    let counted = |version| attributes::state_at(left, &kept, version, now);
                    let here = [left, counted(Version::V2_1), counted(Version::V3_0)];
                    if !here.contains(&there.known()) {
                        what.push(format!(
                            "its State is {} here and {there} in the backend",
                            object.state
                        ));
                    }
                }
                // What a backend says of a key that was given no mask.
                (None, Some(Given::CryptographicUsageMask(mask))) if mask.is_empty() => {}
                (here, there) if here != there && attributes::single(*tag).is_some() => {
                    what.push(format!("its {} is another in the backend", tag.name()));
                }
                _ => {}
            }
        }
        what
    }

    /// A key of the backend whose reference no object had a moment ago.
    fn compare_found(
        &self,
        found: Found,
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<Difference>, String> {
        Ok(match self.whose(&found, stop)? {
            Whose::Nobody { note, .. } => Some(Difference::Unknown {
                label: found.id,
                note,
                facts: Box::new(found.facts),
            }),
            _ => None,
        })
    }

    /// Whose is a key of the backend whose reference no object had a moment
    /// ago.
    ///
    /// The catalogue is looked at first and the backend asked after it. An
    /// operation has its row from before it makes a key until its object is
    /// written or the key destroyed. So a key that has no row, and that is there
    /// after that, is of no operation.
    pub(super) fn whose(&self, found: &Found, stop: &dyn Fn() -> bool) -> Result<Whose, String> {
        let mut note = "";
        // By its reference first: a key with no label, which an *Import* replaced
        // and the journal is to destroy, is known by nothing else.
        let by_reference = self.transact(|tx| {
            let Some((tenant, id)) = tx.object_of_key(&found.key)? else {
                return Ok(None);
            };
            Ok(Some(tx.journal_open_on(&tenant, &id)?.is_some()))
        });
        match by_reference.map_err(catalogue)? {
            Some(true) if self.held().is_none() => return Ok(Whose::Changing),
            Some(false) => return Ok(Whose::Known),
            _ => {}
        }
        // shortcut: a backend that lists its keys and has no labels may show
        // here one that is being made at this moment; remember it and look
        // again later when there is such a backend.
        let identifier = its_identifier(&found.facts);
        let look = |tx: &mut dyn Transaction, labelled: bool, name: &ObjectId| {
            let found = match labelled {
                true => Vec::from_iter(tx.labelled(name)?),
                false => tx.identified(name)?,
            };
            let mut looked = Vec::new();
            for (tenant, id) in found {
                let open = tx.journal_open_on(&tenant, &id)?.is_some();
                looked.push((tx.object(&tenant, &id)?, open, tenant));
            }
            Ok(looked)
        };
        let label = found.id.iter().map(|label| (true, label));
        // By its identifier too: whoever adopted it may have kept it, for any of
        // the tenants.
        let mut all = Vec::new();
        for (labelled, name) in label.chain(identifier.iter().map(|id| (false, id))) {
            match self.transact(|tx| look(tx, labelled, name)) {
                Ok(looked) => all.extend(looked.into_iter().map(|one| (labelled, one))),
                // A name no object of this server can have.
                Err(StoreError::Invalid(_)) => {}
                Err(error) => return Err(catalogue(error)),
            }
        }
        for (labelled, (stored, open, tenant)) in all {
            // What a copy has open nobody is changing: it ended long ago.
            if open && labelled && self.held().is_none() {
                return Ok(Whose::Changing);
            }
            let Some(object) = stored.map(|stored| stored.object) else {
                continue;
            };
            match object.key.as_ref() {
                None if labelled => note = ", of an object that has no key any more",
                None => {}
                Some(key) if *key == found.key => return Ok(Whose::Known),
                // Another reference of the same key, or another key.
                Some(key) => {
                    let theirs = self.describe((&tenant, object.label()), key, stop)?;
                    let (name, class) = (&found.facts.backend_id, found.facts.spec.class);
                    let same =
                        |facts: KeyFacts| facts.backend_id == *name && facts.spec.class == class;
                    if name.is_some() && theirs.is_ok_and(same) {
                        return Ok(Whose::Known);
                    }
                    if labelled {
                        note = ", of an object that has another key";
                    }
                }
            }
        }
        Ok(
            match self.describe((DEFAULT_TENANT, &asked_as(found)), &found.key, stop)? {
                Err(error) if error.kind == ErrorKind::KeyNotFound => Whose::Gone,
                now => Whose::Nobody {
                    note,
                    now: now.map(Box::new),
                },
            },
        )
    }

    fn describe(
        &self,
        (tenant, label): (&str, &ObjectId),
        key: &KeyRef,
        stop: &dyn Fn() -> bool,
    ) -> Result<Result<KeyFacts, BackendError>, String> {
        self.ask(tenant, stop, |backend, context| {
            backend.describe_key(context, label, key)
        })
    }

    /// One call of the comparison or of the adoption, about a key of this tenant
    /// or of nobody, again if the backend could not answer it. The error is that it did not, or that it is to
    /// stop.
    pub(super) fn ask<T>(
        &self,
        tenant: &str,
        stop: &dyn Fn() -> bool,
        call: impl Fn(&dyn Backend, &Context<'_>) -> Result<T, BackendError>,
    ) -> Result<Result<T, BackendError>, String> {
        let mut again = 0;
        loop {
            if stop() {
                return Err(STOPPED.to_owned());
            }
            let (start, deadline) = (Instant::now(), self.deadline());
            let context = own_context(tenant, own_request(), deadline);
            let answer = self.gate.call(deadline, |backend| call(backend, &context));
            // Its place in the backend is for whoever waits for one.
            let took = start.elapsed();
            std::thread::sleep(took.clamp(Duration::from_millis(1), Duration::from_secs(1)));
            match answer {
                Err(error) if passing(error.kind) => {
                    if again == ASKED_AGAIN || !self.gate.is_open() {
                        return Err(format!("the backend does not answer: {}", told(&error)));
                    }
                    again += 1;
                    std::thread::sleep(Duration::from_secs(1));
                }
                answer => return Ok(answer),
            }
        }
    }

    // --- The task ----------------------------------------------------------------

    /// The task that compares: until `stop` is set, a comparison now and
    /// one every [`Settings::compare_interval`](super::Settings), and a
    /// second look at every key the backend said it does not have. While the
    /// backend is down it waits.
    pub fn watch(&self, stop: &AtomicBool) {
        let mut next = Instant::now();
        while !stop.load(Ordering::SeqCst) {
            // It notes what it finds, and in a copy that is held nothing is.
            if self.gate.is_open() && self.held().is_none() {
                self.confirm(stop);
                if Instant::now() >= next {
                    next = match self.compare_now(stop) {
                        true => Instant::now() + self.settings.compare_interval,
                        false => Instant::now() + self.settings.compare_confirm_after,
                    };
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// One comparison of the task: its differences go to the log, the keys
    /// that are gone wait for their second look, and those that are back
    /// lose their *Key Value Present*. Whether it got to its end.
    pub fn compare_now(&self, stop: &AtomicBool) -> bool {
        let stopped = || stop.load(Ordering::SeqCst);
        let mut said = 0;
        let ended = self.compare(&stopped, &mut |difference| match difference {
            Difference::Gone { noted: true, .. } => {}
            Difference::Gone { object, .. } => {
                while !self.suspect(object, true) && !stopped() {
                    std::thread::sleep(Duration::from_millis(200));
                    self.confirm(stop);
                }
            }
            Difference::Back { object } => self.note_back(object),
            other => {
                said += 1;
                if said <= MOST_LINES {
                    log::warn!("{}", other.to_string().replace(char::is_control, " "));
                }
            }
        });
        let mut watched = self.watched();
        match ended {
            Ok(compared) => {
                match compared.agrees() {
                    true => log::info!("the catalogue and the backend agree: {compared}"),
                    false => log::warn!("the catalogue and the backend differ: {compared}"),
                }
                watched.ended = Some((Instant::now(), compared));
                watched.failed = None;
                true
            }
            Err(why) => {
                if !stopped() {
                    log::warn!("the catalogue was not compared with the backend: {why}");
                }
                watched.failed = Some(why);
                false
            }
        }
    }

    /// How the last comparison of the task went.
    pub fn last_comparison(&self) -> LastComparison {
        let watched = self.watched();
        let ended = watched.ended.as_ref();
        LastComparison {
            ended: ended.map(|(at, compared)| (at.elapsed(), compared.clone())),
            failed: watched.failed.clone(),
        }
    }

    fn watched(&self) -> MutexGuard<'_, Watched> {
        self.watched.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The backend answered a request about the key of an object. If it says
    /// it has no such key, the task looks again.
    pub(super) fn heard(&self, tenant: &str, object: &ObjectId, error: &BackendError) {
        if error.kind == ErrorKind::KeyNotFound {
            // With no room for it, the next comparison finds it.
            self.suspect(&(tenant.to_owned(), object.clone()), false);
        }
    }

    /// Whether there was room for it.
    fn suspect(&self, object: &InTenant, counted: bool) -> bool {
        let suspects = &mut self.watched().suspects;
        if let Some(there) = suspects.get_mut(object) {
            there.counted |= counted;
            return true;
        }
        let room = suspects.len() < MOST_SUSPECTS;
        if room {
            let since = Instant::now();
            suspects.insert(object.clone(), Suspect { since, counted });
        }
        room
    }

    /// Asks again for each key the backend said it does not have, once
    /// [`Settings::compare_confirm_after`](super::Settings) has passed. If
    /// it says the same, the object says so from then on.
    pub fn confirm(&self, stop: &AtomicBool) {
        let after = self.settings.compare_confirm_after;
        let due = |(id, suspect): (&InTenant, &Suspect)| {
            (suspect.since.elapsed() >= after).then(|| (id.clone(), suspect.counted))
        };
        let due: Vec<_> = self.watched().suspects.iter().filter_map(due).collect();
        let mut lost: Vec<String> = Vec::new();
        for (id, counted) in due {
            match self.second_look(&id, &|| stop.load(Ordering::SeqCst)) {
                Ok(gone) => {
                    let mut watched = self.watched();
                    watched.suspects.remove(&id);
                    if let (true, false, Some((_, compared))) = (gone, counted, &mut watched.ended)
                    {
                        compared.gone += 1;
                    }
                    if gone {
                        lost.push(named(&id));
                    }
                }
                Err(why) => {
                    log::info!("the key of {} is looked for again later: {why}", named(&id));
                    // All of them wait: what failed is not about this key.
                    for suspect in self.watched().suspects.values_mut() {
                        suspect.since = Instant::now();
                    }
                    break;
                }
            }
        }
        if !lost.is_empty() {
            log::error!(
                "THE BACKEND NO LONGER HAS the keys of {} objects, whose Key Value Present is \
                 false now: {}{}",
                lost.len(),
                lost[..lost.len().min(10)].join(", "),
                if lost.len() > 10 { " and more" } else { "" }
            );
        }
    }

    /// Whether the key is gone, and it is this look that noted it.
    fn second_look(&self, id: &InTenant, stop: &dyn Fn() -> bool) -> Result<bool, String> {
        let Some((stored, key)) = self.at_rest(id)? else {
            // Destroyed, or being changed: it is the journal's.
            return Ok(false);
        };
        match self.describe((&id.0, stored.object.label()), &key, stop)? {
            Err(error) if error.kind == ErrorKind::KeyNotFound => {
                self.note(id, true).map_err(catalogue)
            }
            Ok(_) => {
                self.note_back(id);
                Ok(false)
            }
            Err(_) => Ok(false),
        }
    }

    fn note_back(&self, id: &InTenant) {
        match self.note(id, false) {
            Ok(true) => log::warn!("the backend has the key of {} again", named(id)),
            Ok(false) => {}
            // The next comparison finds it again.
            Err(error) => log::warn!("the key of {} is back: {error}", named(id)),
        }
    }

    /// Adds *Key Value Present*, false, to an object whose key is gone, or
    /// takes it away from one whose key is back, with its line of the audit
    /// trail: one transaction of the catalogue alone. Whether it was needed.
    ///
    /// "The value of Key Value Present SHALL NOT be modified by either the
    /// client or the server" (KMIP 2.1, section 4.28): it is never changed
    /// from one value to the other.
    fn note(&self, (tenant, id): &InTenant, gone: bool) -> Result<bool, StoreError> {
        let request = own_request();
        self.transact(|tx| {
            let Some(stored) = tx.object(tenant, id)? else {
                return Ok(false);
            };
            let mut object = stored.object;
            // An operation that began since may be what took the key away.
            if object.key.is_none()
                || noted(&object) == gone
                || tx.journal_open_on(tenant, id)?.is_some()
            {
                return Ok(false);
            }
            let rows = &mut object.attributes;
            rows.retain(|row| row.name != Tag::KeyValuePresent.name());
            let mut set = vec![Given::LastChangeDate(attributes::now())];
            set.extend(gone.then_some(Given::KeyValuePresent(false)));
            for attribute in &set {
                attributes::set(rows, attribute)
                    .map_err(|refused| StoreError::Invalid(refused.message))?;
            }
            tx.replace_object(tenant, stored.version, &object)?;
            let outcome = match gone {
                true => "success: the backend does not have the key: Key Value Present is false",
                false => "success: the backend has the key again: Key Value Present is taken away",
            };
            let line = AuditLine {
                request,
                client: None,
                user: None,
                door: None,
                operation: "Comparison".to_owned(),
                object: Some(id.clone()),
                outcome: Some(outcome.to_owned()),
            };
            tx.audit(tenant, &[line])?;
            Ok(true)
        })
    }
}
