//! A catalogue that tells what changed in its objects, once it is saved, by
//! whatever node.
//!
//! It is for the connections whose client listens (*Notify* and *Put*,
//! decisions 0069 and 0084). Whoever changes an object does it through a transaction,
//! so nobody has to remember to tell.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant, SystemTime};

use kmipkit::spec::ObjectType;

use super::chain::{AuditHead, Chained};
use super::{
    AuditLine, AuditSearch, Audited, Counted, Database, InTenant, JournalEnd, JournalEntry,
    JournalId, JournalKind, KeptGood, KeptTicket, KeyFact, KeyRef, LookedBack, News, Node, Object,
    ObjectId, Place, Search, Store, StoreError, Stored, Tenant, TicketPlace, Told, Transaction,
    Waiting,
};

/// An object that a transaction wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The object as it was. `None`: it is new.
    pub before: Option<Object>,
    /// The object as it was written.
    pub after: Object,
}

/// Changes that were read together. None: somebody has to look again.
pub type Changes = Arc<Vec<Told>>;

/// How many of them wait for one that listens.
const MOST_WAITING: usize = 1000;

/// How many changes are read at once.
const MOST_READ: u32 = 100;

/// How often the catalogue is asked for what the other nodes changed.
const EACH: Duration = Duration::from_secs(1);

/// How long a change is kept at least, for who listens to read it.
const KEPT: Duration = Duration::from_secs(600);

/// Who did not read for so long may have missed something: some time less
/// than [`KEPT`].
const TOO_LONG: Duration = Duration::from_secs(540);

/// Up to where the changes were read, for all that listen to this node.
struct Read {
    until: Place,
    /// When there was no more, by the clock of the catalogue.
    at: SystemTime,
    /// The same, by that of this machine.
    here: Instant,
}

impl Read {
    /// Whether a change may have been forgotten before it was read; or the
    /// catalogue is one of before, with numbers that did not come yet.
    fn missed(&self, news: &News) -> bool {
        news.until < self.until || news.at.duration_since(self.at).unwrap_or_default() > TOO_LONG
    }
}

/// A [`Store`] around another one, that tells whoever listens what changed,
/// here or in another node.
///
/// What a transaction changed is a row it writes with the rest, so all the
/// nodes read the same, and what was not saved is not told.
pub struct WatchedStore {
    inner: Box<dyn Store>,
    describe: fn(&[Change]) -> Vec<Told>,
    /// Each with the tenant whose changes it is told.
    listeners: Mutex<Vec<(String, SyncSender<Changes>)>>,
    /// `None` until somebody listens. Whoever has it reads, for all.
    read: Mutex<Option<Read>>,
    /// Something was saved here since the last time.
    new: AtomicBool,
    /// A place that was the last one at this time: ten minutes later, what is
    /// before it is forgotten.
    pub(super) old: Mutex<Option<(SystemTime, Place)>>,
}

impl WatchedStore {
    /// Around `inner`, with nobody listening. `describe` says what there is to
    /// tell of what a transaction wrote.
    pub fn new(inner: Box<dyn Store>, describe: fn(&[Change]) -> Vec<Told>) -> WatchedStore {
        WatchedStore {
            inner,
            describe,
            listeners: Mutex::default(),
            read: Mutex::default(),
            new: AtomicBool::new(false),
            old: Mutex::default(),
        }
    }

    /// What is saved from now on in this tenant, in any node, once
    /// [`hear`](Self::hear) reads it. It ends when something may have been missed.
    pub fn listen(&self, tenant: &str) -> Result<Receiver<Changes>, StoreError> {
        let mut read = self.read();
        // Those that went away are known by sending.
        self.listeners()
            .retain(|(_, tell)| tell.try_send(Arc::default()).is_ok());
        if let Some(read) = read.as_mut() {
            // The others are told first what this one has not to hear.
            self.read_on(read);
        }
        if read.is_none() || self.listeners().is_empty() {
            let news = self.inner.changes((0, 0), 0)?;
            *read = Some(Read {
                until: news.until,
                at: news.at,
                here: Instant::now(),
            });
        }
        let (tell, told) = sync_channel(MOST_WAITING);
        self.listeners().push((tenant.to_owned(), tell));
        Ok(told)
    }

    /// Reads what changed, for all that listen, if it is time to or something
    /// was saved here. Whoever listens calls it each second, and when it is
    /// sent nothing: the one that comes first reads and the others are told, so
    /// a hundred that listen ask the catalogue as much as one.
    pub fn hear(&self) {
        let mut read = match self.read.try_lock() {
            Ok(read) => read,
            Err(TryLockError::Poisoned(read)) => read.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let Some(read) = read.as_mut() else { return };
        if !self.new.swap(false, Ordering::SeqCst) && read.here.elapsed() < EACH {
            return;
        }
        self.read_on(read);
    }

    /// Reads up to where it can, and tells all that listen; or lets them go.
    fn read_on(&self, read: &mut Read) {
        if self.listeners().is_empty() {
            return;
        }
        loop {
            let news = match self.inner.changes(read.until, MOST_READ) {
                Ok(news) if !read.missed(&news) => news,
                Ok(_) => {
                    log::warn!("nobody read the changes for too long: whoever listens is let go");
                    return self.listeners().clear();
                }
                Err(error) => {
                    log::warn!("the changes cannot be read, whoever listens is let go: {error}");
                    return self.listeners().clear();
                }
            };
            read.until = news.until;
            if !news.told.is_empty() {
                self.send(news.told);
            }
            if !news.more {
                (read.at, read.here) = (news.at, Instant::now());
                return;
            }
        }
    }

    /// Forgets the changes that everybody had the time to read. Every node does
    /// it, now and then.
    pub fn forget_the_old(&self) -> Result<(), StoreError> {
        let news = self.inner.changes((0, 0), 0)?;
        let mut old = self.old.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, until)) = *old {
            // Not those of a catalogue that is another one now.
            if until <= news.until && news.at.duration_since(at).unwrap_or_default() < KEPT {
                return Ok(());
            }
            if until <= news.until {
                self.inner.forget_changes(until)?;
            }
        }
        *old = Some((news.at, news.until));
        Ok(())
    }

    /// To those that listen, each what is of its tenant, but for those that went
    /// away or do not read. What another tenant does never fills the queue of one.
    fn send(&self, told: Vec<(String, Told)>) {
        let mut of: HashMap<String, Vec<Told>> = HashMap::new();
        for (tenant, told) in told {
            of.entry(tenant).or_default().push(told);
        }
        let of: HashMap<String, Changes> = of.into_iter().map(|(t, all)| (t, all.into())).collect();
        self.listeners()
            .retain(|(tenant, tell)| match of.get(tenant) {
                Some(changes) => tell.try_send(Arc::clone(changes)).is_ok(),
                None => true,
            });
    }

    /// Also while nobody listens here: somebody may in another node.
    fn watched<'a>(&'a self, inner: Box<dyn Transaction + 'a>) -> Box<dyn Transaction + 'a> {
        Box::new(WatchedTransaction {
            store: self,
            inner,
            tenant: String::new(),
            read: Vec::new(),
            written: Vec::new(),
        })
    }

    fn listeners(&self) -> MutexGuard<'_, Vec<(String, SyncSender<Changes>)>> {
        let listeners = self.listeners.lock();
        listeners.unwrap_or_else(PoisonError::into_inner)
    }

    fn read(&self) -> MutexGuard<'_, Option<Read>> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Store for WatchedStore {
    fn begin(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(self.watched(self.inner.begin()?))
    }

    fn begin_in_turn(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(self.watched(self.inner.begin_in_turn()?))
    }

    fn begin_adding(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(self.watched(self.inner.begin_adding()?))
    }

    fn tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        self.inner.tenants()
    }

    fn changes(&self, after: Place, most: u32) -> Result<News, StoreError> {
        self.inner.changes(after, most)
    }

    fn forget_changes(&self, before: Place) -> Result<(), StoreError> {
        self.inner.forget_changes(before)
    }

    fn clock(&self) -> Result<SystemTime, StoreError> {
        self.inner.clock()
    }

    fn chain_audit(&self, most: u32) -> Result<u32, StoreError> {
        self.inner.chain_audit(most)
    }

    fn audit_head(&self) -> Result<AuditHead, StoreError> {
        self.inner.audit_head()
    }

    fn audit_chained(&self, after: (u64, i64), most: u32) -> Result<Vec<Chained>, StoreError> {
        self.inner.audit_chained(after, most)
    }

    fn audit_back(
        &self,
        search: &AuditSearch,
        before: Option<i64>,
        most: u32,
        look_at: u32,
    ) -> Result<LookedBack, StoreError> {
        self.inner.audit_back(search, before, most, look_at)
    }

    fn audit_sent(&self, place: u64) -> Result<(), StoreError> {
        self.inner.audit_sent(place)
    }

    fn objects_with_key(
        &self,
        tenant: &str,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.inner.objects_with_key(tenant, after, most)
    }

    fn with_no_hash(
        &self,
        tenant: &str,
        object_type: ObjectType,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.inner.with_no_hash(tenant, object_type, after, most)
    }

    fn known_keys(&self, keys: &[KeyRef]) -> Result<Vec<KeyRef>, StoreError> {
        self.inner.known_keys(keys)
    }

    fn restored(&self) -> Result<Option<String>, StoreError> {
        self.inner.restored()
    }

    fn waiting(&self, sent_out: bool) -> Result<Waiting, StoreError> {
        self.inner.waiting(sent_out)
    }

    fn nodes(&self) -> Result<Vec<Node>, StoreError> {
        self.inner.nodes()
    }

    fn objects_counted(&self, now: i64, protect_stop: bool) -> Result<Vec<Counted>, StoreError> {
        self.inner.objects_counted(now, protect_stop)
    }

    fn database(&self) -> Result<Database, StoreError> {
        self.inner.database()
    }

    fn journal_open_all_tenants(
        &self,
        tenant: Option<&str>,
        after: Option<JournalId>,
        most: u32,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        self.inner.journal_open_all_tenants(tenant, after, most)
    }
}

struct WatchedTransaction<'a> {
    store: &'a WatchedStore,
    inner: Box<dyn Transaction + 'a>,
    /// Of what it wrote.
    tenant: String,
    /// The objects it read, to know what is another when one is replaced.
    read: Vec<Object>,
    written: Vec<Change>,
}

impl Transaction for WatchedTransaction<'_> {
    fn insert_object(&mut self, tenant: &str, object: &Object) -> Result<(), StoreError> {
        self.inner.insert_object(tenant, object)?;
        tenant.clone_into(&mut self.tenant);
        let after = object.clone();
        self.written.push(Change {
            before: None,
            after,
        });
        Ok(())
    }

    fn object(&mut self, tenant: &str, id: &ObjectId) -> Result<Option<Stored>, StoreError> {
        let stored = self.inner.object(tenant, id)?;
        self.read
            .extend(stored.iter().map(|stored| stored.object.clone()));
        Ok(stored)
    }

    fn replace_object(
        &mut self,
        tenant: &str,
        version: u64,
        object: &Object,
    ) -> Result<(), StoreError> {
        // The task of the journal reads it in a transaction and replaces it in
        // another.
        if !self.read.iter().any(|read| read.id == object.id) {
            self.object(tenant, &object.id)?;
        }
        self.inner.replace_object(tenant, version, object)?;
        tenant.clone_into(&mut self.tenant);
        let before = self.read.iter().find(|read| read.id == object.id).cloned();
        let after = object.clone();
        self.written.push(Change { before, after });
        Ok(())
    }

    fn delete_object(
        &mut self,
        tenant: &str,
        version: u64,
        id: &ObjectId,
    ) -> Result<(), StoreError> {
        self.inner.delete_object(tenant, version, id)
    }

    fn key_fact(&mut self, tenant: &str, hash: &str) -> Result<KeyFact, StoreError> {
        self.inner.key_fact(tenant, hash)
    }

    fn made_for(&mut self, tenant: &str, hash: &str, what: &str) -> Result<(), StoreError> {
        self.inner.made_for(tenant, hash, what)
    }

    fn name_taken(&mut self, tenant: &str, name: &str) -> Result<bool, StoreError> {
        self.inner.name_taken(tenant, name)
    }

    fn find_objects(&mut self, tenant: &str, search: &Search) -> Result<Vec<ObjectId>, StoreError> {
        self.inner.find_objects(tenant, search)
    }

    fn count_objects(
        &mut self,
        tenant: &str,
        search: &Search,
        most: u32,
    ) -> Result<u32, StoreError> {
        self.inner.count_objects(tenant, search, most)
    }

    fn find_of_every_client(
        &mut self,
        tenant: &str,
        owner: Option<&str>,
        search: &Search,
        before: Option<i64>,
    ) -> Result<Vec<(i64, ObjectId)>, StoreError> {
        self.inner
            .find_of_every_client(tenant, owner, search, before)
    }

    fn those_of_every_client(
        &mut self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.inner.those_of_every_client(tenant, ids)
    }

    fn groups_of_every_client(
        &mut self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.inner.groups_of_every_client(tenant, ids)
    }

    fn count_of_every_client(
        &mut self,
        tenant: &str,
        owner: Option<&str>,
        search: &Search,
        most: u32,
    ) -> Result<u32, StoreError> {
        self.inner
            .count_of_every_client(tenant, owner, search, most)
    }

    fn journal_open(
        &mut self,
        tenant: &str,
        object: &ObjectId,
        label: Option<&ObjectId>,
        kind: JournalKind,
        deadline: Duration,
    ) -> Result<JournalId, StoreError> {
        self.inner
            .journal_open(tenant, object, label, kind, deadline)
    }

    fn journal_close(
        &mut self,
        tenant: &str,
        entry: JournalId,
        end: JournalEnd,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        self.inner.journal_close(tenant, entry, end, error)
    }

    fn journal_key(
        &mut self,
        tenant: &str,
        entry: JournalId,
        key: &KeyRef,
    ) -> Result<(), StoreError> {
        self.inner.journal_key(tenant, entry, key)
    }

    fn journal_retry(
        &mut self,
        tenant: &str,
        entry: JournalId,
        error: &str,
        again: Duration,
    ) -> Result<(), StoreError> {
        self.inner.journal_retry(tenant, entry, error, again)
    }

    fn journal_take(
        &mut self,
        tenant: &str,
        entry: JournalId,
        during: Duration,
    ) -> Result<bool, StoreError> {
        self.inner.journal_take(tenant, entry, during)
    }

    fn journal_open_on(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Option<JournalEntry>, StoreError> {
        self.inner.journal_open_on(tenant, object)
    }

    fn labelled(&mut self, label: &ObjectId) -> Result<Option<InTenant>, StoreError> {
        self.inner.labelled(label)
    }

    fn identified(&mut self, id: &ObjectId) -> Result<Vec<InTenant>, StoreError> {
        self.inner.identified(id)
    }

    fn object_of_key(&mut self, key: &KeyRef) -> Result<Option<InTenant>, StoreError> {
        self.inner.object_of_key(key)
    }

    fn add_tenant(&mut self, tenant: &str) -> Result<(), StoreError> {
        self.inner.add_tenant(tenant)
    }

    fn close_tenant(&mut self, tenant: &str) -> Result<(), StoreError> {
        self.inner.close_tenant(tenant)
    }

    fn tenant_has(&mut self, tenant: &str) -> Result<(u64, u64, u64), StoreError> {
        self.inner.tenant_has(tenant)
    }

    fn forget_objects(
        &mut self,
        tenant: &str,
        with_keys: bool,
        most: u32,
    ) -> Result<Vec<(ObjectId, Option<ObjectId>)>, StoreError> {
        self.inner.forget_objects(tenant, with_keys, most)
    }

    fn journal_due_all_tenants(&mut self, limit: u32) -> Result<Vec<JournalEntry>, StoreError> {
        self.inner.journal_due_all_tenants(limit)
    }

    fn accept_restored(&mut self, note: &str) -> Result<Vec<JournalEntry>, StoreError> {
        self.inner.accept_restored(note)
    }

    fn audit(&mut self, tenant: &str, lines: &[AuditLine]) -> Result<(), StoreError> {
        self.inner.audit(tenant, lines)
    }

    // A use is no change of the object: nobody is told of it.
    fn count(&mut self, tenant: &str, uses: &[(ObjectId, &str, i64)]) -> Result<(), StoreError> {
        self.inner.count(tenant, uses)
    }

    fn tell(&mut self, tenant: &str, changes: &[Told]) -> Result<(), StoreError> {
        self.inner.tell(tenant, changes)
    }

    fn keep_ticket(
        &mut self,
        tenant: &str,
        ticket: &KeptTicket,
        lasts: Duration,
        longest: Duration,
        most: u32,
    ) -> Result<bool, StoreError> {
        self.inner.keep_ticket(tenant, ticket, lasts, longest, most)
    }

    fn ticket(
        &mut self,
        tenant: &str,
        value: &[u8; 32],
    ) -> Result<Option<(KeptTicket, bool)>, StoreError> {
        self.inner.ticket(tenant, value)
    }

    fn good_tickets(
        &mut self,
        tenant: &str,
        client: &str,
        after: Option<TicketPlace>,
        most: u32,
    ) -> Result<Vec<KeptGood>, StoreError> {
        self.inner.good_tickets(tenant, client, after, most)
    }

    fn use_ticket(&mut self, tenant: &str, value: &[u8; 32]) -> Result<bool, StoreError> {
        self.inner.use_ticket(tenant, value)
    }

    fn end_ticket(
        &mut self,
        tenant: &str,
        value: &[u8; 32],
        longest: Duration,
    ) -> Result<bool, StoreError> {
        self.inner.end_ticket(tenant, value, longest)
    }

    fn counted(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<(String, i64)>, StoreError> {
        self.inner.counted(tenant, object)
    }

    fn audit_of_object(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<Audited>, StoreError> {
        self.inner.audit_of_object(tenant, object)
    }

    fn commit(mut self: Box<Self>) -> Result<(), StoreError> {
        let told = (self.store.describe)(&self.written);
        if told.is_empty() {
            return self.inner.commit();
        }
        self.inner.tell(&self.tenant, &told)?;
        let saved = self.inner.commit();
        // Also if it failed: it may be saved. One that listens reads it now, and
        // not the client that made the change.
        if !self.store.new.swap(true, Ordering::SeqCst) {
            let listeners = self.store.listeners();
            _ = listeners
                .iter()
                .any(|(_, tell)| tell.try_send(Arc::default()).is_ok());
        }
        saved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_did_not_read_for_too_long_is_told_that_it_missed() {
        let at = SystemTime::UNIX_EPOCH;
        let read = Read {
            until: (70, -1),
            at,
            here: Instant::now(),
        };
        let news = |until, later| News {
            told: Vec::new(),
            until,
            at: at + later,
            more: false,
        };
        assert!(!read.missed(&news((70, -1), TOO_LONG)));
        assert!(!read.missed(&news((90, 3), Duration::ZERO)));
        assert!(read.missed(&news((90, 3), TOO_LONG + EACH)));
        // A copy of before: that transaction is still to come.
        assert!(read.missed(&news((69, 5), Duration::ZERO)));
        // What a node forgets, every other had the time to read.
        assert!(TOO_LONG + 10 * EACH < KEPT);
    }
}
