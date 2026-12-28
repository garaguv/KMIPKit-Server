//! A catalogue that tells what changed in its objects, once it is saved.
//!
//! It is for the connections whose client listens (*Notify* and *Put*,
//! decision 0069). Whoever changes an object does it through a transaction,
//! so nobody has to remember to tell.

use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use super::chain::{AuditHead, Chained};
use super::{
    AuditLine, Audited, JournalEnd, JournalEntry, JournalId, JournalKind, KeptTicket, KeyRef,
    Object, ObjectId, Search, Store, StoreError, Stored, Transaction, Waiting,
};

/// An object that a transaction wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The object as it was. `None`: it is new.
    pub before: Option<Object>,
    /// The object as it was written.
    pub after: Object,
}

/// What one transaction wrote, whole.
pub type Changes = Arc<Vec<Change>>;

/// How many transactions wait for one that listens.
const MOST_WAITING: usize = 1000;

/// A [`Store`] around another one, that tells whoever listens.
pub struct WatchedStore {
    inner: Box<dyn Store>,
    listeners: Mutex<Vec<SyncSender<Changes>>>,
}

impl WatchedStore {
    /// Around `inner`, with nobody listening.
    pub fn new(inner: Box<dyn Store>) -> WatchedStore {
        WatchedStore {
            inner,
            listeners: Mutex::default(),
        }
    }

    /// What is saved from now on. It ends when something may have been
    /// missed: too much waited, or nobody knows if a change was saved.
    pub fn listen(&self) -> Receiver<Changes> {
        let (tell, told) = sync_channel(MOST_WAITING);
        self.listeners().push(tell);
        told
    }

    /// Also while nobody listens: somebody may before this is saved.
    fn watched<'a>(&'a self, inner: Box<dyn Transaction + 'a>) -> Box<dyn Transaction + 'a> {
        Box::new(WatchedTransaction {
            store: self,
            inner,
            read: Vec::new(),
            written: Vec::new(),
        })
    }

    fn listeners(&self) -> MutexGuard<'_, Vec<SyncSender<Changes>>> {
        let listeners = self.listeners.lock();
        listeners.unwrap_or_else(PoisonError::into_inner)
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

    fn known_keys(&self, tenant: &str, keys: &[KeyRef]) -> Result<Vec<KeyRef>, StoreError> {
        self.inner.known_keys(tenant, keys)
    }

    fn restored(&self) -> Result<Option<String>, StoreError> {
        self.inner.restored()
    }

    fn waiting(&self, sent_out: bool) -> Result<Waiting, StoreError> {
        self.inner.waiting(sent_out)
    }
}

struct WatchedTransaction<'a> {
    store: &'a WatchedStore,
    inner: Box<dyn Transaction + 'a>,
    /// The objects it read: one is read before it is replaced.
    read: Vec<Object>,
    written: Vec<Change>,
}

impl Transaction for WatchedTransaction<'_> {
    fn insert_object(&mut self, tenant: &str, object: &Object) -> Result<(), StoreError> {
        self.inner.insert_object(tenant, object)?;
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
        self.inner.replace_object(tenant, version, object)?;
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

    fn labelled(&mut self, tenant: &str, label: &ObjectId) -> Result<Option<ObjectId>, StoreError> {
        self.inner.labelled(tenant, label)
    }

    fn object_of_key(
        &mut self,
        tenant: &str,
        key: &KeyRef,
    ) -> Result<Option<ObjectId>, StoreError> {
        self.inner.object_of_key(tenant, key)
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

    fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let saved = self.inner.commit();
        if self.written.is_empty() {
            return saved;
        }
        let mut listeners = self.store.listeners();
        match &saved {
            Ok(()) => {
                let changes = Arc::new(self.written);
                listeners.retain(|tell| tell.try_send(Arc::clone(&changes)).is_ok());
            }
            // It may be saved, and nobody is told: they have to look again.
            Err(StoreError::Unavailable(_)) => listeners.clear(),
            Err(_) => {}
        }
        saved
    }
}
