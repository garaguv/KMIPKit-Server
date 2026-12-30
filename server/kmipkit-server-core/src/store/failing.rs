//! A catalogue that fails on purpose, to test what a failure leaves behind.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use kmipkit::spec::ObjectType;

use super::chain::{AuditHead, Chained};
use super::{
    AuditLine, AuditSearch, Audited, Counted, Database, InTenant, JournalEnd, JournalEntry,
    JournalId, JournalKind, KeptGood, KeptTicket, KeyFact, KeyRef, LookedBack, News, Node, Object,
    ObjectId, Place, Search, Store, StoreError, Stored, Tenant, TicketPlace, Told, Transaction,
    Waiting,
};

/// A [`Store`] around another one, which fails the write it is told to.
///
/// It counts the writes of every transaction: each call that changes
/// something, and each `commit`. Reading is not counted. The write that
/// fails does not reach the catalogue, and its transaction is over, as a
/// real failure leaves it.
pub struct FailingStore {
    inner: Box<dyn Store>,
    fail_at: AtomicU64,
    written: AtomicU64,
    /// Whether the write that fails, if it is a `commit`, is saved first.
    saved_first: AtomicBool,
    /// Whether the catalogue is away: no transaction begins.
    away: AtomicBool,
    /// Whether the catalogue goes away with the write that fails.
    then_away: AtomicBool,
    /// How many pieces of the chain are read before the next one waits.
    pieces: AtomicU64,
    /// How many times the objects of every client were asked for.
    questions: AtomicU64,
}

impl FailingStore {
    /// Around `inner`, failing nothing yet.
    pub fn new(inner: Box<dyn Store>) -> FailingStore {
        FailingStore {
            inner,
            fail_at: AtomicU64::new(0),
            written: AtomicU64::new(0),
            saved_first: AtomicBool::new(false),
            away: AtomicBool::new(false),
            then_away: AtomicBool::new(false),
            pieces: AtomicU64::new(u64::MAX),
            questions: AtomicU64::new(0),
        }
    }

    /// Counts again from here: the write number `number` fails, the next
    /// one being 1. With 0, none fails.
    pub fn fail_at(&self, number: u64) {
        self.written.store(0, Ordering::SeqCst);
        self.saved_first.store(false, Ordering::SeqCst);
        self.then_away.store(false, Ordering::SeqCst);
        self.fail_at.store(number, Ordering::SeqCst);
    }

    /// As [`fail_at`](FailingStore::fail_at), for a write that is a
    /// `commit`: the transaction **is saved**, and the answer is the
    /// failure all the same. A commit cut half way, whose answer was lost.
    pub fn lose_the_answer_at(&self, number: u64) {
        self.fail_at(number);
        self.saved_first.store(true, Ordering::SeqCst);
    }

    /// The catalogue goes away, or comes back: while it is away no
    /// transaction begins, to read or to write.
    pub fn away(&self, away: bool) {
        self.away.store(away, Ordering::SeqCst);
    }

    /// The write that was told to fail takes the catalogue away with it,
    /// until [`away(false)`](FailingStore::away): what failed cannot be
    /// read again.
    pub fn and_go_away(&self) {
        self.then_away.store(true, Ordering::SeqCst);
    }

    /// The failure of the write that was told to fail.
    fn failure(&self, number: u64) -> StoreError {
        if self.then_away.load(Ordering::SeqCst) {
            self.away(true);
        }
        StoreError::Unavailable(format!("write {number} failed on purpose"))
    }

    /// After so many pieces of the chain ([`Store::audit_chained`]) the next one
    /// waits, until this is said again.
    pub fn pieces_of_the_chain(&self, pieces: u64) {
        self.pieces.store(pieces, Ordering::SeqCst);
    }

    /// How many questions there have been about the objects of every client.
    pub fn questions(&self) -> u64 {
        self.questions.load(Ordering::SeqCst)
    }

    /// How many writes there have been since the last
    /// [`fail_at`](FailingStore::fail_at), the failed one included.
    pub fn writes(&self) -> u64 {
        self.written.load(Ordering::SeqCst)
    }
}

impl FailingStore {
    /// The catalogue, unless it is away.
    fn there(&self) -> Result<&dyn Store, StoreError> {
        match self.away.load(Ordering::SeqCst) {
            true => Err(StoreError::Unavailable("away on purpose".to_owned())),
            false => Ok(&*self.inner),
        }
    }
}

impl Store for FailingStore {
    fn begin(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(Box::new(FailingTransaction {
            store: self,
            inner: Some(self.there()?.begin()?),
        }))
    }

    fn begin_in_turn(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(Box::new(FailingTransaction {
            store: self,
            inner: Some(self.there()?.begin_in_turn()?),
        }))
    }

    fn begin_adding(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(Box::new(FailingTransaction {
            store: self,
            inner: Some(self.there()?.begin_adding()?),
        }))
    }

    fn tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        self.there()?.tenants()
    }

    fn changes(&self, after: Place, most: u32) -> Result<News, StoreError> {
        self.there()?.changes(after, most)
    }

    fn forget_changes(&self, before: Place) -> Result<(), StoreError> {
        self.there()?.forget_changes(before)
    }

    fn clock(&self) -> Result<SystemTime, StoreError> {
        self.there()?.clock()
    }

    // The chain is not of any request: its writes are not counted.

    fn chain_audit(&self, most: u32) -> Result<u32, StoreError> {
        self.there()?.chain_audit(most)
    }

    fn audit_head(&self) -> Result<AuditHead, StoreError> {
        self.there()?.audit_head()
    }

    fn audit_chained(&self, after: (u64, i64), most: u32) -> Result<Vec<Chained>, StoreError> {
        while self.pieces.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.pieces.fetch_sub(1, Ordering::SeqCst);
        self.there()?.audit_chained(after, most)
    }

    fn audit_back(
        &self,
        search: &AuditSearch,
        before: Option<i64>,
        most: u32,
        look_at: u32,
    ) -> Result<LookedBack, StoreError> {
        self.there()?.audit_back(search, before, most, look_at)
    }

    fn audit_sent(&self, place: u64) -> Result<(), StoreError> {
        self.there()?.audit_sent(place)
    }

    fn objects_with_key(
        &self,
        tenant: &str,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.there()?.objects_with_key(tenant, after, most)
    }

    fn with_no_hash(
        &self,
        tenant: &str,
        object_type: ObjectType,
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.there()?.with_no_hash(tenant, object_type, after, most)
    }

    fn known_keys(&self, keys: &[KeyRef]) -> Result<Vec<KeyRef>, StoreError> {
        self.there()?.known_keys(keys)
    }

    fn waiting(&self, sent_out: bool) -> Result<Waiting, StoreError> {
        self.there()?.waiting(sent_out)
    }

    fn nodes(&self) -> Result<Vec<Node>, StoreError> {
        self.there()?.nodes()
    }

    fn objects_counted(&self, now: i64, protect_stop: bool) -> Result<Vec<Counted>, StoreError> {
        self.there()?.objects_counted(now, protect_stop)
    }

    fn database(&self) -> Result<Database, StoreError> {
        self.there()?.database()
    }

    fn journal_open_all_tenants(
        &self,
        tenant: Option<&str>,
        after: Option<JournalId>,
        most: u32,
    ) -> Result<Vec<JournalEntry>, StoreError> {
        self.there()?.journal_open_all_tenants(tenant, after, most)
    }

    fn restored(&self) -> Result<Option<String>, StoreError> {
        self.there()?.restored()
    }
}

struct FailingTransaction<'a> {
    store: &'a FailingStore,
    /// `None` once a write has failed: the real transaction is dropped
    /// then, which saves nothing.
    inner: Option<Box<dyn Transaction + 'a>>,
}

impl<'a> FailingTransaction<'a> {
    fn read(&mut self) -> Result<&mut (dyn Transaction + 'a), StoreError> {
        self.inner.as_deref_mut().ok_or(StoreError::Aborted)
    }

    /// Counts a write, and fails it if it is the one.
    fn count(&mut self) -> Result<(), StoreError> {
        if self.inner.is_none() {
            return Err(StoreError::Aborted);
        }
        let number = self.store.written.fetch_add(1, Ordering::SeqCst) + 1;
        if number == self.store.fail_at.load(Ordering::SeqCst) {
            self.inner = None;
            return Err(self.store.failure(number));
        }
        Ok(())
    }

    fn write(&mut self) -> Result<&mut (dyn Transaction + 'a), StoreError> {
        self.count()?;
        self.read()
    }
}

impl Transaction for FailingTransaction<'_> {
    fn insert_object(&mut self, tenant: &str, object: &Object) -> Result<(), StoreError> {
        self.write()?.insert_object(tenant, object)
    }

    fn object(&mut self, tenant: &str, id: &ObjectId) -> Result<Option<Stored>, StoreError> {
        self.read()?.object(tenant, id)
    }

    fn replace_object(
        &mut self,
        tenant: &str,
        version: u64,
        object: &Object,
    ) -> Result<(), StoreError> {
        self.write()?.replace_object(tenant, version, object)
    }

    fn delete_object(
        &mut self,
        tenant: &str,
        version: u64,
        id: &ObjectId,
    ) -> Result<(), StoreError> {
        self.write()?.delete_object(tenant, version, id)
    }

    fn find_objects(&mut self, tenant: &str, search: &Search) -> Result<Vec<ObjectId>, StoreError> {
        self.read()?.find_objects(tenant, search)
    }

    fn key_fact(&mut self, tenant: &str, hash: &str) -> Result<KeyFact, StoreError> {
        self.read()?.key_fact(tenant, hash)
    }

    fn made_for(&mut self, tenant: &str, hash: &str, what: &str) -> Result<(), StoreError> {
        self.write()?.made_for(tenant, hash, what)
    }

    fn name_taken(&mut self, tenant: &str, name: &str) -> Result<bool, StoreError> {
        self.read()?.name_taken(tenant, name)
    }

    fn count_objects(
        &mut self,
        tenant: &str,
        search: &Search,
        most: u32,
    ) -> Result<u32, StoreError> {
        self.read()?.count_objects(tenant, search, most)
    }

    fn find_of_every_client(
        &mut self,
        tenant: &str,
        owner: Option<&str>,
        search: &Search,
        before: Option<i64>,
    ) -> Result<Vec<(i64, ObjectId)>, StoreError> {
        self.store.questions.fetch_add(1, Ordering::SeqCst);
        self.read()?
            .find_of_every_client(tenant, owner, search, before)
    }

    fn those_of_every_client(
        &mut self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.store.questions.fetch_add(1, Ordering::SeqCst);
        self.read()?.those_of_every_client(tenant, ids)
    }

    fn groups_of_every_client(
        &mut self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.store.questions.fetch_add(1, Ordering::SeqCst);
        self.read()?.groups_of_every_client(tenant, ids)
    }

    fn count_of_every_client(
        &mut self,
        tenant: &str,
        owner: Option<&str>,
        search: &Search,
        most: u32,
    ) -> Result<u32, StoreError> {
        self.read()?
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
        self.write()?
            .journal_open(tenant, object, label, kind, deadline)
    }

    fn journal_close(
        &mut self,
        tenant: &str,
        entry: JournalId,
        end: JournalEnd,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        self.write()?.journal_close(tenant, entry, end, error)
    }

    fn journal_key(
        &mut self,
        tenant: &str,
        entry: JournalId,
        key: &KeyRef,
    ) -> Result<(), StoreError> {
        self.write()?.journal_key(tenant, entry, key)
    }

    fn journal_retry(
        &mut self,
        tenant: &str,
        entry: JournalId,
        error: &str,
        again: Duration,
    ) -> Result<(), StoreError> {
        self.write()?.journal_retry(tenant, entry, error, again)
    }

    fn journal_take(
        &mut self,
        tenant: &str,
        entry: JournalId,
        during: Duration,
    ) -> Result<bool, StoreError> {
        self.write()?.journal_take(tenant, entry, during)
    }

    fn journal_open_on(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Option<JournalEntry>, StoreError> {
        self.read()?.journal_open_on(tenant, object)
    }

    fn labelled(&mut self, label: &ObjectId) -> Result<Option<InTenant>, StoreError> {
        self.read()?.labelled(label)
    }

    fn identified(&mut self, id: &ObjectId) -> Result<Vec<InTenant>, StoreError> {
        self.read()?.identified(id)
    }

    fn object_of_key(&mut self, key: &KeyRef) -> Result<Option<InTenant>, StoreError> {
        self.read()?.object_of_key(key)
    }

    fn add_tenant(&mut self, tenant: &str) -> Result<(), StoreError> {
        self.write()?.add_tenant(tenant)
    }

    fn close_tenant(&mut self, tenant: &str) -> Result<(), StoreError> {
        self.write()?.close_tenant(tenant)
    }

    fn tenant_has(&mut self, tenant: &str) -> Result<(u64, u64, u64), StoreError> {
        self.read()?.tenant_has(tenant)
    }

    fn forget_objects(
        &mut self,
        tenant: &str,
        with_keys: bool,
        most: u32,
    ) -> Result<Vec<(ObjectId, Option<ObjectId>)>, StoreError> {
        self.write()?.forget_objects(tenant, with_keys, most)
    }

    fn journal_due_all_tenants(&mut self, limit: u32) -> Result<Vec<JournalEntry>, StoreError> {
        self.read()?.journal_due_all_tenants(limit)
    }

    fn accept_restored(&mut self, note: &str) -> Result<Vec<JournalEntry>, StoreError> {
        self.write()?.accept_restored(note)
    }

    fn audit(&mut self, tenant: &str, lines: &[AuditLine]) -> Result<(), StoreError> {
        self.write()?.audit(tenant, lines)
    }

    fn count(&mut self, tenant: &str, uses: &[(ObjectId, &str, i64)]) -> Result<(), StoreError> {
        self.write()?.count(tenant, uses)
    }

    fn tell(&mut self, tenant: &str, changes: &[Told]) -> Result<(), StoreError> {
        self.write()?.tell(tenant, changes)
    }

    fn keep_ticket(
        &mut self,
        tenant: &str,
        ticket: &KeptTicket,
        lasts: Duration,
        longest: Duration,
        most: u32,
    ) -> Result<bool, StoreError> {
        self.write()?
            .keep_ticket(tenant, ticket, lasts, longest, most)
    }

    fn ticket(
        &mut self,
        tenant: &str,
        value: &[u8; 32],
    ) -> Result<Option<(KeptTicket, bool)>, StoreError> {
        self.read()?.ticket(tenant, value)
    }

    fn use_ticket(&mut self, tenant: &str, value: &[u8; 32]) -> Result<bool, StoreError> {
        self.write()?.use_ticket(tenant, value)
    }

    fn end_ticket(
        &mut self,
        tenant: &str,
        value: &[u8; 32],
        longest: Duration,
    ) -> Result<bool, StoreError> {
        self.write()?.end_ticket(tenant, value, longest)
    }

    fn good_tickets(
        &mut self,
        tenant: &str,
        client: &str,
        after: Option<TicketPlace>,
        most: u32,
    ) -> Result<Vec<KeptGood>, StoreError> {
        self.read()?.good_tickets(tenant, client, after, most)
    }

    fn counted(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<(String, i64)>, StoreError> {
        self.read()?.counted(tenant, object)
    }

    fn audit_of_object(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<Audited>, StoreError> {
        self.read()?.audit_of_object(tenant, object)
    }

    fn commit(mut self: Box<Self>) -> Result<(), StoreError> {
        let inner = self.inner.take().ok_or(StoreError::Aborted)?;
        let number = self.store.written.fetch_add(1, Ordering::SeqCst) + 1;
        if number != self.store.fail_at.load(Ordering::SeqCst) {
            return inner.commit();
        }
        if self.store.saved_first.load(Ordering::SeqCst) {
            inner.commit()?;
        }
        Err(self.store.failure(number))
    }
}
