//! The end of a tenant, for the operator of the server (`docs/tenants.md`,
//! decision 0089). No request of a client gets here.
//!
//! A tenant is closed first, in the catalogue: from then on no node adds
//! anything to it. Then each of its keys is destroyed, one operation of the
//! journal for each, or left in the backend; and then its objects are
//! forgotten. It can be cut at any step and asked for again: what is left is
//! done then. The lines of the audit trail stay.

use std::time::Instant;

use kmipkit::spec::Operation;
use kmipkit_plugin::{DestroyKind, Storage};

use super::compare::catalogue;
use super::journal::{BUSY_EVERY, cease, own_context, own_request, passing};
use super::{CONFLICT_RETRIES, Core, wait_to_try_again};
use crate::store::{
    AuditLine, DEFAULT_TENANT, JournalKind, ObjectId, RequestId, Store, StoreError, Tenant,
};

/// How many objects are read, or forgotten, at once.
const PAGE: u32 = 100;

/// The operation of the lines of the audit trail.
const REMOVE: &str = "Remove Tenant";

/// What becomes of the keys of a tenant that is removed. Whoever removes it says
/// which: there is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keys {
    /// They are destroyed in the backend.
    Destroy,
    /// They stay in the backend, and no object has them.
    Leave,
}

/// What whoever runs the server asks for.
#[derive(Debug, Clone)]
pub struct Removal {
    /// The tenant. The caller knows that no client of it is let in here.
    pub tenant: String,
    /// What becomes of its keys.
    pub keys: Keys,
    /// Whether it is done. If not, it is only said.
    pub apply: bool,
}

/// What a tenant had, and what is left of it, counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removed {
    /// Its objects when it was asked for.
    pub objects: u64,
    /// Those with a key.
    pub keys: u64,
    /// The objects it still has, and the creations that are not finished, whose
    /// keys the backend may have. With none, the tenant is removed.
    pub left: u64,
    /// The backend erases a key some time after it is asked: until then those
    /// that were destroyed are still in it (decision 0087).
    pub later: bool,
}

/// A line of the server's own about a tenant.
fn line(request: RequestId, object: Option<&ObjectId>, outcome: Option<String>) -> AuditLine {
    AuditLine {
        request,
        client: None,
        user: None,
        door: None,
        operation: REMOVE.to_owned(),
        object: object.cloned(),
        outcome,
    }
}

/// Adds a tenant to a catalogue, with its line of the audit trail. Clients are
/// given to it in the configuration of each node.
pub fn add_tenant(store: &dyn Store, tenant: &str) -> Result<(), StoreError> {
    let request = own_request();
    let mut tries = 0;
    loop {
        let added = store.begin().and_then(|mut tx| {
            tx.add_tenant(tenant)?;
            let added = AuditLine {
                operation: "Add Tenant".to_owned(),
                ..line(request, None, Some("success".to_owned()))
            };
            tx.audit(tenant, &[added])?;
            tx.commit()
        });
        // Every creation reads the tenants, and a server may be running.
        if added != Err(StoreError::Conflict) || tries >= CONFLICT_RETRIES {
            return added;
        }
        wait_to_try_again(tries);
        tries += 1;
    }
}

impl Core {
    /// The tenants of the catalogue.
    pub fn tenants(&self) -> Result<Vec<Tenant>, String> {
        self.store.tenants().map_err(catalogue)
    }

    /// Removes a tenant, or says what that would do. `tell` is given a line for
    /// each object that is left, and why. An error says why it did not begin, or
    /// did not get to its end.
    pub fn remove_tenant(
        &self,
        asked: &Removal,
        stop: &dyn Fn() -> bool,
        tell: &mut dyn FnMut(String),
    ) -> Result<Removed, String> {
        let tenant = asked.tenant.as_str();
        if tenant == DEFAULT_TENANT {
            return Err(format!(
                "{DEFAULT_TENANT} is not removed: it is that of every client with no other"
            ));
        }
        let all = self.tenants()?;
        if !all.iter().any(|one| one.name == tenant) {
            return Err(format!("there is no tenant {tenant:?}"));
        }
        // As of any request that changes something.
        if self.held().is_some() {
            return Err("the catalogue was restored from a copy, and is not accepted".to_owned());
        }
        if self.audit_is_stuck() {
            return Err("the audit trail is not sent out, and nothing is done".to_owned());
        }
        let had = self.transact(|tx| tx.tenant_has(tenant));
        let (objects, keys, _) = had.map_err(catalogue)?;
        let in_the_catalogue = self.gate.capabilities().storage == Storage::InReference;
        match asked.keys {
            Keys::Leave if in_the_catalogue && keys > 0 => {
                return Err(
                    "the plugin keeps its keys in the catalogue, and nowhere else: they cannot be \
                     left when their objects go"
                        .to_owned(),
                );
            }
            Keys::Destroy if !self.operations.contains(&Operation::Destroy) && keys > 0 => {
                return Err(
                    "the backend erases its keys some time after it is asked, and \
                     plugin.may_destroy_later does not allow it"
                        .to_owned(),
                );
            }
            _ => {}
        }
        let mut removed = Removed {
            objects,
            keys,
            left: objects,
            later: asked.keys == Keys::Destroy
                && self.gate.capabilities().destroy != DestroyKind::Immediate,
        };
        if !asked.apply {
            return Ok(removed);
        }

        let request = own_request();
        let becomes = match asked.keys {
            Keys::Destroy => "destroyed",
            Keys::Leave => "left in the backend",
        };
        let begun = format!("begun, with {objects} objects: its {keys} keys are to be {becomes}");
        self.change(|tx| {
            tx.close_tenant(tenant)?;
            tx.audit(tenant, &[line(request, None, Some(begun.clone()))])
        })
        .map_err(catalogue)?;
        if asked.keys == Keys::Destroy {
            self.destroy_keys_of(tenant, request, stop, tell)?;
        }
        self.forget(tenant, request, asked.keys, stop)?;

        // Counted and written in one transaction: a creation that began before the
        // tenant was closed is seen here, or is never saved.
        let left = self.transact(|tx| {
            let (objects, _, creations) = tx.tenant_has(tenant)?;
            let ended = match (objects, creations) {
                (0, 0) => {
                    "success: nothing of it is left but its lines of the audit trail".to_owned()
                }
                _ => format!(
                    "not ended: {objects} objects and {creations} creations that are not \
                     finished are left"
                ),
            };
            tx.audit(tenant, &[line(request, None, Some(ended))])?;
            Ok((objects, creations))
        });
        let (objects, creations) = left.map_err(catalogue)?;
        if creations > 0 {
            tell(format!(
                "left: {creations} creations that are not finished: the backend may have their \
                 keys, which the journal looks for and destroys"
            ));
        }
        removed.left = objects + creations;
        Ok(removed)
    }

    /// Destroys every key of the tenant that the backend lets go.
    fn destroy_keys_of(
        &self,
        tenant: &str,
        request: RequestId,
        stop: &dyn Fn() -> bool,
        tell: &mut dyn FnMut(String),
    ) -> Result<(), String> {
        let mut after = None;
        loop {
            let page = self.store.objects_with_key(tenant, after.as_ref(), PAGE);
            let page = page.map_err(catalogue)?;
            for id in &page {
                if stop() {
                    return Err("it was stopped before its end".to_owned());
                }
                if !self.gate.is_open() {
                    return Err("the backend does not answer".to_owned());
                }
                if let Some(why) = self.destroy_key_of(tenant, id, request)? {
                    tell(format!("left: {}: {why}", id.0));
                }
            }
            match page.into_iter().last() {
                Some(last) => after = Some(last),
                None => return Ok(()),
            }
        }
    }

    /// Destroys the key of one object, as its *Destroy* would, but for its state:
    /// a key in use is destroyed too. It is an operation of the journal, which
    /// goes on with it if this one is cut. Why the object still has its key, if
    /// it does.
    fn destroy_key_of(
        &self,
        tenant: &str,
        id: &ObjectId,
        request: RequestId,
    ) -> Result<Option<String>, String> {
        let deadline = Instant::now() + self.settings.call_timeout;
        let (_working, opened) = loop {
            // One that a request, or the journal, is at is waited for.
            if let Some(working) = self.work_on(tenant, id) {
                let opened = self.change(|tx| {
                    let stored = tx.object(tenant, id)?;
                    let Some((label, key)) = stored.and_then(|stored| stored.object.keyed()) else {
                        return Ok(None);
                    };
                    let kind = JournalKind::Destroy;
                    tx.journal_open(tenant, id, None, kind, self.owned())?;
                    tx.audit(tenant, &[line(request, Some(id), None)])?;
                    let entry = tx.journal_open_on(tenant, id)?;
                    Ok(Some((entry.ok_or(StoreError::Conflict)?, label, key)))
                });
                match opened {
                    Err(StoreError::Busy) => {}
                    opened => break (working, opened.map_err(catalogue)?),
                }
            }
            if Instant::now() >= deadline {
                return Ok(Some("another operation on it is not finished".to_owned()));
            }
            std::thread::sleep(BUSY_EVERY);
        };
        let Some((entry, label, key)) = opened else {
            return Ok(None);
        };
        // A backend that has states does not destroy a key that is Active. If it
        // is cut here the task is told so, and the object stays for the next time.
        let deadline = self.deadline();
        let context = own_context(tenant, request, deadline);
        let keeps = self.keeps_state();
        let ceased = self.gate.call(deadline, |backend| {
            cease(backend, keeps, &context, &label, &key)
        });
        match ceased {
            Ok(()) => self.settle_destruction(&entry),
            Err(error) if passing(error.kind) => self.failed_for_now(&entry, &error),
            Err(error) => self.refused(&entry, &error),
        }
        let left = self.transact(|tx| {
            let stored = tx.object(tenant, id)?;
            let there = stored.is_some_and(|stored| stored.object.key.is_some());
            Ok((there, tx.journal_open_on(tenant, id)?))
        });
        Ok(match left.map_err(catalogue)? {
            (false, _) => None,
            (true, Some(_)) => Some("its key is not destroyed yet: the journal goes on".to_owned()),
            (true, None) => Some("the backend refuses to destroy its key: see the log".to_owned()),
        })
    }

    /// Forgets the objects of the tenant, but for those with a key that is to be
    /// destroyed and is not, and those an operation is at.
    fn forget(
        &self,
        tenant: &str,
        request: RequestId,
        keys: Keys,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        loop {
            if stop() {
                return Err("it was stopped before its end".to_owned());
            }
            let gone = self.change(|tx| {
                let gone = tx.forget_objects(tenant, keys == Keys::Leave, PAGE)?;
                let lines = gone.iter().map(|(id, label)| {
                    let outcome = match label {
                        Some(label) => format!(
                            "success: forgotten, and its key {:?} stays in the backend, of nobody",
                            label.0
                        ),
                        None => "success: forgotten".to_owned(),
                    };
                    line(request, Some(id), Some(outcome))
                });
                tx.audit(tenant, &lines.collect::<Vec<_>>())?;
                Ok(gone.len())
            });
            if gone.map_err(catalogue)? == 0 {
                return Ok(());
            }
        }
    }
}
