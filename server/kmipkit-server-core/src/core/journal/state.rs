//! A change of state, for a backend that has states of its own (the
//! contract, `set_state`): step by step, and what settles it when a step
//! is cut. `docs/journal.md` has each cut.
//!
//! Two orders, and the catalogue says which a row is of:
//!
//! - **The backend first** (*Activate*, and the *Revoke* of KMIP 2.x that
//!   deactivates). The steps are those of any operation of the journal:
//!   the intention, the backend, the catalogue. "If the backend refuses,
//!   the request of the client fails and the catalogue does not change."
//!   A row that is left open is settled by what the backend says: **the
//!   catalogue follows the backend.**
//! - **The catalogue first** (a compromise). The first transaction writes
//!   the new state, the answer to the client and the row; the client is
//!   answered; and only then is the backend told. The use of the key is
//!   cut at that moment, whatever the backend does. A row that is left
//!   open is the backend not told yet: **the backend follows the
//!   catalogue**, and the task tells it until it has heard.
//!
//! A row whose object the catalogue has as Compromised is of the second
//! order: no row of the first is opened on such an object, and none of
//! the first changes the catalogue while it is open.

use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::s2c::Refusal;
use kmipkit::spec::{RevocationReasonCode, State};
use kmipkit_plugin::{KeyRef, StateChange};

use super::{
    AT_ONCE, Asked, AuditLine, Core, JournalEnd, JournalEntry, JournalId, JournalKind, ObjectId,
    Saved, StoreError, Stored, Transaction, attributes, catalogue_refusal, has_row, outcome,
    own_context, own_line, own_request, passing, told,
};
use crate::core::states::Change;

impl Core {
    /// Changes the state of an object whose key is in a backend that has
    /// states of its own.
    ///
    /// `wanted` looks at what the catalogue has under `id` and answers the
    /// change and the label and the reference of the key, or why the client is refused.
    /// It is asked inside the transaction that opens the row.
    pub(in crate::core) fn journal_state(
        &self,
        asked: &Asked<'_>,
        id: &ObjectId,
        wanted: impl Fn(Option<&Stored>) -> Result<(Change, (ObjectId, KeyRef)), Refusal>,
    ) -> Result<(), Refusal> {
        // 1. The intention. A compromise is no intention: it is written,
        // with its line, and the row is what is left to do.
        let first = |tx: &mut dyn Transaction, stored: Option<Stored>| {
            let (change, key) = match wanted(stored.as_ref()) {
                Ok(wanted) => wanted,
                Err(refused) => return Ok(Err(refused)),
            };
            if !change.at_once {
                return Ok(Ok(((change, key), None)));
            }
            let stored = stored.ok_or(StoreError::NotFound)?;
            let mut object = stored.object;
            if let Err(refused) = change.apply(&mut object) {
                return Ok(Err(refused));
            }
            tx.replace_object(asked.tenant, stored.version, &object)?;
            Ok(Ok(((change, key), Some(outcome(None)))))
        };
        let (_working, row, (change, (label, key))) =
            self.journal_begin(asked, id, JournalKind::State, first)?;
        // From here: the wait for the object may have taken as long.
        let deadline = self.deadline();

        // 2. The backend.
        let context = asked.context(deadline);
        let heard = self.gate.call(deadline, |backend| {
            backend.set_state(&context, &label, &key, &change.tell)
        });
        if change.at_once {
            // The client is answered "success" whatever the backend says:
            // the catalogue has cut the use of the key.
            let noted = match &heard {
                Ok(()) => self.change(|tx| {
                    let note = "the backend was told";
                    tx.journal_close(asked.tenant, row, JournalEnd::Done, Some(note))
                }),
                Err(error) => {
                    log::warn!(
                        "request {}: the backend was not told that {} is compromised, and the \
                         journal tells it: {error}",
                        asked.correlation,
                        id.0
                    );
                    self.transact(|tx| tx.journal_retry(asked.tenant, row, &told(error), AT_ONCE))
                }
            };
            if let Err(error) = noted {
                // The row is open and will be due: the task settles it.
                log::warn!(
                    "request {}: the row of {} stays open: {error}",
                    asked.correlation,
                    id.0
                );
            }
            return Ok(());
        }
        if let Err(error) = heard {
            return Err(self.backend_failed(asked, id, row, &error, false));
        }

        // 3. The catalogue says so, with the result and the end of the row.
        let line = asked.line(id, Some(outcome(None)));
        let saved = self.save(
            |tx| note_state(tx, asked.tenant, id, row, &change, &line),
            |tx, ()| self.hold(tx, asked.tenant, row),
            |tx, ()| {
                let stored = tx.object(asked.tenant, id)?;
                // If the task did it instead, the reason of a Revoke or of
                // a Deactivate is lost, and the client is not told that it is there.
                let reason = change.set.iter().find(|set| {
                    matches!(
                        set,
                        Given::RevocationReason(_) | Given::DeactivationReason(_)
                    )
                });
                Ok(stored.is_some_and(|stored| {
                    let has = |reason| attributes::has(&stored.object.attributes, reason);
                    stored.object.state == change.state && reason.is_none_or(has)
                }))
            },
        );
        match saved {
            Saved::Yes(()) => Ok(()),
            Saved::No(error) | Saved::Unknown(error) => {
                // The backend has changed and the catalogue has not. The
                // row is open: the task reads the state of the backend,
                // and the catalogue ends up saying it.
                log::error!(
                    "request {}: the change of state of {} was not saved: {error}",
                    asked.correlation,
                    id.0
                );
                let why = format!("the catalogue did not save the change of state: {error}");
                let _ = self.transact(|tx| tx.journal_retry(asked.tenant, row, &why, AT_ONCE));
                Err(catalogue_refusal(
                    "the catalogue failed after the backend changed the state: the server \
                     finishes it",
                ))
            }
        }
    }

    /// A change of state that is still open: settled by what the backend
    /// and the catalogue say of the key now.
    pub(super) fn settle_state(&self, entry: &JournalEntry) {
        let id = &entry.object;
        let stored = match self.transact(|tx| tx.object(&entry.tenant, id)) {
            Ok(stored) => stored,
            Err(error) => return self.catalogue_failed(entry, &error),
        };
        let object = stored.map(|stored| stored.object);
        let Some((object, (label, key))) =
            object.and_then(|object| Some((object.clone(), object.keyed()?)))
        else {
            let note = "the catalogue has no key for the object";
            return self.end(entry, JournalEnd::Done, note);
        };
        let (request, deadline) = (own_request(), self.deadline());
        let context = own_context(&entry.tenant, request, deadline);
        let facts = self.gate.call_always(deadline, |backend| {
            backend.describe_key(&context, &label, &key)
        });
        let theirs = match facts {
            Ok(facts) => facts.kept.iter().find_map(|kept| match kept {
                Given::State(state) => state.known(),
                _ => None,
            }),
            Err(error) if passing(error.kind) => return self.failed_for_now(entry, &error),
            Err(error) => return self.refused(entry, &error),
        };
        let ours = object.state.known();

        // The catalogue first: the backend is told, until it has heard.
        if ours == Some(State::Compromised) {
            if theirs == Some(State::Compromised) {
                let note = "the backend has the key as compromised";
                return self.end(entry, JournalEnd::Done, note);
            }
            let Ok(kept) = attributes::read_all(&object) else {
                let note = "the attributes of the object cannot be read";
                return self.end(entry, JournalEnd::Failed, note);
            };
            let heard = self.gate.call_always(deadline, |backend| {
                backend.set_state(&context, &label, &key, &compromise(&kept))
            });
            return match heard {
                Ok(()) => self.end(entry, JournalEnd::Done, "the backend was told"),
                Err(error) if passing(error.kind) => self.failed_for_now(entry, &error),
                Err(error) => {
                    // Its last word. The catalogue is the stricter of the
                    // two, and it is the one the server obeys.
                    log::error!(
                        "the backend refuses to mark the key of {} as compromised, which the \
                         catalogue says it is: {error}",
                        id.0
                    );
                    let note = "THE BACKEND WAS NOT TOLD: it refuses";
                    self.end_with(entry, JournalEnd::Failed, note, Some(&told(&error)));
                }
            };
        }

        // The backend first: the catalogue follows it, one step of the
        // table of states and no other.
        let now = attributes::now();
        let (state, date) = match (ours, theirs) {
            (Some(State::PreActive), Some(State::Active)) => {
                (State::Active, Given::ActivationDate(now))
            }
            (Some(State::Active), Some(State::Deactivated)) => {
                (State::Deactivated, Given::DeactivationDate(now))
            }
            (ours, theirs) if ours == theirs => {
                // What the backend has now. A change whose answer was
                // lost may still arrive: it is looked at again, for as
                // long as the settings say, before nothing is the answer.
                return if entry.open_for >= self.owned() + self.settings.journal_look_for {
                    let note = "the backend did not change the state";
                    self.end(entry, JournalEnd::Failed, note)
                } else {
                    self.later(entry, "the backend has not changed the state yet")
                };
            }
            (ours, theirs) => {
                log::error!(
                    "the key of {} is {theirs:?} in the backend and {ours:?} in the catalogue, \
                     and no change the server asked for explains it",
                    id.0
                );
                let note = format!(
                    "THE STATES DIFFER: {theirs:?} in the backend, {ours:?} in the catalogue"
                );
                return self.end(entry, JournalEnd::Failed, &note);
            }
        };
        let change = Change {
            state,
            // shortcut: the date is when the journal settles it, and a
            // Revoke or a Deactivate loses its reason, which only the
            // request had; the journal keeps what a request asked when a
            // plugin that keeps State needs more.
            set: vec![date, Given::LastChangeDate(now)],
            tell: StateChange::Activate,
            at_once: false,
        };
        let line = own_line(request, entry, "success: finished by the journal");
        let noted = self.transact(|tx| {
            has_row(tx, entry)?;
            note_state(tx, &entry.tenant, id, entry.id, &change, &line)
        });
        if let Err(error) = noted {
            self.catalogue_failed(entry, &error);
        }
    }
}

/// What the backend is told of an object the catalogue has as
/// compromised, read from its attributes: the request that asked is gone.
fn compromise(kept: &[Given]) -> StateChange {
    let reason = kept.iter().find_map(|kept| match kept {
        Given::RevocationReason(reason) => Some(reason.clone()),
        _ => None,
    });
    let code = reason.as_ref().map(|reason| reason.code);
    let is_one = |code: &RevocationReasonCode| {
        matches!(
            code,
            RevocationReasonCode::KeyCompromise | RevocationReasonCode::CaCompromise
        )
    };
    StateChange::Revoke {
        // As the request did: `states::revocation`.
        reason: code
            .filter(|code| code.known().as_ref().is_some_and(is_one))
            .unwrap_or(RevocationReasonCode::KeyCompromise.into()),
        compromised_at: kept.iter().find_map(|kept| match kept {
            Given::CompromiseOccurrenceDate(date) => Some(*date),
            _ => None,
        }),
        message: reason.and_then(|reason| reason.message),
    }
}

/// What the catalogue says of an object whose state the backend has
/// changed: the change, the line of the audit trail and the end of the
/// row, in the transaction of the caller.
fn note_state(
    tx: &mut dyn Transaction,
    tenant: &str,
    id: &ObjectId,
    row: JournalId,
    change: &Change,
    line: &AuditLine,
) -> Result<(), StoreError> {
    // Read here, as `note_destroyed` does.
    let stored = tx.object(tenant, id)?.ok_or(StoreError::NotFound)?;
    let mut object = stored.object;
    change
        .apply(&mut object)
        .map_err(|refused| StoreError::Invalid(refused.message))?;
    tx.replace_object(tenant, stored.version, &object)?;
    tx.audit(tenant, std::slice::from_ref(line))?;
    tx.journal_close(tenant, row, JournalEnd::Done, None)
}
