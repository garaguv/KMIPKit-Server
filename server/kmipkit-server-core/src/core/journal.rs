//! The journal: an operation that changes something in the backend, step
//! by step, and what settles it when a step is cut.
//!
//! `docs/journal.md` has the steps and, for each place they can be cut,
//! what is left and who repairs it. The rule is one:
//! **a creation that was not answered "success" is undone, and a
//! destruction is finished.**
//!
//! The steps of a request:
//!
//! 1. One transaction: the row of the journal and the audit line of the
//!    intention.
//! 2. The call to the backend, through the gate.
//! 3. One transaction: what changes in the catalogue, the audit line of
//!    the result and the end of the row.
//!
//! A key that is born Active in a backend that has states of its own takes
//! two calls in step 2: the key, and its activation. The row says when the
//! second was sent, and both are undone alike.
//!
//! An *Import* that replaces an object has its new key made beside the old
//! one. The transaction of step 3 puts one in the place of the other, and
//! opens a row of its own ([`JournalKind::Replace`]) for the old key, which is
//! destroyed then.
//!
//! A change of state has its own two orders, and its own rule: the module
//! `state`.
//!
//! The request repairs at most once, with what it has in hand. Whatever is
//! still open afterwards is the task's ([`Core::settle`]), which knows
//! nothing but the row and reads everything else again.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::s2c::Refusal;
use kmipkit::spec::{Enumeration, RevocationReasonCode, State};
use kmipkit_plugin::{
    Backend, BackendError, Call as Declared, Client, Context, Created, Destroyed, ErrorKind,
    KeyClass, KeyRef, KeySpec, StateChange, Storage, Support,
};
use openssl::asn1::Asn1Time;

use super::facts::other_half;
use super::import::already_there;
use super::operations::{changed, name_taken};
use super::{
    Core, Saved, Working, attributes, backend_refusal, catalogue_refusal, material, no_tenant,
    outcome, told,
};
use crate::door::{Call, Way};
use crate::store::{
    AuditLine, JournalEnd, JournalEntry, JournalId, JournalKind, Object, ObjectId, RequestId,
    StoreError, Stored, Transaction,
};

mod attributes_kept;
mod state;

/// How many rows the task takes in one pass. The rest are taken in the
/// next: every row it takes is ended or set to be looked at later.
const PAGE: u32 = 100;

/// When the task looks at a row a request leaves to it: in its next pass.
/// A backend that fell is not used again before that pass, so the row must
/// be due by then.
const AT_ONCE: Duration = Duration::ZERO;

/// How many attempts a row has before it waits longer each time. While
/// requests wait for the journal they wait for it that many times and no
/// more: the plugin may fall because of that very row.
const PROMPT_ATTEMPTS: u32 = 3;

/// What a client is told when the wait for an object was too long.
pub(super) const NOT_FINISHED: &str = "another operation on this object is not finished";

/// How a row of [`JournalKind::Replace`] ends.
const REPLACED_GONE: &str = "the key of the object that was replaced was destroyed";

/// How one ends that is from before the schema change 14, and whose key is not
/// found by its label.
const REPLACED_NOT_FOUND: &str = "no key has the label of the one that was replaced: it was \
                                  destroyed or, if it had no label, it may be left, and \
                                  kmipkit-server compare shows it";

/// How often a request looks again at an object that another operation
/// has open.
pub(super) const BUSY_EVERY: Duration = Duration::from_millis(20);

/// What the first transaction of an operation answers
/// ([`Core::journal_begin`]): what the operation needs and the outcome of
/// its line, or why the client is refused; or that the catalogue failed.
type First<T> = Result<Result<(T, Option<String>), Refusal>, StoreError>;

/// Who asks for a change: what the audit trail and the plugin are told.
pub(super) struct Asked<'a> {
    /// Whose the object is.
    pub(super) tenant: &'a str,
    request: RequestId,
    /// The same number as the door logs it.
    correlation: &'a str,
    identity: &'a Client,
    user: Option<&'a str>,
    door: Way,
    /// The operation, as the audit trail names it.
    operation: String,
}

impl<'a> Asked<'a> {
    pub(super) fn of(call: &Call<'a>) -> Asked<'a> {
        Asked {
            tenant: call.tenant,
            request: call.request,
            correlation: call.correlation,
            identity: call.identity,
            user: call.user,
            door: call.door,
            operation: call.item.operation.to_string(),
        }
    }

    /// A line of the audit trail about `object`. With no outcome it is the
    /// line of the intention, written before the backend is called.
    pub(super) fn line(&self, object: &ObjectId, outcome: Option<String>) -> AuditLine {
        AuditLine {
            request: self.request,
            client: Some(self.identity.name.clone()),
            user: self.user.map(str::to_owned),
            door: Some(self.door.text().to_owned()),
            operation: self.operation.clone(),
            object: Some(object.clone()),
            outcome,
        }
    }

    pub(super) fn context(&self, deadline: Instant) -> Context<'_> {
        let mut context = Context::new(self.request, deadline);
        context.tenant = self.tenant;
        context.client = Some(self.identity);
        context
    }
}

/// The server itself asks, about a key of this tenant: to finish or undo what
/// was cut.
pub(super) fn own_context(tenant: &str, request: RequestId, deadline: Instant) -> Context<'_> {
    let mut context = Context::new(request, deadline);
    context.tenant = tenant;
    context
}

/// The state of an object once its key is destroyed (KMIP 2.1, section
/// 4.57: a compromised object stays known as compromised).
fn destroyed(state: Option<State>) -> State {
    match state {
        Some(State::Compromised | State::DestroyedCompromised) => State::DestroyedCompromised,
        _ => State::Destroyed,
    }
}

/// What is asked of [`Core::journal_create`], beside the call that makes the
/// key.
pub(super) struct Making<'a> {
    /// The object that has the key.
    pub id: &'a ObjectId,
    /// The label of the key in the backend, when it is not `id`: of an
    /// *Import*, whose identifier is the client's and may be that of an object
    /// that is there, which the new one then replaces.
    pub label: Option<&'a ObjectId>,
    /// [`JournalKind::Create`], or [`JournalKind::Import`] for a key that comes
    /// from outside.
    pub kind: JournalKind,
    /// The key that is asked for, if nothing more is asked of it: when the backend
    /// has none like it, the client is told what of it is.
    pub spec: Option<&'a KeySpec>,
    /// What a backend that keeps the state of its keys is told of the key once
    /// it has made it, in order. The client gets a key in that state, or none.
    pub told: &'a [StateChange],
}

impl Making<'_> {
    fn label(&self) -> &ObjectId {
        self.label.unwrap_or(self.id)
    }
}

/// The key of an object that another replaced, to be destroyed: its row of the
/// journal, its label and its reference.
pub(super) type Replaced = (JournalId, ObjectId, KeyRef);

/// Destroys a key no object is to have.
fn discard(
    backend: &dyn Backend,
    keeps: bool,
    context: &Context<'_>,
    id: &ObjectId,
    key: &KeyRef,
) -> Result<Destroyed, BackendError> {
    cease(backend, keeps, context, id, key)?;
    backend.destroy_key(context, id, key)
}

/// Lets a key be destroyed. A backend that `keeps` the state of its keys is
/// asked for it first, whatever this server believes: it does not destroy a key
/// that is Active, so such a key is revoked before.
pub(super) fn cease(
    backend: &dyn Backend,
    keeps: bool,
    context: &Context<'_>,
    id: &ObjectId,
    key: &KeyRef,
) -> Result<(), BackendError> {
    if keeps {
        let active = match backend.describe_key(context, id, key) {
            Ok(facts) => facts.kept.contains(&Given::State(State::Active.into())),
            // It is gone, and to destroy it again is not an error.
            Err(error) if error.kind == ErrorKind::KeyNotFound => false,
            Err(error) => return Err(error),
        };
        if active {
            let change = StateChange::Revoke {
                reason: RevocationReasonCode::CessationOfOperation.into(),
                compromised_at: None,
                message: None,
            };
            backend.set_state(context, id, key, &change)?;
        }
    }
    Ok(())
}

/// Whether an error of the backend may be another one later. The others
/// are its last word: it did nothing, and says why.
pub(super) fn passing(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Unavailable | ErrorKind::OutcomeUnknown | ErrorKind::NoSpace
    )
}

impl Core {
    /// How long a row belongs to the request that opened it: the call to
    /// the backend, and one more to repair. After that the task takes it.
    pub(super) fn owned(&self) -> Duration {
        self.settings.call_timeout * 2
    }

    /// When a call to the backend that starts now must have ended.
    pub(super) fn deadline(&self) -> Instant {
        Instant::now() + self.settings.call_timeout
    }

    // --- A request that creates ------------------------------------------------

    /// Creates a key in the backend and its object in the catalogue, or
    /// leaves neither. Of a key pair it is two objects, and the same holds:
    /// one key in the backend, the private one, and both objects or none.
    ///
    /// `make` is the call to the backend, and `objects` what the catalogue
    /// keeps of what it made; or why it can keep nothing of it, and then the
    /// key is undone.
    ///
    /// `beside` writes what else changes with the new objects, before they
    /// are written and in their transaction: the key that a *Re-key*
    /// replaces. [`StoreError::Busy`] of it is an object that another
    /// operation has, and is waited for; [`StoreError::NotFound`], one that
    /// is no longer what the new key was made from, and the key is undone.
    pub(super) fn journal_create(
        &self,
        asked: &Asked<'_>,
        making: &Making<'_>,
        make: impl FnOnce(&dyn Backend, &Context<'_>) -> Result<Created, BackendError>,
        objects: impl FnOnce(&Created) -> Result<Vec<Object>, &'static str>,
        beside: impl Fn(&mut dyn Transaction) -> Result<(), StoreError>,
    ) -> Result<(), Refusal> {
        let mut make = Some(make);
        self.journal_create_all(
            asked,
            std::slice::from_ref(making),
            |_, backend, context| match make.take() {
                Some(make) => make(backend, context),
                None => Err(BackendError::new(
                    ErrorKind::Internal,
                    "it was made already",
                )),
            },
            |created| objects(&created[0]),
            beside,
        )
    }

    /// The same, of several keys, which are all kept or none is: a row of the journal for each, that are
    /// opened together and end together with the objects. `make` is told which one, and they are
    /// made one after the other within the time of one call.
    pub(super) fn journal_create_all(
        &self,
        asked: &Asked<'_>,
        all: &[Making<'_>],
        mut make: impl FnMut(usize, &dyn Backend, &Context<'_>) -> Result<Created, BackendError>,
        objects: impl FnOnce(&[Created]) -> Result<Vec<Object>, &'static str>,
        beside: impl Fn(&mut dyn Transaction) -> Result<(), StoreError>,
    ) -> Result<(), Refusal> {
        let deadline = self.deadline();
        let (id, label) = (all[0].id, all[0].label());

        // 1. The intention. If it is not saved the backend is not called.
        let open = |tx: &mut dyn Transaction| {
            let open = |making: &Making<'_>| {
                let (id, label, kind) = (making.id, making.label, making.kind);
                tx.journal_open(asked.tenant, id, label, kind, self.owned())
            };
            all.iter().map(open).collect::<Result<Vec<_>, _>>()
        };
        let (_working, opened) = loop {
            // Of a new object it is this thread's at once. That of an Import
            // may be there, with an operation at it.
            let working = all.iter().map(|one| self.work_on(asked.tenant, one.id));
            let working: Option<Vec<_>> = working.collect();
            let opened = match working {
                None => Saved::No(StoreError::Busy),
                Some(_) => self.save(
                    |tx| {
                        let rows = open(tx)?;
                        let lines: Vec<_> =
                            all.iter().map(|one| asked.line(one.id, None)).collect();
                        tx.audit(asked.tenant, &lines)?;
                        Ok(rows)
                    },
                    |tx, _| open(tx).map(drop),
                    |tx, rows| Ok(open_row(tx, asked.tenant, id)? == rows.first().copied()),
                ),
            };
            match opened {
                Saved::No(StoreError::Busy) if Instant::now() < deadline => {
                    drop(working);
                    std::thread::sleep(BUSY_EVERY);
                }
                opened => break (working, opened),
            }
        };
        let rows = match opened {
            Saved::Yes(rows) => rows,
            Saved::No(error @ (StoreError::Busy | StoreError::NoTenant)) => {
                let refused = match error {
                    StoreError::NoTenant => no_tenant(),
                    _ => catalogue_refusal(NOT_FINISHED),
                };
                self.audit_line(asked.tenant, &asked.line(id, Some(outcome(Some(&refused)))))?;
                return Err(refused);
            }
            Saved::No(error) | Saved::Unknown(error) => {
                // If the row was saved after all, nothing is in the
                // backend: the task finds none, and ends it.
                log::error!("request {}: the journal: {error}", asked.correlation);
                let why = "the catalogue is not available: nothing was created";
                return Err(catalogue_refusal(why));
            }
        };

        // 2. The backend. From here: the wait for the object may have taken as
        // long.
        let deadline = self.deadline();
        let context = asked.context(deadline);
        let mut created: Vec<Created> = Vec::new();
        // How many times this request has written each row since it opened it.
        let mut written = Vec::new();
        for (at, making) in all.iter().enumerate() {
            let made = self
                .gate
                .call(deadline, |backend| make(at, backend, &context));
            let refused = match made {
                Err(error) => {
                    let refused = self.backend_failed(asked, making.id, rows[at], &error, true);
                    let why = self.not_of_that_length(making, &error);
                    let message = why.unwrap_or(refused.message);
                    Refusal::new(refused.reason, message)
                }
                Ok(one) => {
                    let tells = !making.told.is_empty() && self.keeps_state();
                    let told = match tells {
                        true => self.tell_new(asked, &context, making, rows[at], &one.key),
                        false => Ok(()),
                    };
                    match told {
                        Ok(()) => {
                            created.push(one);
                            written.push(u32::from(tells));
                            continue;
                        }
                        Err(refused) => refused,
                    }
                }
            };
            // Those before it are undone, and those after it never were.
            let why = "another key of the same request was not made";
            for (at, made) in created.iter().enumerate() {
                self.undo_now(asked, &all[at], (rows[at], written[at]), &made.key, why);
            }
            for (making, row) in all.iter().zip(&rows).skip(at + 1) {
                self.never_made(asked, making.id, *row, why);
            }
            return Err(refused);
        }
        let undo_all = |why: &str| {
            for (at, made) in created.iter().enumerate() {
                self.undo_now(asked, &all[at], (rows[at], written[at]), &made.key, why);
            }
        };

        // 3. The objects, the result and the end of the rows, together.
        let objects = match objects(&created) {
            Ok(objects) => objects,
            Err(why) => {
                log::error!("request {}: the backend: {why}", asked.correlation);
                undo_all(why);
                return Err(catalogue_refusal("the backend made what is not kept"));
            }
        };
        let lines: Vec<_> = objects
            .iter()
            .map(|object| asked.line(&object.id, Some(outcome(None))))
            .collect();
        let close = |tx: &mut dyn Transaction| {
            let mut rows = rows.iter();
            rows.try_for_each(|row| tx.journal_close(asked.tenant, *row, JournalEnd::Done, None))
        };
        let saved = loop {
            let saved = self.save(
                |tx| {
                    for (at, making) in all.iter().enumerate() {
                        still_ours(tx, (asked.tenant, making.id), rows[at], written[at])?;
                    }
                    beside(tx)?;
                    if let (Some(_), [object]) = (all[0].label, &objects[..]) {
                        // First: the key it replaces has a row of its own.
                        close(tx)?;
                        return self.put(tx, asked, object);
                    }
                    for object in &objects {
                        tx.insert_object(asked.tenant, object)?;
                    }
                    tx.audit(asked.tenant, &lines)?;
                    close(tx)?;
                    Ok(None)
                },
                |tx, _| {
                    let mut rows = rows.iter();
                    rows.try_for_each(|row| self.hold(tx, asked.tenant, *row))
                },
                |tx, _| {
                    let stored = tx.object(asked.tenant, id)?;
                    Ok(stored.is_some_and(|stored| stored.object.label() == label))
                },
            );
            match saved {
                Saved::No(StoreError::Busy) if Instant::now() < deadline => {
                    std::thread::sleep(BUSY_EVERY);
                }
                saved => break saved,
            }
        };
        match saved {
            Saved::Yes(None) => Ok(()),
            Saved::Yes(Some(replaced)) => {
                self.destroy_replaced(asked, id, &replaced);
                Ok(())
            }
            Saved::No(StoreError::Conflict) => Err(taken(asked, id)),
            Saved::No(error) => {
                log::error!(
                    "request {}: the object was not saved: {error}",
                    asked.correlation
                );
                // The backend has a key the catalogue does not know. It
                // is destroyed now, while its reference is in hand.
                undo_all(&format!("the catalogue did not save the object: {error}"));
                Err(match error {
                    // Another object took a name of this one since the
                    // request looked (`store`, rule 7).
                    StoreError::NameTaken => name_taken(),
                    StoreError::OtherHalf => other_half(false),
                    StoreError::OtherUse => super::derive::other_use(),
                    StoreError::AlreadyExists => already_there(),
                    StoreError::NotFound => changed(),
                    StoreError::NoTenant => no_tenant(),
                    StoreError::Busy => catalogue_refusal(NOT_FINISHED),
                    _ => catalogue_refusal("the catalogue failed: the key was not kept"),
                })
            }
            Saved::Unknown(error) => {
                // The object may be in the catalogue, whole: its key is
                // not touched. If it is not, the row is open, and the task
                // undoes the creation when the catalogue is back.
                log::error!(
                    "request {}: nobody knows whether the object {} was saved: {error}",
                    asked.correlation,
                    id.0
                );
                Err(catalogue_refusal(
                    "the catalogue failed while it saved the object",
                ))
            }
        }
    }

    /// Ends the row of a key that the backend was never asked for. If it cannot, the task finds no key, and
    /// ends it.
    fn never_made(&self, asked: &Asked<'_>, id: &ObjectId, row: JournalId, why: &str) {
        let line = asked.line(id, Some(format!("failed: {why}")));
        let ended = self.change(|tx| {
            still_ours(tx, (asked.tenant, id), row, 0)?;
            tx.journal_close(asked.tenant, row, JournalEnd::Failed, Some(why))?;
            tx.audit(asked.tenant, std::slice::from_ref(&line))
        });
        if let Err(error) = ended {
            log::warn!(
                "request {}: the row of {} stays open: {error}",
                asked.correlation,
                id.0
            );
        }
    }

    /// Writes an object that was imported, with its line of the audit trail:
    /// a new one, or in the place of the one that has its identifier, whose
    /// owner stays. The key that one had gets a row of the journal, open
    /// already, to be destroyed ([`destroy_replaced`](Core::destroy_replaced)).
    pub(super) fn put(
        &self,
        tx: &mut dyn Transaction,
        asked: &Asked<'_>,
        object: &Object,
    ) -> Result<Option<Replaced>, StoreError> {
        let id = &object.id;
        let Some(stored) = tx.object(asked.tenant, id)? else {
            tx.insert_object(asked.tenant, object)?;
            tx.audit(asked.tenant, &[asked.line(id, Some(outcome(None)))])?;
            return Ok(None);
        };
        let old = stored.object;
        let label = old.label().clone();
        let mut object = object.clone();
        object.owner = old.owner;
        tx.replace_object(asked.tenant, stored.version, &object)?;
        // Another key: it begins from what the client says of its uses.
        let counted = tx.counted(asked.tenant, id)?;
        let back = counted
            .iter()
            .map(|(name, uses)| (id.clone(), name.as_str(), -uses));
        let back: Vec<_> = back.collect();
        if !back.is_empty() {
            tx.count(asked.tenant, &back)?;
        }
        let said = "success: it replaced the object that had the identifier";
        tx.audit(asked.tenant, &[asked.line(id, Some(said.to_owned()))])?;
        let Some(key) = old.key else {
            return Ok(None);
        };
        let kind = JournalKind::Replace;
        let row = tx.journal_open(asked.tenant, id, Some(&label), kind, self.owned())?;
        // One with no label is found by nothing else. A reference that is the key
        // itself is not kept: it is gone when nobody has it.
        if self.gate.capabilities().storage == Storage::Resident {
            tx.journal_key(asked.tenant, row, &key)?;
        }
        Ok(Some((row, label, key)))
    }

    /// Destroys the key of an object that was replaced, and ends its row. The
    /// client is answered "success" whatever the backend says: the new object
    /// is there. A row that stays open is the task's.
    pub(super) fn destroy_replaced(
        &self,
        asked: &Asked<'_>,
        id: &ObjectId,
        (row, label, key): &Replaced,
    ) {
        let deadline = self.deadline();
        let context = own_context(asked.tenant, asked.request, deadline);
        let keeps = self.keeps_state();
        let gone = self.gate.call(deadline, |backend| {
            discard(backend, keeps, &context, label, key)
        });
        let noted = match gone {
            Ok(gone) => self.change(|tx| {
                tx.journal_close(asked.tenant, *row, JournalEnd::Done, None)?;
                let said = format!("success: {REPLACED_GONE}{}", when_erased(gone));
                tx.audit(asked.tenant, &[asked.line(id, Some(said))])
            }),
            Err(error) => {
                log::warn!(
                    "request {}: the key that {} had before is still in the backend, and the \
                     journal destroys it: {error}",
                    asked.correlation,
                    id.0
                );
                self.transact(|tx| tx.journal_retry(asked.tenant, *row, &told(&error), AT_ONCE))
            }
        };
        if let Err(error) = noted {
            log::warn!(
                "request {}: the row of {} stays open: {error}",
                asked.correlation,
                id.0
            );
        }
    }

    /// The other calls of a creation: tell the backend the state of the key it
    /// has just made. If the key does not get there, it is undone.
    fn tell_new(
        &self,
        asked: &Asked<'_>,
        context: &Context<'_>,
        making: &Making<'_>,
        row: JournalId,
        key: &KeyRef,
    ) -> Result<(), Refusal> {
        let id = making.id;
        // Said before it is sent, for whoever reads a row that is left.
        let sent = match making.told {
            [StateChange::Activate] => "the key was made, and its activation sent",
            _ => "the key was made, and its state sent",
        };
        let noted = self.change(|tx| {
            still_ours(tx, (asked.tenant, id), row, 0)?;
            tx.journal_retry(asked.tenant, row, sent, self.owned())
        });
        match noted {
            Ok(()) => {}
            Err(StoreError::Conflict) => return Err(taken(asked, id)),
            Err(error) => {
                log::error!("request {}: the journal: {error}", asked.correlation);
                let why = format!("the catalogue did not save the step: {error}");
                self.undo_now(asked, making, (row, 0), key, &why);
                let why = "the catalogue failed: the key was not kept";
                return Err(catalogue_refusal(why));
            }
        }
        let heard = self.gate.call(context.deadline, |backend| {
            let mut told = making.told.iter();
            told.try_for_each(|change| backend.set_state(context, making.label(), key, change))
        });
        match heard {
            Ok(()) => Ok(()),
            // It may still arrive: the task asks what the key is by then.
            Err(error) if error.kind == ErrorKind::OutcomeUnknown => {
                Err(self.backend_failed(asked, id, row, &error, true))
            }
            Err(error) => {
                log::warn!("request {}: the backend: {error}", asked.correlation);
                let why = format!("the backend did not activate the key: {}", told(&error));
                self.undo_now(asked, making, (row, 1), key, &why);
                Err(backend_refusal(&error, true))
            }
        }
    }

    /// Destroys a key the backend has just made and no object is to have,
    /// and ends the row. If either fails the row stays open, due
    /// soon, and the task goes on from there.
    fn undo_now(
        &self,
        asked: &Asked<'_>,
        making: &Making<'_>,
        (row, written): (JournalId, u32),
        key: &KeyRef,
        why: &str,
    ) {
        let id = making.id;
        let deadline = self.deadline();
        let context = own_context(asked.tenant, asked.request, deadline);
        let keeps = self.keeps_state();
        let undone = self.gate.call(deadline, |backend| {
            discard(backend, keeps, &context, making.label(), key)
        });
        let noted = match undone {
            Ok(gone) => {
                let said = format!("failed: undone{}", when_erased(gone));
                let line = asked.line(id, Some(said));
                self.change(|tx| {
                    still_ours(tx, (asked.tenant, id), row, written)?;
                    tx.journal_close(asked.tenant, row, JournalEnd::Undone, Some(why))?;
                    tx.audit(asked.tenant, std::slice::from_ref(&line))
                })
            }
            Err(error) => {
                log::error!(
                    "request {}: the key of {} is still in the backend: {error}",
                    asked.correlation,
                    id.0
                );
                self.transact(|tx| tx.journal_retry(asked.tenant, row, &told(&error), AT_ONCE))
            }
        };
        if let Err(error) = noted {
            log::warn!(
                "request {}: the row of {} stays open: {error}",
                asked.correlation,
                id.0
            );
        }
    }

    /// Why a backend that has keys of this algorithm has not this one: its length.
    /// What it declares may name no length, though it does not take them all.
    /// A private key that is imported may be another thing that the backend has not.
    fn not_of_that_length(&self, making: &Making<'_>, error: &BackendError) -> Option<String> {
        let spec = making.spec.filter(|spec| {
            let is_made = making.kind == JournalKind::Create;
            spec.curve.is_none() && (is_made || spec.class == KeyClass::Symmetric)
        })?;
        let has = |support: &Support| {
            let call = match (making.kind, spec.class) {
                (JournalKind::Import, _) => Declared::ImportKey,
                (_, KeyClass::Private) => Declared::CreateKeyPair,
                _ => Declared::CreateKey,
            };
            support.call == call
                && support.class == Some(spec.class)
                && support.algorithm.is_some()
                && support.algorithm == spec.algorithm
        };
        let supports = &self.gate.capabilities().supports;
        let is_it = error.kind == ErrorKind::UnsupportedParameters && supports.iter().any(has);
        let algorithm = spec.algorithm.and_then(|algorithm| algorithm.known());
        algorithm.filter(|_| is_it).map(|algorithm| {
            format!(
                "the backend has keys of {}, and takes none of {} bits",
                algorithm.wire_name(),
                spec.length_bits
            )
        })
    }

    /// The backend said no, or nobody knows what it did. A clear no ends
    /// the row: nothing changed. Anything else leaves it open, due soon,
    /// for the task. The answer is what the client is told.
    fn backend_failed(
        &self,
        asked: &Asked<'_>,
        id: &ObjectId,
        row: JournalId,
        error: &BackendError,
        creating: bool,
    ) -> Refusal {
        log::warn!("request {}: the backend: {error}", asked.correlation);
        self.heard(asked.tenant, id, error);
        let refusal = backend_refusal(error, creating);
        // A key that already has the label of an identifier made a moment
        // ago can only be of this very call: not a clear no.
        let clear = !matches!(
            error.kind,
            ErrorKind::OutcomeUnknown | ErrorKind::AlreadyExists
        );
        let line = match clear {
            true => asked.line(id, Some(outcome(Some(&refusal)))),
            false => asked.line(id, Some("unknown: left to the journal".to_owned())),
        };
        let noted = self.transact(|tx| {
            match clear {
                // A task that took the row may have been told otherwise: it
                // is the one that ends it.
                true => {
                    still_ours(tx, (asked.tenant, id), row, 0)?;
                    tx.journal_close(asked.tenant, row, JournalEnd::Failed, Some(&told(error)))?;
                }
                false => tx.journal_retry(asked.tenant, row, &told(error), AT_ONCE)?,
            }
            tx.audit(asked.tenant, std::slice::from_ref(&line))
        });
        if let Err(error) = noted {
            // The row is open and will be due: the task settles it. What
            // the backend said has no line, and is not what the row will
            // end as: of a destruction, the task finishes it.
            log::warn!(
                "request {}: the row of {} stays open: {error}",
                asked.correlation,
                id.0
            );
            return catalogue_refusal(
                "the catalogue failed after the backend answered: the server settles it",
            );
        }
        refusal
    }

    // --- A request that destroys -----------------------------------------------

    /// Destroys the key of an object in the backend, and says so in the
    /// catalogue: its state, and no reference. Or, if `erase`, removes
    /// the object from the catalogue (*Obliterate*).
    ///
    /// A row that is left open is a destruction for the task, whichever
    /// was asked: it leaves the object destroyed, and an *Obliterate* is
    /// asked again.
    ///
    /// `allowed` looks at what the catalogue has under `id`, which may be
    /// nothing, and says whether it may be done, or why the client is
    /// refused. It is asked inside the transaction that opens the row, so
    /// that what it saw is what is destroyed. While another operation has
    /// the object, the request waits, until its deadline.
    pub(super) fn journal_destroy(
        &self,
        asked: &Asked<'_>,
        id: &ObjectId,
        allowed: impl Fn(Option<&Stored>) -> Result<(), Refusal>,
        erase: bool,
    ) -> Result<(), Refusal> {
        // 1. The intention, or the line of a refusal.
        let first = |_: &mut dyn Transaction, stored: Option<Stored>| {
            Ok(allowed(stored.as_ref()).and_then(|()| {
                let key = stored.as_ref().and_then(|stored| stored.object.keyed());
                Ok((key.ok_or_else(changed)?, None))
            }))
        };
        let (_working, row, (label, key)) =
            self.journal_begin(asked, id, JournalKind::Destroy, first)?;
        // From here: the wait for the object may have taken as long.
        let deadline = self.deadline();

        // 2. The backend. Destroyed now or later, the key is gone for the
        // contract once the call succeeds.
        let context = asked.context(deadline);
        let gone = self.gate.call(deadline, |backend| {
            backend.destroy_key(&context, &label, &key)
        });
        let gone = match gone {
            Ok(gone) => gone,
            Err(error) => return Err(self.backend_failed(asked, id, row, &error, false)),
        };

        // 3. The catalogue says so, with the result and the end of the row.
        let line = asked.line(id, Some(outcome(None) + &when_erased(gone)));
        let saved = self.save(
            |tx| note_destroyed(tx, asked.tenant, id, row, &line, erase),
            |tx, ()| self.hold(tx, asked.tenant, row),
            |tx, ()| {
                let stored = tx.object(asked.tenant, id)?;
                Ok(stored.is_none_or(|stored| !erase && stored.object.key.is_none()))
            },
        );
        match saved {
            Saved::Yes(()) => Ok(()),
            Saved::No(error) | Saved::Unknown(error) => {
                // The backend has no key and the catalogue says it has.
                // The row is open: the task repeats the destruction, which
                // is not an error, and the catalogue ends up saying so.
                log::error!(
                    "request {}: the destruction of {} was not saved: {error}",
                    asked.correlation,
                    id.0
                );
                let why = format!("the catalogue did not save the destruction: {error}");
                let _ = self.transact(|tx| tx.journal_retry(asked.tenant, row, &why, AT_ONCE));
                Err(catalogue_refusal(
                    "the catalogue failed after the key was destroyed: the server finishes it",
                ))
            }
        }
    }

    /// The first step of an operation on an object that exists: its row,
    /// once no other operation has the object.
    ///
    /// `first` is given what the catalogue has under `id`, which may be
    /// nothing, inside the transaction that opens the row, so that what it
    /// saw is what the operation works on. It answers what the operation
    /// needs, and the outcome of the line that is written with the row:
    /// none for an intention, the line before the backend is called. Or
    /// why the client is refused, which is written instead of the row.
    /// What it writes itself is saved with the row, or not at all.
    ///
    /// While another operation has the object, in this process or in the
    /// catalogue, the request waits and looks again, with what that
    /// operation leaves, until its deadline.
    fn journal_begin<T>(
        &self,
        asked: &Asked<'_>,
        id: &ObjectId,
        kind: JournalKind,
        first: impl Fn(&mut dyn Transaction, Option<Stored>) -> First<T>,
    ) -> Result<(Working<'_>, JournalId, T), Refusal> {
        let deadline = self.deadline();
        loop {
            // The object is this thread's while it asks, and no longer:
            // the task that settles what the request waits for needs it.
            if let Some(working) = self.work_on(asked.tenant, id) {
                match self.open(asked, id, kind, &first) {
                    Saved::Yes(Ok((row, begun))) => return Ok((working, row, begun)),
                    Saved::Yes(Err(refusal)) => return Err(refusal),
                    Saved::No(StoreError::Busy) => {}
                    Saved::No(error) | Saved::Unknown(error) => {
                        // If the row was saved after all, the task settles
                        // it: it finishes a destruction, and reads a change
                        // of state from the backend or tells it of a
                        // compromise.
                        log::error!("request {}: the journal: {error}", asked.correlation);
                        return Err(catalogue_refusal("the catalogue is not available"));
                    }
                }
            }
            if Instant::now() >= deadline {
                let refused = catalogue_refusal(NOT_FINISHED);
                // A refusal has its line, or is the failure to write it.
                self.audit_line(asked.tenant, &asked.line(id, Some(outcome(Some(&refused)))))?;
                return Err(refused);
            }
            std::thread::sleep(BUSY_EVERY);
        }
    }

    /// A write on a row of the journal, for [`save`](Core::save) to wait
    /// with: never saved.
    fn hold(
        &self,
        tx: &mut dyn Transaction,
        tenant: &str,
        row: JournalId,
    ) -> Result<(), StoreError> {
        tx.journal_retry(tenant, row, "waiting", self.owned())
    }

    /// The transaction of [`journal_begin`](Core::journal_begin): what
    /// `first` says of the object, and then the row and its line, or the
    /// line of the refusal.
    fn open<T>(
        &self,
        asked: &Asked<'_>,
        id: &ObjectId,
        kind: JournalKind,
        first: &impl Fn(&mut dyn Transaction, Option<Stored>) -> First<T>,
    ) -> Saved<Result<(JournalId, T), Refusal>> {
        self.save(
            |tx| {
                let stored = tx.object(asked.tenant, id)?;
                Ok(match first(tx, stored)? {
                    Ok((begun, said)) => {
                        let row = tx.journal_open(asked.tenant, id, None, kind, self.owned())?;
                        tx.audit(asked.tenant, &[asked.line(id, said)])?;
                        Ok((row, begun))
                    }
                    Err(refusal) => {
                        tx.audit(
                            asked.tenant,
                            &[asked.line(id, Some(outcome(Some(&refusal))))],
                        )?;
                        Err(refusal)
                    }
                })
            },
            |tx, opened| match opened {
                Ok(_) => tx
                    .journal_open(asked.tenant, id, None, kind, self.owned())
                    .map(drop),
                Err(_) => Ok(()),
            },
            // A refusal whose line may not be there is not answered: what
            // cannot be audited is refused, as a failure of the catalogue.
            |tx, opened| match opened {
                Ok((row, _)) => Ok(open_row(tx, asked.tenant, id)? == Some(*row)),
                Err(_) => Ok(false),
            },
        )
    }

    // --- The task ----------------------------------------------------------------

    /// Settles the rows of the journal that are due: the operations no
    /// request answers for any more. Each is ended, or noted to be looked
    /// at again later. Says whether it got to the end of them: not if the
    /// journal cannot be read, if there are more than it takes at once, if
    /// one of them is still due, or if the backend falls meanwhile.
    pub fn settle(&self) -> bool {
        self.settle_until(&AtomicBool::new(false))
    }

    /// The same, but once `stop` is set it begins no other row: a call to
    /// the backend may take as long as a server that stops has.
    pub(super) fn settle_until(&self, stop: &AtomicBool) -> bool {
        // The rows of a copy are of another time: they are never settled.
        match self.look_whether_restored() {
            Ok(false) => {}
            Ok(true) => return true,
            Err(error) => {
                log::warn!("nobody knows whether the catalogue was restored: {error}");
                return false;
            }
        }
        let read = || {
            let due = self.transact(|tx| tx.journal_due_all_tenants(PAGE));
            due.inspect_err(|error| log::warn!("the journal cannot be read: {error}"))
        };
        let Ok(due) = read() else {
            return false;
        };
        for entry in &due {
            if self.gate.is_down() || stop.load(Ordering::SeqCst) {
                return false;
            }
            let Some(_working) = self.work_on(&entry.tenant, &entry.object) else {
                // Its request outlived the time the row was its own.
                self.soon(entry, "a request of this server is still at it");
                continue;
            };
            log::info!(
                "the journal settles the {:?} of {}, open for {} s",
                entry.kind,
                entry.object.0,
                entry.open_for.as_secs()
            );
            let Some(mut entry) = self.take_row(entry) else {
                continue;
            };
            match entry.kind {
                JournalKind::Create | JournalKind::Import | JournalKind::Replace => {
                    self.settle_unowned(&mut entry);
                }
                JournalKind::Destroy => self.settle_destruction(&entry),
                JournalKind::State => self.settle_state(&entry),
                JournalKind::Attributes => self.settle_attributes(&entry),
            }
        }
        // Looked for again, and not whether any is due: a request may leave
        // a new one at any time, and requests would wait for it for ever.
        let still_due = |left: Vec<JournalEntry>| {
            left.iter()
                .any(|entry| due.iter().any(|before| before.id == entry.id))
        };
        let whole = |page: &Vec<JournalEntry>| page.len() < PAGE as usize;
        !self.gate.is_down()
            && whole(&due)
            && (due.is_empty() || read().is_ok_and(|left| whole(&left) && !still_due(left)))
    }

    /// Takes a row for as long as [`owned`](Core::owned) says, which is longer
    /// than the backend may take: the tasks of the other nodes leave it alone
    /// until then, and this one writes in it only while it has it
    /// ([`has_row`]). `None` if another was first, or its request ended it.
    ///
    /// The row of an operation the backend is about to be told again is
    /// written too: from then on the request that opened it, if it is still
    /// alive in another node, cannot end it as something that was not done
    /// ([`still_ours`]). That of a creation is written by
    /// [`undo`](Core::undo).
    fn take_row(&self, entry: &JournalEntry) -> Option<JournalEntry> {
        let undone = matches!(
            entry.kind,
            JournalKind::Create | JournalKind::Import | JournalKind::Replace
        );
        let taken = self.transact(|tx| {
            if !tx.journal_take(&entry.tenant, entry.id, self.owned())? {
                return Ok(None);
            }
            if !undone && entry.attempts == 0 {
                tx.journal_retry(&entry.tenant, entry.id, "settling", self.owned())?;
            }
            now_due_at(tx, entry).map(Some)
        });
        match taken {
            Ok(due_at) => due_at.map(|due_at| JournalEntry {
                due_at,
                ..entry.clone()
            }),
            Err(error) => {
                self.catalogue_failed(entry, &error);
                None
            }
        }
    }

    /// The keys with the label of the row are of no object, and are destroyed:
    /// a creation that was not answered "success" is undone, and what an
    /// *Import* replaced is finished.
    fn settle_unowned(&self, entry: &mut JournalEntry) {
        let (id, label) = (&entry.object.clone(), &entry.label().clone());
        let replaced = entry.kind == JournalKind::Replace;
        // The object and the end of its row are saved together, so an open
        // row has no object with that key. Looked at all the same: a key the
        // catalogue knows is never destroyed here.
        match self.transact(|tx| tx.object(&entry.tenant, id)) {
            Err(error) => return self.catalogue_failed(entry, &error),
            Ok(Some(stored)) if stored.object.label() == label => {
                let note = "the object is in the catalogue";
                return self.end(entry, JournalEnd::Done, note);
            }
            Ok(_) => {}
        }
        let capabilities = self.gate.capabilities();
        if capabilities.storage == Storage::InReference && replaced {
            let note = "the key went with its reference";
            return self.end(entry, JournalEnd::Done, note);
        }
        if capabilities.storage == Storage::InReference {
            // The key was in its reference, which was never saved.
            let note = "the backend keeps nothing outside the catalogue: nothing to undo";
            return self.end(entry, JournalEnd::Failed, note);
        }
        let finds = capabilities.labels && capabilities.declares(Declared::FindKey);
        if entry.key.is_none() && !finds {
            log::error!(
                "a key of the object {}, which was not created or was replaced, may be left in \
                 the backend: it has no labels, and nothing can find it",
                id.0
            );
            let note = "ORPHAN POSSIBLE: the backend has no labels, so a key this operation left \
                        cannot be found";
            return self.end(entry, JournalEnd::Failed, note);
        }

        let (request, deadline) = (own_request(), self.deadline());
        let tenant = entry.tenant.clone();
        let context = own_context(&tenant, request, deadline);
        let found = match &entry.key {
            Some(key) => Ok(vec![key.clone()]),
            None => self
                .gate
                .call_always(deadline, |backend| backend.find_key(&context, label))
                .map(|found| found.into_iter().map(|found| found.key).collect()),
        };
        let found: Vec<KeyRef> = match found {
            Ok(found) => found,
            Err(error) => return self.failed_for_now(entry, &error),
        };
        if found.is_empty() && replaced {
            // It has no reference: it is from before the schema change 14.
            return self.end(entry, JournalEnd::Done, REPLACED_NOT_FOUND);
        }
        if found.is_empty() {
            // Empty is what the backend has now. A creation whose answer
            // was lost may still arrive: it is looked for again, for as
            // long as the settings say, before nothing is the answer.
            return if entry.open_for >= self.owned() + self.settings.journal_look_for {
                let note = "no key with its label appeared in the backend";
                self.end(entry, JournalEnd::Failed, note)
            } else {
                self.later(entry, "no key with its label in the backend yet")
            };
        }
        match self.undo(entry, &found, &context) {
            Ok(Ok(())) => {
                log::info!("the journal: {}: a key of no object was destroyed", id.0);
            }
            Ok(Err(error)) if passing(error.kind) => self.failed_for_now(entry, &error),
            // Its state moved since it was asked: it is asked again.
            Ok(Err(error)) if self.keeps_state() && error.kind == ErrorKind::WrongState => {
                self.failed_for_now(entry, &error);
            }
            Ok(Err(error)) => {
                log::error!(
                    "a key of the object {}, which was not created or was replaced, is left in \
                     the backend, which refuses to destroy it: {error}",
                    id.0
                );
                let note = "ORPHAN: the backend refuses to destroy it";
                self.end_with(entry, JournalEnd::Failed, note, Some(&told(&error)));
            }
            // Another node of the server, or the request itself, got there
            // first: it is theirs.
            Err(StoreError::Conflict) => {}
            Err(error) => self.catalogue_failed(entry, &error),
        }
    }

    /// Destroys the keys of [`settle_unowned`](Core::settle_unowned), and ends
    /// the row.
    ///
    /// The row is written first, and that is saved before the backend is
    /// called. From then on the request that opened it, if it is still
    /// alive in another node and its backend answers at last, cannot save
    /// its object ([`still_ours`]), even if this node falls half way. So no
    /// key is destroyed here that the catalogue comes to know. Inside one
    /// process `working` says the same sooner.
    fn undo(
        &self,
        entry: &mut JournalEntry,
        found: &[KeyRef],
        context: &Context<'_>,
    ) -> Result<Result<(), BackendError>, StoreError> {
        entry.due_at = self.transact(|tx| {
            has_row(tx, entry)?;
            tx.journal_retry(&entry.tenant, entry.id, "undoing", self.owned())?;
            match tx.object(&entry.tenant, &entry.object)? {
                Some(stored) if stored.object.label() == entry.label() => Err(StoreError::Conflict),
                _ => now_due_at(tx, entry),
            }
        })?;
        let (tenant, label) = (entry.tenant.as_str(), entry.label());
        // Every key with the label: a backend does not keep it unique.
        let keeps = self.keeps_state();
        let mut erased = String::new();
        for key in found {
            let gone = self.gate.call_always(context.deadline, |backend| {
                discard(backend, keeps, context, label, key)
            });
            match gone.map(when_erased) {
                Ok(when) if when.is_empty() => {}
                Ok(when) => erased = when,
                Err(error) => return Ok(Err(error)),
            }
        }
        let (end, said, note) = match entry.kind {
            JournalKind::Replace => (JournalEnd::Done, "success", REPLACED_GONE),
            _ => {
                let note = "the key the backend made was destroyed";
                (JournalEnd::Undone, "failed: undone", note)
            }
        };
        let line = own_line(context.request, entry, &format!("{said}: {note}{erased}"));
        self.transact(|tx| {
            has_row(tx, entry)?;
            tx.journal_close(tenant, entry.id, end, Some(note))?;
            tx.audit(tenant, std::slice::from_ref(&line))
        })
        .map(Ok)
    }

    /// A destruction that was not answered "success": it is finished.
    pub(super) fn settle_destruction(&self, entry: &JournalEntry) {
        let id = &entry.object;
        let stored = match self.transact(|tx| tx.object(&entry.tenant, id)) {
            Ok(stored) => stored,
            Err(error) => return self.catalogue_failed(entry, &error),
        };
        let Some((label, key)) = stored.and_then(|stored| stored.object.keyed()) else {
            // Saved already, or nothing to destroy.
            let note = "the catalogue has no key for the object";
            return self.end(entry, JournalEnd::Done, note);
        };
        let (request, deadline) = (own_request(), self.deadline());
        let context = own_context(&entry.tenant, request, deadline);
        // Repeating it is not an error: a key that is gone answers well.
        let gone = self.gate.call_always(deadline, |backend| {
            backend.destroy_key(&context, &label, &key)
        });
        match gone {
            Ok(gone) => {
                let said = format!("success: finished by the journal{}", when_erased(gone));
                let line = own_line(request, entry, &said);
                let noted = self.transact(|tx| {
                    // Ended by another, the key is gone all the same, and it
                    // is noted if that one did not. Taken by another, that one
                    // notes it.
                    match tx.journal_open_on(&entry.tenant, id)? {
                        Some(now) if now.due_at != entry.due_at => Err(StoreError::Conflict),
                        None if tx
                            .object(&entry.tenant, id)?
                            .is_none_or(|stored| stored.object.key.is_none()) =>
                        {
                            Ok(())
                        }
                        _ => note_destroyed(tx, &entry.tenant, id, entry.id, &line, false),
                    }
                });
                if let Err(error) = noted {
                    self.catalogue_failed(entry, &error);
                }
            }
            Err(error) if passing(error.kind) => self.failed_for_now(entry, &error),
            // Its last word: it did nothing. The object stays as it was.
            Err(error) => self.refused(entry, &error),
        }
    }

    /// Ends a row, with its line of the audit trail.
    fn end(&self, entry: &JournalEntry, end: JournalEnd, note: &str) {
        self.end_with(entry, end, note, None);
    }

    /// [`end`](Core::end), with what somebody else said of it, such as the
    /// message of an error: for the row alone. It may repeat what a client
    /// sent, and the audit trail is not to have it.
    fn end_with(&self, entry: &JournalEntry, end: JournalEnd, note: &str, said: Option<&str>) {
        let outcome = match end {
            JournalEnd::Done => "success",
            JournalEnd::Undone => "failed: undone",
            _ => "failed",
        };
        let line = own_line(own_request(), entry, &format!("{outcome}: {note}"));
        let note = said.map_or(note.to_owned(), |said| format!("{note}: {said}"));
        let ended = self.transact(|tx| {
            has_row(tx, entry)?;
            tx.journal_close(&entry.tenant, entry.id, end, Some(&note))?;
            tx.audit(&entry.tenant, std::slice::from_ref(&line))
        });
        match ended {
            Ok(()) => log::info!("the journal: {}: {outcome}: {note}", entry.object.0),
            // Someone else ended it.
            Err(StoreError::Conflict) => {}
            Err(error) => self.catalogue_failed(entry, &error),
        }
    }

    /// The backend has said its last word, and it is no.
    pub(super) fn refused(&self, entry: &JournalEntry, error: &BackendError) {
        let note = "the backend refuses it";
        self.end_with(entry, JournalEnd::Failed, note, Some(&told(error)));
    }

    /// Notes an attempt that settled nothing, to look again later: after
    /// the interval of the task, and twice as long after each attempt, up
    /// to 64 times.
    fn later(&self, entry: &JournalEntry, why: &str) {
        let again = self.settings.journal_interval * (1 << entry.attempts.min(6));
        self.again(entry, why, again);
    }

    /// Notes an attempt that something else did not let end. While requests
    /// wait for the journal the row is due at once, for its first attempts:
    /// the backend is not used again before it is looked at. Otherwise, and
    /// after them, [`later`](Core::later).
    fn soon(&self, entry: &JournalEntry, why: &str) {
        match self.gate.is_open() || entry.attempts >= PROMPT_ATTEMPTS {
            true => self.later(entry, why),
            false => self.again(entry, why, AT_ONCE),
        }
    }

    /// The backend did not let an attempt end, for an error that may be
    /// another one later. It is asked how it is: if it fell, the pass ends.
    pub(super) fn failed_for_now(&self, entry: &JournalEntry, error: &BackendError) {
        self.gate.ask_health(self.settings.call_timeout);
        self.soon(entry, &told(error));
    }

    /// The catalogue did not let an attempt end. If it does not take the
    /// note either, the row is due again when the time it was taken for passes.
    /// A row that another has since ([`has_row`]) is left to it.
    fn catalogue_failed(&self, entry: &JournalEntry, error: &StoreError) {
        if *error == StoreError::Conflict {
            log::info!("the journal: {}: another node is at it", entry.object.0);
            return;
        }
        log::warn!("the journal: {}: {error}", entry.object.0);
        self.soon(entry, &format!("the catalogue failed: {error}"));
    }

    fn again(&self, entry: &JournalEntry, why: &str, again: Duration) {
        log::info!("the journal: {}: {why}", entry.object.0);
        let noted = self.transact(|tx| {
            has_row(tx, entry)?;
            tx.journal_retry(&entry.tenant, entry.id, why, again)
        });
        match noted {
            // Another has it, or ended it.
            Ok(()) | Err(StoreError::Conflict) => {}
            Err(error) => log::warn!("the journal: {}: {error}", entry.object.0),
        }
    }
}

/// The open row of an object, if it has one.
fn open_row(
    tx: &mut dyn Transaction,
    tenant: &str,
    id: &ObjectId,
) -> Result<Option<JournalId>, StoreError> {
    Ok(tx.journal_open_on(tenant, id)?.map(|entry| entry.id))
}

/// When the row of `entry` is due, as the transaction has left it.
fn now_due_at(tx: &mut dyn Transaction, entry: &JournalEntry) -> Result<i64, StoreError> {
    match tx.journal_open_on(&entry.tenant, &entry.object)? {
        Some(now) if now.id == entry.id => Ok(now.due_at),
        _ => Err(StoreError::Conflict),
    }
}

/// [`StoreError::Conflict`] if a task does not have the row of `entry` any
/// more: it was so slow that its time passed, and another node took it, or its
/// request ended it. In the transaction that writes, as [`still_ours`].
fn has_row(tx: &mut dyn Transaction, entry: &JournalEntry) -> Result<(), StoreError> {
    match now_due_at(tx, entry)? == entry.due_at {
        true => Ok(()),
        false => Err(StoreError::Conflict),
    }
}

/// The answer of a request whose row a task has taken ([`still_ours`]). The
/// row is open, and the task's: the request touches nothing more.
fn taken(asked: &Asked<'_>, id: &ObjectId) -> Refusal {
    log::error!(
        "request {}: it took too long to create {}, and the journal undoes it",
        asked.correlation,
        id.0
    );
    catalogue_refusal("the creation took too long, and the server undoes it")
}

/// [`StoreError::Conflict`] if anyone but the request that opened a row has
/// written it since. Every write of a row is counted, and the request made
/// `written`: one more is a task, of this node or of another, that took the
/// row because the request was too long at it, and may be undoing it. It is
/// asked in the transaction that writes: what it read stays true until that
/// is saved (`store`, rule 3).
fn still_ours(
    tx: &mut dyn Transaction,
    (tenant, id): (&str, &ObjectId),
    row: JournalId,
    written: u32,
) -> Result<(), StoreError> {
    match tx.journal_open_on(tenant, id)? {
        Some(entry) if entry.id == row && entry.attempts == written => Ok(()),
        _ => Err(StoreError::Conflict),
    }
}

/// An object once it is destroyed (KMIP 2.1, section 6.1.15): its state,
/// its dates, and of what it was made of only the form, for an *Export*. Its other attributes
/// stay: "the meta-data SHALL be retained".
pub(super) fn destroyed_now(object: &mut Object) -> Result<(), Refusal> {
    object.state = destroyed(object.state.known()).into();
    object.key = None;
    object.label = None;
    object.public = object.public.as_deref().and_then(material::emptied_shell);
    // Sections 4.20 and 4.29: both are set by a *Destroy*.
    let now = attributes::now();
    for date in [Given::DestroyDate(now), Given::LastChangeDate(now)] {
        attributes::set(&mut object.attributes, &date)?;
    }
    Ok(())
}

/// What the line of a destruction says more, if the backend erases the key
/// later: when. The object is destroyed all the same.
fn when_erased(gone: Destroyed) -> String {
    let Destroyed::Scheduled { at } = gone else {
        return String::new();
    };
    let date = Asn1Time::from_unix(at).map_or_else(
        |_| format!("{at} seconds after 1970-01-01"),
        |date| date.to_string(),
    );
    format!(": the backend erases the key on {date}")
}

/// What the catalogue says of an object whose key was destroyed: that it
/// is destroyed; or nothing at all, if it is to `erase` it. With the line
/// of the audit trail and the end of the row, in the transaction of the
/// caller.
fn note_destroyed(
    tx: &mut dyn Transaction,
    tenant: &str,
    id: &ObjectId,
    row: JournalId,
    line: &AuditLine,
    erase: bool,
) -> Result<(), StoreError> {
    // Read here, not carried from the first step: the open row keeps every
    // other change of the key away, and a change of the catalogue alone
    // must not be written over.
    let stored = tx.object(tenant, id)?.ok_or(StoreError::NotFound)?;
    if !erase && stored.object.key.is_none() {
        // Two were at it, and the other said so.
        return tx.audit(tenant, std::slice::from_ref(line));
    }
    if erase {
        tx.delete_object(tenant, stored.version, id)?;
    } else {
        let mut object = stored.object;
        destroyed_now(&mut object).map_err(|refused| StoreError::Invalid(refused.message))?;
        tx.replace_object(tenant, stored.version, &object)?;
    }
    tx.audit(tenant, std::slice::from_ref(line))?;
    match tx.journal_open_on(tenant, id)? {
        Some(entry) if entry.id == row => tx.journal_close(tenant, row, JournalEnd::Done, None),
        // Another node was refused by the backend and ended the row. The
        // key is gone all the same, and the catalogue says what is there.
        _ => Ok(()),
    }
}

/// The number of a request of the server itself: random, as nothing a
/// client sent started it.
pub(super) fn own_request() -> RequestId {
    let mut number = [0; 16];
    // If OpenSSL gives none the number is zeros, and the line is written.
    let _ = openssl::rand::rand_bytes(&mut number);
    RequestId(number)
}

/// A line of the audit trail written by the task: no client.
pub(super) fn own_line(request: RequestId, entry: &JournalEntry, outcome: &str) -> AuditLine {
    AuditLine {
        request,
        client: None,
        user: None,
        door: None,
        operation: format!("journal: {:?}", entry.kind),
        object: Some(entry.object.clone()),
        outcome: Some(outcome.to_owned()),
    }
}
