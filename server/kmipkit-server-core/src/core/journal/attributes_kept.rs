//! A change of an attribute the backend keeps itself (the contract,
//! `set_attributes` and `Capabilities::keeps`): step by step, and what
//! settles it when a step is cut. `docs/journal.md` has each cut.
//!
//! The backend first, as a change of state that is no compromise
//! (`journal/state.rs`): the intention, the backend, the catalogue. "The
//! server calls it before it changes its catalogue": if the backend
//! refuses, the request fails and the catalogue does not change. A row
//! that is left open is settled by what the backend says of the key:
//! **the catalogue follows the backend.**

use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::s2c::Refusal;
use kmipkit::spec::{Enumeration, Mask, ResultReason, Tag};
use kmipkit_plugin::AttributeChange;

use super::{
    AT_ONCE, Asked, Core, JournalEnd, JournalEntry, JournalKind, Object, ObjectId, Saved,
    StoreError, Stored, Transaction, attributes, catalogue_refusal, has_row, outcome, own_context,
    own_line, own_request, passing,
};
use crate::core::attributes::Changed;

impl Core {
    /// Changes one attribute, `tag`, of an object whose key is in a
    /// backend that keeps that attribute.
    ///
    /// `wanted` looks at what the catalogue has under `id` and answers the
    /// object as the change leaves it and what the change left of the
    /// attribute, or why the client is refused. It is asked once, inside
    /// the transaction that opens the row: what the backend did is saved
    /// even if a date has come since that would have refused it.
    pub(in crate::core) fn journal_attribute(
        &self,
        asked: &Asked<'_>,
        id: &ObjectId,
        tag: Tag,
        wanted: impl Fn(Option<&Stored>) -> Result<(Object, Changed), Refusal>,
    ) -> Result<(), Refusal> {
        // 1. The intention.
        let first = |_: &mut dyn Transaction, stored: Option<Stored>| {
            Ok(wanted(stored.as_ref()).and_then(|(object, changed)| {
                let gone = || catalogue_refusal("the object changed meanwhile: ask again");
                let key = object.keyed().ok_or_else(gone)?;
                if changed.many {
                    // The contract names a value to set and a tag to
                    // delete: not which of several values
                    // (`docs/contract-notes.md`).
                    let why = "the backend keeps this attribute, and the server cannot tell it \
                               which of several values changes";
                    return Err(Refusal::new(ResultReason::FeatureNotSupported, why));
                }
                let change = match changed.value {
                    Some(value) => AttributeChange::new(vec![value], Vec::new()),
                    None => AttributeChange::new(Vec::new(), vec![tag]),
                };
                Ok(((key, change), None))
            }))
        };
        let (_working, row, ((label, key), change)) =
            self.journal_begin(asked, id, JournalKind::Attributes, first)?;
        // From here: the wait for the object may have taken as long.
        let deadline = self.deadline();

        // 2. The backend.
        let context = asked.context(deadline);
        let heard = self.gate.call(deadline, |backend| {
            backend.set_attributes(&context, &label, &key, &change)
        });
        if let Err(error) = heard {
            return Err(self.backend_failed(asked, id, row, &error, false));
        }

        // 3. The catalogue says so, with the result and the end of the row.
        let line = asked.line(id, Some(outcome(None)));
        let saved = self.save(
            |tx| {
                let stored = tx.object(asked.tenant, id)?.ok_or(StoreError::NotFound)?;
                let mut object = stored.object;
                let rows = &mut object.attributes;
                rows.retain(|row| !change.delete.iter().any(|tag| row.name == tag.name()));
                let now = Given::LastChangeDate(attributes::now());
                for set in change.set.iter().chain([&now]) {
                    attributes::set(rows, set)
                        .map_err(|refused| StoreError::Invalid(refused.message))?;
                }
                tx.replace_object(asked.tenant, stored.version, &object)?;
                tx.audit(asked.tenant, std::slice::from_ref(&line))?;
                tx.journal_close(asked.tenant, row, JournalEnd::Done, None)
            },
            |tx, ()| self.hold(tx, asked.tenant, row),
            // Not whether the row is open: a task may have ended it as
            // something that was not done.
            |tx, ()| {
                let stored = tx.object(asked.tenant, id)?;
                Ok(stored.is_some_and(|stored| {
                    let rows = &stored.object.attributes;
                    let gone = |tag: &Tag| !rows.iter().any(|row| row.name == tag.name());
                    change.set.iter().all(|set| attributes::has(rows, set))
                        && change.delete.iter().all(gone)
                }))
            },
        );
        match saved {
            Saved::Yes(()) => Ok(()),
            Saved::No(error) | Saved::Unknown(error) => {
                // The backend has changed and the catalogue has not. The
                // row is open: the task reads the attribute from the
                // backend, and the catalogue ends up saying it.
                log::error!(
                    "request {}: the change of an attribute of {} was not saved: {error}",
                    asked.correlation,
                    id.0
                );
                let why = format!("the catalogue did not save the change: {error}");
                let _ = self.transact(|tx| tx.journal_retry(asked.tenant, row, &why, AT_ONCE));
                Err(catalogue_refusal(
                    "the catalogue failed after the backend changed the attribute: the server \
                     finishes it",
                ))
            }
        }
    }

    /// A change of an attribute that is still open: the catalogue ends
    /// up saying what the backend says of the attributes it keeps.
    pub(super) fn settle_attributes(&self, entry: &JournalEntry) {
        let id = &entry.object;
        let stored = match self.transact(|tx| tx.object(&entry.tenant, id)) {
            Ok(stored) => stored,
            Err(error) => return self.catalogue_failed(entry, &error),
        };
        let Some((stored, (label, key))) = stored.and_then(|stored| {
            let key = stored.object.keyed()?;
            Some((stored, key))
        }) else {
            let note = "the catalogue has no key for the object";
            return self.end(entry, JournalEnd::Done, note);
        };
        let (request, deadline) = (own_request(), self.deadline());
        let context = own_context(&entry.tenant, request, deadline);
        let facts = self.gate.call_always(deadline, |backend| {
            backend.describe_key(&context, &label, &key)
        });
        let theirs = match facts {
            Ok(facts) => facts.kept,
            Err(error) if passing(error.kind) => return self.failed_for_now(entry, &error),
            Err(error) => return self.refused(entry, &error),
        };

        // Each attribute the backend keeps that has one value, as the
        // backend has it. The row does not say which one was asked, nor
        // what for: the journal keeps no value.
        let mut object = stored.object;
        let before = object.attributes.clone();
        for tag in self.gate.capabilities().keeps.iter().copied() {
            let Some(deletable) = attributes::single(tag) else {
                continue;
            };
            let name = tag.name();
            let has_none = !before.iter().any(|row| row.name == name);
            match theirs.iter().find(|kept| kept.tag() == tag) {
                // A mask without a bit is what a backend says of a key that
                // was given none: a secret datum, an opaque object.
                Some(Given::CryptographicUsageMask(mask)) if has_none && mask.is_empty() => {}
                Some(kept) => {
                    if let Err(refused) = attributes::set(&mut object.attributes, kept) {
                        let note = format!("the backend has a {name} that cannot be kept");
                        let said = Some(refused.message.as_str());
                        return self.end_with(entry, JournalEnd::Failed, &note, said);
                    }
                }
                // Only what a client may delete was deleted by one.
                None if deletable => object.attributes.retain(|row| row.name != name),
                None => {}
            }
        }
        if object.attributes == before {
            // What the backend had before, or a change whose answer was
            // lost and may still arrive: it is looked at again, for as
            // long as the settings say, before nothing is the answer.
            return if entry.open_for >= self.owned() + self.settings.journal_look_for {
                let note = "the backend did not change the attribute";
                self.end(entry, JournalEnd::Failed, note)
            } else {
                self.later(entry, "the backend has not changed the attribute yet")
            };
        }
        let now = Given::LastChangeDate(attributes::now());
        if attributes::set(&mut object.attributes, &now).is_err() {
            return self.end(entry, JournalEnd::Failed, "the date of the change");
        }
        let line = own_line(request, entry, "success: finished by the journal");
        let noted = self.transact(|tx| {
            has_row(tx, entry)?;
            tx.replace_object(&entry.tenant, stored.version, &object)?;
            tx.audit(&entry.tenant, std::slice::from_ref(&line))?;
            tx.journal_close(&entry.tenant, entry.id, JournalEnd::Done, None)
        });
        if let Err(error) = noted {
            self.catalogue_failed(entry, &error);
        }
    }
}
