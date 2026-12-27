//! What a client that listens is told: *Notify* and *Put*, which the server
//! asks of the client after a *Set Endpoint Role* (KMIP 2.1, sections 6.2.2
//! and 6.2.3; decision 0069).

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::operations::{GetResponse, NotifyRequest, Payload, PutRequest};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{LinkType, Operation, PutFunction, Tag};
use kmipkit::ttlv::Ttlv;

use super::operations::visible;
use super::{Core, attributes, catalogue_refusal, rekey};
use crate::door::Call;
use crate::store::{Change, Object, ObjectId, Stored};

/// The object that a *Re-key* replaced with this one, in the transaction
/// that made `changes`. A link alone is the word of whoever registered it.
fn replaced(object: &Object, changes: &[Change]) -> Option<ObjectId> {
    let kept = attributes::read_all(object).ok()?;
    let linked = rekey::linked(&kept, LinkType::ReplacedObjectLink)?.linked_object;
    let mut old = changes.iter().filter(|change| change.before.is_some());
    let old = old.find(|old| linked == Identifier::Id(old.after.id.0.clone()))?;
    Some(old.after.id.clone())
}

impl Core {
    /// The request about `change`, one of the `changes` of a transaction,
    /// that `call` is the operation of: its payload, or `None` if the
    /// client has nothing to hear of it.
    ///
    /// The payload of the item is that of a *Get* of the object: a *Put* is
    /// a *Get* the client did not have to ask for, with the same refusals.
    pub(super) fn told(
        &self,
        call: &mut Call<'_>,
        changes: &[Change],
        change: &Change,
    ) -> Result<Option<Vec<Ttlv>>, Refusal> {
        let after = &change.after;
        let stored = Stored {
            version: 0,
            object: after.clone(),
        };
        if visible(call, Some(&stored)).is_err() {
            return Ok(None);
        }
        let id = &after.id;
        let identifier = |id: &ObjectId| Identifier::Id(id.0.clone());
        let failed = |_| catalogue_refusal("the server failed");
        match (call.item.operation.known(), &change.before) {
            (Some(Operation::Put), None) => {
                let Some(old) = replaced(after, changes) else {
                    return Ok(None);
                };
                let version = call.version;
                let got = GetResponse::decode(&self.get(call)?, version).map_err(failed)?;
                let put = PutRequest {
                    unique_identifier: identifier(id),
                    put_function: PutFunction::Replace.into(),
                    replaced_unique_identifier: Some(identifier(&old)),
                    object: got.object,
                    attributes: None,
                };
                put.encode(version).map(Some).map_err(failed)
            }
            (Some(Operation::Notify), Some(before)) => {
                let now = attributes::now();
                let version = call.version;
                let said = |object: &Object| attributes::all(object, version, now);
                let (before, after) = (said(before)?, said(after)?);
                let had = attributes::listed(&before, call.version);
                let has = attributes::listed(&after, call.version);
                let mut changed = has.clone();
                changed.retain(|name| {
                    let named = |one: &&Given| attributes::names(name, one);
                    !before.iter().filter(named).eq(after.iter().filter(named))
                });
                let gone: Vec<_> = had.into_iter().filter(|one| !has.contains(one)).collect();
                if changed.is_empty() && gone.is_empty() {
                    return Ok(None);
                }
                // The values are those of now: two changes at once may be
                // told in the other order.
                let found = self.look(call, id).and_then(|stored| {
                    let now = said(&stored.object)?;
                    let told = now.into_iter().filter(|one| {
                        one.tag() == Tag::LastChangeDate
                            || changed.iter().any(|name| attributes::names(name, one))
                    });
                    let notify = NotifyRequest {
                        unique_identifier: identifier(id),
                        attributes: Some(told.collect()),
                        deleted_attributes: gone,
                    };
                    notify.encode(call.version).map_err(failed)
                });
                self.answer(call, id, found).map(Some)
            }
            _ => Ok(None),
        }
    }
}
