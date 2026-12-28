//! What a client that listens is told: *Notify* and *Put*, which the server
//! asks of the client after a *Set Endpoint Role* (KMIP 2.1, sections 6.2.2
//! and 6.2.3; decision 0069).

use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::{GetResponse, NotifyRequest, Payload, PutRequest};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{LinkType, Operation, PutFunction};
use kmipkit::ttlv::Ttlv;

use super::{Core, attributes, catalogue_refusal, rekey};
use crate::door::Call;
use crate::store::{Change, Object, ObjectId, Told};

/// The object that a *Re-key* replaced with this one, in the transaction
/// that made `changes`. A link alone is the word of whoever registered it.
fn replaced(object: &Object, changes: &[Change]) -> Option<ObjectId> {
    let kept = attributes::read_all(object).ok()?;
    let linked = rekey::linked(&kept, LinkType::ReplacedObjectLink)?.linked_object;
    let mut old = changes.iter().filter(|change| change.before.is_some());
    let old = old.find(|old| linked == Identifier::Id(old.after.id.0.clone()))?;
    Some(old.after.id.clone())
}

/// What there is to tell of the `changes` of a transaction. Of a new object,
/// only that it replaces another: nobody is told of the rest.
pub(super) fn describe(changes: &[Change]) -> Vec<Told> {
    let told = changes.iter().filter_map(|change| match &change.before {
        None if changes.len() == 1 => None,
        None => Some(Told {
            object: change.after.id.clone(),
            owner: change.after.owner.clone(),
            changed: Vec::new(),
            gone: Vec::new(),
            replaced: Some(replaced(&change.after, changes)?),
        }),
        Some(before) => {
            let (changed, gone) = attributes::differences(before, &change.after);
            let any = !changed.is_empty() || !gone.is_empty();
            any.then(|| Told {
                object: change.after.id.clone(),
                owner: change.after.owner.clone(),
                changed,
                gone,
                replaced: None,
            })
        }
    });
    told.collect()
}

impl Core {
    /// The request about what was `told`, that `call` is the operation of: its
    /// payload, or `None` if the client has nothing to hear of it.
    ///
    /// The payload of the item is that of a *Get* of the object: a *Put* is
    /// a *Get* the client did not have to ask for, with the same refusals.
    /// Whether the client may see the object is looked at here, and not when
    /// it was changed.
    pub(super) fn told(
        &self,
        call: &mut Call<'_>,
        told: &Told,
    ) -> Result<Option<Vec<Ttlv>>, Refusal> {
        let id = &told.object;
        let version = call.version;
        let identifier = |id: &ObjectId| Identifier::Id(id.0.clone());
        let failed = |_| catalogue_refusal("the server failed");
        match (call.item.operation.known(), &told.replaced) {
            (Some(Operation::Put), Some(old)) => {
                let got = GetResponse::decode(&self.get(call)?, version).map_err(failed)?;
                let put = PutRequest {
                    unique_identifier: identifier(id),
                    put_function: PutFunction::Replace.into(),
                    replaced_unique_identifier: Some(identifier(old)),
                    object: got.object,
                    attributes: None,
                };
                put.encode(version).map(Some).map_err(failed)
            }
            (Some(Operation::Notify), None) => {
                // The values are those of now: two changes at once may be
                // told in the other order.
                let found = self.look(call, id).and_then(|stored| {
                    let said = attributes::all(&stored.object, version, attributes::now())?;
                    let (given, gone) = attributes::told(said, told, version);
                    if given.is_empty() && gone.is_empty() {
                        return Ok(None);
                    }
                    let notify = NotifyRequest {
                        unique_identifier: identifier(id),
                        attributes: Some(given),
                        deleted_attributes: gone,
                    };
                    notify.encode(version).map(Some).map_err(failed)
                });
                match found {
                    Ok(None) => Ok(None),
                    found => self.answer(call, id, found),
                }
            }
            _ => Ok(None),
        }
    }
}
