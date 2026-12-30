//! *Re-key* (KMIP 2.0, section 6.1.42; 2.1, section 6.1.46; 3.0, section
//! 6.1.53) and *Re-key Key Pair* (6.1.43, 6.1.47 and 6.1.54): a new key in
//! the backend that takes the attributes and the names of an old one
//! (decision 0061).
//!
//! It is a creation of the journal, with one difference: the old key loses
//! its names and gets its link in the transaction that saves the new one.
//! So whatever cuts it leaves the old situation, and a new key that the
//! journal undoes, or the finished one. The backend is told nothing of the
//! old key: its state does not change.

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute as Given, Link};
use kmipkit::protocol::operations::{Payload, ReKeyKeyPairRequest, ReKeyRequest};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{Enumeration, LinkType, ObjectType, ResultReason, State, Tag};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::ObjectId;

use super::operations::{
    Wanted, defined, few, first, identifier, invalid, key_wanted, made_here, named, new_id,
    no_dates, no_masks, refusal, too_large, visible, wanted,
};
use super::pairs::{no_links, pair_ids};
use super::{Core, attributes, journal, key_block, outcome};
use crate::door::Call;
use crate::store::{Object, StoreError, Stored, Transaction};

/// A key that is to be replaced, as it was when the client asked.
pub(super) struct Old {
    id: ObjectId,
    object_type: ObjectType,
    /// What the new key takes from it ([`attributes::copied`]).
    copied: Vec<Given>,
    /// Its *Rotate Generation*, which is 0 for a key that replaced none.
    generation: i32,
}

fn link(kind: LinkType, id: &ObjectId) -> Given {
    Given::Link(Link::new(kind, id.0.as_str()))
}

/// What a client gives and the table of errors of *Re-key* has no name for
/// is a field that is wrong or a feature that is not there: the table (KMIP
/// 2.1, tables 307 and 312) has none of the reasons about attributes that
/// *Create* has.
pub(super) fn of_the_table(mut refused: Refusal) -> Refusal {
    refused.reason = match refused.reason {
        ResultReason::AttributeReadOnly
        | ResultReason::AttributeSingleValued
        | ResultReason::InvalidAttribute
        | ResultReason::InvalidAttributeValue
        | ResultReason::NonUniqueNameAttribute => ResultReason::InvalidField,
        ResultReason::UnsupportedAttribute | ResultReason::ServerLimitExceeded => {
            ResultReason::FeatureNotSupported
        }
        reason => reason,
    };
    refused
}

/// What a new key takes from this object, if the client sees it, it is of
/// the type the operation replaces, and it can be replaced.
fn replaceable(
    call: &Call<'_>,
    stored: Option<&Stored>,
    object_type: ObjectType,
) -> Result<(Vec<Given>, Vec<Given>), Refusal> {
    let object = visible(call, stored)?;
    if object.object_type.known() != Some(object_type) {
        let why = format!("the object is not a {}", object_type.name());
        return Err(refusal(ResultReason::InvalidObjectType, why));
    }
    if matches!(
        object.state.known(),
        Some(State::Destroyed | State::DestroyedCompromised)
    ) {
        let why = "the object is destroyed";
        return Err(refusal(ResultReason::KeyValueNotPresent, why));
    }
    let kept = attributes::read_all(object)?;
    // KMIP 2.1, section 11.28: "there SHALL be only one such replacement
    // object per Managed Object".
    if linked(&kept, LinkType::ReplacementObjectLink).is_some() {
        let why = "the object has a replacement already: re-key that one";
        return Err(refusal(ResultReason::InvalidField, why));
    }
    Ok((attributes::copied(&kept), kept))
}

/// The object a link of this kind names.
pub(super) fn linked(kept: &[Given], kind: LinkType) -> Option<Link> {
    let mut links = kept.iter().filter_map(Given::as_link);
    links.find(|link| link.link_type.known() == Some(kind))
}

/// The dates of the new key, counted from its *Activation Date*, which is
/// `offset` seconds after its *Initial Date*, `now` (KMIP 2.1, tables 303
/// and 308). With no *Offset* they are those of the old key.
///
/// An old key with no *Activation Date* has no interval to count the others
/// from: they stay as they are.
fn moved(copied: Vec<Given>, now: i64, offset: Option<u32>) -> Result<Vec<Given>, Refusal> {
    let Some(offset) = offset else {
        return Ok(copied);
    };
    let activation = now + i64::from(offset);
    let by =
        first!(copied, ActivationDate).map_or(0, |old| i128::from(activation) - i128::from(old));
    let later = |date: i64| {
        i64::try_from(i128::from(date) + by).map_err(|_| {
            let why = "a date of the new key would not be a Date-Time";
            refusal(ResultReason::InvalidField, why)
        })
    };
    let mut moved = vec![Given::ActivationDate(activation)];
    for attribute in copied {
        moved.push(match attribute {
            Given::ActivationDate(_) => continue,
            Given::ProcessStartDate(date) => Given::ProcessStartDate(later(date)?),
            Given::ProtectStopDate(date) => Given::ProtectStopDate(later(date)?),
            Given::DeactivationDate(date) => Given::DeactivationDate(later(date)?),
            other => other,
        });
    }
    Ok(moved)
}

/// The attributes of the new key: those a client gives, and what it does
/// not say, of the old one. Of an attribute with several values, all.
pub(super) fn joined(
    old: &Old,
    asked: &[Given],
    now: i64,
    offset: Option<u32>,
) -> Result<Vec<Given>, Refusal> {
    if offset.is_some() && first!(asked, ActivationDate).is_some() {
        let why = "an Offset and an Activation Date say the same date twice";
        return Err(refusal(ResultReason::InvalidField, why));
    }
    no_links(
        asked,
        &[
            LinkType::ReplacedObjectLink,
            LinkType::ReplacementObjectLink,
        ],
    )?;
    let copied = moved(old.copied.clone(), now, offset)?;
    Ok(attributes::merged(&copied, asked))
}

/// The names a new key has and its old one had not: those that may be
/// another object's.
pub(super) fn new_names(old: &Old, wanted: &Wanted) -> Vec<Given> {
    let names = wanted.given.iter();
    let names = names.filter(|given| matches!(given, Given::Name(_)));
    names
        .filter(|name| !old.copied.contains(name))
        .cloned()
        .collect()
}

/// Links the new key to the one it replaces, and says which of the set it
/// is: the latest, and one generation after the old one.
pub(super) fn replaces(wanted: &mut Wanted, old: &Old, now: i64) -> Result<(), Refusal> {
    for attribute in [
        link(LinkType::ReplacedObjectLink, &old.id),
        Given::RotateDate(now),
        Given::RotateGeneration(old.generation.saturating_add(1)),
        Given::RotateLatest(true),
    ] {
        wanted.rows.push(attributes::kept(&attribute)?);
    }
    Ok(())
}

/// An object once `new` has replaced it: without its names, and with a link
/// to the new one. Its state is what it was.
fn replaced(object: &mut Object, generation: i32, new: &ObjectId, now: i64) -> Result<(), Refusal> {
    let name = Tag::Name.name();
    object.attributes.retain(|row| row.name != name);
    let link = link(LinkType::ReplacementObjectLink, new);
    object.attributes.push(attributes::kept(&link)?);
    for attribute in [
        Given::RotateGeneration(generation),
        Given::RotateLatest(false),
        Given::LastChangeDate(now),
    ] {
        attributes::set(&mut object.attributes, &attribute)?;
    }
    Ok(())
}

/// Writes that each old key has been replaced, with its line of the audit
/// trail, in the transaction that saves the new ones. It says
/// [`StoreError::NotFound`] of a key that is no longer as the new one was
/// made from: destroyed, replaced, or with other attributes.
pub(super) fn replace(
    tx: &mut dyn Transaction,
    call: &Call<'_>,
    pairs: &[(&Old, &ObjectId)],
) -> Result<(), StoreError> {
    for (old, new) in pairs {
        let stored = tx.object(call.tenant, &old.id)?;
        match replaceable(call, stored.as_ref(), old.object_type) {
            Ok((copied, _)) if copied == old.copied => {}
            _ => return Err(StoreError::NotFound),
        }
        let stored = stored.ok_or(StoreError::NotFound)?;
        if tx.journal_open_on(call.tenant, &old.id)?.is_some() {
            return Err(StoreError::Busy);
        }
        let mut object = stored.object;
        replaced(&mut object, old.generation, new, attributes::now())
            .map_err(|refused| StoreError::Invalid(refused.message))?;
        tx.replace_object(call.tenant, stored.version, &object)?;
        let line = journal::Asked::of(call).line(&old.id, Some(outcome(None)));
        tx.audit(call.tenant, &[line])?;
    }
    Ok(())
}

impl Core {
    /// The object a client asks to replace, and all its attributes.
    pub(super) fn old(
        &self,
        call: &Call<'_>,
        id: ObjectId,
        object_type: ObjectType,
    ) -> Result<(Old, Vec<Given>), Refusal> {
        let stored = self.look(call, &id)?;
        let (copied, kept) = replaceable(call, Some(&stored), object_type)?;
        let old = Old {
            id,
            object_type,
            copied,
            generation: first!(kept, RotateGeneration).unwrap_or(0),
        };
        Ok((old, kept))
    }

    /// *Re-key*.
    pub(super) fn re_key(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = ReKeyRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|mut request| Ok((named(call, request.unique_identifier.take())?, request)));
        let (old_id, request) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let now = attributes::now();
        let ready = || {
            if request.protection_storage_masks.is_some() {
                return Err(no_masks());
            }
            let asked = request.attributes.as_deref().unwrap_or_default();
            few(asked.len(), &self.settings)?;
            let (old, _) = self.old(call, old_id.clone(), ObjectType::SymmetricKey)?;
            let mut wanted = wanted(&joined(&old, asked, now, request.offset)?, &self.settings)?;
            let key = key_wanted(&wanted.given)?;
            attributes::quantum_safe(&wanted.given)?;
            made_here(&mut wanted)?;
            key_block::is_not_checked(&wanted.given)?;
            let header = self.header_asked(&wanted.given, &mut wanted.extractable)?;
            if wanted.dated && self.keeps_state() {
                return Err(no_dates());
            }
            self.names_free(call, &new_names(&old, &wanted))?;
            replaces(&mut wanted, &old, now)?;
            let id = new_id()?;
            // Asked before anything changes (decision 0013, point 8).
            let payload = vec![identifier(&id, call.version)?];
            match call.fits(&payload) {
                true => Ok((old, wanted, (key, header), id, payload)),
                false => Err(too_large()),
            }
        };
        let (old, wanted, (key, header), id, payload) = match ready() {
            Ok(ready) => ready,
            Err(refused) => return self.answer(call, &old_id, Err(of_the_table(refused))),
        };
        self.make_key(call, &id, now, &wanted, key, header, |tx| {
            replace(tx, call, &[(&old, &id)])
        })
        .map_err(of_the_table)?;
        // "The server SHALL copy the Unique Identifier of the replacement
        // key returned by this operation into the ID Placeholder variable."
        *call.placeholder = Some(id.0);
        Ok(payload)
    }

    /// *Re-key Key Pair*: of the pair whose private key the client names.
    pub(super) fn re_key_key_pair(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = ReKeyKeyPairRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|mut request| {
                let id = named(call, request.private_key_unique_identifier.take())?;
                Ok((id, request))
            });
        let (old_id, request) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let ready = || {
            if request.common_protection_storage_masks.is_some()
                || request.private_protection_storage_masks.is_some()
                || request.public_protection_storage_masks.is_some()
            {
                return Err(no_masks());
            }
            let (private, kept) = self.old(call, old_id.clone(), ObjectType::PrivateKey)?;
            let public_id = linked(&kept, LinkType::PublicKeyLink)
                .and_then(|link| match link.linked_object {
                    Identifier::Id(id) => Some(ObjectId(id)),
                    _ => None,
                })
                .ok_or_else(|| {
                    let why = "the private key has no link to its public key: it is of no pair";
                    refusal(ResultReason::InvalidField, why)
                })?;
            let (public, _) = self.old(call, public_id, ObjectType::PublicKey)?;

            let now = attributes::now();
            let common = request.common_attributes.as_deref().unwrap_or_default();
            few(common.len(), &self.settings)?;
            let half = |old: &Old, own: &Option<Vec<Given>>| {
                // A client replaces no pair it cannot name (decision 0082,
                // point 8), with another algorithm either.
                defined(first!(old.copied, CryptographicAlgorithm), call.version)?;
                let own = own.as_deref().unwrap_or_default();
                few(own.len(), &self.settings)?;
                let asked = attributes::merged(common, own);
                let mut half = self.half(&joined(old, &asked, now, request.offset)?)?;
                let names = new_names(old, &half);
                replaces(&mut half, old, now)?;
                Ok((half, names))
            };
            let (new_private, names) = half(&private, &request.private_key_attributes)?;
            let (new_public, more) = half(&public, &request.public_key_attributes)?;
            let asked = self.pair_of(call.version, new_private, new_public, now)?;
            // Together: a Name in the Common Attributes would be of two
            // objects.
            self.names_free(call, &[names, more].concat())?;
            let (ids, payload) = pair_ids(call)?;
            Ok((private, public, asked, ids, payload))
        };
        let (private, public, asked, (id, public_id), payload) = match ready() {
            Ok(ready) => ready,
            Err(refused) => return self.answer(call, &old_id, Err(of_the_table(refused))),
        };
        self.make_pair(call, &asked, (&id, &public_id), |tx| {
            replace(tx, call, &[(&private, &id), (&public, &public_id)])
        })
        .map_err(of_the_table)?;
        // "The server SHALL copy the Private Key Unique Identifier of the
        // replacement private key [...] into the ID Placeholder variable."
        *call.placeholder = Some(id.0);
        Ok(payload)
    }
}
