//! The attributes of an object, asked for one at a time: *Add Attribute*,
//! *Modify Attribute*, *Set Attribute*, *Adjust Attribute* and *Delete
//! Attribute*, which change one, and *Get Attribute List* and *Check*,
//! which read (decision 0022).
//!
//! What each change does to the object is decided by `attributes::apply`,
//! which touches nothing. [`Core::change_attribute`] writes it: in the
//! catalogue alone, which is one transaction with its line of the audit
//! trail.

use kmipkit::Version;
use kmipkit::protocol::Error as Unreadable;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::operations::{
    AddAttributeRequest, AdjustAttributeRequest, CheckRequest, DeleteAttributeRequest,
    GetAttributeListRequest, GetAttributeListResponse, ModifyAttributeRequest, Payload, Raw,
    SetAttributeRequest,
};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{Mask, ResultReason, Tag};
use kmipkit::ttlv::Ttlv;

use super::attributes::{self, Asked, At, Changed};
use super::operations::{
    attribute_bytes, first, identifier, invalid, named, no_dates, owned, refusal, room, too_large,
    visible,
};
use super::{Core, catalogue_refusal, journal, key_block, wrap};
use crate::door::{Call, Wrapping};
use crate::store::{Object, Stored};

impl Core {
    /// *Add Attribute* (KMIP 2.1, section 6.1.2).
    pub(super) fn add_attribute(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = AddAttributeRequest::decode(&call.item.payload, call.version)
            .map(|request| (request.unique_identifier, Asked::Add(request.new_attribute)));
        self.change_attribute(call, read)
    }

    /// *Modify Attribute* (section 6.1.34).
    pub(super) fn modify_attribute(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read =
            ModifyAttributeRequest::decode(&call.item.payload, call.version).map(|request| {
                let asked = Asked::Modify {
                    current: request.current_attribute,
                    new: request.new_attribute,
                };
                (request.unique_identifier, asked)
            });
        self.change_attribute(call, read)
    }

    /// *Set Attribute* (section 6.1.51).
    pub(super) fn set_attribute(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = SetAttributeRequest::decode(&call.item.payload, call.version)
            .map(|request| (request.unique_identifier, Asked::Set(request.new_attribute)));
        self.change_attribute(call, read)
    }

    /// *Adjust Attribute* (section 6.1.3).
    pub(super) fn adjust_attribute(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = AdjustAttributeRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                let how = request.adjustment_type.known().ok_or_else(|| {
                    refusal(ResultReason::InvalidField, "unknown Adjustment Type")
                })?;
                let asked = Asked::Adjust {
                    reference: request.attribute_reference,
                    how,
                    by: request.adjustment_value,
                };
                Ok((request.unique_identifier, asked))
            });
        match read {
            Ok(read) => self.change_attribute(call, Ok(read)),
            Err(refused) => self.refuse(call, refused),
        }
    }

    /// *Delete Attribute* (section 6.1.13).
    pub(super) fn delete_attribute(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read =
            DeleteAttributeRequest::decode(&call.item.payload, call.version).map(|request| {
                let asked = Asked::Delete {
                    current: request.current_attribute,
                    reference: request.attribute_reference,
                };
                (request.unique_identifier, asked)
            });
        self.change_attribute(call, read)
    }

    /// Does to one attribute of the object a client names what it asks,
    /// and answers the *Unique Identifier* of the object, which is the
    /// whole answer of the five operations.
    fn change_attribute(
        &self,
        call: &mut Call<'_>,
        read: Result<(Option<Identifier>, Asked), Unreadable>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let read = read.map_err(invalid).and_then(|(id, asked)| {
            let id = named(call, id)?;
            Ok((self.answer_of_a_change(call, &id)?, id, asked))
        });
        let (payload, id, asked) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        // What a backend with a key of the object must hear of first: a
        // date that moves the state, if it has states of its own, and an
        // attribute it keeps itself (the contract, `Capabilities::keeps`).
        let tag = asked.tag();
        let dated = self.keeps_state()
            && matches!(
                tag,
                Some(Tag::ActivationDate | Tag::DeactivationDate | Tag::ProtectStopDate)
            );
        // Asked again each time it wraps: the private half may come at this very moment.
        let half_is_here = match asked.is_the_mark() {
            true => {
                let kept = self
                    .look(call, &id)
                    .and_then(|it| attributes::read_all(&it.object));
                let here = kept.map_or(Ok(false), |kept| self.has_the_private_half(call, &kept));
                match here {
                    Ok(here) => here,
                    Err(refused) => return self.answer(call, &id, Err(refused)),
                }
            }
            false => false,
        };
        let keeps = &self.gate.capabilities().keeps;
        let kept_there = tag.is_some_and(|tag| tag != Tag::State && keeps.contains(&tag));
        let changed = |stored: Option<&Stored>| -> Result<(Object, Changed), Refusal> {
            let mark = asked.is_the_mark();
            let mut object = match mark {
                true => visible(call, stored)?.clone(),
                false => owned(call, stored)?.clone(),
            };
            if mark && !(call.permissions).may_with_wrapped_keys(call.client, Wrapping::Trust) {
                let why = "which keys are trusted to wrap others is said with a permission of its \
                           own: wrapped_keys, trust";
                return Err(refusal(ResultReason::PermissionDenied, why));
            }
            if object.key.is_some() && dated {
                return Err(no_dates());
            }
            let (kept, now) = (attributes::read_all(&object)?, attributes::now());
            let state = attributes::state_at(object.state.known(), &kept, call.version, now);
            let had = (object.attributes.len(), attribute_bytes(&object.attributes));
            let left = attributes::apply(&mut object.attributes, &asked, &At { state, now })?;
            if left.value == Some(Given::QuantumSafe(true)) {
                attributes::quantum_safe(&attributes::read_all(&object)?)?;
            }
            if mark || tag == Some(Tag::CryptographicParameters) {
                let now = attributes::read_all(&object)?;
                if mark && key_block::is_trusted(&now) {
                    wrap::may_be_trusted(&object, &now, half_is_here)?;
                }
                if let Some(header) = key_block::of(&now).filter(|_| !mark) {
                    key_block::roles_agree(&now, &header)?;
                }
            }
            // One that has more, of when the limit was higher, may shrink.
            let has = (object.attributes.len(), attribute_bytes(&object.attributes));
            if has.0 > had.0 || has.1 > had.1 {
                room(&object.attributes, &self.settings)?;
            }
            Ok((object, left))
        };
        // The backend hears of it first, through the journal, and may
        // refuse (decision 0023).
        let there = match tag {
            Some(tag) if kept_there => match self.keyed(call, &id) {
                Ok(keyed) => keyed.then_some(tag),
                // The catalogue failed: nothing is done to the object.
                Err(refused) => return self.answer(call, &id, Err(refused)),
            },
            _ => None,
        };
        match there {
            Some(tag) => self.journal_attribute(&journal::Asked::of(call), &id, tag, changed)?,
            None => self.alter(call, &id, |stored| {
                let (object, _) = changed(stored)?;
                // An object has its key from the start, or never.
                let gone = || catalogue_refusal("the object changed meanwhile: ask again");
                (!(kept_there && object.key.is_some()))
                    .then_some(Some(object))
                    .ok_or_else(gone)
            })?,
        }
        call.answered(id.0);
        Ok(payload)
    }

    /// Every attribute of an object that has a value, as the version of `call` says them:
    /// what is kept with it ([`attributes::all`]), and since KMIP 3.0 its
    /// counters, "SHALL be present for Certificates, Certificate Requests,
    /// Private keys, Public keys and Symmetric keys" (section 4.13). Without what
    /// tells of a secret, where none may leave ([`attributes::untold`]).
    pub(super) fn said_of(&self, call: &Call<'_>, object: &Object) -> Result<Vec<Given>, Refusal> {
        let version = call.version;
        let mut said = attributes::all(object, version, attributes::now())?;
        // Who only says whether it is trusted is not told what its secret may be.
        if !call.gives_secrets || !call.permissions.sees(call.client, &object.owner) {
            attributes::untold(object.object_type, &mut said);
        }
        if version == Version::V3_0 && attributes::is_counted(object) {
            let counted = self.transact(|tx| tx.counted(call.tenant, &object.id));
            let counted = counted.map_err(|error| {
                log::error!("the counters of an object: {error}");
                catalogue_refusal("the catalogue is not available")
            })?;
            attributes::add_counters(&mut said, &counted);
        }
        Ok(said)
    }

    /// *Get Attribute List* (KMIP 2.1, section 6.1.21): the names of the
    /// attributes the object has, as the version of the request names
    /// them, each once.
    pub(super) fn get_attribute_list(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let id = GetAttributeListRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| named(call, request.unique_identifier));
        let id = match id {
            Ok(id) => id,
            Err(refused) => return self.refuse(call, refused),
        };
        let found = self.look(call, &id).and_then(|stored| {
            let said = self.said_of(call, &stored.object)?;
            let response = GetAttributeListResponse {
                unique_identifier: Identifier::Id(id.0.clone()),
                attribute_references: attributes::listed(&said, call.version),
                raw_ttlv: Raw::default(),
                raw_json: Raw::default(),
                raw_xml: Raw::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            };
            let failed = |_| catalogue_refusal("the server failed");
            let payload = response.encode(call.version).map_err(failed)?;
            match call.fits(&payload) {
                true => Ok(payload),
                false => Err(too_large()),
            }
        });
        let payload = self.answer(call, &id, found)?;
        call.answered(id.0);
        Ok(payload)
    }

    /// *Check* (KMIP 2.1, section 6.1.7): whether the object may be used
    /// as the request says. If it may, its *Unique Identifier*; if not,
    /// "the server empties the ID Placeholder and does not return the
    /// Unique Identifier".
    ///
    /// The specification has a failed *Check* answer what it was refused
    /// for in its payload. A batch item that fails has no payload (section
    /// 9.2, and the test cases BL-M-2 and BL-M-3): the reason says which
    /// of the three it was.
    pub(super) fn check(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = CheckRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| Ok((named(call, request.unique_identifier.clone())?, request)));
        let (id, request) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let found = self.look(call, &id).and_then(|stored| {
            self.checked(&stored.object, &request)?;
            let identifier = identifier(&id, call.version)?;
            match call.fits(std::slice::from_ref(&identifier)) {
                true => Ok(vec![identifier]),
                false => Err(too_large()),
            }
        });
        let found = self.answer(call, &id, found);
        match found.is_ok() {
            true => call.answered(id.0),
            false => *call.placeholder = None,
        }
        found
    }

    /// Whether an object may be used as a *Check* says: what it asks of
    /// the three it may name, and nothing else.
    fn checked(&self, object: &Object, request: &CheckRequest) -> Result<(), Refusal> {
        let kept = attributes::read_all(object)?;
        if let Some(asked) = request.cryptographic_usage_mask {
            // Section 6.1.7.1, *Illegal Object Type*: "Check cannot be
            // performed on this object type".
            let mask = first!(kept, CryptographicUsageMask).ok_or_else(|| {
                let why = "the object has no Cryptographic Usage Mask to check";
                refusal(ResultReason::IllegalObjectType, why)
            })?;
            if !mask.contains(asked) {
                let why = "the Cryptographic Usage Mask of the object does not allow it";
                return Err(refusal(
                    ResultReason::IncompatibleCryptographicUsageMask,
                    why,
                ));
            }
        }
        // Section 4.59: an object without *Usage Limits* is used without
        // limit.
        if let Some((asked, limits)) = request.usage_limits_count.zip(first!(kept, UsageLimits))
            && limits.count.unwrap_or(limits.total) < asked
        {
            let why = "the Usage Limits of the object do not allow that much";
            return Err(refusal(ResultReason::UsageLimitExceeded, why));
        }
        // The table of errors of *Check* has no reason for a lease: the
        // client "is not allowed to perform the specified operation".
        let longest = first!(kept, LeaseTime).unwrap_or(self.settings.lease_time);
        if request.lease_time.is_some_and(|asked| asked > longest) {
            let why = "the server gives no lease that long";
            return Err(refusal(ResultReason::PermissionDenied, why));
        }
        Ok(())
    }
}
