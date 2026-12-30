//! What a tenant remembers of a key when its object is gone (decision 0118): which half of it
//! came first, and whether it was compromised.
//!
//! - **It is written with the object**, by the catalogue and whatever the operation
//!   ([`Object::remembered`], [`Transaction::insert_object`]): no operation has to think of it,
//!   and none can leave it out. There a key whose other half is or was here, on the other side,
//!   is refused.
//! - **It is asked when a private key opens something**, in the one place through which every use
//!   of a key goes ([`Core::may_use`]).
//!
//! [`Transaction::insert_object`]: crate::store::Transaction::insert_object

use std::sync::atomic::Ordering;
use std::time::Instant;

use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::s2c::Refusal;
use kmipkit::spec::{ObjectType, ResultReason, State};
use kmipkit_plugin::{Context, ObjectId};

use super::journal::{own_request, passing};
use super::operations::refusal;
use super::{Core, attributes, catalogue_refusal, key_block, material};
use crate::door::Call;
use crate::store::{Half, KeyFact, Object, Remembered, SearchKey, Store as _, StoreError};

/// How many objects are marked at a time.
const PAGE: u32 = 500;

impl Object {
    /// What this object says that is to be remembered when it is gone: of its key or, of a
    /// certificate that this server signed, of itself too.
    pub fn remembered(&self) -> Vec<Remembered> {
        let hash_in = |name: &str| {
            let row = self.attributes.iter().find(|row| row.name == name)?;
            match &row.key {
                SearchKey::Text(hash) => Some(hash.clone()),
                _ => None,
            }
        };
        let compromised = matches!(
            self.state.known(),
            Some(State::Compromised | State::DestroyedCompromised)
        );
        let of_the_key = |half| {
            let hash = hash_in(attributes::PUBLIC_KEY_HASH_ROW);
            let said = hash.map(|hash| Remembered {
                hash,
                half,
                revoked: compromised,
            });
            said.into_iter().collect::<Vec<_>>()
        };
        let mut all = match self.object_type.known() {
            Some(ObjectType::PrivateKey) => of_the_key(Some(Half::Private)),
            Some(ObjectType::PublicKey) => {
                let trusted = self.attributes.iter().any(|row| {
                    row.name == key_block::TRUSTED_ROW && row.key == SearchKey::Number(1)
                });
                of_the_key(trusted.then_some(Half::Trusted))
            }
            Some(ObjectType::Certificate) => {
                let revoked = |row: &crate::store::Attribute| {
                    [
                        "Revocation Reason",
                        "Deactivation Reason",
                        "Compromise Date",
                    ]
                    .contains(&&row.name[..])
                };
                let revoked = compromised || self.attributes.iter().any(revoked);
                let rows = [
                    (attributes::SIGNED_HERE_ROW, revoked),
                    (attributes::SIGNED_KEY_HASH_ROW, compromised),
                ];
                let said = rows.into_iter().filter_map(|(name, revoked)| {
                    let hash = hash_in(name)?;
                    Some(Remembered {
                        hash,
                        half: None,
                        revoked,
                    })
                });
                said.collect()
            }
            // A part, and the key that parts made: joined again they would give what was compromised.
            Some(ObjectType::SplitKey | ObjectType::SymmetricKey) => {
                let hash = hash_in(attributes::SPLIT_KEY_HASH_ROW);
                let said = hash.map(|hash| Remembered {
                    hash,
                    half: None,
                    revoked: compromised,
                });
                said.into_iter().collect()
            }
            _ => Vec::new(),
        };
        all.retain(|one| one.half.is_some() || one.revoked);
        all
    }
}

/// The refusal of a key whose other half is on the other side: it does not say whose that is.
/// `trusts`: the request says that a public key is trusted, and does not bring a private one.
pub(super) fn other_half(trusts: bool) -> Refusal {
    match trusts {
        true => refusal(
            ResultReason::InvalidAttributeValue,
            "the private key of this one is or was in this server: a key leaves for another place",
        ),
        false => refusal(
            ResultReason::PermissionDenied,
            "the public half of this key is or was trusted to wrap keys that leave this server, so \
             the private one does not come into it",
        ),
    }
}

impl Core {
    /// What the tenant remembers of the key or the certificate with this mark.
    pub(super) fn fact(&self, call: &Call<'_>, mark: &Given) -> Result<KeyFact, Refusal> {
        let failed = |why: &dyn std::fmt::Display| {
            log::error!("request {}: the catalogue: {why}", call.correlation);
            catalogue_refusal("the catalogue is not available")
        };
        let Some(hash) = attributes::hash_of(mark) else {
            return Err(failed(&"a mark with no hash"));
        };
        let known = self.transact(|tx| tx.key_fact(call.tenant, hash));
        known.map_err(|error| failed(&error))
    }

    /// Refuses to open anything with a private key whose public half was trusted to take keys
    /// out, or with one of which nobody knows which its public half is.
    pub(super) fn may_open(
        &self,
        call: &Call<'_>,
        object: &Object,
        kept: &[Given],
    ) -> Result<(), Refusal> {
        let mark = match attributes::public_key_mark(kept) {
            Some(mark) => Some(mark.clone()),
            // The backend did not say it when they were given. Not before all the public ones
            // have theirs: this one would be taken for a key that nobody trusted the half of.
            None if self.marked.load(Ordering::SeqCst) => self
                .mark(call.tenant, &object.id, &mut true)
                .unwrap_or_default(),
            None => None,
        };
        let half = match &mark {
            Some(mark) => self.fact(call, mark)?.half,
            None => None,
        };
        match half {
            Some(Half::Private) => Ok(()),
            _ => Err(refusal(
                ResultReason::PermissionDenied,
                "nothing is opened with this private key: its public half was trusted to wrap keys \
                 that leave this server, or the backend does not say which it is",
            )),
        }
    }

    /// Gives its mark to each key and certificate that has none, before the server attends
    /// ([`look_whether_restored`](Core::look_whether_restored)): those of a catalogue from before there was one. What is
    /// not marked now, because its backend does not say it, is asked again when it is used, and until then opens
    /// nothing.
    ///
    /// # Errors
    ///
    /// The catalogue failed, and there may be keys with no mark that nobody knows of.
    pub(super) fn mark_all(&self) -> Result<(), StoreError> {
        let tenants = self.store.tenants()?;
        let (mut marked, mut left) = (0_u64, 0_u64);
        // One that did not answer once is not waited for again: its keys are asked for when they are used.
        let mut answers = !self.gate.is_down();
        let tenants = tenants.iter().filter(|tenant| tenant.closed.is_none());
        // The public ones first: of a key that has both halves here, one of them trusted, what
        // left is not opened.
        let kinds = [
            ObjectType::PublicKey,
            ObjectType::Certificate,
            ObjectType::PrivateKey,
        ];
        for (tenant, kind) in tenants.flat_map(|tenant| kinds.map(|kind| (tenant, kind))) {
            let mut after: Option<ObjectId> = None;
            loop {
                let after_it = after.as_ref();
                let page = (self.store).with_no_hash(&tenant.name, kind, after_it, PAGE)?;
                let Some(last) = page.last() else {
                    break;
                };
                after = Some(last.clone());
                for id in &page {
                    match self.mark(&tenant.name, id, &mut answers) {
                        Ok(Some(_)) => marked += 1,
                        // It is on the other side, or somebody took it away.
                        Ok(None) | Err(StoreError::OtherHalf | StoreError::NotFound) => left += 1,
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        if marked + left > 0 {
            log::info!(
                "{marked} keys and certificates have now the hash of their public key; of {left} it \
                 is not known, and a private key among them opens nothing"
            );
        }
        Ok(())
    }

    /// Gives an object the mark of its key, and what goes with it: from the catalogue, or from the
    /// backend if the object is a private key. `None`: nobody says it, or its other half is on
    /// the other side.
    ///
    /// `answers`: whether the backend does. If not it is not asked, and this says when it did not.
    fn mark(
        &self,
        tenant: &str,
        id: &ObjectId,
        answers: &mut bool,
    ) -> Result<Option<Given>, StoreError> {
        let Some(stored) = self.transact(|tx| tx.object(tenant, id))? else {
            return Ok(None);
        };
        let marks = match stored.object.keyed() {
            Some(_) if stored.object.object_type == ObjectType::PrivateKey && !*answers => {
                return Ok(None);
            }
            Some((label, key)) if stored.object.object_type == ObjectType::PrivateKey => {
                let deadline = Instant::now() + self.settings.call_timeout;
                let context = Context::new(own_request(), deadline);
                let facts = self.gate.call(deadline, |backend| {
                    backend.describe_key(&context, &label, &key)
                });
                *answers = !facts.as_ref().is_err_and(|error| passing(error.kind));
                let marked = facts.ok().as_ref().and_then(material::marked_by_its_facts);
                marked.into_iter().collect()
            }
            _ => material::marks_of(&stored.object),
        };
        let Some(mark) = marks.first().cloned() else {
            return Ok(None);
        };
        let saved = self.change(|tx| {
            let Some(mut stored) = tx.object(tenant, id)? else {
                return Err(StoreError::NotFound);
            };
            for mark in &marks {
                attributes::set(&mut stored.object.attributes, mark)
                    .map_err(|refused| StoreError::Invalid(refused.message))?;
            }
            tx.replace_object(tenant, stored.version, &stored.object)
        });
        match saved {
            Ok(()) => Ok(Some(mark)),
            Err(error) => {
                log::warn!("the object {} has no mark of its key: {error}", id.0);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names of the rows are written in the catalogue and in its statements.
    #[test]
    fn the_rows_have_the_names_that_are_looked_for() {
        let hash = [7; 32];
        let row = |given: &Given| attributes::kept(given).unwrap();
        let mark = row(&attributes::of_public_key(&hash));
        assert_eq!(mark.name, attributes::PUBLIC_KEY_HASH_ROW);
        let signed = row(&attributes::signed_key(&hash));
        assert_eq!(signed.name, attributes::SIGNED_KEY_HASH_ROW);
        let trusted = row(&key_block::trusted());
        assert_eq!(trusted.name, key_block::TRUSTED_ROW);
        assert_eq!(trusted.key, SearchKey::Number(1));
    }

    /// A key of the backend is used in the few files that ask for it through `may_use`, or that
    /// have a reason here. Another that does it is to be looked at: does it open anything?
    #[test]
    fn a_key_of_the_backend_is_used_where_it_is_asked_whether_it_opens() {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/src/core");
        let mut found = Vec::new();
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            // Not those of a public key, nor of one that is destroyed.
            let uses_it = text.match_indices("key_of(").any(|(at, _)| {
                let before = &text[..at];
                !before.ends_with(|letter: char| letter.is_ascii_alphanumeric() || letter == '_')
            });
            if uses_it && !path.ends_with("facts.rs") {
                found.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        found.sort();
        assert_eq!(
            found,
            [
                // The key of an authority, that signs; and what a private key is.
                "certify.rs",
                "crypt.rs",
                "derive.rs",
                "kem.rs",
                "oaep.rs",
                "signing.rs",
                // The parts of a key, which are joined and open nothing.
                "split.rs",
                // Its own key, that leaves.
                "wrap.rs",
            ]
        );
    }
}
