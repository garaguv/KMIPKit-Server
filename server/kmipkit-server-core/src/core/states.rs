//! The changes of state a client asks for: *Activate*, *Deactivate* and
//! *Revoke*.
//!
//! The table of states is that of the attribute *State* (KMIP 2.0, section
//! 4.50; 2.1, section 4.57; 3.0, section 4.67). The transitions a date
//! makes are counted when the state is read (`attributes::state_at`); the
//! one *Destroy* makes is the journal's. The three here are decided by
//! [`activation`], [`deactivation`] and [`revocation`], which touch
//! nothing, and applied by [`Core::change_state`]:
//!
//! - In the catalogue alone, when the backend has no state of its own or
//!   the object has no key in it.
//! - Through the journal otherwise (`journal::state`): the backend first,
//!   and the catalogue only if it agrees; but a compromise is written in
//!   the catalogue at once, and the backend is told afterwards.

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute as Given, DeactivationReason, RevocationReason};
use kmipkit::protocol::operations::{ActivateRequest, DeactivateRequest, Payload, RevokeRequest};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{DeactivationReasonCode, ResultReason, RevocationReasonCode, State};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{ObjectId, StateChange};

use super::operations::{identifier, invalid, named, refusal, too_large};
use super::{Core, attributes, catalogue_refusal, journal};
use crate::door::{Call, seen};
use crate::store::{Object, Stored};

/// What a change of state does to an object.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Change {
    /// The state it leaves the object in.
    pub state: State,
    /// The attributes it sets, each of one value.
    pub set: Vec<Given>,
    /// What a backend with states of its own is told.
    pub tell: StateChange,
    /// Whether the catalogue changes before the backend is told, and
    /// whatever it answers: a compromise cuts the use of the key at once.
    pub at_once: bool,
}

impl Change {
    /// The object, changed.
    pub(super) fn apply(&self, object: &mut Object) -> Result<(), Refusal> {
        object.state = self.state.into();
        let set = |given| attributes::set(&mut object.attributes, given);
        self.set.iter().try_for_each(set)
    }
}

/// The answer to a change the table of states does not have: "Only the
/// transitions described above are permitted" (KMIP 2.1, section 4.57).
fn wrong(state: Option<State>, change: &str) -> Refusal {
    let state = state.map_or("of an unknown state".to_owned(), |state| {
        format!("{state:?}")
    });
    let why = format!("an object that is {state} is not {change}");
    refusal(ResultReason::WrongKeyLifecycleState, why)
}

/// *Activate* (KMIP 2.1 and 3.0, section 6.1.1): "The operation SHALL only
/// be performed on an object in the Pre-Active state and has the effect of
/// changing its state to Active, and setting its Activation Date to the
/// current date and time".
pub(super) fn activation(state: Option<State>, now: i64) -> Result<Change, Refusal> {
    match state {
        Some(State::PreActive) => Ok(Change {
            state: State::Active,
            set: vec![Given::ActivationDate(now), Given::LastChangeDate(now)],
            tell: StateChange::Activate,
            at_once: false,
        }),
        _ => Err(wrong(state, "activated")),
    }
}

/// *Deactivate* (KMIP 3.0, section 6.1.14), of an object that is Active: the
/// only state the table of states goes to Deactivated from.
///
/// "The Deactivation Date is set to the current date and time", unless the
/// request "specifies the date on which the deactivation occurred": one the
/// object was Active at, which is no later than now.
pub(super) fn deactivation(
    state: Option<State>,
    asked: &DeactivateRequest,
    attributes: &[Given],
    now: i64,
) -> Result<Change, Refusal> {
    let unspecified = || DeactivationReason {
        code: DeactivationReasonCode::Unspecified.into(),
        message: None,
    };
    let reason = asked.deactivation_reason.clone();
    let reason = reason.unwrap_or_else(unspecified);
    if reason.code.known().is_none() {
        let why = "unknown Deactivation Reason Code";
        return Err(refusal(ResultReason::InvalidField, why));
    }
    if state != Some(State::Active) {
        return Err(wrong(state, "deactivated"));
    }
    let date = asked.deactivation_date.unwrap_or(now);
    let since = attributes.iter().find_map(|attribute| match attribute {
        Given::ActivationDate(date) => Some(*date),
        _ => None,
    });
    if date > now || since.is_some_and(|since| date < since) {
        let why = "the Deactivation Date is not one the object was Active at";
        return Err(refusal(ResultReason::InvalidField, why));
    }
    let message = reason.message.clone();
    Ok(Change {
        state: State::Deactivated,
        set: vec![
            Given::DeactivationDate(date),
            Given::DeactivationReason(reason),
            Given::LastChangeDate(now),
        ],
        // The contract deactivates with this reason (`StateChange::Revoke`).
        tell: StateChange::Revoke {
            reason: RevocationReasonCode::Unspecified.into(),
            compromised_at: None,
            message,
        },
        at_once: false,
    })
}

/// What a *Revoke* asks.
pub(super) struct Revocation {
    /// The version of the request: the three do not revoke alike.
    pub version: Version,
    pub reason: Option<RevocationReason>,
    /// The *Compromise Occurrence Date* of the request.
    pub occurred: Option<i64>,
}

/// *Revoke*.
///
/// - **KMIP 2.0 (section 6.1.40) and 2.1 (section 6.1.44).** "If the
///   revocation reason is 'key compromise' or 'CA compromise', then the
///   object is placed into the 'compromised' state", with its *Compromise
///   Date* now and its *Compromise Occurrence Date* the one of the
///   request, or else the *Initial Date*. With any other reason "the
///   object is placed into the 'deactivated' state, and the Deactivation
///   Date is set to the current date and time", and a *Compromise
///   Occurrence Date* "SHALL NOT be specified".
/// - **KMIP 3.0 (section 6.1.51).** "The operation places the object into
///   the 'compromised' state", whatever the reason, and with no reason
///   "as though the Revocation Reason was specified as Unspecified". (To
///   deactivate, KMIP 3.0 has an operation of its own.)
///
/// From which states is the table's: to Compromised from Pre-Active,
/// Active or Deactivated; to Destroyed Compromised from Destroyed; to
/// Deactivated from Active alone.
pub(super) fn revocation(
    state: Option<State>,
    asked: &Revocation,
    attributes: &[Given],
    now: i64,
) -> Result<Change, Refusal> {
    let unspecified = || RevocationReason {
        code: RevocationReasonCode::Unspecified.into(),
        message: None,
    };
    let reason = asked.reason.clone().unwrap_or_else(unspecified);
    // A reason this server does not know may be a compromise: it is not
    // taken for one that is not.
    if reason.code.known().is_none() {
        let why = "unknown Revocation Reason Code";
        return Err(refusal(ResultReason::InvalidField, why));
    }
    let compromise = matches!(
        reason.code.known(),
        Some(RevocationReasonCode::KeyCompromise | RevocationReasonCode::CaCompromise)
    );
    let (code, message) = (reason.code, reason.message.clone());
    if asked.version == Version::V3_0 || compromise {
        let state = match state {
            Some(State::PreActive | State::Active | State::Deactivated) => State::Compromised,
            Some(State::Destroyed) => State::DestroyedCompromised,
            _ => return Err(wrong(state, "revoked")),
        };
        let initial = attributes.iter().find_map(|attribute| match attribute {
            Given::InitialDate(date) => Some(*date),
            _ => None,
        });
        let occurred = asked.occurred.or(initial);
        let mut set = vec![Given::CompromiseDate(now)];
        set.extend(occurred.map(Given::CompromiseOccurrenceDate));
        set.extend([Given::RevocationReason(reason), Given::LastChangeDate(now)]);
        // The contract names the state by the reason, as KMIP 2.x does
        // (`StateChange::Revoke`): a backend is told of a compromise, so
        // that it goes where the catalogue is. The reason the client gave
        // is the one the catalogue keeps (`docs/contract-notes.md`).
        let code = match compromise {
            true => code,
            false => RevocationReasonCode::KeyCompromise.into(),
        };
        let tell = StateChange::Revoke {
            reason: code,
            compromised_at: occurred,
            message,
        };
        return Ok(Change {
            state,
            set,
            tell,
            at_once: true,
        });
    }
    if asked.occurred.is_some() {
        let why = "a Compromise Occurrence Date is for a compromise, and the reason is another";
        return Err(refusal(ResultReason::InvalidField, why));
    }
    match state {
        Some(State::Active) => Ok(Change {
            state: State::Deactivated,
            set: vec![
                Given::DeactivationDate(now),
                Given::RevocationReason(reason),
                Given::LastChangeDate(now),
            ],
            tell: StateChange::Revoke {
                reason: code,
                compromised_at: None,
                message,
            },
            at_once: false,
        }),
        _ => Err(wrong(state, "deactivated")),
    }
}

impl Core {
    /// Changes the state of the object a client names, as `decide` says
    /// for the state it is in now and the attributes it has.
    fn change_state(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        decide: impl Fn(Option<State>, &[Given], i64) -> Result<Change, Refusal>,
    ) -> Result<(), Refusal> {
        let (permissions, client, version) = (call.permissions, call.client, call.version);
        let wanted = |stored: Option<&Stored>| {
            let found = stored.map(|stored| (stored.object.owner.as_str(), &stored.object));
            let object = seen(permissions, client, found)?;
            let (kept, now) = (attributes::read_all(object)?, attributes::now());
            let state = attributes::state_at(object.state.known(), &kept, version, now);
            Ok((decide(state, &kept, now)?, object.clone()))
        };
        // A backend with states of its own is told of every change of a
        // key it has (the contract, `set_state`). A key is never given to
        // an object that had none, so what is read here still holds when
        // the change is made; one that is destroyed meanwhile is seen then.
        let of_the_backend = self.keeps_state()
            && match self.keyed(call, id) {
                Ok(keyed) => keyed,
                // The catalogue failed: nothing is done to the object.
                Err(refused) => return self.answer(call, id, Err(refused)),
            };
        if of_the_backend {
            let wanted = |stored: Option<&Stored>| {
                let (change, object) = wanted(stored)?;
                let gone = || catalogue_refusal("the object changed meanwhile: ask again");
                let key = object.keyed().ok_or_else(gone)?;
                Ok((change, key))
            };
            return self.journal_state(&journal::Asked::of(call), id, wanted);
        }
        self.alter(call, id, |stored| {
            let (change, mut object) = wanted(stored)?;
            change.apply(&mut object)?;
            Ok(Some(object))
        })
    }

    /// The *Unique Identifier* a change of state answers, asked whether it
    /// fits before anything changes.
    pub(super) fn answer_of_a_change(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let identifier = identifier(id, call.version)?;
        match call.fits(std::slice::from_ref(&identifier)) {
            true => Ok(vec![identifier]),
            false => Err(too_large()),
        }
    }

    /// *Activate*.
    pub(super) fn activate(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = ActivateRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| named(call, request.unique_identifier))
            .and_then(|id| Ok((self.answer_of_a_change(call, &id)?, id)));
        let (payload, id) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        self.change_state(call, &id, |state, _, now| activation(state, now))?;
        call.answered(id.0);
        Ok(payload)
    }

    /// *Deactivate*.
    pub(super) fn deactivate(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = DeactivateRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|asked| {
                let id = named(call, Some(asked.unique_identifier.clone()))?;
                Ok((self.answer_of_a_change(call, &id)?, id, asked))
            });
        let (payload, id, asked) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        self.change_state(call, &id, |state, kept, now| {
            deactivation(state, &asked, kept, now)
        })?;
        call.answered(id.0);
        Ok(payload)
    }

    /// *Revoke*.
    pub(super) fn revoke(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = RevokeRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                let id = named(call, request.unique_identifier)?;
                let asked = Revocation {
                    version: call.version,
                    reason: request.revocation_reason,
                    occurred: request.compromise_occurrence_date,
                };
                Ok((self.answer_of_a_change(call, &id)?, id, asked))
            });
        let (payload, id, asked) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        self.change_state(call, &id, |state, kept, now| {
            revocation(state, &asked, kept, now)
        })?;
        call.answered(id.0);
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use State::{Active, Compromised, Deactivated, Destroyed, DestroyedCompromised, PreActive};

    use super::*;

    const ALL: [State; 6] = [
        PreActive,
        Active,
        Deactivated,
        Compromised,
        Destroyed,
        DestroyedCompromised,
    ];

    fn asked(version: Version, code: Option<RevocationReasonCode>) -> Revocation {
        let reason = code.map(|code| RevocationReason {
            code: code.into(),
            message: Some("a laptop was stolen".to_owned()),
        });
        Revocation {
            version,
            reason,
            occurred: None,
        }
    }

    /// Where each state goes, or `None` for *Wrong Key Lifecycle State*.
    fn table(change: impl Fn(State) -> Result<Change, Refusal>) -> Vec<Option<State>> {
        let to = |from| match change(from) {
            Ok(change) => Some(change.state),
            Err(refused) => {
                assert_eq!(refused.reason, ResultReason::WrongKeyLifecycleState);
                None
            }
        };
        ALL.into_iter().map(to).collect()
    }

    #[test]
    fn activate_is_for_a_pre_active_object_and_no_other() {
        let to = table(|from| activation(Some(from), 7));
        assert_eq!(to, [Some(Active), None, None, None, None, None]);
        let change = activation(Some(PreActive), 7).unwrap();
        assert_eq!(
            change.set,
            [Given::ActivationDate(7), Given::LastChangeDate(7)]
        );
        assert_eq!(
            (change.tell, change.at_once),
            (StateChange::Activate, false)
        );
    }

    #[test]
    fn a_compromise_takes_any_object_that_is_not_compromised_already() {
        let compromised = [
            Some(Compromised),
            Some(Compromised),
            Some(Compromised),
            None,
            Some(DestroyedCompromised),
            None,
        ];
        use RevocationReasonCode::{CaCompromise, KeyCompromise, Superseded};
        for (version, code) in [
            (Version::V2_0, Some(KeyCompromise)),
            (Version::V2_1, Some(CaCompromise)),
            (Version::V3_0, Some(KeyCompromise)),
            // KMIP 3.0 revokes to Compromised whatever the reason, and
            // without one.
            (Version::V3_0, Some(Superseded)),
            (Version::V3_0, None),
        ] {
            let asked = asked(version, code);
            let to = table(|from| revocation(Some(from), &asked, &[], 7));
            assert_eq!(to, compromised, "{version} {code:?}");
            assert!(revocation(Some(Active), &asked, &[], 7).unwrap().at_once);
        }
    }

    #[test]
    fn another_reason_deactivates_an_active_object_in_2_x() {
        use RevocationReasonCode::{CessationOfOperation, Unspecified};
        for (version, code) in [
            (Version::V2_0, Unspecified),
            (Version::V2_1, CessationOfOperation),
        ] {
            let mut asked = asked(version, Some(code));
            let to = table(|from| revocation(Some(from), &asked, &[], 7));
            assert_eq!(to, [None, Some(Deactivated), None, None, None, None]);
            let change = revocation(Some(Active), &asked, &[], 7).unwrap();
            assert_eq!(change.set[0], Given::DeactivationDate(7));
            assert_eq!(
                change.set[1],
                Given::RevocationReason(asked.reason.clone().unwrap())
            );
            assert_eq!(change.set[2], Given::LastChangeDate(7));
            assert!(!change.at_once);
            // "SHALL NOT be specified for other Revocation Reason".
            asked.occurred = Some(3);
            let refused = revocation(Some(Active), &asked, &[], 7).unwrap_err();
            assert_eq!(refused.reason, ResultReason::InvalidField);
        }
    }

    #[test]
    fn a_compromise_has_its_dates_and_its_reason() {
        let mut asked = asked(Version::V2_1, Some(RevocationReasonCode::KeyCompromise));
        let reason = Given::RevocationReason(asked.reason.clone().unwrap());
        // The date of the request, or else the Initial Date, or else none.
        let kept = [Given::InitialDate(2)];
        let set = |asked: &Revocation, kept: &[Given]| {
            revocation(Some(Active), asked, kept, 7).unwrap().set
        };
        let dates = |occurred| {
            let occurred = Given::CompromiseOccurrenceDate(occurred);
            let last = Given::LastChangeDate(7);
            vec![Given::CompromiseDate(7), occurred, reason.clone(), last]
        };
        assert_eq!(set(&asked, &kept), dates(2));
        assert_eq!(set(&asked, &[]).len(), 3);
        asked.occurred = Some(5);
        assert_eq!(set(&asked, &kept), dates(5));
        let told = |asked: &Revocation| revocation(Some(Active), asked, &kept, 7).unwrap().tell;
        let compromise = StateChange::Revoke {
            reason: RevocationReasonCode::KeyCompromise.into(),
            compromised_at: Some(5),
            message: Some("a laptop was stolen".to_owned()),
        };
        assert_eq!(told(&asked), compromise);
        // A backend is told of a compromise when KMIP 3.0 makes one of
        // another reason: the contract has no other way to name the state.
        asked.version = Version::V3_0;
        asked.reason.as_mut().unwrap().code = RevocationReasonCode::Superseded.into();
        assert_eq!(told(&asked), compromise);
    }
}
