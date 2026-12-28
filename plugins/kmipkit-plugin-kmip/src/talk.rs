//! One call of the contract: the requests it is made of, and what they mean
//! together.

use kmipkit_plugin::kmipkit::client::{CallOptions, PooledClient};
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, Name, RevocationReason};
use kmipkit_plugin::kmipkit::protocol::objects::ManagedObject;
use kmipkit_plugin::kmipkit::protocol::operations::Operation;
use kmipkit_plugin::kmipkit::spec::{CryptographicUsageMask, RevocationReasonCode, State};
use kmipkit_plugin::{BackendError, Context, ErrorKind, KeyClass, KeyFacts, ObjectId};

use crate::failure::{error, failure, unsupported};
use crate::keys::{self, Reference, Seen};

/// A connection, the deadline, and whether the call has changed something
/// in the other server yet.
pub(crate) struct Talk<'a> {
    pub client: PooledClient,
    ctx: &'a Context<'a>,
    pub changed: bool,
    /// What an *Invalid Field* of the other server means in this call.
    pub field: ErrorKind,
}

impl<'a> Talk<'a> {
    pub fn new(client: PooledClient, ctx: &'a Context<'a>) -> Talk<'a> {
        Talk {
            client,
            ctx,
            changed: false,
            field: ErrorKind::UnsupportedParameters,
        }
    }

    /// Sends a request, with what is left of the deadline as its limit.
    ///
    /// `changes`: it asks for a change of the other server. From then on a
    /// failure of this call is an outcome nobody knows.
    fn send<O: Operation>(
        &mut self,
        request: &O,
        changes: bool,
    ) -> Result<O::Response, BackendError> {
        let left = self.ctx.remaining();
        if left.is_zero() {
            let kind = match self.changed {
                true => ErrorKind::OutcomeUnknown,
                false => ErrorKind::Unavailable,
            };
            return Err(error(kind, "the deadline passed during the call"));
        }
        // The number the audit of this server has, for that of the other.
        let options = CallOptions::new()
            .timeout(Some(left))
            .client_correlation_value(self.ctx.request.to_string());
        match self.client.send_with(request, &options) {
            Ok(answer) => {
                self.changed |= changes;
                Ok(answer)
            }
            Err(failed) => Err(failure(&failed, self.changed, changes, self.field)),
        }
    }

    pub fn ask<O: Operation>(&mut self, request: &O) -> Result<O::Response, BackendError> {
        self.send(request, false)
    }

    pub fn change<O: Operation>(&mut self, request: &O) -> Result<O::Response, BackendError> {
        self.send(request, true)
    }

    /// The object with this identifier. `None`: it is not a key of the
    /// contract.
    fn read(&mut self, uid: &str) -> Result<Option<Seen>, BackendError> {
        let request = self.client.get_attributes(uid).into_request();
        let answer = self.ask(&request)?;
        keys::seen(uid, answer.attributes)
    }

    /// The object, with its public key if it is of a pair. If the public
    /// object is gone the private one is still a key: `destroy` was cut
    /// between the two, and what looks for it by its name must find it. So it
    /// is if this side does not read the public one, as one of Ed25519 or, with
    /// an older OpenSSL, of ML-KEM: one key does not hide the others.
    pub fn whole(&mut self, uid: &str) -> Result<Option<Seen>, BackendError> {
        let Some(mut seen) = self.read(uid)? else {
            return Ok(None);
        };
        let Some(public) = seen.reference.public_uid.clone() else {
            return Ok(Some(seen));
        };
        let request = self.client.get(public.as_str()).into_request();
        match self.ask(&request) {
            Ok(answer) => {
                let read = keys::public_key(&answer.object);
                _ = read.and_then(|spki| seen.set_public_key(spki));
                Ok(Some(seen))
            }
            Err(gone) if gone.kind == ErrorKind::KeyNotFound => Ok(Some(seen)),
            Err(_) if self.is_gone(&public) => Ok(Some(seen)),
            Err(failed) => Err(failed),
        }
    }

    /// The facts of a key the server has a reference of: the public key is
    /// in it.
    pub fn facts(&mut self, reference: &Reference) -> Result<KeyFacts, BackendError> {
        let mut seen = self.read(&reference.uid)?.ok_or_else(|| {
            let why = "the object of the other server is not a key";
            error(ErrorKind::Internal, why)
        })?;
        if let Some(spki) = &reference.public_key {
            seen.set_public_key(spki.clone())?;
        }
        Ok(seen.facts)
    }

    /// The identifiers of the objects that have an attribute.
    pub fn located(&mut self, with: &Attribute) -> Result<Vec<String>, BackendError> {
        let mut uids = Vec::new();
        loop {
            let locate = self.client.locate().attribute(with.clone());
            let mut request = locate.into_request();
            request.offset_items = i32::try_from(uids.len()).ok().filter(|had| *had > 0);
            let answer = self.ask(&request)?;
            let got = answer.unique_identifiers.len();
            uids.extend(answer.unique_identifiers.iter().map(ToString::to_string));
            // A server may give fewer than it has, and says how many there
            // are in all (KMIP 2.1, section 6.1.28). One that does not say
            // it gave them.
            let all = answer
                .located_items
                .and_then(|all| usize::try_from(all).ok());
            if got == 0 || all.is_none_or(|all| uids.len() >= all) {
                return Ok(uids);
            }
        }
    }

    /// Every key that has this name, and is not destroyed.
    pub fn named(&mut self, id: &ObjectId) -> Result<Vec<Seen>, BackendError> {
        let mut found = Vec::new();
        for uid in self.located(&Attribute::Name(Name::new(id.0.as_str())))? {
            // Each is read, and kept only if it has the name: what
            // `find_key` gives, the server destroys, and a server may
            // ignore what it does not index.
            match self.whole(&uid) {
                Ok(seen) => found.extend(seen.filter(|seen| seen.is_named(id))),
                // Destroyed, or gone since the Locate.
                Err(gone) if gone.kind == ErrorKind::KeyNotFound => {}
                Err(other) => return Err(other),
            }
        }
        Ok(found)
    }

    /// Destroys the two objects of a key, or its one.
    ///
    /// The public one first: if this is cut between the two, the private
    /// one is still there with its name, and whoever finds it destroys what
    /// is left. The other way nothing would find the public one again.
    pub fn destroy(&mut self, reference: &Reference) -> Result<(), BackendError> {
        // A KMIP server does not destroy a key that is Active (KMIP 2.1,
        // section 6.1.14). It is asked before the public object goes.
        match self.read(&reference.uid) {
            Ok(seen) => {
                let state = |kept: &Attribute| match kept {
                    Attribute::State(state) => *state == State::Active,
                    _ => false,
                };
                if seen.is_some_and(|seen| seen.facts.kept.iter().any(state)) {
                    let why = "the key is Active in the other server";
                    return Err(error(ErrorKind::WrongState, why));
                }
            }
            // A repeat: the public object may be there still.
            Err(gone) if gone.kind == ErrorKind::KeyNotFound => {}
            Err(other) => return Err(other),
        }
        let Some(public) = &reference.public_uid else {
            return self.discard(&reference.uid);
        };
        match self.discard(public) {
            // Nobody uses it there, but it may be Active: some servers
            // activate the two of a pair together.
            Err(active) if active.kind == ErrorKind::WrongState => {
                self.revoke(
                    public,
                    RevocationReason::new(RevocationReasonCode::Unspecified),
                    None,
                )?;
                self.discard(public)?;
            }
            other => other?,
        }
        self.discard(&reference.uid)
    }

    /// Destroys one object. One that is not there is a repeat, and not an
    /// error; a KMIP server keeps the record of one it destroyed, and may
    /// refuse to do it again.
    fn discard(&mut self, uid: &str) -> Result<(), BackendError> {
        let request = self.client.destroy(uid).into_request();
        match self.change(&request) {
            Ok(_) => Ok(()),
            Err(gone) if gone.kind == ErrorKind::KeyNotFound => Ok(()),
            Err(_) if self.is_gone(uid) => Ok(()),
            Err(failed) => Err(failed),
        }
    }

    /// Whether the other server says that it has no such key, or that it
    /// destroyed it: an answer that holds whatever happened before in the
    /// call.
    pub fn is_gone(&mut self, uid: &str) -> bool {
        let changed = std::mem::replace(&mut self.changed, false);
        let read = self.read(uid);
        self.changed = changed;
        matches!(read, Err(gone) if gone.kind == ErrorKind::KeyNotFound)
    }

    pub fn revoke(
        &mut self,
        uid: &str,
        reason: RevocationReason,
        compromised_at: Option<i64>,
    ) -> Result<(), BackendError> {
        let mut request = self.client.revoke(uid, reason).into_request();
        request.compromise_occurrence_date = compromised_at;
        self.change(&request).map(drop)
    }

    /// Registers the public key of somebody else, in use already and with no
    /// name, to be used once: its identifier there. It is no change of the
    /// contract, so what fails after it did nothing.
    pub fn lend(&mut self, object: ManagedObject) -> Result<String, BackendError> {
        let mut request = self.client.register(object).into_request();
        let usage = CryptographicUsageMask::KEY_AGREEMENT | CryptographicUsageMask::WRAP_KEY;
        request.attributes = vec![Attribute::CryptographicUsageMask(usage)];
        let lent = self.change(&request)?.unique_identifier.to_string();
        self.changed = false;
        let request = self.client.activate(lent.as_str()).into_request();
        let active = self.change(&request);
        self.changed = false;
        match active {
            Ok(_) => Ok(lent),
            Err(failed) => {
                let _ = self.take_back(&lent);
                Err(failed)
            }
        }
    }

    /// Destroys what was [`lent`](Talk::lend).
    pub fn take_back(&mut self, uid: &str) -> Result<(), BackendError> {
        let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
        // One that is not Active yet is destroyed as it is.
        let _ = self.revoke(uid, reason, None);
        self.discard(uid)
    }

    /// Looks at a key that was just made, and undoes it if it is not what
    /// was asked for. If that fails too, nobody knows what the other server
    /// has: this server finds it by its name, and destroys it.
    pub fn made(&mut self, made: Reference, asked: &Asked<'_>) -> Result<Seen, BackendError> {
        let look = |talk: &mut Self| {
            let not = |what: &str| unsupported(format!("the other server made a key {what}"));
            let seen = talk.read(&made.uid)?;
            let mut seen = seen.ok_or_else(|| not("that is not a key"))?;
            let public = seen.reference.public_uid.take().or(made.public_uid.clone());
            seen.reference.public_uid.clone_from(&public);
            let spki = match (&made.public_key, public) {
                (Some(spki), _) => Some(spki.clone()),
                (None, Some(public)) => {
                    let request = talk.client.get(public).into_request();
                    Some(keys::public_key(&talk.ask(&request)?.object)?)
                }
                (None, None) => None,
            };
            if let Some(spki) = spki {
                seen.set_public_key(spki)?;
            }
            if seen.facts.extractable && !asked.extractable {
                return Err(not("that can leave it, or does not say that it cannot"));
            }
            let spec = &seen.facts.spec;
            let is_it = match asked.spec.class {
                KeyClass::Symmetric | KeyClass::Private => *spec == *asked.spec,
                class => spec.class == class,
            };
            match is_it {
                true => Ok(seen),
                false => Err(not(&format!("of another kind: {spec:?}"))),
            }
        };
        let failed = match look(self) {
            Ok(seen) => return Ok(seen),
            Err(failed) => failed,
        };
        Err(match self.destroy(&made) {
            Ok(()) => {
                // Nothing is left of it, so nothing changed.
                let kind = match failed.kind {
                    ErrorKind::OutcomeUnknown => ErrorKind::Unavailable,
                    kind => kind,
                };
                error(kind, failed.detail)
            }
            Err(stays) => {
                let detail = format!("{}, and it was not undone: {}", failed.detail, stays.detail);
                error(ErrorKind::OutcomeUnknown, detail)
            }
        })
    }
}

/// What a key that is made has to be.
pub(crate) struct Asked<'a> {
    pub spec: &'a kmipkit_plugin::KeySpec,
    pub extractable: bool,
}
