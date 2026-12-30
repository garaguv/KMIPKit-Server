//! A catalogue that was restored from a copy (docs/backup.md).
//!
//! The backend went on living after the copy was made, and what the journal
//! of the copy had open ended long ago, in a way the copy does not know: to
//! undo a creation of yesterday destroys a key that is in use today. So the
//! server holds such a catalogue: it performs no operation and settles
//! nothing, until it was compared with the backend and somebody accepted it.
//! Then what was open is closed, and the backend is told nothing.

use std::sync::atomic::Ordering;
use std::sync::{MutexGuard, PoisonError};

use super::Core;
use super::journal::{own_line, own_request};
use crate::store::{AuditLine, DEFAULT_TENANT, JournalEntry, Store as _, StoreError};

/// The operation of the line of the audit trail that says that a copy was
/// accepted.
pub const RESTORE: &str = "Restore";

/// What the journal says of what was open in the copy.
const NOTE: &str = "it was open in a copy that was restored: what the backend did is not known, \
                    and it is told nothing";

/// Whether the catalogue is held.
#[derive(Debug, Default)]
pub(super) struct Held {
    /// Why, if it is.
    why: Option<String>,
    /// Whether a comparison got to its end since.
    compared: bool,
}

impl Core {
    fn hold_of(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Why the server performs nothing, if its catalogue was restored from a
    /// copy and nobody has accepted it.
    pub fn held(&self) -> Option<String> {
        self.hold_of().why.clone()
    }

    /// The same, with whether a comparison got to its end since, without which
    /// it is not accepted.
    pub fn held_and_compared(&self) -> Option<(String, bool)> {
        let held = self.hold_of();
        Some((held.why.clone()?, held.compared))
    }

    /// Asks the catalogue whether it was restored: when the server starts,
    /// every few seconds whatever the backend does ([`Core::run`]), and before
    /// any row of the journal, because its PostgreSQL may go back, or another
    /// server accept it, while this one runs.
    pub(super) fn look_whether_restored(&self) -> Result<bool, StoreError> {
        let _alone = self.looking.lock().unwrap_or_else(PoisonError::into_inner);
        let mut why = self.store.restored()?;
        if why.is_some() {
            // It may be of before the marks.
            self.marked.store(false, Ordering::SeqCst);
        } else if !self.marked.load(Ordering::SeqCst) {
            // **Nothing is attended before**: a private key would be used with nobody knowing what its
            // public half was trusted for.
            match self.mark_all() {
                Ok(()) => self.marked.store(true, Ordering::SeqCst),
                Err(error) => {
                    why = Some(format!(
                        "it was not, and its keys have not the hash of their public half yet, which is \
                         tried again: {error}"
                    ));
                }
            }
        }
        let mut held = self.hold_of();
        match (&held.why, &why) {
            (None, Some(why)) => log::error!(
                "THE CATALOGUE WAS RESTORED from a copy: {why}. Nothing is performed, and the \
                 backend is told nothing, until it is compared with the backend and accepted: \
                 docs/backup.md"
            ),
            (Some(_), None) => log::info!("the catalogue that was restored is accepted"),
            _ => {}
        }
        if why != held.why {
            *held = Held {
                why,
                compared: false,
            };
        }
        Ok(held.why.is_some())
    }

    /// Holds a catalogue that did not say whether it was restored.
    pub(super) fn hold_unasked(&self, error: &StoreError) {
        let why = format!("nobody knows whether it was: {error}");
        log::warn!("the catalogue may have been restored from a copy: {why}");
        self.hold_of().why = Some(why);
    }

    /// A comparison that began while the catalogue was held for this reason
    /// got to its end.
    pub(super) fn compared_while_held(&self, since: &str) {
        let mut held = self.hold_of();
        held.compared |= held.why.as_deref() == Some(since);
    }

    /// Takes the catalogue that was restored as the one of the server: whoever
    /// administers it read the comparison and says yes. What was open in the
    /// journal of the copy is closed, and answered; the backend is not called.
    /// One transaction of the catalogue, with its lines of the audit trail.
    pub fn accept_restored(&self) -> Result<Vec<JournalEntry>, String> {
        let why = match &*self.hold_of() {
            Held { why: None, .. } => {
                return Err("the catalogue was not restored, or was accepted already".to_owned());
            }
            Held {
                compared: false, ..
            } => {
                return Err(
                    "it was not compared with the backend to the end since this server knows \
                     that it was restored: the command compare does"
                        .to_owned(),
                );
            }
            Held { why: Some(why), .. } => why.clone(),
        };
        let request = own_request();
        let accepted = self.transact(|tx| {
            let left = tx.accept_restored(NOTE)?;
            for entry in &left {
                let key = &entry.label().0;
                let line = own_line(request, entry, &format!("failed: {NOTE}. Its key: {key:?}"));
                tx.audit(&entry.tenant, &[line])?;
            }
            let line = AuditLine {
                request,
                client: None,
                user: None,
                door: None,
                operation: RESTORE.to_owned(),
                object: None,
                outcome: Some(format!(
                    "success: a catalogue restored from a copy is accepted, with {} operations \
                     that were open in it: {why}",
                    left.len()
                )),
            };
            tx.audit(DEFAULT_TENANT, &[line])?;
            Ok(left)
        });
        // Whatever it answered, the catalogue says what is true.
        let looked = self.look_whether_restored();
        match (accepted, looked) {
            (Ok(left), _) => Ok(left),
            (Err(StoreError::NotFound), _) => Err("somebody else accepted it already".to_owned()),
            (Err(error), Ok(false)) => Err(format!(
                "it is accepted, and what was open in it is in the audit trail: {error}"
            )),
            (Err(error), _) => Err(format!("the catalogue: {error}")),
        }
    }
}
