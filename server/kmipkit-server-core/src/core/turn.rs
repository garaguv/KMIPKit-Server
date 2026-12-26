//! The turn of the changes that lose to each other.
//!
//! PostgreSQL finds out what a transaction read by whole pages of an index,
//! and every creation reads the page of the open rows of the journal, that of
//! its last rows and, for the foreign key of its attributes, one of the
//! objects, which on a small catalogue is the same for all. So two creations
//! at once lose to each other though they have nothing in common, and of many
//! only one is saved: those that lose, tried again at once, lose again.
//!
//! A change that loses takes the turn and keeps it until it is over, and a
//! change that begins meanwhile waits for it. What only reads, or only writes
//! lines of the audit trail, does not wait. **The turn protects nothing**: the
//! isolation of the catalogue does (decision 0012), also between servers, whose
//! turns are apart. So nobody waits for it for ever.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The longest wait for the turn. After it a change goes on without: the
/// catalogue is not answering, and each has to find out by itself.
const MOST: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct Turns {
    taken: Mutex<bool>,
    left: Condvar,
}

impl Turns {
    /// For a change that begins: at once, unless another has the turn.
    pub(super) fn begin(&self) -> Turn<'_> {
        let mut turn = Turn {
            turns: self,
            mine: false,
        };
        if *self.lock() {
            turn.take();
        }
        turn
    }

    fn lock(&self) -> MutexGuard<'_, bool> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a change has while it lasts: the turn, or nothing.
pub(super) struct Turn<'a> {
    turns: &'a Turns,
    mine: bool,
}

impl Turn<'_> {
    /// Waits for the turn, if it does not have it.
    pub(super) fn take(&mut self) {
        if self.mine {
            return;
        }
        let taken = self.turns.lock();
        let waited = self
            .turns
            .left
            .wait_timeout_while(taken, MOST, |taken| *taken);
        let (mut taken, _) = waited.unwrap_or_else(PoisonError::into_inner);
        self.mine = !*taken;
        *taken = true;
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if self.mine {
            *self.turns.lock() = false;
            self.turns.left.notify_one();
        }
    }
}
