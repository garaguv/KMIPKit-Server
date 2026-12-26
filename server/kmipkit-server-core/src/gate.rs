//! The gate: the one plugin of the server, open, and every call to it.
//!
//! A server has one plugin (decision 0007) and opens it once. The gate
//! holds its backend and keeps the rules of the design that are the
//! core's (`docs/journal.md`, "The gate"):
//!
//! - never more calls at once than the backend said it takes
//!   ([`Capabilities::max_concurrent`]); a call that finds no room waits,
//!   and the wait counts towards its deadline;
//! - a call that is still waiting when a tenth of its time is left is
//!   answered here, and never reaches the backend;
//! - while the backend says it is down, requests are answered here too;
//! - the rules of [`checked`], whatever the plugin did in its `open`.
//!
//! Nothing here can cut a call short: the deadline is the backend's to keep
//! (decision 0003). A plugin in the process of the server may not keep it.
//! One in a process of its own always does: it is `kmipkit-server-grpc`
//! that waits for it, and stops at the deadline (decision 0030).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kmipkit_plugin::{Backend, BackendError, Capabilities, ErrorKind, Health, checked};

use crate::counts::Done;

mod counted;
#[cfg(feature = "testing")]
mod failing;
#[cfg(feature = "testing")]
pub use failing::{Cut, Cuts, FailingBackend, Stop};

/// The backend of the server, and the count of the calls inside it.
pub struct Gate {
    backend: Box<dyn Backend>,
    capabilities: Capabilities,
    /// How many calls are in the backend now.
    inside: Mutex<u32>,
    /// Told each time one of them leaves.
    left: Condvar,
    closed: Mutex<Closed>,
    /// The calls that were made.
    calls: Arc<Done>,
    /// How many wait for a place. It changes under the lock of `inside`.
    waiting: AtomicU64,
    /// The calls that were answered here because no place was left in time,
    /// and because the backend was down.
    no_room: AtomicU64,
    was_down: AtomicU64,
}

/// What the gate counts, for the metrics of the server.
pub struct Counts<'a> {
    /// The calls that were made, by function.
    pub calls: &'a Done,
    /// Those in the backend now.
    pub running: u64,
    /// Those that wait for a place.
    pub waiting: u64,
    /// Those that were not made because no place was left in time.
    pub no_room: u64,
    /// Those that were not made because the backend was down.
    pub down: u64,
}

/// Whether requests reach the backend.
#[derive(Default)]
struct Closed {
    /// Why they do not, while they do not: it said it was down, and the
    /// journal has not had its pass since.
    why: Option<String>,
    /// Whether it was down the last time it was asked.
    down: bool,
}

impl Gate {
    /// Around a backend that a plugin has just opened. It is wrapped in
    /// [`checked`] again: a plugin that forgot to is checked all the same,
    /// and one that did not loses nothing.
    pub fn new(backend: Box<dyn Backend>) -> Gate {
        let calls = Arc::new(counted::calls());
        let backend = Box::new(counted::Counted {
            inner: checked(backend),
            calls: Arc::clone(&calls),
        });
        Gate {
            capabilities: backend.capabilities(),
            backend,
            inside: Mutex::new(0),
            left: Condvar::new(),
            closed: Mutex::default(),
            calls,
            waiting: AtomicU64::new(0),
            no_room: AtomicU64::new(0),
            was_down: AtomicU64::new(0),
        }
    }

    /// What the backend said it can do, read once, when it was opened.
    pub fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// What it has counted.
    pub fn counts(&self) -> Counts<'_> {
        // The two under the lock: no call is in both or in none.
        let inside = lock(&self.inside);
        Counts {
            calls: &self.calls,
            running: u64::from(*inside),
            waiting: self.waiting.load(Relaxed),
            no_room: self.no_room.load(Relaxed),
            down: self.was_down.load(Relaxed),
        }
    }

    /// One call of a request to the backend, which must answer by
    /// `deadline`.
    ///
    /// Three answers are the gate's, and promise that the backend was not
    /// called:
    ///
    /// - [`Unavailable`](ErrorKind::Unavailable) while the backend is down;
    /// - [`NoSpace`](ErrorKind::NoSpace) when no call left its place in nine
    ///   tenths of the time, which a client reads as *Server Limit Exceeded*;
    /// - [`Unavailable`](ErrorKind::Unavailable) when the backend says it
    ///   takes no call at all.
    ///
    /// A plugin that panics is answered as
    /// [`OutcomeUnknown`](ErrorKind::OutcomeUnknown): nobody knows what it
    /// had done.
    pub fn call<T>(
        &self,
        deadline: Instant,
        call: impl FnOnce(&dyn Backend) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        self.closed()?;
        self.call_always(deadline, |backend| {
            // It may have closed while this one waited for its place.
            self.closed()?;
            call(backend)
        })
    }

    fn closed(&self) -> Result<(), BackendError> {
        match &lock(&self.closed).why {
            None => Ok(()),
            Some(why) => {
                self.was_down.fetch_add(1, Relaxed);
                let why = format!("the backend is down, and was not called: {why}");
                Err(BackendError::new(ErrorKind::Unavailable, why))
            }
        }
    }

    /// [`call`](Gate::call) for the task of the journal, which is what
    /// finds out that the backend is back: it is not stopped by a backend
    /// that said it was down.
    pub(crate) fn call_always<T>(
        &self,
        deadline: Instant,
        call: impl FnOnce(&dyn Backend) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let most = self.capabilities.max_concurrent;
        if most == 0 {
            let why = "the backend takes no call at once (max_concurrent is 0)";
            return Err(BackendError::new(ErrorKind::Unavailable, why));
        }
        let left = || deadline.saturating_duration_since(Instant::now());
        // What it needs left when its place comes, if it has to wait. A call
        // sent with no time to be answered costs more than it: nobody knows
        // what it did, and a plugin in another process is taken for lost.
        let needed = left() / 10;
        let mut inside = lock(&self.inside);
        self.waiting.fetch_add(1, Relaxed);
        while *inside >= most {
            let wait = left().saturating_sub(needed);
            if wait.is_zero() {
                self.waiting.fetch_sub(1, Relaxed);
                self.no_room.fetch_add(1, Relaxed);
                let why = format!("{most} calls are in the backend: no room in time");
                return Err(BackendError::new(ErrorKind::NoSpace, why));
            }
            let waited = self.left.wait_timeout(inside, wait);
            inside = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
        self.waiting.fetch_sub(1, Relaxed);
        *inside += 1;
        drop(inside);
        // Given back however the call ends, a panic included.
        let _place = Place(self);
        catch_unwind(AssertUnwindSafe(|| call(&*self.backend))).unwrap_or_else(|_| {
            let why = "the plugin panicked during the call";
            Err(BackendError::new(ErrorKind::OutcomeUnknown, why))
        })
    }

    /// Asks the backend how it is, as one more call, and remembers the
    /// answer: a backend that is down is closed to requests from now.
    /// A backend with no room to be asked is degraded, not down; but one
    /// that was down is down until it says otherwise.
    ///
    /// `time` is how long it may wait for its place, and then how long the
    /// backend may take: one asked with no time left would seem down.
    pub fn ask_health(&self, time: Duration) -> Health {
        let asked = self.call_always(Instant::now() + time, |backend| {
            Ok(backend.health(Instant::now() + time))
        });
        let mut closed = lock(&self.closed);
        let health = match asked {
            Ok(health) => health,
            Err(error) if closed.down => Health::Down(error.detail),
            Err(error) => Health::Degraded(error.detail),
        };
        closed.down = matches!(health, Health::Down(_));
        if let Health::Down(why) = &health {
            closed.why = Some(why.clone());
        }
        health
    }

    /// Whether the backend was down the last time it was asked.
    pub(crate) fn is_down(&self) -> bool {
        lock(&self.closed).down
    }

    /// Lets requests reach the backend again. The task of the journal
    /// calls it after its pass: what a backend that was down left half
    /// done is settled before it is used again.
    pub(crate) fn reopen(&self) {
        lock(&self.closed).why = None;
    }

    /// Whether requests reach the backend now.
    pub fn is_open(&self) -> bool {
        lock(&self.closed).why.is_none()
    }
}

/// A thread that panicked while it held a count does not take it away
/// from the others.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The place of a call among those the backend takes at once.
struct Place<'a>(&'a Gate);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        *lock(&self.0.inside) -= 1;
        self.0.left.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use kmipkit::spec::ProtectionStorageMask;
    use kmipkit_plugin::{Context, Destroyed, KeyFacts, KeyRef, ObjectId, Storage};

    use super::*;

    /// A backend that takes `most` calls at once, says how many it saw
    /// together, and is as healthy as it is told.
    struct Counting {
        most: u32,
        now: AtomicU32,
        peak: Arc<AtomicU32>,
        health: Arc<Mutex<Health>>,
        /// The time the last question about its health came with.
        health_time: Arc<Mutex<Duration>>,
    }

    impl Backend for Counting {
        fn capabilities(&self) -> Capabilities {
            Capabilities::new(
                Storage::Resident,
                ProtectionStorageMask::SOFTWARE,
                self.most,
                1024,
            )
        }
        fn health(&self, deadline: Instant) -> Health {
            *lock(&self.health_time) = deadline - Instant::now();
            lock(&self.health).clone()
        }
        fn describe_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<KeyFacts, BackendError> {
            let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(40));
            self.now.fetch_sub(1, Ordering::SeqCst);
            Err(BackendError::new(ErrorKind::KeyNotFound, "it has no keys"))
        }
        fn destroy_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<Destroyed, BackendError> {
            panic!("a defect of the plugin, on purpose");
        }
    }

    fn gate(most: u32) -> (Gate, Arc<AtomicU32>, Arc<Mutex<Health>>) {
        let (gate, peak, health, _) = timed_gate(most);
        (gate, peak, health)
    }

    type Timed = (
        Gate,
        Arc<AtomicU32>,
        Arc<Mutex<Health>>,
        Arc<Mutex<Duration>>,
    );

    fn timed_gate(most: u32) -> Timed {
        let (peak, health) = (Arc::default(), Arc::new(Mutex::new(Health::Ok)));
        let health_time = Arc::default();
        let backend = Counting {
            most,
            now: AtomicU32::new(0),
            peak: Arc::clone(&peak),
            health: Arc::clone(&health),
            health_time: Arc::clone(&health_time),
        };
        (Gate::new(Box::new(backend)), peak, health, health_time)
    }

    fn describe(gate: &Gate, wait: Duration) -> ErrorKind {
        let deadline = Instant::now() + wait;
        let ctx = Context::new(kmipkit_plugin::RequestId([0; 16]), deadline);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let call = gate.call(deadline, |backend| backend.describe_key(&ctx, &id, &key));
        call.expect_err("the backend has no keys").kind
    }

    #[test]
    fn never_more_calls_at_once_than_the_backend_takes_and_the_rest_wait() {
        let (gate, peak, _) = gate(2);
        std::thread::scope(|scope| {
            let calls: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| describe(&gate, Duration::from_secs(20))))
                .collect();
            for call in calls {
                // Each waited for its place and reached the backend.
                assert_eq!(call.join().unwrap(), ErrorKind::KeyNotFound);
            }
        });
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        let counts = gate.counts();
        assert_eq!((counts.running, counts.waiting, counts.no_room), (0, 0, 0));
        let calls: Vec<_> = counts.calls.results().collect();
        assert_eq!(calls, [("describe_key", "KeyNotFound", 8)]);
    }

    #[test]
    fn with_no_room_before_the_deadline_the_backend_is_not_called() {
        let (gate, peak, _) = gate(1);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| describe(&gate, Duration::from_secs(20)));
            while peak.load(Ordering::SeqCst) == 0 {
                std::thread::yield_now();
            }
            // The place is taken for 40 ms, and this one has 5.
            assert_eq!(
                describe(&gate, Duration::from_millis(5)),
                ErrorKind::NoSpace
            );
            assert_eq!(first.join().unwrap(), ErrorKind::KeyNotFound);
        });
        assert_eq!(peak.load(Ordering::SeqCst), 1);
        let counts = gate.counts();
        assert_eq!((counts.running, counts.waiting, counts.no_room), (0, 0, 1));
        // NoSpace is what a client reads as Server Limit Exceeded.
        let reason = ErrorKind::NoSpace.result_reason(true);
        assert_eq!(
            reason,
            Some(kmipkit::spec::ResultReason::ServerLimitExceeded)
        );
    }

    /// Under load, places come free when there is no time left to use them.
    /// A call that is cut half way is worse than one that is not sent.
    #[test]
    fn a_place_that_comes_too_late_is_no_place_and_health_has_its_own_time() {
        let (gate, _, _, health_time) = timed_gate(1);
        let time = Duration::from_millis(400);
        // Keeps the one place until this much before `time` ends.
        let keep = |before: Duration, then: &dyn Fn(Instant)| {
            let deadline = Instant::now() + time;
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    gate.call_always(deadline, |_| {
                        std::thread::sleep(deadline - before - Instant::now());
                        Ok(())
                    })
                });
                while *lock(&gate.inside) == 0 {
                    std::thread::yield_now();
                }
                then(deadline);
            });
        };
        keep(Duration::from_millis(20), &|deadline| {
            let sent = gate.call(deadline, |_| Ok(()));
            assert_eq!(sent.unwrap_err().kind, ErrorKind::NoSpace);
        });
        keep(Duration::from_millis(200), &|deadline| {
            gate.call(deadline, |_| Ok(())).unwrap();
        });
        // Asked with half of its wait gone, it has the whole of its time.
        keep(Duration::from_millis(200), &|_| {
            gate.ask_health(time);
        });
        assert!(*lock(&health_time) > time - Duration::from_millis(50));
    }

    #[test]
    fn a_plugin_that_panics_gives_its_place_back_and_nobody_knows_the_outcome() {
        let (gate, _, _) = gate(1);
        let deadline = Instant::now() + Duration::from_secs(5);
        let ctx = Context::new(kmipkit_plugin::RequestId([0; 16]), deadline);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        for _ in 0..3 {
            let destroyed = gate.call(deadline, |backend| backend.destroy_key(&ctx, &id, &key));
            assert_eq!(destroyed.unwrap_err().kind, ErrorKind::OutcomeUnknown);
        }
        let calls: Vec<_> = gate.counts().calls.results().collect();
        assert_eq!(calls, [("destroy_key", "OutcomeUnknown", 3)]);
        assert_eq!(
            describe(&gate, Duration::from_secs(5)),
            ErrorKind::KeyNotFound
        );
    }

    #[test]
    fn a_backend_that_is_down_is_not_called_until_it_is_let_in_again() {
        let (gate, peak, health) = gate(1);
        let soon = Duration::from_secs(5);
        assert_eq!(gate.ask_health(soon), Health::Ok);
        assert!(gate.is_open());

        *lock(&health) = Health::Down("the token was removed".to_owned());
        assert!(matches!(gate.ask_health(soon), Health::Down(_)));
        assert_eq!(
            describe(&gate, Duration::from_secs(5)),
            ErrorKind::Unavailable
        );
        assert_eq!(peak.load(Ordering::SeqCst), 0, "it was not called");
        assert_eq!(gate.counts().down, 1);
        // With no room to ask it again, it is as it was.
        std::thread::scope(|scope| {
            let busy = scope.spawn(|| {
                gate.call_always(Instant::now() + soon, |_| {
                    std::thread::sleep(Duration::from_millis(100));
                    Ok(())
                })
            });
            while *lock(&gate.inside) == 0 {
                std::thread::yield_now();
            }
            assert!(matches!(gate.ask_health(Duration::ZERO), Health::Down(_)));
            busy.join().unwrap().unwrap();
        });

        // Back: but requests wait for the journal to have its pass.
        *lock(&health) = Health::Ok;
        assert_eq!(gate.ask_health(soon), Health::Ok);
        assert!(!gate.is_open());
        gate.reopen();
        assert_eq!(
            describe(&gate, Duration::from_secs(5)),
            ErrorKind::KeyNotFound
        );
    }
}
