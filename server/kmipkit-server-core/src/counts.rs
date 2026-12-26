//! What the server counts of itself, for its metrics (`docs/metrics.md`,
//! decision 0072).
//!
//! Every name in a count is of a closed list that is made with it: what a
//! client sends can neither make one more nor be in one. Counting is an
//! addition to an atomic, and takes no lock.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// What a thing that went well is counted as.
pub const SUCCESS: &str = "success";
/// The name of whatever is not in a list.
pub const OTHER: &str = "other";

/// The upper bounds of the times of [`Durations`], in seconds. A use of a key
/// takes two thousandths with the catalogue near
/// (`docs/performance.md`), and a call to the plugin half a minute at most
/// unless the operator says otherwise.
pub const BOUNDS: [f64; 15] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// How long some things took.
#[derive(Default)]
pub struct Durations {
    /// How many took no longer than each of [`BOUNDS`] and longer than the
    /// one before, and then how many took longer than all.
    counts: [AtomicU64; BOUNDS.len() + 1],
    nanoseconds: AtomicU64,
}

impl Durations {
    fn add(&self, took: Duration) {
        let seconds = took.as_secs_f64();
        let at = BOUNDS.partition_point(|bound| *bound < seconds);
        self.counts[at].fetch_add(1, Relaxed);
        let nanoseconds = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
        self.nanoseconds.fetch_add(nanoseconds, Relaxed);
    }

    /// How many took no longer than each of [`BOUNDS`], and then how many
    /// there were.
    pub fn up_to(&self) -> [u64; BOUNDS.len() + 1] {
        let mut sum = 0;
        self.counts.each_ref().map(|count| {
            sum += count.load(Relaxed);
            sum
        })
    }

    /// How long they took together, in seconds.
    pub fn sum(&self) -> f64 {
        Duration::from_nanos(self.nanoseconds.load(Relaxed)).as_secs_f64()
    }
}

/// How many things of each kind were done, how each went, and how long they
/// took.
pub struct Done {
    /// The kinds, [`OTHER`] the last.
    kinds: Vec<(&'static str, Durations)>,
    /// How one may go, [`OTHER`] the last.
    results: Vec<&'static str>,
    /// Of the first kind, one for each result; then of the second.
    counts: Vec<AtomicU64>,
}

impl Done {
    /// Of these kinds, each of which goes well or as one of `failures` says.
    pub fn new(
        kinds: impl IntoIterator<Item = &'static str>,
        failures: impl IntoIterator<Item = &'static str>,
    ) -> Done {
        let kinds = kinds.into_iter().chain([OTHER]);
        let kinds: Vec<_> = kinds.map(|kind| (kind, Durations::default())).collect();
        let results = [SUCCESS].into_iter().chain(failures).chain([OTHER]);
        let results: Vec<_> = results.collect();
        let counts = (0..kinds.len() * results.len()).map(|_| AtomicU64::new(0));
        Done {
            counts: counts.collect(),
            kinds,
            results,
        }
    }

    /// Counts one. A name that is not in its list is [`OTHER`].
    pub fn count(&self, kind: &str, result: &str, took: Duration) {
        let last = self.kinds.len() - 1;
        let kind = self.kinds.iter().position(|(name, _)| *name == kind);
        let kind = kind.unwrap_or(last);
        let last = self.results.len() - 1;
        let result = self.results.iter().position(|name| *name == result);
        self.counts[kind * self.results.len() + result.unwrap_or(last)].fetch_add(1, Relaxed);
        self.kinds[kind].1.add(took);
    }

    /// The kinds of which there was one, with what each result was counted.
    pub fn results(&self) -> impl Iterator<Item = (&'static str, &'static str, u64)> {
        let of_each = self.counts.chunks(self.results.len());
        let all = self.kinds.iter().zip(of_each).flat_map(|(kind, counts)| {
            let results = self.results.iter().zip(counts);
            results.map(|(result, count)| (kind.0, *result, count.load(Relaxed)))
        });
        all.filter(|(_, _, count)| *count > 0)
    }

    /// The kinds of which there was one, with how long they took.
    pub fn durations(&self) -> impl Iterator<Item = (&'static str, &Durations)> {
        let all = self.kinds.iter().map(|(kind, took)| (*kind, took));
        all.filter(|(_, took)| took.up_to()[BOUNDS.len()] > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_not_in_a_list_is_other_and_makes_no_more_of_them() {
        let done = Done::new(["get", "sign"], ["denied"]);
        let took = Duration::from_millis(3);
        done.count("get", SUCCESS, took);
        done.count("get", "denied", took);
        done.count("sign", "a reason nobody knows", took);
        for number in 0..100 {
            done.count(&format!("made-up-{number}"), "denied", took);
        }
        let results: Vec<_> = done.results().collect();
        let expected = [
            ("get", SUCCESS, 1),
            ("get", "denied", 1),
            ("sign", OTHER, 1),
            (OTHER, "denied", 100),
        ];
        assert_eq!(results, expected);
        assert_eq!(done.counts.len(), 9);
        let kinds: Vec<_> = done.durations().map(|(kind, _)| kind).collect();
        assert_eq!(kinds, ["get", "sign", OTHER]);
    }

    #[test]
    fn a_time_is_in_the_first_bound_that_is_not_below_it_and_in_those_above() {
        let durations = Durations::default();
        for took in [0, 1_000, 1_001, 29_000_000, 31_000_000] {
            durations.add(Duration::from_micros(took));
        }
        let mut up_to = [3; BOUNDS.len() + 1];
        up_to[..3].copy_from_slice(&[1, 2, 3]);
        up_to[14..].copy_from_slice(&[4, 5]);
        assert_eq!(durations.up_to(), up_to);
        assert!((durations.sum() - 60.002_001).abs() < 1e-9);
    }
}
