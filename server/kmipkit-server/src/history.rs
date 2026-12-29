//! What was counted in the last hour, by minutes, from the counters of the metrics, which
//! only say what there was since the server started (decision 0105).
//!
//! It copies the counters once a minute, and says the difference of two copies: whoever
//! counts does not know that it is here.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant, SystemTime};

use kmipkit_server_core::counts::{BOUNDS, Done, SUCCESS};

/// How many minutes are kept: an hour, and the one that goes on.
const MINUTES: usize = 61;
const MINUTE: Duration = Duration::from_secs(60);

/// What "now" is the mean of.
const NOW: Duration = Duration::from_secs(10);

/// The counters of a moment.
#[derive(Clone, Default)]
struct Counters {
    kinds: BTreeMap<&'static str, Kind>,
    failures: BTreeMap<&'static str, u64>,
}

#[derive(Clone, Copy, Default)]
struct Kind {
    count: u64,
    failed: u64,
    up_to: [u64; BOUNDS.len() + 1],
    sum: f64,
}

impl Counters {
    fn of(done: &Done) -> Counters {
        let mut copy = Counters::default();
        for (kind, result, count) in done.results() {
            let kind = copy.kinds.entry(kind).or_default();
            kind.count += count;
            if result != SUCCESS {
                kind.failed += count;
                *copy.failures.entry(result).or_default() += count;
            }
        }
        for (kind, took) in done.durations() {
            let kind = copy.kinds.entry(kind).or_default();
            (kind.up_to, kind.sum) = (took.up_to(), took.sum());
        }
        copy
    }

    /// What was counted since an earlier one, without what there was none of.
    fn since(&self, before: &Counters) -> Counters {
        let kinds = self.kinds.iter().map(|(name, now)| {
            let was = before.kinds.get(name).copied().unwrap_or_default();
            let mut up_to = now.up_to;
            for (now, was) in up_to.iter_mut().zip(was.up_to) {
                *now = now.saturating_sub(was);
            }
            let kind = Kind {
                count: now.count.saturating_sub(was.count),
                failed: now.failed.saturating_sub(was.failed),
                up_to,
                sum: (now.sum - was.sum).max(0.0),
            };
            (*name, kind)
        });
        let failures = self.failures.iter().map(|(name, now)| {
            let was = before.failures.get(name).copied().unwrap_or(0);
            (*name, now.saturating_sub(was))
        });
        Counters {
            kinds: kinds.filter(|(_, kind)| kind.count > 0).collect(),
            failures: failures.filter(|(_, count)| *count > 0).collect(),
        }
    }

    fn all(&self) -> Kind {
        let mut all = Kind::default();
        for kind in self.kinds.values() {
            all.count += kind.count;
            all.failed += kind.failed;
            all.sum += kind.sum;
            for (all, one) in all.up_to.iter_mut().zip(kind.up_to) {
                *all += one;
            }
        }
        all
    }
}

/// Some things that were done.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Work {
    pub count: u64,
    pub failed: u64,
    /// How long one took, in seconds, if there was one.
    pub mean: Option<f64>,
    /// The bound that 95 of each 100 did not pass. `None` if it is more than the last too.
    pub p95: Option<f64>,
}

impl From<Kind> for Work {
    fn from(kind: Kind) -> Work {
        let timed = kind.up_to[BOUNDS.len()];
        let nearly_all = |up_to: &u64| u128::from(*up_to) * 100 >= u128::from(timed) * 95;
        let bound = kind.up_to.iter().position(nearly_all);
        Work {
            count: kind.count,
            failed: kind.failed,
            mean: (timed > 0).then_some(kind.sum / timed as f64),
            p95: bound
                .filter(|_| timed > 0)
                .and_then(|at| BOUNDS.get(at).copied()),
        }
    }
}

/// A copy, and when it was made.
struct Mark {
    at: SystemTime,
    began: Instant,
    copy: Counters,
    /// The most in a second, of those that came after it.
    most: f64,
}

pub struct History {
    /// Where each minute begins. There is always one.
    marks: VecDeque<Mark>,
    /// How many there were at each look of the last seconds.
    looks: VecDeque<(Instant, u64)>,
}

/// A minute, or what goes by of one.
#[derive(Debug, PartialEq)]
pub struct Minute {
    pub ended: SystemTime,
    pub seconds: f64,
    pub count: u64,
    pub failed: u64,
    pub kinds: Vec<(&'static str, u64)>,
}

/// All that is kept.
pub struct Hour {
    pub seconds: f64,
    pub all: Work,
    /// By what was done and by why it failed, the most first.
    pub kinds: Vec<(&'static str, Work)>,
    pub failures: Vec<(&'static str, u64)>,
    /// From the oldest to the one that goes on.
    pub minutes: Vec<Minute>,
    /// How many in a second, now and in the one with the most.
    pub now: f64,
    pub most: f64,
}

impl History {
    pub fn new(done: &Done, (at, began): (SystemTime, Instant)) -> History {
        let copy = Counters::of(done);
        History {
            looks: [(began, copy.all().count)].into(),
            marks: [Mark {
                at,
                began,
                copy,
                most: 0.0,
            }]
            .into(),
        }
    }

    /// Looks at the counters: once a second.
    pub fn look(&mut self, done: &Done, (at, now): (SystemTime, Instant)) {
        let count = done.results().map(|(_, _, count)| count).sum::<u64>();
        let per_second = self
            .looks
            .back()
            .map_or(0.0, |last| rate(*last, (now, count)));
        self.looks.push_back((now, count));
        // The first is the last one that is no younger than what "now" is of.
        while self.looks.get(1).is_some_and(|(at, _)| now - *at >= NOW) {
            self.looks.pop_front();
        }
        if let Some(mark) = self.marks.back_mut() {
            mark.most = mark.most.max(per_second);
            if now - mark.began < MINUTE {
                return;
            }
        }
        self.marks.push_back(Mark {
            at,
            began: now,
            copy: Counters::of(done),
            most: 0.0,
        });
        if self.marks.len() > MINUTES {
            self.marks.pop_front();
        }
    }

    /// What there was until now.
    pub fn until(&self, done: &Done, (at, now): (SystemTime, Instant)) -> Hour {
        let last = Mark {
            at,
            began: now,
            copy: Counters::of(done),
            most: 0.0,
        };
        let first = self.marks.front().unwrap_or(&last);
        let ends = self.marks.iter().skip(1).chain([&last]);
        let minutes = self.marks.iter().zip(ends).map(|(from, to)| {
            let done = to.copy.since(&from.copy);
            let all = done.all();
            Minute {
                ended: to.at,
                seconds: (to.began - from.began).as_secs_f64(),
                count: all.count,
                failed: all.failed,
                kinds: done
                    .kinds
                    .iter()
                    .map(|(name, one)| (*name, one.count))
                    .collect(),
            }
        });
        let whole = last.copy.since(&first.copy);
        let mut kinds: Vec<_> = whole
            .kinds
            .iter()
            .map(|(n, one)| (*n, Work::from(*one)))
            .collect();
        kinds.sort_by_key(|(_, work)| std::cmp::Reverse(work.count));
        let mut failures: Vec<_> = whole
            .failures
            .iter()
            .map(|(n, count)| (*n, *count))
            .collect();
        failures.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        let looks = self.looks.front().zip(self.looks.back());
        let per_second = looks.map_or(0.0, |(first, last)| rate(*first, *last));
        Hour {
            seconds: (now - first.began).as_secs_f64(),
            all: whole.all().into(),
            kinds,
            failures,
            minutes: minutes.collect(),
            now: per_second,
            most: self
                .marks
                .iter()
                .map(|mark| mark.most)
                .fold(per_second, f64::max),
        }
    }
}

/// How many in a second, between two looks.
fn rate((from, was): (Instant, u64), (to, is): (Instant, u64)) -> f64 {
    let seconds = (to - from).as_secs_f64();
    match seconds > 0.0 {
        true => is.saturating_sub(was) as f64 / seconds,
        false => 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOOK: Duration = Duration::from_millis(3);

    #[test]
    fn a_minute_is_what_was_counted_in_it_and_an_hour_is_kept() {
        let done = Done::new(["Get", "Sign"], ["ItemNotFound"]);
        // From before: it is of no minute.
        done.count("Get", SUCCESS, TOOK);
        let (day, began) = (SystemTime::now(), Instant::now());
        let at = |seconds| {
            let after = Duration::from_secs(seconds);
            (day + after, began + after)
        };
        let mut history = History::new(&done, at(0));
        for second in 1..=90 {
            done.count("Get", SUCCESS, TOOK);
            if second == 30 {
                (0..19).for_each(|_| done.count("Sign", "ItemNotFound", 20 * TOOK));
            }
            history.look(&done, at(second));
        }
        let hour = history.until(&done, at(90));
        assert_eq!((hour.seconds, hour.now, hour.most), (90.0, 1.0, 20.0));
        let minute = |ended, seconds, count, failed, kinds: &[_]| Minute {
            ended: at(ended).0,
            seconds,
            count,
            failed,
            kinds: kinds.to_vec(),
        };
        let expected = [
            minute(60, 60.0, 79, 19, &[("Get", 60), ("Sign", 19)]),
            minute(90, 30.0, 30, 0, &[("Get", 30)]),
        ];
        assert_eq!(hour.minutes, expected);
        assert_eq!(hour.failures, [("ItemNotFound", 19)]);
        assert_eq!((hour.all.count, hour.all.failed), (109, 19));
        // 90 of 109 are no nearly all.
        assert_eq!(hour.all.p95, Some(0.1));
        let (name, get) = hour.kinds[0];
        assert_eq!(
            (name, get.count, get.failed, get.p95),
            ("Get", 90, 0, Some(0.005))
        );
        assert!((get.mean.unwrap() - 0.003).abs() < 1e-9);

        // Nobody asks for anything, and all goes.
        for second in 91..=4 * 3600 {
            history.look(&done, at(second));
        }
        let hour = history.until(&done, at(4 * 3600));
        assert_eq!(hour.minutes.len(), MINUTES);
        assert!(hour.seconds >= 3600.0 && hour.seconds <= 3660.0);
        let none = Work {
            count: 0,
            failed: 0,
            mean: None,
            p95: None,
        };
        assert_eq!((hour.all, hour.now, hour.most), (none, 0.0, 0.0));
        assert!(hour.kinds.is_empty() && hour.failures.is_empty());
        assert!(history.looks.len() <= 12);
    }

    #[test]
    fn what_took_longer_than_every_bound_has_no_bound() {
        let done = Done::new(["Get"], []);
        let now = (SystemTime::now(), Instant::now());
        let history = History::new(&done, now);
        done.count("Get", SUCCESS, Duration::from_secs(40));
        let hour = history.until(&done, now);
        assert_eq!((hour.all.mean, hour.all.p95), (Some(40.0), None));
        assert_eq!(hour.now, 0.0);
    }
}
