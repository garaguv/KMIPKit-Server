//! The lines of the audit trail that are written by themselves, together.
//!
//! An operation that only uses a key changes nothing, and its one line
//! would cost a commit of its own. While one thread writes, the lines of
//! the others wait; the next to write takes them all in one transaction.
//! Nobody is answered before its line is saved, and a server with one
//! client at a time waits for nothing: the first line is written at once.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};

use kmipkit::spec::Tag;

use crate::store::{AuditLine, StoreError};

/// What became of a line, for the thread that waits for it.
type Written = Arc<OnceLock<Result<(), StoreError>>>;

/// A line, with its tenant before it, and the counter of its object it adds one
/// to, if it is the line of a use that is counted: both are saved, or neither.
pub(super) type Line = (String, AuditLine, Option<Tag>);

#[derive(Default)]
pub(super) struct Trail {
    waiting: Mutex<Waiting>,
    /// Told each time a group has been written.
    written: Condvar,
}

#[derive(Default)]
struct Waiting {
    lines: Vec<(Line, Written)>,
    /// Whether a thread is writing a group now.
    writing: bool,
}

impl Trail {
    /// Writes a line with those that wait, or waits for the thread that
    /// writes it. `save` is one transaction: all its lines or none.
    pub(super) fn write(
        &self,
        line: Line,
        save: impl Fn(&[Line]) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mine = Written::default();
        let mut waiting = self.lock();
        waiting.lines.push((line, Arc::clone(&mine)));
        loop {
            if let Some(written) = mine.get() {
                return written.clone();
            }
            if waiting.writing {
                let woken = self.written.wait(waiting);
                waiting = woken.unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            waiting.writing = true;
            let (lines, all): (Vec<_>, Vec<_>) = waiting.lines.drain(..).unzip();
            drop(waiting);
            let group = Group { trail: self, all };
            match save(&lines) {
                // One of them is what the catalogue cannot hold, such as
                // the identifier some client made up: the others are not
                // refused for it.
                Err(StoreError::Invalid(_)) if lines.len() > 1 => {
                    for (line, written) in lines.iter().zip(&group.all) {
                        written.set(save(std::slice::from_ref(line))).ok();
                    }
                }
                saved => {
                    for written in &group.all {
                        written.set(saved.clone()).ok();
                    }
                }
            }
            drop(group);
            waiting = self.lock();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The lines a thread is writing. However it ends, a panic included, the
/// threads that wait for them are answered.
struct Group<'a> {
    trail: &'a Trail,
    all: Vec<Written>,
}

impl Drop for Group<'_> {
    fn drop(&mut self) {
        for written in &self.all {
            let why = "the thread that wrote the audit trail failed";
            written
                .set(Err(StoreError::Unavailable(why.to_owned())))
                .ok();
        }
        self.trail.lock().writing = false;
        self.trail.written.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kmipkit_plugin::RequestId;

    use super::*;

    fn line(number: u8) -> Line {
        let line = AuditLine {
            request: RequestId([number; 16]),
            client: Some("lab".to_owned()),
            user: None,
            door: None,
            operation: "Encrypt".to_owned(),
            object: None,
            outcome: Some("success".to_owned()),
        };
        ("default".to_owned(), line, None)
    }

    /// Writes line 0, which `save` holds until the others wait, and then
    /// lines 1 to `others` at once: what each was answered, and the groups.
    fn at_once(
        others: u8,
        save: impl Fn(&[Line]) -> Result<(), StoreError> + Sync,
    ) -> (Vec<Result<(), StoreError>>, Vec<usize>) {
        let (trail, groups) = (Trail::default(), Mutex::new(Vec::new()));
        let save = |lines: &[Line]| {
            groups.lock().unwrap().push(lines.len());
            while lines[0].1.request.0[0] == 0 && trail.lock().lines.len() < others.into() {
                std::thread::sleep(Duration::from_millis(1));
            }
            save(lines)
        };
        let answers = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..=others)
                .map(|number| {
                    let writer = scope.spawn({
                        let (trail, save) = (&trail, &save);
                        move || trail.write(line(number), save)
                    });
                    while number == 0 && !trail.lock().writing {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    writer
                })
                .collect();
            let failed = |_| Err(StoreError::Aborted);
            let answers = threads
                .into_iter()
                .map(|thread| thread.join().unwrap_or_else(failed));
            answers.collect()
        });
        (answers, groups.into_inner().unwrap())
    }

    #[test]
    fn the_lines_that_wait_are_written_together() {
        let (answers, groups) = at_once(9, |_| Ok(()));
        assert_eq!(answers, vec![Ok(()); 10]);
        assert_eq!(groups, [1, 9]);
    }

    #[test]
    fn a_group_that_is_not_saved_is_nobodys() {
        let away = || Err(StoreError::Unavailable("away".to_owned()));
        let (answers, groups) = at_once(3, |lines| match lines.len() {
            1 => Ok(()),
            _ => away(),
        });
        assert_eq!(answers, [Ok(()), away(), away(), away()]);
        assert_eq!(groups, [1, 3]);
    }

    #[test]
    fn a_line_the_catalogue_cannot_hold_fails_alone() {
        let bad = || StoreError::Invalid("a text".to_owned());
        let (answers, _) = at_once(4, |lines| {
            let holds = lines.iter().all(|line| line.1.request.0[0] != 2);
            holds.then_some(()).ok_or_else(bad)
        });
        assert_eq!(answers, [Ok(()), Ok(()), Err(bad()), Ok(()), Ok(())]);
    }

    #[test]
    fn a_panic_of_the_one_that_writes_leaves_nobody_waiting() {
        let (answers, _) = at_once(3, |lines| {
            assert_eq!(lines.len(), 1, "on purpose");
            Ok(())
        });
        assert_eq!(answers.iter().filter(|answer| answer.is_err()).count(), 3);
    }
}
