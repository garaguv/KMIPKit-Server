//! Reading the configuration file again, when the server is told to
//! (`docs/decisions/0062-the-identity-of-the-clients.md`).

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use kmipkit_server_core::core::Core;
use kmipkit_server_core::door::Door;

use crate::config::{self, Said, Written};
use crate::configuration::Configuration;
use crate::{BuiltIn, tenant};

/// How often the log says that the file could not be read again.
const EVERY: Duration = Duration::from_secs(60);

/// Why the file could not be taken.
struct Failure {
    why: String,
    /// It was not for the file: it is tried again without being told.
    again: bool,
}

/// What went wrong the last time, until a time goes well.
struct Alarm {
    failure: Failure,
    next: Instant,
}

/// What reads the file again, and what it says of it meanwhile.
#[derive(Default)]
pub struct Reload(Mutex<Option<Alarm>>);

impl Reload {
    /// Until `stop` is set, reads the file each time `asked` is. `written` is
    /// what the clients that are in were written as, and `configuration` what is
    /// told of each reading.
    pub fn run(
        &self,
        (file, plugins, mut written): (&Path, &[BuiltIn], Written),
        configuration: &Configuration,
        (core, door): (&Core, &Door),
        (asked, stop): (&AtomicBool, &AtomicBool),
    ) {
        while !stop.load(Ordering::SeqCst) {
            let asked = asked.swap(false, Ordering::SeqCst);
            let said = self.look(asked, Instant::now(), || {
                configuration.reads_again();
                let said = take(file, plugins, &mut written, core, door)?;
                configuration.takes(said);
                Ok(())
            });
            if let Some(error) = said {
                log::error!("{error}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Why the server goes on with a configuration that is not that of the
    /// file, if it does.
    pub fn failed(&self) -> Option<String> {
        let alarm = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        alarm.as_ref().map(|alarm| alarm.failure.why.clone())
    }

    /// Takes the file if it is time to, and answers the error to say now.
    fn look(
        &self,
        asked: bool,
        now: Instant,
        take: impl FnOnce() -> Result<(), Failure>,
    ) -> Option<String> {
        let mut alarm = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        let is_due = alarm.as_ref().is_some_and(|alarm| now >= alarm.next);
        let again = alarm.as_ref().is_some_and(|alarm| alarm.failure.again);
        if asked || (is_due && again) {
            alarm = take().err().map(|failure| Alarm { failure, next: now });
        }
        let said = alarm.as_mut().filter(|alarm| now >= alarm.next).map(|alarm| {
            alarm.next = now + EVERY;
            format!(
                "THE CONFIGURATION WAS NOT READ AGAIN, and the server goes on with the one it had: \
                 {}",
                alarm.failure.why
            )
        });
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = alarm;
        said
    }
}

/// Reads the file whole and, if it is valid, takes its clients: first in the
/// audit trail, and then in the door. It answers what the file said.
fn take(
    file: &Path,
    plugins: &[BuiltIn],
    written: &mut Written,
    core: &Core,
    door: &Door,
) -> Result<Said, Failure> {
    let config = config::load(file, plugins).map_err(|why| Failure { why, again: false })?;
    let tenants = core.tenants().map_err(|why| Failure { why, again: true })?;
    tenant::check(&config.clients, &tenants).map_err(|why| Failure { why, again: false })?;
    let after = config.written();
    let changes = changes(written, &after);
    if !changes.is_empty()
        && let Err(error) = core.audit_configuration(&changes)
    {
        // Who had signed in to the console is answered with no catalogue, and
        // may be whom the file is to keep out.
        door.end_sessions_over_with(&config.clients);
        return Err(Failure {
            why: format!("the change cannot be written in the audit trail: {error}"),
            again: true,
        });
    }
    for change in &changes {
        log::info!("configuration: {change}");
    }
    let closed = door.replace(config.clients, Box::new(config.permissions));
    *written = after;
    log::info!(
        "the configuration was read again: {} changes of clients, users and denied certificates, \
         {closed} connections closed. Any other setting waits for a restart",
        changes.len()
    );
    Ok(config.said)
}

/// What is no longer written and what is new. A thing that changed is both.
fn changes(before: &Written, after: &Written) -> Vec<String> {
    let only = |these: &Written, those: &Written, how: &str| {
        let new = these.iter().filter(|one| !those.contains(one));
        new.map(|(text, _)| format!("{how}: {text}"))
            .collect::<Vec<_>>()
    };
    let mut changes = only(before, after, "out");
    changes.extend(only(after, before, "in"));
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_alarm_is_repeated_until_the_file_is_good() {
        let (reload, start) = (Reload::default(), Instant::now());
        let at = |seconds| start + Duration::from_secs(seconds);
        let never = || panic!("it was not asked to read the file");
        let fails = |again| {
            let why = "clients[0].name: is missing".to_owned();
            move || Err(Failure { why, again })
        };
        assert!(reload.look(false, at(0), never).is_none());
        let said = reload.look(true, at(0), fails(false)).unwrap();
        assert!(said.contains("clients[0].name: is missing"), "{said}");
        assert!(reload.failed().is_some());
        // Not at each look, and not once: every minute, with no reading of a
        // file that somebody may be half way through writing.
        assert!(reload.look(false, at(59), never).is_none());
        assert!(reload.look(false, at(60), never).is_some());
        assert!(reload.look(false, at(61), never).is_none());
        assert!(reload.look(false, at(120), never).is_some());
        // Another bad file is said at once.
        assert!(reload.look(true, at(121), fails(true)).is_some());
        // What was not for the file is tried again by itself.
        assert!(reload.look(false, at(122), never).is_none());
        assert!(reload.look(false, at(181), fails(true)).is_some());
        assert!(reload.look(false, at(241), || Ok(())).is_none());
        assert!(reload.failed().is_none());
        assert!(reload.look(false, at(1000), never).is_none());
    }

    #[test]
    fn a_thing_that_changed_goes_out_and_comes_in() {
        let is = |text: &str, secret: &str| (text.to_owned(), secret.to_owned());
        let before = vec![is("a", ""), is("user", "hash 1"), is("b", "")];
        let after = vec![is("b", ""), is("user", "hash 2"), is("c", "")];
        let said = changes(&before, &after);
        assert_eq!(said, ["out: a", "out: user", "in: user", "in: c"]);
        assert!(changes(&after, &after).is_empty());
    }
}
