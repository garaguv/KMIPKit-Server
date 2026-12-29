//! How the server is, for whatever watches it: a few lines of text on a Unix
//! socket (`docs/configuration.md`, "Whether it can serve").

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kmipkit_plugin::Health;
use kmipkit_server_core::core::Core;
use rustix::fs::Mode;
use rustix::process::umask;

use crate::audit::Trail;
use crate::reload::Reload;
use crate::{adopt, compare, complain, restored, tenant};

const CAN_SERVE: &str = "can serve";
const BACKEND: &str = "backend: ";
const DOWN: &str = "down: ";

/// What the command ends with when the server can serve and its backend does
/// not answer. 1 is a server that cannot serve, or does not say.
const NO_BACKEND: u8 = 3;

/// How the server is, part by part.
pub struct Now {
    /// Whether the catalogue answers.
    pub catalogue: Result<(), String>,
    /// Why it was restored from a copy, if nobody has accepted it.
    pub restored: Option<String>,
    /// How the backend was when it was last asked.
    pub backend: Health,
    /// Whether requests reach it.
    pub backend_used: bool,
    /// Why the configuration was not read again.
    pub configuration: Option<String>,
    /// Why the audit trail waits in the catalogue.
    pub audit: Option<String>,
    /// Whether the server performs nothing for it.
    pub audit_stops: bool,
    /// The last comparison with the backend ([`compare::last`]).
    pub comparison: (String, Vec<Reason>),
}

/// Something that is wrong: a name that does not change, which is a `Reason` of
/// `console/api/openapi.yaml`, and what is said of it.
#[derive(Debug, PartialEq, Eq)]
pub struct Reason {
    pub code: &'static str,
    pub text: String,
}

/// What is wrong, and how much.
pub struct Wrong {
    /// Why the server cannot serve. Empty if it can.
    pub cannot_serve: Vec<Reason>,
    /// What is wrong though it serves.
    pub degraded: Vec<Reason>,
    /// How the backend is, in a word: `ok`, `settling`, `degraded` or `down`; and
    /// why, if it is not well.
    pub backend: (&'static str, Option<String>),
}

/// How the backend is, in a word, and why if it is not well. `used`: whether
/// requests reach it.
pub fn backend(health: Health, used: bool) -> (&'static str, Option<String>) {
    match health {
        Health::Ok if !used => {
            let why = "not used yet: what it left half done is settled first";
            ("settling", Some(why.to_owned()))
        }
        Health::Ok => ("ok", None),
        Health::Degraded(why) => ("degraded", Some(why)),
        Health::Down(why) => ("down", Some(why)),
    }
}

impl Now {
    /// Asks each part. The catalogue is asked now: one that is away takes what it
    /// takes to connect.
    pub fn ask(core: &Core, reload: &Reload, trail: &Trail) -> Now {
        Now {
            catalogue: core.catalogue_attends(),
            restored: core.held(),
            backend: core.backend(),
            backend_used: core.gate().is_open(),
            configuration: reload.failed(),
            audit: trail.failed(),
            audit_stops: core.audit_is_stuck(),
            comparison: compare::last(&core.last_comparison()),
        }
    }

    /// What is wrong. A server whose backend is down serves: it answers what the
    /// catalogue knows. What needs a key fails.
    pub fn wrong(self) -> (Wrong, String) {
        let (mut cannot, mut degraded) = (Vec::new(), Vec::new());
        let is = |code, text| Reason { code, text };
        if let Err(why) = self.catalogue {
            cannot.push(is("catalogue", format!("the catalogue: {why}")));
        }
        if let Some(why) = self.restored {
            let text = format!(
                "the catalogue was restored from a copy, and waits to be compared and accepted: \
                 {why}"
            );
            cannot.push(is("restored", text));
        }
        let backend = backend(self.backend, self.backend_used);
        if let (state, Some(why)) = &backend {
            let text = match *state {
                "down" => format!("the backend is down, and what needs a key fails: {why}"),
                _ => format!("the backend: {why}"),
            };
            degraded.push(is("backend", text));
        }
        if let Some(why) = self.configuration {
            let text = format!("the configuration was not read again: {why}");
            degraded.push(is("configuration", text));
        }
        let waits = self.audit;
        let waits = waits.map(|why| format!("the audit trail waits in the catalogue: {why}"));
        match waits {
            Some(why) if self.audit_stops => cannot.push(is("audit", why)),
            None if self.audit_stops => {
                cannot.push(is("audit", "the audit trail is not sent out".to_owned()));
            }
            why => degraded.extend(why.map(|why| is("audit", why))),
        }
        let (comparison, wrong) = self.comparison;
        degraded.extend(wrong);
        let wrong = Wrong {
            cannot_serve: cannot,
            degraded,
            backend,
        };
        (wrong, comparison)
    }
}

/// The text: that it is alive, whether it can serve, whether something is
/// wrong, its backend apart, and how the two were when last compared.
pub fn text(now: Now) -> String {
    let (wrong, comparison) = now.wrong();
    let all = |reasons: Vec<Reason>| {
        let texts: Vec<_> = reasons.into_iter().map(|reason| reason.text).collect();
        texts.join("; ")
    };
    let serves = match wrong.cannot_serve.is_empty() {
        true => CAN_SERVE.to_owned(),
        false => format!("cannot serve: {}", all(wrong.cannot_serve)),
    };
    let state = match wrong.degraded.is_empty() {
        true => "nothing is degraded".to_owned(),
        false => format!("degraded: {}", all(wrong.degraded)),
    };
    let backend = match wrong.backend {
        ("down", Some(why)) => format!("{DOWN}{why}"),
        ("degraded", Some(why)) => format!("degraded: {why}"),
        (state, why) => why.unwrap_or_else(|| state.to_owned()),
    };
    let lines = [
        "alive".to_owned(),
        serves,
        state,
        format!("{BACKEND}{backend}"),
        format!("comparison: {comparison}"),
    ];
    // A line is a line, whatever a backend said.
    let lines = lines.map(|line| line.replace(char::is_control, " ") + "\n");
    lines.concat()
}

/// The socket, while the server has it.
pub struct Status {
    listener: UnixListener,
    path: PathBuf,
}

impl Status {
    /// Listens at `path`, for the user of the server alone. What an earlier
    /// run left there is removed, and nothing else.
    pub fn open(path: &Path) -> Result<Status, String> {
        let wrong = |why: &str| format!("status_socket: {}: {why}", path.display());
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(wrong(&error.to_string())),
            Ok(there) if !there.file_type().is_socket() => {
                return Err(wrong("what is there is not a socket, and is not removed"));
            }
            Ok(_) => match UnixStream::connect(path) {
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path).map_err(|error| wrong(&error.to_string()))?;
                }
                Ok(_) => return Err(wrong("another process listens there")),
                Err(error) => return Err(wrong(&format!("somebody may listen there: {error}"))),
            },
        }
        // The kernel makes the socket with this mode.
        let before = umask(Mode::from_raw_mode(0o177));
        let bound = UnixListener::bind(path);
        umask(before);
        let listener = bound.map_err(|error| wrong(&error.to_string()))?;
        let quick = listener.set_nonblocking(true);
        quick.map_err(|error| wrong(&error.to_string()))?;
        Ok(Status {
            listener,
            path: path.to_owned(),
        })
    }

    /// Answers whoever connects, until `stop` is set: with `text`, or with
    /// what `work` writes about what it asks for, one at a time. Who asks for
    /// the metrics is answered with `metrics`, whoever else is told something.
    pub fn run(
        &self,
        stop: &AtomicBool,
        text: impl Fn() -> String,
        metrics: impl Fn() -> String,
        work: impl Fn(Asked, &UnixStream) + Sync,
    ) {
        let (work, telling) = (&work, &AtomicBool::new(false));
        std::thread::scope(|scope| {
            while !stop.load(Ordering::SeqCst) {
                let Ok((mut asks, _)) = self.listener.accept() else {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                let asked = match asked(&asks) {
                    Some(Asked::Metrics) => Err(metrics()),
                    Some(asked) => Ok(asked),
                    None => Err(text()),
                };
                let asked = match asked {
                    Ok(asked) => asked,
                    Err(said) => {
                        // It fits in what the kernel keeps, or nearly: who does
                        // not read it holds nobody. Who is gone does not matter.
                        asks.set_write_timeout(Some(Duration::from_millis(200)))
                            .ok();
                        asks.write_all(said.as_bytes()).ok();
                        continue;
                    }
                };
                if telling.swap(true, Ordering::SeqCst) {
                    compare::busy(asks);
                } else {
                    scope.spawn(move || {
                        work(asked, &asks);
                        telling.store(false, Ordering::SeqCst);
                    });
                }
            }
        });
    }
}

/// What may be asked for, besides how the server is.
#[derive(Clone, Copy)]
pub enum Asked {
    /// To compare the catalogue with the backend.
    Compare,
    /// To adopt keys of the backend: which, it says next.
    Adopt,
    /// To remove a tenant: which, and what becomes of its keys, it says next.
    RemoveTenant,
    /// To use a catalogue that was restored from a copy.
    Restored,
    /// The metrics.
    Metrics,
}

/// What who asks for the metrics writes in the socket.
const METRICS: &str = "metrics";

/// The line it writes. Who writes nothing asks how the server is, and holds the
/// others no longer than this.
fn asked(mut asks: &UnixStream) -> Option<Asked> {
    asks.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let (mut said, mut byte) = (Vec::new(), [0]);
    // One byte at a time: what comes after the line is for who does the work.
    while said.len() < 16 && asks.read_exact(&mut byte).is_ok() && byte != *b"\n" {
        said.push(byte[0]);
    }
    match said {
        said if said == compare::ASKED.as_bytes() => Some(Asked::Compare),
        said if said == adopt::ASKED.as_bytes() => Some(Asked::Adopt),
        said if said == tenant::ASKED.as_bytes() => Some(Asked::RemoveTenant),
        said if said == restored::ASKED.as_bytes() => Some(Asked::Restored),
        said if said == METRICS.as_bytes() => Some(Asked::Metrics),
        _ => None,
    }
}

impl Drop for Status {
    fn drop(&mut self) {
        std::fs::remove_file(&self.path).ok();
    }
}

/// Asks the server of this socket for its metrics, and writes them.
pub fn ask_metrics(path: &str) -> Result<(), String> {
    said(path, METRICS).map(drop)
}

/// Asks, and writes and answers what is said.
fn said(path: &str, asked: &str) -> Result<String, String> {
    let mut said = String::new();
    let asked = UnixStream::connect(path).and_then(|mut server| {
        server.set_read_timeout(Some(Duration::from_secs(30)))?;
        server.write_all(asked.as_bytes())?;
        server.shutdown(Shutdown::Write)?;
        server.read_to_string(&mut said)
    });
    asked.map_err(|error| format!("{path}: no server says how it is: {error}"))?;
    print!("{said}");
    Ok(said)
}

/// Asks the server of this socket, and writes what it says: whether it can
/// serve, and whether its backend answers. An error if it does not say.
pub fn ask(path: &str) -> Result<ExitCode, String> {
    let said = said(path, "")?;
    if said.lines().nth(1) != Some(CAN_SERVE) {
        return Err(format!("{path}: the server cannot serve"));
    }
    let down = format!("{BACKEND}{DOWN}");
    match said.lines().any(|line| line.starts_with(&down)) {
        true => {
            complain(format!(
                "{path}: the server serves, and its backend is down"
            ));
            Ok(ExitCode::from(NO_BACKEND))
        }
        false => Ok(ExitCode::SUCCESS),
    }
}

#[cfg(test)]
mod tests {
    use kmipkit_server_core::core::compare::{Compared, LastComparison};

    use super::*;

    fn well() -> Now {
        Now {
            catalogue: Ok(()),
            restored: None,
            backend: Health::Ok,
            backend_used: true,
            configuration: None,
            audit: None,
            audit_stops: false,
            comparison: ("none has ended yet".to_owned(), Vec::new()),
        }
    }

    #[test]
    fn it_says_whether_it_can_serve_and_what_is_degraded() {
        let none = "comparison: none has ended yet\n";
        let said = text(well());
        assert_eq!(
            said,
            format!("alive\ncan serve\nnothing is degraded\nbackend: ok\n{none}")
        );
        let said = text(Now {
            configuration: Some("a.yaml: wrong\nalive".to_owned()),
            ..well()
        });
        assert!(said.starts_with(
            "alive\ncan serve\ndegraded: the configuration was not read again: a.yaml: wrong alive\n"
        ));
        // The backend apart: it is not what makes a server not serve.
        let backends = [
            (
                Health::Degraded("slow".to_owned()),
                true,
                "the backend: slow",
                "degraded: slow",
            ),
            (
                Health::Down("no token".to_owned()),
                false,
                "the backend is down, and what needs a key fails: no token",
                "down: no token",
            ),
            (
                Health::Ok,
                false,
                "the backend: not used yet: what it left half done is settled first",
                "not used yet: what it left half done is settled first",
            ),
        ];
        for (backend, backend_used, why, line) in backends {
            let said = text(Now {
                backend,
                backend_used,
                ..well()
            });
            let whole = format!("alive\ncan serve\ndegraded: {why}\nbackend: {line}\n{none}");
            assert_eq!(said, whole);
        }
        let said = text(Now {
            catalogue: Err("not available".to_owned()),
            ..well()
        });
        assert!(said.contains("\ncannot serve: the catalogue: not available\nnothing is"));
        let said = text(Now {
            restored: Some("somebody said so".to_owned()),
            ..well()
        });
        assert!(said.starts_with("alive\ncannot serve: the catalogue was restored"));
        let waits = "the audit trail waits in the catalogue: the disk is full";
        for (audit_stops, says) in [(false, "can serve\ndegraded"), (true, "\ncannot serve")] {
            let said = text(Now {
                audit: Some("the disk is full".to_owned()),
                audit_stops,
                ..well()
            });
            assert!(said.contains(&format!("{says}: {waits}\n")), "{said}");
        }
    }

    #[test]
    fn a_key_that_is_gone_or_different_is_degraded_and_one_nobody_knows_is_not() {
        let last = |change: fn(&mut Compared), failed: Option<&str>| {
            let mut compared = Compared::default();
            change(&mut compared);
            let comparison = compare::last(&LastComparison {
                ended: Some((Duration::from_secs(7), compared)),
                failed: failed.map(str::to_owned),
            });
            text(Now {
                comparison,
                ..well()
            })
        };
        let said = last(|found| found.unknown = 3, None);
        assert!(said.contains("\nnothing is degraded\n"), "{said}");
        assert!(said.contains("\ncomparison: 7 s ago: 0 objects"), "{said}");
        let said = last(|found| found.gone = 2, None);
        assert!(said.contains("\ndegraded: the backend does not have 2 keys"));
        let said = last(|_| (), Some("the backend does not answer"));
        assert!(said.contains("\ndegraded: the catalogue was not compared"));
        assert!(said.ends_with("; the last one did not end: the backend does not answer\n"));
    }
}
