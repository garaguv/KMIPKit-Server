//! `kmipkit-server key adopt`: the keys the backend had, taken into the
//! catalogue by the server that runs, as whoever may write in its status socket
//! asks for it (docs/adopt.md).

use std::io::{BufRead, BufReader, Read};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use kmipkit::spec::State;
use kmipkit_server_core::core::Core;
use kmipkit_server_core::core::adopt::{Adopted, Adoption};
use kmipkit_server_core::store::DEFAULT_TENANT;

use crate::compare;

/// What who asks for it writes in the socket, before its [`Words`].
pub const ASKED: &str = "adopt";

const DONE: &str = "done: ";
const LEFT: &str = "some were left out: ";
const NOT_DONE: &str = "not done to the end: ";

/// The most the words may take.
const MOST_BYTES: u64 = 1 << 20;

/// What is asked for, as it goes through the socket: a line for each, with its
/// name and its value, and an empty one at the end.
#[derive(Debug, PartialEq, Eq)]
pub struct Words(Vec<(&'static str, String)>);

const OWNER: &str = "owner";
const STATE: &str = "state";
const KEY: &str = "key";
const APPLY: &str = "apply";

impl Words {
    /// Those of the command line.
    pub fn read(arguments: &[&str]) -> Result<Words, String> {
        let mut words = Vec::new();
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            let name = match *argument {
                "--apply" => {
                    words.push((APPLY, String::new()));
                    continue;
                }
                "--owner" => OWNER,
                "--state" => STATE,
                "--key" => KEY,
                other => return Err(format!("key adopt does not take {other:?}")),
            };
            let value = arguments.next().filter(|value| !value.is_empty());
            let value = value.ok_or_else(|| format!("{argument} needs a value"))?;
            if value.contains(char::is_control) {
                return Err(format!("{argument}: a value has no control characters"));
            }
            words.push((name, (*value).to_owned()));
        }
        Words(words).checked()
    }

    /// Those that came.
    fn heard(asks: &UnixStream) -> Result<Words, String> {
        asks.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let mut words = Vec::new();
        for line in BufReader::new(asks.take(MOST_BYTES)).lines() {
            let line = line.map_err(|error| format!("what is asked for did not come: {error}"))?;
            if line.is_empty() {
                return Words(words).checked();
            }
            let (name, value) = line.split_once(' ').unwrap_or((&line, ""));
            let known = [OWNER, STATE, KEY, APPLY].into_iter();
            let name = known.into_iter().find(|known| *known == name);
            words.push((
                name.ok_or("it asks for what this server does not know")?,
                value.to_owned(),
            ));
        }
        Err("what is asked for did not come whole".to_owned())
    }

    fn checked(self) -> Result<Words, String> {
        let count = |name| self.0.iter().filter(|word| word.0 == name).count();
        if count(OWNER) != 1 {
            return Err("--owner says, once, which client the keys are of from now on".to_owned());
        }
        if count(STATE) > 1 {
            return Err("--state is said once".to_owned());
        }
        self.asked().map(|_| self)
    }

    fn asked(&self) -> Result<Adoption, String> {
        let all = |name| {
            let of_it = self.0.iter().filter(move |word| word.0 == name);
            of_it.map(|word| word.1.clone())
        };
        let state = all(STATE).next().map(|state| match state.as_str() {
            "pre-active" => Ok(State::PreActive),
            "active" => Ok(State::Active),
            "deactivated" => Ok(State::Deactivated),
            _ => Err("--state is pre-active, active or deactivated"),
        });
        Ok(Adoption {
            owner: all(OWNER).next().unwrap_or_default(),
            // That of its owner, which the server knows.
            tenant: DEFAULT_TENANT.to_owned(),
            state: state.transpose()?,
            chosen: all(KEY).collect(),
            apply: all(APPLY).next().is_some(),
        })
    }

    fn written(&self) -> String {
        let lines = self
            .0
            .iter()
            .map(|(name, value)| format!("{name} {value}\n"));
        format!("{ASKED}\n{}\n", lines.collect::<String>())
    }
}

/// `kmipkit-server key adopt`: asks the server of this socket.
pub fn ask(path: &str, words: &Words) -> ExitCode {
    compare::said(path, &words.written(), (DONE, LEFT))
}

/// Adopts, and writes a line for each key as it is done, and one at the end.
pub fn tell(
    core: &Core,
    tenant_of: &dyn Fn(&str) -> Option<String>,
    stop: &AtomicBool,
    asks: &UnixStream,
) {
    compare::telling(stop, asks, |over, say| {
        let asked = Words::heard(asks).and_then(|words| words.asked());
        let done = asked.and_then(|mut asked| {
            // Of a client nobody has, no one would ever see them.
            asked.tenant = tenant_of(&asked.owner)
                .ok_or_else(|| format!("no client is called {:?}", asked.owner))?;
            let done = core.adopt(&asked, over, &mut |line| say(line))?;
            if asked.apply && done.adopted > 0 {
                let (many, owner) = (done.adopted, &asked.owner);
                log::warn!("{many} keys the backend had are objects of {owner:?} from now on");
            }
            Ok((asked.apply, done))
        });
        match done {
            Ok((applied, done)) => ended(applied, &done),
            Err(why) => format!("{NOT_DONE}{why}"),
        }
    });
}

fn ended(applied: bool, done: &Adopted) -> String {
    let how = if done.left_out == 0 { DONE } else { LEFT };
    let (adopted, end) = match applied {
        true => ("adopted", ""),
        false => ("would be adopted", ". Nothing was changed: --apply does it"),
    };
    format!(
        "{how}{} keys of the backend: {} of an object already, {} {adopted}, {} left out{end}",
        done.listed, done.known, done.adopted, done.left_out
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn what_is_asked_for_arrives_as_it_was_written() {
        let words = [
            "--owner",
            "the payroll",
            "--state",
            "active",
            "--key",
            "CKA_ID 0a1b",
            "--apply",
            "--key",
            "ñ --owner x",
        ];
        let words = Words::read(&words).unwrap();
        let (mut here, there) = UnixStream::pair().unwrap();
        let written = words.written();
        let rest = written.strip_prefix("adopt\n").unwrap();
        here.write_all(rest.as_bytes()).unwrap();
        assert_eq!(Words::heard(&there).as_ref(), Ok(&words));
        let asked = words.asked().unwrap();
        assert_eq!(asked.owner, "the payroll");
        assert_eq!(asked.state, Some(State::Active));
        assert_eq!(asked.chosen, ["CKA_ID 0a1b", "ñ --owner x"]);
        assert!(asked.apply);
        assert!(
            !Words::read(&["--owner", "a"])
                .unwrap()
                .asked()
                .unwrap()
                .apply
        );
        // Cut before its end, it is not half done.
        here.write_all(b"owner a\napply \n").unwrap();
        drop(here);
        assert!(Words::heard(&there).is_err());
    }

    #[test]
    fn what_cannot_be_asked_for() {
        for (words, why) in [
            (&[][..], "--owner says"),
            (&["--owner"], "needs a value"),
            (&["--owner", ""], "needs a value"),
            (&["--owner", "a", "--owner", "b"], "--owner says"),
            (&["--owner", "a\napply"], "no control characters"),
            (&["--owner", "a", "--state", "compromised"], "--state is"),
            (&["--owner", "a", "payroll"], "does not take \"payroll\""),
        ] {
            assert!(Words::read(words).unwrap_err().contains(why), "{words:?}");
        }
    }
}
