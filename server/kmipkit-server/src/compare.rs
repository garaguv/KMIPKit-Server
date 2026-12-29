//! The comparison of the catalogue with the backend, told to who asks the
//! server for it on its status socket (docs/compare.md). It is the server that
//! compares: a plugin in a process of its own has one connection, and it is
//! that of the server.

use std::cell::Cell;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kmipkit_server_core::core::Core;
use kmipkit_server_core::core::compare::LastComparison;

use crate::complain;
use crate::status::Reason;

/// What who asks for it writes in the socket.
pub const ASKED: &str = "compare";

const AGREE: &str = "they agree: ";
const DIFFER: &str = "they differ: ";
const NOT_COMPARED: &str = "not compared: ";

/// What the command ends with when there is a difference, as `audit verify`
/// does with a chain that is broken.
const DIFFERENT: u8 = 3;
/// And when the two were not compared, so nobody knows.
const NOBODY_KNOWS: u8 = 4;

/// Compares, and writes a line for each difference as it is found, and one
/// at the end.
pub fn tell(core: &Core, stop: &AtomicBool, asks: &UnixStream) {
    telling(stop, asks, |over, say| {
        let ended = core.compare(over, &mut |difference| say(difference.to_string()));
        match ended {
            Ok(compared) if compared.agrees() => format!("{AGREE}{compared}"),
            Ok(compared) => format!("{DIFFER}{compared}"),
            Err(why) => format!("{NOT_COMPARED}{why}"),
        }
    });
}

/// Does what somebody asked, and writes what it says and its last line as they
/// come. The work is told to end if the server stops or who asked is gone.
pub fn telling(
    stop: &AtomicBool,
    asks: &UnixStream,
    work: impl FnOnce(&dyn Fn() -> bool, &dyn Fn(String)) -> String,
) {
    let gone = Cell::new(false);
    let say = |line: String| {
        // A line is a line, whatever a backend said.
        let line = line.replace(char::is_control, " ") + "\n";
        if { asks }.write_all(line.as_bytes()).is_err() {
            gone.set(true);
        }
    };
    asks.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let over = || stop.load(Ordering::SeqCst) || gone.get() || hung_up(asks);
    say(work(&over, &say));
}

/// Told to who asks while another is being told.
pub fn busy(mut asks: UnixStream) {
    let line = "not done: the server compares, adopts or removes for somebody else: ask again\n";
    asks.write_all(line.as_bytes()).ok();
}

/// Whether the other side closed its end. It writes nothing more.
fn hung_up(mut asks: &UnixStream) -> bool {
    let waits = asks.set_nonblocking(true).is_ok();
    let gone = waits && matches!(asks.read(&mut [0]), Ok(0));
    asks.set_nonblocking(false).is_err() || gone
}

/// `kmipkit-server compare`: asks the server of this socket, and writes what
/// it says as it comes. It changes nothing.
pub fn ask(path: &str) -> ExitCode {
    said(path, &format!("{ASKED}\n"), (AGREE, DIFFER))
}

/// Asks the server of this socket, writes what it says as it comes, and ends by
/// how its last line begins: with the first of the two, all is well, and with the
/// second, there is something to look at.
pub fn said(path: &str, asked: &str, (well, not_all): (&str, &str)) -> ExitCode {
    let mut last = String::new();
    let asked = UnixStream::connect(path).and_then(|mut server| {
        server.write_all(asked.as_bytes())?;
        for line in BufReader::new(server).lines() {
            last = line?;
            // Whoever reads it may have left, as `head` does.
            writeln!(std::io::stdout(), "{last}")?;
        }
        Ok(())
    });
    if let Err(error) = asked {
        complain(format!("{path}: nobody answers to the end: {error}"));
        return ExitCode::from(NOBODY_KNOWS);
    }
    if last.starts_with(well) {
        ExitCode::SUCCESS
    } else if last.starts_with(not_all) {
        ExitCode::from(DIFFERENT)
    } else {
        complain(format!("{path}: the server did not get to the end of it"));
        ExitCode::from(NOBODY_KNOWS)
    }
}

/// The line of the status about the last comparison of the server's own, and
/// what of it is wrong.
pub fn last(last: &LastComparison) -> (String, Vec<Reason>) {
    let mut wrong = Vec::new();
    let mut line = match &last.ended {
        None => "none has ended yet".to_owned(),
        Some((ago, compared)) => {
            // A key of the backend that no object has may be of somebody else.
            if compared.gone + compared.different > 0 {
                wrong.push(Reason {
                    code: "keys",
                    text: format!(
                        "the backend does not have {} keys of the catalogue, and {} are different",
                        compared.gone, compared.different
                    ),
                });
            }
            format!("{} s ago: {compared}", ago.as_secs())
        }
    };
    if let Some(why) = &last.failed {
        line += &format!("; the last one did not end: {why}");
        wrong.push(Reason {
            code: "comparison",
            text: format!("the catalogue was not compared with the backend: {why}"),
        });
    }
    (line, wrong)
}
