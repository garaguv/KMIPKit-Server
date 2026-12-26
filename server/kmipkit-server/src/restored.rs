//! A catalogue that was restored from a copy: the command that says it was,
//! and the one that says the server may use it (docs/backup.md).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use kmipkit_server_core::core::Core;
use kmipkit_server_postgres::PgStore;

use crate::{BuiltIn, config};

/// What who accepts it writes in the socket.
pub const ASKED: &str = "restore";

const ACCEPTED: &str = "accepted: ";

/// `kmipkit-server restored <file>`: marks the catalogue, for the restores
/// that nothing in it shows.
pub fn mark(file: &Path, plugins: &[BuiltIn]) -> Result<(), String> {
    let config = config::load(file, plugins)?;
    PgStore::open(&config.catalogue, &config.plugin.name)
        .and_then(|catalogue| catalogue.mark_restored())
        .map_err(|error| format!("the catalogue: {error}"))?;
    println!(
        "the catalogue is marked: a server performs nothing on it until it is compared with the \
         backend and accepted"
    );
    Ok(())
}

/// Accepts the catalogue, and tells who asked for it what was open in it.
pub fn tell(core: &Core, mut asks: &UnixStream) {
    let said = match core.accept_restored() {
        Err(why) => format!("not accepted: {why}\n"),
        Ok(left) => {
            let mut said = String::new();
            for entry in &left {
                said += &format!(
                    "half done in the copy: {:?} of {}. It is not finished: look at its key, {:?} in \
                     the backend\n",
                    entry.kind,
                    entry.object.0.replace(char::is_control, " "),
                    entry.label().0
                );
            }
            said + &format!("{ACCEPTED}the server performs what it is asked\n")
        }
    };
    asks.set_write_timeout(Some(Duration::from_secs(30))).ok();
    asks.write_all(said.as_bytes()).ok();
}

/// `kmipkit-server restored accept <socket>`.
pub fn accept(path: &str) -> Result<(), String> {
    let mut said = String::new();
    UnixStream::connect(path)
        .and_then(|mut server| {
            server.write_all(format!("{ASKED}\n").as_bytes())?;
            server.read_to_string(&mut said)
        })
        .map_err(|error| format!("{path}: nobody knows whether it was accepted: {error}"))?;
    print!("{said}");
    match said
        .lines()
        .last()
        .is_some_and(|line| line.starts_with(ACCEPTED))
    {
        true => Ok(()),
        false => Err(format!("{path}: the catalogue was not accepted")),
    }
}
