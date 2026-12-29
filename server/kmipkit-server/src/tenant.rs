//! `kmipkit-server tenant`: the tenants of the server (docs/tenants.md). Adding
//! one and listing them ask the catalogue, with the configuration file. Removing
//! one is done by the server that runs, which has the backend, as whoever may
//! write in its status socket asks for it.

use std::io::{BufRead, BufReader, Read};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit_server_core::core::Core;
use kmipkit_server_core::core::tenants::{Keys, Removal, add_tenant};
use kmipkit_server_core::door::{Clients, Door};
use kmipkit_server_core::store::{DEFAULT_TENANT, Store, StoreError, Tenant, tenant_name};
use kmipkit_server_postgres::PgStore;
use openssl::asn1::Asn1Time;

use crate::{BuiltIn, compare, config};

/// What who asks to remove one writes in the socket, before the line with what
/// is asked: the name, what becomes of the keys, and whether it is done.
pub const ASKED: &str = "remove tenant";

const DONE: &str = "done: ";
const LEFT: &str = "some were left: ";
const NOT_DONE: &str = "not done to the end: ";

/// Whether the tenants of the clients of a file are in the catalogue: none is
/// made by being named. One that was removed is said in the log and stops
/// nothing: a server has to start again after another node removed it, and its
/// clients find nothing and add nothing.
pub fn check(clients: &Clients, tenants: &[Tenant]) -> Result<(), String> {
    for name in removed(clients, tenants)? {
        let of = clients.in_tenant(name).join(", ");
        log::error!(
            "the tenant {name:?} WAS REMOVED, and the file has clients of it, which find \
             nothing and add nothing: {of}. Take them out of the file"
        );
    }
    Ok(())
}

/// The tenants of the clients of a file that were removed, or why it cannot be
/// taken: one that nobody added.
pub fn removed<'a>(clients: &'a Clients, tenants: &[Tenant]) -> Result<Vec<&'a str>, String> {
    let mut removed = Vec::new();
    for name in clients.tenants() {
        match tenants.iter().find(|one| one.name == name) {
            None => {
                let of = clients.in_tenant(name).join(", ");
                return Err(format!(
                    "clients: the catalogue has no tenant {name:?}, which is that of {of}. No \
                     tenant is made by naming it: `tenant add` makes one"
                ));
            }
            Some(one) => removed.extend(one.closed.map(|_| name)),
        }
    }
    Ok(removed)
}

/// For `validate`: the same, if the file has a tenant to ask the catalogue for.
pub fn check_file(config: &config::Config) -> Result<(), String> {
    if config.clients.tenants().is_empty() {
        return Ok(());
    }
    let tenants = PgStore::look(&config.catalogue).and_then(|catalogue| catalogue.tenants());
    let tenants = tenants.map_err(|error| format!("the tenants of its clients: {error}"))?;
    check(&config.clients, &tenants)
}

/// `kmipkit-server tenant add <file> <name>`.
pub fn add(file: &Path, name: &str, plugins: &[BuiltIn]) -> Result<(), String> {
    tenant_name(name)?;
    let config = config::load(file, plugins)?;
    PgStore::open(&config.catalogue, &config.plugin.name)
        .and_then(|catalogue| add_tenant(&catalogue, name))
        .map_err(|error| match error {
            StoreError::AlreadyExists => format!(
                "the catalogue already has a tenant {name:?}, or had one: its name is never used \
                 again"
            ),
            error => format!("the tenant {name:?} was not added: {error}"),
        })?;
    println!(
        "{name}: added. A client is of it with `tenant: {name}` in its block of the \
         configuration file, once the file is read again"
    );
    Ok(())
}

/// `kmipkit-server tenant list <file>`: those of the catalogue, and how many
/// clients of each the file has.
pub fn list(file: &Path, plugins: &[BuiltIn]) -> Result<(), String> {
    let config = config::load(file, plugins)?;
    let wrong = |error| format!("the catalogue: {error}");
    let catalogue = PgStore::look(&config.catalogue).map_err(wrong)?;
    let tenants = catalogue.tenants().map_err(wrong)?;
    for tenant in &tenants {
        let name = &tenant.name;
        let has = catalogue.begin().and_then(|mut tx| tx.tenant_has(name));
        let (objects, keys, creations) = has.map_err(wrong)?;
        let how = match tenant.closed {
            None => format!("in use since {}", when(tenant.added)),
            Some(closed) if objects + creations == 0 => format!("removed, {}", when(closed)),
            Some(closed) => format!("being removed since {}", when(closed)),
        };
        let clients = config.clients.in_tenant(name).len();
        println!("{name}: {how}: {objects} objects, {keys} with a key; {clients} clients here");
    }
    let is_there = |name: &str| tenants.iter().any(|one| one.name == name);
    for name in config.clients.tenants() {
        if !is_there(name) {
            println!("{name}: NOT IN THE CATALOGUE, and the file has clients of it");
        }
    }
    Ok(())
}

fn when(at: SystemTime) -> String {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let at = i64::try_from(since.as_secs()).unwrap_or_default();
    Asn1Time::from_unix(at).map_or_else(|_| String::new(), |at| at.to_string())
}

/// What the command line asks to remove.
pub fn read(name: &str, asked: &[&str]) -> Result<Removal, String> {
    tenant_name(name)?;
    let (keys, apply) = match asked {
        ["--keys", keys] => (*keys, false),
        ["--keys", keys, "--apply"] | ["--apply", "--keys", keys] => (*keys, true),
        _ => {
            return Err(
                "what becomes of the keys of the tenant has to be said: --keys destroy, or \
                 --keys leave, which leaves them in the backend with nobody to use them. Without \
                 --apply it only says what it would do"
                    .to_owned(),
            );
        }
    };
    let keys = match keys {
        "destroy" => Keys::Destroy,
        "leave" => Keys::Leave,
        _ => return Err("--keys is destroy or leave".to_owned()),
    };
    Ok(Removal {
        tenant: name.to_owned(),
        keys,
        apply,
    })
}

/// `kmipkit-server tenant remove`: asks the server of this socket.
pub fn ask(path: &str, asked: &Removal) -> ExitCode {
    let keys = match asked.keys {
        Keys::Destroy => "destroy",
        Keys::Leave => "leave",
    };
    let apply = if asked.apply { "--apply" } else { "look" };
    let asked = format!("{ASKED}\n{} {keys} {apply}\n", asked.tenant);
    compare::said(path, &asked, (DONE, LEFT))
}

/// What came through the socket.
fn heard(asks: &UnixStream) -> Result<Removal, String> {
    asks.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut line = String::new();
    let came = BufReader::new(asks.take(256)).read_line(&mut line);
    came.map_err(|error| format!("what is asked for did not come: {error}"))?;
    let words: Vec<&str> = line.strip_suffix('\n').unwrap_or("").split(' ').collect();
    match words[..] {
        [name, keys, "look"] => read(name, &["--keys", keys]),
        [name, keys, apply] => read(name, &["--keys", keys, apply]),
        _ => Err("what is asked for did not come whole".to_owned()),
    }
}

/// Removes it, or says what that would do: a line for each object that is left,
/// and one at the end.
pub fn tell(core: &Core, door: &Door, stop: &AtomicBool, asks: &UnixStream) {
    compare::telling(stop, asks, |over, say| {
        let done = heard(asks).and_then(|asked| {
            let clients = door.in_tenant(&asked.tenant).join(", ");
            // The core refuses the default one, whatever clients it has.
            if asked.apply && asked.tenant != DEFAULT_TENANT && !clients.is_empty() {
                return Err(format!(
                    "the file of this server has clients of it: {clients}. Take them out, in \
                     every node, and have the file read again"
                ));
            }
            let done = core.remove_tenant(&asked, over, &mut |line| say(line))?;
            Ok((asked, clients, done))
        });
        let (asked, clients, done) = match done {
            Ok(done) => done,
            Err(why) => return format!("{NOT_DONE}{why}"),
        };
        let (name, objects, keys) = (&asked.tenant, done.objects, done.keys);
        let becomes = match asked.keys {
            Keys::Destroy if done.later => {
                "DESTROYED, and still in the backend until the date that the audit trail has for \
                 each"
            }
            Keys::Destroy => "DESTROYED",
            Keys::Leave => "left in the backend, with nobody to use them",
        };
        if !asked.apply {
            let first = match clients.is_empty() {
                true => String::new(),
                false => format!(" The file has clients of it, to be taken out first: {clients}."),
            };
            return format!(
                "{DONE}nothing was changed. {name} has {objects} objects, {keys} of them with a \
                 key, which would be {becomes}.{first} --apply does it, and nothing undoes it"
            );
        }
        log::warn!(
            "THE TENANT {name:?} IS REMOVED: it had {objects} objects, and {} are left, with the \
             creations that are not finished",
            done.left
        );
        match done.left {
            0 => format!("{DONE}{name} is removed: {objects} objects, {keys} keys {becomes}"),
            left => format!(
                "{LEFT}{left}, objects or creations that are not finished. {name} is closed, and \
                 asking for it again goes on"
            ),
        }
    });
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn what_becomes_of_the_keys_is_always_said() {
        for wrong in [
            &[][..],
            &["--apply"],
            &["--keys"],
            &["--keys", "keep"],
            &["--keys", "destroy", "--now"],
            &["--keys", "--apply"],
        ] {
            assert!(read("acme", wrong).is_err(), "{wrong:?}");
        }
        assert!(read("no such name", &["--keys", "leave"]).is_err());
        let asked = read("acme", &["--keys", "leave"]).unwrap();
        assert_eq!((asked.keys, asked.apply), (Keys::Leave, false));
        let asked = read("acme", &["--apply", "--keys", "destroy"]).unwrap();
        assert_eq!((asked.keys, asked.apply), (Keys::Destroy, true));
    }

    #[test]
    fn what_comes_cut_is_not_done() {
        for (came, whole) in [
            ("acme destroy --apply\n", true),
            ("acme destroy look\n", true),
            ("acme destroy --apply", false),
            ("acme destroy\n", false),
            ("acme  --apply\n", false),
            ("", false),
        ] {
            let (mut here, there) = UnixStream::pair().unwrap();
            here.write_all(came.as_bytes()).unwrap();
            drop(here);
            assert_eq!(heard(&there).is_ok(), whole, "{came:?}");
        }
    }
}
