//! How much the server is used and what it runs on, for the first screen of the console:
//! the family `overview` of the calls ([`calls`](super)). Decision 0105.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant, SystemTime};

use kmipkit::protocol::Enumerated;
use kmipkit::spec::Enumeration;
use kmipkit::transport::tls::TlsVersion;
use kmipkit_server_core::counts::Done;
use kmipkit_server_core::store::{Counted, Database};
use serde_json::{Value, json};

use super::server::node;
use super::{Answered, Ask};
use crate::audit::Outside;
use crate::config::Config;
use crate::configuration::rfc3339;
use crate::history::{History, Hour, Work};
use crate::machine::{self, Worked};
use crate::status::backend;

/// How often the objects are counted, at most, however many ask.
const COUNT: Duration = Duration::from_secs(30);

/// How often PostgreSQL is asked how it is, at most.
const DATABASE: Duration = Duration::from_secs(5);

/// How often the counters are looked at.
const LOOK: Duration = Duration::from_secs(1);

/// How often the processor is, and how many of those are kept: what it does now is what it did
/// since the first of them.
const PROCESSOR: Duration = Duration::from_secs(5);
const PROCESSOR_LOOKS: usize = 3;

/// What is kept between one look and the next.
pub struct Overview {
    /// The folders whose disks are looked at, by what they are for.
    folders: Vec<(&'static str, PathBuf)>,
    status_socket: Option<PathBuf>,
    minimum_tls: TlsVersion,
    /// The requests and the calls to the plugin, once [`watch`](Overview::watch) runs.
    requests: Mutex<Option<History>>,
    plugin: Mutex<Option<History>>,
    worked: Mutex<VecDeque<Worked>>,
    /// When the objects were last counted, by the one who counts them now if there is
    /// one, and what the last count that went well said.
    counting: Mutex<Option<Instant>>,
    objects: Mutex<Option<(SystemTime, Vec<Counted>)>>,
    /// What PostgreSQL said the last time, if it answered.
    database: Mutex<Option<(Instant, Option<Database>)>>,
}

impl Overview {
    pub fn new(config: &Config) -> Overview {
        let audit = match &config.audit {
            Some(Outside::File(file)) => file.parent(),
            _ => None,
        };
        // A path with no folder is of the one where the server runs.
        let folder = |folder: &std::path::Path| match folder.as_os_str().is_empty() {
            true => PathBuf::from("."),
            false => folder.to_owned(),
        };
        let folders = [
            audit.map(|audit| ("audit_trail", folder(audit))),
            Some(("configuration", folder(&config.said.folder))),
        ];
        Overview {
            folders: folders.into_iter().flatten().collect(),
            status_socket: config.status_socket.clone(),
            minimum_tls: config.door.minimum_tls,
            requests: Mutex::default(),
            plugin: Mutex::default(),
            worked: Mutex::default(),
            counting: Mutex::default(),
            objects: Mutex::default(),
            database: Mutex::default(),
        }
    }

    /// Until `stop` is set, looks at what the door and the gate count and at what the
    /// processor does.
    pub fn watch(&self, (requests, plugin): (&Done, &Done), stop: &AtomicBool) {
        let mut processor = Instant::now();
        while !stop.load(Ordering::SeqCst) {
            let now = (SystemTime::now(), Instant::now());
            for (history, done) in [(&self.requests, requests), (&self.plugin, plugin)] {
                locked(history)
                    .get_or_insert_with(|| History::new(done, now))
                    .look(done, now);
            }
            if now.1 >= processor {
                let worked = Worked::now(&machine::system);
                let mut all = locked(&self.worked);
                all.push_back(worked);
                if all.len() > PROCESSOR_LOOKS {
                    all.pop_front();
                }
                processor = now.1 + PROCESSOR;
            }
            while now.1.elapsed() < LOOK && !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    /// The objects as they were last counted, and when: now, if that was long ago and
    /// nobody is counting them.
    fn objects(&self, ask: &Ask<'_>) -> Option<(SystemTime, Vec<Counted>)> {
        let turn = match self.counting.try_lock() {
            Ok(turn) => Some(turn),
            Err(TryLockError::Poisoned(turn)) => Some(turn.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        let turn = turn.filter(|last| last.is_none_or(|last| last.elapsed() >= COUNT));
        if let Some(mut turn) = turn {
            let at = SystemTime::now();
            let now = at.duration_since(SystemTime::UNIX_EPOCH);
            let now = now.map_or(0, |now| now.as_secs().cast_signed());
            match ask.server.store.objects_counted(now, true) {
                Ok(counted) => *locked(&self.objects) = Some((at, counted)),
                Err(error) => log::warn!("the console: the objects cannot be counted: {error}"),
            }
            *turn = Some(Instant::now());
        }
        locked(&self.objects).clone()
    }

    /// How PostgreSQL is, if it answers. Whoever asks meanwhile waits for the same answer.
    fn database(&self, ask: &Ask<'_>) -> Option<Database> {
        let mut last = locked(&self.database);
        if let Some((_, said)) = last.as_ref().filter(|(at, _)| at.elapsed() < DATABASE) {
            return said.clone();
        }
        // The status says why it does not.
        let said = ask.server.store.database().ok();
        *last = Some((Instant::now(), said.clone()));
        said
    }

    /// What there is of the last hour, of the counters of `history`.
    fn hour(history: &Mutex<Option<History>>, done: &Done) -> Hour {
        let now = (SystemTime::now(), Instant::now());
        locked(history)
            .get_or_insert_with(|| History::new(done, now))
            .until(done, now)
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `getSummary`: what this node did in the last hour, and how many objects there are.
pub fn get_summary(ask: &Ask<'_>) -> Answered {
    let numbers = ask.numbers();
    let hour = Overview::hour(&ask.server.overview.requests, numbers.items);
    let objects = ask.server.overview.objects(ask);
    let objects = objects.map(|(at, all)| {
        let items = all.iter().map(|one| {
            json!({
                "object_type": named(one.object_type),
                "state": named(one.state),
                "count": one.count,
            })
        });
        json!({
            "counted_at": rfc3339(at),
            "total": all.iter().map(|one| one.count).sum::<u64>(),
            "items": items.collect::<Vec<_>>(),
        })
    });
    let failures =
        (hour.failures.iter()).map(|(reason, count)| json!({ "reason": reason, "count": count }));
    let operations =
        (hour.kinds.iter()).map(|(name, done)| json!({ "operation": name, "work": work(*done) }));
    let minutes = hour.minutes.iter().map(|minute| {
        let operations = minute.kinds.iter();
        let operations = operations.map(|(name, count)| ((*name).to_owned(), json!(count)));
        json!({
            "at": rfc3339(minute.ended),
            "seconds": minute.seconds,
            "count": minute.count,
            "failed": minute.failed,
            "operations": operations.collect::<Value>(),
        })
    });
    Ok(json!({
        "at": rfc3339(SystemTime::now()),
        "node": node(ask.server),
        "objects": objects,
        "requests": {
            "per_second": { "now": hour.now, "most": hour.most },
            "seconds": hour.seconds as u64,
            "all": work(hour.all),
            "failures": failures.collect::<Vec<_>>(),
            "operations": operations.collect::<Vec<_>>(),
            "minutes": minutes.collect::<Vec<_>>(),
        },
        "connections": { "open": numbers.open, "most": numbers.most },
    }))
}

/// `getInfrastructure`: the machine, PostgreSQL, the plugin, and what listens.
pub fn get_infrastructure(ask: &Ask<'_>) -> Answered {
    let (server, overview) = (ask.server, &ask.server.overview);
    let processor = {
        let worked = locked(&overview.worked);
        worked
            .front()
            .zip(worked.back())
            .map(|(first, last)| last.since(first))
    };
    let of_the_processor =
        |of: fn(&machine::Processor) -> Option<f64>| processor.as_ref().and_then(of);
    let memory = machine::memory(&machine::system);
    let within = |limited| if limited { "limit" } else { "machine" };
    let disks = machine::disks(&overview.folders);
    let disks = disks.iter().map(|disk| {
        json!({
            "used_for": disk.used_for,
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
        })
    });
    let (open, most) = machine::open_files();
    let database = overview.database(ask);
    let (info, _) = &server.plugin;
    let gate = server.core.gate();
    let counts = gate.counts();
    let (state, why) = backend(server.core.backend(), gate.is_open());
    let calls = Overview::hour(&overview.plugin, counts.calls);
    Ok(json!({
        "at": rfc3339(SystemTime::now()),
        "node": node(server),
        "up_seconds": server.node.1.elapsed().unwrap_or_default().as_secs(),
        "processor": {
            "within": within(processor.as_ref().is_some_and(|one| one.limited)),
            "cores": of_the_processor(|one| one.cores),
            "used": of_the_processor(|one| one.used),
            "used_by_server": of_the_processor(|one| one.used_by_server),
            "load": machine::load(&machine::system),
        },
        "memory": {
            "within": within(memory.limited),
            "total_bytes": memory.total,
            "used_bytes": memory.used,
            "server_bytes": memory.server,
        },
        "disks": disks.collect::<Vec<_>>(),
        "files": { "open": open, "most": most },
        "postgresql": database.as_ref().map(|database| json!({
            "version": database.version,
            "answer_seconds": database.took.as_secs_f64(),
            "database_bytes": database.bytes,
            "connections": connections(database.connections),
        })),
        "plugin": {
            "name": info.name,
            "version": info.version,
            "backend": { "state": state, "why": why },
            "calls": {
                "running": counts.running,
                "waiting": counts.waiting,
                "at_once": gate.capabilities().max_concurrent,
            },
            "work": work(calls.all),
        },
        "services": services(ask, database.as_ref(), state == "down"),
    }))
}

/// What listens and what the server uses, on and off.
fn services(ask: &Ask<'_>, database: Option<&Database>, backend_is_down: bool) -> Value {
    let (server, overview, numbers) = (ask.server, &ask.server.overview, ask.numbers());
    let addresses = server.what.get().map(|what| &what["addresses"]);
    let address = |name: &str| addresses.and_then(|all| all[name].as_str());
    let tls: &[&str] = match overview.minimum_tls {
        TlsVersion::Tls13 => &["1.3"],
        _ => &["1.2", "1.3"],
    };
    let one = |name: &str, state: &str, address: Option<&str>, tls: &[&str], connections: Value| {
        json!({
            "name": name,
            "state": state,
            "address": address,
            "tls": tls,
            "connections": connections,
        })
    };
    // A door that is there is open: the server would not have started without it.
    let door = |name: &str, address: Option<&str>, tls: &[&str], connections: Value| match address {
        Some(_) => one(name, "active", address, tls, connections),
        None => one(name, "off", None, &[], Value::Null),
    };
    let answers = |answers: bool| if answers { "active" } else { "failing" };
    let console = (numbers.console)
        .map(|(places, _)| connections((places.open() as u64, places.most() as u64)));
    let kmip = connections((numbers.open as u64, numbers.most as u64));
    let path = |path: &std::path::Path| path.display().to_string();
    let status_socket = overview.status_socket.as_deref().map(path);
    let plugin = server.plugin.1.as_ref().map(|socket| path(socket.path()));
    let tls_of_postgresql = database.and_then(|database| database.tls.as_deref());
    json!([
        door("kmip", address("kmip"), tls, kmip),
        door("https", address("https"), tls, Value::Null),
        door("console", address("console"), tls, json!(console)),
        door("metrics", address("metrics"), &[], Value::Null),
        door("status_socket", status_socket.as_deref(), &[], Value::Null),
        one(
            "plugin",
            answers(!backend_is_down),
            plugin.as_deref(),
            &[],
            Value::Null
        ),
        one(
            "postgresql",
            answers(database.is_some()),
            None,
            tls_of_postgresql.as_slice(),
            json!(database.map(|database| connections(database.connections))),
        ),
    ])
}

/// A `Connections` of the contract: those open, and the most.
fn connections((open, most): (u64, u64)) -> Value {
    json!({ "open": open, "most": most })
}

/// A `Work` of the contract.
fn work(work: Work) -> Value {
    json!({
        "count": work.count,
        "failed": work.failed,
        "mean_seconds": work.mean,
        "p95_seconds": work.p95,
    })
}

/// The name of KMIP of a value, or its number, as its JSON writes one that it does not know.
fn named<T: Enumeration>(value: Enumerated<T>) -> String {
    match value.known() {
        Some(known) => known.wire_name().to_owned(),
        None => format!("0x{:08X}", value.value()),
    }
}

#[cfg(test)]
#[path = "overview/tests.rs"]
mod tests;
