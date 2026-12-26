//! The core's side of a plugin that runs in a process of its own: a
//! [`Plugin`] and its [`Backend`] that pass each call over a Unix socket,
//! as the messages of `kmipkit-plugin-grpc`.
//!
//! The core sees a plugin like any other. What this adds is what a process
//! apart needs, and nothing of the contract: who may be at the other end
//! ([`Socket`]), a greeting on every connection, a deadline that is kept
//! whatever the plugin does, a size and a cost for every message, and what
//! happens when the plugin is gone (`remote`). Decision 0030 has the
//! reasons, and `docs/configuration.md` what the operator writes.
//!
//! ```no_run
//! use std::time::Duration;
//!
//! use kmipkit_plugin::{Config, Plugin};
//! use kmipkit_server_grpc::{PluginProcess, Socket};
//!
//! let socket = Socket::new("/run/kmipkit-acme/plugin.sock", 990)?;
//! let plugin = PluginProcess::find(socket, Duration::from_secs(30))?;
//! assert_eq!(plugin.info().name, "acme");
//! let backend = plugin.open(&Config::new("{}"))?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # The threads
//!
//! The core is synchronous (decision 0003), and `tokio` stays in here. One
//! thread moves the bytes. A call waits, and is written and read, in the
//! thread that makes it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kmipkit_plugin::{
    Backend, BackendError, Capabilities, Config, ContractVersion, ErrorKind, LoadedLibrary, Plugin,
    PluginInfo, checked,
};
use kmipkit_plugin_grpc::{SPOKEN, agree, proto};
use tokio::runtime::Runtime;

use crate::channel::{Connection, Failed};
use crate::remote::Remote;

mod channel;
mod remote;
mod socket;
#[cfg(feature = "testing")]
pub mod testing;

pub use socket::Socket;

/// A plugin that runs in a process of its own, and was there when it was
/// looked for.
pub struct PluginProcess {
    end: End,
    info: PluginInfo,
}

/// What the server lets a plugin in another process do, whatever the plugin
/// says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// The most data of one call, if the plugin says more.
    pub max_message_bytes: u32,
    /// The most calls at once, if the plugin says more. With the other, it
    /// is what bounds the memory its answers take.
    pub max_concurrent: u32,
    /// The SHA-256 of each library the plugin may say it has loaded. With
    /// none, nobody checks.
    pub libraries: Vec<[u8; 32]>,
}

impl Default for Limits {
    /// As much as any plugin of this repository asks for by default.
    fn default() -> Limits {
        Limits {
            max_message_bytes: 16 << 20,
            max_concurrent: 64,
            libraries: Vec::new(),
        }
    }
}

/// The other end: what a new connection needs.
#[derive(Clone)]
struct End {
    socket: Socket,
    /// How long opening the backend, and closing it, may take.
    timeout: Duration,
    limits: Limits,
    runtime: Arc<Runtime>,
}

impl PluginProcess {
    /// Connects to the plugin and greets it, to know who it is. `timeout`
    /// is how long that may take, and then opening its backend.
    ///
    /// Fails with [`Unavailable`](ErrorKind::Unavailable) if nobody is
    /// there, or somebody else, or a plugin that speaks another contract.
    pub fn find(socket: Socket, timeout: Duration) -> Result<PluginProcess, BackendError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("plugin")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|error| unavailable(format!("the thread of the plugin: {error}")))?;
        let end = End {
            socket,
            timeout,
            limits: Limits::default(),
            runtime: Arc::new(runtime),
        };
        let (_, info, _) = end.greet(0, Instant::now() + timeout)?;
        Ok(PluginProcess { end, info })
    }

    /// With other limits than those of [`Limits::default`].
    pub fn with_limits(mut self, limits: Limits) -> PluginProcess {
        self.end.limits = limits;
        self
    }
}

impl Limits {
    /// What the plugin can do as the server takes it: no more than these
    /// limits.
    fn cut(&self, capabilities: &mut Capabilities) {
        for (what, said, most) in [
            (
                "max_message_bytes",
                &mut capabilities.max_message_bytes,
                self.max_message_bytes,
            ),
            (
                "max_concurrent",
                &mut capabilities.max_concurrent,
                self.max_concurrent,
            ),
        ] {
            if *said > most {
                log::warn!(
                    "the {what} of the plugin is {said}, and the server goes to {most}: \
                     plugin.{what}"
                );
                *said = most;
            }
        }
    }

    /// Fails if the plugin says it has loaded what is not written here.
    ///
    /// It is the plugin that says it: this finds an update nobody approved,
    /// and not a plugin that lies (decision 0073).
    fn approve(&self, loaded: &[LoadedLibrary]) -> Result<(), BackendError> {
        let unknown = |library: &&LoadedLibrary| !self.libraries.contains(&library.sha256);
        let unknown: Vec<String> = loaded.iter().filter(unknown).take(20).map(named).collect();
        let unknown = unknown.join(", ");
        match (self.libraries.is_empty(), loaded.is_empty()) {
            (true, true) => log::info!(
                "the plugin says it has loaded no library of others. Nobody checks it: there is \
                 no plugin.libraries_sha256"
            ),
            (true, false) => log::warn!(
                "nobody checks what the plugin has loaded: there is no plugin.libraries_sha256. \
                 It says: {unknown}"
            ),
            (false, true) => {
                return Err(unavailable(
                    "the plugin is not used: it says it has loaded no library of others, and \
                     plugin.libraries_sha256 is for one that does",
                ));
            }
            (false, false) if !unknown.is_empty() => {
                return Err(unavailable(format!(
                    "the plugin is not used: it has loaded what is not in \
                     plugin.libraries_sha256: {unknown}"
                )));
            }
            (false, false) => {}
        }
        Ok(())
    }
}

/// A library, for a line of the log.
fn named(library: &LoadedLibrary) -> String {
    let sum: String = library.sha256.iter().map(|b| format!("{b:02x}")).collect();
    format!("{} (SHA-256 {sum})", line(&library.path))
}

impl Plugin for PluginProcess {
    /// What the plugin said when it was found.
    fn info(&self) -> PluginInfo {
        self.info.clone()
    }

    /// Opens the backend, on a connection of its own.
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let remote = Remote::open(self.end.clone(), self.info.name.clone(), config.clone())?;
        Ok(checked(Box::new(remote)))
    }
}

impl End {
    /// A new connection with a plugin that speaks our contract, who it is,
    /// and the version of the contract the two speak.
    fn greet(
        &self,
        number: u64,
        deadline: Instant,
    ) -> Result<(Connection, PluginInfo, ContractVersion), BackendError> {
        let connected = self.runtime.block_on(async {
            let connection = Connection::new(&self.socket, number);
            let connected = tokio::time::timeout_at(deadline.into(), connection).await;
            connected.unwrap_or_else(|_| Err("no connection before the deadline".to_owned()))
        });
        let connection = connected.map_err(unavailable)?;
        let request = proto::GreetRequest::new().map_err(|error| unavailable(error.to_string()))?;
        let answer = connection.call(
            "/kmipkit.plugin.Plugin/Greet",
            request,
            kmipkit_plugin_grpc::largest_message(0),
            deadline,
        );
        let answer: proto::GreetReply = self.runtime.block_on(answer).map_err(|failed| {
            let (Failed::NotSent(why) | Failed::NoAnswer(why)) = failed;
            unavailable(format!("it does not answer the greeting: {why}"))
        })?;
        let mut info = answer
            .read()
            .map_err(|error| unavailable(format!("its greeting cannot be read: {error}")))?;
        let contract = agree(&SPOKEN, &info.contract)
            .map_err(|error| unavailable(line(&error.to_string())))?;
        for text in [&mut info.name, &mut info.vendor, &mut info.version] {
            *text = line(text);
        }
        Ok((connection, info, contract))
    }
}

/// The backend cannot be reached, and nothing changed in it.
fn unavailable(why: impl Into<String>) -> BackendError {
    BackendError::new(ErrorKind::Unavailable, why)
}

/// A text the other end wrote, for one line of the log: it cannot begin
/// another, nor fill the disk.
fn line(text: &str) -> String {
    let printed = |c: char| if c.is_control() { ' ' } else { c };
    text.chars().take(500).map(printed).collect()
}
