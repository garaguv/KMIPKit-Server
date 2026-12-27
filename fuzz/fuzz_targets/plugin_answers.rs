//! A plugin in a process of its own that answers one call with anything:
//! the bytes go through the socket to the server that asked, which is in the
//! middle of an operation. The plugin did what it was asked, and what it says
//! of it may be a lie, or no message at all.
//!
//! Whatever it was, the client has a response that can be read; the server
//! goes on; and once the plugin answers well again, the journal has no row
//! that the task cannot end. What a lie leaves in the backend is not looked
//! at: the server knows what the plugin says.
//!
//! The input is the number of the operation (`lab::asks::ASKS`), that of the
//! call (`lab::asks::CALLS`) and the message of its answer.
#![no_main]

#[path = "../../server/kmipkit-server-core/tests/lab/mod.rs"]
mod lab;

use std::os::unix::fs::{DirBuilderExt, MetadataExt};

use kmipkit_server_grpc::testing::{Fault, Served};
use kmipkit_server_grpc::{PluginProcess, Socket};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use lab::asks::{ASKS, CALLS, client, version};
use lab::*;
use libfuzzer_sys::fuzz_target;

/// How many inputs a server answers before another takes its place.
const MOST: u32 = 100;

struct Server {
    lab: Lab,
    served: Served,
    asked: u32,
}

impl Server {
    fn new() -> Server {
        // The runtime of Rust does this for a program, and a fuzzer begins
        // without it: a plugin that cuts its socket is an error to read.
        let ignored = Arc::<AtomicBool>::default();
        signal_hook::flag::register(signal_hook::consts::SIGPIPE, ignored).unwrap();
        let folder = std::env::temp_dir().join(format!("kmipkit-fuzz-{}", std::process::id()));
        let mut private = std::fs::DirBuilder::new();
        private.mode(0o700).recursive(true).create(&folder).unwrap();
        let path = folder.join("plugin.sock");
        let fake = Arc::new(FakePlugin::new());
        let served = Served::new(fake.clone(), &path).unwrap();
        let user = std::fs::metadata(&folder).unwrap().uid();
        let socket = Socket::new(path, user).unwrap();
        let plugin = PluginProcess::find(socket, Duration::from_secs(5)).unwrap();
        let settings = Settings {
            // Longer than any good answer takes on a slow machine.
            call_timeout: Duration::from_secs(10),
            ..Settings::default()
        };
        let lab = Lab::reaching(fake, &plugin, settings, None);
        let asked = 0;
        Server { lab, served, asked }
    }
}

/// Not of the thread: what is of it is dropped when the fuzzer ends, after
/// what the connections to the catalogue need.
static SERVER: Mutex<Option<Server>> = Mutex::new(None);

fuzz_target!(|data: &[u8]| {
    let [ask, call, message @ ..] = data else {
        return;
    };
    let ask = &ASKS[usize::from(*ask) % ASKS.len()];
    let call = CALLS[usize::from(*call) % CALLS.len()];
    let mut kept = SERVER.lock().unwrap();
    let mut server = kept.take().unwrap_or_else(Server::new);
    let Server { lab, served, asked } = &mut server;
    let version = version(ask);
    let item = (ask.item)(lab, version);
    served.calls();
    served.next(call, Fault::Answers(message.to_vec()));
    // Whatever it answers: `ask_as` reads the response.
    lab.ask_as(client(ask), &RequestMessage::new(version, vec![item]));
    // If nobody made that call yet, the task may.
    if !served.calls().iter().any(|made| made == call) {
        lab.pass();
    }
    served.forget();
    // The plugin answers well again. If it was taken for one that fell, the
    // server waits a second or more before it asks it anything, and here
    // another one starts, on the same catalogue and the same backend.
    let fell = lab.create().is_err();
    if fell {
        lab.restart();
    }
    if fell || open(&lab.phases()) > 0 {
        lab.ended();
        lab.create().expect("the server goes on");
    }
    *asked += 1;
    *kept = (!fell && *asked < MOST).then_some(server);
});
