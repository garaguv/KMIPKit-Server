//! The journal with a real plugin, in a process of its own: what
//! `tests/journal.rs` cuts with the fake one, and the process killed.
//!
//! Every test needs a backend, and is ignored without one. The plugin is a
//! program that takes the options of `kmipkit_plugin_process::run`:
//!
//! ```bash
//! KMIPKIT_TEST_PLUGIN=target/debug/kmipkit-plugin-pkcs11 \
//!     KMIPKIT_TEST_PLUGIN_SETTINGS='{"library": "...", ...}' \
//!     cargo test -p kmipkit-server-core --test real -- --ignored --test-threads=1
//! ```
//!
//! Each test makes keys and destroys them, and says so if one is left. The
//! keys that were there before are not touched. Nothing else may make keys
//! in the backend meanwhile.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit_server_grpc::{PluginProcess, Socket};

mod lab;
use lab::makings::{self, makings};
use lab::*;

/// The program of the plugin, running.
struct Program {
    child: Child,
    folder: PathBuf,
}

impl Program {
    fn start() -> Program {
        let folder = PathBuf::from(format!("/tmp/kmipkit-real-{}", std::process::id()));
        let child = Program::spawn(&folder);
        Program { child, folder }
    }

    fn spawn(folder: &std::path::Path) -> Child {
        let program = std::env::var("KMIPKIT_TEST_PLUGIN")
            .expect("KMIPKIT_TEST_PLUGIN names the program of a plugin");
        let user = rustix::process::geteuid().as_raw().to_string();
        let mut command = Command::new(program);
        command.arg("--socket").arg(folder.join("plugin.sock"));
        command.args(["--server-user", &user]).stdin(Stdio::null());
        command.spawn().expect("the plugin starts")
    }

    /// Cut as nothing else cuts it, and started again.
    fn killed(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        self.child = Program::spawn(&self.folder);
    }

    /// The plugin, when it listens.
    fn plugin(&self) -> Arc<dyn Plugin> {
        let user = rustix::process::geteuid().as_raw();
        let start = Instant::now();
        loop {
            let socket = Socket::new(self.folder.join("plugin.sock"), user);
            let found = socket.map(|socket| PluginProcess::find(socket, Duration::from_secs(30)));
            match found {
                Ok(Ok(plugin)) => return Arc::new(plugin),
                _ if start.elapsed() < Duration::from_secs(20) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(Err(why)) => panic!("{why}"),
                Err(why) => panic!("{why:?}"),
            }
        }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// A core with the plugin. The program outlives the core that uses it.
fn real(settings: Settings) -> (Lab, Program) {
    let program = Program::start();
    let plugin = program.plugin();
    let text = std::env::var("KMIPKIT_TEST_PLUGIN_SETTINGS")
        .expect("KMIPKIT_TEST_PLUGIN_SETTINGS has the settings of the plugin");
    let backend = plugin.open(&Config::new(text)).unwrap();
    (Lab::real(plugin, backend, settings), program)
}

#[test]
#[ignore = "needs a real plugin: KMIPKIT_TEST_PLUGIN and KMIPKIT_TEST_PLUGIN_SETTINGS"]
fn a_key_that_is_made_and_not_saved_is_not_left() {
    let (lab, _program) = real(Settings::default());
    makings::a_key_that_is_made_and_not_saved_is_not_left(&lab);
}

#[test]
#[ignore = "needs a real plugin: KMIPKIT_TEST_PLUGIN and KMIPKIT_TEST_PLUGIN_SETTINGS"]
fn a_destruction_that_is_cut_is_finished() {
    let (lab, _program) = real(Settings::default());
    makings::a_destruction_that_is_cut_is_finished(&lab);
}

#[test]
#[ignore = "needs a real plugin: KMIPKIT_TEST_PLUGIN and KMIPKIT_TEST_PLUGIN_SETTINGS"]
fn a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one() {
    let (lab, _program) = real(Settings::default());
    makings::a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one(&lab);
}

#[test]
#[ignore = "needs a real plugin: KMIPKIT_TEST_PLUGIN and KMIPKIT_TEST_PLUGIN_SETTINGS"]
fn the_comparison_is_right_about_every_key() {
    let (lab, _program) = real(Settings::default());
    makings::the_comparison_is_right_about_every_key(&lab);
}

#[test]
#[ignore = "needs a real plugin: KMIPKIT_TEST_PLUGIN and KMIPKIT_TEST_PLUGIN_SETTINGS"]
fn a_key_the_backend_had_is_adopted_once() {
    let (lab, _program) = real(Settings::default());
    makings::a_key_the_backend_had_is_adopted_once(&lab);
}

#[test]
#[ignore = "needs a real plugin: KMIPKIT_TEST_PLUGIN and KMIPKIT_TEST_PLUGIN_SETTINGS"]
fn an_import_that_is_cut_leaves_what_there_was_or_the_new_object() {
    let (lab, _program) = real(Settings::default());
    makings::an_import_that_is_cut_leaves_what_there_was_or_the_new_object(&lab);
}

/// Clients that do not stop, and the process of the plugin killed again and
/// again under them, whatever it was doing.
#[test]
#[ignore = "needs a real plugin: KMIPKIT_TEST_PLUGIN and KMIPKIT_TEST_PLUGIN_SETTINGS"]
fn a_plugin_that_is_killed_again_and_again_leaves_nothing_behind() {
    let settings = Settings {
        journal_interval: Duration::from_millis(50),
        ..Settings::default()
    };
    let (lab, mut program) = real(settings);
    let makings = makings(&lab);
    let (stop, rest) = (AtomicBool::new(false), AtomicBool::new(false));
    let (mut made, mut refused) = (Vec::new(), 0);
    std::thread::scope(|scope| {
        scope.spawn(|| lab.core.run(&stop));
        let clients: Vec<_> = (0..4)
            .map(|number| {
                let make = makings[number % makings.len()].1;
                let (lab, rest) = (&lab, &rest);
                scope.spawn(move || {
                    let (mut made, mut refused) = (Vec::new(), 0);
                    while !rest.load(Ordering::SeqCst) {
                        match make(lab) {
                            Ok(id) if made.len() % 2 == 0 => made.push((id, true)),
                            // One that is destroyed, whatever is answered.
                            Ok(id) => {
                                let gone = lab.destroy(&id).is_ok();
                                made.push((id, !gone));
                            }
                            Err(_) => {
                                refused += 1;
                                std::thread::sleep(Duration::from_millis(5));
                            }
                        }
                    }
                    (made, refused)
                })
            })
            .collect();
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(700));
            program.killed();
            let start = Instant::now();
            while lab.core.gate().is_open() && start.elapsed() < Duration::from_secs(2) {
                std::thread::yield_now();
            }
            while !lab.core.gate().is_open() {
                assert!(start.elapsed() < Duration::from_secs(60));
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        rest.store(true, Ordering::SeqCst);
        for client in clients {
            let (its, no) = client.join().unwrap();
            made.extend(its);
            refused += no;
        }
        stop.store(true, Ordering::SeqCst);
    });
    println!("real: {} keys made, {refused} requests refused", made.len());
    assert!(made.len() > 10 && refused > 0);
    lab.settled();
    // What each client was answered is true.
    let objects = lab.objects();
    for (id, may_be_there) in &made {
        let (_, _, has_key) = objects.iter().find(|object| object.0 == *id).unwrap();
        assert!(*may_be_there || !has_key, "{id} was destroyed");
    }
    for (id, _, has_key) in objects {
        if has_key {
            lab.destroy(&id).unwrap();
        }
    }
    assert!(lab.keys().is_empty());
}
