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

/// A core with the plugin. The program outlives the core that uses it. What the
/// tests ask of a destruction is the same if the backend erases the key later.
fn real(mut settings: Settings) -> (Lab, Program) {
    settings.may_destroy_later = true;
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

/// The library of a PKCS#11 token, lost in the middle of each change: before
/// and after each function that does one, and while a creation that was not
/// saved is undone. The plugin starts it again by itself, the server is not
/// told anything, and the journal ends each as any other that was cut.
///
/// `KMIPKIT_SHIM_CONTROL` is the file of
/// `plugins/kmipkit-plugin-pkcs11/tests/shim/shim.c`, which is then the
/// `library` of the settings.
#[test]
#[ignore = "needs the PKCS#11 plugin and a library that fails on purpose: KMIPKIT_SHIM_CONTROL"]
fn a_library_that_is_lost_in_the_middle_of_a_change_leaves_nothing_half_done() {
    let orders = std::env::var("KMIPKIT_SHIM_CONTROL").expect("KMIPKIT_SHIM_CONTROL names a file");
    std::fs::write(&orders, "").unwrap();
    let (lab, _program) = real(Settings::default());
    let mut number = 0;
    let mut lost = |when: &str, function: &str| {
        number += 1;
        std::fs::write(&orders, format!("fall-{when} {function} {number}")).unwrap();
    };
    // What the task of the server does every few seconds, until the backend is
    // there and nothing is open.
    let settled = |lab: &Lab| {
        let start = Instant::now();
        loop {
            lab.pass();
            if lab.core.gate().is_open() && !lab.phases().contains(&"open".to_owned()) {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(40),
                "{:?}",
                lab.rows()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    for (call, make) in makings(&lab) {
        let function = match call {
            "create_key" => "C_GenerateKey",
            "create_key_pair" => "C_GenerateKeyPair",
            _ => "C_CreateObject",
        };
        for (when, function) in [
            ("before", function),
            ("after", function),
            // It was made, and is lost before it is looked at.
            ("before", "C_GetAttributeValue"),
        ] {
            println!("real: {call}, lost {when} {function}");
            lost(when, function);
            make(&lab).unwrap_err();
            assert_eq!(lab.phases().last().unwrap(), "open", "{when} {function}");
            settled(&lab);
            assert!(lab.keys().is_empty(), "{call}, lost {when} {function}");
        }
        for when in ["before", "after"] {
            // The catalogue did not save it, and it is lost as it is undone.
            println!("real: {call}, lost {when} it is undone");
            lab.store.fail_at(4);
            lost(when, "C_DestroyObject");
            make(&lab).unwrap_err();
            lab.store.fail_at(0);
            assert_eq!(lab.phases().last().unwrap(), "open", "{call}, {when}");
            settled(&lab);
            assert!(lab.keys().is_empty(), "{call}, lost {when} it is undone");

            println!("real: destroy, after {call}, lost {when}");
            let id = make(&lab).unwrap();
            lost(when, "C_DestroyObject");
            lab.destroy(&id).unwrap_err();
            assert_eq!(lab.phases().last().unwrap(), "open", "{call}, {when}");
            settled(&lab);
            assert_eq!(lab.state(&id), State::Destroyed);
            assert!(lab.keys().is_empty(), "{call}, destroyed, lost {when}");
        }
    }
    // Lost before anything is asked to change: that is a clear no, and nobody
    // looks for a key. And PKCS#11 keeps no state: a change of it is of the
    // catalogue, and is done while the library is lost.
    let id = lab.create().unwrap();
    lost("before", "C_FindObjectsInit");
    lab.create().unwrap_err();
    assert_eq!(lab.phases().last().unwrap(), "failed");
    lab.activate(&id).unwrap();
    assert_eq!(lab.state(&id), State::Active);
    settled(&lab);
    // The one change of a key that PKCS#11 has is of its uses, and KMIP lets no
    // client ask for it: the token is not told, and no row is left open.
    let rows = lab.rows().len();
    let less = Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
    lab.change(&id, Change::Set(less.clone())).unwrap_err();
    lab.change(&id, Change::Modify(None, less.clone()))
        .unwrap_err();
    lab.change(&id, Change::Add(less)).unwrap_err();
    assert_eq!(lab.rows().len(), rows);
    let reason = Some(RevocationReasonCode::CessationOfOperation);
    lab.revoke(Version::V2_1, &id, reason, None).unwrap();
    lab.destroy(&id).unwrap();
    lab.settled();
}

/// A library whose search fails once while the journal settles, and works after
/// that. It is not the last word of the token: the key that no object has is
/// destroyed all the same, and the catalogue does not keep one that is gone.
#[test]
#[ignore = "needs the PKCS#11 plugin and a library that fails on purpose: KMIPKIT_SHIM_CONTROL"]
fn a_library_that_fails_once_does_not_end_what_the_journal_settles() {
    let orders = std::env::var("KMIPKIT_SHIM_CONTROL").expect("KMIPKIT_SHIM_CONTROL names a file");
    let are = |order: &str| std::fs::write(&orders, order).unwrap();
    are("");
    let (lab, _program) = real(Settings::default());
    // CKR_DEVICE_ERROR once the work is done, and CKR_GENERAL_ERROR of a search.
    let (lost, fails) = ("0x30", "before C_FindObjectsInit 0x5");

    // The key is found, and the search before it is destroyed fails.
    are(&format!("after C_GenerateKey {lost}"));
    lab.create().unwrap_err();
    are("");
    assert_eq!(lab.keys().len(), 1);
    let found = Stop::default();
    lab.cuts.next("find_key", Cut::Stopped(found.clone()));
    std::thread::scope(|scope| {
        scope.spawn(|| lab.pass());
        found.wait();
        are(fails);
        found.go();
    });
    are("");
    assert_eq!(lab.phases().last().unwrap(), "open", "{:?}", lab.rows());
    assert_eq!(lab.keys().len(), 1);
    lab.pass();
    assert!(lab.keys().is_empty());

    // The key was destroyed, and the search that would see it fails.
    let id = lab.create().unwrap();
    are(&format!("after C_DestroyObject {lost}"));
    lab.destroy(&id).unwrap_err();
    are(fails);
    lab.pass();
    are("");
    assert_eq!(lab.phases().last().unwrap(), "open", "{:?}", lab.rows());
    lab.pass();
    assert_eq!(lab.state(&id), State::Destroyed);
    assert!(lab.keys().is_empty());
    lab.settled();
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
