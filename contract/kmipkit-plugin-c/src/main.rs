//! A plugin that is a C library, in a process of its own:
//! `docs/plugin-author-c.md`.

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use kmipkit_plugin_c::Library;

fn main() -> ExitCode {
    let mut arguments: Vec<OsString> = std::env::args_os().collect();
    // What is left is of any plugin. A second `--library` is left too, and is
    // refused there.
    let at = arguments.iter().position(|one| one == "--library");
    let library = at.filter(|at| at + 1 < arguments.len());
    let library = library.and_then(|at| arguments.drain(at..at + 2).nth(1));
    let Some(library) = library else {
        say("--library is missing: the path of the C library");
        return ExitCode::from(2);
    };
    match Library::load(Path::new(&library)) {
        Ok(library) => kmipkit_plugin_process::run_with(library, arguments),
        Err(why) => {
            say(&format!("ERROR {}: {why}", library.display()));
            ExitCode::FAILURE
        }
    }
}

/// `eprintln!` panics when it cannot write.
fn say(line: &str) {
    writeln!(std::io::stderr(), "{line}").ok();
}
