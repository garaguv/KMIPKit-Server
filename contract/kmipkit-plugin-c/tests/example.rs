//! The example in C, `example/kmipkit_plugin_example.c`: the checker of the
//! contract passes it, and it is what its guide shows.

mod common;

use std::fs::{create_dir, read_dir, remove_dir_all, rename, write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use common::load;
use kmipkit_plugin::Config;
use kmipkit_plugin_check::{Options, Switch, check_with};

const SOURCE: &str = "example/kmipkit_plugin_example.c";

fn folder(name: &str) -> (PathBuf, Config) {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let folder = folder.join(format!("{name}-{}", std::process::id()));
    create_dir(&folder).unwrap();
    let settings = serde_json::json!({ "folder": folder }).to_string();
    (folder, Config::new(settings))
}

/// With what takes the backend away, which `check-plugin` cannot do.
#[test]
fn the_checker_passes_it() {
    let library = load("example", SOURCE, &[]).unwrap();
    let (keys, config) = folder("example-keys");
    // What a creation that was cut left: `open` takes it away.
    write(keys.join("6b6579.draft"), [1; 17]).unwrap();
    let (here, away) = (keys.clone(), keys.with_extension("away"));
    let mut options = Options::default();
    // The sanitizers keep what is freed for a while, and look for leaks in
    // their own way.
    options.endurance = (!common::sanitized()).then_some(Duration::from_secs(5));
    options.switch = Some(Switch::new(move |there| {
        let (from, to) = match there {
            true => (&away, &here),
            false => (&here, &away),
        };
        rename(from, to).map_err(|error| error.to_string())
    }));
    let report = check_with(&library, &config, &options);
    let left = read_dir(&keys).unwrap().count();
    remove_dir_all(&keys).unwrap();
    assert!(report.passed(), "{report}");
    assert_eq!(left, 0, "the checker destroys what it creates");
    println!("{report}");
}

#[test]
fn it_passes_with_the_sanitizers_too() {
    common::again_with_the_sanitizers();
}

/// The program, as whoever starts it by hand meets it.
#[test]
fn the_program_says_what_is_wrong_before_it_listens() {
    let run = |arguments: &[&str]| {
        let program = env!("CARGO_BIN_EXE_kmipkit-plugin-c");
        let done = Command::new(program).args(arguments).output().unwrap();
        assert!(!done.status.success(), "{arguments:?}");
        String::from_utf8(done.stderr).unwrap()
    };
    assert!(run(&["--socket", "/x/y"]).contains("--library is missing"));
    assert!(run(&["--library"]).contains("--library is missing"));
    let said = run(&["--library", "/nowhere/lib.so", "--socket", "/x/y"]);
    assert!(said.contains("ERROR /nowhere/lib.so: "), "{said}");
    let library = common::build("program", SOURCE, &[]);
    let path = library.to_str().unwrap();
    let said = run(&["--library", path, "--library", path]);
    let more = run(&["--socket", "/x/y", "--library", path]);
    std::fs::remove_file(&library).unwrap();
    assert!(
        said.contains("--library: there is no such option"),
        "{said}"
    );
    // The library was loaded, and the rest is of any plugin.
    assert!(more.contains("--server-user is missing"), "{more}");
}

/// The text without the space at the ends of its lines.
fn lines(text: &str) -> String {
    text.lines()
        .map(|line| format!("{}\n", line.trim()))
        .collect()
}

#[test]
fn the_code_of_the_guide_is_that_of_the_example() {
    let source = lines(include_str!("../example/kmipkit_plugin_example.c"));
    let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/plugin-author-c.md");
    let guide = lines(&std::fs::read_to_string(guide).unwrap());
    let blocks: Vec<_> = guide.split("```c\n").skip(1).collect();
    assert!(blocks.len() > 5);
    for block in blocks {
        let (block, _) = block.split_once("```").unwrap();
        assert!(source.contains(block), "{block}");
    }
}
