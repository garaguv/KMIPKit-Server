//! Builds a library in C and loads it.
#![allow(dead_code)] // Each file of tests uses a part.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use kmipkit_plugin::{Context, RequestId};
use kmipkit_plugin_c::Library;

/// Set in the second pass, when the libraries have the sanitizers.
const SANITIZED: &str = "KMIPKIT_C_SANITIZED";

/// Compiles a file of this package, with every warning as an error, into a
/// library that is called `name`.
pub fn build(name: &str, source: &str, more: &[&str]) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sanitized = std::env::var_os(SANITIZED).is_some();
    let number = std::process::id();
    let library = format!("{name}-{number}.so");
    let library = Path::new(env!("CARGO_TARGET_TMPDIR")).join(library);
    let mut compiler = Command::new("cc");
    compiler
        // The compiler has leaks of its own.
        .env_remove("LD_PRELOAD")
        .args(["-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror"])
        .args(["-O1", "-g", "-fPIC", "-shared", "-fvisibility=hidden"]);
    if sanitized {
        compiler.args([
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
        ]);
    }
    let done = compiler
        .args(more)
        .arg("-I")
        .arg(root.join("include"))
        .arg(root.join(source))
        .arg("-o")
        .arg(&library)
        .status()
        .unwrap();
    assert!(done.success(), "{source} does not compile");
    // Whatever the umask is: one that others can write is not loaded.
    std::fs::set_permissions(&library, PermissionsExt::from_mode(0o755)).unwrap();
    library
}

/// Builds a library, loads it and takes its file away.
pub fn load(name: &str, source: &str, more: &[&str]) -> Result<Library, String> {
    let file = build(name, source, more);
    let loaded = Library::load(&file);
    std::fs::remove_file(&file).unwrap();
    loaded
}

/// A context of the server itself, with an hour.
pub fn context() -> Context<'static> {
    let deadline = Instant::now() + Duration::from_secs(3600);
    Context::new(RequestId([7; 16]), deadline)
}

/// Runs the tests of this file again with the libraries built with the
/// sanitizers of memory and of undefined behaviour, which end the process at
/// the first fault. A fault of the adapter in the memory of the library, or
/// what the library does not free, is seen too.
pub fn again_with_the_sanitizers() {
    if std::env::var_os(SANITIZED).is_some() {
        return;
    }
    // A process that did not begin with it cannot load a library that needs
    // it.
    let sanitizer = Command::new("cc")
        .arg("-print-file-name=libasan.so")
        .output()
        .unwrap();
    let sanitizer = String::from_utf8(sanitizer.stdout).unwrap();
    let sanitizer = std::fs::canonicalize(sanitizer.trim()).unwrap();
    let done = Command::new(std::env::current_exe().unwrap())
        .env(SANITIZED, "1")
        .env("LD_PRELOAD", sanitizer)
        .env("ASAN_OPTIONS", "detect_leaks=1:detect_stack_use_after_return=1")
        .env("UBSAN_OPTIONS", "print_stacktrace=1")
        .output()
        .unwrap();
    assert!(
        done.status.success(),
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
}
