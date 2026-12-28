//! The files of settings: any text as the file of a server, as that of a
//! lab, and as what the commands that check read of it. Each ends in the
//! settings or in an error that names what is wrong.
#![no_main]
#![allow(dead_code)]

// The modules of the program, which is not a library.
#[path = "../../server/kmipkit-server/src/audit.rs"]
mod audit;
#[path = "../../server/kmipkit-server/src/config.rs"]
mod config;
#[path = "../../server/kmipkit-server/src/lab.rs"]
mod lab;
#[path = "../../server/kmipkit-server/src/plugin.rs"]
mod plugin;
#[path = "../../server/kmipkit-server/src/program.rs"]
mod program;
#[path = "../../server/kmipkit-server/src/settings.rs"]
mod settings;

use std::path::PathBuf;
use std::sync::LazyLock;

use kmipkit_plugin_kmip::BridgePlugin;
use kmipkit_plugin_software::SoftwarePlugin;
use libfuzzer_sys::fuzz_target;

use plugin::BuiltIn;

/// What the root of the library has for its modules.
fn complain(why: impl std::fmt::Display) {
    drop(why.to_string());
}

/// Those of the program `kmipkit-server`, in its `src/bin`.
const PLUGINS: &[BuiltIn] = &[
    BuiltIn {
        plugin: || Box::new(SoftwarePlugin),
        check: |settings| kmipkit_plugin_software::Settings::from_json(settings).map(drop),
        files: &["master_keys.file"],
        secret_files: &[],
        about: "",
        settings: None,
    },
    BuiltIn {
        plugin: || Box::new(BridgePlugin),
        check: |settings| kmipkit_plugin_kmip::Settings::from_json(settings).map(drop),
        files: &["server_ca_file", "certificate_file", "key_file"],
        secret_files: &[],
        about: "",
        settings: None,
    },
];

/// A folder with what the examples name, so that they are read to the end.
static FOLDER: LazyLock<(PathBuf, lab::Lab)> = LazyLock::new(|| {
    let folder = std::env::temp_dir().join(format!("kmipkit-fuzz-config-{}", std::process::id()));
    let made = lab::Lab::make(&folder).unwrap();
    std::fs::create_dir_all(folder.join("clients")).unwrap();
    // The names in docs/configuration.md. Those with a secret are copies of
    // the key, which is of its owner alone.
    for (name, from) in [
        ("server.pem", made.certificate()),
        ("server.key", made.key()),
        ("clients-ca.pem", made.authority()),
        ("catalogue-ca.pem", made.authority()),
        ("clients/app.pem", made.client("client-1")),
        ("master-1.key", made.master_key()),
        ("audit.key", made.master_key()),
        ("catalogue-password", made.master_key()),
    ] {
        std::fs::copy(from, folder.join(name)).unwrap();
    }
    (folder, made)
});

fuzz_target!(|text: &str| {
    let (folder, made) = &*FOLDER;
    let file = folder.join("settings.yaml");
    std::fs::write(&file, text).unwrap();
    let _ = config::load(&file, PLUGINS);
    let _ = config::load_lab(&file, made, PLUGINS);
    let _ = config::load_plugin(&file, PLUGINS);
    let _ = config::load_catalogue(&file);
});
