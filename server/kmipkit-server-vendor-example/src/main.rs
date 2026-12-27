//! The server of a vendor that does not exist, Acme: KMIPKit-Server, with the
//! plugin of Acme compiled in and the name of Acme. `docs/vendor-program.md`
//! builds it step by step.

use std::process::ExitCode;

use kmipkit_server::settings::{Setting, block, count, file};
use kmipkit_server::{BuiltIn, Product};

mod plugin;

static ACME: Product = Product {
    vendor: "Acme",
    name: "Acme KMS",
    version: env!("CARGO_PKG_VERSION"),
    source: Some("https://example.com/acme-kms/source"),
    // Acme says it to its customers in its own manual.
    notice: false,
    plugins: &[BuiltIn {
        plugin: || Box::new(plugin::Acme::default()),
        check: |settings| plugin::Settings::read(settings).map(drop),
        files: &[],
        secret_files: &["pin_file"],
        about: "Keeps the keys in the device of Acme.",
        settings: Some(settings),
    }],
};

/// The settings of the plugin, for the web console.
fn settings() -> Setting {
    let settings = vec![
        count("slot", "The slot of the device.", None, 7)
            .minimum(0)
            .required(),
        file("pin_file", "The file with the PIN, in one line.")
            .private()
            .required(),
    ];
    block("settings", "The settings of the plugin of Acme.", settings)
        .required()
        .page("https://example.com/acme-kms/settings")
}

fn main() -> ExitCode {
    kmipkit_server::main(&ACME)
}
