//! The server of a vendor that does not exist, Acme: KMIPKit-Server, with the
//! plugin of Acme compiled in and the name of Acme. `docs/vendor-program.md`
//! builds it step by step.

use std::process::ExitCode;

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
    }],
};

fn main() -> ExitCode {
    kmipkit_server::main(&ACME)
}
