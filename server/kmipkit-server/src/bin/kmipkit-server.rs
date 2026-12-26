//! The program `kmipkit-server`: the library of this package, with the plugins
//! of this project compiled in. A vendor writes one like it
//! (`docs/vendor-program.md`).

use std::process::ExitCode;

use kmipkit_plugin_kmip::BridgePlugin;
use kmipkit_plugin_software::SoftwarePlugin;
use kmipkit_server::{BuiltIn, Product};

/// Who changes the server and offers it over a network says in `source` where
/// their own is: section 13 of the AGPL.
static PRODUCT: Product = Product {
    vendor: "KMIPKit",
    name: "KMIPKit-Server",
    version: env!("CARGO_PKG_VERSION"),
    source: Some(env!("CARGO_PKG_REPOSITORY")),
    notice: true,
    // The two check who may open their files that have a secret.
    plugins: &[
        BuiltIn {
            plugin: || Box::new(SoftwarePlugin),
            check: |settings| kmipkit_plugin_software::Settings::from_json(settings).map(drop),
            files: &["master_keys.file"],
            secret_files: &[],
        },
        BuiltIn {
            plugin: || Box::new(BridgePlugin),
            check: |settings| kmipkit_plugin_kmip::Settings::from_json(settings).map(drop),
            files: &["server_ca_file", "certificate_file", "key_file"],
            secret_files: &[],
        },
    ],
};

fn main() -> ExitCode {
    kmipkit_server::main(&PRODUCT)
}
