//! The program `kmipkit-server`: the library of this package, with the plugins
//! of this project compiled in. A vendor writes one like it
//! (`docs/vendor-program.md`).

use std::process::ExitCode;

use kmipkit_plugin_kmip::BridgePlugin;
use kmipkit_plugin_software::SoftwarePlugin;
use kmipkit_server::settings::{Setting, block, choice, count, file, list, seconds, size, text};
use kmipkit_server::{BuiltIn, Product};

/// Who changes the server and offers it over a network says in `source` where
/// their own is: section 13 of the AGPL.
pub(crate) static PRODUCT: Product = Product {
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
            about: "Keeps the keys itself, sealed inside the catalogue.",
            settings: Some(software),
        },
        BuiltIn {
            plugin: || Box::new(BridgePlugin),
            check: |settings| kmipkit_plugin_kmip::Settings::from_json(settings).map(drop),
            files: &["server_ca_file", "certificate_file", "key_file"],
            secret_files: &[],
            about: "Keeps them in another KMIP server.",
            settings: Some(bridge),
        },
    ],
};

/// The settings of the software plugin, for the console
/// (`docs/plugin-software.md`).
fn software() -> Setting {
    block(
        "settings",
        "The settings of the software plugin, which keeps the keys itself, sealed inside the \
         catalogue.",
        vec![
            list(
                "master_keys",
                "The master keys it opens the keys with.",
                block(
                    None,
                    "A master key.",
                    vec![
                        count("number", "Its number.", None, u64::from(u32::MAX))
                            .required()
                            .more(
                                "A number is of one key for ever: give a new key one that was \
                                 never used.",
                            ),
                        file(
                            "file",
                            "The file that has it, which `kmipkit-server create-master-key` \
                             makes.",
                        )
                        .private()
                        .required()
                        .more("Whether it is there is found when the server starts."),
                    ],
                ),
            )
            .at_least(1)
            .named_by("number")
            .required()
            .more(
                "Keep a copy of each, and never beside the copies of the catalogue: without it no \
                 key is opened.",
            ),
            count(
                "seal_with",
                "The number of the master key that seals the new keys.",
                None,
                u64::from(u32::MAX),
            )
            .required()
            .more("One of `master_keys`."),
            count(
                "max_concurrent",
                "How many calls it takes at the same time.",
                64,
                1024,
            ),
            size(
                "max_message_bytes",
                "The largest data of one call.",
                16_777_216,
                1_073_741_824,
            )
            .more("More is Server Limit Exceeded."),
            count(
                "max_streams",
                "How many long data in pieces may be half way at the same time.",
                256,
                65_536,
            ),
            seconds(
                "stream_idle_seconds",
                "How long a long data in pieces waits for its next piece.",
                60,
                86_400,
            ),
        ],
    )
    .required()
    .page("docs/plugin-software.md#settings")
}

/// Those of the KMIP bridge (`docs/plugin-kmip.md`).
fn bridge() -> Setting {
    block(
        "settings",
        "The settings of the KMIP bridge, which keeps the keys in another KMIP server.",
        vec![
            text("host", "The name or the address of the other server.").required(),
            count("port", "Its port, of KMIP in TTLV over TLS.", 5696, 65_535),
            text(
                "server_name",
                "The name its certificate must have, if it is not `host`.",
            )
            .without("It is `host`."),
            file(
                "server_ca_file",
                "The authorities that may have signed its certificate, in PEM.",
            )
            .required(),
            file(
                "certificate_file",
                "The certificate of this server for the other one, in PEM, with its chain.",
            )
            .required(),
            file("key_file", "Its private key, in PEM.")
                .private()
                .required(),
            text(
                "profile",
                "What is known of the other server, as `product/version`.",
            )
            .pattern("^.+/[^/]+$")
            .more("`docs/plugin-kmip.md` lists them. Give it if yours is there.")
            .without("It is taken to follow the standard."),
            count(
                "connections",
                "How many calls it takes at the same time, each with a connection.",
                8,
                256,
            ),
            seconds(
                "connect_seconds",
                "How long opening a connection may take.",
                5,
                600,
            )
            .more("Less than `plugin.timeout_seconds`."),
            size(
                "max_message_bytes",
                "The largest data of one call.",
                1_047_552,
                16_777_216,
            )
            .more(
                "More is Server Limit Exceeded: long data goes in pieces. Write 1 KiB less than \
                 the largest message of the other server, if that is not 1 MiB.",
            ),
            count(
                "max_streams",
                "How many long data may be half way at the same time, of all the clients.",
                64,
                512,
            )
            .more("Keep it above `streams.max_per_client`, or one client can take them all."),
            seconds(
                "stream_idle_seconds",
                "How long a long data waits for its next piece.",
                60,
                86_400,
            ),
            list(
                "oaep_hashes",
                "The hashes with which the other server undoes RSA-OAEP, if it has the same one \
                 for the data and for the mask, and takes no label.",
                choice(
                    None,
                    "A hash.",
                    &[
                        ("SHA-1", "What KMIP takes for the mask when nobody says it."),
                        ("SHA-224", "SHA-2 of 224 bits."),
                        ("SHA-256", "SHA-2 of 256 bits."),
                        ("SHA-384", "SHA-2 of 384 bits."),
                        ("SHA-512", "SHA-2 of 512 bits."),
                    ],
                ),
            )
            .at_least(1)
            .without(
                "The server encrypts in any way, and what the other one does not undo is lost.",
            ),
            text(
                "identity",
                "The name of the other server, the same in every node.",
            )
            .more(
                "This server does not start with another. If it has run already without a \
                     name, write this one in `plugin.backend` too, once.",
            )
            .without("It is `host` and `port`."),
        ],
    )
    .required()
    .page("docs/plugin-kmip.md#settings")
}

fn main() -> ExitCode {
    kmipkit_server::main(&PRODUCT)
}
