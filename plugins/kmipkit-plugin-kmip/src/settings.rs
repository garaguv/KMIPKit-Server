//! The settings of the bridge: where the other server is, and who the bridge
//! is for it.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use kmipkit_plugin::kmipkit::client::{ClientBuilder, Retry, UnreadableAttributes};
use kmipkit_plugin::kmipkit::profiles::{self, Profile};
use kmipkit_plugin::kmipkit::transport::tls::TlsConfig;
use kmipkit_plugin::kmipkit::{Client, Version};
use kmipkit_plugin::{BackendError, ErrorKind, Oaep};
use kmipkit_plugin_common::oaep;

/// The settings of the KMIP bridge.
///
/// The server gives them to [`Plugin::open`](kmipkit_plugin::Plugin::open)
/// as JSON text. They hold no secret: the private key of the bridge is in a
/// file of its own, and the settings say which.
///
/// **The certificate of the other server is always verified**, and its name
/// with it: no setting turns it off.
///
/// ```
/// use kmipkit_plugin_kmip::Settings;
///
/// let settings = Settings::from_json(
///     r#"{"host": "kms.example.com", "server_ca_file": "/etc/kmipkit/kms-ca.pem",
///         "certificate_file": "/etc/kmipkit/bridge.pem",
///         "key_file": "/etc/kmipkit/bridge.key", "profile": "cosmian_kms/5.30.0"}"#,
/// )?;
/// assert_eq!((settings.port, settings.connections), (5696, 8));
/// # Ok::<(), kmipkit_plugin::BackendError>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Settings {
    /// The name or the address of the other server.
    pub host: String,
    /// Its port. Default: 5696, that of KMIP.
    pub port: u16,
    /// The name its certificate must have. Default: `host`.
    pub server_name: Option<String>,
    /// The authorities that may have signed its certificate, in PEM.
    pub server_ca_file: PathBuf,
    /// The certificate of the bridge, in PEM, with its chain.
    pub certificate_file: PathBuf,
    /// Its private key, in PEM, that nobody else can open.
    pub key_file: PathBuf,
    /// The profile of `kmipkit` for the product and version of the other
    /// server. Default: none, the KMIP standard.
    pub profile: Option<Profile>,
    /// How many calls the bridge takes at the same time, each with a
    /// connection. Default: 8.
    pub connections: u32,
    /// How long opening a connection may take, and the first question on it.
    /// Default: 5 seconds.
    pub connect: Duration,
    /// The largest data of one call, in bytes. Default: 1 MiB less 1 KiB.
    pub max_message_bytes: u32,
    /// How many long data in pieces may be half way at the same time.
    /// Default: 64, four times what the server lets one client have.
    pub max_streams: u32,
    /// How long a long data in pieces waits for its next piece before the
    /// bridge forgets it. Default: 60 seconds.
    pub stream_idle: Duration,
    /// The ways the other server undoes RSA with OAEP, if it has one hash for the data and
    /// for the mask and takes no label. Empty, the default: nobody said it, and
    /// the server encrypts in any way.
    pub oaep: Vec<Oaep>,
}

const NAMES: [&str; 13] = [
    "host",
    "port",
    "server_name",
    "server_ca_file",
    "certificate_file",
    "key_file",
    "profile",
    "connections",
    "connect_seconds",
    "max_message_bytes",
    "max_streams",
    "stream_idle_seconds",
    "oaep_hashes",
];

pub(crate) fn wrong(why: impl AsRef<str>) -> BackendError {
    BackendError::new(
        ErrorKind::BadSettings,
        format!("the settings of the KMIP bridge: {}", why.as_ref()),
    )
}

impl Settings {
    /// Reads the settings from JSON text, and checks them. It opens no file
    /// and no connection.
    ///
    /// A name that is not a setting is an error, and so is a value that
    /// cannot be: the kind is [`BadSettings`](ErrorKind::BadSettings), and
    /// the detail names the setting and never quotes the text.
    pub fn from_json(text: &str) -> Result<Settings, BackendError> {
        let json: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| wrong(format!("not JSON, at column {}", error.column())))?;
        let json = json.as_object().ok_or_else(|| wrong("not a JSON object"))?;
        if let Some(name) = json.keys().find(|name| !NAMES.contains(&name.as_str())) {
            return Err(wrong(format!("{name:?} is not a setting")));
        }
        let text = |name: &str| match json.get(name) {
            None => Ok(None),
            Some(value) => match value.as_str() {
                Some(text) if !text.is_empty() => Ok(Some(text.to_owned())),
                _ => Err(wrong(format!("{name:?} is not a text"))),
            },
        };
        let required =
            |name: &str| text(name)?.ok_or_else(|| wrong(format!("{name:?} is missing")));
        let path = |name: &str| required(name).map(PathBuf::from);
        let number = |name: &str, default: u32, most: u32| match json.get(name) {
            None => Ok(default),
            Some(value) => value
                .as_u64()
                .and_then(|number| u32::try_from(number).ok())
                .filter(|number| (1..=most).contains(number))
                .ok_or_else(|| wrong(format!("{name:?} is not a number from 1 to {most}"))),
        };
        let seconds = |name: &str, default: u32, most: u32| {
            number(name, default, most).map(|seconds| Duration::from_secs(seconds.into()))
        };
        let profile = text("profile")?.map(|named| {
            let (product, version) = named
                .rsplit_once('/')
                .ok_or_else(|| wrong("\"profile\" is written product/version"))?;
            profiles::find(product, version).map_err(|_| {
                wrong("\"profile\" is not one the library kmipkit has: docs/plugin-kmip.md")
            })
        });
        let oaep = match json.get("oaep_hashes") {
            None => Vec::new(),
            Some(value) => {
                let names = value.as_array().into_iter().flatten();
                let names: Option<Vec<&str>> = names.map(|name| name.as_str()).collect();
                names.and_then(oaep::of_one_hash).ok_or_else(|| {
                    wrong(
                        "\"oaep_hashes\" is a list of SHA-1, SHA-224, SHA-256, SHA-384 and \
                         SHA-512, with one at least",
                    )
                })?
            }
        };
        Ok(Settings {
            host: required("host")?,
            port: number("port", 5696, 65_535)? as u16,
            server_name: text("server_name")?,
            server_ca_file: path("server_ca_file")?,
            certificate_file: path("certificate_file")?,
            key_file: path("key_file")?,
            profile: profile.transpose()?,
            connections: number("connections", 8, 256)?,
            connect: seconds("connect_seconds", 5, 600)?,
            // A server that limits its whole message to 1 MiB, as this one does unless
            // told, takes these to encrypt and then to decrypt, with a tag more.
            max_message_bytes: number("max_message_bytes", (1 << 20) - 1024, 16 << 20)?,
            max_streams: number("max_streams", 64, 512)?,
            stream_idle: seconds("stream_idle_seconds", 60, 86_400)?,
            oaep,
        })
    }

    /// Whether the other server is this product, as the profile says.
    pub(crate) fn is_of(&self, product: &str) -> bool {
        self.profile
            .is_some_and(|profile| profile.name() == product)
    }

    /// How the connections are made. The files are read by each one, so a
    /// certificate that is renewed in its place needs no restart.
    pub(crate) fn builder(&self) -> Result<ClientBuilder, BackendError> {
        let about = std::fs::metadata(&self.key_file)
            .map_err(|error| wrong(format!("\"key_file\": {error}")))?;
        if about.permissions().mode() & 0o077 != 0 {
            return Err(wrong(
                "\"key_file\": others than its owner can open it: chmod 600",
            ));
        }
        let mut tls = TlsConfig::new()
            .ca_file(&self.server_ca_file)
            .identity_files(&self.certificate_file, &self.key_file);
        if let Some(name) = &self.server_name {
            tls = tls.server_name(name);
        }
        let builder = Client::builder(&self.host)
            .port(self.port)
            .tls(tls)
            // In KMIP 3.0 Revoke always compromises, and Deactivate is an
            // operation; what the contract asks for is whole in 2.1.
            .versions([Version::V2_1, Version::V2_0])
            .connect_timeout(Some(self.connect))
            .exchange_timeout(Some(self.connect))
            // Nothing is sent twice here: what to repeat is for the server
            // to decide, with its journal.
            .retry(Retry::never())
            // One attribute the other server writes in its own way must not
            // hide the key that has it.
            .unreadable_attributes(UnreadableAttributes::Keep);
        Ok(match self.profile {
            Some(profile) => builder.profile(profile),
            None => builder,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"{"host": "h", "server_ca_file": "/ca", "certificate_file": "/c",
        "key_file": "/k"}"#;

    #[test]
    fn the_defaults_and_every_setting() {
        let settings = Settings::from_json(ONE).unwrap();
        assert_eq!((settings.port, settings.connections), (5696, 8));
        assert_eq!(settings.max_streams, 64);
        assert_eq!((settings.server_name, settings.profile), (None, None));

        let all = Settings::from_json(
            r#"{"host": "h", "server_ca_file": "/ca", "certificate_file": "/c", "key_file": "/k",
                "port": 1, "server_name": "n", "profile": "utimaco_eskm/8.54.9",
                "connections": 2, "connect_seconds": 3, "max_message_bytes": 4,
                "max_streams": 5, "stream_idle_seconds": 6,
                "oaep_hashes": ["SHA-1", "SHA-256"]}"#,
        )
        .unwrap();
        assert_eq!(all.profile.unwrap().name(), "utimaco_eskm");
        assert_eq!(all.server_name.as_deref(), Some("n"));
        assert_eq!((all.port, all.connections, all.max_streams), (1, 2, 5));
        assert_eq!(all.connect, Duration::from_secs(3));
        assert_eq!(all.max_message_bytes, 4);
        assert_eq!(all.stream_idle, Duration::from_secs(6));
        assert_eq!(all.oaep.len(), 2);
        assert!(Settings::from_json(ONE).unwrap().oaep.is_empty());
    }

    #[test]
    fn settings_that_cannot_be_are_refused_and_not_quoted() {
        let with = |more: &str| ONE.replace('}', &format!(", {more}}}"));
        for text in [
            with(r#""oaep_hashes": ["SHA-256", "hunter2"]"#),
            with(r#""oaep_hashes": "SHA-256""#),
            with(r#""oaep_hashes": [256]"#),
            with(r#""oaep_hashes": []"#),
            "hunter2, and not JSON".to_owned(),
            r#"["hunter2"]"#.to_owned(),
            ONE.replace(r#""host": "h", "#, ""),
            ONE.replace("\"/ca\"", "7"),
            ONE.replace("/k", ""),
            with(r#""port": 70000"#),
            with(r#""port": 0"#),
            with(r#""profile": "hunter2""#),
            with(r#""profile": "hunter2/1.0.0""#),
            with(r#""profile": "cosmian_kms/0.0.1""#),
            with(r#""verify": false"#),
            with(r#""connections": 257"#),
            with(r#""connect_seconds": "hunter2""#),
        ] {
            let refused = Settings::from_json(&text).expect_err(&text);
            assert_eq!(refused.kind, ErrorKind::BadSettings, "{text}");
            assert!(!refused.detail.contains("hunter2"), "{refused}");
        }
    }

    #[test]
    fn a_private_key_others_can_open_is_refused() {
        let folder = std::env::temp_dir().join(format!("kmipkit-bridge-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("key");
        std::fs::write(&file, "hunter2").unwrap();
        let mut settings = Settings::from_json(ONE).unwrap();
        settings.key_file.clone_from(&file);
        for (mode, is_taken) in [(0o600, true), (0o400, true), (0o640, false), (0o604, false)] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(settings.builder().is_ok(), is_taken, "{mode:o}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(settings.builder().is_err(), "there is no file");
    }
}
