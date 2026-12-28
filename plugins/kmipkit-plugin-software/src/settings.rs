//! The settings of the plugin: which master keys, and its limits.

use std::path::PathBuf;
use std::time::Duration;

use kmipkit_plugin::{BackendError, ErrorKind};

/// The settings of the software plugin.
///
/// The server gives them to [`Plugin::open`](kmipkit_plugin::Plugin::open)
/// as JSON text, which [`Settings::from_json`] reads; a program that has
/// them already makes them with [`Settings::new`] and gives them to
/// [`open`](crate::open). They hold no secret: a master key is in a file of
/// its own, and the settings name the file.
///
/// ```
/// use kmipkit_plugin_software::Settings;
///
/// let settings = Settings::from_json(
///     r#"{"master_keys": [{"number": 1, "file": "/etc/kmipkit-server/master-1.key"}],
///         "seal_with": 1}"#,
/// )?;
/// assert_eq!(settings.seal_with, 1);
/// assert_eq!(settings.max_streams, 256);
/// # Ok::<(), kmipkit_plugin::BackendError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The master keys the plugin opens references with: at least one, each
    /// with a number of its own.
    pub master_keys: Vec<MasterKeyFile>,
    /// The number of the master key that seals new references. It is one of
    /// `master_keys`.
    pub seal_with: u32,
    /// How many calls the plugin takes at the same time. Default: 64.
    pub max_concurrent: u32,
    /// The largest data of one call, in bytes. Default: 16 MiB.
    pub max_message_bytes: u32,
    /// How many long data in pieces may be half way at the same time.
    /// Default: 256.
    pub max_streams: u32,
    /// How long a long data in pieces waits for its next piece before the
    /// plugin forgets it. Default: 60 seconds.
    pub stream_idle: Duration,
}

/// A master key: its number, and the file that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterKeyFile {
    /// The number of the key, from 1. A reference says the number of the
    /// key that sealed it, so a number is never given to another key.
    pub number: u32,
    /// The file, as a path from the root.
    pub file: PathBuf,
}

/// The largest `max_message_bytes`: OpenSSL counts the bytes of one call in
/// a C `int`.
const MOST_MESSAGE_BYTES: u32 = 1 << 30;

pub(crate) fn wrong(why: impl AsRef<str>) -> BackendError {
    BackendError::new(
        ErrorKind::BadSettings,
        format!("the settings of the software plugin: {}", why.as_ref()),
    )
}

impl Settings {
    /// The names of the settings, as the JSON text writes them.
    pub const NAMES: [&str; 6] = [
        "master_keys",
        "seal_with",
        "max_concurrent",
        "max_message_bytes",
        "max_streams",
        "stream_idle_seconds",
    ];

    /// Settings with these master keys and the default limits.
    pub fn new(master_keys: Vec<MasterKeyFile>, seal_with: u32) -> Settings {
        Settings {
            master_keys,
            seal_with,
            max_concurrent: 64,
            max_message_bytes: 16 << 20,
            max_streams: 256,
            stream_idle: Duration::from_secs(60),
        }
    }

    /// Reads the settings from JSON text, and checks them. It opens no
    /// file.
    ///
    /// A name that is not a setting is an error, and so is a value that
    /// cannot be: the kind is [`BadSettings`](ErrorKind::BadSettings), and
    /// the detail names the setting and never quotes the text.
    pub fn from_json(text: &str) -> Result<Settings, BackendError> {
        let json: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| wrong(format!("not JSON, at column {}", error.column())))?;
        let json = json.as_object().ok_or_else(|| wrong("not a JSON object"))?;
        if let Some(name) = json
            .keys()
            .find(|name| !Self::NAMES.contains(&name.as_str()))
        {
            return Err(wrong(format!("{name:?} is not a setting")));
        }
        let number = |value: &serde_json::Value, name: &str| {
            value
                .as_u64()
                .and_then(|number| u32::try_from(number).ok())
                .ok_or_else(|| wrong(format!("{name:?} is not a whole number that fits")))
        };
        let required = |name: &str| {
            json.get(name)
                .ok_or_else(|| wrong(format!("{name:?} is missing")))
        };

        let keys = required("master_keys")?
            .as_array()
            .ok_or_else(|| wrong("\"master_keys\" is not a list"))?;
        let mut master_keys = Vec::new();
        for key in keys {
            let key = key
                .as_object()
                .filter(|key| key.len() == 2)
                .ok_or_else(|| wrong("a master key is a \"number\" and a \"file\""))?;
            let file = key.get("file").and_then(serde_json::Value::as_str);
            master_keys.push(MasterKeyFile {
                number: number(
                    key.get("number").unwrap_or(&serde_json::Value::Null),
                    "number",
                )?,
                file: file
                    .ok_or_else(|| wrong("the \"file\" of a master key is not a text"))?
                    .into(),
            });
        }

        let mut settings = Settings::new(master_keys, number(required("seal_with")?, "seal_with")?);
        for (name, setting) in [
            ("max_concurrent", &mut settings.max_concurrent),
            ("max_message_bytes", &mut settings.max_message_bytes),
            ("max_streams", &mut settings.max_streams),
        ] {
            if let Some(value) = json.get(name) {
                *setting = number(value, name)?;
            }
        }
        if let Some(value) = json.get("stream_idle_seconds") {
            let seconds = number(value, "stream_idle_seconds")?;
            settings.stream_idle = Duration::from_secs(seconds.into());
        }
        settings.check()?;
        Ok(settings)
    }

    /// What must hold whoever made the settings.
    pub(crate) fn check(&self) -> Result<(), BackendError> {
        if self.master_keys.is_empty() {
            return Err(wrong("\"master_keys\" names no key"));
        }
        for (index, key) in self.master_keys.iter().enumerate() {
            let number = key.number;
            if number == 0 {
                return Err(wrong("the number of a master key starts at 1"));
            }
            if self.master_keys[..index]
                .iter()
                .any(|other| other.number == number)
            {
                return Err(wrong(format!("two master keys have the number {number}")));
            }
            // The plugin does not know the folder of the configuration
            // file: the server makes the path whole before it gives it.
            if !key.file.is_absolute() {
                return Err(wrong(format!(
                    "the file of master key {number} is not a path from the root"
                )));
            }
        }
        if !self
            .master_keys
            .iter()
            .any(|key| key.number == self.seal_with)
        {
            return Err(wrong(format!(
                "\"seal_with\" is {}, which is not the number of a master key",
                self.seal_with
            )));
        }
        let day = Duration::from_secs(24 * 60 * 60);
        let limits = [
            ("max_concurrent", self.max_concurrent, 1024),
            (
                "max_message_bytes",
                self.max_message_bytes,
                MOST_MESSAGE_BYTES,
            ),
            ("max_streams", self.max_streams, 65_536),
        ];
        for (name, value, most) in limits {
            if !(1..=most).contains(&value) {
                return Err(wrong(format!("{name:?} is not from 1 to {most}")));
            }
        }
        if !(Duration::from_secs(1)..=day).contains(&self.stream_idle) {
            return Err(wrong("\"stream_idle_seconds\" is not from 1 to 86400"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"{"master_keys": [{"number": 7, "file": "/k/7"}], "seal_with": 7}"#;

    #[test]
    fn the_defaults_and_every_setting() {
        let settings = Settings::from_json(ONE).unwrap();
        let key = MasterKeyFile {
            number: 7,
            file: "/k/7".into(),
        };
        assert_eq!(settings, Settings::new(vec![key], 7));
        assert_eq!(
            (settings.max_concurrent, settings.max_message_bytes),
            (64, 16 << 20)
        );
        assert_eq!(settings.stream_idle, Duration::from_secs(60));

        let all = Settings::from_json(
            r#"{"master_keys": [{"number": 1, "file": "/k/1"}, {"number": 2, "file": "/k/2"}],
                "seal_with": 2, "max_concurrent": 8, "max_message_bytes": 4096,
                "max_streams": 3, "stream_idle_seconds": 5}"#,
        )
        .unwrap();
        assert_eq!(all.master_keys.len(), 2);
        assert_eq!(
            (all.seal_with, all.max_concurrent, all.max_message_bytes),
            (2, 8, 4096)
        );
        assert_eq!(
            (all.max_streams, all.stream_idle),
            (3, Duration::from_secs(5))
        );
    }

    #[test]
    fn settings_that_cannot_be_are_refused_and_not_quoted() {
        let with = |more: &str| {
            format!(
                r#"{{"master_keys": [{{"number": 7, "file": "/k/7"}}], "seal_with": 7, {more}}}"#
            )
        };
        for text in [
            "these are not settings: hunter2".to_owned(),
            r#"["hunter2"]"#.to_owned(),
            r#"{"seal_with": 1}"#.to_owned(),
            r#"{"master_keys": [], "seal_with": 1}"#.to_owned(),
            r#"{"master_keys": "hunter2", "seal_with": 1}"#.to_owned(),
            r#"{"master_keys": [{"number": 1, "file": "/k/1"}]}"#.to_owned(),
            r#"{"master_keys": [{"number": 1, "file": "/k/1"}], "seal_with": 2}"#.to_owned(),
            r#"{"master_keys": [{"number": 0, "file": "/k/0"}], "seal_with": 0}"#.to_owned(),
            r#"{"master_keys": [{"number": 1, "file": "hunter2/1"}], "seal_with": 1}"#.to_owned(),
            r#"{"master_keys": [{"number": 1, "file": 5}], "seal_with": 1}"#.to_owned(),
            r#"{"master_keys": [{"number": 1}], "seal_with": 1}"#.to_owned(),
            r#"{"master_keys": [{"number": "1", "file": "/k/1"}], "seal_with": 1}"#.to_owned(),
            r#"{"master_keys": [{"number": 1, "file": "/k/1", "x": 1}], "seal_with": 1}"#
                .to_owned(),
            r#"{"master_keys": [{"number": 1, "file": "/a"}, {"number": 1, "file": "/b"}],
                "seal_with": 1}"#
                .to_owned(),
            r#"{"master_keys": [{"number": 4294967296, "file": "/a"}], "seal_with": 1}"#.to_owned(),
            with(r#""hunter2": true"#),
            with(r#""max_concurrent": 0"#),
            with(r#""max_concurrent": 1025"#),
            with(r#""max_message_bytes": 1073741825"#),
            with(r#""max_streams": -1"#),
            with(r#""max_streams": 1.5"#),
            with(r#""stream_idle_seconds": 0"#),
            with(r#""stream_idle_seconds": 86401"#),
        ] {
            let refused = Settings::from_json(&text).expect_err(&text);
            assert_eq!(refused.kind, ErrorKind::BadSettings, "{text}");
            // The one name that is quoted is a name, never a value.
            let quoted = refused.detail.matches("hunter2").count();
            assert!(
                quoted == 0 || refused.detail.contains("is not a setting"),
                "{refused}"
            );
        }
    }
}
