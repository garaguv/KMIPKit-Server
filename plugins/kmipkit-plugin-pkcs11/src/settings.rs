//! The settings of the plugin, and the file its PIN is in.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kmipkit_plugin::{BackendError, ErrorKind, Oaep};
use kmipkit_plugin_common::{oaep, secret};
use zeroize::Zeroizing;

/// The settings of the PKCS#11 plugin.
///
/// The server gives them to [`Plugin::open`](kmipkit_plugin::Plugin::open)
/// as JSON text. They hold no secret: the PIN is in a file of its own, and
/// the settings say which.
///
/// ```
/// use kmipkit_plugin_pkcs11::Settings;
///
/// let settings = Settings::from_json(
///     r#"{"library": "/usr/lib/softhsm/libsofthsm2.so", "token": "kmipkit",
///         "pin_credential": "pin"}"#,
/// )?;
/// assert_eq!(settings.sessions, 8);
/// assert!(!settings.import);
/// # Ok::<(), kmipkit_plugin::BackendError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Settings {
    /// The PKCS#11 library of the token, as a path from the root. Only root
    /// and the user the plugin runs as may write it and the folders it is in.
    pub library: PathBuf,
    /// The label of the token.
    pub token: String,
    /// The serial number of the token, for when two have that label.
    pub serial: Option<String>,
    /// By what the token is known in the references of its keys. Default: its
    /// serial number.
    pub known_by: KnownBy,
    /// Where the PIN is.
    pub pin: Pin,
    /// Whether a key made elsewhere may be brought to the token. Default:
    /// no.
    pub import: bool,
    /// Whether the keys the plugin did not make are in the list of keys, and
    /// so can be adopted. Default: yes.
    pub other_keys: bool,
    /// Whether the token takes a change of what a key is for
    /// (`C_SetAttributeValue`). If not, the server alone keeps the change.
    /// Default: yes.
    pub change_uses: bool,
    /// Whether a key the token has just made is taken though the token does not
    /// have `CKA_ALWAYS_SENSITIVE` or `CKA_NEVER_EXTRACTABLE`, so that nobody
    /// can see that it never could leave. Default: no.
    pub accept_unknown_key_history: bool,
    /// How many calls the plugin takes at the same time, each with a
    /// session of the token. Default: 8.
    pub sessions: u32,
    /// The largest data of one call, in bytes. Default: 1 MiB.
    pub max_message_bytes: u32,
    /// How many long data in pieces may be half way at the same time. One
    /// that is encrypted or MACed holds a session more. Default: 16.
    pub max_streams: u32,
    /// How long a long data in pieces waits for its next piece before the
    /// plugin forgets it. Default: 60 seconds.
    pub stream_idle: Duration,
    /// The ways the token undoes RSA with OAEP, if it has one hash for the data and
    /// for the mask and takes no label. Empty, the default: nobody said it, and
    /// the server encrypts in any way.
    pub oaep: Vec<Oaep>,
    /// Which token this is, for the server to know it from another. Default:
    /// what it is [known by](Settings::known_by). For tokens that all have the
    /// same label.
    pub identity: Option<String>,
    /// How long the token may be lost, with no call that finds it, before the
    /// library is started again. One that says itself that it is not
    /// initialized does not wait. Default: 30 seconds.
    pub restart_after: Duration,
    /// How long one start of the library may take, that of `open` too, and how
    /// long it may take to end. **After that the process ends**, for whoever
    /// started it to start another. Default: 60 seconds.
    pub restart_limit: Duration,
}

/// What says that a token is the one a key was made in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownBy {
    /// The serial number.
    Serial,
    /// The label: for several devices that are one token, whose serial number
    /// may be that of the device that answers. Two tokens with one label are
    /// not told apart.
    Label,
}

/// Where the PIN is, never the PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pin {
    /// In a file, as a path from the root, of the user the plugin runs as
    /// and that nobody else can open.
    File(PathBuf),
    /// In the credential of systemd with this name (`LoadCredential=` or
    /// `LoadCredentialEncrypted=` in the unit).
    Credential(String),
}

const NAMES: [&str; 18] = [
    "library",
    "token",
    "serial",
    "known_by",
    "pin_file",
    "pin_credential",
    "import",
    "other_keys",
    "change_uses",
    "accept_unknown_key_history",
    "sessions",
    "max_message_bytes",
    "max_streams",
    "stream_idle_seconds",
    "oaep_hashes",
    "identity",
    "restart_after_seconds",
    "restart_limit_seconds",
];

pub(crate) fn wrong(why: impl AsRef<str>) -> BackendError {
    BackendError::new(
        ErrorKind::BadSettings,
        format!("the settings of the PKCS#11 plugin: {}", why.as_ref()),
    )
}

impl Settings {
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
        if json.contains_key("pin") {
            return Err(wrong(
                "the PIN is not written in the settings: \"pin_file\" or \"pin_credential\" say \
                 where it is",
            ));
        }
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
        let path = |name: &str, path: String| {
            // The plugin does not know the folder of the configuration file.
            let path = PathBuf::from(path);
            match path.is_absolute() {
                true => Ok(path),
                false => Err(wrong(format!("{name:?} is not a path from the root"))),
            }
        };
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
        let pin = match (text("pin_file")?, text("pin_credential")?) {
            (Some(file), None) => Pin::File(path("pin_file", file)?),
            (None, Some(name)) => {
                // It is the name of a file in a folder: never a way out of it.
                let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
                if !name.bytes().all(plain) || name.starts_with('.') {
                    return Err(wrong("\"pin_credential\" is not the name of a credential"));
                }
                Pin::Credential(name)
            }
            _ => {
                return Err(wrong(
                    "one of \"pin_file\" and \"pin_credential\" is needed, and only one",
                ));
            }
        };
        let serial = text("serial")?;
        let known_by = match text("known_by")?.as_deref() {
            None | Some("serial") => KnownBy::Serial,
            Some("label") if serial.is_none() => KnownBy::Label,
            Some("label") => {
                return Err(wrong(
                    "\"serial\" says a serial number, and with \"known_by\" the token is known \
                     by its label",
                ));
            }
            Some(_) => return Err(wrong("\"known_by\" is not \"serial\" nor \"label\"")),
        };
        let choice = |name: &str, default: bool| match json.get(name) {
            None => Ok(default),
            Some(value) => value
                .as_bool()
                .ok_or_else(|| wrong(format!("{name:?} is not true nor false"))),
        };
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
            library: path("library", required("library")?)?,
            token: required("token")?,
            serial,
            known_by,
            pin,
            import: choice("import", false)?,
            other_keys: choice("other_keys", true)?,
            change_uses: choice("change_uses", true)?,
            accept_unknown_key_history: choice("accept_unknown_key_history", false)?,
            sessions: number("sessions", 8, 512)?,
            // C_Encrypt and the others count in a CK_ULONG, and a call that
            // is in the library cannot be cut: more than this is long data.
            max_message_bytes: number("max_message_bytes", 1 << 20, 64 << 20)?,
            max_streams: number("max_streams", 16, 512)?,
            stream_idle: seconds("stream_idle_seconds", 60, 86_400)?,
            restart_after: seconds("restart_after_seconds", 30, 3600)?,
            restart_limit: seconds("restart_limit_seconds", 60, 3600)?,
            oaep,
            identity: text("identity")?,
        })
    }
}

impl Pin {
    /// Reads the PIN: one line, and nothing else. The error says what is
    /// wrong with the file, never what is in it.
    pub(crate) fn read(&self) -> Result<Zeroizing<String>, String> {
        match self {
            Pin::File(file) => secret::file(file, "PIN"),
            Pin::Credential(name) => secret::credential(name, "PIN"),
        }
    }
}

/// The library, with no links in its path: what is checked is what is
/// loaded.
///
/// The path comes from the server, and the code runs beside the PIN. So
/// nobody may have put another file there but root and the user the plugin
/// runs as: not in the file, and not in a folder on the way to it. In a
/// folder with the sticky bit, as `/tmp`, anybody can.
pub(crate) fn library(path: &Path) -> Result<PathBuf, BackendError> {
    let unread = |failed| wrong(format!("the library cannot be read: {failed}"));
    let file = path.canonicalize().map_err(unread)?;
    if !file.metadata().map_err(unread)?.is_file() {
        return Err(wrong("the library is not a file"));
    }
    let me = rustix::process::geteuid().as_raw();
    for part in file.ancestors() {
        let about = part.metadata().map_err(unread)?;
        if !only_ours(about.uid(), about.mode(), me) {
            return Err(wrong(format!(
                "the library is not loaded: others than root and the user the plugin runs as can \
                 write {}",
                part.display()
            )));
        }
    }
    Ok(file)
}

/// Whether nobody but root and `me` can write what has this owner and mode.
fn only_ours(owner: u32, mode: u32, me: u32) -> bool {
    (owner == 0 || owner == me) && mode & 0o022 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"{"library": "/p11.so", "token": "t", "pin_file": "/pin"}"#;

    #[test]
    fn the_defaults_and_every_setting() {
        let settings = Settings::from_json(ONE).unwrap();
        assert_eq!(settings.pin, Pin::File("/pin".into()));
        assert!(!settings.import, "a key is not imported unless it is said");
        assert!(settings.other_keys && settings.change_uses);
        assert!(!settings.accept_unknown_key_history);
        assert_eq!(settings.known_by, KnownBy::Serial);
        assert_eq!((settings.sessions, settings.max_streams), (8, 16));
        let restart = (settings.restart_after, settings.restart_limit);
        assert_eq!(restart, (Duration::from_secs(30), Duration::from_secs(60)));

        let all = Settings::from_json(
            r#"{"library": "/p11.so", "token": "t", "serial": "0042", "pin_credential": "pin",
                "import": true, "other_keys": false, "change_uses": false,
                "accept_unknown_key_history": true, "sessions": 2, "max_message_bytes": 4096, "max_streams": 3,
                "stream_idle_seconds": 5, "restart_after_seconds": 6, "restart_limit_seconds": 7,
                "oaep_hashes": ["SHA-1", "SHA-256"], "identity": "the north"}"#,
        )
        .unwrap();
        assert_eq!(all.pin, Pin::Credential("pin".to_owned()));
        assert_eq!(all.serial.as_deref(), Some("0042"));
        assert!(all.import && !all.other_keys && !all.change_uses);
        assert!(all.accept_unknown_key_history);
        assert_eq!(
            (all.sessions, all.max_message_bytes, all.max_streams),
            (2, 4096, 3)
        );
        assert_eq!(all.stream_idle, Duration::from_secs(5));
        assert_eq!(all.oaep.len(), 2);
        assert_eq!(all.identity.as_deref(), Some("the north"));
        assert!(settings.oaep.is_empty());
        assert_eq!(all.restart_after, Duration::from_secs(6));
        assert_eq!(all.restart_limit, Duration::from_secs(7));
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
            r#"{"library": "/p11.so", "token": "t"}"#.to_owned(),
            r#"{"token": "t", "pin_file": "/pin"}"#.to_owned(),
            r#"{"library": "/p11.so", "pin_file": "/pin"}"#.to_owned(),
            r#"{"library": "hunter2.so", "token": "t", "pin_file": "/pin"}"#.to_owned(),
            r#"{"library": "/p11.so", "token": "t", "pin_file": "hunter2"}"#.to_owned(),
            r#"{"library": "/p11.so", "token": "t", "pin_credential": "../hunter2"}"#.to_owned(),
            r#"{"library": "/p11.so", "token": "t", "pin_credential": ".hunter2"}"#.to_owned(),
            with(r#""pin": "hunter2""#),
            with(r#""pin_credential": "pin""#),
            with(r#""slot": 0"#),
            with(r#""serial": 42"#),
            with(r#""known_by": "slot""#),
            with(r#""known_by": "label", "serial": "0042""#),
            with(r#""import": "hunter2""#),
            with(r#""accept_unknown_key_history": "hunter2""#),
            with(r#""sessions": 0"#),
            with(r#""sessions": 513"#),
            with(r#""max_message_bytes": 67108865"#),
            with(r#""max_streams": -1"#),
            with(r#""stream_idle_seconds": 86401"#),
            with(r#""restart_after_seconds": 0"#),
            with(r#""restart_limit_seconds": 3601"#),
        ] {
            let refused = Settings::from_json(&text).expect_err(&text);
            assert_eq!(refused.kind, ErrorKind::BadSettings, "{text}");
            assert!(!refused.detail.contains("hunter2"), "{refused}");
        }
    }

    #[test]
    fn what_others_can_write_is_not_ours() {
        for (owner, mode, ours) in [
            (0, 0o755, true),
            (7, 0o700, true),
            (8, 0o755, false),
            (0, 0o775, false),
            (7, 0o757, false),
            (0, 0o1777, false),
        ] {
            assert_eq!(only_ours(owner, mode, 7), ours, "{owner} {mode:o}");
        }
    }
}
