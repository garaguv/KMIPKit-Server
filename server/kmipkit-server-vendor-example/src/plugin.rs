//! The plugin of Acme. Its device is the fake backend of the contract, which
//! **protects nothing**: its keys are gone when the program ends. How a real
//! plugin is written is in `docs/plugin-author.md`; what is of this page is how
//! it takes its settings.

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::{Backend, BackendError, Config, ErrorKind, Plugin, PluginInfo};
use kmipkit_plugin_fake::FakePlugin;

/// The block `plugin.settings`, which says no secret: only where it is.
pub struct Settings {
    slot: u64,
    pin_file: String,
}

fn wrong(why: impl Into<String>) -> BackendError {
    BackendError::new(ErrorKind::BadSettings, why)
}

impl Settings {
    /// Reads them, and opens nothing. No error quotes a value.
    pub fn read(text: &str) -> Result<Settings, BackendError> {
        let json: serde_json::Value =
            serde_json::from_str(text).map_err(|_| wrong("the settings are not JSON"))?;
        let settings = json.as_object().ok_or_else(|| wrong("not a map of keys"))?;
        let mut names = settings.keys();
        if let Some(name) = names.find(|name| !["slot", "pin_file"].contains(&name.as_str())) {
            return Err(wrong(format!("{name}: is not a setting")));
        }
        Ok(Settings {
            slot: json["slot"]
                .as_u64()
                .ok_or_else(|| wrong("slot: must be a whole number"))?,
            pin_file: json["pin_file"]
                .as_str()
                .ok_or_else(|| wrong("pin_file: must be the path of a file"))?
                .to_owned(),
        })
    }
}

/// The plugin.
#[derive(Default)]
pub struct Acme(FakePlugin);

impl Plugin for Acme {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("acme", "Acme", env!("CARGO_PKG_VERSION"))
    }

    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let settings = Settings::read(&config.settings)?;
        let pin = std::fs::read_to_string(&settings.pin_file)
            .map(Secret::new)
            .map_err(|error| wrong(format!("pin_file: {error}")))?;
        // Here a real plugin opens the session with its device.
        if settings.slot > 7 || pin.trim_end().len() < 4 {
            return Err(wrong("the device refuses the slot or the PIN"));
        }
        self.0.open(&Config::new("{}"))
    }
}
