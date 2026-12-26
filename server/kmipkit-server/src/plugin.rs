//! The plugin of the server, by the name the configuration file gives it:
//! one of those this program is built with, or one in a process of its own.
//! A server has exactly one
//! (`docs/decisions/0007-one-server-one-plugin.md`).

use std::path::Path;
use std::time::Duration;

use kmipkit::Secret;
use kmipkit_plugin::{Backend, Config, Plugin};
use kmipkit_plugin_kmip::BridgePlugin;
use kmipkit_plugin_software::{Settings, SoftwarePlugin};
use kmipkit_server_grpc::{Limits, PluginProcess, Socket};
use serde_json::Value;

/// A plugin in a process of its own: where it is, and how far the server
/// goes with it.
pub struct Process {
    pub socket: Socket,
    pub limits: Limits,
}

/// The names `plugin.name` may be, of a plugin of this program.
const NAMES: &str = "software, kmip";

/// The settings of the plugin `name` as the JSON text the contract gives
/// it, checked as far as they can be without opening anything. A file
/// they name is taken from `folder` unless it starts at the root, as every
/// other file of the configuration.
///
/// The error says which key of `plugin` is wrong, and why. It quotes no
/// value.
pub fn settings(
    name: &str,
    mut settings: Value,
    folder: &Path,
) -> Result<Secret<String>, (&'static str, String)> {
    let from_the_folder = |holder: &mut Value, name: &str| {
        let Some(file) = holder.get_mut(name) else {
            return Ok(());
        };
        if let Some(path) = file.as_str().map(|path| folder.join(path)) {
            let path = path.to_str().ok_or_else(|| {
                let why = format!("the path of a {name:?} is not text in UTF-8");
                ("settings", why)
            })?;
            *file = Value::String(path.to_owned());
        }
        Ok(())
    };
    match name {
        "software" => {
            let keys = settings.get_mut("master_keys");
            for key in keys.and_then(Value::as_array_mut).into_iter().flatten() {
                from_the_folder(key, "file")?;
            }
            let text = settings.to_string();
            Settings::from_json(&text).map_err(|error| ("settings", error.detail))?;
            Ok(text.into())
        }
        "kmip" => {
            for name in ["server_ca_file", "certificate_file", "key_file"] {
                from_the_folder(&mut settings, name)?;
            }
            let text = settings.to_string();
            kmipkit_plugin_kmip::Settings::from_json(&text)
                .map_err(|error| ("settings", error.detail))?;
            Ok(text.into())
        }
        _ => {
            let why = format!(
                "this server has no such plugin. It has: {NAMES}. One in a process of its own \
                 needs plugin.process"
            );
            Err(("name", why))
        }
    }
}

/// The settings of a plugin in a process of its own, for it to check: the
/// server knows nothing of them, and a path in them is as it is written.
pub fn settings_of_a_process(settings: &Value) -> Secret<String> {
    settings.to_string().into()
}

/// The plugin `name`, whose backend is still closed. One in a process of
/// its own is there, is of the user it must be and has been greeted.
pub fn find(
    name: &str,
    process: Option<&Process>,
    timeout: Duration,
) -> Result<Box<dyn Plugin>, String> {
    let plugin: Box<dyn Plugin> = match (process, name) {
        (Some(Process { socket, limits }), _) => {
            if socket.is_of_this_user() {
                log::warn!(
                    "the plugin runs as the user of the server, so nothing keeps one from the \
                     memory of the other: this is for a laboratory"
                );
            }
            let found = PluginProcess::find(socket.clone(), timeout);
            let found = found.map_err(|error| error.to_string())?;
            Box::new(found.with_limits(limits.clone()))
        }
        (None, "software") => Box::new(SoftwarePlugin),
        (None, "kmip") => Box::new(BridgePlugin),
        _ => return Err(format!("this server has no such plugin. It has: {NAMES}")),
    };
    let said = plugin.info().name;
    if said != name {
        return Err(format!(
            "the plugin that is there is {said:?}: plugin.name must be its name"
        ));
    }
    Ok(plugin)
}

/// Opens the backend of a plugin, with settings that [`settings`] or
/// [`settings_of_a_process`] made.
pub fn open(plugin: &dyn Plugin, settings: &Secret<String>) -> Result<Box<dyn Backend>, String> {
    let opened = plugin.open(&Config::new(settings.as_str()));
    opened.map_err(|error| error.to_string())
}
