//! The plugin of the server, by the name the configuration file gives it:
//! one of those this program is built with, or one in a process of its own.
//! A server has exactly one
//! (`docs/decisions/0007-one-server-one-plugin.md`).
//!
//! Which ones a program is built with, its `main` says
//! (`docs/decisions/0074-a-server-of-a-vendor.md`).

use std::path::Path;
use std::time::Duration;

use kmipkit::Secret;
use kmipkit_plugin::{Backend, BackendError, Config, Plugin};
use kmipkit_server_grpc::{Limits, PluginProcess, Socket};
use serde_json::Value;

use crate::config::private;
use crate::settings::Setting;

/// A plugin in a process of its own: where it is, and how far the server
/// goes with it.
pub struct Process {
    pub socket: Socket,
    pub limits: Limits,
}

/// A plugin compiled into the program, and what the server does with its
/// settings: the block `plugin.settings` of the configuration file.
///
/// The server gives them to [`Plugin::open`] as JSON text, once
/// [`check`](BuiltIn::check) has taken them.
pub struct BuiltIn {
    /// Makes the plugin. It opens nothing: [`Plugin::open`] does. The name in
    /// its [`info`](Plugin::info) is the one the file writes in `plugin.name`,
    /// and what the catalogue remembers: it never changes.
    pub plugin: fn() -> Box<dyn Plugin>,
    /// Whether the plugin could use these settings, as JSON text, without
    /// opening anything: `validate` and each start ask it. It is what
    /// [`Plugin::open`] does first with them.
    ///
    /// It refuses a setting it does not know, as the rest of the file does.
    /// The detail of its error is shown and logged: it names the setting, and
    /// quotes no value.
    pub check: fn(&str) -> Result<(), BackendError>,
    /// The settings that are the path of a file. One that does not start at
    /// the root is taken from the folder of the configuration file. The name
    /// `list.file` is the `file` of each item of `list`.
    pub files: &'static [&'static str],
    /// The same, for a file that holds a secret: the server refuses it if
    /// others than its owner can open it. A secret is in a file of its own,
    /// and never in the settings.
    pub secret_files: &'static [&'static str],
    /// What it does, in one line, for who chooses one in the web console.
    pub about: &'static str,
    /// Its settings, described for the web console: a [`block`](crate::settings::block)
    /// called `settings`, made with the functions of
    /// [`settings`](crate::settings). A setting it leaves out, and all of them
    /// with `None`, are never shown there: the console says that there is
    /// something, and not what.
    pub settings: Option<fn() -> Setting>,
}

/// The plugin called `name`, if the program has it.
pub fn named<'a>(plugins: &'a [BuiltIn], name: &str) -> Option<&'a BuiltIn> {
    let is = |built_in: &&BuiltIn| (built_in.plugin)().info().name == name;
    plugins.iter().find(is)
}

fn no_such(plugins: &[BuiltIn]) -> String {
    let names = plugins.iter().map(|one| (one.plugin)().info().name);
    let names = names.collect::<Vec<_>>().join(", ");
    format!("this server has no such plugin. It has: {names}")
}

/// Takes from `folder` the file that the setting `name` of `holder` says.
fn take_file(holder: &mut Value, name: &str, folder: &Path, is_secret: bool) -> Result<(), String> {
    if let Value::Array(items) = holder {
        let mut items = items.iter_mut();
        return items.try_for_each(|item| take_file(item, name, folder, is_secret));
    }
    if let Some((outer, name)) = name.split_once('.') {
        let inner = holder.get_mut(outer);
        return inner.map_or(Ok(()), |inner| take_file(inner, name, folder, is_secret));
    }
    let Some(file) = holder.get_mut(name) else {
        return Ok(());
    };
    // One that is not a text is for the plugin to refuse.
    if let Some(path) = file.as_str().map(|path| folder.join(path)) {
        if is_secret {
            private(&path).map_err(|why| format!("the file of {name:?}: {why}"))?;
        }
        let path = path
            .to_str()
            .ok_or_else(|| format!("the path of a {name:?} is not text in UTF-8"))?;
        *file = Value::String(path.to_owned());
    }
    Ok(())
}

/// The settings of the plugin `name` as the JSON text the contract gives
/// it, checked as far as they can be without opening anything. A file
/// they name is taken from `folder` unless it starts at the root, as every
/// other file of the configuration.
///
/// The error says which key of `plugin` is wrong, and why. It quotes no
/// value.
pub fn settings(
    plugins: &[BuiltIn],
    name: &str,
    mut settings: Value,
    folder: &Path,
) -> Result<Secret<String>, (&'static str, String)> {
    let built_in = named(plugins, name).ok_or_else(|| {
        let why = format!(
            "{}. One in a process of its own needs plugin.process",
            no_such(plugins)
        );
        ("name", why)
    })?;
    for (files, are_secret) in [(built_in.files, false), (built_in.secret_files, true)] {
        for name in files {
            let taken = take_file(&mut settings, name, folder, are_secret);
            taken.map_err(|why| ("settings", why))?;
        }
    }
    let text = Secret::new(settings.to_string());
    (built_in.check)(&text).map_err(|error| ("settings", error.detail))?;
    Ok(text)
}

/// The settings of a plugin in a process of its own, for it to check: the
/// server knows nothing of them, and a path in them is as it is written.
pub fn settings_of_a_process(settings: &Value) -> Secret<String> {
    settings.to_string().into()
}

/// The plugin `name`, whose backend is still closed. One in a process of
/// its own is there, is of the user it must be and has been greeted.
pub fn find(
    plugins: &[BuiltIn],
    name: &str,
    process: Option<&Process>,
    timeout: Duration,
) -> Result<Box<dyn Plugin>, String> {
    let plugin: Box<dyn Plugin> = match process {
        Some(Process { socket, limits }) => {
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
        None => (named(plugins, name).ok_or_else(|| no_such(plugins))?.plugin)(),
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
