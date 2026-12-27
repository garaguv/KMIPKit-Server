//! A plugin of KMIPKit-Server that is a C library.
//!
//! The library is written with `include/kmipkit_plugin.h` alone, and
//! [`Library`] is the plugin that calls it. The program `kmipkit-plugin-c`
//! loads one and serves it as any plugin in a process of its own:
//!
//! ```text
//! kmipkit-plugin-c --library /usr/local/lib/libacme.so --socket /run/kmipkit-acme/plugin.sock --server-user 991
//! ```
//!
//! `docs/plugin-author-c.md` is the guide for its author, and
//! `docs/decisions/0076-a-plugin-as-a-c-library.md` has the reasons.
//!
//! **A library shares the memory of who loads it.** What it gives is looked
//! at before it is believed, and that is all that can be done: a pointer to
//! nowhere is still the end of the process, or worse. So it is loaded in a
//! process that is not that of the server.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use kmipkit_plugin::{Backend, BackendError, Config, LoadedLibrary, Plugin, PluginInfo, checked};

#[allow(unsafe_code)]
mod boundary;

/// A C library that was loaded, as a plugin. It is never unloaded: it may
/// have threads.
pub struct Library {
    table: boundary::Table,
    info: PluginInfo,
    file: LoadedLibrary,
}

impl Library {
    /// Loads the library at `path`, which runs what it does when it is
    /// loaded, and looks at its table.
    ///
    /// It is not loaded if others than root and the user of this process can
    /// change the file or a folder above it.
    pub fn load(path: &Path) -> Result<Library, String> {
        let path = ours(path)?;
        let content = std::fs::read(&path).map_err(|error| error.to_string())?;
        let file = LoadedLibrary {
            path: path.display().to_string(),
            sha256: openssl::sha::sha256(&content),
        };
        let (table, info) = boundary::load(&path)?;
        Ok(Library { table, info, file })
    }
}

impl Plugin for Library {
    fn info(&self) -> PluginInfo {
        self.info.clone()
    }

    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let backend = boundary::open(self.table, config, &self.file)?;
        Ok(checked(Box::new(backend)))
    }
}

/// The file with no links in its path, if nobody but root and this user can
/// have put another there: not in the file, and not in a folder on the way.
fn ours(path: &Path) -> Result<PathBuf, String> {
    let file = path.canonicalize().map_err(|error| error.to_string())?;
    let me = rustix::process::geteuid().as_raw();
    for part in file.ancestors() {
        let about = part.metadata().map_err(|error| error.to_string())?;
        if ![0, me].contains(&about.uid()) || about.mode() & 0o022 != 0 {
            return Err(format!(
                "it is not loaded: others than root and the user of this process can write {}",
                part.display()
            ));
        }
    }
    Ok(file)
}
