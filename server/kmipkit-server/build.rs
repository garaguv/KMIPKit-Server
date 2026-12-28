//! Puts the built page of the web console in the program: a table of its
//! files, written in `OUT_DIR` for `src/lib.rs` to include. Only with the
//! feature `console`; without it the table is empty
//! (`docs/decisions/0100-the-console-and-who-may-use-it.md`).
//!
//! What the page is made of is decided here, once: a file with a name or of a
//! kind that is not known stops the build, and none is looked for afterwards.

use std::path::{Path, PathBuf};

/// Where the page is, if it is not where `npm run build` leaves it: for a vendor,
/// whose copy of this package has no built page beside it, and for the tests,
/// which have a small one of their own.
const FOLDER: &str = "KMIPKIT_SERVER_CONSOLE_DIST";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed={FOLDER}");
    let table = match std::env::var_os("CARGO_FEATURE_CONSOLE") {
        None => "&[]".to_owned(),
        Some(_) => {
            let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../console/dist");
            let folder = std::env::var_os(FOLDER).map_or(ours, PathBuf::from);
            println!("cargo::rerun-if-changed={}", folder.display());
            match table(&folder) {
                Ok(table) => table,
                Err(why) => {
                    println!("cargo::error={why}");
                    return;
                }
            }
        }
    };
    let out = std::env::var_os("OUT_DIR").expect("cargo gives it");
    std::fs::write(Path::new(&out).join("console.rs"), table).expect("OUT_DIR can be written");
}

/// The files of `folder` as the text of a `&[File]`.
pub fn table(folder: &Path) -> Result<String, String> {
    if !folder.join("index.html").is_file() {
        return Err(format!(
            "the feature `console` puts the built page in the program, and {} has no index.html. \
             Build it first: cd console && npm ci && npm run build. If it is somewhere else, \
             say where in {FOLDER}",
            folder.display()
        ));
    }
    let folder = folder
        .canonicalize()
        .map_err(|error| format!("{}: {error}", folder.display()))?;
    let mut files = Vec::new();
    walk(&folder, "", &mut files)?;
    files.sort();
    let mut table = "&[\n".to_owned();
    for (path, file) in files {
        let kind = kind(&path)?;
        let hashed = path.starts_with("/assets/");
        if hashed && !has_a_hash(&path) {
            return Err(format!(
                "{path}: a browser keeps for ever what is in assets/, and this name has no hash: \
                 `-` and 8 characters before its extension"
            ));
        }
        // `{:?}` of a text is how Rust writes it.
        table += &format!(
            "    File {{ path: {path:?}, kind: {kind:?}, hashed: {hashed}, \
             bytes: include_bytes!({file:?}) }},\n"
        );
    }
    Ok(table + "]")
}

/// Every file under `folder`, each by its path in the page and its place.
fn walk(folder: &Path, under: &str, files: &mut Vec<(String, String)>) -> Result<(), String> {
    let wrong = |error: std::io::Error| format!("{}: {error}", folder.display());
    for entry in std::fs::read_dir(folder).map_err(wrong)? {
        let entry = entry.map_err(wrong)?;
        let (place, kind) = (entry.path(), entry.file_type().map_err(wrong)?);
        let name = entry.file_name().into_string().unwrap_or_default();
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
        if name.is_empty() || name.starts_with('.') || !name.bytes().all(plain) {
            return Err(format!("{}: a name the page cannot have", place.display()));
        }
        let path = format!("{under}/{name}");
        // Neither follows a link: what is in the program is in the folder.
        if kind.is_dir() {
            walk(&place, &path, files)?;
        } else if kind.is_file() {
            let place = place.into_os_string().into_string();
            let place = place.map_err(|_| format!("{path}: its folder is not text in UTF-8"))?;
            files.push((path, place));
        } else {
            return Err(format!(
                "{}: is neither a file nor a folder",
                place.display()
            ));
        }
    }
    Ok(())
}

/// The `Content-Type` of a file, by its extension.
fn kind(path: &str) -> Result<&'static str, String> {
    Ok(
        match path.rsplit_once('.').map(|(_, extension)| extension) {
            Some("html") => "text/html; charset=utf-8",
            Some("js") => "text/javascript; charset=utf-8",
            Some("css") => "text/css; charset=utf-8",
            Some("svg") => "image/svg+xml",
            Some("png") => "image/png",
            Some("ico") => "image/x-icon",
            Some("woff2") => "font/woff2",
            Some("json" | "map") => "application/json",
            // The licences of what the page is made of: to be read, not downloaded.
            Some("txt" | "md") => "text/plain; charset=utf-8",
            _ => {
                return Err(format!(
                    "{path}: build.rs has no Content-Type for this file"
                ));
            }
        },
    )
}

/// Whether the name ends as Vite writes it: `index-B1x2Yz_9.js`.
fn has_a_hash(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    let stem = name.split('.').next().unwrap_or_default().as_bytes();
    stem.len() > 9 && stem[stem.len() - 9] == b'-'
}
