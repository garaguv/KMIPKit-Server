//! The rules of the repository, `cargo xtask check`, and the page of
//! conformance, `cargo xtask conformance` ([`conformance`]).
//!
//! Two rules keep the licences apart (docs/decisions/0002):
//!
//! - what is in `contract/` (Apache-2.0) depends on no package outside
//!   `contract/`, so that the AGPL of the server never reaches the plugin of
//!   a vendor;
//! - each package states the licence of its folder.
//!
//! And one keeps what is made for tests out of what runs (docs/decisions/0082):
//! nothing but a test has the fake plugin, whose ML-KEM nobody has audited.
//!
//! The three read what Cargo itself says of the workspace (`cargo metadata`), not
//! the text of the manifests. A fourth looks at what is taken from KMIPKit
//! before it is published (docs/decisions/0006).

use std::path::Path;
use std::process::{Command, ExitCode};

use serde_json::Value;

mod conformance;

/// What the rules need to know of a package of the workspace.
struct Package {
    name: String,
    /// Its folder, from the root of the repository, with `/` between names.
    dir: String,
    license: Option<String>,
    /// The folders of what it depends on by path, whatever the kind of
    /// dependency (normal, build or dev).
    path_dependencies: Vec<String>,
    /// The names of what it is built with: every dependency but those of its
    /// tests.
    built_with: Vec<String>,
}

fn in_contract(dir: &str) -> bool {
    dir.starts_with("contract/")
}

/// The licence the packages of a folder have: Apache-2.0 in `contract/`, the
/// licence of the repository everywhere else.
fn licence_of(dir: &str) -> &'static str {
    if in_contract(dir) {
        "Apache-2.0"
    } else {
        "AGPL-3.0-only"
    }
}

/// Rule (a): `contract/` depends on nothing of ours outside `contract/`.
fn contract_stands_alone(packages: &[Package]) -> Vec<String> {
    let mut problems = Vec::new();
    for package in packages.iter().filter(|package| in_contract(&package.dir)) {
        for dependency in &package.path_dependencies {
            if !in_contract(dependency) {
                problems.push(format!(
                    "{} ({}) depends on {dependency}: what is in contract/ is Apache-2.0 and \
                     may depend only on contract/",
                    package.name, package.dir
                ));
            }
        }
    }
    problems
}

/// Rule (b): the licence of each package is the one of its folder.
fn licences_follow_folders(packages: &[Package]) -> Vec<String> {
    let mut problems = Vec::new();
    for package in packages {
        let expected = licence_of(&package.dir);
        if package.license.as_deref() != Some(expected) {
            problems.push(format!(
                "{} ({}): its Cargo.toml must say license = \"{expected}\", the licence of its \
                 folder; it says {}",
                package.name,
                package.dir,
                package.license.as_deref().unwrap_or("nothing")
            ));
        }
    }
    problems
}

/// Rule (c): only tests have the fake plugin. The example of a vendor's server
/// has it in the place of the vendor's device, and is nobody's server.
fn the_fake_stays_in_tests(packages: &[Package]) -> Vec<String> {
    const FAKE: &str = "kmipkit-plugin-fake";
    let has = |package: &&Package| {
        package.name != "kmipkit-server-vendor-example"
            && package.built_with.iter().any(|name| name == FAKE)
    };
    let say = |package: &Package| {
        format!(
            "{} ({}) depends on {FAKE}, which is for tests: it may be only in its \
             dev-dependencies",
            package.name, package.dir
        )
    };
    packages.iter().filter(has).map(say).collect()
}

/// The packages of the workspace, as `cargo metadata` gives them.
fn workspace_packages() -> Result<Vec<Package>, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml");
    let output = Command::new(cargo)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .args(["--manifest-path", manifest])
        .output()
        .map_err(|error| format!("cargo metadata did not run: {error}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let metadata: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cargo metadata: {error}"))?;
    let missing = |field: &str| format!("cargo metadata: no {field}");
    let root = Path::new(
        metadata["workspace_root"]
            .as_str()
            .ok_or_else(|| missing("workspace_root"))?,
    );
    // A folder outside the repository keeps its whole path: it is not in
    // contract/, which is what the rules ask.
    let relative = |path: &Path| {
        path.strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    };
    let mut packages = Vec::new();
    for package in metadata["packages"]
        .as_array()
        .ok_or_else(|| missing("packages"))?
    {
        let name = package["name"].as_str().ok_or_else(|| missing("name"))?;
        let dir = package["manifest_path"]
            .as_str()
            .and_then(|manifest| Path::new(manifest).parent())
            .ok_or_else(|| missing("manifest_path"))?;
        let dependencies = package["dependencies"]
            .as_array()
            .ok_or_else(|| missing("dependencies"))?;
        packages.push(Package {
            name: name.to_owned(),
            dir: relative(dir),
            license: package["license"].as_str().map(str::to_owned),
            path_dependencies: dependencies
                .iter()
                .filter_map(|dependency| dependency["path"].as_str())
                .map(|path| relative(Path::new(path)))
                .collect(),
            built_with: dependencies
                .iter()
                .filter(|dependency| dependency["kind"] != "dev")
                .filter_map(|dependency| dependency["name"].as_str())
                .map(str::to_owned)
                .collect(),
        });
    }
    Ok(packages)
}

/// The lines of a manifest that replace a crate.
fn replaced(manifest: &str) -> impl Iterator<Item = &str> {
    manifest
        .lines()
        .skip_while(|line| !line.starts_with("[patch."))
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// What is taken from KMIPKit instead of crates.io (docs/decisions/0006): one
/// commit of it, never a branch, and nothing once a version is released, which
/// is when the first heading of the changelog is no longer `Unreleased`.
fn replacements(manifest: &str, changelog: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for line in replaced(manifest) {
        let of_kmipkit = line.contains("git = \"https://github.com/garaguv/KMIPKit\"");
        let commit = line
            .split_once("rev = \"")
            .and_then(|(_, rest)| rest.split_once('"'));
        let whole = |(rev, _): (&str, &str)| {
            rev.len() == 40 && rev.bytes().all(|byte| byte.is_ascii_hexdigit())
        };
        if !of_kmipkit || !commit.is_some_and(whole) {
            problems.push(format!(
                "a replacement is one commit of KMIPKit, whole: {line}"
            ));
        }
        let first = changelog.lines().find(|line| line.starts_with("## "));
        if first != Some("## Unreleased") {
            problems.push(format!(
                "a version is not released with a replacement: {line}"
            ));
        }
    }
    problems
}

fn check() -> Result<(), String> {
    let packages = workspace_packages()?;
    let mut problems = contract_stands_alone(&packages);
    problems.extend(licences_follow_folders(&packages));
    problems.extend(the_fake_stays_in_tests(&packages));
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let read = |name: &str| {
        std::fs::read_to_string(root.join(name)).map_err(|error| format!("{name}: {error}"))
    };
    let (manifest, fuzz) = (read("Cargo.toml")?, read("fuzz/Cargo.toml")?);
    problems.extend(replacements(&manifest, &read("CHANGELOG.md")?));
    // A workspace of its own, with a replacement of its own.
    if !replaced(&manifest).eq(replaced(&fuzz)) {
        problems.push("fuzz/Cargo.toml does not replace what Cargo.toml does".to_owned());
    }
    if problems.is_empty() {
        println!(
            "check: {} packages, the licence of each is its folder's, contract/ stands \
             alone, only tests have the fake plugin and nothing is replaced but by a commit",
            packages.len()
        );
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let result = match arguments.as_slice() {
        ["check"] => check(),
        ["conformance", kmipkit, clients, more @ ..] if more.len() <= 2 => {
            let port = more.first().unwrap_or(&"5696");
            let plugin = more.get(1).unwrap_or(&"software");
            conformance::plugin(plugin)
                .and_then(|plugin| conformance::run(kmipkit, clients, port, plugin))
        }
        _ => Err(
            "usage: cargo xtask check\n       cargo xtask conformance <checkout of \
                  KMIPKit> <folder of the lab's clients> [port [plugin]]"
                .to_owned(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(dir: &str, license: Option<&str>, path_dependencies: &[&str]) -> Package {
        Package {
            name: dir.rsplit('/').next().unwrap_or(dir).to_owned(),
            dir: dir.to_owned(),
            license: license.map(str::to_owned),
            path_dependencies: path_dependencies.iter().map(|&d| d.to_owned()).collect(),
            built_with: Vec::new(),
        }
    }

    /// A workspace that keeps both rules: the server may use the contract.
    fn good() -> Vec<Package> {
        vec![
            package("contract/kmipkit-plugin", Some("Apache-2.0"), &[]),
            package(
                "contract/kmipkit-plugin-check",
                Some("Apache-2.0"),
                &["contract/kmipkit-plugin"],
            ),
            package(
                "server/kmipkit-server-core",
                Some("AGPL-3.0-only"),
                &["contract/kmipkit-plugin"],
            ),
            package(
                "plugins/kmipkit-plugin-software",
                Some("AGPL-3.0-only"),
                &["contract/kmipkit-plugin", "server/kmipkit-server-core"],
            ),
            package("xtask", Some("AGPL-3.0-only"), &[]),
        ]
    }

    #[test]
    fn a_workspace_that_keeps_the_rules_passes() {
        assert!(contract_stands_alone(&good()).is_empty());
        assert!(licences_follow_folders(&good()).is_empty());
        assert!(the_fake_stays_in_tests(&good()).is_empty());
    }

    #[test]
    fn only_the_example_of_a_vendor_is_built_with_the_fake() {
        for (dir, problems) in [
            ("server/kmipkit-server", 1),
            ("contract/kmipkit-plugin-check", 1),
            ("server/kmipkit-server-vendor-example", 0),
        ] {
            let mut package = package(dir, None, &[]);
            package.built_with.push("kmipkit-plugin-fake".to_owned());
            assert_eq!(the_fake_stays_in_tests(&[package]).len(), problems, "{dir}");
        }
    }

    #[test]
    fn the_contract_may_not_depend_on_the_server_nor_on_our_plugins() {
        for outside in [
            "server/kmipkit-server-core",
            "plugins/kmipkit-plugin-software",
            "/somewhere/else",
        ] {
            let mut packages = good();
            packages[1].path_dependencies.push(outside.to_owned());
            let problems = contract_stands_alone(&packages);
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].contains("kmipkit-plugin-check"));
            assert!(problems[0].contains(outside));
        }
    }

    #[test]
    fn a_replacement_is_a_commit_and_is_in_no_version() {
        let with =
            |line: &str| format!("[a]\nb = 1\n\n[patch.crates-io]\n# why\n{line}\n\n[c]\nd = 1\n");
        let git = "git = \"https://github.com/garaguv/KMIPKit\"";
        let good = with(&format!(
            "kmipkit = {{ {git}, rev = \"{}\" }}",
            "0a".repeat(20)
        ));
        let open = "# Changelog\n\n## Unreleased\n\n## 0.1.0\n";
        assert!(replacements("[a]\nb = 1\n", "## 0.1.0\n").is_empty());
        assert!(replacements(&good, open).is_empty());
        assert_eq!(replacements(&good, "## 0.1.0 (2027-01-01)\n").len(), 1);
        for wrong in [
            format!("kmipkit = {{ {git}, branch = \"main\" }}"),
            format!("kmipkit = {{ {git}, rev = \"0a0a0a0\" }}"),
            "kmipkit = { path = \"../KMIPKit\" }".to_owned(),
        ] {
            assert_eq!(replacements(&with(&wrong), open).len(), 1, "{wrong}");
        }
    }

    #[test]
    fn a_package_must_state_the_licence_of_its_folder() {
        let cases = [
            // The AGPL in contract/, Apache-2.0 in the server and in a plugin
            // of ours, "or later", and no licence at all.
            ("contract/kmipkit-plugin", Some("AGPL-3.0-only")),
            ("server/kmipkit-server-core", Some("Apache-2.0")),
            ("plugins/kmipkit-plugin-software", Some("Apache-2.0")),
            ("server/kmipkit-server", Some("AGPL-3.0-or-later")),
            ("contract/kmipkit-plugin-fake", None),
            ("xtask", None),
        ];
        for (dir, license) in cases {
            let mut packages = good();
            packages.push(package(dir, license, &[]));
            let problems = licences_follow_folders(&packages);
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].contains(dir));
        }
    }
}
