//! `cargo xtask conformance`: plays the OASIS test cases and the battery
//! of KMIPKit against a lab that is running, and writes what they say in
//! `docs/conformance.md`, or in the page of another plugin.
//!
//! The player, the cases and the battery are those of a checkout of
//! KMIPKit. Nothing of theirs is copied here but what they say.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The versions of KMIP, with the folder of the cases of each and the
/// client of the lab that plays them. Each has its own client: a case may
/// leave an object behind, and a search of the next version must not find
/// it.
const VERSIONS: [(&str, &str, &str); 3] = [
    ("2.0", "2.0/kmip-profiles-v2.0-os", "client-1"),
    ("2.1", "2.1/kmip-profiles-v2.1-os", "client-2"),
    ("3.0", "3.0/kmip-profiles-v3.0", "client-3"),
];

/// The cases that enter with the user and the password of an administrator, and
/// the client of the lab that has it. A client with users is always asked for
/// the password, and the other cases give none.
const WITH_A_PASSWORD: [&str; 6] = [
    "BL-M-15-30",
    "BL-M-16-30",
    "BL-M-17-30",
    "BL-M-18-30",
    "BL-M-19-30",
    "BL-M-21-30",
];
const ADMINISTRATOR: &str = "administrator";

/// The client of the battery.
const BATTERY: &str = "client-4";

/// The profiles that are played: how the names of their cases start. Of
/// *Advanced Cryptographic Server*, only the cases of what the server does: the page says so
/// ([`page`]).
const PROFILES: [(&[&str], &str); 15] = [
    (&["BL-M-"], "Baseline Server"),
    (&["SKLC-M-"], "Symmetric Key Lifecycle Server"),
    (&["SKFF-M-"], "Symmetric Key Foundry Server"),
    (&["AKLC-M-"], "Asymmetric Key Lifecycle Server"),
    (&["CS-BC-M-"], "Basic Cryptographic Server"),
    (
        &[
            "CS-AC-M-1-",
            "CS-AC-M-2-",
            "CS-AC-M-3-",
            "CS-AC-M-4-",
            "CS-AC-M-5-",
            "CS-AC-M-6-",
            "CS-AC-M-8-",
        ],
        "Advanced Cryptographic Server, the cases of signatures and MACs",
    ),
    (&["MSGENC-HTTPS-M-"], "HTTPS Server"),
    (&["MSGENC-JSON-M-"], "JSON Server"),
    (&["MSGENC-XML-M-"], "XML Server"),
    (&["OMOS-M-"], "Opaque Managed Object Store Server"),
    (&["AX-M-"], "AES XTS Server"),
    (&["QS-M-"], "Quantum Safe Server"),
    (
        &["SASED-M-"],
        "Storage Array with Self-Encrypting Drives Server",
    ),
    (&["TL-M-"], "Tape Library Server"),
    (&["PKCS11-M-"], "PKCS#11 Server"),
];

/// The cases that are played over HTTPS, and the encoding of each.
const OVER_HTTPS: [(&str, &str); 3] = [
    ("MSGENC-HTTPS-M-", "ttlv"),
    ("MSGENC-JSON-M-", "json"),
    ("MSGENC-XML-M-", "xml"),
];

/// The encoding of a case that is played over HTTPS.
fn over_https(name: &str) -> Option<&'static str> {
    let of = OVER_HTTPS.iter().find(|(start, _)| name.starts_with(start));
    of.map(|(_, encoding)| *encoding)
}

/// A plugin with a page of its own.
pub struct Plugin {
    name: &'static str,
    /// The page, from the root of the repository.
    page: &'static str,
    /// The folder of the lists of the cases expected to fail.
    expected: &'static str,
    /// The title of the page.
    title: &'static str,
    /// What the continuous integration plays, and what was played.
    lab: &'static str,
    played: &'static str,
    /// What there is to know of a server that is not this plugin.
    others: &'static str,
}

/// The plugins, the first the one that is meant when none is named.
const PLUGINS: [Plugin; 3] = [
    Plugin {
        name: "software",
        page: "docs/conformance.md",
        expected: "conformance",
        title: "Conformance",
        lab: "the lab of `deploy/compose.yaml`",
        played: "with the software plugin",
        others: "Another plugin may do less: this page is of
this one. There is one of the PKCS#11 plugin
([`conformance-pkcs11.md`](conformance-pkcs11.md)) and one of the KMIP bridge
([`conformance-kmip.md`](conformance-kmip.md)).",
    },
    Plugin {
        name: "pkcs11",
        page: "docs/conformance-pkcs11.md",
        expected: "conformance/pkcs11",
        title: "Conformance of the PKCS#11 plugin",
        lab: "a lab with SoftHSM 2.6.1",
        played: "with the PKCS#11 plugin in
its process, SoftHSM 2.6.1 behind it, `import: true`,",
        others: "**It was played with
no HSM**: what another token does depends on its mechanisms
([`plugin-pkcs11.md`](plugin-pkcs11.md)). The page of the software plugin is
[`conformance.md`](conformance.md).",
    },
    Plugin {
        name: "kmip",
        page: "docs/conformance-kmip.md",
        expected: "conformance/kmip",
        title: "Conformance of the KMIP bridge",
        lab: "a lab with Cosmian KMS 5.30.0",
        played: "with the KMIP bridge, Cosmian
KMS 5.30.0 behind it,",
        others: "**It is of that server and
no other**: what the bridge does depends on what the other server does
([`plugin-kmip.md`](plugin-kmip.md)). The page of the software plugin is
[`conformance.md`](conformance.md).",
    },
];

/// The plugin of this name.
pub fn plugin(name: &str) -> Result<&'static Plugin, String> {
    let found = PLUGINS.iter().find(|plugin| plugin.name == name);
    found.ok_or_else(|| format!("{name}: no plugin with a page has this name"))
}

/// What the cases of one version did: each by its name, with the reason of
/// one that was expected to fail and `None` for one that passed.
type Played = Vec<(String, Option<String>)>;

/// What the battery said.
#[derive(Debug, PartialEq)]
struct Battery {
    /// The rows of its summary, as it writes them.
    summary: Vec<String>,
    /// The checks whose result was wrong or could not be read, with the
    /// versions in which it was so.
    wrong: BTreeMap<String, Vec<String>>,
}

/// Plays everything against the lab on `port` of this machine, with the
/// clients whose certificates are in `clients`, and writes the page of the
/// plugin the lab has.
///
/// Its door over HTTPS is on the port after.
pub fn run(kmipkit: &str, clients: &str, port: &str, plugin: &Plugin) -> Result<(), String> {
    let after = port
        .parse::<u16>()
        .ok()
        .and_then(|port| port.checked_add(1));
    let https_port = after.ok_or_else(|| format!("{port}: not a port with one after it"))?;
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    let kmipkit = Path::new(kmipkit);
    let clients = Path::new(clients);
    let with = |client: &str| {
        let file = |name: String| clients.join(name).into_os_string();
        vec![
            "--host".into(),
            "127.0.0.1".into(),
            "--ca".into(),
            file("test-ca.pem".into()),
            "--cert".into(),
            file(format!("test-{client}.pem")),
            "--key".into(),
            file(format!("test-{client}.key")),
        ]
    };

    let (mut versions, mut wrong) = (Vec::new(), Vec::new());
    for (version, profiles, client) in VERSIONS {
        let folder = kmipkit.join(format!(
            "tests/vectors/oasis/{profiles}/test-cases/kmip-v{version}/mandatory"
        ));
        let (with_a_password, without) = cases_of(&folder)?;
        println!("KMIP {version}: the OASIS cases");
        let mut cases = Vec::new();
        let (https, tls): (Vec<_>, Vec<_>) = without
            .into_iter()
            .partition(|name| over_https(name).is_some());
        let mut runs = vec![(client, tls), (ADMINISTRATOR, with_a_password)];
        // Each has its encoding, and so its run.
        runs.extend(https.into_iter().map(|name| (client, vec![name])));
        for (client, names) in runs {
            if names.is_empty() {
                continue;
            }
            let mut play = tool(kmipkit, "kmipkit-oasis-player");
            play.args(with(client));
            match over_https(&names[0]) {
                None => play.args(["--port", port]),
                Some(encoding) => play.args(["--port", &https_port.to_string()]).args([
                    "--https",
                    "--encoding",
                    encoding,
                ]),
            };
            play.arg("--cases").arg(&folder);
            for name in &names {
                play.args(["--only", name]);
            }
            let expected = root.join(format!("{}/expect-fail-{version}.txt", plugin.expected));
            if expected.exists() {
                play.arg("--expect-fail").arg(expected);
            }
            // All of them are played, and then what is wrong in any is said.
            let report = said(play).inspect(|report| print!("{report}"));
            match report.and_then(|report| played(&report)) {
                Ok(played) => cases.extend(played),
                Err(error) => wrong.push(error),
            }
        }
        versions.push((version, cases));
    }
    if !wrong.is_empty() {
        return Err(wrong.join("\n"));
    }

    println!("the battery of KMIPKit");
    let output: PathBuf = root.join("target/conformance");
    let mut verify = tool(kmipkit, "kmipkit-verify");
    verify.args(with(BATTERY)).args(["--tls-port", port]);
    verify.args(["--name", "kmipkit-server", "--output"]);
    verify.arg(&output);
    let lines = said(verify)?;
    let report = output.join("kmipkit-server-results.md");
    let report = std::fs::read_to_string(&report)
        .map_err(|error| format!("{}: {error}", report.display()))?;
    let battery = battery(&lines, &report)?;

    std::fs::write(root.join(plugin.page), page(plugin, &versions, &battery))
        .map_err(|error| format!("{}: {error}", plugin.page))?;
    println!("{} is written", plugin.page);
    Ok(())
}

/// The names of the cases of a folder that are played: those that enter with a
/// password, and the others.
fn cases_of(folder: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let wrong = |error: std::io::Error| format!("{}: {error}", folder.display());
    let mut files = Vec::new();
    for file in std::fs::read_dir(folder).map_err(wrong)? {
        files.push(file.map_err(wrong)?.file_name().to_string_lossy().into());
    }
    // A page of no case would say that none failed.
    let nothing = || format!("{}: no case of the profiles is there", folder.display());
    apart(&files).ok_or_else(nothing)
}

/// The cases these files are, those that enter with a password apart. `None`
/// if there is no other.
fn apart(files: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    let names = files.iter().filter_map(|file| file.strip_suffix(".txt"));
    let mut names: Vec<String> = names.map(str::to_owned).collect();
    let starts = PROFILES.iter().flat_map(|(starts, _)| *starts);
    names.retain(|name| starts.clone().any(|start| name.starts_with(start)));
    let (with_a_password, others): (Vec<_>, Vec<_>) = names
        .into_iter()
        .partition(|name| WITH_A_PASSWORD.contains(&name.as_str()));
    (!others.is_empty()).then_some((with_a_password, others))
}

/// A program of the checkout of KMIPKit, built if it must be.
fn tool(kmipkit: &Path, name: &str) -> Command {
    let mut tool = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    tool.args(["run", "--quiet", "--locked", "--package", name]);
    tool.arg("--manifest-path").arg(kmipkit.join("Cargo.toml"));
    tool.arg("--");
    tool
}

/// Runs a program and gives what it wrote. One that does not end well is
/// an error, with all it wrote: a case that fails and is not expected to,
/// or one that passes and is.
fn said(mut program: Command) -> Result<String, String> {
    let output = program
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| format!("{program:?}: {error}"))?;
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    match output.status.success() {
        true => Ok(said),
        false => Err(format!("{said}{program:?}: {}", output.status)),
    }
}

/// Reads the report of the player, in which nothing is out of its place:
/// it ended well.
fn played(report: &str) -> Result<Played, String> {
    let mut cases = Vec::new();
    for line in report.lines() {
        if let Some(name) = line.strip_prefix("PASS ") {
            cases.push((name.to_owned(), None));
        } else if let Some(failed) = line.strip_prefix("XFAIL ") {
            // XFAIL <name>: <what differs> (expected: <reason>)
            let read = failed.split_once(": ").and_then(|(name, rest)| {
                let (_, reason) = rest.split_once(" (expected: ")?;
                Some((name.to_owned(), Some(reason.strip_suffix(')')?.to_owned())))
            });
            cases.push(read.ok_or_else(|| format!("the player said: {line}"))?);
        }
    }
    let count = format!("{} cases: ", cases.len());
    match report.lines().last() {
        Some(last) if last.starts_with(&count) => Ok(cases),
        last => Err(format!(
            "{} cases were read of the report of the player, which ends: {last:?}",
            cases.len()
        )),
    }
}

/// Reads what the battery wrote: `lines`, one for each check that did not
/// pass, and the summary of its report.
fn battery(lines: &str, report: &str) -> Result<Battery, String> {
    let summary: Vec<String> = report
        .lines()
        .skip_while(|line| !line.starts_with("| Configuration | Checks |"))
        .take_while(|line| line.starts_with('|'))
        .map(str::to_owned)
        .collect();
    if summary.len() < 2 + VERSIONS.len() {
        return Err("the report of the battery has no summary".to_owned());
    }
    let mut wrong: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines.lines() {
        // [2.0 TTLV/TLS] <row> / <check>: wrong result: <what>
        let Some((version, rest)) = line
            .strip_prefix('[')
            .and_then(|line| line.split_once(" TTLV/TLS] "))
        else {
            continue;
        };
        for outcome in [": wrong result", ": library error"] {
            if let Some((check, _)) = rest.split_once(outcome) {
                let versions = wrong.entry(check.to_owned()).or_default();
                versions.push(version.to_owned());
                break;
            }
        }
    }
    Ok(Battery { summary, wrong })
}

/// The page, whole.
fn page(plugin: &Plugin, versions: &[(&str, Played)], battery: &Battery) -> String {
    let Plugin {
        title,
        lab,
        played,
        others,
        expected,
        ..
    } = plugin;
    let mut page = format!(
        "# {title}

> **Generated file.** `cargo xtask conformance` writes it, with what the
> player of the OASIS cases and the battery of KMIPKit say. Do not edit it:
> run them again ([how](#to-run-it-again)). The continuous integration
> runs them on every change, against {lab}, and
> fails if this page is not what they say.

What was played: `kmipkit-server lab`, {played} and
PostgreSQL, over TTLV on TLS; and the cases of the HTTPS, JSON and XML profiles
over HTTPS, each in its encoding. {others}

**Passing the cases is not claiming the profiles.** The profiles ask for
more than their mandatory cases try, the TLS among it. *Query* announces a
profile only when the server fulfils it as it is configured
([how](configuration.md#the-profiles-of-kmip)); the one played here announces
none.

## The OASIS test cases

OASIS publishes test cases with each version of KMIP. These are the
mandatory ones of its server profiles, but for what the server does not do
yet: *Hash* (CS-AC-M-7) and encryption with RSA (CS-AC-M-OAEP), of *Advanced
Cryptographic Server*, and *RNG Retrieve* (CS-RNG-M-1). Those of KMIP 3.0 are
of a draft.

| KMIP | Cases | Pass | Fail, as expected |
|---|---:|---:|---:|
",
    );
    for (version, cases) in versions {
        let failed = cases.iter().filter(|(_, reason)| reason.is_some()).count();
        let all = cases.len();
        let _ = writeln!(page, "| {version} | {all} | {} | {failed} |", all - failed);
    }
    page.push_str(
        "
No other case fails: one that did would fail the run, and so would one of
these that passed.

### The cases that fail, and why

| Case | Why |
|---|---|
",
    );
    for (name, reason) in versions.iter().flat_map(|(_, cases)| cases) {
        if let Some(reason) = reason {
            let _ = writeln!(page, "| {name} | {reason} |");
        }
    }
    let _ = write!(
        page,
        "\nThe reasons are those of the files in [`{expected}/`](../{expected}).\n"
    );

    page.push_str("\n### Case by case\n");
    for (starts, profile) in PROFILES {
        let heads: Vec<&str> = versions.iter().map(|(version, _)| *version).collect();
        let _ = write!(
            page,
            "\n**{profile}**\n\n| Case | {} |\n|---|{}\n",
            heads.join(" | "),
            ":---:|".repeat(heads.len())
        );
        // A case has one name in every version, but for its end: -20.
        let mut rows: Vec<&str> = Vec::new();
        let all = versions.iter().flat_map(|(_, cases)| cases);
        for (name, _) in all.filter(|(name, _)| starts.iter().any(|start| name.starts_with(start)))
        {
            let row = without_version(name);
            if !rows.contains(&row) {
                rows.push(row);
            }
        }
        rows.sort_by_key(|row| in_order(row));
        for row in rows {
            let _ = write!(page, "| {row} |");
            for (_, cases) in versions {
                let case = cases.iter().find(|(name, _)| without_version(name) == row);
                page.push_str(match case {
                    None => " |",
                    Some((_, None)) => " pass |",
                    Some((_, Some(_))) => " **fails** |",
                });
            }
            page.push('\n');
        }
    }

    page.push_str(
        "
## The battery of KMIPKit

`verifications/rust` of KMIPKit tries everything KMIP defines, one check
at a time, whether a server says that it does it or not. A server of the
first stage does a part of KMIP, so most checks are refused: *server
refuses* is an operation, an object, an algorithm or an attribute that the
server does not have, and says so.

",
    );
    page.push_str(&battery.summary.join("\n"));
    page.push_str(
        "

*Flexible only*: it passed with an option of the library for servers that
depart from the standard. *Not in this version*: that version of KMIP does
not define it.

### The checks that end in a wrong result

What the server answered, and is not what the check expects. The battery
says of each what it expected; run it to read it.

| Check | KMIP |
|---|---|
",
    );
    for (check, versions) in &battery.wrong {
        let _ = writeln!(page, "| {check} | {} |", versions.join(", "));
    }
    let more = match plugin.name {
        "software" => String::new(),
        name => format!(" 5696 {name}"),
    };
    let _ = write!(
        page,
        "
## To run it again

A lab that is running, with an empty catalogue
([`installation.md`](installation.md)), the certificates of its clients in
a folder, and a checkout of [KMIPKit](https://github.com/garaguv/KMIPKit)
at the commit that `.github/workflows/ci.yml` names:

```bash
cargo xtask conformance ../KMIPKit lab-clients{more}
```

A port other than 5696 is a third argument, and the name of the plugin a
fourth. The door over HTTPS ([`listen.https`](configuration.md)) must be on the
port after. It writes this page. **The catalogue must be empty**: some cases
leave an object with a name, and a second run finds the name taken.
",
    );
    page
}

/// The name of a case without its version: `BL-M-1` of `BL-M-1-20`.
fn without_version(name: &str) -> &str {
    name.rsplit_once('-').map_or(name, |(case, _)| case)
}

/// What sorts `BL-M-2` before `BL-M-10`: each part as a number, if it is
/// one, and the numbers before the words.
fn in_order(case: &str) -> Vec<(bool, u32, String)> {
    let part = |part: &str| match part.parse() {
        Ok(number) => (false, number, String::new()),
        Err(_) => (true, 0, part.to_owned()),
    };
    case.split('-').map(part).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_with_no_case_of_the_profiles_is_not_a_run_that_passed() {
        let files = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let all: Vec<String> = files(&["BL-M-1-30.txt", "BL-M-15-30.txt", "CS-RNG-M-1-30.txt"]);
        let (administrator, others) = apart(&all).unwrap();
        assert_eq!(
            (&*administrator[0], &*others[0]),
            ("BL-M-15-30", "BL-M-1-30")
        );
        assert_eq!((administrator.len(), others.len()), (1, 1));
        let nothing: [Vec<String>; 3] = [
            files(&[]),
            files(&["BL-M-1-30.xml"]),
            files(&["BL-M-15-30.txt"]),
        ];
        assert!(nothing.iter().all(|files| apart(files).is_none()));
    }

    #[test]
    fn the_report_of_the_player_is_read_whole_or_not_at_all() {
        let report = "PASS BL-M-1-30\n\
            XFAIL BL-M-20-30: step 4: ResultReason: expected X(a), got X(b) (expected: they (both) disagree)\n\
            2 cases: 1 passed, 0 failed, 1 failed as expected, 0 passed against --expect-fail\n";
        let cases = played(report).unwrap();
        let reason = "they (both) disagree".to_owned();
        assert_eq!(cases[0], ("BL-M-1-30".to_owned(), None));
        assert_eq!(cases[1], ("BL-M-20-30".to_owned(), Some(reason)));
        // A case more than the lines that were read, and no count.
        assert!(played(&report.replace("2 cases", "3 cases")).is_err());
        assert!(played("PASS BL-M-1-30\n").is_err());
        assert!(played("").is_err());
    }

    #[test]
    fn the_battery_is_read_from_its_summary_and_its_lines() {
        let lines = "server:  0.1.0\n\
            [2.0 TTLV/TLS] Query / objects: wrong result: no object types\n\
            [2.0 TTLV/TLS] Sign / RSA: server refuses Sign: Operation Not Supported\n\
            [3.0 TTLV/TLS] Query / objects: wrong result: no object types\n\
            [3.0 TTLV/TLS] Wrap / a key: library error at Wrap: the response\n";
        let table = "| Configuration | Checks |\n|---|---:|\n| 2.0 | 4 |\n| 2.1 | 4 |\n| 3.0 | 4 |";
        let report = format!("# Results\n\n{table}\n\n| Another | table |\n");
        let read = battery(lines, &report).unwrap();
        assert_eq!(read.summary.join("\n"), table);
        let wrong: Vec<_> = read.wrong.iter().collect();
        assert_eq!(wrong.len(), 2);
        assert_eq!(wrong[0].0, "Query / objects");
        assert_eq!(wrong[0].1, &["2.0", "3.0"]);
        assert_eq!(wrong[1].0, "Wrap / a key");
        assert!(battery(lines, "# No summary").is_err());
    }

    #[test]
    fn cases_are_in_the_order_a_person_expects() {
        let mut cases = ["CS-BC-M-GCM-1", "CS-BC-M-10", "CS-BC-M-2", "BL-M-1"];
        cases.sort_by_key(|case| in_order(case));
        assert_eq!(
            cases,
            ["BL-M-1", "CS-BC-M-2", "CS-BC-M-10", "CS-BC-M-GCM-1"]
        );
        assert_eq!(without_version("CS-BC-M-GCM-1-21"), "CS-BC-M-GCM-1");
    }
}
