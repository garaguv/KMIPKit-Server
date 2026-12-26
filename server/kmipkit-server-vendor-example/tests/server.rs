//! The program of a vendor, as an operator runs it. That it does the rest as
//! `kmipkit-server` does is tested there: the two are the same library.

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use kmipkit::client::WithAttributes;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, QueryFunction};
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Version};
use kmipkit_server_postgres::testing::TestCatalogue;

const PIN: &str = "a-PIN-that-nobody-says";

/// What every program says of what it is built on.
const CORE: &str = concat!(
    "It is built on KMIPKit-Server ",
    env!("CARGO_PKG_VERSION"),
    " (AGPL-3.0-only). Its source: https://github.com/garaguv/KMIPKit-Server"
);
const ACME: &str = concat!(
    "Acme KMS ",
    env!("CARGO_PKG_VERSION"),
    ", of Acme. Its source: https://example.com/acme-kms/source"
);

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let path = format!("{name}-{}", std::process::id());
        let folder = Folder(Path::new(env!("CARGO_TARGET_TMPDIR")).join(path));
        std::fs::create_dir_all(&folder.0).unwrap();
        folder.write("pin", PIN, 0o600);
        folder
    }

    fn write(&self, name: &str, text: &str, mode: u32) {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn acme(&self, arguments: &[&str]) -> Command {
        let mut acme = Command::new(env!("CARGO_BIN_EXE_acme-kms"));
        acme.current_dir(&self.0).args(arguments);
        acme
    }

    /// The code a command ends with, and what it says.
    fn ask(&self, arguments: &[&str]) -> (Option<i32>, String) {
        let output = self.acme(arguments).output().unwrap();
        let said = [output.stdout, output.stderr].concat();
        (output.status.code(), String::from_utf8(said).unwrap())
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// Killed if the test fails before it stops it.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

const PLUGIN: &str = "plugin:\n  name: acme\n  settings:\n    slot: 1\n    pin_file: pin\n";

#[test]
fn it_serves_with_its_own_plugin_and_under_its_own_name() {
    let (folder, catalogue) = (Folder::new("serves"), TestCatalogue::new());
    let at = catalogue.config();
    folder.write("password", at.password.as_str(), 0o600);
    let lab = format!(
        "listen:\n  address: 127.0.0.1:0\nstatus_socket: s\ncatalogue:\n  host: {}\n  port: {}\n  \
         database: {}\n  user: {}\n  schema: {}\n  password_file: password\n{PLUGIN}",
        at.host, at.port, at.database, at.user, at.schema
    );
    folder.write("lab.yaml", &lab, 0o600);
    let mut acme = folder.acme(&["lab", "lab.yaml", "lab"]);
    let mut acme = Running(acme.stderr(Stdio::piped()).spawn().unwrap());
    let mut said = BufReader::new(acme.0.stderr.take().unwrap());
    let mut log = String::new();
    let port = loop {
        let from = log.len();
        assert_ne!(said.read_line(&mut log).unwrap(), 0, "it ended: {log}");
        if let Some((_, port)) = log[from..].split_once("listening on 127.0.0.1:") {
            break port.trim().parse().unwrap();
        }
    };

    let made = |name: &str| folder.0.join("lab/clients").join(name);
    let tls = TlsConfig::new()
        .ca_file(made("test-ca.pem"))
        .identity_files(made("test-client-1.pem"), made("test-client-1.key"));
    for version in Version::ALL {
        let client = Client::builder("127.0.0.1").port(port).tls(tls.clone());
        let mut client = client.version(version).connect().unwrap();
        let answer = client.query([QueryFunction::QueryServerInformation]);
        let answer = answer.send().unwrap();
        assert_eq!(answer.vendor_identification.as_deref(), Some("Acme"));
        let information = answer.server_information.unwrap();
        assert_eq!(information.product_name.as_deref(), Some("Acme KMS"));
        let own = Some(env!("CARGO_PKG_VERSION"));
        assert_eq!(information.server_version.as_deref(), own);
        // Whoever uses it over the network is told where its source is.
        let about = format!("{ACME}. {CORE}");
        assert_eq!(information.build_level, Some(about));

        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = key.cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT);
        let key = key.send().unwrap().unique_identifier;
        client.get(key).send().unwrap();
    }

    let (code, status) = folder.ask(&["status", "s"]);
    assert_eq!(code, Some(0), "{status}");
    let version = env!("CARGO_PKG_VERSION");
    let line = format!("\nserver: Acme KMS {version}, on KMIPKit-Server {version}\n");
    assert!(status.ends_with(&line), "{status}");

    let kill = Command::new("kill").arg(acme.0.id().to_string()).status();
    assert!(kill.unwrap().success());
    said.read_to_string(&mut log).unwrap();
    assert!(acme.0.wait().unwrap().success(), "{log}");
    // The notice is for the vendor to leave. That it is a lab, and what it is
    // built on, are not.
    let first: Vec<_> = log.lines().take(3).collect();
    assert!(first[0].starts_with("THIS IS A LAB."), "{log}");
    assert_eq!(first[1..], [ACME, CORE], "{log}");
    assert!(!log.contains("NOT FOR PRODUCTION"), "{log}");
    assert!(log.contains("the plugin acme is open"), "{log}");
    assert!(!log.contains(PIN), "{log}");
}

#[test]
fn it_has_its_own_name_and_no_plugin_of_another() {
    let folder = Folder::new("name");
    assert_eq!(
        folder.ask(&["--version"]),
        (Some(0), format!("{ACME}\n{CORE}\n"))
    );
    let (code, said) = folder.ask(&[]);
    assert_eq!(code, Some(2));
    assert!(said.starts_with("usage: acme-kms run"), "{said}");
    assert!(!said.contains("kmipkit-server"), "{said}");
    folder.write("p.yaml", "plugin:\n  name: software\n", 0o600);
    let (code, said) = folder.ask(&["check-plugin", "p.yaml"]);
    assert_eq!(code, Some(1));
    let why = "acme-kms: p.yaml: plugin.name: this server has no such plugin. It has: acme.";
    assert!(said.starts_with(why), "{said}");
}

#[test]
fn its_settings_are_checked_as_the_rest_of_the_file_and_its_secret_is_not_said() {
    let folder = Folder::new("settings");
    folder.write("open", PIN, 0o644);
    folder.write("short", "123", 0o600);
    let check = |settings: &str, why: &str| {
        folder.write("p.yaml", &PLUGIN.replace("pin_file: pin", settings), 0o600);
        let (code, said) = folder.ask(&["check-plugin", "p.yaml"]);
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains(why), "{said}");
        assert!(!said.contains(PIN) && !said.contains("123"), "{said}");
    };
    let others = "plugin.settings: the file of \"pin_file\": others than its owner can open it";
    check("pin_file: open", others);
    check(
        "pin_file: nowhere",
        "the file of \"pin_file\": No such file",
    );
    check(
        "pin_file: 123",
        "plugin.settings: pin_file: must be the path",
    );
    check("colour: 123", "plugin.settings: colour: is not a setting");
    check("pin_file: short", "the device refuses the slot or the PIN");

    folder.write("p.yaml", PLUGIN, 0o600);
    let (code, said) = folder.ask(&["check-plugin", "p.yaml"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(!said.contains(PIN), "{said}");
}

#[test]
fn it_is_the_program_of_its_page() {
    let page = include_str!("../../../docs/vendor-program.md");
    let (_, main) = page.split_once("```rust\n").unwrap();
    let (main, _) = main.split_once("```").unwrap();
    assert!(include_str!("../src/main.rs").ends_with(main));
    for line in PLUGIN.lines() {
        assert!(page.contains(line), "{line}");
    }
}
