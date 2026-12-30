//! The executable, as an operator runs it: the configuration file it
//! takes and refuses, what it says when it starts, and how it stops.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use kmipkit::client::ClientBuilder;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Name, WithAttributes};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::objects::{
    Certificate, KeyBlock, KeyMaterial, KeyValue, ManagedObject, PasswordCredential,
};
use kmipkit::protocol::operations::{
    AttributeReference, CreateCredentialRequest, CreateGroupRequest, CreateUserRequest,
    DefaultsInformation, NotifyRequest, ObjectDefaults, PutRequest, QueryRequest, QueryResponse,
};
use kmipkit::s2c;
use kmipkit::spec::{
    BlockCipherMode, CertificateType, CredentialType, CryptographicAlgorithm,
    CryptographicUsageMask, Enumeration, KeyFormatType, ObjectType, Operation, PaddingMethod,
    ProfileName, PutFunction, QueryFunction, ResultReason, RevocationReasonCode, State, Tag,
    ValidityIndicator,
};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error, Version};
use kmipkit_plugin::{Config, Plugin as _};
use kmipkit_plugin_software::SoftwarePlugin;
use kmipkit_server_core::core::Core;
use kmipkit_server_core::door::Operations as _;
use kmipkit_server_core::door::certificates;
use kmipkit_server_core::door::testing::{Authority, Identity};
use kmipkit_server_core::gate::Gate;
use kmipkit_server_core::store::StoreError;
use kmipkit_server_postgres::PgStore;
use kmipkit_server_postgres::testing::TestCatalogue;
use openssl::pkey::{PKey, PKeyRef, Public};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::X509;

/// The password of the catalogue in these tests: what no output may hold.
const SECRET: &str = "a-secret-of-the-catalogue";

/// A folder with everything a configuration file names, each test its
/// own.
struct Folder {
    path: PathBuf,
    authority: Authority,
    lab: Identity,
}

impl Folder {
    fn new() -> Folder {
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("server-{}-{number}", std::process::id()));
        std::fs::create_dir_all(path.join("clients")).unwrap();
        let authority = Authority::new("the authority");
        std::fs::write(path.join("clients-ca.pem"), authority.pem()).unwrap();
        authority.issue("the server").write(&path, "server");
        let lab = authority.issue("lab");
        let app = authority.issue("app");
        std::fs::write(path.join("clients/app.pem"), app.certificate_pem()).unwrap();
        let folder = Folder {
            path,
            authority,
            lab,
        };
        folder.write("catalogue-password", &format!("{SECRET}\n"), 0o600);
        folder
    }

    fn write(&self, name: &str, text: &str, mode: u32) {
        let path = self.path.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A configuration the server starts with: [`configuration`] with
    /// this catalogue, which is there, and a master key made by the
    /// command of the server.
    ///
    /// [`configuration`]: Folder::configuration
    fn served(&self, catalogue: &TestCatalogue) -> String {
        let at = catalogue.config();
        self.write(
            "catalogue-password",
            &format!("{}\n", at.password.as_str()),
            0o600,
        );
        let master = self.path.join("master-1.key");
        if !master.exists() {
            let made = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"))
                .arg("create-master-key")
                .arg(master)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        }
        let nowhere = "  host: 127.0.0.1\n  port: 1\n  database: kmipkit\n  user: kmipkit\n";
        let there = format!(
            "  host: {}\n  port: {}\n  database: {}\n  user: {}\n  schema: {}\n",
            at.host, at.port, at.database, at.user, at.schema
        );
        let configuration = self.configuration();
        assert!(configuration.contains(nowhere));
        configuration.replace(nowhere, &there)
    }

    /// Starts the server and reads what it says until it listens: the
    /// server, the rest of what it will say, what it said, and its port.
    fn start(&self, configuration: &str) -> (Running, BufReader<ChildStderr>, String, u16) {
        listening(self.command("run", configuration))
    }

    /// The command of a lab on this catalogue, with what it makes in the
    /// folder `lab`: a new lab file each time, with these lines at its end.
    fn lab(&self, catalogue: &TestCatalogue, more: &str) -> Command {
        let served = self.served(catalogue);
        let (_, catalogue) = served.split_once("catalogue:\n").unwrap();
        let (catalogue, _) = catalogue.split_once("plugin:\n").unwrap();
        let mut file = format!(
            "listen:\n  address: 127.0.0.1:0\n  minimum_tls_version: 1.3\ncatalogue:\n{catalogue}{more}"
        );
        // The port it has by itself is one for all the labs of these tests.
        if cfg!(feature = "console") && !more.contains("console:") {
            file += "console:\n  address: 127.0.0.1:0\n";
        }
        self.write("lab.yaml", &file, 0o644);
        let mut lab = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        lab.arg("lab").arg(self.path.join("lab.yaml"));
        lab.arg(self.path.join("lab"));
        lab
    }

    /// A configuration that is valid: the client `lab`, enrolled by its
    /// fingerprint, a catalogue nobody listens at, and the software plugin
    /// with a master key that is not made.
    fn configuration(&self) -> String {
        format!(
            "listen:
  address: 127.0.0.1:0
  certificate_file: server.pem
  key_file: server.key
  client_ca_file: clients-ca.pem
clients:
  - name: lab
    certificate_sha256: {}
    operations: {OPERATIONS}
catalogue:
  host: 127.0.0.1
  port: 1
  database: kmipkit
  user: kmipkit
  password_file: catalogue-password
plugin:
  name: software
  settings:
    master_keys:
      - number: 1
        file: master-1.key
    seal_with: 1
log_level: trace
",
            self.lab.fingerprint()
        )
    }

    fn command(&self, command: &str, configuration: &str) -> Command {
        self.write("server.yaml", configuration, 0o644);
        let mut server = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        server.arg(command).arg(self.path.join("server.yaml"));
        server
    }

    /// What `validate` says of a configuration: nothing if it is valid.
    fn validate(&self, configuration: &str) -> Option<String> {
        let output = self.command("validate", configuration).output().unwrap();
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(!said.contains(SECRET), "{said}");
        match output.status.code() {
            Some(0) => None,
            Some(1) => Some(said),
            code => panic!("{code:?}: {said}"),
        }
    }

    /// The error of a configuration that is not valid, which names `key`.
    fn refused(&self, configuration: &str, key: &str) -> String {
        let error = self.validate(configuration).expect("it is not valid");
        assert!(error.contains(key), "{error}");
        error
    }
}

/// The same configuration, with the door over HTTPS open on a port of its own.
fn with_https(configuration: &str) -> String {
    let first = "  address: 127.0.0.1:0\n";
    assert!(configuration.contains(first));
    let https = format!("{first}  https:\n    address: 127.0.0.1:0\n");
    configuration.replacen(first, &https, 1)
}

/// The port of that door, from what the server said when it started.
fn https_port(log: &str) -> u16 {
    let (_, port) = log.split_once("HTTPS on 127.0.0.1:").expect(log);
    port.lines().next().unwrap().trim().parse().unwrap()
}

/// Starts a server and reads what it says until it listens
/// ([`Folder::start`]).
fn listening(mut server: Command) -> (Running, BufReader<ChildStderr>, String, u16) {
    let mut server = Running(server.stderr(Stdio::piped()).spawn().unwrap());
    let mut said = BufReader::new(server.0.stderr.take().unwrap());
    let mut log = String::new();
    let port = loop {
        let mut line = String::new();
        assert_ne!(said.read_line(&mut line).unwrap(), 0, "it ended: {log}");
        log.push_str(&line);
        if let Some((_, address)) = line.split_once("listening on ") {
            break address.trim().parse::<SocketAddr>().unwrap().port();
        }
    };
    (server, said, log, port)
}

/// A server of a test. A test that fails before it stops its server does
/// not leave it running: it is killed here.
struct Running(Child);

impl Running {
    fn id(&self) -> u32 {
        self.0.id()
    }

    fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.0.wait()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // One that has ended already is not there to kill.
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.path).ok();
    }
}

/// What the client of the tests may ask for: every operation the server
/// performs.
const OPERATIONS: &str = "[DiscoverVersions, Query, Interop, Log, SetEndpointRole, Create, ReKey, \
    Register, Get, Import, Export, Login, Logout, Ping, SetDefaults, GetConstraints, \
    GetUsageAllocation, Deactivate, \
    GetAttributes, GetAttributeList, AddAttribute, ModifyAttribute, SetAttribute, \
    AdjustAttribute, DeleteAttribute, Check, Locate, Activate, Revoke, Destroy, Obliterate, \
    Encrypt, Decrypt, CreateKeyPair, Sign, SignatureVerify, MAC, MACVerify, Hash, \
    RNGRetrieve, RNGSeed, Encapsulate, Decapsulate, DeriveKey]";

/// The example of `docs/configuration.md`, as it is written there.
fn example() -> String {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/configuration.md");
    let page = std::fs::read_to_string(page).unwrap();
    let (_, rest) = page.split_once("```yaml\n").unwrap();
    rest.split_once("```").unwrap().0.to_owned()
}

#[test]
fn the_example_of_the_documentation_is_valid_and_complete() {
    let folder = Folder::new();
    std::fs::write(folder.path.join("catalogue-ca.pem"), folder.authority.pem()).unwrap();
    let example = example();
    assert_eq!(folder.validate(&example), None);
    assert_eq!(folder.validate(&folder.configuration()), None);
    // Every setting is in it: the tables of the page name no other.
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/configuration.md");
    let page = std::fs::read_to_string(page).unwrap();
    for row in page.lines().filter(|line| line.starts_with("| `")) {
        let setting = row.split('`').nth(1).unwrap();
        assert!(example.contains(&format!("{setting}:")), "{setting}");
    }
}

#[test]
fn a_key_that_is_not_a_setting_is_an_error_wherever_it_is() {
    let folder = Folder::new();
    let valid = folder.configuration();
    for (after, key, named) in [
        ("log_level: trace\n", "colour: blue\n", "colour"),
        (
            "  address: 127.0.0.1:0\n",
            "  adress: 0.0.0.0:1\n",
            "listen.adress",
        ),
        ("  - name: lab\n", "    admin: true\n", "clients[0].admin"),
        (
            "  port: 1\n",
            "  password: in the file\n",
            "catalogue.password",
        ),
    ] {
        let configuration = valid.replace(after, &format!("{after}{key}"));
        folder.refused(&configuration, &format!("{named}: is not a setting"));
    }
    let limits = format!("{valid}limits:\n  max_conections: 3\n");
    folder.refused(&limits, "limits.max_conections: is not a setting");
    // And what YAML allows that the file does not.
    folder.refused(&format!("{valid}log_level: info\n"), "written twice");
    folder.refused(&format!("{valid}---\nlog_level: info\n"), "second document");
    let anchored = valid.replace("user: kmipkit", "user: &name kmipkit");
    folder.refused(&anchored, "anchors, aliases and tags");
    folder.refused("", "empty");
    folder.refused("- a list\n", "must be a map");
    folder.refused("listen: [", "line");
}

#[test]
fn what_a_setting_cannot_be_is_an_error_that_names_it() {
    let folder = Folder::new();
    let valid = folder.configuration();
    for (limit, most) in [
        ("max_connections", None),
        ("max_connections_per_client", None),
        ("max_request_bytes", Some("4294967296")),
        ("max_batch_items", None),
        ("max_response_bytes", Some("4294967296")),
        ("max_depth", Some("129")),
        ("handshake_timeout_seconds", Some("86401")),
        ("idle_timeout_seconds", None),
        ("shutdown_timeout_seconds", None),
        ("ticket_longest_seconds", Some("86401")),
        ("tickets_per_user", Some("1001")),
    ] {
        assert_eq!(
            folder.validate(&format!("{valid}limits:\n  {limit}: 7\n")),
            None
        );
        for wrong in ["0", "-1", "1.5", "many", "\"7\"", "[7]"]
            .into_iter()
            .chain(most)
        {
            let configuration = format!("{valid}limits:\n  {limit}: {wrong}\n");
            folder.refused(
                &configuration,
                &format!("limits.{limit}: must be a whole number"),
            );
        }
    }
    let without = |line: &str| valid.replace(line, "");
    folder.refused(
        &without("  address: 127.0.0.1:0\n"),
        "listen.address: is missing",
    );
    folder.refused(
        &without("  database: kmipkit\n"),
        "catalogue.database: is missing",
    );
    folder.refused(&valid.replace("trace", "loud"), "log_level");
    // The door over HTTPS.
    let https = |lines: &str| {
        let first = "  address: 127.0.0.1:0\n";
        valid.replace(first, &format!("{first}  https:\n{lines}"))
    };
    for good in [
        "    address: 127.0.0.1:0\n",
        "    address: 0.0.0.0:8443\n    path: /a/b\n    accept_other_forms: true\n",
    ] {
        assert_eq!(folder.validate(&https(good)), None, "{good}");
    }
    for (wrong, why) in [
        ("    path: /kmip\n", "listen.https.address: is missing"),
        ("    address: 8443\n", "https.address"),
        ("    address: 127.0.0.1:0\n    path: kmip\n", "https.path"),
        ("    address: 127.0.0.1:0\n    path: /a b\n", "https.path"),
        (
            "    address: 127.0.0.1:0\n    accept_other_forms: 1\n",
            "accept_other_forms",
        ),
        (
            "    address: 127.0.0.1:0\n    key_file: a.key\n",
            "listen.https.key_file: is not",
        ),
    ] {
        folder.refused(&https(wrong), why);
    }
    // The balancers, by their addresses alone.
    let balancers = |list: &str| {
        let first = "  address: 127.0.0.1:0\n";
        valid.replace(first, &format!("{first}  proxy_protocol_from: {list}\n"))
    };
    for good in ["[]", "[10.0.0.5, 10.0.1.0/24, \"2001:db8::5\"]"] {
        assert_eq!(folder.validate(&balancers(good)), None, "{good}");
    }
    for wrong in ["10.0.0.5", "[balancer]", "[0.0.0.0/0]", "[10.0.1.5/24]"] {
        folder.refused(&balancers(wrong), "listen.proxy_protocol_from: ");
    }
    // The metrics: of this machine, or said twice.
    let metrics = |lines: &str| format!("{valid}metrics:\n{lines}");
    for good in [
        "  address: 127.0.0.1:9464\n",
        "  address: \"[::1]:9464\"\n  beyond_this_machine: false\n",
        "  address: 0.0.0.0:9464\n  beyond_this_machine: true\n",
    ] {
        assert_eq!(folder.validate(&metrics(good)), None, "{good}");
    }
    for (wrong, why) in [
        ("  beyond_this_machine: true\n", "address: is missing"),
        (
            "  address: localhost:9464\n",
            "address: must be an IP address",
        ),
        ("  address: 127.0.0.1\n", "address: must be an IP address"),
        ("  address: 0.0.0.0:9464\n", "address: other machines"),
        ("  address: 192.0.2.1:9464\n", "address: other machines"),
        (
            "  address: 127.0.0.1:1\n  path: /\n",
            "path: is not a setting",
        ),
    ] {
        folder.refused(&metrics(wrong), &format!("metrics.{why}"));
    }
    folder.refused(
        &valid.replace("server.key", "no-such.key"),
        "listen.key_file",
    );
    folder.refused(
        &valid.replace("clients-ca.pem", "none.pem"),
        "listen.client_ca_file",
    );

    // The clients.
    let client = |lines: &str| {
        let fingerprint = format!("    certificate_sha256: {}\n", folder.lab.fingerprint());
        valid.replace(&fingerprint, lines)
    };
    folder.refused(
        &client(""),
        "clients[0].name: give certificate_sha256, issuer",
    );
    folder.refused(
        &client("    certificate_sha256: ABCD\n"),
        "64 hexadecimal digits",
    );
    let fingerprint = folder.lab.fingerprint();
    let both = format!(
        "    certificate_sha256: {fingerprint}\n    issuer_and_subject_of: clients/app.pem\n"
    );
    folder.refused(
        &client(&both),
        "clients[0].name: give certificate_sha256, issuer",
    );
    assert_eq!(
        folder.validate(&client("    issuer_and_subject_of: clients/app.pem\n")),
        None
    );
    let missing = client("    issuer_and_subject_of: clients/none.pem\n");
    folder.refused(&missing, "clients[0].issuer_and_subject_of");
    // A certificate that no authority of the listener signed.
    let stranger = Authority::new("a stranger").issue("app");
    std::fs::write(
        folder.path.join("clients/stranger.pem"),
        stranger.certificate_pem(),
    )
    .unwrap();
    let unsigned = client("    issuer_and_subject_of: clients/stranger.pem\n");
    folder.refused(&unsigned, "no authority of the listener signed it");
    folder.refused(
        &valid.replace("Query,", "Querry,"),
        "clients[0].operations: not an operation",
    );
    // The special permissions: two states, and no other.
    let processes = |with: &str| {
        let key = format!("    process_with_keys: {with}\ncatalogue:");
        valid.replace("catalogue:", &key)
    };
    for good in [
        "[]",
        "[Deactivated]",
        "[Compromised]",
        "[Deactivated, Compromised]",
    ] {
        assert_eq!(folder.validate(&processes(good)), None, "{good}");
    }
    for wrong in ["[PreActive]", "[Active]", "[Destroyed]", "[true]", "[[]]"] {
        let why = "clients[0].process_with_keys: one of Deactivated and Compromised";
        folder.refused(&processes(wrong), why);
    }
    folder.refused(
        &processes("true"),
        "clients[0].process_with_keys: must be a list",
    );
    // And those over wrapped keys.
    let wraps = |with: &str| {
        let key = format!("    wrapped_keys: {with}\ncatalogue:");
        valid.replace("catalogue:", &key)
    };
    for good in ["[]", "[as_kept]", "[trust, as_kept]"] {
        assert_eq!(folder.validate(&wraps(good)), None, "{good}");
    }
    for wrong in ["[all]", "[true]", "[AsKept]"] {
        let why = "clients[0].wrapped_keys: one of as_kept and trust";
        folder.refused(&wraps(wrong), why);
    }
    let twice = valid.replace(
        "catalogue:",
        "  - name: lab\n    certificate_sha256: AB\ncatalogue:",
    );
    folder.refused(&twice, "clients[1]");
    let again = format!("  - name: other\n    certificate_sha256: {fingerprint}\ncatalogue:");
    folder.refused(&valid.replace("catalogue:", &again), "written twice");
    // The same certificates in another file, or by another path: the first
    // client would answer for the second.
    let renewed = folder.authority.issue("app");
    std::fs::write(
        folder.path.join("clients/renewed.pem"),
        renewed.certificate_pem(),
    )
    .unwrap();
    let two = |other: &str| {
        let more = format!(
            "  - name: app\n    issuer_and_subject_of: clients/app.pem\n  - name: {other}\ncatalogue:"
        );
        valid.replace("catalogue:", &more)
    };
    for like in ["./clients/app.pem", "clients/renewed.pem"] {
        let other = format!("other\n    issuer_and_subject_of: {like}");
        folder.refused(&two(&other), "clients[2].name: this client, or its");
    }
    // A client may have the name of a file.
    let other = format!(
        "clients/app.pem\n    certificate_sha256: {}",
        renewed.fingerprint()
    );
    assert_eq!(folder.validate(&two(&other)), None);
}

/// What `run` would refuse as it starts, or what would fail each request of
/// a client, is refused by `validate` too.
#[test]
fn what_would_not_start_or_not_serve_is_not_valid() {
    let folder = Folder::new();
    let valid = folder.configuration();
    let long = "x".repeat(1025);
    for name in ["\"\"", "\"a\\0b\"", long.as_str()] {
        let named = valid.replace("- name: lab", &format!("- name: {name}"));
        folder.refused(&named, "clients[0].name: ");
    }
    let longest = valid.replace("- name: lab", &format!("- name: {}", &long[1..]));
    assert_eq!(folder.validate(&longest), None);

    folder.write("garbage.pem", "not a certificate\n", 0o600);
    folder.lab.write(&folder.path, "another");
    for (good, wrong, why) in [
        ("127.0.0.1:0", "not-an-address", "listen.address: "),
        (
            "_file: server.pem",
            "_file: none.pem",
            "listen.certificate_file: ",
        ),
        (
            "_file: server.pem",
            "_file: garbage.pem",
            "listen.certificate_file: ",
        ),
        ("clients-ca.pem", "garbage.pem", "listen.client_ca_file: "),
        (
            "server.key",
            "garbage.pem",
            "listen.key_file: it cannot be read",
        ),
        (
            "server.key",
            "another.key",
            "listen.key_file: it is not the key",
        ),
        ("host: 127.0.0.1", "host: \"\"", "catalogue.host: is empty"),
        ("  port: 1\n", "  schema: Bad Schema;\n", "catalogue: "),
        ("  port: 1\n", "  ca_file: none.pem\n", "catalogue: "),
    ] {
        assert!(valid.contains(good), "{good}");
        folder.refused(&valid.replace(good, wrong), why);
    }
}

/// A warning and no more: a file with no secret may be of everybody.
#[test]
fn a_file_that_others_can_read_or_change_is_said() {
    let folder = Folder::new();
    let valid = folder.configuration();
    for command in ["validate", "run"] {
        for (mode, is_read, is_changed) in [
            (0o644, true, false),
            (0o604, true, false),
            (0o640, false, false),
            (0o600, false, false),
            (0o660, false, true),
            (0o602, false, true),
        ] {
            // With no PostgreSQL there, `run` ends after it.
            let mut server = folder.command(command, &valid);
            folder.write("server.yaml", &valid, mode);
            let output = server.output().unwrap();
            assert_eq!(output.status.success(), command == "validate");
            let said = String::from_utf8(output.stderr).unwrap();
            let line = "server.yaml: any user of this machine can read it";
            assert_eq!(said.matches(line).count(), usize::from(is_read), "{said}");
            let line = "server.yaml: others than its owner can change it";
            assert_eq!(
                said.matches(line).count(),
                usize::from(is_changed),
                "{said}"
            );
        }
    }
}

/// As the guide writes the commands: from the folder of the file.
#[test]
fn a_file_named_from_its_own_folder_is_read() {
    let folder = Folder::new();
    folder.write("server.yaml", &folder.configuration(), 0o644);
    for file in ["server.yaml", "./server.yaml"] {
        let mut server = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        server.current_dir(&folder.path).args(["validate", file]);
        let output = server.output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }
}

#[test]
fn a_file_with_a_secret_that_others_can_open_is_refused() {
    let folder = Folder::new();
    let valid = folder.configuration();
    for mode in [0o640, 0o604, 0o620, 0o644, 0o666] {
        folder.write("catalogue-password", SECRET, mode);
        let error = folder.refused(&valid, "catalogue.password_file: others than its owner");
        assert!(error.contains("chmod 600"));
    }
    folder.write("catalogue-password", SECRET, 0o400);
    assert_eq!(folder.validate(&valid), None);

    let key = std::fs::read_to_string(folder.path.join("server.key")).unwrap();
    for mode in [0o640, 0o604, 0o644] {
        folder.write("server.key", &key, mode);
        folder.refused(&valid, "listen.key_file: others than its owner");
    }
    folder.write("server.key", &key, 0o600);
    assert_eq!(folder.validate(&valid), None);
}

#[test]
fn a_secret_is_in_no_error() {
    // `validate` and `refused` look for the secret in everything said.
    let folder = Folder::new();
    let valid = folder.configuration();
    // A file of the password that is not one line.
    for text in [
        format!("{SECRET}\n{SECRET}\n"),
        String::new(),
        "\n".to_owned(),
    ] {
        folder.write("catalogue-password", &text, 0o600);
        folder.refused(&valid, "catalogue.password_file: it must hold one line");
    }
    folder.write("catalogue-password", SECRET, 0o600);
    // The password where it does not go: the error names the key and does
    // not quote what is in it.
    for (line, wrong) in [
        ("  port: 1\n", format!("  port: {SECRET}\n")),
        ("  port: 1\n", format!("  port: 1\n  schema: [{SECRET}]\n")),
        (
            "  user: kmipkit\n",
            format!("  user: {{password: {SECRET}}}\n"),
        ),
        ("log_level: trace\n", format!("log_level: {SECRET}\n")),
        (
            "  address: 127.0.0.1:0\n",
            format!("  address:\n    - {SECRET}\n"),
        ),
    ] {
        assert!(folder.validate(&valid.replace(line, &wrong)).is_some());
    }
}

/// A connection of the client `lab`.
fn connect(folder: &Folder, port: u16) -> Client {
    builder(folder, port).connect().unwrap()
}

fn builder(folder: &Folder, port: u16) -> ClientBuilder {
    let tls = TlsConfig::new()
        .ca_pem(folder.authority.pem())
        .identity_pem(folder.lab.certificate_pem(), folder.lab.key_pem());
    Client::builder("127.0.0.1").port(port).tls(tls)
}

fn tell_to_stop(server: &Running) {
    signal(server, "-TERM");
}

fn signal(server: &Running, signal: &str) {
    let kill = Command::new("kill")
        .arg(signal)
        .arg(server.id().to_string())
        .status();
    assert!(kill.unwrap().success());
}

/// Tells the server to stop, and reads the rest of what it says.
fn stop(mut server: Running, mut said: BufReader<ChildStderr>, log: &mut String) {
    tell_to_stop(&server);
    said.read_to_string(log).unwrap();
    assert!(server.wait().unwrap().success(), "{log}");
}

#[test]
fn the_server_says_it_is_not_for_production_serves_and_stops_when_told() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let (server, said, mut log, port) = folder.start(&folder.served(&catalogue));

    let mut client = connect(&folder, port);
    let answer = client
        .query([QueryFunction::QueryOperations])
        .send()
        .unwrap();
    // Its own nine, the fourteen of the plugin, the eighteen of the catalogue
    // and the three that have no key.
    assert_eq!(client.version(), Version::V3_0);
    assert_eq!(answer.operations.len(), 44);
    client
        .log("a line\nERROR and a second, forged")
        .send()
        .unwrap();
    // An operation that is not written for the client is denied.
    let refused = |result| match result {
        Err(Error::Server { reason, .. }) => reason.and_then(|reason| reason.known()),
        _ => panic!("it was not refused"),
    };
    let not_written = client.validate().send();
    assert_eq!(
        refused(not_written.map(drop)),
        Some(ResultReason::PermissionDenied)
    );

    // Told to stop with a connection open, it ends, and well.
    stop(server, said, &mut log);

    assert!(
        log.starts_with("KMIPKit-Server is NOT FOR PRODUCTION"),
        "{log}"
    );
    let second = log.lines().nth(1).unwrap();
    assert!(
        second.contains("does not cover: a stolen certificate"),
        "{log}"
    );
    // What it is, its licence and where its source is.
    let version = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"))
        .arg("--version")
        .output()
        .unwrap();
    let version = String::from_utf8(version.stdout).unwrap();
    assert!(version.contains("(AGPL-3.0-only). Its source: https://"));
    assert!(log.contains(&version), "{log}");
    assert!(log.contains("the plugin software is open"), "{log}");
    assert!(log.contains("stopped"), "{log}");
    // What the client asked to log is there, on one line of the server's.
    assert!(
        log.contains(r#"log of "lab": "a line\nERROR and a second, forged""#),
        "{log}"
    );
    assert!(!log.lines().any(|line| line.starts_with("ERROR")), "{log}");
    // With the log at its most, the secret is not in it.
    assert!(!log.contains(&*catalogue.config().password), "{log}");
}

#[test]
fn a_key_is_created_and_destroyed_and_the_catalogue_says_so_after_a_restart() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    let (server, said, mut log, port) = folder.start(&configuration);
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let create = |client: &mut Client| {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let created = key.cryptographic_usage_mask(usage).send().unwrap();
        created.unique_identifier
    };
    let mut client = connect(&folder, port);
    let (first, second) = (create(&mut client), create(&mut client));
    assert_ne!(first, second);
    client.destroy(first.clone()).send().unwrap();
    stop(server, said, &mut log);

    // Another run of the server, on the same catalogue and the same
    // master key: what the first left is there.
    let (server, said, mut again, port) = folder.start(&configuration);
    let mut client = connect(&folder, port);
    let gone = client.destroy(first).send();
    let reason = |error| match error {
        Error::Server { reason, .. } => reason.and_then(|reason| reason.known()),
        other => panic!("{other}"),
    };
    assert_eq!(
        gone.map(drop).map_err(reason),
        Err(Some(ResultReason::ObjectDestroyed))
    );
    client.destroy(second).send().unwrap();
    stop(server, said, &mut again);
    log.push_str(&again);

    let mut sql = catalogue.client();
    let mut count = |query: &str| -> i64 { sql.query_one(query, &[]).unwrap().get(0) };
    assert_eq!(count("SELECT count(*) FROM objects WHERE state = 5"), 2);
    assert_eq!(
        count("SELECT count(*) FROM objects WHERE key_ref IS NOT NULL"),
        0
    );
    assert_eq!(
        count("SELECT count(*) FROM journal WHERE phase <> 'done'"),
        0
    );
    // The audit trail of the two runs: two lines for each operation that
    // changed something, and one for each of the others.
    let lines = "SELECT string_agg(operation || ' ' || coalesce(outcome, '-'), ', ' ORDER BY seq) \
                 FROM audit WHERE client = 'lab'";
    let audit: String = sql.query_one(lines, &[]).unwrap().get(0);
    let create = "Create -, Create success";
    let destroy = "Destroy -, Destroy success";
    let found = "Discover Versions success";
    assert_eq!(
        audit,
        format!(
            "{found}, {create}, {create}, {destroy}, {found}, Destroy failed: ObjectDestroyed, \
             {destroy}"
        )
    );
    let mut count = |query: &str| -> i64 { sql.query_one(query, &[]).unwrap().get(0) };
    assert_eq!(
        count("SELECT count(*) FROM meta WHERE plugin = 'software'"),
        1
    );

    // Neither the password of the catalogue nor the master key is in what
    // the server said, with the log at its most.
    let master = std::fs::read_to_string(folder.path.join("master-1.key")).unwrap();
    assert!(!log.contains(master.trim()), "{log}");
    assert!(!log.contains(&*catalogue.config().password), "{log}");
    assert!(!log.lines().any(|line| line.starts_with("ERROR")), "{log}");
}

/// The library as the client, by the four ways and in the three versions: what
/// was made by one is used and destroyed by the next, and the trail says each.
#[test]
fn a_client_does_the_same_by_each_door_and_in_each_encoding() {
    use kmipkit::protocol::attributes::{CryptographicParameters, RevocationReason};
    use kmipkit::protocol::operations::{DecryptRequest, EncryptRequest};

    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = with_https(&folder.served(&catalogue));
    let (server, said, mut log, port) = folder.start(&configuration);
    let https = https_port(&log);
    let ways = [
        ("tls ttlv", None),
        ("https ttlv", Some(Encoding::Ttlv)),
        ("https json", Some(Encoding::Json)),
        ("https xml", Some(Encoding::Xml)),
    ];
    let secret = b"what is encrypted by one way is decrypted by the next";
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let gcm = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Gcm);
    for version in Version::ALL {
        let mut clients = ways.map(|(_, encoding)| {
            let client = match encoding {
                None => builder(&folder, port),
                Some(encoding) => builder(&folder, https).https().encoding(encoding),
            };
            client.version(version).connect().unwrap()
        });
        for at in 0..ways.len() {
            let name = format!("{version} {}", ways[at].0);
            let [one, next] = clients
                .get_disjoint_mut([at, (at + 1) % ways.len()])
                .unwrap();
            let key = one.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
            let key = key.cryptographic_usage_mask(usage).name(name.as_str());
            let id = key.send().unwrap().unique_identifier;
            let found = next.locate().name(name.as_str()).send().unwrap();
            assert_eq!(found.unique_identifiers, std::slice::from_ref(&id));
            next.activate(id.clone()).send().unwrap();
            let encrypt = EncryptRequest {
                unique_identifier: Some(id.clone()),
                cryptographic_parameters: Some(gcm.clone()),
                data: Some(secret.to_vec().into()),
                ..EncryptRequest::default()
            };
            let sealed = one.send(&encrypt).unwrap();
            let decrypt = DecryptRequest {
                unique_identifier: Some(id.clone()),
                cryptographic_parameters: Some(gcm.clone()),
                data: sealed.data.map(Into::into),
                iv_counter_nonce: sealed.iv_counter_nonce,
                authenticated_encryption_tag: sealed.authenticated_encryption_tag,
                ..DecryptRequest::default()
            };
            let opened = next.send(&decrypt).unwrap();
            assert_eq!(opened.data.unwrap().as_slice(), secret);
            let given = one.get(id.clone()).send().unwrap().object;
            assert_eq!(given, next.get(id.clone()).send().unwrap().object);
            let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
            next.revoke(id.clone(), reason).send().unwrap();
            one.destroy(id.clone()).send().unwrap();
            let gone = refused(next.get(id).send());
            assert_eq!(gone, Some(ResultReason::ObjectDestroyed), "{name}");
        }
    }
    stop(server, said, &mut log);
    let mut sql = catalogue.client();
    let lines = "SELECT count(*) FROM audit WHERE operation = 'Create' AND door = $1";
    for (way, _) in ways {
        let lines: i64 = sql.query_one(lines, &[&way]).unwrap().get(0);
        // Two in each version: the intention, and the result.
        assert_eq!(lines, 6, "{way}");
    }
}

/// The TLS of the file is the one spoken, and no other.
/// Two servers with one file, on one catalogue: what is made by one is there
/// for the other, and when one is killed the other goes on. The audit trail
/// of the two is one, and whole.
#[test]
fn two_nodes_are_one_server_and_one_is_enough() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    let (killed, _said, _log, first) = folder.start(&configuration);
    let (server, said, mut log, second) = folder.start(&configuration);
    let mut clients = [connect(&folder, first), connect(&folder, second)];
    let ids: Vec<_> = (0..6)
        .map(|number| {
            let made = clients[number % 2]
                .create_symmetric_key(CryptographicAlgorithm::Aes, 256)
                .cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT)
                .send();
            made.unwrap().unique_identifier
        })
        .collect();
    clients[1].destroy(ids[0].clone()).send().unwrap();
    clients[0].destroy(ids[1].clone()).send().unwrap();
    signal(&killed, "-KILL");
    drop(killed);
    clients[0].destroy(ids[2].clone()).send().unwrap_err();
    for id in &ids[2..] {
        clients[1].destroy(id.clone()).send().unwrap();
    }
    stop(server, said, &mut log);
    let mut sql = catalogue.client();
    let left = "SELECT count(*) FROM objects WHERE key_ref IS NOT NULL OR state <> 5";
    assert_eq!(sql.query_one(left, &[]).unwrap().get::<_, i64>(0), 0);
    let (ended, said) = audit_verify(&folder, &configuration, &[]);
    assert_eq!(ended, Some(0), "{said}");
}

/// Two organisations with the same names in one server, which has two nodes: from
/// the command that adds one to the command that removes it.
#[test]
fn two_organisations_are_apart_until_one_is_removed() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let app = folder.authority.issue("app");
    let alone = folder.served(&catalogue) + "status_socket: s\n";
    let with = |tenant: &str| {
        let client = format!(
            "  - name: app\n    tenant: {tenant}\n    certificate_sha256: {}\n    \
             operations: {OPERATIONS}\ncatalogue:\n",
            app.fingerprint()
        );
        alone.replace("catalogue:\n", &client)
    };
    let both = with("acme");
    let command = |arguments: &[&str]| {
        let mut program = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let program = program.current_dir(&folder.path).arg("tenant");
        let output = program.args(arguments).output().unwrap();
        let said = [output.stdout, output.stderr].concat();
        (output.status.code(), String::from_utf8(said).unwrap())
    };

    // No tenant is made by being named: neither by the file, nor by what checks it.
    folder.refused(&with("\"a b\""), "clients[1].tenant: the name of a tenant");
    folder.refused(&both, "the tenants of its clients: ");
    let said = does_not_start(&folder, &both);
    assert!(
        said.contains("has no tenant \"acme\", which is that of app"),
        "{said}"
    );
    folder.refused(&both, "the catalogue has no tenant \"acme\"");
    let (code, said) = command(&["add", "server.yaml", "acme"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.starts_with("acme: added. "), "{said}");
    for (name, why) in [
        ("acme", "already has"),
        ("default", "already has"),
        ("a b", "from 1 to"),
    ] {
        let (code, said) = command(&["add", "server.yaml", name]);
        assert!(code == Some(1) && said.contains(why), "{said}");
    }
    assert_eq!(folder.validate(&both), None);

    // The same name in the two, through two nodes.
    let (one, mut said_by_one, mut log_of_one, first) = folder.start(&both);
    let elsewhere = both.replace("status_socket: s\n", "");
    let (two, said_by_two, mut log_of_two, second) = folder.start(&elsewhere);
    let as_app = |port| {
        let tls = TlsConfig::new()
            .ca_pem(folder.authority.pem())
            .identity_pem(app.certificate_pem(), app.key_pem());
        Client::builder("127.0.0.1").port(port).tls(tls).connect()
    };
    let create = |client: &mut Client| {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = key.cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT);
        let made = key.name("the payroll key").send();
        made.map(|made| made.unique_identifier)
    };
    let mut lab = connect(&folder, first);
    let mut theirs = as_app(first).unwrap();
    let mut elsewhere = as_app(second).unwrap();
    let ids = [create(&mut lab).unwrap(), create(&mut theirs).unwrap()];
    let missing = Some(ResultReason::ObjectNotFound);
    assert_eq!(refused(lab.get(ids[1].clone()).send()), missing);
    assert_eq!(refused(elsewhere.get(ids[0].clone()).send()), missing);
    for (client, id) in [(&mut lab, &ids[0]), (&mut elsewhere, &ids[1])] {
        let found = client.locate().name("the payroll key").send().unwrap();
        assert_eq!(found.unique_identifiers, std::slice::from_ref(id));
    }
    let list = || {
        let (code, said) = command(&["list", "server.yaml"]);
        assert_eq!(code, Some(0), "{said}");
        said
    };
    folder.write("server.yaml", &with("globex"), 0o600);
    let said = list();
    assert!(said.starts_with("default: in use since "), "{said}");
    assert!(said.contains("\nacme: in use since "), "{said}");
    assert!(
        said.contains(": 1 objects, 1 with a key; 0 clients here\n"),
        "{said}"
    );
    assert!(said.contains("\nglobex: NOT IN THE CATALOGUE"), "{said}");
    // Nor is it read again.
    let line = read_again(&one, &mut said_by_one, &mut log_of_one);
    assert!(
        line.contains("NOT READ AGAIN") && line.contains("\"globex\""),
        "{line}"
    );
    theirs.get(ids[1].clone()).send().unwrap();

    // To remove one, its clients go first, and what becomes of the keys is said.
    let (code, said) = command(&["remove", "s", "acme"]);
    assert!(
        code == Some(1) && said.contains("has to be said: --keys"),
        "{said}"
    );
    let (code, said) = command(&["remove", "s", "acme", "--keys", "destroy"]);
    assert_eq!(code, Some(0), "{said}");
    let would = "done: nothing was changed. acme has 1 objects, 1 of them with a key, which would \
                 be DESTROYED. The file has clients of it, to be taken out first: app. --apply";
    assert!(said.starts_with(would), "{said}");
    let destroy = ["remove", "s", "acme", "--keys", "destroy", "--apply"];
    let (code, said) = command(&destroy);
    assert!(
        code == Some(4) && said.contains("has clients of it: app"),
        "{said}"
    );
    folder.write("server.yaml", &alone, 0o600);
    let line = read_again(&one, &mut said_by_one, &mut log_of_one);
    assert!(line.contains("1 connections closed"), "{line}");
    assert!(theirs.get(ids[1].clone()).send().is_err());
    let (code, said) = command(&["remove", "s", "acme", "--keys", "leave", "--apply"]);
    assert!(
        code == Some(4) && said.contains("in the catalogue"),
        "{said}"
    );
    for (tenant, why) in [
        ("default", "is not removed"),
        ("globex", "there is no tenant"),
    ] {
        let (code, said) = command(&["remove", "s", tenant, "--keys", "destroy", "--apply"]);
        assert!(code == Some(4) && said.contains(why), "{said}");
    }
    let (code, said) = command(&destroy);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(said, "done: acme is removed: 1 objects, 1 keys DESTROYED\n");

    // The other node still lets its client in, which finds nothing and adds
    // nothing. And it can start again with that file.
    assert_eq!(refused(elsewhere.get(ids[1].clone()).send()), missing);
    let denied = Some(ResultReason::PermissionDenied);
    assert_eq!(refused(create(&mut elsewhere)), denied);
    lab.get(ids[0].clone()).send().unwrap();
    stop(two, said_by_two, &mut log_of_two);
    let connected = "\"app\" of the tenant acme connected";
    assert!(log_of_two.contains(connected), "{log_of_two}");
    let file = both.replace("status_socket: s\n", "");
    let (two, said_by_two, mut log_of_two, _) = folder.start(&file);
    stop(two, said_by_two, &mut log_of_two);
    assert!(
        log_of_two.contains("ERROR the tenant \"acme\" WAS REMOVED"),
        "{log_of_two}"
    );
    let said = list();
    assert!(said.contains("\nacme: removed, "), "{said}");
    assert!(
        command(&["add", "server.yaml", "acme"])
            .1
            .contains("already has")
    );
    stop(one, said_by_one, &mut log_of_one);

    // The chain is one, with the lines of the two, and what was refused says whose
    // it was.
    let (ended, said) = audit_verify(&folder, &alone, &[]);
    assert_eq!(ended, Some(0), "{said}");
    let mut sql = catalogue.client();
    let mut lines = |tenant: &str, operation: &str| -> Vec<Option<String>> {
        let lines = "SELECT outcome FROM audit WHERE tenant = $1 AND operation = $2 ORDER BY seq";
        let lines = sql.query(lines, &[&tenant, &operation]).unwrap();
        lines.iter().map(|line| line.get(0)).collect()
    };
    assert_eq!(lines("acme", "Add Tenant"), [Some("success".to_owned())]);
    let refused = Some("failed: PermissionDenied".to_owned());
    assert_eq!(lines("acme", "Create").last(), Some(&refused));
    assert!(!lines("default", "Create").contains(&refused));
    let ended = lines("acme", "Remove Tenant").pop().flatten();
    assert!(ended.is_some_and(|ended| ended.starts_with("success: nothing of it is left")));
}

/// The balancer of `docs/nodes.md`, HAProxy, with the file that is written
/// there, in front of two nodes at the addresses it says. The job `balancer`
/// of `.github/workflows/ci.yml` makes the network with those addresses.
#[test]
#[ignore = "needs the image of HAProxy and the network of the job `balancer`"]
fn the_balancer_of_the_guide_is_right() {
    let image = std::env::var("KMIPKIT_SERVER_TEST_HAPROXY").unwrap();
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let node = |address: &str| {
        let own = format!("  address: {address}:5696\n  proxy_protocol_from: [10.0.0.10]\n");
        let configuration = folder.served(&catalogue);
        folder.start(&configuration.replace("  address: 127.0.0.1:0\n", &own))
    };
    let (one, said_by_one, mut log_of_one, _) = node("10.0.0.11");
    let (two, said_by_two, mut log_of_two, _) = node("10.0.0.12");

    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/nodes.md");
    let page = std::fs::read_to_string(page).unwrap();
    let (_, rest) = page.split_once("```haproxy\n").unwrap();
    folder.write("haproxy.cfg", rest.split_once("```").unwrap().0, 0o644);
    let file = folder.path.join("haproxy.cfg");
    let file = format!("{}:/usr/local/etc/haproxy/haproxy.cfg:ro", file.display());
    let mut balancer = Command::new("docker");
    balancer.args(["run", "--rm", "--network", "nodes", "--ip", "10.0.0.10"]);
    balancer.args([
        "--publish",
        "127.0.0.1:5696:5696",
        "--volume",
        &file,
        &image,
    ]);
    let balancer = balancer.stderr(Stdio::piped()).spawn().unwrap();
    let mut balancer = Running(balancer);
    let mut said = BufReader::new(balancer.0.stderr.take().unwrap()).lines();
    let mut says = |what: &str| {
        let mut before = Vec::new();
        for line in &mut said {
            before.push(line.unwrap());
            if before.last().unwrap().contains(what) {
                return;
            }
        }
        panic!("it ended before it said {what:?}: {before:?}");
    };

    let until = Instant::now() + Duration::from_secs(60);
    while let Err(error) = builder(&folder, 5696).connect() {
        assert!(Instant::now() < until, "{error}");
        std::thread::sleep(Duration::from_millis(200));
    }
    // Some of these are of each node.
    let mut clients: Vec<_> = (0..6).map(|_| connect(&folder, 5696)).collect();
    for client in &mut clients {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = key.usage(CryptographicUsageMask::ENCRYPT).send().unwrap();
        client.destroy(key.unique_identifier).send().unwrap();
    }
    drop(clients);
    // One that hangs still opens connections, and is left all the same.
    signal(&one, "-STOP");
    says("Server nodes/one is DOWN");
    for _ in 0..6 {
        let mut client = connect(&folder, 5696);
        let query = client.query([QueryFunction::QueryOperations]);
        query.send().unwrap();
    }
    signal(&one, "-CONT");
    says("Server nodes/one is UP");
    tell_to_stop(&balancer);
    balancer.wait().unwrap();
    stop(one, said_by_one, &mut log_of_one);
    stop(two, said_by_two, &mut log_of_two);
    for log in [&log_of_one, &log_of_two] {
        let connected = |line: &str| line.contains("\"lab\" connected");
        let of_clients: Vec<_> = log.lines().filter(|line| connected(line)).collect();
        assert!(!of_clients.is_empty(), "{log}");
        for line in of_clients {
            assert!(line.contains(" 10.0.0.1:") && line.contains(" through 10.0.0.10:"));
        }
        // Its looks at the nodes are not failures.
        assert!(!log.contains("a balancer, and"), "{log}");
    }
}

#[test]
fn the_tls_is_the_one_the_file_says() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let old_tls = |port: u16| {
        let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
        tls.set_verify(SslVerifyMode::NONE);
        let certificate = X509::from_pem(&folder.lab.certificate_pem()).unwrap();
        tls.set_certificate(&certificate).unwrap();
        let key = openssl::pkey::PKey::private_key_from_pem(&folder.lab.key_pem()).unwrap();
        tls.set_private_key(&key).unwrap();
        tls.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tls.build().connect("localhost", tcp).is_ok()
    };
    let suites = "TLS_CHACHA20_POLY1305_SHA256";
    let told = format!("listen:\n  minimum_tls_version: 1.3\n  tls13_cipher_suites: [{suites}]\n");
    let served = folder.served(&catalogue);
    for (configuration, speaks_old) in [
        (served.clone(), true),
        (served.replacen("listen:\n", &told, 1), false),
    ] {
        let (server, said, mut log, port) = folder.start(&configuration);
        assert_eq!(old_tls(port), speaks_old);
        let details = connect(&folder, port).tls_details().unwrap();
        assert_eq!(
            details.cipher_suite.as_deref() == Some(suites),
            !speaks_old,
            "{details:?}"
        );
        stop(server, said, &mut log);
    }
}

/// What `docs/configuration.md` says of the software plugin.
#[test]
fn the_software_plugin_fulfils_the_profiles_that_are_played() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let key = folder.path.join("a-master.key");
    kmipkit_plugin_software::create_master_key_file(&key).unwrap();
    let settings = serde_json::json!({
        "master_keys": [{"number": 1, "file": key}],
        "seal_with": 1,
    });
    let backend = SoftwarePlugin.open(&Config::new(settings.to_string()));
    let store = PgStore::open(catalogue.config(), "software").unwrap();
    let gate = Gate::new(backend.unwrap());
    let core = Core::new(Box::new(store), gate, Default::default());
    assert_eq!(
        core.profiles(),
        [
            ProfileName::BaselineServer,
            ProfileName::SymmetricKeyLifecycleServer,
            ProfileName::SymmetricKeyFoundryServer,
            ProfileName::AsymmetricKeyLifecycleServer,
            ProfileName::BasicCryptographicServer,
            ProfileName::RngCryptographicServer,
            ProfileName::AdvancedCryptographicServer,
        ]
    );
}

/// What the server asks of a client that listens.
#[derive(Debug)]
enum Heard {
    Listens,
    Put(Box<PutRequest>),
    Notify(NotifyRequest),
}

struct Ear(Sender<Heard>);

impl s2c::Handler for Ear {
    fn on_put(&mut self, put: PutRequest) -> Result<(), s2c::Refusal> {
        let _ = self.0.send(Heard::Put(Box::new(put)));
        Ok(())
    }

    fn on_notify(&mut self, notify: NotifyRequest) -> Result<(), s2c::Refusal> {
        let _ = self.0.send(Heard::Notify(notify));
        // The server goes on whatever the client says of it.
        Err(s2c::Refusal::new(ResultReason::GeneralFailure, "not now"))
    }

    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, s2c::Refusal> {
        let _ = self.0.send(Heard::Listens);
        Ok(s2c::default_query(&query, version))
    }
}

/// A client that listens, once it does.
fn listens(client: ClientBuilder, version: Version) -> Receiver<Heard> {
    let (tell, heard) = channel();
    let mut client = client.version(version).connect().unwrap();
    std::thread::spawn(move || client.serve(&mut Ear(tell)));
    assert!(matches!(next(&heard), Heard::Listens));
    heard
}

/// With time for the transactions of the other tests: to make or drop a
/// database is one, and delays who listens (`docs/nodes.md`).
fn next(heard: &Receiver<Heard>) -> Heard {
    heard.recv_timeout(Duration::from_secs(90)).unwrap()
}

/// What it is told of this object. What it was told before, of others, may be
/// of just before it listened.
fn notified(heard: &Receiver<Heard>, id: &Identifier) -> (Vec<Attribute>, Vec<AttributeReference>) {
    loop {
        match next(heard) {
            Heard::Notify(told) if told.unique_identifier == *id => {
                return (told.attributes.unwrap_or_default(), told.deleted_attributes);
            }
            Heard::Listens => unreachable!(),
            _ => {}
        }
    }
}

/// *Set Endpoint Role*, *Notify* and *Put*: a client hears of its objects,
/// and of what it could have asked, and of nothing else.
#[test]
fn a_client_that_listens_is_told_what_changes_in_its_objects() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let app = folder.authority.issue("app");
    let clients = format!(
        "clients:\n  - name: app\n    certificate_sha256: {}\n    operations: \
         [DiscoverVersions, SetEndpointRole, Create, Activate, ReKey, GetAttributes]\n",
        app.fingerprint()
    );
    let served = folder.served(&catalogue).replace("clients:\n", &clients);
    let configuration = format!("{served}audit:\n  send_to: audit.jsonl\n");
    let (server, said, mut log, port) = folder.start(&configuration);
    let of_app = || {
        let tls = TlsConfig::new()
            .ca_pem(folder.authority.pem())
            .identity_pem(app.certificate_pem(), app.key_pem());
        Client::builder("127.0.0.1").port(port).tls(tls)
    };
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let create = |client: &mut Client| {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = key.cryptographic_usage_mask(usage).send().unwrap();
        key.unique_identifier
    };
    for version in Version::ALL {
        let heard = listens(builder(&folder, port), version);
        let heard_by_app = listens(of_app(), version);
        let mut client = builder(&folder, port).version(version).connect().unwrap();

        // Of a new key there is nothing to tell: its client has the answer.
        let old = create(&mut client);
        client.activate(old.clone()).send().unwrap();
        let (told, gone) = notified(&heard, &old);
        assert_eq!(gone, []);
        assert!(told.contains(&Attribute::State(State::Active.into())));
        let tags: Vec<_> = told.iter().filter_map(|one| one.tag().known()).collect();
        assert!(tags.contains(&Tag::LastChangeDate), "{tags:?}");
        assert!(tags.contains(&Tag::ActivationDate), "{tags:?}");
        assert!(!tags.contains(&Tag::CryptographicLength), "{tags:?}");

        let comment = Attribute::Comment("a note".to_owned());
        client
            .add_attribute(old.clone(), comment.clone())
            .send()
            .unwrap();
        assert!(notified(&heard, &old).0.contains(&comment));
        client
            .delete_attribute(old.clone(), Tag::Comment)
            .send()
            .unwrap();
        let (told, gone) = notified(&heard, &old);
        assert_eq!(gone, [AttributeReference::from(Tag::Comment)]);
        assert_eq!(told.len(), 1, "{told:?}");

        // A key that replaces another is sent, with its material; and it is
        // no longer Fresh, as after a Get.
        let new = client.re_key(old.clone()).send().unwrap().unique_identifier;
        let (mut put, mut told) = (None, Vec::new());
        while put.is_none() || told.len() < 2 {
            match next(&heard) {
                Heard::Put(one) => put = Some(one),
                Heard::Notify(one) => told.push(one.unique_identifier),
                Heard::Listens => unreachable!(),
            }
        }
        let put = put.unwrap();
        assert_eq!(put.unique_identifier, new);
        assert_eq!(put.put_function, PutFunction::Replace);
        assert_eq!(put.replaced_unique_identifier, Some(old.clone()));
        assert_eq!(put.object, client.get(new.clone()).send().unwrap().object);
        assert!(told.contains(&old) && told.contains(&new), "{told:?}");

        // The other client heard nothing of those keys; it hears of its own,
        // and is sent no key, which it may not Get.
        let mut client = of_app().version(version).connect().unwrap();
        let its = create(&mut client);
        client.activate(its.clone()).send().unwrap();
        notified(&heard_by_app, &its);
        client.re_key(its.clone()).send().unwrap();
        notified(&heard_by_app, &its);
        assert!(heard_by_app.try_recv().is_err());
        assert!(heard.try_recv().is_err());
    }
    stop(server, said, &mut log);
    assert!(log.contains(r#""app" listens"#), "{log}");
    let sent = std::fs::read_to_string(folder.path.join("audit.jsonl")).unwrap();
    let of = |operation: &str| {
        let operation = format!(r#""operation":"{operation}""#);
        let lines = sent.lines().filter(move |line| line.contains(&operation));
        lines.collect::<Vec<_>>()
    };
    assert_eq!(of("Set Endpoint Role").len(), 6);
    // One for each that listened by then, and none of who may not Get.
    let puts = of("Put");
    assert!(puts.len() >= 3, "{sent}");
    assert!(puts.iter().all(|line| line.contains(r#""client":"lab""#)));
}

/// Two nodes, and a client that listens to one: what is changed through the
/// other is told the same, a key that replaces another too.
#[test]
fn a_client_that_listens_to_a_node_is_told_what_another_changes() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    let (one, said_by_one, mut log_of_one, port) = folder.start(&configuration);
    let (two, said_by_two, mut log_of_two, other) = folder.start(&configuration);
    for version in Version::ALL {
        let heard = listens(builder(&folder, port), version);
        let mut client = builder(&folder, other).version(version).connect().unwrap();
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = key.usage(CryptographicUsageMask::ENCRYPT).send().unwrap();
        let old = key.unique_identifier;
        client.activate(old.clone()).send().unwrap();
        let (told, _) = notified(&heard, &old);
        assert!(told.contains(&Attribute::State(State::Active.into())));
        let new = client.re_key(old.clone()).send().unwrap().unique_identifier;
        let put = loop {
            match next(&heard) {
                Heard::Put(put) => break put,
                Heard::Notify(told) => {
                    // Named as its version does.
                    let names = told.attributes.unwrap_or_default();
                    let link = match version {
                        Version::V3_0 => Tag::ReplacementObjectLink,
                        _ => Tag::Link,
                    };
                    assert!(names.iter().any(|one| one.tag() == link), "{names:?}");
                }
                Heard::Listens => unreachable!(),
            }
        };
        assert_eq!(put.unique_identifier, new);
        assert_eq!(put.replaced_unique_identifier, Some(old));
        assert_eq!(put.object, client.get(new).send().unwrap().object);
    }
    stop(one, said_by_one, &mut log_of_one);
    stop(two, said_by_two, &mut log_of_two);
}

/// What it is told before the *Notify* of this object.
fn told_before(heard: &Receiver<Heard>, id: &Identifier) -> Vec<Heard> {
    let mut before = Vec::new();
    loop {
        match next(heard) {
            Heard::Notify(told) if told.unique_identifier == *id => return before,
            other => before.push(other),
        }
    }
}

/// Its connection ends, and it was told nothing of this object.
fn ends_before(heard: &Receiver<Heard>, id: &Identifier) {
    loop {
        match heard.recv_timeout(Duration::from_secs(20)) {
            Err(RecvTimeoutError::Disconnected) => return,
            Ok(Heard::Notify(told)) => assert_ne!(told.unique_identifier, *id),
            other => panic!("{other:?}"),
        }
    }
}

/// Users made by KMIP that listen, with a password on the certificate of
/// their client and with a certificate of their own: each hears what its
/// groups let it of what its client sees, and nothing once it is another.
#[test]
fn a_user_made_by_kmip_that_listens_is_looked_at_before_each_message() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let app = folder.authority.issue("app");
    let clients = format!(
        "clients:\n  - name: app\n    certificate_sha256: {}\n    operations: \
         [Create, Activate]\n",
        app.fingerprint()
    );
    let served = folder.served(&catalogue);
    let served = served.replace("clients:\n", &clients).replace(
        "SignatureVerify,",
        "SignatureVerify, CreateUser, CreateGroup, CreateCredential,",
    );
    let user = |name: &str, password: &str| {
        let hash = hash_of(password);
        format!("      - name: {name}\n        password_hash: {hash}\n")
    };
    let secret = "the password of the file";
    let admin_user = format!("    users:\n{}", user("admin", secret));
    let keepers = "    kmip_users:\n      groups:\n        - name: keepers\n          \
                   operations: [SetEndpointRole, GetAttributes, Get]\n";
    let lookers = "        - name: lookers\n          \
                   operations: [SetEndpointRole, GetAttributes]\n";
    let file = |more: &str| served.replace("catalogue:\n", &format!("{more}catalogue:\n"));
    let both = file(&[&admin_user, keepers, lookers].concat());
    let (server, mut said, mut log, port) = folder.start(&both);

    let of = |identity: &Identity, user: Option<(&str, &str)>| {
        let tls = TlsConfig::new()
            .ca_pem(folder.authority.pem())
            .identity_pem(identity.certificate_pem(), identity.key_pem());
        let client = Client::builder("127.0.0.1").port(port).tls(tls);
        match user {
            None => client,
            Some((username, password)) => client.credential(Credential::UsernameAndPassword {
                username: username.to_owned(),
                password: Some(password.into()),
            }),
        }
    };
    let v3 = Version::V3_0;
    let admin_is = of(&folder.lab, Some(("admin", secret))).version(v3);
    let mut admin_client = admin_is.connect().unwrap();
    let mut group = |name: &str| {
        let attributes = vec![Attribute::Name(Name::new(name))];
        let made = admin_client.send(&CreateGroupRequest { attributes });
        made.unwrap().unique_identifier
    };
    let (in_keepers, in_lookers) = (group("keepers"), group("lookers"));
    let make = |by: &mut Client, name: &str, group: &Identifier, credential: ManagedObject| {
        let link = |id: &Identifier| match id {
            Identifier::Id(id) => Identifier::Reference(id.clone()),
            other => panic!("{other:?}"),
        };
        let credential_type = match credential {
            ManagedObject::Certificate(_) => CredentialType::Certificate,
            _ => CredentialType::Password,
        };
        let credential = by.send(&CreateCredentialRequest {
            credential_type: credential_type.into(),
            attributes: Vec::new(),
            credential,
        });
        let attributes = vec![
            Attribute::Name(Name::new(name)),
            Attribute::CredentialLink(link(&credential.unwrap().unique_identifier)),
            Attribute::GroupLink(link(group)),
        ];
        let made = by.send(&CreateUserRequest { attributes });
        made.unwrap().unique_identifier
    };
    let password = |password: &str| {
        ManagedObject::PasswordCredential(PasswordCredential {
            password: Some(password.to_owned().into()),
            password_salt: None,
            password_salt_algorithm: None,
            salted_password: None,
            iteration_count: None,
        })
    };
    let certificate = |identity: &Identity| {
        let der = X509::from_pem(&identity.certificate_pem()).unwrap();
        let der = der.to_der().unwrap();
        ManagedObject::Certificate(Certificate::new(CertificateType::X509, der))
    };
    // Whoever listens and sees it is told of it.
    let active = |by: &mut Client| {
        let key = by.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = key.usage(CryptographicUsageMask::ENCRYPT).send().unwrap();
        by.activate(key.unique_identifier.clone()).send().unwrap();
        key.unique_identifier
    };
    let admin = &mut admin_client;
    let robot = folder.authority.issue("robot");
    let ana_id = make(admin, "ana", &in_keepers, password("the first of ana"));
    let robot_id = make(admin, "robot", &in_lookers, certificate(&robot));
    let ana = |password: &str| listens(of(&folder.lab, Some(("ana", password))), v3);
    let ana_hears = ana("the first of ana");
    let robot_hears = listens(of(&robot, None), v3);

    // Nothing of another client, nor of the users that are made.
    active(&mut of(&app, None).version(v3).connect().unwrap());
    make(admin, "eve", &in_lookers, password("the password of eve"));
    let key = active(admin);
    for heard in [&ana_hears, &robot_hears] {
        let before = told_before(heard, &key);
        assert!(before.is_empty(), "{before:?}");
    }
    // The key itself goes to the one whose group may Get.
    let new = admin.re_key(key).send().unwrap().unique_identifier;
    let key = active(admin);
    let puts = |heard: &Receiver<Heard>| {
        let puts = told_before(heard, &key)
            .into_iter()
            .filter_map(|heard| match heard {
                Heard::Put(put) => Some(put.unique_identifier),
                _ => None,
            });
        puts.collect::<Vec<_>>()
    };
    assert_eq!(puts(&ana_hears), [new]);
    assert_eq!(puts(&robot_hears), []);

    // Its group is taken out of the file. The other goes on.
    folder.write(
        "server.yaml",
        &file(&[&admin_user, keepers].concat()),
        0o600,
    );
    read_again(&server, &mut said, &mut log);
    let key = active(admin);
    ends_before(&robot_hears, &key);
    told_before(&ana_hears, &key);
    folder.write("server.yaml", &both, 0o600);
    read_again(&server, &mut said, &mut log);

    // The same names, with another certificate and another password.
    let robot_hears = listens(of(&robot, None), v3);
    admin.destroy(robot_id).send().unwrap();
    admin.destroy(ana_id).send().unwrap();
    let another = folder.authority.issue("robot");
    let robot_id = make(admin, "robot", &in_lookers, certificate(&another));
    let ana_id = make(admin, "ana", &in_keepers, password("the second of ana"));
    let key = active(admin);
    ends_before(&robot_hears, &key);
    ends_before(&ana_hears, &key);

    // A user of the file with the name of one that was made takes its place.
    let ana_hears = ana("the second of ana");
    let in_the_file = [&admin_user, &user("ana", "that of the file")[..]].concat();
    folder.write(
        "server.yaml",
        &file(&[&in_the_file, keepers, lookers].concat()),
        0o600,
    );
    read_again(&server, &mut said, &mut log);
    let key = active(admin);
    ends_before(&ana_hears, &key);
    folder.write("server.yaml", &both, 0o600);
    read_again(&server, &mut said, &mut log);

    // Destroyed, and no more.
    let ana_hears = ana("the second of ana");
    let robot_hears = listens(of(&another, None), v3);
    admin.destroy(ana_id).send().unwrap();
    admin.destroy(robot_id).send().unwrap();
    let key = active(admin);
    ends_before(&ana_hears, &key);
    ends_before(&robot_hears, &key);
    stop(server, said, &mut log);
}

/// `audit verify`: what it ends with, and all it says.
fn audit_verify(folder: &Folder, configuration: &str, sent: &[&str]) -> (Option<i32>, String) {
    folder.write("server.yaml", configuration, 0o644);
    let mut verify = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
    verify.args(["audit", "verify"]);
    verify.arg(folder.path.join("server.yaml"));
    verify.args(sent.iter().map(|name| folder.path.join(name)));
    let output = verify.output().unwrap();
    let said = [output.stdout, output.stderr].concat();
    (output.status.code(), String::from_utf8(said).unwrap())
}

/// With a key and a file, as an auditor finds them: the server running, then
/// stopped, then with a line changed by whoever has the database.
#[test]
fn the_audit_trail_is_checked_by_its_command() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let key = "5e".repeat(32);
    folder.write("audit.key", &format!("{key}\n"), 0o600);
    let served = folder.served(&catalogue);
    let configuration = format!("{served}audit:\n  key_file: audit.key\n  send_to: audit.jsonl\n");
    let (server, said, mut log, port) = folder.start(&configuration);
    let mut client = connect(&folder, port);
    let key_made = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
    let id = key_made
        .cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT)
        .send()
        .unwrap()
        .unique_identifier;
    let (code, checked) = audit_verify(&folder, &configuration, &[]);
    assert_eq!(code, Some(0), "{checked}");
    assert!(checked.contains("the chain fits: "), "{checked}");
    client.destroy(id).send().unwrap();
    stop(server, said, &mut log);

    // The file is of the server's user alone, and has every line: what the
    // last request wrote too.
    let sent = folder.path.join("audit.jsonl");
    let mode = std::fs::metadata(&sent).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let (code, checked) = audit_verify(&folder, &configuration, &["audit.jsonl"]);
    assert_eq!(code, Some(0), "{checked}");
    // Discover Versions, and two of each.
    assert!(checked.contains("fits: lines 1 to 5,"), "{checked}");
    assert!(checked.contains("0 more lines wait"), "{checked}");
    assert!(!checked.contains("it has no key"), "{checked}");
    let sent = std::fs::read_to_string(&sent).unwrap();
    log.push_str(&(sent + &checked));
    assert!(!log.contains(&key), "{log}");

    let mut sql = catalogue.client();
    sql.batch_execute("UPDATE audit SET client = 'app' WHERE place = 3")
        .unwrap();
    let (code, checked) = audit_verify(&folder, &configuration, &["audit.jsonl"]);
    assert_eq!(code, Some(3), "{checked}");
    assert!(checked.contains("BROKEN: line 3 was changed"), "{checked}");

    // Another key, no file, no catalogue: nobody can say. And a mistake in
    // the settings is one.
    let unread = |configuration: &str, sent: &[&str]| {
        let (code, checked) = audit_verify(&folder, configuration, sent);
        assert_eq!(code, Some(4), "{checked}");
        assert!(checked.contains("not checked: "), "{checked}");
    };
    unread(&served, &[]);
    unread(&folder.configuration(), &[]);
    let (code, _) = audit_verify(&folder, "catalogue: 1\n", &[]);
    assert_eq!(code, Some(1));
    sql.batch_execute("UPDATE audit SET client = 'lab' WHERE place = 3")
        .unwrap();
    unread(&configuration, &["nothing.jsonl"]);
}

/// While the audit trail cannot be sent out the server goes on and says so,
/// or performs nothing if the file says it.
#[test]
fn an_audit_that_cannot_be_sent_is_said_or_stops_the_server_from_performing() {
    let create = |client: &mut Client| {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = key.cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT);
        key.send().err().and_then(|error| refused::<()>(Err(error)))
    };
    for limit in ["", "  refuse_after_seconds: 1\n"] {
        let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
        let configuration = folder.served(&catalogue);
        let configuration =
            format!("{configuration}status_socket: s\naudit:\n  send_to: away/audit\n{limit}");
        let (server, said, mut log, port) = folder.start(&configuration);
        let mut client = connect(&folder, port);
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let answer = create(&mut client);
        let mut status = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let status = status.arg("status").arg(folder.path.join("s"));
        let status = status.output().unwrap();
        let how = String::from_utf8(status.stdout).unwrap();
        let why = "the audit trail waits in the catalogue: it cannot be sent out";
        match limit {
            "" => {
                assert_eq!((answer, status.status.code()), (None, Some(0)));
                assert!(how.contains(&format!("\ndegraded: {why}")), "{how}");
            }
            _ => {
                assert_eq!(status.status.code(), Some(1));
                assert!(how.contains(&format!("\ncannot serve: {why}")), "{how}");
                assert_eq!(answer, Some(ResultReason::GeneralFailure));
                // What the server says of itself is still answered.
                let query = client.query([QueryFunction::QueryOperations]).send();
                assert!(query.is_ok());
                std::fs::create_dir(folder.path.join("away")).unwrap();
                let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while create(&mut client).is_some() {
                    assert!(
                        std::time::Instant::now() < until,
                        "it does not perform again"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
        stop(server, said, &mut log);
        let waits = "ERROR the audit trail waits in the catalogue: it cannot be sent out";
        assert_eq!(log.matches(waits).count(), 1, "{log}");
        assert_eq!(log.contains("sent out again"), !limit.is_empty(), "{log}");
    }
}

/// On the standard output there are the lines, and nothing else.
#[test]
fn the_audit_trail_goes_to_the_standard_output() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    let configuration = format!("{configuration}audit:\n  send_to: stdout\n");
    let mut command = folder.command("run", &configuration);
    let sent = std::fs::File::create(folder.path.join("stdout")).unwrap();
    command.stdout(sent);
    let (server, said, mut log, port) = listening(command);
    drop(connect(&folder, port));
    stop(server, said, &mut log);
    let (code, checked) = audit_verify(&folder, &configuration, &["stdout"]);
    assert_eq!(code, Some(0), "{checked}");
    assert!(checked.contains("fits: lines 1 to 1,"), "{checked}");
    assert!(checked.contains("it has no key"), "{checked}");
    assert!(!checked.contains("are not of the audit trail"), "{checked}");
}

#[test]
fn the_audit_is_a_setting_like_any_other() {
    let folder = Folder::new();
    let valid = folder.configuration();
    folder.write("good.key", &"0b".repeat(32), 0o600);
    folder.write("open.key", &"0b".repeat(32), 0o644);
    folder.write("short.key", "a password", 0o600);
    let with = |lines: &str| format!("{valid}audit:\n  {lines}\n");
    assert_eq!(folder.validate(&with("key_file: good.key")), None);
    let sent = "send_to: audit.jsonl\n  refuse_after_seconds: 60";
    assert_eq!(folder.validate(&with(sent)), None);
    for (lines, why) in [
        ("key_file: open.key", "key_file: others than its owner"),
        (
            "key_file: short.key",
            "key_file: it must hold 64 hexadecimal",
        ),
        ("key_file: none.key", "key_file: "),
        ("send_to: \"\"", "send_to: is empty"),
        (
            "refuse_after_seconds: 60",
            "refuse_after_seconds: needs send_to",
        ),
        (
            "send_to: a\n  refuse_after_seconds: 0",
            "refuse_after_seconds: must be a whole number",
        ),
        ("colour: blue", "colour: is not a setting"),
    ] {
        folder.refused(&with(lines), &format!("audit.{why}"));
    }
}

/// The hash of a password, made by the command of the server.
fn hash_of(password: &str) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
    command.arg("hash-password").stdin(Stdio::piped());
    let mut hashing = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut input = hashing.stdin.take().unwrap();
    writeln!(input, "{password}").unwrap();
    drop(input);
    let output = hashing.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let hash = String::from_utf8(output.stdout).unwrap();
    assert!(!hash.contains(password), "{hash}");
    hash.trim_end().to_owned()
}

/// Has the server read its file again, and reads what it says until the line
/// that says how it went, which always comes.
fn read_again(server: &Running, said: &mut BufReader<ChildStderr>, log: &mut String) -> String {
    signal(server, "-HUP");
    loop {
        let mut line = String::new();
        assert_ne!(said.read_line(&mut line).unwrap(), 0, "it ended: {log}");
        log.push_str(&line);
        if line.to_lowercase().contains("the configuration was ") {
            return line;
        }
    }
}

#[test]
fn a_password_too_short_or_not_given_has_no_hash() {
    for given in ["", "\n", "1234567\n"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        command.arg("hash-password").stdin(Stdio::piped());
        let piped = command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut hashing = piped.spawn().unwrap();
        let mut input = hashing.stdin.take().unwrap();
        input.write_all(given.as_bytes()).unwrap();
        drop(input);
        let output = hashing.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("1234567"));
    }
}

/// The user is in every line of the audit trail of its requests, those of the
/// journal too, in each version.
#[test]
fn a_user_is_in_the_audit_trail_and_its_password_nowhere() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let password = "the password of ana";
    let users = format!(
        "    users:\n      - name: ana\n        password_hash: {}\n",
        hash_of(password)
    );
    let configuration = folder.served(&catalogue);
    let configuration = configuration.replace("catalogue:\n", &format!("{users}catalogue:\n"));
    let (server, said, mut log, port) = folder.start(&configuration);
    let with = |user: &str, password: &str| Credential::UsernameAndPassword {
        username: user.to_owned(),
        password: Some(password.into()),
    };
    let mut tickets = Vec::new();
    for version in Version::ALL {
        let user = builder(&folder, port).version(version);
        let mut client = user.credential(with("ana", password)).connect().unwrap();
        let created = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = created
            .usage(CryptographicUsageMask::ENCRYPT)
            .send()
            .unwrap();
        let key = key.unique_identifier;
        client.activate(key.clone()).send().unwrap();
        client.get_attributes(key).send().unwrap();
        // And with a ticket in the place of both.
        let ticket = client.login().send().unwrap().ticket;
        let holder = builder(&folder, port).version(version);
        let holder = holder.credential(Credential::Ticket(ticket.clone()));
        let query = [QueryFunction::QueryOperations];
        holder.connect().unwrap().query(query).send().unwrap();
        client.logout(ticket.clone()).send().unwrap();
        tickets.push(ticket);
        // A typed password where the name goes.
        let wrong = builder(&folder, port).version(version);
        let mut wrong = wrong.credential(with(password, "wrong")).connect().unwrap();
        let refused_with = refused(
            wrong
                .create_symmetric_key(CryptographicAlgorithm::Aes, 256)
                .send(),
        );
        assert_eq!(
            refused_with,
            Some(ResultReason::AuthenticationNotSuccessful)
        );
        let mut without = builder(&folder, port).version(version).connect().unwrap();
        without
            .query([QueryFunction::QueryOperations])
            .send()
            .unwrap();
        let refused_with = refused(
            without
                .create_symmetric_key(CryptographicAlgorithm::Aes, 256)
                .send(),
        );
        assert_eq!(
            refused_with,
            Some(ResultReason::AuthenticationNotSuccessful)
        );
    }
    stop(server, said, &mut log);
    assert!(!log.contains(password), "{log}");
    assert!(!log.contains("pbkdf2"), "{log}");
    for ticket in &tickets {
        let value: String = ticket
            .ticket_value
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!log.to_lowercase().contains(&value), "{log}");
    }
    let wrong = r#"WARN  127.0.0.1: "lab": a wrong password of the user "(unknown)""#;
    assert!(log.contains(wrong), "{log}");

    let mut sql = catalogue.client();
    let mut lines = |filter: &str| -> Vec<String> {
        let sql_text = format!(
            "SELECT DISTINCT operation || ' ' || coalesce(outcome, '-') FROM audit \
             WHERE client = 'lab' AND {filter} ORDER BY 1"
        );
        let rows = sql.query(&sql_text, &[]).unwrap();
        rows.iter().map(|row| row.get(0)).collect()
    };
    assert_eq!(
        lines("user_name = 'ana'"),
        [
            "Activate success",
            "Create -",
            "Create success",
            "Get Attributes success",
            "Login success",
            "Logout success",
            "Query success"
        ]
    );
    assert_eq!(
        lines("user_name = '(unknown)'"),
        ["Create failed: AuthenticationNotSuccessful"]
    );
    assert_eq!(
        lines("user_name IS NULL"),
        [
            "Create failed: AuthenticationNotSuccessful",
            "Query success"
        ]
    );
}

/// What an operation set for every client is said when it is set, and by a
/// server that starts: who, and when. Turned off, it is said too.
#[test]
fn defaults_that_an_operation_set_are_said_in_the_log_at_the_start() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let off = folder.served(&catalogue);
    let on = format!("{off}objects:\n  set_defaults: true\n");
    let (server, said, mut log, port) = folder.start(&on);
    assert!(!log.contains("DEFAULTS"), "{log}");
    let defaults = ObjectDefaults {
        object_type: Some(ObjectType::SymmetricKey.into()),
        object_types: None,
        attributes: vec![Attribute::CryptographicLength(128)],
        object_groups: None,
    };
    let all = DefaultsInformation {
        object_defaults: vec![defaults],
    };
    let mut client = connect(&folder, port);
    client.set_defaults(Some(all)).send().unwrap();
    stop(server, said, &mut log);
    let set = "THE DEFAULTS OF THE KEYS OF EVERY CLIENT were set by \"lab\", user \"none\"";
    assert!(log.contains(set), "{log}");
    for (configuration, what) in [
        (
            &on,
            "THE KEYS OF EVERY CLIENT HAVE DEFAULTS that an operation set.",
        ),
        (&off, "they are not used: objects.set_defaults is false."),
    ] {
        let (server, said, mut log, _) = folder.start(configuration);
        stop(server, said, &mut log);
        assert!(log.contains(what), "{log}");
        assert!(log.contains("Set by \"lab\", user \"none\", on "), "{log}");
        assert!(log.contains(" GMT"), "{log}");
    }
}

/// A user made by KMIP, over TLS: with a password on the certificate of its
/// client, and with a certificate of its own, which nothing in the file
/// enrols. It outlives a restart, and ends when the file or the user of the
/// file says so.
#[test]
fn a_user_made_by_kmip_comes_in_until_it_is_destroyed_denied_or_turned_off() {
    // The same by both doors.
    for door in ["tls ttlv", "https json"] {
        a_user_made_by_kmip_comes_in_by(door);
    }
}

fn a_user_made_by_kmip_comes_in_by(door: &str) {
    let https = door.starts_with("https");
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let secrets = ["the password of the file", "the password of ana"];
    let users = format!(
        "    users:\n      - name: admin\n        password_hash: {}\n",
        hash_of(secrets[0])
    );
    let made = "    kmip_users:\n      groups:\n        - name: makers\n          \
                operations: [Create]\n";
    let served = folder.served(&catalogue).replace(
        "SignatureVerify,",
        "SignatureVerify, CreateUser, CreateGroup, CreateCredential,",
    );
    let served = if https { with_https(&served) } else { served };
    let port_of = |log: &str, port: u16| if https { https_port(log) } else { port };
    let off = served.replace("catalogue:\n", &format!("{users}catalogue:\n"));
    let on = served.replace("catalogue:\n", &format!("{users}{made}catalogue:\n"));
    let (server, said, mut log, port) = folder.start(&on);
    let port = port_of(&log, port);

    let connect = |identity: &Identity, port: u16, user: Option<(&str, &str)>| {
        let tls = TlsConfig::new()
            .ca_pem(folder.authority.pem())
            .identity_pem(identity.certificate_pem(), identity.key_pem());
        let client = Client::builder("127.0.0.1").port(port).tls(tls);
        let client = client.version(Version::V3_0);
        let client = match https {
            true => client.https().encoding(Encoding::Json),
            false => client,
        };
        match user {
            None => client.connect(),
            Some((username, password)) => {
                let password = Some(password.into());
                let username = username.to_owned();
                let user = Credential::UsernameAndPassword { username, password };
                client.credential(user).connect()
            }
        }
    };
    let create = |client: &mut Client| {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        key.usage(CryptographicUsageMask::ENCRYPT).send().map(drop)
    };
    let name = |name: &str| Attribute::Name(Name::new(name));
    let link = |id: &Identifier| match id {
        Identifier::Id(id) => Identifier::Reference(id.clone()),
        other => panic!("{other:?}"),
    };
    let robot = folder.authority.issue("robot");
    let der = X509::from_pem(&robot.certificate_pem()).unwrap();
    let mut admin = connect(&folder.lab, port, Some(("admin", secrets[0]))).unwrap();
    // Nobody yet: its connection ends before anything of it is read.
    let stranger = connect(&robot, port, None).and_then(|mut client| create(&mut client));
    assert!(stranger.is_err());

    let group = CreateGroupRequest {
        attributes: vec![name("makers")],
    };
    let group = admin.send(&group).unwrap().unique_identifier;
    let password = ManagedObject::PasswordCredential(PasswordCredential {
        password: Some(secrets[1].to_owned().into()),
        password_salt: None,
        password_salt_algorithm: None,
        salted_password: None,
        iteration_count: None,
    });
    let certificate = Certificate::new(CertificateType::X509, der.to_der().unwrap());
    let certificate = ManagedObject::Certificate(certificate);
    let mut ids = Vec::new();
    for (user, credential_type, credential) in [
        ("ana", CredentialType::Password, password),
        ("robot", CredentialType::Certificate, certificate),
    ] {
        let credential = CreateCredentialRequest {
            credential_type: credential_type.into(),
            attributes: Vec::new(),
            credential,
        };
        let credential = admin.send(&credential).unwrap().unique_identifier;
        let attributes = vec![
            name(user),
            Attribute::CredentialLink(link(&credential)),
            Attribute::GroupLink(link(&group)),
        ];
        let user = admin.send(&CreateUserRequest { attributes }).unwrap();
        ids.push(user.unique_identifier);
    }
    let ana = Some(("ana", secrets[1]));
    create(&mut connect(&folder.lab, port, ana).unwrap()).unwrap();
    create(&mut connect(&robot, port, None).unwrap()).unwrap();
    drop(admin);
    stop(server, said, &mut log);

    // The same after a restart. What it was not given it may not.
    let (server, mut said, mut more, port) = folder.start(&on);
    let port = port_of(&more, port);
    let mut client = connect(&robot, port, None).unwrap();
    create(&mut client).unwrap();
    let denied = refused(client.query([QueryFunction::QueryOperations]).send());
    assert_eq!(denied, Some(ResultReason::PermissionDenied));
    // Turned off, its connection is closed and no password is of a user.
    folder.write("server.yaml", &off, 0o600);
    let line = read_again(&server, &mut said, &mut more);
    assert!(line.contains("2 changes"), "{line}");
    assert!(line.contains("1 connections closed"), "{line}");
    assert!(create(&mut client).is_err());
    let gone = connect(&robot, port, None).and_then(|mut client| create(&mut client));
    assert!(gone.is_err());
    let nobody = Some(ResultReason::AuthenticationNotSuccessful);
    let mut client = connect(&folder.lab, port, ana).unwrap();
    assert_eq!(refused(create(&mut client)), nobody);
    let mut admin = connect(&folder.lab, port, Some(("admin", secrets[0]))).unwrap();
    let group = CreateGroupRequest {
        attributes: vec![name("another")],
    };
    let not_there = Some(ResultReason::OperationNotSupported);
    assert_eq!(refused(admin.send(&group)), not_there);

    // On again, with the certificate denied; and then without that.
    let fingerprint = format!("certificate_sha256: \"{}\"", robot.fingerprint());
    let denied = format!("{on}denied_certificates:\n  - {fingerprint}\n");
    folder.write("server.yaml", &denied, 0o600);
    read_again(&server, &mut said, &mut more);
    let gone = connect(&robot, port, None).and_then(|mut client| create(&mut client));
    assert!(gone.is_err());
    folder.write("server.yaml", &on, 0o600);
    read_again(&server, &mut said, &mut more);
    let mut client = connect(&robot, port, None).unwrap();
    create(&mut client).unwrap();
    // Destroyed, it is nobody at once, on the connection it has too.
    admin.destroy(ids[1].clone()).send().unwrap();
    assert_eq!(refused(create(&mut client)), nobody);
    drop((client, admin));
    stop(server, said, &mut more);
    log += &more;

    // No password, nor the hash of one, in the log or in the audit trail.
    let mut sql = catalogue.client();
    let lines = "SELECT coalesce(string_agg(a::text, ' '), '') FROM audit a";
    let trail: String = sql.query_one(lines, &[]).unwrap().get(0);
    for secret in [secrets[0], secrets[1], "pbkdf2"] {
        assert!(!log.contains(secret) && !trail.contains(secret), "{secret}");
    }
    assert!(trail.contains("ana") && trail.contains("robot"), "{trail}");
    let doors = "SELECT string_agg(DISTINCT door, ', ') FROM audit WHERE client IS NOT NULL";
    let doors: String = sql.query_one(doors, &[]).unwrap().get(0);
    assert_eq!(doors, door);
}

/// `SIGHUP`: the clients of the file, with the change in the audit trail; and
/// a file that is not valid, which changes nothing and is said.
#[test]
fn the_file_is_read_again_when_told_and_a_wrong_one_changes_nothing() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let app = folder.authority.issue("app");
    let served = folder
        .served(&catalogue)
        .replace("log_level: trace", "log_level: info");
    let first = served.replace(
        "catalogue:\n",
        "  - name: app\n    issuer_and_subject_of: clients/app.pem\n    operations: [Query]\n\
         status_socket: status.sock\ncatalogue:\n",
    );
    let (server, mut said, mut log, port) = folder.start(&first);
    let connect_as = |identity: &Identity| {
        let tls = TlsConfig::new()
            .ca_pem(folder.authority.pem())
            .identity_pem(identity.certificate_pem(), identity.key_pem());
        let client = Client::builder("127.0.0.1").port(port).tls(tls);
        client.version(Version::V2_1).connect()
    };
    let asks = |client: &mut Client| client.query([QueryFunction::QueryOperations]).send();
    let status = || {
        let program = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let socket = folder.path.join("status.sock");
        let output = { program }.arg("status").arg(socket).output().unwrap();
        let said = String::from_utf8(output.stdout).unwrap();
        // The last line says how long ago something was.
        let same = said.find("comparison: ").unwrap_or(0);
        (output.status.code(), said[..same].to_owned())
    };
    let well = "alive\ncan serve\nnothing is degraded\nbackend: ok\n".to_owned();
    assert_eq!(status(), (Some(0), well.clone()));
    let mode = std::fs::metadata(folder.path.join("status.sock")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    let mut lab = connect_as(&folder.lab).unwrap();
    let mut stolen = connect_as(&app).unwrap();
    assert!(asks(&mut lab).is_ok() && asks(&mut stolen).is_ok());

    // A file that is not valid, though it denies the certificate too.
    let serial = X509::from_pem(&app.certificate_pem()).unwrap();
    let serial = serial
        .serial_number()
        .to_bn()
        .unwrap()
        .to_hex_str()
        .unwrap();
    let denied = first.replace(
        "status_socket",
        &format!(
            "denied_certificates:\n  - issuer_and_serial_number:\n      \
             issuer_file: clients-ca.pem\n      serial_number: \"{serial}\"\nstatus_socket"
        ),
    );
    let wrong = denied.replace("operations: [Query]", "operations: [Everything]");
    folder.write("server.yaml", &wrong, 0o600);
    let line = read_again(&server, &mut said, &mut log);
    let error = "ERROR THE CONFIGURATION WAS NOT READ AGAIN";
    assert!(line.starts_with(error), "{line}");
    assert!(line.contains("clients[1].operations: "), "{line}");
    assert!(asks(&mut lab).is_ok() && asks(&mut stolen).is_ok());
    let (code, text) = status();
    assert_eq!(code, Some(0));
    assert!(
        text.contains("\ndegraded: the configuration was not read again: "),
        "{text}"
    );
    assert!(text.contains("clients[1].operations: "), "{text}");

    // The same, right, with no audit trail to write it in: it is not taken.
    folder.write("server.yaml", &denied, 0o600);
    let mut sql = catalogue.client();
    sql.batch_execute("ALTER TABLE audit RENAME TO away")
        .unwrap();
    let line = read_again(&server, &mut said, &mut log);
    assert!(
        line.contains("cannot be written in the audit trail"),
        "{line}"
    );
    assert!(status().1.contains("cannot be written in the audit trail"));
    sql.batch_execute("ALTER TABLE away RENAME TO audit")
        .unwrap();
    assert!(asks(&mut stolen).is_ok());

    let line = read_again(&server, &mut said, &mut log);
    let done = "1 changes of clients, users and denied certificates, 1 connections closed";
    assert!(line.contains(done), "{line}");
    // The task of the audit trail had no table either: it looks each second.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while status() != (Some(0), well.clone()) {
        assert!(std::time::Instant::now() < until, "{}", status().1);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(asks(&mut stolen).is_err());
    assert!(
        connect_as(&app)
            .and_then(|mut client| asks(&mut client))
            .is_err()
    );
    assert!(asks(&mut lab).is_ok());
    let mut renewed = connect_as(&folder.authority.issue("app")).unwrap();
    assert!(asks(&mut renewed).is_ok());

    stop(server, said, &mut log);
    assert!(!folder.path.join("status.sock").exists());
    assert_eq!(status().0, Some(1));
    let lines = "SELECT client, outcome FROM audit WHERE operation = 'Configuration'";
    let lines = sql.query(lines, &[]).unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].get::<_, Option<String>>(0), None);
    let outcome: String = lines[0].get(1);
    let serial = serial.to_lowercase();
    let is = format!("in: denied: serial number {serial} of the authority");
    assert!(outcome.starts_with(&is), "{outcome}");
}

/// A key the backend loses and has again, as the operator sees it.
#[test]
fn the_catalogue_is_compared_with_the_backend_when_asked_and_now_and_then() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue)
        + "status_socket: s\ncompare:\n  interval_seconds: 1\n  confirm_after_seconds: 1\n";
    let (server, said, mut log, port) = folder.start(&configuration);
    let run = |command: &str| {
        let mut program = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let output = program.arg(command).arg(folder.path.join("s"));
        let output = output.output().unwrap();
        let said = String::from_utf8(output.stdout).unwrap();
        (output.status.code(), said)
    };
    let until = |wanted: &dyn Fn() -> bool| {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !wanted() {
            assert!(std::time::Instant::now() < end, "{}", run("status").1);
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    let mut client = connect(&folder, port);
    let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
    let key = key.cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT);
    let key = key.send().unwrap();
    let id = key.unique_identifier.to_string();
    let (code, text) = run("compare");
    assert_eq!(code, Some(0), "{text}");
    assert!(text.starts_with("they agree: 1 objects with a key, and a backend that does not list"));

    // What the plugin of software keeps is the reference.
    let mut sql = catalogue.client();
    sql.batch_execute("UPDATE objects SET key_ref = '\\x00'::bytea || key_ref")
        .unwrap();
    let (code, text) = run("compare");
    assert_eq!(code, Some(3), "{text}");
    assert!(text.starts_with(&format!("gone: {id}: ")), "{text}");
    assert!(text.contains("\nthey differ: 1 objects"), "{text}");
    until(&|| run("compare").1.contains("Key Value Present says so"));
    let (code, text) = run("status");
    assert_eq!(code, Some(0), "it serves");
    assert!(
        text.contains("\ndegraded: the backend does not have 1 keys"),
        "{text}"
    );
    assert!(text.contains("\nbackend: ok\ncomparison: "), "{text}");

    sql.batch_execute("UPDATE objects SET key_ref = substr(key_ref, 2)")
        .unwrap();
    until(&|| run("compare").0 == Some(0));
    until(&|| run("status").1.contains("\nnothing is degraded\n"));
    stop(server, said, &mut log);
    assert!(
        log.contains("ERROR THE BACKEND NO LONGER HAS the keys of 1 objects"),
        "{log}"
    );
    assert!(
        log.contains(&format!("WARN  the backend has the key of {id} again")),
        "{log}"
    );
    assert_eq!(run("compare").0, Some(4), "nobody to ask");
}

/// What the metrics say at this port.
fn metrics_at(port: u16) -> String {
    let mut asks = TcpStream::connect(("127.0.0.1", port)).unwrap();
    asks.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    let mut said = String::new();
    asks.read_to_string(&mut said).unwrap();
    let (head, text) = said.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    text.to_owned()
}

/// The name and the type of each metric of the text.
fn metric_types(text: &str) -> BTreeSet<(String, String)> {
    let types = text.lines().filter_map(|line| line.strip_prefix("# TYPE "));
    let types = types.map(|line| line.split_once(' ').unwrap());
    let owned = |(name, of): (&str, &str)| (name.to_owned(), of.to_owned());
    types.map(owned).collect()
}

/// The same, of those in the tables of `docs/metrics.md`.
fn documented_metrics() -> BTreeSet<(String, String)> {
    let page = metrics_page();
    let rows = page
        .lines()
        .filter_map(|line| line.strip_prefix("| `kmipkit_"));
    let of_a_row = |row: &str| {
        let mut cells = row.split('|');
        let name = cells.next().unwrap().trim().trim_end_matches('`');
        let of = cells.next().unwrap().trim();
        (format!("kmipkit_{name}"), of.to_owned())
    };
    rows.map(of_a_row).collect()
}

fn metrics_page() -> String {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/metrics.md");
    std::fs::read_to_string(page).unwrap()
}

#[test]
fn the_metrics_say_what_was_done_and_name_nobody() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let stolen = folder.authority.issue("a-stolen-certificate");
    let stranger = folder.authority.issue("a-stranger");
    let configuration = folder
        .served(&catalogue)
        .replace("- name: lab", "- name: a-client-of-the-file")
        + "metrics:\n  address: 127.0.0.1:0\nstatus_socket: s\nlimits:\n  max_connections: 4\n"
        + &format!(
            "denied_certificates:\n  - certificate_sha256: {}\n",
            stolen.fingerprint()
        );
    let (server, said, mut log, port) = folder.start(&configuration);
    let (_, at) = log
        .split_once("the metrics are at http://127.0.0.1:")
        .unwrap();
    let at: u16 = at.split_once("/metrics\n").unwrap().0.parse().unwrap();
    // The place of a connection that ended is given back a moment later.
    let says = |line: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        while !metrics_at(at).lines().any(|said| said == line) {
            assert!(Instant::now() < end, "{line}: {}", metrics_at(at));
            std::thread::sleep(Duration::from_millis(50));
        }
    };

    let mut client = connect(&folder, port);
    let key = client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256)
        .cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT)
        .name("a-name-of-a-key")
        .send()
        .unwrap();
    let id = key.unique_identifier.to_string();
    client.get(id.as_str()).send().unwrap();
    client.get("an-identifier-made-up").send().unwrap_err();
    client.log("a-text-of-the-client").send().unwrap();
    says(r#"kmipkit_requests_total{operation="Create",result="success"} 1"#);
    says(r#"kmipkit_requests_total{operation="Get",result="success"} 1"#);
    says(r#"kmipkit_request_duration_seconds_count{operation="Get"} 2"#);
    says(r#"kmipkit_request_duration_seconds_bucket{operation="Get",le="+Inf"} 2"#);
    says(r#"kmipkit_plugin_calls_total{function="create_key",result="success"} 1"#);
    says("kmipkit_plugin_calls_running 0");
    says("kmipkit_can_serve 1");
    says("kmipkit_connections_open 1");
    says("kmipkit_connections_accepted_total 1");

    // Those that are not let in, and why.
    for who in [&stolen, &stranger] {
        let tls = TlsConfig::new()
            .ca_pem(folder.authority.pem())
            .identity_pem(who.certificate_pem(), who.key_pem());
        let builder = Client::builder("127.0.0.1").port(port).tls(tls);
        let answer = builder.connect().map(|mut client| {
            let query = client.query([QueryFunction::QueryOperations]).send();
            query.map(drop)
        });
        assert!(!matches!(answer, Ok(Ok(()))));
        says("kmipkit_connections_open 1");
    }
    let raw = || TcpStream::connect(("127.0.0.1", port)).unwrap();
    raw().write_all(b"this is not TLS\r\n\r\n").unwrap();
    says(r#"kmipkit_connections_refused_total{reason="tls"} 1"#);
    drop(raw());
    says(r#"kmipkit_connections_refused_total{reason="silent"} 1"#);
    says("kmipkit_connections_open 1");
    // The listener of KMIP at its limit: the metrics answer all the same.
    let _second = connect(&folder, port);
    let _held = [raw(), raw()];
    says("kmipkit_connections_open 4");
    drop(raw());
    for reason in ["denied", "not_enrolled", "limit"] {
        says(&format!(
            "kmipkit_connections_refused_total{{reason=\"{reason}\"}} 1"
        ));
    }

    // The same by the socket, and each line is as the format has it.
    let program = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"))
        .arg("metrics")
        .arg(folder.path.join("s"))
        .output()
        .unwrap();
    assert!(program.status.success(), "{program:?}");
    let by_the_socket = String::from_utf8(program.stdout).unwrap();
    let text = metrics_at(at);
    assert_eq!(metric_types(&text), metric_types(&by_the_socket));
    let mut series = BTreeSet::new();
    // A label is of a list that is closed, and the names of its values with it.
    let known: BTreeSet<&str> = Operation::ENTRIES
        .iter()
        .map(|entry| entry.wire_name)
        .chain(ResultReason::ENTRIES.iter().map(|entry| entry.wire_name))
        .collect();
    let mut metric = "";
    for line in text.lines() {
        if let Some(line) = line.strip_prefix("# TYPE ") {
            metric = line.split(' ').next().unwrap();
        }
        if line.starts_with('#') {
            continue;
        }
        let (name, value) = line.rsplit_once(' ').unwrap();
        value.parse::<f64>().unwrap();
        assert!(name.starts_with(metric), "{line}");
        assert!(series.insert(name), "{line} is there twice");
        let Some((_, labels)) = name.split_once('{') else {
            continue;
        };
        for label in labels.trim_end_matches('}').split(',') {
            let (label, value) = label.split_once('=').unwrap();
            let value = value.trim_matches('"');
            let ours =
                !value.is_empty() && value.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
            match label {
                "operation" => assert!(value == "other" || known.contains(value), "{line}"),
                "result" if metric == "kmipkit_requests_total" => {
                    assert!(ours || known.contains(value), "{line}");
                }
                "result" => assert!(ours || value == "KeyNotFound", "{line}"),
                "function" | "reason" | "state" | "kind" => assert!(ours, "{line}"),
                "le" => assert!(value == "+Inf" || value.parse::<f64>().is_ok(), "{line}"),
                "version" | "plugin" | "plugin_version" => {
                    assert_eq!(metric, "kmipkit_build_info");
                }
                _ => panic!("another label: {line}"),
            }
        }
    }
    for secret in [
        &*id,
        "a-client-of-the-file",
        "a-name-of-a-key",
        "an-identifier-made-up",
        "a-text-of-the-client",
        "a-stolen-certificate",
        "a-stranger",
        "127.0.0.1",
        &*catalogue.config().password,
        &*catalogue.config().host,
    ] {
        assert!(
            !text.contains(secret) && !by_the_socket.contains(secret),
            "{secret}: {text}"
        );
    }

    // And the page has every metric, and no other. Those of the console are
    // there while it is open, and it is not here.
    let documented = documented_metrics();
    let mut here = documented.clone();
    here.retain(|(name, _)| !name.starts_with("kmipkit_console_"));
    assert_eq!(here, metric_types(&text));
    // The rules too.
    for part in metrics_page().split("kmipkit_").skip(1) {
        let end = part.find(|c: char| !c.is_ascii_lowercase() && c != '_');
        let name = format!("kmipkit_{}", &part[..end.unwrap()]);
        let of_a_histogram = ["_bucket", "_sum", "_count"];
        let family = of_a_histogram.iter().find_map(|end| name.strip_suffix(end));
        let is_one = |name: &str| documented.iter().any(|(row, _)| row == name);
        assert!(is_one(&name) || family.is_some_and(is_one), "{name}");
    }
    stop(server, said, &mut log);
}

/// The whole of docs/backup.md: a copy, what is done after it, the loss, the
/// restore in another database, the comparison and the yes.
#[test]
fn a_catalogue_is_copied_lost_restored_compared_and_accepted() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let more = "status_socket: s\naudit:\n  send_to: audit.jsonl\n";
    let configuration = folder.served(&catalogue) + more;
    let ask = |words: &[&str], path: &str| {
        let mut program = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let output = program.args(words).arg(folder.path.join(path));
        let output = output.output().unwrap();
        let said = [output.stdout, output.stderr].concat();
        (output.status.code(), String::from_utf8(said).unwrap())
    };
    let create = |client: &mut Client| {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let key = key.cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT);
        key.send().map(|key| key.unique_identifier)
    };
    let (server, said, mut log, port) = folder.start(&configuration);
    let mut client = connect(&folder, port);
    let before = create(&mut client).unwrap();
    let copy = catalogue.copy();
    let after = create(&mut client).unwrap();
    let (code, text) = ask(&["restored", "accept"], "s");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("was not restored"), "{text}");
    stop(server, said, &mut log);

    let restored = catalogue.elsewhere();
    restored.restore(&copy);
    // What was sent out stays as it was, and what comes goes apart.
    std::fs::rename(
        folder.path.join("audit.jsonl"),
        folder.path.join("old.jsonl"),
    )
    .unwrap();
    let configuration = folder.served(&restored) + more;
    let without = configuration.replace("status_socket: s\n", "");
    let refused = does_not_start(&folder, &without);
    assert!(refused.contains("status_socket"), "{refused}");
    let (server, said, mut log, port) = folder.start(&configuration);
    assert!(log.contains("ERROR THE CATALOGUE WAS RESTORED"), "{log}");
    let mut client = connect(&folder, port);
    create(&mut client).unwrap_err();
    let (code, text) = ask(&["status"], "s");
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("\ncannot serve: the catalogue was restored"),
        "{text}"
    );
    let (code, text) = ask(&["restored", "accept"], "s");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("the command compare does"), "{text}");
    assert_eq!(ask(&["compare"], "s").0, Some(0));
    let (code, text) = ask(&["restored", "accept"], "s");
    assert_eq!(code, Some(0), "{text}");
    assert_eq!(ask(&["status"], "s").0, Some(0));

    // The key of the copy is there; the one made since is of nobody.
    client.get(before).send().unwrap();
    client.get(after).send().unwrap_err();
    create(&mut client).unwrap();
    stop(server, said, &mut log);
    let (code, text) = audit_verify(&folder, &configuration, &["audit.jsonl"]);
    assert_eq!(code, Some(0), "{text}");
    let (code, text) = audit_verify(&folder, &configuration, &["old.jsonl"]);
    assert_eq!(code, Some(3), "{text}");
    assert!(text.contains("says that a copy was restored"), "{text}");

    // And a copy that nothing shows is one if somebody says it.
    let (code, text) = ask(&["restored"], "server.yaml");
    assert_eq!(code, Some(0), "{text}");
    let (server, said, mut log, _) = folder.start(&configuration);
    assert!(log.contains("whoever restored it said so"), "{log}");
    stop(server, said, &mut log);
}

#[test]
fn the_socket_of_the_status_takes_nothing_that_is_there() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue) + "status_socket: status.sock\n";
    folder.write("status.sock", "a file of somebody", 0o600);
    let said = does_not_start(&folder, &configuration);
    assert!(said.contains("status_socket: "), "{said}");
    let file = std::fs::read_to_string(folder.path.join("status.sock")).unwrap();
    assert_eq!(file, "a file of somebody");
    // The socket of a server that was killed is taken away, and that of one
    // that runs is not.
    std::fs::remove_file(folder.path.join("status.sock")).unwrap();
    let (mut killed, _said, _, _) = folder.start(&configuration);
    // Who can write in it can adopt a key: it is for the user of the server.
    let socket = std::fs::metadata(folder.path.join("status.sock")).unwrap();
    assert_eq!(socket.permissions().mode() & 0o777, 0o600);
    signal(&killed, "-KILL");
    killed.wait().unwrap();
    assert!(folder.path.join("status.sock").exists());
    let (server, rest, mut log, _) = folder.start(&configuration);
    let said = does_not_start(&folder, &configuration);
    assert!(said.contains("another process listens there"), "{said}");
    stop(server, rest, &mut log);
}

/// What the file says of a user and of a certificate, and does not fit.
#[test]
fn a_user_or_a_certificate_that_is_wrong_is_an_error_that_names_it() {
    let folder = Folder::new();
    let valid = folder.configuration();
    let hash = hash_of("a long password");
    let user =
        |name: &str, hash: &str| format!("      - name: {name}\n        password_hash: {hash}\n");
    let with =
        |users: &str| valid.replace("catalogue:\n", &format!("    users:\n{users}catalogue:\n"));
    assert_eq!(folder.validate(&with(&user("ana", &hash))), None);
    let twice = user("ana", &hash) + &user("ana", &hash);
    folder.refused(&with(&twice), "clients[0].users[1].name: ");
    folder.refused(
        &with(&user("\"(unknown)\"", &hash)),
        "clients[0].users[0].name: ",
    );
    // The password itself: refused, and in no error.
    folder.refused(
        &with(&user("ana", SECRET)),
        "clients[0].users[0].password_hash: ",
    );
    // The users made by KMIP: the first user is of the file, and a group has
    // nothing its client has not, nor the making of users.
    let made = |groups: &str| format!("    kmip_users:\n{groups}");
    let on = |groups: &str| with(&(user("ana", &hash) + &made(groups)));
    let group = |name: &str, operations: &str| {
        let head = if name == "a" { "      groups:\n" } else { "" };
        format!("{head}        - name: {name}\n          operations: [{operations}]\n")
    };
    assert_eq!(folder.validate(&on(&group("a", "Create, Get"))), None);
    let empty = with(&(user("ana", &hash) + "    kmip_users: {}\n"));
    assert_eq!(folder.validate(&empty), None);
    let alone = made(&group("a", "Create")) + "catalogue:\n";
    folder.refused(
        &valid.replace("catalogue:\n", &alone),
        "clients[0].kmip_users: the client has no users",
    );
    let operations = "clients[0].kmip_users.groups[0].operations: ";
    folder.refused(&on(&group("a", "Everything")), operations);
    folder.refused(&on(&group("a", "Poll")), operations);
    let makes = on(&group("a", "CreateUser")).replace("SignatureVerify,", "CreateUser,");
    folder.refused(&makes, operations);
    let twice = group("a", "Create") + &group("a", "Get").replace("      groups:\n", "");
    folder.refused(&on(&twice), "clients[0].kmip_users.groups[1].name: ");
    for name in ["(users) lab", "(server)"] {
        let reserved = valid.replace("- name: lab", &format!("- name: \"{name}\""));
        folder.refused(&reserved, "clients[0].name: ");
    }

    let cheap = hash.replace("i=600000", "i=1000");
    folder.refused(
        &with(&user("ana", &cheap)),
        "clients[0].users[0].password_hash: its cost",
    );

    let serial = |file: &str, serial: &str| {
        format!("issuer_and_serial_number: {{issuer_file: {file}, serial_number: {serial}}}")
    };
    let fingerprint = format!("certificate_sha256: {}", folder.lab.fingerprint());
    let enrolled = |how: &str| valid.replace(&fingerprint, how);
    assert_eq!(
        folder.validate(&enrolled(&serial("clients-ca.pem", "\"0A:1B\""))),
        None
    );
    let key = "clients[0].issuer_and_serial_number: ";
    folder.refused(&enrolled(&serial("clients-ca.pem", "xyz")), key);
    folder.refused(&enrolled(&serial("clients/app.pem", "1")), key);
    let both = format!("{fingerprint}\n    {}", serial("clients-ca.pem", "1"));
    folder.refused(&enrolled(&both), "clients[0].certificate_sha256: ");

    let denied = |what: &str| valid.clone() + "denied_certificates:\n  - " + what + "\n";
    assert_eq!(folder.validate(&denied(&fingerprint)), None);
    assert_eq!(
        folder.validate(&denied(&serial("clients-ca.pem", "1"))),
        None
    );
    folder.refused(
        &denied("issuer_and_subject_of: clients/app.pem"),
        "denied_certificates[0]: ",
    );
    // A denial that a thief may escape is said.
    let escapes = denied(&fingerprint).replace(
        "catalogue:\n",
        "  - name: app\n    issuer_and_subject_of: clients/app.pem\ncatalogue:\n",
    );
    let output = folder.command("validate", &escapes).output().unwrap();
    assert!(output.status.success());
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("deny it by its serial number"), "{said}");
}

/// A number of a key as a client may write it, with a zero byte before it.
fn number(number: &openssl::bn::BigNumRef) -> Vec<u8> {
    [&[0][..], &number.to_vec()].concat()
}

/// A private key in each format of its algorithm, its default first.
fn private_forms(
    key: &openssl::pkey::PKey<openssl::pkey::Private>,
) -> Vec<(KeyFormatType, KeyMaterial)> {
    let pkcs8 = KeyMaterial::Bytes(key.private_key_to_pkcs8().unwrap().into());
    let pkcs8 = (KeyFormatType::Pkcs8, pkcs8);
    if let Ok(rsa) = key.rsa() {
        let secret = |number: Option<&openssl::bn::BigNumRef>| Some(self::number(number?).into());
        let transparent = KeyMaterial::TransparentRsaPrivateKey {
            modulus: number(rsa.n()),
            private_exponent: secret(Some(rsa.d())),
            public_exponent: Some(number(rsa.e())),
            p: secret(rsa.p()),
            q: secret(rsa.q()),
            prime_exponent_p: secret(rsa.dmp1()),
            prime_exponent_q: secret(rsa.dmq1()),
            crt_coefficient: secret(rsa.iqmp()),
        };
        let pkcs1 = KeyMaterial::Bytes(rsa.private_key_to_der().unwrap().into());
        return vec![
            (KeyFormatType::Pkcs1, pkcs1),
            pkcs8,
            (KeyFormatType::TransparentRsaPrivateKey, transparent),
        ];
    }
    let dsa = key.dsa().unwrap();
    let transparent = KeyMaterial::TransparentDsaPrivateKey {
        p: number(dsa.p()),
        q: number(dsa.q()),
        g: number(dsa.g()),
        x: number(dsa.priv_key()).into(),
    };
    vec![
        (KeyFormatType::TransparentDsaPrivateKey, transparent),
        pkcs8,
    ]
}

/// The numbers of a key in a format, or its bytes: two keys that are the
/// same are the same here, however long each number was written.
fn same_key(material: &KeyMaterial) -> Vec<Vec<u8>> {
    let trimmed = |number: &[u8]| -> Vec<u8> {
        number
            .iter()
            .copied()
            .skip_while(|byte| *byte == 0)
            .collect()
    };
    let secret = |number: &Option<kmipkit::Secret<Vec<u8>>>| trimmed(number.as_ref().unwrap());
    match material {
        KeyMaterial::Bytes(bytes) => vec![bytes.to_vec()],
        KeyMaterial::TransparentDsaPrivateKey { p, q, g, x } => {
            vec![trimmed(p), trimmed(q), trimmed(g), trimmed(x)]
        }
        KeyMaterial::TransparentRsaPrivateKey {
            modulus,
            private_exponent,
            public_exponent,
            p,
            q,
            prime_exponent_p,
            prime_exponent_q,
            crt_coefficient,
        } => {
            let mut numbers = vec![trimmed(modulus), trimmed(public_exponent.as_ref().unwrap())];
            let secrets = [private_exponent, p, q, prime_exponent_p, prime_exponent_q];
            numbers.extend(secrets.map(secret));
            numbers.push(secret(crt_coefficient));
            numbers
        }
        other => panic!("not a private key of the test: {other:?}"),
    }
}

/// A private key goes to the plugin as its PKCS#8 and comes back in any
/// format of its algorithm, the same key; one that is not extractable
/// comes back in none; and nothing of it is in the catalogue or in the
/// log.
#[test]
fn a_private_key_is_registered_and_given_in_every_format_of_its_algorithm() {
    use openssl::pkey::PKey;

    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let (server, said, mut log, port) = folder.start(&folder.served(&catalogue));
    let mut client = connect(&folder, port);
    let reason = |error| match error {
        Error::Server { reason, .. } => reason.and_then(|reason| reason.known()),
        other => panic!("{other}"),
    };
    let private = |format: KeyFormatType, material: &KeyMaterial| {
        let mut block = KeyBlock::new(format, Vec::new());
        block.key_value = Some(KeyValue::Plain {
            key_material: material.clone(),
            attributes: Vec::new(),
        });
        ManagedObject::PrivateKey(block)
    };
    let material_of = |object: &ManagedObject| match &object.key_block().unwrap().key_value {
        Some(KeyValue::Plain { key_material, .. }) => key_material.clone(),
        _ => panic!("no key"),
    };

    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let dsa = PKey::from_dsa(openssl::dsa::Dsa::generate(1024).unwrap()).unwrap();
    let mut secrets = Vec::new();
    for (key, algorithm, bits) in [
        (rsa, CryptographicAlgorithm::Rsa, 2048),
        (dsa, CryptographicAlgorithm::Dsa, 1024),
    ] {
        let forms = private_forms(&key);
        let default = forms[0].0;
        // What must be nowhere: the PKCS#8 the plugin keeps, and the
        // numbers of the key that are secret.
        let pkcs8 = forms.iter().find(|form| form.0 == KeyFormatType::Pkcs8);
        secrets.extend(same_key(&pkcs8.unwrap().1));
        if key.rsa().is_ok() {
            secrets.extend(same_key(&forms[2].1).split_off(2));
        }
        if let Ok(dsa) = key.dsa() {
            secrets.push(dsa.priv_key().to_vec());
        }
        for (format, came) in &forms {
            let format = *format;
            let register = |client: &mut Client, extractable: bool| {
                let call = client
                    .register(private(format, came))
                    .cryptographic_usage_mask(CryptographicUsageMask::SIGN)
                    .attribute(Attribute::CryptographicAlgorithm(algorithm.into()))
                    .attribute(Attribute::CryptographicLength(bits))
                    .attribute(Attribute::Extractable(extractable));
                call.send().unwrap().unique_identifier
            };
            let id = register(&mut client, true);
            // In the format it came in, when none is asked for.
            let given = client.get(id.clone()).send().unwrap().object;
            let block = given.key_block().unwrap();
            assert_eq!(block.key_format_type, format);
            assert_eq!(block.cryptographic_algorithm, Some(algorithm.into()));
            assert_eq!(block.cryptographic_length, Some(bits));
            assert_eq!(same_key(&material_of(&given)), same_key(came));
            // The same key in each format of its algorithm.
            for (format, asked) in &forms {
                let format = *format;
                let given = client.get(id.clone()).key_format(format).send().unwrap();
                assert_eq!(given.object.key_block().unwrap().key_format_type, format);
                assert_eq!(same_key(&material_of(&given.object)), same_key(asked));
            }
            // And in no other, of its public half or of another key.
            for other in [KeyFormatType::X509, KeyFormatType::Raw] {
                let refused = client.get(id.clone()).key_format(other).send();
                assert_eq!(
                    refused.map(drop).map_err(reason),
                    Err(Some(ResultReason::KeyFormatTypeNotSupported))
                );
            }
            // The Digest in the default format, and in the one it came in.
            let said = client.get_attributes(id.clone()).send().unwrap();
            let digests: Vec<_> = said
                .attributes
                .iter()
                .filter_map(|attribute| match attribute {
                    Attribute::Digest(digest) => digest.key_format_type,
                    _ => None,
                })
                .collect();
            match format == default {
                true => assert_eq!(digests, [default]),
                false => assert_eq!(digests, [default, format]),
            }
            assert!(
                said.attributes
                    .contains(&Attribute::CryptographicLength(bits))
            );

            // A key that must not leave the backend leaves it in no format.
            let id = register(&mut client, false);
            for (asked, _) in &forms {
                let mut get = client.get(id.clone());
                if let Some(format) = Some(*asked).filter(|asked| *asked != format) {
                    get = get.key_format(format);
                }
                assert_eq!(
                    get.send().map(drop).map_err(reason),
                    Err(Some(ResultReason::NotExtractable))
                );
            }
        }
    }
    stop(server, said, &mut log);

    let mut sql = catalogue.client();
    let mut count = |query: &str| -> i64 { sql.query_one(query, &[]).unwrap().get(0) };
    // Five formats, each registered twice.
    let private =
        "SELECT count(*) FROM objects WHERE key_class = 'private' AND key_ref IS NOT NULL";
    assert_eq!(count(private), 10);
    assert_eq!(
        count("SELECT count(*) FROM journal WHERE phase <> 'done'"),
        0
    );
    // Everything the catalogue has, and everything the server said with
    // its log at its most.
    let kept = "SELECT coalesce(string_agg(encode(public_part, 'hex') || encode(key_ref, 'hex'), \
                ' '), '') || (SELECT coalesce(string_agg(encode(value, 'hex') || \
                coalesce(text_key, ''), ' '), '') FROM attributes) || (SELECT \
                coalesce(string_agg(coalesce(last_error, ''), ' '), '') FROM journal) FROM objects";
    let kept: String = sql.query_one(kept, &[]).unwrap().get(0);
    assert!(kept.len() > 10_000);
    let said = log.to_lowercase();
    for secret in secrets {
        // What is looked for below. A private number may start with zeros, which
        // a number does not keep: one of DSA has 20 bytes, or fewer.
        assert!(secret.len() >= 16);
        let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!kept.contains(&hex));
        assert!(!said.contains(&hex) && !said.contains(&hex[..32]));
    }
    assert!(!log.lines().any(|line| line.starts_with("ERROR")), "{log}");
}

/// Data is encrypted and decrypted, whole and in several requests, with
/// ciphers that have a padding and ciphers that have a tag; what does not
/// decrypt says no more than that; and nothing of the data, of an IV or
/// of a tag is in the catalogue or in the log at its most.
#[test]
fn what_is_encrypted_is_nowhere_but_in_the_answers() {
    use kmipkit::protocol::attributes::CryptographicParameters;
    use kmipkit::protocol::operations::{DecryptRequest, EncryptRequest};
    use kmipkit::spec::PaddingMethod;

    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let (server, said, mut log, port) = folder.start(&folder.served(&catalogue));
    let mut client = connect(&folder, port);
    let refusal = |error| match error {
        Error::Server {
            reason, message, ..
        } => (reason.and_then(|reason| reason.known()), message),
        other => panic!("{other}"),
    };
    let clear = b"what nobody else may read, and is more than two blocks long".to_vec();
    let mut nowhere = vec![clear[..16].to_vec(), clear[16..32].to_vec()];
    let mut refused = Vec::new();
    let mode = |mode: BlockCipherMode| CryptographicParameters::new().block_cipher_mode(mode);
    let padded = |name| mode(name).padding_method(PaddingMethod::Pkcs5);
    for (algorithm, bits, parameters) in [
        (
            CryptographicAlgorithm::Aes,
            256,
            padded(BlockCipherMode::Cbc),
        ),
        (
            CryptographicAlgorithm::TripleDes,
            168,
            padded(BlockCipherMode::Cbc),
        ),
        (CryptographicAlgorithm::Aes, 128, mode(BlockCipherMode::Gcm)),
        (
            CryptographicAlgorithm::ChaCha20Poly1305,
            256,
            CryptographicParameters::new(),
        ),
    ] {
        let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
        let key = client.create_symmetric_key(algorithm, bits);
        let key = key.cryptographic_usage_mask(usage).send().unwrap();
        let id = key.unique_identifier;
        client.activate(id.clone()).send().unwrap();
        let encrypt = |data: &[u8]| EncryptRequest {
            unique_identifier: Some(id.clone()),
            cryptographic_parameters: Some(parameters.clone()),
            data: Some(data.to_vec().into()),
            ..EncryptRequest::default()
        };
        let made = client.send(&encrypt(&clear)).unwrap();
        let (data, iv) = (made.data.unwrap(), made.iv_counter_nonce.unwrap());
        let tag = made.authenticated_encryption_tag;
        let decrypt = |data: &[u8]| DecryptRequest {
            unique_identifier: Some(id.clone()),
            cryptographic_parameters: Some(parameters.clone()),
            data: Some(data.to_vec().into()),
            iv_counter_nonce: Some(iv.clone()),
            authenticated_encryption_tag: tag.clone(),
            ..DecryptRequest::default()
        };
        let whole = client.send(&decrypt(&data)).unwrap();
        assert_eq!(whole.data.unwrap().as_slice(), clear);

        // The same in three requests: the first of 20 bytes, which is no
        // whole number of blocks.
        let first = EncryptRequest {
            init_indicator: Some(true),
            iv_counter_nonce: Some(iv.clone()),
            ..encrypt(&clear[..20])
        };
        let begun = client.send(&first).unwrap();
        let next = |data: &[u8], last| EncryptRequest {
            cryptographic_parameters: None,
            correlation_value: begun.correlation_value.clone(),
            final_indicator: Some(last),
            ..encrypt(data)
        };
        let middle = client.send(&next(&clear[20..41], false)).unwrap();
        let last = client.send(&next(&clear[41..], true)).unwrap();
        let pieces = [&begun.data, &middle.data, &last.data];
        let pieces: Vec<u8> = pieces
            .into_iter()
            .flatten()
            .flat_map(|piece| piece.to_vec())
            .collect();
        assert_eq!(pieces, *data);
        assert_eq!(last.authenticated_encryption_tag, tag);
        let first = DecryptRequest {
            init_indicator: Some(true),
            ..decrypt(&data[..20])
        };
        let begun = client.send(&first).unwrap();
        let last = DecryptRequest {
            unique_identifier: Some(id.clone()),
            data: Some(data[20..].to_vec().into()),
            correlation_value: begun.correlation_value,
            final_indicator: Some(true),
            ..DecryptRequest::default()
        };
        let last = client.send(&last).unwrap();
        // With a tag, nothing is given before it verifies.
        assert_eq!(begun.data.is_none(), tag.is_some());
        let pieces = [begun.data, last.data].into_iter().flatten();
        let pieces: Vec<u8> = pieces.flat_map(|piece| piece.to_vec()).collect();
        assert_eq!(pieces, clear);

        // Another end, another length and, if there is one, another tag:
        // the same answer, to the letter. With CBC the byte that is changed is of the
        // block before the last, which changes that one of the padding and makes it
        // wrong: another last block is any bytes, and one time in 256 a good padding.
        let block = match algorithm {
            CryptographicAlgorithm::TripleDes => 8,
            _ => 16,
        };
        let mut wrong = data.to_vec();
        let end = wrong.len() - block - 1;
        wrong[end] ^= 0xFF;
        for data in [&wrong[..], &data[..data.len() - 1]] {
            let answer = client.send(&decrypt(data));
            refused.push(refusal(answer.map(drop).unwrap_err()));
        }
        if let Some(mut tag) = tag.clone() {
            tag[3] ^= 1;
            let answer = client.send(&DecryptRequest {
                authenticated_encryption_tag: Some(tag),
                ..decrypt(&data)
            });
            refused.push(refusal(answer.map(drop).unwrap_err()));
        }
        nowhere.extend([data[..16].to_vec(), iv]);
        nowhere.extend(tag);
    }
    assert_eq!(refused.len(), 10);
    assert_eq!(refused[0].0, Some(ResultReason::CryptographicFailure));
    for answer in &refused {
        assert_eq!(answer, &refused[0]);
    }
    stop(server, said, &mut log);

    let kept = nowhere_in(&catalogue, &log, nowhere);
    assert!(kept.contains("Decrypt") && kept.contains("failed: CryptographicFailure"));
}

/// Looks for each of these in every table of the catalogue and in the log,
/// in every way they could be written. Gives the catalogue, as one text.
fn nowhere_in(catalogue: &TestCatalogue, log: &str, secrets: Vec<Vec<u8>>) -> String {
    let mut sql = catalogue.client();
    let kept = "SELECT concat((SELECT string_agg(o::text, ' ') FROM objects o), \
                (SELECT string_agg(a::text, ' ') FROM attributes a), \
                (SELECT string_agg(a::text, ' ') FROM audit a), \
                (SELECT string_agg(j::text, ' ') FROM journal j))";
    let kept: String = sql.query_one(kept, &[]).unwrap().get(0);
    for secret in secrets {
        assert!(secret.len() >= 8);
        let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
        let list = format!("{secret:?}");
        let list = list.trim_matches(['[', ']']);
        let text = String::from_utf8_lossy(&secret);
        for place in [&kept, &log.to_lowercase(), log] {
            assert!(!place.contains(&hex) && !place.contains(list));
            assert!(!place.contains(&*text), "{text}");
        }
    }
    kept
}

/// Pairs made by the software plugin sign, whole and in several requests;
/// OpenSSL verifies the signature with the public key that *Get* gives, and
/// so does the server; and nothing of the data, its digest, the signature
/// or the private key is in the catalogue or in the log at its most.
#[test]
fn what_is_signed_is_nowhere_but_in_the_answers() {
    use kmipkit::protocol::Identifier;
    use kmipkit::protocol::attributes::{CryptographicDomainParameters, CryptographicParameters};
    use kmipkit::protocol::operations::{
        CreateKeyPairRequest, MacRequest, MacVerifyRequest, SignRequest, SignatureVerifyRequest,
    };
    use kmipkit::spec::{HashingAlgorithm, PaddingMethod, RecommendedCurve, ValidityIndicator};
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::sign::{Signer, Verifier};

    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let (server, said, mut log, port) = folder.start(&folder.served(&catalogue));
    let mut client = connect(&folder, port);
    let clear = b"what nobody else may read, and is more than one block long, all of it".to_vec();
    let digest = openssl::sha::sha256(&clear).to_vec();
    let mut nowhere = vec![clear[..16].to_vec(), digest.clone()];

    let hashed = CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256);
    let rsa = [
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
        Attribute::CryptographicLength(2048),
    ];
    let ec = [
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ec.into()),
        Attribute::CryptographicDomainParameters(CryptographicDomainParameters::curve(
            RecommendedCurve::P256,
        )),
    ];
    let pkcs1 = hashed.clone().padding_method(PaddingMethod::Pkcs1V1_5);
    for (kind, parameters, format) in [
        (rsa, pkcs1, KeyFormatType::Pkcs1),
        (ec, hashed, KeyFormatType::Pkcs8),
    ] {
        let mut common = kind.to_vec();
        common.push(Attribute::CryptographicParameters(parameters));
        let usage = |mask| Some(vec![Attribute::CryptographicUsageMask(mask)]);
        let pair = client
            .send(&CreateKeyPairRequest {
                common_attributes: Some(common),
                private_key_attributes: usage(CryptographicUsageMask::SIGN),
                public_key_attributes: usage(CryptographicUsageMask::VERIFY),
                ..CreateKeyPairRequest::default()
            })
            .unwrap();
        let private = pair.private_key_unique_identifier;
        let public = pair.public_key_unique_identifier;
        for id in [&private, &public] {
            client.activate(id.clone()).send().unwrap();
        }
        let sign = |data: &[u8]| SignRequest {
            unique_identifier: Some(private.clone()),
            data: Some(data.to_vec().into()),
            ..SignRequest::default()
        };
        let whole = client.send(&sign(&clear)).unwrap().signature_data.unwrap();
        let first = SignRequest {
            init_indicator: Some(true),
            ..sign(&clear[..20])
        };
        let begun = client.send(&first).unwrap().correlation_value;
        let last = SignRequest {
            correlation_value: begun,
            final_indicator: Some(true),
            ..sign(&clear[20..])
        };
        let pieces = client.send(&last).unwrap().signature_data.unwrap();
        let of_digest = SignRequest {
            data: None,
            digested_data: Some(digest.clone()),
            ..sign(b"")
        };
        let of_digest = client.send(&of_digest).unwrap().signature_data.unwrap();

        // The key as another program reads it.
        let given = |id: &Identifier, format, client: &mut Client| {
            let object = client.get(id.clone()).key_format(format).send();
            let object = object.unwrap().object;
            let Some(KeyValue::Plain { key_material, .. }) =
                object.key_block().unwrap().key_value.clone()
            else {
                panic!("not in the clear");
            };
            match key_material {
                KeyMaterial::Bytes(der) => der.to_vec(),
                other => panic!("not bytes: {other:?}"),
            }
        };
        let spki = given(&public, KeyFormatType::X509, &mut client);
        let key = PKey::public_key_from_der(&spki).unwrap();
        for signature in [&whole, &pieces, &of_digest] {
            let mut verifier = Verifier::new(MessageDigest::sha256(), &key).unwrap();
            assert!(verifier.verify_oneshot(signature, &clear).unwrap());
            let mut wrong = signature.clone();
            *wrong.last_mut().unwrap() ^= 1;
            for (signature, right) in [
                (signature, ValidityIndicator::Valid),
                (&wrong, ValidityIndicator::Invalid),
            ] {
                let verify = SignatureVerifyRequest {
                    unique_identifier: Some(public.clone()),
                    data: Some(clear.clone().into()),
                    signature_data: Some(signature.clone()),
                    ..SignatureVerifyRequest::default()
                };
                let answer = client.send(&verify).unwrap().validity_indicator;
                assert_eq!(answer.unwrap().known(), Some(right));
            }
            // The end of it: DER begins alike in many.
            nowhere.push(signature[signature.len() - 16..].to_vec());
        }
        let der = given(&private, format, &mut client);
        let key = PKey::private_key_from_der(&der).unwrap();
        nowhere.push(match key.rsa() {
            Ok(rsa) => rsa.d().to_vec(),
            Err(_) => key.ec_key().unwrap().private_key().to_vec(),
        });
    }

    // A MAC, with a key that is made for it and says which.
    let usage = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
    let key = client.create_symmetric_key(CryptographicAlgorithm::HmacSha256, 256);
    let key = key.cryptographic_usage_mask(usage).send().unwrap();
    let id = key.unique_identifier;
    client.activate(id.clone()).send().unwrap();
    let asked = MacRequest {
        unique_identifier: Some(id.clone()),
        data: Some(clear.clone().into()),
        ..MacRequest::default()
    };
    let mac = client.send(&asked).unwrap().mac_data.unwrap();
    let object = client.get(id.clone()).send().unwrap().object;
    let Some(KeyValue::Plain {
        key_material: KeyMaterial::Bytes(secret),
        ..
    }) = &object.key_block().unwrap().key_value
    else {
        panic!("not bytes in the clear");
    };
    let apart = PKey::hmac(secret).unwrap();
    let mut apart = Signer::new(MessageDigest::sha256(), &apart).unwrap();
    assert_eq!(mac, apart.sign_oneshot_to_vec(&clear).unwrap());
    let mut wrong = mac.clone();
    wrong[0] ^= 1;
    for (given, right) in [
        (&mac, ValidityIndicator::Valid),
        (&wrong, ValidityIndicator::Invalid),
    ] {
        let verify = MacVerifyRequest {
            unique_identifier: Some(id.clone()),
            data: Some(clear.clone().into()),
            mac_data: Some(given.clone()),
            ..MacVerifyRequest::default()
        };
        let answer = client.send(&verify).unwrap().validity_indicator;
        assert_eq!(answer.unwrap().known(), Some(right));
    }
    nowhere.extend([secret.to_vec(), mac, wrong]);

    stop(server, said, &mut log);
    let kept = nowhere_in(&catalogue, &log, nowhere);
    for operation in ["Signature Verify", "MAC Verify"] {
        assert!(kept.contains(operation), "{operation}");
    }
}

/// A secret is shared with each kind of key that the software plugin has for it:
/// both have the same, of the size of its standard, and it is nowhere but in
/// the answers to *Get*.
#[test]
fn a_secret_that_is_shared_is_nowhere_but_in_a_get() {
    use kmipkit::protocol::attributes::CryptographicDomainParameters;
    use kmipkit::protocol::operations::CreateKeyPairRequest;
    use kmipkit::spec::RecommendedCurve;

    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let (server, said, mut log, port) = folder.start(&folder.served(&catalogue));
    let client = builder(&folder, port).version(Version::V3_0);
    let mut client = client.connect().unwrap();
    let mut nowhere = Vec::new();
    let of =
        |algorithm: CryptographicAlgorithm| Attribute::CryptographicAlgorithm(algorithm.into());
    let on = |curve| {
        let domain = CryptographicDomainParameters::curve(curve);
        let domain = Attribute::CryptographicDomainParameters(domain);
        vec![of(CryptographicAlgorithm::Ec), domain]
    };
    let rsa = vec![
        of(CryptographicAlgorithm::Rsa),
        Attribute::CryptographicLength(2048),
    ];
    for (kind, bytes) in [
        (rsa, 256),
        (on(RecommendedCurve::P256), 32),
        (on(RecommendedCurve::P384), 48),
        (on(RecommendedCurve::P521), 64),
    ] {
        let usage = |mask| Some(vec![Attribute::CryptographicUsageMask(mask)]);
        let pair = client
            .send(&CreateKeyPairRequest {
                common_attributes: Some(kind),
                private_key_attributes: usage(CryptographicUsageMask::UNWRAP_KEY),
                public_key_attributes: usage(CryptographicUsageMask::WRAP_KEY),
                ..CreateKeyPairRequest::default()
            })
            .unwrap();
        let private = pair.private_key_unique_identifier;
        let public = pair.public_key_unique_identifier;
        for id in [&private, &public] {
            client.activate(id.clone()).send().unwrap();
        }
        let ours = client.encapsulate(&public).send().unwrap();
        let theirs = client.decapsulate(&private, ours.data.to_vec());
        let theirs = theirs.send().unwrap();
        let ids = [ours.unique_identifier, theirs.unique_identifier];
        let [ours, theirs] = ids.map(|id| {
            let object = client.get(id).send().unwrap().object;
            object.key_bytes().unwrap().to_vec()
        });
        assert_eq!(ours, theirs);
        assert_eq!(ours.len(), bytes);
        nowhere.push(ours);
    }
    stop(server, said, &mut log);
    nowhere_in(&catalogue, &log, nowhere);
}

/// Why the server refused it.
fn refused<T: std::fmt::Debug>(answer: Result<T, Error>) -> Option<ResultReason> {
    match answer.unwrap_err() {
        Error::Server { reason, .. } => reason.and_then(|reason| reason.known()),
        other => panic!("{other}"),
    }
}

/// Whether a client decrypts what it encrypted with a key that it then
/// revoked for this reason. In KMIP 2.x: every *Revoke* of 3.0 compromises.
fn decrypts_once_revoked(client: &mut Client, reason: RevocationReasonCode) -> bool {
    use kmipkit::protocol::attributes::{CryptographicParameters, RevocationReason};
    use kmipkit::protocol::operations::{DecryptRequest, EncryptRequest};
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
    let key = key.cryptographic_usage_mask(usage).send().unwrap();
    let id = key.unique_identifier;
    client.activate(id.clone()).send().unwrap();
    let gcm = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Gcm);
    let encrypt = EncryptRequest {
        unique_identifier: Some(id.clone()),
        cryptographic_parameters: Some(gcm.clone()),
        data: Some(b"of before".to_vec().into()),
        ..EncryptRequest::default()
    };
    let made = client.send(&encrypt).unwrap();
    assert_eq!(client.version(), Version::V2_1);
    let reason = RevocationReason::new(reason);
    client.revoke(id.clone(), reason).send().unwrap();
    let decrypt = DecryptRequest {
        unique_identifier: Some(id),
        cryptographic_parameters: Some(gcm),
        data: made.data.map(Into::into),
        iv_counter_nonce: made.iv_counter_nonce,
        authenticated_encryption_tag: made.authenticated_encryption_tag,
        ..DecryptRequest::default()
    };
    // Encrypt never comes back, whatever the client may do.
    let state = Some(ResultReason::WrongKeyLifecycleState);
    assert_eq!(refused(client.send(&encrypt)), state);
    match client.send(&decrypt) {
        Ok(_) => true,
        no => {
            assert_eq!(refused(no), state);
            false
        }
    }
}

/// `process_with_keys`, from the file to the answer (decision 0028).
#[test]
fn a_key_that_is_not_active_decrypts_if_the_file_says_so_of_the_client() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let served = folder.served(&catalogue);
    for (states, deactivated, compromised) in [
        ("", false, false),
        ("    process_with_keys: [Deactivated]\n", true, false),
        ("    process_with_keys: [Compromised]\n", false, true),
    ] {
        let configuration = served.replace("catalogue:", &format!("{states}catalogue:"));
        let (server, said, mut log, port) = folder.start(&configuration);
        let client = builder(&folder, port).version(Version::V2_1);
        let mut client = client.connect().unwrap();
        for (reason, expected) in [
            (RevocationReasonCode::Superseded, deactivated),
            (RevocationReasonCode::KeyCompromise, compromised),
        ] {
            let decrypts = decrypts_once_revoked(&mut client, reason);
            assert_eq!(decrypts, expected, "{states} {reason:?}");
        }
        stop(server, said, &mut log);
    }
}

/// `wrapped_keys`, from the file to the answer, with the software plugin: a key leaves in
/// a key block under one that is trusted, comes back, and leaves as the plugin keeps it
/// (decision 0110).
#[test]
fn a_wrapped_key_leaves_if_the_file_says_so_of_the_client() {
    use kmipkit::protocol::Enumerated;
    use kmipkit::protocol::attributes::{Attribute, VendorAttribute};
    use kmipkit::protocol::objects::KeyInformation;
    use kmipkit::protocol::operations::{
        CreateRequest, GetRequest, KeyWrappingSpecification, RegisterRequest, SetAttributeRequest,
    };
    use kmipkit::spec::{EncodingOption, KeyFormatType, ObjectType, WrappingMethod};
    use kmipkit::ttlv::Value;
    use kmipkit_server_core::extensions::AS_KEPT;

    fn ours(name: &str, value: Value) -> Attribute {
        Attribute::Vendor(VendorAttribute {
            vendor_identification: "KMIPKit".to_owned(),
            attribute_name: name.to_owned(),
            attribute_value: Some(value),
        })
    }
    let usage = |usage: &str| ours("KeyUsage", Value::TextString(usage.to_owned()));
    let wraps = CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY;
    let both = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let how =
        |method: Enumerated<WrappingMethod>, kek: Option<&Identifier>| KeyWrappingSpecification {
            wrapping_method: method,
            encryption_key_information: kek.map(|kek| KeyInformation {
                unique_identifier: kek.clone(),
                cryptographic_parameters: None,
            }),
            mac_signature_key_information: None,
            attribute_names: Vec::new(),
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        };

    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let served = folder.served(&catalogue);
    for (permissions, may) in [("", false), ("    wrapped_keys: [as_kept, trust]\n", true)] {
        let configuration = served.replace("catalogue:", &format!("{permissions}catalogue:"));
        let (server, said, mut log, port) = folder.start(&configuration);
        for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
            let mut client = builder(&folder, port).version(version).connect().unwrap();
            let mut create = |mask, more: Vec<Attribute>| {
                let mut attributes = vec![
                    Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                    Attribute::CryptographicLength(256),
                    Attribute::CryptographicUsageMask(mask),
                    Attribute::ActivationDate(1),
                ];
                attributes.extend(more);
                let request = CreateRequest {
                    object_type: ObjectType::SymmetricKey.into(),
                    attributes,
                    protection_storage_masks: None,
                };
                client.send(&request).unwrap().unique_identifier
            };
            let kek = create(wraps, vec![usage("K0")]);
            let plain = create(wraps, vec![]);
            let key = create(both, vec![usage("P0")]);
            let get = |how| GetRequest {
                unique_identifier: Some(key.clone()),
                key_wrapping_specification: Some(how),
                ..GetRequest::default()
            };
            let tr31 = |kek| how(WrappingMethod::Tr31.into(), Some(kek));
            let block = client.send(&get(tr31(&kek))).unwrap().object;
            assert_eq!(
                block.key_block().unwrap().key_format_type,
                KeyFormatType::Raw
            );
            let back = RegisterRequest {
                object_type: ObjectType::SymmetricKey.into(),
                attributes: vec![Attribute::CryptographicUsageMask(both)],
                object: block,
                protection_storage_masks: None,
            };
            client.send(&back).unwrap();

            // One that could leave in the clear is trusted by who has the permission.
            let denied = Some(ResultReason::PermissionDenied);
            let trust = SetAttributeRequest {
                unique_identifier: Some(plain.clone()),
                new_attribute: ours("TrustedForWrapping", Value::Boolean(true)),
            };
            let as_kept = get(how(Enumerated::from_value(AS_KEPT), None));
            assert_eq!(refused(client.send(&get(tr31(&plain)))), denied);
            match may {
                true => {
                    client.send(&trust).unwrap();
                    client.send(&get(tr31(&plain))).unwrap();
                    client.send(&as_kept).unwrap();
                }
                false => {
                    assert_eq!(refused(client.send(&trust)), denied);
                    assert_eq!(refused(client.send(&as_kept)), denied);
                }
            }
        }
        stop(server, said, &mut log);
    }
}

/// What the server says when it does not start.
fn does_not_start(folder: &Folder, configuration: &str) -> String {
    let output = folder.command("run", configuration).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn a_catalogue_of_another_plugin_stops_the_server_before_its_plugin_is_opened() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    // The catalogue was made by a server with another plugin.
    drop(catalogue.open("another").unwrap());
    // And the master key is not there: opening the plugin would say so.
    std::fs::remove_file(folder.path.join("master-1.key")).unwrap();

    let said = does_not_start(&folder, &configuration);
    assert!(
        said.contains("the catalogue was made with the plugin \"another\""),
        "{said}"
    );
    assert!(said.contains("configured with \"software\""), "{said}");
    assert!(!said.contains("master"), "{said}");
    assert!(!said.contains("listening"), "{said}");
    // It is still the catalogue of the other.
    let wrong = catalogue.open("software").map(drop);
    assert!(matches!(wrong, Err(StoreError::WrongPlugin { .. })));
}

/// A lab needs a PostgreSQL and nothing else, and cannot be taken for a
/// server: it says what it is each time it starts, everything it makes
/// says so too, and its catalogue is of no other server.
#[test]
fn a_lab_makes_what_it_needs_and_says_that_it_is_one() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let made = folder.path.join("lab");
    let read = |name: &str| std::fs::read(made.join(name)).unwrap();
    let connect = |port: u16, client: &str| {
        let tls = TlsConfig::new()
            .ca_file(made.join("clients/test-ca.pem"))
            .identity_files(
                made.join(format!("clients/test-{client}.pem")),
                made.join(format!("clients/test-{client}.key")),
            );
        let client = Client::builder("127.0.0.1").port(port).tls(tls);
        client.version(Version::V2_1).connect().unwrap()
    };

    // The log at its least: what a lab is, is said all the same.
    let (server, said, mut log, port) = {
        let lab = folder.lab(&catalogue, "log_level: info\n");
        listening(lab)
    };
    let mut client = connect(port, "client-1");
    let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let key = key.cryptographic_usage_mask(usage).send().unwrap();
    // No client has a special permission (decision 0028).
    for reason in [
        RevocationReasonCode::Superseded,
        RevocationReasonCode::KeyCompromise,
    ] {
        assert!(!decrypts_once_revoked(&mut client, reason), "{reason:?}");
    }
    // The password everybody knows opens nothing but its own client.
    let known = || Credential::UsernameAndPassword {
        username: "administrator".to_owned(),
        password: Some("password".into()),
    };
    for (client, reason) in [
        ("client-1", Some(ResultReason::AuthenticationNotSuccessful)),
        ("administrator", None),
    ] {
        let tls = TlsConfig::new()
            .ca_file(made.join("clients/test-ca.pem"))
            .identity_files(
                made.join(format!("clients/test-{client}.pem")),
                made.join(format!("clients/test-{client}.key")),
            );
        let client = Client::builder("127.0.0.1").port(port).tls(tls);
        let client = client.version(Version::V3_0).credential(known());
        let mut client = client.connect().unwrap();
        let group = client.send(&CreateGroupRequest {
            attributes: vec![Attribute::Name(Name::new("a group"))],
        });
        match reason {
            None => drop(group.unwrap()),
            Some(_) => assert_eq!(refused(group), reason),
        }
    }
    // A client may ask for anything, and does not see another's objects.
    let mut other = connect(port, "client-4");
    let hidden = refused(other.get(key.unique_identifier.clone()).send());
    assert_eq!(hidden, Some(ResultReason::ObjectNotFound));
    stop(server, said, &mut log);
    let notices = |log: &str| {
        let mut lines = log.lines();
        let first = lines.next().unwrap().to_owned();
        assert!(first.contains("NOT FOR PRODUCTION"), "{log}");
        let second = lines.next().unwrap();
        assert!(second.starts_with("THIS IS A LAB."), "{log}");
        assert!(second.contains("NEVER GIVE IT A REAL KEY"), "{log}");
    };
    notices(&log);
    assert!(!log.contains("beyond this machine"), "{log}");

    // Every file says that it is a test's, and so does every certificate.
    // What is secret is for its owner alone, and the key of the authority
    // is in no file.
    let mut names = Vec::new();
    for place in [made.clone(), made.join("clients")] {
        let mode = std::fs::metadata(&place).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{place:?}");
        for file in std::fs::read_dir(place).unwrap() {
            let file = file.unwrap();
            let name = file.file_name().into_string().unwrap();
            if file.file_type().unwrap().is_dir() {
                continue;
            }
            assert!(name.starts_with("test-"), "{name}");
            // What a browser needs for the console has a key and a password.
            let of_a_browser = ["test-administrator.p12", "test-console-password"];
            if name.ends_with(".key") || of_a_browser.contains(&&*name) {
                let mode = file.metadata().unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{name}");
            } else {
                let pem = std::fs::read(file.path()).unwrap();
                let certificate = openssl::x509::X509::from_pem(&pem).unwrap();
                for of in [certificate.subject_name(), certificate.issuer_name()] {
                    let of = of.entries().next().unwrap().data().to_string().unwrap();
                    assert!(of.starts_with("TEST "), "{of}");
                }
            }
            names.push(name);
        }
    }
    let files = if cfg!(feature = "console") { 16 } else { 14 };
    assert_eq!(names.len(), files, "{names:?}");
    assert!(!names.contains(&"test-ca.key".to_owned()));

    // Started again, it is the same lab: the certificates its clients have
    // still work, the key is there, and it says what it is again.
    let (before, master) = (read("clients/test-client-1.pem"), read("test-master.key"));
    let lab = folder.lab(&catalogue, "log_level: trace\n");
    let (server, said, mut log, port) = listening(lab);
    assert_eq!(read("clients/test-client-1.pem"), before);
    let mut client = connect(port, "client-1");
    client.get(key.unique_identifier).send().unwrap();
    stop(server, said, &mut log);
    notices(&log);
    let master = String::from_utf8(master).unwrap();
    assert!(!log.contains(master.trim()), "{log}");
    assert!(!log.contains(&*catalogue.config().password), "{log}");

    // A server that is not a lab does not open its catalogue, and a lab
    // does not open that of a server.
    let said = does_not_start(&folder, &folder.served(&catalogue));
    assert!(
        said.contains("with the plugin \"software, in a lab\""),
        "{said}"
    );
    let of_a_server = TestCatalogue::new();
    drop(of_a_server.open("software").unwrap());
    let lab = folder.lab(&of_a_server, "").output().unwrap();
    assert_eq!(lab.status.code(), Some(1));
    let said = String::from_utf8(lab.stderr).unwrap();
    assert!(said.contains("with the plugin \"software\""), "{said}");
}

#[test]
fn a_lab_file_has_nothing_of_what_the_lab_makes() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let refused = |lab: &mut Command, why: &str| {
        let output = lab.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains(why), "{said}");
    };
    for (more, why) in [
        ("clients: []\n", "clients: a lab makes its own"),
        ("plugin:\n  name: software\n", "plugin: a lab makes its own"),
        (
            "plugin:\n  name: acme\n  process:\n    socket: /run/a/b\n    user_id: 990\n",
            "plugin: a lab makes its own",
        ),
        // The bridge has its keys somewhere else, and a lab may use it.
        (
            "plugin:\n  name: kmip\n  settings:\n    host: 127.0.0.1\n",
            "plugin.settings: the settings of the KMIP bridge: \"server_ca_file\" is missing",
        ),
        ("colour: blue\n", "colour: is not a setting"),
    ] {
        refused(&mut folder.lab(&catalogue, more), why);
    }
    // Nor the files of its listener.
    let mut lab = folder.lab(&catalogue, "");
    let file = std::fs::read_to_string(folder.path.join("lab.yaml")).unwrap();
    let file = file.replace("listen:\n", "listen:\n  key_file: server.key\n");
    folder.write("lab.yaml", &file, 0o644);
    refused(&mut lab, "listen.key_file: is not a setting");
}

/// `health` says whether a server attends, not whether a port is open, and
/// leaves no line in the log of the server.
#[test]
fn health_is_a_server_that_attends_and_not_a_port_that_is_open() {
    let health = |address: &str| {
        let program = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let output = { program }.args(["health", address]).output().unwrap();
        output.status.code()
    };
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let quiet = folder.served(&catalogue).replace("trace", "info");
    let (server, said, mut log, port) = folder.start(&quiet);
    let before = log.len();
    assert_eq!(health(&format!("127.0.0.1:{port}")), Some(0));
    // A connection that does say something and is refused has its line.
    let anybody = TlsConfig::new().ca_pem(folder.authority.pem());
    let anybody = Client::builder("127.0.0.1").port(port).tls(anybody);
    let refused = anybody
        .connect()
        .and_then(|mut client| client.discover_versions().send().map(drop));
    // By TLS: no KMIP answer came.
    assert!(!matches!(refused, Ok(()) | Err(Error::Server { .. })));
    stop(server, said, &mut log);
    // The first comparison with the backend may end before or after.
    let lines = log[before..].lines();
    let lines: Vec<&str> = lines.filter(|line| !line.contains("agree")).collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0].contains("handshake failed"), "{log}");
    assert!(lines[1].contains("stopped"), "{log}");

    // Nobody there, somebody who never answers, and no address at all.
    assert_eq!(health(&format!("127.0.0.1:{port}")), Some(1));
    let hangs = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    assert_eq!(health(&hangs.local_addr().unwrap().to_string()), Some(1));
    assert_eq!(health("localhost"), Some(1));
    // Another program, which speaks first.
    let speaks = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = speaks.local_addr().unwrap().to_string();
    let speaker = std::thread::spawn(move || {
        let (mut client, _) = speaks.accept().unwrap();
        client.write_all(b"SSH-2.0-another\r\n").unwrap();
        client
    });
    assert_eq!(health(&address), Some(1));
    speaker.join().unwrap();
}

/// No command reads a secret while another process of its user could read
/// its memory: a process whose memory is not dumped is of root in `/proc`.
#[test]
#[cfg(target_os = "linux")]
fn the_memory_is_closed_before_the_file_is_read() {
    use std::os::unix::fs::MetadataExt;
    let folder = Folder::new();
    // Nobody writes in it: the command waits where it opens the file.
    let file = folder.path.join("server.yaml");
    let made = Command::new("mkfifo").arg(&file).status().unwrap();
    assert!(made.success());
    for command in ["validate", "run", "check-plugin"] {
        let mut server = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let server = server.arg(command).arg(&file).stderr(Stdio::null());
        let server = Running(server.spawn().unwrap());
        let memory = format!("/proc/{}/environ", server.id());
        let start = std::time::Instant::now();
        while std::fs::metadata(&memory).unwrap().uid() != 0 {
            assert!(start.elapsed().as_secs() < 5, "{command}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

#[test]
fn a_master_key_is_made_on_purpose_and_never_when_the_server_starts() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    let file = folder.path.join("master-1.key");
    let key = std::fs::read_to_string(&file).unwrap();
    assert_eq!(key.len(), 65);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // Made again over a file that is there: refused, and the file is as
    // it was.
    let again = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
    let again = { again }
        .arg("create-master-key")
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), key);
    let said = String::from_utf8(again.stdout).unwrap() + &String::from_utf8_lossy(&again.stderr);
    assert!(!said.contains(key.trim()), "{said}");

    // Without its master key the server does not start, and makes none.
    std::fs::remove_file(&file).unwrap();
    let said = does_not_start(&folder, &configuration);
    assert!(said.contains("the plugin software:"), "{said}");
    assert!(!file.exists());
    // Nor with one that others can read.
    folder.write("master-1.key", &key, 0o644);
    let said = does_not_start(&folder, &configuration);
    assert!(said.contains("the plugin software:"), "{said}");
    assert!(!said.contains(key.trim()), "{said}");
}

/// The bridge is a plugin of this program. Its files are taken from the
/// folder of the configuration, its settings are checked without them, and
/// a server that cannot reach the other one does not start.
#[test]
fn the_bridge_is_a_plugin_by_its_name() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let file = folder.served(&catalogue);
    let (start, rest) = file.split_once("plugin:\n").unwrap();
    let end = &rest[rest.find("log_level:").unwrap()..];
    let with =
        |settings: &str| format!("{start}plugin:\n  name: kmip\n  settings:\n{settings}{end}");
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let settings = format!(
        "    host: 127.0.0.1\n    port: {port}\n    server_ca_file: clients-ca.pem\n    \
         certificate_file: server.pem\n    key_file: server.key\n"
    );
    assert_eq!(folder.validate(&with(&settings)), None);
    folder.refused(
        &with("    host: 127.0.0.1\n"),
        "plugin.settings: the settings of the KMIP bridge: \"server_ca_file\" is missing",
    );
    folder.refused(
        &with(&format!("{settings}    verify: false\n")),
        "plugin.settings: the settings of the KMIP bridge: \"verify\" is not a setting",
    );

    let said = does_not_start(&folder, &with(&settings));
    assert!(said.contains("the plugin kmip: Unavailable:"), "{said}");
    let missing = settings.replace("server.key", "nobody.key");
    let said = does_not_start(&folder, &with(&missing));
    assert!(said.contains("the plugin kmip: BadSettings:"), "{said}");
}

#[test]
fn the_plugin_and_the_journal_are_settings_like_any_other() {
    let folder = Folder::new();
    let valid = folder.configuration();
    let without = |from: &str, to: &str| {
        let (start, end) = (valid.find(from).unwrap(), valid.find(to).unwrap());
        format!("{}{}", &valid[..start], &valid[end..])
    };
    folder.refused(&without("plugin:", "log_level:"), "plugin: is missing");
    folder.refused(
        &valid.replace("name: software", "name: hsm"),
        "plugin.name: this server has no such plugin",
    );
    folder.refused(
        &valid.replace("  name: software\n", ""),
        "plugin.name: is missing",
    );
    // The settings are the plugin's to check, and the error names them.
    let no_settings = without("  settings:", "log_level:");
    folder.refused(
        &no_settings,
        "plugin.settings: the settings of the software plugin: \"master_keys\" is missing",
    );
    folder.refused(
        &valid.replace("seal_with: 1", "seal_with: 2"),
        "plugin.settings:",
    );
    let unknown = valid.replace("    seal_with: 1\n", "    seal_with: 1\n    colour: blue\n");
    folder.refused(
        &unknown,
        "plugin.settings: the settings of the software plugin: \"colour\" is not a setting",
    );
    let text = valid.replace("number: 1", "number: \"1\"");
    folder.refused(&text, "plugin.settings:");
    folder.refused(
        &valid.replace("plugin:\n", "plugin:\n  colour: blue\n"),
        "plugin.colour: is not a setting",
    );

    for (block, setting) in [
        ("plugin", "timeout_seconds"),
        ("journal", "interval_seconds"),
        ("journal", "look_for_seconds"),
        ("compare", "confirm_after_seconds"),
    ] {
        let with = |value: &str| match block {
            "plugin" => valid.replace("plugin:\n", &format!("plugin:\n  {setting}: {value}\n")),
            _ => format!("{valid}{block}:\n  {setting}: {value}\n"),
        };
        assert_eq!(folder.validate(&with("7")), None);
        for wrong in ["0", "-1", "1.5", "soon", "86401"] {
            folder.refused(
                &with(wrong),
                &format!("{block}.{setting}: must be a whole number"),
            );
        }
    }
    let later = |value: &str| {
        let written = format!("plugin:\n  may_destroy_later: {value}\n");
        valid.replace("plugin:\n", &written)
    };
    assert_eq!(folder.validate(&later("true")), None);
    folder.refused(
        &later("7"),
        "plugin.may_destroy_later: must be true or false",
    );
    folder.refused(
        &format!("{valid}journal:\n  colour: blue\n"),
        "journal.colour: is not a setting",
    );
    let every = |value: &str| format!("{valid}compare:\n  interval_seconds: {value}\n");
    assert_eq!(folder.validate(&every("2678400")), None);
    for wrong in ["0", "2678401"] {
        let named = "compare.interval_seconds: must be a whole number";
        folder.refused(&every(wrong), named);
    }
    // A *Lease Time* is an Interval of KMIP: thirty-two bits.
    let leased = |value: &str| format!("{valid}objects:\n  lease_time_seconds: {value}\n");
    assert_eq!(folder.validate(&leased("60")), None);
    folder.refused(
        &leased("4294967296"),
        "objects.lease_time_seconds: must be a whole number",
    );
    let named = |value: &str| format!("{valid}locate:\n  maximum_attributes: {value}\n");
    assert_eq!(folder.validate(&named("200")), None);
    folder.refused(
        &named("201"),
        "locate.maximum_attributes: must be a whole number",
    );
    let defaults = |value: &str| format!("{valid}objects:\n  set_defaults: {value}\n");
    assert_eq!(folder.validate(&defaults("true")), None);
    folder.refused(
        &defaults("1"),
        "objects.set_defaults: must be true or false",
    );
    for setting in ["max_attributes", "max_attribute_bytes"] {
        let with = |value: &str| format!("{valid}objects:\n  {setting}: {value}\n");
        assert_eq!(folder.validate(&with("7")), None);
        folder.refused(
            &with("0"),
            &format!("objects.{setting}: must be a whole number"),
        );
    }
    for (setting, most) in [
        ("max_bytes", "4294967296"),
        ("idle_timeout_seconds", "86401"),
        ("max_per_client", "65537"),
    ] {
        let with = |value: &str| format!("{valid}streams:\n  {setting}: {value}\n");
        assert_eq!(folder.validate(&with("7")), None);
        for wrong in ["0", most] {
            let named = format!("streams.{setting}: must be a whole number");
            folder.refused(&with(wrong), &named);
        }
    }
    let largest = |value: &str| format!("{valid}key_pairs:\n  rsa_max_bits: {value}\n");
    // The largest the server reads.
    assert_eq!(folder.validate(&largest("8192")), None);
    folder.refused(
        &largest("8193"),
        "key_pairs.rsa_max_bits: must be a whole number",
    );
    let sha1 = |value: &str| format!("{valid}signatures:\n  verify_sha1: {value}\n");
    for right in ["true", "false"] {
        assert_eq!(folder.validate(&sha1(right)), None);
    }
    for wrong in ["1", "yes", "\"true\"", "[true]"] {
        folder.refused(
            &sha1(wrong),
            "signatures.verify_sha1: must be true or false",
        );
    }
    let more = |of: &str, value: &str| format!("{valid}{of}: {value}\n");
    for (of, setting, right, wrong, must) in [
        ("hash", "sha1", "false", "1", "true or false"),
        ("hash", "md5", "true", "yes", "true or false"),
        (
            "random",
            "max_bytes",
            "1048576",
            "1048577",
            "a whole number",
        ),
        ("random", "max_bytes", "1", "0", "a whole number"),
    ] {
        let with = |value: &str| more(of, &format!("\n  {setting}: {value}"));
        assert_eq!(folder.validate(&with(right)), None);
        folder.refused(&with(wrong), &format!("{of}.{setting}: must be {must}"));
    }
}

#[test]
fn anything_else_on_the_command_line_is_how_to_use_it() {
    for arguments in [
        vec![],
        vec!["run"],
        vec!["serve", "a.yaml"],
        vec!["run", "a", "b"],
        vec!["create-master-key"],
        vec!["lab", "lab.yaml"],
        vec!["health"],
        vec!["status"],
        vec!["compare"],
        vec!["metrics"],
        vec!["hash-password", "a password"],
        vec!["key", "adopt"],
        vec!["tenant", "add", "a.yaml"],
        vec!["tenant", "remove", "socket"],
        vec!["check-plugin"],
        vec!["audit", "verify"],
        vec!["audit", "a.yaml"],
    ] {
        let server = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let output = { server }.args(&arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).starts_with("usage: kmipkit-server"));
    }
}

// --- A plugin in a process of its own ----------------------------------------------

/// Where [`plugin_process`] listens.
const SOCKET: &str = "KMIPKIT_SERVER_TEST_SOCKET";
/// Which plugin it is: the software one, unless this says `fake`.
const PLUGIN: &str = "KMIPKIT_SERVER_TEST_PLUGIN";

/// Not a test: a plugin in a process of its own, made with the library its
/// author would use, for the tests below, which run this same program and
/// ask for this alone.
#[test]
#[ignore = "it is the plugin process of other tests, and ends when it is told"]
fn plugin_process() {
    let socket = std::env::var_os(SOCKET).expect("the path of the socket");
    let me = rustix::process::geteuid().as_raw();
    let place = kmipkit_plugin_process::Place::new(socket, me).unwrap();
    match std::env::var(PLUGIN).as_deref() {
        Ok("fake") => kmipkit_plugin_process::serve(kmipkit_plugin_fake::FakePlugin::new(), &place),
        // The fake, which says that it is this one of several.
        Ok(name) if name.starts_with("fake ") => {
            let mut capabilities = kmipkit_plugin_fake::FakePlugin::full_capabilities();
            capabilities.identity = Some(name.to_owned()).filter(|name| name != "fake nobody");
            let plugin = kmipkit_plugin_fake::FakePlugin::new();
            kmipkit_plugin_process::serve(plugin.with_capabilities(capabilities), &place)
        }
        _ => kmipkit_plugin_process::serve(kmipkit_plugin_software::SoftwarePlugin, &place),
    }
    .unwrap();
}

/// The program of that process, as the lab starts one: it takes `--socket`
/// and what follows.
fn program(folder: &Folder, plugin: &str) {
    let test = std::env::current_exe().unwrap();
    let script = format!(
        "#!/bin/sh\n[ \"$1\" = --socket ] && [ \"$3\" = --server-user ] || exit 9\n\
         {SOCKET}=\"$2\" {PLUGIN}={plugin} exec '{}' --ignored --exact plugin_process\n",
        test.display()
    );
    folder.write(plugin, &script, 0o700);
}

/// A private folder in `/tmp`, because the path of a socket is short.
struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Place {
        let folder = PathBuf::from(format!("/tmp/kmipkit-{name}-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
        Place(folder)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("plugin.sock")
    }

    /// Starts the plugin, and waits until it listens.
    fn plugin(&self, name: &str) -> Running {
        std::fs::remove_file(self.socket()).ok();
        let plugin = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "plugin_process"])
            .env(SOCKET, self.socket())
            .env(PLUGIN, name)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let plugin = Running(plugin);
        let start = std::time::Instant::now();
        while !self.socket().exists() {
            assert!(start.elapsed().as_secs() < 20, "the plugin does not listen");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        plugin
    }

    /// This configuration, with its plugin in the process of this place. A
    /// path in its settings is for another process: it is whole.
    fn process(&self, folder: &Folder, configuration: &str) -> String {
        let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&self.0).unwrap());
        let process = format!(
            "  name: software\n  process:\n    socket: {}\n    user_id: {me}\n",
            self.socket().display()
        );
        let key = folder.path.join("master-1.key");
        configuration
            .replace("  name: software\n", &process)
            .replace("file: master-1.key", &format!("file: {}", key.display()))
    }

    /// The same, with the fake plugin, which takes `{}`: nothing of the
    /// software one.
    fn fake(&self, folder: &Folder, configuration: &str) -> String {
        let served = self.process(folder, configuration);
        let (before, settings) = served.split_once("  settings:\n").unwrap();
        let rest = settings.lines().skip_while(|line| line.starts_with("    "));
        let rest: String = rest.map(|line| format!("{line}\n")).collect();
        let configuration = format!("{before}  settings: {{}}\n{rest}");
        configuration.replace("name: software", "name: fake")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// The whole of it, with a client at one end and a process that is killed
/// at the other: what the client is told, and that a key made before is
/// good after.
#[test]
fn a_plugin_in_another_process_is_killed_and_comes_back() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let place = Place::new("process");
    let configuration = place.process(&folder, &folder.served(&catalogue));
    let configuration = format!("{configuration}journal:\n  interval_seconds: 1\n");
    let said = does_not_start(&folder, &configuration);
    assert!(said.contains("the plugin software:"), "{said}");

    let plugin = place.plugin("software");
    let (server, said, mut log, port) = folder.start(&configuration);
    // The kernel gives what a process that has no core dumps is to root.
    let status = std::fs::metadata(format!("/proc/{}/environ", server.id())).unwrap();
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&status), 0);
    let mut client = connect(&folder, port);
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let create = |client: &mut Client| {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let created = key.cryptographic_usage_mask(usage).send();
        created.map(|created| created.unique_identifier)
    };
    let before = create(&mut client).unwrap();

    drop(plugin);
    let refused = create(&mut client).unwrap_err();
    let Error::Server { reason, .. } = refused else {
        panic!("{refused}");
    };
    let reason = reason.and_then(|reason| reason.known());
    assert_eq!(reason, Some(ResultReason::ProtectionStorageUnavailable));
    // What the catalogue answers alone, it answers.
    client.get_attributes(before.clone()).send().unwrap();

    let _plugin = place.plugin("software");
    let start = std::time::Instant::now();
    while create(&mut client).is_err() {
        assert!(start.elapsed().as_secs() < 40, "it does not come back");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    client.get(before.clone()).send().unwrap();
    client.destroy(before).send().unwrap();
    stop(server, said, &mut log);

    for line in [
        "connected to the plugin software",
        "runs as the user of the server",
        "the connection with the plugin is lost",
        "the backend is down",
        "the backend is well again",
    ] {
        assert!(log.contains(line), "{line}: {log}");
    }
    let master = std::fs::read_to_string(folder.path.join("master-1.key")).unwrap();
    assert!(!log.contains(master.trim()), "{log}");
}

/// The settings of a plugin that name another backend, where every key would
/// look lost: the server does not start until its operator accepts that one, by
/// its name.
#[test]
fn a_server_does_not_start_with_another_backend() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let place = Place::new("which");
    let configuration = place.fake(&folder, &folder.served(&catalogue));
    let written = |name: &str| {
        let line = format!("  name: fake\n  backend: {name}\n");
        configuration.replace("  name: fake\n", &line)
    };
    let runs = |configuration: &str| {
        let (server, said, mut log, _) = folder.start(configuration);
        stop(server, said, &mut log);
        log
    };
    let plugin = place.plugin("fake north");
    let log = runs(&configuration);
    assert!(log.contains("the backend is \"fake north\""), "{log}");
    runs(&configuration);
    drop(plugin);

    let plugin = place.plugin("fake south");
    let said = does_not_start(&folder, &configuration);
    assert!(
        said.contains(
            "its keys are in the backend \"fake north\", and the plugin now has \"fake south\""
        ),
        "{said}"
    );
    assert!(said.contains("plugin.backend"), "{said}");
    // The name of another is no yes.
    let said = does_not_start(&folder, &written("fake west"));
    let both = "plugin.backend is \"fake west\", and the backend is \"fake south\"";
    assert!(said.contains(both), "{said}");
    let log = runs(&written("fake south"));
    assert!(log.contains("were in the backend \"fake north\""), "{log}");
    let line = "SELECT outcome FROM audit WHERE operation = 'Configuration'";
    let line: String = catalogue.client().query_one(line, &[]).unwrap().get(0);
    assert!(
        line.contains("\"fake south\" now, and were in \"fake north\""),
        "{line}"
    );
    runs(&configuration);
    drop(plugin);

    // One that does not say it is not another.
    let _plugin = place.plugin("fake nobody");
    let log = runs(&configuration);
    assert!(log.contains("nobody looks whether it is that one"), "{log}");
    let said = does_not_start(&folder, &written("fake south"));
    assert!(said.contains("does not say which one it is"), "{said}");
}

/// The keys a backend had, given to a client by whoever runs the server.
#[test]
fn the_keys_the_backend_had_are_adopted_when_asked() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let place = Place::new("adopt");
    let _plugin = place.plugin("fake");
    let served = folder.served(&catalogue) + "status_socket: s\n";
    let configuration = place.fake(&folder, &served);
    let (server, said, mut log, port) = folder.start(&configuration);
    let adopt = |arguments: &[&str]| {
        let mut program = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let program = program.args(["key", "adopt"]).arg(folder.path.join("s"));
        let output = program.args(arguments).output().unwrap();
        let said = String::from_utf8(output.stdout).unwrap();
        (output.status.code(), said)
    };
    let mut client = connect(&folder, port);
    let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
    let key = key.cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT);
    let id = key.send().unwrap().unique_identifier.to_string();
    // The catalogue forgets it: from here on, only the backend knows.
    let mut sql = catalogue.client();
    sql.batch_execute("DELETE FROM attributes; DELETE FROM objects")
        .unwrap();

    let (code, text) = adopt(&["--owner", "nobody"]);
    assert_eq!(code, Some(4), "{text}");
    assert_eq!(
        text,
        "not done to the end: no client is called \"nobody\"\n"
    );
    let owner = sql.query_one(
        "SELECT client FROM audit WHERE client IS NOT NULL LIMIT 1",
        &[],
    );
    let owner: String = owner.unwrap().get(0);
    let (code, text) = adopt(&["--owner", &owner]);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.starts_with(&format!("would be adopted: {id}: ")),
        "{text}"
    );
    assert!(
        text.ends_with("Nothing was changed: --apply does it\n"),
        "{text}"
    );
    client.get_attributes(id.clone()).send().unwrap_err();
    let (code, text) = adopt(&["--owner", &owner, "--apply", "--key", &id, "--key", "other"]);
    assert_eq!(code, Some(3), "{text}");
    assert!(
        text.contains("no key of the backend is called \"other\""),
        "{text}"
    );
    client.get_attributes(id.clone()).send().unwrap();
    let (code, text) = adopt(&["--owner", &owner, "--apply"]);
    assert_eq!(code, Some(0), "{text}");
    let end = "done: 1 keys of the backend: 1 of an object already, 0 adopted, 0 left out\n";
    assert_eq!(text, end);
    client.destroy(id).send().unwrap();
    stop(server, said, &mut log);
    assert!(
        log.contains("WARN  1 keys the backend had are objects of"),
        "{log}"
    );
    assert_eq!(adopt(&["--owner", &owner]).0, Some(4), "nobody to ask");
}

#[test]
fn where_a_plugin_is_can_only_be_the_path_of_a_socket() {
    let folder = Folder::new();
    let place = |lines: &str| {
        let process = format!("  name: acme\n  process:\n{lines}");
        folder
            .configuration()
            .replace("  name: software\n", &process)
    };
    // Neither its name nor its settings are the server's to know.
    let valid = "    socket: /run/kmipkit-acme/plugin.sock\n    user_id: 990\n";
    assert_eq!(folder.validate(&place(valid)), None);
    // How far the server goes with it, which is for such a plugin alone.
    let colons = ["5F"; 32].join(":");
    let limits = [
        ("max_message_bytes", "1073741824", "1073741825"),
        ("max_concurrent", "1024", "0"),
        ("libraries_sha256", &*format!("[\"{colons}\"]"), "[5F]"),
        ("libraries_sha256", &*format!("[{}]", "5f".repeat(32)), "[]"),
        ("libraries_sha256", &*format!("[{}]", "05".repeat(32)), "5F"),
    ];
    for (setting, right, wrong) in limits {
        let with = |value| place(&format!("{valid}  {setting}: {value}\n"));
        assert_eq!(folder.validate(&with(right)), None);
        folder.refused(&with(wrong), &format!("plugin.{setting}: "));
        let software = format!("  name: software\n  {setting}: {right}\n");
        let inside = folder.configuration();
        let inside = inside.replace("  name: software\n", &software);
        let why = format!("plugin.{setting}: is for a plugin in a process of its own");
        folder.refused(&inside, &why);
    }
    for (lines, said) in [
        ("    user_id: 990\n", "plugin.process.socket: is missing"),
        (
            "    socket: /run/acme/plugin.sock\n",
            "plugin.process.user_id: is missing",
        ),
        (
            "    socket: /run/acme/plugin.sock\n    user_id: acme\n",
            "plugin.process.user_id: must be a whole number",
        ),
        (
            "    socket: plugin.sock\n    user_id: 990\n",
            "plugin.process: socket:",
        ),
        (
            "    socket: 127.0.0.1:9000\n    user_id: 990\n",
            "plugin.process: socket:",
        ),
        (
            "    socket: /run/acme/plugin.sock\n    user_id: 65534\n",
            "plugin.process: user_id:",
        ),
        (
            "    address: 127.0.0.1:9000\n    socket: /run/acme/p.sock\n    user_id: 990\n",
            "plugin.process.address: is not a setting",
        ),
    ] {
        folder.refused(&place(lines), said);
    }
}

/// The whole contract through the socket: every check, and none skipped.
#[test]
fn a_plugin_in_another_process_passes_the_checker() {
    let folder = Folder::new();
    let check = |file: &str| {
        folder.write("plugin.yaml", file, 0o644);
        let mut check = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let check = check
            .arg("check-plugin")
            .arg(folder.path.join("plugin.yaml"));
        let output = check.output().unwrap();
        let said = |output| String::from_utf8(output).unwrap();
        (
            output.status.code(),
            said(output.stdout),
            said(output.stderr),
        )
    };

    // One that runs already.
    let place = Place::new("check");
    let _plugin = place.plugin("fake");
    let me = rustix::process::geteuid().as_raw();
    let process = format!(
        "  process:\n    socket: {}\n    user_id: {me}\n",
        place.socket().display()
    );
    let (code, report, said) = check(&format!("plugin:\n  name: fake\n{process}"));
    assert_eq!(code, Some(0), "{report}{said}");
    assert!(
        report.contains(" 0 failed, 0 not declared, 5 not tried"),
        "{report}"
    );

    // The limits of the file are those it is held to.
    let sum = "05".repeat(32);
    for (limit, why) in [
        (
            format!("libraries_sha256: [{sum}]"),
            "it says it has loaded no library of others",
        ),
        (
            "max_message_bytes: 4096".to_owned(),
            "the max_message_bytes of the plugin is 1048576, and the server goes to 4096",
        ),
    ] {
        let (_, report, said) = check(&format!("plugin:\n  name: fake\n{process}  {limit}\n"));
        assert!(format!("{report}{said}").contains(why), "{report}{said}");
    }

    // One it starts, which is not running afterwards.
    program(&folder, "fake");
    let (code, report, said) = check("plugin:\n  name: fake\n  program: fake\n");
    assert_eq!(code, Some(0), "{report}{said}");
    assert!(
        report.contains(" 0 failed, 0 not declared, 5 not tried"),
        "{report}"
    );
    let (_, id) = said.split_once("as the process ").unwrap();
    let (id, _) = id.split_once(':').unwrap();
    assert!(!PathBuf::from(format!("/proc/{id}")).exists());

    // The same report for a machine, in a file.
    let json = folder.path.join("report.json");
    let mut again = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
    let again = again
        .arg("check-plugin")
        .arg(folder.path.join("plugin.yaml"))
        .arg("--json")
        .arg(&json)
        .args(["--endurance", "2"]);
    let output = again.output().unwrap();
    let (report, said) = (output.stdout, output.stderr);
    let (report, said) = (
        String::from_utf8_lossy(&report),
        String::from_utf8_lossy(&said),
    );
    assert_eq!(output.status.code(), Some(0), "{report}{said}");
    let json = std::fs::read_to_string(json).unwrap();
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["plugin"]["name"], "fake");
    // All but the one that asks for a backend that goes away.
    assert_eq!(json["totals"]["passed"], 21, "{json}");
    assert_eq!(json["checks"][18]["outcome"], "not_tried");
    // What was measured is the plugin, and not this program.
    let measured = json["checks"][19]["notes"][0].as_str().unwrap();
    assert!(
        measured.contains("files that it lets nobody count"),
        "{measured}"
    );
    assert_eq!(json["no_check_failed"], true);

    // What does not pass, and what does not start.
    let (code, report, said) =
        check("plugin:\n  name: fake\n  program: fake\n  settings:\n    color: blue\n");
    assert_eq!(code, Some(1), "{report}{said}");
    assert!(report.contains("\n0 passed, "), "{report}");
    let (code, _, said) = check("plugin:\n  name: other\n  program: fake\n");
    assert_eq!(code, Some(1));
    assert!(
        said.contains("the plugin that is there is \"fake\""),
        "{said}"
    );
    folder.write("ends", "#!/bin/sh\nexit 3\n", 0o700);
    let (code, _, said) = check("plugin:\n  name: fake\n  program: ends\n");
    assert_eq!(code, Some(1));
    assert!(said.contains("it ended before it listened"), "{said}");
}

/// The lab starts the plugin and ends it, with the master key of the lab in
/// that process.
#[test]
fn a_lab_starts_the_program_of_a_plugin_and_ends_it() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    program(&folder, "software");
    let plugin = "plugin:\n  name: software\n  program: software\n";
    // A temporary folder that is a symbolic link, as that of macOS.
    let (place, mut lab) = (Place::new("tmp"), folder.lab(&catalogue, plugin));
    let real = place.0.join("real");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, place.0.join("link")).unwrap();
    lab.env("TMPDIR", place.0.join("link"));
    let (server, said, mut log, port) = listening(lab);
    let folders = || std::fs::read_dir(&real).unwrap().count();
    assert_eq!(folders(), 1);
    let of = folder.path.join("lab/clients");
    let tls = TlsConfig::new()
        .ca_file(of.join("test-ca.pem"))
        .identity_files(of.join("test-client-1.pem"), of.join("test-client-1.key"));
    let client = Client::builder("127.0.0.1").port(port).tls(tls);
    let mut client = client.version(Version::V2_1).connect().unwrap();
    let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
    let usage = CryptographicUsageMask::ENCRYPT;
    let key = key.cryptographic_usage_mask(usage).send().unwrap();
    client.get(key.unique_identifier).send().unwrap();
    stop(server, said, &mut log);
    assert!(log.contains("the plugin was started here, as the process"));
    assert!(log.contains("connected to the plugin software"), "{log}");
    assert!(!log.contains("ERROR"), "{log}");
    assert_eq!(folders(), 0);

    // A server that is not a lab starts no plugin.
    let configuration = folder.configuration();
    let configuration = configuration.replace("plugin:\n", "plugin:\n  program: software\n");
    folder.refused(&configuration, "plugin.program: is not a setting");
}

/// Each side has its own table of the calls, because they are under two
/// licences: which change something, and which answer with data. A change that
/// the plugin takes for a read would be cut half way when it is told to stop.
#[test]
fn both_sides_of_the_socket_say_the_same_of_each_call() {
    let server = include_str!("../../kmipkit-server-grpc/src/remote.rs");
    let plugin = include_str!("../../../contract/kmipkit-plugin-process/src/session.rs");
    // rpc!("CreateKey", true, false)
    let mut of_the_server: Vec<_> = server
        .split("= rpc!(")
        .skip(1)
        .map(|rest| {
            let (call, _) = rest.split_once(')').unwrap();
            let call: Vec<_> = call.split(',').map(str::trim).collect();
            let kind = match (call[1], call[2]) {
                ("true", "false") => "Changes",
                ("false", "true") => "Gives",
                ("false", "false") => "Reads",
                other => panic!("{other:?}"),
            };
            (call[0].trim_matches('"'), kind)
        })
        // These have no kind in the plugin: they are not about keys.
        .filter(|(name, _)| !["Open", "Close", "Capabilities", "Health"].contains(name))
        .collect();
    // call!(Changes CreateKeyRequest CreateKeyReply, ...)
    let mut of_the_plugin: Vec<_> = plugin
        .split("call!(")
        .skip(1)
        .map(|rest| {
            let mut words = rest.split_whitespace();
            let (kind, request) = (words.next().unwrap(), words.next().unwrap());
            (request.strip_suffix("Request").unwrap(), kind)
        })
        .collect();
    of_the_server.sort();
    of_the_plugin.sort();
    assert!(of_the_server.len() > 10);
    assert_eq!(of_the_server, of_the_plugin);
}

#[test]
fn a_server_whose_log_is_on_a_full_disk_goes_on() {
    let folder = Folder::new();
    program(&folder, "fake");
    folder.write(
        "plugin.yaml",
        "plugin:\n  name: fake\n  program: fake\n",
        0o644,
    );
    let full = std::fs::File::options().write(true).open("/dev/full");
    let mut check = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
    let check = check
        .arg("check-plugin")
        .arg(folder.path.join("plugin.yaml"));
    let output = check.stderr(full.unwrap()).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
}

/// A program that was built without the console says so of a file that has it,
/// and does not pass it over.
#[test]
#[cfg(not(feature = "console"))]
fn a_program_without_the_console_refuses_a_file_that_has_it() {
    let folder = Folder::new();
    let file = folder.configuration() + "console:\n  address: 127.0.0.1:0\n";
    folder.refused(&file, "console: this program was built without it");
    let client = "    console: look\n    operations: ";
    let file = folder.configuration().replace("    operations: ", client);
    folder.refused(&file, "clients[0].console: needs the block console");
}

/// The program with its console, whose page is that of `tests/console`:
/// `KMIPKIT_SERVER_CONSOLE_DIST=<this folder>/console cargo test --features console`.
#[cfg(feature = "console")]
mod console {
    use openssl::pkcs12::Pkcs12;
    use openssl::ssl::SslStream;
    use serde_json::{Value, json};

    use super::*;

    const PASSWORD: &str = "a password nobody else has";
    const PAGE: &str = include_str!("console/index.html");

    /// What a browser has: a certificate, and the authority it trusts.
    type Certificate = (X509, openssl::pkey::PKey<openssl::pkey::Private>, X509);

    fn of(identity: &Identity, folder: &Folder) -> Certificate {
        let key = openssl::pkey::PKey::private_key_from_pem(&identity.key_pem()).unwrap();
        let certificate = X509::from_pem(&identity.certificate_pem()).unwrap();
        let authority = X509::from_pem(&folder.authority.pem()).unwrap();
        (certificate, key, authority)
    }

    fn open(port: u16, (certificate, key, authority): &Certificate) -> SslStream<TcpStream> {
        let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
        tls.cert_store_mut().add_cert(authority.clone()).unwrap();
        tls.set_certificate(certificate).unwrap();
        tls.set_private_key(key).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        tcp.set_nodelay(true).unwrap();
        tls.build().connect("127.0.0.1", tcp).unwrap()
    }

    /// The head and the body of what this is answered, or nothing.
    fn ask(
        connection: &mut SslStream<TcpStream>,
        (method, path): (&str, &str),
        more: &str,
        body: &str,
    ) -> Option<(String, String)> {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-KMIPKit-Console: 1\r\n\
             Origin: https://127.0.0.1\r\nContent-Type: application/json\r\n{more}\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        connection.write_all(request.as_bytes()).ok()?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            connection.read_exact(&mut byte).ok()?;
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "));
        let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
        connection.read_exact(&mut body).ok()?;
        Some((head, String::from_utf8(body).unwrap()))
    }

    const SESSION: &str = "/api/v1/session";

    /// Signs in: the session, and the header with its cookie.
    fn sign_in(
        connection: &mut SslStream<TcpStream>,
        user: &str,
        password: &str,
    ) -> (Value, String) {
        let body = json!({ "user": user, "password": password }).to_string();
        let (head, body) = ask(connection, ("POST", SESSION), "", &body).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}{body}");
        let (_, cookie) = head.split_once("Set-Cookie: ").unwrap();
        let cookie = cookie.split(';').next().unwrap();
        (
            serde_json::from_str(&body).unwrap(),
            format!("Cookie: {cookie}\r\n"),
        )
    }

    fn port(log: &str) -> u16 {
        let (_, port) = log
            .split_once("the console is at https://127.0.0.1:")
            .expect(log);
        port.split('/').next().unwrap().parse().unwrap()
    }

    /// The lines of the audit trail of the console: who, what and how it went.
    fn trail(catalogue: &TestCatalogue) -> Vec<String> {
        let rows = catalogue.client().query(
            "SELECT client, user_name, operation, outcome FROM audit \
             WHERE door = 'console json' ORDER BY seq",
            &[],
        );
        let rows = rows.unwrap();
        let rows = rows.iter().map(|row| {
            let columns: Vec<String> = (0..4).map(|column| row.get(column)).collect();
            columns.join(" ")
        });
        rows.collect()
    }

    /// `configuration`, with the console open for the client of the tests.
    fn with_console(configuration: &str) -> String {
        let hash = hash_of(PASSWORD);
        let client = format!(
            "    console: change\n    users:\n      - name: ana\n        password_hash: {hash}\n    operations: "
        );
        configuration.replacen("    operations: ", &client, 1)
            + "console:\n  address: 127.0.0.1:0\n"
    }

    /// It shows what every tenant has (decision 0089, point 21).
    #[test]
    fn a_client_of_a_tenant_may_not_have_the_console() {
        let folder = Folder::new();
        let file = with_console(&folder.configuration());
        let of = |tenant: &str| {
            let client = format!("    tenant: {tenant}\n    console: change\n");
            file.replacen("    console: change\n", &client, 1)
        };
        folder.refused(&of("acme"), "clients[0].console: the client is of a tenant");
        assert_eq!(folder.validate(&of("default")), None);
    }

    #[test]
    fn a_lab_has_a_console_and_says_how_it_is_opened() {
        let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
        let lab = folder.lab(
            &catalogue,
            "console:\n  address: 127.0.0.1:0\nlog_level: trace\n",
        );
        let (server, said, mut log, _) = listening(lab);
        let made = folder.path.join("lab/clients").canonicalize().unwrap();
        for file in ["test-administrator.p12", "test-console-password"] {
            assert!(
                log.contains(&made.join(file).display().to_string()),
                "{log}"
            );
            let mode = std::fs::metadata(made.join(file))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{file}");
        }
        let password = std::fs::read_to_string(made.join("test-console-password")).unwrap();
        let archive = std::fs::read(made.join("test-administrator.p12")).unwrap();
        let archive = Pkcs12::from_der(&archive)
            .unwrap()
            .parse2(&password)
            .unwrap();
        let authority = archive.ca.unwrap().into_iter().next().unwrap();
        let browser = (archive.cert.unwrap(), archive.pkey.unwrap(), authority);

        let mut connection = open(port(&log), &browser);
        let (head, page) = ask(&mut connection, ("GET", "/objects"), "", "").unwrap();
        assert!(head.contains("Content-Type: text/html"), "{head}");
        assert_eq!(page, PAGE);
        let script = ("GET", "/assets/index-T3stT3st.js");
        let (head, _) = ask(&mut connection, script, "", "").unwrap();
        assert!(head.contains("immutable"), "{head}");
        let (session, cookie) = sign_in(&mut connection, "operator", &password);
        assert_eq!(session["client"]["name"], "administrator");
        // The client may, and this lab does not let its console.
        assert_eq!(session["may"], json!(["look"]));
        let notices = session["notices"].to_string();
        assert!(notices.contains("NOT FOR PRODUCTION") && notices.contains("THIS IS A LAB"));
        assert_eq!(session["product"]["name"], "KMIPKit-Server");
        // How it is: with no line, as the next lines say.
        let status = ("GET", "/api/v1/status");
        let (_, status) = ask(&mut connection, status, &cookie, "").unwrap();
        let status: Value = serde_json::from_str(&status).unwrap();
        assert_eq!(status["can_serve"], true, "{status}");
        assert_eq!(status["restored"], json!(null));
        let signed = trail(&catalogue);
        assert_eq!(signed, ["administrator operator console: signIn success"]);
        stop(server, said, &mut log);
        // What ends it is written too, before the server is gone.
        let ended = "administrator operator console: endSession server_stopped";
        assert_eq!(trail(&catalogue)[1..], [ended.to_owned()]);
        let token = cookie.split_once('=').unwrap().1.trim();
        assert!(!log.contains(&password) && !log.contains(token), "{log}");
        assert!(!trail(&catalogue).join("").contains(&password));

        // The same lab has the same password, and one whose certificates are
        // made again has another.
        let how = |lab: Command| {
            let (server, said, mut log, _) = listening(lab);
            stop(server, said, &mut log);
            std::fs::read_to_string(made.join("test-console-password")).unwrap()
        };
        let more = "console:\n  address: 127.0.0.1:0\n";
        assert_eq!(how(folder.lab(&catalogue, more)), password);
        std::fs::remove_file(made.join("test-client-1.pem")).unwrap();
        assert_ne!(how(folder.lab(&catalogue, more)), password);
    }

    #[test]
    fn the_file_opens_the_console_and_takes_it_away() {
        let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
        let file = with_console(&folder.served(&catalogue));
        let file = format!("{file}  allow_changes: true\nmetrics:\n  address: 127.0.0.1:0\n");
        let (server, mut said, mut log, _) = folder.start(&file);
        let (_, metrics) = log
            .split_once("the metrics are at http://127.0.0.1:")
            .unwrap();
        let metrics = metrics.split('/').next().unwrap().parse().unwrap();
        let browser = of(&folder.lab, &folder);
        let mut connection = open(port(&log), &browser);
        let (session, cookie) = sign_in(&mut connection, "ana", PASSWORD);
        assert_eq!(session["may"], json!(["look", "change"]));
        let numbers = metrics_at(metrics);
        for line in [
            r#"kmipkit_console_requests_total{call="signIn",result="success"} 1"#,
            "kmipkit_console_sessions 1",
            "kmipkit_console_connections_open 1",
            "kmipkit_console_connections_limit 64",
            r#"kmipkit_console_connections_refused_total{reason="no_console"} 0"#,
            "kmipkit_connections_open 0",
        ] {
            assert!(
                numbers.lines().any(|said| said == line),
                "{line}: {numbers}"
            );
        }
        // With it open the page of the metrics has every one, and no other.
        assert_eq!(documented_metrics(), metric_types(&numbers));

        // The one node there is, and its line.
        let nodes = ("GET", "/api/v1/nodes");
        let (_, nodes) = ask(&mut connection, nodes, &cookie, "").unwrap();
        let nodes: Value = serde_json::from_str(&nodes).unwrap();
        assert_eq!(nodes["items"].as_array().unwrap().len(), 1, "{nodes}");
        assert_eq!(nodes["items"][0]["id"], nodes["this"]);

        // What the program is, and the numbers of its page.
        let mut looks = |path: &str| -> Value {
            let (_, said) = ask(&mut connection, ("GET", path), &cookie, "").unwrap();
            serde_json::from_str(&said).unwrap()
        };
        let what = looks("/api/v1/server");
        let at = |port: u16| json!(format!("127.0.0.1:{port}"));
        assert_eq!(what["addresses"]["console"], at(port(&log)));
        assert_eq!(what["addresses"]["metrics"], at(metrics));
        assert_eq!(
            (&what["in_lab"], &what["node"]["id"]),
            (&json!(false), &nodes["this"])
        );
        assert_eq!(looks("/api/v1/plugin")["name"], "software");
        let told = looks("/api/v1/metrics");
        let told = told["items"].as_array().unwrap().iter();
        let told = told.map(|one| (&one["name"], &one["type"]));
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let told = told.map(|(name, kind)| (text(name), text(kind))).collect();
        assert_eq!(documented_metrics(), told);

        // Read again: first no changes, and then no console.
        let less = file.replace("  allow_changes: true\n", "");
        folder.write("server.yaml", &less, 0o600);
        read_again(&server, &mut said, &mut log);
        assert!(log.contains("out: the console may change things"), "{log}");
        let (_, session) = ask(&mut connection, ("GET", SESSION), &cookie, "").unwrap();
        let session: Value = serde_json::from_str(&session).unwrap();
        assert_eq!(session["may"], json!(["look"]));
        folder.write(
            "server.yaml",
            &less.replace("    console: change\n", ""),
            0o600,
        );
        // With no audit trail to write it in the file is not taken: the
        // connection stays, and nobody is signed in on it.
        let mut sql = catalogue.client();
        sql.batch_execute("ALTER TABLE audit RENAME TO away")
            .unwrap();
        let line = read_again(&server, &mut said, &mut log);
        assert!(
            line.contains("cannot be written in the audit trail"),
            "{line}"
        );
        let (head, _) = ask(&mut connection, ("GET", SESSION), &cookie, "").unwrap();
        assert!(head.starts_with("HTTP/1.1 401 "), "{head}");
        sql.batch_execute("ALTER TABLE away RENAME TO audit")
            .unwrap();
        read_again(&server, &mut said, &mut log);
        let out = "out: client \"lab\" has the console, to change";
        assert!(log.contains(out), "{log}");
        assert!(ask(&mut connection, ("GET", SESSION), &cookie, "").is_none());
        stop(server, said, &mut log);
        assert!(!log.contains(PASSWORD));
        // Why it ended, though the server stopped a moment later.
        let lines = trail(&catalogue);
        let ended = [
            "lab ana console: signIn success",
            "lab ana console: endSession client_changed",
        ];
        assert_eq!(lines, ended);
        // The lines have their place in the chain, as any other.
        let (code, said) = audit_verify(&folder, &file, &[]);
        assert_eq!(code, Some(0), "{said}");
    }

    #[test]
    fn a_console_that_nobody_could_use_or_that_is_in_the_way_is_not_valid() {
        let folder = Folder::new();
        let valid = with_console(&folder.configuration());
        assert_eq!(folder.validate(&valid), None);
        let users = valid.find("    users:").unwrap()..valid.find("    operations: ").unwrap();
        let mut nobody = valid.clone();
        nobody.replace_range(users, "");
        folder.refused(&nobody, "clients[0].console: the client has no users");
        folder.refused(
            &valid.replace("console: change", "console: all"),
            "clients[0].console: is look or change",
        );
        folder.refused(
            &valid.replace("console:\n  address: 127.0.0.1:0\n", ""),
            "clients[0].console: needs the block console",
        );
        folder.refused(
            &valid.replace(
                "console:\n  address: 127.0.0.1:0\n",
                "console:\n  allow_changes: true\n",
            ),
            "console.address: is missing",
        );
        for (more, why) in [
            ("  colour: blue\n", "console.colour: is not a setting"),
            (
                "  allow_changes: 1\n",
                "console.allow_changes: must be true or false",
            ),
            (
                "  session_idle_seconds: 0\n",
                "console.session_idle_seconds: must be a whole number",
            ),
            (
                "  session_longest_seconds: 86401\n",
                "console.session_longest_seconds: must be a whole number",
            ),
            (
                "  session_longest_seconds: 60\n",
                "console.session_idle_seconds: is longer",
            ),
            (
                "  sessions_per_user: 101\n",
                "console.sessions_per_user: must be",
            ),
            ("  max_sessions: 0\n", "console.max_sessions: must be"),
            (
                "  max_sessions: 1\n",
                "console.max_sessions: must be 2 at least",
            ),
            (
                "  max_sessions: 4\n",
                "console.sessions_per_user: must be less than max_sessions",
            ),
            (
                "  sessions_per_user: 64\n",
                "console.sessions_per_user: must be less than max_sessions",
            ),
        ] {
            folder.refused(&format!("{valid}{more}"), why);
        }
        // The port of another door, whatever address each says.
        let at = |console: &str, listen: &str| {
            let file = valid.replacen("  address: 127.0.0.1:0\n", listen, 1);
            file.replace(
                "console:\n  address: 127.0.0.1:0\n",
                &format!("console:\n  address: {console}\n"),
            )
        };
        let metrics = "metrics:\n  address: 127.0.0.1:5700\n";
        let https = "  address: 127.0.0.1:5696\n  https:\n    address: 127.0.0.1:5697\n";
        for (console, door) in [
            ("127.0.0.1:5696", "listen.address"),
            ("0.0.0.0:5696", "listen.address"),
            ("127.0.0.1:5697", "listen.https.address"),
            ("127.0.0.1:5700", "metrics.address"),
        ] {
            let file = at(console, https) + metrics;
            folder.refused(&file, &format!("console.address: it is that of {door}"));
        }
        assert_eq!(
            folder.validate(&(at("127.0.0.1:5701", https) + metrics)),
            None
        );
        folder.refused(&at("nowhere", https), "console.address: ");
    }
}

/// The certificate of an authority for this key, signed by `by`.
fn of_an_authority(key: &PKeyRef<Public>, name: &str, by: &certificates::Identity) -> Vec<u8> {
    let days = |after| openssl::asn1::Asn1Time::days_from_now(after).unwrap();
    let mut subject = openssl::x509::X509Name::builder().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let mut new = X509::builder().unwrap();
    new.set_version(2).unwrap();
    new.set_subject_name(&subject.build()).unwrap();
    new.set_issuer_name(by.certificate().subject_name())
        .unwrap();
    new.set_not_before(&days(0)).unwrap();
    new.set_not_after(&days(30)).unwrap();
    new.set_pubkey(key).unwrap();
    let ca = openssl::x509::extension::BasicConstraints::new()
        .critical()
        .ca()
        .build();
    new.append_extension(ca.unwrap()).unwrap();
    let own = PKey::private_key_from_pem(&by.key_pem().unwrap()).unwrap();
    new.sign(&own, openssl::hash::MessageDigest::sha256())
        .unwrap();
    new.build().to_pem().unwrap()
}

/// As an operator does it, with the software plugin: the pair of the authority is
/// made in the server, its certificate is signed outside, the file names it, and
/// then a client certifies, renews and validates.
#[test]
fn an_authority_whose_key_is_in_the_server_certifies() {
    for algorithm in [CryptographicAlgorithm::Rsa, CryptographicAlgorithm::Ec] {
        let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
        let all = OPERATIONS.replace("]", ", Certify, ReCertify, Validate]");
        let configuration = folder.served(&catalogue).replace(OPERATIONS, &all);
        let (server, said, mut log, port) = folder.start(&configuration);
        let mut client = connect(&folder, port);
        let length = match algorithm {
            CryptographicAlgorithm::Rsa => 2048,
            _ => 256,
        };
        let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
        let now = i64::try_from(now.as_secs()).unwrap();
        let mut pair = |mask| {
            let made = client
                .create_key_pair(algorithm, length)
                .private_key_attribute(Attribute::CryptographicUsageMask(mask))
                .private_key_attribute(Attribute::Extractable(false))
                .public_key_attribute(Attribute::CryptographicUsageMask(
                    CryptographicUsageMask::VERIFY,
                ))
                .attribute(Attribute::ActivationDate(now - 60))
                .send()
                .unwrap();
            let public = client.get(made.public_key_unique_identifier.clone());
            let public = public.key_format(KeyFormatType::X509).send().unwrap();
            let public = PKey::public_key_from_der(public.object.key_bytes().unwrap()).unwrap();
            (made, public)
        };
        let (authority, key) = pair(CryptographicUsageMask::CERTIFICATE_SIGN);
        let (own, own_key) = pair(CryptographicUsageMask::SIGN);
        stop(server, said, &mut log);

        let above = certificates::Identity::authority("above", (0, 60)).unwrap();
        let issuing = of_an_authority(&key, "issuing", &above);
        folder.write("issuing.pem", std::str::from_utf8(&issuing).unwrap(), 0o644);
        let above = above.certificate_pem().unwrap();
        folder.write("above.pem", std::str::from_utf8(&above).unwrap(), 0o644);
        let Identifier::Id(id) = &authority.private_key_unique_identifier else {
            panic!("not an identifier");
        };
        let configuration = format!(
            "{configuration}authorities:\n  - name: issuing\n    certificate_file: issuing.pem\n    \
             key: {id}\n    clients: [lab]\n    max_days: 7\n    subject:\n      CN: [.example.com]\n    \
             dns_names: [.example.com]\n    extended_key_usage: [server_auth]\n\
             validate:\n  trusted_file: above.pem\n"
        );
        let (server, said, mut log, port) = folder.start(&configuration);
        let mut client = connect(&folder, port);
        let answer = client.query([QueryFunction::QueryOperations]);
        assert_eq!(answer.send().unwrap().operations.len(), 47);
        let name = Attribute::CertificateSubjectCn("a.example.com".to_owned());
        let kind = Attribute::CertificateType(CertificateType::X509.into());
        let made = client
            .certify(own.public_key_unique_identifier.clone())
            .attribute(name)
            .attribute(kind)
            .send()
            .unwrap();
        let renewed = client.re_certify(made.unique_identifier.clone()).send();
        let renewed = renewed.unwrap().unique_identifier;
        for id in [made.unique_identifier, renewed.clone()] {
            let given = client.get(id).send().unwrap();
            let ManagedObject::Certificate(given) = given.object else {
                panic!("not a certificate");
            };
            let given = X509::from_der(&given.certificate_value).unwrap();
            assert!(given.verify(&key).unwrap());
            assert!(given.public_key().unwrap().public_eq(&own_key));
        }
        let issuing = X509::from_pem(&issuing).unwrap().to_der().unwrap();
        let chain = client.validate().with(|request| {
            request.unique_identifiers = vec![renewed];
            request.certificates = vec![Certificate::new(CertificateType::X509, issuing)];
        });
        let found = chain.send().unwrap().validity_indicator;
        assert_eq!(found, ValidityIndicator::Valid);
        stop(server, said, &mut log);
        assert!(!log.lines().any(|line| line.starts_with("ERROR")), "{log}");
    }
}

/// The authority of the listener, whose certificates are clients.
#[test]
fn an_authority_that_could_sign_a_client_is_refused() {
    let folder = Folder::new();
    let valid = folder.configuration();
    let authority = |more: &str| {
        format!(
            "authorities:\n  - name: one\n    certificate_file: clients-ca.pem\n    key: a-key\n    \
             clients: [lab]\n    extended_key_usage: [client_auth]\n{more}"
        )
    };
    // `lab` is enrolled by its fingerprint, and `app` by its subject.
    let by_subject = "  - name: app\n    issuer_and_subject_of: clients/app.pem\n    \
                      operations: [Query]\ncatalogue:\n";
    let with_app = valid.replace("catalogue:\n", by_subject);
    let could = authority("    subject:\n      CN: [web, app]\n");
    let not_that = authority("    subject:\n      CN: [web]\n");
    assert_eq!(folder.validate(&format!("{valid}{could}")), None);
    assert_eq!(folder.validate(&format!("{with_app}{not_that}")), None);
    let error = folder.refused(&format!("{with_app}{could}"), "authorities[0].subject");
    assert!(error.contains("\"app\""), "{error}");

    // And what an authority cannot be.
    let good = format!("{valid}{not_that}");
    for (from, to, key) in [
        (
            "clients-ca.pem\n    key:",
            "clients/app.pem\n    key:",
            "certificate_file",
        ),
        (
            "clients-ca.pem\n    key:",
            "nothing.pem\n    key:",
            "certificate_file",
        ),
        ("clients: [lab]", "clients: [nobody]", "clients"),
        ("clients: [lab]", "clients: []", "clients"),
        ("[client_auth]", "[ocsp_signing]", "extended_key_usage"),
        ("[client_auth]", "[]", "extended_key_usage"),
        ("CN: [web]", "CN: []", "subject"),
        ("CN: [web]", "C: [es]", "subject"),
        ("CN: [web]", "CN: ['.a b']", "subject"),
        ("CN: [web]", "UID: [web]", "subject.UID"),
        (
            "    subject:",
            "    dns_names: ['a/b']\n    subject:",
            "dns_names",
        ),
        (
            "    subject:",
            "    ip_addresses: [0.0.0.0/0]\n    subject:",
            "ip_addresses",
        ),
        (
            "    subject:",
            "    key_usage: [key_cert_sign]\n    subject:",
            "key_usage",
        ),
        (
            "    subject:",
            "    max_days: 36501\n    subject:",
            "max_days",
        ),
    ] {
        assert!(good.contains(from), "{from}");
        folder.refused(&good.replace(from, to), &format!("authorities[0].{key}"));
    }
    let empty = format!("{valid}validate:\n  trusted_file: server.key\n");
    folder.refused(&empty, "validate.trusted_file");
}

/// With the software plugin, whose MAC of a cipher the fake one of the other tests
/// does not make: the example of NIST SP 800-38B for a key of AES-128 and 40 bytes,
/// in each version; and the CBC-MAC of FIPS 113, where the file turns it on.
#[test]
fn a_mac_of_a_cipher_is_the_one_of_nist_and_cbc_mac_is_a_setting() {
    let bytes = |hex: &str| -> Vec<u8> {
        let digit = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
        (0..hex.len()).step_by(2).map(digit).collect()
    };
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    let mode = |mode| CryptographicParameters::new().block_cipher_mode(mode);
    let zeros = mode(BlockCipherMode::CbcMac).padding_method(PaddingMethod::Zeros);
    let data = b"7654321 Now is the time for ".to_vec();
    let uses = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
    let key = |client: &mut Client, algorithm, length, key: &str| {
        let block = KeyBlock::raw(bytes(key), algorithm, length);
        let made = client.register(ManagedObject::SymmetricKey(block));
        let made = made
            .cryptographic_usage_mask(uses)
            .attribute(Attribute::ActivationDate(1_000_000));
        made.send().unwrap().unique_identifier
    };
    let aes = CryptographicAlgorithm::Aes;
    let des = CryptographicAlgorithm::TripleDes;
    let of_des = "0123456789abcdef".repeat(3);

    let (server, said, mut log, port) = folder.start(&configuration);
    for version in Version::ALL {
        let mut client = builder(&folder, port).version(version).connect().unwrap();
        let id = key(&mut client, aes, 128, "2b7e151628aed2a6abf7158809cf4f3c");
        let message = bytes(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411",
        );
        let expected = bytes("dfa66747de9ae63030ca32611497c827");
        let cmac = mode(BlockCipherMode::Cmac);
        for (parameters, expected) in [
            (cmac.clone(), &expected[..]),
            (cmac.clone().tag_length(8), &expected[..8]),
        ] {
            let made = client.mac(id.clone(), message.clone());
            let made = made.parameters(parameters.clone()).send();
            assert_eq!(made.unwrap().mac_data.unwrap(), expected, "{version}");
            for (given, right) in [
                (expected.to_vec(), ValidityIndicator::Valid),
                (expected[..7].to_vec(), ValidityIndicator::Invalid),
            ] {
                let found = client.mac_verify(id.clone(), message.clone(), given);
                let found = found.parameters(parameters.clone()).send();
                assert_eq!(found.unwrap().validity_indicator, Some(right.into()));
            }
        }
        // Not turned on.
        let id = key(&mut client, des, 168, &of_des);
        let made = client.mac(id, data.clone());
        let made = made.parameters(zeros.clone()).send();
        assert_eq!(
            refused(made),
            Some(ResultReason::BadCryptographicParameters)
        );
    }
    stop(server, said, &mut log);

    let (server, said, mut log, port) =
        folder.start(&format!("{configuration}macs:\n  cbc_mac: true\n"));
    let mut client = connect(&folder, port);
    let id = key(&mut client, des, 168, &of_des);
    let made = client.mac(id.clone(), data.clone());
    let made = made.parameters(zeros).send().unwrap();
    assert_eq!(made.mac_data.unwrap(), bytes("f1d30f6849312ca4"));
    // With no padding, it is not whole blocks.
    let made = client.mac(id, data);
    let plain = mode(BlockCipherMode::CbcMac);
    let made = made.parameters(plain).send();
    assert_eq!(
        refused(made),
        Some(ResultReason::BadCryptographicParameters)
    );
    stop(server, said, &mut log);
}
