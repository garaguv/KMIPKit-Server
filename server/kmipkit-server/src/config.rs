//! The configuration file: YAML, read whole and checked before anything
//! starts. `docs/configuration.md` describes it.
//!
//! A key that is not known is an error, and so is a file with a secret
//! that others than its owner can read. No error quotes a value of the
//! file: it names the key.

use std::net::{SocketAddr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kmipkit::spec::{Enumeration, Operation, State};
use kmipkit::transport::tls::TlsVersion;
use kmipkit_plugin::ObjectId;
use kmipkit_server_core::core;
use kmipkit_server_core::core::certify::{
    Authority, Certificate, EXTENDED_USES, KEY_USES, PARTS, certificates_in,
};
use kmipkit_server_core::door::console;
use kmipkit_server_core::door::users::{SERVER_OWNER, USERS_OWNER, users_owner};
use kmipkit_server_core::door::{
    Clients, Enrolment, Https, Limits, MAKE_USERS, PasswordHash, Settings, Wrapping,
    WrittenPermissions, sha256_from_hex,
};
use kmipkit_server_core::store::chain::AuditKey;
use kmipkit_server_core::store::{DEFAULT_TENANT, tenant_name};
use kmipkit_server_grpc::Socket;
use kmipkit_server_postgres::PostgresConfig;
use saphyr_parser::{Event, Parser, ScalarStyle};

use crate::audit::Outside;
use crate::lab::{self, Lab};
use crate::plugin::{BuiltIn, Process, named};
use crate::program::Program;

/// What the file says.
pub struct Config {
    /// The file itself, for who shows it.
    pub said: Said,
    /// Where the server listens, as whom, and its limits.
    pub door: Settings,
    /// The certificates that are clients.
    pub clients: Clients,
    /// What each client may do.
    pub permissions: WrittenPermissions,
    /// Where the catalogue is.
    pub catalogue: PostgresConfig,
    /// Where the audit trail is sent, if it is.
    pub audit: Option<Outside>,
    /// The plugin of the server.
    pub plugin: Plugin,
    /// The times of a call to the plugin and of the journal.
    pub core: core::Settings,
    /// Where the server says how it is, if it does.
    pub status_socket: Option<PathBuf>,
    /// Where it gives its metrics over HTTP, if it does.
    pub metrics: Option<SocketAddr>,
    /// Where its web console is, if it is open.
    pub console: Option<console::Settings>,
    /// How much the server logs.
    pub log_level: log::LevelFilter,
}

/// The text of a file, and the folder its paths are taken from.
#[derive(Default)]
pub struct Said {
    /// As it was read; of a lab, as JSON, with what the lab makes in it. It may
    /// have the hash of a password, and what the settings of a plugin have.
    pub text: kmipkit::Secret<String>,
    pub folder: PathBuf,
}

/// What is written of the clients
/// ([`Clients::written`](kmipkit_server_core::door::Clients::written)).
pub type Written = Vec<(String, String)>;

impl Config {
    /// What it says of the clients.
    pub fn written(&self) -> Written {
        self.clients.written(&self.permissions)
    }
}

/// The block `plugin` of the file.
pub struct Plugin {
    /// Its name.
    pub name: String,
    /// Where it is, if it runs in a process of its own, and its limits.
    pub process: Option<Process>,
    /// What starts that process, in a lab.
    pub program: Option<Program>,
    /// Its settings, as the JSON text the contract gives it. A secret:
    /// those of a plugin may hold one.
    pub settings: kmipkit::Secret<String>,
    /// How long a call to it may take, if the file says it.
    pub timeout: Option<Duration>,
    /// Whether it may erase a key some time after a *Destroy*.
    pub may_destroy_later: bool,
    /// The backend it must have, as the backend calls itself. The catalogue
    /// takes it for its own, whichever it was of.
    pub backend: Option<String>,
}

/// Reads the file, of a program with these plugins. An error says the file,
/// the key and what is wrong.
pub fn load(path: &Path, plugins: &[BuiltIn]) -> Result<Config, String> {
    let config = load_with(path, |text, folder| {
        let mut config = read(parse(text)?, folder, plugins, false)?;
        config.said.text = text.into();
        Ok(config)
    })?;
    for warning in warnings(Some(path), &config) {
        eprintln!("{}: {warning}", path.display());
    }
    Ok(config)
}

/// What is said of a file that is valid, and no more: who may open it, and what
/// may not do what it seems to. With no `path` it is not in a file.
pub fn warnings(path: Option<&Path>, config: &Config) -> Vec<&'static str> {
    let mode = path.and_then(|path| std::fs::metadata(path).ok());
    let mode = mode.map_or(0, |file| file.permissions().mode());
    let all = [
        (mode & 0o022 != 0, OTHERS_CHANGE_IT),
        (mode & 0o004 != 0, OTHERS_READ_IT),
        (
            config.clients.denies_what_can_be_rewritten(),
            CAN_BE_REWRITTEN,
        ),
    ];
    let said = all.into_iter().filter(|(is_so, _)| *is_so);
    said.map(|(_, warning)| warning).collect()
}

const OTHERS_CHANGE_IT: &str = "others than its owner can change it, and so give themselves any \
                                permission: chmod 600";
const OTHERS_READ_IT: &str = "any user of this machine can read it, and the settings of a plugin \
                              may have a secret, and the hash of a password lets its reader try \
                              to guess it: chmod 600, unless yours has neither";
pub const CAN_BE_REWRITTEN: &str = "a certificate is denied by its fingerprint, and a client is \
                                    enrolled by its subject. If it is a certificate of that \
                                    client this may not stop a thief, who can give it another \
                                    fingerprint: deny it by its serial number";

/// Reads the block `plugin` of a file, and nothing else of it. It may be of
/// a lab: the plugin may have a `program`.
pub fn load_plugin(path: &Path, plugins: &[BuiltIn]) -> Result<Plugin, String> {
    load_with(path, |text, folder| {
        let mut file = Section::of(String::new(), parse(text)?)?;
        plugin(&mut file, folder, plugins, true)
    })
}

/// Reads the blocks `catalogue` and `audit` of a file, and nothing else of
/// it: who checks the audit trail needs no other secret of the server.
pub fn load_catalogue(path: &Path) -> Result<PostgresConfig, String> {
    load_with(path, |text, folder| {
        let mut file = Section::of(String::new(), parse(text)?)?;
        let mut catalogue = catalogue(&mut file, folder)?;
        catalogue.audit_key = audit(&mut file, folder)?.key;
        Ok(catalogue)
    })
}

/// Reads the file of a lab: that of a server, without what the lab makes.
pub fn load_lab(path: &Path, lab: &Lab, plugins: &[BuiltIn]) -> Result<Config, String> {
    load_with(path, |text, folder| {
        let file = with_lab(parse(text)?, lab, plugins)?;
        let made = json(file.clone()).to_string();
        let mut config = read(file, folder, plugins, true)?;
        config.said.text = made.into();
        Ok(config)
    })
}

fn load_with<T>(path: &Path, read: impl Fn(&str, &Path) -> Result<T, String>) -> Result<T, String> {
    let loaded = || {
        // From the root, for the plugins that take no other path.
        let whole = std::path::absolute(path).map_err(|error| error.to_string())?;
        let folder = whole.parent().unwrap_or(Path::new("/"));
        let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
        read(&kmipkit::Secret::new(text), folder)
    };
    loaded().map_err(|error| format!("{}: {error}", path.display()))
}

/// Whether a block `plugin` is of one of this program that is not the software
/// one: the lab makes its master key and nobody else's.
fn is_elsewhere(plugin: &Section, plugins: &[BuiltIn]) -> bool {
    plugin.fields.iter().any(|(key, node)| match node {
        Node::Text(name, _) if key == "name" => {
            name != "software" && named(plugins, name).is_some()
        }
        _ => false,
    })
}

/// The file of a lab with what the lab makes written in it: where its
/// certificates are, its clients, who may ask for anything, and the
/// software plugin. The file may have a plugin of its own, if it says the
/// program the lab starts for it, or if it is one of this program that keeps
/// its keys somewhere else.
fn with_lab(file: Node, lab: &Lab, plugins: &[BuiltIn]) -> Result<Node, String> {
    let mut file = Section::of(String::new(), file)?;
    if file.take("clients").is_some() {
        return Err("clients: a lab makes its own: take it out".to_owned());
    }
    let mut plugin = match file.section("plugin")? {
        None => Vec::new(),
        Some(plugin) if plugin.has("program") || is_elsewhere(&plugin, plugins) => plugin.fields,
        Some(_) => {
            let why =
                "a lab makes its own: take it out, or say its program for the lab to start it";
            return Err(format!("plugin: {why}"));
        }
    };
    let mut address = lab::ADDRESS.to_owned();
    let mut tls = Vec::new();
    if let Some(mut listen) = file.section("listen")? {
        address = listen.text("address")?.unwrap_or(address);
        for key in ["minimum_tls_version", "tls13_cipher_suites", "https"] {
            tls.extend(listen.take(key).map(|node| (key, node)));
        }
        listen.end()?;
    }

    let text = |text: &str| Node::Text(text.to_owned(), false);
    let number = |number: &str| Node::Text(number.to_owned(), true);
    let map = |fields: Vec<(&str, Node)>| {
        let fields = fields.into_iter();
        Node::Map(fields.map(|(key, node)| (key.to_owned(), node)).collect())
    };
    let path = |path: PathBuf| match path.into_os_string().into_string() {
        Ok(path) => Ok(Node::Text(path, false)),
        Err(_) => Err("the folder of the lab: its path is not text in UTF-8"),
    };
    tls.extend([
        ("address", text(&address)),
        ("certificate_file", path(lab.certificate())?),
        ("key_file", path(lab.key())?),
        ("client_ca_file", path(lab.authority())?),
    ]);
    let listen = map(tls);
    let mut clients = Vec::new();
    for name in lab::CLIENTS {
        let operations = Operation::ENTRIES.iter().map(|entry| text(entry.wire_name));
        let mut client = vec![
            ("name", text(name)),
            ("issuer_and_subject_of", path(lab.client(name))?),
            ("operations", Node::List(operations.collect())),
        ];
        if name == lab::ADMINISTRATOR {
            if HAS_CONSOLE {
                client.push(("console", text("change")));
            }
            let hash = PasswordHash::of(lab::PASSWORD)?.text();
            let user =
                |name, hash: &str| map(vec![("name", text(name)), ("password_hash", text(hash))]);
            let mut users = vec![user(name, &hash)];
            if HAS_CONSOLE {
                let hash = PasswordHash::of(&lab.for_a_browser()?)?.text();
                users.push(user(lab::OPERATOR, &hash));
            }
            client.push(("users", Node::List(users)));
            client.push(("kmip_users", map(Vec::new())));
        }
        clients.push(map(client));
    }
    if HAS_CONSOLE && !file.has("console") {
        let console = map(vec![("address", text(lab::CONSOLE))]);
        file.fields.push(("console".to_owned(), console));
    }
    let master_key = map(vec![
        ("number", number("1")),
        ("file", path(lab.master_key())?),
    ]);
    let settings = map(vec![
        ("master_keys", Node::List(vec![master_key])),
        ("seal_with", number("1")),
    ]);
    if plugin.is_empty() {
        plugin.push(("name".to_owned(), text("software")));
    }
    // The master key of the lab, for the software plugin that has no other.
    let is = |key: &str| plugin.iter().find(|(written, _)| written == key);
    let software = matches!(is("name"), Some((_, Node::Text(name, _))) if name == "software");
    if software && is("settings").is_none() {
        plugin.push(("settings".to_owned(), settings));
    }
    for (key, node) in [
        ("listen", listen),
        ("clients", Node::List(clients)),
        ("plugin", Node::Map(plugin)),
    ] {
        file.fields.push((key.to_owned(), node));
    }
    Ok(Node::Map(file.fields))
}

/// The block `plugin`. Only the one of a lab may say the program that is
/// started for it: a server does not start its plugin (decision 0031).
fn plugin(
    file: &mut Section,
    folder: &Path,
    plugins: &[BuiltIn],
    lab: bool,
) -> Result<Plugin, String> {
    let mut section = file.section("plugin")?.ok_or("plugin: is missing")?;
    let name = section.required("name")?;
    let timeout = section.number("timeout_seconds", DAY)?;
    let may_destroy_later = section.flag("may_destroy_later")?.unwrap_or(false);
    let backend = section.text("backend")?;
    let mut process = match section.section("process")? {
        None => None,
        Some(mut process) => {
            let socket = process.required("socket")?;
            let user = process
                .number("user_id", u32::MAX.into())?
                .and_then(|user| u32::try_from(user).ok())
                .ok_or_else(|| process.wrong("user_id", "is missing"))?;
            process.end()?;
            // It says which of the two is wrong.
            let place = Socket::new(socket, user);
            Some(place.map_err(|why| section.wrong("process", &why))?)
        }
    };
    let program = match lab && process.is_none() && section.has("program") {
        false => None,
        true => {
            let program = Program::new(&section.file("program", folder)?)?;
            let place = Socket::new(program.socket(), program.user());
            process = Some(place.map_err(|why| section.wrong("program", &why))?);
            Some(program)
        }
    };
    let process = match process {
        None => None,
        Some(socket) => Some(Process {
            socket,
            limits: process_limits(&mut section)?,
        }),
    };
    for key in OF_A_PROCESS {
        if section.has(key) {
            return Err(section.wrong(key, "is for a plugin in a process of its own"));
        }
    }
    let settings = section
        .take("settings")
        .map_or_else(|| json(Node::Map(Vec::new())), json);
    let settings = match &process {
        Some(_) => crate::plugin::settings_of_a_process(&settings),
        None => crate::plugin::settings(plugins, &name, settings, folder)
            .map_err(|(key, why)| section.wrong(key, &why))?,
    };
    section.end()?;
    Ok(Plugin {
        name,
        process,
        program,
        settings,
        timeout: timeout.map(Duration::from_secs),
        may_destroy_later,
        backend,
    })
}

/// The settings of `plugin` that say how far the server goes with a plugin
/// in a process of its own.
const OF_A_PROCESS: [&str; 3] = ["max_message_bytes", "max_concurrent", "libraries_sha256"];

fn process_limits(section: &mut Section) -> Result<kmipkit_server_grpc::Limits, String> {
    let mut limits = kmipkit_server_grpc::Limits::default();
    if let Some(bytes) = section.number("max_message_bytes", 1 << 30)? {
        limits.max_message_bytes = bytes as u32;
    }
    if let Some(calls) = section.number("max_concurrent", 1024)? {
        limits.max_concurrent = calls as u32;
    }
    let key = "libraries_sha256";
    let written = section.has(key);
    for library in section.list(key)? {
        let Node::Text(sum, _) = library else {
            return Err(section.wrong(key, "must be a list of SHA-256"));
        };
        let sum = sha256_from_hex(&sum).map_err(|why| section.wrong(key, &why))?;
        limits.libraries.push(sum);
    }
    match written && limits.libraries.is_empty() {
        true => Err(section.wrong(key, "has none: take the setting out if nobody is to check")),
        false => Ok(limits),
    }
}

/// The block `catalogue`.
fn catalogue(file: &mut Section, folder: &Path) -> Result<PostgresConfig, String> {
    let mut section = file.section("catalogue")?.ok_or("catalogue: is missing")?;
    let password_file = section.file("password_file", folder)?;
    let password = secret(&password_file).map_err(|why| section.wrong("password_file", &why))?;
    let (host, database) = (section.required("host")?, section.required("database")?);
    let mut catalogue = PostgresConfig::new(host, database, section.required("user")?, password);
    if let Some(port) = section.number("port", u64::from(u16::MAX))? {
        catalogue.port = port as u16;
    }
    if let Some(schema) = section.text("schema")? {
        catalogue.schema = schema;
    }
    if let Some(ca_file) = section.text("ca_file")? {
        catalogue.ca_file = Some(folder.join(ca_file));
    }
    if let Some(seconds) = section.number("connect_timeout_seconds", DAY)? {
        catalogue.connect_timeout = Duration::from_secs(seconds);
    }
    if let Some(seconds) = section.number("statement_timeout_seconds", DAY)? {
        catalogue.statement_timeout = Duration::from_secs(seconds);
    }
    if let Some(connections) = section.number("idle_connections", 1024)? {
        catalogue.idle_connections = connections as usize;
    }
    if let Some(it_is) = section.flag("new_timeline_is_a_restore")? {
        catalogue.new_timeline_is_a_restore = it_is;
    }
    section.end()?;
    let checked = catalogue.check();
    checked.map_err(|error| format!("catalogue: {error}"))?;
    Ok(catalogue)
}

/// The block `audit`.
struct Audit {
    key: AuditKey,
    send_to: Option<Outside>,
    refuse_after: Option<Duration>,
}

fn audit(file: &mut Section, folder: &Path) -> Result<Audit, String> {
    let mut audit = Audit {
        key: AuditKey::default(),
        send_to: None,
        refuse_after: None,
    };
    let Some(mut section) = file.section("audit")? else {
        return Ok(audit);
    };
    if section.has("key_file") {
        let key = secret(&section.file("key_file", folder)?);
        let key = key.map_err(|why| section.wrong("key_file", &why))?;
        let why = "it must hold 64 hexadecimal digits, as openssl rand -hex 32 makes them";
        audit.key = AuditKey::from_hex(&key).ok_or_else(|| section.wrong("key_file", why))?;
    }
    if let Some(place) = section.text("send_to")? {
        audit.send_to = Some(match &*place {
            "" => return Err(section.wrong("send_to", "is empty")),
            "stdout" => Outside::Stdout,
            file => Outside::File(folder.join(file)),
        });
    }
    if let Some(seconds) = section.number("refuse_after_seconds", DAY)? {
        if audit.send_to.is_none() {
            return Err(section.wrong("refuse_after_seconds", "needs send_to"));
        }
        audit.refuse_after = Some(Duration::from_secs(seconds));
    }
    section.end()?;
    Ok(audit)
}

/// The block `metrics`. Who asks for them proves nothing, so an address other
/// machines reach is asked for twice (decision 0072).
fn metrics(file: &mut Section) -> Result<Option<SocketAddr>, String> {
    let Some(mut section) = file.section("metrics")? else {
        return Ok(None);
    };
    // Not a name: it is known here whether it is of this machine.
    let address = section.required("address")?.parse::<SocketAddr>();
    let why = "must be an IP address and a port, as 127.0.0.1:9464";
    let address = address.map_err(|_| section.wrong("address", why))?;
    let beyond = section.flag("beyond_this_machine")?.unwrap_or(false);
    if !beyond && !address.ip().to_canonical().is_loopback() {
        let why = "other machines may reach it, and whoever does reads the metrics: say \
                   beyond_this_machine: true if it is in a network of its own";
        return Err(section.wrong("address", why));
    }
    section.end()?;
    Ok(Some(address))
}

/// Whether this program has the console in it: the feature `console` of the
/// package, which puts the built page in the executable.
pub const HAS_CONSOLE: bool = cfg!(feature = "console");

/// The block `console`, whether its clients may change things, whether they may
/// ask for operations of KMIP, and whether those may give them a secret
/// (`docs/decisions/0100-the-console-and-who-may-use-it.md` and 0103).
fn console(file: &mut Section) -> Result<Option<(console::Settings, [bool; 3])>, String> {
    let Some(mut section) = file.section("console")? else {
        return Ok(None);
    };
    if !HAS_CONSOLE {
        return Err(
            "console: this program was built without it (the feature `console`): docs/console.md"
                .to_owned(),
        );
    }
    let address = section.required("address")?;
    let resolved = address.to_socket_addrs();
    resolved.map_err(|error| section.wrong("address", &error.to_string()))?;
    let mut settings = console::Settings {
        address,
        session_idle: Duration::from_secs(15 * 60),
        session_longest: Duration::from_secs(8 * 60 * 60),
        sessions_per_user: 4,
        max_sessions: 64,
    };
    if let Some(seconds) = section.number("session_idle_seconds", DAY)? {
        settings.session_idle = Duration::from_secs(seconds);
    }
    if let Some(seconds) = section.number("session_longest_seconds", DAY)? {
        settings.session_longest = Duration::from_secs(seconds);
    }
    if settings.session_idle > settings.session_longest {
        let why = "is longer than session_longest_seconds";
        return Err(section.wrong("session_idle_seconds", why));
    }
    if let Some(most) = section.number("sessions_per_user", 100)? {
        settings.sessions_per_user = most as usize;
    }
    if let Some(most) = section.number("max_sessions", 10_000)? {
        if most < 2 {
            return Err(section.wrong("max_sessions", "must be 2 at least"));
        }
        settings.max_sessions = most as usize;
    }
    // One user would end the sessions of everybody else by signing in.
    if settings.sessions_per_user >= settings.max_sessions {
        let why = "must be less than max_sessions, or one user would have the place of everybody";
        return Err(section.wrong("sessions_per_user", why));
    }
    let changes = section.flag("allow_changes")?.unwrap_or(false);
    let kmip = section.flag("kmip")?;
    let secrets = section.flag("kmip_secret_material")?;
    if secrets.is_some() && kmip.is_none() {
        return Err(section.wrong("kmip_secret_material", "needs kmip"));
    }
    section.end()?;
    let may = [Some(changes), kmip, secrets].map(|flag| flag.unwrap_or(false));
    Ok(Some((settings, may)))
}

/// Refuses for the console an address that another door has: one port has one
/// of them. A port of 0 is of nobody until it is open.
fn apart(console: &str, others: &[(&str, Option<String>)]) -> Result<(), String> {
    let at = |address: &str| -> Vec<SocketAddr> {
        let all = address.to_socket_addrs();
        all.map(Iterator::collect).unwrap_or_default()
    };
    let meet = |one: &SocketAddr, other: &SocketAddr| {
        let (one_ip, other_ip) = (one.ip().to_canonical(), other.ip().to_canonical());
        let every = one_ip.is_unspecified() || other_ip.is_unspecified();
        one.port() != 0 && one.port() == other.port() && (every || one_ip == other_ip)
    };
    for (name, address) in others {
        let address = address.as_deref().map(at).unwrap_or_default();
        if at(console)
            .iter()
            .any(|one| address.iter().any(|other| meet(one, other)))
        {
            return Err(format!(
                "console.address: it is that of {name}: give it another port"
            ));
        }
    }
    Ok(())
}

/// Reads a whole configuration. An error begins with the setting that is wrong,
/// if it is of one.
pub fn read(file: Node, folder: &Path, plugins: &[BuiltIn], lab: bool) -> Result<Config, String> {
    let mut file = Section::of(String::new(), file)?;

    let mut listen = file.section("listen")?.ok_or("listen: is missing")?;
    let key_file = listen.file("key_file", folder)?;
    private(&key_file).map_err(|why| listen.wrong("key_file", &why))?;
    let minimum_tls = match listen.text("minimum_tls_version")?.as_deref() {
        None | Some("1.2") => TlsVersion::Tls12,
        Some("1.3") => TlsVersion::Tls13,
        Some(_) => return Err(listen.wrong("minimum_tls_version", "is 1.2 or 1.3")),
    };
    let suites = listen.list("tls13_cipher_suites")?.into_iter();
    let suites = suites.map(|suite| match suite {
        Node::Text(suite, _) => Ok(suite),
        _ => Err(listen.wrong("tls13_cipher_suites", "must be a list of names")),
    });
    let tls13_suites = suites.collect::<Result<_, _>>()?;
    let balancers = listen.list("proxy_protocol_from")?.into_iter();
    let balancers = balancers.map(|network| match network {
        Node::Text(network, _) => network
            .parse()
            .map_err(|why: String| listen.wrong("proxy_protocol_from", &why)),
        _ => Err(listen.wrong("proxy_protocol_from", "must be a list of addresses")),
    });
    let balancers = balancers.collect::<Result<_, _>>()?;
    let mut door = Settings {
        address: listen.required("address")?,
        certificate_file: listen.file("certificate_file", folder)?,
        key_file,
        client_ca_file: listen.file("client_ca_file", folder)?,
        https: None,
        balancers,
        minimum_tls,
        tls13_suites,
        limits: Limits::default(),
    };
    if let Some(mut https) = listen.section("https")? {
        door.https = Some(Https {
            address: https.required("address")?,
            path: https.text("path")?.unwrap_or_else(|| "/kmip".to_owned()),
            accept_other_forms: https.flag("accept_other_forms")?.unwrap_or(false),
        });
        https.end()?;
    }
    listen.end()?;
    door.check().map_err(|why| format!("listen.{why}"))?;

    if let Some(mut limits) = file.section("limits")? {
        let all = &mut door.limits;
        let most = usize::MAX as u64;
        let counts = [
            ("max_connections", &mut all.max_connections, most),
            (
                "max_connections_per_client",
                &mut all.max_connections_per_client,
                most,
            ),
            // A length of TTLV has 32 bits.
            (
                "max_request_bytes",
                &mut all.max_request_bytes,
                u64::from(u32::MAX),
            ),
            ("max_batch_items", &mut all.max_batch_items, most),
            (
                "max_response_bytes",
                &mut all.max_response_bytes,
                u64::from(u32::MAX),
            ),
            // No deeper than the library reads, whatever it is told.
            (
                "max_depth",
                &mut all.max_depth,
                kmipkit::ttlv::Limits::DEEPEST as u64,
            ),
        ];
        for (key, count, most) in counts {
            if let Some(given) = limits.number(key, most)? {
                *count = given as usize;
            }
        }
        // NIST SP 800-63B: no more than 100 in a row.
        if let Some(failures) = limits.number("password_failures", 100)? {
            all.password_failures = failures as u32;
        }
        if let Some(most) = limits.number("tickets_per_user", 1000)? {
            all.tickets_per_user = most as usize;
        }
        let times = [
            ("handshake_timeout_seconds", &mut all.handshake_timeout),
            ("idle_timeout_seconds", &mut all.idle_timeout),
            ("shutdown_timeout_seconds", &mut all.shutdown_timeout),
            (
                "password_longest_wait_seconds",
                &mut all.password_longest_wait,
            ),
            ("ticket_longest_seconds", &mut all.ticket_longest),
        ];
        for (key, time) in times {
            if let Some(seconds) = limits.number(key, DAY)? {
                *time = Duration::from_secs(seconds);
            }
        }
        limits.end()?;
    }

    let console = console(&mut file)?;
    let accepted = std::fs::read(&door.client_ca_file);
    let accepted = accepted.map_err(|e| format!("listen.client_ca_file: {e}"))?;
    let (mut clients, mut permissions) = (Clients::default(), WrittenPermissions::default());
    for (number, client) in file.list("clients")?.into_iter().enumerate() {
        let mut client = Section::of(format!("clients[{number}]"), client)?;
        let name = client.required("name")?;
        // The audit trail has it in each line, and what cannot be audited is
        // refused.
        name_fits(&name).map_err(|why| client.wrong("name", &why))?;
        let like = client.text("issuer_and_subject_of")?;
        let enrolment = match (certificate(&mut client, folder, &accepted)?, like) {
            (Some(enrolment), None) => enrolment,
            (None, Some(like)) => std::fs::read(folder.join(like))
                .map_err(|error| error.to_string())
                .and_then(|pem| Enrolment::issuer_and_subject_of(&pem, &accepted))
                .map_err(|why| client.wrong("issuer_and_subject_of", &why))?,
            _ => {
                let why = "give certificate_sha256, issuer_and_serial_number or \
                           issuer_and_subject_of, one of the three";
                return Err(client.wrong("name", why));
            }
        };
        if clients.has(&name, &enrolment) {
            return Err(client.wrong("name", "this client, or its certificate, is written twice"));
        }
        if name == SERVER_OWNER {
            let why = format!("no client is called {SERVER_OWNER}");
            return Err(client.wrong("name", &why));
        }
        if name.starts_with(USERS_OWNER) {
            let why = format!("no client is called {USERS_OWNER}and something else");
            return Err(client.wrong("name", &why));
        }
        let mut of_the_operator = true;
        if let Some(tenant) = client.text("tenant")? {
            tenant_name(&tenant).map_err(|why| client.wrong("tenant", why))?;
            of_the_operator = tenant == DEFAULT_TENANT;
            clients.put_in(&name, tenant);
        }
        let operations = operations(&mut client)?;
        let mut states = Vec::new();
        for state in client.list("process_with_keys")? {
            // No other state ever processes, so no other can be written.
            let known = match &state {
                Node::Text(name, _) => State::from_wire_name(name),
                _ => None,
            };
            let known = known.filter(|s| matches!(s, State::Deactivated | State::Compromised));
            let unknown = "one of Deactivated and Compromised";
            states.push(known.ok_or_else(|| client.wrong("process_with_keys", unknown))?);
        }
        let mut wrapping = Vec::new();
        for what in client.list("wrapped_keys")? {
            let known = match &what {
                Node::Text(name, _) => Wrapping::ALL.into_iter().find(|one| one.name() == name),
                _ => None,
            };
            let unknown = "one of as_kept and trust";
            wrapping.push(known.ok_or_else(|| client.wrong("wrapped_keys", unknown))?);
        }
        let users = client.list("users")?;
        let client_has_users = !users.is_empty();
        for (number, user) in users.into_iter().enumerate() {
            let mut user = Section::of(client.name(&format!("users[{number}]")), user)?;
            let called = user.required("name")?;
            name_fits(&called).map_err(|why| user.wrong("name", &why))?;
            let hash = PasswordHash::parse(&user.required("password_hash")?);
            let hash = hash.map_err(|why| user.wrong("password_hash", &why))?;
            let added = clients.add_user(&name, called, hash);
            added.map_err(|why| user.wrong("name", why))?;
            user.end()?;
        }
        if let Some(made) = client.section("kmip_users")? {
            // Who has none is asked for no password: a user it made could
            // leave its own out, and be the client.
            if !client_has_users {
                let why = "the client has no users: the first one, who makes the others, is \
                           written here";
                return Err(client.wrong("kmip_users", why));
            }
            name_fits(&users_owner(&name)).map_err(|why| client.wrong("name", &why))?;
            clients.allow_made_users(&name, groups(made, &operations)?);
        }
        if let Some(may) = client.text("console")? {
            let change = match may.as_str() {
                "look" => false,
                "change" => true,
                _ => return Err(client.wrong("console", "is look or change")),
            };
            if console.is_none() {
                return Err(client.wrong("console", "needs the block console"));
            }
            // Its certificate is half of what lets somebody in.
            if !client_has_users {
                let why = "the client has no users, and the console asks for the password of one: \
                           nobody could get in";
                return Err(client.wrong("console", why));
            }
            // It shows what every tenant has (decision 0089, point 21).
            if !of_the_operator {
                let why = "the client is of a tenant, and the console shows what all of them have: \
                           it is for a client of `default`";
                return Err(client.wrong("console", why));
            }
            clients.give_console(&name, change);
        }
        client.end()?;
        clients.enrol(&name, enrolment);
        permissions.allow(&name, operations);
        permissions.allow_processing_with(&name, states);
        permissions.allow_with_wrapped_keys(&name, wrapping);
    }

    for (number, denied) in file.list("denied_certificates")?.into_iter().enumerate() {
        let mut denied = Section::of(format!("denied_certificates[{number}]"), denied)?;
        let certificate = certificate(&mut denied, folder, &accepted)?.ok_or_else(|| {
            let why = "give certificate_sha256 or issuer_and_serial_number";
            format!("{}: {why}", denied.path)
        })?;
        denied.end()?;
        clients.deny(certificate);
    }

    let mut catalogue = catalogue(&mut file, folder)?;
    let audit = audit(&mut file, folder)?;
    catalogue.audit_key = audit.key;

    let mut core = core::Settings {
        audit_refuse_after: audit.refuse_after,
        ..core::Settings::default()
    };
    let plugin = plugin(&mut file, folder, plugins, lab)?;
    if let Some(timeout) = plugin.timeout {
        core.call_timeout = timeout;
    }
    core.may_destroy_later = plugin.may_destroy_later;

    if let Some(mut journal) = file.section("journal")? {
        if let Some(seconds) = journal.number("interval_seconds", DAY)? {
            core.journal_interval = Duration::from_secs(seconds);
        }
        if let Some(seconds) = journal.number("look_for_seconds", DAY)? {
            core.journal_look_for = Duration::from_secs(seconds);
        }
        journal.end()?;
    }

    if let Some(mut compare) = file.section("compare")? {
        if let Some(seconds) = compare.number("interval_seconds", 31 * DAY)? {
            core.compare_interval = Duration::from_secs(seconds);
        }
        if let Some(seconds) = compare.number("confirm_after_seconds", DAY)? {
            core.compare_confirm_after = Duration::from_secs(seconds);
        }
        compare.end()?;
    }

    if let Some(mut locate) = file.section("locate")? {
        if let Some(items) = locate.number("maximum_items", 100_000)? {
            core.locate_most = items as u32;
        }
        if let Some(items) = locate.number("count_up_to", 10_000_000)? {
            core.locate_count_most = items as u32;
        }
        if let Some(count) = locate.number("maximum_attributes", 200)? {
            core.locate_most_attributes = count as usize;
        }
        locate.end()?;
    }

    if let Some(mut objects) = file.section("objects")? {
        if let Some(seconds) = objects.number("lease_time_seconds", u32::MAX.into())? {
            core.lease_time = seconds as u32;
        }
        if let Some(count) = objects.number("max_attributes", 10_000)? {
            core.most_attributes = count as usize;
        }
        // A length of TTLV has 32 bits.
        if let Some(bytes) = objects.number("max_attribute_bytes", u32::MAX.into())? {
            core.most_attribute_bytes = bytes as usize;
        }
        if let Some(on) = objects.flag("set_defaults")? {
            core.set_defaults = on;
        }
        objects.end()?;
    }

    if let Some(mut streams) = file.section("streams")? {
        // A length of TTLV has 32 bits.
        if let Some(bytes) = streams.number("max_bytes", u32::MAX.into())? {
            core.stream_max_bytes = bytes as usize;
        }
        if let Some(seconds) = streams.number("idle_timeout_seconds", DAY)? {
            core.stream_idle = Duration::from_secs(seconds);
        }
        if let Some(count) = streams.number("max_per_client", 65_536)? {
            core.streams_per_client = count as usize;
        }
        streams.end()?;
    }

    if let Some(mut pairs) = file.section("key_pairs")? {
        // The largest the core reads (`RSA_BITS` of `core::material::keys`): a
        // larger pair would be made, and undone.
        if let Some(bits) = pairs.number("rsa_max_bits", 8192)? {
            core.rsa_most_bits = bits as u32;
        }
        for named in pairs.texts("other_curves")? {
            let known = core::OTHER_CURVES
                .iter()
                .find(|curve| curve.name() == named);
            let wrong = || {
                let all = core::OTHER_CURVES.map(|curve| curve.name()).join(", ");
                pairs.wrong("other_curves", &format!("not one of {all}"))
            };
            core.other_curves.push(*known.ok_or_else(wrong)?);
        }
        pairs.end()?;
    }

    if let Some(mut signatures) = file.section("signatures")? {
        if let Some(verified) = signatures.flag("verify_sha1")? {
            core.verify_sha1 = verified;
        }
        signatures.end()?;
    }

    if let Some(mut hash) = file.section("hash")? {
        if let Some(hashed) = hash.flag("sha1")? {
            core.hash_sha1 = hashed;
        }
        if let Some(hashed) = hash.flag("md5")? {
            core.hash_md5 = hashed;
        }
        hash.end()?;
    }

    if let Some(mut macs) = file.section("macs")? {
        if let Some(made) = macs.flag("cbc_mac")? {
            core.cbc_mac = made;
        }
        if let Some(bytes) = macs.number("shortest_tag", 8)? {
            if bytes < 4 {
                return Err(macs.wrong("shortest_tag", "must be a whole number from 4 to 8"));
            }
            core.shortest_tag = bytes as i32;
        }
        macs.end()?;
    }

    if let Some(mut random) = file.section("random")? {
        if let Some(bytes) = random.number("max_bytes", 1 << 20)? {
            core.random_most_bytes = bytes as u32;
        }
        random.end()?;
    }

    core.authorities = authorities(&mut file, folder, &clients)?;
    if let Some(mut validate) = file.section("validate")? {
        core.trusted = trusted(&validate.file("trusted_file", folder)?)
            .map_err(|why| validate.wrong("trusted_file", &why))?;
        validate.end()?;
    }

    let metrics = metrics(&mut file)?;
    let console = match console {
        None => None,
        Some((settings, [changes, kmip, secrets])) => {
            let others = [
                ("listen.address", Some(door.address.clone())),
                (
                    "listen.https.address",
                    door.https.as_ref().map(|https| https.address.clone()),
                ),
                (
                    "metrics.address",
                    metrics.map(|address| address.to_string()),
                ),
            ];
            apart(&settings.address, &others)?;
            if changes {
                clients.allow_console_changes();
            }
            if kmip {
                clients.allow_kmip_in_the_console();
            }
            if secrets {
                clients.allow_secrets_in_the_console();
            }
            Some(settings)
        }
    };
    let status_socket = match file.has("status_socket") {
        true => Some(file.file("status_socket", folder)?),
        false => None,
    };
    let log_level = match file.text("log_level")? {
        None => log::LevelFilter::Info,
        Some(level) => level
            .parse()
            .map_err(|_| "log_level: one of off, error, warn, info, debug and trace")?,
    };
    file.end()?;
    Ok(Config {
        said: Said {
            folder: folder.to_owned(),
            ..Said::default()
        },
        door,
        clients,
        permissions,
        catalogue,
        audit: audit.send_to,
        plugin,
        core,
        status_socket,
        metrics,
        console,
        log_level,
    })
}

/// The certificates that *Validate* trusts, in DER.
fn trusted(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let pem = std::fs::read(path).map_err(|error| error.to_string())?;
    let all = certificates_in(&pem)?;
    match all.is_empty() {
        true => Err("it has no certificate".to_owned()),
        false => Ok(all),
    }
}

/// The block `authorities`: who signs certificates, for whom and which
/// (`docs/decisions/0111-certificates-that-the-server-signs.md`).
fn authorities(
    file: &mut Section,
    folder: &Path,
    clients: &Clients,
) -> Result<Vec<Authority>, String> {
    let mut all: Vec<Authority> = Vec::new();
    for (number, written) in file.list("authorities")?.into_iter().enumerate() {
        let mut written = Section::of(format!("authorities[{number}]"), written)?;
        let name = written.required("name")?;
        name_fits(&name).map_err(|why| written.wrong("name", &why))?;
        if all.iter().any(|one| one.name == name) {
            return Err(written.wrong("name", "this authority is written twice"));
        }
        let certificate = std::fs::read(written.file("certificate_file", folder)?)
            .map_err(|error| error.to_string())
            .and_then(|pem| Certificate::from_pem(&pem))
            .map_err(|why| written.wrong("certificate_file", &why))?;
        let key = ObjectId(written.required("key")?);

        let theirs = written.texts("clients")?;
        let known = |name: &String| clients.enrolled().iter().any(|(_, client)| client == name);
        if theirs.is_empty() || !theirs.iter().all(known) {
            let why = "say which of the clients of this file may certify with it, by their names";
            return Err(written.wrong("clients", why));
        }
        // Its key is of one tenant.
        let tenant = clients.tenant_of(&theirs[0]).to_owned();
        if theirs.iter().any(|name| clients.tenant_of(name) != tenant) {
            return Err(written.wrong("clients", "all of them are of one tenant"));
        }
        let mut subject = Vec::new();
        if let Some(mut parts) = written.section("subject")? {
            for (part, _) in PARTS {
                subject.push((part, parts.texts(part)?));
            }
            parts.end()?;
        }
        let networks = written.texts("ip_addresses")?.into_iter();
        let networks = networks.map(|network| network.parse());
        let addresses = networks.collect::<Result<_, String>>();

        let mut key_usage = 0;
        for named in written.texts("key_usage")? {
            let known = KEY_USES.iter().find(|(name, _)| *name == named);
            let (_, bit) = known.ok_or_else(|| written.wrong("key_usage", "not one of them"))?;
            key_usage |= bit;
        }
        let mut extended_key_usage = Vec::new();
        for named in written.texts("extended_key_usage")? {
            let known = EXTENDED_USES.iter().find(|(name, _)| *name == named);
            let wrong = || written.wrong("extended_key_usage", "not one of them");
            extended_key_usage.push(known.ok_or_else(wrong)?.1);
        }
        let authority = Authority {
            name,
            tenant,
            clients: theirs,
            key,
            certificate,
            max_days: written.number("max_days", 36_500)?.unwrap_or(90) as u32,
            subject,
            dns_names: written.texts("dns_names")?,
            addresses: addresses.map_err(|why| written.wrong("ip_addresses", &why))?,
            // The first of them: to sign.
            key_usage: match key_usage {
                0 => KEY_USES[0].1,
                said => said,
            },
            extended_key_usage,
        };
        let checked = authority.check();
        checked.map_err(|(key, why)| written.wrong(key, &why))?;
        for (enrolled, client) in clients.enrolled() {
            if let Enrolment::IssuerAndSubject {
                issuer_key,
                subject,
            } = enrolled
                && authority.certificate.has_key(issuer_key)
                && authority.may_be_given(subject)
            {
                let why = format!(
                    "whoever certifies with it could have a certificate with the subject of the \
                     client {client:?}, which is enrolled by issuer_and_subject_of, and be that \
                     client: enrol it by its fingerprint, or do not allow that subject"
                );
                return Err(written.wrong("subject", &why));
            }
        }
        written.end()?;
        all.push(authority);
    }
    Ok(all)
}

/// The operations a client, or a group, may ask for.
fn operations(section: &mut Section) -> Result<Vec<Operation>, String> {
    let mut operations = Vec::new();
    for operation in section.list("operations")? {
        let known = match &operation {
            Node::Text(name, _) => Operation::from_wire_name(name),
            _ => None,
        };
        let unknown = "not an operation of KMIP, written as in JSON and XML: DiscoverVersions";
        operations.push(known.ok_or_else(|| section.wrong("operations", unknown))?);
    }
    Ok(operations)
}

/// The block `kmip_users` of a client that may ask for `client`: what the
/// users in each group may.
fn groups(
    mut made: Section,
    client: &[Operation],
) -> Result<Vec<(String, Vec<Operation>)>, String> {
    let mut groups: Vec<(String, Vec<Operation>)> = Vec::new();
    for (number, group) in made.list("groups")?.into_iter().enumerate() {
        let mut group = Section::of(made.name(&format!("groups[{number}]")), group)?;
        let name = group.required("name")?;
        name_fits(&name).map_err(|why| group.wrong("name", &why))?;
        if groups.iter().any(|(written, _)| *written == name) {
            return Err(group.wrong("name", "this group is written twice"));
        }
        let may = operations(&mut group)?;
        // Whoever makes users chooses their groups.
        if may.iter().any(|operation| MAKE_USERS.contains(operation)) {
            let why = "only a user written in this file makes users, groups and credentials";
            return Err(group.wrong("operations", why));
        }
        if !may.iter().all(|operation| client.contains(operation)) {
            let why = "a group may ask for nothing its client may not";
            return Err(group.wrong("operations", why));
        }
        group.end()?;
        groups.push((name, may));
    }
    made.end()?;
    Ok(groups)
}

/// The one certificate a client or a denial is of, by its fingerprint or by
/// its serial number, if it says either.
fn certificate(
    section: &mut Section,
    folder: &Path,
    authorities: &[u8],
) -> Result<Option<Enrolment>, String> {
    let fingerprint = section.text("certificate_sha256")?;
    let serial = section.section("issuer_and_serial_number")?;
    match (fingerprint, serial) {
        (None, None) => Ok(None),
        (Some(fingerprint), None) => Enrolment::fingerprint(&fingerprint)
            .map(Some)
            .map_err(|why| section.wrong("certificate_sha256", &why)),
        (None, Some(mut of)) => {
            let issuer = std::fs::read(of.file("issuer_file", folder)?);
            let issuer = issuer.map_err(|error| of.wrong("issuer_file", &error.to_string()))?;
            let serial = of.required("serial_number")?;
            let path = of.path.clone();
            of.end()?;
            Enrolment::issuer_and_serial_number(&issuer, &serial, authorities)
                .map(Some)
                .map_err(|why| format!("{path}: {why}"))
        }
        (Some(_), Some(_)) => {
            let why = "one of this and issuer_and_serial_number, and not both";
            Err(section.wrong("certificate_sha256", why))
        }
    }
}

/// Whether the audit trail can keep the name of a client or of a user.
fn name_fits(name: &str) -> Result<(), String> {
    match name.len() > NAME_BYTES || name.contains('\0') {
        true => Err(format!(
            "must have {NAME_BYTES} bytes at most, and no U+0000"
        )),
        false => Ok(()),
    }
}

/// The longest name of a client or of a user, which is what the catalogue keeps of it.
const NAME_BYTES: usize = 1024;

/// The longest time a setting can say, in seconds.
const DAY: u64 = 24 * 60 * 60;

/// Refuses a file that holds a secret and that others than its owner can
/// read or write.
pub fn private(path: &Path) -> Result<(), String> {
    let file = std::fs::metadata(path).map_err(|error| error.to_string())?;
    if !file.is_file() {
        return Err("it is not a file".to_owned());
    }
    if file.permissions().mode() & 0o077 != 0 {
        return Err("others than its owner can open it: chmod 600".to_owned());
    }
    Ok(())
}

/// The secret in a file of its own: its one line.
fn secret(path: &Path) -> Result<kmipkit::Secret<String>, String> {
    private(path)?;
    let text = std::fs::read(path).map_err(|error| error.to_string())?;
    // Erased with the rest if it is refused.
    let text = kmipkit::Secret::new(text);
    let line = std::str::from_utf8(&text).map_err(|_| "it is not text in UTF-8")?;
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() || line.contains('\n') {
        return Err("it must hold one line, and nothing else".to_owned());
    }
    Ok(line.into())
}

/// A value of the file.
#[derive(Clone, PartialEq)]
pub enum Node {
    /// A text, and whether it was written without quotes.
    Text(String, bool),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

/// The settings of a plugin as JSON, which is how the contract gives them.
/// A text written without quotes is a whole number if it reads as one,
/// `true` or `false` if it is one of the two, and a text otherwise; a text
/// in quotes is a text.
pub fn json(node: Node) -> serde_json::Value {
    use serde_json::Value;
    match node {
        Node::Text(text, true) => match (text.parse::<i64>(), text.as_str()) {
            (Ok(number), _) => number.into(),
            (_, "true") => true.into(),
            (_, "false") => false.into(),
            _ => text.into(),
        },
        Node::Text(text, false) => text.into(),
        Node::List(items) => items.into_iter().map(json).collect(),
        Node::Map(fields) => Value::Object(
            fields
                .into_iter()
                .map(|(key, value)| (key, json(value)))
                .collect(),
        ),
    }
}

/// How deep a value may be nested.
pub const DEEPEST: usize = 8;

/// The file as a tree. Plain YAML and nothing else: one document, no
/// anchors, aliases or tags, no key written twice.
pub fn parse(text: &str) -> Result<Node, String> {
    tree(text, DEEPEST)
}

/// The same, of a file that is nested no deeper than this.
pub fn tree(text: &str, deepest: usize) -> Result<Node, String> {
    let mut events = Parser::new_from_str(text).map(|event| match event {
        Ok((event, span)) => Ok((event, span.start.line())),
        Err(error) => Err(format!("line {}: {}", error.marker().line(), error.info())),
    });
    let mut next = || events.next().unwrap_or(Ok((Event::StreamEnd, 0)));
    let mut document = None;
    loop {
        match next()? {
            (Event::StreamStart | Event::DocumentStart(_) | Event::DocumentEnd, _) => {}
            (Event::StreamEnd, _) => return document.ok_or("the file is empty".to_owned()),
            (_, line) if document.is_some() => {
                return Err(format!("line {line}: a second document"));
            }
            (event, line) => document = Some(node(event, line, &mut next, deepest)?),
        }
    }
}

fn node<'a>(
    event: Event<'a>,
    line: usize,
    next: &mut impl FnMut() -> Result<(Event<'a>, usize), String>,
    deeper: usize,
) -> Result<Node, String> {
    let plain = |what: &str| format!("line {line}: {what}");
    let inside = deeper.checked_sub(1);
    let inside = || inside.ok_or_else(|| plain("nested too deep"));
    match event {
        Event::Scalar(text, style, 0, None) => {
            Ok(Node::Text(text.into_owned(), style == ScalarStyle::Plain))
        }
        Event::SequenceStart(0, None) => {
            let mut items = Vec::new();
            loop {
                match next()? {
                    (Event::SequenceEnd, _) => return Ok(Node::List(items)),
                    (event, line) => items.push(node(event, line, next, inside()?)?),
                }
            }
        }
        Event::MappingStart(0, None) => {
            let mut fields: Vec<(String, Node)> = Vec::new();
            loop {
                let (key, line) = match next()? {
                    (Event::MappingEnd, _) => return Ok(Node::Map(fields)),
                    (Event::Scalar(key, _, 0, None), line) => (key.into_owned(), line),
                    (_, line) => return Err(format!("line {line}: a key must be a plain text")),
                };
                if fields.iter().any(|(written, _)| *written == key) {
                    return Err(format!("line {line}: the key {key} is written twice"));
                }
                let (event, line) = next()?;
                fields.push((key, node(event, line, next, inside()?)?));
            }
        }
        _ => Err(plain("anchors, aliases and tags are not read")),
    }
}

// Every setting the reader looked for, for the test that it is described.
#[cfg(test)]
thread_local! {
    pub static ASKED: std::cell::RefCell<std::collections::BTreeSet<String>> = const {
        std::cell::RefCell::new(std::collections::BTreeSet::new())
    };
}

/// A map of the file, whose keys are taken one by one: what is left at the
/// end is not known.
struct Section {
    path: String,
    fields: Vec<(String, Node)>,
}

impl Section {
    fn of(path: String, node: Node) -> Result<Section, String> {
        match node {
            Node::Map(fields) => Ok(Section { path, fields }),
            _ if path.is_empty() => Err("the file must be a map of keys".to_owned()),
            _ => Err(format!("{path}: must be a map of keys")),
        }
    }

    fn name(&self, key: &str) -> String {
        match self.path.as_str() {
            "" => key.to_owned(),
            path => format!("{path}.{key}"),
        }
    }

    fn wrong(&self, key: &str, why: &str) -> String {
        format!("{}: {why}", self.name(key))
    }

    fn take(&mut self, key: &str) -> Option<Node> {
        #[cfg(test)]
        ASKED.with_borrow_mut(|asked| asked.insert(self.name(key)));
        let at = self.fields.iter().position(|(written, _)| written == key)?;
        Some(self.fields.remove(at).1)
    }

    fn has(&self, key: &str) -> bool {
        #[cfg(test)]
        ASKED.with_borrow_mut(|asked| asked.insert(self.name(key)));
        self.fields.iter().any(|(written, _)| written == key)
    }

    fn text(&mut self, key: &str) -> Result<Option<String>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(Node::Text(text, _)) => Ok(Some(text)),
            Some(_) => Err(self.wrong(key, "must be a text")),
        }
    }

    fn required(&mut self, key: &str) -> Result<String, String> {
        match self.text(key)? {
            None => Err(self.wrong(key, "is missing")),
            Some(text) if text.is_empty() => Err(self.wrong(key, "is empty")),
            Some(text) => Ok(text),
        }
    }

    /// A path, taken from the folder of the configuration file unless it
    /// starts at the root.
    fn file(&mut self, key: &str, folder: &Path) -> Result<PathBuf, String> {
        Ok(folder.join(self.required(key)?))
    }

    /// A whole number from 1 to `most`.
    fn number(&mut self, key: &str, most: u64) -> Result<Option<u64>, String> {
        let number = match self.take(key) {
            None => return Ok(None),
            Some(Node::Text(text, true)) => text.parse().ok(),
            Some(_) => None,
        };
        let allowed = number.filter(|number| (1..=most).contains(number));
        let wrong = || self.wrong(key, &format!("must be a whole number from 1 to {most}"));
        allowed.map(Some).ok_or_else(wrong)
    }

    fn flag(&mut self, key: &str) -> Result<Option<bool>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(Node::Text(text, true)) if text == "true" => Ok(Some(true)),
            Some(Node::Text(text, true)) if text == "false" => Ok(Some(false)),
            Some(_) => Err(self.wrong(key, "must be true or false")),
        }
    }

    fn section(&mut self, key: &str) -> Result<Option<Section>, String> {
        let name = self.name(key);
        self.take(key)
            .map(|node| Section::of(name, node))
            .transpose()
    }

    /// A list of texts, none of them empty.
    fn texts(&mut self, key: &str) -> Result<Vec<String>, String> {
        let texts = self.list(key)?.into_iter().map(|text| match text {
            Node::Text(text, _) if !text.is_empty() => Ok(text),
            _ => Err(self.wrong(key, "must be a list of texts")),
        });
        texts.collect()
    }

    /// A list, empty if the key is not written.
    fn list(&mut self, key: &str) -> Result<Vec<Node>, String> {
        match self.take(key) {
            None => Ok(Vec::new()),
            Some(Node::List(items)) => Ok(items),
            Some(_) => Err(self.wrong(key, "must be a list")),
        }
    }

    /// Fails if a key was written that nothing took.
    fn end(self) -> Result<(), String> {
        match self.fields.first() {
            None => Ok(()),
            Some((key, _)) => Err(self.wrong(key, "is not a setting")),
        }
    }
}
