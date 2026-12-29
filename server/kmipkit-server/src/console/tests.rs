//! The door of the console over TLS, on this machine, with a page of three
//! files: who gets in, what is checked of each request, the sessions and the
//! limits. What a client writes is written here by hand, right or wrong.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread::JoinHandle;

use kmipkit::spec::Operation;
use kmipkit::transport::tls::TlsVersion;
use kmipkit::ttlv::Ttlv;
use kmipkit_server_core::door::console::{Line, Settings};
use kmipkit_server_core::door::testing::{Authority, Identity, cheap_hash};
use kmipkit_server_core::door::{
    self, Clients, Door, Enrolment, Limits, MadeUser, Operations, Refusal, Who, WrittenPermissions,
};
use openssl::ssl::{SslConnector, SslMethod, SslStream};
use openssl::x509::X509;

use super::frame::{Answers, Ask, Line as AuditLine, May};
use super::*;

/// The password of `ana`: what is searched for where it must not be.
pub(crate) const PASSWORD: &str = "a password nobody else has";
const HASHED: &str = "/assets/index-B1x2Yz_9.js";

static FILES: [File; 3] = [
    File {
        path: HASHED,
        kind: "text/javascript; charset=utf-8",
        hashed: true,
        bytes: b"the script",
    },
    File {
        path: "/icon.svg",
        kind: "image/svg+xml",
        hashed: false,
        bytes: b"the icon",
    },
    File {
        path: "/index.html",
        kind: "text/html; charset=utf-8",
        hashed: false,
        bytes: b"the page",
    },
];

pub(crate) static PRODUCT: Product = Product {
    vendor: "Acme",
    name: "Acme KMS",
    version: "7.1",
    source: Some("https://example.com/acme-kms"),
    notice: true,
    plugins: &[],
};

/// A server for the calls of the tests, that says how many were performed.
#[derive(Default)]
pub(crate) struct Things(pub(crate) AtomicUsize);

impl Things {
    fn done(ask: &Ask<'_, Things>) -> usize {
        ask.server.0.fetch_add(1, Ordering::SeqCst)
    }
}

/// One of each kind there is.
static CALLS_OF_THINGS: [Call<Things>; 8] = [
    Call {
        id: "listThings",
        path: "/things",
        query: &["name", "cursor", "limit"],
        answer: Answers::Json(|ask| {
            Things::done(ask);
            let (limit, after) = (ask.limit()?, ask.after()?);
            let first: u32 = after.map_or(0, |after| after.parse().unwrap());
            let last = (first + limit).min(120);
            let things = (first..last).map(|number| json!(number)).collect();
            let next = (last < 120).then(|| last.to_string());
            ask.page(things, next.as_deref())
        }),
        ..LOOKS_AT_A_THING
    },
    LOOKS_AT_A_THING,
    Call {
        id: "listTable",
        path: "/table",
        query: &["name", "refresh"],
        line: AuditLine::IfRefused,
        ..LOOKS_AT_A_THING
    },
    Call {
        id: "listTableOfKmip",
        path: "/table-of-kmip",
        may: May::Kmip,
        line: AuditLine::IfRefused,
        ..LOOKS_AT_A_THING
    },
    Call {
        id: "findThing",
        path: "/found/{id}",
        line: AuditLine::WhenFound,
        ..LOOKS_AT_A_THING
    },
    Call {
        id: "watchThings",
        path: "/quiet",
        line: AuditLine::None,
        prolongs: false,
        ..LOOKS_AT_A_THING
    },
    Call {
        id: "changeThing",
        method: "POST",
        may: May::Change,
        status: 202,
        ..LOOKS_AT_A_THING
    },
    Call {
        id: "askKmip",
        method: "POST",
        path: "/kmip/operations/{operation}",
        query: &["version"],
        may: May::Kmip,
        line: AuditLine::OfKmip,
        ..LOOKS_AT_A_THING
    },
];

const LOOKS_AT_A_THING: Call<Things> = Call {
    id: "getThing",
    method: "GET",
    path: "/things/{id}",
    query: &["name"],
    may: May::Look,
    line: AuditLine::First,
    prolongs: true,
    status: 200,
    answer: Answers::Json(|ask| {
        let number = Things::done(ask);
        if ask.in_path("id") == "none" {
            return Err(Refused::not_found("there is no such thing"));
        }
        Ok(json!({
            "number": number,
            "id": ask.in_path("id"),
            "name": ask.query("name"),
            "who": [ask.client(), ask.user],
        }))
    }),
};

/// Everything the tests of this package log, at any level.
struct Logged;

static LOG: Mutex<String> = Mutex::new(String::new());

impl log::Log for Logged {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let mut log = LOG.lock().unwrap_or_else(PoisonError::into_inner);
        *log += &format!("{} {}\n", record.target(), record.args());
    }

    fn flush(&self) {}
}

/// The audit trail, as a list of texts, and a catalogue that can go away.
#[derive(Default)]
pub(crate) struct Trail {
    lines: Mutex<Vec<String>>,
    pub(crate) away: AtomicBool,
    /// It goes away after it has been asked once more.
    goes_away: AtomicBool,
    /// How many times it was asked while it was away.
    in_vain: AtomicUsize,
    /// How many seconds each write takes that has a line.
    slow: AtomicU64,
    makes_users: AtomicBool,
}

impl Trail {
    pub(crate) fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    /// Waits for this line, which the door writes by itself.
    fn waits_for(&self, line: &str) {
        let began = Instant::now();
        while !self.lines().iter().any(|written| written == line) {
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "{line}: {:?}",
                self.lines()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

struct Kept(Arc<Trail>);

impl Operations for Kept {
    fn list(&self) -> &[Operation] {
        &[]
    }

    fn perform(&self, _: &mut door::Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        Ok(Vec::new())
    }

    /// Any certificate that is not enrolled is that of a user of `admin`, as long
    /// as the test says so.
    fn made_user(&self, _: &[(&str, &str)], _: &Who<'_>) -> Result<Option<MadeUser>, Refusal> {
        let made = self.0.makes_users.load(Ordering::SeqCst).then(|| MadeUser {
            client: "admin".to_owned(),
            name: "made".to_owned(),
            password: None,
            has_certificate: true,
            groups: Vec::new(),
        });
        Ok(made)
    }

    fn audit_console(&self, lines: &[Line<'_>]) -> Result<(), String> {
        if self.0.away.load(Ordering::SeqCst) {
            self.0.in_vain.fetch_add(1, Ordering::SeqCst);
            return Err("away".to_owned());
        }
        if !lines.is_empty() {
            std::thread::sleep(Duration::from_secs(self.0.slow.load(Ordering::SeqCst)));
        }
        let goes = self.0.goes_away.swap(false, Ordering::SeqCst);
        self.0.away.fetch_or(goes, Ordering::SeqCst);
        let text = |line: &Line<'_>| {
            let user = line.user.unwrap_or("-");
            let about = line
                .object
                .map_or_else(String::new, |one| format!(" {one}"));
            format!(
                "{} {user} {}{about} {}",
                line.client, line.call, line.outcome
            )
        };
        self.0.lines.lock().unwrap().extend(lines.iter().map(text));
        Ok(())
    }
}

/// A door with its console on a port of this machine.
///
/// - `admin` may change things, and has the users `ana` and `bo`; `looks` may
///   look, and has the user `ana` too, with the same password.
/// - `app` is a client of KMIP with no console, and `stranger` of no client.
pub(crate) struct Lab {
    pub(crate) door: Arc<Door>,
    pub(crate) trail: Arc<Trail>,
    /// What the metrics have of its requests.
    pub(crate) requests: Arc<Done>,
    pub(crate) things: Arc<Things>,
    stop: Arc<AtomicBool>,
    running: Option<JoinHandle<()>>,
    port: u16,
    authority: Authority,
    pub(crate) admin: Identity,
    pub(crate) looks: Identity,
    app: Identity,
    late: Identity,
    /// A second certificate of `admin`.
    renewed: Identity,
    /// The certificate of a user of `admin` made by KMIP.
    made: Identity,
}

/// What a file of settings would say of the clients of a [`Lab`].
pub(crate) struct Written<'a> {
    pub(crate) admin: Option<bool>,
    pub(crate) changes: bool,
    pub(crate) kmip: bool,
    pub(crate) password: &'a str,
    pub(crate) denied: bool,
}

pub(crate) const WRITTEN: Written<'static> = Written {
    admin: Some(true),
    changes: true,
    kmip: false,
    password: PASSWORD,
    denied: false,
};

impl Drop for Lab {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Lab {
    pub(crate) fn start() -> Lab {
        Lab::with(|_| {}, |_| {})
    }

    pub(crate) fn with(
        limits: impl FnOnce(&mut Limits),
        sessions: impl FnOnce(&mut Settings),
    ) -> Lab {
        Lab::behind(&[], limits, sessions)
    }

    /// The same, with these machines as balancers.
    fn behind(
        balancers: &[&str],
        limits: impl FnOnce(&mut Limits),
        sessions: impl FnOnce(&mut Settings),
    ) -> Lab {
        let (trail, things) = (Arc::new(Trail::default()), Arc::new(Things::default()));
        let calls = (&CALLS_OF_THINGS[..], Arc::clone(&things));
        let operations = Box::new(Kept(Arc::clone(&trail)));
        let mut lab = Lab::on(balancers, limits, sessions, operations, calls);
        (lab.trail, lab.things) = (trail, things);
        lab
    }

    /// A door in front of these operations, whose console has these calls, which look
    /// at this server.
    pub(crate) fn on<S: Send + Sync>(
        balancers: &[&str],
        limits: impl FnOnce(&mut Limits),
        sessions: impl FnOnce(&mut Settings),
        operations: Box<dyn Operations>,
        (calls, server): (&'static [Call<S>], Arc<S>),
    ) -> Lab {
        // Another test may have been first.
        if log::set_logger(&Logged).is_ok() {
            log::set_max_level(log::LevelFilter::Trace);
        }
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let program = std::env::current_exe().unwrap();
        let folder: PathBuf =
            program.with_file_name(format!("console-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let authority = Authority::new("the authority");
        let [admin, looks, app] = ["admin", "looks", "app"].map(|name| authority.issue(name));
        let late = authority.issue_for("late", (-3, -2));
        let [renewed, made] = ["admin", "made"].map(|name| authority.issue(name));
        let (certificate_file, key_file) = authority.issue("the server").write(&folder, "server");
        std::fs::write(folder.join("ca.pem"), authority.pem()).unwrap();
        let mut all = Limits::default();
        limits(&mut all);
        let settings = door::Settings {
            address: "127.0.0.1:0".to_owned(),
            certificate_file,
            key_file,
            client_ca_file: folder.join("ca.pem"),
            https: None,
            balancers: balancers.iter().map(|one| one.parse().unwrap()).collect(),
            minimum_tls: TlsVersion::Tls12,
            tls13_suites: Vec::new(),
            limits: all,
        };
        let mut of_console = Settings {
            address: "127.0.0.1:0".to_owned(),
            session_idle: Duration::from_secs(900),
            session_longest: Duration::from_secs(28800),
            sessions_per_user: 4,
            max_sessions: 64,
        };
        sessions(&mut of_console);
        let clients = clients(&[&admin, &looks, &app, &late, &renewed], &WRITTEN);
        let mut door = Door::open(
            &settings,
            ("Acme", Default::default()),
            clients,
            Box::new(WrittenPermissions::default()),
            operations,
        )
        .unwrap();
        let page = Console::new(&PRODUCT, vec!["a notice"], &FILES, calls, server);
        let requests = page.requests();
        let opened = door.open_console(&settings, &of_console, Box::new(page));
        let port = opened.unwrap().port();
        std::fs::remove_dir_all(&folder).unwrap();
        let (door, stop) = (Arc::new(door), Arc::new(AtomicBool::new(false)));
        let running = {
            let (door, stop) = (Arc::clone(&door), Arc::clone(&stop));
            Some(std::thread::spawn(move || door.run(&stop)))
        };
        Lab {
            door,
            trail: Arc::default(),
            things: Arc::default(),
            requests,
            stop,
            running,
            port,
            authority,
            admin,
            looks,
            app,
            late,
            renewed,
            made,
        }
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(running) = self.running.take() {
            running.join().ok();
        }
    }

    /// The file is read again, and says this.
    pub(crate) fn reads_again(&self, written: &Written<'_>) -> usize {
        self.door.replace(
            self.clients(written),
            Box::new(WrittenPermissions::default()),
        )
    }

    fn clients(&self, written: &Written<'_>) -> Clients {
        clients(
            &[
                &self.admin,
                &self.looks,
                &self.app,
                &self.late,
                &self.renewed,
            ],
            written,
        )
    }

    /// A connection with this certificate, or with none.
    fn connect(&self, identity: Option<&Identity>) -> Result<Browser, String> {
        self.connect_to(self.port, identity)
    }

    fn connect_to(&self, port: u16, identity: Option<&Identity>) -> Result<Browser, String> {
        self.connect_after(&[], port, identity)
    }

    /// The same, with these bytes before the TLS.
    fn connect_after(
        &self,
        before: &[u8],
        port: u16,
        identity: Option<&Identity>,
    ) -> Result<Browser, String> {
        let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
        let authority = X509::from_pem(&self.authority.pem()).unwrap();
        tls.cert_store_mut().add_cert(authority).unwrap();
        if let Some(identity) = identity {
            let certificate = X509::from_pem(&identity.certificate_pem()).unwrap();
            tls.set_certificate(&certificate).unwrap();
            let key = openssl::pkey::PKey::private_key_from_pem(&identity.key_pem()).unwrap();
            tls.set_private_key(&key).unwrap();
        }
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        tcp.write_all(before).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        tcp.set_nodelay(true).unwrap();
        let tls = tls.build().connect("localhost", tcp);
        let stream = tls.map_err(|error| error.to_string())?;
        Ok(Browser {
            stream,
            cookie: None,
        })
    }

    pub(crate) fn browser(&self, identity: &Identity) -> Browser {
        self.connect(Some(identity)).unwrap()
    }

    /// One whose user `ana` signed in.
    pub(crate) fn signed_in(&self, identity: &Identity) -> Browser {
        let mut browser = self.browser(identity);
        let said = browser.signs_in("ana", PASSWORD);
        assert_eq!(said.status, 200, "{}", said.text());
        browser
    }
}

fn clients([admin, looks, app, late, renewed]: &[&Identity; 5], written: &Written<'_>) -> Clients {
    let mut clients = Clients::default();
    let of = |identity: &Identity| Enrolment::fingerprint(&identity.fingerprint()).unwrap();
    for (name, identity) in [
        ("admin", admin),
        ("looks", looks),
        ("app", app),
        ("late", late),
        ("admin", renewed),
    ] {
        clients.enrol(name, of(identity));
    }
    for (client, user, password) in [
        ("admin", "ana", written.password),
        ("admin", "bo", "the password of bo"),
        ("looks", "ana", PASSWORD),
        ("late", "ana", PASSWORD),
    ] {
        clients.add_user(client, user, hash(password)).unwrap();
    }
    if let Some(change) = written.admin {
        clients.give_console("admin", change);
    }
    clients.allow_made_users("admin", Vec::new());
    clients.give_console("looks", false);
    clients.give_console("late", false);
    if written.changes {
        clients.allow_console_changes();
    }
    if written.kmip {
        clients.allow_kmip_in_the_console();
    }
    if written.denied {
        clients.deny(of(admin));
    }
    clients
}

/// The same one each time: a hash of the same password with another salt is
/// another, as it is in a file.
fn hash(password: &str) -> door::PasswordHash {
    static MADE: Mutex<Vec<(String, door::PasswordHash)>> = Mutex::new(Vec::new());
    let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, hash)) = made.iter().find(|(of, _)| of == password) {
        return hash.clone();
    }
    let hash = cheap_hash(password);
    made.push((password.to_owned(), hash.clone()));
    hash
}

/// What a browser with the page does, unless it is told otherwise.
pub(crate) struct Browser {
    stream: SslStream<TcpStream>,
    cookie: Option<String>,
}

pub(crate) struct Said {
    pub(crate) status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Said {
    pub(crate) fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        let mut all = self.headers.iter().filter(|(called, _)| called == name);
        let found = all.next().map(|(_, value)| value.as_str());
        assert!(all.next().is_none(), "{name} is there twice");
        found
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }

    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    /// Its code, if it is an error as all are: the one the contract has for that
    /// code, with other words.
    pub(crate) fn code(&self) -> String {
        assert_eq!(
            self.header("Content-Type"),
            Some("application/problem+json")
        );
        assert_eq!(self.header("Cache-Control"), Some("no-store"));
        let problem = self.json();
        assert_eq!(problem["status"], self.status);
        assert_eq!(problem["type"], "about:blank");
        assert!(problem["detail"].is_string());
        let code = problem["code"].as_str().unwrap().to_owned();
        let example = example(&format!("problems/{code}"));
        // What KMIP refuses has the status of its reason.
        for same in ["title", "status"]
            .iter()
            .filter(|_| code != "kmip_refused")
        {
            assert_eq!(problem[same], example[same], "{code}");
        }
        // `errors` is there when a field is to blame.
        let names = |of: &Value| {
            let names = of.as_object().unwrap().keys().cloned();
            names.filter(|name| name != "errors").collect::<Vec<_>>()
        };
        assert_eq!(names(&problem), names(&example), "{code}");
        code
    }
}

/// An example of the contract of the API: what the page is built against.
fn example(name: &str) -> Value {
    let examples = concat!(env!("CARGO_MANIFEST_DIR"), "/../../console/api/examples");
    let text = std::fs::read_to_string(format!("{examples}/{name}.json"));
    serde_json::from_str(&text.unwrap_or_else(|error| panic!("{name}: {error}"))).unwrap()
}

/// The names of everything in a value, and what kind each is.
fn form(value: &Value) -> Value {
    match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(name, of)| (name.clone(), form(of)))
            .collect(),
        Value::Array(items) => items.first().map(form).into_iter().collect(),
        Value::String(_) => json!("a text"),
        Value::Number(_) => json!("a number"),
        other => other.clone(),
    }
}

/// Waits for a count of the door to be this. Who is refused in the handshake is
/// told so before the door has counted it.
fn becomes(expected: u64, what: &str, count: impl Fn() -> u64) {
    let began = Instant::now();
    while count() < expected && began.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(count(), expected, "{what}");
}

/// What the page of `console/` writes in a request (`console/api/headers.json`,
/// which its own tests hold it to), and what a browser adds as the Fetch standard
/// says: `origin` is what it says of where the page is.
fn of_a_browser(method: &str, origin: &str) -> Vec<String> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../console/api/headers.json"
    );
    let written: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let methods: Vec<_> = written.as_object().unwrap().keys().collect();
    assert_eq!(methods, ["DELETE", "GET", "POST"], "try the others too");
    let written = written[method].as_object().unwrap().iter();
    let mut all: Vec<_> = written
        .map(|(name, value)| format!("{name}: {}", value.as_str().unwrap()))
        .collect();
    let added = [
        "Host: kms.example:9443",
        "Connection: keep-alive",
        "User-Agent: Mozilla/5.0 (X11; Linux x86_64)",
        "Accept-Language: es,en;q=0.5",
        "Accept-Encoding: gzip, deflate, br, zstd",
        "Pragma: no-cache",
        "Cache-Control: no-cache",
        "Sec-Fetch-Site: same-origin",
        "Sec-Fetch-Mode: same-origin",
        "Sec-Fetch-Dest: empty",
    ];
    all.extend(added.map(str::to_owned));
    all.push(format!("Referer: {OPENED_AT}/objects?client={FILTER}"));
    if method != "GET" {
        all.push(format!("Origin: {origin}"));
    }
    all
}

/// Where the browser has the console open.
const OPENED_AT: &str = "https://kms.example:9443";
/// What somebody looks for in a screen, which its address has.
const FILTER: &str = "a-client-somebody-looks-for";

/// The headers of a request the page makes of the API, to look or to change.
pub(crate) const LOOKS: [&str; 3] = [
    "Host: localhost",
    "Sec-Fetch-Site: same-origin",
    "X-KMIPKit-Console: 1",
];
pub(crate) const CHANGES: [&str; 5] = [
    "Host: localhost",
    "Sec-Fetch-Site: same-origin",
    "X-KMIPKit-Console: 1",
    "Origin: https://localhost",
    "Content-Type: application/json",
];

impl Browser {
    fn sends(&mut self, bytes: &[u8]) -> Option<Said> {
        self.stream.write_all(bytes).ok()?;
        self.reads(bytes.starts_with(b"HEAD "))
    }

    fn reads(&mut self, head_alone: bool) -> Option<Said> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            self.stream.read_exact(&mut byte).ok()?;
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let status = head["HTTP/1.1 ".len()..][..3].parse().unwrap();
        let headers = head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(": "));
        let headers = headers.map(|(name, value)| (name.to_owned(), value.to_owned()));
        let mut said = Said {
            status,
            headers: headers.collect(),
            body: Vec::new(),
        };
        let length = said
            .header("Content-Length")
            .map_or(0, |n| n.parse().unwrap());
        if !head_alone {
            said.body = vec![0; length];
            self.stream.read_exact(&mut said.body).ok()?;
        }
        Some(said)
    }

    /// A request with these headers, and the cookie it has.
    pub(crate) fn asks(
        &mut self,
        method: &str,
        path: &str,
        headers: &[&str],
        body: &str,
    ) -> Option<Said> {
        let mut request = format!("{method} {path} HTTP/1.1\r\n");
        for header in headers {
            request += &format!("{header}\r\n");
        }
        if let Some(cookie) = &self.cookie {
            request += &format!("Cookie: {cookie}\r\n");
        }
        if !body.is_empty() {
            request += &format!("Content-Length: {}\r\n", body.len());
        }
        self.sends(format!("{request}\r\n{body}").as_bytes())
    }

    /// What the page asks for, as a browser sends it.
    fn page_asks(&mut self, method: &str, origin: &str, path: &str, body: &str) -> Said {
        let headers = of_a_browser(method, origin);
        let headers: Vec<_> = headers.iter().map(String::as_str).collect();
        let said = self.asks(method, path, &headers, body);
        said.expect("an answer")
    }

    pub(crate) fn session(&mut self) -> Said {
        self.asks("GET", SESSION, &LOOKS, "").expect("an answer")
    }

    fn signs_in(&mut self, user: &str, password: &str) -> Said {
        let body = json!({ "user": user, "password": password }).to_string();
        let said = self.asks("POST", SESSION, &CHANGES, &body);
        let said = said.expect("an answer");
        if let Some(cookie) = said.header("Set-Cookie") {
            self.cookie = Some(cookie.split(';').next().unwrap().to_owned());
        }
        said
    }

    fn signs_out(&mut self) -> Said {
        self.asks("DELETE", SESSION, &CHANGES, "")
            .expect("an answer")
    }

    /// What it sends as its cookie.
    pub(crate) fn cookie(&self) -> &str {
        self.cookie.as_deref().unwrap_or_default()
    }

    /// Whether the door ended the connection, and said nothing.
    fn is_closed(&mut self) -> bool {
        matches!(self.stream.read(&mut [0]), Ok(0) | Err(_))
    }
}

#[test]
fn only_the_certificate_of_a_client_with_the_console_is_heard() {
    let lab = Lab::start();
    let elsewhere = Authority::new("the authority");
    let (forged, stranger) = (elsewhere.issue("admin"), lab.authority.issue("stranger"));
    for (who, why) in [
        (None, "tls"),
        (Some(&forged), "tls"),
        (Some(&lab.late), "tls"),
        (Some(&stranger), "not_enrolled"),
        (Some(&lab.app), "no_console"),
    ] {
        let count = || {
            let counts = lab.door.console().unwrap().0.counts();
            let of = match why {
                "tls" => &counts.tls,
                "not_enrolled" => &counts.not_enrolled,
                "denied" => &counts.denied,
                _ => &counts.no_console,
            };
            of.load(Ordering::SeqCst)
        };
        let before = count();
        // Not one byte, not even that a page is there.
        let heard = lab
            .connect(who)
            .ok()
            .and_then(|mut browser| browser.asks("GET", "/", &["Host: localhost"], ""));
        assert!(heard.is_none(), "{why}");
        becomes(before + 1, why, count);
    }
    lab.reads_again(&Written {
        denied: true,
        ..WRITTEN
    });
    let heard = lab.connect(Some(&lab.admin)).ok();
    let heard = heard.and_then(|mut one| one.asks("GET", "/", &["Host: localhost"], ""));
    assert!(heard.is_none());
    let (places, _) = lab.door.console().unwrap();
    becomes(1, "denied", || {
        places.counts().denied.load(Ordering::SeqCst)
    });
    // The log has who it was, by its fingerprint.
    let log = LOG.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let fingerprint = lab.app.fingerprint().to_lowercase();
    let line = format!("SHA-256 {fingerprint}, is of a client that has not the console: closed");
    assert!(log.contains(&line), "{line}");
    // None of them is counted with those of KMIP.
    assert_eq!(lab.door.counts().not_enrolled.load(Ordering::SeqCst), 0);
    assert_eq!(lab.door.counts().tls.load(Ordering::SeqCst), 0);
    // And who has it is heard.
    assert_eq!(lab.browser(&lab.looks).session().status, 401);
}

/// It can do less than its client in KMIP, and the console asks nobody what a
/// user of the catalogue may. The door of KMIP does let it in.
#[test]
fn the_certificate_of_a_user_made_by_kmip_is_not_heard() {
    let lab = Lab::start();
    lab.trail.makes_users.store(true, Ordering::SeqCst);
    let heard = lab.connect(Some(&lab.made)).ok();
    let heard = heard.and_then(|mut one| one.asks("GET", "/", &["Host: localhost"], ""));
    assert!(heard.is_none());
    let (places, _) = lab.door.console().unwrap();
    let not_enrolled = || places.counts().not_enrolled.load(Ordering::SeqCst);
    becomes(1, "not enrolled", not_enrolled);
    let kmip = lab.door.address().unwrap().port();
    let _open = lab.connect_to(kmip, Some(&lab.made)).unwrap();
    let accepted = || lab.door.counts().accepted.load(Ordering::SeqCst);
    becomes(1, "accepted", accepted);
}

#[test]
fn a_connection_ends_when_the_console_is_taken_from_its_client() {
    let lab = Lab::start();
    let mut admin = lab.signed_in(&lab.admin);
    let mut looks = lab.signed_in(&lab.looks);
    assert_eq!(admin.session().json()["may"], json!(["look", "change"]));
    assert_eq!(looks.session().json()["may"], json!(["look"]));
    // Less of it: the connection and the session stay, with less.
    for less in [
        Written {
            admin: Some(false),
            ..WRITTEN
        },
        Written {
            changes: false,
            ..WRITTEN
        },
    ] {
        assert_eq!(lab.reads_again(&less), 0);
        assert_eq!(admin.session().json()["may"], json!(["look"]));
    }
    // None of it, while the connection waits.
    assert_eq!(
        lab.reads_again(&Written {
            admin: None,
            ..WRITTEN
        }),
        1
    );
    assert!(admin.is_closed());
    lab.trail.waits_for("admin ana endSession client_changed");
    // Given back, its old session is not.
    lab.reads_again(&WRITTEN);
    let mut again = lab.browser(&lab.admin);
    again.cookie = admin.cookie.clone();
    assert_eq!(again.session().code(), "not_signed_in");
    // The other never noticed.
    assert_eq!(looks.session().status, 200);
}

/// Each check by itself: everything else of the request is right, and somebody
/// signed in sends it.
#[test]
fn what_the_page_did_not_ask_is_refused() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    let without = |all: &[&'static str], gone: &str| -> Vec<&'static str> {
        let kept = all.iter().filter(|header| !header.starts_with(gone));
        kept.copied().collect()
    };
    let with = |all: &[&'static str], gone: &str, new: &'static str| {
        let mut all = without(all, gone);
        all.push(new);
        all
    };
    let twice = |all: &[&'static str], new: &'static str| [all, &[new]].concat();

    let body = r#"{"user":"ana","password":"x"}"#;
    let changing = |headers| ("POST", SESSION, headers, body);
    let looking = |headers| ("GET", SESSION, headers, "");
    for ((method, path, headers, body), status, code) in [
        (looking(without(&LOOKS, "Host")), 400, "bad_request"),
        (looking(with(&LOOKS, "Host", "Host:")), 400, "bad_request"),
        (
            looking(twice(&LOOKS, "Host: localhost")),
            400,
            "bad_request",
        ),
        (
            looking(without(&LOOKS, "X-KMIPKit")),
            403,
            "not_from_the_console",
        ),
        (
            looking(with(&LOOKS, "X-KMIPKit", "X-KMIPKit-Console: 2")),
            403,
            "not_from_the_console",
        ),
        (
            looking(twice(&LOOKS, "X-KMIPKit-Console: 1")),
            400,
            "bad_request",
        ),
        (
            looking(with(&LOOKS, "Sec-Fetch", "Sec-Fetch-Site: cross-site")),
            403,
            "not_from_the_console",
        ),
        (
            looking(with(&LOOKS, "Sec-Fetch", "Sec-Fetch-Site: same-site")),
            403,
            "not_from_the_console",
        ),
        // Written in the address bar: not the API.
        (
            looking(with(&LOOKS, "Sec-Fetch", "Sec-Fetch-Site: none")),
            403,
            "not_from_the_console",
        ),
        (
            looking(twice(&LOOKS, "Sec-Fetch-Site: same-origin")),
            400,
            "bad_request",
        ),
        (
            changing(without(&CHANGES, "X-KMIPKit")),
            403,
            "not_from_the_console",
        ),
        (
            changing(without(&CHANGES, "Origin")),
            403,
            "not_from_the_console",
        ),
        (
            changing(with(&CHANGES, "Origin", "Origin: https://evil.example")),
            403,
            "not_from_the_console",
        ),
        (
            changing(with(&CHANGES, "Origin", "Origin: http://localhost")),
            403,
            "not_from_the_console",
        ),
        (
            changing(with(&CHANGES, "Origin", "Origin: https://localhost:8443")),
            403,
            "not_from_the_console",
        ),
        (
            changing(with(
                &CHANGES,
                "Origin",
                "Origin: https://localhost.evil.example",
            )),
            403,
            "not_from_the_console",
        ),
        (
            changing(with(&CHANGES, "Origin", "Origin: null")),
            403,
            "not_from_the_console",
        ),
        (
            changing(twice(&CHANGES, "Origin: https://localhost")),
            400,
            "bad_request",
        ),
        (changing(without(&CHANGES, "Content-Type")), 415, "not_json"),
        (
            changing(with(&CHANGES, "Content-Type", "Content-Type: text/plain")),
            415,
            "not_json",
        ),
        (
            changing(with(
                &CHANGES,
                "Content-Type",
                "Content-Type: application/jsonp",
            )),
            415,
            "not_json",
        ),
        (
            changing(twice(&CHANGES, "Content-Type: application/json")),
            400,
            "bad_request",
        ),
        // To sign out is to change something too.
        (
            ("DELETE", SESSION, without(&CHANGES, "Origin"), ""),
            403,
            "not_from_the_console",
        ),
        (
            ("DELETE", SESSION, LOOKS.to_vec(), ""),
            403,
            "not_from_the_console",
        ),
        // And the page is not for a frame, a script or a link of another site.
        (
            (
                "GET",
                "/",
                vec!["Host: localhost", "Sec-Fetch-Site: cross-site"],
                "",
            ),
            403,
            "not_from_the_console",
        ),
        (
            (
                "GET",
                HASHED,
                vec!["Host: localhost", "Sec-Fetch-Site: same-site"],
                "",
            ),
            403,
            "not_from_the_console",
        ),
    ] {
        let said = browser.asks(method, path, &headers, body);
        let said = said.expect("an answer");
        assert_eq!(
            (said.status, said.code().as_str()),
            (status, code),
            "{method} {headers:?}"
        );
        assert!(said.header("Set-Cookie").is_none());
    }
    // Not one of them was a try, nor ended the session. That somebody asked from
    // elsewhere is said once for each call, however many there were.
    let lines = [
        "admin ana signIn success",
        "admin - getSession failed: not_from_the_console",
        "admin - signIn failed: not_from_the_console",
        "admin - signOut failed: not_from_the_console",
        "admin - (unknown) failed: not_from_the_console",
    ];
    assert_eq!(lab.trail.lines(), lines);
    assert_eq!(browser.session().status, 200);
    // What a browser writes when its address is written, or it is an old one.
    for headers in [
        vec!["Host: localhost", "Sec-Fetch-Site: none"],
        vec!["Host: localhost", "Sec-Fetch-Site: same-origin"],
        vec!["Host: localhost"],
    ] {
        assert_eq!(browser.asks("GET", "/", &headers, "").unwrap().status, 200);
    }
    let kind = with(
        &CHANGES,
        "Content-Type",
        "Content-Type: Application/JSON; charset=utf-8",
    );
    let said = browser.asks("POST", SESSION, &kind, body).unwrap();
    assert_eq!(said.code(), "wrong_user_or_password");
    // The origin is that of the address it was opened by, with its port.
    let other = [
        "Host: kms.example:9443",
        LOOKS[1],
        LOOKS[2],
        "Origin: https://kms.example:9443",
        CHANGES[4],
    ];
    let said = browser.asks("POST", SESSION, &other, body).unwrap();
    assert_eq!(said.code(), "wrong_user_or_password");
}

/// Whoever comes from the warning of a browser, or by a link of another site, is told
/// so in a page, and goes on by its link. No other site gets anything else by it.
#[test]
fn who_opens_the_console_from_another_page_is_shown_the_way_in() {
    let lab = Lab::start();
    let mut browser = lab.browser(&lab.admin);
    let opens = |from: &'static str| {
        [
            "Host: localhost",
            from,
            "Sec-Fetch-Mode: navigate",
            "Sec-Fetch-Dest: document",
            "Sec-Fetch-User: ?1",
        ]
    };
    let (cross, same) = ("Sec-Fetch-Site: cross-site", "Sec-Fetch-Site: same-origin");
    // It says the same whatever was asked for, and whatever else was sent.
    let markup = "/objects/<img%20src=x>\"'?client=<script>alert(1)</script>&a=marker";
    for (path, from) in [
        ("/", cross),
        ("/", "Sec-Fetch-Site: same-site"),
        (markup, cross),
        (HASHED, cross),
        ("/assets/none.js", cross),
    ] {
        let mut headers = opens(from).to_vec();
        headers.push("Referer: https://evil.example/marker");
        let said = browser.asks("GET", path, &headers, "").unwrap();
        assert_eq!(said.status, 403, "{path}");
        assert_eq!(
            said.header("Content-Type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(said.header("Cache-Control"), Some("no-store"));
        assert!(said.header("Content-Security-Policy").is_some());
        assert!(said.header("Set-Cookie").is_none());
        assert_eq!(said.text(), OPENED_FROM_ELSEWHERE, "{path}");
    }
    // One link, to the console, and nothing that its policy would refuse.
    let page = OPENED_FROM_ELSEWHERE;
    assert_eq!(page.matches("href=").count(), 1);
    assert!(page.contains("<a href=\"/\">Open the console</a>"));
    for refused in ["<script", "<style", "style=", "src=", "<form", "http"] {
        assert!(!page.contains(refused), "{refused}");
    }
    let handler = |word: &str| word.starts_with("on") && word.contains('=');
    assert!(!page.split_whitespace().any(handler));
    // What the link asks for.
    let said = browser.asks("GET", "/", &opens(same), "").unwrap();
    assert_eq!((said.status, said.text().as_str()), (200, "the page"));

    // A script, a frame or a form of another site is answered as it was; and so is
    // whatever asks for the API, or is not sure of what it is.
    let with = |mode: &'static str, dest: &'static str| ["Host: localhost", cross, mode, dest];
    let (navigates, document) = ("Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document");
    for (method, path, headers) in [
        (
            "GET",
            "/",
            with("Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty"),
        ),
        (
            "GET",
            "/",
            with("Sec-Fetch-Mode: no-cors", "Sec-Fetch-Dest: empty"),
        ),
        (
            "GET",
            "/",
            with("Sec-Fetch-Mode: no-cors", "Sec-Fetch-Dest: script"),
        ),
        ("GET", "/", with(navigates, "Sec-Fetch-Dest: iframe")),
        ("GET", "/", with(navigates, "X: y")),
        ("GET", "/", with("X: y", document)),
        ("POST", "/", with(navigates, document)),
        ("GET", SESSION, with(navigates, document)),
        ("GET", "/api/v1/things", with(navigates, document)),
        ("GET", "/api", with(navigates, document)),
    ] {
        let said = browser.asks(method, path, &headers, "").unwrap();
        assert_eq!(
            said.code(),
            "not_from_the_console",
            "{method} {path} {headers:?}"
        );
    }
    // It is counted and said as any other.
    let counted: Vec<_> = lab.requests.results().collect();
    let refused = ("page", "not_from_the_console", 12);
    assert!(counted.contains(&refused), "{counted:?}");
    let lines = [
        "admin - (unknown) failed: not_from_the_console",
        "admin - getSession failed: not_from_the_console",
        "admin - listThings failed: not_from_the_console",
    ];
    assert_eq!(lab.trail.lines(), lines);
}

/// What is said once a minute is of one client and one call, and what is counted
/// says which call it was.
#[test]
fn no_request_from_elsewhere_hides_that_of_another() {
    let lab = Lab::start();
    let mut browsers = [lab.browser(&lab.looks), lab.signed_in(&lab.admin)];
    let (looks, admin) = (0, 1);
    let forged = [LOOKS[0], "Sec-Fetch-Site: cross-site", LOOKS[2]];
    for (who, method, path, times) in [
        (looks, "GET", SESSION, 3),
        (admin, "DELETE", SESSION, 20),
        (admin, "GET", SESSION, 2),
        (admin, "GET", "/", 4),
    ] {
        for _ in 0..times {
            let said = browsers[who].asks(method, path, &forged, "").unwrap();
            assert_eq!(said.code(), "not_from_the_console");
        }
    }
    let lines = [
        "admin ana signIn success",
        "looks - getSession failed: not_from_the_console",
        "admin - signOut failed: not_from_the_console",
        "admin - getSession failed: not_from_the_console",
        "admin - (unknown) failed: not_from_the_console",
    ];
    assert_eq!(lab.trail.lines(), lines);
    let counted: Vec<_> = lab.requests.results().collect();
    for one in [
        ("page", "not_from_the_console", 4),
        ("getSession", "not_from_the_console", 5),
        ("signIn", SUCCESS, 1),
        ("signOut", "not_from_the_console", 20),
    ] {
        assert!(counted.contains(&one), "{one:?}: {counted:?}");
    }
    assert_eq!(counted.len(), 4, "{counted:?}");
}

/// The two sides together: neither the tests of the page nor those above see that
/// one writes what the other refuses.
#[test]
fn the_page_in_a_browser_signs_in_looks_and_signs_out() {
    let lab = Lab::start();
    let mut browser = lab.browser(&lab.admin);
    let mut asks = |method: &str, origin: &str, body: &str| {
        let said = browser.page_asks(method, origin, SESSION, body);
        if let Some(cookie) = said.header("Set-Cookie") {
            browser.cookie = Some(cookie.split(';').next().unwrap().to_owned());
        }
        said
    };
    let ana = json!({ "user": "ana", "password": PASSWORD }).to_string();
    assert_eq!(asks("GET", OPENED_AT, "").code(), "not_signed_in");
    // What a browser says for a page that tells nobody where it is, whoever made it.
    assert_eq!(asks("POST", "null", &ana).code(), "not_from_the_console");
    assert_eq!(asks("POST", OPENED_AT, &ana).status, 200);
    let said = asks("GET", OPENED_AT, "");
    assert_eq!(said.json()["user"]["name"], "ana");
    assert_eq!(asks("DELETE", "null", "").code(), "not_from_the_console");
    assert_eq!(asks("GET", OPENED_AT, "").status, 200);
    assert_eq!(asks("DELETE", OPENED_AT, "").status, 204);
    assert_eq!(asks("GET", OPENED_AT, "").code(), "not_signed_in");
}

/// The address of a screen has what somebody looks for in it: a client, an object.
/// The browser sends it in `Referer`, and as the path when the screen is opened.
#[test]
fn what_somebody_looks_for_in_a_screen_is_written_nowhere() {
    let lab = Lab::start();
    let mut browser = lab.browser(&lab.admin);
    let body = |password: &str| json!({ "user": "ana", "password": password }).to_string();
    let (screen, call) = (
        format!("/objects?client={FILTER}"),
        format!("/api/v1/none?client={FILTER}"),
    );
    let mut told = String::new();
    for (method, origin, path, body, status) in [
        ("GET", OPENED_AT, &*screen, "", 200),
        ("GET", OPENED_AT, &call, "", 401),
        ("POST", OPENED_AT, SESSION, &body("wrong"), 401),
        ("POST", OPENED_AT, SESSION, "{", 400),
        ("POST", "null", SESSION, "", 403),
        ("DELETE", "null", &screen, "", 403),
        ("POST", OPENED_AT, &screen, "", 405),
        ("POST", OPENED_AT, SESSION, &body(PASSWORD), 200),
        ("GET", OPENED_AT, &call, "", 404),
        ("DELETE", OPENED_AT, &call, "", 404),
        ("DELETE", OPENED_AT, SESSION, "", 204),
    ] {
        let said = browser.page_asks(method, origin, path, body);
        assert_eq!(said.status, status, "{method} {path}");
        if let Some(cookie) = said.header("Set-Cookie") {
            browser.cookie = Some(cookie.split(';').next().unwrap().to_owned());
        }
        told += &format!("{:?} {}\n", said.headers, said.text());
    }
    // The cookie of somebody else, and what is not a request at all.
    let mut thief = lab.browser(&lab.looks);
    thief.cookie = lab.signed_in(&lab.admin).cookie.clone();
    let said = thief.page_asks("GET", OPENED_AT, &call, "");
    told += &said.text();
    let wrong = format!("GET {screen} HTTP/1.1\r\nReferer: {FILTER}\r\nContent-Length: x\r\n\r\n");
    let said = browser.sends(wrong.as_bytes()).unwrap();
    assert_eq!(said.status, 400);
    told += &said.text();
    lab.trail.waits_for("admin ana signOut success");
    let log = LOG.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(log.contains("sent what is not a request of HTTP"));
    for (place, all) in [
        ("an answer", told),
        ("the trail", lab.trail.lines().join("\n")),
        ("the log", log),
    ] {
        assert!(!all.contains(FILTER), "{place}: {all}");
    }
}

#[test]
fn every_answer_has_the_same_headers_and_none_of_cors() {
    let lab = Lab::start();
    let policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                  font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
                  frame-ancestors 'none'";
    let good = |said: &Said, what: &str| {
        for (name, value) in [
            ("Content-Security-Policy", policy),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Strict-Transport-Security", "max-age=31536000"),
        ] {
            assert_eq!(said.header(name), Some(value), "{what}: {name}");
        }
        assert!(said.header("Cache-Control").is_some(), "{what}");
        for (name, _) in &said.headers {
            let name = name.to_lowercase();
            assert!(
                !name.starts_with("access-control-") && name != "server",
                "{what}: {name}"
            );
        }
    };
    let mut browser = lab.signed_in(&lab.admin);
    let asks_first = [
        "Host: localhost",
        "Origin: https://evil.example",
        "Access-Control-Request-Method: POST",
    ];
    for (method, path, headers, status) in [
        ("GET", "/", &LOOKS[..], 200),
        ("HEAD", "/", &LOOKS, 200),
        ("GET", HASHED, &LOOKS, 200),
        ("GET", "/assets/none.js", &LOOKS, 404),
        ("GET", SESSION, &LOOKS, 200),
        ("GET", "/api/v1/none", &LOOKS, 404),
        ("GET", SESSION, &LOOKS[..2], 403),
        ("GET", "/", &LOOKS[1..], 400),
        ("OPTIONS", SESSION, &asks_first, 405),
        ("OPTIONS", "/", &asks_first, 405),
        ("POST", "/", &CHANGES, 405),
        ("POST", SESSION, &CHANGES[..4], 415),
        ("POST", SESSION, &CHANGES, 400),
        ("DELETE", SESSION, &CHANGES, 204),
        ("GET", SESSION, &LOOKS, 401),
    ] {
        let said = browser.asks(method, path, headers, "").unwrap();
        assert_eq!(said.status, status, "{method} {path}");
        good(&said, &format!("{method} {path}"));
    }
    good(&browser.signs_in("ana", "wrong"), "a wrong password");
    good(&browser.signs_in("ana", PASSWORD), "a right one");
    lab.trail.away.store(true, Ordering::SeqCst);
    good(&browser.signs_in("ana", PASSWORD), "with no catalogue");
    // What is not a request at all, each on a connection of its own.
    for (sent, status) in [
        ("GET /\r\n\r\n", 400),
        ("POST / HTTP/1.1\r\nContent-Length: 9999999\r\n\r\n", 413),
    ] {
        let mut browser = lab.browser(&lab.admin);
        let said = browser.sends(sent.as_bytes()).unwrap();
        assert_eq!(said.status, status);
        good(&said, sent);
        assert!(browser.is_closed());
    }
}

/// One request hidden in another, or two readings of where one ends: what is
/// hidden, which asks for the icon, is never answered.
#[test]
fn a_request_is_read_in_one_way() {
    let lab = Lab::start();
    let hidden = "GET /icon.svg HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let next = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let length = format!("Content-Length: {}", hidden.len());
    let chunk = format!("{:x}\r\n{hidden}\r\n0\r\n\r\n", hidden.len());
    let asks = |line: &str, headers: &str, body: &str| {
        format!("{line} HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n\r\n{body}{next}")
    };
    let (post, chunked) = (format!("POST {SESSION}"), "Transfer-Encoding: chunked");
    for (what, sent, statuses) in [
        // The body of what is refused, or has none, is read and is nothing.
        (
            "a refused body",
            asks(&post, &length, hidden),
            &[403, 200][..],
        ),
        (
            "a GET with a body",
            asks("GET /x", &length, hidden),
            &[200, 200],
        ),
        ("chunks", asks("PUT /", chunked, &chunk), &[405, 200]),
        // Where it ends can be read in two ways: the connection ends.
        (
            "both lengths",
            asks("GET /", &format!("Content-Length: 4\r\n{chunked}"), &chunk),
            &[400],
        ),
        (
            "two lengths",
            asks("GET /", &format!("Content-Length: 0\r\n{length}"), hidden),
            &[400],
        ),
        (
            "a sign",
            asks("GET /", "Content-Length: +5", hidden),
            &[400],
        ),
        (
            "a space before the colon",
            asks("GET /", "Content-Length : 5", hidden),
            &[400],
        ),
        (
            "a line that goes on",
            asks("GET /", "X: y\r\n Z: z", hidden),
            &[400],
        ),
        ("a CR alone", asks("GET /", "X: y\rZ: z", hidden), &[400]),
    ] {
        let mut browser = lab.browser(&lab.admin);
        browser.stream.write_all(sent.as_bytes()).unwrap();
        for status in statuses {
            let said = browser.reads(false).expect(what);
            assert_eq!(said.status, *status, "{what}");
            assert_ne!(said.body, b"the icon", "{what}");
        }
        match statuses {
            [400] => assert!(browser.is_closed(), "{what}"),
            _ => assert_eq!(browser.asks("GET", "/", &LOOKS, "").unwrap().status, 200),
        }
    }
}

#[test]
fn a_file_is_one_of_the_table_and_any_other_path_is_the_page() {
    let lab = Lab::start();
    let mut browser = lab.browser(&lab.looks);
    let mut get = |path: &str| browser.asks("GET", path, &["Host: localhost"], "").unwrap();
    let script = get(HASHED);
    assert_eq!(script.body, b"the script");
    assert_eq!(
        script.header("Content-Type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(
        script.header("Cache-Control"),
        Some("public, max-age=31536000, immutable")
    );
    let icon = get("/icon.svg?v=2");
    assert_eq!(
        (icon.body.as_slice(), icon.header("Content-Type")),
        (&b"the icon"[..], Some("image/svg+xml"))
    );
    assert_eq!(icon.header("Cache-Control"), Some("no-cache"));
    // The routes of the page, and whatever tries to be something else: nothing
    // is decoded, joined or looked for, so all of them are the page.
    for path in [
        "/",
        "/index.html",
        "/objects/a%2Fb",
        "/../../../../etc/passwd",
        "/..%2f..%2f..%2fetc%2fpasswd",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/..\\..\\windows",
        "//etc/passwd",
        "//api/v1/session",
        "/%61pi/v1/session",
        "/API/v1/session",
        "/apis",
        "/index.html%00.js",
        "/?/api/v1/session",
    ] {
        let said = get(path);
        assert_eq!(
            (said.status, said.body.as_slice()),
            (200, &b"the page"[..]),
            "{path}"
        );
        assert_eq!(
            said.header("Content-Type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(said.header("Cache-Control"), Some("no-cache"));
    }
    // One that is missing among the files is missing, and is not the page.
    for path in [
        "/assets/",
        "/assets/old-00000000.js",
        "/assets/../index.html",
        "/assets//index-B1x2Yz_9.js",
    ] {
        assert_eq!(get(path).code(), "not_found", "{path}");
    }
    // A path has no such characters, and one that is too long is not read.
    for target in [
        "index.html",
        "*",
        "https://localhost/",
        "/a\0b",
        "/a\u{7f}",
        "/\u{e9}",
    ] {
        assert_eq!(get(target).code(), "bad_request", "{target:?}");
    }
    let long = format!(
        "GET /{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "a".repeat(9000)
    );
    assert_eq!(
        browser.sends(long.as_bytes()).unwrap().code(),
        "bad_request"
    );
    assert!(browser.is_closed());
}

#[test]
fn a_method_does_what_it_is_for_and_no_other_is_there() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    for path in ["/", HASHED] {
        let get = browser.asks("GET", path, &LOOKS, "").unwrap();
        let head = browser.asks("HEAD", path, &LOOKS, "").unwrap();
        // The next answer starts where it should: no body was sent.
        assert_eq!(get.headers, head.headers);
        assert!(head.body.is_empty());
        for method in [
            "POST", "DELETE", "PUT", "PATCH", "OPTIONS", "TRACE", "CONNECT", "get", "X",
        ] {
            let said = browser.asks(method, path, &CHANGES, "").unwrap();
            assert_eq!(said.code(), "method_not_allowed", "{method} {path}");
            assert_eq!(said.header("Allow"), Some("GET, HEAD"));
        }
    }
    for method in ["PUT", "PATCH", "OPTIONS", "TRACE", "PROPFIND"] {
        let said = browser.asks(method, SESSION, &CHANGES, "").unwrap();
        assert_eq!(said.code(), "method_not_allowed", "{method}");
        assert_eq!(said.header("Allow"), Some("GET, HEAD, POST, DELETE"));
    }
    let head = browser.asks("HEAD", SESSION, &LOOKS, "").unwrap();
    assert_eq!(
        (head.status, head.header("Content-Type")),
        (200, Some("application/json"))
    );
    assert_eq!(browser.session().status, 200);
}

#[test]
fn whoever_has_not_signed_in_is_told_the_name_of_the_product_and_nothing_else() {
    let lab = Lab::start();
    let mut browser = lab.browser(&lab.admin);
    // Every path of the API, there or not: what is there is not said.
    for (method, path) in [
        ("GET", SESSION),
        ("GET", "/api"),
        ("GET", "/api/"),
        ("GET", "/api/v1/objects"),
        ("GET", "/api/v1/session/"),
        ("GET", "/api/../index.html"),
        ("POST", "/api/v1/objects"),
        ("DELETE", "/api/v1/objects"),
    ] {
        let headers = if method == "GET" {
            &LOOKS[..]
        } else {
            &CHANGES
        };
        let said = browser.asks(method, path, headers, "").unwrap();
        assert_eq!(
            (said.status, said.code().as_str()),
            (401, "not_signed_in"),
            "{method} {path}"
        );
        let problem = said.json();
        assert_eq!(problem["product"], json!({ "name": "Acme KMS" }));
        assert_eq!(problem.as_object().unwrap().len(), 6);
        let detail = "nobody has signed in, or the session ended";
        assert_eq!(problem["detail"], detail);
    }
    // A page that finds its session over does this by itself.
    assert!(lab.trail.lines().is_empty());

    let said = browser.signs_in("ana", PASSWORD);
    let cookie = said.header("Set-Cookie").unwrap();
    let token = cookie.strip_prefix("__Host-console=").unwrap();
    let (token, how) = token.split_once(';').unwrap();
    assert!(token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(how, " Path=/; Secure; HttpOnly; SameSite=Strict");
    let session = json!({
        "product": {
            "name": "Acme KMS",
            "version": "7.1",
            "built_on": PRODUCT.about()[1],
            "source": "https://example.com/acme-kms",
        },
        "client": { "name": "admin" },
        "user": { "name": "ana" },
        "may": ["look", "change"],
        "tenants": ["default"],
        "notices": ["a notice"],
        "ends_in": { "idle_seconds": 900, "longest_seconds": 28800 },
    });
    assert_eq!(said.json(), session);
    assert_eq!(form(&session), form(&example("v1/session.POST")));
    let said = browser.session();
    assert_eq!(form(&said.json()), form(&example("v1/session.GET")));
    assert_eq!(said.header("Content-Type"), Some("application/json"));
    assert_eq!(said.header("Cache-Control"), Some("no-store"));
    assert_eq!(said.json()["user"]["name"], "ana");
    // The token is in no answer but that header.
    assert!(!said.text().contains(token));
    assert_eq!(
        browser
            .asks("GET", "/api/v1/none", &LOOKS, "")
            .unwrap()
            .code(),
        "no_such_call"
    );
}

#[test]
fn a_session_is_of_the_certificate_that_made_it_until_it_is_signed_out() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    let cookie = browser.cookie.clone();
    // The same, in another connection of the same certificate.
    let mut same = lab.browser(&lab.admin);
    same.cookie = cookie.clone();
    assert_eq!(same.session().status, 200);
    // With another certificate it is nobody's, though its client has a user of
    // that name and password; and it goes on being good for its own.
    let mut other = lab.browser(&lab.looks);
    other.cookie = cookie.clone();
    assert_eq!(other.session().code(), "not_signed_in");
    // To sign out leaves no session, and there was none here: that of the
    // other goes on.
    assert_eq!(other.signs_out().status, 204);
    assert_eq!(browser.session().status, 200);
    // Nor with another certificate of the same client, which has the same users.
    let mut renewed = lab.browser(&lab.renewed);
    renewed.cookie = cookie.clone();
    assert_eq!(renewed.session().code(), "not_signed_in");
    assert_eq!(renewed.signs_in("ana", PASSWORD).status, 200);
    assert_eq!(renewed.signs_out().status, 204);
    // A token nobody gave, none, and two of them.
    let own = cookie.clone().unwrap();
    for wrong in [
        format!("{COOKIE}={}", "0".repeat(64)),
        format!("{COOKIE}="),
        own.replace("__Host-console", "console"),
        format!("{own}; {COOKIE}=0"),
        format!("{own}; {own}"),
    ] {
        same.cookie = Some(wrong.clone());
        assert_eq!(same.session().code(), "not_signed_in", "{wrong}");
    }
    same.cookie = Some(format!("theme=dark; {own}"));
    assert_eq!(same.session().status, 200);

    let said = browser.signs_out();
    assert_eq!((said.status, said.body.len()), (204, 0));
    let cleared = "__Host-console=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";
    assert_eq!(said.header("Set-Cookie"), Some(cleared));
    // In every connection, though the browser still sends it.
    for browser in [&mut browser, &mut same] {
        browser.cookie = cookie.clone();
        assert_eq!(browser.session().code(), "not_signed_in");
        assert_eq!(browser.signs_out().status, 204);
    }
    // The second pair is of the other certificate, and that the first came with
    // others is said once.
    let both = ["admin ana signIn success", "admin ana signOut success"];
    let other = "looks - getSession failed: session_of_another_certificate";
    becomes(5, "lines", || lab.trail.lines().len() as u64);
    let mut lines = lab.trail.lines();
    lines.sort_unstable();
    assert_eq!(lines, [both[0], both[0], both[1], both[1], other]);
}

#[test]
fn a_wrong_user_and_a_wrong_password_are_one_answer_and_who_guesses_waits() {
    let lab = Lab::with(|limits| limits.password_failures = 2, |_| {});
    let mut browser = lab.browser(&lab.admin);
    let user = browser.signs_in("nobody", PASSWORD);
    let password = browser.signs_in("ana", "wrong");
    assert_eq!(
        (user.status, user.code().as_str()),
        (401, "wrong_user_or_password")
    );
    assert_eq!((user.status, user.body), (password.status, password.body));
    assert_eq!(user.headers, password.headers);
    // Which field is wrong, and nothing of what was sent.
    let (missing, text) = ("is missing", "must be a text, and not empty");
    for (wrong, errors) in [
        ("x", json!([])),
        ("[]", json!([])),
        ("{}", json!([["user", missing], ["password", missing]])),
        (r#"{"user":"ana"}"#, json!([["password", missing]])),
        (
            r#"{"user":"","password":1}"#,
            json!([["user", text], ["password", text]]),
        ),
        (
            r#"{"user":"ana","password":"x","sent":1}"#,
            json!([[null, "has another field"]]),
        ),
    ] {
        let said = browser.asks("POST", SESSION, &CHANGES, wrong).unwrap();
        assert_eq!(said.code(), "bad_request", "{wrong}");
        let found = said.json()["errors"].clone();
        let found = found.as_array().unwrap().iter();
        let found: Vec<_> = found.map(|one| json!([one["path"], one["why"]])).collect();
        assert_eq!(json!(found), errors, "{wrong}");
        assert!(!said.text().contains("sent"), "{wrong}");
    }
    // Open already: the wait is of a second.
    let mut another = lab.browser(&lab.admin);
    // Two are free. The third brings a wait, in which the right one is not
    // looked at, by this browser nor by another.
    assert_eq!(browser.signs_in("ana", "wrong").status, 401);
    assert_eq!(browser.signs_in("ana", "wrong").status, 401);
    let said = another.signs_in("ana", PASSWORD);
    assert_eq!(
        (said.status, said.code().as_str()),
        (429, "too_many_attempts")
    );
    assert_eq!(said.header("Retry-After"), Some("1"));
    let detail = "too many wrong passwords: try again in 1 s";
    assert_eq!(said.json()["detail"], detail);
    // The others do not wait for it.
    assert_eq!(browser.signs_in("bo", "the password of bo").status, 200);
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(browser.signs_in("ana", PASSWORD).status, 200);
    let lines = [
        "admin (unknown) signIn failed: wrong_user_or_password",
        "admin ana signIn failed: wrong_user_or_password",
        "admin ana signIn failed: wrong_user_or_password",
        "admin ana signIn failed: wrong_user_or_password",
        "admin ana signIn failed: too_many_attempts",
        "admin bo signIn success",
        "admin ana signIn success",
        "admin bo endSession signed_in_again",
    ];
    lab.trail.waits_for(lines[7]);
    assert_eq!(lab.trail.lines(), lines);
    // A wrong one with a text that would be searched for, and the right one: in
    // no line and in no log.
    browser.signs_in("ana", "a wrong password somebody typed");
    browser.signs_in("a password typed as a name", "x");
    let log = LOG.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let everywhere = log + &lab.trail.lines().join("\n");
    for secret in [PASSWORD, "somebody typed", "typed as a name"] {
        assert!(!everywhere.contains(secret), "{secret}");
    }
}

/// It is made neither JSON nor a try, and the connection goes on.
#[test]
fn a_sign_in_that_is_too_large_is_not_looked_at() {
    let lab = Lab::start();
    let mut browser = lab.browser(&lab.admin);
    let body = json!({ "user": "ana", "password": PASSWORD }).to_string();
    for large in [format!("{body:8193}"), "[0,".repeat(2731)] {
        assert_eq!(large.len(), 8193);
        let said = browser.asks("POST", SESSION, &CHANGES, &large).unwrap();
        assert_eq!(said.code(), "too_large");
    }
    assert!(lab.trail.lines().is_empty());
    let largest = format!("{body:8192}");
    let said = browser.asks("POST", SESSION, &CHANGES, &largest).unwrap();
    assert_eq!(said.status, 200);
}

/// The browser has one cookie: that of the session before would be open with
/// nobody to sign it out.
#[test]
fn whoever_signs_in_again_has_one_session() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    let before = browser.cookie.clone();
    let mut old = lab.browser(&lab.admin);
    old.cookie = before.clone();
    // One that is not let in stays where it was.
    assert_eq!(browser.signs_in("bo", "wrong").status, 401);
    assert_eq!(old.session().status, 200);
    assert_eq!(browser.signs_in("bo", "the password of bo").status, 200);
    assert_eq!(browser.session().json()["user"]["name"], "bo");
    assert_eq!(old.session().code(), "not_signed_in");
    lab.trail.waits_for("admin ana endSession signed_in_again");
    // Only one that is of the same certificate: that of somebody else goes on.
    let mut looks = lab.browser(&lab.looks);
    looks.cookie = browser.cookie.clone();
    assert_eq!(looks.signs_in("ana", PASSWORD).status, 200);
    assert_eq!(browser.session().status, 200);
    assert_eq!(lab.door.console().unwrap().1, 2);
}

#[test]
fn a_session_that_comes_with_another_certificate_is_said_and_not_each_time() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    let mut thief = lab.browser(&lab.looks);
    let line = "looks - getSession failed: session_of_another_certificate";
    let lines = || {
        lab.trail
            .lines()
            .into_iter()
            .filter(|one| one == line)
            .count()
    };
    // One that nobody gave, and one that is over, are of nobody.
    let mut over = lab.signed_in(&lab.admin);
    let cookie = over.cookie.clone();
    assert_eq!(over.signs_out().status, 204);
    for cookie in [Some(format!("{COOKIE}={}", "0".repeat(64))), cookie] {
        thief.cookie = cookie;
        assert_eq!(thief.session().code(), "not_signed_in");
    }
    assert_eq!(lines(), 0);
    thief.cookie = browser.cookie.clone();
    for _ in 0..3 {
        assert_eq!(thief.session().code(), "not_signed_in");
        assert_eq!(thief.signs_out().status, 204);
    }
    assert_eq!(lines(), 1);
    // The log has whose it was, and the certificate it came with.
    let log = LOG.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let fingerprint = lab.looks.fingerprint().to_lowercase();
    let sent = format!("\"looks\": its certificate, SHA-256 {fingerprint}, sent the cookie");
    assert!(log.contains(&sent), "{sent}");
    assert!(log.contains("that of the user \"ana\" of \"admin\""));
    // Another session is another theft.
    thief.cookie = lab.signed_in(&lab.admin).cookie.clone();
    assert_eq!(thief.session().code(), "not_signed_in");
    assert_eq!(lines(), 2);
    // Whose it is notices nothing.
    assert_eq!(browser.session().status, 200);
}

#[test]
fn a_session_ends_when_nobody_uses_it_and_at_its_longest() {
    // Seconds enough for a machine that is busy, and that stops for one or two.
    let second = Duration::from_secs(1);
    let sleep_until = |began: Instant, after: Duration| {
        std::thread::sleep(after.saturating_sub(began.elapsed()));
    };
    let lab = Lab::with(|_| {}, |sessions| sessions.session_idle = 4 * second);
    let mut browser = lab.signed_in(&lab.admin);
    let began = Instant::now();
    // The page asks for it by itself: that keeps nobody in.
    for quarter in 1..=4 {
        sleep_until(began, quarter * second / 4);
        assert_eq!(browser.session().status, 200);
        // Nor does what is no call.
        for (path, status) in [("/api/v1/quiet", 200), ("/api/v1/none", 404)] {
            let said = browser.asks("GET", path, &LOOKS, "").unwrap();
            assert_eq!(said.status, status, "{path}");
        }
    }
    let left = browser.session().json()["ends_in"]["idle_seconds"].as_u64();
    assert!(left.unwrap() <= 2, "one of the four is gone: {left:?}");
    sleep_until(began, 4 * second + second / 4);
    assert_eq!(browser.session().code(), "not_signed_in");
    lab.trail.waits_for("admin ana endSession idle_too_long");

    // Whoever uses it goes on, and no longer than its longest.
    let lab = Lab::with(
        |_| {},
        |sessions| {
            sessions.session_idle = 3 * second;
            sessions.session_longest = 7 * second;
        },
    );
    let mut browser = lab.signed_in(&lab.admin);
    let began = Instant::now();
    for quarter in 1..=16 {
        sleep_until(began, quarter * second / 4);
        let said = browser.asks("GET", "/api/v1/things", &LOOKS, "").unwrap();
        assert_eq!(said.status, 200);
    }
    // A use now and then until the end: it is not for being idle.
    sleep_until(began, 6 * second);
    browser.asks("GET", "/api/v1/things", &LOOKS, "").unwrap();
    sleep_until(began, 7 * second + second / 4);
    let said = browser.asks("GET", "/api/v1/things", &LOOKS, "").unwrap();
    assert_eq!(said.code(), "not_signed_in");
    lab.trail.waits_for("admin ana endSession lasted_too_long");
}

/// Its line is written when the catalogue is back. Meanwhile the log is for who
/// has to mend it: each try that fails is an error there.
#[test]
fn a_session_that_ends_with_the_catalogue_down_waits_for_its_line() {
    let second = Duration::from_secs(1);
    let lab = Lab::with(|_| {}, |sessions| sessions.session_idle = 2 * second);
    let mut browser = lab.signed_in(&lab.admin);
    lab.trail.away.store(true, Ordering::SeqCst);
    std::thread::sleep(4 * second);
    // It is over all the same.
    assert_eq!(browser.session().code(), "not_signed_in");
    assert_eq!(lab.trail.in_vain.load(Ordering::SeqCst), 1);
    lab.trail.away.store(false, Ordering::SeqCst);
    lab.trail.waits_for("admin ana endSession idle_too_long");
}

/// Neither door waits for the last lines of the console before it stops
/// answering, and the server waits for them no longer than for a request.
#[test]
fn a_server_told_to_stop_answers_nobody_while_its_last_lines_wait() {
    let lab = Lab::with(
        |limits| limits.shutdown_timeout = Duration::from_secs(1),
        |_| {},
    );
    let mut browser = lab.signed_in(&lab.admin);
    let kmip = lab.door.address().unwrap().port();
    let mut app = lab.connect_to(kmip, Some(&lab.app)).unwrap();
    let mut is_answered = || {
        // A Request Message with nothing in it: the answer is an error.
        let sent = app.stream.write_all(&[0x42, 0, 0x78, 1, 0, 0, 0, 0]);
        let mut head = [0; 8];
        if sent.is_err() || app.stream.read_exact(&mut head).is_err() {
            return false;
        }
        let length = u32::from_be_bytes(head[4..].try_into().unwrap());
        let mut rest = vec![0; length as usize];
        app.stream.read_exact(&mut rest).is_ok()
    };
    assert!(is_answered() && is_answered(), "and the connection goes on");

    // Longer than the test has.
    lab.trail.slow.store(60, Ordering::SeqCst);
    let told = Instant::now();
    lab.stop.store(true, Ordering::SeqCst);
    let soon = || assert!(told.elapsed() < Duration::from_secs(20), "it goes on");
    while is_answered() {
        soon();
        std::thread::sleep(Duration::from_millis(20));
    }
    let page = ["Host: localhost"];
    assert!(browser.asks("GET", "/", &page, "").is_none());
    while !lab.running.as_ref().unwrap().is_finished() {
        soon();
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = LOG.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let left = "the audit trail has not in time the end of 1 sessions of the console";
    assert!(log.contains(left), "{log}");
}

#[test]
fn a_session_ends_with_its_user_and_with_its_password() {
    let lab = Lab::start();
    let mut browser = lab.signed_in(&lab.admin);
    let mut bo = lab.browser(&lab.admin);
    assert_eq!(bo.signs_in("bo", "the password of bo").status, 200);
    // The certificate is the same client still, so the connection stays.
    let changed = Written {
        password: "another password",
        ..WRITTEN
    };
    assert_eq!(lab.reads_again(&changed), 0);
    assert_eq!(browser.session().code(), "not_signed_in");
    lab.trail.waits_for("admin ana endSession user_changed");
    assert_eq!(browser.signs_in("ana", PASSWORD).status, 401);
    assert_eq!(browser.signs_in("ana", "another password").status, 200);
    assert_eq!(bo.session().status, 200);
}

#[test]
fn there_are_so_many_sessions_and_no_more() {
    let lab = Lab::with(
        |_| {},
        |sessions| {
            sessions.sessions_per_user = 2;
            sessions.max_sessions = 3;
        },
    );
    let mut first = lab.signed_in(&lab.admin);
    let mut second = lab.signed_in(&lab.admin);
    // One more of the same user takes the place of the one used the longest
    // ago, which is not the first.
    assert_eq!(
        first
            .asks("GET", "/api/v1/things", &LOOKS, "")
            .unwrap()
            .status,
        200
    );
    let mut third = lab.signed_in(&lab.admin);
    assert_eq!(second.session().code(), "not_signed_in");
    assert_eq!((first.session().status, third.session().status), (200, 200));
    lab.trail
        .waits_for("admin ana endSession replaced_by_another");
    // And of all of them, whoever they are of.
    let mut bo = lab.browser(&lab.admin);
    assert_eq!(bo.signs_in("bo", "the password of bo").status, 200);
    let mut looks = lab.signed_in(&lab.looks);
    assert_eq!(first.session().code(), "not_signed_in");
    for one in [&mut third, &mut bo, &mut looks] {
        assert_eq!(one.session().status, 200);
    }
    assert_eq!(lab.door.console().unwrap().1, 3);
}

/// Nobody signs in with no line of the audit trail, and it costs no try. Who
/// was in goes on: it is then that somebody has to look.
#[test]
fn with_the_catalogue_down_nobody_signs_in_and_who_was_in_stays() {
    let lab = Lab::with(|limits| limits.password_failures = 1, |_| {});
    let mut browser = lab.signed_in(&lab.admin);
    lab.trail.away.store(true, Ordering::SeqCst);
    let mut other = lab.browser(&lab.admin);
    for password in ["wrong", "wrong", "wrong", PASSWORD] {
        let said = other.signs_in("ana", password);
        assert_eq!(
            (said.status, said.code().as_str()),
            (503, "catalogue_unavailable")
        );
        // Why, for whoever cannot get in.
        let detail = "the catalogue is not available, and what cannot be audited is refused: away";
        assert_eq!(said.json()["detail"], detail);
    }
    assert_eq!(browser.session().status, 200);
    // Nor if it falls while the password, which is right, is looked at.
    lab.trail.away.store(false, Ordering::SeqCst);
    lab.trail.goes_away.store(true, Ordering::SeqCst);
    let said = other.signs_in("ana", PASSWORD);
    assert_eq!(said.code(), "catalogue_unavailable");
    assert!(said.header("Set-Cookie").is_none());
    assert_eq!(lab.door.console().unwrap().1, 1);
    // But who is in gets out: to end a session gives nobody anything. The trail
    // is told when it is back.
    let (cookie, lines) = (browser.cookie.clone(), lab.trail.lines());
    assert_eq!(browser.signs_out().status, 204);
    browser.cookie = cookie;
    assert_eq!(browser.session().code(), "not_signed_in");
    assert_eq!(lab.door.console().unwrap().1, 0);
    assert_eq!(lab.trail.lines(), lines);
    lab.trail.away.store(false, Ordering::SeqCst);
    lab.trail.waits_for("admin ana signOut success");
    assert_eq!(other.signs_in("ana", PASSWORD).status, 200);
}

/// What the file takes from the console is gone though its change cannot be
/// written yet, and so is not taken. The rest goes on.
#[test]
fn a_change_that_waits_for_the_catalogue_ends_the_sessions_it_would_end() {
    for (written, why) in [
        (
            Written {
                password: "another password",
                ..WRITTEN
            },
            "user_changed",
        ),
        (
            Written {
                admin: None,
                ..WRITTEN
            },
            "client_changed",
        ),
        (
            Written {
                denied: true,
                ..WRITTEN
            },
            "client_changed",
        ),
    ] {
        let lab = Lab::start();
        let mut browser = lab.signed_in(&lab.admin);
        let mut looks = lab.signed_in(&lab.looks);
        lab.trail.away.store(true, Ordering::SeqCst);
        lab.door.end_sessions_over_with(&lab.clients(&written));
        assert_eq!(browser.session().code(), "not_signed_in", "{why}");
        assert_eq!(looks.session().status, 200);
        // Nobody signs in until the trail is back, and by then it is told.
        let said = browser.signs_in("ana", PASSWORD);
        assert_eq!(said.code(), "catalogue_unavailable");
        lab.trail.away.store(false, Ordering::SeqCst);
        lab.trail.waits_for(&format!("admin ana endSession {why}"));
    }
}

#[test]
fn a_connection_has_the_limits_of_the_others_and_places_of_its_own() {
    let lab = Lab::with(
        |limits| {
            limits.max_connections = 1;
            limits.max_connections_per_client = 2;
            limits.max_request_bytes = 200;
            limits.idle_timeout = Duration::from_secs(3);
        },
        |_| {},
    );
    // The one place of KMIP says nothing of those of the console.
    let mut one = lab.browser(&lab.admin);
    let mut two = lab.browser(&lab.admin);
    assert_eq!((one.session().status, two.session().status), (401, 401));
    let mut three = lab.connect(Some(&lab.admin)).unwrap();
    assert!(three.is_closed());
    let (places, _) = lab.door.console().unwrap();
    let too_many = || {
        let counts = places.counts();
        counts.too_many_of_the_client.load(Ordering::SeqCst)
    };
    becomes(1, "too many", too_many);
    assert_eq!(lab.door.connections(), 0);
    // Too large, or with no end to its headers.
    let large = "x".repeat(201);
    assert_eq!(
        one.asks("POST", SESSION, &CHANGES, &large).unwrap().code(),
        "too_large"
    );
    assert!(one.is_closed());
    let many = format!("GET / HTTP/1.1\r\n{}\r\n", "X: y\r\n".repeat(200));
    assert_eq!(two.sends(many.as_bytes()).unwrap().code(), "bad_request");
    assert!(two.is_closed());
    // Who falls silent, before a request or in the middle of one.
    for begins in ["", "GET / HTTP/1.1\r\nHost: loc"] {
        let mut silent = lab.browser(&lab.admin);
        silent.stream.write_all(begins.as_bytes()).unwrap();
        let began = Instant::now();
        assert!(silent.is_closed(), "{begins:?}");
        assert!(began.elapsed() < Duration::from_secs(10));
    }
}

/// The rule of the doors of KMIP, by the same code: a machine that is named as a
/// balancer says who connected to it, and that is the address whoever guesses
/// waits at.
#[test]
fn behind_a_balancer_the_console_goes_by_the_address_of_the_client() {
    let failures = |limits: &mut Limits| limits.password_failures = 1;
    let lab = Lab::behind(&["127.0.0.1"], failures, |_| {});
    // Without the header it is closed, whatever its certificate.
    let heard = lab.connect(Some(&lab.admin)).ok();
    let heard = heard.and_then(|mut one| one.asks("GET", "/", &["Host: localhost"], ""));
    assert!(heard.is_none());
    let (places, _) = lab.door.console().unwrap();
    let no_header = || places.counts().no_header.load(Ordering::SeqCst);
    becomes(1, "no header", no_header);

    let from = |last: u8| {
        // The PROXY protocol, version 2: its signature, a connection of TCP over
        // IPv4 and twelve bytes, two addresses and two ports.
        let start = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c";
        let addresses = [203, 0, 113, last, 10, 0, 0, 1, 0xC0, 1, 0x24, 0xE3];
        let header = [&start[..], &addresses].concat();
        let browser = lab.connect_after(&header, lab.port, Some(&lab.admin));
        browser.unwrap()
    };
    let mut guesses = from(7);
    for _ in 0..2 {
        assert_eq!(guesses.signs_in("ana", "wrong").status, 401);
    }
    assert_eq!(guesses.signs_in("ana", PASSWORD).status, 429);
    // The others come through the same balancer, and do not wait for it.
    assert_eq!(from(8).signs_in("ana", PASSWORD).status, 200);
    let log = LOG.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(
        log.contains("203.0.113.8:49153 through 127.0.0.1:"),
        "{log}"
    );
}

#[test]
fn what_was_asked_is_counted_by_its_call_and_its_result() {
    let things = Arc::new(Things::default());
    let console = Console::new(&PRODUCT, Vec::new(), &FILES, &CALLS_OF_THINGS, things);
    let requests = console.requests();
    // Every code an error has is in the list: one that is not would be `other`.
    let source = include_str!("../console.rs");
    let written = source.split("\n#[cfg(test)]").next().unwrap();
    for part in written.split("Told::problem(").skip(1) {
        let code = part.split('"').nth(1).unwrap_or_default();
        assert!(CODES.contains(&code), "{code}");
    }
    for code in CODES {
        // And in the contract.
        assert_eq!(example(&format!("problems/{code}"))["code"], code);
        requests.count("signIn", code, Duration::ZERO);
    }
    assert!(requests.results().all(|(_, result, _)| result != "other"));
}
