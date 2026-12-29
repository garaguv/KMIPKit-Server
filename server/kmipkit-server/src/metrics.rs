//! The metrics of the server, in the text format of Prometheus, and the plain
//! HTTP listener that gives them (`docs/metrics.md`, decision 0072).
//!
//! It has its own port, its own threads and its own limits: nothing here
//! waits for a request of KMIP, for the catalogue or for the backend.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use kmipkit_plugin::Health;
use kmipkit_server_core::core::Core;
use kmipkit_server_core::counts::{BOUNDS, Done};
use kmipkit_server_core::door::{Counts, Numbers};
use kmipkit_server_core::store::{Store, Waiting};

/// How often the catalogue is asked what waits in it, whoever asks for the
/// metrics and however often.
const LOOK: Duration = Duration::from_secs(15);

/// How many connections are attended at once. The others wait in the kernel.
const AT_ONCE: usize = 4;

/// How long a connection has, from its first byte to the last of the answer.
const TIME: Duration = Duration::from_secs(5);

/// The largest request, in bytes.
const LARGEST: usize = 8 << 10;

/// What the metrics are about, but for what the doors have, which they are given
/// each time.
pub struct Metrics {
    core: Arc<Core>,
    /// The name of the plugin in the file, and the version it says.
    plugin: [String; 2],
    /// Whether the audit trail is sent out.
    sent_out: bool,
    /// The requests of the console, once it is open.
    pub console: OnceLock<Arc<Done>>,
    /// What the catalogue answered last, and when, if it did.
    looked: Mutex<Option<(Instant, Waiting)>>,
}

/// A metric, whether it has a value or not.
pub struct Metric {
    pub name: &'static str,
    pub help: &'static str,
    pub samples: Samples,
}

/// The values of a metric, by its labels.
pub enum Samples {
    Counter(Vec<(Labels, f64)>),
    Gauge(Vec<(Labels, f64)>),
    Histogram(Vec<(Labels, Times)>),
}

/// The name of each label, and its value.
pub type Labels = Vec<(&'static str, String)>;

/// How long some things took.
pub struct Times {
    /// How many took no longer than each of [`BOUNDS`], and then how many there
    /// were.
    pub up_to: [u64; BOUNDS.len() + 1],
    /// All of them together, in seconds.
    pub sum: f64,
}

impl Metrics {
    pub fn new(core: Arc<Core>, plugin: [String; 2], sent_out: bool) -> Metrics {
        Metrics {
            core,
            plugin,
            sent_out,
            console: OnceLock::new(),
            looked: Mutex::default(),
        }
    }

    /// Until `stop` is set, asks the catalogue what waits in it.
    pub fn look(&self, store: &dyn Store, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            // Its log says why it does not answer: each request does.
            let waiting = store.waiting(self.sent_out).ok();
            *self.looked.lock().unwrap_or_else(PoisonError::into_inner) =
                waiting.map(|waiting| (Instant::now(), waiting));
            let until = Instant::now() + LOOK;
            while Instant::now() < until && !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    /// Each of them as it is now, in the order of the page. `audit_fails` and
    /// `file_fails`: whether the last pass of the audit trail failed, and the last
    /// reading of the configuration.
    ///
    /// No name of a client, of an object or of a key, no address and no text
    /// of an error may be in it: a label is of a closed list.
    pub fn now(&self, door: &Numbers<'_>, (audit_fails, file_fails): (bool, bool)) -> Vec<Metric> {
        let core = &*self.core;
        let looked = *self.looked.lock().unwrap_or_else(PoisonError::into_inner);
        // One that has not answered for three times that is lost: it may hang.
        let waiting = looked.filter(|(at, _)| at.elapsed() < 3 * LOOK);
        let waiting = waiting.map(|(_, waiting)| waiting);
        let mut page = Page(Vec::new());

        let [plugin, version] = &self.plugin;
        let versions = [
            ("version", env!("CARGO_PKG_VERSION")),
            ("plugin", plugin),
            ("plugin_version", version),
        ];
        page.gauge(
            "kmipkit_build_info",
            "The versions of the server and of its plugin. Always 1.",
            [(labels(&versions), 1.0)],
        );
        let can_serve = waiting.is_some() && !core.audit_is_stuck() && core.held().is_none();
        page.gauge(
            "kmipkit_can_serve",
            "Whether the server can perform requests: 1 or 0.",
            one(flag(can_serve)),
        );
        page.gauge(
            "kmipkit_configuration_failing",
            "Whether the configuration file could not be read again: 1 or 0.",
            one(flag(file_fails)),
        );

        page.done(
            ("kmipkit_requests_total", "operation", "result"),
            "Items of requests answered, by their result: success or the Result Reason.",
            ("kmipkit_request_duration_seconds", "How long they took."),
            door.items,
        );

        let counts = door.counts;
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed) as f64;
        page.gauge(
            "kmipkit_connections_open",
            "Connections open, those in their handshake among them.",
            one(door.open as f64),
        );
        page.gauge(
            "kmipkit_connections_limit",
            "The most connections there may be open.",
            one(door.most as f64),
        );
        page.counter(
            "kmipkit_connections_accepted_total",
            "Connections of a client that were let in.",
            one(read(&counts.accepted)),
        );
        page.counter(
            "kmipkit_connections_refused_total",
            "Connections closed before any request, by why.",
            refused(counts),
        );
        if let (Some((places, sessions)), Some(requests)) = (door.console, self.console.get()) {
            page.gauge(
                "kmipkit_console_connections_open",
                "Connections of the console open, those in their handshake among them.",
                one(places.open() as f64),
            );
            page.gauge(
                "kmipkit_console_connections_limit",
                "The most connections of the console there may be open.",
                one(places.most() as f64),
            );
            let no_console = &places.counts().no_console;
            let no_console = (labels(&[("reason", "no_console")]), read(no_console));
            page.counter(
                "kmipkit_console_connections_refused_total",
                "Connections of the console closed before any request, by why.",
                refused(places.counts()).into_iter().chain([no_console]),
            );
            page.gauge(
                "kmipkit_console_sessions",
                "Users signed in to the console.",
                one(sessions as f64),
            );
            page.done(
                ("kmipkit_console_requests_total", "call", "result"),
                "Requests of the console answered, by their result: success or the code of the error.",
                (
                    "kmipkit_console_request_duration_seconds",
                    "How long they took.",
                ),
                requests,
            );
        }

        let gate = core.gate();
        let counts = gate.counts();
        page.done(
            ("kmipkit_plugin_calls_total", "function", "result"),
            "Calls to the plugin, by their result: success or the kind of error.",
            (
                "kmipkit_plugin_call_duration_seconds",
                "How long they took, without their wait for a turn.",
            ),
            counts.calls,
        );
        page.gauge(
            "kmipkit_plugin_calls_running",
            "Calls that are in the plugin.",
            one(counts.running as f64),
        );
        page.gauge(
            "kmipkit_plugin_calls_waiting",
            "Calls that wait for their turn.",
            one(counts.waiting as f64),
        );
        page.gauge(
            "kmipkit_plugin_calls_limit",
            "The most calls the plugin takes at once.",
            one(gate.capabilities().max_concurrent.into()),
        );
        let not_made = [("no_turn", counts.no_room), ("down", counts.down)];
        page.counter(
            "kmipkit_plugin_calls_not_made_total",
            "Calls that failed before they reached the plugin, by why.",
            not_made.map(|(why, count)| (labels(&[("reason", why)]), count as f64)),
        );

        let now = match core.backend() {
            Health::Ok if !gate.is_open() => "settling",
            Health::Ok => "ok",
            Health::Degraded(_) => "degraded",
            Health::Down(_) => "down",
        };
        page.gauge(
            "kmipkit_backend_state",
            "How the backend is: 1 in one of the four, and 0 in the others.",
            ["ok", "degraded", "down", "settling"]
                .map(|state| (labels(&[("state", state)]), flag(state == now))),
        );

        page.gauge(
            "kmipkit_catalogue_up",
            "Whether the catalogue answers: 1 or 0.",
            one(flag(waiting.is_some())),
        );
        let of_the_catalogue = |of: fn(Waiting) -> f64| waiting.map(|w| (Labels::new(), of(w)));
        page.gauge(
            "kmipkit_journal_open",
            "Operations open in the journal, those a request is at among them.",
            of_the_catalogue(|waiting| waiting.journal as f64),
        );
        page.gauge(
            "kmipkit_journal_oldest_seconds",
            "How long the oldest of them has been open. 0 if there is none.",
            of_the_catalogue(|waiting| waiting.journal_oldest.as_secs_f64()),
        );
        page.gauge(
            "kmipkit_audit_waiting_lines",
            "Lines of the audit trail not chained or, if it is sent out, not sent.",
            of_the_catalogue(|waiting| waiting.audit as f64),
        );
        page.gauge(
            "kmipkit_audit_oldest_seconds",
            "How long the oldest of them has waited. 0 if there is none.",
            of_the_catalogue(|waiting| waiting.audit_oldest.as_secs_f64()),
        );
        page.gauge(
            "kmipkit_audit_failing",
            "Whether the last try to chain and send the audit trail failed: 1 or 0.",
            one(flag(audit_fails)),
        );

        let last = core.last_comparison();
        page.gauge(
            "kmipkit_comparison_failing",
            "Whether the last comparison with the backend did not get to its end: 1 or 0.",
            one(flag(last.failed.is_some())),
        );
        let ended = last.ended.as_ref();
        page.gauge(
            "kmipkit_comparison_age_seconds",
            "How long ago the last comparison that got to its end did.",
            ended.map(|(ago, _)| (Labels::new(), ago.as_secs_f64())),
        );
        page.gauge(
            "kmipkit_comparison_objects",
            "Objects with a key in the backend, as it counted them.",
            ended.map(|(_, compared)| (Labels::new(), compared.objects as f64)),
        );
        let differences = ended.map(|(_, compared)| {
            [
                ("gone", compared.gone),
                ("back", compared.back),
                ("different", compared.different),
                ("unknown", compared.unknown),
            ]
        });
        page.gauge(
            "kmipkit_comparison_differences",
            "What the catalogue and the backend did not say alike, by kind.",
            differences
                .into_iter()
                .flatten()
                .map(|(kind, count)| (labels(&[("kind", kind)]), count as f64)),
        );
        page.0
    }

    /// The same, as the text that Prometheus reads.
    pub fn text(&self, door: &Numbers<'_>, fails: (bool, bool)) -> String {
        let mut text = String::new();
        for metric in self.now(door, fails) {
            // A `String` takes any.
            write(&mut text, &metric).ok();
        }
        text
    }
}

/// The connections a door closed before any request, by why.
fn refused(counts: &Counts) -> [(Labels, f64); 9] {
    [
        ("limit", &counts.too_many),
        ("handshake_limit", &counts.too_many_handshakes),
        ("balancer_header", &counts.no_header),
        ("client_limit", &counts.too_many_of_the_client),
        ("tls", &counts.tls),
        ("silent", &counts.silent),
        ("not_enrolled", &counts.not_enrolled),
        ("denied", &counts.denied),
        ("system", &counts.system),
    ]
    .map(|(why, count)| {
        let count = count.load(Ordering::Relaxed) as f64;
        (labels(&[("reason", why)]), count)
    })
}

fn flag(is: bool) -> f64 {
    f64::from(u8::from(is))
}

/// The one sample of a metric with no labels.
fn one(value: f64) -> [(Labels, f64); 1] {
    [(Labels::new(), value)]
}

fn labels(labels: &[(&'static str, &str)]) -> Labels {
    let each = labels.iter();
    each.map(|(name, value)| (*name, (*value).to_owned()))
        .collect()
}

/// `{name="value",...}`, as the format escapes a value, or nothing if there is none.
fn written(labels: &[(&str, &str)]) -> String {
    let one = |(name, value): &(&str, &str)| {
        let value = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{name}=\"{}\"", value.replace('\n', "\\n"))
    };
    match labels.iter().map(one).collect::<Vec<_>>().join(",") {
        none if none.is_empty() => none,
        all => format!("{{{all}}}"),
    }
}

/// A metric in the text. Its name and what it is are there before it has a value.
fn write(text: &mut String, metric: &Metric) -> std::fmt::Result {
    let Metric { name, help, .. } = metric;
    let (kind, plain) = match &metric.samples {
        Samples::Counter(plain) => ("counter", &plain[..]),
        Samples::Gauge(plain) => ("gauge", &plain[..]),
        Samples::Histogram(_) => ("histogram", &[][..]),
    };
    writeln!(text, "# HELP {name} {help}\n# TYPE {name} {kind}")?;
    let as_text = |labels: &Labels, more: Option<&str>| {
        let labels = labels.iter().map(|(name, value)| (*name, value.as_str()));
        written(&labels.chain(more.map(|le| ("le", le))).collect::<Vec<_>>())
    };
    for (labels, value) in plain {
        writeln!(text, "{name}{} {value}", as_text(labels, None))?;
    }
    if let Samples::Histogram(all) = &metric.samples {
        for (labels, times) in all {
            let bounds = BOUNDS.iter().map(f64::to_string).chain(["+Inf".to_owned()]);
            for (bound, count) in bounds.zip(times.up_to) {
                writeln!(
                    text,
                    "{name}_bucket{} {count}",
                    as_text(labels, Some(&bound))
                )?;
            }
            let (labels, count) = (as_text(labels, None), times.up_to[BOUNDS.len()]);
            writeln!(
                text,
                "{name}_sum{labels} {}\n{name}_count{labels} {count}",
                times.sum
            )?;
        }
    }
    Ok(())
}

/// The metrics as they are being made.
struct Page(Vec<Metric>);

impl Page {
    fn add(&mut self, name: &'static str, help: &'static str, samples: Samples) {
        self.0.push(Metric {
            name,
            help,
            samples,
        });
    }

    fn gauge(
        &mut self,
        name: &'static str,
        help: &'static str,
        samples: impl IntoIterator<Item = (Labels, f64)>,
    ) {
        self.add(name, help, Samples::Gauge(samples.into_iter().collect()));
    }

    fn counter(
        &mut self,
        name: &'static str,
        help: &'static str,
        samples: impl IntoIterator<Item = (Labels, f64)>,
    ) {
        self.add(name, help, Samples::Counter(samples.into_iter().collect()));
    }

    /// A counter of what was done, and the histogram of how long it took.
    fn done(
        &mut self,
        (name, kind_label, result_label): (&'static str, &'static str, &'static str),
        help: &'static str,
        (times, times_help): (&'static str, &'static str),
        done: &Done,
    ) {
        let results = done.results().map(|(kind, result, count)| {
            let of = [(kind_label, kind), (result_label, result)];
            (labels(&of), count as f64)
        });
        self.counter(name, help, results);
        let took = done.durations().map(|(kind, durations)| {
            let times = Times {
                up_to: durations.up_to(),
                sum: durations.sum(),
            };
            (labels(&[(kind_label, kind)]), times)
        });
        self.add(times, times_help, Samples::Histogram(took.collect()));
    }
}

/// The listener.
pub struct Endpoint(TcpListener);

impl Endpoint {
    pub fn open(address: SocketAddr) -> Result<Endpoint, String> {
        let listener = TcpListener::bind(address).and_then(|listener| {
            listener.set_nonblocking(true)?;
            log::info!(
                "the metrics are at http://{}/metrics",
                listener.local_addr()?
            );
            Ok(listener)
        });
        listener
            .map(Endpoint)
            .map_err(|error| format!("metrics.address: cannot listen on {address}: {error}"))
    }

    /// Where it listens.
    pub fn address(&self) -> Result<SocketAddr, String> {
        self.0.local_addr().map_err(|error| error.to_string())
    }

    /// Answers whoever asks with `text`, until `stop` is set.
    pub fn run(&self, stop: &AtomicBool, text: impl Fn() -> String + Sync) {
        std::thread::scope(|scope| {
            for _ in 0..AT_ONCE {
                scope.spawn(|| {
                    while !stop.load(Ordering::SeqCst) {
                        match self.0.accept() {
                            // Who is gone, or too slow, is not answered.
                            Ok((asks, _)) => answer(asks, &text).unwrap_or_default(),
                            // Nobody asks, or there is no file for it.
                            Err(_) => std::thread::sleep(Duration::from_millis(100)),
                        }
                    }
                });
            }
        });
    }
}

/// One request, and its answer.
fn answer(mut asks: TcpStream, text: impl Fn() -> String) -> std::io::Result<()> {
    asks.set_nonblocking(false)?;
    let until = Instant::now() + TIME;
    // Of the whole: one that sends or reads a byte at a time has no more.
    let left = || match until.saturating_duration_since(Instant::now()) {
        Duration::ZERO => Err(std::io::Error::from(ErrorKind::TimedOut)),
        left => Ok(Some(left)),
    };
    let (mut request, mut piece) = (Vec::new(), [0; 1024]);
    while !request.windows(4).any(|end| end == b"\r\n\r\n") {
        asks.set_read_timeout(left()?)?;
        let read = asks.read(&mut piece)?;
        request.extend_from_slice(&piece[..read]);
        if read == 0 || request.len() > LARGEST {
            return Ok(());
        }
    }
    let line = request.split(|byte| *byte == b'\r').next();
    let mut words = line.unwrap_or_default().split(|byte| *byte == b' ');
    let method = words.next().unwrap_or_default();
    let target = words.next().unwrap_or_default();
    let path = target.split(|byte| *byte == b'?').next();
    let (status, more, body) = match (method, path) {
        (b"GET", Some(b"/metrics")) => (
            "200 OK",
            "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n",
            text(),
        ),
        (b"GET", _) => ("404 Not Found", "", String::new()),
        _ => ("405 Method Not Allowed", "Allow: GET\r\n", String::new()),
    };
    let length = body.len();
    let answer = format!(
        "HTTP/1.1 {status}\r\n{more}Content-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    );
    let mut answer = answer.as_bytes();
    while !answer.is_empty() {
        asks.set_write_timeout(left()?)?;
        match asks.write(answer)? {
            0 => break,
            written => answer = &answer[written..],
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use kmipkit_plugin::{Config, Plugin as _};
    use kmipkit_plugin_fake::FakePlugin;
    use kmipkit_server_core::core;
    use kmipkit_server_core::door::testing::Authority;
    use kmipkit_server_core::door::{
        Clients, Door, Limits, NoOperations, Settings, WrittenPermissions,
    };
    use kmipkit_server_core::gate::Gate;
    use kmipkit_server_core::store::FailingStore;
    use kmipkit_server_postgres::testing::TestCatalogue;

    use super::*;

    /// A door on some free port, which nobody comes to.
    fn door(folder: &Path) -> Door {
        std::fs::create_dir_all(folder).unwrap();
        let authority = Authority::new("the authority");
        let (certificate_file, key_file) = authority.issue("the server").write(folder, "server");
        let client_ca_file = folder.join("ca.pem");
        std::fs::write(&client_ca_file, authority.pem()).unwrap();
        let settings = Settings {
            address: "127.0.0.1:0".to_owned(),
            certificate_file,
            key_file,
            client_ca_file,
            https: None,
            minimum_tls: kmipkit::transport::tls::TlsVersion::Tls12,
            balancers: Vec::new(),
            tls13_suites: Vec::new(),
            limits: Limits::default(),
        };
        let permissions = Box::new(WrittenPermissions::default());
        let nothing = Box::new(NoOperations);
        let known_as = ("KMIPKit", Default::default());
        let door = Door::open(
            &settings,
            known_as,
            Clients::default(),
            permissions,
            nothing,
        );
        std::fs::remove_dir_all(folder).unwrap();
        door.unwrap()
    }

    /// The page never waits for the catalogue or the backend, and says that
    /// each is not there.
    #[test]
    fn what_is_not_there_is_said_and_has_no_number() {
        let catalogue = TestCatalogue::new();
        let program = std::env::current_exe().unwrap();
        let folder = program.with_file_name(format!("{}-metrics", catalogue.config().schema));
        let door = door(&folder);
        let store = Arc::new(FailingStore::new(Box::new(catalogue.open("fake").unwrap())));
        let plugin = FakePlugin::new();
        let backend = plugin.open(&Config::new("{}")).unwrap();
        let core = Arc::new(Core::new(
            Box::new(Arc::clone(&store)),
            Gate::new(backend),
            core::Settings::default(),
        ));
        let version = "1\"\\\n2".to_owned();
        let metrics = Metrics::new(Arc::clone(&core), ["fake".to_owned(), version], false);
        let says = |line: &str| {
            let text = metrics.text(&door.numbers(), (false, true));
            assert!(text.lines().any(|said| said == line), "{line}: {text}");
        };
        says(r#"kmipkit_configuration_failing 1"#);
        assert!(
            metrics
                .text(&door.numbers(), (false, false))
                .contains(r#",plugin_version="1\"\\\n2"} 1"#)
        );
        // It ends at once, after it has looked.
        let look = || {
            let stop = AtomicBool::new(false);
            std::thread::scope(|scope| {
                *metrics.looked.lock().unwrap() = None;
                let looking = scope.spawn(|| metrics.look(&*store, &stop));
                std::thread::sleep(Duration::from_millis(500));
                stop.store(true, Ordering::SeqCst);
                looking.join().unwrap();
            });
        };
        core.pass();
        look();
        for line in [
            "kmipkit_can_serve 1",
            "kmipkit_catalogue_up 1",
            "kmipkit_journal_open 0",
            "kmipkit_backend_state{state=\"ok\"} 1",
            "kmipkit_backend_state{state=\"down\"} 0",
        ] {
            says(line);
        }
        store.away(true);
        plugin.set_away(true);
        core.pass();
        look();
        for line in [
            "kmipkit_can_serve 0",
            "kmipkit_catalogue_up 0",
            "kmipkit_backend_state{state=\"ok\"} 0",
            "kmipkit_backend_state{state=\"down\"} 1",
        ] {
            says(line);
        }
        let text = metrics.text(&door.numbers(), (false, false));
        assert!(!text.contains("\nkmipkit_journal_open "), "{text}");
        assert!(text.contains("# TYPE kmipkit_journal_open gauge\n"));
        assert!(!text.contains("\nkmipkit_comparison_objects "));
        // One that hangs is one that does not answer.
        store.away(false);
        look();
        says("kmipkit_catalogue_up 1");
        if let Some((at, _)) = &mut *metrics.looked.lock().unwrap() {
            *at = at.checked_sub(4 * LOOK).unwrap();
        }
        says("kmipkit_catalogue_up 0");

        // One that was restored answers, and nothing is performed on it.
        look();
        says("kmipkit_can_serve 1");
        let restored = catalogue
            .client()
            .batch_execute("UPDATE meta SET home = ''");
        restored.unwrap();
        plugin.set_away(false);
        core.pass();
        says("kmipkit_can_serve 0");
        says("kmipkit_catalogue_up 1");
    }

    fn ask(at: SocketAddr, request: &str) -> String {
        let mut asks = TcpStream::connect(at).unwrap();
        asks.write_all(request.as_bytes()).unwrap();
        let mut said = String::new();
        asks.read_to_string(&mut said).ok();
        said
    }

    #[test]
    fn it_answers_one_path_to_one_method_and_nobody_holds_it() {
        let endpoint = Endpoint::open("127.0.0.1:0".parse().unwrap()).unwrap();
        let at = endpoint.0.local_addr().unwrap();
        let stop = AtomicBool::new(false);
        // Larger than what the kernel keeps for a connection.
        let large = "x".repeat(20 << 20);
        std::thread::scope(|scope| {
            scope.spawn(|| endpoint.run(&stop, || large.clone()));
            let said = ask(at, "GET /metrics?a=b HTTP/1.1\r\nHost: a\r\n\r\n");
            let (head, body) = said.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4"));
            assert!(head.contains(&format!("Content-Length: {}\r\n", large.len())));
            assert!(body == large);
            for (request, status) in [
                ("GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 404 "),
                ("GET /metrics/ HTTP/1.1\r\n\r\n", "HTTP/1.1 404 "),
                ("POST /metrics HTTP/1.1\r\n\r\n", "HTTP/1.1 405 "),
                ("HEAD /metrics HTTP/1.1\r\n\r\n", "HTTP/1.1 405 "),
                ("\r\n\r\n", "HTTP/1.1 405 "),
            ] {
                let said = ask(at, request);
                assert!(said.starts_with(status), "{request:?}: {said}");
                assert!(said.ends_with("\r\n\r\n"), "it says nothing else");
            }
            let endless = format!("GET /metrics HTTP/1.1\r\n{}", "a".repeat(2 * LARGEST));
            assert_eq!(ask(at, &endless), "");

            // Every place taken by who says nothing, by who says it a byte at
            // a time and by who does not read: the next waits for its turn, and
            // no longer than one of them may take.
            let began = Instant::now();
            let _silent = [TcpStream::connect(at), TcpStream::connect(at)];
            let mut deaf = TcpStream::connect(at).unwrap();
            deaf.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").unwrap();
            let mut slow = TcpStream::connect(at).unwrap();
            scope.spawn(move || {
                while began.elapsed() < 2 * TIME && slow.write_all(b"G").is_ok() {
                    std::thread::sleep(Duration::from_millis(300));
                }
            });
            std::thread::sleep(Duration::from_millis(500));
            let said = ask(at, "GET / HTTP/1.1\r\n\r\n");
            assert!(said.starts_with("HTTP/1.1 404 "));
            assert!(began.elapsed() < TIME + Duration::from_secs(3));
            stop.store(true, Ordering::SeqCst);
        });
    }
}
