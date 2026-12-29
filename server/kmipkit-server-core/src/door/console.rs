//! The door of the web console: who gets in, and the sessions of its users
//! (`docs/decisions/0100-the-console-and-who-may-use-it.md`).
//!
//! A connection comes in as one of KMIP does, by the same code, and only if
//! its client has the console. From there on it is HTTP: what each request is
//! answered is of the program ([`Page`]), which has the page and its API. Who
//! the user is, and until when, is decided here.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kmipkit::Secret;
use kmipkit::codec::{self, Naming, json};
use kmipkit::spec::{Enumeration, Operation};
use kmipkit::transport::listener::{Connection, HttpRequest, Listener};
use kmipkit::ttlv::{self, Ttlv};
use kmipkit_plugin::Client;
use openssl::memcmp;
use openssl::rand::rand_bytes;
use openssl::sha::sha256;

use super::clients::{Clients, Permissions, UNKNOWN_USER, hex};
use super::passwords::{Proven, User};
use super::{
    Answering, Door, Known, Limits, Numbers, Open, Places, Shared, listen, locked, machine,
    withheld,
};
use crate::counts::SUCCESS;

/// Where the console listens, and its sessions.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The address and port, such as `127.0.0.1:9443`.
    pub address: String,
    /// How long a session lasts with no request. 15 minutes.
    pub session_idle: Duration,
    /// How long it lasts at most. 8 hours.
    pub session_longest: Duration,
    /// Sessions of one user at once. 4.
    pub sessions_per_user: usize,
    /// Sessions at once in all. 64.
    pub max_sessions: usize,
}

/// Connections of the console at once. They are not counted with those of
/// KMIP: whoever fills one door does not close the other, and it is when the
/// clients cannot get in that somebody has to look. A browser opens six at most.
const MOST_CONNECTIONS: usize = 64;

/// After how many requests a connection is closed, and the browser opens
/// another.
const MOST_REQUESTS: usize = 1000;

/// How long the lines of the audit trail that could not be written wait for the
/// next try: each one that fails is an error in the log.
const AGAIN: Duration = Duration::from_secs(5);

/// How often it is said of a session that another certificate sent its cookie.
const EVERY: Duration = Duration::from_secs(60);

/// What a request of the console is answered.
pub struct Answer {
    /// The status of HTTP.
    pub status: u16,
    /// Every header but those that say how the answer ends.
    pub headers: Vec<(&'static str, Cow<'static, str>)>,
    /// The body.
    pub body: Body,
}

/// The body of an answer.
pub enum Body {
    /// Bytes of the program, such as a file of the page.
    Constant(&'static [u8]),
    /// What was made for this answer. It may have a secret, so it is erased when it
    /// is dropped, whatever became of the answer.
    Made(Secret<Vec<u8>>),
}

impl Deref for Body {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Body::Constant(bytes) => bytes,
            Body::Made(bytes) => bytes,
        }
    }
}

impl From<Vec<u8>> for Body {
    fn from(bytes: Vec<u8>) -> Body {
        Body::Made(Secret::new(bytes))
    }
}

/// What KMIP answered, in its JSON, ready to be sent: only [`Kmip::ask`] makes one.
/// It may have a key, so it is erased when it is dropped, and it can become the
/// [`Body`] of an answer and nothing else.
pub struct KmipAnswer(Secret<Vec<u8>>);

impl From<KmipAnswer> for Body {
    fn from(answer: KmipAnswer) -> Body {
        Body::Made(answer.0)
    }
}

/// What answers the requests of the console: the program, which has the page.
pub trait Page: Send + Sync {
    /// What `request` is answered, or a request that cannot be read, which
    /// has the status that says so.
    fn answer(&self, visit: &Visit<'_>, request: Result<&HttpRequest, u16>) -> Answer;
}

/// Something of the console, for the audit trail.
pub struct Line<'a> {
    /// The client.
    pub client: &'a str,
    /// The user, or [`UNKNOWN_USER`]: never what was sent for its name. `None`
    /// if none was asked for yet.
    pub user: Option<&'a str>,
    /// What was asked, by its name in the API: `signIn`.
    pub call: &'a str,
    /// The object it was about.
    pub object: Option<&'a str>,
    /// How it went: a word of ours.
    pub outcome: &'a str,
}

/// A connection of a client that is open in this node, by any of its doors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connected {
    /// The client.
    pub client: String,
    /// The other end, as the log says it: with a balancer, through which.
    pub address: String,
    /// The SHA-256 of its certificate.
    pub certificate: [u8; 32],
    /// Whether that certificate is the credential of a user made by KMIP.
    pub of_a_made_user: bool,
}

/// Why somebody is not let in.
#[derive(Debug, PartialEq, Eq)]
pub enum NotIn {
    /// The user or the password is wrong: which of the two is not said.
    Wrong,
    /// There were too many wrong ones, and nothing is looked at for this long.
    Wait(Duration),
    /// The catalogue does not answer, and why. What cannot be audited is
    /// refused.
    Away(String),
    /// The server failed: its log says why.
    Failed,
}

/// A user that signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIn {
    /// Its name.
    pub user: String,
    /// How much is left of its session if it asks for nothing.
    pub idle_left: Duration,
    /// How much is left of it, whatever it asks for.
    pub longest_left: Duration,
}

/// The console, for its connections.
pub(super) struct Console {
    pub(super) places: Places,
    page: Box<dyn Page>,
    sessions: Sessions,
    /// What the audit trail has still to be told, the oldest first.
    /// [`tend`](Console::tend) tells it, and nobody else takes out of here.
    owed: Mutex<Vec<Ended>>,
}

impl Door {
    /// Opens the door of the console too, whose requests `page` answers. Its
    /// TLS, its certificate and its authorities are those of `door`, and so
    /// are the times of a connection and the largest request.
    pub fn open_console(
        &mut self,
        door: &super::Settings,
        settings: &Settings,
        page: Box<dyn Page>,
    ) -> Result<SocketAddr, String> {
        let config = listen(door).https();
        let listener = Listener::bind(&settings.address, &config)
            .map_err(|error| format!("cannot listen on {}: {error}", settings.address))?;
        let address = listener.local_addr().map_err(|error| error.to_string())?;
        let limits = Limits {
            max_connections: MOST_CONNECTIONS,
            ..door.limits.clone()
        };
        let console = Console {
            places: Places::new(&limits),
            page,
            sessions: Sessions::new(settings),
            owed: Mutex::default(),
        };
        self.console = Some((listener, Arc::new(console)));
        Ok(address)
    }

    /// Ends the sessions of the console that these clients would end, though they
    /// are not taken yet: what they take away does not wait for the catalogue.
    pub fn end_sessions_over_with(&self, clients: &Clients) {
        if let Some((_, console)) = &self.console {
            console.end(clients, true, false);
        }
    }

    /// The counts of the connections of the console, if it is open, and its
    /// sessions.
    pub fn console(&self) -> Option<(&Places, usize)> {
        let (_, console) = self.console.as_ref()?;
        Some(console.numbers())
    }
}

impl Console {
    /// Its connections, and how many sessions there are.
    pub(super) fn numbers(&self) -> (&Places, usize) {
        (&self.places, locked(&self.sessions.all).len())
    }

    /// Until the server stops, and once more then, ends the sessions that are over
    /// and says so in the audit trail.
    pub(super) fn tend(&self, shared: &Shared) {
        let mut looked: Option<Arc<Known>> = None;
        let mut next = Instant::now();
        loop {
            // The last request may be one that signs in.
            let stopping = shared.stopping.load(Ordering::SeqCst)
                && shared.answering.load(Ordering::SeqCst) == 0;
            let known = Arc::clone(&locked(&shared.inside).known);
            // Who each certificate is of takes a signature to know: it is asked
            // when the clients are others.
            let others = looked
                .as_ref()
                .is_none_or(|before| !Arc::ptr_eq(before, &known));
            self.end(&known.clients, others, stopping);
            looked = Some(known);
            // One that fails said why in the log.
            if (Instant::now() >= next || stopping) && !self.tells(shared) {
                next = Instant::now() + AGAIN;
            }
            if stopping {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Ends the sessions that are over with these clients, or all of them if the
    /// server stops. `others`: the clients may not be those of the last time.
    fn end(&self, clients: &Clients, others: bool, stopping: bool) {
        let now = Instant::now();
        // One that is over for a reason of its own has that one, also at the end:
        // the file may have been read again just before.
        let ended = self.sessions.take_over(|session| {
            let over = self.sessions.over(session, now, clients);
            let over = over.or_else(|| others.then(|| gone(session, clients)).flatten());
            over.or_else(|| stopping.then_some("server_stopped"))
        });
        locked(&self.owed).extend(ended);
    }

    /// Writes in the audit trail what it is owed, or `false`.
    fn tells(&self, shared: &Shared) -> bool {
        // With no lock while it is written: whoever ends a session does not wait.
        let owed = locked(&self.owed).clone();
        let lines: Vec<_> = owed.iter().map(line_of_the_end).collect();
        let told = lines.is_empty() || shared.responder.operations.audit_console(&lines).is_ok();
        if told {
            locked(&self.owed).drain(..owed.len());
        }
        told
    }

    /// The server stops, and the catalogue did not take the last lines in time:
    /// the log is where they are.
    pub(super) fn stops_without_its_lines(&self, shared: &Shared) {
        let known = Arc::clone(&locked(&shared.inside).known);
        self.end(&known.clients, true, true);
        let left = locked(&self.owed).len();
        log::warn!(
            "stopping, and the audit trail has not in time the end of {left} sessions of the \
             console: the log has each"
        );
    }

    /// The requests of a connection of `identity`, until it ends. `known`: who
    /// may come in now, while the connection is one of them; `is_valid`:
    /// whether its certificate has not expired.
    pub(super) fn serve(
        &self,
        shared: &Shared,
        connection: &mut Connection,
        (identity, certificate): (&Client, &[u8]),
        (peer, address): (&str, Option<SocketAddr>),
        known: impl Fn() -> Option<Arc<Known>>,
        is_valid: impl Fn() -> bool,
    ) {
        let client = identity.name.as_str();
        for number in 1..=MOST_REQUESTS {
            let request = match connection.receive_http() {
                Ok(Some(request)) => request,
                Ok(None) => return,
                // Silence for too long, or a connection cut.
                Err(error) => return log::debug!("{peer}: {client:?}: {error}"),
            };
            let _answering = Answering::start(shared);
            if shared.stopping.load(Ordering::SeqCst) {
                return;
            }
            // A request that had arrived when the console was taken from its
            // client is not answered.
            let Some(known) = known() else { return };
            if !is_valid() {
                return log::warn!("{peer}: {client:?}: its certificate has expired: closed");
            }
            let request = request.map_err(|unreadable| {
                // It quotes what was sent, which may be a password.
                log::info!("{peer}: {client:?} sent what is not a request of HTTP");
                unreadable.status
            });
            let visit = Visit {
                console: self,
                shared,
                known: &known,
                identity,
                certificate,
                peer,
                from: address.map(|address| machine(address.ip())),
            };
            let answer = self.page.answer(&visit, request.as_ref().map_err(|s| *s));
            let headers: Vec<_> = answer.headers.iter().map(|(n, v)| (*n, &**v)).collect();
            let more = number < MOST_REQUESTS;
            let sent = connection.reply_http(answer.status, &headers, &answer.body, more);
            if let Err(error) = sent {
                return log::debug!("{peer}: {client:?}: {error}");
            }
        }
    }
}

/// A request of the console: whom its connection is of, and what it can ask
/// about who signed in.
pub struct Visit<'a> {
    console: &'a Console,
    shared: &'a Shared,
    known: &'a Known,
    identity: &'a Client,
    /// The certificate of the connection, in DER.
    certificate: &'a [u8],
    peer: &'a str,
    from: Option<IpAddr>,
}

impl Visit<'_> {
    /// The name of the client the certificate of the connection is of.
    pub fn client(&self) -> &str {
        &self.identity.name
    }

    /// The other end, for the log.
    pub fn peer(&self) -> &str {
        self.peer
    }

    /// The clients, their users and what each may do, as the file was last read.
    pub fn clients(&self) -> &Clients {
        &self.known.clients
    }

    /// What the doors have counted and have now.
    pub fn numbers(&self) -> Numbers<'_> {
        Numbers::of(self.shared, Some(self.console))
    }

    /// What each client may ask of KMIP, as the file was last read.
    pub fn permissions(&self) -> &dyn Permissions {
        &*self.known.permissions
    }

    /// The connections that are open now, the oldest first.
    pub fn connections(&self) -> Vec<Connected> {
        // Every request of KMIP waits for this lock: they are copied, and looked
        // at after it.
        let mut open: Vec<_> = {
            let inside = locked(&self.shared.inside);
            let of = |(number, one): (&u64, &Open)| {
                let whose = (one.client.clone(), one.peer.clone(), one.made.is_some());
                (*number, whose, one.certificate.clone())
            };
            inside.open.iter().map(of).collect()
        };
        open.sort_unstable_by_key(|(number, ..)| *number);
        let seen = open.into_iter().map(|(_, whose, certificate)| Connected {
            client: whose.0,
            address: whose.1,
            certificate: sha256(&certificate),
            of_a_made_user: whose.2,
        });
        seen.collect()
    }

    /// Whether the client is written as one that may change things: `console:
    /// change`.
    pub fn is_to_change(&self) -> bool {
        self.clients().console(self.client()) == Some(true)
    }

    /// Whether the server lets its console change things, whoever asks.
    pub fn changes_are_on(&self) -> bool {
        self.clients().console_may().0
    }

    /// Whether the server lets its console ask for operations of KMIP.
    pub fn kmip_is_on(&self) -> bool {
        self.clients().console_may().1
    }

    /// KMIP, for this user of the client, who signed in.
    pub fn kmip<'a>(&'a self, user: &'a str) -> Kmip<'a> {
        Kmip { visit: self, user }
    }

    /// Lets a user of the client in, with its password: what its browser has to
    /// send from then on, in hexadecimal. It is checked as in a request of KMIP,
    /// and who fails waits by the same count (decision 0062, points 6 to 9).
    /// `before`: what the browser sent until now, whose session ends.
    pub fn sign_in(
        &self,
        name: &str,
        password: &Secret<String>,
        before: Option<&str>,
    ) -> Result<(Secret<String>, SignedIn), NotIn> {
        let (client, responder) = (self.client(), &self.shared.responder);
        // Before a try is spent, or a password looked at.
        let attends = responder.operations.audit_console(&[]);
        attends.map_err(NotIn::Away)?;
        let token = new_token().ok_or(NotIn::Failed)?;
        let users = self.known.clients.users_of(client);
        let user = users.iter().find(|user| user.name == name);
        let audit = |outcome: &str| {
            let line = Line {
                client,
                user: Some(user.map_or(UNKNOWN_USER, |user| &user.name)),
                call: "signIn",
                object: None,
                outcome,
            };
            let written = responder.operations.audit_console(&[line]);
            written.map_err(NotIn::Away)
        };
        if let Some(wait) = responder.guard.wait(client, name, self.from) {
            audit("failed: too_many_attempts")?;
            return Err(NotIn::Wait(wait));
        }
        let proven = &mut Proven::default();
        let right = responder
            .guard
            .check(client, users, self.from, (name, password), proven);
        let Some(user) = user.filter(|_| right) else {
            audit("failed: wrong_user_or_password")?;
            return Err(NotIn::Wrong);
        };
        audit(SUCCESS)?;
        log::info!(
            "{}: {client:?}: {name:?} signed in to the console, with the certificate SHA-256 {}",
            self.peer,
            hex(&sha256(self.certificate))
        );
        // Nobody would sign it out: the browser forgets its cookie now.
        if let Some(before) = before {
            self.ends(before, ("signIn", "endSession"), "signed_in_again");
        }
        let signed_in = self.console.sessions.begin(Session::of(self, user, &token));
        Ok((token, signed_in))
    }

    /// Writes in the audit trail what a user that signed in asks for. An error is
    /// that it is not written, and then nothing is done.
    pub fn audit(&self, line: &Line<'_>) -> Result<(), NotIn> {
        let operations = &self.shared.responder.operations;
        let written = operations.audit_console(std::slice::from_ref(line));
        written.map_err(NotIn::Away)
    }

    /// Writes in the audit trail that a request was refused before anybody asked
    /// who its user is. If it cannot, the log says it.
    pub fn refused(&self, call: &str, why: &str) {
        let line = Line {
            client: self.client(),
            user: None,
            call,
            object: None,
            outcome: &format!("failed: {why}"),
        };
        let _ = self.shared.responder.operations.audit_console(&[line]);
    }

    /// Who signed in with this token on the certificate of this connection, if
    /// the session is not over. It lasts longer for it only if `prolong`. `call`:
    /// what is asked, for the audit trail.
    pub fn signed_in(&self, token: &str, call: &str, prolong: bool) -> Option<SignedIn> {
        self.with(token, call, |session, now| {
            if prolong {
                session.used = now;
            }
            self.console.sessions.left(session, now)
        })
    }

    /// What `act` makes of the session of this token, if it is good here. One that
    /// is good with another certificate alone is close to a proof that somebody
    /// took it, and is said.
    fn with<T>(
        &self,
        token: &str,
        call: &str,
        act: impl FnOnce(&mut Session, Instant) -> T,
    ) -> Option<T> {
        let owner = match self.console.sessions.with(self, token, act) {
            Ok(made) => return Some(made),
            Err(owner) => owner?,
        };
        log::warn!(
            "{}: {:?}: its certificate, SHA-256 {}, sent the cookie of a session that another \
             certificate made, that of the user {:?} of {:?}. It is of no use with this one. If \
             nobody changed the certificate of a browser, that cookie was taken: sign out where it \
             is open, and look at that machine. This is said once a minute",
            self.peer,
            self.client(),
            hex(&sha256(self.certificate)),
            owner.1,
            owner.0,
        );
        self.refused(call, "session_of_another_certificate");
        None
    }

    /// Ends the session of this token, if there is one. It waits for nothing: to
    /// end one only takes away, so its line of the audit trail is written after,
    /// when the catalogue takes it.
    pub fn sign_out(&self, token: &str) {
        self.ends(token, ("signOut", "signOut"), SUCCESS);
    }

    /// Ends the session of this token, if it is good here, with this in the audit
    /// trail.
    fn ends(&self, token: &str, (asked, call): (&str, &'static str), outcome: &'static str) {
        let sessions = &self.console.sessions;
        if self.with(token, asked, |_, _| ()).is_none() {
            return;
        }
        let digest = sha256(token.as_bytes());
        let mut all = locked(&sessions.all);
        let place = all.iter().position(|session| session.token == digest);
        let session = place.map(|place| all.remove(place));
        drop(all);
        let ended = session.map(|session| Ended::new(session, call, outcome));
        locked(&self.console.owed).extend(ended);
    }
}

/// KMIP, asked by a user that signed in to the console: what it may there, and no
/// more of the door (`docs/decisions/0103-kmip-from-the-console.md`).
pub struct Kmip<'a> {
    visit: &'a Visit<'a>,
    user: &'a str,
}

impl Kmip<'_> {
    /// What a message is answered, asked as the client and the user of the session: it
    /// is the request that they could have sent by another door. There is an answer
    /// whatever KMIP makes of it. The error is that it is not a message in the JSON of
    /// KMIP: the names of the items where it stops being one, or nothing if it is of the
    /// whole. It quotes nothing of what was sent. `call`: what is asked, for the audit
    /// trail: a message that KMIP cannot read has no line but that.
    pub fn ask(&self, call: &str, message: &[u8]) -> Result<KmipAnswer, String> {
        let Kmip { visit, user } = self;
        let responder = &visit.shared.responder;
        let request = self.read(message)?;
        let whose = (*user, visit.from);
        let (mut response, unread) =
            responder.respond_in_the_console(visit.known, visit.identity, whose, &request);
        if let Some(reason) = unread {
            let line = Line {
                client: visit.client(),
                user: Some(user),
                call,
                object: None,
                outcome: &format!("failed: {reason:?}"),
            };
            if visit.audit(&line).is_err() {
                response = responder.refuse_unaudited();
            }
        }
        let secrets = self.gives_secrets();
        // What is looked at is what is written, and nothing is before.
        let written = |response: &[u8]| {
            let mut limits = ttlv::Limits::default();
            limits.max_message_size = response.len();
            let answer = ttlv::decode_with(response, &limits).map_err(|e| e.to_string())?;
            match withheld::found(&answer, secrets) {
                Some(tag) => Err(format!("it has a secret, in its {}", tag.name())),
                None => in_json(&answer).map_err(|error| error.to_string()),
            }
        };
        let text = written(&response).or_else(|why| {
            log::error!(
                "{}: {:?}: an answer of KMIP was stopped before it went to the console: {why}. This \
                 is a fault of the server: report it. What was asked may be done",
                visit.peer,
                visit.client()
            );
            written(&responder.refuse_untold())
        });
        Ok(KmipAnswer(Secret::new(text.unwrap_or_default())))
    }

    /// A message in JSON, as its bytes in TTLV. The library reads it, with the limits
    /// of the other doors, and in the forms that the Profiles define alone.
    fn read(&self, message: &[u8]) -> Result<Secret<Vec<u8>>, String> {
        let limits = &self.visit.shared.responder.limits;
        let unread = |at: String| {
            // As at the door over HTTPS: where, and not what.
            let (peer, client) = (self.visit.peer, self.visit.client());
            log::info!("{peer}: {client:?} sent what is not a message of KMIP: at {at:?}");
            at
        };
        let text = std::str::from_utf8(message).map_err(|_| unread(String::new()))?;
        let mut naming = Naming::default();
        naming.strict_reading = true;
        let tree =
            json::decode_naming(text, limits, &naming).map_err(|error| unread(error.path))?;
        let request = ttlv::encode(&tree).map_err(|_| unread(String::new()))?;
        Ok(Secret::new(request))
    }

    /// The operations the client may ask for that this server performs in the console.
    pub fn operations(&self) -> Vec<Operation> {
        let (client, known) = (self.visit.client(), self.visit.known);
        let makes_users = known.clients.makes_users(client);
        let responder = &self.visit.shared.responder;
        let mut all = responder.performed_in_the_console(makes_users);
        all.retain(|operation| known.permissions.may(client, *operation));
        all
    }

    /// Every operation that this server performs in the console, whoever asks.
    pub fn performed(&self) -> Vec<Operation> {
        self.visit.shared.responder.performed_in_the_console(true)
    }

    /// Whether an answer may have the material of a key that is secret, not wrapped.
    pub fn gives_secrets(&self) -> bool {
        self.visit.clients().console_has_secrets()
    }

    /// The limits of the door, which are those of every door.
    pub fn limits(&self) -> &Limits {
        &self.visit.shared.limits
    }
}

/// A message in JSON. It may have a key, so it is written in memory that has room for
/// all of it from the start: one that grew would leave copies that nobody erases.
fn in_json(message: &Ttlv) -> Result<Vec<u8>, codec::Error> {
    let (names, mut length) = (Naming::default(), Counted(0));
    json::encode_to(&mut length, message, &names)?;
    let mut text = Vec::with_capacity(length.0);
    json::encode_to(&mut text, message, &names)?;
    Ok(text)
}

/// Counts the bytes that are written in it, and keeps none.
struct Counted(usize);

impl io::Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What the browser of a new session sends from then on. `None` if OpenSSL has
/// no random bytes.
fn new_token() -> Option<Secret<String>> {
    let mut token = [0; 32];
    if let Err(error) = rand_bytes(&mut token) {
        log::error!("a session of the console: {error}");
        return None;
    }
    Some(Secret::new(hex(&token)))
}

/// A user that signed in, in one browser.
struct Session {
    /// The SHA-256 of its token, as the browser sends it.
    token: [u8; 32],
    /// The certificate it was made with, in DER: with another it is nobody's.
    certificate: Vec<u8>,
    client: String,
    /// The user, with the password it had.
    user: User,
    began: Instant,
    used: Instant,
    /// When it was last said that another certificate sent its token.
    said: Option<Instant>,
}

impl Session {
    fn of(visit: &Visit<'_>, user: &User, token: &str) -> Session {
        let now = Instant::now();
        Session {
            token: sha256(token.as_bytes()),
            certificate: visit.certificate.to_vec(),
            client: visit.client().to_owned(),
            user: user.clone(),
            began: now,
            used: now,
            said: None,
        }
    }

    fn is_of_the_same_user(&self, other: &Session) -> bool {
        self.client == other.client && self.user.name == other.user.name
    }
}

/// Why the client of a session is no longer who may come in, if it is not: its
/// certificate was denied or taken out, or it has no console.
fn gone(session: &Session, clients: &Clients) -> Option<&'static str> {
    let (found, _) = clients.of_certificate(&session.certificate, None);
    let has_it =
        |client: &Client| client.name == session.client && clients.console(&client.name).is_some();
    (!found.is_ok_and(|client| has_it(&client))).then_some("client_changed")
}

/// The sessions of the console.
//
// shortcut: they are in the memory of one process. A restart ends them, and with
// several nodes each one asks for the password again; in the catalogue, as the
// tickets of Login, they would not let who signed in look while PostgreSQL is
// down, which is when somebody has to.
struct Sessions {
    idle: Duration,
    longest: Duration,
    per_user: usize,
    most: usize,
    all: Mutex<Vec<Session>>,
    /// Those that lost their place to another, for [`Console::tend`].
    replaced: Mutex<Vec<Session>>,
}

impl Sessions {
    fn new(settings: &Settings) -> Sessions {
        Sessions {
            idle: settings.session_idle,
            longest: settings.session_longest,
            per_user: settings.sessions_per_user,
            most: settings.max_sessions,
            all: Mutex::default(),
            replaced: Mutex::default(),
        }
    }

    /// How much is left of a session.
    fn left(&self, session: &Session, now: Instant) -> SignedIn {
        let left = |since: Instant, most: Duration| {
            most.saturating_sub(now.saturating_duration_since(since))
        };
        let longest_left = left(session.began, self.longest);
        SignedIn {
            user: session.user.name.clone(),
            idle_left: left(session.used, self.idle).min(longest_left),
            longest_left,
        }
    }

    /// Why a session is over, if it is. The user has to be there still, with
    /// the password that let it in.
    fn over(&self, session: &Session, now: Instant, clients: &Clients) -> Option<&'static str> {
        let left = self.left(session, now);
        if left.longest_left.is_zero() {
            Some("lasted_too_long")
        } else if left.idle_left.is_zero() {
            Some("idle_too_long")
        } else if !clients.users_of(&session.client).contains(&session.user) {
            Some("user_changed")
        } else {
            None
        }
    }

    /// Begins it: how long it has. One more than a user may have, or than there
    /// may be, takes the place of the one that has been idle the longest: of the
    /// same user in the first case.
    fn begin(&self, new: Session) -> SignedIn {
        let signed_in = self.left(&new, new.began);
        let mut all = locked(&self.all);
        let mut make_room = |most: usize, counts: &dyn Fn(&Session) -> bool| {
            while all.iter().filter(|session| counts(session)).count() >= most {
                let these = all
                    .iter()
                    .enumerate()
                    .filter(|(_, session)| counts(session));
                let Some((oldest, _)) = these.min_by_key(|(_, session)| session.used) else {
                    break;
                };
                locked(&self.replaced).push(all.remove(oldest));
            }
        };
        make_room(self.per_user, &|session| session.is_of_the_same_user(&new));
        make_room(self.most, &|_| true);
        all.push(new);
        signed_in
    }

    /// What `act` makes of the session of this token, if it is of the
    /// certificate of the visit, of its client, and not over. If it is of another
    /// certificate and not over, the error has its client and its user: once each
    /// [`EVERY`].
    fn with<T>(
        &self,
        visit: &Visit<'_>,
        token: &str,
        act: impl FnOnce(&mut Session, Instant) -> T,
    ) -> Result<T, Option<(String, String)>> {
        let digest = sha256(token.as_bytes());
        let now = Instant::now();
        let mut all = locked(&self.all);
        // Every one is compared, in the same time.
        let mut found = None;
        for session in all.iter_mut() {
            if memcmp::eq(&session.token, &digest) {
                found = Some(session);
            }
        }
        let Some(session) = found else {
            return Err(None);
        };
        if self.over(session, now, &visit.known.clients).is_some() {
            return Err(None);
        }
        if session.certificate != visit.certificate {
            let recent = |at: Instant| now.saturating_duration_since(at) < EVERY;
            if session.said.is_some_and(recent) {
                return Err(None);
            }
            session.said = Some(now);
            return Err(Some((session.client.clone(), session.user.name.clone())));
        }
        if session.client != visit.client() {
            return Err(None);
        }
        Ok(act(session, now))
    }

    /// Takes out those that `over` says why are over, and those that lost their
    /// place.
    fn take_over(&self, over: impl Fn(&Session) -> Option<&'static str>) -> Vec<Ended> {
        let mut ended = Vec::new();
        for session in locked(&self.replaced).drain(..) {
            ended.push(Ended::new(session, "endSession", "replaced_by_another"));
        }
        let mut all = locked(&self.all);
        for session in std::mem::take(&mut *all) {
            match over(&session) {
                Some(why) => ended.push(Ended::new(session, "endSession", why)),
                None => all.push(session),
            }
        }
        ended
    }
}

/// A session that ended, by whom and why, as the audit trail says it: `signOut`,
/// or `endSession` if it was the server.
#[derive(Clone)]
struct Ended {
    client: String,
    user: String,
    call: &'static str,
    outcome: &'static str,
}

impl Ended {
    /// It is in the log at once: its line may take long to be written.
    fn new(session: Session, call: &'static str, outcome: &'static str) -> Ended {
        let (client, user) = (session.client, session.user.name);
        log::info!("{client:?}: the session of {user:?} in the console is over: {call} {outcome}");
        Ended {
            client,
            user,
            call,
            outcome,
        }
    }
}

fn line_of_the_end(ended: &Ended) -> Line<'_> {
    Line {
        client: &ended.client,
        user: Some(&ended.user),
        call: ended.call,
        object: None,
        outcome: ended.outcome,
    }
}
