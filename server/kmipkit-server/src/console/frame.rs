//! What every call of data of the console has in common
//! (`docs/decisions/0101-the-api-of-the-console.md`): what the client may, its line of
//! the audit trail, the query, the pages and the answer. A call says what it reads
//! and the JSON it answers, and nothing of this. `calls.rs` has the table of them, and
//! how one is added.
//!
//! It knows nothing of the server that is looked at, which is `S`: a test and a
//! fuzzer have one of their own.

use kmipkit::Secret;
use kmipkit::transport::listener::HttpRequest;
use kmipkit_server_core::counts::SUCCESS;
use kmipkit_server_core::door::console::{
    Body, Connected, Kmip, Line as Written, NotIn, SignedIn, Visit,
};
use kmipkit_server_core::door::{Clients, Numbers, Permissions};
use kmipkit_server_core::store::{DEFAULT_TENANT, StoreError};
use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use serde_json::{Value, json};

/// Where the calls of the contract are.
const BASE: &str = "/api/v1";

/// The parameter with which a page says that nobody asked for this now, and that it
/// brings a list up to date by itself: the session is not prolonged, and nothing else
/// changes. A call takes it by having it in its query.
const REFRESH: &str = "refresh";

/// The longest text in a path: no name and no identifier of the catalogue is longer.
const LONGEST: usize = 1024;

/// What a call asks of the client (`x-permission`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum May {
    /// Whoever has the console.
    Look,
    /// `console: change`, and `console.allow_changes`.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "no call that changes something is built yet")
    )]
    Change,
    /// `console.kmip`. What it may ask for is in its `operations`.
    Kmip,
}

/// Its line in the audit trail (`x-audit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// None: it answers with the catalogue down too.
    None,
    /// None, unless the client may not ask for it. For the list of a table: to read one
    /// leaves nothing, and one that is looked at would fill a trail that only grows
    /// (`docs/decisions/0106-a-list-that-is-filtered-and-looks-by-itself.md`).
    IfRefused,
    /// Before anything is done. If it cannot be written, nothing is.
    First,
    /// After it was looked at, and before it is answered: it says whether there was such
    /// a thing. If it cannot be written, nothing is answered. For a call about one thing
    /// that only looks: a name that somebody made up has no line that says success of it.
    WhenFound,
    /// Those of any request of KMIP, which the core writes. One of its own only if
    /// it is refused before.
    OfKmip,
}

/// A call of the contract, and what answers it.
pub struct Call<S: 'static> {
    /// Its `operationId`.
    pub id: &'static str,
    /// Its method. One with `GET` has `HEAD` too.
    pub method: &'static str,
    /// Its path, as the contract writes it: `/clients/{name}`.
    pub path: &'static str,
    /// The parameters of its query.
    pub query: &'static [&'static str],
    /// What it asks of the client.
    pub may: May,
    /// Its line in the audit trail.
    pub line: Line,
    /// Whether it keeps the session open. Not what the page asks by itself.
    pub prolongs: bool,
    /// The status of an answer that goes well.
    pub status: u16,
    /// What answers it.
    pub answer: Answers<S>,
}

/// What answers a call, by what it gives.
pub enum Answers<S: 'static> {
    /// JSON, which the frame writes.
    Json(fn(&Ask<'_, S>) -> Answered),
    /// What KMIP answered. It is written already and may have a key: it is erased
    /// wherever it ends.
    Kmip(fn(&Ask<'_, S>) -> Result<Body, Refused>),
}

impl<S> Call<S> {
    /// The same, whose good answer has another status than 200.
    pub const fn answered(mut self, status: u16) -> Call<S> {
        self.status = status;
        self
    }
}

/// The JSON of a call, or why there is none.
pub type Answered = Result<Value, Refused>;

/// Why a call is not done: a `Problem` of the contract.
#[derive(Debug)]
pub struct Refused {
    pub status: u16,
    pub code: &'static str,
    pub detail: String,
    /// What is wrong of what was sent, and where: each a `Finding`.
    pub errors: Vec<Value>,
    /// The *Result Reason*, if it was KMIP who refused it: then its line in the audit
    /// trail is there.
    pub reason: Option<&'static str>,
    /// The methods there are, with a 405.
    pub(super) allow: Option<String>,
}

impl Refused {
    /// By one of the codes of the contract. `detail` quotes nothing that was sent.
    pub fn new(status: u16, code: &'static str, detail: impl Into<String>) -> Refused {
        Refused {
            status,
            code,
            detail: detail.into(),
            errors: Vec::new(),
            reason: None,
            allow: None,
        }
    }

    /// Something of the query, of the path or of the body cannot be. `at` is its
    /// name, or `None` if it is of the whole or is not known.
    pub fn bad_request(at: Option<&str>, why: &str) -> Refused {
        Refused {
            errors: vec![json!({ "path": at, "why": why })],
            ..Refused::new(400, "bad_request", "what is asked for cannot be")
        }
    }

    /// There is no such thing.
    pub fn not_found(detail: &str) -> Refused {
        Refused::new(404, "not_found", detail)
    }

    /// The server failed. Its log says why, and the answer does not.
    pub fn internal(why: impl std::fmt::Display) -> Refused {
        log::error!("a call of the console: {why}");
        Refused::new(500, "internal", "the server failed")
    }
}

impl From<StoreError> for Refused {
    fn from(error: StoreError) -> Refused {
        match error {
            StoreError::Unavailable(why) => {
                let detail = format!("the catalogue is not available: {why}");
                Refused::new(503, "catalogue_unavailable", detail)
            }
            error => Refused::internal(error),
        }
    }
}

/// What a call is handed: who asks, what for, and the server to look at.
pub struct Ask<'a, S> {
    /// The server.
    pub server: &'a S,
    /// Who signed in.
    pub user: &'a str,
    visit: &'a Visit<'a>,
    body: &'a [u8],
    path: Vec<(&'static str, String)>,
    query: Vec<(&'static str, String)>,
    /// What the cursors of this question are made with.
    cursors: &'a Cursors,
    question: String,
}

/// How many items a page has at most, and unless it is said.
const MOST_ITEMS: u32 = 200;
const ITEMS: u32 = 50;

impl<S> Ask<'_, S> {
    /// The client whose user asks.
    pub fn client(&self) -> &str {
        self.visit.client()
    }

    /// The clients, their users and what each may do, as the file was last read.
    pub fn clients(&self) -> &Clients {
        self.visit.clients()
    }

    /// What the doors have counted and have now.
    pub fn numbers(&self) -> Numbers<'_> {
        self.visit.numbers()
    }

    /// What each client may ask of KMIP, as the file was last read.
    pub fn permissions(&self) -> &dyn Permissions {
        self.visit.permissions()
    }

    /// The connections that are open in this node now, the oldest first.
    pub fn connections(&self) -> Vec<Connected> {
        self.visit.connections()
    }

    /// KMIP, asked as the client and the user of this session. For a call that asks for
    /// [`May::Kmip`]: it is the frame that looks at whether the console has it.
    pub fn kmip(&self) -> Kmip<'_> {
        self.visit.kmip(self.user)
    }

    /// Whether the client may change things, for a call that tells more to who may.
    pub fn may_change(&self) -> bool {
        may(self.visit).contains(&"change")
    }

    /// What is in the path in the place of `{name}`, decoded.
    pub fn in_path(&self, name: &str) -> &str {
        value(&self.path, name).unwrap_or_default()
    }

    /// The value of a parameter of the query, decoded and not empty, if it is there.
    pub fn query(&self, name: &str) -> Option<&str> {
        value(&self.query, name)
    }

    /// The body, as it came: [`json`](Ask::json) reads one that has no secret.
    pub fn body(&self) -> &[u8] {
        self.body
    }

    /// The body, read as JSON.
    pub fn json(&self) -> Answered {
        serde_json::from_slice(self.body)
            .map_err(|_| Refused::bad_request(None, "the body is not JSON"))
    }

    /// For a list in pages: how many items to give at most (`limit`).
    pub fn limit(&self) -> Result<u32, Refused> {
        let Some(limit) = self.query("limit") else {
            return Ok(ITEMS);
        };
        let digits = limit.bytes().all(|byte| byte.is_ascii_digit());
        let limit = limit.parse().ok().filter(|limit| digits && *limit > 0);
        let limit = limit.filter(|limit| *limit <= MOST_ITEMS);
        let why = format!("must be a whole number from 1 to {MOST_ITEMS}");
        limit.ok_or_else(|| Refused::bad_request(Some("limit"), &why))
    }

    /// For a list in pages: after which place, as [`page`](Ask::page) was given it
    /// (`cursor`). `None` is the first page.
    pub fn after(&self) -> Result<Option<String>, Refused> {
        let Some(cursor) = self.query("cursor") else {
            return Ok(None);
        };
        let place = self.cursors.read(&self.question, cursor);
        let why = "this server did not give that cursor, or gave it for another question";
        place
            .map(Some)
            .ok_or_else(|| Refused::new(400, "bad_cursor", why))
    }

    /// A page of a list. `next`: the place of its last item, in any words of the
    /// call, if there may be more after it. It is in the cursor in the clear.
    pub fn page(&self, items: Vec<Value>, next: Option<&str>) -> Answered {
        let next = next.map(|place| self.cursors.write(&self.question, place));
        let next = next.transpose().map_err(Refused::internal)?;
        Ok(json!({ "items": items, "next": next }))
    }
}

fn value<'a>(all: &'a [(&'static str, String)], name: &str) -> Option<&'a str> {
    let mut all = all.iter();
    all.find_map(|(called, value)| (*called == name).then_some(value.as_str()))
}

/// What the client may do in the console, by the names of the contract.
pub(super) fn may(visit: &Visit<'_>) -> Vec<&'static str> {
    let change = visit.is_to_change() && visit.changes_are_on();
    let others = [(change, "change"), (visit.kmip_is_on(), "kmip")];
    let others = others
        .into_iter()
        .filter_map(|(may, name)| may.then_some(name));
    ["look"].into_iter().chain(others).collect()
}

/// Why the client may not ask for a call, if it may not.
fn refusal(visit: &Visit<'_>, asks: May) -> Option<Refused> {
    let (code, detail) = match asks {
        May::Change if !visit.is_to_change() => {
            ("not_allowed", "the client may look, and not change things")
        }
        May::Change if !visit.changes_are_on() => (
            "changes_off",
            "the server does not let its console change things: console.allow_changes",
        ),
        May::Kmip if !visit.kmip_is_on() => (
            "kmip_off",
            "the server does not let its console ask for operations of KMIP: console.kmip",
        ),
        _ => return None,
    };
    Some(Refused::new(403, code, detail))
}

/// Writes the line of a call in the audit trail: the object it is about, and how it
/// went.
type Lines<'a> = dyn Fn(Option<&str>, &str) -> Result<(), Refused> + 'a;

/// The calls of a console, and the server they look at.
pub(super) struct Frame<S: 'static> {
    calls: &'static [Call<S>],
    server: std::sync::Arc<S>,
    cursors: Cursors,
}

impl<S> Frame<S> {
    pub(super) fn new(calls: &'static [Call<S>], server: std::sync::Arc<S>) -> Frame<S> {
        Frame {
            calls,
            server,
            cursors: Cursors::default(),
        }
    }

    /// The names of the calls, for the metrics.
    pub(super) fn names(&self) -> impl Iterator<Item = &'static str> {
        self.calls.iter().map(|call| call.id)
    }

    /// The call this request is, if there is one.
    pub(super) fn called(&self, request: &HttpRequest, path: &str) -> Option<&'static Call<S>> {
        let mut at = self
            .calls
            .iter()
            .filter(|call| in_place(call, path).is_some());
        at.find(|call| call.method == asked_as(&request.method))
    }

    /// Whether a request is of somebody who uses the console, and keeps the session open:
    /// not what is no call, nor what the page asks for by itself, now and then.
    pub(super) fn prolongs(&self, request: &HttpRequest, path: &str) -> bool {
        let query = request
            .target
            .split_once('?')
            .map_or("", |(_, query)| query);
        // Whatever its value is, and whatever is wrong with the rest.
        let by_itself = |call: &Call<S>| {
            let mut names = query.split('&').map(|one| one.split('=').next());
            let is_it = |name: Option<&str>| name.and_then(decoded).as_deref() == Some(REFRESH);
            call.query.contains(&REFRESH) && names.any(is_it)
        };
        let called = self.called(request, path);
        called.is_some_and(|call| call.prolongs && !by_itself(call))
    }

    /// The answer to a request of a user that signed in.
    pub(super) fn answer(
        &self,
        visit: &Visit<'_>,
        signed_in: &SignedIn,
        request: &HttpRequest,
        path: &str,
    ) -> Result<(u16, Body), Refused> {
        let Some(call) = self.called(request, path) else {
            return Err(self.no_such_call(path));
        };
        let line = |object: Option<&str>, outcome: &str| {
            visit
                .audit(&Written {
                    client: visit.client(),
                    user: Some(&signed_in.user),
                    call: call.id,
                    object,
                    outcome,
                })
                .map_err(not_written)
        };
        if let Some(refused) = refusal(visit, call.may) {
            if call.line != Line::None {
                line(None, &format!("failed: {}", refused.code))?;
            }
            return Err(refused);
        }
        let answered = self.asked(call, visit, signed_in, request, path, &line);
        // What does not get to KMIP has no line of KMIP.
        if let (Line::OfKmip, Err(refused)) = (call.line, &answered)
            && refused.reason.is_none()
        {
            line(None, &format!("failed: {}", refused.code))?;
        }
        answered.map(|body| (call.status, body))
    }

    /// What a call that the client may ask for is answered.
    fn asked(
        &self,
        call: &'static Call<S>,
        visit: &Visit<'_>,
        signed_in: &SignedIn,
        request: &HttpRequest,
        path: &str,
        line: &Lines<'_>,
    ) -> Result<Body, Refused> {
        let in_path = in_place(call, path).unwrap_or_default().into_iter();
        let in_path = in_path.map(|(name, raw)| {
            let text = decoded(raw).filter(|text| !text.is_empty() && text.len() <= LONGEST);
            let text = text.ok_or_else(|| Refused::bad_request(Some(name), CANNOT_BE_READ))?;
            // Nor would it be written in the audit trail.
            if name == "id" && text.contains(char::is_control) {
                let why = "no identifier has a control character";
                return Err(Refused::bad_request(Some(name), why));
            }
            Ok((name, text))
        });
        let ask = Ask {
            server: &*self.server,
            user: &signed_in.user,
            visit,
            body: &request.body,
            path: in_path.collect::<Result<_, Refused>>()?,
            query: read(
                request.target.split_once('?').map_or("", |(_, q)| q),
                call.query,
            )?,
            cursors: &self.cursors,
            question: String::new(),
        };
        let ask = Ask {
            question: ask.question_of(call.id),
            ..ask
        };
        // Here and not where it is used: nothing is written of a page there is not.
        if call.query.contains(&"limit") {
            ask.limit()?;
            ask.after()?;
        }
        if ask.query(REFRESH).is_some_and(|value| value != "true") {
            return Err(Refused::bad_request(Some(REFRESH), "can only be true"));
        }
        if call.line == Line::First {
            line(value(&ask.path, "id"), &ask.may_be_asked())?;
        }
        let answered = match call.answer {
            Answers::Json(answer) => answer(&ask).map(|json| json.to_string().into_bytes().into()),
            Answers::Kmip(answer) => answer(&ask),
        };
        if call.line == Line::WhenFound {
            match &answered {
                Ok(_) => line(value(&ask.path, "id"), &ask.may_be_asked())?,
                Err(refused) => line(None, &format!("failed: {}", refused.code))?,
            }
        }
        answered
    }

    fn no_such_call(&self, path: &str) -> Refused {
        let here = self
            .calls
            .iter()
            .filter(|call| in_place(call, path).is_some());
        let methods = here.map(|call| match call.method {
            "GET" => "GET, HEAD",
            other => other,
        });
        let methods: Vec<_> = methods.collect();
        if methods.is_empty() {
            return Refused::new(404, "no_such_call", "there is no such call");
        }
        let detail = "this is not asked for by this method";
        Refused {
            allow: Some(methods.join(", ")),
            ..Refused::new(405, "method_not_allowed", detail)
        }
    }
}

impl<S> Ask<'_, S> {
    /// What the line of a call says before it is done: that it may be asked, and of
    /// which client. Not in the place of the object, which is an identifier. A name
    /// that the file does not have is not written: it is whatever somebody sent.
    /// An object has its tenant, if it is not the one that every server has.
    fn may_be_asked(&self) -> String {
        let Some(name) = value(&self.path, "name") else {
            let tenant = value(&self.path, "id").and_then(|_| self.query("tenant"));
            return match tenant.filter(|tenant| *tenant != DEFAULT_TENANT) {
                Some(tenant) => format!("{SUCCESS}: of the tenant {tenant:?}"),
                None => SUCCESS.to_owned(),
            };
        };
        let mut all = self.clients().enrolled().iter();
        match all.any(|(_, client)| client == name) {
            true => format!("{SUCCESS}: of the client {name:?}"),
            false => format!("{SUCCESS}: of a client that is not there"),
        }
    }

    /// What the question is, for its cursors: which list, and of what. Not how many of it,
    /// so a page may bring up to date in one question all that it shows, and go on from there.
    fn question_of(&self, id: &str) -> String {
        let asked: Vec<_> = self
            .query
            .iter()
            .filter(|(name, _)| !["cursor", "limit", REFRESH].contains(name))
            .collect();
        json!([id, self.path, asked]).to_string()
    }
}

/// Why nothing is done if its line cannot be written.
fn not_written(why: NotIn) -> Refused {
    match why {
        NotIn::Away(why) => Refused::new(503, "catalogue_unavailable", unaudited(&why)),
        _ => Refused::new(500, "internal", "the server failed"),
    }
}

/// What a problem says when the audit trail cannot be written.
pub(super) fn unaudited(why: &str) -> String {
    format!("the catalogue is not available, and what cannot be audited is refused: {why}")
}

fn asked_as(method: &str) -> &str {
    match method {
        "HEAD" => "GET",
        method => method,
    }
}

/// What a path has in the place of each `{name}` of that of a call, as it came, if
/// it is a path of that call.
fn in_place<'a, S>(call: &Call<S>, path: &'a str) -> Option<Vec<(&'static str, &'a str)>> {
    let path = path.strip_prefix(BASE)?;
    let (mut written, mut came) = (call.path.split('/'), path.split('/'));
    let mut places = Vec::new();
    loop {
        match (written.next(), came.next()) {
            (None, None) => return Some(places),
            (Some(written), Some(came)) => {
                let name = written
                    .strip_prefix('{')
                    .and_then(|name| name.strip_suffix('}'));
                match name {
                    Some(name) if !came.is_empty() => places.push((name, came)),
                    None if written == came => {}
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
}

const CANNOT_BE_READ: &str = "cannot be read: it is percent-encoded as RFC 3986 says, in UTF-8";

/// The parameters of a query, by the names a call has: each once, with a value.
fn read(
    query: &str,
    names: &'static [&'static str],
) -> Result<Vec<(&'static str, String)>, Refused> {
    let mut all: Vec<(&'static str, String)> = Vec::new();
    for one in query.split('&').filter(|_| !query.is_empty()) {
        let (name, value) = one.split_once('=').unwrap_or((one, ""));
        let name = decoded(name).and_then(|name| names.iter().copied().find(|one| *one == name));
        let Some(name) = name else {
            return Err(Refused::bad_request(
                None,
                "there is a parameter this call does not have",
            ));
        };
        let wrong = |why: &str| Refused::bad_request(Some(name), why);
        if all.iter().any(|(there, _)| *there == name) {
            return Err(wrong("is there twice"));
        }
        let value = decoded(value).ok_or_else(|| wrong(CANNOT_BE_READ))?;
        if value.is_empty() {
            return Err(wrong("is empty"));
        }
        all.push((name, value));
    }
    Ok(all)
}

/// A text that is percent-encoded as RFC 3986 says: a plus is a plus. `None` if it
/// is not, if it is not UTF-8, or if it has a NUL, which no text of the server has.
fn decoded(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut left = text.bytes();
    while let Some(byte) = left.next() {
        bytes.push(match byte {
            b'%' => {
                let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
                let (high, low) = (digit(left.next())?, digit(left.next())?);
                u8::try_from(high * 16 + low).ok()?
            }
            byte => byte,
        });
    }
    let text = String::from_utf8(bytes).ok()?;
    (!text.contains('\0')).then_some(text)
}

/// The cursors of the lists of a console: the place where a page ended, and what
/// says that this server wrote it, and for which question. With a key of the
/// process, so they are good for as long as it runs.
struct Cursors {
    key: Secret<Vec<u8>>,
}

impl Default for Cursors {
    fn default() -> Cursors {
        let mut key = vec![0; 32];
        // With none, no cursor is good: `write` says it.
        if openssl::rand::rand_bytes(&mut key).is_err() {
            key.clear();
        }
        Cursors {
            key: Secret::new(key),
        }
    }
}

// By its path, as this file is.
#[cfg(test)]
#[path = "frame/tests.rs"]
mod tests;

/// How many bytes of the HMAC a cursor has.
const PROOF: usize = 16;

impl Cursors {
    fn proof(&self, question: &str, place: &str) -> Result<Vec<u8>, String> {
        if self.key.is_empty() {
            return Err("OpenSSL gave no random bytes".to_owned());
        }
        let key = PKey::hmac(&self.key).map_err(|error| error.to_string())?;
        let mut signer =
            Signer::new(MessageDigest::sha256(), &key).map_err(|error| error.to_string())?;
        let asked = json!([question, place]).to_string();
        let made = signer.sign_oneshot_to_vec(asked.as_bytes());
        let mut made = made.map_err(|error| error.to_string())?;
        made.truncate(PROOF);
        Ok(made)
    }

    fn write(&self, question: &str, place: &str) -> Result<String, String> {
        let proof = self.proof(question, place)?;
        Ok([&proof, place.as_bytes()]
            .concat()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    fn read(&self, question: &str, cursor: &str) -> Option<String> {
        if !cursor.bytes().all(|byte| byte.is_ascii_hexdigit()) || !cursor.len().is_multiple_of(2) {
            return None;
        }
        let bytes: Option<Vec<u8>> = cursor
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect();
        let bytes = bytes.filter(|bytes| bytes.len() >= PROOF)?;
        let (proof, place) = bytes.split_at(PROOF);
        let place = std::str::from_utf8(place).ok()?;
        let good = self.proof(question, place).ok()?;
        memcmp::eq(proof, &good).then(|| place.to_owned())
    }
}
