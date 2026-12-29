//! The web console: what is checked of each of its requests, the files of the
//! page, and its API (`docs/console.md`,
//! `docs/decisions/0100-the-console-and-who-may-use-it.md`).
//!
//! Who comes in, the passwords and the sessions are of the door
//! (`kmipkit_server_core::door::console`). A browser sends the certificate and
//! the cookie by itself to any page that asks, so what tells a request of the
//! console from one another page made is here, in [`check`], and every request
//! goes through it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use kmipkit::Secret;
use kmipkit::transport::listener::HttpRequest;
use kmipkit_server_core::counts::{Done, SUCCESS};
use kmipkit_server_core::door::console::{Answer, Body, NotIn, Page, SignedIn, Visit};
use kmipkit_server_core::store::DEFAULT_TENANT;
use serde_json::{Value, json};

use frame::{Call, Frame, Refused, may, unaudited};

use crate::product::Product;

/// A file of the page, put in the program when it was built (`build.rs`). A
/// request never reaches the file system.
pub struct File {
    /// Its path in the page: `/assets/index-B1x2Yz_9.js`.
    pub path: &'static str,
    /// Its `Content-Type`.
    pub kind: &'static str,
    /// Whether its name has a hash of what it holds: it never changes.
    pub hashed: bool,
    /// What it holds.
    pub bytes: &'static [u8],
}

/// The headers of every answer, whatever it is.
const ALWAYS: [(&str, &str); 7] = [
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
         font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
         frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Strict-Transport-Security", "max-age=31536000"),
];

/// The page itself, which any path that is neither a file nor of the API gives:
/// the routes are of the page.
const INDEX: &str = "/index.html";
/// The folder of the files with a hash. What is missing in it is missing.
const ASSETS: &str = "/assets/";
/// The one resource of the API that is of this file. The others are the calls of
/// the [`frame`].
const SESSION: &str = "/api/v1/session";

const COOKIE: &str = "__Host-console";

/// What is counted besides the calls of the [`frame`], and the reasons one is
/// refused: every `code` of the contract.
const CALLS: [&str; 4] = ["page", "getSession", "signIn", "signOut"];
const CODES: [&str; 26] = [
    "bad_request",
    "bad_cursor",
    "not_signed_in",
    "wrong_user_or_password",
    "not_from_the_console",
    "not_allowed",
    "changes_off",
    "kmip_off",
    "kmip_refused",
    "not_found",
    "no_such_operation",
    "no_such_call",
    "method_not_allowed",
    "busy",
    "configuration_changed",
    "file_not_writable",
    "file_not_editable",
    "not_restored",
    "not_compared",
    "too_large",
    "not_json",
    "configuration_invalid",
    "adoption_refused",
    "too_many_attempts",
    "internal",
    "catalogue_unavailable",
];

/// The largest body of a sign-in, which anybody with the certificate can send: a
/// few bytes of JSON can be many values in the memory.
const LARGEST_SIGN_IN: usize = 8 * 1024;

/// What somebody sees who opened the console from another page: a link of another
/// site, or the warning of a browser about the certificate. The link is a navigation
/// of the console itself, which is let in. Nothing of the request is in it: another
/// site chooses neither what it says nor what is opened.
const OPENED_FROM_ELSEWHERE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>The console was opened from another page</title>
</head>
<body>
<main>
<h1>The console was opened from another page</h1>
<p>It does not open by a link of another site, nor straight after a warning of the browser about its certificate. Nothing was done.</p>
<p>If you were opening it, go on from here. If you were not, close this page.</p>
<p><a href="/">Open the console</a></p>
</main>
</body>
</html>
"#;

/// How often it is said that requests of one client for one call come from
/// elsewhere: a page of somebody else decides how many there are.
const EVERY: Duration = Duration::from_secs(60);

/// What answers the requests of the console. `S` is the server that its calls look
/// at ([`frame`]).
pub struct Console<S: 'static> {
    files: &'static [File],
    frame: Frame<S>,
    product: Value,
    notices: Vec<&'static str>,
    requests: Arc<Done>,
    /// When it was last said that one came from elsewhere, by its client and its
    /// call.
    said: Mutex<HashMap<(String, &'static str), Instant>>,
}

/// An answer, and what it is counted as: a code, or that it went well.
struct Told {
    status: u16,
    code: &'static str,
    headers: Vec<(&'static str, Cow<'static, str>)>,
    body: Body,
}

impl Told {
    /// An error, as RFC 9457 writes it.
    fn problem(status: u16, code: &'static str, detail: &str) -> Told {
        Told::with(status, code, detail, json!({}))
    }

    fn with(status: u16, code: &'static str, detail: &str, more: Value) -> Told {
        let title = match status {
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Content Too Large",
            409 => "Conflict",
            415 => "Unsupported Media Type",
            422 => "Unprocessable Content",
            429 => "Too Many Requests",
            503 => "Service Unavailable",
            _ => "Internal Server Error",
        };
        let mut problem = json!({
            "type": "about:blank",
            "title": title,
            "status": status,
            "code": code,
            "detail": detail,
        });
        if let (Value::Object(problem), Value::Object(more)) = (&mut problem, more) {
            problem.extend(more);
        }
        Told {
            code,
            ..Told::json(status, "application/problem+json", &problem)
        }
    }

    fn json(status: u16, kind: &'static str, body: &Value) -> Told {
        Told::made(status, kind, body.to_string().into_bytes().into())
    }

    /// An answer of the API that is written already.
    fn made(status: u16, kind: &'static str, body: Body) -> Told {
        Told {
            status,
            code: SUCCESS,
            headers: vec![
                ("Content-Type", kind.into()),
                ("Cache-Control", "no-store".into()),
            ],
            body,
        }
    }

    fn and(mut self, name: &'static str, value: impl Into<Cow<'static, str>>) -> Told {
        self.headers.push((name, value.into()));
        self
    }

    /// The refusal of `not_from_the_console`, for a person.
    fn opened_from_elsewhere() -> Told {
        Told {
            status: 403,
            code: "not_from_the_console",
            headers: vec![
                ("Content-Type", "text/html; charset=utf-8".into()),
                ("Cache-Control", "no-store".into()),
            ],
            body: Body::Constant(OPENED_FROM_ELSEWHERE.as_bytes()),
        }
    }

    fn method_not_allowed(allowed: &'static str) -> Told {
        let detail = "this is not asked for by this method";
        Told::problem(405, "method_not_allowed", detail).and("Allow", allowed)
    }
}

/// The value of a header, if it is there. One that is written twice could be
/// read in two ways, and is refused.
fn one<'a>(request: &'a HttpRequest, name: &str) -> Result<Option<&'a str>, Told> {
    let mut all = request.headers.iter().filter(|(called, _)| called == name);
    match (all.next(), all.next()) {
        (_, Some(_)) => {
            let detail = format!("the header {name} is there twice");
            Err(Told::problem(400, "bad_request", &detail))
        }
        (found, None) => Ok(found.map(|(_, value)| value.as_str())),
    }
}

/// Whether nothing is changed by asking.
fn only_looks(request: &HttpRequest) -> bool {
    matches!(request.method.as_str(), "GET" | "HEAD")
}

/// Whether a browser asks for this to show it to a person, in a tab of its own: not
/// for a frame, nor for a script.
fn is_opened(request: &HttpRequest) -> bool {
    let says =
        |name: &str, what: &str| matches!(one(request, name), Ok(Some(said)) if said == what);
    request.method == "GET"
        && says("sec-fetch-mode", "navigate")
        && says("sec-fetch-dest", "document")
}

fn is_of_the_api(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

/// The path of what is asked for, as it came.
fn path_of(request: &HttpRequest) -> &str {
    request.target.split('?').next().unwrap_or_default()
}

/// The methods what is at this path has.
fn methods(path: &str) -> &'static str {
    match path {
        SESSION => "GET, HEAD, POST, DELETE",
        // Which calls there are is for who has signed in.
        _ if is_of_the_api(path) => "GET, HEAD, POST, DELETE",
        _ => "GET, HEAD",
    }
}

/// What every request is looked at for before anything is done with it: its
/// path, or the answer it is refused with. The path is compared as it came and
/// decoded nowhere, so it can be read in one way alone.
fn check(request: &HttpRequest) -> Result<&str, Told> {
    let bad = |detail: &str| Err(Told::problem(400, "bad_request", detail));
    let elsewhere = |detail: &str| Err(Told::problem(403, "not_from_the_console", detail));

    let target = request.target.as_str();
    if !target.starts_with('/') || !target.bytes().all(|byte| byte.is_ascii_graphic()) {
        return bad("what is asked for is not a path");
    }
    let path = path_of(request);
    // `OPTIONS` among them: whoever asks whether another site may ask is told
    // nothing. No call has `PUT`: the page asks with it whether there is a call at a
    // path, and is told after the same checks as anything else, if it signed in.
    let asks_what_there_is = request.method == "PUT" && is_of_the_api(path) && path != SESSION;
    let known = ["GET", "HEAD", "POST", "DELETE"].contains(&request.method.as_str());
    if !known && !asks_what_there_is {
        return Err(Told::method_not_allowed(methods(path)));
    }
    let Some(host) = one(request, "host")?.filter(|host| !host.is_empty()) else {
        return bad("the header Host is missing");
    };
    let api = is_of_the_api(path);
    match one(request, "sec-fetch-site")? {
        None | Some("same-origin") => {}
        // Written in the address bar: the page, and never the API.
        Some("none") if !api => {}
        Some(_) if !api && is_opened(request) => return Err(Told::opened_from_elsewhere()),
        Some(_) => {
            let detail = "another site asked for this: open the console by writing its address";
            return elsewhere(detail);
        }
    }
    if api && one(request, "x-kmipkit-console")? != Some("1") {
        return elsewhere("the header X-KMIPKit-Console is missing");
    }
    if !only_looks(request) {
        // A browser writes both headers, and no page can write them for it.
        let origin = one(request, "origin")?.and_then(|origin| origin.strip_prefix("https://"));
        if origin != Some(host) {
            return elsewhere("the header Origin is not that of the console");
        }
        let kind = one(request, "content-type")?.unwrap_or_default();
        let kind = kind.split(';').next().unwrap_or_default().trim();
        if !kind.eq_ignore_ascii_case("application/json") {
            let detail = "the Content-Type has to be application/json";
            return Err(Told::problem(415, "not_json", detail));
        }
    }
    Ok(path)
}

/// The token of the session the browser sends, if it sends one.
fn token(request: &HttpRequest) -> Result<Option<&str>, Told> {
    let cookies = one(request, "cookie")?.unwrap_or_default().split(';');
    let mut tokens = cookies.filter_map(|cookie| {
        let (name, value) = cookie.trim().split_once('=')?;
        (name == COOKIE).then_some(value)
    });
    // Two of them are of nobody.
    Ok(match (tokens.next(), tokens.next()) {
        (Some(token), None) => Some(token),
        _ => None,
    })
}

/// The user and the password of a request to sign in, and nothing else; or which
/// field is not right, and why. No value is quoted.
//
// shortcut: the text of the request and the password are erased, but serde_json
// builds one that has a quote, a backslash or another escaped character in a
// buffer of its own, which it frees without erasing. A reader of our own is for
// when the library has one to borrow.
fn credentials(body: &[u8]) -> Result<(String, Secret<String>), Told> {
    let bad = |errors: Value| {
        let detail = "it has to be a user and its password, and nothing else";
        Told::with(400, "bad_request", detail, json!({ "errors": errors }))
    };
    let Ok(Value::Object(mut fields)) = serde_json::from_slice(body) else {
        return Err(bad(json!([])));
    };
    let mut text = |name: &str| match fields.remove(name) {
        Some(Value::String(text)) if !text.is_empty() => Ok(text),
        found => Err(json!({
            "path": name,
            "why": if found.is_none() { "is missing" } else { "must be a text, and not empty" },
        })),
    };
    let password = text("password").map(Secret::new);
    let user = text("user");
    // Its name is not said: it is what somebody sent.
    let more = (!fields.is_empty()).then(|| json!({ "path": null, "why": "has another field" }));
    match (user, password, more) {
        (Ok(user), Ok(password), None) => Ok((user, password)),
        (user, password, more) => {
            let wrong = user.err().into_iter().chain(password.err()).chain(more);
            Err(bad(wrong.collect()))
        }
    }
}

fn cookie(token: &str) -> String {
    format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict")
}

impl From<Refused> for Told {
    fn from(refused: Refused) -> Told {
        let more = match refused.reason {
            Some(reason) => json!({ "reason": reason }),
            None if refused.errors.is_empty() => json!({}),
            None => json!({ "errors": refused.errors }),
        };
        let told = Told::with(refused.status, refused.code, &refused.detail, more);
        match refused.allow {
            Some(allow) => told.and("Allow", allow),
            None => told,
        }
    }
}

impl<S: Send + Sync> Console<S> {
    /// The console of this program, with these files, and these calls, which look
    /// at `server`. `notices`: what the server says each time it starts.
    pub fn new(
        product: &Product,
        notices: Vec<&'static str>,
        files: &'static [File],
        calls: &'static [Call<S>],
        server: Arc<S>,
    ) -> Console<S> {
        let frame = Frame::new(calls, server);
        Console {
            requests: Arc::new(Done::new(CALLS.into_iter().chain(frame.names()), CODES)),
            frame,
            files,
            product: json!({
                "name": product.name,
                "version": product.version,
                "built_on": product.about()[1],
                "source": product.source,
            }),
            notices,
            said: Mutex::default(),
        }
    }

    /// The requests that were answered, for the metrics.
    pub fn requests(&self) -> Arc<Done> {
        Arc::clone(&self.requests)
    }

    /// What the API calls a request, for the audit trail.
    fn call_of(&self, request: &HttpRequest) -> &'static str {
        let path = path_of(request);
        match (request.method.as_str(), path) {
            ("GET" | "HEAD", SESSION) => "getSession",
            ("POST", SESSION) => "signIn",
            ("DELETE", SESSION) => "signOut",
            _ => self
                .frame
                .called(request, path)
                .map_or("(unknown)", |call| call.id),
        }
    }

    /// The answer to a request.
    fn told(&self, visit: &Visit<'_>, request: &HttpRequest) -> Told {
        let path = match check(request) {
            Ok(path) => path,
            Err(refused) => {
                if refused.code == "not_from_the_console" {
                    self.say(visit, request);
                }
                return refused;
            }
        };
        match is_of_the_api(path) {
            true => self.api(visit, request, path),
            false => self.page(request, path),
        }
    }

    fn page(&self, request: &HttpRequest, path: &str) -> Told {
        if !only_looks(request) {
            return Told::method_not_allowed(methods(path));
        }
        let called = |path: &str| self.files.iter().find(|file| file.path == path);
        let file = match called(path) {
            None if !path.starts_with(ASSETS) => called(INDEX),
            found => found,
        };
        let Some(file) = file else {
            return Told::problem(404, "not_found", "there is no such file");
        };
        let keep = match file.hashed {
            true => "public, max-age=31536000, immutable",
            false => "no-cache",
        };
        Told {
            status: 200,
            code: SUCCESS,
            headers: vec![
                ("Content-Type", file.kind.into()),
                ("Cache-Control", keep.into()),
            ],
            body: Body::Constant(file.bytes),
        }
    }

    /// The API. Whoever has not signed in gets no further than its first lines,
    /// whatever it asks for: no call looks at that by itself. The rest is of the
    /// [`frame`].
    fn api(&self, visit: &Visit<'_>, request: &HttpRequest, path: &str) -> Told {
        // The two that need no session: to begin one, and to have none.
        match (request.method.as_str(), path) {
            ("POST", SESSION) => return self.sign_in(visit, request),
            ("DELETE", SESSION) => return sign_out(visit, request),
            _ => {}
        }
        // What the page asks for by itself, now and then, is not somebody who uses
        // it; nor is what is no call.
        let called = self.frame.called(request, path);
        let prolongs = called.is_some_and(|call| call.prolongs);
        let token = match token(request) {
            Ok(token) => token,
            Err(refused) => return refused,
        };
        let signed_in =
            token.and_then(|token| visit.signed_in(token, self.call_of(request), prolongs));
        let Some(signed_in) = signed_in else {
            return self.not_signed_in();
        };
        if path == SESSION {
            return self.session(visit, &signed_in);
        }
        match self.frame.answer(visit, &signed_in, request, path) {
            Ok((status, body)) => Told::made(status, "application/json", body),
            Err(refused) => refused.into(),
        }
    }

    /// What the page needs to know to show what its user may see.
    fn session(&self, visit: &Visit<'_>, signed_in: &SignedIn) -> Told {
        let others = visit.clients().tenants().into_iter();
        let tenants = [DEFAULT_TENANT].into_iter().chain(others);
        let session = json!({
            "product": self.product,
            "client": { "name": visit.client() },
            "user": { "name": signed_in.user },
            "may": may(visit),
            "tenants": tenants.collect::<Vec<_>>(),
            "notices": self.notices,
            "ends_in": {
                "idle_seconds": signed_in.idle_left.as_secs(),
                "longest_seconds": signed_in.longest_left.as_secs(),
            },
        });
        Told::json(200, "application/json", &session)
    }

    fn not_signed_in(&self) -> Told {
        let product = json!({ "product": { "name": self.product["name"] } });
        let detail = "nobody has signed in, or the session ended";
        Told::with(401, "not_signed_in", detail, product)
    }

    fn sign_in(&self, visit: &Visit<'_>, request: &HttpRequest) -> Told {
        if request.body.len() > LARGEST_SIGN_IN {
            let detail = "a user and its password are 8 KiB at most";
            return Told::problem(413, "too_large", detail);
        }
        let (user, password) = match credentials(&request.body) {
            Ok(both) => both,
            Err(refused) => return refused,
        };
        let before = match token(request) {
            Ok(before) => before,
            Err(refused) => return refused,
        };
        match visit.sign_in(&user, &password, before) {
            Ok((token, signed_in)) => self
                .session(visit, &signed_in)
                .and("Set-Cookie", cookie(&token)),
            Err(NotIn::Wrong) => {
                let detail = "the user or the password is wrong";
                Told::problem(401, "wrong_user_or_password", detail)
            }
            Err(NotIn::Wait(wait)) => {
                let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                let detail = format!("too many wrong passwords: try again in {seconds} s");
                Told::problem(429, "too_many_attempts", &detail)
                    .and("Retry-After", seconds.to_string())
            }
            Err(not) => not_done(&not),
        }
    }

    /// Says in the log and in the audit trail that a request came from elsewhere:
    /// once a minute for each client and call, so that none hides another. How many
    /// there are is decided by a page of somebody else, and each line of the trail
    /// stays for ever.
    fn say(&self, visit: &Visit<'_>, request: &HttpRequest) {
        let mut said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        said.retain(|_, at| at.elapsed() < EVERY);
        let call = self.call_of(request);
        let key = (visit.client().to_owned(), call);
        if said.contains_key(&key) {
            return;
        }
        said.insert(key, Instant::now());
        drop(said);
        log::warn!(
            "{}: {:?}: {call}: the console refuses a request that its page did not make. If nobody \
             wrote it by hand, a page of another site is asking in the name of this client. The \
             metrics count them all, and this is said once a minute for each client and call",
            visit.peer(),
            visit.client()
        );
        visit.refused(call, "not_from_the_console");
    }
}

/// Signs out, if somebody signed in. There is no session afterwards, whatever the
/// browser had.
fn sign_out(visit: &Visit<'_>, request: &HttpRequest) -> Told {
    match token(request) {
        Ok(Some(token)) => visit.sign_out(token),
        Ok(None) => {}
        Err(refused) => return refused,
    }
    Told {
        status: 204,
        code: SUCCESS,
        headers: vec![("Cache-Control", "no-store".into())],
        body: Body::Constant(&[]),
    }
    .and("Set-Cookie", cookie("") + "; Max-Age=0")
}

/// Why somebody was not let in, when it is not for what they sent.
fn not_done(why: &NotIn) -> Told {
    match why {
        NotIn::Away(why) => Told::problem(503, "catalogue_unavailable", &unaudited(why)),
        _ => Told::problem(500, "internal", "the server failed"),
    }
}

impl<S: Send + Sync> Page for Console<S> {
    fn answer(&self, visit: &Visit<'_>, request: Result<&HttpRequest, u16>) -> Answer {
        let began = Instant::now();
        let (call, told) = match request {
            Ok(request) => {
                let call = match is_of_the_api(path_of(request)) {
                    true => self.call_of(request),
                    false => "page",
                };
                (call, self.told(visit, request))
            }
            Err(413) => (
                "",
                Told::problem(413, "too_large", "the request is too large"),
            ),
            Err(status) => {
                let detail = "this is not a request of HTTP/1.1 that can be read";
                ("", Told::problem(status, "bad_request", detail))
            }
        };
        self.requests.count(call, told.code, began.elapsed());
        let always = ALWAYS.map(|(name, value)| (name, Cow::Borrowed(value)));
        Answer {
            status: told.status,
            headers: always.into_iter().chain(told.headers).collect(),
            body: told.body,
        }
    }
}

// By their path: a fuzzer has this file as a module of its own.
#[path = "console/frame.rs"]
pub mod frame;
#[path = "console/plain.rs"]
pub mod plain;
#[cfg(test)]
#[path = "console/tests.rs"]
pub(crate) mod tests;
