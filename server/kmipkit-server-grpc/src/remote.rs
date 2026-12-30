//! The backend at the other end, and what is done when it is gone.
//!
//! # What a call that has no answer means
//!
//! | What happened | A call that changes something | Any other |
//! |---|---|---|
//! | Nothing left this process | `Unavailable` | `Unavailable` |
//! | No answer by the deadline; the connection was cut; an answer that cannot be read, or is of another call | `OutcomeUnknown` | `Unavailable` |
//!
//! The plugin did nothing that lasts in a call that changes nothing, so
//! `Unavailable` is true of it, also when the answer is garbage. And it is
//! what the journal needs: it reads the backend to settle what is open, and
//! takes `Internal` as the last word of the backend.
//!
//! # A connection that is lost
//!
//! It is lost when it is cut, when `health` has no answer, and when a call
//! that changes something has none, though the socket is open. Then:
//!
//! 1. No call is sent any more: each is answered `Unavailable`. The calls
//!    under way on it end by themselves.
//! 2. The next `health` says that the backend is down, and does nothing
//!    else. **So the gate closes before there is another connection**, and
//!    the core opens it again only when the journal has had its pass.
//! 3. The `health` after that connects again, once no call is left on the
//!    old connection: greets, closes the backend, which a plugin that did
//!    not fall may have open, and opens it. If it cannot, or if the new
//!    connection is lost soon, the one that comes after a wait tries again;
//!    the wait is longer each time. While the plugin has not answered an
//!    `Open`, no other is sent, and a refusal that comes late is a refusal.
//!
//! Nothing but `health` connects, and the core asks it at its own pace. No
//! call is ever sent twice.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Capabilities, Config, Context, CreateKey, Created,
    Crypt, Crypted, Cursor, Decapsulate, DeriveKey, Destroyed, Encapsulate, Encapsulated,
    ErrorKind, Found, Health, ImportKey, JoinKey, KeyFacts, KeyPage, KeyRef, Mac, Maced, Material,
    ObjectId, Sign, Signed, StateChange, Step, StreamRef, UnwrapKey, Verified, Verify, VerifyMac,
    WrapKey, Wrapped,
};
use kmipkit_plugin_grpc::{Reply, WireError, largest_message, proto};
use prost::Message;

use crate::channel::{Connection, Failed};
use crate::{End, line, unavailable};

/// The wait after the first attempt to connect that fails, and the longest.
/// Each is twice the one before, less a part taken by chance: several
/// servers that lost their plugins at once do not all come back at once.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(30);

/// How long the answer to an `Open` is waited for when a connection is made
/// again. `health` does not wait for it: it asks later what became of it.
const OPENING: Duration = Duration::from_secs(3600);

/// How long closing the backend may take, when the server stops or refuses
/// the plugin.
const CLOSING: Duration = Duration::from_secs(2);

/// A call of the service.
struct Rpc {
    path: &'static str,
    /// Whether it changes something in the backend.
    changes: bool,
    /// Whether its answer has data, which `max_message_bytes` counts. Any
    /// other answer has the room of a message without data and no more.
    data: bool,
}

macro_rules! rpc {
    ($name:literal, $changes:literal, $data:literal) => {
        Rpc {
            path: concat!("/kmipkit.plugin.Plugin/", $name),
            changes: $changes,
            data: $data,
        }
    };
}

const OPEN: Rpc = rpc!("Open", false, false);
const CLOSE: Rpc = rpc!("Close", false, false);
const CAPABILITIES: Rpc = rpc!("Capabilities", false, false);
const HEALTH: Rpc = rpc!("Health", false, false);
const DESCRIBE_KEY: Rpc = rpc!("DescribeKey", false, false);
const DESTROY_KEY: Rpc = rpc!("DestroyKey", true, false);
const CREATE_KEY: Rpc = rpc!("CreateKey", true, false);
const IMPORT_KEY: Rpc = rpc!("ImportKey", true, false);
const EXPORT_KEY: Rpc = rpc!("ExportKey", false, true);
const SET_STATE: Rpc = rpc!("SetState", true, false);
const SET_ATTRIBUTES: Rpc = rpc!("SetAttributes", true, false);
const CRYPT: Rpc = rpc!("Crypt", false, true);
const CREATE_KEY_PAIR: Rpc = rpc!("CreateKeyPair", true, false);
const SIGN: Rpc = rpc!("Sign", false, false);
const VERIFY: Rpc = rpc!("Verify", false, false);
const MAC: Rpc = rpc!("Mac", false, false);
const VERIFY_MAC: Rpc = rpc!("VerifyMac", false, false);
const ENCAPSULATE: Rpc = rpc!("Encapsulate", true, false);
const DECAPSULATE: Rpc = rpc!("Decapsulate", true, false);
const WRAP_KEY: Rpc = rpc!("WrapKey", false, true);
const UNWRAP_KEY: Rpc = rpc!("UnwrapKey", true, false);
const DERIVE_KEY: Rpc = rpc!("DeriveKey", true, false);
const JOIN_KEY: Rpc = rpc!("JoinKey", true, false);
const RANDOM: Rpc = rpc!("Random", false, true);
const LIST_KEYS: Rpc = rpc!("ListKeys", false, false);
const FIND_KEY: Rpc = rpc!("FindKey", false, false);
const REFRESH_REF: Rpc = rpc!("RefreshRef", false, false);

pub(crate) struct Remote {
    end: End,
    /// The name the plugin gave when it was found.
    name: String,
    config: Config,
    /// What the backend said when it was first opened, cut to the limits of
    /// the server, and must say again.
    capabilities: Capabilities,
    link: Mutex<Link>,
}

enum Link {
    Up(Up),
    Down(Down),
}

struct Up {
    connection: Arc<Connection>,
    since: Instant,
    /// How long to wait for another if this one is lost soon: a plugin that
    /// opens and falls at once is not opened without end either.
    wait: Duration,
}

struct Down {
    why: String,
    /// Whether `health` has said so: until it has, the gate may be open.
    said: bool,
    /// The connection that was lost, while a call is on it.
    old: Weak<Connection>,
    /// The number of the next connection.
    number: u64,
    /// When to try again, and how long to wait after that. `None`: never.
    again: Option<(Instant, Duration)>,
    /// An opening the plugin has not answered yet. Nothing else is tried
    /// before it does: it may be about to refuse a PIN.
    opening: Option<Receiver<Opened>>,
}

/// A new connection with the backend open at the other end, and what it can
/// do.
type Opened = Result<(Connection, Capabilities), BackendError>;

impl Remote {
    pub(crate) fn open(end: End, name: String, config: Config) -> Result<Remote, BackendError> {
        let deadline = Instant::now() + end.timeout;
        let (connection, capabilities) = connect(&end, 1, &name, &config, deadline, deadline)?;
        let up = Up {
            connection: Arc::new(connection),
            since: Instant::now(),
            wait: Duration::ZERO,
        };
        Ok(Remote {
            end,
            name,
            config,
            capabilities,
            link: Mutex::new(Link::Up(up)),
        })
    }

    fn link(&self) -> MutexGuard<'_, Link> {
        self.link.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The connection, if there is one.
    fn connection(&self) -> Result<Arc<Connection>, BackendError> {
        match &*self.link() {
            Link::Up(up) => Ok(Arc::clone(&up.connection)),
            Link::Down(down) => Err(unavailable(format!(
                "there is no connection with the plugin: {}",
                down.why
            ))),
        }
    }

    /// Sends nothing more on a connection. `said`: whether the caller is
    /// `health`, which says so.
    fn lose(&self, connection: &Arc<Connection>, why: &str, said: bool) {
        let mut link = self.link();
        let up = match &*link {
            Link::Up(up) if Arc::ptr_eq(&up.connection, connection) => up,
            // Another call found out first.
            _ => return,
        };
        log::error!("the connection with the plugin is lost: {why}");
        let wait = match up.since.elapsed() > LONGEST_WAIT {
            true => Duration::ZERO,
            false => up.wait,
        };
        *link = Link::Down(Down {
            why: why.to_owned(),
            said,
            old: Arc::downgrade(connection),
            number: connection.number + 1,
            again: Some((Instant::now() + shorter(wait), longer(wait))),
            opening: None,
        });
    }

    /// The connection `health` asks on: the one there is, or a new one if
    /// it is time. Or why the backend is down.
    fn connection_or_new(&self, deadline: Instant) -> Result<Arc<Connection>, String> {
        let (opening, number, wait) = match &mut *self.link() {
            Link::Up(up) => return Ok(Arc::clone(&up.connection)),
            Link::Down(down) => {
                let Some((at, wait)) = down.again.filter(|_| down.said) else {
                    down.said = true;
                    return Err(down.why.clone());
                };
                let opening = match down.opening.take() {
                    // One look: the time of this call is not for it.
                    Some(opening) => (opening, Duration::ZERO),
                    // A call on the old connection may still do its work: what
                    // the journal finds before it ends is not the last word.
                    None if Instant::now() < at || down.old.strong_count() > 0 => {
                        return Err(down.why.clone());
                    }
                    None => {
                        let left = deadline.saturating_duration_since(Instant::now());
                        (self.begin(down.number, deadline), left)
                    }
                };
                // Nobody else tries meanwhile.
                down.again = Some((deadline + wait.max(FIRST_WAIT), wait));
                (opening, down.number, wait)
            }
        };
        let made = match opening.0.recv_timeout(opening.1) {
            Ok(made) => made,
            Err(RecvTimeoutError::Timeout) => {
                let why = "the plugin has not opened its backend yet".to_owned();
                if let Link::Down(down) = &mut *self.link() {
                    down.why.clone_from(&why);
                    down.opening = Some(opening.0);
                }
                return Err(why);
            }
            Err(RecvTimeoutError::Disconnected) => Err(unavailable("there was no thread for it")),
        };
        let made = made.and_then(|(connection, capabilities)| {
            match same(&self.capabilities, &capabilities) {
                true => Ok(connection),
                false => Err(unavailable(
                    "the plugin came back with other capabilities, which the server reads when it \
                     starts: start it again",
                )),
            }
        });
        let mut link = self.link();
        match made {
            Ok(connection) => {
                let connection = Arc::new(connection);
                *link = Link::Up(Up {
                    connection: Arc::clone(&connection),
                    since: Instant::now(),
                    wait,
                });
                Ok(connection)
            }
            Err(error) => {
                let mut why = error.detail;
                let mut again = Some((Instant::now() + shorter(wait), longer(wait)));
                if error.kind == ErrorKind::BadSettings {
                    // A PIN that is wrong and is tried again locks a token
                    // (the contract, `ErrorKind::BadSettings`).
                    why = format!(
                        "the plugin refuses its settings, and is not asked again until the server \
                         starts again: {why}"
                    );
                    again = None;
                }
                *link = Link::Down(Down {
                    why: why.clone(),
                    said: true,
                    old: Weak::new(),
                    number: number + 1,
                    again,
                    opening: None,
                });
                Err(why)
            }
        }
    }

    /// Connects and opens the backend, on a thread that waits for the answer
    /// after nobody else does.
    fn begin(&self, number: u64, deadline: Instant) -> Receiver<Opened> {
        let (tell, opening) = channel();
        let (end, name, config) = (self.end.clone(), self.name.clone(), self.config.clone());
        let open = move || {
            let until = Instant::now() + OPENING;
            // With nobody to tell, the connection is closed.
            tell.send(connect(&end, number, &name, &config, deadline, until))
                .ok();
        };
        if let Err(error) = std::thread::Builder::new()
            .name("plugin open".into())
            .spawn(open)
        {
            log::error!("no thread to open the plugin: {error}");
        }
        opening
    }

    /// A call of the contract: its answer, or what its absence means.
    fn ask<Q, R, T>(
        &self,
        rpc: &Rpc,
        deadline: Instant,
        request: Result<Q, WireError>,
        read: impl FnOnce(R) -> Result<Result<T, BackendError>, String>,
    ) -> Result<T, BackendError>
    where
        Q: Message + 'static,
        R: Reply + 'static,
    {
        self.ask_on(&self.connection()?, rpc, deadline, request, read)
    }

    fn ask_on<Q, R, T>(
        &self,
        connection: &Arc<Connection>,
        rpc: &Rpc,
        deadline: Instant,
        request: Result<Q, WireError>,
        read: impl FnOnce(R) -> Result<Result<T, BackendError>, String>,
    ) -> Result<T, BackendError>
    where
        Q: Message + 'static,
        R: Reply + 'static,
    {
        let most = self.capabilities.max_message_bytes;
        let answered = call(&self.end, connection, rpc, most, deadline, request, read)?;
        let why = match answered {
            Ok(answer) => return answer.map_err(printable),
            Err(Failed::NotSent(why)) => {
                if connection.is_closed() {
                    self.lose(connection, &why, false);
                }
                return Err(unavailable(why));
            }
            Err(Failed::NoAnswer(why)) => why,
        };
        if rpc.changes || connection.is_closed() {
            self.lose(connection, &format!("{}: {why}", rpc.path), false);
        }
        Err(match rpc.changes {
            true => BackendError::new(ErrorKind::OutcomeUnknown, why),
            false => unavailable(why),
        })
    }
}

/// Makes a connection by `deadline`, and opens the backend by `until`.
fn connect(
    end: &End,
    number: u64,
    name: &str,
    config: &Config,
    deadline: Instant,
    until: Instant,
) -> Opened {
    let (connection, info, contract) = end.greet(number, deadline)?;
    if info.name != name {
        let why = format!("the plugin that is there now is {:?}", info.name);
        return Err(unavailable(why));
    }
    // One that did not fall has it open, for a connection that is no more.
    let request = Ok(proto::CloseRequest {});
    whole(call(
        end,
        &connection,
        &CLOSE,
        0,
        deadline,
        request,
        |_: proto::CloseReply| Ok(Ok(())),
    ))?;
    let mut config = config.clone();
    config.core = contract;
    let request = proto::OpenRequest::new(&config);
    whole(call(
        end,
        &connection,
        &OPEN,
        0,
        until,
        request,
        |reply: proto::OpenReply| text(reply.read()),
    ))?;
    let deadline = until.min(Instant::now() + end.timeout);
    let request = Ok(proto::CapabilitiesRequest {});
    let mut capabilities = whole(call(
        end,
        &connection,
        &CAPABILITIES,
        0,
        deadline,
        request,
        |reply: proto::CapabilitiesReply| text(reply.read()).map(Ok),
    ))?;
    log::info!(
        "connected to the plugin {} {} of {}, which speaks contract {contract} and runs as the \
         user {}",
        info.name,
        info.version,
        info.vendor,
        end.socket.user()
    );
    if let Err(refused) = end.limits.approve(&capabilities.loaded) {
        // It is open, and a token may have taken its PIN.
        close(end, &connection);
        return Err(refused);
    }
    end.limits.cut(&mut capabilities);
    Ok((connection, capabilities))
}

/// Closes the backend, on a connection that is not used any more.
fn close(end: &End, connection: &Connection) {
    let deadline = Instant::now() + CLOSING.min(end.timeout);
    let request = Ok(proto::CloseRequest {});
    let closed = whole(call(
        end,
        connection,
        &CLOSE,
        0,
        deadline,
        request,
        |_: proto::CloseReply| Ok(Ok(())),
    ));
    if let Err(error) = closed {
        log::warn!("the plugin did not say that its backend is closed: {error}");
    }
}

/// What a call was answered, or why not. The first error is that of a
/// request that is not sent whatever the connection.
type Answered<T> = Result<Result<Result<T, BackendError>, Failed>, BackendError>;

/// One call, with its sizes. `most` is the `max_message_bytes` of the
/// backend, and 0 until it is known.
fn call<Q, R, T>(
    end: &End,
    connection: &Connection,
    rpc: &Rpc,
    most: u32,
    deadline: Instant,
    request: Result<Q, WireError>,
    read: impl FnOnce(R) -> Result<Result<T, BackendError>, String>,
) -> Answered<T>
where
    Q: Message + 'static,
    R: Reply + 'static,
{
    let request = request.map_err(|error| {
        let why = format!("the request cannot be written: {error}");
        BackendError::new(ErrorKind::Internal, why)
    })?;
    let (bytes, largest) = (request.encoded_len(), largest_message(most));
    if bytes > largest as usize {
        let why = format!("the request has {bytes} bytes; the plugin takes {largest}");
        return Err(BackendError::new(ErrorKind::NoSpace, why));
    }
    let largest = largest_message(if rpc.data { most } else { 0 });
    let start = Instant::now();
    let answer = connection.call::<Q, R>(rpc.path, request, largest, deadline);
    let answer = end.runtime.block_on(answer);
    // Sizes and times: never what is in a message.
    log::debug!(
        "{}: {bytes} bytes sent, {} in {} ms",
        rpc.path,
        match &answer {
            Ok(answer) => format!("{} received", answer.encoded_len()),
            Err(_) => "no answer".to_owned(),
        },
        start.elapsed().as_millis()
    );
    Ok(answer.and_then(|answer| {
        read(answer).map_err(|why| Failed::NoAnswer(format!("its answer is not one: {why}")))
    }))
}

/// The answer of a call that opens the backend: with no answer, it is not
/// open.
fn whole<T>(answered: Answered<T>) -> Result<T, BackendError> {
    match answered? {
        Ok(answer) => answer.map_err(printable),
        Err(Failed::NotSent(why) | Failed::NoAnswer(why)) => {
            Err(unavailable(format!("it does not open its backend: {why}")))
        }
    }
}

fn text<T>(read: Result<T, WireError>) -> Result<T, String> {
    read.map_err(|error| error.to_string())
}

fn printable(error: BackendError) -> BackendError {
    BackendError::new(error.kind, line(&error.detail))
}

/// Whether a backend that was opened again can do what it could, as far as
/// the server goes. The libraries it has loaded may be newer: whether they
/// are approved, `connect` has looked.
fn same(before: &Capabilities, now: &Capabilities) -> bool {
    let mut now = now.clone();
    now.loaded.clone_from(&before.loaded);
    now == *before
}

/// From half of a wait to the whole of it, by chance: the seeds the
/// standard library gives its tables are enough for that.
fn shorter(wait: Duration) -> Duration {
    let chance = RandomState::new().build_hasher().finish() % 1000;
    wait / 2 + wait / 2 * chance as u32 / 1000
}

fn longer(wait: Duration) -> Duration {
    (wait * 2).clamp(FIRST_WAIT, LONGEST_WAIT)
}

/// The number of the connection long data began on, before the reference of
/// the plugin. A plugin that starts again may give a reference it gave
/// before: without the number, one client would go on with the data of
/// another.
fn mark(connection: &Connection, stream: &StreamRef) -> StreamRef {
    StreamRef([&connection.number.to_be_bytes(), stream.0.as_slice()].concat())
}

fn is_too_long(stream: &StreamRef) -> bool {
    stream.0.len() > StreamRef::MAX_BYTES
}

fn unmark(connection: &Connection, stream: &StreamRef) -> Result<StreamRef, BackendError> {
    let own = stream.0.strip_prefix(&connection.number.to_be_bytes());
    own.map(|own| StreamRef(own.to_vec())).ok_or_else(|| {
        let why = "the data began before the plugin was lost, and went with it";
        BackendError::new(ErrorKind::BadParameters, why)
    })
}

/// The step of a request, with the reference as the plugin gave it.
fn unmark_step(connection: &Connection, step: &Step) -> Result<Step, BackendError> {
    Ok(match step {
        Step::Continue(stream) => Step::Continue(unmark(connection, stream)?),
        Step::Finish(stream) => Step::Finish(unmark(connection, stream)?),
        step => step.clone(),
    })
}

/// A call whose request may be a piece of long data. The connection is one:
/// that of the reference it comes with, and of the one it gives.
macro_rules! ask_piece {
    ($self:ident.$rpc:ident($ctx:ident $(, $arg:ident)*; $req:ident) $request:ident $reply:ident) => {{
        let connection = $self.connection()?;
        let mut piece = $req.clone();
        piece.step = unmark_step(&connection, &$req.step)?;
        let mut answer = $self.ask_on(
            &connection,
            &$rpc,
            $ctx.deadline,
            proto::$request::new($ctx $(, $arg)*, &piece),
            // The core keeps the reference for as long as the data waits.
            |reply: proto::$reply| match text(reply.read())? {
                Ok(answer) if answer.stream.as_ref().is_some_and(is_too_long) => {
                    Err("a reference of long data that is too long".to_owned())
                }
                answer => Ok(answer),
            },
        )?;
        answer.stream = answer.stream.map(|stream| mark(&connection, &stream));
        Ok(answer)
    }};
}

/// A call whose request and answer say it all.
macro_rules! ask {
    ($self:ident.$rpc:ident($ctx:ident $(, $arg:ident)*) $request:ident $reply:ident) => {
        $self.ask(
            &$rpc,
            $ctx.deadline,
            proto::$request::new($ctx $(, $arg)*),
            |reply: proto::$reply| text(reply.read()),
        )
    };
}

impl Backend for Remote {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn health(&self, deadline: Instant) -> Health {
        let connection = match self.connection_or_new(deadline) {
            Ok(connection) => connection,
            Err(why) => return Health::Down(why),
        };
        let request = Ok(proto::HealthRequest::new(deadline));
        let answered = call(
            &self.end,
            &connection,
            &HEALTH,
            0,
            deadline,
            request,
            |reply: proto::HealthReply| text(reply.read()).map(Ok),
        );
        match answered {
            Ok(Ok(Ok(health))) => match health {
                Health::Degraded(why) => Health::Degraded(line(&why)),
                Health::Down(why) => Health::Down(line(&why)),
                health => health,
            },
            // Nobody asked the plugin: it says nothing of it.
            Ok(Err(Failed::NotSent(why))) if !connection.is_closed() => Health::Degraded(why),
            Ok(Err(Failed::NotSent(why) | Failed::NoAnswer(why))) => {
                self.lose(&connection, &why, true);
                Health::Down(why)
            }
            Ok(Ok(Err(error))) | Err(error) => Health::Down(error.detail),
        }
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        ask!(self.DESCRIBE_KEY(ctx, id, key) DescribeKeyRequest DescribeKeyReply)
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        ask!(self.DESTROY_KEY(ctx, id, key) DestroyKeyRequest DestroyKeyReply)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        ask!(self.CREATE_KEY(ctx, req) CreateKeyRequest CreateKeyReply)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        ask!(self.IMPORT_KEY(ctx, req) ImportKeyRequest ImportKeyReply)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        ask!(self.EXPORT_KEY(ctx, id, key) ExportKeyRequest ExportKeyReply)
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        ask!(self.SET_STATE(ctx, id, key, change) SetStateRequest SetStateReply)
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        ask!(self.SET_ATTRIBUTES(ctx, id, key, change) SetAttributesRequest SetAttributesReply)
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        ask_piece!(self.CRYPT(ctx, id, key; req) CryptRequest CryptReply)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        ask!(self.CREATE_KEY_PAIR(ctx, req) CreateKeyPairRequest CreateKeyPairReply)
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        ask_piece!(self.SIGN(ctx, id, key; req) SignRequest SignReply)
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        ask_piece!(self.VERIFY(ctx; req) VerifyRequest VerifyReply)
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        ask_piece!(self.MAC(ctx, id, key; req) MacRequest MacReply)
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        ask_piece!(self.VERIFY_MAC(ctx, id, key; req) VerifyMacRequest VerifyMacReply)
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        ask!(self.ENCAPSULATE(ctx, req) EncapsulateRequest EncapsulateReply)
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        ask!(self.DECAPSULATE(ctx, id, key, req) DecapsulateRequest DecapsulateReply)
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        ask!(self.DERIVE_KEY(ctx, id, key, req) DeriveKeyRequest DeriveKeyReply)
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        ask!(self.JOIN_KEY(ctx, req) JoinKeyRequest JoinKeyReply)
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        ask!(self.WRAP_KEY(ctx, id, key, req) WrapKeyRequest WrapKeyReply)
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        ask!(self.UNWRAP_KEY(ctx, req) UnwrapKeyRequest UnwrapKeyReply)
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        let request = proto::RandomRequest::new(ctx, bytes);
        self.ask(
            &RANDOM,
            ctx.deadline,
            request,
            |reply: proto::RandomReply| match text(reply.read())? {
                Ok(random) if random.len() != bytes as usize => {
                    Err(format!("{} bytes and not {bytes}", random.len()))
                }
                answer => Ok(answer),
            },
        )
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        ask!(self.LIST_KEYS(ctx, after, limit) ListKeysRequest ListKeysReply)
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        ask!(self.FIND_KEY(ctx, id) FindKeyRequest FindKeyReply)
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        ask!(self.REFRESH_REF(ctx, id, key) RefreshRefRequest RefreshRefReply)
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        if let Ok(connection) = self.connection() {
            close(&self.end, &connection);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_wait_is_longer_than_the_one_before_up_to_the_longest() {
        let mut wait = FIRST_WAIT;
        let mut waits = Vec::new();
        for _ in 0..8 {
            let real = shorter(wait);
            assert!(real >= wait / 2 && real <= wait, "{real:?} of {wait:?}");
            waits.push(wait.as_secs());
            wait = longer(wait);
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
        // By chance: not all the same.
        let some: Vec<Duration> = (0..16).map(|_| shorter(LONGEST_WAIT)).collect();
        assert!(some.iter().any(|one| *one != some[0]));
    }
}
