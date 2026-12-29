//! One request message: what it is answered.
//!
//! The rules are those of the *Messages* chapter of KMIP 2.0, 2.1 and 3.0,
//! and where they say nothing,
//! `docs/decisions/0013-what-the-door-answers-when-it-cannot-do-what-it-is-asked.md`.

use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use kmipkit::Secret;
use kmipkit::Version;
use kmipkit::codec;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::operations::{
    CapabilityInformation, CredentialInformation, DefaultsInformation, DiscoverVersionsRequest,
    DiscoverVersionsResponse, GetConstraintsRequest, GetConstraintsResponse, InteropRequest,
    InteropResponse, LogRequest, LogResponse, LoginRequest, LoginResponse, LogoutRequest,
    LogoutResponse, Payload, PingRequest, PingResponse, ProfileInformation, ProfileVersion,
    ProtocolVersion, QueryRequest, QueryResponse, Raw, ServerInformation, SetDefaultsRequest,
    SetEndpointRoleRequest,
};
use kmipkit::protocol::{Enumerated, Error as Unreadable};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    AsynchronousIndicator, BatchErrorContinuationOption, CredentialType, Enumeration, ObjectType,
    Operation, ProfileName, QueryFunction, ResultReason, ResultStatus, Tag,
};
use kmipkit::ttlv::{self, DecodeError, DecodeErrorKind, Limits, Ttlv, Value};

use kmipkit_plugin::{Client, RequestId};

use super::Known;
use super::clients::{Permissions, UNKNOWN_USER};
use super::console::Line;
use super::passwords::{Guard, Proven, User};
use super::tickets::{Holder, Not, TicketKeeper, Tickets, verifier};
use super::turned::{Of, Turned};
use super::users::{MAKE_USERS, MadeUser, Manager, OfGroups, Who};
use crate::core::attributes::{unknown_generator, without_secrets};
use crate::core::of_tenant;
use crate::counts::{Done, SUCCESS};
use crate::store::{Changes, Object, Told};

/// The operations the door answers itself.
pub const OPERATIONS: [Operation; 9] = [
    Operation::DiscoverVersions,
    Operation::Query,
    Operation::Interop,
    Operation::Log,
    Operation::SetEndpointRole,
    Operation::Ping,
    Operation::Login,
    Operation::Logout,
    Operation::GetConstraints,
];

/// The operations beyond those of the door: the rest of the core. *Query*
/// tells a client the [`OPERATIONS`] of the door and [`list`](Operations::list), and nothing
/// else; any other operation is answered *Operation Not Supported*.
pub trait Operations: Send + Sync {
    /// The operations [`perform`](Operations::perform) performs.
    fn list(&self) -> &[Operation];

    /// The types of object a client may have here: what *Query Objects*
    /// answers.
    fn object_types(&self) -> &[ObjectType] {
        &[]
    }

    /// Performs one item of a batch, which the client may ask for: the
    /// fields of its response payload, or why not. It writes its own lines
    /// of the audit trail, together with what it changes.
    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal>;

    /// Writes the line of the audit trail of an item the door answered
    /// itself: one of its own operations, or a refusal, with why. An
    /// error is the answer of the item instead: what cannot be audited is
    /// refused. Nothing is written until there is a catalogue.
    fn audit(&self, call: &Call<'_>, refused: Option<&Refusal>) -> Result<(), Refusal> {
        let _ = (call, refused);
        Ok(())
    }

    /// The profiles these operations fulfil, in KMIP 2.0 and in 2.1, over
    /// the TLS that every one asks for.
    fn profiles(&self) -> &[ProfileName] {
        &[]
    }

    /// What changes in the catalogue from now on, in any node, for a client
    /// of this tenant that listens (decisions 0069 and 0084). It ends if the
    /// client may have missed something.
    fn listen(&self, tenant: &str) -> Receiver<Changes> {
        let _ = tenant;
        channel().1
    }

    /// Looks for what changed. Whoever listens calls it each second, and when
    /// it is sent nothing: what there is comes by what
    /// [`listen`](Operations::listen) gave.
    fn hear(&self) {}

    /// The payload of the request the server sends a client that listens
    /// about what changed, with its line of the audit trail; `None` if there is nothing to tell it. The item
    /// of `call` is that request, *Notify* or *Put*, with the payload of a
    /// *Get* of the object.
    fn tell(&self, call: &mut Call<'_>, told: &Told) -> Result<Option<Vec<Ttlv>>, Refusal> {
        let _ = (call, told);
        Ok(None)
    }

    /// Writes these lines of the audit trail, of the console: all or none. An
    /// error is that they are not written. With no line, it says whether one
    /// could be.
    fn audit_console(&self, lines: &[Line<'_>]) -> Result<(), String> {
        let _ = lines;
        Ok(())
    }

    /// The user made by KMIP that is this one, among those of `clients`, each
    /// after its tenant. An error is that the catalogue could not be asked: then
    /// it is nobody.
    fn made_user(
        &self,
        clients: &[(&str, &str)],
        who: &Who<'_>,
    ) -> Result<Option<MadeUser>, Refusal> {
        let _ = (clients, who);
        Ok(None)
    }

    /// Where the tickets of *Login* of the clients of a tenant are kept. `None`
    /// if there is nowhere: then nobody logs in.
    fn tickets<'a>(&'a self, tenant: &'a str) -> Option<Box<dyn TicketKeeper + 'a>> {
        let _ = tenant;
        None
    }

    /// The defaults of the server for the clients of a tenant, which *Query*
    /// says: those a *Set Defaults* of one of them left.
    fn defaults(&self, tenant: &str) -> Result<Option<DefaultsInformation>, Refusal> {
        let _ = tenant;
        Ok(None)
    }

    /// Whether what `operation` does can be undone afterwards, whatever
    /// it is asked: for a batch whose *Batch Error Continuation Option*
    /// is *Undo* (decision 0024). An operation that changes nothing can.
    fn undoes(&self, operation: Operation) -> bool {
        let _ = operation;
        false
    }

    /// Undoes what the items of a request of a client changed, which
    /// they wrote in [`Call::undo`]: all of it or nothing. `client` is its tenant
    /// and its name, and `user` and `door` those of [`Call`].
    fn undo(
        &self,
        client: (&str, &str),
        user: Option<&str>,
        door: Way,
        request: RequestId,
        steps: &[Step],
    ) -> Result<(), Refusal> {
        let _ = (client, user, door, request);
        match steps {
            [] => Ok(()),
            _ => Err(Refusal::new(
                ResultReason::FeatureNotSupported,
                "nothing here undoes a change",
            )),
        }
    }
}

/// What an item of a batch changed in the catalogue, kept while the
/// batch lasts in case it is undone.
pub struct Step {
    /// The operation that changed it, as the audit trail names it.
    pub operation: String,
    /// The object as it was.
    pub before: Object,
    /// The object as the item left it.
    pub after: Object,
}

/// The door a request came by, and the encoding of its messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Way {
    /// TTLV, straight over TLS.
    #[default]
    TlsTtlv,
    /// TTLV, over HTTPS.
    HttpsTtlv,
    /// JSON, over HTTPS.
    HttpsJson,
    /// XML, over HTTPS.
    HttpsXml,
    /// The console, whose messages are JSON and not of KMIP.
    Console,
}

impl Way {
    /// As the audit trail has it.
    pub fn text(self) -> &'static str {
        match self {
            Way::TlsTtlv => "tls ttlv",
            Way::HttpsTtlv => "https ttlv",
            Way::HttpsJson => "https json",
            Way::HttpsXml => "https xml",
            Way::Console => "console json",
        }
    }
}

/// The rest of the core is shared with its own task.
impl<T: Operations + ?Sized> Operations for std::sync::Arc<T> {
    fn list(&self) -> &[Operation] {
        (**self).list()
    }

    fn object_types(&self) -> &[ObjectType] {
        (**self).object_types()
    }

    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        (**self).perform(call)
    }

    fn audit(&self, call: &Call<'_>, refused: Option<&Refusal>) -> Result<(), Refusal> {
        (**self).audit(call, refused)
    }

    fn profiles(&self) -> &[ProfileName] {
        (**self).profiles()
    }

    fn listen(&self, tenant: &str) -> Receiver<Changes> {
        (**self).listen(tenant)
    }

    fn hear(&self) {
        (**self).hear();
    }

    fn tell(&self, call: &mut Call<'_>, told: &Told) -> Result<Option<Vec<Ttlv>>, Refusal> {
        (**self).tell(call, told)
    }

    fn audit_console(&self, lines: &[Line<'_>]) -> Result<(), String> {
        (**self).audit_console(lines)
    }

    fn made_user(
        &self,
        clients: &[(&str, &str)],
        who: &Who<'_>,
    ) -> Result<Option<MadeUser>, Refusal> {
        (**self).made_user(clients, who)
    }

    fn tickets<'a>(&'a self, tenant: &'a str) -> Option<Box<dyn TicketKeeper + 'a>> {
        (**self).tickets(tenant)
    }

    fn defaults(&self, tenant: &str) -> Result<Option<DefaultsInformation>, Refusal> {
        (**self).defaults(tenant)
    }

    fn undoes(&self, operation: Operation) -> bool {
        (**self).undoes(operation)
    }

    fn undo(
        &self,
        client: (&str, &str),
        user: Option<&str>,
        door: Way,
        request: RequestId,
        steps: &[Step],
    ) -> Result<(), Refusal> {
        (**self).undo(client, user, door, request, steps)
    }
}

/// No operation beyond those of the door.
pub struct NoOperations;

impl Operations for NoOperations {
    fn list(&self) -> &[Operation] {
        &[]
    }

    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        Err(not_supported(call.item.operation))
    }
}

/// One item of a batch, for whatever performs it.
pub struct Call<'a> {
    /// The tenant of the client that asks. Everything the operation reads and
    /// writes is of it, and nothing of another is ever said: what another has is
    /// as what does not exist (decision 0089).
    pub tenant: &'a str,
    /// The name of the client that asks.
    pub client: &'a str,
    /// The user of KMIP the request is of, for the audit trail alone: what
    /// it may do is in `permissions`.
    pub user: Option<&'a str>,
    /// The door it came by: for the audit trail, and for *Set Endpoint Role*,
    /// the one operation that only the first door has.
    pub door: Way,
    /// Whether the request may make users, see them and destroy them.
    pub manager: Option<Manager<'a>>,
    /// The client as a plugin is told of it: its name and its certificate.
    pub identity: &'a Client,
    /// What each client may do and see ([`seen`](super::seen)); of a user
    /// made by KMIP, what its groups may.
    pub permissions: &'a dyn Permissions,
    /// The KMIP version of the request, and of its response.
    pub version: Version,
    /// The *Server Correlation Value* of the response: the number of the
    /// request, the same for every item of its batch.
    pub correlation: &'a str,
    /// The same number, as the audit trail and the plugin have it: the
    /// sixteen bytes the *Server Correlation Value* writes as text.
    pub request: RequestId,
    /// The item: its operation and its payload.
    pub item: &'a RequestBatchItem,
    /// The *ID Placeholder* of the batch (KMIP 2.1, section 6.1): the
    /// Unique Identifier an earlier item left for the items that give none.
    /// An operation that makes or finds an object writes it here; one that
    /// answers the identifier it was given says so with
    /// [`answered`](Call::answered). It starts empty in each request and
    /// is gone at its end.
    pub placeholder: &'a mut Option<String>,
    /// Where an operation writes what it changed in the catalogue, when
    /// the batch is to be undone if an item fails.
    pub undo: Option<&'a RefCell<Vec<Step>>>,
    /// Whether the material of an object that is secret may be in the answer, not
    /// wrapped. It may at every door but that of the console, where the
    /// configuration says it (decision 0103, point 8).
    pub(crate) gives_secrets: bool,
    /// Whether the client is asked for a user and its password.
    pub(super) has_users: bool,
    /// Who a *Login* of this request gives a ticket to.
    pub(super) login: Option<&'a Holder>,
    /// The [machine](super::machine) at the other end.
    pub(super) from: Option<IpAddr>,
    /// Whether the client may have users made by KMIP.
    pub(super) makes_users: bool,
    /// The header of the response, and the bytes the response may still
    /// have, the header and this item among them.
    pub(super) header: &'a ResponseHeader,
    pub(super) left: usize,
}

impl Call<'_> {
    /// An operation on an object that was there answered its *Unique
    /// Identifier*. In KMIP 3.0 that is the *ID Placeholder* from then on
    /// (section 6.1: it "is obtained from the Unique Identifier returned
    /// in response to any operations that successfully completes and
    /// returns a Unique Identifier"). KMIP 2.0 and 2.1 name the operations
    /// it is obtained from, those that make or find an object, and it is
    /// "held ... until a subsequent operation in the batch causes the ID
    /// Placeholder to be replaced" (section 6.1): this one does not.
    pub fn answered(&mut self, id: String) {
        if self.version >= Version::V3_0 {
            *self.placeholder = Some(id);
        }
    }

    /// Whether the response is still within the *Maximum Response Size* of
    /// the request, and within what this server answers at most
    /// ([`Limits::max_response_bytes`](super::Limits::max_response_bytes)),
    /// with `payload` as the answer of this item. An operation
    /// that changes something asks **before** it changes it, and refuses
    /// with *Response Too Large* (decision 0013, point 8): afterwards it
    /// would be a change the client is told failed.
    pub fn fits(&self, payload: &[Ttlv]) -> bool {
        let item = ResponseBatchItem {
            unique_batch_item_id: self.item.unique_batch_item_id.clone(),
            ..ResponseBatchItem::success(self.item.operation, payload.to_vec())
        };
        length(self.header, item).is_ok_and(|length| length <= self.left)
    }
}

/// What reads requests and answers them.
pub(crate) struct Responder {
    /// The largest request, and its deepest nesting.
    pub limits: Limits,
    /// The most items in a batch.
    pub max_batch_items: usize,
    /// The largest response, in bytes.
    pub max_response_bytes: usize,
    /// What checks the passwords.
    pub guard: Guard,
    /// Those a *Login* gave.
    pub tickets: Tickets,
    /// Whether the door is the one the profiles ask for
    /// ([`Settings::basic_suite`](super::Settings::basic_suite)).
    pub basic_suite: bool,
    /// Whether there is a door over HTTPS, where JSON and XML are.
    pub https: bool,
    /// The *Vendor Identification*.
    pub vendor: String,
    /// What the server says of itself.
    pub information: ServerInformation,
    pub operations: Box<dyn Operations>,
    /// What tells the requests of this run of the server from those of
    /// another: the first half of each *Server Correlation Value*.
    pub run: u64,
    /// How many requests were answered: the second half.
    pub answered: AtomicU64,
    /// The items that were answered, for the metrics: [`items`].
    pub items: Done,
}

/// The count of the items of the requests: the operations and the reasons
/// that KMIP has, and nothing a client writes.
pub(crate) fn items() -> Done {
    let operations = Operation::ENTRIES.iter().map(|entry| entry.wire_name);
    Done::new(
        operations,
        ResultReason::ENTRIES.iter().map(|entry| entry.wire_name),
    )
}

/// What a connection remembers from one request to the next.
#[derive(Default)]
pub(crate) struct Session {
    /// The [machine](super::machine) at the other end.
    from: Option<IpAddr>,
    /// The SHA-256 of its certificate, when it is a credential of a user
    /// made by KMIP: every request is of that user.
    certificate: Option<[u8; 32]>,
    proven: Proven,
    /// The door of the request that is answered now.
    pub(crate) door: Way,
    /// Set when the last response exchanged the roles.
    pub(super) turned: Option<Turned>,
}

/// Who a request is of.
#[derive(Default)]
struct Asker {
    /// The user it is of, or was refused as.
    user: Option<String>,
    /// Of a user made by KMIP, what its groups may.
    may: Option<Vec<Operation>>,
    /// Who a ticket would stand for. `None` if the request came with one: a
    /// ticket gives no other, or whoever has it would have it for ever.
    login: Option<Holder>,
    /// That user.
    made: Option<MadeUser>,
    /// Why it is refused.
    refused: Option<Refusal>,
    /// The door it came by.
    door: Way,
}

impl Asker {
    fn refused(user: Option<String>, why: &str) -> Asker {
        let refusal = Refusal::new(ResultReason::AuthenticationNotSuccessful, why);
        Asker {
            user,
            refused: Some(refusal),
            ..Asker::default()
        }
    }
}

impl Session {
    pub(crate) fn new(from: Option<IpAddr>, certificate: Option<[u8; 32]>) -> Session {
        Session {
            from,
            certificate,
            ..Session::default()
        }
    }
}

impl Responder {
    /// The response to `request`, a message in TTLV, from `client`, one of
    /// `known`. There is always one, whatever the bytes are.
    pub(crate) fn respond(
        &self,
        known: &Known,
        identity: &Client,
        session: &mut Session,
        request: &[u8],
    ) -> Secret<Vec<u8>> {
        let client = identity.name.as_str();
        let (response, _) = self.responded(known, client, request, |request, number| {
            let mut asked = Asker {
                door: session.door,
                ..self.authenticate(known, identity, session, request)
            };
            let mut users = known.clients.users_of(client).iter();
            let of = match (asked.made.take(), &asked.user) {
                (Some(user), _) => Of::Made(user, session.certificate),
                (None, Some(name)) => {
                    let user = users.find(|user| user.name == *name).cloned();
                    user.map_or(Of::Client, Of::User)
                }
                (None, None) => Of::Client,
            };
            let response = self.answer(known, identity, session.from, asked, request, number);
            let turns = |item: &ResponseBatchItem| {
                item.is_success() && item.operation == Some(Operation::SetEndpointRole.into())
            };
            // Before the client hears of it: from then on it misses
            // nothing.
            session.turned = response.batch_items.iter().any(turns).then(|| Turned {
                version: response.header.version,
                of,
                changes: self.operations.listen(known.clients.tenant_of(client)),
            });
            response
        });
        response
    }

    /// The response to a message that came by the console, of a user of `identity`
    /// that signed in there: the session says who asks, and the message does not
    /// (decision 0103, point 3). With the reason, if no item of it was looked at: then
    /// it has no line in the audit trail.
    pub(super) fn respond_in_the_console(
        &self,
        known: &Known,
        identity: &Client,
        (user, from): (&str, Option<IpAddr>),
        request: &[u8],
    ) -> (Secret<Vec<u8>>, Option<ResultReason>) {
        self.responded(known, &identity.name, request, |request, number| {
            let user = Some(user.to_owned());
            let asked = match request.header.credentials.is_empty() {
                true => Asker {
                    user,
                    ..Asker::default()
                },
                // To pass over it would answer as one user what was asked as
                // another.
                false => Asker::refused(
                    user,
                    "a message in the console has no credential: it is of who signed in",
                ),
            };
            // It is given no ticket, as whoever comes with one is not.
            let asked = Asker {
                door: Way::Console,
                ..asked
            };
            self.answer(known, identity, from, asked, request, number)
        })
    }

    /// The response to `request`, a message in TTLV, which `answer` answers if it
    /// can be read; or else with the reason why not.
    fn responded(
        &self,
        known: &Known,
        client: &str,
        request: &[u8],
        answer: impl FnOnce(&RequestMessage, (&str, RequestId)) -> ResponseMessage,
    ) -> (Secret<Vec<u8>>, Option<ResultReason>) {
        let began = Instant::now();
        let (correlation, number) = self.correlation();
        let mut unread = None;
        let response = match self.read(request) {
            Ok(request) => answer(&request, (&correlation, number)),
            Err((version, refusal)) => {
                log::info!(
                    "request {correlation} of {client:?}{} refused: {}",
                    of_tenant(known.clients.tenant_of(client)),
                    refusal.message
                );
                unread = Some(refusal.reason);
                let response = refused(version, &correlation, refusal);
                self.count(&response.batch_items[0], began);
                response
            }
        };
        let response = encode(&response).unwrap_or_else(|why| {
            // What the library cannot write is a fault of the server.
            log::error!("request {correlation}: the response cannot be written: {why}");
            let refusal = Refusal::new(ResultReason::GeneralFailure, "the server failed");
            let response = refused(response.header.version, &correlation, refusal);
            encode(&response).unwrap_or_else(|_| Secret::new(Vec::new()))
        });
        (response, unread)
    }

    /// The response to a message the listener could not read whole: one
    /// that is larger than the limit, or does not start as a message. What
    /// follows it on the connection cannot be read either.
    pub(crate) fn refuse_unread(&self, error: &DecodeError) -> Secret<Vec<u8>> {
        self.refuse_whole(unread(error))
    }

    /// The response to a JSON or an XML that cannot be read as a message.
    pub(crate) fn refuse_text(&self, error: &codec::Error) -> Secret<Vec<u8>> {
        // It quotes what was read, and XML cannot write all of it.
        let unwritable = |c: char| c.is_control() || matches!(c, '\u{FFFE}' | '\u{FFFF}');
        self.refuse_whole(Refusal::new(
            ResultReason::InvalidMessage,
            error.to_string().replace(unwritable, " "),
        ))
    }

    /// The answer in the place of one that is not given for what it has: whoever
    /// found it says it in the log.
    pub(super) fn refuse_untold(&self) -> Secret<Vec<u8>> {
        self.refuse_whole(Refusal::new(
            ResultReason::GeneralFailure,
            "the server failed: its answer is not given; what was asked may be done",
        ))
    }

    /// The answer in the place of any, when its line cannot be written.
    pub(super) fn refuse_unaudited(&self) -> Secret<Vec<u8>> {
        self.refuse_whole(Refusal::new(
            ResultReason::GeneralFailure,
            "the catalogue is not available, and what cannot be audited is refused",
        ))
    }

    /// The operations somebody can ask for by the console, whoever it is: what a
    /// ticket or another role is asked with does nothing there (decision 0103,
    /// point 7). `makes_users`: whether the client may have users made by KMIP.
    pub(super) fn performed_in_the_console(&self, makes_users: bool) -> Vec<Operation> {
        let nothing = [Operation::Login, Operation::SetEndpointRole];
        let all = Operation::ENTRIES.iter().map(|entry| entry.item);
        all.filter(|one| OPERATIONS.contains(one) || self.operations.list().contains(one))
            .filter(|one| !nothing.contains(one))
            .filter(|one| makes_users || !MAKE_USERS.contains(one))
            .collect()
    }

    /// The answer in the place of one that the encoding cannot write.
    pub(crate) fn refuse_unwritable(&self) -> Secret<Vec<u8>> {
        self.refuse_whole(Refusal::new(
            ResultReason::GeneralFailure,
            "the answer has a character that this encoding cannot write; what was asked may be done",
        ))
    }

    fn refuse_whole(&self, refusal: Refusal) -> Secret<Vec<u8>> {
        let response = refused(OLDEST, &self.correlation().0, refusal);
        self.count(&response.batch_items[0], Instant::now());
        encode(&response).unwrap_or_else(|_| Secret::new(Vec::new()))
    }

    /// Counts an item as it is answered.
    fn count(&self, answered: &ResponseBatchItem, began: Instant) {
        let operation = answered.operation.and_then(Enumerated::known);
        let reason = answered.result_reason.and_then(Enumerated::known);
        let result = match answered.is_success() {
            true => SUCCESS,
            false => reason.map_or("", ResultReason::wire_name),
        };
        let operation = operation.map_or("", Operation::wire_name);
        self.items.count(operation, result, began.elapsed());
    }

    /// The number of a request, in its two writings: the *Server
    /// Correlation Value*, and the sixteen bytes of the audit trail, which
    /// are the run and then the count, each with its high byte first.
    pub(super) fn correlation(&self) -> (String, RequestId) {
        let number = self.answered.fetch_add(1, Ordering::Relaxed);
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.run.to_be_bytes());
        bytes[8..].copy_from_slice(&number.to_be_bytes());
        (format!("{:016X}-{number}", self.run), RequestId(bytes))
    }

    /// The request, or the version to refuse it in and why.
    fn read(&self, request: &[u8]) -> Result<RequestMessage, (Version, Refusal)> {
        let tree = ttlv::decode_with(request, &self.limits).map_err(|e| (OLDEST, unread(&e)))?;
        let request = RequestMessage::decode(&tree).map_err(|error| match error {
            // KMIP 2.1, section 11.46, *Result Reason*: "The operation
            // cannot be performed with the provided protocol version".
            Unreadable::UnsupportedVersion { major, minor } => (
                nearest(major, minor),
                Refusal::new(
                    ResultReason::UnsupportedProtocolVersion,
                    format!("KMIP {major}.{minor} is not spoken here: 2.0, 2.1 and 3.0 are"),
                ),
            ),
            error => (
                version_of(&tree).unwrap_or(OLDEST),
                Refusal::new(ResultReason::InvalidMessage, error.to_string()),
            ),
        })?;
        if request.batch_items.len() > self.max_batch_items {
            let why = format!(
                "a request has at most {} batch items here",
                self.max_batch_items
            );
            let refusal = Refusal::new(ResultReason::ServerLimitExceeded, why);
            return Err((request.header.version, refusal));
        }
        Ok(request)
    }

    /// What the one a connection that listens is of may do now, which is
    /// what its client may if it is `None`; or why it listens no more. Its
    /// password was looked at when it asked to listen and it is asked no
    /// other, so it stands while it is the one it has.
    pub(super) fn still(
        &self,
        known: &Known,
        client: &str,
        of: &Of,
    ) -> Result<Option<Vec<Operation>>, String> {
        let users = known.clients.users_of(client);
        let another = || "its user is another now, or is gone".to_owned();
        let may = match of {
            Of::Client if users.is_empty() => None,
            Of::User(user) if users.contains(user) => None,
            Of::Made(user, certificate) if known.clients.makes_users(client) => {
                let who = match certificate {
                    Some(certificate) => Who::Certificate(certificate),
                    // One of the file takes its place.
                    None if users.iter().any(|one| one.name == user.name) => return Err(another()),
                    None => Who::Name(&user.name),
                };
                let proof = |user: &MadeUser| {
                    let MadeUser { name, password, .. } = user.clone();
                    (name, password, user.has_certificate)
                };
                let client = (known.clients.tenant_of(client), client);
                let found = self.operations.made_user(&[client], &who);
                let found = found.map_err(|refusal| refusal.message)?;
                let found = found.filter(|found| proof(found) == proof(user));
                Some(found.ok_or_else(another)?.groups)
            }
            _ => return Err(another()),
        };
        let may = may.map(|groups| known.clients.may_in(client, &groups));
        let listens = Operation::SetEndpointRole;
        if !known.permissions.may(client, listens)
            || may.as_ref().is_some_and(|may| !may.contains(&listens))
        {
            return Err("it may listen no more".to_owned());
        }
        Ok(may)
    }

    /// The user a request is of, or was refused as, and why it was
    /// (decision 0062, point 7, and decision 0070).
    fn authenticate(
        &self,
        known: &Known,
        identity: &Client,
        session: &mut Session,
        request: &RequestMessage,
    ) -> Asker {
        let client = identity.name.as_str();
        let tenant = known.clients.tenant_of(client);
        let users = known.clients.users_of(client);
        let makes_users = known.clients.makes_users(client);
        let find = |who: &Who<'_>| match makes_users {
            true => self.operations.made_user(&[(tenant, client)], who),
            false => Ok(None),
        };
        // The catalogue failed: nobody knows who asks.
        let unknown = |refusal| Asker {
            refused: Some(refusal),
            ..Asker::default()
        };
        // The user its certificate is of, who is asked for each time: one that
        // is destroyed is nobody at once.
        let presented = match &session.certificate {
            None => None,
            Some(certificate) => match find(&Who::Certificate(certificate)) {
                Ok(Some(user)) => Some(user),
                Ok(None) => return Asker::refused(None, "the user of this certificate is gone"),
                Err(refusal) => return unknown(refusal),
            },
        };
        let logs_in = |user| {
            let certificate = identity.certificate_sha256;
            Some(Holder { certificate, user })
        };
        let is = |user: MadeUser| Asker {
            may: Some(known.clients.may_in(client, &user.groups)),
            login: logs_in(Some((
                user.name.clone(),
                user.password.as_ref().map(verifier),
            ))),
            user: Some(user.name.clone()),
            made: Some(user),
            ..Asker::default()
        };
        let has_password = presented.as_ref().map(|user| user.password.is_some());
        // The users a request that gives this name is looked for among, with
        // their passwords; and the one made by KMIP that has it.
        let called = |name: &str, presented: Option<MadeUser>| {
            let mut all = match &presented {
                Some(_) => Vec::new(),
                None => users.to_vec(),
            };
            // Those of the file, and first: a user that was made never takes
            // the place of one of them.
            let made = match presented {
                Some(user) => Some(user).filter(|user| user.name == name),
                None if users.iter().any(|user| user.name == name) => None,
                // One with a certificate comes with it, or not at all.
                None => find(&Who::Name(name))?.filter(|user| !user.has_certificate),
            };
            all.extend(made.iter().filter_map(|user| {
                let (name, password) = (user.name.clone(), user.password.clone()?);
                Some(User { name, password })
            }));
            Ok::<_, Refusal>((all, made))
        };
        match request.header.credentials.as_slice() {
            [] if has_password == Some(false) => presented.map(is).unwrap_or_default(),
            [] if has_password.is_none() && users.is_empty() => Asker {
                login: logs_in(None),
                ..Asker::default()
            },
            // In the place of the user name and the password, and of nothing
            // else: whom it stands for is looked for again, and has to be the
            // one that logged in (decision 0078).
            [Credential::Ticket(ticket)] => {
                let certificate = &identity.certificate_sha256;
                let keeper = match self.keeper(tenant) {
                    Ok(keeper) => keeper,
                    Err(refusal) => return unknown(refusal),
                };
                let look = || self.tickets.good(&*keeper, client, certificate, ticket);
                let good = match self.guard.ticket(client, session.from, look) {
                    Ok(good) => good,
                    Err(not) => return unknown(not.refusal()),
                };
                let asker = match good.holder().user {
                    None => (has_password.is_none() && users.is_empty()).then(Asker::default),
                    Some((name, password)) => {
                        let (all, made) = match called(&name, presented) {
                            Ok(found) => found,
                            Err(refusal) => return unknown(refusal),
                        };
                        let now = all.into_iter().find(|user| user.name == name);
                        let there = now.is_some() || made.is_some();
                        let same = there && now.map(|user| verifier(&user.password)) == password;
                        same.then(|| Asker {
                            user: Some(name),
                            may: made.map(|user| known.clients.may_in(client, &user.groups)),
                            ..Asker::default()
                        })
                    }
                };
                let Some(asker) = asker else {
                    return unknown(Not::Over.refusal());
                };
                match self.guard.ticket(client, session.from, || good.take()) {
                    Ok(()) => asker,
                    Err(not) => unknown(not.refusal()),
                }
            }
            // Checking none of them and going on would accept a wrong
            // password.
            _ if has_password == Some(false) => Asker::refused(
                None,
                "this server takes no credentials from this user: it is its certificate",
            ),
            _ if has_password.is_none() && users.is_empty() => Asker::refused(
                None,
                "this server takes no credentials from this client: it is its certificate",
            ),
            [] => {
                // "Query operations used to interrogate server features and
                // functions SHOULD NOT require authentication" (KMIP 2.1,
                // section 9.4). An Interop does nothing but write a line, and
                // the test cases that give a password give none to it
                // (BL-M-15-30).
                let asks_about_the_server = request.batch_items.iter().all(|item| {
                    let operation = item.operation.known();
                    matches!(
                        operation,
                        Some(Operation::Query | Operation::DiscoverVersions | Operation::Interop)
                    )
                });
                match asks_about_the_server {
                    true => Asker::default(),
                    false => {
                        Asker::refused(None, "this client has to give a user name and its password")
                    }
                }
            }
            [Credential::UsernameAndPassword { username, password }] => {
                let password = password.as_ref().map_or("", |password| password.as_str());
                let (all, made) = match called(username, presented) {
                    Ok(found) => found,
                    Err(refusal) => return unknown(refusal),
                };
                let found = all.iter().find(|user| user.name == *username);
                let user = found.map_or(UNKNOWN_USER, |user| user.name.as_str());
                let (from, given) = (session.from, (username.as_str(), password));
                if self
                    .guard
                    .check(client, &all, from, given, &mut session.proven)
                {
                    let password = found.map(|user| verifier(&user.password));
                    let of_the_file = Asker {
                        login: logs_in(Some((user.to_owned(), password))),
                        user: Some(user.to_owned()),
                        ..Asker::default()
                    };
                    return made.map_or(of_the_file, is);
                }
                // The same words for a user that is not there, a password
                // that is wrong and one that was not looked at.
                let why = "the user name or the password is wrong, or it has to wait after too \
                           many that were";
                Asker::refused(Some(user.to_owned()), why)
            }
            _ => Asker::refused(
                None,
                "the one credential taken here is a user name and its password, or a ticket",
            ),
        }
    }

    fn answer(
        &self,
        known: &Known,
        identity: &Client,
        from: Option<IpAddr>,
        asker: Asker,
        request: &RequestMessage,
        (correlation, number): (&str, RequestId),
    ) -> ResponseMessage {
        let client = identity.name.as_str();
        let tenant = known.clients.tenant_of(client);
        let has_users = !known.clients.users_of(client).is_empty();
        let makes_users = known.clients.makes_users(client);
        let (user, login) = (asker.user.as_deref(), asker.login.as_ref());
        // A user of the file, that proved to be it.
        let manages = makes_users && user.is_some() && asker.may.is_none();
        let manager = manages.then_some(Manager {
            clients: &known.clients,
            client,
        });
        let of_groups = asker.may.map(|operations| OfGroups {
            client: &*known.permissions,
            operations,
        });
        let permissions: &dyn Permissions = match &of_groups {
            Some(of_groups) => of_groups,
            None => &*known.permissions,
        };
        let gives_secrets = asker.door != Way::Console || known.clients.console_has_secrets();
        let header = &request.header;
        let version = header.version;
        log::debug!(
            "request {correlation} of {client:?}{}: KMIP {version}, {} items, client correlation \
             value {:?}",
            of_tenant(tenant),
            request.batch_items.len(),
            header.client_correlation_value
        );
        let on_error = header
            .batch_error_continuation_option
            .and_then(Enumerated::known);
        let mut response = ResponseMessage {
            header: response_header(version, correlation),
            batch_items: Vec::new(),
        };
        // A client that names its request is answered with no name of the
        // server's: the response of an OASIS case has a *Server Correlation
        // Value* when its request has no *Client Correlation Value*, and
        // the Profiles permit no other item in a header (decision 0017).
        // The log has both on one line.
        if header.client_correlation_value.is_some() {
            response.header.server_correlation_value = None;
        }
        // The whole request is refused: every item of it fails, with its
        // line of the audit trail, or with why that could not be written.
        let refuse_all = |mut response: ResponseMessage, refusal: Refusal| {
            let header = response.header.clone();
            for item in &request.batch_items {
                let began = Instant::now();
                let call = Call {
                    tenant,
                    client,
                    user,
                    door: asker.door,
                    manager,
                    identity,
                    permissions,
                    version,
                    correlation,
                    request: number,
                    item,
                    placeholder: &mut None,
                    undo: None,
                    gives_secrets,
                    has_users,
                    login,
                    from,
                    makes_users,
                    header: &header,
                    left: usize::MAX,
                };
                let audited = self.operations.audit(&call, Some(&refusal));
                let said = audited.err().unwrap_or_else(|| refusal.clone());
                let answered = failure(item, said);
                self.count(&answered, began);
                response.batch_items.push(answered);
            }
            response
        };
        if let Some(refusal) = asker.refused.or_else(|| unsupported(request)) {
            return refuse_all(response, refusal);
        }
        // *Undo* (KMIP 2.1, section 9.6: "If any operation in the request
        // fails, then the server SHALL undo all the previous operations").
        // What could not be undone is refused before anything is done,
        // and not left half undone (decision 0024): every item but the
        // last, which is never undone, has to be one that can.
        let undo = on_error == Some(BatchErrorContinuationOption::Undo);
        let last = request.batch_items.len().saturating_sub(1);
        // An operation the client may not ask for fails, and is told so
        // when its turn comes: nothing of it is undone, and nothing is said
        // here of what the server can undo (decision 0013, point 6).
        let cannot = request.batch_items[..last].iter().find(|item| {
            let operation = item.operation.known();
            operation.is_some_and(|operation| {
                permissions.may(client, operation) && !self.undoes(operation)
            })
        });
        if let Some(item) = cannot.filter(|_| undo) {
            let operation = item.operation;
            let why = format!(
                "this server cannot undo {operation}: in a batch that is undone on error it can \
                 only be the last item"
            );
            let refusal = Refusal::new(ResultReason::FeatureNotSupported, why);
            return refuse_all(response, refusal);
        }
        let steps = RefCell::new(Vec::new());
        // In the order of the request, always. *Batch Order Option* false
        // lets a server choose the order, and this is one (KMIP 2.1,
        // section 9.8); KMIP 3.0 has no other.
        let mut placeholder = None;
        // *Maximum Response Size* (KMIP 2.1, section 9.12), and what this
        // server answers at most. A size below zero fits nothing.
        let most = header
            .maximum_response_size
            .map_or(usize::MAX, |most| usize::try_from(most).unwrap_or_default());
        let most = most.min(self.max_response_bytes);
        let head = response.header.clone();
        let alone = length_before(&head).unwrap_or_default();
        let mut written = 0;
        for item in &request.batch_items {
            let began = Instant::now();
            let mut call = Call {
                tenant,
                client,
                user,
                door: asker.door,
                manager,
                identity,
                permissions,
                version,
                correlation,
                request: number,
                item,
                placeholder: &mut placeholder,
                undo: undo.then_some(&steps),
                gives_secrets,
                has_users,
                login,
                from,
                makes_users,
                header: &head,
                left: most.saturating_sub(written),
            };
            let mut answered = match self.perform(&mut call) {
                Ok(payload) => ResponseBatchItem {
                    unique_batch_item_id: item.unique_batch_item_id.clone(),
                    ..ResponseBatchItem::success(item.operation, payload)
                },
                Err(refusal) => failure(item, spoken(version, refusal)),
            };
            response.batch_items.push(answered.clone());
            // The item that makes the response too large fails with
            // *Response Too Large*, as the test cases MSGENC expect, and
            // the batch goes on or stops as for any failure. If the failure
            // does not fit, it goes without its message; and if not even so,
            // it is sent, being the least there is to say, and the batch
            // ends.
            let size = |item: &ResponseBatchItem| length(&head, item.clone());
            let mut whole = size(&answered).unwrap_or_default();
            let mut ends = false;
            if whole > most.saturating_sub(written) {
                answered = failure(item, too_large_refusal());
                whole = size(&answered).unwrap_or_default();
                if whole > most.saturating_sub(written) {
                    answered.result_message = None;
                    whole = size(&answered).unwrap_or_default();
                }
                response.batch_items.pop();
                response.batch_items.push(answered.clone());
                // After what a failure undoes: it is a failure too.
                ends = whole > most.saturating_sub(written);
            }
            self.count(&answered, began);
            written += whole.saturating_sub(alone);
            if !answered.is_success() && undo {
                let undone = self.operations.undo(
                    (tenant, client),
                    user,
                    asker.door,
                    number,
                    &steps.borrow(),
                );
                let earlier = response.batch_items.len() - 1;
                match undone {
                    // The items before it say so, each with the payload
                    // it had, as the test cases BL-M-2 expect.
                    Ok(()) => response.batch_items[..earlier].iter_mut().for_each(|item| {
                        item.result_status = ResultStatus::OperationUndone.into();
                    }),
                    // They are done, and the client is told that they are.
                    Err(refusal) => {
                        log::error!("request {correlation}: the batch was not undone: {refusal:?}");
                        let failed = &mut response.batch_items[earlier];
                        let said = failed.result_message.take().unwrap_or_default();
                        let why = "THE ITEMS BEFORE THIS ONE WERE NOT UNDONE";
                        failed.result_message = Some(format!("{said}. {why}: {}", refusal.message));
                    }
                }
                break;
            }
            // *Stop* unless told: what follows a failure is not performed,
            // and has no response (KMIP 2.1, section 9.6: "If not
            // specified, then Stop is assumed").
            let goes_on = on_error == Some(BatchErrorContinuationOption::Continue);
            if ends || (!answered.is_success() && !goes_on) {
                break;
            }
        }
        response
    }

    /// Whether an item of this operation can be undone: one of the core
    /// that says so, or one of the door that changes nothing. *Log* and
    /// *Interop* leave a line that is not taken back.
    fn undoes(&self, operation: Operation) -> bool {
        matches!(
            operation,
            Operation::Query
                | Operation::DiscoverVersions
                | Operation::Ping
                | Operation::GetConstraints
        ) || self.operations.undoes(operation)
    }

    /// One item: what is not written is denied, before anything is said
    /// about what the server can do.
    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let operation = call.item.operation.known();
        let allowed =
            operation.is_some_and(|operation| call.permissions.may(call.client, operation));
        let of_the_core = |operation: Operation| {
            !OPERATIONS.contains(&operation)
                && self.operations.list().contains(&operation)
                && (call.makes_users || !MAKE_USERS.contains(&operation))
        };
        if allowed && operation.is_some_and(of_the_core) {
            return self.operations.perform(call);
        }
        let answer = if allowed {
            // Asked before its line is written, which says how it went.
            self.own(call)
                .and_then(|payload| match call.fits(&payload) {
                    true => Ok(payload),
                    false => Err(too_large_refusal()),
                })
        } else {
            let why = format!("this client may not ask for {}", call.item.operation);
            Err(Refusal::new(ResultReason::PermissionDenied, why))
        };
        // The line of the audit trail of what the door answers itself.
        // What cannot be audited is refused.
        self.operations.audit(call, answer.as_ref().err())?;
        answer
    }

    /// The operations of the door, and the answer to any other.
    fn own(&self, call: &Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let item = call.item;
        let operation = item.operation.known();
        let (fields, version) = (item.payload.as_slice(), call.version);
        let invalid =
            |error: Unreadable| Refusal::new(ResultReason::InvalidMessage, error.to_string());
        let payload = match operation {
            Some(Operation::DiscoverVersions) => DiscoverVersionsRequest::decode(fields, version)
                .map_err(invalid)
                .map(|request| discover_versions(&request).encode(version)),
            Some(Operation::Query) => QueryRequest::decode(fields, version)
                .map_err(invalid)
                .and_then(|request| self.query(&request, call))
                .map(|response| response.encode(version)),
            Some(Operation::Interop) => InteropRequest::decode(fields, version)
                .map_err(invalid)
                .and_then(|request| {
                    let function = request.interop_function.known().ok_or_else(|| {
                        Refusal::new(ResultReason::InvalidField, "unknown Interop Function")
                    })?;
                    // There is nothing to reset: what a test case left in
                    // the catalogue is its client's.
                    let (name, test) = (function.name(), &request.interop_identifier);
                    log::info!("interop of {:?}: {name} {test:?}", call.client);
                    Ok(InteropResponse::default().encode(version))
                }),
            Some(Operation::Log) => {
                LogRequest::decode(fields, version)
                    .map_err(invalid)
                    .map(|request| {
                        // `{:?}`: what a client writes cannot start a line.
                        log::info!("log of {:?}: {:?}", call.client, request.log_message);
                        LogResponse::default().encode(version)
                    })
            }
            Some(Operation::Ping) => PingRequest::decode(fields, version)
                .map_err(invalid)
                .map(|_| PingResponse::default().encode(version)),
            // There is none, and no operation sets one: what the server limits
            // is in its configuration.
            Some(Operation::GetConstraints) => GetConstraintsRequest::decode(fields, version)
                .map_err(invalid)
                .map(|_| GetConstraintsResponse::default().encode(version)),
            Some(Operation::Login) => LoginRequest::decode(fields, version)
                .map_err(invalid)
                .and_then(|request| {
                    let holder = call.login.ok_or_else(|| {
                        let why = match call.door {
                            Way::Console => "the console gives no ticket",
                            _ => "a ticket gives no other ticket",
                        };
                        Refusal::new(ResultReason::PermissionDenied, why)
                    })?;
                    self.guard.logged_in(call.client, call.from);
                    let (keeper, client) = (self.keeper(call.tenant)?, call.client);
                    let ticket = self.tickets.give(&*keeper, client, holder, &request)?;
                    let response = LoginResponse {
                        ticket,
                        raw_ttlv: Raw::default(),
                        raw_json: Raw::default(),
                        raw_xml: Raw::default(),
                        extensions: Vec::new(),
                        unread_attributes: Vec::new(),
                        message_extensions: Vec::new(),
                    };
                    Ok(response.encode(version))
                }),
            Some(Operation::Logout) => LogoutRequest::decode(fields, version)
                .map_err(invalid)
                .and_then(|request| {
                    let certificate = &call.identity.certificate_sha256;
                    let keeper = self.keeper(call.tenant)?;
                    let end = || {
                        let ticket = &request.ticket;
                        self.tickets.end(&*keeper, call.client, certificate, ticket)
                    };
                    let ended = self.guard.ticket(call.client, call.from, end);
                    ended.map_err(Not::refusal)?;
                    Ok(LogoutResponse::default().encode(version))
                }),
            // One side of HTTP asks and the other answers (decision 0077).
            Some(Operation::SetEndpointRole) if call.door != Way::TlsTtlv => {
                return Err(Refusal::new(
                    ResultReason::OperationNotSupported,
                    "the roles are not exchanged over HTTPS",
                ));
            }
            // The specification says who takes which role in two ways: its
            // table, that the field is "the endpoint role for the server to
            // apply", and its text, that "after successful completion" the
            // two are exchanged. So either value exchanges them.
            Some(Operation::SetEndpointRole) => SetEndpointRoleRequest::decode(fields, version)
                .map_err(invalid)
                .and_then(|request| {
                    // What the connection may do later is looked at with the
                    // password of the user, and a ticket ends before.
                    if call.login.is_none() {
                        let why = "Set Endpoint Role needs the password, and not a ticket";
                        return Err(Refusal::new(ResultReason::PermissionDenied, why));
                    }
                    match request.endpoint_role.known() {
                        // The answer has what the request has: the role.
                        Some(_) => Ok(request.encode(version)),
                        None => Err(Refusal::new(
                            ResultReason::InvalidField,
                            "unknown Endpoint Role",
                        )),
                    }
                }),
            _ => return Err(not_supported(item.operation)),
        }?;
        payload.map_err(|error| {
            log::error!("request {}: {error}", call.correlation);
            Refusal::new(ResultReason::GeneralFailure, "the server failed")
        })
    }

    /// Where the tickets of the clients of a tenant are.
    fn keeper<'a>(&'a self, tenant: &'a str) -> Result<Box<dyn TicketKeeper + 'a>, Refusal> {
        self.operations.tickets(tenant).ok_or_else(|| {
            let why = "this server has nowhere to keep a ticket";
            Refusal::new(ResultReason::FeatureNotSupported, why)
        })
    }

    /// *Query*: what this server does today, and nothing it does not.
    fn query(&self, request: &QueryRequest, call: &Call<'_>) -> Result<QueryResponse, Refusal> {
        let (version, users) = (call.version, call.has_users);
        let mut response = QueryResponse::default();
        for function in &request.query_functions {
            match function.known() {
                Some(QueryFunction::QueryOperations) => {
                    let all = OPERATIONS.iter().chain(self.operations.list());
                    response.operations = all
                        .filter(|operation| operation.is_defined_in(version))
                        .filter(|operation| {
                            call.door == Way::TlsTtlv || **operation != Operation::SetEndpointRole
                        })
                        .filter(|operation| call.makes_users || !MAKE_USERS.contains(operation))
                        .map(|operation| (*operation).into())
                        .collect();
                }
                Some(QueryFunction::QueryObjects) => {
                    let all = self.operations.object_types().iter();
                    response.object_types = all.map(|of| (*of).into()).collect();
                    if call.makes_users && version >= Version::V3_0 {
                        let more = [
                            ObjectType::User,
                            ObjectType::Group,
                            ObjectType::PasswordCredential,
                        ];
                        response.object_types.extend(more.map(Enumerated::from));
                    }
                }
                Some(QueryFunction::QueryServerInformation) => {
                    response.vendor_identification = Some(self.vendor.clone());
                    response.server_information = Some(self.information.clone());
                }
                Some(QueryFunction::QueryCapabilities) => {
                    response.capability_information = vec![CapabilityInformation {
                        // What takes its data in several requests. A
                        // backend that takes no long data does not say so
                        // in its capabilities, and refuses the first part
                        // (`docs/contract-notes.md`).
                        streaming_capability: Some(self.operations.list().iter().any(
                            |operation| {
                                matches!(
                                    operation,
                                    Operation::Encrypt
                                        | Operation::Sign
                                        | Operation::SignatureVerify
                                        | Operation::Mac
                                        | Operation::MacVerify
                                        | Operation::Hash
                                )
                            },
                        )),
                        asynchronous_capability: Some(false),
                        attestation_capability: Some(false),
                        // Whether a change can be undone depends on
                        // the backend (decision 0024).
                        batch_undo_capability: Some(
                            self.operations.undoes(Operation::Activate)
                                || self.operations.undoes(Operation::AddAttribute),
                        ),
                        batch_continue_capability: Some(true),
                        ..CapabilityInformation::default()
                    }];
                }
                Some(QueryFunction::QueryCredentialInformation) => {
                    let password = users.then_some(CredentialType::UsernameAndPassword);
                    let all = password.into_iter().chain([CredentialType::Ticket]);
                    response.credential_information = Some(CredentialInformation {
                        credential_types: all.map(Enumerated::from).collect(),
                    });
                }
                Some(QueryFunction::QueryDefaultsInformation) => {
                    // Empty, and not left out, when there are none
                    // (TC-MD-1).
                    let mut defaults = self.operations.defaults(call.tenant)?.unwrap_or_default();
                    if !call.gives_secrets {
                        for of_type in &mut defaults.object_defaults {
                            without_secrets(&mut of_type.attributes);
                        }
                    }
                    let request = SetDefaultsRequest {
                        defaults_information: Some(defaults),
                    };
                    // What this version cannot write is left out, as an
                    // attribute is.
                    if request.encode(version).is_ok() {
                        response.defaults_information = request.defaults_information;
                    }
                }
                // KMIP 2.1, section 6.1.37: "If the server is unable to
                // specify details of the RNG", *Unspecified*. It is the
                // backend's, and the contract does not ask which.
                Some(QueryFunction::QueryRNGs) => {
                    response.rng_parameters = vec![unknown_generator()];
                }
                Some(QueryFunction::QueryProfiles) => {
                    let all = announced(&*self.operations, self.basic_suite, self.https);
                    response.profile_information = all
                        .into_iter()
                        .map(|(name, version)| ProfileInformation {
                            profile_name: name.into(),
                            profile_version: Some(version),
                            server_uri: None,
                            server_port: None,
                        })
                        .collect();
                }
                // No namespaces, extensions, attestation, validations,
                // profiles over another TLS, registration methods or
                // storage masks: the answer to each is that there is none.
                Some(_) => {}
                None => {
                    return Err(Refusal::new(
                        ResultReason::InvalidField,
                        "unknown Query Function",
                    ));
                }
            }
        }
        Ok(response)
    }
}

/// The profiles that *Query* announces, each in KMIP 2.0 and in 2.1. `basic_suite`:
/// whether the door has the TLS that all of them ask for
/// ([`Settings::basic_suite`](super::Settings::basic_suite)); without it there is none.
/// `https`: whether there is a door over HTTPS.
pub fn announced(
    operations: &(impl Operations + ?Sized),
    basic_suite: bool,
    https: bool,
) -> Vec<(ProfileName, ProfileVersion)> {
    let all = operations.profiles();
    // Each asks for *Baseline Server*. *HTTPS Server* is not here: decision 0077,
    // point 10.
    let encodings = [ProfileName::JsonServer, ProfileName::XmlServer];
    let more = https && all.contains(&ProfileName::BaselineServer);
    let encodings = encodings.iter().filter(|_| more);
    let of = |name: &ProfileName| [0, 1].map(|minor| (*name, ProfileVersion { major: 2, minor }));
    let all = all.iter().chain(encodings).filter(|_| basic_suite);
    all.flat_map(of).collect()
}

/// The oldest version the server speaks: the one of a response to a
/// message that does not say its own in a way the server can read.
const OLDEST: Version = Version::ALL[0];

/// The version to answer a request of a version the server does not speak:
/// the newest it speaks that is not newer than the request's, or the
/// oldest. KMIP 1.4 is answered in 2.0, and 2.7 in 2.1.
fn nearest(major: i32, minor: i32) -> Version {
    let older = |version: &Version| (version.major(), version.minor()) <= (major, minor);
    Version::ALL.into_iter().rev().find(older).unwrap_or(OLDEST)
}

/// The version a message says, when the rest of it cannot be read.
fn version_of(message: &Ttlv) -> Option<Version> {
    let version = message
        .child(Tag::RequestHeader)?
        .child(Tag::ProtocolVersion)?;
    let part = |tag| match version.child(tag)?.value {
        Value::Integer(part) => Some(part),
        _ => None,
    };
    Version::from_parts(
        part(Tag::ProtocolVersionMajor)?,
        part(Tag::ProtocolVersionMinor)?,
    )
}

/// Why bytes that are not a message are refused.
fn unread(error: &DecodeError) -> Refusal {
    let reason = match error.kind {
        DecodeErrorKind::TooLarge | DecodeErrorKind::TooDeep => ResultReason::ServerLimitExceeded,
        _ => ResultReason::InvalidMessage,
    };
    Refusal::new(reason, error.to_string())
}

/// What a request asks for in its header that this server does not do. It
/// is refused, and not ignored.
fn unsupported(request: &RequestMessage) -> Option<Refusal> {
    let header = &request.header;
    // A value this server does not know is not taken for another
    // (decision 0013, point 5: refused, and never ignored).
    let unknown = |what: &str| {
        let why = format!("unknown {what}");
        Some(Refusal::new(ResultReason::InvalidField, why))
    };
    if header
        .batch_error_continuation_option
        .is_some_and(|option| option.known().is_none())
    {
        return unknown("Batch Error Continuation Option");
    }
    if header
        .asynchronous_indicator
        .is_some_and(|indicator| indicator.known().is_none())
    {
        return unknown("Asynchronous Indicator");
    }
    if header.asynchronous_indicator == Some(AsynchronousIndicator::Mandatory.into()) {
        let why = "this server answers no request asynchronously";
        return Some(Refusal::new(ResultReason::FeatureNotSupported, why));
    }
    // KMIP 2.1, section 9.13: a receiver that does not understand a
    // critical extension "SHALL reject the entire message". This server
    // understands none.
    let mut extensions = request
        .batch_items
        .iter()
        .flat_map(|item| &item.message_extensions);
    if let Some(critical) = extensions.find(|extension| extension.criticality_indicator) {
        let vendor = &critical.vendor_identification;
        let why = format!("a critical Message Extension of {vendor:?} is not understood");
        return Some(Refusal::new(ResultReason::UnknownMessageExtension, why));
    }
    None
}

/// *Discover Versions*: the versions of the server the client has too, the
/// newest first; all of them to a client that names none.
fn discover_versions(request: &DiscoverVersionsRequest) -> DiscoverVersionsResponse {
    let asked = &request.protocol_versions;
    let own = Version::ALL.into_iter().rev().map(ProtocolVersion::from);
    DiscoverVersionsResponse {
        protocol_versions: own
            .filter(|version| asked.is_empty() || asked.contains(version))
            .collect(),
        ..DiscoverVersionsResponse::default()
    }
}

fn too_large_refusal() -> Refusal {
    let why = "the response is larger than the Maximum Response Size";
    Refusal::new(ResultReason::ResponseTooLarge, why)
}

fn not_supported(operation: Enumerated<Operation>) -> Refusal {
    let why = format!("this server does not perform {operation}");
    Refusal::new(ResultReason::OperationNotSupported, why)
}

/// A *Time Stamp* and a *Server Correlation Value*. `answer` takes the
/// second away from the response to a request that names itself.
pub(super) fn response_header(version: Version, correlation: &str) -> ResponseHeader {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |now| i64::try_from(now.as_secs()).unwrap_or(i64::MAX));
    ResponseHeader {
        server_correlation_value: Some(correlation.to_owned()),
        ..ResponseHeader::new(version, now)
    }
}

/// The response to a request that is refused whole, before its items are
/// looked at: one item without an operation.
fn refused(version: Version, correlation: &str, refusal: Refusal) -> ResponseMessage {
    ResponseMessage {
        header: response_header(version, correlation),
        batch_items: vec![failed(None, None, refusal)],
    }
}

/// A refusal as the version of the request says it.
///
/// The state of an object does not allow what is asked: KMIP 2.1 and 3.0
/// answer *Wrong Key Lifecycle State*, and KMIP 2.0 *Permission Denied*.
/// The three specifications have both reasons among the errors of the
/// operation (*Destroy*: section 6.1.15.1) and do not say which. Their
/// test cases do: every one of the 2.0 profile that meets such a state
/// expects *Permission Denied* (SKLC-M-2-20, a *Destroy* of an active
/// key), and none expects the other; those of 2.1 and 3.0, the reverse.
/// The audit trail has the reason the server found, in any version.
fn spoken(version: Version, mut refusal: Refusal) -> Refusal {
    if version == Version::V2_0 && refusal.reason == ResultReason::WrongKeyLifecycleState {
        refusal.reason = ResultReason::PermissionDenied;
    }
    refusal
}

fn failure(item: &RequestBatchItem, refusal: Refusal) -> ResponseBatchItem {
    let id = item.unique_batch_item_id.clone();
    failed(Some(item.operation), id, refusal)
}

fn failed(
    operation: Option<Enumerated<Operation>>,
    unique_batch_item_id: Option<Vec<u8>>,
    refusal: Refusal,
) -> ResponseBatchItem {
    ResponseBatchItem {
        operation,
        unique_batch_item_id,
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(refusal.reason.into()),
        result_message: Some(refusal.message),
        asynchronous_correlation_value: None,
        payload: None,
        message_extensions: Vec::new(),
    }
}

/// A response, as its bytes: they may have a key or the data of a client,
/// so they are erased when they are dropped.
fn encode(response: &ResponseMessage) -> Result<Secret<Vec<u8>>, String> {
    let tree = response.encode().map_err(|error| error.to_string())?;
    let bytes = ttlv::encode(&tree).map_err(|error| error.to_string())?;
    Ok(Secret::new(bytes))
}

/// The bytes a response has with this item alone. Each item is a whole
/// number of eight bytes, so a response is as long as it is without items
/// and what each one adds.
fn length(header: &ResponseHeader, item: ResponseBatchItem) -> Result<usize, String> {
    let response = ResponseMessage {
        header: header.clone(),
        batch_items: vec![item],
    };
    encode(&response).map(|bytes| bytes.len())
}

/// The bytes of a response before its items: the library writes none
/// without any, so one is taken out.
fn length_before(header: &ResponseHeader) -> Result<usize, String> {
    let response = ResponseMessage {
        header: header.clone(),
        batch_items: vec![ResponseBatchItem::success(Operation::Query, Vec::new())],
    };
    let mut tree = response.encode().map_err(|error| error.to_string())?;
    if let Value::Structure(fields) = &mut tree.value {
        fields.pop();
    }
    let bytes = ttlv::encode(&tree).map_err(|error| error.to_string())?;
    Ok(bytes.len())
}

#[cfg(test)]
mod tests;
