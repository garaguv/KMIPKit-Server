//! A connection whose roles a client exchanged with *Set Endpoint Role*
//! (KMIP 2.1, sections 6.1.52 and 6.2.5; decision 0069): the server asks and
//! the client answers.
//!
//! The server first asks what the client does (*Query*). Then it sends a
//! *Notify* or a *Put* for each change the client may hear of, and, when
//! there is none for some time, a *Discover Versions*, whose answer says
//! that somebody is still there. To a client that does neither it gives its
//! role back.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::{
    DiscoverVersionsRequest, GetRequest, Payload, QueryRequest, QueryResponse,
    SetEndpointRoleRequest,
};
use kmipkit::protocol::{Error as Unreadable, Identifier};
use kmipkit::spec::{EndpointRole, Operation, QueryFunction};
use kmipkit::transport;
use kmipkit::ttlv::{self, Ttlv};
use kmipkit::{Secret, Version};
use kmipkit_plugin::Client;

use super::Known;
use super::clients::{Permissions, seen};
use super::passwords::User;
use super::request::{Call, Responder, Way, response_header};
use super::users::{MadeUser, OfGroups};
use crate::store::Changes;

/// Who a connection that listens is of, as it proved when it asked.
pub(super) enum Of {
    /// Its client, that has no users.
    Client,
    /// A user of the configuration file.
    User(User),
    /// A user made by KMIP, with the SHA-256 of the certificate of the
    /// connection if that is a credential of it.
    Made(MadeUser, Option<[u8; 32]>),
}

impl Of {
    fn user(&self) -> Option<&str> {
        match self {
            Of::Client => None,
            Of::User(user) => Some(&user.name),
            Of::Made(user, _) => Some(&user.name),
        }
    }
}

/// An exchange of roles the client was answered *Success*.
pub(super) struct Turned {
    /// The version of its request, which is that of the server's.
    pub version: Version,
    pub of: Of,
    pub changes: Receiver<Changes>,
}

/// How often a connection that listens looks for what changed in other nodes.
const LOOKS: Duration = Duration::from_secs(1);

/// Why the loop ends when `known` is `None`.
const OVER: &str = "closed here, or its certificate has expired";

/// Sends one request, and reads its answer: the payload, or `None` if the
/// client refused it. An error is the end of the connection.
fn ask(
    connection: &mut dyn transport::Responder,
    version: Version,
    operation: Operation,
    payload: Vec<Ttlv>,
) -> Result<Option<Vec<Ttlv>>, String> {
    let item = RequestBatchItem::new(operation, payload);
    let request = RequestMessage::new(version, vec![item]).encode();
    let request = request.map_err(|error| error.to_string())?;
    // A Put has a key.
    let request = Secret::new(ttlv::encode(&request).map_err(|error| error.to_string())?);
    connection
        .reply(&request)
        .map_err(|error| error.to_string())?;
    let response = connection.receive().map_err(|error| error.to_string())?;
    let response = response.ok_or("closed by the client")?;
    let response = ttlv::decode_with(&response, &connection.limits());
    let response = response.map_err(|error| error.to_string())?;
    let mut response = ResponseMessage::decode(&response).map_err(|error| error.to_string())?;
    match (response.batch_items.pop(), response.batch_items.is_empty()) {
        (Some(item), true) if item.is_success() => Ok(Some(item.payload.unwrap_or_default())),
        (Some(item), true) => {
            log::info!("the client refused {operation:?}: {:?}", item.result_reason);
            Ok(None)
        }
        _ => Err(format!("the answer to {operation:?} is not one")),
    }
}

impl Turned {
    /// Asks the client until it has its role back, or an error says why the
    /// connection ends. `beat` is the longest the server says nothing.
    /// `known` is who may do what now, or `None` when the connection is over.
    pub(super) fn serve(
        self,
        responder: &Responder,
        connection: &mut dyn transport::Responder,
        identity: &Client,
        beat: Duration,
        known: impl Fn() -> Option<Arc<Known>>,
    ) -> Result<(), String> {
        let version = self.version;
        let client = identity.name.as_str();
        let written = |payload: Result<Vec<Ttlv>, Unreadable>| payload.map_err(|e| e.to_string());
        let query = QueryRequest {
            query_functions: vec![QueryFunction::QueryOperations.into()],
            ..QueryRequest::default()
        };
        let query = written(query.encode(version))?;
        let does = match ask(connection, version, Operation::Query, query)? {
            Some(payload) => {
                let answer = QueryResponse::decode(&payload, version);
                answer.map_err(|error| error.to_string())?.operations
            }
            None => Vec::new(),
        };
        // Each is what a client asks for with another operation: who may not
        // ask is not told.
        let mut tells = vec![
            (Operation::Put, Operation::Get),
            (Operation::Notify, Operation::GetAttributes),
        ];
        tells.retain(|(tell, _)| does.contains(&(*tell).into()));
        if tells.is_empty() {
            let role = SetEndpointRoleRequest {
                endpoint_role: EndpointRole::Client.into(),
            };
            let role = written(role.encode(version))?;
            let back = ask(connection, version, Operation::SetEndpointRole, role)?;
            return back.map(drop).ok_or_else(|| "it does nothing".to_owned());
        }
        let mut said = Instant::now();
        loop {
            let left = beat.saturating_sub(said.elapsed());
            let changes = match self.changes.recv_timeout(left.min(LOOKS)) {
                Ok(changes) => changes,
                Err(RecvTimeoutError::Timeout) => Changes::default(),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("a change it had to be told was missed".to_owned());
                }
            };
            if changes.is_empty() {
                responder.operations.hear();
            }
            if said.elapsed() >= beat {
                let known = known().ok_or(OVER)?;
                responder.still(&known, client, &self.of)?;
                let any = written(DiscoverVersionsRequest::default().encode(version))?;
                ask(connection, version, Operation::DiscoverVersions, any)?;
                said = Instant::now();
            }
            for told in changes.iter() {
                for (tell, asks) in &tells {
                    let known = known().ok_or(OVER)?;
                    // Of the others there is nothing to ask the catalogue.
                    let owner = Some((told.owner.as_str(), ()));
                    if seen(&*known.permissions, client, owner).is_err() {
                        continue;
                    }
                    // Before each message: the client may take its time to
                    // answer the one before.
                    let of_groups = responder.still(&known, client, &self.of)?;
                    let of_groups = of_groups.map(|operations| OfGroups {
                        client: &*known.permissions,
                        operations,
                    });
                    let permissions: &dyn Permissions = match &of_groups {
                        Some(of_groups) => of_groups,
                        None => &*known.permissions,
                    };
                    if !permissions.may(client, *asks) {
                        continue;
                    }
                    let get = GetRequest {
                        unique_identifier: Some(Identifier::Id(told.object.0.clone())),
                        ..GetRequest::default()
                    };
                    let item = RequestBatchItem::new(*tell, written(get.encode(version))?);
                    let (correlation, request) = responder.correlation();
                    let mut call = Call {
                        // Whose changes it is told: were it another now, the
                        // connection would be closed.
                        tenant: known.clients.tenant_of(client),
                        client,
                        user: self.of.user(),
                        door: Way::TlsTtlv,
                        manager: None,
                        identity,
                        permissions,
                        version,
                        correlation: &correlation,
                        request,
                        item: &item,
                        placeholder: &mut None,
                        undo: None,
                        has_users: false,
                        gives_secrets: true,
                        login: None,
                        from: None,
                        makes_users: false,
                        header: &response_header(version, &correlation),
                        left: responder.max_response_bytes,
                    };
                    match responder.operations.tell(&mut call, told) {
                        Ok(Some(payload)) => {
                            ask(connection, version, *tell, payload)?;
                            said = Instant::now();
                        }
                        Ok(None) => {}
                        Err(refusal) => {
                            log::info!(
                                "request {correlation}: no {tell:?} for {client:?}: {}",
                                refusal.message
                            );
                        }
                    }
                }
            }
        }
    }
}
