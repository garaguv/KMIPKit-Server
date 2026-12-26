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
use std::time::Duration;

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
use super::passwords::User;
use super::request::{Call, Responder, response_header};
use crate::store::Changes;

/// An exchange of roles the client was answered *Success*.
pub(super) struct Turned {
    /// The version of its request, which is that of the server's.
    pub version: Version,
    /// The user it was of.
    pub user: Option<User>,
    pub changes: Receiver<Changes>,
}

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
        loop {
            let changes = match self.changes.recv_timeout(beat) {
                Ok(changes) => Some(changes),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("a change it had to be told was missed".to_owned());
                }
            };
            let known = known().ok_or("closed here, or its certificate has expired")?;
            // Its password was looked at when it asked to listen, and it is
            // asked no other: it stands while it is the one it has.
            let client = identity.name.as_str();
            let users = known.clients.users_of(client);
            let stands = match &self.user {
                Some(user) => users.contains(user),
                None => users.is_empty(),
            };
            if !stands {
                return Err("its user is another now, or is gone".to_owned());
            }
            let Some(changes) = changes else {
                let any = written(DiscoverVersionsRequest::default().encode(version))?;
                ask(connection, version, Operation::DiscoverVersions, any)?;
                continue;
            };
            for change in changes.iter() {
                for (tell, asks) in &tells {
                    if !known.permissions.may(client, *asks) {
                        continue;
                    }
                    let get = GetRequest {
                        unique_identifier: Some(Identifier::Id(change.after.id.0.clone())),
                        ..GetRequest::default()
                    };
                    let item = RequestBatchItem::new(*tell, written(get.encode(version))?);
                    let (correlation, request) = responder.correlation();
                    let mut call = Call {
                        client,
                        user: self.user.as_ref().map(|user| user.name.as_str()),
                        identity,
                        permissions: &*known.permissions,
                        version,
                        correlation: &correlation,
                        request,
                        item: &item,
                        placeholder: &mut None,
                        undo: None,
                        has_users: false,
                        header: &response_header(version, &correlation),
                        left: responder.max_response_bytes,
                    };
                    match responder.operations.tell(&mut call, &changes, change) {
                        Ok(Some(payload)) => {
                            ask(connection, version, *tell, payload)?;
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
