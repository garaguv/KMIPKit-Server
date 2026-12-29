//! What a request is answered, without a connection: every rule of the
//! batch, in KMIP 2.0, 2.1 and 3.0.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kmipkit::protocol::credential::{Credential, Ticket};
use kmipkit::protocol::message::MessageExtension;

use kmipkit::spec::EndpointRole;

use super::*;
use crate::door::clients::{Clients, WrittenPermissions};
use crate::door::passwords::PasswordHash;
use crate::door::tickets::InMemory;

/// Operations that are not the door's, to try the batch with: `Create`
/// leaves an identifier in the placeholder, `Get` says which one it finds
/// there and fails without one, `Destroy` always fails.
#[derive(Default)]
struct Stub {
    made: AtomicU64,
    found: Mutex<Vec<Option<String>>>,
    tickets: InMemory,
}

impl Operations for &'static Stub {
    fn list(&self) -> &[Operation] {
        &[Operation::Create, Operation::Get, Operation::Destroy]
    }

    fn tickets<'a>(&'a self, _: &'a str) -> Option<Box<dyn TicketKeeper + 'a>> {
        Some(Box::new(&self.tickets))
    }

    fn profiles(&self) -> &[ProfileName] {
        &[ProfileName::BaselineServer]
    }

    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        match call.item.operation.known() {
            Some(Operation::Create) => {
                let number = self.made.fetch_add(1, Ordering::Relaxed);
                *call.placeholder = Some(format!("made-{number}"));
                Ok(Vec::new())
            }
            Some(Operation::Get) => {
                self.found.lock().unwrap().push(call.placeholder.clone());
                let missing = Refusal::new(ResultReason::ObjectNotFound, "no identifier");
                call.placeholder.as_ref().map(|_| Vec::new()).ok_or(missing)
            }
            _ => Err(Refusal::new(
                ResultReason::GeneralFailure,
                "it always fails",
            )),
        }
    }
}

/// A responder, and the clients it answers. Each request is of a connection
/// of its own.
struct Front(Responder, Known);

impl Front {
    fn respond(&self, client: &Client, request: &[u8]) -> Secret<Vec<u8>> {
        let mut session = Session::default();
        self.0.respond(&self.1, client, &mut session, request)
    }
}

fn information() -> ServerInformation {
    ServerInformation {
        product_name: Some("Acme KMS".to_owned()),
        ..ServerInformation::default()
    }
}

/// A responder whose client `lab` may ask for every operation KMIP has,
/// and `nobody` for none.
fn responder(operations: Box<dyn Operations>) -> Front {
    let mut permissions = WrittenPermissions::default();
    let all = Operation::ENTRIES.iter().map(|entry| entry.item).collect();
    permissions.allow("lab", all);
    let mut limits = Limits::default();
    limits.max_message_size = 64 * 1024;
    limits.max_depth = 32;
    let responder = Responder {
        limits,
        max_batch_items: 8,
        max_response_bytes: 16 * 1024 * 1024,
        guard: Guard::new(2, Duration::from_secs(60)).unwrap(),
        tickets: Tickets::new(Duration::from_secs(3600), 4),
        basic_suite: true,
        https: false,
        vendor: "Acme".to_owned(),
        information: information(),
        operations,
        run: 0xA5E8_3842,
        answered: AtomicU64::new(1),
        items: items(),
    };
    let known = Known {
        clients: Clients::default(),
        permissions: Box::new(permissions),
    };
    Front(responder, known)
}

/// A client with this name, and a certificate nobody looks at here.
fn who(name: &str) -> Client {
    Client::new(name, [0; 32], "", "")
}

/// Nothing but somewhere to keep the tickets.
impl Operations for InMemory {
    fn list(&self) -> &[Operation] {
        &[]
    }

    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        Err(not_supported(call.item.operation))
    }

    fn tickets<'a>(&'a self, _: &'a str) -> Option<Box<dyn TicketKeeper + 'a>> {
        Some(Box::new(self))
    }
}

fn door() -> Front {
    responder(Box::new(InMemory::default()))
}

fn stubbed() -> (Front, &'static Stub) {
    let stub: &'static Stub = Box::leak(Box::default());
    (responder(Box::new(stub)), stub)
}

/// A request of these items, each with its *Unique Batch Item ID* where
/// the version has them and the batch needs them.
fn request(version: Version, items: Vec<RequestBatchItem>) -> RequestMessage {
    let mut request = RequestMessage::new(version, items);
    let several = request.batch_items.len() > 1;
    if several && Tag::UniqueBatchItemId.is_defined_in(version) {
        for (number, item) in request.batch_items.iter_mut().enumerate() {
            item.unique_batch_item_id = Some(vec![number as u8]);
        }
    }
    request
}

fn item(operation: Operation) -> RequestBatchItem {
    RequestBatchItem::new(operation, Vec::new())
}

fn query(version: Version, functions: &[QueryFunction]) -> RequestBatchItem {
    let request = QueryRequest {
        query_functions: functions
            .iter()
            .map(|function| (*function).into())
            .collect(),
        ..QueryRequest::default()
    };
    RequestBatchItem::new(Operation::Query, request.encode(version).unwrap())
}

fn bytes(request: &RequestMessage) -> Vec<u8> {
    ttlv::encode(&request.encode().unwrap()).unwrap()
}

/// The response to these bytes, which is always a response the library
/// reads, with its *Time Stamp*.
fn answer_to(responder: &Front, client: &str, request: &[u8]) -> ResponseMessage {
    let response = responder.respond(&who(client), request);
    let response = ResponseMessage::decode(&ttlv::decode(&response).unwrap()).unwrap();
    assert!(response.header.time_stamp > 1_700_000_000);
    response
}

fn send(responder: &Front, request: &RequestMessage) -> ResponseMessage {
    let response = answer_to(responder, "lab", &bytes(request));
    assert_eq!(response.header.version, request.header.version);
    response
}

fn reasons(response: &ResponseMessage) -> Vec<Option<ResultReason>> {
    let reason = |item: &ResponseBatchItem| item.result_reason.and_then(Enumerated::known);
    response.batch_items.iter().map(reason).collect()
}

/// The one reason of a request that was refused whole.
fn refusal(response: &ResponseMessage) -> ResultReason {
    assert_eq!(response.batch_items.len(), 1);
    assert_eq!(response.batch_items[0].operation, None);
    reasons(response)[0].unwrap()
}

/// The item at `path` under `tree`, to change a message the library would
/// not write.
fn at<'a>(tree: &'a mut Ttlv, path: &[Tag]) -> &'a mut Ttlv {
    let Some((first, rest)) = path.split_first() else {
        return tree;
    };
    let Value::Structure(children) = &mut tree.value else {
        panic!("not a structure");
    };
    let child = children.iter_mut().find(|child| child.tag == *first);
    at(child.expect("no such field"), rest)
}

const VERSION: [Tag; 2] = [Tag::RequestHeader, Tag::ProtocolVersion];

/// A request that says it is of a version the library does not write.
fn of_version(major: i32, minor: i32) -> Vec<u8> {
    let request = request(Version::V2_0, vec![item(Operation::DiscoverVersions)]);
    let mut tree = request.encode().unwrap();
    let version = at(&mut tree, &VERSION);
    at(version, &[Tag::ProtocolVersionMajor]).value = Value::Integer(major);
    at(version, &[Tag::ProtocolVersionMinor]).value = Value::Integer(minor);
    ttlv::encode(&tree).unwrap()
}

#[test]
fn every_response_has_a_time_stamp_and_a_correlation_value_of_its_own() {
    let door = door();
    for version in Version::ALL {
        let request = request(version, vec![item(Operation::DiscoverVersions)]);
        let first = send(&door, &request).header.server_correlation_value;
        let second = send(&door, &request).header.server_correlation_value;
        assert!(first.is_some());
        assert_ne!(first, second);
        // A refusal has them too.
        let refused = answer_to(&door, "lab", b"not a message");
        assert!(refused.header.server_correlation_value.is_some());
    }
}

/// As the OASIS cases have it: SKFF-M-1 names its requests and its
/// responses have no *Server Correlation Value*; BL-M-1 does not, and they
/// have one.
#[test]
fn a_request_that_brings_its_own_correlation_value_is_answered_with_none() {
    let door = door();
    for version in Version::ALL {
        let mut named = request(version, vec![item(Operation::DiscoverVersions)]);
        named.header.client_correlation_value = Some("SKFF-M-1 step=0".to_owned());
        let header = send(&door, &named).header;
        assert_eq!(header.server_correlation_value, None);
        assert_eq!(header.client_correlation_value, None);
        assert!(header.time_stamp > 1_700_000_000);
    }
}

#[test]
fn discover_versions_answers_what_both_speak_the_newest_first() {
    let door = door();
    let discover = |version, asked: &[(i32, i32)]| {
        let request_payload = DiscoverVersionsRequest {
            protocol_versions: asked
                .iter()
                .map(|(major, minor)| ProtocolVersion {
                    major: *major,
                    minor: *minor,
                })
                .collect(),
        };
        let payload = request_payload.encode(version).unwrap();
        let item = RequestBatchItem::new(Operation::DiscoverVersions, payload);
        let response = send(&door, &request(version, vec![item]));
        let payload = response.batch_items[0].payload.clone().unwrap();
        let versions = DiscoverVersionsResponse::decode(&payload, version).unwrap();
        let pair = |version: &ProtocolVersion| (version.major, version.minor);
        versions
            .protocol_versions
            .iter()
            .map(pair)
            .collect::<Vec<_>>()
    };
    for version in Version::ALL {
        assert_eq!(discover(version, &[]), [(3, 0), (2, 1), (2, 0)]);
        assert_eq!(
            discover(version, &[(1, 4), (2, 0), (2, 1)]),
            [(2, 1), (2, 0)]
        );
        // KMIP 2.1, section 6.1.16: none in common is an empty list.
        assert_eq!(discover(version, &[(1, 4), (1, 2)]), []);
    }
}

#[test]
fn query_lists_the_operations_the_server_performs_and_no_other() {
    for (door, own) in [(door(), 9), (stubbed().0, 12)] {
        for version in Version::ALL {
            let ask = query(version, &[QueryFunction::QueryOperations]);
            let response = send(&door, &request(version, vec![ask]));
            let payload = response.batch_items[0].payload.clone().unwrap();
            let listed = QueryResponse::decode(&payload, version).unwrap().operations;
            // *Ping* and *Get Constraints* are of KMIP 2.1 and later.
            let missing = if version == Version::V2_0 { 2 } else { 0 };
            assert_eq!(listed.len(), own - missing);
            // Each operation KMIP has in this version is listed, or is not
            // supported: never both, never neither.
            for entry in Operation::ENTRIES {
                if !entry.item.is_defined_in(version) {
                    continue;
                }
                let response = send(&door, &request(version, vec![item(entry.item)]));
                let unsupported =
                    reasons(&response)[0] == Some(ResultReason::OperationNotSupported);
                assert_eq!(
                    listed.contains(&entry.item.into()),
                    !unsupported,
                    "{}",
                    entry.name
                );
            }
        }
    }
}

#[test]
fn query_answers_every_function_and_claims_nothing_it_does_not_do() {
    let door = door();
    for version in Version::ALL {
        let all: Vec<_> = QueryFunction::ENTRIES
            .iter()
            .filter(|entry| entry.item.is_defined_in(version))
            .map(|entry| entry.item)
            .collect();
        let response = send(&door, &request(version, vec![query(version, &all)]));
        let payload = response.batch_items[0].payload.clone().unwrap();
        let answer = QueryResponse::decode(&payload, version).unwrap();
        assert_eq!(answer.vendor_identification.as_deref(), Some("Acme"));
        assert_eq!(answer.server_information, Some(information()));
        let capabilities = &answer.capability_information[0];
        assert_eq!(capabilities.batch_undo_capability, Some(false));
        assert_eq!(capabilities.batch_continue_capability, Some(true));
        assert_eq!(capabilities.asynchronous_capability, Some(false));
        assert!(answer.object_types.is_empty());
        assert!(answer.profile_information.is_empty());
        assert_eq!(answer.rng_parameters, [unknown_generator()]);
        assert!(answer.extension_information.is_empty());
        assert_eq!(answer.defaults_information, Some(Default::default()));
    }
    let mut unknown = query(Version::V2_1, &[]);
    unknown.payload = vec![Ttlv::new(
        Tag::QueryFunction,
        Value::Enumeration(0x8000_0001),
    )];
    let response = send(&door, &request(Version::V2_1, vec![unknown]));
    assert_eq!(reasons(&response), [Some(ResultReason::InvalidField)]);
}

/// The profiles of the operations are said over the TLS the profiles ask for,
/// and over no other; those of JSON and XML, if there is where to speak them.
#[test]
fn query_says_the_profiles_when_the_door_is_the_one_they_ask_for() {
    use ProfileName::{BaselineServer, JsonServer, XmlServer};
    for (basic_suite, https, expected) in [
        (true, false, &[BaselineServer][..]),
        (true, true, &[BaselineServer, JsonServer, XmlServer]),
        (false, true, &[]),
        (false, false, &[]),
    ] {
        let (mut door, _) = stubbed();
        door.0.basic_suite = basic_suite;
        door.0.https = https;
        for version in Version::ALL {
            let ask = query(version, &[QueryFunction::QueryProfiles]);
            let response = send(&door, &request(version, vec![ask]));
            let payload = response.batch_items[0].payload.clone().unwrap();
            let answer = QueryResponse::decode(&payload, version).unwrap();
            let said = answer.profile_information.iter().map(|profile| {
                let version = profile.profile_version.unwrap();
                (profile.profile_name, version.major, version.minor)
            });
            let expected = expected
                .iter()
                .flat_map(|name| [((*name).into(), 2, 0), ((*name).into(), 2, 1)]);
            assert_eq!(said.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
        }
    }
}

#[test]
fn interop_and_log_succeed() {
    let door = door();
    for version in Version::ALL {
        let interop = InteropRequest {
            interop_function: kmipkit::spec::InteropFunction::Begin.into(),
            interop_identifier: "BL-M-1".to_owned(),
        };
        let log = LogRequest {
            log_message: "a line\nand another".to_owned(),
        };
        let items = vec![
            RequestBatchItem::new(Operation::Interop, interop.encode(version).unwrap()),
            RequestBatchItem::new(Operation::Log, log.encode(version).unwrap()),
        ];
        let response = send(&door, &request(version, items));
        assert_eq!(reasons(&response), [None, None]);
        assert_eq!(response.batch_items[1].payload, Some(Vec::new()));
    }
}

#[test]
fn what_is_not_written_is_denied_whatever_the_server_can_do() {
    let door = door();
    for version in Version::ALL {
        // An operation the server performs, one it does not, and one KMIP
        // does not have: the same answer, which says nothing of which.
        for operation in [
            Operation::Query.into(),
            Operation::Create.into(),
            Enumerated::Unknown(0x8000_0001),
        ] {
            let request = request(version, vec![RequestBatchItem::new(operation, Vec::new())]);
            let response = answer_to(&door, "nobody", &bytes(&request));
            assert_eq!(reasons(&response), [Some(ResultReason::PermissionDenied)]);
        }
    }
}

#[test]
fn a_version_that_is_not_spoken_gets_an_error_in_the_nearest_one() {
    let door = door();
    // KMIP 1.x is answered, in 2.0, and the connection stays: decision 0013.
    for (asked, answered) in [
        ((1, 0), Version::V2_0),
        ((1, 4), Version::V2_0),
        ((2, 7), Version::V2_1),
        ((3, 1), Version::V3_0),
        ((9, 0), Version::V3_0),
        ((0, 0), Version::V2_0),
        ((-1, 0), Version::V2_0),
    ] {
        let response = answer_to(&door, "lab", &of_version(asked.0, asked.1));
        assert_eq!(response.header.version, answered, "{asked:?}");
        assert_eq!(refusal(&response), ResultReason::UnsupportedProtocolVersion);
    }
}

#[test]
fn what_is_not_a_request_is_refused_and_never_a_panic() {
    let door = door();
    let good = request(Version::V2_1, vec![item(Operation::DiscoverVersions)]);
    let good_bytes = bytes(&good);
    let refused = |request: &[u8]| refusal(&answer_to(&door, "lab", request));
    let invalid = ResultReason::InvalidMessage;
    // Nothing, noise, and a message cut at every length.
    assert_eq!(refused(b""), invalid);
    assert_eq!(refused(&[0xFF; 64]), invalid);
    for length in 0..good_bytes.len() {
        assert_eq!(refused(&good_bytes[..length]), invalid, "cut at {length}");
    }
    // A length that lies, in the message and inside it.
    for offset in [4, 12, 20] {
        for length in [0, 1, 7, 0x7FFF_FFFF, 0xFFFF_FFFF_u32] {
            let mut lying = good_bytes.clone();
            lying[offset..offset + 4].copy_from_slice(&length.to_be_bytes());
            assert_eq!(refused(&lying), invalid, "length {length} at {offset}");
        }
    }
    // A response, where a request goes.
    let response = door.respond(&who("lab"), &good_bytes);
    assert_eq!(refused(&response), invalid);
    // A *Batch Count* that is not the number of items.
    for count in [0, 2, -1, i32::MAX] {
        let mut tree = good.encode().unwrap();
        at(&mut tree, &[Tag::RequestHeader, Tag::BatchCount]).value = Value::Integer(count);
        let answer = answer_to(&door, "lab", &ttlv::encode(&tree).unwrap());
        assert_eq!(refusal(&answer), invalid, "count {count}");
        assert_eq!(answer.header.version, Version::V2_1);
    }
    // No items at all.
    let mut tree = good.encode().unwrap();
    if let Value::Structure(children) = &mut tree.value {
        children.truncate(1);
    }
    at(&mut tree, &[Tag::RequestHeader, Tag::BatchCount]).value = Value::Integer(0);
    assert_eq!(refused(&ttlv::encode(&tree).unwrap()), invalid);
}

#[test]
fn what_kmip_3_0_dropped_is_refused_in_3_0() {
    // KMIP 3.0, sections 8.1.2 and 8.1.3: no *Batch Count*, *Batch Order
    // Option* or *Unique Batch Item ID*.
    let door = door();
    let good = request(Version::V3_0, vec![item(Operation::DiscoverVersions)]);
    for (field, value) in [
        (Tag::BatchCount, Value::Integer(1)),
        (Tag::BatchOrderOption, Value::Boolean(true)),
    ] {
        let mut tree = good.encode().unwrap();
        if let Value::Structure(header) = &mut at(&mut tree, &[Tag::RequestHeader]).value {
            header.push(Ttlv::new(field, value));
        }
        let answer = answer_to(&door, "lab", &ttlv::encode(&tree).unwrap());
        assert_eq!(refusal(&answer), ResultReason::InvalidMessage);
        assert_eq!(answer.header.version, Version::V3_0);
    }
    let mut tree = good.encode().unwrap();
    if let Value::Structure(item) = &mut at(&mut tree, &[Tag::BatchItem]).value {
        item.insert(
            1,
            Ttlv::new(Tag::UniqueBatchItemId, Value::ByteString(vec![1])),
        );
    }
    let answer = answer_to(&door, "lab", &ttlv::encode(&tree).unwrap());
    assert_eq!(refusal(&answer), ResultReason::InvalidMessage);
    // And its responses have none of the three.
    let response = door.respond(&who("lab"), &bytes(&good));
    let mut tree = ttlv::decode(&response).unwrap();
    assert!(
        tree.child(Tag::ResponseHeader)
            .unwrap()
            .child(Tag::BatchCount)
            .is_none()
    );
    assert!(
        at(&mut tree, &[Tag::BatchItem])
            .child(Tag::UniqueBatchItemId)
            .is_none()
    );
    // KMIP 2.x has them: the count in the header, and an identifier per
    // item of a batch, or the request is not valid (KMIP 2.1, sections 9.5
    // and 9.21).
    for version in [Version::V2_0, Version::V2_1] {
        let mut several = request(
            version,
            vec![item(Operation::Query), item(Operation::Query)],
        );
        let response = door.respond(&who("lab"), &bytes(&several));
        let tree = ttlv::decode(&response).unwrap();
        let count = tree
            .child(Tag::ResponseHeader)
            .unwrap()
            .child(Tag::BatchCount);
        assert_eq!(count.unwrap().value, Value::Integer(2));
        several.batch_items[1].unique_batch_item_id = None;
        let mut tree = RequestMessage::new(version, vec![item(Operation::Query)])
            .encode()
            .unwrap();
        if let Value::Structure(children) = &mut tree.value {
            children.push(children[1].clone());
        }
        at(&mut tree, &[Tag::RequestHeader, Tag::BatchCount]).value = Value::Integer(2);
        let answer = answer_to(&door, "lab", &ttlv::encode(&tree).unwrap());
        assert_eq!(refusal(&answer), ResultReason::InvalidMessage);
    }
}

#[test]
fn the_limits_of_a_request_are_kept() {
    let door = door();
    let limit = ResultReason::ServerLimitExceeded;
    for version in Version::ALL {
        // Nine items where eight are the most.
        let many = request(version, vec![item(Operation::DiscoverVersions); 9]);
        let answer = send(&door, &many);
        assert_eq!(refusal(&answer), limit);
        let eight = request(version, vec![item(Operation::DiscoverVersions); 8]);
        assert_eq!(send(&door, &eight).batch_items.len(), 8);
    }
    // Structures nested deeper than 32.
    let mut deep = Ttlv::structure(Tag::RequestPayload, Vec::new());
    for _ in 0..40 {
        deep = Ttlv::structure(Tag::RequestPayload, vec![deep]);
    }
    let deep = ttlv::encode(&deep).unwrap();
    assert_eq!(refusal(&answer_to(&door, "lab", &deep)), limit);
    // More bytes than 64 KiB, whether the connection reads them or not.
    let large = vec![0; 64 * 1024 + 1];
    assert_eq!(refusal(&answer_to(&door, "lab", &large)), limit);
    let mut header = [0x42, 0x00, 0x78, 0x01, 0, 0, 0, 0];
    header[4..].copy_from_slice(&(64 * 1024_u32).to_be_bytes());
    let error = ttlv::message_length(&header, &door.0.limits).unwrap_err();
    let unread = door.0.refuse_unread(&error);
    let unread = ResponseMessage::decode(&ttlv::decode(&unread).unwrap()).unwrap();
    assert_eq!(refusal(&unread), limit);
    assert!(unread.header.server_correlation_value.is_some());
}

#[test]
fn a_batch_is_performed_in_order_and_each_item_keeps_its_identifier() {
    let (door, _) = stubbed();
    for version in Version::ALL {
        let operations = [
            Operation::Query,
            Operation::Create,
            Operation::DiscoverVersions,
        ];
        let mut batch = request(version, operations.map(item).to_vec());
        // Told that any order will do, the server keeps this one.
        if Tag::BatchOrderOption.is_defined_in(version) {
            batch.header.batch_order_option = Some(false);
        }
        let response = send(&door, &batch);
        assert_eq!(reasons(&response), [None, None, None]);
        for (asked, answered) in batch.batch_items.iter().zip(&response.batch_items) {
            assert_eq!(answered.operation, Some(asked.operation));
            assert_eq!(answered.unique_batch_item_id, asked.unique_batch_item_id);
        }
    }
}

#[test]
fn a_failure_stops_the_batch_unless_told_to_continue() {
    let (door, _) = stubbed();
    for version in Version::ALL {
        let operations = [Operation::Query, Operation::Destroy, Operation::Query];
        let failed = Some(ResultReason::GeneralFailure);
        // *Stop*, said or not: the third item is not performed and has no
        // response.
        for option in [None, Some(BatchErrorContinuationOption::Stop)] {
            let mut batch = request(version, operations.map(item).to_vec());
            batch.header.batch_error_continuation_option = option.map(Into::into);
            assert_eq!(reasons(&send(&door, &batch)), [None, failed]);
        }
        let mut batch = request(version, operations.map(item).to_vec());
        batch.header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Continue.into());
        let response = send(&door, &batch);
        assert_eq!(reasons(&response), [None, failed, None]);
        assert_eq!(
            response.batch_items[2].unique_batch_item_id,
            batch.batch_items[2].unique_batch_item_id
        );
    }
}

#[test]
fn undo_is_refused_and_nothing_is_performed() {
    let (door, stub) = stubbed();
    for version in Version::ALL {
        let mut batch = request(version, vec![item(Operation::Create), item(Operation::Get)]);
        batch.header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Undo.into());
        let response = send(&door, &batch);
        let refused = Some(ResultReason::FeatureNotSupported);
        assert_eq!(reasons(&response), [refused, refused]);
        assert_eq!(
            response.batch_items[1].operation,
            Some(Operation::Get.into())
        );
        assert_eq!(
            response.batch_items[1].unique_batch_item_id,
            batch.batch_items[1].unique_batch_item_id
        );
    }
    assert_eq!(stub.made.load(Ordering::Relaxed), 0);
}

#[test]
fn what_a_header_asks_for_and_the_server_does_not_do_is_refused() {
    let (door, stub) = stubbed();
    for version in Version::ALL {
        let mut with_password = request(version, vec![item(Operation::Create)]);
        with_password.header.credentials = vec![Credential::UsernameAndPassword {
            username: "someone".to_owned(),
            password: Some("its password".into()),
        }];
        let response = send(&door, &with_password);
        assert_eq!(
            reasons(&response),
            [Some(ResultReason::AuthenticationNotSuccessful)]
        );
        assert!(!format!("{response:?}").contains("its password"));

        let mut asynchronous = request(version, vec![item(Operation::Create)]);
        asynchronous.header.asynchronous_indicator = Some(AsynchronousIndicator::Mandatory.into());
        let response = send(&door, &asynchronous);
        assert_eq!(
            reasons(&response),
            [Some(ResultReason::FeatureNotSupported)]
        );
        asynchronous.header.asynchronous_indicator = Some(AsynchronousIndicator::Optional.into());
        asynchronous.batch_items[0].operation = Operation::Query.into();
        assert_eq!(reasons(&send(&door, &asynchronous)), [None]);

        // A value this server does not know is not taken for another.
        let invalid = [Some(ResultReason::InvalidField)];
        let mut unknown = request(version, vec![item(Operation::Create)]);
        unknown.header.asynchronous_indicator = Some(Enumerated::Unknown(0x8000_0001));
        assert_eq!(reasons(&send(&door, &unknown)), invalid);
        let mut unknown = request(version, vec![item(Operation::Create)]);
        unknown.header.batch_error_continuation_option = Some(Enumerated::Unknown(0x8000_0001));
        assert_eq!(reasons(&send(&door, &unknown)), invalid);

        let extension = |critical| MessageExtension {
            vendor_identification: "someone".to_owned(),
            criticality_indicator: critical,
            vendor_extension: Vec::new(),
        };
        // KMIP 2.1, section 9.13: a critical extension that is not
        // understood rejects the entire message, wherever it is.
        let mut extended = request(
            version,
            vec![item(Operation::Create), item(Operation::Query)],
        );
        extended.batch_items[1].message_extensions = vec![extension(false)];
        assert_eq!(reasons(&send(&door, &extended)), [None, None]);
        extended.batch_items[1].message_extensions = vec![extension(true)];
        let unknown = Some(ResultReason::UnknownMessageExtension);
        assert_eq!(reasons(&send(&door, &extended)), [unknown, unknown]);
    }
    // The one batch that was not refused, in each version.
    assert_eq!(stub.made.load(Ordering::Relaxed), 3);
}

#[test]
fn the_placeholder_goes_from_one_item_to_the_next_and_not_to_the_next_request() {
    let (door, stub) = stubbed();
    for version in Version::ALL {
        stub.found.lock().unwrap().clear();
        let operations = [
            Operation::Get,
            Operation::Create,
            Operation::Get,
            Operation::Create,
            Operation::Get,
        ];
        let mut batch = request(version, operations.map(item).to_vec());
        batch.header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Continue.into());
        let response = send(&door, &batch);
        let missing = Some(ResultReason::ObjectNotFound);
        assert_eq!(reasons(&response), [missing, None, None, None, None]);
        // The request after it starts with none (KMIP 2.1, section 6.1).
        let response = send(&door, &request(version, vec![item(Operation::Get)]));
        assert_eq!(reasons(&response), [missing]);
        let found = stub.found.lock().unwrap();
        assert_eq!(found[0], None);
        assert!(found[1].is_some() && found[2].is_some());
        assert_ne!(
            found[1], found[2],
            "the second Create replaces what the first left"
        );
        assert_eq!(found[3], None);
    }
}

#[test]
fn a_response_is_never_larger_than_the_client_asked() {
    let door = door();
    let too_large = Some(ResultReason::ResponseTooLarge);
    for version in Version::ALL {
        let all: Vec<_> = QueryFunction::ENTRIES
            .iter()
            .filter(|entry| entry.item.is_defined_in(version))
            .map(|entry| entry.item)
            .collect();
        let mut asked = request(version, vec![query(version, &all)]);
        let whole = door.respond(&who("lab"), &bytes(&asked)).len();
        // One byte less than it needs: the item fails, with its operation.
        asked.header.maximum_response_size = Some(whole as i32 - 1);
        let response = send(&door, &asked);
        assert_eq!(reasons(&response), [too_large]);
        assert_eq!(
            response.batch_items[0].operation,
            Some(Operation::Query.into())
        );
        // Exactly what it needs.
        asked.header.maximum_response_size = Some(whole as i32);
        assert_eq!(reasons(&send(&door, &asked)), [None]);
        assert_eq!(door.respond(&who("lab"), &bytes(&asked)).len(), whole);

        // In a batch, only the item that does not fit fails, and the batch
        // stops there, or goes on if told to.
        let log = LogRequest {
            log_message: "small".to_owned(),
        };
        let small = RequestBatchItem::new(Operation::Log, log.encode(version).unwrap());
        let mut batch = request(version, vec![small.clone(), query(version, &all)]);
        let two = door.respond(&who("lab"), &bytes(&batch)).len() as i32;
        batch = request(version, vec![small.clone(), query(version, &all), small]);
        batch.header.maximum_response_size = Some(two - 1);
        assert_eq!(reasons(&send(&door, &batch)), [None, too_large]);
        batch.header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Continue.into());
        assert_eq!(reasons(&send(&door, &batch)), [None, too_large, None]);
        assert!(door.respond(&who("lab"), &bytes(&batch)).len() < two as usize);
        // A failure that does not fit with its message goes without it.
        asked.header.maximum_response_size = Some(whole as i32 - 1);
        let with = door.respond(&who("lab"), &bytes(&asked)).len();
        asked.header.maximum_response_size = Some(with as i32 - 1);
        let response = send(&door, &asked);
        assert_eq!(reasons(&response), [too_large]);
        assert_eq!(response.batch_items[0].result_message, None);
        assert!(door.respond(&who("lab"), &bytes(&asked)).len() < with);
        // A size not even that fits in: the failure is all there is to say,
        // and the batch ends with it, told to continue or not.
        for size in [0, -1, i32::MIN, 64] {
            batch.header.maximum_response_size = Some(size);
            let response = send(&door, &batch);
            assert_eq!(reasons(&response), [too_large]);
            assert_eq!(response.batch_items[0].result_message, None);
        }

        // Nor than this server answers, whatever the client asks.
        let mut short = responder(Box::new(NoOperations));
        short.0.max_response_bytes = two as usize - 1;
        for size in [None, Some(i32::MAX)] {
            batch.header.maximum_response_size = size;
            assert_eq!(reasons(&send(&short, &batch)), [None, too_large, None]);
        }
    }
}

/// A small generator of numbers, the same on every run: xorshift64.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below.max(1) as u64) as usize
    }
}

#[test]
fn requests_damaged_at_random_are_always_answered() {
    let (door, _) = stubbed();
    let mut seeds = Vec::new();
    for version in Version::ALL {
        let all = [
            QueryFunction::QueryOperations,
            QueryFunction::QueryCapabilities,
        ];
        let operations = [Operation::Create, Operation::Get, Operation::Destroy];
        let mut items = operations.map(item).to_vec();
        items.push(query(version, &all));
        let mut batch = request(version, items);
        batch.header.maximum_response_size = Some(4096);
        batch.header.client_correlation_value = Some("a test".to_owned());
        batch.header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Continue.into());
        seeds.push(bytes(&batch));
        seeds.push(bytes(&request(
            version,
            vec![item(Operation::DiscoverVersions)],
        )));
    }
    let mut numbers = Numbers(0x2545_F491_4F6C_DD1D);
    for round in 0..20_000 {
        let mut damaged = seeds[round % seeds.len()].clone();
        for _ in 0..=numbers.next(4) {
            let at = numbers.next(damaged.len());
            match numbers.next(6) {
                0 => damaged.truncate(at),
                1 => damaged.extend_from_within(at..),
                2 if !damaged.is_empty() => damaged[at] ^= 1 << numbers.next(8),
                3 if !damaged.is_empty() => damaged[at] = numbers.next(256) as u8,
                // A length, where lengths are: the second half of a header.
                4 if damaged.len() >= 8 => {
                    let header = at / 8 * 8 % (damaged.len() - 7);
                    let length = (numbers.next(1 << 20) as u32).to_be_bytes();
                    damaged[header + 4..header + 8].copy_from_slice(&length);
                }
                _ => damaged.insert(at, numbers.next(256) as u8),
            }
        }
        // `answer_to` fails the test unless the response is one.
        let response = answer_to(&door, "lab", &damaged);
        assert!(!response.batch_items.is_empty());
    }
}

/// Keeps who each line of the audit trail is of.
#[derive(Default)]
struct Audited(Mutex<Vec<(Option<String>, bool)>>, InMemory);

impl Operations for &'static Audited {
    fn list(&self) -> &[Operation] {
        &[Operation::Create]
    }

    fn perform(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.audit(call, None).map(|()| Vec::new())
    }

    fn audit(&self, call: &Call<'_>, refused: Option<&Refusal>) -> Result<(), Refusal> {
        let line = (call.user.map(str::to_owned), refused.is_none());
        self.0.lock().unwrap().push(line);
        Ok(())
    }

    fn tickets<'a>(&'a self, _: &'a str) -> Option<Box<dyn TicketKeeper + 'a>> {
        Some(Box::new(&self.1))
    }
}

fn with_user(version: Version, operation: Operation, user: &str, password: &str) -> RequestMessage {
    let mut request = request(version, vec![item(operation)]);
    request.header.credentials = vec![Credential::UsernameAndPassword {
        username: user.to_owned(),
        password: Some(password.into()),
    }];
    request
}

/// Every row of the table of decision 0062, point 7.
#[test]
fn a_client_with_users_is_asked_for_one_and_its_password() {
    let audited: &'static Audited = Box::leak(Box::default());
    let mut door = responder(Box::new(audited));
    let now = Arc::new(Mutex::new(Instant::now()));
    let clock = Arc::clone(&now);
    let clock = move || *clock.lock().unwrap();
    door.0.guard = Guard::new(2, Duration::from_secs(60))
        .unwrap()
        .with_clock(clock);
    let hash = |password: &str| PasswordHash::with(password, 2).unwrap();
    let clients = &mut door.1.clients;
    clients.add_user("lab", "ana", hash("that of ana")).unwrap();
    clients.add_user("other", "bo", hash("that of bo")).unwrap();
    assert!(clients.add_user("lab", "ana", hash("another")).is_err());
    assert!(
        clients
            .add_user("lab", UNKNOWN_USER, hash("another"))
            .is_err()
    );

    let last = || audited.0.lock().unwrap().pop().unwrap();
    let not_authenticated = [Some(ResultReason::AuthenticationNotSuccessful)];
    for version in Version::ALL {
        let ask = |user: &str, password: &str| {
            let response = send(
                &door,
                &with_user(version, Operation::Create, user, password),
            );
            let said = response.batch_items[0].result_message.clone();
            (reasons(&response), said)
        };
        assert_eq!(ask("ana", "that of ana").0, [None]);
        assert_eq!(last(), (Some("ana".to_owned()), true));
        // A wrong password, one of another user, a user of another client, and
        // one that is not there: the same answer, and what was sent for a name
        // is not written.
        let wrong = ask("ana", "wrong");
        assert_eq!(wrong.0, not_authenticated);
        assert_eq!(last(), (Some("ana".to_owned()), false));
        for (user, password) in [("bo", "that of bo"), ("my password", "x"), ("", "")] {
            assert_eq!(ask(user, password), wrong);
            assert_eq!(last(), (Some(UNKNOWN_USER.to_owned()), false));
        }
        // After too many the right one gets the same, until the time passes.
        ask("ana", "wrong");
        assert_eq!(ask("ana", "wrong"), wrong);
        assert_eq!(ask("ana", "that of ana"), wrong);
        *now.lock().unwrap() += Duration::from_secs(1);
        assert_eq!(ask("ana", "that of ana").0, [None]);

        // No credential: only questions about the server are answered.
        let none = |items: Vec<_>| reasons(&send(&door, &request(version, items)));
        assert_eq!(none(vec![item(Operation::Query)]), [None]);
        assert_eq!(none(vec![item(Operation::DiscoverVersions)]), [None]);
        assert_eq!(none(vec![item(Operation::Create)]), not_authenticated);
        assert_eq!(last(), (None, false));
        let both = none(vec![item(Operation::Query), item(Operation::Create)]);
        assert_eq!(both, [not_authenticated[0]; 2]);
        // A question with a wrong password is refused all the same.
        let query = with_user(version, Operation::Query, "ana", "wrong");
        assert_eq!(reasons(&send(&door, &query)), not_authenticated);

        // Another kind, with the right one or without it, and two at once.
        let right = with_user(version, Operation::Create, "ana", "that of ana");
        let device = Credential::Device {
            device_serial_number: Some("1".to_owned()),
            password: Some("that of ana".into()),
            device_identifier: None,
            network_identifier: None,
            machine_identifier: None,
            media_identifier: None,
        };
        let user = right.header.credentials[0].clone();
        let several = [
            vec![device.clone()],
            vec![user.clone(), device],
            vec![user.clone(), user],
        ];
        for credentials in several {
            let mut asked = right.clone();
            asked.header.credentials = credentials;
            assert_eq!(reasons(&send(&door, &asked)), not_authenticated);
        }
        // A password that is not there is a wrong one.
        let mut asked = right.clone();
        asked.header.credentials = vec![Credential::UsernameAndPassword {
            username: "ana".to_owned(),
            password: None,
        }];
        assert_eq!(reasons(&send(&door, &asked)), not_authenticated);
        assert_eq!(reasons(&send(&door, &right)), [None]);

        // Nor with the certificate of a client that has no users.
        let elsewhere = answer_to(&door, "nobody", &bytes(&right));
        assert_eq!(reasons(&elsewhere), not_authenticated);

        // The client `other` may ask for nothing: its user does not change it.
        let other = with_user(version, Operation::Create, "bo", "that of bo");
        let other = answer_to(&door, "other", &bytes(&other));
        assert_eq!(reasons(&other), [Some(ResultReason::PermissionDenied)]);
    }
}

/// Asks for a ticket of so many requests, with this credential or none.
fn log_in(door: &Front, version: Version, with: Option<Credential>, count: i32) -> Ticket {
    let login = LoginRequest {
        request_count: Some(count),
        ..LoginRequest::default()
    };
    let login = RequestBatchItem::new(Operation::Login, login.encode(version).unwrap());
    let mut asked = request(version, vec![login]);
    asked.header.credentials = with.into_iter().collect();
    let answered = send(door, &asked).batch_items.remove(0);
    let payload = answered.payload.expect("a ticket");
    LoginResponse::decode(&payload, version).unwrap().ticket
}

fn with_ticket(version: Version, item: RequestBatchItem, ticket: &Ticket) -> RequestMessage {
    let mut request = request(version, vec![item]);
    request.header.credentials = vec![Credential::Ticket(ticket.clone())];
    request
}

fn log_out(version: Version, ticket: &Ticket) -> RequestBatchItem {
    let logout = LogoutRequest {
        ticket: ticket.clone(),
    };
    RequestBatchItem::new(Operation::Logout, logout.encode(version).unwrap())
}

/// The test cases TC-LOGIN-1 to 3, in the three versions.
#[test]
fn a_ticket_is_good_for_its_requests_until_somebody_logs_out() {
    let door = door();
    for version in Version::ALL {
        let ask = |item, ticket| reasons(&send(&door, &with_ticket(version, item, ticket)));
        let query = || item(Operation::Query);
        let ticket = log_in(&door, version, None, 3);
        let other = log_in(&door, version, None, 9);
        assert_eq!(ask(query(), &ticket), [None]);
        assert_eq!(ask(log_out(version, &ticket), &ticket), [None]);
        let over = [Some(ResultReason::InvalidTicket)];
        assert_eq!(ask(query(), &ticket), over);
        assert_eq!(ask(log_out(version, &ticket), &other), over);
        assert_eq!(ask(query(), &other), [None]);

        let ticket = log_in(&door, version, None, 2);
        assert_eq!(ask(query(), &ticket), [None]);
        assert_eq!(ask(query(), &ticket), [None]);
        let spent = [Some(ResultReason::UsageLimitExceeded)];
        assert_eq!(ask(query(), &ticket), spent);
    }
}

/// A ticket is of who logged in, and of nobody else.
#[test]
fn a_ticket_stands_for_its_user_and_its_password_and_for_nothing_else() {
    let audited: &'static Audited = Box::leak(Box::default());
    let mut door = responder(Box::new(audited));
    let hash = |password: &str| PasswordHash::with(password, 2).unwrap();
    let ana = hash("that of ana");
    door.1.clients.add_user("lab", "ana", ana.clone()).unwrap();
    let password = |password: &str| Credential::UsernameAndPassword {
        username: "ana".to_owned(),
        password: Some(password.into()),
    };
    let last = || audited.0.lock().unwrap().pop().unwrap();
    let (version, right) = (Version::V2_1, Some(password("that of ana")));
    let bad = [Some(ResultReason::InvalidTicket)];

    let ticket = log_in(&door, version, right.clone(), 100);
    let create = with_ticket(version, item(Operation::Create), &ticket);
    assert_eq!(reasons(&send(&door, &create)), [None]);
    assert_eq!(last(), (Some("ana".to_owned()), true));
    // It gives no other: it would never end.
    let again = with_ticket(version, item(Operation::Login), &ticket);
    let denied = [Some(ResultReason::PermissionDenied)];
    assert_eq!(reasons(&send(&door, &again)), denied);
    // Nor a connection the server tells of changes, which would outlive it.
    let turn = SetEndpointRoleRequest {
        endpoint_role: EndpointRole::Server.into(),
    };
    let turn = turn.encode(version).unwrap();
    let turn = RequestBatchItem::new(Operation::SetEndpointRole, turn);
    let listens = with_ticket(version, turn, &ticket);
    assert_eq!(reasons(&send(&door, &listens)), denied);
    // Not beside a password, nor on another certificate, nor for a client that
    // did not log in.
    let mut both = create.clone();
    both.header.credentials.push(password("that of ana"));
    let not_authenticated = [Some(ResultReason::AuthenticationNotSuccessful)];
    assert_eq!(reasons(&send(&door, &both)), not_authenticated);
    let another = Client::new("lab", [1; 32], "", "");
    let on = |client: &Client| {
        let answer = door.respond(client, &bytes(&create));
        ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap()
    };
    assert_eq!(reasons(&on(&another)), bad);
    assert_eq!(reasons(&on(&who("nobody"))), bad);

    // The file is read again. With the user as it was it goes on, with another
    // password it does not, nor with no such user, nor with no users at all.
    let known = |users: &[(&str, &PasswordHash)]| {
        let mut clients = Clients::default();
        for (name, hash) in users {
            clients.add_user("lab", *name, (*hash).clone()).unwrap();
        }
        clients
    };
    let new = hash("that of ana");
    let bo = hash("that of bo");
    let mut then = |users: &[(&str, &PasswordHash)]| {
        door.1.clients = known(users);
        reasons(&send(&door, &create))
    };
    assert_eq!(then(&[("ana", &ana), ("bo", &bo)]), [None]);
    assert_eq!(then(&[("ana", &new)]), bad);
    assert_eq!(then(&[("bo", &ana)]), bad);
    assert_eq!(then(&[]), bad);
    assert_eq!(then(&[("ana", &ana)]), [None]);
}

/// One of a client that has no users is not a way in once it has them.
#[test]
fn a_ticket_of_a_client_with_no_users_is_of_no_user() {
    let mut door = door();
    let ticket = log_in(&door, Version::V3_0, None, 9);
    let query = with_ticket(Version::V3_0, item(Operation::Query), &ticket);
    assert_eq!(reasons(&send(&door, &query)), [None]);
    let hash = PasswordHash::with("that of ana", 1).unwrap();
    door.1.clients.add_user("lab", "ana", hash).unwrap();
    let bad = [Some(ResultReason::InvalidTicket)];
    assert_eq!(reasons(&send(&door, &query)), bad);
}

/// As whoever guesses a password: and whoever has logged in does not wait for
/// the tickets a server that stopped had given.
#[test]
fn whoever_guesses_a_ticket_waits() {
    let mut door = door();
    let now = Arc::new(Mutex::new(Instant::now()));
    let clock = Arc::clone(&now);
    let guard = Guard::new(2, Duration::from_secs(60)).unwrap();
    door.0.guard = guard.with_clock(move || *clock.lock().unwrap());
    let version = Version::V3_0;
    let ticket = log_in(&door, version, None, 100);
    let guess = Ticket {
        ticket_value: vec![0; 32].into(),
        ..ticket.clone()
    };
    let ask = |ticket| {
        let query = with_ticket(version, item(Operation::Query), ticket);
        reasons(&send(&door, &query))
    };
    let bad = [Some(ResultReason::InvalidTicket)];
    for _ in 0..3 {
        assert_eq!(ask(&guess), bad);
    }
    assert_eq!(ask(&ticket), bad);
    *now.lock().unwrap() += Duration::from_secs(1);
    assert_eq!(ask(&ticket), [None]);
    // One that is over is no guess.
    let over = log_in(&door, version, None, 1);
    let query = with_ticket(version, log_out(version, &over), &ticket);
    assert_eq!(reasons(&send(&door, &query)), [None]);
    for _ in 0..5 {
        assert_eq!(ask(&over), bad);
    }
    assert_eq!(ask(&ticket), [None]);
    // Those of a catalogue that was restored are ones the server never gave.
    for _ in 0..4 {
        assert_eq!(ask(&guess), bad);
    }
    let new = log_in(&door, version, None, 1);
    assert_eq!(ask(&new), [None]);
}

#[test]
fn ping_and_get_constraints_say_nothing_and_need_their_permission() {
    let door = door();
    for version in [Version::V2_1, Version::V3_0] {
        for operation in [Operation::Ping, Operation::GetConstraints] {
            let asked = request(version, vec![item(operation)]);
            let answer = send(&door, &asked);
            assert_eq!(reasons(&answer), [None]);
            let payload = answer.batch_items[0].payload.as_ref();
            assert!(payload.is_none_or(Vec::is_empty));
            let denied = answer_to(&door, "nobody", &bytes(&asked));
            assert_eq!(reasons(&denied), [Some(ResultReason::PermissionDenied)]);
        }
    }
}

/// KMIP 3.0, section 7.9: a client that is asked for a password is told so.
#[test]
fn query_says_which_credential_is_taken() {
    let mut door = door();
    let mut asked = request(Version::V3_0, vec![item(Operation::Query)]);
    let query = QueryRequest {
        query_functions: vec![QueryFunction::QueryCredentialInformation.into()],
        ..QueryRequest::default()
    };
    asked.batch_items[0].payload = query.encode(Version::V3_0).unwrap();
    let said = |door: &Front| {
        let payload = send(door, &asked).batch_items.remove(0).payload.unwrap();
        let response = QueryResponse::decode(&payload, Version::V3_0).unwrap();
        response.credential_information
    };
    let ticket = Enumerated::Known(CredentialType::Ticket);
    assert_eq!(said(&door).unwrap().credential_types, [ticket]);
    let hash = PasswordHash::with("that of ana", 1).unwrap();
    door.1.clients.add_user("lab", "ana", hash).unwrap();
    let types = said(&door).unwrap().credential_types;
    let password = Enumerated::Known(CredentialType::UsernameAndPassword);
    assert_eq!(types, [password, ticket]);
}

#[test]
fn an_item_is_counted_as_it_is_answered_and_nothing_a_client_writes_is_a_name() {
    let (front, _) = stubbed();
    let of = |version, operation| request(version, vec![item(operation)]);
    send(&front, &of(Version::V2_1, Operation::Create));
    send(&front, &of(Version::V2_1, Operation::Get));
    // The batch stops at the second: the third has no answer.
    let operations = [Operation::Create, Operation::Destroy, Operation::Create];
    send(
        &front,
        &request(Version::V2_1, operations.map(item).to_vec()),
    );
    answer_to(
        &front,
        "nobody",
        &bytes(&of(Version::V3_0, Operation::Create)),
    );
    // Refused whole, each of its items.
    let mut mandatory = request(Version::V2_1, vec![item(Operation::Get); 2]);
    mandatory.header.asynchronous_indicator = Some(AsynchronousIndicator::Mandatory.into());
    send(&front, &mandatory);
    // What cannot be read, in the listener too, and an operation KMIP has not.
    answer_to(&front, "lab", b"a text of the client");
    let error = ttlv::decode(b"a text of the client").unwrap_err();
    front.0.refuse_unread(&error);
    let mut strange = of(Version::V2_1, Operation::Get);
    strange.batch_items[0].operation = Enumerated::from_value(0x8000_1234);
    answer_to(&front, "lab", &bytes(&strange));

    let mut counted: Vec<_> = front.0.items.results().collect();
    counted.sort_unstable();
    let expected = [
        ("Create", "PermissionDenied", 1),
        ("Create", "success", 2),
        ("Destroy", "GeneralFailure", 1),
        ("Get", "FeatureNotSupported", 2),
        ("Get", "ObjectNotFound", 1),
        ("other", "InvalidMessage", 2),
        ("other", "PermissionDenied", 1),
    ];
    assert_eq!(counted, expected);
    let last = crate::counts::BOUNDS.len();
    let timed = front
        .0
        .items
        .durations()
        .map(|(_, took)| took.up_to()[last]);
    assert_eq!(timed.sum::<u64>(), 10);
}
