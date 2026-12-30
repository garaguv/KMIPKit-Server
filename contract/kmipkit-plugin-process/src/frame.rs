//! A message of gRPC on HTTP/2, one way and the other: five bytes, which say
//! whether it is compressed and how long it is, and the message.
//!
//! The library has no gRPC library. A call here is one message each way, and
//! doing it by hand gives two things: a request is measured before it is kept
//! and counted before it is read, and the buffers it is put together in are
//! ours to erase.

use std::convert::Infallible;
use std::future::{Ready, ready};

use http_body_util::combinators::WithTrailers;
use http_body_util::{BodyExt, Full};
use hyper::Response;
use hyper::body::{Bytes, Incoming};
use hyper::http::{HeaderMap, HeaderValue};
use kmipkit_plugin_grpc::{MOST_ENTRIES, Reply, WireError, bounded};
use prost::Message;
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use zeroize::Zeroizing;

/// The bytes before a message.
const HEAD: usize = 5;

/// Why a call has no answer of the contract: a status of gRPC, with a text
/// that has nothing of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Status(&'static str, &'static str);

const DONE: Status = Status("0", "");
/// INVALID_ARGUMENT: nothing was called.
pub(crate) const MALFORMED: Status = Status("3", "the request cannot be read");
/// RESOURCE_EXHAUSTED: nothing was called.
pub(crate) const TOO_LARGE: Status = Status("8", "the request is too large");
/// FAILED_PRECONDITION: nothing was called.
pub(crate) const NOT_GREETED: Status = Status("9", "Greet comes first, with a version in common");
/// FAILED_PRECONDITION: nothing was called.
pub(crate) const NOT_OPEN: Status = Status("9", "the backend is not open");
/// UNIMPLEMENTED: nothing was called.
pub(crate) const NO_SUCH_CALL: Status = Status("12", "this plugin has no such call");
/// INTERNAL: the plugin did it, and cannot say so.
pub(crate) const NOT_SAID: Status = Status("13", "the answer cannot be written");

/// The answer of a call: its message, and its status after it.
pub(crate) type Answer = WithTrailers<Full<Bytes>, Ready<Option<Result<HeaderMap, Infallible>>>>;

/// Reads the one message of a request, of `largest` bytes at most. A larger
/// one is refused by its head, before there is room for it.
pub(crate) async fn read(mut body: Incoming, largest: u32) -> Result<Zeroizing<Vec<u8>>, Status> {
    let mut head = Vec::with_capacity(HEAD);
    // Of its final size when it is made: one that grows leaves copies behind.
    let mut message: Option<(Zeroizing<Vec<u8>>, usize)> = None;
    while let Some(frame) = body.frame().await {
        let Ok(mut data) = frame.map_err(|_| MALFORMED)?.into_data() else {
            break;
        };
        let missing = (HEAD - head.len()).min(data.len());
        head.extend_from_slice(&data.split_to(missing));
        if head.len() < HEAD {
            continue;
        }
        let (message, length) = match &mut message {
            Some(message) => message,
            none => {
                let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
                if head[0] != 0 {
                    // Compressed, which nobody agreed to.
                    return Err(MALFORMED);
                }
                if length > largest {
                    return Err(TOO_LARGE);
                }
                let length = length as usize;
                none.insert((Zeroizing::new(Vec::with_capacity(length)), length))
            }
        };
        if data.len() > *length - message.len() {
            return Err(MALFORMED);
        }
        message.extend_from_slice(&data);
    }
    match message {
        Some((message, length)) if message.len() == length => Ok(message),
        _ => Err(MALFORMED),
    }
}

/// The request in the bytes of a message.
pub(crate) fn decode<Q: Message + Default>(message: &[u8]) -> Result<Q, Status> {
    few_entries(message)?;
    Q::decode(message).map_err(|_| MALFORMED)
}

/// Whether [`few_entries`] looks inside this field, so many steps down.
fn may_have_lists(depth: u32, field: u32) -> bool {
    match depth {
        0 => matches!(field, 1 | 4),
        1 => matches!(field, 1 | 6 | 7),
        2 => field == 6,
        _ => false,
    }
}

/// Refuses a request with more than [`MOST_ENTRIES`] fields. An empty entry of
/// a list is 2 bytes in a message and many more in memory, so its size does
/// not bound what reading it takes.
///
/// The lists of the requests are at the top of the message, one step inside
/// the fields 1 and 4, the context and what the call takes, or in a field of that
/// one: 1, the new key of a secret that is shared, and 6 and 7, what a key block says
/// of a new key, which is in 6 of the first too. A test looks for one that is anywhere
/// else.
fn few_entries(message: &[u8]) -> Result<(), Status> {
    fn walk(mut message: &[u8], depth: u32, left: &mut usize) -> Option<()> {
        while !message.is_empty() {
            *left = left.checked_sub(1)?;
            let (field, wire) = decode_key(&mut message).ok()?;
            let has_lists = may_have_lists(depth, field);
            if !has_lists || wire != WireType::LengthDelimited {
                skip_field(wire, field, &mut message, DecodeContext::default()).ok()?;
                continue;
            }
            let length = usize::try_from(decode_varint(&mut message).ok()?).ok()?;
            let (entry, rest) = message.split_at_checked(length)?;
            // In most requests that field is a text, and then it is no list.
            if walk(entry, depth + 1, left).is_none() && (depth == 0 || *left == 0) {
                return None;
            }
            message = rest;
        }
        Some(())
    }
    walk(message, 0, &mut MOST_ENTRIES.clone()).ok_or(MALFORMED)
}

/// An answer in its frame, erased when it has been sent, but for what `h2`
/// copied of it. Or why it cannot be:
/// the server would refuse one that is larger than `largest`, or that has too
/// many entries.
pub(crate) fn encode<R: Reply>(
    reply: Result<R, WireError>,
    largest: u32,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let reply = reply.map_err(|error| error.to_string())?;
    let length = u32::try_from(reply.encoded_len()).unwrap_or(u32::MAX);
    if length > largest {
        return Err(format!("it has {length} bytes; the server takes {largest}"));
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(HEAD + length as usize));
    frame.push(0);
    frame.extend_from_slice(&length.to_be_bytes());
    reply
        .encode(&mut *frame)
        .map_err(|error| error.to_string())?;
    bounded::<R>(&frame[HEAD..]).map_err(|error| error.to_string())?;
    Ok(frame)
}

/// The response of a call.
pub(crate) fn respond(done: Result<Zeroizing<Vec<u8>>, Status>) -> Response<Answer> {
    let (frame, Status(code, why)) = match done {
        Ok(frame) => (Bytes::from_owner(frame), DONE),
        Err(status) => (Bytes::new(), status),
    };
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(code));
    trailers.insert("grpc-message", HeaderValue::from_static(why));
    let body = Full::new(frame).with_trailers(ready(Some(Ok(trailers))));
    let mut response = Response::new(body);
    let kind = HeaderValue::from_static("application/grpc");
    response.headers_mut().insert("content-type", kind);
    response
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin_grpc::proto;
    use protox::prost_reflect::{DescriptorPool, Kind};

    use super::*;

    fn pool() -> DescriptorPool {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../kmipkit-plugin-grpc/proto");
        let files = protox::compile(["plugin.proto"], [folder]).unwrap();
        DescriptorPool::from_file_descriptor_set(files).unwrap()
    }

    #[test]
    fn a_request_with_too_many_entries_is_refused_before_it_is_read() {
        // Versions with nothing in them, 2 bytes each.
        let greeting = |entries: usize| [0x0a, 0x00].repeat(entries);
        assert!(decode::<proto::GreetRequest>(&greeting(MOST_ENTRIES)).is_ok());
        let refused = decode::<proto::GreetRequest>(&greeting(MOST_ENTRIES + 1));
        assert_eq!(refused, Err(MALFORMED));
        // Names of features, inside the context.
        let mut context = vec![0x0a];
        let names = [0x2a, 0x00].repeat(MOST_ENTRIES);
        prost::encoding::encode_varint(names.len() as u64, &mut context);
        context.extend(names);
        assert_eq!(decode::<proto::FindKeyRequest>(&context), Err(MALFORMED));
        // Ways of use, inside the key that a shared secret is going to be.
        let inside = |number: u32, message: &[u8]| {
            let mut whole = Vec::new();
            prost::encoding::encode_key(number, WireType::LengthDelimited, &mut whole);
            prost::encoding::encode_varint(message.len() as u64, &mut whole);
            whole.extend(message);
            whole
        };
        let shares = |ways: usize| inside(4, &inside(1, &inside(5, &[]).repeat(ways)));
        assert!(decode::<proto::EncapsulateRequest>(&shares(MOST_ENTRIES - 2)).is_ok());
        let refused = decode::<proto::EncapsulateRequest>(&shares(MOST_ENTRIES - 1));
        assert_eq!(refused, Err(MALFORMED));
        // And what the key block of a new key has.
        let blocks = |place, count: usize| inside(4, &inside(place, &inside(5, &[]).repeat(count)));
        assert_eq!(
            decode::<proto::CreateKeyRequest>(&blocks(6, MOST_ENTRIES)),
            Err(MALFORMED)
        );
        assert_eq!(
            decode::<proto::UnwrapKeyRequest>(&blocks(7, MOST_ENTRIES)),
            Err(MALFORMED)
        );
        // A text in that place is not taken for one.
        let named = inside(4, &inside(1, b"6fa459ea-ee8a-41eb-9a03-0242ac130003"));
        assert!(decode::<proto::CreateKeyRequest>(&named).is_ok());
        // One that ends before it should.
        assert_eq!(decode::<proto::GreetRequest>(&[0x0a, 5]), Err(MALFORMED));
    }

    /// A list that a contract adds where [`few_entries`] does not look fails
    /// here.
    #[test]
    fn every_list_of_every_request_is_counted() {
        let pool = pool();
        let service = pool.get_service_by_name("kmipkit.plugin.Plugin").unwrap();
        let mut lists = 0;
        for method in service.methods() {
            for field in method.input().fields() {
                lists += usize::from(field.is_list());
                let Kind::Message(inside) = field.kind() else {
                    // Its bytes would be read as a message.
                    let read = matches!(field.number(), 1 | 4);
                    let bytes = matches!(field.kind(), Kind::String | Kind::Bytes);
                    assert!(!(read && bytes), "{}", field.full_name());
                    continue;
                };
                // With whether the walk goes there.
                let walked = may_have_lists(0, field.number());
                let mut deep: Vec<_> = inside.fields().map(|field| (field, 1, walked)).collect();
                while let Some((below, depth, walked)) = deep.pop() {
                    if below.is_list() {
                        lists += 1;
                        assert!(walked, "{}: {}", field.full_name(), below.full_name());
                    }
                    if let Kind::Message(inside) = below.kind() {
                        let walked = walked && may_have_lists(depth, below.number());
                        let fields = inside.fields();
                        deep.extend(fields.map(|field| (field, depth + 1, walked)));
                    }
                }
            }
        }
        assert!(lists > 10, "{lists}");
    }
}
