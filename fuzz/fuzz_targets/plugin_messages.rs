//! What the two ends of the socket of a plugin read of each other: the
//! request of a call, in the plugin, and its answer, in the server. Whatever
//! the bytes, they are a value of the contract or an error; and an answer
//! that was read can be written, and read again.
//!
//! The input is the number of the call (`lab::asks::CALLS`), which of the two
//! it is, and the message without the five bytes before it.
#![no_main]

/// How a plugin process reads a request.
#[path = "../../contract/kmipkit-plugin-process/src/frame.rs"]
#[allow(dead_code)]
mod frame;
#[path = "../../server/kmipkit-server-core/tests/lab/mod.rs"]
mod lab;

use kmipkit_plugin_grpc::{bounded, proto};
use lab::asks::CALLS;
use libfuzzer_sys::fuzz_target;
use prost::Message;

fuzz_target!(|data: &[u8]| {
    let [call, side, message @ ..] = data else {
        return;
    };
    let asked = side % 2 == 0;
    macro_rules! calls {
        ($($call:literal: $request:ident $reply:ident,)*) => {
            match CALLS[usize::from(*call) % CALLS.len()] {
                $($call if asked => {
                    if let Ok(request) = frame::decode::<proto::$request>(message) {
                        let _ = request.read();
                    }
                })*
                // As `Messages::decode` in `kmipkit-server-grpc` does.
                $($call => {
                    let read = |message: &[u8]| {
                        bounded::<proto::$reply>(message).ok()?;
                        proto::$reply::decode(message).ok()?.read().ok()
                    };
                    if let Some(answer) = read(message) {
                        let written = proto::$reply::new(answer).expect("what was read is written");
                        read(&written.encode_to_vec()).expect("and is read again");
                    }
                })*
                // It says nothing, one way or the other.
                "Close" => {}
                other => panic!("no messages for the call {other}"),
            }
        };
    }
    calls! {
        "Greet": GreetRequest GreetReply,
        "Open": OpenRequest OpenReply,
        // Its own request says nothing.
        "Capabilities": GreetRequest CapabilitiesReply,
        "Health": HealthRequest HealthReply,
        "DescribeKey": DescribeKeyRequest DescribeKeyReply,
        "DestroyKey": DestroyKeyRequest DestroyKeyReply,
        "CreateKey": CreateKeyRequest CreateKeyReply,
        "ImportKey": ImportKeyRequest ImportKeyReply,
        "ExportKey": ExportKeyRequest ExportKeyReply,
        "SetState": SetStateRequest SetStateReply,
        "SetAttributes": SetAttributesRequest SetAttributesReply,
        "Crypt": CryptRequest CryptReply,
        "CreateKeyPair": CreateKeyPairRequest CreateKeyPairReply,
        "Sign": SignRequest SignReply,
        "Verify": VerifyRequest VerifyReply,
        "Mac": MacRequest MacReply,
        "VerifyMac": VerifyMacRequest VerifyMacReply,
        "Encapsulate": EncapsulateRequest EncapsulateReply,
        "Decapsulate": DecapsulateRequest DecapsulateReply,
        "DeriveKey": DeriveKeyRequest DeriveKeyReply,
        "JoinKey": JoinKeyRequest JoinKeyReply,
        "WrapKey": WrapKeyRequest WrapKeyReply,
        "UnwrapKey": UnwrapKeyRequest UnwrapKeyReply,
        "Random": RandomRequest RandomReply,
        "ListKeys": ListKeysRequest ListKeysReply,
        "FindKey": FindKeyRequest FindKeyReply,
        "RefreshRef": RefreshRefRequest RefreshRefReply,
    }
});
