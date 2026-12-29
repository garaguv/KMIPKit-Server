//! KMIP from the console: the family `kmip` of the calls ([`calls`](super)),
//! `docs/decisions/0103-kmip-from-the-console.md`. An operation is asked for by
//! [`plain`](crate::console::plain).
//!
//! What a request may, and what of its answer may leave, is of the core
//! (`kmipkit_server_core::door::console::Kmip`): here there is no key.

use kmipkit::spec::Enumeration as _;
use serde_json::json;

#[path = "kmip/description.rs"]
mod description;

pub use description::describe_kmip;

use super::{Answered, Answers, Ask, Call, Line, May, Server};
use crate::console::plain;

/// `askKmip`: the one call whose answer may have a key.
pub const ASK_KMIP: Call<Server> = Call {
    id: plain::ASK_KMIP,
    method: "POST",
    path: "/kmip/operations/{operation}",
    query: &["version"],
    may: May::Kmip,
    line: Line::OfKmip,
    prolongs: true,
    status: 200,
    answer: Answers::Kmip(plain::ask_kmip),
};

/// `getKmip`: what whoever signed in may ask of KMIP here.
pub fn get_kmip(ask: &Ask<'_>) -> Answered {
    let (kmip, settings) = (ask.kmip(), ask.server.core.settings());
    let operations = kmip.operations().into_iter();
    let operations: Vec<_> = operations.map(|operation| operation.wire_name()).collect();
    let door = kmip.limits();
    Ok(json!({
        "client": ask.client(),
        "operations": operations,
        "secret_material": kmip.gives_secrets(),
        "defaults_are_set": settings.set_defaults,
        "limits": {
            "request_bytes": door.max_request_bytes,
            "response_bytes": door.max_response_bytes,
            "items_of_a_search": settings.locate_most,
            "attributes_of_a_search": settings.locate_most_attributes,
            "rsa_bits": settings.rsa_most_bits,
            "random_bytes": settings.random_most_bytes,
        },
    }))
}

#[cfg(test)]
#[path = "kmip/tests.rs"]
pub mod tests;
