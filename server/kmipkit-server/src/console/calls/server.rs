//! What the server is and how it is: the family `server` of the calls
//! ([`calls`](super)).

use std::sync::PoisonError;
use std::time::{Duration, SystemTime};

use kmipkit_server_core::core::Core;
use kmipkit_server_core::core::compare::Compared;
use serde_json::{Value, json};

use super::{Answered, Ask, Server};
use crate::configuration::rfc3339;
use crate::status::{Now, Reason};

/// `getStatus`: what `kmipkit-server status` says, as data.
pub fn get_status(ask: &Ask<'_>) -> Answered {
    let server = ask.server;
    let (wrong, _) = Now::ask(&server.core, &server.reload, &server.trail).wrong();
    let reasons = |all: Vec<Reason>| -> Vec<Value> {
        let each = all.into_iter();
        each.map(|Reason { code, text }| json!({ "code": code, "text": text }))
            .collect()
    };
    let (state, why) = wrong.backend;
    let restored = server.core.held_and_compared();
    let restored = restored.map(|(why, compared)| json!({ "why": why, "compared": compared }));
    let under_way = server.under_way.lock();
    Ok(json!({
        "at": rfc3339(SystemTime::now()),
        "node": node(server),
        "can_serve": wrong.cannot_serve.is_empty(),
        "cannot_serve": reasons(wrong.cannot_serve),
        "degraded": reasons(wrong.degraded),
        "backend": { "state": state, "why": why },
        "restored": restored,
        "comparison": comparison(&server.core),
        "under_way": *under_way.unwrap_or_else(PoisonError::into_inner),
    }))
}

/// `listNodes`: the nodes that PostgreSQL knows by their connections.
pub fn list_nodes(ask: &Ask<'_>) -> Answered {
    let nodes = ask.server.store.nodes()?.into_iter();
    let nodes = nodes.map(
        |node| json!({ "id": node.id, "address": node.address, "since": rfc3339(node.since) }),
    );
    Ok(json!({ "this": ask.server.node.0, "items": nodes.collect::<Vec<_>>() }))
}

/// This node: a `Node` of the contract.
fn node(server: &Server) -> Value {
    let (id, started_at) = &server.node;
    json!({ "id": id, "started_at": rfc3339(*started_at) })
}

/// The last comparison with the backend: a `Comparison` of the contract, which
/// `getComparison` answers too.
pub fn comparison(core: &Core) -> Value {
    let last = core.last_comparison();
    let ended = last.ended.map(|(ago, compared)| {
        json!({ "ended_at": rfc3339(before_now(ago)), "found": found(&compared) })
    });
    json!({
        "every_seconds": core.settings().compare_interval.as_secs(),
        "last": ended,
        "failed": last.failed,
    })
}

fn before_now(ago: Duration) -> SystemTime {
    let now = SystemTime::now();
    now.checked_sub(ago).unwrap_or(now)
}

/// What a comparison found: a `Compared` of the contract.
fn found(compared: &Compared) -> Value {
    json!({
        "objects": compared.objects,
        "listed": compared.listed,
        "gone": compared.gone,
        "back": compared.back,
        "different": compared.different,
        "unknown": compared.unknown,
        "changing": compared.changing,
    })
}

#[cfg(test)]
#[path = "server/tests.rs"]
mod tests;
