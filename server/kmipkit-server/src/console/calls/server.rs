//! What the server is and how it is: the family `server` of the calls
//! ([`calls`](super)).

use std::net::SocketAddr;
use std::sync::PoisonError;
use std::time::{Duration, SystemTime};

use kmipkit::Version;
use kmipkit::spec::{Enumeration, Mask};
use kmipkit_plugin::Support;
use kmipkit_server_core::core::Core;
use kmipkit_server_core::core::compare::Compared;
use kmipkit_server_core::counts::BOUNDS;
use kmipkit_server_core::door::{self, OPERATIONS, Operations as _, request};
use serde_json::{Value, json};

use super::{Answered, Ask, Refused, Server};
use crate::configuration::rfc3339;
use crate::metrics::{Labels, Metric, Samples, Times};
use crate::product::Product;
use crate::status::{Now, Reason, backend};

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

/// `getServer`: what [`described`] made when the doors were open.
pub fn get_server(ask: &Ask<'_>) -> Answered {
    let what = ask.server.what.get().cloned();
    what.ok_or_else(|| Refused::internal("the server did not say what it is"))
}

/// What the server is, which does not change while it runs. `listens`: where its
/// doors do, and the metrics: that of KMIP, over HTTPS, the console and those.
pub fn described(
    server: &Server,
    (product, notices, in_lab): (&Product, &[&str], bool),
    door: &door::Settings,
    listens: [Option<SocketAddr>; 4],
) -> Value {
    let core = &*server.core;
    let versions = |defined: &dyn Fn(Version) -> bool| -> Vec<String> {
        let all = Version::ALL.iter().filter(|version| defined(**version));
        all.map(Version::to_string).collect()
    };
    let operations = OPERATIONS.iter().chain(core.list()).map(|operation| {
        let versions = versions(&|version| operation.is_defined_in(version));
        json!({ "name": operation.wire_name(), "versions": versions })
    });
    let types = core.object_types().iter().map(|of| of.wire_name());
    let profiles = request::announced(core, door.basic_suite(), door.https.is_some());
    let profiles = profiles.into_iter().map(|(name, version)| {
        let version = format!("{}.{}", version.major, version.minor);
        json!({ "name": name.wire_name(), "version": version })
    });
    let [kmip, https, console, metrics] = listens;
    json!({
        "product": {
            "vendor": product.vendor,
            "name": product.name,
            "version": product.version,
            "source": product.source,
            "built_on": product.about()[1],
        },
        "notices": notices,
        "in_lab": in_lab,
        "node": node(server),
        "addresses": { "kmip": kmip, "https": https, "console": console, "metrics": metrics },
        "kmip": {
            "versions": versions(&|_| true),
            "operations": operations.collect::<Vec<_>>(),
            "object_types": types.collect::<Vec<_>>(),
            "profiles": profiles.collect::<Vec<_>>(),
        },
    })
}

/// `getPlugin`: what the plugin says of itself, and how its backend is.
pub fn get_plugin(ask: &Ask<'_>) -> Answered {
    let (core, (info, process)) = (&ask.server.core, &ask.server.plugin);
    let (gate, can) = (core.gate(), core.gate().capabilities());
    let (counts, (state, why)) = (gate.counts(), backend(core.backend(), gate.is_open()));
    // The names of the contract of the plugins are those of its types.
    let supports = can.supports.iter().map(|one: &Support| {
        json!({
            "call": format!("{:?}", one.call),
            "class": one.class.map(|class| format!("{class:?}")),
            "algorithm": one.algorithm.as_ref().map(|algorithm| match algorithm.known() {
                Some(known) => known.wire_name().to_owned(),
                None => algorithm.to_string(),
            }),
            "lengths": one.lengths,
        })
    });
    let loaded = can.loaded.iter().map(|library| {
        let sha256: String = library.sha256.iter().map(|b| format!("{b:02x}")).collect();
        json!({ "path": library.path, "sha256": sha256 })
    });
    let process = process.as_ref().map(
        |socket| json!({ "socket": socket.path().display().to_string(), "user_id": socket.user() }),
    );
    Ok(json!({
        "name": info.name,
        "vendor": info.vendor,
        "version": info.version,
        "contract": info.contract.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "process": process,
        "backend": { "state": state, "why": why },
        "calls": {
            "running": counts.running,
            "waiting": counts.waiting,
            "at_once": can.max_concurrent,
            "timeout_seconds": core.settings().call_timeout.as_secs(),
        },
        "capabilities": {
            "storage": format!("{:?}", can.storage),
            "protection": can.protection.flags().map(|flag| flag.wire_name).collect::<Vec<_>>(),
            "max_message_bytes": can.max_message_bytes,
            "labels": can.labels,
            "listing": format!("{:?}", can.listing),
            "keeps": can.keeps.iter().map(|tag| tag.wire_name()).collect::<Vec<_>>(),
            "destroy": format!("{:?}", can.destroy),
            "understands": can.understands.iter().map(|one| &one.0).collect::<Vec<_>>(),
            "supports": supports.collect::<Vec<_>>(),
            "loaded": loaded.collect::<Vec<_>>(),
        },
    }))
}

/// `getMetrics`: what `/metrics` gives, as data.
pub fn get_metrics(ask: &Ask<'_>) -> Answered {
    let server = ask.server;
    let fails = (
        server.trail.failed().is_some(),
        server.reload.failed().is_some(),
    );
    let all = server.metrics.now(&ask.numbers(), fails).into_iter();
    Ok(json!({
        "at": rfc3339(SystemTime::now()),
        "node": node(server),
        "items": all.map(metric).collect::<Vec<_>>(),
    }))
}

/// A `PlainMetric` or a `Histogram` of the contract.
fn metric(metric: Metric) -> Value {
    let named = |labels: Labels| -> Value {
        let each = labels.into_iter();
        each.map(|(name, value)| (name.to_owned(), value)).collect()
    };
    let plain = |all: Vec<(Labels, f64)>| -> Vec<Value> {
        let each = all.into_iter();
        each.map(|(labels, value)| json!({ "labels": named(labels), "value": value }))
            .collect()
    };
    let took = |(labels, Times { up_to, sum }): (Labels, Times)| {
        let bounds = BOUNDS.iter().copied().map(Some).chain([None]);
        let buckets = bounds
            .zip(up_to)
            .map(|(bound, count)| json!({ "up_to": bound, "count": count }));
        json!({
            "labels": named(labels),
            "buckets": buckets.collect::<Vec<_>>(),
            "sum": sum,
            "count": up_to[BOUNDS.len()],
        })
    };
    let (kind, samples) = match metric.samples {
        Samples::Counter(all) => ("counter", plain(all)),
        Samples::Gauge(all) => ("gauge", plain(all)),
        Samples::Histogram(all) => ("histogram", all.into_iter().map(took).collect()),
    };
    json!({ "name": metric.name, "type": kind, "help": metric.help, "samples": samples })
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
pub fn node(server: &Server) -> Value {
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
