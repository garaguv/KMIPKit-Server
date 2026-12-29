//! The calls of data of the web console: the table of those that are built, and the
//! server they look at. The contract is `console/api/openapi.yaml`.
//!
//! **How a call is added:**
//!
//! 1. Its line in [`TABLE`], as the contract has it: a test compares the two. If its
//!    good answer is not a 200, `call(...).answered(202)`.
//! 2. Its function in the file of its family, `calls/<family>.rs`:
//!    `pub fn get_thing(ask: &Ask<'_>) -> Answered`. It gives the JSON of a good answer,
//!    or a [`Refused`]; `?` makes one of an error of the store.
//! 3. All it reads is in [`Ask`]: `ask.server` (the core, the store and the rest of
//!    [`Server`]), `ask.client()` and `ask.user`, `ask.clients()`, what the doors count in
//!    `ask.numbers()`, `ask.in_path("id")`, `ask.query("owner")`, `ask.json()`; and for a
//!    list in pages `ask.limit()`, `ask.after()` and `ask.page(items, next)`.
//! 4. The [`frame`](crate::console::frame) has done the rest before: the session, what the
//!    client may, the line of the audit trail and the query. Nothing of it is done again.
//! 5. A time is written by [`rfc3339`](crate::configuration::rfc3339), and what there is
//!    none of is `null`, never left out.
//! 6. Its tests are beside it, `calls/<family>/tests.rs`, on a `testing::Lab`: a server
//!    that runs, with its own catalogue. `lab.asks("GET", "/things")` is the answer of a user
//!    that signed in, and is compared there with the schema the contract has for it.
//! 7. It is asked in `tests::every_call_answers_as_the_contract_says`, and goes out of
//!    `NOT_BUILT` there. Its `x-needs` goes out of the contract.
//! 8. `docs/console.md` and `CHANGELOG.md` say that the server answers it.
//!
//! What a family keeps while the server runs is a field of [`Server`], of a type of its
//! own file. What the core or the store lack goes beside what they read, with its test.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use kmipkit_plugin::PluginInfo;
use kmipkit_server_core::core::Core;
use kmipkit_server_core::store::Store;
use kmipkit_server_grpc::Socket;
use serde_json::Value;

use crate::audit::Trail;
use crate::configuration::Configuration;
use crate::console::frame::{self, Answers, Call, Line, May};
use crate::metrics::Metrics;
use crate::reload::Reload;

// By their path, as this file is.
#[path = "calls/audit.rs"]
mod audit;
#[path = "calls/clients.rs"]
mod clients;
#[path = "calls/configuration.rs"]
mod configuration;
#[path = "calls/kmip.rs"]
mod kmip;
#[path = "calls/objects.rs"]
mod objects;
#[path = "calls/overview.rs"]
pub mod overview;
#[path = "calls/server.rs"]
pub mod server;
#[cfg(test)]
#[path = "calls/testing.rs"]
pub mod testing;
#[cfg(test)]
#[path = "calls/tests.rs"]
mod tests;

pub use frame::{Answered, Refused};

pub use audit::Verification;

/// What a call is handed.
pub type Ask<'a> = frame::Ask<'a, Server>;

/// The server the calls look at: the parts of it that run while its doors are open.
pub struct Server {
    pub core: Arc<Core>,
    pub store: Arc<dyn Store>,
    /// The configuration it runs with. What it says of the clients is
    /// [`Ask::clients`].
    pub configuration: Arc<Configuration>,
    pub reload: Arc<Reload>,
    pub trail: Arc<Trail>,
    pub metrics: Arc<Metrics>,
    /// What the plugin says of itself, and where it is if it has a process of its own.
    pub plugin: (PluginInfo, Option<Socket>),
    /// What `getServer` answers, once every door is open: it does not change.
    pub what: OnceLock<Value>,
    /// The number this node took when it started, and when.
    pub node: (String, SystemTime),
    /// What somebody asked for and has not ended, by its name in `under_way` of the
    /// contract.
    pub under_way: Arc<Mutex<Vec<&'static str>>>,
    /// What the overview keeps between one look and the next.
    pub overview: Arc<overview::Overview>,
    /// The last check of the audit chain that was asked for.
    pub verification: Arc<Verification>,
}

const LOOK: May = May::Look;

/// The calls that are built, one a line:
///
/// `call(operationId, method, path, its query, x-permission, x-audit, x-prolongs-the-session, what answers it)`
#[rustfmt::skip]
pub static TABLE: &[Call<Server>] = &[
    // server
    call("getStatus", "GET", "/status", &[], LOOK, Line::None, false, server::get_status),
    call("getServer", "GET", "/server", &[], LOOK, Line::None, true, server::get_server),
    call("getPlugin", "GET", "/plugin", &[], LOOK, Line::None, true, server::get_plugin),
    call("getMetrics", "GET", "/metrics", &[], LOOK, Line::None, false, server::get_metrics),
    call("listNodes", "GET", "/nodes", &[], LOOK, Line::IfRefused, true, server::list_nodes),
    // overview
    call("getSummary", "GET", "/summary", &[], LOOK, Line::None, false, overview::get_summary),
    call("getInfrastructure", "GET", "/infrastructure", &[], LOOK, Line::None, false, overview::get_infrastructure),
    // configuration
    call("getConfiguration", "GET", "/configuration", &[], LOOK, Line::First, true, configuration::get_configuration),
    call("describeConfiguration", "GET", "/configuration/description", &[], LOOK, Line::None, true, configuration::describe_configuration),
    call("validateConfiguration", "POST", "/configuration/validate", &[], LOOK, Line::First, true, configuration::validate_configuration),
    // clients
    call("listClients", "GET", "/clients", &[], LOOK, Line::IfRefused, true, clients::list_clients),
    call("getClient", "GET", "/clients/{name}", &[], LOOK, Line::First, true, clients::get_client),
    call("listKmipUsers", "GET", "/clients/{name}/kmip-users", &["cursor", "limit"], LOOK, Line::IfRefused, true, clients::list_kmip_users),
    call("listTickets", "GET", "/clients/{name}/tickets", &["cursor", "limit"], LOOK, Line::IfRefused, true, clients::list_tickets),
    call("listDeniedCertificates", "GET", "/denied-certificates", &[], LOOK, Line::IfRefused, true, clients::list_denied_certificates),
    // objects
    call("listObjects", "GET", "/objects", &["tenant", "owner", "object_type", "state", "name", "algorithm", "length", "usage", "key_gone", "filter", "refresh", "cursor", "limit"], LOOK, Line::IfRefused, true, objects::list_objects),
    call("getObject", "GET", "/objects/{id}", &["tenant"], LOOK, Line::WhenFound, true, objects::get_object),
    call("listJournal", "GET", "/journal", &["tenant", "cursor", "limit"], LOOK, Line::IfRefused, true, objects::list_journal),
    // audit
    call("listAuditLines", "GET", "/audit", audit::FILTERS, LOOK, Line::IfRefused, true, audit::list_audit_lines),
    call("getAuditChain", "GET", "/audit/chain", &[], LOOK, Line::First, true, audit::get_audit_chain),
    call("getAuditVerification", "GET", "/audit/verification", &[], LOOK, Line::First, true, audit::get_audit_verification),
    call("verifyAudit", "POST", "/audit/verification", &[], LOOK, Line::First, true, audit::verify_audit).answered(202),
    call("getComparison", "GET", "/comparison", &[], LOOK, Line::First, true, audit::get_comparison),
    // kmip
    call("getKmip", "GET", "/kmip", &[], May::Kmip, Line::None, true, kmip::get_kmip),
    kmip::ASK_KMIP,
    call("describeKmip", "GET", "/kmip/description", &["version"], May::Kmip, Line::None, true, kmip::describe_kmip),
];

#[expect(clippy::too_many_arguments, reason = "each is a column of the table")]
const fn call(
    id: &'static str,
    method: &'static str,
    path: &'static str,
    query: &'static [&'static str],
    may: May,
    line: Line,
    prolongs: bool,
    answer: fn(&Ask<'_>) -> Answered,
) -> Call<Server> {
    Call {
        id,
        method,
        path,
        query,
        may,
        line,
        prolongs,
        status: 200,
        answer: Answers::Json(answer),
    }
}
