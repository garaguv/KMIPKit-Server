//! The configuration file, to look at: the family `configuration` of the calls
//! ([`calls`](super)). What it answers is made by `configuration.rs` of the server.

use super::{Answered, Ask, Refused};
use crate::configuration::Refusal;

/// `getConfiguration`: what the server runs with, and what of the file waits for a
/// restart or was refused.
pub fn get_configuration(ask: &Ask<'_>) -> Answered {
    let failed = ask.server.reload.failed();
    Ok(ask.server.configuration.running(failed.as_deref()))
}

/// `describeConfiguration`: every setting there is.
pub fn describe_configuration(ask: &Ask<'_>) -> Answered {
    Ok(ask.server.configuration.description())
}

/// `validateConfiguration`: whether a configuration would be valid. Files that the
/// server does not use are opened only for who may change it, and not while
/// `console.allow_changes` is off.
//
// shortcut: what is sent may have a secret of a plugin, and it is freed without being
// erased, as the tree of the file is in each start. Both are for when `Node` erases
// its texts.
pub fn validate_configuration(ask: &Ask<'_>) -> Answered {
    let configuration = &ask.server.configuration;
    let tenants = ask.server.store.tenants()?;
    let checked = configuration.validate(&ask.json()?, ask.may_change(), &tenants);
    checked.map_err(refused)
}

fn refused(refusal: Refusal) -> Refused {
    match refusal {
        Refusal::BadRequest(errors) => {
            let detail = "this is not a configuration to look at, with the version it is made from";
            let mut refused = Refused::new(400, "bad_request", detail);
            refused.errors = errors;
            refused
        }
        Refusal::ConfigurationChanged => {
            let detail = "the file was read again since: ask for the configuration, and make the \
                          change on what it says now";
            Refused::new(409, "configuration_changed", detail)
        }
        Refusal::Busy => Refused::new(409, "busy", "another configuration is being looked at"),
    }
}

#[cfg(test)]
#[path = "configuration/tests.rs"]
mod tests;
