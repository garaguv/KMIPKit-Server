//! Who may come in, and who is in: the family `clients` of the calls
//! ([`calls`](super)). The clients, their users and the certificates that are
//! denied are those of the file as this node last read it, and the connections those
//! that are open in this node.
//!
//! **Nothing here lets anybody in**: no password nor what one is checked with, and
//! no ticket nor its hash. What the core hands out has none of them.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::spec::{Enumeration, Operation, State};
use kmipkit_server_core::door::{Enrolment, Wrapping, subject_text};
use kmipkit_server_core::store::{ObjectId, TicketPlace};
use openssl::pkey::{PKey, Public};
use openssl::sha::sha256;
use serde_json::json;

use super::{Answered, Ask, Refused};
use crate::configuration::rfc3339;

/// `listClients`: all of them, in the order of the file.
pub fn list_clients(ask: &Ask<'_>) -> Answered {
    let mut open: HashMap<String, usize> = HashMap::new();
    for connection in ask.connections() {
        *open.entry(connection.client).or_default() += 1;
    }
    let all = ask.clients().enrolled().iter();
    let all = all.map(|one| client(ask, one, open.get(&one.1).copied().unwrap_or_default()));
    Ok(json!({ "items": all.collect::<Result<Vec<_>, _>>()? }))
}

/// `getClient`: one, with its connections.
pub fn get_client(ask: &Ask<'_>) -> Answered {
    let one = asked(ask)?;
    let open = ask.connections().into_iter();
    let open = open.filter(|connection| connection.client == one.1);
    let open: Vec<_> = open
        .map(|connection| {
            json!({
                "address": connection.address,
                "certificate_sha256": hex(&connection.certificate),
                "kmip_user": connection.of_a_made_user,
            })
        })
        .collect();
    let mut said = client(ask, one, open.len())?;
    said["open"] = open.into();
    Ok(said)
}

/// `listKmipUsers`: the place of a page is the identifier of its last user.
pub fn list_kmip_users(ask: &Ask<'_>) -> Answered {
    let (_, client) = asked(ask)?;
    let (limit, after) = (ask.limit()?, ask.after()?.map(ObjectId));
    let core = &ask.server.core;
    let of = (ask.clients().tenant_of(client), client.as_str());
    let (users, next) = core.made_users(of, after.as_ref(), limit)?;
    let items = users.into_iter().map(|user| {
        let mut may = Vec::new();
        for operation in ask.clients().may_in(client, &user.groups) {
            if ask.permissions().may(client, operation) && !may.contains(&operation) {
                may.push(operation);
            }
        }
        json!({
            "id": user.id.0,
            "name": user.name,
            "groups": user.groups,
            "operations": names(&may),
            "has_password": user.has_password,
            "has_certificate": user.has_certificate,
            "made_at": rfc3339(user.made_at),
        })
    });
    ask.page(items.collect(), next.map(|last| last.0).as_deref())
}

/// `listTickets`: the place of a page is a time and a count, because a cursor has
/// it in the clear, and what tells two tickets apart is their hash.
pub fn list_tickets(ask: &Ask<'_>) -> Answered {
    let (_, client) = asked(ask)?;
    let after = ask.after()?.map(|place| {
        let why = "this server did not give that cursor";
        read_place(&place).ok_or_else(|| Refused::new(400, "bad_cursor", why))
    });
    let core = &ask.server.core;
    let (tickets, next) =
        core.tickets_of(ask.clients(), client, after.transpose()?, ask.limit()?)?;
    let items = tickets.into_iter().map(|ticket| {
        json!({
            "user": ticket.user,
            "certificate_sha256": hex(&ticket.certificate),
            "ends_at": rfc3339(ticket.until),
            "requests_left": ticket.uses_left,
        })
    });
    ask.page(items.collect(), next.map(write_place).as_deref())
}

/// `listDeniedCertificates`: all of them, in the order of the file.
pub fn list_denied_certificates(ask: &Ask<'_>) -> Answered {
    let clients = ask.clients();
    let items = clients.denied().iter().map(enrolment);
    Ok(json!({
        "items": items.collect::<Result<Vec<_>, _>>()?,
        "may_be_rewritten": clients.denies_what_can_be_rewritten(),
    }))
}

/// The client of the path, if the file has it.
fn asked<'a>(ask: &'a Ask<'_>) -> Result<&'a (Enrolment, String), Refused> {
    let name = ask.in_path("name");
    let mut all = ask.clients().enrolled().iter();
    all.find(|(_, client)| client == name)
        .ok_or_else(|| Refused::not_found("there is no such client"))
}

/// A `Client` of the contract.
fn client(ask: &Ask<'_>, (certificate, name): &(Enrolment, String), open: usize) -> Answered {
    let (clients, permissions) = (ask.clients(), ask.permissions());
    let console = clients.console(name);
    let states = [State::Deactivated, State::Compromised].into_iter();
    let states = states.filter(|state| permissions.processes_with(name, *state));
    let wrapping = Wrapping::ALL.into_iter();
    let wrapping = wrapping.filter(|what| permissions.may_with_wrapped_keys(name, *what));
    let users = clients.user_names(name).map(|user| json!({ "name": user }));
    let groups = clients.groups_of(name).map(|groups| {
        let groups = groups.iter();
        let groups = groups.map(|(name, may)| json!({ "name": name, "operations": names(may) }));
        json!({ "groups": groups.collect::<Vec<_>>() })
    });
    Ok(json!({
        "name": name,
        "tenant": clients.tenant_of(name),
        "certificate": enrolment(certificate)?,
        "console": console.map(|change| if change { "change" } else { "look" }),
        "operations": names(&permissions.operations(name)),
        "process_with_keys": states.map(Enumeration::wire_name).collect::<Vec<_>>(),
        "wrapped_keys": wrapping.map(Wrapping::name).collect::<Vec<_>>(),
        "users": users.collect::<Vec<_>>(),
        "kmip_users": groups,
        "connections": open,
    }))
}

/// An `Enrolment` of the contract: what the server compares of a certificate.
fn enrolment(of: &Enrolment) -> Answered {
    let key = |key: &PKey<Public>| {
        let der = key.public_key_to_der().map_err(Refused::internal)?;
        Ok::<_, Refused>(hex(&sha256(&der)))
    };
    Ok(match of {
        Enrolment::Fingerprint(sha256) => {
            json!({ "by": "certificate_sha256", "sha256": hex(sha256) })
        }
        Enrolment::IssuerAndSerial { issuer_key, serial } => json!({
            "by": "issuer_and_serial_number",
            "serial_number": serial.to_hex_str().map_err(Refused::internal)?.to_lowercase(),
            "issuer_key_sha256": key(issuer_key)?,
        }),
        Enrolment::IssuerAndSubject {
            issuer_key,
            subject,
        } => json!({
            "by": "issuer_and_subject_of",
            "subject": subject_text(subject),
            "subject_sha256": hex(&sha256(subject)),
            "issuer_key_sha256": key(issuer_key)?,
        }),
    })
}

fn names(operations: &[Operation]) -> Vec<&'static str> {
    operations.iter().map(|one| one.wire_name()).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// In microseconds, which is what PostgreSQL has.
fn write_place((until, read): TicketPlace) -> String {
    let since = until.duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("{} {read}", since.as_micros())
}

fn read_place(place: &str) -> Option<TicketPlace> {
    let (until, read) = place.split_once(' ')?;
    let until = Duration::from_micros(until.parse().ok()?);
    Some((
        SystemTime::checked_add(&UNIX_EPOCH, until)?,
        read.parse().ok()?,
    ))
}

#[cfg(test)]
#[path = "clients/tests.rs"]
mod tests;
