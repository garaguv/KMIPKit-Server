//! What the catalogue has: the family `objects` of the calls ([`calls`](super)).
//!
//! The objects are those of every client. What crosses that wall, and leaves out
//! what is secret, is `core::look`: nothing here has a key at hand.

use std::time::{Duration, SystemTime};

use kmipkit::Version;
use kmipkit::codec;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::spec::Tag;
use kmipkit::ttlv::{self, Ttlv};
use kmipkit_server_core::core::look::{Seen, SeenLink};
use kmipkit_server_core::store::{DEFAULT_TENANT, JournalEntry, JournalId};
use serde_json::{Value, json};

use super::{Answered, Ask, Refused};
use crate::configuration::rfc3339;

/// The filters of `listObjects` whose value is one of KMIP, as its JSON writes it:
/// the parameter, its attribute and the type of that.
const FILTERS: [(&str, &str, &str); 4] = [
    ("object_type", "ObjectType", "Enumeration"),
    ("state", "State", "Enumeration"),
    ("algorithm", "CryptographicAlgorithm", "Enumeration"),
    ("usage", "CryptographicUsageMask", "Integer"),
];

/// `listObjects`: a page of the objects of the clients, the newest first.
pub fn list_objects(ask: &Ask<'_>) -> Answered {
    let mut asked = Vec::new();
    if let Some(name) = ask.query("name") {
        asked.push(Attribute::Name(Name::new(name)));
    }
    for (parameter, tag, kind) in FILTERS {
        if let Some(value) = ask.query(parameter) {
            asked.push(filter(parameter, tag, kind, value)?);
        }
    }
    if let Some(length) = ask.query("length") {
        let digits = length.bytes().all(|byte| byte.is_ascii_digit());
        let length = length.parse().ok().filter(|_| digits);
        let why = "must be a whole number of bits";
        let length = length.ok_or_else(|| Refused::bad_request(Some("length"), why))?;
        asked.push(Attribute::CryptographicLength(length));
    }
    match ask.query("key_gone") {
        None => {}
        // An object has this attribute only while its key is gone.
        Some("true") => asked.push(Attribute::KeyValuePresent(false)),
        Some(_) => return Err(Refused::bad_request(Some("key_gone"), "can only be true")),
    }
    let core = &ask.server.core;
    let whose = (ask.query("tenant"), ask.query("owner"));
    let page = core.look_at_objects(whose.0, whose.1, &asked, place(ask)?, ask.limit()?)?;
    let items = page.objects.iter().map(summary);
    let items = items.collect::<Result<_, _>>()?;
    let next = page.next.map(|place| place.to_string());
    let mut answer = ask.page(items, next.as_deref())?;
    let found = page.found;
    answer["found"] = found.map_or(
        Value::Null,
        |(count, or_more)| json!({ "count": count, "or_more": or_more }),
    );
    Ok(answer)
}

/// `getObject`: one of them, with its attributes and what is around it.
pub fn get_object(ask: &Ask<'_>) -> Answered {
    let tenant = ask.query("tenant").unwrap_or(DEFAULT_TENANT);
    let whole = (ask.server.core).look_at_object(tenant, ask.in_path("id"))?;
    let why = "no client of that tenant has such an object";
    let whole = whole.ok_or_else(|| Refused::not_found(why))?;
    let object = &whole.object;
    let key = object
        .key
        .as_ref()
        .map(|(class, label)| json!({ "class": format!("{class:?}"), "label": label.0 }));
    let attributes = object.attributes.iter().map(item);
    let links = whole.links.iter();
    let links = links
        .map(|SeenLink { kind, id, exists }| json!({ "type": kind, "id": id, "exists": exists }));
    let mut answer = summary(object)?;
    answer["version"] = json!(object.version);
    answer["key"] = json!(key);
    answer["attributes"] = attributes.collect::<Result<_, _>>()?;
    answer["links"] = links.collect();
    answer["half_done"] = json!(whole.half_done.as_ref().map(entry));
    Ok(answer)
}

/// `listJournal`: the operations that are open, the oldest first.
pub fn list_journal(ask: &Ask<'_>) -> Answered {
    let limit = ask.limit()?;
    let after = place(ask)?.map(JournalId);
    // One more, to know whether there are more.
    let store = &ask.server.store;
    let mut open = store.journal_open_all_tenants(ask.query("tenant"), after, limit + 1)?;
    let more = open.len() > limit as usize;
    open.truncate(limit as usize);
    let next = open
        .last()
        .filter(|_| more)
        .map(|last| last.id.0.to_string());
    ask.page(open.iter().map(entry).collect(), next.as_deref())
}

/// Where the page before ended: a number that the catalogue gave.
fn place(ask: &Ask<'_>) -> Result<Option<i64>, Refused> {
    let place = ask.after()?.map(|place| place.parse());
    place.transpose().map_err(Refused::internal)
}

/// The attribute that a filter asks for. A name is taken as it is given in an answer,
/// and in no other of the ways that the JSON of KMIP can be written.
fn filter(parameter: &str, tag: &str, kind: &str, value: &str) -> Result<Attribute, Refused> {
    let written = json!({ "tag": tag, "type": kind, "value": value });
    let read = codec::json::decode(&written.to_string()).ok();
    let read = read.and_then(|item| Attribute::decode(&item, Version::V3_0).ok());
    let read = read.filter(|read| {
        // The names of a mask are in any order.
        kind == "Integer" || item(read).is_ok_and(|again| again["value"] == value)
    });
    let why = format!("is not a {tag} of KMIP, as its JSON writes it");
    read.ok_or_else(|| Refused::bad_request(Some(parameter), &why))
}

/// An attribute in the JSON of KMIP: a `KmipItem` of the contract. As 3.0 writes it,
/// or as 2.1 does if 3.0 cannot.
fn item(attribute: &Attribute) -> Answered {
    let written = attribute
        .encode(Version::V3_0)
        .or_else(|_| attribute.encode(Version::V2_1))
        .map_err(Refused::internal)?;
    json_of(&written)
}

/// The same of any item. Each structure apart: whole, `serde_json` would refuse to read
/// the deepest that the catalogue may have.
fn json_of(item: &Ttlv) -> Answered {
    let (flat, inside) = match &item.value {
        ttlv::Value::Structure(inside) => (&Ttlv::structure(item.tag, Vec::new()), Some(inside)),
        _ => (item, None),
    };
    let text = codec::json::encode(flat).map_err(Refused::internal)?;
    let mut read: Value = serde_json::from_str(&text).map_err(Refused::internal)?;
    if let Some(inside) = inside {
        read["value"] = inside.iter().map(json_of).collect::<Result<_, _>>()?;
    }
    Ok(read)
}

/// An `ObjectSummary` of the contract.
fn summary(object: &Seen) -> Answered {
    let first = |tag: Tag| -> Answered {
        let mut all = object.attributes.iter();
        let found = all.find(|one| one.tag() == tag).map(item).transpose()?;
        Ok(found.map_or(Value::Null, |mut found| found["value"].take()))
    };
    let names = object.attributes.iter().filter_map(|one| match one {
        Attribute::Name(name) => Some(name.value.as_str()),
        _ => None,
    });
    Ok(json!({
        "tenant": object.tenant,
        "id": object.id.0,
        "object_type": first(Tag::ObjectType)?,
        "state": first(Tag::State)?,
        "owner": object.owner,
        "names": names.collect::<Vec<_>>(),
        "algorithm": first(Tag::CryptographicAlgorithm)?,
        "length": first(Tag::CryptographicLength)?,
        "initial_date": first(Tag::InitialDate)?,
        "key_gone": object.attributes.contains(&Attribute::KeyValuePresent(false)),
    }))
}

/// A `JournalEntry` of the contract.
fn entry(entry: &JournalEntry) -> Value {
    let time = |microseconds: i64| {
        let since = Duration::from_micros(microseconds.max(0).unsigned_abs());
        rfc3339(SystemTime::UNIX_EPOCH + since)
    };
    json!({
        "id": entry.id.0,
        "kind": format!("{:?}", entry.kind),
        "object": entry.object.0,
        "label": entry.label().0,
        "tenant": entry.tenant,
        "attempts": entry.attempts,
        "last_error": entry.last_error,
        "opened_at": time(entry.opened_at),
        "due_at": time(entry.due_at),
    })
}

#[cfg(test)]
#[path = "objects/tests.rs"]
pub(super) mod tests;
