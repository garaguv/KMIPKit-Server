//! What the catalogue has: the family `objects` of the calls ([`calls`](super)).
//!
//! The objects are those of every client. What crosses that wall, and leaves out
//! what is secret, is `core::look`: nothing here has a key at hand.

use std::time::{Duration, SystemTime};

use kmipkit::Version;
use kmipkit::codec;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::spec::{Enumeration as _, Mask as _, State, Tag};
use kmipkit::ttlv::{self, Ttlv};
use kmipkit_server_core::core::look::{Seen, SeenLink, Sought};
use kmipkit_server_core::store::{
    By, DEFAULT_TENANT, Filter, JournalEntry, JournalId, Texts, UNIQUE_NAME,
};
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
    let filtered = ask.query("filter").map(filtered).transpose()?;
    let filtered = filtered.unwrap_or_default();
    let page = ask.server.core.look_at_objects(&Sought {
        tenant: ask.query("tenant"),
        owner: ask.query("owner"),
        attributes: &asked,
        filters: &filtered.filters,
        states: filtered.states.as_deref(),
        tenants: &|tenant| filtered.tenants.iter().all(|one| one.lets(tenant)),
        after: place(ask)?,
        most: ask.limit()?,
    })?;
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

/// The most filters of a question, the values of all of them, and the characters of one.
const MOST_FILTERS: usize = 16;
const MOST_VALUES: usize = 32;
const LONGEST_VALUE: usize = 256;

/// What the parameter `filter` asks.
#[derive(Default)]
struct Filtered {
    /// What the catalogue is asked.
    filters: Vec<Filter>,
    /// The states that its filters leave, if any is of the state.
    states: Option<Vec<State>>,
    /// Those of the tenants, whose names are looked at before the catalogue is.
    tenants: Vec<OfTenants>,
}

/// A filter of the tenants, whose names are of ASCII.
struct OfTenants {
    denies: bool,
    texts: Texts,
}

impl OfTenants {
    fn lets(&self, tenant: &str) -> bool {
        let is = match &self.texts {
            Texts::Are(names) => names.iter().any(|name| name == tenant),
            Texts::Have(parts) => {
                let tenant = tenant.to_lowercase();
                let mut parts = parts.iter();
                parts.any(|part| tenant.contains(&part.to_lowercase()))
            }
        };
        is != self.denies
    }
}

/// Reads the parameter `filter`: an array of `ObjectFilter`, and nothing that the
/// contract does not have. What is wrong is said by its place, and never quoted.
fn filtered(text: &str) -> Result<Filtered, Refused> {
    let wrong = |at: &str, why: &str| Refused::bad_request(Some(&format!("filter{at}")), why);
    let all: Value = serde_json::from_str(text).map_err(|_| wrong("", "is not JSON"))?;
    let all = all.as_array().ok_or_else(|| wrong("", "is not an array"))?;
    if all.len() > MOST_FILTERS {
        return Err(wrong("", &format!("has more than {MOST_FILTERS} filters")));
    }
    let (mut read, mut count) = (Filtered::default(), 0);
    for (number, one) in all.iter().enumerate() {
        let wrong = |at: &str, why: &str| wrong(&format!("[{number}]{at}"), why);
        let fields = one.as_object().filter(|fields| fields.len() == 3);
        let fields = fields.and_then(|all| {
            let text = |name| all.get(name).and_then(Value::as_str);
            Some((text("field")?, text("op")?, all.get("values")?.as_array()?))
        });
        let why = "has to have a field, an op and its values, and nothing else";
        let (field, op, given) = fields.ok_or_else(|| wrong("", why))?;
        count += given.len();
        if count > MOST_VALUES {
            let why = format!("there are more than {MOST_VALUES} values in all");
            return Err(wrong(".values", &why));
        }
        let mut values = Vec::new();
        for (place, value) in given.iter().enumerate() {
            let good = |value: &&str| {
                (1..=LONGEST_VALUE).contains(&value.chars().count()) && !value.contains('\0')
            };
            let why = format!("has to be a text of 1 to {LONGEST_VALUE} characters");
            let value = value.as_str().filter(good);
            values.push(value.ok_or_else(|| wrong(&format!(".values[{place}]"), &why))?);
        }
        read.add(field, op, &values, &wrong)?;
    }
    Ok(read)
}

impl Filtered {
    /// Adds one, or says by `wrong` where it cannot be, and why.
    fn add(
        &mut self,
        field: &str,
        op: &str,
        values: &[&str],
        wrong: &dyn Fn(&str, &str) -> Refused,
    ) -> Result<(), Refused> {
        let row = match field {
            "name" => UNIQUE_NAME,
            "algorithm" => Tag::CryptographicAlgorithm.name(),
            "length" => Tag::CryptographicLength.name(),
            "usage" => Tag::CryptographicUsageMask.name(),
            "initial_date" => Tag::InitialDate.name(),
            // An object has this attribute only while its key is gone.
            "key_gone" => Tag::KeyValuePresent.name(),
            "text" | "id" | "object_type" | "state" | "owner" | "tenant" => "",
            _ => return Err(wrong(".field", "is no field that can be filtered")),
        };
        let row = row.to_owned();
        // What it asks, and whether for those that are not so.
        let (what, denies) = match op {
            "is_not" => ("is", true),
            "does_not_contain" => ("contains", true),
            "does_not_exist" => ("exists", true),
            op => (op, false),
        };
        let fits = match what {
            "is" => !matches!(field, "text" | "initial_date"),
            "contains" => matches!(field, "text" | "name" | "id" | "owner" | "tenant"),
            "exists" => matches!(field, "name" | "algorithm" | "length" | "usage"),
            "less" | "at_least" => field == "length",
            "before" | "after" => field == "initial_date",
            _ => false,
        };
        if !fits {
            return Err(wrong(".op", "is no op of that field"));
        }
        let (good, why) = match what {
            "exists" => (values.is_empty(), "there has to be none"),
            "is" | "contains" => (!values.is_empty(), "there has to be one at least"),
            _ => (values.len() == 1, "there has to be one"),
        };
        if !good {
            return Err(wrong(".values", why));
        }
        // Each value as a number of KMIP.
        let numbers = || {
            let all = values.iter().enumerate().map(|(place, value)| {
                let why = "cannot be a value of that field";
                number(field, value).ok_or_else(|| wrong(&format!(".values[{place}]"), why))
            });
            all.collect::<Result<Vec<i64>, _>>()
        };
        let all = || values.iter().map(|&value| value.to_owned()).collect();
        let texts = || match what {
            "is" => Texts::Are(all()),
            _ => Texts::Have(all()),
        };
        let (by, denies) = match (field, what) {
            (_, "exists") => (By::Has(row), denies),
            ("text", _) => (By::Text(all()), denies),
            ("name", _) => (By::AttributeText(row, texts()), denies),
            ("id", _) => (By::Id(texts()), denies),
            ("owner", _) => (By::Owner(texts()), denies),
            ("object_type", _) => (By::ObjectType(numbers()?), denies),
            ("usage", _) => (By::Usage(numbers()?), denies),
            ("tenant", _) => {
                let texts = texts();
                self.tenants.push(OfTenants { denies, texts });
                return Ok(());
            }
            ("state", _) => {
                let asked = numbers()?;
                // An object is in one state: all the filters of it leave a list.
                let every = || State::ENTRIES.iter().map(|entry| entry.item).collect();
                let states: &mut Vec<_> = self.states.get_or_insert_with(every);
                states.retain(|state| asked.contains(&i64::from(state.value())) != denies);
                return Ok(());
            }
            ("key_gone", _) => {
                let asked = numbers()?;
                match (asked.contains(&1), asked.contains(&0)) {
                    // Every object is one of the two, and none is neither.
                    (true, true) => (By::Id(Texts::Are(Vec::new())), !denies),
                    (gone, _) => (By::Has(row), denies == gone),
                }
            }
            (_, "less" | "before") => {
                // No number that can be asked for is the least of all.
                let to = numbers()?[0].saturating_sub(1);
                (By::AttributeBetween(row, i64::MIN, to), denies)
            }
            (_, "at_least" | "after") => {
                (By::AttributeBetween(row, numbers()?[0], i64::MAX), denies)
            }
            _ => (By::AttributeNumber(row, numbers()?), denies),
        };
        self.filters.push(Filter { denies, by });
        Ok(())
    }
}

/// The number that the catalogue has of a value of a field.
fn number(field: &str, value: &str) -> Option<i64> {
    match field {
        "length" => {
            let digits = value.bytes().all(|byte| byte.is_ascii_digit());
            value.parse::<i32>().ok().filter(|_| digits).map(i64::from)
        }
        "key_gone" => value.parse::<bool>().ok().map(i64::from),
        "initial_date" => {
            // KMIP counts whole seconds: that in which a moment falls is before it.
            let at = super::audit::time(value)?;
            let seconds = match at.duration_since(SystemTime::UNIX_EPOCH) {
                Ok(since) => since.as_secs() + u64::from(since.subsec_nanos() > 0),
                Err(before) => return Some(-i64::try_from(before.duration().as_secs()).ok()?),
            };
            i64::try_from(seconds).ok()
        }
        _ => {
            let (parameter, tag, kind) = FILTERS.into_iter().find(|one| one.0 == field)?;
            Some(match filter(parameter, tag, kind, value).ok()? {
                Attribute::ObjectType(one) => one.value().into(),
                Attribute::State(one) => one.value().into(),
                Attribute::CryptographicAlgorithm(one) => one.value().into(),
                Attribute::CryptographicUsageMask(mask) => mask.bits().into(),
                _ => return None,
            })
        }
    }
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
    let named = |tag: Tag, value: Option<u32>| -> Answered {
        let item = value.map(|value| Ttlv::new(tag, ttlv::Value::Enumeration(value)));
        let written = item.as_ref().map(json_of).transpose()?;
        Ok(written.map_or(Value::Null, |mut written| written["value"].take()))
    };
    let curve = object.curve.map(|one| one.value());
    let secret_data_type = object.secret_data_type.map(|one| one.value());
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
        "curve": named(Tag::RecommendedCurve, curve)?,
        "certificate_type": first(Tag::CertificateType)?,
        "secret_data_type": named(Tag::SecretDataType, secret_data_type)?,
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
