//! The objects of the server, for whoever operates it: what its web console
//! shows (`docs/decisions/0101-the-api-of-the-console.md`).
//!
//! **This is the one place where the wall between the clients is crossed.** A
//! client of KMIP is never told that an object of another is there, nor how
//! many there are. Whoever operates the server has to see them all, and is let
//! in by another door. Nothing else may use this: a test holds that.
//!
//! What it gives has no field for a key, its reference or what the catalogue
//! keeps of the object, so nothing of them can be shown by mistake.

use std::collections::HashSet;

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute as Given, Link};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{Enumeration, ObjectType, RecommendedCurve, SecretDataType, State, Tag};

use super::{Begins, Core, attributes, locate, material};
use crate::store::{
    Filter, InTenant, JournalEntry, KeyClass, ObjectId, Search, StateAt, Store as _, StoreError,
    Stored, Transaction,
};

/// What is shown of an object.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    /// Its tenant: another may have an object with the same identifier.
    pub tenant: String,
    /// Its identifier.
    pub id: ObjectId,
    /// Which change of the object this is.
    pub version: u64,
    /// The client it belongs to.
    pub owner: String,
    /// The class of its key in the backend and what it is called there, if it
    /// has one.
    pub key: Option<(KeyClass, ObjectId)>,
    /// The curve of its *Cryptographic Domain Parameters*.
    pub curve: Option<Enumerated<RecommendedCurve>>,
    /// What kind of secret datum it is, if the catalogue has it.
    pub secret_data_type: Option<Enumerated<SecretDataType>>,
    /// What a client of KMIP 3.0 would be told, then what only 2.x can write,
    /// with nothing secret.
    pub attributes: Vec<Given>,
}

/// The attributes of an object that a page of them has: the others may be large, and
/// are of [`Core::look_at_object`].
const IN_A_PAGE: [Tag; 8] = [
    Tag::ObjectType,
    Tag::CertificateType,
    Tag::State,
    Tag::Name,
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::InitialDate,
    Tag::KeyValuePresent,
];

/// How many bytes of text a page has, if it has more than one item: then it ends
/// before it is full. Clients choose the names of what they have, and how many.
pub(super) const BYTES_OF_A_PAGE: usize = 1 << 20;

/// How many bytes this is in JSON.
pub(super) fn written(text: &str) -> usize {
    let of = |c: char| match c {
        '"' | '\\' => 2,
        c if c.is_control() => 6,
        c => c.len_utf8(),
    };
    text.chars().map(of).sum()
}

/// What a page of objects is asked for: those that are all of it.
#[derive(Clone, Copy)]
pub struct Sought<'a> {
    /// Of this tenant alone.
    pub tenant: Option<&'a str>,
    /// Of this client alone.
    pub owner: Option<&'a str>,
    /// As a *Locate* of KMIP 3.0 reads it.
    pub attributes: &'a [Given],
    /// What a *Locate* cannot ask.
    pub filters: &'a [Filter],
    /// In one of these states now.
    pub states: Option<&'a [State]>,
    /// Of the tenants for which this is true.
    pub tenants: &'a dyn Fn(&str) -> bool,
    /// After the place where the page before ended.
    pub after: Option<i64>,
    /// So many at most.
    pub most: u32,
}

/// A page of the objects of every client.
#[derive(Debug, Clone, PartialEq)]
pub struct SeenPage {
    /// The most recently created first, with the attributes that a list has
    /// and no counters.
    pub objects: Vec<Seen>,
    /// The place of the last one, if there are more.
    pub next: Option<i64>,
    /// How many there are in all, and whether there are more than that. In the
    /// first page alone.
    pub found: Option<(u32, bool)>,
}

/// An object with what is around it.
#[derive(Debug, Clone, PartialEq)]
pub struct SeenWhole {
    /// The object, with its counters.
    pub object: Seen,
    /// Its links.
    pub links: Vec<SeenLink>,
    /// The operation that is open on it in the journal.
    pub half_done: Option<JournalEntry>,
}

/// A link of an object to another of its tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenLink {
    /// Its attribute in KMIP 3.0, as KMIP writes it in JSON: `PublicKeyLink`.
    pub kind: String,
    /// What it names.
    pub id: String,
    /// Whether it is there: an object that [`Core::look_at_object`] finds, or a group
    /// that is not destroyed. Not of one that is named by its *Name*.
    pub exists: bool,
}

/// Objects, each with its place among those of the catalogue.
type Places = Vec<(i64, InTenant)>;

/// The objects of every client of these tenants that a search finds, with their
/// places, and how many there are if they are to be counted. The wall is crossed here.
//
// shortcut: a question for each tenant, by the index that begins with it; one for all,
// with an index of its own, when a server has hundreds.
fn of_every_client(
    tx: &mut dyn Transaction,
    tenants: &[String],
    owner: Option<&str>,
    search: &Search,
    before: Option<i64>,
    count_up_to: Option<u32>,
) -> Result<(Places, Option<u32>), StoreError> {
    let mut found = Places::new();
    for tenant in tenants {
        let of_it = tx.find_of_every_client(tenant, owner, search, before)?;
        let of_it = of_it.into_iter();
        found.extend(of_it.map(|(place, id)| (place, (tenant.clone(), id))));
    }
    // The places are of the whole catalogue: the newest first, whose ever it is.
    found.sort_unstable_by_key(|(place, _)| std::cmp::Reverse(*place));
    found.truncate(search.limit as usize);
    let count = match count_up_to {
        // A first page that is not full has them all.
        Some(_) if found.len() < search.limit as usize => u32::try_from(found.len()).ok(),
        Some(most) => {
            let mut count = 0;
            for tenant in tenants {
                if count < most {
                    count += tx.count_of_every_client(tenant, owner, search, most - count)?;
                }
            }
            Some(count)
        }
        None => None,
    };
    Ok((found, count))
}

impl Core {
    /// The objects that are what is sought, destroyed or not. A page with much text
    /// ends before it is full: there is one object at least.
    ///
    /// They are not of one moment: a list that is read every few seconds would make the
    /// requests of KMIP that change something begin again (decision 0106, point 7).
    pub fn look_at_objects(&self, sought: &Sought<'_>) -> Result<SeenPage, StoreError> {
        let &Sought {
            owner, after, most, ..
        } = sought;
        let now = attributes::now();
        let mut search = Search {
            // One more, to know whether there are more.
            limit: most.saturating_add(1),
            filters: sought.filters.to_vec(),
            ..Search::default()
        };
        let mut possible =
            locate::asked(sought.attributes, &mut search, Version::V3_0, now).map_err(cannot)?;
        if let Some(states) = sought.states {
            let at = search.state_at.get_or_insert_with(|| StateAt {
                states: states.to_vec(),
                now,
                protect_stop: true,
            });
            at.states.retain(|state| states.contains(state));
            possible &= !at.states.is_empty();
        }
        if !possible {
            let (objects, next) = (Vec::new(), None);
            let found = after.is_none().then_some((0, false));
            return Ok(SeenPage {
                objects,
                next,
                found,
            });
        }
        let mut tenants = match sought.tenant {
            Some(tenant) => vec![tenant.to_owned()],
            None => {
                let all = self.store.tenants()?.into_iter();
                all.map(|tenant| tenant.name).collect()
            }
        };
        tenants.retain(|tenant| (sought.tenants)(tenant));
        let count_most = self.settings.locate_count_most;
        let page = |tx: &mut dyn Transaction| {
            let count = after.is_none().then(|| count_most.saturating_add(1));
            let (mut places, count) = of_every_client(tx, &tenants, owner, &search, after, count)?;
            let more = places.len() > most as usize;
            places.truncate(most as usize);
            let mut next = places.last().filter(|_| more).map(|(place, _)| *place);
            let found = count.map(|count| (count.min(count_most), count > count_most));
            // shortcut: two questions for each object, 400 for the longest page;
            // one for all of them when a page is too slow.
            let mut objects = Vec::new();
            let (mut bytes, mut last) = (0, None);
            for (place, (tenant, id)) in places {
                if let Some(stored) = tx.object(&tenant, &id)? {
                    let mut object = seen(tenant, stored, now)?;
                    object
                        .attributes
                        .retain(|one| IN_A_PAGE.iter().any(|tag| one.tag() == *tag));
                    bytes += object.attributes.iter().map(name_bytes).sum::<usize>();
                    if bytes > BYTES_OF_A_PAGE && !objects.is_empty() {
                        next = last;
                        break;
                    }
                    objects.push(object);
                }
                last = Some(place);
            }
            Ok(SeenPage {
                objects,
                next,
                found,
            })
        };
        self.tried(page, Begins::Adding)
    }

    /// An object of any client of this tenant, in any state. `None` if there is none,
    /// or it is of no client.
    pub fn look_at_object(&self, tenant: &str, id: &str) -> Result<Option<SeenWhole>, StoreError> {
        self.transact(|tx| {
            let Some(id) = tx.those_of_every_client(tenant, &[id])?.pop() else {
                return Ok(None);
            };
            let Some(stored) = tx.object(tenant, &id)? else {
                return Ok(None);
            };
            let counted = attributes::is_counted(&stored.object);
            let mut object = seen(tenant.to_owned(), stored, attributes::now())?;
            if counted {
                let uses = tx.counted(tenant, &id)?;
                attributes::add_counters(&mut object.attributes, &uses);
            }
            let ends: Vec<_> = object.attributes.iter().filter_map(link).collect();
            // Each where it lives: a group is of the users that KMIP made, and of no
            // client. One question for each of the two.
            let of = |groups: bool| -> Vec<&str> {
                let ends = ends
                    .iter()
                    .filter(|(kind, _)| is_of_a_group(kind) == groups);
                ends.filter_map(|(_, end)| identified(end)).collect()
            };
            let (objects, groups) = (of(false), of(true));
            let mut there = HashSet::new();
            if !objects.is_empty() {
                let found = tx.those_of_every_client(tenant, &objects)?.into_iter();
                there.extend(found.map(|id| (false, id.0)));
            }
            if !groups.is_empty() {
                let found = tx.groups_of_every_client(tenant, &groups)?.into_iter();
                there.extend(found.map(|id| (true, id.0)));
            }
            let links = ends.into_iter().filter_map(|(kind, end)| {
                let (id, exists) = match end {
                    Identifier::Id(id) | Identifier::Reference(id) => {
                        let end = (is_of_a_group(&kind), id);
                        let exists = there.contains(&end);
                        (end.1, exists)
                    }
                    Identifier::Name(name) => (name, false),
                    // Of the request it came in: it names nothing now.
                    _ => return None,
                };
                Some(SeenLink { kind, id, exists })
            });
            let links = links.collect();
            let half_done = tx.journal_open_on(tenant, &id)?;
            Ok(Some(SeenWhole {
                object,
                links,
                half_done,
            }))
        })
    }
}

fn seen(tenant: String, stored: Stored, now: i64) -> Result<Seen, StoreError> {
    let object = stored.object;
    let attributes = attributes::shown(&object, now).map_err(cannot)?;
    let label = object.keyed().map(|(label, _)| label);
    let curve = attributes.iter().find_map(|one| match one {
        Given::CryptographicDomainParameters(of) => of.recommended_curve,
        _ => None,
    });
    // No attribute says it: it is in what the catalogue keeps of the object, with no secret.
    let is_secret_data = object.object_type == ObjectType::SecretData;
    let kept = object.public.as_deref().filter(|_| is_secret_data);
    let secret_data_type = match kept.and_then(material::opened) {
        Some(ManagedObject::SecretData(secret)) => Some(secret.secret_data_type),
        _ => None,
    };
    Ok(Seen {
        curve,
        secret_data_type,
        tenant,
        version: stored.version,
        key: object.class.zip(label),
        id: object.id,
        owner: object.owner,
        attributes,
    })
}

/// How many bytes a name takes in a page. What else a page has of an object is small.
fn name_bytes(attribute: &Given) -> usize {
    match attribute {
        Given::Name(name) => written(&name.value) + 3,
        _ => 0,
    }
}

/// Whether a link of this kind is to a group of users. That to a credential is of a
/// user, which is not shown here.
fn is_of_a_group(kind: &str) -> bool {
    kind == Tag::GroupLink.wire_name()
}

/// What the end of a link names, if it is by an identifier.
fn identified(end: &Identifier) -> Option<&str> {
    match end {
        Identifier::Id(id) | Identifier::Reference(id) => Some(id),
        _ => None,
    }
}

/// The link that an attribute is, if it is one: its kind and its other end.
fn link(attribute: &Given) -> Option<(String, Identifier)> {
    if let Given::GroupLink(group) = attribute {
        return Some((Tag::GroupLink.wire_name().to_owned(), group.clone()));
    }
    let link = attribute.as_link()?;
    let tag = Link::tag(link.link_type, Version::V3_0).map(Enumeration::wire_name);
    // One that KMIP 3.0 has not.
    let kind = tag.map_or_else(
        || format!("{:#010X}", link.link_type.value()),
        str::to_owned,
    );
    Some((kind, link.linked_object))
}

fn cannot(refused: Refusal) -> StoreError {
    StoreError::Invalid(refused.message)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// The files of a folder, and of those in it, that have one of these words.
    fn having(root: &Path, folder: &Path, words: &[&str], found: &mut Vec<String>) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                having(root, &path, words, found);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                if words.iter().any(|word| text.contains(word)) {
                    let name = path.strip_prefix(root).unwrap().to_string_lossy();
                    found.push(name.replace('\\', "/"));
                }
            }
        }
    }

    /// The store, this file, and the calls of the console. Of the operations of KMIP, `wrap.rs`
    /// alone: whether a half of a key is in the tenant, and never whose it is (decision 0118).
    #[test]
    fn nothing_but_the_console_crosses_the_wall() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let all = |words: &[&str]| {
            let mut found = Vec::new();
            for package in [
                "kmipkit-server-core",
                "kmipkit-server-postgres",
                "kmipkit-server",
            ] {
                having(root, &root.join(package).join("src"), words, &mut found);
            }
            found.sort();
            found
        };
        assert_eq!(
            all(&[
                "find_of_every_client",
                "those_of_every_client",
                "groups_of_every_client",
                "count_of_every_client"
            ]),
            [
                "kmipkit-server-core/src/core/look.rs",
                "kmipkit-server-core/src/core/wrap.rs",
                "kmipkit-server-core/src/store.rs",
                "kmipkit-server-core/src/store/battery.rs",
                "kmipkit-server-core/src/store/failing.rs",
                "kmipkit-server-core/src/store/watched.rs",
                "kmipkit-server-postgres/src/store.rs",
            ]
        );
        assert_eq!(
            all(&["look_at_object"]),
            [
                "kmipkit-server-core/src/core/look.rs",
                "kmipkit-server/src/console/calls/objects.rs",
            ]
        );
    }
}
