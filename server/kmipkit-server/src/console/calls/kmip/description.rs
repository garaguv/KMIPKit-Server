//! `describeKmip`: what the messages of KMIP are made of, as `kmipkit` says it of the
//! standard, with the rules of the attributes of this server.

use kmipkit::Version;
use kmipkit::protocol::description::{FieldDescription, Form, MadeOf, operation};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{Enumeration as _, ItemType, Tag};
use kmipkit_server_core::core::{OBJECT_TYPES, described_attributes};
use serde_json::{Map, Value, json};

use super::{Answered, Ask, Refused};

/// The operations that this server performs in the console, in one version, and all
/// they are made of.
pub fn describe_kmip(ask: &Ask<'_>) -> Answered {
    let version = match ask.query("version") {
        Some("2.0") => Version::V2_0,
        Some("2.1") => Version::V2_1,
        Some("3.0") => Version::V3_0,
        _ => {
            let why = "must be 2.0, 2.1 or 3.0";
            return Err(Refused::bad_request(Some("version"), why));
        }
    };
    let mut parts = Parts::of(version);
    let performed = ask.kmip().performed().into_iter();
    let operations: Vec<_> = performed
        .filter_map(|name| operation(name, version))
        .map(|described| {
            json!({
                "name": described.operation.wire_name(),
                "summary": plain(described.doc),
                "request": parts.fields(&described.request),
                "response": parts.fields(&described.response),
            })
        })
        .collect();
    let attributes: Vec<_> = described_attributes(version)
        .iter()
        .map(|kept| {
            json!({
                "tag": kept.field.tag.map(Tag::wire_name),
                "values": parts.values(&kept.field.forms),
                "many": kept.many,
                "set_by": kept.set_by,
                "change": kept.change,
                "delete": kept.delete,
                "summary": plain(kept.field.doc),
            })
        })
        .collect();
    Ok(json!({
        "version": ask.query("version"),
        "operations": operations,
        "attributes": attributes,
        "objects": parts.objects,
        "structures": parts.structures,
        "enumerations": parts.enumerations,
        "masks": parts.masks,
    }))
}

/// What the fields are made of, each once, found as they are written.
struct Parts {
    version: Version,
    /// What an `@object` may be, once one was found.
    objects: Vec<Value>,
    structures: Map<String, Value>,
    enumerations: Map<String, Value>,
    masks: Map<String, Value>,
}

impl Parts {
    fn of(version: Version) -> Parts {
        Parts {
            version,
            objects: Vec::new(),
            structures: Map::new(),
            enumerations: Map::new(),
            masks: Map::new(),
        }
    }

    fn fields(&mut self, fields: &[FieldDescription]) -> Vec<Value> {
        fields.iter().flat_map(|field| self.field(field)).collect()
    }

    /// A field, or several for one whose tag is that of what it is. None for the items
    /// that the standard does not define, of which there is nothing to say.
    fn field(&mut self, field: &FieldDescription) -> Vec<Value> {
        let written = |tag: Option<&str>, values: Value, required: bool| {
            json!({
                "tag": tag,
                "values": values,
                "required": required,
                "repeated": field.repeated,
                "secret": field.forms.iter().any(|form| form.secret),
                "summary": plain(field.doc),
            })
        };
        if let Some(tag) = field.tag {
            let values = self.values(&field.forms);
            return vec![written(Some(tag.wire_name()), values, field.required)];
        }
        let structures = field.forms.iter().filter_map(|form| match form.made_of {
            MadeOf::Structure(structure) => Some((structure.name, form)),
            _ => None,
        });
        let structures: Vec<_> = structures.collect();
        // Those that this server keeps, if it may be any object.
        let kept = structures.iter().filter_map(|&(name, form)| {
            let object = ManagedObject::object_type_of(Tag::from_wire_name(name)?)?;
            OBJECT_TYPES
                .contains(&object)
                .then_some((object, name, form))
        });
        let kept: Vec<_> = kept.collect();
        if kept.len() == OBJECT_TYPES.len() {
            if self.objects.is_empty() {
                for &(object, name, form) in &kept {
                    self.values(std::slice::from_ref(form));
                    self.objects.push(json!({
                        "object_type": object.wire_name(), "tag": name, "structure": name,
                    }));
                }
            }
            let any = json!([{ "type": "Structure", "of": "@object" }]);
            return vec![written(None, any, field.required)];
        }
        // One of them has to be there, and none by itself.
        let one_of = structures.into_iter().map(|(name, form)| {
            let values = self.values(std::slice::from_ref(form));
            written(Some(name), values, false)
        });
        one_of.collect()
    }

    /// The forms of a value. What they are made of is described too. A structure that
    /// the standard does not define, which the value of a vendor may be, is left out:
    /// nobody could draw it.
    fn values(&mut self, forms: &[Form]) -> Value {
        let defined = |form: &&Form| {
            form.item_type != ItemType::Structure || !matches!(form.made_of, MadeOf::Plain)
        };
        let forms = forms.iter().filter(defined).map(
            |form| json!({ "type": form.item_type.wire_name(), "of": self.made_of(&form.made_of) }),
        );
        forms.collect()
    }

    fn made_of(&mut self, made_of: &MadeOf) -> Option<String> {
        match made_of {
            MadeOf::Enumeration(values) | MadeOf::Mask(values) => {
                let all = match made_of {
                    MadeOf::Mask(_) => &mut self.masks,
                    _ => &mut self.enumerations,
                };
                let name = values.name.replace(' ', "");
                all.entry(&name).or_insert_with(|| {
                    let entries = values.entries(self.version);
                    entries.iter().map(|entry| entry.wire_name).collect()
                });
                Some(name)
            }
            MadeOf::Structure(structure) => {
                let name = structure.name;
                if !self.structures.contains_key(name) {
                    // Before its fields: one may be made of it again.
                    self.structures.insert(name.to_owned(), Value::Null);
                    let fields = self.fields(&structure.fields(self.version));
                    self.structures.insert(name.to_owned(), fields.into());
                }
                Some(name.to_owned())
            }
            MadeOf::Attributes => Some("@attributes".to_owned()),
            MadeOf::Attribute => Some("@attribute".to_owned()),
            _ => None,
        }
    }
}

/// A text of the library, which is Markdown, as a sentence to be read: with no marks,
/// and of a link its words. `None` if it says nothing.
fn plain(markdown: &str) -> Option<String> {
    let mut text = String::with_capacity(markdown.len());
    let mut rest = markdown;
    while let Some(at) = rest.find(['*', '`', '[', ']']) {
        text.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        // Where a link leads, after its words.
        let leads = after.strip_prefix('(').and_then(|to| to.split_once(')'));
        rest = match leads {
            Some((_, after)) if rest[at..].starts_with(']') => after,
            _ => after,
        };
    }
    text.push_str(rest);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
#[path = "description/tests.rs"]
mod tests;
