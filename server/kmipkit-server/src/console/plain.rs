//! KMIP in plain JSON: `askKmip`, the address that each operation has
//! (`docs/decisions/0104-an-address-for-each-operation-of-kmip.md`).
//!
//! The fields of an operation become the items of its message, and those of its answer
//! come back the same way, by the description that the library gives of each and that
//! `describeKmip` shows. No operation is here by its name.
//!
//! **Nothing here leaves a key in memory that nobody erases.** What comes is read where
//! it is ([`json`]) and copied once, into an item of the library, which erases itself.
//! What goes is written from the items into memory that has room for all of it.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::io;

use kmipkit::Version;
use kmipkit::codec;
use kmipkit::protocol::description::{self, FieldDescription, Form, MadeOf, Values};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{Enumeration as _, ItemType, Operation, ResultReason, Tag};
use kmipkit::ttlv::{TagId, Ttlv, Value};
use kmipkit_server_core::core::{OBJECT_TYPES, described_attributes};
use kmipkit_server_core::door::Refusal;
use kmipkit_server_core::door::console::Body;

use super::frame::{Ask, Refused};
use json::Json;

// By their path, as this file is.
#[path = "json.rs"]
mod json;
#[cfg(test)]
#[path = "plain/tests.rs"]
pub(crate) mod tests;

/// `askKmip`, by its name in the audit trail.
pub const ASK_KMIP: &str = "askKmip";

/// `askKmip`: does the operation of the path with the fields of the body.
pub fn ask_kmip<S>(ask: &Ask<'_, S>) -> Result<Body, Refused> {
    let version = version(Some(ask.query("version").unwrap_or("3.0")))?;
    let kmip = ask.kmip();
    let operation = Operation::from_wire_name(ask.in_path("operation"))
        .filter(|operation| kmip.performed().contains(operation))
        .and_then(|operation| description::operation(operation, version));
    let Some(operation) = operation else {
        let why =
            format!("this server does not do that operation of KMIP {version} in the console");
        return Err(Refused::new(404, "no_such_operation", why));
    };
    let body = json::read(ask.body()).map_err(|why| Refused::bad_request(None, why))?;
    let plain = Plain::of(version);
    let request = plain
        .read(&operation.request, &body)
        .map_err(|wrong| Refused::bad_request(wrong.at.as_deref(), wrong.why))?;
    let answer = kmip
        .ask(ASK_KMIP, version, operation.operation, request)
        .map_err(refused)?;
    plain.write(&operation.response, &answer).map_err(|why| {
        log::error!("an answer of KMIP cannot be written as JSON: {why}");
        let why = "the server failed: its answer is not given; what was asked may be done";
        refused(Refusal::new(ResultReason::GeneralFailure, why))
    })
}

/// The version of KMIP that a query asks for.
pub fn version(asked: Option<&str>) -> Result<Version, Refused> {
    let mut all = Version::ALL.into_iter();
    all.find(|version| asked == Some(&*version.to_string()))
        .ok_or_else(|| Refused::bad_request(Some("version"), "must be 2.0, 2.1 or 3.0"))
}

/// What KMIP refused, as a problem: decision 0104, point 4.
fn refused(refusal: Refusal) -> Refused {
    let reason = refusal.reason.wire_name();
    let status = match refusal.reason {
        ResultReason::PermissionDenied | ResultReason::AuthenticationNotSuccessful => 403,
        ResultReason::GeneralFailure | ResultReason::CryptographicFailure => 500,
        _ if reason.ends_with("NotFound") => 404,
        _ => 422,
    };
    Refused {
        reason: Some(reason),
        ..Refused::new(status, "kmip_refused", refusal.message)
    }
}

/// What is wrong of what was sent, and where: `Attributes.Name[1]`, or `None` if it is
/// of the whole. It has no name but those of KMIP, and no value.
#[derive(Debug, PartialEq, Eq)]
struct Wrong {
    at: Option<String>,
    why: &'static str,
}

impl From<&'static str> for Wrong {
    fn from(why: &'static str) -> Wrong {
        Wrong { at: None, why }
    }
}

impl Wrong {
    /// The same, in the field `name` of what it was in.
    fn inside(self, name: impl std::fmt::Display) -> Wrong {
        let at = match self.at {
            Some(at) => format!("{name}.{at}"),
            None => name.to_string(),
        };
        Wrong {
            at: Some(at),
            ..self
        }
    }
}

/// A field, with one tag.
#[derive(Clone)]
struct Field {
    tag: Tag,
    /// The forms that its value may have, the usual one first. There is one at least.
    forms: Vec<Form>,
    required: bool,
    /// Whether there may be several: then they are a list, though there is one.
    repeated: bool,
    /// Whether it is one of those of which one has to be there: an object of KMIP.
    one_of: bool,
}

impl Field {
    /// Whether a list is several values, and not one that is a mask. A date that an
    /// object has once is there twice in a *Locate*: from one to the other.
    fn takes_several(&self, in_attributes: bool) -> bool {
        self.repeated || in_attributes && self.forms[0].item_type == ItemType::DateTime
    }
}

/// What a value is by its JSON alone, whatever its type.
enum Shape {
    Boolean,
    Number,
    Text,
    /// A list: the names of a mask.
    Names,
    /// An object, with these fields: `None` for one that KMIP does not have.
    Fields(Vec<Option<Tag>>),
}

impl Shape {
    /// `None` if it can be no value.
    fn of(json: &Json<'_>) -> Option<Shape> {
        Some(match json {
            Json::Null | Json::OtherNumber => return None,
            Json::Boolean(_) => Shape::Boolean,
            Json::Number(_) => Shape::Number,
            Json::Text(_) => Shape::Text,
            Json::List(_) => Shape::Names,
            Json::Object(fields) => {
                let tags = fields.iter().map(|(name, _)| Tag::from_wire_name(name));
                Shape::Fields(tags.collect())
            }
        })
    }

    /// Of an item, as it is written.
    fn of_item(item: &Ttlv, is_mask: bool) -> Shape {
        match &item.value {
            Value::Structure(items) => {
                Shape::Fields(items.iter().map(|item| item.tag.known()).collect())
            }
            Value::Boolean(_) => Shape::Boolean,
            Value::Integer(_) if is_mask => Shape::Names,
            Value::Integer(_) | Value::Interval(_) => Shape::Number,
            Value::LongInteger(number) | Value::DateTimeExtended(number) if is_exact(*number) => {
                Shape::Number
            }
            _ => Shape::Text,
        }
    }
}

/// Whether every reader of JSON has this number as it is: the others go in hexadecimal.
fn is_exact(number: i64) -> bool {
    number.unsigned_abs() < 1 << 52
}

/// The structures that what has no tag of its own may be, by their names, which are
/// their tags; and whether it is any object that this server keeps. None for the items
/// that the standard does not define.
pub fn structures_of(field: &FieldDescription) -> (Vec<(Tag, Form)>, bool) {
    let structures = field.forms.iter().filter_map(|form| match form.made_of {
        MadeOf::Structure(structure) => Some((Tag::from_wire_name(structure.name)?, *form)),
        _ => None,
    });
    let structures: Vec<_> = structures.collect();
    let is_kept = |(tag, _): &&(Tag, Form)| {
        ManagedObject::object_type_of(*tag).is_some_and(|object| OBJECT_TYPES.contains(&object))
    };
    let kept: Vec<_> = structures.iter().filter(is_kept).copied().collect();
    match kept.len() == OBJECT_TYPES.len() {
        true => (kept, true),
        false => (structures, false),
    }
}

/// Whether the standard says what a form is made of: of a structure of a vendor there is
/// nothing to say.
pub fn is_defined(form: &Form) -> bool {
    form.item_type != ItemType::Structure || !matches!(form.made_of, MadeOf::Plain)
}

fn is_mask(form: &Form) -> bool {
    matches!(form.made_of, MadeOf::Mask(_))
}

/// The conversion, in one version of KMIP.
struct Plain {
    version: Version,
    /// Every attribute that this server keeps, once one is needed.
    attributes: OnceCell<Vec<Field>>,
}

impl Plain {
    fn of(version: Version) -> Plain {
        Plain {
            version,
            attributes: OnceCell::new(),
        }
    }

    /// The fields of a payload or of a structure, with one for each object in the place
    /// of what may be any.
    fn fields(&self, described: &[FieldDescription]) -> Vec<Field> {
        let one = |field: &FieldDescription| {
            let of = |tag, forms| Field {
                tag,
                forms,
                required: field.required && field.tag.is_some(),
                repeated: field.repeated,
                one_of: field.required && field.tag.is_none(),
            };
            match field.tag {
                Some(tag) => {
                    let forms = field.forms.iter().filter(|form| is_defined(form));
                    let forms: Vec<_> = forms.copied().collect();
                    // One that can be nothing but what the standard does not define is
                    // none: every field has a form.
                    match forms.is_empty() {
                        true => Vec::new(),
                        false => vec![of(tag, forms)],
                    }
                }
                None => {
                    let structures = structures_of(field).0.into_iter();
                    structures.map(|(tag, form)| of(tag, vec![form])).collect()
                }
            }
        };
        described.iter().flat_map(one).collect()
    }

    /// What may be inside of a structure.
    fn inside(&self, form: &Form) -> Cow<'_, [Field]> {
        match form.made_of {
            MadeOf::Structure(structure) => self.fields(&structure.fields(self.version)).into(),
            MadeOf::Attributes | MadeOf::Attribute => {
                let attributes = || {
                    let all = described_attributes(self.version).into_iter();
                    let all = all.flat_map(|attribute| {
                        let mut fields = self.fields(std::slice::from_ref(&attribute.field));
                        fields
                            .iter_mut()
                            .for_each(|field| field.repeated = attribute.many);
                        fields
                    });
                    all.collect()
                };
                self.attributes.get_or_init(attributes).as_slice().into()
            }
            _ => Cow::Borrowed(&[]),
        }
    }

    /// The form that a value takes if it does not say its type: the first of these that
    /// can be it.
    fn usual<'a>(&self, forms: &[&'a Form], shape: &Shape) -> Option<&'a Form> {
        let first = |can_be: &dyn Fn(&Form) -> bool| {
            let mut forms = forms.iter().copied();
            forms.find(|form| can_be(form))
        };
        match shape {
            Shape::Boolean => first(&|form| form.item_type == ItemType::Boolean),
            Shape::Text => {
                first(&|form| !matches!(form.item_type, ItemType::Structure | ItemType::Boolean))
            }
            Shape::Number => first(&|form| {
                matches!(
                    form.item_type,
                    ItemType::Integer
                        | ItemType::LongInteger
                        | ItemType::BigInteger
                        | ItemType::Interval
                        | ItemType::DateTimeExtended
                )
            }),
            Shape::Names => first(&is_mask),
            // The first that has every field that is there, and lacks none if there is one:
            // the numbers of a key are those of one of several.
            Shape::Fields(tags) => {
                let is_structure = |form: &Form| form.item_type == ItemType::Structure;
                if forms.iter().filter(|form| is_structure(form)).count() < 2 {
                    return first(&is_structure);
                }
                let holds = |form: &Form, whole: bool| {
                    let fields = self.inside(form);
                    let is_there = |field: &Field| tags.contains(&Some(field.tag));
                    let mut tags = tags.iter();
                    is_structure(form)
                        && tags.all(|tag| fields.iter().any(|field| Some(field.tag) == *tag))
                        && (!whole
                            || fields
                                .iter()
                                .all(|field| !field.required || is_there(field)))
                };
                first(&|form| holds(form, true))
                    .or_else(|| first(&|form| holds(form, false)))
                    .or_else(|| first(&is_structure))
            }
        }
    }

    // --- What is asked ------------------------------------------------------------

    /// The payload of an operation.
    fn read(&self, described: &[FieldDescription], body: &Json<'_>) -> Result<Vec<Ttlv>, Wrong> {
        match body {
            Json::Object(values) => self.items(&self.fields(described), values, false),
            _ => Err("has to be an object, with the fields of the operation".into()),
        }
    }

    /// The items of an object, in the order of the fields, which KMIP asks for.
    fn items(
        &self,
        fields: &[Field],
        values: &[(json::Text<'_>, Json<'_>)],
        in_attributes: bool,
    ) -> Result<Vec<Ttlv>, Wrong> {
        for (name, _) in values {
            if fields.iter().any(|field| field.tag.wire_name() == &**name) {
                continue;
            }
            return Err(match Tag::from_wire_name(name) {
                Some(tag) => Wrong::from("is not a field that is taken here, in this version")
                    .inside(tag.wire_name()),
                // Its name is what somebody sent, and is not said.
                None => "has a field that KMIP does not have".into(),
            });
        }
        let (mut items, mut one_of) = (Vec::new(), 0);
        for field in fields {
            let name = field.tag.wire_name();
            let mut there = values.iter().filter(|(called, _)| &**called == name);
            let (value, twice) = (there.next(), there.next());
            if twice.is_some() {
                return Err(Wrong::from("is there twice").inside(name));
            }
            let before = items.len();
            match value {
                Some((_, Json::List(all))) if field.takes_several(in_attributes) => {
                    for (place, value) in all.iter().enumerate() {
                        let item = self.item(field, value);
                        items.push(
                            item.map_err(|wrong| wrong.inside(format_args!("{name}[{place}]")))?,
                        );
                    }
                }
                Some((_, value)) => {
                    items.push(
                        self.item(field, value)
                            .map_err(|wrong| wrong.inside(name))?,
                    );
                }
                None => {}
            }
            if field.required && items.len() == before {
                return Err(Wrong::from("is missing").inside(name));
            }
            one_of += usize::from(field.one_of && items.len() > before);
        }
        if one_of != 1 && fields.iter().any(|field| field.one_of) {
            return Err("has to have one object, such as SymmetricKey, and one alone".into());
        }
        Ok(items)
    }

    /// The item of a field with this value.
    fn item(&self, field: &Field, value: &Json<'_>) -> Result<Ttlv, Wrong> {
        let mut forms: Vec<&Form> = field.forms.iter().collect();
        let mut value = value;
        // No field of KMIP is called so: they begin with a capital letter.
        if let Json::Object(typed) = value
            && typed.iter().any(|(name, _)| &**name == "type")
        {
            let is_there = |name: &str| typed.iter().find(|(called, _)| &**called == name);
            let (Some((_, Json::Text(item_type))), Some((_, inside)), 2) =
                (is_there("type"), is_there("value"), typed.len())
            else {
                return Err("has to have its type and its value, and nothing else".into());
            };
            let item_type = ItemType::from_wire_name(item_type);
            forms.retain(|form| Some(form.item_type) == item_type);
            if forms.is_empty() {
                return Err("cannot be of the type that it says".into());
            }
            value = inside;
        }
        let shape = Shape::of(value);
        let form = shape.and_then(|shape| self.usual(&forms, &shape));
        let Some(form) = form else {
            return Err(must_be(forms[0]).into());
        };
        let made = match value {
            Json::Object(values) => {
                let is_one = matches!(form.made_of, MadeOf::Attribute);
                let of_any = is_one || matches!(form.made_of, MadeOf::Attributes);
                let items = self.items(&self.inside(form), values, of_any)?;
                if is_one && items.len() != 1 {
                    return Err("has to have one attribute, and one alone".into());
                }
                Value::Structure(items)
            }
            value => self
                .leaf(form, field.tag, value)
                .ok_or_else(|| must_be(form))?,
        };
        Ok(Ttlv::new(field.tag, made))
    }

    /// A value that is not a structure. `None` if this form cannot be it.
    fn leaf(&self, form: &Form, tag: Tag, value: &Json<'_>) -> Option<Value> {
        let bits = |digits: usize| match value {
            Json::Text(text) => bits(text, digits),
            _ => None,
        };
        let number = match value {
            Json::Number(number) if is_exact(*number) => Some(*number),
            _ => None,
        };
        let long = || number.or_else(|| Some(bits(16)?.cast_signed()));
        let text = || match value {
            Json::Text(text) => Some(&**text),
            _ => None,
        };
        // Copied once, to the size it has: what it becomes erases itself.
        let owned = || text().map(str::to_owned);
        Some(match form.item_type {
            ItemType::Integer => Value::Integer(match (form.made_of, value) {
                (MadeOf::Mask(mask), Json::List(names)) => {
                    let bit = |name: &Json<'_>| match name {
                        Json::Text(name) => self.named(&mask, name),
                        _ => None,
                    };
                    let mut bits = names.iter().map(bit);
                    bits.try_fold(0, |all, bit| Some(all | bit?))?.cast_signed()
                }
                (MadeOf::Mask(_), _) => return None,
                _ => match number {
                    Some(number) => i32::try_from(number).ok()?,
                    None => u32::try_from(bits(8)?).ok()?.cast_signed(),
                },
            }),
            ItemType::LongInteger => Value::LongInteger(long()?),
            ItemType::DateTimeExtended => Value::DateTimeExtended(long()?),
            ItemType::Interval => Value::Interval(match number {
                Some(number) => u32::try_from(number).ok()?,
                None => u32::try_from(bits(8)?).ok()?,
            }),
            ItemType::BigInteger => Value::BigInteger(match number {
                Some(number) => number.to_be_bytes().to_vec(),
                // Its sign is that of its first bit, so all of them are written.
                None => {
                    let digits = text()?.strip_prefix("0x")?;
                    let whole = !digits.is_empty() && digits.len().is_multiple_of(16);
                    bytes(digits).filter(|_| whole)?
                }
            }),
            ItemType::Enumeration => Value::Enumeration(match form.made_of {
                MadeOf::Enumeration(values) => self.named(&values, text()?)?,
                MadeOf::Attribute => Tag::from_wire_name(text()?)?.value(),
                // The standard gives them no name.
                _ => u32::try_from(bits(8)?).ok()?,
            }),
            ItemType::Boolean => match value {
                Json::Boolean(is) => Value::Boolean(*is),
                _ => return None,
            },
            ItemType::TextString => Value::TextString(owned()?),
            ItemType::Identifier => Value::Identifier(owned()?),
            ItemType::Reference => Value::Reference(owned()?),
            ItemType::NameReference => Value::NameReference(owned()?),
            ItemType::ByteString => Value::ByteString(bytes(text()?)?),
            ItemType::DateTime => date(tag, text()?)?,
            _ => return None,
        })
    }

    /// The number of a value of an enumeration, or of a bit of a mask: by its name in this
    /// version, or in hexadecimal, as one of a vendor is written.
    fn named(&self, values: &Values, name: &str) -> Option<u32> {
        let entries = values.entries(self.version);
        let mut entries = entries.iter();
        entries
            .find(|entry| entry.wire_name == name)
            .map(|entry| entry.value)
            .or_else(|| u32::try_from(bits(name, 8)?).ok())
    }

    // --- What is answered -----------------------------------------------------------

    /// The payload of an answer, in memory that is erased and that has room for all of it
    /// from the start: one that grew would leave copies that nobody erases.
    fn write(&self, described: &[FieldDescription], items: &[Ttlv]) -> io::Result<Body> {
        let (fields, mut length) = (self.fields(described), Counted(0));
        self.write_items(&mut length, &fields, items)?;
        let mut text = Vec::with_capacity(length.0);
        let written = self.write_items(&mut text, &fields, items);
        let text = Body::from(text);
        written.map(|()| text)
    }

    /// An object with these items: of those with the same tag, one field.
    fn write_items<W: io::Write>(
        &self,
        out: &mut W,
        fields: &[Field],
        items: &[Ttlv],
    ) -> io::Result<()> {
        let mut before = "{";
        for (place, item) in items.iter().enumerate() {
            let same = |other: &&Ttlv| other.tag == item.tag;
            if items[..place].iter().any(|other| same(&other)) {
                continue;
            }
            let field = fields.iter().find(|field| item.tag == field.tag);
            write!(out, "{before}\"{}\":", name_of(item.tag))?;
            before = ",";
            // What the description does not know may be there several times too.
            let is_list = field.is_some_and(|field| field.repeated)
                || items[place + 1..].iter().any(|other| same(&other));
            if is_list {
                out.write_all(b"[")?;
            }
            for (number, one) in items[place..].iter().filter(same).enumerate() {
                if number > 0 {
                    out.write_all(b",")?;
                }
                self.write_item(out, field, one)?;
            }
            if is_list {
                out.write_all(b"]")?;
            }
        }
        out.write_all(if items.is_empty() { b"{}" } else { b"}" })
    }

    /// The value of an item, with its type if by itself it would be taken for one of
    /// another.
    fn write_item<W: io::Write>(
        &self,
        out: &mut W,
        field: Option<&Field>,
        item: &Ttlv,
    ) -> io::Result<()> {
        let item_type = item.value.item_type();
        let forms: Vec<&Form> = field.iter().flat_map(|field| &field.forms).collect();
        let same = forms.iter().filter(|form| form.item_type == item_type);
        let same: Vec<&Form> = same.copied().collect();
        let is_mask = same.iter().any(|form| is_mask(form));
        let shape = Shape::of_item(item, is_mask);
        let usual = self.usual(&forms, &shape);
        let is_usual = field.is_none() || usual.is_some_and(|form| form.item_type == item_type);
        if !is_usual {
            write!(out, "{{\"type\":\"{}\",\"value\":", item_type.wire_name())?;
        }
        match &item.value {
            Value::Structure(items) => {
                let form = self.usual(&same, &shape);
                let fields = form.map_or(Cow::Borrowed(&[][..]), |form| self.inside(form));
                self.write_items(out, &fields, items)?;
            }
            _ => write_leaf(out, item, is_mask)?,
        }
        match is_usual {
            true => Ok(()),
            false => out.write_all(b"}"),
        }
    }
}

/// What a form takes, for whoever sent another thing.
fn must_be(form: &Form) -> &'static str {
    match form.item_type {
        ItemType::Structure => "has to be an object, with its fields",
        ItemType::Integer if is_mask(form) => "has to be the list of its names",
        ItemType::Integer
        | ItemType::LongInteger
        | ItemType::BigInteger
        | ItemType::Interval
        | ItemType::DateTimeExtended => {
            "has to be a whole number that fits in it, and from 2^52 on in hexadecimal: \"0x...\""
        }
        ItemType::Enumeration => "has to be one of its names in this version of KMIP",
        ItemType::Boolean => "has to be true or false",
        ItemType::ByteString => "has to be bytes, in hexadecimal digits",
        ItemType::DateTime => "has to be a date as RFC 3339 writes it, with its time zone",
        _ => "has to be a text",
    }
}

/// The number that `0x` and this many hexadecimal digits write.
fn bits(text: &str, digits: usize) -> Option<u64> {
    let written = text.strip_prefix("0x")?;
    let whole = written.len() == digits && written.bytes().all(|byte| byte.is_ascii_hexdigit());
    whole.then(|| u64::from_str_radix(written, 16).ok())?
}

/// The bytes that hexadecimal digits write. They may be a key: they are looked at
/// before, so that nothing is left of a part of them.
fn bytes(digits: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let (pairs, rest) = digits.as_bytes().as_chunks::<2>();
    let good = rest.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
    let byte = |[high, low]: &[u8; 2]| u8::try_from(digit(*high)? << 4 | digit(*low)?).ok();
    good.then(|| {
        let mut bytes = Vec::with_capacity(pairs.len());
        bytes.extend(pairs.iter().filter_map(byte));
        bytes
    })
}

/// A date, which the library reads.
fn date(tag: Tag, text: &str) -> Option<Value> {
    // Nothing that ends a string of JSON, nor the hexadecimal that is one of its forms.
    let is_of_it = |c: char| c.is_ascii_digit() || matches!(c, '-' | ':' | '.' | '+' | 'T' | 'Z');
    let item = text.chars().all(is_of_it).then(|| {
        let tag = tag.wire_name();
        format!(r#"{{"tag":"{tag}","type":"DateTime","value":"{text}"}}"#)
    })?;
    Some(codec::json::decode(&item).ok()?.value.clone())
}

/// The name of a tag, or its number if it has none.
fn name_of(tag: TagId) -> Cow<'static, str> {
    match tag.known() {
        Some(tag) => tag.wire_name().into(),
        None => format!("0x{:06X}", tag.raw()).into(),
    }
}

/// The value of an item that is not a structure.
fn write_leaf<W: io::Write>(out: &mut W, item: &Ttlv, is_mask: bool) -> io::Result<()> {
    match &item.value {
        // Those that may be a key or a password: with no copy of them.
        Value::TextString(text)
        | Value::Identifier(text)
        | Value::Reference(text)
        | Value::NameReference(text) => Ok(serde_json::to_writer(out, text)?),
        Value::ByteString(bytes) => {
            out.write_all(b"\"")?;
            write_digits(out, bytes)?;
            out.write_all(b"\"")
        }
        Value::BigInteger(bytes) => {
            out.write_all(b"\"0x")?;
            write_digits(out, bytes)?;
            out.write_all(b"\"")
        }
        // The others as the library writes them, which is the JSON of KMIP.
        _ => {
            let written = codec::json::encode(item).map_err(io::Error::other)?;
            let value = written
                .split_once(r#""value":"#)
                .and_then(|(_, value)| value.strip_suffix('}'))
                .ok_or_else(|| io::Error::other("an item with no value"))?;
            match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                Some(names) if is_mask => {
                    write!(out, "[\"{}\"]", names.replace('|', "\",\""))
                }
                // No bit is.
                None if is_mask => out.write_all(b"[]"),
                _ => out.write_all(value.as_bytes()),
            }
        }
    }
}

fn write_digits<W: io::Write>(out: &mut W, bytes: &[u8]) -> io::Result<()> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for byte in bytes {
        let pair = [byte >> 4, byte & 15].map(|digit| DIGITS[usize::from(digit)]);
        out.write_all(&pair)?;
    }
    Ok(())
}

/// Counts the bytes that are written in it, and keeps none.
struct Counted(usize);

impl io::Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
