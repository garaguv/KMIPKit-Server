//! What *Add Attribute*, *Modify Attribute*, *Set Attribute*, *Adjust
//! Attribute* and *Delete Attribute* do to the rows of an object, by the
//! rules of each attribute (decision 0022). Nothing here touches the
//! catalogue.
//!
//! The sections are those of KMIP 2.1; 2.0 and 3.0 say the same of each
//! operation. Every reason is one of the table of errors of its own
//! operation, which is why two operations name the same fault with two
//! reasons: *Read Only Attribute* and *Attribute Read Only*.

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute as Given, VendorAttribute};
use kmipkit::protocol::operations::{AdjustmentValue, AttributeReference};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{AdjustmentType, Enumeration, ResultReason, State, Tag};
use kmipkit::ttlv::{Ttlv, Value};

use super::{
    By, Change, KEPT_AS, Rule, heard, kept, read, refusal, row_name, rule, set, vendor_id,
    vendor_rule,
};
use crate::core::{catalogue_refusal, key_block};
use crate::store::Attribute;

/// What a client asks of one attribute of an object.
pub(in crate::core) enum Asked {
    /// *Add Attribute* (section 6.1.2): one value more.
    Add(Given),
    /// *Modify Attribute* (section 6.1.34): `new` where `current` is, or
    /// where the one value is.
    Modify { current: Option<Given>, new: Given },
    /// *Set Attribute* (section 6.1.51): the one value, whether the
    /// object had one or none.
    Set(Given),
    /// *Adjust Attribute* (section 6.1.3): the one value, counted from
    /// the one the object has.
    Adjust {
        reference: AttributeReference,
        how: AdjustmentType,
        by: Option<AdjustmentValue>,
    },
    /// *Delete Attribute* (section 6.1.13): the value `current`, or every
    /// value of the attribute `reference` names.
    Delete {
        current: Option<Given>,
        reference: Option<AttributeReference>,
    },
}

impl Asked {
    /// Whether it is the mark of a key that is trusted to wrap others, which asks for a
    /// permission of its own.
    pub(in crate::core) fn is_the_mark(&self) -> bool {
        let of = |given: &Given| match given {
            Given::Vendor(one) => {
                key_block::is_the_mark(&one.vendor_identification, &one.attribute_name)
            }
            _ => false,
        };
        let named = |reference: &AttributeReference| match reference {
            AttributeReference::Vendor {
                vendor_identification,
                attribute_name,
            } => key_block::is_the_mark(vendor_identification, attribute_name),
            AttributeReference::Standard(_) => false,
        };
        match self {
            Asked::Add(new) | Asked::Set(new) => of(new),
            Asked::Modify { current, new } => of(new) || current.as_ref().is_some_and(of),
            Asked::Adjust { reference, .. } => named(reference),
            Asked::Delete { current, reference } => {
                current.as_ref().is_some_and(of) || reference.as_ref().is_some_and(named)
            }
        }
    }

    /// The tag of the attribute, to know whether the backend keeps it.
    pub(in crate::core) fn tag(&self) -> Option<Tag> {
        let of = |attribute: &Given| super::as_kept(attribute).1;
        let named = |reference: &AttributeReference| match reference {
            AttributeReference::Standard(tag) => tag.known(),
            AttributeReference::Vendor { .. } => None,
        };
        match self {
            Asked::Add(new) | Asked::Set(new) | Asked::Modify { new, .. } => of(new),
            Asked::Adjust { reference, .. } => named(reference),
            Asked::Delete { current, reference } => match current {
                Some(current) => of(current),
                None => reference.as_ref().and_then(named),
            },
        }
    }
}

/// The object when it is asked: its state, counted, and the time.
pub(in crate::core) struct At {
    pub state: Option<State>,
    pub now: i64,
}

/// What a change left of the attribute: for a backend that keeps it.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::core) struct Changed {
    /// Whether the attribute may have several values.
    pub many: bool,
    /// Its value now, or none if it was deleted.
    pub value: Option<Given>,
}

/// The two reasons an operation has for what the others say otherwise.
struct Reasons {
    /// The attribute is not the client's to give or to change.
    read_only: ResultReason,
    /// This server keeps no such attribute.
    unknown: ResultReason,
}

// Sections 6.1.2.1, 6.1.34.1, 6.1.51.1, 6.1.3.1 and 6.1.13.1. *Modify
// Attribute* and *Delete Attribute* have no reason for an attribute the
// server does not keep: the object does not have it. *Set Attribute* has
// neither *Invalid Attribute* nor *Unsupported Attribute*.
const ADD: Reasons = Reasons {
    read_only: ResultReason::ReadOnlyAttribute,
    unknown: ResultReason::InvalidAttribute,
};
const MODIFY: Reasons = Reasons {
    read_only: ResultReason::AttributeReadOnly,
    unknown: ResultReason::AttributeNotFound,
};
const SET: Reasons = Reasons {
    read_only: ResultReason::ReadOnlyAttribute,
    unknown: ResultReason::FeatureNotSupported,
};
const ADJUST: Reasons = Reasons {
    read_only: ResultReason::ReadOnlyAttribute,
    unknown: ResultReason::UnsupportedAttribute,
};
const DELETE: Reasons = Reasons {
    read_only: ResultReason::AttributeReadOnly,
    unknown: ResultReason::AttributeNotFound,
};

impl Reasons {
    fn read_only(&self, name: &str) -> Refusal {
        let why = format!("the attribute {name} is not a client's to change");
        refusal(self.read_only, why)
    }

    fn unknown(&self, name: &str) -> Refusal {
        let why = format!("this server keeps no attribute {name}");
        refusal(self.unknown, why)
    }

    /// An attribute a client gives, as it is kept, and its rule.
    fn known(&self, given: &Given) -> Result<(Given, Rule), Refusal> {
        let (attribute, rule) = heard(given).map_err(|mut refused| {
            // A vendor attribute of the server's.
            if refused.reason == ResultReason::AttributeReadOnly {
                refused.reason = self.read_only;
            }
            refused
        })?;
        let rule = rule.ok_or_else(|| self.unknown(&row_name(&attribute)))?;
        Ok((attribute, rule))
    }

    /// The attribute a reference names: the name of its rows, its rule,
    /// and its tag if it is of the specification.
    fn referred(
        &self,
        reference: &AttributeReference,
    ) -> Result<(String, Rule, Option<Tag>), Refusal> {
        match reference {
            AttributeReference::Vendor {
                vendor_identification: id,
                attribute_name: attribute,
            } => {
                vendor_id(id)?;
                let name = format!("{id}:{attribute}");
                // Section 4.60: those of the server.
                if id == "y" {
                    return Err(self.read_only(&name));
                }
                let of_this = vendor_rule(id, attribute);
                let rule = of_this.map_err(|_| self.unknown(&name))?;
                Ok((name, rule, None))
            }
            // shortcut: a link of KMIP 3.0 is named by its value (Current
            // Attribute), not by its tag: the rows of every kind of link
            // have one name. By its tag when a client needs it.
            AttributeReference::Standard(tag) => {
                let known = tag.known().and_then(|tag| Some((tag, rule(tag)?)));
                let (tag, rule) = known.ok_or_else(|| self.unknown(&tag.to_string()))?;
                Ok((tag.name().to_owned(), *rule, Some(tag)))
            }
        }
    }
}

/// The places of the rows a client means with an attribute it gives, which
/// is kept as `kept`. In KMIP 3.0 each kind of link is an attribute of its
/// own, and here they are all rows of one name.
fn places_of(rows: &[Attribute], given: &Given, kept: &Given) -> Vec<usize> {
    let mut places = places(rows, &row_name(kept));
    if !matches!(given, Given::Link(_))
        && let Some(asked) = given.as_link()
    {
        places.retain(|place| {
            let had = read(&rows[*place]).and_then(|had| had.as_link());
            had.is_some_and(|had| had.link_type == asked.link_type)
        });
    }
    places
}

/// The places of the rows of an attribute.
fn places(rows: &[Attribute], name: &str) -> Vec<usize> {
    let of_it = |(place, row): (usize, &Attribute)| (row.name == name).then_some(place);
    rows.iter().enumerate().filter_map(of_it).collect()
}

/// Whether the object, as it is now, lets a client give this attribute a
/// value: what "Modifiable by client" says when it is not a plain yes. A
/// first value is held to it too.
fn in_time(
    rule: &Rule,
    name: &str,
    had: Option<&Given>,
    at: &At,
    reasons: &Reasons,
) -> Result<(), Refusal> {
    let allowed: &[State] = match rule.change {
        Change::PreActive => &[State::PreActive],
        Change::InUse => &[State::PreActive, State::Active],
        Change::Never | Change::Always => return Ok(()),
    };
    if !at.state.is_some_and(|state| allowed.contains(&state)) {
        let state = at.state.map_or("of an unknown state".to_owned(), |state| {
            format!("{state:?}")
        });
        let why = format!("the attribute {name} is not changed of an object that is {state}");
        return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
    }
    // "as long as the Process Start Date has been not reached", and the
    // same of the Protect Stop Date (sections 4.40 and 4.41).
    if let Some(Given::ProcessStartDate(date) | Given::ProtectStopDate(date)) = had
        && *date <= at.now
    {
        let why = format!("the {name} has been reached, and is not changed afterwards");
        return Err(refusal(reasons.read_only, why));
    }
    Ok(())
}

/// KMIP 2.1, section 4.59: the *Usage Limits* are changed and deleted
/// "as long as Get Usage Allocation has not been performed", and their
/// total "SHALL NOT be changed once the object begins to be used for
/// applying cryptographic protection". What was used is what the count
/// lacks: this server takes it itself, when it encrypts.
fn not_used_yet(had: &Given, reasons: &Reasons) -> Result<(), Refusal> {
    match had {
        Given::UsageLimits(limits) if limits.count.is_some_and(|left| left != limits.total) => {
            let why = "the object has been used, and its Usage Limits are not changed afterwards";
            Err(refusal(reasons.read_only, why))
        }
        _ => Ok(()),
    }
}

/// A first value, or one more: *Add Attribute*, and a *Set Attribute* or
/// an *Adjust Attribute* of an attribute the object does not have.
fn add(
    rows: &mut Vec<Attribute>,
    new: Given,
    rule: &Rule,
    at: &At,
    reasons: &Reasons,
) -> Result<Changed, Refusal> {
    let name = row_name(&new);
    if rule.by != By::Client {
        return Err(reasons.read_only(&name));
    }
    if !rule.many && rows.iter().any(|row| row.name == name) {
        let why = format!("the attribute {name} has one value, and the object has it");
        return Err(refusal(ResultReason::AttributeSingleValued, why));
    }
    in_time(rule, &name, None, at, reasons)?;
    rows.push(kept(&new)?);
    Ok(Changed {
        many: rule.many,
        value: Some(new),
    })
}

/// Another value in the place of one: *Modify Attribute*, and a *Set
/// Attribute* or an *Adjust Attribute* of an attribute with one value.
fn put(
    rows: &mut [Attribute],
    place: usize,
    new: Given,
    rule: &Rule,
    at: &At,
    reasons: &Reasons,
) -> Result<Changed, Refusal> {
    let name = row_name(&new);
    if rule.change == Change::Never {
        return Err(reasons.read_only(&name));
    }
    let unreadable = || catalogue_refusal("the catalogue has an attribute the server cannot read");
    let had = read(&rows[place]).ok_or_else(unreadable)?;
    in_time(rule, &name, Some(&had), at, reasons)?;
    not_used_yet(&had, reasons)?;
    // KMIP 3.0, sections 4.26 and 4.61: "only from True to False", and
    // of Sensitive "only from False to True". In every version here: the
    // backend made the key as it was asked, and what has been allowed to
    // leave cannot be said never to have left.
    let back = matches!(
        (&had, &new),
        (Given::Extractable(false), Given::Extractable(true))
            | (Given::Sensitive(true), Given::Sensitive(false))
    );
    if back {
        let why = format!("the attribute {name} is not changed back");
        return Err(refusal(reasons.read_only, why));
    }
    rows[place] = kept(&new)?;
    Ok(Changed {
        many: rule.many,
        value: Some(new),
    })
}

/// What an *Adjust Attribute* of an attribute the object does not have
/// starts from: "the previous value is assumed to be a 0 for numeric
/// types and intervals, or false for Boolean, otherwise an error is
/// raised". The type is the one the attribute is read with.
fn zero(tag: Tag) -> Option<Given> {
    let zeros = [
        Value::Integer(0),
        Value::LongInteger(0),
        Value::Interval(0),
        Value::Boolean(false),
    ];
    zeros.into_iter().find_map(|zero| {
        let item = Ttlv::new(tag, zero);
        Given::decode(&item, KEPT_AS)
            .or_else(|_| Given::decode(&item, Version::V3_0))
            .ok()
    })
}

/// A value, adjusted (section 6.1.3, and the *Adjustment Type* of
/// section 11.2): *Increment* and *Decrement*, by one unless the request
/// says by how much, of a number, an interval and a date; *Negate* of a
/// number and of a Boolean.
fn adjusted(
    had: &Given,
    how: AdjustmentType,
    by: Option<AdjustmentValue>,
) -> Result<Given, Refusal> {
    let wrong = || {
        let why = format!("the attribute {} is not adjusted so", row_name(had));
        refusal(ResultReason::InvalidDataType, why)
    };
    let range = || {
        let why = "the adjusted value does not fit in the type of the attribute";
        refusal(ResultReason::NumericRange, why)
    };
    let item = had
        .encode(KEPT_AS)
        .or_else(|_| had.encode(Version::V3_0))
        .map_err(|_| wrong())?;
    let value = match had {
        Given::Vendor(vendor) => vendor.attribute_value.clone().ok_or_else(wrong)?,
        _ => item.value.clone(),
    };
    let amount = match by {
        None => 1,
        Some(AdjustmentValue::Integer(amount)) => i64::from(amount),
        Some(AdjustmentValue::LongInteger(amount)) => amount,
        Some(AdjustmentValue::Interval(amount)) => i64::from(amount),
        Some(_) => return Err(wrong()),
    };
    let moved = |number: i64| {
        let moved = match how {
            AdjustmentType::Decrement => number.checked_sub(amount),
            _ => number.checked_add(amount),
        };
        moved.ok_or_else(range)
    };
    let value = match (how, value) {
        (AdjustmentType::Negate, Value::Boolean(flag)) => Value::Boolean(!flag),
        (AdjustmentType::Negate, Value::Integer(number)) => {
            Value::Integer(number.checked_neg().ok_or_else(range)?)
        }
        (AdjustmentType::Negate, Value::LongInteger(number)) => {
            Value::LongInteger(number.checked_neg().ok_or_else(range)?)
        }
        (AdjustmentType::Increment | AdjustmentType::Decrement, value) => match value {
            Value::Integer(number) => {
                Value::Integer(i32::try_from(moved(number.into())?).map_err(|_| range())?)
            }
            Value::Interval(number) => {
                Value::Interval(u32::try_from(moved(number.into())?).map_err(|_| range())?)
            }
            Value::LongInteger(number) => Value::LongInteger(moved(number)?),
            Value::DateTime(number) => Value::DateTime(moved(number)?),
            _ => return Err(wrong()),
        },
        _ => return Err(wrong()),
    };
    match had {
        Given::Vendor(vendor) => Ok(Given::Vendor(VendorAttribute {
            attribute_value: Some(value),
            ..vendor.clone()
        })),
        _ => {
            let item = Ttlv::new(item.tag, value);
            Given::decode(&item, KEPT_AS)
                .or_else(|_| Given::decode(&item, Version::V3_0))
                .map_err(|_| wrong())
        }
    }
}

/// Does to the rows of an object what a client asks of one attribute, if
/// the rules of the attribute allow it, and writes the *Last Change
/// Date*. On a refusal the rows may be half changed: the caller works on
/// a copy.
pub(in crate::core) fn apply(
    rows: &mut Vec<Attribute>,
    asked: &Asked,
    at: &At,
) -> Result<Changed, Refusal> {
    let changed = match asked {
        Asked::Add(new) => {
            let (new, rule) = ADD.known(new)?;
            add(rows, new, &rule, at, &ADD)?
        }
        Asked::Modify {
            current,
            new: given,
        } => {
            let (new, rule) = MODIFY.known(given)?;
            let name = row_name(&new);
            // Before the object is looked at: what no client changes is
            // read-only whether this object has it or not.
            if rule.change == Change::Never {
                return Err(MODIFY.read_only(&name));
            }
            let of_it = places_of(rows, given, &new);
            let missing = || {
                let why = format!("the object has no attribute {name}");
                refusal(ResultReason::AttributeNotFound, why)
            };
            let place = match current {
                // "if there is only a single instance of the Attribute it
                // SHALL be selected", and "if there are multiple
                // instances of the Attribute an error SHALL be returned".
                None => match of_it[..] {
                    [] => return Err(missing()),
                    [one] => one,
                    _ => {
                        let why = format!(
                            "the object has more than one {name}: Current Attribute says which"
                        );
                        return Err(refusal(ResultReason::AttributeInstanceNotFound, why));
                    }
                },
                Some(current) => {
                    let (current, _) = MODIFY.known(current)?;
                    let kind = |given: &Given| given.as_link().map(|link| link.link_type);
                    let one_kind = matches!(given, Given::Link(_)) || kind(&current) == kind(&new);
                    if row_name(&current) != name || !one_kind {
                        let why = "Current Attribute and New Attribute are two attributes";
                        return Err(refusal(ResultReason::InvalidField, why));
                    }
                    let value = kept(&current)?.value;
                    if of_it.is_empty() {
                        return Err(missing());
                    }
                    let same = of_it.into_iter().find(|place| rows[*place].value == value);
                    same.ok_or_else(|| {
                        let why = format!("the object has no {name} with that value");
                        refusal(ResultReason::AttributeInstanceNotFound, why)
                    })?
                }
            };
            put(rows, place, new, &rule, at, &MODIFY)?
        }
        Asked::Set(given) => {
            let (new, rule) = SET.known(given)?;
            match places_of(rows, given, &new)[..] {
                [] => add(rows, new, &rule, at, &SET)?,
                [one] => put(rows, one, new, &rule, at, &SET)?,
                _ => return Err(several(&row_name(&new))),
            }
        }
        Asked::Adjust { reference, how, by } => {
            let (name, rule, tag) = ADJUST.referred(reference)?;
            match places(rows, &name)[..] {
                [] => {
                    let start = tag.and_then(zero).ok_or_else(|| {
                        let why = format!("the object has no {name}, and it is no number");
                        refusal(ResultReason::InvalidDataType, why)
                    })?;
                    add(rows, adjusted(&start, *how, *by)?, &rule, at, &ADJUST)?
                }
                [one] => {
                    let unreadable = || {
                        catalogue_refusal("the catalogue has an attribute the server cannot read")
                    };
                    let had = read(&rows[one]).ok_or_else(unreadable)?;
                    put(rows, one, adjusted(&had, *how, *by)?, &rule, at, &ADJUST)?
                }
                _ => return Err(several(&name)),
            }
        }
        Asked::Delete { current, reference } => {
            let (name, rule, value) = match (current, reference) {
                (Some(current), _) => {
                    let (current, rule) = DELETE.known(current)?;
                    (row_name(&current), rule, Some(kept(&current)?.value))
                }
                (None, Some(reference)) => {
                    let (name, rule, _) = DELETE.referred(reference)?;
                    (name, rule, None)
                }
                (None, None) => {
                    let why = "Delete Attribute names an attribute: by its value or by a reference";
                    return Err(refusal(ResultReason::InvalidField, why));
                }
            };
            // "Attributes that are always REQUIRED to have a value SHALL
            // never be deleted by this operation", nor any other whose
            // table says "Deletable by client: No".
            if !rule.delete {
                return Err(DELETE.read_only(&name));
            }
            let of_it = places(rows, &name);
            if of_it.is_empty() {
                let why = format!("the object has no attribute {name}");
                return Err(refusal(ResultReason::AttributeNotFound, why));
            }
            for had in of_it.iter().filter_map(|place| read(&rows[*place])) {
                not_used_yet(&had, &DELETE)?;
            }
            match value {
                Some(value) => {
                    let same = of_it.into_iter().find(|place| rows[*place].value == value);
                    let place = same.ok_or_else(|| {
                        let why = format!("the object has no {name} with that value");
                        refusal(ResultReason::AttributeInstanceNotFound, why)
                    })?;
                    rows.remove(place);
                }
                // "If no Current Attribute is specified in the request,
                // and an Attribute Reference is specified, then all
                // instances of the specified attribute SHALL be deleted."
                None => rows.retain(|row| row.name != name),
            }
            Changed {
                many: rule.many,
                value: None,
            }
        }
    };
    // Section 4.29: "the date and time of the last change".
    set(rows, &Given::LastChangeDate(at.now))?;
    Ok(changed)
}

/// The answer of *Set Attribute* and *Adjust Attribute* to an attribute
/// with several values: "If it has more than one instance an error is
/// raised."
fn several(name: &str) -> Refusal {
    let why = format!("the object has more than one {name}");
    refusal(ResultReason::MultiValuedAttribute, why)
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::attributes::Name;

    use super::*;

    const AT: At = At {
        state: Some(State::PreActive),
        now: 100,
    };

    fn rows(attributes: &[Given]) -> Vec<Attribute> {
        let row = |given| kept(given).unwrap();
        attributes.iter().map(row).collect()
    }

    /// The rows after `asked`, read, without the *Last Change Date*; or
    /// the reason of the refusal.
    fn after(had: &[Given], asked: &Asked, at: &At) -> Result<Vec<Given>, ResultReason> {
        let mut rows = rows(had);
        apply(&mut rows, asked, at).map_err(|refused| refused.reason)?;
        let last = rows.pop().and_then(|row| read(&row));
        assert_eq!(last, Some(Given::LastChangeDate(at.now)));
        Ok(rows.iter().map(|row| read(row).unwrap()).collect())
    }

    fn vendor(id: &str, name: &str, value: Value) -> Given {
        Given::Vendor(VendorAttribute {
            vendor_identification: id.to_owned(),
            attribute_name: name.to_owned(),
            attribute_value: Some(value),
        })
    }

    fn reference(id: &str, name: &str) -> AttributeReference {
        AttributeReference::Vendor {
            vendor_identification: id.to_owned(),
            attribute_name: name.to_owned(),
        }
    }

    fn name(text: &str) -> Given {
        Given::Name(Name::new(text))
    }

    fn comment(text: &str) -> Given {
        Given::Comment(text.to_owned())
    }

    #[test]
    fn add_gives_one_value_more_and_changes_none() {
        let add = |had: &[Given], new: Given| after(had, &Asked::Add(new), &AT);
        assert_eq!(add(&[], comment("a")), Ok(vec![comment("a")]));
        assert_eq!(
            add(&[comment("a")], comment("b")),
            Err(ResultReason::AttributeSingleValued)
        );
        assert_eq!(add(&[name("a")], name("b")), Ok(vec![name("a"), name("b")]));
        // Of the server alone, of the request that makes the object, and
        // not kept at all.
        for read_only in [Given::InitialDate(1), Given::CryptographicLength(128)] {
            assert_eq!(add(&[], read_only), Err(ResultReason::ReadOnlyAttribute));
        }
        let of_the_server = vendor("y", "a", Value::Integer(1));
        assert_eq!(
            add(&[], of_the_server),
            Err(ResultReason::ReadOnlyAttribute)
        );
        assert_eq!(
            add(&[], Given::Pkcs12FriendlyName("a".into())),
            Err(ResultReason::InvalidAttribute)
        );
    }

    #[test]
    fn modify_changes_the_value_it_is_told_and_no_other() {
        let modify = |had: &[Given], current: Option<Given>, new: Given| {
            after(had, &Asked::Modify { current, new }, &AT)
        };
        assert_eq!(
            modify(&[comment("a")], None, comment("b")),
            Ok(vec![comment("b")])
        );
        assert_eq!(
            modify(&[], None, comment("b")),
            Err(ResultReason::AttributeNotFound)
        );
        let two = [name("a"), name("b")];
        assert_eq!(
            modify(&two, None, name("c")),
            Err(ResultReason::AttributeInstanceNotFound)
        );
        assert_eq!(
            modify(&two, Some(name("b")), name("c")),
            Ok(vec![name("a"), name("c")])
        );
        assert_eq!(
            modify(&two, Some(name("x")), name("c")),
            Err(ResultReason::AttributeInstanceNotFound)
        );
        assert_eq!(
            modify(&two, Some(comment("a")), name("c")),
            Err(ResultReason::InvalidField)
        );
        // Read-only, whether the object has it or not.
        let length = Given::CertificateLength(123);
        assert_eq!(
            modify(&[], None, length),
            Err(ResultReason::AttributeReadOnly)
        );
        let mask = Given::CryptographicUsageMask(Default::default());
        assert_eq!(
            modify(std::slice::from_ref(&mask), None, mask.clone()),
            Err(ResultReason::AttributeReadOnly)
        );
        assert_eq!(
            modify(&[], None, Given::Pkcs12FriendlyName("a".into())),
            Err(ResultReason::AttributeNotFound)
        );
    }

    #[test]
    fn set_gives_the_one_value() {
        let set = |had: &[Given], new: Given| after(had, &Asked::Set(new), &AT);
        assert_eq!(set(&[], comment("a")), Ok(vec![comment("a")]));
        assert_eq!(set(&[comment("a")], comment("b")), Ok(vec![comment("b")]));
        assert_eq!(
            set(&[name("a"), name("b")], name("c")),
            Err(ResultReason::MultiValuedAttribute)
        );
        assert_eq!(
            set(&[], Given::InitialDate(1)),
            Err(ResultReason::ReadOnlyAttribute)
        );
        assert_eq!(
            set(&[Given::Fresh(true)], Given::Fresh(false)),
            Err(ResultReason::ReadOnlyAttribute)
        );
        assert_eq!(
            set(&[], Given::Pkcs12FriendlyName("a".into())),
            Err(ResultReason::FeatureNotSupported)
        );
    }

    #[test]
    fn delete_takes_one_value_or_all() {
        let delete = |had: &[Given], current: Option<Given>, reference| {
            after(had, &Asked::Delete { current, reference }, &AT)
        };
        let two = [name("a"), comment("c"), name("b")];
        assert_eq!(
            delete(&two, Some(name("a")), None),
            Ok(vec![comment("c"), name("b")])
        );
        assert_eq!(
            delete(&two, None, Some(Tag::Name.into())),
            Ok(vec![comment("c")])
        );
        assert_eq!(
            delete(&two, Some(name("x")), None),
            Err(ResultReason::AttributeInstanceNotFound)
        );
        assert_eq!(
            delete(&[], Some(name("x")), None),
            Err(ResultReason::AttributeNotFound)
        );
        assert_eq!(
            delete(&[], None, Some(Tag::Comment.into())),
            Err(ResultReason::AttributeNotFound)
        );
        assert_eq!(delete(&two, None, None), Err(ResultReason::InvalidField));
        // What always has a value, and what the server sets.
        // Without *Sensitive*, *Get* would give the key.
        for kept in [
            Tag::State,
            Tag::Extractable,
            Tag::Sensitive,
            Tag::ActivationDate,
        ] {
            assert_eq!(
                delete(&[], None, Some(kept.into())),
                Err(ResultReason::AttributeReadOnly)
            );
        }
        // A vendor attribute, by its name; and none of the server's.
        let colour = vendor("x", "colour", Value::TextString("blue".to_owned()));
        assert_eq!(
            delete(&[colour], None, Some(reference("x", "colour"))),
            Ok(vec![])
        );
        assert_eq!(
            delete(&[], None, Some(reference("y", "colour"))),
            Err(ResultReason::AttributeReadOnly)
        );
    }

    #[test]
    fn adjust_counts_from_the_value_the_object_has_or_from_zero() {
        let adjust = |had: &[Given], reference: AttributeReference, how, by| {
            after(had, &Asked::Adjust { reference, how, by }, &AT)
        };
        let (up, down, negate) = (
            AdjustmentType::Increment,
            AdjustmentType::Decrement,
            AdjustmentType::Negate,
        );
        let count = |number| vendor("x", "count", Value::Integer(number));
        let counted = || reference("x", "count");
        assert_eq!(adjust(&[count(5)], counted(), up, None), Ok(vec![count(6)]));
        let by = Some(AdjustmentValue::Integer(7));
        assert_eq!(
            adjust(&[count(5)], counted(), down, by),
            Ok(vec![count(-2)])
        );
        assert_eq!(
            adjust(&[count(5)], counted(), negate, None),
            Ok(vec![count(-5)])
        );
        assert_eq!(
            adjust(&[count(i32::MAX)], counted(), up, None),
            Err(ResultReason::NumericRange)
        );
        // From zero, and from false: of an attribute of the
        // specification, whose type is known.
        let period = Tag::ProtectionPeriod.into();
        let by = Some(AdjustmentValue::Interval(60));
        assert_eq!(
            adjust(&[], period, up, by),
            Ok(vec![Given::ProtectionPeriod(60)])
        );
        assert_eq!(
            adjust(&[], Tag::QuantumSafe.into(), negate, None),
            Ok(vec![Given::QuantumSafe(true)])
        );
        assert_eq!(
            adjust(&[], Tag::ProtectionPeriod.into(), down, None),
            Err(ResultReason::NumericRange)
        );
        // A date moves by seconds, while the object is not in use.
        let date = Tag::ActivationDate.into();
        assert_eq!(
            adjust(&[Given::ActivationDate(500)], date, up, None),
            Ok(vec![Given::ActivationDate(501)])
        );
        // What is no number, what has several values, what is not the
        // client's, and what this server does not keep.
        assert_eq!(
            adjust(&[comment("a")], Tag::Comment.into(), up, None),
            Err(ResultReason::InvalidDataType)
        );
        assert_eq!(
            adjust(&[], counted(), up, None),
            Err(ResultReason::InvalidDataType)
        );
        assert_eq!(
            adjust(&[count(1), count(2)], counted(), up, None),
            Err(ResultReason::MultiValuedAttribute)
        );
        assert_eq!(
            adjust(&[], Tag::LeaseTime.into(), up, None),
            Err(ResultReason::ReadOnlyAttribute)
        );
        assert_eq!(
            adjust(&[], Tag::Pkcs12FriendlyName.into(), up, None),
            Err(ResultReason::UnsupportedAttribute)
        );
    }

    #[test]
    fn a_date_is_changed_only_while_its_table_says() {
        let at = |state| At {
            state: Some(state),
            now: 100,
        };
        let modify = |had: Given, new: Given, state| {
            let asked = Asked::Modify { current: None, new };
            after(&[had], &asked, &at(state))
        };
        let wrong = Err(ResultReason::WrongKeyLifecycleState);
        // "only while in Pre-Active state".
        let (old, new) = (Given::ActivationDate(500), Given::ActivationDate(600));
        assert_eq!(
            modify(old.clone(), new.clone(), State::PreActive),
            Ok(vec![new.clone()])
        );
        assert_eq!(modify(old, new.clone(), State::Active), wrong);
        // A first value too.
        assert_eq!(after(&[], &Asked::Add(new), &at(State::Compromised)), wrong);
        // "only while in Pre-Active or Active state".
        let (old, new) = (Given::DeactivationDate(500), Given::DeactivationDate(600));
        assert_eq!(
            modify(old.clone(), new.clone(), State::Active),
            Ok(vec![new.clone()])
        );
        assert_eq!(modify(old, new, State::Deactivated), wrong);
        // "as long as the Process Start Date has been not reached".
        let (new, reached) = (Given::ProcessStartDate(600), Given::ProcessStartDate(100));
        assert_eq!(
            modify(Given::ProcessStartDate(101), new.clone(), State::Active),
            Ok(vec![new.clone()])
        );
        assert_eq!(
            modify(reached, new, State::Active),
            Err(ResultReason::AttributeReadOnly)
        );
    }

    #[test]
    fn extractable_and_sensitive_go_one_way() {
        let modify = |had: Given, new: Given| {
            let asked = Asked::Modify { current: None, new };
            after(&[had], &asked, &AT).map(drop)
        };
        let back = Err(ResultReason::AttributeReadOnly);
        assert_eq!(
            modify(Given::Extractable(true), Given::Extractable(false)),
            Ok(())
        );
        assert_eq!(
            modify(Given::Extractable(false), Given::Extractable(true)),
            back
        );
        assert_eq!(
            modify(Given::Sensitive(false), Given::Sensitive(true)),
            Ok(())
        );
        assert_eq!(
            modify(Given::Sensitive(true), Given::Sensitive(false)),
            back
        );
    }

    #[test]
    fn the_tag_of_what_is_asked() {
        assert_eq!(Asked::Add(comment("a")).tag(), Some(Tag::Comment));
        let asked = Asked::Delete {
            current: None,
            reference: Some(Tag::Name.into()),
        };
        assert_eq!(asked.tag(), Some(Tag::Name));
        let asked = Asked::Delete {
            current: None,
            reference: Some(reference("x", "a")),
        };
        assert_eq!(asked.tag(), None);
    }

    #[test]
    fn a_kind_of_link_of_3_0_is_an_attribute_of_its_own() {
        use kmipkit::protocol::Identifier;
        use kmipkit::protocol::attributes::Link;
        use kmipkit::spec::LinkType;
        let id = |id: &str| Identifier::Id(id.to_owned());
        let kept = |kind, to: Identifier| Given::Link(Link::new(kind, to));
        let private = kept(LinkType::PrivateKeyLink, id("private"));
        let certificate = kept(LinkType::CertificateLink, id("certificate"));
        // Another kind goes beside the one there is, and not in its place.
        let set = Asked::Set(Given::CertificateLink(id("certificate")));
        assert_eq!(
            after(std::slice::from_ref(&private), &set, &AT),
            Ok(vec![private.clone(), certificate.clone()])
        );
        let both = [private.clone(), certificate];
        let modify = |current: Option<Given>, new| {
            let asked = Asked::Modify { current, new };
            after(&both, &asked, &AT)
        };
        let new = Given::CertificateLink(id("another"));
        let another = kept(LinkType::CertificateLink, id("another"));
        assert_eq!(
            modify(None, new.clone()),
            Ok(vec![private.clone(), another])
        );
        assert_eq!(
            modify(Some(Given::PrivateKeyLink(id("private"))), new),
            Err(ResultReason::InvalidField)
        );
        // One that names its object by its name is of the same attribute.
        let by_name = Given::PrivateKeyLink(Identifier::Name("private".to_owned()));
        let asked = Asked::Modify {
            current: Some(Given::PrivateKeyLink(id("private"))),
            new: by_name.clone(),
        };
        let had = std::slice::from_ref(&private);
        assert_eq!(after(had, &asked, &AT), Ok(vec![by_name.clone()]));
        assert_eq!(
            after(had, &Asked::Set(by_name.clone()), &AT),
            Ok(vec![by_name])
        );
        // In 2.x they are one attribute, whose values are changed one for
        // another.
        let public = kept(LinkType::PublicKeyLink, id("public"));
        assert_eq!(
            after(had, &Asked::Set(public.clone()), &AT),
            Ok(vec![public])
        );
    }

    #[test]
    fn a_vendor_identification_that_cannot_be_names_no_attribute_of_another() {
        let had = [vendor("x", "a:b", Value::Integer(1))];
        let delete = Asked::Delete {
            current: None,
            reference: Some(reference("x:a", "b")),
        };
        let adjust = Asked::Adjust {
            reference: reference("x:a", "b"),
            how: AdjustmentType::Increment,
            by: None,
        };
        for asked in [delete, adjust] {
            assert_eq!(
                after(&had, &asked, &AT),
                Err(ResultReason::InvalidAttributeValue)
            );
        }
    }

    #[test]
    fn a_decrement_is_a_subtraction_and_a_date_does_not_begin_at_zero() {
        let count = |number| vendor("x", "count", Value::LongInteger(number));
        let least = Asked::Adjust {
            reference: reference("x", "count"),
            how: AdjustmentType::Decrement,
            by: Some(AdjustmentValue::LongInteger(i64::MIN)),
        };
        assert_eq!(
            after(&[count(-10)], &least, &AT),
            Ok(vec![count(i64::MAX - 9)])
        );
        let date = Asked::Adjust {
            reference: Tag::ActivationDate.into(),
            how: AdjustmentType::Increment,
            by: Some(AdjustmentValue::Interval(60)),
        };
        assert_eq!(after(&[], &date, &AT), Err(ResultReason::InvalidDataType));
    }
}
