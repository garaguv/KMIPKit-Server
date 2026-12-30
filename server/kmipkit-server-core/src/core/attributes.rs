//! The attributes of an object: which this server keeps, the one form the
//! catalogue has them in, and how each version of KMIP is told them
//! (decision 0018).
//!
//! - **One form.** An attribute is one row: its name as the specification
//!   writes it, and its whole item in TTLV as KMIP 2.1 writes it. What
//!   only KMIP 3.0 can write is kept as 3.0 writes it. A link is always a
//!   *Link* of 2.1 when 2.1 has its type.
//! - **Three are not rows.** *Unique Identifier*, *Object Type* and
//!   *State* are what the object itself says.
//! - **Each version is told in its own words.** A row is read back into
//!   the model of `kmipkit` and written in the version of the request. An
//!   attribute that version cannot write is left out.
//! - **The state is counted, not waited for.** The catalogue keeps the
//!   state the last operation left, and the dates. [`state_at`] says what
//!   it is now.

use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::Version;
use kmipkit::protocol::attributes::{
    Attribute as Given, CryptographicParameters, Link, RngParameters, UsageLimits, VendorAttribute,
    X509CertificateIdentifier,
};
use kmipkit::protocol::description::{self, FieldDescription};
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicAlgorithm, Enumeration, KeyFormatType, LinkType, ObjectClass, ObjectType,
    ProtectionStorageMask, ResultReason, RngAlgorithm, State, Tag,
};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit_plugin::{KeyFacts, is_the_way};

use super::{catalogue_refusal, key_block};
use crate::extensions;
use crate::store::{Attribute, Condition, Match, Object, ObjectId, SearchKey, Told};

mod change;

pub(super) use change::{Asked, At, Changed, apply};

/// The version every attribute is kept in: one form, whatever the version
/// of the request that brought it.
pub(super) const KEPT_AS: Version = Version::V2_1;

/// The longest name of a row, which is in an index of the catalogue
/// (`docs/catalogue.md`, "Sizes and shapes").
const MAX_NAME_BYTES: usize = 1024;

/// Now, as KMIP counts a *Date-Time*: seconds since 1970-01-01 UTC.
pub(super) fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| {
        i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
    })
}

fn refusal(reason: ResultReason, why: impl Into<String>) -> Refusal {
    Refusal::new(reason, why)
}

// --- The rules -------------------------------------------------------------------

/// Who gives an attribute its first value: "Initially set by".
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    /// The client may: in the request that makes the object, and later
    /// with *Add Attribute*.
    Client,
    /// The server, with what the request that makes the object says of
    /// the object: a client gives it there and nowhere else.
    Request,
    /// The server alone.
    Server,
}

/// When a client may change the value an object has: "Modifiable by
/// client".
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    /// "No".
    Never,
    /// "Yes".
    Always,
    /// "Yes, only while in Pre-Active state" (*Activation Date*).
    PreActive,
    /// "Yes, only while in Pre-Active or Active state" (*Deactivation
    /// Date*), and for *Process Start Date* and *Protect Stop Date* "as
    /// long as" that date "has been not reached".
    InUse,
}

/// What the table of rules of an attribute says, of what this server
/// looks at: "Initially set by", "Multiple instances permitted",
/// "Modifiable by client" and "Deletable by client".
#[derive(Clone, Copy)]
struct Rule {
    tag: Tag,
    by: By,
    many: bool,
    change: Change,
    delete: bool,
}

const fn rule_of(tag: Tag, by: By, many: bool) -> Rule {
    let (change, delete) = (Change::Never, false);
    Rule {
        tag,
        by,
        many,
        change,
        delete,
    }
}

const fn once(tag: Tag) -> Rule {
    rule_of(tag, By::Client, false)
}

const fn many(tag: Tag) -> Rule {
    rule_of(tag, By::Client, true)
}

const fn server(tag: Tag) -> Rule {
    rule_of(tag, By::Server, false)
}

const fn server_many(tag: Tag) -> Rule {
    rule_of(tag, By::Server, true)
}

impl Rule {
    /// "Modifiable by client: Yes" and "Deletable by client: Yes".
    const fn free(mut self) -> Rule {
        self.change = Change::Always;
        self.delete = true;
        self
    }

    /// "Modifiable by client", when it is not a plain "Yes" or "No", or
    /// when "Deletable by client" is "No".
    const fn changed(mut self, change: Change) -> Rule {
        self.change = change;
        self
    }

    /// Set by the server, with what the request says.
    const fn asked(mut self) -> Rule {
        self.by = By::Request;
        self
    }
}

/// The attributes this server keeps, each with the rules of its table in
/// section 4 of the specification, which KMIP 2.0, 2.1 and 3.0 give alike
/// but where it is said. They are those of the Baseline Server (KMIP
/// Profiles 2.1 and 3.0, section 5.1.2) that an object of this server can
/// have today. Any other is refused: an attribute that is accepted and
/// then not kept, or kept and not obeyed, would be a lie.
///
/// *Unique Identifier*, *Object Type* and *State* are here too, though
/// they are no rows: a client cannot give them either.
const RULES: &[Rule] = &[
    once(Tag::ActivationDate).changed(Change::PreActive),
    many(Tag::AlternativeName).free(),
    many(Tag::ApplicationSpecificInformation).free(),
    server(Tag::AlwaysSensitive),
    server(Tag::CertificateLength),
    // KMIP 3.0 alone (section 4.35.2): the request a certificate was made from.
    many(Tag::CertificateRequestLink).free(),
    server(Tag::CertificateType),
    // KMIP 3.0, section 4.13: they are in a table of their own
    // ([`add_counters`]), and here with what an Import said.
    server(Tag::CertifyCounter),
    once(Tag::Comment).free(),
    server(Tag::CompromiseDate),
    server(Tag::CompromiseOccurrenceDate),
    once(Tag::ContactInformation).free(),
    // "Initially set by: Server", with what a key is asked with.
    once(Tag::CryptographicAlgorithm).asked(),
    // "Initially set by: Client", and it may never change: it says the
    // curve the key is made on, so nobody adds it to a key that is there.
    once(Tag::CryptographicDomainParameters).asked(),
    once(Tag::CryptographicLength).asked(),
    many(Tag::CryptographicParameters).free(),
    once(Tag::CryptographicUsageMask),
    once(Tag::DeactivationDate).changed(Change::InUse),
    server(Tag::DeactivationReason),
    once(Tag::Description).free(),
    server(Tag::DecryptCounter),
    server(Tag::DestroyDate),
    server(Tag::EncryptCounter),
    server_many(Tag::Digest),
    server(Tag::DigitalSignatureAlgorithm),
    // KMIP 3.0, sections 4.26 and 4.61: "Yes (but only from True to
    // False)", and for Sensitive "from False to True". KMIP 2.x says
    // "Yes", and this server holds every version to the rule of 3.0
    // (decision 0022): `one_way`.
    once(Tag::Extractable).changed(Change::Always),
    once(Tag::Fresh),
    // KMIP 3.0 alone (section 4.35.7), for the objects of a client. A user has
    // it from its *Create User*, and nobody changes it (`core/users.rs`).
    many(Tag::GroupLink).free(),
    server(Tag::InitialDate),
    // KMIP 3.0, sections 4.30, 4.64, 4.65 and 4.66: those of a part of a key, which its object says in
    // the three versions (the module `split`).
    server(Tag::KeyPartIdentifier),
    server(Tag::KeyFormatType),
    many(Tag::KeyValueLocation).free(),
    // Section 4.28: only an object whose key the backend lost has it, and it
    // is false (`core/compare.rs`).
    server(Tag::KeyValuePresent),
    // KMIP 3.0 alone: the parts that a key was made of.
    many(Tag::JoinedSplitKeyPartsLink).free(),
    server(Tag::LastChangeDate),
    // Sections 4.30 of KMIP 2.1 and 4.34 of 3.0: the longest lease the
    // server gives, which is a setting of its operator.
    server(Tag::LeaseTime),
    // The links of KMIP 3.0 that 2.1 has a type for are this one.
    many(Tag::Link).free(),
    many(Tag::Name).free(),
    server(Tag::NeverExtractable),
    many(Tag::NistKeyType),
    // KMIP 3.0 alone (section 4.40). "Client or Server", and "if an
    // Object Class is not explicitly specified when creating an object,
    // the Object Class SHALL be User": every object of this server is of
    // a user, so nobody is asked.
    server(Tag::ObjectClass),
    many(Tag::ObjectGroup).free(),
    server(Tag::ObjectType),
    server(Tag::OpaqueDataType),
    // Of the client in a Register, and of the server in a Create
    // (section 4.38), which refuses it there.
    once(Tag::OriginalCreationDate),
    once(Tag::ProcessStartDate).changed(Change::InUse),
    once(Tag::ProtectStopDate).changed(Change::InUse),
    once(Tag::ProtectionLevel).free(),
    once(Tag::ProtectionPeriod).free(),
    // Section 4.44: "records which of the requested mask values have been
    // used": what the plugin declares.
    server(Tag::ProtectionStorageMask),
    once(Tag::QuantumSafe).free(),
    // Section 4.46: of the client in a Register "or at a later time
    // through an Add Attribute", and of the server in a Create. "Once
    // the Random Number Generator attribute is set, it SHALL NOT be
    // deleted or updated."
    once(Tag::RandomNumberGenerator),
    server(Tag::RevocationReason),
    // KMIP 2.1 and 3.0, "when object is rotated": a *Re-key* sets them
    // (decision 0061). The others are of the client: for a rotation the
    // server does by itself, which it does not do, so `given` refuses what
    // would ask for one, and the name of the set.
    once(Tag::RotateAutomatic),
    server(Tag::RotateDate),
    server(Tag::RotateGeneration),
    once(Tag::RotateInterval),
    server(Tag::RotateLatest),
    once(Tag::RotateName).free(),
    once(Tag::RotateOffset),
    once(Tag::Sensitive).changed(Change::Always),
    server(Tag::ShortUniqueIdentifier),
    server(Tag::SignCounter),
    server(Tag::SignatureVerifyCounter),
    server(Tag::SplitKeyMethod),
    server(Tag::SplitKeyParts),
    server(Tag::SplitKeyThreshold),
    server(Tag::State),
    server(Tag::UniqueIdentifier),
    server(Tag::X509CertificateIdentifier),
    server(Tag::X509CertificateIssuer),
    server(Tag::X509CertificateSubject),
    // Section 4.59: "as long as Get Usage Allocation has not been
    // performed": `change::not_used_yet`.
    once(Tag::UsageLimits).free(),
];

/// What only the users of `core/users.rs` have, which
/// a client gives when it makes one and never to another object.
const OF_USERS: [Tag; 2] = [Tag::CredentialLink, Tag::CredentialType];

/// The rule of every *Vendor Attribute* a client may name (section 4.60):
/// it is the client's, to add, change and delete, with as many values as
/// it gives.
const VENDOR: Rule = many(Tag::Attribute).free();

/// The rule of a *Vendor Attribute* with these names. Those of this server
/// ([`crate::extensions`]) have one value. What is of a key block is the client's in the
/// request that makes the object, and then nobody's; and the mark of a key that is
/// trusted to wrap is given later, by who has the permission.
fn vendor_rule(vendor: &str, name: &str) -> Result<Rule, Refusal> {
    if vendor != extensions::VENDOR {
        return Ok(VENDOR);
    }
    if key_block::is_the_mark(vendor, name) {
        return Ok(once(Tag::Attribute).free());
    }
    match key_block::known(name) {
        Some(_) => Ok(once(Tag::Attribute).asked()),
        None => {
            let why = format!("this server has no attribute {name:?} of its own");
            Err(refusal(ResultReason::AttributeReadOnly, why))
        }
    }
}

/// The rule of an attribute of the specification, if this server keeps
/// it.
fn rule(tag: Tag) -> Option<&'static Rule> {
    // The parts of the names of a certificate (KMIP 2.1, section 4.6) are
    // twenty-four tags in a row with one table of rules: the server sets
    // them, from the certificate.
    const PART: Rule = server_many(Tag::CertificateSubjectCn);
    let parts = Tag::CertificateSubjectCn.value()..=Tag::CertificateIssuerDnQualifier.value();
    if parts.contains(&tag.value()) {
        return Some(&PART);
    }
    RULES.iter().find(|rule| rule.tag == tag)
}

/// An attribute that this server keeps, for whoever describes KMIP: what the
/// standard says of its value, and the rules this server holds it to.
pub struct DescribedAttribute {
    /// Its tag and its values.
    pub field: FieldDescription,
    /// Whether an object may have several.
    pub many: bool,
    /// Who gives it its first value: `client`, `request` (the client, and only in the
    /// request that makes the object) or `server`.
    pub set_by: &'static str,
    /// When a client may change it: `never`, `always`, `pre_active` or `in_use`.
    pub change: &'static str,
    /// Whether a client may delete it.
    pub delete: bool,
}

/// The attributes that this server keeps and `version` has, in the order of the
/// library.
pub fn described_attributes(version: Version) -> Vec<DescribedAttribute> {
    let all = description::attributes(version).into_iter();
    all.filter_map(|field| {
        let rule = rule_told(field.tag?)?;
        Some(DescribedAttribute {
            field,
            many: rule.many,
            set_by: match rule.by {
                By::Client => "client",
                By::Request => "request",
                By::Server => "server",
            },
            change: match rule.change {
                Change::Never => "never",
                Change::Always => "always",
                Change::PreActive => "pre_active",
                Change::InUse => "in_use",
            },
            delete: rule.delete,
        })
    })
    .collect()
}

/// The rule of an attribute by the tag that a version gives it: a link of KMIP 3.0
/// has that of *Link* ([`as_kept`]), and those of the users theirs.
fn rule_told(tag: Tag) -> Option<Rule> {
    let is_link = || {
        let mut kinds = LinkType::ENTRIES.iter().map(|entry| entry.item);
        kinds.any(|kind| Link::tag(kind, Version::V3_0) == Some(tag))
    };
    match tag {
        Tag::Attribute => Some(VENDOR),
        Tag::CredentialLink => Some(many(tag).asked()),
        Tag::CredentialType => Some(server(tag)),
        _ => match rule(tag) {
            Some(rule) => Some(*rule),
            None => rule(Tag::Link).copied().filter(|_| is_link()),
        },
    }
}

/// Whether the attribute has one value at most, by its rule, and then
/// whether a client may delete it. Not those that are no rows.
pub(super) fn single(tag: Tag) -> Option<bool> {
    let no_row = matches!(tag, Tag::State | Tag::UniqueIdentifier | Tag::ObjectType);
    let rule = rule(tag).filter(|rule| !no_row && !rule.many)?;
    Some(rule.delete)
}

/// The attributes a client gives for a new object, checked against the
/// rules and written the way they are kept.
///
/// The reasons are those of *Create* and *Register* (KMIP 2.1, sections
/// 6.1.8 and 6.1.43, with the meanings of section 11.46): *Unsupported
/// Attribute* for one this server does not keep, *Attribute Read Only*
/// for one only the server sets, *Attribute Single Valued* for a second
/// value of one that has one.
pub(super) fn given(attributes: &[Given]) -> Result<Vec<Given>, Refusal> {
    let mut seen = Vec::new();
    let mut checked = Vec::with_capacity(attributes.len());
    for attribute in attributes {
        let (attribute, rule) = heard(attribute)?;
        let name = row_name(&attribute);
        let Some(rule) = rule else {
            let why = format!("this server does not keep the attribute {name}");
            return Err(refusal(ResultReason::UnsupportedAttribute, why));
        };
        // Of a new object nobody says that it is trusted.
        let mark = matches!(&attribute, Given::Vendor(one)
            if key_block::is_the_mark(&one.vendor_identification, &one.attribute_name));
        if rule.by == By::Server || mark {
            return Err(read_only(ResultReason::AttributeReadOnly, &name));
        }
        let twice = match key_block::is_ours(&attribute) {
            true => checked.iter().any(|one| row_name(one) == name),
            false => seen.contains(&rule.tag),
        };
        if !rule.many && twice {
            let why = format!("the attribute {name} is given more than once");
            return Err(refusal(ResultReason::AttributeSingleValued, why));
        }
        seen.push(rule.tag);
        checked.push(attribute);
    }
    // KMIP 3.0, section 4.57: the two together are a key that is replaced by
    // itself when its time comes, and nobody would.
    let rotates = |given: &Given| matches!(given, Given::RotateAutomatic(true));
    if checked.iter().any(rotates) && seen.contains(&Tag::RotateInterval) {
        let why = "this server rotates no key by itself: ask for a Re-key";
        return Err(refusal(ResultReason::FeatureNotSupported, why));
    }
    Ok(checked)
}

/// The attributes a *Create Key Pair* gives one of its two keys: those of
/// its own, which "take precedence over the Common Attributes", and the
/// common ones; "for multi-instance attributes, the union of the values"
/// (KMIP 2.1, section 6.1.9).
pub(super) fn merged(common: &[Given], own: &[Given]) -> Vec<Given> {
    let mut merged = own.to_vec();
    for attribute in common {
        let (_, tag) = as_kept(attribute);
        let ours = key_block::is_ours(attribute);
        let one = ours || tag.and_then(rule).is_some_and(|rule| !rule.many);
        let said = |own: &Given| match one {
            true if ours => row_name(own) == row_name(attribute),
            true => own.tag() == attribute.tag(),
            false => own == attribute,
        };
        if !own.iter().any(said) {
            merged.push(attribute.clone());
        }
    }
    merged
}

/// The attributes a replacement key takes from the key it replaces: all but
/// what the server sets by itself and what the tables of *Re-key* and of
/// *Re-key Key Pair* say is not copied (KMIP 2.1, sections 6.1.46 and
/// 6.1.47; decision 0061).
pub(super) fn copied(kept: &[Given]) -> Vec<Given> {
    let taken = |attribute: &&Given| match as_kept(attribute).1 {
        // Of the server, which says it again of the new key.
        _ if matches!(attribute, Given::Vendor(one) if one.vendor_identification == "y") => false,
        // The check value is of the old key, and so is the trust.
        _ if matches!(attribute, Given::Vendor(_)) => key_block::is_of_the_next(attribute),
        // Section 4.24: a new object is Fresh. 4.38: its Original Creation
        // Date is its own. 4.46: the generator "SHALL NOT be copied".
        Some(
            Tag::Link
            | Tag::CertificateRequestLink
            | Tag::JoinedSplitKeyPartsLink
            | Tag::Fresh
            | Tag::OriginalCreationDate
            | Tag::RandomNumberGenerator,
        ) => false,
        tag => tag.and_then(rule).is_some_and(|rule| rule.by != By::Server),
    };
    let whole = |attribute: &Given| match attribute {
        Given::UsageLimits(limits) => Given::UsageLimits(UsageLimits {
            count: Some(limits.total),
            ..limits.clone()
        }),
        other => other.clone(),
    };
    kept.iter().filter(taken).map(whole).collect()
}

/// One attribute a client gives, in the form it is kept in, and its rule
/// if this server keeps it. Refused if its value cannot be.
fn heard(attribute: &Given) -> Result<(Given, Option<Rule>), Refusal> {
    let (mut attribute, tag) = as_kept(attribute);
    match &mut attribute {
        Given::Vendor(vendor) => {
            vendor_rules(vendor)?;
            let rule = vendor_rule(&vendor.vendor_identification, &vendor.attribute_name)?;
            return Ok((attribute, Some(rule)));
        }
        Given::UsageLimits(limits) => {
            // KMIP 2.1, section 4.59: the count starts at the total. "The
            // server SHALL ignore the Usage Limits Count value" of an
            // operation that creates, and it "SHALL NOT be set or
            // modified by the client via the Add Attribute or Modify
            // Attribute operations".
            limits.count = Some(limits.total);
            if limits.total < 0 || limits.unit.known().is_none() {
                let why = "Usage Limits have a total of 0 or more and a known unit";
                return Err(refusal(ResultReason::InvalidAttributeValue, why));
            }
        }
        Given::Name(name) if name.name_type.known().is_none() => {
            let why = "unknown Name Type";
            return Err(refusal(ResultReason::InvalidAttributeValue, why));
        }
        // Section 4.4: the server would write the data of a namespace it
        // supports, and it supports none, as *Query Application Namespaces* says.
        Given::ApplicationSpecificInformation(information) if information.data.is_none() => {
            let why = "this server writes the Application Data of no Application Namespace";
            return Err(refusal(ResultReason::ApplicationNamespaceNotSupported, why));
        }
        _ => {}
    }
    Ok((attribute, tag.and_then(rule).copied()))
}

/// Refuses an object that is asked to be *Quantum Safe* and is not, by the
/// table of decision 0086. `object` is what is known of it: this attribute, and
/// its algorithm and length.
///
/// *General Failure* is the reason that the case QS-M-2 asks for.
pub(super) fn quantum_safe<'a>(object: impl IntoIterator<Item = &'a Given>) -> Result<(), Refusal> {
    let (mut asked, mut algorithm, mut length) = (false, None, 0);
    for given in object {
        match given {
            Given::QuantumSafe(safe) => asked |= safe,
            Given::CryptographicAlgorithm(named) => algorithm = named.known(),
            Given::CryptographicLength(bits) => length = *bits,
            _ => {}
        }
    }
    use CryptographicAlgorithm as Of;
    let safe = match algorithm {
        Some(
            Of::Aes
            | Of::HmacSha224
            | Of::HmacSha256
            | Of::HmacSha384
            | Of::HmacSha512
            | Of::HmacSha3_224
            | Of::HmacSha3_256
            | Of::HmacSha3_384
            | Of::HmacSha3_512,
        ) => length >= 192,
        Some(Of::ChaCha20 | Of::ChaCha20Poly1305) => length == 256,
        Some(Of::MlKem768 | Of::MlKem1024) => true,
        _ => false,
    };
    if !asked || safe {
        return Ok(());
    }
    let what = match algorithm {
        Some(algorithm) if length == 0 => algorithm.name().to_owned(),
        Some(algorithm) => format!("{} of {length} bits", algorithm.name()),
        None => "an object with no Cryptographic Algorithm".to_owned(),
    };
    let why = format!("NOT_SAFE: {what} is not Quantum Safe for this server");
    Err(refusal(ResultReason::GeneralFailure, why))
}

fn read_only(reason: ResultReason, name: &str) -> Refusal {
    let why = format!("the attribute {name} is set by the server alone");
    refusal(reason, why)
}

/// An attribute in the one form it is kept in, and the tag its rules are
/// of. A link of KMIP 3.0 becomes the *Link* of 2.1 it is, unless 2.1
/// cannot write it: one that names its object by its name.
fn as_kept(attribute: &Given) -> (Given, Option<Tag>) {
    match attribute.as_link().map(Given::Link) {
        Some(link) if link.encode(KEPT_AS).is_ok() => (link, Some(Tag::Link)),
        Some(_) => (attribute.clone(), Some(Tag::Link)),
        None => (attribute.clone(), attribute.tag().known()),
    }
}

/// What a *Locate* asks of the objects when it names this attribute
/// (KMIP 2.1, section 6.1.28): an attribute that matches, and its date if
/// it is one, which a second one makes a range.
///
/// - A text and a number are compared whole. A *Name* is its text.
/// - A structure is compared whole, as it is kept.
///
/// An attribute this server keeps of no object is refused, *Invalid
/// Attribute*: answering that nothing has it would say what the server
/// does not know.
pub(super) fn sought(attribute: &Given) -> Result<(Condition, Option<i64>), Refusal> {
    let (attribute, tag) = as_kept(attribute);
    if let Given::Vendor(vendor) = &attribute {
        vendor_id(&vendor.vendor_identification)?;
    } else if tag.and_then(rule).is_none() && !tag.is_some_and(|tag| OF_USERS.contains(&tag)) {
        let name = tag.map_or("of an unknown tag", Enumeration::name);
        let why = format!("this server keeps no attribute {name} to search by");
        return Err(refusal(ResultReason::InvalidAttribute, why));
    }
    if matches!(attribute, Given::UsageLimits(_)) {
        // shortcut: "a Usage Limits Count and Usage Limits Total equal to
        // or larger than the values specified" is a comparison of two
        // numbers inside one value, which the catalogue does not have as
        // numbers; it gets them when an operation counts the use of a key.
        let why = "this server does not search by Usage Limits yet";
        return Err(refusal(ResultReason::FeatureNotSupported, why));
    }
    if tag.is_some_and(|tag| tag.name().ends_with(" Counter")) {
        // shortcut: the uses are in a table that a search does not join, for
        // when somebody asks for it.
        let why = "this server does not search by the counters";
        return Err(refusal(ResultReason::FeatureNotSupported, why));
    }
    if matches!(&attribute, Given::ApplicationSpecificInformation(asked) if asked.data.is_none()) {
        // shortcut: a structure is compared whole, and this is a part of one;
        // when a client needs to find what is of a namespace.
        let why = "this server does not search by an Application Namespace alone";
        return Err(refusal(ResultReason::FeatureNotSupported, why));
    }
    let row = kept(&attribute)?;
    let value = match &attribute {
        Given::Vendor(vendor) => vendor.attribute_value.clone(),
        other => other.encode(KEPT_AS).ok().map(|item| item.value),
    };
    let date = match value {
        Some(Value::DateTime(date)) => Some(date),
        _ => None,
    };
    let matches = match row.key {
        // The type of a vendor attribute is the client's, and no table's:
        // an Integer 1 is not a Boolean true.
        _ if matches!(attribute, Given::Vendor(_)) && date.is_none() => Match::Whole(row.value),
        SearchKey::Text(text) => Match::Text(text),
        SearchKey::Number(number) => Match::Number(number),
        _ => Match::Whole(row.value),
    };
    let name = row.name;
    Ok((Condition { name, matches }, date))
}

/// A *Vendor Identification* is made of letters, digits, `_` and `.` (KMIP
/// 2.1, section 4.60), wherever a client gives one: with a `:` in it, it
/// would be the name of the row of another attribute.
fn vendor_id(id: &str) -> Result<(), Refusal> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
    if id.is_empty() || !id.chars().all(allowed) {
        let why = "a Vendor Identification is made of letters, digits, '_' and '.'";
        return Err(refusal(ResultReason::InvalidAttributeValue, why));
    }
    Ok(())
}

/// A *Vendor Attribute* a client may give: its *Vendor Identification* is
/// not `y`, which is the server's, and it has a value.
fn vendor_rules(vendor: &VendorAttribute) -> Result<(), Refusal> {
    vendor_id(&vendor.vendor_identification)?;
    let own = (extensions::VENDOR, extensions::CAME_AS.name);
    if (
        &vendor.vendor_identification[..],
        &vendor.attribute_name[..],
    ) == own
    {
        let why = "how a key came is said by the server";
        return Err(refusal(ResultReason::AttributeReadOnly, why));
    }
    if vendor.vendor_identification == "y" {
        let why = "the attributes of the Vendor Identification 'y' are the server's";
        return Err(refusal(ResultReason::AttributeReadOnly, why));
    }
    if vendor.attribute_value.is_none() {
        let why = "a vendor attribute has a value";
        return Err(refusal(ResultReason::InvalidAttributeValue, why));
    }
    if vendor.vendor_identification == extensions::VENDOR
        && let Some(which) = key_block::known(&vendor.attribute_name)
    {
        key_block::heard(which, vendor.attribute_value.as_ref())?;
    }
    Ok(())
}

/// The attribute with the only ways a key can be used in, when its backend fixed
/// them (the contract, `KeyFacts::parameters`): the *Cryptographic Parameters*,
/// one after the other, in an attribute of this server. In the attribute of that
/// name the server writes nothing: it is "initially set by client" and not
/// "modifiable by server" (KMIP 2.1, table 60). The *Vendor Identification* `y` is
/// that of the attributes a server makes and no client changes (section 4.60).
const FIXED: (&str, &str) = ("y", "Fixed Cryptographic Parameters");

/// The hash of a public key, in a private key, a public one and a certificate: by it the server
/// finds the other half of a pair, whatever links a client wrote or took away.
const PUBLIC_KEY_HASH: (&str, &str) = ("y", "Public Key Hash");
/// Of a secret that two keys share: which two and of what, for the same is made each time.
const MADE_OF: (&str, &str) = ("y", "Made Of");
/// Of a part of a key, which it is; and of the key that parts made, which they were.
const SPLIT_KEY_HASH: (&str, &str) = ("y", "Split Key Hash");
pub(super) const SPLIT_KEY_HASH_ROW: &str = "y:Split Key Hash";
/// The names of the rows of the three ([`row_name`]).
pub(super) const PUBLIC_KEY_HASH_ROW: &str = "y:Public Key Hash";
pub(super) const SIGNED_HERE_ROW: &str = "y:Signed Here";
pub(super) const SIGNED_KEY_HASH_ROW: &str = "y:Signed Here Key Hash";
/// Of a certificate that an authority of this server signed, and of no copy of it: the hash of
/// its issuer and its serial number.
const SIGNED_HERE: (&str, &str) = ("y", "Signed Here");
/// And that of its public key, apart from [`PUBLIC_KEY_HASH`], which any copy has.
const SIGNED_KEY_HASH: (&str, &str) = ("y", "Signed Here Key Hash");

/// An attribute of the server with a hash, in hexadecimal: a text, which a search has an index for.
fn hash_in((vendor, name): (&str, &str), hash: &[u8; 32]) -> Given {
    let hash = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    Given::Vendor(VendorAttribute {
        vendor_identification: vendor.to_owned(),
        attribute_name: name.to_owned(),
        attribute_value: Some(Value::TextString(hash)),
    })
}

/// The mark of a key by its public half, as [`material::public_key_hash`](super::material) has it.
pub(super) fn of_public_key(hash: &[u8; 32]) -> Given {
    hash_in(PUBLIC_KEY_HASH, hash)
}

/// The mark of a certificate that this server signed.
pub(super) fn signed_here(certificate: &X509CertificateIdentifier) -> Given {
    let mut hash = openssl::sha::Sha256::new();
    for part in [
        &certificate.issuer_distinguished_name,
        &certificate.certificate_serial_number,
    ] {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash_in(SIGNED_HERE, &hash.finish())
}

/// The mark that a certificate signed here has of its key.
pub(super) fn signed_key(hash: &[u8; 32]) -> Given {
    hash_in(SIGNED_KEY_HASH, hash)
}

/// The same, of a hash that is written already.
pub(super) fn signed_key_text(hash: &str) -> Given {
    Given::Vendor(VendorAttribute {
        vendor_identification: SIGNED_KEY_HASH.0.to_owned(),
        attribute_name: SIGNED_KEY_HASH.1.to_owned(),
        attribute_value: Some(Value::TextString(hash.to_owned())),
    })
}

/// The mark with this name and this hash.
fn marked((vendor, name): (&str, &str), hash: &str) -> Given {
    Given::Vendor(VendorAttribute {
        vendor_identification: vendor.to_owned(),
        attribute_name: name.to_owned(),
        attribute_value: Some(Value::TextString(hash.to_owned())),
    })
}

/// The hash of the mark with this name.
fn hash_named<'a>(kept: &'a [Given], name: (&str, &str)) -> Option<&'a str> {
    let is_it = |given: &&Given| {
        matches!(given, Given::Vendor(one)
            if (&one.vendor_identification[..], &one.attribute_name[..]) == name)
    };
    kept.iter().find(is_it).and_then(hash_of)
}

/// The mark of a shared secret.
pub(super) fn of_what(hash: &str) -> Given {
    marked(MADE_OF, hash)
}

/// Of what a shared secret was made.
pub(super) fn made_of(kept: &[Given]) -> Option<&str> {
    hash_named(kept, MADE_OF)
}

/// The mark of a part of a key, or of the key that they made.
pub(super) fn of_a_split_key(hash: &str) -> Given {
    marked(SPLIT_KEY_HASH, hash)
}

pub(super) fn split_mark(kept: &[Given]) -> Option<&str> {
    hash_named(kept, SPLIT_KEY_HASH)
}

/// Whether it is one of the marks, which say something of this server and of no other: an
/// *Export* leaves them out, and an *Import* that brought one would be believed.
pub(super) fn is_a_mark(given: &Given) -> bool {
    let marks = [
        PUBLIC_KEY_HASH,
        SIGNED_HERE,
        SIGNED_KEY_HASH,
        MADE_OF,
        SPLIT_KEY_HASH,
    ];
    matches!(given, Given::Vendor(one)
        if marks.contains(&(&one.vendor_identification[..], &one.attribute_name[..])))
}

/// The mark of a public key among these attributes.
pub(super) fn public_key_mark(kept: &[Given]) -> Option<&Given> {
    kept.iter().find(|given| {
        matches!(given, Given::Vendor(one)
            if (&one.vendor_identification[..], &one.attribute_name[..]) == PUBLIC_KEY_HASH)
    })
}

/// The hash that a mark has.
pub(super) fn hash_of(mark: &Given) -> Option<&str> {
    match mark {
        Given::Vendor(VendorAttribute {
            attribute_value: Some(Value::TextString(hash)),
            ..
        }) => Some(hash),
        _ => None,
    }
}

/// The attribute of a new key for which the backend says `facts`, if it fixed how
/// it is used. Refused if it is not how the client asked: a key is never made
/// against what the client said (decision 0090).
pub(super) fn fixed(
    asked: &[CryptographicParameters],
    facts: &KeyFacts,
) -> Result<Option<Given>, &'static str> {
    let ways = &facts.parameters;
    if ways.is_empty() {
        return Ok(None);
    }
    let made = |asked| ways.iter().any(|way| is_the_way(way, asked));
    if !asked.iter().all(made) {
        return Err("it made the key to be used in another way than the client said");
    }
    let written = |way: &CryptographicParameters| {
        let way = Given::CryptographicParameters(way.clone());
        way.encode(KEPT_AS).or_else(|_| way.encode(Version::V3_0))
    };
    let ways: Result<Vec<Ttlv>, _> = ways.iter().map(written).collect();
    let ways = ways.map_err(|_| "it made a key for a way of use that KMIP cannot write")?;
    Ok(Some(Given::Vendor(VendorAttribute {
        vendor_identification: FIXED.0.to_owned(),
        attribute_name: FIXED.1.to_owned(),
        attribute_value: Some(Value::Structure(ways)),
    })))
}

/// The ways of [`fixed`], read from the attributes of an object.
fn fixed_ways(kept: &[Given]) -> impl Iterator<Item = CryptographicParameters> {
    let ways = kept.iter().filter_map(|given| match given {
        Given::Vendor(VendorAttribute {
            vendor_identification,
            attribute_name,
            attribute_value: Some(Value::Structure(ways)),
        }) if (&vendor_identification[..], &attribute_name[..]) == FIXED => Some(ways),
        _ => None,
    });
    ways.flatten().filter_map(|way| {
        let way = Given::decode(way, KEPT_AS).or_else(|_| Given::decode(way, Version::V3_0));
        match way {
            Ok(Given::CryptographicParameters(way)) => Some(way),
            _ => None,
        }
    })
}

/// Refuses to use a key, or the other half of its pair, in a way that its backend
/// did not make it for: before anything is sent, and before the server encrypts by
/// itself what nobody would decrypt.
pub(super) fn made_for(kept: &[Given], used: &CryptographicParameters) -> Result<(), Refusal> {
    let mut ways = fixed_ways(kept).peekable();
    if ways.peek().is_none() || ways.any(|way| is_the_way(&way, used)) {
        return Ok(());
    }
    let why = format!(
        "the backend made this key for one way of use, and not for this one: its attribute {:?}, \
         of the Vendor Identification {:?}, says which",
        FIXED.1, FIXED.0
    );
    let reason = ResultReason::UnsupportedCryptographicParameters;
    Err(refusal(reason, why))
}

/// What the server knows of an object it is about to keep.
pub(super) struct Born<'a> {
    pub id: &'a ObjectId,
    /// When: its *Initial Date*.
    pub now: i64,
    pub extractable: bool,
    pub sensitive: bool,
    pub fresh: bool,
    /// The longest lease the server gives: its *Lease Time*.
    pub lease: u32,
    /// How what is secret of it is protected: what the plugin declares
    /// for its key, and software for what the catalogue keeps whole.
    pub protection: ProtectionStorageMask,
}

/// The attributes the server gives every new object (KMIP 2.1, section
/// 4): its dates (4.25 and 4.29), whether its value may leave and whether
/// it ever could (4.23, 4.33, 4.55 and 4.3), whether a *Get* has served
/// it (4.24), the hash of its identifier (4.56), its *Lease Time* (4.30),
/// its *Protection Storage Mask* (4.44) and, which only KMIP 3.0 says
/// (section 4.40), its *Object Class*.
pub(super) fn born(born: &Born<'_>) -> Vec<Given> {
    let short = openssl::sha::sha256(born.id.0.as_bytes());
    vec![
        Given::InitialDate(born.now),
        Given::LastChangeDate(born.now),
        Given::Extractable(born.extractable),
        Given::NeverExtractable(!born.extractable),
        Given::Sensitive(born.sensitive),
        Given::AlwaysSensitive(born.sensitive),
        Given::Fresh(born.fresh),
        Given::ShortUniqueIdentifier(short.to_vec()),
        Given::LeaseTime(born.lease),
        Given::ProtectionStorageMask(born.protection),
        Given::ObjectClass(ObjectClass::User.into()),
    ]
}

/// The *Random Number Generator* of a key this server made (KMIP 2.1,
/// section 4.46): "If the specific details of the random number generator
/// are unknown then the RNG Algorithm within the RNG Parameters structure
/// SHALL be set to Unspecified." The contract has nothing for a plugin to
/// say which it used (`docs/contract-notes.md`).
pub(crate) fn unknown_generator() -> RngParameters {
    RngParameters {
        rng_algorithm: RngAlgorithm::Unspecified.into(),
        cryptographic_algorithm: None,
        cryptographic_length: None,
        hashing_algorithm: None,
        drbg_algorithm: None,
        recommended_curve: None,
        fips186_variation: None,
        prediction_resistance: None,
    }
}

/// Whether an object was revoked, for whatever reason and whatever its state: a
/// certificate with no *Activation Date* stays Pre-Active when it is.
pub(super) fn was_revoked(kept: &[Given]) -> bool {
    kept.iter().any(|given| {
        matches!(
            given,
            Given::RevocationReason(_) | Given::DeactivationReason(_) | Given::CompromiseDate(_)
        )
    })
}

// --- The form they are kept in ---------------------------------------------------

/// The name of the row of an attribute: the one the specification gives
/// its tag. A vendor attribute is its *Vendor Identification*, `:`, and
/// its *Attribute Name*: no name of the specification has a `:`, and no
/// *Vendor Identification* either, so the two never meet.
fn row_name(attribute: &Given) -> String {
    match attribute {
        Given::Vendor(vendor) => {
            format!("{}:{}", vendor.vendor_identification, vendor.attribute_name)
        }
        // Of every kind, and also one that names its object by its name,
        // which is not kept as a Link of 2.1.
        link if link.as_link().is_some() => Tag::Link.name().to_owned(),
        other => other
            .tag()
            .known()
            .map_or("?", Enumeration::name)
            .to_owned(),
    }
}

/// What a search compares of a value: a text, a number, or nothing when
/// the value is a structure or bytes.
fn search_key(value: &Value) -> SearchKey {
    match value {
        Value::TextString(text) => SearchKey::Text(text.clone()),
        Value::Integer(number) => SearchKey::Number((*number).into()),
        Value::LongInteger(number) | Value::DateTime(number) => SearchKey::Number(*number),
        Value::Enumeration(number) | Value::Interval(number) => SearchKey::Number((*number).into()),
        Value::Boolean(flag) => SearchKey::Number((*flag).into()),
        _ => SearchKey::None,
    }
}

/// An attribute as the catalogue keeps it. Refused if the catalogue
/// cannot hold it, or would not give it back the same.
pub(super) fn kept(attribute: &Given) -> Result<Attribute, Refusal> {
    let cannot = |why: &str| {
        let why = format!("the attribute {} {why}", row_name(attribute));
        refusal(ResultReason::InvalidAttributeValue, why)
    };
    let item = attribute
        .encode(KEPT_AS)
        .or_else(|_| attribute.encode(Version::V3_0))
        .map_err(|_| cannot("cannot be written"))?;
    let key = match attribute {
        Given::Name(name) => SearchKey::Text(name.value.clone()),
        Given::Vendor(vendor) => vendor
            .attribute_value
            .as_ref()
            .map_or(SearchKey::None, search_key),
        _ => search_key(&item.value),
    };
    let row = Attribute {
        name: row_name(attribute),
        value: ttlv::encode(&item).map_err(|_| cannot("cannot be written"))?,
        key,
    };
    if row.name.len() > MAX_NAME_BYTES {
        return Err(cannot("has too long a name"));
    }
    // U+0000 is valid in a text of KMIP, and no text of PostgreSQL holds it.
    let zero = |text: &str| text.contains('\0');
    if zero(&row.name) || matches!(&row.key, SearchKey::Text(text) if zero(text)) {
        return Err(cannot(
            "has the character U+0000, which the catalogue cannot hold",
        ));
    }
    if read(&row).as_ref() != Some(attribute) {
        return Err(cannot("cannot be kept as it is given"));
    }
    Ok(row)
}

/// Whether an object has this very attribute.
pub(super) fn has(rows: &[Attribute], attribute: &Given) -> bool {
    kept(attribute).is_ok_and(|asked| {
        let mut same = rows.iter().filter(|row| row.name == asked.name);
        same.any(|row| row.value == asked.value)
    })
}

/// A row of the catalogue, read: as KMIP 2.1 reads it and, what 2.1
/// cannot read, as 3.0 does. The same order [`kept`] writes in.
fn read(row: &Attribute) -> Option<Given> {
    let item = ttlv::decode(&row.value).ok()?;
    Given::decode(&item, KEPT_AS)
        .or_else(|_| Given::decode(&item, Version::V3_0))
        .ok()
}

/// The rows of an object, read.
pub(super) fn read_all(object: &Object) -> Result<Vec<Given>, Refusal> {
    let read = |row| {
        read(row).ok_or_else(|| {
            log::error!(
                "the object {} has an attribute {:?} that cannot be read",
                object.id.0,
                row.name
            );
            catalogue_refusal("the catalogue has an attribute the server cannot read")
        })
    };
    object.attributes.iter().map(read).collect()
}

/// Gives an attribute that has one value this one: in the row it had, or
/// in a new one at the end.
pub(super) fn set(rows: &mut Vec<Attribute>, attribute: &Given) -> Result<(), Refusal> {
    let row = kept(attribute)?;
    match rows.iter_mut().find(|old| old.name == row.name) {
        Some(old) => *old = row,
        None => rows.push(row),
    }
    Ok(())
}

// --- What each version is told ---------------------------------------------------

/// An attribute as `version` writes it, if it can.
fn spoken(attribute: &Given, version: Version) -> Option<Given> {
    // The library writes them in any version, and KMIP 2.x has them in the object alone.
    if version != Version::V3_0 && super::split::says_which_part(attribute) {
        return None;
    }
    let attribute = match attribute {
        // One attribute for each kind of link in KMIP 3.0.
        Given::Link(link) => link.to_attribute(version).ok()?,
        other => other.clone(),
    };
    attribute.encode(version).is_ok().then_some(attribute)
}

/// Every attribute of an object that has a value, as `version` says them
/// at the time `now`.
pub(super) fn all(object: &Object, version: Version, now: i64) -> Result<Vec<Given>, Refusal> {
    let kept = read_all(object)?;
    let state = state_at(object.state.known(), &kept, version, now);
    let mut all = vec![
        Given::UniqueIdentifier(Identifier::Id(object.id.0.clone())),
        Given::ObjectType(object.object_type),
        Given::State(state.map_or(object.state, Into::into)),
    ];
    all.extend(kept.iter().filter_map(|kept| spoken(kept, version)));
    // KMIP 3.0 gives a certificate request its subject (section 4.6), and before it
    // the same attributes are of certificates alone.
    if version < Version::V3_0 && object.object_type == ObjectType::CertificateRequest {
        let of_the_subject = |tag: Tag| {
            tag == Tag::X509CertificateSubject || tag.name().starts_with("Certificate Subject ")
        };
        all.retain(|one| !one.tag().known().is_some_and(of_the_subject));
    }
    // The default format of a certificate is *X.509* in KMIP 2.0 and 2.1
    // (section 4.26, table 81), and *Raw* in 3.0 (table 117).
    //
    // shortcut: a Locate of 3.0 finds a certificate by X.509, as it is kept;
    // translate its condition when a client searches one by its format.
    if version >= Version::V3_0 && object.object_type == ObjectType::Certificate {
        let raw = KeyFormatType::Raw.into();
        for attribute in &mut all {
            match attribute {
                Given::KeyFormatType(format) => *format = raw,
                Given::Digest(digest) => digest.key_format_type = Some(raw),
                _ => {}
            }
        }
    }
    Ok(all)
}

/// What the console shows of an object: all that a client of KMIP 3.0 is told
/// ([`all`]), and what only 2.x can write, but what is [`untold`].
pub(super) fn shown(object: &Object, now: i64) -> Result<Vec<Given>, Refusal> {
    let mut shown = all(object, Version::V3_0, now)?;
    let kept = read_all(object)?.into_iter();
    shown.extend(kept.filter(|kept| spoken(kept, Version::V3_0).is_none()));
    untold(object.object_type, &mut shown);
    Ok(shown)
}

/// Whether the object has the counters of KMIP 3.0 ([`add_counters`]).
pub(super) fn is_counted(object: &Object) -> bool {
    matches!(
        object.object_type.known(),
        Some(
            ObjectType::Certificate
                | ObjectType::CertificateRequest
                | ObjectType::PrivateKey
                | ObjectType::PublicKey
                | ObjectType::SymmetricKey
        )
    )
}

/// Whether the material of an object of this type is no secret: what may leave
/// where no secret does, not wrapped (decision 0103, point 8). A type that is not
/// here does not.
pub(super) fn is_public(object_type: Enumerated<ObjectType>) -> bool {
    matches!(
        object_type.known(),
        Some(ObjectType::Certificate | ObjectType::CertificateRequest | ObjectType::PublicKey)
    )
}

/// Whether an object found by this would confirm a guess of a secret: by what
/// [`untold`] takes out.
pub(super) fn tells_of_a_secret(given: &Given) -> bool {
    match given {
        Given::Digest(_) => true,
        Given::CryptographicParameters(way) => {
            way.input_key_material.is_some() || way.random.is_some()
        }
        _ => false,
    }
}

/// Takes out of the attributes of an object what tells of a secret, for where none
/// may leave: the *Digest* of one, against which it can be guessed, and what
/// [`without_secrets`] does (decision 0101, points 22 and 23).
pub(super) fn untold(object_type: Enumerated<ObjectType>, said: &mut Vec<Given>) {
    said.retain(|one| !matches!(one, Given::Digest(_)) || is_public(object_type));
    without_secrets(said);
}

/// Takes out of *Cryptographic Parameters* the two fields that may hold a secret,
/// which a client may have left written.
pub(crate) fn without_secrets(said: &mut [Given]) {
    for one in said {
        if let Given::CryptographicParameters(parameters) = one {
            (parameters.input_key_material, parameters.random) = (None, None);
        }
    }
}

/// Adds the five counters of KMIP 3.0 to what is said of an object: those it
/// was imported with, and what was counted here.
pub(super) fn add_counters(said: &mut Vec<Given>, counted: &[(String, i64)]) {
    type Named = (Tag, fn(i64) -> Given);
    let counters: [Named; 5] = [
        (Tag::CertifyCounter, Given::CertifyCounter),
        (Tag::DecryptCounter, Given::DecryptCounter),
        (Tag::EncryptCounter, Given::EncryptCounter),
        (Tag::SignCounter, Given::SignCounter),
        (Tag::SignatureVerifyCounter, Given::SignatureVerifyCounter),
    ];
    for (tag, given) in counters {
        let here = counted.iter().find(|(name, _)| name == tag.name());
        let mut uses = here.map_or(0, |(_, uses)| *uses);
        said.retain(|said| match said {
            Given::CertifyCounter(had)
            | Given::DecryptCounter(had)
            | Given::EncryptCounter(had)
            | Given::SignCounter(had)
            | Given::SignatureVerifyCounter(had)
                if said.tag() == tag =>
            {
                uses = uses.saturating_add(*had);
                false
            }
            _ => true,
        });
        said.push(given(uses));
    }
}

/// The name an attribute is told by to who listens: that of its row, and for a
/// link that of its kind in KMIP 3.0. For 2.0 and 2.1 all the links are *Link*.
fn told_name(attribute: &Given) -> String {
    let kind = attribute.as_link().map(|link| link.link_type);
    let tag = kind.and_then(|kind| Link::tag(kind, Version::V3_0));
    tag.map_or_else(|| row_name(attribute), |tag| tag.name().to_owned())
}

/// The attribute with a [`told_name`], as `version` names it, if it has it.
fn told_reference(name: &str, version: Version) -> Option<AttributeReference> {
    if let Some((vendor, name)) = name.split_once(':') {
        return Some(AttributeReference::Vendor {
            vendor_identification: vendor.to_owned(),
            attribute_name: name.to_owned(),
        });
    }
    let tag = Tag::from_name(name)?;
    let of_link = LinkType::ENTRIES.iter().map(|entry| entry.item);
    let kind = { of_link }.find(|kind| Link::tag(*kind, Version::V3_0) == Some(tag));
    let tag = match kind {
        Some(kind) => Link::tag(kind, version)?,
        None => Some(tag).filter(|tag| tag.is_defined_in(version))?,
    };
    Some(AttributeReference::Standard(tag.into()))
}

/// Of what is `said` of an object now, in `version`, the attributes that
/// changed; and the names of those that are gone. Nothing at all if this
/// version has none of them.
pub(super) fn told(
    mut said: Vec<Given>,
    told: &Told,
    version: Version,
) -> (Vec<Given>, Vec<AttributeReference>) {
    let named = |all: &[String]| -> Vec<AttributeReference> {
        let all = all.iter().filter_map(|name| told_reference(name, version));
        all.collect()
    };
    let (mut changed, mut gone) = (named(&told.changed), Vec::new());
    for name in named(&told.gone) {
        // In 2.0 and 2.1 a link that is gone may leave others.
        let left = said.iter().any(|one| names(&name, one));
        let of = if left { &mut changed } else { &mut gone };
        if !of.contains(&name) {
            of.push(name);
        }
    }
    let last = AttributeReference::Standard(Tag::LastChangeDate.into());
    if !changed.is_empty() || !gone.is_empty() {
        changed.push(last);
    }
    said.retain(|one| changed.iter().any(|name| names(name, one)));
    (said, gone)
}

/// The attributes that have another value in `after`, and those that have none
/// there, by their [`told_name`].
pub(super) fn differences(before: &Object, after: &Object) -> (Vec<String>, Vec<String>) {
    let named = |object: &Object| -> Vec<(String, Vec<u8>)> {
        let rows = object.attributes.iter().map(|row| {
            let link = (row.name == Tag::Link.name()).then(|| read(row)).flatten();
            let name = link.map_or_else(|| row.name.clone(), |link| told_name(&link));
            (name, row.value.clone())
        });
        rows.collect()
    };
    let (old, new) = (named(before), named(after));
    let values = |rows: &[(String, Vec<u8>)], name: &str| -> Vec<Vec<u8>> {
        let rows = rows.iter().filter(|(of, _)| of == name);
        rows.map(|(_, value)| value.clone()).collect()
    };
    let (mut changed, mut gone) = (Vec::new(), Vec::new());
    for (name, _) in new.iter().chain(&old) {
        if changed.contains(name) || gone.contains(name) {
            continue;
        }
        let now = values(&new, name);
        if now.is_empty() {
            gone.push(name.clone());
        } else if now != values(&old, name) {
            changed.push(name.clone());
        }
    }
    // It is no row, and a date may move it.
    let now = self::now();
    let state = |object, version| state_of(object, version, now).ok().flatten();
    let moved = |version| state(before, version) != state(after, version);
    if before.state != after.state || [Version::V2_1, Version::V3_0].into_iter().any(moved) {
        changed.push(Tag::State.name().to_owned());
    }
    (changed, gone)
}

/// Whether a reference of *Get Attributes* names this attribute.
pub(super) fn names(reference: &AttributeReference, attribute: &Given) -> bool {
    match (reference, attribute) {
        (
            AttributeReference::Vendor {
                vendor_identification,
                attribute_name,
            },
            Given::Vendor(vendor),
        ) => {
            *vendor_identification == vendor.vendor_identification
                && *attribute_name == vendor.attribute_name
        }
        (AttributeReference::Standard(tag), other) => {
            !matches!(other, Given::Vendor(_)) && other.tag() == *tag
        }
        _ => false,
    }
}

/// The order of the attributes *Get Attribute List* names.
///
/// The specification gives none (KMIP 2.1, section 6.1.21). The test
/// cases SKFF-M-9 to 12 of the Profiles do, and what reads them holds a
/// server to it: one order in KMIP 2.0 and 2.1, and two in 3.0, where
/// SKFF-M-9-30 has *Object Class* third and SKFF-M-10-30, 11-30 and
/// 12-30 after *Never Extractable*. This server answers the order of the
/// three (decision 0022). An attribute that is in neither list comes
/// after, in the order the object has it.
const LISTED_2: &[Tag] = &[
    Tag::UniqueIdentifier,
    Tag::ShortUniqueIdentifier,
    Tag::ObjectType,
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::ActivationDate,
    Tag::AlwaysSensitive,
    Tag::CompromiseDate,
    Tag::CompromiseOccurrenceDate,
    Tag::CryptographicUsageMask,
    Tag::Digest,
    Tag::KeyFormatType,
    Tag::Extractable,
    Tag::Fresh,
    Tag::InitialDate,
    Tag::LastChangeDate,
    Tag::LeaseTime,
    Tag::Name,
    Tag::NeverExtractable,
    Tag::OriginalCreationDate,
    Tag::ProtectionStorageMask,
    Tag::RandomNumberGenerator,
    Tag::RevocationReason,
    Tag::Sensitive,
    Tag::State,
];
const LISTED_3: &[Tag] = &[
    Tag::UniqueIdentifier,
    Tag::ObjectType,
    Tag::ActivationDate,
    Tag::AlwaysSensitive,
    Tag::CompromiseDate,
    Tag::CompromiseOccurrenceDate,
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicUsageMask,
    Tag::Digest,
    Tag::KeyFormatType,
    Tag::Extractable,
    Tag::Fresh,
    Tag::InitialDate,
    Tag::LastChangeDate,
    Tag::LeaseTime,
    Tag::Name,
    Tag::NeverExtractable,
    Tag::ObjectClass,
    Tag::OriginalCreationDate,
    Tag::ProtectionStorageMask,
    Tag::RandomNumberGenerator,
    Tag::RevocationReason,
    Tag::Sensitive,
    Tag::ShortUniqueIdentifier,
    Tag::State,
];

/// What *Get Attribute List* answers of the attributes an object has in
/// `version` ([`all`]): each named once, however many values it has.
pub(super) fn listed(said: &[Given], version: Version) -> Vec<AttributeReference> {
    let order = match version {
        Version::V3_0 => LISTED_3,
        _ => LISTED_2,
    };
    let mut references = Vec::new();
    for attribute in said {
        let reference = match attribute {
            Given::Vendor(vendor) => AttributeReference::Vendor {
                vendor_identification: vendor.vendor_identification.clone(),
                attribute_name: vendor.attribute_name.clone(),
            },
            other => AttributeReference::Standard(other.tag()),
        };
        if !references.contains(&reference) {
            references.push(reference);
        }
    }
    let place = |reference: &AttributeReference| match reference {
        AttributeReference::Standard(tag) => order.iter().position(|listed| tag == listed),
        AttributeReference::Vendor { .. } => None,
    };
    references.sort_by_key(|reference| place(reference).unwrap_or(order.len()));
    references
}

// --- The state -------------------------------------------------------------------

/// The state of an object now: the one the last operation left, moved by
/// the dates that have come since.
///
/// The transitions are those of the attribute *State* (KMIP 2.0, section
/// 4.50; 2.1, section 4.57; 3.0, section 4.67) that happen by themselves:
///
/// - Pre-Active to Active when "the Activation Date is reached".
/// - Active to Deactivated when "the object's Deactivation Date is
///   reached" and, in KMIP 3.0 alone, when "the object's Protect Stop Date
///   is reached": so `version` is that of the request that asks.
///
/// "Only the transitions described above are permitted": a Deactivation
/// Date moves no object that is not Active.
pub(crate) fn state_at(
    left: Option<State>,
    attributes: &[Given],
    version: Version,
    now: i64,
) -> Option<State> {
    // Of several, the earliest: as a search counts it (`store::StateAt`).
    let reached = |date: fn(&Given) -> Option<i64>| {
        attributes.iter().filter_map(date).any(|date| date <= now)
    };
    let mut state = left?;
    if state == State::PreActive
        && reached(|attribute| match attribute {
            Given::ActivationDate(date) => Some(*date),
            _ => None,
        })
    {
        state = State::Active;
    }
    if state == State::Active {
        let deactivation = reached(|attribute| match attribute {
            Given::DeactivationDate(date) => Some(*date),
            _ => None,
        });
        let protect_stop = version == Version::V3_0
            && reached(|attribute| match attribute {
                Given::ProtectStopDate(date) => Some(*date),
                _ => None,
            });
        if deactivation || protect_stop {
            state = State::Deactivated;
        }
    }
    Some(state)
}

/// The state of an object of the catalogue, as `version` says it now.
pub(super) fn state_of(
    object: &Object,
    version: Version,
    now: i64,
) -> Result<Option<State>, Refusal> {
    let kept = read_all(object)?;
    Ok(state_at(object.state.known(), &kept, version, now))
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::attributes::{CryptographicParameters, Link, Name};
    use kmipkit::spec::{LinkType, NameType, ObjectType, UsageLimitsUnit};
    use kmipkit::ttlv::Ttlv;
    use kmipkit_plugin::ObjectId;

    use super::*;

    fn object(attributes: &[Given]) -> Object {
        Object {
            id: ObjectId("an-object".to_owned()),
            object_type: ObjectType::SymmetricKey.into(),
            state: State::PreActive.into(),
            owner: "lab".to_owned(),
            key: None,
            class: None,
            format: None,
            public: None,
            label: None,
            attributes: attributes
                .iter()
                .map(|given| kept(given).unwrap())
                .collect(),
        }
    }

    /// The whole item of a row.
    fn item_of(row: &Attribute) -> Ttlv {
        ttlv::decode(&row.value).expect("a row is TTLV")
    }

    fn reason<T: std::fmt::Debug>(answer: Result<T, Refusal>) -> ResultReason {
        answer.unwrap_err().reason
    }

    /// What a request in `from` gives is what a request in `to` reads.
    fn carried(given_in: &Given, from: Version, to: Version) -> Vec<Ttlv> {
        // As it arrives: written and read in the version of the request.
        let arrived = Given::decode(&given_in.encode(from).unwrap(), from).unwrap();
        let checked = given(&[arrived]).unwrap();
        let all = all(&object(&checked), to, 0).unwrap();
        // Without the three that the object itself says.
        let rows = all[3..].iter();
        rows.map(|attribute| attribute.encode(to).unwrap())
            .collect()
    }

    #[test]
    fn a_name_given_in_one_version_is_read_in_the_others() {
        let name = Given::Name(Name::new("a key"));
        for from in Version::ALL {
            let row = kept(&given(std::slice::from_ref(&name)).unwrap()[0]).unwrap();
            // One form, whoever brought it: the structure of KMIP 2.1.
            assert_eq!(item_of(&row), name.encode(Version::V2_1).unwrap());
            assert_eq!(row.name, "Name");
            assert_eq!(row.key, SearchKey::Text("a key".to_owned()));
            for to in Version::ALL {
                assert_eq!(carried(&name, from, to), [name.encode(to).unwrap()]);
            }
        }
        // A structure in KMIP 2.x and a text in 3.0.
        let item = |version| carried(&name, Version::V2_1, version).remove(0);
        assert!(matches!(item(Version::V2_0).value, Value::Structure(_)));
        assert_eq!(item(Version::V3_0).value, Value::TextString("a key".into()));
    }

    #[test]
    fn a_name_that_is_a_uri_is_not_said_in_3_0_which_cannot_write_it() {
        let name = Given::Name(Name {
            value: "urn:a-key".to_owned(),
            name_type: NameType::Uri.into(),
        });
        assert_eq!(carried(&name, Version::V2_0, Version::V2_1).len(), 1);
        assert!(carried(&name, Version::V2_1, Version::V3_0).is_empty());
    }

    #[test]
    fn a_link_is_one_attribute_in_2_x_and_one_per_kind_in_3_0() {
        let old = Given::Link(Link::new(LinkType::PublicKeyLink, "another"));
        let new = Given::PublicKeyLink(Identifier::Id("another".to_owned()));
        for (given_in, from) in [(&old, Version::V2_1), (&new, Version::V3_0)] {
            let item = |to| carried(given_in, from, to).remove(0);
            assert_eq!(item(Version::V2_0), old.encode(Version::V2_0).unwrap());
            assert_eq!(item(Version::V2_1), old.encode(Version::V2_1).unwrap());
            assert_eq!(item(Version::V3_0), new.encode(Version::V3_0).unwrap());
        }
        let row = kept(&given(&[new]).unwrap()[0]).unwrap();
        assert_eq!(row.name, "Link");
    }

    #[test]
    fn what_only_3_0_can_write_is_kept_as_3_0_writes_it_and_not_said_in_2_x() {
        // A link by the name of its object: KMIP 2.x has no such value.
        let link = Given::PublicKeyLink(Identifier::Name("the other key".to_owned()));
        assert_eq!(
            carried(&link, Version::V3_0, Version::V3_0),
            [link.encode(Version::V3_0).unwrap()]
        );
        assert!(carried(&link, Version::V3_0, Version::V2_1).is_empty());
        // And what KMIP 3.0 no longer has is not said in 3.0.
        let group = Given::ObjectGroup("a group".to_owned());
        assert_eq!(carried(&group, Version::V2_0, Version::V2_1).len(), 1);
        assert!(carried(&group, Version::V2_1, Version::V3_0).is_empty());
    }

    #[test]
    fn the_console_is_shown_what_any_version_has_and_nothing_secret() {
        let digest = Given::Digest(kmipkit::protocol::attributes::Digest {
            hashing_algorithm: kmipkit::spec::HashingAlgorithm::Sha256.into(),
            digest_value: Some(vec![7; 32]),
            key_format_type: None,
        });
        let group = Given::ObjectGroup("a group".to_owned());
        let parameters = CryptographicParameters::new().tag_length(16);
        let with_secrets = parameters
            .clone()
            .input_key_material(vec![1; 32])
            .random(vec![2; 32]);
        let mut object = object(&[
            digest.clone(),
            group.clone(),
            Given::CryptographicParameters(with_secrets),
        ]);
        for object_type in ObjectType::ENTRIES.iter().map(|entry| entry.item) {
            object.object_type = object_type.into();
            let shown = shown(&object, 0).unwrap();
            // A certificate request is made to be handed out, as what it becomes is.
            use ObjectType::{Certificate, CertificateRequest, PublicKey};
            let is_public = matches!(object_type, Certificate | CertificateRequest | PublicKey);
            let digests = shown.iter().filter(|one| matches!(one, Given::Digest(_)));
            assert_eq!(digests.count(), usize::from(is_public), "{object_type:?}");
            assert!(shown.contains(&group));
            assert!(shown.contains(&Given::CryptographicParameters(parameters.clone())));
        }
    }

    #[test]
    fn a_vendor_attribute_has_a_row_of_its_own_name() {
        let vendor = |id: &str, value: Option<Value>| {
            Given::Vendor(VendorAttribute {
                vendor_identification: id.to_owned(),
                attribute_name: "colour".to_owned(),
                attribute_value: value,
            })
        };
        let text = || Some(Value::TextString("blue".to_owned()));
        let row = kept(&given(&[vendor("x", text())]).unwrap()[0]).unwrap();
        assert_eq!(row.name, "x:colour");
        assert_eq!(row.key, SearchKey::Text("blue".to_owned()));
        for version in Version::ALL {
            assert_eq!(carried(&vendor("x", text()), version, version).len(), 1);
        }
        let refused = |id: &str, value| reason(given(&[vendor(id, value)]));
        assert_eq!(refused("a:b", text()), ResultReason::InvalidAttributeValue);
        assert_eq!(refused("", text()), ResultReason::InvalidAttributeValue);
        assert_eq!(refused("x", None), ResultReason::InvalidAttributeValue);
        assert_eq!(refused("y", text()), ResultReason::AttributeReadOnly);
    }

    #[test]
    fn the_rules_of_what_a_client_gives() {
        let twice = [Given::Comment("one".into()), Given::Comment("two".into())];
        assert_eq!(reason(given(&twice)), ResultReason::AttributeSingleValued);
        let names = [Given::Name(Name::new("a")), Given::Name(Name::new("b"))];
        assert_eq!(given(&names).unwrap().len(), 2);
        for read_only in [Given::InitialDate(1), Given::State(State::Active.into())] {
            assert_eq!(reason(given(&[read_only])), ResultReason::AttributeReadOnly);
        }
        // Valid in the specification, and not kept here.
        let not_kept = Given::Pkcs12FriendlyName("a".into());
        assert_eq!(
            reason(given(&[not_kept])),
            ResultReason::UnsupportedAttribute
        );
        let unknown = Given::Other(Ttlv::new(Tag::KeyBlock, Value::Integer(1)));
        assert_eq!(
            reason(given(&[unknown])),
            ResultReason::UnsupportedAttribute
        );
        // What asks the server to rotate by itself is refused; what only
        // describes a rotation is kept.
        let (automatic, interval) = (Given::RotateAutomatic, Given::RotateInterval(60));
        let asks = [automatic(true), interval.clone()];
        assert_eq!(reason(given(&asks)), ResultReason::FeatureNotSupported);
        for says in [
            [automatic(false), interval],
            [automatic(true), Given::RotateOffset(1)],
        ] {
            assert_eq!(given(&says).unwrap(), says);
        }
        // The count of a new object is its total, whatever the client says.
        let limits = |count| {
            Given::UsageLimits(UsageLimits {
                total: 16,
                count,
                unit: UsageLimitsUnit::Byte.into(),
            })
        };
        assert_eq!(given(&[limits(Some(3))]).unwrap(), [limits(Some(16))]);
        // A total below zero, and a unit nobody knows, count nothing.
        let wrong = [
            (-5, UsageLimitsUnit::Byte.into()),
            (16, kmipkit::protocol::Enumerated::Unknown(0x8000_0001)),
        ];
        for (total, unit) in wrong {
            let limits = Given::UsageLimits(UsageLimits {
                total,
                count: None,
                unit,
            });
            assert_eq!(
                reason(given(&[limits])),
                ResultReason::InvalidAttributeValue
            );
        }
    }

    #[test]
    fn a_vendor_attribute_is_searched_with_its_type_and_by_a_name_that_can_be() {
        let vendor = |id: &str, name: &str, value| {
            Given::Vendor(VendorAttribute {
                vendor_identification: id.to_owned(),
                attribute_name: name.to_owned(),
                attribute_value: Some(value),
            })
        };
        let asked = |value| sought(&vendor("x", "v", value)).unwrap().0.matches;
        assert_ne!(asked(Value::Boolean(true)), asked(Value::Integer(1)));
        assert_eq!(asked(Value::DateTime(1)), Match::Number(1));
        assert_eq!(
            reason(sought(&vendor("x:a", "b", Value::Integer(1)))),
            ResultReason::InvalidAttributeValue
        );
    }

    #[test]
    fn a_text_the_catalogue_cannot_hold_is_refused_before_it_gets_there() {
        let comment = Given::Comment("a\0b".to_owned());
        assert_eq!(reason(kept(&comment)), ResultReason::InvalidAttributeValue);
    }

    #[test]
    fn a_number_and_a_date_are_searched_as_numbers() {
        assert_eq!(kept(&Given::Fresh(true)).unwrap().key, SearchKey::Number(1));
        let date = kept(&Given::ActivationDate(-5)).unwrap();
        assert_eq!(
            (date.name.as_str(), date.key),
            ("Activation Date", SearchKey::Number(-5))
        );
    }

    #[test]
    fn set_changes_the_one_value_in_its_place() {
        let mut rows = object(&[Given::Fresh(true), Given::Comment("a".into())]).attributes;
        set(&mut rows, &Given::Fresh(false)).unwrap();
        set(&mut rows, &Given::DestroyDate(9)).unwrap();
        let names: Vec<_> = rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["Fresh", "Comment", "Destroy Date"]);
        assert_eq!(read(&rows[0]), Some(Given::Fresh(false)));
    }

    #[test]
    fn the_dates_move_the_state_as_each_version_says() {
        use State::{Active, Compromised, Deactivated, PreActive};
        let at = |left, attributes: &[Given], version| {
            state_at(Some(left), attributes, version, 100).unwrap()
        };
        let v21 = Version::V2_1;
        // The Activation Date: reached, and not yet.
        assert_eq!(at(PreActive, &[], v21), PreActive);
        assert_eq!(at(PreActive, &[Given::ActivationDate(100)], v21), Active);
        assert_eq!(at(PreActive, &[Given::ActivationDate(101)], v21), PreActive);
        // The Deactivation Date moves an Active object, and no other.
        let both = [Given::ActivationDate(1), Given::DeactivationDate(100)];
        assert_eq!(at(PreActive, &both, v21), Deactivated);
        assert_eq!(at(Active, &both[1..], v21), Deactivated);
        assert_eq!(at(Active, &[Given::DeactivationDate(101)], v21), Active);
        assert_eq!(at(PreActive, &both[1..], v21), PreActive);
        // No date moves what an operation settled.
        assert_eq!(at(Compromised, &both, v21), Compromised);
        // The Protect Stop Date deactivates in KMIP 3.0 alone.
        let stop = [Given::ProtectStopDate(50)];
        assert_eq!(at(Active, &stop, Version::V2_0), Active);
        assert_eq!(at(Active, &stop, v21), Active);
        assert_eq!(at(Active, &stop, Version::V3_0), Deactivated);
    }

    #[test]
    fn the_object_says_its_identifier_its_type_and_its_state() {
        let mut object = object(&[Given::ActivationDate(5)]);
        let said = all(&object, Version::V3_0, 10).unwrap();
        assert_eq!(
            said[0],
            Given::UniqueIdentifier(Identifier::Id("an-object".into()))
        );
        assert_eq!(said[1], Given::ObjectType(ObjectType::SymmetricKey.into()));
        assert_eq!(said[2], Given::State(State::Active.into()));
        assert_eq!(said.len(), 4);
        let reference = AttributeReference::from(Tag::State);
        assert!(names(&reference, &said[2]) && !names(&reference, &said[1]));
        // A row nobody can read is an error, not an attribute less.
        object.attributes[0].value = vec![1, 2, 3];
        assert_eq!(
            reason(all(&object, Version::V2_1, 10)),
            ResultReason::GeneralFailure
        );
    }

    /// The table of decision 0086, on both sides of each line.
    #[test]
    fn what_is_quantum_safe() {
        use CryptographicAlgorithm as Of;
        let safe = |algorithm: Of, length| {
            let object = [
                Given::CryptographicAlgorithm(algorithm.into()),
                Given::CryptographicLength(length),
                Given::QuantumSafe(true),
            ];
            quantum_safe(&object).is_ok()
        };
        for (algorithm, length) in [
            (Of::Aes, 192),
            (Of::Aes, 256),
            (Of::HmacSha224, 192),
            (Of::HmacSha256, 256),
            (Of::HmacSha3_512, 512),
            (Of::ChaCha20, 256),
            (Of::ChaCha20Poly1305, 256),
            // A pair is asked for with no length.
            (Of::MlKem768, 0),
            (Of::MlKem1024, 0),
        ] {
            assert!(safe(algorithm, length), "{algorithm:?} {length}");
        }
        for (algorithm, length) in [
            (Of::Aes, 128),
            (Of::HmacSha256, 128),
            (Of::HmacSha1, 256),
            (Of::HmacMd5, 256),
            (Of::TripleDes, 192),
            (Of::Camellia, 256),
            (Of::Rsa, 15360),
            (Of::Ec, 521),
            (Of::Ed448, 456),
            (Of::MlKem512, 0),
        ] {
            assert!(!safe(algorithm, length), "{algorithm:?} {length}");
        }
        // An object the server knows no algorithm of is not said to be, and one
        // that does not ask is not looked at.
        assert!(quantum_safe(&[Given::QuantumSafe(true)]).is_err());
        let rsa = Given::CryptographicAlgorithm(Of::Rsa.into());
        assert!(quantum_safe(&[rsa, Given::QuantumSafe(false)]).is_ok());
    }

    /// Who listens is told by the names of its version: what the others have
    /// and it does not is left out.
    #[test]
    fn what_changed_is_named_as_each_version_does() {
        let link =
            |kind: LinkType, to: &str| Given::Link(Link::new(kind, Identifier::Id(to.to_owned())));
        let vendor = Given::Vendor(VendorAttribute {
            vendor_identification: "x".to_owned(),
            attribute_name: "a:b".to_owned(),
            attribute_value: Some(Value::TextString("one".to_owned())),
        });
        let comment = Given::Comment("a note".to_owned());
        let old = object(&[
            comment.clone(),
            vendor.clone(),
            link(LinkType::PublicKeyLink, "a"),
            link(LinkType::ReplacedObjectLink, "b"),
            Given::ProtectStopDate(4_000_000_000),
        ]);
        let mut new = object(&[
            comment,
            link(LinkType::PublicKeyLink, "another"),
            Given::ProtectStopDate(5),
        ]);
        new.state = State::Active.into();
        let (changed, gone) = differences(&old, &new);
        assert_eq!(changed, ["Public Key Link", "Protect Stop Date", "State"]);
        assert_eq!(gone, ["x:a:b", "Replaced Object Link"]);
        assert_eq!(differences(&new, &new), (vec![], vec![]));

        let changes = Told {
            object: new.id.clone(),
            owner: new.owner.clone(),
            changed,
            gone,
            replaced: None,
        };
        let of = |version| {
            let (given, gone) = told(all(&new, version, now()).unwrap(), &changes, version);
            (given.iter().map(Given::tag).collect::<Vec<_>>(), gone)
        };
        let is_gone = AttributeReference::Vendor {
            vendor_identification: "x".to_owned(),
            attribute_name: "a:b".to_owned(),
        };
        // One link is gone and another is there: the links are others.
        for version in [Version::V2_0, Version::V2_1] {
            let (given, gone) = of(version);
            assert_eq!(given, [Tag::State, Tag::Link, Tag::ProtectStopDate]);
            assert_eq!(gone, std::slice::from_ref(&is_gone));
        }
        let (given, gone) = of(Version::V3_0);
        assert_eq!(
            given,
            [Tag::State, Tag::PublicKeyLink, Tag::ProtectStopDate]
        );
        let replaced = AttributeReference::Standard(Tag::ReplacedObjectLink.into());
        assert_eq!(gone, [is_gone, replaced]);

        // KMIP 2.0 has it not.
        let of_later = Told {
            changed: Vec::new(),
            gone: vec!["Rotate Name".to_owned()],
            ..changes
        };
        let said = |version| told(all(&new, version, now()).unwrap(), &of_later, version);
        assert_eq!(said(Version::V2_0), (vec![], vec![]));
        assert_eq!(said(Version::V3_0).1.len(), 1);
    }
}
