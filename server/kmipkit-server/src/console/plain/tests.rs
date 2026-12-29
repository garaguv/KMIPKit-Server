//! The conversion alone: each row of the table of decision 0104, what is wrong and where
//! it says that it is, and that every value of every field goes and comes back.

use std::collections::BTreeSet;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute as A, CryptographicParameters, Name, UsageLimits};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::*;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm as Algorithm, CryptographicUsageMask as Mask,
    ObjectType, Operation, UsageLimitsUnit,
};
use serde_json::{Value as Written, json};

use super::*;

const V: Version = Version::V3_0;

fn described(operation: Operation, version: Version) -> description::OperationDescription {
    description::operation(operation, version).expect("the version has it")
}

/// The body that asks for these fields of a request.
pub(crate) fn request_of(version: Version, operation: Operation, items: &[Ttlv]) -> String {
    text(version, &described(operation, version).request, items)
}

/// The fields that an answer has.
pub(crate) fn answer_of(version: Version, operation: Operation, answer: &str) -> Vec<Ttlv> {
    let response = described(operation, version).response;
    let answer = json::read(answer.as_bytes()).unwrap();
    Plain::of(version)
        .read(&response, &answer)
        .unwrap_or_else(|wrong| panic!("{operation:?}: {wrong:?}"))
}

/// The least that an operation can be asked for with, by its description: it means
/// nothing.
pub(crate) fn least_of(version: Version, operation: Operation) -> Vec<Ttlv> {
    let plain = Plain::of(version);
    plain.least(&plain.fields(&described(operation, version).request))
}

fn text(version: Version, described: &[FieldDescription], items: &[Ttlv]) -> String {
    let body = Plain::of(version).write(described, items).unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

fn read(version: Version, operation: Operation, body: &str) -> Result<Vec<Ttlv>, Wrong> {
    let body = json::read(body.as_bytes()).unwrap();
    Plain::of(version).read(&described(operation, version).request, &body)
}

/// The attributes in the order of their tags: theirs is of no importance.
fn sorted(mut items: Vec<Ttlv>) -> Vec<Ttlv> {
    for item in &mut items {
        if let (Some(Tag::Attributes), Value::Structure(inside)) =
            (item.tag.known(), &mut item.value)
        {
            inside.sort_by_key(|item| item.tag);
        }
    }
    items
}

/// What is read of a body is what the library writes of a request, and written again it
/// is the body.
fn is(version: Version, operation: Operation, body: &Written, request: &impl Payload) {
    let read = read(version, operation, &body.to_string()).unwrap();
    let request = request.encode(version).unwrap();
    assert_eq!(sorted(read.clone()), sorted(request), "{body}");
    let again: Written = serde_json::from_str(&request_of(version, operation, &read)).unwrap();
    assert_eq!(&again, body);
}

fn id(id: &str) -> Option<Identifier> {
    Some(Identifier::Id(id.to_owned()))
}

fn create(attributes: Vec<A>) -> CreateRequest {
    CreateRequest {
        object_type: ObjectType::SymmetricKey.into(),
        attributes,
        protection_storage_masks: None,
    }
}

#[test]
fn each_row_of_the_table_is_the_request_that_the_library_writes() {
    let attributes = |name: Written| {
        json!({
            "Attributes": {
                "Name": [name],
                "CryptographicUsageMask": ["Encrypt", "Decrypt"],
                "ActivationDate": "2026-12-28T10:00:00+00:00",
                "CryptographicLength": 256,
                "CryptographicAlgorithm": "AES",
                "Sensitive": true,
                "UsageLimits": {
                    "UsageLimitsUnit": "Byte",
                    "UsageLimitsTotal": "0x1000000000000000",
                },
                "CryptographicParameters": [{ "BlockCipherMode": "ECB" }],
            },
            "ObjectType": "SymmetricKey",
        })
    };
    let request = create(vec![
        A::CryptographicAlgorithm(Algorithm::Aes.into()),
        A::CryptographicLength(256),
        A::CryptographicUsageMask(Mask::ENCRYPT | Mask::DECRYPT),
        A::Name(Name::new("payroll")),
        A::ActivationDate(1_798_452_000),
        A::Sensitive(true),
        A::UsageLimits(UsageLimits {
            total: 1 << 60,
            count: None,
            unit: UsageLimitsUnit::Byte.into(),
        }),
        A::CryptographicParameters(CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::Ecb.into()),
            ..CryptographicParameters::default()
        }),
    ]);
    is(
        V,
        Operation::Create,
        &attributes("payroll".into()),
        &request,
    );
    // The name of an object was of two parts.
    let name = json!({ "NameValue": "payroll", "NameType": "UninterpretedTextString" });
    for version in [Version::V2_0, Version::V2_1] {
        is(
            version,
            Operation::Create,
            &attributes(name.clone()),
            &request,
        );
    }

    for version in Version::ALL {
        let request = EncryptRequest {
            unique_identifier: id("a \"key\"\n"),
            data: Some(vec![0, 1, 0xAB].into()),
            ..EncryptRequest::default()
        };
        let body = json!({ "UniqueIdentifier": "a \"key\"\n", "Data": "0001AB" });
        is(version, Operation::Encrypt, &body, &request);
        let nothing = DiscoverVersionsRequest::default();
        is(version, Operation::DiscoverVersions, &json!({}), &nothing);
    }
}

/// The tag of an object is that of what it is.
#[test]
fn an_object_goes_by_its_own_name() {
    let block = KeyBlock::raw(vec![0x2A; 32], Algorithm::Aes, 256);
    let request = RegisterRequest {
        object_type: ObjectType::SymmetricKey.into(),
        attributes: Vec::new(),
        object: ManagedObject::SymmetricKey(block),
        protection_storage_masks: None,
    };
    let body = json!({
        "ObjectType": "SymmetricKey",
        "Attributes": {},
        "SymmetricKey": {
            "KeyBlock": {
                "KeyFormatType": "Raw",
                "KeyValue": { "KeyMaterial": "2A".repeat(32) },
                "CryptographicAlgorithm": "AES",
                "CryptographicLength": 256,
            },
        },
    });
    for version in Version::ALL {
        is(version, Operation::Register, &body, &request);
    }
}

/// The only item of the attributes of a *Create* that has this one.
fn attribute(name: &str, value: &Written) -> Vec<Ttlv> {
    let body = json!({ "ObjectType": "SymmetricKey", "Attributes": { name: value } });
    let items = read(V, Operation::Create, &body.to_string());
    let items = items.unwrap_or_else(|wrong| panic!("{name}: {value}: {wrong:?}"));
    items[1].children().to_vec()
}

#[test]
fn a_value_that_is_not_of_the_usual_type_says_its_own() {
    for (value, item) in [
        (json!("payroll"), Value::Reference("payroll".into())),
        (
            json!({ "type": "NameReference", "value": "payroll" }),
            Value::NameReference("payroll".into()),
        ),
        // One that was not needed.
        (
            json!({ "value": "payroll", "type": "Reference" }),
            Value::Reference("payroll".into()),
        ),
        (
            json!({ "type": "Enumeration", "value": "IDPlaceholder" }),
            Value::Enumeration(kmipkit::spec::UniqueIdentifier::IdPlaceholder.value()),
        ),
        (json!(3), Value::Integer(3)),
    ] {
        let made = attribute("GroupLink", &json!([value]));
        assert_eq!(made, [Ttlv::new(Tag::GroupLink, item)], "{value}");
    }
    // The value of a vendor may be of any type, and is taken for what it looks like.
    for (value, item) in [
        (json!("x"), Value::TextString("x".into())),
        (json!(7), Value::Integer(7)),
        (json!(false), Value::Boolean(false)),
        (
            json!({ "type": "LongInteger", "value": 7 }),
            Value::LongInteger(7),
        ),
        (
            json!({ "type": "DateTime", "value": "2026-12-28T10:00:00+00:00" }),
            Value::DateTime(1_798_452_000),
        ),
        (
            json!({ "type": "ByteString", "value": "0A" }),
            Value::ByteString(vec![10]),
        ),
        (
            json!({ "type": "Enumeration", "value": "0x80000001" }),
            Value::Enumeration(0x8000_0001),
        ),
    ] {
        let vendor = json!([{
            "VendorIdentification": "x", "AttributeName": "y", "AttributeValue": value,
        }]);
        let made = attribute("Attribute", &vendor);
        assert_eq!(made[0].children()[2].value, item, "{value}");
        let of = Ttlv::structure(Tag::Attributes, made);
        let of_type = Ttlv::new(Tag::ObjectType, Value::Enumeration(2));
        let again = request_of(V, Operation::Create, &[of_type, of]);
        let again: Written = serde_json::from_str(&again).unwrap();
        assert_eq!(again["Attributes"]["Attribute"], vendor);
    }
}

#[test]
fn two_dates_are_from_one_to_the_other_and_a_mask_is_one_value() {
    let body = json!({ "Attributes": {
        "InitialDate": ["2026-12-01T00:00:00+00:00", "2026-12-28T01:00:00+01:00"],
        "CryptographicUsageMask": ["Encrypt", "Decrypt"],
    }});
    for version in Version::ALL {
        let items = read(version, Operation::Locate, &body.to_string()).unwrap();
        let attributes = items.last().unwrap();
        let dates: Vec<_> = attributes.children_with(Tag::InitialDate).collect();
        let days = |from: i64| Value::DateTime(1_796_083_200 + from * 86400);
        assert_eq!((&dates[0].value, &dates[1].value), (&days(0), &days(27)));
        let masks: Vec<_> = attributes
            .children_with(Tag::CryptographicUsageMask)
            .collect();
        assert_eq!(masks.len(), 1);
        assert_eq!(masks[0].value, Value::Integer(12));
    }
}

#[test]
fn a_mask_is_its_names_and_the_bits_that_have_none() {
    let mask = |names: Written| attribute("CryptographicUsageMask", &names)[0].value.clone();
    assert_eq!(mask(json!([])), Value::Integer(0));
    assert_eq!(mask(json!(["Sign"])), Value::Integer(1));
    let high = mask(json!(["Sign", "0x80000000"]));
    assert_eq!(high, Value::Integer(i32::MIN + 1));
    for (bits, names) in [
        (0, json!([])),
        (i32::MIN + 1, json!(["Sign", "0x80000000"])),
    ] {
        let mask = Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(bits));
        let attributes = Ttlv::structure(Tag::Attributes, vec![mask]);
        let text = request_of(V, Operation::Locate, &[attributes]);
        let text: Written = serde_json::from_str(&text).unwrap();
        assert_eq!(text["Attributes"]["CryptographicUsageMask"], names);
    }
    // Of one that may be there several times, each is a list.
    let several = json!([["Software"], ["Hardware", "OnSystem"]]);
    let body = json!({
        "ObjectType": "SymmetricKey",
        "Attributes": {},
        "ProtectionStorageMasks": { "ProtectionStorageMask": several },
    });
    let items = read(V, Operation::Create, &body.to_string()).unwrap();
    assert_eq!(items[2].children().len(), 2);
    let again: Written = serde_json::from_str(&request_of(V, Operation::Create, &items)).unwrap();
    assert_eq!(again, body);
}

/// The examples of KMIP Profiles 3.0, 5.5.1, and the edges of what JSON holds.
#[test]
fn a_number_that_json_may_round_goes_in_hexadecimal() {
    let edge = 1_i64 << 52;
    for (number, written) in [
        (edge - 1, json!(edge - 1)),
        (edge, json!("0x0010000000000000")),
        (1 << 60, json!("0x1000000000000000")),
        (1 - edge, json!(1 - edge)),
        (-edge, json!("0xFFF0000000000000")),
        (i64::MIN, json!("0x8000000000000000")),
    ] {
        let limits = json!({ "UsageLimitsTotal": written, "UsageLimitsUnit": "Byte" });
        let made = attribute("UsageLimits", &limits);
        assert_eq!(made[0].children()[0].value, Value::LongInteger(number));
        let attributes = Ttlv::structure(Tag::Attributes, made);
        let text = request_of(V, Operation::Locate, &[attributes]);
        let text: Written = serde_json::from_str(&text).unwrap();
        assert_eq!(text["Attributes"]["UsageLimits"], limits);
    }
    let big = |written: Written| {
        let value = json!([{
            "VendorIdentification": "x", "AttributeName": "y",
            "AttributeValue": { "type": "BigInteger", "value": written },
        }]);
        attribute("Attribute", &value)[0].children()[2]
            .value
            .clone()
    };
    let bytes = [&[0; 8][..], &[0x80], &[0; 7]].concat();
    let written = json!("0x00000000000000008000000000000000");
    assert_eq!(big(written), Value::BigInteger(bytes));
    assert_eq!(
        big(json!(-2)),
        Value::BigInteger((-2_i64).to_be_bytes().to_vec())
    );
}

/// Where each thing that is wrong is, and that nothing of what was sent is said.
#[test]
fn what_is_wrong_says_where_and_quotes_nothing() {
    let secret = "a-secret-somebody-wrote";
    let with =
        |attributes: Written| json!({ "ObjectType": "SymmetricKey", "Attributes": attributes });
    let vendor = |value: Written| {
        with(json!({ "Attribute": [
            { "VendorIdentification": "x", "AttributeName": "y", "AttributeValue": value },
        ]}))
    };
    let key = |block: Written| json!({ "ObjectType": "SymmetricKey", "Attributes": {}, "SymmetricKey": { "KeyBlock": block } });
    use Operation as O;
    for (operation, body, at) in [
        // A field that is not there.
        (O::Create, json!({ secret: 1 }), None),
        (
            O::Create,
            with(json!({ secret: secret })),
            Some("Attributes"),
        ),
        (
            O::Create,
            with(json!({ "Data": secret })),
            Some("Attributes.Data"),
        ),
        (O::Create, json!({ "State": "Active" }), Some("State")),
        // One that this server does not keep, as `describeKmip` says.
        (
            O::Create,
            with(json!({ "ArchiveDate": secret })),
            Some("Attributes.ArchiveDate"),
        ),
        // One that is missing.
        (O::Create, json!({}), Some("ObjectType")),
        (
            O::Create,
            json!({ "ObjectType": "SymmetricKey" }),
            Some("Attributes"),
        ),
        (O::Locate, json!({}), Some("Attributes")),
        (
            O::Register,
            json!({ "ObjectType": "SymmetricKey", "Attributes": {} }),
            None,
        ),
        (
            O::Register,
            key(json!({})),
            Some("SymmetricKey.KeyBlock.KeyFormatType"),
        ),
        // Two objects.
        (
            O::Register,
            json!({
                "ObjectType": "OpaqueObject",
                "Attributes": {},
                "OpaqueObject": { "OpaqueDataType": "0x80000001", "OpaqueDataValue": "00" },
                "Certificate": { "CertificateType": "X_509", "CertificateValue": "00" },
            }),
            None,
        ),
        // A value of another type.
        (O::Create, json!(secret), None),
        (O::Create, json!([]), None),
        (
            O::Create,
            json!({ "ObjectType": secret, "Attributes": {} }),
            Some("ObjectType"),
        ),
        (
            O::Create,
            json!({ "ObjectType": ["SymmetricKey"], "Attributes": {} }),
            Some("ObjectType"),
        ),
        (O::Create, with(json!(null)), Some("Attributes")),
        (O::Create, with(json!([])), Some("Attributes")),
        (
            O::Create,
            with(json!({ "CryptographicLength": secret })),
            Some("Attributes.CryptographicLength"),
        ),
        (
            O::Create,
            with(json!({ "CryptographicLength": "256" })),
            Some("Attributes.CryptographicLength"),
        ),
        (
            O::Create,
            with(json!({ "CryptographicLength": 256.5 })),
            Some("Attributes.CryptographicLength"),
        ),
        (
            O::Create,
            with(json!({ "CryptographicLength": 1_i64 << 31 })),
            Some("Attributes.CryptographicLength"),
        ),
        (
            O::Create,
            with(json!({ "CryptographicLength": [256, 256] })),
            Some("Attributes.CryptographicLength"),
        ),
        (
            O::Create,
            with(json!({ "Sensitive": 1 })),
            Some("Attributes.Sensitive"),
        ),
        (
            O::Create,
            with(json!({ "Sensitive": "true" })),
            Some("Attributes.Sensitive"),
        ),
        (
            O::Create,
            with(json!({ "Sensitive": null })),
            Some("Attributes.Sensitive"),
        ),
        (
            O::Create,
            with(json!({ "Name": ["a", 1] })),
            Some("Attributes.Name[1]"),
        ),
        (
            O::Create,
            with(json!({ "ActivationDate": "2026-12-28T10:00:00" })),
            Some("Attributes.ActivationDate"),
        ),
        (
            O::Create,
            with(json!({ "ActivationDate": "0x0000000000000001" })),
            Some("Attributes.ActivationDate"),
        ),
        (
            O::Create,
            with(json!({ "ActivationDate": format!("\"{secret}") })),
            Some("Attributes.ActivationDate"),
        ),
        (
            O::Create,
            with(json!({ "ActivationDate": 1 })),
            Some("Attributes.ActivationDate"),
        ),
        (
            O::Create,
            with(json!({ "CryptographicUsageMask": 1 })),
            Some("Attributes.CryptographicUsageMask"),
        ),
        (
            O::Create,
            with(json!({ "CryptographicUsageMask": [secret] })),
            Some("Attributes.CryptographicUsageMask"),
        ),
        (
            O::Create,
            with(json!({ "CryptographicUsageMask": ["Sign|Verify"] })),
            Some("Attributes.CryptographicUsageMask"),
        ),
        (
            O::Create,
            with(
                json!({ "UsageLimits": { "UsageLimitsTotal": 1_i64 << 52, "UsageLimitsUnit": "Byte" } }),
            ),
            Some("Attributes.UsageLimits.UsageLimitsTotal"),
        ),
        (
            O::Create,
            with(
                json!({ "UsageLimits": { "UsageLimitsTotal": "0x01", "UsageLimitsUnit": "Byte" } }),
            ),
            Some("Attributes.UsageLimits.UsageLimitsTotal"),
        ),
        (
            O::Encrypt,
            json!({ "UniqueIdentifier": "a", "Data": secret }),
            Some("Data"),
        ),
        (
            O::Encrypt,
            json!({ "UniqueIdentifier": "a", "Data": "ABC" }),
            Some("Data"),
        ),
        (
            O::Encrypt,
            json!({ "UniqueIdentifier": "a", "Data": "é" }),
            Some("Data"),
        ),
        (
            O::Register,
            key(json!({ "KeyFormatType": "Raw", "KeyValue": { "KeyMaterial": secret } })),
            Some("SymmetricKey.KeyBlock.KeyValue.KeyMaterial"),
        ),
        // One that says its type.
        (
            O::Create,
            vendor(json!({ "type": secret, "value": 1 })),
            Some("Attributes.Attribute[0].AttributeValue"),
        ),
        (
            O::Create,
            vendor(json!({ "type": "Integer" })),
            Some("Attributes.Attribute[0].AttributeValue"),
        ),
        (
            O::Create,
            vendor(json!({ "type": "Integer", "value": 1, secret: 1 })),
            Some("Attributes.Attribute[0].AttributeValue"),
        ),
        (
            O::Create,
            vendor(json!({ "type": "Structure", "value": {} })),
            Some("Attributes.Attribute[0].AttributeValue"),
        ),
        (
            O::Create,
            vendor(json!({ "type": "BigInteger", "value": "0x01" })),
            Some("Attributes.Attribute[0].AttributeValue"),
        ),
        (
            O::Create,
            vendor(json!({ "type": "Interval", "value": -1 })),
            Some("Attributes.Attribute[0].AttributeValue"),
        ),
        (
            O::Create,
            vendor(json!({ "type": "Integer", "value": { "type": "Integer", "value": 1 } })),
            Some("Attributes.Attribute[0].AttributeValue"),
        ),
        (
            O::Create,
            with(json!({ "Sensitive": { "type": "TextString", "value": "true" } })),
            Some("Attributes.Sensitive"),
        ),
        // An attribute, and one alone.
        (
            O::SetAttribute,
            json!({ "UniqueIdentifier": "a", "NewAttribute": {} }),
            Some("NewAttribute"),
        ),
        (
            O::SetAttribute,
            json!({ "UniqueIdentifier": "a", "NewAttribute": { "Comment": "a", "Sensitive": true } }),
            Some("NewAttribute"),
        ),
        (
            O::AddAttribute,
            json!({ "UniqueIdentifier": "a", "NewAttribute": { "Name": ["a", "b"] } }),
            Some("NewAttribute"),
        ),
    ] {
        let wrong = read(V, operation, &body.to_string()).expect_err(&body.to_string());
        assert_eq!(wrong.at.as_deref(), at, "{body}: {}", wrong.why);
        assert!(!format!("{wrong:?}").contains(secret), "{wrong:?}");
    }
    // `serde_json` has no object with a name twice.
    for (body, at) in [
        (
            r#"{"UniqueIdentifier":"a","UniqueIdentifier":"b"}"#,
            "UniqueIdentifier",
        ),
        (
            r#"{"UniqueIdentifier":"a","\u0055niqueIdentifier":"b"}"#,
            "UniqueIdentifier",
        ),
        (
            r#"{"UniqueIdentifier":{"type":"Integer","type":"Integer","value":1}}"#,
            "UniqueIdentifier",
        ),
    ] {
        let wrong = read(V, Operation::Get, body).expect_err(body);
        assert_eq!(wrong.at.as_deref(), Some(at), "{body}");
    }
    // What a version does not have.
    let body = json!({ "Attributes": { "PublicKeyLink": ["a"] } }).to_string();
    assert!(read(V, Operation::Locate, &body).is_ok());
    let wrong = read(Version::V2_1, Operation::Locate, &body).unwrap_err();
    assert_eq!(wrong.at.as_deref(), Some("Attributes.PublicKeyLink"));
}

#[test]
fn a_key_in_its_parts_is_of_the_structure_that_has_them() {
    let body = json!({
        "ObjectType": "PublicKey",
        "Attributes": {},
        "PublicKey": { "KeyBlock": {
            "KeyFormatType": "TransparentECPublicKey",
            "KeyValue": { "KeyMaterial": { "QString": "04AB", "RecommendedCurve": "P_256" } },
        }},
    });
    let items = read(V, Operation::Register, &body.to_string()).unwrap();
    let object = Ttlv::structure(Tag::RequestPayload, items);
    let material = object.find(Tag::KeyMaterial).unwrap().children();
    let tags: Vec<_> = material.iter().map(|item| item.tag.known()).collect();
    assert_eq!(tags, [Some(Tag::RecommendedCurve), Some(Tag::QString)]);
    assert_eq!(material[1].value, Value::ByteString(vec![4, 0xAB]));
}

/// A vendor of what this server asks for may answer with its own.
#[test]
fn what_the_description_does_not_know_is_told_all_the_same() {
    let tag = |number| TagId::new(number).unwrap();
    let name = Ttlv::new(Tag::Name, Value::TextString("a".into()));
    let items = [
        Ttlv::new(tag(0x54_0001), Value::Integer(1)),
        Ttlv::structure(tag(0x54_0002), vec![name]),
        Ttlv::new(tag(0x54_0001), Value::Integer(2)),
        Ttlv::structure(tag(0x54_0003), vec![]),
    ];
    let response = described(Operation::Create, V).response;
    assert_eq!(
        text(V, &response, &items),
        r#"{"0x540001":[1,2],"0x540002":{"Name":"a"},"0x540003":{}}"#
    );
}

/// It may have a key: memory that grew would leave a copy of it.
#[test]
fn an_answer_is_written_in_memory_that_did_not_grow() {
    let response = described(Operation::Decrypt, V).response;
    let items = [
        Ttlv::new(Tag::UniqueIdentifier, Value::Identifier("é\"\n".into())),
        Ttlv::new(Tag::Data, Value::ByteString(vec![7; 1000])),
    ];
    let Body::Made(text) = Plain::of(V).write(&response, &items).unwrap() else {
        panic!()
    };
    assert_eq!(text.capacity(), text.len());
}

#[test]
fn the_status_says_the_kind_of_what_kmip_refused() {
    let with = |status: u16| {
        let all = ResultReason::ENTRIES.iter().filter(move |entry| {
            let refused = refused(Refusal::new(entry.item, "why"));
            assert_eq!(refused.reason, Some(entry.wire_name));
            assert_eq!((refused.code, &*refused.detail), ("kmip_refused", "why"));
            assert!([403, 404, 422, 500].contains(&refused.status));
            refused.status == status
        });
        all.map(|entry| entry.wire_name).collect::<Vec<_>>()
    };
    assert_eq!(
        with(403),
        ["AuthenticationNotSuccessful", "PermissionDenied"]
    );
    assert_eq!(with(500), ["CryptographicFailure", "GeneralFailure"]);
    assert_eq!(
        with(404),
        [
            "ItemNotFound",
            "AttributeInstanceNotFound",
            "AttributeNotFound",
            "ObjectNotFound",
            "WrappingObjectNotFound",
        ]
    );
}

// --- Every field ---------------------------------------------------------------

impl Plain {
    /// The items of the fields that have to be there.
    fn least(&self, fields: &[Field]) -> Vec<Ttlv> {
        let object = fields.iter().position(|field| field.one_of);
        let needed = fields.iter().enumerate();
        let needed = needed.filter(|(place, field)| field.required || Some(*place) == object);
        needed
            .map(|(_, field)| self.sample(field, &field.forms[0]))
            .collect()
    }

    /// An item of a field, in one of its forms.
    fn sample(&self, field: &Field, form: &Form) -> Ttlv {
        let value = match form.item_type {
            ItemType::Structure => Value::Structure(match form.made_of {
                MadeOf::Attribute => {
                    vec![Ttlv::new(Tag::Comment, Value::TextString("a".into()))]
                }
                _ => self.least(&self.inside(form)),
            }),
            ItemType::Integer => Value::Integer(1),
            ItemType::LongInteger => Value::LongInteger(1 << 60),
            ItemType::BigInteger => Value::BigInteger(vec![0xFF, 0, 0, 0, 0, 0, 0, 9]),
            ItemType::Enumeration => Value::Enumeration(match form.made_of {
                MadeOf::Enumeration(values) => values.entries(self.version)[0].value,
                MadeOf::Attribute => Tag::State.value(),
                _ => 0x8000_0001,
            }),
            ItemType::Boolean => Value::Boolean(true),
            ItemType::ByteString => Value::ByteString(vec![1, 0xFE]),
            ItemType::DateTime => Value::DateTime(1_800_000_000),
            ItemType::Interval => Value::Interval(u32::MAX),
            ItemType::DateTimeExtended => Value::DateTimeExtended(7),
            ItemType::TextString => Value::TextString("a\"é".into()),
            ItemType::Identifier => Value::Identifier("a".into()),
            ItemType::Reference => Value::Reference("a".into()),
            ItemType::NameReference => Value::NameReference("a".into()),
            other => panic!("a type that is new: {other:?}"),
        };
        Ttlv::new(field.tag, value)
    }

    /// Writes and reads the least of a structure with each of its fields in each of its
    /// forms, twice if it may be, and goes inside. The forms that were seen.
    fn goes_and_comes(&self, fields: &[Field], in_attributes: bool, seen: &mut BTreeSet<String>) {
        assert!(fields.iter().all(|field| !field.forms.is_empty()));
        for (field, form) in fields
            .iter()
            .flat_map(|field| field.forms.iter().map(move |form| (field, form)))
        {
            let mut items = self.least(fields);
            items.retain(|item| {
                let there = fields.iter().find(|field| item.tag == field.tag);
                item.tag != field.tag && !(field.one_of && there.unwrap().one_of)
            });
            let item = self.sample(field, form);
            items.extend(vec![item; 1 + usize::from(field.repeated)]);
            let place = |item: &Ttlv| fields.iter().position(|field| item.tag == field.tag);
            items.sort_by_key(place);
            let mut text = Vec::new();
            self.write_items(&mut text, fields, &items).unwrap();
            let said = String::from_utf8_lossy(&text);
            let _: Written = serde_json::from_slice(&text).expect(&said);
            let Ok(Json::Object(values)) = json::read(&text) else {
                panic!("{said}")
            };
            let read = self.items(fields, &values, in_attributes);
            assert_eq!(read, Ok(items), "{said}");
            let inside = match form.made_of {
                MadeOf::Structure(structure) => structure.name,
                MadeOf::Attributes if form.item_type == ItemType::Structure => "@attributes",
                _ => continue,
            };
            if seen.insert(inside.to_owned()) {
                self.goes_and_comes(&self.inside(form), inside == "@attributes", seen);
            }
        }
    }
}

#[test]
fn every_form_of_every_field_goes_and_comes_back() {
    for version in Version::ALL {
        let (plain, mut seen) = (Plain::of(version), BTreeSet::new());
        for operation in description::operations(version) {
            for described in [&operation.request, &operation.response] {
                plain.goes_and_comes(&plain.fields(described), false, &mut seen);
            }
        }
        assert!(seen.len() > 50, "{version}: {seen:?}");
    }
}

/// Every answer of the examples is one that this writes.
#[test]
fn the_examples_of_the_contract_are_written_as_they_are() {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../console/api/examples/kmip"
    );
    let mut count = 0;
    for file in std::fs::read_dir(folder).unwrap() {
        let path = file.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        // The refusals.
        let Some(operation) = Operation::from_wire_name(name) else {
            assert!(name.starts_with("refused"), "{name}");
            continue;
        };
        let example = std::fs::read_to_string(&path).unwrap();
        let items = answer_of(V, operation, &example);
        let again = text(V, &described(operation, V).response, &items);
        let [again, example] =
            [&again, &example].map(|text| serde_json::from_str::<Written>(text).unwrap());
        assert_eq!(again, example, "{name}");
        count += 1;
    }
    assert!(count > 40, "{count}");
}
