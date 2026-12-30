//! What the tests of wrapped keys share (decision 0110).

use kmipkit::protocol::attributes::VendorAttribute;
use kmipkit::protocol::objects::{KeyInformation, KeyValue};
use kmipkit::protocol::operations::{ExportRequest, KeyWrappingSpecification};
use kmipkit::spec::{KeyWrapType, WrappingMethod};
use kmipkit::ttlv::Value;

use super::makings::{COME, importing};
use super::*;

type Usage = CryptographicUsageMask;

/// An attribute of this server.
pub fn ours(name: &str, value: Value) -> Attribute {
    Attribute::Vendor(VendorAttribute {
        vendor_identification: "KMIPKit".to_owned(),
        attribute_name: name.to_owned(),
        attribute_value: Some(value),
    })
}

pub fn text(name: &str, value: &str) -> Attribute {
    ours(name, Value::TextString(value.to_owned()))
}

pub fn trusted(is: bool) -> Attribute {
    ours("TrustedForWrapping", Value::Boolean(is))
}

/// Makes a key of AES in use, with this mask.
pub fn made_with(lab: &Lab, bits: i32, mask: Usage, more: Vec<Attribute>) -> Answer<String> {
    let mut attributes = vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(bits),
        Attribute::CryptographicUsageMask(mask),
        Attribute::ActivationDate(COME),
    ];
    attributes.extend(more);
    let item = create_with(Version::V2_1, attributes);
    let made = lab.one("lab", Version::V2_1, item)?;
    let made = CreateResponse::decode(&made, Version::V2_1).unwrap();
    match made.unique_identifier {
        Identifier::Id(id) => Ok(id),
        other => panic!("not an identifier: {other:?}"),
    }
}

pub fn wraps() -> Usage {
    Usage::WRAP_KEY | Usage::UNWRAP_KEY
}

/// A key that wraps, which nobody has seen nor will.
pub fn kek(lab: &Lab) -> String {
    made_with(lab, 256, wraps(), vec![Attribute::Sensitive(true)]).unwrap()
}

/// A key for PINs, which no operation of the server uses.
pub fn pin_key(lab: &Lab) -> String {
    let uses = Usage::ENCRYPT | Usage::DECRYPT;
    made_with(lab, 128, uses, vec![text("KeyUsage", "P0")]).unwrap()
}

pub fn pin_uses() -> Attribute {
    Attribute::CryptographicUsageMask(Usage::ENCRYPT | Usage::DECRYPT)
}

/// In a key block, under this key.
pub fn wrapped_with(kek: &str) -> KeyWrappingSpecification {
    KeyWrappingSpecification {
        wrapping_method: WrappingMethod::Tr31.into(),
        encryption_key_information: Some(KeyInformation {
            unique_identifier: Identifier::Id(kek.to_owned()),
            cryptographic_parameters: None,
        }),
        mac_signature_key_information: None,
        attribute_names: Vec::new(),
        encoding_option: None,
    }
}

pub fn get_wrapped(version: Version, id: &str, how: KeyWrappingSpecification) -> RequestBatchItem {
    let request = GetRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        key_wrapping_specification: Some(how),
        ..GetRequest::default()
    };
    RequestBatchItem::new(Operation::Get, request.encode(version).unwrap())
}

pub fn export_wrapped(
    version: Version,
    id: &str,
    how: KeyWrappingSpecification,
) -> RequestBatchItem {
    let request = ExportRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        key_wrapping_specification: Some(how),
        ..ExportRequest::default()
    };
    RequestBatchItem::new(Operation::Export, request.encode(version).unwrap())
}

/// An *Import* of a wrapped key, in the place of what has its identifier.
pub fn import_wrapped(
    version: Version,
    id: &str,
    object: &ManagedObject,
    attributes: Vec<Attribute>,
) -> RequestBatchItem {
    let mut request = importing(id, object, attributes, Some(true));
    request.key_wrap_type = Some(KeyWrapType::NotWrapped.into());
    RequestBatchItem::new(Operation::Import, request.encode(version).unwrap())
}

impl Lab {
    /// A *Get* of a key, wrapped.
    pub fn wrapped_as(
        &self,
        client: &str,
        version: Version,
        id: &str,
        how: KeyWrappingSpecification,
    ) -> Answer<ManagedObject> {
        let fields = self.one(client, version, get_wrapped(version, id, how))?;
        Ok(GetResponse::decode(&fields, version).unwrap().object)
    }

    pub fn wrapped(&self, id: &str, how: KeyWrappingSpecification) -> Answer<ManagedObject> {
        self.wrapped_as("lab", Version::V2_1, id, how)
    }
}

/// A key for PINs, in a key block.
pub fn a_block(lab: &Lab) -> ManagedObject {
    let (kek, key) = (kek(lab), pin_key(lab));
    lab.wrapped(&key, wrapped_with(&kek)).unwrap()
}

/// The bytes of a key that is wrapped.
pub fn wrapped_bytes(object: &ManagedObject) -> Vec<u8> {
    match &object.key_block().unwrap().key_value {
        Some(KeyValue::Wrapped(bytes)) => bytes.to_vec(),
        _ => panic!("the key is not wrapped"),
    }
}

/// The same object, with other bytes.
pub fn with_bytes(object: &ManagedObject, bytes: Vec<u8>) -> ManagedObject {
    let (ManagedObject::SymmetricKey(block) | ManagedObject::PrivateKey(block)) = object else {
        panic!("not a key");
    };
    let mut block = block.clone();
    block.key_value = Some(KeyValue::Wrapped(bytes.into()));
    match object {
        ManagedObject::SymmetricKey(_) => ManagedObject::SymmetricKey(block),
        _ => ManagedObject::PrivateKey(block),
    }
}
