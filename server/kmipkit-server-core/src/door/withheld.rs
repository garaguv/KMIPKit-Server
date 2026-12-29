//! What may not leave by the console: the second look at an answer of KMIP, over
//! the whole of it, before a byte is written (decision 0103, point 9).
//!
//! It knows nothing of the operation, of the object nor of what the core decided:
//! it reads the tree that is about to be written, by the tags of the standard. What
//! it finds is a fault of the server.

use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{Enumeration, KeyFormatType, ObjectType, Tag, WrappingMethod};
use kmipkit::ttlv::{Ttlv, Value};

/// What holds a secret wherever it is, but in a public key.
const SECRET: [Tag; 15] = [
    Tag::KeyBlock,
    Tag::KeyValue,
    Tag::KeyMaterial,
    Tag::OpaqueDataValue,
    Tag::CredentialValue,
    Tag::Password,
    Tag::OneTimePassword,
    Tag::OtpSeed,
    Tag::HashedPassword,
    Tag::ServerHashedPassword,
    Tag::SaltedPassword,
    Tag::HashedUsernamePassword,
    Tag::HashedPasswordUsername,
    Tag::InputKeyMaterial,
    Tag::Random,
];

/// The numbers that a public key does not have. *P* and *Q* are of the public
/// ones too, of DSA and DH.
const PRIVATE: [Tag; 8] = [
    Tag::PrivateExponent,
    Tag::PrimeExponentP,
    Tag::PrimeExponentQ,
    Tag::CrtCoefficient,
    Tag::D,
    Tag::X,
    Tag::Key,
    Tag::Seed,
];

/// The first item of an answer that may not leave. A ticket never does;
/// `gives_secrets`: whether the rest may.
pub(super) fn found(answer: &Ttlv, gives_secrets: bool) -> Option<Tag> {
    let tag = answer.tag.known();
    if tag == Some(Tag::TicketValue) {
        return tag;
    }
    // What a client gave as the value of an attribute of its own is its data, as
    // what a Decrypt answers.
    if tag == Some(Tag::AttributeValue) {
        return None;
    }
    if let Some(tag) = tag.filter(|_| !gives_secrets) {
        if tag == Tag::PublicKey {
            return is_private(answer).then_some(tag);
        }
        let of = ManagedObject::object_type_of(tag);
        let leaves = [ObjectType::Certificate, ObjectType::CertificateRequest];
        let is_secret = SECRET.contains(&tag) || of.is_some_and(|of| !leaves.contains(&of));
        if is_secret {
            let block = match tag {
                Tag::KeyBlock => Some(answer),
                _ => answer.child(Tag::KeyBlock),
            };
            // All of a block that is encrypted is: there is nothing more to see.
            return (!block.is_some_and(is_encrypted)).then_some(tag);
        }
    }
    let inside = match &answer.value {
        Value::Structure(inside) => inside.as_slice(),
        _ => &[],
    };
    inside.iter().find_map(|item| found(item, gives_secrets))
}

/// Whether a *Key Block* is wrapped, and in a way that encrypts: *MAC/sign*
/// leaves the key in the clear, and a method that is not here may do so too. The
/// *Key Value* of one that is encrypted is bytes.
fn is_encrypted(block: &Ttlv) -> bool {
    let method = block
        .child(Tag::KeyWrappingData)
        .and_then(|wrapping| wrapping.child(Tag::WrappingMethod));
    let encrypts = [
        WrappingMethod::Encrypt,
        WrappingMethod::EncryptThenMacSign,
        WrappingMethod::MacSignThenEncrypt,
        WrappingMethod::Tr31,
    ];
    let encrypts = method.is_some_and(|method| {
        let is = |one: &WrappingMethod| method.value == Value::Enumeration(one.value());
        encrypts.iter().any(is)
    });
    let is_bytes = |value: &Ttlv| matches!(value.value, Value::ByteString(_));
    encrypts && block.child(Tag::KeyValue).is_some_and(is_bytes)
}

/// Whether what is called a public key says itself that it is a private one: by its
/// *Key Format Type*, or by a number that only those have.
fn is_private(item: &Ttlv) -> bool {
    let formats = [
        KeyFormatType::Pkcs8,
        KeyFormatType::ECPrivateKey,
        KeyFormatType::Pkcs12,
        KeyFormatType::TransparentDsaPrivateKey,
        KeyFormatType::TransparentRsaPrivateKey,
        KeyFormatType::TransparentDhPrivateKey,
        KeyFormatType::TransparentEcPrivateKey,
        KeyFormatType::SeedPrivateKey,
    ];
    let is = |one: &KeyFormatType| item.value == Value::Enumeration(one.value());
    match (item.tag.known(), &item.value) {
        (Some(Tag::KeyFormatType), _) => formats.iter().any(is),
        (Some(tag), _) if PRIVATE.contains(&tag) => true,
        (_, Value::Structure(inside)) => inside.iter().any(is_private),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
