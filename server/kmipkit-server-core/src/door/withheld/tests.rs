//! Every object that KMIP has, and what is not an object, by the second look alone.

use kmipkit::ttlv::TagId;

use super::*;

fn bytes(tag: Tag) -> Ttlv {
    Ttlv::new(tag, Value::ByteString(vec![7; 16]))
}

fn named(tag: Tag, value: u32) -> Ttlv {
    Ttlv::new(tag, Value::Enumeration(value))
}

/// An answer with this in its payload.
fn with(item: Ttlv) -> Ttlv {
    let payload = Ttlv::structure(Tag::ResponsePayload, vec![item]);
    let item = Ttlv::structure(Tag::BatchItem, vec![payload]);
    Ttlv::structure(Tag::ResponseMessage, vec![item])
}

/// A *Key Block* in the clear, or wrapped by this method.
fn block(format: KeyFormatType, material: Ttlv, method: Option<u32>) -> Ttlv {
    let mut fields = vec![named(Tag::KeyFormatType, format.value())];
    match method {
        None => fields.push(Ttlv::structure(Tag::KeyValue, vec![material])),
        Some(method) => {
            let method = named(Tag::WrappingMethod, method);
            fields.push(bytes(Tag::KeyValue));
            fields.push(Ttlv::structure(Tag::KeyWrappingData, vec![method]));
        }
    }
    Ttlv::structure(Tag::KeyBlock, fields)
}

#[test]
fn an_object_leaves_if_it_is_public_or_encrypted() {
    let public = [Tag::Certificate, Tag::CertificateRequest, Tag::PublicKey];
    let tags = Tag::ENTRIES.iter().map(|entry| entry.item);
    let objects: Vec<Tag> = tags
        .filter(|tag| ManagedObject::is_object_tag(*tag))
        .collect();
    assert_eq!(objects.len(), 13);
    for tag in objects {
        let clear = block(KeyFormatType::Raw, bytes(Tag::KeyMaterial), None);
        let answer = with(Ttlv::structure(tag, vec![clear]));
        // What is a certificate has no Key Block.
        let leaves = tag == Tag::PublicKey;
        assert_eq!(found(&answer, false).is_none(), leaves, "{tag:?}");
        assert_eq!(found(&answer, true), None, "{tag:?}");
        // One with nothing in it that is known to be a secret.
        let answer = with(Ttlv::structure(tag, vec![bytes(Tag::Data)]));
        let leaves = public.contains(&tag);
        assert_eq!(found(&answer, false).is_none(), leaves, "{tag:?}");

        // Of the ways to wrap, one signs and leaves the key as it was; one that KMIP
        // has not is not known to encrypt.
        for (method, encrypts) in [
            (1, true),
            (2, false),
            (3, true),
            (4, true),
            (5, true),
            (6, false),
        ] {
            let wrapped = block(KeyFormatType::Raw, bytes(Tag::KeyMaterial), Some(method));
            let answer = with(Ttlv::structure(tag, vec![wrapped]));
            let leaves = encrypts || tag == Tag::PublicKey;
            let said = found(&answer, false).is_none();
            assert_eq!(said, leaves, "{tag:?} {method}");
        }
    }
    let methods = WrappingMethod::ENTRIES.iter().map(|entry| entry.value);
    assert_eq!(methods.collect::<Vec<_>>(), [1, 2, 3, 4, 5]);
}

#[test]
fn what_says_that_it_is_wrapped_and_has_the_key_does_not_leave() {
    let mut wrapped = block(KeyFormatType::Raw, bytes(Tag::KeyMaterial), Some(1));
    let clear = block(KeyFormatType::Raw, bytes(Tag::KeyMaterial), None);
    let Value::Structure(fields) = &mut wrapped.value else {
        panic!("a block is a structure");
    };
    fields[1] = clear.child(Tag::KeyValue).unwrap().clone();
    let answer = with(Ttlv::structure(Tag::SymmetricKey, vec![wrapped]));
    assert_eq!(found(&answer, false), Some(Tag::SymmetricKey));
}

#[test]
fn a_private_key_that_is_called_public_does_not_leave() {
    use KeyFormatType as F;
    let public = [
        F::Raw,
        F::Opaque,
        F::Pkcs1,
        F::X509,
        F::Pkcs10,
        F::TransparentSymmetricKey,
        F::TransparentDsaPublicKey,
        F::TransparentRsaPublicKey,
        F::TransparentDhPublicKey,
        F::TransparentEcPublicKey,
    ];
    for format in F::ENTRIES.iter().map(|entry| entry.item) {
        let block = block(format, bytes(Tag::KeyMaterial), None);
        let answer = with(Ttlv::structure(Tag::PublicKey, vec![block]));
        let leaves = public.contains(&format);
        assert_eq!(found(&answer, false).is_none(), leaves, "{format:?}");
    }
    for number in PRIVATE {
        let material = Ttlv::structure(Tag::KeyMaterial, vec![bytes(Tag::P), bytes(number)]);
        let block = block(F::TransparentRsaPublicKey, material, None);
        let answer = with(Ttlv::structure(Tag::PublicKey, vec![block]));
        assert_eq!(found(&answer, false), Some(Tag::PublicKey), "{number:?}");
    }
}

#[test]
fn a_secret_that_is_in_no_object_does_not_leave_and_data_does() {
    for tag in SECRET {
        let answer = with(Ttlv::structure(Tag::Attributes, vec![bytes(tag)]));
        assert_eq!(found(&answer, false), Some(tag));
        assert_eq!(found(&answer, true), None, "{tag:?}");
    }
    for tag in [Tag::Data, Tag::SignatureData, Tag::MacData, Tag::Digest] {
        assert_eq!(found(&with(bytes(tag)), false), None, "{tag:?}");
    }
    // The value a client gave to an attribute of its own.
    let value = Ttlv::structure(Tag::AttributeValue, vec![bytes(Tag::KeyMaterial)]);
    let answer = with(Ttlv::structure(Tag::Attribute, vec![value]));
    assert_eq!(found(&answer, false), None);
    // A tag that KMIP has not.
    let unknown = TagId::new(0x0054_0001).unwrap();
    let unknown = Ttlv::new(unknown, Value::ByteString(vec![7]));
    assert_eq!(found(&with(unknown), false), None);
}

#[test]
fn a_ticket_never_leaves() {
    let ticket = Ttlv::structure(Tag::Ticket, vec![bytes(Tag::TicketValue)]);
    for gives_secrets in [false, true] {
        let said = found(&with(ticket.clone()), gives_secrets);
        assert_eq!(said, Some(Tag::TicketValue));
    }
}
