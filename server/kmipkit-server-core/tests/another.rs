//! What a client gets of the objects of another, by every operation there
//! is: what it would get if they were not there.

mod lab;

use kmipkit::protocol::attributes::{CryptographicParameters, Link, Name};
use kmipkit::protocol::message::ResponseBatchItem;
use kmipkit::protocol::operations::{
    DeactivateRequest, DecapsulateRequest, DecryptRequest, EncapsulateRequest, EncryptRequest,
    ExportRequest, GetUsageAllocationRequest, MacRequest, MacVerifyRequest, SignRequest,
    SignatureVerifyRequest,
};
use kmipkit::spec::{BlockCipherMode, HashingAlgorithm, LinkType, PaddingMethod};
use lab::asks::{derive, join};
use lab::makings::{aes, importing, of_key, of_pair, pair_of};
use lab::wrapping::{export_wrapped, get_wrapped, wrapped_with};
use lab::*;

/// The one version with every operation.
const V: Version = Version::V3_0;

/// A request of each operation that names an object, good for its owner if
/// the object is of the kind the operation is for.
fn every(id: &str) -> Vec<RequestBatchItem> {
    let named = || Some(Identifier::Id(id.to_owned()));
    let comment = || Attribute::Comment("of another".to_owned());
    let data = || Some(b"sixteen bytes ok".to_vec().into());
    let ecb = CryptographicParameters::new()
        .block_cipher_mode(BlockCipherMode::Ecb)
        .padding_method(PaddingMethod::None);
    let hash = CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256);
    let hmac =
        CryptographicParameters::new().cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
    let encrypt = EncryptRequest {
        unique_identifier: named(),
        cryptographic_parameters: Some(ecb.clone()),
        data: data(),
        ..EncryptRequest::default()
    };
    let decrypt = DecryptRequest {
        unique_identifier: named(),
        cryptographic_parameters: Some(ecb),
        data: data(),
        ..DecryptRequest::default()
    };
    let sign = SignRequest {
        unique_identifier: named(),
        cryptographic_parameters: Some(hash.clone()),
        data: data(),
        ..SignRequest::default()
    };
    let verify = SignatureVerifyRequest {
        unique_identifier: named(),
        cryptographic_parameters: Some(hash),
        data: data(),
        signature_data: Some(vec![1; 64]),
        ..SignatureVerifyRequest::default()
    };
    let mac = MacRequest {
        unique_identifier: named(),
        cryptographic_parameters: Some(hmac.clone()),
        data: data(),
        ..MacRequest::default()
    };
    let verify_mac = MacVerifyRequest {
        unique_identifier: named(),
        cryptographic_parameters: Some(hmac),
        data: data(),
        mac_data: Some(vec![1; 32]),
        ..MacVerifyRequest::default()
    };
    let encapsulate = EncapsulateRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
        cryptographic_parameters: None,
        attributes: None,
    };
    let decapsulate = DecapsulateRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
        cryptographic_parameters: None,
        data: vec![1; 256].into(),
        attributes: None,
    };
    let export = ExportRequest {
        unique_identifier: named(),
        ..ExportRequest::default()
    };
    let revoke = RevokeRequest {
        unique_identifier: named(),
        revocation_reason: Some(RevocationReason {
            code: RevocationReasonCode::KeyCompromise.into(),
            message: None,
        }),
        compromise_occurrence_date: None,
    };
    let units = GetUsageAllocationRequest {
        unique_identifier: named(),
        usage_limits_count: 1,
    };
    let deactivate = DeactivateRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
        deactivation_reason: None,
        deactivation_date: None,
    };
    let list = GetAttributeListRequest {
        unique_identifier: named(),
    };
    let asked = |operation, payload: Result<Vec<ttlv::Ttlv>, _>| {
        let payload: Result<_, kmipkit::protocol::Error> = payload;
        RequestBatchItem::new(operation, payload.unwrap())
    };
    let some = Some(id);
    let limit = AttributeReference::from(Tag::ProtectStopDate);
    vec![
        get_item(V, some, None),
        asked(Operation::Export, export.encode(V)),
        get_wrapped(V, id, wrapped_with(id)),
        export_wrapped(V, id, wrapped_with(id)),
        get_attributes_item(V, some, &[]),
        asked(Operation::GetAttributeList, list.encode(V)),
        Change::Add(comment()).item(V, some),
        Change::Modify(None, comment()).item(V, some),
        Change::Set(comment()).item(V, some),
        Change::Adjust(limit, AdjustmentType::Increment, None).item(V, some),
        Change::Delete(None, Some(Tag::Comment.into())).item(V, some),
        check_item(V, some, Some(CryptographicUsageMask::ENCRYPT)),
        activate_item(V, some),
        asked(Operation::Encrypt, encrypt.encode(V)),
        asked(Operation::Decrypt, decrypt.encode(V)),
        asked(Operation::Sign, sign.encode(V)),
        asked(Operation::SignatureVerify, verify.encode(V)),
        asked(Operation::Mac, mac.encode(V)),
        asked(Operation::MacVerify, verify_mac.encode(V)),
        asked(Operation::Encapsulate, encapsulate.encode(V)),
        asked(Operation::Decapsulate, decapsulate.encode(V)),
        derive(id, V, vec![]),
        join(&[id.to_owned(), id.to_owned()], V, vec![]),
        asked(Operation::ReKey, of_key(id).encode(V)),
        asked(Operation::ReKeyKeyPair, of_pair(id).encode(V)),
        asked(Operation::GetUsageAllocation, units.encode(V)),
        asked(Operation::Deactivate, deactivate.encode(V)),
        asked(Operation::Revoke, revoke.encode(V)),
        destroy_item(V, some),
        obliterate_item(V, id),
    ]
}

#[test]
fn no_operation_says_or_does_anything_to_the_object_of_another() {
    let lab = Lab::new();
    // Every operation of the server is here, but those that name no object
    // that is there: a new one has to be put in the list, or in these.
    let mut tried: Vec<Operation> = every("any")
        .iter()
        .map(|item| item.operation.known().unwrap())
        .collect();
    tried.extend([
        Operation::Create,
        Operation::CreateKeyPair,
        Operation::CreateSplitKey,
        Operation::Register,
        // Below, and in `tests/import.rs`.
        Operation::Import,
        Operation::Locate,
        // They have no key.
        Operation::Hash,
        Operation::RngRetrieve,
        Operation::RngSeed,
        // A user has links: `tests/users.rs`.
        Operation::CreateCredential,
        Operation::CreateGroup,
        Operation::CreateUser,
    ]);
    for operation in lab.core.list() {
        assert!(tried.contains(operation), "{operation:?} is not tried");
    }

    let key = lab.create().unwrap();
    let (private, public) = pair_of(&lab, "lab", vec![], vec![]).unwrap();
    let ids = [&key, &private, &public];
    let before = ids.map(|id| lab.stored(id));
    let (rows, keys) = (lab.rows(), lab.keys());
    let said = |item: RequestBatchItem| -> ResponseBatchItem {
        let response = lab.ask_as("other", &RequestMessage::new(V, vec![item]));
        response.batch_items.into_iter().next().unwrap()
    };
    for id in ids {
        for (item, of_none) in every(id).into_iter().zip(every("no such object")) {
            let operation = item.operation;
            let (theirs, none) = (said(item), said(of_none));
            assert_eq!(theirs, none, "{operation:?}");
            let not_found = Some(ResultReason::ObjectNotFound.into());
            assert_eq!(theirs.result_reason, not_found, "{operation:?}");
        }
        // As taken, whether it asks to replace it or not.
        for replace in [None, Some(true)] {
            let request = importing(id, &aes(2), key_attributes(), replace);
            let taken = Err(ResultReason::ObjectAlreadyExists);
            assert_eq!(lab.import_as("other", V, &request), taken);
        }
        let itself = vec![Attribute::UniqueIdentifier(Identifier::Id(id.clone()))];
        for asked in [itself, vec![]] {
            let found = lab.locate_as("other", V, &locate_request(asked)).unwrap();
            assert_eq!(found.0, Vec::<String>::new());
        }
    }
    assert_eq!(ids.map(|id| lab.stored(id)), before);
    assert_eq!((lab.rows(), lab.keys()), (rows, keys));

    // The same requests are good: of its owner, none is of an object that is
    // not there. Those that end it are the last.
    for id in ids {
        for item in every(id) {
            let operation = item.operation;
            let answer = lab.one("lab", V, item).map(drop);
            assert_ne!(answer, Err(ResultReason::ObjectNotFound), "{operation:?}");
        }
    }
    lab.settled();
}

/// A client writes the links of its own objects as it likes. One to the
/// public key of another does not take the server there.
#[test]
fn a_link_to_the_object_of_another_leads_nowhere() {
    let lab = Lab::new();
    let name = vec![Attribute::Name(Name::new("of its owner"))];
    let (_, theirs) = pair_of(&lab, "lab", vec![], name).unwrap();
    let before = lab.stored(&theirs);
    let (mine, _) = pair_of(&lab, "other", vec![], vec![]).unwrap();
    let version = Version::V2_1;
    let said = lab.attributes_as("other", version, &mine, &[]).unwrap();
    let mut links = said.iter().filter_map(Attribute::as_link);
    let old = links.find(|link| link.link_type == LinkType::PublicKeyLink);
    let new = Link::new(LinkType::PublicKeyLink, theirs.as_str());
    let change = Change::Modify(old.map(Attribute::Link), Attribute::Link(new));
    lab.change_as("other", version, &mine, change).unwrap();

    let request = of_pair(&mine).encode(version).unwrap();
    let item = RequestBatchItem::new(Operation::ReKeyKeyPair, request);
    let answer = lab.one("other", version, item).map(drop);
    assert_eq!(answer, Err(ResultReason::ObjectNotFound));
    assert_eq!(lab.stored(&theirs), before);
    lab.settled();
}
