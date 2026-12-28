//! *Encapsulate* and *Decapsulate* through the door, on a real catalogue and
//! the fake backend, which has RSASVE with RSA of 2048 bits: the secret is the
//! same for both, which key may be used, what each refusal is called, and what
//! is written of it. How the parameters are read is tested in the module
//! (`core::kem`), the algorithms in the plugin, and the cuts of each step in
//! `tests/cuts.rs`.

use kmipkit::protocol::attributes::{CryptographicParameters, UsageLimits};
use kmipkit::protocol::operations::{
    DecapsulateRequest, DecapsulateResponse, EncapsulateRequest, EncapsulateResponse, GetRequest,
    GetResponse, GetUsageAllocationRequest, QueryRequest, QueryResponse,
};
use kmipkit::spec::UniqueIdentifier::IdPlaceholder;
use kmipkit::spec::{KemAlgorithm, QueryFunction, SecretDataType, UsageLimitsUnit};
use openssl::rsa::Padding;

mod lab;
use kmipkit_plugin_fake::Fault;
use lab::asks::{kem_key, kem_private, kem_public};
use lab::*;

const V: Version = Version::V3_0;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
type Usage = CryptographicUsageMask;

/// A backend that keeps no state: a key is made with its dates.
fn lab() -> Lab {
    lab_with(FakePlugin::new())
}

fn lab_with(plugin: FakePlugin) -> Lab {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    Lab::with(plugin.with_capabilities(capabilities), Settings::default())
}

fn text(id: &Identifier) -> String {
    match id {
        Identifier::Id(id) => id.clone(),
        other => panic!("not an identifier: {other:?}"),
    }
}

fn encapsulate(public: &str, attributes: Vec<Attribute>) -> EncapsulateRequest {
    EncapsulateRequest {
        unique_identifier: Identifier::Id(public.to_owned()),
        cryptographic_parameters: None,
        attributes: Some(attributes),
    }
}

fn decapsulate(private: &str, data: &[u8]) -> DecapsulateRequest {
    DecapsulateRequest {
        unique_identifier: Identifier::Id(private.to_owned()),
        cryptographic_parameters: None,
        data: data.to_vec().into(),
        attributes: None,
    }
}

fn encapsulate_item(request: &EncapsulateRequest) -> RequestBatchItem {
    RequestBatchItem::new(Operation::Encapsulate, request.encode(V).unwrap())
}

fn decapsulate_item(request: &DecapsulateRequest) -> RequestBatchItem {
    RequestBatchItem::new(Operation::Decapsulate, request.encode(V).unwrap())
}

impl Lab {
    /// The new secret, and the data.
    fn encapsulate(&self, request: &EncapsulateRequest) -> Answer<(String, Vec<u8>)> {
        let fields = self.one("lab", V, encapsulate_item(request))?;
        let made = EncapsulateResponse::decode(&fields, V).unwrap();
        Ok((text(&made.unique_identifier), made.data.to_vec()))
    }

    fn decapsulate(&self, request: &DecapsulateRequest) -> Answer<String> {
        self.decapsulate_as("lab", request)
    }

    fn decapsulate_as(&self, client: &str, request: &DecapsulateRequest) -> Answer<String> {
        let fields = self.one(client, V, decapsulate_item(request))?;
        let made = DecapsulateResponse::decode(&fields, V).unwrap();
        Ok(text(&made.unique_identifier))
    }

    /// The bytes of a secret that is shared.
    fn secret(&self, id: &str) -> Vec<u8> {
        let ManagedObject::SecretData(secret) = self.get(V, id, None).unwrap() else {
            panic!("{id} is not a Secret Data");
        };
        assert_eq!(secret.secret_data_type, SecretDataType::Seed);
        assert_eq!(secret.key_block.key_format_type, KeyFormatType::Raw);
        let object = ManagedObject::SecretData(secret);
        object.key_bytes().unwrap().to_vec()
    }

    /// What there is, to see that a refusal leaves nothing.
    fn there_is(&self) -> (usize, usize) {
        (self.objects().len(), self.keys().len())
    }
}

fn counter(attribute: &Attribute) -> Option<i64> {
    match attribute {
        Attribute::CertifyCounter(uses)
        | Attribute::DecryptCounter(uses)
        | Attribute::EncryptCounter(uses)
        | Attribute::SignCounter(uses)
        | Attribute::SignatureVerifyCounter(uses) => Some(*uses),
        _ => None,
    }
}

/// What the holder of the key gets with OpenSSL.
fn recovered(data: &[u8]) -> Vec<u8> {
    let mut secret = vec![0; 256];
    let key = kem_key().rsa().unwrap();
    key.private_decrypt(data, &mut secret, Padding::NONE)
        .unwrap();
    secret
}

#[test]
fn both_parties_have_the_same_secret_as_a_new_object_each() {
    let lab = lab();
    let (public, private) = (kem_public(&lab, vec![]), kem_private(&lab, vec![]));
    let asked = vec![
        Attribute::Name(Name::new("ours")),
        Attribute::ActivationDate(now() - 10),
        Attribute::CryptographicLength(2048),
    ];
    let (ours, data) = lab.encapsulate(&encapsulate(&public, asked)).unwrap();
    let mut request = decapsulate(&private, &data);
    let mask = Usage::DERIVE_KEY | Usage::MAC_GENERATE;
    request.attributes = Some(vec![Attribute::CryptographicUsageMask(mask)]);
    let theirs = lab.decapsulate(&request).unwrap();
    assert_ne!(ours, theirs);
    assert_eq!(lab.secret(&ours), recovered(&data));
    assert_eq!(lab.secret(&theirs), recovered(&data));

    let of_ours = lab.attributes(V, &ours);
    let has = |attribute| of_ours.contains(&attribute);
    assert!(has(Attribute::Name(Name::new("ours"))));
    assert!(has(Attribute::CryptographicLength(2048)));
    assert!(has(Attribute::CryptographicUsageMask(Usage::DERIVE_KEY)));
    assert!(has(Attribute::ObjectType(ObjectType::SecretData.into())));
    assert_eq!(lab.state_in(V, &ours), State::Active);
    let of_theirs = lab.attributes(V, &theirs);
    assert!(of_theirs.contains(&Attribute::CryptographicUsageMask(mask)));
    assert_eq!(lab.state_in(V, &theirs), State::PreActive);
    // That of one party alone came of a generator of this server.
    let random = |all: &[Attribute]| {
        let mut all = all.iter();
        all.any(|one| matches!(one, Attribute::RandomNumberGenerator(_)))
    };
    assert!(random(&of_ours) && !random(&of_theirs));

    // KMIP has no counter for these two, and they count in no other.
    for id in [&public, &private] {
        let said = lab.attributes(V, id);
        let counters: Vec<i64> = said.iter().filter_map(counter).collect();
        assert_eq!(counters, [0; 5]);
    }
    assert!(of_ours.iter().all(|one| counter(one).is_none()));

    // Another secret each time, and the ID Placeholder is the new one.
    let (other, more) = lab.encapsulate(&encapsulate(&public, vec![])).unwrap();
    assert_ne!((lab.secret(&other), &more), (lab.secret(&ours), &data));
    let placeholder = GetRequest {
        unique_identifier: Some(Identifier::Placeholder(IdPlaceholder.into())),
        ..GetRequest::default()
    };
    let items = vec![
        encapsulate_item(&encapsulate(&public, vec![])),
        RequestBatchItem::new(Operation::Get, placeholder.encode(V).unwrap()),
    ];
    let response = lab.ask_as("lab", &RequestMessage::new(V, items));
    let made = EncapsulateResponse::decode(&answer_of(&response, 0).unwrap(), V).unwrap();
    let got = answer_of(&response, 1).unwrap();
    let got = GetResponse::decode(&got, V).unwrap();
    assert_eq!(got.unique_identifier, made.unique_identifier);
    lab.settled();
}

#[test]
fn they_are_of_kmip_3_0_and_of_a_backend_that_has_them() {
    let told = |lab: &Lab, version| {
        let request = QueryRequest {
            query_functions: vec![QueryFunction::QueryOperations.into()],
            ..QueryRequest::default()
        };
        let item = RequestBatchItem::new(Operation::Query, request.encode(version).unwrap());
        let answer = lab.one("lab", version, item).unwrap();
        let all = QueryResponse::decode(&answer, version).unwrap().operations;
        [Operation::Encapsulate, Operation::Decapsulate].map(|one| all.contains(&one.into()))
    };
    let whole = lab();
    let (public, private) = (kem_public(&whole, vec![]), kem_private(&whole, vec![]));
    let items = || {
        [
            encapsulate_item(&encapsulate(&public, vec![])),
            decapsulate_item(&decapsulate(&private, &[1; 256])),
        ]
    };
    let before = whole.there_is();
    assert_eq!(told(&whole, V), [true, true]);
    for version in [Version::V2_0, Version::V2_1] {
        assert_eq!(told(&whole, version), [false, false]);
        for item in items() {
            // The library does not write it in a version that lacks it.
            let request = RequestMessage::new(V, vec![item]);
            let response = whole.ask_changed("lab", &request, |message| {
                set(message, Tag::ProtocolVersionMajor, 2);
                set(message, Tag::ProtocolVersionMinor, version.minor());
            });
            assert!(answer_of(&response, 0).is_err(), "{version:?}");
        }
    }
    assert_eq!(whole.there_is(), before);

    let without = Lab::declaring(|all| {
        let kem = [Call::Encapsulate, Call::Decapsulate];
        all.supports.retain(|one| !kem.contains(&one.call));
    });
    assert_eq!(told(&without, V), [false, false]);
    for item in items() {
        let refused = without.one("lab", V, item).unwrap_err();
        assert_eq!(refused, ResultReason::OperationNotSupported);
    }
}

#[test]
fn a_key_is_used_when_the_rules_of_every_use_allow_it() {
    use ResultReason as R;
    let lab = lab();
    let (public, private) = (kem_public(&lab, vec![]), kem_private(&lab, vec![]));
    let ours = |id: &str| lab.encapsulate(&encapsulate(id, vec![])).map(drop);
    let (_, data) = lab.encapsulate(&encapsulate(&public, vec![])).unwrap();
    let theirs = |id: &str| lab.decapsulate(&decapsulate(id, &data)).map(drop);
    let before = lab.there_is();

    // Each with the key of the other, and with a symmetric one.
    let symmetric = lab.create().unwrap();
    for id in [&private, &symmetric] {
        assert_eq!(ours(id), Err(R::InvalidObjectType));
    }
    for id in [&public, &symmetric] {
        assert_eq!(theirs(id), Err(R::InvalidObjectType));
    }
    lab.destroy(&symmetric).unwrap();

    // The mask: any of two bits, and those of encrypting are not among them.
    let mask = |mask| vec![Attribute::CryptographicUsageMask(mask)];
    let masks = Err(R::IncompatibleCryptographicUsageMask);
    for (bits, of_public, of_private) in [
        (Usage::KEY_AGREEMENT, Ok(()), Ok(())),
        (Usage::WRAP_KEY, Ok(()), masks),
        (Usage::UNWRAP_KEY, masks, Ok(())),
        (Usage::ENCRYPT | Usage::DECRYPT, masks, masks),
        (Usage::DERIVE_KEY, masks, masks),
    ] {
        assert_eq!(ours(&kem_public(&lab, mask(bits))), of_public, "{bits:?}");
        assert_eq!(
            theirs(&kem_private(&lab, mask(bits))),
            of_private,
            "{bits:?}"
        );
    }

    // The state: only an Active key encapsulates. One that is not decapsulates
    // with the special permission (decision 0028).
    let later = || vec![Attribute::ActivationDate(now() + 1000)];
    assert_eq!(
        ours(&kem_public(&lab, later())),
        Err(R::WrongKeyLifecycleState)
    );
    assert_eq!(
        theirs(&kem_private(&lab, later())),
        Err(R::WrongKeyLifecycleState)
    );
    // In 2.1: every Revoke of 3.0 compromises.
    for (state, reason) in [
        (State::Deactivated, RevocationReasonCode::Superseded),
        (State::Compromised, RevocationReasonCode::KeyCompromise),
    ] {
        let (public, private) = (kem_public(&lab, vec![]), kem_private(&lab, vec![]));
        for id in [&public, &private] {
            let before = Version::V2_1;
            lab.revoke_as("lab", before, id, Some(reason), None)
                .unwrap();
        }
        assert_eq!(ours(&public), Err(R::WrongKeyLifecycleState));
        assert_eq!(theirs(&private), Err(R::WrongKeyLifecycleState));

        let trusted = format!("{state:?}");
        let private = lab::asks::kem_private_of(&lab, &trusted, vec![]);
        lab.revoke_as(&trusted, Version::V2_1, &private, Some(reason), None)
            .unwrap();
        lab.decapsulate_as(&trusted, &decapsulate(&private, &data))
            .unwrap();
        let said = format!("success ({state:?} key)");
        let lines = lab.texts(&format!(
            "SELECT outcome FROM audit WHERE object_id = '{private}' AND outcome = '{said}'"
        ));
        assert_eq!(lines.len(), 1);
    }
    assert!(lab.there_is() > before);
    lab.settled();
}

/// A secret is what a public key protects, and its bytes are counted.
#[test]
fn only_encapsulating_takes_of_the_usage_limits() {
    let lab = lab();
    let limits = |unit: UsageLimitsUnit, total| {
        vec![Attribute::UsageLimits(UsageLimits {
            total,
            count: None,
            unit: unit.into(),
        })]
    };
    for (unit, total) in [(UsageLimitsUnit::Object, 2), (UsageLimitsUnit::Byte, 600)] {
        let public = kem_public(&lab, limits(unit, total));
        let private = kem_private(&lab, limits(unit, 1));
        for _ in 0..2 {
            let (_, data) = lab.encapsulate(&encapsulate(&public, vec![])).unwrap();
            lab.decapsulate(&decapsulate(&private, &data)).unwrap();
        }
        let refused = lab.encapsulate(&encapsulate(&public, vec![])).unwrap_err();
        assert_eq!(refused, ResultReason::PermissionDenied, "{unit:?}");
    }
    lab.settled();
}

/// *Get Usage Allocation* and *Encapsulate* say the same of a public key: what
/// one takes for a use that protects, the other does too. A private key that
/// only decapsulates has no units to give.
#[test]
fn an_allocation_is_of_the_public_keys_that_encapsulate() {
    let lab = lab();
    let with = |mask| {
        vec![
            Attribute::CryptographicUsageMask(mask),
            Attribute::UsageLimits(UsageLimits {
                total: 5,
                count: None,
                unit: UsageLimitsUnit::Object.into(),
            }),
        ]
    };
    let allocate = |version, id: &str| {
        let request = GetUsageAllocationRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            usage_limits_count: 1,
        };
        let payload = request.encode(version).unwrap();
        let item = RequestBatchItem::new(Operation::GetUsageAllocation, payload);
        lab.one("lab", version, item).map(|_| ())
    };
    let refused = Err(ResultReason::InvalidObjectType);
    for (mask, private_mask, protects) in [
        (Usage::KEY_AGREEMENT, Usage::KEY_AGREEMENT, true),
        (Usage::WRAP_KEY, Usage::UNWRAP_KEY, true),
        (Usage::VERIFY, Usage::DECRYPT, false),
    ] {
        let public = kem_public(&lab, with(mask));
        let private = kem_private(&lab, with(private_mask));
        let used = lab.encapsulate(&encapsulate(&public, vec![]));
        assert_eq!(used.is_ok(), protects, "{mask:?}");
        for version in VERSIONS {
            let expected = if protects { Ok(()) } else { refused };
            assert_eq!(allocate(version, &public), expected, "{mask:?}");
            assert_eq!(allocate(version, &private), refused, "{private_mask:?}");
        }
    }
}

/// Whatever is wrong with the data the client is told the same, also of a
/// backend that calls it something else, and nothing is made.
#[test]
fn data_that_is_wrong_has_one_answer() {
    let lab = lab();
    let private = kem_private(&lab, vec![]);
    let before = lab.there_is();
    let told = |data: &[u8]| {
        let item = decapsulate_item(&decapsulate(&private, data));
        let response = lab.ask_as("lab", &RequestMessage::new(V, vec![item]));
        let item = &response.batch_items[0];
        (item.result_reason, item.result_message.clone())
    };
    let first = told(&[1; 255]);
    assert_eq!(first.0, Some(ResultReason::CryptographicFailure.into()));
    for data in [&[1_u8; 257][..], &[0xFF; 256], &[]] {
        assert_eq!(told(data), first);
    }
    for kind in [ErrorKind::CryptoFailure, ErrorKind::BadParameters] {
        lab.cuts.next("decapsulate", Cut::Refused(kind));
        assert_eq!(told(&[1; 256]), first, "{kind:?}");
    }
    assert_eq!(lab.there_is(), before);
    lab.settled();
}

#[test]
fn what_the_new_object_cannot_be_is_refused_before_anything_is_made() {
    use ResultReason as R;
    let lab = lab();
    let public = kem_public(&lab, vec![]);
    let name = || Attribute::Name(Name::new("taken"));
    lab.create_with(Version::V2_1, vec![name()]).unwrap();
    let before = lab.there_is();
    for (attribute, expected) in [
        // Never cut, and never made longer.
        (
            Attribute::CryptographicLength(256),
            R::InvalidAttributeValue,
        ),
        (
            Attribute::CryptographicLength(4096),
            R::InvalidAttributeValue,
        ),
        (Attribute::CryptographicLength(-1), R::InvalidAttributeValue),
        (
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            R::InvalidAttribute,
        ),
        (name(), R::NonUniqueNameAttribute),
        (Attribute::QuantumSafe(true), R::GeneralFailure),
    ] {
        let refused = lab.encapsulate(&encapsulate(&public, vec![attribute.clone()]));
        assert_eq!(refused.unwrap_err(), expected, "{attribute:?}");
    }
    for (algorithm, expected) in [
        (KemAlgorithm::Rsasve, None),
        (KemAlgorithm::Dhkem, Some(R::BadCryptographicParameters)),
        (KemAlgorithm::Mlkem, Some(R::BadCryptographicParameters)),
    ] {
        let parameters = CryptographicParameters::new().kem_algorithm(algorithm);
        let mut request = encapsulate(&public, vec![]);
        request.cryptographic_parameters = Some(parameters);
        assert_eq!(lab.encapsulate(&request).err(), expected);
    }
    let (objects, keys) = lab.there_is();
    assert_eq!((objects - 1, keys - 1), before);

    // An answer that does not fit makes nothing either.
    let item = encapsulate_item(&encapsulate(&public, vec![]));
    let mut request = RequestMessage::new(V, vec![item]);
    request.header.maximum_response_size = Some(300);
    let response = lab.ask_as("lab", &request);
    assert!(answer_of(&response, 0).is_err());
    assert_eq!(lab.there_is(), (objects, keys));
    lab.settled();
}

/// The key that is used and the secret that is made: both or none, whatever
/// the end.
#[test]
fn both_objects_have_their_line_and_no_line_has_the_data() {
    let lab = lab();
    let (public, private) = (kem_public(&lab, vec![]), kem_private(&lab, vec![]));
    let (ours, data) = lab.encapsulate(&encapsulate(&public, vec![])).unwrap();
    let theirs = lab.decapsulate(&decapsulate(&private, &data)).unwrap();
    lab.decapsulate(&decapsulate(&private, &[1])).unwrap_err();
    let lines = lab.texts(
        "SELECT operation, object_id, outcome FROM audit \
         WHERE operation IN ('Encapsulate', 'Decapsulate') ORDER BY seq",
    );
    let of = |operation: &str, object: &str| {
        let own = |line: &&Vec<Option<String>>| {
            line[0].as_deref() == Some(operation) && line[1].as_deref() == Some(object)
        };
        let outcome = |line: &Vec<Option<String>>| line[2].clone().unwrap_or_default();
        lines.iter().filter(own).map(outcome).collect::<Vec<_>>()
    };
    assert_eq!(of("Encapsulate", &public), ["success"]);
    assert_eq!(of("Encapsulate", &ours), ["", "success"]);
    let failed = "failed: CryptographicFailure";
    assert_eq!(of("Decapsulate", &private), ["success", failed]);
    assert_eq!(of("Decapsulate", &theirs), ["", "success"]);
    // And the two of the one that was not made.
    assert_eq!(lines.len(), 3 + 3 + 3);
    lab.settled();
}

/// A backend that says it made something else has it undone.
#[test]
fn a_secret_that_is_not_the_one_asked_for_is_not_kept() {
    let lab = lab_with(FakePlugin::new().with_fault(Fault::SaysAnotherSecret));
    let public = kem_public(&lab, vec![]);
    let before = lab.there_is();
    let refused = lab.encapsulate(&encapsulate(&public, vec![])).unwrap_err();
    assert_eq!(refused, ResultReason::GeneralFailure);
    assert_eq!(lab.there_is(), before);
    lab.settled();
}
