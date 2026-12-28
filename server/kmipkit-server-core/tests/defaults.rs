//! *Set Defaults*, through the door and on a real catalogue: who it changes
//! the keys of, what it refuses, what the setting of the file does with it,
//! and what a cut leaves (decision 0078).

use kmipkit::protocol::attributes::CryptographicDomainParameters;
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, DefaultsInformation, ObjectDefaults, QueryResponse, SetDefaultsRequest,
};
use kmipkit::spec::RecommendedCurve;

mod lab;
use lab::makings::pair_request;
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];

fn lab() -> Lab {
    let settings = Settings {
        set_defaults: true,
        ..Settings::default()
    };
    Lab::with(FakePlugin::new(), settings)
}

fn defaults(of: ObjectType, attributes: Vec<Attribute>) -> ObjectDefaults {
    ObjectDefaults {
        object_type: Some(of.into()),
        object_types: None,
        attributes,
        object_groups: None,
    }
}

fn aes(length: i32) -> ObjectDefaults {
    let uses = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    defaults(
        ObjectType::SymmetricKey,
        vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(length),
            Attribute::CryptographicUsageMask(uses),
            Attribute::Extractable(false),
        ],
    )
}

fn set_item(version: Version, all: Option<Vec<ObjectDefaults>>) -> RequestBatchItem {
    let request = SetDefaultsRequest {
        defaults_information: all.map(|object_defaults| DefaultsInformation { object_defaults }),
    };
    let payload = request.encode(version).unwrap();
    RequestBatchItem::new(Operation::SetDefaults, payload)
}

fn set(lab: &Lab, all: Option<Vec<ObjectDefaults>>) -> Answer<()> {
    lab.one("lab", V, set_item(V, all)).map(drop)
}

/// A *Create* that says only this.
fn create(lab: &Lab, client: &str, version: Version, said: Vec<Attribute>) -> Answer<String> {
    let fields = lab.one(client, version, create_with(version, said))?;
    let made = CreateResponse::decode(&fields, version).unwrap();
    match made.unique_identifier {
        Identifier::Id(id) => Ok(id),
        other => panic!("not an identifier: {other:?}"),
    }
}

fn length(lab: &Lab, client: &str, id: &str) -> i32 {
    let said = lab.attributes_as(client, V, id, &[Tag::CryptographicLength]);
    match said.unwrap().as_slice() {
        [Attribute::CryptographicLength(length)] => *length,
        other => panic!("not a length: {other:?}"),
    }
}

/// What *Query* says of the defaults, and whether it has the operation.
fn said(lab: &Lab, version: Version) -> (Vec<ObjectDefaults>, bool) {
    let query = QueryRequest {
        query_functions: vec![
            QueryFunction::QueryDefaultsInformation.into(),
            QueryFunction::QueryOperations.into(),
        ],
        ..QueryRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Query, query.encode(version).unwrap());
    let fields = lab.one("other", version, item).unwrap();
    let answer = QueryResponse::decode(&fields, version).unwrap();
    let all = answer.defaults_information.unwrap_or_default();
    let offered = answer.operations.contains(&Operation::SetDefaults.into());
    (all.object_defaults, offered)
}

#[test]
fn what_is_set_is_for_every_client_and_every_version_until_it_is_taken_out() {
    let mut lab = lab();
    let nothing = |lab: &Lab| create(lab, "lab", V, vec![]);
    let refused = nothing(&lab).unwrap_err();
    set(&lab, Some(vec![aes(192)])).unwrap();
    for version in VERSIONS {
        for client in ["lab", "other"] {
            let id = create(&lab, client, version, vec![]).unwrap();
            assert_eq!(length(&lab, client, &id), 192);
        }
        assert_eq!(
            said(&lab, version),
            (vec![aes(192)], version != Version::V2_0)
        );
    }
    // What a client says is what it is given.
    let own = create(&lab, "lab", V, vec![Attribute::CryptographicLength(256)]);
    assert_eq!(length(&lab, "lab", &own.unwrap()), 256);

    // All of them, in the place of those there were; and after a restart too.
    set(&lab, Some(vec![aes(128)])).unwrap();
    lab.restart();
    let id = nothing(&lab).unwrap();
    assert_eq!(length(&lab, "lab", &id), 128);

    // The file wins: with it off they are there, and are not used.
    lab.settings.set_defaults = false;
    lab.restart();
    assert_eq!(nothing(&lab), Err(refused));
    assert_eq!(said(&lab, V), (vec![], false));
    let off = Err(ResultReason::OperationNotSupported);
    assert_eq!(set(&lab, Some(vec![aes(256)])), off);
    lab.settings.set_defaults = true;
    lab.restart();
    let id = nothing(&lab).unwrap();
    assert_eq!(length(&lab, "lab", &id), 128);

    // Taken out, in the two ways there are.
    for none in [None, Some(vec![])] {
        set(&lab, Some(vec![aes(256)])).unwrap();
        set(&lab, none.clone()).unwrap();
        set(&lab, none).unwrap();
        assert_eq!(nothing(&lab), Err(refused));
        assert_eq!(said(&lab, V), (vec![], true));
    }
    let lines = lab.audit();
    let lines = lines.iter().filter(|line| line.1 == "Set Defaults");
    let lines: Vec<_> = lines.map(|line| line.3.as_str()).collect();
    let mut expected = vec!["success"; 8];
    expected.insert(2, "failed: OperationNotSupported");
    assert_eq!(lines, expected);
    lab.settled();
}

/// What it leaves in the catalogue is nobody's object.
#[test]
fn no_client_sees_the_row_of_the_defaults() {
    let lab = lab();
    set(&lab, Some(vec![aes(256)])).unwrap();
    let rows = lab.texts("SELECT id FROM objects WHERE owner = '(server)'");
    let id = rows[0][0].clone().unwrap();
    let gone = lab.attributes_as("lab", V, &id, &[]).unwrap_err();
    assert_eq!(
        gone,
        lab.attributes_as("lab", V, "nothing", &[]).unwrap_err()
    );
    let destroyed = lab.destroy(&id).unwrap_err();
    assert_eq!(destroyed, lab.destroy("nothing").unwrap_err());
    assert_eq!(said(&lab, V).0, [aes(256)]);
}

/// The two keys of a pair have theirs, and a pair that was asked for whole is
/// made as it was asked.
#[test]
fn a_pair_is_made_with_the_defaults_of_each_key() {
    let lab = lab();
    let curve = Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
        recommended_curve: Some(RecommendedCurve::P256.into()),
        ..CryptographicDomainParameters::default()
    });
    let half = |uses| {
        vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ec.into()),
            curve.clone(),
            Attribute::CryptographicUsageMask(uses),
        ]
    };
    set(
        &lab,
        Some(vec![
            defaults(ObjectType::PrivateKey, half(CryptographicUsageMask::SIGN)),
            defaults(ObjectType::PublicKey, half(CryptographicUsageMask::VERIFY)),
        ]),
    )
    .unwrap();
    let make = |request: CreateKeyPairRequest| {
        let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
        lab.one("lab", V, item).map(drop)
    };
    make(CreateKeyPairRequest::default()).unwrap();
    make(pair_request(vec![], vec![])).unwrap();
    let lengths = "SELECT DISTINCT number_key::text FROM attributes \
                   WHERE name = 'Cryptographic Length' ORDER BY 1";
    let expected = [vec![Some("256".to_owned())]];
    assert_eq!(lab.texts(lengths), expected);
}

#[test]
fn defaults_the_server_could_not_give_are_refused_when_they_are_set() {
    use ResultReason::{
        AttributeReadOnly, FeatureNotSupported, InvalidAttributeValue, InvalidField,
        InvalidObjectType, UnsupportedAttribute,
    };
    let lab = lab();
    set(&lab, Some(vec![aes(128)])).unwrap();
    let of = |attribute| vec![defaults(ObjectType::SymmetricKey, vec![attribute])];
    let ec = |of, algorithm: CryptographicAlgorithm| {
        defaults(
            of,
            vec![Attribute::CryptographicAlgorithm(algorithm.into())],
        )
    };
    let mut of_nothing = aes(256);
    of_nothing.object_type = None;
    let mut of_a_group = aes(256);
    of_a_group.object_groups = Some(kmipkit::protocol::operations::ObjectGroups {
        groups: vec![Identifier::Id("one".to_owned())],
    });
    for (wrong, reason) in [
        (vec![aes(256), aes(128)], InvalidField),
        (vec![of_nothing], InvalidField),
        (vec![of_a_group], FeatureNotSupported),
        (
            vec![defaults(ObjectType::Certificate, vec![])],
            InvalidObjectType,
        ),
        (
            of(Attribute::Comment("mine".to_owned())),
            UnsupportedAttribute,
        ),
        (of(Attribute::InitialDate(1)), AttributeReadOnly),
        (of(Attribute::CryptographicLength(0)), InvalidAttributeValue),
        (
            vec![
                ec(ObjectType::PrivateKey, CryptographicAlgorithm::Ec),
                ec(ObjectType::PublicKey, CryptographicAlgorithm::Rsa),
            ],
            InvalidField,
        ),
    ] {
        assert_eq!(set(&lab, Some(wrong.clone())), Err(reason), "{wrong:?}");
    }
    assert_eq!(said(&lab, V).0, [aes(128)]);
}

/// KMIP 3.0, table 285: both keys of a pair have the same length, but in ML-KEM.
#[test]
fn the_defaults_of_a_pair_of_ml_kem_have_the_length_of_each_half() {
    let lab = lab();
    let both = |private, public| {
        let half = |of, usage, length| {
            let attributes = vec![
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::MlKem768.into()),
                Attribute::CryptographicLength(length),
                Attribute::CryptographicUsageMask(usage),
            ];
            defaults(of, attributes)
        };
        let (unwraps, wraps) = (
            CryptographicUsageMask::UNWRAP_KEY,
            CryptographicUsageMask::WRAP_KEY,
        );
        let all = vec![
            half(ObjectType::PrivateKey, unwraps, private),
            half(ObjectType::PublicKey, wraps, public),
        ];
        let item = set_item(Version::V3_0, Some(all));
        lab.one("lab", Version::V3_0, item).map(drop)
    };
    for (private, public) in [(19200, 19200), (9472, 9472), (9472, 19200), (768, 768)] {
        let refused = Err(ResultReason::InvalidField);
        assert_eq!(both(private, public), refused, "{private} {public}");
    }
    both(19200, 9472).unwrap();
    if openssl::version::number() < 0x3050_0000 {
        return;
    }
    // A pair that says nothing, in a version that has a name for it or not.
    for version in VERSIONS {
        let request = CreateKeyPairRequest::default().encode(version).unwrap();
        let item = RequestBatchItem::new(Operation::CreateKeyPair, request);
        let expected = match version {
            Version::V3_0 => None,
            _ => Some(ResultReason::InvalidAttributeValue),
        };
        assert_eq!(lab.one("lab", version, item).err(), expected, "{version}");
    }
}

/// Cut at each write: those there were or the new ones, whole, and a client
/// that is told that it was done finds them.
#[test]
fn a_cut_leaves_the_old_defaults_or_the_new() {
    let lab = lab();
    let mut had = Vec::new();
    for next in [vec![aes(128)], vec![aes(256)], vec![]] {
        for write in 1..=4 {
            for unheard in [false, true] {
                set(&lab, Some(had.clone())).unwrap();
                match unheard {
                    true => lab.store.lose_the_answer_at(write),
                    false => lab.store.fail_at(write),
                }
                let told = set(&lab, Some(next.clone()));
                lab.store.fail_at(0);
                let now = said(&lab, V).0;
                assert!(
                    now == next || (now == had && told.is_err()),
                    "{write}: {now:?}"
                );
            }
        }
        set(&lab, Some(next.clone())).unwrap();
        had = next;
    }
    lab.settled();
}
