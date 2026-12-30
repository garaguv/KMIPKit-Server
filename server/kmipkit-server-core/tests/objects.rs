//! The attributes of an object, through the door: what *Create* takes,
//! what *Get Attributes* answers in each version, and what the dates make
//! of its state (decision 0018).
//!
//! The laboratory is that of the journal (`lab`), with a backend that
//! keeps no state of its own unless a test says so.

mod lab;

use kmipkit::protocol::attributes::Name;
use kmipkit::protocol::operations::QueryResponse;
use kmipkit::spec::ProfileName;
use kmipkit_plugin::{Call as Declared, DestroyKind, Support};
use lab::*;

/// A backend that keeps no state: the dates of an object may move it.
fn lab() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

fn tags(attributes: &[Attribute]) -> Vec<Tag> {
    let tags = attributes.iter().map(|attribute| attribute.tag().known());
    tags.map(Option::unwrap).collect()
}

fn audit_line(operation: &str, outcome: &str) -> (String, String, bool, String) {
    let text = str::to_owned;
    (text("lab"), text(operation), true, text(outcome))
}

#[test]
fn an_object_created_in_one_version_is_read_in_the_others_with_its_name() {
    let lab = lab();
    for from in Version::ALL {
        let name = Attribute::Name(Name::new(format!("made in {from}")));
        let id = lab.create_with(from, vec![name.clone()]).unwrap();
        for to in Version::ALL {
            let said = lab.attributes_as("lab", to, &id, &[Tag::Name, Tag::State]);
            let state = Attribute::State(State::PreActive.into());
            assert_eq!(said.unwrap(), [state, name.clone()], "{from} read in {to}");
        }
    }
    lab.settled();
}

#[test]
fn a_new_key_has_what_the_client_gave_and_what_the_server_sets() {
    let lab = lab();
    let before = now();
    let given = vec![
        Attribute::Name(Name::new("a key")),
        Attribute::Comment("of a test".to_owned()),
        Attribute::Sensitive(true),
    ];
    let id = lab.create_with(Version::V2_1, given).unwrap();
    let said = lab.attributes(Version::V2_1, &id);
    let has = |attribute: Attribute| assert!(said.contains(&attribute), "{attribute:?}: {said:?}");
    has(Attribute::UniqueIdentifier(Identifier::Id(id.clone())));
    has(Attribute::ObjectType(ObjectType::SymmetricKey.into()));
    has(Attribute::State(State::PreActive.into()));
    has(Attribute::CryptographicAlgorithm(
        CryptographicAlgorithm::Aes.into(),
    ));
    has(Attribute::CryptographicLength(256));
    has(Attribute::KeyFormatType(KeyFormatType::Raw.into()));
    has(Attribute::Name(Name::new("a key")));
    has(Attribute::Comment("of a test".to_owned()));
    // What a client did not say has the value the specification gives it.
    has(Attribute::Extractable(true));
    has(Attribute::NeverExtractable(false));
    has(Attribute::Sensitive(true));
    has(Attribute::AlwaysSensitive(true));
    has(Attribute::Fresh(true));
    let date = |which: fn(&Attribute) -> Option<i64>| said.iter().find_map(which).unwrap();
    let initial = date(|attribute| match attribute {
        Attribute::InitialDate(date) => Some(*date),
        _ => None,
    });
    assert!((before..=now()).contains(&initial));
    has(Attribute::LastChangeDate(initial));
    has(Attribute::OriginalCreationDate(initial));
    // A date nothing has set is not an attribute with no value: it is not there.
    // Nor is the Digest: the fake backend gives none, and the server never
    // has the key in hand (the software plugin gives one, and the OASIS
    // case SKLC-M-1 asks for it).
    let absent = [
        Tag::ActivationDate,
        Tag::DestroyDate,
        Tag::CompromiseDate,
        Tag::Digest,
    ];
    assert!(tags(&said).iter().all(|tag| !absent.contains(tag)));

    // KMIP 3.0 has no Object Group: it is not told it, and the object
    // keeps it for the others. And only KMIP 3.0 has an Object Class.
    let group = vec![Attribute::ObjectGroup("a group".to_owned())];
    let grouped = lab.create_with(Version::V2_0, group).unwrap();
    let said = |version| tags(&lab.attributes(version, &grouped));
    assert!(said(Version::V2_1).contains(&Tag::ObjectGroup));
    assert!(!said(Version::V3_0).contains(&Tag::ObjectGroup));
    assert!(!said(Version::V2_1).contains(&Tag::ObjectClass));
    assert!(said(Version::V3_0).contains(&Tag::ObjectClass));
    // And its five counters.
    assert_eq!(said(Version::V2_1).len() + 5, said(Version::V3_0).len());
    lab.settled();
}

#[test]
fn get_attributes_answers_the_attributes_that_are_named_and_exist() {
    let lab = lab();
    let id = lab.create().unwrap();
    // The references of the OASIS case SKLC-M-1, and its answer: all of
    // them but the Activation Date, which the key does not have, and here
    // the Digest, which the fake backend does not give.
    let asked = [
        Tag::State,
        Tag::CryptographicUsageMask,
        Tag::UniqueIdentifier,
        Tag::ObjectType,
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::Digest,
        Tag::InitialDate,
        Tag::LastChangeDate,
        Tag::ActivationDate,
    ];
    for version in Version::ALL {
        let said = lab.attributes_as("lab", version, &id, &asked).unwrap();
        let mut said = tags(&said);
        let mut expected = [&asked[..6], &asked[7..9]].concat();
        said.sort_by_key(|tag| tag.value());
        expected.sort_by_key(|tag| tag.value());
        assert_eq!(said, expected);
        // None of those named exists: the identifier alone.
        let none = lab.attributes_as("lab", version, &id, &[Tag::ActivationDate]);
        assert_eq!(none.unwrap(), []);
    }
    assert_eq!(
        lab.audit()[2..],
        vec![audit_line("Get Attributes", "success"); 6]
    );
    lab.settled();
}

#[test]
fn get_attributes_without_an_identifier_reads_the_object_the_batch_left() {
    let lab = lab();
    let version = Version::V2_1;
    let items = vec![
        create_item(version),
        get_attributes_item(version, None, &[Tag::State]),
    ];
    let mut request = RequestMessage::new(version, items);
    for (number, item) in request.batch_items.iter_mut().enumerate() {
        item.unique_batch_item_id = Some(vec![number as u8]);
    }
    let response = lab.ask_as("lab", &request);
    answer_of(&response, 0).unwrap();
    let fields = answer_of(&response, 1).unwrap();
    let said = GetAttributesResponse::decode(&fields, version).unwrap();
    assert_eq!(said.attributes, [Attribute::State(State::PreActive.into())]);
    lab.settled();
}

#[test]
fn an_object_that_is_not_there_or_not_the_clients_is_not_found_and_it_is_written() {
    let lab = lab();
    let id = lab.create().unwrap();
    let not_found = Err(ResultReason::ObjectNotFound);
    assert_eq!(
        lab.attributes_as("other", Version::V2_1, &id, &[]),
        not_found
    );
    assert_eq!(
        lab.attributes_as("lab", Version::V3_0, "no-such", &[]),
        not_found
    );
    let lines = lab.audit();
    let failed = "failed: ObjectNotFound".to_owned();
    let line = |client: &str| {
        (
            client.to_owned(),
            "Get Attributes".to_owned(),
            true,
            failed.clone(),
        )
    };
    assert_eq!(lines[2..], [line("other"), line("lab")]);
    lab.settled();
}

#[test]
fn an_answer_that_does_not_fit_is_refused_and_written_as_refused() {
    let lab = lab();
    let id = lab.create().unwrap();
    let version = Version::V2_1;
    let mut request =
        RequestMessage::new(version, vec![get_attributes_item(version, Some(&id), &[])]);
    request.header.maximum_response_size = Some(300);
    let response = lab.ask_as("lab", &request);
    assert_eq!(answer_of(&response, 0), Err(ResultReason::ResponseTooLarge));
    let last = lab.audit().pop().unwrap();
    assert_eq!(
        last,
        audit_line("Get Attributes", "failed: ResponseTooLarge")
    );
    lab.settled();
}

#[test]
fn create_refuses_what_breaks_the_rules_of_an_attribute_and_makes_nothing() {
    let lab = lab();
    let refused = |more: Vec<Attribute>| lab.create_with(Version::V2_1, more).unwrap_err();
    let twice = vec![
        Attribute::Comment("a".into()),
        Attribute::Comment("b".into()),
    ];
    assert_eq!(refused(twice), ResultReason::AttributeSingleValued);
    let of_the_server = vec![Attribute::InitialDate(5)];
    assert_eq!(refused(of_the_server), ResultReason::AttributeReadOnly);
    let not_kept = vec![Attribute::Pkcs12FriendlyName("a".into())];
    assert_eq!(refused(not_kept), ResultReason::UnsupportedAttribute);
    let not_held = vec![Attribute::Comment("a\0b".into())];
    assert_eq!(refused(not_held), ResultReason::InvalidAttributeValue);
    assert!(lab.keys().is_empty() && lab.objects().is_empty() && lab.rows().is_empty());
    // Each has its line, with no object: none was made.
    let lines: Vec<_> = lab
        .audit()
        .into_iter()
        .map(|line| (line.2, line.3))
        .collect();
    let line = |reason: &str| (false, format!("failed: {reason}"));
    assert_eq!(
        lines,
        [
            line("AttributeSingleValued"),
            line("AttributeReadOnly"),
            line("UnsupportedAttribute"),
            line("InvalidAttributeValue"),
        ]
    );
    lab.settled();
}

#[test]
fn an_activation_date_that_has_come_makes_the_key_active_at_once() {
    let lab = lab();
    // KMIP 2.1, section 4.57: "the state immediately transitions from
    // Pre-Active to Active", and the date is "the value specified in the
    // request".
    let then = now() - 3600;
    let id = lab.create_with(Version::V2_1, vec![Attribute::ActivationDate(then)]);
    let id = id.unwrap();
    assert_eq!(lab.state(&id), State::Active);
    let said = lab.attributes_as("lab", Version::V2_1, &id, &[Tag::ActivationDate]);
    assert_eq!(said.unwrap(), [Attribute::ActivationDate(then)]);
    // Section 6.1.15: a key in use is not destroyed.
    assert_eq!(lab.destroy(&id), Err(ResultReason::WrongKeyLifecycleState));
    assert_eq!(lab.keys(), [Some(id)]);

    // One that has not come leaves it as it was made.
    let later = vec![Attribute::ActivationDate(now() + 3600)];
    let waiting = lab.create_with(Version::V3_0, later).unwrap();
    assert_eq!(lab.state_in(Version::V3_0, &waiting), State::PreActive);
    lab.destroy(&waiting).unwrap();
    // The catalogue holds the state the last operation left.
    let left: Vec<_> = lab.objects().into_iter().map(|object| object.1).collect();
    assert_eq!(left, [State::PreActive, State::Destroyed]);
    lab.settled();
}

#[test]
fn a_deactivation_date_that_has_come_deactivates_an_active_key_and_it_can_be_destroyed() {
    let lab = lab();
    let dates = |activation: i64, deactivation: i64| {
        vec![
            Attribute::ActivationDate(now() + activation),
            Attribute::DeactivationDate(now() + deactivation),
        ]
    };
    let id = lab.create_with(Version::V2_0, dates(-20, -10)).unwrap();
    assert_eq!(lab.state(&id), State::Deactivated);
    let before = now();
    lab.destroy(&id).unwrap();
    assert_eq!(lab.state(&id), State::Destroyed);
    // KMIP 2.1, sections 4.20 and 4.29: the dates a Destroy sets.
    let said = lab.attributes_as(
        "lab",
        Version::V2_1,
        &id,
        &[Tag::DestroyDate, Tag::LastChangeDate],
    );
    let [
        Attribute::LastChangeDate(changed),
        Attribute::DestroyDate(destroyed),
    ] = said.unwrap()[..]
    else {
        panic!("the two dates")
    };
    assert!(changed == destroyed && (before..=now()).contains(&destroyed));
    // What is destroyed is destroyed once (section 11.46, Object Destroyed).
    assert_eq!(lab.destroy(&id), Err(ResultReason::ObjectDestroyed));

    // A key that was never active is not deactivated by a date.
    let never = lab.create_with(Version::V2_1, dates(3600, -10)).unwrap();
    assert_eq!(lab.state(&never), State::PreActive);
    lab.destroy(&never).unwrap();
    lab.settled();
}

#[test]
fn the_protect_stop_date_deactivates_in_3_0_alone() {
    let lab = lab();
    let dates = vec![
        Attribute::ActivationDate(now() - 20),
        Attribute::ProtectStopDate(now() - 10),
    ];
    let id = lab.create_with(Version::V2_1, dates).unwrap();
    // KMIP 3.0, section 4.67: "The object's Protect Stop Date is reached".
    // KMIP 2.0 (4.50) and 2.1 (4.57) have no such transition.
    assert_eq!(lab.state_in(Version::V2_0, &id), State::Active);
    assert_eq!(lab.state_in(Version::V2_1, &id), State::Active);
    assert_eq!(lab.state_in(Version::V3_0, &id), State::Deactivated);
    assert_eq!(lab.destroy(&id), Err(ResultReason::WrongKeyLifecycleState));
    let version = Version::V3_0;
    lab.one("lab", version, destroy_item(version, Some(&id)))
        .unwrap();
    lab.settled();
}

#[test]
fn a_backend_with_states_of_its_own_gets_no_date_that_moves_them() {
    // The fake keeps State, and nothing tells it that a date has come.
    let lab = Lab::new();
    // An Activation Date that has come is told with the creation, and with
    // it these are refused all the same (`tests/states.rs`).
    let come = Attribute::ActivationDate(5);
    for dates in [
        vec![Attribute::ActivationDate(now() + 3600)],
        vec![come.clone(), Attribute::DeactivationDate(5)],
        vec![come.clone(), Attribute::DeactivationDate(now() + 3600)],
        vec![come, Attribute::ProtectStopDate(5)],
    ] {
        let refused = lab.create_with(Version::V2_1, dates);
        assert_eq!(refused, Err(ResultReason::FeatureNotSupported));
    }
    assert!(lab.keys().is_empty() && lab.rows().is_empty());
    // Any other attribute is kept as with any backend.
    let id = lab.create_with(Version::V2_1, vec![Attribute::Name(Name::new("a"))]);
    assert_eq!(lab.state(&id.unwrap()), State::PreActive);
    lab.settled();
}

/// *Query Profiles* is worked out from what the backend does: the profile goes
/// with the operation it needs.
#[test]
fn query_says_the_profiles_the_backend_lets() {
    use ProfileName as P;
    let said = |change: &dyn Fn(&mut Capabilities)| {
        let lab = Lab::declaring(|capabilities| {
            capabilities.keeps.clear();
            capabilities.supports = [
                Declared::CreateKey,
                Declared::ImportKey,
                Declared::ExportKey,
                Declared::Crypt,
                Declared::CreateKeyPair,
                Declared::Sign,
                Declared::Verify,
                Declared::Mac,
                Declared::VerifyMac,
            ]
            .map(Support::new)
            .to_vec();
            change(capabilities);
        });
        let query = QueryRequest {
            query_functions: vec![QueryFunction::QueryProfiles.into()],
            ..QueryRequest::default()
        };
        let said = [Version::V2_0, Version::V2_1, Version::V3_0].map(|version| {
            let item = RequestBatchItem::new(Operation::Query, query.encode(version).unwrap());
            let fields = lab.one("lab", version, item).unwrap();
            let answer = QueryResponse::decode(&fields, version).unwrap();
            let names = answer.profile_information.into_iter();
            names
                .map(|one| one.profile_name.known().unwrap())
                .step_by(2)
                .collect::<Vec<_>>()
        });
        assert!(said[0] == said[1] && said[1] == said[2]);
        said[0].clone()
    };
    let without = |call| {
        move |capabilities: &mut Capabilities| {
            capabilities.supports.retain(|support| support.call != call);
        }
    };
    let (symmetric, foundry) = (P::SymmetricKeyLifecycleServer, P::SymmetricKeyFoundryServer);
    let (pairs, crypt) = (P::AsymmetricKeyLifecycleServer, P::BasicCryptographicServer);
    let (random, advanced) = (P::RngCryptographicServer, P::AdvancedCryptographicServer);
    let baseline = P::BaselineServer;
    assert_eq!(
        said(&|_| ()),
        [baseline, symmetric, foundry, pairs, crypt, random, advanced]
    );
    // *Encrypt* and *Decrypt*, *Create*, and *Destroy*, which all need.
    let gone = said(&without(Declared::Crypt));
    assert_eq!(gone, [baseline, symmetric, foundry, pairs, random]);
    let gone = said(&without(Declared::CreateKey));
    assert_eq!(gone, [baseline, pairs, crypt, random, advanced]);
    let gone = said(&|capabilities| capabilities.destroy = DestroyKind::Scheduled);
    assert_eq!(gone, []);
}

/// Who has all the parts of a key has the key: the parts are not made, joined nor kept, and nothing
/// is left of having asked (decision 0120).
#[test]
fn a_key_is_not_split_nor_joined() {
    use kmipkit::protocol::objects::{KeyBlock, SplitKey};
    use kmipkit::protocol::operations::{CreateSplitKeyRequest, JoinSplitKeyRequest};
    use kmipkit::spec::SplitKeyMethod;
    let lab = lab();
    let length = Attribute::CryptographicLength(256);
    let algorithm = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into());
    let mask = Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
    let part = KeyBlock::new(KeyFormatType::Raw, vec![7; 32])
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .cryptographic_length(256);
    let part = ManagedObject::SplitKey(SplitKey {
        split_key_parts: 2,
        key_part_identifier: 1,
        split_key_threshold: 2,
        split_key_method: SplitKeyMethod::Xor.into(),
        prime_field_size: None,
        key_block: part,
    });
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        let create = CreateSplitKeyRequest {
            object_type: ObjectType::SplitKey.into(),
            unique_identifier: None,
            split_key_parts: 2,
            split_key_threshold: 2,
            split_key_method: SplitKeyMethod::Xor.into(),
            prime_field_size: None,
            attributes: vec![algorithm.clone(), length.clone(), mask.clone()],
            protection_storage_masks: None,
        };
        let join = JoinSplitKeyRequest {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifiers: ["one", "other"]
                .map(|id| Identifier::Id(id.into()))
                .to_vec(),
            secret_data_type: None,
            attributes: None,
            protection_storage_masks: None,
        };
        for (operation, payload) in [
            (Operation::CreateSplitKey, create.encode(version).unwrap()),
            (Operation::JoinSplitKey, join.encode(version).unwrap()),
        ] {
            let item = RequestBatchItem::new(operation, payload);
            let answer = lab.one("lab", version, item).map(drop);
            assert_eq!(answer, Err(ResultReason::OperationNotSupported));
        }
        let kept = lab.register(version, &part, vec![mask.clone()]);
        assert!(kept.is_err(), "{version}");
    }
    assert!(lab.objects().is_empty() && lab.keys().is_empty());
}
