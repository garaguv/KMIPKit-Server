//! The attributes of an object, one at a time, through the door: *Add
//! Attribute*, *Modify Attribute*, *Set Attribute*, *Adjust Attribute*,
//! *Delete Attribute*, *Get Attribute List* and *Check* (decision 0022).
//!
//! What each does to the attributes, rule by rule, is tested where it is
//! decided (`core/attributes/change.rs`). Here: that a client is answered
//! as each version says, that the catalogue and the audit trail have it,
//! and what the server gives every object.

mod lab;

use kmipkit::protocol::attributes::{
    ApplicationSpecificInformation, Name, RngParameters, UsageLimits, VendorAttribute,
};
use kmipkit::protocol::objects::Certificate;
use kmipkit::protocol::operations::ReKeyRequest;
use kmipkit::spec::{
    BatchErrorContinuationOption, CertificateType, ObjectClass, ProtectionStorageMask,
    RngAlgorithm, UsageLimitsUnit,
};
use lab::makings::{of_key, pair, pair_with, registered_with};
use lab::*;

/// A backend that keeps no state: the dates of an object may move it.
fn lab() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

fn vendor(name: &str, value: &str) -> Attribute {
    Attribute::Vendor(VendorAttribute {
        vendor_identification: "x".to_owned(),
        attribute_name: name.to_owned(),
        attribute_value: Some(ttlv::Value::TextString(value.to_owned())),
    })
}

fn named(name: &str) -> AttributeReference {
    AttributeReference::Vendor {
        vendor_identification: "x".to_owned(),
        attribute_name: name.to_owned(),
    }
}

fn generator(algorithm: RngAlgorithm) -> Attribute {
    Attribute::RandomNumberGenerator(RngParameters {
        rng_algorithm: algorithm.into(),
        cryptographic_algorithm: None,
        cryptographic_length: None,
        hashing_algorithm: None,
        drbg_algorithm: None,
        recommended_curve: None,
        fips186_variation: None,
        prediction_resistance: None,
    })
}

fn certificate() -> ManagedObject {
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::x509::{X509, X509NameBuilder};

    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let name = X509NameBuilder::new().unwrap().build();
    let mut builder = X509::builder().unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    let day = |after| openssl::asn1::Asn1Time::days_from_now(after).unwrap();
    builder.set_not_before(&day(0)).unwrap();
    builder.set_not_after(&day(1)).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    let der = builder.build().to_der().unwrap();
    ManagedObject::Certificate(Certificate::new(CertificateType::X509, der))
}

/// The values an object has of the attribute with this tag.
fn values(lab: &Lab, version: Version, id: &str, tag: Tag) -> Vec<Attribute> {
    let all = lab.attributes(version, id).into_iter();
    all.filter(|attribute| attribute.tag() == tag).collect()
}

#[test]
fn every_object_has_what_the_server_gives_it() {
    let lab = lab();
    let id = lab.create().unwrap();
    let has = |version, attribute: &Attribute| lab.attributes(version, &id).contains(attribute);
    // KMIP 2.1, sections 4.30, 4.44 and 4.46; the fake backend declares
    // that it protects its keys in software.
    let software = Attribute::ProtectionStorageMask(ProtectionStorageMask::SOFTWARE);
    let unknown = generator(RngAlgorithm::Unspecified);
    for version in Version::ALL {
        assert!(has(version, &Attribute::LeaseTime(3600)), "{version}");
        assert!(has(version, &software), "{version}");
        assert!(has(version, &unknown), "{version}");
    }
    // KMIP 3.0, section 4.40: what 2.x has no name for.
    let class = Attribute::ObjectClass(ObjectClass::User.into());
    assert!(has(Version::V3_0, &class) && !has(Version::V2_1, &class));

    // In a Create the generator is the server's to say: the one that
    // says nothing is the only one a client may ask for.
    let asked = |algorithm| lab.create_with(Version::V2_1, vec![generator(algorithm)]);
    assert_eq!(
        asked(RngAlgorithm::Drbg).unwrap_err(),
        ResultReason::FeatureNotSupported
    );
    let same = asked(RngAlgorithm::Unspecified).unwrap();
    let said = values(&lab, Version::V2_1, &same, Tag::RandomNumberGenerator);
    assert_eq!(said, [unknown]);

    // What the catalogue keeps whole has no generator until its client
    // says one, once: "it SHALL NOT be deleted or updated".
    let kept_whole = lab.register(Version::V2_1, &certificate(), vec![]).unwrap();
    let said = |tag| values(&lab, Version::V2_1, &kept_whole, tag);
    assert_eq!(said(Tag::ProtectionStorageMask), [software]);
    assert_eq!(said(Tag::RandomNumberGenerator), []);
    let drbg = || generator(RngAlgorithm::Drbg);
    lab.change(&kept_whole, Change::Add(drbg())).unwrap();
    assert_eq!(said(Tag::RandomNumberGenerator), [drbg()]);
    let again = lab.change(&kept_whole, Change::Add(drbg()));
    assert_eq!(again, Err(ResultReason::AttributeSingleValued));
    let changed = lab.change(
        &kept_whole,
        Change::Modify(None, generator(RngAlgorithm::Nrbg)),
    );
    assert_eq!(changed, Err(ResultReason::AttributeReadOnly));
    let deleted = lab.change(&kept_whole, Change::Delete(Some(drbg()), None));
    assert_eq!(deleted, Err(ResultReason::AttributeReadOnly));
    lab.settled();
}

#[test]
fn an_attribute_is_added_changed_and_deleted_in_every_version() {
    let lab = lab();
    for version in Version::ALL {
        let id = lab.create_as("lab", version).unwrap();
        let change = |change| lab.change_as("lab", version, &id, change);
        let said = || values(&lab, version, &id, Tag::Attribute);
        // As the test cases SKFF-M-9 to 12 do.
        change(Change::Add(vendor("attribute1", "Value1"))).unwrap();
        change(Change::Add(vendor("attribute2", "Value2"))).unwrap();
        assert_eq!(
            said(),
            [
                vendor("attribute1", "Value1"),
                vendor("attribute2", "Value2")
            ]
        );
        change(Change::Modify(None, vendor("attribute1", "Modified"))).unwrap();
        change(Change::Delete(None, Some(named("attribute2")))).unwrap();
        assert_eq!(said(), [vendor("attribute1", "Modified")]);
        change(Change::Set(vendor("attribute1", "Set"))).unwrap();
        assert_eq!(said(), [vendor("attribute1", "Set")]);
        // And as BL-M-5 does: a second value of what has one.
        let described = || Change::Add(Attribute::Description("a key".to_owned()));
        change(described()).unwrap();
        assert_eq!(
            change(described()),
            Err(ResultReason::AttributeSingleValued)
        );
        // A number is adjusted.
        let period = || Tag::ProtectionPeriod.into();
        let by = Some(AdjustmentValue::Interval(60));
        change(Change::Adjust(period(), AdjustmentType::Increment, by)).unwrap();
        change(Change::Adjust(period(), AdjustmentType::Decrement, None)).unwrap();
        assert_eq!(
            values(&lab, version, &id, Tag::ProtectionPeriod),
            [Attribute::ProtectionPeriod(59)]
        );
    }
    lab.settled();
}

#[test]
fn a_change_is_written_with_its_date_and_in_the_audit_trail() {
    let lab = lab();
    let id = lab.create().unwrap();
    let last = || match values(&lab, Version::V2_1, &id, Tag::LastChangeDate)[..] {
        [Attribute::LastChangeDate(date)] => date,
        ref other => panic!("{other:?}"),
    };
    let before = last();
    std::thread::sleep(Duration::from_millis(1100));
    lab.change(&id, Change::Add(Attribute::Comment("a".to_owned())))
        .unwrap();
    assert!(last() > before);
    let refused = lab.change(&id, Change::Add(Attribute::Comment("b".to_owned())));
    assert_eq!(refused, Err(ResultReason::AttributeSingleValued));
    let lines = lab.audit();
    let line = |operation: &str, outcome: &str| {
        let text = str::to_owned;
        (text("lab"), text(operation), true, text(outcome))
    };
    assert!(
        lines.contains(&line("Add Attribute", "success")),
        "{lines:?}"
    );
    let failed = line("Add Attribute", "failed: AttributeSingleValued");
    assert!(lines.contains(&failed), "{lines:?}");

    // Another client does not see the object: it is not there for it.
    let theirs = lab.change_as("other", Version::V2_1, &id, Change::Add(vendor("a", "b")));
    assert_eq!(theirs, Err(ResultReason::ObjectNotFound));
    assert_eq!(values(&lab, Version::V2_1, &id, Tag::Attribute), []);
    lab.settled();
}

#[test]
fn what_is_read_only_is_refused_with_the_reason_of_the_operation() {
    let lab = lab();
    let id = lab.register(Version::V2_1, &certificate(), vec![]).unwrap();
    // The test cases BL-M-10: the length of a certificate is the
    // server's to say.
    let length = || Attribute::CertificateLength(123);
    assert_eq!(
        lab.change(&id, Change::Modify(None, length())),
        Err(ResultReason::AttributeReadOnly)
    );
    assert_eq!(
        lab.change(&id, Change::Set(length())),
        Err(ResultReason::ReadOnlyAttribute)
    );
    assert_eq!(
        lab.change(&id, Change::Add(Attribute::LeaseTime(5))),
        Err(ResultReason::ReadOnlyAttribute)
    );
    assert_eq!(
        lab.change(&id, Change::Delete(None, Some(Tag::State.into()))),
        Err(ResultReason::AttributeReadOnly)
    );
    lab.settled();
}

#[test]
fn a_date_of_the_state_is_changed_only_while_the_state_allows_it() {
    let lab = lab();
    let id = lab.create().unwrap();
    // A date that has come: the key is active from then on.
    let long_ago = Change::Add(Attribute::ActivationDate(1_000_000));
    lab.change(&id, long_ago).unwrap();
    assert_eq!(lab.state(&id), State::Active);
    // The test cases SKLC-M-3: "only while in Pre-Active state". Each
    // version in its own words (the door, `spoken`).
    let moved = |version| {
        let change = Change::Modify(None, Attribute::ActivationDate(now()));
        lab.change_as("lab", version, &id, change)
    };
    assert_eq!(
        moved(Version::V2_1),
        Err(ResultReason::WrongKeyLifecycleState)
    );
    assert_eq!(
        moved(Version::V3_0),
        Err(ResultReason::WrongKeyLifecycleState)
    );
    assert_eq!(moved(Version::V2_0), Err(ResultReason::PermissionDenied));
    // "only while in Pre-Active or Active state": and it deactivates.
    let ended = Change::Set(Attribute::DeactivationDate(1_000_001));
    lab.change(&id, ended).unwrap();
    assert_eq!(lab.state(&id), State::Deactivated);
    let again = Change::Set(Attribute::DeactivationDate(now() + 60));
    assert_eq!(
        lab.change(&id, again),
        Err(ResultReason::WrongKeyLifecycleState)
    );
    lab.settled();
}

#[test]
fn a_backend_with_states_of_its_own_gets_no_date_by_a_change_either() {
    // The fake keeps State.
    let lab = Lab::new();
    let id = lab.create().unwrap();
    let dated = Change::Add(Attribute::ActivationDate(1_000_000));
    assert_eq!(
        lab.change(&id, dated),
        Err(ResultReason::FeatureNotSupported)
    );
    assert_eq!(lab.state(&id), State::PreActive);
    // An object the catalogue keeps whole is no business of the backend.
    let whole = lab.register(Version::V2_1, &certificate(), vec![]).unwrap();
    let dated = Change::Add(Attribute::ActivationDate(1_000_000));
    lab.change(&whole, dated).unwrap();
    assert_eq!(lab.state(&whole), State::Active);
    lab.settled();
}

#[test]
fn a_change_without_an_identifier_is_of_the_object_the_batch_left() {
    let lab = lab();
    let version = Version::V2_1;
    let items = vec![
        create_item(version),
        Change::Add(vendor("a", "b")).item(version, None),
        get_attributes_item(version, None, &[]),
    ];
    let response = lab.ask_as("lab", &batch(version, items));
    let said = answer_of(&response, 2).unwrap();
    let said = GetAttributesResponse::decode(&said, version).unwrap();
    assert!(said.attributes.contains(&vendor("a", "b")));
    // With no batch before it there is no object.
    let alone = lab.one(
        "lab",
        version,
        Change::Add(vendor("a", "b")).item(version, None),
    );
    assert_eq!(alone, Err(ResultReason::InvalidField));
    lab.settled();
}

#[test]
fn what_an_item_leaves_to_those_that_follow_is_as_its_version_says() {
    let lab = lab();
    let there = lab.create().unwrap();
    // A new object, then one that was there is read, then the one the
    // batch left: whether it is the new one, and whether the one read.
    let left = |version: Version| {
        // KMIP 3.0 names the object the batch left; before, no name does.
        let placeholder = kmipkit::spec::UniqueIdentifier::IdPlaceholder;
        let unnamed = GetAttributesRequest {
            unique_identifier: (version == Version::V3_0)
                .then(|| Identifier::Placeholder(placeholder.into())),
            attribute_references: vec![Tag::State.into()],
        };
        let items = vec![
            create_item(version),
            get_attributes_item(version, Some(&there), &[Tag::State]),
            RequestBatchItem::new(Operation::GetAttributes, unnamed.encode(version).unwrap()),
        ];
        let request = match version {
            Version::V3_0 => RequestMessage::new(version, items),
            _ => batch(version, items),
        };
        let response = lab.ask_as("lab", &request);
        let made = answer_of(&response, 0).unwrap();
        let made = CreateResponse::decode(&made, version).unwrap();
        let read = answer_of(&response, 2).unwrap();
        let read = GetAttributesResponse::decode(&read, version).unwrap();
        (
            read.unique_identifier == made.unique_identifier,
            read.unique_identifier == Identifier::Id(there.clone()),
        )
    };
    // KMIP 2.0 and 2.1, section 6.1: the ID Placeholder is of what makes
    // or finds an object, and is held "until a subsequent operation in
    // the batch causes the ID Placeholder to be replaced". A Destroy with
    // no identifier after these would destroy the new key, not the other.
    assert_eq!(left(Version::V2_0), (true, false));
    assert_eq!(left(Version::V2_1), (true, false));
    // KMIP 3.0, section 6.1: it is of "any operations that successfully
    // completes and returns a Unique Identifier".
    assert_eq!(left(Version::V3_0), (false, true));
    lab.settled();
}

#[test]
fn get_attribute_list_names_each_attribute_once() {
    let lab = lab();
    let names = vec![
        Attribute::Name(Name::new("one")),
        Attribute::Name(Name::new("two")),
    ];
    let id = lab.create_with(Version::V2_1, names).unwrap();
    lab.change(&id, Change::Add(vendor("colour", "blue")))
        .unwrap();
    for version in Version::ALL {
        let listed = lab.list(version, &id).unwrap();
        let has = |tag: Tag| {
            listed
                .iter()
                .filter(|listed| **listed == tag.into())
                .count()
        };
        for tag in [Tag::UniqueIdentifier, Tag::State, Tag::Name, Tag::LeaseTime] {
            assert_eq!(has(tag), 1, "{tag:?} in {version}");
        }
        assert!(listed.contains(&named("colour")));
        // What *Get Attributes* says, and nothing else.
        let said = lab.attributes(version, &id);
        let said = |listed: &AttributeReference| match listed {
            AttributeReference::Standard(tag) => said.iter().any(|said| said.tag() == *tag),
            AttributeReference::Vendor { .. } => true,
        };
        assert!(listed.iter().all(said), "{version}: {listed:?}");
        assert_eq!(has(Tag::ObjectClass), usize::from(version == Version::V3_0));
    }
    assert_eq!(
        lab.list(Version::V2_1, "no such object"),
        Err(ResultReason::ObjectNotFound)
    );
    lab.settled();
}

/// Through the door, in each version: what does not fit, what is no number and
/// what is not the client's leave the object as it was.
#[test]
fn an_adjustment_that_cannot_be_leaves_the_object_as_it_was() {
    let lab = lab();
    for version in Version::ALL {
        let more = vec![
            Attribute::ProtectionPeriod(u32::MAX - 1),
            Attribute::Comment("a text".to_owned()),
        ];
        let id = lab.create_with(version, more).unwrap();
        let adjust = |tag: Tag, how, by| {
            lab.change_as("lab", version, &id, Change::Adjust(tag.into(), how, by))
        };
        let (up, down) = (AdjustmentType::Increment, AdjustmentType::Decrement);
        let before = lab.stored(&id);
        let by = Some(AdjustmentValue::Interval(2));
        for (tag, how, by, reason) in [
            (Tag::ProtectionPeriod, up, by, ResultReason::NumericRange),
            (Tag::Comment, up, None, ResultReason::InvalidDataType),
            (
                Tag::InitialDate,
                down,
                None,
                ResultReason::ReadOnlyAttribute,
            ),
            (
                Tag::CryptographicLength,
                down,
                None,
                ResultReason::ReadOnlyAttribute,
            ),
            (Tag::LeaseTime, up, None, ResultReason::ReadOnlyAttribute),
        ] {
            assert_eq!(adjust(tag, how, by), Err(reason), "{version}: {tag:?}");
            assert_eq!(lab.stored(&id), before, "{version}: {tag:?}");
        }
        adjust(Tag::ProtectionPeriod, up, None).unwrap();
        let has = lab.attributes(version, &id);
        assert!(has.contains(&Attribute::ProtectionPeriod(u32::MAX)));
    }
    lab.settled();
}

#[test]
fn check_says_whether_the_object_may_be_used_so() {
    let lab = lab();
    let version = Version::V2_1;
    let limits = Attribute::UsageLimits(UsageLimits {
        total: 10,
        count: None,
        unit: UsageLimitsUnit::Object.into(),
    });
    // Its mask is Encrypt and Decrypt.
    let id = lab.create_with(version, vec![limits]).unwrap();
    lab.check(&id, CryptographicUsageMask::ENCRYPT).unwrap();
    lab.check(
        &id,
        CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
    )
    .unwrap();
    assert_eq!(
        lab.check(
            &id,
            CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::SIGN
        ),
        Err(ResultReason::IncompatibleCryptographicUsageMask)
    );
    let check = |id: &str, count: Option<i64>, lease: Option<u32>| {
        let request = CheckRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            usage_limits_count: count,
            cryptographic_usage_mask: None,
            lease_time: lease,
        };
        let item = RequestBatchItem::new(Operation::Check, request.encode(version).unwrap());
        lab.one("lab", version, item).map(drop)
    };
    assert_eq!(check(&id, Some(10), Some(3600)), Ok(()));
    assert_eq!(
        check(&id, Some(11), None),
        Err(ResultReason::UsageLimitExceeded)
    );
    assert_eq!(
        check(&id, None, Some(3601)),
        Err(ResultReason::PermissionDenied)
    );
    assert_eq!(
        check("no such object", None, None),
        Err(ResultReason::ObjectNotFound)
    );
    // An object without a mask has none to check.
    let whole = lab.register(version, &certificate(), vec![]).unwrap();
    assert_eq!(
        lab.check(&whole, CryptographicUsageMask::VERIFY),
        Err(ResultReason::IllegalObjectType)
    );
    assert_eq!(check(&whole, Some(1_000_000), None), Ok(()));

    // A Check that passes leaves to the items that follow the object it
    // found there, and one that fails "empties the ID Placeholder".
    let batch = |mask| {
        let items = vec![
            create_item(version),
            check_item(version, None, Some(mask)),
            get_attributes_item(version, None, &[Tag::State]),
        ];
        let mut request = batch(version, items);
        let on_error = BatchErrorContinuationOption::Continue;
        request.header.batch_error_continuation_option = Some(on_error.into());
        let response = lab.ask_as("lab", &request);
        answer_of(&response, 2).map(drop)
    };
    assert_eq!(batch(CryptographicUsageMask::DECRYPT), Ok(()));
    assert_eq!(
        batch(CryptographicUsageMask::SIGN),
        Err(ResultReason::InvalidField)
    );
    let lines = lab.audit();
    let failed = "failed: IncompatibleCryptographicUsageMask".to_owned();
    assert!(
        lines
            .iter()
            .any(|line| line.1 == "Check" && line.2 && line.3 == failed)
    );
    lab.settled();
}

#[test]
fn a_name_is_of_one_object_whoever_asks() {
    let lab = lab();
    let name = |text: &str| Attribute::Name(Name::new(text));
    let version = Version::V2_1;
    let first = lab
        .create_with(version, vec![name("a"), name("b")])
        .unwrap();
    let taken = Err::<(), _>(ResultReason::NonUniqueNameAttribute);
    let made = |more: Vec<Attribute>| lab.create_with(version, more).map(drop);

    // No second object is made with it, by its owner or by another, and
    // nothing is left of the attempt: no key and no object.
    assert_eq!(made(vec![name("a")]), taken);
    let theirs = create_with(version, [key_attributes(), vec![name("b")]].concat());
    assert_eq!(lab.one("other", version, theirs).map(drop), taken);
    let twice = vec![name("c"), name("c")];
    assert_eq!(made(twice), taken);
    let registered = lab.register(version, &certificate(), vec![name("a")]);
    assert_eq!(registered.map(drop), taken);
    assert_eq!((lab.keys().len(), lab.objects().len()), (1, 1));

    // Nor is it given to an object that exists: not even to the one that
    // has it, as the test cases BL-M-8 expect.
    let second = lab.create_with(version, vec![name("c")]).unwrap();
    assert_eq!(lab.change(&second, Change::Add(name("a"))), taken);
    assert_eq!(lab.change(&first, Change::Add(name("a"))), taken);
    assert_eq!(lab.change(&second, Change::Modify(None, name("b"))), taken);
    assert_eq!(lab.change(&second, Change::Set(name("b"))), taken);
    assert_eq!(values(&lab, version, &second, Tag::Name), [name("c")]);
    let refused = "failed: NonUniqueNameAttribute".to_owned();
    let lines = lab.audit();
    let written = |operation: &str| {
        let of_it =
            |line: &&(String, String, bool, String)| line.1 == operation && line.3 == refused;
        lines.iter().filter(of_it).count()
    };
    assert_eq!(
        (
            written("Create"),
            written("Register"),
            written("Add Attribute")
        ),
        (3, 1, 2)
    );

    // A name that is left is free, and so are those of an object that is
    // destroyed, which keeps them.
    lab.change(&first, Change::Delete(Some(name("b")), None))
        .unwrap();
    lab.change(&second, Change::Add(name("b"))).unwrap();
    lab.destroy(&first).unwrap();
    assert_eq!(values(&lab, version, &first, Tag::Name), [name("a")]);
    lab.change(&second, Change::Modify(Some(name("c")), name("a")))
        .unwrap();
    assert!(values(&lab, version, &second, Tag::Name).contains(&name("a")));
    lab.settled();
}

/// What the server logged as a warning or an error, for a test to say
/// when it fails: the answer of a client never has the cause.
struct Logged(std::sync::Mutex<Vec<String>>);

static LOGGED: Logged = Logged(std::sync::Mutex::new(Vec::new()));

impl log::Log for Logged {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            let mut logged = self.0.lock().unwrap();
            logged.push(format!("{} {}", record.level(), record.args()));
        }
    }

    fn flush(&self) {}
}

#[test]
fn of_two_requests_that_take_a_name_at_once_one_is_refused() {
    if log::set_logger(&LOGGED).is_ok() {
        log::set_max_level(log::LevelFilter::Warn);
    }
    let lab = lab();
    let version = Version::V2_1;
    let name = |text: &str| Attribute::Name(Name::new(text));
    // By the catalogue, not by a look before the write: whichever of the
    // two the loser met.
    let raced = |ask: &(dyn Fn(usize) -> Answer<()> + Sync)| {
        let barrier = std::sync::Barrier::new(2);
        let outcomes: Vec<Answer<()>> = std::thread::scope(|scope| {
            let racers: Vec<_> = (0..2)
                .map(|racer| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        ask(racer)
                    })
                })
                .collect();
            racers
                .into_iter()
                .map(|racer| racer.join().unwrap())
                .collect()
        });
        let refused = Err(ResultReason::NonUniqueNameAttribute);
        assert!(
            outcomes == [Ok(()), refused] || outcomes == [refused, Ok(())],
            "{outcomes:?}: the audit trail {:?}, the journal {:?}, the log {:?}",
            lab.audit().iter().rev().take(6).collect::<Vec<_>>(),
            lab.rows().iter().rev().take(3).collect::<Vec<_>>(),
            LOGGED.0.lock().unwrap()
        );
    };
    for round in 0..6 {
        // Two objects that exist are given the name.
        let ids = [lab.create().unwrap(), lab.create().unwrap()];
        let added = format!("added {round}");
        raced(&|racer| lab.change(&ids[racer], Change::Add(name(&added))));
        // Two objects are made with it: the key of the one that loses is
        // not left in the backend, which `settled` looks at.
        let made = format!("made {round}");
        raced(&|_| lab.create_with(version, vec![name(&made)]).map(drop));
    }
    assert_eq!(lab.objects().len(), 6 * 3);
    lab.settled();
}

// --- An attribute the backend keeps (decision 0023) ---------------------------

/// What the backend of [`Lab::keeping`] has as the description of a key.
fn there(lab: &Lab, id: &str) -> Option<String> {
    let descriptions = lab.descriptions.as_ref().unwrap().lock().unwrap();
    descriptions.get(id).cloned()
}

/// What the catalogue has, read as it is kept: no operation between.
fn here(lab: &Lab, id: &str) -> Option<String> {
    let sql = format!(
        "SELECT text_key FROM attributes WHERE name = 'Description' AND object_id = '{id}'"
    );
    let rows = lab.catalogue.client().query(&sql, &[]).unwrap();
    rows.first().map(|row| row.get(0))
}

fn described(text: &str) -> Attribute {
    Attribute::Description(text.to_owned())
}

fn open(phases: &[String]) -> usize {
    phases.iter().filter(|phase| *phase == "open").count()
}

/// The writes of a change that goes to the backend, as those of a change
/// of state (`tests/states.rs`): the intention and its commit, and then
/// the object, the line, the end of the row, what is told to who listens
/// and their commit.
const INTENTION: std::ops::RangeInclusive<u64> = 1..=4;
const RESULT: std::ops::RangeInclusive<u64> = 5..=9;

#[test]
fn an_attribute_the_backend_keeps_is_changed_there_first() {
    let lab = Lab::keeping();
    let id = lab.create().unwrap();
    lab.change(&id, Change::Add(described("one"))).unwrap();
    assert_eq!(
        (there(&lab, &id), here(&lab, &id)),
        (Some("one".into()), Some("one".into()))
    );
    assert_eq!(lab.rows().last().unwrap().1, "done");
    lab.change(&id, Change::Modify(None, described("two")))
        .unwrap();
    lab.change(&id, Change::Set(described("three"))).unwrap();
    assert_eq!(
        (there(&lab, &id), here(&lab, &id)),
        (Some("three".into()), Some("three".into()))
    );

    // The rules are those of any change, and are looked at before the
    // backend is called.
    let again = lab.change(&id, Change::Add(described("four")));
    assert_eq!(again, Err(ResultReason::AttributeSingleValued));
    // What the backend refuses is not changed: not the value, not the
    // date of the last change.
    let changed = values(&lab, Version::V2_1, &id, Tag::LastChangeDate);
    let refused = lab.change(&id, Change::Set(described("no")));
    assert_eq!(refused, Err(ResultReason::PermissionDenied));
    assert_eq!(
        (there(&lab, &id), here(&lab, &id)),
        (Some("three".into()), Some("three".into()))
    );
    assert_eq!(
        values(&lab, Version::V2_1, &id, Tag::LastChangeDate),
        changed
    );
    assert_eq!(lab.rows().last().unwrap().1, "failed");
    let lines = lab.audit();
    let asked = lines
        .iter()
        .rfind(|line| line.1 == "Set Attribute")
        .unwrap();
    assert_eq!(asked.3, "failed: PermissionDenied");

    let reference = AttributeReference::Standard(Tag::Description.into());
    lab.change(&id, Change::Delete(None, Some(reference)))
        .unwrap();
    assert_eq!((there(&lab, &id), here(&lab, &id)), (None, None));

    // An attribute it does not keep, and an object it has no key of, are
    // of the catalogue alone: no row.
    let rows = lab.rows().len();
    lab.change(&id, Change::Add(Attribute::Comment("mine".to_owned())))
        .unwrap();
    let whole = lab
        .register(Version::V2_1, &certificate(), Vec::new())
        .unwrap();
    lab.change(&whole, Change::Add(described("a certificate")))
        .unwrap();
    assert_eq!(here(&lab, &whole), Some("a certificate".into()));
    assert_eq!(there(&lab, &whole), None);
    assert_eq!(lab.rows().len(), rows);
    lab.settled();
}

#[test]
fn a_change_whose_intention_is_not_saved_does_not_reach_the_backend() {
    let lab = Lab::keeping();
    let id = lab.create().unwrap();
    for write in INTENTION {
        lab.store.fail_at(write);
        let failed = lab.change(&id, Change::Add(described("one")));
        assert_eq!(failed, Err(ResultReason::GeneralFailure), "write {write}");
        lab.store.fail_at(0);
        assert_eq!((there(&lab, &id), here(&lab, &id)), (None, None));
        assert_eq!(open(&lab.phases()), 0);
    }
    lab.settled();
}

#[test]
fn a_change_nobody_knows_whether_the_backend_made_is_read_from_the_backend() {
    let lab = Lab::keeping();
    let id = lab.create().unwrap();
    // It did: the catalogue follows it.
    lab.cuts.next("set_attributes", Cut::AnswerLost);
    let failed = lab.change(&id, Change::Add(described("one")));
    assert_eq!(failed, Err(ResultReason::GeneralFailure));
    assert_eq!(
        (there(&lab, &id), here(&lab, &id)),
        (Some("one".into()), None)
    );
    assert_eq!(lab.phases().last().unwrap(), "open");
    lab.pass();
    assert_eq!(here(&lab, &id), Some("one".into()));
    assert_eq!(lab.phases().last().unwrap(), "done");
    let lines = lab.audit();
    let of = |operation: &str| lines.iter().rfind(|line| line.1 == operation).unwrap();
    assert_eq!(of("Add Attribute").3, "unknown: left to the journal");
    assert_eq!(
        of("journal: Attributes").3,
        "success: finished by the journal"
    );

    // A deletion too.
    lab.cuts.next("set_attributes", Cut::AnswerLost);
    let reference = AttributeReference::Standard(Tag::Description.into());
    let failed = lab.change(&id, Change::Delete(None, Some(reference)));
    assert_eq!(failed, Err(ResultReason::GeneralFailure));
    lab.pass();
    assert_eq!((there(&lab, &id), here(&lab, &id)), (None, None));

    // It did not. It may still arrive: the task looks again, for as long
    // as the settings say, and then nothing is the answer.
    lab.cuts.next("set_attributes", Cut::RequestLost);
    let failed = lab.change(&id, Change::Add(described("two")));
    assert_eq!(failed, Err(ResultReason::GeneralFailure));
    lab.pass();
    let (_, phase, note) = lab.rows().pop().unwrap();
    assert_eq!(
        (phase.as_str(), note.as_str()),
        ("open", "the backend has not changed the attribute yet")
    );
    lab.later(1000);
    lab.core.pass();
    let (_, phase, note) = lab.rows().pop().unwrap();
    assert_eq!(
        (phase.as_str(), note.as_str()),
        ("failed", "the backend did not change the attribute")
    );
    assert_eq!((there(&lab, &id), here(&lab, &id)), (None, None));
    // The client asks again, and it is done.
    lab.change(&id, Change::Add(described("two"))).unwrap();
    lab.settled();
}

#[test]
fn a_change_the_catalogue_does_not_save_is_finished_by_the_task() {
    let lab = Lab::keeping();
    // What is told to who listens goes with the change: both or neither.
    let told = |id: &str| {
        let rows = format!("SELECT object FROM changes WHERE object = '{id}'");
        lab.texts(&rows).len()
    };
    for write in RESULT {
        let id = lab.create().unwrap();
        lab.store.fail_at(write);
        let failed = lab.change(&id, Change::Add(described("one")));
        assert_eq!(failed, Err(ResultReason::GeneralFailure), "write {write}");
        lab.store.fail_at(0);
        assert_eq!(
            (there(&lab, &id), here(&lab, &id)),
            (Some("one".into()), None)
        );
        assert_eq!(told(&id), 0, "write {write}");
        lab.pass();
        assert_eq!(here(&lab, &id), Some("one".into()), "write {write}");
        assert_eq!(told(&id), 1, "write {write}");
        assert_eq!(lab.phases().last().unwrap(), "done");
    }
    // Saved, and the answer of the commit lost: the request finds out.
    let id = lab.create().unwrap();
    lab.store.lose_the_answer_at(*RESULT.end());
    lab.change(&id, Change::Add(described("one"))).unwrap();
    assert_eq!(here(&lab, &id), Some("one".into()));
    assert_eq!(open(&lab.phases()), 0);
    lab.settled();
}

/// The commit of the result is cut and not saved, and another node ends the
/// row as something that was not done before the request can look: that the
/// row is no longer open does not say that the change is there.
#[test]
fn a_change_another_node_ended_as_failed_is_not_answered_as_a_success() {
    let lab = Lab::keeping();
    let (_store, cuts, other, _desk) = started(&lab.catalogue, lab.truth.clone(), &lab.settings);
    let id = lab.create().unwrap();
    lab.store.fail_at(*RESULT.end());
    lab.store.and_go_away();
    let told = std::thread::scope(|scope| {
        let asked = scope.spawn(|| lab.change(&id, Change::Add(described("one"))));
        while lab.store.writes() < *RESULT.end() {
            std::thread::yield_now();
        }
        cuts.next("describe_key", Cut::Refused(ErrorKind::Denied));
        lab.later(120);
        other.pass();
        assert_eq!(lab.phases().last().unwrap(), "failed");
        lab.store.away(false);
        asked.join().unwrap()
    });
    assert_eq!(told, Err(ResultReason::GeneralFailure));
    assert_eq!(here(&lab, &id), None);
    lab.settled();
}

#[test]
fn an_object_has_so_many_attributes_and_so_many_bytes_of_them() {
    let settings = Settings {
        most_attributes: 40,
        most_attribute_bytes: 4096,
        locate_most_attributes: 3,
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings);
    let limit = ResultReason::ServerLimitExceeded;
    let groups = |count: usize| -> Vec<Attribute> {
        let group = |number| Attribute::ObjectGroup(format!("group {number}"));
        (0..count).map(group).collect()
    };
    // When it is made, and when it is searched for.
    assert_eq!(lab.create_with(Version::V2_1, groups(41)), Err(limit));
    let large = vendor("large", &"a".repeat(4096));
    assert_eq!(
        lab.create_with(Version::V2_1, vec![large.clone()]),
        Err(limit)
    );
    let search = |count| lab.locate_as("lab", Version::V2_1, &locate_request(groups(count)));
    assert_eq!(search(4), Err(limit));
    assert_eq!(search(3), Ok((Vec::new(), Some(0))));
    // And one by one, until there are too many; one that goes makes room.
    let id = lab.create_with(Version::V2_1, vec![]).unwrap();
    let change = |change| lab.change_as("lab", Version::V2_1, &id, change);
    assert_eq!(change(Change::Add(large)), Err(limit));
    let refused = groups(41)
        .into_iter()
        .position(|group| change(Change::Add(group)) == Err(limit))
        .unwrap();
    let had = lab.attributes(Version::V2_1, &id);
    let group = |number: usize| Attribute::ObjectGroup(format!("group {number}"));
    assert!(had.contains(&group(refused - 1)) && !had.contains(&group(refused)));
    change(Change::Delete(Some(group(0)), None)).unwrap();
    change(Change::Add(group(refused))).unwrap();
    lab.settled();
}

/// A key with no mask has a mask without a bit in the backend: that is not
/// the change that was asked, nor one at all.
#[test]
fn a_mask_nobody_gave_is_not_taken_from_the_backend() {
    use kmipkit::protocol::objects::{KeyBlock, SecretData};
    use kmipkit::spec::SecretDataType;
    let lab = Lab::keeping();
    let block = KeyBlock::new(KeyFormatType::Raw, b"password".to_vec());
    let datum = ManagedObject::SecretData(SecretData::new(SecretDataType::Password, block));
    let id = lab.register(Version::V2_1, &datum, vec![]).unwrap();
    lab.cuts.next("set_attributes", Cut::RequestLost);
    lab.change(&id, Change::Add(described("late"))).unwrap_err();
    lab.pass();
    assert_eq!(lab.phases().last().unwrap(), "open");
    let mask = || values(&lab, Version::V2_1, &id, Tag::CryptographicUsageMask);
    assert_eq!(mask(), []);
    // It arrives, and is seen.
    let descriptions = lab.descriptions.as_ref().unwrap();
    let late = (id.clone(), "late".to_owned());
    descriptions.lock().unwrap().extend([late]);
    lab.pass();
    assert_eq!(here(&lab, &id), Some("late".into()));
    assert_eq!(mask(), []);
    lab.settled();
}

fn information(namespace: &str, data: Option<&str>) -> Attribute {
    Attribute::ApplicationSpecificInformation(ApplicationSpecificInformation {
        namespace: namespace.to_owned(),
        data: data.map(str::to_owned),
    })
}

/// KMIP 2.1, section 4.4, as the cases TL-M-2 and TL-M-3 use it. The data the
/// server would write is of a namespace it supports, and it supports none.
#[test]
fn the_information_of_an_application_is_kept_and_found_in_every_version() {
    let lab = lab();
    for version in Version::ALL {
        let library = information("LIBRARY-LTO", Some(&format!("{version}")));
        let other = information("another", Some("1"));
        let given = vec![library.clone(), other.clone()];
        let id = lab.create_with(version, given.clone()).unwrap();
        let said = || values(&lab, version, &id, Tag::ApplicationSpecificInformation);
        assert_eq!(said(), given);
        assert_eq!(
            lab.locate(version, vec![library.clone()]),
            std::slice::from_ref(&id)
        );

        let change = |change| lab.change_as("lab", version, &id, change);
        let second = information("another", Some("2"));
        change(Change::Modify(Some(other), second.clone())).unwrap();
        change(Change::Delete(Some(library), None)).unwrap();
        assert_eq!(said(), [second]);

        let empty = || information("LIBRARY-LTO", None);
        let none = Err(ResultReason::ApplicationNamespaceNotSupported);
        assert_eq!(change(Change::Add(empty())), none);
        assert_eq!(lab.create_with(version, vec![empty()]).map(drop), none);
        let alone = lab.locate_as("lab", version, &locate_request(vec![empty()]));
        assert_eq!(alone.unwrap_err(), ResultReason::FeatureNotSupported);
    }
    lab.settled();
}

/// KMIP 3.0, section 4.35.7, as the cases SASED-M-2 and SASED-M-3 use it: a
/// group nobody made. The older versions have no such attribute, and an object
/// that has it is read in them without it.
#[test]
fn an_object_has_the_groups_its_client_says() {
    let lab = lab();
    let group = |name: &str| Attribute::GroupLink(Identifier::Name(name.to_owned()));
    let given = vec![group("one"), group("two")];
    let id = lab.create_with(Version::V3_0, given.clone()).unwrap();
    assert_eq!(values(&lab, Version::V3_0, &id, Tag::GroupLink), given);
    assert_eq!(values(&lab, Version::V2_1, &id, Tag::GroupLink), []);
    assert_eq!(
        lab.locate(Version::V3_0, vec![group("two")]),
        std::slice::from_ref(&id)
    );
    let change = |change| lab.change_as("lab", Version::V3_0, &id, change);
    change(Change::Delete(Some(group("one")), None)).unwrap();
    change(Change::Modify(None, group("three"))).unwrap();
    assert_eq!(
        values(&lab, Version::V3_0, &id, Tag::GroupLink),
        [group("three")]
    );
    lab.settled();
}

/// Decision 0086: by each operation that makes an object or changes it, and
/// before the backend makes anything.
#[test]
fn an_object_that_is_not_quantum_safe_is_not_said_to_be() {
    let lab = lab();
    let not = ResultReason::GeneralFailure;
    let safe = || Attribute::QuantumSafe(true);
    let aes_128 = |version, safe| {
        let mut attributes = key_attributes();
        attributes[1] = Attribute::CryptographicLength(128);
        attributes.push(Attribute::QuantumSafe(safe));
        lab.one("lab", version, create_with(version, attributes))
    };
    for version in Version::ALL {
        let keys = lab.keys().len();
        // The case QS-M-2.
        assert_eq!(aes_128(version, true).unwrap_err(), not);
        assert_eq!(lab.keys().len(), keys);
        let id = aes_128(version, false).unwrap();
        let id = CreateResponse::decode(&id, version).unwrap();
        let Identifier::Id(id) = id.unique_identifier else {
            panic!("not an identifier: {id:?}");
        };
        let replaced = ReKeyRequest {
            attributes: Some(vec![safe()]),
            ..of_key(&id)
        };
        assert_eq!(lab.re_key("lab", version, &replaced).unwrap_err(), not);
        assert_eq!(lab.keys().len(), keys + 1);
        let id = lab.create_with(version, vec![safe()]).unwrap();
        assert_eq!(values(&lab, version, &id, Tag::QuantumSafe), [safe()]);
        assert_eq!(
            lab.register(version, &certificate(), vec![safe()]),
            Err(not)
        );
    }
    registered_with(&lab, vec![safe()]).unwrap();
    let keys = lab.keys().len();
    assert_eq!(pair_with(&lab, vec![safe()], vec![]).unwrap_err(), not);
    assert_eq!(pair_with(&lab, vec![], vec![safe()]).unwrap_err(), not);
    assert_eq!(lab.keys().len(), keys);

    let private = pair(&lab).unwrap();
    for change in [Change::Add(safe()), Change::Set(safe())] {
        assert_eq!(lab.change(&private, change), Err(not));
    }
    let no = || Attribute::QuantumSafe(false);
    lab.change(&private, Change::Add(no())).unwrap();
    assert_eq!(lab.change(&private, Change::Modify(None, safe())), Err(not));
    assert_eq!(
        values(&lab, Version::V2_1, &private, Tag::QuantumSafe),
        [no()]
    );
    lab.settled();
}
