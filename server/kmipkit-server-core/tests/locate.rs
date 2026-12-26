//! *Locate*, through the door: what a search finds, in each version, what
//! it is not told, and its pages (decision 0021).
//!
//! The laboratory is that of the journal (`lab`), with a backend that
//! keeps no state of its own: the dates of an object may move it.

mod lab;

use kmipkit::protocol::attributes::VendorAttribute;
use kmipkit::spec::{ObjectClassMask, ObjectGroupMember, StorageStatusMask};
use kmipkit::ttlv::Value;
use lab::*;

fn lab() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

fn named(name: &str) -> Attribute {
    Attribute::Name(Name::new(name))
}

fn vendor(name: &str, value: &str) -> Attribute {
    Attribute::Vendor(VendorAttribute {
        vendor_identification: "x".to_owned(),
        attribute_name: name.to_owned(),
        attribute_value: Some(Value::TextString(value.to_owned())),
    })
}

fn symmetric_key() -> Attribute {
    Attribute::ObjectType(ObjectType::SymmetricKey.into())
}

/// A key of `client` with these attributes.
fn key_of(lab: &Lab, client: &str, more: Vec<Attribute>) -> String {
    let version = Version::V2_1;
    let mut attributes = key_attributes();
    attributes.extend(more);
    let fields = lab.one(client, version, create_with(version, attributes));
    match CreateResponse::decode(&fields.unwrap(), version)
        .unwrap()
        .unique_identifier
    {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

fn key(lab: &Lab, more: Vec<Attribute>) -> String {
    key_of(lab, "lab", more)
}

#[test]
fn an_object_is_found_by_what_it_has_in_every_version() {
    let lab = lab();
    let first = key(&lab, vec![named("first"), vendor("ID", "one")]);
    let second = key(
        &lab,
        vec![named("second"), named("also second"), vendor("ID", "two")],
    );
    for version in Version::ALL {
        let found = |attributes| lab.locate(version, attributes);
        // With no attribute, "any object SHALL be deemed to match": the
        // most recently created first.
        assert_eq!(found(vec![]), [second.clone(), first.clone()]);
        assert_eq!(found(vec![symmetric_key()]).len(), 2);
        assert_eq!(found(vec![named("first")]), [first.as_str()]);
        // Any value of an attribute that has several.
        assert_eq!(found(vec![named("also second")]), [second.as_str()]);
        assert_eq!(found(vec![vendor("ID", "two")]), [second.as_str()]);
        // "Returned objects SHALL match all of the attributes".
        let both = vec![symmetric_key(), named("first"), vendor("ID", "one")];
        assert_eq!(found(both), [first.as_str()]);
        assert_eq!(found(vec![named("first"), vendor("ID", "two")]), [""; 0]);
        // Whole and exact, and of that attribute.
        assert_eq!(found(vec![named("firs")]), [""; 0]);
        assert_eq!(found(vec![named("First")]), [""; 0]);
        assert_eq!(found(vec![vendor("Id", "one")]), [""; 0]);
        assert_eq!(found(vec![Attribute::Comment("first".to_owned())]), [""; 0]);
        let certificate = Attribute::ObjectType(ObjectType::Certificate.into());
        assert_eq!(found(vec![certificate]), [""; 0]);
        // What the server sets is searched too.
        let id = Attribute::UniqueIdentifier(Identifier::Id(first.clone()));
        assert_eq!(found(vec![id]), [first.as_str()]);
        let raw = Attribute::KeyFormatType(KeyFormatType::Raw.into());
        assert_eq!(found(vec![raw, Attribute::Extractable(true)]).len(), 2);
        assert_eq!(found(vec![Attribute::Sensitive(true)]), [""; 0]);
        // A mask: every bit asked for, and any other.
        let mask = |mask| vec![Attribute::CryptographicUsageMask(mask)];
        assert_eq!(found(mask(CryptographicUsageMask::ENCRYPT)).len(), 2);
        assert_eq!(found(mask(CryptographicUsageMask::SIGN)), [""; 0]);
        let more = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::SIGN;
        assert_eq!(found(mask(more)), [""; 0]);
    }
    lab.settled();
}

#[test]
fn a_client_finds_what_it_may_see_and_is_not_told_how_many_more_there_are() {
    let lab = lab();
    let mine: Vec<String> = (0..3)
        .map(|_| key(&lab, vec![vendor("group", "shared")]))
        .collect();
    let theirs: Vec<String> = (0..5)
        .map(|_| key_of(&lab, "other", vec![vendor("group", "shared")]))
        .collect();
    let newest_first = |ids: &[String]| ids.iter().rev().cloned().collect::<Vec<_>>();
    for attributes in [vec![], vec![vendor("group", "shared")]] {
        let request = locate_request(attributes);
        for version in Version::ALL {
            let found = lab.locate_as("lab", version, &request).unwrap();
            assert_eq!(found, (newest_first(&mine), Some(3)));
            let found = lab.locate_as("other", version, &request).unwrap();
            assert_eq!(found, (newest_first(&theirs), Some(5)));
        }
        // Nor in a page, where the count is asked of the catalogue.
        let page = LocateRequest {
            maximum_items: Some(1),
            offset_items: Some(1),
            ..request
        };
        let found = lab.locate_as("lab", Version::V2_1, &page).unwrap();
        assert_eq!(found, (vec![mine[1].clone()], Some(3)));
    }
    // By its identifier, an object of another is as one that is not there.
    let id = |id: &str| vec![Attribute::UniqueIdentifier(Identifier::Id(id.to_owned()))];
    assert_eq!(lab.locate(Version::V2_1, id(&theirs[0])), [""; 0]);
    assert_eq!(lab.locate(Version::V2_1, id("nobody")), [""; 0]);
    // Who may not ask for a Locate is not answered one.
    let refused = lab.locate_as("reader", Version::V2_1, &locate_request(vec![]));
    assert_eq!(refused, Err(ResultReason::PermissionDenied));
    lab.settled();
}

#[test]
fn a_search_is_answered_in_pages_that_do_not_overlap() {
    let lab = lab();
    let ids: Vec<String> = (0..5).map(|_| key(&lab, vec![])).collect();
    let page = |items: Option<i32>, offset: Option<i32>| {
        let request = LocateRequest {
            maximum_items: items,
            offset_items: offset,
            ..locate_request(vec![symmetric_key()])
        };
        lab.locate_as("lab", Version::V2_1, &request)
    };
    let ids = |from: usize, to: usize| -> Vec<String> {
        // The most recently created first.
        ids.iter()
            .rev()
            .skip(from)
            .take(to - from)
            .cloned()
            .collect()
    };
    assert_eq!(page(None, None), Ok((ids(0, 5), Some(5))));
    assert_eq!(page(Some(1), None), Ok((ids(0, 1), Some(5))));
    assert_eq!(page(Some(1), Some(1)), Ok((ids(1, 2), Some(5))));
    assert_eq!(page(Some(2), Some(3)), Ok((ids(3, 5), Some(5))));
    assert_eq!(page(Some(2), Some(4)), Ok((ids(4, 5), Some(5))));
    // "An Offset Items field of 0 is the same as omitting" it.
    assert_eq!(page(Some(2), Some(0)), page(Some(2), None));
    // Past the end: nothing, and still how many there are.
    assert_eq!(page(Some(2), Some(5)), Ok((vec![], Some(5))));
    assert_eq!(page(None, Some(9)), Ok((vec![], Some(5))));
    // No identifier asked for: only the count.
    assert_eq!(page(Some(0), None), Ok((vec![], Some(5))));
    for (items, offset) in [(Some(-1), None), (None, Some(-1))] {
        assert_eq!(page(items, offset), Err(ResultReason::InvalidField));
    }
    lab.settled();
}

#[test]
fn a_search_stops_at_the_limit_of_the_server_and_counts_up_to_another() {
    let settings = Settings {
        locate_most: 2,
        locate_count_most: 4,
        ..Settings::default()
    };
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let lab = Lab::with(FakePlugin::new().with_capabilities(capabilities), settings);
    let ids: Vec<String> = (0..4).map(|_| key(&lab, vec![])).collect();
    let page = |items: Option<i32>, offset: Option<i32>| {
        let request = LocateRequest {
            maximum_items: items,
            offset_items: offset,
            ..locate_request(vec![])
        };
        lab.locate_as("lab", Version::V2_1, &request).unwrap()
    };
    // With no Maximum Items, and with one over the limit: the limit. The
    // count says that there are more, and the offset reaches them.
    let newest = vec![ids[3].clone(), ids[2].clone()];
    assert_eq!(page(None, None), (newest.clone(), Some(4)));
    assert_eq!(page(Some(100), None), (newest, Some(4)));
    assert_eq!(
        page(None, Some(2)),
        (vec![ids[1].clone(), ids[0].clone()], Some(4))
    );
    // More than the server counts: the page, and no Located Items.
    key(&lab, vec![]);
    let (found, located) = page(None, None);
    assert_eq!((found.len(), located), (2, None));
    // The last page says how many there are without counting them.
    assert_eq!(page(None, Some(4)), (vec![ids[0].clone()], Some(5)));
    lab.settled();
}

#[test]
fn a_search_by_state_finds_what_get_attributes_says() {
    let lab = lab();
    let (past, future) = (now() - 3600, now() + 3600);
    let mut ids = vec![
        key(&lab, vec![]),
        key(&lab, vec![Attribute::ActivationDate(past)]),
        key(&lab, vec![Attribute::ActivationDate(future)]),
        key(
            &lab,
            vec![
                Attribute::ActivationDate(past),
                Attribute::DeactivationDate(past),
            ],
        ),
        key(
            &lab,
            vec![
                Attribute::ActivationDate(past),
                Attribute::DeactivationDate(future),
            ],
        ),
        // Deactivated in KMIP 3.0 alone.
        key(
            &lab,
            vec![
                Attribute::ActivationDate(past),
                Attribute::ProtectStopDate(past),
            ],
        ),
        key(&lab, vec![Attribute::DeactivationDate(past)]),
    ];
    // And those an operation moved.
    let activated = key(&lab, vec![]);
    lab.activate(&activated).unwrap();
    let revoked = key(&lab, vec![Attribute::ActivationDate(past)]);
    let compromise = Some(RevocationReasonCode::KeyCompromise);
    lab.revoke(Version::V2_1, &revoked, compromise, None)
        .unwrap();
    let destroyed = key(&lab, vec![Attribute::ActivationDate(future)]);
    lab.destroy(&destroyed).unwrap();
    ids.extend([activated, revoked, destroyed]);

    let everywhere = StorageStatusMask::ON_LINE_STORAGE | StorageStatusMask::DESTROYED_STORAGE;
    let mut seen = Vec::new();
    for version in Version::ALL {
        for state in State::ENTRIES.iter().map(|entry| entry.item) {
            let request = LocateRequest {
                storage_status_mask: Some(everywhere),
                ..locate_request(vec![Attribute::State(state.into())])
            };
            let mut found = lab.locate_as("lab", version, &request).unwrap().0;
            found.sort();
            let is = |id: &&String| lab.state_in(version, id) == state;
            let mut expected: Vec<String> = ids.iter().filter(is).cloned().collect();
            expected.sort();
            assert_eq!(found, expected, "{state:?} in {version}");
            seen.push((version, state, found.len()));
        }
    }
    // The test is of something: every state but one has an object, and
    // the two versions differ where the specification does.
    let count = |version, state| {
        let of = |(v, s, _): &&(Version, State, usize)| *v == version && *s == state;
        seen.iter().find(of).unwrap().2
    };
    assert_eq!(count(Version::V2_1, State::Active), 4);
    assert_eq!(count(Version::V3_0, State::Active), 3);
    assert_eq!(count(Version::V2_1, State::Deactivated), 1);
    assert_eq!(count(Version::V3_0, State::Deactivated), 2);
    assert_eq!(count(Version::V2_1, State::PreActive), 3);
    assert_eq!(count(Version::V2_1, State::Compromised), 1);
    assert_eq!(count(Version::V2_1, State::Destroyed), 1);
    lab.settled();
}

#[test]
fn a_destroyed_object_is_found_only_when_the_request_says_so() {
    let lab = lab();
    let kept = key(&lab, vec![named("kept")]);
    let gone = key(&lab, vec![named("gone")]);
    lab.destroy(&gone).unwrap();
    let with = |mask: Option<StorageStatusMask>, attributes| {
        let request = LocateRequest {
            storage_status_mask: mask,
            ..locate_request(attributes)
        };
        lab.locate_as("lab", Version::V2_1, &request).unwrap().0
    };
    let (on_line, destroyed, archival) = (
        StorageStatusMask::ON_LINE_STORAGE,
        StorageStatusMask::DESTROYED_STORAGE,
        StorageStatusMask::ARCHIVAL_STORAGE,
    );
    // "If omitted, then only on-line objects SHALL be returned."
    assert_eq!(with(None, vec![]), [kept.as_str()]);
    assert_eq!(with(Some(on_line), vec![]), [kept.as_str()]);
    assert_eq!(with(Some(destroyed), vec![]), [gone.as_str()]);
    assert_eq!(with(Some(on_line | destroyed), vec![]).len(), 2);
    // This server archives nothing.
    assert_eq!(with(Some(archival), vec![]), [""; 0]);
    assert_eq!(with(Some(archival | destroyed), vec![]), [gone.as_str()]);
    // Nor by its name, nor by its identifier (the test cases SKFF-M-5).
    assert_eq!(with(None, vec![named("gone")]), [""; 0]);
    let id = Attribute::UniqueIdentifier(Identifier::Id(gone.clone()));
    assert_eq!(with(None, vec![id.clone()]), [""; 0]);
    assert_eq!(with(Some(destroyed), vec![id]), [gone]);

    // KMIP 3.0: "If omitted, then only User Objects SHALL be returned",
    // and this server has no other.
    let of = |mask| {
        let request = LocateRequest {
            object_class_mask: Some(mask),
            ..locate_request(vec![])
        };
        lab.locate_as("lab", Version::V3_0, &request).unwrap().0
    };
    assert_eq!(of(ObjectClassMask::USER), [kept.as_str()]);
    assert_eq!(of(ObjectClassMask::USER | ObjectClassMask::SYSTEM), [kept]);
    assert_eq!(of(ObjectClassMask::SYSTEM), [""; 0]);
    lab.settled();
}

#[test]
fn a_date_is_found_by_itself_or_in_a_range() {
    let lab = lab();
    let (soon, later) = (now() + 1000, now() + 2000);
    let first = key(&lab, vec![Attribute::DeactivationDate(soon)]);
    let second = key(&lab, vec![Attribute::DeactivationDate(later)]);
    let found = |dates: &[i64]| {
        let dates = dates.iter().copied().map(Attribute::DeactivationDate);
        lab.locate(Version::V2_1, dates.collect())
    };
    assert_eq!(found(&[soon]), [first.as_str()]);
    assert_eq!(found(&[soon + 1]), [""; 0]);
    // "Inside or at a limit of the range", whichever comes first.
    assert_eq!(found(&[soon, later]), [second.clone(), first.clone()]);
    assert_eq!(found(&[later - 1, soon]), [first.as_str()]);
    assert_eq!(found(&[soon + 1, later - 1]), [""; 0]);
    // The largest date is no date: every object, with one or without.
    assert_eq!(found(&[i64::MAX]).len(), 2);
    assert_eq!(found(&[soon + 1, i64::MAX]), [second.as_str()]);
    // The dates the server sets.
    let initial = |dates: &[i64]| {
        let dates = dates.iter().copied().map(Attribute::InitialDate);
        lab.locate(Version::V2_1, dates.collect())
    };
    assert_eq!(initial(&[now() - 60, now() + 60]).len(), 2);
    assert_eq!(initial(&[now() + 60, now() + 120]), [""; 0]);
    lab.settled();
}

#[test]
fn what_a_client_sends_is_a_value_and_never_a_statement() {
    let lab = lab();
    let hostile = [
        "'; DROP TABLE objects; --",
        "x' OR '1'='1",
        "$1",
        "%' OR owner <> '",
        "\\'; DELETE FROM audit; --",
    ];
    let plain = key(&lab, vec![named("plain")]);
    key_of(&lab, "other", vec![named("of another")]);
    for text in hostile {
        let id = key(&lab, vec![named(text), vendor(text, text)]);
        for version in Version::ALL {
            assert_eq!(lab.locate(version, vec![named(text)]), [id.as_str()]);
            assert_eq!(lab.locate(version, vec![vendor(text, text)]), [id.as_str()]);
            assert_eq!(lab.locate(version, vec![vendor(text, "plain")]), [""; 0]);
        }
    }
    // Everything is where it was, and nothing more was seen.
    assert_eq!(lab.locate(Version::V2_1, vec![named("plain")]), [plain]);
    assert_eq!(lab.locate(Version::V2_1, vec![]).len(), hostile.len() + 1);
    assert_eq!(lab.objects().len(), hostile.len() + 2);
    lab.settled();
}

#[test]
fn a_fresh_member_of_a_group_is_found_until_it_is_served() {
    let lab = lab();
    let group = || Attribute::ObjectGroup("spare keys".to_owned());
    let first = key(&lab, vec![group()]);
    let second = key(&lab, vec![group()]);
    let fresh = |member: Option<ObjectGroupMember>, attributes| {
        let request = LocateRequest {
            object_group_member: member.map(Into::into),
            ..locate_request(attributes)
        };
        lab.locate_as("lab", Version::V2_1, &request)
            .map(|found| found.0)
    };
    let member = Some(ObjectGroupMember::GroupMemberFresh);
    assert_eq!(fresh(member, vec![group()]).unwrap().len(), 2);
    lab.get(Version::V2_1, &second, None).unwrap();
    assert_eq!(fresh(member, vec![group()]), Ok(vec![first]));
    assert_eq!(fresh(None, vec![group()]).unwrap().len(), 2);
    // The flag is for a group, and this server has no default member.
    assert_eq!(fresh(member, vec![]), Err(ResultReason::InvalidField));
    let default = Some(ObjectGroupMember::GroupMemberDefault);
    assert_eq!(
        fresh(default, vec![group()]),
        Err(ResultReason::FeatureNotSupported)
    );
    lab.settled();
}

#[test]
fn what_follows_in_a_batch_goes_on_only_if_one_object_is_found() {
    let lab = lab();
    let one = key(&lab, vec![named("one"), vendor("pair", "yes")]);
    key(&lab, vec![named("two"), vendor("pair", "yes")]);
    let version = Version::V2_1;
    let batch = |request: LocateRequest| {
        let locate = RequestBatchItem::new(Operation::Locate, request.encode(version).unwrap());
        let items = vec![locate, get_attributes_item(version, None, &[Tag::Name])];
        let mut request = RequestMessage::new(version, items);
        for (number, item) in request.batch_items.iter_mut().enumerate() {
            item.unique_batch_item_id = Some(vec![number as u8]);
        }
        let response = lab.ask_as("lab", &request);
        answer_of(&response, 0).unwrap();
        answer_of(&response, 1).map(|fields| {
            let response = GetAttributesResponse::decode(&fields, version).unwrap();
            response.unique_identifier
        })
    };
    // One: it is the object of the items that follow.
    let found = batch(locate_request(vec![named("one")]));
    assert_eq!(found, Ok(Identifier::Id(one)));
    // Two, and none: the ID Placeholder is emptied.
    let two = batch(locate_request(vec![vendor("pair", "yes")]));
    assert_eq!(two, Err(ResultReason::InvalidField));
    let none = batch(locate_request(vec![named("nobody")]));
    assert_eq!(none, Err(ResultReason::InvalidField));
    // Two, and one asked for: one is returned, and it is the object.
    let first = LocateRequest {
        maximum_items: Some(1),
        ..locate_request(vec![vendor("pair", "yes")])
    };
    assert!(batch(first).is_ok());
    lab.settled();
}

#[test]
fn a_search_this_server_cannot_do_right_is_refused_and_each_has_its_line() {
    let lab = lab();
    key(&lab, vec![]);
    let refused = |attribute| {
        let found = lab.locate_as("lab", Version::V2_1, &locate_request(vec![attribute]));
        found.unwrap_err()
    };
    // An attribute this server keeps of no object.
    assert_eq!(
        refused(Attribute::ArchiveDate(1)),
        ResultReason::InvalidAttribute
    );
    let limits = kmipkit::protocol::attributes::UsageLimits {
        total: 10,
        count: None,
        unit: kmipkit::spec::UsageLimitsUnit::Byte.into(),
    };
    assert_eq!(
        refused(Attribute::UsageLimits(limits)),
        ResultReason::FeatureNotSupported
    );
    // An answer that does not fit is not cut.
    let version = Version::V2_1;
    let request = locate_request(vec![]).encode(version).unwrap();
    let item = RequestBatchItem::new(Operation::Locate, request);
    let mut request = RequestMessage::new(version, vec![item]);
    request.header.maximum_response_size = Some(150);
    let response = lab.ask_as("lab", &request);
    assert_eq!(answer_of(&response, 0), Err(ResultReason::ResponseTooLarge));
    assert_eq!(lab.locate(version, vec![]).len(), 1);

    let text = str::to_owned;
    let line = |outcome: &str| (text("lab"), text("Locate"), false, text(outcome));
    let audit = lab.audit();
    assert_eq!(
        audit[audit.len() - 4..],
        [
            line("failed: InvalidAttribute"),
            line("failed: FeatureNotSupported"),
            line("failed: ResponseTooLarge"),
            line("success"),
        ]
    );
    lab.settled();
}

#[test]
fn a_mask_of_no_bits_is_of_who_has_one_and_no_identifier_has_a_zero_byte() {
    use kmipkit::protocol::objects::{KeyBlock, SecretData};
    use kmipkit::spec::SecretDataType;
    let lab = lab();
    let with = key(&lab, vec![]);
    let block = KeyBlock::new(KeyFormatType::Raw, b"password".to_vec());
    let datum = ManagedObject::SecretData(SecretData::new(SecretDataType::Password, block));
    lab.register(Version::V2_1, &datum, vec![]).unwrap();
    let none = Attribute::CryptographicUsageMask(CryptographicUsageMask::default());
    let zero = "abc\0def";
    for version in Version::ALL {
        assert_eq!(lab.locate(version, vec![none.clone()]), [with.as_str()]);
        let id = Attribute::UniqueIdentifier(Identifier::Id(zero.to_owned()));
        assert_eq!(lab.locate(version, vec![id]), [""; 0]);
    }
    assert_eq!(lab.destroy(zero), Err(ResultReason::ObjectNotFound));
    lab.settled();
}
