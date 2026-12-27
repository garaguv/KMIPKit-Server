//! *Re-key* and *Re-key Key Pair* through the door, on a real catalogue and
//! the fake backend: what the new key takes from the old one in each
//! version, its dates, what is refused, and what is left when anything is
//! cut or changes meanwhile (decision 0061).

use kmipkit::protocol::attributes::RotateName;
use kmipkit::protocol::attributes::{Link, UsageLimits, VendorAttribute};
use kmipkit::protocol::operations::{ReKeyKeyPairRequest, ReKeyRequest, ReKeyResponse};
use kmipkit::spec::{LinkType, ProtectionStorageMask, UsageLimitsUnit};
use kmipkit::ttlv::Value;

mod lab;
use lab::makings::{self, COME, of_key, of_pair, pair_with};
use lab::*;

const V: Version = Version::V2_1;

/// A backend that keeps no state: the catalogue alone has it.
fn stateless() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

fn name(name: &str) -> Attribute {
    Attribute::Name(Name::new(name))
}

/// A batch, whose items have an identifier in KMIP 2.x alone.
fn together(version: Version, items: Vec<RequestBatchItem>) -> RequestMessage {
    match version {
        Version::V3_0 => RequestMessage::new(version, items),
        _ => batch(version, items),
    }
}

/// Frees the names for the next round of a test.
fn no_names() -> Change {
    Change::Delete(None, Some(Tag::Name.into()))
}

fn vendor(value: &str) -> Attribute {
    Attribute::Vendor(VendorAttribute {
        vendor_identification: "x".to_owned(),
        attribute_name: "Name".to_owned(),
        attribute_value: Some(Value::TextString(value.to_owned())),
    })
}

fn limits(total: i64, count: Option<i64>) -> Attribute {
    Attribute::UsageLimits(UsageLimits {
        total,
        count,
        unit: UsageLimitsUnit::Byte.into(),
    })
}

/// The object a link of this kind names, and the names of an object, sorted.
fn linked(said: &[Attribute], kind: LinkType) -> Option<String> {
    let mut links = said.iter().filter_map(Attribute::as_link);
    let link = links.find(|link| link.link_type == kind)?;
    match link.linked_object {
        Identifier::Id(id) => Some(id),
        other => panic!("not an identifier: {other:?}"),
    }
}

fn names(said: &[Attribute]) -> Vec<String> {
    let name = |one: &Attribute| match one {
        Attribute::Name(name) => Some(name.value.clone()),
        _ => None,
    };
    let mut names: Vec<_> = said.iter().filter_map(name).collect();
    names.sort();
    names
}

fn date(said: &[Attribute], tag: Tag) -> Option<i64> {
    said.iter().find_map(|one| match one {
        Attribute::ActivationDate(date)
        | Attribute::ProcessStartDate(date)
        | Attribute::ProtectStopDate(date)
        | Attribute::DeactivationDate(date)
        | Attribute::InitialDate(date)
        | Attribute::OriginalCreationDate(date)
            if one.tag() == tag =>
        {
            Some(*date)
        }
        _ => None,
    })
}

/// The *Rotate Date*, the *Rotate Generation* and the *Rotate Latest*.
fn rotation(said: &[Attribute]) -> (Option<i64>, Option<i32>, Option<bool>) {
    let mut rotation = (None, None, None);
    for one in said {
        match one {
            Attribute::RotateDate(date) => rotation.0 = Some(*date),
            Attribute::RotateGeneration(generation) => rotation.1 = Some(*generation),
            Attribute::RotateLatest(latest) => rotation.2 = Some(*latest),
            _ => {}
        }
    }
    rotation
}

fn has(said: &[Attribute], tag: Tag) -> bool {
    said.iter().any(|one| one.tag() == tag)
}

fn with(id: &str, attributes: Vec<Attribute>) -> ReKeyRequest {
    ReKeyRequest {
        attributes: Some(attributes),
        ..of_key(id)
    }
}

#[test]
fn a_new_key_takes_the_attributes_and_the_names_of_the_old_one_in_every_version() {
    let lab = Lab::new();
    for version in Version::ALL {
        let old = lab
            .create_with(
                version,
                vec![
                    Attribute::ActivationDate(COME),
                    name("a"),
                    name("b"),
                    vendor("mine"),
                    Attribute::Comment("said once".to_owned()),
                    limits(100, None),
                ],
            )
            .unwrap();
        // It has been served, and used.
        let first = lab.get(version, &old, None).unwrap();
        let new = lab
            .re_key("lab", version, &with(&old, vec![name("c")]))
            .unwrap();

        let (was, is) = (lab.attributes(version, &old), lab.attributes(version, &new));
        assert_eq!(names(&is), ["a", "b", "c"], "{version:?}");
        assert_eq!(names(&was), [""; 0], "{version:?}");
        for kept in [
            Attribute::ActivationDate(COME),
            Attribute::Comment("said once".to_owned()),
            vendor("mine"),
            Attribute::State(State::Active.into()),
        ] {
            assert!(is.contains(&kept), "{version:?} {kept:?} {is:?}");
            assert!(was.contains(&kept), "{version:?} {kept:?} {was:?}");
        }
        for kept in key_attributes() {
            assert!(is.contains(&kept), "{version:?} {kept:?}");
        }
        assert!(is.contains(&limits(100, Some(100))));
        // A new object: Fresh, made now, and with its own identifiers.
        assert!(is.contains(&Attribute::Fresh(true)));
        assert!(was.contains(&Attribute::Fresh(false)));
        let made = date(&is, Tag::InitialDate).unwrap();
        assert_eq!(date(&is, Tag::OriginalCreationDate), Some(made));
        let last = |said: &[Attribute]| {
            let last = said.iter().find(|one| one.tag() == Tag::LastChangeDate);
            last.cloned().unwrap()
        };
        assert_eq!(last(&is), Attribute::LastChangeDate(made));
        assert!(has(&was, Tag::LastChangeDate));
        // Which of the set it is. KMIP 2.0 has no attribute for it.
        let (first_one, latest) = match version {
            Version::V2_0 => ((None, None, None), (None, None, None)),
            _ => (
                (None, Some(0), Some(false)),
                (Some(made), Some(1), Some(true)),
            ),
        };
        assert_eq!(rotation(&was), first_one, "{version:?}");
        assert_eq!(rotation(&is), latest, "{version:?}");
        // Each says the other, and nothing else.
        let of = |said: &[Attribute], kind| linked(said, kind);
        assert_eq!(of(&is, LinkType::ReplacedObjectLink), Some(old.clone()));
        assert_eq!(of(&is, LinkType::ReplacementObjectLink), None);
        assert_eq!(of(&was, LinkType::ReplacementObjectLink), Some(new.clone()));
        assert_eq!(of(&was, LinkType::ReplacedObjectLink), None);
        // And it is another key.
        assert_ne!(lab.get(version, &new, None).unwrap(), first);
        assert_eq!(lab.locate(version, vec![name("a")]), [new.as_str()]);
        lab.change(&new, no_names()).unwrap();
    }
    lab.settled();
}

/// KMIP 2.x: with no identifier it is the key an item before left, and it
/// leaves the new one. In 3.0 the identifier says so. As TC-REKEY-1.
#[test]
fn a_batch_goes_on_with_the_new_key() {
    let lab = Lab::new();
    for version in Version::ALL {
        let old = lab.create_with(version, vec![name("original")]).unwrap();
        let placeholder = (version == Version::V3_0).then(|| {
            Identifier::Placeholder(kmipkit::spec::UniqueIdentifier::IdPlaceholder.into())
        });
        let again = |id: Option<Identifier>, more: &str| {
            let request = ReKeyRequest {
                unique_identifier: id,
                attributes: Some(vec![name(more)]),
                ..ReKeyRequest::default()
            };
            RequestBatchItem::new(Operation::ReKey, request.encode(version).unwrap())
        };
        let items = vec![
            again(Some(Identifier::Id(old)), "first"),
            again(placeholder, "second"),
        ];
        let response = lab.ask_as("lab", &together(version, items));
        answer_of(&response, 0).unwrap();
        let fields = answer_of(&response, 1).unwrap();
        let last = ReKeyResponse::decode(&fields, version).unwrap();
        let Identifier::Id(last) = last.unique_identifier else {
            panic!("not an identifier");
        };
        let said = lab.attributes(version, &last);
        assert_eq!(names(&said), ["first", "original", "second"]);
        if version != Version::V2_0 {
            assert_eq!(rotation(&said).1, Some(2));
        }
        lab.change(&last, no_names()).unwrap();
    }
    lab.settled();
}

#[test]
fn the_dates_are_those_of_the_old_key_or_are_counted_from_the_offset() {
    let lab = stateless();
    let (start, stop, end) = (COME + 10, now() + 500, now() + 1000);
    let dated = || {
        vec![
            Attribute::ActivationDate(COME),
            Attribute::ProcessStartDate(start),
            Attribute::ProtectStopDate(stop),
            Attribute::DeactivationDate(end),
        ]
    };
    let dates = |id: &str| {
        let said = lab.attributes(V, id);
        [
            Tag::ActivationDate,
            Tag::ProcessStartDate,
            Tag::ProtectStopDate,
            Tag::DeactivationDate,
        ]
        .map(|tag| date(&said, tag))
    };
    let old = lab.create_with(V, dated()).unwrap();
    let same = lab.re_key("lab", V, &of_key(&old)).unwrap();
    assert_eq!(
        dates(&same),
        [Some(COME), Some(start), Some(stop), Some(end)]
    );

    for offset in [0, 3600] {
        let old = lab.create_with(V, dated()).unwrap();
        let request = ReKeyRequest {
            offset: Some(offset),
            ..of_key(&old)
        };
        let new = lab.re_key("lab", V, &request).unwrap();
        let made = date(&lab.attributes(V, &new), Tag::InitialDate).unwrap();
        let begins = made + i64::from(offset);
        let by = begins - COME;
        assert_eq!(
            dates(&new),
            [
                Some(begins),
                Some(start + by),
                Some(stop + by),
                Some(end + by)
            ]
        );
        let state = match offset {
            0 => State::Active,
            _ => State::PreActive,
        };
        assert_eq!(lab.state(&new), state);
    }

    // With no Activation Date there is nothing to count the others from.
    let end = Attribute::DeactivationDate(end);
    let old = lab.create_with(V, vec![end.clone()]).unwrap();
    let offset = ReKeyRequest {
        offset: Some(3600),
        ..of_key(&old)
    };
    let new = lab.re_key("lab", V, &offset).unwrap();
    let said = lab.attributes(V, &new);
    let made = date(&said, Tag::InitialDate).unwrap();
    assert_eq!(date(&said, Tag::ActivationDate), Some(made + 3600));
    assert!(said.contains(&end));

    // What the request says is what the new key has.
    let old = lab.create_with(V, dated()).unwrap();
    let later = now() + 9000;
    let asked = vec![
        Attribute::DeactivationDate(later),
        Attribute::CryptographicLength(128),
        Attribute::Comment("another".to_owned()),
    ];
    let new = lab.re_key("lab", V, &with(&old, asked.clone())).unwrap();
    let said = lab.attributes(V, &new);
    assert!(asked.iter().all(|one| said.contains(one)), "{said:?}");
    lab.settled();
}

/// Nothing in the standard says that a key must be in use to be replaced,
/// and one that was compromised is the first that should be. Its state does
/// not go to the new one, and does not change.
#[test]
fn a_key_in_any_state_but_destroyed_is_replaced() {
    let lab = stateless();
    use RevocationReasonCode::{CessationOfOperation, KeyCompromise};
    let made = || {
        let come = vec![Attribute::ActivationDate(COME)];
        lab.create_with(V, come).unwrap()
    };
    let old = made();
    lab.revoke(V, &old, Some(KeyCompromise), None).unwrap();
    let new = lab.re_key("lab", V, &of_key(&old)).unwrap();
    assert_eq!(lab.state(&old), State::Compromised);
    assert_eq!(lab.state(&new), State::Active);
    let said = lab.attributes(V, &new);
    for tag in [
        Tag::CompromiseDate,
        Tag::CompromiseOccurrenceDate,
        Tag::RevocationReason,
    ] {
        assert!(!has(&said, tag), "{tag:?}");
    }

    // The Deactivation Date is copied, as the table says, unless the client
    // gives another.
    let old = made();
    lab.revoke(V, &old, Some(CessationOfOperation), None)
        .unwrap();
    let new = lab.re_key("lab", V, &of_key(&old)).unwrap();
    assert_eq!(lab.state(&new), State::Deactivated);
    assert!(!has(&lab.attributes(V, &new), Tag::RevocationReason));
    let old = made();
    lab.revoke(V, &old, Some(CessationOfOperation), None)
        .unwrap();
    let later = vec![Attribute::DeactivationDate(now() + 3600)];
    let new = lab.re_key("lab", V, &with(&old, later)).unwrap();
    assert_eq!(lab.state(&new), State::Active);

    let old = lab.create().unwrap();
    let new = lab.re_key("lab", V, &of_key(&old)).unwrap();
    assert_eq!(lab.state(&new), State::PreActive);
    lab.settled();
}

/// A backend with states of its own gets no date that is still to come, nor
/// a Deactivation Date (decision 0037).
#[test]
fn a_backend_that_keeps_states_gets_a_new_key_it_can_have() {
    let lab = Lab::new();
    let refused = Err(ResultReason::FeatureNotSupported);
    let active = lab
        .create_with(V, vec![Attribute::ActivationDate(COME)])
        .unwrap();
    let offset = |id: &str, offset| ReKeyRequest {
        offset: Some(offset),
        ..of_key(id)
    };
    assert_eq!(lab.re_key("lab", V, &offset(&active, 3600)), refused);
    let new = lab.re_key("lab", V, &offset(&active, 0)).unwrap();
    assert_eq!(lab.backend_state(&new), State::Active);
    assert_eq!(lab.backend_state(&active), State::Active);

    let reason = Some(RevocationReasonCode::CessationOfOperation);
    lab.revoke(V, &new, reason, None).unwrap();
    assert_eq!(lab.re_key("lab", V, &of_key(&new)), refused);
    assert_eq!(lab.keys().len(), 2);
    lab.settled();
}

#[test]
fn a_re_key_is_refused_with_a_reason_of_its_table_and_makes_nothing() {
    use ResultReason::{
        FeatureNotSupported, InvalidField, InvalidObjectType, KeyValueNotPresent, ObjectNotFound,
    };
    let lab = Lab::new();
    let old = lab.create_with(V, vec![name("mine")]).unwrap();
    let another = lab.create_with(V, vec![name("taken")]).unwrap();
    let (private, public) = pair_with(&lab, vec![], vec![]).unwrap();
    let gone = lab.create().unwrap();
    lab.destroy(&gone).unwrap();
    let replaced = lab.create().unwrap();
    lab.re_key("lab", V, &of_key(&replaced)).unwrap();
    let before = (lab.objects(), lab.keys(), lab.rows().len());
    let was = lab.stored(&old);

    let link = |kind| Attribute::Link(Link::new(kind, another.as_str()));
    let twice = |text: &str| Attribute::Comment(text.to_owned());
    let mut masks = of_key(&old);
    masks.protection_storage_masks = Some(vec![ProtectionStorageMask::SOFTWARE]);
    let mut both = with(&old, vec![Attribute::ActivationDate(COME)]);
    both.offset = Some(0);
    for (request, reason) in [
        (of_key("no such key"), ObjectNotFound),
        (of_key(&private), InvalidObjectType),
        (of_key(&gone), KeyValueNotPresent),
        (of_key(&replaced), InvalidField),
        (masks, FeatureNotSupported),
        (both, InvalidField),
        (with(&old, vec![name("taken")]), InvalidField),
        (with(&old, vec![Attribute::InitialDate(1)]), InvalidField),
        (with(&old, vec![twice("a"), twice("b")]), InvalidField),
        (
            with(&old, vec![Attribute::Pkcs12FriendlyName("a".into())]),
            FeatureNotSupported,
        ),
        (
            with(&old, vec![link(LinkType::ReplacedObjectLink)]),
            InvalidField,
        ),
        (
            with(&old, vec![link(LinkType::ReplacementObjectLink)]),
            InvalidField,
        ),
        (with(&old, vec![name("x"); 1001]), FeatureNotSupported),
    ] {
        assert_eq!(lab.re_key("lab", V, &request), Err(reason), "{request:?}");
    }
    // Of another client: as if it were not there.
    assert_eq!(lab.re_key("other", V, &of_key(&old)), Err(ObjectNotFound));
    // Without its own permission, whatever others the client has.
    let denied = lab.re_key("reader", V, &of_key(&old));
    assert_eq!(denied, Err(ResultReason::PermissionDenied));

    for (request, reason) in [
        (of_pair("no such key"), ObjectNotFound),
        (of_pair(&public), InvalidObjectType),
        (of_pair(&old), InvalidObjectType),
        (
            ReKeyKeyPairRequest {
                // It would be of two objects.
                common_attributes: Some(vec![name("both")]),
                ..of_pair(&private)
            },
            InvalidField,
        ),
        (
            ReKeyKeyPairRequest {
                private_key_attributes: Some(vec![Attribute::CryptographicLength(384)]),
                ..of_pair(&private)
            },
            InvalidField,
        ),
        (
            ReKeyKeyPairRequest {
                public_protection_storage_masks: Some(vec![ProtectionStorageMask::SOFTWARE]),
                ..of_pair(&private)
            },
            FeatureNotSupported,
        ),
    ] {
        assert_eq!(lab.re_key_pair(V, &request), Err(reason), "{request:?}");
    }
    assert_eq!((lab.objects(), lab.keys(), lab.rows().len()), before);
    assert_eq!(lab.stored(&old), was);

    // Half a pair is no pair.
    lab.destroy(&public).unwrap();
    let refused = lab.re_key_pair(V, &of_pair(&private));
    assert_eq!(refused, Err(KeyValueNotPresent));
    let said = lab.attributes(V, &private);
    let to_public = said.iter().find(|one| one.tag() == Tag::Link).unwrap();
    lab.change(&private, Change::Delete(Some(to_public.clone()), None))
        .unwrap();
    let refused = lab.re_key_pair(V, &of_pair(&private));
    assert_eq!(refused, Err(InvalidField));
    // The refusal is written, of the key that was asked for.
    let lines = lab.texts(&format!(
        "SELECT outcome FROM audit WHERE operation = 'Re-key' AND object_id = '{gone}'"
    ));
    assert_eq!(lines, [[Some("failed: KeyValueNotPresent".to_owned())]]);
    lab.settled();
}

/// A key has one replacement (KMIP 2.1, section 11.28). A client that wants
/// another takes the link away first.
#[test]
fn a_key_is_replaced_once() {
    let lab = Lab::new();
    let old = lab.create_with(V, vec![name("mine")]).unwrap();
    let new = lab.re_key("lab", V, &of_key(&old)).unwrap();
    let again = lab.re_key("lab", V, &of_key(&old));
    assert_eq!(again, Err(ResultReason::InvalidField));
    let link = Attribute::Link(Link::new(LinkType::ReplacementObjectLink, new.as_str()));
    lab.change(&old, Change::Delete(Some(link), None)).unwrap();
    let other = lab.re_key("lab", V, &of_key(&old)).unwrap();
    // The name stays where it went.
    assert_eq!(lab.locate(V, vec![name("mine")]), [new]);
    assert_eq!(names(&lab.attributes(V, &other)), [""; 0]);
    lab.settled();
}

/// What the old key has used is not given back to it: only the new one
/// starts from the total.
#[test]
fn the_usage_limits_of_the_old_key_stay_as_they_are() {
    let lab = Lab::new();
    let old = lab
        .create_with(V, vec![Attribute::ActivationDate(COME), limits(100, None)])
        .unwrap();
    let request = kmipkit::protocol::operations::EncryptRequest {
        unique_identifier: Some(Identifier::Id(old.clone())),
        cryptographic_parameters: Some(kmipkit::protocol::attributes::CryptographicParameters {
            block_cipher_mode: Some(kmipkit::spec::BlockCipherMode::Gcm.into()),
            random_iv: Some(true),
            tag_length: Some(16),
            ..Default::default()
        }),
        data: Some(vec![7; 30].into()),
        ..Default::default()
    };
    let item = RequestBatchItem::new(Operation::Encrypt, request.encode(V).unwrap());
    lab.one("lab", V, item).unwrap();
    let new = lab.re_key("lab", V, &of_key(&old)).unwrap();
    assert!(lab.attributes(V, &new).contains(&limits(100, Some(100))));
    assert!(lab.attributes(V, &old).contains(&limits(100, Some(70))));
    lab.settled();
}

#[test]
fn a_new_pair_takes_the_place_of_the_old_one_in_every_version() {
    let lab = Lab::new();
    for version in Version::ALL {
        let come = Attribute::ActivationDate(COME);
        let (private, public) = pair_with(
            &lab,
            vec![come.clone(), name("d"), vendor("d")],
            vec![come.clone(), name("Q")],
        )
        .unwrap();
        let request = ReKeyKeyPairRequest {
            private_key_attributes: Some(vec![name("d2")]),
            public_key_attributes: Some(vec![name("Q2")]),
            ..of_pair(&private)
        };
        let (new_private, new_public) = lab.re_key_pair(version, &request).unwrap();
        for (old, new, all, other, kind) in [
            (
                &private,
                &new_private,
                ["d", "d2"],
                &new_public,
                LinkType::PublicKeyLink,
            ),
            (
                &public,
                &new_public,
                ["Q", "Q2"],
                &new_private,
                LinkType::PrivateKeyLink,
            ),
        ] {
            let (was, is) = (lab.attributes(version, old), lab.attributes(version, new));
            assert_eq!(names(&is), all, "{version:?}");
            assert_eq!(names(&was), [""; 0], "{version:?}");
            assert_eq!(linked(&is, kind).as_ref(), Some(other));
            let replaced = linked(&is, LinkType::ReplacedObjectLink);
            assert_eq!(replaced.as_ref(), Some(old));
            let replacement = linked(&was, LinkType::ReplacementObjectLink);
            assert_eq!(replacement.as_ref(), Some(new));
            assert_eq!(is.iter().filter_map(Attribute::as_link).count(), 2);
            if version != Version::V2_0 {
                assert_eq!(rotation(&was), (None, Some(0), Some(false)));
                let (date, generation, latest) = rotation(&is);
                assert!(date.is_some());
                assert_eq!((generation, latest), (Some(1), Some(true)));
            }
            for tag in [
                Tag::CryptographicAlgorithm,
                Tag::CryptographicLength,
                Tag::CryptographicDomainParameters,
                Tag::CryptographicUsageMask,
                Tag::ObjectType,
                Tag::State,
                Tag::KeyFormatType,
                Tag::ActivationDate,
            ] {
                let of = |said: &[Attribute]| -> Vec<Attribute> {
                    let of = said.iter().filter(|one| one.tag() == tag);
                    of.cloned().collect()
                };
                assert_eq!(of(&is), of(&was), "{version:?} {tag:?}");
                assert_eq!(of(&is).len(), 1, "{version:?} {tag:?}");
            }
        }
        assert!(lab.attributes(version, &new_private).contains(&vendor("d")));
        let given = |id: &str| lab.get(version, id, None).unwrap();
        assert_ne!(given(&public), given(&new_public));
        // Each object that changed has its line.
        for id in [&private, &public, &new_private, &new_public] {
            let lines = lab.texts(&format!(
                "SELECT outcome FROM audit WHERE operation = 'Re-key Key Pair' AND \
                 object_id = '{id}' AND outcome IS NOT NULL"
            ));
            assert_eq!(lines, [[Some("success".to_owned())]], "{version:?}");
        }
        for id in [&new_private, &new_public] {
            lab.change(id, no_names()).unwrap();
        }
    }
    lab.settled();
}

#[test]
fn a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one() {
    makings::a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one(&Lab::new());
    makings::a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one(&stateless());
}

/// The server falls between the two: the one that starts finds the old key
/// as it was, and destroys the new one.
#[test]
fn a_server_that_starts_undoes_a_new_key_that_was_not_saved() {
    let mut lab = Lab::new();
    let old = lab.create_with(V, vec![name("mine")]).unwrap();
    let was = lab.stored(&old);
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.re_key("lab", V, &of_key(&old)).unwrap_err();
    assert_eq!(lab.keys().len(), 2);
    lab.restart();
    lab.pass();
    assert_eq!(lab.keys(), [Some(old.clone())]);
    assert_eq!(lab.stored(&old), was);
    assert_eq!(lab.locate(V, vec![name("mine")]), [old]);
    lab.settled();
}

/// The old key changes while the backend makes the new one: the new one
/// would not be what the old one is now, and it is undone.
#[test]
fn a_key_that_changes_meanwhile_is_not_replaced() {
    let lab = Lab::new();
    type Meanwhile<'a> = &'a dyn Fn(&str);
    let meanwhile: [Meanwhile<'_>; 4] = [
        &|id| lab.destroy(id).unwrap(),
        &|id| lab.obliterate("lab", id).unwrap(),
        &|id| {
            let comment = Attribute::Comment("later".to_owned());
            lab.change(id, Change::Add(comment)).unwrap();
        },
        &|id| drop(lab.re_key("lab", V, &of_key(id)).unwrap()),
    ];
    for (n, change) in meanwhile.iter().enumerate() {
        let old = lab.create_with(V, vec![name(&format!("{n}"))]).unwrap();
        let stop = Stop::default();
        lab.cuts.next("create_key", Cut::Stopped(stop.clone()));
        let told = std::thread::scope(|scope| {
            let again = scope.spawn(|| lab.re_key("lab", V, &of_key(&old)));
            stop.wait();
            change(&old);
            stop.go();
            again.join().unwrap()
        });
        assert_eq!(told, Err(ResultReason::GeneralFailure), "{n}");
        assert_eq!(
            lab.phases()
                .iter()
                .filter(|phase| *phase == "undone")
                .count(),
            n + 1
        );
    }
    // What is not copied does not matter: here, that it was served.
    let old = lab.create().unwrap();
    let stop = Stop::default();
    lab.cuts.next("create_key", Cut::Stopped(stop.clone()));
    std::thread::scope(|scope| {
        let again = scope.spawn(|| lab.re_key("lab", V, &of_key(&old)));
        stop.wait();
        lab.get(V, &old, None).unwrap();
        stop.go();
        again.join().unwrap().unwrap();
    });
    lab.settled();
}

/// An operation that has the old key ends first, and the new key is saved
/// by what it leaves.
#[test]
fn a_key_that_another_operation_has_is_waited_for() {
    let lab = Lab::new();
    for (cut, told) in [
        // It is destroyed, and so there is nothing to replace.
        (None, Err(ResultReason::GeneralFailure)),
        // The backend refuses, and it is as it was.
        (Some(Cut::Refused(ErrorKind::Denied)), Ok(())),
    ] {
        let old = lab.create().unwrap();
        let stop = Stop::default();
        lab.cuts.next("destroy_key", Cut::Stopped(stop.clone()));
        let refuses = cut.is_some();
        if let Some(cut) = cut {
            lab.cuts.next("destroy_key", cut);
        }
        let answer = std::thread::scope(|scope| {
            let destroyed = scope.spawn(|| lab.destroy(&old));
            stop.wait();
            let keys = lab.keys().len();
            let again = scope.spawn(|| lab.re_key("lab", V, &of_key(&old)));
            while lab.keys().len() == keys {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(100));
            assert!(!again.is_finished(), "it waits");
            stop.go();
            assert_eq!(destroyed.join().unwrap().is_err(), refuses);
            again.join().unwrap()
        });
        assert_eq!(answer.map(drop), told);
    }
    lab.settled();
}

/// The four *Rotate* attributes a client gives go to the new key, and a key
/// that would have to be replaced by itself is not made.
#[test]
fn what_a_client_says_of_the_rotation_goes_to_the_new_key() {
    let lab = Lab::new();
    for version in [Version::V2_1, Version::V3_0] {
        let given = vec![
            Attribute::RotateAutomatic(false),
            Attribute::RotateInterval(60),
            Attribute::RotateName(RotateName::new("the set")),
            Attribute::RotateOffset(10),
        ];
        let old = lab.create_with(version, given.clone()).unwrap();
        let new = lab.re_key("lab", version, &of_key(&old)).unwrap();
        for id in [&old, &new] {
            let said = lab.attributes(version, id);
            assert!(given.iter().all(|given| said.contains(given)), "{said:?}");
        }
        let changed = lab.change(&new, Change::Set(Attribute::RotateInterval(70)));
        changed.unwrap_err();
        let name = Attribute::RotateName(RotateName::new("another"));
        lab.change(&new, Change::Set(name.clone())).unwrap();
        assert!(lab.attributes(version, &new).contains(&name));
        let itself = vec![
            Attribute::RotateAutomatic(true),
            Attribute::RotateInterval(60),
        ];
        let refused = lab.create_with(version, itself).unwrap_err();
        assert_eq!(refused, ResultReason::FeatureNotSupported);
    }
}
