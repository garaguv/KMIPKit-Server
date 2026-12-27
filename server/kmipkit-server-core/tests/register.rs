//! *Register*, *Get* and *Obliterate*, against a real PostgreSQL and the
//! fake backend: what goes to the plugin and what stays in the catalogue,
//! what *Get* gives back and what it refuses, and an object that is
//! removed with everything but its audit trail.

mod lab;

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::CryptographicDomainParameters;
use kmipkit::protocol::objects::{
    Certificate, KeyBlock, KeyMaterial, KeyValue, ManagedObject, OpaqueObject, SecretData,
};
use kmipkit::spec::{CertificateType, RecommendedCurve, SecretDataType};
use lab::*;

const V21: Version = Version::V2_1;
const V30: Version = Version::V3_0;
const KEY: [u8; 32] = *b"0123456789abcdef0123456789abcdef";

/// Every integer of `item` with this tag becomes `to`.
fn set(item: &mut ttlv::Ttlv, tag: Tag, to: i32) {
    match &mut item.value {
        ttlv::Value::Integer(value) if item.tag == tag => *value = to,
        ttlv::Value::Structure(fields) => fields.iter_mut().for_each(|field| set(field, tag, to)),
        _ => {}
    }
}

fn usage() -> Attribute {
    Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT)
}

fn key() -> ManagedObject {
    ManagedObject::SymmetricKey(KeyBlock::raw(
        KEY.to_vec(),
        CryptographicAlgorithm::Aes,
        256,
    ))
}

fn transparent_key() -> ManagedObject {
    let mut block = KeyBlock::raw(KEY.to_vec(), CryptographicAlgorithm::Aes, 256);
    block.key_format_type = KeyFormatType::TransparentSymmetricKey.into();
    block.key_value = Some(KeyValue::Plain {
        key_material: KeyMaterial::TransparentSymmetricKey {
            key: KEY.to_vec().into(),
        },
        attributes: Vec::new(),
    });
    ManagedObject::SymmetricKey(block)
}

fn password() -> ManagedObject {
    let block = KeyBlock::new(KeyFormatType::Raw, b"password".to_vec());
    ManagedObject::SecretData(SecretData::new(SecretDataType::Password, block))
}

fn opaque() -> ManagedObject {
    ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: 0x8012_3456,
        opaque_data_value: KEY.to_vec().into(),
    })
}

/// An RSA key pair of the test: its public key in PKCS#1.
fn public_key() -> ManagedObject {
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let block = KeyBlock::new(KeyFormatType::Pkcs1, rsa.public_key_to_der_pkcs1().unwrap())
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .cryptographic_length(2048);
    ManagedObject::PublicKey(block)
}

fn certificate() -> ManagedObject {
    certificate_of("a test")
}

fn certificate_of(common_name: &str) -> ManagedObject {
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::{X509, X509NameBuilder};

    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)
        .unwrap();
    let name = name.build();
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

fn first<T>(attributes: &[Attribute], pick: impl Fn(&Attribute) -> Option<T>) -> Option<T> {
    attributes.iter().find_map(pick)
}

fn fresh(lab: &Lab, id: &str) -> Option<bool> {
    first(&lab.attributes(V21, id), |attribute| match attribute {
        Attribute::Fresh(fresh) => Some(*fresh),
        _ => None,
    })
}

/// What the catalogue keeps of every object, in hexadecimal.
fn shells(lab: &Lab) -> Vec<String> {
    let sql = "SELECT coalesce(encode(public_part, 'hex'), '') FROM objects ORDER BY seq";
    let shell = |row: Vec<Option<String>>| row[0].clone().unwrap();
    lab.texts(sql).into_iter().map(shell).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn what_is_registered_is_what_get_gives_in_each_version() {
    let lab = Lab::new();
    let objects = [
        (key(), vec![usage()]),
        (transparent_key(), vec![usage()]),
        (password(), vec![]),
        (opaque(), vec![]),
        (public_key(), vec![usage()]),
        (certificate(), vec![]),
    ];
    for (object, attributes) in objects {
        for version in [Version::V2_0, V21, V30] {
            let id = lab.register(version, &object, attributes.clone()).unwrap();
            for other in [Version::V2_0, V21, V30] {
                assert_eq!(
                    lab.get(other, &id, None).unwrap(),
                    object,
                    "{version} {other}"
                );
            }
            let said = lab.attributes(V21, &id);
            let object_type = first(&said, |attribute| match attribute {
                Attribute::ObjectType(object_type) => Some(*object_type),
                _ => None,
            });
            assert_eq!(object_type, Some(object.object_type().into()));
        }
    }
    // Four kinds have a secret, which the backend keeps; two have none.
    let keys = lab.objects().iter().filter(|object| object.2).count();
    assert_eq!((keys, lab.objects().len()), (12, 18));
    assert_eq!(lab.keys().len(), 12);
    // No secret is in the catalogue.
    for shell in shells(&lab) {
        assert!(!shell.is_empty());
        assert!(!shell.contains(&hex(&KEY)) && !shell.contains(&hex(b"password")));
    }
    lab.settled();
}

#[test]
fn a_registered_object_has_what_it_says_of_itself_and_what_the_server_sets() {
    let lab = Lab::new();
    let more = vec![
        usage(),
        Attribute::OriginalCreationDate(1_000_000),
        Attribute::Name(Name::new("a registered key")),
    ];
    let id = lab.register(V21, &transparent_key(), more).unwrap();
    let said = lab.attributes(V21, &id);
    let transparent = KeyFormatType::TransparentSymmetricKey;
    for expected in [
        // The Key Block says them, and the request did not.
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(256),
        Attribute::KeyFormatType(transparent.into()),
        Attribute::OriginalCreationDate(1_000_000),
        Attribute::Fresh(true),
        Attribute::Extractable(true),
        Attribute::State(State::PreActive.into()),
    ] {
        assert!(said.contains(&expected), "{expected:?}");
    }
    // KMIP 2.1, section 4.21: the Digest of the default format and the
    // one of the format it came in, which the server computes: the fake
    // backend gives none.
    let formats: Vec<_> = said
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::Digest(digest) => digest.key_format_type,
            _ => None,
        })
        .collect();
    assert_eq!(formats, [KeyFormatType::Raw, transparent]);

    // A key the server makes has its date of creation from the server.
    let dated = vec![Attribute::OriginalCreationDate(1_000_000)];
    assert_eq!(
        lab.create_with(V21, dated),
        Err(ResultReason::AttributeReadOnly)
    );

    let id = lab.register(V21, &certificate(), vec![]).unwrap();
    let said = lab.attributes(V21, &id);
    assert!(said.contains(&Attribute::CertificateSubjectCn("a test".to_owned())));
    assert!(said.contains(&Attribute::CertificateType(CertificateType::X509.into())));
    // Its format is Raw in KMIP 3.0 and X.509 before (tables 117 and 81),
    // and that of its digest.
    for (version, format) in [
        (Version::V2_0, KeyFormatType::X509),
        (V21, KeyFormatType::X509),
        (V30, KeyFormatType::Raw),
    ] {
        let said = lab.attributes(version, &id);
        assert!(said.contains(&Attribute::KeyFormatType(format.into())));
        let digest = first(&said, |attribute| match attribute {
            Attribute::Digest(digest) => digest.key_format_type,
            _ => None,
        });
        assert_eq!(digest, Some(format.into()));
        for tag in [
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
            Tag::X509CertificateIdentifier,
            Tag::X509CertificateIssuer,
            Tag::X509CertificateSubject,
        ] {
            let has = said.iter().any(|attribute| attribute.tag() == tag);
            assert!(has, "{version} {tag:?}");
        }
    }
    lab.settled();
}

#[test]
fn register_refuses_what_it_would_not_keep_and_makes_nothing() {
    let lab = Lab::new();
    let reason = |object: &ManagedObject, attributes: Vec<Attribute>| {
        lab.register(V21, object, attributes).unwrap_err()
    };
    // A key without what it is for.
    assert_eq!(reason(&key(), vec![]), ResultReason::InvalidField);
    // The attributes and the object do not agree.
    let other_length = vec![usage(), Attribute::CryptographicLength(128)];
    assert_eq!(
        reason(&key(), other_length),
        ResultReason::InvalidAttributeValue
    );
    // What the server sets from the object may be said, if it is the same.
    let same = vec![usage(), Attribute::CryptographicLength(256)];
    lab.register(V21, &key(), same).unwrap();
    // A private key in a format of another kind of key (`formats.rs` has
    // the keys this server reads).
    let private = ManagedObject::PrivateKey(KeyBlock::raw(
        KEY.to_vec(),
        CryptographicAlgorithm::Rsa,
        2048,
    ));
    assert_eq!(
        reason(&private, vec![usage()]),
        ResultReason::FeatureNotSupported
    );
    // One value of what has one, although the object says it too.
    let twice = vec![
        usage(),
        Attribute::CryptographicLength(256),
        Attribute::CryptographicLength(256),
    ];
    assert_eq!(reason(&key(), twice), ResultReason::AttributeSingleValued);
    // What the server does not read in the object is one that can be.
    let wrong = [
        Attribute::CryptographicLength(-42),
        Attribute::CryptographicAlgorithm(Enumerated::Unknown(0x8000_0001)),
    ];
    for wrong in wrong {
        assert_eq!(
            reason(&password(), vec![wrong]),
            ResultReason::InvalidAttributeValue
        );
    }
    let curve = Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
        qlength: None,
        recommended_curve: Some(RecommendedCurve::P256.into()),
    });
    assert_eq!(
        reason(&certificate(), vec![curve]),
        ResultReason::InvalidAttribute
    );
    // A name of a certificate that no attribute can have.
    assert_eq!(
        reason(&certificate_of("foo\0bar"), vec![]),
        ResultReason::InvalidAttributeValue
    );
    // The rules of an attribute are those of Create.
    let read_only = vec![usage(), Attribute::InitialDate(1)];
    assert_eq!(reason(&key(), read_only), ResultReason::AttributeReadOnly);
    assert_eq!(lab.objects().len(), 1);
    assert_eq!(lab.keys().len(), 1);
    lab.settled();
}

#[test]
fn a_register_that_is_cut_leaves_no_key_and_no_object() {
    let lab = Lab::new();
    // The backend took the key and the answer was lost.
    lab.cuts.next("import_key", Cut::AnswerLost);
    assert_eq!(
        lab.register(V21, &key(), vec![usage()]),
        Err(ResultReason::ProtectionStorageUnavailable)
    );
    assert_eq!(lab.keys().len(), 1);
    lab.pass();
    assert!(lab.keys().is_empty());
    assert!(lab.objects().is_empty());
    assert_eq!(lab.rows().last().unwrap().0, "import");
    lab.settled();
}

#[test]
fn get_refuses_what_must_not_leave_and_says_why() {
    let lab = Lab::new();
    let sensitive = vec![usage(), Attribute::Sensitive(true)];
    let id = lab.register(V21, &key(), sensitive).unwrap();
    assert_eq!(lab.get(V21, &id, None), Err(ResultReason::Sensitive));
    let stays = vec![usage(), Attribute::Extractable(false)];
    let id = lab.register(V21, &key(), stays).unwrap();
    assert_eq!(lab.get(V21, &id, None), Err(ResultReason::NotExtractable));
    // Sensitive is of any object: the test case BL-M-12 has a public key.
    let sensitive = vec![usage(), Attribute::Sensitive(true)];
    let id = lab.register(V21, &public_key(), sensitive).unwrap();
    assert_eq!(lab.get(V21, &id, None), Err(ResultReason::Sensitive));

    let id = lab.register(V21, &key(), vec![usage()]).unwrap();
    // Not there, and not this client's.
    let nobody = "00000000-0000-4000-8000-000000000000";
    assert_eq!(
        lab.get(V21, nobody, None),
        Err(ResultReason::ObjectNotFound)
    );
    let theirs = lab.one("other", V21, get_item(V21, Some(&id), None));
    assert_eq!(theirs.unwrap_err(), ResultReason::ObjectNotFound);
    // A format the server does not convert to.
    assert_eq!(
        lab.get(V21, &id, Some(KeyFormatType::Pkcs8)),
        Err(ResultReason::KeyFormatTypeNotSupported)
    );
    // The same bytes in the other format of a symmetric key.
    assert_eq!(
        lab.get(V21, &id, Some(KeyFormatType::TransparentSymmetricKey)),
        Ok(transparent_key())
    );
    // Destroyed: the test case BL-M-8.
    lab.destroy(&id).unwrap();
    assert_eq!(lab.get(V21, &id, None), Err(ResultReason::ObjectDestroyed));

    let lines = lab.audit();
    let gets: Vec<_> = lines.iter().filter(|line| line.1 == "Get").collect();
    assert_eq!(gets.len(), 8);
    assert!(gets.iter().all(|line| line.2));
    assert_eq!(gets[0].3, "failed: Sensitive");
    assert_eq!(gets[6].3, "success");
    lab.settled();
}

#[test]
fn a_key_is_fresh_until_it_is_given() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    assert_eq!(fresh(&lab, &id), Some(true));
    // A Get that is refused gives nothing.
    assert!(lab.get(V21, &id, Some(KeyFormatType::Pkcs8)).is_err());
    assert_eq!(fresh(&lab, &id), Some(true));
    let given = lab.get(V21, &id, None).unwrap();
    assert_eq!(given.key_bytes().map(<[u8]>::len), Some(32));
    assert_eq!(fresh(&lab, &id), Some(false));
    lab.get(V21, &id, None).unwrap();
    assert_eq!(fresh(&lab, &id), Some(false));
    // Without an identifier: the object the batch left.
    let batch = vec![create_item(V21), get_item(V21, None, None)];
    let mut request = RequestMessage::new(V21, batch);
    for (number, item) in request.batch_items.iter_mut().enumerate() {
        item.unique_batch_item_id = Some(vec![number as u8]);
    }
    assert!(answer_of(&lab.ask_as("lab", &request), 1).is_ok());
    lab.settled();
}

#[test]
fn an_object_of_the_catalogue_alone_is_destroyed_without_the_backend() {
    let lab = Lab::new();
    let id = lab.register(V21, &public_key(), vec![usage()]).unwrap();
    // A plugin that panics if it is called.
    lab.cuts.next("destroy_key", Cut::Panic);
    lab.destroy(&id).unwrap();
    assert_eq!(lab.state(&id), State::Destroyed);
    assert_eq!(lab.get(V21, &id, None), Err(ResultReason::ObjectDestroyed));
    assert_eq!(lab.destroy(&id), Err(ResultReason::ObjectDestroyed));
    // What it was is gone from the catalogue too: its form is left, for an
    // Export (decision 0065).
    let form = lab.stored(&id).public.unwrap();
    assert!(form.len() < 80, "{} bytes", form.len());

    // One in use is not destroyed: its date of activation has come.
    let active = vec![usage(), Attribute::ActivationDate(1)];
    let lab = Lab::declaring(|capabilities| capabilities.keeps.clear());
    let id = lab.register(V21, &certificate(), active).unwrap();
    assert_eq!(lab.state(&id), State::Active);
    assert_eq!(lab.destroy(&id), Err(ResultReason::WrongKeyLifecycleState));
    lab.settled();
}

/// The steps of the test case BL-M-20-30 but the last, whose expected
/// answer the specification does not have.
#[test]
fn obliterate_removes_the_object_and_its_key_and_the_audit_trail_stays() {
    let lab = Lab::new();
    let id = lab.register(V30, &key(), vec![usage()]).unwrap();
    assert_eq!(lab.obliterate("lab", &id), Ok(()));
    // KMIP 3.0, section 6.1.41: "any attempt to reference an object with
    // the Unique Identifier SHALL return an Object Not Found error".
    let gone = Err(ResultReason::ObjectNotFound);
    let references = [Tag::Name, Tag::State, Tag::ObjectType];
    assert_eq!(lab.attributes_as("lab", V30, &id, &references), gone);
    assert_eq!(
        lab.get(V30, &id, None),
        gone.clone().map(|_: Vec<Attribute>| key())
    );
    assert_eq!(lab.destroy(&id), Err(ResultReason::ObjectNotFound));
    assert_eq!(
        lab.obliterate("lab", &id),
        Err(ResultReason::ObjectNotFound)
    );
    assert!(lab.objects().is_empty());
    assert!(lab.keys().is_empty());
    let attributes = lab.texts("SELECT count(*)::text FROM attributes");
    assert_eq!(attributes[0][0].as_deref(), Some("0"));

    // The audit trail still says what was done to it, and who asked.
    let sql = format!(
        "SELECT operation, coalesce(outcome, '-') FROM audit WHERE object_id = '{id}' ORDER BY seq"
    );
    let lines: Vec<_> = lab
        .texts(&sql)
        .into_iter()
        .map(|line| (line[0].clone().unwrap(), line[1].clone().unwrap()))
        .collect();
    let line = |operation: &str, outcome: &str| (operation.to_owned(), outcome.to_owned());
    assert_eq!(
        lines[..4],
        [
            line("Register", "-"),
            line("Register", "success"),
            line("Obliterate", "-"),
            line("Obliterate", "success"),
        ]
    );
    assert!(lines.len() > 4);
    lab.settled();
}

#[test]
fn obliterate_is_of_3_0_and_of_whoever_has_its_permission() {
    let lab = Lab::new();
    let id = lab.register(V30, &key(), vec![usage()]).unwrap();
    // "reader" has the permissions that are written for it, and no other.
    assert_eq!(
        lab.obliterate("reader", &id),
        Err(ResultReason::PermissionDenied)
    );
    // Another client has the permission, and not the object.
    assert_eq!(
        lab.obliterate("other", &id),
        Err(ResultReason::ObjectNotFound)
    );
    // KMIP 2.1 has no such operation, and the library does not write it:
    // the request of 3.0 is made to say it is of 2.1, and it is not a
    // message of 2.1.
    let request = RequestMessage::new(V30, vec![obliterate_item(V30, &id)]);
    let response = lab.ask_changed("lab", &request, |message| {
        set(message, Tag::ProtocolVersionMajor, 2);
        set(message, Tag::ProtocolVersionMinor, 1);
    });
    assert_eq!(answer_of(&response, 0), Err(ResultReason::InvalidMessage));
    assert_eq!(lab.objects().len(), 1);

    // An object in any state, and one that has no key: a certificate, and
    // a key that was destroyed.
    let certificate = lab.register(V30, &certificate(), vec![]).unwrap();
    lab.destroy(&id).unwrap();
    for id in [&id, &certificate] {
        assert_eq!(lab.obliterate("lab", id), Ok(()));
    }
    assert!(lab.objects().is_empty());
    lab.settled();
}

#[test]
fn an_obliterate_that_is_cut_leaves_the_object_destroyed_and_is_asked_again() {
    // Nobody knows whether the backend destroyed the key; and it did, and
    // the catalogue did not save it: the fifth write of a destruction is
    // the first of its last step.
    for cut in 0..2 {
        let lab = Lab::new();
        let id = lab.register(V30, &key(), vec![usage()]).unwrap();
        match cut {
            0 => lab.cuts.next("destroy_key", Cut::RequestLost),
            _ => lab.store.fail_at(5),
        }
        assert_eq!(
            lab.obliterate("lab", &id),
            Err(ResultReason::GeneralFailure),
            "cut {cut}"
        );
        // The task finishes the destruction, as it finishes any: the key
        // is gone and the object says so.
        lab.store.fail_at(0);
        lab.pass();
        assert!(lab.keys().is_empty());
        assert_eq!(lab.state(&id), State::Destroyed);
        // Asked again, the object is removed.
        assert_eq!(lab.obliterate("lab", &id), Ok(()));
        assert!(lab.objects().is_empty());
        lab.settled();
    }
}

#[test]
fn an_obliterate_whose_answer_would_not_fit_removes_nothing() {
    let lab = Lab::new();
    let id = lab.register(V30, &key(), vec![usage()]).unwrap();
    let mut request = RequestMessage::new(V30, vec![obliterate_item(V30, &id)]);
    request.header.maximum_response_size = Some(100);
    let response = lab.ask_as("lab", &request);
    assert_eq!(
        answer_of(&response, 0).unwrap_err(),
        ResultReason::ResponseTooLarge
    );
    // What a client is told failed is still there, with its key.
    assert_eq!(lab.objects(), [(id.clone(), State::PreActive, true)]);
    assert_eq!(lab.keys().len(), 1);
    assert_eq!(lab.obliterate("lab", &id), Ok(()));
    lab.settled();
}

#[test]
fn a_backend_that_destroys_later_has_nothing_removed_through_kmip() {
    let lab = Lab::declaring(|capabilities| {
        capabilities.destroy = kmipkit_plugin::DestroyKind::Scheduled;
    });
    let id = lab.register(V30, &key(), vec![usage()]).unwrap();
    assert_eq!(
        lab.obliterate("lab", &id),
        Err(ResultReason::OperationNotSupported)
    );
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    assert_eq!(lab.keys().len(), 1);
}

/// The first *Get* writes *Fresh*, and the others write nothing on the
/// object: they look at it again all the same.
#[test]
fn a_second_get_that_is_overtaken_gives_nothing() {
    let lab = Lab::new();
    let sensitive = || Change::Set(Attribute::Sensitive(true));
    type Overtakes<'a> = &'a dyn Fn(&str);
    let overtakes: [(Overtakes<'_>, ResultReason); 3] = [
        (
            &|id| lab.destroy(id).unwrap(),
            ResultReason::ObjectDestroyed,
        ),
        (
            &|id| lab.obliterate("lab", id).unwrap(),
            ResultReason::ObjectNotFound,
        ),
        (
            &|id| lab.change(id, sensitive()).unwrap(),
            ResultReason::Sensitive,
        ),
    ];
    for (overtake, reason) in overtakes {
        let id = lab.create().unwrap();
        lab.get(V30, &id, None).unwrap();
        let stop = Stop::default();
        lab.cuts.next("export_key", Cut::Stopped(stop.clone()));
        let given = std::thread::scope(|scope| {
            let get = scope.spawn(|| lab.get(V30, &id, None));
            stop.wait();
            overtake(&id);
            stop.go();
            get.join().unwrap()
        });
        assert_eq!(given, Err(reason));
        let lines = lab.audit();
        let last = lines.last().unwrap();
        assert_eq!(last.1, "Get");
        assert!(last.3.starts_with("failed"), "{last:?}");
    }
    lab.settled();
}

/// Two at once: both found it fresh, and only the first changes it.
#[test]
fn a_get_that_waited_for_another_changes_nothing() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    let stop = Stop::default();
    lab.cuts.next("export_key", Cut::Stopped(stop.clone()));
    std::thread::scope(|scope| {
        let get = scope.spawn(|| lab.get(V21, &id, None));
        stop.wait();
        lab.get(V21, &id, None).unwrap();
        let after = lab.attributes(V21, &id);
        // A date has seconds.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        stop.go();
        get.join().unwrap().unwrap();
        assert_eq!(lab.attributes(V21, &id), after);
    });
    assert_eq!(fresh(&lab, &id), Some(false));
}

#[test]
fn a_get_that_waited_for_a_destroy_gives_nothing() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    // The Get has read the object and has its key from the backend, and
    // stops there. The Destroy is then done whole.
    let stop = Stop::default();
    lab.cuts.next("export_key", Cut::Stopped(stop.clone()));
    let given = std::thread::scope(|scope| {
        let get = scope.spawn(|| lab.get(V21, &id, None));
        stop.wait();
        lab.destroy(&id).unwrap();
        stop.go();
        get.join().unwrap()
    });
    assert_eq!(given, Err(ResultReason::ObjectDestroyed));
    // The line says so, and nothing was written on the destroyed object.
    let lines = lab.audit();
    let last = lines.last().unwrap();
    assert_eq!(
        (last.1.as_str(), last.3.as_str()),
        ("Get", "failed: ObjectDestroyed")
    );
    assert_eq!(fresh(&lab, &id), Some(true));
    lab.settled();
}
