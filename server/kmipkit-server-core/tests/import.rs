//! *Import* and *Export* through the door, on a real catalogue and the fake
//! backend: what an object comes and goes with in each version, the states it
//! may come in, what is refused, and what a *Replace Existing* leaves when
//! anything is cut or changes meanwhile (decision 0065).

use kmipkit::protocol::attributes::{
    CryptographicParameters, Digest, RngParameters, UsageLimits, X509CertificateSubject,
};
use kmipkit::protocol::objects::{
    Certificate, KeyBlock, KeyValue, KeyWrappingData, OpaqueObject, SecretData,
};
use kmipkit::protocol::operations::{EncryptRequest, EncryptResponse, ExportRequest};
use kmipkit::spec::{
    BlockCipherMode, CertificateType, HashingAlgorithm, KeyWrapType, ObjectClass,
    ProtectionStorageMask, SecretDataType, UsageLimitsUnit, WrappingMethod,
};

mod lab;
use lab::makings::{self, COME, aes, bytes_of, importing};
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];

/// A backend that keeps no state: the catalogue alone has it.
fn stateless() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

fn with(more: Vec<Attribute>) -> Vec<Attribute> {
    let mut attributes = key_attributes();
    attributes.extend(more);
    attributes
}

fn in_state(state: State) -> Attribute {
    Attribute::State(state.into())
}

fn reason(code: RevocationReasonCode) -> Attribute {
    Attribute::RevocationReason(RevocationReason {
        code: code.into(),
        message: Some("said elsewhere".to_owned()),
    })
}

fn password() -> ManagedObject {
    let block = KeyBlock::new(KeyFormatType::Raw, b"password".to_vec());
    ManagedObject::SecretData(SecretData::new(SecretDataType::Password, block))
}

fn opaque() -> ManagedObject {
    ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: 0x8012_3456,
        opaque_data_value: vec![7; 9].into(),
    })
}

fn rsa() -> openssl::rsa::Rsa<openssl::pkey::Private> {
    openssl::rsa::Rsa::generate(2048).unwrap()
}

fn private_key() -> ManagedObject {
    ManagedObject::PrivateKey(
        KeyBlock::new(KeyFormatType::Pkcs1, rsa().private_key_to_der().unwrap())
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .cryptographic_length(2048),
    )
}

fn public_key() -> ManagedObject {
    ManagedObject::PublicKey(
        KeyBlock::new(
            KeyFormatType::Pkcs1,
            rsa().public_key_to_der_pkcs1().unwrap(),
        )
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .cryptographic_length(2048),
    )
}

/// A certificate, and its subject in DER.
fn certificate() -> (ManagedObject, Vec<u8>) {
    let key = openssl::pkey::PKey::from_rsa(rsa()).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "a test").unwrap();
    let name = name.build();
    let mut builder = openssl::x509::X509::builder().unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    let day = |after| openssl::asn1::Asn1Time::days_from_now(after).unwrap();
    builder.set_not_before(&day(0)).unwrap();
    builder.set_not_after(&day(1)).unwrap();
    let hash = openssl::hash::MessageDigest::sha256();
    builder.sign(&key, hash).unwrap();
    let der = builder.build().to_der().unwrap();
    let object = ManagedObject::Certificate(Certificate::new(CertificateType::X509, der));
    (object, name.to_der().unwrap())
}

fn sorted(mut attributes: Vec<Attribute>) -> Vec<String> {
    let mut texts: Vec<_> = attributes.drain(..).map(|one| format!("{one:?}")).collect();
    texts.sort();
    texts
}

/// The *Export* of one server is the *Import* of another, which then has the
/// same object: its bytes, and all its attributes but where the key is.
#[test]
fn what_is_exported_is_imported_whole_in_every_version() {
    for version in VERSIONS {
        let (here, there) = (Lab::new(), Lab::new());
        let uses = |mask| Attribute::CryptographicUsageMask(mask);
        let encrypt = uses(CryptographicUsageMask::ENCRYPT);
        let name = Attribute::Name(Name::new("the name"));
        let objects = [
            (aes(1), vec![encrypt.clone(), name]),
            (password(), vec![uses(CryptographicUsageMask::DERIVE_KEY)]),
            (opaque(), vec![]),
            (private_key(), vec![uses(CryptographicUsageMask::SIGN)]),
            (public_key(), vec![uses(CryptographicUsageMask::VERIFY)]),
            (certificate().0, vec![]),
        ];
        for (object, attributes) in objects {
            let id = here.register(version, &object, attributes).unwrap();
            let export = here.export(version, &id).unwrap();
            assert_eq!(export.unique_identifier, Identifier::Id(id.clone()));
            assert_eq!(export.object_type, object.object_type());
            assert_eq!(export.object, here.get(version, &id, None).unwrap());
            // An Export is not a Get: the object is Fresh still.
            assert!(export.attributes.contains(&Attribute::Fresh(true)));

            let request = importing(&id, &export.object, export.attributes.clone(), None);
            there.import(version, &request).unwrap();
            let came = there.export(version, &id).unwrap();
            assert_eq!(came.object, export.object);
            assert_eq!(sorted(came.attributes), sorted(export.attributes));
            // Its label in the backend is not what the client chose.
            assert_ne!(there.stored(&id).label().0, id);
        }
        for lab in [here, there] {
            lab.settled();
        }
    }
}

/// "All attributes MUST be set to the supplied values rather than any server
/// generated values".
#[test]
fn the_attributes_of_a_server_come_as_the_client_gives_them() {
    let lab = Lab::new();
    let generator = RngParameters {
        rng_algorithm: kmipkit::spec::RngAlgorithm::Drbg.into(),
        cryptographic_algorithm: None,
        cryptographic_length: None,
        hashing_algorithm: None,
        drbg_algorithm: None,
        recommended_curve: None,
        fips186_variation: None,
        prediction_resistance: None,
    };
    let limits = |count| {
        Attribute::UsageLimits(UsageLimits {
            total: 100,
            count: Some(count),
            unit: UsageLimitsUnit::Byte.into(),
        })
    };
    let given = vec![
        Attribute::InitialDate(COME),
        Attribute::LastChangeDate(COME + 1),
        Attribute::OriginalCreationDate(COME - 1),
        Attribute::Sensitive(true),
        Attribute::AlwaysSensitive(false),
        Attribute::Extractable(false),
        Attribute::NeverExtractable(false),
        Attribute::Fresh(false),
        Attribute::LeaseTime(77),
        Attribute::ShortUniqueIdentifier(vec![1, 2, 3]),
        Attribute::RandomNumberGenerator(generator),
        Attribute::RotateGeneration(4),
        Attribute::RotateDate(COME),
        Attribute::RotateLatest(true),
        limits(30),
    ];
    let request = importing("past", &aes(1), with(given.clone()), None);
    lab.import(V, &request).unwrap();
    let has = lab.attributes(V, "past");
    for attribute in &given {
        assert!(has.contains(attribute), "{attribute:?}");
        let tag = attribute.tag();
        assert_eq!(has.iter().filter(|has| has.tag() == tag).count(), 1);
    }

    // What it does not give the server sets, as of any new object.
    lab.import(V, &importing("new", &aes(1), key_attributes(), None))
        .unwrap();
    let has = lab.attributes(V, "new");
    assert!(has.contains(&Attribute::AlwaysSensitive(false)));
    assert!(
        has.iter()
            .any(|one| matches!(one, Attribute::InitialDate(date) if *date > COME))
    );

    // Where the key is, this server says.
    let mask = Attribute::ProtectionStorageMask(ProtectionStorageMask::ON_SYSTEM);
    lab.import(
        V,
        &importing("where", &aes(1), with(vec![mask.clone()]), None),
    )
    .unwrap();
    assert!(!lab.attributes(V, "where").contains(&mask));
    lab.settled();
}

#[test]
fn an_import_that_says_what_is_not_so_is_refused() {
    let lab = Lab::new();
    use ResultReason as R;
    let digest = Attribute::Digest(Digest {
        hashing_algorithm: HashingAlgorithm::Sha256.into(),
        digest_value: Some(vec![0; 32]),
        key_format_type: Some(KeyFormatType::Raw.into()),
    });
    let limits = Attribute::UsageLimits(UsageLimits {
        total: 10,
        count: Some(11),
        unit: UsageLimitsUnit::Byte.into(),
    });
    let twice = vec![Attribute::InitialDate(1), Attribute::InitialDate(2)];
    let ahead = Attribute::ActivationDate(now() + 1000);
    let refused = [
        (vec![digest], R::InvalidAttributeValue),
        (vec![limits], R::InvalidAttributeValue),
        (twice, R::AttributeSingleValued),
        (
            vec![Attribute::AlwaysSensitive(true)],
            R::InvalidAttributeValue,
        ),
        (
            vec![Attribute::NeverExtractable(true)],
            R::InvalidAttributeValue,
        ),
        (
            vec![Attribute::UniqueIdentifier(Identifier::Id("b".to_owned()))],
            R::InvalidAttributeValue,
        ),
        (
            vec![Attribute::ObjectType(ObjectType::PublicKey.into())],
            R::InvalidAttributeValue,
        ),
        (
            vec![Attribute::KeyFormatType(KeyFormatType::Pkcs1.into())],
            R::InvalidAttributeValue,
        ),
        (vec![Attribute::CertificateLength(5)], R::AttributeReadOnly),
        (vec![Attribute::ArchiveDate(5)], R::FeatureNotSupported),
        // Its past.
        (vec![in_state(State::Destroyed)], R::FeatureNotSupported),
        (
            vec![in_state(State::DestroyedCompromised)],
            R::FeatureNotSupported,
        ),
        (vec![Attribute::DestroyDate(5)], R::FeatureNotSupported),
        (
            vec![in_state(State::Active), ahead],
            R::InvalidAttributeValue,
        ),
        (vec![Attribute::CompromiseDate(5)], R::InvalidAttributeValue),
        (
            vec![
                Attribute::CompromiseOccurrenceDate(5),
                in_state(State::Active),
            ],
            R::InvalidAttributeValue,
        ),
        (
            vec![
                reason(RevocationReasonCode::KeyCompromise),
                in_state(State::Deactivated),
            ],
            R::InvalidAttributeValue,
        ),
    ];
    for (attributes, expected) in refused {
        let request = importing("a", &aes(1), with(attributes.clone()), None);
        assert_eq!(lab.import(V, &request), Err(expected), "{attributes:?}");
    }
    let class = Attribute::ObjectClass(ObjectClass::System.into());
    let request = importing("a", &aes(1), with(vec![class]), None);
    let refused = lab.import(Version::V3_0, &request);
    assert_eq!(refused, Err(R::InvalidAttributeValue));

    // The identifier.
    for id in ["", "a\0b", "a\nb", &"x".repeat(1025)] {
        let request = importing(id, &aes(1), key_attributes(), None);
        assert_eq!(lab.import(V, &request), Err(R::InvalidField), "{id:?}");
    }
    let mut request = importing("a", &aes(1), key_attributes(), None);
    request.unique_identifier =
        Identifier::Placeholder(kmipkit::spec::UniqueIdentifier::IdPlaceholder.into());
    assert_eq!(lab.import(V, &request), Err(R::InvalidField));

    // A key that is wrapped, and is to be kept so; or that nothing says how to open.
    let mut block = KeyBlock::new(KeyFormatType::Raw, vec![1; 40]);
    block.cryptographic_algorithm = Some(CryptographicAlgorithm::Aes.into());
    block.cryptographic_length = Some(256);
    block.key_value = Some(KeyValue::Wrapped(vec![1; 40].into()));
    block.key_wrapping_data = Some(KeyWrappingData {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: None,
        mac_signature_key_information: None,
        mac_signature: None,
        iv_counter_nonce: None,
        encoding_option: None,
    });
    let wrapped = ManagedObject::SymmetricKey(block);
    for (wrap, reason) in [
        (None, R::FeatureNotSupported),
        (Some(KeyWrapType::AsRegistered), R::FeatureNotSupported),
        (Some(KeyWrapType::NotWrapped), R::InvalidField),
    ] {
        let mut request = importing("a", &wrapped, key_attributes(), None);
        request.key_wrap_type = wrap.map(Into::into);
        assert_eq!(lab.import(V, &request), Err(reason));
    }

    // A certificate whose attributes are of another.
    let (object, subject) = certificate();
    let said = |subject| {
        vec![Attribute::X509CertificateSubject(X509CertificateSubject {
            subject_distinguished_name: subject,
            subject_alternative_names: Vec::new(),
        })]
    };
    let request = importing("cert", &object, said(vec![0x30, 0]), None);
    assert_eq!(lab.import(V, &request), Err(R::InvalidAttributeValue));
    lab.import(V, &importing("cert", &object, said(subject), None))
        .unwrap();

    assert_eq!(lab.objects().len(), 1);
    assert!(lab.keys().is_empty());
    lab.settled();
}

/// Each state it may come in, in a backend that keeps it and in one that does
/// not, and what the key does then (NIST SP 800-57; decision 0028).
#[test]
fn a_key_comes_in_the_state_it_had_and_is_used_as_its_state_says() {
    for (lab, keeps) in [(Lab::new(), true), (stateless(), false)] {
        for version in VERSIONS {
            let compromised = vec![
                in_state(State::Compromised),
                Attribute::CompromiseDate(COME + 5),
                Attribute::CompromiseOccurrenceDate(COME),
                reason(RevocationReasonCode::KeyCompromise),
            ];
            let retired = vec![
                in_state(State::Deactivated),
                Attribute::ActivationDate(COME),
                Attribute::DeactivationDate(COME + 9),
            ];
            let cases = [
                (vec![], State::PreActive),
                (vec![in_state(State::PreActive)], State::PreActive),
                (vec![Attribute::ActivationDate(COME)], State::Active),
                (vec![in_state(State::Active)], State::Active),
                (retired, State::Deactivated),
                (compromised, State::Compromised),
            ];
            for (place, (attributes, state)) in cases.into_iter().enumerate() {
                let id = format!("{version:?} {place}");
                let request = importing(&id, &aes(3), with(attributes.clone()), None);
                lab.import(version, &request).unwrap();
                assert_eq!(lab.state_in(version, &id), state);
                if keeps {
                    assert_eq!(lab.backend_state(&id), state);
                }
                let has = lab.attributes(version, &id);
                for attribute in attributes {
                    let of_state = matches!(attribute, Attribute::State(_));
                    assert!(of_state || has.contains(&attribute), "{attribute:?}");
                }
                let data = b"sixteen bytes...".to_vec();
                let request = EncryptRequest {
                    unique_identifier: Some(Identifier::Id(id)),
                    data: Some(data.into()),
                    ..Default::default()
                };
                let payload = request.encode(version).unwrap();
                let item = RequestBatchItem::new(Operation::Encrypt, payload);
                let used = lab.one("lab", version, item).map(drop);
                let by_its_state = matches!(
                    used,
                    Err(ResultReason::WrongKeyLifecycleState | ResultReason::PermissionDenied)
                );
                assert_eq!(by_its_state, state != State::Active, "{state:?}: {used:?}");
            }
        }
        // One that says no more than its state gets the date it is known.
        let request = importing("c", &aes(3), with(vec![in_state(State::Compromised)]), None);
        lab.import(V, &request).unwrap();
        let has = lab.attributes(V, "c");
        assert!(
            has.iter()
                .any(|one| matches!(one, Attribute::CompromiseDate(_)))
        );
        lab.settled();
    }
    // A date that is still to come moves no key of a backend that keeps its
    // state (decision 0037).
    let ahead = vec![Attribute::ActivationDate(now() + 1000)];
    let request = importing("ahead", &aes(3), with(ahead), None);
    let refused = Lab::new().import(V, &request);
    assert_eq!(refused, Err(ResultReason::FeatureNotSupported));
    stateless().import(V, &request).unwrap();
}

#[test]
fn an_identifier_that_is_taken_is_replaced_only_when_asked_and_allowed() {
    for version in VERSIONS {
        let lab = Lab::new();
        let name = || Attribute::Name(Name::new("the name"));
        let id = lab.create_with(version, vec![name()]).unwrap();
        let before = lab.stored(&id);
        let request = |replace| importing(&id, &aes(2), with(vec![name()]), replace);
        for replace in [None, Some(false)] {
            let refused = lab.import(version, &request(replace));
            assert_eq!(refused, Err(ResultReason::ObjectAlreadyExists));
        }
        // That of another client is as taken, asked in either way.
        let nameless = importing(&id, &aes(2), key_attributes(), Some(true));
        let refused = lab.import_as("other", version, &nameless);
        assert_eq!(refused, Err(ResultReason::ObjectAlreadyExists));
        assert_eq!(lab.stored(&id), before);

        // The name is its own, and stays; that of another object is not.
        lab.create_with(version, vec![Attribute::Name(Name::new("taken"))])
            .unwrap();
        let taken = with(vec![Attribute::Name(Name::new("taken"))]);
        let refused = lab.import(version, &importing(&id, &aes(2), taken, Some(true)));
        assert_eq!(refused, Err(ResultReason::NonUniqueNameAttribute));
        assert_eq!(lab.stored(&id), before);

        lab.import(version, &request(Some(true))).unwrap();
        assert_eq!(bytes_of(&lab.export(version, &id).unwrap().object), [2; 32]);
        assert_eq!(lab.locate(version, vec![name()]), [id.as_str()]);
        assert_eq!(lab.keys().len(), 2);
        let rows = lab.rows();
        assert_eq!(rows.last().unwrap().0, "replace");
        let sql = "SELECT outcome FROM audit WHERE operation = 'Import' ORDER BY seq";
        let said = lab.texts(sql).into_iter().flatten().flatten();
        let said: Vec<_> = said.filter(|said| said.starts_with("success")).collect();
        assert_eq!(
            said,
            [
                "success: it replaced the object that had the identifier",
                "success: the key of the object that was replaced was destroyed",
            ]
        );

        // Again, an object of another type, and one that is destroyed.
        let (certificate, _) = certificate();
        lab.import(version, &importing(&id, &certificate, vec![], Some(true)))
            .unwrap();
        assert_eq!(lab.keys().len(), 1);
        assert_eq!(lab.get(version, &id, None).unwrap(), certificate);
        lab.import(version, &request(Some(true))).unwrap();
        lab.destroy(&id).unwrap();
        lab.import(version, &request(Some(true))).unwrap();
        assert_eq!(lab.state_in(version, &id), State::PreActive);
        lab.settled();
    }
}

/// To replace an object destroys it, and that has its own permission.
#[test]
fn who_may_not_destroy_replaces_nothing_but_what_is_destroyed() {
    let lab = Lab::new();
    let request = |byte| importing("a", &aes(byte), key_attributes(), Some(true));
    lab.import_as("importer", V, &request(1)).unwrap();
    let before = lab.stored("a");
    let refused = lab.import_as("importer", V, &request(2));
    assert_eq!(refused, Err(ResultReason::PermissionDenied));
    assert_eq!(lab.stored("a"), before);
    // And who may neither import nor export does not.
    let refused = lab.import_as("reader", V, &request(2));
    assert_eq!(refused, Err(ResultReason::PermissionDenied));
    let refused = lab.export_as("reader", V, "a").map(drop);
    assert_eq!(refused, Err(ResultReason::PermissionDenied));
    lab.settled();
}

#[test]
fn an_import_that_is_cut_leaves_what_there_was_or_the_new_object() {
    makings::an_import_that_is_cut_leaves_what_there_was_or_the_new_object(&Lab::new());
    makings::an_import_that_is_cut_leaves_what_there_was_or_the_new_object(&stateless());
}

/// The same of what the catalogue keeps whole, in the place of a key: there is
/// no key to make, and one that goes.
#[test]
fn a_certificate_that_replaces_a_key_is_there_or_the_key_is() {
    let lab = Lab::new();
    let (certificate, _) = certificate();
    let mut done = 0;
    for write in 1..=12 {
        let id = format!("a {write}");
        let key = importing(&id, &aes(1), key_attributes(), None);
        lab.import(V, &key).unwrap();
        let (before, keys) = (lab.stored(&id), lab.keys().len());
        lab.store.fail_at(write);
        let made = lab.import(V, &importing(&id, &certificate, vec![], Some(true)));
        lab.store.fail_at(0);
        // A commit that is cut does not say whether it was made.
        let there = lab.stored(&id).object_type == ObjectType::Certificate;
        assert!(there || made.is_err(), "write {write}");
        if !there {
            assert_eq!(lab.stored(&id), before, "write {write}");
        }
        lab.pass();
        assert_eq!(lab.keys().len(), keys - usize::from(there), "write {write}");
        done += usize::from(there);
    }
    assert!((1..12).contains(&done), "{done}");
    lab.settled();
}

/// An operation of the journal has the old object: the *Import* waits for it,
/// until its deadline.
#[test]
fn an_import_waits_for_who_has_the_object() {
    let settings = Settings {
        call_timeout: Duration::from_millis(300),
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings);
    let id = lab.create().unwrap();
    let before = lab.stored(&id);
    let object = ObjectId(id.clone());
    let row = {
        let mut one = lab.store.begin().unwrap();
        let hour = Duration::from_secs(3600);
        let row = one
            .journal_open("default", &object, None, JournalKind::Destroy, hour)
            .unwrap();
        one.commit().unwrap();
        row
    };
    for object in [aes(2), certificate().0] {
        let attributes = match object {
            ManagedObject::SymmetricKey(_) => key_attributes(),
            _ => vec![],
        };
        let request = importing(&id, &object, attributes, Some(true));
        assert_eq!(lab.import(V, &request), Err(ResultReason::GeneralFailure));
        assert_eq!(lab.stored(&id), before);
        assert_eq!(lab.keys().len(), 1);
    }
    let mut two = lab.store.begin().unwrap();
    two.journal_close("default", row, JournalEnd::Done, None)
        .unwrap();
    two.commit().unwrap();
    let request = importing(&id, &aes(2), key_attributes(), Some(true));
    lab.import(V, &request).unwrap();
    lab.settled();
}

/// Everything the backend is told of an imported key names it by its label:
/// the fake one knows no other.
#[test]
fn an_imported_key_is_used_and_changed_as_any_other() {
    let lab = Lab::keeping();
    let mac = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::ENCRYPT;
    let attributes = vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(256),
        Attribute::CryptographicUsageMask(mac),
    ];
    lab.import(V, &importing("a", &aes(1), attributes, None))
        .unwrap();
    assert_eq!(bytes_of(&lab.get(V, "a", None).unwrap()), [1; 32]);
    let said = Attribute::Description("a key that came".to_owned());
    lab.change("a", Change::Set(said.clone())).unwrap();
    assert!(lab.attributes(V, "a").contains(&said));
    lab.activate("a").unwrap();
    assert_eq!(lab.backend_state("a"), State::Active);
    let request = EncryptRequest {
        unique_identifier: Some(Identifier::Id("a".to_owned())),
        cryptographic_parameters: Some(CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
            ..CryptographicParameters::default()
        }),
        data: Some(vec![7; 16].into()),
        ..EncryptRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Encrypt, request.encode(V).unwrap());
    lab.one("lab", V, item).unwrap();
    let new = lab.re_key("lab", V, &makings::of_key("a")).unwrap();
    assert_eq!(lab.keys().len(), 2);
    let why = Some(RevocationReasonCode::Superseded);
    lab.revoke(V, "a", why, None).unwrap();
    assert_eq!(lab.backend_state("a"), State::Deactivated);
    // The answer of the destruction is lost, and the task finishes it.
    lab.cuts.next("destroy_key", Cut::AnswerLost);
    lab.destroy("a").unwrap_err();
    lab.pass();
    assert_eq!(lab.state("a"), State::Destroyed);
    assert_eq!(lab.keys(), [Some(new)]);
    lab.settled();
}

/// Long data is of the key it began with, and not of what has its identifier.
#[test]
fn long_data_does_not_go_on_with_the_key_that_replaced_its_own() {
    let lab = Lab::new();
    let import = |byte| {
        let active = with(vec![Attribute::ActivationDate(COME)]);
        lab.import(V, &importing("a", &aes(byte), active, Some(true)))
            .unwrap();
    };
    let encrypt = |correlation: Option<Vec<u8>>| {
        let request = EncryptRequest {
            unique_identifier: Some(Identifier::Id("a".to_owned())),
            cryptographic_parameters: Some(CryptographicParameters {
                block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
                ..CryptographicParameters::default()
            }),
            data: Some(b"a piece of it".to_vec().into()),
            init_indicator: correlation.is_none().then_some(true),
            correlation_value: correlation,
            ..EncryptRequest::default()
        };
        let item = RequestBatchItem::new(Operation::Encrypt, request.encode(V).unwrap());
        let fields = lab.one("lab", V, item)?;
        Ok(EncryptResponse::decode(&fields, V)
            .unwrap()
            .correlation_value)
    };
    import(1);
    let begun = encrypt(None).unwrap();
    let begun = encrypt(begun).unwrap();
    import(2);
    assert_eq!(encrypt(begun), Err(ResultReason::InvalidCorrelationValue));
    lab.settled();
}

/// Two at once with one identifier: one of them is there, whole.
#[test]
fn of_two_imports_at_once_one_has_the_identifier() {
    let lab = Lab::new();
    let done: Vec<Answer<()>> = std::thread::scope(|scope| {
        let of = |byte| {
            let lab = &lab;
            scope
                .spawn(move || lab.import(V, &importing("one", &aes(byte), key_attributes(), None)))
        };
        let threads: Vec<_> = (1..=4).map(of).collect();
        threads.into_iter().map(|one| one.join().unwrap()).collect()
    });
    let won = done.iter().position(Result::is_ok).unwrap();
    assert_eq!(done.iter().filter(|done| done.is_ok()).count(), 1);
    let lost = done.iter().filter_map(|done| done.err());
    assert!(
        lost.into_iter()
            .all(|why| why == ResultReason::ObjectAlreadyExists)
    );
    let whole = lab.export(V, "one").unwrap().object;
    assert_eq!(bytes_of(&whole), [won as u8 + 1; 32]);
    assert_eq!(lab.keys().len(), 1);
    lab.settled();
}

#[test]
fn an_export_gives_what_a_get_gives_and_nothing_else() {
    for version in VERSIONS {
        let lab = Lab::new();
        // KMIP has no reason of these in the table of errors of Export.
        for kept in [Attribute::Sensitive(true), Attribute::Extractable(false)] {
            let id = lab.create_with(version, vec![kept]).unwrap();
            let refused = lab.export(version, &id).map(drop);
            assert_eq!(refused, Err(ResultReason::PermissionDenied));
        }
        let id = lab.create_as("lab", version).unwrap();
        let refused = lab.export_as("other", version, &id).map(drop);
        assert_eq!(refused, Err(ResultReason::ObjectNotFound));
        let mut request = ExportRequest {
            unique_identifier: Some(Identifier::Id(id.clone())),
            ..ExportRequest::default()
        };
        request.key_format_type = Some(KeyFormatType::Pkcs1.into());
        let ask = |request: &ExportRequest| {
            let payload = request.encode(version).unwrap();
            let item = RequestBatchItem::new(Operation::Export, payload);
            lab.one("lab", version, item).map(drop)
        };
        let refused = ask(&request);
        assert_eq!(refused, Err(ResultReason::KeyFormatTypeNotSupported));
        request.key_format_type = None;
        request.key_wrap_type = Some(KeyWrapType::AsRegistered.into());
        assert_eq!(ask(&request), Err(ResultReason::KeyWrapTypeNotSupported));
        request.key_wrap_type = Some(KeyWrapType::NotWrapped.into());
        assert_eq!(ask(&request), Ok(()));
        lab.settled();
    }
}

/// "If the Managed Object has been Destroyed then the key material for the
/// specified managed object SHALL not be returned in the response."
#[test]
fn a_destroyed_object_is_exported_without_what_it_was_made_of() {
    for version in VERSIONS {
        let lab = Lab::new();
        let verify = Attribute::CryptographicUsageMask(CryptographicUsageMask::VERIFY);
        let objects = [
            (aes(1), vec![verify.clone()]),
            (public_key(), vec![verify]),
            (certificate().0, vec![]),
            (opaque(), vec![]),
        ];
        for (object, attributes) in objects {
            let id = lab.register(version, &object, attributes).unwrap();
            lab.destroy(&id).unwrap();
            let export = lab.export(version, &id).unwrap();
            assert!(export.attributes.contains(&in_state(State::Destroyed)));
            match export.object {
                ManagedObject::SymmetricKey(block) | ManagedObject::PublicKey(block) => {
                    assert!(block.key_value.is_none());
                }
                ManagedObject::Certificate(one) => assert!(one.certificate_value.is_empty()),
                ManagedObject::OpaqueObject(one) => assert!(one.opaque_data_value.is_empty()),
                other => panic!("{other:?}"),
            }
        }
        lab.settled();
    }
}

/// The object an *Import* and an *Export* leave is that of the next item.
#[test]
fn a_batch_goes_on_with_the_object() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    let import = importing("one", &aes(1), key_attributes(), None);
    let export = |id: Option<&str>| {
        let request = ExportRequest {
            unique_identifier: id.map(|id| Identifier::Id(id.to_owned())),
            ..ExportRequest::default()
        };
        RequestBatchItem::new(Operation::Export, request.encode(V).unwrap())
    };
    let items = vec![
        RequestBatchItem::new(Operation::Import, import.encode(V).unwrap()),
        export(None),
        activate_item(V, None),
        export(Some(&id)),
        activate_item(V, None),
    ];
    let response = lab.ask_as("lab", &batch(V, items));
    for item in 0..5 {
        answer_of(&response, item).unwrap();
    }
    assert_eq!(lab.state("one"), State::Active);
    assert_eq!(lab.state(&id), State::Active);
    lab.settled();
}

/// With a backend that erases later, the line of the key that was replaced says
/// when, as that of a *Destroy* does: by the request, and by the journal.
#[test]
fn the_trail_says_when_a_key_that_was_replaced_is_erased() {
    let lab = Lab::destroying_later(true);
    for (id, fails) in [("at once", false), ("later", true)] {
        let old = importing(id, &aes(1), key_attributes(), None);
        lab.import(V, &old).unwrap();
        if fails {
            lab.cuts
                .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
        }
        lab.import(V, &importing(id, &aes(2), key_attributes(), Some(true)))
            .unwrap();
        lab.pass();
    }
    let said = "SELECT outcome FROM audit WHERE outcome LIKE '%that was replaced was destroyed%'";
    let said: Vec<String> = lab.texts(said).into_iter().flatten().flatten().collect();
    assert_eq!(said.len(), 2, "{said:?}");
    for said in said {
        let when = ": the backend erases the key on Jan  1 00:00:00 2100 GMT";
        assert!(said.ends_with(when), "{said}");
    }
}
