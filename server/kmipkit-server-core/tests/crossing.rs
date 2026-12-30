//! Where keys that leave wrapped (decision 0110) meet the certificates of the server, its
//! new objects (0111 and 0112): what a key block says goes before the mask, and nothing of an
//! authority leaves. Its MACs (0113) are in the module `core::key_block`.

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{
    Certificate, CertificateRequest, KeyBlock, KeyInformation, PgpKey,
};
use kmipkit::protocol::operations::{
    DecryptRequest, KeyWrappingSpecification, ReCertifyRequest, RegisterRequest, RegisterResponse,
};
use kmipkit::spec::{
    CertificateRequestType, CertificateType, EncodingOption, HashingAlgorithm, PaddingMethod,
    ValidityIndicator, WrappingMethod,
};
use kmipkit_server_core::extensions::AS_KEPT;

mod lab;
use lab::asks::{encrypt, kem_private, kem_private_of, kem_public};
use lab::authority::*;
use lab::makings::COME;
use lab::wrapping::*;
use lab::*;

const V: Version = Version::V2_1;
type Usage = CryptographicUsageMask;
use ResultReason as R;

fn as_kept() -> KeyWrappingSpecification {
    let mut how = wrapped_with("");
    how.wrapping_method = kmipkit::protocol::Enumerated::from_value(AS_KEPT);
    how.encryption_key_information = None;
    how
}

fn app() -> kmipkit::protocol::operations::CertifyRequest {
    let request = a_request(&a_key(), &a_name(&[("CN", "app")]), vec![]);
    of_request(request.to_der().unwrap(), vec![])
}

/// The key of an authority certifies by the usage of its key block, and then by its mask.
#[test]
fn an_authority_signs_with_a_key_whose_key_block_is_for_signatures() {
    for usage in ["S0", "S1", "S2"] {
        let (mut lab, above) = certifying(Lab::new(), false);
        let own = vec![
            Attribute::ActivationDate(COME),
            Attribute::Extractable(false),
            text("KeyUsage", usage),
        ];
        let mask = Usage::CERTIFICATE_SIGN;
        let (private, public) = a_pair(&lab, "other", false, mask, own);
        let key = public_of(&lab, "other", &public);
        let by = (Some(&above.certificate), &*above.key);
        let certificate = a_certificate(&key, "issuing", true, by, (-10, 365));
        let pem = certificate.to_pem().unwrap();
        let authority = &mut lab.settings.authorities[0];
        authority.key = ObjectId(private.clone());
        authority.certificate =
            kmipkit_server_core::core::certify::Certificate::from_pem(&pem).unwrap();
        lab.restart();
        let expected = match usage {
            "S2" => Err(R::GeneralFailure),
            _ => Ok(()),
        };
        assert_eq!(lab.certify(&app()).map(drop), expected, "{usage}");
        lab.settled();
    }
}

/// It neither wraps nor leaves: as the backend keeps it, whoever reached the backend would
/// sign what they liked.
#[test]
fn the_key_of_an_authority_is_not_given_wrapped_nor_as_the_backend_keeps_it() {
    let lab = Lab::new();
    let mask = Usage::CERTIFICATE_SIGN;
    let own = vec![
        Attribute::ActivationDate(COME),
        Attribute::Extractable(false),
    ];
    let (private, _) = a_pair(&lab, "lab", false, mask, own);
    // Until the file names it, it is the backend that answers, and this one does not.
    let refused = lab.wrapped(&private, as_kept()).map(drop);
    assert_eq!(refused, Err(R::UnsupportedCryptographicParameters));
    let (mut lab, _) = certifying(lab, false);
    lab.settings.authorities[0].key = ObjectId(private.clone());
    lab.restart();
    for version in Version::ALL {
        let refused = lab.wrapped_as("lab", version, &private, as_kept());
        assert_eq!(refused.map(drop), Err(R::PermissionDenied));
        let item = export_wrapped(version, &private, as_kept());
        let refused = lab.one("lab", version, item).map(drop);
        assert_eq!(refused, Err(R::PermissionDenied));
    }
    // Nor is another key opened with it.
    let block = with_bytes(&a_block(&lab), vec![1; 256]);
    let ManagedObject::SymmetricKey(mut block) = block else {
        panic!("not a symmetric key");
    };
    let data = block.key_wrapping_data.as_mut().unwrap();
    data.wrapping_method = WrappingMethod::Encrypt.into();
    data.encryption_key_information
        .as_mut()
        .unwrap()
        .unique_identifier = Identifier::Id(private.clone());
    let refused = lab.register(V, &ManagedObject::SymmetricKey(block), vec![pin_uses()]);
    assert_eq!(refused, Err(R::PermissionDenied));
    lab.settled();
}

/// Neither has anything that a key block says, nor leaves in one.
#[test]
fn a_request_and_a_pgp_key_are_not_wrapped() {
    let lab = Lab::new();
    let kek = kek(&lab);
    let request = a_request(&a_key(), &a_name(&[("CN", "app")]), vec![]);
    let request = ManagedObject::CertificateRequest(CertificateRequest {
        certificate_request_type: CertificateRequestType::Pkcs10.into(),
        certificate_request_value: request.to_der().unwrap(),
    });
    // It is not seen to be public, so it is in the backend.
    let pgp = ManagedObject::PgpKey(PgpKey {
        pgp_key_version: 4,
        key_block: KeyBlock::new(KeyFormatType::Raw, b"something of PGP".to_vec()),
    });
    for version in Version::ALL {
        for object in [&request, &pgp] {
            let id = lab.register(version, object, vec![]).unwrap();
            for how in [wrapped_with(&kek), as_kept()] {
                let refused = lab.wrapped_as("lab", version, &id, how.clone());
                assert_eq!(refused.map(drop), Err(R::InvalidObjectType));
                let item = export_wrapped(version, &id, how);
                let refused = lab.one("lab", version, item).map(drop);
                assert_eq!(refused, Err(R::InvalidObjectType));
            }
            let usage = vec![text("KeyUsage", "D0")];
            let refused = lab.register(version, object, usage);
            assert_eq!(refused, Err(R::InvalidAttribute));
        }
        // One that comes wrapped is not opened.
        let ManagedObject::PgpKey(one) = &pgp else {
            panic!("not a PGP key");
        };
        let mut one = one.clone();
        let block = a_block(&lab);
        let block = block.key_block().unwrap();
        one.key_block.key_value.clone_from(&block.key_value);
        one.key_block
            .key_wrapping_data
            .clone_from(&block.key_wrapping_data);
        let refused = lab.register(version, &ManagedObject::PgpKey(one), vec![]);
        assert_eq!(refused, Err(R::FeatureNotSupported));
    }
    // Nor is a certificate, whatever the client says of it.
    let (lab, _) = certifying(lab, false);
    let mut request = app();
    request.attributes = Some(vec![text("KeyUsage", "S0")]);
    assert_eq!(lab.certify(&request), Err(R::InvalidField));
    lab.settled();
}

/// With RSA and OAEP, and SHA-256.
fn with_rsa(public: &str) -> KeyWrappingSpecification {
    let mut how = wrapped_with(public);
    how.wrapping_method = WrappingMethod::Encrypt.into();
    how.encoding_option = Some(EncodingOption::NoEncoding.into());
    how.encryption_key_information = Some(KeyInformation {
        unique_identifier: Identifier::Id(public.to_owned()),
        cryptographic_parameters: Some(oaep()),
    });
    how
}

fn oaep() -> CryptographicParameters {
    CryptographicParameters {
        mask_generator_hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        ..CryptographicParameters::new()
            .padding_method(PaddingMethod::Oaep)
            .hashing_algorithm(HashingAlgorithm::Sha256)
    }
}

/// A backend that keeps no state: a key is made with its dates.
fn no_states() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

fn trust(lab: &Lab, id: &str) -> Answer<()> {
    lab.change_as(CUSTODIAN, V, id, Change::Set(trusted(true)))
}

/// Destroys a key that is in use.
fn ends(lab: &Lab, client: &str, id: &str) {
    let reason = Some(RevocationReasonCode::CessationOfOperation);
    lab.revoke_as(client, V, id, reason, None).unwrap();
    lab.destroy_as(client, id).unwrap();
}

/// A key leaves for another place: a public key whose private half is here wraps none, whatever
/// their links say, whoever has it and whichever came first.
#[test]
fn a_key_does_not_leave_for_a_private_key_that_is_here() {
    let uses = || {
        let both = Usage::DECRYPT | Usage::UNWRAP_KEY;
        vec![Attribute::CryptographicUsageMask(both)]
    };
    let sensitive = vec![text("KeyUsage", "D0"), Attribute::Sensitive(true)];
    let refused = Err(R::InvalidAttributeValue);

    // It was here before, of this client or of another.
    for client in ["lab", "other"] {
        let lab = no_states();
        let public = kem_public(&lab, vec![]);
        let private = kem_private_of(&lab, client, uses());
        assert_eq!(trust(&lab, &public), refused, "{client}");
        // One that is gone opens nothing.
        ends(&lab, client, &private);
        assert_eq!(trust(&lab, &public), Ok(()));
        lab.settled();
    }
    // That of another tenant is in another place.
    let lab = no_states().moved();
    let public = kem_public(&lab, vec![]);
    kem_private_of(&lab, NEIGHBOUR, uses());
    assert_eq!(trust(&lab, &public), Ok(()));

    // It comes when the other is trusted already: nothing more leaves, and what left is not
    // opened here.
    let key = made_with(&lab, 256, Usage::ENCRYPT, sensitive).unwrap();
    let left = lab.wrapped(&key, with_rsa(&public)).unwrap();
    let private = kem_private(&lab, uses());
    let again = lab.wrapped(&key, with_rsa(&public)).map(drop);
    assert_eq!(again, Err(R::PermissionDenied));
    let request = DecryptRequest {
        unique_identifier: Some(Identifier::Id(private.clone())),
        cryptographic_parameters: Some(oaep()),
        data: Some(wrapped_bytes(&left).into()),
        ..DecryptRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Decrypt, request.encode(V).unwrap());
    let opened = lab.one("lab", V, item).map(drop);
    assert_eq!(opened, Err(R::PermissionDenied));
    let ManagedObject::SymmetricKey(mut block) = left else {
        panic!("not a symmetric key");
    };
    let data = block.key_wrapping_data.as_mut().unwrap();
    let with = data.encryption_key_information.as_mut().unwrap();
    with.unique_identifier = Identifier::Id(private);
    let mask = Attribute::CryptographicUsageMask(Usage::ENCRYPT);
    let opened = lab.register(V, &ManagedObject::SymmetricKey(block), vec![mask]);
    assert_eq!(opened, Err(R::PermissionDenied));
    lab.settled();
}

/// The same when it comes wrapped, where only the backend sees whose half it is; and both at
/// the same time.
#[test]
fn a_private_key_that_comes_wrapped_is_seen_to_be_the_other_half() {
    let lab = no_states();
    let kek = made_with(
        &lab,
        256,
        wraps(),
        vec![text("KeyUsage", "K0"), Attribute::Sensitive(true)],
    );
    let kek = kek.unwrap();
    let mut how = with_rsa(&kek);
    let with = how.encryption_key_information.as_mut().unwrap();
    let mode = kmipkit::spec::BlockCipherMode::AESKeyWrapPadding;
    with.cryptographic_parameters = Some(CryptographicParameters::new().block_cipher_mode(mode));
    let private = kem_private(&lab, vec![]);
    let get = GetRequest {
        unique_identifier: Some(Identifier::Id(private.clone())),
        key_format_type: Some(KeyFormatType::Pkcs8.into()),
        key_wrapping_specification: Some(how),
        ..GetRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Get, get.encode(V).unwrap());
    let given = lab.one("lab", V, item).unwrap();
    let wrapped = GetResponse::decode(&given, V).unwrap().object;
    ends(&lab, "lab", &private);
    let public = kem_public(&lab, vec![]);
    let key = made_with(&lab, 256, Usage::ENCRYPT, vec![]).unwrap();
    for _ in 0..5 {
        let uses = vec![
            Attribute::CryptographicUsageMask(Usage::UNWRAP_KEY),
            Attribute::ActivationDate(COME),
        ];
        let back = std::thread::scope(|scope| {
            let comes = scope.spawn(|| lab.register(V, &wrapped, uses));
            // One or the other is first: it does not matter.
            let _ = trust(&lab, &public);
            comes.join().unwrap().unwrap()
        });
        let left = lab.wrapped(&key, with_rsa(&public)).map(drop);
        assert_eq!(left, Err(R::PermissionDenied));
        ends(&lab, "lab", &back);
        let _ = lab.change_as(CUSTODIAN, V, &public, Change::Set(trusted(false)));
    }
    lab.settled();
}

fn renews(id: &str) -> ReCertifyRequest {
    ReCertifyRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        attributes: Some(vec![]),
        ..ReCertifyRequest::default()
    }
}

fn registered_as(lab: &Lab, client: &str, der: Vec<u8>) -> String {
    let object = ManagedObject::Certificate(Certificate::new(CertificateType::X509, der));
    let request = RegisterRequest {
        object_type: object.object_type().into(),
        attributes: vec![],
        object,
        protection_storage_masks: None,
    };
    let item = RequestBatchItem::new(Operation::Register, request.encode(V).unwrap());
    let fields = lab.one(client, V, item).unwrap();
    match RegisterResponse::decode(&fields, V)
        .unwrap()
        .unique_identifier
    {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

/// A certificate is public: to show one proves nothing.
#[test]
fn a_copy_of_a_certificate_is_not_renewed_without_its_key() {
    let (mut lab, above) = certifying(no_states(), false);
    lab.settings.authorities[0].clients.push("other".to_owned());
    lab.restart();
    let issuing = authority_der(&lab, &above);
    let key = a_key();
    let of_the_key = || {
        let request = a_request(&key, &a_name(&[("CN", "app")]), vec![]);
        request.to_der().unwrap()
    };
    let id = lab.certify(&of_request(of_the_key(), vec![])).unwrap();
    let der = der_of(&lab, "lab", &id);
    let copy = registered_as(&lab, "other", der.clone());
    let denied = Err(R::PermissionDenied);
    let renew = |client: &str, request: &ReCertifyRequest| {
        lab.one(client, V, re_certify_item(V, request)).map(drop)
    };
    // The copy, and the certificate itself where nothing says that its key is the client's.
    assert_eq!(renew("other", &renews(&copy)), denied);
    assert_eq!(renew("lab", &renews(&id)), denied);
    // With what its key signed, both.
    let signed = |id: &str| ReCertifyRequest {
        certificate_request_type: Some(CertificateRequestType::Pkcs10.into()),
        certificate_request_value: Some(of_the_key()),
        ..renews(id)
    };
    assert_eq!(renew("other", &signed(&copy)), Ok(()));

    // Revoked for another reason, its copy is not renewed either; and by its value it is not
    // valid, whoever asks, while the word of who registered a copy says nothing.
    let valid = |der: &[u8]| {
        let one = openssl::x509::X509::from_der(der).unwrap();
        lab.validate(V, &[&one, &issuing], &[], None).unwrap()
    };
    let another = registered_as(&lab, "other", der.clone());
    for (client, id) in [("other", &another), ("lab", &id)] {
        let request = kmipkit::protocol::operations::ActivateRequest {
            unique_identifier: Some(Identifier::Id(id.clone())),
        };
        let item = RequestBatchItem::new(Operation::Activate, request.encode(V).unwrap());
        lab.one(client, V, item).unwrap();
    }
    let superseded = RevocationReasonCode::Superseded;
    lab.revoke_as("other", V, &another, Some(superseded), None)
        .unwrap();
    assert_eq!(valid(&der), ValidityIndicator::Valid);
    lab.revoke(V, &id, Some(superseded), None).unwrap();
    assert_eq!(valid(&der), ValidityIndicator::Invalid);
    let copy = registered_as(&lab, "other", der);
    assert_eq!(renew("other", &signed(&copy)), denied);
    lab.settled();
}

/// To put another object in its place would make the server forget; and what it knows is not taken
/// from who asks.
#[test]
fn an_import_does_not_take_away_what_the_server_has_to_remember() {
    let (lab, _) = certifying(no_states(), false);
    let denied = Err(R::PermissionDenied);
    let compromise = Some(RevocationReasonCode::KeyCompromise);
    let key = a_key();
    let ask = || {
        let request = a_request(&key, &a_name(&[("CN", "app")]), vec![]);
        of_request(request.to_der().unwrap(), vec![])
    };
    let certificate = lab.certify(&ask()).unwrap();
    let object = KeyBlock::new(KeyFormatType::Pkcs8, key.private_key_to_pkcs8().unwrap())
        .cryptographic_algorithm(CryptographicAlgorithm::Ec)
        .cryptographic_length(256);
    let uses = vec![Attribute::CryptographicUsageMask(Usage::SIGN)];
    let private = lab
        .register(V, &ManagedObject::PrivateKey(object), uses)
        .unwrap();
    let is_a_mark =
        |one: &Attribute| matches!(one, Attribute::Vendor(one) if one.vendor_identification == "y");
    let again = |id: &str| {
        let export = lab.export(V, id).unwrap();
        // They are of this server: another would not take them.
        assert!(lab.attributes(V, id).iter().any(is_a_mark), "{id}");
        assert!(!export.attributes.iter().any(is_a_mark), "{id}");
        kmipkit::protocol::operations::ImportRequest {
            unique_identifier: Identifier::Id(id.to_owned()),
            object_type: export.object_type,
            replace_existing: Some(true),
            key_wrap_type: None,
            attributes: export.attributes,
            object: export.object,
        }
    };
    let (of_the_certificate, of_the_key) = (again(&certificate), again(&private));
    assert_eq!(lab.import(V, &of_the_certificate), denied);
    // A key that nobody revoked is replaced, as always.
    assert_eq!(lab.import(V, &of_the_key), Ok(()));
    lab.revoke(V, &private, compromise, Some(now())).unwrap();
    assert_eq!(lab.import(V, &of_the_key), denied);
    assert_eq!(lab.certify(&ask()).map(drop), Err(R::PermissionDenied));
    // Nor does a client say that a certificate was signed here.
    let mut forged = of_the_certificate;
    forged.unique_identifier = Identifier::Id("another".to_owned());
    let marks = lab.attributes(V, &certificate).into_iter();
    forged.attributes.extend(marks.filter(is_a_mark));
    assert_eq!(lab.import(V, &forged), Err(R::AttributeReadOnly));
    lab.settled();
}

/// Whoever stole the key would have a good certificate: no way gives it one again.
#[test]
fn a_key_that_was_compromised_gets_no_certificate_again() {
    let (mut lab, _) = certifying(no_states(), false);
    lab.settings.authorities[0].clients.push("other".to_owned());
    lab.restart();
    let denied = Err(R::PermissionDenied);
    let ask = |key: &openssl::pkey::PKeyRef<openssl::pkey::Private>| {
        let request = a_request(key, &a_name(&[("CN", "app")]), vec![]);
        of_request(request.to_der().unwrap(), vec![])
    };
    let compromise = Some(RevocationReasonCode::KeyCompromise);
    let key = a_key();
    let id = lab.certify(&ask(&key)).unwrap();
    // A copy that somebody registers and revokes ends nothing.
    let copy = registered_as(&lab, "other", der_of(&lab, "lab", &id));
    lab.revoke_as("other", V, &copy, compromise, Some(now()))
        .unwrap();
    assert!(lab.certify(&ask(&key)).is_ok());
    // In its certificate.
    lab.revoke(V, &id, compromise, Some(now())).unwrap();
    for client in ["lab", "other"] {
        let made = lab.certify_as(client, V, &ask(&key));
        assert_eq!(made, denied, "{client}");
    }
    lab.destroy(&id).unwrap();
    assert_eq!(lab.certify(&ask(&key)), denied);

    // Itself, with its private half here, whoever has it.
    let key = a_key();
    let object = KeyBlock::new(KeyFormatType::Pkcs8, key.private_key_to_pkcs8().unwrap())
        .cryptographic_algorithm(CryptographicAlgorithm::Ec)
        .cryptographic_length(256);
    let uses = vec![Attribute::CryptographicUsageMask(Usage::SIGN)];
    let private = lab
        .register(V, &ManagedObject::PrivateKey(object), uses)
        .unwrap();
    assert!(lab.certify(&ask(&key)).is_ok());
    lab.revoke(V, &private, compromise, Some(now())).unwrap();
    assert_eq!(lab.certify_as("other", V, &ask(&key)), denied);

    // Nor is one certified with more copies than are looked at: one of those left out could be
    // of who revoked it.
    let key = a_key();
    let object = KeyBlock::new(KeyFormatType::Pkcs8, key.private_key_to_pkcs8().unwrap())
        .cryptographic_algorithm(CryptographicAlgorithm::Ec)
        .cryptographic_length(256);
    let object = ManagedObject::PrivateKey(object);
    assert!(lab.certify(&ask(&key)).is_ok());
    for _ in 0..100 {
        let uses = vec![Attribute::CryptographicUsageMask(Usage::SIGN)];
        lab.register(V, &object, uses).unwrap();
    }
    assert_eq!(lab.certify(&ask(&key)), denied);
    lab.settled();
}

/// A key that is over does not begin again as another object.
#[test]
fn a_key_that_is_over_leaves_wrapped_for_who_may_use_it_so() {
    type Ends = fn(&Lab, &str);
    let kinds: [(State, Ends); 3] = [
        (State::Deactivated, |lab, id| {
            let reason = Some(RevocationReasonCode::CessationOfOperation);
            lab.revoke(V, id, reason, None).unwrap();
        }),
        (State::Compromised, |lab, id| {
            let reason = Some(RevocationReasonCode::KeyCompromise);
            lab.revoke(V, id, reason, Some(now())).unwrap();
        }),
        (State::Deactivated, |lab, id| {
            let stop = Attribute::ProtectStopDate(now() - 5);
            lab.change(id, Change::Add(stop)).unwrap();
        }),
    ];
    for (state, ends) in kinds {
        let mut lab = no_states();
        let kek = kek(&lab);
        let both = Usage::ENCRYPT | Usage::DECRYPT;
        let own = vec![text("KeyUsage", "D0"), Attribute::Sensitive(true)];
        let key = made_with(&lab, 256, both, own).unwrap();
        ends(&lab, &key);
        for version in Version::ALL {
            for how in [wrapped_with(&kek), as_kept()] {
                let left = lab.wrapped_as("lab", version, &key, how.clone()).map(drop);
                assert_eq!(left, Err(R::PermissionDenied), "{state:?}");
                let item = export_wrapped(version, &key, how);
                let left = lab.one("lab", version, item).map(drop);
                assert_eq!(left, Err(R::PermissionDenied), "{state:?}");
            }
        }
        // With the permission of its state it leaves, and its block says no more than it does.
        lab.permit("lab", state);
        let block = lab.wrapped(&key, wrapped_with(&kek)).unwrap();
        let bytes = wrapped_bytes(&block);
        let read = kmipkit_plugin::KeyBlock::read(&bytes).unwrap();
        assert_eq!(read.header.mode_of_use, 'D', "{state:?}");
        let mask = |mask| Attribute::CryptographicUsageMask(mask);
        let again = lab.register(V, &block, vec![mask(both)]);
        assert_eq!(again, Err(R::InvalidAttributeValue));
        assert!(lab.register(V, &block, vec![mask(Usage::DECRYPT)]).is_ok());
        lab.settled();
    }
}

/// The mask takes away of what the key block says, and the block that leaves says it.
#[test]
fn a_block_says_no_more_than_the_mask_of_its_key() {
    let lab = no_states();
    let kek = kek(&lab);
    let of = |usage: &str, mode: &str, mask| {
        let own = vec![text("KeyUsage", usage), text("ModeOfUse", mode)];
        let key = made_with(&lab, 256, mask, own).unwrap();
        let block = lab.wrapped(&key, wrapped_with(&kek))?;
        let bytes = wrapped_bytes(&block);
        let read = kmipkit_plugin::KeyBlock::read(&bytes).unwrap();
        Ok((read.header.mode_of_use, block))
    };
    let macs = Usage::MAC_GENERATE | Usage::MAC_VERIFY;
    for (usage, mode, mask, says) in [
        ("D0", "B", Usage::ENCRYPT | Usage::DECRYPT, 'B'),
        ("D0", "B", Usage::ENCRYPT, 'E'),
        ("D0", "N", Usage::DECRYPT, 'D'),
        ("K0", "B", Usage::UNWRAP_KEY, 'D'),
        ("M3", "C", Usage::MAC_VERIFY, 'V'),
        ("M3", "N", macs, 'C'),
        ("B0", "N", Usage::DERIVE_KEY, 'X'),
        // Of a use that KMIP has no word for, the mask says nothing.
        ("D2", "B", Usage::default(), 'B'),
        ("P0", "B", Usage::ENCRYPT, 'E'),
    ] {
        let (said, _) = of(usage, mode, mask).unwrap();
        assert_eq!(said, says, "{usage} {mode} {mask:?}");
    }
    let none = of("D0", "B", Usage::default()).map(drop);
    assert_eq!(none, Err(R::PermissionDenied));
    // What came back is held to it.
    let (_, block) = of("D0", "B", Usage::ENCRYPT).unwrap();
    let mask = |mask| {
        vec![
            Attribute::CryptographicUsageMask(mask),
            Attribute::ActivationDate(COME),
        ]
    };
    let more = lab.register(V, &block, mask(Usage::ENCRYPT | Usage::DECRYPT));
    assert_eq!(more, Err(R::InvalidAttributeValue));
    let back = lab.register(V, &block, mask(Usage::ENCRYPT)).unwrap();
    assert_eq!(lab.one("lab", V, encrypt(&back, V)).map(drop), Ok(()));
    lab.settled();
}
