//! *Certify*, *Re-certify* and *Validate* through the door, on a real catalogue
//! and the fake backend (decision 0111): what a certificate says, in each
//! version; what a client may not have, asked as somebody would who wants it; and
//! what is left when anything is cut.

use kmipkit::protocol::attributes::{X509CertificateIssuer, X509CertificateSubject};
use kmipkit::protocol::operations::{CertifyRequest, ReCertifyRequest, SignRequest};
use kmipkit::spec::{
    CertificateRequestType, CertificateType, HashingAlgorithm, LinkType, PaddingMethod,
    ValidityIndicator,
};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509, X509Extension, X509Req};

mod lab;
use lab::authority::*;
use lab::makings::COME;
use lab::*;

const V: Version = Version::V2_1;
const SIGN: CryptographicUsageMask = CryptographicUsageMask::SIGN;

fn a_lab() -> Lab {
    certifying(Lab::new(), false).0
}

fn cn(name: &str) -> Attribute {
    Attribute::CertificateSubjectCn(name.to_owned())
}

fn named(id: &str) -> Option<Identifier> {
    Some(Identifier::Id(id.to_owned()))
}

fn san(names: &[&str], addresses: &[&str]) -> X509Extension {
    let mut all = SubjectAlternativeName::new();
    for name in names {
        all.dns(name);
    }
    for address in addresses {
        all.ip(address);
    }
    let builder = X509::builder().unwrap();
    all.build(&builder.x509v3_context(None, None)).unwrap()
}

/// A certificate request of a new key.
fn request(name: &[(&str, &str)], extensions: Vec<X509Extension>) -> X509Req {
    a_request(&a_key(), &a_name(name), extensions)
}

fn asked(request: &X509Req) -> CertifyRequest {
    of_request(request.to_der().unwrap(), vec![])
}

/// What `openssl x509 -text` says.
fn text(certificate: &X509) -> String {
    String::from_utf8(certificate.to_text().unwrap()).unwrap()
}

#[test]
fn a_request_is_certified_and_the_certificate_says_what_the_authority_allows() {
    for rsa in [false, true] {
        let (lab, above) = certifying(Lab::new(), rsa);
        let authority = &lab.settings.authorities[0].certificate;
        for version in Version::ALL {
            let with = vec![
                san(&["a.example.com", "*.wild.test"], &["192.0.2.7"]),
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .unwrap(),
                ExtendedKeyUsage::new().server_auth().build().unwrap(),
            ];
            let request = request(&[("O", "Example"), ("CN", "a.example.com")], with);
            let id = lab.certify_as("lab", version, &asked(&request)).unwrap();
            let made = lab.x509(&id);
            let said = text(&made);
            for expected in [
                "Version: 3 (0x2)",
                "Subject: O=Example, CN=a.example.com",
                "Issuer: O=Example, CN=issuing",
                "DNS:a.example.com, DNS:*.wild.test, IP Address:192.0.2.7",
                "CA:FALSE",
                "X509v3 Key Usage: critical\n                Digital Signature\n",
                "TLS Web Server Authentication\n",
            ] {
                let said = said.replace(" = ", "=");
                assert!(said.contains(expected), "{expected}: {said}");
            }
            let key = request.public_key().unwrap();
            assert!(made.public_key().unwrap().public_eq(&key));
            assert_eq!(made.serial_number().to_bn().unwrap().num_bits(), 127);
            let days = made.not_before().diff(made.not_after()).unwrap();
            assert_eq!((days.days, days.secs), (90, 0));
            // Who trusts what is above finds it good, with the authority between.
            let der = authority_der(&lab, &above);
            let chain = [&made, &der];
            let good = lab.validate(version, &chain, &[], None).unwrap();
            assert_eq!(good, ValidityIndicator::Valid);

            // The object, and its line with the serial number.
            let said = lab.attributes(version, &id);
            let kind = CertificateType::X509.into();
            assert!(said.contains(&Attribute::CertificateType(kind)));
            assert!(said.contains(&cn("a.example.com")));
            assert!(said.contains(&Attribute::CertificateIssuerCn("issuing".to_owned())));
            assert_eq!(lab.state_in(version, &id), State::PreActive);
            let number = made.serial_number().to_bn().unwrap().to_hex_str().unwrap();
            let line = format!(
                "success: the authority \"issuing\" signed the serial number {}",
                number.to_lowercase()
            );
            let lines = lab.audit().into_iter().filter(|line| line.1 == "Certify");
            let lines: Vec<_> = lines.map(|line| (line.2, line.3)).collect();
            assert_eq!(
                lines[lines.len() - 2..],
                [(true, "-".to_owned()), (true, line)]
            );
        }
        // What asks for nothing has all that is allowed, and no more: of a key on
        // a curve, not to encipher.
        let id = lab
            .certify(&asked(&request(&[("CN", "app")], vec![])))
            .unwrap();
        let said = text(&lab.x509(&id));
        assert!(said.contains("Digital Signature\n"), "{said}");
        let both = "TLS Web Server Authentication, TLS Web Client Authentication";
        assert!(said.contains(both), "{said}");
        assert!(authority.has_key(&public_of(&lab, "other", &partner(&lab))));
        lab.settled();
    }
}

#[test]
fn a_public_key_of_the_server_is_certified_with_no_request_and_is_linked() {
    let lab = a_lab();
    for version in Version::ALL {
        let (private, public) = a_pair(&lab, "lab", false, SIGN, vec![]);
        let name = Attribute::Name(Name::new(format!("a certificate {version}")));
        let of = of_public(
            &public,
            vec![
                cn("app"),
                Attribute::CertificateSubjectO("Example".to_owned()),
                name.clone(),
            ],
        );
        let id = lab.certify_as("lab", version, &of).unwrap();
        let made = lab.x509(&id);
        assert!(
            made.public_key()
                .unwrap()
                .public_eq(&public_of(&lab, "lab", &public))
        );
        // In the order the client gave them.
        let subject = made.subject_name().to_der().unwrap();
        let mut order = made.subject_name().entries();
        let first = order.next().unwrap().object().nid().short_name().unwrap();
        assert_eq!(first, "CN", "{subject:?}");

        let said = lab.attributes(version, &id);
        assert!(said.contains(&name));
        assert_eq!(links(&said, LinkType::PublicKeyLink), [public.as_str()]);
        let of_key = lab.attributes(version, &public);
        assert_eq!(links(&of_key, LinkType::CertificateLink), [id.as_str()]);
        assert_eq!(links(&of_key, LinkType::PrivateKeyLink), [private.as_str()]);
        let counted = lab.attributes_as("lab", Version::V3_0, &public, &[Tag::CertifyCounter]);
        assert_eq!(counted.unwrap(), [Attribute::CertifyCounter(1)]);

        // Another of the same key: it has the two. And with the names in the
        // attribute that has them whole.
        let whole = X509CertificateSubject {
            subject_distinguished_name: Vec::new(),
            subject_alternative_names: vec![b"b.example.com".to_vec(), vec![192, 0, 2, 9]],
        };
        let of = of_public(&public, vec![Attribute::X509CertificateSubject(whole)]);
        let other = lab.certify_as("lab", version, &of).unwrap();
        let said = text(&lab.x509(&other));
        let names = "X509v3 Subject Alternative Name: critical\n                \
                     DNS:b.example.com, IP Address:192.0.2.9";
        assert!(said.contains(names), "{said}");
        let of_key = lab.attributes(version, &public);
        assert_eq!(links(&of_key, LinkType::CertificateLink), [id, other]);
    }
    // It is the object that is left to the rest of the batch.
    let (_, public) = a_pair(&lab, "lab", false, SIGN, vec![]);
    let of = of_public(&public, vec![cn("app")]);
    let items = vec![certify_item(V, &of), get_item(V, None, None)];
    let done = lab.ask_as("lab", &batch(V, items));
    let given = GetResponse::decode(&answer_of(&done, 1).unwrap(), V).unwrap();
    assert_eq!(given.object_type, ObjectType::Certificate);
    lab.settled();
}

#[test]
fn a_certificate_lasts_as_long_as_the_authority_lets_it_and_no_longer() {
    let lab = a_lab();
    let now = now();
    let ask = |attributes: Vec<Attribute>| {
        let request = request(&[("CN", "app")], vec![]);
        let id = lab.certify(&of_request(request.to_der().unwrap(), attributes))?;
        let made = lab.x509(&id);
        let epoch = openssl::asn1::Asn1Time::from_unix(0).unwrap();
        let of = |time| {
            let since = epoch.diff(time).unwrap();
            i64::from(since.days) * DAY + i64::from(since.secs)
        };
        Ok::<_, ResultReason>((of(made.not_before()), of(made.not_after())))
    };
    let from = |date| Attribute::ActivationDate(date);
    let to = |date| Attribute::DeactivationDate(date);
    let near = |one: i64, other: i64| assert!((one - other).abs() < 60, "{one} {other}");

    let (begins, ends) = ask(vec![from(now + 5 * DAY), to(now + 7 * DAY)]).unwrap();
    assert_eq!((begins, ends), (now + 5 * DAY, now + 7 * DAY));
    // Not of before it was made, and what is not said is the most.
    let (begins, ends) = ask(vec![from(COME)]).unwrap();
    near(begins, now);
    near(ends, now + 90 * DAY);
    for refused in [
        vec![to(now + 91 * DAY)],
        vec![from(now + 2 * DAY), to(now + 93 * DAY)],
        // To keep one for when nobody looks.
        vec![from(now + 200 * DAY)],
        vec![to(now - 1)],
        vec![from(now + 3 * DAY), to(now + 2 * DAY)],
        vec![from(i64::MAX)],
        vec![to(i64::MIN)],
    ] {
        let answer = ask(refused.clone());
        assert!(answer.is_err(), "{refused:?}");
    }

    // And none goes on after its authority.
    let (mut lab, above) = certifying(Lab::new(), false);
    let key = public_of(&lab, "other", &partner(&lab));
    let by = (Some(&above.certificate), &*above.key);
    let short = a_certificate(&key, "issuing", true, by, (-10, 3));
    let short = short.to_pem().unwrap();
    lab.settings.authorities[0].certificate =
        kmipkit_server_core::core::certify::Certificate::from_pem(&short).unwrap();
    lab.restart();
    let ask = |attributes| {
        let request = request(&[("CN", "app")], vec![]);
        lab.certify(&of_request(request.to_der().unwrap(), attributes))
    };
    let made = lab.x509(&ask(vec![]).unwrap());
    let left = made.not_before().diff(made.not_after()).unwrap();
    assert!(left.days <= 3);
    assert_eq!(
        ask(vec![to(now + 4 * DAY)]),
        Err(ResultReason::PermissionDenied)
    );
}

/// As somebody asks who wants to be another, or an authority.
#[test]
fn what_the_authority_does_not_allow_is_refused_and_nothing_is_signed() {
    let lab = a_lab();
    let denied = ResultReason::PermissionDenied;
    let bad = ResultReason::InvalidCsr;
    let app = [("CN", "app")];
    let custom = |oid: &str| {
        let value = openssl::asn1::Asn1OctetString::new_from_bytes(&[5, 0]).unwrap();
        let oid = openssl::asn1::Asn1Object::from_str(oid).unwrap();
        X509Extension::new_from_der(&oid, false, &value).unwrap()
    };
    let many = vec!["a.example.com"; 100];
    lab.cuts.calls();
    for (what, request, reason) in [
        (
            "a hundred names and one more",
            request(&app, vec![san(&many, &[])]),
            denied,
        ),
        ("another name", request(&[("CN", "root")], vec![]), denied),
        ("no name", request(&[], vec![]), denied),
        (
            "one name that is allowed and one that is not",
            request(&[("CN", "app"), ("CN", "root")], vec![]),
            denied,
        ),
        (
            "a part that no rule has",
            request(&[("CN", "app"), ("OU", "admins")], vec![]),
            denied,
        ),
        (
            "a part that no certificate has",
            request(&[("CN", "app"), ("emailAddress", "a@example.com")], vec![]),
            bad,
        ),
        (
            "a name with a zero, for who stops reading there",
            request(&[("CN", "app\0.evil.test")], vec![]),
            bad,
        ),
        (
            "a name of others",
            request(&app, vec![san(&["evil.test"], &[])]),
            denied,
        ),
        (
            "a name that ends alike",
            request(&app, vec![san(&["notexample.com"], &[])]),
            denied,
        ),
        (
            "every name under one",
            request(&app, vec![san(&["*.example.com"], &[])]),
            denied,
        ),
        (
            "another address",
            request(&app, vec![san(&[], &["198.51.100.1"])]),
            denied,
        ),
        (
            "the same address, written as one of IPv6",
            request(&app, vec![san(&[], &["::ffff:192.0.2.7"])]),
            denied,
        ),
        (
            "to be an authority",
            request(
                &app,
                vec![BasicConstraints::new().critical().ca().build().unwrap()],
            ),
            bad,
        ),
        (
            "to sign certificates",
            request(&app, vec![KeyUsage::new().key_cert_sign().build().unwrap()]),
            bad,
        ),
        (
            "to sign revocation lists",
            request(
                &app,
                vec![
                    KeyUsage::new()
                        .digital_signature()
                        .crl_sign()
                        .build()
                        .unwrap(),
                ],
            ),
            bad,
        ),
        (
            "a use that is not allowed",
            request(&app, vec![KeyUsage::new().key_agreement().build().unwrap()]),
            denied,
        ),
        (
            "a purpose that is not allowed",
            request(
                &app,
                vec![ExtendedKeyUsage::new().code_signing().build().unwrap()],
            ),
            denied,
        ),
        (
            "any purpose",
            request(
                &app,
                vec![
                    ExtendedKeyUsage::new()
                        .other("2.5.29.37.0")
                        .build()
                        .unwrap(),
                ],
            ),
            denied,
        ),
        (
            "to answer for the revocation of others",
            request(
                &app,
                vec![
                    ExtendedKeyUsage::new()
                        .other("1.3.6.1.5.5.7.3.9")
                        .build()
                        .unwrap(),
                ],
            ),
            denied,
        ),
        (
            "an extension nobody looks at",
            request(&app, vec![custom("1.2.3.4")]),
            bad,
        ),
        (
            "rules for those below",
            request(&app, vec![custom("2.5.29.30")]),
            bad,
        ),
    ] {
        let answer = lab.certify(&asked(&request));
        assert_eq!(answer, Err(reason), "{what}");
    }

    // A request that its key did not sign, or that is cut.
    let good = request(&app, vec![]);
    let der = good.to_der().unwrap();
    let mut forged = der.clone();
    *forged.last_mut().unwrap() ^= 1;
    for wrong in [
        forged,
        der[..der.len() - 1].to_vec(),
        b"nothing".to_vec(),
        vec![],
    ] {
        assert_eq!(lab.certify(&of_request(wrong, vec![])), Err(bad));
    }
    // A key that is weak, or of a curve or a kind that is not read.
    let weak = PKey::from_rsa(openssl::rsa::Rsa::generate(1024).unwrap()).unwrap();
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP256K1).unwrap();
    let curve = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    for key in [weak, curve] {
        let request = a_request(&key, &a_name(&app), vec![]);
        assert_eq!(lab.certify(&asked(&request)), Err(bad));
    }
    // Its type, and how it is written.
    let with = |kind: Option<CertificateRequestType>, value: Option<Vec<u8>>| {
        let mut request = of_request(vec![], vec![]);
        request.certificate_request_type = kind.map(Into::into);
        request.certificate_request_value = value;
        lab.certify(&request)
    };
    let pem = good.to_pem().unwrap();
    with(Some(CertificateRequestType::Pem), Some(pem.clone())).unwrap();
    lab.cuts.calls();
    let wrong = ResultReason::InvalidField;
    let missing = ResultReason::FeatureNotSupported;
    assert_eq!(
        with(Some(CertificateRequestType::Pkcs10), Some(pem)),
        Err(bad)
    );
    assert_eq!(
        with(Some(CertificateRequestType::Crmf), Some(der.clone())),
        Err(missing)
    );
    assert_eq!(with(None, Some(der.clone())), Err(wrong));
    assert_eq!(with(Some(CertificateRequestType::Pkcs10), None), Err(wrong));

    // Who may not: a client the authority has not, whatever its operations, and
    // whoever has the key of it.
    let ask = asked(&good);
    assert_eq!(lab.certify_as("other", V, &ask), Err(denied));
    assert_eq!(lab.certify_as("reader", V, &ask), Err(denied));
    // The backend was asked for nothing in all this.
    assert_eq!(lab.cuts.calls(), Vec::<&str>::new());
    let there = lab.objects().len();
    assert_eq!(there, 3, "the two of the authority and one certificate");
}

#[test]
fn nobody_certifies_a_key_that_is_not_theirs() {
    let lab = a_lab();
    let denied = Err(ResultReason::PermissionDenied);
    let (_, public) = a_pair(&lab, "lab", false, SIGN, vec![]);
    let (mine, _) = a_pair(&lab, "lab", false, SIGN, vec![]);

    // The public key of somebody else, registered by a client that has not the
    // private one: with nothing beside it, and with a link to one it does have.
    let theirs = a_key();
    let mut block = kmipkit::protocol::objects::KeyBlock::new(
        KeyFormatType::X509,
        theirs.public_key_to_der().unwrap(),
    );
    block.cryptographic_algorithm = Some(CryptographicAlgorithm::Ec.into());
    block.cryptographic_length = Some(256);
    let verify = Attribute::CryptographicUsageMask(CryptographicUsageMask::VERIFY);
    let registered = lab.register(V, &ManagedObject::PublicKey(block), vec![verify]);
    let registered = registered.unwrap();
    assert_eq!(
        lab.certify(&of_public(&registered, vec![cn("app")])),
        denied
    );
    let link = kmipkit::protocol::attributes::Link::new(LinkType::PrivateKeyLink, &*mine);
    lab.change(&registered, Change::Add(Attribute::Link(link)))
        .unwrap();
    assert_eq!(
        lab.certify(&of_public(&registered, vec![cn("app")])),
        denied
    );
    // With a request that it signs, it is certified.
    let request = a_request(&theirs, &a_name(&[("CN", "app")]), vec![]);
    let mut with = asked(&request);
    with.unique_identifier = named(&registered);
    let id = lab.certify(&with).unwrap();
    let said = lab.attributes(V, &registered);
    assert_eq!(links(&said, LinkType::CertificateLink), [id]);
    // That request is of no other key: the one of another object is not linked to a
    // certificate that is not of it.
    with.unique_identifier = named(&public);
    assert_eq!(lab.certify(&with), Err(ResultReason::InvalidCsr));

    // One of another client, one that is not a public key, and one that is not
    // there.
    let (_, other) = a_pair(&lab, "other", false, SIGN, vec![]);
    let not_found = Err(ResultReason::ObjectNotFound);
    assert_eq!(lab.certify(&of_public(&other, vec![cn("app")])), not_found);
    let of_private = lab.certify(&of_public(&mine, vec![cn("app")]));
    assert_eq!(of_private, Err(ResultReason::InvalidObjectType));
    // One that was revoked, or whose private key was.
    let (private, revoked) = a_pair(&lab, "lab", false, SIGN, vec![]);
    let why = RevocationReasonCode::KeyCompromise;
    lab.revoke(V, &private, Some(why), None).unwrap();
    assert_eq!(lab.certify(&of_public(&revoked, vec![cn("app")])), denied);

    // Without a request, the type and the names are said; and with one, those of
    // the request are the ones ("takes precedence").
    let wrong = Err(ResultReason::InvalidField);
    let mut untyped = of_public(&public, vec![]);
    untyped.attributes = Some(vec![cn("app")]);
    assert_eq!(lab.certify(&untyped), wrong);
    assert_eq!(lab.certify(&of_public(&public, vec![])), denied);
    assert_eq!(lab.certify(&of_public(&public, vec![cn("root")])), denied);
    let key = a_key();
    let request = a_request(&key, &a_name(&[("CN", "app")]), vec![]);
    let id = lab.certify(&of_request(request.to_der().unwrap(), vec![cn("root")]));
    assert!(text(&lab.x509(&id.unwrap())).contains("app"));
    // What the server says of a certificate is not the client's to say.
    let request = request.to_der().unwrap();
    for said in [
        Attribute::CryptographicLength(384),
        Attribute::CertificateIssuerCn("root".to_owned()),
        Attribute::CertificateSubjectUid("root".to_owned()),
        Attribute::Link(kmipkit::protocol::attributes::Link::new(
            LinkType::PublicKeyLink,
            &*public,
        )),
    ] {
        let answer = lab.certify(&of_request(request.clone(), vec![said.clone()]));
        assert!(answer.is_err(), "{said:?}");
    }
}

/// Every way round the authority with its own key.
#[test]
fn the_key_of_an_authority_does_nothing_but_certify() {
    let denied = ResultReason::PermissionDenied;
    let (mut lab, _) = certifying(Lab::new(), true);
    let key = lab.settings.authorities[0].key.0.clone();
    let sign = |lab: &Lab, id: &str| {
        let request = SignRequest {
            unique_identifier: named(id),
            cryptographic_parameters: Some(
                kmipkit::protocol::attributes::CryptographicParameters {
                    hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
                    padding_method: Some(PaddingMethod::Pkcs1V1_5.into()),
                    ..Default::default()
                },
            ),
            data: Some(b"a certificate of my own".to_vec().into()),
            ..SignRequest::default()
        };
        let item = RequestBatchItem::new(Operation::Sign, request.encode(V).unwrap());
        lab.one("other", V, item).map(drop)
    };
    assert_eq!(sign(&lab, &key), Err(denied));

    // One that also signs, which its owner used before: from when it is an
    // authority it does not.
    let mask = SIGN | CryptographicUsageMask::CERTIFICATE_SIGN;
    let may_leave = vec![Attribute::ActivationDate(COME)];
    let (both, _) = a_pair(&lab, "other", true, mask, may_leave);
    sign(&lab, &both).unwrap();
    lab.settings.authorities[0].key = ObjectId(both.clone());
    lab.restart();
    assert_eq!(sign(&lab, &both), Err(denied));
    let app = asked(&request(&[("CN", "app")], vec![]));
    let failed = Err(ResultReason::GeneralFailure);
    // It may leave the backend, so it certifies nothing until it may not. Then what
    // it signs is not of the certificate the operator wrote.
    assert_eq!(lab.certify(&app), failed);
    let stays = Change::Modify(None, Attribute::Extractable(false));
    lab.change_as("other", V, &both, stays).unwrap();
    assert_eq!(lab.certify(&app), failed);
    assert_eq!(lab.audit().last().unwrap().3, "failed: GeneralFailure");

    // One that does not certify by its mask, one that is not Active, and one that is
    // not there.
    let own = || vec![Attribute::Extractable(false)];
    let active = [own(), vec![Attribute::ActivationDate(COME)]].concat();
    let (signs, _) = a_pair(&lab, "other", true, SIGN, active);
    let certifies = CryptographicUsageMask::CERTIFICATE_SIGN;
    let (waits, _) = a_pair(&lab, "other", true, certifies, own());
    for other in [signs, waits, "nothing".to_owned()] {
        lab.settings.authorities[0].key = ObjectId(other.clone());
        lab.restart();
        assert_eq!(lab.certify(&app), failed, "{other}");
    }

    // The first again; and when its owner revokes it, it is over.
    lab.settings.authorities[0].key = ObjectId(key.clone());
    lab.restart();
    lab.certify(&app).unwrap();
    // Not of its own key, which the client `other` could have certified for it.
    lab.settings.authorities[0].clients.push("other".to_owned());
    lab.restart();
    let own = of_public(&partner(&lab), vec![cn("app")]);
    assert_eq!(lab.certify_as("other", V, &own), Err(denied));
    let why = RevocationReasonCode::KeyCompromise;
    lab.revoke_as("other", V, &key, Some(why), None).unwrap();
    assert_eq!(lab.certify(&app), failed);
    lab.settled();
}

#[test]
fn of_several_authorities_the_client_says_which() {
    let (mut lab, above) = certifying(Lab::new(), false);
    let of_the_client = request(&[("CN", "app")], vec![]);
    let ask = |lab: &Lab, version, issuer: Option<Vec<u8>>| {
        let issuer = issuer.map(|name| {
            Attribute::X509CertificateIssuer(X509CertificateIssuer {
                issuer_distinguished_name: name,
                issuer_alternative_names: vec![],
            })
        });
        let attributes = issuer.into_iter().collect();
        let request = of_request(of_the_client.to_der().unwrap(), attributes);
        lab.certify_as("lab", version, &request)
    };
    let name = |cn: &str| a_name(&[("O", "Example"), ("CN", cn)]).to_der().unwrap();
    for version in Version::ALL {
        ask(&lab, version, None).unwrap();
        ask(&lab, version, Some(name("issuing"))).unwrap();
        let other = ask(&lab, version, Some(name("another")));
        assert_eq!(other, Err(ResultReason::PermissionDenied));
    }
    // A second one, with a key and rules of its own.
    let first = lab.settings.authorities.clone();
    let own = vec![
        Attribute::ActivationDate(COME),
        Attribute::Extractable(false),
    ];
    let certifies = CryptographicUsageMask::CERTIFICATE_SIGN;
    let (private, public) = a_pair(&lab, "other", true, certifies, own);
    let key = public_of(&lab, "other", &public);
    let by = (Some(&above.certificate), &*above.key);
    let second = a_certificate(&key, "another", true, by, (-1, 100));
    let mut another = first[0].clone();
    another.name = "another".to_owned();
    another.key = ObjectId(private);
    another.certificate =
        kmipkit_server_core::core::certify::Certificate::from_pem(&second.to_pem().unwrap())
            .unwrap();
    lab.settings.authorities.push(another);
    lab.restart();
    assert_eq!(ask(&lab, V, None), Err(ResultReason::InvalidField));
    let id = ask(&lab, V, Some(name("another"))).unwrap();
    assert!(lab.x509(&id).verify(&key).unwrap());
    // It is renewed by the one that signed it, and nobody says which.
    let renewed = ReCertifyRequest {
        unique_identifier: named(&id),
        certificate_request_type: Some(CertificateRequestType::Pkcs10.into()),
        certificate_request_value: Some(of_the_client.to_der().unwrap()),
        ..ReCertifyRequest::default()
    };
    let id = lab.re_certify(V, &renewed).unwrap();
    assert!(lab.x509(&id).verify(&key).unwrap());
}

#[test]
fn a_certificate_is_renewed_with_its_names_and_takes_the_place_of_the_old_one() {
    let lab = a_lab();
    for version in Version::ALL {
        let (_, public) = a_pair(&lab, "lab", false, SIGN, vec![]);
        let name = Attribute::Name(Name::new(format!("the certificate {version}")));
        let whole = X509CertificateSubject {
            subject_distinguished_name: a_name(&[("CN", "app")]).to_der().unwrap(),
            subject_alternative_names: vec![b"b.example.com".to_vec()],
        };
        let given = vec![Attribute::X509CertificateSubject(whole), name.clone()];
        let old = lab.certify(&of_public(&public, given)).unwrap();
        let before = lab.x509(&old);
        let plain = ReCertifyRequest {
            unique_identifier: named(&old),
            ..ReCertifyRequest::default()
        };
        let id = lab.re_certify(version, &plain).unwrap();
        let after = lab.x509(&id);
        assert!(
            after
                .public_key()
                .unwrap()
                .public_eq(&before.public_key().unwrap())
        );
        let subject = |one: &X509| one.subject_name().to_der().unwrap();
        assert_eq!(subject(&after), subject(&before));
        assert!(text(&after).contains("DNS:b.example.com"));
        let number = |one: &X509| one.serial_number().to_bn().unwrap();
        assert_ne!(number(&after), number(&before));

        let (said, was) = (lab.attributes(version, &id), lab.attributes(version, &old));
        assert!(said.contains(&name) && !was.contains(&name));
        assert_eq!(links(&said, LinkType::ReplacedObjectLink), [old.as_str()]);
        assert_eq!(links(&was, LinkType::ReplacementObjectLink), [id.as_str()]);
        assert_eq!(links(&said, LinkType::PublicKeyLink), [public.as_str()]);
        // "The server SHALL change the Link attribute of Link Type Certificate."
        let of_key = lab.attributes(version, &public);
        assert_eq!(links(&of_key, LinkType::CertificateLink), [id.as_str()]);
        let counted = lab.attributes_as("lab", Version::V3_0, &public, &[Tag::CertifyCounter]);
        assert_eq!(counted.unwrap(), [Attribute::CertifyCounter(2)]);
        // Once: then it is the new one that is renewed.
        let again = lab.re_certify(version, &plain);
        assert_eq!(again, Err(ResultReason::InvalidField));

        // With an Offset, the dates are counted from now, and it lasts the same.
        let (_, public) = a_pair(&lab, "lab", false, SIGN, vec![]);
        let dates = vec![
            cn("app"),
            Attribute::ActivationDate(now() + 60),
            Attribute::DeactivationDate(now() + 60 + 10 * DAY),
        ];
        let old = lab.certify(&of_public(&public, dates)).unwrap();
        let later = ReCertifyRequest {
            unique_identifier: named(&old),
            offset: Some(3600),
            ..ReCertifyRequest::default()
        };
        let id = lab.re_certify(version, &later).unwrap();
        let made = lab.x509(&id);
        let lasts = made.not_before().diff(made.not_after()).unwrap();
        assert_eq!((lasts.days, lasts.secs), (10, 0));
    }
    lab.settled();
}

#[test]
fn what_is_not_of_the_authority_or_was_revoked_is_not_renewed() {
    let (mut lab, above) = certifying(Lab::new(), false);
    let denied = Err(ResultReason::PermissionDenied);
    let key = a_key();
    let ask = a_request(&key, &a_name(&[("CN", "app")]), vec![]);
    let renews =
        |id: &str, request: Option<&X509Req>, attributes: Vec<Attribute>| ReCertifyRequest {
            unique_identifier: named(id),
            certificate_request_type: request.map(|_| CertificateRequestType::Pkcs10.into()),
            certificate_request_value: request.map(|one| one.to_der().unwrap()),
            attributes: Some(attributes),
            ..ReCertifyRequest::default()
        };
    // One that another authority signed, with names that this one allows.
    let theirs = a_certificate(
        &key,
        "app",
        false,
        (Some(&above.certificate), &above.key),
        (-1, 9),
    );
    let theirs = kmipkit::protocol::objects::Certificate::new(
        CertificateType::X509,
        theirs.to_der().unwrap(),
    );
    let theirs = lab
        .register(V, &ManagedObject::Certificate(theirs), vec![])
        .unwrap();
    assert_eq!(lab.re_certify(V, &renews(&theirs, None, vec![])), denied);
    assert_eq!(
        lab.re_certify(V, &renews(&theirs, Some(&ask), vec![])),
        denied
    );

    // Nor is one of before it was made, by a date that the client gives or that the
    // object of the old one had.
    let old = asked(&ask);
    let old = CertifyRequest {
        attributes: Some(vec![Attribute::ActivationDate(COME)]),
        ..old
    };
    let old = lab.certify(&old).unwrap();
    // Nothing here says that the client has its key: a request that it signed does.
    assert_eq!(lab.re_certify(V, &renews(&old, None, vec![])), denied);
    let old = lab
        .re_certify(V, &renews(&old, Some(&ask), vec![]))
        .unwrap();
    let again = renews(&old, Some(&ask), vec![Attribute::ActivationDate(5)]);
    for id in [old.clone(), lab.re_certify(V, &again).unwrap()] {
        let day = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let since = lab.x509(&id).not_before().diff(&day).unwrap();
        assert!(since.days == 0 && since.secs.abs() < 60, "{since:?}");
    }

    // A request of the same key may have other names, that are allowed too; one of
    // another key is another certificate.
    let id = lab.certify(&asked(&ask)).unwrap();
    let another = request(&[("CN", "app")], vec![]);
    let bad = Err(ResultReason::InvalidCsr);
    assert_eq!(lab.re_certify(V, &renews(&id, Some(&another), vec![])), bad);
    let root = a_request(&key, &a_name(&[("CN", "root")]), vec![]);
    assert_eq!(lab.re_certify(V, &renews(&id, Some(&root), vec![])), denied);
    let wrong = Err(ResultReason::InvalidField);
    assert_eq!(
        lab.re_certify(V, &renews(&id, None, vec![cn("root")])),
        wrong
    );
    let host = a_request(&key, &a_name(&[("CN", "a.example.com")]), vec![]);
    let id = lab
        .re_certify(V, &renews(&id, Some(&host), vec![]))
        .unwrap();
    assert!(text(&lab.x509(&id)).contains("a.example.com"));

    // One whose names the operator does not allow any more.
    let rules = std::mem::take(&mut lab.settings.authorities[0].subject);
    lab.restart();
    assert_eq!(lab.re_certify(V, &renews(&id, Some(&host), vec![])), denied);
    lab.settings.authorities[0].subject = rules;
    lab.restart();
    // One that was revoked, for any reason, and one that is destroyed.
    lab.activate(&id).unwrap();
    let why = RevocationReasonCode::PrivilegeWithdrawn;
    lab.revoke(V, &id, Some(why), None).unwrap();
    assert_eq!(lab.re_certify(V, &renews(&id, Some(&host), vec![])), denied);
    lab.destroy(&id).unwrap();
    assert!(
        lab.re_certify(V, &renews(&id, Some(&host), vec![]))
            .is_err()
    );
    // One of a key that somebody else has.
    let (private, public) = a_pair(&lab, "lab", false, SIGN, vec![]);
    let id = lab.certify(&of_public(&public, vec![cn("app")])).unwrap();
    let why = RevocationReasonCode::KeyCompromise;
    lab.revoke(V, &private, Some(why), None).unwrap();
    assert_eq!(lab.re_certify(V, &renews(&id, None, vec![])), denied);
    // And of nobody else.
    let not_found = Err(ResultReason::ObjectNotFound);
    lab.settings.authorities[0].clients.push("other".to_owned());
    lab.restart();
    let item = re_certify_item(V, &renews(&id, None, vec![]));
    assert_eq!(lab.one("other", V, item).map(drop), not_found);
}

/// A cut at each write of the catalogue and at each call to the backend: there is
/// the whole certificate, with its links, or there is nothing.
#[test]
fn a_certificate_that_is_cut_is_whole_or_is_not() {
    for renews in [false, true] {
        let (mut lab, _) = certifying(Lab::new().moved(), false);
        let ask = |lab: &Lab| {
            let (_, public) = a_pair(lab, "lab", false, SIGN, vec![]);
            let certify = of_public(&public, vec![cn("app")]);
            if !renews {
                return (certify_item(V, &certify), public, None);
            }
            let old = lab.certify(&certify).unwrap();
            let request = ReCertifyRequest {
                unique_identifier: named(&old),
                ..ReCertifyRequest::default()
            };
            (re_certify_item(V, &request), public, Some(old))
        };
        // What there is of a public key: how many certificates, and which it says.
        let check =
            |lab: &Lab, public: &str, old: &Option<String>, told: Option<bool>, why: &str| {
                let said = lab.attributes(V, public);
                let of_key = links(&said, LinkType::CertificateLink);
                let made: Vec<String> = lab.objects().into_iter().map(|(id, ..)| id).collect();
                let made = made.into_iter().filter(|id| {
                    let said = lab.attributes_as("lab", V, id, &[]);
                    said.is_ok_and(|said| links(&said, LinkType::PublicKeyLink) == [public])
                        && lab.stored(id).object_type == ObjectType::Certificate
                });
                let new: Vec<String> = made.filter(|id| Some(id) != old.as_ref()).collect();
                let done = match (&new[..], &of_key[..]) {
                    ([], of_key) => {
                        assert_eq!(of_key, old.as_slice(), "{why}");
                        false
                    }
                    ([new], [of_key]) => {
                        assert_eq!(new, of_key, "{why}");
                        lab.x509(new);
                        true
                    }
                    other => panic!("{why}: {other:?}"),
                };
                if let Some(old) = old {
                    let said = lab.attributes(V, old);
                    assert_eq!(links(&said, LinkType::ReplacementObjectLink), new, "{why}");
                }
                // `None`: nobody heard whether it was saved.
                if let Some(told) = told {
                    assert_eq!(told, done, "{why}");
                }
            };
        let (item, public, old) = ask(&lab);
        lab.store.fail_at(0);
        lab.cuts.calls();
        lab.one("lab", V, item).unwrap();
        let (writes, calls) = (lab.store.writes(), lab.cuts.calls());
        check(&lab, &public, &old, Some(true), "whole");
        assert!(calls.contains(&"sign") && writes >= 4, "{writes} {calls:?}");

        for write in 1..=writes {
            for (lost, falls) in [(true, false), (true, true), (false, false), (false, true)] {
                let (item, public, old) = ask(&lab);
                match lost {
                    true => lab.store.fail_at(write),
                    false => lab.store.lose_the_answer_at(write),
                }
                if falls {
                    lab.store.and_go_away();
                }
                let told = lab.one("lab", V, item).is_ok();
                lab.store.fail_at(0);
                lab.store.away(false);
                if falls {
                    lab.restart();
                }
                let told = (told || lost).then_some(told);
                let why = format!("renews {renews}, write {write}, lost {lost}, falls {falls}");
                check(&lab, &public, &old, told, &why);
            }
        }
        for call in ["describe_key", "sign"] {
            if !calls.contains(&call) {
                continue;
            }
            for how in [
                Cut::Refused(ErrorKind::Unavailable),
                Cut::RequestLost,
                Cut::AnswerLost,
                Cut::Panic,
            ] {
                let (item, public, old) = ask(&lab);
                let why = format!("renews {renews}, {call} {how:?}");
                lab.cuts.next(call, how);
                assert!(lab.one("lab", V, item).is_err(), "{why}");
                lab.cuts.forget();
                lab.core.pass();
                check(&lab, &public, &old, Some(false), &why);
            }
        }
        lab.settled();
    }
}

#[test]
fn a_chain_is_valid_only_to_who_the_operator_trusts() {
    let (lab, above) = certifying(Lab::new(), false);
    let issuing = authority_der(&lab, &above);
    let id = lab
        .certify(&asked(&request(&[("CN", "app")], vec![])))
        .unwrap();
    let leaf = lab.x509(&id);
    let (valid, invalid, unknown) = (
        ValidityIndicator::Valid,
        ValidityIndicator::Invalid,
        ValidityIndicator::Unknown,
    );
    let wrong = Err(ResultReason::InvalidField);
    for version in Version::ALL {
        let ask = |all: &[&X509], ids: &[&str]| lab.validate(version, all, ids, None);
        // In any order, by its value, by its object and by both.
        assert_eq!(ask(&[&leaf, &issuing], &[]), Ok(valid));
        assert_eq!(ask(&[&issuing, &leaf], &[]), Ok(valid));
        assert_eq!(ask(&[&issuing], &[&id]), Ok(valid));
        assert_eq!(
            ask(&[&issuing, &leaf, &above.certificate], &[&id]),
            Ok(valid)
        );
        assert_eq!(ask(&[&issuing], &[]), Ok(valid));
        // With one missing nobody knows.
        assert_eq!(ask(&[&leaf], &[]), Ok(unknown));
        assert_eq!(ask(&[], &[]), wrong);
        assert_eq!(ask(&[], &["nothing"]), Err(ResultReason::ObjectNotFound));
        let when = |at| lab.validate(version, &[&leaf, &issuing], &[], Some(at));
        assert_eq!(when(now() + 80 * DAY), Ok(valid));
        assert_eq!(when(now() + 100 * DAY), Ok(invalid));
        assert_eq!(when(now() - DAY), Ok(invalid));
        // Two that are of no chain.
        let other = a_key();
        let alone = a_certificate(&other, "alone", true, (None, &other), (-1, 1));
        assert_eq!(ask(&[&leaf, &alone], &[]), wrong);
        // Somebody who calls themselves as the root does.
        let false_root = a_certificate(&other, "root", true, (None, &other), (-1, 1));
        assert_eq!(ask(&[&false_root], &[]), Ok(unknown));
        let forged = a_certificate(&other, "app", false, (Some(&issuing), &other), (-1, 1));
        assert_eq!(ask(&[&forged, &issuing], &[]), Ok(invalid));
        // A certificate that is of no authority signs another.
        let own = a_key();
        let by = (Some(&above.certificate), &*above.key);
        let user = a_certificate(&own, "user", false, by, (-1, 1));
        let below = a_certificate(&other, "below", false, (Some(&user), &own), (-1, 1));
        assert_eq!(ask(&[&below, &user], &[]), Ok(invalid));
        // SHA-1 is not strong enough.
        let mut weak = X509::builder().unwrap();
        weak.set_version(2).unwrap();
        weak.set_subject_name(&a_name(&[("CN", "weak")])).unwrap();
        weak.set_issuer_name(above.certificate.subject_name())
            .unwrap();
        weak.set_not_before(user.not_before()).unwrap();
        weak.set_not_after(user.not_after()).unwrap();
        weak.set_pubkey(&own).unwrap();
        weak.sign(&above.key, MessageDigest::sha1()).unwrap();
        assert_eq!(ask(&[&weak.build()], &[]), Ok(invalid));
    }
    // One that was revoked here is not good, by its object and by its value.
    lab.activate(&id).unwrap();
    let why = RevocationReasonCode::CessationOfOperation;
    lab.revoke(V, &id, Some(why), None).unwrap();
    assert_eq!(lab.validate(V, &[&issuing], &[&id], None), Ok(invalid));
    assert_eq!(lab.validate(V, &[&issuing, &leaf], &[], None), Ok(invalid));
    lab.destroy(&id).unwrap();
    assert_eq!(lab.validate(V, &[&issuing], &[&id], None), wrong);
    let key = lab.create().unwrap();
    let not_one = lab.validate(V, &[], &[&key], None);
    assert_eq!(not_one, Err(ResultReason::InvalidObjectType));
}

/// Nothing of it is there unless the operator writes it.
#[test]
fn without_settings_none_of_the_three_is_offered() {
    let lab = Lab::new();
    let offered = lab.core.list();
    for operation in [
        Operation::Certify,
        Operation::ReCertify,
        Operation::Validate,
    ] {
        assert!(!offered.contains(&operation));
    }
    let ask = lab.certify(&asked(&request(&[("CN", "app")], vec![])));
    assert_eq!(ask, Err(ResultReason::OperationNotSupported));
    let (lab, _) = certifying(lab, false);
    assert!(lab.core.list().contains(&Operation::ReCertify));
    assert!(lab.core.list().contains(&Operation::Validate));
    // A backend that does not sign has no authority, whatever the file says.
    let settings = lab.settings.clone();
    let mut mute = Lab::declaring(|all| all.supports.retain(|one| one.call != Call::Sign));
    mute.settings.authorities = settings.authorities;
    mute.restart();
    assert!(!mute.core.list().contains(&Operation::Certify));
}

/// Two tenants: an authority is of one, and its key is not the object of another
/// that has the same identifier.
#[test]
fn an_authority_is_of_one_tenant() {
    let (lab, _) = certifying(Lab::new().moved(), false);
    let ask = asked(&request(&[("CN", "app")], vec![]));
    lab.certify(&ask).unwrap();
    let mut lab = lab;
    lab.settings.authorities[0]
        .clients
        .push(NEIGHBOUR.to_owned());
    lab.restart();
    let denied = Err(ResultReason::PermissionDenied);
    assert_eq!(lab.certify_as(NEIGHBOUR, V, &ask), denied);
    lab.settings.authorities[0].tenant = DEFAULT_TENANT.to_owned();
    lab.restart();
    assert_eq!(lab.certify(&ask), denied);
    // There the client may, and the key is not.
    let failed = Err(ResultReason::GeneralFailure);
    assert_eq!(lab.certify_as(NEIGHBOUR, V, &ask), failed);
}

/// A key of Ed25519 is certified, and signs certificates: its signature names no hash. It does not
/// encrypt, whatever the authority lets.
#[test]
fn a_key_of_ed25519_is_certified_and_certifies() {
    let (lab, _) = certifying(Lab::declaring(|all| all.keeps.clear()), false);
    let key = PKey::generate_ed25519().unwrap();
    let mut asked = openssl::x509::X509Req::builder().unwrap();
    asked.set_subject_name(&a_name(&[("CN", "app")])).unwrap();
    asked.set_pubkey(&key).unwrap();
    asked.sign(&key, MessageDigest::null()).unwrap();
    let asked = of_request(asked.build().to_der().unwrap(), vec![]);
    let id = lab.certify(&asked).unwrap();
    assert!(lab.x509(&id).public_key().unwrap().public_eq(&key));

    // The authority, whose private key the server has.
    let (mut lab, above) = certifying(Lab::declaring(|all| all.keeps.clear()), false);
    let key = PKey::generate_ed25519().unwrap();
    let block = kmipkit::protocol::objects::KeyBlock::new(
        KeyFormatType::Pkcs8,
        key.private_key_to_pkcs8().unwrap(),
    )
    .cryptographic_algorithm(CryptographicAlgorithm::Ed25519)
    .cryptographic_length(256);
    let private = lab.register(
        V,
        &ManagedObject::PrivateKey(block),
        vec![
            Attribute::CryptographicUsageMask(CryptographicUsageMask::CERTIFICATE_SIGN),
            Attribute::ActivationDate(COME),
            Attribute::Extractable(false),
        ],
    );
    let by = (Some(&above.certificate), &*above.key);
    let issuing = a_certificate(&key, "issuing", true, by, (-10, 365));
    let authority = &mut lab.settings.authorities[0];
    authority.key = ObjectId(private.unwrap());
    authority.certificate =
        kmipkit_server_core::core::certify::Certificate::from_pem(&issuing.to_pem().unwrap())
            .unwrap();
    lab.restart();
    let ask = a_request(&a_key(), &a_name(&[("CN", "app")]), vec![]);
    let id = lab.certify(&of_request(ask.to_der().unwrap(), vec![]));
    let made = lab.x509(&id.unwrap());
    assert!(made.verify(&key).unwrap());
    assert_eq!(made.signature_algorithm().object().to_string(), "ED25519");
    let valid = kmipkit::spec::ValidityIndicator::Valid;
    assert_eq!(lab.validate(V, &[&issuing, &made], &[], None), Ok(valid));
    lab.settled();
}
