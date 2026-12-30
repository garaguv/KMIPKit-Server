//! *Certificate Request* and *PGP Key* as objects (decision 0112), through the
//! door, on a real catalogue and the fake backend: each comes, is found, is
//! given, goes from one server to another and is destroyed, in each version; what
//! is secret of one is nowhere but in the backend; and a request that is kept is
//! certified.

use kmipkit::protocol::objects::{CertificateRequest, KeyBlock, PgpKey};
use kmipkit::protocol::operations::{CertifyRequest, ReCertifyRequest};
use kmipkit::spec::{CertificateRequestType, LinkType};
use openssl::x509::X509Req;

mod lab;
use lab::authority::*;
use lab::makings::importing;
use lab::*;

const V: Version = Version::V2_1;

fn of(kind: CertificateRequestType, value: Vec<u8>) -> ManagedObject {
    ManagedObject::CertificateRequest(CertificateRequest {
        certificate_request_type: kind.into(),
        certificate_request_value: value,
    })
}

fn a_new_request() -> X509Req {
    a_request(&a_key(), &a_name(&[("CN", "app")]), vec![])
}

/// A text of PGP with these packets.
fn armored(kind: &str, packets: &[u8]) -> Vec<u8> {
    let body = openssl::base64::encode_block(packets);
    let text = format!(
        "-----BEGIN PGP {kind} KEY BLOCK-----\n\n{body}\n=abcd\n-----END PGP {kind} KEY BLOCK-----\n"
    );
    text.into_bytes()
}

/// A key and its user; and the same with what is private.
fn public_pgp() -> Vec<u8> {
    armored("PUBLIC", &[0x99, 0, 3, 4, 5, 6, 0xB4, 1, b'a'])
}

fn private_pgp() -> Vec<u8> {
    let secret = b"the private numbers of the key";
    armored("PRIVATE", &[&[0x95, 0, 30][..], secret].concat())
}

fn pgp(text: Vec<u8>) -> ManagedObject {
    let mut key_block = KeyBlock::new(KeyFormatType::Raw, text);
    key_block.cryptographic_algorithm = Some(CryptographicAlgorithm::Rsa.into());
    key_block.cryptographic_length = Some(2048);
    ManagedObject::PgpKey(PgpKey {
        pgp_key_version: 4,
        key_block,
    })
}

fn named(id: &str) -> Option<Identifier> {
    Some(Identifier::Id(id.to_owned()))
}

fn has(said: &[Attribute], tag: Tag) -> bool {
    said.iter().any(|one| one.tag() == tag)
}

#[test]
fn each_comes_is_found_is_given_and_is_destroyed_in_each_version() {
    let lab = Lab::new();
    let request = a_new_request();
    for version in Version::ALL {
        for (what, object, in_the_backend) in [
            (
                "a request in DER",
                of(CertificateRequestType::Pkcs10, request.to_der().unwrap()),
                false,
            ),
            (
                "a request in PEM",
                of(CertificateRequestType::Pem, request.to_pem().unwrap()),
                false,
            ),
            ("a public PGP key", pgp(public_pgp()), false),
            ("a private PGP key", pgp(private_pgp()), true),
        ] {
            let name = Attribute::Name(Name::new(format!("{what} {version}")));
            let id = lab.register(version, &object, vec![name.clone()]).unwrap();
            assert_eq!(lab.get(version, &id, None).unwrap(), object, "{what}");
            assert_eq!(lab.keys().len(), usize::from(in_the_backend), "{what}");
            assert_eq!(lab.stored(&id).key.is_some(), in_the_backend, "{what}");
            let kind = Attribute::ObjectType(object.object_type().into());
            assert_eq!(lab.locate(version, vec![kind, name]), [id.as_str()]);

            let said = lab.attributes(version, &id);
            let digest = said.iter().filter(|one| one.tag() == Tag::Digest);
            assert_eq!(digest.count(), 1, "{what}");
            for tag in [
                Tag::CryptographicAlgorithm,
                Tag::CryptographicLength,
                Tag::KeyFormatType,
                Tag::State,
            ] {
                assert!(has(&said, tag), "{what}: {tag:?}");
            }
            // KMIP 3.0 gives a request its subject, and 2.x does not.
            let is_a_request = object.object_type() == ObjectType::CertificateRequest;
            let told = is_a_request && version == Version::V3_0;
            assert_eq!(has(&said, Tag::CertificateSubjectCn), told, "{what}");
            assert_eq!(has(&said, Tag::X509CertificateSubject), told, "{what}");
            assert!(!has(&said, Tag::CertificateType));
            assert_eq!(has(&said, Tag::CertifyCounter), told, "{what}");

            // Whole, to another server.
            let there = Lab::new();
            let export = lab.export(version, &id).unwrap();
            let import = importing(&id, &export.object, export.attributes.clone(), None);
            there.import(version, &import).unwrap();
            assert_eq!(there.get(version, &id, None).unwrap(), object, "{what}");
            there.settled();

            // And then nothing of it is left but what it was.
            lab.destroy(&id).unwrap();
            let gone = lab.get(version, &id, None).unwrap_err();
            assert_eq!(gone, ResultReason::ObjectDestroyed);
            assert_eq!(lab.keys().len(), 0);
            let shell = lab.stored(&id).public.unwrap();
            let left = match &object {
                ManagedObject::CertificateRequest(one) => one.certificate_request_value.clone(),
                other => other.key_bytes().unwrap().to_vec(),
            };
            let there = shell
                .windows(16)
                .any(|some| left.windows(16).any(|one| one == some));
            assert!(!there, "{what}");
        }
    }
    lab.settled();
}

/// What is secret of a PGP key is given to the backend, and is in no table of the
/// catalogue; and it does not leave when it may not.
#[test]
fn a_private_pgp_key_is_in_the_backend_alone() {
    let lab = Lab::new();
    let not_to_leave = vec![Attribute::Extractable(false)];
    let id = lab.register(V, &pgp(private_pgp()), not_to_leave).unwrap();
    assert_eq!(lab.get(V, &id, None), Err(ResultReason::NotExtractable));
    let id = lab.register(V, &pgp(private_pgp()), vec![]).unwrap();
    lab.get(V, &id, None).unwrap();
    // In hexadecimal, as `text` of a `bytea` is.
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let secret = private_pgp();
    let secret = hex(&secret[40..56]);
    for table in ["objects", "attributes", "journal", "audit"] {
        let sql = format!("SELECT t::text FROM {table} t");
        let rows = lab.texts(&sql);
        assert!(!rows.is_empty(), "{table}");
        for row in rows.into_iter().flatten().flatten() {
            assert!(!row.contains(&secret), "{table}");
            assert!(!row.contains("PRIVATE KEY"), "{table}");
        }
    }
    // One that says it is public and is not goes with the secrets.
    let lies = armored("PUBLIC", &[0x95, 0, 3, 4, 5, 6]);
    let id = lab.register(V, &pgp(lies), vec![]).unwrap();
    assert!(lab.stored(&id).key.is_some());
    lab.settled();
}

#[test]
fn what_is_not_seen_to_be_one_is_not_kept() {
    let lab = Lab::new();
    let request = a_new_request();
    let (der, pem) = (request.to_der().unwrap(), request.to_pem().unwrap());
    let (binary, text) = (CertificateRequestType::Pkcs10, CertificateRequestType::Pem);
    let key = a_key().private_key_to_pem_pkcs8().unwrap();
    let wrong = ResultReason::InvalidField;
    let missing = ResultReason::FeatureNotSupported;
    for (object, reason) in [
        (of(binary, b"nothing".to_vec()), wrong),
        (of(binary, vec![]), wrong),
        (of(binary, pem.clone()), wrong),
        (of(text, der.clone()), wrong),
        // With a private key beside it, which the catalogue would keep in the clear.
        (of(binary, [&der[..], b"and more"].concat()), wrong),
        (of(text, [&pem[..], &key].concat()), wrong),
        (of(text, [&key[..], &pem].concat()), wrong),
        (of(CertificateRequestType::Crmf, der), missing),
    ] {
        assert_eq!(lab.register(V, &object, vec![]), Err(reason));
    }
    let ManagedObject::PgpKey(mut other) = pgp(public_pgp()) else {
        unreachable!();
    };
    other.key_block.key_format_type = KeyFormatType::Pkcs8.into();
    let other = ManagedObject::PgpKey(other);
    assert_eq!(lab.register(V, &other, vec![]), Err(missing));
    // A key that no operation uses.
    let id = lab.register(V, &pgp(private_pgp()), vec![]).unwrap();
    let encrypt = lab::asks::encrypt(&id, V);
    let used = lab.one("lab", V, encrypt).map(drop);
    assert_eq!(used, Err(ResultReason::InvalidObjectType));
    assert_eq!(lab.objects().len(), 1);
}

#[test]
fn a_request_that_is_kept_is_certified_and_renews() {
    let (lab, _) = certifying(Lab::new(), false);
    let links = |said: &[Attribute], tag: Tag| -> Vec<Attribute> {
        let links = said.iter().filter(|one| one.tag() == tag);
        links.cloned().collect()
    };
    for version in Version::ALL {
        let key = a_key();
        let request = a_request(&key, &a_name(&[("CN", "app")]), vec![]);
        let object = of(CertificateRequestType::Pkcs10, request.to_der().unwrap());
        let kept = lab.register(version, &object, vec![]).unwrap();
        let certify = CertifyRequest {
            unique_identifier: named(&kept),
            ..CertifyRequest::default()
        };
        let id = lab.certify_as("lab", version, &certify).unwrap();
        assert!(lab.x509(&id).public_key().unwrap().public_eq(&key));
        // KMIP 3.0, section 4.35.2: it "SHALL have a Certificate Request Link".
        let said = lab.attributes(Version::V3_0, &id);
        let link = Attribute::CertificateRequestLink(Identifier::Reference(kept.clone()));
        assert_eq!(
            links(&said, Tag::CertificateRequestLink),
            std::slice::from_ref(&link)
        );
        assert!(!has(&lab.attributes(V, &id), Tag::CertificateRequestLink));
        let count = |id: &str| {
            let said = lab.attributes_as("lab", Version::V3_0, id, &[Tag::CertifyCounter]);
            said.unwrap()
        };
        assert_eq!(count(&kept), [Attribute::CertifyCounter(1)]);

        let renew = ReCertifyRequest {
            unique_identifier: named(&id),
            certificate_request_unique_identifier: named(&kept),
            ..ReCertifyRequest::default()
        };
        let id = lab.re_certify(version, &renew).unwrap();
        let said = lab.attributes(Version::V3_0, &id);
        assert_eq!(links(&said, Tag::CertificateRequestLink), [link]);
        assert_eq!(count(&kept), [Attribute::CertifyCounter(2)]);

        // One of another key, one that is not one, both at once, and one that was
        // destroyed.
        let other = of(
            CertificateRequestType::Pkcs10,
            a_new_request().to_der().unwrap(),
        );
        let other = lab.register(version, &other, vec![]).unwrap();
        let mut wrong = ReCertifyRequest {
            unique_identifier: named(&id),
            certificate_request_unique_identifier: named(&other),
            ..ReCertifyRequest::default()
        };
        let bad = Err(ResultReason::InvalidCsr);
        assert_eq!(lab.re_certify(version, &wrong), bad);
        wrong.certificate_request_unique_identifier = named(&id);
        let not_one = Err(ResultReason::InvalidObjectType);
        assert_eq!(lab.re_certify(version, &wrong), not_one);
        let mut both = of_request(request.to_der().unwrap(), vec![]);
        both.unique_identifier = named(&kept);
        let refused = Err(ResultReason::InvalidField);
        assert_eq!(lab.certify_as("lab", version, &both), refused);
        lab.destroy(&kept).unwrap();
        assert!(lab.certify_as("lab", version, &certify).is_err());
    }

    // With a link to its public key, that one is linked to the certificate.
    let sign = CryptographicUsageMask::SIGN;
    let (_, public) = a_pair(&lab, "lab", false, sign, vec![]);
    let request = a_new_request();
    let object = of(CertificateRequestType::Pkcs10, request.to_der().unwrap());
    let link = kmipkit::protocol::attributes::Link::new(LinkType::PublicKeyLink, &*public);
    // Of another key: there is no such thing.
    let kept = lab
        .register(V, &object, vec![Attribute::Link(link)])
        .unwrap();
    let certify = CertifyRequest {
        unique_identifier: named(&kept),
        ..CertifyRequest::default()
    };
    let id = lab.certify(&certify).unwrap();
    assert!(!has(
        &lab.attributes(Version::V3_0, &id),
        Tag::PublicKeyLink
    ));
    let of_key = lab.attributes(Version::V3_0, &public);
    assert!(!has(&of_key, Tag::CertificateLink));
    lab.settled();
}
