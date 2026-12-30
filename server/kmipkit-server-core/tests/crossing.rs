//! Where keys that leave wrapped (decision 0110) meet the certificates of the server, its
//! new objects (0111 and 0112): what a key block says goes before the mask, and nothing of an
//! authority leaves. Its MACs (0113) are in the module `core::key_block`.

use kmipkit::protocol::objects::{CertificateRequest, KeyBlock, PgpKey};
use kmipkit::spec::{CertificateRequestType, WrappingMethod};
use kmipkit_server_core::extensions::AS_KEPT;

mod lab;
use lab::authority::*;
use lab::makings::COME;
use lab::wrapping::*;
use lab::*;

const V: Version = Version::V2_1;
type Usage = CryptographicUsageMask;
use ResultReason as R;

fn as_kept() -> kmipkit::protocol::operations::KeyWrappingSpecification {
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
