//! A lab with an authority: its key is in the backend, and its certificate is
//! signed by one that is in no server, as that of an operator would be.

use kmipkit::protocol::attributes::CryptographicDomainParameters;
use kmipkit::protocol::objects::Certificate as X509Object;
use kmipkit::protocol::operations::{
    CertifyRequest, CertifyResponse, CreateKeyPairRequest, CreateKeyPairResponse, ReCertifyRequest,
    ReCertifyResponse, ValidateRequest, ValidateResponse,
};
use kmipkit::spec::{
    CertificateRequestType, CertificateType, LinkType, RecommendedCurve, ValidityIndicator,
};
use kmipkit_server_core::core::certify::{Authority, Certificate, EXTENDED_USES, KEY_USES};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, PKey, PKeyRef, Private, Public};
use openssl::stack::Stack;
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectKeyIdentifier};
use openssl::x509::{X509, X509Extension, X509Name, X509Req};

use super::makings::COME;
use super::*;

const V: Version = Version::V2_1;
pub const DAY: i64 = 86_400;

/// A key that no server has.
pub fn a_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

pub fn a_name(parts: &[(&str, &str)]) -> X509Name {
    let mut name = X509Name::builder().unwrap();
    for (part, value) in parts {
        name.append_entry_by_text(part, value).unwrap();
    }
    name.build()
}

/// A certificate with this key and this name, of an authority or not, signed by
/// `by`, or by itself.
pub fn a_certificate<T: HasPublic>(
    key: &PKeyRef<T>,
    name: &str,
    is_an_authority: bool,
    by: (Option<&X509>, &PKeyRef<Private>),
    days: (i64, i64),
) -> X509 {
    let mut new = X509::builder().unwrap();
    new.set_version(2).unwrap();
    let serial = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
    new.set_serial_number(&serial).unwrap();
    let own = a_name(&[("O", "Example"), ("CN", name)]);
    new.set_subject_name(&own).unwrap();
    let issuer = by.0.map_or(&*own, |by| by.subject_name());
    new.set_issuer_name(issuer).unwrap();
    let day = |after: i64| Asn1Time::from_unix(now() + after * DAY).unwrap();
    new.set_not_before(&day(days.0)).unwrap();
    new.set_not_after(&day(days.1)).unwrap();
    new.set_pubkey(key).unwrap();
    if is_an_authority {
        let ca = BasicConstraints::new().critical().ca().build().unwrap();
        new.append_extension(ca).unwrap();
        let signs = KeyUsage::new().critical().key_cert_sign().build();
        new.append_extension(signs.unwrap()).unwrap();
        let id = SubjectKeyIdentifier::new().build(&new.x509v3_context(None, None));
        new.append_extension(id.unwrap()).unwrap();
    }
    new.sign(by.1, MessageDigest::sha256()).unwrap();
    new.build()
}

/// What makes a pair: RSA of 2048 bits, or P-256, whose private key has this mask.
pub fn a_pair(
    lab: &Lab,
    client: &str,
    rsa: bool,
    mask: CryptographicUsageMask,
    mut private: Vec<Attribute>,
) -> (String, String) {
    let common = match rsa {
        true => vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
            Attribute::CryptographicLength(2048),
        ],
        false => vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ec.into()),
            Attribute::CryptographicDomainParameters(CryptographicDomainParameters::curve(
                RecommendedCurve::P256,
            )),
        ],
    };
    private.push(Attribute::CryptographicUsageMask(mask));
    let request = CreateKeyPairRequest {
        common_attributes: Some(common),
        private_key_attributes: Some(private),
        public_key_attributes: Some(vec![Attribute::CryptographicUsageMask(
            CryptographicUsageMask::VERIFY,
        )]),
        ..CreateKeyPairRequest::default()
    };
    let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
    let made = lab.one(client, V, item).unwrap();
    let made = CreateKeyPairResponse::decode(&made, V).unwrap();
    match (
        made.private_key_unique_identifier,
        made.public_key_unique_identifier,
    ) {
        (Identifier::Id(private), Identifier::Id(public)) => (private, public),
        other => panic!("not two identifiers: {other:?}"),
    }
}

/// A certificate of the server, in DER.
pub fn der_of(lab: &Lab, client: &str, id: &str) -> Vec<u8> {
    let request = GetRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        ..GetRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Get, request.encode(V).unwrap());
    let given = lab.one(client, V, item).unwrap();
    match GetResponse::decode(&given, V).unwrap().object {
        ManagedObject::Certificate(one) => one.certificate_value,
        other => panic!("{other:?}"),
    }
}

/// The public key of an object of this client, for OpenSSL.
pub fn public_of(lab: &Lab, client: &str, id: &str) -> PKey<Public> {
    let request = GetRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        key_format_type: Some(KeyFormatType::X509.into()),
        ..GetRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Get, request.encode(V).unwrap());
    let given = GetResponse::decode(&lab.one(client, V, item).unwrap(), V).unwrap();
    PKey::public_key_from_der(given.object.key_bytes().unwrap()).unwrap()
}

/// Above the authority of the server: what whoever validates trusts.
pub struct Above {
    pub key: PKey<Private>,
    pub certificate: X509,
}

impl Above {
    pub fn new() -> Above {
        let key = a_key();
        let certificate = a_certificate(&key, "root", true, (None, &key), (-10, 3650));
        Above { key, certificate }
    }
}

/// Gives the lab an authority that certifies for its client `lab`, with a key
/// that its client `other` made and has. It allows `app`, and what is under
/// `.example.com`.
pub fn certifying(mut lab: Lab, rsa: bool) -> (Lab, Above) {
    let above = Above::new();
    let mask = CryptographicUsageMask::CERTIFICATE_SIGN;
    let own = vec![
        Attribute::ActivationDate(COME),
        Attribute::Extractable(false),
    ];
    let (private, public) = a_pair(&lab, "other", rsa, mask, own);
    let key = public_of(&lab, "other", &public);
    let by = (Some(&above.certificate), &*above.key);
    let certificate = a_certificate(&key, "issuing", true, by, (-10, 365));
    let certificate = Certificate::from_pem(&certificate.to_pem().unwrap()).unwrap();
    let texts = |texts: &[&str]| texts.iter().map(|text| (*text).to_owned()).collect();
    let authority = Authority {
        name: "issuing".to_owned(),
        tenant: lab.tenant.to_owned(),
        clients: texts(&["lab"]),
        key: ObjectId(private),
        certificate,
        max_days: 90,
        subject: vec![
            ("O", texts(&["Example"])),
            ("CN", texts(&["app", ".example.com"])),
        ],
        dns_names: texts(&[".example.com", "*.wild.test"]),
        addresses: vec!["192.0.2.0/24".parse().unwrap()],
        key_usage: KEY_USES[0].1 | KEY_USES[2].1,
        extended_key_usage: EXTENDED_USES[..2].iter().map(|one| one.1).collect(),
    };
    authority.check().unwrap();
    lab.settings.authorities = vec![authority];
    lab.settings.trusted = vec![above.certificate.to_der().unwrap()];
    lab.restart();
    (lab, above)
}

/// The object a link of this kind names, each of them.
pub fn links(said: &[Attribute], kind: LinkType) -> Vec<String> {
    let links = said.iter().filter_map(Attribute::as_link);
    let links = links.filter(|link| link.link_type == kind);
    let id = |id| match id {
        Identifier::Id(id) | Identifier::Reference(id) => id,
        other => panic!("not an identifier: {other:?}"),
    };
    links.map(|link| id(link.linked_object)).collect()
}

/// The public key of the authority, which is of the client `other`.
pub fn partner(lab: &Lab) -> String {
    let key = &lab.settings.authorities[0].key.0;
    let said = lab.attributes_as("other", V, key, &[]).unwrap();
    links(&said, LinkType::PublicKeyLink)[0].clone()
}

/// The certificate of the authority of the lab: made again, with the same key and
/// the same names.
pub fn authority_der(lab: &Lab, above: &Above) -> X509 {
    let key = public_of(lab, "other", &partner(lab));
    let by = (Some(&above.certificate), &*above.key);
    a_certificate(&key, "issuing", true, by, (-10, 365))
}

/// A request of PKCS#10 with this key and these extensions.
pub fn a_request(
    key: &PKeyRef<Private>,
    name: &X509Name,
    extensions: Vec<X509Extension>,
) -> X509Req {
    let mut new = X509Req::builder().unwrap();
    new.set_subject_name(name).unwrap();
    new.set_pubkey(key).unwrap();
    if !extensions.is_empty() {
        let mut all = Stack::new().unwrap();
        extensions
            .into_iter()
            .for_each(|one| all.push(one).unwrap());
        new.add_extensions(&all).unwrap();
    }
    new.sign(key, MessageDigest::sha256()).unwrap();
    new.build()
}

pub fn of_request(request: Vec<u8>, attributes: Vec<Attribute>) -> CertifyRequest {
    CertifyRequest {
        certificate_request_type: Some(CertificateRequestType::Pkcs10.into()),
        certificate_request_value: Some(request),
        attributes: Some(attributes),
        ..CertifyRequest::default()
    }
}

/// What asks for a certificate of a public key of the server, with no request.
pub fn of_public(id: &str, mut attributes: Vec<Attribute>) -> CertifyRequest {
    attributes.push(Attribute::CertificateType(CertificateType::X509.into()));
    CertifyRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        attributes: Some(attributes),
        ..CertifyRequest::default()
    }
}

pub fn certify_item(version: Version, request: &CertifyRequest) -> RequestBatchItem {
    RequestBatchItem::new(Operation::Certify, request.encode(version).unwrap())
}

pub fn re_certify_item(version: Version, request: &ReCertifyRequest) -> RequestBatchItem {
    RequestBatchItem::new(Operation::ReCertify, request.encode(version).unwrap())
}

pub fn validate_item(version: Version, request: &ValidateRequest) -> RequestBatchItem {
    RequestBatchItem::new(Operation::Validate, request.encode(version).unwrap())
}

fn id_of(id: Identifier) -> String {
    match id {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

impl Lab {
    pub fn certify_as(
        &self,
        client: &str,
        version: Version,
        request: &CertifyRequest,
    ) -> Answer<String> {
        let made = self.one(client, version, certify_item(version, request))?;
        let made = CertifyResponse::decode(&made, version).unwrap();
        Ok(id_of(made.unique_identifier))
    }

    pub fn certify(&self, request: &CertifyRequest) -> Answer<String> {
        self.certify_as("lab", V, request)
    }

    pub fn re_certify(&self, version: Version, request: &ReCertifyRequest) -> Answer<String> {
        let made = self.one("lab", version, re_certify_item(version, request))?;
        let made = ReCertifyResponse::decode(&made, version).unwrap();
        Ok(id_of(made.unique_identifier))
    }

    pub fn validate(
        &self,
        version: Version,
        certificates: &[&X509],
        ids: &[&str],
        at: Option<i64>,
    ) -> Answer<ValidityIndicator> {
        let kind = CertificateType::X509;
        let certificates = certificates.iter();
        let certificates = certificates.map(|one| X509Object::new(kind, one.to_der().unwrap()));
        let ids = ids.iter().map(|id| Identifier::Id((*id).to_owned()));
        let request = ValidateRequest {
            certificates: certificates.collect(),
            unique_identifiers: ids.collect(),
            validity_date: at,
        };
        let found = self.one("lab", version, validate_item(version, &request))?;
        let found = ValidateResponse::decode(&found, version).unwrap();
        Ok(found.validity_indicator.known().unwrap())
    }

    /// A certificate of the server, for OpenSSL.
    pub fn x509(&self, id: &str) -> X509 {
        X509::from_der(&der_of(self, "lab", id)).unwrap()
    }
}
