//! *Create Key Pair* through the door, on a real catalogue and the fake
//! backend: both objects or neither, whatever is cut, their attributes and
//! links in each version, and what is refused.

use kmipkit::protocol::attributes::{CryptographicDomainParameters, CryptographicParameters, Link};
use kmipkit::protocol::objects::{KeyMaterial, KeyValue};
use kmipkit::protocol::operations::{CreateKeyPairRequest, CreateKeyPairResponse};
use kmipkit::spec::{HashingAlgorithm, LinkType, ProtectionStorageMask, RecommendedCurve};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcPoint, PointConversionForm};
use openssl::nid::Nid;

mod lab;
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
const SIGN: CryptographicUsageMask = CryptographicUsageMask::SIGN;
const VERIFY: CryptographicUsageMask = CryptographicUsageMask::VERIFY;

fn algorithm(algorithm: CryptographicAlgorithm) -> Attribute {
    Attribute::CryptographicAlgorithm(algorithm.into())
}

fn curve(curve: RecommendedCurve) -> Attribute {
    Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
        recommended_curve: Some(curve.into()),
        ..CryptographicDomainParameters::default()
    })
}

fn p256() -> Vec<Attribute> {
    vec![
        algorithm(CryptographicAlgorithm::Ec),
        curve(RecommendedCurve::P256),
    ]
}

fn rsa(bits: i32) -> Vec<Attribute> {
    vec![
        algorithm(CryptographicAlgorithm::Rsa),
        Attribute::CryptographicLength(bits),
    ]
}

fn name(name: &str) -> Attribute {
    Attribute::Name(Name::new(name))
}

fn hashed_with(hash: HashingAlgorithm) -> Attribute {
    Attribute::CryptographicParameters(CryptographicParameters {
        hashing_algorithm: Some(hash.into()),
        ..CryptographicParameters::default()
    })
}

/// A pair that signs, with these attributes in common and of each key.
fn pair(
    common: Vec<Attribute>,
    private: Vec<Attribute>,
    public: Vec<Attribute>,
) -> CreateKeyPairRequest {
    let with = |mask, more: Vec<Attribute>| {
        let mut all = vec![Attribute::CryptographicUsageMask(mask)];
        all.extend(more);
        Some(all)
    };
    CreateKeyPairRequest {
        common_attributes: Some(common),
        private_key_attributes: with(SIGN, private),
        public_key_attributes: with(VERIFY, public),
        ..CreateKeyPairRequest::default()
    }
}

fn id_of(identifier: Identifier) -> String {
    match identifier {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

impl Lab {
    /// The identifiers of the private key and of the public one.
    fn pair_in(&self, version: Version, request: &CreateKeyPairRequest) -> Answer<[String; 2]> {
        let payload = request.encode(version).unwrap();
        let item = RequestBatchItem::new(Operation::CreateKeyPair, payload);
        let fields = self.one("lab", version, item)?;
        let response = CreateKeyPairResponse::decode(&fields, version).unwrap();
        Ok([
            id_of(response.private_key_unique_identifier),
            id_of(response.public_key_unique_identifier),
        ])
    }

    fn pair(&self, request: &CreateKeyPairRequest) -> Answer<[String; 2]> {
        self.pair_in(V, request)
    }

    /// What is left of the pairs that were asked: the objects and the keys.
    fn left(&self) -> (usize, usize) {
        (self.objects().len(), self.keys().len())
    }
}

#[test]
fn a_pair_is_two_objects_that_name_each_other_in_every_version() {
    let lab = Lab::new();
    for version in VERSIONS {
        let common = [p256(), vec![hashed_with(HashingAlgorithm::Sha256)]].concat();
        let [private, public] = lab
            .pair_in(version, &pair(common, vec![name("d")], vec![name("Q")]))
            .unwrap();
        let of_private = lab.attributes(version, &private);
        let of_public = lab.attributes(version, &public);
        for (said, object, mask, own, link, format) in [
            (
                &of_private,
                ObjectType::PrivateKey,
                SIGN,
                "d",
                Link::new(LinkType::PublicKeyLink, public.as_str()),
                KeyFormatType::TransparentEcPrivateKey,
            ),
            (
                &of_public,
                ObjectType::PublicKey,
                VERIFY,
                "Q",
                Link::new(LinkType::PrivateKeyLink, private.as_str()),
                KeyFormatType::TransparentEcPublicKey,
            ),
        ] {
            for expected in [
                Attribute::ObjectType(object.into()),
                algorithm(CryptographicAlgorithm::Ec),
                Attribute::CryptographicLength(256),
                curve(RecommendedCurve::P256),
                Attribute::CryptographicUsageMask(mask),
                Attribute::KeyFormatType(format.into()),
                Attribute::State(State::PreActive.into()),
                hashed_with(HashingAlgorithm::Sha256),
                name(own),
            ] {
                assert!(
                    said.contains(&expected),
                    "{version:?} {expected:?} {said:?}"
                );
            }
            let links: Vec<_> = said.iter().filter_map(Attribute::as_link).collect();
            assert_eq!(links, [link], "{version:?}");
            // The server made both now.
            let curves = said
                .iter()
                .filter(|one| one.tag() == Tag::CryptographicDomainParameters);
            assert_eq!(curves.count(), 1, "said once");
            for tag in [Tag::OriginalCreationDate, Tag::RandomNumberGenerator] {
                assert!(said.iter().any(|one| one.tag() == tag), "{tag:?}");
            }
        }
        // It is the public key, whole; the private one is in the backend.
        let ManagedObject::PublicKey(_) = lab.get(version, &public, None).unwrap() else {
            panic!("not a public key");
        };
        assert!(lab.stored(&private).key.is_some());
        assert!(lab.stored(&public).key.is_none());
        lab.destroy(&private).unwrap();
        lab.destroy(&public).unwrap();
    }
    lab.settled();
}

/// The private key a *Get* gives is the one of the public key, and it
/// leaves only if a symmetric one would.
#[test]
fn a_private_key_is_given_by_the_rules_of_a_symmetric_one() {
    let lab = Lab::new();
    let given = |more: Vec<Attribute>| {
        let [private, public] = lab.pair(&pair(p256(), more, vec![])).unwrap();
        (lab.get(V, &private, None), lab.get(V, &public, None))
    };
    let (private, public) = given(vec![]);
    let material = |object: ManagedObject| {
        let block = match object {
            ManagedObject::PrivateKey(key) => key,
            ManagedObject::PublicKey(key) => key,
            other => panic!("not a key: {other:?}"),
        };
        match block.key_value.unwrap() {
            KeyValue::Plain { key_material, .. } => key_material,
            other => panic!("not in the clear: {other:?}"),
        }
    };
    let KeyMaterial::TransparentEcPrivateKey { d, .. } = material(private.unwrap()) else {
        panic!("not in its default format");
    };
    let KeyMaterial::TransparentEcPublicKey { q_string, .. } = material(public.unwrap()) else {
        panic!("not in its default format");
    };
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let mut ctx = BigNumContext::new().unwrap();
    let mut point = EcPoint::new(&group).unwrap();
    let d = BigNum::from_slice(&d).unwrap();
    point.mul_generator2(&group, &d, &mut ctx).unwrap();
    let whole = PointConversionForm::UNCOMPRESSED;
    assert_eq!(point.to_bytes(&group, whole, &mut ctx).unwrap(), q_string);

    let (private, public) = given(vec![Attribute::Extractable(false)]);
    assert_eq!(private.unwrap_err(), ResultReason::NotExtractable);
    assert!(public.is_ok());
    let (private, public) = given(vec![Attribute::Sensitive(true)]);
    assert_eq!(private.unwrap_err(), ResultReason::Sensitive);
    assert!(public.is_ok());
}

/// Every write of the catalogue that a pair needs, failed in turn: until it
/// is made, nothing of it is left, in the catalogue or in the backend.
#[test]
fn a_pair_that_is_cut_in_the_catalogue_leaves_both_objects_or_neither() {
    let lab = Lab::new();
    let request = pair(p256(), vec![], vec![]);
    let mut writes = 0;
    for write in 1.. {
        lab.store.fail_at(write);
        let made = lab.pair(&request);
        lab.store.fail_at(0);
        if made.is_ok() {
            break;
        }
        writes += 1;
        assert_eq!(lab.left(), (0, 0), "write {write}");
    }
    // The row and its line, and the two objects, their lines and the end of
    // the row, with a commit for each.
    assert!(writes >= 8, "{writes}");
    assert_eq!(lab.left(), (2, 1));

    // Saved, and the answer lost: read again, both are there.
    lab.store.lose_the_answer_at(writes);
    lab.pair(&request).unwrap();
    assert_eq!(lab.left(), (4, 2));
    // Not saved, and the catalogue gone: the task undoes it.
    lab.store.fail_at(writes);
    lab.store.and_go_away();
    assert_eq!(
        lab.pair(&request).unwrap_err(),
        ResultReason::GeneralFailure
    );
    lab.store.away(false);
    assert_eq!(lab.left(), (4, 3));
    lab.pass();
    assert_eq!(lab.left(), (4, 2));
    lab.settled();
}

#[test]
fn a_pair_that_is_cut_in_the_backend_leaves_both_objects_or_neither() {
    let mut lab = Lab::new();
    let request = pair(p256(), vec![], vec![]);
    let cut = |lab: &Lab, cut: Cut| {
        lab.cuts.next("create_key_pair", cut);
        lab.pair(&request).unwrap_err()
    };

    let refused = cut(&lab, Cut::Refused(ErrorKind::NoSpace));
    assert_eq!(refused, ResultReason::ServerLimitExceeded);
    // It said nothing of the public key: there is no pair to keep, and the
    // key it made is destroyed before the answer.
    let refused = cut(&lab, Cut::NoPublicKey);
    assert_eq!(refused, ResultReason::GeneralFailure);
    assert_eq!(lab.left(), (0, 0));
    assert_eq!(lab.phases(), ["failed", "undone"]);

    // Nobody knows: the task finds the key by its label. The reason has the
    // name of the private key (KMIP 2.1, table 192).
    let unknown = ResultReason::PrivateProtectionStorageUnavailable;
    for lost in [Cut::AnswerLost, Cut::Panic, Cut::RequestLost] {
        assert_eq!(cut(&lab, lost), unknown);
    }
    assert_eq!(lab.left(), (0, 1));
    // The server falls before it looks.
    lab.restart();
    lab.pass();
    assert_eq!(lab.left(), (0, 0));

    // It is made, not saved, and the backend does not destroy it at once.
    lab.store.fail_at(5);
    let away = Cut::Refused(ErrorKind::Unavailable);
    lab.cuts.next("destroy_key", away);
    assert!(lab.pair(&request).is_err());
    assert_eq!(lab.left(), (0, 1));
    lab.pass();
    assert_eq!(lab.left(), (0, 0));
    lab.settled();
}

#[test]
fn both_objects_have_their_line_in_the_audit_trail() {
    let lab = Lab::new();
    let [private, public] = lab.pair(&pair(p256(), vec![], vec![])).unwrap();
    let lines = lab.texts(
        "SELECT object_id, outcome FROM audit WHERE operation = 'Create Key Pair' \
         AND outcome IS NOT NULL ORDER BY seq",
    );
    let line = |id: String| vec![Some(id), Some("success".to_owned())];
    assert_eq!(lines, [line(private), line(public)]);
    lab.settled();
}

#[test]
fn a_pair_is_refused_with_its_reason_and_makes_nothing() {
    use ResultReason as R;
    let lab = Lab::new();
    lab.pair(&pair(p256(), vec![name("taken")], vec![]))
        .unwrap();
    let before = lab.left();

    let ec = || algorithm(CryptographicAlgorithm::Ec);
    let domain = |qlength| {
        Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
            qlength,
            recommended_curve: None,
        })
    };
    let link = |link_type| Attribute::Link(Link::new(link_type, "another"));
    let none = Vec::new;
    let no_masks = CreateKeyPairRequest {
        common_attributes: Some(p256()),
        ..CreateKeyPairRequest::default()
    };
    let protected = CreateKeyPairRequest {
        common_protection_storage_masks: Some(vec![ProtectionStorageMask::SOFTWARE]),
        ..pair(p256(), none(), none())
    };
    for (what, request, reason) in [
        ("nothing", pair(none(), none(), none()), R::InvalidField),
        ("no mask", no_masks, R::InvalidField),
        (
            "no length",
            pair(rsa(2048)[..1].to_vec(), none(), none()),
            R::InvalidField,
        ),
        (
            "no curve",
            pair(vec![ec()], none(), none()),
            R::InvalidField,
        ),
        ("a mask of storage", protected, R::FeatureNotSupported),
        // The largest of the setting is 4096.
        (
            "too long",
            pair(rsa(4104), none(), none()),
            R::ServerLimitExceeded,
        ),
        (
            "another algorithm",
            pair(
                vec![algorithm(CryptographicAlgorithm::Ecdsa)],
                none(),
                none(),
            ),
            R::InvalidAttributeValue,
        ),
        (
            "another curve",
            pair(
                vec![ec(), curve(RecommendedCurve::Secp256k1)],
                none(),
                none(),
            ),
            R::InvalidAttributeValue,
        ),
        (
            "the length of another curve",
            pair(
                [p256(), vec![Attribute::CryptographicLength(384)]].concat(),
                none(),
                none(),
            ),
            R::InvalidAttributeValue,
        ),
        (
            "a Qlength",
            pair(vec![ec(), domain(Some(256))], none(), none()),
            R::InvalidAttributeValue,
        ),
        (
            "RSA on a curve",
            pair(
                [rsa(2048), vec![curve(RecommendedCurve::P256)]].concat(),
                none(),
                none(),
            ),
            R::InvalidAttributeValue,
        ),
        (
            "two lengths",
            pair(rsa(2048)[..1].to_vec(), rsa(2048), rsa(3072)),
            R::InvalidAttributeValue,
        ),
        (
            "two hashes",
            pair(
                p256(),
                vec![hashed_with(HashingAlgorithm::Sha256)],
                vec![hashed_with(HashingAlgorithm::Sha512)],
            ),
            R::InvalidAttributeValue,
        ),
        (
            "one name for both",
            pair([p256(), vec![name("both")]].concat(), none(), none()),
            R::NonUniqueNameAttribute,
        ),
        (
            "a name that is taken",
            pair(p256(), none(), vec![name("taken")]),
            R::NonUniqueNameAttribute,
        ),
        (
            "a link of its own",
            pair(p256(), vec![link(LinkType::PublicKeyLink)], none()),
            R::AttributeReadOnly,
        ),
        (
            "a date it is not made on",
            pair(p256(), none(), vec![Attribute::OriginalCreationDate(1)]),
            R::AttributeReadOnly,
        ),
        // What the backend has not (the fake: P-256 and RSA of 2048).
        (
            "a curve the backend has not",
            pair(vec![ec(), curve(RecommendedCurve::P384)], none(), none()),
            R::UnsupportedCryptographicParameters,
        ),
    ] {
        assert_eq!(lab.pair(&request).unwrap_err(), reason, "{what}");
        assert_eq!(lab.left(), before, "{what}");
    }

    // What one key alone says is of both, and what is its own comes first.
    let both = pair(
        [p256(), vec![name("common")]].concat(),
        vec![hashed_with(HashingAlgorithm::Sha256), name("d")],
        vec![],
    );
    // The name in common is of both keys all the same: a union.
    assert_eq!(lab.pair(&both).unwrap_err(), R::NonUniqueNameAttribute);
    let both = pair(p256(), vec![hashed_with(HashingAlgorithm::Sha256)], vec![]);
    let [_, public] = lab.pair(&both).unwrap();
    let said = lab.attributes(V, &public);
    assert!(said.contains(&hashed_with(HashingAlgorithm::Sha256)));
    lab.settled();
}

/// NIST allows some curves and does not recommend them: there are private keys on one only if the
/// operator wrote it. A public key on it is read, and that is no secret of anybody.
#[test]
fn a_curve_that_nist_only_allows_is_a_setting() {
    let k256 = || curve(RecommendedCurve::Secp256k1);
    let on_it = || {
        let ec = algorithm(CryptographicAlgorithm::Ec);
        pair(vec![ec, k256()], vec![], vec![])
    };
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP256K1).unwrap();
    let key = openssl::ec::EcKey::generate(&group).unwrap();
    let key = openssl::pkey::PKey::from_ec_key(key).unwrap();
    let block = |format, bytes| {
        kmipkit::protocol::objects::KeyBlock::new(format, bytes)
            .cryptographic_algorithm(CryptographicAlgorithm::Ec)
            .cryptographic_length(256)
    };
    let private = block(KeyFormatType::Pkcs8, key.private_key_to_pkcs8().unwrap());
    let private = ManagedObject::PrivateKey(private);
    let public = block(KeyFormatType::X509, key.public_key_to_der().unwrap());
    let public = ManagedObject::PublicKey(public);
    let mask = |mask| vec![Attribute::CryptographicUsageMask(mask)];

    let mut lab = Lab::new();
    let refused = Err(ResultReason::InvalidAttributeValue);
    assert_eq!(lab.pair(&on_it()), refused);
    let refused = Err(ResultReason::FeatureNotSupported);
    assert_eq!(lab.register(V, &private, mask(SIGN)), refused);
    let id = lab.register(V, &public, mask(VERIFY)).unwrap();
    assert!(lab.attributes(V, &id).contains(&k256()));

    lab.settings.other_curves = vec![RecommendedCurve::Secp256k1];
    lab.restart();
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        let [private, public] = lab.pair_in(version, &on_it()).unwrap();
        for id in [private, public] {
            assert!(lab.attributes(V, &id).contains(&k256()));
        }
    }
    assert!(lab.register(V, &private, mask(SIGN)).is_ok());
    // The bits alone are of the curve that is recommended.
    let mut of_256 = on_it();
    of_256.common_attributes.as_mut().unwrap()[1] = Attribute::CryptographicLength(256);
    let [id, _] = lab.pair(&of_256).unwrap();
    assert!(
        lab.attributes(V, &id)
            .contains(&curve(RecommendedCurve::P256))
    );
    lab.settled();
}

/// Ed25519 has one length and no parameters.
#[test]
fn a_pair_of_ed25519_says_nothing_but_its_name() {
    let lab = Lab::new();
    let ed25519 = || algorithm(CryptographicAlgorithm::Ed25519);
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        let request = pair(vec![ed25519()], vec![], vec![]);
        for id in lab.pair_in(version, &request).unwrap() {
            let said = lab.attributes(V, &id);
            assert!(said.contains(&ed25519()));
            assert!(said.contains(&Attribute::CryptographicLength(256)));
        }
    }
    let with = |more| lab.pair(&pair(vec![ed25519(), more], vec![], vec![]));
    assert!(with(Attribute::CryptographicLength(256)).is_ok());
    for wrong in [
        Attribute::CryptographicLength(255),
        curve(RecommendedCurve::P256),
    ] {
        assert_eq!(with(wrong), Err(ResultReason::InvalidAttributeValue));
    }
    lab.settled();
}

#[test]
fn the_largest_rsa_key_is_a_setting() {
    let settings = Settings {
        rsa_most_bits: 2047,
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings);
    let refused = lab.pair(&pair(rsa(2048), vec![], vec![])).unwrap_err();
    assert_eq!(refused, ResultReason::ServerLimitExceeded);
}
