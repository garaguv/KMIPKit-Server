//! Private keys that leave and come wrapped by a key of AES, in PKCS#8 (decision 0117), through
//! the door, on a real catalogue and the fake backend: what the other side opens with OpenSSL,
//! and what each refusal is called.

use kmipkit::protocol::attributes::{CryptographicDomainParameters, CryptographicParameters, Link};
use kmipkit::protocol::objects::{KeyBlock, KeyInformation};
use kmipkit::protocol::operations::{ExportRequest, KeyWrappingSpecification};
use kmipkit::spec::{
    BlockCipherMode, EncodingOption, LinkType, PaddingMethod, RecommendedCurve, WrappingMethod,
};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use openssl::pkey::PKey;

mod lab;
use lab::asks::{kem_public, sign};
use lab::authority::a_pair;
use lab::makings::{COME, aes};
use lab::wrapping::*;
use lab::*;

const V: Version = Version::V2_1;
type Usage = CryptographicUsageMask;
use ResultReason as R;

fn lab() -> Lab {
    Lab::declaring(|capabilities| capabilities.keeps.clear())
}

fn key_wrap() -> CryptographicParameters {
    CryptographicParameters::new().block_cipher_mode(BlockCipherMode::AESKeyWrapPadding)
}

fn with_key_wrap(kek: &str) -> KeyWrappingSpecification {
    KeyWrappingSpecification {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: Some(KeyInformation {
            unique_identifier: Identifier::Id(kek.to_owned()),
            cryptographic_parameters: Some(key_wrap()),
        }),
        mac_signature_key_information: None,
        attribute_names: Vec::new(),
        encoding_option: Some(EncodingOption::NoEncoding.into()),
    }
}

/// A *Get* in this format.
fn get_in(
    version: Version,
    id: &str,
    format: Option<KeyFormatType>,
    how: KeyWrappingSpecification,
) -> RequestBatchItem {
    let request = GetRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        key_format_type: format.map(Into::into),
        key_wrapping_specification: Some(how),
        ..GetRequest::default()
    };
    RequestBatchItem::new(Operation::Get, request.encode(version).unwrap())
}

impl Lab {
    fn in_pkcs8(&self, version: Version, id: &str, kek: &str) -> Answer<ManagedObject> {
        let item = get_in(version, id, Some(KeyFormatType::Pkcs8), with_key_wrap(kek));
        let fields = self.one("lab", version, item)?;
        Ok(GetResponse::decode(&fields, version).unwrap().object)
    }

    fn has(&self, id: &str, attribute: &Attribute) -> bool {
        self.attributes(V, id).contains(attribute)
    }
}

/// A private key in use, that signs.
fn signs(lab: &Lab, rsa: bool, more: Vec<Attribute>) -> (String, String) {
    let own = vec![Attribute::ActivationDate(COME)];
    a_pair(lab, "lab", rsa, Usage::SIGN, [own, more].concat())
}

/// A key to wrap with whose bytes the test has: 32 of these.
fn known_kek(lab: &Lab, byte: u8, more: Vec<Attribute>) -> String {
    let own = vec![
        Attribute::CryptographicUsageMask(wraps()),
        Attribute::ActivationDate(COME),
    ];
    let kek = lab.register(V, &aes(byte), [own, more].concat()).unwrap();
    lab.change_as(CUSTODIAN, V, &kek, Change::Set(trusted(true)))
        .unwrap();
    kek
}

fn key_wrapped(byte: u8, data: &[u8], wraps: bool) -> Vec<u8> {
    let mut ctx = CipherCtx::new().unwrap();
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    let (cipher, key) = (Some(Cipher::aes_256_wrap_pad()), [byte; 32]);
    match wraps {
        true => ctx.encrypt_init(cipher, Some(&key), None).unwrap(),
        false => ctx.decrypt_init(cipher, Some(&key), None).unwrap(),
    }
    let mut out = vec![0; data.len() + 16];
    let bytes = ctx.cipher_update(data, Some(&mut out)).unwrap();
    out.truncate(bytes);
    out
}

fn uses() -> Vec<Attribute> {
    vec![
        Attribute::CryptographicUsageMask(Usage::SIGN),
        Attribute::ActivationDate(COME),
    ]
}

#[test]
fn a_private_key_leaves_in_pkcs8_and_comes_back() {
    let lab = lab();
    let kek = known_kek(&lab, 5, vec![]);
    for rsa in [true, false] {
        let (private, public) = signs(&lab, rsa, vec![]);
        let public = lab.get(V, &public, Some(KeyFormatType::X509)).unwrap();
        let public = PKey::public_key_from_der(public.key_bytes().unwrap()).unwrap();
        for version in Version::ALL {
            let object = lab.in_pkcs8(version, &private, &kek).unwrap();
            let block = object.key_block().unwrap();
            assert_eq!(block.key_format_type, KeyFormatType::Pkcs8);
            let data = block.key_wrapping_data.clone().unwrap();
            assert_eq!(data.wrapping_method, WrappingMethod::Encrypt);
            let with = data.encryption_key_information.unwrap();
            assert_eq!(with.cryptographic_parameters, Some(key_wrap()));
            // Whoever has the other half of the KEK opens it with no server.
            let clear = key_wrapped(5, &wrapped_bytes(&object), false);
            let key = PKey::private_key_from_pkcs8(&clear).unwrap();
            assert!(key.public_eq(&public));
            let last = lab.audit().pop().unwrap().3;
            assert_eq!(last, format!("success: wrapped with {kek}"));
            let request = ExportRequest {
                unique_identifier: Some(Identifier::Id(private.clone())),
                key_format_type: Some(KeyFormatType::Pkcs8.into()),
                key_wrapping_specification: Some(with_key_wrap(&kek)),
                ..ExportRequest::default()
            };
            let item = RequestBatchItem::new(Operation::Export, request.encode(version).unwrap());
            assert!(lab.one("lab", version, item).is_ok());

            let registered = lab.register(version, &object, uses()).unwrap();
            let import = format!("imported in {version} {rsa}");
            lab.one(
                "lab",
                version,
                import_wrapped(version, &import, &object, uses()),
            )
            .unwrap();
            for id in [&registered, &import] {
                for wanted in [
                    Attribute::Sensitive(true),
                    Attribute::Extractable(true),
                    Attribute::CryptographicLength(if rsa { 2048 } else { 256 }),
                    Attribute::Link(Link::new(LinkType::WrappingKeyLink, kek.as_str())),
                ] {
                    assert!(lab.has(id, &wanted), "{wanted:?}");
                }
                assert_eq!(lab.get(version, id, None).map(drop), Err(R::Sensitive));
                assert!(lab.in_pkcs8(version, id, &kek).is_ok());
            }
            if !rsa {
                assert_eq!(lab.one("lab", V, sign(&registered, V)).map(drop), Ok(()));
            }
        }
    }
    lab.settled();
}

#[test]
fn a_private_key_leaves_in_no_other_way_and_under_no_other_key() {
    let lab = lab();
    let good = known_kek(&lab, 5, vec![]);
    let (private, public) = signs(&lab, false, vec![]);
    let get = |id: &str, format, how| lab.one("lab", V, get_in(V, id, format, how)).map(drop);
    let pkcs8 = Some(KeyFormatType::Pkcs8);
    assert_eq!(get(&private, pkcs8, with_key_wrap(&good)), Ok(()));

    // The format is said: another would be the default.
    for format in [
        None,
        Some(KeyFormatType::ECPrivateKey),
        Some(KeyFormatType::Raw),
    ] {
        let refused = get(&private, format, with_key_wrap(&good));
        assert_eq!(refused, Err(R::KeyFormatTypeNotSupported), "{format:?}");
    }
    // The mode too, and nothing else with it.
    let with = |parameters| {
        let mut how = with_key_wrap(&good);
        let information = how.encryption_key_information.as_mut().unwrap();
        information.cryptographic_parameters = parameters;
        get(&private, pkcs8, how)
    };
    let mode = |mode| CryptographicParameters::new().block_cipher_mode(mode);
    let aes_said = key_wrap().cryptographic_algorithm(CryptographicAlgorithm::Aes);
    assert_eq!(with(Some(aes_said)), Ok(()));
    for wrong in [
        None,
        Some(mode(BlockCipherMode::NISTKeyWrap)),
        Some(mode(BlockCipherMode::Cbc)),
        Some(key_wrap().padding_method(PaddingMethod::Pkcs5)),
        Some(CryptographicParameters::default()),
    ] {
        assert_eq!(
            with(wrong.clone()),
            Err(R::BadCryptographicParameters),
            "{wrong:?}"
        );
    }
    let mut ttlv = with_key_wrap(&good);
    ttlv.encoding_option = None;
    assert_eq!(get(&private, pkcs8, ttlv), Err(R::EncodingOptionError));

    // With which key.
    let under = |kek: &str| get(&private, pkcs8, with_key_wrap(kek));
    let of_the_key = vec![Attribute::CryptographicParameters(key_wrap())];
    let says = known_kek(&lab, 6, of_the_key);
    let mut silent = with_key_wrap(&says);
    let information = silent.encryption_key_information.as_mut().unwrap();
    information.cryptographic_parameters = None;
    assert_eq!(get(&private, pkcs8, silent), Ok(()));
    let strict = Attribute::CryptographicParameters(mode(BlockCipherMode::NISTKeyWrap));
    let strict = known_kek(&lab, 7, vec![strict]);
    assert_eq!(under(&strict), Err(R::BadCryptographicParameters));
    let own = vec![
        Attribute::CryptographicUsageMask(wraps()),
        Attribute::ActivationDate(COME),
    ];
    let brought = lab.register(V, &aes(8), own).unwrap();
    assert_eq!(
        under(&brought),
        Err(R::PermissionDenied),
        "nobody trusts it"
    );
    let (k0, k1) = (
        known_kek(&lab, 9, vec![text("KeyUsage", "K0")]),
        known_kek(&lab, 9, vec![text("KeyUsage", "K1")]),
    );
    assert_eq!(under(&k0), Ok(()));
    assert_eq!(under(&k1), Err(R::IncompatibleCryptographicUsageMask));
    let encrypts = made_with(&lab, 256, Usage::ENCRYPT, vec![]).unwrap();
    assert_eq!(under(&encrypts), Err(R::IncompatibleCryptographicUsageMask));
    let of_rsa = kem_public(&lab, vec![]);
    assert_eq!(under(&of_rsa), Err(R::InvalidObjectType));
    assert_eq!(under("nothing"), Err(R::WrappingObjectNotFound));

    // And which one leaves.
    let stays = |more| signs(&lab, false, more).0;
    for more in [
        vec![Attribute::Extractable(false)],
        vec![text("KeyUsage", "S0"), text("Exportability", "N")],
    ] {
        let refused = get(&stays(more), pkcs8, with_key_wrap(&good));
        assert_eq!(refused, Err(R::NotExtractable));
    }
    let of_a_block = stays(vec![text("KeyUsage", "S0")]);
    assert_eq!(get(&of_a_block, pkcs8, with_key_wrap(&good)), Ok(()));
    let symmetric = get(&encrypts, None, with_key_wrap(&good));
    assert_eq!(symmetric, Err(R::InvalidObjectType));
    assert_eq!(
        get(&public, pkcs8, with_key_wrap(&good)),
        Err(R::InvalidObjectType)
    );
    // The key of an authority goes nowhere.
    let (lab, _) = lab::authority::certifying(lab, false);
    let authority = lab.settings.authorities[0].key.0.clone();
    let item = get_in(V, &authority, pkcs8, with_key_wrap(&good));
    let refused = lab.one("other", V, item).map(drop);
    assert_eq!(refused, Err(R::NotExtractable));
    lab.settled();
}

#[test]
fn what_comes_and_is_not_what_it_says_leaves_nothing() {
    let lab = lab();
    let kek = known_kek(&lab, 5, vec![]);
    let another = known_kek(&lab, 6, vec![]);
    let (private, _) = signs(&lab, false, vec![]);
    let good = lab.in_pkcs8(V, &private, &kek).unwrap();
    let keys = lab.keys().len();
    let change = |change: &dyn Fn(&mut KeyBlock)| {
        let ManagedObject::PrivateKey(block) = &good else {
            panic!("not a private key");
        };
        let mut block = block.clone();
        change(&mut block);
        ManagedObject::PrivateKey(block)
    };
    let under = |id: &str| {
        change(&|block| {
            let data = block.key_wrapping_data.as_mut().unwrap();
            let information = data.encryption_key_information.as_mut().unwrap();
            information.unique_identifier = Identifier::Id(id.to_owned());
        })
    };
    let mut changed = wrapped_bytes(&good);
    changed[20] ^= 1;
    let is_none = key_wrapped(5, b"what is no private key", true);
    let p384 = CryptographicDomainParameters::curve(RecommendedCurve::P384);
    let and = |more: Attribute| [uses(), vec![more]].concat();
    let value = R::InvalidAttributeValue;
    for (object, attributes, reason) in [
        (with_bytes(&good, changed), uses(), R::InvalidField),
        (with_bytes(&good, is_none), uses(), R::InvalidField),
        (with_bytes(&good, vec![1; 7]), uses(), R::InvalidField),
        (under(&another), uses(), R::InvalidField),
        (under("nothing"), uses(), R::InvalidField),
        (under(&private), uses(), R::PermissionDenied),
        (
            change(&|block| block.key_format_type = KeyFormatType::Pkcs1.into()),
            uses(),
            R::KeyFormatTypeNotSupported,
        ),
        (
            change(&|block| block.cryptographic_length = Some(384)),
            uses(),
            value,
        ),
        (
            change(&|block| {
                block.cryptographic_algorithm = Some(CryptographicAlgorithm::Rsa.into())
            }),
            uses(),
            value,
        ),
        (
            good.clone(),
            and(Attribute::CryptographicDomainParameters(p384)),
            R::InvalidAttribute,
        ),
        (good.clone(), and(Attribute::Sensitive(false)), value),
    ] {
        let refused = lab.register(V, &object, attributes.clone());
        assert_eq!(refused, Err(reason), "{attributes:?}");
    }
    let refused = lab.one("other", V, import_wrapped(V, "theirs", &good, uses()));
    assert_eq!(refused.map(drop), Err(R::InvalidField));
    assert_eq!(lab.keys().len(), keys);
    // It may be made to stay from here on.
    let stays = [uses(), vec![Attribute::Extractable(false)]].concat();
    let id = lab.register(V, &good, stays).unwrap();
    let refused = lab.in_pkcs8(V, &id, &kek).map(drop);
    assert_eq!(refused, Err(R::NotExtractable));
    lab.settled();

    let lab = Lab::declaring(|capabilities| {
        capabilities.keeps.clear();
        let is_it = |form: &kmipkit_plugin::WrapForm| *form != kmipkit_plugin::WrapForm::Pkcs8;
        capabilities.wraps.retain(is_it);
        capabilities.unwraps.retain(is_it);
    });
    let (kek, (private, _)) = (known_kek(&lab, 5, vec![]), signs(&lab, false, vec![]));
    let refused = lab.in_pkcs8(V, &private, &kek).map(drop);
    assert_eq!(refused, Err(R::FeatureNotSupported));
}
