//! What a tenant remembers of a key, and what nobody gets round by another way (decision 0118):
//! with the software plugin, so that what is opened here is what others would open.

use kmipkit::protocol::attributes::{CryptographicParameters, Link};
use kmipkit::protocol::objects::{KeyBlock, KeyInformation, KeyWrappingData};
use kmipkit::protocol::operations::{
    DecapsulateRequest, DecapsulateResponse, DecryptRequest, DecryptResponse, DerivationParameters,
    DeriveKeyRequest, DeriveKeyResponse, KeyWrappingSpecification, RegisterRequest,
    RegisterResponse,
};
use kmipkit::spec::{
    BlockCipherMode, DerivationMethod, EncodingOption, HashingAlgorithm, LinkType, PaddingMethod,
    RecommendedCurve, ValidityIndicator, WrappingMethod,
};
use openssl::bn::BigNum;
use openssl::cipher::Cipher;
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;

use kmipkit_plugin::WrapForm;
use kmipkit_server_core::extensions::DUKPT_INITIAL_KEY;

mod lab;
use lab::asks::{kem_key, kem_public};
use lab::authority::*;
use lab::makings::{COME, aes, importing};
use lab::wrapping::*;
use lab::*;

const V: Version = Version::V2_1;
type Usage = CryptographicUsageMask;
use ResultReason as R;
const DENIED: R = R::PermissionDenied;

fn oaep() -> CryptographicParameters {
    CryptographicParameters {
        mask_generator_hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        ..CryptographicParameters::new()
            .padding_method(PaddingMethod::Oaep)
            .hashing_algorithm(HashingAlgorithm::Sha256)
    }
}

fn under(id: &str, parameters: CryptographicParameters) -> KeyWrappingSpecification {
    let mut how = wrapped_with(id);
    how.wrapping_method = WrappingMethod::Encrypt.into();
    how.encoding_option = Some(EncodingOption::NoEncoding.into());
    how.encryption_key_information = Some(KeyInformation {
        unique_identifier: Identifier::Id(id.to_owned()),
        cryptographic_parameters: Some(parameters),
    });
    how
}

fn kwp() -> CryptographicParameters {
    CryptographicParameters::new().block_cipher_mode(BlockCipherMode::AESKeyWrapPadding)
}

fn trust(lab: &Lab, id: &str) -> Answer<()> {
    lab.change_as(CUSTODIAN, V, id, Change::Set(trusted(true)))
}

fn mask(m: Usage) -> Attribute {
    Attribute::CryptographicUsageMask(m)
}

fn sensitive_key(lab: &Lab) -> String {
    made_with(
        lab,
        256,
        Usage::ENCRYPT | Usage::DECRYPT,
        vec![text("KeyUsage", "D0"), Attribute::Sensitive(true)],
    )
    .unwrap()
}

fn decrypts(lab: &Lab, id: &str, data: &[u8]) -> Answer<Vec<u8>> {
    let request = DecryptRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        cryptographic_parameters: Some(oaep()),
        data: Some(data.to_vec().into()),
        ..DecryptRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Decrypt, request.encode(V).unwrap());
    Ok(DecryptResponse::decode(&lab.one("lab", V, item)?, V)
        .unwrap()
        .data
        .unwrap()
        .to_vec())
}

fn decapsulates(lab: &Lab, id: &str, data: &[u8]) -> Answer<Vec<u8>> {
    let v = Version::V3_0;
    let request = DecapsulateRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
        cryptographic_parameters: None,
        data: data.to_vec().into(),
        attributes: Some(vec![Attribute::ActivationDate(COME)]),
    };
    let item = RequestBatchItem::new(Operation::Decapsulate, request.encode(v).unwrap());
    let made = DecapsulateResponse::decode(&lab.one("lab", v, item)?, v).unwrap();
    let Identifier::Id(secret) = made.unique_identifier else {
        panic!()
    };
    Ok(lab.get(v, &secret, None)?.key_bytes().unwrap().to_vec())
}

fn ends(lab: &Lab, id: &str) {
    lab.revoke(
        V,
        id,
        Some(RevocationReasonCode::CessationOfOperation),
        None,
    )
    .unwrap();
    lab.destroy(id).unwrap();
}

fn wrap_pad(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut ctx = CipherCtx::new().unwrap();
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    ctx.encrypt_init(Some(Cipher::aes_256_wrap_pad()), Some(key), None)
        .unwrap();
    let mut out = vec![0; data.len() + 16];
    let n = ctx.cipher_update(data, Some(&mut out)).unwrap();
    out.truncate(n);
    out
}

/// The private number of one key and the public point of another.
fn forged(victim: &PKey<Private>) -> Vec<u8> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let mine = EcKey::generate(&group).unwrap();
    let theirs = victim.ec_key().unwrap();
    let key =
        EcKey::from_private_components(&group, mine.private_key(), theirs.public_key()).unwrap();
    PKey::from_ec_key(key)
        .unwrap()
        .private_key_to_pkcs8()
        .unwrap()
}

/// How a key that comes with *Encrypt* is wrapped.
fn data_of(kek: &str, parameters: CryptographicParameters) -> KeyWrappingData {
    KeyWrappingData {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: Some(KeyInformation {
            unique_identifier: Identifier::Id(kek.to_owned()),
            cryptographic_parameters: Some(parameters),
        }),
        mac_signature_key_information: None,
        mac_signature: None,
        iv_counter_nonce: None,
        encoding_option: Some(EncodingOption::NoEncoding.into()),
    }
}

/// A private key under the key `aes(5)`, which a client registered as `kek`.
fn in_pkcs8(
    kek: &str,
    pkcs8: &[u8],
    (algorithm, bits): (CryptographicAlgorithm, i32),
) -> ManagedObject {
    let mut block = KeyBlock::new(KeyFormatType::Pkcs8, vec![]);
    block.cryptographic_algorithm = Some(algorithm.into());
    block.cryptographic_length = Some(bits);
    block.key_wrapping_data = Some(data_of(kek, kwp()));
    with_bytes(&ManagedObject::PrivateKey(block), wrap_pad(&[5; 32], pkcs8))
}

/// A private key, wrapped by the client under a KEK that it registered itself.
fn comes(
    lab: &Lab,
    pkcs8: &[u8],
    algorithm: CryptographicAlgorithm,
    bits: i32,
    uses: Usage,
) -> Answer<String> {
    let kek = lab.register(
        V,
        &aes(5),
        vec![mask(wraps()), Attribute::ActivationDate(COME)],
    )?;
    let object = in_pkcs8(&kek, pkcs8, (algorithm, bits));
    lab.register(
        V,
        &object,
        vec![mask(uses), Attribute::ActivationDate(COME)],
    )
}

fn no_states() -> Lab {
    Lab::declaring(|all| all.keeps.clear())
}

fn come() -> Attribute {
    Attribute::ActivationDate(COME)
}

/// Everything that a private key of RSA may be used for.
fn all_uses() -> Attribute {
    mask(Usage::SIGN | Usage::DECRYPT | Usage::UNWRAP_KEY | Usage::KEY_AGREEMENT)
}

fn public_block(der: Vec<u8>, (algorithm, bits): (CryptographicAlgorithm, i32)) -> ManagedObject {
    let mut block = KeyBlock::new(KeyFormatType::X509, der);
    block.cryptographic_algorithm = Some(algorithm.into());
    block.cryptographic_length = Some(bits);
    ManagedObject::PublicKey(block)
}

fn private_block(der: Vec<u8>, (algorithm, bits): (CryptographicAlgorithm, i32)) -> ManagedObject {
    let mut block = KeyBlock::new(KeyFormatType::Pkcs8, der);
    block.cryptographic_algorithm = Some(algorithm.into());
    block.cryptographic_length = Some(bits);
    ManagedObject::PrivateKey(block)
}

const RSA: (CryptographicAlgorithm, i32) = (CryptographicAlgorithm::Rsa, 2048);
const EC: (CryptographicAlgorithm, i32) = (CryptographicAlgorithm::Ec, 256);

/// The private half of [`kem_public`], in the clear.
fn private_half() -> ManagedObject {
    private_block(kem_key().private_key_to_pkcs8().unwrap(), RSA)
}

fn as_kept() -> KeyWrappingSpecification {
    let mut how = wrapped_with("");
    how.wrapping_method =
        kmipkit::protocol::Enumerated::from_value(kmipkit_server_core::extensions::AS_KEPT);
    how.encryption_key_information = None;
    how
}

/// Each way in which a private key comes into a tenant from outside, and what it answers.
fn ways_in(lab: &Lab, kept: &ManagedObject) -> Vec<(String, Answer<()>)> {
    let uses = || vec![all_uses(), come()];
    let own = vec![mask(wraps()), come()];
    let kek = lab.register(V, &aes(5), own).unwrap();
    let pkcs8 = kem_key().private_key_to_pkcs8().unwrap();
    let wrapped = in_pkcs8(&kek, &pkcs8, RSA);
    let mut all = Vec::new();
    for (form, object) in [
        ("in the clear", &private_half()),
        ("wrapped", &wrapped),
        ("as kept", kept),
    ] {
        let import = |id: &str, replaces: Option<bool>| {
            let mut request = importing(id, object, uses(), replaces);
            if object.key_block().unwrap().key_wrapping_data.is_some() {
                request.key_wrap_type = Some(kmipkit::spec::KeyWrapType::NotWrapped.into());
            }
            lab.import(V, &request)
        };
        let there = lab.register(V, &aes(9), vec![mask(Usage::ENCRYPT)]);
        all.extend([
            (
                format!("Register, {form}"),
                lab.register(V, object, uses()).map(drop),
            ),
            (
                format!("Import, {form}"),
                import(&format!("a key {form}"), Some(true)),
            ),
            (
                format!("Import in the place of another, {form}"),
                import(&there.unwrap(), Some(true)),
            ),
        ]);
    }
    all
}

/// A lab, and that key as its backend keeps it, which was of a client of another tenant: another
/// place.
fn kept_elsewhere() -> (Lab, ManagedObject) {
    let mut lab = Lab::software().moved();
    let id = lab.register(V, &private_half(), vec![all_uses(), come()]);
    let kept = lab.wrapped(&id.unwrap(), as_kept()).unwrap();
    lab.tenant = DEFAULT_TENANT;
    lab.restart();
    (lab, kept)
}

/// Keys left for whoever has the private half of this one, and that is not here: it comes by no
/// way, whatever became of the public one, its trust and its object.
#[test]
fn the_private_half_of_a_key_that_was_trusted_comes_in_by_no_way() {
    type Gone = fn(&Lab, &str);
    let gone: [(&str, Gone); 5] = [
        ("there", |_, _| ()),
        ("not trusted any more", |lab, id| {
            let not = Change::Set(trusted(false));
            lab.change_as(CUSTODIAN, V, id, not).unwrap();
        }),
        ("destroyed", ends),
        ("obliterated", |lab, id| lab.obliterate("lab", id).unwrap()),
        ("replaced", |lab, id| {
            let other = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let object = public_block(other.public_key_to_der().unwrap(), RSA);
            let request = importing(id, &object, vec![mask(Usage::WRAP_KEY)], Some(true));
            lab.import(V, &request).unwrap();
        }),
    ];
    for (what, goes) in gone {
        let (mut lab, kept) = kept_elsewhere();
        let key = sensitive_key(&lab);
        let public = kem_public(&lab, vec![]);
        trust(&lab, &public).unwrap();
        lab.wrapped(&key, under(&public, oaep())).unwrap();
        goes(&lab, &public);
        for restarted in [false, true] {
            for (way, answer) in ways_in(&lab, &kept) {
                assert_eq!(answer, Err(DENIED), "{way}, {what}, restarted: {restarted}");
            }
            lab.restart();
        }
    }
    // The control: each way is good where nobody trusted it.
    let (lab, kept) = kept_elsewhere();
    for (way, answer) in ways_in(&lab, &kept) {
        assert_eq!(answer, Ok(()), "{way}");
    }
}

/// The other way round: a private key is or was here.
#[test]
fn a_public_key_whose_private_half_was_here_is_not_trusted() {
    let refused = Err(R::InvalidAttributeValue);
    let lab = Lab::software();
    let uses = || vec![mask(Usage::WRAP_KEY), come()];
    let public = kem_public(&lab, vec![]);
    let private = lab.register(V, &private_half(), vec![all_uses(), come()]);
    let private = private.unwrap();
    assert_eq!(trust(&lab, &public), refused);
    ends(&lab, &private);
    assert_eq!(trust(&lab, &public), refused);
    lab.obliterate("lab", &private).unwrap();
    assert_eq!(trust(&lab, &public), refused);
    // With another exponent it is a key of whoever has the first.
    let n = kem_key().rsa().unwrap().n().to_owned().unwrap();
    let other = Rsa::from_public_components(n, BigNum::from_u32(3).unwrap());
    let der = PKey::from_rsa(other.unwrap()).unwrap().public_key_to_der();
    let other = lab.register(V, &public_block(der.unwrap(), RSA), uses());
    assert_eq!(trust(&lab, &other.unwrap()), refused);
    // A pair that is made has both halves here.
    let (_, public) = a_pair(&lab, "lab", true, Usage::UNWRAP_KEY, vec![come()]);
    let der = public_of(&lab, "lab", &public).public_key_to_der().unwrap();
    let copy = lab.register(V, &public_block(der, RSA), uses());
    assert_eq!(trust(&lab, &copy.unwrap()), refused);
}

/// Both at the same moment, many times: one of the two is saved, and never both.
#[test]
fn of_the_two_halves_at_once_one_comes() {
    for turn in 0..12_u64 {
        let lab = no_states();
        let public = kem_public(&lab, vec![]);
        let later = |is: bool| {
            if is {
                std::thread::sleep(Duration::from_millis(turn));
            }
        };
        let (private, trusts) = std::thread::scope(|scope| {
            let comes = scope.spawn(|| {
                later(turn % 2 == 0);
                lab.register(V, &private_half(), vec![all_uses(), come()])
            });
            later(turn % 2 == 1);
            let trusts = trust(&lab, &public);
            (comes.join().unwrap(), trusts)
        });
        match (&private, &trusts) {
            (Ok(_), Err(R::InvalidAttributeValue)) | (Err(R::PermissionDenied), Ok(())) => {}
            other => panic!("{other:?}"),
        }
        lab.settled();
    }
}

/// A catalogue from before there was a hash, or one that has both halves: which each private key
/// is, is known before the server attends; and one of which it is not known opens nothing.
#[test]
fn a_private_key_whose_public_half_was_trusted_or_is_not_known_opens_nothing() {
    let mut lab = Lab::software();
    let private = lab.register(V, &private_half(), vec![all_uses(), come()]);
    let private = private.unwrap();
    let public = kem_public(&lab, vec![]);
    lab.texts("DELETE FROM attributes WHERE name = 'y:Public Key Hash' RETURNING name");
    lab.texts("DELETE FROM key_facts RETURNING hash");
    lab.restart();
    assert_eq!(trust(&lab, &public), Err(R::InvalidAttributeValue));

    // By any use there is. A signature opens nothing, and the key is destroyed as any other.
    lab.texts("UPDATE key_facts SET half = 2 RETURNING hash");
    let mut sent = vec![0; 256];
    let rsa = kem_key().rsa().unwrap();
    let padding = openssl::rsa::Padding::PKCS1_OAEP;
    rsa.public_encrypt(&[7; 32], &mut sent, padding).unwrap();
    assert_eq!(decrypts(&lab, &private, &sent).map(drop), Err(DENIED));
    assert_eq!(decapsulates(&lab, &private, &sent).map(drop), Err(DENIED));
    let mut wrapped = KeyBlock::new(KeyFormatType::Raw, vec![]);
    wrapped.cryptographic_algorithm = Some(CryptographicAlgorithm::Aes.into());
    wrapped.cryptographic_length = Some(256);
    wrapped.key_wrapping_data = Some(data_of(&private, oaep()));
    let wrapped = with_bytes(&ManagedObject::SymmetricKey(wrapped), sent);
    let opened = lab.register(V, &wrapped, vec![mask(Usage::ENCRYPT)]);
    assert_eq!(opened, Err(DENIED));
    let how = CryptographicParameters::new()
        .padding_method(PaddingMethod::Pkcs1V1_5)
        .hashing_algorithm(HashingAlgorithm::Sha256);
    let signs = kmipkit::protocol::operations::SignRequest {
        unique_identifier: Some(Identifier::Id(private.clone())),
        cryptographic_parameters: Some(how),
        data: Some(b"what is signed".to_vec().into()),
        ..Default::default()
    };
    let signs = RequestBatchItem::new(Operation::Sign, signs.encode(V).unwrap());
    assert_eq!(lab.one("lab", V, signs).map(drop), Ok(()));
    ends(&lab, &private);

    // Two that agree, by *Derive Key*.
    let private = a_pair(&lab, "lab", false, Usage::DERIVE_KEY, vec![come()]).0;
    let other = public_block(a_key().public_key_to_der().unwrap(), EC);
    let uses = vec![mask(Usage::DERIVE_KEY), come()];
    let public = lab.register(V, &other, uses).unwrap();
    let agree = || lab.one("lab", V, agree_item(&private, &public)).map(drop);
    assert_eq!(agree(), Ok(()));
    lab.texts("UPDATE key_facts SET half = 2 WHERE half = 1 RETURNING hash");
    assert_eq!(agree(), Err(DENIED));
}

/// A key is compromised for good, and a certificate revoked, whatever becomes of its object.
#[test]
fn what_was_compromised_stays_so_when_its_object_is_gone() {
    let compromise = Some(RevocationReasonCode::KeyCompromise);
    for of_the_certificate in [true, false] {
        for replaces in [false, true] {
            let what = format!("certificate: {of_the_certificate}, replaced: {replaces}");
            let (mut lab, above) = certifying(Lab::software(), false);
            let issuing = authority_der(&lab, &above);
            let key = a_key();
            let ask = || {
                let request = a_request(&key, &a_name(&[("CN", "app")]), vec![]);
                of_request(request.to_der().unwrap(), vec![])
            };
            let id = lab.certify(&ask()).unwrap();
            let made = lab.x509(&id);
            let of = match of_the_certificate {
                true => id,
                false => {
                    let object = private_block(key.private_key_to_pkcs8().unwrap(), EC);
                    lab.register(V, &object, vec![mask(Usage::SIGN)]).unwrap()
                }
            };
            lab.revoke(V, &of, compromise, Some(now())).unwrap();
            assert_eq!(lab.certify(&ask()).map(drop), Err(DENIED), "{what}");
            if replaces {
                let request = importing(&of, &aes(3), vec![mask(Usage::ENCRYPT)], Some(true));
                lab.import(V, &request).unwrap();
            } else {
                lab.obliterate("lab", &of).unwrap();
            }
            for _ in 0..2 {
                assert_eq!(lab.certify(&ask()).map(drop), Err(DENIED), "{what}");
                // The certificate itself was revoked in one of the two.
                let expected = match of_the_certificate {
                    true => ValidityIndicator::Invalid,
                    false => ValidityIndicator::Valid,
                };
                let said = lab.validate(V, &[&issuing, &made], &[], None);
                assert_eq!(said, Ok(expected), "{what}");
                lab.restart();
            }
        }
    }
}

/// Whoever has a public key alone cannot say that its private half is theirs; nor does a key on
/// a curve that is off come wrapped.
#[test]
fn a_private_key_that_is_not_one_whole_key_is_not_kept() {
    let mut lab = Lab::software();
    let victim = a_key();
    let theirs = kem_key().rsa().unwrap();
    let small = |number: u32| BigNum::from_u32(number).unwrap();
    let (n, e) = (
        theirs.n().to_owned().unwrap(),
        theirs.e().to_owned().unwrap(),
    );
    let (d, p, q) = (small(3), small(5), small(7));
    let of = [small(3), small(3), small(3)];
    let [dp, dq, qi] = of;
    let nonsense = Rsa::from_private_components(n, e, d, p, q, dp, dq, qi).unwrap();
    let nonsense = PKey::from_rsa(nonsense).unwrap().private_key_to_pkcs8();
    for (what, pkcs8, kind) in [
        ("a point of another", forged(&victim), EC),
        ("a modulus of another", nonsense.unwrap(), RSA),
    ] {
        let came = comes(&lab, &pkcs8, kind.0, kind.1, Usage::SIGN);
        assert!(came.is_err(), "{what}: {came:?}");
        let clear = lab.register(V, &private_block(pkcs8, kind), vec![mask(Usage::SIGN)]);
        assert_eq!(clear, Err(R::InvalidField), "{what}");
    }
    let good = victim.private_key_to_pkcs8().unwrap();
    assert!(comes(&lab, &good, EC.0, EC.1, Usage::SIGN).is_ok());

    let group = EcGroup::from_curve_name(Nid::SECP256K1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let key = key.private_key_to_pkcs8().unwrap();
    let came = comes(&lab, &key, EC.0, EC.1, Usage::SIGN);
    assert_eq!(came, Err(R::FeatureNotSupported));
    lab.settings.other_curves = vec![RecommendedCurve::Secp256k1];
    lab.restart();
    assert!(comes(&lab, &key, EC.0, EC.1, Usage::SIGN).is_ok());
}

/// With the public key of another nobody gets a certificate for it, nor ends those it has.
#[test]
fn nobody_ends_or_gets_the_certificates_of_the_key_of_another() {
    let (mut lab, _) = certifying(Lab::software(), false);
    lab.settings.authorities[0].clients.push("other".to_owned());
    lab.restart();
    let victim = a_key();
    let ask = || {
        let request = a_request(&victim, &a_name(&[("CN", "app")]), vec![]);
        of_request(request.to_der().unwrap(), vec![])
    };
    assert!(lab.certify_as("other", V, &ask()).is_ok());
    assert!(comes(&lab, &forged(&victim), EC.0, EC.1, Usage::SIGN).is_err());
    let mine = a_pair(&lab, "lab", false, Usage::SIGN, vec![come()]).0;
    let link = Attribute::Link(Link::new(LinkType::PrivateKeyLink, mine.as_str()));
    let public = public_block(victim.public_key_to_der().unwrap(), EC);
    let public = lab.register(V, &public, vec![mask(Usage::VERIFY), come(), link]);
    let public = public.unwrap();
    let subject = Attribute::CertificateSubjectCn("app".to_owned());
    let got = lab.certify(&of_public(&public, vec![subject]));
    assert_eq!(got, Err(DENIED));
    let compromise = Some(RevocationReasonCode::KeyCompromise);
    lab.revoke(V, &public, compromise, Some(now())).unwrap();
    assert!(lab.certify_as("other", V, &ask()).is_ok());
}

/// The points of small order of Ed25519: with the first, that same point and a zero are a
/// signature of anything, which nobody made.
#[test]
fn a_public_key_that_is_of_nobody_is_refused_wherever_it_comes() {
    let mut one = [0; 32];
    one[0] = 1;
    let of_order_8 = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05";
    let digit = |at: usize| u8::from_str_radix(&of_order_8[at..at + 2], 16).unwrap();
    let eight: Vec<u8> = (0..64).step_by(2).map(digit).collect();
    let mut signed = eight.clone();
    signed[31] |= 0x80;
    let less_one = [&[0xEC][..], &[0xFF; 30], &[0x7F]].concat();
    let head = b"\x30\x2A\x30\x05\x06\x03\x2B\x65\x70\x03\x21\x00";
    let spki = |point: &[u8]| [&head[..], point].concat();
    let anything = [&one[..], &[0; 32]].concat();
    let weak_key = PKey::public_key_from_der(&spki(&one)).unwrap();
    let mut verifier = openssl::sign::Verifier::new_without_digest(&weak_key).unwrap();
    let taken = verifier.verify_oneshot(&anything, b"what nobody signed");
    assert!(taken.unwrap(), "OpenSSL takes it");

    let (lab, above) = certifying(Lab::software(), false);
    for point in [&one[..], &[0; 32], &eight, &signed, &less_one] {
        let object = public_block(spki(point), (CryptographicAlgorithm::Ed25519, 256));
        let came = lab.register(V, &object, vec![mask(Usage::VERIFY), come()]);
        assert_eq!(came, Err(R::InvalidField), "{point:?}");
    }

    // A request that is signed so: made of a good one, whose key and signature are as long.
    let good = PKey::generate_ed25519().unwrap();
    let none = openssl::hash::MessageDigest::null();
    let mut asked = openssl::x509::X509Req::builder().unwrap();
    asked.set_subject_name(&a_name(&[("CN", "app")])).unwrap();
    asked.set_pubkey(&good).unwrap();
    asked.sign(&good, none).unwrap();
    let mut asked = asked.build().to_der().unwrap();
    assert!(lab.certify(&of_request(asked.clone(), vec![])).is_ok());
    let own = good.raw_public_key().unwrap();
    let at = asked.windows(32).position(|some| some == own).unwrap();
    asked[at..at + 32].copy_from_slice(&one);
    let at = asked.len() - 64;
    asked[at..].copy_from_slice(&anything);
    let made = lab.certify(&of_request(asked, vec![]));
    assert_eq!(made, Err(R::InvalidCsr));

    // And as the key of an authority: under it anybody makes certificates.
    let by = (Some(&above.certificate), &*above.key);
    let issuing = a_certificate(&weak_key, "weak", true, by, (-10, 365));
    let mut leaf = openssl::x509::X509::builder().unwrap();
    leaf.set_version(2).unwrap();
    leaf.set_issuer_name(issuing.subject_name()).unwrap();
    leaf.set_subject_name(&a_name(&[("CN", "app")])).unwrap();
    let day = |after: i64| openssl::asn1::Asn1Time::from_unix(now() + after * DAY).unwrap();
    leaf.set_not_before(&day(-1)).unwrap();
    leaf.set_not_after(&day(1)).unwrap();
    leaf.set_pubkey(&a_key()).unwrap();
    leaf.sign(&good, none).unwrap();
    let mut leaf = leaf.build().to_der().unwrap();
    let at = leaf.len() - 64;
    leaf[at..].copy_from_slice(&anything);
    let leaf = openssl::x509::X509::from_der(&leaf).unwrap();
    assert!(leaf.verify(&weak_key).unwrap(), "OpenSSL takes it");
    let said = lab.validate(V, &[&issuing, &leaf], &[], None);
    assert_eq!(said, Ok(ValidityIndicator::Invalid));
    let x509 = kmipkit::spec::CertificateType::X509;
    let der = issuing.to_der().unwrap();
    let object = kmipkit::protocol::objects::Certificate::new(x509, der);
    let came = lab.register(V, &ManagedObject::Certificate(object), vec![]);
    assert_eq!(came, Err(R::InvalidField));
}

/// How a key came is said to who has to trust it, by the server and by nobody else.
#[test]
fn a_key_says_how_it_came() {
    let lab = Lab::software();
    let said = |id: &str| {
        let all = lab.attributes_as(CUSTODIAN, V, id, &[]).unwrap();
        all.into_iter().find_map(|one| match one {
            Attribute::Vendor(one) if one.attribute_name == "CameAs" => {
                match &one.attribute_value {
                    Some(ttlv::Value::TextString(how)) => Some(how.clone()),
                    _ => None,
                }
            }
            _ => None,
        })
    };
    let wraps_it = || vec![mask(wraps()), come()];
    let clear = lab.register(V, &aes(3), wraps_it()).unwrap();
    assert_eq!(said(&clear).as_deref(), Some("Clear"));
    let made = made_with(&lab, 256, wraps(), vec![text("KeyUsage", "K0")]).unwrap();
    assert_eq!(said(&made), None);
    let kept = lab.wrapped(&made, as_kept()).unwrap();
    let back = lab.register(V, &kept, wraps_it()).unwrap();
    assert_eq!(said(&back).as_deref(), Some("AsKept"));
    let block = lab.wrapped(&made, wrapped_with(&kek(&lab))).unwrap();
    let back = lab.register(V, &block, wraps_it()).unwrap();
    assert_eq!(said(&back).as_deref(), Some("Wrapped"));
    // Nobody else says it, nor takes it away.
    let claims = [wraps_it(), vec![text("CameAs", "Wrapped")]].concat();
    assert_eq!(lab.register(V, &aes(3), claims), Err(R::AttributeReadOnly));
    let change = Change::Set(text("CameAs", "Wrapped"));
    assert!(lab.change(&clear, change).is_err());
    let gone = Change::Delete(Some(text("CameAs", "Clear")), None);
    assert!(lab.change(&clear, gone).is_err());
    assert_eq!(said(&clear).as_deref(), Some("Clear"));
}

// --- The same bytes ---------------------------------------------------------------

fn agree_item(private: &str, public: &str) -> RequestBatchItem {
    let ids = [private, public].map(|id| Identifier::Id(id.to_owned()));
    let request = DeriveKeyRequest {
        object_type: ObjectType::SecretData.into(),
        unique_identifiers: ids.to_vec(),
        derivation_method: DerivationMethod::AsymmetricKey.into(),
        derivation_parameters: DerivationParameters::default(),
        attributes: vec![
            Attribute::CryptographicLength(256),
            mask(Usage::DERIVE_KEY),
            come(),
        ],
    };
    RequestBatchItem::new(Operation::DeriveKey, request.encode(V).unwrap())
}

/// What is made of a base: its type, its algorithm, its mask and what its key block says.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Made(
    ObjectType,
    CryptographicAlgorithm,
    Usage,
    Option<(&'static str, &'static str)>,
);

/// Each of the general methods, with these data.
fn methods(data: &[u8]) -> Vec<(DerivationMethod, DerivationParameters)> {
    use DerivationMethod as M;
    let hash = || CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha384);
    let mode = |mode| CryptographicParameters::new().block_cipher_mode(mode);
    let with = |parameters, data: &[u8]| DerivationParameters {
        cryptographic_parameters: Some(parameters),
        derivation_data: vec![data.to_vec().into()],
        ..DerivationParameters::default()
    };
    let mut cbc = with(mode(BlockCipherMode::Cbc), data);
    cbc.initialization_vector = Some(vec![9; 16]);
    let mut hashed = with(hash(), data);
    hashed.derivation_data.clear();
    let mut feedback = with(hash(), data);
    feedback.initialization_vector = Some(vec![9; 48]);
    let mut hkdf = with(hash(), data);
    hkdf.salt = Some(vec![8; 20]);
    vec![
        (M::Encrypt, with(mode(BlockCipherMode::Ecb), data)),
        (M::Encrypt, cbc),
        (M::Hash, hashed),
        (M::Hmac, with(hash(), data)),
        (M::Nist800_108C, with(hash(), data)),
        (M::Nist800_108C, with(mode(BlockCipherMode::Cmac), data)),
        (M::Nist800_108F, feedback),
        (M::Nist800_108Dpi, with(hash(), data)),
        (M::Hkdf, hkdf),
    ]
}

fn derives(
    lab: &Lab,
    base: &str,
    (method, with): &(DerivationMethod, DerivationParameters),
    made: Made,
    bits: i32,
) -> Answer<String> {
    let mut attributes = vec![Attribute::CryptographicLength(bits), mask(made.2), come()];
    if made.0 == ObjectType::SymmetricKey {
        attributes.push(Attribute::CryptographicAlgorithm(made.1.into()));
    }
    if let Some((usage, mode)) = made.3 {
        attributes.extend([text("KeyUsage", usage), text("ModeOfUse", mode)]);
    }
    let request = DeriveKeyRequest {
        object_type: made.0.into(),
        unique_identifiers: vec![Identifier::Id(base.to_owned())],
        derivation_method: (*method).into(),
        derivation_parameters: with.clone(),
        attributes,
    };
    let item = RequestBatchItem::new(Operation::DeriveKey, request.encode(V).unwrap());
    derived_id(&lab.one("lab", V, item)?)
}

fn derived_id(fields: &[ttlv::Ttlv]) -> Answer<String> {
    match DeriveKeyResponse::decode(fields, V)
        .unwrap()
        .unique_identifier
    {
        Identifier::Id(id) => Ok(id),
        other => panic!("not an identifier: {other:?}"),
    }
}

fn bytes_of(lab: &Lab, id: &str) -> Vec<u8> {
    lab.get(V, id, None).unwrap().key_bytes().unwrap().to_vec()
}

/// Every general method, each type of the new object and each of its uses, twice: with the same
/// data, and with data of which one is the beginning of the other, or another length. Bytes in
/// common are never for two things, by the bytes themselves and not by what the server says.
#[test]
fn the_same_bytes_are_never_for_two_things() {
    use CryptographicAlgorithm as A;
    let (key, secret) = (ObjectType::SymmetricKey, ObjectType::SecretData);
    let (short, long): (Vec<u8>, Vec<u8>) = ((1..=16).collect(), (1..=48).collect());
    let lab = Lab::software();
    let (mut twice, mut refused) = (0, 0);
    for block in [false, true] {
        let of = |usage, mode| block.then_some((usage, mode));
        let macs = Usage::MAC_GENERATE | Usage::MAC_VERIFY;
        let kinds = [
            Made(key, A::Aes, Usage::ENCRYPT, of("D0", "E")),
            Made(key, A::Aes, Usage::ENCRYPT | Usage::DECRYPT, of("D0", "B")),
            Made(key, A::Aes, macs, of("M6", "C")),
            Made(key, A::HmacSha256, macs, of("M7", "C")),
            Made(secret, A::Aes, Usage::MAC_GENERATE, None),
        ];
        let base = || {
            let own = [text("KeyUsage", "B3"), text("ModeOfUse", "X")];
            let own = if block { own.to_vec() } else { Vec::new() };
            made_with(&lab, 256, Usage::DERIVE_KEY, own).unwrap()
        };
        for number in 0..methods(&long).len() {
            let (of_short, of_long) = (&methods(&short)[number], &methods(&long)[number]);
            let name = of_long.0;
            // Nothing that is derived so derives, wraps nor agrees, whatever else it does.
            for kind in [key, secret] {
                for uses in [
                    Usage::DERIVE_KEY,
                    Usage::KEY_AGREEMENT,
                    Usage::ENCRYPT | Usage::DERIVE_KEY,
                    Usage::WRAP_KEY,
                    Usage::UNWRAP_KEY,
                ] {
                    let made = Made(kind, A::Aes, uses, of("K0", "X").filter(|_| kind == key));
                    let answer = derives(&lab, &base(), of_long, made, 128);
                    assert!(answer.is_err(), "{name:?} {made:?}");
                }
            }
            for (one, other) in kinds
                .iter()
                .flat_map(|one| kinds.map(|other| (*one, other)))
            {
                // The long data gives 256 bits, which begin as the 128 of the short do in the
                // methods that encrypt.
                for (again, bits) in [(of_long, 256), (of_short, 128), (of_long, 128)] {
                    let base = base();
                    let first = derives(&lab, &base, of_long, one, 256);
                    let first = first.unwrap_or_else(|why| panic!("{name:?} {one:?}: {why:?}"));
                    let Ok(second) = derives(&lab, &base, again, other, bits) else {
                        assert_ne!(one, other, "{name:?}: for the same it is refused");
                        refused += 1;
                        continue;
                    };
                    let bytes = |id: &str| {
                        lab.get(V, id, None)
                            .map(|it| it.key_bytes().unwrap().to_vec())
                    };
                    let (Ok(first), Ok(second)) = (bytes(&first), bytes(&second)) else {
                        // A key block of a MAC does not leave in the clear, so nobody sees them:
                        // only HKDF of other data gives another key.
                        let is_other = name == DerivationMethod::Hkdf && again == of_short;
                        assert!(one == other || is_other, "{name:?} {one:?} {other:?}");
                        continue;
                    };
                    let shares = first
                        .chunks(16)
                        .any(|part| second.chunks(16).any(|other| part == other));
                    assert!(!shares || one == other, "{name:?} {one:?} {other:?}");
                    twice += u32::from(shares);
                }
            }
        }
    }
    // It was not all refused, nor were they all different.
    assert!(twice > 50 && refused > 50, "{twice} {refused}");
}

/// Two methods, one after the other: what SP 800-108 gives first is the HMAC of its counter and
/// data. And a base that left in a key block and came back is the same base.
#[test]
fn a_base_is_for_one_thing_by_any_method_and_as_any_object() {
    let lab = Lab::software();
    let of = |uses, block| {
        let (key, aes) = (ObjectType::SymmetricKey, CryptographicAlgorithm::Aes);
        Made(key, aes, uses, Some(block))
    };
    let encrypts = of(Usage::ENCRYPT, ("D0", "E"));
    let macs = of(Usage::MAC_GENERATE, ("M6", "G"));
    let base = |sensitive| {
        let own = [
            text("KeyUsage", "B3"),
            text("ModeOfUse", "X"),
            text("Exportability", "E"),
            Attribute::Sensitive(sensitive),
        ];
        made_with(&lab, 256, Usage::DERIVE_KEY, own.to_vec()).unwrap()
    };
    let data: Vec<u8> = (1..=32).collect();
    let counted = [&[0, 0, 0, 1][..], &data].concat();
    let one = base(false);
    let (counter, hmac) = (&methods(&data)[4], &methods(&counted)[3]);
    let first = derives(&lab, &one, counter, encrypts, 256).unwrap();
    let same = derives(&lab, &one, hmac, encrypts, 256).unwrap();
    assert_eq!(bytes_of(&lab, &first), bytes_of(&lab, &same));
    assert_eq!(derives(&lab, &one, hmac, macs, 256), Err(DENIED));

    // What comes wrapped is Sensitive, so it is compared with one that was.
    let one = base(true);
    assert!(derives(&lab, &one, hmac, encrypts, 256).is_ok());
    let block = lab.wrapped(&one, wrapped_with(&kek(&lab))).unwrap();
    let comes = || {
        let own = vec![mask(Usage::DERIVE_KEY), come()];
        lab.register(V, &block, own).unwrap()
    };
    let again = comes();
    assert_eq!(derives(&lab, &again, hmac, macs, 256), Err(DENIED));
    assert!(derives(&lab, &again, hmac, encrypts, 256).is_ok());
    for id in [&one, &again] {
        lab.obliterate("lab", id).unwrap();
    }
    assert_eq!(derives(&lab, &comes(), hmac, macs, 256), Err(DENIED));

    // HKDF is for as many as it has salts and data; with the same, for one.
    let two = base(true);
    let hkdf = |salt: &[u8], data: &[u8]| {
        let (method, mut with) = methods(data)[8].clone();
        with.salt = Some(salt.to_vec());
        (method, with)
    };
    assert!(derives(&lab, &two, &hkdf(b"a salt", b"one"), encrypts, 256).is_ok());
    assert!(derives(&lab, &two, &hkdf(b"a salt", b"two"), macs, 256).is_ok());
    assert!(derives(&lab, &two, &hkdf(b"another", b"one"), macs, 256).is_ok());
    // HMAC fills its key with zeros: the second salt is the first.
    for salt in [&b"a salt"[..], b"a salt\0\0"] {
        let made = derives(&lab, &two, &hkdf(salt, b"one"), macs, 128);
        assert_eq!(made, Err(DENIED));
    }
}

/// A secret that two keys agree on is made again each time it is asked for, and by either.
#[test]
fn a_secret_that_is_agreed_again_is_the_same_base() {
    // A backend that gives no hash of what it keeps, and one that does.
    for lab in [no_states(), Lab::software()] {
        let agrees = || {
            let own = vec![come()];
            let (private, public) = a_pair(&lab, "lab", false, Usage::DERIVE_KEY, own);
            let der = public_of(&lab, "lab", &public).public_key_to_der().unwrap();
            let uses = vec![mask(Usage::DERIVE_KEY), come()];
            let copy = lab.register(V, &public_block(der, EC), uses);
            (private, copy.unwrap())
        };
        let (one, other) = (agrees(), agrees());
        let agreed = |private: &str, public: &str| {
            let fields = lab.one("lab", V, agree_item(private, public)).unwrap();
            derived_id(&fields).unwrap()
        };
        let sides = [
            agreed(&one.0, &other.1),
            agreed(&one.0, &other.1),
            agreed(&other.0, &one.1),
        ];
        let counter = &methods(b"what it is for")[4];
        let of = |uses| {
            let (key, aes) = (ObjectType::SymmetricKey, CryptographicAlgorithm::Aes);
            Made(key, aes, uses, None)
        };
        assert!(derives(&lab, &sides[0], counter, of(Usage::ENCRYPT), 256).is_ok());
        for side in &sides {
            let made = derives(&lab, side, counter, of(Usage::DECRYPT), 256);
            assert_eq!(made, Err(DENIED));
        }
    }
}

const DATA_KEY: Made = Made(
    ObjectType::SymmetricKey,
    CryptographicAlgorithm::Aes,
    Usage::ENCRYPT,
    None,
);
const MAC_KEY: Made = Made(
    ObjectType::SymmetricKey,
    CryptographicAlgorithm::Aes,
    Usage::MAC_GENERATE,
    None,
);

/// HMAC takes a key that is longer than its block by its hash, and ends a short one with zeros.
#[test]
fn a_salt_of_hkdf_is_the_one_that_the_hash_takes() {
    let hashes = [
        (HashingAlgorithm::Sha256, MessageDigest::sha256(), 64),
        (HashingAlgorithm::Sha512, MessageDigest::sha512(), 128),
    ];
    for (hash, digest, block) in hashes {
        let lab = Lab::software();
        let with = |salt: Option<Vec<u8>>| {
            let parameters = CryptographicParameters::new().hashing_algorithm(hash);
            let with = DerivationParameters {
                cryptographic_parameters: Some(parameters),
                derivation_data: vec![b"info".to_vec().into()],
                salt,
                ..DerivationParameters::default()
            };
            (DerivationMethod::Hkdf, with)
        };
        let whole = vec![0x41; block];
        let long = vec![0x41; block + 1];
        let hashed = openssl::hash::hash(digest, &long).unwrap().to_vec();
        for (one, same) in [
            (Some(long), Some(hashed)),
            (None, Some(vec![0; 7])),
            (Some(whole.clone()), Some(whole)),
        ] {
            let base = made_with(&lab, 256, Usage::DERIVE_KEY, vec![]).unwrap();
            derives(&lab, &base, &with(one), DATA_KEY, 256).unwrap();
            let other = derives(&lab, &base, &with(same.clone()), MAC_KEY, 256);
            assert_eq!(other, Err(DENIED), "{hash:?} {same:?}");
            // Of another salt it is another key.
            let other = derives(&lab, &base, &with(Some(vec![1; 8])), MAC_KEY, 256);
            assert!(other.is_ok(), "{other:?}");
        }
    }
}

fn check_value_of_des(key: &[u8; 16]) -> [u8; 3] {
    let whole = [&key[..], &key[..8]].concat();
    let sum = openssl::symm::encrypt(openssl::symm::Cipher::des_ede3_ecb(), &whole, None, &[0; 8])
        .unwrap();
    [sum[0], sum[1], sum[2]]
}

/// Two keys of 3DES with one check value: there are some among a few thousand.
fn with_one_check_value() -> [[u8; 16]; 2] {
    let mut seen = std::collections::HashMap::new();
    for number in 0_u64.. {
        let mut key = [0x5A; 16];
        for (at, byte) in key[..8].iter_mut().enumerate() {
            let bits = (number >> (7 * at)) as u8 & 0x7F;
            *byte = bits << 1 | u8::from(bits.count_ones().is_multiple_of(2));
        }
        key[8..].fill(0x5B);
        if let Some(other) = seen.insert(check_value_of_des(&key), key) {
            return [other, key];
        }
    }
    unreachable!()
}

fn of_des(bytes: &[u8]) -> ManagedObject {
    let block = KeyBlock::new(KeyFormatType::Raw, bytes.to_vec())
        .cryptographic_algorithm(CryptographicAlgorithm::TripleDes)
        .cryptographic_length(112);
    ManagedObject::SymmetricKey(block)
}

fn registers(lab: &Lab, client: &str, object: &ManagedObject, own: Vec<Attribute>) -> String {
    let request = RegisterRequest {
        object_type: object.object_type().into(),
        attributes: own,
        object: object.clone(),
        protection_storage_masks: None,
    };
    let item = RequestBatchItem::new(Operation::Register, request.encode(V).unwrap());
    let made = RegisterResponse::decode(&lab.one(client, V, item).unwrap(), V).unwrap();
    match made.unique_identifier {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

/// The initial key of a terminal, of a base of this client.
fn of_a_terminal(lab: &Lab, client: &str, base: &str, uses: Usage) -> Answer<String> {
    let serial = [0xFF, 0xFF, 0x98, 0x76, 0x54, 0x32, 0x10, 0xE0, 0, 0];
    let request = DeriveKeyRequest {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifiers: vec![Identifier::Id(base.to_owned())],
        derivation_method: kmipkit::protocol::Enumerated::from_value(DUKPT_INITIAL_KEY),
        derivation_parameters: DerivationParameters {
            derivation_data: vec![serial.to_vec().into()],
            ..DerivationParameters::default()
        },
        attributes: vec![
            Attribute::CryptographicLength(112),
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::TripleDes.into()),
            come(),
            mask(uses),
        ],
    };
    let item = RequestBatchItem::new(Operation::DeriveKey, request.encode(V).unwrap());
    derived_id(&lab.one(client, V, item)?)
}

/// This key, sent by somebody in a key block, as those of payments are.
fn sent_in_a_block(lab: &Lab, client: &str, key: &[u8]) -> String {
    let there = Lab::software();
    let kek = |lab: &Lab, client| registers(lab, client, &aes(7), vec![mask(wraps()), come()]);
    let (sender, receiver) = (kek(&there, "lab"), kek(lab, client));
    trust(&there, &sender).unwrap();
    let own = vec![
        mask(Usage::DERIVE_KEY),
        come(),
        text("KeyUsage", "B0"),
        text("ModeOfUse", "X"),
        text("Exportability", "E"),
    ];
    let base = registers(&there, "lab", &of_des(key), own);
    let mut block = there.wrapped(&base, wrapped_with(&sender)).unwrap();
    if let ManagedObject::SymmetricKey(block) = &mut block {
        let data = block.key_wrapping_data.as_mut().unwrap();
        let with = data.encryption_key_information.as_mut().unwrap();
        with.unique_identifier = Identifier::Id(receiver);
    }
    registers(lab, client, &block, vec![mask(Usage::DERIVE_KEY), come()])
}

/// A check value has three bytes: two keys that share one are two bases, and one key that two
/// clients have is one.
#[test]
fn a_base_is_its_bytes_and_not_its_check_value() {
    let agrees = Usage::DERIVE_KEY | Usage::KEY_AGREEMENT;
    let [one, other] = with_one_check_value();
    let lab = Lab::software();
    let theirs = sent_in_a_block(&lab, "other", &other);
    let own = sent_in_a_block(&lab, "lab", &one);
    of_a_terminal(&lab, "other", &theirs, Usage::DERIVE_KEY).unwrap();
    let made = of_a_terminal(&lab, "lab", &own, agrees);
    assert!(made.is_ok(), "{made:?}");
    // The same bytes are one base, whoever has them.
    let same = sent_in_a_block(&lab, "other", &one);
    let made = of_a_terminal(&lab, "other", &same, Usage::DERIVE_KEY);
    assert_eq!(made, Err(DENIED));
}

/// In the clear and in a key block, it is one base.
#[test]
fn a_base_is_the_same_in_the_clear_and_from_a_key_block() {
    let lab = Lab::software();
    let own = vec![
        mask(Usage::DERIVE_KEY),
        come(),
        text("KeyUsage", "B3"),
        text("ModeOfUse", "X"),
        text("Exportability", "E"),
    ];
    let one = lab.register(V, &aes(3), own).unwrap();
    let of = |uses, block| {
        let (kind, algorithm) = (ObjectType::SymmetricKey, CryptographicAlgorithm::Aes);
        Made(kind, algorithm, uses, Some(block))
    };
    let data: Vec<u8> = (1..=32).collect();
    let encrypts = &methods(&data)[0];
    derives(&lab, &one, encrypts, of(Usage::ENCRYPT, ("D0", "E")), 256).unwrap();
    let block = lab.wrapped(&one, wrapped_with(&kek(&lab))).unwrap();
    let again = lab.register(V, &block, vec![mask(Usage::DERIVE_KEY), come()]);
    let made = of(Usage::MAC_GENERATE, ("M6", "G"));
    let made = derives(&lab, &again.unwrap(), encrypts, made, 256);
    assert_eq!(made, Err(DENIED));
}

/// A private key of RSA of 2048 bits, one of whose primes has this many: no key.
fn with_a_long_prime(bits: i32) -> Vec<u8> {
    let own = kem_key().rsa().unwrap();
    let small = |number| BigNum::from_u32(number).unwrap();
    let mut long = BigNum::new().unwrap();
    // With no small factor, which would be seen at once.
    let has_one = |long: &BigNum| {
        (3..20_000)
            .step_by(2)
            .any(|by| long.mod_word(by).unwrap() == 0)
    };
    while long.num_bits() != bits || has_one(&long) {
        let any = openssl::bn::MsbOption::ONE;
        long.rand(bits, any, true).unwrap();
    }
    let (n, e) = (own.n().to_owned().unwrap(), own.e().to_owned().unwrap());
    let (d, q) = (small(3), small(7));
    let key = Rsa::from_private_components(n, e, d, long, q, small(3), small(3), small(3));
    let key = PKey::from_rsa(key.unwrap()).unwrap();
    key.private_key_to_pkcs8().unwrap()
}

/// What costs is not begun with a number that is no part of the key: to refuse it takes some
/// milliseconds, and to test it took most of a minute.
#[test]
fn a_wrapped_private_key_is_measured_before_it_is_checked() {
    let lab = Lab::software();
    for bits in [40_000, 80_000] {
        let key = with_a_long_prime(bits);
        let begun = Instant::now();
        let made = comes(&lab, &key, RSA.0, RSA.1, Usage::SIGN);
        assert!(made.is_err(), "{made:?}");
        let took = begun.elapsed();
        assert!(took < Duration::from_secs(12), "{bits} bits: {took:?}");
    }
}

/// The keys of a catalogue from before the marks have them before anything is attended, however the
/// server comes to attend: at once, when the catalogue answers, or when a copy is accepted.
#[test]
fn the_marks_are_there_before_anything_is_attended() {
    for way in ["at once", "the catalogue was away", "a copy was accepted"] {
        let mut lab = Lab::software();
        let public = kem_public(&lab, vec![]);
        trust(&lab, &public).unwrap();
        let key = sensitive_key(&lab);
        let left = wrapped_bytes(&lab.wrapped(&key, under(&public, oaep())).unwrap());
        // Nothing refused the private half then.
        lab.texts("UPDATE key_facts SET half = 1 RETURNING hash");
        let own = vec![all_uses(), come()];
        let private = lab.register(V, &private_half(), own).unwrap();
        lab.texts("DELETE FROM attributes WHERE name = 'y:Public Key Hash' RETURNING name");
        lab.texts("DELETE FROM key_facts RETURNING hash");
        match way {
            "at once" => lab.restart(),
            "the catalogue was away" => lab.restart_with_the_catalogue_away(),
            _ => {
                let copy = lab.catalogue.copy();
                lab.catalogue.restore(&copy);
                lab.restart();
                assert!(lab.core.held().is_some());
                lab.core.compare(&|| false, &mut |_| ()).unwrap();
                lab.core.accept_restored().unwrap();
                assert_eq!(lab.core.held(), None);
            }
        }
        let opened = decrypts(&lab, &private, &left).map(drop);
        assert_eq!(opened, Err(DENIED), "{way}");
    }
}

/// A public key that its owner revoked as compromised, before or after the private one came.
#[test]
fn a_compromised_public_key_counts_whichever_half_came_first() {
    let compromise = Some(RevocationReasonCode::KeyCompromise);
    for way in [
        "registered",
        "imported over another",
        "from before the marks",
    ] {
        let (mut lab, _) = certifying(Lab::software(), false);
        let key = a_key();
        let der = key.public_key_to_der().unwrap();
        let own = vec![mask(Usage::VERIFY), come()];
        let public = lab.register(V, &public_block(der, EC), own).unwrap();
        let private = private_block(key.private_key_to_pkcs8().unwrap(), EC);
        lab.revoke(V, &public, compromise, Some(now())).unwrap();
        let signs = || vec![mask(Usage::SIGN)];
        if way == "imported over another" {
            let encrypts = vec![mask(Usage::ENCRYPT)];
            let there = lab.register(V, &aes(9), encrypts).unwrap();
            let import = importing(&there, &private, signs(), Some(true));
            lab.import(V, &import).unwrap();
        } else {
            lab.register(V, &private, signs()).unwrap();
        }
        if way == "from before the marks" {
            lab.texts("DELETE FROM attributes WHERE name = 'y:Public Key Hash' RETURNING name");
            lab.texts("DELETE FROM key_facts RETURNING hash");
            lab.restart();
        }
        let request = a_request(&key, &a_name(&[("CN", "app")]), vec![]);
        let asked = of_request(request.to_der().unwrap(), vec![]);
        assert_eq!(lab.certify(&asked).map(drop), Err(DENIED), "{way}");
    }
}

/// Each party says of its own secret whether it is *Sensitive*: what it is for is one.
#[test]
fn the_two_that_agree_may_keep_their_secret_in_another_way() {
    let lab = Lab::software();
    let pair = |more: Vec<Attribute>| {
        let own = [vec![come()], more].concat();
        let (private, public) = a_pair(&lab, "lab", false, Usage::DERIVE_KEY, own);
        let der = public_of(&lab, "lab", &public).public_key_to_der().unwrap();
        let own = vec![mask(Usage::DERIVE_KEY), come()];
        (
            private,
            lab.register(V, &public_block(der, EC), own).unwrap(),
        )
    };
    let (one, other) = (pair(vec![]), pair(vec![Attribute::Sensitive(true)]));
    let agree = |private: &str, public: &str| {
        let made = lab.one("lab", V, agree_item(private, public));
        derived_id(&made?)
    };
    let first = agree(&one.0, &other.1).unwrap();
    let second = agree(&other.0, &one.1).unwrap();
    let is_sensitive = Attribute::Sensitive(true);
    assert!(!lab.attributes(V, &first).contains(&is_sensitive));
    assert!(lab.attributes(V, &second).contains(&is_sensitive));
    // And of what comes of it there is one use, by either.
    let hkdf = methods(b"info").into_iter();
    let hkdf = hkdf.filter(|(method, _)| *method == DerivationMethod::Hkdf);
    let hkdf = hkdf.collect::<Vec<_>>().remove(0);
    derives(&lab, &first, &hkdf, DATA_KEY, 256).unwrap();
    assert_eq!(derives(&lab, &second, &hkdf, MAC_KEY, 256), Err(DENIED));
}

/// A modulus that is its own prime: the product of the two is right, and neither is one of a key.
#[test]
fn a_prime_is_half_as_long_as_its_modulus() {
    let lab = Lab::software();
    let small = |number| BigNum::from_u32(number).unwrap();
    let long = || BigNum::get_rfc3526_prime_8192().unwrap();
    for turned in [false, true] {
        let (p, q) = match turned {
            false => (long(), small(1)),
            true => (small(1), long()),
        };
        let (e, d, one) = (small(65537), small(3), || small(1));
        let key = Rsa::from_private_components(long(), e, d, p, q, one(), one(), one()).unwrap();
        let der = PKey::from_rsa(key).unwrap().private_key_to_pkcs8().unwrap();
        let begun = Instant::now();
        let kind = (CryptographicAlgorithm::Rsa, 8192);
        let clear = lab.register(
            V,
            &private_block(der.clone(), kind),
            vec![mask(Usage::SIGN)],
        );
        assert_eq!(clear, Err(R::InvalidField));
        assert!(comes(&lab, &der, kind.0, kind.1, Usage::SIGN).is_err());
        let took = begun.elapsed();
        assert!(took < Duration::from_secs(10), "{took:?}");
    }
}

/// A base that this server made and that never leaves is known by its object, where the backend tells
/// keys apart by a check value alone.
#[test]
fn a_base_that_never_leaves_is_not_taken_for_another() {
    let mut can = FakePlugin::full_capabilities();
    can.wraps.retain(|form| *form != WrapForm::AsKept);
    let lab = Lab::with(
        FakePlugin::new().with_capabilities(can).with_vague_keys(),
        Settings::default(),
    );
    let base = |leaves: bool| {
        let own = vec![text("KeyUsage", "B3"), Attribute::Extractable(leaves)];
        made_with(&lab, 256, Usage::DERIVE_KEY, own).unwrap()
    };
    let check = |id: &str| {
        let said = lab.attributes(V, id);
        let mut said = said.into_iter().filter_map(|one| match one {
            Attribute::Vendor(one) if one.attribute_name == "KeyCheckValue" => one.attribute_value,
            _ => None,
        });
        said.next().unwrap()
    };
    let data: Vec<u8> = (1..=32).collect();
    let of = |uses, block| {
        let (kind, algorithm) = (ObjectType::SymmetricKey, CryptographicAlgorithm::Aes);
        Made(kind, algorithm, uses, Some(block))
    };
    for leaves in [false, true] {
        let one = base(leaves);
        let other =
            std::iter::repeat_with(|| base(leaves)).find(|other| check(other) == check(&one));
        let encrypts = &methods(&data)[0];
        derives(&lab, &one, encrypts, of(Usage::ENCRYPT, ("D0", "E")), 256).unwrap();
        let macs = of(Usage::MAC_GENERATE, ("M6", "G"));
        let made = derives(&lab, &other.unwrap(), encrypts, macs, 256).map(drop);
        // One that may leave comes back as another object: there the check value is all there is.
        assert_eq!(
            made,
            if leaves { Err(DENIED) } else { Ok(()) },
            "leaves: {leaves}"
        );
        // And each is for one thing.
        let macs = of(Usage::MAC_GENERATE, ("M6", "G"));
        assert_eq!(derives(&lab, &one, encrypts, macs, 256), Err(DENIED));
    }
}

/// With a backend that does not answer nobody waits for each key: they open nothing until it does.
#[test]
fn a_backend_that_does_not_answer_is_waited_for_once() {
    let mut lab = Lab::software();
    for _ in 0..3 {
        a_pair(&lab, "lab", false, Usage::SIGN, vec![come()]);
    }
    lab.texts("DELETE FROM attributes WHERE name = 'y:Public Key Hash' RETURNING name");
    lab.texts("DELETE FROM key_facts RETURNING hash");
    let mut asked = 0;
    lab.restart_with_the_catalogue_away_and(|cuts| {
        for _ in 0..3 {
            cuts.next("describe_key", Cut::RequestLost);
        }
        cuts.calls();
    });
    asked += lab
        .cuts
        .calls()
        .iter()
        .filter(|call| **call == "describe_key")
        .count();
    assert_eq!(asked, 1);
    assert_eq!(lab.core.held(), None);
}
