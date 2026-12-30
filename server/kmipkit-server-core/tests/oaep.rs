//! *Encrypt* with an RSA public key and *Decrypt* with the private one,
//! through the door, on a real catalogue and the fake backend: which key may
//! be used, what each refusal is called, and that a decryption that fails
//! does not say why (decision 0079). The hashes are the plugin's.

use kmipkit::protocol::attributes::{CryptographicParameters, Link, UsageLimits};
use kmipkit::protocol::objects::KeyBlock;
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateKeyPairResponse, DecryptRequest, DecryptResponse, EncryptRequest,
    EncryptResponse,
};
use kmipkit::spec::{
    BlockCipherMode, HashingAlgorithm as H, LinkType, MaskGenerator, PaddingMethod, UsageLimitsUnit,
};
use kmipkit_plugin::Oaep;

mod lab;
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
const CLEAR: &[u8] = b"what nobody else may read";

/// A backend that keeps no state: a key is made with its dates.
fn lab() -> Lab {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let plugin = FakePlugin::new().with_capabilities(capabilities);
    Lab::with(plugin, Settings::default())
}

/// OAEP with this hash, and nothing said of the mask.
fn oaep(hash: H) -> CryptographicParameters {
    CryptographicParameters::new()
        .padding_method(PaddingMethod::Oaep)
        .hashing_algorithm(hash)
}

fn named(id: &str) -> Option<Identifier> {
    Some(Identifier::Id(id.to_owned()))
}

fn encrypt(id: &str, parameters: CryptographicParameters, data: &[u8]) -> EncryptRequest {
    EncryptRequest {
        unique_identifier: named(id),
        cryptographic_parameters: Some(parameters),
        data: Some(data.to_vec().into()),
        ..EncryptRequest::default()
    }
}

fn decrypt(id: &str, parameters: CryptographicParameters, data: &[u8]) -> DecryptRequest {
    DecryptRequest {
        unique_identifier: named(id),
        cryptographic_parameters: Some(parameters),
        data: Some(data.to_vec().into()),
        ..DecryptRequest::default()
    }
}

impl Lab {
    fn encrypt(&self, version: Version, asked: &EncryptRequest) -> Answer<Vec<u8>> {
        let item = RequestBatchItem::new(Operation::Encrypt, asked.encode(version).unwrap());
        let fields = self.one("lab", version, item)?;
        let answer = EncryptResponse::decode(&fields, version).unwrap();
        assert_eq!(answer.iv_counter_nonce, None);
        Ok(answer.data.unwrap().to_vec())
    }

    fn decrypt(&self, version: Version, asked: &DecryptRequest) -> Answer<Vec<u8>> {
        let item = RequestBatchItem::new(Operation::Decrypt, asked.encode(version).unwrap());
        let fields = self.one("lab", version, item)?;
        let answer = DecryptResponse::decode(&fields, version).unwrap();
        Ok(answer.data.unwrap().to_vec())
    }

    /// An active RSA pair, with these attributes too in both keys: its
    /// private and its public key.
    fn rsa(&self, more: Vec<Attribute>) -> (String, String) {
        let of = |mask| {
            let mut all = more.clone();
            all.push(Attribute::ActivationDate(now() - 100));
            all.push(Attribute::CryptographicUsageMask(mask));
            Some(all)
        };
        let request = CreateKeyPairRequest {
            common_attributes: Some(vec![
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
                Attribute::CryptographicLength(2048),
            ]),
            private_key_attributes: of(CryptographicUsageMask::DECRYPT),
            public_key_attributes: of(CryptographicUsageMask::ENCRYPT),
            ..CreateKeyPairRequest::default()
        };
        let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
        let fields = self.one("lab", V, item).unwrap();
        let made = CreateKeyPairResponse::decode(&fields, V).unwrap();
        match (
            made.private_key_unique_identifier,
            made.public_key_unique_identifier,
        ) {
            (Identifier::Id(private), Identifier::Id(public)) => (private, public),
            other => panic!("not two identifiers: {other:?}"),
        }
    }
}

#[test]
fn the_private_key_decrypts_what_the_public_key_encrypted_in_every_version() {
    let lab = lab();
    let (private, public) = lab.rsa(vec![]);
    let mask = |mask: H| CryptographicParameters {
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(mask.into()),
        p_source: Some(b"a label".to_vec()),
        ..oaep(H::Sha256)
    };
    for version in VERSIONS {
        for parameters in [oaep(H::Sha256), oaep(H::Sha1), mask(H::Sha256)] {
            let asked = encrypt(&public, parameters.clone(), CLEAR);
            let made = lab.encrypt(version, &asked).unwrap();
            assert_eq!(made.len(), 256);
            // It is random: twice the same is not the same twice.
            assert_ne!(made, lab.encrypt(version, &asked).unwrap());
            let clear = lab.decrypt(version, &decrypt(&private, parameters, &made));
            assert_eq!(clear.unwrap(), CLEAR);
        }
        // What is not said is SHA-1 for the mask, and not the other hash.
        let made = encrypt(&public, oaep(H::Sha256), CLEAR);
        let made = lab.encrypt(version, &made).unwrap();
        let said = CryptographicParameters {
            mask_generator_hashing_algorithm: Some(H::Sha1.into()),
            ..oaep(H::Sha256)
        };
        let clear = lab.decrypt(version, &decrypt(&private, said, &made));
        assert_eq!(clear.unwrap(), CLEAR);
    }
}

/// Each key counts its own uses, as one of AES does (decision 0078).
#[test]
fn an_encrypt_with_a_public_key_adds_one_to_its_counter() {
    let lab = lab();
    let (private, public) = lab.rsa(vec![]);
    let counted = |id: &str| {
        let said = lab.attributes(Version::V3_0, id);
        let one = |tag: Tag| match said.iter().find(|one| one.tag() == tag) {
            Some(Attribute::EncryptCounter(uses) | Attribute::DecryptCounter(uses)) => *uses,
            other => panic!("not a counter: {other:?}"),
        };
        (one(Tag::EncryptCounter), one(Tag::DecryptCounter))
    };
    assert_eq!((counted(&public), counted(&private)), ((0, 0), (0, 0)));
    let made = encrypt(&public, oaep(H::Sha256), CLEAR);
    let made = lab.encrypt(V, &made).unwrap();
    assert_eq!((counted(&public), counted(&private)), ((1, 0), (0, 0)));
    lab.decrypt(V, &decrypt(&private, oaep(H::Sha256), &made))
        .unwrap();
    assert_eq!((counted(&public), counted(&private)), ((1, 0), (0, 1)));
    // One that fails is not counted.
    lab.decrypt(V, &decrypt(&private, oaep(H::Sha256), &[1; 256]))
        .unwrap_err();
    assert_eq!((counted(&public), counted(&private)), ((1, 0), (0, 1)));
}

#[test]
fn the_parameters_may_be_those_of_the_key() {
    let lab = lab();
    let of_the_key = Attribute::CryptographicParameters(oaep(H::Sha256));
    let (private, public) = lab.rsa(vec![of_the_key]);
    let mut asked = encrypt(&public, oaep(H::Sha256), CLEAR);
    asked.cryptographic_parameters = None;
    let made = lab.encrypt(V, &asked).unwrap();
    let mut asked = decrypt(&private, oaep(H::Sha256), &made);
    asked.cryptographic_parameters = None;
    assert_eq!(lab.decrypt(V, &asked).unwrap(), CLEAR);
}

#[test]
fn a_decryption_that_fails_says_one_thing() {
    let lab = lab();
    let (private, public) = lab.rsa(vec![]);
    let asked = encrypt(&public, oaep(H::Sha256), CLEAR);
    let made = lab.encrypt(V, &asked).unwrap();
    let whole = |asked: &DecryptRequest| {
        let item = RequestBatchItem::new(Operation::Decrypt, asked.encode(V).unwrap());
        let answer = lab.ask_as("lab", &batch(V, vec![item]));
        let item = &answer.batch_items[0];
        (item.result_reason, item.result_message.clone())
    };
    let label = CryptographicParameters {
        p_source: Some(b"another".to_vec()),
        ..oaep(H::Sha256)
    };
    let mut changed = made.clone();
    changed[255] ^= 1;
    // A number that is larger than the modulus, and one that is short.
    let mut failures = vec![
        whole(&decrypt(&private, oaep(H::Sha256), &changed)),
        whole(&decrypt(&private, oaep(H::Sha256), &[0xFF; 256])),
        whole(&decrypt(&private, oaep(H::Sha256), &made[1..])),
        whole(&decrypt(&private, oaep(H::Sha256), b"")),
        whole(&decrypt(&private, oaep(H::Sha1), &made)),
        whole(&decrypt(&private, label, &made)),
    ];
    // Whatever name the backend has for it.
    for kind in [
        ErrorKind::CryptoFailure,
        ErrorKind::BadParameters,
        ErrorKind::Internal,
    ] {
        lab.cuts.next("crypt", Cut::Refused(kind));
        failures.push(whole(&decrypt(&private, oaep(H::Sha256), &made)));
    }
    let reason = Some(ResultReason::CryptographicFailure.into());
    assert_eq!(failures[0].0, reason);
    failures.dedup();
    assert_eq!(failures.len(), 1, "{failures:?}");
}

#[test]
fn what_is_not_oaep_or_not_whole_is_refused() {
    use ResultReason::{
        BadCryptographicParameters as Bad, FeatureNotSupported, InvalidCorrelationValue,
        UnsupportedCryptographicParameters as Unsupported,
    };
    let lab = lab();
    let (private, public) = lab.rsa(vec![]);
    let sent = || encrypt(&public, oaep(H::Sha256), CLEAR);
    let with = |parameters| encrypt(&public, parameters, CLEAR);
    let padding = |padding| CryptographicParameters {
        padding_method: Some(PaddingMethod::into(padding)),
        ..oaep(H::Sha256)
    };
    for (asked, reason) in [
        (with(padding(PaddingMethod::Pkcs1V1_5)), Unsupported),
        (with(CryptographicParameters::default()), Bad),
        (
            with(CryptographicParameters::new().padding_method(PaddingMethod::Oaep)),
            Bad,
        ),
        (with(oaep(H::Md5)), Unsupported),
        (
            with(oaep(H::Sha256).cryptographic_algorithm(CryptographicAlgorithm::Aes)),
            Bad,
        ),
        // 256 bytes less two digests and two more: 190 fit.
        (encrypt(&public, oaep(H::Sha256), &[1; 191]), Bad),
        (
            EncryptRequest {
                iv_counter_nonce: Some(vec![0; 12]),
                ..sent()
            },
            Bad,
        ),
        (
            EncryptRequest {
                init_indicator: Some(true),
                ..sent()
            },
            FeatureNotSupported,
        ),
        (
            EncryptRequest {
                correlation_value: Some(vec![1; 16]),
                ..sent()
            },
            InvalidCorrelationValue,
        ),
    ] {
        assert_eq!(lab.encrypt(V, &asked).unwrap_err(), reason, "{asked:?}");
    }
    let most = encrypt(&public, oaep(H::Sha256), &[1; 190]);
    lab.encrypt(V, &most).unwrap();

    // Each key has its half.
    let wrong = ResultReason::InvalidObjectType;
    let asked = encrypt(&private, oaep(H::Sha256), CLEAR);
    assert_eq!(lab.encrypt(V, &asked).unwrap_err(), wrong);
    let asked = decrypt(&public, oaep(H::Sha256), &[1; 256]);
    assert_eq!(lab.decrypt(V, &asked).unwrap_err(), wrong);
}

#[test]
fn a_key_that_is_not_active_does_not_encrypt() {
    let lab = lab();
    let (private, public) = lab.rsa(vec![]);
    let sent = encrypt(&public, oaep(H::Sha256), CLEAR);
    let made = lab.encrypt(V, &sent).unwrap();
    for id in [&private, &public] {
        let reason = Some(RevocationReasonCode::Superseded);
        lab.revoke(V, id, reason, None).unwrap();
    }
    let state = ResultReason::WrongKeyLifecycleState;
    assert_eq!(lab.encrypt(V, &sent).unwrap_err(), state);
    // The lab has not the permission to process with a key in this state.
    let asked = decrypt(&private, oaep(H::Sha256), &made);
    assert_eq!(lab.decrypt(V, &asked).unwrap_err(), state);
}

#[test]
fn an_encryption_takes_from_the_usage_limits_and_is_audited() {
    let lab = lab();
    let once = Attribute::UsageLimits(UsageLimits {
        total: 1,
        count: None,
        unit: UsageLimitsUnit::Object.into(),
    });
    let (_, public) = lab.rsa(vec![once]);
    let sent = encrypt(&public, oaep(H::Sha256), CLEAR);
    lab.encrypt(V, &sent).unwrap();
    let spent = lab.encrypt(V, &sent).unwrap_err();
    assert_eq!(spent, ResultReason::PermissionDenied);
    let lines = lab.audit();
    let uses = lines.iter().filter(|line| line.1 == "Encrypt" && line.2);
    let outcomes: Vec<&str> = uses.map(|line| line.3.as_str()).collect();
    // The first line is of the limits it took.
    assert_eq!(outcomes, ["-", "success", "failed: PermissionDenied"]);
}

/// With this hash for the data and for the mask.
fn both(hash: H) -> CryptographicParameters {
    CryptographicParameters {
        mask_generator_hashing_algorithm: Some(hash.into()),
        ..oaep(hash)
    }
}

const UNSUPPORTED: ResultReason = ResultReason::UnsupportedCryptographicParameters;

/// The server encrypts alone, so it is the one that has to refuse: what the
/// backend refuses to decrypt is lost already.
#[test]
fn what_the_backend_would_not_decrypt_is_not_encrypted() {
    let lab = Lab::declaring(|it| {
        it.keeps.clear();
        it.oaep = vec![Oaep::new(H::Sha256, H::Sha256)];
    });
    let (private, public) = lab.rsa(vec![]);
    // The same key, registered by somebody who does not say whose it is: its
    // private key may be anywhere.
    let object = lab.get(V, &public, None).unwrap();
    let usage = Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
    let more = vec![Attribute::ActivationDate(now() - 100), usage];
    let of_nobody = lab.register(V, &object, more).unwrap();
    let label = CryptographicParameters {
        p_source: Some(b"a label".to_vec()),
        ..both(H::Sha256)
    };
    for version in VERSIONS {
        // The mask that KMIP gives when nobody says it is made with SHA-1.
        for other in [oaep(H::Sha256), both(H::Sha1), label.clone()] {
            let asked = encrypt(&public, other.clone(), CLEAR);
            assert_eq!(lab.encrypt(version, &asked).unwrap_err(), UNSUPPORTED);
            lab.encrypt(version, &encrypt(&of_nobody, other, CLEAR))
                .unwrap();
        }
        let asked = encrypt(&public, both(H::Sha256), CLEAR);
        let made = lab.encrypt(version, &asked).unwrap();
        let clear = lab.decrypt(version, &decrypt(&private, both(H::Sha256), &made));
        assert_eq!(clear.unwrap(), CLEAR);
    }
}

/// The attribute of this server that says which way of use a key has.
fn fixed_of(lab: &Lab, id: &str) -> Vec<Attribute> {
    let all = lab.attributes(V, id);
    let is = |given: &Attribute| match given {
        Attribute::Vendor(vendor) => vendor.attribute_name == "Fixed Cryptographic Parameters",
        _ => false,
    };
    all.into_iter().filter(is).collect()
}

/// A backend that fixes how a key is used when it makes it, with what its operator
/// wrote for a client that says nothing: the client is never given another way than
/// it asked, and nothing is encrypted that the key would not decrypt.
#[test]
fn a_pair_that_was_made_for_one_way_is_used_in_that_one() {
    let written = CryptographicParameters {
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        ..both(H::Sha256).cryptographic_algorithm(CryptographicAlgorithm::Rsa)
    };
    let of = |parameters| Attribute::CryptographicParameters(parameters);
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let plugin = FakePlugin::new().with_capabilities(capabilities);
    let lab = Lab::with(plugin.with_fixed_ways(vec![written]), Settings::default());
    // Said by the client, and not said: SHA-1 is not what the operator wrote.
    let said = lab.rsa(vec![of(both(H::Sha1))]);
    let unsaid = lab.rsa(vec![]);
    for ((private, public), hash, another) in
        [(said, H::Sha1, H::Sha256), (unsaid, H::Sha256, H::Sha1)]
    {
        for version in VERSIONS {
            let one_of_them = CryptographicParameters {
                mask_generator_hashing_algorithm: Some(another.into()),
                ..oaep(hash)
            };
            for other in [one_of_them, both(another)] {
                let asked = encrypt(&public, other.clone(), CLEAR);
                assert_eq!(lab.encrypt(version, &asked).unwrap_err(), UNSUPPORTED);
                let asked = decrypt(&private, other, &[7; 256]);
                assert_eq!(lab.decrypt(version, &asked).unwrap_err(), UNSUPPORTED);
            }
            let made = lab.encrypt(version, &encrypt(&public, both(hash), CLEAR));
            let asked = decrypt(&private, both(hash), &made.unwrap());
            assert_eq!(lab.decrypt(version, &asked).unwrap(), CLEAR);
        }
        // The client reads it in both halves, and cannot change it.
        for id in [&private, &public] {
            let fixed = fixed_of(&lab, id);
            assert_eq!(fixed.len(), 1, "{fixed:?}");
            let delete = Change::Delete(Some(fixed[0].clone()), None);
            let refused = lab.change(id, delete).unwrap_err();
            assert_eq!(refused, ResultReason::AttributeReadOnly);
            // The attribute of KMIP is the client's: to change it changes
            // nothing of the key.
            lab.change(id, Change::Add(of(both(another)))).unwrap();
            assert_eq!(fixed_of(&lab, id), fixed);
        }
        let asked = encrypt(&public, both(another), CLEAR);
        assert_eq!(lab.encrypt(V, &asked).unwrap_err(), UNSUPPORTED);
    }
}

/// A pair that a client brings in two objects, and links: what its backend fixed
/// is of the private one, and the server does not encrypt with the public one what
/// that would not decrypt.
#[test]
fn a_pair_that_is_brought_is_used_in_the_way_of_its_private_key() {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let plugin = FakePlugin::new().with_capabilities(capabilities);
    let lab = Lab::with(plugin.with_fixed_ways(vec![]), Settings::default());
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let block = |format, der| {
        KeyBlock::new(format, der)
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .cryptographic_length(2048)
    };
    let private = block(KeyFormatType::Pkcs1, rsa.private_key_to_der().unwrap());
    let public = block(KeyFormatType::Pkcs1, rsa.public_key_to_der_pkcs1().unwrap());
    let active = |mask, more| {
        let usage = Attribute::CryptographicUsageMask(mask);
        vec![Attribute::ActivationDate(now() - 100), usage, more]
    };
    let way = Attribute::CryptographicParameters(both(H::Sha256));
    let more = active(CryptographicUsageMask::DECRYPT, way);
    let private = lab.register(V, &ManagedObject::PrivateKey(private), more);
    let private = private.unwrap();
    let to = |id: &str| Attribute::Link(Link::new(LinkType::PrivateKeyLink, id));
    let bring = |link| {
        let more = active(CryptographicUsageMask::ENCRYPT, link);
        let public = ManagedObject::PublicKey(public.clone());
        lab.register(V, &public, more).unwrap()
    };
    let linked = bring(to(&private));
    let of_nobody = bring(to("a key of somewhere else"));
    for version in VERSIONS {
        let asked = encrypt(&linked, oaep(H::Sha256), CLEAR);
        assert_eq!(lab.encrypt(version, &asked).unwrap_err(), UNSUPPORTED);
        let made = lab.encrypt(version, &encrypt(&linked, both(H::Sha256), CLEAR));
        let asked = decrypt(&private, both(H::Sha256), &made.unwrap());
        assert_eq!(lab.decrypt(version, &asked).unwrap(), CLEAR);
        let asked = encrypt(&of_nobody, oaep(H::Sha256), CLEAR);
        lab.encrypt(version, &asked).unwrap();
    }
}

/// With nothing written, a pair nobody says the use of is not made. One that the
/// backend makes for another way than it was asked is not kept.
#[test]
fn a_key_is_never_made_against_what_the_client_said() {
    let nothing = FakePlugin::new().with_fixed_ways(vec![]);
    let lab = Lab::with(nothing, Settings::default());
    let active = || Attribute::ActivationDate(now() - 100);
    assert_eq!(lab.create_with(V, vec![active()]).unwrap_err(), UNSUPPORTED);

    let another = FakePlugin::new().with_fault(kmipkit_plugin_fake::Fault::MakesAnotherWay);
    let lab = Lab::with(another, Settings::default());
    let gcm = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Gcm);
    let gcm = Attribute::CryptographicParameters(gcm);
    assert!(lab.create_with(V, vec![active(), gcm]).is_err());
    assert!(lab.keys().is_empty(), "{:?}", lab.keys());
}
