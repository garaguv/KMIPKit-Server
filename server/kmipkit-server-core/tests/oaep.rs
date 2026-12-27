//! *Encrypt* with an RSA public key and *Decrypt* with the private one,
//! through the door, on a real catalogue and the fake backend: which key may
//! be used, what each refusal is called, and that a decryption that fails
//! does not say why (decision 0079). The hashes are the plugin's.

use kmipkit::protocol::attributes::{CryptographicParameters, UsageLimits};
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateKeyPairResponse, DecryptRequest, DecryptResponse, EncryptRequest,
    EncryptResponse,
};
use kmipkit::spec::{HashingAlgorithm as H, MaskGenerator, PaddingMethod, UsageLimitsUnit};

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
