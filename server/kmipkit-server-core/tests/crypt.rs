//! *Encrypt* and *Decrypt* through the door, on a real catalogue and the
//! fake backend: which key may be used, what each refusal is called in
//! each version, long data, *Usage Limits* and the audit trail. The
//! ciphers are the plugin's, and its tests and the OASIS cases have them
//! (`kmipkit-server/tests/server.rs`).

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{
    DecryptRequest, DecryptResponse, EncryptRequest, EncryptResponse, GetUsageAllocationRequest,
    GetUsageAllocationResponse,
};
use kmipkit::spec::{BatchErrorContinuationOption, BlockCipherMode, UsageLimitsUnit};

mod lab;
use lab::makings::{COME, aes, importing, limits, pair_with};
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
/// Something to look for where it must not be.
const CLEAR: &[u8] = b"what nobody else may read";

/// A backend that keeps no state: a key is made with its dates.
fn lab() -> Lab {
    lab_with(Settings::default())
}

fn lab_with(settings: Settings) -> Lab {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    Lab::with(FakePlugin::new().with_capabilities(capabilities), settings)
}

fn gcm() -> CryptographicParameters {
    CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        ..CryptographicParameters::default()
    }
}

fn encrypt(id: &str, data: &[u8]) -> EncryptRequest {
    EncryptRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        cryptographic_parameters: Some(gcm()),
        data: Some(data.to_vec().into()),
        ..EncryptRequest::default()
    }
}

/// The request that decrypts what an *Encrypt* answered.
fn decrypt(id: &str, made: &EncryptResponse) -> DecryptRequest {
    DecryptRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        cryptographic_parameters: Some(gcm()),
        data: made.data.clone().map(Into::into),
        iv_counter_nonce: made.iv_counter_nonce.clone(),
        authenticated_encryption_tag: made.authenticated_encryption_tag.clone(),
        ..DecryptRequest::default()
    }
}

/// A request with no parameters, which goes on with long data.
fn more_to_encrypt(id: &str, value: &Option<Vec<u8>>, data: &[u8], last: bool) -> EncryptRequest {
    EncryptRequest {
        cryptographic_parameters: None,
        correlation_value: value.clone(),
        final_indicator: last.then_some(true),
        ..encrypt(id, data)
    }
}

fn more_to_decrypt(id: &str, value: &Option<Vec<u8>>, data: &[u8], last: bool) -> DecryptRequest {
    DecryptRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        data: Some(data.to_vec().into()),
        correlation_value: value.clone(),
        final_indicator: last.then_some(true),
        ..DecryptRequest::default()
    }
}

impl Lab {
    fn encrypt_as(
        &self,
        client: &str,
        version: Version,
        request: &EncryptRequest,
    ) -> Answer<EncryptResponse> {
        let item = RequestBatchItem::new(Operation::Encrypt, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        Ok(EncryptResponse::decode(&fields, version).unwrap())
    }

    fn encrypt(&self, request: &EncryptRequest) -> Answer<EncryptResponse> {
        self.encrypt_as("lab", V, request)
    }

    fn decrypt_as(
        &self,
        client: &str,
        version: Version,
        request: &DecryptRequest,
    ) -> Answer<DecryptResponse> {
        let item = RequestBatchItem::new(Operation::Decrypt, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        Ok(DecryptResponse::decode(&fields, version).unwrap())
    }

    fn decrypt(&self, request: &DecryptRequest) -> Answer<DecryptResponse> {
        self.decrypt_as("lab", V, request)
    }

    /// An active key with these attributes too.
    fn key(&self, more: Vec<Attribute>) -> String {
        self.key_as("lab", more)
    }

    fn key_as(&self, client: &str, more: Vec<Attribute>) -> String {
        let mut attributes = key_attributes();
        attributes.push(Attribute::ActivationDate(now() - 100));
        attributes.extend(more);
        let made = self.one(client, V, create_with(V, attributes)).unwrap();
        match CreateResponse::decode(&made, V).unwrap().unique_identifier {
            Identifier::Id(id) => id,
            other => panic!("not an identifier: {other:?}"),
        }
    }

    /// Takes the key of a client to Deactivated or to Compromised.
    fn leave_active(&self, client: &str, id: &str, state: State) {
        let reason = match state {
            State::Deactivated => RevocationReasonCode::Superseded,
            _ => RevocationReasonCode::KeyCompromise,
        };
        self.revoke_as(client, V, id, Some(reason), None).unwrap();
    }

    /// How the last use of a key went, as the audit trail says it.
    fn last_use(&self) -> String {
        let last = "SELECT outcome FROM audit WHERE operation IN ('Encrypt', 'Decrypt') \
                    ORDER BY seq DESC LIMIT 1";
        self.texts(last)[0][0].clone().unwrap()
    }

    /// Begins to encrypt: the *Correlation Value*.
    fn begin(&self, client: &str, id: &str) -> Answer<Option<Vec<u8>>> {
        let request = EncryptRequest {
            init_indicator: Some(true),
            ..encrypt(id, b"first ")
        };
        Ok(self.encrypt_as(client, V, &request)?.correlation_value)
    }

    fn count_left(&self, id: &str) -> Option<i64> {
        self.attributes(V, id)
            .into_iter()
            .find_map(|said| match said {
                Attribute::UsageLimits(limits) => limits.count,
                _ => None,
            })
    }
}

#[test]
fn what_is_encrypted_is_decrypted_in_every_version() {
    // With a backend that keeps the state too.
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.activate(&id).unwrap();
    for version in VERSIONS {
        let made = lab
            .encrypt_as("lab", version, &encrypt(&id, CLEAR))
            .unwrap();
        assert_eq!(made.unique_identifier, Some(Identifier::Id(id.clone())));
        assert_ne!(made.data.as_ref().unwrap().as_slice(), CLEAR);
        // Nobody gave an IV: the backend made it, and it is answered.
        assert_eq!(made.iv_counter_nonce.as_ref().unwrap().len(), 12);
        assert_eq!(
            made.authenticated_encryption_tag.as_ref().unwrap().len(),
            16
        );
        assert_eq!(made.correlation_value, None);
        let clear = lab
            .decrypt_as("lab", version, &decrypt(&id, &made))
            .unwrap();
        assert_eq!(clear.data.unwrap().as_slice(), CLEAR);

        // One the client gives is not answered.
        let given = EncryptRequest {
            iv_counter_nonce: made.iv_counter_nonce.clone(),
            ..encrypt(&id, CLEAR)
        };
        let again = lab.encrypt_as("lab", version, &given).unwrap();
        assert_eq!((again.data, again.iv_counter_nonce), (made.data, None));
    }
}

#[test]
fn the_parameters_are_those_of_the_request_or_else_those_of_the_key() {
    let lab = lab();
    let with = lab.key(vec![Attribute::CryptographicParameters(gcm())]);
    let without = lab.key(vec![]);
    let silent = |id: &str| EncryptRequest {
        cryptographic_parameters: None,
        ..encrypt(id, CLEAR)
    };
    lab.encrypt(&silent(&with)).unwrap();
    let refused = lab.encrypt(&silent(&without)).unwrap_err();
    assert_eq!(refused, ResultReason::UnsupportedCryptographicParameters);
    // Those of the request are not completed with those of the key.
    let empty = EncryptRequest {
        cryptographic_parameters: Some(CryptographicParameters::default()),
        ..encrypt(&with, CLEAR)
    };
    assert_eq!(lab.encrypt(&empty).unwrap_err(), refused);
}

#[test]
fn a_key_is_used_when_its_state_its_dates_and_its_mask_allow_it() {
    use ResultReason::{IncompatibleCryptographicUsageMask, WrongKeyLifecycleState};
    let lab = lab();
    let good = lab.key(vec![]);
    let made = lab.encrypt(&encrypt(&good, CLEAR)).unwrap();
    let ask = |version, id: &str| {
        let encrypted = lab.encrypt_as("lab", version, &encrypt(id, CLEAR));
        let decrypted = lab.decrypt_as("lab", version, &decrypt(id, &made));
        (encrypted.map(drop).err(), decrypted.map(drop).err())
    };
    let state = |version| match version {
        Version::V2_0 => ResultReason::PermissionDenied,
        _ => WrongKeyLifecycleState,
    };

    let pre_active = lab.create().unwrap();
    let deactivated = lab.key(vec![]);
    let reason = RevocationReasonCode::Superseded;
    lab.revoke(V, &deactivated, Some(reason), None).unwrap();
    let compromised = lab.key(vec![]);
    let reason = RevocationReasonCode::KeyCompromise;
    lab.revoke(V, &compromised, Some(reason), None).unwrap();
    let destroyed = lab.create().unwrap();
    lab.destroy(&destroyed).unwrap();
    for id in [pre_active, deactivated, compromised, destroyed] {
        for version in VERSIONS {
            let refused = Some(state(version));
            assert_eq!(ask(version, &id), (refused, refused), "{version}");
        }
    }

    // The two dates. The key of another decrypts nothing of `good`, so a
    // use that is allowed ends in Cryptographic Failure here.
    let wrong_key = Some(ResultReason::CryptographicFailure);
    let early = lab.key(vec![Attribute::ProcessStartDate(now() + 1000)]);
    let late = lab.key(vec![Attribute::ProtectStopDate(now() - 10)]);
    for version in VERSIONS {
        let refused = Some(state(version));
        assert_eq!(ask(version, &early), (None, refused), "{version}");
        // KMIP 3.0 alone deactivates a key at its Protect Stop Date.
        let decrypted = match version {
            Version::V3_0 => refused,
            _ => wrong_key,
        };
        assert_eq!(ask(version, &late), (refused, decrypted), "{version}");
    }

    // The mask.
    for (usage, allowed) in [
        (CryptographicUsageMask::ENCRYPT, (None, false)),
        (CryptographicUsageMask::DECRYPT, (Some(()), true)),
    ] {
        let mut attributes = key_attributes();
        attributes.retain(|said| !matches!(said, Attribute::CryptographicUsageMask(_)));
        attributes.push(Attribute::CryptographicUsageMask(usage));
        attributes.push(Attribute::ActivationDate(now() - 100));
        for version in VERSIONS {
            let made = lab.one("lab", version, create_with(version, attributes.clone()));
            let made = CreateResponse::decode(&made.unwrap(), version).unwrap();
            let Identifier::Id(id) = made.unique_identifier else {
                panic!("not an identifier");
            };
            let refused = Some(IncompatibleCryptographicUsageMask);
            let expected = (
                allowed.0.and(refused),
                if allowed.1 { wrong_key } else { refused },
            );
            assert_eq!(ask(version, &id), expected, "{version}");
        }
    }

    // Of a client that may not see it, and of nobody.
    let request = encrypt(&good, CLEAR);
    for (client, request) in [("other", request), ("lab", encrypt("none", CLEAR))] {
        let refused = lab.encrypt_as(client, V, &request).unwrap_err();
        assert_eq!(refused, ResultReason::ObjectNotFound);
    }
}

/// Decision 0028: a Deactivated and a Compromised key decrypt each for the
/// client that has its permission, and encrypt for nobody.
#[test]
fn a_key_that_is_not_active_decrypts_with_its_permission_and_never_encrypts() {
    let lab = lab();
    let refused = |version| match version {
        Version::V2_0 => ResultReason::PermissionDenied,
        _ => ResultReason::WrongKeyLifecycleState,
    };
    for state in [State::Deactivated, State::Compromised] {
        for client in ["lab", "Deactivated", "Compromised"] {
            let id = lab.key_as(client, vec![]);
            let made = lab.encrypt_as(client, V, &encrypt(&id, CLEAR)).unwrap();
            lab.decrypt_as(client, V, &decrypt(&id, &made)).unwrap();
            assert_eq!(lab.last_use(), "success", "an ordinary use");
            lab.leave_active(client, &id, state);
            for version in VERSIONS {
                let encrypted = lab.encrypt_as(client, version, &encrypt(&id, CLEAR));
                assert_eq!(
                    encrypted.unwrap_err(),
                    refused(version),
                    "{client} {state:?}"
                );
                assert_eq!(lab.last_use(), "failed: WrongKeyLifecycleState");
                let decrypted = lab.decrypt_as(client, version, &decrypt(&id, &made));
                if client == format!("{state:?}") {
                    assert_eq!(decrypted.unwrap().data.unwrap().as_slice(), CLEAR);
                    assert_eq!(lab.last_use(), format!("success ({state:?} key)"));
                } else {
                    assert_eq!(
                        decrypted.unwrap_err(),
                        refused(version),
                        "{client} {state:?}"
                    );
                    assert_eq!(lab.last_use(), "failed: WrongKeyLifecycleState");
                }
            }
            // Destroyed, it decrypts for nobody.
            lab.destroy_as(client, &id).unwrap();
            let decrypted = lab.decrypt_as(client, V, &decrypt(&id, &made));
            assert_eq!(decrypted.unwrap_err(), refused(V), "{client} {state:?}");
        }
    }
}

/// The permission is of the state alone: what else a use is held to, it is
/// held to with the permission too.
#[test]
fn a_permission_opens_a_state_and_nothing_else() {
    let lab = lab();
    let made = lab.encrypt(&encrypt(&lab.key(vec![]), CLEAR)).unwrap();
    let ask = |client: &str, version, id: &str| {
        let decrypted = lab.decrypt_as(client, version, &decrypt(id, &made));
        (decrypted.map(drop).unwrap_err(), lab.last_use())
    };
    let state = ResultReason::WrongKeyLifecycleState;
    let closed = (state, "failed: WrongKeyLifecycleState".to_owned());

    // Never Active, and what never was Active and was then compromised.
    let client = "Compromised";
    let id = lab.create_as(client, V).unwrap();
    assert_eq!(ask(client, V, &id), closed);
    lab.leave_active(client, &id, State::Compromised);
    assert_eq!(ask(client, V, &id), closed);

    // Before its Process Start Date.
    let client = "Deactivated";
    let id = lab.key_as(client, vec![Attribute::ProcessStartDate(now() + 1000)]);
    lab.leave_active(client, &id, State::Deactivated);
    assert_eq!(ask(client, V, &id), closed);

    // KMIP 3.0 deactivates at the Protect Stop Date, and 2.x does not: the
    // same key needs the permission in one and not in the other. This key
    // did not encrypt the data, so both uses fail, and each is told apart.
    let id = lab.key_as(client, vec![Attribute::ProtectStopDate(now() - 10)]);
    for (version, said) in [
        (Version::V2_1, "failed: CryptographicFailure"),
        (
            Version::V3_0,
            "failed: CryptographicFailure (Deactivated key)",
        ),
    ] {
        let failed = (ResultReason::CryptographicFailure, said.to_owned());
        assert_eq!(ask(client, version, &id), failed);
    }
    // The key of another stays another's.
    let hidden = lab.decrypt_as("Compromised", V, &decrypt(&id, &made));
    assert_eq!(hidden.unwrap_err(), ResultReason::ObjectNotFound);

    // A backend that keeps the state itself has the last word.
    let lab = Lab::new();
    let id = lab.create_as(client, V).unwrap();
    lab.one(client, V, activate_item(V, Some(&id))).unwrap();
    let made = lab.encrypt_as(client, V, &encrypt(&id, CLEAR)).unwrap();
    lab.leave_active(client, &id, State::Deactivated);
    let refused = lab.decrypt_as(client, V, &decrypt(&id, &made));
    assert_eq!(refused.unwrap_err(), state);
    assert_eq!(
        lab.last_use(),
        "failed: WrongKeyLifecycleState (Deactivated key)"
    );
}

/// Long data: the state is looked at, and the permission asked, at each of
/// its requests.
#[test]
fn a_key_revoked_half_way_goes_on_only_with_the_permission() {
    let lab = lab();
    for client in ["lab", "Compromised"] {
        let id = lab.key_as(client, vec![]);
        let made = lab.encrypt_as(client, V, &encrypt(&id, CLEAR)).unwrap();
        let first = DecryptRequest {
            init_indicator: Some(true),
            ..decrypt(&id, &made)
        };
        let begun = lab.decrypt_as(client, V, &first).unwrap();
        assert_eq!(lab.last_use(), "success");
        lab.leave_active(client, &id, State::Compromised);
        let last = more_to_decrypt(&id, &begun.correlation_value, b"", true);
        let last = lab.decrypt_as(client, V, &last);
        if client == "lab" {
            assert_eq!(last.unwrap_err(), ResultReason::WrongKeyLifecycleState);
            assert_eq!(lab.last_use(), "failed: WrongKeyLifecycleState");
        } else {
            assert_eq!(last.unwrap().data.unwrap().as_slice(), CLEAR);
            assert_eq!(lab.last_use(), "success (Compromised key)");
        }
    }
}

#[test]
fn a_password_encrypts_nothing_and_a_public_key_not_with_a_cipher() {
    use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, SecretData};
    use kmipkit::spec::SecretDataType;
    let lab = lab();
    let block = |format: KeyFormatType, bytes: Vec<u8>| {
        let mut block = KeyBlock::new(format, Vec::new());
        block.key_value = Some(KeyValue::Plain {
            key_material: KeyMaterial::Bytes(bytes.into()),
            attributes: Vec::new(),
        });
        block
    };
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let active = vec![
        Attribute::ActivationDate(now() - 100),
        Attribute::CryptographicUsageMask(usage),
    ];
    let password = ManagedObject::SecretData(SecretData {
        secret_data_type: SecretDataType::Password.into(),
        key_block: block(KeyFormatType::Raw, b"a password".to_vec()),
    });
    let password = lab.register(V, &password, active.clone()).unwrap();
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let public = block(KeyFormatType::Pkcs1, rsa.public_key_to_der_pkcs1().unwrap());
    let mut attributes = active;
    attributes.push(Attribute::CryptographicAlgorithm(
        CryptographicAlgorithm::Rsa.into(),
    ));
    attributes.push(Attribute::CryptographicLength(2048));
    let public = ManagedObject::PublicKey(public);
    let public = lab.register(V, &public, attributes).unwrap();
    for (id, reason) in [
        (password, ResultReason::InvalidObjectType),
        (public, ResultReason::BadCryptographicParameters),
    ] {
        assert_eq!(lab.encrypt(&encrypt(&id, CLEAR)).unwrap_err(), reason);
    }
}

#[test]
fn a_request_that_is_not_whole_is_refused_and_says_what_it_lacks() {
    let lab = lab();
    let id = lab.key(vec![]);
    let made = lab.encrypt(&encrypt(&id, CLEAR)).unwrap();
    let sent = || encrypt(&id, CLEAR);
    let tag = |bytes| CryptographicParameters {
        tag_length: Some(bytes),
        ..gcm()
    };
    for (request, reason) in [
        (
            EncryptRequest {
                data: None,
                ..sent()
            },
            ResultReason::InvalidMessage,
        ),
        (
            EncryptRequest {
                data: Some(kmipkit::protocol::operations::Data::Index(0)),
                ..sent()
            },
            ResultReason::FeatureNotSupported,
        ),
        (
            EncryptRequest {
                cryptographic_parameters: Some(CryptographicParameters {
                    random_iv: Some(false),
                    ..gcm()
                }),
                ..sent()
            },
            ResultReason::MissingInitializationVector,
        ),
        (
            EncryptRequest {
                iv_counter_nonce: Some(vec![1; 5]),
                ..sent()
            },
            ResultReason::BadCryptographicParameters,
        ),
        (
            EncryptRequest {
                cryptographic_parameters: Some(tag(1)),
                ..sent()
            },
            ResultReason::GeneralFailure,
        ),
        (
            EncryptRequest {
                cryptographic_parameters: Some(tag(32)),
                ..sent()
            },
            ResultReason::GeneralFailure,
        ),
        (
            EncryptRequest {
                final_indicator: Some(true),
                ..sent()
            },
            ResultReason::InvalidField,
        ),
        (
            EncryptRequest {
                init_indicator: Some(true),
                correlation_value: Some(vec![1; 16]),
                ..sent()
            },
            ResultReason::InvalidField,
        ),
    ] {
        assert_eq!(lab.encrypt(&request).unwrap_err(), reason);
    }
    let whole = decrypt(&id, &made);
    for (request, reason) in [
        (
            DecryptRequest {
                iv_counter_nonce: None,
                ..whole.clone()
            },
            ResultReason::InvalidMessage,
        ),
        (
            DecryptRequest {
                authenticated_encryption_tag: None,
                ..whole.clone()
            },
            ResultReason::InvalidMessage,
        ),
        (
            DecryptRequest {
                authenticated_encryption_tag: Some(vec![0; 16]),
                ..whole.clone()
            },
            ResultReason::CryptographicFailure,
        ),
    ] {
        assert_eq!(lab.decrypt(&request).unwrap_err(), reason);
    }
    // Data that begins and ends in one request is whole.
    let both = EncryptRequest {
        init_indicator: Some(true),
        final_indicator: Some(true),
        ..sent()
    };
    let made = lab.encrypt(&both).unwrap();
    assert_eq!(made.correlation_value, None);
    lab.decrypt(&decrypt(&id, &made)).unwrap();
}

/// Encrypted in three requests, and decrypted in three: nothing of the
/// clear data is given until the tag has verified.
#[test]
fn long_data_comes_in_several_requests() {
    let lab = lab();
    let id = lab.key(vec![]);
    let first = EncryptRequest {
        init_indicator: Some(true),
        authenticated_encryption_additional_data: Some(b"about it".to_vec()),
        ..encrypt(&id, b"first ")
    };
    let begun = lab.encrypt(&first).unwrap();
    let value = begun.correlation_value.clone();
    assert_eq!(value.as_ref().unwrap().len(), 16);
    assert_eq!(begun.authenticated_encryption_tag, None);
    let middle = lab
        .encrypt(&more_to_encrypt(&id, &value, b"second ", false))
        .unwrap();
    assert_eq!(middle.correlation_value, value);
    assert_eq!(middle.iv_counter_nonce, None);
    // The parameters may be said again, and not others.
    let last = EncryptRequest {
        cryptographic_parameters: Some(gcm()),
        ..more_to_encrypt(&id, &value, b"third", true)
    };
    let last = lab.encrypt(&last).unwrap();
    assert_eq!(last.correlation_value, None);
    let tag = last.authenticated_encryption_tag.clone().unwrap();
    let pieces: Vec<Vec<u8>> = [&begun, &middle, &last]
        .iter()
        .map(|part| part.data.as_ref().unwrap().to_vec())
        .collect();

    for good in [true, false] {
        let mut tag = tag.clone();
        tag[0] ^= u8::from(!good);
        let first = DecryptRequest {
            unique_identifier: Some(Identifier::Id(id.clone())),
            cryptographic_parameters: Some(gcm()),
            data: Some(pieces[0].clone().into()),
            iv_counter_nonce: begun.iv_counter_nonce.clone(),
            authenticated_encryption_additional_data: Some(b"about it".to_vec()),
            authenticated_encryption_tag: Some(tag),
            init_indicator: Some(true),
            ..DecryptRequest::default()
        };
        // Without its tag it does not begin: nothing would verify it.
        let no_tag = DecryptRequest {
            authenticated_encryption_tag: None,
            ..first.clone()
        };
        let refused = lab.decrypt(&no_tag).unwrap_err();
        assert_eq!(refused, ResultReason::InvalidMessage);
        // Nor with a tag of a length nothing makes: it is said now, and
        // not when all the data has been taken.
        let short_tag = DecryptRequest {
            authenticated_encryption_tag: Some(vec![0; 8]),
            ..first.clone()
        };
        let refused = lab.decrypt(&short_tag).unwrap_err();
        assert_eq!(refused, ResultReason::BadCryptographicParameters);

        let begun = lab.decrypt(&first).unwrap();
        let value = begun.correlation_value;
        let middle = more_to_decrypt(&id, &value, &pieces[1], false);
        let middle = lab.decrypt(&middle).unwrap();
        assert_eq!((begun.data, middle.data), (None, None));
        let last = lab.decrypt(&more_to_decrypt(&id, &value, &pieces[2], true));
        match good {
            true => assert_eq!(
                last.unwrap().data.unwrap().as_slice(),
                b"first second third"
            ),
            false => assert_eq!(last.unwrap_err(), ResultReason::CryptographicFailure),
        }
        // It is over, however it ended.
        let after = lab.decrypt(&more_to_decrypt(&id, &value, &pieces[2], true));
        assert_eq!(after.unwrap_err(), ResultReason::InvalidCorrelationValue);
    }
}

/// Everybody may ask for everything, and sees the objects of everybody.
struct AllSeen;

impl Permissions for AllSeen {
    fn may(&self, _: &str, _: Operation) -> bool {
        true
    }
    fn processes_with(&self, _: &str, _: State) -> bool {
        false
    }
    fn sees(&self, _: &str, _: &str) -> bool {
        true
    }
    fn owners_seen(&self, _: &str) -> Vec<String> {
        vec!["lab".to_owned(), "other".to_owned()]
    }
}

/// Two clients that may use one key do not go on with each other's data.
#[test]
fn a_correlation_value_is_of_the_client_that_began_and_not_of_the_key() {
    let mut lab = lab();
    let door: Box<dyn Operations> = Box::new(Arc::clone(&lab.core));
    lab.desk = Desk::new(Box::new(AllSeen), door);
    let id = lab.key(vec![]);
    let value = lab.begin("lab", &id).unwrap();
    lab.begin("other", &id).unwrap();
    let next = more_to_encrypt(&id, &value, b"more", true);
    let theirs = lab.encrypt_as("other", V, &next).unwrap_err();
    assert_eq!(theirs, ResultReason::InvalidCorrelationValue);
    lab.encrypt(&next).unwrap();
}

/// One answer, one text, for every value that is not good.
#[test]
fn a_correlation_value_is_of_the_client_the_key_and_the_operation_that_began() {
    let lab = lab();
    let (id, another) = (lab.key(vec![]), lab.key(vec![]));
    let theirs = lab.key_as("other", vec![]);
    let value = lab.begin("lab", &id).unwrap();
    let ended = lab.begin("lab", &id).unwrap();
    lab.encrypt(&more_to_encrypt(&id, &ended, b"", true))
        .unwrap();

    let said = |client: &str, operation: Operation, payload| {
        let item = RequestBatchItem::new(operation, payload);
        let response = lab.ask_as(client, &RequestMessage::new(V, vec![item]));
        let item = &response.batch_items[0];
        let reason = item.result_reason.and_then(|reason| reason.known());
        (reason, item.result_message.clone())
    };
    let next = |id: &str, value: &Option<Vec<u8>>| {
        let request = more_to_encrypt(id, value, b"more", false);
        request.encode(V).unwrap()
    };
    let never = Some(vec![7; 16]);
    let of_the_other = more_to_decrypt(&id, &value, b"more", false).encode(V);
    let answers = [
        said("lab", Operation::Encrypt, next(&id, &never)),
        said("lab", Operation::Encrypt, next(&id, &Some(vec![7; 3]))),
        said("lab", Operation::Encrypt, next(&id, &ended)),
        said("lab", Operation::Encrypt, next(&another, &value)),
        said("other", Operation::Encrypt, next(&theirs, &value)),
        said("lab", Operation::Decrypt, of_the_other.unwrap()),
    ];
    assert_eq!(answers[0].0, Some(ResultReason::InvalidCorrelationValue));
    for answer in &answers {
        assert_eq!(answer, &answers[0]);
    }
    // None of it ended the data of who began it.
    lab.encrypt(&more_to_encrypt(&id, &value, b"more", false))
        .unwrap();
    // A key that is revoked in between is used for no more of it.
    let reason = RevocationReasonCode::KeyCompromise;
    lab.revoke(V, &id, Some(reason), None).unwrap();
    let refused = lab.encrypt(&more_to_encrypt(&id, &value, b"more", false));
    assert_eq!(refused.unwrap_err(), ResultReason::WrongKeyLifecycleState);
}

#[test]
fn long_data_has_a_size_a_number_and_a_time() {
    let settings = Settings {
        stream_max_bytes: 10,
        stream_idle: Duration::from_millis(1500),
        streams_per_client: 2,
        ..Settings::default()
    };
    let lab = lab_with(settings);
    let id = lab.key(vec![]);
    let too_much = ResultReason::ServerLimitExceeded;

    // "first " is 6 bytes: 4 more fit, and 5 do not.
    let value = lab.begin("lab", &id).unwrap();
    lab.encrypt(&more_to_encrypt(&id, &value, b"1234", false))
        .unwrap();
    let refused = lab.encrypt(&more_to_encrypt(&id, &value, b"5", false));
    assert_eq!(refused.unwrap_err(), too_much);
    let ended = lab.encrypt(&more_to_encrypt(&id, &value, b"", true));
    assert_eq!(ended.unwrap_err(), ResultReason::InvalidCorrelationValue);
    let large = EncryptRequest {
        init_indicator: Some(true),
        ..encrypt(&id, &[0; 11])
    };
    assert_eq!(lab.encrypt(&large).unwrap_err(), too_much);
    // Whole data is not held to it.
    lab.encrypt(&encrypt(&id, &[0; 11])).unwrap();

    let first = lab.begin("lab", &id).unwrap();
    lab.begin("lab", &id).unwrap();
    assert_eq!(lab.begin("lab", &id).unwrap_err(), too_much);
    std::thread::sleep(Duration::from_millis(1600));
    let late = lab.encrypt(&more_to_encrypt(&id, &first, b"", true));
    assert_eq!(late.unwrap_err(), ResultReason::InvalidCorrelationValue);
    // Those that were forgotten leave their room.
    lab.begin("lab", &id).unwrap();
}

/// Long data keeps its place among those of its client while one of its
/// pieces is with the backend: when it begins, when it goes on and when it
/// ends.
#[test]
fn long_data_has_its_place_while_a_piece_is_under_way() {
    let settings = Settings {
        streams_per_client: 1,
        ..Settings::default()
    };
    let lab = lab_with(settings);
    let id = lab.key(vec![]);
    let too_much = ResultReason::ServerLimitExceeded;
    let mut value = None;
    for part in ["begins", "goes on", "ends"] {
        let stop = Stop::default();
        lab.cuts.next("crypt", Cut::Stopped(stop.clone()));
        let (piece, another) = std::thread::scope(|scope| {
            let piece = scope.spawn(|| match part {
                "begins" => lab.begin("lab", &id),
                _ => {
                    let more = more_to_encrypt(&id, &value, b"more", part == "ends");
                    let answer = lab.encrypt(&more)?;
                    Ok(answer.correlation_value)
                }
            });
            stop.wait();
            let another = lab.begin("lab", &id);
            stop.go();
            (piece.join().unwrap(), another)
        });
        assert_eq!(another.unwrap_err(), too_much, "{part}");
        value = piece.unwrap();
    }
    // It ended, and left its place. So does one that fails.
    let refused = Cut::Refused(ErrorKind::Unavailable);
    lab.cuts.next("crypt", refused.clone());
    lab.begin("lab", &id).unwrap_err();
    let value = lab.begin("lab", &id).unwrap();
    lab.cuts.next("crypt", refused);
    lab.encrypt(&more_to_encrypt(&id, &value, b"more", false))
        .unwrap_err();
    lab.begin("lab", &id).unwrap();
}

#[test]
fn usage_limits_are_taken_before_and_only_by_what_protects() {
    let lab = lab();
    let id = lab.key(vec![limits(10, UsageLimitsUnit::Byte)]);
    let made = lab.encrypt(&encrypt(&id, b"123456")).unwrap();
    assert_eq!(lab.count_left(&id), Some(4));
    for version in VERSIONS {
        let refused = lab.encrypt_as("lab", version, &encrypt(&id, b"12345"));
        assert_eq!(refused.unwrap_err(), ResultReason::PermissionDenied);
        lab.decrypt_as("lab", version, &decrypt(&id, &made))
            .unwrap();
    }
    assert_eq!(lab.count_left(&id), Some(4));
    // The line of the intention, with what was taken, and that of the
    // result.
    let lines = lab.texts(
        "SELECT operation, outcome FROM audit WHERE operation = 'Encrypt' ORDER BY seq LIMIT 3",
    );
    let line = |outcome: Option<&str>| vec![Some("Encrypt".to_owned()), outcome.map(str::to_owned)];
    let denied = line(Some("failed: PermissionDenied"));
    assert_eq!(lines, [line(None), line(Some("success")), denied]);

    // Of objects, one for all the requests of long data.
    let id = lab.key(vec![limits(2, UsageLimitsUnit::Object)]);
    let value = lab.begin("lab", &id).unwrap();
    lab.encrypt(&more_to_encrypt(&id, &value, b"more", true))
        .unwrap();
    assert_eq!(lab.count_left(&id), Some(1));
    // At once, no more than there are.
    let done: usize = std::thread::scope(|scope| {
        let uses: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| lab.encrypt(&encrypt(&id, CLEAR)).is_ok()))
            .collect();
        let done = uses.into_iter().map(|one| usize::from(one.join().unwrap()));
        done.sum()
    });
    assert_eq!((done, lab.count_left(&id)), (1, Some(0)));
    // Before: with nothing left, the backend is not asked.
    lab.cuts.next("crypt", Cut::Panic);
    let refused = lab.encrypt(&encrypt(&id, CLEAR));
    assert_eq!(refused.unwrap_err(), ResultReason::PermissionDenied);
}

fn allocation(version: Version, id: &str, units: i64) -> RequestBatchItem {
    let request = GetUsageAllocationRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        usage_limits_count: units,
    };
    let payload = request.encode(version).unwrap();
    RequestBatchItem::new(Operation::GetUsageAllocation, payload)
}

/// Units for what a client protects by itself, in the three versions: never
/// more than the total, however many ask at once, and with what the server
/// takes when it encrypts.
#[test]
fn an_allocation_is_taken_from_the_usage_limits_and_never_twice() {
    use ResultReason::{
        AttributeNotFound, InvalidField, InvalidObjectType, ItemNotFound, ObjectNotFound,
        PermissionDenied, UsageLimitExceeded,
    };
    let lab = lab();
    let ask = |version, id: &str, units| {
        let fields = lab.one("lab", version, allocation(version, id, units))?;
        let answer = GetUsageAllocationResponse::decode(&fields, version).unwrap();
        assert_eq!(answer.unique_identifier, Identifier::Id(id.to_owned()));
        Ok(())
    };
    let id = lab.key(vec![limits(10, UsageLimitsUnit::Byte)]);
    for version in VERSIONS {
        ask(version, &id, 2).unwrap();
        assert_eq!(ask(version, &id, 9), Err(UsageLimitExceeded));
        assert_eq!(ask(version, &id, i64::MAX), Err(UsageLimitExceeded));
        for none in [0, -1, i64::MIN] {
            assert_eq!(ask(version, &id, none), Err(InvalidField));
        }
        let other = lab.one("other", version, allocation(version, &id, 1));
        assert!(matches!(other, Err(ObjectNotFound | ItemNotFound)));
    }
    lab.encrypt(&encrypt(&id, b"123")).unwrap();
    assert_eq!(lab.count_left(&id), Some(1));
    ask(V, &id, 1).unwrap();
    assert_eq!(ask(V, &id, 1), Err(UsageLimitExceeded));

    // At once, no more than there are.
    let id = lab.key(vec![limits(5, UsageLimitsUnit::Object)]);
    let done: usize = std::thread::scope(|scope| {
        let all: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| ask(V, &id, 1).is_ok()))
            .collect();
        let done = all.into_iter().map(|one| usize::from(one.join().unwrap()));
        done.sum()
    });
    assert_eq!((done, lab.count_left(&id)), (5, Some(0)));

    // What has none, what protects nothing, and what does not protect now.
    assert_eq!(ask(V, &lab.key(vec![]), 1), Err(AttributeNotFound));
    let some = || limits(5, UsageLimitsUnit::Byte);
    let come = Attribute::ActivationDate(COME);
    let (_, public) = pair_with(&lab, vec![], vec![some(), come]).unwrap();
    assert_eq!(ask(V, &public, 1), Err(InvalidObjectType));
    let new = lab.create_with(V, vec![some()]).unwrap();
    assert_eq!(ask(V, &new, 1), Err(PermissionDenied));
    let stopped = lab.key(vec![some(), Attribute::ProtectStopDate(COME + 1)]);
    assert_eq!(ask(V, &stopped, 1), Err(PermissionDenied));
    assert_eq!(lab.count_left(&stopped), Some(5));
}

/// One transaction: a cut at any of its writes gives nothing or takes once,
/// and what is asked again is another allocation.
#[test]
fn an_allocation_that_is_cut_never_gives_more_than_it_took() {
    let lab = lab();
    let id = lab.key(vec![limits(100, UsageLimitsUnit::Byte)]);
    let ask = || lab.one("lab", V, allocation(V, &id, 10));
    lab.store.fail_at(0);
    ask().unwrap();
    let writes = lab.store.writes();
    let mut left = 90;
    for write in 1..=writes {
        for unheard in [false, true] {
            match unheard {
                true => lab.store.lose_the_answer_at(write),
                false => lab.store.fail_at(write),
            }
            let told = ask();
            lab.store.fail_at(0);
            let now = lab.count_left(&id).unwrap();
            assert!(
                now == left - 10 || (now == left && told.is_err()),
                "{write}"
            );
            left = now;
        }
    }
}

/// A batch that is undone gave nothing: its allocation goes back.
#[test]
fn an_allocation_of_a_batch_that_is_undone_goes_back() {
    let lab = lab();
    let id = lab.key(vec![limits(10, UsageLimitsUnit::Byte)]);
    let mut request = batch(V, vec![allocation(V, &id, 4), activate_item(V, Some(&id))]);
    request.header.batch_error_continuation_option =
        Some(BatchErrorContinuationOption::Undo.into());
    let response = lab.ask_as("lab", &request);
    let first = response.batch_items[0].result_status.known();
    assert_eq!(first, Some(ResultStatus::OperationUndone));
    assert_eq!(lab.count_left(&id), Some(10));
}

/// What a use that failed took is given back by a batch that is undone: the
/// client has no output (decision 0026, point 6).
#[test]
fn usage_limits_a_failed_use_took_are_given_back_by_an_undo() {
    let lab = lab();
    let other = lab.create_with(V, vec![]).unwrap();
    let id = lab.key(vec![limits(10, UsageLimitsUnit::Byte)]);
    // The backend refuses it, after the allocation: nothing names a mode.
    let silent = EncryptRequest {
        cryptographic_parameters: None,
        ..encrypt(&id, b"123456")
    };
    let last = RequestBatchItem::new(Operation::Encrypt, silent.encode(V).unwrap());
    let mut request = batch(V, vec![activate_item(V, Some(&other)), last]);
    request.header.batch_error_continuation_option =
        Some(BatchErrorContinuationOption::Undo.into());
    let response = lab.ask_as("lab", &request);
    let statuses = response.batch_items.iter();
    let statuses: Vec<_> = statuses
        .map(|item| item.result_status.known().unwrap())
        .collect();
    let expected = [ResultStatus::OperationUndone, ResultStatus::OperationFailed];
    assert_eq!(statuses, expected);
    assert_eq!(lab.state(&other), State::PreActive);
    assert_eq!(lab.count_left(&id), Some(10));
}

/// A piece that asks for more than is left is refused for its key, and its
/// data goes on. A key with nothing left begins nothing, of no bytes either.
#[test]
fn usage_limits_refuse_a_piece_and_not_its_data_and_no_bytes_when_spent() {
    let lab = lab();
    let id = lab.key(vec![limits(10, UsageLimitsUnit::Byte)]);
    let value = lab.begin("lab", &id).unwrap();
    assert_eq!(lab.count_left(&id), Some(4));
    let too_much = lab.encrypt(&more_to_encrypt(&id, &value, b"12345", false));
    assert_eq!(too_much.unwrap_err(), ResultReason::PermissionDenied);
    lab.encrypt(&more_to_encrypt(&id, &value, b"1234", true))
        .unwrap();
    assert_eq!(lab.count_left(&id), Some(0));
    let nothing = lab.encrypt(&encrypt(&id, b""));
    assert_eq!(nothing.unwrap_err(), ResultReason::PermissionDenied);
}

/// KMIP 2.1, section 4.59: the total "SHALL NOT be changed once the object
/// begins to be used for applying cryptographic protection".
#[test]
fn usage_limits_are_not_changed_once_they_are_used() {
    let lab = lab();
    let id = lab.key(vec![limits(10, UsageLimitsUnit::Byte)]);
    let set = |total| lab.change(&id, Change::Set(limits(total, UsageLimitsUnit::Byte)));
    set(20).unwrap();
    assert_eq!(lab.count_left(&id), Some(20));
    lab.encrypt(&encrypt(&id, b"1")).unwrap();
    assert!(set(30).is_err());
    let delete = Change::Delete(None, Some(Tag::UsageLimits.into()));
    assert!(lab.change(&id, delete).is_err());
    assert_eq!(lab.count_left(&id), Some(19));
}

/// Two uses of one key are in the backend together: one does not wait for
/// the other.
#[test]
fn uses_of_one_key_run_at_the_same_time() {
    let lab = lab();
    let id = lab.key(vec![]);
    let stop = Stop::default();
    lab.cuts.next("crypt", Cut::Stopped(stop.clone()));
    std::thread::scope(|scope| {
        let slow = scope.spawn(|| lab.encrypt(&encrypt(&id, CLEAR)));
        stop.wait();
        // One is with the backend, and another begins and ends.
        let another = lab.encrypt(&encrypt(&id, CLEAR));
        stop.go();
        slow.join().unwrap().unwrap();
        another.unwrap();
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..10 {
                    let made = lab.encrypt(&encrypt(&id, CLEAR)).unwrap();
                    let clear = lab.decrypt(&decrypt(&id, &made)).unwrap();
                    assert_eq!(clear.data.unwrap().as_slice(), CLEAR);
                }
            });
        }
    });
    let used = "SELECT count(*)::text FROM audit WHERE operation IN ('Encrypt', 'Decrypt') AND \
                outcome = 'success' AND object_id IS NOT NULL";
    assert_eq!(lab.texts(used), [[Some("162".to_owned())]]);
}

#[test]
fn what_cannot_be_audited_is_not_answered() {
    let lab = lab();
    let id = lab.key(vec![]);
    lab.encrypt(&encrypt(&id, CLEAR)).unwrap();
    // The look at the object is saved, and the line of the use is not.
    let mut failed = 0;
    for at in 1..12 {
        lab.store.fail_at(at);
        match lab.encrypt(&encrypt(&id, CLEAR)) {
            Ok(_) => break,
            Err(reason) => {
                assert_eq!(reason, ResultReason::GeneralFailure);
                failed += 1;
            }
        }
    }
    lab.store.fail_at(0);
    assert!(failed > 1, "{failed}");
    let lines = lab.audit();
    let uses = lines.iter().filter(|line| line.1 == "Encrypt").count();
    // A commit that fails after it was saved leaves its line.
    assert!((2..=2 + failed).contains(&uses), "{lines:?}");
}

/// The backend has had the piece and the client was told that it failed:
/// sent again, it would be encrypted twice, and the rest out of place.
#[test]
fn a_piece_that_is_not_audited_ends_the_data() {
    let lab = lab();
    let id = lab.key(vec![]);
    let mut again = Vec::new();
    for at in 1..12 {
        let value = lab.begin("lab", &id).unwrap();
        let piece = more_to_encrypt(&id, &value, b"second", false);
        lab.store.fail_at(at);
        let answer = lab.encrypt(&piece);
        lab.store.fail_at(0);
        if answer.is_ok() {
            break;
        }
        again.push(lab.encrypt(&piece).map(drop));
    }
    let ended = Some(&Err(ResultReason::InvalidCorrelationValue));
    assert_eq!(again.last(), ended, "{again:?}");
}

#[test]
fn a_backend_that_does_not_encrypt_offers_neither() {
    let offered = |lab: &Lab| {
        use kmipkit::protocol::operations::QueryResponse;
        let request = QueryRequest {
            query_functions: vec![
                QueryFunction::QueryOperations.into(),
                QueryFunction::QueryCapabilities.into(),
            ],
            ..QueryRequest::default()
        };
        let item = RequestBatchItem::new(Operation::Query, request.encode(V).unwrap());
        let fields = lab.one("lab", V, item).unwrap();
        let answer = QueryResponse::decode(&fields, V).unwrap();
        let both = [Operation::Encrypt, Operation::Decrypt];
        let both = both.map(|one| answer.operations.contains(&one.into()));
        (both, answer.capability_information[0].streaming_capability)
    };
    assert_eq!(offered(&Lab::new()), ([true; 2], Some(true)));
    let lab = Lab::declaring(|all| all.supports.retain(|one| one.call != Call::Crypt));
    assert_eq!(offered(&lab), ([false; 2], Some(true)));
    let none = Lab::declaring(|all| all.supports.retain(|one| one.call == Call::CreateKey));
    // And *Hash* does with any backend.
    assert_eq!(offered(&none), ([false; 2], Some(true)));
    let refused = lab.encrypt(&encrypt("any", CLEAR)).unwrap_err();
    assert_eq!(refused, ResultReason::OperationNotSupported);
}

/// The five counters, as KMIP 3.0 says them: *Certify*, *Decrypt*, *Encrypt*,
/// *Sign* and *Signature Verify*. No other version has them.
fn counters(lab: &Lab, id: &str) -> [i64; 5] {
    for version in [Version::V2_0, V] {
        let said = lab.attributes(version, id);
        assert!(
            said.iter()
                .all(|one| !one.tag().to_string().ends_with("Counter"))
        );
    }
    let said = lab.attributes(Version::V3_0, id);
    let all = said.iter().filter_map(|one| match one {
        Attribute::CertifyCounter(uses)
        | Attribute::DecryptCounter(uses)
        | Attribute::EncryptCounter(uses)
        | Attribute::SignCounter(uses)
        | Attribute::SignatureVerifyCounter(uses) => Some(*uses),
        _ => None,
    });
    let all: Vec<i64> = all.collect();
    all.try_into().unwrap()
}

/// Every use of every version is counted once, with its line of the audit
/// trail: long data with its last piece, and none that failed.
#[test]
fn a_use_is_counted_once_when_it_is_done() {
    let lab = lab();
    let id = lab.key(vec![limits(1000, UsageLimitsUnit::Byte)]);
    assert_eq!(counters(&lab, &id), [0; 5]);
    let made = lab.encrypt(&encrypt(&id, CLEAR)).unwrap();
    for version in Version::ALL {
        lab.encrypt_as("lab", version, &encrypt(&id, CLEAR))
            .unwrap();
        lab.decrypt_as("lab", version, &decrypt(&id, &made))
            .unwrap();
    }
    assert_eq!(counters(&lab, &id), [0, 3, 4, 0, 0]);
    let value = lab.begin("lab", &id).unwrap();
    lab.encrypt(&more_to_encrypt(&id, &value, b"more", false))
        .unwrap();
    assert_eq!(counters(&lab, &id), [0, 3, 4, 0, 0]);
    lab.encrypt(&more_to_encrypt(&id, &value, b"more", true))
        .unwrap();
    assert_eq!(counters(&lab, &id), [0, 3, 5, 0, 0]);
    // The backend refuses it, or the server does.
    let refused = Cut::Refused(ErrorKind::Unavailable);
    lab.cuts.next("crypt", refused);
    lab.encrypt(&encrypt(&id, CLEAR)).unwrap_err();
    lab.encrypt(&encrypt(&id, &[0; 2000])).unwrap_err();
    assert_eq!(counters(&lab, &id), [0, 3, 5, 0, 0]);

    // At once, and none is lost.
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| lab.encrypt(&encrypt(&id, b"1")).unwrap());
        }
    });
    assert_eq!(counters(&lab, &id), [0, 3, 13, 0, 0]);

    // A client cannot say how many, nor search by them yet.
    let version = Version::V3_0;
    let set = Change::Set(Attribute::EncryptCounter(0)).item(version, Some(&id));
    let refused = lab.one("lab", version, set).unwrap_err();
    assert_eq!(refused, ResultReason::ReadOnlyAttribute);
    let sought = lab.locate_as(
        "lab",
        Version::V3_0,
        &locate_request(vec![Attribute::EncryptCounter(13)]),
    );
    assert_eq!(sought.unwrap_err(), ResultReason::FeatureNotSupported);
}

/// A key takes its counters with it to another server, and the one that takes
/// its place begins from its own.
#[test]
fn the_counters_go_with_an_import_and_not_to_the_key_that_replaces_it() {
    let lab = lab();
    let import = |uses: i64| {
        let mut said = key_attributes();
        said.push(Attribute::ActivationDate(1));
        said.push(Attribute::EncryptCounter(uses));
        lab.import(Version::V3_0, &importing("one", &aes(1), said, Some(true)))
    };
    import(5).unwrap();
    lab.encrypt(&encrypt("one", CLEAR)).unwrap();
    assert_eq!(counters(&lab, "one"), [0, 0, 6, 0, 0]);
    let out = lab.export_as("lab", Version::V3_0, "one").unwrap();
    assert!(out.attributes.contains(&Attribute::EncryptCounter(6)));
    assert_eq!(import(-1), Err(ResultReason::InvalidAttributeValue));
    import(2).unwrap();
    assert_eq!(counters(&lab, "one"), [0, 0, 2, 0, 0]);
}

/// A counter is saved with the line of the use, or neither is: after a cut it
/// says what the audit trail does, and never less than before.
#[test]
fn a_cut_leaves_the_counter_and_the_audit_trail_with_the_same_uses() {
    let lab = lab();
    let id = lab.key(vec![]);
    let mut before = 0;
    // The look at the key, the line, the count, the commit; and none.
    for write in 1..=5 {
        for unheard in [false, true] {
            match unheard {
                true => lab.store.lose_the_answer_at(write),
                false => lab.store.fail_at(write),
            }
            let told = lab.encrypt(&encrypt(&id, CLEAR));
            lab.store.fail_at(0);
            let lines = lab.audit();
            let done = lines
                .iter()
                .filter(|line| line.1 == "Encrypt" && line.3 == "success");
            let [_, _, counted, ..] = counters(&lab, &id);
            assert_eq!(counted, done.count() as i64, "{write}");
            assert!(counted >= before + i64::from(told.is_ok()), "{write}");
            before = counted;
        }
    }
    assert_eq!(before, 3);
}

/// The numbers of decision 0078: how many times a second one key encrypts,
/// for one client and for sixteen at once.
///
///     cargo test --release -p kmipkit-server-core --test crypt -- --ignored --nocapture
#[test]
#[ignore = "it measures, and takes half a minute"]
fn how_many_times_a_second_one_key_encrypts() {
    let lab = lab();
    let id = lab.key(vec![]);
    let time = std::time::Duration::from_secs(4);
    for clients in [1, 16, 1, 16, 1, 16] {
        let until = std::time::Instant::now() + time;
        let done: usize = std::thread::scope(|scope| {
            let uses = || {
                let mut done = 0;
                while std::time::Instant::now() < until {
                    lab.encrypt(&encrypt(&id, CLEAR)).unwrap();
                    done += 1;
                }
                done
            };
            let clients: Vec<_> = (0..clients).map(|_| scope.spawn(uses)).collect();
            clients.into_iter().map(|one| one.join().unwrap()).sum()
        });
        println!(
            "{clients} at once: {} a second",
            done as u64 / time.as_secs()
        );
    }
}

/// A backend that always chooses the IV is not asked to take another, and the
/// client is told before anything is encrypted.
#[test]
fn an_iv_that_the_backend_would_not_take_is_refused() {
    let lab = Lab::declaring(|it| {
        it.keeps.clear();
        it.makes_iv = vec![BlockCipherMode::Gcm.into()];
    });
    let id = lab.create_with(V, vec![Attribute::ActivationDate(now() - 100)]);
    let id = id.unwrap();
    for version in VERSIONS {
        let mut asked = encrypt(&id, CLEAR);
        asked.iv_counter_nonce = Some(vec![7; 12]);
        let refused = lab.encrypt_as("lab", version, &asked).unwrap_err();
        assert_eq!(refused, ResultReason::UnsupportedCryptographicParameters);
        asked.iv_counter_nonce = None;
        let made = lab.encrypt_as("lab", version, &asked).unwrap();
        assert_eq!(made.iv_counter_nonce.as_ref().map(Vec::len), Some(12));
        let clear = lab.decrypt_as("lab", version, &decrypt(&id, &made));
        assert_eq!(clear.unwrap().data.unwrap().to_vec(), CLEAR);
    }
}

/// What is encrypted at the limit of the backend decrypts, though the request
/// has an IV and a tag more; and a call may have a limit of its own.
#[test]
fn what_is_encrypted_at_the_limit_of_the_backend_decrypts() {
    let lab = Lab::declaring(|it| {
        it.keeps.clear();
        it.max_message_bytes = 4096;
        it.limits = vec![(Call::Crypt, 1000)];
    });
    let id = lab.create_with(V, vec![Attribute::ActivationDate(now() - 100)]);
    let id = id.unwrap();
    let mut asked = encrypt(&id, &[5; 990]);
    asked.authenticated_encryption_additional_data = Some(vec![1; 10]);
    let made = lab.encrypt(&asked).unwrap();
    let mut back = decrypt(&id, &made);
    back.authenticated_encryption_additional_data = Some(vec![1; 10]);
    let clear = lab.decrypt(&back).unwrap();
    assert_eq!(clear.data.unwrap().to_vec(), [5; 990]);
    asked.data = Some(vec![5; 991].into());
    let refused = lab.encrypt(&asked).unwrap_err();
    assert_eq!(refused, ResultReason::ServerLimitExceeded);
}

/// What a refusal of the backend says is what whoever asked has to change.
#[test]
fn a_mode_or_a_length_that_lacks_or_is_not_taken_is_said() {
    let lab = lab();
    let says = |version, item: RequestBatchItem| {
        let response = lab.ask_as("lab", &RequestMessage::new(version, vec![item]));
        let item = &response.batch_items[0];
        (item.result_reason, item.result_message.clone().unwrap())
    };
    let key = lab.key(vec![]);
    let silent = EncryptRequest {
        cryptographic_parameters: None,
        ..encrypt(&key, CLEAR)
    };
    for version in VERSIONS {
        let item = RequestBatchItem::new(Operation::Encrypt, silent.encode(version).unwrap());
        let (_, why) = says(version, item);
        assert_eq!(
            why,
            "a Block Cipher Mode is needed: neither the request nor the key has one"
        );
        let attributes = vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(64),
            Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT),
        ];
        let (_, why) = says(version, create_with(version, attributes));
        assert_eq!(
            why,
            "the backend has keys of AES, and takes none of 64 bits"
        );
    }
}
