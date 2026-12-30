//! *Sign* and *Signature Verify* through the door, on a real catalogue and
//! the fake backend, which signs with SHA-256: which key may be used, what
//! each refusal is called, long data, and what is written of it. How the
//! parameters are read is tested in the module (`core::signing`), and the
//! algorithms in the plugin.

use kmipkit::protocol::attributes::{
    CryptographicDomainParameters, CryptographicParameters, UsageLimits,
};
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateKeyPairResponse, SignRequest, SignResponse, SignatureVerifyRequest,
    SignatureVerifyResponse,
};
use kmipkit::spec::{HashingAlgorithm, RecommendedCurve, UsageLimitsUnit, ValidityIndicator};

mod lab;
use kmipkit_plugin_fake::Fault;
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
/// Something to look for where it must not be.
const DATA: &[u8] = b"what nobody else may read";

/// A backend that keeps no state: a key is made with its dates.
fn lab() -> Lab {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let plugin = FakePlugin::new().with_capabilities(capabilities);
    Lab::with(plugin, Settings::default())
}

fn sha256() -> CryptographicParameters {
    CryptographicParameters {
        hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        ..CryptographicParameters::default()
    }
}

fn named(id: &str) -> Option<Identifier> {
    Some(Identifier::Id(id.to_owned()))
}

fn sign(id: &str, data: &[u8]) -> SignRequest {
    SignRequest {
        unique_identifier: named(id),
        cryptographic_parameters: Some(sha256()),
        data: Some(data.to_vec().into()),
        ..SignRequest::default()
    }
}

fn verify(id: &str, data: &[u8], signature: &[u8]) -> SignatureVerifyRequest {
    SignatureVerifyRequest {
        unique_identifier: named(id),
        cryptographic_parameters: Some(sha256()),
        data: Some(data.to_vec().into()),
        signature_data: Some(signature.to_vec()),
        ..SignatureVerifyRequest::default()
    }
}

/// A request with no parameters, which goes on with long data.
fn more_to_sign(id: &str, value: &Option<Vec<u8>>, data: &[u8], last: bool) -> SignRequest {
    SignRequest {
        cryptographic_parameters: None,
        correlation_value: value.clone(),
        final_indicator: last.then_some(true),
        ..sign(id, data)
    }
}

fn more_to_verify(
    id: &str,
    value: &Option<Vec<u8>>,
    data: &[u8],
    signature: Option<&[u8]>,
    last: bool,
) -> SignatureVerifyRequest {
    SignatureVerifyRequest {
        cryptographic_parameters: None,
        signature_data: signature.map(<[u8]>::to_vec),
        correlation_value: value.clone(),
        final_indicator: last.then_some(true),
        ..verify(id, data, &[])
    }
}

/// A key pair: the identifiers of its two objects.
struct Pair {
    private: String,
    public: String,
}

impl Lab {
    fn sign_as(
        &self,
        client: &str,
        version: Version,
        request: &SignRequest,
    ) -> Answer<SignResponse> {
        let item = RequestBatchItem::new(Operation::Sign, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        Ok(SignResponse::decode(&fields, version).unwrap())
    }

    fn sign(&self, request: &SignRequest) -> Answer<SignResponse> {
        self.sign_as("lab", V, request)
    }

    fn verify_as(
        &self,
        client: &str,
        version: Version,
        request: &SignatureVerifyRequest,
    ) -> Answer<SignatureVerifyResponse> {
        let payload = request.encode(version).unwrap();
        let item = RequestBatchItem::new(Operation::SignatureVerify, payload);
        let fields = self.one(client, version, item)?;
        Ok(SignatureVerifyResponse::decode(&fields, version).unwrap())
    }

    fn verify(&self, request: &SignatureVerifyRequest) -> Answer<SignatureVerifyResponse> {
        self.verify_as("lab", V, request)
    }

    /// Whether a signature is right.
    fn is_valid(&self, request: &SignatureVerifyRequest) -> bool {
        self.is_valid_as("lab", request)
    }

    fn is_valid_as(&self, client: &str, request: &SignatureVerifyRequest) -> bool {
        let answer = self.verify_as(client, V, request).unwrap();
        assert_eq!(answer.correlation_value, None);
        answer.validity_indicator.unwrap() == ValidityIndicator::Valid
    }

    /// An active pair on P-256 of a client, with these attributes too in
    /// both keys.
    fn pair_as(&self, client: &str, more: Vec<Attribute>) -> Pair {
        // Each key has the bit of the other too, so that what refuses is
        // the type of the object.
        let usage = CryptographicUsageMask::SIGN | CryptographicUsageMask::VERIFY;
        self.pair_for(client, usage, more)
    }

    fn pair_for(&self, client: &str, usage: CryptographicUsageMask, more: Vec<Attribute>) -> Pair {
        let curve = CryptographicDomainParameters::curve(RecommendedCurve::P256);
        let mut common = vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ec.into()),
            Attribute::CryptographicDomainParameters(curve),
            Attribute::ActivationDate(now() - 100),
        ];
        common.extend(more);
        let usage = Some(vec![Attribute::CryptographicUsageMask(usage)]);
        let request = CreateKeyPairRequest {
            common_attributes: Some(common),
            private_key_attributes: usage.clone(),
            public_key_attributes: usage,
            ..CreateKeyPairRequest::default()
        };
        let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
        let made = self.one(client, V, item).unwrap();
        let made = CreateKeyPairResponse::decode(&made, V).unwrap();
        let id = |identifier| match identifier {
            Identifier::Id(id) => id,
            other => panic!("not an identifier: {other:?}"),
        };
        Pair {
            private: id(made.private_key_unique_identifier),
            public: id(made.public_key_unique_identifier),
        }
    }

    fn pair(&self) -> Pair {
        self.pair_as("lab", vec![])
    }

    fn leave_active(&self, client: &str, id: &str, state: State) {
        let reason = match state {
            State::Deactivated => RevocationReasonCode::Superseded,
            _ => RevocationReasonCode::KeyCompromise,
        };
        self.revoke_as(client, V, id, Some(reason), None).unwrap();
    }
}

#[test]
fn what_is_signed_is_verified_in_every_version() {
    let lab = lab();
    let pair = lab.pair();
    for version in VERSIONS {
        let signed = lab.sign_as("lab", version, &sign(&pair.private, DATA));
        let signed = signed.unwrap();
        assert_eq!(signed.unique_identifier, named(&pair.private));
        assert_eq!(signed.correlation_value, None);
        let signature = signed.signature_data.unwrap();

        let said = |request: &SignatureVerifyRequest| {
            let answer = lab.verify_as("lab", version, request).unwrap();
            assert_eq!(answer.unique_identifier, named(&pair.public));
            answer.validity_indicator.unwrap().known().unwrap()
        };
        let right = verify(&pair.public, DATA, &signature);
        assert_eq!(said(&right), ValidityIndicator::Valid);
        // What is not its signature is an answer, and not an error.
        let mut wrong = signature.clone();
        *wrong.last_mut().unwrap() ^= 1;
        for wrong in [
            verify(&pair.public, b"another", &signature),
            verify(&pair.public, DATA, &wrong),
            verify(&pair.public, DATA, b"noise"),
        ] {
            assert_eq!(said(&wrong), ValidityIndicator::Invalid);
        }

        // The digest instead of the data: the same signature.
        let digest = openssl::sha::sha256(DATA).to_vec();
        let of_the_digest = SignRequest {
            data: None,
            digested_data: Some(digest.clone()),
            ..sign(&pair.private, b"")
        };
        let signed = lab.sign_as("lab", version, &of_the_digest).unwrap();
        let signature = signed.signature_data.unwrap();
        assert_eq!(
            said(&verify(&pair.public, DATA, &signature)),
            ValidityIndicator::Valid
        );
        let by_digest = SignatureVerifyRequest {
            data: None,
            digested_data: Some(digest),
            ..verify(&pair.public, b"", &signature)
        };
        assert_eq!(said(&by_digest), ValidityIndicator::Valid);
    }
    lab.settled();
}

/// Ed25519 hashes by itself and says so with nothing: what would change that is refused.
#[test]
fn ed25519_signs_whole_data_and_takes_no_hash() {
    let lab = lab();
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let block = |format, bytes| {
        kmipkit::protocol::objects::KeyBlock::new(format, bytes)
            .cryptographic_algorithm(CryptographicAlgorithm::Ed25519)
            .cryptographic_length(256)
    };
    let own = |mask| {
        let come = Attribute::ActivationDate(lab::makings::COME);
        vec![Attribute::CryptographicUsageMask(mask), come]
    };
    let private = block(KeyFormatType::Pkcs8, key.private_key_to_pkcs8().unwrap());
    let private = ManagedObject::PrivateKey(private);
    let private = lab.register(V, &private, own(CryptographicUsageMask::SIGN));
    let private = private.unwrap();
    let public = block(KeyFormatType::X509, key.public_key_to_der().unwrap());
    let public = ManagedObject::PublicKey(public);
    let public = lab.register(V, &public, own(CryptographicUsageMask::VERIFY));
    let public = public.unwrap();
    let bare = CryptographicParameters::default();
    let named =
        CryptographicParameters::new().cryptographic_algorithm(CryptographicAlgorithm::Ed25519);
    for version in VERSIONS {
        for how in [&bare, &named] {
            let request = SignRequest {
                cryptographic_parameters: Some(how.clone()),
                ..sign(&private, DATA)
            };
            let signed = lab.sign_as("lab", version, &request).unwrap();
            let signature = signed.signature_data.unwrap();
            let mut outside = openssl::sign::Verifier::new_without_digest(&key).unwrap();
            assert!(outside.verify_oneshot(&signature, DATA).unwrap());
            for (data, valid) in [
                (DATA, ValidityIndicator::Valid),
                (b"another", ValidityIndicator::Invalid),
            ] {
                let request = SignatureVerifyRequest {
                    cryptographic_parameters: Some(how.clone()),
                    ..verify(&public, data, &signature)
                };
                let said = lab.verify_as("lab", version, &request).unwrap();
                assert_eq!(said.validity_indicator, Some(valid.into()));
            }
        }
        let refused = |request: &SignRequest| lab.sign_as("lab", version, request).map(drop);
        let bad = Err(ResultReason::BadCryptographicParameters);
        assert_eq!(refused(&sign(&private, DATA)), bad);
        let digest = SignRequest {
            cryptographic_parameters: Some(bare.clone()),
            data: None,
            digested_data: Some(vec![7; 64]),
            ..sign(&private, b"")
        };
        assert!(refused(&digest).is_err());
        let first = SignRequest {
            init_indicator: Some(true),
            cryptographic_parameters: Some(bare.clone()),
            ..sign(&private, DATA)
        };
        assert!(refused(&first).is_err());
    }
    lab.settled();
}

#[test]
fn the_parameters_are_those_of_the_request_or_else_those_of_the_key() {
    let lab = lab();
    let none = |id: &str| SignRequest {
        cryptographic_parameters: None,
        ..sign(id, DATA)
    };
    // KMIP 2.1, section 6.1.55: none in either, and "Operation Failed".
    let pair = lab.pair();
    let refused = lab.sign(&none(&pair.private)).unwrap_err();
    assert_eq!(refused, ResultReason::BadCryptographicParameters);

    let pair = lab.pair_as("lab", vec![Attribute::CryptographicParameters(sha256())]);
    let signature = lab.sign(&none(&pair.private)).unwrap().signature_data;
    let signature = signature.unwrap();
    assert!(lab.is_valid(&verify(&pair.public, DATA, &signature)));
    // The backend has no SHA-512: that of the request is what was asked.
    let other = SignRequest {
        cryptographic_parameters: Some(CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::Sha512.into()),
            ..CryptographicParameters::default()
        }),
        ..none(&pair.private)
    };
    let refused = lab.sign(&other).unwrap_err();
    assert_eq!(refused, ResultReason::UnsupportedCryptographicParameters);
}

/// The core looks at the length of a digest itself: this backend signs any.
#[test]
fn a_digest_of_another_length_than_its_hash_does_not_reach_the_backend() {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let plugin = FakePlugin::new()
        .with_capabilities(capabilities)
        .with_fault(Fault::SignsAnyDigest);
    let lab = Lab::with(plugin, Settings::default());
    let pair = lab.pair();
    for bytes in [0, 20, 33] {
        let short = SignRequest {
            data: None,
            digested_data: Some(vec![1; bytes]),
            ..sign(&pair.private, b"")
        };
        let refused = lab.sign(&short).unwrap_err();
        assert_eq!(refused, ResultReason::BadCryptographicParameters);
        let short = SignatureVerifyRequest {
            data: None,
            digested_data: Some(vec![1; bytes]),
            ..verify(&pair.public, b"", b"any")
        };
        let refused = lab.verify(&short).unwrap_err();
        assert_eq!(refused, ResultReason::BadCryptographicParameters);
    }
    lab.settled();
}

/// The type of the object, its state, its dates, its mask, and whose it is.
#[test]
fn a_key_signs_and_verifies_when_the_rules_of_every_use_allow_it() {
    use ResultReason as R;
    let lab = lab();
    let pair = lab.pair();
    let signed = |id: &str| lab.sign(&sign(id, DATA)).map(|made| made.signature_data);
    let verified = |id: &str, signature: &[u8]| {
        let answer = lab.verify(&verify(id, DATA, signature))?;
        Ok::<_, R>(answer.validity_indicator.unwrap() == ValidityIndicator::Valid)
    };
    let signature = signed(&pair.private).unwrap().unwrap();

    // Each with the key of the other, and with a symmetric one.
    let symmetric = lab
        .create_with(V, vec![Attribute::ActivationDate(now() - 100)])
        .unwrap();
    for id in [&pair.public, &symmetric] {
        assert_eq!(signed(id), Err(R::InvalidObjectType));
    }
    for id in [&pair.private, &symmetric] {
        assert_eq!(verified(id, &signature), Err(R::InvalidObjectType));
    }
    // That of another client is not there.
    let refused = lab.sign_as("other", V, &sign(&pair.private, DATA));
    assert_eq!(refused.unwrap_err(), signed("nothing").unwrap_err());

    // The mask: each key with the bit of the other alone.
    let masks = R::IncompatibleCryptographicUsageMask;
    let verifies = lab.pair_for("lab", CryptographicUsageMask::VERIFY, vec![]);
    assert_eq!(signed(&verifies.private), Err(masks));
    let signs = lab.pair_for("lab", CryptographicUsageMask::SIGN, vec![]);
    let of_its_own = signed(&signs.private).unwrap().unwrap();
    assert_eq!(verified(&signs.public, &of_its_own), Err(masks));

    // The dates: the last of protecting has passed, and the first of
    // processing has not come.
    let dated = lab.pair();
    let stop = Change::Add(Attribute::ProtectStopDate(now() - 10));
    lab.change(&dated.private, stop).unwrap();
    assert_eq!(signed(&dated.private), Err(R::WrongKeyLifecycleState));
    let start = Change::Add(Attribute::ProcessStartDate(now() + 1000));
    lab.change(&dated.public, start).unwrap();
    let refused = verified(&dated.public, &signature);
    assert_eq!(refused, Err(R::WrongKeyLifecycleState));

    // The state, and its special permission, which only processes
    // (decision 0028).
    for state in [State::Deactivated, State::Compromised] {
        let trusted = format!("{state:?}");
        let pair = lab.pair_as(&trusted, vec![]);
        let made = lab.sign_as(&trusted, V, &sign(&pair.private, DATA));
        let signature = made.unwrap().signature_data.unwrap();
        lab.leave_active(&trusted, &pair.private, state);
        lab.leave_active(&trusted, &pair.public, state);
        let refused = lab.sign_as(&trusted, V, &sign(&pair.private, DATA));
        assert_eq!(refused.unwrap_err(), R::WrongKeyLifecycleState);
        let request = verify(&pair.public, DATA, &signature);
        assert!(lab.is_valid_as(&trusted, &request));

        let pair = lab.pair();
        let signature = signed(&pair.private).unwrap().unwrap();
        lab.leave_active("lab", &pair.public, state);
        let refused = verified(&pair.public, &signature);
        assert_eq!(refused, Err(R::WrongKeyLifecycleState));
        // KMIP 2.0 has another name for it.
        let request = verify(&pair.public, DATA, &signature);
        let refused = lab.verify_as("lab", Version::V2_0, &request);
        assert_eq!(refused.unwrap_err(), R::PermissionDenied);
    }
    lab.settled();
}

#[test]
fn a_request_that_is_not_whole_is_refused_and_says_what_it_lacks() {
    use ResultReason as R;
    let lab = lab();
    let pair = lab.pair();
    let digest = Some(vec![1; 32]);
    let base = sign(&pair.private, DATA);
    for (request, reason) in [
        (
            SignRequest {
                data: None,
                ..base.clone()
            },
            R::InvalidMessage,
        ),
        (
            SignRequest {
                digested_data: digest.clone(),
                ..base.clone()
            },
            R::InvalidField,
        ),
        (
            SignRequest {
                data: None,
                digested_data: digest.clone(),
                init_indicator: Some(true),
                ..base.clone()
            },
            R::InvalidField,
        ),
        // A digest that is not one of its hash.
        (
            SignRequest {
                data: None,
                digested_data: Some(vec![1; 20]),
                ..base.clone()
            },
            R::BadCryptographicParameters,
        ),
        (
            SignRequest {
                final_indicator: Some(true),
                ..base.clone()
            },
            R::InvalidField,
        ),
    ] {
        assert_eq!(lab.sign(&request).unwrap_err(), reason);
    }
    let no_signature = SignatureVerifyRequest {
        signature_data: None,
        ..verify(&pair.public, DATA, &[])
    };
    let refused = lab.verify(&no_signature).unwrap_err();
    assert_eq!(refused, R::InvalidMessage);
}

#[test]
fn long_data_is_signed_and_verified_in_several_requests() {
    let lab = lab();
    let pair = lab.pair();
    let id = &pair.private;
    let begin = |data: &[u8]| {
        let request = SignRequest {
            init_indicator: Some(true),
            ..sign(id, data)
        };
        let begun = lab.sign(&request).unwrap();
        assert_eq!(begun.signature_data, None);
        begun.correlation_value
    };
    let value = begin(b"first ");
    assert_eq!(value.as_ref().unwrap().len(), 16);
    let middle = lab.sign(&more_to_sign(id, &value, b"second ", false));
    let middle = middle.unwrap();
    assert_eq!(middle.correlation_value, value);
    assert_eq!(middle.signature_data, None);
    // The parameters may be said again, and not others.
    let mut last = more_to_sign(id, &value, b"third", true);
    last.cryptographic_parameters = Some(CryptographicParameters {
        hashing_algorithm: Some(HashingAlgorithm::Sha512.into()),
        ..CryptographicParameters::default()
    });
    assert_eq!(lab.sign(&last).unwrap_err(), ResultReason::InvalidField);
    let value = begin(b"first ");
    last.correlation_value = value.clone();
    last.data = Some(b"second third".to_vec().into());
    last.cryptographic_parameters = Some(sha256());
    let last = lab.sign(&last).unwrap();
    assert_eq!(last.correlation_value, None);
    let signature = last.signature_data.unwrap();
    let whole = b"first second third";
    assert!(lab.is_valid(&verify(&pair.public, whole, &signature)));

    // The signature comes with the first request, with the one in between
    // or with the last, and once.
    let id = &pair.public;
    let mut wrong = signature.clone();
    *wrong.last_mut().unwrap() ^= 1;
    for (signature, right) in [(&signature, true), (&wrong, false)] {
        for at in 0..3 {
            let of = |piece| (piece == at).then_some(signature.as_slice());
            let first = SignatureVerifyRequest {
                cryptographic_parameters: Some(sha256()),
                init_indicator: Some(true),
                ..more_to_verify(id, &None, b"first ", of(0), false)
            };
            let begun = lab.verify(&first).unwrap();
            assert_eq!(begun.validity_indicator, None);
            let value = begun.correlation_value;
            let next = more_to_verify(id, &value, b"second ", of(1), false);
            assert_eq!(lab.verify(&next).unwrap().validity_indicator, None);
            let last = more_to_verify(id, &value, b"third", of(2), true);
            assert_eq!(lab.is_valid(&last), right, "in request {at}");
            // It is over.
            let after = lab.verify(&last).unwrap_err();
            assert_eq!(after, ResultReason::InvalidCorrelationValue);
        }
    }
    for (first, last, reason) in [
        (None, None, ResultReason::InvalidMessage),
        (
            Some(&signature),
            Some(&signature),
            ResultReason::InvalidField,
        ),
    ] {
        let first = SignatureVerifyRequest {
            cryptographic_parameters: Some(sha256()),
            init_indicator: Some(true),
            ..more_to_verify(id, &None, b"first ", first.map(Vec::as_slice), false)
        };
        let value = lab.verify(&first).unwrap().correlation_value;
        let last = more_to_verify(id, &value, b"", last.map(Vec::as_slice), true);
        assert_eq!(lab.verify(&last).unwrap_err(), reason);
    }

    // What begins as one use is not gone on with as another.
    let value = begin(b"first ");
    let refused = lab.verify(&more_to_verify(id, &value, b"", Some(b"x"), true));
    assert_eq!(refused.unwrap_err(), ResultReason::InvalidCorrelationValue);
}

/// A signature takes of the *Usage Limits*, as what protects does, and
/// verifying does not (KMIP 2.1, section 4.65).
#[test]
fn only_a_signature_takes_of_the_usage_limits() {
    let lab = lab();
    let limits = Attribute::UsageLimits(UsageLimits {
        total: 2,
        count: None,
        unit: UsageLimitsUnit::Object.into(),
    });
    let pair = lab.pair_as("lab", vec![limits]);
    let mut signature = Vec::new();
    for _ in 0..2 {
        let made = lab.sign(&sign(&pair.private, DATA)).unwrap();
        signature = made.signature_data.unwrap();
    }
    let refused = lab.sign(&sign(&pair.private, DATA)).unwrap_err();
    assert_eq!(refused, ResultReason::PermissionDenied);
    for _ in 0..3 {
        assert!(lab.is_valid(&verify(&pair.public, DATA, &signature)));
    }
    // Counted all the same (KMIP 3.0, section 4.13), each key its uses.
    let private = lab.attributes(Version::V3_0, &pair.private);
    let public = lab.attributes(Version::V3_0, &pair.public);
    assert!(private.contains(&Attribute::SignCounter(2)));
    assert!(private.contains(&Attribute::SignatureVerifyCounter(0)));
    assert!(public.contains(&Attribute::SignCounter(0)));
    assert!(public.contains(&Attribute::SignatureVerifyCounter(3)));
}

#[test]
fn a_use_has_its_line_and_no_line_says_what_was_signed() {
    let lab = lab();
    let pair = lab.pair();
    let made = lab.sign(&sign(&pair.private, DATA)).unwrap();
    let signature = made.signature_data.unwrap();
    lab.verify(&verify(&pair.public, DATA, &signature)).unwrap();
    lab.verify(&verify(&pair.public, DATA, b"noise")).unwrap();
    lab.cuts.next("sign", Cut::Refused(ErrorKind::Unavailable));
    let refused = lab.sign(&sign(&pair.private, DATA)).unwrap_err();
    assert_eq!(refused, ResultReason::GeneralFailure);

    let lines = lab.texts(
        "SELECT operation, object_id, outcome FROM audit \
         WHERE operation IN ('Sign', 'Signature Verify') ORDER BY seq",
    );
    let line = |operation: &str, id: &str, outcome: &str| {
        [operation, id, outcome]
            .map(|text| Some(text.to_owned()))
            .to_vec()
    };
    let expected = [
        line("Sign", &pair.private, "success"),
        line("Signature Verify", &pair.public, "success"),
        line("Signature Verify", &pair.public, "success"),
        line("Sign", &pair.private, "failed: GeneralFailure"),
    ];
    assert_eq!(lines, expected);

    // And what cannot be written is not answered.
    // The first write is the look at the key; these are its two lines.
    for at in [2, 3] {
        lab.store.fail_at(at);
        let refused = lab.sign(&sign(&pair.private, DATA)).unwrap_err();
        assert_eq!(refused, ResultReason::GeneralFailure, "{at}");
    }
    lab.settled();
}

#[test]
fn a_backend_that_does_not_sign_does_not_offer_it() {
    let lab = Lab::declaring(|all| all.supports.retain(|one| one.call != Call::Sign));
    assert!(!lab.core.list().contains(&Operation::Sign));
    assert!(lab.core.list().contains(&Operation::SignatureVerify));
    let refused = lab.sign(&sign("any", DATA)).unwrap_err();
    assert_eq!(refused, ResultReason::OperationNotSupported);
}
