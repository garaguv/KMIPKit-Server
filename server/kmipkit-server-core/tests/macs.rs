//! *MAC* and *MAC Verify* through the door, on a real catalogue and the
//! fake backend, which makes HMAC-SHA256, a CMAC and two of ISO 9797-1: which key may be used, what each
//! refusal is called, long data, and what is written of it.

use kmipkit::protocol::attributes::{CryptographicParameters, UsageLimits};
use kmipkit::protocol::objects::KeyBlock;
use kmipkit::protocol::operations::{MacRequest, MacResponse, MacVerifyRequest, MacVerifyResponse};
use kmipkit::spec::{BlockCipherMode, KeyRoleType, UsageLimitsUnit, ValidityIndicator};

mod lab;
use lab::makings::COME;
use lab::wrapping::{made_with, text};
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
const DATA: &[u8] = b"what nobody else may read";

/// A backend that keeps no state: a key is made with its dates.
fn lab() -> Lab {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let plugin = FakePlugin::new().with_capabilities(capabilities);
    Lab::with(plugin, Settings::default())
}

fn hmac(algorithm: CryptographicAlgorithm) -> CryptographicParameters {
    CryptographicParameters::new().cryptographic_algorithm(algorithm)
}

fn mac(id: &str, data: &[u8]) -> MacRequest {
    MacRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        cryptographic_parameters: Some(hmac(CryptographicAlgorithm::HmacSha256)),
        data: Some(data.to_vec().into()),
        ..MacRequest::default()
    }
}

fn verify(id: &str, data: &[u8], mac: &[u8]) -> MacVerifyRequest {
    MacVerifyRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        cryptographic_parameters: Some(hmac(CryptographicAlgorithm::HmacSha256)),
        data: Some(data.to_vec().into()),
        mac_data: Some(mac.to_vec()),
        ..MacVerifyRequest::default()
    }
}

impl Lab {
    fn mac_as(&self, client: &str, version: Version, request: &MacRequest) -> Answer<MacResponse> {
        let item = RequestBatchItem::new(Operation::Mac, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        Ok(MacResponse::decode(&fields, version).unwrap())
    }

    /// The MAC that is made.
    fn mac(&self, request: &MacRequest) -> Answer<Vec<u8>> {
        let answer = self.mac_as("lab", V, request)?;
        Ok(answer.mac_data.unwrap())
    }

    fn verify_as(
        &self,
        client: &str,
        version: Version,
        request: &MacVerifyRequest,
    ) -> Answer<MacVerifyResponse> {
        let item = RequestBatchItem::new(Operation::MacVerify, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        Ok(MacVerifyResponse::decode(&fields, version).unwrap())
    }

    /// Whether a MAC is right.
    fn verify(&self, request: &MacVerifyRequest) -> Answer<bool> {
        let answer = self.verify_as("lab", V, request)?;
        Ok(answer.validity_indicator.unwrap() == ValidityIndicator::Valid)
    }

    /// An active key of AES of a client, for MACs.
    fn key_as(&self, client: &str, more: Vec<Attribute>) -> String {
        let usage = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
        let mut attributes = vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(256),
            Attribute::CryptographicUsageMask(usage),
            Attribute::ActivationDate(now() - 100),
        ];
        attributes.extend(more);
        let made = self.one(client, V, create_with(V, attributes)).unwrap();
        match CreateResponse::decode(&made, V).unwrap().unique_identifier {
            Identifier::Id(id) => id,
            other => panic!("not an identifier: {other:?}"),
        }
    }

    fn key(&self) -> String {
        self.key_as("lab", vec![])
    }
}

#[test]
fn a_mac_that_is_made_verifies_and_another_is_invalid_in_every_version() {
    let lab = lab();
    let id = lab.key();
    for version in VERSIONS {
        let made = lab.mac_as("lab", version, &mac(&id, DATA)).unwrap();
        assert_eq!(made.unique_identifier, Some(Identifier::Id(id.clone())));
        assert_eq!(made.correlation_value, None);
        let made = made.mac_data.unwrap();
        assert_eq!(made.len(), 32);
        let mut wrong = made.clone();
        wrong[0] ^= 1;
        for (request, expected) in [
            (verify(&id, DATA, &made), ValidityIndicator::Valid),
            (verify(&id, b"another", &made), ValidityIndicator::Invalid),
            (verify(&id, DATA, &wrong), ValidityIndicator::Invalid),
            (verify(&id, DATA, &made[..16]), ValidityIndicator::Invalid),
        ] {
            let answer = lab.verify_as("lab", version, &request).unwrap();
            assert_eq!(answer.unique_identifier, Some(Identifier::Id(id.clone())));
            assert_eq!(answer.validity_indicator, Some(expected.into()));
        }
    }

    // The parameters of the key, when the request has none.
    let parameters = Attribute::CryptographicParameters(hmac(CryptographicAlgorithm::HmacSha256));
    let id = lab.key_as("lab", vec![parameters]);
    let none = MacRequest {
        cryptographic_parameters: None,
        ..mac(&id, DATA)
    };
    let made = lab.mac(&none).unwrap();
    assert_eq!(lab.verify(&verify(&id, DATA, &made)), Ok(true));
    lab.settled();
}

#[test]
fn a_mac_is_refused_with_its_reason() {
    use ResultReason as R;
    let lab = lab();
    let id = lab.key();
    let made = lab.mac(&mac(&id, DATA)).unwrap();
    let no_mask = lab
        .create_with(V, vec![Attribute::ActivationDate(now() - 100)])
        .unwrap();
    assert_eq!(
        lab.mac(&mac(&no_mask, DATA)),
        Err(R::IncompatibleCryptographicUsageMask)
    );
    assert_eq!(
        lab.verify(&verify(&no_mask, DATA, &made)),
        Err(R::IncompatibleCryptographicUsageMask)
    );
    let theirs = lab.mac_as("other", V, &mac(&id, DATA)).unwrap_err();
    assert_eq!(theirs, lab.mac(&mac("nothing", DATA)).unwrap_err());

    let base = mac(&id, DATA);
    let with = |parameters| MacRequest {
        cryptographic_parameters: parameters,
        ..base.clone()
    };
    for (request, reason) in [
        (with(None), R::BadCryptographicParameters),
        (
            with(Some(hmac(CryptographicAlgorithm::HmacSha1))),
            R::BadCryptographicParameters,
        ),
        // The core has it, and the backend does not: the same name, for
        // *Unsupported Cryptographic Parameters* is not of this operation.
        (
            with(Some(hmac(CryptographicAlgorithm::HmacSha512))),
            R::BadCryptographicParameters,
        ),
        (
            MacRequest {
                data: None,
                ..base.clone()
            },
            R::InvalidMessage,
        ),
    ] {
        assert_eq!(lab.mac(&request), Err(reason));
    }
    let nothing = MacVerifyRequest {
        mac_data: None,
        ..verify(&id, DATA, &[])
    };
    assert_eq!(lab.verify(&nothing), Err(R::InvalidMessage));

    // A key that is not Active makes none, and verifies with a permission
    // (decision 0028).
    let trusted = "Deactivated";
    for (client, verified) in [("lab", None), (trusted, Some(true))] {
        let id = lab.key_as(client, vec![]);
        let made = lab.mac_as(client, V, &mac(&id, DATA)).unwrap();
        let made = made.mac_data.unwrap();
        let reason = Some(RevocationReasonCode::Superseded);
        lab.revoke_as(client, V, &id, reason, None).unwrap();
        let refused = lab.mac_as(client, V, &mac(&id, DATA)).unwrap_err();
        assert_eq!(refused, R::WrongKeyLifecycleState);
        let answer = lab.verify_as(client, V, &verify(&id, DATA, &made));
        let valid =
            answer.map(|answer| answer.validity_indicator.unwrap() == ValidityIndicator::Valid);
        assert_eq!(valid.ok(), verified, "{client}");
    }
    lab.settled();
}

#[test]
fn long_data_has_one_mac() {
    let lab = lab();
    let id = lab.key();
    let whole = lab.mac(&mac(&id, b"first second third")).unwrap();
    let first = MacRequest {
        init_indicator: Some(true),
        ..mac(&id, b"first ")
    };
    let begin = || {
        let begun = lab.mac_as("lab", V, &first).unwrap();
        assert_eq!(begun.mac_data, None);
        begun.correlation_value
    };
    let next = |value: &Option<Vec<u8>>, data: &[u8], last: bool| MacRequest {
        cryptographic_parameters: None,
        correlation_value: value.clone(),
        final_indicator: last.then_some(true),
        ..mac(&id, data)
    };
    let value = begin();
    let middle = lab.mac_as("lab", V, &next(&value, b"second ", false));
    assert_eq!(middle.unwrap().mac_data, None);
    assert_eq!(lab.mac(&next(&value, b"third", true)), Ok(whole.clone()));

    let mut wrong = whole.clone();
    wrong[31] ^= 1;
    for (given, right) in [(&whole, true), (&wrong, false)] {
        for at_first in [true, false] {
            let first = MacVerifyRequest {
                init_indicator: Some(true),
                mac_data: at_first.then(|| given.clone()),
                ..verify(&id, b"first ", &[])
            };
            let begun = lab.verify_as("lab", V, &first).unwrap();
            assert_eq!(begun.validity_indicator, None);
            let last = MacVerifyRequest {
                cryptographic_parameters: None,
                correlation_value: begun.correlation_value,
                final_indicator: Some(true),
                mac_data: (!at_first).then(|| given.clone()),
                ..verify(&id, b"second third", &[])
            };
            assert_eq!(lab.verify(&last), Ok(right));
        }
    }

    // **What is being verified cannot be ended as a MAC**, which would give
    // the right one to who may only verify.
    let first = MacVerifyRequest {
        init_indicator: Some(true),
        mac_data: None,
        ..verify(&id, b"first ", &[])
    };
    let begun = lab.verify_as("lab", V, &first).unwrap();
    let ended = lab.mac(&next(&begun.correlation_value, b"", true));
    assert_eq!(ended, Err(ResultReason::InvalidCorrelationValue));
    // The server said so and not the backend: the data goes on.
    let last = MacVerifyRequest {
        cryptographic_parameters: None,
        correlation_value: begun.correlation_value,
        final_indicator: Some(true),
        ..verify(&id, b"second third", &whole)
    };
    assert_eq!(lab.verify(&last), Ok(true));
}

/// As the long data of an *Encrypt* does (`crypt.rs`).
#[test]
fn a_long_mac_has_its_place_while_a_piece_is_under_way() {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    let settings = Settings {
        streams_per_client: 1,
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new().with_capabilities(capabilities), settings);
    let id = lab.key();
    let first = MacRequest {
        init_indicator: Some(true),
        ..mac(&id, DATA)
    };
    let begun = lab.mac_as("lab", V, &first).unwrap();
    let last = MacRequest {
        correlation_value: begun.correlation_value,
        final_indicator: Some(true),
        ..mac(&id, DATA)
    };
    let stop = Stop::default();
    lab.cuts.next("mac", Cut::Stopped(stop.clone()));
    let (made, another) = std::thread::scope(|scope| {
        let made = scope.spawn(|| lab.mac(&last));
        stop.wait();
        let another = lab.mac_as("lab", V, &first);
        stop.go();
        (made.join().unwrap(), another)
    });
    assert_eq!(another.unwrap_err(), ResultReason::ServerLimitExceeded);
    made.unwrap();
    lab.mac_as("lab", V, &first).unwrap();
}

#[test]
fn only_a_mac_that_is_made_takes_of_the_usage_limits_and_both_are_audited() {
    let lab = lab();
    let limits = Attribute::UsageLimits(UsageLimits {
        total: 1,
        count: None,
        unit: UsageLimitsUnit::Object.into(),
    });
    let id = lab.key_as("lab", vec![limits]);
    let made = lab.mac(&mac(&id, DATA)).unwrap();
    let refused = lab.mac(&mac(&id, DATA));
    assert_eq!(refused, Err(ResultReason::PermissionDenied));
    assert_eq!(lab.verify(&verify(&id, DATA, &made)), Ok(true));
    assert_eq!(lab.verify(&verify(&id, DATA, b"wrong")), Ok(false));
    let lines = lab.texts(
        "SELECT operation, outcome FROM audit WHERE operation IN ('MAC', 'MAC Verify') \
         AND outcome IS NOT NULL ORDER BY seq",
    );
    let line =
        |operation: &str, outcome: &str| vec![Some(operation.to_owned()), Some(outcome.to_owned())];
    let expected = [
        line("MAC", "success"),
        line("MAC", "failed: PermissionDenied"),
        line("MAC Verify", "success"),
        line("MAC Verify", "success"),
    ];
    assert_eq!(lines, expected);
}

#[test]
fn a_backend_that_makes_no_mac_does_not_offer_it() {
    let lab = Lab::declaring(|all| all.supports.retain(|one| one.call != Call::Mac));
    assert!(!lab.core.list().contains(&Operation::Mac));
    assert!(lab.core.list().contains(&Operation::MacVerify));
    let refused = lab.mac(&mac("any", DATA));
    assert_eq!(refused, Err(ResultReason::OperationNotSupported));
}

/// Each usage of a MAC is of one algorithm, and the mask has a word for all of them.
#[test]
fn a_key_makes_the_mac_that_its_key_block_says() {
    let settings = Settings {
        cbc_mac: true,
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings);
    let macs = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
    let by = |mode| CryptographicParameters::new().block_cipher_mode(mode);
    let hmac =
        CryptographicParameters::new().cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
    let (cmac, cbc) = (by(BlockCipherMode::Cmac), by(BlockCipherMode::CbcMac));
    let bad = Err(ResultReason::BadCryptographicParameters);
    for (usage, expected) in [
        ("M0", [bad, Ok(()), bad]),
        ("M1", [bad, Ok(()), bad]),
        ("M6", [Ok(()), bad, bad]),
        ("M7", [bad, bad, Ok(())]),
        // The backend makes this one with a key of 3DES.
        ("M3", [bad; 3]),
        ("M8", [bad; 3]),
        // Of the values of a card: they are no MAC of data.
        (
            "C0",
            [Err(ResultReason::IncompatibleCryptographicUsageMask); 3],
        ),
        (
            "V2",
            [Err(ResultReason::IncompatibleCryptographicUsageMask); 3],
        ),
    ] {
        let key = made_with(&lab, 256, macs, vec![text("KeyUsage", usage)]).unwrap();
        for version in Version::ALL {
            let made = [&cmac, &cbc, &hmac].map(|how| {
                let request = MacRequest {
                    unique_identifier: Some(Identifier::Id(key.clone())),
                    cryptographic_parameters: Some(how.clone()),
                    data: Some(vec![7; 32].into()),
                    ..MacRequest::default()
                };
                let item = RequestBatchItem::new(Operation::Mac, request.encode(version).unwrap());
                lab.one("lab", version, item).map(drop)
            });
            assert_eq!(made, expected, "{usage} in {version}");
        }
    }
    lab.settled();
}

/// The third algorithm of ISO 9797-1, cut to four bytes: by its role or by the key block of
/// its key, with a backend that has it and an operator that lets it.
#[test]
fn a_retail_mac_is_asked_by_its_role_or_by_its_key() {
    let settings = |cbc_mac, shortest_tag| Settings {
        cbc_mac,
        shortest_tag,
        ..Settings::default()
    };
    let key = |lab: &Lab, more: Vec<Attribute>| {
        let macs = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
        let bytes = openssl::bn::BigNum::from_hex_str("7CA110454A1A6E570131D9619DC1376E");
        let block = KeyBlock::new(KeyFormatType::Raw, bytes.unwrap().to_vec())
            .cryptographic_algorithm(CryptographicAlgorithm::TripleDes)
            .cryptographic_length(112);
        let own = vec![
            Attribute::CryptographicUsageMask(macs),
            Attribute::ActivationDate(COME),
        ];
        let object = ManagedObject::SymmetricKey(block);
        lab.register(V, &object, [own, more].concat()).unwrap()
    };
    let cbc = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::CbcMac);
    let mut third = cbc.clone();
    third.key_role_type = Some(KeyRoleType::Mac97973.into());
    // That of the tests of Bouncy Castle, `ISO9797Alg3MacTest`.
    let data = b"Hello World !!!!";
    let right = [0xF0, 0x9B, 0x85, 0x62, 0x13, 0xBA, 0xB8, 0x3B];
    let ask = |id: &str, how: &CryptographicParameters| MacRequest {
        cryptographic_parameters: Some(how.clone()),
        ..mac(id, data)
    };

    let lab = Lab::with(FakePlugin::new(), settings(true, 4));
    let (plain, of_a_block) = (key(&lab, vec![]), key(&lab, vec![text("KeyUsage", "M3")]));
    for (id, how) in [(&plain, &third), (&of_a_block, &third), (&of_a_block, &cbc)] {
        assert_eq!(lab.mac(&ask(id, how)), Ok(right.to_vec()), "{how:?}");
        let mut short = how.clone();
        short.tag_length = Some(4);
        assert_eq!(lab.mac(&ask(id, &short)), Ok(right[..4].to_vec()));
        let request = MacVerifyRequest {
            cryptographic_parameters: Some(short),
            ..verify(id, data, &right[..4])
        };
        assert_eq!(lab.verify(&request), Ok(true));
    }
    let bad = Err(ResultReason::BadCryptographicParameters);
    // Algorithm 1 is another, which this backend has not with 3DES; and so is the fifth.
    let mut fifth = cbc.clone();
    fifth.key_role_type = Some(KeyRoleType::Mac97975.into());
    for (id, how) in [(&plain, &cbc), (&plain, &fifth), (&of_a_block, &fifth)] {
        assert_eq!(lab.mac(&ask(id, how)), bad);
    }
    lab.settled();

    let mut short = third.clone();
    short.tag_length = Some(4);
    let lab = Lab::with(FakePlugin::new(), settings(true, 8));
    let id = key(&lab, vec![]);
    assert_eq!(lab.mac(&ask(&id, &short)), bad);
    // One that is shorter is not verified either: whoever guesses would choose how much.
    for bytes in [4, 7] {
        short.tag_length = Some(bytes);
        let request = MacVerifyRequest {
            cryptographic_parameters: Some(short.clone()),
            ..verify(&id, data, &right[..bytes as usize])
        };
        assert_eq!(lab.verify(&request).map(|_| Vec::new()), bad, "{bytes}");
    }
    let lab = Lab::with(FakePlugin::new(), settings(false, 4));
    assert_eq!(lab.mac(&ask(&key(&lab, vec![]), &third)), bad);
}
