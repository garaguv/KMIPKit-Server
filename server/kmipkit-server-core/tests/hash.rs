//! *Hash*, *RNG Retrieve* and *RNG Seed* through the door: what each version
//! answers, long data, and what is written of them (decision 0079).

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::{
    HashRequest, HashResponse, RngRetrieveRequest, RngRetrieveResponse, RngSeedRequest,
    RngSeedResponse,
};
use kmipkit::spec::HashingAlgorithm as H;
use openssl::hash::{MessageDigest, hash as of_openssl};

mod lab;
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
/// Something to look for where it must not be.
const CLEAR: &[u8] = b"what nobody else may read";

fn with(settings: Settings) -> Lab {
    Lab::with(FakePlugin::new(), settings)
}

fn hash(named: H, data: &[u8]) -> HashRequest {
    HashRequest {
        cryptographic_parameters: CryptographicParameters::new().hashing_algorithm(named),
        data: Some(data.to_vec().into()),
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
    }
}

fn more(value: &Option<Vec<u8>>, data: &[u8], last: bool) -> HashRequest {
    HashRequest {
        correlation_value: value.clone(),
        final_indicator: last.then_some(true),
        ..hash(H::Sha256, data)
    }
}

impl Lab {
    fn hash_as(&self, client: &str, version: Version, asked: &HashRequest) -> Answer<HashResponse> {
        let item = RequestBatchItem::new(Operation::Hash, asked.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        Ok(HashResponse::decode(&fields, version).unwrap())
    }

    fn hash(&self, asked: &HashRequest) -> Answer<HashResponse> {
        self.hash_as("lab", V, asked)
    }

    /// Begins to hash: the *Correlation Value*.
    fn begin(&self, client: &str, data: &[u8]) -> Answer<Option<Vec<u8>>> {
        let asked = HashRequest {
            init_indicator: Some(true),
            ..hash(H::Sha256, data)
        };
        let answer = self.hash_as(client, V, &asked)?;
        assert_eq!(answer.data, None);
        Ok(answer.correlation_value)
    }

    fn random(&self, version: Version, bytes: i32) -> Answer<Vec<u8>> {
        let asked = RngRetrieveRequest { data_length: bytes };
        let item = RequestBatchItem::new(Operation::RngRetrieve, asked.encode(version).unwrap());
        let fields = self.one("lab", version, item)?;
        let answer = RngRetrieveResponse::decode(&fields, version).unwrap();
        Ok(answer.data.to_vec())
    }
}

#[test]
fn a_hash_is_that_of_openssl_in_every_version() {
    let lab = Lab::new();
    for version in VERSIONS {
        for (named, digest) in [
            (H::Sha1, MessageDigest::sha1()),
            (H::Sha224, MessageDigest::sha224()),
            (H::Sha256, MessageDigest::sha256()),
            (H::Sha384, MessageDigest::sha384()),
            (H::Sha512, MessageDigest::sha512()),
            (
                H::Sha512_224,
                MessageDigest::from_name("SHA512-224").unwrap(),
            ),
            (
                H::Sha512_256,
                MessageDigest::from_name("SHA512-256").unwrap(),
            ),
            (H::Sha3_224, MessageDigest::sha3_224()),
            (H::Sha3_256, MessageDigest::sha3_256()),
            (H::Sha3_384, MessageDigest::sha3_384()),
            (H::Sha3_512, MessageDigest::sha3_512()),
        ] {
            let answer = lab.hash_as("lab", version, &hash(named, CLEAR)).unwrap();
            let right = of_openssl(digest, CLEAR).unwrap();
            assert_eq!(answer.data.unwrap().to_vec(), right.to_vec(), "{named:?}");
            assert_eq!(answer.correlation_value, None);
        }
        // Of nothing, which is data too.
        lab.hash_as("lab", version, &hash(H::Sha256, b"")).unwrap();
    }
}

#[test]
fn what_is_hashed_with_is_a_setting() {
    let tried = |lab: &Lab| [H::Md5, H::Sha1].map(|named| lab.hash(&hash(named, CLEAR)).map(drop));
    let no = Err(ResultReason::FeatureNotSupported);
    assert_eq!(tried(&Lab::new()), [no, Ok(())]);
    let other = Settings {
        hash_md5: true,
        hash_sha1: false,
        ..Settings::default()
    };
    assert_eq!(tried(&with(other)), [Ok(()), no]);
    let lab = Lab::new();
    assert_eq!(lab.hash(&hash(H::Tiger, CLEAR)).map(drop), no);
    let mut none = hash(H::Sha256, CLEAR);
    none.cryptographic_parameters.hashing_algorithm = None;
    assert_eq!(lab.hash(&none).unwrap_err(), ResultReason::InvalidField);
}

#[test]
fn long_data_is_hashed_in_several_requests() {
    let lab = Lab::new();
    for version in VERSIONS {
        // The last piece has data, or an empty one, or none (the cases
        // TC-STREAM-HASH-2 and 3).
        for last in [Some(&b"last"[..]), Some(b""), None] {
            let first = HashRequest {
                init_indicator: Some(true),
                ..hash(H::Sha256, b"first ")
            };
            let begun = lab.hash_as("lab", version, &first).unwrap();
            let value = begun.correlation_value;
            assert!(value.is_some());
            let next = lab
                .hash_as("lab", version, &more(&value, b"next ", false))
                .unwrap();
            assert_eq!((next.data, &next.correlation_value), (None, &value));
            let mut end = more(&value, b"", true);
            end.data = last.map(|last| last.to_vec().into());
            let answer = lab.hash_as("lab", version, &end).unwrap();
            let all = [b"first next ", last.unwrap_or_default()].concat();
            let right = of_openssl(MessageDigest::sha256(), &all).unwrap();
            assert_eq!(answer.data.unwrap().to_vec(), right.to_vec());
            // It ended.
            let again = lab.hash_as("lab", version, &end).unwrap_err();
            assert_eq!(again, ResultReason::InvalidCorrelationValue);
        }
    }
}

#[test]
fn a_correlation_value_is_of_the_client_and_of_the_hash_that_began() {
    let lab = Lab::new();
    let value = lab.begin("lab", b"first ").unwrap();
    let wrong = ResultReason::InvalidCorrelationValue;
    let end = more(&value, b"last", true);
    assert_eq!(lab.hash_as("other", V, &end).unwrap_err(), wrong);
    let nobodys = more(&Some(vec![1; 16]), b"last", true);
    assert_eq!(lab.hash(&nobodys).unwrap_err(), wrong);
    let mut another = end.clone();
    another.cryptographic_parameters = CryptographicParameters::new().hashing_algorithm(H::Sha512);
    assert_eq!(lab.hash(&another).unwrap_err(), ResultReason::InvalidField);
    // None of them ended it.
    lab.hash(&end).unwrap();
}

#[test]
fn long_data_has_a_size_a_number_and_a_time() {
    let lab = with(Settings {
        stream_max_bytes: 10,
        stream_idle: Duration::from_millis(1500),
        streams_per_client: 2,
        ..Settings::default()
    });
    let too_much = ResultReason::ServerLimitExceeded;
    let ended = ResultReason::InvalidCorrelationValue;
    assert_eq!(lab.begin("lab", &[0; 11]).unwrap_err(), too_much);
    let value = lab.begin("lab", b"first ").unwrap();
    lab.hash(&more(&value, b"1234", false)).unwrap();
    let over = lab.hash(&more(&value, b"5", false)).unwrap_err();
    assert_eq!(over, too_much);
    let gone = lab.hash(&more(&value, b"", true)).unwrap_err();
    assert_eq!(gone, ended);

    let first = lab.begin("lab", b"").unwrap();
    lab.begin("lab", b"").unwrap();
    assert_eq!(lab.begin("lab", b"").unwrap_err(), too_much);
    // Of each client.
    lab.begin("other", b"").unwrap();
    std::thread::sleep(Duration::from_millis(1600));
    let late = lab.hash(&more(&first, b"", true)).unwrap_err();
    assert_eq!(late, ended);
    lab.begin("lab", b"").unwrap();
}

#[test]
fn random_bytes_are_of_the_backend_or_else_of_the_server() {
    let without = |all: &mut Capabilities| all.supports.retain(|one| one.call != Call::Random);
    for (lab, of_the_backend) in [(Lab::new(), true), (Lab::declaring(without), false)] {
        for version in VERSIONS {
            let one = lab.random(version, 32).unwrap();
            assert_eq!(one.len(), 32);
            assert_ne!(one, lab.random(version, 32).unwrap());
        }
        // A backend that fails is not covered up with other bytes.
        lab.cuts
            .next("random", Cut::Refused(ErrorKind::Unavailable));
        assert_eq!(lab.random(V, 32).is_err(), of_the_backend);
    }
}

#[test]
fn random_bytes_have_a_number() {
    let lab = with(Settings {
        random_most_bytes: 64,
        ..Settings::default()
    });
    assert_eq!(lab.random(V, 64).unwrap().len(), 64);
    let over = lab.random(V, 65).unwrap_err();
    assert_eq!(over, ResultReason::ServerLimitExceeded);
    for none in [0, -1] {
        let refused = lab.random(V, none).unwrap_err();
        assert_eq!(refused, ResultReason::InvalidField);
    }
}

#[test]
fn a_seed_is_not_used_and_the_answer_says_so() {
    let lab = Lab::new();
    for version in VERSIONS {
        let asked = RngSeedRequest {
            data: CLEAR.to_vec().into(),
        };
        let item = RequestBatchItem::new(Operation::RngSeed, asked.encode(version).unwrap());
        let fields = lab.one("lab", version, item).unwrap();
        let answer = RngSeedResponse::decode(&fields, version).unwrap();
        assert_eq!(answer.data_length, 0);
    }
}

#[test]
fn each_is_in_the_audit_trail_and_its_data_is_not() {
    let lab = Lab::new();
    lab.hash(&hash(H::Sha256, CLEAR)).unwrap();
    lab.hash(&hash(H::Tiger, CLEAR)).unwrap_err();
    lab.random(V, 32).unwrap();
    lab.random(V, 0).unwrap_err();
    let lines = lab.audit();
    let of = |name: &str| lines.iter().filter(|line| line.1 == name).count();
    assert_eq!((of("Hash"), of("RNG Retrieve")), (2, 2), "{lines:?}");
    let digest = of_openssl(MessageDigest::sha256(), CLEAR).unwrap();
    let written = format!("{lines:?}").to_lowercase();
    for secret in [CLEAR, &digest] {
        let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!written.contains(&hex));
    }

    // What cannot be audited is not answered, and its data ends.
    let value = lab.begin("lab", b"first ").unwrap();
    lab.store.away(true);
    lab.hash(&more(&value, b"", false)).unwrap_err();
    lab.random(V, 32).unwrap_err();
    lab.store.away(false);
    let ended = lab.hash(&more(&value, b"", true)).unwrap_err();
    assert_eq!(ended, ResultReason::InvalidCorrelationValue);
}
