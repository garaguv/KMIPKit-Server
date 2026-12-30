//! *Create Split Key* and *Join Split Key* (decision 0121): with the software plugin, so that what is
//! joined here is what others would have.

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{KeyBlock, KeyInformation, KeyValue, KeyWrappingData, SplitKey};
use kmipkit::protocol::operations::{
    CreateSplitKeyRequest, CreateSplitKeyResponse, DecryptRequest, DecryptResponse, EncryptRequest,
    EncryptResponse, JoinSplitKeyRequest, JoinSplitKeyResponse, RegisterResponse,
};
use kmipkit::spec::{
    BlockCipherMode, EncodingOption, PaddingMethod, SplitKeyMethod, WrappingMethod,
};
use kmipkit_plugin::{
    ErrorKind, ImportKey, KeyBlockHeader, KeyClass, KeySpec, Material, ObjectId, StateChange,
    WrapKey, WrapWith,
};
use openssl::pkey::PKey;
use openssl::symm::Cipher;

mod lab;
use lab::asks;
use lab::makings::{COME, aes, importing, of_key};
use lab::wrapping::*;
use lab::*;

const V: Version = Version::V2_1;
type Usage = CryptographicUsageMask;
use CryptographicAlgorithm as A;
use ResultReason as R;
const DENIED: R = R::PermissionDenied;

fn both() -> Usage {
    Usage::ENCRYPT | Usage::DECRYPT
}

fn asking(algorithm: A, bits: i32, uses: Usage, parts: i32) -> CreateSplitKeyRequest {
    CreateSplitKeyRequest {
        object_type: ObjectType::SplitKey.into(),
        unique_identifier: None,
        split_key_parts: parts,
        split_key_threshold: parts,
        split_key_method: SplitKeyMethod::Xor.into(),
        prime_field_size: None,
        attributes: vec![
            Attribute::CryptographicAlgorithm(algorithm.into()),
            Attribute::CryptographicLength(bits),
            Attribute::CryptographicUsageMask(uses),
            Attribute::ActivationDate(COME),
        ],
        protection_storage_masks: None,
    }
}

fn split_as(lab: &Lab, version: Version, request: &CreateSplitKeyRequest) -> Answer<Vec<String>> {
    let item = RequestBatchItem::new(Operation::CreateSplitKey, request.encode(version).unwrap());
    let made = lab.one("lab", version, item)?;
    let made = CreateSplitKeyResponse::decode(&made, version).unwrap();
    let id = |id| match id {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    };
    Ok(made.unique_identifiers.into_iter().map(id).collect())
}

fn split(lab: &Lab, parts: i32) -> Vec<String> {
    split_as(lab, V, &asking(A::Aes, 256, both(), parts)).unwrap()
}

fn joining(parts: &[String], said: Option<Vec<Attribute>>) -> JoinSplitKeyRequest {
    let ids = parts.iter().map(|id| Identifier::Id(id.clone()));
    JoinSplitKeyRequest {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifiers: ids.collect(),
        secret_data_type: None,
        attributes: said,
        protection_storage_masks: None,
    }
}

fn join_as(
    lab: &Lab,
    client: &str,
    version: Version,
    request: &JoinSplitKeyRequest,
) -> Answer<String> {
    let item = RequestBatchItem::new(Operation::JoinSplitKey, request.encode(version).unwrap());
    let made = lab.one(client, version, item)?;
    let made = JoinSplitKeyResponse::decode(&made, version).unwrap();
    match made.unique_identifier {
        Identifier::Id(id) => Ok(id),
        other => panic!("not an identifier: {other:?}"),
    }
}

/// In use, with what the parts say.
fn join(lab: &Lab, parts: &[String]) -> Answer<String> {
    let said = vec![Attribute::ActivationDate(COME)];
    join_as(lab, "lab", V, &joining(parts, Some(said)))
}

fn ecb() -> CryptographicParameters {
    CryptographicParameters::new()
        .block_cipher_mode(BlockCipherMode::Ecb)
        .padding_method(PaddingMethod::None)
}

fn encrypts(lab: &Lab, id: &str, data: &[u8]) -> Answer<Vec<u8>> {
    let request = EncryptRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        cryptographic_parameters: Some(ecb()),
        data: Some(data.to_vec().into()),
        ..EncryptRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Encrypt, request.encode(V).unwrap());
    let done = EncryptResponse::decode(&lab.one("lab", V, item)?, V).unwrap();
    Ok(done.data.unwrap().to_vec())
}

fn decrypts(lab: &Lab, id: &str, data: &[u8]) -> Answer<Vec<u8>> {
    let request = DecryptRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        cryptographic_parameters: Some(ecb()),
        data: Some(data.to_vec().into()),
        ..DecryptRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Decrypt, request.encode(V).unwrap());
    let done = DecryptResponse::decode(&lab.one("lab", V, item)?, V).unwrap();
    Ok(done.data.unwrap().to_vec())
}

const DATA: &[u8; 32] = b"some data that fills two blocks.";

/// A key block of a part with these bytes, or of whatever its version says, under the key `aes(7)`: whoever
/// has that one makes it.
fn block_of(algorithm: A, bytes: &[u8], (usage, mode, version): (&str, char, &str)) -> Vec<u8> {
    let there = Lab::software();
    let context = Context::new(RequestId([0; 16]), Instant::now() + Duration::from_secs(10));
    let bits = |bytes: usize| u32::try_from(bytes * 8).unwrap();
    let kek = ObjectId("kek".to_owned());
    let own = Material::clear(KeyClass::Symmetric, vec![7; 32]);
    let spec = KeySpec::new(KeyClass::Symmetric, Some(A::Aes.into()), 256);
    let request = ImportKey::new(kek.clone(), spec, wraps(), false, own);
    let with = there.truth.import_key(&context, &request).unwrap().key;
    let bits = match algorithm {
        A::TripleDes => bits(bytes.len()) / 64 * 56,
        _ => bits(bytes.len()),
    };
    let spec = KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits);
    let id = ObjectId("a part".to_owned());
    let own = Material::clear(KeyClass::Symmetric, bytes.to_vec());
    let mut request = ImportKey::new(id.clone(), spec, Usage::default(), true, own);
    let mut header = KeyBlockHeader::new(usage, mode);
    header.version_number = version.to_owned();
    request.header = Some(header);
    let key = there.truth.import_key(&context, &request).unwrap().key;
    let with = WrapKey::new(WrapWith::KeyBlock { id: kek, key: with });
    let wrapped = there.truth.wrap_key(&context, &id, &key, &with);
    wrapped.unwrap().bytes
}

/// The key that those blocks are under, in this server.
fn receiver(lab: &Lab) -> String {
    let own = vec![
        Attribute::CryptographicUsageMask(wraps()),
        Attribute::ActivationDate(COME),
    ];
    lab.register(V, &aes(7), own).unwrap()
}

fn wrapped_block(kek: &str, bytes: Vec<u8>) -> KeyBlock {
    KeyBlock {
        key_format_type: KeyFormatType::Raw.into(),
        key_compression_type: None,
        key_value: Some(KeyValue::Wrapped(bytes.into())),
        cryptographic_algorithm: None,
        cryptographic_length: None,
        key_wrapping_data: Some(KeyWrappingData {
            wrapping_method: WrappingMethod::Tr31.into(),
            encryption_key_information: Some(KeyInformation {
                unique_identifier: Identifier::Id(kek.to_owned()),
                cryptographic_parameters: None,
            }),
            mac_signature_key_information: None,
            mac_signature: None,
            iv_counter_nonce: None,
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        }),
    }
}

fn part(number: i32, parts: i32, key_block: KeyBlock) -> ManagedObject {
    ManagedObject::SplitKey(SplitKey {
        split_key_parts: parts,
        key_part_identifier: number,
        split_key_threshold: parts,
        split_key_method: SplitKeyMethod::Xor.into(),
        prime_field_size: None,
        key_block,
    })
}

fn brings(lab: &Lab, object: &ManagedObject, uses: Usage) -> Answer<String> {
    let own = vec![
        Attribute::CryptographicUsageMask(uses),
        Attribute::ActivationDate(COME),
    ];
    lab.register(V, object, own)
}

/// A part of AES with these bytes, that a client brings and knows.
fn known(lab: &Lab, kek: &str, (number, parts): (i32, i32), bytes: &[u8]) -> Answer<String> {
    let version = format!("c{number}");
    let block = block_of(A::Aes, bytes, ("D0", 'B', &version));
    brings(lab, &part(number, parts, wrapped_block(kek, block)), both())
}

fn xor(parts: &[&[u8]]) -> Vec<u8> {
    let mut all = parts[0].to_vec();
    for part in &parts[1..] {
        all.iter_mut().zip(*part).for_each(|(a, b)| *a ^= b);
    }
    all
}

/// As a client asks that knows nothing of this server: in the three versions.
#[test]
fn a_key_is_made_in_parts_and_joined() {
    let lab = Lab::software();
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        for count in [2, 3, 9] {
            let parts = split_as(&lab, version, &asking(A::Aes, 256, both(), count)).unwrap();
            assert_eq!(parts.len(), usize::try_from(count).unwrap());
            for (number, id) in (1..).zip(&parts) {
                let said = lab.attributes(version, id);
                for attribute in [
                    Attribute::ObjectType(ObjectType::SplitKey.into()),
                    Attribute::CryptographicLength(256),
                    Attribute::Sensitive(true),
                    Attribute::AlwaysSensitive(true),
                    text("KeyUsage", "D0"),
                    text("KeyVersionNumber", &format!("c{number}")),
                ] {
                    assert!(said.contains(&attribute), "{attribute:?} of {said:?}");
                }
                let which = [
                    Attribute::KeyPartIdentifier(number),
                    Attribute::SplitKeyParts(count),
                    Attribute::SplitKeyThreshold(count),
                    Attribute::SplitKeyMethod(SplitKeyMethod::Xor.into()),
                ];
                // In KMIP 2.x they are of the object alone.
                let has = which.iter().all(|one| said.contains(one));
                assert_eq!(has, version == Version::V3_0, "{said:?}");
                assert_eq!(lab.get(version, id, None).map(drop), Err(R::Sensitive));
            }
            let first = join(&lab, &parts).unwrap();
            let mut turned = parts.clone();
            turned.reverse();
            let again = join_as(&lab, "lab", version, &joining(&turned, None)).unwrap();
            lab.activate(&again).unwrap();
            let sent = encrypts(&lab, &first, DATA).unwrap();
            assert_eq!(
                decrypts(&lab, &again, &sent).unwrap(),
                DATA,
                "it is the same key"
            );
            let said = lab.attributes(Version::V3_0, &first);
            let links = said
                .iter()
                .filter(|one| matches!(one, Attribute::JoinedSplitKeyPartsLink(_)));
            assert_eq!(links.count(), parts.len());
            for attribute in [
                Attribute::CryptographicUsageMask(both()),
                Attribute::Sensitive(true),
                text("KeyVersionNumber", "00"),
            ] {
                assert!(said.contains(&attribute), "{attribute:?}");
            }
            assert_eq!(lab.get(V, &first, None).map(drop), Err(R::Sensitive));
        }
    }
    // Each kind of key, with what its key block says of its use.
    for (algorithm, bits, uses, usage) in [
        (A::Aes, 128, both(), "D0"),
        (A::TripleDes, 168, both(), "D0"),
        (A::TripleDes, 112, both(), "D0"),
        (A::Aes, 256, wraps(), "K0"),
        (A::Aes, 256, Usage::DERIVE_KEY, "B3"),
        (A::Aes, 256, Usage::MAC_GENERATE | Usage::MAC_VERIFY, "M6"),
    ] {
        let parts = split_as(&lab, V, &asking(algorithm, bits, uses, 3)).unwrap();
        let key = join(&lab, &parts).unwrap();
        assert!(lab.attributes(V, &key).contains(&text("KeyUsage", usage)));
    }
    lab.settled();
}

/// Joined, the parts are their exclusive or: with parts that the test knows, OpenSSL has the same key.
#[test]
fn the_key_is_the_exclusive_or_of_its_parts() {
    let lab = Lab::software();
    let kek = receiver(&lab);
    let bytes = [[0x11; 32], [0x2C; 32], [0x47; 32]];
    let parts: Vec<String> = (1..)
        .zip(&bytes)
        .map(|(number, bytes)| known(&lab, &kek, (number, 3), bytes).unwrap())
        .collect();
    let key = join(&lab, &parts).unwrap();
    let whole = xor(&[&bytes[0], &bytes[1], &bytes[2]]);
    let mut expected = Vec::new();
    for block in DATA.chunks(16) {
        let sent = openssl::symm::encrypt(Cipher::aes_256_ecb(), &whole, None, block).unwrap();
        expected.extend_from_slice(&sent[..16]);
    }
    assert_eq!(encrypts(&lab, &key, DATA).unwrap(), expected);
    // Whoever brought its parts may know it.
    let said = lab.attributes(V, &key);
    assert!(said.contains(&text("CameAs", "Wrapped")));
    assert!(said.contains(&Attribute::AlwaysSensitive(false)));
    assert!(said.contains(&Attribute::NeverExtractable(false)));
    lab.settled();
}

/// Each part goes to another place under another key, and comes back: they are the same parts.
#[test]
fn the_parts_leave_each_under_another_key_and_come_back() {
    let lab = Lab::software();
    let parts = split(&lab, 2);
    let sent = encrypts(&lab, &join(&lab, &parts).unwrap(), DATA).unwrap();
    let mut back = Vec::new();
    for (number, id) in (1..).zip(&parts) {
        let kek = kek(&lab);
        let left = lab.wrapped(id, wrapped_with(&kek)).unwrap();
        let ManagedObject::SplitKey(said) = &left else {
            panic!("another object: {left:?}")
        };
        assert_eq!(
            (said.key_part_identifier, said.split_key_parts),
            (number, 2)
        );
        let bytes = wrapped_bytes(&left);
        assert_eq!(&bytes[9..11], format!("c{number}").as_bytes());
        // In no other way: neither as the backend keeps it nor in the clear.
        let mut kept = wrapped_with(&kek);
        kept.wrapping_method =
            kmipkit::protocol::Enumerated::from_value(kmipkit_server_core::extensions::AS_KEPT);
        kept.encryption_key_information = None;
        assert!(lab.wrapped(id, kept).is_err());
        let reason = Some(RevocationReasonCode::CessationOfOperation);
        lab.revoke(V, id, reason, None).unwrap();
        // One that is over is not made to begin again.
        assert_eq!(lab.wrapped(id, wrapped_with(&kek)).map(drop), Err(DENIED));
        lab.destroy(id).unwrap();
        back.push(brings(&lab, &left, both()).unwrap());
    }
    let key = join(&lab, &back).unwrap();
    assert_eq!(decrypts(&lab, &key, &sent).unwrap(), DATA);
    // And they are of the set that they were of.
    let kek = receiver(&lab);
    let other = known(&lab, &kek, (1, 2), &[9; 32]).unwrap();
    assert_eq!(join(&lab, &[other, back[1].clone()]), Err(DENIED));
    lab.settled();
}

#[test]
fn what_is_not_a_key_in_parts_is_refused() {
    let lab = Lab::software();
    let whole = lab.create().unwrap();
    let base = || asking(A::Aes, 256, both(), 3);
    let with = |change: fn(&mut CreateSplitKeyRequest)| {
        let mut request = base();
        change(&mut request);
        split_as(&lab, V, &request).map(drop)
    };
    let mut of_a_key = base();
    of_a_key.unique_identifier = Some(Identifier::Id(whole));
    let refused = split_as(&lab, V, &of_a_key).map(drop);
    assert_eq!(refused, Err(R::FeatureNotSupported));
    for (change, reason) in [
        (
            (|it| it.object_type = ObjectType::SymmetricKey.into())
                as fn(&mut CreateSplitKeyRequest),
            R::InvalidObjectType,
        ),
        (
            |it| it.split_key_method = SplitKeyMethod::PolynomialSharingGf2_16.into(),
            R::FeatureNotSupported,
        ),
        (
            |it| it.split_key_method = SplitKeyMethod::PolynomialSharingPrimeField.into(),
            R::FeatureNotSupported,
        ),
        (|it| it.prime_field_size = Some(vec![7]), R::InvalidField),
        (|it| it.split_key_threshold = 2, R::InvalidField),
        (
            |it| (it.split_key_parts, it.split_key_threshold) = (1, 1),
            R::InvalidField,
        ),
        (
            |it| (it.split_key_parts, it.split_key_threshold) = (10, 10),
            R::InvalidField,
        ),
        (
            |it| (it.split_key_parts, it.split_key_threshold) = (-1, -1),
            R::InvalidField,
        ),
        (
            |it| it.attributes.push(Attribute::Sensitive(false)),
            R::InvalidAttributeValue,
        ),
        (
            |it| it.attributes.push(Attribute::Name(Name::new("a key"))),
            R::NonUniqueNameAttribute,
        ),
        (
            |it| it.attributes.push(text("KeyVersionNumber", "c1")),
            R::InvalidAttributeValue,
        ),
        // One part would say less than the rest.
        (
            |it| {
                it.attributes
                    .extend([text("KeyUsage", "D0"), text("ModeOfUse", "N")])
            },
            R::InvalidAttributeValue,
        ),
        // Of two uses, somebody has to say which.
        (
            |it| {
                let two = Usage::ENCRYPT | Usage::MAC_GENERATE;
                it.attributes[2] = Attribute::CryptographicUsageMask(two);
            },
            R::InvalidAttributeValue,
        ),
        // The backend joins ciphers alone.
        (
            |it| {
                it.attributes[0] = Attribute::CryptographicAlgorithm(A::Rsa.into());
            },
            R::UnsupportedCryptographicParameters,
        ),
        (
            |it| it.attributes[1] = Attribute::CryptographicLength(100),
            R::UnsupportedCryptographicParameters,
        ),
    ] {
        assert_eq!(with(change), Err(reason));
    }
    // No key says that it is a part of another.
    let own = vec![text("KeyUsage", "D0"), text("KeyVersionNumber", "c1")];
    assert!(made_with(&lab, 256, both(), own).is_err());
    assert_eq!(lab.objects().len(), 1);
    lab.settled();
}

/// To be joined and to leave in a key block is all that a part does.
#[test]
fn a_part_does_nothing_else() {
    let lab = Lab::software();
    let parts = split(&lab, 2);
    let to_wrap = split_as(&lab, V, &asking(A::Aes, 256, wraps(), 2)).unwrap();
    let to_derive = split_as(&lab, V, &asking(A::Aes, 256, Usage::DERIVE_KEY, 2)).unwrap();
    let macs = Usage::MAC_GENERATE | Usage::MAC_VERIFY;
    let to_mac = split_as(&lab, V, &asking(A::Aes, 256, macs, 2)).unwrap();
    let wrong = Err(R::InvalidObjectType);
    assert_eq!(encrypts(&lab, &parts[0], DATA).map(drop), wrong);
    assert_eq!(decrypts(&lab, &parts[0], DATA).map(drop), wrong);
    let derive = asks::derive(&to_derive[0], V, vec![]);
    assert_eq!(lab.one("lab", V, derive).map(drop), wrong);
    let mac = kmipkit::protocol::operations::MacRequest {
        unique_identifier: Some(Identifier::Id(to_mac[0].clone())),
        cryptographic_parameters: Some(
            CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Cmac),
        ),
        data: Some(DATA.to_vec().into()),
        ..Default::default()
    };
    let mac = RequestBatchItem::new(Operation::Mac, mac.encode(V).unwrap());
    assert_eq!(lab.one("lab", V, mac).map(drop), wrong);
    let trusts = lab.change_as(CUSTODIAN, V, &to_wrap[0], Change::Set(trusted(true)));
    assert!(trusts.is_err());
    let key = pin_key(&lab);
    assert!(lab.wrapped(&key, wrapped_with(&to_wrap[0])).is_err());
    assert!(lab.re_key("lab", V, &of_key(&parts[0])).is_err());
    // A key is no part.
    let whole = made_with(&lab, 256, both(), vec![text("KeyUsage", "D0")]).unwrap();
    assert_eq!(join(&lab, &[parts[0].clone(), whole]).map(drop), wrong);
    lab.settled();
}

/// All the parts of one key, each once, by who has them and while they are in use.
#[test]
fn a_key_is_joined_of_all_its_parts_and_of_no_others() {
    let mut lab = Lab::software();
    let (one, other) = (split(&lab, 3), split(&lab, 3));
    let two = split(&lab, 2);
    let of_128 = split_as(&lab, V, &asking(A::Aes, 128, both(), 3)).unwrap();
    let (count, field) = (lab.objects().len(), Err(R::InvalidField));
    let ids = |ids: &[&String]| ids.iter().map(|id| (*id).clone()).collect::<Vec<_>>();
    for wrong in [
        ids(&[&one[0]]),
        ids(&[&one[0], &one[1]]),
        ids(&[&one[0], &one[1], &one[1]]),
        ids(&[&one[0], &one[1], &one[2], &one[2]]),
        ids(&[&one[0], &one[1], &two[1]]),
        ids(&[&two[0], &one[1]]),
        ids(&[&one[0], &one[1], &of_128[2]]),
        vec![one[0].clone(); 10],
    ] {
        assert_eq!(join(&lab, &wrong), field, "{wrong:?}");
    }
    // Each in its place, and not of one key.
    let mixed = ids(&[&one[0], &other[1], &one[2]]);
    assert_eq!(join(&lab, &mixed), Err(DENIED));
    // The part of another is not there.
    let request = joining(&one, None);
    let theirs = join_as(&lab, "other", V, &request);
    assert_eq!(theirs, Err(R::ObjectNotFound));

    // What the parts do is what the key does.
    for said in [
        Attribute::CryptographicUsageMask(Usage::ENCRYPT),
        Attribute::CryptographicLength(128),
        Attribute::CryptographicAlgorithm(A::TripleDes.into()),
        Attribute::Extractable(false),
        Attribute::Sensitive(false),
        text("KeyUsage", "K0"),
        text("ModeOfUse", "E"),
        text("Exportability", "N"),
    ] {
        let answer = join_as(&lab, "lab", V, &joining(&one, Some(vec![said.clone()])));
        assert_eq!(answer, Err(R::InvalidAttributeValue), "{said:?}");
    }
    let mut of_a_secret = joining(&one, None);
    of_a_secret.object_type = ObjectType::SecretData.into();
    let answer = join_as(&lab, "lab", V, &of_a_secret);
    assert_eq!(answer, Err(R::InvalidObjectType));
    assert_eq!(lab.objects().len(), count);

    // While they are in use, whoever may process with what is over.
    lab.permit("lab", State::Deactivated);
    let mut request = asking(A::Aes, 256, both(), 2);
    request.attributes.pop();
    let sleeping = split_as(&lab, V, &request).unwrap();
    assert_eq!(join(&lab, &sleeping), Err(DENIED));
    lab.activate(&sleeping[0]).unwrap();
    assert_eq!(join(&lab, &sleeping), Err(DENIED));
    lab.activate(&sleeping[1]).unwrap();
    join(&lab, &sleeping).unwrap();
    let reason = Some(RevocationReasonCode::CessationOfOperation);
    lab.revoke(V, &sleeping[1], reason, None).unwrap();
    assert_eq!(join(&lab, &sleeping), Err(DENIED));
    lab.settled();
}

/// Whoever knows one part has no use for it: with another in its place there is no key.
#[test]
fn a_part_that_somebody_chose_makes_no_other_key() {
    let lab = Lab::software();
    let kek = receiver(&lab);
    let parts = split(&lab, 2);
    let chosen = known(&lab, &kek, (1, 2), &[0; 32]).unwrap();
    // Neither before the right ones are joined nor after.
    let with = [chosen, parts[1].clone()];
    assert_eq!(join(&lab, &with), Err(DENIED));
    join(&lab, &parts).unwrap();
    assert_eq!(join(&lab, &with), Err(DENIED));

    // Of parts that all came, those that were joined first are the set.
    let bytes = [[0x31; 32], [0x5A; 32]];
    let one = known(&lab, &kek, (1, 2), &bytes[0]).unwrap();
    let two = known(&lab, &kek, (2, 2), &bytes[1]).unwrap();
    join(&lab, &[one.clone(), two.clone()]).unwrap();
    let mut near = bytes[0];
    near[0] ^= 1;
    let near = known(&lab, &kek, (1, 2), &near).unwrap();
    assert_eq!(join(&lab, &[near, two.clone()]), Err(DENIED));
    // It is known by its bytes, and not by its object.
    let same = known(&lab, &kek, (1, 2), &bytes[0]).unwrap();
    join(&lab, &[same, two]).unwrap();
    lab.settled();
}

/// Two parts that are the same cancel each other, and of 3DES the parity is not the key.
#[test]
fn two_parts_that_are_the_same_make_no_key() {
    let lab = Lab::software();
    let kek = receiver(&lab);
    let one = known(&lab, &kek, (1, 2), &[5; 32]).unwrap();
    let two = known(&lab, &kek, (2, 2), &[5; 32]).unwrap();
    assert_eq!(join(&lab, &[one, two]), Err(R::InvalidField));
    let of_des = |number: i32, bytes: [u8; 16]| {
        let block = block_of(A::TripleDes, &bytes, ("D0", 'B', &format!("c{number}")));
        brings(&lab, &part(number, 2, wrapped_block(&kek, block)), both()).unwrap()
    };
    let mut odd = [0x10; 16];
    odd[8..].fill(0x20);
    let even = odd.map(|byte| byte ^ 1);
    let answer = join(&lab, &[of_des(1, odd), of_des(2, even)]);
    assert_eq!(answer, Err(R::InvalidField));
    lab.settled();
}

/// The key block says what it has, and the object says the same: a part does not come as a key, nor a
/// key as a part.
#[test]
fn a_part_comes_as_what_its_key_block_says() {
    let lab = Lab::software();
    let kek = receiver(&lab);
    let block = |version| wrapped_block(&kek, block_of(A::Aes, &[3; 32], ("D0", 'B', version)));
    let as_a_key = ManagedObject::SymmetricKey(block("c1"));
    assert!(brings(&lab, &as_a_key, both()).is_err());
    let count = lab.objects().len();
    for wrong in [
        part(1, 2, block("00")),
        part(2, 2, block("c1")),
        part(1, 1, block("c1")),
        part(3, 2, block("c3")),
        part(1, 10, block("c1")),
    ] {
        assert!(brings(&lab, &wrong, both()).is_err());
    }
    // Its mask says all that the key block does.
    let one = part(1, 2, block("c1"));
    let less = brings(&lab, &one, Usage::ENCRYPT);
    assert_eq!(less, Err(R::InvalidAttributeValue));
    // In the clear it does not come, nor with an Import.
    let clear = KeyBlock::new(KeyFormatType::Raw, vec![3; 32])
        .cryptographic_algorithm(A::Aes)
        .cryptographic_length(256);
    let clear = brings(&lab, &part(1, 2, clear), both());
    assert_eq!(clear, Err(R::FeatureNotSupported));
    let own = vec![Attribute::CryptographicUsageMask(both())];
    assert!(
        lab.import(V, &importing("a part", &one, own, None))
            .is_err()
    );
    assert_eq!(lab.objects().len(), count);
    brings(&lab, &one, both()).unwrap();
    lab.settled();
}

fn compromise(lab: &Lab, id: &str) {
    let reason = Some(RevocationReasonCode::KeyCompromise);
    lab.revoke(V, id, reason, Some(now())).unwrap();
}

/// A part or a key that was compromised makes no key again, whatever becomes of its object.
#[test]
fn what_was_compromised_is_not_joined_again() {
    let lab = Lab::software();
    // A part, that comes back.
    let parts = split(&lab, 2);
    let kek = kek(&lab);
    let left = lab.wrapped(&parts[0], wrapped_with(&kek)).unwrap();
    compromise(&lab, &parts[0]);
    lab.obliterate("lab", &parts[0]).unwrap();
    let back = brings(&lab, &left, both()).unwrap();
    assert_eq!(join(&lab, &[back, parts[1].clone()]), Err(DENIED));
    // The key that they made.
    let parts = split(&lab, 2);
    let key = join(&lab, &parts).unwrap();
    compromise(&lab, &key);
    lab.obliterate("lab", &key).unwrap();
    assert_eq!(join(&lab, &parts), Err(DENIED));
    lab.settled();
}

/// Joined twice it is one base, that derives for one thing: by its bytes, and not by its object.
#[test]
fn a_key_that_is_joined_twice_has_one_use() {
    let lab = Lab::software();
    let parts = split_as(&lab, V, &asking(A::Aes, 256, Usage::DERIVE_KEY, 2)).unwrap();
    let bases = [join(&lab, &parts).unwrap(), join(&lab, &parts).unwrap()];
    let derive = |base: &str, usage: &str, mask| {
        let own = vec![
            text("KeyUsage", usage),
            Attribute::CryptographicUsageMask(mask),
        ];
        lab.one("lab", V, derives(base, own)).map(drop)
    };
    derive(&bases[0], "D0", both()).unwrap();
    derive(&bases[1], "D0", both()).unwrap();
    let macs = Usage::MAC_GENERATE | Usage::MAC_VERIFY;
    assert_eq!(derive(&bases[1], "M6", macs), Err(DENIED));

    // And one that was made to stay stays, joined again too.
    let mut request = asking(A::Aes, 256, both(), 2);
    request.attributes.push(Attribute::Extractable(false));
    let parts = split_as(&lab, V, &request).unwrap();
    let kek = kek(&lab);
    let no = Err(R::NotExtractable);
    assert_eq!(lab.wrapped(&parts[0], wrapped_with(&kek)).map(drop), no);
    let key = join(&lab, &parts).unwrap();
    assert_eq!(lab.wrapped(&key, wrapped_with(&kek)).map(drop), no);
    let said = lab.attributes(V, &key);
    assert!(said.contains(&Attribute::NeverExtractable(true)));
    assert!(said.contains(&Attribute::AlwaysSensitive(true)));
    lab.settled();
}

fn derives(base: &str, own: Vec<Attribute>) -> RequestBatchItem {
    use kmipkit::protocol::operations::{DerivationParameters, DeriveKeyRequest};
    let attributes = vec![
        Attribute::CryptographicLength(256),
        Attribute::CryptographicAlgorithm(A::Aes.into()),
        Attribute::ActivationDate(COME),
        Attribute::Sensitive(true),
    ];
    let request = DeriveKeyRequest {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifiers: vec![Identifier::Id(base.to_owned())],
        derivation_method: kmipkit::spec::DerivationMethod::Encrypt.into(),
        derivation_parameters: DerivationParameters {
            cryptographic_parameters: Some(
                CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Ecb),
            ),
            derivation_data: vec![(1..=32).collect::<Vec<u8>>().into()],
            ..DerivationParameters::default()
        },
        attributes: [attributes, own].concat(),
    };
    RequestBatchItem::new(Operation::DeriveKey, request.encode(V).unwrap())
}

/// All the parts are kept or none is, whichever fails.
#[test]
fn the_parts_are_all_made_or_none_is() {
    for at in 0..3 {
        let lab = Lab::new();
        for _ in 0..at {
            lab.cuts.next("create_key", Cut::Slow(Duration::ZERO));
        }
        lab.cuts.next("create_key", Cut::RequestLost);
        let made = split_as(&lab, V, &asking(A::Aes, 256, both(), 3));
        assert!(made.is_err(), "{at}");
        lab.later(100_000);
        lab.pass();
        assert!(lab.objects().is_empty() && lab.keys().is_empty(), "{at}");
        lab.ended();
    }
}

/// With a backend that does not join, no part is made that nobody could join.
#[test]
fn a_backend_that_does_not_join_makes_no_parts() {
    let without =
        |call: Call| Lab::declaring(move |can| can.supports.retain(|support| support.call != call));
    let lab = without(Call::JoinKey);
    let made = split_as(&lab, V, &asking(A::Aes, 256, both(), 2));
    assert_eq!(made, Err(R::OperationNotSupported));
    let parts = ["one", "other"].map(str::to_owned);
    assert_eq!(join(&lab, &parts), Err(R::OperationNotSupported));
    assert!(!lab.core.object_types().contains(&ObjectType::SplitKey));
    assert!(lab.objects().is_empty() && lab.keys().is_empty());
    // One that joins and makes none has those that come.
    let lab = without(Call::CreateKey);
    let made = split_as(&lab, V, &asking(A::Aes, 256, both(), 2));
    assert_eq!(made, Err(R::OperationNotSupported));
    assert!(lab.core.object_types().contains(&ObjectType::SplitKey));
}

/// A join that fails leaves nothing: what came is of no set for it, and is joined with others.
#[test]
fn a_join_that_fails_ties_nothing() {
    let lab = Lab::software();
    let kek = receiver(&lab);
    let ids = [
        known(&lab, &kek, (1, 2), &[0x31; 32]).unwrap(),
        known(&lab, &kek, (2, 2), &[0x5A; 32]).unwrap(),
    ];
    lab.cuts
        .next("join_key", Cut::Refused(ErrorKind::CryptoFailure));
    assert!(join(&lab, &ids).is_err());
    let other = known(&lab, &kek, (1, 2), &[0x44; 32]).unwrap();
    join(&lab, &[other, ids[1].clone()]).unwrap();
    lab.settled();
}

/// A key that takes the place of one that was joined is of no parts.
#[test]
fn a_re_key_is_of_no_parts() {
    let lab = Lab::software();
    let key = join(&lab, &split(&lab, 2)).unwrap();
    let new = lab.re_key("lab", V, &of_key(&key)).unwrap();
    let said = lab.attributes(Version::V3_0, &new);
    let is_of_parts = |one: &Attribute| match one {
        Attribute::JoinedSplitKeyPartsLink(_) => true,
        Attribute::Vendor(one) => one.attribute_name == "Split Key Hash",
        _ => false,
    };
    assert!(!said.iter().any(is_of_parts), "{said:?}");
    lab.settled();
}

/// With a backend that tells parts apart by a check value alone, what another client does with
/// one that has the same is of theirs.
#[test]
fn a_check_value_does_not_end_the_part_of_another() {
    let vague = || Lab::with(FakePlugin::new().with_vague_keys(), Settings::default());
    let lab = vague();
    let request = asking(A::Aes, 256, both(), 2);
    // Two that share it are undone, and are asked for again.
    let mut tries = std::iter::repeat_with(|| split_as(&lab, V, &request));
    let parts = tries.find_map(Result::ok).unwrap();
    let there = vague();
    let context = Context::new(RequestId([0; 16]), Instant::now() + Duration::from_secs(60));
    let spec = || KeySpec::new(KeyClass::Symmetric, Some(A::Aes.into()), 256);
    let clear = |byte: u8| Material::clear(KeyClass::Symmetric, vec![byte; 32]);
    let with = ObjectId("kek".to_owned());
    let wrapping = ImportKey::new(with.clone(), spec(), wraps(), false, clear(7));
    let with_key = there.truth.import_key(&context, &wrapping).unwrap().key;
    there
        .truth
        .set_state(&context, &with, &with_key, &StateChange::Activate)
        .unwrap();
    let own = |uses| {
        vec![
            Attribute::CryptographicUsageMask(uses),
            Attribute::ActivationDate(COME),
        ]
    };
    let theirs = |object: &ManagedObject, own: Vec<Attribute>| {
        let item = asks::register(V, object.clone(), own);
        let made = lab.one("other", V, item).unwrap();
        match RegisterResponse::decode(&made, V)
            .unwrap()
            .unique_identifier
        {
            Identifier::Id(id) => id,
            other => panic!("not an identifier: {other:?}"),
        }
    };
    let kek = theirs(&aes(7), own(wraps()));
    let check = |client: &str, id: &str| {
        let said = lab.attributes_as(client, V, id, &[]).unwrap();
        said.into_iter().find_map(|one| match one {
            Attribute::Vendor(one) if one.attribute_name == "KeyCheckValue" => one.attribute_value,
            _ => None,
        })
    };
    let wanted = check("lab", &parts[0]);
    // The other client looks for a part with that check value, for as long as it takes.
    let found = (0_u32..).find_map(|number| {
        let id = ObjectId(format!("a part {number}"));
        let mut bytes = vec![7; 32];
        bytes[..4].copy_from_slice(&number.to_be_bytes());
        let bytes = Material::clear(KeyClass::Symmetric, bytes);
        let mut new = ImportKey::new(id.clone(), spec(), Usage::default(), true, bytes);
        let mut header = KeyBlockHeader::new("D0", 'B');
        header.version_number = "c1".to_owned();
        new.header = Some(header);
        let made = there.truth.import_key(&context, &new).unwrap();
        let value = made.facts.check_value.map(|check| check.value);
        let is_it = value.map(kmipkit::ttlv::Value::ByteString) == wanted;
        is_it.then_some((id, made.key))
    });
    let (id, key) = found.unwrap();
    let how = WrapKey::new(WrapWith::KeyBlock {
        id: with,
        key: with_key,
    });
    let block = there.truth.wrap_key(&context, &id, &key, &how).unwrap();
    let mine = theirs(&part(1, 2, wrapped_block(&kek, block.bytes)), own(both()));
    assert_eq!(check("other", &mine), wanted);
    let reason = Some(RevocationReasonCode::KeyCompromise);
    lab.revoke_as("other", V, &mine, reason, Some(now()))
        .unwrap();
    join(&lab, &parts).unwrap();
}

/// A copy of the key that left, came back and was compromised, is the key.
#[test]
fn a_copy_of_the_key_that_was_compromised_counts() {
    for clear in [false, true] {
        let lab = Lab::software();
        let kek = receiver(&lab);
        let bytes = [[0x31; 32], [0x5A; 32]];
        let parts = [
            known(&lab, &kek, (1, 2), &bytes[0]).unwrap(),
            known(&lab, &kek, (2, 2), &bytes[1]).unwrap(),
        ];
        let key = join(&lab, &parts).unwrap();
        let back = if clear {
            let whole = xor(&[&bytes[0], &bytes[1]]);
            let block = KeyBlock::new(KeyFormatType::Raw, whole)
                .cryptographic_algorithm(A::Aes)
                .cryptographic_length(256);
            brings(&lab, &ManagedObject::SymmetricKey(block), both()).unwrap()
        } else {
            let left = lab
                .wrapped(&key, wrapped_with(&lab::wrapping::kek(&lab)))
                .unwrap();
            let reason = Some(RevocationReasonCode::CessationOfOperation);
            lab.revoke(V, &key, reason, None).unwrap();
            lab.destroy(&key).unwrap();
            brings(&lab, &left, both()).unwrap()
        };
        compromise(&lab, &back);
        assert_eq!(join(&lab, &parts), Err(DENIED), "in the clear: {clear}");
        lab.settled();
    }
}

fn checked_with(parts: &[String], value: &[u8]) -> JoinSplitKeyRequest {
    let value = kmipkit::ttlv::Value::ByteString(value.to_vec());
    let said = vec![
        Attribute::ActivationDate(COME),
        ours("KeyCheckValue", value),
    ];
    joining(parts, Some(said))
}

/// Who joins says which key it is to be: parts of two keys that are mixed make none, and are tied to nothing.
#[test]
fn a_key_that_is_not_the_one_whose_check_value_is_said_is_not_made() {
    let lab = Lab::software();
    let kek = receiver(&lab);
    let bring = |number, byte: u8| known(&lab, &kek, (number, 2), &[byte; 32]).unwrap();
    let one = [bring(1, 0x11), bring(2, 0x23)];
    let other = [bring(1, 0x47), bring(2, 0x5A)];
    // The check value of a key of AES is the beginning of the CMAC of nothing but zeros.
    let of = |parts: [u8; 2]| {
        let key = PKey::cmac(&Cipher::aes_256_cbc(), &[parts[0] ^ parts[1]; 32]).unwrap();
        let mut signer = openssl::sign::Signer::new_without_digest(&key).unwrap();
        signer.sign_oneshot_to_vec(&[0; 16]).unwrap()
    };
    let right = of([0x11, 0x23]);
    let ask = |parts: &[String], value: &[u8]| join_as(&lab, "lab", V, &checked_with(parts, value));
    let count = lab.objects().len();
    let mixed = [one[0].clone(), other[1].clone()];
    assert_eq!(ask(&mixed, &right[..5]), Err(R::InvalidAttributeValue));
    // With fewer bytes than three it would be right by chance, soon.
    for short in 0..3 {
        assert_eq!(ask(&mixed, &right[..short]), Err(R::InvalidAttributeValue));
    }
    assert_eq!(lab.objects().len(), count);
    ask(&one, &right[..3]).unwrap();
    ask(&one, &right[..5]).unwrap();
    join(&lab, &other).unwrap();
    lab.settled();
}

/// The key that was not the one is not left in the backend.
#[test]
fn a_key_that_was_not_the_one_is_not_left() {
    let lab = Lab::new();
    let parts = split(&lab, 2);
    let keys = lab.keys().len();
    let answer = join_as(&lab, "lab", V, &checked_with(&parts, &[0; 5]));
    assert_eq!(answer, Err(R::InvalidAttributeValue));
    assert_eq!(lab.keys().len(), keys);
    join(&lab, &parts).unwrap();
    lab.settled();
}

/// A *Key Role Type* says what a key is for before its mask does, as in a *Create*.
#[test]
fn the_role_of_a_key_in_parts_goes_before_its_mask() {
    let lab = Lab::software();
    let role = CryptographicParameters {
        key_role_type: Some(kmipkit::spec::KeyRoleType::Zpk.into()),
        ..CryptographicParameters::new()
    };
    let role = Attribute::CryptographicParameters(role);
    let whole = made_with(&lab, 128, both(), vec![role.clone()]).unwrap();
    let mut request = asking(A::Aes, 128, both(), 2);
    request.attributes.push(role);
    let parts = split_as(&lab, V, &request).unwrap();
    let key = join(&lab, &parts).unwrap();
    for id in [&whole, &parts[0], &key] {
        assert!(lab.attributes(V, id).contains(&text("KeyUsage", "P0")));
    }
    lab.settled();
}

/// A key is of the same parts always, and who shares it again in others is told that, and not that a
/// part is wrong.
#[test]
fn a_key_is_not_joined_again_of_other_parts() {
    let lab = Lab::software();
    let kek = receiver(&lab);
    let of = |bytes: [u8; 2]| {
        let bring = |(number, byte)| known(&lab, &kek, (number, 2), &[byte; 32]).unwrap();
        [(1, bytes[0]), (2, bytes[1])].map(bring)
    };
    // 0x31 ^ 0x5A = 0x11 ^ 0x7A.
    join(&lab, &of([0x31, 0x5A])).unwrap();
    let other = joining(
        &of([0x11, 0x7A]),
        Some(vec![Attribute::ActivationDate(COME)]),
    );
    let item = RequestBatchItem::new(Operation::JoinSplitKey, other.encode(V).unwrap());
    let response = lab.ask_as("lab", &batch(V, vec![item]));
    let said = response.batch_items[0].result_message.clone().unwrap();
    assert!(said.contains("was joined of other parts before"), "{said}");
    lab.settled();
}
