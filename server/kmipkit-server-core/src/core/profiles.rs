//! Which server profiles this server fulfils as it is running, for *Query
//! Profiles* (decision 0069).
//!
//! None of KMIP 3.0: a mandatory case of its *Baseline Server*, BL-M-20-30,
//! contradicts the specification and does not pass (decision 0078).
//!
//! A profile is here if the continuous integration plays its mandatory cases
//! of KMIP 2.0 and 2.1 and they pass. It is said if the server has every
//! operation and object the profile names, and the backend, every key that
//! its mandatory cases make, keep or use.

use kmipkit::spec::{CryptographicAlgorithm as A, ObjectType, Operation, ProfileName, Tag};
use kmipkit_plugin::{Call as Declared, Capabilities, KeyClass};

/// A call of the contract, and a key it has to take.
type Need = (Declared, KeyClass, Option<A>, u32);

/// *Baseline Server*, which every other profile asks for too (Profiles 2.0
/// and 2.1, section 5.1.2). The two the server sends, *Notify* and *Put*,
/// come with *Set Endpoint Role*.
const BASELINE: [Operation; 21] = [
    Operation::Activate,
    Operation::AddAttribute,
    Operation::AdjustAttribute,
    Operation::Check,
    Operation::DeleteAttribute,
    Operation::Destroy,
    Operation::DiscoverVersions,
    Operation::Export,
    Operation::Get,
    Operation::GetAttributeList,
    Operation::GetAttributes,
    Operation::Import,
    Operation::Interop,
    Operation::ModifyAttribute,
    Operation::Locate,
    Operation::Log,
    Operation::Query,
    Operation::Register,
    Operation::Revoke,
    Operation::SetAttribute,
    Operation::SetEndpointRole,
];

/// The cases BL-M register these, and get their material back.
const BASELINE_KEYS: [Need; 5] = [
    (Declared::ImportKey, KeyClass::Symmetric, Some(A::Aes), 128),
    (Declared::ImportKey, KeyClass::Private, Some(A::Rsa), 1024),
    (Declared::ImportKey, KeyClass::Private, Some(A::Dsa), 512),
    (Declared::ImportKey, KeyClass::SecretData, None, 0),
    (Declared::ImportKey, KeyClass::Opaque, None, 0),
];

/// What a profile adds to *Baseline Server*.
type Profile = (
    ProfileName,
    &'static [Operation],
    &'static [ObjectType],
    &'static [Need],
);

const CREATED: [Need; 4] = [
    (Declared::CreateKey, KeyClass::Symmetric, Some(A::Aes), 128),
    (Declared::CreateKey, KeyClass::Symmetric, Some(A::Aes), 192),
    (Declared::CreateKey, KeyClass::Symmetric, Some(A::Aes), 256),
    (
        Declared::CreateKey,
        KeyClass::Symmetric,
        Some(A::TripleDes),
        168,
    ),
];

const PROFILES: [Profile; 7] = [
    (ProfileName::BaselineServer, &[], &[], &[]),
    (
        ProfileName::SymmetricKeyLifecycleServer,
        &[Operation::Create],
        &[ObjectType::SymmetricKey],
        &CREATED,
    ),
    (
        ProfileName::SymmetricKeyFoundryServer,
        &[Operation::Create],
        &[ObjectType::SymmetricKey],
        &CREATED,
    ),
    (
        ProfileName::AsymmetricKeyLifecycleServer,
        &[Operation::CreateKeyPair],
        &[ObjectType::PublicKey, ObjectType::PrivateKey],
        &[(
            Declared::CreateKeyPair,
            KeyClass::Private,
            Some(A::Rsa),
            2048,
        )],
    ),
    (
        ProfileName::BasicCryptographicServer,
        &[Operation::Encrypt, Operation::Decrypt],
        &[],
        &[
            (Declared::Crypt, KeyClass::Symmetric, Some(A::Aes), 128),
            (Declared::Crypt, KeyClass::Symmetric, Some(A::Aes), 192),
            (Declared::Crypt, KeyClass::Symmetric, Some(A::Aes), 256),
            (Declared::Crypt, KeyClass::Symmetric, Some(A::ChaCha20), 256),
            (
                Declared::Crypt,
                KeyClass::Symmetric,
                Some(A::ChaCha20Poly1305),
                256,
            ),
        ],
    ),
    // The bytes are the server's if the backend gives none (decision 0079).
    (
        ProfileName::RngCryptographicServer,
        &[Operation::RngRetrieve, Operation::RngSeed],
        &[],
        &[],
    ),
    (
        ProfileName::AdvancedCryptographicServer,
        &[
            Operation::Decrypt,
            Operation::Encrypt,
            Operation::Hash,
            Operation::Mac,
            Operation::MacVerify,
            Operation::RngRetrieve,
            Operation::RngSeed,
            Operation::Sign,
            Operation::SignatureVerify,
        ],
        &[
            ObjectType::SymmetricKey,
            ObjectType::PublicKey,
            ObjectType::PrivateKey,
        ],
        &[
            (Declared::ImportKey, KeyClass::Private, Some(A::Rsa), 2048),
            (Declared::Crypt, KeyClass::Private, Some(A::Rsa), 2048),
            (Declared::Sign, KeyClass::Private, Some(A::Rsa), 2048),
            (Declared::Verify, KeyClass::Private, Some(A::Rsa), 2048),
            (Declared::Mac, KeyClass::Symmetric, Some(A::HmacSha256), 128),
            (
                Declared::VerifyMac,
                KeyClass::Symmetric,
                Some(A::HmacSha256),
                128,
            ),
        ],
    ),
];

/// Whether the backend declares the call for this key.
fn takes(able: &Capabilities, (call, class, algorithm, bits): &Need) -> bool {
    able.supports.iter().any(|support| {
        support.call == *call
            && support.class.is_none_or(|of| of == *class)
            && support
                .algorithm
                .is_none_or(|of| of.known().is_some_and(|of| Some(of) == *algorithm))
            && (support.lengths.is_empty() || support.lengths.contains(bits))
    })
}

/// The profiles that a server fulfils with these operations, these objects
/// and this backend, if its TLS does too.
pub(super) fn fulfilled(
    operations: &[Operation],
    objects: &[ObjectType],
    able: &Capabilities,
) -> Vec<ProfileName> {
    let does = |all: &[Operation]| all.iter().all(|one| operations.contains(one));
    // With a backend that keeps the state, the dates that move it are
    // refused (docs/objects.md), and the profile has them.
    let baseline = does(&BASELINE)
        && !able.keeps.contains(&Tag::State)
        && able.declares(Declared::ExportKey)
        && BASELINE_KEYS.iter().all(|need| takes(able, need));
    let more = |(_, asked, of, needs): &&Profile| {
        baseline
            && does(asked)
            && of.iter().all(|one| objects.contains(one))
            && needs.iter().all(|need| takes(able, need))
    };
    let all = PROFILES.iter().filter(more);
    all.map(|(name, ..)| *name).collect()
}

#[cfg(test)]
mod tests {
    use kmipkit::spec::ProtectionStorageMask;
    use kmipkit_plugin::{Storage, Support};

    use super::*;

    #[test]
    fn a_profile_goes_with_anything_it_needs() {
        let mut able = Capabilities::new(
            Storage::InReference,
            ProtectionStorageMask::SOFTWARE,
            1,
            1 << 20,
        );
        able.supports.push(Support::new(Declared::ExportKey));
        for (call, class, algorithm, bits) in BASELINE_KEYS
            .iter()
            .chain(PROFILES.iter().flat_map(|profile| profile.3))
        {
            let algorithm = algorithm.map(Into::into);
            let lengths = Some(*bits).filter(|bits| *bits > 0);
            let lengths: Vec<u32> = lengths.into_iter().collect();
            able.supports
                .push(Support::keys(*call, *class, algorithm, &lengths));
        }
        let mut operations = BASELINE.to_vec();
        operations.extend(PROFILES.iter().flat_map(|profile| profile.1));
        let objects = [
            ObjectType::SymmetricKey,
            ObjectType::PublicKey,
            ObjectType::PrivateKey,
        ];
        let all = PROFILES.map(|profile| profile.0);
        assert_eq!(fulfilled(&operations, &objects, &able), all);

        // Without any operation of Baseline there is none at all; without
        // one of another profile, that one goes.
        for gone in &operations {
            let left: Vec<Operation> = operations.iter().copied().filter(|o| o != gone).collect();
            let expected: Vec<ProfileName> = PROFILES
                .iter()
                .filter(|profile| !BASELINE.contains(gone) && !profile.1.contains(gone))
                .map(|profile| profile.0)
                .collect();
            assert_eq!(fulfilled(&left, &objects, &able), expected, "{gone:?}");
        }
        for at in 0..able.supports.len() {
            let mut less = able.clone();
            let gone = less.supports.remove(at);
            // The two profiles of symmetric keys ask for the same ones.
            less.supports.retain(|support| *support != gone);
            let left = fulfilled(&operations, &objects, &less);
            assert!(left.len() < all.len(), "{gone:?}");
        }
        assert_eq!(
            fulfilled(&operations, &objects[..1], &able),
            [all[0], all[1], all[2], all[4], all[5]]
        );
        able.keeps.push(Tag::State);
        assert_eq!(fulfilled(&operations, &objects, &able), []);
    }
}
