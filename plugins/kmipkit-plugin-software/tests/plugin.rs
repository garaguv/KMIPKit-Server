//! What the checker cannot see: the seal of a reference, the master key
//! and its file, and what the plugin refuses.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, HashingAlgorithm, KeyFormatType, PaddingMethod,
    ProtectionStorageMask, RecommendedCurve,
};
use kmipkit_plugin::{
    Backend, BackendError, CONTRACT, Call, Config, ContractVersion, CreateKey, Crypt, Crypted,
    Destroyed, Direction, ErrorKind, ImportKey, KeyClass, KeyRef, KeySpec, Listing, Material,
    ObjectId, Plugin, Step, Storage, StreamRef,
};
use kmipkit_plugin_software::{MasterKeyFile, Settings, SoftwarePlugin, create_master_key_file};

use common::{ctx, hex, id, import, symmetric, unhex, usage};

use CryptographicAlgorithm::{Aes, ChaCha20, ChaCha20Poly1305, TripleDes};

fn kind<T>(answer: Result<T, BackendError>) -> ErrorKind {
    match answer {
        Ok(_) => panic!("the call was not refused"),
        Err(refused) => refused.kind,
    }
}

fn mode(mode: BlockCipherMode) -> CryptographicParameters {
    CryptographicParameters::new().block_cipher_mode(mode)
}

/// A request, with everything a test may want to give.
struct Ask<'a> {
    direction: Direction,
    parameters: &'a CryptographicParameters,
    data: &'a [u8],
    iv: Option<&'a [u8]>,
    aad: Option<&'a [u8]>,
    tag: Option<&'a [u8]>,
    step: Step,
}

impl<'a> Ask<'a> {
    fn new(direction: Direction, parameters: &'a CryptographicParameters, data: &'a [u8]) -> Self {
        Ask {
            direction,
            parameters,
            data,
            iv: None,
            aad: None,
            tag: None,
            step: Step::Whole,
        }
    }

    fn encrypt(parameters: &'a CryptographicParameters, data: &'a [u8]) -> Self {
        Ask::new(Direction::Encrypt, parameters, data)
    }

    fn decrypt(parameters: &'a CryptographicParameters, data: &'a [u8]) -> Self {
        Ask::new(Direction::Decrypt, parameters, data)
    }

    fn iv(mut self, iv: &'a [u8]) -> Self {
        self.iv = Some(iv);
        self
    }

    fn aad(mut self, aad: &'a [u8]) -> Self {
        self.aad = Some(aad);
        self
    }

    fn tag(mut self, tag: &'a [u8]) -> Self {
        self.tag = Some(tag);
        self
    }

    fn step(mut self, step: Step) -> Self {
        self.step = step;
        self
    }

    fn of(
        self,
        backend: &dyn Backend,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Crypted, BackendError> {
        let mut request = Crypt::new(self.direction, self.parameters, self.data);
        (request.iv, request.aad, request.tag) = (self.iv, self.aad, self.tag);
        request.step = self.step;
        backend.crypt(&ctx(), id, key, &request)
    }
}

// --- The reference ------------------------------------------------------------

#[test]
fn a_reference_pasted_on_another_object_does_not_open() {
    let backend = common::backend("pasted", "");
    let (ours, theirs) = (id("object-a"), id("object-b"));
    let key = import(&*backend, &ours, Aes, 128, &[7; 16]).key;
    // Its own object opens it.
    assert_eq!(
        *backend.export_key(&ctx(), &ours, &key).unwrap().bytes,
        [7; 16]
    );

    let parameters = mode(BlockCipherMode::Ecb);
    assert_eq!(
        kind(backend.describe_key(&ctx(), &theirs, &key)),
        ErrorKind::Denied
    );
    assert_eq!(
        kind(backend.export_key(&ctx(), &theirs, &key)),
        ErrorKind::Denied
    );
    assert_eq!(
        kind(backend.refresh_ref(&ctx(), &theirs, &key)),
        ErrorKind::Denied
    );
    let encrypt = Ask::encrypt(&parameters, &[0; 16]).of(&*backend, &theirs, &key);
    assert_eq!(kind(encrypt), ErrorKind::Denied);
    // An identifier that only starts the same is another object too.
    assert_eq!(
        kind(backend.describe_key(&ctx(), &id("object-"), &key)),
        ErrorKind::Denied
    );
    assert_eq!(
        kind(backend.describe_key(&ctx(), &id("object-aa"), &key)),
        ErrorKind::Denied
    );
}

#[test]
fn a_reference_changed_anywhere_does_not_open() {
    let backend = common::backend("changed", "");
    let object = id("object");
    let key = import(&*backend, &object, Aes, 256, &[9; 32]).key;

    for at in 0..key.0.len() {
        for bit in [0x01, 0x80] {
            let mut changed = key.clone();
            changed.0[at] ^= bit;
            let expected = match at {
                // Another format: not a reference of the plugin.
                0 => ErrorKind::KeyNotFound,
                // Another master key, which the settings do not name.
                1..=4 => ErrorKind::Unavailable,
                // The nonce, the sealed record or the tag.
                _ => ErrorKind::Denied,
            };
            let answer = backend.export_key(&ctx(), &object, &changed);
            assert_eq!(kind(answer), expected, "byte {at}");
        }
    }
    // Shorter, longer, and nothing at all.
    for length in 0..key.0.len() {
        let answer = backend.describe_key(&ctx(), &object, &KeyRef(key.0[..length].to_vec()));
        let kind = kind(answer);
        assert!(
            matches!(kind, ErrorKind::KeyNotFound | ErrorKind::Denied),
            "{length}: {kind:?}"
        );
    }
    let longer = KeyRef([key.0.as_slice(), &[0]].concat());
    assert_eq!(
        kind(backend.describe_key(&ctx(), &object, &longer)),
        ErrorKind::Denied
    );
}

/// The master key of the test below. Not a secret: it is written here.
const GOLDEN_MASTER: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
/// A reference of format 1, made once by this plugin with the master key
/// above as number 1, for the object `golden-object`: the AES key of 128
/// bits `a0a1...af`, which may leave.
const GOLDEN_REFERENCE: &str = "0100000001b2a387b85db69d0b152a8f47d04a258e1824ca9f232c28c1f\
                                47ea53b113b923b21b7b0033bc04978ae6c357206f8055acc97db2adada";

fn golden_backend(test: &str) -> Box<dyn Backend> {
    let file = common::folder(test).join("master-1.key");
    std::fs::write(&file, format!("{GOLDEN_MASTER}\n")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    common::open(&common::settings(&[(1, &file)], 1, ""))
}

/// A reference is for ever: one made by the first version of the plugin
/// opens with every later one. This test fails the day the format moves.
#[test]
fn a_reference_of_format_1_made_long_ago_still_opens() {
    let backend = golden_backend("golden");
    let (object, key) = (id("golden-object"), KeyRef(unhex(GOLDEN_REFERENCE)));
    let material = backend.export_key(&ctx(), &object, &key).unwrap();
    assert_eq!(hex(&material.bytes), "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    let facts = backend.describe_key(&ctx(), &object, &key).unwrap();
    assert_eq!(facts.spec, symmetric(Aes, 128));
    assert!(facts.extractable);
    assert_eq!(backend.refresh_ref(&ctx(), &object, &key).unwrap(), None);
}

/// The format is the one of decision record 0016: this test opens a
/// reference with OpenSSL alone, following the record and not the code.
#[test]
fn the_format_of_a_reference_is_the_one_written_down() {
    let backend = golden_backend("format");
    let object = id("an object");
    let material = unhex("00112233445566778899aabbccddeeff0011223344556677");
    let made = import(&*backend, &object, TripleDes, 168, &material).key.0;

    // The format, the number of the master key, the nonce, the record, the tag.
    assert_eq!(made.len(), 1 + 4 + 12 + (10 + material.len()) + 16);
    assert_eq!(made[..5], [1, 0, 0, 0, 1]);
    let (nonce, sealed) = made[5..].split_at(12);
    let (sealed, tag) = sealed.split_at(sealed.len() - 16);
    let aad = [&made[..5], object.0.as_bytes()].concat();
    let record = openssl::symm::decrypt_aead(
        openssl::symm::Cipher::aes_256_gcm(),
        &unhex(GOLDEN_MASTER),
        Some(nonce),
        &aad,
        sealed,
        tag,
    )
    .unwrap();
    // Symmetric; may leave, and has an algorithm; 3DES; 168 bits.
    let triple_des = kmipkit_plugin::kmipkit::spec::Enumeration::value(TripleDes);
    assert_eq!(record[..2], [1, 1 | 2]);
    assert_eq!(record[2..6], triple_des.to_be_bytes());
    assert_eq!(record[6..10], 168_u32.to_be_bytes());
    assert_eq!(record[10..], material);

    // A key that stays, and a class with no algorithm.
    let secret = Material::clear(KeyClass::SecretData, b"a password".as_slice());
    let spec = KeySpec::new(KeyClass::SecretData, None, 80);
    let request = ImportKey::new(object.clone(), spec, usage(), false, secret);
    let made = backend.import_key(&ctx(), &request).unwrap().key.0;
    let (sealed, tag) = made[17..].split_at(made.len() - 17 - 16);
    let record = openssl::symm::decrypt_aead(
        openssl::symm::Cipher::aes_256_gcm(),
        &unhex(GOLDEN_MASTER),
        Some(&made[5..17]),
        &[&made[..5], object.0.as_bytes()].concat(),
        sealed,
        tag,
    )
    .unwrap();
    assert_eq!(record[..10], [3, 0, 0, 0, 0, 0, 0, 0, 0, 80]);
    assert_eq!(&record[10..], b"a password");
}

#[test]
fn two_seals_of_one_key_share_nothing() {
    let backend = common::backend("nonces", "");
    let object = id("object");
    let first = import(&*backend, &object, Aes, 128, &[5; 16]).key.0;
    let second = import(&*backend, &object, Aes, 128, &[5; 16]).key.0;
    assert_eq!(first[..5], second[..5]);
    // The nonce, and with it everything after.
    assert_ne!(first[5..17], second[5..17]);
    assert_ne!(first[17..33], second[17..33]);
}

// --- The master key -----------------------------------------------------------

fn new_key(folder: &Path, name: &str) -> std::path::PathBuf {
    let file = folder.join(name);
    create_master_key_file(&file).unwrap();
    file
}

#[test]
fn replacing_the_master_key() {
    let folder = common::folder("replacing");
    let (first, second) = (new_key(&folder, "1.key"), new_key(&folder, "2.key"));
    let object = id("object");

    // The server ran with key 1.
    let backend = common::open(&common::settings(&[(1, &first)], 1, ""));
    let request = CreateKey::new(object.clone(), symmetric(Aes, 256), usage(), true);
    let created = backend.create_key(&ctx(), &request).unwrap();
    let old = created.key;
    let material = backend.export_key(&ctx(), &object, &old).unwrap().bytes;
    assert_eq!(backend.refresh_ref(&ctx(), &object, &old).unwrap(), None);
    drop(backend);

    // The operator adds key 2 and seals with it. The old reference opens,
    // and refresh_ref gives the new one, of the same key.
    let both = common::settings(&[(1, &first), (2, &second)], 2, "");
    let backend = common::open(&both);
    assert_eq!(
        backend.describe_key(&ctx(), &object, &old).unwrap(),
        created.facts
    );
    let new = backend
        .refresh_ref(&ctx(), &object, &old)
        .unwrap()
        .expect("a new reference");
    assert_ne!(new, old);
    assert_eq!(new.0[..5], [1, 0, 0, 0, 2]);
    assert_eq!(
        backend.describe_key(&ctx(), &object, &new).unwrap(),
        created.facts
    );
    assert_eq!(
        backend.export_key(&ctx(), &object, &new).unwrap().bytes,
        material
    );
    // The new one is the current one; the old one stays good, and is still old.
    assert_eq!(backend.refresh_ref(&ctx(), &object, &new).unwrap(), None);
    assert_eq!(
        backend.export_key(&ctx(), &object, &old).unwrap().bytes,
        material
    );
    assert!(
        backend
            .refresh_ref(&ctx(), &object, &old)
            .unwrap()
            .is_some()
    );
    // What is made now is sealed with key 2.
    assert_eq!(
        import(&*backend, &id("other"), Aes, 128, &[1; 16]).key.0[..5],
        [1, 0, 0, 0, 2]
    );
    // A new reference is bound to its object like any other.
    assert_eq!(
        kind(backend.describe_key(&ctx(), &id("other"), &new)),
        ErrorKind::Denied
    );
    drop(backend);

    // The operator removes key 1. The new reference opens. The old one is
    // out of reach, and is not said to be destroyed.
    let backend = common::open(&common::settings(&[(2, &second)], 2, ""));
    assert_eq!(
        backend.export_key(&ctx(), &object, &new).unwrap().bytes,
        material
    );
    let refused = backend.describe_key(&ctx(), &object, &old).unwrap_err();
    assert_eq!(refused.kind, ErrorKind::Unavailable);
    assert!(refused.detail.contains("master key 1"), "{refused}");
    assert_eq!(
        kind(backend.refresh_ref(&ctx(), &object, &old)),
        ErrorKind::Unavailable
    );
    drop(backend);

    // Key 1 comes back: so does the old reference.
    let backend = common::open(&both);
    assert_eq!(
        backend.export_key(&ctx(), &object, &old).unwrap().bytes,
        material
    );
    drop(backend);

    // Another key under the number 1 opens nothing of the first.
    let third = new_key(&folder, "3.key");
    let backend = common::open(&common::settings(&[(1, &third)], 1, ""));
    assert_eq!(
        kind(backend.describe_key(&ctx(), &object, &old)),
        ErrorKind::Denied
    );
}

fn open_with(file: &Path) -> Result<Box<dyn Backend>, BackendError> {
    SoftwarePlugin.open(&Config::new(common::settings(&[(1, file)], 1, "")))
}

fn bad_settings(file: &Path) -> BackendError {
    let Err(refused) = open_with(file) else {
        panic!("the plugin opened with {}", file.display());
    };
    assert_eq!(refused.kind, ErrorKind::BadSettings, "{refused}");
    refused
}

#[test]
fn a_master_key_file_others_can_open_is_refused() {
    let folder = common::folder("permissions");
    let file = new_key(&folder, "master.key");
    let set = |mode| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode));

    for open in [
        0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o644, 0o666, 0o777,
    ] {
        set(open).unwrap();
        let refused = bad_settings(&file);
        assert!(refused.detail.contains("chmod 600"), "{open:o}: {refused}");
        assert!(
            refused.detail.contains("master key 1"),
            "{open:o}: {refused}"
        );
    }
    for private in [0o600, 0o400] {
        set(private).unwrap();
        assert!(open_with(&file).is_ok(), "{private:o}");
    }
}

#[test]
fn a_missing_master_key_file_is_an_error_and_none_is_made() {
    let folder = common::folder("missing");
    let file = folder.join("master.key");
    for _ in 0..2 {
        let refused = bad_settings(&file);
        assert!(
            refused.detail.contains("never makes a master key"),
            "{refused}"
        );
    }
    assert!(!file.exists());
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    // A folder is not a file.
    bad_settings(&folder);
}

#[test]
fn a_file_that_is_not_a_master_key_is_refused_and_not_quoted() {
    let folder = common::folder("not-a-key");
    let file = folder.join("master.key");
    let key = "5ec2e7".repeat(11);
    let key = &key[..64];
    let texts = [
        String::new(),
        "\n".to_owned(),
        key[..63].to_owned(),
        format!("{key}5e"),
        format!("{key}\n{key}\n"),
        format!("{key}\n\n"),
        format!(" {key}"),
        format!("{}zz", &key[..62]),
        format!("{}+1", &key[..62]),
        key.repeat(40),
    ];
    for text in &texts {
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let refused = bad_settings(&file);
        assert!(
            refused.detail.contains("64 hexadecimal digits"),
            "{refused}"
        );
        assert!(!refused.detail.contains("5ec2e7"), "{refused}");
    }
    // One line, with either end of line or none, in either case of letter.
    for text in [
        key.to_owned(),
        format!("{key}\n"),
        format!("{key}\r\n"),
        key.to_uppercase(),
    ] {
        std::fs::write(&file, text).unwrap();
        assert!(open_with(&file).is_ok());
    }
}

#[test]
fn create_master_key_file_makes_a_private_file_and_never_writes_over_one() {
    let folder = common::folder("create");
    let file = new_key(&folder, "master.key");
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let text = std::fs::read_to_string(&file).unwrap();
    let line = text.strip_suffix('\n').expect("one line");
    assert_eq!(line.len(), 64);
    assert!(line.bytes().all(|byte| byte.is_ascii_hexdigit()));

    // Not over a key that is there.
    let again = create_master_key_file(&file).unwrap_err();
    assert_eq!(again.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    // And each one is new.
    let other = new_key(&folder, "other.key");
    assert_ne!(std::fs::read_to_string(other).unwrap(), text);
}

/// A key that may not be there after a power cut is not a key to seal with.
#[test]
fn a_master_key_whose_folder_cannot_be_synced_is_not_left() {
    let folder = common::folder("unsynced");
    // Files are made in it, and it cannot be opened.
    let mode = |mode| std::fs::set_permissions(&folder, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o300);
    // Nothing is closed to root.
    let closed = std::fs::File::open(&folder).is_err();
    let made = create_master_key_file(&folder.join("master.key"));
    mode(0o700);
    if closed {
        assert_eq!(
            made.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    }
}

#[test]
fn one_key_under_two_numbers_is_refused() {
    let folder = common::folder("copied");
    let first = new_key(&folder, "1.key");
    let copy = folder.join("2.key");
    std::fs::copy(&first, &copy).unwrap();
    let settings = common::settings(&[(1, &first), (2, &copy)], 2, "");
    let Err(refused) = SoftwarePlugin.open(&Config::new(settings)) else {
        panic!("a copied key was taken as a new one");
    };
    assert_eq!(refused.kind, ErrorKind::BadSettings);
    assert!(refused.detail.contains("the same key"), "{refused}");
}

#[test]
fn opening() {
    let folder = common::folder("opening");
    let file = new_key(&folder, "master.key");
    let text = common::settings(&[(1, &file)], 1, "");

    // With the settings as text, and with the settings already read.
    let settings = Settings::from_json(&text).unwrap();
    let key = MasterKeyFile {
        number: 1,
        file: file.clone(),
    };
    assert_eq!(settings, Settings::new(vec![key], 1));
    let backend = kmipkit_plugin_software::open(&settings).unwrap();
    // The two open the same keys.
    let made = import(&*backend, &id("object"), Aes, 128, &[3; 16]).key;
    let other = common::open(&text);
    assert_eq!(
        *other
            .export_key(&ctx(), &id("object"), &made)
            .unwrap()
            .bytes,
        [3; 16]
    );

    // Settings made by a program are checked like the others.
    let mut wrong = settings.clone();
    wrong.seal_with = 2;
    let Err(refused) = kmipkit_plugin_software::open(&wrong) else {
        panic!("opened with a key that is not there");
    };
    assert_eq!(refused.kind, ErrorKind::BadSettings);

    // Another version of the contract.
    let mut config = Config::new(text);
    config.core = ContractVersion {
        major: CONTRACT.major + 1,
        minor: 0,
    };
    let Err(refused) = SoftwarePlugin.open(&config) else {
        panic!("opened for a server of another contract");
    };
    assert_eq!(refused.kind, ErrorKind::NotSupported);
    assert_eq!(SoftwarePlugin.info().name, "software");
}

#[test]
fn what_the_plugin_declares() {
    let backend = common::backend(
        "declares",
        r#", "max_concurrent": 5, "max_message_bytes": 4096"#,
    );
    let capabilities = backend.capabilities();
    assert_eq!(capabilities.storage, Storage::InReference);
    assert_eq!(capabilities.protection, ProtectionStorageMask::SOFTWARE);
    assert_eq!(
        (capabilities.max_concurrent, capabilities.max_message_bytes),
        (5, 4096)
    );
    assert!(!capabilities.labels && capabilities.listing == Listing::No);
    assert!(capabilities.keeps.is_empty() && capabilities.loaded.is_empty());
    for call in [
        Call::CreateKey,
        Call::ImportKey,
        Call::ExportKey,
        Call::Crypt,
        Call::CreateKeyPair,
        Call::Sign,
        Call::Verify,
        Call::Random,
        Call::RefreshRef,
    ] {
        assert!(capabilities.declares(call), "{call:?}");
    }
    assert!(!capabilities.declares(Call::ListKeys) && !capabilities.declares(Call::FindKey));

    // The limit of a message is the one of the settings.
    let object = id("object");
    let key = import(&*backend, &object, Aes, 128, &[1; 16]).key;
    let parameters = mode(BlockCipherMode::Ecb);
    let large = vec![0; 4096 + 16];
    let answer = Ask::encrypt(&parameters, &large).of(&*backend, &object, &key);
    assert_eq!(kind(answer), ErrorKind::NoSpace);
    assert!(
        Ask::encrypt(&parameters, &large[..4096])
            .of(&*backend, &object, &key)
            .is_ok()
    );
}

// --- Keys ---------------------------------------------------------------------

#[test]
fn keys_of_every_kind_are_created() {
    let backend = common::backend("created", "");
    for (algorithm, bits, bytes) in [
        (Aes, 128, 16),
        (Aes, 192, 24),
        (Aes, 256, 32),
        (TripleDes, 168, 24),
        (TripleDes, 112, 16),
        (ChaCha20, 256, 32),
        (ChaCha20Poly1305, 256, 32),
    ] {
        let object = id(&format!("{algorithm:?}-{bits}"));
        let spec = symmetric(algorithm, bits);
        let request = CreateKey::new(object.clone(), spec.clone(), usage(), true);
        let created = backend.create_key(&ctx(), &request).unwrap();
        assert_eq!(created.facts.spec, spec);
        assert!(created.facts.extractable);
        assert_eq!(created.facts.public_key, None);
        assert_eq!(created.facts.backend_id, None);
        assert!(created.facts.kept.is_empty());

        let material = backend.export_key(&ctx(), &object, &created.key).unwrap();
        assert_eq!(
            (material.class, material.bytes.len()),
            (KeyClass::Symmetric, bytes)
        );
        // The digest is the SHA-256 of the key, as KMIP hashes a raw key.
        let [digest] = created.facts.digests.as_slice() else {
            panic!("one digest: {:?}", created.facts.digests);
        };
        assert_eq!(
            digest.hashing_algorithm,
            Enumerated::Known(HashingAlgorithm::Sha256)
        );
        assert_eq!(
            digest.key_format_type,
            Some(Enumerated::Known(KeyFormatType::Raw))
        );
        let sha256 = openssl::sha::sha256(&material.bytes);
        assert_eq!(digest.digest_value.as_deref(), Some(sha256.as_slice()));

        // Another creation is another key.
        let again = backend.create_key(&ctx(), &request).unwrap();
        let other = backend.export_key(&ctx(), &object, &again.key).unwrap();
        assert_ne!(other.bytes, material.bytes);

        // A key made to stay does not leave, and is used all the same.
        let request = CreateKey::new(object.clone(), spec, usage(), false);
        let kept = backend.create_key(&ctx(), &request).unwrap();
        assert!(!kept.facts.extractable);
        let export = backend.export_key(&ctx(), &object, &kept.key);
        assert_eq!(kind(export), ErrorKind::NotExtractable);
        assert_eq!(
            backend.describe_key(&ctx(), &object, &kept.key).unwrap(),
            kept.facts
        );
    }

    let create =
        |spec: KeySpec| backend.create_key(&ctx(), &CreateKey::new(id("no"), spec, usage(), true));
    let mut curve = symmetric(Aes, 256);
    curve.curve = Some(kmipkit_plugin::kmipkit::spec::RecommendedCurve::P256.into());
    for spec in [
        symmetric(Aes, 512),
        symmetric(Aes, 0),
        symmetric(TripleDes, 192),
        symmetric(ChaCha20, 128),
        symmetric(CryptographicAlgorithm::HmacSha1, 256),
        symmetric(CryptographicAlgorithm::Rsa, 2048),
        KeySpec::new(KeyClass::Symmetric, None, 256),
        KeySpec::new(KeyClass::SecretData, None, 256),
        KeySpec::new(KeyClass::Opaque, None, 256),
        KeySpec::new(
            KeyClass::Private,
            Some(CryptographicAlgorithm::Rsa.into()),
            2048,
        ),
        curve,
    ] {
        assert_eq!(
            kind(create(spec.clone())),
            ErrorKind::UnsupportedParameters,
            "{spec:?}"
        );
    }
}

#[test]
fn what_is_imported_is_what_is_exported() {
    let backend = common::backend("imported", "");
    let object = id("object");
    let import = |spec: KeySpec, class: KeyClass, bytes: &[u8]| {
        let material = Material::clear(class, bytes);
        let request = ImportKey::new(object.clone(), spec, usage(), true, material);
        backend.import_key(&ctx(), &request)
    };

    let symmetric_keys = [
        (Aes, 128, 16),
        (Aes, 192, 24),
        (Aes, 256, 32),
        (TripleDes, 168, 24),
    ];
    for (algorithm, bits, bytes) in symmetric_keys {
        let material: Vec<u8> = (0..bytes).collect();
        let created = import(symmetric(algorithm, bits), KeyClass::Symmetric, &material).unwrap();
        assert_eq!(created.facts.spec, symmetric(algorithm, bits));
        assert_eq!(created.facts.digests.len(), 1);
        let exported = backend.export_key(&ctx(), &object, &created.key).unwrap();
        assert_eq!(*exported.bytes, material);
        // One byte more or less is not that key.
        for wrong in [bytes - 1, bytes + 1] {
            let material = vec![1; wrong as usize];
            let answer = import(symmetric(algorithm, bits), KeyClass::Symmetric, &material);
            assert_eq!(kind(answer), ErrorKind::BadParameters);
        }
    }

    // Secret data and opaque objects: any bytes, and no digest of ours.
    for class in [KeyClass::SecretData, KeyClass::Opaque] {
        for bytes in [&b"p"[..], b"a password", &[0xA5; 4000]] {
            let spec = KeySpec::new(class, None, bytes.len() as u32 * 8);
            let created = import(spec.clone(), class, bytes).unwrap();
            assert_eq!(created.facts.spec, spec);
            assert!(created.facts.digests.is_empty());
            let described = backend.describe_key(&ctx(), &object, &created.key).unwrap();
            assert_eq!(described, created.facts);
            let exported = backend.export_key(&ctx(), &object, &created.key).unwrap();
            assert_eq!((exported.class, &exported.bytes[..]), (class, bytes));
        }
        // The size said and the bytes given must agree.
        let spec = KeySpec::new(class, None, 64);
        assert_eq!(
            kind(import(spec, class, b"seven b")),
            ErrorKind::BadParameters
        );
        // Another class than the one said.
        let spec = KeySpec::new(class, None, 128);
        let answer = import(spec, KeyClass::Symmetric, &[0; 16]);
        assert_eq!(kind(answer), ErrorKind::BadParameters);
        // Nothing, bits that are not whole bytes, and an algorithm.
        for spec in [
            KeySpec::new(class, None, 0),
            KeySpec::new(class, None, 12),
            KeySpec::new(class, Some(Aes.into()), 128),
        ] {
            let answer = import(spec, class, &[0; 16]);
            assert_eq!(kind(answer), ErrorKind::UnsupportedParameters);
        }
    }

    // The largest object a reference holds, and one byte more.
    let most = KeyRef::MAX_BYTES - 43;
    let large = vec![0x5A; most + 1];
    let spec = |bytes: usize| KeySpec::new(KeyClass::Opaque, None, bytes as u32 * 8);
    let created = import(spec(most), KeyClass::Opaque, &large[..most]).unwrap();
    assert_eq!(created.key.0.len(), KeyRef::MAX_BYTES);
    let exported = backend.export_key(&ctx(), &object, &created.key).unwrap();
    assert_eq!(*exported.bytes, large[..most]);
    let answer = import(spec(most + 1), KeyClass::Opaque, &large);
    assert_eq!(kind(answer), ErrorKind::NoSpace);

    // A symmetric key the plugin does not have.
    let hmac = symmetric(CryptographicAlgorithm::HmacSha1, 256);
    let answer = import(hmac, KeyClass::Symmetric, &[1; 32]);
    assert_eq!(kind(answer), ErrorKind::UnsupportedParameters);
}

#[test]
fn a_private_key_is_kept_as_its_pkcs8_and_says_its_public_key() {
    use openssl::pkey::PKey;

    let backend = common::backend("private", "");
    let object = id("object");
    let private = |algorithm: CryptographicAlgorithm, bits: u32| {
        KeySpec::new(KeyClass::Private, Some(algorithm.into()), bits)
    };
    let import = |spec: KeySpec, extractable: bool, bytes: &[u8]| {
        let material = Material::clear(KeyClass::Private, bytes);
        let request = ImportKey::new(object.clone(), spec, usage(), extractable, material);
        backend.import_key(&ctx(), &request)
    };
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).unwrap();
    let ec = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let mut on_p384 = private(CryptographicAlgorithm::Ec, 384);
    on_p384.curve = Some(RecommendedCurve::P384.into());
    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let dsa = PKey::from_dsa(openssl::dsa::Dsa::generate(2048).unwrap()).unwrap();
    let ed25519 = PKey::generate_ed25519().unwrap();
    let keys = [
        (private(CryptographicAlgorithm::Ed25519, 256), &ed25519),
        (private(CryptographicAlgorithm::Rsa, 2048), &rsa),
        (private(CryptographicAlgorithm::Dsa, 2048), &dsa),
        (on_p384, &ec),
    ];
    for (spec, key) in keys {
        let pkcs8 = key.private_key_to_pkcs8().unwrap();
        let created = import(spec.clone(), true, &pkcs8).unwrap();
        // Its public key, for the server.
        let facts = &created.facts;
        assert_eq!(facts.spec, spec);
        assert_eq!(facts.public_key, Some(key.public_key_to_der().unwrap()));
        assert!(facts.extractable);
        let described = backend.describe_key(&ctx(), &object, &created.key).unwrap();
        assert_eq!(&described, facts);
        let exported = backend.export_key(&ctx(), &object, &created.key).unwrap();
        assert_eq!(
            (exported.class, &exported.bytes[..]),
            (KeyClass::Private, &pkcs8[..])
        );
        // The key is sealed: nothing of it is in its reference.
        let (reference, last) = (&created.key.0, &pkcs8[pkcs8.len() - 24..]);
        assert!(!reference.windows(24).any(|window| window == last));

        // One made to stay does not leave, and still says its public key.
        let kept = import(spec.clone(), false, &pkcs8).unwrap();
        assert!(!kept.facts.extractable && kept.facts.public_key.is_some());
        let answer = backend.export_key(&ctx(), &object, &kept.key);
        assert_eq!(kind(answer), ErrorKind::NotExtractable);
        // Nothing is encrypted with a private key.
        let parameters = mode(BlockCipherMode::Ecb);
        let answer = Ask::encrypt(&parameters, &[0; 16]).of(&*backend, &object, &created.key);
        assert_eq!(kind(answer), ErrorKind::UnsupportedParameters);

        // Another size or another algorithm than the request says, what
        // is no PKCS#8, and a PKCS#8 cut short.
        let is = |algorithm: CryptographicAlgorithm| spec.algorithm == Some(algorithm.into());
        let other = match is(CryptographicAlgorithm::Rsa) {
            true => private(CryptographicAlgorithm::Dsa, 2048),
            false => private(CryptographicAlgorithm::Rsa, 2048),
        };
        let mut shorter = spec.clone();
        shorter.length_bits = 255;
        for (spec, bytes) in [
            (shorter, &pkcs8[..]),
            (other, &pkcs8[..]),
            (spec.clone(), &[0x30; 64][..]),
            (spec.clone(), &pkcs8[..pkcs8.len() - 1]),
            (spec.clone(), &[][..]),
        ] {
            assert_eq!(kind(import(spec, true, bytes)), ErrorKind::BadParameters);
        }
        // An RSA key as PKCS#1 is not the format of the contract.
        if let Ok(rsa) = key.rsa() {
            let pkcs1 = rsa.private_key_to_der().unwrap();
            let answer = import(spec.clone(), true, &pkcs1);
            assert_eq!(kind(answer), ErrorKind::BadParameters);
        }
    }

    // A curve the plugin does not have, one that is not said, another one,
    // and a curve where there is none.
    let on = |nid, bits, said: Option<RecommendedCurve>| {
        let group = openssl::ec::EcGroup::from_curve_name(nid).unwrap();
        let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
        let mut spec = private(CryptographicAlgorithm::Ec, bits);
        spec.curve = said.map(Into::into);
        kind(import(spec, true, &key.private_key_to_pkcs8().unwrap()))
    };
    let (p256, k256) = (
        openssl::nid::Nid::X9_62_PRIME256V1,
        openssl::nid::Nid::SECP256K1,
    );
    assert_eq!(on(p256, 256, None), ErrorKind::UnsupportedParameters);
    let other = Some(RecommendedCurve::Secp224k1);
    let k224 = openssl::nid::Nid::SECP224K1;
    assert_eq!(on(k224, 225, other), ErrorKind::UnsupportedParameters);
    for (nid, said) in [
        (k256, RecommendedCurve::P256),
        (p256, RecommendedCurve::P384),
    ] {
        assert_eq!(on(nid, 256, Some(said)), ErrorKind::BadParameters);
    }
    let mut curved = private(CryptographicAlgorithm::Rsa, 2048);
    curved.curve = Some(RecommendedCurve::P256.into());
    let answer = import(curved, true, &rsa.private_key_to_pkcs8().unwrap());
    assert_eq!(kind(answer), ErrorKind::UnsupportedParameters);
    // And no private key is made alone.
    let request = CreateKey::new(
        object.clone(),
        private(CryptographicAlgorithm::Rsa, 2048),
        usage(),
        true,
    );
    assert_eq!(
        kind(backend.create_key(&ctx(), &request)),
        ErrorKind::UnsupportedParameters
    );
}

#[test]
fn destroying_asks_nothing_of_the_reference() {
    let backend = common::backend("destroying", "");
    let object = id("object");
    let key = import(&*backend, &object, Aes, 128, &[1; 16]).key;
    for _ in 0..2 {
        assert_eq!(
            backend.destroy_key(&ctx(), &object, &key).unwrap(),
            Destroyed::Now
        );
    }
    let nothing = KeyRef(vec![0]);
    assert_eq!(
        backend.destroy_key(&ctx(), &object, &nothing).unwrap(),
        Destroyed::Now
    );
    // The plugin forgot nothing, because it held nothing: the destruction
    // is the server forgetting the reference.
    assert!(backend.export_key(&ctx(), &object, &key).is_ok());
}

#[test]
fn a_call_after_its_deadline_does_nothing() {
    let backend = common::backend("deadline", "");
    let object = id("object");
    let key = import(&*backend, &object, Aes, 128, &[1; 16]).key;
    let mut late = ctx();
    late.deadline = Instant::now();
    let parameters = mode(BlockCipherMode::Ecb);
    let spec = symmetric(Aes, 128);
    let create = CreateKey::new(object.clone(), spec.clone(), usage(), true);
    let material = Material::clear(KeyClass::Symmetric, [1; 16]);
    let import = ImportKey::new(object.clone(), spec, usage(), true, material);
    let request = Crypt::new(Direction::Encrypt, &parameters, &[0; 16]);
    let answers = [
        backend.describe_key(&late, &object, &key).map(drop),
        backend.destroy_key(&late, &object, &key).map(drop),
        backend.create_key(&late, &create).map(drop),
        backend.import_key(&late, &import).map(drop),
        backend.export_key(&late, &object, &key).map(drop),
        backend.crypt(&late, &object, &key, &request).map(drop),
        backend.random(&late, 16).map(drop),
        backend.refresh_ref(&late, &object, &key).map(drop),
    ];
    for answer in answers {
        assert_eq!(kind(answer), ErrorKind::Unavailable);
    }
}

#[test]
fn random_bytes_are_as_many_as_asked() {
    let backend = common::backend("random", "");
    assert!(backend.random(&ctx(), 0).unwrap().is_empty());
    let (first, second) = (
        backend.random(&ctx(), 64).unwrap(),
        backend.random(&ctx(), 64).unwrap(),
    );
    assert_eq!((first.len(), second.len()), (64, 64));
    assert_ne!(first, second);
}

// --- Encrypting ---------------------------------------------------------------

/// A key of each cipher, and the parameters that go with it.
fn ciphers(
    backend: &dyn Backend,
) -> Vec<(&'static str, ObjectId, KeyRef, CryptographicParameters)> {
    let pkcs5 = |mode: BlockCipherMode| self::mode(mode).padding_method(PaddingMethod::Pkcs5);
    let none = CryptographicParameters::new;
    [
        ("AES-ECB", Aes, 128, pkcs5(BlockCipherMode::Ecb)),
        ("AES-CBC", Aes, 192, pkcs5(BlockCipherMode::Cbc)),
        ("AES-GCM", Aes, 256, mode(BlockCipherMode::Gcm)),
        ("3DES-ECB", TripleDes, 168, pkcs5(BlockCipherMode::Ecb)),
        ("3DES-CBC", TripleDes, 168, pkcs5(BlockCipherMode::Cbc)),
        ("ChaCha20", ChaCha20, 256, none()),
        (
            "ChaCha20-Poly1305",
            ChaCha20Poly1305,
            256,
            mode(BlockCipherMode::Aead),
        ),
    ]
    .into_iter()
    .map(|(name, algorithm, bits, parameters)| {
        let object = id(name);
        let request = CreateKey::new(object.clone(), symmetric(algorithm, bits), usage(), false);
        let key = backend.create_key(&ctx(), &request).unwrap().key;
        (name, object, key, parameters)
    })
    .collect()
}

/// The length of the IV the plugin chooses, and whether the cipher has a tag.
fn shape(name: &str) -> (Option<usize>, bool) {
    match name {
        "AES-ECB" | "3DES-ECB" => (None, false),
        "AES-CBC" => (Some(16), false),
        "3DES-CBC" => (Some(8), false),
        "ChaCha20" => (Some(12), false),
        _ => (Some(12), true),
    }
}

/// The case CS-BC-M-13 of OASIS, for every cipher: with no IV the plugin
/// chooses one and gives it; to decrypt, the IV must come back.
#[test]
fn an_iv_is_chosen_when_none_is_given() {
    let backend = common::backend("random-iv", "");
    let data = unhex("010203040506070809101112131415160102030405060708091011121314151601");
    for (name, object, key, parameters) in ciphers(&*backend) {
        let (iv_bytes, has_tag) = shape(name);
        let first = Ask::encrypt(&parameters, &data)
            .of(&*backend, &object, &key)
            .unwrap();
        let second = Ask::encrypt(&parameters, &data)
            .of(&*backend, &object, &key)
            .unwrap();
        assert_eq!(first.iv.as_ref().map(Vec::len), iv_bytes, "{name}");
        assert_eq!(
            first.tag.as_ref().map(Vec::len),
            has_tag.then_some(16),
            "{name}"
        );
        assert_ne!(*first.data, data, "{name}");
        let tag = first.tag.as_deref();

        let mut decrypt = Ask::decrypt(&parameters, &first.data);
        decrypt.tag = tag;
        let Some(iv) = first.iv.as_deref() else {
            // No IV to choose: the same data encrypts to the same.
            assert_eq!(first.data, second.data, "{name}");
            let decrypted = decrypt.of(&*backend, &object, &key).unwrap();
            assert_eq!(*decrypted.data, data, "{name}");
            continue;
        };
        // Each encryption has its own IV, and so its own ciphertext.
        assert_ne!(first.iv, second.iv, "{name}");
        assert_ne!(first.data, second.data, "{name}");
        // Without the IV there is no decrypting.
        assert_eq!(
            kind(decrypt.of(&*backend, &object, &key)),
            ErrorKind::BadParameters,
            "{name}"
        );
        let mut decrypt = Ask::decrypt(&parameters, &first.data).iv(iv);
        decrypt.tag = tag;
        let decrypted = decrypt.of(&*backend, &object, &key).unwrap();
        assert_eq!(*decrypted.data, data, "{name}");
        assert_eq!((decrypted.iv, decrypted.tag), (None, None), "{name}");
    }
}

#[test]
fn long_data_in_pieces_is_the_same_as_whole() {
    let backend = common::backend("pieces", "");
    let data: Vec<u8> = (0..=255).cycle().take(1000).collect();
    for (name, object, key, parameters) in ciphers(&*backend) {
        let (iv_bytes, _) = shape(name);
        let iv = iv_bytes.map(|bytes| vec![0x1C; bytes]);
        let ask = |direction, data, step| {
            let mut ask = Ask::new(direction, &parameters, data).step(step);
            ask.iv = iv.as_deref();
            ask
        };
        let whole = ask(Direction::Encrypt, &data, Step::Whole).of(&*backend, &object, &key);
        let whole = whole.unwrap();

        // Encrypted in pieces of every size, some of them empty.
        let cuts = [0, 0, 1, 7, 8, 9, 16, 17, 100, 333, 999, 1000];
        let mut output = Vec::new();
        let mut stream: Option<StreamRef> = None;
        for pair in cuts.windows(2) {
            let piece = &data[pair[0]..pair[1]];
            let step = match stream.take() {
                None => Step::Begin,
                Some(stream) => Step::Continue(stream),
            };
            let mut ask = ask(Direction::Encrypt, piece, step);
            // The IV comes with the first piece only.
            if !matches!(ask.step, Step::Begin) {
                ask.iv = None;
            }
            let answer = ask.of(&*backend, &object, &key).unwrap();
            output.extend_from_slice(&answer.data);
            assert_eq!(answer.tag, None, "{name}");
            stream = answer.stream;
            assert!(stream.is_some(), "{name}");
        }
        let finish = Step::Finish(stream.clone().unwrap());
        let mut last = ask(Direction::Encrypt, &[], finish);
        last.iv = None;
        let last = last.of(&*backend, &object, &key).unwrap();
        output.extend_from_slice(&last.data);
        assert_eq!(output, *whole.data, "{name}");
        assert_eq!(last.tag, whole.tag, "{name}");
        assert_eq!(last.stream, None, "{name}");

        // Once finished, the long data is gone.
        let finish = Step::Finish(stream.unwrap());
        let mut again = ask(Direction::Encrypt, &[], finish);
        again.iv = None;
        assert_eq!(
            kind(again.of(&*backend, &object, &key)),
            ErrorKind::BadParameters,
            "{name}"
        );

        // Decrypted in two pieces; the tag comes with the last.
        let (head, tail) = output.split_at(500);
        let first = ask(Direction::Decrypt, head, Step::Begin).of(&*backend, &object, &key);
        let first = first.unwrap();
        let mut second = ask(
            Direction::Decrypt,
            tail,
            Step::Finish(first.stream.unwrap()),
        );
        second.iv = None;
        second.tag = whole.tag.as_deref();
        let second = second.of(&*backend, &object, &key).unwrap();
        assert_eq!([&first.data[..], &second.data[..]].concat(), data, "{name}");
    }
}

#[test]
fn long_data_is_of_one_key_and_does_not_wait_for_ever() {
    let limits = r#", "max_streams": 2, "stream_idle_seconds": 1"#;
    let backend = common::backend("streams", limits);
    let (object, other) = (id("object"), id("other"));
    let key = import(&*backend, &object, Aes, 128, &[1; 16]).key;
    let other_key = import(&*backend, &other, Aes, 128, &[2; 16]).key;
    let parameters = mode(BlockCipherMode::Ecb);
    let begin = |direction| {
        let ask = Ask::new(direction, &parameters, &[0; 16]).step(Step::Begin);
        ask.of(&*backend, &object, &key)
            .map(|answer| answer.stream.unwrap())
    };
    let go_on = |stream: StreamRef, direction, object: &ObjectId, key: &KeyRef| {
        let ask = Ask::new(direction, &parameters, &[0; 16]).step(Step::Continue(stream));
        ask.of(&*backend, object, key)
    };
    let (encrypt, decrypt) = (Direction::Encrypt, Direction::Decrypt);

    // A reference nobody was given, and one that is not even a reference.
    for unknown in [vec![0; 16], vec![], vec![1; 400]] {
        let answer = go_on(StreamRef(unknown), encrypt, &object, &key);
        assert_eq!(kind(answer), ErrorKind::BadParameters);
    }
    // With the key of another object: refused, and the long data goes on. In
    // the other direction: refused, and it ends there.
    let stream = begin(encrypt).unwrap();
    let answer = go_on(stream.clone(), encrypt, &other, &other_key);
    assert_eq!(kind(answer), ErrorKind::BadParameters);
    assert!(go_on(stream.clone(), encrypt, &object, &key).is_ok());
    let answer = go_on(stream.clone(), decrypt, &object, &key);
    assert_eq!(kind(answer), ErrorKind::BadParameters);
    let answer = go_on(stream, encrypt, &object, &key);
    assert_eq!(kind(answer), ErrorKind::BadParameters);
    // With a reference that is not the object's: as any other call.
    let stream = begin(encrypt).unwrap();
    assert_eq!(
        kind(go_on(stream.clone(), encrypt, &object, &other_key)),
        ErrorKind::Denied
    );
    assert!(go_on(stream.clone(), encrypt, &object, &key).is_ok());
    // An IV or additional data after the first piece.
    let late = Ask::encrypt(&parameters, &[0; 16]).iv(&[0; 16]);
    let answer = late
        .step(Step::Continue(stream.clone()))
        .of(&*backend, &object, &key);
    assert_eq!(kind(answer), ErrorKind::BadParameters);
    assert_eq!(
        kind(go_on(stream, encrypt, &object, &key)),
        ErrorKind::BadParameters
    );

    // Two at once, and no third.
    let (first, second) = (begin(encrypt).unwrap(), begin(decrypt).unwrap());
    assert_eq!(kind(begin(encrypt)), ErrorKind::NoSpace);
    assert!(go_on(first.clone(), encrypt, &object, &key).is_ok());
    // Left alone for longer than the settings say, they are forgotten, and
    // their places are free.
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        kind(go_on(first, encrypt, &object, &key)),
        ErrorKind::BadParameters
    );
    assert_eq!(
        kind(go_on(second, decrypt, &object, &key)),
        ErrorKind::BadParameters
    );
    assert!(begin(encrypt).is_ok() && begin(encrypt).is_ok());
}

#[test]
fn what_a_request_cannot_ask() {
    use ErrorKind::{BadParameters as Bad, UnsupportedParameters as Unsupported};
    let backend = common::backend("refused", "");
    let keys = ciphers(&*backend);
    let key = |name: &str| {
        let (_, object, key, parameters) = keys.iter().find(|key| key.0 == name).unwrap();
        (object, key, parameters.clone())
    };
    let data = [0x61; 32];
    let none = CryptographicParameters::new;
    let refused = |name: &str, ask: Ask<'_>, expected: ErrorKind, why: &str| {
        let (object, key, _) = key(name);
        let answer = ask.of(&*backend, object, key);
        assert_eq!(kind(answer), expected, "{name}: {why}");
    };

    // The mode.
    refused("AES-CBC", Ask::encrypt(&none(), &data), Bad, "no mode");
    refused("3DES-CBC", Ask::encrypt(&none(), &data), Bad, "no mode");
    for other in [
        BlockCipherMode::Ctr,
        BlockCipherMode::Cfb,
        BlockCipherMode::Xts,
    ] {
        refused(
            "AES-CBC",
            Ask::encrypt(&mode(other), &data),
            Unsupported,
            "a mode it lacks",
        );
    }
    refused(
        "3DES-CBC",
        Ask::encrypt(&mode(BlockCipherMode::Gcm), &data),
        Unsupported,
        "3DES-GCM",
    );
    refused(
        "AES-GCM",
        Ask::encrypt(&mode(BlockCipherMode::Aead), &data),
        Unsupported,
        "AEAD",
    );
    refused(
        "ChaCha20",
        Ask::encrypt(&mode(BlockCipherMode::Cbc), &data),
        Bad,
        "a mode",
    );
    let gcm = mode(BlockCipherMode::Gcm);
    refused(
        "ChaCha20-Poly1305",
        Ask::encrypt(&gcm, &data),
        Bad,
        "a mode",
    );
    // ChaCha20-Poly1305 with no mode named is itself.
    let (object, poly, _) = key("ChaCha20-Poly1305");
    assert!(
        Ask::encrypt(&none(), &data)
            .of(&*backend, object, poly)
            .is_ok()
    );

    // The algorithm of the parameters is the key's.
    let chacha = gcm.clone().cryptographic_algorithm(ChaCha20);
    refused(
        "AES-GCM",
        Ask::encrypt(&chacha, &data),
        Bad,
        "another algorithm",
    );
    let aes = gcm.clone().cryptographic_algorithm(Aes);
    let (object, aes_key, _) = key("AES-GCM");
    assert!(
        Ask::encrypt(&aes, &data)
            .of(&*backend, object, aes_key)
            .is_ok()
    );

    // The padding.
    let cbc = mode(BlockCipherMode::Cbc);
    for padding in [
        PaddingMethod::Zeros,
        PaddingMethod::AnsiX9_23,
        PaddingMethod::Oaep,
    ] {
        let padded = cbc.clone().padding_method(padding);
        refused(
            "AES-CBC",
            Ask::encrypt(&padded, &data),
            Unsupported,
            "a padding it lacks",
        );
    }
    let padded = gcm.clone().padding_method(PaddingMethod::Pkcs5);
    refused(
        "AES-GCM",
        Ask::encrypt(&padded, &data),
        Bad,
        "padding in GCM",
    );
    let padded = none().padding_method(PaddingMethod::Pkcs5);
    refused(
        "ChaCha20",
        Ask::encrypt(&padded, &data),
        Bad,
        "padding in a stream cipher",
    );
    // "None" is no padding, in any cipher.
    let unpadded = gcm.clone().padding_method(PaddingMethod::None);
    assert!(
        Ask::encrypt(&unpadded, &data)
            .of(&*backend, object, aes_key)
            .is_ok()
    );

    // The IV. The parameters do not name AES here, so the plugin checks it.
    let ecb = mode(BlockCipherMode::Ecb);
    refused(
        "AES-ECB",
        Ask::encrypt(&ecb, &data).iv(&[0; 16]),
        Bad,
        "an IV in ECB",
    );
    refused(
        "3DES-ECB",
        Ask::encrypt(&ecb, &data).iv(&[]),
        Bad,
        "an empty IV in ECB",
    );
    for wrong in [0, 3, 8, 15, 17, 32] {
        refused(
            "AES-CBC",
            Ask::encrypt(&cbc, &data).iv(&vec![0; wrong]),
            Bad,
            "the IV of CBC",
        );
    }
    for wrong in [0, 7, 9, 16] {
        refused(
            "3DES-CBC",
            Ask::encrypt(&cbc, &data).iv(&vec![0; wrong]),
            Bad,
            "the IV of 3DES",
        );
    }
    for wrong in [0, 129, 1000] {
        refused(
            "AES-GCM",
            Ask::encrypt(&gcm, &data).iv(&vec![0; wrong]),
            Bad,
            "the IV of GCM",
        );
    }
    for wrong in [0, 7, 9, 11, 13, 16] {
        let (plain, nonce) = (none(), vec![0; wrong]);
        let ask = Ask::encrypt(&plain, &data).iv(&nonce);
        refused("ChaCha20", ask, Bad, "the nonce of ChaCha20");
    }
    for wrong in [0, 8, 11, 13, 16] {
        let (plain, nonce) = (none(), vec![0; wrong]);
        let ask = Ask::encrypt(&plain, &data).iv(&nonce);
        refused(
            "ChaCha20-Poly1305",
            ask,
            Bad,
            "the nonce of ChaCha20-Poly1305",
        );
    }
    // The shortest and the longest IV of GCM.
    for bytes in [1, 128] {
        let iv = vec![7; bytes];
        let sealed = Ask::encrypt(&gcm, &data)
            .iv(&iv)
            .of(&*backend, object, aes_key)
            .unwrap();
        let tag = sealed.tag.unwrap();
        let opened = Ask::decrypt(&gcm, &sealed.data).iv(&iv).tag(&tag);
        assert_eq!(*opened.of(&*backend, object, aes_key).unwrap().data, data);
    }
    // A length of IV that is said is the length of the IV that is used.
    let said = gcm.clone().iv_length(96);
    assert!(
        Ask::encrypt(&said, &data)
            .iv(&[0; 12])
            .of(&*backend, object, aes_key)
            .is_ok()
    );
    assert!(
        Ask::encrypt(&said, &data)
            .of(&*backend, object, aes_key)
            .is_ok()
    );
    refused(
        "AES-GCM",
        Ask::encrypt(&said, &data).iv(&[0; 16]),
        Bad,
        "another length of IV",
    );
    // One the plugin does not make is refused, and the text says whose the
    // IV is.
    let longer = gcm.clone().iv_length(128);
    let own = Ask::encrypt(&longer, &data).of(&*backend, object, aes_key);
    let own = own.unwrap_err();
    assert_eq!(own.kind, Bad);
    assert!(
        own.detail.contains("the plugin makes an IV of 96 bits"),
        "{own}"
    );
    refused(
        "AES-ECB",
        Ask::encrypt(&ecb.clone().iv_length(128), &data),
        Bad,
        "an IV length in ECB",
    );

    // What says how to build the IV or where to start the counter.
    for unapplied in [
        gcm.clone().fixed_field_length(32),
        gcm.clone().invocation_field_length(64),
        gcm.clone().counter_length(32),
        gcm.clone().initial_counter_value(1),
    ] {
        refused(
            "AES-GCM",
            Ask::encrypt(&unapplied, &data),
            Unsupported,
            "fields of the IV",
        );
    }

    // The tag and the additional data.
    for wrong in [-1, 0, 1, 4, 8, 11, 17, 32] {
        let tagged = gcm.clone().tag_length(wrong);
        refused(
            "AES-GCM",
            Ask::encrypt(&tagged, &data),
            Bad,
            "the tag of GCM",
        );
    }
    for wrong in [0, 1, 8, 11, 17, 32] {
        let tagged = none().tag_length(wrong);
        refused(
            "ChaCha20-Poly1305",
            Ask::encrypt(&tagged, &data),
            Bad,
            "the tag of Poly1305",
        );
    }
    // The first bytes of the tag, as many as are said: the cases
    // CS-BC-M-CHACHA20POLY1305-1 of KMIP 2.0 and 2.1 verify 12.
    {
        let (object, poly, _) = key("ChaCha20-Poly1305");
        let (whole, short) = (none(), none().tag_length(12));
        let sealed = |parameters| {
            let ask = Ask::encrypt(parameters, &data).iv(&[9; 12]);
            ask.of(&*backend, object, poly).unwrap()
        };
        let (long, sealed) = (sealed(&whole).tag.unwrap(), sealed(&short));
        let tag = sealed.tag.unwrap();
        assert_eq!(tag, long[..12]);
        let open = |tag: &[u8]| {
            let ask = Ask::decrypt(&short, &sealed.data).iv(&[9; 12]).tag(tag);
            ask.of(&*backend, object, poly)
        };
        assert_eq!(*open(&tag).unwrap().data, data);
        let mut wrong = tag.clone();
        wrong[11] ^= 1;
        assert_eq!(kind(open(&wrong)), ErrorKind::CryptoFailure);
    }
    refused(
        "AES-CBC",
        Ask::encrypt(&cbc.clone().tag_length(16), &data),
        Bad,
        "a tag length in CBC",
    );
    refused(
        "AES-CBC",
        Ask::encrypt(&cbc, &data).aad(b"data"),
        Bad,
        "additional data in CBC",
    );
    refused(
        "ChaCha20",
        Ask::encrypt(&none(), &data).aad(b"data"),
        Bad,
        "additional data",
    );
    refused(
        "AES-CBC",
        Ask::decrypt(&cbc, &data).iv(&[0; 16]).tag(&[0; 16]),
        Bad,
        "a tag in CBC",
    );
    refused(
        "AES-GCM",
        Ask::encrypt(&gcm, &data).tag(&[0; 16]),
        Bad,
        "a tag to encrypt",
    );
    refused(
        "AES-GCM",
        Ask::decrypt(&gcm, &data).iv(&[0; 12]),
        Bad,
        "no tag to decrypt",
    );
    let short = Ask::decrypt(&gcm, &data).iv(&[0; 12]).tag(&[0; 12]);
    refused("AES-GCM", short, Bad, "a tag shorter than said");
    let begin = Ask::decrypt(&gcm, &data)
        .iv(&[0; 12])
        .tag(&[0; 16])
        .step(Step::Begin);
    refused("AES-GCM", begin, Bad, "the tag with the first piece");

    // A key that is not for encrypting.
    let secret = Material::clear(KeyClass::SecretData, b"a password".as_slice());
    let spec = KeySpec::new(KeyClass::SecretData, None, 80);
    let request = ImportKey::new(id("secret"), spec, usage(), true, secret);
    let secret = backend.import_key(&ctx(), &request).unwrap().key;
    let answer = Ask::encrypt(&ecb, &data).of(&*backend, &id("secret"), &secret);
    assert_eq!(kind(answer), Unsupported);
}

/// What a client learns from a decryption that fails is that it failed:
/// the same kind and the same words for a tag, a padding and a length.
#[test]
fn a_wrong_tag_and_a_wrong_padding_look_the_same() {
    let backend = common::backend("failures", "");
    let keys = ciphers(&*backend);
    let key = |name: &str| keys.iter().find(|key| key.0 == name).unwrap();
    let data = [0x61; 48];
    let mut failures = Vec::new();

    for name in ["AES-GCM", "ChaCha20-Poly1305"] {
        let (_, object, key, parameters) = key(name);
        let iv = [3; 12];
        let ask = Ask::encrypt(parameters, &data).iv(&iv).aad(b"header");
        let sealed = ask.of(&*backend, object, key).unwrap();
        let tag = sealed.tag.clone().unwrap();
        let decrypt = |data: &[u8], iv: &[u8], aad: &[u8], tag: &[u8]| {
            let ask = Ask::decrypt(parameters, data).iv(iv).aad(aad).tag(tag);
            ask.of(&*backend, object, key)
        };
        assert_eq!(
            *decrypt(&sealed.data, &iv, b"header", &tag).unwrap().data,
            data
        );
        let mut wrong_tag = tag.clone();
        wrong_tag[0] ^= 1;
        let mut wrong_data = sealed.data.to_vec();
        wrong_data[47] ^= 0x80;
        failures.extend([
            decrypt(&sealed.data, &iv, b"header", &wrong_tag),
            decrypt(&wrong_data, &iv, b"header", &tag),
            decrypt(&sealed.data, &[4; 12], b"header", &tag),
            decrypt(&sealed.data, &iv, b"another", &tag),
            decrypt(&sealed.data[..47], &iv, b"header", &tag),
        ]);
        // In pieces too: the tag is wrong at the end.
        let ask = Ask::decrypt(parameters, &sealed.data)
            .iv(&iv)
            .aad(b"header");
        let begun = ask.step(Step::Begin).of(&*backend, object, key).unwrap();
        let end = Ask::decrypt(parameters, &[]).tag(&wrong_tag);
        failures.push(
            end.step(Step::Finish(begun.stream.unwrap()))
                .of(&*backend, object, key),
        );
    }
    for name in ["AES-CBC", "3DES-CBC", "AES-ECB"] {
        let (_, object, key, padded) = key(name);
        let (iv_bytes, _) = shape(name);
        let iv = iv_bytes.map(|bytes| vec![5; bytes]);
        let with = |direction, parameters, data| {
            let mut ask = Ask::new(direction, parameters, data);
            ask.iv = iv.as_deref();
            ask.of(&*backend, object, key)
        };
        // Whole blocks, encrypted with no padding: their last byte is not
        // the end of any padding.
        let unpadded = padded.clone().padding_method(PaddingMethod::None);
        let sealed = with(Direction::Encrypt, &unpadded, &data).unwrap();
        assert_eq!(sealed.data.len(), 48, "{name}");
        // A padding that is wrong; a length that is not whole blocks, with
        // and without padding; and no data at all, where a block of
        // padding should be.
        failures.extend([
            with(Direction::Decrypt, padded, &sealed.data),
            with(Direction::Decrypt, padded, &sealed.data[..47]),
            with(Direction::Decrypt, &unpadded, &sealed.data[..47]),
            with(Direction::Decrypt, padded, &[]),
        ]);
        // To encrypt with no padding, the data is whole blocks.
        let refused = with(Direction::Encrypt, &unpadded, &data[..39]).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::CryptoFailure, "{name}");
        assert_eq!(refused.detail, "the data did not encrypt", "{name}");
    }

    assert_eq!(failures.len(), 2 * 6 + 3 * 4);
    for failure in failures {
        let refused = failure.map(drop).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::CryptoFailure);
        assert_eq!(refused.detail, "the data did not decrypt");
    }
}

/// The first form of ChaCha20 has a nonce of 8 bytes and RFC 8439 one of
/// 12. With the same key they are two ciphers, and each decrypts its own.
#[test]
fn chacha20_takes_a_nonce_of_8_bytes_and_one_of_12() {
    let backend = common::backend("chacha20", "");
    let object = id("object");
    let key = import(&*backend, &object, ChaCha20, 256, &[0; 32]).key;
    let parameters = CryptographicParameters::new();
    let zeros = [0; 64];
    let encrypt = |nonce: &[u8]| {
        let ask = Ask::encrypt(&parameters, &zeros).iv(nonce);
        hex(&ask.of(&*backend, &object, &key).unwrap().data)
    };
    // RFC 8439, appendix A.1, test vector 1: the key and the nonce of 12
    // bytes are zero, and so is the counter.
    let block = "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7\
                 da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586";
    assert_eq!(encrypt(&[0; 12]), block);
    // With everything zero the two forms give the same block.
    assert_eq!(encrypt(&[0; 8]), block);
    // And with a nonce that is not zero they do not.
    let short = encrypt(&[1, 0, 0, 0, 0, 0, 0, 0]);
    let long = encrypt(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(short.starts_with("ef3fdfd6c61578fbf5cf35bd3dd33b80"));
    assert_ne!(short, long);
}
