//! The PKCS#11 plugin against a real library: the checker of the contract,
//! and what the checker cannot see.
//!
//! Every test here needs a PKCS#11 library with a token, and is ignored
//! without one: the continuous integration has SoftHSM, and nothing here
//! was tried with an HSM. The settings of the plugin come in the variable
//! `KMIPKIT_PKCS11_SETTINGS`, with `import` on, and with the `oaep_hashes` of
//! the token, which are these for SoftHSM:
//!
//! ```bash
//! KMIPKIT_PKCS11_SETTINGS='{"library": "/usr/lib/softhsm/libsofthsm2.so",
//!     "token": "kmipkit", "pin_file": "/a/file/with/the/pin", "import": true,
//!     "oaep_hashes": ["SHA-1"]}' \
//!     cargo test -p kmipkit-plugin-pkcs11 --test token -- --ignored --test-threads=1
//! ```
//!
//! `KMIPKIT_PKCS11_SPARE_SLOT` is the number of a slot whose token the tests
//! may initialize again and again, with the PIN of its officer being
//! `the-officer-of-the-test`, where making a new token takes an administrator
//! PKCS#11 knows nothing of.
//!
//! `KMIPKIT_PKCS11_SWITCH` is a program that takes the token away, called
//! with `away`, and brings it back, with `there`, and returns when it is
//! done: with it, the endurance part of the checker is tried with a token
//! that really goes.
//!
//! One test at a time: a process initializes a PKCS#11 library once. They
//! make tokens of their own in the library and do not remove them: run them
//! where the tokens can be thrown away.

mod common;

use std::process::Command;
use std::time::Duration;

use common::*;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::Ulong;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode as B, CryptographicAlgorithm as A, CryptographicUsageMask as Mask,
    HashingAlgorithm as H, MaskGenerator, PaddingMethod as P, RecommendedCurve,
};
use kmipkit_plugin::{
    Backend, Call, Crypt, Direction, ErrorKind, KeyRef, KeySpec, Mac, ObjectId, Plugin, Sign, Step,
    ToSign, Verify, VerifyMac,
};
use kmipkit_plugin_check::{Options, Switch, check, check_with};
use kmipkit_plugin_pkcs11::Pkcs11Plugin;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, PKeyRef, Private, Public};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use openssl::symm::{Cipher, Crypter, Mode};

// --- The checker --------------------------------------------------------------

#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn the_token_passes_the_checker() {
    let report = check(&Pkcs11Plugin::default(), &config(&settings()));
    println!("{report}");
    assert!(report.passed(), "{report}");
}

#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn the_token_passes_the_endurance_part() {
    let mut options = Options::default();
    options.endurance = Some(Duration::from_secs(30));
    options.switch = std::env::var_os("KMIPKIT_PKCS11_SWITCH").map(|program| {
        Switch::new(move |there| {
            let word = if there { "there" } else { "away" };
            let status = Command::new(&program).arg(word).status();
            match status.map_err(|failed| failed.to_string())? {
                status if status.success() => Ok(()),
                status => Err(status.to_string()),
            }
        })
    });
    let report = check_with(&Pkcs11Plugin::default(), &config(&settings()), &options);
    println!("{report}");
    assert!(report.passed(), "{report}");
}

/// What the page of the plugin says that is declared with SoftHSM.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn what_is_declared_is_what_the_token_has() {
    let mut settings = settings();
    let backend = open(&settings);
    let capabilities = backend.capabilities();
    for support in &capabilities.supports {
        println!("pkcs11: {support:?}");
    }
    println!(
        "pkcs11: {:?}, {} calls at once",
        capabilities.protection, capabilities.max_concurrent
    );
    // Nothing gives a key away, whatever the token is.
    assert!(!capabilities.declares(Call::ExportKey));
    assert!(capabilities.declares(Call::ImportKey));
    drop(backend);

    settings.as_object_mut().unwrap().remove("import");
    let backend = open(&settings);
    assert!(!backend.capabilities().declares(Call::ImportKey));
    let refused = import(
        &*backend,
        &id("no"),
        symmetric(A::Aes, 128),
        both(),
        &[1; 16],
    );
    assert_eq!(kind(refused), Some(ErrorKind::NotSupported));
}

// --- What a key is ------------------------------------------------------------

/// A reference holds no slot. The library numbers its slots again when a
/// token is made: the key must still be found.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn a_reference_is_good_after_another_token_is_made() {
    let settings = settings();
    let backend = open(&settings);
    let name = id("second-token");
    let created = backend.create_key(&ctx(), &aes(&name)).unwrap();
    drop(backend);
    let label = new_token(&settings, "12345678");

    let backend = open(&settings);
    let facts = backend.describe_key(&ctx(), &name, &created.key).unwrap();
    assert_eq!(facts, created.facts);
    drop(backend);

    // The other token does not take it for one of its own.
    let mut other = settings.clone();
    other["token"] = label.into();
    other["pin_file"] = pin_file("second-token", "12345678").into();
    let backend = open(&other);
    let refused = backend.describe_key(&ctx(), &name, &created.key);
    assert_eq!(kind(refused), Some(ErrorKind::KeyNotFound));
    drop(backend);

    let backend = open(&settings);
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

/// What the token itself says of the keys, made and brought, that a request
/// lets out.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn no_key_ever_leaves_the_token() {
    let settings = settings();
    let backend = open(&settings);
    let (made, made_pair) = (id("made"), id("made-pair"));
    let (brought, brought_pair) = (id("brought"), id("brought-pair"));
    let p256 = curve(RecommendedCurve::P256, 256);
    let keys = [
        (&made, backend.create_key(&ctx(), &aes(&made)).unwrap()),
        (&made_pair, {
            let request = pair(&made_pair, p256.clone());
            backend.create_key_pair(&ctx(), &request).unwrap()
        }),
        (&brought, {
            let spec = symmetric(A::Aes, 128);
            import(&*backend, &brought, spec, both(), &[7; 16]).unwrap()
        }),
        (&brought_pair, {
            let key = on_curve(Nid::X9_62_PRIME256V1);
            import_private(&*backend, &brought_pair, p256, Mask::SIGN, &key)
        }),
    ];
    for (name, created) in &keys {
        assert!(!created.facts.extractable, "{name:?}");
        assert!(created.facts.digests.is_empty());
        let export = backend.export_key(&ctx(), name, &created.key);
        assert_eq!(kind(export), Some(ErrorKind::NotSupported));
    }
    drop(backend);

    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    for (index, (name, _)) in keys.iter().enumerate() {
        let objects = labelled(&session, name);
        assert_eq!(objects.len(), [1, 2][index % 2], "a pair is two objects");
        let private = |(class, _): &&(ObjectClass, ObjectHandle)| *class != ObjectClass::PUBLIC_KEY;
        let (_, handle) = objects.iter().find(private).unwrap();
        let read = [
            AttributeType::Token,
            AttributeType::Private,
            AttributeType::Sensitive,
            AttributeType::Extractable,
            AttributeType::AlwaysSensitive,
            AttributeType::NeverExtractable,
            AttributeType::Local,
        ];
        let said = session.get_attributes(*handle, &read).unwrap();
        println!("pkcs11: of {}, the token says {said:?}", name.0);
        // A key that was somewhere else says it for ever.
        let made_here = index < 2;
        for attribute in [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::AlwaysSensitive(made_here),
            Attribute::NeverExtractable(made_here),
            Attribute::Local(made_here),
        ] {
            assert!(said.contains(&attribute), "{attribute:?}");
        }
        let value = session.get_attributes(*handle, &[AttributeType::Value]);
        assert!(value.is_err() || value.unwrap().is_empty());
        // Nobody can make it leave later.
        let open_it = session.update_attributes(*handle, &[Attribute::Extractable(true)]);
        assert!(open_it.is_err());
    }
    drop(session);
    drop(direct);

    // Destroying a pair takes both its objects away.
    let backend = open(&settings);
    for (name, created) in &keys {
        backend.destroy_key(&ctx(), name, &created.key).unwrap();
    }
    drop(backend);
    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    for (name, _) in &keys {
        assert!(labelled(&session, name).is_empty(), "{name:?}");
    }
}

/// An AES key made without the plugin, with these attributes besides.
fn make(session: &Session, label: &[u8], id: &[u8], more: &[Attribute]) -> ObjectHandle {
    let mut template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Label(label.to_vec()),
        Attribute::Id(id.to_vec()),
        Attribute::ValueLen(Ulong::try_from(32_usize).unwrap()),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Encrypt(true),
        Attribute::Decrypt(true),
    ];
    template.extend_from_slice(more);
    session
        .generate_key(&Mechanism::AesKeyGen, &template)
        .unwrap()
}

/// The identifier of an object is the label of its key. PKCS#11 keeps
/// neither a label nor a `CKA_ID` unique.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn where_the_identifier_is_written() {
    let settings = settings();
    let backend = open(&settings);
    for length in [255, 4096, 70_000] {
        let long = ObjectId(format!("{:x}-{}", now(), "i".repeat(length)));
        let created = match backend.create_key(&ctx(), &aes(&long)) {
            Ok(created) => created,
            // PKCS#11 does not say how long a label may be.
            Err(refused) if length > 4096 => {
                println!("pkcs11: an identifier of {length} bytes: {refused}");
                continue;
            }
            Err(refused) => panic!("{length}: {refused}"),
        };
        let found = backend.find_key(&ctx(), &long).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id.as_ref(), Some(&long));
        backend.destroy_key(&ctx(), &long, &created.key).unwrap();
    }

    // A reference copied to another object is of no use.
    let (mine, other) = (id("mine"), id("other"));
    let created = backend.create_key(&ctx(), &aes(&mine)).unwrap();
    let gcm = CryptographicParameters::new().block_cipher_mode(B::Gcm);
    for refused in [
        kind(backend.describe_key(&ctx(), &other, &created.key)),
        kind(encrypt(&*backend, &other, &created.key, &gcm, b"data")),
        kind(set_uses(&*backend, &other, &created.key, Mask::ENCRYPT)),
        kind(backend.destroy_key(&ctx(), &other, &created.key)),
    ] {
        assert_eq!(refused, Some(ErrorKind::Denied));
    }
    backend.destroy_key(&ctx(), &mine, &created.key).unwrap();
    drop(backend);

    // Two keys with one label, two with one CKA_ID, and a label that is not
    // text: made without the plugin, as another program would.
    let (twice, one, another) = (id("twice"), id("one"), id("another"));
    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    let stamp = now().to_be_bytes();
    let cka_id = |last: u8| [&stamp[..], &[last]].concat();
    make(&session, twice.0.as_bytes(), &cka_id(1), &[]);
    make(&session, twice.0.as_bytes(), &cka_id(2), &[]);
    make(&session, one.0.as_bytes(), &cka_id(3), &[]);
    make(&session, another.0.as_bytes(), &cka_id(3), &[]);
    make(&session, &[0xFF, 0xFE, 0xFD], &cka_id(4), &[]);
    drop(session);
    drop(direct);

    let backend = open(&settings);
    assert_eq!(backend.find_key(&ctx(), &twice).unwrap().len(), 2);
    let repeat = backend.create_key(&ctx(), &aes(&twice));
    assert_eq!(kind(repeat), Some(ErrorKind::AlreadyExists));
    // The label tells apart two keys with one CKA_ID.
    for name in [&one, &another] {
        let [found] = &backend.find_key(&ctx(), name).unwrap()[..] else {
            panic!("{name:?} is not found once");
        };
        let facts = backend.describe_key(&ctx(), name, &found.key).unwrap();
        assert_eq!(facts, found.facts);
    }

    let mut listed = Vec::new();
    let mut after = None;
    loop {
        let page = backend.list_keys(&ctx(), after.as_ref(), 2).unwrap();
        listed.extend(page.keys);
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    let of = |last: u8| {
        let name: String = cka_id(last)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let name = Some(format!("CKA_ID {name}"));
        let has = |found: &&kmipkit_plugin::Found| found.facts.backend_id == name;
        listed.iter().filter(has).collect::<Vec<_>>()
    };
    assert_eq!([1, 2, 3, 4].map(|last| of(last).len()), [1, 1, 2, 1]);
    assert_eq!(of(4)[0].id, None);
    drop(backend);

    // Without the keys of others, the list has the ones the plugin made.
    let mut only = settings.clone();
    only["other_keys"] = false.into();
    let backend = open(&only);
    let created = backend.create_key(&ctx(), &aes(&mine)).unwrap();
    let page = backend.list_keys(&ctx(), None, 1000).unwrap();
    let listed = |key| page.keys.iter().any(|found| found.key == key);
    assert!(listed(created.key.clone()));
    for name in [&twice, &one, &another] {
        for other in backend.find_key(&ctx(), name).unwrap() {
            assert!(!listed(other.key), "{name:?}");
        }
    }
    backend.destroy_key(&ctx(), &mine, &created.key).unwrap();
    drop(backend);

    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    for last in 1..=4 {
        for key in session
            .find_objects(&[Attribute::Id(cka_id(last))])
            .unwrap()
        {
            session.destroy_object(key).unwrap();
        }
    }
}

/// The uses of a key are attributes of the token, and the token applies
/// them.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn the_uses_of_a_key_and_a_token_that_says_no() {
    let settings = settings();
    let backend = open(&settings);
    let name = id("uses");
    let created = backend.create_key(&ctx(), &aes(&name)).unwrap();
    let key = &created.key;
    let gcm = CryptographicParameters::new().block_cipher_mode(B::Gcm);
    let encrypted = encrypt(&*backend, &name, key, &gcm, b"the data").unwrap();
    let mut decrypt = Crypt::new(Direction::Decrypt, &gcm, &encrypted.data);
    decrypt.iv = encrypted.iv.as_deref();
    decrypt.tag = encrypted.tag.as_deref();

    set_uses(&*backend, &name, key, Mask::ENCRYPT).unwrap();
    let refused = backend.crypt(&ctx(), &name, key, &decrypt);
    println!("pkcs11: a key that lost Decrypt: {}", said(&refused));
    assert_eq!(kind(refused), Some(ErrorKind::Denied));
    // A token may let a use be taken away and never given.
    let widened = set_uses(&*backend, &name, key, both());
    println!("pkcs11: Decrypt, given again: {}", said(&widened));
    match widened {
        Ok(()) => {
            let decrypted = backend.crypt(&ctx(), &name, key, &decrypt).unwrap();
            assert_eq!(&decrypted.data[..], b"the data");
        }
        refused => assert_eq!(kind(refused), Some(ErrorKind::Denied)),
    }
    let no_place = set_uses(&*backend, &name, key, Mask::ENCRYPT | Mask::SIGN);
    assert_eq!(kind(no_place), Some(ErrorKind::UnsupportedParameters));
    backend.destroy_key(&ctx(), &name, key).unwrap();

    // The key of one MAC makes no other: the token holds it to that.
    let mac_name = id("mac-uses");
    let spec = symmetric(A::HmacSha256, 512);
    let mask = Mask::MAC_GENERATE;
    let created = import(&*backend, &mac_name, spec, mask, &[7; 64]).unwrap();
    let sha512 = CryptographicParameters::new().cryptographic_algorithm(A::HmacSha512);
    let request = Mac::new(&sha512, b"data");
    let refused = backend.mac(&ctx(), &mac_name, &created.key, &request);
    println!("pkcs11: a key of another MAC: {}", said(&refused));
    assert!(refused.is_err());
    // It may make its own, and not verify it.
    let sha256 = CryptographicParameters::new().cryptographic_algorithm(A::HmacSha256);
    let request = Mac::new(&sha256, b"data");
    let mac = backend.mac(&ctx(), &mac_name, &created.key, &request);
    let mac = mac.unwrap().mac.unwrap();
    let request = VerifyMac::new(&sha256, b"data", &mac);
    let refused = backend.verify_mac(&ctx(), &mac_name, &created.key, &request);
    assert_eq!(kind(refused), Some(ErrorKind::Denied));
    let destroyed = backend.destroy_key(&ctx(), &mac_name, &created.key);
    destroyed.unwrap();
    drop(backend);

    // Made without the plugin: a key that cannot be changed.
    let fixed = id("fixed");
    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    let not_modifiable = [Attribute::Modifiable(false)];
    let stamp = now().to_be_bytes();
    make(&session, fixed.0.as_bytes(), &stamp, &not_modifiable);
    drop(session);
    drop(direct);
    let backend = open(&settings);
    let [found] = &backend.find_key(&ctx(), &fixed).unwrap()[..] else {
        panic!("the key that cannot be changed is not found once");
    };
    let refused = set_uses(&*backend, &fixed, &found.key, Mask::ENCRYPT);
    assert_eq!(kind(refused), Some(ErrorKind::Denied));
    let facts = backend.describe_key(&ctx(), &fixed, &found.key).unwrap();
    assert_eq!(facts, found.facts);
    backend.destroy_key(&ctx(), &fixed, &found.key).unwrap();
}

/// A login is of the whole process, and another part of it can end it.
/// Without it the token hides its keys and gives no error: the plugin logs
/// in again, and never says that a key is gone.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn a_login_that_is_lost_is_made_again() {
    let settings = settings();
    let backend = open(&settings);
    let name = id("login");
    let created = backend.create_key(&ctx(), &aes(&name)).unwrap();

    let other = cryptoki::context::Pkcs11::new(settings["library"].as_str().unwrap()).unwrap();
    let has = |slot: &cryptoki::slot::Slot| {
        let token = other.get_token_info(*slot).unwrap();
        token.label() == settings["token"].as_str().unwrap()
    };
    let slot = other.get_slots_with_token().unwrap().into_iter().find(has);
    let session = other.open_rw_session(slot.unwrap()).unwrap();
    for _ in 0..3 {
        session.logout().unwrap();
        assert!(labelled(&session, &name).is_empty(), "the key is hidden");
        let facts = backend.describe_key(&ctx(), &name, &created.key).unwrap();
        assert_eq!(facts, created.facts);
    }
    session.logout().unwrap();
    assert_eq!(backend.find_key(&ctx(), &name).unwrap().len(), 1);
    session.logout().unwrap();
    assert_eq!(
        backend.health(deadline()),
        kmipkit_plugin::Health::Ok,
        "health finds it again too"
    );
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
    let gone = backend.describe_key(&ctx(), &name, &created.key);
    assert_eq!(kind(gone), Some(ErrorKind::KeyNotFound));
    drop(session);
}

#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn settings_the_token_refuses() {
    let settings = settings();
    let refused = |settings: &serde_json::Value| {
        let error = Pkcs11Plugin::default().open(&config(settings)).err();
        error.expect("the plugin opened with settings that are wrong")
    };
    for (name, value, kind) in [
        ("token", "no token has this label", ErrorKind::Unavailable),
        ("serial", "no such serial", ErrorKind::Unavailable),
        ("library", "/nowhere/p11.so", ErrorKind::BadSettings),
        ("library", "/etc/hostname", ErrorKind::BadSettings),
        ("pin_file", "/nowhere/pin", ErrorKind::BadSettings),
    ] {
        let mut wrong = settings.clone();
        wrong[name] = value.into();
        let error = refused(&wrong);
        println!("pkcs11: {name:?} is wrong: {error}");
        assert_eq!(error.kind, kind);
    }

    // On a token of the test, so that the one of the settings is not locked.
    let mut scratch = settings.clone();
    scratch["token"] = new_token(&settings, "the-right-pin").into();
    scratch["pin_file"] = pin_file("wrong", "a-wrong-pin").into();
    let plugin = Pkcs11Plugin::default();
    for _ in 0..12 {
        let error = plugin.open(&config(&scratch)).err().unwrap();
        assert_eq!(error.kind, ErrorKind::BadSettings);
        assert!(!error.detail.contains("a-wrong-pin"), "{error}");
    }
    let direct = Direct::new(&settings);
    let slot = direct.slot(scratch["token"].as_str().unwrap());
    assert!(direct.0.get_token_info(slot).unwrap().user_pin_count_low());
    drop(direct);
    // The administrator corrects the file: the same process takes it.
    scratch["pin_file"] = pin_file("right", "the-right-pin").into();
    drop(plugin.open(&config(&scratch)).unwrap());
    // The token of the settings is as it was.
    drop(open(&settings));
}

// --- The results, against OpenSSL ---------------------------------------------

/// OpenSSL doing the same: the output, with the tag at its end.
fn openssl_encrypts(
    cipher: Cipher,
    (key, iv, padded): (&[u8], Option<&[u8]>, bool),
    (aad, tag): (&[u8], usize),
    data: &[u8],
) -> Vec<u8> {
    let mut crypter = Crypter::new(cipher, Mode::Encrypt, key, iv).unwrap();
    crypter.pad(padded);
    if tag > 0 {
        crypter.aad_update(aad).unwrap();
    }
    let mut output = vec![0; data.len() + 32];
    let mut written = crypter.update(data, &mut output).unwrap();
    written += crypter.finalize(&mut output[written..]).unwrap();
    output.truncate(written);
    let mut made = vec![0; tag];
    if tag > 0 {
        crypter.get_tag(&mut made).unwrap();
    }
    [output, made].concat()
}

/// The same request in pieces of these bytes.
fn in_pieces(
    backend: &dyn Backend,
    (id, key): (&ObjectId, &KeyRef),
    whole: &Crypt<'_>,
    pieces: usize,
) -> Vec<u8> {
    let mut output = Vec::new();
    let mut chunks: Vec<&[u8]> = whole.data.chunks(pieces).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let last = if chunks.len() > 1 {
        chunks.pop().unwrap()
    } else {
        &[]
    };
    let mut step = Step::Begin;
    for data in chunks {
        let mut piece = Crypt::new(whole.direction, whole.parameters, data);
        if step == Step::Begin {
            (piece.iv, piece.aad) = (whole.iv, whole.aad);
        }
        piece.step = step;
        let crypted = backend.crypt(&ctx(), id, key, &piece).unwrap();
        output.extend_from_slice(&crypted.data);
        step = Step::Continue(crypted.stream.unwrap());
    }
    let Step::Continue(stream) = step else {
        panic!("data with no pieces");
    };
    let mut piece = Crypt::new(whole.direction, whole.parameters, last);
    (piece.step, piece.tag) = (Step::Finish(stream), whole.tag);
    let crypted = backend.crypt(&ctx(), id, key, &piece).unwrap();
    output.extend_from_slice(&crypted.data);
    output.extend(crypted.tag.unwrap_or_default());
    output
}

#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn the_ciphers_give_what_openssl_gives() {
    let backend = open(&settings());
    let data: Vec<u8> = (0..=255).cycle().take(1000).collect();
    let ivs: Vec<u8> = (100..200).collect();
    let mode = |mode| CryptographicParameters::new().block_cipher_mode(mode);
    let pkcs5 = |b| mode(b).padding_method(P::Pkcs5);
    type Made = fn() -> Cipher;
    let keys: [(A, u32, usize, [Option<Made>; 3]); 4] = [
        (
            A::Aes,
            128,
            16,
            [
                Some(Cipher::aes_128_ecb),
                Some(Cipher::aes_128_cbc),
                Some(Cipher::aes_128_gcm),
            ],
        ),
        (
            A::Aes,
            192,
            16,
            [
                Some(Cipher::aes_192_ecb),
                Some(Cipher::aes_192_cbc),
                Some(Cipher::aes_192_gcm),
            ],
        ),
        (
            A::Aes,
            256,
            16,
            [
                Some(Cipher::aes_256_ecb),
                Some(Cipher::aes_256_cbc),
                Some(Cipher::aes_256_gcm),
            ],
        ),
        (
            A::TripleDes,
            168,
            8,
            [Some(Cipher::des_ede3), Some(Cipher::des_ede3_cbc), None],
        ),
    ];
    for (algorithm, bits, block, [ecb, cbc, gcm]) in keys {
        let bytes = if bits == 168 { 24 } else { bits as usize / 8 };
        // The bytes of a DES key have odd parity.
        let material: Vec<u8> = (1..=bytes as u8)
            .map(|byte| (byte << 1) | u8::from((byte << 1).count_ones().is_multiple_of(2)))
            .collect();
        let name = id("cipher");
        let spec = symmetric(algorithm, bits);
        let key = import(&*backend, &name, spec, both(), &material).unwrap();
        let mut cases = vec![
            (mode(B::Ecb), ecb.unwrap()(), 0, 0, false, block * 5),
            (mode(B::Cbc), cbc.unwrap()(), block, 0, false, block * 5),
            (pkcs5(B::Cbc), cbc.unwrap()(), block, 0, true, block * 5),
            (pkcs5(B::Cbc), cbc.unwrap()(), block, 0, true, 999),
            (pkcs5(B::Cbc), cbc.unwrap()(), block, 0, true, 1),
        ];
        if let Some(gcm) = gcm {
            for tag in 12..=16 {
                let parameters = mode(B::Gcm).tag_length(tag as i32);
                cases.push((parameters, gcm(), 12, tag, false, 999));
            }
            cases.push((mode(B::Gcm), gcm(), 12, 16, false, 0));
            cases.push((mode(B::Gcm), gcm(), 1, 16, false, 40));
            cases.push((mode(B::Gcm), gcm(), 60, 16, false, 40));
        }
        for (parameters, cipher, iv, tag, padded, length) in cases {
            let what = format!("{algorithm:?} {bits}, {parameters:?}, {length} bytes");
            let iv = (iv > 0).then(|| &ivs[..iv]);
            let aad: &[u8] = if tag > 0 { b"additional" } else { b"" };
            let data = &data[..length];
            let right = openssl_encrypts(cipher, (&material, iv, padded), (aad, tag), data);

            let mut request = Crypt::new(Direction::Encrypt, &parameters, data);
            request.iv = iv;
            request.aad = (tag > 0).then_some(aad);
            let made = backend.crypt(&ctx(), &name, &key.key, &request);
            let made = made.unwrap_or_else(|failed| panic!("{what}: {failed}"));
            assert_eq!(made.iv, None, "the IV was given");
            let output = [&made.data[..], made.tag.as_deref().unwrap_or_default()].concat();
            assert_eq!(output, right, "{what}");
            let of = (&name, &key.key);
            for pieces in [16, 24, 100] {
                assert_eq!(in_pieces(&*backend, of, &request, pieces), right, "{what}");
            }

            let (ciphertext, made_tag) = right.split_at(right.len() - tag);
            let mut back = Crypt::new(Direction::Decrypt, &parameters, ciphertext);
            (back.iv, back.aad) = (iv, request.aad);
            back.tag = (tag > 0).then_some(made_tag);
            let plain = backend.crypt(&ctx(), &name, &key.key, &back);
            let plain = plain.unwrap_or_else(|failed| panic!("{what}: {failed}"));
            assert_eq!(&plain.data[..], data, "{what}");
            for pieces in [16, 24, 100] {
                assert_eq!(in_pieces(&*backend, of, &back, pieces), data, "{what}");
            }
        }
        backend.destroy_key(&ctx(), &name, &key.key).unwrap();
    }
}

/// The plugin asks the token for the IV nobody gave. And what does not
/// decrypt says one thing, whatever was wrong.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn who_makes_the_iv_and_data_that_does_not_decrypt() {
    let backend = open(&settings());
    let name = id("iv");
    let created = backend.create_key(&ctx(), &aes(&name)).unwrap();
    let crypt = |request: &Crypt<'_>| backend.crypt(&ctx(), &name, &created.key, request);
    let gcm = CryptographicParameters::new().block_cipher_mode(B::Gcm);
    let cbc = CryptographicParameters::new()
        .block_cipher_mode(B::Cbc)
        .padding_method(P::Pkcs5);
    let mut errors = Vec::new();
    for (parameters, bytes) in [(&gcm, 12), (&cbc, 16)] {
        let request = Crypt::new(Direction::Encrypt, parameters, b"sixteen bytes, and more");
        let (one, other) = (crypt(&request).unwrap(), crypt(&request).unwrap());
        assert_eq!(one.iv.as_ref().unwrap().len(), bytes);
        assert_ne!(one.iv, other.iv);
        let mut decrypt = Crypt::new(Direction::Decrypt, parameters, &one.data);
        (decrypt.iv, decrypt.tag) = (one.iv.as_deref(), one.tag.as_deref());
        assert_eq!(&crypt(&decrypt).unwrap().data[..], request.data);

        let mut wrong = one.data.to_vec();
        let last = wrong.len() - 1;
        wrong[last] ^= 1;
        decrypt.data = &wrong;
        errors.push(crypt(&decrypt).unwrap_err());
        // In pieces too.
        decrypt.step = Step::Begin;
        let tag = decrypt.tag.take();
        let begun = crypt(&decrypt).unwrap();
        let mut end = Crypt::new(Direction::Decrypt, parameters, &[]);
        (end.step, end.tag) = (Step::Finish(begun.stream.unwrap()), tag);
        errors.push(crypt(&end).unwrap_err());
        // And the whole of it cut short.
        decrypt.step = Step::Whole;
        decrypt.tag = tag;
        decrypt.data = &one.data[..one.data.len() - 7];
        errors.push(crypt(&decrypt).unwrap_err());
    }
    println!("pkcs11: data that does not decrypt: {}", errors[0]);
    assert_eq!(errors[0].kind, ErrorKind::CryptoFailure);
    assert!(errors.iter().all(|error| *error == errors[0]), "{errors:?}");
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn the_macs_are_those_openssl_makes() {
    let backend = open(&settings());
    let data: Vec<u8> = (0..=255).cycle().take(1000).collect();
    for (algorithm, md, hash) in [
        (A::HmacSha224, MessageDigest::sha224(), 28),
        (A::HmacSha256, MessageDigest::sha256(), 32),
        (A::HmacSha384, MessageDigest::sha384(), 48),
        (A::HmacSha512, MessageDigest::sha512(), 64),
    ] {
        let parameters = CryptographicParameters::new().cryptographic_algorithm(algorithm);
        let usage = Mask::MAC_GENERATE | Mask::MAC_VERIFY;
        for bytes in [hash, 200, 512] {
            let material = vec![9; bytes];
            let name = id("mac");
            let spec = symmetric(algorithm, bytes as u32 * 8);
            let key = import(&*backend, &name, spec, usage, &material)
                .unwrap()
                .key;
            let hmac = PKey::hmac(&material).unwrap();
            for length in [0, 1, 1000] {
                let data = &data[..length];
                let right = Signer::new(md, &hmac)
                    .unwrap()
                    .sign_oneshot_to_vec(data)
                    .unwrap();
                let made = backend.mac(&ctx(), &name, &key, &Mac::new(&parameters, data));
                let what = format!("{algorithm:?}, a key of {bytes}, {length} bytes");
                let made = made.unwrap_or_else(|failed| panic!("{what}: {failed}"));
                assert_eq!(&made.mac.unwrap()[..], right, "{what}");
                let mut wrong = right.clone();
                wrong[0] ^= 1;
                for (given, valid) in [
                    (&right[..], true),
                    (&wrong, false),
                    (&right[..hash / 2], false),
                    (&[], false),
                    (&[right.clone(), vec![0]].concat(), false),
                ] {
                    let request = VerifyMac::new(&parameters, data, given);
                    let answer = backend.verify_mac(&ctx(), &name, &key, &request).unwrap();
                    assert_eq!(answer.valid, Some(valid), "{what}, {} given", given.len());
                }
            }
            backend.destroy_key(&ctx(), &name, &key).unwrap();
        }
    }

    // One the token makes, and one too short to be asked for.
    let name = id("made-mac");
    let request = |bits| {
        let spec = symmetric(A::HmacSha256, bits);
        kmipkit_plugin::CreateKey::new(name.clone(), spec, Mask::MAC_GENERATE, false)
    };
    let short = backend.create_key(&ctx(), &request(128));
    assert_eq!(kind(short), Some(ErrorKind::UnsupportedParameters));
    let created = backend.create_key(&ctx(), &request(256)).unwrap();
    assert_eq!(
        created.facts.spec.algorithm,
        Some(A::HmacSha256.into()),
        "the token says which MAC the key is for"
    );
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

fn on_curve(nid: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(nid).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

const HASHES: [(H, fn() -> MessageDigest); 4] = [
    (H::Sha224, MessageDigest::sha224),
    (H::Sha256, MessageDigest::sha256),
    (H::Sha384, MessageDigest::sha384),
    (H::Sha512, MessageDigest::sha512),
];

/// Signs in the three ways there are, and OpenSSL verifies each. `salt`: of
/// PSS.
fn signs(
    backend: &dyn Backend,
    (id, key): (&ObjectId, &KeyRef),
    public: &PKeyRef<Public>,
    (parameters, md, salt): (&CryptographicParameters, MessageDigest, Option<i32>),
) {
    let data = b"what is signed";
    let digest = openssl::hash::hash(md, data).unwrap();
    let whole = Sign::new(parameters, ToSign::Data(data));
    let made = Sign::new(parameters, ToSign::Digest(&digest));
    let mut begin = Sign::new(parameters, ToSign::Data(&data[..5]));
    begin.step = Step::Begin;
    let begun = backend.sign(&ctx(), id, key, &begin).unwrap();
    let mut end = Sign::new(parameters, ToSign::Data(&data[5..]));
    end.step = Step::Finish(begun.stream.unwrap());
    for request in [whole, made, end] {
        let signed = backend.sign(&ctx(), id, key, &request);
        let signed = signed.unwrap_or_else(|failed| panic!("{parameters:?}: {failed}"));
        let signature = signed.signature.unwrap();
        let mut verifier = Verifier::new(md, public).unwrap();
        if let Some(salt) = salt {
            verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            verifier.set_rsa_mgf1_md(md).unwrap();
            verifier
                .set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt))
                .unwrap();
        }
        assert!(
            verifier.verify_oneshot(&signature, data).unwrap(),
            "{parameters:?}"
        );
        // And the plugin takes its own.
        let spki = public.public_key_to_der().unwrap();
        let request = Verify::new(&spki, parameters, ToSign::Data(data), &signature);
        let verified = backend.verify(&ctx(), &request).unwrap();
        assert_eq!(verified.valid, Some(true));
    }
}

fn public(created: &kmipkit_plugin::Created) -> PKey<Public> {
    PKey::public_key_from_der(created.facts.public_key.as_ref().unwrap()).unwrap()
}

#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn openssl_verifies_the_signatures_of_rsa() {
    let backend = open(&settings());
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut keys = Vec::new();
    let brought = id("rsa-brought");
    let created = import_private(&*backend, &brought, rsa(2048), Mask::SIGN, &key);
    assert!(public(&created).public_eq(&key));
    keys.push((brought, created));
    for bits in [2048, 3072] {
        let made = id("rsa-made");
        let created = backend.create_key_pair(&ctx(), &pair(&made, rsa(bits)));
        keys.push((made, created.unwrap()));
    }
    for (name, created) in &keys {
        let public = public(created);
        for (hash, md) in HASHES {
            let (md, hash_bytes) = (md(), md().size() as i32);
            let named = CryptographicParameters::new()
                .cryptographic_algorithm(A::Rsa)
                .hashing_algorithm(hash);
            let of = (name, &created.key);
            let pkcs1 = named.clone().padding_method(P::Pkcs1V1_5);
            signs(&*backend, of, &public, (&pkcs1, md, None));
            for salt in [20, hash_bytes] {
                let mut pss = named.clone().padding_method(P::Pss);
                pss.mask_generator = Some(MaskGenerator::Mgf1.into());
                pss.mask_generator_hashing_algorithm = Some(hash.into());
                pss.salt_length = Some(salt);
                signs(&*backend, of, &public, (&pss, md, Some(salt)));
            }
            // A mask of another hash: right, or refused as what it is.
            let mut pss = named.clone().padding_method(P::Pss);
            pss.mask_generator = Some(MaskGenerator::Mgf1.into());
            pss.mask_generator_hashing_algorithm = Some(match hash {
                H::Sha512 => H::Sha256.into(),
                _ => H::Sha512.into(),
            });
            pss.salt_length = Some(hash_bytes);
            let request = Sign::new(&pss, ToSign::Data(b"data"));
            let signed = backend.sign(&ctx(), name, &created.key, &request);
            println!(
                "pkcs11: PSS with the mask of another hash: {}",
                said(&signed)
            );
            match signed {
                Ok(signed) => {
                    let spki = public.public_key_to_der().unwrap();
                    let signature = signed.signature.unwrap();
                    let request = Verify::new(&spki, &pss, ToSign::Data(b"data"), &signature);
                    let verified = backend.verify(&ctx(), &request).unwrap();
                    assert_eq!(verified.valid, Some(true));
                }
                Err(refused) => assert_eq!(refused.kind, ErrorKind::UnsupportedParameters),
            }
            // A salt that does not fit.
            pss.mask_generator_hashing_algorithm = Some(hash.into());
            pss.salt_length = Some(4000);
            let request = Sign::new(&pss, ToSign::Data(b"data"));
            let refused = backend.sign(&ctx(), name, &created.key, &request);
            assert_eq!(kind(refused), Some(ErrorKind::BadParameters));
            // None: no token is asked for it.
            pss.salt_length = Some(0);
            let request = Sign::new(&pss, ToSign::Data(b"data"));
            let refused = backend.sign(&ctx(), name, &created.key, &request);
            assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
        }
        backend.destroy_key(&ctx(), name, &created.key).unwrap();
    }
}

#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn openssl_verifies_the_signatures_of_the_curves() {
    let backend = open(&settings());
    for (named, bits, nid) in [
        (RecommendedCurve::P256, 256, Nid::X9_62_PRIME256V1),
        (RecommendedCurve::P384, 384, Nid::SECP384R1),
        (RecommendedCurve::P521, 521, Nid::SECP521R1),
    ] {
        let spec: KeySpec = curve(named, bits);
        let (made, brought) = (id("ec-made"), id("ec-brought"));
        let request = pair(&made, spec.clone());
        let created = backend.create_key_pair(&ctx(), &request).unwrap();
        assert_eq!(created.facts.spec, spec);
        let key = on_curve(nid);
        let imported = import_private(&*backend, &brought, spec, Mask::SIGN, &key);
        assert!(public(&imported).public_eq(&key));
        for (name, created) in [(&made, &created), (&brought, &imported)] {
            let described = backend.describe_key(&ctx(), name, &created.key).unwrap();
            assert_eq!(described, created.facts);
            for (hash, md) in HASHES {
                let parameters = CryptographicParameters::new()
                    .cryptographic_algorithm(A::Ec)
                    .hashing_algorithm(hash);
                let of = (name, &created.key);
                signs(&*backend, of, &public(created), (&parameters, md(), None));
            }
            backend.destroy_key(&ctx(), name, &created.key).unwrap();
        }
    }
}

/// With each hash the token has: SoftHSM, with SHA-1 alone.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn a_private_key_decrypts_what_openssl_encrypted_with_oaep() {
    use openssl::encrypt::Encrypter;
    let backend = open(&settings());
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let name = id("oaep");
    let created = import_private(&*backend, &name, rsa(2048), Mask::DECRYPT, &key);
    let mut worked = Vec::new();
    for (hash, md, mask, mask_md) in [
        (
            H::Sha1,
            MessageDigest::sha1(),
            H::Sha1,
            MessageDigest::sha1(),
        ),
        (
            H::Sha256,
            MessageDigest::sha256(),
            H::Sha256,
            MessageDigest::sha256(),
        ),
        (
            H::Sha256,
            MessageDigest::sha256(),
            H::Sha1,
            MessageDigest::sha1(),
        ),
        (
            H::Sha512,
            MessageDigest::sha512(),
            H::Sha512,
            MessageDigest::sha512(),
        ),
    ] {
        let mut encrypter = Encrypter::new(&key).unwrap();
        encrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
        encrypter.set_rsa_oaep_md(md).unwrap();
        encrypter.set_rsa_mgf1_md(mask_md).unwrap();
        let mut sealed = vec![0; 256];
        let bytes = encrypter.encrypt(b"a secret", &mut sealed).unwrap();
        assert_eq!(bytes, 256);
        let mut parameters = CryptographicParameters::new()
            .cryptographic_algorithm(A::Rsa)
            .padding_method(P::Oaep)
            .hashing_algorithm(hash);
        // SHA-1 is what KMIP means when nobody says the hash of the mask.
        if mask != H::Sha1 {
            parameters.mask_generator_hashing_algorithm = Some(mask.into());
        }
        let request = Crypt::new(Direction::Decrypt, &parameters, &sealed);
        let plain = backend.crypt(&ctx(), &name, &created.key, &request);
        println!(
            "pkcs11: OAEP with {hash:?}, and {mask:?} for the mask: {}",
            said(&plain)
        );
        match plain {
            Ok(plain) => {
                assert_eq!(&plain.data[..], b"a secret");
                worked.push(hash);
                sealed[10] ^= 1;
                let request = Crypt::new(Direction::Decrypt, &parameters, &sealed);
                let refused = backend.crypt(&ctx(), &name, &created.key, &request);
                assert_eq!(kind(refused), Some(ErrorKind::CryptoFailure));
            }
            Err(refused) => assert_eq!(refused.kind, ErrorKind::UnsupportedParameters),
        }
    }
    assert!(worked.contains(&H::Sha1));
    let v15 = CryptographicParameters::new().padding_method(P::Pkcs1V1_5);
    let request = Crypt::new(Direction::Decrypt, &v15, &[1; 256]);
    let refused = backend.crypt(&ctx(), &name, &created.key, &request);
    assert_eq!(kind(refused), Some(ErrorKind::UnsupportedParameters));
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

/// Not a test of the plugin: that a session with nobody logged in sees no
/// key, which is what the plugin counts on.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn nobody_sees_a_key_without_the_pin() {
    let settings = settings();
    let backend = open(&settings);
    let name = id("hidden");
    let created = backend.create_key(&ctx(), &aes(&name)).unwrap();
    drop(backend);
    let direct = Direct::new(&settings);
    let slot = direct.slot(settings["token"].as_str().unwrap());
    let session = direct.0.open_rw_session(slot).unwrap();
    assert!(labelled(&session, &name).is_empty());
    session
        .login(UserType::User, Some(&pin(&settings)))
        .unwrap();
    assert_eq!(labelled(&session, &name).len(), 1);
    drop(session);
    drop(direct);
    let backend = open(&settings);
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}
