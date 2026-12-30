//! Keys that leave and come wrapped: what the checker does not try.

mod common;

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, PaddingMethod,
};
use kmipkit_plugin::{
    Backend, BackendError, CheckMethod, CreateKey, Created, ErrorKind, ImportKey, KeyBlock,
    KeyBlockHeader, KeyClass, KeyRef, KeySpec, Material, ObjectId, UnwrapKey, UnwrapWith, WrapKey,
    WrapWith, Wrapped,
};
use kmipkit_plugin_software::create_master_key_file;

use CryptographicAlgorithm::{Aes, HmacSha256, Rsa, TripleDes};
use common::{ctx, id, import, symmetric, unhex, usage};

fn made(
    backend: &dyn Backend,
    name: &str,
    spec: KeySpec,
    header: Option<KeyBlockHeader>,
    extractable: bool,
) -> Created {
    let mut request = CreateKey::new(id(name), spec, usage(), extractable);
    request.header = header;
    match request.spec.class {
        KeyClass::Private => backend.create_key_pair(&ctx(), &request),
        _ => backend.create_key(&ctx(), &request),
    }
    .unwrap()
}

fn wrap(
    backend: &dyn Backend,
    (name, key): (&str, &KeyRef),
    with: WrapWith,
) -> Result<Wrapped, BackendError> {
    backend.wrap_key(&ctx(), &id(name), key, &WrapKey::new(with))
}

fn under((name, key): (&str, &KeyRef)) -> WrapWith {
    WrapWith::KeyBlock {
        id: id(name),
        key: key.clone(),
    }
}

fn unwrap(
    backend: &dyn Backend,
    class: KeyClass,
    with: UnwrapWith,
    wrapped: &[u8],
) -> Result<Created, BackendError> {
    let request = UnwrapKey::new(id("back"), class, usage(), true, with, wrapped);
    backend.unwrap_key(&ctx(), &request)
}

fn kind<T: std::fmt::Debug>(answer: Result<T, BackendError>) -> ErrorKind {
    answer.unwrap_err().kind
}

/// The example of ANSI X9.143:2021, section 8.1 (`src/key_block.rs` says where it comes
/// from), under a key that was imported: what a partner that has the same key sends.
#[test]
fn a_key_block_of_somebody_else_is_kept_and_given_back() {
    let backend = common::backend("somebody", "");
    let backend = &*backend;
    let kek = unhex("88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6");
    let kek = import(backend, &id("kek"), Aes, 256, &kek);
    let block = b"D0144P0AE00E00002C77FA3F4A553BED6E88AE5C172A4166E3D4ACA8E2AC71C1\
                  58A476FAC12C13C3829DE55D3AB54C48F4C4FEF7AC75E90FC47F1B77E7B19A73\
                  ED46E64410082557";
    let with = UnwrapWith::KeyBlock {
        id: id("kek"),
        key: kek.key.clone(),
    };
    let created = unwrap(backend, KeyClass::Symmetric, with.clone(), block).unwrap();
    let facts = &created.facts;
    assert_eq!(facts.spec, symmetric(Aes, 128));
    assert_eq!(facts.header, Some(KeyBlockHeader::new("P0", 'E')));
    // It leaves wrapped, and nothing else is told of it.
    assert!(facts.wrappable && !facts.extractable && facts.digests.is_empty());
    let exported = backend.export_key(&ctx(), &id("back"), &created.key);
    assert_eq!(kind(exported), ErrorKind::NotExtractable);
    let check = facts.check_value.clone().unwrap();
    assert_eq!((check.method, check.value.len()), (CheckMethod::Cmac, 5));

    let given = wrap(backend, ("back", &created.key), under(("kek", &kek.key))).unwrap();
    assert_eq!(given.header, facts.header);
    let read = KeyBlock::read(&given.bytes).unwrap();
    assert_eq!((read.version, given.bytes.len()), ('D', 144));
    let again = unwrap(backend, KeyClass::Symmetric, with, &given.bytes).unwrap();
    assert_eq!(again.facts, created.facts);
    // The same after the reference is written again.
    let described = backend.describe_key(&ctx(), &id("back"), &again.key);
    assert_eq!(described.unwrap(), created.facts);
}

/// A key for data or for signatures is an ordinary one. Any other leaves in a block.
#[test]
fn what_a_key_is_for_says_whether_it_leaves_in_the_clear() {
    let backend = common::backend("clear", "");
    let backend = &*backend;
    let header = |usage: &str, mode| Some(KeyBlockHeader::new(usage, mode));
    let rsa = KeySpec::new(KeyClass::Private, Some(Rsa.into()), 2048);
    for (spec, usage, mode, clear) in [
        (symmetric(Aes, 256), "D0", 'B', true),
        (symmetric(Aes, 256), "C0", 'C', false),
        (symmetric(Aes, 256), "K0", 'B', false),
        (symmetric(HmacSha256, 256), "M7", 'C', false),
        (rsa.clone(), "S0", 'S', true),
        (rsa, "K2", 'D', false),
    ] {
        let key = made(backend, "key", spec, header(usage, mode), true);
        assert_eq!(key.facts.header, header(usage, mode));
        assert_eq!(key.facts.extractable, clear, "{usage}");
        let exported = backend.export_key(&ctx(), &id("key"), &key.key);
        assert_eq!(exported.is_ok(), clear, "{usage}");
    }
}

#[test]
fn what_is_not_wrapped_and_why() {
    let backend = common::backend("refused", "");
    let backend = &*backend;
    let header = |usage: &str| Some(KeyBlockHeader::new(usage, 'N'));
    let key = made(backend, "key", symmetric(Aes, 256), header("D0"), true);
    let kek = |name, spec, usage| made(backend, name, spec, header(usage), false);
    let refused = |name: &str, key: &KeyRef, kek: (&str, &KeyRef)| {
        kind(wrap(backend, (name, key), under(kek)))
    };
    let strong = kek("strong", symmetric(Aes, 256), "K0");
    assert!(wrap(backend, ("key", &key.key), under(("strong", &strong.key))).is_ok());

    let unsupported = ErrorKind::UnsupportedParameters;
    for (name, spec, usage) in [
        // Weaker, for data, and of another kind.
        ("weak", symmetric(Aes, 128), "K0"),
        ("des", symmetric(TripleDes, 168), "K0"),
        ("data", symmetric(Aes, 256), "D0"),
        ("mac", symmetric(HmacSha256, 256), "K0"),
    ] {
        let kek = kek(name, spec, usage);
        assert_eq!(
            refused("key", &key.key, (name, &kek.key)),
            unsupported,
            "{name}"
        );
    }
    let strong = ("strong", &strong.key);
    let bare = made(backend, "bare", symmetric(Aes, 128), None, true);
    assert_eq!(refused("bare", &bare.key, strong), unsupported);
    let mac = made(
        backend,
        "a mac",
        symmetric(HmacSha256, 256),
        header("M7"),
        true,
    );
    assert!(!mac.facts.wrappable);
    assert_eq!(refused("a mac", &mac.key, strong), unsupported);
    let mut never = KeyBlockHeader::new("D0", 'B');
    never.exportability = 'N';
    let never = made(backend, "never", symmetric(Aes, 128), Some(never), true);
    assert_eq!(
        refused("never", &never.key, strong),
        ErrorKind::NotExtractable
    );
    // The one that wraps is of another object, or is no reference.
    let other = ("another", strong.1);
    assert_eq!(refused("key", &key.key, other), ErrorKind::Denied);
    let none = KeyRef(vec![9]);
    let none = ("strong", &none);
    assert_eq!(refused("key", &key.key, none), ErrorKind::BadParameters);
}

/// 3DES of two keys, which is what most of those that are left are, in version B and in D.
#[test]
fn a_3des_key_of_112_bits_is_wrapped_with_its_parity_and_encrypts_nothing() {
    let backend = common::backend("two-keys", "");
    let backend = &*backend;
    let zpk = Some(KeyBlockHeader::new("P0", 'B'));
    let key = made(backend, "key", symmetric(TripleDes, 112), zpk, true);
    let check = key.facts.check_value.clone().unwrap();
    assert_eq!((check.method, check.value.len()), (CheckMethod::Zeros, 3));
    let kek = Some(KeyBlockHeader::new("K1", 'B'));
    for (spec, version, bytes) in [
        (symmetric(TripleDes, 168), 'B', 96),
        (symmetric(TripleDes, 112), 'B', 96),
        (symmetric(Aes, 128), 'D', 112),
    ] {
        let kek = made(backend, "kek", spec, kek.clone(), false);
        let block = wrap(backend, ("key", &key.key), under(("kek", &kek.key))).unwrap();
        let read = KeyBlock::read(&block.bytes).unwrap();
        assert_eq!((read.version, read.algorithm), (version, 'T'));
        assert_eq!(block.bytes.len(), bytes);
        let with = UnwrapWith::KeyBlock {
            id: id("kek"),
            key: kek.key,
        };
        let back = unwrap(backend, KeyClass::Symmetric, with, &block.bytes).unwrap();
        assert_eq!(back.facts, key.facts);
    }
}

#[test]
fn any_key_is_given_as_it_is_kept_and_comes_back_with_the_same_master_key_alone() {
    let folder = common::folder("as-kept");
    let files = [1, 2, 3].map(|number| folder.join(format!("master-{number}.key")));
    files
        .iter()
        .for_each(|file| create_master_key_file(file).unwrap());
    let open = |keys: &[usize], seal: u32| {
        let keys: Vec<_> = keys
            .iter()
            .map(|at| (*at as u32 + 1, files[*at].as_path()))
            .collect();
        common::open(&common::settings(&keys, seal, ""))
    };
    let backend = open(&[0], 1);
    let rsa = KeySpec::new(KeyClass::Private, Some(Rsa.into()), 2048);
    let header = |usage: &str| Some(KeyBlockHeader::new(usage, 'N'));
    for (spec, header, extractable) in [
        (symmetric(Aes, 256), header("K0"), true),
        (symmetric(HmacSha256, 256), None, true),
        (rsa.clone(), None, false),
        (rsa, header("S0"), true),
    ] {
        let class = spec.class;
        let key = made(&*backend, "key", spec, header, extractable);
        let kept = wrap(&*backend, ("key", &key.key), WrapWith::AsKept).unwrap();
        assert_eq!(kept.header, key.facts.header);
        // It is not a reference: nobody uses it as one.
        let used = backend.describe_key(&ctx(), &id("key"), &KeyRef(kept.bytes.clone()));
        assert_eq!(kind(used), ErrorKind::Denied);

        // Asked for as one that may leave, and it says that it may not.
        let later = open(&[0, 1], 2);
        let back = unwrap(&*later, class, UnwrapWith::AsKept, &kept.bytes).unwrap();
        assert_eq!(back.facts, key.facts);
        let mut wrong = vec![kept.bytes.clone(), vec![1; 80], key.key.0.clone()];
        *wrong[0].last_mut().unwrap() ^= 1;
        for wrong in wrong {
            let refused = unwrap(&*later, class, UnwrapWith::AsKept, &wrong).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::CryptoFailure);
            assert_eq!(refused.detail, "the wrapped key does not open");
        }
        let elsewhere = unwrap(&*open(&[2], 3), class, UnwrapWith::AsKept, &kept.bytes);
        assert_eq!(kind(elsewhere), ErrorKind::CryptoFailure);
        let other = unwrap(&*later, KeyClass::Opaque, UnwrapWith::AsKept, &kept.bytes);
        assert_eq!(kind(other), ErrorKind::BadParameters);
    }
}

#[test]
fn rsa_wraps_the_bytes_of_a_key_and_says_nothing_of_it() {
    let backend = common::backend("with-rsa", "");
    let backend = &*backend;
    let oaep = CryptographicParameters::new()
        .padding_method(PaddingMethod::Oaep)
        .hashing_algorithm(HashingAlgorithm::Sha256);
    let rsa = KeySpec::new(KeyClass::Private, Some(Rsa.into()), 2048);
    let pair = made(backend, "pair", rsa, None, false);
    let key = import(backend, &id("key"), Aes, 256, &[7; 32]);
    let with = |public_key: Vec<u8>, parameters: &CryptographicParameters| WrapWith::Rsa {
        public_key,
        parameters: parameters.clone(),
    };
    let public = pair.facts.public_key.clone().unwrap();
    let wrapped = wrap(backend, ("key", &key.key), with(public.clone(), &oaep)).unwrap();
    assert_eq!((wrapped.header.as_ref(), wrapped.bytes.len()), (None, 256));

    let from = UnwrapWith::Rsa {
        id: id("pair"),
        key: pair.key,
        parameters: oaep.clone(),
    };
    let usage = CryptographicUsageMask::ENCRYPT;
    let class = KeyClass::Symmetric;
    let ask = |spec: Option<KeySpec>| {
        let mut request = UnwrapKey::new(
            id("back"),
            class,
            usage,
            true,
            from.clone(),
            &wrapped.bytes[..],
        );
        request.spec = spec;
        backend.unwrap_key(&ctx(), &request)
    };
    let back = ask(Some(symmetric(Aes, 256))).unwrap();
    let export = backend.export_key(&ctx(), &id("back"), &back.key).unwrap();
    assert_eq!(*export.bytes, [7; 32]);
    for wrong in [
        None,
        Some(symmetric(Aes, 128)),
        Some(symmetric(HmacSha256, 256)),
    ] {
        assert_eq!(kind(ask(wrong)), ErrorKind::BadParameters);
    }

    let short = openssl::rsa::Rsa::generate(1024).unwrap();
    let short = short.public_key_to_der().unwrap();
    let refused = |with| kind(wrap(backend, ("key", &key.key), with));
    let unsupported = ErrorKind::UnsupportedParameters;
    assert_eq!(refused(with(short, &oaep)), unsupported);
    assert_eq!(
        refused(with(b"none".to_vec(), &oaep)),
        ErrorKind::BadParameters
    );
    let old = oaep.padding_method(PaddingMethod::Pkcs1V1_5);
    assert_eq!(refused(with(public, &old)), unsupported);
    // Secret data is no key, and is not wrapped with one.
    let material = Material::clear(KeyClass::SecretData, b"password");
    let spec = KeySpec::new(KeyClass::SecretData, None, 64);
    let request = ImportKey::new(ObjectId("s".to_owned()), spec, usage, true, material);
    let secret = backend.import_key(&ctx(), &request).unwrap();
    assert!(!secret.facts.wrappable);
}
