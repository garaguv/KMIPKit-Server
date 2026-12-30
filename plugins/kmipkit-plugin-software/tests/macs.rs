//! MACs: the known answers of RFC 4231, those of its first case with SHA-3 as another program makes
//! them, NIST SP 800-38B and FIPS 113, those
//! OpenSSL makes without the plugin, and what is refused.

mod common;

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, KeyRoleType, PaddingMethod,
};
use kmipkit_plugin::{
    BackendError, CreateKey, ErrorKind, ImportKey, KeyClass, KeySpec, Mac, Material, Step,
    StreamRef, VerifyMac,
};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;

use common::{ctx, id, import, symmetric, usage};

use CryptographicAlgorithm::{
    Aes, HmacSha1, HmacSha3_224, HmacSha3_256, HmacSha3_384, HmacSha3_512, HmacSha224, HmacSha256,
    HmacSha384, HmacSha512, TripleDes,
};

const DATA: &[u8] = b"what is authenticated";

fn told(mac: CryptographicAlgorithm) -> CryptographicParameters {
    CryptographicParameters::new().cryptographic_algorithm(mac)
}

fn kind<T>(answer: Result<T, BackendError>) -> ErrorKind {
    answer.err().expect("it was not refused").kind
}

fn bytes(hex: &str) -> Vec<u8> {
    let digit = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(digit).collect()
}

/// RFC 4231, section 4.2.
#[test]
fn the_known_answers() {
    let backend = common::backend("known", "");
    for (mac, expected) in [
        (
            HmacSha224,
            "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
        ),
        (
            HmacSha256,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            HmacSha384,
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
             faea9ea9076ede7f4af152e8b2fa9cb6",
        ),
        (
            HmacSha512,
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        // The same key and data with SHA-3, which that RFC has not: made with the SHA-3 of
        // Python, which is not that of OpenSSL.
        (
            HmacSha3_224,
            "3b16546bbc7be2706a031dcafd56373d9884367641d8c59af3c860f7",
        ),
        (
            HmacSha3_256,
            "ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb",
        ),
        (
            HmacSha3_384,
            "68d2dcf7fd4ddd0a2240c8a437305f61fb7334cfb5d0226e1bc27dc10a2e723a\
             20d370b47743130e26ac7e3d532886bd",
        ),
        (
            HmacSha3_512,
            "eb3fbd4b2eaab8f5c504bd3a41465aacec15770a7cabac531e482f860b5ec7ba\
             47ccb2c6f2afce8f88d22b6dc61380f23a668fd3888bb80537c0a0b86407689e",
        ),
    ] {
        let name = id("known");
        let key = import(&*backend, &name, mac, 160, &[0x0b; 20]).key;
        let parameters = told(mac);
        let made = backend.mac(&ctx(), &name, &key, &Mac::new(&parameters, b"Hi There"));
        assert_eq!(*made.unwrap().mac.unwrap(), bytes(expected), "{mac:?}");
    }
}

/// The keys that make a MAC: those made for it, of any size the plugin has,
/// and those of a cipher.
#[test]
fn a_mac_is_the_one_openssl_makes_and_no_other_verifies() {
    let backend = common::backend("macs", "");
    let name = id("object");
    for (mac, digest) in [
        (HmacSha224, MessageDigest::sha224()),
        (HmacSha256, MessageDigest::sha256()),
        (HmacSha384, MessageDigest::sha384()),
        (HmacSha512, MessageDigest::sha512()),
        (HmacSha3_224, MessageDigest::sha3_224()),
        (HmacSha3_256, MessageDigest::sha3_256()),
        (HmacSha3_384, MessageDigest::sha3_384()),
        (HmacSha3_512, MessageDigest::sha3_512()),
    ] {
        for spec in [
            symmetric(mac, 112),
            symmetric(mac, 256),
            symmetric(mac, 4096),
            symmetric(Aes, 128),
        ] {
            let request = CreateKey::new(name.clone(), spec.clone(), usage(), true);
            let created = backend.create_key(&ctx(), &request).unwrap();
            assert_eq!(created.facts.spec, spec);
            let key = created.key;
            let secret = backend.export_key(&ctx(), &name, &key).unwrap().bytes;
            assert_eq!(secret.len(), spec.length_bits as usize / 8);

            let parameters = told(mac);
            let made = backend.mac(&ctx(), &name, &key, &Mac::new(&parameters, DATA));
            let made = made.unwrap().mac.unwrap().to_vec();
            let apart = PKey::hmac(&secret).unwrap();
            let mut signer = Signer::new(digest, &apart).unwrap();
            assert_eq!(made, signer.sign_oneshot_to_vec(DATA).unwrap());

            let right = |data: &[u8], given: &[u8]| {
                let request = VerifyMac::new(&parameters, data, given);
                let answer = backend.verify_mac(&ctx(), &name, &key, &request);
                answer.unwrap().valid.unwrap()
            };
            assert!(right(DATA, &made));
            assert!(!right(b"other data", &made));
            // Wrong at each end, cut short, with more, and nothing at all.
            for at in [0, made.len() - 1] {
                let mut wrong = made.clone();
                wrong[at] ^= 1;
                assert!(!right(DATA, &wrong));
            }
            let longer = [&made[..], &[0]].concat();
            for wrong in [&made[..made.len() - 1], &made[..16], &longer, &[]] {
                assert!(!right(DATA, wrong));
            }
        }
    }
}

#[test]
fn long_data_has_the_mac_of_whole_data() {
    let backend = common::backend("mac-pieces", "");
    let (name, other) = (id("object"), id("other"));
    let key = import(&*backend, &name, HmacSha256, 256, &[7; 32]).key;
    let of_other = import(&*backend, &other, HmacSha256, 256, &[7; 32]).key;
    let parameters = told(HmacSha256);
    let whole = Mac::new(&parameters, DATA);
    let whole = backend.mac(&ctx(), &name, &key, &whole).unwrap().mac;
    let mac = |step: Step, data: &[u8]| {
        let mut request = Mac::new(&parameters, data);
        request.step = step;
        backend.mac(&ctx(), &name, &key, &request)
    };
    let verify = |step: Step, data: &[u8], given: Option<&[u8]>| {
        let mut request = VerifyMac::new(&parameters, data, &[]);
        (request.step, request.mac) = (step, given);
        backend.verify_mac(&ctx(), &name, &key, &request)
    };
    let begun = || mac(Step::Begin, &DATA[..5]).unwrap().stream.unwrap();

    let middle = mac(Step::Continue(begun()), &DATA[5..6]).unwrap();
    assert_eq!(middle.mac, None);
    let last = mac(Step::Finish(middle.stream.unwrap()), &DATA[6..]).unwrap();
    assert_eq!(last.mac, whole);
    let whole = whole.unwrap();
    for (last, right) in [(&DATA[5..], true), (&DATA[6..], false)] {
        let stream = verify(Step::Begin, &DATA[..5], None).unwrap();
        assert_eq!(stream.valid, None);
        let step = Step::Finish(stream.stream.unwrap());
        let answer = verify(step, last, Some(&whole)).unwrap();
        assert_eq!(answer.valid, Some(right));
    }

    // It is of one key and of one use, and it ends once. **What is being
    // verified is never given as a MAC that is made.**
    let bad = ErrorKind::BadParameters;
    let verifying = verify(Step::Begin, DATA, None).unwrap().stream.unwrap();
    assert_eq!(kind(mac(Step::Finish(verifying), &[])), bad);
    let making = verify(Step::Finish(begun()), &[], Some(&whole));
    assert_eq!(kind(making), bad);
    let mut request = Mac::new(&parameters, &[]);
    request.step = Step::Finish(begun());
    let answer = backend.mac(&ctx(), &other, &of_other, &request);
    assert_eq!(kind(answer), bad);
    let stream = begun();
    mac(Step::Finish(stream.clone()), &[]).unwrap();
    assert_eq!(kind(mac(Step::Finish(stream), &[])), bad);
    assert_eq!(kind(mac(Step::Finish(StreamRef(vec![1])), &[])), bad);
}

#[test]
fn what_makes_no_mac_is_refused() {
    let backend = common::backend("no-mac", "");
    let name = id("object");
    let key = import(&*backend, &name, HmacSha256, 256, &[7; 32]).key;
    let aes = import(&*backend, &name, Aes, 256, &[7; 32]).key;
    let unsupported = ErrorKind::UnsupportedParameters;
    for (key, parameters, reason) in [
        (&aes, told(HmacSha1), unsupported),
        (&aes, told(CryptographicAlgorithm::HmacMd5), unsupported),
        (&key, told(HmacSha3_256), ErrorKind::BadParameters),
        // A cipher and no mode.
        (&aes, told(Aes), unsupported),
        (&aes, CryptographicParameters::new(), unsupported),
        // The key of one MAC makes no other.
        (&key, told(HmacSha512), ErrorKind::BadParameters),
    ] {
        let answer = backend.mac(&ctx(), &name, key, &Mac::new(&parameters, DATA));
        assert_eq!(kind(answer), reason, "{parameters:?}");
        let request = VerifyMac::new(&parameters, DATA, &[0; 32]);
        let answer = backend.verify_mac(&ctx(), &name, key, &request);
        assert_eq!(kind(answer), reason, "{parameters:?}");
    }

    // A secret datum is not a key.
    let material = Material::clear(KeyClass::SecretData, &[7; 32][..]);
    let spec = KeySpec::new(KeyClass::SecretData, None, 256);
    let request = ImportKey::new(name.clone(), spec, usage(), true, material);
    let datum = backend.import_key(&ctx(), &request).unwrap().key;
    let parameters = told(HmacSha256);
    let answer = backend.mac(&ctx(), &name, &datum, &Mac::new(&parameters, DATA));
    assert_eq!(kind(answer), unsupported);

    // The sizes of a key made for it.
    for bits in [0, 104, 113, 4104] {
        let request = CreateKey::new(name.clone(), symmetric(HmacSha256, bits), usage(), true);
        let answer = backend.create_key(&ctx(), &request);
        assert_eq!(kind(answer), unsupported, "{bits}");
    }
    let request = CreateKey::new(name, symmetric(HmacSha1, 256), usage(), true);
    assert_eq!(kind(backend.create_key(&ctx(), &request)), unsupported);
}

fn of_a_cipher(cipher: CryptographicAlgorithm, mode: BlockCipherMode) -> CryptographicParameters {
    told(cipher).block_cipher_mode(mode)
}

/// The examples of NIST SP 800-38B, appendix D (those of AES-128 are also in RFC
/// 4493, section 4), and of three keys of TDEA.
#[test]
fn the_known_answers_of_cmac() {
    let backend = common::backend("cmac", "");
    let message = bytes(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    for (cipher, bits, key, answers) in [
        (
            Aes,
            128,
            "2b7e151628aed2a6abf7158809cf4f3c",
            [
                (0, "bb1d6929e95937287fa37d129b756746"),
                (16, "070a16b46b4d4144f79bdd9dd04a287c"),
                (40, "dfa66747de9ae63030ca32611497c827"),
                (64, "51f0bebf7e3b9d92fc49741779363cfe"),
            ],
        ),
        (
            Aes,
            192,
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            [
                (0, "d17ddf46adaacde531cac483de7a9367"),
                (16, "9e99a7bf31e710900662f65e617c5184"),
                (40, "8a1de5be2eb31aad089a82e6ee908b0e"),
                (64, "a1d5df0eed790f794d77589659f39a11"),
            ],
        ),
        (
            Aes,
            256,
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            [
                (0, "028962f61b7bf89efc6b551f4667d983"),
                (16, "28a7023f452e8f82bd4bf28d8c37c35c"),
                (40, "aaf3d8f1de5640c232f5b169b9c911e6"),
                (64, "e1992190549f6ed5696a2c056c315410"),
            ],
        ),
        (
            TripleDes,
            168,
            "8aa83bf8cbda10620bc1bf19fbb6cd58bc313d4a371ca8b5",
            [
                (0, "b7a688e122ffaf95"),
                (8, "8e8f293136283797"),
                (20, "743ddbe0ce2dc2ed"),
                (32, "33e6b1092400eae5"),
            ],
        ),
    ] {
        let name = id("cmac");
        let key = import(&*backend, &name, cipher, bits, &bytes(key)).key;
        let parameters = of_a_cipher(cipher, BlockCipherMode::Cmac);
        for (length, expected) in answers {
            let expected = bytes(expected);
            let data = &message[..length];
            let made = backend.mac(&ctx(), &name, &key, &Mac::new(&parameters, data));
            assert_eq!(
                *made.unwrap().mac.unwrap(),
                expected,
                "{cipher:?} {bits} {length}"
            );
            // In pieces of a size that is none of its blocks.
            let mut step = Step::Begin;
            for piece in data.chunks(7) {
                let mut request = Mac::new(&parameters, piece);
                request.step = step;
                let made = backend.mac(&ctx(), &name, &key, &request).unwrap();
                step = Step::Continue(made.stream.unwrap());
            }
            if let Step::Continue(stream) = step {
                let mut request = Mac::new(&parameters, &[]);
                request.step = Step::Finish(stream);
                let made = backend.mac(&ctx(), &name, &key, &request).unwrap();
                assert_eq!(*made.mac.unwrap(), expected);
            }

            // A shorter one is its first bytes, and verifies as one of that length.
            let short = parameters.clone().tag_length(8);
            let made = backend.mac(&ctx(), &name, &key, &Mac::new(&short, data));
            assert_eq!(*made.unwrap().mac.unwrap(), expected[..8]);
            let right = |how: &CryptographicParameters, given: &[u8]| {
                let request = VerifyMac::new(how, data, given);
                let answer = backend.verify_mac(&ctx(), &name, &key, &request);
                answer.unwrap().valid.unwrap()
            };
            assert!(right(&parameters, &expected) && right(&short, &expected[..8]));
            assert!(!right(&short, &expected[..7]));
            let mut wrong = expected.clone();
            wrong[0] ^= 1;
            assert!(!right(&parameters, &wrong) && !right(&parameters, &[]));
            assert_eq!(right(&parameters, &expected[..8]), expected.len() == 8);
        }
    }
}

/// The example of FIPS 113, appendix 2, whose key of DES is one of 3DES three
/// times; and with AES, the last block that OpenSSL encrypts.
#[test]
fn a_cbc_mac_is_the_last_block_of_the_data_encrypted() {
    let backend = common::backend("cbc-mac", "");
    let name = id("cbc-mac");
    let key = bytes(&"0123456789abcdef".repeat(3));
    let key = import(&*backend, &name, TripleDes, 168, &key).key;
    let plain = of_a_cipher(TripleDes, BlockCipherMode::CbcMac);
    let zeros = plain.clone().padding_method(PaddingMethod::Zeros);
    let data = b"7654321 Now is the time for ";
    let made = backend.mac(&ctx(), &name, &key, &Mac::new(&zeros, data));
    assert_eq!(*made.unwrap().mac.unwrap(), bytes("f1d30f6849312ca4"));
    // It is not whole blocks, and nobody said to fill it.
    let odd = backend.mac(&ctx(), &name, &key, &Mac::new(&plain, data));
    assert_eq!(kind(odd), ErrorKind::BadParameters);

    let secret = [7; 32];
    let key = import(&*backend, &name, Aes, 256, &secret).key;
    let plain = of_a_cipher(Aes, BlockCipherMode::CbcMac);
    let data: Vec<u8> = (0..48).collect();
    let mut whole = vec![0; 64];
    let cipher = openssl::symm::Cipher::aes_256_cbc();
    let mode = openssl::symm::Mode::Encrypt;
    let mut crypter = openssl::symm::Crypter::new(cipher, mode, &secret, Some(&[0; 16])).unwrap();
    crypter.pad(false);
    assert_eq!(crypter.update(&data, &mut whole).unwrap(), 48);
    let made = backend.mac(&ctx(), &name, &key, &Mac::new(&plain, &data));
    assert_eq!(*made.unwrap().mac.unwrap(), whole[32..48]);
    // In pieces that end inside a block.
    let mut step = Step::Begin;
    for piece in data.chunks(5) {
        let mut request = Mac::new(&plain, piece);
        request.step = step;
        let made = backend.mac(&ctx(), &name, &key, &request).unwrap();
        step = Step::Continue(made.stream.unwrap());
    }
    let Step::Continue(stream) = step else {
        unreachable!();
    };
    let mut request = Mac::new(&plain, &[]);
    request.step = Step::Finish(stream);
    let made = backend.mac(&ctx(), &name, &key, &request).unwrap();
    assert_eq!(*made.mac.unwrap(), whole[32..48]);
    // Nothing is no block; filled, it is one of zeros.
    let none = backend.mac(&ctx(), &name, &key, &Mac::new(&plain, &[]));
    assert_eq!(kind(none), ErrorKind::BadParameters);
    let filled = plain.padding_method(PaddingMethod::Zeros);
    let nothing = backend.mac(&ctx(), &name, &key, &Mac::new(&filled, &[]));
    let block = backend.mac(&ctx(), &name, &key, &Mac::new(&filled, &[0; 16]));
    assert_eq!(nothing.unwrap().mac, block.unwrap().mac);
}

#[test]
fn what_is_no_mac_of_a_cipher_is_refused() {
    let backend = common::backend("no-cmac", "");
    let name = id("object");
    let aes = import(&*backend, &name, Aes, 256, &[7; 32]).key;
    let hmac = import(&*backend, &name, HmacSha256, 256, &[7; 32]).key;
    let cmac = of_a_cipher(Aes, BlockCipherMode::Cmac);
    let (bad, unsupported) = (ErrorKind::BadParameters, ErrorKind::UnsupportedParameters);
    let mut another = of_a_cipher(Aes, BlockCipherMode::CbcMac);
    another.key_role_type = Some(KeyRoleType::Mac97973.into());
    for (key, parameters, reason) in [
        (&aes, of_a_cipher(TripleDes, BlockCipherMode::Cmac), bad),
        (
            &aes,
            of_a_cipher(HmacSha256, BlockCipherMode::Cmac),
            unsupported,
        ),
        // Another of ISO 9797-1: never algorithm 1 in its place.
        (&aes, another, unsupported),
        (&aes, of_a_cipher(Aes, BlockCipherMode::Gcm), unsupported),
        (&aes, cmac.clone().tag_length(17), bad),
        (&aes, cmac.clone().tag_length(0), bad),
        (&aes, cmac.clone().tag_length(-1), bad),
        (
            &aes,
            cmac.clone().padding_method(PaddingMethod::Zeros),
            unsupported,
        ),
        (
            &aes,
            of_a_cipher(Aes, BlockCipherMode::CbcMac).padding_method(PaddingMethod::Pkcs5),
            unsupported,
        ),
        (
            &hmac,
            of_a_cipher(HmacSha256, BlockCipherMode::Cmac),
            unsupported,
        ),
    ] {
        let answer = backend.mac(&ctx(), &name, key, &Mac::new(&parameters, DATA));
        assert_eq!(kind(answer), reason, "{parameters:?}");
        let request = VerifyMac::new(&parameters, DATA, &[0; 16]);
        let answer = backend.verify_mac(&ctx(), &name, key, &request);
        assert_eq!(kind(answer), reason, "{parameters:?}");
    }
}
