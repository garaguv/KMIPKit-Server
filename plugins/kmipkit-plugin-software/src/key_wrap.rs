//! *AES Key Wrap with Padding* (RFC 5649; *KWP* in NIST SP 800-38F), with its default IV: how
//! private keys leave and come under a key of AES, as their PKCS#8.

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm;
use kmipkit_plugin::{BackendError, ErrorKind, KeySpec};
use openssl::cipher::{Cipher, CipherRef};
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use openssl::error::ErrorStack;
use zeroize::Zeroizing;

use crate::error;
use crate::seal::Opened;

/// The bits of security of a private key (NIST SP 800-57 Part 1 Rev. 5, table 2). One that is not known is as strong as any.
fn strength(spec: &KeySpec) -> u32 {
    use CryptographicAlgorithm as A;
    match spec.algorithm.and_then(Enumerated::known) {
        Some(A::Rsa | A::Dsa) => match spec.length_bits {
            ..3072 => 112,
            3072..7680 => 128,
            7680..15360 => 192,
            _ => 256,
        },
        Some(A::Ec | A::Ed25519) => (spec.length_bits / 2).min(256),
        _ => 256,
    }
}

fn cipher(kek: &Opened) -> Result<&'static CipherRef, BackendError> {
    let is_aes = kek.spec.algorithm == Some(CryptographicAlgorithm::Aes.into());
    match (is_aes, kek.material.len()) {
        (true, 16) => Ok(Cipher::aes_128_wrap_pad()),
        (true, 24) => Ok(Cipher::aes_192_wrap_pad()),
        (true, 32) => Ok(Cipher::aes_256_wrap_pad()),
        _ => Err(error(
            ErrorKind::UnsupportedParameters,
            "a private key is wrapped with a key of AES",
        )),
    }
}

fn context() -> Result<CipherCtx, ErrorStack> {
    let mut ctx = CipherCtx::new()?;
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    Ok(ctx)
}

/// Whether the key that wraps is as strong as the one it wraps.
pub(crate) fn is_strong_enough(kek: &Opened, spec: &KeySpec) -> Result<(), BackendError> {
    match kek.spec.length_bits >= strength(spec) {
        true => Ok(()),
        false => Err(error(
            ErrorKind::UnsupportedParameters,
            "the key that wraps is weaker than the one it would wrap",
        )),
    }
}

pub(crate) fn wrap(kek: &Opened, clear: &[u8]) -> Result<Vec<u8>, BackendError> {
    let cipher = cipher(kek)?;
    let mut out = Vec::new();
    context()
        .and_then(|mut ctx| {
            ctx.encrypt_init(Some(cipher), Some(&kek.material), None)?;
            ctx.cipher_update_vec(clear, &mut out)
        })
        .map_err(|_| error(ErrorKind::Internal, "OpenSSL did not wrap the key"))?;
    Ok(out)
}

/// `None`: it does not open.
pub(crate) fn unwrap(
    kek: &Opened,
    wrapped: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, BackendError> {
    let cipher = cipher(kek)?;
    if wrapped.len() < 16 || !wrapped.len().is_multiple_of(8) {
        return Ok(None);
    }
    // OpenSSL erases as many bytes as came when a key does not open, which is more than what
    // would be in it: the room is for all of them.
    let mut out = Zeroizing::new(vec![0; wrapped.len() + 16]);
    let done = context().and_then(|mut ctx| {
        ctx.decrypt_init(Some(cipher), Some(&kek.material), None)?;
        ctx.cipher_update(wrapped, Some(&mut out))
    });
    Ok(done.ok().map(|bytes| {
        out.truncate(bytes);
        out
    }))
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::KeyClass;

    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        openssl::bn::BigNum::from_hex_str(hex).unwrap().to_vec()
    }

    /// The two examples of RFC 5649, section 6.
    #[test]
    fn the_examples_of_the_standard() {
        let kek = Opened {
            spec: KeySpec::new(
                KeyClass::Symmetric,
                Some(CryptographicAlgorithm::Aes.into()),
                192,
            ),
            extractable: false,
            header: None,
            material: bytes("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8").into(),
            current: true,
        };
        for (clear, wrapped) in [
            (
                "c37b7e6492584340bed12207808941155068f738",
                "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a",
            ),
            ("466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"),
        ] {
            let (clear, wrapped) = (bytes(clear), bytes(wrapped));
            assert_eq!(wrap(&kek, &clear).unwrap(), wrapped);
            let opened = unwrap(&kek, &wrapped).unwrap().unwrap();
            assert_eq!(*opened, clear);
            for at in 0..wrapped.len() {
                let mut changed = wrapped.clone();
                changed[at] ^= 1;
                assert!(unwrap(&kek, &changed).unwrap().is_none());
            }
        }
        for wrong in [&[][..], &[1; 8], &[1; 17], &[1; 64]] {
            assert!(unwrap(&kek, wrong).unwrap().is_none());
        }
    }
}
