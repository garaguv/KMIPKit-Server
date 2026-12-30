//! Key blocks of ASC X9.143, version D: how the checker brings a key that it knows to a backend that takes
//! none in the clear, and opens one. Under a key of AES of 256 bits, and in no other way.

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm;
use kmipkit_plugin::{KeyBlock, KeyBlockHeader, KeySpec};
use openssl::error::ErrorStack;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};

/// The bytes of the key that wraps.
pub(crate) const KEK_BYTES: usize = 32;
const BLOCK: usize = 16;

fn cmac(key: &[u8], data: &[&[u8]]) -> Result<Vec<u8>, ErrorStack> {
    let key = PKey::cmac(&Cipher::aes_256_cbc(), key)?;
    let mut signer = Signer::new_without_digest(&key)?;
    data.iter().try_for_each(|data| signer.update(data))?;
    signer.sign_to_vec()
}

/// The key that encrypts, or the one that makes the MAC, of the one that wraps.
fn derived(kek: &[u8], mac: bool) -> Result<Vec<u8>, ErrorStack> {
    let part = |counter| cmac(kek, &[&[counter, 0, u8::from(mac), 0, 0, 4, 1, 0]]);
    Ok([part(1)?, part(2)?].concat())
}

fn crypt(key: &[u8], mode: Mode, iv: &[u8], data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let mut crypter = Crypter::new(Cipher::aes_256_cbc(), mode, key, Some(iv))?;
    crypter.pad(false);
    let mut out = vec![0; data.len() + BLOCK];
    let done = crypter.update(data, &mut out)?;
    let done = done + crypter.finalize(&mut out[done..])?;
    out.truncate(done);
    Ok(out)
}

/// A key in a key block. `None`: a key block cannot say this, or OpenSSL failed.
pub(crate) fn sealed(
    kek: &[u8; KEK_BYTES],
    header: &KeyBlockHeader,
    spec: &KeySpec,
    key: &[u8],
) -> Option<Vec<u8>> {
    let is_des = spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into());
    let (letter, longest) = if is_des { ('T', 24) } else { ('A', 32) };
    let mut clear = vec![0; (2_usize + longest).next_multiple_of(BLOCK)];
    openssl::rand::rand_bytes(&mut clear).ok()?;
    clear[..2].copy_from_slice(&u16::try_from(key.len() * 8).ok()?.to_be_bytes());
    clear.get_mut(2..2 + key.len())?.copy_from_slice(key);
    let written = header.written('D', letter, 2 * (clear.len() + BLOCK), BLOCK)?;
    let mac = cmac(&derived(kek, true).ok()?, &[written.as_bytes(), &clear]).ok()?;
    let hidden = crypt(&derived(kek, false).ok()?, Mode::Encrypt, &mac, &clear).ok()?;
    let hex: String = (hidden.iter().chain(&mac))
        .map(|byte| format!("{byte:02X}"))
        .collect();
    Some((written + &hex).into_bytes())
}

/// The key of a key block of version D, with what the block says of it and the letter of its
/// algorithm, for a backend that is made to be checked. `None`: it does not open.
pub fn opened_block(kek: &[u8], block: &[u8]) -> Option<(KeyBlockHeader, char, Secret<Vec<u8>>)> {
    let block = KeyBlock::read(block).filter(|block| block.version == 'D')?;
    let digits = |at: usize| u8::from_str_radix(block.rest.get(at..at + 2)?, 16).ok();
    let rest: Option<Vec<u8>> = (0..block.rest.len()).step_by(2).map(digits).collect();
    let rest = rest.filter(|rest| rest.len() > BLOCK && rest.len().is_multiple_of(BLOCK))?;
    let (hidden, mac) = rest.split_at(rest.len() - BLOCK);
    if kek.len() != KEK_BYTES {
        return None;
    }
    let clear = crypt(&derived(kek, false).ok()?, Mode::Decrypt, mac, hidden).ok()?;
    let right = cmac(
        &derived(kek, true).ok()?,
        &[block.written.as_bytes(), &clear],
    )
    .ok()?;
    if right != mac {
        return None;
    }
    let bits = usize::from(u16::from_be_bytes([clear[0], clear[1]]));
    let key = clear.get(2..2 + bits / 8)?;
    Some((block.header, block.algorithm, Secret::from(key)))
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::KeyClass;

    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        let digit = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
        (0..hex.len()).step_by(2).map(digit).collect()
    }

    /// The example of ANSI X9 TR-31:2018, section A.7.4, and of ANSI X9.143:2021, section 8.1.
    #[test]
    fn the_example_of_the_standard_opens_and_what_is_sealed_too() {
        let kek = "88E1AB2A2E3DD38C1FA039A536500CC8A87AB9D62DC92C01058FA79F44657DE6";
        let kek = <[u8; KEK_BYTES]>::try_from(bytes(kek)).unwrap();
        let block = "D0112P0AE00E0000B82679114F470F540165EDFBF7E250FCEA43F810D215F8D2\
                     07E2E417C07156A27E8E31DA05F7425509593D03A457DC34";
        let key = bytes("3F419E1CB7079442AA37474C2EFBF8B8");
        let (header, letter, opened) = opened_block(&kek, block.as_bytes()).unwrap();
        assert_eq!((header, letter), (KeyBlockHeader::new("P0", 'E'), 'A'));
        assert_eq!(*opened, key);

        for (algorithm, bits, letter) in [
            (CryptographicAlgorithm::Aes, 128, 'A'),
            (CryptographicAlgorithm::TripleDes, 112, 'T'),
        ] {
            let mut header = KeyBlockHeader::new("D0", 'B');
            header.version_number = "c1".to_owned();
            let spec = KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits);
            let mut block = sealed(&kek, &header, &spec, &key).unwrap();
            let (said, of, opened) = opened_block(&kek, &block).unwrap();
            assert_eq!((said, of, &*opened), (header, letter, &key));
            let last = block.last_mut().unwrap();
            *last = if *last == b'0' { b'1' } else { b'0' };
            assert!(opened_block(&kek, &block).is_none());
        }
    }
}
