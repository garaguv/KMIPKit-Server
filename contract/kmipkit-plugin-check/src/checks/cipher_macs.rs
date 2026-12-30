//! The MACs of a block cipher, of check 13: CMAC and those of ISO/IEC 9797-1, each compared
//! with one made here.

use kmipkit_plugin::CipherMac;
use kmipkit_plugin::kmipkit::spec::KeyRoleType;
use openssl::symm::{Cipher, Crypter, Mode as How};

use super::*;

/// A MAC of a block cipher of these whole blocks, made here. `None`: the checker does not
/// know how.
fn cipher_mac(mac: &CipherMac, key: &[u8], data: &[u8]) -> Result<Option<Vec<u8>>, Stop> {
    let known = mac.algorithm.known();
    let (cipher, key) = match (known, key.len()) {
        (Some(CryptographicAlgorithm::Aes), 16) => (Cipher::aes_128_cbc(), key.to_vec()),
        (Some(CryptographicAlgorithm::Aes), 24) => (Cipher::aes_192_cbc(), key.to_vec()),
        (Some(CryptographicAlgorithm::Aes), 32) => (Cipher::aes_256_cbc(), key.to_vec()),
        (Some(CryptographicAlgorithm::TripleDes), 16) => {
            (Cipher::des_ede3_cbc(), [key, &key[..8]].concat())
        }
        (Some(CryptographicAlgorithm::TripleDes), 24) => (Cipher::des_ede3_cbc(), key.to_vec()),
        _ => return Ok(None),
    };
    let des = known == Some(CryptographicAlgorithm::TripleDes);
    Ok(match (mac.mode.known(), mac.role.map(Enumerated::known)) {
        (Some(BlockCipherMode::Cmac), None) => {
            let made = PKey::cmac(&cipher, &key)
                .and_then(|key| Signer::new_without_digest(&key)?.sign_oneshot_to_vec(data));
            Some(own(made)?)
        }
        (Some(BlockCipherMode::CbcMac), None) => Some(own(last_block(cipher, &key, data))?),
        (Some(BlockCipherMode::CbcMac), Some(Some(KeyRoleType::Mac97973))) if des => {
            Some(own(retail_mac(&key, data))?)
        }
        _ => None,
    })
}

/// The last block of the data, encrypted in CBC from an IV of zeros.
fn last_block(
    cipher: Cipher,
    key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, openssl::error::ErrorStack> {
    let block = cipher.block_size();
    let mut crypter = Crypter::new(cipher, How::Encrypt, key, Some(&vec![0; block]))?;
    crypter.pad(false);
    let mut out = vec![0; data.len() + block];
    let made = crypter.update(data, &mut out)?;
    Ok(out[made - block..made].to_vec())
}

/// Algorithm 3 of ISO/IEC 9797-1 with DES, of the first two keys of one of 3DES.
fn retail_mac(key: &[u8], data: &[u8]) -> Result<Vec<u8>, openssl::error::ErrorStack> {
    // Three times the same key: it is DES, which OpenSSL does not have apart.
    let (first, second) = (key[..8].repeat(3), key[8..16].repeat(3));
    let mut last = last_block(Cipher::des_ede3_cbc(), &first, data)?;
    for (mode, key) in [(How::Decrypt, &second), (How::Encrypt, &first)] {
        let mut crypter = Crypter::new(Cipher::des_ede3(), mode, key, None)?;
        crypter.pad(false);
        let mut out = [0; 16];
        let made = crypter.update(&last, &mut out)?;
        last = out[..made].to_vec();
    }
    Ok(last)
}

/// The MACs of a block cipher that the backend declares. Whether any was tried.
pub(super) fn cipher_macs(run: &mut Run<'_>) -> Result<bool, Stop> {
    let mut tried = false;
    for mac in run.capabilities.cipher_macs.clone() {
        let role = mac.role.map(|role| format!(", {role}"));
        let name = format!(
            "{} with {}{}",
            mac.mode,
            mac.algorithm,
            role.unwrap_or_default()
        );
        let mut parameters = CryptographicParameters::new();
        parameters.cryptographic_algorithm = Some(mac.algorithm);
        parameters.block_cipher_mode = Some(mac.mode);
        parameters.key_role_type = mac.role;
        if mac.mode == BlockCipherMode::CbcMac {
            parameters.padding_method = Some(PaddingMethod::None.into());
        }
        let sizes: &[(u32, u32)] = match mac.algorithm.known() {
            Some(CryptographicAlgorithm::Aes) => &[(128, 16), (256, 32), (192, 24)],
            Some(CryptographicAlgorithm::TripleDes) if mac.role.is_some() => &[(112, 16)],
            Some(CryptographicAlgorithm::TripleDes) => &[(168, 24), (112, 16)],
            _ => &[],
        };
        let spec = |bits| KeySpec::new(KeyClass::Symmetric, Some(mac.algorithm), bits);
        let brought = |run: &Run<'_>, bits| run.brings(&spec(bits));
        let known = sizes.iter();
        let mut known = known.filter_map(|size| Some((size, brought(run, size.0)?)));
        let Some(((bits, bytes), how)) = known.next() else {
            let specs: Vec<_> = sizes.iter().map(|(bits, _)| spec(*bits)).collect();
            let block = if mac.algorithm == aes() { 16 } else { 8 };
            match run.macs_by_what_they_do(&name, &specs, &parameters, block)? {
                true => tried = true,
                false => run.note(format!(
                    "{name}: the backend takes no key for it and makes none, so it was not tried"
                )),
            }
            continue;
        };
        run.note(format!("{name}: tried {}", how.text()));
        // With the parity of DES, which some backends look at.
        let odd = |byte: u8| byte ^ u8::from(byte.count_ones().is_multiple_of(2));
        let secret: Vec<u8> = pattern(*bytes).into_iter().map(odd).collect();
        let usage = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
        let id = run.id();
        let known = brought::Known {
            spec: &spec(*bits),
            bytes: &secret,
            way: &Way::new(usage, parameters.clone()),
            header: None,
            extractable: false,
            how,
        };
        let created = run.bring(&id, &known)?;
        let created = ok(&format!("a key for {name}, brought,"), created)?;
        run.made_to_use(&id, &created)?;
        let key = created.key;
        tried = true;

        let data = pattern(64);
        let expected = cipher_mac(&mac, &secret, &data)?;
        let first = CipherMac { role: None, ..mac };
        let of_the_first = match mac.role {
            Some(_) => cipher_mac(&first, &secret, &data)?,
            None => None,
        };
        let short = |bytes| {
            let mut short = parameters.clone();
            short.tag_length = Some(bytes);
            short
        };
        let mut whole = expected.clone();
        if run.declares(Call::Mac) {
            let make = |parameters: &CryptographicParameters| {
                let request = Mac::new(parameters, &data);
                let made = run.backend.mac(&run.ctx(), &id, &key, &request);
                let made = ok(&format!("mac, {name}, which is declared,"), made)?;
                Ok::<_, Stop>(made.mac.map(|mac| mac.to_vec()).unwrap_or_default())
            };
            let made = make(&parameters)?;
            ensure!(
                expected.as_ref().is_none_or(|expected| *expected == made)
                    && of_the_first.as_ref() != Some(&made),
                "mac, {name}, gives another MAC"
            );
            let cut = make(&short(4))?;
            ensure!(
                cut == made[..4.min(made.len())],
                "mac, {name}, with a Tag Length of 4, does not give the first four bytes"
            );
            whole.get_or_insert(made);
        }
        if expected.is_none() {
            run.note(format!(
                "{name}: the checker has no other to compare it with"
            ));
        }
        let Some(whole) = whole.filter(|_| run.declares(Call::VerifyMac)) else {
            continue;
        };
        let mut changed = whole.clone();
        changed[0] ^= 1;
        for (what, parameters, mac, valid) in [
            ("a right MAC", &parameters, &whole[..], true),
            ("a MAC with a bit changed", &parameters, &changed[..], false),
            ("the first bytes of a MAC", &parameters, &whole[..4], false),
            ("a MAC cut as it is said", &short(4), &whole[..4], true),
            ("a MAC longer than it is said", &short(4), &whole[..], false),
            (
                "a MAC shorter than it is said",
                &short(6),
                &whole[..4],
                false,
            ),
        ] {
            let request = VerifyMac::new(parameters, &data, mac);
            let answer = run.backend.verify_mac(&run.ctx(), &id, &key, &request);
            let answer = ok(&format!("verify_mac, {name}, {what},"), answer)?;
            ensure!(
                answer.valid == Some(valid),
                "verify_mac, {name}, says of {what} that it is{} valid",
                if valid { " not" } else { "" }
            );
        }
    }
    Ok(tried)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of FIPS 113, appendix 2, for algorithm 1 with DES; and, for algorithm 3,
    /// that of the tests of Bouncy Castle, `ISO9797Alg3MacTest`.
    #[test]
    fn the_checker_makes_the_macs_of_published_examples() {
        let hex = |text: &str| from_hex(text).unwrap();
        let des = CryptographicAlgorithm::TripleDes;
        let key = hex("7CA110454A1A6E570131D9619DC1376E");
        let retail = CipherMac::cbc_mac(des, Some(KeyRoleType::Mac97973));
        let made = cipher_mac(&retail, &key, b"Hello World !!!!");
        assert_eq!(made.ok().flatten().unwrap(), hex("F09B856213BAB83B"));
        let key = hex("0123456789ABCDEF").repeat(3);
        let first = CipherMac::cbc_mac(des, None);
        let made = cipher_mac(&first, &key, b"7654321 Now is the time for \0\0\0\0");
        assert_eq!(made.ok().flatten().unwrap(), hex("F1D30F6849312CA4"));
    }
}
