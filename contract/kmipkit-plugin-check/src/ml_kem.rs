//! Examples of ML-KEM (FIPS 203), for the check and for the tests of whoever
//! writes a plugin. They are of NIST: `ml_kem.txt` says which, and its notice.

/// The names of the three parameter sets, as the examples have them.
pub const SETS: [&str; 3] = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

/// A value of the examples of a parameter set: `seed`, `seed.dk`, `ek.sha256`,
/// `dk`, `c`, `k`, `c.bad` or `k.bad`, which `ml_kem.txt` explains. Empty if
/// there is none with that name.
///
/// And `ek`, the public key of `dk`, which FIPS 203 keeps inside it.
pub fn example(set: &str, name: &str) -> Vec<u8> {
    if name == "ek" {
        // dkPKE (384 k bytes), ek (384 k + 32), its hash and z (32 each).
        let mut key = example(set, "dk");
        let start = (key.len().saturating_sub(96)) / 2;
        key.truncate(key.len().saturating_sub(64));
        return key.split_off(start);
    }
    let value = include_str!("ml_kem.txt").lines().find_map(|line| {
        let line = line.strip_prefix(set)?.strip_prefix(' ')?;
        line.strip_prefix(name)?.strip_prefix(' ')
    });
    let value = value.unwrap_or_default().as_bytes();
    let digit = |byte: u8| char::from(byte).to_digit(16).unwrap_or(0) as u8;
    let (bytes, _) = value.as_chunks::<2>();
    let byte = |[high, low]: &[u8; 2]| digit(*high) << 4 | digit(*low);
    bytes.iter().map(byte).collect()
}

/// The *PKCS#8* of a private key (RFC 9935, section 6), with its seed, its key
/// or both. With neither it is no key.
pub fn pkcs8(set: &str, seed: &[u8], key: &[u8]) -> Vec<u8> {
    let octets = |bytes| tlv(0x04, bytes);
    let choice = match (seed.is_empty(), key.is_empty()) {
        (false, true) => tlv(0x80, seed),
        (true, _) => octets(key),
        (false, false) => tlv(0x30, &[octets(seed), octets(key)].concat()),
    };
    let parts = [tlv(0x02, &[0]), identifier(set), octets(&choice)];
    tlv(0x30, &parts.concat())
}

/// The start of the *SubjectPublicKeyInfo* of a public key, and the key after
/// it. What comes before has the lengths of a whole one also when the key given
/// is none: that is how one is known, and taken apart.
pub(crate) fn spki(set: &str, key: &[u8]) -> Vec<u8> {
    let bits = tlv(0x03, &vec![0; 1 + example(set, "ek").len()]);
    let whole = tlv(0x30, &[identifier(set), bits].concat());
    [&whole[..whole.len() - example(set, "ek").len()], key].concat()
}

/// The *AlgorithmIdentifier* of a parameter set.
fn identifier(set: &str) -> Vec<u8> {
    let arc = SETS.iter().position(|name| *name == set).unwrap_or(0) as u8 + 1;
    let start = &b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04"[..];
    tlv(0x30, &[start, &[arc]].concat())
}

/// An element of DER, of up to 65535 bytes.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let [high, low] = (value.len() as u16).to_be_bytes();
    let head = match value.len() {
        0..=127 => vec![tag, low],
        128..=255 => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [&head[..], value].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_example_is_whole() {
        for (set, sizes) in SETS.into_iter().zip([
            [64, 32, 1632, 1632, 768, 32, 768, 32],
            [64, 32, 2400, 2400, 1088, 32, 1088, 32],
            [64, 32, 3168, 3168, 1568, 32, 1568, 32],
        ]) {
            let names = [
                "seed",
                "ek.sha256",
                "seed.dk",
                "dk",
                "c",
                "k",
                "c.bad",
                "k.bad",
            ];
            assert_eq!(names.map(|name| example(set, name).len()), sizes, "{set}");
            assert_eq!(example(set, "ek").len() * 2, sizes[3] - 32);
            assert_ne!(example(set, "k"), example(set, "k.bad"));
        }
        assert!(example("ML-KEM-512", "none").is_empty());
        assert!(example("ML-KEM-51", "dk").is_empty());
    }
}
