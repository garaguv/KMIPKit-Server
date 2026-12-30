//! Whether the text of a *PGP Key* has nothing secret (RFC 4880).
//!
//! "KMIP implementers SHOULD treat the Key Block field as an opaque blob" (KMIP
//! 2.1, section 2.4), and this server does: it keeps the text as it came and says
//! nothing of what is in it. But the same object is for a public key and for a
//! private one, and the catalogue keeps in the clear only what is seen to be
//! public. So its packets are looked at, by their tags alone, and what is not
//! understood is a secret.

/// The packets of a public key block: a signature, the key, a trust, a user, a
/// subkey and an attribute of a user (section 4.3).
const PUBLIC: [u8; 6] = [2, 6, 12, 13, 14, 17];

/// Splits so many bytes of a length off, and what it says.
fn length(from: &[u8], bytes: usize) -> Option<(usize, &[u8])> {
    let (length, rest) = from.split_at_checked(bytes)?;
    let add = |all, byte: &u8| all << 8 | usize::from(*byte);
    Some((length.iter().fold(0, add), rest))
}

/// The tag of the first packet, and what follows it (section 4.2). `None` for one
/// whose length is not said at its beginning.
fn packet(from: &[u8]) -> Option<(u8, &[u8])> {
    let (first, rest) = from.split_first()?;
    let (tag, (length, rest)) = match first {
        0xC0.. => {
            let long = match rest.first()? {
                0..=191 => length(rest, 1)?,
                192..=223 => {
                    let (length, rest) = length(rest, 2)?;
                    (length - (192 << 8) + 192, rest)
                }
                255 => length(&rest[1..], 4)?,
                _ => return None,
            };
            (first & 0x3F, long)
        }
        0x80.. if first & 3 != 3 => ((first >> 2) & 0x0F, length(rest, 1 << (first & 3))?),
        _ => return None,
    };
    Some((tag, rest.get(length..)?))
}

/// Whether it is one block in ASCII armor (section 6.2) with the packets of a
/// public key and no other.
pub(super) fn is_public(text: &[u8]) -> bool {
    let seen = || {
        let text = std::str::from_utf8(text).ok()?.trim();
        let inside = text.strip_prefix("-----BEGIN PGP PUBLIC KEY BLOCK-----")?;
        let inside = inside.strip_suffix("-----END PGP PUBLIC KEY BLOCK-----")?;
        // The headers end with a line that has nothing.
        let mut lines = inside.lines().skip(1).map(str::trim);
        lines.by_ref().find(|line| line.is_empty())?;
        let mut body = String::new();
        for line in lines.by_ref() {
            if line.starts_with('=') {
                break;
            }
            body.push_str(line);
        }
        // After the sum there is nothing.
        if lines.any(|line| !line.is_empty()) {
            return None;
        }
        let packets = openssl::base64::decode_block(&body).ok()?;
        let mut rest = &packets[..];
        let mut first = true;
        while !rest.is_empty() {
            let (tag, after) = packet(rest)?;
            if !PUBLIC.contains(&tag) || (first && tag != 6) {
                return None;
            }
            (rest, first) = (after, false);
        }
        (!first).then_some(())
    };
    let is_public = seen().is_some();
    // What OpenSSL says of the base64.
    let _ = openssl::error::ErrorStack::get();
    is_public
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armored(kind: &str, packets: &[u8]) -> Vec<u8> {
        let body = openssl::base64::encode_block(packets);
        format!(
            "-----BEGIN PGP {kind} KEY BLOCK-----\nVersion: a test\n\n{body}\n=abcd\n-----END PGP {kind} \
             KEY BLOCK-----\n"
        )
        .into_bytes()
    }

    #[test]
    fn only_a_block_that_has_the_packets_of_a_public_key_is_public() {
        // The key and a user, in the old form and in the new one, with a length of
        // each size.
        let old = [&[0x99, 0, 3, 4, 5, 6][..], &[0xB4, 1, b'a']].concat();
        let long = [&[0xC6, 192, 8][..], &[7; 200], &[0xCD, 1, b'a']].concat();
        let longest = [&[0xC6, 255, 0, 0, 0, 2, 7, 7][..]].concat();
        for good in [&old, &long, &longest] {
            assert!(is_public(&armored("PUBLIC", good)), "{good:?}");
            assert!(!is_public(&armored("PRIVATE", good)));
            assert!(!is_public(good));
            // Cut anywhere, it is not understood, or it is less.
            let whole = armored("PUBLIC", good);
            for cut in 0..whole.len() - 1 {
                assert!(!is_public(&whole[..cut]), "{cut}");
            }
        }
        for secret in [
            // A private key and a private subkey, whatever the text says.
            vec![0x95, 0, 1, 4],
            [&old[..], &[0x9D, 0, 1, 4]].concat(),
            [&old[..], &[0xC5, 1, 4]].concat(),
            [&old[..], &[0xC7, 1, 4]].concat(),
            // A user first, nothing, a length that is not said, one that is not
            // true, and what is no packet.
            vec![0xB4, 1, b'a'],
            vec![],
            [&old[..], &[0x9B, 4]].concat(),
            [&old[..], &[0xC6, 230, 4]].concat(),
            [&old[..], &[0xB4, 9, b'a']].concat(),
            [&old[..], &[0x04]].concat(),
        ] {
            assert!(!is_public(&armored("PUBLIC", &secret)), "{secret:?}");
        }
        // Two blocks, and something after the sum.
        let one = armored("PUBLIC", &old);
        assert!(!is_public(&[&one[..], &armored("PRIVATE", &old)].concat()));
        let with_more = String::from_utf8(one).unwrap();
        let with_more = with_more.replace("=abcd\n", "=abcd\na secret\n");
        assert!(!is_public(with_more.as_bytes()));
    }
}
