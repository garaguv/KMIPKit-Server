//! Keys that are made of their parts (`join_key`).

use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm;
use kmipkit_plugin::{BackendError, ErrorKind, KeyBlockHeader};
use zeroize::Zeroizing;

use crate::seal::Opened;
use crate::{derive, error, key_block};

/// Whether each part is what its place says, of a key with this header.
pub(crate) fn are_its_parts(parts: &[Opened], new: &KeyBlockHeader) -> bool {
    parts.iter().enumerate().all(|(at, part)| {
        part.header.as_ref().is_some_and(|header| {
            header.part().map(usize::from) == Some(at + 1)
                && header.usage == new.usage
                && header.mode_of_use == new.mode_of_use
        })
    })
}

/// The exclusive or of these parts, which are of one algorithm and length.
pub(crate) fn joined(parts: &[Opened]) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let bad = |why| error(ErrorKind::BadParameters, why);
    let mut seen: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for part in parts {
        // The bits of parity of DES are not the key.
        let mut bytes = Zeroizing::new(part.material.to_vec());
        key_block::with_parity(&part.spec, &mut bytes);
        if seen.iter().any(|other| other.len() != bytes.len()) {
            return Err(bad("the parts of a key have its length"));
        }
        if seen.iter().any(|other| openssl::memcmp::eq(other, &bytes)) {
            return Err(bad("two parts of a key are the same one"));
        }
        seen.push(bytes);
    }
    let (first, rest) = seen.split_first().ok_or_else(|| bad("a key has parts"))?;
    let mut key = first.clone();
    for part in rest {
        key.iter_mut().zip(part.iter()).for_each(|(a, b)| *a ^= b);
    }
    if parts[0].spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into()) {
        derive::as_des(&mut key)?;
    }
    Ok(key)
}
