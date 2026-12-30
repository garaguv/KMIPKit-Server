//! The reference: the key itself, sealed with a master key and bound to
//! its object.
//!
//! Format 1, the only one so far
//! (`docs/decisions/0016-the-reference-and-the-master-key-of-the-software-plugin.md`):
//!
//! ```text
//! byte  0       1, the format
//! bytes 1..5    the number of the master key, the high byte first
//! bytes 5..17   the nonce: 12 random bytes
//! bytes 17..    the record, encrypted with AES-256-GCM
//! last 16       the tag of AES-256-GCM
//! ```
//!
//! The additional data of the seal is the first five bytes and then the
//! identifier of the object: a reference does not open for another object,
//! nor with its format or its key number changed.
//!
//! The record, before it is encrypted:
//!
//! ```text
//! byte  0       the class: 1 symmetric, 2 private, 3 secret data, 4 opaque
//! byte  1       flags: 1, the key may leave; 2, the key has an algorithm; 4, it has a
//!               header
//! bytes 2..6    the algorithm, as its KMIP number, or zero
//! bytes 6..10   the size of the key in bits
//! 4 bytes       with a header: how long it is, the high byte first
//! its bytes     with a header: what the key block of the key says of it, as a key
//!               block writes it
//! the rest      the material: of a private key, its PKCS#8 in DER
//! ```

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::{
    BackendError, ErrorKind, KeyBlock, KeyBlockHeader, KeyClass, KeyRef, KeySpec, ObjectId,
};
use openssl::symm::{Cipher, Mode};
use zeroize::Zeroizing;

use crate::cipher::Run;
use crate::master::MasterKeys;

/// The format of the references the plugin makes today.
pub(crate) const FORMAT: u8 = 1;
const HEAD: usize = 5;
const NONCE: usize = 12;
const TAG: usize = 16;
/// The bytes of a record before its material.
const RECORD: usize = 10;
/// The largest material a reference holds: a reference has at most 64 KiB.
pub(crate) const MOST_MATERIAL: usize = KeyRef::MAX_BYTES - HEAD - NONCE - TAG - RECORD;

const EXTRACTABLE: u8 = 1;
const HAS_ALGORITHM: u8 = 2;
const HAS_HEADER: u8 = 4;

/// The classes of the record.
const CLASSES: [(u8, KeyClass); 4] = [
    (1, KeyClass::Symmetric),
    (2, KeyClass::Private),
    (3, KeyClass::SecretData),
    (4, KeyClass::Opaque),
];

/// What a reference holds, opened.
pub(crate) struct Opened {
    pub(crate) spec: KeySpec,
    pub(crate) extractable: bool,
    pub(crate) header: Option<KeyBlockHeader>,
    pub(crate) material: Secret<Vec<u8>>,
    /// Whether the reference is as a new one would be: the format of today,
    /// sealed with the master key that seals today.
    pub(crate) current: bool,
}

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

/// The additional data of the seal: the head of the reference, and whose
/// it is.
fn bound(head: &[u8], id: &ObjectId) -> Vec<u8> {
    [head, id.0.as_bytes()].concat()
}

/// Seals a key into a new reference for this object, with the master key
/// that seals today and a nonce of its own.
pub(crate) fn seal(
    keys: &MasterKeys,
    id: &ObjectId,
    spec: &KeySpec,
    extractable: bool,
    header: Option<&KeyBlockHeader>,
    material: &[u8],
) -> Result<KeyRef, BackendError> {
    let internal = |what: &str| error(ErrorKind::Internal, format!("sealing a key: {what}"));
    let class = CLASSES.iter().find(|(_, class)| *class == spec.class);
    let (class, _) = class.ok_or_else(|| internal("a class the plugin does not keep"))?;
    let mut said = Vec::new();
    if let Some(header) = header {
        // Its version and its algorithm are not looked at when it is read.
        let written = header.written('D', 'A', 0, 1).ok_or_else(|| {
            let why = "this is not what a key block can say of its key";
            error(ErrorKind::BadParameters, why)
        })?;
        said.extend_from_slice(&(written.len() as u32).to_be_bytes());
        said.extend_from_slice(written.as_bytes());
    }
    if said.len() + material.len() > MOST_MATERIAL {
        return Err(error(
            ErrorKind::NoSpace,
            format!(
                "the material has {} bytes; a reference holds {MOST_MATERIAL}",
                material.len()
            ),
        ));
    }
    let mut flags = 0;
    if extractable {
        flags |= EXTRACTABLE;
    }
    if spec.algorithm.is_some() {
        flags |= HAS_ALGORITHM;
    }
    if header.is_some() {
        flags |= HAS_HEADER;
    }
    // Its whole size at once: a buffer that grows leaves copies behind.
    let mut record = Zeroizing::new(Vec::with_capacity(RECORD + said.len() + material.len()));
    record.extend_from_slice(&[*class, flags]);
    record.extend_from_slice(&spec.algorithm.map_or(0, Enumerated::value).to_be_bytes());
    record.extend_from_slice(&spec.length_bits.to_be_bytes());
    record.extend_from_slice(&said);
    record.extend_from_slice(material);

    let (number, key) = keys.sealing();
    let mut reference = Vec::with_capacity(HEAD + NONCE + record.len() + TAG);
    reference.push(FORMAT);
    reference.extend_from_slice(&number.to_be_bytes());
    let mut nonce = [0; NONCE];
    openssl::rand::rand_bytes(&mut nonce).map_err(|_| internal("no random bytes"))?;
    let sealed = (|| {
        let aad = bound(&reference, id);
        let mut run = Run::start(
            Cipher::aes_256_gcm(),
            Mode::Encrypt,
            key,
            Some(&nonce),
            false,
            &aad,
        )?;
        let sealed = run.finish(&record, None)?;
        Ok::<_, openssl::error::ErrorStack>((sealed, run.tag(TAG)?))
    })();
    let (sealed, tag) = sealed.map_err(|_| internal("OpenSSL refused"))?;
    reference.extend_from_slice(&nonce);
    reference.extend_from_slice(&sealed);
    reference.extend_from_slice(&tag);
    Ok(KeyRef(reference))
}

/// Opens a reference for the object the server says it is of.
///
/// - What is not a reference of this plugin is `KeyNotFound`.
/// - A reference sealed with a master key the settings do not name is
///   `Unavailable`: the key is not gone, it is out of reach until the
///   settings name its master key again.
/// - A reference that does not open is `Denied`, whatever the reason: it
///   is of another object, it was changed, or the file of its master key
///   holds another key. The seal does not say which, and neither does the
///   error.
pub(crate) fn open(keys: &MasterKeys, id: &ObjectId, key: &KeyRef) -> Result<Opened, BackendError> {
    let reference = key.0.as_slice();
    if reference.first() != Some(&FORMAT) || reference.len() < HEAD + NONCE + RECORD + TAG {
        return Err(error(
            ErrorKind::KeyNotFound,
            "this is not a reference of the software plugin",
        ));
    }
    let (head, rest) = reference.split_at(HEAD);
    let (nonce, rest) = rest.split_at(NONCE);
    let (sealed, tag) = rest.split_at(rest.len() - TAG);
    let number = number_of(head);
    let master = keys.get(number).ok_or_else(|| {
        error(
            ErrorKind::Unavailable,
            format!(
                "the reference was sealed with master key {number}, which the settings do not \
                 name"
            ),
        )
    })?;
    let record = Run::start(
        Cipher::aes_256_gcm(),
        Mode::Decrypt,
        master,
        Some(nonce),
        false,
        &bound(head, id),
    )
    .and_then(|mut run| run.finish(sealed, Some(tag)))
    .map_err(|_| {
        error(
            ErrorKind::Denied,
            "the reference does not open for this object",
        )
    })?;

    // The record was sealed by this plugin: one that does not read is a
    // defect, or a master key in other hands.
    let internal = || error(ErrorKind::Internal, "a sealed record that does not read");
    if record.len() < RECORD {
        return Err(internal());
    }
    let (class, flags) = (record[0], record[1]);
    let class = CLASSES.iter().find(|(number, _)| *number == class);
    let (_, class) = class.ok_or_else(internal)?;
    if flags & !(EXTRACTABLE | HAS_ALGORITHM | HAS_HEADER) != 0 {
        return Err(internal());
    }
    let word = |at: usize| number_of(&record[at - 1..]);
    let algorithm = (flags & HAS_ALGORITHM != 0).then(|| Enumerated::from_value(word(2)));
    let mut rest = &record[RECORD..];
    let mut header = None;
    if flags & HAS_HEADER != 0 {
        let (length, after) = rest.split_at_checked(4).ok_or_else(internal)?;
        let length = u32::from_be_bytes([length[0], length[1], length[2], length[3]]);
        let said = after.split_at_checked(length as usize);
        let (said, after) = said.ok_or_else(internal)?;
        header = Some(KeyBlock::read(said).ok_or_else(internal)?.header);
        rest = after;
    }
    Ok(Opened {
        spec: KeySpec::new(*class, algorithm, word(6)),
        extractable: flags & EXTRACTABLE != 0,
        header,
        material: Secret::from(rest),
        // There is one format: a reference is old when its master key is.
        current: number == keys.sealing().0,
    })
}

/// The four bytes after the first, as a number with the high byte first.
fn number_of(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]])
}
