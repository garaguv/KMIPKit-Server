//! The chain of the audit trail: what each line is hashed with, and how
//! the whole of it is checked
//! (docs/decisions/0063-the-chain-of-the-audit-trail.md).
//!
//! A line has two hashes. That of the **line** is over every field of it,
//! and is written with it, in the transaction of the change it tells of.
//! That of the **chain** is over its place, the hash of the chain at the
//! place before, and the hash of the line. It is written a moment later, when
//! the line is given its place ([`Store::chain_audit`]): so two requests at
//! once never wait for each other to know which goes first.

use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::Secret;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;

use super::{Audited, Store, StoreError};

/// The hash of the chain before its first line.
pub const START: [u8; 32] = [0; 32];

/// How many lines [`verify`] has in memory at once.
const PIECE: u32 = 1000;

/// What the two hashes are made with: SHA-256, or HMAC-SHA-256 if there is
/// a key. Whoever can write the catalogue can make the first again for a
/// line of their own; the second, only with the key, which is never in the
/// catalogue.
#[derive(Clone, Debug, Default)]
pub struct AuditKey(Option<Secret<Vec<u8>>>);

impl AuditKey {
    /// A key of 32 bytes, written in hexadecimal. `None` if it is not one.
    pub fn from_hex(text: &str) -> Option<AuditKey> {
        // Whole before it is a secret, so that no copy is left on the way.
        let mut key = Vec::with_capacity(32);
        if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        for at in (0..64).step_by(2) {
            key.push(u8::from_str_radix(&text[at..at + 2], 16).ok()?);
        }
        Some(AuditKey(Some(Secret::new(key))))
    }

    /// Whether there is a key.
    pub fn is_there(&self) -> bool {
        self.0.is_some()
    }

    /// What says which key a chain was begun with, or that it was with
    /// none. It tells nothing of the key.
    pub fn check(&self) -> Result<[u8; 32], StoreError> {
        self.hash(b"KMIPKit-Server audit key 1\0")
    }

    /// The hash of a line. `number` is the one the catalogue gives the
    /// line, which no other has: a line copied is not the same line.
    pub fn line(
        &self,
        number: i64,
        tenant: &str,
        audited: &Audited,
    ) -> Result<[u8; 32], StoreError> {
        let line = &audited.line;
        // A change of what follows is another number here. The lines that say
        // their door have 2, and those before them 1 and no door: taking it
        // out of a line, or putting one in, is another hash.
        let mut data = match line.door {
            None => b"KMIPKit-Server audit line 1\0".to_vec(),
            Some(_) => b"KMIPKit-Server audit line 2\0".to_vec(),
        };
        data.extend(number.to_be_bytes());
        data.extend(microseconds(audited.at).to_be_bytes());
        data.extend(line.request.0);
        let fields = [
            Some(tenant),
            line.client.as_deref(),
            line.user.as_deref(),
            Some(&*line.operation),
            line.object.as_ref().map(|object| &*object.0),
            line.outcome.as_deref(),
        ];
        let door = line.door.as_deref().map(Some);
        for field in fields.into_iter().chain(door) {
            // What is absent is not what is empty, and with the length
            // before each text no two lines are written the same.
            data.push(field.is_some().into());
            if let Some(text) = field {
                data.extend((text.len() as u64).to_be_bytes());
                data.extend(text.as_bytes());
            }
        }
        self.hash(&data)
    }

    /// The hash of the chain at a place.
    pub fn link(
        &self,
        place: u64,
        before: &[u8; 32],
        line: &[u8; 32],
    ) -> Result<[u8; 32], StoreError> {
        let place = place.to_be_bytes();
        self.hash(&[b"KMIPKit-Server audit chain 1\0", &place[..], before, line].concat())
    }

    fn hash(&self, data: &[u8]) -> Result<[u8; 32], StoreError> {
        let Some(key) = &self.0 else {
            return Ok(openssl::sha::sha256(data));
        };
        let mac = || -> Result<[u8; 32], ErrorStack> {
            let key = PKey::hmac(key)?;
            let mut mac = [0; 32];
            Signer::new(MessageDigest::sha256(), &key)?.sign_oneshot(&mut mac, data)?;
            Ok(mac)
        };
        mac().map_err(|error| StoreError::Unavailable(format!("the hash of the audit: {error}")))
    }
}

/// A time as the audit trail counts it: microseconds since 1970-01-01 UTC,
/// which is all PostgreSQL keeps.
pub fn microseconds(at: SystemTime) -> i64 {
    let count = |micros: u128| i64::try_from(micros).unwrap_or(i64::MAX);
    match at.duration_since(UNIX_EPOCH) {
        Ok(after) => count(after.as_micros()),
        Err(before) => -count(before.duration().as_micros()),
    }
}

/// A line of the audit trail that has its place in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chained {
    /// Its place: 1, 2, 3... with none left out.
    pub place: u64,
    /// The number the catalogue gave it when it was written. They grow and
    /// some are left out: a transaction that was not saved had one.
    pub number: i64,
    /// Its tenant.
    pub tenant: String,
    /// The line, and when.
    pub audited: Audited,
    /// The hash of the line.
    pub line_hash: [u8; 32],
    /// The hash of the chain at its place.
    pub hash: [u8; 32],
}

/// Where the chain ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditHead {
    /// The last place. 0 if no line has one.
    pub place: u64,
    /// The hash of the chain there.
    pub hash: [u8; 32],
    /// The last place that was sent out of the catalogue.
    pub sent: u64,
    /// How many lines wait for their place.
    pub waiting: u64,
}

/// Why a chain is not what the server wrote, or nobody can say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unverified {
    /// The first line that does not fit, and why.
    Broken(String),
    /// The chain could not be read.
    Unread(String),
}

impl From<StoreError> for Unverified {
    fn from(error: StoreError) -> Unverified {
        Unverified::Unread(error.to_string())
    }
}

/// Reads the whole chain, a piece at a time, and stops at the first line
/// that does not fit. The catalogue may be in use: the lines that enter the
/// chain meanwhile are read too. It answers where the chain ended when it
/// started, with the last line it read.
pub fn verify(store: &dyn Store, key: &AuditKey) -> Result<AuditHead, Unverified> {
    verify_to(store, key, store.audit_head()?, &mut |_| true)
}

/// The same, of a chain that ended there. `goes_on` is told how many lines have been
/// read each time that some are, and says whether to go on.
pub fn verify_to(
    store: &dyn Store,
    key: &AuditKey,
    head: AuditHead,
    goes_on: &mut dyn FnMut(u64) -> bool,
) -> Result<AuditHead, Unverified> {
    let broken = |place: u64, why: &str| Err(Unverified::Broken(format!("line {place} {why}")));
    let (mut place, mut number, mut before) = (0, i64::MIN, START);
    let mut read = 0;
    loop {
        let lines = store.audit_chained((place, number), PIECE)?;
        if lines.is_empty() {
            break;
        }
        read += lines.len() as u64;
        if !goes_on(read) {
            return Err(Unverified::Unread("it was told to stop".to_owned()));
        }
        for line in lines {
            if line.place <= place {
                return broken(line.place, "is repeated: two lines have that place");
            }
            if line.place != place + 1 {
                return broken(place + 1, "is missing");
            }
            if key.line(line.number, &line.tenant, &line.audited)? != line.line_hash {
                return broken(
                    line.place,
                    "was changed: its fields are not those it was written with",
                );
            }
            if key.link(line.place, &before, &line.line_hash)? != line.hash {
                let why = "is out of order: it is whole, and it is not the one that followed the \
                           line before. Lines were moved, put in or taken out";
                return broken(line.place, why);
            }
            if line.place == head.place && line.hash != head.hash {
                return broken(line.place, "is not the one the server ended the chain with");
            }
            (place, number, before) = (line.place, line.number, line.hash);
        }
    }
    if place < head.place {
        let end = head.place;
        let why = format!("is missing, and all after it: the server ended the chain at {end}");
        return broken(place + 1, &why);
    }
    Ok(AuditHead {
        place,
        hash: before,
        ..head
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::{AuditLine, ObjectId, RequestId};
    use super::*;

    fn audited() -> Audited {
        Audited {
            at: UNIX_EPOCH + Duration::from_micros(1_766_750_400_000_001),
            line: AuditLine {
                request: RequestId([7; 16]),
                client: Some("lab".to_owned()),
                user: None,
                door: None,
                operation: "Create".to_owned(),
                object: Some(ObjectId("ab".to_owned())),
                outcome: None,
            },
        }
    }

    fn key() -> AuditKey {
        AuditKey::from_hex(&"0b".repeat(32)).unwrap()
    }

    /// Each field, and where one ends and the next starts, is in the hash.
    #[test]
    fn no_two_lines_have_the_same_hash() {
        let changes: [fn(&mut Audited); 15] = [
            |_| {},
            |a| a.at += Duration::from_micros(1),
            |a| a.line.request.0[15] = 8,
            |a| a.line.client = None,
            |a| a.line.client = Some(String::new()),
            |a| a.line.client = Some("labC".to_owned()),
            |a| a.line.user = Some(String::new()),
            |a| a.line.user = Some("ana".to_owned()),
            |a| a.line.operation = "create".to_owned(),
            |a| a.line.object = None,
            |a| a.line.object = Some(ObjectId("a".to_owned())),
            |a| a.line.outcome = Some(String::new()),
            |a| a.line.door = Some(String::new()),
            |a| a.line.door = Some("https json".to_owned()),
            |a| {
                a.line.outcome = Some("https json".to_owned());
                a.line.door = Some(String::new());
            },
        ];
        for key in [AuditKey::default(), key()] {
            let mut hashes = vec![
                key.line(2, "default", &audited()).unwrap(),
                key.line(1, "other", &audited()).unwrap(),
            ];
            for change in changes {
                let mut line = audited();
                change(&mut line);
                hashes.push(key.line(1, "default", &line).unwrap());
            }
            let count = hashes.len();
            hashes.sort_unstable();
            hashes.dedup();
            assert_eq!(hashes.len(), count);
        }
    }

    /// The bytes that are hashed cannot change by accident: the chains that
    /// are written would not fit. Made apart, with another program.
    #[test]
    fn the_encoding_is_the_one_that_is_written_down() {
        let hex = |hash: [u8; 32]| hash.map(|byte| format!("{byte:02x}")).concat();
        let plain = AuditKey::default();
        let line = plain.line(1, "default", &audited()).unwrap();
        assert_eq!(
            hex(line),
            "296aecc042d77e600afc9868c836bfe27daf8db19173ab7b1f74b66fa969397c"
        );
        assert_eq!(
            hex(plain.link(1, &START, &line).unwrap()),
            "514e94374b306d024ddde81999ac106218b09fce36fb84ccd00f1aaf55caa271"
        );
        assert_eq!(
            hex(key().line(1, "default", &audited()).unwrap()),
            "ca66e08ceb5bfecf5fcc4b0ad61c075c1e6f0edcacf5d416c49d9d995544298c"
        );
    }

    #[test]
    fn a_key_is_sixty_four_digits_and_is_never_shown() {
        for wrong in [
            "",
            "0b",
            &"0g".repeat(32),
            &"0b".repeat(33),
            &"é".repeat(32),
        ] {
            assert!(AuditKey::from_hex(wrong).is_none(), "{wrong}");
        }
        assert!(!format!("{:?}", key()).contains("11, 11"));
        assert_ne!(key().check(), AuditKey::default().check());
    }
}
