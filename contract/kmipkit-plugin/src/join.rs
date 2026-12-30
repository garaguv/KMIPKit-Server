//! Keys that are made of their parts. Since 0.5.

use crate::types::{CreateKey, KeyRef, ObjectId};

/// The most parts that a key has: a key block has a digit to say which one it is.
pub const MOST_PARTS: usize = 9;

/// The request of [`join_key`](crate::Backend::join_key): a new key of the backend, which is the
/// exclusive or of others that are its parts. Since 0.5.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JoinKey {
    /// The new key. Its [`header`](CreateKey::header) says what those of its parts do, but for the
    /// *Key Version Number*, which is `00`, and the optional blocks, of which it has none.
    pub new: CreateKey,
    /// The parts, from 2 to [`MOST_PARTS`]: the first is `c1`, the second `c2`, and so on.
    pub parts: Vec<KeyPart>,
}

/// A part of a key, which is in the backend. Since 0.5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPart {
    /// The identifier of its object.
    pub id: ObjectId,
    /// Its reference.
    pub key: KeyRef,
}

impl JoinKey {
    /// A request to make this key of these parts.
    pub fn new(new: CreateKey, parts: Vec<KeyPart>) -> JoinKey {
        JoinKey { new, parts }
    }
}
