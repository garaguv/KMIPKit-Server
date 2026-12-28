//! What the plugins of KMIPKit-Server have in common, and write once.
//!
//! - [`signature`]: which signature a request means, its digest, and the
//!   verification, which needs no secret and OpenSSL does (decision 0033).
//! - [`oaep`]: how a request decrypts with an RSA key (decision 0079).
//! - [`secret`]: a PIN or a password, read from its file.
//! - [`streams`]: long data between two of its pieces.
//!
//! It is for the plugins of this repository, not for those of others: what a
//! plugin needs of us is in `contract/`, and this package may change with no
//! notice.

pub mod ml_kem;
pub mod oaep;
pub mod secret;
pub mod signature;
pub mod streams;

use kmipkit_plugin::{BackendError, ErrorKind};

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}
