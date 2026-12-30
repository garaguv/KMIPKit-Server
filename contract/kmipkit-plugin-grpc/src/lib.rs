//! The plugin contract of KMIPKit-Server as the messages of gRPC, and their
//! conversion to the types of the contract.
//!
//! The contract is the package `kmipkit-plugin` ([`kmipkit_plugin`]). This
//! one says the same, for a plugin that runs in a process of its own: it
//! adds no call, no field, no error and no default. `proto/plugin.proto` has
//! the messages and the service, with their rules; [`proto`] is the code
//! `prost` makes from it. Contract 0.5, and 0.4 to 0.1 with a plugin that speaks
//! no other ([`SPOKEN`]).
//!
//! **Nothing here listens or connects.** The two sides that do are written
//! on top of it.
//!
//! # The path of a call
//!
//! 1. The server writes the request with its `new`, from what the call of
//!    the trait takes.
//! 2. The plugin reads it with its `read`, and calls its backend.
//! 3. The plugin writes the answer with its `new`, from what the backend
//!    gave: a value or a [`BackendError`](kmipkit_plugin::BackendError).
//! 4. The server reads it with its `read`.
//!
//! ```
//! use std::time::{Duration, Instant};
//!
//! use kmipkit_plugin::{Config, Context, KeyRef, ObjectId, Plugin, RequestId};
//! use kmipkit_plugin_fake::FakePlugin;
//! use kmipkit_plugin_grpc::proto::{DescribeKeyReply, DescribeKeyRequest};
//! use prost::Message;
//!
//! // The server.
//! let ctx = Context::new(RequestId([7; 16]), Instant::now() + Duration::from_secs(10));
//! let (id, key) = (ObjectId("3f6c".to_owned()), KeyRef(vec![1, 2, 3]));
//! let sent = DescribeKeyRequest::new(&ctx, &id, &key)?.encode_to_vec();
//!
//! // The plugin.
//! let backend = FakePlugin::new().open(&Config::new("{}"))?;
//! let (ctx, id, key) = DescribeKeyRequest::decode(&sent[..])?.read()?;
//! let answer = backend.describe_key(&ctx.as_context(), &id, &key);
//! let sent = DescribeKeyReply::new(answer)?.encode_to_vec();
//!
//! // The server again: there is no such key.
//! let answer = DescribeKeyReply::decode(&sent[..])?.read()?;
//! assert_eq!(answer.unwrap_err().kind, kmipkit_plugin::ErrorKind::KeyNotFound);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # When a message does not say what it should
//!
//! A [`WireError`] is a defect of one of the two sides, not an answer of the
//! backend. A request that cannot be read did not reach the backend. An
//! answer that cannot be written, or cannot be read, says nothing of what
//! the backend did: if the call was to change something, its outcome is
//! unknown
//! ([`OutcomeUnknown`](kmipkit_plugin::ErrorKind::OutcomeUnknown)).
//!
//! # Secrets
//!
//! Keys, clear data and settings are a [`proto::Secret`] in every message:
//! `Debug` does not show it, and its bytes are erased when it is dropped.
//! **The bytes of a whole message are not**: what
//! [`encode_to_vec`](prost::Message::encode_to_vec) gives, and the buffers of
//! the library that sends and receives. A program that has such a buffer in
//! its hands puts it in a [`kmipkit::Secret`]. Decision 0029 says what
//! remains.
//!
//! [`kmipkit::Secret`]: kmipkit_plugin::kmipkit::Secret

use std::fmt;
use std::time::Instant;

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::{
    CONTRACT, Client, Context, ContractVersion, CreateKey, Crypt, Decapsulate, DeriveKey,
    DeriveMethod, Direction, Encapsulate, Feature, Mac, RequestId, Sign, Step, ToSign, Verify,
    VerifyMac,
};

mod calls;
mod entries;
mod secret;
mod types;

#[doc(hidden)]
pub use entries::every_list;
pub use entries::{Lists, MOST_ENTRIES, Reply, bounded};

/// The messages, as `prost` writes them from `proto/plugin.proto`, and
/// [`Secret`](proto::Secret), written by hand.
///
/// The requests and the answers have a `new` and a `read`. Whoever uses
/// those does not need the fields.
// How large a variant is is the affair of `prost`.
#[allow(clippy::large_enum_variant)]
pub mod proto {
    pub use crate::secret::Secret;

    include!("generated/kmipkit.plugin.rs");
}

/// The room in a message for all that is not its data: 4 MiB.
///
/// The contract has a limit for the data
/// ([`max_message_bytes`](kmipkit_plugin::Capabilities::max_message_bytes))
/// and one for a reference
/// ([`KeyRef::MAX_BYTES`](kmipkit_plugin::KeyRef::MAX_BYTES), 64 KiB). It has
/// none for a text, an attribute, a page of keys or the settings, and a
/// channel needs one. 4 MiB is what the libraries of gRPC take when nobody
/// tells them another size, and is 63 of the largest references in a page.
pub const ROOM: u32 = 4 << 20;

/// The largest message there can be: 2 GiB less one byte, the limit of
/// Protocol Buffers.
pub const LARGEST: u32 = i32::MAX as u32;

/// The largest message, in bytes, between a server and a plugin whose
/// backend takes `max_message_bytes` of data: those and [`ROOM`], and never
/// more than [`LARGEST`]. Before the capabilities are known,
/// `max_message_bytes` is 0.
///
/// Both sides refuse a larger one before they read it. A side that is about
/// to send a larger one does not: for a request the error is
/// [`NoSpace`](kmipkit_plugin::ErrorKind::NoSpace), as
/// [`checked`](kmipkit_plugin::checked) answers to data that is too large.
///
/// ```
/// use kmipkit_plugin_grpc::{LARGEST, ROOM, largest_message};
///
/// assert_eq!(largest_message(0), ROOM);
/// assert_eq!(largest_message(16 << 20), 20 << 20);
/// assert_eq!(largest_message(u32::MAX), LARGEST);
/// ```
pub fn largest_message(max_message_bytes: u32) -> u32 {
    max_message_bytes.saturating_add(ROOM).min(LARGEST)
}

/// The versions of the contract a server can speak with these messages: the
/// one of the package `kmipkit-plugin`, and 0.4 to 0.1.
///
/// What 0.2 adds to 0.1, and 0.3 to 0.2, is calls, each with its messages,
/// and their names among the calls a backend declares. A plugin that speaks
/// an older one declares none of the new, so it is asked for none, and all
/// it says is read as before. What 0.4 adds is fields: such a plugin passes
/// over those of a request, and does not say those of an answer, whose absence
/// is what it meant; and 0.5 adds both. The other way round there is nothing in
/// common: a plugin that declares a call an older server has never heard of
/// could not be read, so it says only the version it was written from.
pub const SPOKEN: [ContractVersion; 5] = [
    CONTRACT,
    ContractVersion { major: 0, minor: 4 },
    ContractVersion { major: 0, minor: 3 },
    ContractVersion { major: 0, minor: 2 },
    ContractVersion { major: 0, minor: 1 },
];

/// The version of the contract that two sides speak: the newest that both
/// have in their list. An error that names the versions of each if there is
/// none.
///
/// Each side calls it in the greeting, with what it speaks and what the
/// other said, and goes no further if it fails. A version is in the list or
/// is not: nothing is supposed of one that is near, because while the major
/// number is 0 each version may break the one before.
///
/// ```
/// use kmipkit_plugin::{CONTRACT, ContractVersion};
/// use kmipkit_plugin_grpc::agree;
///
/// let next = ContractVersion { major: 0, minor: 6 };
/// assert_eq!(agree(&[CONTRACT], &[next, CONTRACT]).unwrap(), CONTRACT);
/// let error = agree(&[CONTRACT], &[next]).unwrap_err();
/// assert_eq!(
///     error.to_string(),
///     "no version of the contract in common: this side speaks 0.5 and the other 0.6"
/// );
/// ```
pub fn agree(
    ours: &[ContractVersion],
    theirs: &[ContractVersion],
) -> Result<ContractVersion, WireError> {
    let list = |versions: &[ContractVersion]| {
        let versions: Vec<String> = versions.iter().map(ToString::to_string).collect();
        match versions.is_empty() {
            true => "none".to_owned(),
            false => versions.join(", "),
        }
    };
    let common = ours.iter().filter(|version| theirs.contains(version)).max();
    common.copied().ok_or_else(|| {
        WireError::new(format!(
            "no version of the contract in common: this side speaks {} and the other {}",
            list(ours),
            list(theirs)
        ))
    })
}

/// A message that does not say what the contract says, or a value that no
/// message can say: a defect of one of the two sides.
///
/// Its text is for a log. It names the field and has nothing of what was in
/// it but a number or a length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(String);

impl WireError {
    fn new(text: impl Into<String>) -> WireError {
        WireError(text.into())
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WireError {}

/// A [`Context`] that came in a message. The one of the contract borrows
/// what it has, and a message is not there to lend it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedContext {
    /// The number of the request.
    pub request: RequestId,
    /// The tenant.
    pub tenant: String,
    /// The client that asks.
    pub client: Option<Client>,
    /// The deadline, on the clock of this process.
    pub deadline: Instant,
    /// What the backend must understand.
    pub must: Vec<Feature>,
}

impl OwnedContext {
    /// The context to call a backend with.
    pub fn as_context(&self) -> Context<'_> {
        let mut ctx = Context::new(self.request, self.deadline);
        ctx.tenant = &self.tenant;
        ctx.client = self.client.as_ref();
        ctx.must = &self.must;
        ctx
    }
}

/// A [`Crypt`] that came in a message. All its bytes are erased when it is
/// dropped, and `Debug` shows none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedCrypt {
    /// Encrypt or decrypt.
    pub direction: Direction,
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// The KMIP *Cryptographic Parameters*.
    pub parameters: CryptographicParameters,
    /// The data.
    pub data: Secret<Vec<u8>>,
    /// The IV, counter or nonce.
    pub iv: Option<Secret<Vec<u8>>>,
    /// The additional authenticated data.
    pub aad: Option<Secret<Vec<u8>>>,
    /// The authentication tag to verify.
    pub tag: Option<Secret<Vec<u8>>>,
}

impl OwnedCrypt {
    /// The request to call a backend with.
    pub fn as_crypt(&self) -> Crypt<'_> {
        fn bytes(secret: &Option<Secret<Vec<u8>>>) -> Option<&[u8]> {
            secret.as_ref().map(|secret| secret.as_slice())
        }
        let mut crypt = Crypt::new(self.direction, &self.parameters, &self.data);
        crypt.step = self.step.clone();
        crypt.iv = bytes(&self.iv);
        crypt.aad = bytes(&self.aad);
        crypt.tag = bytes(&self.tag);
        crypt
    }
}

/// A [`ToSign`] that came in a message. Its bytes are erased when it is
/// dropped, and `Debug` does not show them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedToSign {
    /// The data.
    Data(Secret<Vec<u8>>),
    /// The digest of the data.
    Digest(Secret<Vec<u8>>),
}

impl OwnedToSign {
    fn as_input(&self) -> ToSign<'_> {
        match self {
            OwnedToSign::Data(data) => ToSign::Data(data),
            OwnedToSign::Digest(digest) => ToSign::Digest(digest),
        }
    }
}

/// A [`Sign`] that came in a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedSign {
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// How to sign.
    pub parameters: CryptographicParameters,
    /// What to sign.
    pub input: OwnedToSign,
}

impl OwnedSign {
    /// The request to call a backend with.
    pub fn as_sign(&self) -> Sign<'_> {
        let mut sign = Sign::new(&self.parameters, self.input.as_input());
        sign.step = self.step.clone();
        sign
    }
}

/// A [`Verify`] that came in a message.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedVerify {
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// The public key, as a DER *SubjectPublicKeyInfo*.
    pub public_key: Vec<u8>,
    /// How it was signed.
    pub parameters: CryptographicParameters,
    /// What was signed.
    pub input: OwnedToSign,
    /// The signature.
    pub signature: Option<Vec<u8>>,
}

impl OwnedVerify {
    /// The request to call a backend with.
    pub fn as_verify(&self) -> Verify<'_> {
        let input = self.input.as_input();
        let mut verify = Verify::new(&self.public_key, &self.parameters, input, &[]);
        verify.step = self.step.clone();
        verify.signature = self.signature.as_deref();
        verify
    }
}

impl fmt::Debug for OwnedVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_verify().fmt(f)
    }
}

/// A [`Mac`] that came in a message. Its data is erased when it is dropped,
/// and `Debug` does not show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedMac {
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// Which MAC.
    pub parameters: CryptographicParameters,
    /// The data.
    pub data: Secret<Vec<u8>>,
}

impl OwnedMac {
    /// The request to call a backend with.
    pub fn as_mac(&self) -> Mac<'_> {
        let mut mac = Mac::new(&self.parameters, &self.data);
        mac.step = self.step.clone();
        mac
    }
}

/// A [`VerifyMac`] that came in a message. All its bytes are erased when it
/// is dropped, and `Debug` shows none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedVerifyMac {
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// Which MAC.
    pub parameters: CryptographicParameters,
    /// The data.
    pub data: Secret<Vec<u8>>,
    /// The MAC to look at.
    pub mac: Option<Secret<Vec<u8>>>,
}

impl OwnedVerifyMac {
    /// The request to call a backend with.
    pub fn as_verify_mac(&self) -> VerifyMac<'_> {
        let mut verify = VerifyMac::new(&self.parameters, &self.data, &[]);
        verify.step = self.step.clone();
        verify.mac = self.mac.as_ref().map(|mac| mac.as_slice());
        verify
    }
}

/// An [`Encapsulate`] that came in a message.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedEncapsulate {
    /// The new key that the secret is.
    pub secret: CreateKey,
    /// Which mechanism.
    pub parameters: CryptographicParameters,
    /// The public key.
    pub public_key: Vec<u8>,
}

impl OwnedEncapsulate {
    /// The request to call a backend with.
    pub fn as_encapsulate(&self) -> Encapsulate<'_> {
        Encapsulate::new(self.secret.clone(), &self.parameters, &self.public_key)
    }
}

impl fmt::Debug for OwnedEncapsulate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_encapsulate().fmt(f)
    }
}

/// A [`Decapsulate`] that came in a message.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedDecapsulate {
    /// The new key that the secret is.
    pub secret: CreateKey,
    /// Which mechanism.
    pub parameters: CryptographicParameters,
    /// The data that came from the other party.
    pub data: Vec<u8>,
}

impl OwnedDecapsulate {
    /// The request to call a backend with.
    pub fn as_decapsulate(&self) -> Decapsulate<'_> {
        Decapsulate::new(self.secret.clone(), &self.parameters, &self.data)
    }
}

impl fmt::Debug for OwnedDecapsulate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_decapsulate().fmt(f)
    }
}

/// A [`DeriveKey`] that came in a message. Its data is erased when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedDeriveKey {
    /// The new key.
    pub new: CreateKey,
    /// How it is derived.
    pub method: DeriveMethod,
    /// The hash, the mode or the function of the method.
    pub parameters: CryptographicParameters,
    /// What it is derived with.
    pub data: Secret<Vec<u8>>,
    /// The IV.
    pub iv: Option<Vec<u8>>,
    /// The salt.
    pub salt: Option<Vec<u8>>,
    /// How many times, or 0.
    pub iterations: u32,
    /// The public key of the other party.
    pub public_key: Option<Vec<u8>>,
}

impl OwnedDeriveKey {
    /// The request to call a backend with.
    pub fn as_derive_key(&self) -> DeriveKey<'_> {
        let mut request =
            DeriveKey::new(self.new.clone(), self.method, &self.parameters, &self.data);
        (request.iv, request.salt) = (self.iv.as_deref(), self.salt.as_deref());
        (request.iterations, request.public_key) = (self.iterations, self.public_key.as_deref());
        request
    }
}

impl fmt::Debug for OwnedDeriveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_derive_key().fmt(f)
    }
}
