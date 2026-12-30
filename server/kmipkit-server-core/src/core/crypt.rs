//! *Encrypt* and *Decrypt* (KMIP 2.0 and 2.1, sections 6.1.17 and 6.1.11;
//! 3.0, sections 6.1.23 and 6.1.16) with a symmetric key the backend
//! keeps (decisions 0026 and 0028). With a key of RSA, the module `oaep`.
//!
//! The backend computes, with the key it holds: the key never comes here.
//! The core says whether the key may be used, and keeps what KMIP asks
//! between the requests of long data. What does not depend on the
//! operation, [`Core::using`] and what it calls, is of every use of a key:
//! the module `signing` has the others.
//!
//! Nothing here writes what is encrypted or decrypted, an IV, additional
//! data or a tag anywhere but in the call to the backend and in the
//! answer: `Asked`, `Stream` and the types of the contract that carry
//! them are never formatted. The buffers of the data are `Secret`, which
//! erases them however they are dropped.

use std::collections::HashMap;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters, UsageLimits};
use kmipkit::protocol::operations::{
    Data, DecryptRequest, DecryptResponse, EncryptRequest, EncryptResponse,
    GetUsageAllocationRequest, Payload,
};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, Mask, ObjectType,
    ResultReason, State, Tag, UsageLimitsUnit,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{Crypt, Crypted, Direction, ErrorKind, KeyRef, ObjectId, Step, StreamRef};

use super::hash::Hashing;
use super::kem::Mechanism;
use super::operations::{first, invalid, named, not_destroyed, refusal, too_large, visible};
use super::{
    Core, attributes, backend_refusal, catalogue_refusal, journal, key_block, oaep, outcome, wrap,
};
use crate::door::Call;
use crate::store::Object;

/// The *Correlation Value* of long data: bytes of the system's random
/// source, so that nobody guesses that of another.
pub(super) type Correlation = [u8; 16];

/// What is done with a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    Mac,
    VerifyMac,
    Encapsulate,
    Decapsulate,
    /// Another key, to give it.
    Wrap,
    /// Another key, that comes.
    Unwrap,
    /// Another key, that is made of it (the module `derive`).
    Derive,
    /// A part of a key, to make it (the module `split`): all that a part does.
    Join,
    /// Of the key of an authority (the module `certify`), and of no other.
    Certify,
}

impl Use {
    /// Whether it protects data, or processes data that is protected
    /// (decision 0028).
    fn protects(self) -> bool {
        match self {
            // To derive is to protect (KMIP 2.1, the usage guide, section 3.11).
            Use::Encrypt
            | Use::Sign
            | Use::Mac
            | Use::Encapsulate
            | Use::Wrap
            | Use::Derive
            | Use::Join
            | Use::Certify => true,
            Use::Decrypt | Use::Verify | Use::VerifyMac | Use::Decapsulate | Use::Unwrap => false,
        }
    }

    /// Whether what a private key gives back was protected with its public half, or agreed with it:
    /// it could be what left this server under that one. **A use that is added says it here.**
    fn opens(self) -> bool {
        match self {
            Use::Decrypt | Use::Decapsulate | Use::Unwrap | Use::Derive => true,
            // A signature gives nothing back: its padding is never that of what was encrypted.
            Use::Sign | Use::Certify => false,
            // Of no private key.
            Use::Encrypt
            | Use::Verify
            | Use::Mac
            | Use::VerifyMac
            | Use::Encapsulate
            | Use::Wrap
            | Use::Join => false,
        }
    }

    /// What the *Cryptographic Usage Mask* of the key must have: any of them. With none it says
    /// nothing of this: that of a part is what its key will do.
    fn needs(self) -> &'static [CryptographicUsageMask] {
        match self {
            Use::Encrypt => &[CryptographicUsageMask::ENCRYPT],
            Use::Decrypt => &[CryptographicUsageMask::DECRYPT],
            Use::Sign => &[CryptographicUsageMask::SIGN],
            Use::Verify => &[CryptographicUsageMask::VERIFY],
            Use::Mac => &[CryptographicUsageMask::MAC_GENERATE],
            Use::VerifyMac => &[CryptographicUsageMask::MAC_VERIFY],
            Use::Wrap => &[CryptographicUsageMask::WRAP_KEY],
            Use::Unwrap => &[CryptographicUsageMask::UNWRAP_KEY],
            Use::Derive => &[CryptographicUsageMask::DERIVE_KEY],
            // KMIP has no bit for these two (decision 0080, point 13).
            Use::Encapsulate => &[
                CryptographicUsageMask::KEY_AGREEMENT,
                CryptographicUsageMask::WRAP_KEY,
            ],
            Use::Decapsulate => &[
                CryptographicUsageMask::KEY_AGREEMENT,
                CryptographicUsageMask::UNWRAP_KEY,
            ],
            Use::Certify => &[CryptographicUsageMask::CERTIFICATE_SIGN],
            Use::Join => &[],
        }
    }

    /// Where it is counted (KMIP 3.0, section 4.13), which has no counter for
    /// a *MAC*, an *Encapsulate* or a *Decapsulate*, nor for a key that wraps or that others
    /// are derived from.
    fn counter(self) -> Option<Tag> {
        match self {
            Use::Encrypt => Some(Tag::EncryptCounter),
            Use::Decrypt => Some(Tag::DecryptCounter),
            Use::Sign => Some(Tag::SignCounter),
            Use::Verify => Some(Tag::SignatureVerifyCounter),
            // A certificate is counted in the public key it is of.
            Use::Mac
            | Use::VerifyMac
            | Use::Encapsulate
            | Use::Decapsulate
            | Use::Wrap
            | Use::Unwrap
            | Use::Derive
            | Use::Join
            | Use::Certify => None,
        }
    }

    fn of(direction: Direction) -> Use {
        match direction {
            Direction::Decrypt => Use::Decrypt,
            // What is not known to process is held to the rule of what
            // protects.
            _ => Use::Encrypt,
        }
    }
}

/// The part of the data a request brings, and what is done with it.
#[derive(Clone, Copy)]
pub(super) struct Piece<'a> {
    pub id: &'a ObjectId,
    pub what: Use,
    pub part: &'a Part,
    /// How much data it is.
    pub bytes: usize,
}

/// The long data of the clients.
#[derive(Default)]
pub(super) struct Streams {
    /// Those between two of their requests.
    half_way: HashMap<Correlation, Stream>,
    /// Those of *Hash*, which has no key and no backend.
    pub(super) hashing: HashMap<Correlation, Hashing>,
    /// The places of each client: as many as there are other owners of its
    /// `Arc`.
    places: HashMap<String, Place>,
}

/// The place of some long data among those its client may have. The data
/// has it from before its first piece reaches the backend until it is
/// dropped, however it ends, in the table or out of it.
pub(super) type Place = Arc<()>;

/// Long data between two of its requests.
pub(super) struct Stream {
    /// Whose it is: no other client goes on with it.
    client: String,
    /// The label of the key it began with, and what is done with it. Not the
    /// identifier of the object, which an Import can give another key.
    label: ObjectId,
    what: Use,
    /// The parameters it began with, which are those of every piece.
    pub(super) parameters: CryptographicParameters,
    /// Where the backend has it.
    pub(super) backend: StreamRef,
    /// The tag or the signature to verify at the end. KMIP gives a tag
    /// with the first request (2.1, table 196: "this data MUST be supplied
    /// on the initial Decrypt request"), and the contract with the last
    /// piece.
    pub(super) proof: Option<Vec<u8>>,
    /// The clear data the client is not given until the tag verifies, one
    /// buffer for each piece: one that grew would leave copies behind.
    /// `None` when there is no tag to wait for.
    held: Option<Vec<Secret<Vec<u8>>>>,
    /// How much data has come, in all its requests.
    bytes: usize,
    /// When its last request came.
    touched: Instant,
    _place: Option<Place>,
}

impl Stream {
    /// Long data that begins, before the backend has any of it.
    pub(super) fn new(
        call: &Call<'_>,
        label: &ObjectId,
        piece: Piece<'_>,
        parameters: CryptographicParameters,
        proof: Option<Vec<u8>>,
        place: Option<Place>,
    ) -> Stream {
        Stream {
            client: call.client.to_owned(),
            label: label.clone(),
            what: piece.what,
            parameters,
            backend: StreamRef(Vec::new()),
            proof,
            held: None,
            bytes: 0,
            touched: Instant::now(),
            _place: place,
        }
    }

    /// The backend took a piece, and says where it goes on.
    pub(super) fn went_on(
        &mut self,
        backend: Option<StreamRef>,
        bytes: usize,
    ) -> Result<(), Refusal> {
        self.backend = backend.ok_or_else(|| catalogue_refusal("the server failed"))?;
        self.bytes += bytes;
        self.touched = Instant::now();
        Ok(())
    }
}

/// The name of long data: the one it has, or a new one.
pub(super) fn name_of(begun: Option<Correlation>) -> Result<Correlation, Refusal> {
    let mut name = begun.unwrap_or_default();
    if begun.is_none() {
        openssl::rand::rand_bytes(&mut name).map_err(|_| catalogue_refusal("the server failed"))?;
    }
    Ok(name)
}

/// The long data a request leaves half way, if it does, and its name.
pub(super) type GoesOn = Option<(Correlation, Stream)>;

/// Which part of the data a request brings.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Part {
    Whole,
    First,
    Next(Vec<u8>),
    Last(Vec<u8>),
}

impl Part {
    /// As the three fields of the request say it.
    pub(super) fn of(
        correlation: Option<Vec<u8>>,
        init: Option<bool>,
        last: Option<bool>,
    ) -> Result<Part, Refusal> {
        let why = match (correlation, init == Some(true), last == Some(true)) {
            (None, false, false) | (None, true, true) => return Ok(Part::Whole),
            (None, true, false) => return Ok(Part::First),
            (Some(value), false, false) => return Ok(Part::Next(value)),
            (Some(value), false, true) => return Ok(Part::Last(value)),
            // Never taken for whole data: it would be the end of some
            // other, encrypted as if it were all.
            (None, false, true) => "the Final Indicator needs the Correlation Value of the data",
            (Some(_), true, _) => "data that has a Correlation Value has begun already",
        };
        Err(refusal(ResultReason::InvalidField, why))
    }

    fn begins(&self) -> bool {
        matches!(self, Part::Whole | Part::First)
    }
}

/// What a request asks. It has no `Debug`: it holds the data.
pub(super) struct Asked {
    pub(super) id: ObjectId,
    pub(super) parameters: Option<CryptographicParameters>,
    pub(super) data: Secret<Vec<u8>>,
    pub(super) iv: Option<Vec<u8>>,
    pub(super) aad: Option<Vec<u8>>,
    pub(super) tag: Option<Vec<u8>>,
    pub(super) part: Part,
}

impl Asked {
    fn encrypt(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request = EncryptRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data: given(request.data, &part)?,
            iv: request.iv_counter_nonce,
            aad: request.authenticated_encryption_additional_data,
            tag: None,
            part,
        })
    }

    fn decrypt(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request = DecryptRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data: given(request.data, &part)?,
            iv: request.iv_counter_nonce,
            aad: request.authenticated_encryption_additional_data,
            tag: request.authenticated_encryption_tag,
            part,
        })
    }
}

/// The data of a request: "Yes for single-part. No for multi-part" (KMIP
/// 2.1, tables 196, 214 and 334).
pub(super) fn given(data: Option<Data>, part: &Part) -> Result<Secret<Vec<u8>>, Refusal> {
    match data {
        Some(Data::Bytes(bytes)) => Ok(bytes),
        None if *part == Part::Whole => Err(refusal(
            ResultReason::InvalidMessage,
            "the request has no Data",
        )),
        None => Ok(Secret::new(Vec::new())),
        Some(_) => {
            let why = "this server does not take the output of another item as the Data of one";
            Err(refusal(ResultReason::FeatureNotSupported, why))
        }
    }
}

/// What the core must know of a cipher: whether it takes an IV, and
/// whether it is known to have no tag. What is not known is treated as
/// having one, so that its clear data waits for it.
fn takes_iv_and_no_tag(
    parameters: &CryptographicParameters,
    of_the_key: Option<CryptographicAlgorithm>,
) -> (bool, bool) {
    use BlockCipherMode as M;
    match parameters.block_cipher_mode.map(|mode| mode.known()) {
        Some(Some(M::Ecb)) => (false, true),
        Some(Some(M::Cbc | M::Pcbc | M::Cfb | M::Ofb | M::Ctr | M::Xts)) => (true, true),
        Some(Some(M::Gcm | M::Ccm | M::Aead)) => (true, false),
        Some(_) => (false, false),
        None => match of_the_key {
            Some(CryptographicAlgorithm::ChaCha20) => (true, true),
            Some(CryptographicAlgorithm::ChaCha20Poly1305) => (true, false),
            // A block cipher with no mode: the backend refuses it.
            _ => (false, false),
        },
    }
}

/// The *Tag Length*s the server takes, in bytes: those NIST SP 800-38D
/// allows for any use, which are those of the test cases CS-BC-M-GCM.
const TAGS: std::ops::RangeInclusive<i32> = 12..=16;

/// What a request that begins must bring, or must not, for the parameters
/// it is done with. The rest of the parameters is the backend's to judge.
fn begins_well(
    direction: Direction,
    asked: &Asked,
    parameters: &CryptographicParameters,
    of_the_key: Option<CryptographicAlgorithm>,
) -> Result<(), Refusal> {
    let (takes_iv, no_tag) = takes_iv_and_no_tag(parameters, of_the_key);
    if parameters
        .tag_length
        .is_some_and(|bytes| !TAGS.contains(&bytes))
    {
        // The specification lists *Bad Cryptographic Parameters*, and the
        // test cases of the three versions expect this one of a tag of 1
        // and of 32 bytes (CS-BC-M-GCM-1 and 2, CHACHA20POLY1305-1).
        let why = "the Tag Length is not from 12 to 16 bytes";
        return Err(refusal(ResultReason::GeneralFailure, why));
    }
    let missing = |what: &str| {
        // The test cases CS-BC-M-11, 12 and 13 of the three versions
        // expect *Invalid Message* of a Decrypt with no IV, where the
        // specification has *Missing Initialization Vector*.
        let why = format!("to decrypt so, the request must have the {what}");
        Err(refusal(ResultReason::InvalidMessage, why))
    };
    match direction {
        Direction::Decrypt if takes_iv && asked.iv.is_none() => missing("IV/Counter/Nonce"),
        Direction::Decrypt if takes_iv && !no_tag && asked.tag.is_none() => {
            missing("Authenticated Encryption Tag")
        }
        // Said with the first piece: the backend sees the tag with the
        // last, when all the data has been taken.
        Direction::Decrypt
            if takes_iv
                && !no_tag
                && asked.tag.as_ref().is_some_and(|tag| {
                    let bytes = i32::try_from(tag.len()).unwrap_or(i32::MAX);
                    parameters
                        .tag_length
                        .map_or(!TAGS.contains(&bytes), |said| said != bytes)
                }) =>
        {
            let why = "the Authenticated Encryption Tag has not the length the parameters say";
            Err(refusal(ResultReason::BadCryptographicParameters, why))
        }
        Direction::Decrypt if no_tag && asked.tag.is_some() => {
            let why = "a tag is given, and nothing here verifies it";
            Err(refusal(ResultReason::BadCryptographicParameters, why))
        }
        // KMIP 2.1, section 6.1.17: the IV may be omitted if the
        // parameters say that the server makes it. Where they do not say
        // it, the server makes it all the same and answers it; where they
        // say that it does not, the request lacks it.
        Direction::Encrypt
            if takes_iv && asked.iv.is_none() && parameters.random_iv == Some(false) =>
        {
            let why = "the request has no IV/Counter/Nonce, and Random IV is false";
            Err(refusal(ResultReason::MissingInitializationVector, why))
        }
        _ => Ok(()),
    }
}

/// Whether a key in `state` may be used, which is decision 0028: the rule
/// is of protecting (*Encrypt*, *Sign*, *MAC*) and of processing what is
/// protected (*Decrypt*, *Signature Verify*, *MAC Verify*), and not of each
/// operation. Answers the state if the use needs the special permission of
/// the client, for its audit line.
///
/// NIST SP 800-57 Part 1 Rev. 5, sections 7.1 to 7.6, and KMIP 2.1, section
/// 4.57. Only an Active key protects, and no permission changes that. A
/// Deactivated key processes "when special permission is granted", and a
/// Compromised one "in a client that is trusted to use managed objects that
/// have been compromised".
fn state_allows(
    call: &Call<'_>,
    state: Option<State>,
    kept: &[Given],
    protects: bool,
) -> Result<Option<State>, Refusal> {
    let special = match state {
        Some(State::Active) => return Ok(None),
        Some(state @ (State::Deactivated | State::Compromised)) if !protects => state,
        _ => {
            let state = state.map_or("of an unknown state".to_owned(), |state| {
                format!("{state:?}")
            });
            let what = if protects {
                "protects nothing"
            } else {
                "is not used"
            };
            let why = format!("a key that is {state} {what}");
            return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
        }
    };
    // "The object SHALL be transitioned to the Active state prior to being
    // used for any cryptographic purpose": a key can be compromised before.
    let compromised = first!(kept, CompromiseDate).unwrap_or(i64::MAX);
    if !first!(kept, ActivationDate).is_some_and(|date| date <= compromised) {
        let why = format!("a key that is {special:?} and never was Active is not used");
        return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
    }
    if !call.permissions.processes_with(call.client, special) {
        let why = format!("the client has no permission to use a key that is {special:?}");
        return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
    }
    Ok(Some(special))
}

/// Whether the object is a key of the kind this use takes.
fn fits_the_use(object: &Object, what: Use) -> Result<(), Refusal> {
    use ObjectType::{PrivateKey, PublicKey, SecretData, SplitKey, SymmetricKey};
    let (takes, why): (&[ObjectType], _) = match what {
        Use::Encrypt => (
            &[SymmetricKey, PublicKey],
            "encrypts with a symmetric or a public key",
        ),
        Use::Decrypt => (
            &[SymmetricKey, PrivateKey],
            "decrypts with a symmetric or a private key",
        ),
        Use::Sign => (&[PrivateKey], "signs with a private key"),
        Use::Verify => (&[PublicKey], "verifies a signature with a public key"),
        Use::Mac => (&[SymmetricKey], "makes a MAC with a symmetric key"),
        Use::VerifyMac => (&[SymmetricKey], "verifies a MAC with a symmetric key"),
        Use::Encapsulate => (&[PublicKey], "encapsulates a secret with a public key"),
        Use::Decapsulate => (&[PrivateKey], "decapsulates a secret with a private key"),
        Use::Wrap => (
            &[SymmetricKey, PublicKey],
            "wraps a key with a symmetric or a public key",
        ),
        Use::Unwrap => (
            &[SymmetricKey, PrivateKey],
            "unwraps a key with a symmetric or a private key",
        ),
        Use::Certify => (&[PrivateKey], "certifies with a private key"),
        Use::Join => (
            &[SplitKey],
            "joins the parts of a key, whose type is Split Key",
        ),
        Use::Derive => (
            &[SymmetricKey, SecretData, PrivateKey, PublicKey],
            "derives from a symmetric key, a secret datum or two keys that agree",
        ),
    };
    let object_type = object.object_type.known();
    match object_type.is_some_and(|known| takes.contains(&known)) {
        true => Ok(()),
        false => {
            let why = format!("this server {why}");
            Err(refusal(ResultReason::InvalidObjectType, why))
        }
    }
}

/// Whether the key of an object may be used now, by the client that asks:
/// its attributes, and the state whose special permission the use needed,
/// if it did.
pub(super) fn usable(
    call: &Call<'_>,
    object: &Object,
    what: Use,
) -> Result<(Vec<Given>, Option<State>), Refusal> {
    fits_the_use(object, what)?;
    let (kept, now) = (attributes::read_all(object)?, attributes::now());
    let state = attributes::state_at(object.state.known(), &kept, call.version, now);
    let special = state_allows(call, state, &kept, what.protects())?;
    // Section 4.40: before the Process Start Date nothing is processed.
    // Section 4.41: from the Protect Stop Date nothing is protected.
    let out_of_time = match what.protects() {
        true => first!(kept, ProtectStopDate)
            .is_some_and(|date| date <= now)
            .then_some("the Protect Stop Date of the key has been reached"),
        false => first!(kept, ProcessStartDate)
            .is_some_and(|date| date > now)
            .then_some("the Process Start Date of the key has not been reached"),
    };
    if let Some(why) = out_of_time {
        return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
    }
    // What the key block of the key says goes first: the mask only takes away.
    key_block::allows(&kept, what)?;
    let mask = first!(kept, CryptographicUsageMask).unwrap_or_default();
    let needs = what.needs();
    if !needs.is_empty() && !needs.iter().any(|bit| mask.contains(*bit)) {
        let why = "the Cryptographic Usage Mask of the key does not allow it";
        let reason = ResultReason::IncompatibleCryptographicUsageMask;
        return Err(refusal(reason, why));
    }
    Ok((kept, special))
}

/// The *Usage Limits* of an object that may be used now to apply
/// cryptographic protection. The reasons are those of the table of errors of
/// *Get Usage Allocation*, which has none for the state.
fn may_protect(call: &Call<'_>, object: &Object, kept: &[Given]) -> Result<UsageLimits, Refusal> {
    const PROTECTS: [CryptographicUsageMask; 8] = [
        CryptographicUsageMask::SIGN,
        CryptographicUsageMask::ENCRYPT,
        CryptographicUsageMask::WRAP_KEY,
        CryptographicUsageMask::MAC_GENERATE,
        CryptographicUsageMask::CERTIFICATE_SIGN,
        CryptographicUsageMask::CRL_SIGN,
        CryptographicUsageMask::FPE_ENCRYPT,
        CryptographicUsageMask::UNRESTRICTED,
    ];
    let mask = first!(kept, CryptographicUsageMask).unwrap_or_default();
    // Of a pair that agrees on a secret, the public key encapsulates it, which
    // protects; the private one only gets it back.
    let encapsulates = object.object_type.known() == Some(ObjectType::PublicKey)
        && mask.contains(CryptographicUsageMask::KEY_AGREEMENT);
    if !encapsulates && !PROTECTS.iter().any(|one| mask.contains(*one)) {
        let why = "the object is not one that applies cryptographic protection";
        return Err(refusal(ResultReason::InvalidObjectType, why));
    }
    let limits = first!(kept, UsageLimits).ok_or_else(|| {
        let why = "the object has no Usage Limits";
        refusal(ResultReason::AttributeNotFound, why)
    })?;
    let now = attributes::now();
    let state = attributes::state_at(object.state.known(), kept, call.version, now);
    let stopped = first!(kept, ProtectStopDate).is_some_and(|date| date <= now);
    if state != Some(State::Active) || stopped {
        let why = "the object applies no cryptographic protection now: its state or its dates";
        return Err(refusal(ResultReason::PermissionDenied, why));
    }
    Ok(limits)
}

/// Takes these units from the *Usage Limits* of an object.
fn take(
    object: &mut Object,
    mut limits: UsageLimits,
    units: i64,
    too_much: impl Fn() -> Refusal,
) -> Result<(), Refusal> {
    let left = limits.count.unwrap_or(limits.total);
    let left = left.checked_sub(units).filter(|left| *left >= 0);
    limits.count = Some(left.ok_or_else(too_much)?);
    let changed = Given::LastChangeDate(attributes::now());
    for changed in [Given::UsageLimits(limits), changed] {
        attributes::set(&mut object.attributes, &changed)?;
    }
    Ok(())
}

/// The key of an object in the backend: its label and its reference.
pub(super) fn key_of(object: &Object) -> Result<(ObjectId, KeyRef), Refusal> {
    object.keyed().ok_or_else(|| {
        let why = "the backend has no key of this object";
        refusal(ResultReason::KeyValueNotPresent, why)
    })
}

/// How many units of its *Usage Limits* a use takes (KMIP 2.1, section
/// 4.59): its bytes, or one for the whole of the data, however many
/// requests it comes in.
fn units(limits: &UsageLimits, piece: Piece<'_>) -> Result<i64, Refusal> {
    match limits.unit.known() {
        Some(UsageLimitsUnit::Byte) => Ok(i64::try_from(piece.bytes).unwrap_or(i64::MAX)),
        Some(UsageLimitsUnit::Object) => Ok(piece.part.begins().into()),
        _ => {
            let why = "this server does not count the unit of the Usage Limits of the key";
            Err(refusal(ResultReason::FeatureNotSupported, why))
        }
    }
}

/// The one answer to a *Correlation Value* that is not good, which does
/// not say why: it was never given, it is of another client, of another
/// key or of the other operation, its data ended, it waited too long, or
/// another request is using it.
pub(super) fn no_such_stream() -> Refusal {
    let why = "no data of this client and this key goes on with this Correlation Value";
    refusal(ResultReason::InvalidCorrelationValue, why)
}

/// Not *Usage Limit Exceeded*: "If the allocation is unable to be
/// obtained the operation SHALL return with a ... result reason of
/// Permission Denied" (KMIP 2.1, section 6.1.17).
fn not_that_much() -> Refusal {
    let why = "the Usage Limits of the key do not allow that much";
    refusal(ResultReason::PermissionDenied, why)
}

pub(super) fn server_limit(why: &str) -> Refusal {
    refusal(ResultReason::ServerLimitExceeded, why)
}

pub(super) fn too_much() -> Refusal {
    server_limit("the data is more than the server takes in parts")
}

impl Core {
    /// *Encrypt*.
    pub(super) fn encrypt(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.crypt(call, Direction::Encrypt, Asked::encrypt(call))
    }

    /// *Decrypt*.
    pub(super) fn decrypt(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.crypt(call, Direction::Decrypt, Asked::decrypt(call))
    }

    fn crypt(
        &self,
        call: &Call<'_>,
        direction: Direction,
        read: Result<Asked, Refusal>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let asked = match read {
            Ok(asked) => asked,
            Err(refused) => return self.refuse(call, refused),
        };
        let piece = Piece {
            id: &asked.id,
            what: Use::of(direction),
            part: &asked.part,
            bytes: asked.data.len(),
        };
        self.using(
            call,
            piece,
            |object, kept| {
                if object.object_type != ObjectType::SymmetricKey {
                    let work = oaep::Work::of(call, object, kept, &asked, direction, self)?;
                    return Ok(Ready::Oaep(work));
                }
                let key = key_of(object)?;
                let work = self.work(call, direction, &asked, (&key.0, piece), kept)?;
                Ok(Ready::Kept(key, work))
            },
            |ready| match ready {
                Ready::Oaep(work) => Ok((self.oaep(call, &asked, work)?, None)),
                Ready::Kept(key, work) => self.run_part(call, direction, &asked, piece, &key, work),
            },
        )
    }

    /// One request that uses a key: whether it may, its *Usage Limits*, the
    /// call to the backend, its line of the audit trail and the long data
    /// it leaves half way.
    ///
    /// `ready` is given the object and its attributes, and answers what
    /// `run` needs to call the backend.
    pub(super) fn using<W>(
        &self,
        call: &Call<'_>,
        piece: Piece<'_>,
        ready: impl FnOnce(&Object, &[Given]) -> Result<W, Refusal>,
        run: impl FnOnce(W) -> Result<(Vec<Ttlv>, GoesOn), Refusal>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let (work, special) = self.may_use(call, piece, ready)?;
        let (done, goes_on) = match run(work) {
            Ok((payload, goes_on)) => (Ok(payload), goes_on),
            Err(refused) => (Err(refused), None),
        };
        // The audit trail tells a use that needed a special permission from
        // an ordinary one, also when the backend then failed.
        let mut said = outcome(done.as_ref().err());
        if let Some(state) = special {
            said.push_str(&format!(" ({state:?} key)"));
        }
        // Once for each operation: long data, with its last piece.
        let counter = match (&done, piece.part) {
            (Ok(_), Part::Whole | Part::Last(_)) => piece.what.counter(),
            _ => None,
        };
        let payload = self.answer_said(call, piece.id, said, counter, done)?;
        // Only now: a client that is refused, because its answer does not
        // fit or its line was not written, may send the piece again, and
        // the backend has had it once.
        if let Some((name, stream)) = goes_on {
            self.streams().half_way.insert(name, stream);
        }
        Ok(payload)
    }

    /// What `ready` makes of a key that the client may use, once what the use
    /// takes of its *Usage Limits* is taken, and the state whose special
    /// permission it needed. A refusal has its line in the audit trail.
    pub(super) fn may_use<W>(
        &self,
        call: &Call<'_>,
        piece: Piece<'_>,
        ready: impl FnOnce(&Object, &[Given]) -> Result<W, Refusal>,
    ) -> Result<(W, Option<State>), Refusal> {
        // Read again for each request of long data: a key that was
        // revoked in between is not used for the rest of it, unless the
        // client has the permission its new state asks for.
        let ready = self.look(call, piece.id).and_then(|stored| {
            if self.is_an_authority(call.tenant, piece.id) {
                let why = "the key of an authority certifies, and does nothing else";
                return Err(refusal(ResultReason::PermissionDenied, why));
            }
            if matches!(piece.what, Use::Wrap | Use::Unwrap) {
                not_destroyed(&stored.object, call.version)?;
            }
            let (kept, special) = usable(call, &stored.object, piece.what)?;
            if piece.what.opens() && stored.object.object_type == ObjectType::PrivateKey {
                self.may_open(call, &stored.object, &kept)?;
            }
            // Only what protects is limited (section 4.59). Looked at
            // before the long data is taken out of the table: a piece that
            // asks for more than is left is refused for its key, and its
            // data goes on. A key with nothing left begins nothing, of no
            // bytes either. `allocate` decides, in its transaction.
            let units = match first!(kept, UsageLimits) {
                Some(limits) if piece.what.protects() => {
                    let bytes = match piece.what {
                        // What it protects is the secret, not in the request.
                        Use::Encapsulate => Mechanism::of(&kept)?.secret_bytes,
                        _ => piece.bytes,
                    };
                    let piece = Piece { bytes, ..piece };
                    let units = units(&limits, piece)?;
                    let left = limits.count.unwrap_or(limits.total);
                    if units > left || (left <= 0 && piece.part.begins()) {
                        return Err(not_that_much());
                    }
                    units
                }
                _ => 0,
            };
            let work = ready(&stored.object, &kept)?;
            Ok((work, special, units))
        });
        // Of a key that wraps, the reasons are those of the operation on the other.
        let ready = ready.map_err(|refused| match piece.what {
            Use::Wrap | Use::Unwrap => wrap::of_the_table(call.item.operation, refused),
            _ => refused,
        });
        let (work, special, units) = match ready {
            Ok(ready) => ready,
            Err(refused) => return self.answer(call, piece.id, Err(refused)),
        };
        if units > 0 {
            let taken = self.allocate(call, piece, units);
            taken.map_err(|refused| match piece.what {
                Use::Wrap | Use::Unwrap => wrap::of_the_table(call.item.operation, refused),
                _ => refused,
            })?;
        }
        Ok((work, special))
    }

    /// Whether long data may begin with this piece, and its place if it
    /// does.
    pub(super) fn may_begin(
        &self,
        call: &Call<'_>,
        piece: Piece<'_>,
    ) -> Result<Option<Place>, Refusal> {
        match *piece.part == Part::First {
            true => self.place(call, piece.bytes).map(Some),
            false => Ok(None),
        }
    }

    /// A place for long data of the client that begins with so many bytes.
    pub(super) fn place(&self, call: &Call<'_>, bytes: usize) -> Result<Place, Refusal> {
        if bytes > self.settings.stream_max_bytes {
            return Err(too_much());
        }
        // A place is taken under the lock only. One that is given back
        // meanwhile may be counted still, and never the contrary.
        let mut streams = self.streams();
        let places = streams.places.entry(call.client.to_owned()).or_default();
        if Arc::strong_count(places) > self.settings.streams_per_client {
            let why = "the client has as much data half way as the server allows";
            return Err(server_limit(why));
        }
        Ok(places.clone())
    }

    /// The long data a request goes on with, which it takes out of the
    /// table: `None` if it begins. It is put back if the request ends well:
    /// a request that fails from here on ends the long data, and two at
    /// once do not both use it.
    pub(super) fn take_stream(
        &self,
        call: &Call<'_>,
        label: &ObjectId,
        piece: Piece<'_>,
    ) -> Result<GoesOn, Refusal> {
        let (Part::Next(value) | Part::Last(value)) = piece.part else {
            return Ok(None);
        };
        let name = Correlation::try_from(value.as_slice()).map_err(|_| no_such_stream())?;
        let mut streams = self.streams();
        let good = streams.half_way.get(&name).is_some_and(|stream| {
            stream.client == call.client && stream.label == *label && stream.what == piece.what
        });
        let stream = good.then(|| streams.half_way.remove(&name)).flatten();
        let stream = stream.ok_or_else(no_such_stream)?;
        if piece.bytes > self.settings.stream_max_bytes.saturating_sub(stream.bytes) {
            return Err(too_much());
        }
        Ok(Some((name, stream)))
    }

    /// What a request goes on with: the parameters of new data, or the
    /// long data it names ([`Core::take_stream`]).
    fn work(
        &self,
        call: &Call<'_>,
        direction: Direction,
        asked: &Asked,
        (label, piece): (&ObjectId, Piece<'_>),
        kept: &[Given],
    ) -> Result<Work, Refusal> {
        let Some((name, stream)) = self.take_stream(call, label, piece)? else {
            // Those of the request, whole, or else those of the key: "if
            // there are no Cryptographic Parameters associated with the
            // Managed Cryptographic Object and the algorithm requires
            // parameters then the operation SHALL return with a Result
            // Status of Operation Failed", which the backend says.
            let parameters = asked.parameters.clone();
            let parameters = parameters.or_else(|| first!(kept, CryptographicParameters));
            let parameters = parameters.unwrap_or_default();
            let algorithm = first!(kept, CryptographicAlgorithm).and_then(|known| known.known());
            begins_well(direction, asked, &parameters, algorithm)?;
            attributes::made_for(kept, &parameters)?;
            // The client is told what to do, and not that something failed. It is
            // the reason of the contract for the same: KMIP has none of its own.
            if direction == Direction::Encrypt
                && asked.iv.is_some()
                && self.gate.capabilities().makes_iv_of(&parameters)
            {
                let why = "the backend always chooses the IV of this mode: leave the \
                           IV/Counter/Nonce out, and the answer has it";
                let reason = ResultReason::UnsupportedCryptographicParameters;
                return Err(refusal(reason, why));
            }
            let place = self.may_begin(call, piece)?;
            let (_, no_tag) = takes_iv_and_no_tag(&parameters, algorithm);
            let has_no_mode = parameters.block_cipher_mode.is_none()
                && !matches!(
                    algorithm,
                    Some(
                        CryptographicAlgorithm::ChaCha20 | CryptographicAlgorithm::ChaCha20Poly1305
                    )
                );
            return Ok(Work::New {
                parameters,
                no_tag,
                has_no_mode,
                place,
            });
        };
        // A client may say the parameters again (CS-BC-M-GCM-3 does), and
        // not others.
        if asked
            .parameters
            .as_ref()
            .is_some_and(|said| *said != stream.parameters)
            || asked.iv.is_some()
            || asked.aad.is_some()
            || asked.tag.is_some()
        {
            let why = "the parameters, the IV, the additional data and the tag are those of the \
                       request that began";
            return Err(refusal(ResultReason::InvalidField, why));
        }
        Ok(Work::Begun(name, stream))
    }

    /// Takes from the *Usage Limits* of a key what a use is going to take:
    /// "the server SHALL obtain an allocation from the current Usage Limits
    /// value prior to performing the encryption operation" (KMIP 2.1,
    /// section 6.1.17; 6.1.55 says it of a signature). What was taken is
    /// not given back if the use then fails, unless its batch is undone
    /// (decision 0026, point 6). It is a change of the object, so its
    /// transaction has the line of the intention, as the journal's do; the
    /// line of the result comes after.
    fn allocate(&self, call: &Call<'_>, piece: Piece<'_>, units: i64) -> Result<(), Refusal> {
        self.alter_said(call, piece.id, None, |stored| {
            let mut object = visible(call, stored)?.clone();
            let (kept, _) = usable(call, &object, piece.what)?;
            let Some(limits) = first!(kept, UsageLimits) else {
                return Ok(Some(object));
            };
            take(&mut object, limits, units, not_that_much)?;
            Ok(Some(object))
        })
    }

    /// *Get Usage Allocation* (KMIP 2.0, section 6.1.22; 2.1, 6.1.23; 3.0,
    /// 6.1.29): units of the *Usage Limits* of a key for what the client is
    /// going to protect by itself. They are taken for good, in one
    /// transaction with the line of the audit trail: "the server SHALL
    /// assume that the entire allocated amount is going to be consumed".
    pub(super) fn get_usage_allocation(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = GetUsageAllocationRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                let id = named(call, request.unique_identifier)?;
                if request.usage_limits_count <= 0 {
                    let why = "an allocation is of one unit or more";
                    return Err(refusal(ResultReason::InvalidField, why));
                }
                let payload = self.answer_of_a_change(call, &id)?;
                Ok((payload, id, request.usage_limits_count))
            });
        let (payload, id, units) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        self.alter(call, &id, |stored| {
            let mut object = visible(call, stored)?.clone();
            let kept = attributes::read_all(&object)?;
            let limits = may_protect(call, &object, &kept)?;
            take(&mut object, limits, units, || {
                let why = "the Usage Limits of the key do not have that much left";
                refusal(ResultReason::UsageLimitExceeded, why)
            })?;
            Ok(Some(object))
        })?;
        call.answered(id.0);
        Ok(payload)
    }

    /// The call to the backend, and the answer. No lock is held and no
    /// transaction is open while the backend computes: uses of one key run
    /// at the same time. With the answer, the long data that goes on.
    fn run_part(
        &self,
        call: &Call<'_>,
        direction: Direction,
        asked: &Asked,
        piece: Piece<'_>,
        (label, key): &(ObjectId, KeyRef),
        work: Work,
    ) -> Result<(Vec<Ttlv>, GoesOn), Refusal> {
        let mut lacks_a_mode = false;
        let (parameters, name, stream, no_tag, place) = match work {
            Work::New {
                parameters,
                no_tag,
                has_no_mode,
                place,
            } => {
                lacks_a_mode = has_no_mode;
                (parameters, None, None, no_tag, place)
            }
            Work::Begun(name, stream) => {
                let (parameters, no_tag) = (stream.parameters.clone(), stream.held.is_none());
                (parameters, Some(name), Some(stream), no_tag, None)
            }
        };
        let mut request = Crypt::new(direction, &parameters, &asked.data);
        (request.iv, request.aad) = (asked.iv.as_deref(), asked.aad.as_deref());
        match (&asked.part, &stream) {
            (Part::First, _) => request.step = Step::Begin,
            (Part::Next(_), Some(stream)) => request.step = Step::Continue(stream.backend.clone()),
            (Part::Last(_), Some(stream)) => {
                request.step = Step::Finish(stream.backend.clone());
                request.tag = stream.proof.as_deref();
            }
            _ => request.tag = asked.tag.as_deref(),
        }

        let deadline = Instant::now() + self.settings.call_timeout;
        let asker = journal::Asked::of(call);
        let context = asker.context(deadline);
        let crypted = self.gate.call(deadline, |backend| {
            backend.crypt(&context, label, key, &request)
        });
        let crypted = crypted.map_err(|error| {
            self.heard(call.tenant, &asked.id, &error);
            // The kind, and not the detail: a plugin that quoted the data
            // in it would write the data in the log.
            log::debug!(
                "request {}: the backend did not {direction:?} with {}: {:?}",
                call.correlation,
                asked.id.0,
                error.kind
            );
            // The parameters were good when the data began, so what is not
            // is the reference: the backend forgot the data before us.
            match (name, error.kind) {
                (Some(_), ErrorKind::BadParameters) => no_such_stream(),
                (None, ErrorKind::BadParameters | ErrorKind::UnsupportedParameters)
                    if lacks_a_mode =>
                {
                    let why =
                        "a Block Cipher Mode is needed: neither the request nor the key has one";
                    refusal(backend_refusal(&error, false).reason, why)
                }
                _ => backend_refusal(&error, false),
            }
        })?;
        let Crypted {
            data,
            iv,
            tag,
            stream: backend,
            ..
        } = crypted;

        let (data, goes_on) = match &asked.part {
            Part::Whole => (Some(data), None),
            Part::First | Part::Next(_) => {
                let mut stream = stream.unwrap_or_else(|| {
                    let tag = asked.tag.clone();
                    let mut stream =
                        Stream::new(call, label, piece, parameters.clone(), tag, place);
                    stream.held = (direction == Direction::Decrypt && !no_tag).then(Vec::new);
                    stream
                });
                stream.went_on(backend, asked.data.len())?;
                let data = match &mut stream.held {
                    None => Some(data),
                    Some(held) => {
                        if !data.is_empty() {
                            held.push(data);
                        }
                        None
                    }
                };
                (data, Some((name_of(name)?, stream)))
            }
            Part::Last(_) => match stream.and_then(|stream| stream.held) {
                None => (Some(data), None),
                // The tag has verified: the backend answered.
                Some(mut held) => {
                    held.push(data);
                    // All its room at once: it never moves, and leaves no
                    // copy behind.
                    let room = held.iter().map(|piece| piece.len()).sum();
                    let mut whole = Vec::with_capacity(room);
                    held.iter().for_each(|piece| whole.extend_from_slice(piece));
                    (Some(Secret::new(whole)), None)
                }
            },
        };
        // A part that gives nothing yet has no Data (TC-STREAM-ENC-1).
        let data = data.filter(|data| asked.part == Part::Whole || !data.is_empty());

        let correlation = goes_on.as_ref().map(|(name, _)| name.to_vec());
        let unique_identifier = Some(Identifier::Id(asked.id.0.clone()));
        let payload = match direction {
            Direction::Encrypt => EncryptResponse {
                unique_identifier,
                data,
                // Only one the backend chose.
                iv_counter_nonce: iv,
                correlation_value: correlation,
                authenticated_encryption_tag: tag,
                ..EncryptResponse::default()
            }
            .encode(call.version),
            Direction::Decrypt => DecryptResponse {
                unique_identifier,
                data,
                correlation_value: correlation,
                ..DecryptResponse::default()
            }
            .encode(call.version),
        };
        let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
        match call.fits(&payload) {
            true => Ok((payload, goes_on)),
            false => Err(too_large()),
        }
    }

    /// The long data half way, with what waited too long forgotten: its
    /// buffers are erased as it is dropped. A panic elsewhere must not
    /// take the table with it.
    pub(super) fn streams(&self) -> MutexGuard<'_, Streams> {
        let streams = self.streams.lock();
        let mut streams = streams.unwrap_or_else(PoisonError::into_inner);
        let idle = self.settings.stream_idle;
        streams
            .half_way
            .retain(|_, stream| stream.touched.elapsed() < idle);
        streams
            .hashing
            .retain(|_, hashing| hashing.touched.elapsed() < idle);
        streams
            .places
            .retain(|_, places| Arc::strong_count(places) > 1);
        streams
    }
}

/// How a request is done, once it may be.
enum Ready {
    /// With a symmetric key of the backend.
    Kept((ObjectId, KeyRef), Work),
    /// With a key of RSA.
    Oaep(oaep::Work),
}

/// What a request goes on with ([`Core::work`]).
enum Work {
    /// New data, with these parameters.
    New {
        parameters: CryptographicParameters,
        no_tag: bool,
        /// The key is of a block cipher, and nobody said its mode. A backend may have
        /// one of its own, so it is the one to refuse it.
        has_no_mode: bool,
        /// Its place, if it is long.
        place: Option<Place>,
    },
    /// Long data that has begun, out of the table.
    Begun(Correlation, Stream),
}
