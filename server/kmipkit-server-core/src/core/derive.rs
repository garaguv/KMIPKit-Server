//! *Derive Key* (KMIP 2.0 and 2.1, section 6.1.14; 3.0, section 6.1.19): a new key, or a secret
//! datum, that the backend makes from another (decision 0115).
//!
//! It is a use of a key, with the rules of every use (the module `crypt`), and a creation,
//! with the steps of the journal. Neither the base nor what comes of it is ever here.
//!
//! What it must not open:
//!
//! - **The base does nothing else.** With a key that also encrypted, *Encrypt* would give what
//!   *Derive Key* keeps; and with one that only derives, *Derive Key* would encrypt for who
//!   may not.
//! - **The new key has no more than its base**: neither *Extractable*, nor *Sensitive* false,
//!   nor a key block that goes further or is for something else.
//! - **The client chooses the data**, and chooses none that tells of the base or makes a key
//!   that is weaker than it says ([`Ways`]).

use kmipkit::Secret;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters, Link};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{DerivationParameters, DeriveKeyRequest, Payload};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask as Mask, DerivationMethod,
    Enumeration as _, HashingAlgorithm, KeyFormatType, LinkType, Mask as _, ObjectType,
    PaddingMethod, ResultReason, SecretDataType, State,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{
    CreateKey, Created, DeriveKey, DeriveMethod, KeyBlockHeader, KeyClass, KeyFacts, KeyRef,
    KeySpec, ObjectId, WrapForm,
};
use openssl::hash::MessageDigest;

use super::crypt::{Part, Piece, Use, key_of};
use super::journal::{self, Making};
use super::operations::{
    Body, Wanted, activated, bits, first, identifier, invalid, key_wanted, made_here, made_now,
    missing, named, new_id, no_dates, refusal, room, too_large, visible, wanted, ways,
};
use super::pairs::no_links;
use super::signing::digest_bytes;
use super::{
    Core, Settings, attributes, backend_refusal, catalogue_refusal, key_block, material, outcome,
};
use crate::door::Call;
use crate::extensions::{
    DUKPT_INITIAL_KEY, EMV_CARD_KEY_A, EMV_CARD_KEY_B, EMV_CARD_KEY_C, EMV_SESSION_KEY,
};
use crate::store::{JournalKind, Object, StoreError, Transaction};

/// The fewest bits of what is derived. With fewer, somebody could try them all; and then
/// derive the same with a byte more, and try that one.
const FEWEST_BITS: u32 = 112;
/// And the most.
const MOST_BITS: u32 = 8192;

/// The iterations of PBKDF2: from those of NIST SP 800-132, section 5.2, to some that a
/// backend does while a client waits.
const ITERATIONS: std::ops::RangeInclusive<i32> = 1000..=1_000_000;
/// The fewest bytes of its salt: 128 bits (the same, section 5.1).
const SALT: usize = 16;
/// The most bits of what comes of a password, which takes the iterations again for each hash.
const MOST_OF_A_PASSWORD: u32 = 512;

/// The links of a base to what was derived from it. A key says its base always; a base that has
/// so many says no more of them, or one of many cards would fill up and derive no more.
const LINKS_OF_A_BASE: usize = 100;

fn wrong(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::InvalidField, why)
}

fn bad(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::BadCryptographicParameters, why)
}

fn unsupported(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::UnsupportedCryptographicParameters, why)
}

/// The reasons that the table of errors of the operation has.
fn of_the_table(mut refused: Refusal) -> Refusal {
    use ResultReason as R;
    refused.reason = match refused.reason {
        R::AttributeReadOnly | R::AttributeSingleValued | R::InvalidAttributeValue => {
            R::InvalidField
        }
        R::UnsupportedAttribute | R::ServerLimitExceeded => R::FeatureNotSupported,
        R::ObjectDestroyed => R::KeyValueNotPresent,
        reason => reason,
    };
    refused
}

fn link(kind: LinkType, id: &ObjectId) -> Given {
    Given::Link(Link::new(kind, id.0.as_str()))
}

/// The method of a request, for the contract. A value of this server's is one of its table
/// (`docs/extensions.md`).
fn method_of(named: Enumerated<DerivationMethod>) -> Result<DeriveMethod, Refusal> {
    use DerivationMethod as M;
    Ok(match named.known() {
        Some(M::Encrypt) => DeriveMethod::Encrypt,
        Some(M::Hash) => DeriveMethod::Hash,
        Some(M::Hmac) => DeriveMethod::Hmac,
        Some(M::Nist800_108C) => DeriveMethod::Counter,
        Some(M::Nist800_108F) => DeriveMethod::Feedback,
        Some(M::Nist800_108Dpi) => DeriveMethod::DoublePipeline,
        Some(M::Hkdf) => DeriveMethod::Hkdf,
        Some(M::Pbkdf2) => DeriveMethod::Pbkdf2,
        Some(M::AsymmetricKey) => DeriveMethod::Agree,
        _ => match named.value() {
            DUKPT_INITIAL_KEY => DeriveMethod::DukptInitialKey,
            EMV_CARD_KEY_A => DeriveMethod::EmvCardKeyA,
            EMV_CARD_KEY_B => DeriveMethod::EmvCardKeyB,
            EMV_CARD_KEY_C => DeriveMethod::EmvCardKeyC,
            EMV_SESSION_KEY => DeriveMethod::EmvSessionKey,
            _ => {
                return Err(unsupported(format!(
                    "this server derives no key with the Derivation Method {named}"
                )));
            }
        },
    })
}

/// Whether a key block says that its key derives by the methods that are of no payment: one that
/// wraps, whose mode of use is `X`, or the `B3` of X9.143, "key derivation key", which is of no
/// method of ASC X9.24.
fn is_of_the_generic(base: &KeyBlockHeader) -> bool {
    base.usage.starts_with('K') || base.usage == "B3"
}

/// Whether the method is one of payments, whose new key is for what its base is.
fn is_of_payments(method: DeriveMethod) -> bool {
    matches!(
        method,
        DeriveMethod::DukptInitialKey
            | DeriveMethod::EmvCardKeyA
            | DeriveMethod::EmvCardKeyB
            | DeriveMethod::EmvCardKeyC
            | DeriveMethod::EmvSessionKey
    )
}

/// What a request asks. It has no `Debug`: it holds the data, which may be the number of an
/// account.
struct Asked {
    /// The base, and the public key of the other party.
    ids: Vec<ObjectId>,
    method: DeriveMethod,
    with: DerivationParameters,
    object_type: ObjectType,
    wanted: Wanted,
    spec: KeySpec,
    usage: Mask,
}

/// How a key is derived, settled for the contract.
struct Ways {
    parameters: CryptographicParameters,
    data: Secret<Vec<u8>>,
    iv: Option<Vec<u8>>,
    salt: Option<Vec<u8>>,
    iterations: u32,
}

/// What is used and made, once it may be.
struct Ready {
    key: (ObjectId, KeyRef),
    ways: Ways,
    header: Option<KeyBlockHeader>,
    /// Whether the new key may leave, and whether it is *Sensitive*, by its base.
    extractable: bool,
    sensitive: bool,
    /// Whether the base never left, and was always *Sensitive*.
    never_left: bool,
    always_sensitive: bool,
    /// Which bytes the base has ([`bytes_of_a_base`]).
    base: String,
    id: ObjectId,
}

/// The bytes of a key like this. Those of 3DES have the parity that its length does not
/// count.
fn bytes_of(spec: &KeySpec) -> usize {
    match spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into()) {
        true => spec.length_bits as usize / 56 * 8,
        false => spec.length_bits as usize / 8,
    }
}

impl Ways {
    /// What the request says of the method, with a base that has these attributes. What is
    /// not of the method is refused, and never passed over.
    fn of(asked: &Asked, object: &Object, kept: &[Given]) -> Result<Ways, Refusal> {
        use DeriveMethod as M;
        let (method, with) = (asked.method, &asked.with);
        let said = with.cryptographic_parameters.clone().unwrap_or_default();
        let algorithm = first!(kept, CryptographicAlgorithm).and_then(Enumerated::known);
        let has = |what: &str, there: bool, is_of_it: bool| match there && !is_of_it {
            true => Err(wrong(format!("this Derivation Method takes no {what}"))),
            false => Ok(()),
        };
        let one = |methods: &[M]| methods.contains(&method);
        has(
            "Initialization Vector",
            with.initialization_vector.is_some(),
            one(&[M::Encrypt, M::Feedback]),
        )?;
        has("Salt", with.salt.is_some(), one(&[M::Hkdf, M::Pbkdf2]))?;
        has(
            "Iteration Count",
            with.iteration_count.is_some(),
            one(&[M::Pbkdf2]),
        )?;
        has(
            "Derivation Data",
            !with.derivation_data.is_empty(),
            !one(&[M::Hash, M::Pbkdf2, M::Agree]),
        )?;
        let data = match &with.derivation_data[..] {
            [] if one(&[M::Hash, M::Pbkdf2, M::Agree, M::Hkdf]) => Secret::new(Vec::new()),
            // The check value of a key of HMAC is the HMAC of nothing.
            [data] if !data.is_empty() || method == M::Hkdf => data.clone(),
            [] | [_] => return Err(wrong("this Derivation Method needs Derivation Data")),
            _ => return Err(wrong("the Derivation Data is one, whole")),
        };
        let mut settled = Ways {
            parameters: CryptographicParameters::new(),
            data,
            iv: with.initialization_vector.clone(),
            salt: with.salt.clone(),
            iterations: 0,
        };
        let bytes = bytes_of(&asked.spec);
        let enough = |given: usize| match bytes <= given {
            true => Ok(()),
            // "If the specified length exceeds the output of the derivation method, then the
            // server SHALL return an error."
            false => Err(wrong(format!(
                "this Derivation Method gives {given} bytes here, and the new key has {bytes}"
            ))),
        };
        match method {
            M::Encrypt => {
                enough(settled.data.len())?;
                settled.parameters = encrypts(&said, algorithm, &settled)?;
            }
            M::Hash => {
                let (parameters, hash) = with_a_hash(&said, None)?;
                // The object says it to who sees it: the new key would be known.
                let is_told = |given: &Given| matches!(given, Given::Digest(it) if it.hashing_algorithm == hash);
                if kept.iter().any(is_told) {
                    let why = "the Digest of the base is its hash with this algorithm, and anybody \
                               who sees its attributes has it: use another";
                    return Err(refusal(ResultReason::PermissionDenied, why));
                }
                enough(hash_bytes(hash)?)?;
                settled.parameters = parameters;
            }
            M::Hmac => {
                // "The attributes of the derivation key provide enough information about the
                // PRF, and the Cryptographic Parameters are ignored."
                let (parameters, hash) = match algorithm.and_then(hash_of_an_hmac) {
                    Some(hash) => with_a_hash(&CryptographicParameters::new(), Some(hash))?,
                    None => with_a_hash(&said, None)?,
                };
                enough(hash_bytes(hash)?)?;
                settled.parameters = parameters;
            }
            M::Counter | M::Feedback | M::DoublePipeline => {
                settled.parameters = pseudorandom(&said, algorithm)?;
            }
            M::Hkdf => {
                let (parameters, hash) = with_a_hash(&said, Some(HashingAlgorithm::Sha256))?;
                enough(255 * hash_bytes(hash)?)?;
                settled.parameters = parameters;
            }
            M::Pbkdf2 => {
                is_a_password(object)?;
                settled.parameters = with_a_hash(&said, None)?.0;
                if settled.salt.as_ref().is_none_or(|salt| salt.len() < SALT) {
                    return Err(wrong(format!("the Salt has {SALT} bytes or more")));
                }
                let count = with.iteration_count.unwrap_or(0);
                if !ITERATIONS.contains(&count) {
                    let (least, most) = (ITERATIONS.start(), ITERATIONS.end());
                    return Err(wrong(format!(
                        "the Iteration Count is from {least} to {most}"
                    )));
                }
                settled.iterations = count.unsigned_abs();
                if asked.spec.length_bits > MOST_OF_A_PASSWORD {
                    return Err(wrong(format!(
                        "of a password {MOST_OF_A_PASSWORD} bits are derived at most"
                    )));
                }
            }
            M::Agree => {
                nothing_said(&said)?;
                let bits = first!(kept, CryptographicLength)
                    .filter(|_| algorithm == Some(CryptographicAlgorithm::Ec));
                // On the others there are signatures, and nothing else.
                let agrees = matches!(bits, Some(256 | 384 | 521))
                    && first!(kept, CryptographicDomainParameters)
                        .and_then(|it| it.recommended_curve?.known())
                        .is_none_or(|curve| !material::APART.contains(&curve));
                let bits = bits.filter(|_| agrees);
                let bits = bits.and_then(|bits| usize::try_from(bits).ok());
                let bits =
                    bits.ok_or_else(|| unsupported("two keys on P-256, P-384 or P-521 agree"))?;
                let agreed = bits.div_ceil(8);
                if asked.object_type != ObjectType::SecretData || bytes != agreed {
                    return Err(wrong(format!(
                        "what two keys agree on is a Secret Data of {} bits, whole, and is no key: \
                         derive the key from it, with HKDF",
                        agreed * 8
                    )));
                }
            }
            _ => {
                nothing_said(&said)?;
                of_payments(method, algorithm, kept, &asked.spec, &settled.data)?;
            }
        }
        Ok(settled)
    }
}

/// Refuses parameters where the method has none.
fn nothing_said(said: &CryptographicParameters) -> Result<(), Refusal> {
    match *said == CryptographicParameters::default() {
        true => Ok(()),
        false => Err(bad(
            "this Derivation Method has no Cryptographic Parameters",
        )),
    }
}

/// The bytes of a hash that derives: those that sign.
fn hash_bytes(hash: HashingAlgorithm) -> Result<usize, Refusal> {
    let bytes = digest_bytes(hash.into()).filter(|_| hash != HashingAlgorithm::Sha1);
    let bytes = bytes.and_then(|bytes| usize::try_from(bytes).ok());
    bytes.ok_or_else(|| unsupported(format!("this server derives nothing with {hash:?}")))
}

/// The hash of the parameters, or else this one, and nothing besides.
fn with_a_hash(
    said: &CryptographicParameters,
    default: Option<HashingAlgorithm>,
) -> Result<(CryptographicParameters, HashingAlgorithm), Refusal> {
    let mut rest = said.clone();
    let named = rest.hashing_algorithm.take();
    nothing_said(&rest)
        .map_err(|_| bad("of the Cryptographic Parameters, this method has a Hashing Algorithm"))?;
    let hash = match named {
        Some(named) => named.known(),
        None => default,
    };
    let hash = hash.ok_or_else(|| bad("this Derivation Method needs a Hashing Algorithm"))?;
    hash_bytes(hash)?;
    let parameters = CryptographicParameters::new().hashing_algorithm(hash);
    Ok((parameters, hash))
}

/// The hash of a key that is of an HMAC.
fn hash_of_an_hmac(algorithm: CryptographicAlgorithm) -> Option<HashingAlgorithm> {
    let mut macs = super::signing::MACS.iter();
    macs.find(|(mac, _)| *mac == algorithm)
        .map(|(_, hash)| *hash)
}

/// The bytes of a block of a cipher that derives.
fn block_of(algorithm: Option<CryptographicAlgorithm>) -> Result<usize, Refusal> {
    match algorithm {
        Some(CryptographicAlgorithm::Aes) => Ok(16),
        Some(CryptographicAlgorithm::TripleDes) => Ok(8),
        _ => Err(bad("this is derived with a key of AES or of 3DES")),
    }
}

/// Takes the cipher out of the parameters, if it is that of the key.
fn cipher_said(
    rest: &mut CryptographicParameters,
    algorithm: Option<CryptographicAlgorithm>,
) -> Result<(), Refusal> {
    let named = rest.cryptographic_algorithm.take();
    match named.is_none_or(|named| Some(named) == algorithm.map(Into::into)) {
        true => Ok(()),
        false => Err(bad("the Cryptographic Algorithm is that of the base")),
    }
}

/// How the data is encrypted to be a key: in *ECB* or in *CBC*.
///
/// - **In no mode of a stream**: what the client writes in the data would be in the key, bit
///   for bit, and what it knows of one key would be all it needs of another.
/// - **No block of zeros**: encrypted, it is what check values are cut from.
/// - **No two blocks alike** in ECB: the key would have two halves alike, which with 3DES is
///   DES.
fn encrypts(
    said: &CryptographicParameters,
    algorithm: Option<CryptographicAlgorithm>,
    ways: &Ways,
) -> Result<CryptographicParameters, Refusal> {
    let block = block_of(algorithm)?;
    let mut rest = said.clone();
    cipher_said(&mut rest, algorithm)?;
    let mode = rest.block_cipher_mode.take();
    let padding = rest.padding_method.take();
    if padding.is_some_and(|padding| padding != PaddingMethod::None) {
        return Err(bad(
            "the Derivation Data is whole blocks, with no Padding Method",
        ));
    }
    nothing_said(&rest)
        .map_err(|_| bad("a parameter that this Derivation Method does not have"))?;
    if !ways.data.len().is_multiple_of(block) {
        return Err(wrong(format!(
            "the Derivation Data is whole blocks, of {block} bytes"
        )));
    }
    let blocks: Vec<&[u8]> = ways.data.chunks(block).collect();
    let mode = match (mode.and_then(Enumerated::known), &ways.iv) {
        (Some(BlockCipherMode::Ecb), None) => {
            let alike = |(at, one): (usize, &&[u8])| blocks[..at].contains(one);
            if blocks.iter().enumerate().any(alike) {
                return Err(wrong("two blocks of the Derivation Data are the same"));
            }
            BlockCipherMode::Ecb
        }
        (Some(BlockCipherMode::Cbc), Some(iv)) if iv.len() == block => BlockCipherMode::Cbc,
        (Some(BlockCipherMode::Ecb), Some(_)) => {
            return Err(wrong("ECB has no Initialization Vector"));
        }
        (Some(BlockCipherMode::Cbc), _) => {
            return Err(wrong(format!(
                "CBC needs an Initialization Vector of {block} bytes"
            )));
        }
        _ => return Err(bad("a key is derived by encrypting in ECB or in CBC")),
    };
    let zeros = vec![0; block];
    let is_zero = match &ways.iv {
        None => blocks.contains(&&zeros[..]),
        Some(iv) => blocks.first() == Some(&&iv[..]),
    };
    if is_zero {
        let why = "a block of zeros is what check values are made of: it gives no key";
        return Err(wrong(why));
    }
    let mut parameters = CryptographicParameters::new().block_cipher_mode(mode);
    parameters.cryptographic_algorithm = algorithm.map(Into::into);
    Ok(parameters)
}

/// The pseudorandom function of SP 800-108: an HMAC or a CMAC. If the request does not say it,
/// that of the key.
fn pseudorandom(
    said: &CryptographicParameters,
    algorithm: Option<CryptographicAlgorithm>,
) -> Result<CryptographicParameters, Refusal> {
    let of_the_key = algorithm.and_then(hash_of_an_hmac);
    let mut rest = said.clone();
    let mode = rest.block_cipher_mode.take();
    let nothing = mode.is_none() && said.hashing_algorithm.is_none();
    let is_a_cipher = block_of(algorithm).is_ok();
    if !(mode.is_some() || nothing && is_a_cipher) {
        return Ok(with_a_hash(&rest, of_the_key)?.0);
    }
    if mode.is_some_and(|mode| mode != BlockCipherMode::Cmac) {
        return Err(bad("the function of SP 800-108 is an HMAC or a CMAC"));
    }
    block_of(algorithm)?;
    cipher_said(&mut rest, algorithm)?;
    nothing_said(&rest).map_err(|_| bad("a parameter that a CMAC does not have"))?;
    let mut parameters = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Cmac);
    parameters.cryptographic_algorithm = algorithm.map(Into::into);
    Ok(parameters)
}

/// PBKDF2 is of passwords.
fn is_a_password(object: &Object) -> Result<(), Refusal> {
    let shell = object.public.as_deref().and_then(material::opened);
    match shell {
        Some(ManagedObject::SecretData(datum))
            if datum.secret_data_type == SecretDataType::Password =>
        {
            Ok(())
        }
        _ => {
            let why = "PBKDF2 derives from a Secret Data whose Secret Data Type is Password";
            Err(refusal(ResultReason::InvalidObjectType, why))
        }
    }
}

/// The digits of an account and of its sequence number, which an `F` ends if they are odd.
fn digits(data: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut all: Vec<u8> = data.iter().flat_map(|two| [two >> 4, two & 15]).collect();
    if all.last() == Some(&15) {
        all.pop();
    }
    // ISO/IEC 7812-1: an account has from 8 to 19 digits; and two of the sequence.
    match (10..=21).contains(&all.len()) && all.iter().all(|digit| *digit < 10) {
        true => Ok(all),
        false => Err(wrong(
            "the Derivation Data is the digits of an account and the two of its sequence number, two \
             in a byte, and an F at the end if they are odd",
        )),
    }
}

/// The methods of payments: with the key they are of, for one like it, and with data that is
/// what it says.
fn of_payments(
    method: DeriveMethod,
    algorithm: Option<CryptographicAlgorithm>,
    kept: &[Given],
    new: &KeySpec,
    data: &[u8],
) -> Result<(), Refusal> {
    use CryptographicAlgorithm::{Aes, TripleDes};
    let length = first!(kept, CryptographicLength).unwrap_or(0);
    let of_des = algorithm == Some(TripleDes) && length == 112;
    let of_aes = algorithm == Some(Aes);
    let takes = match method {
        DeriveMethod::EmvCardKeyA | DeriveMethod::EmvCardKeyB => of_des,
        DeriveMethod::EmvCardKeyC => of_aes,
        _ => of_des || of_aes,
    };
    if !takes {
        return Err(bad(
            "this Derivation Method is of a key of another algorithm or length",
        ));
    }
    let is_like_it = new.class == KeyClass::Symmetric
        && new.algorithm == algorithm.map(Into::into)
        && i32::try_from(new.length_bits) == Ok(length);
    if !is_like_it {
        return Err(wrong(
            "the new key has the Cryptographic Algorithm and the Cryptographic Length of its base",
        ));
    }
    let good = match method {
        // ASC X9.24-1: the serial number of a terminal, before its first transaction.
        DeriveMethod::DukptInitialKey if of_des => {
            data.len() == 10
                && data[7] & 0x1F == 0
                && data[8..] == [0, 0]
                && data.iter().any(|byte| *byte != 0)
        }
        // ASC X9.24-3: its Initial Key ID.
        DeriveMethod::DukptInitialKey => data.len() == 8,
        DeriveMethod::EmvSessionKey => data.len() == if of_des { 8 } else { 16 },
        // Of zeros, the card would have the check value of the issuer.
        _ => digits(data)?.iter().rev().take(16).any(|digit| *digit != 0),
    };
    match good {
        true => Ok(()),
        false => Err(wrong(match method {
            DeriveMethod::DukptInitialKey => {
                "the Derivation Data is, with 3DES, a Key Serial Number of 10 bytes whose counter \
                 is zero; with AES, an Initial Key ID of 8 bytes"
            }
            DeriveMethod::EmvSessionKey => {
                "the Derivation Data is the diversification value, of one block"
            }
            _ => "no account has a number of zeros",
        })),
    }
}

/// What a derived key is never for, whatever its base.
///
/// - **It does not wrap.** What it wrapped would be opened by whoever may derive it again.
/// - **It does not derive**, but by the methods of payments, whose keys have one usage, and what
///   two keys agree on, which is for nothing else: a chain gives what its last link keeps to who
///   has another key with the bytes of the one before.
fn may_be_for(method: DeriveMethod, kind: ObjectType, usage: Mask) -> Result<(), Refusal> {
    let any = |mask: Mask| usage.bits() & mask.bits() != 0;
    if any(Mask::WRAP_KEY | Mask::UNWRAP_KEY) {
        return Err(wrong(
            "a key that wraps is not derived: it could be derived again as one that decrypts",
        ));
    }
    let derives = Mask::DERIVE_KEY | Mask::KEY_AGREEMENT;
    match method {
        DeriveMethod::Agree if usage != Mask::DERIVE_KEY => Err(wrong(
            "what two keys agree on is to derive keys from, and for nothing else: its Cryptographic \
             Usage Mask is Derive Key",
        )),
        DeriveMethod::Agree => Ok(()),
        _ if is_of_payments(method) => Ok(()),
        _ if any(derives) => Err(wrong(format!(
            "a {} that is derived so derives no other: derive each from the first base",
            kind.name()
        ))),
        _ => Ok(()),
    }
}

/// The refusal of a key that was derived before for something else.
pub(super) fn other_use() -> Refusal {
    refusal(
        ResultReason::PermissionDenied,
        "a base derives keys for one use, the first that it was asked for, and with HKDF or PBKDF2 \
         for one with each Salt and Derivation Data: another object with the same bytes would undo what \
         this one keeps",
    )
}

/// A hash of these parts, each with its length.
pub(super) fn hash_of_parts(parts: &[&[u8]]) -> String {
    let mut hash = openssl::sha::Sha256::new();
    for part in parts {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finish()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What says which bytes a base has, whichever its object: what a secret was made of, if two keys
/// share it; the fingerprint of its backend, which is long; or, of a backend that gives none, its *Digest*, the
/// check value of its key block or the object itself. Two objects have the same bytes if a secret is shared
/// again, or if a key that left in a key block comes back.
///
/// **By a check value two keys of a tenant may be taken for one**: it has a few bytes. Then what
/// the second would derive is refused, and never the other way.
///
/// Of a secret that a client brought it counts for that client alone: it may be a password, and
/// another would find out that somebody has the same.
fn bytes_of_a_base(object: &Object, kept: &[Given], fingerprint: Option<&[u8]>) -> String {
    let length = first!(kept, CryptographicLength).unwrap_or(0).to_be_bytes();
    let digest = kept.iter().find_map(|given| match given {
        Given::Digest(it) if it.hashing_algorithm == HashingAlgorithm::Sha256 => {
            it.digest_value.as_deref()
        }
        _ => None,
    });
    let is_a_key = object.object_type == ObjectType::SymmetricKey;
    let whose = if is_a_key { "" } else { &object.owner };
    if let Some(made_of) = attributes::made_of(kept) {
        return made_of.to_owned();
    }
    // The Digest of a key of 3DES is of its bits of parity too, which are not the key.
    let check_value = key_block::check_value(kept);
    let is_des = first!(kept, CryptographicAlgorithm)
        .is_some_and(|named| named == CryptographicAlgorithm::TripleDes);
    let digest = digest.filter(|_| !is_des || check_value.is_none());
    match (fingerprint, digest, check_value) {
        (Some(all), ..) => hash_of_parts(&[b"fingerprint", all, whose.as_bytes()]),
        (_, Some(digest), _) => hash_of_parts(&[b"digest", digest, whose.as_bytes()]),
        (.., Some((method, value))) => {
            hash_of_parts(&[b"check value", method.as_bytes(), value, &length])
        }
        _ => hash_of_parts(&[b"object", object.id.0.as_bytes()]),
    }
}

/// The salt of HKDF as HMAC takes a key: one that is longer than a block of the hash is its hash,
/// and it ends in zeros (RFC 2104, section 2). With none it is all zeros (RFC 5869, section 2.2).
fn salt_as_it_is_taken(salt: &[u8], hash: HashingAlgorithm) -> Result<Vec<u8>, Refusal> {
    use HashingAlgorithm as H;
    let (block, digest) = match hash {
        H::Sha224 => (64, MessageDigest::sha224()),
        H::Sha256 => (64, MessageDigest::sha256()),
        H::Sha384 => (128, MessageDigest::sha384()),
        H::Sha512 => (128, MessageDigest::sha512()),
        H::Sha3_224 => (144, MessageDigest::sha3_224()),
        H::Sha3_256 => (136, MessageDigest::sha3_256()),
        H::Sha3_384 => (104, MessageDigest::sha3_384()),
        H::Sha3_512 => (72, MessageDigest::sha3_512()),
        _ => {
            return Err(unsupported(format!(
                "this server derives nothing with {hash:?}"
            )));
        }
    };
    let mut salt = match salt.len() > block {
        true => openssl::hash::hash(digest, salt)
            .map_err(|_| catalogue_refusal("the server failed"))?
            .to_vec(),
        false => salt.to_vec(),
    };
    let ends = salt.iter().rposition(|byte| *byte != 0);
    salt.truncate(ends.map_or(0, |at| at + 1));
    Ok(salt)
}

/// Of what a key is derived, and what it is for: **the one rule that keeps the same bytes from
/// having two uses** (decision 0115, point 11). It says nothing of the length: a shorter key is
/// the beginning of a longer one.
///
/// Most of the methods give bytes in common for other data, or with each other: a block of
/// *ENCRYPT* is that of any data that has it, and what SP 800-108 gives first is an *HMAC*. So a
/// base derives for one use. HKDF begins with a key that no other method makes, of the salt, and
/// PBKDF2 adds up a thousand steps: there it is for each salt and data.
fn what_it_is_for(
    asked: &Asked,
    base: &str,
    ways: &Ways,
    ready: &Ready,
) -> Result<(String, String), Refusal> {
    let named = ways.parameters.hashing_algorithm;
    let hash = named.map_or(0, Enumerated::value).to_be_bytes();
    let of = match asked.method {
        DeriveMethod::Hkdf => {
            let hashed = named.and_then(Enumerated::known);
            let hashed = hashed.unwrap_or(HashingAlgorithm::Sha256);
            let salt = salt_as_it_is_taken(ways.salt.as_deref().unwrap_or_default(), hashed)?;
            hash_of_parts(&[b"HKDF", base.as_bytes(), &hash, &salt, &ways.data])
        }
        DeriveMethod::Pbkdf2 => {
            let salt = ways.salt.as_deref().unwrap_or_default();
            let count = ways.iterations.to_be_bytes();
            hash_of_parts(&[b"PBKDF2", base.as_bytes(), &hash, salt, &count])
        }
        _ => hash_of_parts(&[b"base", base.as_bytes()]),
    };
    let block = ready.header.as_ref();
    let block = block.map(|it| format!("{}{}", it.usage, it.mode_of_use));
    let what = format!(
        "{} {} {:08x} {} {}{}",
        asked.object_type.name(),
        asked.spec.algorithm.map_or(0, Enumerated::value),
        asked.usage.bits(),
        block.unwrap_or_default(),
        match asked.method {
            // Each of the two says it of its own: the other has the same, as it said.
            DeriveMethod::Agree => "agreed",
            _ if ready.extractable => "leaves",
            _ => "stays",
        },
        match asked.method {
            DeriveMethod::Agree => "",
            _ if ready.sensitive => ", sensitive",
            _ => "",
        },
    );
    Ok((of, what))
}

/// Whether a key that derives does nothing else. The mask of an object never changes.
fn only_derives(kept: &[Given]) -> Result<(), Refusal> {
    let mask = first!(kept, CryptographicUsageMask).unwrap_or_default();
    match (Mask::DERIVE_KEY | Mask::KEY_AGREEMENT).contains(mask) {
        true => Ok(()),
        false => {
            let why = "a key that others are derived from does nothing else: its Cryptographic Usage \
                       Mask has more";
            let reason = ResultReason::IncompatibleCryptographicUsageMask;
            Err(refusal(reason, why))
        }
    }
}

impl Core {
    /// Whether a base that was just made at random is known by its object: nobody else has its bytes nor ever will,
    /// for it does not leave, no change of its attributes lets it (*Extractable* goes from true to false alone),
    /// and the backend gives no key as it keeps it. Only of one that nothing longer than a check value tells from
    /// others. It is written when the key is made: of one that was adopted, derived or joined it is not so.
    pub(super) fn is_known_by_its_object(
        &self,
        facts: &KeyFacts,
        leaves: bool,
        usage: Mask,
    ) -> Result<bool, &'static str> {
        let as_kept = (self.gate.capabilities().wraps).contains(&WrapForm::AsKept);
        let derives = usage.contains(Mask::DERIVE_KEY);
        Ok(derives && !leaves && !as_kept && facts.whole_fingerprint()?.is_none())
    }

    fn derive_asked(&self, call: &Call<'_>) -> Result<Asked, Refusal> {
        let request =
            DeriveKeyRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let object_type = request
            .object_type
            .known()
            .filter(|kind| matches!(kind, ObjectType::SymmetricKey | ObjectType::SecretData));
        let object_type = object_type.ok_or_else(|| {
            let why = "Derive Key makes a Symmetric Key or a Secret Data";
            refusal(ResultReason::InvalidObjectType, why)
        })?;
        let method = method_of(request.derivation_method)?;
        let count = 1 + usize::from(method == DeriveMethod::Agree);
        if request.unique_identifiers.len() != count {
            return Err(wrong(match count {
                1 => "this Derivation Method derives from one object: its data is in the request",
                _ => "a private and a public key agree: the request names the two",
            }));
        }
        let ids = request.unique_identifiers.into_iter();
        let ids = ids.map(|id| named(call, Some(id)));
        let ids = ids.collect::<Result<Vec<_>, _>>()?;

        let [attributes] = self.with_defaults(call.tenant, [(object_type, request.attributes)])?;
        let mut wanted = wanted(&attributes, &self.settings)?;
        no_links(
            &wanted.given,
            &[LinkType::DerivationBaseObjectLink, LinkType::DerivedKeyLink],
        )?;
        made_here(&mut wanted)?;
        key_block::is_not_checked(&wanted.given)?;
        if wanted.dated && self.keeps_state() {
            return Err(no_dates());
        }
        let (spec, usage) = match object_type {
            ObjectType::SymmetricKey => {
                let (algorithm, bits, usage) = key_wanted(&wanted.given)?;
                let algorithm = Some(algorithm.into());
                (KeySpec::new(KeyClass::Symmetric, algorithm, bits), usage)
            }
            _ => {
                let given = &wanted.given;
                key_block::not_said(given)?;
                if first!(given, CryptographicAlgorithm).is_some()
                    || first!(given, CryptographicDomainParameters).is_some()
                {
                    let why = "a Secret Data has no Cryptographic Algorithm and no Cryptographic \
                               Domain Parameters";
                    return Err(refusal(ResultReason::InvalidAttribute, why));
                }
                let length = first!(given, CryptographicLength)
                    .ok_or_else(|| missing("a derived Secret Data", "Cryptographic Length"))?;
                let usage = first!(given, CryptographicUsageMask).unwrap_or(match method {
                    DeriveMethod::Agree => Mask::DERIVE_KEY,
                    _ => Mask::default(),
                });
                (
                    KeySpec::new(KeyClass::SecretData, None, bits(length)?),
                    usage,
                )
            }
        };
        let is_des = spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into());
        let whole = spec.length_bits.is_multiple_of(if is_des { 56 } else { 8 });
        if !(FEWEST_BITS..=MOST_BITS).contains(&spec.length_bits) || !whole {
            return Err(wrong(format!(
                "what is derived has from {FEWEST_BITS} to {MOST_BITS} bits, in whole bytes"
            )));
        }
        may_be_for(method, object_type, usage)?;
        attributes::quantum_safe(&wanted.given)?;
        self.names_free(call, &wanted.given)?;
        Ok(Asked {
            ids,
            method,
            with: request.derivation_parameters,
            object_type,
            wanted,
            spec,
            usage,
        })
    }

    /// What the key block of the new key says, by that of its base.
    ///
    /// The same base and data give the same bytes, whatever the new key is for: so a method of
    /// payments has one usage, and the others make no key of payments.
    fn derived_header(
        &self,
        asked: &Asked,
        base: Option<&KeyBlockHeader>,
        extractable: &mut bool,
    ) -> Result<Option<KeyBlockHeader>, Refusal> {
        let given = &asked.wanted.given;
        let denied = |why: String| Err(refusal(ResultReason::PermissionDenied, why));
        let of_payments = is_of_payments(asked.method);
        if let Some(base) = base.filter(|base| !of_payments && !is_of_the_generic(base)) {
            return denied(format!(
                "a key with the Key Usage {} derives by the methods of payments alone",
                base.usage
            ));
        }
        if asked.spec.class != KeyClass::Symmetric {
            return Ok(None);
        }
        if !of_payments {
            let header = self.header_asked(given, extractable)?;
            return match (&header, base) {
                (Some(header), _) if !header.usage.starts_with(['D', 'M']) => denied(format!(
                    "a key with the Key Usage {} is not derived by this method: the same data \
                         would give it again for something else",
                    header.usage
                )),
                (None, Some(_)) => Err(wrong(
                    "the base has a key block, so what is derived from it says its KeyUsage",
                )),
                _ => Ok(header),
            };
        }
        let usage = match (asked.method, base.map(|base| base.usage.as_str())) {
            (DeriveMethod::DukptInitialKey, Some("B0")) => "B1",
            (DeriveMethod::DukptInitialKey, _) => {
                return denied(
                    "the initial key of DUKPT is of a base with the Key Usage B0".into(),
                );
            }
            (_, Some(usage @ ("E0" | "E1" | "E2" | "E3" | "E4" | "E5" | "E6"))) => usage,
            _ => {
                return denied(
                    "the keys of EMV are of a base with a Key Usage from E0 to E6".into(),
                );
            }
        };
        let own = key_block::usage_said(given).is_none();
        let own = own.then(|| key_block::usage_is(usage));
        let given: Vec<Given> = given.iter().cloned().chain(own).collect();
        let header = self.header_asked(&given, extractable)?;
        match header.as_ref().is_some_and(|header| header.usage == usage) {
            true => Ok(header),
            false => denied(format!("what is derived so has the Key Usage {usage}")),
        }
    }

    /// What may be done with a base that may be used.
    fn derive_ready(
        &self,
        call: &Call<'_>,
        asked: &Asked,
        object: &Object,
        kept: &[Given],
    ) -> Result<Ready, Refusal> {
        only_derives(kept)?;
        let is_private = object.object_type == ObjectType::PrivateKey;
        if is_private != (asked.method == DeriveMethod::Agree) {
            let why = "a private key agrees with a public one, and derives in no other way";
            return Err(refusal(ResultReason::InvalidObjectType, why));
        }
        let ways = Ways::of(asked, object, kept)?;
        if !self
            .gate
            .capabilities()
            .derives_by(asked.method, &ways.parameters)
        {
            return Err(unsupported(
                "the backend does not derive with this Derivation Method, or not with this function",
            ));
        }
        attributes::made_for(kept, &ways.parameters)?;

        let is = |attribute: Option<bool>| attribute == Some(true);
        let given = &asked.wanted.given;
        let leaves = first!(kept, Extractable) != Some(false);
        let sensitive = is(first!(kept, Sensitive));
        if !leaves && is(first!(given, Extractable)) {
            return Err(wrong(
                "the base is not Extractable, and neither is what comes of it",
            ));
        }
        if sensitive && first!(given, Sensitive) == Some(false) {
            return Err(wrong("the base is Sensitive, and so is what comes of it"));
        }
        let mut extractable = asked.wanted.extractable && leaves;
        let base = key_block::of(kept);
        let header = self.derived_header(asked, base.as_ref(), &mut extractable)?;
        if let Some(header) = &header {
            let further = base
                .as_ref()
                .is_some_and(|base| !header.goes_no_further_than(base));
            if further || (header.is_exportable() && !extractable) {
                return Err(wrong(
                    "the base goes less far than the Exportability of the new key",
                ));
            }
        }
        let id = new_id()?;
        // Asked before anything changes (decision 0013, point 8).
        let (label, key) = key_of(object)?;
        // Asked for each time: what is known of the bytes is of the backend, and is kept nowhere.
        let deadline = self.deadline();
        let context = journal::Asked::of(call);
        let facts = self.gate.call(deadline, |backend| {
            backend.describe_key(&context.context(deadline), &label, &key)
        });
        let facts = facts.map_err(|error| {
            self.heard(call.tenant, &object.id, &error);
            backend_refusal(&error, false)
        })?;
        let fingerprint = facts.whole_fingerprint().map_err(|why| {
            log::error!("request {}: the backend: {why}", call.correlation);
            catalogue_refusal("the backend does not say which key the base is")
        })?;
        match call.fits(&[identifier(&id, call.version)?]) {
            true => Ok(Ready {
                key: (label, key),
                ways,
                header,
                extractable,
                sensitive: asked.wanted.sensitive || sensitive,
                never_left: is(first!(kept, NeverExtractable)),
                always_sensitive: is(first!(kept, AlwaysSensitive)),
                base: bytes_of_a_base(object, kept, fingerprint),
                id,
            }),
            false => Err(too_large()),
        }
    }

    /// *Derive Key*.
    pub(super) fn derive_key(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let asked = match self.derive_asked(call) {
            Ok(asked) => asked,
            Err(refused) => return self.refuse(call, of_the_table(refused)),
        };
        self.derive(call, &asked).map_err(of_the_table)
    }

    fn derive(&self, call: &mut Call<'_>, asked: &Asked) -> Result<Vec<Ttlv>, Refusal> {
        let piece = |id| Piece {
            id,
            what: Use::Derive,
            part: &Part::Whole,
            bytes: bytes_of(&asked.spec),
        };
        // Of the two that agree, which is the public one: in any order.
        let (mut base, mut other) = (&asked.ids[0], asked.ids.get(1));
        if let Some(second) = other {
            let is_public = self.look(call, base);
            let is_public = is_public.map(|it| it.object.object_type == ObjectType::PublicKey);
            let is_public = match is_public {
                Ok(is_public) => is_public,
                Err(refused) => return self.answer(call, base, Err(refused)),
            };
            if is_public {
                (base, other) = (second, Some(&asked.ids[0]));
            }
        }
        let public_key = match other {
            None => None,
            Some(id) => {
                let (public, _) = self.may_use(call, piece(id), |object, kept| {
                    only_derives(kept)?;
                    let public = object.public.as_deref();
                    let public = public.filter(|_| object.object_type == ObjectType::PublicKey);
                    public.and_then(material::public_key_of).ok_or_else(|| {
                        let why = "one of the two keys that agree is public";
                        refusal(ResultReason::InvalidObjectType, why)
                    })
                })?;
                Some(public)
            }
        };
        let (ready, _) = self.may_use(call, piece(base), |object, kept| {
            self.derive_ready(call, asked, object, kept)
        })?;

        let (id, ways, now) = (&ready.id, &ready.ways, attributes::now());
        // What two keys agree on is the same from both sides, and has one use already.
        let made_of = match &public_key {
            Some(public) => Some(self.agreed_by(call, base, public)?),
            None => None,
        };
        let (of, what) = match what_it_is_for(asked, &ready.base, ways, &ready) {
            Ok(told) => told,
            Err(refused) => return self.answer(call, base, Err(refused)),
        };
        let of = made_of.as_ref().unwrap_or(&of);
        let mut new = CreateKey::new(
            id.clone(),
            asked.spec.clone(),
            asked.usage,
            ready.extractable,
        );
        new.parameters = super::operations::ways(&asked.wanted.given, &asked.spec, call.version);
        new.header.clone_from(&ready.header);
        let mut request = DeriveKey::new(new, asked.method, &ways.parameters, &ways.data);
        (request.iv, request.salt) = (ways.iv.as_deref(), ways.salt.as_deref());
        (request.iterations, request.public_key) = (ways.iterations, public_key.as_deref());

        let asker = journal::Asked::of(call);
        let (label, key) = &ready.key;
        let made = self.journal_create(
            &asker,
            &Making {
                id,
                label: None,
                kind: JournalKind::Create,
                // It is of the method, and not of a key that is made of nothing.
                spec: None,
                told: activated(asked.wanted.active),
            },
            |backend, context| backend.derive_key(context, label, key, &request),
            |created| {
                let of = made_of.as_deref();
                self.derived_object(call, asked, (&ready, of), &asked.ids, created, now)
            },
            |tx| {
                tx.made_for(call.tenant, of, &what)?;
                for base in &asked.ids {
                    derived_from(tx, call, &self.settings, base, id)?;
                    let line = asker.line(base, Some(outcome(None)));
                    tx.audit(call.tenant, &[line])?;
                }
                Ok(())
            },
        );
        if let Err(refused) = made {
            return self.answer(call, base, Err(refused));
        }
        let payload = vec![identifier(id, call.version)?];
        *call.placeholder = Some(id.0.clone());
        Ok(payload)
    }

    /// Which two keys agree, the same whichever is private.
    fn agreed_by(
        &self,
        call: &Call<'_>,
        private: &ObjectId,
        public: &[u8],
    ) -> Result<String, Refusal> {
        let kept = attributes::read_all(&self.look(call, private)?.object)?;
        let own = attributes::public_key_mark(&kept).and_then(attributes::hash_of);
        let other = openssl::pkey::PKey::public_key_from_der(public).ok();
        let other = other.and_then(|key| material::public_key_hash(&key));
        let other = other.map(|hash| attributes::of_public_key(&hash));
        let other = other.as_ref().and_then(attributes::hash_of);
        match (own, other) {
            (Some(own), Some(other)) => {
                let mut both = [own, other];
                both.sort_unstable();
                Ok(hash_of_parts(&[
                    b"agree",
                    both[0].as_bytes(),
                    both[1].as_bytes(),
                ]))
            }
            _ => Err(catalogue_refusal("nobody says which two keys agree")),
        }
    }

    /// The object of a key that was derived.
    fn derived_object(
        &self,
        call: &Call<'_>,
        asked: &Asked,
        (ready, made_of): (&Ready, Option<&str>),
        bases: &[ObjectId],
        created: &Created,
        now: i64,
    ) -> Result<Vec<Object>, &'static str> {
        let facts = &created.facts;
        if facts.spec != asked.spec {
            return Err("it derived another key than the one asked for");
        }
        let length = i32::try_from(facts.spec.length_bits).unwrap_or(0);
        let mut made = vec![
            Given::CryptographicLength(length),
            Given::KeyFormatType(KeyFormatType::Raw.into()),
        ];
        made.extend(facts.spec.algorithm.map(Given::CryptographicAlgorithm));
        if first!(asked.wanted.given, CryptographicUsageMask).is_none() {
            made.push(Given::CryptographicUsageMask(asked.usage));
        }
        made.extend(made_now(now));
        made.extend(made_of.map(attributes::of_what));
        made.extend(facts.digests.iter().cloned().map(Given::Digest));
        let parameters = ways(&asked.wanted.given, &asked.spec, call.version);
        made.extend(attributes::fixed(&parameters, facts)?);
        made.extend(key_block::made(ready.header.as_ref(), facts)?);
        made.extend((bases.iter()).map(|base| link(LinkType::DerivationBaseObjectLink, base)));
        let shell = match facts.spec.algorithm {
            Some(algorithm) => material::shell_of_a_new_key(KeyClass::Symmetric, algorithm, length)
                .map(|(shell, _)| shell),
            None => material::shell_of_a_new_secret(),
        };
        let body = Body {
            object_type: asked.object_type,
            key: Some(created.key.clone()),
            class: Some(asked.spec.class),
            format: match asked.object_type {
                ObjectType::SecretData => Some(KeyFormatType::Raw.into()),
                _ => None,
            },
            shell: Some(shell.ok_or("the new key cannot be written")?),
        };
        let leaves = ready.extractable && key_block::leaves(facts);
        let mut object = self.new_object(call, &ready.id, now, &asked.wanted, leaves, made, body);
        // Whoever had the base has this.
        for (is, attribute) in [
            (ready.sensitive, Given::Sensitive(ready.sensitive)),
            (
                true,
                Given::AlwaysSensitive(ready.sensitive && ready.always_sensitive),
            ),
            (true, Given::NeverExtractable(!leaves && ready.never_left)),
        ] {
            if is {
                attributes::set(&mut object.attributes, &attribute)
                    .map_err(|_| "its attributes cannot be kept")?;
            }
        }
        Ok(vec![object])
    }
}

/// Writes in a base that a key was derived from it, if it has room for one link more.
/// [`StoreError::NotFound`] if it is no longer there: then the key is undone.
fn derived_from(
    tx: &mut dyn Transaction,
    call: &Call<'_>,
    settings: &Settings,
    base: &ObjectId,
    new: &ObjectId,
) -> Result<(), StoreError> {
    let stored = tx.object(call.tenant, base)?;
    let there = visible(call, stored.as_ref()).is_ok_and(|object| {
        !matches!(
            object.state.known(),
            Some(State::Destroyed | State::DestroyedCompromised)
        )
    });
    let Some(stored) = stored.filter(|_| there) else {
        return Err(StoreError::NotFound);
    };
    if tx.journal_open_on(call.tenant, base)?.is_some() {
        return Err(StoreError::Busy);
    }
    let mut object = stored.object;
    let invalid = |refused: Refusal| StoreError::Invalid(refused.message);
    let kept = attributes::read_all(&object).map_err(invalid)?;
    let links = kept.iter().filter_map(Given::as_link);
    let links = links.filter(|link| link.link_type == LinkType::DerivedKeyLink);
    let row = attributes::kept(&link(LinkType::DerivedKeyLink, new)).map_err(invalid)?;
    object.attributes.push(row);
    if links.count() >= LINKS_OF_A_BASE || room(&object.attributes, settings).is_err() {
        return Ok(());
    }
    let changed = Given::LastChangeDate(attributes::now());
    attributes::set(&mut object.attributes, &changed).map_err(invalid)?;
    tx.replace_object(call.tenant, stored.version, &object)
}
