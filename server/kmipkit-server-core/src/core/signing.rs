//! *Sign* and *Signature Verify* (KMIP 2.0, sections 6.1.49 and 6.1.50;
//! 2.1, sections 6.1.55 and 6.1.56; 3.0, sections 6.1.62 and 6.1.63), with a
//! key pair (decision 0033); and *MAC* and *MAC Verify* (2.0, sections
//! 6.1.31 and 6.1.32; 2.1, sections 6.1.32 and 6.1.33; 3.0, sections 6.1.38
//! and 6.1.39), with a symmetric key (decisions 0034 and 0113). The four prove, or
//! look at a proof, and are one path.
//!
//! The backend signs and makes a MAC with the key it holds, and verifies a
//! signature with the public key the catalogue keeps. The core says whether
//! the key may be used (the module `crypt`), and settles how: KMIP lets a
//! client write the same signature in several ways, and a plugin is told it
//! in one ([`settled`] and [`settled_mac`], and the contract,
//! `kmipkit_plugin::Sign`).
//!
//! Nothing here writes the data, its digest, a signature or a MAC anywhere
//! but in the call to the backend and in the answer: `Asked` is never
//! formatted.

use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters};
use kmipkit::protocol::operations::{
    MacRequest, MacResponse, MacVerifyRequest, MacVerifyResponse, Payload, SignRequest,
    SignResponse, SignatureVerifyRequest, SignatureVerifyResponse,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, DigitalSignatureAlgorithm, HashingAlgorithm,
    KeyRoleType, MaskGenerator, PaddingMethod, ResultReason, ValidityIndicator,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{
    BackendError, ErrorKind, KeyRef, Mac, ObjectId, Sign, Step, ToSign, Verify, VerifyMac,
};

use super::crypt::{
    Correlation, GoesOn, Part, Piece, Place, Stream, Use, given, key_of, name_of, no_such_stream,
};
use super::operations::{first, invalid, named, refusal, too_large};
use super::pairs::is_on_one_of_them;
use super::{Core, attributes, backend_refusal, catalogue_refusal, journal, key_block, material};
use crate::door::Call;

/// The hashes that sign, with their bytes: those of FIPS 180-4 and FIPS
/// 202 that NIST SP 800-131A Rev. 2, section 9, finds acceptable for any
/// use.
const HASHES: [(HashingAlgorithm, i32); 10] = [
    (HashingAlgorithm::Sha224, 28),
    (HashingAlgorithm::Sha256, 32),
    (HashingAlgorithm::Sha384, 48),
    (HashingAlgorithm::Sha512, 64),
    (HashingAlgorithm::Sha512_224, 28),
    (HashingAlgorithm::Sha512_256, 32),
    (HashingAlgorithm::Sha3_224, 28),
    (HashingAlgorithm::Sha3_256, 32),
    (HashingAlgorithm::Sha3_384, 48),
    (HashingAlgorithm::Sha3_512, 64),
];

/// The bytes of a hash this server verifies with: SHA-1 too, which signs
/// nothing.
pub(super) fn digest_bytes(hash: Enumerated<HashingAlgorithm>) -> Option<i32> {
    let sha1 = [(HashingAlgorithm::Sha1, 20)];
    let known = HASHES.iter().chain(&sha1).find(|(known, _)| hash == *known);
    known.map(|(_, bytes)| *bytes)
}

/// The smallest RSA key that signs or encrypts, in bits (NIST SP 800-131A
/// Rev. 2, sections 3 and 6).
pub(super) const RSA_PROTECTS: i32 = 2048;

pub(super) fn unsupported(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::UnsupportedCryptographicParameters, why)
}

pub(super) fn bad(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::BadCryptographicParameters, why)
}

/// What a *Digital Signature Algorithm* says: the algorithm of the key,
/// the padding of RSA and the hash. *RSASSA-PSS* names no hash (KMIP 2.1,
/// section 11.12).
type Said = (
    CryptographicAlgorithm,
    Option<PaddingMethod>,
    Option<HashingAlgorithm>,
);

fn said_by(signature: DigitalSignatureAlgorithm) -> Option<Said> {
    use DigitalSignatureAlgorithm as S;
    use HashingAlgorithm as H;
    let rsa = |hash| {
        let padding = Some(PaddingMethod::Pkcs1V1_5);
        Some((CryptographicAlgorithm::Rsa, padding, Some(hash)))
    };
    let ec = |hash| Some((CryptographicAlgorithm::Ec, None, Some(hash)));
    match signature {
        S::Sha1WithRsaEncryption => rsa(H::Sha1),
        S::Sha224WithRsaEncryption => rsa(H::Sha224),
        S::Sha256WithRsaEncryption => rsa(H::Sha256),
        S::Sha384WithRsaEncryption => rsa(H::Sha384),
        S::Sha512WithRsaEncryption => rsa(H::Sha512),
        S::Sha3_256WithRsaEncryption => rsa(H::Sha3_256),
        S::Sha3_384WithRsaEncryption => rsa(H::Sha3_384),
        S::Sha3_512WithRsaEncryption => rsa(H::Sha3_512),
        S::RsassaPss => Some((CryptographicAlgorithm::Rsa, Some(PaddingMethod::Pss), None)),
        S::EcdsaWithSha1 => ec(H::Sha1),
        S::EcdsaWithSha224 => ec(H::Sha224),
        S::EcdsaWithSha256 => ec(H::Sha256),
        S::EcdsaWithSha384 => ec(H::Sha384),
        S::EcdsaWithSha512 => ec(H::Sha512),
        _ => None,
    }
}

/// The value of a field that may be said twice, by itself and inside the
/// *Digital Signature Algorithm*: alike, or the parameters are bad.
fn one<T: PartialEq + Copy>(
    field: Option<Enumerated<T>>,
    inside: Option<T>,
    name: &str,
) -> Result<Option<Enumerated<T>>, Refusal>
where
    Enumerated<T>: PartialEq + Copy + From<T>,
{
    let inside = inside.map(Enumerated::from);
    match (field, inside) {
        (Some(field), Some(inside)) if field != inside => Err(bad(format!(
            "the Digital Signature Algorithm says another {name}"
        ))),
        (field, inside) => Ok(field.or(inside)),
    }
}

/// KMIP 3.0 has these for the algorithms this server does not sign with. Asked and not done is
/// refused, and never passed over.
fn not_applied(said: &CryptographicParameters) -> Result<(), Refusal> {
    let flags = [said.deterministic, said.internal, said.external_mu];
    match flags.contains(&Some(true)) || said.context_string.is_some() || said.random.is_some() {
        false => Ok(()),
        true => Err(unsupported(
            "this server signs with no Deterministic, Internal, External Mu, Context String or \
             Random",
        )),
    }
}

/// How a request signs, in the one form a plugin is told
/// (`kmipkit_plugin::Sign`), or why it cannot.
///
/// - The algorithm is that of the key, and what the parameters say agrees.
/// - The hash, and the padding of RSA, have no default in KMIP: "if there
///   are no Cryptographic Parameters associated with the Managed
///   Cryptographic Object and the algorithm requires parameters then the
///   operation SHALL return with a Result Status of Operation Failed".
/// - PSS has defaults (KMIP 2.1, table 59): the mask is MGF1, with SHA-1,
///   and the salt has "the block size of the Mask Generator Hashing
///   Algorithm", 64 bytes. **To sign, this server does not take the last
///   two.** FIPS 186-5, section 5.4, has a salt no longer than the hash of
///   the data, and SHA-1 signs nothing here: the mask is made with the hash
///   of the data, and the salt has its length. A client that wants others
///   says them. To verify, what is not said is left to the backend, which
///   finds it in the signature: the one of the test case CS-AC-M-2 is not
///   by those defaults, and the case does not say it. But where SHA-1 is not
///   verified (`sha1`), the mask is that of the hash of the data, so that no
///   backend tries SHA-1.
pub(super) fn settled(
    said: &CryptographicParameters,
    kept: &[Given],
    signs: bool,
    sha1: bool,
) -> Result<CryptographicParameters, Refusal> {
    let of_the_key = first!(kept, CryptographicAlgorithm).and_then(Enumerated::known);
    let named = said.digital_signature_algorithm;
    let inside = named.map(|named| {
        let known = named.known().and_then(said_by);
        known.ok_or_else(|| unsupported(format!("this server does not sign with {named}")))
    });
    let (algorithm, padding, hash) = match inside.transpose()? {
        Some((algorithm, padding, hash)) => (Some(algorithm), padding, hash),
        None => (None, None, None),
    };
    let field = said.cryptographic_algorithm.map(material::of_a_key);
    let algorithm = one(field, algorithm, "Cryptographic Algorithm")?;
    let key = of_the_key.ok_or_else(|| catalogue_refusal("the key has no algorithm"))?;
    if algorithm.is_some_and(|named| named != key) {
        return Err(bad("the parameters name another algorithm than the key's"));
    }
    // A DSA key is registered and given, and nothing else.
    let signs_with = [
        CryptographicAlgorithm::Rsa,
        CryptographicAlgorithm::Ec,
        CryptographicAlgorithm::Ed25519,
    ];
    if !signs_with.contains(&key) {
        return Err(unsupported(
            "this server signs with RSA, EC and Ed25519 keys",
        ));
    }
    not_applied(said)?;
    if key == CryptographicAlgorithm::Ed25519 {
        // It hashes the data itself, twice, and says with nothing how (FIPS 186-5, section 7.6).
        // Asked and not done is refused.
        if hash.is_some() || said.hashing_algorithm.is_some() || said.padding_method.is_some() {
            return Err(bad(
                "Ed25519 has no Hashing Algorithm nor Padding Method: it signs the data",
            ));
        }
        return Ok(CryptographicParameters {
            cryptographic_algorithm: Some(key.into()),
            ..CryptographicParameters::default()
        });
    }

    let hash = one(said.hashing_algorithm, hash, "Hashing Algorithm")?
        .ok_or_else(|| bad("a signature needs a Hashing Algorithm"))?;
    let length_of = |named: Enumerated<HashingAlgorithm>| {
        let taken = named != HashingAlgorithm::Sha1 || (!signs && sha1);
        match digest_bytes(named).filter(|_| taken) {
            Some(length) => Ok(length),
            None => {
                let what = if signs { "sign" } else { "verify a signature" };
                let why = format!("this server does not {what} with {named}");
                Err(unsupported(why))
            }
        }
    };
    let length = length_of(hash)?;
    let mut settled = CryptographicParameters {
        cryptographic_algorithm: Some(key.into()),
        hashing_algorithm: Some(hash),
        ..CryptographicParameters::default()
    };
    if key != CryptographicAlgorithm::Rsa {
        return Ok(settled);
    }

    if signs && first!(kept, CryptographicLength).is_some_and(|bits| bits < RSA_PROTECTS) {
        let why = format!("an RSA key signs from {RSA_PROTECTS} bits");
        return Err(unsupported(why));
    }
    let padding = one(said.padding_method, padding, "Padding Method")?
        .ok_or_else(|| bad("a signature of RSA needs a Padding Method"))?;
    settled.padding_method = Some(padding);
    if padding == PaddingMethod::Pkcs1V1_5 {
        return Ok(settled);
    }
    if padding != PaddingMethod::Pss {
        return Err(unsupported("RSA signs with PKCS1 v1.5 or PSS"));
    }
    // PKCS#1, appendix A.2.3: the one there is.
    if said.trailer_field.is_some_and(|field| field != 1) {
        return Err(unsupported("the Trailer Field of PSS is 1"));
    }
    if said
        .mask_generator
        .is_some_and(|named| named != MaskGenerator::Mgf1)
    {
        return Err(unsupported("the Mask Generator of PSS is MGF1"));
    }
    let mask = said.mask_generator_hashing_algorithm;
    mask.map(length_of).transpose()?;
    settled.mask_generator = Some(MaskGenerator::Mgf1.into());
    settled.mask_generator_hashing_algorithm = mask.or((signs || !sha1).then_some(hash));
    settled.salt_length = said.salt_length.or(signs.then_some(length));
    // To verify too: a library may have meanings of its own for a length
    // below nothing, as OpenSSL does.
    if settled.salt_length.is_some_and(|salt| salt < 0) {
        return Err(bad("the Salt Length is not negative"));
    }
    // What does not fit is said before any data is taken: the backend would
    // see it with the last piece (RFC 8017, section 9.1.1, step 3; the
    // encoded message has the bits of the modulus less one).
    if signs
        && let (Some(salt), Some(bits)) = (settled.salt_length, first!(kept, CryptographicLength))
    {
        let most = (bits + 6) / 8 - length - 2;
        if !(0..=most).contains(&salt) {
            return Err(bad(format!(
                "the Salt Length is from 0 to {most} with this key"
            )));
        }
    }
    Ok(settled)
}

/// The MACs, with the hash of each: HMAC with the hashes that sign
/// ([`HASHES`]). The two short ones of SHA-512 have no name in KMIP.
pub(super) const MACS: [(CryptographicAlgorithm, HashingAlgorithm); 8] = [
    (CryptographicAlgorithm::HmacSha224, HashingAlgorithm::Sha224),
    (CryptographicAlgorithm::HmacSha256, HashingAlgorithm::Sha256),
    (CryptographicAlgorithm::HmacSha384, HashingAlgorithm::Sha384),
    (CryptographicAlgorithm::HmacSha512, HashingAlgorithm::Sha512),
    (
        CryptographicAlgorithm::HmacSha3_224,
        HashingAlgorithm::Sha3_224,
    ),
    (
        CryptographicAlgorithm::HmacSha3_256,
        HashingAlgorithm::Sha3_256,
    ),
    (
        CryptographicAlgorithm::HmacSha3_384,
        HashingAlgorithm::Sha3_384,
    ),
    (
        CryptographicAlgorithm::HmacSha3_512,
        HashingAlgorithm::Sha3_512,
    ),
];

/// The other MACs KMIP names as an algorithm, which this server does not make: a key of one
/// is not a key of a cipher.
const OTHER_MACS: [CryptographicAlgorithm; 3] = [
    CryptographicAlgorithm::HmacSha1,
    CryptographicAlgorithm::HmacMd5,
    CryptographicAlgorithm::Poly1305,
];

/// The smallest key that makes a MAC, in bits (NIST SP 800-131A Rev. 2,
/// section 10).
const MAC_MAKES: i32 = 112;

/// What the operator says of the MACs of a block cipher: whether a CBC-MAC is made, and the
/// fewest bytes of one that is cut short.
type CipherMacs = (bool, i32);

/// The MAC of a block cipher that a request asks for by its *Block Cipher Mode*:
/// CMAC, or CBC-MAC if the operator lets it (decision 0113). The *Cryptographic
/// Algorithm*, if the parameters say it, is that of the key.
fn settled_cipher_mac(
    said: &CryptographicParameters,
    kept: &[Given],
    (cbc_mac, shortest): CipherMacs,
) -> Result<CryptographicParameters, Refusal> {
    let key = first!(kept, CryptographicAlgorithm).and_then(Enumerated::known);
    let (cipher, block) = match key {
        Some(CryptographicAlgorithm::Aes) => (CryptographicAlgorithm::Aes, 16),
        Some(CryptographicAlgorithm::TripleDes) => (CryptographicAlgorithm::TripleDes, 8),
        _ => {
            return Err(bad(
                "a CMAC and a CBC-MAC are made with a key of AES or of 3DES",
            ));
        }
    };
    if said
        .cryptographic_algorithm
        .is_some_and(|named| named != cipher)
    {
        let why = "with a Block Cipher Mode, the Cryptographic Algorithm is that of the key";
        return Err(bad(why));
    }
    // These would make another MAC. Asked and not done is refused.
    if said.hashing_algorithm.is_some() || said.context_string.is_some() {
        let why = "a MAC of a block cipher has no Hashing Algorithm nor Context String";
        return Err(bad(why));
    }
    let tag = said.tag_length;
    if tag.is_some_and(|bytes| !(shortest..=block).contains(&bytes)) {
        let why = format!("the Tag Length of this MAC is from {shortest} to {block} bytes");
        return Err(bad(why));
    }
    let role = said.key_role_type;
    let padding = said.padding_method;
    let (padding, role) = match said.block_cipher_mode.and_then(Enumerated::known) {
        Some(BlockCipherMode::Cmac) => {
            // It has a padding of its own.
            if padding.is_some_and(|padding| padding != PaddingMethod::None) || role.is_some() {
                return Err(bad("a CMAC has no Padding Method nor Key Role Type"));
            }
            (None, None)
        }
        Some(BlockCipherMode::CbcMac) if cbc_mac => {
            // ISO 16609 is algorithm 1 of ISO 9797-1, which has no role for a backend. The
            // others end in another way, and it is told which.
            let role = match role.map(Enumerated::known) {
                None | Some(Some(KeyRoleType::Mac16609 | KeyRoleType::Mac97971)) => None,
                Some(Some(
                    KeyRoleType::Mac97972
                    | KeyRoleType::Mac97973
                    | KeyRoleType::Mac97974
                    | KeyRoleType::Mac97975,
                )) => role,
                _ => return Err(bad("there is no MAC of that Key Role Type")),
            };
            let padding = padding.unwrap_or(PaddingMethod::None.into());
            if padding != PaddingMethod::None && padding != PaddingMethod::Zeros {
                return Err(bad("the Padding Method of a CBC-MAC is None or Zeros"));
            }
            (Some(padding), role)
        }
        Some(BlockCipherMode::CbcMac) => {
            return Err(bad("this server makes no CBC-MAC: macs.cbc_mac"));
        }
        _ => return Err(bad("the Block Cipher Mode of a MAC is CMAC or CBC-MAC")),
    };
    Ok(CryptographicParameters {
        cryptographic_algorithm: Some(cipher.into()),
        block_cipher_mode: said.block_cipher_mode,
        padding_method: padding,
        key_role_type: role,
        tag_length: tag,
        ..CryptographicParameters::default()
    })
}

/// Which MAC a request asks, in the one form a plugin is told
/// (`kmipkit_plugin::Mac`), or why it cannot.
///
/// The parameters name it in *Cryptographic Algorithm*; if they name none,
/// it is the one of a key that is of a MAC. A key of a cipher makes a MAC
/// too, if they name one: the test cases CS-AC-M-4 to 6 do it with a key of
/// AES. A key of one MAC makes no other.
///
/// Every refusal is *Bad Cryptographic Parameters*: *Unsupported
/// Cryptographic Parameters* is not among the errors of these two
/// operations, in any version (KMIP 2.1, tables 261 and 264).
fn settled_mac(
    said: &CryptographicParameters,
    kept: &[Given],
    makes: bool,
    of_a_cipher: CipherMacs,
) -> Result<CryptographicParameters, Refusal> {
    if makes && first!(kept, CryptographicLength).is_some_and(|bits| bits < MAC_MAKES) {
        let why = format!("a key makes a MAC from {MAC_MAKES} bits");
        return Err(bad(why));
    }
    if said.block_cipher_mode.is_some() {
        return settled_cipher_mac(said, kept, of_a_cipher);
    }
    let mac = |named: Enumerated<CryptographicAlgorithm>| {
        let known = MACS.iter().find(|(known, _)| named == *known);
        known.map(|(_, hash)| *hash)
    };
    let of_the_key = first!(kept, CryptographicAlgorithm)
        .filter(|named| mac(*named).is_some() || OTHER_MACS.iter().any(|other| *named == *other));
    let named = said
        .cryptographic_algorithm
        .or(of_the_key)
        .ok_or_else(|| bad("a MAC needs a Cryptographic Algorithm that names it"))?;
    let hash = mac(named).ok_or_else(|| bad(format!("this server makes no MAC with {named}")))?;
    if of_the_key.is_some_and(|own| own != named) {
        return Err(bad("the key is of another MAC than the parameters name"));
    }
    if said.hashing_algorithm.is_some_and(|other| other != hash) {
        return Err(bad("the parameters name another hash than the MAC's"));
    }
    // These would make another MAC: a shorter one, one bound to a context.
    // Asked and not done is refused, as in `settled`.
    if said.tag_length.is_some() || said.context_string.is_some() {
        let why = "an HMAC has no Tag Length nor Context String";
        return Err(bad(why));
    }
    Ok(CryptographicParameters {
        cryptographic_algorithm: Some(named),
        ..CryptographicParameters::default()
    })
}

/// What a request asks. It has no `Debug`: it holds the data.
struct Asked {
    id: ObjectId,
    parameters: Option<CryptographicParameters>,
    data: Secret<Vec<u8>>,
    /// Whether the data is its digest, made by the client.
    digested: bool,
    /// The signature or the MAC to verify.
    proof: Option<Vec<u8>>,
    part: Part,
}

/// The data of a request, or its digest.
fn input(
    data: Option<kmipkit::protocol::operations::Data>,
    digest: Option<Vec<u8>>,
    part: &Part,
) -> Result<(Secret<Vec<u8>>, bool), Refusal> {
    let Some(digest) = digest else {
        return Ok((given(data, part)?, false));
    };
    // The digest is of the whole data (KMIP 2.1, table 334: "the digested
    // data to be signed"), so nothing can come with it or after it.
    match data.is_none() && *part == Part::Whole {
        true => Ok((Secret::new(digest), true)),
        false => {
            let why = "Digested Data comes alone, in one request and with no Data";
            Err(refusal(ResultReason::InvalidField, why))
        }
    }
}

impl Asked {
    fn sign(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request = SignRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        let (data, digested) = input(request.data, request.digested_data, &part)?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data,
            digested,
            proof: None,
            part,
        })
    }

    fn verify(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request =
            SignatureVerifyRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        let (data, digested) = input(request.data, request.digested_data, &part)?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data,
            digested,
            proof: request.signature_data,
            part,
        })
    }

    fn mac(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request = MacRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data: given(request.data, &part)?,
            digested: false,
            proof: None,
            part,
        })
    }

    fn verify_mac(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request =
            MacVerifyRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            // Every MAC of this server is of its data.
            data: given(request.data, &part)?,
            digested: false,
            proof: request.mac_data,
            part,
        })
    }
}

/// What a request is done with.
struct Work {
    /// What the backend calls the key, and the key.
    key: (ObjectId, Key),
    parameters: CryptographicParameters,
    /// The proof, once it is known.
    proof: Option<Vec<u8>>,
    begun: GoesOn,
    /// Its place, if it is long data that begins.
    place: Option<Place>,
}

enum Key {
    /// In the backend.
    Kept(KeyRef),
    /// In the clear, a DER *SubjectPublicKeyInfo*.
    Public(Vec<u8>),
}

/// The end result of a use.
enum Done {
    Signature(Vec<u8>),
    Mac(Secret<Vec<u8>>),
    Valid(bool),
}

impl Core {
    /// *Sign*.
    pub(super) fn sign(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.prove(call, Use::Sign, Asked::sign(call))
    }

    /// *Signature Verify*.
    pub(super) fn signature_verify(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.prove(call, Use::Verify, Asked::verify(call))
    }

    /// *MAC*.
    pub(super) fn mac(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.prove(call, Use::Mac, Asked::mac(call))
    }

    /// *MAC Verify*.
    pub(super) fn mac_verify(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.prove(call, Use::VerifyMac, Asked::verify_mac(call))
    }

    fn prove(
        &self,
        call: &Call<'_>,
        what: Use,
        read: Result<Asked, Refusal>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let mut asked = match read {
            Ok(asked) => asked,
            Err(refused) => return self.refuse(call, refused),
        };
        let proof = asked.proof.take();
        let piece = Piece {
            id: &asked.id,
            what,
            part: &asked.part,
            bytes: asked.data.len(),
        };
        self.using(
            call,
            piece,
            |object, kept| {
                let key = match what {
                    Use::Verify => {
                        let shell = object.public.as_deref();
                        let key = shell.and_then(material::public_key_of);
                        Key::Public(key.ok_or_else(|| {
                            unsupported("this server does not verify with a key of this kind")
                        })?)
                    }
                    _ => Key::Kept(key_of(object)?.1),
                };
                let key = (object.label().clone(), key);
                self.proof_work(call, piece, &asked, proof, kept, key)
            },
            |work| self.proof_part(call, piece, &asked, work),
        )
    }

    /// What a request goes on with: new data, or the long data it names.
    fn proof_work(
        &self,
        call: &Call<'_>,
        piece: Piece<'_>,
        asked: &Asked,
        proof: Option<Vec<u8>>,
        kept: &[Given],
        key: (ObjectId, Key),
    ) -> Result<Work, Refusal> {
        let settle = |said: &CryptographicParameters| {
            if matches!(piece.what, Use::Mac | Use::VerifyMac) {
                let said = key_block::which_mac(kept, said);
                let of_a_cipher = (self.settings.cbc_mac, self.settings.shortest_tag);
                let settled = settled_mac(&said, kept, piece.what == Use::Mac, of_a_cipher)?;
                key_block::makes(kept, &settled)?;
                if settled.block_cipher_mode.is_some()
                    && !self.gate.capabilities().makes_cipher_mac(&settled)
                {
                    return Err(bad("the backend does not make this MAC"));
                }
                attributes::made_for(kept, &settled)?;
                return Ok(settled);
            }
            let signs = piece.what == Use::Sign;
            let settled = settled(said, kept, signs, self.settings.verify_sha1)?;
            if signs {
                is_on_one_of_them(kept, &self.settings)?;
            }
            attributes::made_for(kept, &settled)?;
            let bytes = settled.hashing_algorithm.and_then(digest_bytes);
            if asked.digested && bytes != i32::try_from(asked.data.len()).ok() {
                return Err(bad("the Digested Data has not the length of its hash"));
            }
            Ok(settled)
        };
        let begun = self.take_stream(call, &key.0, piece)?;
        let (parameters, proof, place) = match &begun {
            // Those of the request, whole, or else those of the key.
            None => {
                let parameters = asked.parameters.clone();
                let parameters = parameters.or_else(|| first!(kept, CryptographicParameters));
                let parameters = settle(&parameters.unwrap_or_default())?;
                let place = self.may_begin(call, piece)?;
                (parameters, proof, place)
            }
            Some((_, stream)) => {
                // A client may say the parameters again, and not others.
                if let Some(said) = &asked.parameters
                    && settle(said)? != stream.parameters
                {
                    let why = "the parameters are those of the request that began";
                    return Err(refusal(ResultReason::InvalidField, why));
                }
                // The signature is in the first request in the test case
                // TC-STREAM-SIGNVFY-1, and tables 262 and 337 of KMIP 2.1 do
                // not say in which: it is taken in any, once.
                let proof = match (proof, &stream.proof) {
                    (Some(_), Some(_)) => {
                        let why = "what is verified came already, in an earlier request";
                        return Err(refusal(ResultReason::InvalidField, why));
                    }
                    (proof, before) => proof.or_else(|| before.clone()),
                };
                (stream.parameters.clone(), proof, None)
            }
        };
        let ends = matches!(piece.part, Part::Whole | Part::Last(_));
        let verifies = matches!(piece.what, Use::Verify | Use::VerifyMac);
        if ends && verifies && proof.is_none() {
            let why = "there is no Signature Data or MAC Data to verify";
            return Err(refusal(ResultReason::InvalidMessage, why));
        }
        Ok(Work {
            key,
            parameters,
            proof,
            begun,
            place,
        })
    }

    /// The call to the backend, and the answer: as `run_part` of the module
    /// `crypt`.
    fn proof_part(
        &self,
        call: &Call<'_>,
        piece: Piece<'_>,
        asked: &Asked,
        work: Work,
    ) -> Result<(Vec<Ttlv>, GoesOn), Refusal> {
        let Work {
            key: (label, key),
            parameters,
            proof,
            begun,
            place,
        } = work;
        let step = match (piece.part, &begun) {
            (Part::First, _) => Step::Begin,
            (Part::Next(_), Some((_, stream))) => Step::Continue(stream.backend.clone()),
            (Part::Last(_), Some((_, stream))) => Step::Finish(stream.backend.clone()),
            _ => Step::Whole,
        };
        let ends = matches!(step, Step::Whole | Step::Finish(_));
        let input = match asked.digested {
            true => ToSign::Digest(&asked.data),
            false => ToSign::Data(&asked.data),
        };

        let deadline = Instant::now() + self.settings.call_timeout;
        let asker = journal::Asked::of(call);
        let context = asker.context(deadline);
        let proven = proof.as_deref().filter(|_| ends);
        let answer = match &key {
            Key::Kept(key) if piece.what == Use::Mac => {
                let mut request = Mac::new(&parameters, &asked.data);
                request.step = step;
                let made = self.gate.call(deadline, |backend| {
                    backend.mac(&context, &label, key, &request)
                });
                made.map(|made| (made.mac.map(Done::Mac), made.stream))
            }
            Key::Kept(key) if piece.what == Use::VerifyMac => {
                let mut request = VerifyMac::new(&parameters, &asked.data, &[]);
                request.step = step;
                request.mac = proven;
                let verified = self.gate.call(deadline, |backend| {
                    backend.verify_mac(&context, &label, key, &request)
                });
                verified.map(|verified| (verified.valid.map(Done::Valid), verified.stream))
            }
            Key::Kept(key) => {
                let mut request = Sign::new(&parameters, input);
                request.step = step;
                let signed = self.gate.call(deadline, |backend| {
                    backend.sign(&context, &label, key, &request)
                });
                signed.map(|signed| (signed.signature.map(Done::Signature), signed.stream))
            }
            Key::Public(key) => {
                let mut request = Verify::new(key, &parameters, input, &[]);
                request.step = step;
                request.signature = proven;
                let verified = self
                    .gate
                    .call(deadline, |backend| backend.verify(&context, &request));
                verified.map(|verified| (verified.valid.map(Done::Valid), verified.stream))
            }
        };
        let name = begun.as_ref().map(|(name, _)| *name);
        let (done, backend) = answer
            .inspect_err(|error| self.heard(call.tenant, piece.id, error))
            .map_err(|error| not_done(call, piece, name.as_ref(), &error))?;

        let goes_on = match ends {
            true => None,
            false => {
                let mut stream = match begun {
                    Some((_, stream)) => stream,
                    None => Stream::new(call, &label, piece, parameters, None, place),
                };
                stream.proof = proof;
                stream.went_on(backend, piece.bytes)?;
                Some((name_of(name)?, stream))
            }
        };
        let correlation_value = goes_on.as_ref().map(|(name, _)| name.to_vec());
        let unique_identifier = Some(Identifier::Id(piece.id.0.clone()));
        let validity_indicator = match &done {
            Some(Done::Valid(true)) => Some(ValidityIndicator::Valid.into()),
            Some(Done::Valid(false)) => Some(ValidityIndicator::Invalid.into()),
            _ => None,
        };
        let payload = match piece.what {
            Use::Verify => SignatureVerifyResponse {
                unique_identifier,
                validity_indicator,
                correlation_value,
                ..SignatureVerifyResponse::default()
            }
            .encode(call.version),
            Use::VerifyMac => MacVerifyResponse {
                unique_identifier,
                validity_indicator,
                correlation_value,
                ..MacVerifyResponse::default()
            }
            .encode(call.version),
            Use::Mac => MacResponse {
                unique_identifier,
                mac_data: match done {
                    Some(Done::Mac(mac)) => Some(mac.to_vec()),
                    _ => None,
                },
                correlation_value,
                ..MacResponse::default()
            }
            .encode(call.version),
            _ => SignResponse {
                unique_identifier,
                signature_data: match done {
                    Some(Done::Signature(signature)) => Some(signature),
                    _ => None,
                },
                correlation_value,
                ..SignResponse::default()
            }
            .encode(call.version),
        };
        let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
        match call.fits(&payload) {
            true => Ok((payload, goes_on)),
            false => Err(too_large()),
        }
    }
}

/// What a client is told when the backend did not use the key.
fn not_done(
    call: &Call<'_>,
    piece: Piece<'_>,
    begun: Option<&Correlation>,
    error: &BackendError,
) -> Refusal {
    // The kind, and not the detail: a plugin that quoted the data in it
    // would write the data in the log.
    log::debug!(
        "request {}: the backend did not {:?} with {}: {:?}",
        call.correlation,
        piece.what,
        piece.id.0,
        error.kind
    );
    match (begun, error.kind) {
        // The parameters were good when the data began, so what is not is
        // the reference: the backend forgot the data before us.
        (Some(_), ErrorKind::BadParameters) => no_such_stream(),
        // As `settled_mac` says it.
        (_, ErrorKind::UnsupportedParameters)
            if matches!(piece.what, Use::Mac | Use::VerifyMac) =>
        {
            bad("the backend does not make this MAC with this key")
        }
        _ => backend_refusal(error, false),
    }
}

#[cfg(test)]
mod tests {
    use CryptographicAlgorithm as A;
    use DigitalSignatureAlgorithm as S;
    use HashingAlgorithm as H;
    use PaddingMethod as P;
    use ResultReason as R;

    use super::*;

    type Parameters = CryptographicParameters;

    fn key(algorithm: A, length: i32) -> Vec<Given> {
        vec![
            Given::CryptographicAlgorithm(algorithm.into()),
            Given::CryptographicLength(length),
        ]
    }

    /// The algorithm, the hash and the padding, by their names.
    fn told(algorithm: A, hash: H, padding: Option<P>) -> Parameters {
        Parameters {
            cryptographic_algorithm: Some(algorithm.into()),
            hashing_algorithm: Some(hash.into()),
            padding_method: padding.map(Into::into),
            ..Parameters::default()
        }
    }

    fn named(signature: S) -> Parameters {
        Parameters {
            digital_signature_algorithm: Some(signature.into()),
            ..Parameters::default()
        }
    }

    fn sign(said: &Parameters, key: &[Given]) -> Result<Parameters, R> {
        settled(said, key, true, true).map_err(|refused| refused.reason)
    }

    fn verify(said: &Parameters, key: &[Given]) -> Result<Parameters, R> {
        settled(said, key, false, true).map_err(|refused| refused.reason)
    }

    /// However a client writes it, a plugin is told it in one way.
    #[test]
    fn the_same_signature_is_told_in_one_way() {
        let (rsa, ec) = (key(A::Rsa, 2048), key(A::Ec, 256));
        let pkcs1 = told(A::Rsa, H::Sha256, Some(P::Pkcs1V1_5));
        let no_algorithm = |mut said: Parameters| {
            said.cryptographic_algorithm = None;
            said
        };
        let both = Parameters {
            digital_signature_algorithm: Some(S::Sha256WithRsaEncryption.into()),
            ..pkcs1.clone()
        };
        for said in [
            pkcs1.clone(),
            no_algorithm(pkcs1.clone()),
            named(S::Sha256WithRsaEncryption),
            both,
        ] {
            assert_eq!(sign(&said, &rsa), Ok(pkcs1.clone()), "{said:?}");
            assert_eq!(verify(&said, &rsa), Ok(pkcs1.clone()), "{said:?}");
        }

        let ecdsa = told(A::Ec, H::Sha384, None);
        for said in [
            ecdsa.clone(),
            no_algorithm(ecdsa.clone()),
            told(A::Ecdsa, H::Sha384, None),
            named(S::EcdsaWithSha384),
        ] {
            assert_eq!(sign(&said, &ec), Ok(ecdsa.clone()), "{said:?}");
        }
    }

    #[test]
    fn what_pss_does_not_say_is_written_to_sign_and_left_to_verify() {
        let rsa = key(A::Rsa, 2048);
        let pss = told(A::Rsa, H::Sha384, Some(P::Pss));
        let of = |mask: Option<H>, salt| Parameters {
            mask_generator: Some(MaskGenerator::Mgf1.into()),
            mask_generator_hashing_algorithm: mask.map(Into::into),
            salt_length: salt,
            ..pss.clone()
        };
        assert_eq!(sign(&pss, &rsa), Ok(of(Some(H::Sha384), Some(48))));
        assert_eq!(verify(&pss, &rsa), Ok(of(None, None)));
        let by_name = Parameters {
            hashing_algorithm: Some(H::Sha384.into()),
            ..named(S::RsassaPss)
        };
        assert_eq!(sign(&by_name, &rsa), Ok(of(Some(H::Sha384), Some(48))));
        // What is said is what is done.
        let said = of(Some(H::Sha256), Some(100));
        assert_eq!(sign(&said, &rsa), Ok(said.clone()));
        assert_eq!(verify(&said, &rsa), Ok(said.clone()));
        let other_field = Parameters {
            trailer_field: Some(2),
            ..pss.clone()
        };
        let refused = Err(R::UnsupportedCryptographicParameters);
        assert_eq!(sign(&other_field, &rsa), refused);
        // The mask is held to the same hashes, and to its one generator.
        assert_eq!(sign(&of(Some(H::Sha1), Some(20)), &rsa), refused);
        let other_mask = Parameters {
            mask_generator: Some(Enumerated::Unknown(99)),
            ..pss.clone()
        };
        assert_eq!(sign(&other_mask, &rsa), refused);
        assert_eq!(verify(&other_mask, &rsa), refused);
        // Without SHA-1, the backend is not left to try it for the mask.
        let of_the_data = settled(&pss, &rsa, false, false).ok();
        assert_eq!(of_the_data, Some(of(Some(H::Sha384), None)));

        // The longest salt is what the key leaves: 256 - 48 - 2 bytes, and
        // in a key of a bit more than whole bytes, none of the last one.
        let bad = Err(R::BadCryptographicParameters);
        let odd = key(A::Rsa, 2049);
        for key in [&rsa, &odd] {
            let longest = of(Some(H::Sha384), Some(206));
            assert_eq!(sign(&longest, key), Ok(longest.clone()));
            for salt in [207, i32::MAX, -1] {
                assert_eq!(sign(&of(Some(H::Sha384), Some(salt)), key), bad);
            }
            // To verify, a salt below nothing never reaches the backend:
            // OpenSSL has meanings of its own for -1, -2 and -3.
            for salt in [-1, -2, -3] {
                assert_eq!(verify(&of(Some(H::Sha384), Some(salt)), key), bad);
            }
        }
    }

    #[test]
    fn what_is_missing_or_contradicts_is_bad_and_what_is_weak_is_not_done() {
        let (rsa, ec) = (key(A::Rsa, 2048), key(A::Ec, 256));
        let ed25519 = key(A::Ed25519, 256);
        let pkcs1 = told(A::Rsa, H::Sha256, Some(P::Pkcs1V1_5));
        let bad = Err(R::BadCryptographicParameters);
        for (said, key) in [
            (Parameters::default(), &rsa),
            // No padding, no hash, and those of another key.
            (told(A::Rsa, H::Sha256, None), &rsa),
            (named(S::RsassaPss), &rsa),
            (pkcs1.clone(), &ec),
            (named(S::EcdsaWithSha256), &rsa),
            // It has no hash that anybody says.
            (told(A::Ed25519, H::Sha512, None), &ed25519),
            (
                Parameters {
                    hashing_algorithm: Some(H::Sha512.into()),
                    ..named(S::Sha256WithRsaEncryption)
                },
                &rsa,
            ),
            (
                Parameters {
                    padding_method: Some(P::Pss.into()),
                    ..named(S::Sha256WithRsaEncryption)
                },
                &rsa,
            ),
        ] {
            assert_eq!(sign(&said, key), bad, "{said:?}");
            assert_eq!(verify(&said, key), bad, "{said:?}");
        }

        let not_done = Err(R::UnsupportedCryptographicParameters);
        let with = |hash| told(A::Rsa, hash, Some(P::Pkcs1V1_5));
        for hash in [H::Md5, H::Ripemd160, H::Md2] {
            assert_eq!(sign(&with(hash), &rsa), not_done, "{hash:?}");
            assert_eq!(verify(&with(hash), &rsa), not_done, "{hash:?}");
        }
        assert_eq!(sign(&named(S::DsaWithSha256), &rsa), not_done);
        // The core refuses these itself, whatever its plugin would do.
        let oaep = told(A::Rsa, H::Sha256, Some(P::Oaep));
        for (said, key) in [
            (told(A::Dsa, H::Sha256, None), key(A::Dsa, 2048)),
            (told(A::Ed448, H::Sha512, None), key(A::Ed448, 456)),
            (oaep, rsa.clone()),
        ] {
            assert_eq!(sign(&said, &key), not_done, "{said:?}");
            assert_eq!(verify(&said, &key), not_done, "{said:?}");
        }
        // SHA-1 is only verified, and only where the setting has it.
        for said in [with(H::Sha1), named(S::Sha1WithRsaEncryption)] {
            assert_eq!(sign(&said, &rsa), not_done);
            assert_eq!(verify(&said, &rsa), Ok(with(H::Sha1)));
            assert!(settled(&said, &rsa, false, false).is_err());
        }
        // And so is a short key.
        let short = key(A::Rsa, 1024);
        assert_eq!(sign(&pkcs1, &short), not_done);
        assert_eq!(verify(&pkcs1, &short), Ok(pkcs1.clone()));
        // What KMIP 3.0 added, for other algorithms.
        for said in [
            Parameters {
                deterministic: Some(true),
                ..pkcs1.clone()
            },
            Parameters {
                context_string: Some(b"for".to_vec()),
                ..pkcs1.clone()
            },
            Parameters {
                random: Some(Secret::new(vec![0; 32])),
                ..pkcs1.clone()
            },
        ] {
            assert_eq!(sign(&said, &rsa), not_done);
        }
    }

    #[test]
    fn a_mac_is_named_by_the_parameters_or_by_its_key() {
        let mac = |named: A| Parameters {
            cryptographic_algorithm: Some(named.into()),
            ..Parameters::default()
        };
        let settled = |said: &Parameters, key: &[Given], makes| {
            settled_mac(said, key, makes, (false, 8)).map_err(|refused| refused.reason)
        };
        let (aes, hmac) = (key(A::Aes, 128), key(A::HmacSha256, 256));
        // MACs this server does not make: a key of one makes no other.
        let others = [A::HmacSha1, A::HmacMd5, A::Poly1305].map(|other| key(other, 256));
        let sha256 = Ok(mac(A::HmacSha256));
        let none = Parameters::default();
        let with_its_hash = Parameters {
            hashing_algorithm: Some(H::Sha256.into()),
            ..mac(A::HmacSha256)
        };
        for makes in [true, false] {
            for (said, key) in [
                (&mac(A::HmacSha256), &aes),
                (&mac(A::HmacSha256), &hmac),
                (&none, &hmac),
                (&with_its_hash, &aes),
            ] {
                assert_eq!(settled(said, key, makes), sha256, "{said:?}");
            }
            for key in &others {
                let bad = Err(R::BadCryptographicParameters);
                assert_eq!(settled(&mac(A::HmacSha256), key, makes), bad);
                assert_eq!(settled(&none, key, makes), bad);
            }
            // One name for every refusal (KMIP 2.1, tables 261 and 264).
            let with_another = Parameters {
                hashing_algorithm: Some(H::Sha512.into()),
                ..mac(A::HmacSha256)
            };
            let shorter = Parameters {
                tag_length: Some(16),
                ..mac(A::HmacSha256)
            };
            // The name of one MAC and the mode of another.
            let cmac = Parameters {
                block_cipher_mode: Some(BlockCipherMode::Cmac.into()),
                ..mac(A::HmacSha256)
            };
            for (said, key) in [
                (&none, &aes),
                (&shorter, &aes),
                (&cmac, &aes),
                (&mac(A::HmacSha1), &aes),
                (&mac(A::HmacMd5), &aes),
                (&mac(A::Aes), &aes),
                (&mac(A::HmacSha512), &hmac),
                (&with_another, &aes),
            ] {
                let bad = Err(R::BadCryptographicParameters);
                assert_eq!(settled(said, key, makes), bad, "{said:?}");
            }
        }
        // A short key makes none, and verifies.
        let short = key(A::HmacSha256, 104);
        assert!(settled(&none, &short, true).is_err());
        assert_eq!(settled(&none, &short, false), sha256);
    }

    #[test]
    fn a_mac_of_a_cipher_is_named_by_its_mode() {
        use BlockCipherMode as M;
        let of = |mode: M| Parameters {
            block_cipher_mode: Some(mode.into()),
            ..Parameters::default()
        };
        let named = |cipher: A, said: Parameters| Parameters {
            cryptographic_algorithm: Some(cipher.into()),
            ..said
        };
        let settled = |said: &Parameters, key: &[Given], cbc_mac| {
            settled_mac(said, key, true, (cbc_mac, 8)).map_err(|refused| refused.reason)
        };
        let (aes, des) = (key(A::Aes, 256), key(A::TripleDes, 168));
        let short = |said: Parameters, bytes| Parameters {
            tag_length: Some(bytes),
            ..said
        };
        let filled = |said: Parameters, padding: P| Parameters {
            padding_method: Some(padding.into()),
            ..said
        };
        let role = |said: Parameters, role: KeyRoleType| Parameters {
            key_role_type: Some(role.into()),
            ..said
        };
        // The cipher may be said or not, and the backend is always told it.
        for (key, cipher) in [(&aes, A::Aes), (&des, A::TripleDes)] {
            let cmac = named(cipher, of(M::Cmac));
            for said in [of(M::Cmac), cmac.clone(), filled(of(M::Cmac), P::None)] {
                assert_eq!(settled(&said, key, false), Ok(cmac.clone()), "{said:?}");
            }
            let short = short(cmac.clone(), 8);
            assert_eq!(settled(&short, key, false), Ok(short.clone()));
            // A CBC-MAC says how it is filled, whoever leaves it out.
            let plain = filled(named(cipher, of(M::CbcMac)), P::None);
            let zeros = filled(of(M::CbcMac), P::Zeros);
            assert_eq!(settled(&of(M::CbcMac), key, true), Ok(plain.clone()));
            assert_eq!(settled(&zeros, key, true), Ok(named(cipher, zeros.clone())));
            for named in [KeyRoleType::Mac16609, KeyRoleType::Mac97971] {
                assert_eq!(
                    settled(&role(of(M::CbcMac), named), key, true),
                    Ok(plain.clone())
                );
            }
        }
        // The other algorithms of ISO 9797-1: the backend is told which.
        for named_so in [KeyRoleType::Mac97972, KeyRoleType::Mac97975] {
            let asked = role(of(M::CbcMac), named_so);
            let told = filled(named(A::TripleDes, asked.clone()), P::None);
            assert_eq!(settled(&asked, &des, true), Ok(told));
        }
        // As short as the operator lets it.
        let four = short(of(M::Cmac), 4);
        assert!(settled_mac(&four, &des, true, (false, 4)).is_ok());
        assert!(settled_mac(&short(of(M::Cmac), 3), &des, true, (false, 4)).is_err());
        let sha256 = Parameters {
            hashing_algorithm: Some(H::Sha256.into()),
            ..of(M::Cmac)
        };
        for (said, key, cbc_mac) in [
            // Only where the operator lets it.
            (of(M::CbcMac), &aes, false),
            (of(M::Cbc), &aes, true),
            (named(A::TripleDes, of(M::Cmac)), &aes, true),
            (named(A::HmacSha256, of(M::Cmac)), &aes, true),
            (of(M::Cmac), &key(A::HmacSha256, 256), true),
            (of(M::Cmac), &key(A::ChaCha20, 256), true),
            (sha256, &aes, true),
            // Too short, and longer than a block.
            (short(of(M::Cmac), 7), &aes, true),
            (short(of(M::Cmac), 17), &aes, true),
            (short(of(M::Cmac), 9), &des, true),
            (filled(of(M::Cmac), P::Zeros), &aes, true),
            (filled(of(M::CbcMac), P::Pkcs5), &aes, true),
            // A role that is of no MAC.
            (role(of(M::CbcMac), KeyRoleType::Dek), &des, true),
            (role(of(M::CbcMac), KeyRoleType::Mac97973), &des, false),
            (role(of(M::Cmac), KeyRoleType::Mac16609), &des, true),
        ] {
            let refused = Err(R::BadCryptographicParameters);
            assert_eq!(settled(&said, key, cbc_mac), refused, "{said:?}");
        }
    }
}
