//! What an object is made of: *Register* brings it and *Get* gives it back
//! (KMIP 2.1, sections 6.1.43 and 6.1.19).
//!
//! An object is kept in two parts.
//!
//! - **What is secret goes to the plugin**, in the one format of its
//!   class: the bytes of a symmetric key, of a secret datum, of an opaque
//!   object; the PKCS#8 of a private key.
//! - **The rest stays in the catalogue**: the object as KMIP 2.1 writes
//!   it, without its secret. It is what [`Object::public`] holds, and here
//!   it is called the *shell*. A certificate, a request for one and a public key
//!   have nothing secret, and their shell is the whole of them; and so is that of a
//!   *PGP Key* whose text is seen to have none (the module [`pgp`]).
//!
//! *Get* opens the shell and pours the secret back in. So what a client
//! registered is what it gets, item by item: its *Key Format Type*, its
//! *Secret Data Type*, its *Opaque Data Type*.
//!
//! A key is given in the format it came in, "or any other format
//! conversion" the server has (KMIP 2.1, section 6.1.19):
//!
//! - a symmetric key as *Raw* or as *Transparent Symmetric Key*, which are
//!   the same bytes;
//! - a key of RSA, of DSA or on a curve, private or public, in any of the
//!   formats of its algorithm: the module [`keys`] has the table, and
//!   OpenSSL does the conversion.
//!
//! A private key is kept as the PKCS#8 OpenSSL writes of it, whatever it
//! came in, so what comes back is the same key and not always the same
//! bytes: [`brought`] says what is lost.

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::attributes::{
    CryptographicDomainParameters, Digest, X509CertificateIdentifier, X509CertificateIssuer,
    X509CertificateSubject,
};
use kmipkit::protocol::objects::{
    CertificateRequest, KeyBlock, KeyMaterial, KeyValue, KeyWrappingData, ManagedObject,
    SecretData, SplitKey,
};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CertificateRequestType, CertificateType, CryptographicAlgorithm, DigitalSignatureAlgorithm,
    Enumeration, HashingAlgorithm, KeyCompressionType, KeyFormatType, ObjectType, RecommendedCurve,
    ResultReason, SecretDataType, SplitKeyMethod, Tag,
};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Secret, Version};
use kmipkit_plugin::{KeyClass, KeyFacts, Material};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::stack::Stack;
use openssl::x509::{GeneralName, GeneralNameRef, X509, X509NameRef, X509Req};

use super::attributes::{KEPT_AS, is_public};
use super::catalogue_refusal;
use super::operations::refusal;
use super::split;
use crate::door::Call;

mod keys;
pub(super) mod ml_kem;
mod pgp;

pub use keys::APART;
pub(super) use keys::{
    MOST_DER, algorithm_of, bits_of, curve_for, curve_of, is_of_nobody, public_key_hash,
};

/// What a *Register* brings, taken apart.
pub(super) struct Brought {
    /// What it is.
    pub object_type: ObjectType,
    /// The object without what is secret, as the catalogue keeps it.
    pub shell: Vec<u8>,
    /// What is secret, for the plugin. `None`: nothing of the object is,
    /// and the catalogue keeps it whole.
    pub secret: Option<Material>,
    /// The key, if it came wrapped. Then nothing else is known of it, and `shell` is
    /// empty until the backend opens it.
    pub wrapped: Option<Vec<u8>>,
    /// The format it came in, if it is a key or a secret datum.
    pub format: Option<Enumerated<KeyFormatType>>,
    /// What the object says of itself: the attributes the server sets
    /// from it.
    pub said: Vec<Given>,
}

fn not_yet(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::FeatureNotSupported, why)
}

/// The *Digest* of an object (KMIP 2.1, section 4.21): SHA-256 of its
/// material in the format it has, which a key and a secret datum name.
fn digest(material: &[u8], format: Option<Enumerated<KeyFormatType>>) -> Given {
    digest_is(openssl::sha::sha256(material).to_vec(), format)
}

/// The *Digest* of the certificate whose DER has this SHA-256: what it is kept
/// with, and what the user it is a credential of is looked for by.
pub(super) fn certificate_digest(hash: Vec<u8>) -> Given {
    digest_is(hash, Some(KeyFormatType::X509.into()))
}

/// The *Digest* that has this SHA-256.
fn digest_is(hash: Vec<u8>, format: Option<Enumerated<KeyFormatType>>) -> Given {
    Given::Digest(Digest {
        hashing_algorithm: HashingAlgorithm::Sha256.into(),
        digest_value: Some(hash),
        key_format_type: format,
    })
}

/// An object as the catalogue keeps it: as KMIP 2.1 writes it, or as 3.0
/// does what 2.1 cannot write. The rule of the attributes
/// ([`KEPT_AS`]).
fn written(object: &ManagedObject) -> Result<Ttlv, Refusal> {
    object
        .encode(KEPT_AS)
        .or_else(|_| object.encode(Version::V3_0))
        .map_err(|error| refusal(ResultReason::InvalidField, error.to_string()))
}

fn shell_of(object: &ManagedObject) -> Result<Vec<u8>, Refusal> {
    ttlv::encode(&written(object)?).map_err(|_| catalogue_refusal("the server failed"))
}

/// The object a shell holds.
pub(super) fn opened(shell: &[u8]) -> Option<ManagedObject> {
    let item = ttlv::decode(shell).ok()?;
    ManagedObject::decode(&item, KEPT_AS)
        .or_else(|_| ManagedObject::decode(&item, Version::V3_0))
        .ok()
}

/// The first item with this tag in an item and all it holds.
fn find(item: &Ttlv, tag: Tag) -> Option<&Ttlv> {
    if item.tag.known() == Some(tag) {
        return Some(item);
    }
    match &item.value {
        Value::Structure(items) => items.iter().find_map(|item| find(item, tag)),
        _ => None,
    }
}

/// The *Key Material* of an object as the *Digest* reads it (KMIP 2.1,
/// section 4.21): its bytes if it is a Byte String; if it is a structure,
/// the structure in TTLV. Erased when it is dropped: it may be a key.
fn hashed(object: &ManagedObject) -> Result<Secret<Vec<u8>>, Refusal> {
    let failed = || catalogue_refusal("the server failed");
    let whole = written(object)?;
    let material = find(&whole, Tag::KeyMaterial).ok_or_else(failed)?;
    match &material.value {
        Value::ByteString(bytes) => Ok(Secret::new(bytes.clone())),
        _ => ttlv::encode(material)
            .map(Secret::new)
            .map_err(|_| failed()),
    }
}

fn is_wrapped(block: &KeyBlock) -> bool {
    block.key_wrapping_data.is_some() || matches!(block.key_value, Some(KeyValue::Wrapped(_)))
}

/// A part of a key, which comes wrapped or not at all: no part is ever here.
fn part_come(part: &SplitKey) -> Result<Brought, Refusal> {
    let parts = part.split_key_parts;
    split::may_be(
        part.split_key_method,
        (parts, part.split_key_threshold),
        part.prime_field_size.is_some(),
    )?;
    if !(1..=parts).contains(&part.key_part_identifier) {
        let why = "the Key Part Identifier is from 1 to the Split Key Parts";
        return Err(refusal(ResultReason::InvalidField, why));
    }
    let block = &part.key_block;
    let Some(KeyValue::Wrapped(bytes)) = &block.key_value else {
        return Err(not_yet("a part of a key comes wrapped, in a key block"));
    };
    if block.key_format_type != KeyFormatType::Raw {
        return Err(format_not_taken(block, "a wrapped part of a key"));
    }
    let mut said = said_by(block);
    said.extend(split::of_a_part(part.key_part_identifier, parts));
    Ok(Brought {
        object_type: ObjectType::SplitKey,
        shell: Vec::new(),
        secret: None,
        wrapped: Some(bytes.to_vec()),
        format: Some(block.key_format_type),
        said,
    })
}

/// The shell of a part of a key: which one it is, of how many.
pub(super) fn shell_of_a_part(
    (number, parts): (i32, i32),
    algorithm: Enumerated<CryptographicAlgorithm>,
    bits: i32,
) -> Option<Vec<u8>> {
    let part = SplitKey {
        split_key_parts: parts,
        key_part_identifier: number,
        split_key_threshold: parts,
        split_key_method: SplitKeyMethod::Xor.into(),
        prime_field_size: None,
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw.into(),
            key_compression_type: None,
            key_value: None,
            cryptographic_algorithm: Some(algorithm),
            cryptographic_length: Some(bits),
            key_wrapping_data: None,
        },
    };
    shell_of(&ManagedObject::SplitKey(part)).ok()
}

/// A key that came wrapped: all that is known of it before it is opened is what is said
/// beside it. `None`: the object is not one that this server unwraps.
fn come_wrapped(object: &ManagedObject) -> Result<Option<Brought>, Refusal> {
    if let ManagedObject::SplitKey(part) = object {
        return part_come(part).map(Some);
    }
    let (ManagedObject::SymmetricKey(block) | ManagedObject::PrivateKey(block)) = object else {
        return Ok(None);
    };
    if !is_wrapped(block) {
        return Ok(None);
    }
    let Some(KeyValue::Wrapped(bytes)) = &block.key_value else {
        let why = "a key with Key Wrapping Data has a Key Value of bytes";
        return Err(refusal(ResultReason::InvalidField, why));
    };
    let is_symmetric = matches!(object, ManagedObject::SymmetricKey(_));
    if is_symmetric && block.key_format_type != KeyFormatType::Raw {
        return Err(format_not_taken(block, "a wrapped symmetric key"));
    }
    Ok(Some(Brought {
        object_type: object.object_type(),
        shell: Vec::new(),
        secret: None,
        // Whoever sends it, or listens, has no more than this.
        wrapped: Some(bytes.to_vec()),
        format: Some(block.key_format_type),
        said: said_by(block),
    }))
}

/// The object of a shell, with its key wrapped.
pub(super) fn wrapped(
    shell: Option<&[u8]>,
    bytes: Vec<u8>,
    data: KeyWrappingData,
) -> Result<ManagedObject, Refusal> {
    let failed = || catalogue_refusal("the catalogue does not have the form of this object");
    let mut object = shell.and_then(opened).ok_or_else(failed)?;
    let block = match &mut object {
        ManagedObject::SymmetricKey(block) => {
            // What is wrapped is its bytes, whatever it was registered in.
            block.key_format_type = KeyFormatType::Raw.into();
            block
        }
        ManagedObject::PrivateKey(block) => block,
        ManagedObject::SplitKey(part) => &mut part.key_block,
        _ => return Err(failed()),
    };
    block.key_value = Some(KeyValue::Wrapped(Secret::new(bytes)));
    block.key_wrapping_data = Some(data);
    Ok(object)
}

/// The material of a key block that came in the clear and alone.
fn plain(block: &KeyBlock) -> Result<&KeyMaterial, Refusal> {
    match &block.key_value {
        // Those that may come wrapped have been taken apart ([`come_wrapped`]).
        Some(KeyValue::Wrapped(_)) => Err(not_yet("of the keys, a symmetric one comes wrapped")),
        _ if block.key_wrapping_data.is_some() => {
            let why = "a key with Key Wrapping Data has a Key Value of bytes";
            Err(refusal(ResultReason::InvalidField, why))
        }
        Some(KeyValue::Plain {
            key_material,
            attributes,
        }) if attributes.is_empty() => Ok(key_material),
        // shortcut: the attributes inside a Key Value are not read, so
        // they are not taken: a client gives them in the request. Read
        // them when a client that cannot is met.
        Some(KeyValue::Plain { .. }) => Err(not_yet(
            "this server does not read the attributes inside a Key Value: give them in the request",
        )),
        None => {
            let why = "the Key Block has no Key Value";
            Err(refusal(ResultReason::InvalidField, why))
        }
    }
}

/// The private key of a key block, read and checked.
fn private_key_in(block: &KeyBlock) -> Result<PKey<Private>, Refusal> {
    let format = block.key_format_type;
    match (format.known(), plain(block)?) {
        (Some(KeyFormatType::SeedPrivateKey), KeyMaterial::SeedPrivateKey { seed, key }) => {
            let read = ml_kem::from_seed_or_key(
                block.cryptographic_algorithm,
                seed.as_ref().map(|seed| seed.as_slice()),
                key.as_ref().map(|key| key.as_slice()),
            )?;
            read.ok_or_else(|| {
                keys::not_a_key(
                    "a Seed Private Key: a Seed of 64 bytes, a Key of the size of its algorithm, \
                     or both of the same key",
                )
            })
        }
        (_, material) => keys::private_key(format, material),
    }
}

/// The public key of a key block, read and checked. `None`: it is public, and
/// this server does not read it.
fn public_key_in(block: &KeyBlock) -> Result<Option<PKey<Public>>, Refusal> {
    let format = block.key_format_type;
    match (format.known(), plain(block)?) {
        (Some(KeyFormatType::Raw), KeyMaterial::Bytes(bytes)) => {
            let set = ml_kem::named_by_the_block(block.cryptographic_algorithm)?;
            let key = set.public_key(bytes);
            let failed = || keys::not_a_key("a public key of its algorithm");
            key.map(Some).ok_or_else(failed)
        }
        (_, material) => keys::public_key(format, material),
    }
}

fn format_not_taken(block: &KeyBlock, what: &str) -> Refusal {
    keys::not_taken(block.key_format_type, what)
}

/// The secret bytes of a key block, for the plugin.
fn secret(block: &KeyBlock, what: &str) -> Result<Secret<Vec<u8>>, Refusal> {
    match (block.key_format_type.known(), plain(block)?) {
        (Some(KeyFormatType::Raw | KeyFormatType::Opaque), KeyMaterial::Bytes(bytes)) => {
            Ok(bytes.clone())
        }
        (
            Some(KeyFormatType::TransparentSymmetricKey),
            KeyMaterial::TransparentSymmetricKey { key },
        ) => Ok(key.clone()),
        _ => Err(format_not_taken(block, what)),
    }
}

/// What a key block says of its key.
fn said_by(block: &KeyBlock) -> Vec<Given> {
    let mut said = vec![Given::KeyFormatType(block.key_format_type)];
    said.extend(
        block
            .cryptographic_algorithm
            .map(Given::CryptographicAlgorithm),
    );
    said.extend(block.cryptographic_length.map(Given::CryptographicLength));
    said
}

/// The mark of a key by its public half.
fn marked<T: openssl::pkey::HasPublic>(key: &openssl::pkey::PKeyRef<T>) -> Option<Given> {
    keys::public_key_hash(key).map(|hash| super::attributes::of_public_key(&hash))
}

/// The marks of a public key or of a certificate that the catalogue keeps, by what it is: the first
/// is that of its key.
pub(super) fn marks_of(object: &crate::store::Object) -> Vec<Given> {
    let whole = object.public.as_deref().and_then(opened);
    let brought = whole.and_then(|whole| brought(&whole).ok());
    let said = brought.map(|brought| brought.said).unwrap_or_default();
    let Some(mark) = super::attributes::public_key_mark(&said) else {
        return Vec::new();
    };
    let mut marks = vec![mark.clone()];
    // The same hash, in one that this server signed.
    let was_signed_here =
        |row: &crate::store::Attribute| row.name == super::attributes::SIGNED_KEY_HASH_ROW;
    if object.attributes.iter().any(was_signed_here) {
        marks.extend(super::attributes::hash_of(mark).map(super::attributes::signed_key_text));
    }
    marks
}

/// The mark of a certificate that this server signed, for its issuer and serial number.
pub(super) fn signed_here(der: &[u8]) -> Option<Given> {
    let said = said_by_certificate(der).ok()?;
    let said = said.iter().find_map(|given| match given {
        Given::X509CertificateIdentifier(id) => Some(id),
        _ => None,
    });
    said.map(super::attributes::signed_here)
}

/// The same of a private key that is in the backend, which says its public half.
pub(super) fn marked_by_its_facts(facts: &KeyFacts) -> Option<Given> {
    let key = facts.public_key.as_deref()?;
    marked(&*keys::made_public_key(key)?)
}

/// The attribute that says the curve of a key (KMIP 2.1, section 4.14).
pub(super) fn on_curve(curve: RecommendedCurve) -> Given {
    Given::CryptographicDomainParameters(CryptographicDomainParameters::curve(curve))
}

/// The same key block, without its key: nothing of the key is copied.
fn emptied(block: &KeyBlock) -> KeyBlock {
    KeyBlock {
        key_format_type: block.key_format_type,
        key_compression_type: block.key_compression_type,
        key_value: None,
        cryptographic_algorithm: block.cryptographic_algorithm,
        cryptographic_length: block.cryptographic_length,
        key_wrapping_data: block.key_wrapping_data.clone(),
    }
}

/// What is left of a shell when its object is destroyed: its form, without the
/// public key or the certificate that was whole in it.
pub(super) fn emptied_shell(shell: &[u8]) -> Option<Vec<u8>> {
    let mut object = opened(shell)?;
    match &mut object {
        ManagedObject::PublicKey(block) => *block = emptied(block),
        ManagedObject::Certificate(certificate) => certificate.certificate_value = Vec::new(),
        ManagedObject::CertificateRequest(request) => {
            request.certificate_request_value = Vec::new();
        }
        ManagedObject::PgpKey(key) => key.key_block = emptied(&key.key_block),
        _ => {}
    }
    shell_of(&object).ok()
}

/// The same key block, with its key in this format.
fn filled(
    block: &KeyBlock,
    format: Enumerated<KeyFormatType>,
    key_material: KeyMaterial,
) -> KeyBlock {
    KeyBlock {
        key_format_type: format,
        key_value: Some(KeyValue::Plain {
            key_material,
            attributes: Vec::new(),
        }),
        ..emptied(block)
    }
}

/// The algorithm of a key by the name a client gives it. ECDSA is what a key
/// on a curve does when it signs, and the key is of EC.
pub(super) fn of_a_key(
    named: Enumerated<CryptographicAlgorithm>,
) -> Enumerated<CryptographicAlgorithm> {
    match named == CryptographicAlgorithm::Ecdsa {
        true => CryptographicAlgorithm::Ec.into(),
        false => named,
    }
}

/// What a key block says of its key is what the key is, or the request is
/// refused: the *Cryptographic Algorithm* and the *Cryptographic Length*
/// are of the key (KMIP 2.1, section 3.1: "of the key contained in the
/// Key Value field"), and the attributes of those names are set by the
/// server (sections 4.13 and 4.15), which reads them in the key.
fn agrees(block: &KeyBlock, algorithm: CryptographicAlgorithm, bits: i32) -> Result<(), Refusal> {
    let algorithm = block
        .cryptographic_algorithm
        .is_none_or(|said| of_a_key(said) == algorithm);
    let length = block.cryptographic_length.is_none_or(|said| said == bits);
    match algorithm && length {
        true => Ok(()),
        false => {
            let why = "the Key Block says another algorithm or another length than its key has";
            Err(refusal(ResultReason::InvalidField, why))
        }
    }
}

/// The digests of a key the server reads (KMIP 2.1, sections 4.21 and
/// 4.26): the one of "the default KMIP Key Format Type for that type of
/// key and the algorithm", and the one of the format it came in if that
/// is another. `of` is the key in a format, as *Get* gives it.
fn digests(
    of: impl Fn(Enumerated<KeyFormatType>) -> Result<ManagedObject, Refusal>,
    came: Enumerated<KeyFormatType>,
    default: Enumerated<KeyFormatType>,
) -> Result<Vec<Given>, Refusal> {
    let one = |format| Ok::<_, Refusal>(digest(&hashed(&of(format)?)?, Some(format)));
    let mut said = vec![one(default)?];
    if came != default {
        said.push(one(came)?);
    }
    Ok(said)
}

/// Takes apart the object of a *Register*: what is secret, for the
/// plugin; the rest, for the catalogue; and the attributes the object
/// itself gives.
///
/// A private key is read by OpenSSL and checked ([`keys::private_key`]),
/// and what the plugin is given is the PKCS#8 OpenSSL writes of it. What
/// that does not keep:
///
/// - the attributes of a *PKCS#8*, and the public key of its second
///   version (RFC 5958);
/// - the bytes of an encoding that is not DER, and whatever follows the
///   key in its Byte String;
/// - which numbers a *Transparent RSA Private Key* came with: it comes
///   back with its eight.
///
/// So its *Digest* is of the key as *Get* gives it, in each format, and
/// not of the bytes that came.
pub(super) fn brought(object: &ManagedObject) -> Result<Brought, Refusal> {
    if let Some(wrapped) = come_wrapped(object)? {
        return Ok(wrapped);
    }
    let mut said;
    let (secret, shell, format) = match object {
        ManagedObject::SymmetricKey(block) => {
            let format = block.key_format_type;
            if format.known() == Some(KeyFormatType::Opaque) {
                return Err(format_not_taken(block, "a symmetric key"));
            }
            let bytes = secret(block, "a symmetric key")?;
            said = said_by(block);
            // Section 4.21: always the one of the default format, which
            // for a symmetric key is Raw (section 4.26), and the one of
            // the format it has.
            said.push(digest(&bytes, Some(KeyFormatType::Raw.into())));
            if format.known() != Some(KeyFormatType::Raw) {
                said.push(digest(&hashed(object)?, Some(format)));
            }
            let shell = ManagedObject::SymmetricKey(emptied(block));
            let secret = Material::clear(KeyClass::Symmetric, bytes);
            (Some(secret), shell, Some(format))
        }
        ManagedObject::SecretData(datum) => {
            let block = &datum.key_block;
            let format = block.key_format_type;
            if format.known() == Some(KeyFormatType::TransparentSymmetricKey) {
                return Err(format_not_taken(block, "a secret datum"));
            }
            let bytes = secret(block, "a secret datum")?;
            // Its algorithm and its length are not attributes: section
            // 6.1.43, "does not apply to Secret Data".
            said = vec![Given::KeyFormatType(format), digest(&bytes, Some(format))];
            let mut shell = datum.clone();
            shell.key_block = emptied(block);
            let secret = Material::clear(KeyClass::SecretData, bytes);
            (Some(secret), ManagedObject::SecretData(shell), Some(format))
        }
        ManagedObject::OpaqueObject(opaque) => {
            let bytes = opaque.opaque_data_value.clone();
            said = vec![
                Given::OpaqueDataType(opaque.opaque_data_type),
                // Section 4.26: the format of an opaque object.
                Given::KeyFormatType(KeyFormatType::Opaque.into()),
                digest(&bytes, None),
            ];
            let mut shell = opaque.clone();
            shell.opaque_data_value = Secret::new(Vec::new());
            let secret = Material::clear(KeyClass::Opaque, bytes);
            (Some(secret), ManagedObject::OpaqueObject(shell), None)
        }
        ManagedObject::PublicKey(block) => {
            // The catalogue keeps it in the clear, so what cannot be seen
            // to be public is not taken: PKCS#1 is also the format of a
            // private key.
            let format = block.key_format_type;
            let key = public_key_in(block)?;
            // What the key is, whether its Key Block says it or not.
            let mut says = emptied(block);
            let mut default = format;
            if let Some(key) = &key {
                let failed = || catalogue_refusal("the server failed");
                let algorithm = keys::algorithm_of(key).ok_or_else(failed)?;
                agrees(block, algorithm, keys::bits_of(key))?;
                says.cryptographic_algorithm = Some(algorithm.into());
                says.cryptographic_length = Some(keys::bits_of(key));
                let formats = keys::formats(algorithm, false);
                default = (*formats.first().ok_or_else(failed)?).into();
            }
            said = said_by(&says);
            said.extend(
                key.as_ref()
                    .and_then(|key| keys::curve_of(key))
                    .map(on_curve),
            );
            said.extend(key.as_ref().and_then(|key| marked(key)));
            // As it came, in its own format; as OpenSSL writes it, in
            // another.
            let in_format = |asked: Enumerated<KeyFormatType>| match &key {
                _ if asked == format => Ok(object.clone()),
                Some(key) => {
                    let material = keys::public_material(key, asked)?;
                    Ok(ManagedObject::PublicKey(filled(block, asked, material)))
                }
                None => Err(keys::not_given(asked)),
            };
            said.extend(digests(in_format, format, default)?);
            (None, object.clone(), Some(format))
        }
        ManagedObject::Certificate(certificate) => {
            if certificate.certificate_type.known() != Some(CertificateType::X509) {
                return Err(not_yet("this server registers X.509 certificates alone"));
            }
            said = said_by_certificate(&certificate.certificate_value)?;
            said.push(Given::CertificateType(certificate.certificate_type));
            let hash = openssl::sha::sha256(&certificate.certificate_value);
            said.push(certificate_digest(hash.to_vec()));
            (None, object.clone(), None)
        }
        ManagedObject::CertificateRequest(request) => {
            said = said_by_request(request)?;
            said.push(digest(
                &request.certificate_request_value,
                Some(KeyFormatType::Pkcs10.into()),
            ));
            (None, object.clone(), None)
        }
        ManagedObject::PgpKey(key) => {
            // It is kept as it came. Its algorithm and its length are the client's
            // word: the text is not read for them.
            let block = &key.key_block;
            let format = block.key_format_type;
            if format.known() != Some(KeyFormatType::Raw) {
                return Err(format_not_taken(block, "a PGP key"));
            }
            let bytes = secret(block, "a PGP key")?;
            said = said_by(block);
            said.push(digest(&bytes, Some(format)));
            if pgp::is_public(&bytes) {
                (None, object.clone(), Some(format))
            } else {
                let mut shell = key.clone();
                shell.key_block = emptied(block);
                // The contract has no class for it: bytes that the backend does not
                // read.
                let secret = Material::clear(KeyClass::Opaque, bytes);
                (Some(secret), ManagedObject::PgpKey(shell), Some(format))
            }
        }
        ManagedObject::PrivateKey(block) => {
            let format = block.key_format_type;
            let key = private_key_in(block)?;
            let failed = || catalogue_refusal("the server failed");
            let algorithm = keys::algorithm_of(&key).ok_or_else(failed)?;
            let bits = keys::private_bits_of(&key);
            agrees(block, algorithm, bits)?;
            // The shell says what the key is, whether its Key Block did
            // or the attributes of the request.
            let mut shell = emptied(block);
            shell.cryptographic_algorithm = Some(algorithm.into());
            shell.cryptographic_length = Some(bits);
            said = said_by(&shell);
            said.extend(keys::curve_of(&key).map(on_curve));
            said.extend(marked(&key));
            let in_format = |asked: Enumerated<KeyFormatType>| {
                let material = keys::private_material(&key, asked)?;
                Ok(ManagedObject::PrivateKey(filled(&shell, asked, material)))
            };
            let default = keys::formats(algorithm, true).first().ok_or_else(failed)?;
            said.extend(digests(in_format, format, (*default).into())?);
            let secret = Material::clear(KeyClass::Private, keys::pkcs8(&key)?);
            (Some(secret), ManagedObject::PrivateKey(shell), Some(format))
        }
        _ => return Err(not_yet("this server does not register this type of object")),
    };
    Ok(Brought {
        object_type: object.object_type(),
        shell: shell_of(&shell)?,
        secret,
        wrapped: None,
        format,
        said,
    })
}

/// What a certificate request says of itself: who it is of, and its key. KMIP 3.0
/// says it in the attributes of the subject (section 4.6), and before it only a
/// certificate had them ([`attributes::all`](super::attributes::all)).
///
/// CRMF is not taken: it may have the private key inside (RFC 4211, section 6.4),
/// and nobody here would see it. For the same, nothing goes with a PKCS#10.
fn said_by_request(request: &CertificateRequest) -> Result<Vec<Given>, Refusal> {
    let value = &request.certificate_request_value;
    let read = match request.certificate_request_type.known() {
        Some(CertificateRequestType::Pkcs10) => {
            let read = X509Req::from_der(value).ok();
            read.filter(|read| read.to_der().is_ok_and(|der| der == *value))
        }
        Some(CertificateRequestType::Pem) => {
            let text = std::str::from_utf8(value).unwrap_or_default().trim();
            let alone = text.starts_with("-----BEGIN ")
                && text.ends_with("-----")
                && text.matches("-----BEGIN ").count() == 1;
            X509Req::from_pem(value).ok().filter(|_| alone)
        }
        _ => {
            return Err(not_yet(
                "this server keeps certificate requests of PKCS#10 alone",
            ));
        }
    };
    let _ = openssl::error::ErrorStack::get();
    let read = read.ok_or_else(|| {
        let why = "the Certificate Request Value is not a request of PKCS#10, and nothing else";
        refusal(ResultReason::InvalidField, why)
    })?;
    let failed = |_| catalogue_refusal("the server failed");
    let mut said = vec![Given::KeyFormatType(KeyFormatType::Pkcs10.into())];
    said.extend(parts_of(read.subject_name(), true));
    if let Ok(key) = read.public_key() {
        said.extend(said_by_key(&key));
    }
    // shortcut: the alternative names it asks for are not said: the crate `openssl`
    // reads them of a certificate alone; when somebody searches for one.
    said.push(Given::X509CertificateSubject(X509CertificateSubject {
        subject_distinguished_name: read.subject_name().to_der().map_err(failed)?,
        subject_alternative_names: Vec::new(),
    }));
    let _ = openssl::error::ErrorStack::get();
    Ok(said)
}

/// The parts of a name the certificate attributes have (KMIP 2.1,
/// section 4.6), for the subject and for the issuer.
type Part = (Nid, fn(String) -> Given, fn(String) -> Given);
const PARTS: [Part; 12] = [
    (
        Nid::COMMONNAME,
        Given::CertificateSubjectCn,
        Given::CertificateIssuerCn,
    ),
    (
        Nid::ORGANIZATIONNAME,
        Given::CertificateSubjectO,
        Given::CertificateIssuerO,
    ),
    (
        Nid::ORGANIZATIONALUNITNAME,
        Given::CertificateSubjectOu,
        Given::CertificateIssuerOu,
    ),
    (
        Nid::PKCS9_EMAILADDRESS,
        Given::CertificateSubjectEmail,
        Given::CertificateIssuerEmail,
    ),
    (
        Nid::COUNTRYNAME,
        Given::CertificateSubjectC,
        Given::CertificateIssuerC,
    ),
    (
        Nid::STATEORPROVINCENAME,
        Given::CertificateSubjectSt,
        Given::CertificateIssuerSt,
    ),
    (
        Nid::LOCALITYNAME,
        Given::CertificateSubjectL,
        Given::CertificateIssuerL,
    ),
    (
        Nid::USERID,
        Given::CertificateSubjectUid,
        Given::CertificateIssuerUid,
    ),
    (
        Nid::SERIALNUMBER,
        Given::CertificateSubjectSerialNumber,
        Given::CertificateIssuerSerialNumber,
    ),
    (
        Nid::TITLE,
        Given::CertificateSubjectTitle,
        Given::CertificateIssuerTitle,
    ),
    (
        Nid::DOMAINCOMPONENT,
        Given::CertificateSubjectDc,
        Given::CertificateIssuerDc,
    ),
    (
        Nid::DNQUALIFIER,
        Given::CertificateSubjectDnQualifier,
        Given::CertificateIssuerDnQualifier,
    ),
];

/// The parts of the name of a subject, or of an issuer.
fn parts_of(name: &X509NameRef, of_the_subject: bool) -> Vec<Given> {
    let mut said = Vec::new();
    for (nid, subject, issuer) in PARTS {
        let make = if of_the_subject { subject } else { issuer };
        let texts = name
            .entries_by_nid(nid)
            .filter_map(|entry| entry.data().to_string().ok());
        said.extend(texts.map(make));
    }
    said
}

/// The algorithm a certificate is signed with (KMIP 2.1, section 4.22).
fn signed_with(nid: Nid) -> Option<DigitalSignatureAlgorithm> {
    use DigitalSignatureAlgorithm as Signed;
    Some(match nid {
        Nid::MD2WITHRSAENCRYPTION => Signed::Md2WithRsaEncryption,
        Nid::MD5WITHRSAENCRYPTION => Signed::Md5WithRsaEncryption,
        Nid::SHA1WITHRSAENCRYPTION => Signed::Sha1WithRsaEncryption,
        Nid::SHA224WITHRSAENCRYPTION => Signed::Sha224WithRsaEncryption,
        Nid::SHA256WITHRSAENCRYPTION => Signed::Sha256WithRsaEncryption,
        Nid::SHA384WITHRSAENCRYPTION => Signed::Sha384WithRsaEncryption,
        Nid::SHA512WITHRSAENCRYPTION => Signed::Sha512WithRsaEncryption,
        Nid::RSASSAPSS => Signed::RsassaPss,
        Nid::DSAWITHSHA1 => Signed::DsaWithSha1,
        Nid::DSA_WITH_SHA224 => Signed::DsaWithSha224,
        Nid::DSA_WITH_SHA256 => Signed::DsaWithSha256,
        Nid::ECDSA_WITH_SHA1 => Signed::EcdsaWithSha1,
        Nid::ECDSA_WITH_SHA224 => Signed::EcdsaWithSha224,
        Nid::ECDSA_WITH_SHA256 => Signed::EcdsaWithSha256,
        Nid::ECDSA_WITH_SHA384 => Signed::EcdsaWithSha384,
        Nid::ECDSA_WITH_SHA512 => Signed::EcdsaWithSha512,
        _ => return None,
    })
}

/// The alternative names of a certificate, each with the bytes of its value:
/// a text, or an address.
///
/// shortcut: a name of another kind is left out, as OpenSSL does not give it
/// here; write its DER when somebody searches for one.
fn alternative(names: Option<Stack<GeneralName>>) -> Vec<Vec<u8>> {
    let value = |name: &GeneralNameRef| {
        let text = name.email().or(name.dnsname()).or(name.uri());
        text.map(str::as_bytes)
            .or(name.ipaddress())
            .map(<[u8]>::to_vec)
    };
    names.iter().flatten().filter_map(value).collect()
}

/// The first element of some DER: its contents, and what follows it.
pub(super) fn element(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (first, after) = (*der.get(1)?, der.get(2..)?);
    let (length, after) = match usize::from(first) {
        short @ 0..=0x7F => (short, after),
        // Bytes that say the length.
        long @ 0x81..=0x84 => {
            let (length, after) = after.split_at_checked(long - 0x80)?;
            let add = |length, byte: &u8| length << 8 | usize::from(*byte);
            (length.iter().fold(0, add), after)
        }
        // A length that is not said, or a certificate of 4 GiB.
        _ => return None,
    };
    after.split_at_checked(length)
}

/// The *Serial Number* field of a certificate, the DER of a number, tag and
/// length too, as the test cases TC-IMPEXP-5 and TC-CERTATTR-1 have it
/// (RFC 5280, section 4.1).
fn serial_number(certificate: &[u8]) -> Option<&[u8]> {
    let (certificate, _) = element(certificate)?;
    let (mut fields, _) = element(certificate)?;
    // The version comes first, if it is said.
    if fields.first() == Some(&0xA0) {
        (_, fields) = element(fields)?;
    }
    let (_, after) = element(fields)?;
    (fields.first() == Some(&0x02)).then(|| &fields[..fields.len() - after.len()])
}

/// What a public key says of itself in the attributes of its certificate, if it is
/// of an algorithm this server knows.
pub(super) fn said_by_key(key: &PKey<Public>) -> Vec<Given> {
    let algorithm = keys::algorithm_of(key).map(|algorithm| {
        [
            Given::CryptographicAlgorithm(algorithm.into()),
            Given::CryptographicLength(keys::bits_of(key)),
        ]
    });
    algorithm.into_iter().flatten().collect()
}

/// What an X.509 certificate says of itself: the attributes of sections
/// 4.6, 4.8, 4.15, 4.17, 4.22, 4.26 and 4.61 to 4.63 of KMIP 2.1. A part of
/// a name that is not text is left out, and so is the algorithm of a public
/// key this server does not know.
fn said_by_certificate(der: &[u8]) -> Result<Vec<Given>, Refusal> {
    let certificate = X509::from_der(der).map_err(|_| {
        let why = "the Certificate Value is not an X.509 certificate";
        refusal(ResultReason::InvalidField, why)
    })?;
    let mut said = vec![
        Given::KeyFormatType(KeyFormatType::X509.into()),
        Given::CertificateLength(i32::try_from(der.len()).unwrap_or(i32::MAX)),
    ];
    let signed = certificate.signature_algorithm().object().nid();
    said.extend(signed_with(signed).map(|signed| Given::DigitalSignatureAlgorithm(signed.into())));
    said.extend(parts_of(certificate.subject_name(), true));
    said.extend(parts_of(certificate.issuer_name(), false));
    if let Ok(key) = certificate.public_key() {
        if is_of_nobody(&key) {
            let why = "the public key of the certificate is a point of small order, for which \
                       anybody signs";
            return Err(refusal(ResultReason::InvalidField, why));
        }
        said.extend(said_by_key(&key));
        said.extend(marked(&key));
    }
    let failed = |_| catalogue_refusal("the server failed");
    let issuer = certificate.issuer_name().to_der().map_err(failed)?;
    let serial = serial_number(der).ok_or_else(|| {
        let why = "the Certificate Value is not an X.509 certificate in DER";
        refusal(ResultReason::InvalidField, why)
    })?;
    said.push(Given::X509CertificateIdentifier(
        X509CertificateIdentifier {
            issuer_distinguished_name: issuer.clone(),
            certificate_serial_number: serial.to_vec(),
        },
    ));
    said.push(Given::X509CertificateIssuer(X509CertificateIssuer {
        issuer_distinguished_name: issuer,
        issuer_alternative_names: alternative(certificate.issuer_alt_names()),
    }));
    said.push(Given::X509CertificateSubject(X509CertificateSubject {
        subject_distinguished_name: certificate.subject_name().to_der().map_err(failed)?,
        subject_alternative_names: alternative(certificate.subject_alt_names()),
    }));
    Ok(said)
}

/// The shell of a key the server made, symmetric or private, and its
/// format, the default of its algorithm (KMIP 2.1, section 4.26, table
/// 81): *Create* and *Create Key Pair* keep what *Register* would, so that
/// *Get* reads one form.
pub(super) fn shell_of_a_new_key(
    class: KeyClass,
    algorithm: Enumerated<CryptographicAlgorithm>,
    bits: i32,
) -> Option<(Vec<u8>, KeyFormatType)> {
    let (format, object): (_, fn(KeyBlock) -> ManagedObject) = match class {
        KeyClass::Private => {
            let formats = keys::formats(algorithm.known()?, true);
            (*formats.first()?, ManagedObject::PrivateKey)
        }
        _ => (KeyFormatType::Raw, ManagedObject::SymmetricKey),
    };
    let block = KeyBlock {
        key_format_type: format.into(),
        key_compression_type: None,
        key_value: None,
        cryptographic_algorithm: Some(algorithm),
        cryptographic_length: Some(bits),
        key_wrapping_data: None,
    };
    Some((shell_of(&object(block)).ok()?, format))
}

/// The shell of a secret that is shared: a *Seed*, which is what a
/// *Secret Data* is that keys are derived from, in the format of plain bytes.
pub(super) fn shell_of_a_new_secret() -> Option<Vec<u8>> {
    let block = KeyBlock {
        key_format_type: KeyFormatType::Raw.into(),
        key_compression_type: None,
        key_value: None,
        cryptographic_algorithm: None,
        cryptographic_length: None,
        key_wrapping_data: None,
    };
    let secret = SecretData::new(SecretDataType::Seed, block);
    shell_of(&ManagedObject::SecretData(secret)).ok()
}

/// The public key of a pair the backend made, as a *Register* of it in the
/// default format of its algorithm would bring it. `None` if it is no key
/// that this server reads.
pub(super) fn made_public_key(spki: &[u8]) -> Option<Brought> {
    let key = keys::made_public_key(spki)?;
    let algorithm = keys::algorithm_of(&key)?;
    let format = Enumerated::Known(*keys::formats(algorithm, false).first()?);
    let block = KeyBlock {
        key_format_type: format,
        key_compression_type: None,
        key_value: None,
        cryptographic_algorithm: Some(algorithm.into()),
        cryptographic_length: Some(keys::bits_of(&key)),
        key_wrapping_data: None,
    };
    let material = keys::public_material(&key, format).ok()?;
    brought(&ManagedObject::PublicKey(filled(&block, format, material))).ok()
}

/// The public key of an object that the catalogue keeps, for the backend
/// to verify with: a DER *SubjectPublicKeyInfo*. `None` for a key this
/// server does not read, or an object that is not a public key.
pub(super) fn public_key_of(shell: &[u8]) -> Option<Vec<u8>> {
    let ManagedObject::PublicKey(block) = opened(shell)? else {
        return None;
    };
    let key = public_key_in(&block).ok()??;
    key.public_key_to_der().ok()
}

/// Whether an object may leave by the door of this request, before the backend is
/// asked for its key in the clear.
pub(super) fn may_leave(
    call: &Call<'_>,
    object_type: Enumerated<ObjectType>,
) -> Result<(), Refusal> {
    if call.gives_secrets || is_public(object_type) {
        return Ok(());
    }
    let why = "the console gives no secret that is not wrapped: console.kmip_secret_material";
    Err(refusal(ResultReason::PermissionDenied, why))
}

/// A *Get* that may be answered: the object of the catalogue, and the
/// format it is to be given in.
pub(super) struct Asked {
    object: ManagedObject,
    format: Option<Enumerated<KeyFormatType>>,
}

/// Reads what a *Get* asks of an object, before the backend is asked for
/// anything: the format the client asks for, or else the one the object
/// has, and the *Key Compression Type*.
///
/// What is not secret is converted here: a public key is whole in the
/// catalogue.
///
/// A version may have no name for the algorithm of a key: ML-KEM came with KMIP
/// 3.0. The Key Block may leave it out "only if this information is available
/// from the Key Value" (KMIP 2.1, section 3.1, table 11), so the key is given
/// in the formats that say it, and in no other.
pub(super) fn asked(
    shell: &[u8],
    format: Option<Enumerated<KeyFormatType>>,
    compression: Option<Enumerated<KeyCompressionType>>,
    version: Version,
) -> Result<Asked, Refusal> {
    let failed = || catalogue_refusal("the catalogue does not have the form of this object");
    let mut object = opened(shell).ok_or_else(failed)?;
    if let Some(asked) = compression {
        // KMIP 2.1, section 6.1.19: it "determines the compression method
        // for elliptic curve public keys", and the three versions say the
        // same. This server compresses no point: a key is given in the
        // compression its Key Block says it came in (section 3.1), and in
        // no other; and in another format its point is written whole.
        let has = match &object {
            ManagedObject::PublicKey(block) => {
                let converted = format.is_some_and(|format| format != block.key_format_type);
                let whole = KeyCompressionType::EcPublicKeyTypeUncompressed.into();
                let kept = block.key_compression_type;
                kept.map(|kept| if converted { whole } else { kept })
            }
            _ => None,
        };
        if has != Some(asked) {
            let why = "this server does not give this object in that Key Compression Type";
            return Err(refusal(ResultReason::KeyCompressionTypeNotSupported, why));
        }
    }
    let has = match &object {
        ManagedObject::OpaqueObject(_) => None,
        ManagedObject::Certificate(_) => None,
        other => other.key_block().map(|block| block.key_format_type),
    };
    // KMIP 2.1, section 6.1.19: a key is given in the format it was
    // registered in; "any other format conversion MAY be supported".
    let same_bytes = |format: Enumerated<KeyFormatType>| {
        matches!(
            format.known(),
            Some(KeyFormatType::Raw | KeyFormatType::TransparentSymmetricKey)
        )
    };
    let format = match (format, has) {
        (None, has) => has,
        (Some(asked), Some(has)) if asked == has => Some(has),
        (Some(asked), Some(has)) => {
            let converted = match &mut object {
                ManagedObject::SymmetricKey(_) => same_bytes(asked) && same_bytes(has),
                // By the algorithm the shell has, which is the one of
                // the key (`brought`): the key itself is not here yet.
                ManagedObject::PrivateKey(block) => {
                    let algorithm = block.cryptographic_algorithm.and_then(Enumerated::known);
                    let formats = algorithm.map_or(&[][..], |it| keys::formats(it, true));
                    asked.known().is_some_and(|asked| formats.contains(&asked))
                }
                ManagedObject::PublicKey(block) => {
                    // A key the catalogue cannot read any more is one it
                    // cannot give in another format.
                    let key = public_key_in(block)
                        .ok()
                        .flatten()
                        .ok_or_else(|| keys::not_given(asked))?;
                    *block = filled(block, asked, keys::public_material(&key, asked)?);
                    // The point of a key on a curve is written whole.
                    block.key_compression_type = None;
                    true
                }
                _ => false,
            };
            match converted {
                true => Some(asked),
                false => return Err(keys::not_given(asked)),
            }
        }
        (Some(asked), None) => return Err(keys::not_given(asked)),
    };
    let says_it = [KeyFormatType::Pkcs8, KeyFormatType::X509].map(|format| Some(format.into()));
    if is_unnamed(&object, version) && !says_it.contains(&format) {
        let why = format!(
            "KMIP {version} has no name for the algorithm of this key: it is given in PKCS#8 if \
             it is private and in X.509 if it is public, which say it themselves"
        );
        return Err(refusal(ResultReason::KeyFormatTypeNotSupported, why));
    }
    Ok(Asked { object, format })
}

/// Whether this version has no name for the algorithm of a key.
fn is_unnamed(object: &ManagedObject, version: Version) -> bool {
    let algorithm = object
        .key_block()
        .and_then(|block| block.cryptographic_algorithm);
    let known = algorithm.and_then(Enumerated::known);
    known.is_some_and(|known| !known.is_defined_in(version))
}

/// Leaves out of a Key Block the algorithm that this version has no name for,
/// and the length, which goes with it (KMIP 2.1, section 3.1, table 11).
pub(super) fn unnamed_in(object: &mut ManagedObject, version: Version) {
    if !is_unnamed(object, version) {
        return;
    }
    if let ManagedObject::PrivateKey(block) | ManagedObject::PublicKey(block) = object {
        block.cryptographic_algorithm = None;
        block.cryptographic_length = None;
    }
}

impl Asked {
    /// The object a *Get* answers: the shell of the catalogue, with the
    /// secret the plugin gave poured back in, in the format decided.
    ///
    /// `secret` is `None` for an object the catalogue keeps whole.
    pub(super) fn whole(self, secret: Option<Material>) -> Result<ManagedObject, Refusal> {
        let failed = || catalogue_refusal("the catalogue does not have the form of this object");
        let Asked { mut object, format } = self;
        let class = match &object {
            ManagedObject::SymmetricKey(_) => Some(KeyClass::Symmetric),
            ManagedObject::PrivateKey(_) => Some(KeyClass::Private),
            ManagedObject::SecretData(_) => Some(KeyClass::SecretData),
            ManagedObject::OpaqueObject(_) => Some(KeyClass::Opaque),
            ManagedObject::PgpKey(_) if secret.is_some() => Some(KeyClass::Opaque),
            _ => None,
        };
        let bytes = match (secret, class) {
            (Some(secret), Some(class)) if secret.class == class => secret.bytes,
            (None, None) => return Ok(object),
            // The backend gave a key of another class, or the catalogue
            // has a reference for an object that has no secret.
            _ => return Err(failed()),
        };
        let poured = |format: Option<Enumerated<KeyFormatType>>| {
            let key_material = match format.and_then(|format| format.known()) {
                Some(KeyFormatType::TransparentSymmetricKey) => {
                    KeyMaterial::TransparentSymmetricKey { key: bytes.clone() }
                }
                _ => KeyMaterial::Bytes(bytes.clone()),
            };
            Some(KeyValue::Plain {
                key_material,
                attributes: Vec::new(),
            })
        };
        match &mut object {
            ManagedObject::SymmetricKey(block) => {
                block.key_format_type = format.unwrap_or(block.key_format_type);
                block.key_value = poured(format);
            }
            ManagedObject::PrivateKey(block) => {
                // The PKCS#8 of the contract, read by OpenSSL and written
                // in the format decided.
                let key = keys::of_the_backend(&bytes)?;
                let said = block.cryptographic_algorithm.and_then(Enumerated::known);
                if keys::algorithm_of(&key) != said {
                    return Err(failed());
                }
                let format = format.unwrap_or(block.key_format_type);
                *block = filled(block, format, keys::private_material(&key, format)?);
            }
            ManagedObject::SecretData(datum) => datum.key_block.key_value = poured(format),
            ManagedObject::PgpKey(key) => key.key_block.key_value = poured(format),
            ManagedObject::OpaqueObject(opaque) => opaque.opaque_data_value = bytes,
            _ => return Err(failed()),
        }
        Ok(object)
    }
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::objects::{Certificate, OpaqueObject};
    use kmipkit::spec::CryptographicAlgorithm;

    use super::*;

    const KEY: [u8; 16] = *b"0123456789abcdef";

    fn key(format: KeyFormatType) -> ManagedObject {
        let mut block = KeyBlock::raw(KEY.to_vec(), CryptographicAlgorithm::Aes, 128);
        if format == KeyFormatType::TransparentSymmetricKey {
            block.key_format_type = format.into();
            block.key_value = Some(KeyValue::Plain {
                key_material: KeyMaterial::TransparentSymmetricKey {
                    key: KEY.to_vec().into(),
                },
                attributes: Vec::new(),
            });
        }
        ManagedObject::SymmetricKey(block)
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn digests(said: &[Given]) -> Vec<&Digest> {
        said.iter()
            .filter_map(|said| match said {
                Given::Digest(digest) => Some(digest),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_secret_of_an_object_is_not_in_what_the_catalogue_keeps() {
        let datum = SecretData::new(
            SecretDataType::Password,
            KeyBlock::new(KeyFormatType::Raw, KEY),
        );
        let opaque = OpaqueObject {
            opaque_data_type: 0x8012_3456,
            opaque_data_value: KEY.to_vec().into(),
        };
        let objects = [
            key(KeyFormatType::Raw),
            key(KeyFormatType::TransparentSymmetricKey),
            ManagedObject::SecretData(datum),
            ManagedObject::OpaqueObject(opaque),
        ];
        for object in objects {
            let brought = brought(&object).unwrap();
            assert!(!contains(&brought.shell, &KEY), "{object:?}");
            assert_eq!(*brought.secret.as_ref().unwrap().bytes, KEY.to_vec());
            // And it comes back as it came.
            let back = asked(&brought.shell, None, None, Version::V3_0).unwrap();
            assert_eq!(back.whole(brought.secret).unwrap(), object);
        }
    }

    #[test]
    fn a_symmetric_key_is_given_as_raw_or_transparent_and_nothing_else() {
        let brought = brought(&key(KeyFormatType::Raw)).unwrap();
        let give = |format: KeyFormatType| {
            asked(&brought.shell, Some(format.into()), None, Version::V3_0)?
                .whole(brought.secret.clone())
        };
        let transparent = KeyFormatType::TransparentSymmetricKey;
        assert_eq!(give(transparent).unwrap(), key(transparent));
        assert_eq!(give(KeyFormatType::Raw).unwrap(), key(KeyFormatType::Raw));
        let refused = give(KeyFormatType::Pkcs8).unwrap_err();
        assert_eq!(refused.reason, ResultReason::KeyFormatTypeNotSupported);
    }

    #[test]
    fn the_digest_is_of_the_material_in_its_format_and_in_the_default_one() {
        // SHA-256 of the sixteen bytes; and of the structure Key Material
        // that holds them, in TTLV (section 4.21).
        let raw = openssl::sha::sha256(&KEY).to_vec();
        let said = brought(&key(KeyFormatType::Raw)).unwrap().said;
        let found = digests(&said);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].digest_value.as_ref(), Some(&raw));
        assert_eq!(found[0].key_format_type, Some(KeyFormatType::Raw.into()));

        let transparent = KeyFormatType::TransparentSymmetricKey;
        let said = brought(&key(transparent)).unwrap().said;
        let found = digests(&said);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].digest_value.as_ref(), Some(&raw));
        // 420043 (Key Material), 01 (Structure), 24 bytes; 42003F (Key),
        // 08 (Byte String), 16 bytes.
        let mut structure = vec![0x42, 0x00, 0x43, 0x01, 0, 0, 0, 24];
        structure.extend([0x42, 0x00, 0x3F, 0x08, 0, 0, 0, 16]);
        structure.extend(KEY);
        let of_the_structure = openssl::sha::sha256(&structure).to_vec();
        assert_eq!(found[1].digest_value.as_ref(), Some(&of_the_structure));
        assert_eq!(found[1].key_format_type, Some(transparent.into()));
    }

    #[test]
    fn what_is_not_seen_to_be_public_is_not_kept_as_a_public_key() {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let register = |format: KeyFormatType, der: Vec<u8>| {
            brought(&ManagedObject::PublicKey(KeyBlock::new(format, der)))
        };
        let pkcs1 = rsa.public_key_to_der_pkcs1().unwrap();
        let kept = register(KeyFormatType::Pkcs1, pkcs1.clone()).unwrap();
        assert!(kept.secret.is_none());
        assert!(contains(&kept.shell, &pkcs1));
        let x509 = rsa.public_key_to_der().unwrap();
        register(KeyFormatType::X509, x509).unwrap();

        // A private key that says it is a public one is not a key in
        // that format; bytes that say nothing are of no format taken.
        let private = rsa.private_key_to_der().unwrap();
        for (format, der, reason) in [
            (
                KeyFormatType::Pkcs1,
                private.clone(),
                ResultReason::InvalidField,
            ),
            (KeyFormatType::X509, private, ResultReason::InvalidField),
            (KeyFormatType::Raw, pkcs1, ResultReason::FeatureNotSupported),
        ] {
            let refused = register(format, der).err().unwrap();
            assert_eq!(refused.reason, reason);
        }
    }

    #[test]
    fn a_certificate_says_its_names_its_length_and_how_it_is_signed() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::x509::X509NameBuilder;

        let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "a test").unwrap();
        name.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, "one")
            .unwrap();
        name.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, "two")
            .unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        let day = |after| openssl::asn1::Asn1Time::days_from_now(after).unwrap();
        builder.set_not_before(&day(0)).unwrap();
        builder.set_not_after(&day(1)).unwrap();
        let serial = openssl::bn::BigNum::from_u32(0xE3).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        let mut names = openssl::x509::extension::SubjectAlternativeName::new();
        let names = names.dns("a.test").ip("192.0.2.1");
        let names = names.build(&builder.x509v3_context(None, None)).unwrap();
        builder.append_extension(names).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let der = builder.build().to_der().unwrap();

        let certificate = Certificate::new(CertificateType::X509, der.clone());
        let brought = brought(&ManagedObject::Certificate(certificate)).unwrap();
        assert!(brought.secret.is_none());
        let said = &brought.said;
        let length = i32::try_from(der.len()).unwrap();
        let signed = DigitalSignatureAlgorithm::Sha256WithRsaEncryption.into();
        for expected in [
            Given::CertificateLength(length),
            Given::CertificateSubjectCn("a test".to_owned()),
            Given::CertificateIssuerCn("a test".to_owned()),
            Given::CertificateSubjectOu("one".to_owned()),
            Given::CertificateSubjectOu("two".to_owned()),
            Given::DigitalSignatureAlgorithm(signed),
            Given::CertificateType(CertificateType::X509.into()),
        ] {
            assert!(said.contains(&expected), "{expected:?}");
        }
        assert_eq!(
            digests(said)[0].key_format_type,
            Some(KeyFormatType::X509.into())
        );
        let (subject, issuer) = (name.to_der().unwrap(), name.to_der().unwrap());
        for expected in [
            Given::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
            Given::CryptographicLength(2048),
            Given::X509CertificateIdentifier(X509CertificateIdentifier {
                issuer_distinguished_name: issuer.clone(),
                // As a number, it would be negative without the zero.
                certificate_serial_number: vec![0x02, 0x02, 0x00, 0xE3],
            }),
            Given::X509CertificateIssuer(X509CertificateIssuer {
                issuer_distinguished_name: issuer,
                issuer_alternative_names: Vec::new(),
            }),
            Given::X509CertificateSubject(X509CertificateSubject {
                subject_distinguished_name: subject,
                subject_alternative_names: vec![b"a.test".to_vec(), vec![192, 0, 2, 1]],
            }),
        ] {
            assert!(said.contains(&expected), "{expected:?}");
        }
        for cut in 0..der.len().min(40) {
            assert_eq!(serial_number(&der[..cut]), None);
        }

        let noise = Certificate::new(CertificateType::X509, b"not a certificate".to_vec());
        let refused = brought_err(&ManagedObject::Certificate(noise));
        assert_eq!(refused.reason, ResultReason::InvalidField);
    }

    fn brought_err(object: &ManagedObject) -> Refusal {
        brought(object).err().unwrap()
    }

    #[test]
    fn what_this_server_does_not_register_yet_is_said_so() {
        let wrapped = KeyBlock {
            key_value: Some(KeyValue::Wrapped(KEY.to_vec().into())),
            ..KeyBlock::raw(KEY.to_vec(), CryptographicAlgorithm::Aes, 128)
        };
        // A private key on a curve, and one in a format of another
        // kind of key.
        let on_a_curve = KeyBlock::new(KeyFormatType::ECPrivateKey, KEY.to_vec());
        let raw = KeyBlock::new(KeyFormatType::Raw, KEY.to_vec());
        for object in [
            ManagedObject::PublicKey(wrapped.clone()),
            ManagedObject::PrivateKey(on_a_curve),
            ManagedObject::PrivateKey(raw),
        ] {
            let refused = brought_err(&object);
            assert_eq!(refused.reason, ResultReason::FeatureNotSupported);
        }
        // A symmetric key that is wrapped is for the backend to open.
        let came = brought(&ManagedObject::SymmetricKey(wrapped)).unwrap();
        assert_eq!(came.wrapped, Some(KEY.to_vec()));
        assert!(came.secret.is_none() && came.shell.is_empty());
    }
}
