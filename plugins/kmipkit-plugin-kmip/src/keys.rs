//! A key of the other server as the contract sees it: its reference, its
//! facts, and its material in the one format of its class.

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::Attribute;
use kmipkit_plugin::kmipkit::protocol::objects::{
    KeyBlock, KeyMaterial, ManagedObject, OpaqueObject, SecretData,
};
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, KeyFormatType, LinkType, ObjectType, SecretDataType, State,
};
use kmipkit_plugin::{
    BackendError, ErrorKind, ImportKey, KeyClass, KeyFacts, KeyRef, KeySpec, Material, ObjectId,
};
use kmipkit_plugin_common::ml_kem::Set;
use kmipkit_plugin_common::signature::{self, CURVES};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::Rsa;

use crate::failure::{bad, error, unsupported};

// --- The reference ------------------------------------------------------------

/// The first byte of a reference: the version of its format.
const FORMAT: u8 = 1;

/// What the bridge needs to find a key again, and to know a signature of it.
///
/// Its bytes are the version, the *Unique Identifier* of the key in the
/// other server, that of the public object of its pair, each after its
/// length in two bytes, and the public key itself, to the end. The last two
/// are empty but for a private key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Reference {
    pub uid: String,
    /// The public object the other server made with a pair, if it did.
    pub public_uid: Option<String>,
    /// The public key, as a DER *SubjectPublicKeyInfo*. It is here because
    /// every signature is checked with it: the catalogue vouches for it, and
    /// not the other server each time.
    pub public_key: Option<Vec<u8>>,
}

impl Reference {
    pub fn of(uid: impl Into<String>) -> Reference {
        Reference {
            uid: uid.into(),
            ..Reference::default()
        }
    }

    pub fn write(&self) -> Result<KeyRef, BackendError> {
        let mut bytes = vec![FORMAT];
        for uid in [self.uid.as_str(), self.public_uid.as_deref().unwrap_or("")] {
            let length = u16::try_from(uid.len()).map_err(|_| {
                let why = "the other server gives identifiers of more than 65535 bytes";
                error(ErrorKind::Internal, why)
            })?;
            bytes.extend(length.to_be_bytes());
            bytes.extend(uid.as_bytes());
        }
        bytes.extend(self.public_key.as_deref().unwrap_or_default());
        Ok(KeyRef(bytes))
    }

    pub fn read(key: &KeyRef) -> Result<Reference, BackendError> {
        fn text(bytes: &[u8]) -> Option<(String, &[u8])> {
            let (length, rest) = bytes.split_first_chunk::<2>()?;
            let (text, rest) = rest.split_at_checked(u16::from_be_bytes(*length).into())?;
            Some((String::from_utf8(text.to_vec()).ok()?, rest))
        }
        let read = || {
            let (uid, rest) = text(key.0.strip_prefix(&[FORMAT])?)?;
            let (public_uid, public_key) = text(rest)?;
            (!uid.is_empty()).then(|| Reference {
                uid,
                public_uid: Some(public_uid).filter(|uid| !uid.is_empty()),
                public_key: Some(public_key.to_vec()).filter(|key| !key.is_empty()),
            })
        };
        read().ok_or_else(|| error(ErrorKind::KeyNotFound, "not a reference of the KMIP bridge"))
    }
}

// --- What the other server says of a key --------------------------------------

/// A key as its attributes describe it.
pub(crate) struct Seen {
    pub reference: Reference,
    /// Its *Name*, where the bridge writes the identifier of the object. A
    /// key may have others, given there.
    names: Vec<String>,
    pub facts: KeyFacts,
}

impl Seen {
    pub fn is_named(&self, id: &ObjectId) -> bool {
        self.names.contains(&id.0)
    }

    /// The label of a key nobody asked for by its label.
    pub fn label(&self) -> Option<ObjectId> {
        self.names.first().cloned().map(ObjectId)
    }

    /// Says the public key of a pair, now that it is known. With one that is not
    /// read nothing changes.
    pub fn set_public_key(&mut self, spki: Vec<u8>) -> Result<(), BackendError> {
        self.facts.spec = signature::public_key(&spki)?.1;
        self.facts.public_key = Some(spki.clone());
        self.reference.public_key = Some(spki);
        Ok(())
    }
}

/// Reads the attributes of an object. `None`: it is not a key of the
/// contract, such as a certificate or the public half of a pair.
///
/// A key the other server has destroyed is gone for the contract, though a
/// KMIP server keeps its record.
pub(crate) fn seen(uid: &str, attributes: Vec<Attribute>) -> Result<Option<Seen>, BackendError> {
    let is_gone = |attribute: &Attribute| match attribute {
        Attribute::State(state) => matches!(
            state.known(),
            Some(State::Destroyed | State::DestroyedCompromised)
        ),
        _ => false,
    };
    // Before what it is: the public half of a pair is destroyed too.
    if attributes.iter().any(is_gone) {
        return Err(error(
            ErrorKind::KeyNotFound,
            format!("the object {uid} is destroyed in the other server"),
        ));
    }
    let (mut class, mut algorithm, mut bits, mut curve) = (None, None, None, None);
    // "If absent, the default value is True" (KMIP 2.1, section 4.23): what
    // is not said is not taken for a promise.
    let mut extractable = true;
    let (mut digests, mut names, mut public_uid) = (Vec::new(), Vec::new(), None);
    for attribute in &attributes {
        match attribute {
            Attribute::ObjectType(kind) => {
                class = match kind.known() {
                    Some(ObjectType::SymmetricKey) => Some(KeyClass::Symmetric),
                    Some(ObjectType::PrivateKey) => Some(KeyClass::Private),
                    Some(ObjectType::SecretData) => Some(KeyClass::SecretData),
                    Some(ObjectType::OpaqueObject) => Some(KeyClass::Opaque),
                    _ => return Ok(None),
                }
            }
            Attribute::CryptographicAlgorithm(found) => algorithm = Some(*found),
            Attribute::CryptographicLength(found) => bits = u32::try_from(*found).ok(),
            Attribute::CryptographicDomainParameters(found) => curve = found.recommended_curve,
            Attribute::Extractable(found) => extractable = *found,
            Attribute::Digest(found) => digests.push(found.clone()),
            Attribute::Name(name) => names.push(name.value.clone()),
            Attribute::Link(link) if link.link_type == LinkType::PublicKeyLink => {
                public_uid = Some(link.linked_object.to_string());
            }
            _ => {}
        }
    }
    let missing = |what: &str| {
        error(
            ErrorKind::Internal,
            format!("the other server does not say the {what} of the object {uid}"),
        )
    };
    let class = class.ok_or_else(|| missing("Object Type"))?;
    let bits = match class {
        KeyClass::Symmetric | KeyClass::Private => {
            bits.ok_or_else(|| missing("Cryptographic Length"))?
        }
        // KMIP does not ask a server to say it of these.
        _ => bits.unwrap_or(0),
    };
    let mut spec = KeySpec::new(class, algorithm, bits);
    if class == KeyClass::Private {
        spec.algorithm = algorithm.map(one_name);
        spec.curve = curve;
    }
    let mut facts = KeyFacts::new(spec, extractable);
    facts.digests = digests;
    facts.backend_id = Some(uid.to_owned());
    facts.kept = attributes;
    let reference = Reference {
        public_uid: public_uid.filter(|_| class == KeyClass::Private),
        ..Reference::of(uid)
    };
    Ok(Some(Seen {
        reference,
        names,
        facts,
    }))
}

/// The contract calls a key on a curve `EC`, whatever it is used for.
fn one_name(algorithm: Enumerated<CryptographicAlgorithm>) -> Enumerated<CryptographicAlgorithm> {
    match algorithm.known() {
        Some(CryptographicAlgorithm::Ecdsa | CryptographicAlgorithm::Ecdh) => {
            CryptographicAlgorithm::Ec.into()
        }
        _ => algorithm,
    }
}

// --- The material -------------------------------------------------------------

/// The public key of an object, as a DER *SubjectPublicKeyInfo*.
///
/// It is asked for in no format, so it comes in the one the server has: none
/// is given by every server.
pub(crate) fn public_key(object: &ManagedObject) -> Result<Vec<u8>, BackendError> {
    let strange = || {
        error(
            ErrorKind::Internal,
            "the other server gave a public key the bridge does not read",
        )
    };
    let ManagedObject::PublicKey(block) = object else {
        return Err(strange());
    };
    let key = match (block.key_format_type.known(), block.key_material()) {
        (Some(KeyFormatType::Pkcs1), Some(KeyMaterial::Bytes(der))) => {
            Rsa::public_key_from_der_pkcs1(der).and_then(PKey::from_rsa)
        }
        (_, Some(KeyMaterial::Bytes(der))) => PKey::public_key_from_der(der),
        (
            _,
            Some(KeyMaterial::TransparentRsaPublicKey {
                modulus,
                public_exponent,
            }),
        ) => rsa(modulus, public_exponent),
        (
            _,
            Some(KeyMaterial::TransparentEcPublicKey {
                recommended_curve,
                q_string,
            }),
        ) => {
            let known = |(curve, ..): &&(_, Nid, u32)| *recommended_curve == *curve;
            let (_, nid, _) = CURVES.iter().find(known).ok_or_else(strange)?;
            on_curve(*nid, q_string)
        }
        _ => return Err(strange()),
    };
    key.and_then(|key: PKey<Public>| key.public_key_to_der())
        .map_err(|_| strange())
}

/// A public key that came as a DER *SubjectPublicKeyInfo*, to register it, and
/// whether it is of ML-KEM.
pub(crate) fn public_object(spki: &[u8]) -> Result<(ManagedObject, bool), BackendError> {
    let (key, mut spec) = signature::public_key(spki)?;
    let ml_kem = Set::of(&key);
    // The contract has the length of the private half.
    if let Some(set) = ml_kem {
        spec.length_bits = set.public_bytes * 8;
    }
    let block = told(KeyBlock::new(KeyFormatType::X509, spki.to_vec()), &spec)?;
    Ok((ManagedObject::PublicKey(block), ml_kem.is_some()))
}

fn rsa(modulus: &[u8], exponent: &[u8]) -> Result<PKey<Public>, ErrorStack> {
    let (n, e) = (BigNum::from_slice(modulus)?, BigNum::from_slice(exponent)?);
    PKey::from_rsa(Rsa::from_public_components(n, e)?)
}

fn on_curve(curve: Nid, point: &[u8]) -> Result<PKey<Public>, ErrorStack> {
    let group = EcGroup::from_curve_name(curve)?;
    let point = EcPoint::from_bytes(&group, point, &mut *BigNumContext::new()?)?;
    PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)
}

/// The object of a *Register*, and the public key if it is private.
pub(crate) fn object(req: &ImportKey) -> Result<(ManagedObject, Option<Vec<u8>>), BackendError> {
    let bytes = req.material.bytes.clone();
    let mut public_key = None;
    let object = match req.spec.class {
        KeyClass::Symmetric => {
            ManagedObject::SymmetricKey(told(KeyBlock::new(KeyFormatType::Raw, bytes), &req.spec)?)
        }
        KeyClass::Private => {
            let key = PKey::private_key_from_pkcs8(&bytes)
                .map_err(|_| bad("the material is not a private key in PKCS#8"))?;
            if signature::spec_of(&key).as_ref() != Some(&req.spec) {
                return Err(unsupported(
                    "the bridge takes private keys of RSA, EC and ML-KEM, that are what they say",
                ));
            }
            public_key = Some(key.public_key_to_der().map_err(|_| unreadable())?);
            ManagedObject::PrivateKey(told(KeyBlock::new(KeyFormatType::Pkcs8, bytes), &req.spec)?)
        }
        // The contract does not say of which type they were: the catalogue
        // keeps it, and gives the object back as it came.
        KeyClass::SecretData => ManagedObject::SecretData(SecretData::new(
            SecretDataType::Password,
            KeyBlock::opaque(bytes),
        )),
        KeyClass::Opaque => ManagedObject::OpaqueObject(OpaqueObject {
            // The first of the extensions: KMIP defines no other
            // (2.1, section 11.36).
            opaque_data_type: 0x8000_0001,
            opaque_data_value: bytes,
        }),
        _ => return Err(unsupported("the bridge does not know this class of key")),
    };
    Ok((object, public_key))
}

/// A key block that says its algorithm and its length.
fn told(block: KeyBlock, spec: &KeySpec) -> Result<KeyBlock, BackendError> {
    let algorithm = spec
        .algorithm
        .ok_or_else(|| bad("a key without an algorithm"))?;
    Ok(block
        .cryptographic_algorithm(algorithm)
        .cryptographic_length(length(spec)?))
}

/// The *Cryptographic Length* of a key.
pub(crate) fn length(spec: &KeySpec) -> Result<i32, BackendError> {
    i32::try_from(spec.length_bits).map_err(|_| unsupported("the key is too long"))
}

/// The material of an object, in the one format of its class.
pub(crate) fn material(object: &ManagedObject) -> Result<Material, BackendError> {
    let bytes = |block: &KeyBlock| match block.key_material() {
        Some(KeyMaterial::Bytes(bytes) | KeyMaterial::TransparentSymmetricKey { key: bytes }) => {
            Ok(bytes.clone())
        }
        _ => Err(unreadable()),
    };
    let (class, bytes): (_, Secret<Vec<u8>>) = match object {
        ManagedObject::SymmetricKey(block) => (KeyClass::Symmetric, bytes(block)?),
        ManagedObject::SecretData(secret) => (KeyClass::SecretData, bytes(&secret.key_block)?),
        ManagedObject::OpaqueObject(opaque) => (KeyClass::Opaque, opaque.opaque_data_value.clone()),
        ManagedObject::PrivateKey(block) => {
            // Whatever of PKCS#8, PKCS#1 and ECPrivateKey the other server
            // has, the contract has one.
            let key: PKey<Private> =
                PKey::private_key_from_der(&bytes(block)?).map_err(|_| unreadable())?;
            let pkcs8 = key.private_key_to_pkcs8().map_err(|_| unreadable())?;
            (KeyClass::Private, pkcs8.into())
        }
        _ => return Err(unreadable()),
    };
    Ok(Material::clear(class, bytes))
}

/// Nothing of the key is in it, nor of what OpenSSL says of it.
fn unreadable() -> BackendError {
    error(
        ErrorKind::Internal,
        "the other server gave a key in a format the bridge does not read",
    )
}
