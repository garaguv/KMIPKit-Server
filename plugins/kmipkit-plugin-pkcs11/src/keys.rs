//! Keys as PKCS#11 has them and as the contract does: references, templates,
//! and what is read of an object.

use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::MechanismType;
use cryptoki::object::{
    Attribute, AttributeInfo, AttributeType, KeyType, ObjectClass, ObjectHandle,
};
use cryptoki::session::Session;
use cryptoki::types::Ulong;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::Attribute as Kmip;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm as A, CryptographicUsageMask, Enumeration, Mask, RecommendedCurve,
};
use kmipkit_plugin::{BackendError, ErrorKind, KeyClass, KeyFacts, KeyRef, KeySpec, ObjectId};
use kmipkit_plugin_common::signature::{CURVES, spec_of};
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::Rsa;
use zeroize::Zeroize;

use crate::able::{MACS, RSA_TAKEN, mac_key_bytes};
use crate::failure::{bad, change, error, read, unsupported};
use crate::settings::KnownBy;

/// The format of a reference, which is its first byte, and says too by what
/// its token is known.
const BY_SERIAL: u8 = 1;
const BY_LABEL: u8 = 2;

/// What tells the token from another in a reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Known {
    pub(crate) by: KnownBy,
    pub(crate) name: String,
}

/// What an object of the token is. The number is in its references, for
/// ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Aes = 1,
    Des3 = 2,
    /// The key of a MAC.
    Secret = 3,
    Rsa = 4,
    Ec = 5,
}

impl Kind {
    const ALL: [Kind; 5] = [Kind::Aes, Kind::Des3, Kind::Secret, Kind::Rsa, Kind::Ec];

    /// Of a key the plugin may be asked for, or it does not know it.
    pub(crate) fn of(spec: &KeySpec) -> Option<Kind> {
        let algorithm = spec.algorithm.and_then(Enumerated::known)?;
        let bits = spec.length_bits;
        let known = match (spec.class, algorithm) {
            (KeyClass::Symmetric, A::Aes) => [128, 192, 256].contains(&bits).then_some(Kind::Aes),
            (KeyClass::Symmetric, A::TripleDes) => (bits == 168).then_some(Kind::Des3),
            (KeyClass::Symmetric, mac) => mac_key_bytes(mac, bits).map(|_| Kind::Secret),
            (KeyClass::Private, A::Rsa) => RSA_TAKEN.contains(&bits).then_some(Kind::Rsa),
            (KeyClass::Private, A::Ec) => {
                let known = CURVES
                    .iter()
                    .any(|(curve, _, size)| spec.curve == Some((*curve).into()) && *size == bits);
                return known.then_some(Kind::Ec);
            }
            _ => None,
        };
        known.filter(|_| spec.curve.is_none())
    }

    pub(crate) fn class(self) -> ObjectClass {
        match self {
            Kind::Aes | Kind::Des3 | Kind::Secret => ObjectClass::SECRET_KEY,
            Kind::Rsa | Kind::Ec => ObjectClass::PRIVATE_KEY,
        }
    }

    fn key_type(self) -> KeyType {
        match self {
            Kind::Aes => KeyType::AES,
            Kind::Des3 => KeyType::DES3,
            Kind::Secret => KeyType::GENERIC_SECRET,
            Kind::Rsa => KeyType::RSA,
            Kind::Ec => KeyType::EC,
        }
    }
}

// --- References ---------------------------------------------------------------

/// What a reference says: which object, and what never changes of it. No
/// slot and no handle, which do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reference {
    pub(crate) kind: Kind,
    pub(crate) bits: u16,
    /// The `CKA_ID`.
    pub(crate) id: Vec<u8>,
}

impl Reference {
    pub(crate) fn write(&self, token: &Known) -> KeyRef {
        let format = match token.by {
            KnownBy::Serial => BY_SERIAL,
            KnownBy::Label => BY_LABEL,
        };
        let mut bytes = vec![format, self.kind as u8];
        bytes.extend(self.bits.to_be_bytes());
        // A serial number has at most 16 bytes, and a label 32.
        bytes.push(token.name.len() as u8);
        bytes.extend(token.name.as_bytes());
        bytes.extend(&self.id);
        KeyRef(bytes)
    }

    pub(crate) fn read(key: &KeyRef, token: &Known) -> Result<Reference, BackendError> {
        let not_found = |why: &str| error(ErrorKind::KeyNotFound, why);
        let [
            format @ (BY_SERIAL | BY_LABEL),
            kind,
            high,
            low,
            length,
            rest @ ..,
        ] = key.0.as_slice()
        else {
            return Err(not_found("the reference is not one of this plugin"));
        };
        if (*format == BY_LABEL) != (token.by == KnownBy::Label) {
            // The key may be there: nobody is told that it is gone.
            return Err(error(
                ErrorKind::Internal,
                "the setting \"known_by\" was another when this key was made: put it back",
            ));
        }
        let kind = Kind::ALL.into_iter().find(|known| *known as u8 == *kind);
        let kind = kind.ok_or_else(|| not_found("the reference is not one of this plugin"))?;
        let (name, id) = rest
            .split_at_checked(usize::from(*length))
            .filter(|(_, id)| !id.is_empty())
            .ok_or_else(|| not_found("the reference is cut short"))?;
        if name != token.name.as_bytes() {
            return Err(not_found("the reference is of a key in another token"));
        }
        Ok(Reference {
            kind,
            bits: u16::from_be_bytes([*high, *low]),
            id: id.to_vec(),
        })
    }

    /// What the key is, if it signs.
    pub(crate) fn signs(&self) -> Option<KeySpec> {
        let algorithm = match self.kind {
            Kind::Rsa => A::Rsa,
            Kind::Ec => A::Ec,
            _ => return None,
        };
        let bits = self.bits.into();
        let mut spec = KeySpec::new(KeyClass::Private, Some(algorithm.into()), bits);
        spec.curve = self.curve().map(Enumerated::Known);
        Some(spec)
    }

    /// The curve of a key on one.
    fn curve(&self) -> Option<RecommendedCurve> {
        let of = |(_, _, bits): &&(RecommendedCurve, Nid, u32)| {
            self.kind == Kind::Ec && *bits == u32::from(self.bits)
        };
        CURVES.iter().find(of).map(|(curve, ..)| *curve)
    }

    /// The search of this object. Its label is that of the object of the
    /// server it was made for.
    pub(crate) fn search(&self, id: &ObjectId) -> Vec<Attribute> {
        let mut search = self.search_any();
        search.push(Attribute::Label(id.0.clone().into_bytes()));
        search
    }

    /// The same, whatever its label is.
    pub(crate) fn search_any(&self) -> Vec<Attribute> {
        vec![
            Attribute::Class(self.kind.class()),
            Attribute::Token(true),
            Attribute::KeyType(self.kind.key_type()),
            Attribute::Id(self.id.clone()),
        ]
    }

    /// The search of the public object of a pair.
    pub(crate) fn search_public(&self, id: &ObjectId) -> Vec<Attribute> {
        let mut search = self.search(id);
        search[0] = Attribute::Class(ObjectClass::PUBLIC_KEY);
        search
    }
}

// --- The `CKA_ID` --------------------------------------------------------------

/// What every `CKA_ID` the plugin makes begins with: a key it made is told
/// from one that another program put in the token.
const OURS: &[u8] = b"KMIPKit";
/// Its random bytes, which are the last.
pub(crate) const RANDOM: usize = 16;

/// The `CKA_ID` of a new key. Between the two it has the MAC the key is for,
/// as KMIP numbers it, or 0: there are tokens with no
/// `CKA_ALLOWED_MECHANISMS`, and nothing else in them would say it.
pub(crate) fn new_id(spec: &KeySpec, random: &[u8]) -> Vec<u8> {
    let mac = MACS
        .iter()
        .find(|(mac, ..)| spec.algorithm == Some((*mac).into()));
    let mac = mac.map_or(0, |(mac, ..)| mac.value() as u8);
    [OURS, &[mac], random].concat()
}

/// Whether the plugin made a key with this `CKA_ID`.
pub(crate) fn is_ours(id: &[u8]) -> bool {
    id.len() == OURS.len() + 1 + RANDOM && id.starts_with(OURS)
}

/// The MAC a key the plugin made is for.
pub(crate) fn mac_in(id: &[u8]) -> Option<A> {
    let number = id.get(OURS.len()).filter(|_| is_ours(id))?;
    let known = |(mac, ..): &&(A, _, _)| mac.value() as u8 == *number;
    MACS.iter().find(known).map(|(mac, ..)| *mac)
}

// --- What a key may be used for -----------------------------------------------

/// A use of KMIP, and the attribute of PKCS#11 that says it.
type Use = (CryptographicUsageMask, fn(bool) -> Attribute);

/// The uses PKCS#11 has an attribute for. A symmetric key makes MACs with
/// what PKCS#11 calls to sign and to verify.
fn uses(class: ObjectClass) -> &'static [Use] {
    use CryptographicUsageMask as M;
    if class == ObjectClass::PRIVATE_KEY {
        &[
            (M::SIGN, Attribute::Sign),
            (M::DECRYPT, Attribute::Decrypt),
            (M::UNWRAP_KEY, Attribute::Unwrap),
            (M::DERIVE_KEY, Attribute::Derive),
        ]
    } else {
        &[
            (M::ENCRYPT, Attribute::Encrypt),
            (M::DECRYPT, Attribute::Decrypt),
            (M::WRAP_KEY, Attribute::Wrap),
            (M::UNWRAP_KEY, Attribute::Unwrap),
            (M::MAC_GENERATE, Attribute::Sign),
            (M::MAC_VERIFY, Attribute::Verify),
            (M::DERIVE_KEY, Attribute::Derive),
        ]
    }
}

/// Every attribute that says this usage mask. A use PKCS#11 has no attribute
/// for is refused: the token could not hold the key to it.
pub(crate) fn usage_template(
    class: ObjectClass,
    mask: CryptographicUsageMask,
) -> Result<Vec<Attribute>, BackendError> {
    let uses = uses(class);
    let known = uses.iter().fold(0, |bits, (use_, _)| bits | use_.bits());
    if mask.bits() & !known != 0 {
        return Err(unsupported(format!(
            "PKCS#11 has no attribute for the uses {:#x} of a key of this class",
            mask.bits() & !known
        )));
    }
    let said = |(use_, attribute): &Use| attribute(mask.contains(*use_));
    Ok(uses.iter().map(said).collect())
}

fn usage_of(class: ObjectClass, attributes: &[Attribute]) -> CryptographicUsageMask {
    let bits = uses(class)
        .iter()
        .filter(|(_, attribute)| attributes.contains(&attribute(true)))
        .fold(0, |bits, (use_, _)| bits | use_.bits());
    CryptographicUsageMask::from_bits(bits)
}

// --- Templates ----------------------------------------------------------------

/// The attributes of a new object. Material is erased with it.
pub(crate) struct Template(pub(crate) Vec<Attribute>);

impl Drop for Template {
    fn drop(&mut self) {
        for attribute in &mut self.0 {
            match attribute {
                Attribute::Value(secret)
                | Attribute::PrivateExponent(secret)
                | Attribute::Prime1(secret)
                | Attribute::Prime2(secret)
                | Attribute::Exponent1(secret)
                | Attribute::Exponent2(secret)
                | Attribute::Coefficient(secret) => secret.zeroize(),
                _ => {}
            }
        }
    }
}

/// What a new key of the token is, made there or brought: it stays there
/// for ever, whatever the request says of leaving, and it is used for what
/// the mask says.
pub(crate) fn staying(
    kind: Kind,
    spec: &KeySpec,
    id: &ObjectId,
    cka_id: &[u8],
    usage: CryptographicUsageMask,
) -> Result<Vec<Attribute>, BackendError> {
    let mut template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Label(id.0.clone().into_bytes()),
        Attribute::Id(cka_id.to_vec()),
    ];
    template.extend(usage_template(kind.class(), usage)?);
    if kind == Kind::Secret {
        // The token holds the key to its one MAC, and says which it is.
        let mac = MACS
            .iter()
            .find(|(mac, ..)| spec.algorithm == Some((*mac).into()))
            .ok_or_else(|| unsupported("the plugin does not know this MAC"))?;
        template.push(Attribute::AllowedMechanisms(vec![mac.1]));
    }
    if kind.class() == ObjectClass::PRIVATE_KEY {
        template.push(Attribute::SignRecover(false));
    }
    Ok(template)
}

/// Whether a token may be asked for the key without this. It is what the
/// keys of this kind never do, said not to be done, and what a token may not
/// have at all:
///
/// - `CKA_PRIVATE` of a public object: its token may hide every object.
/// - `CKA_ALLOWED_MECHANISMS`: the plugin holds the key to its MAC then.
fn may_go(kind: Kind, attribute: &Attribute) -> bool {
    match attribute {
        Attribute::SignRecover(false)
        | Attribute::VerifyRecover(false)
        | Attribute::Private(false)
        | Attribute::AllowedMechanisms(_) => true,
        Attribute::Encrypt(false)
        | Attribute::Decrypt(false)
        | Attribute::Wrap(false)
        | Attribute::Unwrap(false) => matches!(kind, Kind::Secret | Kind::Ec),
        Attribute::Derive(false) => kind == Kind::Rsa,
        _ => false,
    }
}

/// Makes an object of one template, or a pair of two.
///
/// A token may refuse a whole template for one attribute that the keys of
/// its kind do not have in it, and PKCS#11 does not say which it was. So it
/// is asked once more without what `may_go`. Who calls reads what the key
/// may do ([`does`], [`stays`]): what was left out is not taken for granted.
pub(crate) fn make<T>(
    kind: Kind,
    templates: [&mut Vec<Attribute>; 2],
    ask: impl Fn(&[Attribute], &[Attribute]) -> Result<T, Error>,
) -> Result<T, BackendError> {
    use RvError as R;
    let [one, two] = templates;
    let refused = match ask(one, two) {
        Err(
            refused @ Error::Pkcs11(
                R::TemplateInconsistent | R::AttributeTypeInvalid | R::AttributeValueInvalid,
                _,
            ),
        ) => refused,
        other => return other.map_err(change),
    };
    let all = one.len() + two.len();
    one.retain(|attribute| !may_go(kind, attribute));
    two.retain(|attribute| !may_go(kind, attribute));
    if one.len() + two.len() == all {
        return Err(change(refused));
    }
    ask(one, two).map_err(change)
}

/// The public object of a pair: a token needs it to say the point of a
/// curve. Nothing verifies with it.
pub(crate) fn public(id: &ObjectId, cka_id: &[u8]) -> Vec<Attribute> {
    vec![
        Attribute::Token(true),
        Attribute::Private(false),
        Attribute::Label(id.0.clone().into_bytes()),
        Attribute::Id(cka_id.to_vec()),
        Attribute::Verify(true),
        Attribute::Encrypt(false),
        Attribute::Wrap(false),
        Attribute::VerifyRecover(false),
    ]
}

/// What the public object of a new pair says, for the token to make it.
pub(crate) fn pair_of(spec: &KeySpec) -> Result<Vec<Attribute>, BackendError> {
    match spec.curve {
        None => {
            let bits = Ulong::try_from(spec.length_bits as usize).map_err(read)?;
            Ok(vec![
                Attribute::ModulusBits(bits),
                Attribute::PublicExponent(vec![1, 0, 1]),
            ])
        }
        Some(curve) => {
            let known = CURVES.iter().find(|(known, ..)| curve == *known);
            let (_, nid, _) = known.ok_or_else(|| unsupported("the plugin has no such curve"))?;
            Ok(vec![Attribute::EcParams(oid(*nid).to_vec())])
        }
    }
}

/// The name of a curve in PKCS#11: the DER of its object identifier (SEC 2,
/// and RFC 5480, section 2.1.1.1).
fn oid(curve: Nid) -> &'static [u8] {
    match curve {
        Nid::X9_62_PRIME256V1 => &[6, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7],
        Nid::SECP384R1 => &[6, 5, 0x2B, 0x81, 4, 0, 0x22],
        Nid::SECP521R1 => &[6, 5, 0x2B, 0x81, 4, 0, 0x23],
        _ => &[],
    }
}

/// A symmetric key that is brought, whose size was looked at.
pub(crate) fn secret_material(kind: Kind, bytes: &[u8]) -> Template {
    Template(vec![
        Attribute::Class(kind.class()),
        Attribute::KeyType(kind.key_type()),
        Attribute::Value(bytes.to_vec()),
    ])
}

/// A private key that is brought, as its PKCS#8: the material of its
/// private object, and what its public one says.
pub(crate) fn private_material(
    pkcs8: &[u8],
    spec: &KeySpec,
) -> Result<(Template, Vec<Attribute>), BackendError> {
    let key = PKey::private_key_from_pkcs8(pkcs8)
        .ok()
        .filter(|key| spec_of(key).as_ref() == Some(spec))
        .ok_or_else(|| bad("the material is not what the request says"))?;
    parts(&key).map_err(|_| error(ErrorKind::Internal, "OpenSSL failed with a key"))
}

fn parts(key: &PKey<Private>) -> Result<(Template, Vec<Attribute>), ErrorStack> {
    // Made whole before the secrets are written in it: a `Vec` that grows
    // leaves copies behind.
    let mut private = Template(Vec::with_capacity(16));
    let public = if let Ok(rsa) = key.rsa() {
        let (n, e) = (rsa.n().to_vec(), rsa.e().to_vec());
        private.0.extend([
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::RSA),
            Attribute::Modulus(n.clone()),
            Attribute::PublicExponent(e.clone()),
            Attribute::PrivateExponent(rsa.d().to_vec()),
        ]);
        type Part = fn(Vec<u8>) -> Attribute;
        let rest: [(Option<&BigNumRef>, Part); 5] = [
            (rsa.p(), Attribute::Prime1),
            (rsa.q(), Attribute::Prime2),
            (rsa.dmp1(), Attribute::Exponent1),
            (rsa.dmq1(), Attribute::Exponent2),
            (rsa.iqmp(), Attribute::Coefficient),
        ];
        for (part, attribute) in rest {
            private.0.extend(part.map(|part| attribute(part.to_vec())));
        }
        vec![Attribute::Modulus(n), Attribute::PublicExponent(e)]
    } else {
        let ec = key.ec_key()?;
        let group = ec.group();
        let params = oid(group.curve_name().unwrap_or(Nid::UNDEF)).to_vec();
        let bytes = field_bytes(ec.group().degree());
        private.0.extend([
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::EC),
            Attribute::EcParams(params.clone()),
            Attribute::Value(ec.private_key().to_vec_padded(bytes as i32)?),
        ]);
        let form = openssl::ec::PointConversionForm::UNCOMPRESSED;
        let mut numbers = BigNumContext::new()?;
        let point = ec.public_key().to_bytes(group, form, &mut numbers)?;
        vec![
            Attribute::EcParams(params),
            Attribute::EcPoint(octet_string(&point)),
        ]
    };
    let kind = match key.rsa() {
        Ok(_) => KeyType::RSA,
        Err(_) => KeyType::EC,
    };
    let mut said = vec![
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(kind),
    ];
    said.extend(public);
    Ok((private, said))
}

/// The bytes of a number of the field of a curve of these bits.
pub(crate) fn field_bytes(bits: u32) -> usize {
    bits.div_ceil(8) as usize
}

/// A DER OCTET STRING of at most 255 bytes, which every point fits in.
fn octet_string(bytes: &[u8]) -> Vec<u8> {
    let mut der = vec![4];
    if bytes.len() > 0x7F {
        der.push(0x81);
    }
    der.push(bytes.len() as u8);
    der.extend(bytes);
    der
}

// --- What an object is --------------------------------------------------------

/// A key of the token, as the contract sees it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Seen {
    pub(crate) reference: Reference,
    pub(crate) label: Option<ObjectId>,
    pub(crate) facts: KeyFacts,
}

/// Reads a key. `None`: one the plugin cannot refer to or does not know,
/// that another program put in the token.
pub(crate) fn see(session: &Session, handle: ObjectHandle) -> Result<Option<Seen>, BackendError> {
    use AttributeType as T;
    let asked = |wanted: &[T]| session.get_attributes(handle, wanted);
    let read_all = asked(&[
        T::Class,
        T::KeyType,
        T::Id,
        T::Label,
        T::Sensitive,
        T::Extractable,
        T::ValueLen,
        T::Modulus,
        T::PublicExponent,
        T::EcParams,
        T::Encrypt,
        T::Decrypt,
        T::Wrap,
        T::Unwrap,
        T::Sign,
        T::Verify,
        T::Derive,
    ]);
    let Some(mut attributes) = known(read_all)? else {
        return Ok(None);
    };
    if attributes.contains(&Attribute::KeyType(KeyType::GENERIC_SECRET)) {
        // Apart, because a mechanism of a vendor in it does not read.
        let allowed = known(asked(&[T::AllowedMechanisms]))?;
        attributes.extend(allowed.unwrap_or_default());
    }
    // The point of a curve is in the public object, and so is the exponent
    // of RSA in a token that does not say it of the private key.
    let private = attributes.contains(&Attribute::Class(ObjectClass::PRIVATE_KEY));
    let exponent = |it: &Attribute| matches!(it, Attribute::PublicExponent(e) if !e.is_empty());
    if private && !attributes.iter().any(exponent) {
        let same = |it: &&Attribute| matches!(it, Attribute::Id(_) | Attribute::Label(_));
        let mut search = vec![
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Token(true),
        ];
        search.extend(attributes.iter().filter(same).cloned());
        if let [public] = session.find_objects(&search).map_err(read)?.as_slice() {
            let said = session.get_attributes(*public, &[T::EcPoint, T::PublicExponent]);
            attributes.extend(said.map_err(read)?);
        }
    }
    Ok(seen(&attributes))
}

/// What is left of a pair whose private object is gone: its public object,
/// read as the key it was of. Its reference is the one the pair had, so
/// `destroy_key` takes it away.
pub(crate) fn left(session: &Session, public: ObjectHandle) -> Result<Option<Seen>, BackendError> {
    use AttributeType as T;
    let asked = [
        T::KeyType,
        T::Id,
        T::Label,
        T::Modulus,
        T::PublicExponent,
        T::EcParams,
        T::EcPoint,
    ];
    let Some(mut attributes) = known(session.get_attributes(public, &asked))? else {
        return Ok(None);
    };
    attributes.push(Attribute::Class(ObjectClass::PRIVATE_KEY));
    Ok(seen(&attributes))
}

/// Attributes that were read. `None`: one has a value the crate has no name
/// for, such as a type of key of a vendor.
fn known(read_: Result<Vec<Attribute>, Error>) -> Result<Option<Vec<Attribute>>, BackendError> {
    match read_ {
        Ok(attributes) => Ok(Some(attributes)),
        Err(failed @ Error::Pkcs11(..)) => Err(read(failed)),
        Err(_) => Ok(None),
    }
}

fn seen(attributes: &[Attribute]) -> Option<Seen> {
    let (mut id, mut label, mut class, mut key_type) = (None, None, None, None);
    let (mut bytes, mut mac, mut allows) = (None, None, false);
    let (mut sensitive, mut extractable) = (false, true);
    let (mut modulus, mut exponent, mut params, mut point) = (None, None, None, None);
    for attribute in attributes {
        match attribute {
            Attribute::Id(value) if !value.is_empty() => id = Some(value.clone()),
            // A label that is not text is not an identifier of the server.
            Attribute::Label(value) if !value.is_empty() => {
                label = String::from_utf8(value.clone()).ok().map(ObjectId);
            }
            Attribute::Class(value) => class = Some(*value),
            Attribute::KeyType(value) => key_type = Some(*value),
            Attribute::ValueLen(value) => bytes = u32::try_from(usize::from(*value)).ok(),
            Attribute::AllowedMechanisms(allowed) => {
                (mac, allows) = (mac_of(allowed), !allowed.is_empty());
            }
            Attribute::Sensitive(value) => sensitive = *value,
            Attribute::Extractable(value) => extractable = *value,
            Attribute::Modulus(value) if !value.is_empty() => modulus = Some(value),
            Attribute::PublicExponent(value) if !value.is_empty() => exponent = Some(value),
            Attribute::EcParams(value) => params = Some(value),
            Attribute::EcPoint(value) => point = Some(value),
            _ => {}
        }
    }
    let id = id?;
    if !allows {
        mac = mac_in(&id);
    }
    let kind = Kind::ALL
        .into_iter()
        .find(|kind| Some(kind.class()) == class && Some(kind.key_type()) == key_type)?;
    let symmetric =
        |algorithm: A, bits| KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits);
    let (spec, public_key) = match kind {
        Kind::Aes => (symmetric(A::Aes, bytes?.checked_mul(8)?), None),
        Kind::Des3 => (symmetric(A::TripleDes, 168), None),
        Kind::Secret => (symmetric(mac?, bytes?.checked_mul(8)?), None),
        Kind::Rsa => {
            let n = BigNum::from_slice(modulus?).ok()?;
            let bits = u32::try_from(n.num_bits()).ok()?;
            let spec = KeySpec::new(KeyClass::Private, Some(A::Rsa.into()), bits);
            (spec, exponent.and_then(|e| rsa_public(n, e).ok()))
        }
        Kind::Ec => {
            let known = |(_, nid, _): &&(_, Nid, _)| Some(oid(*nid)) == params.map(Vec::as_slice);
            let (curve, nid, bits) = CURVES.iter().find(known)?;
            let mut spec = KeySpec::new(KeyClass::Private, Some(A::Ec.into()), *bits);
            spec.curve = Some((*curve).into());
            (spec, point.and_then(|point| ec_public(*nid, *bits, point)))
        }
    };
    let bits = u16::try_from(spec.length_bits).ok()?;
    // Its material is given to who asks PKCS#11 for it unless both say no.
    // The plugin has no call that asks.
    let mut facts = KeyFacts::new(spec, extractable || !sensitive);
    facts.public_key = public_key;
    facts.backend_id = Some(format!("CKA_ID {}", hex(&id)));
    let class = kind.class();
    facts.kept = vec![Kmip::CryptographicUsageMask(usage_of(class, attributes))];
    Some(Seen {
        reference: Reference { kind, bits, id },
        label,
        facts,
    })
}

/// The MAC of a key that is for one alone.
fn mac_of(allowed: &[MechanismType]) -> Option<A> {
    let [one] = allowed else { return None };
    let known = MACS.iter().find(|(_, mechanism, _)| mechanism == one)?;
    Some(known.0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn rsa_public(n: BigNum, e: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let rsa = Rsa::from_public_components(n, BigNum::from_slice(e)?)?;
    PKey::from_rsa(rsa)?.public_key_to_der()
}

/// The public key of a point. `CKA_EC_POINT` is a DER OCTET STRING with the
/// point in it (PKCS#11 2.40, "Elliptic curve public key objects"), and
/// there are tokens that give the point alone. The point is as ANSI X9.62
/// writes it: its two numbers, or one and the sign of the other.
fn ec_public(curve: Nid, bits: u32, point: &[u8]) -> Option<Vec<u8>> {
    let field = field_bytes(bits);
    let point = [1 + 2 * field, 1 + field].into_iter().find_map(|whole| {
        if point.len() == whole {
            return Some(point);
        }
        let inside = point.get(point.len().checked_sub(whole)?..)?;
        (octet_string(inside) == point).then_some(inside)
    })?;
    let read = || -> Result<Vec<u8>, ErrorStack> {
        let group = EcGroup::from_curve_name(curve)?;
        let mut numbers = BigNumContext::new()?;
        let point = EcPoint::from_bytes(&group, point, &mut numbers)?;
        let key: EcKey<Public> = EcKey::from_public_key(&group, &point)?;
        key.check_key()?;
        PKey::from_ec_key(key)?.public_key_to_der()
    };
    read().ok()
}

/// Whether the token says that a key does what this usage mask says, and
/// nothing else.
pub(crate) fn does(facts: &KeyFacts, usage: CryptographicUsageMask) -> bool {
    facts.kept == [Kmip::CryptographicUsageMask(usage)]
}

/// Refuses a new key unless the token says that it stays there, and that it
/// signs nothing which gives back what was signed (`CKA_SIGN_RECOVER`, a use
/// KMIP does not have). It is read, and not assumed. `made`: this very call made
/// it, in the token.
///
/// For a key that is made, that is also that it never could leave
/// (`CKA_ALWAYS_SENSITIVE` and `CKA_NEVER_EXTRACTABLE`). A token may not have
/// the two. If `unknown_history` lets it, `CKA_LOCAL` is taken in their place:
/// the key was made there, and it was asked to be sensitive and not
/// extractable, which PKCS#11 lets nobody undo (2.40, tables 25 and 27). Of a
/// key that is brought nothing says what it was before, so there is nothing to
/// take.
pub(crate) fn stays(
    session: &Session,
    handle: ObjectHandle,
    made: bool,
    unknown_history: bool,
) -> Result<(), BackendError> {
    use AttributeType as T;
    let history = [
        (T::AlwaysSensitive, Attribute::AlwaysSensitive(true)),
        (T::NeverExtractable, Attribute::NeverExtractable(true)),
    ];
    let mut wanted = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
    ];
    let mut asked = vec![T::Token, T::Private, T::Sensitive, T::Extractable, T::Local];
    asked.extend(history.iter().map(|(kind, _)| *kind));
    // Only a private key may have it.
    asked.push(T::SignRecover);
    let said = session.get_attributes(handle, &asked).map_err(read)?;
    for (kind, never) in history {
        if said.iter().any(|it| it.attribute_type() == kind) {
            wanted.extend(made.then_some(never));
            continue;
        }
        // Asked alone: "it does not have it" and "it does not say it" have two
        // codes, and of several attributes a token gives either.
        let info = session.get_attribute_info(handle, &[kind]).map_err(read)?;
        if !matches!(info[..], [AttributeInfo::TypeInvalid]) {
            return Err(unsupported(format!(
                "the token does not say {kind} of the key"
            )));
        }
        if !made {
            return Err(unsupported(format!(
                "the token does not have {kind}: what a key that is brought was before cannot be \
                 known, and this plugin only makes keys in such a token"
            )));
        }
        if !unknown_history {
            return Err(unsupported(format!(
                "the token does not have {kind}, so it cannot be seen that the key never could \
                 leave it. The setting \"accept_unknown_key_history\" takes the keys it makes \
                 without that"
            )));
        }
        wanted.push(Attribute::Local(true));
    }
    let stays = wanted.iter().all(|attribute| said.contains(attribute))
        && !said.contains(&Attribute::SignRecover(true));
    stays.then_some(()).ok_or_else(|| {
        unsupported("the token made a key that can leave it, or does not say that it cannot")
    })
}

#[cfg(test)]
mod tests {
    use cryptoki::context::Function;

    use super::*;

    #[test]
    fn a_reference_goes_and_comes_and_another_is_not_a_key() {
        let reference = Reference {
            kind: Kind::Ec,
            bits: 521,
            id: vec![1, 2, 3],
        };
        let of = |by, name: &str| Known {
            by,
            name: name.to_owned(),
        };
        let serial = |name| of(KnownBy::Serial, name);
        let key = reference.write(&serial("0042"));
        assert_eq!(key.0, b"\x01\x05\x02\x09\x040042\x01\x02\x03");
        assert_eq!(Reference::read(&key, &serial("0042")).unwrap(), reference);
        assert_eq!(reference.curve(), Some(RecommendedCurve::P521));
        for (bytes, token) in [
            (&key.0[..], "0043"),
            (&key.0[..9], "0042"),
            (&key.0[..4], "0042"),
            (&[], "0042"),
            (b"\x03\x05\x02\x09\x040042\x01", "0042"),
            (b"\x01\x09\x02\x09\x040042\x01", "0042"),
        ] {
            let refused = Reference::read(&KeyRef(bytes.to_vec()), &serial(token)).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::KeyNotFound, "{bytes:?}");
        }

        // Of a token that is known by its label. The two are not mixed, even
        // with one name, and no key is said to be gone for it.
        let label = of(KnownBy::Label, "0042");
        let by_label = reference.write(&label);
        assert_eq!(Reference::read(&by_label, &label).unwrap(), reference);
        for (key, token) in [(&key, &label), (&by_label, &serial("0042"))] {
            let refused = Reference::read(key, token).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::Internal);
        }
        let another = Reference::read(&by_label, &of(KnownBy::Label, "0043"));
        assert_eq!(another.unwrap_err().kind, ErrorKind::KeyNotFound);
    }

    #[test]
    fn a_usage_mask_goes_to_attributes_and_back() {
        use CryptographicUsageMask as M;
        for (class, mask, other) in [
            (
                ObjectClass::SECRET_KEY,
                M::ENCRYPT | M::MAC_VERIFY | M::DERIVE_KEY,
                M::SIGN,
            ),
            (ObjectClass::PRIVATE_KEY, M::SIGN | M::DECRYPT, M::ENCRYPT),
        ] {
            let template = usage_template(class, mask).unwrap();
            assert_eq!(
                template.len(),
                uses(class).len(),
                "each use, or its absence"
            );
            assert_eq!(usage_of(class, &template), mask);
            let refused = usage_template(class, mask | other).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::UnsupportedParameters);
        }
    }

    #[test]
    fn a_template_a_token_refuses_is_asked_again_without_what_only_says_no() {
        use std::cell::RefCell;
        let spec = KeySpec::new(KeyClass::Private, Some(A::Ec.into()), 256);
        let id = ObjectId("an-object".to_owned());
        let sign = CryptographicUsageMask::SIGN;
        let refused = |reason| Error::Pkcs11(reason, Function::GenerateKeyPair);
        // The answers of the token, and what it was asked each time.
        let run = |kind, answers: &[Result<u8, RvError>]| {
            let mut private = staying(kind, &spec, &id, &[1], sign).unwrap();
            let mut public = public(&id, &[1]);
            let asked = RefCell::new(Vec::new());
            let made = make(kind, [&mut public, &mut private], |public, private| {
                asked.borrow_mut().push([public.to_vec(), private.to_vec()]);
                answers[asked.borrow().len() - 1].map_err(refused)
            });
            (made, asked.into_inner())
        };
        let (made, asked) = run(Kind::Ec, &[Err(RvError::TemplateInconsistent), Ok(7)]);
        assert_eq!(made.unwrap(), 7);
        let [public, private] = &asked[1];
        for gone in [
            Attribute::Private(false),
            Attribute::VerifyRecover(false),
            Attribute::Encrypt(false),
            Attribute::Wrap(false),
        ] {
            assert!(asked[0][0].contains(&gone) && !public.contains(&gone));
        }
        for gone in [
            Attribute::SignRecover(false),
            Attribute::Decrypt(false),
            Attribute::Unwrap(false),
        ] {
            assert!(asked[0][1].contains(&gone) && !private.contains(&gone));
        }
        // What holds the key is always asked for, and so is a use it may have.
        for stays in [
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Derive(false),
        ] {
            assert!(private.contains(&stays), "{stays:?}");
        }
        let (_, asked) = run(Kind::Rsa, &[Err(RvError::AttributeTypeInvalid), Ok(7)]);
        assert!(asked[1][1].contains(&Attribute::Decrypt(false)));

        // Twice, and no more; and never after an answer that may hide a key.
        let no = Err(RvError::TemplateInconsistent);
        let (made, asked) = run(Kind::Ec, &[no, no]);
        assert_eq!(made.unwrap_err().kind, ErrorKind::UnsupportedParameters);
        assert_eq!(asked.len(), 2);
        let (made, asked) = run(Kind::Ec, &[Err(RvError::FunctionFailed)]);
        assert_eq!(made.unwrap_err().kind, ErrorKind::OutcomeUnknown);
        assert_eq!(asked.len(), 1);
    }

    #[test]
    fn an_identifier_of_the_token_says_who_made_the_key_and_its_mac() {
        let of = |algorithm: A| KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), 512);
        for (mac, ..) in MACS {
            let id = new_id(&of(mac), &[7; RANDOM]);
            assert!(is_ours(&id));
            assert_eq!(mac_in(&id), Some(mac));
        }
        let aes = new_id(&of(A::Aes), &[7; RANDOM]);
        assert!(is_ours(&aes));
        assert_eq!(mac_in(&aes), None);
        assert!(!is_ours(&aes[1..]) && !is_ours(&[7; RANDOM]));
        assert_eq!(mac_in(&[9; RANDOM]), None);
    }

    #[test]
    fn a_key_that_does_more_than_was_asked_is_not_the_one() {
        let facts = seen(&aes(true, false)).unwrap().facts;
        let encrypt = CryptographicUsageMask::ENCRYPT;
        assert!(does(&facts, encrypt));
        assert!(!does(&facts, encrypt | CryptographicUsageMask::DECRYPT));
        let mut more = aes(true, false);
        more.push(Attribute::Sign(true));
        assert!(!does(&seen(&more).unwrap().facts, encrypt));
    }

    fn aes(sensitive: bool, extractable: bool) -> Vec<Attribute> {
        vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Id(vec![0xAB, 0x01]),
            Attribute::Label(b"an-object".to_vec()),
            Attribute::KeyType(KeyType::AES),
            Attribute::ValueLen(Ulong::try_from(32_usize).unwrap()),
            Attribute::Sensitive(sensitive),
            Attribute::Extractable(extractable),
            Attribute::Encrypt(true),
            Attribute::Decrypt(false),
        ]
    }

    #[test]
    fn the_facts_of_a_key_are_read_from_its_attributes() {
        let key = seen(&aes(true, false)).unwrap();
        assert_eq!(key.reference.id, [0xAB, 0x01]);
        assert_eq!(key.label, Some(ObjectId("an-object".to_owned())));
        assert_eq!(key.facts.spec.length_bits, 256);
        assert!(!key.facts.extractable);
        assert!(key.facts.digests.is_empty());
        assert_eq!(key.facts.backend_id.as_deref(), Some("CKA_ID ab01"));
        let mask = Kmip::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
        assert_eq!(key.facts.kept, [mask]);
        // One attribute that lets it out is enough for it to be able to.
        for (sensitive, extractable) in [(true, true), (false, false), (false, true)] {
            let key = seen(&aes(sensitive, extractable)).unwrap();
            assert!(key.facts.extractable, "{sensitive} {extractable}");
        }
    }

    #[test]
    fn what_the_plugin_cannot_refer_to_is_not_a_key_of_its_own() {
        let without = |index: usize| {
            let mut attributes = aes(true, false);
            attributes.remove(index);
            seen(&attributes)
        };
        assert!(without(0).is_none());
        assert!(without(1).is_none());
        assert!(without(4).is_none());

        // A key of a MAC that does not say which, or says two.
        let mut secret = aes(true, false);
        secret[3] = Attribute::KeyType(KeyType::GENERIC_SECRET);
        assert!(seen(&secret).is_none());
        let sha256 = MechanismType::SHA256_HMAC;
        let two = vec![sha256, MechanismType::SHA512_HMAC];
        secret.push(Attribute::AllowedMechanisms(two));
        assert!(seen(&secret).is_none());
        secret.push(Attribute::AllowedMechanisms(vec![sha256]));
        let algorithm = |secret: &[Attribute]| seen(secret).unwrap().facts.spec.algorithm;
        assert_eq!(algorithm(&secret), Some(A::HmacSha256.into()));
        // In a token that does not have the attribute, the `CKA_ID` says it.
        secret.truncate(secret.len() - 2);
        let spec = KeySpec::new(KeyClass::Symmetric, Some(A::HmacSha384.into()), 384);
        secret[1] = Attribute::Id(new_id(&spec, &[1; RANDOM]));
        assert_eq!(algorithm(&secret), Some(A::HmacSha384.into()));

        // A label that is not text: the key is there, with no identifier.
        let mut not_text = aes(true, false);
        not_text[2] = Attribute::Label(vec![0xFF, 0xFE]);
        assert_eq!(seen(&not_text).unwrap().label, None);
    }

    /// The parts a private key is given to a token in, and what is read of
    /// them, are the same key: for each curve, and with a point that is in
    /// a DER OCTET STRING and one that is not.
    #[test]
    fn a_private_key_is_taken_apart_and_its_public_key_put_together() {
        let mut keys = vec![PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()];
        for (_, nid, _) in CURVES {
            let group = EcGroup::from_curve_name(nid).unwrap();
            keys.push(PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap());
        }
        for key in keys {
            let spec = spec_of(&key).unwrap();
            let pkcs8 = key.private_key_to_pkcs8().unwrap();
            let (private, public) = private_material(&pkcs8, &spec).unwrap();
            let mut read = private.0.clone();
            read.push(Attribute::Id(vec![1]));
            read.extend(public.iter().skip(2).cloned());
            let facts = seen(&read).unwrap().facts;
            assert_eq!(facts.spec, spec);
            let spki = key.public_key_to_der().unwrap();
            assert_eq!(facts.public_key.as_ref(), Some(&spki));

            for attribute in &mut read {
                if let Attribute::EcPoint(point) = attribute {
                    let start = point.len() - 1 - 2 * field_bytes(spec.length_bits);
                    point.drain(..start);
                    assert_eq!(point[0], 4);
                }
            }
            assert_eq!(seen(&read).unwrap().facts.public_key, Some(spki.clone()));

            // With one number and the sign of the other, alone and in its
            // OCTET STRING.
            if let Ok(ec) = key.ec_key() {
                let mut numbers = BigNumContext::new().unwrap();
                let form = openssl::ec::PointConversionForm::COMPRESSED;
                let point = ec.public_key().to_bytes(ec.group(), form, &mut numbers);
                let point = point.unwrap();
                let nid = ec.group().curve_name().unwrap();
                for point in [point.clone(), octet_string(&point)] {
                    let read = ec_public(nid, spec.length_bits, &point);
                    assert_eq!(read, Some(spki.clone()));
                }
            }

            // Another key than the request says.
            let mut other = spec.clone();
            other.length_bits += 8;
            let refused = private_material(&pkcs8, &other).err().unwrap();
            assert_eq!(refused.kind, ErrorKind::BadParameters);
        }
        let half = ec_public(Nid::X9_62_PRIME256V1, 256, &[4, 65, 4, 1]);
        assert_eq!(half, None);
        let mut off_the_curve = vec![4; 65];
        off_the_curve[1] = 9;
        assert_eq!(ec_public(Nid::X9_62_PRIME256V1, 256, &off_the_curve), None);
    }
}
