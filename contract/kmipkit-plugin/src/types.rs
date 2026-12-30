//! The types of the contract: what the server gives a backend and what a
//! backend answers.
//!
//! Most of them are `#[non_exhaustive]`, so that a later version of the
//! contract can add a field. Such a type is made with its `new`, and its
//! fields, which are public, are set afterwards.

use std::fmt;
use std::time::{Duration, Instant};

use kmipkit::Secret;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Digest};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, KeyRoleType,
    ProtectionStorageMask, RecommendedCurve, RevocationReasonCode, Tag,
};

use crate::derive::{DeriveMethod, PseudorandomFunction};
use crate::key_block::{CheckValue, KeyBlockHeader};

/// The version of the contract that this package defines.
///
/// While the major number is 0, a new version may break a plugin written
/// for the one before. Each change takes a written decision of the
/// project. 0.2 to 0.5 only add: a plugin in a process of its own that
/// speaks an older one works with a server that speaks 0.5, and is asked
/// nothing of what is newer.
pub const CONTRACT: ContractVersion = ContractVersion { major: 0, minor: 5 };

/// A version of the contract.
///
/// The minor number only adds: calls that answer
/// [`NotSupported`](crate::ErrorKind::NotSupported) until a plugin writes
/// them, fields and values. What is added and cannot be ignored safely has a
/// name, a [`Feature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContractVersion {
    /// Changes when a plugin written for the version before may stop working.
    pub major: u16,
    /// Changes when something is added.
    pub minor: u16,
}

impl fmt::Display for ContractVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// `Debug` for bytes that only their owner understands: it shows how many
/// there are, never which. A reference may hold a wrapped key.
macro_rules! opaque_debug {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "(<{} bytes>)"), self.0.len())
            }
        }
    };
}

// --- Who asks -----------------------------------------------------------------

/// Who asks, and until when the answer is useful. It comes with every call.
///
/// The server has already decided that the request is allowed. A backend
/// can use the context to apply a rule of its own and answer
/// [`Denied`](crate::ErrorKind::Denied), or to write the name in its own
/// log. It can only say no: nothing in the contract lets a backend allow
/// what the server refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Context<'a> {
    /// The number of the request, the same one the audit trail of the
    /// server shows.
    pub request: RequestId,
    /// The tenant. [`Context::DEFAULT_TENANT`] while the server has one.
    pub tenant: &'a str,
    /// The client that asks. `None` when the server itself asks: to finish
    /// or undo an operation that was cut, or to look at the backend.
    pub client: Option<&'a Client>,
    /// After this moment the answer is of no use. Inside the server nothing
    /// can cut a call short, so the backend must look at it: before it
    /// starts, and in whatever it waits for. See [`Context::remaining`].
    pub deadline: Instant,
    /// What the backend must understand to answer this call. A call with a
    /// feature that is not in [`Capabilities::understands`] is answered
    /// [`MustUnderstand`](crate::ErrorKind::MustUnderstand);
    /// [`checked`](crate::checked) does it.
    pub must: &'a [Feature],
}

impl<'a> Context<'a> {
    /// The name of the tenant while the server has only one.
    pub const DEFAULT_TENANT: &'static str = "default";

    /// A context for the server itself, in the default tenant, with nothing
    /// that must be understood.
    pub fn new(request: RequestId, deadline: Instant) -> Context<'a> {
        Context {
            request,
            tenant: Context::DEFAULT_TENANT,
            client: None,
            deadline,
            must: &[],
        }
    }

    /// The time left until the deadline; zero once it has passed. A backend
    /// uses it as the time limit of what it waits for (a socket, a session).
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

/// The number of a request. `Display` writes it as 32 hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId(pub [u8; 16]);

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The client of the server that asks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Client {
    /// Its name in the configuration of the server.
    pub name: String,
    /// The SHA-256 of its certificate.
    pub certificate_sha256: [u8; 32],
    /// The subject of its certificate.
    pub subject: String,
    /// The issuer of its certificate.
    pub issuer: String,
    /// Its user name, if it gave a user name and a password in KMIP.
    pub username: Option<String>,
}

impl Client {
    /// A client that gave no user name.
    pub fn new(
        name: impl Into<String>,
        certificate_sha256: [u8; 32],
        subject: impl Into<String>,
        issuer: impl Into<String>,
    ) -> Client {
        Client {
            name: name.into(),
            certificate_sha256,
            subject: subject.into(),
            issuer: issuer.into(),
            username: None,
        }
    }
}

// --- Keys ---------------------------------------------------------------------

/// What the server calls a key: the *Unique Identifier* of its object in KMIP
/// or, of an object that was imported with one of the client's, another the
/// server makes. The server chooses it before it calls the backend, never the
/// same for two keys, and gives it in every call about a key.
///
/// **That of a new key is a UUID as text**: 36 characters, each a digit, a
/// letter from `a` to `f` or a `-`. So it can be part of a name in a backend that
/// takes few characters. Only a key the backend had before the server may have
/// another: the label the backend gave for it. Since 0.4.
///
/// A backend that can label its keys writes it as the label
/// ([`Capabilities::labels`]): that is how a key is found again after a call
/// whose outcome nobody knows.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(pub String);

/// A reference: the bytes a backend gives the server to find a key again.
/// Only the plugin understands them.
///
/// The rules:
///
/// 1. The server stores a reference and gives it back as it is. It never
///    shows it to a client.
/// 2. It is good for ever: after the server, the plugin or the backend
///    restart.
/// 3. So it holds no slot number, no session number, nothing that changes
///    at a restart.
/// 4. Its first byte is the version of its format, which the plugin
///    chooses. A plugin accepts its old formats for ever.
/// 5. It is not empty and has at most [`KeyRef::MAX_BYTES`] bytes: a wrapped
///    key fits.
/// 6. A plugin that wants another reference for a key (a new master key, a
///    new format) says so in [`refresh_ref`](crate::Backend::refresh_ref).
///    The old one stays good.
///
/// `Debug` shows its length only.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KeyRef(pub Vec<u8>);
opaque_debug!(KeyRef);

impl KeyRef {
    /// The largest reference: 64 KiB.
    pub const MAX_BYTES: usize = 64 * 1024;
}

/// What kind of secret a key is. It fixes the format of its
/// [`Material`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyClass {
    /// A symmetric key. Material: the bytes of the key.
    Symmetric,
    /// A private key. Material: PKCS#8, in DER: a *PrivateKeyInfo* of
    /// version 0, with no attributes, which is what OpenSSL writes.
    ///
    /// Of ML-KEM it has the seed, the key as FIPS 203 expands it, or both (RFC
    /// 9935, section 6). [`import_key`](crate::Backend::import_key) takes the
    /// three, because the client may have no other: if a backend cannot keep
    /// one of them, it does not declare the import of these keys. A seed that
    /// is not of the key beside it is
    /// [`BadParameters`](crate::ErrorKind::BadParameters).
    /// [`export_key`](crate::Backend::export_key) gives the seed if the backend
    /// has it.
    Private,
    /// A KMIP *Secret Data* object, such as a password. Material: its bytes.
    SecretData,
    /// A KMIP *Opaque Object*. Material: its bytes.
    Opaque,
}

/// What a key is: its class, algorithm and size.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeySpec {
    /// The class.
    pub class: KeyClass,
    /// The algorithm. `None` for secret data and opaque objects.
    pub algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// The size, in bits: the KMIP *Cryptographic Length*. Of a private
    /// key, that of the modulus of RSA, of the prime `p` of DSA, and of the
    /// order of the curve: 256 for P-256, 521 for P-521, 256 for Ed25519. Of
    /// ML-KEM, that of the decapsulation key of FIPS 203: 19200 for
    /// ML-KEM-768.
    pub length_bits: u32,
    /// The curve, for a key on an elliptic curve. The algorithm of such a
    /// key is `EC`, whatever it is used for, or `Ed25519`, which has one
    /// curve and leaves this empty.
    pub curve: Option<Enumerated<RecommendedCurve>>,
}

impl KeySpec {
    /// A specification with no curve.
    pub fn new(
        class: KeyClass,
        algorithm: Option<Enumerated<CryptographicAlgorithm>>,
        length_bits: u32,
    ) -> KeySpec {
        KeySpec {
            class,
            algorithm,
            length_bits,
            curve: None,
        }
    }
}

/// The secret bytes of a key, in the one format of its class.
///
/// A plugin does not know the many key formats of KMIP: the server
/// converts. Symmetric keys, secret data and opaque objects are their bytes
/// and nothing else; a private key is PKCS#8 in DER
/// ([`KeyClass::Private`]). A public key is not material: it travels in
/// [`KeyFacts::public_key`] and in [`Verify::public_key`].
///
/// The bytes are erased from memory when the value is dropped, and `Debug`
/// does not show them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Material {
    /// The class, which says the format of the bytes.
    pub class: KeyClass,
    /// Whether the bytes are in the clear.
    pub form: MaterialForm,
    /// The bytes.
    pub bytes: Secret<Vec<u8>>,
}

impl Material {
    /// Material in the clear.
    pub fn clear(class: KeyClass, bytes: impl Into<Secret<Vec<u8>>>) -> Material {
        Material {
            class,
            form: MaterialForm::Clear,
            bytes: bytes.into(),
        }
    }
}

/// How the bytes of a [`Material`] are protected. A key that is wrapped is no
/// material: it has calls of its own, [`WrapKey`] and [`UnwrapKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MaterialForm {
    /// Not protected: the bytes are the key.
    Clear,
}

/// The request of [`create_key`](crate::Backend::create_key) and of
/// [`create_key_pair`](crate::Backend::create_key_pair), and the secret of an
/// [`Encapsulate`] and of a [`Decapsulate`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreateKey {
    /// The identifier of the new object. A backend with labels writes it as
    /// the label of the key.
    pub id: ObjectId,
    /// What to create. Of a pair, what the private key is.
    pub spec: KeySpec,
    /// What the key may be used for. Of a pair, the private key.
    pub usage: CryptographicUsageMask,
    /// `false`: the backend must never give the material of this key. The
    /// public key of a pair is always given.
    pub extractable: bool,
    /// How the client says it is going to use the key: the values of the KMIP
    /// attribute *Cryptographic Parameters* it gave. Empty: it did not say.
    /// Since 0.4.
    ///
    /// Those of a private key are as a call brings them, settled by the server
    /// ([`Sign`], [`Crypt`]), with the *Key Role Type* if there is one. Those
    /// that do not say enough to be settled, and those of any other key, are as
    /// the client wrote them.
    ///
    /// Most backends pass them over, because each call brings its own. They are
    /// for one that **fixes how a key is used when it makes it**: its mode, its
    /// padding, its hash, or its single use. The rule for it is *never against the
    /// client; in its silence, what the operator chose*:
    ///
    /// - The key is made for these, or it is not made:
    ///   [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters), also
    ///   if one key cannot be for all of them.
    /// - With none here, which is what most clients do, the plugin may take the
    ///   way that its operator wrote in its settings. With no such setting it is
    ///   `UnsupportedParameters`: the plugin does not choose by itself.
    /// - Either way, [`KeyFacts::parameters`] says which way the key has.
    pub parameters: Vec<CryptographicParameters>,
    /// What the key block of the key says of it, whole: the server fills in what
    /// the client did not say. `None`: the client said nothing of it, and a backend
    /// that must know it takes what its operator wrote, or answers
    /// [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters). It is
    /// only given to a backend with [`Capabilities::headers`]. Since 0.5.
    pub header: Option<KeyBlockHeader>,
}

impl CreateKey {
    /// A request to create a key.
    pub fn new(
        id: ObjectId,
        spec: KeySpec,
        usage: CryptographicUsageMask,
        extractable: bool,
    ) -> CreateKey {
        CreateKey {
            id,
            spec,
            usage,
            extractable,
            parameters: Vec::new(),
            header: None,
        }
    }
}

/// The request of [`import_key`](crate::Backend::import_key).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImportKey {
    /// The identifier of the new object. A backend with labels writes it as
    /// the label of the key.
    pub id: ObjectId,
    /// What the material is.
    pub spec: KeySpec,
    /// What the key may be used for.
    pub usage: CryptographicUsageMask,
    /// `false`: the backend must never give the material of this key.
    pub extractable: bool,
    /// The material to keep.
    pub material: Material,
    /// How the client says it is going to use the key, as in
    /// [`CreateKey::parameters`]. Since 0.4.
    pub parameters: Vec<CryptographicParameters>,
    /// What the key block of the key says of it, as in [`CreateKey::header`].
    /// Since 0.5.
    pub header: Option<KeyBlockHeader>,
}

impl ImportKey {
    /// A request to keep a key made elsewhere.
    pub fn new(
        id: ObjectId,
        spec: KeySpec,
        usage: CryptographicUsageMask,
        extractable: bool,
        material: Material,
    ) -> ImportKey {
        ImportKey {
            id,
            spec,
            usage,
            extractable,
            material,
            parameters: Vec::new(),
            header: None,
        }
    }
}

/// A key the backend has just created or imported.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Created {
    /// The reference to find it again.
    pub key: KeyRef,
    /// What was really created.
    pub facts: KeyFacts,
}

impl Created {
    /// A new key and its facts.
    pub fn new(key: KeyRef, facts: KeyFacts) -> Created {
        Created { key, facts }
    }
}

/// The facts of a key, as the backend states them. The server stores them
/// in its catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyFacts {
    /// What the key really is, which may differ from what was asked.
    pub spec: KeySpec,
    /// Whether the backend would give its material, in the clear
    /// ([`export_key`](crate::Backend::export_key)).
    pub extractable: bool,
    /// The public key, as a DER *SubjectPublicKeyInfo*, if the key is
    /// private: always there after
    /// [`create_key_pair`](crate::Backend::create_key_pair). The server
    /// answers a *Get* of the public key from its catalogue, even when the
    /// private key never leaves the backend.
    pub public_key: Option<Vec<u8>>,
    /// Digests of the material, if the backend can give them. A backend that
    /// cannot leaves this empty, and the object has no *Digest* attribute.
    pub digests: Vec<Digest>,
    /// The name of the key in the backend, for people to read.
    pub backend_id: Option<String>,
    /// The KMIP attributes the backend stores for this key, with their
    /// values: at least those of [`Capabilities::keeps`]. If somebody
    /// changed one behind the server's back, the server sees it here.
    ///
    /// A backend may give more than it keeps, and some of it moves with
    /// every change of the key: a KMIP server changes its *Last Change
    /// Date*. Two answers are equal only if nothing was done to the key
    /// between them.
    pub kept: Vec<Attribute>,
    /// **The only ways this key can be used in**, if the backend fixed them when
    /// it made it, whoever chose them: all of them, each as a call brings it.
    /// Empty: it fixed none. Since 0.4.
    ///
    /// The server keeps them. A request that asks the key for another way is
    /// refused before it reaches the backend, and before the server encrypts with
    /// the public key of the pair what this one would not decrypt. A backend that
    /// fixes a way and does not say it here lets that data be lost.
    pub parameters: Vec<CryptographicParameters>,
    /// Whether the backend would give it wrapped by another key
    /// ([`wrap_key`](crate::Backend::wrap_key), but for [`WrapWith::AsKept`],
    /// which gives it to nobody but the backend). Since 0.5.
    pub wrappable: bool,
    /// What the key block of the key says of it, if it has one: what was asked for, or
    /// what [answers it](KeyBlockHeader::answers). The server keeps it with the object,
    /// and it never changes. With the exportability `N` the key is not `wrappable`.
    /// Since 0.5.
    pub header: Option<KeyBlockHeader>,
    /// The check value of the key, if the backend gives it: a few bytes by which two
    /// people see that they have the same key. Since 0.5.
    pub check_value: Option<CheckValue>,
    /// What tells this key from any other: **the same for two keys of one algorithm that have the
    /// same bytes**, and another if they differ. From 16 to 64 bytes. Since 0.5.
    ///
    /// It is not of the object, the header nor the moment, nor of a key of the backend that changes. A digest
    /// does, or what the key itself makes of a constant, or a MAC under a key that is always the same; **a check value
    /// does not**, because two keys share one of three bytes.
    ///
    /// - **Of 3DES the bits of parity do not count**, and a key of 112 bits is that of 168 whose
    ///   last part is its first: they encrypt alike.
    /// - **Two algorithms may give the same bytes two fingerprints**, as a device does that makes it with
    ///   the cipher of the key. Not if the backend derives by a method that takes the bytes
    ///   whatever they are of: [`Hash`](crate::DeriveMethod::Hash), [`Hmac`](crate::DeriveMethod::Hmac),
    ///   [`Hkdf`](crate::DeriveMethod::Hkdf), [`Pbkdf2`](crate::DeriveMethod::Pbkdf2) or
    ///   a mode of NIST SP 800-108 with an HMAC. Then it is one for all, because one key would derive
    ///   what the other keeps.
    ///
    /// The server asks for it to see that two objects are the same key, so that one does not
    /// undo what the other keeps, and **shows it to nobody**. A backend that cannot say it leaves it
    /// empty: then the server has the [`digests`](KeyFacts::digests), or else the check value, and takes
    /// for one two keys that share it.
    pub fingerprint: Option<Vec<u8>>,
}

impl KeyFacts {
    /// Facts with no public key, no digest, no name, no kept attribute and no
    /// fixed way of use.
    pub fn new(spec: KeySpec, extractable: bool) -> KeyFacts {
        KeyFacts {
            spec,
            extractable,
            public_key: None,
            digests: Vec::new(),
            backend_id: None,
            kept: Vec::new(),
            parameters: Vec::new(),
            wrappable: false,
            header: None,
            check_value: None,
            fingerprint: None,
        }
    }

    /// The fingerprint, if it has the length of one: from 16 to 64 bytes. Of another the server
    /// believes nothing: a short one would be of several keys.
    ///
    /// # Errors
    ///
    /// The backend gives one of another length.
    pub fn whole_fingerprint(&self) -> Result<Option<&[u8]>, &'static str> {
        match &self.fingerprint {
            None => Ok(None),
            Some(all) if (16..=64).contains(&all.len()) => Ok(Some(all)),
            Some(_) => Err("the fingerprint of a key has from 16 to 64 bytes"),
        }
    }

    /// Whether the key may leave the backend for somebody else, in the clear or
    /// wrapped: what the KMIP attribute *Extractable* says.
    pub fn leaves(&self) -> bool {
        self.extractable || self.wrappable
    }
}

/// Whether a key that was made for this `way` of use ([`KeyFacts::parameters`])
/// is used in it when it is used with these parameters. What only one of the
/// two says is not looked at, but for the *KEM Algorithm*: a key that does not
/// say one is not for sharing secrets. Since 0.4.
///
/// The IV, the lengths of it and of the counter and the *P Source* do not tell one way
/// from another here. Nor does the *Key Role Type*, but for a CBC-MAC, where it says which
/// of ISO 9797-1 it is ([`Mac`]).
///
/// ```
/// use kmipkit_plugin::is_the_way;
/// use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
/// use kmipkit_plugin::kmipkit::spec::{BlockCipherMode, HashingAlgorithm};
///
/// let gcm = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Gcm);
/// let cbc = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Cbc);
/// assert!(is_the_way(&gcm, &gcm) && !is_the_way(&gcm, &cbc));
/// let more = gcm.clone().hashing_algorithm(HashingAlgorithm::Sha256);
/// assert!(is_the_way(&gcm, &more));
/// ```
pub fn is_the_way(way: &CryptographicParameters, used: &CryptographicParameters) -> bool {
    fn same<T: PartialEq>(way: &Option<T>, used: &Option<T>) -> bool {
        way.is_none() || used.is_none() || way == used
    }
    same(&way.block_cipher_mode, &used.block_cipher_mode)
        && same(&way.padding_method, &used.padding_method)
        && same(&way.hashing_algorithm, &used.hashing_algorithm)
        && same(
            &way.digital_signature_algorithm,
            &used.digital_signature_algorithm,
        )
        && same(&way.cryptographic_algorithm, &used.cryptographic_algorithm)
        && same(&way.tag_length, &used.tag_length)
        && same(&way.salt_length, &used.salt_length)
        && same(&way.mask_generator, &used.mask_generator)
        && same(
            &way.mask_generator_hashing_algorithm,
            &used.mask_generator_hashing_algorithm,
        )
        && way.kem_algorithm == used.kem_algorithm
        && (way.block_cipher_mode != Some(BlockCipherMode::CbcMac.into())
            || which_mac(way) == which_mac(used))
}

/// The role that tells one CBC-MAC from another: none is algorithm 1 of ISO 9797-1, which is
/// ISO 16609 too.
fn which_mac(parameters: &CryptographicParameters) -> Option<Enumerated<KeyRoleType>> {
    let first = [KeyRoleType::Mac16609, KeyRoleType::Mac97971];
    let role = parameters.key_role_type;
    role.filter(|role| !first.iter().any(|one| role == one))
}

/// What [`destroy_key`](crate::Backend::destroy_key) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Destroyed {
    /// The key is gone, or was gone already.
    Now,
    /// The backend will erase the key later, as some clouds do. The server
    /// accepts this answer only if its configuration allows it. A key that waits
    /// is answered so each time it is destroyed, with its date.
    ///
    /// Until then whoever runs the backend may bring the key back there, or erase
    /// it sooner. The server is not told, and the object stays *Destroyed*.
    Scheduled {
        /// When the key will be gone, in seconds since 1970-01-01 UTC.
        at: i64,
    },
}

// --- Wrapped keys -------------------------------------------------------------

/// How a key is wrapped, to declare it in [`Capabilities::wraps`] and
/// [`Capabilities::unwraps`]. Since 0.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WrapForm {
    /// [`WrapWith::KeyBlock`] and [`UnwrapWith::KeyBlock`].
    KeyBlock,
    /// [`WrapWith::Rsa`] and [`UnwrapWith::Rsa`].
    Rsa,
    /// [`WrapWith::AsKept`] and [`UnwrapWith::AsKept`].
    AsKept,
    /// [`WrapWith::Pkcs8`] and [`UnwrapWith::Pkcs8`], for private keys.
    Pkcs8,
}

/// The request of [`wrap_key`](crate::Backend::wrap_key). Since 0.5.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WrapKey {
    /// What it is wrapped with.
    pub with: WrapWith,
    /// In a key block: the *Mode of Use* that it says, which is less than that of the key. `None`:
    /// that of the key. The server asks for it of a key that may do less now than when it was
    /// made. A backend that cannot answers
    /// [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters), and gives nothing.
    pub mode_of_use: Option<char>,
}

impl WrapKey {
    /// A request to wrap a key.
    pub fn new(with: WrapWith) -> WrapKey {
        WrapKey {
            with,
            mode_of_use: None,
        }
    }
}

/// What a key is wrapped with. A later contract may add another: a backend
/// answers [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters) to
/// one it does not know. Since 0.5.
///
/// `Debug` shows the lengths of the reference and of the public key.
#[derive(Clone, PartialEq, Eq)]
// There is one for each call: boxing the parameters would only be a nuisance.
#[allow(clippy::large_enum_variant)]
#[non_exhaustive]
pub enum WrapWith {
    /// Under another key of the backend, in a key block of ASC X9.143, which was
    /// TR-31 before. Its version is what the key that wraps gives: `D` for AES, and
    /// `B` for 3DES. Its header is [`KeyFacts::header`] of the key, or one that
    /// [gives no more](KeyBlockHeader::gives_no_more_than).
    KeyBlock {
        /// The identifier of the key that wraps.
        id: ObjectId,
        /// Its reference.
        key: KeyRef,
    },
    /// Encrypted with a public key of RSA and *OAEP*: the bytes of a symmetric key
    /// and nothing else.
    Rsa {
        /// The public key, as a DER *SubjectPublicKeyInfo*.
        public_key: Vec<u8>,
        /// How, settled as for a [`Crypt`] with RSA.
        parameters: CryptographicParameters,
    },
    /// As the backend keeps it, under a key that never leaves the backend: what
    /// other programs give to the same backend to use the key. Only a backend that
    /// keeps no key has a reason to give it.
    AsKept,
    /// A private key, under an AES key of the backend: its PKCS#8 (the `PrivateKeyInfo` in DER that
    /// [`Material`] has), encrypted with *AES Key Wrap with Padding* and its default IV (RFC 5649;
    /// *KWP* in NIST SP 800-38F). It is what a token of PKCS#11 gives with
    /// `CKM_AES_KEY_WRAP_KWP`.
    ///
    /// It has no place for what a key block says: whoever gets the key has it for anything.
    Pkcs8 {
        /// The identifier of the key that wraps.
        id: ObjectId,
        /// Its reference.
        key: KeyRef,
    },
}

impl WrapWith {
    /// Which of the forms it is.
    pub fn form(&self) -> WrapForm {
        match self {
            WrapWith::KeyBlock { .. } => WrapForm::KeyBlock,
            WrapWith::Rsa { .. } => WrapForm::Rsa,
            WrapWith::AsKept => WrapForm::AsKept,
            WrapWith::Pkcs8 { .. } => WrapForm::Pkcs8,
        }
    }
}

impl fmt::Debug for WrapWith {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WrapWith::KeyBlock { id, key } => f
                .debug_struct("KeyBlock")
                .field("id", id)
                .field("key", key)
                .finish(),
            WrapWith::Rsa {
                public_key,
                parameters,
            } => f
                .debug_struct("Rsa")
                .field("public_key", &Length(public_key))
                .field("parameters", parameters)
                .finish(),
            WrapWith::AsKept => f.write_str("AsKept"),
            WrapWith::Pkcs8 { id, key } => f
                .debug_struct("Pkcs8")
                .field("id", id)
                .field("key", key)
                .finish(),
        }
    }
}

/// The answer of [`wrap_key`](crate::Backend::wrap_key). `Debug` shows its
/// length. Since 0.5.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Wrapped {
    /// The wrapped key: the text of a key block, in ASCII, from its version to the
    /// last digit of its MAC; what RSA encrypted; or, as the backend keeps it, the
    /// bytes that its own commands take.
    pub bytes: Vec<u8>,
    /// What the key block that was made says of the key. It may not be what the
    /// facts of the key say: some backends turn its mode of use round. `None`: it is no
    /// key block.
    pub header: Option<KeyBlockHeader>,
}

impl Wrapped {
    /// A wrapped key that is no key block.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Wrapped {
        Wrapped {
            bytes: bytes.into(),
            header: None,
        }
    }
}

impl fmt::Debug for Wrapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wrapped")
            .field("bytes", &Length(&self.bytes))
            .field("header", &self.header)
            .finish()
    }
}

/// The request of [`unwrap_key`](crate::Backend::unwrap_key): a key that comes
/// wrapped, to be kept as one more of the backend. Since 0.5.
///
/// What the wrapped key says of itself decides. What the client said is here so
/// that a backend can tell what the wrapped key does not say, and refuse what
/// contradicts it: [`BadParameters`](crate::ErrorKind::BadParameters). The server
/// looks at the answer too.
///
/// `Debug` shows the length of the wrapped key.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnwrapKey {
    /// The identifier of the new object, as in [`CreateKey::id`].
    pub id: ObjectId,
    /// The class of the key.
    pub class: KeyClass,
    /// What the client says the key is. `None`: it did not say, and the wrapped key
    /// has to. With [`UnwrapWith::Rsa`] it is always there.
    pub spec: Option<KeySpec>,
    /// What the key may be used for.
    pub usage: CryptographicUsageMask,
    /// `false`: the backend must never give the key, in the clear nor wrapped by
    /// another one.
    ///
    /// With [`UnwrapWith::AsKept`], `true` does not make a key leave that was made to stay:
    /// **one that is kept leaves only if what is kept says so**, by the exportability of its
    /// header or by a mark of the backend. Of a key that says nothing of it, the facts
    /// say that it stays.
    pub extractable: bool,
    /// How the client says it is going to use the key, as in
    /// [`CreateKey::parameters`].
    pub parameters: Vec<CryptographicParameters>,
    /// What its key block says, for a wrapped key that has none. Of one that is a
    /// key block, it is that of the block.
    pub header: Option<KeyBlockHeader>,
    /// What it was wrapped with.
    pub with: UnwrapWith,
    /// The wrapped key, in the form of [`Wrapped::bytes`].
    pub wrapped: Vec<u8>,
}

impl UnwrapKey {
    /// A request to keep a wrapped key of which nothing more is said.
    pub fn new(
        id: ObjectId,
        class: KeyClass,
        usage: CryptographicUsageMask,
        extractable: bool,
        with: UnwrapWith,
        wrapped: impl Into<Vec<u8>>,
    ) -> UnwrapKey {
        UnwrapKey {
            id,
            class,
            spec: None,
            usage,
            extractable,
            parameters: Vec::new(),
            header: None,
            with,
            wrapped: wrapped.into(),
        }
    }
}

impl fmt::Debug for UnwrapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrapKey")
            .field("id", &self.id)
            .field("class", &self.class)
            .field("spec", &self.spec)
            .field("usage", &self.usage)
            .field("extractable", &self.extractable)
            .field("parameters", &self.parameters)
            .field("header", &self.header)
            .field("with", &self.with)
            .field("wrapped", &Length(&self.wrapped))
            .finish()
    }
}

/// What a key that comes was wrapped with: the other side of [`WrapWith`]. Since
/// 0.5.
#[derive(Debug, Clone, PartialEq, Eq)]
// There is one for each call: boxing the parameters would only be a nuisance.
#[allow(clippy::large_enum_variant)]
#[non_exhaustive]
pub enum UnwrapWith {
    /// A key block, under a key of the backend.
    KeyBlock {
        /// The identifier of the key that unwraps.
        id: ObjectId,
        /// Its reference.
        key: KeyRef,
    },
    /// RSA and *OAEP*, with the public key of this private one of the backend.
    Rsa {
        /// The identifier of the private key.
        id: ObjectId,
        /// Its reference.
        key: KeyRef,
        /// How, settled as for a [`Crypt`] with RSA.
        parameters: CryptographicParameters,
    },
    /// As the backend keeps its keys: it was made by this backend, or by another with
    /// the same key of its own.
    AsKept,
    /// The PKCS#8 of a private key, under an AES key of the backend, as in
    /// [`WrapWith::Pkcs8`].
    Pkcs8 {
        /// The identifier of the key that unwraps.
        id: ObjectId,
        /// Its reference.
        key: KeyRef,
    },
}

impl UnwrapWith {
    /// Which of the forms it is.
    pub fn form(&self) -> WrapForm {
        match self {
            UnwrapWith::KeyBlock { .. } => WrapForm::KeyBlock,
            UnwrapWith::Rsa { .. } => WrapForm::Rsa,
            UnwrapWith::AsKept => WrapForm::AsKept,
            UnwrapWith::Pkcs8 { .. } => WrapForm::Pkcs8,
        }
    }
}

// --- State and attributes -----------------------------------------------------

/// A change of state, for a backend that has states of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StateChange {
    /// Pre-Active to Active.
    Activate,
    /// Active to Deactivated.
    Deactivate,
    /// The KMIP *Revoke*: to Compromised if the reason is a compromise, to
    /// Deactivated otherwise.
    Revoke {
        /// Why.
        reason: Enumerated<RevocationReasonCode>,
        /// When the key was compromised, in seconds since 1970-01-01 UTC.
        compromised_at: Option<i64>,
        /// A text for people.
        message: Option<String>,
    },
}

/// A change of the attributes a backend keeps itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttributeChange {
    /// Attributes to set, each with its new value. Together they are all
    /// the values of each tag that is here: a value the key had, of a tag
    /// that is here, and that is not, goes.
    pub set: Vec<Attribute>,
    /// Attributes to delete.
    pub delete: Vec<Tag>,
}

impl AttributeChange {
    /// A change of attributes.
    pub fn new(set: Vec<Attribute>, delete: Vec<Tag>) -> AttributeChange {
        AttributeChange { set, delete }
    }
}

// --- Use ----------------------------------------------------------------------

/// The request of [`crypt`](crate::Backend::crypt): data to encrypt or
/// decrypt.
///
/// `Debug` shows the length of the data, the IV and the tag, never the
/// bytes.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Crypt<'a> {
    /// Encrypt or decrypt.
    pub direction: Direction,
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// The KMIP *Cryptographic Parameters*, whole: mode, padding, tag
    /// length and the rest.
    pub parameters: &'a CryptographicParameters,
    /// The data: the plaintext to encrypt, or the ciphertext to decrypt.
    pub data: &'a [u8],
    /// The IV, counter or nonce. With long data, in the first piece. With
    /// none, a backend that encrypts chooses it and gives it in
    /// [`Crypted::iv`]. One that always chooses it says so in
    /// [`Capabilities::makes_iv`], and is given none.
    pub iv: Option<&'a [u8]>,
    /// The additional authenticated data. With long data, in the first
    /// piece.
    pub aad: Option<&'a [u8]>,
    /// The authentication tag to verify, when decrypting. With long data,
    /// in the last piece.
    pub tag: Option<&'a [u8]>,
}

impl<'a> Crypt<'a> {
    /// The whole data in one call, with no IV, additional data nor tag.
    pub fn new(
        direction: Direction,
        parameters: &'a CryptographicParameters,
        data: &'a [u8],
    ) -> Crypt<'a> {
        Crypt {
            direction,
            step: Step::Whole,
            parameters,
            data,
            iv: None,
            aad: None,
            tag: None,
        }
    }
}

impl fmt::Debug for Crypt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crypt")
            .field("direction", &self.direction)
            .field("step", &self.step)
            .field("parameters", &self.parameters)
            .field("data", &Length(self.data))
            .field("iv", &self.iv.map(Length))
            .field("aad", &self.aad.map(Length))
            .field("tag", &self.tag.map(Length))
            .finish()
    }
}

/// `Debug` for bytes of a request: how many there are, never which.
pub(crate) struct Length<'a>(pub(crate) &'a [u8]);

impl fmt::Debug for Length<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// The direction of a [`Crypt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Plaintext in, ciphertext out.
    Encrypt,
    /// Ciphertext in, plaintext out.
    Decrypt,
}

/// Which piece of the data a request carries: a [`Crypt`], a [`Sign`], a
/// [`Verify`], a [`Mac`] or a [`VerifyMac`]. Long data comes in pieces:
/// `Begin`, any number of `Continue`, `Finish`. The state between pieces
/// lives in the plugin, which lets it expire by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// All the data, in one call.
    Whole,
    /// The first piece. The answer carries the [`StreamRef`] of the rest.
    Begin,
    /// A piece in the middle. The answer carries the [`StreamRef`] to give
    /// with the next piece.
    Continue(StreamRef),
    /// The last piece.
    Finish(StreamRef),
}

/// The bytes a backend gives to recognise long data it is in the middle of.
/// Only the plugin understands them. `Debug` shows its length only.
///
/// It is good at most until the backend is closed, and for the call that
/// gave it. One the backend does not know, or knows no more, is
/// [`BadParameters`](crate::ErrorKind::BadParameters). It has at most
/// [`StreamRef::MAX_BYTES`] bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct StreamRef(pub Vec<u8>);
opaque_debug!(StreamRef);

impl StreamRef {
    /// The largest one: 4 KiB.
    pub const MAX_BYTES: usize = 4 * 1024;
}

/// The answer of [`crypt`](crate::Backend::crypt).
///
/// The data is erased from memory when the value is dropped, and `Debug`
/// shows neither it nor the IV nor the tag.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Crypted {
    /// The ciphertext, or the plaintext.
    pub data: Secret<Vec<u8>>,
    /// The IV, counter or nonce, if the backend chose it.
    pub iv: Option<Vec<u8>>,
    /// The authentication tag, after encrypting with a mode that has one.
    pub tag: Option<Vec<u8>>,
    /// After [`Step::Begin`] and [`Step::Continue`], the reference to give
    /// with the next piece. `None` after [`Step::Whole`] and
    /// [`Step::Finish`].
    pub stream: Option<StreamRef>,
}

impl Crypted {
    /// An answer with data and nothing else.
    pub fn new(data: impl Into<Secret<Vec<u8>>>) -> Crypted {
        Crypted {
            data: data.into(),
            iv: None,
            tag: None,
            stream: None,
        }
    }
}

impl fmt::Debug for Crypted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crypted")
            .field("data", &Length(&self.data))
            .field("iv", &self.iv.as_deref().map(Length))
            .field("tag", &self.tag.as_deref().map(Length))
            .field("stream", &self.stream)
            .finish()
    }
}

/// What is signed, or what a signature is of. `Debug` shows its length.
///
/// A later contract may add another. A backend answers
/// [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters) to one it
/// does not know, and never a signature of its bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ToSign<'a> {
    /// The data. The backend hashes it, with the *Hashing Algorithm* of the
    /// parameters.
    Data(&'a [u8]),
    /// The digest of the data, already made with the *Hashing Algorithm* of
    /// the parameters. The backend does not hash it again. It comes whole,
    /// with [`Step::Whole`]. If *External Mu* is true, it is the 64 bytes of
    /// the *mu* of ML-DSA (FIPS 204) and no digest of the data.
    Digest(&'a [u8]),
}

impl<'a> ToSign<'a> {
    /// The bytes, whichever they are.
    pub fn bytes(self) -> &'a [u8] {
        match self {
            ToSign::Data(bytes) | ToSign::Digest(bytes) => bytes,
        }
    }
}

impl fmt::Debug for ToSign<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            ToSign::Data(_) => "Data",
            ToSign::Digest(_) => "Digest",
        };
        f.debug_tuple(name).field(&Length(self.bytes())).finish()
    }
}

/// The request of [`sign`](crate::Backend::sign).
///
/// # The parameters of a signature
///
/// KMIP lets a client name a signature in several ways, and leave out what
/// it does not care for. The server has settled it. In a [`Sign`] and in a
/// [`Verify`]:
///
/// - *Cryptographic Algorithm* is there: `RSA`, `EC` or `Ed25519`, as in
///   the [`KeySpec`] of the key.
/// - *Digital Signature Algorithm* is not: it is written as the others.
/// - *Hashing Algorithm* is there, but with an algorithm that signs the data
///   itself: `Ed25519`, and ML-DSA and SLH-DSA in their pure form.
/// - With `RSA`, *Padding Method* is there: `PKCS1 v1.5` or `PSS`. With
///   `PSS`, *Mask Generator* is `MGF1`; and *Mask Generator Hashing
///   Algorithm* and *Salt Length* are always there in a [`Sign`]. In a
///   [`Verify`] one that is missing was not said by the client: the backend
///   takes what the signature has, and as the hash of the mask either the
///   *Hashing Algorithm* or SHA-1, the default of KMIP.
///
/// **A parameter that would change the result, and that the backend does not
/// apply, is
/// [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters)**: a
/// *Context String*, for one, or *Deterministic* that is true. A signature that
/// passed it over would be of something else than what was asked for. Only what
/// cannot change this signature is passed over: a *Padding Method* with a key
/// on a curve, or a flag that is false.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sign<'a> {
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// How to sign.
    pub parameters: &'a CryptographicParameters,
    /// What to sign.
    pub input: ToSign<'a>,
}

impl<'a> Sign<'a> {
    /// The whole data, or its digest, in one call.
    pub fn new(parameters: &'a CryptographicParameters, input: ToSign<'a>) -> Sign<'a> {
        Sign {
            step: Step::Whole,
            parameters,
            input,
        }
    }
}

/// The answer of [`sign`](crate::Backend::sign): the signature, or how to
/// go on.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Signed {
    /// The signature, after [`Step::Whole`] and [`Step::Finish`]. Of RSA,
    /// as many bytes as the modulus; on a curve, the DER *Ecdsa-Sig-Value*
    /// (a sequence of `r` and `s`), never `r` and `s` alone; of Ed25519, 64
    /// bytes.
    pub signature: Option<Vec<u8>>,
    /// The reference to give with the next piece, after [`Step::Begin`] and
    /// [`Step::Continue`].
    pub stream: Option<StreamRef>,
}

impl Signed {
    /// The signature.
    pub fn new(signature: Vec<u8>) -> Signed {
        Signed {
            signature: Some(signature),
            stream: None,
        }
    }

    /// The answer to a piece that is not the last.
    pub fn more(stream: StreamRef) -> Signed {
        Signed {
            signature: None,
            stream: Some(stream),
        }
    }
}

impl fmt::Debug for Signed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signed")
            .field("signature", &self.signature.as_deref().map(Length))
            .field("stream", &self.stream)
            .finish()
    }
}

/// The request of [`verify`](crate::Backend::verify): is this the signature
/// of this data?
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verify<'a> {
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// The public key, as a DER *SubjectPublicKeyInfo*. It comes with every
    /// piece. It says its algorithm, its size and its curve.
    pub public_key: &'a [u8],
    /// How it was signed. See [`Sign`].
    pub parameters: &'a CryptographicParameters,
    /// What was signed.
    pub input: ToSign<'a>,
    /// The signature, in the form of [`Signed::signature`]. It comes with
    /// [`Step::Whole`] and [`Step::Finish`], and with no other.
    pub signature: Option<&'a [u8]>,
}

impl<'a> Verify<'a> {
    /// The whole data, or its digest, in one call.
    pub fn new(
        public_key: &'a [u8],
        parameters: &'a CryptographicParameters,
        input: ToSign<'a>,
        signature: &'a [u8],
    ) -> Verify<'a> {
        Verify {
            step: Step::Whole,
            public_key,
            parameters,
            input,
            signature: Some(signature),
        }
    }
}

impl fmt::Debug for Verify<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verify")
            .field("step", &self.step)
            .field("public_key", &Length(self.public_key))
            .field("parameters", &self.parameters)
            .field("input", &self.input)
            .field("signature", &self.signature.map(Length))
            .finish()
    }
}

/// The answer of [`verify`](crate::Backend::verify) and of
/// [`verify_mac`](crate::Backend::verify_mac).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verified {
    /// Whether it is right, after [`Step::Whole`] and [`Step::Finish`].
    /// `false` is an answer, not an error: a signature that is of other
    /// data, of another length, or no signature at all.
    pub valid: Option<bool>,
    /// The reference to give with the next piece, after [`Step::Begin`] and
    /// [`Step::Continue`].
    pub stream: Option<StreamRef>,
}

impl Verified {
    /// Whether it is right.
    pub fn new(valid: bool) -> Verified {
        Verified {
            valid: Some(valid),
            stream: None,
        }
    }

    /// The answer to a piece that is not the last.
    pub fn more(stream: StreamRef) -> Verified {
        Verified {
            valid: None,
            stream: Some(stream),
        }
    }
}

/// The request of [`mac`](crate::Backend::mac).
///
/// The *Cryptographic Algorithm* of the parameters is always there, and
/// names the MAC: `HMAC-SHA256`, for one. The algorithm of the key may be
/// another: KMIP makes an HMAC with a key that says it is of AES. The
/// server has settled it, as for a [`Sign`], and what is said there of a
/// parameter the backend does not apply holds here: a *Tag Length*, for one.
///
/// # The MACs of a block cipher
///
/// Since 0.5. The *Cryptographic Algorithm* is that of the key, and the *Block Cipher Mode* is
/// there. **A backend declares those it makes in [`Capabilities::cipher_macs`]**, and is
/// asked for no other.
///
/// | *Block Cipher Mode* | *Key Role Type* | The MAC |
/// |---|---|---|
/// | `CMAC` | none | NIST SP 800-38B |
/// | `CBC-MAC` | none | Algorithm 1 of ISO/IEC 9797-1, and ISO 16609 |
/// | `CBC-MAC` | `MAC97972` to `MAC97975` | Algorithms 2 to 5 of ISO/IEC 9797-1, in its numbers of 1999, which are those of the usages `M2` to `M5` of a key block |
///
/// - Of a CBC-MAC the *Padding Method* is always there: `None`, and the data is whole
///   blocks, or `Zeros`.
/// - A *Tag Length*, in bytes, cuts the MAC: the first ones are given. The server asks for four
///   or more.
/// - In algorithms 2 to 5 a key of 3DES is two keys of DES: it has 112 bits.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mac<'a> {
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// Which MAC.
    pub parameters: &'a CryptographicParameters,
    /// The data.
    pub data: &'a [u8],
}

impl<'a> Mac<'a> {
    /// The whole data in one call.
    pub fn new(parameters: &'a CryptographicParameters, data: &'a [u8]) -> Mac<'a> {
        Mac {
            step: Step::Whole,
            parameters,
            data,
        }
    }
}

impl fmt::Debug for Mac<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mac")
            .field("step", &self.step)
            .field("parameters", &self.parameters)
            .field("data", &Length(self.data))
            .finish()
    }
}

/// The answer of [`mac`](crate::Backend::mac): the MAC, or how to go on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Maced {
    /// The whole MAC, never cut short, after [`Step::Whole`] and
    /// [`Step::Finish`].
    pub mac: Option<Secret<Vec<u8>>>,
    /// The reference to give with the next piece, after [`Step::Begin`] and
    /// [`Step::Continue`].
    pub stream: Option<StreamRef>,
}

impl Maced {
    /// The MAC.
    pub fn new(mac: impl Into<Secret<Vec<u8>>>) -> Maced {
        Maced {
            mac: Some(mac.into()),
            stream: None,
        }
    }

    /// The answer to a piece that is not the last.
    pub fn more(stream: StreamRef) -> Maced {
        Maced {
            mac: None,
            stream: Some(stream),
        }
    }
}

/// The request of [`verify_mac`](crate::Backend::verify_mac): is this the
/// MAC of this data?
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyMac<'a> {
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// Which MAC. See [`Mac`].
    pub parameters: &'a CryptographicParameters,
    /// The data.
    pub data: &'a [u8],
    /// The MAC to look at. It comes with [`Step::Whole`] and
    /// [`Step::Finish`], and with no other.
    pub mac: Option<&'a [u8]>,
}

impl<'a> VerifyMac<'a> {
    /// The whole data in one call.
    pub fn new(
        parameters: &'a CryptographicParameters,
        data: &'a [u8],
        mac: &'a [u8],
    ) -> VerifyMac<'a> {
        VerifyMac {
            step: Step::Whole,
            parameters,
            data,
            mac: Some(mac),
        }
    }
}

impl fmt::Debug for VerifyMac<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyMac")
            .field("step", &self.step)
            .field("parameters", &self.parameters)
            .field("data", &Length(self.data))
            .field("mac", &self.mac.map(Length))
            .finish()
    }
}

/// The request of [`encapsulate`](crate::Backend::encapsulate). Since 0.3.
///
/// # The parameters of an encapsulation
///
/// The server has settled them. *KEM Algorithm* is always there, and nothing
/// else is. It is the one of the key:
///
/// | Key | *KEM Algorithm* | The data | The secret |
/// |---|---|---|---|
/// | `RSA` | `RSASVE`, of NIST SP 800-56B Rev. 2, section 7.2.1 | As many bytes as the modulus | As many bytes as the modulus |
/// | `EC` | `DHKEM`, of RFC 9180, section 4.1, with the hash it has for the curve | The point of the ephemeral key, not compressed | 32, 48 or 64 bytes with P-256, P-384 or P-521 |
/// | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | `MLKEM`, of FIPS 203 | 768, 1088 or 1568 bytes | 32 bytes |
///
/// `Debug` shows the length of the public key.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Encapsulate<'a> {
    /// The new key that the secret is: its identifier, of class
    /// [`KeyClass::SecretData`] and with no algorithm, of the size the
    /// mechanism gives, its use, and whether it may leave.
    pub secret: CreateKey,
    /// Which mechanism.
    pub parameters: &'a CryptographicParameters,
    /// The public key, as a DER *SubjectPublicKeyInfo*. One of ML-KEM that
    /// fails the checks of FIPS 203, section 7.2, is
    /// [`BadParameters`](crate::ErrorKind::BadParameters).
    pub public_key: &'a [u8],
}

impl<'a> Encapsulate<'a> {
    /// A request for a secret to share with the owner of this key.
    pub fn new(
        secret: CreateKey,
        parameters: &'a CryptographicParameters,
        public_key: &'a [u8],
    ) -> Encapsulate<'a> {
        Encapsulate {
            secret,
            parameters,
            public_key,
        }
    }
}

impl fmt::Debug for Encapsulate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encapsulate")
            .field("secret", &self.secret)
            .field("parameters", &self.parameters)
            .field("public_key", &Length(self.public_key))
            .finish()
    }
}

/// The answer of [`encapsulate`](crate::Backend::encapsulate). Since 0.3.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Encapsulated {
    /// The secret, which the backend keeps.
    pub secret: Created,
    /// The data for the other party, who recovers the secret from it. It is
    /// not a secret.
    pub data: Vec<u8>,
}

impl Encapsulated {
    /// A new secret and the data that gives it to the other party.
    pub fn new(secret: Created, data: Vec<u8>) -> Encapsulated {
        Encapsulated { secret, data }
    }
}

impl fmt::Debug for Encapsulated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encapsulated")
            .field("secret", &self.secret)
            .field("data", &Length(&self.data))
            .finish()
    }
}

/// The request of [`decapsulate`](crate::Backend::decapsulate). Since 0.3.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Decapsulate<'a> {
    /// The new key that the secret is, as in [`Encapsulate::secret`].
    pub secret: CreateKey,
    /// Which mechanism. See [`Encapsulate`].
    pub parameters: &'a CryptographicParameters,
    /// The data that came from the other party ([`Encapsulated::data`]).
    pub data: &'a [u8],
}

impl<'a> Decapsulate<'a> {
    /// A request for the secret this data gives.
    pub fn new(
        secret: CreateKey,
        parameters: &'a CryptographicParameters,
        data: &'a [u8],
    ) -> Decapsulate<'a> {
        Decapsulate {
            secret,
            parameters,
            data,
        }
    }
}

impl fmt::Debug for Decapsulate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decapsulate")
            .field("secret", &self.secret)
            .field("parameters", &self.parameters)
            .field("data", &Length(self.data))
            .finish()
    }
}

// --- Listing ------------------------------------------------------------------

/// Where a page of [`list_keys`](crate::Backend::list_keys) ended. Only the
/// plugin understands it. `Debug` shows its length only. It has at most
/// [`Cursor::MAX_BYTES`] bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Cursor(pub Vec<u8>);
opaque_debug!(Cursor);

impl Cursor {
    /// The largest one: 16 KiB, and 4 KiB before 0.4. The place to go on from
    /// that a service gives may be long.
    pub const MAX_BYTES: usize = 16 * 1024;
}

/// A page of the keys of a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyPage {
    /// The keys of this page. It may be empty and not be the last.
    pub keys: Vec<Found>,
    /// Where to go on. `None`: this was the last page.
    pub next: Option<Cursor>,
}

impl KeyPage {
    /// A page.
    pub fn new(keys: Vec<Found>, next: Option<Cursor>) -> KeyPage {
        KeyPage { keys, next }
    }
}

/// A key found in the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Found {
    /// Its reference.
    pub key: KeyRef,
    /// Its label, if it has one: the [`ObjectId`] it was created with.
    pub id: Option<ObjectId>,
    /// Its facts.
    pub facts: KeyFacts,
}

impl Found {
    /// A key found.
    pub fn new(key: KeyRef, id: Option<ObjectId>, facts: KeyFacts) -> Found {
        Found { key, id, facts }
    }
}

// --- Who the plugin is and what its backend can do ----------------------------

/// Who a plugin is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PluginInfo {
    /// The name of the plugin. The catalogue of a server remembers the
    /// plugin it was made with, and does not open with another.
    pub name: String,
    /// Who wrote it.
    pub vendor: String,
    /// Its own version.
    pub version: String,
    /// The versions of the contract it speaks.
    pub contract: Vec<ContractVersion>,
}

impl PluginInfo {
    /// A plugin that speaks [`CONTRACT`], the version of this package.
    pub fn new(
        name: impl Into<String>,
        vendor: impl Into<String>,
        version: impl Into<String>,
    ) -> PluginInfo {
        PluginInfo {
            name: name.into(),
            vendor: vendor.into(),
            version: version.into(),
            contract: vec![CONTRACT],
        }
    }
}

/// What [`open`](crate::Plugin::open) receives.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// The `plugin` block of the configuration of the server, as JSON text.
    /// The server does not read it: its content is the plugin's. It may
    /// hold a password, so it is erased from memory when dropped and `Debug`
    /// does not show it.
    pub settings: Secret<String>,
    /// The version of the contract the server speaks.
    pub core: ContractVersion,
    /// What the server understands in an answer. A backend answers nothing
    /// that needs a [`Feature`] missing here.
    pub core_understands: Vec<Feature>,
}

impl Config {
    /// The configuration a server of this version of the contract gives.
    pub fn new(settings: impl Into<Secret<String>>) -> Config {
        Config {
            settings: settings.into(),
            core: CONTRACT,
            core_understands: Vec::new(),
        }
    }
}

/// What a backend can do. The server reads it once, after
/// [`open`](crate::Plugin::open): it must not change while the backend is
/// open, nor when the same server opens it again with the same settings.
/// Only [`loaded`](Capabilities::loaded) may: a server that finds another
/// thing changed does not use the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capabilities {
    /// The features the backend understands ([`Context::must`]).
    pub understands: Vec<Feature>,
    /// Where the material lives.
    pub storage: Storage,
    /// How the material is protected, in the values of the KMIP *Protection
    /// Storage Mask*: software, hardware and the rest.
    pub protection: ProtectionStorageMask,
    /// How many calls the backend takes at the same time: at least one. The
    /// server never sends more; the others wait.
    pub max_concurrent: u32,
    /// The largest request or answer the backend takes, of any call: at least
    /// one byte. The calls that take less are in [`limits`](Capabilities::limits).
    /// Of a mode or an algorithm that takes less than its call, the backend
    /// answers [`NoSpace`](crate::ErrorKind::NoSpace) itself, and the client is
    /// told the same.
    ///
    /// What counts is the data: of a request with its additional data, if it
    /// has them, or the material of a key. **Nothing else does**: neither an IV,
    /// a tag, a signature, a MAC nor a public key. So what a backend encrypts it
    /// can decrypt, and what it signs it can verify, however near the limit.
    /// Until 0.4 [`checked`](crate::checked) counted all of it.
    pub max_message_bytes: u32,
    /// Whether the backend writes the [`ObjectId`] of a key as its label.
    /// With labels, repeating a creation creates nothing
    /// ([`AlreadyExists`](crate::ErrorKind::AlreadyExists)) and
    /// [`find_key`](crate::Backend::find_key) finds a key by its
    /// identifier. The backend need not keep a label unique: `find_key`
    /// answers every key that has it.
    pub labels: bool,
    /// Whether the backend can list its keys.
    pub listing: Listing,
    /// The KMIP attributes the backend keeps **and applies** itself. With
    /// [`Tag::State`] here, the server calls
    /// [`set_state`](crate::Backend::set_state) before it changes the state
    /// in its catalogue; with any other attribute,
    /// [`set_attributes`](crate::Backend::set_attributes). One that the backend
    /// applies and cannot change is not here, and the server keeps it alone: a use
    /// that was taken from the usage mask is refused by the server, and one that
    /// was added, by the backend.
    pub keeps: Vec<Tag>,
    /// What [`destroy_key`](crate::Backend::destroy_key) does.
    pub destroy: DestroyKind,
    /// The optional calls the backend answers, and for which keys. A call
    /// that is not here is not passed to the backend.
    pub supports: Vec<Support>,
    /// The libraries of others the plugin has loaded, such as the PKCS#11
    /// library of a vendor.
    pub loaded: Vec<LoadedLibrary>,
    /// The ways the private keys of the backend undo RSA with *OAEP*, if they do
    /// not undo them all. Empty: they undo any two of SHA-1, SHA-224, SHA-256,
    /// SHA-384 and SHA-512, with any *P Source*. Since 0.4.
    ///
    /// **The server encrypts with the public key by itself**, so the refusal of
    /// the backend comes when it decrypts, and by then the data is lost. With
    /// this list the server refuses to encrypt so. It is of every key: a backend
    /// that fixes the way of each says it in [`KeyFacts::parameters`].
    pub oaep: Vec<Oaep>,
    /// The calls that take less data than
    /// [`max_message_bytes`](Capabilities::max_message_bytes), each with the
    /// most it takes, counted in the same way. Empty: all take the same. Since
    /// 0.4.
    pub limits: Vec<(Call, u32)>,
    /// The modes in which the backend always chooses the IV of what it encrypts,
    /// and takes none. Empty: it takes the one it is given. Since 0.4.
    ///
    /// A client that gives one in such a mode is refused before the backend is
    /// asked, and told to leave it out. It is never encrypted with another in
    /// silence. To decrypt, the IV comes as always.
    pub makes_iv: Vec<Enumerated<BlockCipherMode>>,
    /// Which backend this is, among those the settings of the plugin could name:
    /// the account and the region, the cluster, the serial number of the token.
    /// `None`: it cannot be said. Since 0.4.
    ///
    /// The server keeps it with the catalogue, and does not start with another
    /// unless its operator accepts it. In another backend every key looks lost,
    /// and a *Destroy* seems done while the key stays in the first one.
    ///
    /// One line, up to [`MAX_IDENTITY_BYTES`](Capabilities::MAX_IDENTITY_BYTES),
    /// that a person can read: it is in the log and in the catalogue, so it has
    /// no secret. It stays the same for as long as the keys are there: not the
    /// name of a node, nor a version.
    pub identity: Option<String>,
    /// The forms in which [`wrap_key`](crate::Backend::wrap_key) gives a key. One
    /// that is not here is not asked for. Since 0.5.
    pub wraps: Vec<WrapForm>,
    /// The forms in which [`unwrap_key`](crate::Backend::unwrap_key) takes one. Since
    /// 0.5.
    ///
    /// A backend that takes no key in the clear does not declare
    /// [`Call::ImportKey`].
    pub unwraps: Vec<WrapForm>,
    /// Whether the keys of the backend have what a key block says
    /// ([`KeyFacts::header`]) and are used by it. Without it, a client that asks for
    /// one is refused: a key for PINs would be made as any other. Since 0.5.
    pub headers: bool,
    /// The MACs of a block cipher that the backend makes and verifies
    /// ([`Mac`]), if it declares [`Call::Mac`] or [`Call::VerifyMac`]. One that is not here is
    /// not asked for. Since 0.5.
    pub cipher_macs: Vec<CipherMac>,
    /// The methods with which [`derive_key`](crate::Backend::derive_key) derives a key. One that
    /// is not here is not asked for. Since 0.5.
    pub derives: Vec<DeriveMethod>,
    /// The function of each mode of NIST SP 800-108 among them: an HMAC, a CMAC, or a line for
    /// each of the two. A mode that is not here has both. Since 0.5.
    pub derives_with: Vec<(DeriveMethod, PseudorandomFunction)>,
    /// The curves on which it makes keys, takes them and signs, besides P-256, P-384 and P-521.
    /// [`supports`](Capabilities::supports) has the bits of a curve, and two may have the same:
    /// a private key on one that is not here is neither made nor brought. Since 0.5.
    pub curves: Vec<Enumerated<RecommendedCurve>>,
}

/// A MAC of a block cipher ([`Capabilities::cipher_macs`]), in the words of the parameters
/// of a [`Mac`]. Since 0.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherMac {
    /// The cipher, which is that of the key.
    pub algorithm: Enumerated<CryptographicAlgorithm>,
    /// `CMAC` or `CBC-MAC`.
    pub mode: Enumerated<BlockCipherMode>,
    /// Which one of ISO/IEC 9797-1. `None`: algorithm 1, or a CMAC.
    pub role: Option<Enumerated<KeyRoleType>>,
}

impl CipherMac {
    /// A CMAC.
    pub fn cmac(algorithm: CryptographicAlgorithm) -> CipherMac {
        CipherMac {
            algorithm: algorithm.into(),
            mode: BlockCipherMode::Cmac.into(),
            role: None,
        }
    }

    /// A MAC of ISO/IEC 9797-1. `None`: its algorithm 1.
    pub fn cbc_mac(algorithm: CryptographicAlgorithm, role: Option<KeyRoleType>) -> CipherMac {
        CipherMac {
            algorithm: algorithm.into(),
            mode: BlockCipherMode::CbcMac.into(),
            role: role.map(Into::into),
        }
    }
}

impl Capabilities {
    /// A backend that declares nothing optional: no feature, no label, no
    /// listing, no kept attribute, no optional call, no loaded library, no
    /// identity, and keys that are destroyed at once.
    pub fn new(
        storage: Storage,
        protection: ProtectionStorageMask,
        max_concurrent: u32,
        max_message_bytes: u32,
    ) -> Capabilities {
        Capabilities {
            understands: Vec::new(),
            storage,
            protection,
            max_concurrent,
            max_message_bytes,
            labels: false,
            listing: Listing::No,
            keeps: Vec::new(),
            destroy: DestroyKind::Immediate,
            supports: Vec::new(),
            loaded: Vec::new(),
            oaep: Vec::new(),
            limits: Vec::new(),
            makes_iv: Vec::new(),
            identity: None,
            wraps: Vec::new(),
            unwraps: Vec::new(),
            headers: false,
            cipher_macs: Vec::new(),
            derives: Vec::new(),
            derives_with: Vec::new(),
            curves: Vec::new(),
        }
    }

    /// The longest [`identity`](Capabilities::identity).
    pub const MAX_IDENTITY_BYTES: usize = 1024;

    /// Whether `supports` has an entry for this call.
    pub fn declares(&self, call: Call) -> bool {
        self.supports.iter().any(|support| support.call == call)
    }

    /// The most data of this call: the least of `max_message_bytes` and what
    /// `limits` says of it.
    ///
    /// ```
    /// use kmipkit_plugin::kmipkit::spec::ProtectionStorageMask;
    /// use kmipkit_plugin::{Call, Capabilities, Storage};
    ///
    /// let hardware = ProtectionStorageMask::HARDWARE;
    /// let mut capabilities = Capabilities::new(Storage::Resident, hardware, 1, 16384);
    /// capabilities.limits = vec![(Call::Crypt, 8192)];
    /// assert_eq!(capabilities.most_bytes(Call::Crypt), 8192);
    /// assert_eq!(capabilities.most_bytes(Call::Mac), 16384);
    /// ```
    pub fn most_bytes(&self, call: Call) -> u32 {
        let of_the_call = self.limits.iter().filter(|(limited, _)| *limited == call);
        let least = of_the_call.map(|(_, bytes)| *bytes).min();
        least.map_or(self.max_message_bytes, |bytes| {
            bytes.min(self.max_message_bytes)
        })
    }

    /// Whether the backend makes the MAC of a block cipher that these parameters ask for,
    /// which are settled ([`Mac`]).
    ///
    /// ```
    /// use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
    /// use kmipkit_plugin::kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, KeyRoleType};
    /// use kmipkit_plugin::kmipkit::spec::ProtectionStorageMask;
    /// use kmipkit_plugin::{Capabilities, CipherMac, Storage};
    ///
    /// let hardware = ProtectionStorageMask::HARDWARE;
    /// let mut capabilities = Capabilities::new(Storage::Resident, hardware, 1, 4096);
    /// let aes = CryptographicAlgorithm::Aes;
    /// capabilities.cipher_macs = vec![CipherMac::cbc_mac(aes, None)];
    /// let mut asked = CryptographicParameters::new()
    ///     .cryptographic_algorithm(aes)
    ///     .block_cipher_mode(BlockCipherMode::CbcMac);
    /// assert!(capabilities.makes_cipher_mac(&asked));
    /// asked.key_role_type = Some(KeyRoleType::Mac97973.into());
    /// assert!(!capabilities.makes_cipher_mac(&asked));
    /// ```
    pub fn makes_cipher_mac(&self, parameters: &CryptographicParameters) -> bool {
        self.cipher_macs.iter().any(|mac| {
            parameters.cryptographic_algorithm == Some(mac.algorithm)
                && parameters.block_cipher_mode == Some(mac.mode)
                && parameters.key_role_type == mac.role
        })
    }

    /// Whether this call is declared for a key like this.
    pub fn declares_for(&self, call: Call, spec: &KeySpec) -> bool {
        self.supports.iter().any(|support| {
            support.call == call
                && support.class.is_none_or(|class| class == spec.class)
                && (support.algorithm.is_none() || support.algorithm == spec.algorithm)
                && (support.lengths.is_empty() || support.lengths.contains(&spec.length_bits))
        })
    }

    /// Whether the backend derives with this method, by the function that the parameters say if it
    /// is a mode of NIST SP 800-108.
    pub fn derives_by(&self, method: DeriveMethod, parameters: &CryptographicParameters) -> bool {
        let function = PseudorandomFunction::of(parameters);
        let mut says = self.derives_with.iter().filter(|(of, _)| *of == method);
        let is_free = says.clone().next().is_none();
        self.derives.contains(&method) && (is_free || says.any(|(_, has)| *has == function))
    }

    /// Whether the backend always chooses the IV of what is encrypted with these
    /// parameters.
    pub fn makes_iv_of(&self, parameters: &CryptographicParameters) -> bool {
        let mode = parameters.block_cipher_mode;
        mode.is_some_and(|mode| self.makes_iv.contains(&mode))
    }

    /// Whether `oaep` lets a private key undo what is encrypted with these
    /// parameters, which are settled: they have both hashes.
    ///
    /// ```
    /// use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
    /// use kmipkit_plugin::kmipkit::spec::{HashingAlgorithm as H, ProtectionStorageMask};
    /// use kmipkit_plugin::{Capabilities, Oaep, Storage};
    ///
    /// let hardware = ProtectionStorageMask::HARDWARE;
    /// let mut capabilities = Capabilities::new(Storage::Resident, hardware, 1, 4096);
    /// let mut asked = CryptographicParameters::new().hashing_algorithm(H::Sha256);
    /// asked.mask_generator_hashing_algorithm = Some(H::Sha1.into());
    /// assert!(capabilities.undoes_oaep(&asked));
    ///
    /// capabilities.oaep = vec![Oaep::new(H::Sha256, H::Sha256)];
    /// assert!(!capabilities.undoes_oaep(&asked));
    /// asked.mask_generator_hashing_algorithm = Some(H::Sha256.into());
    /// assert!(capabilities.undoes_oaep(&asked));
    /// asked.p_source = Some(b"a label".to_vec());
    /// assert!(!capabilities.undoes_oaep(&asked));
    /// ```
    pub fn undoes_oaep(&self, parameters: &CryptographicParameters) -> bool {
        let label = parameters.p_source.as_ref().is_some_and(|l| !l.is_empty());
        self.oaep.is_empty()
            || self.oaep.iter().any(|way| {
                parameters.hashing_algorithm == Some(way.hash)
                    && parameters.mask_generator_hashing_algorithm == Some(way.mask_hash)
                    && (way.p_source || !label)
            })
    }
}

/// A way to undo RSA with *OAEP* and MGF1 ([`Capabilities::oaep`]). Since 0.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Oaep {
    /// The *Hashing Algorithm*.
    pub hash: Enumerated<HashingAlgorithm>,
    /// The *Mask Generator Hashing Algorithm*.
    pub mask_hash: Enumerated<HashingAlgorithm>,
    /// Whether it takes a *P Source*, which is the label. Without one it is as
    /// good as empty.
    pub p_source: bool,
}

impl Oaep {
    /// With no *P Source*.
    pub fn new(hash: HashingAlgorithm, mask_hash: HashingAlgorithm) -> Oaep {
        Oaep {
            hash: hash.into(),
            mask_hash: mask_hash.into(),
            p_source: false,
        }
    }
}

/// Where the material of the keys lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Storage {
    /// In the backend. The reference only points at it.
    Resident,
    /// Inside the reference, wrapped. The backend stores nothing: the
    /// catalogue of the server holds the key, and destroying it is the
    /// server forgetting the reference.
    InReference,
}

/// Whether a backend can list its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Listing {
    /// It cannot.
    No,
    /// It can, from the first key to the last.
    Full,
    /// It can, and a [`Cursor`] stays good between passes: a later pass
    /// that starts from it gets what is new since then.
    Since,
}

/// What destroying a key means in a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestroyKind {
    /// The key is gone when the call returns.
    Immediate,
    /// The backend erases the key later ([`Destroyed::Scheduled`]).
    Scheduled,
}

/// An optional call the backend answers, and for which keys.
///
/// It is a coarse filter, for the server to refuse early. The last word is
/// the error
/// [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Support {
    /// The call.
    pub call: Call,
    /// The class of key. `None`: any, or the call is not about a key.
    pub class: Option<KeyClass>,
    /// The algorithm. `None`: any.
    pub algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// The sizes, in bits. Empty: any.
    pub lengths: Vec<u32>,
}

impl Support {
    /// The call, for any key; or a call that is not about a key, such as
    /// [`Call::Random`].
    pub fn new(call: Call) -> Support {
        Support {
            call,
            class: None,
            algorithm: None,
            lengths: Vec::new(),
        }
    }

    /// The call, for keys of one class and one algorithm, of these sizes.
    pub fn keys(
        call: Call,
        class: KeyClass,
        algorithm: Option<Enumerated<CryptographicAlgorithm>>,
        lengths: &[u32],
    ) -> Support {
        Support {
            call,
            class: Some(class),
            algorithm,
            lengths: lengths.to_vec(),
        }
    }
}

/// The optional calls of [`Backend`](crate::Backend), to declare in
/// [`Capabilities::supports`]. The two other optional calls are declared in
/// [`Capabilities::keeps`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Call {
    /// [`create_key`](crate::Backend::create_key).
    CreateKey,
    /// [`import_key`](crate::Backend::import_key).
    ImportKey,
    /// [`export_key`](crate::Backend::export_key).
    ExportKey,
    /// [`crypt`](crate::Backend::crypt).
    Crypt,
    /// [`create_key_pair`](crate::Backend::create_key_pair). The class of
    /// its keys is [`KeyClass::Private`]. Since 0.2.
    CreateKeyPair,
    /// [`sign`](crate::Backend::sign). Since 0.2.
    Sign,
    /// [`verify`](crate::Backend::verify). The class is
    /// [`KeyClass::Private`]: that of the key that signed. Since 0.2.
    Verify,
    /// [`mac`](crate::Backend::mac). The algorithm is that of the MAC.
    /// Since 0.2.
    Mac,
    /// [`verify_mac`](crate::Backend::verify_mac). The algorithm is that of
    /// the MAC. Since 0.2.
    VerifyMac,
    /// [`encapsulate`](crate::Backend::encapsulate). The class is
    /// [`KeyClass::Private`]: that of the key that will decapsulate. Since
    /// 0.3.
    Encapsulate,
    /// [`decapsulate`](crate::Backend::decapsulate). Since 0.3.
    Decapsulate,
    /// [`random`](crate::Backend::random).
    Random,
    /// [`list_keys`](crate::Backend::list_keys).
    ListKeys,
    /// [`find_key`](crate::Backend::find_key).
    FindKey,
    /// [`refresh_ref`](crate::Backend::refresh_ref).
    RefreshRef,
    /// [`wrap_key`](crate::Backend::wrap_key). The class and the algorithm are those
    /// of the key that is wrapped, and the forms are in [`Capabilities::wraps`].
    /// Since 0.5.
    WrapKey,
    /// [`unwrap_key`](crate::Backend::unwrap_key). The class and the algorithm are
    /// those of the key that comes, and the forms are in [`Capabilities::unwraps`].
    /// Since 0.5.
    UnwrapKey,
    /// [`derive_key`](crate::Backend::derive_key). The class and the algorithm are those of the
    /// base, and the methods are in [`Capabilities::derives`]. Since 0.5.
    DeriveKey,
    /// [`join_key`](crate::Backend::join_key). The class and the algorithm are those of the key
    /// that is made, and of its parts. Since 0.5.
    JoinKey,
}

/// A library of somebody else that a plugin has loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedLibrary {
    /// Where it was loaded from.
    pub path: String,
    /// The SHA-256 of the file.
    pub sha256: [u8; 32],
}

/// The name of something added to the contract that cannot be ignored
/// safely.
///
/// An old plugin does not see a new field, and ignores it in silence. If the
/// field meant "never extractable", it would create an extractable key. So
/// each such addition has a name: a backend lists the names it knows in
/// [`Capabilities::understands`], the server puts the ones a request uses in
/// [`Context::must`], and a call with a name the backend does not know is
/// refused before it reaches it. Contract 0.5 defines none.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Feature(pub String);

/// How a backend is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// It works.
    Ok,
    /// It works, with a problem worth telling the administrator.
    Degraded(String),
    /// It does not work.
    Down(String),
}
