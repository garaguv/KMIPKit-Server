//! The software plugin of KMIPKit-Server: the server keeps the keys itself.
//!
//! **This plugin is not an HSM.** It is the plugin a person tries first,
//! and the one a laboratory uses. Read what it does not protect before a
//! key that matters goes into it:
//!
//! - **Who can read the master key file and a copy of the catalogue, of
//!   any date, has every key that copy holds.** The administrator of the
//!   machine is one such person, and so is any process of the user the
//!   server runs as.
//! - **A destroyed key is not erased from an old backup.** Destroying is
//!   the server forgetting the reference. A copy of the catalogue made
//!   before still holds the key, encrypted, and the master key still opens
//!   it.
//! - **The keys are in the memory of the server while it uses them.** They
//!   are erased when dropped, and not before; the memory is not locked, so
//!   swap and a core dump can hold them.
//! - **If the master key is lost, every key is lost.** There is no other
//!   copy and no way back.
//!
//! `docs/plugin-software.md` says the same at length, with what an attacker
//! gets in each case.
//!
//! # How it keeps a key
//!
//! The plugin stores nothing. The key is **inside its reference**
//! ([`Storage::InReference`]): its bytes, encrypted with AES-256-GCM under
//! a master key, which lives in a file. The catalogue of the server keeps
//! the reference. The seal is bound to the identifier of the object: a
//! reference copied onto another object does not open.
//!
//! The format of the reference, the life of the master key and the limits
//! of both are in decision record 0016
//! (`docs/decisions/0016-the-reference-and-the-master-key-of-the-software-plugin.md`).
//!
//! # What it does with a key
//!
//! It creates and imports symmetric keys (AES, 3DES, ChaCha20 and
//! ChaCha20-Poly1305), imports secret data and opaque objects, exports
//! what may leave, encrypts and decrypts, whole or in pieces, and gives
//! random bytes. It makes and imports RSA and elliptic-curve private keys,
//! signs with them, and verifies with a public key. An RSA private key
//! decrypts with OAEP. With the same keys it shares secrets (*Encapsulate* and
//! *Decapsulate*): RSASVE and DHKEM. It keeps DSA private keys that are
//! imported, and gives them back.
//!
//! It wraps and unwraps keys of AES and of 3DES in the key blocks of ASC X9.143, and
//! with RSA; and gives any key as it keeps it, which nobody opens without a master key.
//! **A key whose key block says that it is not for data nor for signatures
//! never leaves in the clear.**
//! **Every cryptographic operation is OpenSSL's.** The two mechanisms are put
//! together here from its RSA, its ECDH and its HKDF.
//!
//! 3DES and ECB are here because the KMIP profiles ask for them. Neither
//! is a cipher to choose today: 3DES has a block of 64 bits, and ECB shows
//! which blocks of the data are equal. The plugin does both when asked and
//! never by itself.
//!
//! # For the server
//!
//! [`SoftwarePlugin`] is the plugin, for the contract. [`Settings`] are
//! its settings, [`open`] opens it with settings already read, and
//! [`create_master_key_file`] makes a master key: `open` never does.
//!
//! ```
//! use kmipkit_plugin::{Config, Plugin};
//! use kmipkit_plugin_software::{SoftwarePlugin, create_master_key_file};
//!
//! # let folder = std::env::temp_dir().join(format!("kmipkit-doc-{}", std::process::id()));
//! # std::fs::create_dir_all(&folder)?;
//! let file = folder.join("master-1.key");
//! # let _ = std::fs::remove_file(&file);
//! create_master_key_file(&file)?;
//!
//! let settings = format!(
//!     r#"{{"master_keys": [{{"number": 1, "file": {:?}}}], "seal_with": 1}}"#,
//!     file.to_str().unwrap()
//! );
//! let backend = SoftwarePlugin.open(&Config::new(settings))?;
//! assert_eq!(backend.capabilities().storage, kmipkit_plugin::Storage::InReference);
//! # std::fs::remove_dir_all(&folder)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod cipher;
mod derive;
mod join;
mod kem;
mod key_block;
mod key_wrap;
mod mac;
mod master;
#[allow(unsafe_code)]
mod raw;
mod seal;
mod settings;
mod signature;

use std::time::Instant;

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::attributes::{CryptographicParameters, Digest};
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, KeyFormatType, ProtectionStorageMask,
};
use kmipkit_plugin::{
    Backend, BackendError, Call, Capabilities, CipherMac, Config, Context, CreateKey, Created,
    Crypt, Crypted, Decapsulate, DeriveKey, Destroyed, Direction, Encapsulate, Encapsulated,
    ErrorKind, Health, ImportKey, JoinKey, KeyBlockHeader, KeyClass, KeyFacts, KeyRef, KeySpec,
    Mac, Maced, Material, MaterialForm, ObjectId, Plugin, PluginInfo, Sign, Signed, Step, Storage,
    StreamRef, Support, UnwrapKey, UnwrapWith, Verified, Verify, VerifyMac, WrapForm, WrapKey,
    WrapWith, Wrapped, checked,
};
use kmipkit_plugin_common::ml_kem;
use kmipkit_plugin_common::oaep::Oaep;
use kmipkit_plugin_common::signature::{self as signatures, Hashed, Hashing, Input, Plan};
use kmipkit_plugin_common::streams::{Streams, other_use};
use zeroize::Zeroizing;

use master::MasterKeys;
use seal::Opened;
use signature::PrivateKey;

pub use master::create_master_key_file;
pub use settings::{MasterKeyFile, Settings};

/// The software plugin. Its name, for the catalogue of the server, is
/// `software`.
///
/// Its settings are those of [`Settings::from_json`]. Opening reads the
/// master keys from their files and never makes one.
#[derive(Debug, Clone, Copy, Default)]
pub struct SoftwarePlugin;

impl Plugin for SoftwarePlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("software", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        if !self.info().contract.contains(&config.core) {
            return Err(error(
                ErrorKind::NotSupported,
                format!(
                    "the software plugin does not speak contract {}",
                    config.core
                ),
            ));
        }
        open(&Settings::from_json(&config.settings)?)
    }
}

/// Opens the backend with settings that are read already.
///
/// It reads each master key from its file. A file that is missing, that
/// others than its owner can open, or that does not hold a master key is
/// [`BadSettings`](ErrorKind::BadSettings): nothing is made in its place.
/// The backend comes wrapped in [`checked`], as the contract asks.
pub fn open(settings: &Settings) -> Result<Box<dyn Backend>, BackendError> {
    Ok(checked(Box::new(SoftwareBackend {
        keys: MasterKeys::load(settings)?,
        settings: settings.clone(),
        streams: Streams::new(settings.max_streams, settings.stream_idle),
    })))
}

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

/// The private keys the plugin keeps: those the server converts to and
/// from the formats of KMIP.
const PRIVATE: [CryptographicAlgorithm; 4] = [
    CryptographicAlgorithm::Rsa,
    CryptographicAlgorithm::Ec,
    CryptographicAlgorithm::Dsa,
    CryptographicAlgorithm::Ed25519,
];

/// What is done with long data.
enum Work {
    Crypt(cipher::Work),
    /// Signed, or its signature verified.
    Hash(Hashing),
    Mac(mac::Mac),
    VerifyMac(mac::Mac),
}

impl From<Hashing> for Work {
    fn from(hashing: Hashing) -> Work {
        Work::Hash(hashing)
    }
}

impl TryFrom<Work> for Hashing {
    type Error = ();

    fn try_from(work: Work) -> Result<Hashing, ()> {
        match work {
            Work::Hash(hashing) => Ok(hashing),
            _ => Err(()),
        }
    }
}

/// How far a piece of what is MACed takes it.
enum Macced {
    More(StreamRef),
    /// The MAC the plugin makes of it, at the end.
    All(Zeroizing<Vec<u8>>),
}

struct SoftwareBackend {
    keys: MasterKeys,
    settings: Settings,
    streams: Streams<Work>,
}

impl SoftwareBackend {
    /// Every call starts here: after its deadline, a call does nothing.
    fn enter(&self, ctx: &Context<'_>) -> Result<(), BackendError> {
        if ctx.remaining().is_zero() {
            return Err(error(ErrorKind::Unavailable, "the deadline had passed"));
        }
        Ok(())
    }

    /// What the plugin says of a key it opened: with the curve of a private
    /// key, which its reference does not say and its PKCS#8 does.
    ///
    /// One whose header says that it is for something else than data or signatures leaves in a key block
    /// and in no other way ([`is_given_clear`]), and nothing is said of it by which it
    /// could be guessed.
    fn facts(
        spec: KeySpec,
        extractable: bool,
        header: Option<KeyBlockHeader>,
        material: &[u8],
    ) -> Result<KeyFacts, BackendError> {
        let clear = is_given_clear(header.as_ref());
        let mut facts = KeyFacts::new(spec, extractable && clear);
        if matches!(facts.spec.class, KeyClass::Symmetric | KeyClass::SecretData) {
            let mut bytes = Zeroizing::new(material.to_vec());
            key_block::with_parity(&facts.spec, &mut bytes);
            // K1 K2 K1 is K1 K2.
            let is_des = facts.spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into());
            if is_des && bytes.len() == 24 && openssl::memcmp::eq(&bytes[..8], &bytes[16..]) {
                bytes.truncate(16);
            }
            // Not the Digest that an object says, which the server shows.
            let of = Zeroizing::new([&b"the fingerprint of a key"[..], &bytes[..]].concat());
            facts.fingerprint = Some(openssl::sha::sha256(&of).to_vec());
        }
        let exportable = header.as_ref().is_none_or(KeyBlockHeader::is_exportable);
        let is_private = facts.spec.class == KeyClass::Private;
        facts.wrappable = extractable && exportable && (is_wrapped(&facts.spec) || is_private);
        if let Some(header) = header {
            facts.check_value = key_block::check_value(&facts.spec, material);
            facts.header = Some(header);
            if facts.spec.class == KeyClass::Symmetric && !clear {
                return Ok(facts);
            }
        }
        // A symmetric key in the contract is its bytes, which is the Raw
        // format of KMIP. Secret data and opaque objects arrive through the
        // server, which hashes them in the format they came in.
        match facts.spec.class {
            KeyClass::Symmetric => {
                facts.digests = vec![Digest {
                    hashing_algorithm: HashingAlgorithm::Sha256.into(),
                    digest_value: Some(openssl::sha::sha256(material).to_vec()),
                    key_format_type: Some(KeyFormatType::Raw.into()),
                }];
            }
            KeyClass::Private => {
                let said = private_key(material)?.said()?;
                facts.spec = said.spec;
                facts.public_key = Some(said.public_key);
                facts.digests.extend(said.digest);
            }
            _ => {}
        }
        Ok(facts)
    }

    fn keep(
        &self,
        id: &ObjectId,
        spec: &KeySpec,
        extractable: bool,
        header: Option<&KeyBlockHeader>,
        material: &[u8],
    ) -> Result<Created, BackendError> {
        let key = seal::seal(&self.keys, id, spec, extractable, header, material)?;
        // The size and the class, and nothing the request said besides.
        let spec = KeySpec::new(spec.class, spec.algorithm, spec.length_bits);
        let facts = Self::facts(spec, extractable, header.cloned(), material)?;
        Ok(Created::new(key, facts))
    }

    fn open(&self, id: &ObjectId, key: &KeyRef) -> Result<Opened, BackendError> {
        seal::open(&self.keys, id, key)
    }

    /// A key that is used. A part of one does nothing but to be joined and to leave.
    fn whole(&self, id: &ObjectId, key: &KeyRef) -> Result<Opened, BackendError> {
        let opened = self.open(id, key)?;
        match opened.header.as_ref().and_then(KeyBlockHeader::part) {
            None => Ok(opened),
            Some(_) => {
                let why = "it is a part of a key, which does nothing but to be joined";
                Err(error(ErrorKind::UnsupportedParameters, why))
            }
        }
    }

    /// The key that wraps or unwraps. One that is not there is not `KeyNotFound`, which
    /// is of the key that is wrapped.
    fn wrapping(&self, id: &ObjectId, key: &KeyRef) -> Result<Opened, BackendError> {
        self.whole(id, key).map_err(|mut gone| {
            if gone.kind == ErrorKind::KeyNotFound {
                gone.kind = ErrorKind::BadParameters;
            }
            gone
        })
    }

    /// The key of the backend that a key block is under.
    fn kek(&self, id: &ObjectId, key: &KeyRef) -> Result<Opened, BackendError> {
        let kek = self.wrapping(id, key)?;
        let is_for_it = |header: &KeyBlockHeader| header.usage.starts_with('K');
        if !kek.header.as_ref().is_none_or(is_for_it) {
            let why = "the key block of this key says that it is not for wrapping";
            return Err(error(ErrorKind::UnsupportedParameters, why));
        }
        Ok(kek)
    }

    /// Makes the MAC of the data, to give it or to compare it.
    fn macced(
        &self,
        id: &ObjectId,
        key: &KeyRef,
        makes: bool,
        step: &Step,
        parameters: &CryptographicParameters,
        data: &[u8],
    ) -> Result<Macced, BackendError> {
        // Every piece opens the reference, as in `crypt`.
        let opened = self.whole(id, key)?;
        let of = id.0.as_bytes();
        let (name, mut mac) = match step {
            Step::Whole | Step::Begin => {
                let begun = mac::Mac::begin(parameters, &opened.spec, &opened.material)?;
                (None, begun)
            }
            Step::Continue(stream) | Step::Finish(stream) => {
                let (name, work) = self.streams.take(stream, of)?;
                match (work, makes) {
                    (Work::Mac(mac), true) | (Work::VerifyMac(mac), false) => (Some(name), mac),
                    _ => return Err(other_use()),
                }
            }
        };
        mac.update(data)?;
        if matches!(step, Step::Whole | Step::Finish(_)) {
            return mac.end().map(Macced::All);
        }
        let work = match makes {
            true => Work::Mac(mac),
            false => Work::VerifyMac(mac),
        };
        self.streams.put(name, of, work).map(Macced::More)
    }
}

/// The bytes of a symmetric key, of a cipher or of a MAC, if the plugin has
/// it.
fn key_bytes(spec: &KeySpec) -> Option<usize> {
    cipher::key_bytes(spec).or_else(|| mac::key_bytes(spec))
}

/// Whether the plugin gives a key like this under another one.
fn is_wrapped(spec: &KeySpec) -> bool {
    let algorithms = [
        CryptographicAlgorithm::Aes,
        CryptographicAlgorithm::TripleDes,
    ];
    let mut algorithms = algorithms.into_iter();
    spec.class == KeyClass::Symmetric
        && algorithms.any(|algorithm| spec.algorithm == Some(algorithm.into()))
}

/// Whether a key with this header may leave in the clear: one for data or for signatures,
/// as any key that has none, and is no part of one. A key for wrapping, for MACs or for anything else goes from one place to the
/// next in a block that says what it is for.
fn is_given_clear(header: Option<&KeyBlockHeader>) -> bool {
    header.is_none_or(|header| {
        let clear = header.usage.starts_with(['D', 'S']) && header.is_exportable();
        clear && header.part().is_none()
    })
}

/// Whose a key is when it is given as the plugin keeps it: a reference is of an object,
/// and this is of none. No object has an identifier like it.
fn nobody() -> ObjectId {
    ObjectId("as the software plugin keeps it".to_owned())
}

/// The private key of a reference, which this plugin read before it kept
/// it.
fn private_key(material: &[u8]) -> Result<PrivateKey, BackendError> {
    let why = "a private key that does not read";
    PrivateKey::read(material).ok_or_else(|| error(ErrorKind::Internal, why))
}

impl Backend for SoftwareBackend {
    fn capabilities(&self) -> Capabilities {
        let mut capabilities = Capabilities::new(
            Storage::InReference,
            ProtectionStorageMask::SOFTWARE,
            self.settings.max_concurrent,
            self.settings.max_message_bytes,
        );
        for (algorithm, sizes) in cipher::KEYS {
            let bits: Vec<u32> = sizes.iter().map(|(bits, _)| *bits).collect();
            for call in [Call::CreateKey, Call::ImportKey, Call::Crypt] {
                let mut bits = bits.clone();
                bits.retain(|bits| call != Call::Crypt || cipher::encrypts(algorithm, *bits));
                let algorithm = Some(algorithm.into());
                let keys = Support::keys(call, KeyClass::Symmetric, algorithm, &bits);
                capabilities.supports.push(keys);
            }
        }
        for algorithm in mac::MACS {
            for call in [Call::CreateKey, Call::ImportKey, Call::Mac, Call::VerifyMac] {
                let algorithm = Some(algorithm.into());
                let keys = Support::keys(call, KeyClass::Symmetric, algorithm, &[]);
                capabilities.supports.push(keys);
            }
        }
        let mut private = |call, algorithm: CryptographicAlgorithm, bits: &[u32]| {
            let algorithm = Some(algorithm.into());
            let keys = Support::keys(call, KeyClass::Private, algorithm, bits);
            capabilities.supports.push(keys);
        };
        for algorithm in PRIVATE {
            private(Call::ImportKey, algorithm, &[]);
        }
        let curves = signature::CURVES.map(|(_, _, bits)| bits);
        let mut every_curve: Vec<u32> = signature::curves().map(|(_, _, bits)| *bits).collect();
        every_curve.sort_unstable();
        every_curve.dedup();
        private(
            Call::CreateKeyPair,
            CryptographicAlgorithm::Rsa,
            &signature::RSA_MADE,
        );
        private(
            Call::CreateKeyPair,
            CryptographicAlgorithm::Ec,
            &every_curve,
        );
        private(Call::CreateKeyPair, CryptographicAlgorithm::Ed25519, &[256]);
        for call in [Call::Sign, Call::Verify] {
            private(call, CryptographicAlgorithm::Rsa, &[]);
            private(call, CryptographicAlgorithm::Ec, &every_curve);
            private(call, CryptographicAlgorithm::Ed25519, &[256]);
        }
        for call in [Call::Encapsulate, Call::Decapsulate] {
            private(call, CryptographicAlgorithm::Rsa, &[]);
            private(call, CryptographicAlgorithm::Ec, &curves);
        }
        private(Call::Crypt, CryptographicAlgorithm::Rsa, &[]);
        // OpenSSL has it from 3.5 on. With an older one it is not declared, and
        // nothing asks for it.
        for set in ml_kem::SETS.iter().filter(|_| ml_kem::is_there()) {
            for call in [
                Call::ImportKey,
                Call::CreateKeyPair,
                Call::Encapsulate,
                Call::Decapsulate,
            ] {
                private(call, set.algorithm, &[set.private_bits()]);
            }
        }
        capabilities.supports.extend([
            Support::keys(Call::ImportKey, KeyClass::SecretData, None, &[]),
            Support::keys(Call::ImportKey, KeyClass::Opaque, None, &[]),
            Support::new(Call::ExportKey),
            Support::new(Call::Random),
            Support::new(Call::RefreshRef),
            // In a key block and with RSA, keys of AES and of 3DES alone; in PKCS#8, private
            // ones.
            Support::new(Call::WrapKey),
            Support::new(Call::UnwrapKey),
            Support::new(Call::DeriveKey),
            Support::keys(Call::JoinKey, KeyClass::Symmetric, None, &[]),
        ]);
        capabilities.wraps = vec![
            WrapForm::KeyBlock,
            WrapForm::Rsa,
            WrapForm::AsKept,
            WrapForm::Pkcs8,
        ];
        capabilities.unwraps.clone_from(&capabilities.wraps);
        capabilities.headers = true;
        capabilities.derives = derive::METHODS.to_vec();
        capabilities.curves = signature::OTHER_CURVES
            .map(|(curve, ..)| curve.into())
            .to_vec();
        let ciphers = [
            CryptographicAlgorithm::Aes,
            CryptographicAlgorithm::TripleDes,
        ];
        for cipher in ciphers {
            let macs = [CipherMac::cmac(cipher), CipherMac::cbc_mac(cipher, None)];
            capabilities.cipher_macs.extend(macs);
        }
        capabilities
    }

    /// The plugin has nothing to reach: it is well while it is open.
    fn health(&self, _deadline: Instant) -> Health {
        Health::Ok
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.enter(ctx)?;
        let opened = self.open(id, key)?;
        Self::facts(
            opened.spec,
            opened.extractable,
            opened.header,
            &opened.material,
        )
    }

    /// The plugin holds nothing to erase: the server forgets the reference,
    /// and that is the destruction. A copy of the catalogue made before
    /// still holds the key.
    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        _key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.enter(ctx)?;
        Ok(Destroyed::Now)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let bytes = key_bytes(&req.spec).ok_or_else(|| {
            error(
                ErrorKind::UnsupportedParameters,
                format!("the plugin makes no key like {:?}", req.spec),
            )
        })?;
        let mut material = Zeroizing::new(vec![0; bytes]);
        openssl::rand::rand_priv_bytes(&mut material)
            .map_err(|_| error(ErrorKind::Internal, "OpenSSL gave no random bytes"))?;
        let header = req.header.as_ref();
        if header.is_some() {
            key_block::with_parity(&req.spec, &mut material);
        }
        self.keep(&req.id, &req.spec, req.extractable, header, &material)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        if req.spec.class != KeyClass::Private {
            return Err(error(
                ErrorKind::BadParameters,
                "the request of a pair is of its private key",
            ));
        }
        let pair = PrivateKey::new(&req.spec)?;
        let header = req.header.as_ref();
        self.keep(&req.id, &req.spec, req.extractable, header, &pair.pkcs8()?)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let (spec, material) = (&req.spec, &req.material);
        if !matches!(material.form, MaterialForm::Clear) {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the plugin takes material in the clear",
            ));
        }
        let unsupported = || {
            error(
                ErrorKind::UnsupportedParameters,
                format!("the plugin keeps no key like {spec:?}"),
            )
        };
        // A symmetric key has the bytes of its size. Secret data and
        // opaque objects have any size, in whole bytes. A private key is
        // the PKCS#8 of a key of the algorithm and the size the request
        // says.
        let is_what_it_says = match spec.class {
            KeyClass::Symmetric => {
                let bytes = key_bytes(spec).ok_or_else(unsupported)?;
                material.bytes.len() == bytes
            }
            KeyClass::Private => {
                let known = PRIVATE
                    .iter()
                    .find(|it| spec.algorithm == Some((**it).into()));
                let curve = |curve| signature::curves().any(|(known, ..)| curve == *known);
                let keeps = match known {
                    Some(CryptographicAlgorithm::Ec) => spec.curve.is_some_and(curve),
                    Some(_) => spec.curve.is_none(),
                    None => {
                        let set = ml_kem::Set::named(spec.algorithm);
                        set.is_some() && spec.curve.is_none() && ml_kem::is_there()
                    }
                };
                if !keeps {
                    return Err(unsupported());
                }
                PrivateKey::read_tested(&material.bytes).is_some_and(|key| key.spec == *spec)
            }
            KeyClass::SecretData | KeyClass::Opaque
                if spec.algorithm.is_none()
                    && spec.curve.is_none()
                    && spec.length_bits.is_multiple_of(8)
                    && spec.length_bits > 0 =>
            {
                usize::try_from(spec.length_bits / 8).ok() == Some(material.bytes.len())
            }
            _ => return Err(unsupported()),
        };
        if material.class != spec.class || !is_what_it_says {
            return Err(error(
                ErrorKind::BadParameters,
                "the material is not what the request says",
            ));
        }
        let header = req.header.as_ref();
        self.keep(&req.id, spec, req.extractable, header, &material.bytes)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.enter(ctx)?;
        let opened = self.open(id, key)?;
        if !opened.extractable || !is_given_clear(opened.header.as_ref()) {
            return Err(error(ErrorKind::NotExtractable, "the key was made to stay"));
        }
        Ok(Material::clear(opened.spec.class, opened.material))
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        self.enter(ctx)?;
        let opened = self.open(id, key)?;
        let header = opened.header.as_ref();
        if matches!(req.with, WrapWith::AsKept) {
            let kept = seal::seal(
                &self.keys,
                &nobody(),
                &opened.spec,
                opened.extractable,
                header,
                &opened.material,
            )?;
            let mut wrapped = Wrapped::new(kept.0);
            wrapped.header.clone_from(&opened.header);
            return Ok(wrapped);
        }
        if !opened.extractable || !header.is_none_or(KeyBlockHeader::is_exportable) {
            return Err(error(ErrorKind::NotExtractable, "the key was made to stay"));
        }
        match &req.with {
            WrapWith::KeyBlock { id, key } => {
                let kek = self.kek(id, key)?;
                let mut header = header.cloned().ok_or_else(|| {
                    let why = "the key was not made with what a key block would say of it";
                    error(ErrorKind::UnsupportedParameters, why)
                })?;
                header.mode_of_use = req.mode_of_use.unwrap_or(header.mode_of_use);
                let key = (&opened.spec, &opened.material[..]);
                key_block::wrap((&kek.spec, &kek.material), &header, key)
            }
            WrapWith::Rsa {
                public_key,
                parameters,
            } if is_wrapped(&opened.spec) => {
                // The way is that of the private key that will open it.
                let request = Crypt::new(Direction::Decrypt, parameters, &[]);
                let wrapped = Oaep::of(&request)?.wrap(public_key, &opened.material)?;
                Ok(Wrapped::new(wrapped))
            }
            WrapWith::Pkcs8 { id, key } if opened.spec.class == KeyClass::Private => {
                let kek = self.kek(id, key)?;
                key_wrap::is_strong_enough(&kek, &opened.spec)?;
                Ok(Wrapped::new(key_wrap::wrap(&kek, &opened.material)?))
            }
            _ => Err(error(
                ErrorKind::UnsupportedParameters,
                "the plugin does not wrap a key like this in this form",
            )),
        }
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let mut extractable = req.extractable;
        let (header, spec, material) = match &req.with {
            UnwrapWith::KeyBlock { id, key } => {
                let kek = self.kek(id, key)?;
                let (header, spec, key) =
                    key_block::unwrap((&kek.spec, &kek.material), &req.wrapped)?;
                (Some(header), spec, key)
            }
            UnwrapWith::Rsa {
                id,
                key,
                parameters,
            } => {
                let opened = self.wrapping(id, key)?;
                if opened.spec.class != KeyClass::Private {
                    let why = "what RSA wrapped is opened with a private key";
                    return Err(error(ErrorKind::UnsupportedParameters, why));
                }
                let request = Crypt::new(Direction::Decrypt, parameters, &req.wrapped);
                let key = private_key(&opened.material)?.decrypt(&request)?.data;
                let spec = req.spec.clone().ok_or_else(|| {
                    let why = "bytes alone do not say what key they are";
                    error(ErrorKind::BadParameters, why)
                })?;
                if !is_wrapped(&spec) || key_bytes(&spec) != Some(key.len()) {
                    let why = "the wrapped key is not what the request says";
                    return Err(error(ErrorKind::BadParameters, why));
                }
                (req.header.clone(), spec, key)
            }
            UnwrapWith::Pkcs8 { id, key } => {
                let kek = self.kek(id, key)?;
                let clear = key_wrap::unwrap(&kek, &req.wrapped)?;
                // Whether it did not open or is no key: nobody is told which.
                let read = clear.and_then(|clear| PrivateKey::read_whole(&clear));
                let read = read.ok_or_else(|| {
                    error(ErrorKind::CryptoFailure, "the wrapped key does not open")
                })?;
                key_wrap::is_strong_enough(&kek, &read.spec)?;
                (req.header.clone(), read.spec.clone(), read.pkcs8()?)
            }
            UnwrapWith::AsKept => {
                let kept = KeyRef(req.wrapped.clone());
                // One of a master key that is not here is no key that is lost.
                let opened = seal::open(&self.keys, &nobody(), &kept).map_err(|_| {
                    error(ErrorKind::CryptoFailure, "the wrapped key does not open")
                })?;
                // What was made to stay stays.
                extractable &= opened.extractable;
                let spec = Self::facts(opened.spec, false, None, &opened.material)?.spec;
                (opened.header, spec, opened.material)
            }
            _ => {
                let why = "the plugin does not know this form";
                return Err(error(ErrorKind::UnsupportedParameters, why));
            }
        };
        let other = spec.class != req.class
            || req.spec.as_ref().is_some_and(|said| *said != spec)
            || (req.header.is_some() && req.header != header);
        if other {
            let why = "the wrapped key is not what the request says";
            return Err(error(ErrorKind::BadParameters, why));
        }
        self.keep(&req.id, &spec, extractable, header.as_ref(), &material)
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        self.enter(ctx)?;
        // Every piece opens the reference: a piece is not taken with a
        // reference that is not the object's.
        let opened = self.whole(id, key)?;
        if opened.spec.class == KeyClass::Private {
            return private_key(&opened.material)?.decrypt(req);
        }
        let of = id.0.as_bytes();
        let begin = || {
            let plan = cipher::plan(&opened.spec, req)?;
            let work = cipher::Work::begin(&plan, &opened.material, req.direction, req.aad)?;
            Ok::<_, BackendError>((work, plan.chosen))
        };
        let go_on = |stream| {
            let (name, work) = self.streams.take(stream, of)?;
            let Work::Crypt(work) = work else {
                return Err(other_use());
            };
            if work.direction != req.direction {
                return Err(other_use());
            }
            if req.iv.is_some() || req.aad.is_some() {
                return Err(error(
                    ErrorKind::BadParameters,
                    "the IV and the additional data come with the first piece only",
                ));
            }
            Ok((name, work))
        };
        match &req.step {
            Step::Whole => {
                let (work, chosen) = begin()?;
                let (data, tag) = work.end(req)?;
                let mut crypted = Crypted::new(data);
                (crypted.iv, crypted.tag) = (chosen, tag);
                Ok(crypted)
            }
            Step::Begin => {
                let (mut work, chosen) = begin()?;
                let mut crypted = Crypted::new(work.piece(req)?);
                crypted.iv = chosen;
                crypted.stream = Some(self.streams.put(None, of, Work::Crypt(work))?);
                Ok(crypted)
            }
            Step::Continue(stream) => {
                let (name, mut work) = go_on(stream)?;
                let mut crypted = Crypted::new(work.piece(req)?);
                crypted.stream = Some(self.streams.put(Some(name), of, Work::Crypt(work))?);
                Ok(crypted)
            }
            Step::Finish(stream) => {
                let (_, work) = go_on(stream)?;
                let (data, tag) = work.end(req)?;
                let mut crypted = Crypted::new(data);
                crypted.tag = tag;
                Ok(crypted)
            }
        }
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        self.enter(ctx)?;
        let opened = self.whole(id, key)?;
        if opened.spec.class != KeyClass::Private {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the plugin signs with a private key",
            ));
        }
        let key = private_key(&opened.material)?;
        if key.key.id() == openssl::pkey::Id::ED25519 {
            return Ok(Signed::new(key.sign_ed25519(req)?));
        }
        let hashed = signatures::hashed(
            &self.streams,
            &Input {
                of: id.0.as_bytes(),
                signs: true,
                step: &req.step,
                input: req.input,
                plan: Plan::of(&key.spec, req.parameters, true)?,
            },
        )?;
        match hashed {
            Hashed::More(stream) => Ok(Signed::more(stream)),
            Hashed::All(plan, digest) => Ok(Signed::new(key.sign(&plan, &digest)?)),
        }
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        self.enter(ctx)?;
        signatures::verify(&self.streams, req)
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        self.enter(ctx)?;
        match self.macced(id, key, true, &req.step, req.parameters, req.data)? {
            Macced::More(stream) => Ok(Maced::more(stream)),
            Macced::All(mut mac) => Ok(Maced::new(std::mem::take(&mut *mac))),
        }
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        self.enter(ctx)?;
        match self.macced(id, key, false, &req.step, req.parameters, req.data)? {
            Macced::More(stream) => Ok(Verified::more(stream)),
            Macced::All(mac) => {
                // `checked` has seen that it is there.
                let given = req.mac.unwrap_or_default();
                Ok(Verified::new(mac::same(&mac, given)))
            }
        }
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        self.enter(ctx)?;
        let new = &req.secret;
        let (secret, data) = kem::encapsulate(req.public_key, req.parameters, &new.spec)?;
        let secret = self.keep(&new.id, &new.spec, new.extractable, None, &secret)?;
        Ok(Encapsulated::new(secret, data))
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let opened = self.whole(id, key)?;
        if opened.spec.class != KeyClass::Private {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the plugin decapsulates with a private key",
            ));
        }
        let key = private_key(&opened.material)?;
        let new = &req.secret;
        let secret = kem::decapsulate(&key, req.parameters, &new.spec, req.data)?;
        self.keep(&new.id, &new.spec, new.extractable, None, &secret)
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let opened = self.whole(id, key)?;
        let new = &req.new;
        let whole = new.spec.length_bits.is_multiple_of(8) && new.spec.length_bits > 0;
        let bytes = match new.spec.class {
            KeyClass::Symmetric => key_bytes(&new.spec),
            KeyClass::SecretData if new.spec.algorithm.is_none() && whole => {
                usize::try_from(new.spec.length_bits / 8).ok()
            }
            _ => None,
        };
        let bytes = bytes.ok_or_else(|| {
            let why = format!("the plugin derives no key like {:?}", new.spec);
            error(ErrorKind::UnsupportedParameters, why)
        })?;
        let made = derive::derive(&opened.spec, &opened.material, req, bytes, ctx.deadline)?;
        let extractable = new.extractable && opened.extractable;
        self.keep(&new.id, &new.spec, extractable, new.header.as_ref(), &made)
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let (new, mut parts) = (&req.new, Vec::new());
        for part in &req.parts {
            parts.push(self.open(&part.id, &part.key)?);
        }
        let header = new.header.as_ref();
        let good = header
            .is_some_and(|header| header.part().is_none() && join::are_its_parts(&parts, header));
        if !good || parts.iter().any(|part| part.spec != new.spec) {
            let why = "these are not the parts of a key like the new one, each in its place";
            return Err(error(ErrorKind::BadParameters, why));
        }
        let key = join::joined(&parts)?;
        let extractable = new.extractable && parts.iter().all(|part| part.extractable);
        self.keep(&new.id, &new.spec, extractable, header, &key)
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.enter(ctx)?;
        let mut random = Zeroizing::new(vec![0; bytes as usize]);
        openssl::rand::rand_bytes(&mut random)
            .map_err(|_| error(ErrorKind::Internal, "OpenSSL gave no random bytes"))?;
        Ok(Secret::new(std::mem::take(&mut *random)))
    }

    /// A reference sealed with a master key that is not the one that seals
    /// today is sealed again, with today's. The old one stays good while
    /// the settings name its master key.
    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.enter(ctx)?;
        let opened = self.open(id, key)?;
        if opened.current {
            return Ok(None);
        }
        seal::seal(
            &self.keys,
            id,
            &opened.spec,
            opened.extractable,
            opened.header.as_ref(),
            &opened.material,
        )
        .map(Some)
    }
}
