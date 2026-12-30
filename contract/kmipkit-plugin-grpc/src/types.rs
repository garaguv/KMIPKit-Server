//! Each type of the contract, to its message and back.

use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::Version;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Digest};
use kmipkit_plugin::kmipkit::spec::{Enumeration, Mask, Tag};
use kmipkit_plugin::kmipkit::ttlv;
use kmipkit_plugin::{
    AttributeChange, BackendError, Call, Capabilities, CheckMethod, CheckValue, CipherMac, Client,
    Config, Context, ContractVersion, CreateKey, Created, Crypt, Crypted, Cursor, Decapsulate,
    DeriveKey, DeriveMethod, DestroyKind, Destroyed, Direction, Encapsulate, Encapsulated,
    ErrorKind, Feature, Found, Health, ImportKey, JoinKey, KeyBlockHeader, KeyClass, KeyFacts,
    KeyPage, KeyPart, KeyRef, KeySpec, Listing, LoadedLibrary, Mac, Maced, Material, MaterialForm,
    Oaep, ObjectId, OptionalBlock, PluginInfo, PseudorandomFunction, RequestId, Sign, Signed,
    StateChange, Step, Storage, StreamRef, Support, ToSign, UnwrapKey, UnwrapWith, Verified,
    Verify, VerifyMac, WrapForm, WrapKey, WrapWith, Wrapped, kmipkit,
};

use crate::{
    OwnedContext, OwnedCrypt, OwnedDecapsulate, OwnedDeriveKey, OwnedEncapsulate, OwnedMac,
    OwnedSign, OwnedToSign, OwnedVerify, OwnedVerifyMac, WireError, proto,
};

type Result<T> = std::result::Result<T, WireError>;

/// A type of the contract that a message carries.
pub(crate) trait Carried: Sized {
    type Message;
    /// Fails if the messages have no way to say the value.
    fn write(self) -> Result<Self::Message>;
    /// Fails if the message does not say a value of the contract.
    fn read(message: Self::Message) -> Result<Self>;
}

/// The value of a field that is always there.
pub(crate) fn need<T>(value: Option<T>, field: &str) -> Result<T> {
    value.ok_or_else(|| WireError::new(format!("{field} is missing")))
}

/// Reads a field that is a message and is always there.
pub(crate) fn read<T: Carried>(message: Option<T::Message>, field: &str) -> Result<T> {
    T::read(need(message, field)?)
}

fn write_all<T: Carried>(values: Vec<T>) -> Result<Vec<T::Message>> {
    values.into_iter().map(T::write).collect()
}

fn read_all<T: Carried>(messages: Vec<T::Message>) -> Result<Vec<T>> {
    messages.into_iter().map(T::read).collect()
}

fn read_bytes<const N: usize>(bytes: Option<Vec<u8>>, field: &str) -> Result<[u8; N]> {
    <[u8; N]>::try_from(need(bytes, field)?)
        .map_err(|bytes| WireError::new(format!("{field} has {} bytes and not {N}", bytes.len())))
}

// --- Enumerations ---------------------------------------------------------------

/// An enumeration of the contract, as the number of its value.
trait Numbered: Sized {
    fn number(&self) -> Result<i32>;
    fn of(number: i32) -> Result<Self>;
}

/// The names are the same on both sides. The last arm of `number` is for a
/// value the contract adds and this package does not have yet; some of the
/// enumerations are closed and cannot have one.
macro_rules! numbered {
    ($($name:ident { $($value:ident)* })*) => {$(
        impl Numbered for $name {
            fn number(&self) -> Result<i32> {
                #[allow(unreachable_patterns)]
                match self {
                    $( $name::$value => Ok(proto::$name::$value as i32), )*
                    other => Err(WireError::new(format!(
                        concat!("the messages have no ", stringify!($name), " {:?}"),
                        other
                    ))),
                }
            }

            fn of(number: i32) -> Result<Self> {
                match proto::$name::try_from(number) {
                    $( Ok(proto::$name::$value) => Ok($name::$value), )*
                    Ok(proto::$name::Unspecified) | Err(_) => Err(WireError::new(format!(
                        concat!(stringify!($name), " {} is not known"),
                        number
                    ))),
                }
            }
        }
    )*};
}

numbered! {
    ErrorKind {
        NotSupported MustUnderstand UnsupportedParameters BadParameters Denied WrongState
        NotExtractable KeyNotFound AlreadyExists NoSpace Unavailable OutcomeUnknown
        CryptoFailure BadSettings Internal
    }
    KeyClass { Symmetric Private SecretData Opaque }
    MaterialForm { Clear }
    Direction { Encrypt Decrypt }
    Storage { Resident InReference }
    Listing { No Full Since }
    DestroyKind { Immediate Scheduled }
    Call {
        CreateKey ImportKey ExportKey Crypt Random ListKeys FindKey RefreshRef CreateKeyPair Sign
        Verify Mac VerifyMac Encapsulate Decapsulate WrapKey UnwrapKey DeriveKey
        JoinKey
    }
    WrapForm { KeyBlock Rsa AsKept Pkcs8 }
    PseudorandomFunction { Hmac Cmac }
    CheckMethod { Zeros Cmac Hmac }
    DeriveMethod {
        Encrypt Hash Hmac Counter Feedback DoublePipeline Hkdf Pbkdf2 Agree DukptInitialKey
        EmvCardKeyA EmvCardKeyB EmvCardKeyC EmvSessionKey
    }
}

fn read_number<T: Numbered>(number: Option<i32>, field: &str) -> Result<T> {
    T::of(need(number, field)?)
}

fn write_numbers<T: Numbered>(values: &[T]) -> Result<Vec<i32>> {
    values.iter().map(T::number).collect()
}

fn read_numbers<T: Numbered>(numbers: Vec<i32>) -> Result<Vec<T>> {
    numbers.into_iter().map(T::of).collect()
}

/// An enumeration of KMIP travels as its KMIP number, known or not.
fn value<T: Enumeration>(value: Option<Enumerated<T>>) -> Option<u32> {
    value.map(Enumerated::value)
}

fn enumerated<T: Enumeration>(value: Option<u32>) -> Option<Enumerated<T>> {
    value.map(Enumerated::from_value)
}

fn write_tags(tags: Vec<Tag>) -> Vec<u32> {
    tags.into_iter().map(Enumeration::value).collect()
}

/// The contract has a place for the tags of KMIP and for no other number.
fn read_tags(tags: Vec<u32>) -> Result<Vec<Tag>> {
    let known = |tag| {
        Tag::from_value(tag)
            .ok_or_else(|| WireError::new(format!("the KMIP tag {tag:#08x} is not known")))
    };
    tags.into_iter().map(known).collect()
}

fn write_features(features: Vec<Feature>) -> Vec<String> {
    features.into_iter().map(|feature| feature.0).collect()
}

fn read_features(features: Vec<String>) -> Vec<Feature> {
    features.into_iter().map(Feature).collect()
}

// --- Bytes that are never shown -------------------------------------------------

impl Carried for kmipkit::Secret<Vec<u8>> {
    type Message = proto::Secret;
    fn write(self) -> Result<proto::Secret> {
        Ok(proto::Secret(self))
    }
    fn read(message: proto::Secret) -> Result<Self> {
        Ok(message.0)
    }
}

/// What only the plugin understands. Its bytes leave the secret here: the
/// types of the contract do not erase them.
macro_rules! opaque {
    ($($name:ident)*) => {$(
        impl Carried for $name {
            type Message = proto::Secret;
            fn write(self) -> Result<proto::Secret> {
                Ok(proto::Secret(self.0.into()))
            }
            fn read(message: proto::Secret) -> Result<Self> {
                Ok($name(message.0.to_vec()))
            }
        }
    )*};
}

opaque! { KeyRef StreamRef Cursor }

fn secret(bytes: Option<Vec<u8>>) -> Option<proto::Secret> {
    bytes.map(|bytes| proto::Secret(bytes.into()))
}

fn borrowed(bytes: Option<&[u8]>) -> Option<proto::Secret> {
    bytes.map(|bytes| proto::Secret(bytes.into()))
}

fn plain(secret: Option<proto::Secret>) -> Option<Vec<u8>> {
    secret.map(|secret| secret.0.to_vec())
}

fn inside(secret: Option<proto::Secret>) -> Option<kmipkit::Secret<Vec<u8>>> {
    secret.map(|secret| secret.0)
}

// --- Who asks -------------------------------------------------------------------

/// The time left, and never less than zero.
pub(crate) fn remaining_nanos(remaining: Duration) -> u64 {
    // More than 584 years are 584 years.
    u64::try_from(remaining.as_nanos()).unwrap_or(u64::MAX)
}

pub(crate) fn deadline(remaining_nanos: Option<u64>) -> Result<Instant> {
    let remaining = Duration::from_nanos(need(remaining_nanos, "remaining_nanos")?);
    Instant::now()
        .checked_add(remaining)
        .ok_or_else(|| WireError::new("the deadline is too far away"))
}

pub(crate) fn write_context(ctx: &Context<'_>) -> Result<proto::Context> {
    Ok(proto::Context {
        request: Some(ctx.request.0.to_vec()),
        tenant: Some(ctx.tenant.to_owned()),
        client: ctx.client.cloned().map(Client::write).transpose()?,
        remaining_nanos: Some(remaining_nanos(ctx.remaining())),
        must: write_features(ctx.must.to_vec()),
    })
}

pub(crate) fn read_context(message: Option<proto::Context>) -> Result<OwnedContext> {
    let message = need(message, "context")?;
    Ok(OwnedContext {
        deadline: deadline(message.remaining_nanos)?,
        request: RequestId(read_bytes(message.request, "Context.request")?),
        tenant: need(message.tenant, "Context.tenant")?,
        client: message.client.map(Client::read).transpose()?,
        must: read_features(message.must),
    })
}

impl Carried for Client {
    type Message = proto::Client;
    fn write(self) -> Result<proto::Client> {
        Ok(proto::Client {
            name: Some(self.name),
            certificate_sha256: Some(self.certificate_sha256.to_vec()),
            subject: Some(self.subject),
            issuer: Some(self.issuer),
            username: self.username,
        })
    }
    fn read(message: proto::Client) -> Result<Self> {
        let mut client = Client::new(
            need(message.name, "Client.name")?,
            read_bytes(message.certificate_sha256, "Client.certificate_sha256")?,
            need(message.subject, "Client.subject")?,
            need(message.issuer, "Client.issuer")?,
        );
        client.username = message.username;
        Ok(client)
    }
}

impl Carried for BackendError {
    type Message = proto::BackendError;
    fn write(self) -> Result<proto::BackendError> {
        Ok(proto::BackendError {
            kind: Some(self.kind.number()?),
            detail: Some(self.detail),
        })
    }
    fn read(message: proto::BackendError) -> Result<Self> {
        Ok(BackendError {
            kind: read_number(message.kind, "BackendError.kind")?,
            detail: need(message.detail, "BackendError.detail")?,
        })
    }
}

/// What a call that gives nothing answers when it is done.
impl Carried for () {
    type Message = proto::Done;
    fn write(self) -> Result<proto::Done> {
        Ok(proto::Done {})
    }
    fn read(_: proto::Done) -> Result<Self> {
        Ok(())
    }
}

// --- The plugin and its backend -------------------------------------------------

impl Carried for ContractVersion {
    type Message = proto::ContractVersion;
    fn write(self) -> Result<proto::ContractVersion> {
        Ok(proto::ContractVersion {
            major: Some(self.major.into()),
            minor: Some(self.minor.into()),
        })
    }
    fn read(message: proto::ContractVersion) -> Result<Self> {
        let number = |number, field| {
            u16::try_from(need(number, field)?)
                .map_err(|_| WireError::new(format!("{field} is more than 65535")))
        };
        Ok(ContractVersion {
            major: number(message.major, "ContractVersion.major")?,
            minor: number(message.minor, "ContractVersion.minor")?,
        })
    }
}

/// A list of versions, that of the greeting.
impl Carried for Vec<ContractVersion> {
    type Message = Vec<proto::ContractVersion>;
    fn write(self) -> Result<Self::Message> {
        write_all(self)
    }
    fn read(messages: Self::Message) -> Result<Self> {
        read_all(messages)
    }
}

impl Carried for PluginInfo {
    type Message = proto::PluginInfo;
    fn write(self) -> Result<proto::PluginInfo> {
        Ok(proto::PluginInfo {
            contract: self.contract.write()?,
            name: Some(self.name),
            vendor: Some(self.vendor),
            version: Some(self.version),
        })
    }
    fn read(message: proto::PluginInfo) -> Result<Self> {
        let mut info = PluginInfo::new(
            need(message.name, "PluginInfo.name")?,
            need(message.vendor, "PluginInfo.vendor")?,
            need(message.version, "PluginInfo.version")?,
        );
        info.contract = Carried::read(message.contract)?;
        Ok(info)
    }
}

impl Carried for Config {
    type Message = proto::Config;
    fn write(self) -> Result<proto::Config> {
        Ok(proto::Config {
            settings: Some(proto::Secret(self.settings.as_bytes().into())),
            core: Some(self.core.write()?),
            core_understands: write_features(self.core_understands),
        })
    }
    fn read(message: proto::Config) -> Result<Self> {
        let settings = need(message.settings, "Config.settings")?;
        // The error of `from_utf8` says where it fails, and not what is there.
        let settings = std::str::from_utf8(&settings.0)
            .map_err(|error| WireError::new(format!("Config.settings: {error}")))?;
        let mut config = Config::new(settings);
        config.core = read(message.core, "Config.core")?;
        config.core_understands = read_features(message.core_understands);
        Ok(config)
    }
}

impl Carried for Capabilities {
    type Message = proto::Capabilities;
    fn write(self) -> Result<proto::Capabilities> {
        Ok(proto::Capabilities {
            understands: write_features(self.understands),
            storage: Some(self.storage.number()?),
            protection: Some(self.protection.bits()),
            max_concurrent: Some(self.max_concurrent),
            max_message_bytes: Some(self.max_message_bytes),
            labels: Some(self.labels),
            listing: Some(self.listing.number()?),
            keeps: write_tags(self.keeps),
            destroy: Some(self.destroy.number()?),
            supports: write_all(self.supports)?,
            loaded: write_all(self.loaded)?,
            oaep: write_all(self.oaep)?,
            limits: write_all(self.limits)?,
            makes_iv: self.makes_iv.iter().map(|mode| mode.value()).collect(),
            identity: self.identity,
            wraps: write_numbers(&self.wraps)?,
            unwraps: write_numbers(&self.unwraps)?,
            headers: self.headers.then_some(true),
            cipher_macs: write_all(self.cipher_macs)?,
            derives: write_numbers(&self.derives)?,
            curves: self.curves.iter().map(|curve| curve.value()).collect(),
            derives_with: write_all(self.derives_with)?,
        })
    }
    fn read(message: proto::Capabilities) -> Result<Self> {
        let mut capabilities = Capabilities::new(
            read_number(message.storage, "Capabilities.storage")?,
            Mask::from_bits(need(message.protection, "Capabilities.protection")?),
            need(message.max_concurrent, "Capabilities.max_concurrent")?,
            need(message.max_message_bytes, "Capabilities.max_message_bytes")?,
        );
        capabilities.understands = read_features(message.understands);
        capabilities.labels = need(message.labels, "Capabilities.labels")?;
        capabilities.listing = read_number(message.listing, "Capabilities.listing")?;
        capabilities.keeps = read_tags(message.keeps)?;
        capabilities.destroy = read_number(message.destroy, "Capabilities.destroy")?;
        capabilities.supports = read_all(message.supports)?;
        capabilities.loaded = read_all(message.loaded)?;
        capabilities.oaep = read_all(message.oaep)?;
        capabilities.limits = read_all(message.limits)?;
        let modes = message.makes_iv.into_iter();
        capabilities.makes_iv = modes.map(Enumerated::from_value).collect();
        capabilities.identity = message.identity;
        capabilities.wraps = read_numbers(message.wraps)?;
        capabilities.unwraps = read_numbers(message.unwraps)?;
        // A plugin of 0.4 does not say it, and has not.
        capabilities.headers = message.headers.unwrap_or(false);
        capabilities.cipher_macs = read_all(message.cipher_macs)?;
        capabilities.derives = read_numbers(message.derives)?;
        let curves = message.curves.into_iter();
        capabilities.curves = curves.map(Enumerated::from_value).collect();
        capabilities.derives_with = read_all(message.derives_with)?;
        Ok(capabilities)
    }
}

/// A mode of SP 800-108 and its function.
impl Carried for (DeriveMethod, PseudorandomFunction) {
    type Message = proto::DeriveWith;
    fn write(self) -> Result<proto::DeriveWith> {
        Ok(proto::DeriveWith {
            method: Some(self.0.number()?),
            function: Some(self.1.number()?),
        })
    }
    fn read(message: proto::DeriveWith) -> Result<Self> {
        Ok((
            read_number(message.method, "DeriveWith.method")?,
            read_number(message.function, "DeriveWith.function")?,
        ))
    }
}

impl Carried for CipherMac {
    type Message = proto::CipherMac;
    fn write(self) -> Result<proto::CipherMac> {
        Ok(proto::CipherMac {
            algorithm: Some(self.algorithm.value()),
            mode: Some(self.mode.value()),
            role: value(self.role),
        })
    }
    fn read(message: proto::CipherMac) -> Result<Self> {
        Ok(CipherMac {
            algorithm: Enumerated::from_value(need(message.algorithm, "CipherMac.algorithm")?),
            mode: Enumerated::from_value(need(message.mode, "CipherMac.mode")?),
            role: enumerated(message.role),
        })
    }
}

/// The most data of a call.
impl Carried for (Call, u32) {
    type Message = proto::Limit;
    fn write(self) -> Result<proto::Limit> {
        Ok(proto::Limit {
            call: Some(self.0.number()?),
            bytes: Some(self.1),
        })
    }
    fn read(message: proto::Limit) -> Result<Self> {
        Ok((
            read_number(message.call, "Limit.call")?,
            need(message.bytes, "Limit.bytes")?,
        ))
    }
}

impl Carried for Oaep {
    type Message = proto::Oaep;
    fn write(self) -> Result<proto::Oaep> {
        Ok(proto::Oaep {
            hash: Some(self.hash.value()),
            mask_hash: Some(self.mask_hash.value()),
            p_source: Some(self.p_source),
        })
    }
    fn read(message: proto::Oaep) -> Result<Self> {
        Ok(Oaep {
            hash: Enumerated::from_value(need(message.hash, "Oaep.hash")?),
            mask_hash: Enumerated::from_value(need(message.mask_hash, "Oaep.mask_hash")?),
            p_source: need(message.p_source, "Oaep.p_source")?,
        })
    }
}

impl Carried for Support {
    type Message = proto::Support;
    fn write(self) -> Result<proto::Support> {
        Ok(proto::Support {
            call: Some(self.call.number()?),
            class: self.class.map(|class| class.number()).transpose()?,
            algorithm: value(self.algorithm),
            lengths: self.lengths,
        })
    }
    fn read(message: proto::Support) -> Result<Self> {
        let mut support = Support::new(read_number(message.call, "Support.call")?);
        support.class = message.class.map(KeyClass::of).transpose()?;
        support.algorithm = enumerated(message.algorithm);
        support.lengths = message.lengths;
        Ok(support)
    }
}

impl Carried for LoadedLibrary {
    type Message = proto::LoadedLibrary;
    fn write(self) -> Result<proto::LoadedLibrary> {
        Ok(proto::LoadedLibrary {
            path: Some(self.path),
            sha256: Some(self.sha256.to_vec()),
        })
    }
    fn read(message: proto::LoadedLibrary) -> Result<Self> {
        Ok(LoadedLibrary {
            path: need(message.path, "LoadedLibrary.path")?,
            sha256: read_bytes(message.sha256, "LoadedLibrary.sha256")?,
        })
    }
}

impl Carried for Health {
    type Message = proto::HealthReply;
    fn write(self) -> Result<proto::HealthReply> {
        use proto::health_reply::Health as Said;
        let health = match self {
            Health::Ok => Said::Ok(proto::Done {}),
            Health::Degraded(why) => Said::Degraded(why),
            Health::Down(why) => Said::Down(why),
        };
        Ok(proto::HealthReply {
            health: Some(health),
        })
    }
    fn read(message: proto::HealthReply) -> Result<Self> {
        use proto::health_reply::Health as Said;
        Ok(match need(message.health, "HealthReply.health")? {
            Said::Ok(_) => Health::Ok,
            Said::Degraded(why) => Health::Degraded(why),
            Said::Down(why) => Health::Down(why),
        })
    }
}

// --- Keys -----------------------------------------------------------------------

impl Carried for KeySpec {
    type Message = proto::KeySpec;
    fn write(self) -> Result<proto::KeySpec> {
        Ok(proto::KeySpec {
            class: Some(self.class.number()?),
            algorithm: value(self.algorithm),
            length_bits: Some(self.length_bits),
            curve: value(self.curve),
        })
    }
    fn read(message: proto::KeySpec) -> Result<Self> {
        let mut spec = KeySpec::new(
            read_number(message.class, "KeySpec.class")?,
            enumerated(message.algorithm),
            need(message.length_bits, "KeySpec.length_bits")?,
        );
        spec.curve = enumerated(message.curve);
        Ok(spec)
    }
}

impl Carried for Material {
    type Message = proto::Material;
    fn write(self) -> Result<proto::Material> {
        Ok(proto::Material {
            class: Some(self.class.number()?),
            form: Some(self.form.number()?),
            bytes: Some(self.bytes.write()?),
        })
    }
    fn read(message: proto::Material) -> Result<Self> {
        let class = read_number(message.class, "Material.class")?;
        let bytes: kmipkit::Secret<Vec<u8>> = read(message.bytes, "Material.bytes")?;
        let mut material = Material::clear(class, bytes);
        material.form = read_number(message.form, "Material.form")?;
        Ok(material)
    }
}

impl Carried for KeyFacts {
    type Message = proto::KeyFacts;
    fn write(self) -> Result<proto::KeyFacts> {
        Ok(proto::KeyFacts {
            spec: Some(self.spec.write()?),
            extractable: Some(self.extractable),
            public_key: self.public_key,
            digests: write_all(self.digests)?,
            backend_id: self.backend_id,
            kept: write_all(self.kept)?,
            parameters: write_all(self.parameters)?,
            wrappable: self.wrappable.then_some(true),
            header: self.header.map(KeyBlockHeader::write).transpose()?,
            check_value: self.check_value.map(CheckValue::write).transpose()?,
            fingerprint: self.fingerprint,
        })
    }
    fn read(message: proto::KeyFacts) -> Result<Self> {
        let mut facts = KeyFacts::new(
            read(message.spec, "KeyFacts.spec")?,
            need(message.extractable, "KeyFacts.extractable")?,
        );
        facts.public_key = message.public_key;
        facts.digests = read_all(message.digests)?;
        facts.backend_id = message.backend_id;
        facts.kept = read_all(message.kept)?;
        facts.parameters = read_all(message.parameters)?;
        facts.wrappable = message.wrappable.unwrap_or(false);
        facts.header = message.header.map(KeyBlockHeader::read).transpose()?;
        facts.check_value = message.check_value.map(CheckValue::read).transpose()?;
        facts.fingerprint = message.fingerprint;
        Ok(facts)
    }
}

/// A field of one character.
fn one(text: Option<String>, field: &str) -> Result<char> {
    let text = need(text, field)?;
    let mut all = text.chars();
    match (all.next(), all.next()) {
        (Some(one), None) => Ok(one),
        _ => Err(WireError::new(format!("{field} is not one character"))),
    }
}

impl Carried for KeyBlockHeader {
    type Message = proto::KeyBlockHeader;
    fn write(self) -> Result<proto::KeyBlockHeader> {
        Ok(proto::KeyBlockHeader {
            usage: Some(self.usage),
            mode_of_use: Some(self.mode_of_use.to_string()),
            version_number: Some(self.version_number),
            exportability: Some(self.exportability.to_string()),
            optional_blocks: write_all(self.optional)?,
        })
    }
    fn read(message: proto::KeyBlockHeader) -> Result<Self> {
        let usage = need(message.usage, "KeyBlockHeader.usage")?;
        let mode_of_use = one(message.mode_of_use, "KeyBlockHeader.mode_of_use")?;
        let mut header = KeyBlockHeader::new(usage, mode_of_use);
        header.version_number = need(message.version_number, "KeyBlockHeader.version_number")?;
        header.exportability = one(message.exportability, "KeyBlockHeader.exportability")?;
        header.optional = read_all(message.optional_blocks)?;
        Ok(header)
    }
}

impl Carried for OptionalBlock {
    type Message = proto::OptionalBlock;
    fn write(self) -> Result<proto::OptionalBlock> {
        Ok(proto::OptionalBlock {
            id: Some(self.id),
            data: Some(self.data),
        })
    }
    fn read(message: proto::OptionalBlock) -> Result<Self> {
        Ok(OptionalBlock {
            id: need(message.id, "OptionalBlock.id")?,
            data: need(message.data, "OptionalBlock.data")?,
        })
    }
}

impl Carried for CheckValue {
    type Message = proto::CheckValue;
    fn write(self) -> Result<proto::CheckValue> {
        Ok(proto::CheckValue {
            method: Some(self.method.number()?),
            value: Some(self.value),
        })
    }
    fn read(message: proto::CheckValue) -> Result<Self> {
        Ok(CheckValue::new(
            read_number(message.method, "CheckValue.method")?,
            need(message.value, "CheckValue.value")?,
        ))
    }
}

impl Carried for Digest {
    type Message = proto::Digest;
    fn write(self) -> Result<proto::Digest> {
        // Every field by its name, here and in the parameters: one that is
        // added does not compile until it travels.
        let Digest {
            hashing_algorithm,
            digest_value,
            key_format_type,
        } = self;
        Ok(proto::Digest {
            hashing_algorithm: Some(hashing_algorithm.value()),
            digest_value,
            key_format_type: value(key_format_type),
        })
    }
    fn read(message: proto::Digest) -> Result<Self> {
        let hashing_algorithm = need(message.hashing_algorithm, "Digest.hashing_algorithm")?;
        Ok(Digest {
            hashing_algorithm: Enumerated::from_value(hashing_algorithm),
            digest_value: message.digest_value,
            key_format_type: enumerated(message.key_format_type),
        })
    }
}

impl Carried for Attribute {
    type Message = proto::Attribute;

    /// In the shape of KMIP 2.1, or of 3.0 if 2.1 cannot say it: the order
    /// of the catalogue (decision 0018). Only what reads back the same is
    /// written.
    fn write(self) -> Result<proto::Attribute> {
        for version in [Version::V2_1, Version::V3_0] {
            let Ok(item) = self.encode(version) else {
                continue;
            };
            if Attribute::decode(&item, version).as_ref() != Ok(&self) {
                continue;
            }
            let Ok(ttlv) = ttlv::encode(&item) else {
                continue;
            };
            return Ok(proto::Attribute {
                kmip_major: Some(version.major() as u32),
                kmip_minor: Some(version.minor() as u32),
                ttlv: Some(proto::Secret(ttlv.into())),
            });
        }
        Err(WireError::new(format!(
            "no version of KMIP writes this attribute, {:?}",
            self.tag()
        )))
    }

    fn read(message: proto::Attribute) -> Result<Self> {
        let major = need(message.kmip_major, "Attribute.kmip_major")?;
        let minor = need(message.kmip_minor, "Attribute.kmip_minor")?;
        let version = i32::try_from(major)
            .ok()
            .zip(i32::try_from(minor).ok())
            .and_then(|(major, minor)| Version::from_parts(major, minor))
            .ok_or_else(|| WireError::new(format!("an attribute of KMIP {major}.{minor}")))?;
        let ttlv = need(message.ttlv, "Attribute.ttlv")?;
        // The two errors of the library may quote what they read.
        let item = ttlv::decode(&ttlv.0)
            .map_err(|error| WireError::new(format!("Attribute.ttlv at byte {}", error.offset)))?;
        Attribute::decode(&item, version).map_err(|_| {
            WireError::new(format!("{:?} is not as KMIP {version} writes it", item.tag))
        })
    }
}

impl proto::Attribute {
    /// Writes an attribute alone, as every message that has one does.
    pub fn new(attribute: Attribute) -> Result<proto::Attribute> {
        attribute.write()
    }

    /// Reads it.
    pub fn read(self) -> Result<Attribute> {
        Carried::read(self)
    }
}

impl Carried for Created {
    type Message = proto::Created;
    fn write(self) -> Result<proto::Created> {
        Ok(proto::Created {
            key: Some(self.key.write()?),
            facts: Some(self.facts.write()?),
        })
    }
    fn read(message: proto::Created) -> Result<Self> {
        Ok(Created::new(
            read(message.key, "Created.key")?,
            read(message.facts, "Created.facts")?,
        ))
    }
}

impl Carried for CreateKey {
    type Message = proto::CreateKey;
    fn write(self) -> Result<proto::CreateKey> {
        Ok(proto::CreateKey {
            id: Some(self.id.0),
            spec: Some(self.spec.write()?),
            usage: Some(self.usage.bits()),
            extractable: Some(self.extractable),
            parameters: write_all(self.parameters)?,
            header: self.header.map(KeyBlockHeader::write).transpose()?,
        })
    }
    fn read(message: proto::CreateKey) -> Result<Self> {
        let mut create = CreateKey::new(
            ObjectId(need(message.id, "CreateKey.id")?),
            read(message.spec, "CreateKey.spec")?,
            Mask::from_bits(need(message.usage, "CreateKey.usage")?),
            need(message.extractable, "CreateKey.extractable")?,
        );
        create.parameters = read_all(message.parameters)?;
        create.header = message.header.map(KeyBlockHeader::read).transpose()?;
        Ok(create)
    }
}

impl Carried for ImportKey {
    type Message = proto::ImportKey;
    fn write(self) -> Result<proto::ImportKey> {
        Ok(proto::ImportKey {
            id: Some(self.id.0),
            spec: Some(self.spec.write()?),
            usage: Some(self.usage.bits()),
            extractable: Some(self.extractable),
            material: Some(self.material.write()?),
            parameters: write_all(self.parameters)?,
            header: self.header.map(KeyBlockHeader::write).transpose()?,
        })
    }
    fn read(message: proto::ImportKey) -> Result<Self> {
        let mut import = ImportKey::new(
            ObjectId(need(message.id, "ImportKey.id")?),
            read(message.spec, "ImportKey.spec")?,
            Mask::from_bits(need(message.usage, "ImportKey.usage")?),
            need(message.extractable, "ImportKey.extractable")?,
            read(message.material, "ImportKey.material")?,
        );
        import.parameters = read_all(message.parameters)?;
        import.header = message.header.map(KeyBlockHeader::read).transpose()?;
        Ok(import)
    }
}

impl Carried for Destroyed {
    type Message = proto::Destroyed;
    fn write(self) -> Result<proto::Destroyed> {
        use proto::destroyed::When;
        let when = match self {
            Destroyed::Now => When::Now(proto::Done {}),
            Destroyed::Scheduled { at } => When::ScheduledAt(at),
            _ => return Err(WireError::new("the messages have no such Destroyed")),
        };
        Ok(proto::Destroyed { when: Some(when) })
    }
    fn read(message: proto::Destroyed) -> Result<Self> {
        use proto::destroyed::When;
        Ok(match need(message.when, "Destroyed.when")? {
            When::Now(_) => Destroyed::Now,
            When::ScheduledAt(at) => Destroyed::Scheduled { at },
        })
    }
}

// --- Wrapped keys ---------------------------------------------------------------

/// The second key of a call.
impl Carried for (ObjectId, KeyRef) {
    type Message = proto::KeyInBackend;
    fn write(self) -> Result<proto::KeyInBackend> {
        Ok(proto::KeyInBackend {
            id: Some(self.0.0),
            key: Some(self.1.write()?),
        })
    }
    fn read(message: proto::KeyInBackend) -> Result<Self> {
        Ok((
            ObjectId(need(message.id, "KeyInBackend.id")?),
            read(message.key, "KeyInBackend.key")?,
        ))
    }
}

impl Carried for WrapKey {
    type Message = proto::WrapKey;
    fn write(self) -> Result<proto::WrapKey> {
        use proto::wrap_key::With;
        let with = match self.with {
            WrapWith::KeyBlock { id, key } => With::KeyBlock((id, key).write()?),
            WrapWith::Rsa {
                public_key,
                parameters,
            } => With::Rsa(proto::WrapWithRsa {
                public_key: Some(public_key),
                parameters: Some(parameters.write()?),
            }),
            WrapWith::AsKept => With::AsKept(proto::Done {}),
            WrapWith::Pkcs8 { id, key } => With::Pkcs8((id, key).write()?),
            _ => return Err(WireError::new("the messages have no such WrapWith")),
        };
        Ok(proto::WrapKey {
            with: Some(with),
            mode_of_use: self.mode_of_use.map(String::from),
        })
    }
    fn read(message: proto::WrapKey) -> Result<Self> {
        use proto::wrap_key::With;
        let mut wrap = WrapKey::new(match need(message.with, "WrapKey.with")? {
            With::KeyBlock(key) => {
                let (id, key) = Carried::read(key)?;
                WrapWith::KeyBlock { id, key }
            }
            With::Rsa(rsa) => WrapWith::Rsa {
                public_key: need(rsa.public_key, "WrapWithRsa.public_key")?,
                parameters: read(rsa.parameters, "WrapWithRsa.parameters")?,
            },
            With::AsKept(_) => WrapWith::AsKept,
            With::Pkcs8(key) => {
                let (id, key) = Carried::read(key)?;
                WrapWith::Pkcs8 { id, key }
            }
        });
        if message.mode_of_use.is_some() {
            wrap.mode_of_use = Some(one(message.mode_of_use, "WrapKey.mode_of_use")?);
        }
        Ok(wrap)
    }
}

impl Carried for Wrapped {
    type Message = proto::Wrapped;
    fn write(self) -> Result<proto::Wrapped> {
        Ok(proto::Wrapped {
            bytes: Some(proto::Secret(self.bytes.into())),
            header: self.header.map(KeyBlockHeader::write).transpose()?,
        })
    }
    fn read(message: proto::Wrapped) -> Result<Self> {
        let mut wrapped = Wrapped::new(need(message.bytes, "Wrapped.bytes")?.0.to_vec());
        wrapped.header = message.header.map(KeyBlockHeader::read).transpose()?;
        Ok(wrapped)
    }
}

impl Carried for UnwrapWith {
    type Message = proto::UnwrapWith;
    fn write(self) -> Result<proto::UnwrapWith> {
        use proto::unwrap_with::With;
        let with = match self {
            UnwrapWith::KeyBlock { id, key } => With::KeyBlock((id, key).write()?),
            UnwrapWith::Rsa {
                id,
                key,
                parameters,
            } => With::Rsa(proto::UnwrapWithRsa {
                key: Some((id, key).write()?),
                parameters: Some(parameters.write()?),
            }),
            UnwrapWith::AsKept => With::AsKept(proto::Done {}),
            UnwrapWith::Pkcs8 { id, key } => With::Pkcs8((id, key).write()?),
            _ => return Err(WireError::new("the messages have no such UnwrapWith")),
        };
        Ok(proto::UnwrapWith { with: Some(with) })
    }
    fn read(message: proto::UnwrapWith) -> Result<Self> {
        use proto::unwrap_with::With;
        Ok(match need(message.with, "UnwrapWith.with")? {
            With::KeyBlock(key) => {
                let (id, key) = Carried::read(key)?;
                UnwrapWith::KeyBlock { id, key }
            }
            With::Rsa(rsa) => {
                let (id, key) = read(rsa.key, "UnwrapWithRsa.key")?;
                let parameters = read(rsa.parameters, "UnwrapWithRsa.parameters")?;
                UnwrapWith::Rsa {
                    id,
                    key,
                    parameters,
                }
            }
            With::AsKept(_) => UnwrapWith::AsKept,
            With::Pkcs8(key) => {
                let (id, key) = Carried::read(key)?;
                UnwrapWith::Pkcs8 { id, key }
            }
        })
    }
}

impl Carried for KeyPart {
    type Message = proto::KeyPart;
    fn write(self) -> Result<proto::KeyPart> {
        Ok(proto::KeyPart {
            id: Some(self.id.0),
            key: Some(self.key.write()?),
        })
    }
    fn read(message: proto::KeyPart) -> Result<Self> {
        Ok(KeyPart {
            id: ObjectId(need(message.id, "KeyPart.id")?),
            key: read(message.key, "KeyPart.key")?,
        })
    }
}

impl Carried for JoinKey {
    type Message = proto::JoinKey;
    fn write(self) -> Result<proto::JoinKey> {
        Ok(proto::JoinKey {
            new: Some(self.new.write()?),
            parts: write_all(self.parts)?,
        })
    }
    fn read(message: proto::JoinKey) -> Result<Self> {
        Ok(JoinKey::new(
            read(message.new, "JoinKey.new")?,
            read_all(message.parts)?,
        ))
    }
}

impl Carried for UnwrapKey {
    type Message = proto::UnwrapKey;
    fn write(self) -> Result<proto::UnwrapKey> {
        Ok(proto::UnwrapKey {
            id: Some(self.id.0),
            class: Some(self.class.number()?),
            spec: self.spec.map(KeySpec::write).transpose()?,
            usage: Some(self.usage.bits()),
            extractable: Some(self.extractable),
            parameters: write_all(self.parameters)?,
            header: self.header.map(KeyBlockHeader::write).transpose()?,
            with: Some(self.with.write()?),
            wrapped: Some(proto::Secret(self.wrapped.into())),
        })
    }
    fn read(message: proto::UnwrapKey) -> Result<Self> {
        let mut unwrap = UnwrapKey::new(
            ObjectId(need(message.id, "UnwrapKey.id")?),
            read_number(message.class, "UnwrapKey.class")?,
            Mask::from_bits(need(message.usage, "UnwrapKey.usage")?),
            need(message.extractable, "UnwrapKey.extractable")?,
            read(message.with, "UnwrapKey.with")?,
            need(message.wrapped, "UnwrapKey.wrapped")?.0.to_vec(),
        );
        unwrap.spec = message.spec.map(KeySpec::read).transpose()?;
        unwrap.parameters = read_all(message.parameters)?;
        unwrap.header = message.header.map(KeyBlockHeader::read).transpose()?;
        Ok(unwrap)
    }
}

// --- State and attributes -------------------------------------------------------

impl Carried for StateChange {
    type Message = proto::StateChange;
    fn write(self) -> Result<proto::StateChange> {
        use proto::state_change::Change;
        let change = match self {
            StateChange::Activate => Change::Activate(proto::Done {}),
            StateChange::Deactivate => Change::Deactivate(proto::Done {}),
            StateChange::Revoke {
                reason,
                compromised_at,
                message,
            } => Change::Revoke(proto::Revoke {
                reason: Some(reason.value()),
                compromised_at,
                message,
            }),
            _ => return Err(WireError::new("the messages have no such StateChange")),
        };
        Ok(proto::StateChange {
            change: Some(change),
        })
    }
    fn read(message: proto::StateChange) -> Result<Self> {
        use proto::state_change::Change;
        Ok(match need(message.change, "StateChange.change")? {
            Change::Activate(_) => StateChange::Activate,
            Change::Deactivate(_) => StateChange::Deactivate,
            Change::Revoke(revoke) => StateChange::Revoke {
                reason: Enumerated::from_value(need(revoke.reason, "Revoke.reason")?),
                compromised_at: revoke.compromised_at,
                message: revoke.message,
            },
        })
    }
}

impl Carried for AttributeChange {
    type Message = proto::AttributeChange;
    fn write(self) -> Result<proto::AttributeChange> {
        Ok(proto::AttributeChange {
            set: write_all(self.set)?,
            delete: write_tags(self.delete),
        })
    }
    fn read(message: proto::AttributeChange) -> Result<Self> {
        Ok(AttributeChange::new(
            read_all(message.set)?,
            read_tags(message.delete)?,
        ))
    }
}

// --- Use ------------------------------------------------------------------------

pub(crate) fn write_crypt(crypt: &Crypt<'_>) -> Result<proto::Crypt> {
    Ok(proto::Crypt {
        direction: Some(crypt.direction.number()?),
        step: Some(crypt.step.clone().write()?),
        parameters: Some(crypt.parameters.clone().write()?),
        data: borrowed(Some(crypt.data)),
        iv: borrowed(crypt.iv),
        aad: borrowed(crypt.aad),
        tag: borrowed(crypt.tag),
    })
}

pub(crate) fn read_crypt(message: Option<proto::Crypt>) -> Result<OwnedCrypt> {
    let message = need(message, "crypt")?;
    Ok(OwnedCrypt {
        direction: read_number(message.direction, "Crypt.direction")?,
        step: read(message.step, "Crypt.step")?,
        parameters: read(message.parameters, "Crypt.parameters")?,
        data: read(message.data, "Crypt.data")?,
        iv: inside(message.iv),
        aad: inside(message.aad),
        tag: inside(message.tag),
    })
}

impl Carried for Step {
    type Message = proto::Step;
    fn write(self) -> Result<proto::Step> {
        use proto::step::Step as Said;
        let step = match self {
            Step::Whole => Said::Whole(proto::Done {}),
            Step::Begin => Said::Begin(proto::Done {}),
            Step::Continue(stream) => Said::Continue(stream.write()?),
            Step::Finish(stream) => Said::Finish(stream.write()?),
        };
        Ok(proto::Step { step: Some(step) })
    }
    fn read(message: proto::Step) -> Result<Self> {
        use proto::step::Step as Said;
        Ok(match need(message.step, "Step.step")? {
            Said::Whole(_) => Step::Whole,
            Said::Begin(_) => Step::Begin,
            Said::Continue(stream) => Step::Continue(StreamRef::read(stream)?),
            Said::Finish(stream) => Step::Finish(StreamRef::read(stream)?),
        })
    }
}

impl Carried for CryptographicParameters {
    type Message = proto::CryptographicParameters;
    fn write(self) -> Result<proto::CryptographicParameters> {
        let CryptographicParameters {
            block_cipher_mode,
            padding_method,
            hashing_algorithm,
            key_role_type,
            digital_signature_algorithm,
            cryptographic_algorithm,
            random_iv,
            iv_length,
            tag_length,
            fixed_field_length,
            invocation_field_length,
            counter_length,
            initial_counter_value,
            salt_length,
            mask_generator,
            mask_generator_hashing_algorithm,
            p_source,
            trailer_field,
            kem_algorithm,
            deterministic,
            context_string,
            input_key_material,
            internal,
            external_mu,
            random,
        } = self;
        Ok(proto::CryptographicParameters {
            block_cipher_mode: value(block_cipher_mode),
            padding_method: value(padding_method),
            hashing_algorithm: value(hashing_algorithm),
            key_role_type: value(key_role_type),
            digital_signature_algorithm: value(digital_signature_algorithm),
            cryptographic_algorithm: value(cryptographic_algorithm),
            random_iv,
            iv_length,
            tag_length,
            fixed_field_length,
            invocation_field_length,
            counter_length,
            initial_counter_value,
            salt_length,
            mask_generator: value(mask_generator),
            mask_generator_hashing_algorithm: value(mask_generator_hashing_algorithm),
            p_source,
            trailer_field,
            kem_algorithm: value(kem_algorithm),
            deterministic,
            context_string,
            input_key_material: input_key_material.map(proto::Secret),
            internal,
            external_mu,
            random: random.map(proto::Secret),
        })
    }
    fn read(message: proto::CryptographicParameters) -> Result<Self> {
        Ok(CryptographicParameters {
            block_cipher_mode: enumerated(message.block_cipher_mode),
            padding_method: enumerated(message.padding_method),
            hashing_algorithm: enumerated(message.hashing_algorithm),
            key_role_type: enumerated(message.key_role_type),
            digital_signature_algorithm: enumerated(message.digital_signature_algorithm),
            cryptographic_algorithm: enumerated(message.cryptographic_algorithm),
            random_iv: message.random_iv,
            iv_length: message.iv_length,
            tag_length: message.tag_length,
            fixed_field_length: message.fixed_field_length,
            invocation_field_length: message.invocation_field_length,
            counter_length: message.counter_length,
            initial_counter_value: message.initial_counter_value,
            salt_length: message.salt_length,
            mask_generator: enumerated(message.mask_generator),
            mask_generator_hashing_algorithm: enumerated(message.mask_generator_hashing_algorithm),
            p_source: message.p_source,
            trailer_field: message.trailer_field,
            kem_algorithm: enumerated(message.kem_algorithm),
            deterministic: message.deterministic,
            context_string: message.context_string,
            input_key_material: inside(message.input_key_material),
            internal: message.internal,
            external_mu: message.external_mu,
            random: inside(message.random),
        })
    }
}

impl Carried for Crypted {
    type Message = proto::Crypted;
    fn write(self) -> Result<proto::Crypted> {
        Ok(proto::Crypted {
            data: Some(self.data.write()?),
            iv: secret(self.iv),
            tag: secret(self.tag),
            stream: self.stream.map(StreamRef::write).transpose()?,
        })
    }
    fn read(message: proto::Crypted) -> Result<Self> {
        let data: kmipkit::Secret<Vec<u8>> = read(message.data, "Crypted.data")?;
        let mut crypted = Crypted::new(data);
        crypted.iv = plain(message.iv);
        crypted.tag = plain(message.tag);
        crypted.stream = message.stream.map(StreamRef::read).transpose()?;
        Ok(crypted)
    }
}

fn write_input(input: ToSign<'_>) -> Result<Option<proto::ToSign>> {
    use proto::to_sign::Input as Said;
    let bytes = |bytes: &[u8]| proto::Secret(bytes.to_vec().into());
    let input = match input {
        ToSign::Data(data) => Said::Data(bytes(data)),
        ToSign::Digest(digest) => Said::Digest(bytes(digest)),
        _ => return Err(WireError::new("the messages have no such kind of input")),
    };
    Ok(Some(proto::ToSign { input: Some(input) }))
}

fn read_input(message: Option<proto::ToSign>, field: &str) -> Result<OwnedToSign> {
    use proto::to_sign::Input as Said;
    let message = need(message, field)?;
    Ok(match need(message.input, field)? {
        Said::Data(data) => OwnedToSign::Data(data.0),
        Said::Digest(digest) => OwnedToSign::Digest(digest.0),
    })
}

pub(crate) fn write_sign(sign: &Sign<'_>) -> Result<proto::Sign> {
    Ok(proto::Sign {
        step: Some(sign.step.clone().write()?),
        parameters: Some(sign.parameters.clone().write()?),
        input: write_input(sign.input)?,
    })
}

pub(crate) fn read_sign(message: Option<proto::Sign>) -> Result<OwnedSign> {
    let message = need(message, "sign")?;
    Ok(OwnedSign {
        step: read(message.step, "Sign.step")?,
        parameters: read(message.parameters, "Sign.parameters")?,
        input: read_input(message.input, "Sign.input")?,
    })
}

pub(crate) fn write_verify(verify: &Verify<'_>) -> Result<proto::Verify> {
    Ok(proto::Verify {
        step: Some(verify.step.clone().write()?),
        public_key: Some(verify.public_key.to_vec()),
        parameters: Some(verify.parameters.clone().write()?),
        input: write_input(verify.input)?,
        signature: verify.signature.map(<[u8]>::to_vec),
    })
}

pub(crate) fn read_verify(message: Option<proto::Verify>) -> Result<OwnedVerify> {
    let message = need(message, "verify")?;
    Ok(OwnedVerify {
        step: read(message.step, "Verify.step")?,
        public_key: need(message.public_key, "Verify.public_key")?,
        parameters: read(message.parameters, "Verify.parameters")?,
        input: read_input(message.input, "Verify.input")?,
        signature: message.signature,
    })
}

pub(crate) fn write_mac(mac: &Mac<'_>) -> Result<proto::Mac> {
    Ok(proto::Mac {
        step: Some(mac.step.clone().write()?),
        parameters: Some(mac.parameters.clone().write()?),
        data: borrowed(Some(mac.data)),
    })
}

pub(crate) fn read_mac(message: Option<proto::Mac>) -> Result<OwnedMac> {
    let message = need(message, "mac")?;
    Ok(OwnedMac {
        step: read(message.step, "Mac.step")?,
        parameters: read(message.parameters, "Mac.parameters")?,
        data: read(message.data, "Mac.data")?,
    })
}

pub(crate) fn write_verify_mac(verify: &VerifyMac<'_>) -> Result<proto::VerifyMac> {
    Ok(proto::VerifyMac {
        step: Some(verify.step.clone().write()?),
        parameters: Some(verify.parameters.clone().write()?),
        data: borrowed(Some(verify.data)),
        mac: borrowed(verify.mac),
    })
}

pub(crate) fn read_verify_mac(message: Option<proto::VerifyMac>) -> Result<OwnedVerifyMac> {
    let message = need(message, "verify")?;
    Ok(OwnedVerifyMac {
        step: read(message.step, "VerifyMac.step")?,
        parameters: read(message.parameters, "VerifyMac.parameters")?,
        data: read(message.data, "VerifyMac.data")?,
        mac: inside(message.mac),
    })
}

pub(crate) fn write_encapsulate(req: &Encapsulate<'_>) -> Result<proto::Encapsulate> {
    Ok(proto::Encapsulate {
        secret: Some(req.secret.clone().write()?),
        parameters: Some(req.parameters.clone().write()?),
        public_key: Some(req.public_key.to_vec()),
    })
}

pub(crate) fn read_encapsulate(message: Option<proto::Encapsulate>) -> Result<OwnedEncapsulate> {
    let message = need(message, "encapsulate")?;
    Ok(OwnedEncapsulate {
        secret: read(message.secret, "Encapsulate.secret")?,
        parameters: read(message.parameters, "Encapsulate.parameters")?,
        public_key: need(message.public_key, "Encapsulate.public_key")?,
    })
}

pub(crate) fn write_derive(req: &DeriveKey<'_>) -> Result<proto::DeriveKey> {
    Ok(proto::DeriveKey {
        new: Some(req.new.clone().write()?),
        method: Some(req.method.number()?),
        parameters: Some(req.parameters.clone().write()?),
        data: borrowed(Some(req.data)),
        iv: req.iv.map(<[u8]>::to_vec),
        salt: req.salt.map(<[u8]>::to_vec),
        iterations: (req.iterations != 0).then_some(req.iterations),
        public_key: req.public_key.map(<[u8]>::to_vec),
    })
}

pub(crate) fn read_derive(message: Option<proto::DeriveKey>) -> Result<OwnedDeriveKey> {
    let message = need(message, "derive")?;
    Ok(OwnedDeriveKey {
        new: read(message.new, "DeriveKey.new")?,
        method: read_number(message.method, "DeriveKey.method")?,
        parameters: read(message.parameters, "DeriveKey.parameters")?,
        data: read(message.data, "DeriveKey.data")?,
        iv: message.iv,
        salt: message.salt,
        iterations: message.iterations.unwrap_or(0),
        public_key: message.public_key,
    })
}

impl Carried for Encapsulated {
    type Message = proto::Encapsulated;
    fn write(self) -> Result<proto::Encapsulated> {
        Ok(proto::Encapsulated {
            secret: Some(self.secret.write()?),
            data: Some(self.data),
        })
    }
    fn read(message: proto::Encapsulated) -> Result<Self> {
        Ok(Encapsulated::new(
            read(message.secret, "Encapsulated.secret")?,
            need(message.data, "Encapsulated.data")?,
        ))
    }
}

pub(crate) fn write_decapsulate(req: &Decapsulate<'_>) -> Result<proto::Decapsulate> {
    Ok(proto::Decapsulate {
        secret: Some(req.secret.clone().write()?),
        parameters: Some(req.parameters.clone().write()?),
        data: Some(req.data.to_vec()),
    })
}

pub(crate) fn read_decapsulate(message: Option<proto::Decapsulate>) -> Result<OwnedDecapsulate> {
    let message = need(message, "decapsulate")?;
    Ok(OwnedDecapsulate {
        secret: read(message.secret, "Decapsulate.secret")?,
        parameters: read(message.parameters, "Decapsulate.parameters")?,
        data: need(message.data, "Decapsulate.data")?,
    })
}

/// The answers of a call that takes long data: a result, or how to go on.
macro_rules! in_pieces {
    ($($answer:ident $module:ident ($field:ident $variant:ident $to:expr, $from:expr))*) => {$(
        impl Carried for $answer {
            type Message = proto::$answer;
            fn write(self) -> Result<proto::$answer> {
                use proto::$module::Outcome;
                let outcome = match (self.$field, self.stream) {
                    (Some(result), None) => Outcome::$variant($to(result)),
                    (None, Some(stream)) => Outcome::Stream(stream.write()?),
                    _ => return Err(WireError::new(concat!(
                        "a ", stringify!($answer), " has a result or a stream, and one of the two"
                    ))),
                };
                Ok(proto::$answer { outcome: Some(outcome) })
            }
            fn read(message: proto::$answer) -> Result<Self> {
                use proto::$module::Outcome;
                let outcome = need(message.outcome, concat!(stringify!($answer), ".outcome"))?;
                Ok(match outcome {
                    Outcome::$variant(result) => $answer::new($from(result)),
                    Outcome::Stream(stream) => $answer::more(StreamRef::read(stream)?),
                })
            }
        }
    )*};
}

in_pieces! {
    Signed signed (signature Signature std::convert::identity, std::convert::identity::<Vec<u8>>)
    Verified verified (valid Valid std::convert::identity, std::convert::identity)
    Maced maced (mac Mac proto::Secret, |mac: proto::Secret| mac.0)
}

// --- Listing --------------------------------------------------------------------

impl Carried for KeyPage {
    type Message = proto::KeyPage;
    fn write(self) -> Result<proto::KeyPage> {
        Ok(proto::KeyPage {
            keys: write_all(self.keys)?,
            next: self.next.map(Cursor::write).transpose()?,
        })
    }
    fn read(message: proto::KeyPage) -> Result<Self> {
        Ok(KeyPage::new(
            read_all(message.keys)?,
            message.next.map(Cursor::read).transpose()?,
        ))
    }
}

impl Carried for Found {
    type Message = proto::Found;
    fn write(self) -> Result<proto::Found> {
        Ok(proto::Found {
            key: Some(self.key.write()?),
            id: self.id.map(|id| id.0),
            facts: Some(self.facts.write()?),
        })
    }
    fn read(message: proto::Found) -> Result<Self> {
        Ok(Found::new(
            read(message.key, "Found.key")?,
            message.id.map(ObjectId),
            read(message.facts, "Found.facts")?,
        ))
    }
}

impl Carried for Vec<Found> {
    type Message = proto::FoundKeys;
    fn write(self) -> Result<proto::FoundKeys> {
        Ok(proto::FoundKeys {
            keys: write_all(self)?,
        })
    }
    fn read(message: proto::FoundKeys) -> Result<Self> {
        read_all(message.keys)
    }
}

/// The answer of `refresh_ref`: `None` is that the reference is the current
/// one.
impl Carried for Option<KeyRef> {
    type Message = proto::RefreshedRef;
    fn write(self) -> Result<proto::RefreshedRef> {
        Ok(proto::RefreshedRef {
            key: self.map(KeyRef::write).transpose()?,
        })
    }
    fn read(message: proto::RefreshedRef) -> Result<Self> {
        message.key.map(KeyRef::read).transpose()
    }
}
