//! The request and the answer of each call.
//!
//! Each request has a `new`, for the side of the server, with what the call
//! of the trait takes; and a `read`, for the side of the plugin, that gives
//! it back. Each answer has them the other way round.

use std::result::Result as StdResult;
use std::time::Instant;

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::{
    AttributeChange, BackendError, Capabilities, Config, Context, ContractVersion, CreateKey,
    Created, Crypt, Crypted, Cursor, Decapsulate, DeriveKey, Destroyed, Encapsulate, Encapsulated,
    Found, Health, ImportKey, JoinKey, KeyFacts, KeyPage, KeyRef, Mac, Maced, Material, ObjectId,
    PluginInfo, Sign, Signed, StateChange, UnwrapKey, Verified, Verify, VerifyMac, WrapKey,
    Wrapped,
};

use crate::types::{
    Carried, deadline, need, read, read_context, read_crypt, read_decapsulate, read_derive,
    read_encapsulate, read_mac, read_sign, read_verify, read_verify_mac, remaining_nanos,
    write_context, write_crypt, write_decapsulate, write_derive, write_encapsulate, write_mac,
    write_sign, write_verify, write_verify_mac,
};
use crate::{
    OwnedContext, OwnedCrypt, OwnedDecapsulate, OwnedDeriveKey, OwnedEncapsulate, OwnedMac,
    OwnedSign, OwnedVerify, OwnedVerifyMac, SPOKEN, WireError, proto,
};

type Result<T> = StdResult<T, WireError>;

// --- Requests about a key -------------------------------------------------------

/// The requests that have a context, an identifier and a reference, and
/// perhaps a change.
macro_rules! about_a_key {
    ($($request:ident $(($field:ident: $change:ty))?)*) => {$(
        impl proto::$request {
            /// The request of this call.
            pub fn new(
                ctx: &Context<'_>,
                id: &ObjectId,
                key: &KeyRef,
                $($field: &$change,)?
            ) -> Result<Self> {
                Ok(proto::$request {
                    context: Some(write_context(ctx)?),
                    id: Some(id.0.clone()),
                    key: Some(key.clone().write()?),
                    $($field: Some($field.clone().write()?),)?
                })
            }

            /// What the call receives. Read it as soon as it arrives: the
            /// deadline counts from here.
            pub fn read(self) -> Result<(OwnedContext, ObjectId, KeyRef $(, $change)?)> {
                Ok((
                    read_context(self.context)?,
                    ObjectId(need(self.id, "id")?),
                    read(self.key, "key")?,
                    $(read::<$change>(self.$field, stringify!($field))?,)?
                ))
            }
        }
    )*};
}

about_a_key! {
    DescribeKeyRequest
    DestroyKeyRequest
    ExportKeyRequest
    RefreshRefRequest
    SetStateRequest(change: StateChange)
    SetAttributesRequest(change: AttributeChange)
    WrapKeyRequest(wrap: WrapKey)
}

/// The requests that use a key: the data, and what to do with it.
macro_rules! with_a_key {
    ($($request:ident($field:ident: $what:ident, $owned:ident) $write:ident $read:ident)*) => {$(
        impl proto::$request {
            /// The request of this call. The data is copied into it, and the
            /// copy is erased with it.
            pub fn new(
                ctx: &Context<'_>,
                id: &ObjectId,
                key: &KeyRef,
                req: &$what<'_>,
            ) -> Result<Self> {
                Ok(proto::$request {
                    context: Some(write_context(ctx)?),
                    id: Some(id.0.clone()),
                    key: Some(key.clone().write()?),
                    $field: Some($write(req)?),
                })
            }

            /// What the call receives. Read it as soon as it arrives: the
            /// deadline counts from here.
            pub fn read(self) -> Result<(OwnedContext, ObjectId, KeyRef, $owned)> {
                Ok((
                    read_context(self.context)?,
                    ObjectId(need(self.id, "id")?),
                    read(self.key, "key")?,
                    $read(self.$field)?,
                ))
            }
        }
    )*};
}

with_a_key! {
    CryptRequest(crypt: Crypt, OwnedCrypt) write_crypt read_crypt
    SignRequest(sign: Sign, OwnedSign) write_sign read_sign
    MacRequest(mac: Mac, OwnedMac) write_mac read_mac
    VerifyMacRequest(verify: VerifyMac, OwnedVerifyMac) write_verify_mac read_verify_mac
    DecapsulateRequest(decapsulate: Decapsulate, OwnedDecapsulate) write_decapsulate read_decapsulate
    DeriveKeyRequest(derive: DeriveKey, OwnedDeriveKey) write_derive read_derive
}

// --- The other requests ---------------------------------------------------------

macro_rules! about_a_new_key {
    ($($request:ident($field:ident: $what:ty))*) => {$(
        impl proto::$request {
            /// The request of this call.
            pub fn new(ctx: &Context<'_>, req: &$what) -> Result<Self> {
                Ok(proto::$request {
                    context: Some(write_context(ctx)?),
                    $field: Some(req.clone().write()?),
                })
            }

            /// What the call receives. Read it as soon as it arrives: the
            /// deadline counts from here.
            pub fn read(self) -> Result<(OwnedContext, $what)> {
                Ok((
                    read_context(self.context)?,
                    read(self.$field, stringify!($field))?,
                ))
            }
        }
    )*};
}

about_a_new_key! {
    CreateKeyRequest(create: CreateKey)
    CreateKeyPairRequest(create: CreateKey)
    ImportKeyRequest(import: ImportKey)
    UnwrapKeyRequest(unwrap: UnwrapKey)
    JoinKeyRequest(join: JoinKey)
}

impl proto::VerifyRequest {
    /// The request of this call. The data is copied into it, and the copy is
    /// erased with it.
    pub fn new(ctx: &Context<'_>, req: &Verify<'_>) -> Result<Self> {
        Ok(proto::VerifyRequest {
            context: Some(write_context(ctx)?),
            verify: Some(write_verify(req)?),
        })
    }

    /// What the call receives. Read it as soon as it arrives: the deadline
    /// counts from here.
    pub fn read(self) -> Result<(OwnedContext, OwnedVerify)> {
        Ok((read_context(self.context)?, read_verify(self.verify)?))
    }
}

impl proto::EncapsulateRequest {
    /// The request of this call.
    pub fn new(ctx: &Context<'_>, req: &Encapsulate<'_>) -> Result<Self> {
        Ok(proto::EncapsulateRequest {
            context: Some(write_context(ctx)?),
            encapsulate: Some(write_encapsulate(req)?),
        })
    }

    /// What the call receives. Read it as soon as it arrives: the deadline
    /// counts from here.
    pub fn read(self) -> Result<(OwnedContext, OwnedEncapsulate)> {
        Ok((
            read_context(self.context)?,
            read_encapsulate(self.encapsulate)?,
        ))
    }
}

impl proto::RandomRequest {
    /// The request of this call.
    pub fn new(ctx: &Context<'_>, bytes: u32) -> Result<Self> {
        Ok(proto::RandomRequest {
            context: Some(write_context(ctx)?),
            bytes: Some(bytes),
        })
    }

    /// What the call receives. Read it as soon as it arrives: the deadline
    /// counts from here.
    pub fn read(self) -> Result<(OwnedContext, u32)> {
        Ok((read_context(self.context)?, need(self.bytes, "bytes")?))
    }
}

impl proto::ListKeysRequest {
    /// The request of this call.
    pub fn new(ctx: &Context<'_>, after: Option<&Cursor>, limit: u32) -> Result<Self> {
        Ok(proto::ListKeysRequest {
            context: Some(write_context(ctx)?),
            after: after.cloned().map(Cursor::write).transpose()?,
            limit: Some(limit),
        })
    }

    /// What the call receives. Read it as soon as it arrives: the deadline
    /// counts from here.
    pub fn read(self) -> Result<(OwnedContext, Option<Cursor>, u32)> {
        Ok((
            read_context(self.context)?,
            self.after.map(Cursor::read).transpose()?,
            need(self.limit, "limit")?,
        ))
    }
}

impl proto::FindKeyRequest {
    /// The request of this call.
    pub fn new(ctx: &Context<'_>, id: &ObjectId) -> Result<Self> {
        Ok(proto::FindKeyRequest {
            context: Some(write_context(ctx)?),
            id: Some(id.0.clone()),
        })
    }

    /// What the call receives. Read it as soon as it arrives: the deadline
    /// counts from here.
    pub fn read(self) -> Result<(OwnedContext, ObjectId)> {
        Ok((read_context(self.context)?, ObjectId(need(self.id, "id")?)))
    }
}

impl proto::HealthRequest {
    /// The request of this call.
    pub fn new(deadline: Instant) -> Self {
        let remaining = deadline.saturating_duration_since(Instant::now());
        proto::HealthRequest {
            remaining_nanos: Some(remaining_nanos(remaining)),
        }
    }

    /// The deadline. Read it as soon as it arrives: it counts from here.
    pub fn read(self) -> Result<Instant> {
        deadline(self.remaining_nanos)
    }
}

// --- The greeting and the opening -----------------------------------------------

impl proto::GreetRequest {
    /// The greeting of a server that speaks the versions of the contract
    /// these messages can say: [`SPOKEN`].
    pub fn new() -> Result<Self> {
        Ok(proto::GreetRequest {
            contract: SPOKEN.to_vec().write()?,
        })
    }

    /// The versions the server speaks. The plugin gives them to
    /// [`agree`](crate::agree) with its own.
    pub fn read(self) -> Result<Vec<ContractVersion>> {
        Carried::read(self.contract)
    }
}

impl proto::GreetReply {
    /// The greeting of a plugin.
    pub fn new(info: PluginInfo) -> Result<Self> {
        Ok(proto::GreetReply {
            plugin: Some(info.write()?),
        })
    }

    /// Who the plugin is. The server gives [`PluginInfo::contract`] to
    /// [`agree`](crate::agree) with its own versions.
    pub fn read(self) -> Result<PluginInfo> {
        read(self.plugin, "plugin")
    }
}

impl proto::OpenRequest {
    /// The request of this call.
    pub fn new(config: &Config) -> Result<Self> {
        Ok(proto::OpenRequest {
            config: Some(config.clone().write()?),
        })
    }

    /// What the call receives.
    pub fn read(self) -> Result<Config> {
        read(self.config, "config")
    }
}

// --- Answers --------------------------------------------------------------------

impl proto::CapabilitiesReply {
    /// The answer of this call.
    pub fn new(capabilities: Capabilities) -> Result<Self> {
        Ok(proto::CapabilitiesReply {
            capabilities: Some(capabilities.write()?),
        })
    }

    /// What the call gives.
    pub fn read(self) -> Result<Capabilities> {
        read(self.capabilities, "capabilities")
    }
}

impl proto::HealthReply {
    /// The answer of this call.
    pub fn new(health: Health) -> Result<Self> {
        health.write()
    }

    /// What the call gives.
    pub fn read(self) -> Result<Health> {
        Carried::read(self)
    }
}

/// The answers that are a value or a [`BackendError`].
macro_rules! answers {
    ($($reply:ident($module:ident::$variant:ident: $answer:ty))*) => {$(
        impl proto::$reply {
            /// The answer of this call.
            pub fn new(answer: StdResult<$answer, BackendError>) -> Result<Self> {
                use proto::$module::Result as Said;
                let result = match answer {
                    Ok(answer) => Said::$variant(answer.write()?),
                    Err(error) => Said::Error(error.write()?),
                };
                Ok(proto::$reply { result: Some(result) })
            }

            /// What the call gives.
            pub fn read(self) -> Result<StdResult<$answer, BackendError>> {
                use proto::$module::Result as Said;
                Ok(match need(self.result, "result")? {
                    Said::$variant(answer) => Ok(Carried::read(answer)?),
                    Said::Error(error) => Err(Carried::read(error)?),
                })
            }
        }
    )*};
}

answers! {
    OpenReply(open_reply::Done: ())
    DescribeKeyReply(describe_key_reply::Facts: KeyFacts)
    DestroyKeyReply(destroy_key_reply::Destroyed: Destroyed)
    CreateKeyReply(create_key_reply::Created: Created)
    ImportKeyReply(import_key_reply::Created: Created)
    ExportKeyReply(export_key_reply::Material: Material)
    SetStateReply(set_state_reply::Done: ())
    SetAttributesReply(set_attributes_reply::Done: ())
    CryptReply(crypt_reply::Crypted: Crypted)
    CreateKeyPairReply(create_key_pair_reply::Created: Created)
    SignReply(sign_reply::Signed: Signed)
    VerifyReply(verify_reply::Verified: Verified)
    MacReply(mac_reply::Maced: Maced)
    VerifyMacReply(verify_mac_reply::Verified: Verified)
    EncapsulateReply(encapsulate_reply::Encapsulated: Encapsulated)
    DecapsulateReply(decapsulate_reply::Created: Created)
    DeriveKeyReply(derive_key_reply::Created: Created)
    JoinKeyReply(join_key_reply::Created: Created)
    WrapKeyReply(wrap_key_reply::Wrapped: Wrapped)
    UnwrapKeyReply(unwrap_key_reply::Created: Created)
    RandomReply(random_reply::Bytes: Secret<Vec<u8>>)
    ListKeysReply(list_keys_reply::Page: KeyPage)
    FindKeyReply(find_key_reply::Found: Vec<Found>)
    RefreshRefReply(refresh_ref_reply::Refreshed: Option<KeyRef>)
}
