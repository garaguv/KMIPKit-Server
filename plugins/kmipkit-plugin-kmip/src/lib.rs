//! The KMIP bridge of KMIPKit-Server: the keys live in another KMIP server,
//! and this one is its client.
//!
//! `docs/plugin-kmip.md` is for who installs it, and decision 0036 has the
//! reasons.
//!
//! | Contract | In the other server |
//! |---|---|
//! | What it can do | What its *Query* says, when the bridge opens |
//! | The reference | The *Unique Identifier* of the key; for a pair, that of its public object too, and the public key |
//! | The label | The *Name* of the key is the `ObjectId` |
//! | A key | *Create*, *Create Key Pair* or *Register*, then *Get Attributes*: what is not what was asked for is destroyed |
//! | A pair | Two objects. The contract sees one key |
//! | States | *Activate* and *Revoke*, before this server writes them in its catalogue |
//! | To destroy | *Destroy* of the public object, and then of the private one |
//! | To encrypt, and a MAC | The same operation there, in pieces too |
//! | A signature | *Sign*, and it is verified here before it is given to anybody |
//! | A secret that is shared | *Encapsulate* and *Decapsulate*, in KMIP 3.0, which has them. The rest is in 2.1 or 2.0 |
//! | A key of ML-KEM | The same requests as any, and in KMIP 3.0 those that name its algorithm, which 2.1 cannot |
//! | The number of the request in the audit | The *Client Correlation Value* |
//! | An answer that is lost | `OutcomeUnknown` if a change was asked for, and `Unavailable` if not |

mod failure;
mod keys;
mod settings;
mod talk;
mod uses;

use std::cell::Cell;
use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::client::{CallOptions, Pool};
use kmipkit_plugin::kmipkit::protocol::Identifier;
use kmipkit_plugin::kmipkit::protocol::attributes::{
    Attribute, CryptographicDomainParameters, Name, RevocationReason,
};
use kmipkit_plugin::kmipkit::protocol::operations::{
    CreateKeyPairRequest, DecapsulateRequest, DiscoverVersionsRequest, EncapsulateRequest,
    Operation as Request, ProtocolVersion, QueryRequest, QueryResponse, RngRetrieveRequest,
};
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm as Algorithm, CryptographicUsageMask as Usage, KeyFormatType, Mask as _,
    ObjectType, Operation, ProtectionStorageMask, QueryFunction, RevocationReasonCode, Tag,
};
use kmipkit_plugin::kmipkit::{Error, Secret, Version};
use kmipkit_plugin::{
    Backend, BackendError, Call, Capabilities, Config, Context, CreateKey, Created, Crypt, Crypted,
    Cursor, Decapsulate, Destroyed, Encapsulate, Encapsulated, ErrorKind, Found, Health, ImportKey,
    KeyClass, KeyFacts, KeyPage, KeyRef, KeySpec, Listing, Mac, Maced, Material, MaterialForm,
    ObjectId, Plugin, PluginInfo, Sign, Signed, StateChange, Storage, Support, Verified, Verify,
    VerifyMac, checked,
};
use kmipkit_plugin_common::ml_kem::{SETS, Set, is_there};
use kmipkit_plugin_common::signature;
use kmipkit_plugin_common::streams::Streams;

use failure::{bad, error, failure, opening, unsupported};
use keys::{Reference, Seen};
use settings::wrong;
use talk::{Asked, Talk};
use uses::{MACS, Work};

pub use settings::Settings;

/// The KMIP bridge. Its name, for the catalogue of the server, is `kmip`.
///
/// Its settings are those of [`Settings::from_json`].
#[derive(Debug, Clone, Copy, Default)]
pub struct BridgePlugin;

impl Plugin for BridgePlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("kmip", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    /// Asks the other server what it does. One that cannot be reached is
    /// `Unavailable`, and one that will not do is `BadSettings`.
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        if !self.info().contract.contains(&config.core) {
            return Err(error(
                ErrorKind::NotSupported,
                format!("the KMIP bridge does not speak contract {}", config.core),
            ));
        }
        let settings = Settings::from_json(&config.settings)?;
        // One more than the calls it takes: to know if the other server is
        // well does not wait for them.
        let pool = settings
            .builder()?
            .pool_wait(Some(settings.connect))
            .pool(settings.connections as usize + 1)
            .map_err(|failed| opening(&failed))?;
        let said = query(&pool, settings.connect).map_err(|failed| opening(&failed))?;
        let mut able = Able::of(&said, &settings)?;
        let newer = newer(&pool, &settings).map_err(|failed| opening(&failed))?;
        let newer = match newer {
            true => {
                let pool = settings.builder()?.version(Version::V3_0);
                let pool = pool.pool_wait(Some(settings.connect));
                let pool = pool.pool(settings.connections as usize);
                let pool = pool.map_err(|failed| opening(&failed))?;
                let said = query(&pool, settings.connect).map_err(|failed| opening(&failed))?;
                let kem = [Operation::Encapsulate, Operation::Decapsulate];
                let has = |one: &Operation| said.operations.iter().any(|said| *said == *one);
                able.operations.extend(kem.into_iter().filter(has));
                // Its public keys are read here, so this side needs it too.
                able.ml_kem = is_there() && kem.iter().any(has);
                Some(pool)
            }
            false => None,
        };
        let mut capabilities = Capabilities::new(
            Storage::Resident,
            // Where it is, and all that this server can say of it: how the
            // other one keeps it is for the other one.
            ProtectionStorageMask::OFF_SYSTEM,
            settings.connections,
            settings.max_message_bytes,
        );
        capabilities.labels = true;
        capabilities.listing = Listing::Full;
        capabilities.keeps = vec![Tag::State];
        capabilities.supports = able.supports();
        capabilities.oaep.clone_from(&settings.oaep);
        // KMIP has no name of a server that all its nodes share. **The text is not
        // to change**: catalogues have it, and with another their servers do not
        // start.
        let address = || format!("{}:{}", settings.host, settings.port);
        capabilities.identity = Some(settings.identity.clone().unwrap_or_else(address));
        Ok(checked(Box::new(Bridge {
            pool,
            newer,
            streams: Streams::new(settings.max_streams, settings.stream_idle),
            types: able.types,
            is_cosmian: settings.is_of("cosmian_kms"),
            capabilities,
        })))
    }
}

fn query(pool: &Pool, limit: Duration) -> Result<QueryResponse, Error> {
    let request = QueryRequest {
        query_functions: vec![
            QueryFunction::QueryOperations.into(),
            QueryFunction::QueryObjects.into(),
        ],
        object_groups: None,
    };
    let options = CallOptions::new().timeout(Some(limit));
    pool.get()?.send_with(&request, &options)
}

/// Whether the other server speaks KMIP 3.0 too. One that refuses to say so
/// does not.
fn newer(pool: &Pool, settings: &Settings) -> Result<bool, Error> {
    let newer = ProtocolVersion::from(Version::V3_0);
    let request = DiscoverVersionsRequest {
        protocol_versions: vec![newer],
    };
    let options = CallOptions::new().timeout(Some(settings.connect));
    match pool.get()?.send_with(&request, &options) {
        Ok(said) => Ok(said.protocol_versions.contains(&newer)),
        Err(Error::Server { .. }) => Ok(false),
        Err(lost) => Err(lost),
    }
}

/// What the other server says that it does.
struct Able {
    operations: Vec<Operation>,
    /// The types of object it has that are keys of the contract.
    types: Vec<ObjectType>,
    curves: bool,
    /// Whether it may have keys of ML-KEM: it speaks KMIP 3.0, which names
    /// them, and shares secrets.
    ml_kem: bool,
}

impl Able {
    fn of(said: &QueryResponse, settings: &Settings) -> Result<Able, BackendError> {
        let operations = said.operations.iter().filter_map(|known| known.known());
        let operations: Vec<Operation> = operations.collect();
        // Query Objects "SHALL list all the object types that the server
        // supports" (KMIP 2.1, section 6.1.38), and there are servers that
        // list none, this one among them. Then the operations say it: one
        // that creates keys has them. Of the other two nothing is known, so
        // the bridge does not say that it takes them.
        let implied = |of: &ObjectType| match of {
            ObjectType::SymmetricKey => operations.contains(&Operation::Create),
            ObjectType::PrivateKey => operations.contains(&Operation::CreateKeyPair),
            _ => false,
        };
        let has = |of: &ObjectType| match said.object_types.is_empty() {
            true => implied(of),
            false => said.object_types.iter().any(|said| *said == *of),
        };
        let able = Able {
            types: [
                ObjectType::SymmetricKey,
                ObjectType::PrivateKey,
                ObjectType::SecretData,
                ObjectType::OpaqueObject,
            ]
            .into_iter()
            .filter(has)
            .collect(),
            operations: operations.clone(),
            // INTEROP 2026-12-24, Utimaco ESKM 8.54.9.
            // Change:   with its profile the bridge does not say that it
            //           creates pairs on a curve. It imports them.
            // Reason:   its Create Key Pair of EC does not work, however it
            //           is asked for (E6 of the report of KMIPKit on it).
            // Standard: KMIP 2.1, section 6.1.8, and its Query says that it
            //           has the operation.
            curves: !settings.is_of("utimaco_eskm"),
            ml_kem: false,
        };
        // Without these there is no key that can be found, watched and
        // finished with.
        let needed = [
            Operation::GetAttributes,
            Operation::Locate,
            Operation::Activate,
            Operation::Revoke,
            Operation::Destroy,
        ];
        let missing = needed.iter().filter(|needed| !able.does(**needed));
        let missing: Vec<String> = missing.map(|missing| format!("{missing:?}")).collect();
        match missing.is_empty() {
            true => Ok(able),
            false => Err(wrong(format!(
                "the other server does not have, or does not let the bridge use: {}",
                missing.join(", ")
            ))),
        }
    }

    fn does(&self, operation: Operation) -> bool {
        self.operations.contains(&operation)
    }

    /// The calls to declare. It is what the server looks at before it asks:
    /// what a KMIP server does with each algorithm no *Query* says, and it
    /// refuses the rest when it comes.
    fn supports(&self) -> Vec<Support> {
        let mut supports = vec![
            Support::new(Call::ListKeys),
            Support::new(Call::FindKey),
            Support::keys(
                Call::Verify,
                KeyClass::Private,
                Some(Algorithm::Rsa.into()),
                &[],
            ),
            Support::keys(
                Call::Verify,
                KeyClass::Private,
                Some(Algorithm::Ec.into()),
                &[],
            ),
        ];
        let has = |of: ObjectType| self.types.contains(&of);
        let mut add = |call, class, algorithm: Option<Algorithm>| {
            supports.push(Support::keys(call, class, algorithm.map(Into::into), &[]));
        };
        if has(ObjectType::SymmetricKey) {
            if self.does(Operation::Create) {
                add(Call::CreateKey, KeyClass::Symmetric, None);
            }
            if self.does(Operation::Encrypt) && self.does(Operation::Decrypt) {
                add(Call::Crypt, KeyClass::Symmetric, None);
            }
            for (algorithm, _) in MACS {
                if self.does(Operation::Mac) {
                    add(Call::Mac, KeyClass::Symmetric, Some(algorithm));
                }
                if self.does(Operation::MacVerify) {
                    add(Call::VerifyMac, KeyClass::Symmetric, Some(algorithm));
                }
            }
        }
        if has(ObjectType::PrivateKey) {
            if self.does(Operation::Decrypt) {
                add(Call::Crypt, KeyClass::Private, Some(Algorithm::Rsa));
            }
            for algorithm in [Algorithm::Rsa, Algorithm::Ec] {
                let creates = algorithm == Algorithm::Rsa || self.curves;
                if self.does(Operation::CreateKeyPair) && creates {
                    add(Call::CreateKeyPair, KeyClass::Private, Some(algorithm));
                }
                if self.does(Operation::Sign) {
                    add(Call::Sign, KeyClass::Private, Some(algorithm));
                }
                // The public key is registered there to be used.
                if self.does(Operation::Encapsulate) && self.does(Operation::Register) {
                    add(Call::Encapsulate, KeyClass::Private, Some(algorithm));
                }
                if self.does(Operation::Decapsulate) {
                    add(Call::Decapsulate, KeyClass::Private, Some(algorithm));
                }
            }
        }
        if has(ObjectType::PrivateKey) && self.ml_kem {
            for (call, needed) in [
                (Call::CreateKeyPair, &[Operation::CreateKeyPair][..]),
                (Call::ImportKey, &[Operation::Register]),
                (Call::ExportKey, &[Operation::Get]),
                (
                    Call::Encapsulate,
                    &[Operation::Encapsulate, Operation::Register],
                ),
                (Call::Decapsulate, &[Operation::Decapsulate]),
            ] {
                if needed.iter().all(|needed| self.does(*needed)) {
                    for set in &SETS {
                        add(call, KeyClass::Private, Some(set.algorithm));
                    }
                }
            }
        }
        for of in &self.types {
            let (class, algorithms): (_, &[Option<Algorithm>]) = match of {
                ObjectType::SymmetricKey => (KeyClass::Symmetric, &[None]),
                ObjectType::PrivateKey => (
                    KeyClass::Private,
                    &[Some(Algorithm::Rsa), Some(Algorithm::Ec)],
                ),
                ObjectType::SecretData => (KeyClass::SecretData, &[None]),
                _ => (KeyClass::Opaque, &[None]),
            };
            for algorithm in algorithms {
                if self.does(Operation::Register) {
                    add(Call::ImportKey, class, *algorithm);
                }
                if self.does(Operation::Get) {
                    add(Call::ExportKey, class, *algorithm);
                }
            }
        }
        if self.does(Operation::RngRetrieve) {
            supports.push(Support::new(Call::Random));
        }
        supports
    }
}

struct Bridge {
    pool: Pool,
    /// The connections in KMIP 3.0, if the other server speaks it.
    newer: Option<Pool>,
    streams: Streams<Work>,
    types: Vec<ObjectType>,
    is_cosmian: bool,
    capabilities: Capabilities,
}

impl Bridge {
    /// Starts a call. After its deadline a call does nothing.
    ///
    /// shortcut: to open a connection takes `connect_seconds` at most, and
    /// not what is left of the deadline, which the library has no way to be
    /// told for one connection. The server stops waiting at its deadline.
    fn talk<'a>(&self, ctx: &'a Context<'a>) -> Result<Talk<'a>, BackendError> {
        Bridge::talk_over(&self.pool, ctx)
    }

    /// The same, in KMIP 3.0.
    fn talk_newer<'a>(&self, ctx: &'a Context<'a>) -> Result<Talk<'a>, BackendError> {
        let pool = self.newer.as_ref().ok_or_else(|| {
            let why = "the other server does not speak KMIP 3.0";
            error(ErrorKind::NotSupported, why)
        })?;
        Bridge::talk_over(pool, ctx)
    }

    /// A request that makes a key, in the version that has a name for its
    /// algorithm.
    fn make<O: Request>(
        &self,
        ctx: &Context<'_>,
        talk: &mut Talk<'_>,
        spec: &KeySpec,
        request: &O,
    ) -> Result<O::Response, BackendError> {
        if Set::named(spec.algorithm).is_none() {
            return talk.change(request);
        }
        let answer = self.talk_newer(ctx)?.change(request)?;
        talk.changed = true;
        Ok(answer)
    }

    fn talk_over<'a>(pool: &Pool, ctx: &'a Context<'a>) -> Result<Talk<'a>, BackendError> {
        if ctx.remaining().is_zero() {
            return Err(error(ErrorKind::Unavailable, "the deadline had passed"));
        }
        let client = pool.get();
        let client = client.map_err(|lost| failure(&lost, false, false, ErrorKind::Internal))?;
        Ok(Talk::new(client, ctx))
    }

    /// The answer to a call about a key. Every call about a key that is
    /// gone answers `KeyNotFound`, and a server may apply another of its
    /// rules before it looks: the one of a key that does not leave, of its
    /// state, or of who asks. So after a refusal of one of those three kinds
    /// the key is looked at, and if it is gone that is the answer.
    ///
    /// No other refusal costs a request more: a tag that does not verify is
    /// not about whether the key is there.
    fn about<T>(
        &self,
        ctx: &Context<'_>,
        key: &Reference,
        answer: Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let of_the_key = |refused: &BackendError| {
            matches!(
                refused.kind,
                ErrorKind::NotExtractable | ErrorKind::WrongState | ErrorKind::Denied
            )
        };
        if !answer.as_ref().is_err_and(of_the_key) {
            return answer;
        }
        match self.talk(ctx).map(|mut talk| talk.is_gone(&key.uid)) {
            Ok(true) => Err(error(
                ErrorKind::KeyNotFound,
                "the other server has no such key, or destroyed it",
            )),
            // It is there, or nobody could ask: what was said stands.
            _ => answer,
        }
    }

    /// Makes a key, or a pair, and looks at what was made.
    ///
    /// Not one step: KMIP asks a server for names that are unique, and not
    /// all keep to it, so the bridge looks first.
    fn create(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        asked: &Asked<'_>,
        make: impl FnOnce(&mut Talk<'_>) -> Result<Reference, BackendError>,
    ) -> Result<Created, BackendError> {
        let mut talk = self.talk(ctx)?;
        if !talk.named(id)?.is_empty() {
            return Err(error(
                ErrorKind::AlreadyExists,
                "a key of the other server has this name",
            ));
        }
        let made = make(&mut talk)?;
        let seen = talk.made(made, asked)?;
        Ok(Created::new(seen.reference.write()?, self.said(seen.facts)))
    }

    /// Makes a secret that is shared, with a request of KMIP 3.0. `field` is
    /// what an *Invalid Field* means ([`Talk::field`]).
    fn share<O: Request>(
        &self,
        ctx: &Context<'_>,
        secret: &CreateKey,
        field: ErrorKind,
        request: impl FnOnce(&mut Talk<'_>, Vec<Attribute>) -> Result<O, BackendError>,
        made: impl FnOnce(O::Response) -> String,
    ) -> Result<Created, BackendError> {
        let asked = Asked {
            spec: &secret.spec,
            extractable: secret.extractable,
        };
        self.create(ctx, &secret.id, &asked, |talk| {
            let named = attributes(&secret.id, secret.extractable, secret.usage);
            let request = request(talk, named)?;
            let mut newer = self.talk_newer(ctx)?;
            newer.field = field;
            let answer = newer.change(&request)?;
            talk.changed = true;
            Ok(Reference::of(made(answer)))
        })
    }

    /// The facts of a key, as this server can say them again.
    ///
    /// INTEROP 2026-12-24, Cosmian KMS 5.30.0.
    /// Change:   with its profile, the *Digest* it says is not passed on.
    /// Reason:   that of the AES and RSA keys it makes is not of their key
    ///           material (D33 of the report of KMIPKit on that server).
    /// Standard: KMIP 2.1, section 4.21: "calculated on the key material".
    fn said(&self, mut facts: KeyFacts) -> KeyFacts {
        if self.is_cosmian {
            facts.digests.clear();
        }
        facts
    }

    /// A private key with no algorithm is one that KMIP 2.1 has no name for: it
    /// is asked for again in 3.0. One that has its public key has it already.
    fn as_found(&self, ctx: &Context<'_>, mut seen: Seen) -> Result<Found, BackendError> {
        let spec = &seen.facts.spec;
        if spec.class == KeyClass::Private && spec.algorithm.is_none() && self.newer.is_some() {
            let again = self.talk_newer(ctx)?.whole(&seen.reference.uid)?;
            seen.facts.spec = again.map_or(seen.facts.spec, |again| again.facts.spec);
        }
        let label = seen.label();
        Ok(Found::new(
            seen.reference.write()?,
            label,
            self.said(seen.facts),
        ))
    }
}

/// The name of a key, and whether it may leave: what both ways to make one
/// say. No date is said, so the key is Pre-Active (KMIP 2.1, section 4.57).
fn attributes(id: &ObjectId, extractable: bool, usage: Usage) -> Vec<Attribute> {
    vec![
        Attribute::Name(Name::new(id.0.as_str())),
        Attribute::Extractable(extractable),
        Attribute::CryptographicUsageMask(usage),
    ]
}

/// The use of the public key for that of the private one.
fn counterpart(usage: Usage) -> Usage {
    let pairs = [
        (Usage::SIGN, Usage::VERIFY),
        (Usage::DECRYPT, Usage::ENCRYPT),
        (Usage::UNWRAP_KEY, Usage::WRAP_KEY),
        (Usage::KEY_AGREEMENT, Usage::KEY_AGREEMENT),
    ];
    let mine = pairs
        .into_iter()
        .filter(|(private, _)| usage.contains(*private));
    mine.fold(Usage::default(), |all, (_, public)| all | public)
}

fn algorithm(spec: &KeySpec) -> Result<Attribute, BackendError> {
    let algorithm = spec
        .algorithm
        .ok_or_else(|| bad("a key without an algorithm"))?;
    Ok(Attribute::CryptographicAlgorithm(algorithm))
}

impl Backend for Bridge {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn health(&self, deadline: Instant) -> Health {
        self.streams.expire();
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Health::Down("the deadline had passed".to_owned());
        }
        match query(&self.pool, left) {
            Ok(_) => Health::Ok,
            Err(failed) => Health::Down(failed.to_string()),
        }
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        let key = Reference::read(key)?;
        self.talk(ctx)?.facts(&key).map(|facts| self.said(facts))
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        let key = Reference::read(key)?;
        self.talk(ctx)?.destroy(&key)?;
        Ok(Destroyed::Now)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        if req.spec.class != KeyClass::Symmetric {
            return Err(unsupported("the bridge creates symmetric keys, and pairs"));
        }
        let mut made = attributes(&req.id, req.extractable, req.usage);
        made.push(algorithm(&req.spec)?);
        made.push(Attribute::CryptographicLength(keys::length(&req.spec)?));
        let asked = Asked {
            spec: &req.spec,
            extractable: req.extractable,
        };
        self.create(ctx, &req.id, &asked, |talk| {
            let create = talk.client.create(ObjectType::SymmetricKey);
            let mut request = create.into_request();
            request.attributes = made;
            let uid = talk.change(&request)?.unique_identifier;
            Ok(Reference::of(uid.to_string()))
        })
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        if req.spec.class != KeyClass::Private {
            return Err(bad("the request of a pair is of its private key"));
        }
        let mut common = vec![algorithm(&req.spec)?];
        // Each half of ML-KEM has its own, and the algorithm says both.
        if Set::named(req.spec.algorithm).is_none() {
            common.push(Attribute::CryptographicLength(keys::length(&req.spec)?));
        }
        // The curve is always said: a length alone has two at least.
        common.extend(req.spec.curve.map(|curve| {
            Attribute::CryptographicDomainParameters(CryptographicDomainParameters::curve(curve))
        }));
        let private = attributes(&req.id, req.extractable, req.usage);
        let public = Attribute::CryptographicUsageMask(counterpart(req.usage));
        let asked = Asked {
            spec: &req.spec,
            extractable: req.extractable,
        };
        self.create(ctx, &req.id, &asked, |talk| {
            let request = CreateKeyPairRequest {
                common_attributes: Some(common),
                private_key_attributes: Some(private),
                public_key_attributes: Some(vec![public]),
                ..Default::default()
            };
            let made = self.make(ctx, talk, &req.spec, &request)?;
            Ok(Reference {
                public_uid: Some(made.public_key_unique_identifier.to_string()),
                ..Reference::of(made.private_key_unique_identifier.to_string())
            })
        })
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        if !matches!(req.material.form, MaterialForm::Clear) {
            return Err(unsupported("the bridge takes material in the clear"));
        }
        if req.material.class != req.spec.class {
            return Err(bad("the material is not what the request says"));
        }
        let (object, public_key) = keys::object(req)?;
        let mut given = attributes(&req.id, req.extractable, req.usage);
        // INTEROP 2026-12-25, Cosmian KMS 5.30.0.
        // Change:   a symmetric key that is registered says its algorithm and
        //           its length in the attributes, besides the Key Block.
        // Reason:   it does not read those of the Key Block, and keeps an HMAC
        //           or a 3DES key as one of AES.
        // Standard: KMIP 2.1, section 6.1.43: they "MAY be omitted only if this
        //           information is encapsulated in the Key Block".
        if req.spec.class == KeyClass::Symmetric {
            given.push(algorithm(&req.spec)?);
            given.push(Attribute::CryptographicLength(keys::length(&req.spec)?));
        }
        let asked = Asked {
            spec: &req.spec,
            extractable: req.extractable,
        };
        self.create(ctx, &req.id, &asked, |talk| {
            let mut request = talk.client.register(object).into_request();
            request.attributes = given;
            let uid = self.make(ctx, talk, &req.spec, &request)?.unique_identifier;
            Ok(Reference {
                public_key,
                ..Reference::of(uid.to_string())
            })
        })
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        let key = Reference::read(key)?;
        let mut talk = self.talk(ctx)?;
        // Of any other class it is the server that has one format.
        let format = key
            .public_key
            .is_some()
            .then(|| KeyFormatType::Pkcs8.into());
        let mut request = talk.client.get(key.uid.as_str()).into_request();
        request.key_format_type = format;
        let material = match talk.ask(&request) {
            Ok(got) => keys::material(&got.object),
            // INTEROP 2026-12-24, Cosmian KMS 5.30.0.
            // Change:   with its profile, a Get that is denied is asked for
            //           again as an Export.
            // Reason:   it denies the Get of a key that is Deactivated or
            //           Compromised, and its documentation says to use
            //           Export (D17 of the report of KMIPKit on it).
            // Standard: KMIP 2.1, section 6.1.21: Get has no such rule, and
            //           this server applies its own before it asks.
            Err(denied) if self.is_cosmian && denied.kind == ErrorKind::Denied => {
                let mut request = talk.client.export(key.uid.as_str()).into_request();
                request.key_format_type = format;
                talk.ask(&request)
                    .and_then(|got| keys::material(&got.object))
            }
            Err(failed) => Err(failed),
        };
        drop(talk);
        self.about(ctx, &key, material)
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        let key = Reference::read(key)?;
        let mut talk = self.talk(ctx)?;
        let changed = match change {
            StateChange::Activate => {
                let request = talk.client.activate(key.uid.as_str()).into_request();
                talk.change(&request).map(drop)
            }
            // KMIP 2.0 and 2.1 have no operation to deactivate: a Revoke
            // whose reason is not a compromise does it (2.1, section
            // 6.1.49).
            StateChange::Deactivate => {
                let reason = RevocationReason::new(RevocationReasonCode::Unspecified);
                talk.revoke(&key.uid, reason, None)
            }
            StateChange::Revoke {
                reason,
                compromised_at,
                message,
            } => {
                let mut revocation = RevocationReason::new(*reason);
                revocation.message.clone_from(message);
                talk.revoke(&key.uid, revocation, *compromised_at)
            }
            _ => Err(error(
                ErrorKind::NotSupported,
                "the bridge does not know this change of state",
            )),
        };
        drop(talk);
        self.about(ctx, &key, changed)
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        let key = Reference::read(key)?;
        let crypted = uses::crypt(&mut self.talk(ctx)?, &self.streams, (id, &key), req);
        self.about(ctx, &key, crypted)
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        let key = Reference::read(key)?;
        let signed = uses::sign(|| self.talk(ctx), &self.streams, (id, &key), req);
        self.about(ctx, &key, signed)
    }

    /// Done here: it takes no secret.
    fn verify(&self, _ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        signature::verify(&self.streams, req)
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        let key = Reference::read(key)?;
        let maced = uses::mac(&mut self.talk(ctx)?, &self.streams, (id, &key), req);
        self.about(ctx, &key, maced)
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        let key = Reference::read(key)?;
        let verified = uses::verify_mac(&mut self.talk(ctx)?, &self.streams, (id, &key), req);
        self.about(ctx, &key, verified)
    }

    /// KMIP encapsulates with a public key that is an object of the server.
    /// This one is of somebody else, so it is one for as long as it takes, and
    /// is found by nobody: it has no name.
    ///
    /// shortcut: seven requests for a secret; keep the object of a public key
    /// between calls if somebody shares many with the same party.
    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        let (object, is_ml_kem) = keys::public_object(req.public_key)?;
        let lent = Cell::new(None);
        let data = Cell::new(Vec::new());
        let created = self.share(
            ctx,
            &req.secret,
            ErrorKind::UnsupportedParameters,
            |talk, attributes| {
                let uid = match is_ml_kem {
                    true => self.talk_newer(ctx)?.lend(object)?,
                    false => talk.lend(object)?,
                };
                lent.set(Some(uid.clone()));
                Ok(EncapsulateRequest {
                    unique_identifier: Identifier::Id(uid),
                    cryptographic_parameters: Some(req.parameters.clone()),
                    attributes: Some(attributes),
                })
            },
            |answer| {
                data.set(answer.data.to_vec());
                answer.unique_identifier.to_string()
            },
        );
        // It is no secret. If it cannot be taken back it stays there, and
        // changes nothing of what was made.
        if let Some(uid) = lent.take()
            && let Ok(mut talk) = self.talk(ctx)
        {
            let _ = talk.take_back(&uid);
        }
        Ok(Encapsulated::new(created?, data.take()))
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        let key = Reference::read(key)?;
        let created = self.share(
            ctx,
            &req.secret,
            // Of the data: the rest is as this server says it always.
            ErrorKind::CryptoFailure,
            |_, attributes| {
                Ok(DecapsulateRequest {
                    unique_identifier: Identifier::Id(key.uid.clone()),
                    cryptographic_parameters: Some(req.parameters.clone()),
                    data: req.data.to_vec().into(),
                    attributes: Some(attributes),
                })
            },
            |answer| answer.unique_identifier.to_string(),
        );
        self.about(ctx, &key, created)
    }

    /// A server may give fewer bytes than it is asked for (KMIP 2.1, section
    /// 6.1.51): it is asked again for the rest.
    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        let bytes = bytes as usize;
        let mut talk = self.talk(ctx)?;
        let (mut parts, mut got) = (Vec::new(), 0);
        while got < bytes {
            let data_length =
                i32::try_from(bytes - got).map_err(|_| unsupported("too many random bytes"))?;
            let part = talk.ask(&RngRetrieveRequest { data_length })?.data;
            if part.is_empty() || part.len() > bytes - got {
                return Err(error(
                    ErrorKind::Internal,
                    "the other server gave no random bytes, or more than it was asked for",
                ));
            }
            got += part.len();
            parts.push(part);
        }
        // Whole from the start: one that grows leaves copies behind.
        let mut random = Vec::with_capacity(bytes);
        parts.iter().for_each(|part| random.extend_from_slice(part));
        Ok(random.into())
    }

    /// The keys are shown in the order of their identifiers, and the cursor
    /// is the last one that was looked at: a key that is made or destroyed
    /// between two pages does not move the others.
    ///
    /// shortcut: each page asks for every identifier, because KMIP has no
    /// order to ask for and no cursor. It is enough for some thousands of
    /// keys; for more, keep the list between pages.
    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        let after = match after {
            None => "",
            Some(cursor) => std::str::from_utf8(&cursor.0)
                .map_err(|_| bad("not a cursor of the KMIP bridge"))?,
        };
        let mut talk = self.talk(ctx)?;
        let mut uids = Vec::new();
        for of in &self.types {
            uids.extend(talk.located(&Attribute::ObjectType((*of).into()))?);
        }
        uids.retain(|uid| uid.as_str() > after);
        uids.sort_unstable();
        uids.dedup();
        let mut keys = Vec::new();
        let mut uids = uids.into_iter().peekable();
        while let Some(uid) = uids.next() {
            let found = talk.whole(&uid).and_then(|seen| {
                let found = seen.map(|seen| self.as_found(ctx, seen));
                found.transpose()
            });
            match found {
                Ok(found) => keys.extend(found),
                // Destroyed, or gone since the Locate.
                Err(gone) if gone.kind == ErrorKind::KeyNotFound => {}
                Err(failed) => return Err(failed),
            }
            if keys.len() >= limit as usize && uids.peek().is_some() {
                return Ok(KeyPage::new(keys, Some(Cursor(uid.into_bytes()))));
            }
        }
        Ok(KeyPage::new(keys, None))
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        let named = self.talk(ctx)?.named(id)?;
        let mut found = Vec::new();
        for seen in named {
            match self.as_found(ctx, seen) {
                Ok(one) => found.push(one),
                // As in the list: gone since it was read.
                Err(gone) if gone.kind == ErrorKind::KeyNotFound => {}
                Err(failed) => return Err(failed),
            }
        }
        Ok(found)
    }
}
