//! The PKCS#11 plugin of KMIPKit-Server: the keys live in an HSM, or in what
//! speaks as one, and never leave it.
//!
//! It runs in a process of its own (`kmipkit-plugin-pkcs11`), because the
//! library of an HSM is C code of its vendor: if it falls, the server does
//! not. `docs/plugin-pkcs11.md` is for who installs it, and decision 0035
//! has the reasons.
//!
//! | Contract | In the token |
//! |---|---|
//! | What it can do | What the mechanisms of the token say, when it is opened |
//! | The reference | What kind of key it is and its size, the serial number of the token, or its label (`known_by`), and the `CKA_ID`. No slot, no handle |
//! | The label | `CKA_LABEL` is the `ObjectId`, as text. A reference with the label of another object is refused |
//! | `CKA_ID` | `KMIPKit`, a byte with the MAC the key is for, and 16 random bytes. PKCS#11 keeps neither it nor the label unique |
//! | Every key | `CKA_SENSITIVE` true and `CKA_EXTRACTABLE` false, read after it is made |
//! | A pair | A private object and a public one, with one label and one `CKA_ID`. The contract sees one key |
//! | The uses | `CKA_ENCRYPT` and the others. One with no attribute is refused |
//! | States | None: PKCS#11 has none, and the server keeps them |
//! | A signature | The plugin hashes, and the token signs the digest; or the data, if it has PSS only with the hash. To verify needs no secret: OpenSSL does it |
//! | Long data | In the token, with a session that does nothing else until it ends |
//! | A session or a login that is lost | Found again by the next call, once. A PIN that was refused is not given again |
//! | A library that is lost | Finalized and initialized, with no call in it, by a thread of the plugin (decision 0091) |

mod able;
mod crypt;
mod failure;
mod keys;
mod settings;
mod token;

use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::Instant;

use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute as Kmip, CryptographicParameters};
use kmipkit_plugin::kmipkit::spec::{CryptographicUsageMask, ProtectionStorageMask, Tag};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Call, Capabilities, Config, Context, CreateKey,
    Created, Crypt, Crypted, Cursor, Destroyed, ErrorKind, Found, Health, ImportKey, KeyClass,
    KeyFacts, KeyPage, KeyRef, KeySpec, Listing, LoadedLibrary, Mac, Maced, MaterialForm, ObjectId,
    Plugin, PluginInfo, RequestId, Sign, Signed, Step, Storage, StreamRef, ToSign, Verified,
    Verify, VerifyMac, checked,
};
use kmipkit_plugin_common::signature::{
    self as signatures, Hashed, Hashing, Input, Plan, applied_to_a_mac,
};
use kmipkit_plugin_common::streams::{Streams, other_use};

use able::{Able, MACS};
use failure::{bad, change, error, read, unsupported};
use keys::{Kind, Reference, Seen, Template};
use token::{Refused, Token, Turn, fingerprint, in_time, logged_in, watch};

pub use settings::{KnownBy, Pin, Settings};

/// The PKCS#11 plugin. Its name, for the catalogue of the server, is
/// `pkcs11`.
///
/// Its settings are those of [`Settings::from_json`]. A PIN that a token
/// refused is not given to it again by the same value of this type, however
/// many times it is opened.
#[derive(Debug, Default)]
pub struct Pkcs11Plugin {
    refused: Arc<Refused>,
}

impl Plugin for Pkcs11Plugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("pkcs11", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        if !self.info().contract.contains(&config.core) {
            return Err(error(
                ErrorKind::NotSupported,
                format!("the PKCS#11 plugin does not speak contract {}", config.core),
            ));
        }
        let mut settings = Settings::from_json(&config.settings)?;
        settings.library = settings::library(&settings.library)?;
        let loaded = LoadedLibrary {
            path: settings.library.display().to_string(),
            sha256: fingerprint(&settings.library)?,
        };
        let streams = Arc::new(Streams::new(settings.max_streams, settings.stream_idle));
        // The token does not keep the long data alive: the backend does.
        let kept = Arc::downgrade(&streams);
        let lost = move || {
            if let Some(streams) = kept.upgrade() {
                streams.clear();
            }
        };
        // Until the library has said all that is asked of it here. Of what is
        // dropped if this fails, it is the last.
        let watched = watch(settings.restart_limit)?;
        let token = Token::open(&settings, Arc::clone(&self.refused), Box::new(lost))?;
        let token = Arc::new(token);
        let slot = token.slot();
        let about = token.library().get_token_info(slot).map_err(read)?;
        let able = Able::ask(token.library(), slot, about.rng())?;
        let hardware = token.library().get_slot_info(slot).map_err(read)?;
        drop(watched);
        let protection = match hardware.hardware_slot() {
            true => ProtectionStorageMask::HARDWARE,
            false => ProtectionStorageMask::SOFTWARE,
        };
        let at_once = match token.one_at_a_time() {
            true => 1,
            false => settings.sessions,
        };
        let mut capabilities = Capabilities::new(
            Storage::Resident,
            protection,
            at_once,
            settings.max_message_bytes,
        );
        capabilities.labels = true;
        capabilities.listing = Listing::Full;
        if settings.change_uses {
            capabilities.keeps = vec![Tag::CryptographicUsageMask];
        }
        capabilities.supports = able.supports(settings.import);
        capabilities.loaded = vec![loaded];
        capabilities.oaep.clone_from(&settings.oaep);
        // **The two texts are not to change**: catalogues have them, and with
        // others their servers do not start.
        capabilities.identity = settings.identity.or_else(|| {
            Some(match settings.known_by {
                KnownBy::Serial => {
                    format!("the token with the serial number {}", about.serial_number())
                }
                KnownBy::Label => format!("the token with the label {}", about.label()),
            })
        });
        Ok(checked(Box::new(Pkcs11Backend {
            streams,
            token,
            able,
            import: settings.import,
            other_keys: settings.other_keys,
            unknown_history: settings.accept_unknown_key_history,
            capabilities,
            closing: None,
        })))
    }
}

/// What is done with long data.
enum Work {
    Crypt(crypt::Work),
    /// Signed, or its signature verified: hashed here, with no session.
    Hash(Hashing),
    /// Signed by a token that hashes it too.
    Sign(Session),
    /// With the bytes the MAC has.
    Mac(Session, usize),
    VerifyMac(Session, usize),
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

struct Pkcs11Backend {
    // Before the token: its sessions are closed first. The token forgets
    // them all when it loses its own.
    streams: Arc<Streams<Work>>,
    token: Arc<Token>,
    able: Able,
    import: bool,
    other_keys: bool,
    unknown_history: bool,
    capabilities: Capabilities,
    /// While it closes. The last: what is above has ended the library.
    closing: Option<Sender<()>>,
}

impl Drop for Pkcs11Backend {
    fn drop(&mut self) {
        self.closing = self.token.close();
    }
}

/// The objects a search finds.
///
/// To a session that is not logged in a token hides its private objects, and
/// says nothing of it. So who finds nothing asks if it still is.
///
/// A search asks nothing that a token could refuse. So whatever it answers, it
/// may answer another thing later: `Internal` would be the last word of the
/// token for the journal, which gives up the key it was looking for.
fn search(session: &Session, template: &[Attribute]) -> Result<Vec<ObjectHandle>, BackendError> {
    let found = session.find_objects(template).map_err(read);
    let found = found.and_then(|found| match found.is_empty() {
        true => logged_in(session).map(|()| found),
        false => Ok(found),
    });
    found.map_err(|failed| match failed.kind {
        ErrorKind::Internal => error(ErrorKind::Unavailable, failed.detail),
        _ => failed,
    })
}

/// The handle a key has in this session, where it is looked for in every
/// call: a handle is good while the session is.
fn handle(
    session: &Session,
    reference: &Reference,
    id: &ObjectId,
) -> Result<ObjectHandle, BackendError> {
    match search(session, &reference.search(id))?.as_slice() {
        [one] => Ok(*one),
        [] if search(session, &reference.search_any())?.is_empty() => Err(error(
            ErrorKind::KeyNotFound,
            "the token has no key with this CKA_ID",
        )),
        [] => Err(error(
            ErrorKind::Denied,
            "the label of the key in the token is not the identifier of this object",
        )),
        // Nothing in PKCS#11 keeps a CKA_ID or a label unique.
        more => Err(error(
            ErrorKind::Internal,
            format!(
                "{} keys of the token have this CKA_ID and this label",
                more.len()
            ),
        )),
    }
}

/// The keys a search finds, each as the contract sees it.
///
/// One that cannot be read is not left out: it was destroyed since the
/// search, or the login ended and every key looks so. Who asks again learns
/// which, and the journal undoes a creation by what it finds here.
fn seen(session: &Session, template: &[Attribute]) -> Result<Vec<Seen>, BackendError> {
    let mut keys = Vec::new();
    for handle in search(session, template)? {
        keys.extend(keys::see(session, handle)?);
    }
    Ok(keys)
}

/// Every key with this label, of either class.
///
/// And what is left of a pair whose private object is gone: its public
/// object, as the key it was of. A creation or a destruction that was cut
/// between the two leaves it, and who destroys what is found here, as the
/// journal does, takes it away (decision 0050).
fn labelled(session: &Session, id: &ObjectId) -> Result<Vec<Seen>, BackendError> {
    let of = |class| {
        [
            Attribute::Class(class),
            Attribute::Token(true),
            Attribute::Label(id.0.clone().into_bytes()),
        ]
    };
    let mut keys = Vec::new();
    for class in [ObjectClass::SECRET_KEY, ObjectClass::PRIVATE_KEY] {
        keys.extend(seen(session, &of(class))?);
    }
    for public in search(session, &of(ObjectClass::PUBLIC_KEY))? {
        let left = keys::left(session, public)?;
        let whole = |left: &Seen| keys.iter().any(|key| key.reference == left.reference);
        keys.extend(left.filter(|left| !whole(left)));
    }
    Ok(keys)
}

/// Undoes what a creation left, after `failed`. If it cannot, nobody knows
/// what the token has. Each object is tried, the key first, whatever
/// happened to the one before: the journal finds by its label what stays.
fn undo(session: &Session, objects: &[ObjectHandle], failed: BackendError) -> BackendError {
    let destroyed = objects.iter().map(|object| session.destroy_object(*object));
    match destroyed.filter_map(Result::err).last() {
        None => failed,
        Some(stays) => {
            let detail = format!("{}, and it was not undone: {}", failed.detail, read(stays));
            error(ErrorKind::OutcomeUnknown, detail)
        }
    }
}

/// The place of a key in a list: of its class, its type, its `CKA_ID` and
/// its label, which are what the plugin looks for a key by. It is a hash
/// because a label may be longer
/// than a cursor. `None`: destroyed since the search, which a token with
/// many keys cannot be asked again for; but not if the login ended, when
/// every key looks so. Or not one the plugin made, if `others` are not
/// wanted, or if the token does not say whether it ever could leave: those are
/// counted in `untold`.
fn place(
    session: &Session,
    class: usize,
    handle: ObjectHandle,
    others: bool,
    untold: &mut u32,
) -> Result<Option<[u8; 32]>, BackendError> {
    use cryptoki::object::AttributeType as T;
    let history = [T::AlwaysSensitive, T::NeverExtractable];
    let asked = [&[T::KeyType, T::Id, T::Label], &history[..]].concat();
    let said = match session.get_attributes(handle, &asked) {
        Ok(said) => said,
        Err(Error::Pkcs11(RvError::ObjectHandleInvalid, _)) => {
            return logged_in(session).map(|()| None);
        }
        Err(failed) => return Err(read(failed)),
    };
    let ours = |it: &Attribute| matches!(it, Attribute::Id(id) if keys::is_ours(id));
    if !said.iter().any(ours) {
        let told = |kind| said.iter().any(|it| it.attribute_type() == kind);
        let told = history.into_iter().all(told);
        *untold += u32::from(others && !told);
        if !others || !told {
            return Ok(None);
        }
    }
    Ok(Some(placed(class, &said)))
}

/// The hash of what was read of a key for its place. Each part says what it
/// is: a `CKA_ID` is not read as a label, in a key that has only one.
///
/// shortcut: two keys with one class, type, `CKA_ID` and label have one
/// place, and at the edge of a page the second is not listed. The plugin
/// uses neither (`handle`); to list both, the cursor needs how many of a
/// place were given.
fn placed(class: usize, said: &[Attribute]) -> [u8; 32] {
    let mut bytes = vec![class as u8];
    for attribute in said {
        let (part, value) = match attribute {
            Attribute::KeyType(kind) => (1, kind.to_be_bytes().to_vec()),
            Attribute::Id(value) => (2, value.clone()),
            Attribute::Label(value) => (3, value.clone()),
            _ => continue,
        };
        bytes.push(part);
        bytes.extend(value.len().to_be_bytes());
        bytes.extend(value);
    }
    openssl::sha::sha256(&bytes)
}

impl Pkcs11Backend {
    /// Every call starts here.
    fn enter(&self, ctx: &Context<'_>) -> Result<Turn<'_>, BackendError> {
        let turn = self.token.turn()?;
        in_time(ctx)?;
        Ok(turn)
    }

    fn reference(&self, key: &KeyRef) -> Result<Reference, BackendError> {
        Reference::read(key, &self.token.known)
    }

    fn random_with(&self, session: &Session, bytes: u32) -> Result<Vec<u8>, BackendError> {
        if self.able.random {
            return session.generate_random_vec(bytes).map_err(read);
        }
        let mut random = vec![0; bytes as usize];
        openssl::rand::rand_bytes(&mut random)
            .map_err(|_| error(ErrorKind::Internal, "OpenSSL gave no random bytes"))?;
        Ok(random)
    }

    /// The IV of a request that has none and needs it.
    fn iv(&self, session: &Session, plan: &crypt::Plan) -> Result<Option<Vec<u8>>, BackendError> {
        let bytes = plan.chooses();
        bytes
            .map(|bytes| self.random_with(session, bytes))
            .transpose()
    }

    /// Makes a key, or a pair, and looks at what was made.
    ///
    /// Not one step: PKCS#11 does not keep a label unique, so the plugin
    /// looks first. `make` gives the handles of what it made, the key first.
    fn create(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        spec: &KeySpec,
        usage: CryptographicUsageMask,
        call: Call,
        make: impl FnOnce(&Session, Template, Vec<Attribute>) -> Result<Vec<ObjectHandle>, BackendError>,
    ) -> Result<Created, BackendError> {
        let kind = Kind::of(spec)
            .filter(|_| able::declared(&self.capabilities.supports, call, spec))
            .ok_or_else(|| unsupported(format!("the plugin keeps no key like {spec:?}")))?;
        // The token made the key: it never was anywhere else.
        let made = call != Call::ImportKey;
        // Before the token is asked for anything.
        keys::usage_template(kind.class(), usage)?;
        self.token.with(ctx, |session| {
            if !labelled(session, id)?.is_empty() {
                return Err(error(
                    ErrorKind::AlreadyExists,
                    "a key of the token has this label",
                ));
            }
            let random = self.random_with(session, keys::RANDOM as u32)?;
            let cka_id = keys::new_id(spec, &random);
            let template = Template(keys::staying(kind, spec, id, &cka_id, usage)?);
            in_time(ctx)?;
            let objects = make(session, template, keys::public(id, &cka_id))?;
            // The key is there: a failure from here on is not "nothing
            // changed" unless it is undone.
            let look = || {
                keys::stays(session, objects[0], made, self.unknown_history)?;
                keys::see(session, objects[0])?
                    .filter(|key| key.facts.spec == *spec)
                    // Of a pair the contract promises the public key.
                    .filter(|key| {
                        kind.class() != ObjectClass::PRIVATE_KEY || key.facts.public_key.is_some()
                    })
                    .filter(|key| keys::does(&key.facts, usage))
                    .ok_or_else(|| {
                        unsupported("the token does not say of the key it made that it is the one")
                    })
            };
            let key = look().map_err(|failed| undo(session, &objects, failed))?;
            Ok(Created::new(
                key.reference.write(&self.token.known),
                key.facts,
            ))
        })
    }

    fn as_found(&self, key: Seen) -> Found {
        let reference = key.reference.write(&self.token.known);
        Found::new(reference, key.label, key.facts)
    }

    /// The mechanism of a MAC of the parameters, and the bytes of the MAC.
    fn mac_of(
        parameters: &CryptographicParameters,
    ) -> Result<(Mechanism<'static>, usize), BackendError> {
        applied_to_a_mac(parameters)?;
        let named = parameters.cryptographic_algorithm;
        let known = MACS.iter().find(|(mac, ..)| named == Some((*mac).into()));
        let no = || unsupported("the plugin asks a token for HMAC with SHA-2");
        let (_, mechanism, bytes) = known.ok_or_else(no)?;
        let mechanism = match *mechanism {
            MechanismType::SHA224_HMAC => Mechanism::Sha224Hmac,
            MechanismType::SHA256_HMAC => Mechanism::Sha256Hmac,
            MechanismType::SHA384_HMAC => Mechanism::Sha384Hmac,
            MechanismType::SHA512_HMAC => Mechanism::Sha512Hmac,
            _ => return Err(no()),
        };
        Ok((mechanism, *bytes as usize))
    }

    /// Gives the token what is MACed. `verifies`: to compare it with the MAC
    /// of `end`, and not to make it. `end` is given the bytes a MAC has.
    fn macced<T>(
        &self,
        ctx: &Context<'_>,
        (id, key): (&ObjectId, &KeyRef),
        (step, parameters, data): (&Step, &CryptographicParameters, &[u8]),
        verifies: bool,
        end: impl FnOnce(&Session, usize) -> Result<T, Error>,
    ) -> Result<MacStep<T>, BackendError> {
        let _turn = self.enter(ctx)?;
        let reference = self.reference(key)?;
        if reference.kind != Kind::Secret {
            // KMIP lets a key of a cipher make an HMAC; a token does not.
            return Err(unsupported("a token makes a MAC with a key made for one"));
        }
        let of = id.0.as_bytes();
        let (name, session, bytes) = match step {
            Step::Whole | Step::Begin => {
                let (mechanism, bytes) = Self::mac_of(parameters)?;
                // The token holds the key to it too, if it can.
                let mac = keys::mac_in(&reference.id).map(Into::into);
                if mac.is_some() && mac != parameters.cryptographic_algorithm {
                    return Err(unsupported("the key is for another MAC"));
                }
                let session = self.token.session(ctx)?;
                let handle = handle(&session, &reference, id)?;
                match verifies {
                    true => session.verify_init(&mechanism, handle),
                    false => session.sign_init(&mechanism, handle),
                }
                .map_err(read)?;
                (None, session, bytes)
            }
            Step::Continue(stream) | Step::Finish(stream) => {
                let (name, work) = self.streams.take(stream, of)?;
                match (work, verifies) {
                    (Work::Mac(session, bytes), false)
                    | (Work::VerifyMac(session, bytes), true) => (Some(name), session, bytes),
                    _ => return Err(other_use()),
                }
            }
        };
        // A call with no data is not made: there are libraries that take it
        // for an error. If this fails the session is closed, and what was
        // half way in it goes with it.
        if !data.is_empty() {
            match verifies {
                true => session.verify_update(data),
                false => session.sign_update(data),
            }
            .map_err(read)?;
        }
        if matches!(step, Step::Whole | Step::Finish(_)) {
            let answer = end(&session, bytes).map_err(read)?;
            self.token.give_back(session);
            return Ok(MacStep::All(answer));
        }
        let work = match verifies {
            true => Work::VerifyMac(session, bytes),
            false => Work::Mac(session, bytes),
        };
        self.streams.put(name, of, work).map(MacStep::More)
    }
}

/// How far a piece of what is MACed takes it.
enum MacStep<T> {
    More(StreamRef),
    All(T),
}

impl Backend for Pkcs11Backend {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    /// Asks the library for the token, and finds it again if it was lost. A
    /// call into the library cannot be cut: the deadline is looked at
    /// before, and not during.
    fn health(&self, deadline: Instant) -> Health {
        let _turn = match self.token.turn() {
            Ok(turn) => turn,
            Err(lost) => return Health::Down(lost.detail),
        };
        // A session that waits for a piece that does not come is not kept
        // until another piece does.
        self.streams.expire();
        self.token
            .health(&Context::new(RequestId([0; 16]), deadline))
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        let _turn = self.enter(ctx)?;
        let reference = self.reference(key)?;
        self.token.with(ctx, |session| {
            let handle = handle(session, &reference, id)?;
            let key = keys::see(session, handle)?;
            key.map(|key| key.facts).ok_or_else(|| {
                let why = "the object of the token is not a key the plugin knows";
                error(ErrorKind::Internal, why)
            })
        })
    }

    /// The private object goes first: after it the key is gone, whatever
    /// happens to the public one. A repeat takes away what was left, and so
    /// does one with the reference `find_key` gives for a public object that
    /// was left alone.
    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        let _turn = self.enter(ctx)?;
        let reference = self.reference(key)?;
        self.token.with(ctx, |session| {
            match handle(session, &reference, id) {
                Ok(handle) => {
                    in_time(ctx)?;
                    session.destroy_object(handle).map_err(change)?;
                }
                // Gone already: a repeat is not an error.
                Err(gone) if gone.kind == ErrorKind::KeyNotFound => {}
                Err(other) => return Err(other),
            }
            if reference.kind.class() == ObjectClass::PRIVATE_KEY {
                let left = |failed: BackendError| {
                    let detail = format!("the public object of the pair: {}", failed.detail);
                    error(ErrorKind::OutcomeUnknown, detail)
                };
                let search = reference.search_public(id);
                for public in session.find_objects(&search).map_err(read).map_err(left)? {
                    session.destroy_object(public).map_err(read).map_err(left)?;
                }
            }
            Ok(Destroyed::Now)
        })
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let _turn = self.enter(ctx)?;
        let (kind, mechanism, sized) = match Kind::of(&req.spec) {
            Some(kind @ Kind::Aes) => (kind, Mechanism::AesKeyGen, true),
            Some(kind @ Kind::Des3) => (kind, Mechanism::Des3KeyGen, false),
            Some(kind @ Kind::Secret) => (kind, Mechanism::GenericSecretKeyGen, true),
            _ => {
                let why = format!("the plugin makes no key like {:?}", req.spec);
                return Err(unsupported(why));
            }
        };
        let bytes = req.spec.length_bits as usize / 8;
        let make = |session: &Session, mut template: Template, _| {
            if sized {
                let bytes = bytes.try_into().map_err(read)?;
                template.0.push(Attribute::ValueLen(bytes));
            }
            let templates = [&mut template.0, &mut Vec::new()];
            let made = keys::make(kind, templates, |template, _| {
                session.generate_key(&mechanism, template)
            });
            Ok(vec![made?])
        };
        self.create(ctx, &req.id, &req.spec, req.usage, Call::CreateKey, make)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let _turn = self.enter(ctx)?;
        if req.spec.class != KeyClass::Private {
            return Err(bad("the request of a pair is of its private key"));
        }
        let (kind, mechanism) = match req.spec.curve {
            None => (Kind::Rsa, Mechanism::RsaPkcsKeyPairGen),
            Some(_) => (Kind::Ec, Mechanism::EccKeyPairGen),
        };
        let pair = keys::pair_of(&req.spec)?;
        let make = |session: &Session, mut private: Template, mut public: Vec<Attribute>| {
            public.extend(pair);
            let templates = [&mut public, &mut private.0];
            let (public, private) = keys::make(kind, templates, |public, private| {
                session.generate_key_pair(&mechanism, public, private)
            })?;
            Ok(vec![private, public])
        };
        self.create(
            ctx,
            &req.id,
            &req.spec,
            req.usage,
            Call::CreateKeyPair,
            make,
        )
    }

    /// A key that comes from outside is held as any other from here on, and
    /// nothing undoes where it was before: the settings must allow it.
    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        let _turn = self.enter(ctx)?;
        let (spec, material) = (&req.spec, &req.material);
        if !self.import {
            return Err(error(
                ErrorKind::NotSupported,
                "the settings of the plugin do not allow a key to be imported",
            ));
        }
        if !matches!(material.form, MaterialForm::Clear) {
            return Err(unsupported("the plugin takes material in the clear"));
        }
        let kind = Kind::of(spec)
            .ok_or_else(|| unsupported(format!("the plugin keeps no key like {spec:?}")))?;
        if material.class != spec.class {
            return Err(bad("the material is not what the request says"));
        }
        let (mut secret, public_part) = match kind {
            Kind::Rsa | Kind::Ec => {
                let (private, public) = keys::private_material(&material.bytes, spec)?;
                (private, Some(public))
            }
            Kind::Aes | Kind::Des3 | Kind::Secret => {
                let bytes = match kind {
                    Kind::Des3 => 24,
                    _ => spec.length_bits as usize / 8,
                };
                if material.bytes.len() != bytes {
                    return Err(bad("the material is not what the request says"));
                }
                (keys::secret_material(kind, &material.bytes), None)
            }
        };
        let make = |session: &Session, mut template: Template, mut public: Vec<Attribute>| {
            // What has the material is made once, whole.
            let mut whole = Vec::with_capacity(secret.0.len() + template.0.len());
            whole.append(&mut secret.0);
            whole.append(&mut template.0);
            let mut whole = Template(whole);
            let object = |template: &mut Vec<Attribute>| {
                keys::make(kind, [template, &mut Vec::new()], |template, _| {
                    session.create_object(template)
                })
            };
            let key = object(&mut whole.0)?;
            let Some(part) = public_part else {
                return Ok(vec![key]);
            };
            public.extend(part);
            match object(&mut public) {
                Ok(public) => Ok(vec![key, public]),
                Err(failed) => Err(undo(session, &[key], failed)),
            }
        };
        self.create(ctx, &req.id, spec, req.usage, Call::ImportKey, make)
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change_: &AttributeChange,
    ) -> Result<(), BackendError> {
        let _turn = self.enter(ctx)?;
        let reference = self.reference(key)?;
        if !change_.delete.is_empty() {
            return Err(error(
                ErrorKind::Denied,
                "a key of a token always has its uses",
            ));
        }
        let [Kmip::CryptographicUsageMask(mask)] = change_.set.as_slice() else {
            return Err(unsupported(
                "a token keeps the uses of a key, and nothing else of KMIP",
            ));
        };
        let uses = keys::usage_template(reference.kind.class(), *mask)?;
        self.token.with(ctx, |session| {
            let handle = handle(session, &reference, id)?;
            // Only what changes: a token that lets a use be taken away and
            // not given may refuse to write one the key already has.
            let kinds: Vec<_> = uses.iter().map(Attribute::attribute_type).collect();
            let has = session.get_attributes(handle, &kinds).map_err(read)?;
            let new = |it: &&Attribute| !has.contains(it);
            let changes: Vec<_> = uses.iter().filter(new).cloned().collect();
            in_time(ctx)?;
            if changes.is_empty() {
                return Ok(());
            }
            session.update_attributes(handle, &changes).map_err(change)
        })
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        let _turn = self.enter(ctx)?;
        let reference = self.reference(key)?;
        let of = id.0.as_bytes();
        match &req.step {
            Step::Whole if reference.kind == Kind::Rsa => self.token.with(ctx, |session| {
                crypt::oaep(session, handle(session, &reference, id)?, req)
            }),
            Step::Whole => {
                let plan = crypt::Plan::of(reference.kind, &self.able, req)?;
                self.token.with(ctx, |session| {
                    let handle = handle(session, &reference, id)?;
                    let iv = self.iv(session, &plan)?;
                    plan.whole(session, handle, req, iv)
                })
            }
            Step::Begin => {
                let plan = crypt::Plan::of(reference.kind, &self.able, req)?;
                let session = self.token.session(ctx)?;
                let handle = handle(&session, &reference, id)?;
                let iv = self.iv(&session, &plan)?;
                let (work, mut crypted) = plan.begin(session, handle, req, iv)?;
                crypted.stream = Some(self.streams.put(None, of, Work::Crypt(work))?);
                Ok(crypted)
            }
            Step::Continue(stream) | Step::Finish(stream) => {
                let (name, work) = self.streams.take(stream, of)?;
                let Work::Crypt(work) = work else {
                    return Err(other_use());
                };
                work.goes_on(req)?;
                if matches!(req.step, Step::Finish(_)) {
                    let crypted = work.end(req)?;
                    self.token.give_back(work.session);
                    return Ok(crypted);
                }
                let mut crypted = work.piece(req)?;
                crypted.stream = Some(self.streams.put(Some(name), of, Work::Crypt(work))?);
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
        let _turn = self.enter(ctx)?;
        let reference = self.reference(key)?;
        let spec = reference
            .signs()
            .ok_or_else(|| unsupported("the plugin signs with a private key"))?;
        let of = id.0.as_bytes();
        let plan = Plan::of(&spec, req.parameters, true)?;
        // The data goes to the token, if it signs no digest. Long data goes on
        // as it began.
        let begun = match &req.step {
            Step::Whole | Step::Begin => match crypt::signs_data(&reference, &self.able, &plan)? {
                Some(_) if matches!(req.input, ToSign::Digest(_)) => {
                    return Err(unsupported(
                        "the token signs so only what it hashes itself: the data, and not a digest",
                    ));
                }
                Some(mechanism) => {
                    let session = self.token.session(ctx)?;
                    let handle = handle(&session, &reference, id)?;
                    session.sign_init(&mechanism, handle).map_err(read)?;
                    Some((None, session))
                }
                None => None,
            },
            Step::Continue(stream) | Step::Finish(stream) => match self.streams.take(stream, of)? {
                (name, Work::Sign(session)) => Some((Some(name), session)),
                (name, work) => {
                    self.streams.put(Some(name), of, work)?;
                    None
                }
            },
        };
        if let Some((name, session)) = begun {
            let data = req.input.bytes();
            if !data.is_empty() {
                session.sign_update(data).map_err(read)?;
            }
            if matches!(req.step, Step::Whole | Step::Finish(_)) {
                let signature = session.sign_final().map_err(read)?;
                self.token.give_back(session);
                return Ok(Signed::new(signature));
            }
            let work = Work::Sign(session);
            return self.streams.put(name, of, work).map(Signed::more);
        }
        let hashed = signatures::hashed(
            &self.streams,
            &Input {
                of,
                signs: true,
                step: &req.step,
                input: req.input,
                plan,
            },
        )?;
        let (plan, digest) = match hashed {
            Hashed::More(stream) => return Ok(Signed::more(stream)),
            Hashed::All(plan, digest) => (plan, digest),
        };
        self.token.with(ctx, |session| {
            let handle = handle(session, &reference, id)?;
            crypt::sign(session, handle, &reference, &self.able, &plan, &digest).map(Signed::new)
        })
    }

    /// It needs no secret and no token: the public key comes with it.
    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        let _turn = self.enter(ctx)?;
        signatures::verify(&self.streams, req)
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        let request = (&req.step, req.parameters, req.data);
        match self.macced(ctx, (id, key), request, false, |session, _| {
            session.sign_final()
        })? {
            MacStep::More(stream) => Ok(Maced::more(stream)),
            MacStep::All(mac) => Ok(Maced::new(mac)),
        }
    }

    /// The token compares, and never says the right one.
    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        // `checked` has seen that it is there with the last piece.
        let given = req.mac.unwrap_or_default();
        let request = (&req.step, req.parameters, req.data);
        let compare = |session: &Session, bytes| match session.verify_final(given) {
            // Its length is not left to the token.
            Ok(()) => Ok(given.len() == bytes),
            Err(Error::Pkcs11(RvError::SignatureInvalid | RvError::SignatureLenRange, _)) => {
                Ok(false)
            }
            Err(failed) => Err(failed),
        };
        match self.macced(ctx, (id, key), request, true, compare)? {
            MacStep::More(stream) => Ok(Verified::more(stream)),
            MacStep::All(valid) => Ok(Verified::new(valid)),
        }
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        let _turn = self.enter(ctx)?;
        self.token.with(ctx, |session| {
            self.random_with(session, bytes).map(Secret::new)
        })
    }

    /// Every key of the token the plugin knows, whoever put it there. The
    /// cursor is the place of the last one of the page before.
    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        let _turn = self.enter(ctx)?;
        self.token.with(ctx, |session| {
            // shortcut: every page asks the place of every key of the token;
            // one with many thousands needs the places kept between pages.
            let mut places = Vec::new();
            let mut untold = 0;
            let classes = [ObjectClass::SECRET_KEY, ObjectClass::PRIVATE_KEY];
            for (number, class) in classes.into_iter().enumerate() {
                let template = [Attribute::Class(class), Attribute::Token(true)];
                for handle in search(session, &template)? {
                    in_time(ctx)?;
                    if let Some(place) =
                        place(session, number, handle, self.other_keys, &mut untold)?
                    {
                        places.push((place, handle));
                    }
                }
            }
            if untold > 0 {
                log::warn!(
                    "{untold} keys of the token are not in the list: the plugin did not make \
                     them, and the token does not say whether they ever could leave it"
                );
            }
            places.sort_by_key(|(place, _)| *place);
            places.retain(|(place, _)| after.is_none_or(|after| place[..] > after.0[..]));
            let more = places.len() > limit as usize;
            places.truncate(limit as usize);
            let next = places.last().filter(|_| more);
            let next = next.map(|(place, _)| Cursor(place.to_vec()));
            let mut keys = Vec::new();
            for (_, handle) in places {
                in_time(ctx)?;
                let key = keys::see(session, handle)?;
                keys.extend(key.map(|key| self.as_found(key)));
            }
            Ok(KeyPage::new(keys, next))
        })
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        let _turn = self.enter(ctx)?;
        self.token.with(ctx, |session| {
            let keys = labelled(session, id)?;
            Ok(keys.into_iter().map(|key| self.as_found(key)).collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use cryptoki::object::KeyType;

    use super::*;

    #[test]
    fn two_keys_the_plugin_tells_apart_have_two_places_in_a_list() {
        let same = || b"same".to_vec();
        let (aes, des3) = (KeyType::AES, KeyType::DES3);
        let whole = |kind| {
            [
                Attribute::KeyType(kind),
                Attribute::Id(same()),
                Attribute::Label(same()),
            ]
        };
        assert_eq!(placed(0, &whole(aes)), placed(0, &whole(aes)));
        assert_ne!(placed(0, &whole(aes)), placed(0, &whole(des3)));
        assert_ne!(placed(0, &whole(aes)), placed(1, &whole(aes)));
        // One has only a `CKA_ID`, and the other only a label that is equal.
        let named = [Attribute::KeyType(aes), Attribute::Id(same())];
        let labelled = [Attribute::KeyType(aes), Attribute::Label(same())];
        assert_ne!(placed(0, &named), placed(0, &labelled));
    }
}
