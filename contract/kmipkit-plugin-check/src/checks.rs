//! The checks, and what they share. Those of the endurance part are in
//! [`endurance`], that of the wrapped keys in [`wrapped`], and the MACs of a block cipher in
//! [`cipher_macs`].

use std::sync::Barrier;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, Enumeration, HashingAlgorithm,
    KemAlgorithm, KeyFormatType, Mask, MaskGenerator, PaddingMethod, ProtectionStorageMask,
    RecommendedCurve, RevocationReasonCode, State, Tag,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Call, Capabilities, Config, Context, CreateKey,
    Created, Crypt, Cursor, Decapsulate, DeriveKey, DeriveMethod, DestroyKind, Destroyed,
    Direction, Encapsulate, ErrorKind, Feature, Found, Health, ImportKey, JoinKey, KeyClass,
    KeyFacts, KeyPart, KeyRef, KeySpec, Listing, Mac, Material, Oaep, ObjectId, Plugin, RequestId,
    Sign, StateChange, Step, Storage, StreamRef, ToSign, UnwrapKey, UnwrapWith, Verify, VerifyMac,
    WrapKey, WrapWith, is_the_way,
};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::hash::{MessageDigest, hash};
use openssl::md::{Md, MdRef};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sha::sha256;
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};

use crate::watch::Watched;
use crate::{Library, Options, ml_kem};

/// How long the checker gives a call.
const PATIENCE: Duration = Duration::from_secs(30);
/// "At once", for a call that arrives after its deadline.
const AT_ONCE: Duration = Duration::from_secs(1);
/// The most calls the checker makes at the same time.
const MOST_CALLERS: u32 = 64;
/// A request larger than this is not made to see it refused.
const LARGEST_TRIED: u32 = 64 * 1024 * 1024;
/// More data than this is not encrypted to see that it decrypts.
const LARGEST_ENCRYPTED: usize = 16 * 1024 * 1024;
/// The most sizes of a symmetric key that are made to see them declared.
const MOST_SIZES: usize = 16;
/// More pages than this is a listing that does not end.
const MOST_PAGES: u32 = 100_000;

/// Why a check stopped before its end.
pub(crate) enum Stop {
    Failed(String),
    /// The backend does not declare it.
    Skipped(String),
    /// The backend declares it, and the checker does not know how to try.
    NotTried(String),
}

type Checked = Result<(), Stop>;

fn fail<T>(why: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Failed(why.into()))
}

fn skip<T>(why: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Skipped(why.into()))
}

fn not_tried<T>(why: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::NotTried(why.into()))
}

/// Fails the check unless the condition holds.
macro_rules! ensure {
    ($condition:expr, $($why:tt)+) => {
        if !$condition {
            return fail(format!($($why)+));
        }
    };
}

// After the macro it uses.
mod brought;
mod cipher_macs;
mod curves;
mod derived;
mod endurance;
mod joined;
mod wrapped;

/// A call that must work.
fn ok<T>(call: &str, result: Result<T, BackendError>) -> Result<T, Stop> {
    result.or_else(|error| fail(format!("{call} failed: {error}")))
}

/// A call that must be refused, with one of these kinds.
fn refused<T>(call: &str, result: Result<T, BackendError>, kinds: &[ErrorKind]) -> Checked {
    match result {
        Err(error) if kinds.contains(&error.kind) => Ok(()),
        Err(error) => fail(format!(
            "{call} answered {error}; the contract asks for {kinds:?}"
        )),
        Ok(_) => fail(format!("{call} succeeded; the contract asks for {kinds:?}")),
    }
}

/// Bytes to encrypt or to import. Not a secret: a pattern.
fn pattern(bytes: u32) -> Vec<u8> {
    (0..bytes).map(|index| (index * 7 + 3) as u8).collect()
}

fn aes() -> Enumerated<CryptographicAlgorithm> {
    Enumerated::Known(CryptographicAlgorithm::Aes)
}

fn usage() -> CryptographicUsageMask {
    CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT
}

/// What the checker asks a new key for, and how it uses it then. A backend may
/// need to know it when it makes the key (`CreateKey::parameters`).
#[derive(Clone)]
struct Way {
    usage: CryptographicUsageMask,
    parameters: Vec<CryptographicParameters>,
}

impl Way {
    fn new(usage: CryptographicUsageMask, parameters: CryptographicParameters) -> Way {
        Way {
            usage,
            parameters: vec![parameters],
        }
    }
}

/// The ways the checker uses a key like this: a backend may have only some, or
/// keys that are for one.
fn ways_of(spec: &KeySpec) -> Vec<Way> {
    if let Some(kind) = KeyKind::of(spec) {
        let schemes = kind.schemes().into_iter();
        let mut ways: Vec<Way> = schemes
            .map(|scheme| Way::new(CryptographicUsageMask::SIGN, scheme.parameters))
            .collect();
        if kind == KeyKind::Rsa {
            let sha256 = Oaep::new(HashingAlgorithm::Sha256, HashingAlgorithm::Sha256);
            ways.push(Way::new(
                CryptographicUsageMask::DECRYPT,
                undone_by(&sha256),
            ));
        }
        return ways;
    }
    if spec.algorithm == Some(aes()) {
        let modes = modes().into_iter();
        return modes
            .map(|mode| Way::new(usage(), mode.parameters))
            .collect();
    }
    let known = spec.algorithm.and_then(Enumerated::known);
    if let Some(mac) = known.filter(|known| known.name().starts_with("HMAC")) {
        let usage = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
        let parameters = CryptographicParameters::new().cryptographic_algorithm(mac);
        return vec![Way::new(usage, parameters)];
    }
    vec![Way {
        usage: usage(),
        parameters: Vec::new(),
    }]
}

/// A backend that fixes how a key is used when it makes it makes it for what was
/// asked, and not for another thing. One that fixes nothing says nothing.
fn as_asked(way: &Way, facts: &KeyFacts) -> Checked {
    let made = |asked| facts.parameters.iter().any(|way| is_the_way(way, asked));
    ensure!(
        facts.parameters.is_empty() || way.parameters.iter().all(made),
        "the checker asked for a key to use with {:?}, and its facts say that it was made for \
         {:?}, which is another way",
        way.parameters,
        facts.parameters
    );
    Ok(())
}

/// What a key is, for the report.
fn named(spec: &KeySpec) -> String {
    match (KeyKind::of(spec), spec.class, spec.algorithm) {
        (Some(kind), ..) => format!("a private key, {}", kind.name()),
        (_, KeyClass::SecretData, _) => "secret data".to_owned(),
        (_, KeyClass::Opaque, _) => "an opaque object".to_owned(),
        (.., Some(algorithm)) => format!("a key of {algorithm} of {} bits", spec.length_bits),
        _ => format!("{spec:?}"),
    }
}

/// A reference no backend gave.
fn no_key() -> KeyRef {
    KeyRef(vec![0])
}

/// What stands in the place of a backend that is closed.
pub(crate) struct Closed;

impl Closed {
    fn error<T>() -> Result<T, BackendError> {
        Err(BackendError::new(
            ErrorKind::Unavailable,
            "the checker closed the backend",
        ))
    }
}

impl Backend for Closed {
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(Storage::Resident, ProtectionStorageMask::default(), 0, 0)
    }
    fn health(&self, _: Instant) -> Health {
        Health::Down("the checker closed the backend".to_owned())
    }
    fn describe_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        Closed::error()
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        Closed::error()
    }
}

/// A key a check made.
struct Made {
    id: ObjectId,
    key: KeyRef,
    facts: KeyFacts,
    /// What the checker asked for, and what for.
    asked: KeySpec,
    way: Way,
}

/// A run of the checker: the open backend and what the checks share.
pub(crate) struct Run<'a> {
    plugin: &'a dyn Plugin,
    config: &'a Config,
    options: Options,
    /// The open backend, with each of its answers read for what it must
    /// not show.
    backend: Watched,
    capabilities: Capabilities,
    /// What the running check created, to destroy when it ends.
    made: Vec<(ObjectId, KeyRef)>,
    /// The pair that unwraps the keys the checker brings, if one was made.
    opener: Option<brought::Opener>,
    /// What the running check has to tell.
    pub(crate) notes: Vec<String>,
    /// Why the backend could not be opened again, when it could not.
    pub(crate) closed: Option<String>,
    /// Different in each run, so that two runs against one backend do not
    /// use the same identifiers.
    stamp: u64,
    serial: AtomicU64,
}

impl<'a> Run<'a> {
    pub(crate) fn open(
        plugin: &'a dyn Plugin,
        config: &'a Config,
        options: &Options,
    ) -> Result<Run<'a>, String> {
        let backend = plugin
            .open(config)
            .map_err(|error| format!("the backend did not open: {error}"))?;
        if let Health::Down(why) = backend.health(Instant::now() + PATIENCE) {
            return Err(format!("the backend says it is down: {why}"));
        }
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos() as u64);
        let backend = Watched::new(backend);
        for secret in &options.secrets {
            backend.name(secret);
        }
        Ok(Run {
            plugin,
            config,
            options: options.clone(),
            capabilities: backend.capabilities(),
            backend,
            made: Vec::new(),
            opener: None,
            notes: Vec::new(),
            closed: None,
            stamp,
            serial: AtomicU64::new(0),
        })
    }

    fn next(&self) -> u64 {
        self.serial.fetch_add(1, Ordering::Relaxed)
    }

    /// The context of a call of the checker: the server itself asks.
    fn ctx(&self) -> Context<'static> {
        let mut request = [0; 16];
        request[..8].copy_from_slice(&self.stamp.to_be_bytes());
        request[8..].copy_from_slice(&self.next().to_be_bytes());
        Context::new(RequestId(request), Instant::now() + PATIENCE)
    }

    /// An identifier nobody used, in the form of those of the server: a
    /// backend has to take the whole of it. It begins so that a person can tell
    /// it, if it is left there.
    fn id(&self) -> ObjectId {
        let number = format!("c4ec4ec4{:016x}{:08x}", self.stamp, self.next());
        let parts = [0..8, 8..12, 12..16, 16..20, 20..32].map(|part| &number[part]);
        ObjectId(parts.join("-"))
    }

    fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    fn declares(&self, call: Call) -> bool {
        self.capabilities.declares(call)
    }

    fn keeps(&self, tag: Tag) -> bool {
        self.capabilities.keeps.contains(&tag)
    }

    /// A key the backend declares for this call and the checker can make:
    /// an AES key if there is one, else whatever is not a private key.
    fn spec_for(&self, call: Call) -> Option<KeySpec> {
        let declared = || {
            self.capabilities
                .supports
                .iter()
                .filter(move |support| support.call == call)
        };
        let support = declared()
            .find(|support| {
                matches!(support.class, None | Some(KeyClass::Symmetric))
                    && support.algorithm.is_none_or(|algorithm| algorithm == aes())
            })
            .or_else(|| declared().find(|support| support.class != Some(KeyClass::Private)))?;
        let class = support.class.unwrap_or(KeyClass::Symmetric);
        let algorithm = support
            .algorithm
            .or((class == KeyClass::Symmetric).then(aes));
        let bits = support.lengths.first().copied().unwrap_or(256);
        Some(KeySpec::new(class, algorithm, bits))
    }

    /// The call that makes a key for the checks that need one, and which key:
    /// one that is not private if there is any, and else the private key of a
    /// pair. Created if the backend creates, imported if it only imports.
    fn makes_with(&self) -> Option<(Call, KeySpec)> {
        let one = |call| Some((call, self.spec_for(call)?));
        let pair = |call| {
            let mut kinds = KeyKind::ALL.iter().map(|kind| kind.spec());
            let spec = kinds.find(|spec| self.declares_for(call, spec))?;
            Some((call, spec))
        };
        one(Call::CreateKey)
            .or_else(|| one(Call::ImportKey))
            .or_else(|| pair(Call::CreateKeyPair))
            .or_else(|| pair(Call::ImportKey))
    }

    /// One creation, with `material` if it is an import.
    fn ask(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        (call, spec, way): (Call, &KeySpec, &Way),
        extractable: bool,
        material: Option<Material>,
    ) -> Result<Created, BackendError> {
        if let Some(material) = material {
            let mut request =
                ImportKey::new(id.clone(), spec.clone(), way.usage, extractable, material);
            request.parameters.clone_from(&way.parameters);
            return self.backend.import_key(ctx, &request);
        }
        let mut request = CreateKey::new(id.clone(), spec.clone(), way.usage, extractable);
        request.parameters.clone_from(&way.parameters);
        match call {
            Call::CreateKeyPair => self.backend.create_key_pair(ctx, &request),
            _ => self.backend.create_key(ctx, &request),
        }
    }

    /// The same, for each way there is to use the key, until the backend has
    /// one.
    fn ask_each_way(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        (call, spec): (Call, &KeySpec),
        extractable: bool,
        material: Option<&Material>,
    ) -> (Way, Result<Created, BackendError>) {
        let mut ways = ways_of(spec).into_iter().peekable();
        loop {
            // There is one always.
            let way = ways.next().unwrap_or_else(|| Way {
                usage: usage(),
                parameters: Vec::new(),
            });
            let answer = self.ask(ctx, id, (call, spec, &way), extractable, material.cloned());
            let lacks = |error: &BackendError| error.kind == ErrorKind::UnsupportedParameters;
            if !answer.as_ref().is_err_and(lacks) || ways.peek().is_none() {
                return (way, answer);
            }
        }
    }

    /// Asks the backend for a key with this identifier. `None` if it makes
    /// none that the checker knows.
    fn request(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        extractable: bool,
    ) -> Option<((KeySpec, Way), Result<Created, BackendError>)> {
        let (call, spec) = self.makes_with()?;
        let material = match (call, KeyKind::of(&spec)) {
            (Call::ImportKey, Some(kind)) => kind.generate().and_then(|key| {
                let pkcs8 = key.private_key_to_pkcs8()?;
                Ok(Some(Material::clear(KeyClass::Private, pkcs8)))
            }),
            (Call::ImportKey, None) => {
                let bytes = pattern(spec.length_bits / 8);
                Ok(Some(Material::clear(spec.class, bytes)))
            }
            _ => Ok(None),
        };
        // OpenSSL makes keys, or nothing here works.
        let material = material.ok()?;
        let made = self.ask_each_way(ctx, id, (call, &spec), extractable, material.as_ref());
        Some(((spec, made.0), made.1))
    }

    /// A new key, destroyed when the check ends.
    fn make(&mut self, extractable: bool) -> Result<Made, Stop> {
        let id = self.id();
        let Some(((asked, way), created)) = self.request(&self.ctx(), &id, extractable) else {
            let makes = [Call::CreateKey, Call::ImportKey, Call::CreateKeyPair];
            if makes.into_iter().any(|call| self.declares(call)) {
                return not_tried(
                    "the backend makes keys, and none that the checker can make for this check: \
                     a symmetric key, secret data, an opaque object, or a private key of RSA of \
                     2048 bits, on P-256 or of Ed25519",
                );
            }
            return skip("the backend declares no call that makes a key");
        };
        let created = ok("making a key", created)?;
        // Which key it was, if it is not the usual one.
        let note = format!("tried with {}", named(&asked));
        if asked.algorithm != Some(aes()) && !self.notes.contains(&note) {
            self.note(note);
        }
        self.made.push((id.clone(), created.key.clone()));
        Ok(Made {
            id,
            key: created.key,
            facts: created.facts,
            asked,
            way,
        })
    }

    /// Uses a key once, in the way it was made for: encrypting, signing or
    /// making a MAC. `None`: the backend does nothing with it that the checker
    /// knows.
    fn used_as_made(&self, made: &Made) -> Option<Result<(), BackendError>> {
        let (id, key, spec) = (&made.id, &made.key, &made.asked);
        let parameters = made.way.parameters.first()?;
        let data = pattern(64);
        let can = |call, bit| made.way.usage.contains(bit) && self.declares_for(call, spec);
        if spec.algorithm == Some(aes()) && can(Call::Crypt, CryptographicUsageMask::ENCRYPT) {
            let request = Crypt::new(Direction::Encrypt, parameters, &data);
            return Some(self.backend.crypt(&self.ctx(), id, key, &request).map(drop));
        }
        if can(Call::Sign, CryptographicUsageMask::SIGN) {
            let request = Sign::new(parameters, ToSign::Data(&data));
            return Some(self.backend.sign(&self.ctx(), id, key, &request).map(drop));
        }
        if can(Call::Mac, CryptographicUsageMask::MAC_GENERATE) {
            let request = Mac::new(parameters, &data);
            return Some(self.backend.mac(&self.ctx(), id, key, &request).map(drop));
        }
        None
    }

    fn describe(&self, key: &Made) -> Result<KeyFacts, BackendError> {
        self.backend.describe_key(&self.ctx(), &key.id, &key.key)
    }

    /// After a creation that must not have happened: with labels, no key
    /// has the identifier.
    fn left_nothing(&mut self, id: &ObjectId, what: &str) -> Checked {
        if !self.declares(Call::FindKey) {
            self.note(format!(
                "find_key is not declared: the checker cannot see whether {what} left a key"
            ));
            return Ok(());
        }
        let found = ok("find_key", self.backend.find_key(&self.ctx(), id))?;
        let left = !found.is_empty();
        self.made
            .extend(found.into_iter().map(|found| (id.clone(), found.key)));
        ensure!(!left, "{what} left a key in the backend");
        Ok(())
    }

    /// A text of the backend, as the report may say it.
    pub(crate) fn said(&self, text: &str) -> String {
        self.backend.without(text)
    }

    /// The libraries the backend said it loaded, each with what its file
    /// has.
    pub(crate) fn libraries(&self) -> Vec<Library> {
        let loaded = self.capabilities.loaded.iter().map(Library::read);
        let clean = |library: Library| Library {
            path: self.said(&library.path),
            ..library
        };
        loaded.map(clean).collect()
    }

    /// Closes the backend: the old one is dropped here, before another is
    /// opened. Until one opens nothing can be checked, and a plugin that
    /// panics in `open` leaves it so.
    fn close(&mut self) {
        self.closed = Some(
            "the plugin panicked when it was asked to open the backend, and none is open"
                .to_owned(),
        );
        self.backend.inner = Box::new(Closed);
    }

    /// Closes the backend and opens it again.
    fn reopen(&mut self) -> Checked {
        self.close();
        match self.plugin.open(self.config) {
            Ok(backend) => {
                self.backend.inner = backend;
                self.closed = None;
            }
            Err(error) => {
                self.backend.read_error("open", &error);
                let why = format!("the backend did not open a second time: {error}");
                self.closed = Some(why.clone());
                return fail(why);
            }
        }
        let again = self.backend.capabilities();
        ensure!(
            but_loaded(&again) == but_loaded(&self.capabilities),
            "the backend declared {:?}; closed and opened again with the same settings, it \
             declares {again:?}",
            self.capabilities
        );
        Ok(())
    }

    /// Whether the backend makes a key the checker can ask for with
    /// [`make`](Run::make).
    fn makes(&self) -> bool {
        self.spec_for(Call::CreateKey).is_some() || self.spec_for(Call::ImportKey).is_some()
    }

    /// Destroys what the check that just ended created.
    pub(crate) fn clean(&mut self) {
        for (id, key) in std::mem::take(&mut self.made) {
            let destroy = || self.backend.destroy_key(&self.ctx(), &id, &key);
            let mut destroyed = destroy();
            if destroyed.is_err() && self.keeps(Tag::State) {
                // A backend with states may not destroy an active key.
                let _ = self
                    .backend
                    .set_state(&self.ctx(), &id, &key, &compromised());
                destroyed = destroy();
            }
            if let Err(error) = destroyed {
                self.note(format!(
                    "the key {:?} could not be destroyed and is still in the backend: {error}",
                    id.0
                ));
            }
        }
    }
}

fn compromised() -> StateChange {
    StateChange::Revoke {
        reason: RevocationReasonCode::KeyCompromise.into(),
        compromised_at: None,
        message: Some("kmipkit-plugin-check".to_owned()),
    }
}

type Check = fn(&mut Run<'_>) -> Checked;

/// The checks, in order, each with what it checks.
pub(crate) const CHECKS: [(&str, Check); 23] = [
    (
        "What is declared works, and what is not declared answers NotSupported",
        declared_works,
    ),
    (
        "The facts of a new key are what was asked, and describe_key agrees",
        facts_agree,
    ),
    (
        "A reference is good after the backend is closed and opened again",
        reference_survives,
    ),
    (
        "With labels, a repeated creation creates no second key",
        repeat_creates_nothing,
    ),
    (
        "Destroying twice is not an error, and the key is gone",
        destroy_twice,
    ),
    (
        "What is encrypted decrypts to the same, and impossible parameters are refused",
        crypt_round_trip,
    ),
    (
        "A feature the backend does not understand is refused",
        unknown_feature_refused,
    ),
    (
        "A call after its deadline returns at once and creates nothing",
        expired_deadline,
    ),
    (
        "A change of state shows in describe_key, and an impossible one is WrongState",
        states,
    ),
    ("list_keys, page by page, shows everything created", listing),
    (
        "The backend takes max_concurrent calls at the same time",
        concurrent_calls,
    ),
    (
        "A key pair signs, and its signatures verify and no others do",
        signatures,
    ),
    ("A MAC is the right one, and no other verifies", macs),
    (
        "A secret that is shared is the same for both, and wrong data gives none",
        shared_secrets,
    ),
    (
        "No error and no answer shows a key, the data of a call or a secret of the settings",
        nothing_shown,
    ),
    (
        "Many uses of one key at the same time are right, and too many leave it as it was",
        endurance::many_calls,
    ),
    (
        "A call answers by its deadline, a short one and a far one",
        endurance::deadlines,
    ),
    (
        "Long data half way are not crossed, and take no place for good",
        endurance::long_data,
    ),
    (
        "A backend that goes away says so, and comes back with its keys",
        endurance::away,
    ),
    (
        "Memory, files and threads do not grow with the calls",
        endurance::growth,
    ),
    (
        "A key that is wrapped comes back the same, and one that must stay does not leave",
        wrapped::wrapped_keys,
    ),
    (
        "A key that is derived is the right one, and stays if its base does",
        derived::derived_keys,
    ),
    (
        "A key that is made of its parts is their exclusive or, and a part does nothing else",
        joined::joined_keys,
    ),
];

// --- 1 ------------------------------------------------------------------------

/// The answer of a call that is not declared: `NotSupported`, or it goes to
/// the list of what is wrong. Gives back what a wrong success returned.
fn not_declared<T>(
    call: &str,
    result: Result<T, BackendError>,
    wrong: &mut Vec<String>,
) -> Option<T> {
    match result {
        Err(error) if error.kind == ErrorKind::NotSupported => None,
        Err(error) => {
            wrong.push(format!("{call} answered {error}"));
            None
        }
        Ok(value) => {
            wrong.push(format!("{call} succeeded"));
            Some(value)
        }
    }
}

fn declared_works(run: &mut Run<'_>) -> Checked {
    // Settings that are not the settings of any plugin. The backend is
    // closed first: two are never open at once.
    run.close();
    // A secret in them, to see that the error does not repeat it.
    let secret = format!("kmipkit-plugin-check-secret-{:x}", run.stamp);
    run.backend.name(&secret);
    let not_settings = Config::new(format!(
        "kmipkit-plugin-check: these are not settings, and {secret} is a secret"
    ));
    let answer = run.plugin.open(&not_settings).map(drop);
    if let Err(error) = &answer {
        run.backend.read_error("open", error);
    }
    run.reopen()?;
    match answer {
        Err(error) if error.kind == ErrorKind::BadSettings => {}
        Err(error) => {
            return fail(format!(
                "open, with settings that are not JSON, answered {error}; the contract asks for \
                 BadSettings"
            ));
        }
        Ok(()) => run.note("open takes settings that are not JSON: the plugin reads none"),
    }

    let capabilities = run.capabilities.clone();
    ensure!(
        capabilities.max_concurrent >= 1,
        "max_concurrent is 0: the backend would take no call"
    );
    ensure!(
        capabilities.max_message_bytes >= 1,
        "max_message_bytes is 0: the backend would take no data"
    );
    ensure!(
        (capabilities.listing != Listing::No) == run.declares(Call::ListKeys),
        "listing is {:?}, and list_keys is{} among the calls declared: the two must agree",
        capabilities.listing,
        if run.declares(Call::ListKeys) {
            ""
        } else {
            " not"
        }
    );
    ensure!(
        capabilities.labels || !run.declares(Call::FindKey),
        "find_key is declared by a backend with no labels"
    );
    if let Some(identity) = &capabilities.identity {
        ensure!(
            (1..=Capabilities::MAX_IDENTITY_BYTES).contains(&identity.len())
                && !identity.contains(char::is_control),
            "the identity of the backend has {} bytes: it is one line of text, from 1 to {}",
            identity.len(),
            Capabilities::MAX_IDENTITY_BYTES
        );
    } else if capabilities.storage == Storage::Resident {
        run.note(
            "the backend does not say which one it is: if the settings come to name another, every \
             key looks lost, and the server cannot tell",
        );
    }
    for library in &capabilities.loaded {
        match std::fs::read(&library.path) {
            Ok(file) => {
                let sum = hash(MessageDigest::sha256(), &file).map(|sum| sum.to_vec());
                ensure!(
                    own(sum)? == library.sha256,
                    "the backend declares the library {:?} with a SHA-256 that is not the one of \
                     that file",
                    library.path
                );
            }
            Err(error) => run.note(format!(
                "the library {:?} was not read, so its SHA-256 was not looked at: {error}",
                library.path
            )),
        }
    }

    // What is not declared: asked about a key that does not exist, which is
    // enough for a backend that refuses before it looks.
    let (ctx, id, key) = (run.ctx(), run.id(), no_key());
    let spec = KeySpec::new(KeyClass::Symmetric, Some(aes()), 256);
    let mut wrong = Vec::new();
    let mut created = Vec::new();
    let backend = &run.backend;
    if !run.declares(Call::CreateKey) {
        let request = CreateKey::new(id.clone(), spec.clone(), usage(), false);
        created.extend(not_declared(
            "create_key",
            backend.create_key(&ctx, &request),
            &mut wrong,
        ));
    }
    if !run.declares(Call::ImportKey) {
        let material = Material::clear(KeyClass::Symmetric, pattern(32));
        let request = ImportKey::new(id.clone(), spec, usage(), false, material);
        created.extend(not_declared(
            "import_key",
            backend.import_key(&ctx, &request),
            &mut wrong,
        ));
    }
    if !run.declares(Call::ExportKey) {
        not_declared(
            "export_key",
            backend.export_key(&ctx, &id, &key),
            &mut wrong,
        );
    }
    if !run.keeps(Tag::State) {
        let result = backend.set_state(&ctx, &id, &key, &StateChange::Activate);
        not_declared("set_state", result, &mut wrong);
    }
    if !capabilities.keeps.iter().any(|kept| *kept != Tag::State) {
        let change =
            AttributeChange::new(vec![Attribute::CryptographicUsageMask(usage())], Vec::new());
        let result = backend.set_attributes(&ctx, &id, &key, &change);
        not_declared("set_attributes", result, &mut wrong);
    }
    if !run.declares(Call::Crypt) {
        let parameters = CryptographicParameters::new();
        let request = Crypt::new(Direction::Encrypt, &parameters, b"data");
        not_declared(
            "crypt",
            backend.crypt(&ctx, &id, &key, &request),
            &mut wrong,
        );
    }
    if !run.declares(Call::CreateKeyPair) {
        let request = CreateKey::new(id.clone(), KeyKind::P256.spec(), usage(), false);
        let answer = backend.create_key_pair(&ctx, &request);
        created.extend(not_declared("create_key_pair", answer, &mut wrong));
    }
    let nothing = CryptographicParameters::new();
    if !run.declares(Call::Sign) {
        let request = Sign::new(&nothing, ToSign::Data(b"data"));
        let answer = backend.sign(&ctx, &id, &key, &request);
        not_declared("sign", answer, &mut wrong);
    }
    if !run.declares(Call::Verify) {
        let request = Verify::new(b"key", &nothing, ToSign::Data(b"data"), b"signature");
        not_declared("verify", backend.verify(&ctx, &request), &mut wrong);
    }
    if !run.declares(Call::Mac) {
        let answer = backend.mac(&ctx, &id, &key, &Mac::new(&nothing, b"data"));
        not_declared("mac", answer, &mut wrong);
    }
    if !run.declares(Call::VerifyMac) {
        let request = VerifyMac::new(&nothing, b"data", b"mac");
        let answer = backend.verify_mac(&ctx, &id, &key, &request);
        not_declared("verify_mac", answer, &mut wrong);
    }
    let secret = CreateKey::new(
        id.clone(),
        KeySpec::new(KeyClass::SecretData, None, 256),
        CryptographicUsageMask::DERIVE_KEY,
        false,
    );
    if !run.declares(Call::Encapsulate) {
        let request = Encapsulate::new(secret.clone(), &nothing, b"key");
        let answer = backend.encapsulate(&ctx, &request).map(|made| made.secret);
        created.extend(not_declared("encapsulate", answer, &mut wrong));
    }
    if !run.declares(Call::JoinKey) {
        let part = KeyPart {
            id: id.clone(),
            key: key.clone(),
        };
        let request = JoinKey::new(secret.clone(), vec![part.clone(), part]);
        let answer = backend.join_key(&ctx, &request);
        created.extend(not_declared("join_key", answer, &mut wrong));
    }
    if !run.declares(Call::DeriveKey) {
        let request = DeriveKey::new(secret.clone(), DeriveMethod::Hash, &nothing, b"");
        let answer = backend.derive_key(&ctx, &id, &key, &request);
        created.extend(not_declared("derive_key", answer, &mut wrong));
    }
    if !run.declares(Call::Decapsulate) {
        let request = Decapsulate::new(secret, &nothing, b"data");
        let answer = backend.decapsulate(&ctx, &id, &key, &request);
        created.extend(not_declared("decapsulate", answer, &mut wrong));
    }
    if !run.declares(Call::WrapKey) {
        let request = WrapKey::new(WrapWith::AsKept);
        let answer = backend.wrap_key(&ctx, &id, &key, &request);
        not_declared("wrap_key", answer, &mut wrong);
    }
    if !run.declares(Call::UnwrapKey) {
        let with = UnwrapWith::AsKept;
        let request = UnwrapKey::new(
            id.clone(),
            KeyClass::Symmetric,
            usage(),
            false,
            with,
            b"key",
        );
        let answer = backend.unwrap_key(&ctx, &request);
        created.extend(not_declared("unwrap_key", answer, &mut wrong));
    }
    if !run.declares(Call::Random) {
        not_declared("random", backend.random(&ctx, 16), &mut wrong);
    }
    if !run.declares(Call::ListKeys) {
        not_declared("list_keys", backend.list_keys(&ctx, None, 1), &mut wrong);
    }
    if !run.declares(Call::FindKey) {
        not_declared("find_key", backend.find_key(&ctx, &id), &mut wrong);
    }
    if !run.declares(Call::RefreshRef) {
        not_declared(
            "refresh_ref",
            backend.refresh_ref(&ctx, &id, &key),
            &mut wrong,
        );
    }
    run.made
        .extend(created.into_iter().map(|created| (id.clone(), created.key)));
    ensure!(
        wrong.is_empty(),
        "a call that is not declared answers NotSupported, but {}",
        wrong.join("; ")
    );

    // A request larger than the backend takes, about a key that is not
    // there: it is refused before anybody looks for the key.
    let too_large = capabilities.max_message_bytes.saturating_add(1);
    let [gcm, _] = modes();
    if too_large > LARGEST_TRIED {
        run.note(format!(
            "max_message_bytes is {}: the checker did not make a request larger than that",
            capabilities.max_message_bytes
        ));
    } else if run.declares(Call::Crypt) || run.declares(Call::Mac) {
        let data = vec![0; too_large as usize];
        let (ctx, id, key) = (run.ctx(), run.id(), no_key());
        let answer = if run.declares(Call::Crypt) {
            let request = Crypt::new(Direction::Encrypt, &gcm.parameters, &data);
            run.backend.crypt(&ctx, &id, &key, &request).map(drop)
        } else {
            let hmac = CryptographicParameters::new()
                .cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
            run.backend
                .mac(&ctx, &id, &key, &Mac::new(&hmac, &data))
                .map(drop)
        };
        refused(
            &format!("a request with {too_large} bytes of data, one more than max_message_bytes,"),
            answer,
            &[ErrorKind::NoSpace],
        )?;
    }

    // One byte more than each call that takes less.
    for (call, bytes) in &capabilities.limits {
        ensure!(
            run.declares(*call) && *bytes >= 1,
            "limits has {bytes} bytes for {call:?}: it is of a call that is declared, and of 1 at \
             least"
        );
        let more = vec![0; *bytes as usize + 1];
        let (ctx, id, key) = (run.ctx(), run.id(), no_key());
        let answer = match call {
            Call::Crypt => {
                let request = Crypt::new(Direction::Encrypt, &gcm.parameters, &more);
                run.backend.crypt(&ctx, &id, &key, &request).map(drop)
            }
            Call::Mac => {
                let request = Mac::new(&nothing, &more);
                run.backend.mac(&ctx, &id, &key, &request).map(drop)
            }
            Call::Sign => {
                let request = Sign::new(&nothing, ToSign::Data(&more));
                run.backend.sign(&ctx, &id, &key, &request).map(drop)
            }
            // The rule is one, of `checked`, for every call.
            _ => continue,
        };
        refused(
            &format!("{call:?} with one byte more than its limit of {bytes}"),
            answer,
            &[ErrorKind::NoSpace],
        )?;
    }

    // Every size of a symmetric key that create_key is declared for.
    let sizes: Vec<KeySpec> = capabilities
        .supports
        .iter()
        .filter(|support| support.call == Call::CreateKey)
        .filter(|support| matches!(support.class, None | Some(KeyClass::Symmetric)))
        .filter(|support| support.algorithm.is_some())
        .flat_map(|support| {
            let sizes = support.lengths.iter();
            sizes.map(|bits| KeySpec::new(KeyClass::Symmetric, support.algorithm, *bits))
        })
        .take(MOST_SIZES)
        .collect();
    for spec in sizes {
        let id = run.id();
        let asked = (Call::CreateKey, &spec);
        let (_, answer) = run.ask_each_way(&run.ctx(), &id, asked, false, None);
        let created = ok(
            &format!("create_key of {spec:?}, which is declared,"),
            answer,
        )?;
        run.made.push((id, created.key));
        ensure!(
            created.facts.spec.length_bits == spec.length_bits,
            "create_key was asked for {spec:?}, and its facts say {:?}",
            created.facts.spec
        );
    }

    // What is declared, and no other check looks at.
    if run.declares(Call::Random) {
        let first = ok("random", run.backend.random(&run.ctx(), 32))?;
        let second = ok("random", run.backend.random(&run.ctx(), 32))?;
        ensure!(
            first.len() == 32 && second.len() == 32,
            "random was asked for 32 bytes twice, and gave {} and {}",
            first.len(),
            second.len()
        );
        ensure!(first != second, "random gave the same 32 bytes twice");
    }

    let imported = match run.spec_for(Call::ImportKey) {
        Some(spec) => {
            let bytes = pattern(spec.length_bits / 8);
            let id = run.id();
            let material = Material::clear(spec.class, bytes.clone());
            let asked = (Call::ImportKey, &spec);
            let (_, answer) = run.ask_each_way(&run.ctx(), &id, asked, true, Some(&material));
            let created = ok("import_key", answer)?;
            run.made.push((id.clone(), created.key.clone()));
            ensure!(
                created.facts.spec.class == spec.class
                    && created.facts.spec.length_bits == spec.length_bits,
                "import_key was given {spec:?}, and its facts say {:?}",
                created.facts.spec
            );
            Some((id, created.key, bytes, spec))
        }
        None => {
            if run.declares(Call::ImportKey) {
                run.note(
                    "import_key is declared for private keys only, which another check imports",
                );
            }
            None
        }
    };

    // A backend of key pairs only: check 12 exports a private key.
    let makes = run.makes();
    if !makes && (run.declares(Call::ExportKey) || run.keeps(Tag::CryptographicUsageMask)) {
        run.note(
            "the backend makes no symmetric key, secret data nor opaque object: export_key and \
             set_attributes were not tried with one",
        );
    }
    // What is declared to leave is of some keys, and may not be of the one that was tried.
    let gives = |run: &Run<'_>, spec: &KeySpec| run.declares_for(Call::ExportKey, spec);
    let tried = imported.as_ref().map(|(.., spec)| spec.clone());
    let tried = tried.or_else(|| run.spec_for(Call::CreateKey));
    if let Some(spec) = tried.filter(|spec| run.declares(Call::ExportKey) && !gives(run, spec)) {
        run.note(format!(
            "export_key is not declared for {}, and was not tried with one",
            named(&spec)
        ));
    } else if makes && run.declares(Call::ExportKey) {
        if let Some((id, key, bytes, spec)) = &imported {
            let class = &spec.class;
            let material = ok("export_key", run.backend.export_key(&run.ctx(), id, key))?;
            ensure!(
                *material.bytes == *bytes,
                "export_key did not give back the bytes import_key was given"
            );
            ensure!(
                material.class == *class,
                "export_key gave a key of the class {:?}, and it was imported as {class:?}",
                material.class
            );
        } else {
            let made = run.make(true)?;
            let export = run.backend.export_key(&run.ctx(), &made.id, &made.key);
            let material = ok("export_key", export)?;
            ensure!(
                material.class == made.asked.class,
                "export_key gave a key of the class {:?}, and it was made as {:?}",
                material.class,
                made.asked.class
            );
            ensure!(
                material.bytes.len() * 8 == made.facts.spec.length_bits as usize,
                "export_key gave {} bytes for a key of {} bits",
                material.bytes.len(),
                made.facts.spec.length_bits
            );
        }
        let kept_in = run.make(false)?;
        let export = run
            .backend
            .export_key(&run.ctx(), &kept_in.id, &kept_in.key);
        refused(
            "export_key of a key made with extractable: false",
            export,
            &[ErrorKind::NotExtractable],
        )?;
    }

    if makes && run.keeps(Tag::CryptographicUsageMask) {
        let made = run.make(false)?;
        let narrower = Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
        let change = AttributeChange::new(vec![narrower.clone()], Vec::new());
        let set = run
            .backend
            .set_attributes(&run.ctx(), &made.id, &made.key, &change);
        ok("set_attributes, narrowing the usage mask", set)?;
        let facts = ok("describe_key", run.describe(&made))?;
        ensure!(
            facts.kept.contains(&narrower),
            "after set_attributes, the kept attributes of describe_key do not show the new usage \
             mask: {:?}",
            facts.kept
        );
    }
    if capabilities
        .keeps
        .iter()
        .any(|kept| ![Tag::State, Tag::CryptographicUsageMask].contains(kept))
    {
        run.note(
            "set_attributes was tried with the usage mask only, not with the other kept attributes",
        );
    }
    Ok(())
}

// --- 2 ------------------------------------------------------------------------

fn facts_agree(run: &mut Run<'_>) -> Checked {
    let made = run.make(false)?;
    let (asked, got) = (&made.asked, &made.facts.spec);
    ensure!(
        got.class == asked.class
            && got.algorithm == asked.algorithm
            && got.length_bits == asked.length_bits,
        "the checker asked for {asked:?}, and the facts of the new key say {got:?}"
    );
    ensure!(
        !made.facts.extractable,
        "the checker asked for a key that never leaves the backend, and its facts say it is \
         extractable"
    );
    if run.keeps(Tag::CryptographicUsageMask) {
        let given = Attribute::CryptographicUsageMask(made.way.usage);
        ensure!(
            made.facts.kept.contains(&given),
            "the backend keeps the usage mask, and the kept attributes of a new key do not show \
             the one it was given: {:?}",
            made.facts.kept
        );
    }
    as_asked(&made.way, &made.facts)?;
    let described = ok("describe_key", run.describe(&made))?;
    ensure!(
        described == made.facts,
        "the creation gave the facts {:?}, and describe_key gives {described:?}",
        made.facts
    );

    // A digest the backend gives is that of the key, where the key can be
    // seen: a symmetric one that leaves, hashed as it is with SHA-256.
    if !run.declares(Call::ExportKey) {
        return Ok(());
    }
    let leaves = run.make(true)?;
    if !run.declares_for(Call::ExportKey, &leaves.asked) {
        return Ok(());
    }
    let sha256 = Enumerated::Known(HashingAlgorithm::Sha256);
    let raw = Some(Enumerated::Known(KeyFormatType::Raw));
    let digests = leaves.facts.digests.iter();
    let given: Vec<&Vec<u8>> = digests
        .filter(|_| leaves.asked.class == KeyClass::Symmetric)
        .filter(|digest| digest.hashing_algorithm == sha256 && digest.key_format_type == raw)
        .filter_map(|digest| digest.digest_value.as_ref())
        .collect();
    if given.is_empty() {
        return Ok(());
    }
    let export = run.backend.export_key(&run.ctx(), &leaves.id, &leaves.key);
    let material = ok("export_key", export)?;
    let right = own(hash(MessageDigest::sha256(), &material.bytes))?;
    for digest in given {
        ensure!(
            digest[..] == right[..],
            "the facts of a key give a SHA-256 of its Raw format that is not the one of the \
             material export_key gives"
        );
    }
    Ok(())
}

// --- 3 ------------------------------------------------------------------------

fn well_formed(key: &KeyRef) -> Checked {
    ensure!(
        !key.0.is_empty() && key.0.len() <= KeyRef::MAX_BYTES,
        "a reference has from 1 to {} bytes; this one has {}",
        KeyRef::MAX_BYTES,
        key.0.len()
    );
    Ok(())
}

fn reference_survives(run: &mut Run<'_>) -> Checked {
    let made = run.make(false)?;
    well_formed(&made.key)?;
    let before = ok("describe_key", run.describe(&made))?;
    run.reopen()?;
    let after = ok(
        "describe_key, after the backend was closed and opened again,",
        run.describe(&made),
    )?;
    ensure!(
        after == before,
        "the key was {before:?}; after the backend was closed and opened again it is {after:?}"
    );

    if !run.declares(Call::RefreshRef) {
        return Ok(());
    }
    let refresh = run.backend.refresh_ref(&run.ctx(), &made.id, &made.key);
    if let Some(newer) = ok("refresh_ref", refresh)? {
        well_formed(&newer)?;
        let by_newer = run.backend.describe_key(&run.ctx(), &made.id, &newer);
        ensure!(
            ok("describe_key with the reference refresh_ref gave", by_newer)? == before,
            "the reference refresh_ref gave is of another key"
        );
        let by_old = ok(
            "describe_key with the old reference, after refresh_ref,",
            run.describe(&made),
        )?;
        ensure!(
            by_old == before,
            "the old reference is of another key after refresh_ref"
        );
    }
    Ok(())
}

// --- 4 ------------------------------------------------------------------------

fn repeat_creates_nothing(run: &mut Run<'_>) -> Checked {
    if !run.capabilities.labels {
        return skip("the backend declares no labels");
    }
    let made = run.make(false)?;
    match run.request(&run.ctx(), &made.id, false) {
        Some((_, Err(error))) if error.kind == ErrorKind::AlreadyExists => {}
        Some((_, Err(error))) => {
            return fail(format!(
                "a repeated creation answered {error}; with labels the contract asks for \
                 AlreadyExists"
            ));
        }
        Some((_, Ok(second))) => {
            run.made.push((made.id.clone(), second.key));
            return fail("a repeated creation, with the same identifier, created a second key");
        }
        None => {}
    }

    if !run.declares(Call::FindKey) {
        run.note("find_key is not declared: a key cannot be found again by its label");
        return Ok(());
    }
    let found = ok("find_key", run.backend.find_key(&run.ctx(), &made.id))?;
    let [found] = found.as_slice() else {
        // Whatever it found has the label of the checker: it is destroyed.
        let found_keys = found.len();
        let others = found.into_iter().filter(|found| found.key != made.key);
        run.made
            .extend(others.map(|found| (made.id.clone(), found.key)));
        return fail(format!(
            "find_key finds {found_keys} keys by the identifier one key was created with"
        ));
    };
    ensure!(
        found.id.as_ref() == Some(&made.id) && found.facts == made.facts,
        "find_key found {found:?}, which is not the key that was created"
    );
    let nobody = ok("find_key", run.backend.find_key(&run.ctx(), &run.id()))?;
    ensure!(
        nobody.is_empty(),
        "find_key found a key for an identifier nobody used"
    );
    Ok(())
}

// --- 5 ------------------------------------------------------------------------

fn destroy_twice(run: &mut Run<'_>) -> Checked {
    let made = run.make(false)?;
    // Destroyed here, not at the end of the check.
    run.made.pop();
    let destroy = || run.backend.destroy_key(&run.ctx(), &made.id, &made.key);
    let first = ok("destroy_key", destroy())?;
    ensure!(
        first == Destroyed::Now || run.capabilities.destroy == DestroyKind::Scheduled,
        "a backend that destroys at once answered {first:?}"
    );
    let second = ok("destroy_key of a key that was destroyed already", destroy())?;
    ensure!(
        first == Destroyed::Now || second != Destroyed::Now,
        "destroy_key answered {first:?}, and for the same key again {second:?}: it is not gone \
         until then, and the contract asks for the date"
    );

    if run.capabilities.storage == Storage::InReference {
        run.note(
            "the material lives in the reference, so the backend has nothing to forget: \
             describe_key was not asked after destroy_key",
        );
        return Ok(());
    }
    let gone = [ErrorKind::KeyNotFound];
    refused(
        "describe_key of a destroyed key",
        run.describe(&made),
        &gone,
    )?;

    // Every other call about it answers the same.
    let (id, key) = (&made.id, &made.key);
    if run.declares_for(Call::ExportKey, &made.asked) {
        let export = run.backend.export_key(&run.ctx(), id, key);
        refused("export_key of a destroyed key", export, &gone)?;
    }
    if run.keeps(Tag::State) {
        let set = run
            .backend
            .set_state(&run.ctx(), id, key, &StateChange::Activate);
        refused("set_state of a destroyed key", set, &gone)?;
    }
    if run.keeps(Tag::CryptographicUsageMask) {
        let change =
            AttributeChange::new(vec![Attribute::CryptographicUsageMask(usage())], Vec::new());
        let set = run.backend.set_attributes(&run.ctx(), id, key, &change);
        refused("set_attributes of a destroyed key", set, &gone)?;
    }
    if run.declares(Call::RefreshRef) {
        let refresh = run.backend.refresh_ref(&run.ctx(), id, key);
        refused("refresh_ref of a destroyed key", refresh, &gone)?;
    }
    if let Some(used) = run.used_as_made(&made) {
        // A backend may look at the parameters before it looks for the key.
        refused(
            "a use of a destroyed key",
            used,
            &[ErrorKind::KeyNotFound, ErrorKind::UnsupportedParameters],
        )?;
    }
    if run.declares(Call::FindKey) {
        let found = ok("find_key", run.backend.find_key(&run.ctx(), id))?;
        ensure!(
            found.is_empty(),
            "find_key finds, by its label, a key that was destroyed"
        );
    }
    Ok(())
}

// --- 6 ------------------------------------------------------------------------

/// Parameters the checker knows how to encrypt with.
struct Mode {
    name: &'static str,
    parameters: CryptographicParameters,
    iv: &'static [u8],
    aad: Option<&'static [u8]>,
    /// The bytes of its tag, if it has one.
    tag: Option<usize>,
}

fn modes() -> [Mode; 2] {
    let parameters = || CryptographicParameters::new().cryptographic_algorithm(aes());
    [
        Mode {
            name: "AES-GCM",
            parameters: parameters()
                .block_cipher_mode(BlockCipherMode::Gcm)
                .tag_length(16),
            iv: &[0x1C; 12],
            aad: Some(b"kmipkit-plugin-check"),
            tag: Some(16),
        },
        Mode {
            name: "AES-CBC with PKCS5 padding",
            parameters: parameters()
                .block_cipher_mode(BlockCipherMode::Cbc)
                .padding_method(PaddingMethod::Pkcs5),
            iv: &[0x1C; 16],
            aad: None,
            tag: None,
        },
    ]
}

impl Mode {
    /// A request with these parameters, this IV and the additional data of
    /// the mode.
    fn request<'a>(&'a self, direction: Direction, data: &'a [u8], iv: &'a [u8]) -> Crypt<'a> {
        let mut request = Crypt::new(direction, &self.parameters, data);
        request.iv = Some(iv);
        request.aad = self.aad;
        request
    }
}

fn crypt_round_trip(run: &mut Run<'_>) -> Checked {
    if !run.declares(Call::Crypt) {
        return skip("crypt is not declared");
    }
    let whole = match run.makes_with() {
        Some((call, spec)) if spec.algorithm == Some(aes()) => (call, spec),
        Some(_) => {
            return not_tried(
                "the checker encrypts with AES keys only, and the backend makes none",
            );
        }
        // It says why.
        None => return run.make(false).map(drop),
    };
    let plaintext = pattern(64);
    let mut worked = 0;
    let mut notes = Vec::new();
    // The last key that encrypted, or that was made for it.
    let mut one = None;
    // All of them, and the modes the backend has.
    let (mut keys, mut does) = (Vec::new(), Vec::new());

    for mode in modes() {
        let name = mode.name;
        // A key for each: a backend may make it for one mode.
        let id = run.id();
        let way = Way::new(usage(), mode.parameters.clone());
        let material = (whole.0 == Call::ImportKey).then(|| {
            let bytes = pattern(whole.1.length_bits / 8);
            Material::clear(KeyClass::Symmetric, bytes)
        });
        let asked = (whole.0, &whole.1, &way);
        let created = match run.ask(&run.ctx(), &id, asked, false, material) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => continue,
            other => ok("making a key to encrypt with", other)?,
        };
        // As the server does: a backend with states of its own, a KMIP server
        // for one, uses a key only while it is Active.
        run.made_to_use(&id, &created)?;
        as_asked(&way, &created.facts)?;
        let fixed = !created.facts.parameters.is_empty();
        keys.push((id.clone(), created.clone()));
        let (id, key) = (&id, &created.key);
        one = Some((id.clone(), key.clone()));
        let crypt = |request: &Crypt<'_>| run.backend.crypt(&run.ctx(), id, key, request);

        let makes_iv = run.capabilities.makes_iv_of(&mode.parameters);
        let with_iv = mode.request(Direction::Encrypt, &plaintext, mode.iv);
        let mut without = with_iv.clone();
        without.iv = None;
        let first = crypt(if makes_iv { &without } else { &with_iv });
        let encrypted = match first {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                ensure!(
                    makes_iv || crypt(&without).is_err(),
                    "crypt, encrypting with {name}, refuses the IV of the request and chooses one \
                     if there is none: makes_iv does not say so"
                );
                ensure!(
                    !fixed,
                    "a key that was made to encrypt with {name} is refused when it does"
                );
                continue;
            }
            other => ok(&format!("crypt, encrypting with {name},"), other)?,
        };
        if makes_iv {
            refused(
                &format!("crypt, encrypting with {name} and an IV, which the backend chooses,"),
                crypt(&with_iv),
                &[ErrorKind::UnsupportedParameters],
            )?;
        }
        ensure!(
            *encrypted.data != plaintext,
            "encrypting with {name} gave the plaintext back"
        );
        // The tag travels apart from the ciphertext.
        if let Some(bytes) = mode.tag {
            let tag = encrypted.tag.as_deref().map(<[u8]>::len);
            ensure!(
                tag == Some(bytes) && encrypted.data.len() == plaintext.len(),
                "encrypting {} bytes with {name} gave {} bytes and a tag of {tag:?}: the \
                 contract asks for the tag of {bytes} bytes apart from the ciphertext",
                plaintext.len(),
                encrypted.data.len()
            );
        }
        // The IV the backend chose, if it chose one.
        let iv = encrypted.iv.as_deref().unwrap_or(mode.iv);
        let mut decrypt = mode.request(Direction::Decrypt, &encrypted.data, iv);
        decrypt.tag = encrypted.tag.as_deref();
        let decrypted = ok(&format!("crypt, decrypting with {name},"), crypt(&decrypt))?;
        ensure!(
            *decrypted.data == plaintext,
            "decrypting with {name} did not give back what was encrypted"
        );
        worked += 1;
        does.push(name);

        // A tag that does not verify gives no data.
        if let Some(tag) = &encrypted.tag {
            let mut wrong = tag.clone();
            wrong[0] ^= 1;
            let mut decrypt = mode.request(Direction::Decrypt, &encrypted.data, iv);
            decrypt.tag = Some(&wrong);
            refused(
                &format!("crypt, decrypting with {name} and a tag with a bit changed,"),
                crypt(&decrypt),
                &[ErrorKind::CryptoFailure],
            )?;
        }

        // Nor do additional data that are not the ones that were encrypted.
        if mode.aad.is_some() {
            let mut decrypt = mode.request(Direction::Decrypt, &encrypted.data, iv);
            decrypt.tag = encrypted.tag.as_deref();
            decrypt.aad = Some(b"other additional data");
            refused(
                &format!("crypt, decrypting with {name} and other additional data,"),
                crypt(&decrypt),
                &[ErrorKind::CryptoFailure],
            )?;
        }

        // With no IV, the backend chooses one and gives it, and not the
        // same one twice.
        let mut alone = Crypt::new(Direction::Encrypt, &mode.parameters, &plaintext);
        alone.aad = mode.aad;
        let what = format!("crypt, encrypting with {name} and no IV,");
        let first = ok(&what, crypt(&alone))?;
        let second = ok(&what, crypt(&alone))?;
        let (Some(chosen), Some(other)) = (&first.iv, &second.iv) else {
            return fail(format!(
                "encrypting with {name} and no IV, the backend did not give the IV it chose"
            ));
        };
        ensure!(
            chosen != other,
            "encrypting twice with {name} and no IV, the backend chose the same IV"
        );
        let mut decrypt = mode.request(Direction::Decrypt, &first.data, chosen);
        decrypt.tag = first.tag.as_deref();
        let decrypted = ok(
            &format!("crypt, decrypting with {name} and the IV the backend chose,"),
            crypt(&decrypt),
        )?;
        ensure!(
            *decrypted.data == plaintext,
            "what was encrypted with {name} and no IV does not decrypt with the IV the backend \
             gave"
        );

        // What it encrypts it decrypts, the most of it too.
        if mode.tag.is_some() {
            at_the_limit(run, &mode, (id, key), &mut notes)?;
        }

        // Long data: encrypted in three pieces, decrypted whole.
        let mut piece = mode.request(Direction::Encrypt, &plaintext[..16], mode.iv);
        if makes_iv {
            piece.iv = None;
        }
        piece.step = Step::Begin;
        let first = match crypt(&piece) {
            Err(error)
                if matches!(
                    error.kind,
                    ErrorKind::NotSupported | ErrorKind::UnsupportedParameters
                ) =>
            {
                notes.push(format!(
                    "the backend does not take long data in pieces with {name}"
                ));
                continue;
            }
            other => ok(
                &format!("crypt, the first piece of long data with {name},"),
                other,
            )?,
        };
        let stream = to_go_on(
            &format!("crypt, the first piece of long data with {name},"),
            first.stream.clone(),
        )?;
        let mut piece = Crypt::new(Direction::Encrypt, &mode.parameters, &plaintext[16..48]);
        piece.step = Step::Continue(stream);
        let second = ok(
            &format!("crypt, a middle piece of long data with {name},"),
            crypt(&piece),
        )?;
        let stream = to_go_on(
            &format!("crypt, a middle piece of long data with {name},"),
            second.stream.clone(),
        )?;
        let mut piece = Crypt::new(Direction::Encrypt, &mode.parameters, &plaintext[48..]);
        piece.step = Step::Finish(stream);
        let third = ok(
            &format!("crypt, the last piece of long data with {name},"),
            crypt(&piece),
        )?;
        // Long data that ended is known no more.
        refused(
            &format!("crypt, a piece of long data with {name} that had ended,"),
            crypt(&piece),
            &[ErrorKind::BadParameters],
        )?;

        let ciphertext = [&first.data[..], &second.data[..], &third.data[..]].concat();
        let iv = first.iv.as_deref().unwrap_or(mode.iv);
        let mut decrypt = mode.request(Direction::Decrypt, &ciphertext, iv);
        decrypt.tag = third.tag.as_deref();
        let decrypted = ok(
            &format!("crypt, decrypting what was encrypted in pieces with {name},"),
            crypt(&decrypt),
        )?;
        ensure!(
            *decrypted.data == plaintext,
            "what was encrypted in three pieces with {name} does not decrypt to the same"
        );
    }

    // With nothing said, as most clients ask for a key. A backend that makes it
    // for one way, and was told none, refuses.
    let way = Way {
        usage: usage(),
        parameters: Vec::new(),
    };
    let material = (whole.0 == Call::ImportKey).then(|| {
        let bytes = pattern(whole.1.length_bits / 8);
        Material::clear(KeyClass::Symmetric, bytes)
    });
    let id = run.id();
    let asked = (whole.0, &whole.1, &way);
    match run.ask(&run.ctx(), &id, asked, false, material) {
        Err(error) if error.kind == ErrorKind::UnsupportedParameters => {}
        other => {
            let created = ok("making a key with no Cryptographic Parameters", other)?;
            run.made_to_use(&id, &created)?;
            keys.push((id, created));
        }
    }
    // Each is good for all that the backend does, or for what its facts say.
    for (id, created) in &keys {
        let ways = &created.facts.parameters;
        for mode in modes().iter().filter(|mode| does.contains(&mode.name)) {
            let says = ways.iter().any(|way| is_the_way(way, &mode.parameters));
            if !ways.is_empty() && !says {
                continue;
            }
            let mut request = mode.request(Direction::Encrypt, &plaintext, mode.iv);
            if run.capabilities.makes_iv_of(&mode.parameters) {
                request.iv = None;
            }
            if let Err(error) = run.backend.crypt(&run.ctx(), id, &created.key, &request) {
                return fail(format!(
                    "a key is refused when it encrypts with {}, another is not, and the facts of \
                     the key do not say for which way of use the backend made it: {error}; they \
                     say {ways:?}",
                    mode.name
                ));
            }
        }
    }

    // Something no AES can do: an IV of three bytes.
    let [_, cbc] = modes();
    let mut impossible = Crypt::new(Direction::Encrypt, &cbc.parameters, &plaintext);
    impossible.iv = Some(&[0x1C; 3]);
    run.notes.extend(notes);
    let Some((id, key)) = one.filter(|_| worked > 0) else {
        return not_tried(
            "crypt is declared, but for none of the parameters the checker knows: AES-GCM with \
             a tag of 16 bytes, and AES-CBC with PKCS5 padding",
        );
    };
    refused(
        "crypt with AES-CBC and an IV of 3 bytes",
        run.backend.crypt(&run.ctx(), &id, &key, &impossible),
        &[ErrorKind::UnsupportedParameters, ErrorKind::BadParameters],
    )
}

/// Encrypts as much data as the backend takes, and decrypts it: the IV and the
/// tag that the request has then do not count. A backend behind a protocol whose
/// limit is of the whole message may take it in pieces alone, which a note says.
fn at_the_limit(
    run: &Run<'_>,
    mode: &Mode,
    (id, key): (&ObjectId, &KeyRef),
    notes: &mut Vec<String>,
) -> Checked {
    let crypt = |request: &Crypt<'_>| run.backend.crypt(&run.ctx(), id, key, request);
    let beside = mode.aad.map_or(0, <[u8]>::len);
    let most = run.capabilities.most_bytes(Call::Crypt) as usize;
    let most = most.saturating_sub(beside).min(LARGEST_ENCRYPTED);
    let clear = pattern(most as u32);
    let encrypt = |bytes: usize| {
        let mut request = Crypt::new(Direction::Encrypt, &mode.parameters, &clear[..bytes]);
        request.aad = mode.aad;
        match crypt(&request) {
            // Of this mode or this key it takes less.
            Err(error) if error.kind == ErrorKind::NoSpace => Ok(None),
            other => ok(
                &format!("crypt, encrypting {bytes} bytes with {},", mode.name),
                other,
            )
            .map(Some),
        }
    };
    // The most it takes: `bytes` are encrypted, and `too_many` are not.
    let (mut bytes, mut taken, mut too_many) = (most, encrypt(most)?, most);
    if taken.is_none() {
        bytes = 0;
        while too_many - bytes > 1 {
            let middle = bytes + (too_many - bytes) / 2;
            match encrypt(middle)? {
                Some(encrypted) => (bytes, taken) = (middle, Some(encrypted)),
                None => too_many = middle,
            }
        }
    }
    let Some(encrypted) = taken else {
        return Ok(());
    };
    let iv = encrypted.iv.as_deref().unwrap_or(mode.iv);
    let mut request = mode.request(Direction::Decrypt, &encrypted.data, iv);
    request.tag = encrypted.tag.as_deref();
    let what = format!(
        "crypt, decrypting the most it encrypts with {}, {bytes} bytes,",
        mode.name
    );
    let decrypted = match crypt(&request) {
        Err(error) if error.kind == ErrorKind::NoSpace => {
            let (first, rest) = encrypted.data.split_at(encrypted.data.len() / 2);
            let mut piece = mode.request(Direction::Decrypt, first, iv);
            piece.step = Step::Begin;
            let begun = crypt(&piece)
                .ok()
                .and_then(|first| first.stream.clone().zip(Some(first)));
            let Some((stream, first)) = begun else {
                return fail(format!(
                    "{what} failed: {error}. It is lost: max_message_bytes, or limits, is to say \
                     less, so that it is not encrypted"
                ));
            };
            let mut piece = Crypt::new(Direction::Decrypt, &mode.parameters, rest);
            (piece.step, piece.tag) = (Step::Finish(stream), encrypted.tag.as_deref());
            let last = ok(&format!("{what} in two pieces,"), crypt(&piece))?;
            notes.push(format!(
                "the most it encrypts with {}, {bytes} bytes, decrypts in pieces and not whole",
                mode.name
            ));
            Secret::new([&first.data[..], &last.data[..]].concat())
        }
        whole => ok(&what, whole)?.data,
    };
    ensure!(
        *decrypted == clear[..bytes],
        "{what} does not give back what was encrypted"
    );
    Ok(())
}

// --- 7 ------------------------------------------------------------------------

fn unknown_feature_refused(run: &mut Run<'_>) -> Checked {
    let must = [Feature("kmipkit-plugin-check.nobody-knows-this".to_owned())];
    let mut ctx = run.ctx();
    ctx.must = &must;
    let what = "a call with a feature the backend does not understand";

    refused(
        &format!("describe_key, as {what},"),
        run.backend.describe_key(&ctx, &run.id(), &no_key()),
        &[ErrorKind::MustUnderstand],
    )?;

    let id = run.id();
    match run.request(&ctx, &id, false) {
        None => return Ok(()),
        Some((_, Err(error))) if error.kind == ErrorKind::MustUnderstand => {}
        Some((_, Err(error))) => {
            return fail(format!(
                "a creation, as {what}, answered {error}; the contract asks for MustUnderstand"
            ));
        }
        Some((_, Ok(created))) => {
            run.made.push((id, created.key));
            return fail(format!("a creation, as {what}, created a key"));
        }
    }
    run.left_nothing(&id, "a creation that was refused")
}

// --- 8 ------------------------------------------------------------------------

fn expired_deadline(run: &mut Run<'_>) -> Checked {
    let now = Instant::now();
    let passed = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
    let mut ctx = run.ctx();
    ctx.deadline = passed;

    let started = Instant::now();
    let _ = run.backend.health(passed);
    ensure!(
        started.elapsed() < AT_ONCE,
        "health took {:?} with a deadline that had passed",
        started.elapsed()
    );

    let id = run.id();
    let started = Instant::now();
    let answer = run.request(&ctx, &id, false);
    let took = started.elapsed();
    match answer {
        None => {
            // A backend that creates nothing: any call, to see it return.
            let started = Instant::now();
            let _ = run.backend.describe_key(&ctx, &id, &no_key());
            ensure!(
                started.elapsed() < AT_ONCE,
                "describe_key took {:?} with a deadline that had passed",
                started.elapsed()
            );
            return Ok(());
        }
        Some((_, Ok(created))) => {
            run.made.push((id, created.key));
            return fail("a creation that arrived after its deadline was done all the same");
        }
        Some((_, Err(error))) => ensure!(
            matches!(
                error.kind,
                ErrorKind::Unavailable | ErrorKind::OutcomeUnknown
            ),
            "a creation that arrived after its deadline answered {error}; the contract asks for \
             Unavailable, or for OutcomeUnknown if something may have been done"
        ),
    }
    ensure!(
        took < AT_ONCE,
        "a creation that arrived after its deadline took {took:?} to return"
    );
    run.left_nothing(&id, "a creation that arrived after its deadline")?;

    // A key that is there: a call that arrives late says nothing of it, and
    // does not destroy it.
    let made = run.make(false)?;
    let late = [ErrorKind::Unavailable, ErrorKind::OutcomeUnknown];
    let describe = run.backend.describe_key(&ctx, &made.id, &made.key);
    refused("describe_key, after its deadline,", describe, &late)?;
    let destroy = run.backend.destroy_key(&ctx, &made.id, &made.key);
    refused("destroy_key, after its deadline,", destroy, &late)?;
    ok(
        "describe_key of a key whose destruction arrived after its deadline",
        run.describe(&made),
    )?;
    Ok(())
}

// --- 9 ------------------------------------------------------------------------

fn states(run: &mut Run<'_>) -> Checked {
    if !run.keeps(Tag::State) {
        return skip("the backend keeps no state of its own");
    }
    let made = run.make(false)?;
    let state = |facts: &KeyFacts| {
        facts.kept.iter().find_map(|attribute| match attribute {
            Attribute::State(state) => Some(*state),
            _ => None,
        })
    };
    let is = |facts: &KeyFacts, expected: State| state(facts) == Some(Enumerated::Known(expected));
    let set = |change: &StateChange| {
        run.backend
            .set_state(&run.ctx(), &made.id, &made.key, change)
    };

    ensure!(
        is(&made.facts, State::PreActive),
        "a new key is Pre-Active; the kept attributes of its facts say {:?}",
        state(&made.facts)
    );
    // Such a backend uses a key only while it is Active.
    if let Some(early) = run.used_as_made(&made) {
        refused(
            "a use of a key that is Pre-Active",
            early,
            &[ErrorKind::WrongState, ErrorKind::UnsupportedParameters],
        )?;
    }
    ok(
        "set_state, activating a new key,",
        set(&StateChange::Activate),
    )?;
    let facts = ok("describe_key", run.describe(&made))?;
    ensure!(
        is(&facts, State::Active),
        "after the key was activated, describe_key says its state is {:?}",
        state(&facts)
    );
    ok(
        "set_state, revoking a key as compromised,",
        set(&compromised()),
    )?;
    let facts = ok("describe_key", run.describe(&made))?;
    ensure!(
        is(&facts, State::Compromised),
        "after the key was revoked as compromised, describe_key says its state is {:?}",
        state(&facts)
    );
    refused(
        "set_state, activating a compromised key,",
        set(&StateChange::Activate),
        &[ErrorKind::WrongState],
    )?;

    // Deactivate, and a Revoke that is not a compromise, both take an
    // active key to Deactivated.
    let superseded = StateChange::Revoke {
        reason: RevocationReasonCode::Superseded.into(),
        compromised_at: None,
        message: Some("kmipkit-plugin-check".to_owned()),
    };
    for (name, change) in [
        ("deactivated", StateChange::Deactivate),
        ("revoked as superseded", superseded),
    ] {
        let made = run.make(false)?;
        let set = |change: &StateChange| {
            run.backend
                .set_state(&run.ctx(), &made.id, &made.key, change)
        };
        ok(
            "set_state, activating a new key,",
            set(&StateChange::Activate),
        )?;
        ok(
            &format!("set_state, of an active key that is {name},"),
            set(&change),
        )?;
        let facts = ok("describe_key", run.describe(&made))?;
        ensure!(
            is(&facts, State::Deactivated),
            "after an active key was {name}, describe_key says its state is {:?}",
            state(&facts)
        );
    }
    Ok(())
}

// --- 10 -----------------------------------------------------------------------

fn listing(run: &mut Run<'_>) -> Checked {
    if run.capabilities.listing == Listing::No {
        return skip("the backend does not list its keys");
    }
    let made = [run.make(false)?, run.make(false)?, run.make(false)?];

    let mut listed: Vec<Found> = Vec::new();
    let mut after: Option<Cursor> = None;
    for page in 0.. {
        ensure!(
            page < MOST_PAGES,
            "list_keys did not end after {MOST_PAGES} pages"
        );
        // Small pages first, to see more than one; then large ones, for a
        // backend that already holds many keys.
        let limit = if page < 2 { 2 } else { 200 };
        let list = run.backend.list_keys(&run.ctx(), after.as_ref(), limit);
        let answer = ok("list_keys", list)?;
        ensure!(
            answer.keys.len() <= limit as usize,
            "a page of at most {limit} keys has {}",
            answer.keys.len()
        );
        listed.extend(answer.keys);
        match answer.next {
            None => break,
            Some(next) => {
                ensure!(
                    next.0.len() <= Cursor::MAX_BYTES,
                    "list_keys gave a cursor of {} bytes, and it may have {}",
                    next.0.len(),
                    Cursor::MAX_BYTES
                );
                ensure!(
                    after.as_ref() != Some(&next),
                    "list_keys gave the same cursor twice: the listing does not advance"
                );
                after = Some(next);
            }
        }
    }

    for key in &made {
        let entries: Vec<&Found> = listed
            .iter()
            .filter(|found| found.key == key.key || found.id.as_ref() == Some(&key.id))
            .collect();
        ensure!(
            entries.len() == 1,
            "list_keys shows a key the checker created {} times, not once",
            entries.len()
        );
        ensure!(
            !run.capabilities.labels || entries[0].id.as_ref() == Some(&key.id),
            "list_keys shows a key without the label it was created with: {:?}",
            entries[0]
        );
    }
    Ok(())
}

// --- 11 -----------------------------------------------------------------------

fn concurrent_calls(run: &mut Run<'_>) -> Checked {
    let made = run.make(false)?;
    let declared = run.capabilities.max_concurrent;
    let callers = declared.min(MOST_CALLERS) as usize;
    if declared > MOST_CALLERS {
        run.note(format!(
            "max_concurrent is {declared}; the checker made {MOST_CALLERS} calls at the same time"
        ));
    }

    let alone = ok("describe_key", run.describe(&made))?;
    let barrier = Barrier::new(callers);
    let call = || {
        // All the callers leave together.
        barrier.wait();
        run.describe(&made)
    };
    let answers: Vec<Result<KeyFacts, BackendError>> = thread::scope(|scope| {
        let callers: Vec<_> = (0..callers).map(|_| scope.spawn(call)).collect();
        callers
            .into_iter()
            .map(|caller| {
                caller.join().unwrap_or_else(|_| {
                    Err(BackendError::new(ErrorKind::Internal, "the call panicked"))
                })
            })
            .collect()
    });
    for answer in answers {
        let facts = ok(
            &format!("describe_key, one of {callers} calls at the same time,"),
            answer,
        )?;
        ensure!(
            facts == alone,
            "one of {callers} calls at the same time did not answer what a call alone does: \
             {facts:?}"
        );
    }
    Ok(())
}

// --- 12 -----------------------------------------------------------------------

/// The key pairs the checker knows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Rsa,
    P256,
    Ed25519,
}

impl KeyKind {
    const ALL: [KeyKind; 3] = [KeyKind::Rsa, KeyKind::P256, KeyKind::Ed25519];

    fn name(self) -> &'static str {
        match self {
            KeyKind::Rsa => "RSA of 2048 bits",
            KeyKind::P256 => "EC on P-256",
            KeyKind::Ed25519 => "Ed25519",
        }
    }

    fn spec(self) -> KeySpec {
        let (algorithm, bits) = match self {
            KeyKind::Rsa => (CryptographicAlgorithm::Rsa, 2048),
            KeyKind::P256 => (CryptographicAlgorithm::Ec, 256),
            KeyKind::Ed25519 => (CryptographicAlgorithm::Ed25519, 256),
        };
        let mut spec = KeySpec::new(KeyClass::Private, Some(algorithm.into()), bits);
        spec.curve = (self == KeyKind::P256).then(|| RecommendedCurve::P256.into());
        spec
    }

    /// The kind of a private key, if the checker knows it.
    fn of(spec: &KeySpec) -> Option<KeyKind> {
        KeyKind::ALL.into_iter().find(|kind| kind.spec() == *spec)
    }

    /// A key of this kind that is not of the backend.
    fn generate(self) -> Result<PKey<Private>, openssl::error::ErrorStack> {
        match self {
            KeyKind::Rsa => PKey::from_rsa(Rsa::generate(2048)?),
            KeyKind::P256 => {
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
                PKey::from_ec_key(EcKey::generate(&group)?)
            }
            KeyKind::Ed25519 => PKey::generate_ed25519(),
        }
    }

    fn is(self, key: &PKey<Public>) -> bool {
        match self {
            KeyKind::Rsa => key.id() == Id::RSA && key.bits() == 2048,
            KeyKind::P256 => key
                .ec_key()
                .is_ok_and(|key| key.group().curve_name() == Some(Nid::X9_62_PRIME256V1)),
            KeyKind::Ed25519 => key.id() == Id::ED25519,
        }
    }

    /// The ways to sign the checker tries, as the server settles them.
    fn schemes(self) -> Vec<Scheme> {
        let parameters = CryptographicParameters::new()
            .cryptographic_algorithm(self.spec().algorithm.unwrap_or(aes()));
        let sha256 = parameters
            .clone()
            .hashing_algorithm(HashingAlgorithm::Sha256);
        match self {
            KeyKind::Rsa => {
                let mut pss = sha256.clone().padding_method(PaddingMethod::Pss);
                pss.mask_generator = Some(MaskGenerator::Mgf1.into());
                pss.mask_generator_hashing_algorithm = Some(HashingAlgorithm::Sha256.into());
                pss.salt_length = Some(32);
                vec![
                    Scheme {
                        name: "RSA PKCS#1 v1.5 and SHA-256",
                        parameters: sha256.padding_method(PaddingMethod::Pkcs1V1_5),
                        padding: Some(Padding::PKCS1),
                    },
                    Scheme {
                        name: "RSA PSS and SHA-256",
                        parameters: pss,
                        padding: Some(Padding::PKCS1_PSS),
                    },
                ]
            }
            KeyKind::P256 => vec![Scheme {
                name: "ECDSA on P-256 and SHA-256",
                parameters: sha256,
                padding: None,
            }],
            KeyKind::Ed25519 => vec![Scheme {
                name: "Ed25519",
                parameters,
                padding: None,
            }],
        }
    }
}

/// A way to sign, and how OpenSSL does the same.
struct Scheme {
    name: &'static str,
    parameters: CryptographicParameters,
    padding: Option<Padding>,
}

impl Scheme {
    fn hashes(&self) -> bool {
        self.parameters.hashing_algorithm.is_some()
    }

    /// Signs without the backend. `mask`: the hash of the mask of PSS.
    fn sign(
        &self,
        key: &PKey<Private>,
        data: &[u8],
        mask: MessageDigest,
    ) -> Result<Vec<u8>, openssl::error::ErrorStack> {
        let mut signer = match self.hashes() {
            true => Signer::new(MessageDigest::sha256(), key)?,
            false => Signer::new_without_digest(key)?,
        };
        if let Some(padding) = self.padding {
            signer.set_rsa_padding(padding)?;
            if padding == Padding::PKCS1_PSS {
                signer.set_rsa_pss_saltlen(RsaPssSaltlen::custom(32))?;
                signer.set_rsa_mgf1_md(mask)?;
            }
        }
        signer.sign_oneshot_to_vec(data)
    }

    /// Verifies without the backend.
    fn verifies(&self, key: &PKey<Public>, data: &[u8], signature: &[u8]) -> bool {
        let verified = || {
            let mut verifier = match self.hashes() {
                true => Verifier::new(MessageDigest::sha256(), key)?,
                false => Verifier::new_without_digest(key)?,
            };
            if let Some(padding) = self.padding {
                verifier.set_rsa_padding(padding)?;
                if padding == Padding::PKCS1_PSS {
                    verifier.set_rsa_pss_saltlen(RsaPssSaltlen::custom(32))?;
                    verifier.set_rsa_mgf1_md(MessageDigest::sha256())?;
                }
            }
            verifier.verify_oneshot(signature, data)
        };
        verified().unwrap_or(false)
    }
}

/// The text of an error of OpenSSL in the checker itself.
fn own<T>(result: Result<T, openssl::error::ErrorStack>) -> Result<T, Stop> {
    result.or_else(|error| fail(format!("the checker could not do it with OpenSSL: {error}")))
}

/// The answer to a piece that is not the last. `None`: the backend does not
/// take long data.
fn begun<T>(
    call: &str,
    answer: Result<T, BackendError>,
    stream: impl Fn(T) -> Option<StreamRef>,
) -> Result<Option<StreamRef>, Stop> {
    match answer {
        Err(error)
            if matches!(
                error.kind,
                ErrorKind::NotSupported | ErrorKind::UnsupportedParameters
            ) =>
        {
            Ok(None)
        }
        other => to_go_on(call, stream(ok(call, other)?)).map(Some),
    }
}

/// The reference to go on with, which the answer to a piece that is not the
/// last must have.
fn to_go_on(call: &str, stream: Option<StreamRef>) -> Result<StreamRef, Stop> {
    match stream {
        Some(stream) if stream.0.len() <= StreamRef::MAX_BYTES => Ok(stream),
        Some(stream) => fail(format!(
            "{call} gave a stream reference of {} bytes, and it may have {}",
            stream.0.len(),
            StreamRef::MAX_BYTES
        )),
        None => fail(format!("{call} gave no stream reference to go on with")),
    }
}

impl Run<'_> {
    /// Whether the backend declares a call for keys like this one, or for
    /// any.
    fn declares_for(&self, call: Call, spec: &KeySpec) -> bool {
        self.capabilities.declares_for(call, spec)
    }

    /// Takes note of a new key, and activates it as the server does before
    /// it uses one.
    fn made_to_use(&mut self, id: &ObjectId, created: &Created) -> Checked {
        self.made.push((id.clone(), created.key.clone()));
        if self.keeps(Tag::State) {
            let activate =
                self.backend
                    .set_state(&self.ctx(), id, &created.key, &StateChange::Activate);
            ok("set_state, activating the key to use it,", activate)?;
        }
        Ok(())
    }
}

fn signatures(run: &mut Run<'_>) -> Checked {
    let mut tried = 0;
    for kind in KeyKind::ALL {
        let spec = kind.spec();
        let schemes = kind.schemes();
        // A pair the backend makes, and one that is brought to it.
        for call in [Call::CreateKeyPair, Call::ImportKey] {
            if !run.declares_for(call, &spec) {
                continue;
            }
            // One key for every way to sign, or one for each if the backend makes
            // it for one.
            let mut pairs = Vec::from_iter(pair_that_signs(run, kind, call, &schemes)?);
            if pairs.is_empty() && schemes.len() > 1 {
                for scheme in schemes.chunks(1) {
                    pairs.extend(pair_that_signs(run, kind, call, scheme)?);
                }
            }
            let does = |scheme| pairs.iter().any(|pair| pair.does.contains(scheme));
            let mut lacks = pairs.iter().flat_map(|pair| &pair.lacks);
            if let Some(hidden) = lacks.find(|scheme| does(scheme)) {
                return fail(format!(
                    "a private key does not sign with {hidden}, another does, and the facts of \
                     the first do not say for which way of use the backend made it"
                ));
            }
            // `supports` is a coarse filter, and the refusal has the last word.
            if pairs.is_empty() && call == Call::CreateKeyPair {
                run.note(format!("the backend makes no pair of {}", kind.name()));
            }
            tried += pairs.len();
        }
        if run.declares_for(Call::Verify, &spec) {
            tried += usize::from(verify_with(run, kind)?);
        }
    }
    tried += curves::other_curves(run)?;
    tried += usize::from(oaep(run)?);
    let declared = [Call::CreateKeyPair, Call::Sign, Call::Verify];
    if tried == 0 && !declared.into_iter().any(|call| run.declares(call)) {
        return skip("neither create_key_pair, sign nor verify is declared");
    }
    if tried == 0 {
        return not_tried(
            "no private key is made or imported, and the backend is given no signature, of the \
             kinds the checker knows: RSA of 2048 bits, EC on P-256 and Ed25519",
        );
    }
    Ok(())
}

/// OAEP undone in one way, as the server settles its parameters.
fn undone_by(way: &Oaep) -> CryptographicParameters {
    let mut parameters = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .padding_method(PaddingMethod::Oaep);
    parameters.hashing_algorithm = Some(way.hash);
    parameters.mask_generator = Some(MaskGenerator::Mgf1.into());
    parameters.mask_generator_hashing_algorithm = Some(way.mask_hash);
    parameters
}

/// The other way round: what a key was made for, if it is OAEP with MGF1.
fn oaep_of(parameters: &CryptographicParameters) -> Option<Oaep> {
    let is = parameters.padding_method == Some(PaddingMethod::Oaep.into());
    let hash = parameters.hashing_algorithm.filter(|_| is)?.known()?;
    let mask = parameters.mask_generator_hashing_algorithm;
    // The default of KMIP for the mask.
    let mask = mask.map_or(Some(HashingAlgorithm::Sha1), |mask| mask.known())?;
    Some(Oaep::new(hash, mask))
}

/// Encrypts with OpenSSL and a public key. `None`: with a hash the checker does
/// not know.
fn sealed(
    public: &PKey<Public>,
    way: &Oaep,
    label: Option<&[u8]>,
    data: &[u8],
) -> Result<Option<Vec<u8>>, Stop> {
    let md = |named: Enumerated<HashingAlgorithm>| -> Option<&'static MdRef> {
        Some(match named.known()? {
            HashingAlgorithm::Sha1 => Md::sha1(),
            HashingAlgorithm::Sha224 => Md::sha224(),
            HashingAlgorithm::Sha256 => Md::sha256(),
            HashingAlgorithm::Sha384 => Md::sha384(),
            HashingAlgorithm::Sha512 => Md::sha512(),
            _ => return None,
        })
    };
    let Some((hash, mask)) = md(way.hash).zip(md(way.mask_hash)) else {
        return Ok(None);
    };
    let mut encrypted = Vec::new();
    own(PkeyCtx::new(public).and_then(|mut ctx| {
        ctx.encrypt_init()?;
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
        ctx.set_rsa_oaep_md(hash)?;
        ctx.set_rsa_mgf1_md(mask)?;
        if let Some(label) = label {
            ctx.set_rsa_oaep_label(label)?;
        }
        ctx.encrypt_to_vec(data, &mut encrypted)
    }))?;
    Ok(Some(encrypted))
}

/// What a private key signs with, and what it does not, of what its facts say
/// or, if they say nothing, of all.
struct Signs {
    does: Vec<&'static str>,
    lacks: Vec<&'static str>,
}

/// Makes a pair to sign in these ways, and signs with it. `None`: the backend has
/// no such key.
fn pair_that_signs(
    run: &mut Run<'_>,
    kind: KeyKind,
    call: Call,
    schemes: &[Scheme],
) -> Result<Option<Signs>, Stop> {
    let spec = kind.spec();
    let parameters = schemes.iter().map(|scheme| scheme.parameters.clone());
    let way = Way {
        usage: CryptographicUsageMask::SIGN,
        parameters: parameters.collect(),
    };
    let brought = match call {
        Call::ImportKey => {
            let key = own(kind.generate())?;
            let pkcs8 = own(key.private_key_to_pkcs8())?;
            Some((key, pkcs8))
        }
        _ => None,
    };
    let material = brought
        .as_ref()
        .map(|(_, pkcs8)| Material::clear(KeyClass::Private, pkcs8.clone()));
    let id = run.id();
    let asked = (call, &spec, &way);
    let what = match call {
        Call::ImportKey => "import_key",
        _ => "create_key_pair",
    };
    let created = match run.ask(&run.ctx(), &id, asked, brought.is_some(), material) {
        Err(error) if error.kind == ErrorKind::UnsupportedParameters => return Ok(None),
        other => ok(&format!("{what}, {},", kind.name()), other)?,
    };
    run.made.push((id.clone(), created.key.clone()));
    let public = public_half(kind, what, &created.facts)?;
    as_asked(&way, &created.facts)?;
    match &brought {
        None => {
            ensure!(
                !created.facts.extractable,
                "the checker asked for a private key that never leaves the backend, and its facts \
                 say it is extractable"
            );
            let described = run.backend.describe_key(&run.ctx(), &id, &created.key);
            ensure!(
                ok("describe_key", described)? == created.facts,
                "describe_key does not give the facts create_key_pair gave"
            );
            if run.declares(Call::FindKey) {
                let found = ok("find_key", run.backend.find_key(&run.ctx(), &id))?;
                ensure!(
                    found.len() == 1 && found[0].key == created.key,
                    "find_key finds {} keys by the identifier of a pair: a pair is one key, the \
                     private one",
                    found.len()
                );
            }
        }
        Some((key, pkcs8)) => {
            ensure!(
                public.public_eq(key),
                "the public key in the facts of an imported private key is not its own"
            );
            if run.declares_for(Call::ExportKey, &spec) {
                let material = run.backend.export_key(&run.ctx(), &id, &created.key);
                let material = ok("export_key of a private key", material)?;
                ensure!(
                    material.class == KeyClass::Private && *material.bytes == *pkcs8,
                    "export_key did not give back the PKCS#8 import_key was given"
                );
            }
        }
    }
    run.made.pop();
    run.made_to_use(&id, &created)?;
    sign_with(run, kind, (&id, &created), &public).map(Some)
}

/// Decrypts with a private key what OpenSSL encrypted with its public key,
/// in each way the backend says it has. The key is another than those that
/// sign: a key has one use (NIST SP 800-57 Part 1 Rev. 5, section 5.2).
/// `false`: the backend does not do it.
fn oaep(run: &mut Run<'_>) -> Result<bool, Stop> {
    if !run.declares_for(Call::Crypt, &KeyKind::Rsa.spec()) {
        return Ok(false);
    }
    let sha256 = HashingAlgorithm::Sha256;
    let ways = match run.capabilities.oaep.is_empty() {
        // It says that it has them all: the default of KMIP for the mask, and
        // the hash of the data.
        true => vec![
            Oaep::new(sha256, HashingAlgorithm::Sha1),
            Oaep::new(sha256, sha256),
        ],
        false => run.capabilities.oaep.clone(),
    };
    let spec = KeyKind::Rsa.spec();
    let makes = [Call::CreateKeyPair, Call::ImportKey];
    if !makes.into_iter().any(|call| run.declares_for(call, &spec)) {
        return Ok(false);
    }
    // One key for them all, or one for each if the backend makes it for one. And
    // one with nothing said, as most clients ask for it.
    let mut tried = Vec::from_iter(undoes(run, &ways, &ways)?);
    if tried.is_empty() {
        for way in ways.chunks(1) {
            tried.extend(undoes(run, way, &ways)?);
        }
    }
    tried.extend(undoes(run, &[], &ways)?);
    if tried.is_empty() {
        run.note("the backend has no RSA key of 2048 bits that decrypts");
    }
    Ok(tried.contains(&true))
}

/// One key, made to be used in the ways that are `asked`, and what is encrypted
/// for it: in the ways its facts say or, if they say none, in `all`. `None`: the
/// backend has no such key.
fn undoes(run: &mut Run<'_>, asked: &[Oaep], all: &[Oaep]) -> Result<Option<bool>, Stop> {
    let kind = KeyKind::Rsa;
    let spec = kind.spec();
    let way = Way {
        usage: CryptographicUsageMask::DECRYPT,
        parameters: asked.iter().map(undone_by).collect(),
    };
    let id = run.id();
    let (call, material) = if run.declares_for(Call::CreateKeyPair, &spec) {
        (Call::CreateKeyPair, None)
    } else {
        let pkcs8 = own(own(kind.generate())?.private_key_to_pkcs8())?;
        let material = Material::clear(KeyClass::Private, pkcs8);
        (Call::ImportKey, Some(material))
    };
    let created = match run.ask(&run.ctx(), &id, (call, &spec, &way), false, material) {
        Err(error) if error.kind == ErrorKind::UnsupportedParameters => return Ok(None),
        other => ok("a key pair that decrypts", other)?,
    };
    run.made_to_use(&id, &created)?;
    let public = public_half(kind, "a key pair that decrypts", &created.facts)?;
    as_asked(&way, &created.facts)?;
    let fixed = &created.facts.parameters;
    let ways = match fixed.is_empty() {
        true => all.to_vec(),
        false => fixed.iter().filter_map(oaep_of).collect(),
    };

    let data = pattern(28);
    let mut tried = false;
    for way in &ways {
        let parameters = undone_by(way);
        let name = format!("OAEP with {}, and {} for the mask", way.hash, way.mask_hash);
        let Some(encrypted) = sealed(&public, way, None, &data)? else {
            run.note(format!("the checker does not know {name}"));
            continue;
        };
        let decrypt = |label: Option<&[u8]>, data: &[u8]| {
            let mut parameters = parameters.clone();
            parameters.p_source = label.map(<[u8]>::to_vec);
            let request = Crypt::new(Direction::Decrypt, &parameters, data);
            run.backend.crypt(&run.ctx(), &id, &created.key, &request)
        };
        let clear = match decrypt(None, &encrypted) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                return fail(format!(
                    "crypt, {name}, is refused, and neither the capabilities nor the facts of the \
                     key say that it would be: what the server encrypts so with the public key is \
                     lost. `oaep` says which ways there are, and `KeyFacts::parameters` the one a \
                     key was made for"
                ));
            }
            other => ok(&format!("crypt, {name},"), other)?,
        };
        tried = true;
        ensure!(
            *clear.data == data,
            "crypt, {name}, does not give back what was encrypted"
        );
        let mut changed = encrypted.clone();
        changed[255] ^= 1;
        let mut wrong = vec![("a bit changed", decrypt(None, &changed))];
        // A backend that takes no label has nothing to say of one.
        if way.p_source || run.capabilities.oaep.is_empty() {
            let label: Option<&[u8]> = Some(b"a label");
            if let Some(labelled) = sealed(&public, way, label, &data)? {
                let what = format!("crypt, {name} and a label,");
                let clear = ok(&what, decrypt(label, &labelled))?;
                ensure!(
                    *clear.data == data,
                    "{what} does not give back what was encrypted"
                );
            }
            wrong.push(("another label", decrypt(label, &encrypted)));
        }
        let mut failures = Vec::new();
        for (what, answer) in wrong {
            failures.push(answer.as_ref().err().cloned());
            refused(
                &format!("crypt, {name}, of data with {what},"),
                answer,
                &[ErrorKind::CryptoFailure],
            )?;
        }
        ensure!(
            failures.iter().all(|failure| *failure == failures[0]),
            "how a decryption with {name} fails says why, which gives the message away"
        );
    }
    Ok(Some(tried))
}

/// The public key in the facts of a private one, which must be there.
fn public_half(kind: KeyKind, call: &str, facts: &KeyFacts) -> Result<PKey<Public>, Stop> {
    let Some(public) = &facts.public_key else {
        return fail(format!("the facts {call} gave have no public key"));
    };
    match PKey::public_key_from_der(public) {
        Ok(key) if kind.is(&key) && facts.spec == kind.spec() => Ok(key),
        _ => fail(format!(
            "{call} was asked for {}, and gave another key, or a public key that is not a DER \
             SubjectPublicKeyInfo: {:?}",
            kind.name(),
            facts.spec
        )),
    }
}

/// Signs with a key of the backend in every way it has, and looks at each
/// signature without it. One that was made for a way has to have it.
fn sign_with(
    run: &mut Run<'_>,
    kind: KeyKind,
    (id, created): (&ObjectId, &Created),
    public: &PKey<Public>,
) -> Result<Signs, Stop> {
    let mut signs = Signs {
        does: Vec::new(),
        lacks: Vec::new(),
    };
    if !run.declares_for(Call::Sign, &kind.spec()) {
        return Ok(signs);
    }
    let (key, fixed) = (&created.key, &created.facts.parameters);
    let data = pattern(100);
    let mut notes = Vec::new();
    for scheme in kind.schemes() {
        let name = scheme.name;
        let says = fixed.iter().any(|way| is_the_way(way, &scheme.parameters));
        if !fixed.is_empty() && !says {
            continue;
        }
        let sign = |step: Step, input: ToSign<'_>| {
            let mut request = Sign::new(&scheme.parameters, input);
            request.step = step;
            run.backend.sign(&run.ctx(), id, key, &request)
        };
        let whole = match sign(Step::Whole, ToSign::Data(&data)) {
            Err(error) if fixed.is_empty() && error.kind == ErrorKind::UnsupportedParameters => {
                notes.push(format!("the backend does not sign with {name}"));
                signs.lacks.push(name);
                continue;
            }
            other => ok(&format!("sign, with {name},"), other)?,
        };
        signs.does.push(name);
        let right = |what: &str, signature: Option<Vec<u8>>| {
            let Some(signature) = signature else {
                return fail(format!("sign, with {name}, gave no signature of {what}"));
            };
            ensure!(
                scheme.verifies(public, &data, &signature),
                "the signature of {what}, with {name}, does not verify with the public key of the \
                 pair"
            );
            Ok(())
        };
        right("whole data", whole.signature)?;

        if scheme.hashes() {
            let digest = own(openssl::hash::hash(MessageDigest::sha256(), &data))?;
            match sign(Step::Whole, ToSign::Digest(&digest)) {
                // It signs with the hash inside, and only data.
                Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                    notes.push(format!("the backend does not sign a digest with {name}"));
                }
                other => {
                    let signed = ok(&format!("sign, a digest, with {name},"), other)?;
                    right("a digest", signed.signature)?;
                    let what = "a digest of 20 bytes that is said to be SHA-256";
                    refused(
                        &format!("sign, with {name}, {what},"),
                        sign(Step::Whole, ToSign::Digest(&digest[..20])),
                        &[ErrorKind::BadParameters],
                    )?;
                }
            }
        }

        let mut more = scheme.parameters.clone();
        more.context_string = Some(b"a context".to_vec());
        let request = Sign::new(&more, ToSign::Data(&data));
        refused(
            &format!("sign, with {name} and a Context String, which would change the signature,"),
            run.backend.sign(&run.ctx(), id, key, &request),
            &[ErrorKind::UnsupportedParameters],
        )?;

        let first = format!("sign, the first piece of long data with {name},");
        let begin = sign(Step::Begin, ToSign::Data(&data[..10]));
        let Some(stream) = begun(&first, begin, |signed| signed.stream)? else {
            // What hashes by itself takes the data whole.
            if scheme.hashes() {
                notes.push(format!(
                    "the backend does not sign long data in pieces with {name}"
                ));
            }
            continue;
        };
        let middle = format!("sign, a middle piece of long data with {name},");
        let next = sign(Step::Continue(stream), ToSign::Data(&data[10..90]));
        let Some(stream) = begun(&middle, next, |signed| signed.stream)? else {
            return fail(format!("{middle} was refused after the first"));
        };
        let last = sign(Step::Finish(stream), ToSign::Data(&data[90..]));
        let last = ok(
            &format!("sign, the last piece of long data with {name},"),
            last,
        )?;
        right("data in pieces", last.signature)?;
    }
    // In none of them, perhaps: the notes say so, and the key was made. Two keys
    // say the same once.
    notes.retain(|note| !run.notes.contains(note));
    run.notes.extend(notes);
    Ok(signs)
}

/// Gives the backend signatures it did not make: right ones, and wrong
/// ones. `false`: it verifies in none of the ways the checker knows, and the
/// notes say so.
fn verify_with(run: &mut Run<'_>, kind: KeyKind) -> Result<bool, Stop> {
    let (key, other) = (own(kind.generate())?, own(kind.generate())?);
    let (public, other) = (
        own(key.public_key_to_der())?,
        own(other.public_key_to_der())?,
    );
    let data = pattern(100);
    let mut worked = 0;
    let mut notes = Vec::new();
    for scheme in kind.schemes() {
        let name = scheme.name;
        let signature = own(scheme.sign(&key, &data, MessageDigest::sha256()))?;
        let verify = |parameters: &CryptographicParameters,
                      step: Step,
                      public: &[u8],
                      input: ToSign<'_>,
                      signature: Option<&[u8]>| {
            let mut request = Verify::new(public, parameters, input, &[]);
            request.step = step;
            request.signature = signature;
            run.backend.verify(&run.ctx(), &request)
        };
        let whole = |public: &[u8], data: &[u8], signature: &[u8]| {
            let input = ToSign::Data(data);
            verify(
                &scheme.parameters,
                Step::Whole,
                public,
                input,
                Some(signature),
            )
        };
        match whole(&public, &data, &signature) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                notes.push(format!("the backend does not verify {name}"));
                continue;
            }
            answer => ensure!(
                ok(&format!("verify, with {name},"), answer)?.valid == Some(true),
                "verify, with {name}, does not say that a right signature is valid"
            ),
        }
        worked += 1;

        let mut changed = signature.clone();
        *changed.last_mut().unwrap_or(&mut 0) ^= 1;
        let mut other_data = data.clone();
        other_data[0] ^= 1;
        let half = &signature[..signature.len() / 2];
        for (what, answer) in [
            (
                "a signature with a bit changed",
                whole(&public, &data, &changed),
            ),
            (
                "the signature of other data",
                whole(&public, &other_data, &signature),
            ),
            (
                "the signature of another key",
                whole(&other, &data, &signature),
            ),
            ("half a signature", whole(&public, &data, half)),
            ("an empty signature", whole(&public, &data, &[])),
        ] {
            let answer = ok(
                &format!("verify, {what}, with {name}: a wrong signature is not an error; it"),
                answer,
            )?;
            ensure!(
                answer.valid == Some(false),
                "verify, with {name}, does not say that {what} is not valid"
            );
        }

        if scheme.hashes() {
            let digest = own(openssl::hash::hash(MessageDigest::sha256(), &data))?;
            let input = ToSign::Digest(&digest);
            let step = Step::Whole;
            let answer = verify(&scheme.parameters, step, &public, input, Some(&signature));
            ensure!(
                ok(&format!("verify, a digest, with {name},"), answer)?.valid == Some(true),
                "verify, with {name}, does not say that the signature of a digest is valid"
            );
        }
        let mut more = scheme.parameters.clone();
        more.context_string = Some(b"a context".to_vec());
        let input = ToSign::Data(&data);
        refused(
            &format!("verify, with {name} and a Context String, which would change the signature,"),
            verify(&more, Step::Whole, &public, input, Some(&signature)),
            &[ErrorKind::UnsupportedParameters],
        )?;
        // What the client did not say is what the signature has.
        if scheme.padding == Some(Padding::PKCS1_PSS) {
            let mut unsaid = scheme.parameters.clone();
            unsaid.salt_length = None;
            unsaid.mask_generator_hashing_algorithm = None;
            let sha1 = own(scheme.sign(&key, &data, MessageDigest::sha1()))?;
            for (mask, signature) in [("SHA-256", &signature), ("SHA-1", &sha1)] {
                let input = ToSign::Data(&data);
                let answer = verify(&unsaid, Step::Whole, &public, input, Some(signature));
                ensure!(
                    ok(&format!("verify, with {name},"), answer)?.valid == Some(true),
                    "verify, with {name} and neither the salt nor the hash of the mask said, does \
                     not take a signature with the mask of {mask}"
                );
            }
        }

        let first = format!("verify, the first piece of long data with {name},");
        let input = ToSign::Data(&data[..60]);
        let begin = verify(&scheme.parameters, Step::Begin, &public, input, None);
        match begun(&first, begin, |verified| verified.stream)? {
            None if !scheme.hashes() => {}
            None => notes.push(format!(
                "the backend does not verify long data in pieces with {name}"
            )),
            Some(stream) => {
                let step = Step::Finish(stream);
                let input = ToSign::Data(&data[60..]);
                let last = verify(&scheme.parameters, step, &public, input, Some(&signature));
                ensure!(
                    ok(&format!("verify, the last piece with {name},"), last)?.valid == Some(true),
                    "verify, with {name}, does not say that the signature of data in pieces is \
                     valid"
                );
            }
        }
    }
    run.notes.extend(notes);
    Ok(worked > 0)
}

// --- 13 -----------------------------------------------------------------------

fn macs(run: &mut Run<'_>) -> Checked {
    let hmac = hmacs(run);
    let any = run.declares(Call::Mac) || run.declares(Call::VerifyMac);
    if !any || run.capabilities.cipher_macs.is_empty() || matches!(hmac, Err(Stop::Failed(_))) {
        return hmac;
    }
    let tried = cipher_macs::cipher_macs(run)?;
    match hmac {
        Err(Stop::Skipped(why) | Stop::NotTried(why)) if tried => {
            run.note(why);
            Ok(())
        }
        other => other,
    }
}

fn hmacs(run: &mut Run<'_>) -> Checked {
    let (makes, verifies) = (run.declares(Call::Mac), run.declares(Call::VerifyMac));
    if !makes && !verifies {
        return skip("neither mac nor verify_mac is declared");
    }
    let secret = pattern(32);
    let usage = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
    // A key brought to the backend: only then does the checker know what its
    // MAC must be. A KMIP client makes an HMAC with a key that says so, and
    // with one that says it is of AES.
    let hmac: Enumerated<CryptographicAlgorithm> = CryptographicAlgorithm::HmacSha256.into();
    let mut key = None;
    for algorithm in [hmac, aes()] {
        let id = run.id();
        let spec = KeySpec::new(KeyClass::Symmetric, Some(algorithm), 256);
        let Some(how) = run.brings(&spec) else {
            continue;
        };
        let parameters = CryptographicParameters::new().cryptographic_algorithm(hmac);
        let known = brought::Known {
            spec: &spec,
            bytes: &secret,
            way: &Way::new(usage, parameters),
            header: None,
            extractable: false,
            how,
        };
        match run.bring(&id, &known)? {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => continue,
            other => {
                let created = ok("import_key, a key to make a MAC with,", other)?;
                run.made_to_use(&id, &created)?;
                run.note(format!("HMAC-SHA256: tried {}", how.text()));
                key = Some((id, created.key));
                break;
            }
        }
    }
    let parameters = CryptographicParameters::new().cryptographic_algorithm(hmac);
    let Some((id, key)) = key else {
        let specs = [hmac, aes()].map(|one| KeySpec::new(KeyClass::Symmetric, Some(one), 256));
        return match run.macs_by_what_they_do("HMAC-SHA256", &specs, &parameters, 32)? {
            true => Ok(()),
            false => not_tried(
                "the backend takes no key of 32 bytes, of HMAC-SHA256 nor of AES, and makes a MAC with \
                 none of its own",
            ),
        };
    };
    let mut more = parameters.clone();
    more.context_string = Some(b"a context".to_vec());
    let data = pattern(100);
    let expected = own(PKey::hmac(&secret)
        .and_then(|key| Signer::new(MessageDigest::sha256(), &key)?.sign_oneshot_to_vec(&data)))?;

    if makes {
        let mac = |step: Step, data: &[u8]| {
            let mut request = Mac::new(&parameters, data);
            request.step = step;
            run.backend.mac(&run.ctx(), &id, &key, &request)
        };
        let whole = match mac(Step::Whole, &data) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                return not_tried(
                    "the backend does not make the one MAC the checker knows, HMAC-SHA256",
                );
            }
            other => ok("mac", other)?,
        };
        let is_right = |mac: Option<_>| mac.is_some_and(|mac: Secret<Vec<u8>>| *mac == expected);
        ensure!(
            is_right(whole.mac),
            "the HMAC-SHA256 of the backend is not the one OpenSSL makes with the same key"
        );
        refused(
            "mac, with a Context String, which would change the MAC,",
            run.backend
                .mac(&run.ctx(), &id, &key, &Mac::new(&more, &data)),
            &[ErrorKind::UnsupportedParameters],
        )?;
        let begin = mac(Step::Begin, &data[..60]);
        match begun("mac, the first piece of long data,", begin, |maced| {
            maced.stream
        })? {
            None => run
                .notes
                .push("the backend does not make the MAC of long data in pieces".to_owned()),
            Some(stream) => {
                let last = mac(Step::Finish(stream), &data[60..]);
                ensure!(
                    is_right(ok("mac, the last piece of long data,", last)?.mac),
                    "the MAC of data in pieces is not that of the same data whole"
                );
            }
        }
    }
    if verifies {
        let verify = |step: Step, data: &[u8], mac: Option<&[u8]>| {
            let mut request = VerifyMac::new(&parameters, data, &[]);
            request.step = step;
            request.mac = mac;
            run.backend.verify_mac(&run.ctx(), &id, &key, &request)
        };
        let right = match verify(Step::Whole, &data, Some(&expected)) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                let why = "the backend does not verify the one MAC the checker knows, HMAC-SHA256";
                if !makes {
                    return not_tried(why);
                }
                run.notes.push(why.to_owned());
                return Ok(());
            }
            other => ok("verify_mac", other)?,
        };
        ensure!(
            right.valid == Some(true),
            "verify_mac does not say that a right MAC is valid"
        );
        let mut changed = expected.clone();
        changed[31] ^= 1;
        for (what, mac) in [
            ("a MAC with a bit changed", &changed[..]),
            ("half a MAC", &expected[..16]),
            ("an empty MAC", &[]),
        ] {
            let answer = ok(
                &format!("verify_mac, {what}: a wrong MAC is not an error; it"),
                verify(Step::Whole, &data, Some(mac)),
            )?;
            ensure!(
                answer.valid == Some(false),
                "verify_mac does not say that {what} is not valid"
            );
        }
        let request = VerifyMac::new(&more, &data, &expected);
        refused(
            "verify_mac, with a Context String, which would change the MAC,",
            run.backend.verify_mac(&run.ctx(), &id, &key, &request),
            &[ErrorKind::UnsupportedParameters],
        )?;
        let begin = verify(Step::Begin, &data[..60], None);
        match begun(
            "verify_mac, the first piece of long data,",
            begin,
            |verified| verified.stream,
        )? {
            None => run
                .notes
                .push("the backend does not verify the MAC of long data in pieces".to_owned()),
            Some(stream) => {
                let last = verify(Step::Finish(stream), &data[60..], Some(&expected));
                ensure!(
                    ok("verify_mac, the last piece of long data,", last)?.valid == Some(true),
                    "verify_mac does not say that the MAC of data in pieces is valid"
                );
            }
        }
    }
    Ok(())
}

// --- 14 -----------------------------------------------------------------------

/// A way to share a secret, and how long all it gives is.
struct Kem {
    kind: KeyKind,
    algorithm: KemAlgorithm,
    name: &'static str,
    secret_bits: u32,
    data_bytes: usize,
}

const KEMS: [Kem; 2] = [
    Kem {
        kind: KeyKind::Rsa,
        algorithm: KemAlgorithm::Rsasve,
        name: "RSASVE",
        secret_bits: 2048,
        data_bytes: 256,
    },
    Kem {
        kind: KeyKind::P256,
        algorithm: KemAlgorithm::Dhkem,
        name: "DHKEM on P-256",
        secret_bits: 256,
        data_bytes: 65,
    },
];

/// The example of RFC 9180, appendix A.3.1: `skRm`, `enc` and
/// `shared_secret`.
const RFC_9180: [&str; 3] = [
    "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
    "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c09\
     00be863c403ce65c9bfcb9382657222d18c4",
    "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
];

fn from_hex(text: &str) -> Result<Vec<u8>, openssl::error::ErrorStack> {
    let number = openssl::bn::BigNum::from_hex_str(text)?;
    number.to_vec_padded(text.len() as i32 / 2)
}

impl Kem {
    /// A private key that is not of the backend: for DHKEM that of the RFC.
    fn private_key(&self) -> Result<PKey<Private>, openssl::error::ErrorStack> {
        if self.kind != KeyKind::P256 {
            return self.kind.generate();
        }
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let number = openssl::bn::BigNum::from_hex_str(RFC_9180[0])?;
        let mut ctx = openssl::bn::BigNumContext::new_secure()?;
        let mut public = EcPoint::new(&group)?;
        public.mul_generator2(&group, &number, &mut ctx)?;
        PKey::from_ec_key(EcKey::from_private_components(&group, &number, &public)?)
    }

    /// Data for the owner of a public key, and the secret it gives. For DHKEM
    /// there is one only for the key of the RFC.
    fn known(
        &self,
        public: &PKey<Public>,
    ) -> Result<(Vec<u8>, Vec<u8>), openssl::error::ErrorStack> {
        if self.kind == KeyKind::P256 {
            return Ok((from_hex(RFC_9180[1])?, from_hex(RFC_9180[2])?));
        }
        // It begins with a zero, which is of the secret as any other byte.
        let mut secret = pattern(self.secret_bits / 8);
        secret[0] = 0;
        let mut data = vec![0; self.data_bytes];
        public
            .rsa()?
            .public_encrypt(&secret, &mut data, Padding::NONE)?;
        Ok((data, secret))
    }

    /// Data that no encapsulation gives, made from some that is right.
    fn wrong(
        &self,
        data: &[u8],
        public: &PKey<Public>,
    ) -> Result<Vec<(&'static str, Vec<u8>)>, openssl::error::ErrorStack> {
        let (what, out_of_range) = match self.kind {
            KeyKind::Rsa => ("the modulus", public.rsa()?.n().to_vec()),
            _ => {
                let mut other = data.to_vec();
                other[self.data_bytes - 1] ^= 1;
                ("a point that is not on the curve", other)
            }
        };
        Ok(vec![
            ("data with a byte less", data[..data.len() - 1].to_vec()),
            ("data with a byte more", [data, &[0]].concat()),
            ("no data", Vec::new()),
            (what, out_of_range),
        ])
    }

    fn parameters(&self) -> CryptographicParameters {
        CryptographicParameters::new().kem_algorithm(self.algorithm)
    }

    fn secret(&self, id: &ObjectId, extractable: bool) -> CreateKey {
        shared_key(id, self.secret_bits, extractable)
    }
}

/// The key that a shared secret is asked for as.
fn shared_key(id: &ObjectId, bits: u32, extractable: bool) -> CreateKey {
    let spec = KeySpec::new(KeyClass::SecretData, None, bits);
    let usage = CryptographicUsageMask::DERIVE_KEY;
    CreateKey::new(id.clone(), spec, usage, extractable)
}

/// A private key of the backend, to decapsulate with.
struct Holder {
    id: ObjectId,
    key: KeyRef,
    public: PKey<Public>,
    /// Whether it is the one the checker brought.
    brought: bool,
}

fn shared_secrets(run: &mut Run<'_>) -> Checked {
    if ![Call::Encapsulate, Call::Decapsulate]
        .into_iter()
        .any(|call| run.declares(call))
    {
        return skip("neither encapsulate nor decapsulate is declared");
    }
    let mut tried = false;
    for kem in &KEMS {
        tried |= share_with(run, kem)?;
    }
    let sets = [
        (CryptographicAlgorithm::MlKem512, 1632),
        (CryptographicAlgorithm::MlKem768, 2400),
        (CryptographicAlgorithm::MlKem1024, 3168),
    ];
    for (name, (algorithm, bytes)) in ml_kem::SETS.into_iter().zip(sets) {
        let spec = KeySpec::new(KeyClass::Private, Some(algorithm.into()), bytes * 8);
        tried |= share_with_ml_kem(run, name, &spec)?;
    }
    if !tried {
        return not_tried(
            "the backend shares no secret in the ways the checker knows, which are RSASVE with RSA \
             of 2048 bits, DHKEM on P-256 and ML-KEM, or has no private key for them",
        );
    }
    Ok(())
}

/// `false`: nothing was tried with this mechanism.
fn share_with(run: &mut Run<'_>, kem: &Kem) -> Result<bool, Stop> {
    let (spec, name) = (kem.kind.spec(), kem.name);
    let own_key = own(kem.private_key())?;
    let holder = match run.declares_for(Call::Decapsulate, &spec) {
        true => holder(run, kem, &own_key)?,
        false => None,
    };
    let mut tried = false;

    // The checker encapsulates, or somebody did before: it knows the secret.
    if let Some(holder) = &holder
        && (holder.brought || kem.kind == KeyKind::Rsa)
    {
        let (data, expected) = own(kem.known(&holder.public))?;
        let id = run.id();
        match decapsulate(run, kem, holder, &kem.secret(&id, true), &data) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                run.note(format!("the backend does not decapsulate with {name}"));
                return Ok(false);
            }
            answer => {
                let created = ok(&format!("decapsulate, with {name},"), answer)?;
                let secret = shared(run, name, "decapsulate", &kem.secret(&id, true), &created)?;
                ensure!(
                    secret.is_none_or(|secret| *secret == expected),
                    "the secret of decapsulate, with {name}, is not the one that was encapsulated"
                );
            }
        }
        for (what, wrong) in own(kem.wrong(&data, &holder.public))? {
            let id = run.id();
            let answer = decapsulate(run, kem, holder, &kem.secret(&id, true), &wrong);
            if let Ok(created) = &answer {
                run.made.push((id.clone(), created.key.clone()));
            }
            let call = format!("decapsulate, {what}, with {name},");
            refused(&call, answer, &[ErrorKind::CryptoFailure])?;
            if run.declares(Call::FindKey) {
                run.left_nothing(&id, &call)?;
            }
        }
        tried = true;
    }

    if !run.declares_for(Call::Encapsulate, &spec) {
        return Ok(tried);
    }
    let public = match &holder {
        Some(holder) => own(holder.public.public_key_to_der())?,
        None => own(own_key.public_key_to_der())?,
    };
    let parameters = kem.parameters();
    let encapsulate = |run: &Run<'_>, id: &ObjectId, extractable| {
        let request = Encapsulate::new(kem.secret(id, extractable), &parameters, &public);
        run.backend.encapsulate(&run.ctx(), &request)
    };
    let id = run.id();
    let made = match encapsulate(run, &id, true) {
        Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
            run.note(format!("the backend does not encapsulate with {name}"));
            return Ok(tried);
        }
        answer => ok(&format!("encapsulate, with {name},"), answer)?,
    };
    let secret = shared(
        run,
        name,
        "encapsulate",
        &kem.secret(&id, true),
        &made.secret,
    )?;
    ensure!(
        made.data.len() == kem.data_bytes,
        "encapsulate, with {name}, gave {} bytes of data, and they are {}",
        made.data.len(),
        kem.data_bytes
    );
    // The other party recovers it: the backend, or the checker with OpenSSL.
    let recovered = match (&holder, kem.kind) {
        (Some(holder), _) => {
            let id = run.id();
            let answer = decapsulate(run, kem, holder, &kem.secret(&id, true), &made.data);
            let call = format!("decapsulate, what encapsulate gave with {name},");
            let created = ok(&call, answer)?;
            shared(run, name, "decapsulate", &kem.secret(&id, true), &created)?
        }
        (None, KeyKind::Rsa) => {
            let mut secret = vec![0; kem.data_bytes];
            own(own_key
                .rsa()
                .and_then(|key| key.private_decrypt(&made.data, &mut secret, Padding::NONE)))?;
            Some(Secret::new(secret))
        }
        _ => {
            run.note(format!(
                "with {name} the backend encapsulates and does not decapsulate: the checker did \
                 not see whether the data gives the secret"
            ));
            None
        }
    };
    if let (Some(secret), Some(recovered)) = (secret, recovered) {
        ensure!(
            secret == recovered,
            "the secret of encapsulate, with {name}, is not the one its data gives"
        );
    }

    if run.capabilities.labels {
        let again = encapsulate(run, &id, true);
        if let Ok(made) = &again {
            run.made.push((id.clone(), made.secret.key.clone()));
        }
        let call = "encapsulate, again with the identifier of a key that is there,";
        refused(call, again, &[ErrorKind::AlreadyExists])?;
    }
    // Another for the same key, and this secret does not leave.
    let id = run.id();
    let answer = encapsulate(run, &id, false);
    let other = ok(&format!("a second encapsulate, with {name},"), answer)?;
    shared(
        run,
        name,
        "encapsulate",
        &kem.secret(&id, false),
        &other.secret,
    )?;
    ensure!(
        other.data != made.data,
        "encapsulate, with {name}, gave the same data twice"
    );
    Ok(true)
}

/// As [`share_with`], with a parameter set of ML-KEM. The keys are bytes, for
/// an OpenSSL that does not have it, and what is known of them is of NIST.
fn share_with_ml_kem(run: &mut Run<'_>, name: &str, spec: &KeySpec) -> Result<bool, Stop> {
    let example = |value| ml_kem::example(name, value);
    let parameters = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
    let way = Way::new(CryptographicUsageMask::KEY_AGREEMENT, parameters.clone());
    let lacks = |error: &BackendError| error.kind == ErrorKind::UnsupportedParameters;
    let decapsulates = run.declares_for(Call::Decapsulate, spec);
    let mut tried = false;

    if run.declares_for(Call::ImportKey, spec) {
        let import = |run: &Run<'_>, id: &ObjectId, seed: &[u8], key: &[u8]| {
            let pkcs8 = ml_kem::pkcs8(name, seed, key);
            let material = Material::clear(KeyClass::Private, pkcs8);
            run.ask(
                &run.ctx(),
                id,
                (Call::ImportKey, spec, &way),
                false,
                Some(material),
            )
        };
        let (seed, whole) = (example("seed"), example("seed.dk"));
        let mut not_taken = Vec::new();
        for (what, seed, key) in [
            ("its seed", &seed[..], &[][..]),
            ("the key", &[], &whole),
            ("its seed and the key", &seed, &whole),
        ] {
            let id = run.id();
            let call = format!("import_key, {name} as {what},");
            let created = match import(run, &id, seed, key) {
                Err(error) if lacks(&error) => {
                    not_taken.push(format!("{call} failed: {error}"));
                    continue;
                }
                answer => ok(&call, answer)?,
            };
            tried = true;
            run.made.push((id, created.key));
            let public = created.facts.public_key;
            ensure!(
                public.is_none_or(|public| {
                    let key = public.strip_prefix(&ml_kem::spki(name, &[])[..]);
                    key.is_some_and(|key| sha256(key)[..] == example("ek.sha256"))
                }),
                "{call} gave another public key than the one of its seed"
            );
        }
        // None of the three: it has no such keys. Some of them is a promise broken.
        ensure!(!tried || not_taken.is_empty(), "{}", not_taken.join("; "));
        if tried {
            let id = run.id();
            let answer = import(run, &id, &seed, &example("dk"));
            if let Ok(created) = &answer {
                run.made.push((id, created.key.clone()));
            }
            let call = format!("import_key, {name} with the seed of another key,");
            refused(&call, answer, &[ErrorKind::BadParameters])?;

            if decapsulates {
                let id = run.id();
                let call = format!("import_key, {name}, to decapsulate with,");
                let created = ok(&call, import(run, &id, &[], &example("dk")))?;
                run.made_to_use(&id, &created)?;
                opens(run, name, &(id, created.key), true)?;
            }
        } else {
            run.note(format!("the backend imports no key of {name}"));
        }
    }
    let brought = tried;

    // A pair of the backend, and what its public key encapsulates.
    let mut pair = None;
    if run.declares_for(Call::CreateKeyPair, spec) {
        let id = run.id();
        let call = format!("create_key_pair, {name},");
        let asked = (Call::CreateKeyPair, spec, &way);
        let created = match run.ask(&run.ctx(), &id, asked, false, None) {
            Err(error) if lacks(&error) => {
                run.note(format!("the backend makes no pair of {name}"));
                return Ok(tried);
            }
            answer => ok(&call, answer)?,
        };
        run.made_to_use(&id, &created)?;
        ensure!(
            created.facts.spec == *spec,
            "{call} was asked for {spec:?} and made {:?}",
            created.facts.spec
        );
        let public = created.facts.public_key.unwrap_or_default();
        let bytes = ml_kem::spki(name, &example("ek")).len();
        ensure!(
            public.starts_with(&ml_kem::spki(name, &[])) && public.len() == bytes,
            "{call} did not give its public key as a SubjectPublicKeyInfo of {bytes} bytes"
        );
        let holder = (id, created.key);
        // With the key of the example all of it was tried already.
        if decapsulates && !brought {
            opens(run, name, &holder, false)?;
        }
        pair = Some((holder, public));
        tried = true;
    }
    if decapsulates && !brought && pair.is_none() {
        run.note(format!(
            "with {name} the backend decapsulates, and neither takes a key nor makes a pair: the \
             checker gave it no data"
        ));
    }
    if !run.declares_for(Call::Encapsulate, spec) {
        return Ok(tried);
    }
    let public = match &pair {
        Some((_, public)) => public.clone(),
        None => ml_kem::spki(name, &example("ek")),
    };
    let encapsulate = |run: &Run<'_>, new: &CreateKey, public: &[u8]| {
        let request = Encapsulate::new(new.clone(), &parameters, public);
        run.backend.encapsulate(&run.ctx(), &request)
    };
    let call = format!("encapsulate, with {name},");
    let mut before = None;
    for _ in 0..2 {
        let new = shared_key(&run.id(), 256, true);
        let made = match encapsulate(run, &new, &public) {
            Err(error) if lacks(&error) => {
                run.note(format!("the backend does not encapsulate with {name}"));
                return Ok(tried);
            }
            answer => ok(&call, answer)?,
        };
        let secret = shared(run, name, "encapsulate", &new, &made.secret)?;
        let (bytes, gave) = (example("c").len(), made.data.len());
        ensure!(
            gave == bytes,
            "{call} gave {gave} bytes of data, and they are {bytes}"
        );
        if let Some((holder, _)) = pair.as_ref().filter(|_| decapsulates) {
            let (new, answer) = open(run, holder, &made.data);
            let call = format!("decapsulate, what encapsulate gave with {name},");
            let recovered = shared(run, name, "decapsulate", &new, &ok(&call, answer)?)?;
            ensure!(
                secret == recovered,
                "the secret of encapsulate, with {name}, is not the one its data gives"
            );
        }
        ensure!(
            before.as_ref() != Some(&made.data),
            "{call} gave the same data twice"
        );
        before = Some(made.data);
    }
    if pair.is_none() || !decapsulates {
        run.note(format!(
            "with {name} the backend encapsulates, and makes no pair to decapsulate with: the \
             checker did not see whether the data gives the secret"
        ));
    }
    // FIPS 203, section 7.2: a number over the modulus, and another length.
    let mut over = public.clone();
    let numbers = ml_kem::spki(name, &[]).len();
    over[numbers..numbers + 3].fill(0xFF);
    for (what, wrong) in [
        ("a public key with a number over the modulus", &over[..]),
        ("a public key with a byte less", &public[..public.len() - 1]),
    ] {
        let new = shared_key(&run.id(), 256, true);
        let answer = encapsulate(run, &new, wrong);
        if let Ok(made) = &answer {
            run.made.push((new.id, made.secret.key.clone()));
        }
        let call = format!("encapsulate, {what}, with {name},");
        refused(&call, answer, &[ErrorKind::BadParameters])?;
    }
    Ok(true)
}

/// The answer of the backend to data of ML-KEM, as a key that may leave.
fn open(
    run: &Run<'_>,
    (id, key): &(ObjectId, KeyRef),
    data: &[u8],
) -> (CreateKey, Result<Created, BackendError>) {
    let new = shared_key(&run.id(), 256, true);
    let parameters = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
    let request = Decapsulate::new(new.clone(), &parameters, data);
    let answer = run.backend.decapsulate(&run.ctx(), id, key, &request);
    (new, answer)
}

/// What a key of ML-KEM makes of data that nobody encapsulated for it, which is
/// another secret and no error, and of data that has not its length. `brought`:
/// it is the key of the example, whose secrets are known.
fn opens(run: &mut Run<'_>, name: &str, holder: &(ObjectId, KeyRef), brought: bool) -> Checked {
    let example = |value| ml_kem::example(name, value);
    let known: &[_] = match brought {
        true => &[
            ("what was encapsulated", "c", Some("k")),
            ("data that nobody encapsulated", "c.bad", Some("k.bad")),
        ],
        false => &[("data that nobody encapsulated", "c", None)],
    };
    for (what, data, secret) in known {
        let (new, answer) = open(run, holder, &example(data));
        let call = format!("decapsulate, {what}, with {name},");
        let given = shared(run, name, "decapsulate", &new, &ok(&call, answer)?)?;
        ensure!(
            given
                .zip(*secret)
                .is_none_or(|(given, secret)| *given == example(secret)),
            "{call} does not give the secret that FIPS 203 says"
        );
    }
    let data = example("c");
    for (what, wrong) in [
        ("data with a byte less", &data[1..]),
        ("data with a byte more", &[&data[..], &[0]].concat()),
        ("no data", &[]),
    ] {
        let (new, answer) = open(run, holder, wrong);
        if let Ok(created) = &answer {
            run.made.push((new.id.clone(), created.key.clone()));
        }
        let call = format!("decapsulate, {what}, with {name},");
        refused(&call, answer, &[ErrorKind::CryptoFailure])?;
        if run.declares(Call::FindKey) {
            run.left_nothing(&new.id, &call)?;
        }
    }
    Ok(())
}

/// The key that decapsulates: brought to the backend, or else made by it.
fn holder(run: &mut Run<'_>, kem: &Kem, own_key: &PKey<Private>) -> Result<Option<Holder>, Stop> {
    let (spec, name) = (kem.kind.spec(), kem.kind.name());
    if run.declares_for(Call::ImportKey, &spec) {
        let id = run.id();
        let pkcs8 = own(own_key.private_key_to_pkcs8())?;
        let material = Material::clear(KeyClass::Private, pkcs8);
        let way = Way::new(CryptographicUsageMask::KEY_AGREEMENT, kem.parameters());
        let asked = (Call::ImportKey, &spec, &way);
        match run.ask(&run.ctx(), &id, asked, false, Some(material)) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {}
            answer => {
                let call = format!("import_key, {name}, to decapsulate with,");
                let created = ok(&call, answer)?;
                run.made_to_use(&id, &created)?;
                let public = own(own_key.public_key_to_der())?;
                return Ok(Some(Holder {
                    id,
                    key: created.key,
                    public: own(PKey::public_key_from_der(&public))?,
                    brought: true,
                }));
            }
        }
    }
    if !run.declares_for(Call::CreateKeyPair, &spec) {
        return Ok(None);
    }
    let id = run.id();
    let way = Way::new(CryptographicUsageMask::UNWRAP_KEY, kem.parameters());
    let asked = (Call::CreateKeyPair, &spec, &way);
    match run.ask(&run.ctx(), &id, asked, false, None) {
        Err(error) if error.kind == ErrorKind::UnsupportedParameters => Ok(None),
        answer => {
            let call = format!("create_key_pair, {name}, to decapsulate with,");
            let created = ok(&call, answer)?;
            run.made_to_use(&id, &created)?;
            let public = public_half(kem.kind, "create_key_pair", &created.facts)?;
            Ok(Some(Holder {
                id,
                key: created.key,
                public,
                brought: false,
            }))
        }
    }
}

fn decapsulate(
    run: &Run<'_>,
    kem: &Kem,
    holder: &Holder,
    secret: &CreateKey,
    data: &[u8],
) -> Result<Created, BackendError> {
    let parameters = kem.parameters();
    let request = Decapsulate::new(secret.clone(), &parameters, data);
    run.backend
        .decapsulate(&run.ctx(), &holder.id, &holder.key, &request)
}

/// Looks at the new key that a secret is, and gives the secret if the backend
/// lets it leave.
fn shared(
    run: &mut Run<'_>,
    name: &str,
    call: &str,
    asked: &CreateKey,
    created: &Created,
) -> Result<Option<Secret<Vec<u8>>>, Stop> {
    let (id, spec, extractable) = (&asked.id, &asked.spec, asked.extractable);
    run.made.push((id.clone(), created.key.clone()));
    ensure!(
        created.facts.spec == *spec && created.facts.extractable == extractable,
        "{call}, with {name}, was asked for {spec:?} with extractable: {extractable}, and made \
         {:?} with extractable: {}",
        created.facts.spec,
        created.facts.extractable
    );
    let described = run.backend.describe_key(&run.ctx(), id, &created.key);
    ensure!(
        ok("describe_key of a shared secret", described)? == created.facts,
        "describe_key does not give the facts {call} gave"
    );
    if !run.declares_for(Call::ExportKey, spec) {
        run.note(format!(
            "export_key is not declared for secret data: the checker did not see the secret of \
             {call}, with {name}"
        ));
        return Ok(None);
    }
    let exported = run.backend.export_key(&run.ctx(), id, &created.key);
    if !extractable {
        let call = "export_key of a shared secret made to stay";
        refused(call, exported, &[ErrorKind::NotExtractable])?;
        return Ok(None);
    }
    let material = ok("export_key of a shared secret", exported)?;
    ensure!(
        material.class == KeyClass::SecretData
            && material.bytes.len() == spec.length_bits as usize / 8,
        "export_key gave the secret of {call}, with {name}, as {} bytes of the class {:?}, and it \
         has {} of the class SecretData",
        material.bytes.len(),
        material.class,
        spec.length_bits / 8
    );
    Ok(Some(material.bytes))
}

// --- 15 -----------------------------------------------------------------------

/// What the backend declares, without the libraries it loaded: they may
/// change when it is opened again.
fn but_loaded(capabilities: &Capabilities) -> Capabilities {
    let mut capabilities = capabilities.clone();
    capabilities.loaded.clear();
    capabilities
}

/// The checks before this one made the backend refuse in many ways, and
/// every answer was read as it came ([`Watched`]). This one makes it refuse
/// twice more, with a secret in the request, and says what was shown.
fn nothing_shown(run: &mut Run<'_>) -> Checked {
    // Material that is not what the request says: a byte too many.
    if let Some(spec) = run.spec_for(Call::ImportKey) {
        let id = run.id();
        let material = Material::clear(spec.class, pattern(spec.length_bits / 8 + 1));
        let asked = (Call::ImportKey, &spec);
        let (_, answer) = run.ask_each_way(&run.ctx(), &id, asked, true, Some(&material));
        if let Ok(created) = answer {
            run.made.push((id, created.key));
        }
    }
    // A key that leaves is seen when it leaves, and then where it is said.
    if run.declares(Call::ExportKey)
        && let Ok(made) = run.make(true)
        && run.declares_for(Call::ExportKey, &made.asked)
    {
        let _ = run.backend.export_key(&run.ctx(), &made.id, &made.key);
        let _ = run.describe(&made);
    }

    let looked = run.backend.looked();
    let (errors, answers) = (looked.errors, looked.answers);
    let shown = looked.shown.join("; ");
    drop(looked);
    run.note(format!(
        "{errors} errors and {answers} answers were read; the log of the plugin was not"
    ));
    ensure!(shown.is_empty(), "{shown}");
    Ok(())
}
