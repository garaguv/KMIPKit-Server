//! The checks, and what they share. Those of the endurance part are in
//! [`endurance`].

use std::sync::Barrier;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm,
    KemAlgorithm, KeyFormatType, MaskGenerator, PaddingMethod, ProtectionStorageMask,
    RecommendedCurve, RevocationReasonCode, State, Tag,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Call, Capabilities, Config, Context, CreateKey,
    Created, Crypt, Cursor, Decapsulate, DestroyKind, Destroyed, Direction, Encapsulate, ErrorKind,
    Feature, Found, Health, ImportKey, KeyClass, KeyFacts, KeyRef, KeySpec, Listing, Mac, Material,
    ObjectId, Plugin, RequestId, Sign, StateChange, Step, Storage, StreamRef, ToSign, Verify,
    VerifyMac,
};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::hash::{MessageDigest, hash};
use openssl::md::Md;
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
mod endurance;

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
    /// What the checker asked for.
    asked: KeySpec,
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

    /// An identifier nobody used.
    fn id(&self) -> ObjectId {
        ObjectId(format!(
            "kmipkit-plugin-check-{:x}-{}",
            self.stamp,
            self.next()
        ))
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

    /// Asks the backend for a key with this identifier: created if the
    /// backend creates, imported if it only imports. `None` if it does
    /// neither for a key the checker can make.
    fn request(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        extractable: bool,
    ) -> Option<(KeySpec, Result<Created, BackendError>)> {
        if let Some(spec) = self.spec_for(Call::CreateKey) {
            let request = CreateKey::new(id.clone(), spec.clone(), usage(), extractable);
            Some((spec, self.backend.create_key(ctx, &request)))
        } else if let Some(spec) = self.spec_for(Call::ImportKey) {
            let material = Material::clear(spec.class, pattern(spec.length_bits / 8));
            let request = ImportKey::new(id.clone(), spec.clone(), usage(), extractable, material);
            Some((spec, self.backend.import_key(ctx, &request)))
        } else {
            None
        }
    }

    /// A new key, destroyed when the check ends.
    fn make(&mut self, extractable: bool) -> Result<Made, Stop> {
        let id = self.id();
        let Some((asked, created)) = self.request(&self.ctx(), &id, extractable) else {
            let makes = [Call::CreateKey, Call::ImportKey, Call::CreateKeyPair];
            if makes.into_iter().any(|call| self.declares(call)) {
                return not_tried(
                    "the backend makes keys, and none that the checker can make for this check: \
                     a symmetric key, secret data or an opaque object",
                );
            }
            return skip("the backend declares no call that makes a key");
        };
        let created = ok("making a key", created)?;
        self.made.push((id.clone(), created.key.clone()));
        Ok(Made {
            id,
            key: created.key,
            facts: created.facts,
            asked,
        })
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
pub(crate) const CHECKS: [(&str, Check); 20] = [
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
    if !run.declares(Call::Decapsulate) {
        let request = Decapsulate::new(secret, &nothing, b"data");
        let answer = backend.decapsulate(&ctx, &id, &key, &request);
        created.extend(not_declared("decapsulate", answer, &mut wrong));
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
        let request = CreateKey::new(id.clone(), spec.clone(), usage(), false);
        let created = ok(
            &format!("create_key of {spec:?}, which is declared,"),
            run.backend.create_key(&run.ctx(), &request),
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
            let request = ImportKey::new(id.clone(), spec.clone(), usage(), true, material);
            let created = ok("import_key", run.backend.import_key(&run.ctx(), &request))?;
            run.made.push((id.clone(), created.key.clone()));
            ensure!(
                created.facts.spec.class == spec.class
                    && created.facts.spec.length_bits == spec.length_bits,
                "import_key was given {spec:?}, and its facts say {:?}",
                created.facts.spec
            );
            Some((id, created.key, bytes, spec.class))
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
    if makes && run.declares(Call::ExportKey) {
        if let Some((id, key, bytes, class)) = &imported {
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
        ensure!(
            made.facts
                .kept
                .contains(&Attribute::CryptographicUsageMask(usage())),
            "the backend keeps the usage mask, and the kept attributes of a new key do not show \
             the one it was given: {:?}",
            made.facts.kept
        );
    }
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
    ok("destroy_key of a key that was destroyed already", destroy())?;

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
    if run.declares(Call::ExportKey) {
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
    if run.declares(Call::Crypt) && made.asked.algorithm == Some(aes()) {
        let [gcm, _] = modes();
        let plaintext = pattern(64);
        let request = gcm.request(Direction::Encrypt, &plaintext, gcm.iv);
        // A backend may look at the parameters before it looks for the key.
        refused(
            "crypt with a destroyed key",
            run.backend.crypt(&run.ctx(), id, key, &request),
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
    let made = run.make(false)?;
    if made.asked.class != KeyClass::Symmetric || made.asked.algorithm != Some(aes()) {
        return not_tried("the checker encrypts with AES keys only, and the backend makes none");
    }
    // As the server does: a backend with states of its own, a KMIP server
    // for one, uses a key only while it is Active.
    if run.keeps(Tag::State) {
        let activate =
            run.backend
                .set_state(&run.ctx(), &made.id, &made.key, &StateChange::Activate);
        ok("set_state, activating the key to encrypt with,", activate)?;
    }
    let plaintext = pattern(64);
    let crypt = |request: &Crypt<'_>| run.backend.crypt(&run.ctx(), &made.id, &made.key, request);
    let mut worked = 0;
    let mut notes = Vec::new();

    for mode in modes() {
        let name = mode.name;
        let encrypted = match crypt(&mode.request(Direction::Encrypt, &plaintext, mode.iv)) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => continue,
            other => ok(&format!("crypt, encrypting with {name},"), other)?,
        };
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

        // Long data: encrypted in three pieces, decrypted whole.
        let mut piece = mode.request(Direction::Encrypt, &plaintext[..16], mode.iv);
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

    // Something no AES can do: an IV of three bytes.
    let [_, cbc] = modes();
    let mut impossible = Crypt::new(Direction::Encrypt, &cbc.parameters, &plaintext);
    impossible.iv = Some(&[0x1C; 3]);
    let impossible = crypt(&impossible);
    run.notes.extend(notes);
    if worked == 0 {
        return not_tried(
            "crypt is declared, but for none of the parameters the checker knows: AES-GCM with \
             a tag of 16 bytes, and AES-CBC with PKCS5 padding",
        );
    }
    refused(
        "crypt with AES-CBC and an IV of 3 bytes",
        impossible,
        &[ErrorKind::UnsupportedParameters, ErrorKind::BadParameters],
    )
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
    if run.declares(Call::Crypt) && made.asked.algorithm == Some(aes()) {
        let [gcm, _] = modes();
        let plaintext = pattern(64);
        let request = gcm.request(Direction::Encrypt, &plaintext, gcm.iv);
        let early = run.backend.crypt(&run.ctx(), &made.id, &made.key, &request);
        refused(
            "crypt with a key that is Pre-Active",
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
        self.capabilities.supports.iter().any(|support| {
            support.call == call
                && support.class.is_none_or(|class| class == spec.class)
                && (support.algorithm.is_none() || support.algorithm == spec.algorithm)
                && (support.lengths.is_empty() || support.lengths.contains(&spec.length_bits))
        })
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
        // A pair the backend makes, and one that is brought to it.
        if run.declares_for(Call::CreateKeyPair, &spec) {
            let id = run.id();
            let request = CreateKey::new(
                id.clone(),
                spec.clone(),
                CryptographicUsageMask::SIGN,
                false,
            );
            // `supports` is a coarse filter, and this error has the last word.
            let created = match run.backend.create_key_pair(&run.ctx(), &request) {
                Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                    run.note(format!("the backend makes no pair of {}", kind.name()));
                    None
                }
                other => Some(ok(&format!("create_key_pair, {},", kind.name()), other)?),
            };
            if let Some(created) = created {
                run.made.push((id.clone(), created.key.clone()));
                let public = public_half(kind, "create_key_pair", &created)?;
                ensure!(
                    !created.facts.extractable,
                    "the checker asked for a private key that never leaves the backend, and its \
                 facts say it is extractable"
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
                run.made.pop();
                run.made_to_use(&id, &created)?;
                sign_with(run, kind, &id, &created.key, &public)?;
                tried += 1;
            }
        }
        if run.declares_for(Call::ImportKey, &spec) {
            let key = own(kind.generate())?;
            let pkcs8 = own(key.private_key_to_pkcs8())?;
            let id = run.id();
            let material = Material::clear(KeyClass::Private, pkcs8.clone());
            let usage = CryptographicUsageMask::SIGN;
            let request = ImportKey::new(id.clone(), spec.clone(), usage, true, material);
            let created = run.backend.import_key(&run.ctx(), &request);
            // A backend that says "any class" may not have this one.
            let answer = match created {
                Err(error) if error.kind == ErrorKind::UnsupportedParameters => None,
                other => Some(ok(&format!("import_key, {},", kind.name()), other)?),
            };
            if let Some(created) = answer {
                run.made_to_use(&id, &created)?;
                let public = public_half(kind, "import_key", &created)?;
                ensure!(
                    public.public_eq(&key),
                    "the public key in the facts of an imported private key is not its own"
                );
                if run.declares_for(Call::ExportKey, &spec) {
                    let material = run.backend.export_key(&run.ctx(), &id, &created.key);
                    let material = ok("export_key of a private key", material)?;
                    ensure!(
                        material.class == KeyClass::Private && *material.bytes == pkcs8,
                        "export_key did not give back the PKCS#8 import_key was given"
                    );
                }
                sign_with(run, kind, &id, &created.key, &public)?;
                tried += 1;
            }
        }
        if run.declares_for(Call::Verify, &spec) {
            tried += usize::from(verify_with(run, kind)?);
        }
    }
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

/// Decrypts with a private key what OpenSSL encrypted with its public key,
/// and data that does not decrypt. The key is another than those that sign: a
/// key has one use (NIST SP 800-57 Part 1 Rev. 5, section 5.2). `false`: the
/// backend does not do it.
fn oaep(run: &mut Run<'_>) -> Result<bool, Stop> {
    let (kind, usage) = (KeyKind::Rsa, CryptographicUsageMask::DECRYPT);
    let spec = kind.spec();
    if !run.declares_for(Call::Crypt, &spec) {
        return Ok(false);
    }
    let id = run.id();
    let created = if run.declares_for(Call::CreateKeyPair, &spec) {
        let request = CreateKey::new(id.clone(), spec, usage, false);
        run.backend.create_key_pair(&run.ctx(), &request)
    } else if run.declares_for(Call::ImportKey, &spec) {
        let pkcs8 = own(own(kind.generate())?.private_key_to_pkcs8())?;
        let material = Material::clear(KeyClass::Private, pkcs8);
        let request = ImportKey::new(id.clone(), spec, usage, false, material);
        run.backend.import_key(&run.ctx(), &request)
    } else {
        return Ok(false);
    };
    let created = match created {
        Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
            run.note("the backend has no RSA key of 2048 bits that decrypts".to_owned());
            return Ok(false);
        }
        other => ok("a key pair that decrypts", other)?,
    };
    run.made_to_use(&id, &created)?;
    let public = public_half(kind, "a key pair that decrypts", &created)?;

    let mut parameters = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .padding_method(PaddingMethod::Oaep)
        .hashing_algorithm(HashingAlgorithm::Sha256);
    parameters.mask_generator = Some(MaskGenerator::Mgf1.into());
    let mut tried = false;
    // The default of KMIP for the mask, and the hash of the data.
    for mask in [HashingAlgorithm::Sha1, HashingAlgorithm::Sha256] {
        parameters.mask_generator_hashing_algorithm = Some(mask.into());
        let md = match mask {
            HashingAlgorithm::Sha1 => Md::sha1(),
            _ => Md::sha256(),
        };
        let data = pattern(28);
        let mut encrypted = Vec::new();
        own(PkeyCtx::new(&public).and_then(|mut ctx| {
            ctx.encrypt_init()?;
            ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
            ctx.set_rsa_oaep_md(Md::sha256())?;
            ctx.set_rsa_mgf1_md(md)?;
            ctx.encrypt_to_vec(&data, &mut encrypted)
        }))?;
        let decrypt = |parameters: &CryptographicParameters, data: &[u8]| {
            let request = Crypt::new(Direction::Decrypt, parameters, data);
            run.backend.crypt(&run.ctx(), &id, &created.key, &request)
        };
        let name = format!("OAEP with SHA-256, and {mask:?} for the mask");
        let clear = match decrypt(&parameters, &encrypted) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                run.note(format!("the backend does not decrypt with {name}"));
                continue;
            }
            other => ok(&format!("crypt, {name},"), other)?,
        };
        tried = true;
        ensure!(
            *clear.data == data,
            "crypt, {name}, does not give back what was encrypted"
        );
        let another = CryptographicParameters {
            p_source: Some(b"another label".to_vec()),
            ..parameters.clone()
        };
        let mut changed = encrypted.clone();
        changed[255] ^= 1;
        let mut failures = Vec::new();
        for (what, answer) in [
            ("a bit changed", decrypt(&parameters, &changed)),
            ("another label", decrypt(&another, &encrypted)),
        ] {
            let failure = answer.as_ref().err().cloned();
            refused(
                &format!("crypt, {name}, of data with {what},"),
                answer,
                &[ErrorKind::CryptoFailure],
            )?;
            failures.push(failure);
        }
        ensure!(
            failures[0] == failures[1],
            "how a decryption with {name} fails says why, which gives the message away"
        );
    }
    Ok(tried)
}

/// The public key in the facts of a private one, which must be there.
fn public_half(kind: KeyKind, call: &str, created: &Created) -> Result<PKey<Public>, Stop> {
    let Some(public) = &created.facts.public_key else {
        return fail(format!("the facts {call} gave have no public key"));
    };
    match PKey::public_key_from_der(public) {
        Ok(key) if kind.is(&key) && created.facts.spec == kind.spec() => Ok(key),
        _ => fail(format!(
            "{call} was asked for {}, and gave another key, or a public key that is not a DER \
             SubjectPublicKeyInfo: {:?}",
            kind.name(),
            created.facts.spec
        )),
    }
}

/// Signs in every way the backend has, and looks at each signature without
/// it.
fn sign_with(
    run: &mut Run<'_>,
    kind: KeyKind,
    id: &ObjectId,
    key: &KeyRef,
    public: &PKey<Public>,
) -> Checked {
    if !run.declares_for(Call::Sign, &kind.spec()) {
        return Ok(());
    }
    let data = pattern(100);
    let mut notes = Vec::new();
    for scheme in kind.schemes() {
        let name = scheme.name;
        let sign = |step: Step, input: ToSign<'_>| {
            let mut request = Sign::new(&scheme.parameters, input);
            request.step = step;
            run.backend.sign(&run.ctx(), id, key, &request)
        };
        let whole = match sign(Step::Whole, ToSign::Data(&data)) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                notes.push(format!("the backend does not sign with {name}"));
                continue;
            }
            other => ok(&format!("sign, with {name},"), other)?,
        };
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
            let signed = ok(
                &format!("sign, a digest, with {name},"),
                sign(Step::Whole, ToSign::Digest(&digest)),
            )?;
            right("a digest", signed.signature)?;
            refused(
                &format!("sign, with {name}, a digest of 20 bytes that is said to be SHA-256,"),
                sign(Step::Whole, ToSign::Digest(&digest[..20])),
                &[ErrorKind::BadParameters],
            )?;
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
            notes.push(format!(
                "the backend does not sign long data in pieces with {name}"
            ));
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
    // In none of them, perhaps: the notes say so, and the key was made.
    run.notes.extend(notes);
    Ok(())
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
        if !run.declares_for(Call::ImportKey, &spec) {
            continue;
        }
        let material = Material::clear(KeyClass::Symmetric, secret.clone());
        let request = ImportKey::new(id.clone(), spec, usage, false, material);
        match run.backend.import_key(&run.ctx(), &request) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => continue,
            other => {
                let created = ok("import_key, a key to make a MAC with,", other)?;
                run.made_to_use(&id, &created)?;
                key = Some((id, created.key));
                break;
            }
        }
    }
    let Some((id, key)) = key else {
        return not_tried(
            "the backend imports no key of 32 bytes, of HMAC-SHA256 nor of AES: the checker cannot \
             tell what its MAC must be",
        );
    };
    let parameters = CryptographicParameters::new().cryptographic_algorithm(hmac);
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
    let usage = CryptographicUsageMask::KEY_AGREEMENT;
    let example = |value| ml_kem::example(name, value);
    let parameters = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
    let lacks = |error: &BackendError| error.kind == ErrorKind::UnsupportedParameters;
    let decapsulates = run.declares_for(Call::Decapsulate, spec);
    let mut tried = false;

    if run.declares_for(Call::ImportKey, spec) {
        let import = |run: &Run<'_>, id: &ObjectId, seed: &[u8], key: &[u8]| {
            let pkcs8 = ml_kem::pkcs8(name, seed, key);
            let material = Material::clear(KeyClass::Private, pkcs8);
            let request = ImportKey::new(id.clone(), spec.clone(), usage, false, material);
            run.backend.import_key(&run.ctx(), &request)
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
        let request = CreateKey::new(id.clone(), spec.clone(), usage, false);
        let call = format!("create_key_pair, {name},");
        let created = match run.backend.create_key_pair(&run.ctx(), &request) {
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
        let usage = CryptographicUsageMask::KEY_AGREEMENT;
        let request = ImportKey::new(id.clone(), spec.clone(), usage, false, material);
        match run.backend.import_key(&run.ctx(), &request) {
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
    let usage = CryptographicUsageMask::UNWRAP_KEY;
    let request = CreateKey::new(id.clone(), spec, usage, false);
    match run.backend.create_key_pair(&run.ctx(), &request) {
        Err(error) if error.kind == ErrorKind::UnsupportedParameters => Ok(None),
        answer => {
            let call = format!("create_key_pair, {name}, to decapsulate with,");
            let created = ok(&call, answer)?;
            run.made_to_use(&id, &created)?;
            let public = public_half(kem.kind, "create_key_pair", &created)?;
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
        let request = ImportKey::new(id.clone(), spec, usage(), true, material);
        if let Ok(created) = run.backend.import_key(&run.ctx(), &request) {
            run.made.push((id, created.key));
        }
    }
    // A key that leaves is seen when it leaves, and then where it is said.
    if run.declares(Call::ExportKey)
        && let Ok(made) = run.make(true)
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
