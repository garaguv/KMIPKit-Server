//! What the tests with a token share.
#![allow(dead_code)] // Each file of tests uses a part.

use std::env;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::{Slot, TokenInfo};
use cryptoki::types::AuthPin;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute as Kmip, CryptographicParameters};
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm as A, CryptographicUsageMask as Mask, RecommendedCurve,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Config, Context, CreateKey, Created, Crypt, Crypted,
    Direction, ErrorKind, Health, ImportKey, KeyClass, KeyRef, KeySpec, Material, ObjectId, Plugin,
    RequestId,
};
use kmipkit_plugin_pkcs11::Pkcs11Plugin;
use openssl::pkey::{PKey, Private};
use serde_json::{Value, json};

/// The settings of the plugin, in `KMIPKIT_PKCS11_SETTINGS`.
pub fn settings() -> Value {
    let text = env::var("KMIPKIT_PKCS11_SETTINGS")
        .expect("KMIPKIT_PKCS11_SETTINGS has the settings of the plugin");
    serde_json::from_str(&text).expect("KMIPKIT_PKCS11_SETTINGS is JSON")
}

pub fn config(settings: &Value) -> Config {
    Config::new(settings.to_string())
}

pub fn open(settings: &Value) -> Box<dyn Backend> {
    Pkcs11Plugin::default().open(&config(settings)).unwrap()
}

pub fn now() -> u128 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_nanos()
}

pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

pub fn ctx() -> Context<'static> {
    Context::new(RequestId(now().to_be_bytes()), deadline())
}

/// An identifier nobody used.
pub fn id(what: &str) -> ObjectId {
    ObjectId(format!("test-{what}-{:x}", now()))
}

pub fn symmetric(algorithm: A, bits: u32) -> KeySpec {
    KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits)
}

pub fn rsa(bits: u32) -> KeySpec {
    KeySpec::new(KeyClass::Private, Some(A::Rsa.into()), bits)
}

pub fn curve(curve: RecommendedCurve, bits: u32) -> KeySpec {
    let mut spec = KeySpec::new(KeyClass::Private, Some(A::Ec.into()), bits);
    spec.curve = Some(curve.into());
    spec
}

pub fn both() -> Mask {
    Mask::ENCRYPT | Mask::DECRYPT
}

/// A request for an AES key of 256 bits. `extractable` is what a client asks
/// by default, and no key of the plugin is.
pub fn aes(id: &ObjectId) -> CreateKey {
    CreateKey::new(id.clone(), symmetric(A::Aes, 256), both(), true)
}

pub fn pair(id: &ObjectId, spec: KeySpec) -> CreateKey {
    CreateKey::new(id.clone(), spec, Mask::SIGN, true)
}

pub fn import(
    backend: &dyn Backend,
    id: &ObjectId,
    spec: KeySpec,
    usage: Mask,
    bytes: &[u8],
) -> Result<Created, BackendError> {
    let material = Material::clear(spec.class, bytes.to_vec());
    let request = ImportKey::new(id.clone(), spec, usage, true, material);
    backend.import_key(&ctx(), &request)
}

pub fn import_private(
    backend: &dyn Backend,
    id: &ObjectId,
    spec: KeySpec,
    usage: Mask,
    key: &PKey<Private>,
) -> Created {
    let pkcs8 = key.private_key_to_pkcs8().unwrap();
    import(backend, id, spec, usage, &pkcs8).unwrap()
}

pub fn set_uses(
    backend: &dyn Backend,
    id: &ObjectId,
    key: &KeyRef,
    mask: Mask,
) -> Result<(), BackendError> {
    let change = AttributeChange::new(vec![Kmip::CryptographicUsageMask(mask)], Vec::new());
    backend.set_attributes(&ctx(), id, key, &change)
}

pub fn encrypt(
    backend: &dyn Backend,
    id: &ObjectId,
    key: &KeyRef,
    parameters: &CryptographicParameters,
    data: &[u8],
) -> Result<Crypted, BackendError> {
    let request = Crypt::new(Direction::Encrypt, parameters, data);
    backend.crypt(&ctx(), id, key, &request)
}

pub fn kind<T>(answer: Result<T, BackendError>) -> Option<ErrorKind> {
    answer.err().map(|error| error.kind)
}

/// What a call answered, in a line.
pub fn said<T>(answer: &Result<T, BackendError>) -> String {
    match answer {
        Ok(_) => "done".to_owned(),
        Err(error) => error.to_string(),
    }
}

/// Whether the backend says that it is down.
pub fn down(backend: &dyn Backend) -> bool {
    let health = backend.health(deadline());
    println!("pkcs11: {health:?}");
    matches!(health, Health::Down(_))
}

/// Waits until the backend is well: what is lost comes back by itself.
pub fn well(backend: &dyn Backend) {
    let start = Instant::now();
    while backend.health(deadline()) != Health::Ok {
        assert!(start.elapsed() < Duration::from_secs(40), "it is not back");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// --- A library that fails on purpose -------------------------------------------

/// The order that loses the library in this function, `before` or `after` it
/// does its work, once.
pub fn fall(when: &str, function: &str) -> String {
    static NUMBER: AtomicU64 = AtomicU64::new(1);
    let number = NUMBER.fetch_add(1, Ordering::SeqCst);
    format!("fall-{when} {function} {number}\n")
}

/// What the shim is told, until this is dropped.
pub struct Orders(String);

impl Orders {
    /// Nothing yet, and nothing counted.
    pub fn new() -> Orders {
        let path = env::var("KMIPKIT_SHIM_CONTROL").expect("KMIPKIT_SHIM_CONTROL names a file");
        Orders::at(path)
    }

    /// The same, in this file.
    pub fn at(path: String) -> Orders {
        let orders = Orders(path);
        orders.are("");
        let _ = fs::remove_file(orders.log());
        orders
    }

    pub fn are(&self, lines: &str) {
        // Whole at once: a library with threads may be reading it.
        let new = format!("{}.new", self.0);
        fs::write(&new, lines).unwrap();
        fs::rename(&new, &self.0).unwrap();
    }

    pub fn log(&self) -> String {
        format!("{}.log", self.0)
    }

    /// What the shim wrote in its log.
    pub fn said(&self) -> Vec<String> {
        let log = fs::read_to_string(self.log()).unwrap_or_default();
        log.lines().map(str::to_owned).collect()
    }

    /// How many lines of the log say this.
    pub fn count(&self, what: &str) -> usize {
        let said = self.said();
        said.iter().filter(|line| line.contains(what)).count()
    }
}

impl Drop for Orders {
    fn drop(&mut self) {
        let _ = fs::write(&self.0, "");
    }
}

// --- A token in memory ---------------------------------------------------------

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// The folder of `pkcs11.h`, in the package the plugin calls the library with.
fn header() -> PathBuf {
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let asked = Command::new(cargo)
        .args(["metadata", "--format-version=1", "--offline", "--locked"])
        // Without it cargo wants the packages of every other system too, which
        // are not there where only this one was ever built.
        .args(["--filter-platform", "host-tuple"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let why = String::from_utf8_lossy(&asked.stderr);
    assert!(
        asked.status.success(),
        "cargo does not say where it is: {why}"
    );
    let packages: Value = serde_json::from_slice(&asked.stdout).unwrap();
    let packages = packages["packages"].as_array().unwrap();
    let is = |package: &&Value| package["name"] == "cryptoki-sys";
    let found = packages.iter().find(is).unwrap()["manifest_path"].as_str();
    Path::new(found.unwrap()).with_file_name("vendor")
}

/// The two libraries, built once.
fn built() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let folder = folder.join(format!("token-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let header = header();
        for name in ["shim", "token"] {
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/shim");
            let built = Command::new("cc")
                .args(["-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-I"])
                .arg(&header)
                .arg(source.join(name).with_extension("c"))
                .arg("-o")
                .arg(folder.join(name).with_extension("so"))
                .status()
                .unwrap();
            assert!(built.success(), "{name}.c does not compile");
        }
        folder
    })
}

/// A library of the test alone, with the token in memory behind the one that
/// fails on purpose, and the settings of its token. They are built here, with
/// `cc`, and `name` is of one test of the file.
pub fn library(name: &str) -> (Orders, Value) {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let folder = folder.join(format!("token-{name}-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    // Whatever the umask is: what others can write is not loaded.
    mode(&folder, 0o755);
    for file in ["shim.so", "token.so"] {
        fs::copy(built().join(file), folder.join(file)).unwrap();
        mode(&folder.join(file), 0o755);
    }
    let settings = json!({
        "library": folder.join("shim.so"),
        "token": "kmipkit",
        "pin_file": pin_file(&format!("token-{name}"), "1234"),
    });
    let orders = folder.join("orders").to_str().unwrap().to_owned();
    (Orders::at(orders), settings)
}

// --- The library without the plugin -------------------------------------------

/// The library, used directly. A process initializes it once: no backend is
/// open while one of these lives, and a session of it is dropped before it
/// is.
pub struct Direct(pub Pkcs11);

impl Direct {
    pub fn new(settings: &Value) -> Direct {
        let pkcs11 = Pkcs11::new(settings["library"].as_str().unwrap()).unwrap();
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .unwrap();
        Direct(pkcs11)
    }

    pub fn tokens(&self) -> Vec<(Slot, TokenInfo)> {
        let slots = self.0.get_slots_with_token().unwrap();
        slots
            .into_iter()
            .map(|slot| (slot, self.0.get_token_info(slot).unwrap()))
            .collect()
    }

    pub fn slot(&self, label: &str) -> Slot {
        let has = |(_, token): &(Slot, TokenInfo)| token.label() == label;
        self.tokens().into_iter().find(has).unwrap().0
    }

    /// A session of the user of the token of the settings.
    pub fn user(&self, settings: &Value) -> Session {
        let slot = self.slot(settings["token"].as_str().unwrap());
        let session = self.0.open_rw_session(slot).unwrap();
        session.login(UserType::User, Some(&pin(settings))).unwrap();
        session
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        let _ = self.0.clone().finalize();
    }
}

pub fn pin(settings: &Value) -> AuthPin {
    let file = settings["pin_file"].as_str().unwrap();
    AuthPin::from(fs::read_to_string(file).unwrap().trim_end())
}

/// Every object of the token with this label: its class, and the handle.
pub fn labelled(session: &Session, id: &ObjectId) -> Vec<(ObjectClass, ObjectHandle)> {
    let label = Attribute::Label(id.0.clone().into_bytes());
    let class = |handle| {
        let read = session.get_attributes(handle, &[AttributeType::Class]);
        match read.unwrap()[..] {
            [Attribute::Class(class)] => (class, handle),
            _ => panic!("an object with no class"),
        }
    };
    let found = session.find_objects(&[label]).unwrap();
    found.into_iter().map(class).collect()
}

/// A new token in the library, with this PIN for its user. Gives its label.
pub fn new_token(settings: &Value, pin: &str) -> String {
    let label = format!("kmipkit-{:x}", now() & 0xFFFF_FFFF);
    let officer = AuthPin::from("the-officer-of-the-test");
    if let Ok(spare) = env::var("KMIPKIT_PKCS11_SPARE_SLOT") {
        let direct = Direct::new(settings);
        let slot = Slot::try_from(spare.parse::<u64>().unwrap()).unwrap();
        direct.0.init_token(slot, &officer, &label).unwrap();
        let session = direct.0.open_rw_session(slot).unwrap();
        session.login(UserType::So, Some(&officer)).unwrap();
        let first = AuthPin::from("the-pin-the-officer-gave");
        session.init_pin(&first).unwrap();
        session.logout().unwrap();
        // The user changes it before it is good for anything.
        session.login(UserType::User, Some(&first)).unwrap();
        session.set_pin(&first, &AuthPin::from(pin)).unwrap();
        // A token that is initialized again may keep the label it had.
        return direct.0.get_token_info(slot).unwrap().label().to_owned();
    }
    let direct = Direct::new(settings);
    let free = direct
        .tokens()
        .into_iter()
        .find(|(_, token)| !token.token_initialized())
        .expect("the library shows no token that is not initialized")
        .0;
    direct.0.init_token(free, &officer, &label).unwrap();
    drop(direct);

    // The library may move the token when it is initialized again.
    let direct = Direct::new(settings);
    let session = direct.0.open_rw_session(direct.slot(&label)).unwrap();
    session.login(UserType::So, Some(&officer)).unwrap();
    session.init_pin(&AuthPin::from(pin)).unwrap();
    label
}

/// A file with a PIN, for its owner only.
pub fn pin_file(name: &str, pin: &str) -> String {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = env::temp_dir().join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_file(&path);
    let mut options = fs::OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    writeln!(file, "{pin}").unwrap();
    path.to_str().unwrap().to_owned()
}
