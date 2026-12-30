//! A backend in memory that exercises the whole plugin contract, for tests.
//!
//! [`FakePlugin`] is a plugin of KMIPKit-Server whose backend does
//! everything the contract (`kmipkit-plugin`, version 0.5) lets a
//! backend do: it has states of its own and uses a key only while it is
//! Active, it has labels and a listing, it applies the usage mask of a key,
//! it changes the format of its references, it encrypts long data in
//! pieces, it makes key pairs, signatures, MACs and secrets to share, and it wraps
//! and unwraps keys. It
//! passes the checker (`kmipkit-plugin-check`), and it is the double the tests of the server
//! use in place of a real backend.
//!
//! **It protects nothing.** Its keys live in the memory of the process and
//! are gone when the plugin is dropped. Its cipher is not a cipher: it
//! answers to the name of AES-GCM and is a few lines of arithmetic. So are its key
//! blocks: they have the header of one, and nothing else opens them. Its
//! random numbers are not for cryptography. Its key pairs, signatures, MACs
//! and encapsulations are real, of OpenSSL, because anybody with the public
//! key can tell.
//! Never put a real key in it.
//!
//! The keys belong to the [`FakePlugin`], not to the backend it opens: a
//! backend opened again finds the keys of the one before, as a real backend
//! does after a restart.
//!
//! ```
//! use std::time::{Duration, Instant};
//!
//! use kmipkit_plugin::kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask};
//! use kmipkit_plugin::{
//!     Config, Context, CreateKey, ErrorKind, JoinKey, KeyClass, KeySpec, ObjectId, Plugin, RequestId,
//! };
//! use kmipkit_plugin_fake::FakePlugin;
//!
//! let plugin = FakePlugin::new();
//! let backend = plugin.open(&Config::new("{}"))?;
//! let ctx = Context::new(RequestId([0; 16]), Instant::now() + Duration::from_secs(10));
//!
//! let id = ObjectId("a key".to_owned());
//! let aes = KeySpec::new(KeyClass::Symmetric, Some(CryptographicAlgorithm::Aes.into()), 256);
//! let request = CreateKey::new(id.clone(), aes, CryptographicUsageMask::ENCRYPT, false);
//! let created = backend.create_key(&ctx, &request)?;
//!
//! // It has labels: a repeat creates nothing.
//! let repeat = backend.create_key(&ctx, &request).unwrap_err();
//! assert_eq!(repeat.kind, ErrorKind::AlreadyExists);
//!
//! // Another backend of the same plugin finds the key.
//! drop(backend);
//! let again = plugin.open(&Config::new("{}"))?;
//! assert_eq!(again.describe_key(&ctx, &id, &created.key)?, created.facts);
//! # Ok::<(), kmipkit_plugin::BackendError>(())
//! ```

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Digest};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm,
    KemAlgorithm, KeyFormatType, KeyRoleType, Mask, MaskGenerator, PaddingMethod,
    ProtectionStorageMask, RecommendedCurve, RevocationReasonCode, State, Tag,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Call, Capabilities, CheckMethod, CheckValue, CipherMac,
    Config, Context, CreateKey, Created, Crypt, Crypted, Cursor, Decapsulate, DeriveKey,
    DeriveMethod, DestroyKind, Destroyed, Direction, Encapsulate, Encapsulated, ErrorKind, Found,
    Health, ImportKey, JoinKey, KeyBlock, KeyBlockHeader, KeyClass, KeyFacts, KeyPage, KeyRef,
    KeySpec, Listing, Mac, Maced, Material, MaterialForm, ObjectId, OptionalBlock, Plugin,
    PluginInfo, Sign, Signed, StateChange, Step, Storage, StreamRef, Support, ToSign, UnwrapKey,
    UnwrapWith, Verified, Verify, VerifyMac, WrapForm, WrapKey, WrapWith, Wrapped, checked,
    is_the_way,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::cipher as ossl_cipher;
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::{MessageDigest, hash};
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private};
use openssl::pkey_ctx::{PkeyCtx, PkeyCtxRef};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use openssl::symm::{Cipher, Crypter, Mode};

mod ml_kem;

use ml_kem::{SEED_BYTES, Set};

/// The IV of the pretend AES-GCM, in bytes.
const IV_BYTES: usize = 12;
/// Long data that nobody finishes is forgotten after this long.
const STREAM_LIFE: Duration = Duration::from_secs(60);
/// When a fake that declares [`DestroyKind::Scheduled`] says that a key it was
/// asked to destroy will be gone: 2100-01-01.
const ERASED_AT: i64 = 4_102_444_800;

/// A way of being wrong on purpose, to prove that a test notices.
///
/// Each one breaks one rule of the contract, the one a check of
/// `kmipkit-plugin-check` looks at; the number of that check is in
/// parentheses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Fault {
    /// `random` gives one byte less than asked (1).
    ShortRandom,
    /// `open` answers `Internal` to settings that are not its settings (1).
    SettingsAsInternal,
    /// `describe_key` states another size of a symmetric key than the
    /// creation did (2).
    FactsDiffer,
    /// The keys are lost when the backend is closed (3).
    ForgetsOnClose,
    /// A repeated creation creates a second key (4).
    DuplicatesOnRepeat,
    /// Destroying a key that is gone is an error (5).
    SecondDestroyFails,
    /// Decrypting gives something else than what was encrypted (6).
    DecryptsWrong,
    /// `open` gives the backend without `checked` around it, so nothing
    /// refuses a feature the backend does not understand (7).
    Unwrapped,
    /// A call that arrives after its deadline is done all the same (8).
    IgnoresDeadline,
    /// Any change of state is accepted, whatever the state (9).
    AnyStateChange,
    /// `list_keys` says its first page is the last (10).
    ListStopsEarly,
    /// `describe_key` takes one caller at a time and refuses the others
    /// (11).
    OneCallAtATime,
    /// A pair on a curve that is declared is on P-256 (12).
    MakesAnotherCurve,
    /// A signature on a curve is `r` and `s` alone, not in DER (12).
    SignsWithoutDer,
    /// Data that does not decrypt with RSA fails in one way with a label, and
    /// in another without (12).
    TellsThePadding,
    /// A digest of any length is signed, as if it had been filled up to
    /// that of its hash (12).
    SignsAnyDigest,
    /// A digest to sign is hashed again, as if it were data (12).
    HashesADigest,
    /// A digest is not signed, and the error says that the backend is at fault,
    /// not that it does not have it (12).
    FailsOnADigest,
    /// A *Context String* it does not apply is passed over: it signs as if the
    /// parameters did not have it (12).
    SignsWithoutContext,
    /// Any signature is right (12).
    AnySignatureIsValid,
    /// Any MAC is right (13).
    AnyMacIsValid,
    /// A *Context String* it does not apply is passed over in a MAC (13).
    MacWithoutContext,
    /// What the backend declares is different each time it is opened (1).
    CapabilitiesChange,
    /// AES keys of 192 bits are declared, and none is made (1).
    DeclaresWhatItLacks,
    /// The digest of a key is that of other bytes (2).
    WrongDigest,
    /// A reference has more than 64 KiB (3).
    HugeReference,
    /// `find_key` still finds a key that was destroyed (5).
    FindsDestroyed,
    /// A key that was destroyed is still exported and used (5).
    UsesDestroyed,
    /// The IV the backend chose is not in the answer (6).
    KeepsItsIv,
    /// The IV the backend chooses is always the same (6).
    SameIvTwice,
    /// The tag is at the end of the ciphertext, and not apart (6).
    TagAtTheEnd,
    /// A tag that does not verify decrypts all the same (6).
    IgnoresTag,
    /// A reference of long data that nobody gave begins long data (6).
    AnyStreamReference,
    /// Additional data that are not the ones that were encrypted decrypt
    /// all the same (6).
    IgnoresAad,
    /// A reference of long data has more than 4 KiB (6, 12, 13).
    HugeStreamReference,
    /// A piece of long data to encrypt that is not the last is answered
    /// with no reference to go on (6).
    NoStreamReference,
    /// `export_key` says that every key is an opaque object (1, 12).
    ExportsOtherClass,
    /// `destroy_key` destroys after its deadline (8).
    DestroysLate,
    /// `describe_key` answers after its deadline (8).
    AnswersLate,
    /// `Deactivate` is accepted, and changes nothing (9).
    DeactivateDoesNothing,
    /// A `Revoke` compromises the key, whatever its reason (9).
    RevokeAlwaysCompromises,
    /// A key is used in any state (9).
    UsesAnyState,
    /// The error of `open` shows the settings it was given (15).
    SettingsInError,
    /// The error of `import_key` shows the material it was given (15).
    MaterialInError,
    /// The error of a tag that does not verify shows the tag and the clear
    /// data (15).
    DataInError,
    /// The name of a key for people is its material (15).
    MaterialInFacts,
    /// `export_key` gives a key that was made to stay (1).
    ExportsWhatStays,
    /// `export_key` gives other bytes than the key has (1, 12).
    ExportsOtherBytes,
    /// The facts of a key do not show the attributes the backend keeps (1,
    /// 2, 9).
    HidesKept,
    /// After `refresh_ref`, the old reference is good no more (3).
    RefreshKillsOld,
    /// `find_key` finds no key (4, 12).
    FindsNothing,
    /// A creation that arrives after its deadline is refused, and the key
    /// is made all the same (8).
    RefusesAndCreates,
    /// The facts of a key pair have no public key (12).
    PairWithoutPublic,
    /// A MAC has a bit changed (13).
    WrongMac,
    /// The facts of every key say that it may leave (2, 12).
    SaysExtractable,
    /// A piece of long data in the middle is not encrypted: zeros come
    /// back (6).
    BreaksPieces,
    /// A creation that arrives after its deadline is refused, two seconds
    /// later (8).
    SlowWhenLate,
    /// Uses of a key that come together get the data of one another (16).
    MixesCalls,
    /// After more calls at the same time than it declares, the backend
    /// takes no more (16).
    StaysFull,
    /// A creation with a short deadline answers long after it (17).
    SlowWhenShort,
    /// A creation with a short deadline is refused, and the key is made all
    /// the same (17).
    CreatesWhenShort,
    /// A deadline that is far is taken for one that has passed (17).
    FarIsPast,
    /// The long data of a key goes on with another (18).
    CrossesStreams,
    /// A call about another key that uses its reference ends long data (18).
    LosesCrossedStream,
    /// Long data that begins ends the one there was (18).
    OneStream,
    /// Long data half way take the place of other calls (18).
    StreamsTakePlaces,
    /// While the backend is away, no key is found (19).
    NotFoundWhenAway,
    /// A creation while the backend is away is refused, and the key is made
    /// all the same (19).
    CreatesWhenAway,
    /// While the backend is away, a call answers long after its deadline
    /// (19).
    SlowWhenAway,
    /// While the backend is away, `health` says that all is well (19).
    WellWhenAway,
    /// A backend that comes back is not seen until it is opened again (19).
    StaysAway,
    /// A backend that went away comes back without its keys (19).
    ForgetsWhenAway,
    /// The secret of a decapsulation has a bit changed (14).
    WrongSharedSecret,
    /// The secret of an encapsulation is not the one its data gives (14).
    EncapsulatesAnother,
    /// Every encapsulation for a key is the same (14).
    SameEncapsulation,
    /// Data to decapsulate that no encapsulation gives makes a secret all
    /// the same (14).
    TakesAnyEncapsulation,
    /// Data to decapsulate that is wrong is refused, and a key is made all
    /// the same (14).
    KeepsRefusedSecret,
    /// The facts of the secret of an encapsulation have another size than it
    /// was asked for (14).
    SaysAnotherSecret,
    /// `find_key` does not find a label of more than 32 characters (4, 12).
    LosesLongLabels,
    /// A key that waits to be erased is said to be gone when it is destroyed
    /// again (5). With this fault the fake declares that it erases later.
    ForgetsItWaits,
    /// To decrypt, the IV and the tag count as data: what was encrypted at the
    /// limit does not decrypt (6). It takes no pieces, in which it would.
    CountsTheTag,
    /// The IV of a client is refused to encrypt with, and the capabilities do
    /// not say that the backend chooses it (6).
    TakesNoIv,
    /// A key is refused in the way it was made for (6, 12). With this fault the
    /// fake declares that it makes each key for one way.
    RefusesItsParameters,
    /// A key is made for another way than the one it was asked for (2, 6). With
    /// this fault the fake makes each key for one way.
    MakesAnotherWay,
    /// A key is good for one way alone, and its facts do not say it (6, 12).
    /// With this fault the fake makes each key for one way.
    HidesItsWay,
    /// The same, and the refusal is that of a rule of the backend (6, 12).
    DeniesAnotherWay,
    /// The backend says which one it is with a text that is empty (1).
    HasNoName,
    /// The place where a page ended has more than 16 KiB (10).
    HugeCursor,
    /// A private key undoes OAEP with one hash for the data and for the mask,
    /// and the capabilities do not say that it has no other (12).
    HidesItsOaep,
    /// `decapsulate` refuses what no encapsulation of ML-KEM gave, and ML-KEM
    /// does not tell (14).
    TellsTheRejection,
    /// `decapsulate` gives another secret each time for what no encapsulation
    /// of ML-KEM gave (14).
    RejectsWithAnother,
    /// `import_key` takes a key of ML-KEM as its seed and not as itself (14).
    OnlySeeds,
    /// `import_key` takes a key of ML-KEM with the seed of another (14).
    SeedOfAnother,
    /// `encapsulate` takes a public key of ML-KEM that is none (14).
    TakesAnyPublicKey,
    /// A key that was made to stay is wrapped by another (21).
    WrapsWhatStays,
    /// A key whose block says that it is never exported is wrapped by another
    /// (21).
    WrapsWhatIsNotExported,
    /// The facts of a key do not have what its key block says (21).
    HidesItsHeader,
    /// A key is made for another use than the one its key block was to say (21).
    MakesAnotherHeader,
    /// The key block says more of its key than its facts do (21).
    AnotherHeaderInBlock,
    /// The answer of `wrap_key` does not say what the key block says (21).
    HidesWhatTheBlockSays,
    /// A key block with a bit changed is opened (21).
    OpensAnyBlock,
    /// How a key block does not open says why (21).
    TellsWhyItDoesNotOpen,
    /// A key that is unwrapped is another than the one that was wrapped (21).
    UnwrapsAnother,
    /// A key that is not for wrapping wraps (21).
    WrapsWithAnyKey,
    /// When the key that wraps is not there, the error is that of the one that is
    /// wrapped: the server would believe it lost (21).
    BlamesTheWrappedKey,
    /// What the client said against what the key block says is passed over (21).
    IgnoresWhatWasSaid,
    /// A wrapped key that is refused is kept all the same (21).
    KeepsRefusedKey,
    /// The check value of a key is that of another (21).
    WrongCheckValue,
    /// `wrap_key` is declared, and none of its forms (21).
    WrapsInNoForm,
    /// An optional block that was asked for is not in what the key block says (21).
    LosesAnOptionalBlock,
    /// The key block says that the key may go further than it was asked for (21).
    ExportsMoreThanAsked,
    /// A key that was made to stay comes back, from the form the backend keeps it in, as one
    /// that leaves (21).
    FreesWhatIsKept,
    /// The check value of a key of HMAC is that of some data (21).
    WrongHmacCheckValue,
    /// A key block that is asked for with a narrower mode of use says that of the key (21).
    IgnoresTheModeAsked,
    /// A private key leaves in another form than PKCS#8 (21).
    WrapsAnotherEncoding,
    /// What was wrapped and is no private key is kept as one (21).
    KeepsWhatIsNoKey,
    /// A private key that comes wrapped, and whose public half is that of another, is kept (21).
    KeepsHalfOfAnother,
    /// The fingerprint of a key is another for each object that has it (21).
    FingerprintsTheObject,
    /// It is another for the same bytes in another algorithm, and the backend derives by methods
    /// that take any bytes (21).
    FingerprintsTheAlgorithm,
    /// It is one for all the keys (21).
    FingerprintsAllAlike,
    /// It is as short as a check value (21).
    ShortFingerprint,
    /// The same base and the same data give another key each time (22).
    DerivesAtRandom,
    /// A mode of SP 800-108 is declared with a CMAC, and has none (22).
    LacksADeclaredFunction,
    /// A key that is derived has a bit changed (22).
    DerivesAnother,
    /// A key that is longer than what its method gives is made, with zeros at the end (22).
    DerivesPastTheEnd,
    /// What is derived from a key that was made to stay leaves (22).
    FreesWhatIsDerived,
    /// A key of 3DES is derived that has the same key of DES twice (22).
    DerivesWeakDes,
    /// A key that is derived is said to have another size (22).
    SaysAnotherDerivedKey,
    /// `derive_key` is declared, and none of its methods (22).
    DerivesInNoWay,
    /// The last part of a key is left out (23).
    JoinsWithoutTheLast,
    /// What are not the parts of the key, each in its place, are joined (23).
    JoinsAnything,
    /// Two parts with the same bytes are joined (23).
    JoinsTwins,
    /// What is made of a part that was made to stay leaves (23).
    FreesWhatIsJoined,
    /// A part of a key encrypts (23).
    UsesAPart,
    /// `join_key` is declared and `headers` is not (23).
    JoinsWithNoHeaders,
    /// Which MAC of ISO 9797-1 is asked for is passed over: it makes that of algorithm 1
    /// (13).
    IgnoresWhichMac,
    /// A MAC of a block cipher is declared, and is not made (13).
    LacksADeclaredMac,
    /// A *Tag Length* is passed over: the MAC is whole (13).
    IgnoresTheTagLength,
    /// A MAC that is shorter than the *Tag Length* verifies, if it begins well (13).
    VerifiesAShorterMac,
    /// Each key that is made takes memory for good (20).
    LeaksMemory,
    /// Each opening takes a file for good (20).
    LeaksFiles,
}

impl Fault {
    /// Every fault the first fifteen checks and the last one see: a test of the checker goes
    /// through them, so that none is left without a check that notices it.
    /// The others are in [`Fault::ENDURANCE`].
    pub const ALL: [Fault; 124] = [
        Fault::ShortRandom,
        Fault::SettingsAsInternal,
        Fault::FactsDiffer,
        Fault::ForgetsOnClose,
        Fault::DuplicatesOnRepeat,
        Fault::SecondDestroyFails,
        Fault::DecryptsWrong,
        Fault::Unwrapped,
        Fault::IgnoresDeadline,
        Fault::AnyStateChange,
        Fault::ListStopsEarly,
        Fault::OneCallAtATime,
        Fault::MakesAnotherCurve,
        Fault::SignsWithoutDer,
        Fault::TellsThePadding,
        Fault::SignsAnyDigest,
        Fault::HashesADigest,
        Fault::FailsOnADigest,
        Fault::SignsWithoutContext,
        Fault::AnySignatureIsValid,
        Fault::AnyMacIsValid,
        Fault::MacWithoutContext,
        Fault::CapabilitiesChange,
        Fault::DeclaresWhatItLacks,
        Fault::WrongDigest,
        Fault::HugeReference,
        Fault::FindsDestroyed,
        Fault::UsesDestroyed,
        Fault::KeepsItsIv,
        Fault::SameIvTwice,
        Fault::TagAtTheEnd,
        Fault::IgnoresTag,
        Fault::AnyStreamReference,
        Fault::IgnoresAad,
        Fault::HugeStreamReference,
        Fault::NoStreamReference,
        Fault::ExportsOtherClass,
        Fault::DestroysLate,
        Fault::AnswersLate,
        Fault::DeactivateDoesNothing,
        Fault::RevokeAlwaysCompromises,
        Fault::UsesAnyState,
        Fault::SettingsInError,
        Fault::MaterialInError,
        Fault::DataInError,
        Fault::MaterialInFacts,
        Fault::ExportsWhatStays,
        Fault::ExportsOtherBytes,
        Fault::HidesKept,
        Fault::RefreshKillsOld,
        Fault::FindsNothing,
        Fault::RefusesAndCreates,
        Fault::PairWithoutPublic,
        Fault::WrongMac,
        Fault::SaysExtractable,
        Fault::BreaksPieces,
        Fault::SlowWhenLate,
        Fault::WrongSharedSecret,
        Fault::EncapsulatesAnother,
        Fault::SameEncapsulation,
        Fault::TakesAnyEncapsulation,
        Fault::KeepsRefusedSecret,
        Fault::SaysAnotherSecret,
        Fault::LosesLongLabels,
        Fault::ForgetsItWaits,
        Fault::CountsTheTag,
        Fault::TakesNoIv,
        Fault::RefusesItsParameters,
        Fault::MakesAnotherWay,
        Fault::HidesItsWay,
        Fault::DeniesAnotherWay,
        Fault::HasNoName,
        Fault::HugeCursor,
        Fault::HidesItsOaep,
        Fault::TellsTheRejection,
        Fault::RejectsWithAnother,
        Fault::OnlySeeds,
        Fault::SeedOfAnother,
        Fault::TakesAnyPublicKey,
        Fault::WrapsWhatStays,
        Fault::WrapsWhatIsNotExported,
        Fault::HidesItsHeader,
        Fault::MakesAnotherHeader,
        Fault::AnotherHeaderInBlock,
        Fault::HidesWhatTheBlockSays,
        Fault::OpensAnyBlock,
        Fault::TellsWhyItDoesNotOpen,
        Fault::UnwrapsAnother,
        Fault::WrapsWithAnyKey,
        Fault::BlamesTheWrappedKey,
        Fault::IgnoresWhatWasSaid,
        Fault::KeepsRefusedKey,
        Fault::WrongCheckValue,
        Fault::WrapsInNoForm,
        Fault::LosesAnOptionalBlock,
        Fault::ExportsMoreThanAsked,
        Fault::FreesWhatIsKept,
        Fault::WrongHmacCheckValue,
        Fault::IgnoresTheModeAsked,
        Fault::WrapsAnotherEncoding,
        Fault::KeepsWhatIsNoKey,
        Fault::KeepsHalfOfAnother,
        Fault::IgnoresWhichMac,
        Fault::LacksADeclaredMac,
        Fault::IgnoresTheTagLength,
        Fault::VerifiesAShorterMac,
        Fault::FingerprintsTheObject,
        Fault::FingerprintsTheAlgorithm,
        Fault::FingerprintsAllAlike,
        Fault::ShortFingerprint,
        Fault::DerivesAtRandom,
        Fault::LacksADeclaredFunction,
        Fault::DerivesAnother,
        Fault::DerivesPastTheEnd,
        Fault::FreesWhatIsDerived,
        Fault::DerivesWeakDes,
        Fault::SaysAnotherDerivedKey,
        Fault::DerivesInNoWay,
        Fault::JoinsWithoutTheLast,
        Fault::JoinsAnything,
        Fault::JoinsTwins,
        Fault::FreesWhatIsJoined,
        Fault::UsesAPart,
        Fault::JoinsWithNoHeaders,
    ];
}

impl Fault {
    /// The ways of being wrong that show only in the endurance part of the
    /// checker, and are not in [`Fault::ALL`].
    pub const ENDURANCE: [Fault; 17] = [
        Fault::MixesCalls,
        Fault::StaysFull,
        Fault::SlowWhenShort,
        Fault::CreatesWhenShort,
        Fault::FarIsPast,
        Fault::CrossesStreams,
        Fault::LosesCrossedStream,
        Fault::OneStream,
        Fault::StreamsTakePlaces,
        Fault::NotFoundWhenAway,
        Fault::CreatesWhenAway,
        Fault::SlowWhenAway,
        Fault::WellWhenAway,
        Fault::StaysAway,
        Fault::ForgetsWhenAway,
        Fault::LeaksMemory,
        Fault::LeaksFiles,
    ];
}

/// Less than this is a short deadline, for a fault.
const SHORT: Duration = Duration::from_millis(300);
/// The long data half way that take every place, with a fault.
const PLACES: usize = 20;

/// The fake plugin. It holds the keys; the backends it opens share them,
/// and so does a clone of it.
#[derive(Clone)]
pub struct FakePlugin {
    store: Arc<Mutex<Store>>,
    capabilities: Capabilities,
    fixes: Option<Vec<CryptographicParameters>>,
    pieces: Option<BlockCipherMode>,
    cbc: bool,
    /// Whether a key of 3DES that is derived has its parity set.
    parity: bool,
    /// Whether no base comes from outside in the clear, nor any of payments.
    own_bases: bool,
    /// Whether nothing tells its keys apart but a byte of their check value.
    vague: bool,
    /// Whether a part does not come in the clear.
    parts_in_blocks: bool,
    fault: Option<Fault>,
}

impl FakePlugin {
    /// A correct fake that declares everything
    /// ([`full_capabilities`](FakePlugin::full_capabilities)), with no key.
    pub fn new() -> FakePlugin {
        FakePlugin {
            store: Arc::default(),
            capabilities: FakePlugin::full_capabilities(),
            fixes: None,
            pieces: None,
            cbc: false,
            parity: true,
            own_bases: false,
            vague: false,
            parts_in_blocks: false,
            fault: None,
        }
    }

    /// The same fake, as a device that leaves the bits of parity of a key of 3DES that it derives
    /// as they come.
    pub fn with_no_parity(mut self) -> FakePlugin {
        self.parity = false;
        self
    }

    /// The same fake, as a device that takes keys in the clear and not to derive from, and to which a
    /// base of payments comes in no way: it makes them.
    pub fn with_its_own_bases(mut self) -> FakePlugin {
        self.own_bases = true;
        self
    }

    /// The same fake, as a device that takes the parts of a key in a key block alone.
    pub fn with_parts_in_blocks(mut self) -> FakePlugin {
        self.parts_in_blocks = true;
        self
    }

    /// The same fake, as a device that gives no fingerprint, and check values of one byte: some keys have the
    /// same one.
    pub fn with_vague_keys(mut self) -> FakePlugin {
        self.vague = true;
        self
    }

    /// The same fake, wrong in one way.
    pub fn with_fault(mut self, fault: Fault) -> FakePlugin {
        self.fault = Some(fault);
        match fault {
            Fault::WrapsInNoForm => self.capabilities.wraps.clear(),
            Fault::DerivesInNoWay => self.capabilities.derives.clear(),
            Fault::JoinsWithNoHeaders => self.capabilities.headers = false,
            Fault::HasNoName => self.capabilities.identity = Some(String::new()),
            Fault::ForgetsItWaits => self.capabilities.destroy = DestroyKind::Scheduled,
            Fault::RefusesItsParameters => self.fixes = Some(Vec::new()),
            // In pieces it would decrypt.
            Fault::CountsTheTag => self.pieces = Some(BlockCipherMode::Cbc),
            Fault::HidesItsWay | Fault::DeniesAnotherWay => {
                self.fixes = Some(Vec::new());
                self.cbc = true;
            }
            Fault::MakesAnotherWay => {
                let cbc = CryptographicParameters::new()
                    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
                    .block_cipher_mode(BlockCipherMode::Cbc)
                    .padding_method(PaddingMethod::Pkcs5);
                self.fixes = Some(vec![cbc]);
                self.cbc = true;
            }
            _ => {}
        }
        self
    }

    /// The same fake, as a backend that fixes how a key is used when it makes it:
    /// for the way the client says or, if it says none, for the first of these
    /// that is of its algorithm, which is what an operator would write in the
    /// settings of a plugin. A key for which there is neither is not made.
    pub fn with_fixed_ways(mut self, defaults: Vec<CryptographicParameters>) -> FakePlugin {
        self.fixes = Some(defaults);
        self
    }

    /// The same fake, declaring these capabilities instead: a backend that
    /// can do less. What is not declared is refused, and the fake stops
    /// doing what goes with it: without `labels` a repeat creates another
    /// key, and without an attribute in `keeps` it is not among the facts
    /// of a key. What is declared and [`full_capabilities`] leaves out it does:
    /// it erases later, chooses the IV, and undoes the OAEP of `oaep` alone.
    ///
    /// [`full_capabilities`]: FakePlugin::full_capabilities
    pub fn with_capabilities(mut self, capabilities: Capabilities) -> FakePlugin {
        self.capabilities = capabilities;
        self
    }

    /// The same fake, which encrypts with AES in CBC too. As with all it does, it
    /// has the shape of the mode and none of its strength.
    pub fn with_cbc(mut self) -> FakePlugin {
        self.cbc = true;
        self
    }

    /// The same fake, as a backend that takes long data in pieces in this mode
    /// alone.
    pub fn with_pieces_of(mut self, mode: BlockCipherMode) -> FakePlugin {
        self.pieces = Some(mode);
        self
    }

    /// Takes the backend away, as a device that is turned off, or brings it
    /// back. The keys stay, and the long data half way are lost.
    pub fn set_away(&self, away: bool) {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store.streams.clear();
        store.held.clear();
        if self.fault == Some(Fault::ForgetsWhenAway) {
            store.keys.clear();
        }
        // With this fault it is seen again when it is opened again.
        store.away = away || self.fault == Some(Fault::StaysAway);
    }

    /// What the fake declares unless told otherwise: every optional call,
    /// labels, a full listing, and the state and the usage mask kept by the
    /// backend. Keys: AES of 128, 192 and 256 bits, secret data, opaque
    /// objects, a key of 256 bits of HMAC-SHA256 and one of 3DES of 112, for their MACs, and
    /// pairs of RSA of 2048 bits, on the curves P-256 and secp256k1, and of Ed25519. It
    /// signs with SHA-256, its MACs are HMAC-SHA256, CMAC and CBC-MAC with AES and algorithm 3
    /// of ISO 9797-1 with 3DES, and it encapsulates with
    /// RSASVE and with the three parameter sets of ML-KEM. It wraps and unwraps AES
    /// keys in every form but one, and private keys of RSA and on P-256 in that one. Its keys have what a key block says of them, and it derives in
    /// every way.
    pub fn full_capabilities() -> Capabilities {
        let aes = Some(CryptographicAlgorithm::Aes.into());
        let sizes = [128, 192, 256];
        let mut capabilities = Capabilities::new(
            Storage::Resident,
            ProtectionStorageMask::SOFTWARE,
            8,
            1 << 20,
        );
        capabilities.labels = true;
        capabilities.identity = Some("the fake backend".to_owned());
        capabilities.listing = Listing::Full;
        capabilities.keeps = vec![Tag::State, Tag::CryptographicUsageMask];
        let mut pairs = |call| {
            let private = |algorithm: CryptographicAlgorithm, bits| {
                Support::keys(call, KeyClass::Private, Some(algorithm.into()), &[bits])
            };
            capabilities.supports.extend([
                private(CryptographicAlgorithm::Rsa, 2048),
                private(CryptographicAlgorithm::Ec, 256),
                private(CryptographicAlgorithm::Ed25519, 256),
            ]);
        };
        pairs(Call::CreateKeyPair);
        pairs(Call::ImportKey);
        pairs(Call::Sign);
        pairs(Call::Verify);
        capabilities.supports.push(Support::keys(
            Call::Crypt,
            KeyClass::Private,
            Some(CryptographicAlgorithm::Rsa.into()),
            &[2048],
        ));
        for call in [Call::Encapsulate, Call::Decapsulate] {
            let rsa = Some(CryptographicAlgorithm::Rsa.into());
            let support = Support::keys(call, KeyClass::Private, rsa, &[2048]);
            capabilities.supports.push(support);
        }
        for set in &ml_kem::SETS {
            let KeySpec {
                class,
                algorithm,
                length_bits,
                ..
            } = set.spec();
            for call in [
                Call::CreateKeyPair,
                Call::ImportKey,
                Call::Encapsulate,
                Call::Decapsulate,
            ] {
                let support = Support::keys(call, class, algorithm, &[length_bits]);
                capabilities.supports.push(support);
            }
        }
        for call in [Call::Mac, Call::VerifyMac] {
            let hmac = Some(CryptographicAlgorithm::HmacSha256.into());
            let support = Support::keys(call, KeyClass::Symmetric, hmac, &[]);
            capabilities.supports.push(support);
        }
        for call in [Call::WrapKey, Call::UnwrapKey] {
            let support = Support::keys(call, KeyClass::Symmetric, aes, &sizes);
            capabilities.supports.push(support);
            for (algorithm, bits) in [
                (CryptographicAlgorithm::Rsa, 2048),
                (CryptographicAlgorithm::Ec, 256),
            ] {
                let private = Some(algorithm.into());
                let support = Support::keys(call, KeyClass::Private, private, &[bits]);
                capabilities.supports.push(support);
            }
        }
        capabilities.wraps = vec![
            WrapForm::KeyBlock,
            WrapForm::Rsa,
            WrapForm::AsKept,
            WrapForm::Pkcs8,
        ];
        capabilities.unwraps.clone_from(&capabilities.wraps);
        capabilities.headers = true;
        capabilities.curves = vec![RecommendedCurve::Secp256k1.into()];
        let (cipher, des) = (
            CryptographicAlgorithm::Aes,
            CryptographicAlgorithm::TripleDes,
        );
        capabilities.cipher_macs = vec![
            CipherMac::cmac(cipher),
            CipherMac::cbc_mac(cipher, None),
            CipherMac::cbc_mac(des, Some(KeyRoleType::Mac97973)),
        ];
        capabilities.supports.push(Support::new(Call::DeriveKey));
        for (algorithm, sizes) in [(cipher, &sizes[..]), (des, &[112])] {
            let algorithm = Some(algorithm.into());
            let join = Support::keys(Call::JoinKey, KeyClass::Symmetric, algorithm, sizes);
            capabilities.supports.push(join);
        }
        capabilities.derives = vec![
            DeriveMethod::Encrypt,
            DeriveMethod::Hash,
            DeriveMethod::Hmac,
            DeriveMethod::Counter,
            DeriveMethod::Feedback,
            DeriveMethod::DoublePipeline,
            DeriveMethod::Hkdf,
            DeriveMethod::Pbkdf2,
            DeriveMethod::Agree,
            DeriveMethod::DukptInitialKey,
            DeriveMethod::EmvCardKeyA,
            DeriveMethod::EmvCardKeyB,
            DeriveMethod::EmvCardKeyC,
            DeriveMethod::EmvSessionKey,
        ];
        for call in [Call::CreateKey, Call::ImportKey] {
            let hmac = Some(CryptographicAlgorithm::HmacSha256.into());
            capabilities.supports.extend([
                Support::keys(call, KeyClass::Symmetric, aes, &sizes),
                Support::keys(call, KeyClass::Symmetric, hmac, &[256]),
                Support::keys(call, KeyClass::Symmetric, Some(des.into()), &[112]),
                Support::keys(call, KeyClass::SecretData, None, &[]),
                Support::keys(call, KeyClass::Opaque, None, &[]),
            ]);
        }
        capabilities.supports.extend([
            Support::new(Call::ExportKey),
            Support::keys(Call::Crypt, KeyClass::Symmetric, aes, &sizes),
            Support::new(Call::Random),
            Support::new(Call::ListKeys),
            Support::new(Call::FindKey),
            Support::new(Call::RefreshRef),
        ]);
        capabilities
    }
}

impl Default for FakePlugin {
    fn default() -> FakePlugin {
        FakePlugin::new()
    }
}

impl Plugin for FakePlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("fake", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    /// Opens a backend on the keys of the plugin. The fake has no setting:
    /// its settings are the empty object, `{}`, and anything else is
    /// [`BadSettings`](ErrorKind::BadSettings). A server that speaks
    /// another version of the contract is refused.
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        if config.settings.trim() != "{}" {
            let kind = match self.fault {
                Some(Fault::SettingsAsInternal) => ErrorKind::Internal,
                _ => ErrorKind::BadSettings,
            };
            let mut detail = "the fake has no setting: write {}".to_owned();
            if self.fault == Some(Fault::SettingsInError) {
                detail = format!("{detail}, not {}", config.settings.as_str());
            }
            return Err(error(kind, detail));
        }
        if !self.info().contract.contains(&config.core) {
            return Err(error(
                ErrorKind::NotSupported,
                format!("the fake does not speak contract {}", config.core),
            ));
        }
        let mut capabilities = self.capabilities.clone();
        if self.fault == Some(Fault::CapabilitiesChange) {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.opened += 1;
            capabilities.max_message_bytes += store.opened;
        }
        {
            let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.away &= self.fault != Some(Fault::StaysAway);
            if self.fault == Some(Fault::LeaksFiles) {
                let file = std::env::current_exe().and_then(File::open);
                store.files.extend(file.ok());
            }
        }
        let backend = Box::new(FakeBackend {
            store: Arc::clone(&self.store),
            capabilities,
            fixes: self.fixes.clone(),
            pieces: self.pieces,
            cbc: self.cbc,
            parity: self.parity,
            own_bases: self.own_bases,
            vague: self.vague,
            parts_in_blocks: self.parts_in_blocks,
            fault: self.fault,
            busy: Mutex::new(()),
            inside: AtomicU32::new(0),
            full: AtomicBool::new(false),
        });
        Ok(match self.fault {
            Some(Fault::Unwrapped) => backend,
            _ => checked(backend),
        })
    }
}

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

fn not_found() -> BackendError {
    error(
        ErrorKind::KeyNotFound,
        "the fake has no key for this reference",
    )
}

// --- What the fake stores -----------------------------------------------------

#[derive(Default)]
struct Store {
    /// The number of the last key made. Numbers are not used again.
    last_key: u64,
    keys: BTreeMap<u64, Key>,
    last_stream: u64,
    streams: HashMap<u64, Stream>,
    /// Long data to sign, to verify or to make a MAC of.
    held: HashMap<u64, Held>,
    /// The keys a fault kept when they were destroyed, and whether they are
    /// still used.
    graves: BTreeMap<u64, Key>,
    haunted: bool,
    /// How many times a backend was opened, for a fault that counts them.
    opened: u32,
    /// The keys whose first reference a fault made stale.
    stale: Vec<u64>,
    /// Whether the backend is away ([`FakePlugin::set_away`]).
    away: bool,
    /// What a fault never gives back.
    memory: Vec<Vec<u8>>,
    files: Vec<File>,
}

struct Key {
    /// The label.
    id: ObjectId,
    spec: KeySpec,
    usage: CryptographicUsageMask,
    extractable: bool,
    state: State,
    material: Secret<Vec<u8>>,
    /// The public key, if this one is private.
    public: Option<Vec<u8>>,
    /// The way of use it was made for, if the fake fixes it.
    ways: Vec<CryptographicParameters>,
    /// What its key block says, if it was made with one.
    header: Option<KeyBlockHeader>,
}

/// Long data half way.
struct Stream {
    key: u64,
    direction: Direction,
    pad: Pad,
    started: Instant,
}

/// Long data that is hashed when it ends: the fake keeps it until then.
struct Held {
    /// The call, and what it is for: a key, or a public key.
    of: (Call, Vec<u8>),
    data: Secret<Vec<u8>>,
    started: Instant,
}

/// What a piece of [`Held`] data gives.
enum Piece {
    /// More to come.
    More(StreamRef),
    /// All of it.
    All(Secret<Vec<u8>>),
}

/// A reference: the version of its format, then the number of the key.
/// Format 1 writes the number with the high byte first, format 2 with the
/// low byte first. New keys get format 1; `refresh_ref` gives format 2;
/// both are good for ever.
fn reference(format: u8, number: u64) -> KeyRef {
    let number = match format {
        2 => number.to_le_bytes(),
        _ => number.to_be_bytes(),
    };
    let mut bytes = vec![format];
    bytes.extend_from_slice(&number);
    // The format of a fault: the same, and more bytes than a reference has.
    if format == 3 {
        bytes.resize(KeyRef::MAX_BYTES + 1, 0);
    }
    KeyRef(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn number_of(key: &KeyRef) -> Result<u64, BackendError> {
    let (format, number) = key.0.split_first().ok_or_else(not_found)?;
    let number = match format {
        3 if key.0.len() > KeyRef::MAX_BYTES => &number[..8],
        3 => return Err(not_found()),
        _ => number,
    };
    let number = <[u8; 8]>::try_from(number).map_err(|_| not_found())?;
    match format {
        1 | 3 => Ok(u64::from_be_bytes(number)),
        2 => Ok(u64::from_le_bytes(number)),
        _ => Err(not_found()),
    }
}

/// The key behind a reference, if it is the key of this object.
fn key_of<'a>(
    store: &'a mut Store,
    id: &ObjectId,
    key: &KeyRef,
) -> Result<(u64, &'a mut Key), BackendError> {
    let number = number_of(key)?;
    if key.0.first() == Some(&1) && store.stale.contains(&number) {
        return Err(not_found());
    }
    let found = match store.keys.contains_key(&number) {
        true => store.keys.get_mut(&number),
        false if store.haunted => store.graves.get_mut(&number),
        false => None,
    };
    let found = found.ok_or_else(not_found)?;
    if found.id != *id {
        return Err(error(
            ErrorKind::Denied,
            "the reference belongs to another object",
        ));
    }
    Ok((number, found))
}

/// The curves that the fake has: P-256, and one of those that a backend has to declare.
const CURVES: [(RecommendedCurve, Nid); 2] = [
    (RecommendedCurve::P256, Nid::X9_62_PRIME256V1),
    (RecommendedCurve::Secp256k1, Nid::SECP256K1),
];

/// The curve of a key like this, if it is one of the fake.
fn nid_of(spec: &KeySpec) -> Option<Nid> {
    let known = CURVES
        .iter()
        .find(|(curve, _)| spec.curve == Some((*curve).into()));
    known.map(|(_, nid)| *nid)
}

/// What the fake can keep.
fn supported(spec: &KeySpec) -> Result<(), BackendError> {
    let aes = Some(Enumerated::Known(CryptographicAlgorithm::Aes));
    let supported = match spec.class {
        KeyClass::Symmetric => {
            let is = |algorithm: CryptographicAlgorithm| spec.algorithm == Some(algorithm.into());
            (spec.algorithm == aes && [128, 192, 256].contains(&spec.length_bits))
                || (is(CryptographicAlgorithm::HmacSha256) && spec.length_bits == 256)
                || (is(CryptographicAlgorithm::TripleDes) && spec.length_bits == 112)
        }
        KeyClass::SecretData | KeyClass::Opaque => {
            spec.algorithm.is_none()
                && spec.length_bits.is_multiple_of(8)
                && (8..=8192).contains(&spec.length_bits)
        }
        KeyClass::Private => {
            let known = |algorithm| spec.algorithm == Some(Enumerated::Known(algorithm));
            let is_256 = spec.length_bits == 256;
            (known(CryptographicAlgorithm::Rsa) && spec.length_bits == 2048 && spec.curve.is_none())
                || (known(CryptographicAlgorithm::Ec) && is_256 && nid_of(spec).is_some())
                || (known(CryptographicAlgorithm::Ed25519) && is_256 && spec.curve.is_none())
                || Set::of(spec).is_some()
        }
        _ => false,
    };
    if supported {
        Ok(())
    } else {
        Err(error(
            ErrorKind::UnsupportedParameters,
            format!("the fake has no keys like {spec:?}"),
        ))
    }
}

/// The bytes of a key: those of 3DES have a bit of parity in each, which its length does not
/// count.
fn bytes_of(spec: &KeySpec) -> usize {
    match spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into()) {
        true => 16,
        false => spec.length_bits as usize / 8,
    }
}

/// Bytes nobody can guess easily. Not for cryptography: they come from the
/// seeds the standard library gives its hash maps.
fn random_bytes(count: usize) -> Secret<Vec<u8>> {
    // Reserved at once: a buffer that grows leaves copies behind.
    let mut bytes = Vec::with_capacity(count);
    while bytes.len() < count {
        let word = RandomState::new().build_hasher().finish().to_le_bytes();
        let wanted = word.len().min(count - bytes.len());
        bytes.extend_from_slice(&word[..wanted]);
    }
    Secret::new(bytes)
}

// --- The cipher that is not one -----------------------------------------------

/// FNV-1a, a hash for tables. Here it makes a pad out of a key.
fn fnv(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

/// What stands in for AES-GCM: the data XOR a pad made from the key and the
/// IV, and a 16-byte tag over the additional data and the ciphertext. It
/// has the shape of the real thing (an IV, a tag that fails when a byte
/// changes, pieces) and none of its strength.
struct Pad {
    seed: u64,
    position: u64,
    tag: u64,
}

impl Pad {
    fn new(key: &[u8], iv: &[u8], aad: &[u8]) -> Pad {
        let seed = fnv(fnv(0xCBF2_9CE4_8422_2325, key), iv);
        Pad {
            seed,
            position: 0,
            tag: fnv(seed, aad),
        }
    }

    /// The next piece of data, encrypted or decrypted.
    fn apply(&mut self, direction: Direction, data: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(data.len());
        for &input in data {
            let block = fnv(self.seed, &(self.position / 8).to_le_bytes());
            let pad = block.to_le_bytes()[(self.position % 8) as usize];
            self.position += 1;
            let ciphertext = match direction {
                Direction::Encrypt => input ^ pad,
                Direction::Decrypt => input,
            };
            self.tag = fnv(self.tag, &[ciphertext]);
            output.push(input ^ pad);
        }
        output
    }

    fn tag(&self) -> Vec<u8> {
        let mut tag = self.tag.to_le_bytes().to_vec();
        tag.extend_from_slice(&fnv(self.tag, b"tag").to_le_bytes());
        tag
    }
}

// --- Key blocks that are not ones ------------------------------------------------

/// What the fake wraps its own keys with, to give them as it keeps them.
const OWN: &[u8] = b"the key of the fake that wraps the others";
/// What such a block says of a key that has no header.
const NO_HEADER: &str = "ZZ";

/// The header of a key block, and after it, in hexadecimal, an IV, the key under a
/// [`Pad`] and its tag.
fn sealed(
    with: &[u8],
    version: char,
    header: &KeyBlockHeader,
    key: &[u8],
) -> Result<Wrapped, BackendError> {
    let rest = 2 * (IV_BYTES + key.len() + 16);
    let written = header.written(version, 'A', rest, 16).ok_or_else(|| {
        let why = "a key block cannot say this";
        error(ErrorKind::UnsupportedParameters, why)
    })?;
    let iv = random_bytes(IV_BYTES);
    let mut pad = Pad::new(with, &iv, written.as_bytes());
    let encrypted = pad.apply(Direction::Encrypt, key);
    let rest = [&iv[..], &encrypted, &pad.tag()].map(hex).concat();
    let mut wrapped = Wrapped::new(written + &rest.to_uppercase());
    wrapped.header = Some(header.clone());
    Ok(wrapped)
}

/// The key of a block, with its header. `any`: whatever its tag is.
fn unsealed(
    with: &[u8],
    version: char,
    block: &[u8],
    (any, tells): (bool, bool),
) -> Result<(KeyBlockHeader, Secret<Vec<u8>>), BackendError> {
    let failed = |why: &str| {
        let why = if tells {
            why
        } else {
            "the key block did not open"
        };
        error(ErrorKind::CryptoFailure, why)
    };
    let block = KeyBlock::read(block).ok_or_else(|| failed("it is no key block"))?;
    let digits = |at: usize| u8::from_str_radix(block.rest.get(at..at + 2)?, 16).ok();
    let rest: Option<Vec<u8>> = (0..block.rest.len()).step_by(2).map(digits).collect();
    let rest = rest.filter(|rest| rest.len() > IV_BYTES + 16 && block.version == version);
    let rest = rest.ok_or_else(|| failed("it has another length or version"))?;
    let (iv, rest) = rest.split_at(IV_BYTES);
    let (encrypted, tag) = rest.split_at(rest.len() - 16);
    let mut pad = Pad::new(with, iv, block.written.as_bytes());
    let key = Secret::new(pad.apply(Direction::Decrypt, encrypted));
    match pad.tag() == tag || any {
        true => Ok((block.header, key)),
        false => Err(failed("its MAC is another")),
    }
}

/// *AES Key Wrap with Padding* (RFC 5649) with OpenSSL. `None`: it does not open.
fn wrap_pad(key: &[u8], data: &[u8], wraps: bool) -> Option<Vec<u8>> {
    let cipher = match key.len() {
        16 => ossl_cipher::Cipher::aes_128_wrap_pad(),
        24 => ossl_cipher::Cipher::aes_192_wrap_pad(),
        _ => ossl_cipher::Cipher::aes_256_wrap_pad(),
    };
    let mut ctx = CipherCtx::new().ok()?;
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    match wraps {
        true => ctx.encrypt_init(Some(cipher), Some(key), None).ok()?,
        false => ctx.decrypt_init(Some(cipher), Some(key), None).ok()?,
    }
    if !wraps && (data.len() < 16 || !data.len().is_multiple_of(8)) {
        return None;
    }
    // OpenSSL erases as many bytes as came when a key does not open, which is more than what
    // would be in it: the room is for all of them.
    let mut out = vec![0; data.len() + 16];
    let bytes = ctx.cipher_update(data, Some(&mut out)).ok()?;
    out.truncate(bytes);
    Some(out)
}

/// Whether the public half of a private key is that of its private one.
fn is_whole(pkcs8: &[u8]) -> bool {
    let checked = || {
        let key = PKey::private_key_from_pkcs8(pkcs8)?;
        match key.id() {
            Id::RSA => {
                // Before the primes are tested, which is what costs.
                let rsa = key.rsa()?;
                let (Some(p), Some(q)) = (rsa.p(), rsa.q()) else {
                    return Ok(false);
                };
                let (mut ctx, mut product) = (BigNumContext::new()?, BigNum::new()?);
                product.checked_mul(p, q, &mut ctx)?;
                let short = p.num_bits().max(q.num_bits()) <= 4096;
                Ok(short && product == *rsa.n() && rsa.check_key()?)
            }
            Id::EC => key.ec_key()?.check_key().map(|()| true),
            _ => Ok(true),
        }
    };
    let whole = checked().unwrap_or(false);
    let _ = ErrorStack::get();
    whole
}

/// What a private key is, by its PKCS#8, if it is one that the fake keeps.
fn private_spec(pkcs8: &[u8]) -> Option<KeySpec> {
    let key = PKey::private_key_from_pkcs8(pkcs8).ok()?;
    let private = |algorithm: CryptographicAlgorithm| {
        KeySpec::new(KeyClass::Private, Some(algorithm.into()), key.bits())
    };
    let spec = match key.id() {
        Id::RSA => private(CryptographicAlgorithm::Rsa),
        Id::ED25519 => {
            let mut spec = private(CryptographicAlgorithm::Ed25519);
            spec.length_bits = 256;
            spec
        }
        Id::EC => {
            let nid = key.ec_key().ok()?.group().curve_name()?;
            let (curve, _) = CURVES.iter().find(|(_, known)| *known == nid)?;
            let mut spec = private(CryptographicAlgorithm::Ec);
            spec.curve = Some((*curve).into());
            spec
        }
        _ => return None,
    };
    supported(&spec).ok().map(|()| spec)
}

/// The CMAC of a block of zeros, cut to five bytes, as with a key of AES.
fn check_value(key: &[u8]) -> Result<CheckValue, BackendError> {
    let cipher = match key.len() {
        16 => Cipher::aes_128_cbc(),
        24 => Cipher::aes_192_cbc(),
        _ => Cipher::aes_256_cbc(),
    };
    let mac = PKey::cmac(&cipher, key)
        .and_then(|key| Signer::new_without_digest(&key)?.sign_oneshot_to_vec(&[0; 16]))
        .map_err(openssl_failed)?;
    Ok(CheckValue::new(CheckMethod::Cmac, &mac[..5]))
}

// --- Signatures and MACs, which are real ones ---------------------------------

fn openssl_failed(error: ErrorStack) -> BackendError {
    BackendError::new(ErrorKind::Internal, format!("OpenSSL: {error}"))
}

fn no_such_parameters() -> BackendError {
    error(
        ErrorKind::UnsupportedParameters,
        "the fake signs with SHA-256, with RSA (PKCS#1 v1.5 and PSS) or on P-256, and its MAC is \
         HMAC-SHA256",
    )
}

/// Refuses what would change a signature or a MAC, and the fake does not apply.
fn applied(parameters: &CryptographicParameters) -> Result<(), BackendError> {
    let flags = [
        parameters.deterministic,
        parameters.internal,
        parameters.external_mu,
    ];
    let changed = flags.contains(&Some(true))
        || parameters.context_string.is_some()
        || parameters.random.is_some()
        || parameters.input_key_material.is_some();
    match changed {
        true => Err(no_such_parameters()),
        false => Ok(()),
    }
}

/// The SHA-256 to sign: made here, or already made.
fn digest(input: ToSign<'_>) -> Result<Vec<u8>, BackendError> {
    match input {
        ToSign::Data(data) => {
            let digest = hash(MessageDigest::sha256(), data).map_err(openssl_failed)?;
            Ok(digest.to_vec())
        }
        ToSign::Digest(digest) if digest.len() == 32 => Ok(digest.to_vec()),
        ToSign::Digest(_) => Err(error(
            ErrorKind::BadParameters,
            "a digest of SHA-256 has 32 bytes",
        )),
        _ => Err(no_such_parameters()),
    }
}

/// Puts the parameters of a signature in the context of OpenSSL.
fn prepare<T: HasPublic>(
    ctx: &mut PkeyCtxRef<T>,
    key: &PKeyRef<T>,
    parameters: &CryptographicParameters,
    mask: HashingAlgorithm,
) -> Result<(), BackendError> {
    let sha256 = Some(Enumerated::Known(HashingAlgorithm::Sha256));
    let algorithm = match key.id() {
        Id::RSA => CryptographicAlgorithm::Rsa,
        _ => CryptographicAlgorithm::Ec,
    };
    if parameters.cryptographic_algorithm != Some(Enumerated::Known(algorithm))
        || parameters.hashing_algorithm != sha256
    {
        return Err(no_such_parameters());
    }
    ctx.set_signature_md(Md::sha256()).map_err(openssl_failed)?;
    if algorithm == CryptographicAlgorithm::Ec {
        return Ok(());
    }
    match parameters.padding_method {
        Some(Enumerated::Known(PaddingMethod::Pkcs1V1_5)) => {
            ctx.set_rsa_padding(Padding::PKCS1).map_err(openssl_failed)
        }
        Some(Enumerated::Known(PaddingMethod::Pss)) => {
            let mgf1 = Some(Enumerated::Known(MaskGenerator::Mgf1));
            let mask = match mask {
                HashingAlgorithm::Sha256 => Md::sha256(),
                HashingAlgorithm::Sha1 => Md::sha1(),
                _ => return Err(no_such_parameters()),
            };
            if parameters.mask_generator != mgf1 {
                return Err(no_such_parameters());
            }
            // A length that is not said is that of the signature.
            let salt = match parameters.salt_length {
                Some(length) => RsaPssSaltlen::custom(length),
                None => RsaPssSaltlen::MAXIMUM_LENGTH,
            };
            ctx.set_rsa_padding(Padding::PKCS1_PSS)
                .and_then(|()| ctx.set_rsa_mgf1_md(mask))
                .and_then(|()| ctx.set_rsa_pss_saltlen(salt))
                .map_err(openssl_failed)
        }
        _ => Err(no_such_parameters()),
    }
}

/// Decrypts with a key of RSA and OAEP. `tells`: how it fails says why.
fn oaep(key: &PKeyRef<Private>, req: &Crypt<'_>, tells: bool) -> Result<Crypted, BackendError> {
    let parameters = req.parameters;
    let md = |named| match named {
        Some(Enumerated::Known(HashingAlgorithm::Sha1)) => Ok(Md::sha1()),
        Some(Enumerated::Known(HashingAlgorithm::Sha256)) => Ok(Md::sha256()),
        _ => Err(no_such_parameters()),
    };
    if key.id() != Id::RSA
        || (req.direction, &req.step) != (Direction::Decrypt, &Step::Whole)
        || parameters.padding_method != Some(Enumerated::Known(PaddingMethod::Oaep))
        || parameters.mask_generator != Some(Enumerated::Known(MaskGenerator::Mgf1))
    {
        return Err(no_such_parameters());
    }
    let (hash, mask) = (
        md(parameters.hashing_algorithm)?,
        md(parameters.mask_generator_hashing_algorithm)?,
    );
    let mut data = Vec::new();
    let done = PkeyCtx::new(key).and_then(|mut ctx| {
        ctx.decrypt_init()?;
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
        ctx.set_rsa_oaep_md(hash)?;
        ctx.set_rsa_mgf1_md(mask)?;
        if let Some(label) = &parameters.p_source {
            ctx.set_rsa_oaep_label(label)?;
        }
        ctx.decrypt_to_vec(req.data, &mut data)
    });
    match done {
        Ok(_) => Ok(Crypted::new(data)),
        Err(_) if tells && parameters.p_source.is_some() => {
            Err(error(ErrorKind::CryptoFailure, "the label is another"))
        }
        Err(_) => Err(error(ErrorKind::CryptoFailure, "the data did not decrypt")),
    }
}

/// The hashes the mask of a PSS signature may have: the one that is said,
/// or, if none is, that of the data or the default of KMIP.
fn masks(parameters: &CryptographicParameters) -> Vec<HashingAlgorithm> {
    match parameters.mask_generator_hashing_algorithm {
        Some(Enumerated::Known(mask)) => vec![mask],
        Some(_) => Vec::new(),
        None if parameters.padding_method == Some(Enumerated::Known(PaddingMethod::Pss)) => {
            vec![HashingAlgorithm::Sha256, HashingAlgorithm::Sha1]
        }
        None => vec![HashingAlgorithm::Sha256],
    }
}

/// What Ed25519 signs: the data itself, whole, with no hash.
fn whole_data<'a>(
    parameters: &CryptographicParameters,
    step: &Step,
    input: ToSign<'a>,
) -> Result<&'a [u8], BackendError> {
    match (step, input) {
        _ if parameters.hashing_algorithm.is_some() => Err(error(
            ErrorKind::BadParameters,
            "Ed25519 hashes the data by itself",
        )),
        (Step::Whole, ToSign::Data(data)) => Ok(data),
        _ => Err(no_such_parameters()),
    }
}

fn new_pair(spec: &KeySpec) -> Result<PKey<Private>, ErrorStack> {
    if spec.algorithm == Some(CryptographicAlgorithm::Ed25519.into()) {
        return PKey::generate_ed25519();
    }
    let Some(nid) = nid_of(spec) else {
        return PKey::from_rsa(Rsa::generate(spec.length_bits)?);
    };
    let group = EcGroup::from_curve_name(nid)?;
    PKey::from_ec_key(EcKey::generate(&group)?)
}

/// A new secret for an RSA key of 2048 bits, and its data.
fn rsasve(public: &[u8], same: bool) -> Result<(Vec<u8>, Vec<u8>), BackendError> {
    let key = Rsa::public_key_from_der(public)
        .ok()
        .filter(|key| key.size() == 256)
        .ok_or_else(|| {
            let why = "the public key is not one of RSA of 2048 bits";
            error(ErrorKind::BadParameters, why)
        })?;
    let mut secret = match same {
        true => vec![2; 256],
        false => random_bytes(256).to_vec(),
    };
    // Under the modulus, whose first bit is one.
    secret[0] = 0;
    let mut data = vec![0; 256];
    key.public_encrypt(&secret, &mut data, Padding::NONE)
        .map_err(openssl_failed)?;
    Ok((secret, data))
}

fn hmac_sha256(
    key: &[u8],
    parameters: &CryptographicParameters,
    data: &[u8],
) -> Result<Vec<u8>, BackendError> {
    let sha256 = Some(Enumerated::Known(CryptographicAlgorithm::HmacSha256));
    if parameters.cryptographic_algorithm != sha256 {
        return Err(no_such_parameters());
    }
    let key = PKey::hmac(key).map_err(openssl_failed)?;
    Signer::new(MessageDigest::sha256(), &key)
        .and_then(|mut signer| signer.sign_oneshot_to_vec(data))
        .map_err(openssl_failed)
}

/// Any MAC of the fake, whole or as long as its *Tag Length* says.
fn made(
    key: &[u8],
    parameters: &CryptographicParameters,
    data: &[u8],
) -> Result<Vec<u8>, BackendError> {
    let Some(mode) = parameters.block_cipher_mode else {
        return hmac_sha256(key, parameters, data);
    };
    let is = |algorithm: CryptographicAlgorithm| {
        parameters.cryptographic_algorithm == Some(algorithm.into())
    };
    let cipher = match key.len() {
        16 if is(CryptographicAlgorithm::TripleDes) => Cipher::des_ede3_cbc(),
        16 => Cipher::aes_128_cbc(),
        24 => Cipher::aes_192_cbc(),
        _ => Cipher::aes_256_cbc(),
    };
    let block = cipher.block_size();
    let mut data = data.to_vec();
    if parameters.padding_method == Some(PaddingMethod::Zeros.into()) {
        data.resize(data.len().next_multiple_of(block).max(block), 0);
    }
    let mut mac = if mode == BlockCipherMode::Cmac {
        PKey::cmac(&cipher, key)
            .and_then(|key| Signer::new_without_digest(&key)?.sign_oneshot_to_vec(&data))
            .map_err(openssl_failed)?
    } else {
        if data.is_empty() || !data.len().is_multiple_of(block) {
            let why = "the data is not whole blocks, and nothing fills them";
            return Err(error(ErrorKind::BadParameters, why));
        }
        match parameters.key_role_type.is_some() {
            true => retail(key, &data).map_err(openssl_failed)?,
            false => {
                let key = match block {
                    8 => [key, &key[..8]].concat(),
                    _ => key.to_vec(),
                };
                last_block(cipher, &key, &data).map_err(openssl_failed)?
            }
        }
    };
    let tag = parameters.tag_length.map(usize::try_from);
    match tag {
        Some(Ok(bytes)) if (1..=block).contains(&bytes) => mac.truncate(bytes),
        None => {}
        _ => {
            return Err(error(
                ErrorKind::BadParameters,
                "the MAC has another length",
            ));
        }
    }
    Ok(mac)
}

/// The last block of the data encrypted in CBC, from an IV of zeros.
fn last_block(cipher: Cipher, key: &[u8], data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let block = cipher.block_size();
    let mut crypter = Crypter::new(cipher, Mode::Encrypt, key, Some(&vec![0; block]))?;
    crypter.pad(false);
    let mut out = vec![0; data.len() + block];
    let made = crypter.update(data, &mut out)?;
    Ok(out[made - block..made].to_vec())
}

/// Algorithm 3 of ISO 9797-1: CBC-MAC with DES and the first half of the key, whose last
/// block is decrypted with the second and encrypted with the first.
fn retail(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    // DES is 3DES with one key three times, and OpenSSL has no other here.
    let one = |half: &[u8]| half.repeat(3);
    let (first, second) = (one(&key[..8]), one(&key[8..]));
    let mut last = last_block(Cipher::des_ede3_cbc(), &first, data)?;
    for (mode, key) in [(Mode::Decrypt, &second), (Mode::Encrypt, &first)] {
        let mut crypter = Crypter::new(Cipher::des_ede3(), mode, key, None)?;
        crypter.pad(false);
        let mut out = vec![0; 16];
        let made = crypter.update(&last, &mut out)?;
        last = out[..made].to_vec();
    }
    Ok(last)
}

/// The mechanism of an encapsulation, if the fake has it and its secret can be
/// a key: that of RSASVE has as many bytes as the modulus, and that of ML-KEM
/// has 32.
fn mechanism(
    parameters: &CryptographicParameters,
    secret: &CreateKey,
) -> Result<KemAlgorithm, BackendError> {
    let known = [(KemAlgorithm::Rsasve, 2048), (KemAlgorithm::Mlkem, 256)];
    let asked = known.into_iter().find(|(algorithm, _)| {
        *parameters == CryptographicParameters::new().kem_algorithm(*algorithm)
    });
    let (algorithm, bits) = asked.ok_or_else(|| {
        error(
            ErrorKind::UnsupportedParameters,
            "the fake encapsulates with RSASVE and ML-KEM",
        )
    })?;
    if secret.spec != KeySpec::new(KeyClass::SecretData, None, bits) {
        return Err(error(
            ErrorKind::BadParameters,
            format!("the secret of this mechanism is secret data of {bits} bits"),
        ));
    }
    Ok(algorithm)
}

// --- The backend --------------------------------------------------------------

struct FakeBackend {
    store: Arc<Mutex<Store>>,
    capabilities: Capabilities,
    fixes: Option<Vec<CryptographicParameters>>,
    pieces: Option<BlockCipherMode>,
    cbc: bool,
    /// Whether a key of 3DES that is derived has its parity set.
    parity: bool,
    /// Whether no base comes from outside in the clear, nor any of payments.
    own_bases: bool,
    /// Whether nothing tells its keys apart but a byte of their check value.
    vague: bool,
    /// Whether a part does not come in the clear.
    parts_in_blocks: bool,
    fault: Option<Fault>,
    /// Held by the one caller `Fault::OneCallAtATime` lets in.
    busy: Mutex<()>,
    /// The calls of `crypt` there are now, for the faults that count them.
    inside: AtomicU32,
    /// Set for good by `Fault::StaysFull`.
    full: AtomicBool,
}

impl FakeBackend {
    fn has(&self, fault: Fault) -> bool {
        self.fault == Some(fault)
    }

    /// A panic in a test must not take the keys with it.
    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every call starts here: after its deadline, a call does nothing.
    fn enter(&self, ctx: &Context<'_>) -> Result<(), BackendError> {
        if ctx.remaining().is_zero() && !self.has(Fault::IgnoresDeadline) {
            return Err(error(ErrorKind::Unavailable, "the deadline had passed"));
        }
        if self.has(Fault::FarIsPast) && ctx.remaining() > Duration::from_secs(24 * 60 * 60) {
            return Err(error(ErrorKind::Unavailable, "the deadline had passed"));
        }
        if !self.store().away {
            return Ok(());
        }
        if self.has(Fault::SlowWhenAway) {
            thread::sleep(Duration::from_secs(8));
        }
        Err(match self.has(Fault::NotFoundWhenAway) {
            true => not_found(),
            false => error(ErrorKind::Unavailable, "the fake is away"),
        })
    }

    /// Whether a fault makes the key of a creation that will be refused.
    fn refuses_and_creates(&self, ctx: &Context<'_>) -> bool {
        let left = ctx.remaining();
        match self.fault {
            Some(Fault::RefusesAndCreates) => left.is_zero(),
            Some(Fault::CreatesWhenShort) => !left.is_zero() && left < SHORT,
            Some(Fault::CreatesWhenAway) => self.store().away,
            _ => false,
        }
    }

    /// What goes wrong when the calls of `crypt` come together; and whether
    /// this one gets the data of another.
    fn crowded(&self, inside: u32) -> Result<bool, BackendError> {
        if self.has(Fault::MixesCalls) || self.has(Fault::StaysFull) {
            // Long enough for the callers to collide.
            thread::sleep(Duration::from_millis(5));
        }
        if self.has(Fault::StaysFull) && inside >= self.capabilities.max_concurrent {
            self.full.store(true, Ordering::Relaxed);
        }
        match self.full.load(Ordering::Relaxed) {
            true => Err(error(ErrorKind::Unavailable, "the fake has no place left")),
            false => Ok(self.has(Fault::MixesCalls) && inside > 0),
        }
    }

    fn facts(&self, number: u64, key: &Key) -> KeyFacts {
        let extractable = key.extractable || self.has(Fault::SaysExtractable);
        let mut facts = KeyFacts::new(key.spec.clone(), extractable);
        facts.backend_id = Some(match self.has(Fault::MaterialInFacts) {
            true => hex(&key.material),
            false => format!("fake-{number}"),
        });
        facts.public_key = key.public.clone();
        if !self.has(Fault::HidesItsWay) && !self.has(Fault::DeniesAnotherWay) {
            facts.parameters.clone_from(&key.ways);
        }
        if self.has(Fault::PairWithoutPublic) {
            facts.public_key = None;
        }
        facts.wrappable = extractable && self.wraps(&key.spec, key.header.as_ref());
        if !self.has(Fault::HidesItsHeader) {
            facts.header.clone_from(&key.header);
        }
        let aes = key.spec.algorithm == Some(CryptographicAlgorithm::Aes.into());
        if key.header.is_some() && aes {
            facts.check_value = check_value(&key.material).ok();
        }
        // That of X9.24 for 3DES: a block of zeros, encrypted, and three bytes of it.
        let des = key.spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into());
        if key.header.is_some() && des {
            let whole = [&key.material[..], &key.material[..8]].concat();
            let zeros = openssl::symm::encrypt(Cipher::des_ede3(), &whole, None, &[0; 8]);
            let value = zeros.ok();
            facts.check_value = value.map(|sum| CheckValue::new(CheckMethod::Zeros, &sum[..3]));
        }
        if matches!(key.spec.class, KeyClass::Symmetric | KeyClass::SecretData) {
            let mut bytes = key.material.to_vec();
            if des {
                bytes.iter_mut().for_each(|byte| *byte &= 0xFE);
            }
            if self.has(Fault::FingerprintsTheAlgorithm) {
                let of = key.spec.algorithm.map_or(0, Enumerated::value);
                bytes.extend(of.to_be_bytes());
            }
            if self.has(Fault::FingerprintsTheObject) {
                bytes.extend(key.id.0.as_bytes());
            }
            if self.has(Fault::FingerprintsAllAlike) {
                bytes.clear();
            }
            let sum = hash(MessageDigest::sha256(), &bytes).ok();
            let most = if self.has(Fault::ShortFingerprint) {
                5
            } else {
                32
            };
            facts.fingerprint = sum.map(|sum| sum[..most].to_vec());
        }
        let hmac = key.spec.algorithm == Some(CryptographicAlgorithm::HmacSha256.into());
        if key.header.is_some() && hmac {
            let parameters = CryptographicParameters::new()
                .cryptographic_algorithm(CryptographicAlgorithm::HmacSha256);
            let of: &[u8] = match self.has(Fault::WrongHmacCheckValue) {
                true => b"data",
                false => b"",
            };
            let value = hmac_sha256(&key.material, &parameters, of).ok();
            facts.check_value = value.map(|mac| CheckValue::new(CheckMethod::Hmac, &mac[..2]));
        }
        if self.vague {
            facts.fingerprint = None;
            if let Some(check) = &mut facts.check_value {
                check.value.truncate(1);
            }
        }
        if self.has(Fault::WrongCheckValue)
            && let Some(check) = &mut facts.check_value
        {
            check.value[0] ^= 1;
        }
        if self.has(Fault::HidesKept) {
            return facts;
        }
        if self.has(Fault::WrongDigest) && key.spec.class == KeyClass::Symmetric {
            let other = hash(MessageDigest::sha256(), b"other bytes").map(|sum| sum.to_vec());
            facts.digests.push(Digest {
                hashing_algorithm: HashingAlgorithm::Sha256.into(),
                digest_value: other.ok(),
                key_format_type: Some(KeyFormatType::Raw.into()),
            });
        }
        if self.capabilities.keeps.contains(&Tag::State) {
            facts.kept.push(Attribute::State(key.state.into()));
        }
        if self
            .capabilities
            .keeps
            .contains(&Tag::CryptographicUsageMask)
        {
            facts
                .kept
                .push(Attribute::CryptographicUsageMask(key.usage));
        }
        facts
    }

    /// Whether the fake gives such a key under another one.
    fn wraps(&self, spec: &KeySpec, header: Option<&KeyBlockHeader>) -> bool {
        let forms = &self.capabilities.wraps;
        if spec.class == KeyClass::Private {
            return self.capabilities.declares(Call::WrapKey)
                && forms.contains(&WrapForm::Pkcs8)
                && Set::of(spec).is_none()
                && header.is_none_or(KeyBlockHeader::is_exportable);
        }
        self.capabilities.declares(Call::WrapKey)
            && spec.algorithm == Some(CryptographicAlgorithm::Aes.into())
            && header.is_none_or(KeyBlockHeader::is_exportable)
            && (forms.contains(&WrapForm::Rsa)
                || (forms.contains(&WrapForm::KeyBlock) && header.is_some()))
    }

    /// The material of the key that wraps or unwraps, if it may.
    fn wrapping(
        &self,
        store: &mut Store,
        (id, key): (&ObjectId, &KeyRef),
        needed: CryptographicUsageMask,
    ) -> Result<Secret<Vec<u8>>, BackendError> {
        let needed = match self.has(Fault::WrapsWithAnyKey) {
            true => CryptographicUsageMask::default(),
            false => needed,
        };
        let found = self.usable(store, (id, key), needed);
        let found = found.map(|(_, key)| key.material.clone());
        // Not `KeyNotFound`, which is of the key that is wrapped.
        found.map_err(|mut gone| {
            if gone.kind == ErrorKind::KeyNotFound && !self.has(Fault::BlamesTheWrappedKey) {
                gone.kind = ErrorKind::BadParameters;
            }
            gone
        })
    }

    /// The way of use a new key is made for, if the fake fixes it: the one the
    /// client said or, if it said none, the first that was written for its
    /// algorithm.
    fn fixed(&self, new: &CreateKey) -> Result<Vec<CryptographicParameters>, BackendError> {
        let Some(written) = &self.fixes else {
            return Ok(Vec::new());
        };
        // One of 3DES has one use here: there is nothing to choose.
        let one_use = new.spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into());
        // Nor in one that others are derived from.
        let one_use = one_use || new.usage == CryptographicUsageMask::DERIVE_KEY;
        // Nor in a part of a key, which has none.
        let part = new.header.as_ref().and_then(KeyBlockHeader::part);
        let one_use = one_use || part.is_some();
        if !matches!(new.spec.class, KeyClass::Symmetric | KeyClass::Private) || one_use {
            return Ok(Vec::new());
        }
        let is_for = |way: &&CryptographicParameters| {
            let of = way.cryptographic_algorithm;
            of.is_none() || of == new.spec.algorithm
        };
        let default = written.iter().find(is_for).cloned();
        let lacks = |way: &CryptographicParameters| {
            way.block_cipher_mode == Some(BlockCipherMode::Cbc.into()) && !self.cbc
        };
        match (default, &new.parameters[..]) {
            (_, [one]) if lacks(one) => Err(no_such_parameters()),
            (Some(default), said) if said.is_empty() || self.has(Fault::MakesAnotherWay) => {
                Ok(vec![default])
            }
            (_, [one]) => Ok(vec![one.clone()]),
            (_, []) => Err(error(
                ErrorKind::UnsupportedParameters,
                "a key is made for one way of use, and neither the client nor the settings say it",
            )),
            _ => Err(error(
                ErrorKind::UnsupportedParameters,
                "a key is made for one way of use, and not for several",
            )),
        }
    }

    /// Whether a key may be used with these parameters, by what it was made
    /// for.
    fn made_for(&self, key: &Key, used: &CryptographicParameters) -> Result<(), BackendError> {
        let refused = self.has(Fault::RefusesItsParameters);
        let is = |way| is_the_way(way, used);
        if !key.ways.is_empty() && (refused || !key.ways.iter().any(is)) {
            let kind = match self.has(Fault::DeniesAnotherWay) {
                true => ErrorKind::Denied,
                false => ErrorKind::UnsupportedParameters,
            };
            return Err(error(kind, "the key was not made to be used so"));
        }
        Ok(())
    }

    fn found(&self, number: u64, key: &Key) -> Found {
        let label = self.capabilities.labels.then(|| key.id.clone());
        Found::new(self.reference(number), label, self.facts(number, key))
    }

    /// The reference of a key that is made or found.
    fn reference(&self, number: u64) -> KeyRef {
        match self.has(Fault::HugeReference) {
            true => reference(3, number),
            false => reference(1, number),
        }
    }

    /// The key behind a reference, if it may be used for this.
    fn usable<'a>(
        &self,
        store: &'a mut Store,
        (id, key): (&ObjectId, &KeyRef),
        needed: CryptographicUsageMask,
    ) -> Result<(u64, &'a mut Key), BackendError> {
        let (number, found) = key_of(store, id, key)?;
        // As a KMIP server does: a key is used only while it is Active.
        let any_state = self.has(Fault::UsesAnyState);
        if self.capabilities.keeps.contains(&Tag::State)
            && found.state != State::Active
            && !any_state
        {
            return Err(error(
                ErrorKind::WrongState,
                format!("a key that is {:?} is not used", found.state),
            ));
        }
        let header = found.header.as_ref();
        let is_a_part = header.and_then(KeyBlockHeader::part).is_some();
        if !found.usage.contains(needed) && !(is_a_part && self.has(Fault::UsesAPart)) {
            return Err(error(
                ErrorKind::Denied,
                "the usage mask of the key does not allow it",
            ));
        }
        Ok((number, found))
    }

    /// Takes a piece of data that is worked on when it ends.
    fn hold(&self, of: (Call, Vec<u8>), step: &Step, data: &[u8]) -> Result<Piece, BackendError> {
        let mut store = self.store();
        store
            .held
            .retain(|_, held| held.started.elapsed() < STREAM_LIFE);
        let mut held = match step {
            Step::Whole | Step::Begin => Held {
                of,
                data: Secret::default(),
                started: Instant::now(),
            },
            // Looked at before it is taken: the long data of another key stay.
            Step::Continue(stream) | Step::Finish(stream) => <[u8; 8]>::try_from(&stream.0[..])
                .ok()
                .map(u64::from_be_bytes)
                .filter(|stream| store.held.get(stream).is_some_and(|held| held.of == of))
                .and_then(|stream| store.held.remove(&stream))
                .ok_or_else(|| {
                    error(
                        ErrorKind::BadParameters,
                        "the fake has no long data with this reference",
                    )
                })?,
        };
        held.data = [held.data.as_slice(), data].concat().into();
        Ok(match step {
            Step::Whole | Step::Finish(_) => Piece::All(held.data),
            Step::Begin | Step::Continue(_) => {
                store.last_stream += 1;
                let stream = store.last_stream;
                store.held.insert(stream, held);
                Piece::More(self.stream(stream))
            }
        })
    }

    /// The reference of long data to go on with.
    fn stream(&self, number: u64) -> StreamRef {
        let mut bytes = number.to_be_bytes().to_vec();
        if self.has(Fault::HugeStreamReference) {
            bytes.resize(StreamRef::MAX_BYTES + 1, 0);
        }
        StreamRef(bytes)
    }

    /// What the calls that make a key share: `import_key` too, whose request
    /// says the same and the material.
    fn keep(
        &self,
        new: &CreateKey,
        material: Secret<Vec<u8>>,
        public: Option<Vec<u8>>,
    ) -> Result<Created, BackendError> {
        let ways = self.fixed(new)?;
        let id = new.id.clone();
        let mut store = self.store();
        let repeat = self.capabilities.labels && store.keys.values().any(|key| key.id == id);
        if repeat && !self.has(Fault::DuplicatesOnRepeat) {
            return Err(error(
                ErrorKind::AlreadyExists,
                format!("the fake already has a key with the label {:?}", id.0),
            ));
        }
        store.last_key += 1;
        let number = store.last_key;
        let key = Key {
            id,
            spec: new.spec.clone(),
            usage: new.usage,
            extractable: new.extractable,
            state: State::PreActive,
            material,
            public,
            ways,
            header: new.header.clone().map(|mut header| {
                if self.has(Fault::MakesAnotherHeader) {
                    header.mode_of_use = 'N';
                }
                if self.has(Fault::LosesAnOptionalBlock) {
                    header.optional.clear();
                }
                if self.has(Fault::ExportsMoreThanAsked) {
                    header.exportability = 'S';
                }
                // As some devices do: which hash the key is for.
                let hmac = new.spec.algorithm == Some(CryptographicAlgorithm::HmacSha256.into());
                if hmac && header.optional.iter().all(|block| block.id != "HM") {
                    header.optional.push(OptionalBlock {
                        id: "HM".to_owned(),
                        data: "21".to_owned(),
                    });
                }
                header
            }),
        };
        let created = Created::new(self.reference(number), self.facts(number, &key));
        store.keys.insert(number, key);
        Ok(created)
    }
}

impl Drop for FakeBackend {
    fn drop(&mut self) {
        if self.has(Fault::ForgetsOnClose) {
            self.store().keys.clear();
        }
    }
}

impl Backend for FakeBackend {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn health(&self, _deadline: Instant) -> Health {
        match self.store().away && !self.has(Fault::WellWhenAway) {
            true => Health::Down("the fake is away".to_owned()),
            false => Health::Ok,
        }
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        if !self.has(Fault::AnswersLate) {
            self.enter(ctx)?;
        }
        let _busy = if self.has(Fault::OneCallAtATime) {
            let busy = self
                .busy
                .try_lock()
                .map_err(|_| error(ErrorKind::Unavailable, "the fake is busy"))?;
            // Long enough for the callers that arrived together to collide.
            thread::sleep(Duration::from_millis(50));
            Some(busy)
        } else {
            None
        };
        let mut store = self.store();
        if !store.keys.contains_key(&number_of(key)?) {
            return Err(not_found());
        }
        let (number, found) = key_of(&mut store, id, key)?;
        let mut facts = self.facts(number, found);
        if self.has(Fault::FactsDiffer) && found.spec.class == KeyClass::Symmetric {
            facts.spec.length_bits += 8;
        }
        Ok(facts)
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        if !self.has(Fault::DestroysLate) {
            self.enter(ctx)?;
        }
        let mut store = self.store();
        let number = number_of(key)?;
        let later = self.capabilities.destroy == DestroyKind::Scheduled;
        let waits = Destroyed::Scheduled { at: ERASED_AT };
        if !store.keys.contains_key(&number) {
            // A number is not used again: one that was given is of a key that
            // waits.
            let waiting = later && (1..=store.last_key).contains(&number);
            return match self.fault {
                Some(Fault::SecondDestroyFails) => Err(not_found()),
                Some(Fault::ForgetsItWaits) => Ok(Destroyed::Now),
                _ if waiting => Ok(waits),
                _ => Ok(Destroyed::Now),
            };
        }
        let (number, found) = key_of(&mut store, id, key)?;
        if found.state == State::Active {
            return Err(error(
                ErrorKind::WrongState,
                "an active key is not destroyed",
            ));
        }
        let destroyed = store.keys.remove(&number);
        store.streams.retain(|_, stream| stream.key != number);
        if self.has(Fault::FindsDestroyed) || self.has(Fault::UsesDestroyed) {
            store.haunted = self.has(Fault::UsesDestroyed);
            store.graves.extend(destroyed.map(|key| (number, key)));
        }
        Ok(if later { waits } else { Destroyed::Now })
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        if self.refuses_and_creates(ctx) {
            let material = random_bytes(bytes_of(&req.spec));
            self.keep(req, material, None)?;
            return Err(error(
                ErrorKind::Unavailable,
                "the fake did it all the same",
            ));
        }
        if self.has(Fault::SlowWhenShort) && !ctx.remaining().is_zero() && ctx.remaining() < SHORT {
            thread::sleep(Duration::from_secs(6));
        }
        if self.has(Fault::LeaksMemory) {
            self.store().memory.push(vec![1; 64 * 1024]);
        }
        if self.has(Fault::SlowWhenLate) && ctx.remaining().is_zero() {
            thread::sleep(Duration::from_secs(2));
        }
        self.enter(ctx)?;
        supported(&req.spec)?;
        if req.spec.class == KeyClass::Private {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "a private key is made with its public one",
            ));
        }
        if self.has(Fault::DeclaresWhatItLacks) && req.spec.length_bits == 192 {
            return Err(no_such_parameters());
        }
        self.keep(req, random_bytes(bytes_of(&req.spec)), None)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        supported(&req.spec)?;
        if req.spec.class != KeyClass::Private {
            return Err(error(
                ErrorKind::BadParameters,
                "the request of a pair is of its private key",
            ));
        }
        let (material, public) = match Set::of(&req.spec) {
            Some(set) => {
                let material = set.pkcs8(&random_bytes(SEED_BYTES));
                let (_, public) = set.read(&material, false).ok_or_else(no_such_parameters)?;
                (material, set.spki(&public))
            }
            None => {
                let mut spec = req.spec.clone();
                if self.has(Fault::MakesAnotherCurve) && spec.curve.is_some() {
                    spec.curve = Some(RecommendedCurve::P256.into());
                }
                let pair = new_pair(&spec).map_err(openssl_failed)?;
                let material = pair.private_key_to_pkcs8().map_err(openssl_failed)?;
                let public = pair.public_key_to_der().map_err(openssl_failed)?;
                (material.into(), public)
            }
        };
        self.keep(req, material, Some(public))
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        supported(&req.spec)?;
        if self.own_bases && req.usage.contains(CryptographicUsageMask::DERIVE_KEY) {
            return Err(no_such_parameters());
        }
        let part = req.header.as_ref().and_then(KeyBlockHeader::part);
        if self.parts_in_blocks && part.is_some() {
            return Err(no_such_parameters());
        }
        if !matches!(req.material.form, MaterialForm::Clear) {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the fake takes material in the clear",
            ));
        }
        let mut bits = req.material.bytes.len() * 8;
        if req.spec.class == KeyClass::Symmetric && req.material.bytes.len() == bytes_of(&req.spec)
        {
            bits = req.spec.length_bits as usize;
        }
        let mut public = None;
        if let Some(set) = Set::of(&req.spec) {
            if self.has(Fault::OnlySeeds) && req.material.bytes.len() > 128 {
                let why = "the fake takes the seed of a key of ML-KEM";
                return Err(error(ErrorKind::UnsupportedParameters, why));
            }
            let read = set.read(&req.material.bytes, self.has(Fault::SeedOfAnother));
            let (_, key) = read.ok_or_else(|| {
                let why = "the material is not a PKCS#8 of this ML-KEM";
                error(ErrorKind::BadParameters, why)
            })?;
            bits = req.spec.length_bits as usize;
            public = Some(set.spki(&key));
        } else if req.spec.class == KeyClass::Private {
            let key = PKey::private_key_from_pkcs8(&req.material.bytes);
            let der = key.and_then(|key| key.public_key_to_der());
            let der =
                der.map_err(|_| error(ErrorKind::BadParameters, "the material is not PKCS#8"))?;
            let is_asked = private_spec(&req.material.bytes).as_ref() == Some(&req.spec)
                && is_whole(&req.material.bytes);
            bits = match is_asked {
                true => req.spec.length_bits as usize,
                false => 0,
            };
            public = Some(der);
        }
        if req.material.class != req.spec.class || bits != req.spec.length_bits as usize {
            let mut detail = "the material is not what the request says".to_owned();
            if self.has(Fault::MaterialInError) {
                detail = format!("{detail}: {}", hex(&req.material.bytes));
            }
            return Err(error(ErrorKind::BadParameters, detail));
        }
        let mut new = CreateKey::new(req.id.clone(), req.spec.clone(), req.usage, req.extractable);
        new.parameters.clone_from(&req.parameters);
        new.header.clone_from(&req.header);
        self.keep(&new, req.material.bytes.clone(), public)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.enter(ctx)?;
        let mut store = self.store();
        let (_, found) = key_of(&mut store, id, key)?;
        if !found.extractable && !self.has(Fault::ExportsWhatStays) {
            return Err(error(ErrorKind::NotExtractable, "the key was made to stay"));
        }
        let gives = self.capabilities.supports.iter().any(|support| {
            support.call == Call::ExportKey
                && support.class.is_none_or(|class| class == found.spec.class)
        });
        if !gives {
            return Err(no_such_parameters());
        }
        let mut material = found.material.to_vec();
        if self.has(Fault::ExportsOtherBytes) {
            material[0] ^= 1;
        }
        let class = match self.has(Fault::ExportsOtherClass) {
            true => KeyClass::Opaque,
            false => found.spec.class,
        };
        Ok(Material::clear(class, material))
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        self.enter(ctx)?;
        let mut store = self.store();
        let (_, found) = key_of(&mut store, id, key)?;
        let in_pkcs8 = req.with.form() == WrapForm::Pkcs8;
        let takes = match in_pkcs8 {
            true => found.spec.class == KeyClass::Private && Set::of(&found.spec).is_none(),
            false => found.spec.algorithm == Some(CryptographicAlgorithm::Aes.into()),
        };
        if !takes {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the fake wraps keys of AES, and in PKCS#8 those of RSA and on P-256",
            ));
        }
        let (material, header) = (found.material.clone(), found.header.clone());
        if matches!(req.with, WrapWith::AsKept) {
            // One with no header says there whether it was made to stay.
            let none = || {
                let mut none = KeyBlockHeader::new(NO_HEADER, 'N');
                none.exportability = if found.extractable { 'E' } else { 'N' };
                none
            };
            let mut wrapped = sealed(OWN, 'X', &header.clone().unwrap_or_else(none), &material)?;
            wrapped.header = header;
            return Ok(wrapped);
        }
        let stays = !found.extractable && !self.has(Fault::WrapsWhatStays);
        let is_kept = header
            .as_ref()
            .is_some_and(|header| !header.is_exportable());
        if stays || (is_kept && !self.has(Fault::WrapsWhatIsNotExported)) {
            return Err(error(ErrorKind::NotExtractable, "the key was made to stay"));
        }
        match &req.with {
            WrapWith::KeyBlock { id, key } => {
                let needed = CryptographicUsageMask::WRAP_KEY;
                let kek = self.wrapping(&mut store, (id, key), needed)?;
                let mut header = header.ok_or_else(|| {
                    let why = "the key has nothing that a key block would say";
                    error(ErrorKind::UnsupportedParameters, why)
                })?;
                if let Some(mode) = req.mode_of_use
                    && !self.has(Fault::IgnoresTheModeAsked)
                {
                    header.mode_of_use = mode;
                }
                if self.has(Fault::AnotherHeaderInBlock) {
                    header.mode_of_use = 'N';
                }
                let mut wrapped = sealed(&kek, 'D', &header, &material)?;
                if self.has(Fault::HidesWhatTheBlockSays) {
                    wrapped.header = None;
                }
                Ok(wrapped)
            }
            WrapWith::Pkcs8 { id, key } => {
                let needed = CryptographicUsageMask::WRAP_KEY;
                let kek = self.wrapping(&mut store, (id, key), needed)?;
                let mut data = material.to_vec();
                if self.has(Fault::WrapsAnotherEncoding) {
                    data = PKey::private_key_from_pkcs8(&material)
                        .and_then(|key| match key.id() {
                            Id::RSA => key.rsa()?.private_key_to_der(),
                            _ => key.ec_key()?.private_key_to_der(),
                        })
                        .map_err(openssl_failed)?;
                }
                let wrapped = wrap_pad(&kek, &data, true);
                let failed = || error(ErrorKind::Internal, "OpenSSL did not wrap the key");
                wrapped.map(Wrapped::new).ok_or_else(failed)
            }
            WrapWith::Rsa {
                public_key,
                parameters,
            } => {
                let sha256 = Some(HashingAlgorithm::Sha256.into());
                if parameters.hashing_algorithm != sha256
                    || parameters.mask_generator_hashing_algorithm != sha256
                {
                    return Err(error(
                        ErrorKind::UnsupportedParameters,
                        "the fake wraps with OAEP and SHA-256",
                    ));
                }
                let public = PKey::public_key_from_der(public_key)
                    .map_err(|_| error(ErrorKind::BadParameters, "the public key is not one"))?;
                let mut wrapped = Vec::new();
                PkeyCtx::new(&public)
                    .and_then(|mut ctx| {
                        ctx.encrypt_init()?;
                        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
                        ctx.set_rsa_oaep_md(Md::sha256())?;
                        ctx.set_rsa_mgf1_md(Md::sha256())?;
                        ctx.encrypt_to_vec(&material, &mut wrapped)
                    })
                    .map_err(openssl_failed)?;
                Ok(Wrapped::new(wrapped))
            }
            _ => Err(error(
                ErrorKind::UnsupportedParameters,
                "the fake does not know this form",
            )),
        }
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let how = (
            self.has(Fault::OpensAnyBlock),
            self.has(Fault::TellsWhyItDoesNotOpen),
        );
        let needed = CryptographicUsageMask::UNWRAP_KEY;
        let of_payments = |it: &KeyBlockHeader| it.usage.starts_with(['B', 'E']);
        let bare = matches!(req.with, UnwrapWith::Rsa { .. });
        if self.own_bases && bare && req.header.as_ref().is_some_and(of_payments) {
            return Err(no_such_parameters());
        }
        let mut extractable = req.extractable;
        let mut private = None;
        let opened = match &req.with {
            UnwrapWith::KeyBlock { id, key } => {
                let kek = self.wrapping(&mut self.store(), (id, key), needed)?;
                // One of the standard, as the checker makes them; or one of its own.
                match kmipkit_plugin_check::opened_block(&kek, &req.wrapped) {
                    Some((header, _, key)) => (Some(header), key),
                    None => {
                        let (header, key) = unsealed(&kek, 'D', &req.wrapped, how)?;
                        (Some(header), key)
                    }
                }
            }
            UnwrapWith::Pkcs8 { id, key } => {
                let kek = self.wrapping(&mut self.store(), (id, key), needed)?;
                let opened = wrap_pad(&kek, &req.wrapped, false).map(Secret::new);
                let failed = || error(ErrorKind::CryptoFailure, "the wrapped key did not open");
                let opened = opened.ok_or_else(failed)?;
                private = private_spec(&opened)
                    .filter(|_| is_whole(&opened) || self.has(Fault::KeepsHalfOfAnother));
                if self.has(Fault::KeepsWhatIsNoKey) && private.is_none() {
                    private.clone_from(&req.spec);
                }
                if private.is_none() {
                    return Err(failed());
                }
                (req.header.clone(), opened)
            }
            UnwrapWith::AsKept => {
                let (header, key) = unsealed(OWN, 'X', &req.wrapped, how)?;
                extractable &= header.is_exportable() || self.has(Fault::FreesWhatIsKept);
                (Some(header).filter(|it| it.usage != NO_HEADER), key)
            }
            UnwrapWith::Rsa {
                id,
                key,
                parameters,
            } => {
                let private = self.wrapping(&mut self.store(), (id, key), needed)?;
                let private = PKey::private_key_from_pkcs8(&private)
                    .map_err(|_| error(ErrorKind::BadParameters, "it is no key of RSA"))?;
                let request = Crypt::new(Direction::Decrypt, parameters, &req.wrapped);
                (req.header.clone(), oaep(&private, &request, false)?.data)
            }
            _ => {
                return Err(error(
                    ErrorKind::UnsupportedParameters,
                    "the fake does not know this form",
                ));
            }
        };
        let (header, mut material) = opened;
        let bits = u32::try_from(material.len() * 8).unwrap_or(0);
        let aes = Some(CryptographicAlgorithm::Aes.into());
        let is_private = private.is_some();
        let spec = private.unwrap_or_else(|| KeySpec::new(KeyClass::Symmetric, aes, bits));
        let other = req.class != spec.class
            || req.spec.as_ref().is_some_and(|said| *said != spec)
            || (req.header.is_some() && req.header != header);
        let mut new = CreateKey::new(req.id.clone(), spec, req.usage, extractable);
        new.parameters.clone_from(&req.parameters);
        new.header = header;
        if self.has(Fault::UnwrapsAnother) {
            material = random_bytes(material.len());
        }
        if other && !self.has(Fault::IgnoresWhatWasSaid) {
            if self.has(Fault::KeepsRefusedKey) {
                self.keep(&new, material, None)?;
            }
            return Err(error(
                ErrorKind::BadParameters,
                "the wrapped key is not what the request says",
            ));
        }
        supported(&new.spec)?;
        let public = PKey::private_key_from_pkcs8(&material).ok();
        let public = public.and_then(|key| key.public_key_to_der().ok());
        self.keep(&new, material, public.filter(|_| is_private))
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        self.enter(ctx)?;
        let mut store = self.store();
        let (_, found) = key_of(&mut store, id, key)?;
        let compromise = |reason: &Enumerated<RevocationReasonCode>| {
            *reason == Enumerated::Known(RevocationReasonCode::KeyCompromise)
                || *reason == Enumerated::Known(RevocationReasonCode::CaCompromise)
        };
        let always = self.has(Fault::RevokeAlwaysCompromises);
        let target = match change {
            StateChange::Activate => State::Active,
            StateChange::Deactivate if self.has(Fault::DeactivateDoesNothing) => return Ok(()),
            StateChange::Deactivate => State::Deactivated,
            StateChange::Revoke { reason, .. } if always || compromise(reason) => {
                State::Compromised
            }
            StateChange::Revoke { .. } => State::Deactivated,
            _ => {
                return Err(error(
                    ErrorKind::NotSupported,
                    "the fake does not know this change",
                ));
            }
        };
        // The steps of KMIP: a key is activated once, deactivated while
        // active, and compromised at any time before it is destroyed.
        let allowed = matches!(
            (found.state, target),
            (State::PreActive, State::Active)
                | (State::Active, State::Deactivated)
                | (
                    State::PreActive | State::Active | State::Deactivated,
                    State::Compromised
                )
        );
        if !allowed && !self.has(Fault::AnyStateChange) {
            return Err(error(
                ErrorKind::WrongState,
                format!("a key that is {:?} does not become {target:?}", found.state),
            ));
        }
        found.state = target;
        Ok(())
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        self.enter(ctx)?;
        let mut store = self.store();
        let (_, found) = key_of(&mut store, id, key)?;
        if !change.delete.is_empty() {
            return Err(error(
                ErrorKind::Denied,
                "a key of the fake always has a usage mask",
            ));
        }
        let mut usage = found.usage;
        for attribute in &change.set {
            match attribute {
                Attribute::CryptographicUsageMask(mask) => usage = *mask,
                other => {
                    return Err(error(
                        ErrorKind::NotSupported,
                        format!("the fake does not keep {:?}", other.tag()),
                    ));
                }
            }
        }
        found.usage = usage;
        Ok(())
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        self.enter(ctx)?;
        let mixed = self.crowded(self.inside.fetch_add(1, Ordering::Relaxed));
        self.inside.fetch_sub(1, Ordering::Relaxed);
        let mixed = mixed?;
        let mut store = self.store();
        if self.has(Fault::StreamsTakePlaces)
            && req.step == Step::Whole
            && store.streams.len() >= PLACES
        {
            return Err(error(ErrorKind::Unavailable, "the fake has no place left"));
        }
        let needed = match req.direction {
            Direction::Encrypt => CryptographicUsageMask::ENCRYPT,
            Direction::Decrypt => CryptographicUsageMask::DECRYPT,
        };
        let (number, found) = self.usable(&mut store, (id, key), needed)?;
        self.made_for(found, req.parameters)?;
        if self.has(Fault::CountsTheTag) {
            let beside = [req.iv, req.aad, req.tag].into_iter().flatten();
            let bytes = req.data.len() + beside.map(<[u8]>::len).sum::<usize>();
            if bytes > self.capabilities.max_message_bytes as usize {
                return Err(error(ErrorKind::NoSpace, "the message is too large"));
            }
        }
        if found.spec.class == KeyClass::Private {
            let one_hash =
                req.parameters.hashing_algorithm == req.parameters.mask_generator_hashing_algorithm;
            if !self.capabilities.undoes_oaep(req.parameters)
                || (self.has(Fault::HidesItsOaep) && !one_hash)
            {
                return Err(no_such_parameters());
            }
            let private = PKey::private_key_from_pkcs8(&found.material).map_err(openssl_failed)?;
            return oaep(&private, req, self.has(Fault::TellsThePadding));
        }
        let aes = Enumerated::Known(CryptographicAlgorithm::Aes);
        let parameters = req.parameters;
        let cbc = self.cbc && parameters.block_cipher_mode == Some(BlockCipherMode::Cbc.into());
        let iv_bytes = if cbc { 16 } else { IV_BYTES };
        if let Some(mode) = self.pieces.filter(|_| req.step != Step::Whole)
            && parameters.block_cipher_mode != Some(mode.into())
        {
            return Err(no_such_parameters());
        }
        if found.spec.algorithm != Some(aes)
            || parameters
                .cryptographic_algorithm
                .is_some_and(|algorithm| algorithm != aes)
            || !(cbc || parameters.block_cipher_mode == Some(BlockCipherMode::Gcm.into()))
            || parameters.tag_length.is_some_and(|length| length != 16)
        {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the fake does AES in GCM mode with a tag of 16 bytes, and nothing else",
            ));
        }

        if self.has(Fault::TakesNoIv) && req.direction == Direction::Encrypt && req.iv.is_some() {
            let why = "the fake chooses the IV";
            return Err(error(ErrorKind::UnsupportedParameters, why));
        }
        // The IV the fake chose, to give back; and the pad to go on with.
        let mut chosen = None;
        let mut pad = match &req.step {
            Step::Whole | Step::Begin => {
                let iv = match (req.iv, req.direction) {
                    (Some(iv), _) if iv.len() == iv_bytes => iv,
                    (None, Direction::Encrypt) if self.has(Fault::SameIvTwice) => {
                        chosen.insert(vec![0x5A; iv_bytes])
                    }
                    (None, Direction::Encrypt) => &**chosen.insert(random_bytes(iv_bytes).to_vec()),
                    _ => {
                        return Err(error(
                            ErrorKind::BadParameters,
                            format!("the IV has {iv_bytes} bytes"),
                        ));
                    }
                };
                let aad = req.aad.filter(|_| !self.has(Fault::IgnoresAad));
                Pad::new(&found.material, iv, aad.unwrap_or_default())
            }
            Step::Continue(stream) | Step::Finish(stream) => {
                // Looked at before it is taken: the long data of another key stay.
                let any_key = self.has(Fault::CrossesStreams);
                let own = |stream: &Stream| {
                    (stream.key == number || any_key) && stream.direction == req.direction
                };
                let name = <[u8; 8]>::try_from(stream.0.as_slice())
                    .ok()
                    .map(u64::from_be_bytes);
                if self.has(Fault::LosesCrossedStream) {
                    store
                        .streams
                        .retain(|stream, of| Some(*stream) != name || of.key == number);
                }
                let stream = name
                    .filter(|stream| store.streams.get(stream).is_some_and(own))
                    .and_then(|stream| store.streams.remove(&stream))
                    .filter(|stream| stream.started.elapsed() < STREAM_LIFE);
                match stream {
                    Some(stream) => stream.pad,
                    None if self.has(Fault::AnyStreamReference) => {
                        Pad::new(&[0; 16], &[0; IV_BYTES], &[])
                    }
                    None => {
                        return Err(error(
                            ErrorKind::BadParameters,
                            "the fake has no long data with this reference",
                        ));
                    }
                }
            }
        };

        let mut data = pad.apply(req.direction, req.data);
        if self.has(Fault::DecryptsWrong) && req.direction == Direction::Decrypt {
            data.iter_mut().for_each(|byte| *byte = !*byte);
        }
        if mixed {
            data.iter_mut().for_each(|byte| *byte = 0x5A);
        }
        if self.has(Fault::BreaksPieces) && matches!(req.step, Step::Continue(_)) {
            data.iter_mut().for_each(|byte| *byte = 0);
        }
        // A secret from here on: erased if the tag does not verify.
        let mut crypted = Crypted::new(data);
        crypted.iv = chosen.filter(|_| !self.has(Fault::KeepsItsIv));

        match &req.step {
            Step::Begin | Step::Continue(_) => {
                store
                    .streams
                    .retain(|_, stream| stream.started.elapsed() < STREAM_LIFE);
                if self.has(Fault::OneStream) {
                    store.streams.clear();
                }
                store.last_stream += 1;
                let stream = store.last_stream;
                store.streams.insert(
                    stream,
                    Stream {
                        key: number,
                        direction: req.direction,
                        pad,
                        started: Instant::now(),
                    },
                );
                crypted.stream = (!self.has(Fault::NoStreamReference)).then(|| self.stream(stream));
            }
            Step::Whole | Step::Finish(_) => match req.direction {
                Direction::Encrypt if self.has(Fault::TagAtTheEnd) => {
                    let whole = [crypted.data.as_slice(), &pad.tag()].concat();
                    crypted.data = whole.into();
                }
                // It has no tag.
                _ if cbc => {}
                Direction::Encrypt => crypted.tag = Some(pad.tag()),
                Direction::Decrypt => {
                    let given = req.tag.unwrap_or_default();
                    if given != pad.tag().as_slice() && !self.has(Fault::IgnoresTag) {
                        let mut detail = "the tag does not verify".to_owned();
                        if self.has(Fault::DataInError) {
                            detail = format!(
                                "the tag {} does not verify for {}",
                                hex(given),
                                hex(&crypted.data)
                            );
                        }
                        return Err(error(ErrorKind::CryptoFailure, detail));
                    }
                }
            },
        }
        Ok(crypted)
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        self.enter(ctx)?;
        let mut store = self.store();
        let (number, found) = self.usable(&mut store, (id, key), CryptographicUsageMask::SIGN)?;
        if found.spec.class != KeyClass::Private {
            return Err(no_such_parameters());
        }
        if !self.has(Fault::SignsWithoutContext) {
            applied(req.parameters)?;
        }
        self.made_for(found, req.parameters)?;
        let private = PKey::private_key_from_pkcs8(&found.material).map_err(openssl_failed)?;
        drop(store);
        if private.id() == Id::ED25519 {
            let data = whole_data(req.parameters, &req.step, req.input)?;
            let signed = Signer::new_without_digest(&private)
                .and_then(|mut signer| signer.sign_oneshot_to_vec(data));
            return Ok(Signed::new(signed.map_err(openssl_failed)?));
        }
        let mut signer = PkeyCtx::new(&private).map_err(openssl_failed)?;
        signer.sign_init().map_err(openssl_failed)?;
        let [mask] = masks(req.parameters)[..] else {
            return Err(error(
                ErrorKind::BadParameters,
                "the mask of PSS is not said",
            ));
        };
        prepare(&mut signer, &private, req.parameters, mask)?;
        let of = (Call::Sign, number.to_be_bytes().to_vec());
        let digest = match req.input {
            ToSign::Digest(given) if self.has(Fault::SignsAnyDigest) => {
                let mut filled = given.to_vec();
                filled.resize(32, 0);
                filled
            }
            ToSign::Digest(given) if self.has(Fault::HashesADigest) => digest(ToSign::Data(given))?,
            ToSign::Digest(_) if self.has(Fault::FailsOnADigest) => {
                return Err(error(ErrorKind::Internal, "the fake signs data"));
            }
            ToSign::Data(data) => match self.hold(of, &req.step, data)? {
                Piece::More(stream) => return Ok(Signed::more(stream)),
                Piece::All(data) => digest(ToSign::Data(&data))?,
            },
            other => digest(other)?,
        };
        let mut signature = Vec::new();
        signer
            .sign_to_vec(&digest, &mut signature)
            // A salt that does not fit, for one.
            .map_err(|_| error(ErrorKind::BadParameters, "OpenSSL does not sign with them"))?;
        if self.has(Fault::SignsWithoutDer) && private.id() == Id::EC {
            let parts = EcdsaSig::from_der(&signature).map_err(openssl_failed)?;
            signature = [parts.r().to_vec(), parts.s().to_vec()].concat();
        }
        Ok(Signed::new(signature))
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        self.enter(ctx)?;
        let key = PKey::public_key_from_der(req.public_key)
            .map_err(|_| error(ErrorKind::BadParameters, "the public key is not one"))?;
        if ![Id::RSA, Id::EC, Id::ED25519].contains(&key.id()) {
            return Err(no_such_parameters());
        }
        applied(req.parameters)?;
        if key.id() == Id::ED25519 {
            let data = whole_data(req.parameters, &req.step, req.input)?;
            let mut verifier = Verifier::new_without_digest(&key).map_err(openssl_failed)?;
            let right = verifier.verify_oneshot(req.signature.unwrap_or_default(), data);
            let right = right.unwrap_or(false) || self.has(Fault::AnySignatureIsValid);
            return Ok(Verified::new(right));
        }
        let digest = match req.input {
            ToSign::Data(data) => {
                let of = (Call::Verify, req.public_key.to_vec());
                match self.hold(of, &req.step, data)? {
                    Piece::More(stream) => return Ok(Verified::more(stream)),
                    Piece::All(data) => digest(ToSign::Data(&data))?,
                }
            }
            other => digest(other)?,
        };
        let masks = masks(req.parameters);
        if masks.is_empty() {
            return Err(no_such_parameters());
        }
        let mut right = self.has(Fault::AnySignatureIsValid);
        for mask in masks {
            let mut verifier = PkeyCtx::new(&key).map_err(openssl_failed)?;
            verifier.verify_init().map_err(openssl_failed)?;
            prepare(&mut verifier, &key, req.parameters, mask)?;
            // OpenSSL has an error for some that are wrong, and `false` for
            // the rest.
            let answer = verifier.verify(&digest, req.signature.unwrap_or_default());
            right |= answer.unwrap_or(false);
        }
        Ok(Verified::new(right))
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        self.enter(ctx)?;
        let mut store = self.store();
        let (number, found) =
            self.usable(&mut store, (id, key), CryptographicUsageMask::MAC_GENERATE)?;
        if found.spec.class != KeyClass::Symmetric {
            return Err(no_such_parameters());
        }
        if !self.has(Fault::MacWithoutContext) {
            applied(req.parameters)?;
        }
        let secret = found.material.clone();
        drop(store);
        let of = (Call::Mac, number.to_be_bytes().to_vec());
        match self.hold(of, &req.step, req.data)? {
            Piece::More(stream) => Ok(Maced::more(stream)),
            Piece::All(data) => {
                let mut parameters = req.parameters.clone();
                if self.has(Fault::IgnoresWhichMac) {
                    parameters.key_role_type = None;
                }
                if self.has(Fault::IgnoresTheTagLength) {
                    parameters.tag_length = None;
                }
                if self.has(Fault::LacksADeclaredMac) && parameters.block_cipher_mode.is_some() {
                    return Err(no_such_parameters());
                }
                let mut mac = made(&secret, &parameters, &data)?;
                if self.has(Fault::WrongMac) {
                    mac[0] ^= 1;
                }
                Ok(Maced::new(mac))
            }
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
        let mut store = self.store();
        let (number, found) =
            self.usable(&mut store, (id, key), CryptographicUsageMask::MAC_VERIFY)?;
        if found.spec.class != KeyClass::Symmetric {
            return Err(no_such_parameters());
        }
        applied(req.parameters)?;
        let secret = found.material.clone();
        drop(store);
        let of = (Call::VerifyMac, number.to_be_bytes().to_vec());
        match self.hold(of, &req.step, req.data)? {
            Piece::More(stream) => Ok(Verified::more(stream)),
            Piece::All(data) => {
                let right = made(&secret, req.parameters, &data)?;
                let given = req.mac.unwrap_or_default();
                let short = self.has(Fault::VerifiesAShorterMac) && !given.is_empty();
                let right = match right.get(..given.len()) {
                    Some(begins) if short => begins,
                    _ => &right,
                };
                let same = given.len() == right.len() && openssl::memcmp::eq(given, right);
                Ok(Verified::new(same || self.has(Fault::AnyMacIsValid)))
            }
        }
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        self.enter(ctx)?;
        let (mut secret, data) = match mechanism(req.parameters, &req.secret)? {
            KemAlgorithm::Mlkem => {
                let any = self.has(Fault::TakesAnyPublicKey);
                let made = Set::encapsulate(req.public_key, any);
                made.map_err(|why| error(ErrorKind::BadParameters, why))?
            }
            _ => rsasve(req.public_key, self.has(Fault::SameEncapsulation))?,
        };
        if self.has(Fault::EncapsulatesAnother)
            && let Some(last) = secret.last_mut()
        {
            *last ^= 1;
        }
        let mut created = self.keep(&req.secret, secret.into(), None)?;
        if self.has(Fault::SaysAnotherSecret) {
            created.facts.spec.length_bits -= 8;
        }
        Ok(Encapsulated::new(created, data))
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let algorithm = mechanism(req.parameters, &req.secret)?;
        let mut store = self.store();
        let (_, found) = self.usable(&mut store, (id, key), CryptographicUsageMask::default())?;
        let either = [
            CryptographicUsageMask::KEY_AGREEMENT,
            CryptographicUsageMask::UNWRAP_KEY,
        ];
        if !either.into_iter().any(|bit| found.usage.contains(bit)) {
            return Err(error(
                ErrorKind::Denied,
                "the usage mask of the key does not allow it",
            ));
        }
        let (spec, material) = (found.spec.clone(), found.material.clone());
        drop(store);
        // What a mechanism refuses, and the secret of the data it takes.
        let mut secret = vec![0; req.secret.spec.length_bits as usize / 8];
        let done = if algorithm == KemAlgorithm::Mlkem {
            let set = Set::of(&spec).ok_or_else(no_such_parameters)?;
            match set.decapsulate(&material, req.data) {
                None => false,
                Some((_, true)) if self.has(Fault::TellsTheRejection) => false,
                Some((_, true)) if self.has(Fault::RejectsWithAnother) => {
                    secret = random_bytes(32).to_vec();
                    true
                }
                Some((given, _)) => {
                    secret = given;
                    true
                }
            }
        } else {
            let private = PKey::private_key_from_pkcs8(&material).and_then(|key| key.rsa());
            let private = private.map_err(|_| no_such_parameters())?;
            let done = private.private_decrypt(req.data, &mut secret, Padding::NONE);
            // OpenSSL takes less than the modulus has, and more is an error.
            done.is_ok() && req.data.len() == 256
        };
        let keep = |secret: Vec<u8>| self.keep(&req.secret, secret.into(), None);
        if !done {
            if self.has(Fault::TakesAnyEncapsulation) {
                return keep(secret);
            }
            if self.has(Fault::KeepsRefusedSecret) {
                keep(secret)?;
            }
            return Err(error(
                ErrorKind::CryptoFailure,
                "no encapsulation for this key gives this data",
            ));
        }
        if self.has(Fault::WrongSharedSecret)
            && let Some(last) = secret.last_mut()
        {
            *last ^= 1;
        }
        keep(secret)
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        supported(&req.new.spec)?;
        if self.has(Fault::LacksADeclaredFunction)
            && req.parameters.block_cipher_mode == Some(BlockCipherMode::Cmac.into())
        {
            return Err(no_such_parameters());
        }
        let mut store = self.store();
        let (_, base) = self.usable(&mut store, (id, key), CryptographicUsageMask::DERIVE_KEY)?;
        let (spec, material, stays) = (base.spec.clone(), base.material.clone(), !base.extractable);
        drop(store);
        let mut new = req.new.clone();
        if stays && !self.has(Fault::FreesWhatIsDerived) {
            new.extractable = false;
        }
        if self.has(Fault::FreesWhatIsDerived) {
            new.extractable = true;
            if let Some(header) = &mut new.header {
                header.exportability = 'E';
            }
        }
        let mut made = match kmipkit_plugin_check::derived(&spec, &material, req) {
            Err(error)
                if self.has(Fault::DerivesPastTheEnd) && error.kind == ErrorKind::BadParameters =>
            {
                vec![0; bytes_of(&new.spec)]
            }
            Err(_)
                if self.has(Fault::DerivesWeakDes)
                    && new.spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into()) =>
            {
                vec![1; bytes_of(&new.spec)]
            }
            made => made?,
        };
        if self.has(Fault::DerivesAnother)
            && let Some(last) = made.last_mut()
        {
            *last ^= 2;
        }
        if self.has(Fault::DerivesAtRandom) {
            made = random_bytes(made.len()).to_vec();
        }
        if !self.parity && new.spec.algorithm == Some(CryptographicAlgorithm::TripleDes.into()) {
            made.iter_mut().for_each(|byte| *byte &= 0xFE);
        }
        let mut created = self.keep(&new, made.into(), None)?;
        if self.has(Fault::SaysAnotherDerivedKey) {
            created.facts.spec.length_bits += 8;
        }
        Ok(created)
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        supported(&req.new.spec)?;
        let (mut new, mut parts, mut stays) = (req.new.clone(), Vec::new(), false);
        let any = self.has(Fault::JoinsAnything);
        let said = |header: &KeyBlockHeader| (header.usage.clone(), header.mode_of_use);
        let whole = new
            .header
            .as_ref()
            .filter(|it| it.part().is_none())
            .map(said);
        for (at, part) in req.parts.iter().enumerate() {
            let mut store = self.store();
            let (_, found) = key_of(&mut store, &part.id, &part.key)?;
            let header = found.header.as_ref();
            let number = header.and_then(KeyBlockHeader::part).map(usize::from);
            let is_it = number == Some(at + 1)
                && whole.is_some()
                && header.map(said) == whole
                && found.spec == new.spec;
            if !is_it && !any {
                let why = "these are not the parts of the key, each in its place";
                return Err(error(ErrorKind::BadParameters, why));
            }
            stays |= !found.extractable;
            parts.push(found.material.to_vec());
        }
        if stays && !self.has(Fault::FreesWhatIsJoined) {
            new.extractable = false;
        }
        if self.has(Fault::JoinsWithoutTheLast) {
            parts.pop();
        }
        let twins = parts.first() == parts.last();
        let bytes: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let made = match kmipkit_plugin_check::joined(&new.spec, &bytes) {
            Err(_) if any || (self.has(Fault::JoinsTwins) && twins) => {
                vec![1; bytes_of(&new.spec)]
            }
            made => made?,
        };
        self.keep(&new, made.into(), None)
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.enter(ctx)?;
        let short = usize::from(self.has(Fault::ShortRandom));
        Ok(random_bytes((bytes as usize).saturating_sub(short)))
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        self.enter(ctx)?;
        // The cursor is the number of the last key of the page before.
        let first = match after {
            None => 0,
            Some(cursor) => <[u8; 8]>::try_from(cursor.0.get(..8).unwrap_or_default())
                .map(|number| u64::from_be_bytes(number).saturating_add(1))
                .map_err(|_| error(ErrorKind::BadParameters, "not a cursor of the fake"))?,
        };
        if limit == 0 {
            return Err(error(
                ErrorKind::BadParameters,
                "a page has at least one key",
            ));
        }
        let store = self.store();
        let mut rest = store.keys.range(first..);
        let page: Vec<(u64, &Key)> = rest
            .by_ref()
            .take(limit as usize)
            .map(|(number, key)| (*number, key))
            .collect();
        let more = rest.next().is_some() && !self.has(Fault::ListStopsEarly);
        let next = page.last().filter(|_| more).map(|(number, _)| {
            let mut place = number.to_be_bytes().to_vec();
            if self.has(Fault::HugeCursor) {
                place.resize(Cursor::MAX_BYTES + 1, 0);
            }
            Cursor(place)
        });
        let keys = page
            .into_iter()
            .map(|(number, key)| self.found(number, key))
            .collect();
        Ok(KeyPage::new(keys, next))
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.enter(ctx)?;
        let long = self.has(Fault::LosesLongLabels) && id.0.len() > 32;
        if long || self.has(Fault::FindsNothing) {
            return Ok(Vec::new());
        }
        let store = self.store();
        let graves = store.graves.iter();
        let graves = graves.filter(|_| self.has(Fault::FindsDestroyed));
        let labelled = store.keys.iter().chain(graves);
        let labelled = labelled.filter(|(_, key)| key.id == *id);
        Ok(labelled
            .map(|(number, key)| self.found(*number, key))
            .collect())
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.enter(ctx)?;
        let mut store = self.store();
        let (number, _) = key_of(&mut store, id, key)?;
        let newer = (key.0.first() == Some(&1)).then(|| reference(2, number));
        if newer.is_some() && self.has(Fault::RefreshKillsOld) {
            store.stale.push(number);
        }
        Ok(newer)
    }
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::RequestId;
    use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;

    use super::*;

    struct Fixture {
        backend: Box<dyn Backend>,
        ids: u32,
    }

    fn ctx() -> Context<'static> {
        Context::new(RequestId([1; 16]), Instant::now() + Duration::from_secs(10))
    }

    fn gcm() -> CryptographicParameters {
        CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Gcm)
    }

    impl Fixture {
        fn new() -> Fixture {
            Fixture {
                backend: FakePlugin::new().open(&Config::new("{}")).unwrap(),
                ids: 0,
            }
        }

        /// An AES key that encrypts and decrypts.
        fn key(&mut self) -> (ObjectId, KeyRef) {
            self.ids += 1;
            let id = ObjectId(format!("key {}", self.ids));
            let aes = Some(CryptographicAlgorithm::Aes.into());
            let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
            let spec = KeySpec::new(KeyClass::Symmetric, aes, 256);
            let request = CreateKey::new(id.clone(), spec, usage, true);
            let created = self.backend.create_key(&ctx(), &request).unwrap();
            (id, created.key)
        }

        /// The same, Active: the fake uses no other.
        fn active_key(&mut self) -> (ObjectId, KeyRef) {
            let (id, key) = self.key();
            self.backend
                .set_state(&ctx(), &id, &key, &StateChange::Activate)
                .unwrap();
            (id, key)
        }

        fn crypt(
            &self,
            (id, key): &(ObjectId, KeyRef),
            request: &Crypt<'_>,
        ) -> Result<Crypted, BackendError> {
            self.backend.crypt(&ctx(), id, key, request)
        }
    }

    #[test]
    fn a_reference_is_of_no_use_with_another_object() {
        let mut fake = Fixture::new();
        let (first, second) = (fake.key(), fake.key());
        let error = fake
            .backend
            .describe_key(&ctx(), &first.0, &second.1)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Denied);
        let error = fake
            .backend
            .destroy_key(&ctx(), &first.0, &second.1)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Denied);
        assert!(
            fake.backend
                .describe_key(&ctx(), &second.0, &second.1)
                .is_ok()
        );
    }

    #[test]
    fn both_formats_of_a_reference_stay_good() {
        let mut fake = Fixture::new();
        let (id, old) = fake.key();
        let new = fake
            .backend
            .refresh_ref(&ctx(), &id, &old)
            .unwrap()
            .unwrap();
        assert_ne!(new, old);
        assert_eq!(fake.backend.refresh_ref(&ctx(), &id, &new).unwrap(), None);
        let facts = fake.backend.describe_key(&ctx(), &id, &old).unwrap();
        assert_eq!(fake.backend.describe_key(&ctx(), &id, &new).unwrap(), facts);
        // And something that is not a reference of the fake is no key.
        for bytes in [vec![], vec![1], vec![3, 0, 0, 0, 0, 0, 0, 0, 1]] {
            let error = fake
                .backend
                .describe_key(&ctx(), &id, &KeyRef(bytes))
                .unwrap_err();
            assert_eq!(error.kind, ErrorKind::KeyNotFound);
        }
    }

    #[test]
    fn long_data_in_pieces_is_the_same_as_whole() {
        let mut fake = Fixture::new();
        let key = fake.active_key();
        let parameters = gcm();
        let plaintext: Vec<u8> = (0..50).collect();
        let iv = [9; IV_BYTES];

        let mut whole = Crypt::new(Direction::Encrypt, &parameters, &plaintext);
        whole.iv = Some(&iv);
        whole.aad = Some(b"header");
        let whole = fake.crypt(&key, &whole).unwrap();
        assert_eq!(whole.iv, None, "the IV was given, not chosen");

        // Decrypted in three pieces.
        let mut piece = Crypt::new(Direction::Decrypt, &parameters, &whole.data[..7]);
        piece.step = Step::Begin;
        piece.iv = Some(&iv);
        piece.aad = Some(b"header");
        let first = fake.crypt(&key, &piece).unwrap();
        let mut piece = Crypt::new(Direction::Decrypt, &parameters, &whole.data[7..30]);
        piece.step = Step::Continue(first.stream.clone().unwrap());
        let second = fake.crypt(&key, &piece).unwrap();
        let mut piece = Crypt::new(Direction::Decrypt, &parameters, &whole.data[30..]);
        piece.step = Step::Finish(second.stream.clone().unwrap());
        piece.tag = whole.tag.as_deref();
        let third = fake.crypt(&key, &piece).unwrap();
        assert_eq!(third.stream, None);
        let pieces = [&first.data[..], &second.data[..], &third.data[..]].concat();
        assert_eq!(pieces, plaintext);

        // Finished long data is forgotten.
        let mut piece = Crypt::new(Direction::Decrypt, &parameters, b"");
        piece.step = Step::Finish(second.stream.unwrap());
        assert_eq!(
            fake.crypt(&key, &piece).unwrap_err().kind,
            ErrorKind::BadParameters
        );
    }

    #[test]
    fn long_data_of_one_key_is_not_lost_to_a_call_about_another() {
        let mut fake = Fixture::new();
        let (one, other) = (fake.active_key(), fake.active_key());
        let parameters = gcm();
        let mut piece = Crypt::new(Direction::Encrypt, &parameters, b"some");
        piece.step = Step::Begin;
        let first = fake.crypt(&one, &piece).unwrap();
        let mut piece = Crypt::new(Direction::Encrypt, &parameters, b" data");
        piece.step = Step::Finish(first.stream.unwrap());
        assert_eq!(
            fake.crypt(&other, &piece).unwrap_err().kind,
            ErrorKind::BadParameters
        );
        assert!(fake.crypt(&one, &piece).unwrap().tag.is_some());
    }

    #[test]
    fn a_private_key_of_another_curve_is_not_the_one_asked_for() {
        let fake = Fixture::new();
        let group = EcGroup::from_curve_name(Nid::SECP256K1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let pkcs8 = key.private_key_to_pkcs8().unwrap();
        let mut spec = KeySpec::new(
            KeyClass::Private,
            Some(CryptographicAlgorithm::Ec.into()),
            256,
        );
        spec.curve = Some(RecommendedCurve::P256.into());
        let material = Material::clear(KeyClass::Private, pkcs8);
        let usage = CryptographicUsageMask::SIGN;
        let request = ImportKey::new(
            ObjectId("other curve".to_owned()),
            spec,
            usage,
            false,
            material,
        );
        let error = fake.backend.import_key(&ctx(), &request).unwrap_err();
        assert_eq!(error.kind, ErrorKind::BadParameters);
    }

    #[test]
    fn a_changed_byte_fails_the_tag() {
        let mut fake = Fixture::new();
        let key = fake.active_key();
        let parameters = gcm();
        let encrypted = fake
            .crypt(
                &key,
                &Crypt::new(Direction::Encrypt, &parameters, b"some data"),
            )
            .unwrap();
        let iv = encrypted.iv.clone().expect("the fake chose the IV");
        let mut changed = encrypted.data.to_vec();
        changed[0] ^= 1;
        for (data, aad) in [(&changed[..], None), (&encrypted.data[..], Some(&b"x"[..]))] {
            let mut request = Crypt::new(Direction::Decrypt, &parameters, data);
            request.iv = Some(&iv);
            request.aad = aad;
            request.tag = encrypted.tag.as_deref();
            assert_eq!(
                fake.crypt(&key, &request).unwrap_err().kind,
                ErrorKind::CryptoFailure
            );
        }
    }

    #[test]
    fn the_usage_mask_is_applied() {
        let mut fake = Fixture::new();
        let key = fake.active_key();
        let only_decrypt = AttributeChange::new(
            vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::DECRYPT,
            )],
            Vec::new(),
        );
        fake.backend
            .set_attributes(&ctx(), &key.0, &key.1, &only_decrypt)
            .unwrap();
        let parameters = gcm();
        let error = fake
            .crypt(&key, &Crypt::new(Direction::Encrypt, &parameters, b"data"))
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Denied);
    }

    #[test]
    fn a_key_is_used_only_while_it_is_active() {
        let mut fake = Fixture::new();
        let key = fake.key();
        let parameters = gcm();
        let encrypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
        let used = |fake: &Fixture| fake.crypt(&key, &encrypt).map(drop).map_err(|e| e.kind);
        let set = |fake: &Fixture, change: StateChange| {
            fake.backend
                .set_state(&ctx(), &key.0, &key.1, &change)
                .unwrap();
        };

        assert_eq!(used(&fake), Err(ErrorKind::WrongState), "Pre-Active");
        set(&fake, StateChange::Activate);
        assert_eq!(used(&fake), Ok(()));
        set(&fake, StateChange::Deactivate);
        assert_eq!(used(&fake), Err(ErrorKind::WrongState), "Deactivated");
    }

    #[test]
    fn find_key_answers_every_key_with_the_label() {
        // The fault makes what a real backend allows: two keys, one label.
        let plugin = FakePlugin::new().with_fault(Fault::DuplicatesOnRepeat);
        let mut fake = Fixture {
            backend: plugin.open(&Config::new("{}")).unwrap(),
            ids: 0,
        };
        let (id, first) = fake.key();
        fake.ids -= 1;
        let (_, second) = fake.key();
        let found = fake.backend.find_key(&ctx(), &id).unwrap();
        let keys: Vec<&KeyRef> = found.iter().map(|found| &found.key).collect();
        assert_eq!(keys, [&first, &second]);

        fake.backend.destroy_key(&ctx(), &id, &first).unwrap();
        assert_eq!(fake.backend.find_key(&ctx(), &id).unwrap().len(), 1);
        let nobody = ObjectId("nobody".to_owned());
        assert_eq!(fake.backend.find_key(&ctx(), &nobody).unwrap(), []);
    }

    #[test]
    fn the_states_follow_kmip() {
        let mut fake = Fixture::new();
        let key = fake.key();
        let step = |change: StateChange| {
            fake.backend
                .set_state(&ctx(), &key.0, &key.1, &change)
                .err()
                .map(|error| error.kind)
        };
        let revoke = |reason: RevocationReasonCode| StateChange::Revoke {
            reason: reason.into(),
            compromised_at: None,
            message: None,
        };
        let wrong = Some(ErrorKind::WrongState);

        assert_eq!(step(StateChange::Deactivate), wrong);
        assert_eq!(step(revoke(RevocationReasonCode::Superseded)), wrong);
        assert_eq!(step(StateChange::Activate), None);
        assert_eq!(step(StateChange::Activate), wrong);
        // An active key is not destroyed.
        let error = fake
            .backend
            .destroy_key(&ctx(), &key.0, &key.1)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::WrongState);
        assert_eq!(step(revoke(RevocationReasonCode::Superseded)), None);
        assert_eq!(step(StateChange::Deactivate), wrong);
        assert_eq!(step(revoke(RevocationReasonCode::KeyCompromise)), None);
        assert_eq!(step(revoke(RevocationReasonCode::KeyCompromise)), wrong);
        assert_eq!(
            fake.backend.destroy_key(&ctx(), &key.0, &key.1).unwrap(),
            Destroyed::Now
        );
    }

    #[test]
    fn a_server_of_another_contract_is_refused() {
        let mut config = Config::new("{}");
        config.core.minor += 1;
        let error = FakePlugin::new().open(&config).err().unwrap();
        assert_eq!(error.kind, ErrorKind::NotSupported);
    }
}
