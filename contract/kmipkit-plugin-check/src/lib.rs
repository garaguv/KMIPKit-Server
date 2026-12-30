//! The checker a plugin of KMIPKit-Server must pass.
//!
//! [`check`] takes a plugin and its configuration, calls its backend as the
//! server would, and returns a [`Report`]: twenty-three checks, each passed,
//! failed, not declared or not tried. A check is not declared when the
//! backend does not say it does what the check is about, and not tried when
//! it says so and the checker does not know how to try it. The report says
//! which, and why.
//!
//! It checks contract 0.5 of `kmipkit-plugin`. It speaks no KMIP.
//!
//! # The report
//!
//! Its first line says what was tried, with what and when, and that the
//! core of the server has had no external audit. `Display` writes it for a
//! person, and [`Report::to_json`] for a machine. It is not signed, and a
//! report with no failure does not say that the plugin is safe to use:
//! [`docs/plugin-report.md`] says how to read one.
//!
//! [`docs/plugin-report.md`]: https://github.com/garaguv/KMIPKit-Server/blob/main/docs/plugin-report.md
//!
//! The author of a plugin runs it in a test, against a backend for tests:
//!
//! ```
//! use kmipkit_plugin::Config;
//! use kmipkit_plugin_check::check;
//! use kmipkit_plugin_fake::FakePlugin; // your plugin here
//!
//! let report = check(&FakePlugin::new(), &Config::new("{}"));
//! assert!(report.passed(), "{report}");
//! ```
//!
//! # What it does to the backend
//!
//! It creates keys, uses them and destroys them: a few dozen, never a key
//! it did not create. Their identifiers have the form of those of the server, and
//! start with `c4ec4ec4-`. Where it needs a key it takes a symmetric one or, if
//! the backend makes none, the private key of a pair, and a note says it.
//! It opens the backend more than once, one after the other. A key it could
//! not destroy is named in a note of the report.
//!
//! # The checks
//!
//! [`docs/contract-checks.md`] has every promise of the contract, with the
//! check that looks at it and the broken backend that proves the check, or
//! the reason why nothing can look.
//!
//! 1. What is declared works, and what is not declared answers
//!    `NotSupported`. The capabilities do not contradict themselves, and are
//!    the same when the backend is opened again. `open` answers
//!    `BadSettings` to settings that are not JSON, unless the plugin reads
//!    none. A library the backend says it loaded has the SHA-256 it says. A
//!    request larger than `max_message_bytes`, or than the limit of its call,
//!    answers `NoSpace`. Every size
//!    of a symmetric key that `create_key` is declared for is made.
//! 2. The facts `create_key` gives are what was asked, and `describe_key`
//!    gives the same, with the usage mask if the backend keeps it, and how the
//!    key is used if the backend fixes it. A digest
//!    among them is that of the key.
//! 3. A reference is good after the backend is closed and opened again; and
//!    after `refresh_ref`, the old one and the new one both are.
//! 4. With labels, a repeated creation answers `AlreadyExists` and creates
//!    no second key, and `find_key` finds that key and no other.
//! 5. Destroying twice is not an error, and afterwards every call about
//!    the key answers `KeyNotFound`, and `find_key` does not find it. A key
//!    that waits to be erased says its date both times.
//! 6. What is encrypted decrypts to the same, whole and in pieces, and
//!    impossible parameters answer `UnsupportedParameters` or
//!    `BadParameters`. The tag travels apart, and one that does not verify
//!    is `CryptoFailure`, as are additional data that are not the ones that
//!    were encrypted. With no IV the backend chooses one, gives it, and not
//!    the same one twice; one that takes none says so in `makes_iv`. The most
//!    that it encrypts, up to 16 MiB, decrypts. Long data that ended is known no
//!    more. A backend
//!    with states is asked to activate the key first, as the server does.
//! 7. A call with a feature the backend does not understand answers
//!    `MustUnderstand` and creates nothing. A plugin passes it by returning
//!    its backend wrapped in `kmipkit_plugin::checked`.
//! 8. A call that arrives after its deadline returns at once, and neither
//!    creates nor destroys.
//! 9. A backend with states shows a change of state in `describe_key`,
//!    answers `WrongState` to a step that cannot be, and uses a key only
//!    while it is Active. `Deactivate` and a `Revoke` that is not a
//!    compromise both end in Deactivated.
//! 10. `list_keys`, page by page, shows everything that was created, once.
//! 11. The backend takes `max_concurrent` calls at the same time.
//! 12. A key pair, made or imported, has its public key in its facts and is
//!     one key of the backend. What it signs, whole, as a digest and in
//!     pieces, verifies with OpenSSL and that public key. The backend
//!     says a right signature is valid, and a wrong one is not: never an
//!     error. A private key that is exported is the one that was imported.
//!     An RSA one that decrypts does it with OAEP, in each way that `oaep`
//!     says, or in two if it says none, and data that does not
//!     decrypt is one failure, whatever was wrong with it.
//! 13. An HMAC-SHA256 is the one OpenSSL makes with the same key, whole and
//!     in pieces. The backend says a right one is valid, and a wrong one is
//!     not: never an error.
//! 14. A secret that is shared, with RSASVE, DHKEM on P-256 or ML-KEM, is the
//!     one the other party has, of its whole length, and is a new key as
//!     any other. Two for the same key are not the same. Data that no
//!     encapsulation gives answers `CryptoFailure` and leaves no key.
//!     With ML-KEM a key is brought as its seed, as itself and as both, and
//!     such data gives the secret of FIPS 203 if it has the right length:
//!     the examples are of NIST ([`ml_kem`]).
//! 15. No error and no answer of all the checks before shows the material
//!     of a key that was imported or exported, the data, the tag or the MAC
//!     of a call, nor a secret of the settings ([`Options::secrets`]):
//!     as it is, in hexadecimal, in base64 or as a list of numbers.
//!
//! The next five are the endurance part. They are tried when the author
//! says how long they may take ([`Options::endurance`]). A slow machine
//! fails none of them: what is slow is said in a note.
//!
//! 16. Uses of one key come together, as many as `max_concurrent`, again
//!     and again, and each answer is right. Over that number a call may be
//!     refused, and never answered wrong; afterwards all are taken again.
//! 17. A call with a deadline of 1 to 250 ms answers by it, and not five
//!     seconds later: what was asked, `Unavailable` or `OutcomeUnknown`. A
//!     creation that answers `Unavailable` left no key. A deadline in a
//!     year is a deadline. After a call with no answer it asks `health`, as
//!     the server does, and the backend is there again within 30 seconds.
//! 18. Long data of a key is not gone on with by another key, and is not
//!     lost for it. Two of one key, a piece of each in turn, are both
//!     right. Many that nobody ends do not take the place of other calls
//!     for good.
//! 19. While the backend is away ([`Options::switch`]) a call answers
//!     `Unavailable` or `OutcomeUnknown`, in time, and never `KeyNotFound`;
//!     and `health` does not say that all is well. When it is back the keys
//!     are used again without opening the backend again, and what was
//!     refused was not done.
//! 20. After many keys that were made, used and destroyed, the process of
//!     the plugin ([`Options::process`]) has no more memory, open files nor
//!     threads. It is seen on Linux.
//!
//! The last one is not of that part, and came with contract 0.5.
//!
//! 21. A key that is wrapped, in each form the backend declares, comes back the
//!     same, with its facts, its header and its check value. A key block says what
//!     the facts of its key do. One that was changed answers `CryptoFailure`, always
//!     alike, and leaves no key; what the client says against it, `BadParameters`. A
//!     key that must stay, and one whose key block says so, answer `NotExtractable`,
//!     but as the backend keeps them. With RSA the checker is the other side.
//!
//! [`docs/contract-checks.md`]: https://github.com/garaguv/KMIPKit-Server/blob/main/docs/contract-checks.md
//!
//! # What it does not check
//!
//! It encrypts with AES only, in GCM and in CBC. It signs with RSA of 2048
//! bits, on P-256 and with Ed25519, and hashes with SHA-256 alone. It shares
//! no secret on other curves. It cannot
//! see whether a reference survives a restart it was not given
//! ([`Options::switch`]), whether a key
//! that must not leave is really kept in, whether two MACs are compared in
//! constant time, or what a plugin writes in its own log.

mod checks;
mod derive;
mod key_block;
pub mod ml_kem;
mod report;
mod watch;

use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::{CONTRACT, Config, ContractVersion, Plugin, PluginInfo};

use checks::{CHECKS, Closed, Run, Stop};
pub use derive::{derived, joined};
pub use key_block::opened_block;
pub use report::{FileHash, Library};
use watch::Watched;

/// What [`check`] found.
///
/// `Display` writes it for a person to read: a line that says what was
/// tried, with what and when, and what it is not; a line for each check
/// with its reason and notes; and the totals. [`Report::to_json`] writes
/// the same for a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The version of this checker.
    pub checker: &'static str,
    /// The plugin that was checked, as it says of itself.
    pub plugin: PluginInfo,
    /// The version of the contract it was checked against.
    pub contract: ContractVersion,
    /// The day it was checked, in UTC, as `2026-12-25`: what the clock of
    /// the machine said.
    pub date: String,
    /// The libraries of others the backend said it loaded.
    pub libraries: Vec<Library>,
    /// The twenty-three checks, in order.
    pub checks: Vec<Check>,
}

/// What the author of a plugin tells the checker, besides the plugin and
/// its settings. Make one with `Options::default()` and set its fields.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct Options {
    /// The values of the settings that are secret, such as a PIN or a
    /// password, of four bytes or more. The checker looks for each in every
    /// error and every answer of the backend (check 15). One of four digits
    /// may be found by chance, in a number that is not it.
    pub secrets: Vec<Secret<String>>,
    /// How long the endurance part, checks 16 to 20, may take in all: a few
    /// seconds see something, and some minutes more. It is a measure and
    /// not a limit: each thing is tried once at least, and a backend that
    /// answers late takes longer. With `None` it is not tried.
    pub endurance: Option<Duration>,
    /// How to take the backend away and bring it back, for check 19.
    /// Without it, that check is not tried.
    pub switch: Option<Switch>,
    /// Where the plugin runs, for check 20.
    pub process: Process,
}

/// Takes the backend away and brings it back: what the author does to the
/// device, or to the other server, while the plugin has it open. Stopping it
/// and starting it again tries a restart too.
#[derive(Clone)]
pub struct Switch(Arc<Turn>);

type Turn = dyn Fn(bool) -> Result<(), String> + Send + Sync;

impl Switch {
    /// `turn(false)` takes the backend away and returns when it is, and
    /// `turn(true)` brings it back. An error says why it could not.
    pub fn new(turn: impl Fn(bool) -> Result<(), String> + Send + Sync + 'static) -> Switch {
        Switch(Arc::new(turn))
    }

    pub(crate) fn turn(&self, there: bool) -> Result<(), String> {
        (self.0)(there)
    }
}

impl fmt::Debug for Switch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Switch")
    }
}

/// The process that is measured in check 20.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Process {
    /// This one: the plugin runs inside.
    #[default]
    This,
    /// The one with this number, on this machine.
    Other(u32),
    /// Another, and nobody knows which: check 20 is not tried.
    Unknown,
}

/// One check of a [`Report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Its number, from 1 to 21.
    pub number: u8,
    /// What it checks.
    pub name: &'static str,
    /// How it ended.
    pub outcome: Outcome,
    /// What it could not look at, and what it left behind.
    pub notes: Vec<String>,
}

/// How a [`Check`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The backend keeps the rule.
    Passed,
    /// The backend breaks the rule; the text says how.
    Failed(String),
    /// Not declared: the backend does not say it does what the check is
    /// about, so the server will not ask it to. The text says what is not
    /// declared.
    Skipped(String),
    /// The backend says it does it, and the checker did not try: it does
    /// not know the cipher or the kind of key. The text says why.
    NotTried(String),
}

/// What a panic said.
fn message(panic: Box<dyn std::any::Any + Send>) -> String {
    let text = panic
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned());
    format!(
        "the plugin panicked: {}",
        text.as_deref().unwrap_or("with no message")
    )
}

/// Checks a plugin against the contract.
///
/// `config` is what the plugin needs to open a backend for tests: the same
/// [`Config`] the server would give it. See the [documentation of the
/// package](crate) for what the checker does to that backend and for the
/// list of checks.
///
/// It does not panic if the plugin does: the check that was running fails,
/// and says so.
pub fn check(plugin: &dyn Plugin, config: &Config) -> Report {
    check_with(plugin, config, &Options::default())
}

/// [`check`], with what the author has to tell ([`Options`]).
pub fn check_with(plugin: &dyn Plugin, config: &Config, options: &Options) -> Report {
    let (info, panicked) = match panic::catch_unwind(AssertUnwindSafe(|| plugin.info())) {
        Ok(info) => (info, None),
        Err(panic) => {
            // Nobody knows what it is, nor what it speaks.
            let mut nobody = PluginInfo::new("unknown", "unknown", "unknown");
            nobody.contract.clear();
            (nobody, Some(message(panic)))
        }
    };
    let mut run = if let Some(panicked) = panicked {
        Err(panicked)
    } else if info.contract.contains(&CONTRACT) {
        panic::catch_unwind(AssertUnwindSafe(|| Run::open(plugin, config, options)))
            .unwrap_or_else(|panic| Err(message(panic)))
    } else {
        Err(format!(
            "the plugin does not speak contract {CONTRACT}, the one this checker checks"
        ))
    };

    let libraries = run.as_ref().map_or_else(|_| Vec::new(), Run::libraries);
    // Without a backend, what the author named is still not said.
    let named = Watched::new(Box::new(Closed));
    options.secrets.iter().for_each(|secret| named.name(secret));
    if let Err(why) = &mut run {
        *why = named.without(why);
    }

    let mut checks = Vec::new();
    for (number, (name, body)) in (1..).zip(CHECKS) {
        let (outcome, notes) = match &mut run {
            // Nothing can be checked: every check says why.
            Err(why) => (Outcome::Failed(why.clone()), Vec::new()),
            Ok(run) => {
                let outcome = match panic::catch_unwind(AssertUnwindSafe(|| body(run))) {
                    Ok(Ok(())) => Outcome::Passed,
                    Ok(Err(Stop::Failed(why))) => Outcome::Failed(why),
                    Ok(Err(Stop::Skipped(why))) => Outcome::Skipped(why),
                    Ok(Err(Stop::NotTried(why))) => Outcome::NotTried(why),
                    Err(panic) => Outcome::Failed(message(panic)),
                };
                // Whatever happened, the keys of the check are destroyed.
                let _ = panic::catch_unwind(AssertUnwindSafe(|| run.clean()));
                let notes = std::mem::take(&mut run.notes);
                // What the backend said goes in the report without what it
                // must not show: check 15 says that it showed it.
                let clean = |text: String| run.said(&text);
                let outcome = match outcome {
                    Outcome::Passed => Outcome::Passed,
                    Outcome::Failed(why) => Outcome::Failed(clean(why)),
                    Outcome::Skipped(why) => Outcome::Skipped(clean(why)),
                    Outcome::NotTried(why) => Outcome::NotTried(clean(why)),
                };
                (outcome, notes.into_iter().map(clean).collect())
            }
        };
        // A backend that did not open again cannot be checked further.
        if let Ok(open) = &mut run
            && let Some(why) = open.closed.take()
        {
            let why = open.said(&why);
            run = Err(why);
        }
        checks.push(Check {
            number,
            name,
            outcome,
            notes,
        });
    }
    Report {
        checker: env!("CARGO_PKG_VERSION"),
        plugin: info,
        contract: CONTRACT,
        date: report::today(),
        libraries,
        checks,
    }
}

/// The code of the page of the report is compiled and run.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/plugin-report.md")]
struct ThePage;
