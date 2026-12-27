//! The library, the token and its sessions: how each is found, and found
//! again.
//!
//! A login is of the whole process on the token, and lives while one session
//! does. So there is a session nobody uses, the first one, and the others
//! are opened when a call needs one and kept for the next.
//!
//! Nothing here remembers a slot for longer than it is good: a token is found
//! by its label and its serial number, or by its label alone (`known_by`), each
//! time its sessions are lost.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::object::Attribute;
use cryptoki::session::{Session, SessionState, UserType};
use cryptoki::slot::{Slot, TokenInfo};
use cryptoki::types::AuthPin;
use kmipkit_plugin::{BackendError, Context, ErrorKind, Health};
use zeroize::Zeroizing;

use crate::failure::{error, read};
use crate::keys::Known;
use crate::settings::{KnownBy, Settings, wrong};

/// The library, initialized. Dropping it finalizes it: the next `open`
/// starts from nothing.
struct Library(Pkcs11);

impl Drop for Library {
    fn drop(&mut self) {
        if let Err(failed) = self.0.clone().finalize() {
            log::warn!("the PKCS#11 library did not finalize: {failed:?}");
        }
    }
}

/// The PIN a token refused, and what the token is known by.
///
/// **A PIN that was refused is never given to that token again by this
/// process**: a few wrong ones lock a token, and a server that is asked to
/// try again would do it.
#[derive(Default)]
pub(crate) struct Refused(Mutex<Option<(String, Zeroizing<String>)>>);

/// Not the PIN.
impl std::fmt::Debug for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Refused")
    }
}

impl Refused {
    fn lock(&self) -> MutexGuard<'_, Option<(String, Zeroizing<String>)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn has(&self, name: &str, pin: &str) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|(token, refused)| token == name && **refused == *pin)
    }
}

/// Why nobody is logged in.
enum NoLogin {
    /// The settings are wrong, and only a person changes that.
    Pin(String),
    Other(BackendError),
}

struct State {
    slot: Slot,
    /// The session that keeps the login. `None`: the token was lost.
    anchor: Option<Session>,
    /// Sessions no call is using.
    idle: Vec<Session>,
    /// Why the token is not asked any more, until the plugin is opened
    /// again: it refused the PIN.
    refused: Option<String>,
}

/// The open token.
pub(crate) struct Token {
    // Before the library: the sessions are closed, and then it is finalized.
    state: Mutex<State>,
    library: Library,
    /// With a library that is not thread safe, one thread at a time.
    turn: Option<Mutex<()>>,
    /// Which token the references say.
    pub(crate) known: Known,
    label: String,
    settings: Settings,
    refused: Arc<Refused>,
    /// What is done when the sessions of the token are found lost, before
    /// another is opened.
    lost: Lost,
}

/// What forgets the sessions somebody else keeps, when the token lost them.
pub(crate) type Lost = Box<dyn Fn() + Send + Sync>;

/// While it lives, this thread may be in the library.
pub(crate) type Turn<'a> = Option<MutexGuard<'a, ()>>;

impl Token {
    /// Loads the library, finds the token and logs in: the PIN is tried once.
    pub(crate) fn open(
        settings: &Settings,
        refused: Arc<Refused>,
        lost: Lost,
    ) -> Result<Token, BackendError> {
        let library = Pkcs11::new(&settings.library)
            .map_err(|failed| wrong(format!("the library cannot be loaded: {failed}")))?;
        let start = |flags| library.initialize(CInitializeArgs::new(flags));
        let turn = match start(CInitializeFlags::OS_LOCKING_OK) {
            Ok(()) => None,
            // It has no locks: with no flag, the program promises that only
            // one thread at a time is in it (PKCS#11 2.40, section 5.4).
            Err(Error::Pkcs11(RvError::CantLock, _)) => {
                start(CInitializeFlags::empty()).map_err(read)?;
                log::warn!("the PKCS#11 library is not thread safe: it takes one call at a time");
                Some(Mutex::new(()))
            }
            Err(failed) => return Err(read(failed)),
        };
        // From here on, whatever fails, the library is finalized.
        let library = Library(library);
        let (slot, about) = find(&library.0, &settings.token, settings.serial.as_deref())?;
        enough_sessions(settings, &about)?;
        let token = Token {
            state: Mutex::new(State {
                slot,
                anchor: None,
                idle: Vec::new(),
                refused: None,
            }),
            library,
            turn,
            known: Known {
                by: settings.known_by,
                name: match settings.known_by {
                    KnownBy::Serial => about.serial_number(),
                    KnownBy::Label => about.label(),
                }
                .to_owned(),
            },
            label: about.label().to_owned(),
            settings: settings.clone(),
            refused,
            lost,
        };
        let session = token.library.0.open_rw_session(slot).map_err(read)?;
        match token.login(&session, slot) {
            Ok(()) => token.state().anchor = Some(session),
            Err(NoLogin::Pin(why)) => return Err(wrong(why)),
            Err(NoLogin::Other(failed)) => return Err(failed),
        }
        Ok(token)
    }

    pub(crate) fn library(&self) -> &Pkcs11 {
        &self.library.0
    }

    pub(crate) fn slot(&self) -> Slot {
        self.state().slot
    }

    /// Whether only one thread at a time may be in the library.
    pub(crate) fn one_at_a_time(&self) -> bool {
        self.turn.is_some()
    }

    /// Every call begins here, and holds what it gives until it ends.
    pub(crate) fn turn(&self) -> Turn<'_> {
        let turn = self.turn.as_ref()?;
        Some(turn.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does `work` with a session of its own. A call that comes after its
    /// deadline does nothing.
    pub(crate) fn with<T>(
        &self,
        ctx: &Context<'_>,
        work: impl FnOnce(&Session) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let session = self.session(ctx)?;
        let answer = work(&session);
        match &answer {
            Err(failed) if !in_order(failed.kind) => drop(session),
            _ => self.give_back(session),
        }
        answer
    }

    /// A session that is logged in, to give back.
    ///
    /// If the login or the token was lost, it is looked for here, once: a
    /// call finds a token that came back without anybody starting anything.
    pub(crate) fn session(&self, ctx: &Context<'_>) -> Result<Session, BackendError> {
        let mut state = self.state();
        in_time(ctx)?;
        while let Some(session) = state.idle.pop() {
            if logged_in(&session).is_ok() {
                return Ok(session);
            }
        }
        if let Some(why) = &state.refused {
            return Err(error(ErrorKind::Unavailable, why.clone()));
        }
        let opened = self.new_session(&mut state);
        if opened.is_err() {
            // Whatever the first session says of itself, the next call
            // starts by finding the token.
            state.anchor = None;
        }
        let session = opened?;
        // To find a token again takes its time.
        in_time(ctx)?;
        Ok(session)
    }

    /// Opens a session, finding the token again and logging in if needed.
    fn new_session(&self, state: &mut State) -> Result<Session, BackendError> {
        let there = |anchor: &Session| anchor.get_session_info().is_ok();
        if !state.anchor.as_ref().is_some_and(there) {
            state.anchor = None;
            // A library may give the number of a session that died to the
            // next one it opens. So every session that is kept elsewhere is
            // closed now, before one is opened: a piece of long data that
            // came later would go into the session of another client.
            (self.lost)();
            let serial = match self.known.by {
                KnownBy::Serial => Some(self.known.name.as_str()),
                KnownBy::Label => None,
            };
            let (slot, _) = find(&self.library.0, &self.label, serial)
                .map_err(|lost| error(ErrorKind::Unavailable, lost.detail))?;
            state.slot = slot;
            state.anchor = Some(self.library.0.open_rw_session(slot).map_err(read)?);
            log::warn!("the sessions of the token were lost, and it is there again");
        }
        let session = self.library.0.open_rw_session(state.slot).map_err(read)?;
        if logged_in(&session).is_err() {
            match self.login(&session, state.slot) {
                Ok(()) => log::warn!("the login of the token was lost, and is made again"),
                Err(NoLogin::Pin(why)) => {
                    log::error!("{why}. It is not tried again: change it, and start the server");
                    state.refused = Some(why.clone());
                    return Err(error(ErrorKind::Unavailable, why));
                }
                Err(NoLogin::Other(failed)) => return Err(failed),
            }
        }
        Ok(session)
    }

    /// Takes back a session with nothing half way in it.
    pub(crate) fn give_back(&self, session: Session) {
        let mut state = self.state();
        if state.idle.len() < self.settings.sessions as usize {
            state.idle.push(session);
        }
    }

    /// Logs in, once and for every session of the process.
    fn login(&self, session: &Session, slot: Slot) -> Result<(), NoLogin> {
        // The token is asked first: a PIN is not tried when it could be the
        // last time.
        let about = self.library.0.get_token_info(slot).map_err(read);
        let about = about.map_err(NoLogin::Other)?;
        for (is, why) in [
            (about.user_pin_locked(), "the token has locked its PIN"),
            (
                about.user_pin_final_try(),
                "the token locks its PIN with one more that is wrong, and the plugin does not \
                 risk it: log in with another tool",
            ),
            (
                about.protected_authentication_path(),
                "the token takes its PIN from a device of its own, which nobody is at",
            ),
        ] {
            if is {
                return Err(NoLogin::Pin(why.to_owned()));
            }
        }
        // It is read each time, and is in memory only until it is used.
        let pin = self.settings.pin.read();
        let pin = pin.map_err(|why| NoLogin::Pin(format!("the file of the PIN: {why}")))?;
        if self.refused.has(&self.known.name, &pin) {
            let why = "the token refused this PIN before, and it is not tried again";
            return Err(NoLogin::Pin(why.to_owned()));
        }
        match session.login(UserType::User, Some(&AuthPin::from(pin.as_str()))) {
            Ok(()) | Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {
                // INTEROP 2026-12-26, no token in particular.
                // Change:   a search that finds nothing, after the login.
                // Reason:   a token may take a PIN the officer set for
                //           C_Login, and answer CKR_PIN_TOO_WEAK to every
                //           other function until its user changes it.
                // Standard: PKCS#11 2.40 has CKR_PIN_EXPIRED, of C_Login.
                let nothing = [Attribute::Label(b"kmipkit: no key has this label".to_vec())];
                match session.find_objects(&nothing) {
                    Err(Error::Pkcs11(RvError::PinTooWeak | RvError::PinExpired, _)) => {
                        return Err(NoLogin::Pin(
                            "the token wants its user to change the PIN before it is used: change \
                             it with another tool, and in the file"
                                .to_owned(),
                        ));
                    }
                    Err(failed) => return Err(NoLogin::Other(read(failed))),
                    Ok(_) => {}
                }
                *self.refused.lock() = None;
                Ok(())
            }
            Err(Error::Pkcs11(
                reason @ (RvError::PinIncorrect
                | RvError::PinInvalid
                | RvError::PinLenRange
                | RvError::PinExpired
                | RvError::PinLocked
                | RvError::PinTooWeak),
                _,
            )) => {
                *self.refused.lock() = Some((self.known.name.clone(), pin));
                Err(NoLogin::Pin(format!(
                    "the token refuses the PIN: CKR {reason:?}"
                )))
            }
            // The flag that says it is not looked at before: there are tokens
            // that have a PIN and do not set it. No PIN was wrong here.
            Err(Error::Pkcs11(RvError::UserPinNotInitialized, _)) => Err(NoLogin::Pin(
                "the token has no PIN of a user yet".to_owned(),
            )),
            Err(failed) => Err(NoLogin::Other(read(failed))),
        }
    }

    /// Asks for the token, and finds it again if it was lost.
    pub(crate) fn health(&self, ctx: &Context<'_>) -> Health {
        let found = self.with(ctx, |_| {
            let slot = self.slot();
            self.library.0.get_token_info(slot).map_err(read)
        });
        match found {
            Err(lost) => Health::Down(lost.detail),
            Ok(about) if about.user_pin_count_low() || about.user_pin_final_try() => {
                let why = "somebody has given the token a wrong PIN since the last right one";
                Health::Degraded(why.to_owned())
            }
            Ok(about) if about.error_state() => {
                Health::Degraded("the token says that it is in an error state".to_owned())
            }
            // The login that is there goes on. The next one will be refused.
            Ok(about) if about.user_pin_locked() => {
                Health::Degraded("the token has locked its PIN".to_owned())
            }
            Ok(_) => Health::Ok,
        }
    }
}

/// Whether a session goes on being good after this failure: the function
/// said no, and nothing went wrong. Any other closes it.
fn in_order(kind: ErrorKind) -> bool {
    !matches!(
        kind,
        ErrorKind::Unavailable | ErrorKind::OutcomeUnknown | ErrorKind::Internal
    )
}

/// After its deadline, a call does nothing.
pub(crate) fn in_time(ctx: &Context<'_>) -> Result<(), BackendError> {
    match ctx.remaining().is_zero() {
        true => Err(error(ErrorKind::Unavailable, "the deadline has passed")),
        false => Ok(()),
    }
}

/// Whether a session is logged in, for its keys to be seen and changed.
///
/// Without the login a token hides its private objects and gives no error:
/// every key would look destroyed.
pub(crate) fn logged_in(session: &Session) -> Result<(), BackendError> {
    match session.get_session_info().map_err(read)?.session_state() {
        SessionState::RwUser => Ok(()),
        _ => Err(error(
            ErrorKind::Unavailable,
            "the login of the token was lost",
        )),
    }
}

/// The slot of the one token with this label and, if it is said, this serial
/// number.
fn find(
    library: &Pkcs11,
    label: &str,
    serial: Option<&str>,
) -> Result<(Slot, TokenInfo), BackendError> {
    let mut found = Vec::new();
    for slot in library.get_slots_with_token().map_err(read)? {
        let about = match library.get_token_info(slot) {
            Ok(about) => about,
            // Taken out since, or not one that can be read: not ours.
            Err(Error::Pkcs11(
                RvError::TokenNotPresent | RvError::TokenNotRecognized | RvError::SlotIdInvalid,
                _,
            )) => continue,
            Err(failed) => return Err(read(failed)),
        };
        if about.token_initialized()
            && about.label() == label
            && serial.is_none_or(|serial| about.serial_number() == serial)
        {
            found.push((slot, about));
        }
    }
    match (found.len(), found.pop()) {
        (1, Some(one)) => Ok(one),
        // The administrator may have to put it in: a server that is starting
        // stops at either.
        (0, _) => Err(error(
            ErrorKind::Unavailable,
            "no slot has the token of \"token\", with the serial number of \"serial\" if it is said",
        )),
        _ => Err(wrong(
            "more than one token has the label of \"token\": say its \"serial\", unless they are \
             known by the label",
        )),
    }
}

/// A token has a number of sessions, and every program that uses it takes
/// from it.
fn enough_sessions(settings: &Settings, about: &TokenInfo) -> Result<(), BackendError> {
    let needed = u64::from(settings.sessions) + u64::from(settings.max_streams) + 1;
    // It says how many sessions it has in all, and how many that write: the
    // plugin's all write, and either number may be the one that is short.
    let limits = [about.max_session_count(), about.max_rw_session_count()];
    match limits.into_iter().filter_map(Option::<u64>::from).min() {
        Some(most) if most < needed => Err(wrong(format!(
            "\"sessions\" and \"max_streams\" need {needed} sessions of the token, and it has \
             {most}"
        ))),
        _ => Ok(()),
    }
}

/// The SHA-256 of the file of a library, as it is just before it is loaded.
pub(crate) fn fingerprint(path: &Path) -> Result<[u8; 32], BackendError> {
    let file = std::fs::read(path)
        .map_err(|failed| wrong(format!("the library cannot be read: {failed}")))?;
    Ok(openssl::sha::sha256(&file))
}
