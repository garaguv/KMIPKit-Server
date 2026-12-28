//! The passwords of the users of KMIP: how one is kept, how the one that
//! arrives is checked, and how long whoever guesses waits
//! (`docs/decisions/0062-the-identity-of-the-clients.md`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kmipkit::Secret;
use openssl::base64;
use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::pkcs5::pbkdf2_hmac;
use openssl::rand::rand_bytes;
use openssl::sha::Sha256;

use super::clients::UNKNOWN_USER;
use super::locked;
use super::tickets::Not;

/// What a hash is made with, and the least one is read with: what OWASP
/// asks of PBKDF2 with HMAC-SHA-256.
const ITERATIONS: u32 = 600_000;
/// The most one is read with: each check of it takes some seconds.
const MOST_ITERATIONS: u32 = 10_000_000;
/// NIST SP 800-132, section 5.1: a salt of 128 bits at least.
const SALT_BYTES: usize = 16;
/// NIST SP 800-63B: the shortest password a person may choose.
const SHORTEST: usize = 8;
const SCHEME: &str = "pbkdf2-sha256";

/// A password as the configuration keeps it: PBKDF2 with HMAC-SHA-256
/// (NIST SP 800-132), a salt of its own, and its cost.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash {
    iterations: u32,
    salt: Vec<u8>,
    key: [u8; 32],
}

impl PasswordHash {
    /// The hash of a new password, with a random salt.
    pub fn of(password: &str) -> Result<PasswordHash, String> {
        if password.chars().count() < SHORTEST {
            return Err(format!("a password has {SHORTEST} characters at least"));
        }
        PasswordHash::with(password, ITERATIONS)
    }

    pub(super) fn with(password: &str, iterations: u32) -> Result<PasswordHash, String> {
        let mut salt = vec![0; SALT_BYTES];
        rand_bytes(&mut salt).map_err(|error| error.to_string())?;
        let key = derived(password, &salt, iterations)?;
        Ok(PasswordHash {
            iterations,
            salt,
            key,
        })
    }

    /// Reads what [`text`](PasswordHash::text) writes.
    pub fn parse(text: &str) -> Result<PasswordHash, String> {
        let wrong = || {
            "it is not a hash made by the command `hash-password`, and a password is never \
             written here"
                .to_owned()
        };
        let parts: Vec<&str> = text.split('$').collect();
        let ["", SCHEME, cost, salt, key] = parts[..] else {
            return Err(wrong());
        };
        let iterations = cost.strip_prefix("i=").and_then(|cost| cost.parse().ok());
        let iterations: u32 = iterations.ok_or_else(wrong)?;
        if !(ITERATIONS..=MOST_ITERATIONS).contains(&iterations) {
            return Err(format!(
                "its cost must be from {ITERATIONS} to {MOST_ITERATIONS} iterations"
            ));
        }
        let bytes = |text: &str| {
            let padding = "=".repeat(text.len().wrapping_neg() % 4);
            base64::decode_block(&format!("{text}{padding}")).map_err(|_| wrong())
        };
        let (salt, key) = (bytes(salt)?, bytes(key)?);
        let key = key.try_into().map_err(|_| wrong())?;
        if salt.len() < SALT_BYTES {
            return Err(wrong());
        }
        Ok(PasswordHash {
            iterations,
            salt,
            key,
        })
    }

    /// The text of the configuration file:
    /// `$pbkdf2-sha256$i=<iterations>$<salt>$<hash>`, the last two in Base64
    /// with no padding.
    pub fn text(&self) -> String {
        let text = |bytes: &[u8]| base64::encode_block(bytes).trim_end_matches('=').to_owned();
        let (salt, key) = (text(&self.salt), text(&self.key));
        format!("${SCHEME}$i={}${salt}${key}", self.iterations)
    }
}

fn derived(password: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
    #[cfg(test)]
    tests::works(password, iterations);
    let mut key = [0; 32];
    let (password, iterations) = (password.as_bytes(), iterations as usize);
    pbkdf2_hmac(
        password,
        salt,
        iterations,
        MessageDigest::sha256(),
        &mut key,
    )
    .map_err(|error| error.to_string())?;
    Ok(key)
}

/// A user of a client, and its password.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct User {
    pub(super) name: String,
    pub(super) password: PasswordHash,
}

/// What a connection keeps of the user and the password it proved, so that
/// its next request does not pay for them again. It is of no use outside
/// this process, and of none once the password in the file is another.
#[derive(Default)]
pub(crate) struct Proven(Option<[u8; 32]>);

/// Failures in a row, and until when nothing more is checked.
struct Failures {
    count: u32,
    last: Instant,
    until: Instant,
}

/// How long the failures of a user from an address are remembered.
const REMEMBERED: Duration = Duration::from_secs(24 * 60 * 60);
/// How many users and addresses are remembered at once.
const MOST_REMEMBERED: usize = 10_000;

/// What checks passwords, and makes who fails wait.
pub(crate) struct Guard {
    /// Failures in a row that are answered with no wait.
    free: u32,
    /// The longest wait.
    longest: Duration,
    /// By the SHA-256 of the client, the user and the address: of one size,
    /// however long the name a client sends is.
    failures: Mutex<HashMap<[u8; 32], Failures>>,
    /// One check at a time of the same user and address, or as many guesses as
    /// there are connections would be made before the first one counted.
    turns: [Mutex<()>; 64],
    /// What makes a [`Proven`] be of this process.
    secret: Secret<Vec<u8>>,
    /// The time, which a test moves.
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
}

impl Guard {
    pub(crate) fn new(free: u32, longest: Duration) -> Result<Guard, String> {
        let mut secret = vec![0; 32];
        rand_bytes(&mut secret).map_err(|error| error.to_string())?;
        Ok(Guard {
            free,
            longest,
            failures: Mutex::default(),
            turns: [const { Mutex::new(()) }; 64],
            secret: Secret::new(secret),
            clock: Box::new(Instant::now),
        })
    }

    #[cfg(test)]
    pub(super) fn with_clock(
        mut self,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// Whether `password` is that of the user `name` among `users`, which
    /// are those of `client`. A name that is not there costs the same as a
    /// password that is wrong, however long it is, and waits the same: nothing
    /// here is done for a user that is there and not for one that is not.
    pub(super) fn check(
        &self,
        client: &str,
        users: &[User],
        from: Option<IpAddr>,
        (name, password): (&str, &str),
        proven: &mut Proven,
    ) -> bool {
        let user = users.iter().find(|user| user.name == name);
        let proof = || self.proof(user.map_or(&[0; 32], |user| &user.password.key), password);
        // Before the wait only what a connection proved already is looked at.
        if let Some(proven) = &proven.0
            && memcmp::eq(&proof(), proven)
            && user.is_some()
        {
            return true;
        }
        proven.0 = None;

        let key = key(client, name, from);
        let _turn = locked(&self.turns[usize::from(key[0]) % self.turns.len()]);
        if self.waits(&key) {
            log::debug!("{client:?}: a password was not looked at: its user has to wait");
            return false;
        }
        // As much work whoever is asked about: that of the dearest hash. It is
        // always two derivations, because each begins with the whole password:
        // the one of the user, and what is left to the dearest with one more.
        let cost = |user: &User| user.password.iterations;
        let dearest = users.iter().map(cost).max().unwrap_or(ITERATIONS);
        let nobody = &[0; SALT_BYTES][..];
        let (salt, own) = user.map_or((nobody, dearest), |user| (&*user.password.salt, cost(user)));
        let made = derived(password, salt, own);
        let _ = std::hint::black_box(derived(password, nobody, dearest - own + 1));
        let right = user.is_some_and(|user| {
            made.as_ref()
                .is_ok_and(|key| memcmp::eq(key, &user.password.key))
        });
        if right {
            locked(&self.failures).remove(&key);
            proven.0 = Some(proof());
        } else {
            // Never the name that was sent: it may be a password.
            let user = user.map_or(UNKNOWN_USER, |user| &user.name);
            let from =
                from.map_or_else(|| "an unknown address".to_owned(), |from| from.to_string());
            log::warn!("{from}: {client:?}: a wrong password of the user {user:?}");
            self.failed(key);
        }
        right
    }

    /// What `look` finds of a ticket a client brings, which waits as a
    /// password does after too many that were never given.
    pub(super) fn ticket<T>(
        &self,
        client: &str,
        from: Option<IpAddr>,
        look: impl FnOnce() -> Result<T, Not>,
    ) -> Result<T, Not> {
        let key = tickets_key(client, from);
        if self.waits(&key) {
            log::debug!("{client:?}: a ticket was not looked at: its client has to wait");
            return Err(Not::Unknown);
        }
        let found = look();
        match &found {
            Err(Not::Unknown) => {
                log::warn!("{client:?}: a ticket that was not given to it");
                self.failed(key);
            }
            // One that is over is no guess, nor is a catalogue that is away.
            Err(_) => {}
            Ok(_) => _ = locked(&self.failures).remove(&key),
        }
        found
    }

    /// Somebody logged in, with what a login asks for: the tickets that
    /// failed before were those of a server that stopped, and the new one
    /// does not wait for them.
    pub(super) fn logged_in(&self, client: &str, from: Option<IpAddr>) {
        locked(&self.failures).remove(&tickets_key(client, from));
    }

    /// How long this user has to wait at this address before a password is
    /// looked at, if it has to. One that is not there waits as one that is.
    pub(super) fn wait(&self, client: &str, user: &str, from: Option<IpAddr>) -> Option<Duration> {
        self.left(&key(client, user, from))
    }

    fn waits(&self, key: &[u8; 32]) -> bool {
        self.left(key).is_some()
    }

    fn left(&self, key: &[u8; 32]) -> Option<Duration> {
        let now = (self.clock)();
        let all = locked(&self.failures);
        let left = all.get(key)?.until.saturating_duration_since(now);
        (!left.is_zero()).then_some(left)
    }

    /// `key`: that of the hash of the user.
    fn proof(&self, key: &[u8; 32], password: &str) -> [u8; 32] {
        #[cfg(test)]
        tests::works(password, 0);
        let mut proof = Sha256::new();
        proof.update(&self.secret);
        proof.update(key);
        proof.update(password.as_bytes());
        proof.finish()
    }

    /// Counts a failure: from the one after the free ones on, a wait of a
    /// second that doubles with each.
    fn failed(&self, key: [u8; 32]) {
        let now = (self.clock)();
        let mut all = locked(&self.failures);
        let old = |failures: &Failures| now.saturating_duration_since(failures.last) > REMEMBERED;
        if all.len() >= MOST_REMEMBERED && !all.contains_key(&key) {
            all.retain(|_, failures| !old(failures));
            // Whoever makes up names to be forgotten loses those names, which
            // failed once, and not the user it was guessing.
            let least = all.iter().min_by_key(|(_, f)| (f.count, f.last));
            if let Some(least) = least.map(|(key, _)| *key)
                && all.len() >= MOST_REMEMBERED
            {
                all.remove(&least);
            }
        }
        let failures = all.entry(key).or_insert(Failures {
            count: 0,
            last: now,
            until: now,
        });
        if old(failures) {
            failures.count = 0;
        }
        failures.count = failures.count.saturating_add(1);
        failures.last = now;
        if let Some(doubled) = failures.count.checked_sub(self.free + 1) {
            let wait = Duration::from_secs(1 << doubled.min(32));
            failures.until = now + wait.min(self.longest);
        }
    }
}

fn key(client: &str, user: &str, from: Option<IpAddr>) -> [u8; 32] {
    let mut key = Sha256::new();
    for part in [client, user] {
        key.update(&(part.len() as u64).to_be_bytes());
        key.update(part.as_bytes());
    }
    key.update(
        from.map_or_else(String::new, |from| from.to_string())
            .as_bytes(),
    );
    key.finish()
}

/// The failures of the tickets of a client. No client has an empty name, so
/// this is of no user.
fn tickets_key(client: &str, from: Option<IpAddr>) -> [u8; 32] {
    key("", client, from)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::Arc;

    use super::*;

    thread_local! {
        /// Each time this thread went through a whole password: its bytes, and with
        /// how many iterations, none for a proof.
        static WORK: RefCell<Vec<(usize, u32)>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn works(password: &str, iterations: u32) {
        WORK.with_borrow_mut(|work| work.push((password.len(), iterations)));
    }

    /// A guard with a clock that is moved, and the users `ana` and `bo`.
    fn guard(free: u32, longest: u64) -> (Guard, Arc<Mutex<Instant>>, Vec<User>) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let clock = Arc::clone(&now);
        let guard = Guard::new(free, Duration::from_secs(longest)).unwrap();
        let guard = guard.with_clock(move || *locked(&clock));
        let user = |name: &str, iterations| User {
            name: name.to_owned(),
            password: PasswordHash::with(&format!("the password of {name}"), iterations).unwrap(),
        };
        (guard, now, vec![user("ana", 2), user("bo", 3)])
    }

    #[test]
    fn a_hash_is_written_and_read_and_a_password_is_not_one() {
        let hash = PasswordHash::of("correct horse").unwrap();
        let text = hash.text();
        assert!(text.starts_with("$pbkdf2-sha256$i=600000$"), "{text}");
        assert!(PasswordHash::parse(&text) == Ok(hash.clone()));
        // A salt of its own.
        assert!(PasswordHash::of("correct horse").unwrap() != hash);
        assert!(PasswordHash::of("1234567").is_err());
        let cheap = text.replace("600000", "599999");
        let endless = text.replace("600000", "4294967295");
        let short = text.rsplit_once('$').unwrap().0;
        for wrong in ["", "correct horse", &cheap, &endless, short, &text[1..]] {
            let Err(error) = PasswordHash::parse(wrong) else {
                panic!("{wrong} was read");
            };
            assert!(wrong.is_empty() || !error.contains(wrong), "{error}");
        }
    }

    /// The vector of RFC 7914, section 11, for PBKDF2 with HMAC-SHA-256.
    #[test]
    fn the_derivation_is_that_of_the_standard() {
        let key = derived("passwd", b"salt", 1).unwrap();
        assert_eq!(key[..8], [0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f]);
    }

    #[test]
    fn the_wait_grows_ends_and_is_of_one_user_from_one_address() {
        let (guard, now, users) = guard(2, 5);
        let (here, there) = ("192.0.2.1".parse().ok(), "192.0.2.2".parse().ok());
        let ask = |name: &str, password: &str, from| {
            guard.check(
                "app",
                &users,
                from,
                (name, password),
                &mut Proven::default(),
            )
        };
        let right = "the password of ana";
        let pass = |seconds| *locked(&now) += Duration::from_secs(seconds);
        for _ in 0..3 {
            assert!(!ask("ana", "wrong", here));
        }
        // The third brought a wait: the right password is not looked at.
        assert!(!ask("ana", right, here));
        assert!(ask("ana", right, there));
        assert!(ask("bo", "the password of bo", here));
        // 1 second, 2, 4, and never more than the longest.
        for wait in [1, 2, 4, 5, 5] {
            pass(wait - 1);
            assert!(!ask("ana", right, here), "{wait}");
            pass(1);
            assert!(!ask("ana", "wrong", here));
        }
        pass(5);
        assert!(ask("ana", right, here));
        // And it starts again from nothing.
        assert!(!ask("ana", "wrong", here));
        assert!(ask("ana", right, here));
        // A name that is not there waits like one that is.
        for _ in 0..3 {
            assert!(!ask("nobody", "wrong", here));
        }
        let waits = |name| {
            let all = locked(&guard.failures);
            all[&key("app", name, here)].until > *locked(&now)
        };
        assert!(waits("nobody"));
    }

    #[test]
    fn what_is_remembered_has_a_limit_and_who_is_guessed_stays() {
        let (guard, now, _) = guard(2, 5);
        let guessed = key("app", "ana", None);
        for _ in 0..4 {
            guard.failed(guessed);
        }
        for number in 0..MOST_REMEMBERED + 10 {
            *locked(&now) += Duration::from_millis(1);
            guard.failed(key("app", &format!("made up {number}"), None));
        }
        assert_eq!(locked(&guard.failures).len(), MOST_REMEMBERED);
        assert_eq!(locked(&guard.failures)[&guessed].count, 4);
        // A day later they are all forgotten.
        *locked(&now) += REMEMBERED + Duration::from_secs(1);
        guard.failed(key("app", "another", None));
        assert_eq!(locked(&guard.failures).len(), 1);
    }

    #[test]
    fn a_connection_that_proved_its_password_does_not_pay_twice() {
        let (guard, _, mut users) = guard(0, 60);
        let mut proven = Proven::default();
        let right = ("ana", "the password of ana");
        assert!(guard.check("app", &users, None, right, &mut proven));
        // Another connection fails, and the user has to wait: not this one.
        assert!(!guard.check(
            "app",
            &users,
            None,
            ("ana", "wrong"),
            &mut Proven::default()
        ));
        assert!(!guard.check("app", &users, None, right, &mut Proven::default()));
        assert!(guard.check("app", &users, None, right, &mut proven));
        // It is of that user, and of the password as it was then.
        assert!(!guard.check("app", &users, None, ("bo", right.1), &mut proven));
        assert!(proven.0.is_none());
        guard.failures.lock().unwrap().clear();
        assert!(guard.check("app", &users, None, right, &mut proven));
        users[0].password = PasswordHash::with("a new password", 2).unwrap();
        assert!(!guard.check("app", &users, None, right, &mut proven));
    }

    /// The work, and not the time: the bytes of passwords that are gone through,
    /// and the iterations in all.
    #[test]
    fn a_user_that_is_not_there_is_as_much_work_as_one_that_is() {
        // `ana` has a hash that is cheaper than that of `bo`.
        let (guard, _, users) = guard(1, 60);
        let work = |name: &str, proven: &mut Proven| {
            WORK.take();
            assert!(!guard.check("app", &users, None, (name, "ten bytes."), proven));
            let work = WORK.take().into_iter();
            work.fold((0, 0), |all, one| (all.0 + one.0, all.1 + one.1))
        };
        let proven = || {
            let mut proven = Proven::default();
            let right = ("bo", "the password of bo");
            assert!(guard.check("app", &users, None, right, &mut proven));
            proven
        };
        let names = ["ana", "bo", "nobody"];
        for name in names {
            assert_eq!(work(name, &mut Proven::default()), (20, 4), "{name}");
        }
        // A connection that proved one, and asks as another.
        locked(&guard.failures).clear();
        for name in names {
            assert_eq!(work(name, &mut proven()), (30, 4), "{name}");
        }
        // And with a wait nothing is looked at, but what was proved.
        let mut before = names.map(|_| proven());
        for name in names {
            guard.failed(key("app", name, None));
            guard.failed(key("app", name, None));
            assert_eq!(work(name, &mut Proven::default()), (0, 0), "{name}");
        }
        for (name, before) in names.into_iter().zip(&mut before) {
            assert_eq!(work(name, before), (10, 0), "{name}");
        }
    }

    /// Together they get no more guesses than one after another.
    #[test]
    fn guesses_at_once_are_counted_one_by_one() {
        let (guard, _, mut users) = guard(2, 3600);
        // Long enough for them to be at it together, were they let.
        users[0].password = PasswordHash::with("the password of ana", 100_000).unwrap();
        let start = std::sync::Barrier::new(16);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(|| {
                    start.wait();
                    let wrong = ("ana", "wrong");
                    guard.check("app", &users, None, wrong, &mut Proven::default())
                });
            }
        });
        let count = locked(&guard.failures)[&key("app", "ana", None)].count;
        assert_eq!(count, 3);
    }
}
