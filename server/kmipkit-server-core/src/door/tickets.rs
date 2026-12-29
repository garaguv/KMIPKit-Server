//! The tickets of *Login* and *Logout* (KMIP 2.0, 2.1 and 3.0): what a client
//! gives in the place of its user name and its password
//! (`docs/decisions/0078-the-rest-of-the-baseline-server.md`).
//!
//! A ticket is a secret, and only its SHA-256 is kept, in the catalogue, where
//! every node finds it (decision 0083). It says who logged in, and nothing of
//! what they may do: that is looked at again in each request.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::Secret;
use kmipkit::protocol::credential::Ticket;
use kmipkit::protocol::operations::{LeaseTime, LoginRequest};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{ResultReason, TicketType};
use openssl::rand::rand_bytes;
use openssl::sha::sha256;

use super::passwords::PasswordHash;
use crate::store::KeptTicket;

/// Where the tickets of the clients of a tenant are kept: the catalogue. An
/// error is that it could not be asked.
pub trait TicketKeeper {
    /// [`keep_ticket`](crate::store::Transaction::keep_ticket).
    fn keep(
        &self,
        ticket: &KeptTicket,
        lasts: Duration,
        longest: Duration,
        most: u32,
    ) -> Result<bool, Refusal>;

    /// [`ticket`](crate::store::Transaction::ticket).
    fn find(&self, value: &[u8; 32]) -> Result<Option<(KeptTicket, bool)>, Refusal>;

    /// [`use_ticket`](crate::store::Transaction::use_ticket).
    fn take(&self, value: &[u8; 32]) -> Result<bool, Refusal>;

    /// [`end_ticket`](crate::store::Transaction::end_ticket).
    fn end(&self, value: &[u8; 32], longest: Duration) -> Result<bool, Refusal>;
}

/// Whom a ticket stands for: what they proved when they logged in, and have
/// to be still.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Holder {
    /// The SHA-256 of the certificate of the connection.
    pub certificate: [u8; 32],
    /// The user, and [`verifier`] of the password it had if it has one. `None`
    /// for a client with no users.
    pub user: Option<(String, Option<[u8; 32]>)>,
}

/// What a ticket keeps of the password of its user, to know that it is the
/// same still: the SHA-256 of what the server keeps to check it, which has a
/// salt of its own. Never of the password.
pub(crate) fn verifier(password: &PasswordHash) -> [u8; 32] {
    sha256(password.text().as_bytes())
}

/// Why a ticket is not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Not {
    /// It was never given to this client on this certificate, or so long ago
    /// that it is forgotten: whoever sends it may be guessing.
    Unknown,
    /// It is over: its time came, or somebody logged out.
    Over,
    /// Its *Request Count* was used.
    Spent,
    /// Nobody knows: the catalogue could not be asked.
    Away(String),
}

impl Not {
    /// What the client is told.
    pub(super) fn refusal(self) -> Refusal {
        match self {
            Not::Unknown | Not::Over => Refusal::new(
                ResultReason::InvalidTicket,
                "the ticket is not good, or it has to wait after too many that were not",
            ),
            Not::Spent => Refusal::new(
                ResultReason::UsageLimitExceeded,
                "the ticket was for fewer requests",
            ),
            Not::Away(why) => Refusal::new(ResultReason::GeneralFailure, why),
        }
    }
}

/// What the configuration says of the tickets.
pub(crate) struct Tickets {
    /// The longest one lasts.
    longest: Duration,
    /// How many of one user of one client are good at once.
    most: usize,
}

impl Tickets {
    pub(crate) fn new(longest: Duration, most: usize) -> Tickets {
        Tickets { longest, most }
    }

    /// *Login*: a new ticket of `holder`.
    pub(super) fn give(
        &self,
        keeper: &dyn TicketKeeper,
        client: &str,
        holder: &Holder,
        asked: &LoginRequest,
    ) -> Result<Ticket, Refusal> {
        let field = |why: &str| Refusal::new(ResultReason::InvalidField, why);
        if asked.usage_limits.is_some() {
            let why = "this server does not limit how much a ticket is used by Usage Limits";
            return Err(Refusal::new(ResultReason::FeatureNotSupported, why));
        }
        // The answer has nowhere to say that the ticket lasts less than what
        // was asked, so it is refused.
        let lasts = match asked.lease_time {
            None | Some(LeaseTime::Interval(0)) => self.longest,
            Some(LeaseTime::Interval(seconds)) => Duration::from_secs(seconds.into()),
            Some(LeaseTime::DateTime(end)) => {
                let since = SystemTime::now().duration_since(UNIX_EPOCH);
                let end = u64::try_from(end).ok().map(Duration::from_secs);
                let left = end
                    .zip(since.ok())
                    .and_then(|(end, now)| end.checked_sub(now));
                left.filter(|left| !left.is_zero())
                    .ok_or_else(|| field("the Lease Time is over already"))?
            }
            Some(_) => return Err(field("unknown Lease Time")),
        };
        if lasts > self.longest {
            let longest = self.longest.as_secs();
            return Err(field(&format!("a ticket lasts {longest} seconds at most")));
        }
        let left = asked.request_count.map(|count| {
            let count = u32::try_from(count).ok().filter(|count| *count > 0);
            count.ok_or_else(|| field("a Request Count is one or more"))
        });
        let left = left.transpose()?;
        let mut value = vec![0; 32];
        rand_bytes(&mut value).map_err(|error| {
            log::error!("a ticket: {error}");
            Refusal::new(ResultReason::GeneralFailure, "the server failed")
        })?;
        let value = Secret::new(value);

        let (user, verifier) = holder.user.clone().unzip();
        let ticket = KeptTicket {
            value: sha256(&value),
            client: client.to_owned(),
            certificate: holder.certificate,
            user,
            verifier: verifier.flatten(),
            uses_left: left,
        };
        let most = u32::try_from(self.most).unwrap_or(u32::MAX);
        if !keeper.keep(&ticket, lasts, self.longest, most)? {
            let why = "this user has too many tickets: a Logout ends one";
            return Err(Refusal::new(ResultReason::ServerLimitExceeded, why));
        }
        Ok(Ticket {
            ticket_type: TicketType::Login.into(),
            ticket_value: value,
        })
    }

    /// Whom a ticket of this client stands for, on a connection with this
    /// certificate. It is not used yet: [`take`](Good::take).
    pub(super) fn good<'a>(
        &self,
        keeper: &'a dyn TicketKeeper,
        client: &str,
        certificate: &[u8; 32],
        ticket: &Ticket,
    ) -> Result<Good<'a>, Not> {
        let found = keeper.find(&sha256(&ticket.ticket_value)).map_err(away)?;
        let (kept, over) = found.ok_or(Not::Unknown)?;
        if kept.client != client
            || kept.certificate != *certificate
            || ticket.ticket_type != TicketType::Login
        {
            return Err(Not::Unknown);
        }
        match over {
            true => Err(Not::Over),
            false => Ok(Good { keeper, kept }),
        }
    }

    /// *Logout*: ends it, and no other of the same user.
    pub(super) fn end(
        &self,
        keeper: &dyn TicketKeeper,
        client: &str,
        certificate: &[u8; 32],
        ticket: &Ticket,
    ) -> Result<(), Not> {
        let good = self.good(keeper, client, certificate, ticket)?;
        let ended = keeper.end(&good.kept.value, self.longest).map_err(away)?;
        ended.then_some(()).ok_or(Not::Over)
    }
}

fn away(refusal: Refusal) -> Not {
    Not::Away(refusal.message.to_string())
}

/// A ticket whose time has not come.
pub(super) struct Good<'a> {
    keeper: &'a dyn TicketKeeper,
    kept: KeptTicket,
}

impl Good<'_> {
    pub(super) fn holder(&self) -> Holder {
        let user = self.kept.user.clone();
        Holder {
            certificate: self.kept.certificate,
            user: user.map(|user| (user, self.kept.verifier)),
        }
    }

    /// Uses it for one request. If it has a limit it is counted here and at
    /// once: two that come together, to any node, never have the last one both.
    pub(super) fn take(&self) -> Result<(), Not> {
        match self.kept.uses_left {
            None => Ok(()),
            Some(0) => Err(Not::Spent),
            Some(_) => match self.keeper.take(&self.kept.value).map_err(away)? {
                true => Ok(()),
                // Another request had the last one, or ended it.
                false => match self.keeper.find(&self.kept.value).map_err(away)? {
                    Some((_, false)) => Err(Not::Spent),
                    _ => Err(Not::Over),
                },
            },
        }
    }
}

/// Tickets with no catalogue, and with a clock that is moved. What the
/// catalogue does with them is tried in the battery of the store.
#[cfg(test)]
#[derive(Default)]
pub(super) struct InMemory {
    now: std::sync::Mutex<Duration>,
    /// Each with when it is over.
    all: std::sync::Mutex<Vec<(KeptTicket, Duration)>>,
}

#[cfg(test)]
impl InMemory {
    pub(super) fn later(&self, by: Duration) {
        *super::locked(&self.now) += by;
    }
}

#[cfg(test)]
impl TicketKeeper for &InMemory {
    fn keep(
        &self,
        new: &KeptTicket,
        lasts: Duration,
        _: Duration,
        _: u32,
    ) -> Result<bool, Refusal> {
        let until = *super::locked(&self.now) + lasts;
        super::locked(&self.all).push((new.clone(), until));
        Ok(true)
    }

    fn find(&self, value: &[u8; 32]) -> Result<Option<(KeptTicket, bool)>, Refusal> {
        let now = *super::locked(&self.now);
        let all = super::locked(&self.all);
        let found = all.iter().find(|(ticket, _)| ticket.value == *value);
        Ok(found.map(|(ticket, until)| (ticket.clone(), *until <= now)))
    }

    fn take(&self, value: &[u8; 32]) -> Result<bool, Refusal> {
        let mut all = super::locked(&self.all);
        let found = all.iter_mut().find(|(ticket, _)| ticket.value == *value);
        let left = found.and_then(|(ticket, _)| ticket.uses_left.as_mut());
        let left = left.filter(|left| **left > 0);
        Ok(left.map(|left| *left -= 1).is_some())
    }

    fn end(&self, value: &[u8; 32], _: Duration) -> Result<bool, Refusal> {
        let now = *super::locked(&self.now);
        let mut all = super::locked(&self.all);
        let found = all.iter_mut().find(|(ticket, _)| ticket.value == *value);
        Ok(found.map(|(_, until)| *until = now).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);
    const CERTIFICATE: [u8; 32] = [7; 32];

    fn holder(name: &str) -> Holder {
        Holder {
            certificate: CERTIFICATE,
            user: Some((name.to_owned(), None)),
        }
    }

    fn asked(lease_time: Option<LeaseTime>, request_count: Option<i32>) -> LoginRequest {
        LoginRequest {
            lease_time,
            request_count,
            usage_limits: None,
        }
    }

    #[test]
    fn a_ticket_is_of_its_client_and_its_certificate_until_its_time_comes() {
        let (tickets, kept) = (Tickets::new(HOUR, 4), &InMemory::default());
        let give = |asked: &LoginRequest| tickets.give(&kept, "lab", &holder("ana"), asked);
        let ticket = give(&asked(Some(LeaseTime::Interval(60)), None)).unwrap();
        let other = give(&asked(None, None)).unwrap();
        assert!(ticket.ticket_value != other.ticket_value);
        let of =
            |client, certificate, ticket| tickets.good(&kept, client, certificate, ticket).err();
        assert_eq!(of("another", &CERTIFICATE, &ticket), Some(Not::Unknown));
        assert_eq!(of("lab", &[8; 32], &ticket), Some(Not::Unknown));
        let mut wrong = ticket.clone();
        wrong.ticket_value = Secret::new(vec![0; 32]);
        assert_eq!(of("lab", &CERTIFICATE, &wrong), Some(Not::Unknown));
        // Nobody else ends it.
        let end = |client, ticket| tickets.end(&kept, client, &CERTIFICATE, ticket);
        assert_eq!(end("another", &ticket), Err(Not::Unknown));
        kept.later(Duration::from_secs(59));
        assert_eq!(of("lab", &CERTIFICATE, &ticket), None);
        kept.later(Duration::from_secs(1));
        assert_eq!(of("lab", &CERTIFICATE, &ticket), Some(Not::Over));
        // One that is over says nothing of the other.
        let third = give(&asked(None, None)).unwrap();
        assert_eq!(end("lab", &third), Ok(()));
        assert_eq!(end("lab", &third), Err(Not::Over));
        kept.later(Duration::from_secs(3539));
        assert_eq!(of("lab", &CERTIFICATE, &other), None);
        kept.later(Duration::from_secs(1));
        assert_eq!(of("lab", &CERTIFICATE, &other), Some(Not::Over));
    }

    #[test]
    fn what_a_ticket_cannot_be_is_refused() {
        let (tickets, kept) = (Tickets::new(HOUR, 4), &InMemory::default());
        let give = |asked: &LoginRequest| {
            let given = tickets.give(&kept, "lab", &holder("ana"), asked);
            given.map(drop).map_err(|refusal| refusal.reason)
        };
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let epoch = since.as_secs() as i64;
        let dates = [epoch - 1, epoch + 4000, -1, i64::MIN, i64::MAX];
        let mut wrong: Vec<_> = dates
            .map(|date| asked(Some(LeaseTime::DateTime(date)), None))
            .to_vec();
        wrong.push(asked(Some(LeaseTime::Interval(3601)), None));
        wrong.extend([0, -1, i32::MIN].map(|count| asked(None, Some(count))));
        for wrong in &wrong {
            assert_eq!(give(wrong), Err(ResultReason::InvalidField), "{wrong:?}");
        }
        give(&asked(Some(LeaseTime::DateTime(epoch + 60)), None)).unwrap();
    }

    /// What is kept says neither the ticket nor the password, nor what the
    /// server checks the password with.
    #[test]
    fn what_is_kept_of_a_ticket_is_no_secret() {
        let (tickets, kept) = (Tickets::new(HOUR, 4), &InMemory::default());
        let password = PasswordHash::with("the password of ana", 1).unwrap();
        let mut ana = holder("ana");
        ana.user = Some(("ana".to_owned(), Some(verifier(&password))));
        let ticket = tickets.give(&kept, "lab", &ana, &asked(None, Some(1)));
        let (one, _) = super::super::locked(&kept.all)[0].clone();
        assert_eq!(one.value, sha256(&ticket.unwrap().ticket_value));
        let verifier = one.verifier.unwrap();
        assert_ne!(verifier, sha256(b"the password of ana"));
        assert!(
            !password
                .text()
                .contains(&openssl::base64::encode_block(&verifier)[..40])
        );
    }
}
