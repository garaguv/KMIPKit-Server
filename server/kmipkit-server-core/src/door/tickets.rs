//! The tickets of *Login* and *Logout* (KMIP 2.0, 2.1 and 3.0): what a client
//! gives in the place of its user name and its password
//! (`docs/decisions/0078-the-rest-of-the-baseline-server.md`).
//!
//! A ticket is a secret, and only its SHA-256 is here, in the memory of this
//! process and nowhere else. It says who logged in, and nothing of what they
//! may do: that is looked at again in each request.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kmipkit::Secret;
use kmipkit::protocol::credential::Ticket;
use kmipkit::protocol::operations::{LeaseTime, LoginRequest};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{ResultReason, TicketType};
use openssl::memcmp;
use openssl::rand::rand_bytes;
use openssl::sha::sha256;

use super::locked;
use super::passwords::PasswordHash;

/// Whom a ticket stands for: what they proved when they logged in, and have
/// to be still.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Holder {
    /// The SHA-256 of the certificate of the connection.
    pub certificate: [u8; 32],
    /// The user, and the password it had if it has one. `None` for a client
    /// with no users.
    pub user: Option<(String, Option<PasswordHash>)>,
}

/// One ticket that was given.
struct Given {
    /// The SHA-256 of its value.
    value: [u8; 32],
    holder: Holder,
    until: Instant,
    /// How many requests it is still good for, if there is a limit.
    left: Option<u32>,
}

impl Given {
    fn is_over(&self, now: Instant) -> bool {
        self.until <= now || self.left == Some(0)
    }
}

/// Why a ticket is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Not {
    /// It was never given to this client on this certificate, or so long ago
    /// that it is forgotten: whoever sends it may be guessing.
    Unknown,
    /// It is over: its time came, or somebody logged out.
    Over,
    /// Its *Request Count* was used.
    Spent,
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
        }
    }
}

/// The tickets this server has given.
//
// shortcut: they are in the memory of one process, so a ticket is of no use
// after a restart nor in another node; the catalogue keeps them when several
// nodes attend the same clients (piece 42 of the design).
pub(crate) struct Tickets {
    /// The longest one lasts.
    longest: Duration,
    /// How many of one user of one client are good at once.
    most: usize,
    /// By the name of the client.
    all: Mutex<HashMap<String, Vec<Given>>>,
}

impl Tickets {
    pub(crate) fn new(longest: Duration, most: usize) -> Tickets {
        Tickets {
            longest,
            most,
            all: Mutex::default(),
        }
    }

    /// *Login*: a new ticket of `holder`.
    pub(super) fn give(
        &self,
        client: &str,
        holder: &Holder,
        asked: &LoginRequest,
        now: Instant,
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

        let mut all = locked(&self.all);
        let tickets = all.entry(client.to_owned()).or_default();
        // One that is over is remembered for as long as it could have lasted,
        // so that whoever still sends it is not taken for one that guesses.
        tickets.retain(|given| given.until + self.longest > now);
        let same = |given: &Given| {
            let name = |holder: &Holder| holder.user.as_ref().map(|user| user.0.clone());
            name(&given.holder) == name(holder)
        };
        let good = tickets
            .iter()
            .filter(|given| same(given) && !given.is_over(now));
        if good.count() >= self.most {
            let why = "this user has too many tickets: a Logout ends one";
            return Err(Refusal::new(ResultReason::ServerLimitExceeded, why));
        }
        if tickets.iter().filter(|given| same(given)).count() >= 2 * self.most {
            let oldest = tickets
                .iter()
                .position(|given| same(given) && given.is_over(now));
            oldest.map(|oldest| tickets.remove(oldest));
        }
        tickets.push(Given {
            value: sha256(&value),
            holder: holder.clone(),
            until: now + lasts,
            left,
        });
        Ok(Ticket {
            ticket_type: TicketType::Login.into(),
            ticket_value: value,
        })
    }

    /// Whom a ticket of this client stands for, on a connection with this
    /// certificate. It is not used yet: [`take`](Tickets::take).
    pub(super) fn holder(
        &self,
        client: &str,
        certificate: &[u8; 32],
        ticket: &Ticket,
        now: Instant,
    ) -> Result<Holder, Not> {
        self.with(client, certificate, ticket, now, |given| {
            given.holder.clone()
        })
    }

    /// Uses it for one request, which is counted here and at once: two that
    /// come together never have the last one both.
    pub(super) fn take(
        &self,
        client: &str,
        certificate: &[u8; 32],
        ticket: &Ticket,
        now: Instant,
    ) -> Result<(), Not> {
        self.with(client, certificate, ticket, now, |given| {
            match &mut given.left {
                Some(0) => return Err(Not::Spent),
                Some(left) => *left -= 1,
                None => {}
            }
            Ok(())
        })?
    }

    /// *Logout*: ends it, and no other of the same user.
    pub(super) fn end(
        &self,
        client: &str,
        certificate: &[u8; 32],
        ticket: &Ticket,
        now: Instant,
    ) -> Result<(), Not> {
        self.with(client, certificate, ticket, now, |given| given.until = now)
    }

    fn with<T>(
        &self,
        client: &str,
        certificate: &[u8; 32],
        ticket: &Ticket,
        now: Instant,
        act: impl FnOnce(&mut Given) -> T,
    ) -> Result<T, Not> {
        let value = sha256(&ticket.ticket_value);
        let mut all = locked(&self.all);
        let tickets = all.get_mut(client).into_iter().flatten();
        let mut found = None;
        // Every one is compared, in the same time.
        for given in tickets {
            let same = memcmp::eq(&given.value, &value);
            if same & memcmp::eq(&given.holder.certificate, certificate) {
                found = Some(given);
            }
        }
        match found {
            None => Err(Not::Unknown),
            Some(_) if ticket.ticket_type != TicketType::Login => Err(Not::Unknown),
            Some(given) if given.until <= now => Err(Not::Over),
            Some(given) => Ok(act(given)),
        }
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
        let (tickets, now) = (Tickets::new(HOUR, 4), Instant::now());
        let give = |asked: &LoginRequest| tickets.give("lab", &holder("ana"), asked, now);
        let ticket = give(&asked(Some(LeaseTime::Interval(60)), None)).unwrap();
        let other = give(&asked(None, None)).unwrap();
        assert!(ticket.ticket_value != other.ticket_value);
        let of = |client, certificate, ticket, seconds| {
            let then = now + Duration::from_secs(seconds);
            tickets.holder(client, certificate, ticket, then).err()
        };
        assert_eq!(of("lab", &CERTIFICATE, &ticket, 59), None);
        assert_eq!(of("lab", &CERTIFICATE, &ticket, 60), Some(Not::Over));
        assert_eq!(of("lab", &CERTIFICATE, &other, 3599), None);
        assert_eq!(of("lab", &CERTIFICATE, &other, 3600), Some(Not::Over));
        assert_eq!(of("another", &CERTIFICATE, &ticket, 0), Some(Not::Unknown));
        assert_eq!(of("lab", &[8; 32], &ticket, 0), Some(Not::Unknown));
        let mut wrong = ticket.clone();
        wrong.ticket_value = Secret::new(vec![0; 32]);
        assert_eq!(of("lab", &CERTIFICATE, &wrong, 0), Some(Not::Unknown));
        // One that ends says nothing of the other.
        tickets.end("lab", &CERTIFICATE, &ticket, now).unwrap();
        assert_eq!(of("lab", &CERTIFICATE, &ticket, 0), Some(Not::Over));
        assert_eq!(of("lab", &CERTIFICATE, &other, 0), None);
    }

    #[test]
    fn what_a_ticket_cannot_be_is_refused() {
        let (tickets, now) = (Tickets::new(HOUR, 4), Instant::now());
        let give = |asked: &LoginRequest| {
            let given = tickets.give("lab", &holder("ana"), asked, now);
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
        // No more than its most, until one is over.
        for _ in 0..3 {
            give(&asked(Some(LeaseTime::Interval(3600)), Some(1))).unwrap();
        }
        let full = Err(ResultReason::ServerLimitExceeded);
        assert_eq!(give(&asked(None, None)), full);
        let another = tickets.give("lab", &holder("bo"), &asked(None, None), now);
        tickets
            .end("lab", &CERTIFICATE, &another.unwrap(), now)
            .unwrap();
        assert_eq!(give(&asked(None, None)), full);
    }

    /// Whoever logs in and out for ever does not fill the memory.
    #[test]
    fn those_that_are_over_are_forgotten() {
        let (tickets, now) = (Tickets::new(HOUR, 4), Instant::now());
        for _ in 0..50 {
            let ticket = tickets.give("lab", &holder("ana"), &asked(None, None), now);
            let ticket = ticket.unwrap();
            tickets.end("lab", &CERTIFICATE, &ticket, now).unwrap();
        }
        assert!(locked(&tickets.all)["lab"].len() <= 8);
    }

    #[test]
    fn two_requests_at_once_never_have_the_last_one_both() {
        let (tickets, now) = (Tickets::new(HOUR, 4), Instant::now());
        let ticket = tickets.give("lab", &holder("ana"), &asked(None, Some(5)), now);
        let ticket = ticket.unwrap();
        let taken: usize = std::thread::scope(|scope| {
            let take = || tickets.take("lab", &CERTIFICATE, &ticket, now).is_ok();
            let all: Vec<_> = (0..16).map(|_| scope.spawn(take)).collect();
            all.into_iter()
                .map(|one| usize::from(one.join().unwrap()))
                .sum()
        });
        assert_eq!(taken, 5);
        let refused = tickets.take("lab", &CERTIFICATE, &ticket, now);
        assert_eq!(refused, Err(Not::Spent));
    }
}
