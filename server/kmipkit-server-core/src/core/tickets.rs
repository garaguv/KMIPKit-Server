//! The tickets of *Login* in the catalogue, where every node finds them
//! (`docs/decisions/0083-the-tickets-of-login-in-the-catalogue.md`).

use std::collections::HashMap;
use std::time::Duration;

use kmipkit::s2c::Refusal;

use super::{Begins, Core, catalogue_refusal, users};
use crate::door::{Clients, TicketKeeper, Who, verifier};
use crate::store::{GoodTicket, KeptTicket, StoreError, TicketPlace, Transaction};

impl Core {
    /// While the catalogue is one that was restored, its tickets are those of
    /// the copy, with the ones somebody ended since: nobody comes in by one.
    fn of_tickets<T>(
        &self,
        work: impl Fn(&mut dyn Transaction) -> Result<T, StoreError>,
        begins: Begins<'_>,
    ) -> Result<T, Refusal> {
        if self.held().is_some() {
            return Err(catalogue_refusal("nothing is performed now"));
        }
        self.tried(work, begins).map_err(|error| {
            log::error!("the tickets of the catalogue: {error}");
            catalogue_refusal("the catalogue is not available")
        })
    }

    /// The tickets of a client that would be taken now, those that end first
    /// before, and where to go on if there may be more. Of `most` that are read,
    /// one whose user is gone or has another password since is left out, as
    /// whoever sends it is refused. `clients`: as the file was last read.
    pub fn tickets_of(
        &self,
        clients: &Clients,
        client: &str,
        after: Option<TicketPlace>,
        most: u32,
    ) -> Result<(Vec<GoodTicket>, Option<TicketPlace>), StoreError> {
        // Of a copy that nobody accepted, none is taken.
        if self.held().is_some() {
            return Ok((Vec::new(), None));
        }
        let tenant = clients.tenant_of(client);
        self.transact(|tx| {
            // One more, to know whether there is another page.
            let mut read = tx.good_tickets(tenant, client, after, most.saturating_add(1))?;
            let more = read.len() > most as usize;
            read.truncate(most as usize);
            let next = read.last().filter(|_| more).map(|(last, _)| {
                let same = read.iter().filter(|(one, _)| one.until == last.until);
                let before = after.filter(|(until, _)| *until == last.until);
                let read = before.map_or(0, |(_, read)| read) + same.count() as u32;
                (last.until, read)
            });
            // What the ticket of a user made by KMIP has to have: asked once.
            let mut made = HashMap::new();
            let mut good = Vec::new();
            for (ticket, password) in read {
                let stands = match &ticket.user {
                    None => clients.user_names(client).next().is_none(),
                    Some(name) => match clients.password_of(client, name) {
                        Some(now) if password == Some(verifier(now)) => true,
                        of_the_file => {
                            if !made.contains_key(name) {
                                let user = match clients.makes_users(client) {
                                    true => {
                                        users::who_is(tx, &[(tenant, client)], &Who::Name(name))?
                                    }
                                    false => None,
                                };
                                // One of the file has the name, but for who comes
                                // with a certificate of its own.
                                let user = user
                                    .filter(|user| of_the_file.is_none() || user.has_certificate);
                                let now = user.map(|user| user.password.as_ref().map(verifier));
                                made.insert(name.clone(), now);
                            }
                            made.get(name) == Some(&Some(password))
                        }
                    },
                };
                good.extend(stands.then_some(ticket));
            }
            Ok((good, next))
        })
    }
}

/// The tickets of the clients of a tenant.
pub(super) struct OfTenant<'a> {
    pub(super) core: &'a Core,
    pub(super) tenant: &'a str,
}

impl TicketKeeper for OfTenant<'_> {
    fn keep(
        &self,
        ticket: &KeptTicket,
        lasts: Duration,
        longest: Duration,
        most: u32,
    ) -> Result<bool, Refusal> {
        // Two at once are counted one after the other.
        self.core.of_tickets(
            |tx| tx.keep_ticket(self.tenant, ticket, lasts, longest, most),
            Begins::InTurn(self.core.turns.begin()),
        )
    }

    fn find(&self, value: &[u8; 32]) -> Result<Option<(KeptTicket, bool)>, Refusal> {
        self.core
            .of_tickets(|tx| tx.ticket(self.tenant, value), Begins::Alone)
    }

    fn take(&self, value: &[u8; 32]) -> Result<bool, Refusal> {
        self.core
            .of_tickets(|tx| tx.use_ticket(self.tenant, value), Begins::Adding)
    }

    fn end(&self, value: &[u8; 32], longest: Duration) -> Result<bool, Refusal> {
        self.core.of_tickets(
            |tx| tx.end_ticket(self.tenant, value, longest),
            Begins::Adding,
        )
    }
}
