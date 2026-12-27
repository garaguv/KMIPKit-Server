//! The tickets of *Login* in the catalogue, where every node finds them
//! (`docs/decisions/0083-the-tickets-of-login-in-the-catalogue.md`).

use std::time::Duration;

use kmipkit::s2c::Refusal;

use super::{Begins, Core, TENANT, catalogue_refusal};
use crate::door::TicketKeeper;
use crate::store::{KeptTicket, StoreError, Transaction};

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
}

impl TicketKeeper for Core {
    fn keep(
        &self,
        ticket: &KeptTicket,
        lasts: Duration,
        longest: Duration,
        most: u32,
    ) -> Result<bool, Refusal> {
        // Two at once are counted one after the other.
        self.of_tickets(
            |tx| tx.keep_ticket(TENANT, ticket, lasts, longest, most),
            Begins::InTurn(self.turns.begin()),
        )
    }

    fn find(&self, value: &[u8; 32]) -> Result<Option<(KeptTicket, bool)>, Refusal> {
        self.of_tickets(|tx| tx.ticket(TENANT, value), Begins::Alone)
    }

    fn take(&self, value: &[u8; 32]) -> Result<bool, Refusal> {
        self.of_tickets(|tx| tx.use_ticket(TENANT, value), Begins::Adding)
    }

    fn end(&self, value: &[u8; 32], longest: Duration) -> Result<bool, Refusal> {
        self.of_tickets(|tx| tx.end_ticket(TENANT, value, longest), Begins::Adding)
    }
}
