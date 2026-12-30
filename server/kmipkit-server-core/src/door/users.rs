//! The users a client makes with KMIP 3.0, as the door knows them: who one
//! is, and what it may do (`docs/decisions/0070-users-made-by-kmip.md`).
//!
//! The door keeps none of them. It asks the rest of the core for the one a
//! request or a connection is of, each time, so that one that is destroyed
//! is nobody from the next request on.

use kmipkit::spec::{Operation, State};

use super::clients::{Clients, Permissions};
use super::passwords::PasswordHash;

/// The operations that make them, of KMIP 3.0 alone. Offered, and performed,
/// only for a client whose configuration has `kmip_users`.
pub const MAKE_USERS: [Operation; 3] = [
    Operation::CreateCredential,
    Operation::CreateGroup,
    Operation::CreateUser,
];

/// How a user is looked for.
pub enum Who<'a> {
    /// By the name a request gives.
    Name(&'a str),
    /// By the SHA-256 of the certificate of the connection.
    Certificate(&'a [u8; 32]),
}

/// A user that was made by KMIP and is not destroyed.
#[derive(Clone)]
pub struct MadeUser {
    /// The client it is of: the one that made it.
    pub client: String,
    /// Its *Name*.
    pub name: String,
    /// The hash of its password, if it has one.
    pub password: Option<PasswordHash>,
    /// Whether a certificate is a credential of it. Then nobody is this user
    /// without that certificate.
    pub has_certificate: bool,
    /// The names of its groups that are not destroyed.
    pub groups: Vec<String>,
}

/// A request of a user of the configuration file, whose client may have users
/// made by KMIP: the only one that makes them, sees them and destroys them.
#[derive(Clone, Copy)]
pub struct Manager<'a> {
    pub(super) clients: &'a Clients,
    pub(super) client: &'a str,
}

impl<'a> Manager<'a> {
    /// Whether the configuration has a user of this client called so.
    pub fn has_user(&self, name: &str) -> bool {
        let users = self.clients.users_of(self.client);
        users.iter().any(|user| user.name == name)
    }

    /// The clients that may have users made by KMIP, of every tenant, each
    /// after its tenant.
    pub fn clients(&self) -> Vec<(&'a str, &'a str)> {
        self.clients.making_users()
    }
}

/// What a user made by KMIP may do: what its client may, and of that only what
/// is written for one of its groups.
pub(super) struct OfGroups<'a> {
    pub(super) client: &'a dyn Permissions,
    pub(super) operations: Vec<Operation>,
}

impl Permissions for OfGroups<'_> {
    fn may(&self, client: &str, operation: Operation) -> bool {
        self.operations.contains(&operation) && self.client.may(client, operation)
    }

    /// No group has the special permission of decision 0028, nor those over wrapped
    /// keys, which the trait denies.
    fn processes_with(&self, _: &str, _: State) -> bool {
        false
    }

    fn sees(&self, client: &str, owner: &str) -> bool {
        self.client.sees(client, owner)
    }

    fn owners_seen(&self, client: &str) -> Vec<String> {
        self.client.owners_seen(client)
    }
}

/// How the owner of the users of a client starts. No client may be called so.
pub const USERS_OWNER: &str = "(users) ";

/// The owner of what an operation set for every client of a tenant. No client is
/// called so.
pub const SERVER_OWNER: &str = "(server)";

/// The owner the catalogue keeps the users, groups and credentials of a client
/// under: none a request ever has the permission to see.
pub fn users_owner(client: &str) -> String {
    format!("{USERS_OWNER}{client}")
}
