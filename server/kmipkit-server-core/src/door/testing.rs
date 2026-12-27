//! Certificates for the tests of the door, made when a test runs: no key
//! is kept in the repository. And the door without a connection, for the
//! tests of what is behind it.

use std::path::{Path, PathBuf};

use openssl::hash::MessageDigest;

use super::certificates;

/// A certificate authority of a test.
pub struct Authority(certificates::Identity);

/// A certificate and its private key.
pub struct Identity(certificates::Identity);

impl Authority {
    /// A new authority, with a key of its own, whatever its name.
    pub fn new(name: &str) -> Authority {
        let made = certificates::Identity::authority(name, (-1, 30));
        Authority(made.expect("OpenSSL makes a certificate"))
    }

    /// Its certificate, in PEM.
    pub fn pem(&self) -> Vec<u8> {
        let pem = self.0.certificate_pem();
        pem.expect("a certificate has a PEM form")
    }

    /// A certificate with this name and a new key, valid for a month, for
    /// a client, or for a server at `localhost` or `127.0.0.1`.
    pub fn issue(&self, name: &str) -> Identity {
        self.issue_for(name, (-1, 30))
    }

    /// Like [`issue`](Authority::issue), valid from `days.0` to `days.1`
    /// days from now: `(-3, -2)` expired two days ago.
    pub fn issue_for(&self, name: &str, days: (i64, i64)) -> Identity {
        Identity(
            self.0
                .issue(name, days)
                .expect("OpenSSL makes a certificate"),
        )
    }

    /// Like [`issue`](Authority::issue), valid for `seconds` more.
    pub fn issue_until(&self, name: &str, seconds: i64) -> Identity {
        let made = self.0.issue_until(name, seconds);
        Identity(made.expect("OpenSSL makes a certificate"))
    }
}

impl Identity {
    /// The certificate, in PEM.
    pub fn certificate_pem(&self) -> Vec<u8> {
        let pem = self.0.certificate_pem();
        pem.expect("a certificate has a PEM form")
    }

    /// The private key, in PEM.
    pub fn key_pem(&self) -> Vec<u8> {
        self.0.key_pem().expect("a key has a PEM form")
    }

    /// The SHA-256 fingerprint of the certificate, in hexadecimal.
    pub fn fingerprint(&self) -> String {
        let digest = self.0.certificate().digest(MessageDigest::sha256());
        let digest = digest.expect("OpenSSL has SHA-256");
        digest.iter().map(|byte| format!("{byte:02X}")).collect()
    }

    /// Writes `<name>.pem` and `<name>.key` in `folder`, the key for its
    /// owner alone, and answers the two paths.
    pub fn write(&self, folder: &Path, name: &str) -> (PathBuf, PathBuf) {
        let written = self.0.write(folder, name);
        written.expect("the folder can be written")
    }
}

/// The hash of a password that takes no time to check, and none to guess: for
/// a laboratory that asks thousands of requests.
pub fn cheap_hash(password: &str) -> super::PasswordHash {
    super::PasswordHash::with(password, 1).expect("OpenSSL derives a key")
}

/// The door without a connection: what it answers a request of a client
/// it has let in, with the limits of [`Limits::default`](super::Limits).
pub struct Desk(super::request::Responder, super::Known);

impl Desk {
    /// A door in front of these operations.
    pub fn new(
        permissions: Box<dyn super::Permissions>,
        operations: Box<dyn super::Operations>,
    ) -> Desk {
        Desk::with_users(super::Clients::default(), permissions, operations)
    }

    /// A door whose clients have these users.
    pub fn with_users(
        clients: super::Clients,
        permissions: Box<dyn super::Permissions>,
        operations: Box<dyn super::Operations>,
    ) -> Desk {
        let limits = super::Limits::default();
        let mut sizes = kmipkit::ttlv::Limits::default();
        sizes.max_message_size = limits.max_request_bytes;
        sizes.max_depth = limits.max_depth;
        let guard =
            super::passwords::Guard::new(limits.password_failures, limits.password_longest_wait);
        let responder = super::request::Responder {
            limits: sizes,
            max_batch_items: limits.max_batch_items,
            max_response_bytes: limits.max_response_bytes,
            guard: guard.expect("random bytes"),
            tickets: super::tickets::Tickets::new(limits.ticket_longest, limits.tickets_per_user),
            basic_suite: true,
            https: false,
            vendor: "KMIPKit".to_owned(),
            information: Default::default(),
            operations,
            run: 0x7E57,
            answered: std::sync::atomic::AtomicU64::new(1),
            items: super::request::items(),
        };
        let known = super::Known {
            clients,
            permissions,
        };
        Desk(responder, known)
    }

    /// The response to a request of `client`, as its bytes in TTLV.
    pub fn answer(&self, client: &kmipkit_plugin::Client, request: &[u8]) -> Vec<u8> {
        self.answer_to(client, None, request)
    }

    /// The same, on the connection of a user made by KMIP: the SHA-256 of its
    /// certificate.
    pub fn answer_to(
        &self,
        client: &kmipkit_plugin::Client,
        certificate: Option<[u8; 32]>,
        request: &[u8],
    ) -> Vec<u8> {
        let mut session = super::request::Session::new(None, certificate);
        let response = self.0.respond(&self.1, client, &mut session, request);
        response.to_vec()
    }
}
