//! Who a client is, and what it may do.
//!
//! A client is a certificate that was enrolled. Nothing a certificate says
//! about itself in words is trusted: a certificate is compared by its
//! SHA-256 fingerprint, or by its serial number or the bytes of its subject
//! together with the key of the authority that signed it
//! (`docs/decisions/0014-a-client-is-an-enrolled-certificate.md` and
//! `docs/decisions/0062-the-identity-of-the-clients.md`).

use std::collections::{BTreeSet, HashMap};

use kmipkit::s2c::Refusal;
use kmipkit::spec::{Enumeration, Operation, ResultReason, State};
use kmipkit_plugin::Client;
use openssl::bn::BigNum;
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Public};
use openssl::x509::{X509, X509Name, X509NameRef};

use super::passwords::{PasswordHash, User};
use crate::core::of_tenant;
use crate::store::DEFAULT_TENANT;

/// What the audit trail says of a user the configuration does not have. The
/// text the client sent is not written: people type passwords where their name
/// goes.
pub const UNKNOWN_USER: &str = "(unknown)";

/// Why a certificate nothing is written about is of nobody.
pub(super) const NOT_ENROLLED: &str = "is not enrolled";

/// How a certificate was enrolled, or denied.
pub enum Enrolment {
    /// This certificate and no other: the SHA-256 of its DER encoding.
    Fingerprint([u8; 32]),
    /// The certificate with this serial number that this authority signed.
    IssuerAndSerial {
        /// The public key of the authority.
        issuer_key: PKey<Public>,
        /// The serial number, which is in what the authority signed.
        serial: BigNum,
    },
    /// Any certificate with this subject that this authority signed, so
    /// that a renewed certificate needs no new enrolment.
    IssuerAndSubject {
        /// The public key of the authority. Its name is not looked at:
        /// two authorities may be given the same one.
        issuer_key: PKey<Public>,
        /// The subject, as the bytes of its DER encoding. Never as text:
        /// two different names can be written as the same text.
        subject: Vec<u8>,
    },
}

/// A SHA-256 written in hexadecimal, with or without `:` between the bytes.
pub fn sha256_from_hex(hex: &str) -> Result<[u8; 32], String> {
    let digits: Vec<u8> = hex.bytes().filter(|byte| *byte != b':').collect();
    let wrong = || "a SHA-256 fingerprint is 64 hexadecimal digits".to_owned();
    if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(wrong());
    }
    let mut sum = [0; 32];
    for (byte, pair) in sum.iter_mut().zip(digits.chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| wrong())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| wrong())?;
    }
    Ok(sum)
}

impl Enrolment {
    /// The enrolment of the certificate with this SHA-256 fingerprint, in
    /// hexadecimal, with or without `:` between the bytes.
    pub fn fingerprint(hex: &str) -> Result<Enrolment, String> {
        sha256_from_hex(hex).map(Enrolment::Fingerprint)
    }

    /// The enrolment of every certificate with the subject of `like`, a
    /// certificate in PEM, signed by the authority that signed `like`.
    /// That authority must be one of `authorities`, certificates in PEM:
    /// the ones the listener accepts.
    pub fn issuer_and_subject_of(like: &[u8], authorities: &[u8]) -> Result<Enrolment, String> {
        let unreadable = |_| "it cannot be read as PEM certificates".to_owned();
        let like = X509::from_pem(like).map_err(unreadable)?;
        let issuer_key = X509::stack_from_pem(authorities)
            .map_err(unreadable)?
            .iter()
            .filter_map(|authority| authority.public_key().ok())
            .find(|key| is_signed_by(&like, key))
            .ok_or("no authority of the listener signed it: give the authority that did")?;
        if like.subject_name().entries().next().is_none() {
            // Every certificate without a subject would be this client.
            return Err("it has no subject: enrol it by its fingerprint".to_owned());
        }
        let subject = like.subject_name().to_der().map_err(unreadable)?;
        Ok(Enrolment::IssuerAndSubject {
            issuer_key,
            subject,
        })
    }

    /// The enrolment of the certificate with this serial number, in
    /// hexadecimal, with or without `:` between the bytes, that the
    /// authority `issuer` signed: one certificate in PEM, and one of
    /// `authorities`, those the listener accepts.
    pub fn issuer_and_serial_number(
        issuer: &[u8],
        serial: &str,
        authorities: &[u8],
    ) -> Result<Enrolment, String> {
        let unreadable = |_| "issuer_file cannot be read as a PEM certificate".to_owned();
        let digits: String = serial.chars().filter(|digit| *digit != ':').collect();
        // `from_hex_str` stops at the first thing that is no digit. RFC 5280
        // has 20 bytes at most.
        if !(1..=64).contains(&digits.len()) || !digits.bytes().all(|d| d.is_ascii_hexdigit()) {
            return Err("serial_number must be hexadecimal, 64 digits at most".to_owned());
        }
        let serial = BigNum::from_hex_str(&digits).map_err(|error| error.to_string())?;
        let issuer = X509::stack_from_pem(issuer).map_err(unreadable)?;
        let [issuer] = issuer.as_slice() else {
            return Err("issuer_file must have one certificate".to_owned());
        };
        let issuer_key = issuer.public_key().map_err(unreadable)?;
        // Another file here, such as that of the client, would fit nothing,
        // and what was to be denied would get in.
        let accepted = X509::stack_from_pem(authorities).map_err(unreadable)?;
        let is_it = |one: &X509| one.public_key().is_ok_and(|key| key.public_eq(&issuer_key));
        if !accepted.iter().any(is_it) {
            return Err("issuer_file is not an authority of the listener".to_owned());
        }
        Ok(Enrolment::IssuerAndSerial { issuer_key, serial })
    }

    /// The more exact, the lower.
    fn rank(&self) -> u8 {
        match self {
            Enrolment::Fingerprint(_) => 0,
            Enrolment::IssuerAndSerial { .. } => 1,
            Enrolment::IssuerAndSubject { .. } => 2,
        }
    }

    /// What it fits, for the log and the audit trail.
    fn text(&self) -> String {
        let of = |key: &PKey<Public>| {
            let key = key.public_key_to_der().unwrap_or_default();
            hex(&openssl::sha::sha256(&key))
        };
        match self {
            Enrolment::Fingerprint(fingerprint) => {
                format!("certificate SHA-256 {}", hex(fingerprint))
            }
            Enrolment::IssuerAndSerial { issuer_key, serial } => format!(
                "serial number {} of the authority with the key SHA-256 {}",
                hex(&serial.to_vec()),
                of(issuer_key)
            ),
            Enrolment::IssuerAndSubject {
                issuer_key,
                subject,
            } => {
                format!(
                    "subject {:?} (SHA-256 {}) of the authority with the key SHA-256 {}",
                    subject_text(subject),
                    hex(&openssl::sha::sha256(subject)),
                    of(issuer_key)
                )
            }
        }
    }

    fn is_of(&self, certificate: &X509, fingerprint: &[u8]) -> bool {
        match self {
            Enrolment::Fingerprint(enrolled) => enrolled == fingerprint,
            Enrolment::IssuerAndSerial { issuer_key, serial } => {
                certificate.serial_number().to_bn().ok().as_ref() == Some(serial)
                    && is_signed_by(certificate, issuer_key)
            }
            Enrolment::IssuerAndSubject {
                issuer_key,
                subject,
            } => {
                certificate.subject_name().to_der().ok().as_ref() == Some(subject)
                    && is_signed_by(certificate, issuer_key)
            }
        }
    }
}

/// Whether this key signed the certificate. OpenSSL leaves why not in the
/// thread, and the next read of a connection there would fail for it.
fn is_signed_by(certificate: &X509, key: &PKey<Public>) -> bool {
    let signed = certificate.verify(key).unwrap_or(false);
    let _ = ErrorStack::get();
    signed
}

/// Whether two are of the same certificates: compared by what they hold, and
/// never by the file they came from.
impl PartialEq for Enrolment {
    fn eq(&self, other: &Enrolment) -> bool {
        match (self, other) {
            (Enrolment::Fingerprint(one), Enrolment::Fingerprint(other)) => one == other,
            (
                Enrolment::IssuerAndSerial { issuer_key, serial },
                Enrolment::IssuerAndSerial {
                    issuer_key: other_key,
                    serial: other_serial,
                },
            ) => serial == other_serial && issuer_key.public_eq(other_key),
            (
                Enrolment::IssuerAndSubject {
                    issuer_key,
                    subject,
                },
                Enrolment::IssuerAndSubject {
                    issuer_key: other_key,
                    subject: other_subject,
                },
            ) => subject == other_subject && issuer_key.public_eq(other_key),
            _ => false,
        }
    }
}

/// The certificates that were enrolled, each with the name of its client;
/// those that are denied; and the users of each client, and its tenant.
///
/// The name of a client is of one client in the whole server, whatever its
/// tenant.
#[derive(Default)]
pub struct Clients {
    enrolled: Vec<(Enrolment, String)>,
    /// The tenants of the clients that are not of the default one.
    tenants: HashMap<String, String>,
    denied: Vec<Enrolment>,
    users: HashMap<String, Vec<User>>,
    /// The clients that may have users made by KMIP, each with what the users
    /// in a group of this name may ask for.
    groups: HashMap<String, Vec<(String, Vec<Operation>)>>,
    /// The clients that have the console, and whether they may change things
    /// there.
    console: HashMap<String, bool>,
    /// Whether anybody may.
    console_changes: bool,
    /// Whether the console may ask for operations of KMIP.
    console_kmip: bool,
    /// Whether it may be given a key that is secret, not wrapped.
    console_secrets: bool,
}

impl Clients {
    /// Enrols a certificate as the client `name`. A client may have
    /// several: its name is what the permissions are about.
    pub fn enrol(&mut self, name: impl Into<String>, enrolment: Enrolment) {
        self.enrolled.push((enrolment, name.into()));
    }

    /// Denies a certificate, whatever enrols it.
    pub fn deny(&mut self, certificate: Enrolment) {
        self.denied.push(certificate);
    }

    /// Adds a user of the client `client`. From the first one on, the client
    /// is asked for a user and its password. It fails if the client has this
    /// user already, or nobody can be called so.
    pub fn add_user(
        &mut self,
        client: &str,
        name: impl Into<String>,
        password: PasswordHash,
    ) -> Result<(), &'static str> {
        let (name, users) = (
            name.into(),
            self.users.entry(client.to_owned()).or_default(),
        );
        if name == UNKNOWN_USER {
            return Err("is what the audit trail says of a user that is not there");
        }
        if users.iter().any(|user| user.name == name) {
            return Err("this user is written twice");
        }
        users.push(User { name, password });
        Ok(())
    }

    /// Whether there is a client called so.
    pub(crate) fn has_client(&self, name: &str) -> bool {
        self.enrolled.iter().any(|(_, client)| client == name)
    }

    /// Makes the client one of this tenant. Without it, it is of the default
    /// one.
    pub fn put_in(&mut self, client: &str, tenant: impl Into<String>) {
        self.tenants.insert(client.to_owned(), tenant.into());
    }

    /// The tenant of a client: whoever proves to be the client is of it, and of
    /// no other.
    pub fn tenant_of(&self, client: &str) -> &str {
        self.tenants
            .get(client)
            .map_or(DEFAULT_TENANT, String::as_str)
    }

    /// The clients of a tenant.
    pub fn in_tenant(&self, tenant: &str) -> Vec<&str> {
        let clients = self.enrolled.iter().map(|(_, client)| client.as_str());
        clients
            .filter(|client| self.tenant_of(client) == tenant)
            .collect()
    }

    /// The tenants its clients are of, each once, but for the default one.
    pub fn tenants(&self) -> BTreeSet<&str> {
        let tenants = self.tenants.values().map(String::as_str);
        tenants.filter(|tenant| *tenant != DEFAULT_TENANT).collect()
    }

    /// Lets the client have users made by KMIP. One in a group with one of
    /// these names may ask for its operations, if the client may too; one
    /// that is in none may ask for nothing.
    pub fn allow_made_users(&mut self, client: &str, groups: Vec<(String, Vec<Operation>)>) {
        self.groups.insert(client.to_owned(), groups);
    }

    /// Gives the client the console: to look, or to change things too.
    pub fn give_console(&mut self, client: &str, change: bool) {
        self.console.insert(client.to_owned(), change);
    }

    /// Lets the clients whose console may change things do it.
    pub fn allow_console_changes(&mut self) {
        self.console_changes = true;
    }

    /// Lets the console ask for operations of KMIP, each client for its own.
    pub fn allow_kmip_in_the_console(&mut self) {
        self.console_kmip = true;
    }

    /// The clients, in the order they were enrolled, each with its certificate.
    pub fn enrolled(&self) -> &[(Enrolment, String)] {
        &self.enrolled
    }

    /// The certificates that are denied, in the order they were.
    pub fn denied(&self) -> &[Enrolment] {
        &self.denied
    }

    /// The names of the users of a client: never what their passwords are
    /// checked with.
    pub fn user_names(&self, client: &str) -> impl Iterator<Item = &str> {
        self.users_of(client).iter().map(|user| user.name.as_str())
    }

    /// The groups of the users made by KMIP, with what each may ask for, if the
    /// client may have such users.
    pub fn groups_of(&self, client: &str) -> Option<&[(String, Vec<Operation>)]> {
        self.groups.get(client).map(Vec::as_slice)
    }

    /// Lets the console be given the material of a key that is secret, not
    /// wrapped (decision 0103, point 8).
    pub fn allow_secrets_in_the_console(&mut self) {
        self.console_secrets = true;
    }

    /// Whether the client is written as one that may change things in the
    /// console, if it has it.
    pub fn console(&self, client: &str) -> Option<bool> {
        self.console.get(client).copied()
    }

    /// Whether the console may change things, and whether it may ask for
    /// operations of KMIP.
    pub(super) fn console_may(&self) -> (bool, bool) {
        (self.console_changes, self.console_kmip)
    }

    /// Whether the console may be given a key that is secret, not wrapped.
    pub(super) fn console_has_secrets(&self) -> bool {
        self.console_secrets
    }

    /// The clients that may have users made by KMIP, each after its tenant.
    pub(super) fn making_users(&self) -> Vec<(&str, &str)> {
        let clients = self.groups.keys().map(String::as_str);
        clients
            .map(|client| (self.tenant_of(client), client))
            .collect()
    }

    /// Whether the client may have users made by KMIP.
    pub(crate) fn makes_users(&self, client: &str) -> bool {
        self.groups.contains_key(client)
    }

    /// What is written for these groups of the client.
    pub fn may_in(&self, client: &str, groups: &[String]) -> Vec<Operation> {
        let written = self.groups.get(client).into_iter().flatten();
        let written = written.filter(|(name, _)| groups.contains(name));
        written.flat_map(|(_, all)| all.iter().copied()).collect()
    }

    /// Whether this name, or these certificates, are enrolled already.
    pub fn has(&self, name: &str, enrolment: &Enrolment) -> bool {
        let is = |(enrolled, client): &(Enrolment, String)| client == name || enrolled == enrolment;
        self.enrolled.iter().any(is)
    }

    /// Whether a certificate that is denied may still get in, written in
    /// another form with another fingerprint: one is denied by its
    /// fingerprint, and a client is enrolled by its subject.
    pub fn denies_what_can_be_rewritten(&self) -> bool {
        self.denied.iter().any(|denied| denied.rank() == 0)
            && self
                .enrolled
                .iter()
                .any(|(enrolled, _)| enrolled.rank() == 2)
    }

    /// The users of a client: none if it is asked for no password.
    pub(super) fn users_of(&self, client: &str) -> &[User] {
        self.users.get(client).map_or(&[], Vec::as_slice)
    }

    /// What the password of this user of the file is checked with.
    pub(crate) fn password_of(&self, client: &str, user: &str) -> Option<&PasswordHash> {
        let mut users = self.users_of(client).iter();
        users
            .find(|one| one.name == user)
            .map(|user| &user.password)
    }

    /// Everything that is written of the clients, a text for each thing. With
    /// it goes what makes two of the same text different, which is a secret:
    /// the hash of a password.
    pub fn written(&self, permissions: &WrittenPermissions) -> Vec<(String, String)> {
        let mut all = Vec::new();
        for (enrolment, client) in &self.enrolled {
            let names = |of: Vec<String>| match of.is_empty() {
                true => "nothing".to_owned(),
                false => of.join(", "),
            };
            let may = permissions
                .operations
                .iter()
                .filter(|(name, _)| name == client);
            let may = may.flat_map(|(_, all)| all.iter().map(|one| one.wire_name().to_owned()));
            let with = permissions.states.iter().filter(|(name, _)| name == client);
            let with = with.flat_map(|(_, all)| all.iter().map(|one| one.wire_name().to_owned()));
            let text = format!(
                "client {client:?}{}, {}; it may ask for {}; it processes with keys that are not \
                 Active: {}",
                of_tenant(self.tenant_of(client)),
                enrolment.text(),
                names(may.collect()),
                names(with.collect())
            );
            all.push((text, String::new()));
            for user in self.users_of(client) {
                let text = format!("user {:?} of client {client:?}", user.name);
                all.push((text, user.password.text()));
            }
            if let Some(change) = self.console.get(client) {
                let may = if *change { "change" } else { "look" };
                let text = format!("client {client:?} has the console, to {may}");
                all.push((text, String::new()));
            }
            if let Some(groups) = self.groups.get(client) {
                let text = format!("client {client:?} may have users made by KMIP");
                all.push((text, String::new()));
                for (group, may) in groups {
                    let may = may.iter().map(|one| one.wire_name().to_owned()).collect();
                    let text = format!(
                        "users in the group {group:?} of client {client:?} may ask for {}",
                        names(may)
                    );
                    all.push((text, String::new()));
                }
            }
        }
        if self.console_changes {
            all.push(("the console may change things".to_owned(), String::new()));
        }
        if self.console_kmip {
            let may = "the console may ask for operations of KMIP".to_owned();
            all.push((may, String::new()));
        }
        if self.console_secrets {
            let may = "the console may be given keys that are secret, not wrapped".to_owned();
            all.push((may, String::new()));
        }
        let denied = self.denied.iter();
        all.extend(denied.map(|denied| (format!("denied: {}", denied.text()), String::new())));
        all
    }

    /// The client the certificate `der` is of, or why it is of none, and the
    /// fingerprint of the certificate, for the log. One that is denied is of
    /// none. A fingerprint wins over a serial number, and that over a
    /// subject: the most exact of the three. One that is not enrolled may be
    /// a credential of a user made by KMIP: `made` is the client of that
    /// user, and it counts only while that client may have them.
    ///
    /// The client is as a plugin is told of it (`kmipkit_plugin::Client`).
    /// Its subject and its issuer are texts for the log of a backend: the
    /// server compares neither (decision 0014).
    pub(crate) fn of_certificate(
        &self,
        der: &[u8],
        made: Option<&str>,
    ) -> (Result<Client, &'static str>, String) {
        let digest = openssl::sha::sha256(der);
        let Ok(certificate) = X509::from_der(der) else {
            return (Err("cannot be read"), "unreadable".to_owned());
        };
        let is_it = |enrolment: &Enrolment| enrolment.is_of(&certificate, &digest);
        if self.denied.iter().any(is_it) {
            return (Err(DENIED), hex(&digest));
        }
        let fits = self
            .enrolled
            .iter()
            .filter(|(enrolment, _)| is_it(enrolment));
        let found = fits.min_by_key(|(enrolment, _)| enrolment.rank());
        let made = made.filter(|client| self.makes_users(client));
        let name = found.map(|(_, name)| name.as_str()).or(made);
        let client = name.map(|name| {
            let (subject, issuer) = (certificate.subject_name(), certificate.issuer_name());
            Client::new(name, digest, text_of(subject), text_of(issuer))
        });
        (client.ok_or(NOT_ENROLLED), hex(&digest))
    }
}

/// Why the certificate that the file denies is not let in.
pub(super) const DENIED: &str = "is denied";

/// Why the certificate of a client is not let in the console.
pub(super) const NO_CONSOLE: &str = "is of a client that has not the console";

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The subject of an [`Enrolment`] as a text for people: `CN=lab, O=Example`.
pub fn subject_text(subject: &[u8]) -> String {
    let name = X509Name::from_der(subject).map(|name| text_of(&name));
    name.unwrap_or_default()
}

/// A name of a certificate as a text for people: `CN=lab, O=Example`.
fn text_of(name: &X509NameRef) -> String {
    let parts = name.entries().map(|entry| {
        let key = entry.object().nid().short_name().unwrap_or("?");
        // What a certificate says cannot start a line of a log.
        let value = entry.data().to_string().unwrap_or_else(|_| "?".to_owned());
        format!("{key}={}", value.replace(char::is_control, " "))
    });
    parts.collect::<Vec<_>>().join(", ")
}

/// What a client may do with wrapped keys besides asking for them, each with its own
/// permission (decision 0110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrapping {
    /// To be given a key in the form in which its backend keeps it, and to bring one.
    /// Who has it, and reaches the backend, uses the key without this server.
    AsKept,
    /// To say which keys are trusted to wrap others, also those of another client.
    Trust,
}

impl Wrapping {
    /// All of them.
    pub const ALL: [Wrapping; 2] = [Wrapping::AsKept, Wrapping::Trust];

    /// Its name in the configuration file.
    pub fn name(self) -> &'static str {
        match self {
            Wrapping::AsKept => "as_kept",
            Wrapping::Trust => "trust",
        }
    }
}

/// What each client may do. What it does not say is denied.
pub trait Permissions: Send + Sync {
    /// Whether the client may ask for the operation at all.
    fn may(&self, client: &str, operation: Operation) -> bool;

    /// The operations [`may`](Permissions::may) says yes to, for who looks at
    /// them.
    fn operations(&self, client: &str) -> Vec<Operation> {
        let all = Operation::ENTRIES.iter().map(|entry| entry.item);
        all.filter(|operation| self.may(client, *operation))
            .collect()
    }

    /// Whether the client has the special permission to process, and never
    /// to protect, with its keys in this state (decision 0028). It is asked
    /// of *Deactivated* and *Compromised* alone: no answer opens another.
    fn processes_with(&self, client: &str, state: State) -> bool;

    /// Whether the client has this permission over wrapped keys.
    fn may_with_wrapped_keys(&self, _client: &str, _what: Wrapping) -> bool {
        false
    }

    /// Whether the client may know that an object of `owner` exists.
    fn sees(&self, client: &str, owner: &str) -> bool;

    /// Every owner whose objects the client may know of: those
    /// [`sees`](Permissions::sees) says yes to, and no other. A search is
    /// of the objects of these, so that the catalogue itself leaves out,
    /// and never counts, what the client may not see.
    fn owners_seen(&self, client: &str) -> Vec<String>;
}

/// The permissions written in the configuration file: for each client, the
/// operations it may ask for, and the states other than *Active* whose keys
/// it may process with. A client sees the objects it owns.
#[derive(Default)]
pub struct WrittenPermissions {
    operations: Vec<(String, Vec<Operation>)>,
    states: Vec<(String, Vec<State>)>,
    wrapping: Vec<(String, Vec<Wrapping>)>,
}

impl WrittenPermissions {
    /// Lets the client ask for these operations.
    pub fn allow(&mut self, client: impl Into<String>, operations: Vec<Operation>) {
        self.operations.push((client.into(), operations));
    }

    /// Lets the client process with its keys in these states.
    pub fn allow_processing_with(&mut self, client: impl Into<String>, states: Vec<State>) {
        self.states.push((client.into(), states));
    }

    /// Gives the client these permissions over wrapped keys.
    pub fn allow_with_wrapped_keys(&mut self, client: impl Into<String>, what: Vec<Wrapping>) {
        self.wrapping.push((client.into(), what));
    }
}

impl Permissions for WrittenPermissions {
    fn may(&self, client: &str, operation: Operation) -> bool {
        let mut written = self.operations.iter().filter(|(name, _)| name == client);
        written.any(|(_, operations)| operations.contains(&operation))
    }

    /// In the order they are written.
    fn operations(&self, client: &str) -> Vec<Operation> {
        let written = self.operations.iter().filter(|(name, _)| name == client);
        written.flat_map(|(_, all)| all.iter().copied()).collect()
    }

    fn processes_with(&self, client: &str, state: State) -> bool {
        let mut written = self.states.iter().filter(|(name, _)| name == client);
        written.any(|(_, states)| states.contains(&state))
    }

    fn may_with_wrapped_keys(&self, client: &str, what: Wrapping) -> bool {
        let mut written = self.wrapping.iter().filter(|(name, _)| name == client);
        written.any(|(_, all)| all.contains(&what))
    }

    fn sees(&self, client: &str, owner: &str) -> bool {
        client == owner
    }

    fn owners_seen(&self, client: &str) -> Vec<String> {
        vec![client.to_owned()]
    }
}

/// The object an operation was asked about, if the client may see it.
///
/// `found` is what the catalogue has under the identifier: the owner of the
/// object and the object. An operation looks the object up first and gives
/// the result here, whatever it is, so that an object the client may not
/// see and one that does not exist cost the same and answer the same:
/// the same reason, the same words.
pub fn seen<T>(
    permissions: &dyn Permissions,
    client: &str,
    found: Option<(&str, T)>,
) -> Result<T, Refusal> {
    match found {
        Some((owner, object)) if permissions.sees(client, owner) => Ok(object),
        _ => Err(Refusal::new(
            ResultReason::ObjectNotFound,
            "no object has this Unique Identifier",
        )),
    }
}

#[cfg(test)]
mod tests {
    use openssl::bn::BigNumContext;
    use openssl::ec::EcGroup;
    use openssl::ecdsa::EcdsaSig;
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::sha::sha256;

    use super::*;
    use crate::door::certificates::Identity;

    /// A certificate with this subject, signed by its own key, which is RSA.
    fn rsa(name: &str) -> X509 {
        let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut subject = X509Name::builder().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut one = X509::builder().unwrap();
        one.set_subject_name(&subject).unwrap();
        one.set_issuer_name(&subject).unwrap();
        one.set_pubkey(&key).unwrap();
        let days = |n| openssl::asn1::Asn1Time::days_from_now(n).unwrap();
        one.set_not_before(&days(0)).unwrap();
        one.set_not_after(&days(1)).unwrap();
        one.sign(&key, MessageDigest::sha256()).unwrap();
        one.build()
    }

    /// OpenSSL writes why an RSA signature is wrong in the thread, and the next
    /// thing the connection of the client reads would fail for it.
    #[test]
    fn a_signature_that_is_of_another_authority_leaves_no_error_in_the_thread() {
        let (one, twin) = (rsa("app"), rsa("app"));
        let pem = one.to_pem().unwrap();
        let mut clients = Clients::default();
        clients.enrol("app", Enrolment::issuer_and_subject_of(&pem, &pem).unwrap());
        let (found, _) = clients.of_certificate(&twin.to_der().unwrap(), None);
        assert!(found.is_err());
        let left = ErrorStack::get();
        assert!(left.errors().is_empty(), "{left}");
    }

    #[test]
    fn a_fingerprint_is_64_hexadecimal_digits_and_nothing_else() {
        let digits = "0123456789abcdefABCDEF".repeat(3);
        let Ok(Enrolment::Fingerprint(bytes)) = Enrolment::fingerprint(&digits[..64]) else {
            panic!("it is a fingerprint");
        };
        assert_eq!(bytes[..3], [0x01, 0x23, 0x45]);
        let colons: Vec<_> = digits.as_bytes()[..64].chunks(2).collect();
        let colons = String::from_utf8(colons.join(&b':')).unwrap();
        assert!(Enrolment::fingerprint(&colons).is_ok());
        for wrong in ["", "ab", &digits[..62], &digits[..66], &"+f".repeat(32)] {
            assert!(Enrolment::fingerprint(wrong).is_err(), "{wrong}");
        }
        assert!(Enrolment::fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn what_is_not_written_is_denied() {
        let mut permissions = WrittenPermissions::default();
        permissions.allow("lab", vec![Operation::Query]);
        assert!(permissions.may("lab", Operation::Query));
        assert!(!permissions.may("lab", Operation::Log));
        assert!(!permissions.may("other", Operation::Query));
        assert!(!permissions.may("", Operation::Query));
        // An operation brings no state, and one state not the other.
        permissions.allow("lab", vec![Operation::Decrypt]);
        assert!(!permissions.processes_with("lab", State::Deactivated));
        permissions.allow_processing_with("lab", vec![State::Deactivated]);
        assert!(permissions.processes_with("lab", State::Deactivated));
        assert!(!permissions.processes_with("lab", State::Compromised));
        assert!(!permissions.processes_with("other", State::Deactivated));
        assert!(!permissions.may_with_wrapped_keys("lab", Wrapping::Trust));
        permissions.allow_with_wrapped_keys("lab", vec![Wrapping::Trust]);
        assert!(permissions.may_with_wrapped_keys("lab", Wrapping::Trust));
        assert!(!permissions.may_with_wrapped_keys("lab", Wrapping::AsKept));
        assert!(!permissions.may_with_wrapped_keys("other", Wrapping::Trust));
        assert!(permissions.sees("lab", "lab"));
        assert!(!permissions.sees("lab", "other"));
        // A search is of the same owners: one answer, said two ways.
        let seen = permissions.owners_seen("lab");
        assert_eq!(seen, ["lab"]);
        assert!(seen.iter().all(|owner| permissions.sees("lab", owner)));
        // And so is what it may.
        permissions.allow("other", vec![Operation::Get]);
        let may = permissions.operations("lab");
        assert_eq!(may, [Operation::Query, Operation::Decrypt]);
        assert!(permissions.operations("nobody").is_empty());
        let of_groups = crate::door::users::OfGroups {
            client: &permissions,
            operations: vec![Operation::Get, Operation::Decrypt],
        };
        assert_eq!(of_groups.operations("lab"), [Operation::Decrypt]);
    }

    /// An object of another client answers as one that does not exist.
    #[test]
    fn an_object_the_client_may_not_see_answers_as_one_that_is_not_there() {
        let permissions = WrittenPermissions::default();
        assert_eq!(seen(&permissions, "lab", Some(("lab", 7))).ok(), Some(7));
        let hidden = seen(&permissions, "lab", Some(("other", 7))).unwrap_err();
        let missing = seen::<i32>(&permissions, "lab", None).unwrap_err();
        assert_eq!(format!("{hidden:?}"), format!("{missing:?}"));
        assert_eq!(hidden.reason, ResultReason::ObjectNotFound);
    }

    /// Of `certificate`, whose client the clients are asked for.
    fn client_of(clients: &Clients, certificate: &X509) -> Result<String, &'static str> {
        let (found, _) = clients.of_certificate(&certificate.to_der().unwrap(), None);
        found.map(|client| client.name)
    }

    fn serial_of(certificate: &X509) -> String {
        let serial = certificate.serial_number().to_bn().unwrap();
        serial.to_hex_str().unwrap().to_string()
    }

    #[test]
    fn a_serial_number_is_of_one_certificate_of_one_authority() {
        let authority = Identity::authority("the authority", (-1, 1)).unwrap();
        // Another with the same name, that signs what it is told.
        let twin = Identity::authority("the authority", (-1, 1)).unwrap();
        let one = authority.issue("app", (-1, 1)).unwrap();
        let another = authority.issue("app", (-1, 1)).unwrap();
        let (pem, serial) = (
            authority.certificate_pem().unwrap(),
            serial_of(one.certificate()),
        );
        let mut both = pem.clone();
        both.extend(twin.certificate_pem().unwrap());

        let mut clients = Clients::default();
        let of = |issuer: &[u8], serial: &str, all: &[u8]| {
            Enrolment::issuer_and_serial_number(issuer, serial, all)
        };
        clients.enrol("app", of(&pem, &serial, &pem).unwrap());
        assert_eq!(client_of(&clients, one.certificate()).as_deref(), Ok("app"));
        let not_enrolled = Err("is not enrolled");
        assert_eq!(client_of(&clients, another.certificate()), not_enrolled);
        let mut of_twin = Clients::default();
        let twin_pem = twin.certificate_pem().unwrap();
        of_twin.enrol("app", of(&twin_pem, &serial, &both).unwrap());
        assert_eq!(client_of(&of_twin, one.certificate()), not_enrolled);

        // As OpenSSL and a page of an authority write it.
        let pairs: Vec<&str> = serial
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap())
            .collect();
        let written = format!("00:{}", pairs.join(":").to_lowercase());
        assert!(clients.has("another", &of(&pem, &written, &pem).unwrap()));
        for wrong in ["", "0x10", "-1", "12 34", &"1".repeat(65)] {
            assert!(of(&pem, wrong, &pem).is_err(), "{wrong}");
        }
        // The file of the client, one of two authorities, and none.
        let client = one.certificate_pem().unwrap();
        for issuer in [&client[..], &both, &twin_pem, b""] {
            assert!(of(issuer, &serial, &pem).is_err());
        }
    }

    #[test]
    fn what_is_denied_is_denied_however_it_is_enrolled() {
        let authority = Identity::authority("the authority", (-1, 1)).unwrap();
        let stolen = authority.issue("app", (-1, 1)).unwrap();
        let renewed = authority.issue("app", (-1, 1)).unwrap();
        let (stolen, renewed) = (stolen.certificate(), renewed.certificate());
        let pem = authority.certificate_pem().unwrap();
        let fingerprint = |of: &X509| Enrolment::Fingerprint(sha256(&of.to_der().unwrap()));
        let serial =
            |of: &X509| Enrolment::issuer_and_serial_number(&pem, &serial_of(of), &pem).unwrap();
        let subject =
            |of: &X509| Enrolment::issuer_and_subject_of(&of.to_pem().unwrap(), &pem).unwrap();
        for denied in [fingerprint(stolen), serial(stolen)] {
            let mut clients = Clients::default();
            clients.enrol("by fingerprint", fingerprint(stolen));
            clients.enrol("by serial number", serial(stolen));
            clients.enrol("by subject", subject(stolen));
            // The most exact one, wherever it is written.
            let of = client_of(&clients, stolen);
            assert_eq!(of.as_deref(), Ok("by fingerprint"));
            clients.enrolled.reverse();
            assert_eq!(client_of(&clients, stolen), of);
            clients.enrolled.pop();
            let of = client_of(&clients, stolen);
            assert_eq!(of.as_deref(), Ok("by serial number"));

            clients.deny(denied);
            assert_eq!(client_of(&clients, stolen), Err("is denied"));
            let of = client_of(&clients, renewed);
            assert_eq!(of.as_deref(), Ok("by subject"));
        }
    }

    /// The same certificate with its ECDSA signature (r, s) written as
    /// (r, n - s), which anybody can do and is as valid (decision 0062).
    fn twin_of(certificate: &X509) -> X509 {
        let mut order = BigNum::new().unwrap();
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        group
            .order(&mut order, &mut BigNumContext::new().unwrap())
            .unwrap();
        let before = certificate.signature().as_slice();
        let signature = EcdsaSig::from_der(before).unwrap();
        let r = signature.r().to_owned().unwrap();
        let after = EcdsaSig::from_private_components(r, &order - signature.s()).unwrap();
        let after = after.to_der().unwrap();
        let der = certificate.to_der().unwrap();
        // SEQUENCE, its length in two bytes, what is signed and its algorithm,
        // and a BIT STRING of less than 128 bytes with the signature.
        assert_eq!(der[..2], [0x30, 0x82]);
        let mut inside = der[4..der.len() - before.len() - 3].to_vec();
        inside.extend([0x03, after.len() as u8 + 1, 0]);
        inside.extend(after);
        let mut twin = vec![0x30, 0x82];
        twin.extend((inside.len() as u16).to_be_bytes());
        twin.extend(inside);
        X509::from_der(&twin).unwrap()
    }

    #[test]
    fn the_twin_of_a_certificate_escapes_a_fingerprint_and_not_a_serial_number() {
        let authority = Identity::authority("the authority", (-1, 1)).unwrap();
        let stolen = authority.issue("app", (-1, 1)).unwrap();
        let stolen = stolen.certificate();
        let (twin, pem) = (twin_of(stolen), authority.certificate_pem().unwrap());
        let key = authority.certificate().public_key().unwrap();
        assert!(twin.verify(&key).unwrap());

        let mut clients = Clients::default();
        let like = stolen.to_pem().unwrap();
        clients.enrol(
            "app",
            Enrolment::issuer_and_subject_of(&like, &pem).unwrap(),
        );
        assert!(!clients.denies_what_can_be_rewritten());
        clients.deny(Enrolment::Fingerprint(sha256(&stolen.to_der().unwrap())));
        assert_eq!(client_of(&clients, stolen), Err("is denied"));
        assert_eq!(client_of(&clients, &twin).as_deref(), Ok("app"));
        assert!(clients.denies_what_can_be_rewritten());

        let serial = serial_of(stolen);
        clients.deny(Enrolment::issuer_and_serial_number(&pem, &serial, &pem).unwrap());
        assert_eq!(client_of(&clients, &twin), Err("is denied"));
    }

    #[test]
    fn a_client_is_of_the_tenant_it_is_put_in_or_of_the_default_one() {
        let mut clients = Clients::default();
        for (number, name) in ["app", "lab", "old"].into_iter().enumerate() {
            clients.enrol(name, Enrolment::Fingerprint([number as u8; 32]));
            clients.allow_made_users(name, Vec::new());
        }
        clients.put_in("app", "acme");
        clients.put_in("old", DEFAULT_TENANT);
        let of = ["app", "lab", "old"].map(|name| clients.tenant_of(name));
        assert_eq!(of, ["acme", DEFAULT_TENANT, DEFAULT_TENANT]);
        assert_eq!(clients.in_tenant("acme"), ["app"]);
        assert_eq!(clients.in_tenant(DEFAULT_TENANT), ["lab", "old"]);
        // What has to be asked of the catalogue.
        assert_eq!(Vec::from_iter(clients.tenants()), ["acme"]);
        assert!(clients.making_users().contains(&("acme", "app")));
        // A change of tenant is a change of the file, and is audited.
        let written = clients.written(&WrittenPermissions::default());
        assert!(
            written[0]
                .0
                .starts_with("client \"app\" of the tenant acme, ")
        );
        assert!(written[2].0.starts_with("client \"lab\", "));
    }

    #[test]
    fn what_is_written_of_a_client_has_no_secret_in_its_text() {
        let mut clients = Clients::default();
        let mut permissions = WrittenPermissions::default();
        clients.enrol("app", Enrolment::Fingerprint([0xAB; 32]));
        permissions.allow("app", vec![Operation::Create, Operation::Get]);
        permissions.allow_processing_with("app", vec![State::Deactivated]);
        let hash = PasswordHash::with("the password", 1).unwrap();
        clients.add_user("app", "ana", hash.clone()).unwrap();
        clients.deny(Enrolment::Fingerprint([0xCD; 32]));
        let written = clients.written(&permissions);
        let texts: Vec<&str> = written.iter().map(|(text, _)| text.as_str()).collect();
        assert!(texts[0].starts_with("client \"app\", certificate SHA-256 abab"));
        assert!(texts[0].contains("may ask for Create, Get;"), "{texts:?}");
        assert!(texts[0].ends_with("not Active: Deactivated"), "{texts:?}");
        assert_eq!(texts[1], "user \"ana\" of client \"app\"");
        assert!(texts[2].starts_with("denied: certificate SHA-256 cdcd"));
        assert_eq!(written[1].1, hash.text());
        assert!(texts.iter().all(|text| !text.contains("pbkdf2")));
    }
}
