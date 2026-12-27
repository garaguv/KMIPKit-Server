//! Where the catalogue is, and how the server connects to it.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use kmipkit::Secret;
use kmipkit_server_core::store::StoreError;
use kmipkit_server_core::store::chain::AuditKey;
use openssl::ssl::{SslConnector, SslMethod, SslVersion};
use postgres::Client;
use postgres::config::SslMode;
use postgres_openssl::MakeTlsConnector;

/// The settings of the catalogue on PostgreSQL. `docs/configuration.md` has
/// the table of them.
///
/// `Debug` does not show the password.
#[derive(Debug, Clone)]
pub struct PostgresConfig {
    /// The name or address of the server, or the folder of its Unix
    /// socket (it starts with `/`).
    pub host: String,
    /// Its port. 5432 unless told.
    pub port: u16,
    /// The database.
    pub database: String,
    /// The role the server connects as.
    pub user: String,
    /// Its password.
    pub password: Secret<String>,
    /// The schema of the catalogue, made if it is not there. `kmipkit`
    /// unless told. Lower-case letters, digits and `_`, 63 at most, not
    /// starting with a digit.
    pub schema: String,
    /// The authorities that may have signed the certificate of the server,
    /// in a PEM file. They are added to those of the system. Giving it
    /// asks for TLS even when the server is local.
    pub ca_file: Option<PathBuf>,
    /// How long connecting may take. Ten seconds unless told.
    pub connect_timeout: Duration,
    /// How long PostgreSQL may take for one statement. Then it cancels it,
    /// and nothing of its transaction is saved. PostgreSQL takes the limit
    /// away from a commit, and the store from the changes of the schema.
    /// Thirty seconds unless told.
    pub statement_timeout: Duration,
    /// How many connections stay open when nobody uses them. Four unless
    /// told.
    pub idle_connections: usize,
    /// Whether a new timeline of PostgreSQL is taken as a copy that was
    /// restored ([`restored`](kmipkit_server_core::store::Store::restored)).
    /// Going back to a point in time begins one, and so does a standby that
    /// takes the place of its primary. True unless told.
    pub new_timeline_is_a_restore: bool,
    /// The key of the chain of the audit trail. None unless told. A
    /// catalogue keeps for good the one it was first opened with, or none.
    pub audit_key: AuditKey,
}

impl PostgresConfig {
    /// The settings for a server, with the defaults for the rest.
    pub fn new(
        host: impl Into<String>,
        database: impl Into<String>,
        user: impl Into<String>,
        password: impl Into<Secret<String>>,
    ) -> PostgresConfig {
        PostgresConfig {
            host: host.into(),
            port: 5432,
            database: database.into(),
            user: user.into(),
            password: password.into(),
            schema: "kmipkit".to_owned(),
            ca_file: None,
            connect_timeout: Duration::from_secs(10),
            statement_timeout: Duration::from_secs(30),
            idle_connections: 4,
            new_timeline_is_a_restore: true,
            audit_key: AuditKey::default(),
        }
    }

    /// Whether the connection goes over TLS.
    ///
    /// Always, unless the server is local: a Unix socket, or a loopback
    /// address written as such (`127.0.0.1`, `::1`). A name is never local,
    /// `localhost` included: what a name resolves to is not this program's
    /// to know. No setting turns TLS off for a server that is not local.
    pub(crate) fn ssl_mode(&self) -> SslMode {
        let loopback = self
            .host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback());
        if self.host.starts_with('/') || (loopback && self.ca_file.is_none()) {
            // PostgreSQL has no TLS over a Unix socket.
            SslMode::Disable
        } else {
            // With this connector, `Require` also checks the certificate
            // and the name in it.
            SslMode::Require
        }
    }

    /// Whether a store could be opened with these settings, as far as they
    /// say it: it connects to nothing.
    pub fn check(&self) -> Result<(), StoreError> {
        self.connection().map(drop)
    }

    /// What every connection of the store is made with.
    pub(crate) fn connection(&self) -> Result<Connection, StoreError> {
        if !valid_schema(&self.schema) {
            return Err(StoreError::Invalid(
                "the name of the schema: lower-case letters, digits and '_', 63 at most, not \
                 starting with a digit"
                    .to_owned(),
            ));
        }
        let mut tls = SslConnector::builder(SslMethod::tls_client()).map_err(tls_error)?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(tls_error)?;
        if let Some(ca_file) = &self.ca_file {
            tls.set_ca_file(ca_file).map_err(|_| {
                StoreError::Invalid(
                    "the CA file of the catalogue: it cannot be read as PEM certificates"
                        .to_owned(),
                )
            })?;
        }
        let mut config = postgres::Config::new();
        config
            .host(&self.host)
            .port(self.port)
            .dbname(&self.database)
            .user(&self.user)
            .password(self.password.as_bytes())
            // Seen in `pg_stat_activity`: which server, of which catalogue.
            .application_name(&format!("kmipkit-server/{}", self.schema))
            .connect_timeout(self.connect_timeout)
            .ssl_mode(self.ssl_mode())
            // The other end may be gone without a word, its machine or the
            // network with it: whoever is left finds out in 40 seconds, and not
            // in the two hours a system waits. What a node had locked is free
            // then, and it is no longer taken for alive.
            .keepalives_idle(Duration::from_secs(20))
            .keepalives_interval(Duration::from_secs(5))
            .keepalives_retries(4)
            // The schema of the catalogue and nothing else: no table of
            // `public` can stand in for one of ours. The name was checked
            // above: it is the one text of a setting that is written
            // inside a statement.
            .options(&format!(
                "-c search_path={} -c statement_timeout={} -c tcp_keepalives_idle=20 \
                 -c tcp_keepalives_interval=5 -c tcp_keepalives_count=4",
                self.schema,
                // In milliseconds, and 0 is no limit.
                self.statement_timeout.as_millis().max(1)
            ));
        Ok(Connection {
            config,
            tls: MakeTlsConnector::new(tls.build()),
        })
    }
}

/// How to connect: the same for every connection of a store.
pub(crate) struct Connection {
    config: postgres::Config,
    tls: MakeTlsConnector,
}

impl Connection {
    pub(crate) fn connect(&self) -> Result<Client, StoreError> {
        self.config.connect(self.tls.clone()).map_err(unavailable)
    }
}

fn valid_schema(name: &str) -> bool {
    let mut characters = name.chars();
    let first = characters.next();
    name.len() <= 63
        && first.is_some_and(|first| first.is_ascii_lowercase() || first == '_')
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn tls_error(error: openssl::error::ErrorStack) -> StoreError {
    StoreError::Unavailable(format!("TLS could not be set up: {error}"))
}

/// What the operator's log gets of an error of PostgreSQL: the code and the
/// first line of the server, or the failure of the connection. Never the
/// detail of the server, which may repeat the values of a row, and the
/// password is in none of them.
pub(crate) fn unavailable(error: postgres::Error) -> StoreError {
    StoreError::Unavailable(match error.as_db_error() {
        Some(database) => format!(
            "PostgreSQL answered {}: {}",
            database.code().code(),
            database.message()
        ),
        None => format!("PostgreSQL: {}", chain(&error)),
    })
}

/// An error and what caused it, in one line.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(host: &str, ca_file: Option<&str>) -> SslMode {
        let mut config = PostgresConfig::new(host, "kmipkit", "kmipkit", "secret");
        config.ca_file = ca_file.map(PathBuf::from);
        config.ssl_mode()
    }

    #[test]
    fn a_server_that_is_not_local_is_always_spoken_to_over_tls() {
        for host in [
            "db.example.com",
            "localhost",
            "postgres",
            "10.0.0.5",
            "192.168.1.20",
            "0.0.0.0",
            "::",
            "2001:db8::1",
            "127.0.0.1.example.com",
            "",
        ] {
            assert_eq!(mode(host, None), SslMode::Require, "{host}");
            assert_eq!(mode(host, Some("ca.pem")), SslMode::Require, "{host}");
        }
    }

    #[test]
    fn a_local_server_needs_no_tls_and_can_have_it() {
        for host in ["127.0.0.1", "127.8.9.10", "::1"] {
            assert_eq!(mode(host, None), SslMode::Disable, "{host}");
            assert_eq!(mode(host, Some("ca.pem")), SslMode::Require, "{host}");
        }
        assert_eq!(mode("/var/run/postgresql", None), SslMode::Disable);
        assert_eq!(
            mode("/var/run/postgresql", Some("ca.pem")),
            SslMode::Disable
        );
    }

    #[test]
    fn the_name_of_the_schema_is_a_plain_identifier() {
        for good in ["kmipkit", "_x", "t_0123456789abcdef", &"a".repeat(63)] {
            assert!(valid_schema(good), "{good}");
        }
        for bad in [
            "",
            "Kmipkit",
            "1kmipkit",
            "kmip-kit",
            "kmip kit",
            "kmipkit;",
            "a\"b",
            "a,public",
            "ñ",
            &"a".repeat(64),
        ] {
            assert!(!valid_schema(bad), "{bad}");
            let mut config = PostgresConfig::new("127.0.0.1", "kmipkit", "kmipkit", "secret");
            config.schema = bad.to_owned();
            assert!(
                matches!(config.connection(), Err(StoreError::Invalid(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_password_is_not_in_what_the_settings_print() {
        let config = PostgresConfig::new("127.0.0.1", "kmipkit", "kmipkit", "hunter2-MARK");
        assert!(!format!("{config:?}").contains("hunter2"));
        assert!(!format!("{config:#?}").contains("hunter2"));
    }
}
