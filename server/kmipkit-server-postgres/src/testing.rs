//! For tests that need the catalogue: a PostgreSQL to run them on, and a
//! schema of its own for each.
//!
//! The tests do not start a database. They read where one is from the
//! variable [`VARIABLE`], and **fail** without it, with a message that
//! says what to do: a test that is skipped in silence proves nothing.

use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, PoisonError};

use kmipkit_server_core::store::StoreError;
use postgres::config::Host;

use crate::{PgStore, PostgresConfig};

/// The variable that says where the PostgreSQL of the tests is: a
/// connection URL, as `scripts/test-postgres.sh start` prints it.
pub const VARIABLE: &str = "KMIPKIT_SERVER_TEST_POSTGRES";

/// The variable that says how to run the programs of that PostgreSQL
/// (`pg_dump`, `pg_restore`), which are beside it: what goes before their name.
pub const TOOLS: &str = "KMIPKIT_SERVER_TEST_POSTGRES_TOOLS";

/// An empty catalogue for one test: a schema with a name of its own, which
/// is removed when this is dropped. Tests can run at once.
pub struct TestCatalogue {
    config: PostgresConfig,
    /// The connection of [`look`](TestCatalogue::look).
    kept: Mutex<Option<postgres::Client>>,
    /// The database it is in, if it was made for it.
    database: Option<String>,
}

fn random_name() -> String {
    // Random enough for two tests, or two runs, never to share one.
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    format!("t_{random:016x}")
}

/// Runs a program of PostgreSQL, with `input`, as whoever administers it does.
fn tool(config: &PostgresConfig, arguments: &[&str], input: &[u8]) -> Output {
    let tools = std::env::var(TOOLS).unwrap_or_else(|_| {
        panic!(
            "{TOOLS} is not set: these tests run pg_dump and pg_restore. \
             scripts/test-postgres.sh start sets it (docs/catalogue.md, \"Running the tests\")"
        )
    });
    let mut words = tools.split_whitespace().chain(arguments.iter().copied());
    let mut program = Command::new(words.next().expect("a program"));
    program.args(words).args(["--username", &config.user]);
    program.args(["--dbname", &config.database]);
    let program = program.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut running = program.stderr(Stdio::piped()).spawn().expect("it runs");
    let mut stdin = running.stdin.take().expect("its input");
    // It may end before it reads it whole.
    std::thread::scope(|scope| {
        scope.spawn(move || stdin.write_all(input).ok());
        running.wait_with_output().expect("it ends")
    })
}

impl TestCatalogue {
    /// A new empty catalogue, in the PostgreSQL of [`VARIABLE`].
    ///
    /// # Panics
    ///
    /// If the variable is not set or cannot be read, with what to do.
    #[allow(clippy::new_without_default)]
    pub fn new() -> TestCatalogue {
        let mut config = match settings(std::env::var(VARIABLE).ok().as_deref()) {
            Ok(config) => config,
            Err(what_to_do) => panic!("{what_to_do}"),
        };
        config.schema = random_name();
        TestCatalogue {
            config,
            database: None,
            kept: Mutex::default(),
        }
    }

    /// The place for a copy of this one: the same schema, which is not there,
    /// in a new database.
    pub fn elsewhere(&self) -> TestCatalogue {
        let mut config = self.config.clone();
        config.database = random_name();
        let made = format!("CREATE DATABASE \"{}\"", config.database);
        self.client().batch_execute(&made).expect("a database");
        TestCatalogue {
            database: Some(config.database.clone()),
            config,
            kept: Mutex::default(),
        }
    }

    /// A copy, made as docs/backup.md says.
    pub fn copy(&self) -> Vec<u8> {
        let schema = format!("--schema={}", self.config.schema);
        let made = tool(&self.config, &["pg_dump", "--format=custom", &schema], &[]);
        let said = String::from_utf8_lossy(&made.stderr);
        assert!(made.status.success(), "{said}");
        made.stdout
    }

    /// Whether `pg_restore` restores a copy here with these options.
    pub fn restores(&self, copy: &[u8], options: &[&str]) -> bool {
        let arguments = [&["pg_restore"], options].concat();
        tool(&self.config, &arguments, copy).status.success()
    }

    /// Puts a copy in the place of what there is, as docs/backup.md says.
    pub fn restore(&self, copy: &[u8]) {
        self.lose();
        let options = ["--single-transaction", "--exit-on-error"];
        assert!(self.restores(copy, &options), "it is restored");
    }

    /// Loses the catalogue.
    pub fn lose(&self) {
        let schema = &self.config.schema;
        let lost = format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE");
        self.client().batch_execute(&lost).expect("it is dropped");
    }

    /// The settings of this catalogue.
    pub fn config(&self) -> &PostgresConfig {
        &self.config
    }

    /// Opens it as a server with that plugin would.
    pub fn open(&self, plugin: &str) -> Result<PgStore, StoreError> {
        PgStore::open(&self.config, plugin)
    }

    /// A connection to look at the tables behind the store's back.
    pub fn client(&self) -> postgres::Client {
        client(&self.config).expect("connecting to the PostgreSQL of the tests")
    }

    /// The same, but with one connection that is kept: a test looks many
    /// times, and to connect takes longer than to look.
    pub fn look<T>(&self, work: impl FnOnce(&mut postgres::Client) -> T) -> T {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        work(kept.get_or_insert_with(|| self.client()))
    }
}

impl Drop for TestCatalogue {
    fn drop(&mut self) {
        // The name is ours, made in `new`. If this fails the schema stays
        // in a database that is thrown away anyway.
        if let Ok(mut client) = client(&self.config) {
            let _ = client.batch_execute(&format!(
                "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
                self.config.schema
            ));
        }
        let Some(database) = &self.database else {
            return;
        };
        if let Ok(config) = settings(std::env::var(VARIABLE).ok().as_deref())
            && let Ok(mut client) = client(&config)
        {
            let _ = client.batch_execute(&format!("DROP DATABASE \"{database}\" WITH (FORCE)"));
        }
    }
}

/// A connection made as the store makes its own, with the schema of the
/// settings as its search path.
pub fn client(config: &PostgresConfig) -> Result<postgres::Client, StoreError> {
    config.connection()?.connect()
}

/// The settings the variable gives, or what to tell who runs the tests.
fn settings(variable: Option<&str>) -> Result<PostgresConfig, String> {
    let how = format!(
        "These tests need a PostgreSQL and do not start one. From the root of the repository:\n\
         \n    eval \"$(scripts/test-postgres.sh start)\"\n\n\
         and run them again. It starts PostgreSQL in a container and sets {VARIABLE} \
         (docs/catalogue.md, \"Running the tests\")."
    );
    let Some(url) = variable else {
        return Err(format!("{VARIABLE} is not set. {how}"));
    };
    // Read by the library, not by hand. The text is not repeated in the
    // message: it has a password.
    let unreadable = || format!("{VARIABLE} is not a connection URL of PostgreSQL. {how}");
    let parsed: postgres::Config = url.parse().map_err(|_| unreadable())?;
    let host = match parsed.get_hosts() {
        [Host::Tcp(host)] => host.clone(),
        [Host::Unix(folder)] => folder.to_string_lossy().into_owned(),
        _ => return Err(unreadable()),
    };
    let password = parsed.get_password().map(String::from_utf8_lossy);
    let mut config = PostgresConfig::new(
        host,
        parsed.get_dbname().ok_or_else(unreadable)?,
        parsed.get_user().ok_or_else(unreadable)?,
        password.ok_or_else(unreadable)?.into_owned(),
    );
    if let [port] = parsed.get_ports() {
        config.port = *port;
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_the_variable_the_tests_fail_and_say_what_to_do() {
        let message = settings(None).expect_err("no variable, no tests");
        assert!(message.starts_with("KMIPKIT_SERVER_TEST_POSTGRES is not set."));
        assert!(message.contains("scripts/test-postgres.sh start"));
        assert!(message.contains("docs/catalogue.md"));
    }

    #[test]
    fn a_variable_that_cannot_be_read_does_not_show_its_password() {
        for bad in [
            "",
            "postgresql://kmipkit:hunter2-MARK@127.0.0.1:port/kmipkit",
            "postgresql://kmipkit:hunter2-MARK@127.0.0.1:15432",
            "host=127.0.0.1 password=hunter2-MARK frobnicate=1",
            "postgresql://127.0.0.1/kmipkit?password=hunter2-MARK",
        ] {
            let message = settings(Some(bad)).expect_err(bad);
            assert!(!message.contains("hunter2"), "{bad}");
            assert!(message.contains("scripts/test-postgres.sh start"), "{bad}");
        }
    }

    #[test]
    fn the_variable_is_read_whole() {
        let url = "postgresql://kmipkit:0123abcd@127.0.0.1:15432/catalogue";
        let config = settings(Some(url)).expect("a good URL");
        assert_eq!(
            (config.host.as_str(), config.port, config.database.as_str()),
            ("127.0.0.1", 15432, "catalogue")
        );
        assert_eq!(config.user, "kmipkit");
        assert_eq!(config.password.as_str(), "0123abcd");
    }
}
