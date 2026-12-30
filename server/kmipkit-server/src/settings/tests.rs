//! The table and the reader of the file say the same. Nothing here has a list
//! of the settings: the files are made from the table, and what the reader looks
//! for in them it says itself (`config::ASKED`).

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use kmipkit::spec::Enumeration as _;
use kmipkit_plugin_fake::FakePlugin;
use kmipkit_server_core::door::MAKE_USERS;

use super::*;
use crate::audit::Outside;
use crate::config::{self, ASKED, Config};
use crate::configuration::finding;
use crate::configuration::tests::node;
use crate::lab::Lab;
use crate::this_program::PRODUCT;

/// What the reader does not take, with everything inside: a program that was built
/// without the console refuses all of it (decision 0100).
const NOT_READ_YET: &[&str] = match config::HAS_CONSOLE {
    true => &[],
    false => &["console", "clients[].console"],
};

fn is_read(setting: &Setting) -> bool {
    let is_of = |id: &str| setting.id() == id || setting.id().starts_with(&format!("{id}."));
    !NOT_READ_YET.iter().copied().any(is_of)
}

/// The plugins of this program, and one that does not describe its settings.
pub(crate) fn plugins() -> &'static [BuiltIn] {
    let mut plugins: Vec<BuiltIn> = Vec::new();
    for one in PRODUCT.plugins {
        plugins.push(BuiltIn { ..*one });
    }
    plugins.push(BuiltIn {
        plugin: || Box::new(FakePlugin::new()),
        check: |_| Ok(()),
        files: &[],
        secret_files: &["pin_file"],
        about: "It is for the tests.",
        settings: None,
    });
    plugins.leak()
}

/// How many files have between them every setting: one for each case of
/// `plugin.settings`, which are more than the ways to enrol a certificate.
const TURNS: usize = 4;

/// The hash of a password, that of the example of the page.
pub(crate) const HASH: &str =
    "$pbkdf2-sha256$i=600000$wMIia0SoV/cQuBiVHmW4Zw$SUI2vlMPiN0cUe2gLJpQNOlDfdgPte7fwPiAjE3hMGs";

/// A folder with what the files name, and the table.
pub(crate) struct Files {
    pub(crate) folder: PathBuf,
    pub(crate) plugins: &'static [BuiltIn],
    pub(crate) table: Setting,
}

impl Drop for Files {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.folder).ok();
    }
}

impl Files {
    pub(crate) fn new(test: &str) -> Files {
        let name = format!("kmipkit-file-{test}-{}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        Lab::make(&folder).unwrap();
        let files = Files {
            folder,
            plugins: plugins(),
            table: file_of(plugins()),
        };
        files.write("password", "the password\n", 0o600);
        files.write("audit.key", &"5a".repeat(32), 0o600);
        files
    }

    pub(crate) fn write(&self, name: &str, text: &str, mode: u32) {
        let file = self.folder.join(name);
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, PermissionsExt::from_mode(mode)).unwrap();
    }

    pub(crate) fn read(&self, file: &Value) -> Result<Config, String> {
        config::read(node(file), &self.folder, self.plugins, false)
    }

    /// The place of the error of a file, and all of it.
    fn wrong(&self, file: &Value) -> (String, String) {
        let error = self.read(file).err();
        let error = error.unwrap_or_else(|| panic!("it is valid: {file}"));
        let place = finding(&error)["path"].as_str().map(str::to_owned);
        (
            place.unwrap_or_else(|| panic!("of no setting: {error}")),
            error,
        )
    }

    /// Every setting, but for those that exclude each other: each turn has others
    /// of them.
    pub(crate) fn whole(&self, turn: usize) -> Value {
        let mut file = Map::new();
        for setting in inside(&self.table) {
            self.add(setting, turn, &mut file);
        }
        file.into()
    }

    fn add(&self, setting: &Setting, turn: usize, block: &mut Map<String, Value>) {
        // The first case is that of a plugin in a process of its own.
        let of_a_process = setting.path() == "plugin.process" || needs(setting, "plugin.process");
        if !is_read(setting) || (of_a_process && turn != 0) {
            return;
        }
        match &setting.within {
            Within::Options(_, options) => self.add(&options[turn % options.len()], turn, block),
            Within::Cases(cases) => {
                assert_eq!((cases.len(), &*cases[0].name), (TURNS, "process"));
                self.add(&cases[turn].setting, turn, block);
            }
            _ => {
                let key = setting.key().unwrap().to_owned();
                block.insert(key, self.sample(setting, turn));
            }
        }
    }

    /// A value that is valid. A setting that needs another than its kind gives has
    /// it here, by its name.
    fn sample(&self, setting: &Setting, turn: usize) -> Value {
        if let Some(default) = setting.said.get("default") {
            return default.clone();
        }
        let choices = |one: &Setting| one.said["choices"].as_array().cloned().unwrap();
        match (setting.kind(), setting.within()) {
            ("integer" | "duration" | "size", _) => 1.into(),
            ("choice", _) => choices(setting)[0]["value"].clone(),
            ("address", _) => "127.0.0.1:0".into(),
            ("fingerprint", _) => "a5".repeat(32).into(),
            ("secret", _) => HASH.into(),
            // Those of the software plugin, for the server to have one without
            // the process too.
            ("free", _) => json!({"master_keys": [{"number": 1, "file": "/k"}], "seal_with": 1}),
            ("list", Within::Items(item)) if item.kind() == "choice" => {
                let all = choices(item).into_iter();
                all.map(|one| one["value"].clone()).collect()
            }
            ("list", Within::Items(item)) => json!([self.sample(item, turn)]),
            ("block", Within::Settings(settings)) => {
                let mut block = Map::new();
                for one in settings {
                    self.add(one, turn, &mut block);
                }
                block.into()
            }
            ("file" | "text", _) => match setting.id() {
                "listen.certificate_file" => "test-server.pem",
                "listen.key_file" => "test-server.key",
                "listen.proxy_protocol_from[]" => "10.0.0.5",
                "catalogue.password_file" => "password",
                "audit.key_file" => "audit.key",
                "clients[].issuer_and_subject_of" => "clients/test-client-1.pem",
                "authorities[].subject.C[]" => "ES",
                "authorities[].ip_addresses[]" => "192.0.2.0/24",
                "plugin.process.socket" => "/run/plugin/plugin.sock",
                "plugin.name" => ["software", "software", "kmip", "fake"][turn],
                "plugin.settings(kmip).profile" => "cosmian_kms/5.30.0",
                id if id.ends_with("serial_number") => "0A:1B",
                _ if setting.is_opened() => "clients/test-ca.pem",
                _ => "something",
            }
            .into(),
            other => panic!("{}: no value for a {}", setting.id(), other.0),
        }
    }

    /// Calls `look` with each setting that some file has, its place there, and that
    /// file.
    pub(crate) fn each(&self, mut look: impl FnMut(&Setting, &str, &Value)) {
        for turn in 0..TURNS {
            let file = self.whole(turn);
            let is_written = |setting: &&Setting| {
                let (_, case) = setting
                    .id()
                    .split_once("plugin.settings(")
                    .unwrap_or_default();
                let names = ["process", "software", "kmip", "other"];
                let is_the_case = case.is_empty() || case.starts_with(names[turn]);
                // These two are one of others, which are the ones written.
                is_the_case && !["one_of", "cases"].contains(&setting.kind())
            };
            for setting in all(&self.table).into_iter().filter(is_written) {
                let place = setting.path().replace("[]", "[0]");
                if file.pointer(&pointer(&place)).is_some() && is_read(setting) {
                    look(setting, &place, &file);
                }
            }
        }
    }
}

/// The settings of a block.
fn inside(setting: &Setting) -> &[Setting] {
    match &setting.within {
        Within::Settings(settings) => settings,
        _ => &[],
    }
}

/// A setting and everything that is inside.
fn all(setting: &Setting) -> Vec<&Setting> {
    let within: Vec<&Setting> = match &setting.within {
        Within::Nothing => Vec::new(),
        Within::Settings(settings) | Within::Options(_, settings) => settings.iter().collect(),
        Within::Items(item) => vec![item],
        Within::Cases(cases) => cases.iter().map(|case| &case.setting).collect(),
    };
    let within = within.into_iter().flat_map(all);
    std::iter::once(setting).chain(within).collect()
}

fn needs(setting: &Setting, path: &str) -> bool {
    let needs = setting.said.get("needs").and_then(Value::as_array);
    needs.is_some_and(|needs| needs.iter().any(|one| one == path))
}

/// A place, `clients[0].name`, as JSON has it: `/clients/0/name`.
fn pointer(place: &str) -> String {
    format!(
        "/{}",
        place.replace('[', "/").replace(']', "").replace('.', "/")
    )
}

/// The file with this value at a place, or without the setting.
pub(crate) fn with(file: &Value, place: &str, value: Option<Value>) -> Value {
    let mut file = file.clone();
    let place = pointer(place);
    let (block, key) = place.rsplit_once('/').unwrap();
    match (file.pointer_mut(block).unwrap(), value) {
        (Value::Object(fields), Some(value)) => drop(fields.insert(key.to_owned(), value)),
        (Value::Object(fields), None) => drop(fields.remove(key)),
        (Value::Array(items), Some(value)) => items[key.parse::<usize>().unwrap()] = value,
        (Value::Array(items), None) => drop(items.remove(key.parse().unwrap())),
        _ => panic!("{block}: nothing is inside"),
    }
    file
}

/// The two numbers of a master key go together, and a client that has users made
/// by KMIP may not have the longest name.
fn with_what_it_takes(file: &Value, setting: &Setting, place: &str, value: Value) -> Value {
    let file = with(file, place, Some(value.clone()));
    match setting.id() {
        "plugin.settings(software).seal_with" => {
            with(&file, "plugin.settings.master_keys[0].number", Some(value))
        }
        "plugin.settings(software).master_keys[].number" => {
            with(&file, "plugin.settings.seal_with", Some(value))
        }
        // And an authority names its clients.
        "clients[].name" => {
            let file = with(&file, "clients[0].kmip_users", None);
            with(&file, "authorities", None)
        }
        // The console is for a client of `default` alone.
        "clients[].tenant" => with(&file, "clients[0].console", None),
        // A session does not last longer with no request than at most.
        "console.session_idle_seconds" => with(
            &file,
            "console.session_longest_seconds",
            Some(86_400.into()),
        ),
        "console.session_longest_seconds" => {
            with(&file, "console.session_idle_seconds", Some(1.into()))
        }
        // One user has not the place of everybody.
        "console.sessions_per_user" => with(&file, "console.max_sessions", Some(10_000.into())),
        "console.max_sessions" => with(&file, "console.sessions_per_user", Some(1.into())),
        _ => file,
    }
}

/// What the server does with a file, as text: two files that say the same give the
/// same.
fn done(config: Config) -> String {
    let mut door = config.door.clone();
    if door.tls13_suites.is_empty() {
        door.tls13_suites = kmipkit_server_core::door::SUITES.map(str::to_owned).into();
    }
    let clients = config.written();
    let sent = config.audit.as_ref().map(|outside| match outside {
        Outside::Stdout => "stdout".to_owned(),
        Outside::File(file) => file.display().to_string(),
    });
    let settings = config.plugin.settings.as_str();
    let plugin = match config.plugin.name.as_str() {
        _ if config.plugin.process.is_some() => settings.to_owned(),
        "software" => format!(
            "{:?}",
            kmipkit_plugin_software::Settings::from_json(settings)
        ),
        "kmip" => format!("{:?}", kmipkit_plugin_kmip::Settings::from_json(settings)),
        _ => settings.to_owned(),
    };
    let process = config.plugin.process.map(|one| (one.socket, one.limits));
    let (core, catalogue) = (config.core, config.catalogue);
    let rest = (config.status_socket, config.metrics, config.log_level);
    let rest = (rest, config.console);
    format!("{door:?} {clients:?} {sent:?} {plugin} {process:?} {core:?} {catalogue:?} {rest:?}")
}

#[test]
fn the_reader_takes_what_is_described_and_nothing_else() {
    let files = Files::new("taken");
    ASKED.take();
    for turn in 0..TURNS {
        // What it does not take is an error.
        let read = files.read(&files.whole(turn));
        read.map(drop)
            .unwrap_or_else(|error| panic!("{turn}: {error}"));
    }
    let asked = ASKED.take().into_iter();
    let mut asked: BTreeSet<String> = asked.map(|place| place.replace("[0]", "[]")).collect();
    if !config::HAS_CONSOLE {
        // A program without the console looks for these to refuse them.
        asked.retain(|place| !NOT_READ_YET.contains(&place.as_str()));
    }
    let in_the_file = |setting: &&Setting| {
        let is_of_a_plugin = setting.path().starts_with("plugin.settings.");
        setting.key().is_some() && is_read(setting) && !is_of_a_plugin
    };
    let described = all(&files.table).into_iter().filter(in_the_file);
    let described: BTreeSet<String> = described.map(|one| one.path().to_owned()).collect();
    let only = |these: &BTreeSet<String>, those: &BTreeSet<String>| {
        these.difference(those).cloned().collect::<Vec<String>>()
    };
    let (new, gone) = (only(&asked, &described), only(&described, &asked));
    assert!(
        new.is_empty(),
        "the reader takes these, and settings/table.rs has not them, or NOT_READ_YET still has: {new:?}"
    );
    assert!(
        gone.is_empty(),
        "settings/table.rs has these, and no reader takes them: {gone:?}"
    );

    // Those of a plugin, the plugin takes.
    let of = |plugin: &str| -> BTreeSet<&str> {
        let id = format!("plugin.settings({plugin})");
        let block = all(&files.table).into_iter().find(|one| one.id() == id);
        inside(block.unwrap())
            .iter()
            .filter_map(Setting::key)
            .collect()
    };
    let software = kmipkit_plugin_software::Settings::NAMES;
    assert_eq!(of("software"), BTreeSet::from(software));
    assert_eq!(
        of("kmip"),
        BTreeSet::from(kmipkit_plugin_kmip::Settings::NAMES)
    );
}

/// For each pattern: texts that fit it, the longest among them, and texts that do
/// not. Nothing here reads a regular expression: that these fit or not is of who
/// writes them.
fn texts(pattern: &str) -> (Vec<String>, Vec<String>) {
    let (good, bad): (&[&str], &[&str]) = match pattern {
        "^[^\\u0000]+$" => (&["é", "a b"], &["", "a\0b"]),
        "^:*([0-9A-Fa-f]:*){1,64}$" => {
            (&[":a::B", &"7".repeat(64)], &[":", "0x1", &"7".repeat(65)])
        }
        "^/[!-~]*$" => (&["/", "/a~!"], &["", "kmip", "/a b", "/é"]),
        "^[a-z_][a-z0-9_]{0,62}$" => (&["_", &"z".repeat(63)], &["", "9a", "A", &"z".repeat(64)]),
        "^.+/[^/]+$" => (
            &["cosmian_kms/5.30.0"],
            &["", "cosmian_kms", "cosmian_kms/"],
        ),
        "^[0-9A-Fa-f:.]+(/[0-9]+)?$" => (
            &["10.0.1.0/24", "::1", "2001:DB8::/32"],
            &["", "balancer.example.com", "10.0.1.0/", "10.0.1.0/24/8"],
        ),
        "^[A-Za-z0-9._-]{1,64}$" => (
            &["acme", "A.b_c-9", &"t".repeat(64)],
            &["", "a b", "é", &"t".repeat(65)],
        ),
        other => panic!("say here what fits {other}, and what does not"),
    };
    let owned = |texts: &[&str]| texts.iter().map(|text| (*text).to_owned()).collect();
    (owned(good), owned(bad))
}

/// The values at the edge of what is described, and those next to them.
fn edges(setting: &Setting) -> (Vec<Value>, Vec<Value>) {
    let said = |name: &str| setting.said.get(name);
    match setting.kind() {
        "integer" | "duration" | "size" => {
            let least = said("minimum").and_then(Value::as_u64).unwrap();
            let most = said("maximum").and_then(Value::as_u64);
            let mut bad = vec![json!(least - 1), json!("1"), json!(true), json!(1.5)];
            bad.extend(most.map(|most| json!(most + 1)));
            (vec![least.into(), most.unwrap_or(u64::MAX).into()], bad)
        }
        "boolean" => (
            vec![true.into(), false.into()],
            vec!["true".into(), 1.into()],
        ),
        "choice" => {
            let choices = said("choices").and_then(Value::as_array).unwrap();
            let each = choices.iter().map(|one| one["value"].clone());
            (each.collect(), vec!["another".into(), json!([])])
        }
        "text" => {
            let (mut good, mut bad) = (Vec::new(), vec![json!({})]);
            if let Some(pattern) = said("pattern").and_then(Value::as_str) {
                let (fit, do_not) = texts(pattern);
                good.extend(fit.into_iter().map(Value::from));
                bad.extend(do_not.into_iter().map(Value::from));
            }
            if let Some(most) = said("max_bytes").and_then(Value::as_u64) {
                // In bytes, and not in letters.
                let half = "é".repeat(most as usize / 2);
                bad.push(format!("{half}a").into());
                good.push(half.into());
            }
            if setting.is("required") {
                bad.push("".into());
            }
            (good, bad)
        }
        "address" => {
            let name = json!("localhost:0");
            let (mut good, mut bad) = (vec![json!("[::1]:0")], vec![json!("127.0.0.1"), json!("")]);
            if setting.is("names") {
                &mut good
            } else {
                &mut bad
            }
            .push(name);
            (good, bad)
        }
        "fingerprint" => {
            let good = ["5F".repeat(32), "5f:".repeat(32)];
            let bad = ["5F".repeat(31), "5F".repeat(33), "xy".repeat(32)];
            (good.map(Value::from).into(), bad.map(Value::from).into())
        }
        "secret" => (
            vec![HASH.into()],
            vec!["a password in the clear".into(), "".into()],
        ),
        "block" => (Vec::new(), vec!["something".into(), json!([])]),
        "list" => {
            let mut bad = vec![json!("something"), json!({})];
            if said("minimum_items") == Some(&1.into()) {
                bad.push(json!([]));
            }
            (Vec::new(), bad)
        }
        // Another test looks at them; and of these nothing is known.
        "file" | "free" => (Vec::new(), Vec::new()),
        other => panic!("{other}: what is at the edge of this kind?"),
    }
}

#[test]
fn what_is_at_the_edge_is_taken_and_what_is_beyond_is_refused() {
    let files = Files::new("edges");
    let mut looked = 0;
    files.each(|setting, place, file| {
        let (good, bad) = edges(setting);
        let is_an_operation = setting.said.contains_key("names_of_kmip");
        for value in good {
            // Every operation is in the file that was read already.
            if !is_an_operation {
                let file = with_what_it_takes(file, setting, place, value.clone());
                let read = files.read(&file).map(drop);
                read.unwrap_or_else(|error| panic!("{}, {value}: {error}", setting.id()));
            }
        }
        for value in bad {
            let file = with(file, place, Some(value.clone()));
            assert!(files.read(&file).is_err(), "{place}: {value} is taken");
            let (at, error) = files.wrong(&file);
            // Of the setting, or of the block that has it.
            assert!(place.starts_with(&at), "{place}, {value}: {error}");
            if at != place && place.starts_with("plugin.settings.") {
                // An item of a list has no key: the list has.
                let list = place
                    .rsplit('.')
                    .next()
                    .and_then(|last| last.split('[').next());
                let names = [setting.key(), Some("master key"), list];
                let says_it = names.into_iter().flatten().any(|name| error.contains(name));
                assert!(says_it, "{place}, {value}: {error}");
            }
            looked += 1;
        }
    });
    assert!(looked > 300, "{looked}");
}

/// What a text of the table says, and none of its fields: a page cannot see it.
#[test]
fn what_only_a_text_says_is_so() {
    let files = Files::new("texts");
    // An authority names its clients.
    let whole = with(&files.whole(0), "authorities", None);
    let name = "clients[0].name";
    let named = |bytes: usize| with(&whole, name, Some("x".repeat(bytes).into()));
    files.read(&named(1016)).map(drop).unwrap();
    assert_eq!(files.wrong(&named(1017)).0, name);
    let of_nobody = with(&whole, "plugin.process.user_id", Some(65_534.into()));
    assert_eq!(files.wrong(&of_nobody).0, "plugin.process");
    let from = "listen.proxy_protocol_from";
    for wrong in ["10.0.1.5/24", "0.0.0.0/0", "::ffff:10.0.0.5"] {
        assert_eq!(
            files.wrong(&with(&whole, from, Some(json!([wrong])))).0,
            from
        );
    }
    // The console shows what every tenant has: a client of one has not got it.
    if config::HAS_CONSOLE {
        let of = |tenant: &str| with(&whole, "clients[0].tenant", Some(tenant.into()));
        files.read(&of("default")).map(drop).unwrap();
        assert_eq!(files.wrong(&of("acme")).0, "clients[0].console");
    }
    // And the operations that a group is not offered are those it may never have.
    let may = "clients[0].kmip_users.groups[0].operations";
    for made in MAKE_USERS.map(|one| one.wire_name()) {
        assert_eq!(files.wrong(&with(&whole, may, Some(json!([made])))).0, may);
    }
}

#[test]
fn no_two_items_have_the_name_that_names_them() {
    let files = Files::new("names");
    files.each(|setting, place, file| {
        if setting.said.contains_key("named_by") {
            let mut items = file.pointer(&pointer(place)).unwrap().clone();
            let first = items[0].clone();
            items.as_array_mut().unwrap().push(first);
            files.wrong(&with(file, place, Some(items)));
        }
    });
}

/// The default of the table is what the server does when the setting is not
/// written; and another value makes it do something else, so this sees it.
#[test]
fn a_default_is_what_there_is_without_the_setting() {
    let files = Files::new("defaults");
    let mut looked = 0;
    files.each(|setting, place, file| {
        let Some(default) = setting.said.get("default") else {
            return;
        };
        // What needs it to be written goes with it.
        let mut file = file.clone();
        for other in all(&files.table) {
            let its = other.path().replace("[]", "[0]");
            if needs(other, setting.path()) && file.pointer(&pointer(&its)).is_some() {
                file = with(&file, &its, None);
            }
        }
        // The console is for a client of `default` alone.
        if setting.id() == "clients[].tenant" {
            file = with(&file, "clients[0].console", None);
        }
        let is_done = |value: Option<Value>| {
            let read = files.read(&with(&file, place, value));
            done(read.unwrap_or_else(|error| panic!("{place}: {error}")))
        };
        let without = is_done(None);
        assert_eq!(is_done(Some(default.clone())), without, "{place}");
        let another = match default {
            Value::Bool(is) => json!(!is),
            Value::Array(items) => json!([items[0]]),
            // One that goes with the rest of the file as it is: a session does not
            // last less than with no request.
            Value::Number(_) => {
                let takes =
                    |one: &Value| files.read(&with(&file, place, Some(one.clone()))).is_ok();
                let found = edges(setting).0.into_iter().find(takes);
                found.unwrap_or_else(|| panic!("{place}: no other value"))
            }
            _ => edges(setting)
                .0
                .into_iter()
                .find(|one| one != default)
                .unwrap(),
        };
        // What it lets, and not what it does: the test of the edges has it.
        if place != "metrics.beyond_this_machine" {
            assert_ne!(is_done(Some(another)), without, "{place}");
        }
        looked += 1;
    });
    assert!(looked > 150, "{looked}");
    let mut beyond = files.whole(0);
    beyond["metrics"] = json!({"address": "192.0.2.1:9464"});
    assert_eq!(files.wrong(&beyond).0, "metrics.address");
    beyond["metrics"]["beyond_this_machine"] = true.into();
    files.read(&beyond).map(drop).unwrap();
}

#[test]
fn what_is_required_or_needed_must_be_there_and_the_rest_need_not() {
    let files = Files::new("required");
    files.each(|setting, place, file| {
        let is_an_item = place.ends_with(']');
        let is_an_option = all(&files.table).into_iter().any(|one| match &one.within {
            Within::Options(_, options) => options.iter().any(|one| one.id() == setting.id()),
            _ => false,
        });
        // What depends on it goes with it.
        let mut without = with(file, place, None);
        if setting.id() == "clients[].operations" {
            // Its users may ask for nothing that it may not.
            without = with(&without, "clients[0].kmip_users", None);
        }
        for other in all(&files.table) {
            let its = other.path().replace("[]", "[0]");
            if needs(other, setting.path()) && without.pointer(&pointer(&its)).is_some() {
                files.wrong(&without);
                without = with(&without, &its, None);
            }
        }
        // One of the options must be there. The list says of its items.
        if is_an_option {
            files.wrong(&without);
        } else if !is_an_item {
            let read = files.read(&without).map(drop);
            let id = setting.id();
            assert_eq!(read.is_err(), setting.is("required"), "{id}: {read:?}");
            let has = |name: &str| setting.said.contains_key(name);
            let holds_without = setting.kind() == "block" && !setting.is("turns_on");
            let says = setting.is("required") || has("default") || has("without") || holds_without;
            assert!(says, "{id}: what happens without it?");
        }
    });
}

#[test]
fn a_file_is_opened_and_private_as_it_is_described() {
    let files = Files::new("files");
    files.each(|setting, place, file| {
        // The files of a plugin, the plugin opens.
        if setting.kind() != "file" || place.starts_with("plugin.settings.") {
            return;
        }
        let read = |name: &str| files.read(&with(file, place, Some(name.into())));
        assert_eq!(
            read("/nowhere/file").is_err(),
            setting.is_opened(),
            "{place}"
        );
        let written = file
            .pointer(&pointer(place))
            .and_then(Value::as_str)
            .unwrap();
        assert_eq!(
            written.starts_with('/'),
            setting.is("whole_path"),
            "{place}"
        );
        if setting.is("whole_path") {
            assert!(read("folder/file").is_err(), "{place}");
        }
        if setting.is_opened() {
            let text = std::fs::read_to_string(files.folder.join(written)).unwrap();
            files.write("open", &text, 0o644);
            assert_eq!(read("open").is_err(), setting.is("private"), "{place}");
        }
    });
}

#[test]
fn each_page_is_there_and_has_the_heading() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");
    for setting in all(&file_of(PRODUCT.plugins))
        .into_iter()
        .filter(|one| is_read(one))
    {
        let page = setting.said["page"].as_str().unwrap();
        let (file, anchor) = page.split_once('#').unwrap_or((page, ""));
        let text = std::fs::read_to_string(format!("{root}{file}")).unwrap();
        let has_it = text
            .lines()
            .filter(|line| line.starts_with('#'))
            .any(|line| {
                let heading = line.trim_start_matches('#').trim().to_lowercase();
                let kept = |letter: &char| letter.is_alphanumeric() || " -_".contains(*letter);
                heading
                    .chars()
                    .filter(kept)
                    .collect::<String>()
                    .replace(' ', "-")
                    == anchor
            });
        assert!(has_it || anchor.is_empty(), "{}: {page}", setting.id());
    }
}

/// What the page is built with is what the server says.
#[test]
fn the_example_of_the_contract_is_what_is_described() {
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../console/api/examples/v1/configuration/description.GET.json"
    );
    let example: Value = serde_json::from_slice(&std::fs::read(example).unwrap()).unwrap();
    let described = describe(PRODUCT.plugins);
    same(&described, &example, "");
    let table = file_of(PRODUCT.plugins);
    let ids: BTreeSet<&str> = all(&table).into_iter().map(Setting::id).collect();
    assert_eq!(ids.len(), all(&table).len(), "two have one id");
}

/// Fails at the first place where the two are not the same.
fn same(described: &Value, example: &Value, at: &str) {
    match (described, example) {
        (Value::Object(one), Value::Object(other)) => {
            let at = one.get("id").and_then(Value::as_str).unwrap_or(at);
            let keys = |fields: &Map<String, Value>| fields.keys().cloned().collect::<Vec<_>>();
            assert_eq!(keys(one), keys(other), "{at}");
            one.iter()
                .for_each(|(key, value)| same(value, &other[key], &format!("{at} {key}")));
        }
        (Value::Array(one), Value::Array(other)) => {
            assert_eq!(one.len(), other.len(), "{at}");
            one.iter()
                .zip(other)
                .for_each(|(one, other)| same(one, other, at));
        }
        _ => assert_eq!(described, example, "{at}"),
    }
}
