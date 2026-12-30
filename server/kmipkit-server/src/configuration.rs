//! What the web console is told of the configuration file: what the server runs
//! with, what of the file waits for a restart, and whether another file would be
//! valid. The answers are those of `getConfiguration` and `validateConfiguration`
//! of `console/api/openapi.yaml`, and the reasons are the points 9 to 13 of
//! `docs/decisions/0101-the-api-of-the-console.md`.
//!
//! **No secret is in an answer.** What `settings.rs` does not describe, or
//! describes as something else than what is written, is taken for one.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::SystemTime;

use kmipkit::Secret;
use kmipkit::codec;
use kmipkit::spec::Tag;
use kmipkit::ttlv::{Ttlv, Value as Item};
use kmipkit_server_core::store::Tenant;
use kmipkit_server_core::store::chain::microseconds;
use openssl::rand::rand_bytes;
use openssl::sha::sha256;
use serde_json::{Map, Value, json};

use crate::config::{self, Node, Said};
use crate::plugin::{BuiltIn, named};
use crate::settings::{self, Case, Setting, Within, under};
use crate::tenant;

/// The largest file that the console may have the server open.
const LARGEST: u64 = 1 << 20;

/// The configuration of a server that runs, and what its file has said since.
pub struct Configuration {
    plugins: &'static [BuiltIn],
    settings: Setting,
    /// The file; a lab has none that it reads again.
    file: Option<PathBuf>,
    /// The file as the errors of [`config::load`] write it.
    called: String,
    folder: PathBuf,
    /// What the server started with.
    start: Secret<String>,
    /// What the versions of this run have, and those of another do not.
    run: String,
    last: Mutex<Reading>,
    /// Held while a proposal is looked at: a large one takes a processor for
    /// seconds, and whoever may only look can send many.
    checking: Mutex<()>,
}

/// The last time that the file was read.
struct Reading {
    /// Of the last one that was good: what it said, which one it was and when.
    text: Secret<String>,
    number: u64,
    at: SystemTime,
    /// The SHA-256 of the file the last time that it was read, good or not. It is
    /// never told: who sees the rest of the file could try secrets against it.
    tried: Option<[u8; 32]>,
}

/// Why a proposed configuration was not looked at: the `code` of the problem.
#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// `bad_request`, with its `errors`.
    BadRequest(Vec<Value>),
    /// `configuration_changed`: it was made from another reading of the file.
    ConfigurationChanged,
    /// `busy`: another one is being looked at.
    Busy,
}

impl Configuration {
    /// That of a server that starts with what was `said`, by `file` unless it is
    /// a lab.
    pub fn new(
        plugins: &'static [BuiltIn],
        file: Option<&Path>,
        said: Said,
    ) -> Result<Configuration, String> {
        let mut run = [0; 8];
        rand_bytes(&mut run).map_err(|error| error.to_string())?;
        let whole = file.map(std::path::absolute).transpose();
        Ok(Configuration {
            plugins,
            settings: settings::file_of(plugins),
            file: whole.map_err(|error| error.to_string())?,
            called: file.map_or_else(String::new, |file| file.display().to_string()),
            folder: said.folder,
            start: said.text.clone(),
            run: format!("{:016x}", u64::from_ne_bytes(run)),
            last: Mutex::new(Reading {
                number: 1,
                at: SystemTime::now(),
                tried: Some(sha256(said.text.as_bytes())),
                text: said.text,
            }),
            checking: Mutex::default(),
        })
    }

    fn last(&self) -> MutexGuard<'_, Reading> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn version(&self, reading: &Reading) -> String {
        format!("r{}-{}", reading.number, self.run)
    }

    /// The SHA-256 of the file as it is now.
    fn now(&self) -> Option<[u8; 32]> {
        let text = std::fs::read(self.file.as_ref()?).ok()?;
        Some(sha256(&Secret::new(text)))
    }

    /// The server was told to read the file again, and is about to.
    pub fn reads_again(&self) {
        let now = self.now();
        self.last().tried = now;
    }

    /// The file was good, and what it says of the clients is taken.
    pub fn takes(&self, said: Said) {
        let mut last = self.last();
        *last = Reading {
            number: last.number + 1,
            at: SystemTime::now(),
            tried: Some(sha256(said.text.as_bytes())),
            text: said.text,
        };
    }

    /// Every setting there is: a `Description` of the contract.
    pub fn description(&self) -> Value {
        settings::describe(self.plugins)
    }

    /// The configuration that the server runs with: a `Configuration` of the
    /// contract. `failed` is why the last reading of the file was not taken, if it
    /// was not ([`Reload::failed`](crate::reload::Reload::failed)).
    pub fn running(&self, failed: Option<&str>) -> Value {
        let last = self.last();
        let (start, now) = (tree(&self.start), tree(&last.text));
        let mut both = Both {
            start: Shown::new(&start),
            last: Shown::new(&now),
            waits: Vec::new(),
        };
        let running = both.join(&self.settings, Some(&start), Some(&now), "");
        let why = failed.map(|why| {
            let of_the_file = why.strip_prefix(&format!("{}: ", self.called));
            finding(of_the_file.unwrap_or(why))
        });
        json!({
            "file": self.file.as_ref().map(|file| file.display().to_string()),
            "version": self.version(&last),
            "read_at": rfc3339(last.at),
            "changed_since": self.file.is_some() && self.now() != last.tried,
            "not_read_again": why,
            "configuration": running,
            "waits_for_a_restart": both.waits,
        })
    }

    /// Whether a `ProposedConfiguration` of the contract would be valid: a
    /// `Validation` of it. It is read as the file is, by [`config::read`].
    ///
    /// Without `may_open` no file is opened and no name is looked up that the
    /// configuration of the server does not have in the same setting: they are in
    /// `not_checked`. With it they are, if they are regular files of [`LARGEST`]
    /// bytes at most. `tenants`: those of the catalogue.
    pub fn validate(
        &self,
        proposal: &Value,
        may_open: bool,
        tenants: &[Tenant],
    ) -> Result<Value, Refusal> {
        let (version, configuration) = proposed(proposal).map_err(Refusal::BadRequest)?;
        let last = {
            let last = self.last();
            if version != self.version(&last) {
                return Err(Refusal::ConfigurationChanged);
            }
            // Not kept while files are opened: the reading of the file waits.
            tree(&last.text)
        };
        let _one = match self.checking.try_lock() {
            Err(TryLockError::WouldBlock) => return Err(Refusal::Busy),
            one => one,
        };
        let mut not_checked = Vec::new();
        let checked = self.check(configuration, &last, (may_open, tenants), &mut not_checked);
        let (errors, warnings) = match checked {
            Ok(warnings) => (Vec::new(), warnings),
            Err(why) => (vec![finding(&why)], Vec::new()),
        };
        Ok(json!({
            "valid": errors.is_empty(),
            "errors": errors,
            "warnings": warnings.into_iter().map(finding).collect::<Value>(),
            "not_checked": not_checked,
        }))
    }

    /// The warnings of a configuration that is valid, or why it is not.
    fn check(
        &self,
        configuration: &Value,
        last: &Node,
        (may_open, tenants): (bool, &[Tenant]),
        not_checked: &mut Vec<String>,
    ) -> Result<Vec<&'static str>, String> {
        let mut shown = Shown::new(last);
        shown.value(Some(&self.settings), last, "");
        let mut file = with_secrets(configuration, "", 0, &shown.kept)?;
        let is_the_same = |place| {
            at(&file, place).cloned().map(config::json)
                == at(last, place).cloned().map(config::json)
        };
        if is_kept(&configuration["plugin"], "plugin.settings")
            && !(is_the_same("plugin.name") && is_the_same("plugin.process"))
        {
            let why = "those there were are of another plugin: write them again";
            return Err(format!("plugin.settings: {why}"));
        }
        let denied = match at(&file, "denied_certificates") {
            Some(Node::List(denied)) => denied.iter(),
            _ => [].iter(),
        };
        let by_fingerprint = denied.clone().any(|one| at(one, FINGERPRINT).is_some());
        self.stand_in(&mut file, last, may_open, not_checked)?;
        let config = config::read(file, &self.folder, self.plugins, self.file.is_none())?;
        let mut warnings = config::warnings(self.file.as_deref(), &config);
        // It may be of what stands in the place of another certificate.
        warnings.retain(|said| by_fingerprint || *said != config::CAN_BE_REWRITTEN);
        if !tenant::removed(&config.clients, tenants)?.is_empty() {
            warnings.push(
                "clients: one is of a tenant that was removed: it finds nothing and adds nothing",
            );
        }
        Ok(warnings)
    }

    /// Leaves in `file` nothing that is not to be opened nor looked up: something
    /// known stands in its place, and the setting is in `not_checked`.
    fn stand_in(
        &self,
        file: &mut Node,
        last: &Node,
        may_open: bool,
        not_checked: &mut Vec<String>,
    ) -> Result<(), String> {
        let of = |look: &Look| match look.what {
            What::Name => PathBuf::from(&look.value),
            _ => self.folder.join(&look.value),
        };
        // Known in that setting alone: the file of a password that is read as a
        // certificate, or as the key of the audit trail, says something of what is
        // in it.
        let known_as = |look: &Look| (general(&look.place), of(look));
        let start = tree(&self.start);
        let looks = [self.looks(&start), self.looks(last)].concat();
        let known: HashSet<_> = looks.iter().map(known_as).collect();
        let mut are_authorities = true;
        let mut left_out = Vec::new();
        for look in self.looks(file) {
            let is_certificate = matches!(look.what, What::Certificate(_));
            if known.contains(&known_as(&look)) && (are_authorities || !is_certificate) {
                continue;
            }
            if may_open {
                if look.what != What::Name {
                    is_regular(&of(&look)).map_err(|why| format!("{}: {why}", look.place))?;
                }
                continue;
            }
            // Those of the server are not the ones it would have.
            are_authorities &= look.place != "listen.client_ca_file";
            let known = |place| at(last, place).cloned();
            match &look.what {
                What::Name => put(file, &look.place, Some(text("127.0.0.1:0"))),
                // The rest of it is of that certificate, and no other stands in its
                // place. Once all have been looked at, so that each has its number.
                What::File if look.place.starts_with("authorities[") => {
                    left_out.extend(look.place.split(['[', ']']).nth(1).map(str::to_owned));
                }
                What::File => put(file, &look.place, known(&look.place)),
                What::Secret => put(file, &look.place, known("listen.key_file")),
                What::Certificate(option) => {
                    enrol_another(file, option);
                    not_checked.push(option.clone());
                    continue;
                }
            }
            not_checked.push(look.place);
        }
        if let Some(Node::List(authorities)) = at_mut(file, "authorities") {
            let mut number = 0..;
            authorities.retain(|_| {
                let number = number.next().map(|number: usize| number.to_string());
                !number.is_some_and(|number| left_out.contains(&number))
            });
        }
        Ok(())
    }

    /// Everything that the server opens, or looks up, to say whether `file` is
    /// valid.
    fn looks(&self, file: &Node) -> Vec<Look> {
        let mut found = Vec::new();
        looks(&self.settings, file, "", None, &mut found);
        // What it opens of a plugin is what the program says of the plugin.
        let (name, settings) = (at(file, "plugin.name"), at(file, "plugin.settings"));
        if let (Some(Node::Text(name, _)), Some(settings)) = (name, settings)
            && at(file, "plugin.process").is_none()
        {
            let plugin = named(self.plugins, name);
            for name in plugin.map_or(&[][..], |plugin| plugin.secret_files) {
                secret_files(settings, name, "plugin.settings", &mut found);
            }
        }
        found
    }
}

/// The setting that enrols, or denies, a certificate and opens nothing.
const FINGERPRINT: &str = "certificate_sha256";

/// Something that is opened or looked up.
#[derive(Clone)]
struct Look {
    place: String,
    value: String,
    what: What,
}

#[derive(Clone, PartialEq)]
enum What {
    /// The name of a machine, and a port.
    Name,
    File,
    /// A file that says which certificate it is, and the place of the setting that
    /// chose that way of saying it.
    Certificate(String),
    /// A file with a secret of a plugin that is compiled in: who may open it is
    /// looked at, and nothing else.
    Secret,
}

fn looks(setting: &Setting, node: &Node, place: &str, option: Option<&str>, found: &mut Vec<Look>) {
    match (setting.within(), node) {
        (Within::Nothing, Node::Text(value, _)) => {
            let what = match setting.kind() {
                "address" if setting.is("names") && is_name(value) => What::Name,
                "file" if setting.is_opened() => match option {
                    Some(option) => What::Certificate(option.to_owned()),
                    None => What::File,
                },
                _ => return,
            };
            let (place, value) = (place.to_owned(), value.clone());
            found.push(Look { place, value, what });
        }
        (Within::Items(item), Node::List(nodes)) => {
            for (number, node) in nodes.iter().enumerate() {
                looks(item, node, &format!("{place}[{number}]"), option, found);
            }
        }
        // In the order they are described: the authorities before the clients.
        (Within::Settings(settings) | Within::Options(_, settings), _) => {
            let is_choice = matches!(setting.within(), Within::Options(..));
            for one in settings {
                let Some(key) = one.key() else {
                    looks(one, node, place, option, found);
                    continue;
                };
                let place = under(place, key);
                let option = if is_choice { Some(&*place) } else { option };
                if let Some(node) = at(node, key) {
                    looks(one, node, &place, option, found);
                }
            }
        }
        _ => {}
    }
}

/// Whether an address is looked up: it is neither one already nor something that
/// cannot be one.
fn is_name(address: &str) -> bool {
    let port = address.rsplit_once(':').map(|(_, port)| port);
    address.parse::<SocketAddr>().is_err() && port.is_some_and(|port| port.parse::<u16>().is_ok())
}

/// The files that `name` says, as [`BuiltIn::secret_files`] names them.
fn secret_files(node: &Node, name: &str, place: &str, found: &mut Vec<Look>) {
    if let Node::List(items) = node {
        for (number, item) in items.iter().enumerate() {
            secret_files(item, name, &format!("{place}[{number}]"), found);
        }
        return;
    }
    let (outer, inner) = name.split_once('.').unwrap_or((name, ""));
    match (at(node, outer), inner) {
        (Some(Node::Text(value, _)), "") => found.push(Look {
            place: under(place, outer),
            value: value.clone(),
            what: What::Secret,
        }),
        (Some(node), inner) if !inner.is_empty() => {
            secret_files(node, inner, &under(place, outer), found);
        }
        _ => {}
    }
}

/// Puts another certificate in the place of the one that `option` says, unless
/// there is another way of saying it: that is an error, and opens nothing.
fn enrol_another(file: &mut Node, option: &str) {
    let (item, key) = option.rsplit_once('.').unwrap_or(("", option));
    let Some(Node::Map(fields)) = at_mut(file, item) else {
        return;
    };
    let has = |other: &str| fields.iter().any(|(written, _)| written == other);
    if has(FINGERPRINT) || (key == "issuer_and_subject_of" && has("issuer_and_serial_number")) {
        return;
    }
    let of_nobody = sha256(option.as_bytes()).map(|byte| format!("{byte:02x}"));
    fields.retain(|(written, _)| written != key);
    fields.push((FINGERPRINT.to_owned(), text(&of_nobody.concat())));
}

/// Whether the console may have a file opened: not a pipe, nor a device, nor one
/// with no end. One that is not there is told by who reads it.
fn is_regular(file: &Path) -> Result<(), String> {
    match std::fs::metadata(file) {
        // Those of /proc say that they are empty.
        Ok(file) if !file.is_file() || !(1..=LARGEST).contains(&file.len()) => Err(format!(
            "it must be a file, not empty and of {LARGEST} bytes at most, to be opened from here"
        )),
        _ => Ok(()),
    }
}

/// The version and the configuration of a `ProposedConfiguration`, or what is
/// wrong with it.
fn proposed(proposal: &Value) -> Result<(&str, &Value), Vec<Value>> {
    let Some(fields) = proposal.as_object() else {
        return Err(vec![json!({"path": null, "why": "must be an object"})]);
    };
    let unknown = fields
        .keys()
        .filter(|key| !["version", "configuration"].contains(&&***key));
    let mut errors: Vec<Value> = unknown
        .map(|key| json!({"path": key, "why": "is not a field"}))
        .collect();
    let version = fields.get("version").and_then(Value::as_str);
    let configuration = fields
        .get("configuration")
        .filter(|value| value.is_object());
    if version.is_none() {
        errors.push(json!({"path": "version", "why": "must be a text"}));
    }
    if configuration.is_none() {
        errors.push(json!({"path": "configuration", "why": "must be an object"}));
    }
    match (version, configuration) {
        (Some(version), Some(configuration)) if errors.is_empty() => Ok((version, configuration)),
        _ => Err(errors),
    }
}

/// The value of a proposed configuration as the file has it. A `SecretValue` is
/// the one that was `kept` back in the same setting.
fn with_secrets(
    value: &Value,
    place: &str,
    depth: usize,
    kept: &[(String, &Node)],
) -> Result<Node, String> {
    if depth > config::DEEPEST {
        return Err(format!("{place}: nested too deep"));
    }
    if let Some(from) = secret_from(value) {
        let same = |at: &str| at == from && general(at) == general(place);
        let secret = kept.iter().find(|(at, _)| same(at));
        return secret.map(|(_, node)| (*node).clone()).ok_or_else(|| {
            format!("{place}: a secret is taken only from the same setting: write it again")
        });
    }
    Ok(match value {
        Value::Null => {
            return Err(format!(
                "{place}: is null: leave it out, or give it a value"
            ));
        }
        Value::Bool(is) => Node::Text(is.to_string(), true),
        Value::Number(number) => Node::Text(number.to_string(), true),
        Value::String(value) => text(value),
        Value::Array(items) => {
            let items = items.iter().enumerate();
            let nodes = items.map(|(number, item)| {
                with_secrets(item, &format!("{place}[{number}]"), depth + 1, kept)
            });
            Node::List(nodes.collect::<Result<_, _>>()?)
        }
        Value::Object(fields) => {
            let nodes = fields.iter().map(|(key, value)| {
                let node = with_secrets(value, &under(place, key), depth + 1, kept)?;
                Ok((key.clone(), node))
            });
            Node::Map(nodes.collect::<Result<_, String>>()?)
        }
    })
}

/// Where a `SecretValue` says that it is from, if this is one.
fn secret_from(value: &Value) -> Option<&str> {
    let fields = value.as_object().filter(|fields| fields.len() == 2)?;
    let is_one = fields.get("secret").and_then(Value::as_str) == Some("set");
    fields.get("from")?.as_str().filter(|_| is_one)
}

/// Whether a secret from under `place` is somewhere in `value`.
fn is_kept(value: &Value, place: &str) -> bool {
    match value {
        Value::Array(items) => items.iter().any(|item| is_kept(item, place)),
        Value::Object(fields) => {
            secret_from(value).is_some_and(|from| from.starts_with(place))
                || fields.values().any(|value| is_kept(value, place))
        }
        _ => false,
    }
}

/// The setting that is at a place: with no number of an item of a list.
fn general(place: &str) -> String {
    let parts = place.split_inclusive(['[', ']']);
    let is_number = |part: &str| {
        part.strip_suffix(']')
            .is_some_and(|n| n.parse::<u64>().is_ok())
    };
    let parts = parts.map(|part| if is_number(part) { "]" } else { part });
    parts.collect()
}

/// A configuration as the page is given it, and what was kept back of it.
struct Shown<'a> {
    whole: &'a Node,
    /// The place of each secret, and what it is.
    kept: Vec<(String, &'a Node)>,
}

impl<'a> Shown<'a> {
    fn new(whole: &'a Node) -> Shown<'a> {
        let kept = Vec::new();
        Shown { whole, kept }
    }

    /// A value, or a `SecretValue` if it is a secret or nobody knows that it is
    /// not.
    fn value(&mut self, setting: Option<&Setting>, node: &'a Node, place: &str) -> Value {
        let known = setting.and_then(|setting| self.known(setting, node, place));
        known.unwrap_or_else(|| {
            self.kept.push((place.to_owned(), node));
            json!({"secret": "set", "from": place})
        })
    }

    fn known(&mut self, setting: &Setting, node: &'a Node, place: &str) -> Option<Value> {
        let setting = case(setting, self.whole)?;
        Some(match (setting.within(), node) {
            (Within::Items(item), Node::List(nodes)) => {
                let each = nodes.iter().enumerate();
                each.map(|(n, node)| self.value(Some(item), node, &format!("{place}[{n}]")))
                    .collect()
            }
            (Within::Settings(_), Node::Map(fields)) => {
                let each = fields.iter().map(|(key, node)| {
                    let value = self.value(setting.inside(key), node, &under(place, key));
                    (key.clone(), value)
                });
                Value::Object(each.collect())
            }
            (Within::Nothing, Node::Text(text, is_plain)) => match setting.kind() {
                "boolean" if *is_plain => text.parse::<bool>().ok()?.into(),
                "integer" | "duration" | "size" if *is_plain => text.parse::<u64>().ok()?.into(),
                "text" | "choice" | "file" | "address" | "fingerprint" => text.as_str().into(),
                _ => return None,
            },
            _ => return None,
        })
    }
}

/// What the server started with and what the file said last, side by side.
struct Both<'a> {
    start: Shown<'a>,
    last: Shown<'a>,
    /// What is not the same, and waits for a restart.
    waits: Vec<Value>,
}

impl<'a> Both<'a> {
    /// The block as the server runs with it: what it started with but for what is
    /// read again.
    fn join(
        &mut self,
        block: &Setting,
        start: Option<&'a Node>,
        last: Option<&'a Node>,
        place: &str,
    ) -> Value {
        let mut running = Map::new();
        let (before, after) = (fields(start), fields(last));
        let is_new = |(key, _): &&(String, Node)| !before.iter().any(|(had, _)| had == key);
        for (key, _) in before.iter().chain(after.iter().filter(is_new)) {
            let of = |fields: &'a [(String, Node)]| fields.iter().find(|(had, _)| had == key);
            let (was, is) = (of(before).map(|had| &had.1), of(after).map(|has| &has.1));
            let place = under(place, key);
            let setting = block.inside(key);
            if setting.is_some_and(Setting::is_read_again) {
                if let Some(is) = is {
                    running.insert(key.clone(), self.last.value(setting, is, &place));
                }
                continue;
            }
            let waited = self.waits.len();
            let are_blocks = [was, is]
                .into_iter()
                .flatten()
                .all(|node| matches!(node, Node::Map(_)));
            let both = setting.filter(|_| are_blocks).and_then(|one| {
                let (had, has) = (case(one, self.start.whole)?, case(one, self.last.whole)?);
                let is_block = matches!(had.within(), Within::Settings(_));
                (is_block && had.id() == has.id()).then_some(had)
            });
            if let Some(block) = both {
                let value = self.join(block, was, is, &place);
                if was.is_some() {
                    running.insert(key.clone(), value);
                }
                if !block.is("turns_on") || was.is_some() == is.is_some() {
                    continue;
                }
                // Its being there is what waits.
                self.waits.truncate(waited);
            }
            let kept = (self.start.kept.len(), self.last.kept.len());
            let value = was.map(|node| self.start.value(setting, node, &place));
            let next = is.map(|node| self.last.value(setting, node, &place));
            let same_secrets = self.start.kept[kept.0..] == self.last.kept[kept.1..];
            if value != next || !same_secrets {
                let mut waits = json!({"path": place});
                if let Some(next) = next {
                    waits["value"] = next;
                }
                self.waits.push(waits);
            }
            if let (None, Some(value)) = (both, value) {
                running.insert(key.clone(), value);
            }
        }
        Value::Object(running)
    }
}

/// The setting it is with what the rest of the file says.
fn case<'s>(setting: &'s Setting, whole: &Node) -> Option<&'s Setting> {
    let Within::Cases(cases) = setting.within() else {
        return Some(setting);
    };
    let holds = |case: &&Case| {
        case.when.iter().all(|one| {
            let node = one["path"].as_str().and_then(|path| at(whole, path));
            match one["is"].as_str() {
                Some(is) => matches!(node, Some(Node::Text(text, _)) if text == is),
                None => one["written"] == node.is_some(),
            }
        })
    };
    cases.iter().find(holds).map(|case| &case.setting)
}

fn fields(node: Option<&Node>) -> &[(String, Node)] {
    match node {
        Some(Node::Map(fields)) => fields,
        _ => &[],
    }
}

fn text(text: &str) -> Node {
    Node::Text(text.to_owned(), false)
}

/// A file that was read already. It is kept as its text, which is erased with it.
fn tree(text: &Secret<String>) -> Node {
    config::parse(text).unwrap_or(Node::Map(Vec::new()))
}

/// What is at a place of a file, in blocks and in no list.
fn at<'a>(file: &'a Node, place: &str) -> Option<&'a Node> {
    place.split('.').try_fold(file, |node, key| {
        let field = fields(Some(node))
            .iter()
            .find(|(written, _)| written == key);
        field.map(|(_, node)| node)
    })
}

/// What is at any place of a file, as `clients[1].name`.
fn at_mut<'a>(file: &'a mut Node, place: &str) -> Option<&'a mut Node> {
    let mut parts = place.split(['.', '[', ']']).filter(|part| !part.is_empty());
    parts.try_fold(file, |node, part| match node {
        Node::Map(fields) => {
            let field = fields.iter_mut().find(|(written, _)| written == part);
            field.map(|(_, node)| node)
        }
        Node::List(items) => items.get_mut(part.parse::<usize>().ok()?),
        Node::Text(..) => None,
    })
}

/// Writes a setting of a block of the file, or takes it out.
fn put(file: &mut Node, place: &str, value: Option<Node>) {
    let (block, key) = place.rsplit_once('.').unwrap_or(("", place));
    if let Some(Node::Map(fields)) = at_mut(file, block) {
        fields.retain(|(written, _)| written != key);
        fields.extend(value.map(|value| (key.to_owned(), value)));
    }
}

/// An error, or a warning, of the file as a `Finding`: the place, and the rest.
///
/// shortcut: the place is read from the text, as `config.rs` writes it. An error
/// that began with one word and a colon and were of no setting would be taken for
/// one: none does. An error type of its own is for the day that one has to.
pub(crate) fn finding(said: &str) -> Value {
    const UNKNOWN: &str = "is not a setting";
    let is_place = |text: &&str| {
        let mut bytes = text.bytes();
        bytes.all(|byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b'[' | b']'))
    };
    // A key that nobody knows may be called anything.
    let unknown = said
        .strip_suffix(UNKNOWN)
        .and_then(|place| place.strip_suffix(": "));
    let known = said.split_once(": ").filter(|(place, _)| is_place(place));
    let (place, why) = match (unknown, known) {
        (Some(place), _) => (Some(place), UNKNOWN),
        (None, Some((place, why))) => (Some(place), why),
        (None, None) => (None, said),
    };
    json!({"path": place, "why": why})
}

/// A time as the contract has them: RFC 3339, in UTC.
pub fn rfc3339(at: SystemTime) -> String {
    // The library has the calendar, for the JSON of KMIP.
    let date = Item::DateTime(microseconds(at).div_euclid(1_000_000));
    let written = codec::json::encode(&Ttlv::new(Tag::ActivationDate, date)).unwrap_or_default();
    let written: Value = serde_json::from_str(&written).unwrap_or_default();
    let written = written["value"].as_str().unwrap_or_default();
    written.replace("+00:00", "Z")
}

/// The same with its microseconds, as a line of the audit trail has them.
pub fn rfc3339_exact(at: SystemTime) -> String {
    let decimals = microseconds(at).rem_euclid(1_000_000);
    rfc3339(at).replace('Z', &format!(".{decimals:06}Z"))
}

#[cfg(test)]
pub(crate) mod tests;
