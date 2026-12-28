//! Every setting of the configuration file, described: its kind, its limits,
//! its default, what it needs and its texts. The web console draws its forms
//! from this and knows no setting of its own
//! (`docs/decisions/0101-the-api-of-the-console.md`). It is also how a plugin
//! that is compiled in describes the settings it has
//! ([`BuiltIn::settings`](crate::BuiltIn::settings)).
//!
//! `config.rs` is what reads them. **A new setting is written in both**, and in
//! the example of the contract, `console/api/examples/v1/configuration/description.GET.json`:
//! the tests of this module fail until the three say the same.
//!
//! ```
//! use kmipkit_server::settings::{Setting, block, count, file};
//!
//! fn settings() -> Setting {
//!     block("settings", "The settings of the plugin of Acme.", vec![
//!         count("slot", "The slot of the device.", 1, 64),
//!         file("pin_file", "The file with the PIN, in one line.").private().required(),
//!     ])
//!     .required()
//!     .page("https://example.com/acme-kms/settings")
//! }
//! # settings();
//! ```

use serde_json::{Map, Value, json};

use crate::plugin::BuiltIn;

#[path = "settings/table.rs"]
#[rustfmt::skip]
mod table;

pub(crate) use table::file_of;

/// The page that explains every setting.
const PAGE: &str = "docs/configuration.md";

/// A setting, described. The functions of this module make one of each kind;
/// its methods say the rest.
#[derive(Debug, Clone)]
pub struct Setting {
    /// What the page is told, by the names the contract gives
    /// (`Setting` of `console/api/openapi.yaml`).
    said: Map<String, Value>,
    within: Within,
    is_opened: bool,
}

/// The settings that a setting has inside.
#[derive(Debug, Clone)]
pub(crate) enum Within {
    Nothing,
    /// Those of a block.
    Settings(Vec<Setting>),
    /// Of which one is written, in the block that has the choice; and what the
    /// choice is called.
    Options(&'static str, Vec<Setting>),
    /// What each item of a list is.
    Items(Box<Setting>),
    /// One or another, as other settings say.
    Cases(Vec<Case>),
}

/// What a setting is when all of `when` holds.
#[derive(Debug, Clone)]
pub(crate) struct Case {
    pub(crate) name: String,
    /// Each a `path`, and what it is: `written`, or `is` with its value.
    pub(crate) when: Vec<Value>,
    pub(crate) setting: Setting,
}

/// A setting of this kind. The items of a list have no name.
fn setting(
    kind: &str,
    key: impl Into<Option<&'static str>>,
    summary: &str,
    within: Within,
) -> Setting {
    let mut said = Map::new();
    said.insert("kind".to_owned(), kind.into());
    said.insert("key".to_owned(), key.into().into());
    said.insert("summary".to_owned(), summary.into());
    said.insert("required".to_owned(), false.into());
    Setting {
        said,
        within,
        is_opened: kind == "file",
    }
}

/// `true` or `false`.
pub fn flag(key: &'static str, summary: &str, default: bool) -> Setting {
    setting("boolean", key, summary, Within::Nothing).default(default)
}

fn number(
    kind: &str,
    key: &'static str,
    summary: &str,
    default: Option<u64>,
    most: Option<u64>,
) -> Setting {
    let number = setting(kind, key, summary, Within::Nothing);
    let number = number.with("minimum", 1).with("maximum", most);
    match default {
        None => number,
        Some(default) => number.default(default),
    }
}

/// A whole number, from 1 to `most`. With `None` there is no default, or no
/// limit.
pub fn count(
    key: &'static str,
    summary: &str,
    default: impl Into<Option<u64>>,
    most: impl Into<Option<u64>>,
) -> Setting {
    number("integer", key, summary, default.into(), most.into())
}

/// A time in whole seconds, from 1 to `most`.
pub fn seconds(
    key: &'static str,
    summary: &str,
    default: impl Into<Option<u64>>,
    most: impl Into<Option<u64>>,
) -> Setting {
    number("duration", key, summary, default.into(), most.into())
}

/// A size in bytes, from 1 to `most`.
pub fn size(
    key: &'static str,
    summary: &str,
    default: impl Into<Option<u64>>,
    most: impl Into<Option<u64>>,
) -> Setting {
    number("size", key, summary, default.into(), most.into())
}

/// Any text. It has no `key` if it is an item of a list.
pub fn text(key: impl Into<Option<&'static str>>, summary: &str) -> Setting {
    setting("text", key, summary, Within::Nothing)
}

/// One of these texts, each with what it means. It has no `key` if it is an
/// item of a list.
pub fn choice(
    key: impl Into<Option<&'static str>>,
    summary: &str,
    choices: &[(&str, &str)],
) -> Setting {
    setting("choice", key, summary, Within::Nothing).with("choices", known(choices))
}

/// The path of a file. The server takes it from the folder of the
/// configuration file unless it starts at the root.
pub fn file(key: &'static str, summary: &str) -> Setting {
    let file = setting("file", key, summary, Within::Nothing);
    file.with("private", false).with("whole_path", false)
}

/// A list, whose items are all like `item`.
pub fn list(key: &'static str, summary: &str, item: Setting) -> Setting {
    setting("list", key, summary, Within::Items(Box::new(item))).with("minimum_items", 0)
}

/// Settings under one name. It has no `key` if it is an item of a list.
pub fn block(
    key: impl Into<Option<&'static str>>,
    summary: &str,
    settings: Vec<Setting>,
) -> Setting {
    setting("block", key, summary, Within::Settings(settings)).with("turns_on", false)
}

/// An address and a port. `names`: the address may be a name.
fn address(key: &'static str, summary: &str, names: bool) -> Setting {
    setting("address", key, summary, Within::Nothing).with("names", names)
}

fn fingerprint(key: impl Into<Option<&'static str>>, summary: &str) -> Setting {
    setting("fingerprint", key, summary, Within::Nothing)
}

fn password_hash(key: &'static str, summary: &str) -> Setting {
    setting("secret", key, summary, Within::Nothing).with("format", "password_hash")
}

/// One of `options` and no more, each written in the block that has them.
fn one_of(name: &'static str, summary: &str, options: Vec<Setting>) -> Setting {
    setting("one_of", None, summary, Within::Options(name, options))
}

fn known(values: &[(&str, &str)]) -> Value {
    let each = values.iter();
    each.map(|(value, summary)| json!({"value": value, "summary": summary}))
        .collect()
}

impl Setting {
    fn with(mut self, name: &str, value: impl Into<Value>) -> Setting {
        self.said.insert(name.to_owned(), value.into());
        self
    }

    /// The file is not valid without it or, inside a block, the block is not.
    pub fn required(self) -> Setting {
        self.with("required", true)
    }

    /// The value it has if it is not written.
    pub fn default(self, value: impl Into<Value>) -> Setting {
        self.with("default", value)
    }

    /// The rest of what it is, after the line of its summary: plain text, with
    /// the names of settings and their values between backticks.
    pub fn more(self, text: &str) -> Setting {
        self.with("description", text)
    }

    /// What happens without it, if it is not required and has no default.
    pub fn without(self, text: &str) -> Setting {
        self.with("without", text)
    }

    /// What can go wrong for the whole server. It is shown before it is changed.
    pub fn warning(self, text: &str) -> Setting {
        self.with("warning", text)
    }

    /// Where it is explained. One that starts with `#` is a heading of
    /// `docs/configuration.md`. What is inside has the page of its block unless
    /// it has another.
    pub fn page(self, page: &str) -> Setting {
        match page.starts_with('#') {
            true => self.with("page", format!("{PAGE}{page}")),
            false => self.with("page", page),
        }
    }

    /// The least a number may be, if it is not 1.
    pub fn minimum(self, least: u64) -> Setting {
        self.with("minimum", least)
    }

    /// The regular expression, of ECMA-262, that a text fits whole.
    pub fn pattern(self, pattern: &str) -> Setting {
        self.with("pattern", pattern)
    }

    /// The most bytes of a text, in UTF-8.
    pub fn max_bytes(self, most: u64) -> Setting {
        self.with("max_bytes", most)
    }

    /// Values to offer for a text or a file, each with what it means. Any other
    /// is taken too.
    pub fn known(self, values: &[(&str, &str)]) -> Setting {
        self.with("known", known(values))
    }

    /// It has a secret: it is refused if others than its owner can open it.
    pub fn private(self) -> Setting {
        self.with("private", true)
    }

    /// The fewest items of a list.
    pub fn at_least(self, items: u64) -> Setting {
        self.with("minimum_items", items)
    }

    /// The setting that names each item of a list of blocks.
    pub fn named_by(self, key: &str) -> Setting {
        self.with("named_by", key)
    }

    fn title(self, title: &str) -> Setting {
        self.with("title", title)
    }

    /// The settings that must be written for this one to be.
    fn needs(self, paths: &[&str]) -> Setting {
        self.with("needs", paths.to_vec())
    }

    /// A block that turns something on by being there.
    fn turns_on(self) -> Setting {
        self.with("turns_on", true)
    }

    /// A change takes effect when the file is read again, and not when the
    /// server starts again.
    fn read_again(self) -> Setting {
        self.with("takes_effect", "read_again")
    }

    /// A file that is not opened to say whether the configuration is valid.
    fn not_opened(mut self) -> Setting {
        self.is_opened = false;
        self
    }

    /// Gives it, and what it has inside, the path and the name it has, and what
    /// it takes from the block it is in.
    fn place(&mut self, path: &str, id: &str, effect: &Value, page: &Value) {
        let own = match &self.within {
            Within::Options(name, _) => format!("{id}({name})"),
            _ => id.to_owned(),
        };
        self.said.insert("path".to_owned(), path.into());
        self.said.insert("id".to_owned(), own.into());
        let mut inherit = |name: &str, above: &Value| {
            let own = self.said.entry(name).or_insert_with(|| above.clone());
            own.clone()
        };
        let (effect, page) = (inherit("takes_effect", effect), inherit("page", page));
        match &mut self.within {
            Within::Nothing => {}
            Within::Settings(settings) | Within::Options(_, settings) => {
                for one in settings {
                    let (path, id) = match one.key() {
                        Some(key) => (under(path, key), under(id, key)),
                        None => (path.to_owned(), id.to_owned()),
                    };
                    one.place(&path, &id, &effect, &page);
                }
            }
            Within::Items(item) => {
                item.place(&format!("{path}[]"), &format!("{id}[]"), &effect, &page);
            }
            Within::Cases(cases) => {
                for case in cases {
                    let id = format!("{id}({})", case.name);
                    case.setting.place(path, &id, &effect, &page);
                }
            }
        }
    }

    fn json(&self) -> Value {
        let mut said = self.said.clone();
        let all = |settings: &[Setting]| settings.iter().map(Setting::json).collect::<Value>();
        let (name, within) = match &self.within {
            Within::Nothing => return said.into(),
            Within::Settings(settings) => ("settings", all(settings)),
            Within::Options(_, options) => ("options", all(options)),
            Within::Items(item) => ("items", item.json()),
            Within::Cases(cases) => {
                let each = cases.iter().map(|case| {
                    json!({"name": case.name, "when": case.when, "setting": case.setting.json()})
                });
                ("cases", each.collect())
            }
        };
        said.insert(name.to_owned(), within);
        said.into()
    }

    /// Its name in its block, if it has one.
    pub(crate) fn key(&self) -> Option<&str> {
        self.said["key"].as_str()
    }

    /// Where it is, with `[]` for each item of a list.
    #[cfg(test)]
    pub(crate) fn path(&self) -> &str {
        self.said["path"].as_str().unwrap_or_default()
    }

    /// The name no other setting has.
    pub(crate) fn id(&self) -> &str {
        self.said["id"].as_str().unwrap_or_default()
    }

    pub(crate) fn kind(&self) -> &str {
        self.said["kind"].as_str().unwrap_or_default()
    }

    pub(crate) fn within(&self) -> &Within {
        &self.within
    }

    /// Whether it says `true` of this.
    pub(crate) fn is(&self, name: &str) -> bool {
        self.said.get(name) == Some(&Value::Bool(true))
    }

    /// Whether the server opens the file to say if the configuration is valid.
    pub(crate) fn is_opened(&self) -> bool {
        self.is_opened
    }

    /// Whether a change waits only until the file is read again.
    pub(crate) fn is_read_again(&self) -> bool {
        self.said["takes_effect"] == "read_again"
    }

    /// The setting of this block that is written with this key.
    pub(crate) fn inside(&self, key: &str) -> Option<&Setting> {
        let (Within::Settings(settings) | Within::Options(_, settings)) = &self.within else {
            return None;
        };
        settings.iter().find_map(|one| match one.within {
            Within::Options(..) => one.inside(key),
            _ => (one.key() == Some(key)).then_some(one),
        })
    }
}

/// The path of a setting of a block.
pub(crate) fn under(block: &str, key: &str) -> String {
    match block {
        "" => key.to_owned(),
        _ => format!("{block}.{key}"),
    }
}

/// What `describeConfiguration` answers, for a program with these plugins: a
/// `Description` of the contract.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the door of the console, which is not here yet, calls it"
    )
)]
pub(crate) fn describe(plugins: &[BuiltIn]) -> Value {
    json!({"settings": file_of(plugins).json()["settings"]})
}

#[cfg(test)]
#[path = "settings/tests.rs"]
pub(crate) mod tests;
