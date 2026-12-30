//! What must not be shown, and the backend with somebody looking at every
//! answer it gives.
//!
//! The contract asks that an error holds no secret, and that `Debug` of what
//! a call returns shows none. The checker cannot read the log of a plugin.
//! It can read every answer it is given: here each is searched for the
//! bytes the checker gave in secret, or was given, written in the ways a
//! program writes bytes.

use std::fmt::Debug;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Capabilities, Context, CreateKey, Created, Crypt,
    Crypted, Cursor, Decapsulate, DeriveKey, Destroyed, Encapsulate, Encapsulated, Found, Health,
    ImportKey, JoinKey, KeyFacts, KeyPage, KeyRef, Mac, Maced, Material, ObjectId, Sign, Signed,
    StateChange, ToSign, UnwrapKey, Verified, Verify, VerifyMac, WrapKey, Wrapped,
};

/// Fewer bytes than this are found by chance: they are not looked for.
const FEWEST: usize = 8;
/// The fewest bytes of a secret the author named: a PIN is short.
const FEWEST_NAMED: usize = 4;
/// The bytes of a secret that are looked for: its first ones. A multiple of
/// three, so that their base64 is the start of the base64 of them all.
const LONGEST: usize = 63;
/// What a report has in the place of something hidden.
pub(crate) const MARK: &str = "<hidden>";
/// The secrets of the calls that are remembered: the last ones.
const MOST: usize = 64;

/// Bytes that must not be shown, in each way they could be written.
struct Hidden {
    what: &'static str,
    bytes: Vec<u8>,
    /// How it is written, and the text to look for. The hexadecimal one is
    /// in small letters, and is looked for in the text in small letters.
    forms: Vec<(&'static str, String)>,
}

impl Hidden {
    fn new(what: &'static str, bytes: &[u8]) -> Hidden {
        let hex = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let base64 = openssl::base64::encode_block(bytes);
        let base64 = base64.trim_end_matches('=').to_owned();
        let numbers: Vec<String> = bytes.iter().map(u8::to_string).collect();
        let mut forms = vec![
            ("in hexadecimal", hex),
            ("in base64", base64.replace('+', "-").replace('/', "_")),
            ("in base64", base64),
            ("as numbers", numbers.join(", ")),
        ];
        if let Ok(text) = std::str::from_utf8(bytes)
            && !text.chars().any(char::is_control)
        {
            // `Debug` and JSON write a quote and a backslash with another.
            let escaped = format!("{text:?}");
            forms.push(("as it is", escaped[1..escaped.len() - 1].to_owned()));
            forms.push(("as it is", text.to_owned()));
        }
        Hidden {
            what,
            bytes: bytes.to_vec(),
            forms,
        }
    }

    /// The text with [`MARK`] in the place of it, and of what follows it
    /// that is written in the same way: only the start of something long is
    /// looked for.
    fn taken_from(&self, text: &mut String) {
        for (how, form) in &self.forms {
            let more: fn(char) -> bool = match *how {
                "in hexadecimal" => |letter| letter.is_ascii_hexdigit(),
                "in base64" => |letter| letter.is_ascii_alphanumeric() || "+/-_=".contains(letter),
                "as numbers" => |letter| letter.is_ascii_digit() || ", ".contains(letter),
                _ => |_| false,
            };
            let mut from = 0;
            loop {
                // Hexadecimal in any letters; nothing else changes its length.
                let small = match *how {
                    "in hexadecimal" => text[from..].to_ascii_lowercase(),
                    _ => text[from..].to_owned(),
                };
                let Some(at) = small.find(form.as_str()) else {
                    break;
                };
                let start = from + at;
                let after = &text[start + form.len()..];
                let rest = after.find(|letter| !more(letter)).unwrap_or(after.len());
                text.replace_range(start..start + form.len() + rest, MARK);
                from = start + MARK.len();
            }
        }
    }

    /// How the text shows it, if it does.
    fn shown_in(&self, text: &str, small: &str) -> Option<&'static str> {
        let shows = |(how, form): &(&'static str, String)| {
            let text = match *how {
                "in hexadecimal" => small,
                _ => text,
            };
            text.contains(form.as_str()).then_some(*how)
        };
        self.forms.iter().find_map(shows)
    }
}

/// What was looked at, and what was found.
#[derive(Default)]
pub(crate) struct Looked {
    /// What the author named: looked for until the end.
    named: Vec<Hidden>,
    /// What the calls gave and were given: the last ones.
    hidden: Vec<Hidden>,
    /// Each thing that was shown, once.
    pub(crate) shown: Vec<String>,
    /// How many errors and how many answers were read.
    pub(crate) errors: u32,
    pub(crate) answers: u32,
}

/// A backend, and every answer it gives looked at.
pub(crate) struct Watched {
    pub(crate) inner: Box<dyn Backend>,
    looked: Mutex<Looked>,
}

impl Watched {
    pub(crate) fn new(inner: Box<dyn Backend>) -> Watched {
        Watched {
            inner,
            looked: Mutex::default(),
        }
    }

    /// A panic of the plugin must not take what was seen with it.
    pub(crate) fn looked(&self) -> MutexGuard<'_, Looked> {
        self.looked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A value of the settings that the author says is secret.
    pub(crate) fn name(&self, secret: &str) {
        if secret.len() >= FEWEST_NAMED {
            let hidden = Hidden::new("a secret of the settings", secret.as_bytes());
            self.looked().named.push(hidden);
        }
    }

    /// Bytes of a call that no answer may show from now on.
    pub(crate) fn hide(&self, what: &'static str, bytes: &[u8]) {
        if bytes.len() < FEWEST {
            return;
        }
        let mut looked = self.looked();
        // The start of long data is enough: who shows it all shows its start.
        let bytes = &bytes[..bytes.len().min(LONGEST)];
        if looked.hidden.iter().any(|hidden| hidden.bytes == bytes) {
            return;
        }
        if looked.hidden.len() == MOST {
            looked.hidden.remove(0);
        }
        looked.hidden.push(Hidden::new(what, bytes));
    }

    /// A text of the backend as a report may say it: with a mark in the
    /// place of everything that is hidden. A report is pasted where anybody
    /// reads it.
    pub(crate) fn without(&self, text: &str) -> String {
        let mut text = text.to_owned();
        let looked = self.looked();
        let mut all: Vec<&Hidden> = looked.named.iter().chain(&looked.hidden).collect();
        // The longest first: one may be the start of another.
        all.sort_by_key(|hidden| std::cmp::Reverse(hidden.bytes.len()));
        all.iter().for_each(|hidden| hidden.taken_from(&mut text));
        text
    }

    /// Reads an error for what is hidden. `open` gives its own here: it is
    /// not a call of the backend.
    pub(crate) fn read_error(&self, call: &str, error: &BackendError) {
        // `Debug` too: it is what a careless log writes.
        self.read(call, "the error", &format!("{error} {error:?}"));
        self.looked().errors += 1;
    }

    fn read(&self, call: &str, which: &str, text: &str) {
        let small = text.to_lowercase();
        let mut looked = self.looked();
        let all = looked.named.iter().chain(&looked.hidden);
        let found: Vec<String> = all
            .filter_map(|hidden| Some((hidden.what, hidden.shown_in(text, &small)?)))
            .map(|(what, how)| format!("{which} of {call} shows {what}, {how}"))
            .collect();
        for found in found {
            if !looked.shown.contains(&found) {
                looked.shown.push(found);
            }
        }
    }

    /// Reads the answer of a call, and gives it on: an error without what is
    /// hidden, while it is still remembered.
    fn seen<T: Debug>(
        &self,
        call: &str,
        mut answer: Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        match &mut answer {
            Ok(value) => {
                self.read(call, "the answer", &format!("{value:?}"));
                self.looked().answers += 1;
            }
            Err(error) => {
                self.read_error(call, error);
                error.detail = self.without(&error.detail);
            }
        }
        answer
    }

    fn hide_input(&self, input: ToSign<'_>) {
        self.hide("the data of a call", input.bytes());
    }
}

impl Backend for Watched {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn health(&self, deadline: Instant) -> Health {
        let health = self.inner.health(deadline);
        self.read("health", "the answer", &format!("{health:?}"));
        health
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.seen("describe_key", self.inner.describe_key(ctx, id, key))
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.seen("destroy_key", self.inner.destroy_key(ctx, id, key))
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.seen("create_key", self.inner.create_key(ctx, req))
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.hide("the material of an imported key", &req.material.bytes);
        self.seen("import_key", self.inner.import_key(ctx, req))
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        let answer = self.inner.export_key(ctx, id, key);
        if let Ok(material) = &answer {
            self.hide("the material of an exported key", &material.bytes);
        }
        self.seen("export_key", answer)
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        self.seen("set_state", self.inner.set_state(ctx, id, key, change))
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        let answer = self.inner.set_attributes(ctx, id, key, change);
        self.seen("set_attributes", answer)
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        self.hide("the data of a call", req.data);
        self.hide("the tag of a call", req.tag.unwrap_or_default());
        let answer = self.inner.crypt(ctx, id, key, req);
        if let Ok(crypted) = &answer {
            self.hide("the data of an answer", &crypted.data);
            let tag = crypted.tag.as_deref().unwrap_or_default();
            self.hide("the tag of an answer", tag);
        }
        self.seen("crypt", answer)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.seen("create_key_pair", self.inner.create_key_pair(ctx, req))
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        self.hide_input(req.input);
        self.seen("sign", self.inner.sign(ctx, id, key, req))
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        self.hide_input(req.input);
        self.seen("verify", self.inner.verify(ctx, req))
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        self.hide("the data of a call", req.data);
        let answer = self.inner.mac(ctx, id, key, req);
        if let Ok(maced) = &answer {
            let mac = maced.mac.as_ref().map_or(&[][..], |mac| mac.as_slice());
            self.hide("the MAC of an answer", mac);
        }
        self.seen("mac", answer)
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        self.hide("the data of a call", req.data);
        self.hide("the MAC of a call", req.mac.unwrap_or_default());
        self.seen("verify_mac", self.inner.verify_mac(ctx, id, key, req))
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        self.seen("encapsulate", self.inner.encapsulate(ctx, req))
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        self.seen("decapsulate", self.inner.decapsulate(ctx, id, key, req))
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        self.seen("derive_key", self.inner.derive_key(ctx, id, key, req))
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        self.seen("join_key", self.inner.join_key(ctx, req))
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        let answer = self.inner.wrap_key(ctx, id, key, req);
        if let Ok(wrapped) = &answer {
            // What `Debug` does not show: a key that is there in the clear.
            let text = String::from_utf8_lossy(&wrapped.bytes);
            self.read("wrap_key", "the wrapped key", &text);
        }
        self.seen("wrap_key", answer)
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        self.seen("unwrap_key", self.inner.unwrap_key(ctx, req))
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        let answer = self.inner.random(ctx, bytes);
        if let Ok(random) = &answer {
            self.hide("the random bytes of an answer", random);
        }
        self.seen("random", answer)
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        self.seen("list_keys", self.inner.list_keys(ctx, after, limit))
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.seen("find_key", self.inner.find_key(ctx, id))
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.seen("refresh_ref", self.inner.refresh_ref(ctx, id, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_found_however_they_are_written() {
        let secret: Vec<u8> = (0..24_u8)
            .map(|index| index.wrapping_mul(11) ^ 0xA5)
            .collect();
        let hidden = Hidden::new("a key", &secret);
        let hex: String = secret.iter().map(|byte| format!("{byte:02X}")).collect();
        let padded = openssl::base64::encode_block(&secret[..23]);
        assert!(padded.ends_with('='));
        for (text, how) in [
            (format!("key {hex} refused"), Some("in hexadecimal")),
            (format!("{:?}", secret), Some("as numbers")),
            (openssl::base64::encode_block(&secret), Some("in base64")),
            ("nothing of it".to_owned(), None),
            // A part of it is not it.
            (hex[..40].to_owned(), None),
        ] {
            assert_eq!(hidden.shown_in(&text, &text.to_lowercase()), how, "{text}");
        }
        let hidden = Hidden::new("a key", &secret[..23]);
        assert_eq!(hidden.shown_in(&padded, &padded), Some("in base64"));
        let pin = Hidden::new("a PIN", b"0000-1234");
        let text = "the token refused the PIN 0000-1234";
        assert_eq!(pin.shown_in(text, text), Some("as it is"));
    }

    #[test]
    fn a_report_has_a_mark_where_something_hidden_was() {
        let watched = Watched::new(Box::new(crate::checks::Closed));
        // Longer than what is looked for: what follows goes with it.
        let key: Vec<u8> = (0..200_u8)
            .map(|index| index.wrapping_mul(7) ^ 0x3C)
            .collect();
        watched.hide("a key", &key);
        for pin in ["0000", "0000-1234", "a\"b\\c"] {
            watched.name(pin);
        }
        let hex: String = key.iter().map(|byte| format!("{byte:02X}")).collect();
        let base64 = openssl::base64::encode_block(&key);
        for (text, clean) in [
            (
                format!("no room for {hex}, sorry"),
                "no room for <hidden>, sorry",
            ),
            (format!("the key {base64}!"), "the key <hidden>!"),
            (format!("bytes {key:?}"), "bytes [<hidden>]"),
            (
                "PIN 0000-1234, I said 0000-1234".to_owned(),
                "PIN <hidden>, I said <hidden>",
            ),
            (format!("PIN {:?}", "a\"b\\c"), "PIN \"<hidden>\""),
            ("nothing of it".to_owned(), "nothing of it"),
        ] {
            assert_eq!(watched.without(&text), clean);
        }
    }

    #[test]
    fn what_is_short_is_not_looked_for_and_the_last_ones_are_kept() {
        let watched = Watched::new(Box::new(crate::checks::Closed));
        watched.hide("data", b"1234567");
        watched.name("123");
        assert!(watched.looked().hidden.is_empty() && watched.looked().named.is_empty());
        for index in 0..MOST as u64 + 1 {
            watched.hide("data", &(index + (1 << 60)).to_be_bytes());
            watched.hide("data", &(index + (1 << 60)).to_be_bytes());
        }
        let looked = watched.looked();
        assert_eq!(looked.hidden.len(), MOST);
        assert_eq!(looked.hidden[0].bytes, (1_u64 + (1 << 60)).to_be_bytes());
    }
}
