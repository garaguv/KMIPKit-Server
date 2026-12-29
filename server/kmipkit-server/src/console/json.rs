//! JSON that may have a key or a password, read with no copy of it that nobody
//! erases: a text is a part of the body, and one with an escape is in memory of its
//! own that is erased. `serde_json` puts the second in a buffer that it frees as it is.

use std::ops::Deref;

use kmipkit::Secret;

/// The deepest that lists and objects are one inside another. No operation of KMIP
/// comes near, and what is made of it fits in the depth of a message.
const DEEPEST: usize = 32;

/// A value of JSON.
pub enum Json<'a> {
    Null,
    Boolean(bool),
    /// A whole number, written with neither decimals nor exponent.
    Number(i64),
    /// Any other number, right or wrong: nothing takes one.
    OtherNumber,
    Text(Text<'a>),
    List(Vec<Json<'a>>),
    /// Its fields as they came: a name may be there twice.
    Object(Vec<(Text<'a>, Json<'a>)>),
}

/// A text of the body.
pub enum Text<'a> {
    AsItCame(&'a str),
    /// One that had escapes.
    Read(Secret<String>),
}

impl Deref for Text<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Text::AsItCame(text) => text,
            Text::Read(text) => text,
        }
    }
}

const NOT_JSON: &str = "the body is not JSON";

/// Reads a body, or says why it cannot, with nothing of what it has.
pub fn read(body: &[u8]) -> Result<Json<'_>, &'static str> {
    let text = std::str::from_utf8(body).map_err(|_| NOT_JSON)?;
    let mut reader = Reader { text, at: 0 };
    let value = reader.value(0)?;
    match reader.next() {
        None => Ok(value),
        Some(_) => Err(NOT_JSON),
    }
}

struct Reader<'a> {
    text: &'a str,
    /// Always between two characters.
    at: usize,
}

impl<'a> Reader<'a> {
    /// The next byte that is no space, which stays where it is.
    fn next(&mut self) -> Option<u8> {
        let left = &self.text.as_bytes()[self.at..];
        let is_space = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n' | b'\r');
        self.at += left.iter().take_while(|byte| is_space(byte)).count();
        self.text.as_bytes().get(self.at).copied()
    }

    /// Goes past this byte, if it is the next one.
    fn takes(&mut self, byte: u8) -> bool {
        let is_it = self.next() == Some(byte);
        self.at += usize::from(is_it);
        is_it
    }

    fn value(&mut self, depth: usize) -> Result<Json<'a>, &'static str> {
        let first = self.next().ok_or(NOT_JSON)?;
        if matches!(first, b'{' | b'[') && depth == DEEPEST {
            return Err("the body nests too deep");
        }
        match first {
            b'{' => {
                let mut fields = Vec::new();
                self.each(b'}', |reader| {
                    if reader.next() != Some(b'"') {
                        return Err(NOT_JSON);
                    }
                    let name = reader.string()?;
                    if !reader.takes(b':') {
                        return Err(NOT_JSON);
                    }
                    fields.push((name, reader.value(depth + 1)?));
                    Ok(())
                })?;
                Ok(Json::Object(fields))
            }
            b'[' => {
                let mut items = Vec::new();
                self.each(b']', |reader| {
                    items.push(reader.value(depth + 1)?);
                    Ok(())
                })?;
                Ok(Json::List(items))
            }
            b'"' => self.string().map(Json::Text),
            b'-' | b'0'..=b'9' => Ok(self.number()),
            _ => {
                let words = [
                    ("null", Json::Null),
                    ("true", Json::Boolean(true)),
                    ("false", Json::Boolean(false)),
                ];
                let left = &self.text[self.at..];
                let mut words = words.into_iter();
                let (word, value) = words
                    .find(|(word, _)| left.starts_with(word))
                    .ok_or(NOT_JSON)?;
                self.at += word.len();
                Ok(value)
            }
        }
    }

    /// Reads what is between the bracket that comes and `end`, with commas between.
    fn each(
        &mut self,
        end: u8,
        mut one: impl FnMut(&mut Self) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        self.at += 1;
        if self.takes(end) {
            return Ok(());
        }
        loop {
            one(self)?;
            if self.takes(end) {
                return Ok(());
            }
            if !self.takes(b',') {
                return Err(NOT_JSON);
            }
        }
    }

    fn number(&mut self) -> Json<'a> {
        let left = &self.text[self.at..];
        let is_of_it = |c: char| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E');
        let number = &left[..left.find(|c| !is_of_it(c)).unwrap_or(left.len())];
        self.at += number.len();
        let digits = number.strip_prefix('-').unwrap_or(number);
        let is_written_so = digits == "0" || !digits.starts_with('0');
        let read = number.parse().ok().filter(|_| is_written_so);
        read.map_or(Json::OtherNumber, Json::Number)
    }

    /// The string whose quote comes.
    fn string(&mut self) -> Result<Text<'a>, &'static str> {
        let left = &self.text[self.at + 1..];
        let (mut escaped, mut has_escapes) = (false, false);
        let end = left.bytes().position(|byte| {
            let ends = byte == b'"' && !escaped;
            escaped = byte == b'\\' && !escaped;
            has_escapes |= escaped;
            ends
        });
        let raw = &left[..end.ok_or(NOT_JSON)?];
        self.at += raw.len() + 2;
        if raw.bytes().any(|byte| byte < b' ') {
            return Err(NOT_JSON);
        }
        if !has_escapes {
            return Ok(Text::AsItCame(raw));
        }
        // It is never longer than it was written, so it does not grow and leave a copy.
        let mut text = String::with_capacity(raw.len());
        let read = unescape(raw, &mut text);
        // Before it is known to be right: what was read of it is erased too.
        let text = Secret::new(text);
        read.map(|()| Text::Read(text)).ok_or(NOT_JSON)
    }
}

/// Writes in `text` what a string says, or as much as is right.
fn unescape(raw: &str, text: &mut String) -> Option<()> {
    let mut left = raw;
    while let Some((before, after)) = left.split_once('\\') {
        text.push_str(before);
        let code = after.chars().next()?;
        left = &after[code.len_utf8()..];
        text.push(match code {
            '"' | '\\' | '/' => code,
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                let mut unit = four_digits(&mut left)?;
                // The first half of a character that takes two.
                if (0xD800..0xDC00).contains(&unit) {
                    left = left.strip_prefix("\\u")?;
                    let second = four_digits(&mut left)?;
                    let second = second.checked_sub(0xDC00).filter(|half| *half < 0x400)?;
                    unit = 0x10000 + ((unit - 0xD800) << 10) + second;
                }
                char::from_u32(unit)?
            }
            _ => return None,
        });
    }
    text.push_str(left);
    Some(())
}

fn four_digits(left: &mut &str) -> Option<u32> {
    let (digits, rest) = left.split_at_checked(4)?;
    *left = rest;
    let are_digits = digits.bytes().all(|byte| byte.is_ascii_hexdigit());
    are_digits.then(|| u32::from_str_radix(digits, 16).ok())?
}

// By its path, as this file is.
#[cfg(test)]
#[path = "json/tests.rs"]
mod tests;
