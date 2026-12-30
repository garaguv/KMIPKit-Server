//! What a key block says of its key (ASC X9.143, which was TR-31 before): the
//! header, which is in the clear and tied to the key. Since 0.5.

use std::fmt;

/// What a key block says of its key, but for its algorithm, which is in the
/// [`KeySpec`](crate::KeySpec). Since 0.5.
///
/// The values are those of ASC X9.143: two characters say what the key is for (`P0`,
/// PIN encryption), and one what may be done with it (`E`, encrypt only). A backend
/// that keeps its keys in blocks of another form says the same with these.
///
/// ```
/// use kmipkit_plugin::KeyBlockHeader;
///
/// let mut header = KeyBlockHeader::new("P0", 'E');
/// assert!(header.is_well_formed() && header.is_exportable());
/// header.exportability = 'N';
/// assert!(!header.is_exportable());
/// assert!(!KeyBlockHeader::new("PIN", 'E').is_well_formed());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyBlockHeader {
    /// *Key Usage*: two characters.
    pub usage: String,
    /// *Mode of Use*.
    pub mode_of_use: char,
    /// *Key Version Number*: two characters. `00`: the key has none.
    pub version_number: String,
    /// *Exportability*: `E` under a key that is trusted, `N` never, `S` under any.
    pub exportability: char,
    /// The *Optional Blocks*, in their order, without the one that only fills
    /// (`PB`): that is of each block, and not of the key.
    pub optional: Vec<OptionalBlock>,
}

/// An *Optional Block* of a key block. Since 0.5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalBlock {
    /// Its two characters.
    pub id: String,
    /// What it has: printable ASCII.
    pub data: String,
}

fn upper(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit()
}

/// How far an *Exportability* lets a key go.
fn reach(exportability: char) -> u8 {
    match exportability {
        'S' => 2,
        'E' => 1,
        _ => 0,
    }
}

impl KeyBlockHeader {
    /// The header of a key that has no version, may be exported and has no optional
    /// block.
    pub fn new(usage: impl Into<String>, mode_of_use: char) -> KeyBlockHeader {
        KeyBlockHeader {
            usage: usage.into(),
            mode_of_use,
            version_number: "00".to_owned(),
            exportability: 'E',
            optional: Vec::new(),
        }
    }

    /// Whether every part has the length and the characters of its field. It does
    /// not look at whether they mean something, nor go together.
    pub fn is_well_formed(&self) -> bool {
        let two = |text: &str, of: fn(char) -> bool| text.len() == 2 && text.chars().all(of);
        let optional = |block: &OptionalBlock| {
            let printable = |c: char| (' '..='~').contains(&c);
            two(&block.id, upper) && block.id != "PB" && block.data.chars().all(printable)
        };
        two(&self.usage, upper)
            && upper(self.mode_of_use)
            // A component of a key has a small `c` here.
            && two(&self.version_number, |c| c.is_ascii_alphanumeric())
            && matches!(self.exportability, 'E' | 'N' | 'S')
            && self.optional.len() < 100
            && self.optional.iter().all(optional)
    }

    /// Whether a key block with this header gives no more than the key with that one
    /// has. A backend may turn round what a key does when it gives it, because whoever
    /// gets it does the other half: what one encrypts, the other decrypts.
    ///
    /// ```
    /// use kmipkit_plugin::KeyBlockHeader;
    ///
    /// let key = KeyBlockHeader::new("P0", 'E');
    /// assert!(KeyBlockHeader::new("P0", 'D').gives_no_more_than(&key));
    /// assert!(!KeyBlockHeader::new("P0", 'B').gives_no_more_than(&key));
    /// assert!(!KeyBlockHeader::new("D0", 'E').gives_no_more_than(&key));
    /// ```
    pub fn gives_no_more_than(&self, key: &KeyBlockHeader) -> bool {
        let halves: &[char] = match key.mode_of_use {
            'B' | 'D' | 'E' => &['D', 'E'],
            'C' | 'G' | 'V' => &['G', 'V'],
            'T' => &['D', 'S'],
            // It says nothing of what the key may do.
            'N' => &['B', 'C', 'D', 'E', 'G', 'S', 'T', 'V', 'X', 'Y'],
            _ => &[],
        };
        let mode = self.mode_of_use == key.mode_of_use || halves.contains(&self.mode_of_use);
        mode && self.usage == key.usage
            && self.version_number == key.version_number
            && self.goes_no_further_than(key)
    }

    /// Whether a key with this header is the one that was asked for with that one: with the
    /// same usage, mode of use and version number, **and no more exportable**. It may
    /// have more optional blocks: some backends add one, as that of the hash of a key of
    /// HMAC. Those that were asked for are all there.
    ///
    /// A private key may be kept in a form with no place for its exportability. Then a
    /// backend says `N` of it, which is what it can answer for.
    ///
    /// ```
    /// use kmipkit_plugin::{KeyBlockHeader, OptionalBlock};
    ///
    /// let asked = KeyBlockHeader::new("M7", 'C');
    /// let mut made = asked.clone();
    /// made.optional = vec![OptionalBlock { id: "HM".to_owned(), data: "21".to_owned() }];
    /// assert!(made.answers(&asked) && !asked.answers(&made));
    /// made.exportability = 'N';
    /// assert!(made.answers(&asked));
    /// assert!(!KeyBlockHeader::new("M7", 'G').answers(&asked));
    /// ```
    pub fn answers(&self, asked: &KeyBlockHeader) -> bool {
        let mut own = self.optional.iter();
        self.usage == asked.usage
            && self.mode_of_use == asked.mode_of_use
            && self.version_number == asked.version_number
            && self.goes_no_further_than(asked)
            // In their order, whatever is between them.
            && asked.optional.iter().all(|block| own.any(|one| one == block))
    }

    /// The header as it is at the start of a key block: of this version and algorithm,
    /// with `rest` characters after it, and filled up to a whole number of blocks of
    /// `block_bytes`, which are those of the cipher of the version. `None`: a key
    /// block cannot say it.
    ///
    /// ```
    /// use kmipkit_plugin::{KeyBlock, KeyBlockHeader, OptionalBlock};
    ///
    /// let mut header = KeyBlockHeader::new("B0", 'X');
    /// header.optional = vec![OptionalBlock { id: "KS".to_owned(), data: "18FF".to_owned() }];
    /// let written = header.written('D', 'T', 2, 16).unwrap();
    /// assert_eq!(written, "D0034B0TX00E0200KS0818FFPB080000");
    /// assert_eq!(KeyBlock::read((written + "00").as_bytes()).unwrap().header, header);
    /// ```
    pub fn written(
        &self,
        version: char,
        algorithm: char,
        rest: usize,
        block_bytes: usize,
    ) -> Option<String> {
        if !self.is_well_formed() || !upper(version) || !upper(algorithm) || block_bytes == 0 {
            return None;
        }
        let mut optional = String::new();
        for block in &self.optional {
            let short = block.data.len() + 4;
            optional += &match short {
                4..=255 => format!("{}{short:02X}{}", block.id, block.data),
                // `00`, how many digits the length has, and the length.
                _ => format!("{}0004{:04X}{}", block.id, short + 6, block.data),
            };
        }
        let mut count = self.optional.len();
        if !optional.len().is_multiple_of(block_bytes) {
            // The block that fills has its two characters and its length at least.
            let bytes = 4 + (block_bytes - (optional.len() + 4) % block_bytes) % block_bytes;
            optional += &format!("PB{bytes:02X}{}", "0".repeat(bytes - 4));
            count += 1;
        }
        let length = 16 + optional.len() + rest;
        (length <= 9999 && count <= 99).then(|| {
            format!(
                "{version}{length:04}{}{algorithm}{}{}{}{count:02}00{optional}",
                self.usage, self.mode_of_use, self.version_number, self.exportability
            )
        })
    }

    /// Whether the *Exportability* lets the key go no further than that of this one.
    pub fn goes_no_further_than(&self, other: &KeyBlockHeader) -> bool {
        reach(self.exportability) <= reach(other.exportability)
    }

    /// Which part of a key this is, if it is one: a *Key Version Number* from `c1` to `c9`, which
    /// ASC X9.143 has for a component. `None`: it is a whole key.
    ///
    /// ```
    /// use kmipkit_plugin::KeyBlockHeader;
    ///
    /// let mut header = KeyBlockHeader::new("K0", 'B');
    /// assert_eq!(header.part(), None);
    /// header.version_number = "c2".to_owned();
    /// assert_eq!(header.part(), Some(2));
    /// ```
    pub fn part(&self) -> Option<u8> {
        match self.version_number.as_bytes() {
            [b'c', number @ b'1'..=b'9'] => Some(number - b'0'),
            _ => None,
        }
    }

    /// Whether the key may leave under another one.
    pub fn is_exportable(&self) -> bool {
        self.exportability != 'N'
    }
}

/// A key block, read: its header, and what is encrypted. Nothing here opens it, nor
/// knows whether its MAC is good. Since 0.5.
///
/// ```
/// use kmipkit_plugin::KeyBlock;
///
/// let block = KeyBlock::read(b"D0112K0AN00E0000B8").is_none();
/// assert!(block, "it says that it is longer");
/// ```
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyBlock<'a> {
    /// The *Key Block Version ID*: `B` or `D`, for one.
    pub version: char,
    /// The *Algorithm* of the key: `A` for AES, `T` for 3DES.
    pub algorithm: char,
    /// What it says of its key.
    pub header: KeyBlockHeader,
    /// The header as it is in the block, optional blocks included: what the MAC
    /// covers.
    pub written: &'a str,
    /// What follows it: the encrypted key and the MAC, in hexadecimal.
    pub rest: &'a str,
}

/// It shows no more than the length of what is encrypted.
impl fmt::Debug for KeyBlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBlock")
            .field("version", &self.version)
            .field("algorithm", &self.algorithm)
            .field("header", &self.header)
            .field("rest", &format_args!("<{} bytes>", self.rest.len()))
            .finish()
    }
}

impl<'a> KeyBlock<'a> {
    /// Reads a key block. `None`: it is none.
    pub fn read(block: &'a [u8]) -> Option<KeyBlock<'a>> {
        // ASCII: each character is a byte from here on.
        let text = std::str::from_utf8(block).ok().filter(|it| it.is_ascii())?;
        let fixed = text.get(..16)?;
        let one = |at: usize| fixed.as_bytes().get(at).map(|byte| char::from(*byte));
        let decimal = |digits: &str| {
            let all = digits.bytes().all(|byte| byte.is_ascii_digit());
            all.then(|| digits.parse::<usize>().ok()).flatten()
        };
        if decimal(&fixed[1..5])? != text.len() || !upper(one(0)?) || !upper(one(7)?) {
            return None;
        }
        let mut header = KeyBlockHeader {
            usage: fixed[5..7].to_owned(),
            mode_of_use: one(8)?,
            version_number: fixed[9..11].to_owned(),
            exportability: one(11)?,
            optional: Vec::new(),
        };
        let mut at = 16;
        for _ in 0..decimal(&fixed[12..14])? {
            let id = text.get(at..at + 2)?;
            let hex = |digits: &str| {
                let all = digits.bytes().all(|byte| byte.is_ascii_hexdigit());
                all.then(|| usize::from_str_radix(digits, 16).ok())
                    .flatten()
            };
            // The length counts all of the block. `00`: it does not fit in two
            // digits, and how many it has comes first.
            let (length, data_at) = match hex(text.get(at + 2..at + 4)?)? {
                0 => {
                    let digits = hex(text.get(at + 4..at + 6)?)?;
                    let end = at + 6 + digits;
                    // No block has a length of more digits than this.
                    let digits = Some(digits).filter(|digits| (1..=8).contains(digits))?;
                    (hex(text.get(at + 6..at + 6 + digits)?)?, end)
                }
                length => (length, at + 4),
            };
            let end = at.checked_add(length)?;
            let data = text.get(data_at..end)?;
            if id != "PB" {
                header.optional.push(OptionalBlock {
                    id: id.to_owned(),
                    data: data.to_owned(),
                });
            }
            at = end;
        }
        header.is_well_formed().then_some(KeyBlock {
            version: one(0)?,
            algorithm: one(7)?,
            header,
            written: text.get(..at)?,
            rest: text.get(at..)?,
        })
    }
}

/// The check value of a key: a few bytes by which two people see that they have the
/// same key. Since 0.5.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckValue {
    /// How it was made.
    pub method: CheckMethod,
    /// The bytes, which are the first ones of the result.
    pub value: Vec<u8>,
}

impl CheckValue {
    /// A check value.
    pub fn new(method: CheckMethod, value: impl Into<Vec<u8>>) -> CheckValue {
        CheckValue {
            method,
            value: value.into(),
        }
    }
}

/// How a [`CheckValue`] is made. Since 0.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CheckMethod {
    /// The key encrypts a block of zeros: what is done with DES and 3DES.
    Zeros,
    /// The CMAC of a block of zeros: what is done with AES.
    Cmac,
    /// The HMAC of no data at all, with the hash the key is for: what is done with a key of
    /// HMAC.
    Hmac,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_is_read_with_its_optional_blocks_and_without_what_fills() {
        let long = "x".repeat(300);
        let mut text = format!(
            "D0000B0TX12S0400KS18FFFF9876543210E00000CT0004{:04X}{long}",
            310
        );
        text += "PB0Bzzzzzzz";
        text += "TS04";
        let header = text.len();
        text += "0123456789ABCDEF";
        text.replace_range(1..5, &format!("{:04}", text.len()));
        let block = KeyBlock::read(text.as_bytes()).unwrap();
        assert_eq!((block.version, block.algorithm), ('D', 'T'));
        assert_eq!(block.written.len(), header);
        assert_eq!(block.rest, "0123456789ABCDEF");
        let mut expected = KeyBlockHeader::new("B0", 'X');
        (expected.version_number, expected.exportability) = ("12".to_owned(), 'S');
        let of = |(id, data): (&str, &str)| OptionalBlock {
            id: id.to_owned(),
            data: data.to_owned(),
        };
        expected.optional = [
            ("KS", "FFFF9876543210E00000"),
            ("CT", &long[..]),
            ("TS", ""),
        ]
        .map(of)
        .to_vec();
        assert_eq!(block.header, expected);
        assert!(!format!("{block:?}").contains("0123456789"));

        // Cut anywhere, or with any byte that is another, it does not fail otherwise.
        for cut in 0..text.len() {
            assert!(KeyBlock::read(&text.as_bytes()[..cut]).is_none());
        }
        for place in 0..text.len() {
            for byte in [0, b'0', b'9', b'F', b'z', 0xC3] {
                let mut other = text.clone().into_bytes();
                other[place] = byte;
                let _ = KeyBlock::read(&other);
            }
        }
    }

    #[test]
    fn what_is_no_block_is_none() {
        for wrong in [
            "",
            "D0016P0AE00E0000X",
            "D0016P0AE00X0000",
            "D0016p0AE00E0000",
            "D0016P0AE00E0100",
            "D0020P0AE00E0100KS03",
            "D0022P0AE00E0100KS0000",
            "D+016P0AE00E0000",
        ] {
            assert!(KeyBlock::read(wrong.as_bytes()).is_none(), "{wrong}");
        }
        assert!(KeyBlock::read(b"D0016P0AE00E0000").is_some());
    }
}
