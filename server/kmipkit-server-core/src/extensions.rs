//! What this server has that the standard has not, all of it: the attributes and the
//! values of the *Vendor Identification* `KMIPKit`.
//!
//! `docs/extensions.md` says what each is for, and `vendor.yaml` says them to a client
//! library. A test holds the three to be the same (`server/kmipkit-server/src/extensions.rs`).

/// The *Vendor Identification* of the attributes. A client may not give another
/// attribute of it.
pub const VENDOR: &str = "KMIPKit";

/// The *Wrapping Method* of a key in the form in which its backend keeps it, under a
/// key that never leaves the backend. It names no key that wraps.
pub const AS_KEPT: u32 = 0x8000_0001;

/// The *Derivation Method* of the initial key of DUKPT, and those of the keys of EMV, for
/// which KMIP has no value. Each makes a key.
pub const DUKPT_INITIAL_KEY: u32 = 0x8000_0001;
/// The key of a card, by the option A of EMV.
pub const EMV_CARD_KEY_A: u32 = 0x8000_0002;
/// By the option B.
pub const EMV_CARD_KEY_B: u32 = 0x8000_0003;
/// By the option C, of AES.
pub const EMV_CARD_KEY_C: u32 = 0x8000_0004;
/// The key of a session of a card.
pub const EMV_SESSION_KEY: u32 = 0x8000_0005;

/// All the values, each with its enumeration and its name.
pub const VALUES: [(&str, u32, &str); 6] = [
    ("Wrapping Method", AS_KEPT, "As Kept By The Backend"),
    ("Derivation Method", DUKPT_INITIAL_KEY, "DUKPT Initial Key"),
    ("Derivation Method", EMV_CARD_KEY_A, "EMV Card Key A"),
    ("Derivation Method", EMV_CARD_KEY_B, "EMV Card Key B"),
    ("Derivation Method", EMV_CARD_KEY_C, "EMV Card Key C"),
    ("Derivation Method", EMV_SESSION_KEY, "EMV Session Key"),
];

/// The type of an attribute, by its name in KMIP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// *Text String*.
    Text,
    /// *Byte String*.
    Bytes,
    /// *Boolean*.
    Boolean,
}

/// An attribute of this server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension {
    /// Its *Attribute Name*.
    pub name: &'static str,
    /// The type of its value.
    pub kind: Kind,
}

const fn text(name: &'static str) -> Extension {
    let kind = Kind::Text;
    Extension { name, kind }
}

/// *Key Usage* of a key block.
pub const KEY_USAGE: Extension = text("KeyUsage");
/// *Mode of Use*.
pub const MODE_OF_USE: Extension = text("ModeOfUse");
/// *Key Version Number*.
pub const VERSION_NUMBER: Extension = text("KeyVersionNumber");
/// *Exportability*.
pub const EXPORTABILITY: Extension = text("Exportability");
/// The *Optional Blocks*, as a key block writes them.
pub const OPTIONAL_BLOCKS: Extension = text("OptionalBlocks");
/// The *Key Check Value*.
pub const CHECK_VALUE: Extension = Extension {
    name: "KeyCheckValue",
    kind: Kind::Bytes,
};
/// How it is computed: `Zeros` or `CMAC`.
pub const CHECK_METHOD: Extension = text("KeyCheckValueMethod");
/// Whether other keys may leave wrapped with this one.
pub const TRUSTED: Extension = Extension {
    name: "TrustedForWrapping",
    kind: Kind::Boolean,
};

/// How a symmetric key that a client brought came: `Clear`, `Wrapped` or `AsKept`. One that
/// this server made has none.
pub const CAME_AS: Extension = text("CameAs");

/// All of them.
pub const ATTRIBUTES: [Extension; 9] = [
    KEY_USAGE,
    MODE_OF_USE,
    VERSION_NUMBER,
    EXPORTABILITY,
    OPTIONAL_BLOCKS,
    CHECK_VALUE,
    CHECK_METHOD,
    TRUSTED,
    CAME_AS,
];
