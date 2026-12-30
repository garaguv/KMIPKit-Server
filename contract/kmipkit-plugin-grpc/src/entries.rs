//! What an answer costs to read, known before it is read.

use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};

use crate::{WireError, proto};

/// The most entries of all the lists of one answer. An entry is a key of a
/// page, a digest, a kept attribute, a way of use, a name of a feature, a
/// supported call, a loaded library, a way of OAEP, a limit, a MAC, an optional block or a version:
/// anything there may be many of that is not a number.
///
/// An empty entry is 2 bytes in a message and up to some 400 in memory. So
/// the size of a message does not bound what reading it takes, and this
/// does: some 25 MB.
pub const MOST_ENTRIES: usize = 65_536;

/// A field that is a list, or that has one inside.
pub struct Lists {
    field: u32,
    many: bool,
    inside: &'static [Lists],
}

const fn many(field: u32, inside: &'static [Lists]) -> Lists {
    Lists {
        field,
        many: true,
        inside,
    }
}

const fn one(field: u32, inside: &'static [Lists]) -> Lists {
    Lists {
        field,
        many: false,
        inside,
    }
}

/// An answer, and where its lists are. `tests/generated.rs` holds each to
/// the `.proto`.
pub trait Reply: prost::Message + Default {
    /// Its name in the `.proto`.
    const NAME: &'static str;
    /// The fields that are lists, or that have one inside.
    const LISTS: &'static [Lists];
}

macro_rules! replies {
    ($($reply:ident: $lists:expr;)*) => {
        $(impl Reply for proto::$reply {
            const NAME: &'static str = stringify!($reply);
            const LISTS: &'static [Lists] = $lists;
        })*

        /// Every answer, and the paths of its lists: the numbers of the
        /// fields that lead to each.
        #[doc(hidden)]
        pub fn every_list() -> Vec<(&'static str, Vec<Vec<u32>>)> {
            vec![$((stringify!($reply), paths(<proto::$reply as Reply>::LISTS))),*]
        }
    };
}

const FACTS: &[Lists] = &[
    many(4, &[]),
    many(6, &[]),
    many(7, &[]),
    one(9, &[many(5, &[])]),
];
const CREATED: &[Lists] = &[one(2, &[one(2, FACTS)])];
const FOUND: &[Lists] = &[one(2, &[many(1, &[one(3, FACTS)])])];

replies! {
    GreetReply: &[one(1, &[many(1, &[])])];
    OpenReply: &[];
    CloseReply: &[];
    CapabilitiesReply: &[one(1, &[many(1, &[]), many(10, &[]), many(11, &[]), many(12, &[]), many(13, &[]), many(19, &[]), many(22, &[])])];
    HealthReply: &[];
    DescribeKeyReply: &[one(2, FACTS)];
    DestroyKeyReply: &[];
    CreateKeyReply: CREATED;
    ImportKeyReply: CREATED;
    ExportKeyReply: &[];
    SetStateReply: &[];
    SetAttributesReply: &[];
    CryptReply: &[];
    CreateKeyPairReply: CREATED;
    SignReply: &[];
    VerifyReply: &[];
    MacReply: &[];
    VerifyMacReply: &[];
    EncapsulateReply: &[one(2, &[one(1, &[one(2, FACTS)])])];
    DecapsulateReply: CREATED;
    WrapKeyReply: &[one(2, &[one(2, &[many(5, &[])])])];
    UnwrapKeyReply: CREATED;
    DeriveKeyReply: CREATED;
    JoinKeyReply: CREATED;
    RandomReply: &[];
    ListKeysReply: FOUND;
    FindKeyReply: FOUND;
    RefreshRefReply: &[];
}

fn paths(lists: &[Lists]) -> Vec<Vec<u32>> {
    let mut all = Vec::new();
    for list in lists {
        if list.many {
            all.push(vec![list.field]);
        }
        for mut path in paths(list.inside) {
            path.insert(0, list.field);
            all.push(path);
        }
    }
    all
}

/// Refuses an answer whose lists have more than [`MOST_ENTRIES`] in all.
/// Call it with the bytes of the answer before decoding them: it walks them
/// and keeps nothing.
///
/// ```
/// use kmipkit_plugin_grpc::{MOST_ENTRIES, bounded, proto};
///
/// // A page of keys, each with nothing in it: 2 bytes.
/// let page = |keys: usize| {
///     let mut answer = vec![0x12];
///     prost::encoding::encode_varint(2 * keys as u64, &mut answer);
///     answer.extend([0x0a, 0x00].repeat(keys));
///     answer
/// };
/// assert!(bounded::<proto::ListKeysReply>(&page(MOST_ENTRIES)).is_ok());
/// assert!(bounded::<proto::ListKeysReply>(&page(MOST_ENTRIES + 1)).is_err());
/// ```
pub fn bounded<R: Reply>(answer: &[u8]) -> Result<(), WireError> {
    let mut left = MOST_ENTRIES;
    walk(answer, R::LISTS, &mut left)
}

fn walk(mut message: &[u8], lists: &[Lists], left: &mut usize) -> Result<(), WireError> {
    let wrong = |_| WireError::new("the message cannot be read");
    if lists.is_empty() {
        return Ok(());
    }
    while !message.is_empty() {
        let (field, wire) = decode_key(&mut message).map_err(wrong)?;
        let list = lists.iter().find(|list| list.field == field);
        let (Some(list), WireType::LengthDelimited) = (list, wire) else {
            skip_field(wire, field, &mut message, DecodeContext::default()).map_err(wrong)?;
            continue;
        };
        if list.many {
            *left = left.checked_sub(1).ok_or_else(|| {
                WireError::new(format!("the lists have more than {MOST_ENTRIES} entries"))
            })?;
        }
        let length = decode_varint(&mut message).map_err(wrong)?;
        let inside = usize::try_from(length)
            .ok()
            .and_then(|length| message.split_at_checked(length));
        let (inside, rest) = inside
            .ok_or_else(|| WireError::new("a field of the message is longer than the message"))?;
        walk(inside, list.inside, left)?;
        message = rest;
    }
    Ok(())
}
