//! What a key block says of its key (ASC X9.143, which was TR-31 before), in the
//! attributes of the object, and what it lets the key do (decision 0110).
//!
//! The attributes are of the *Vendor Identification* `KMIPKit`
//! ([`extensions`]). A client gives them when it makes or
//! brings the key; after that nobody changes them: they are tied to the key in every
//! block that leaves.
//!
//! **What the key block says goes before the *Cryptographic Usage Mask*.** The mask can
//! only take away: a key for PINs encrypts no data here, whatever its mask has.

use std::cell::RefCell;

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters, VendorAttribute};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask as Mask, KeyRoleType as Role,
    Mask as _, ResultReason,
};
use kmipkit::ttlv::Value;
use kmipkit_plugin::{
    CheckMethod, CheckValue, Created, ImportKey, KeyBlock, KeyBlockHeader, KeyFacts,
};

use super::attributes;
use super::crypt::Use;
use super::operations::{first, refusal};
use crate::extensions::{self as names, Extension, Kind};

fn wrong(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::InvalidAttributeValue, why)
}

/// The attribute of this server with this name.
pub(super) fn known(name: &str) -> Option<&'static Extension> {
    names::ATTRIBUTES.iter().find(|one| one.name == name)
}

/// Whether the attribute is one of this server's.
pub(super) fn is_ours(given: &Given) -> bool {
    matches!(given, Given::Vendor(vendor) if vendor.vendor_identification == names::VENDOR)
}

/// An attribute of this server, written.
fn written(which: &Extension, value: Value) -> Given {
    Given::Vendor(VendorAttribute {
        vendor_identification: names::VENDOR.to_owned(),
        attribute_name: which.name.to_owned(),
        attribute_value: Some(value),
    })
}

/// The value of one.
fn value<'a>(given: &'a [Given], which: &Extension) -> Option<&'a Value> {
    given.iter().find_map(|given| match given {
        Given::Vendor(vendor) if is_ours(given) && vendor.attribute_name == which.name => {
            vendor.attribute_value.as_ref()
        }
        _ => None,
    })
}

fn text<'a>(given: &'a [Given], which: &Extension) -> Option<&'a str> {
    match value(given, which) {
        Some(Value::TextString(text)) => Some(text),
        _ => None,
    }
}

/// Whether the value of an attribute of this server is of its type and can be true.
pub(super) fn heard(which: &Extension, value: Option<&Value>) -> Result<(), Refusal> {
    let probe = |change: &dyn Fn(&mut KeyBlockHeader)| {
        let mut header = KeyBlockHeader::new("D0", 'N');
        change(&mut header);
        header.is_well_formed()
    };
    let one = |text: &str| {
        let mut all = text.chars();
        all.next().filter(|_| all.next().is_none())
    };
    let good = match (which.kind, value) {
        (Kind::Text, Some(Value::TextString(text))) => match *which {
            names::KEY_USAGE => probe(&|header| header.usage.clone_from(text)),
            names::VERSION_NUMBER => probe(&|header| header.version_number.clone_from(text)),
            names::MODE_OF_USE => {
                one(text).is_some_and(|mode| probe(&|header| header.mode_of_use = mode))
            }
            names::EXPORTABILITY => {
                one(text).is_some_and(|which| probe(&|header| header.exportability = which))
            }
            names::OPTIONAL_BLOCKS => blocks_in(text).is_some(),
            names::CAME_AS => ["Clear", "Wrapped", "AsKept"].contains(&&text[..]),
            _ => method(text).is_some(),
        },
        (Kind::Bytes, Some(Value::ByteString(bytes))) => (2..=16).contains(&bytes.len()),
        (Kind::Boolean, Some(Value::Boolean(_))) => true,
        _ => false,
    };
    match good {
        true => Ok(()),
        false => {
            let name = which.name;
            Err(wrong(format!(
                "the value of the attribute {name:?} of KMIPKit is not one it can have"
            )))
        }
    }
}

/// The optional blocks of a header, as a key block writes them.
fn blocks_of(header: &KeyBlockHeader) -> Option<String> {
    // Of one byte: nothing fills.
    let written = header.written('D', 'A', 0, 1)?;
    written.get(16..).map(str::to_owned)
}

/// The header with the optional blocks that a text has.
fn blocks_in(text: &str) -> Option<KeyBlockHeader> {
    // How many they are is what is not known: the header says it, and it is read.
    let read = |count: usize| {
        let whole = format!("D{:04}D0AN00E{count:02}00{text}", 16 + text.len());
        let header = KeyBlock::read(whole.as_bytes())?.header;
        (blocks_of(&header).as_deref() == Some(text)).then_some(header)
    };
    if !text.is_ascii() || text.len() > 9000 {
        return None;
    }
    // Each has four characters at least.
    (0..=(text.len() / 4).min(99)).find_map(read)
}

/// How a check value is computed, by the name that the attribute has.
fn method(name: &str) -> Option<CheckMethod> {
    match name {
        "Zeros" => Some(CheckMethod::Zeros),
        "CMAC" => Some(CheckMethod::Cmac),
        "HMAC" => Some(CheckMethod::Hmac),
        _ => None,
    }
}

fn method_name(method: CheckMethod) -> Option<&'static str> {
    match method {
        CheckMethod::Zeros => Some("Zeros"),
        CheckMethod::Cmac => Some("CMAC"),
        CheckMethod::Hmac => Some("HMAC"),
        _ => None,
    }
}

/// The usage that a key has by its *Key Role Type* (KMIP 2.1, section 11.27, which
/// takes them from X9 TR-31). That of data has more than one.
fn usages_of(role: Role) -> &'static [&'static str] {
    match role {
        Role::Bdk => &["B0"],
        Role::Cvk => &["C0"],
        Role::Dek => &["D0", "D1", "D3"],
        Role::Mkac => &["E0"],
        Role::Mksmc => &["E1"],
        Role::Mksmi => &["E2"],
        Role::Mkdac => &["E3"],
        Role::Mkdn => &["E4"],
        Role::Mkcp => &["E5"],
        Role::Mkoth => &["E6"],
        Role::Kek => &["K0"],
        Role::Trkbk => &["K1"],
        Role::Mac16609 => &["M0"],
        Role::Mac97971 => &["M1"],
        Role::Mac97972 => &["M2"],
        Role::Mac97973 => &["M3"],
        Role::Mac97974 => &["M4"],
        Role::Mac97975 => &["M5"],
        Role::Zpk => &["P0"],
        Role::Pvkibm => &["V1"],
        Role::Pvkpvv => &["V2"],
        Role::Pvkoth => &["V0"],
        Role::Dukpt => &["B1"],
        Role::Iv => &["I0"],
        // One that is not known agrees with nothing.
        _ => &[],
    }
}

/// What the uses of KMIP are to a usage and a mode: the bits a key with them may have.
fn bits_of(header: &KeyBlockHeader) -> Mask {
    let encrypts = Mask::ENCRYPT | Mask::WRAP_KEY;
    let decrypts = Mask::DECRYPT | Mask::UNWRAP_KEY;
    let signs = Mask::SIGN | Mask::CERTIFICATE_SIGN | Mask::CRL_SIGN;
    let macs = Mask::MAC_GENERATE | Mask::MAC_VERIFY;
    let derives = Mask::DERIVE_KEY | Mask::KEY_AGREEMENT;
    let of_the_mode = match header.mode_of_use {
        'B' => encrypts | decrypts,
        'E' => encrypts,
        'D' => decrypts,
        'C' => macs,
        'G' => Mask::MAC_GENERATE,
        'V' => Mask::MAC_VERIFY | Mask::VERIFY,
        'S' => signs,
        'T' => signs | decrypts,
        'X' | 'Y' => derives,
        'N' => encrypts | decrypts | signs | Mask::VERIFY | macs | derives,
        // What is of its owner says nothing that a mask can.
        _ => Mask::default(),
    };
    let wraps = Mask::WRAP_KEY | Mask::UNWRAP_KEY;
    let of_the_usage = match header.usage.chars().next() {
        Some('K') => wraps | derives,
        Some('D') => Mask::ENCRYPT | Mask::DECRYPT,
        Some('M') => macs,
        Some('S') => signs | Mask::VERIFY,
        // Of these no operation here does anything: what their mask may say of them is
        // what they are computed with.
        Some('C' | 'V') => macs,
        Some('P') => Mask::ENCRYPT | Mask::DECRYPT,
        // Derived from, whatever the mode says.
        Some('B' | 'E') => return derives,
        // Of a country or of a maker.
        _ => Mask::ENCRYPT | Mask::DECRYPT | macs | derives,
    };
    Mask::from_bits(of_the_mode.bits() & of_the_usage.bits())
}

/// The mode of use of a key with this mask, if the client does not say it.
fn mode_of(mask: Mask) -> char {
    let any = |bits: &[Mask]| bits.iter().any(|bit| mask.contains(*bit));
    let encrypts = any(&[Mask::ENCRYPT, Mask::WRAP_KEY]);
    let decrypts = any(&[Mask::DECRYPT, Mask::UNWRAP_KEY]);
    let signs = any(&[Mask::SIGN, Mask::CERTIFICATE_SIGN, Mask::CRL_SIGN]);
    let (makes, checks) = (any(&[Mask::MAC_GENERATE]), any(&[Mask::MAC_VERIFY]));
    let verifies = any(&[Mask::VERIFY]);
    let derives = any(&[Mask::DERIVE_KEY, Mask::KEY_AGREEMENT]);
    match (encrypts, decrypts, signs, makes, checks || verifies) {
        (true, true, false, false, false) => 'B',
        (true, false, false, false, false) => 'E',
        (false, true, false, false, false) => 'D',
        (false, false, true, false, false) => 'S',
        (false, true, true, false, false) => 'T',
        (false, false, false, true, true) if !verifies => 'C',
        (false, false, false, true, false) => 'G',
        (false, false, false, false, true) => 'V',
        (false, false, false, false, false) if derives => 'X',
        _ => 'N',
    }
}

/// What the other key of a pair says, of one that says this: the same usage, and the
/// other half of what it does.
pub(super) fn facing(header: &KeyBlockHeader) -> KeyBlockHeader {
    let mut other = header.clone();
    other.mode_of_use = match header.mode_of_use {
        'S' => 'V',
        'V' => 'S',
        'D' => 'E',
        'E' => 'D',
        mode => mode,
    };
    // The public key is given to anybody.
    other.exportability = 'E';
    other
}

/// Whether the mask of a key and the roles that its attributes say are of what its key
/// block says.
fn fits(given: &[Given], header: &KeyBlockHeader) -> Result<(), Refusal> {
    let mask = first!(given, CryptographicUsageMask).unwrap_or_default();
    if !bits_of(header).contains(mask) {
        let (usage, mode) = (&header.usage, header.mode_of_use);
        return Err(wrong(format!(
            "the Cryptographic Usage Mask has more than a key with the Key Usage {usage} and the \
             Mode of Use {mode} may do"
        )));
    }
    roles_agree(given, header)
}

/// Whether every *Key Role Type* of the attributes is that of the key block. Asked
/// again when a client changes the *Cryptographic Parameters*.
pub(super) fn roles_agree(given: &[Given], header: &KeyBlockHeader) -> Result<(), Refusal> {
    let mut roles = given.iter().filter_map(|given| match given {
        Given::CryptographicParameters(said) => said.key_role_type,
        _ => None,
    });
    let agrees = |role: Enumerated<Role>| {
        let usages = role.known().map_or(&[][..], usages_of);
        usages.contains(&header.usage.as_str())
    };
    match roles.find(|role| !agrees(*role)) {
        None => Ok(()),
        Some(role) => Err(wrong(format!(
            "the Key Role Type {role} is not that of a key with the Key Usage {}",
            header.usage
        ))),
    }
}

/// Refuses what is of the key block of a key, of anything else.
pub(super) fn not_said(given: &[Given]) -> Result<(), Refusal> {
    match given.iter().any(is_ours) {
        false => Ok(()),
        true => {
            let why = "of the attributes of KMIPKit, only a key has those of a key block";
            Err(refusal(ResultReason::InvalidAttribute, why))
        }
    }
}

/// The usage that the *Key Role Type* of the attributes gives, for a client that says
/// that alone: KMIP has a role for most of them.
pub(super) fn by_the_role(given: &[Given]) -> Option<Given> {
    let mut roles = given.iter().filter_map(|given| match given {
        Given::CryptographicParameters(said) => said.key_role_type,
        _ => None,
    });
    let usage = usages_of(roles.next()?.known()?).first()?;
    is_not_in(given, &names::KEY_USAGE).then(|| usage_is(usage))
}

fn is_not_in(given: &[Given], which: &Extension) -> bool {
    value(given, which).is_none()
}

/// The usage that the client says, to be that of the other half of a pair too.
pub(super) fn usage_said(given: &[Given]) -> Option<Given> {
    let usage = value(given, &names::KEY_USAGE)?;
    Some(written(&names::KEY_USAGE, usage.clone()))
}

/// The *Key Usage* of a key in parts of which the client says none, by what it will do.
pub(super) fn usage_for(
    mask: Mask,
    algorithm: CryptographicAlgorithm,
) -> Result<&'static str, Refusal> {
    let is_in = |bits: Mask| mask != Mask::default() && bits.contains(mask);
    let is_a_cipher = matches!(
        algorithm,
        CryptographicAlgorithm::Aes | CryptographicAlgorithm::TripleDes
    );
    match () {
        () if is_in(Mask::ENCRYPT | Mask::DECRYPT) => Ok("D0"),
        () if is_in(Mask::WRAP_KEY | Mask::UNWRAP_KEY) => Ok("K0"),
        () if is_in(Mask::DERIVE_KEY) => Ok("B3"),
        () if is_in(Mask::MAC_GENERATE | Mask::MAC_VERIFY) => match is_a_cipher {
            true => Ok("M6"),
            false => Ok("M7"),
        },
        () => Err(wrong(
            "a part leaves in a key block, which says what its key is for: give its KeyUsage, or a \
             Cryptographic Usage Mask of one use",
        )),
    }
}

/// The attribute that says this usage, where the server knows it and the client did not say
/// it.
pub(super) fn usage_is(usage: &str) -> Given {
    written(&names::KEY_USAGE, Value::TextString(usage.to_owned()))
}

/// The header of a key that is made, or that comes in the clear, with what the client
/// does not say filled in. `None`: it says nothing of a key block.
///
/// `extractable`: what the client asked, which the *Exportability* may make false.
pub(super) fn asked(
    given: &[Given],
    extractable: &mut bool,
) -> Result<Option<KeyBlockHeader>, Refusal> {
    let of_a_block = [
        names::KEY_USAGE,
        names::MODE_OF_USE,
        names::VERSION_NUMBER,
        names::EXPORTABILITY,
        names::OPTIONAL_BLOCKS,
    ];
    if !of_a_block.iter().any(|one| value(given, one).is_some()) {
        return Ok(None);
    }
    let usage = text(given, &names::KEY_USAGE).ok_or_else(|| {
        let why = "what a key block says of a key begins with its KeyUsage";
        refusal(ResultReason::InvalidField, why)
    })?;
    let mask = first!(given, CryptographicUsageMask).unwrap_or_default();
    let mut header = KeyBlockHeader::new(usage, mode_of(mask));
    if let Some(mode) = text(given, &names::MODE_OF_USE).and_then(|mode| mode.chars().next()) {
        header.mode_of_use = mode;
    }
    if let Some(version) = text(given, &names::VERSION_NUMBER) {
        version.clone_into(&mut header.version_number);
    }
    if let Some(blocks) = text(given, &names::OPTIONAL_BLOCKS).and_then(blocks_in) {
        header.optional = blocks.optional;
    }
    if header.part().is_some() {
        return Err(wrong(
            "a KeyVersionNumber from c1 to c9 is of a part of a key: Create Split Key makes them",
        ));
    }
    let said = text(given, &names::EXPORTABILITY).and_then(|said| said.chars().next());
    // The block would go on saying it wherever the key went as the backend keeps it, and it
    // is what is believed when it comes back.
    if said.is_some_and(|said| said != 'N') && first!(given, Extractable) == Some(false) {
        return Err(wrong(
            "a key that is not Extractable has the Exportability N",
        ));
    }
    header.exportability = said.unwrap_or(if *extractable { 'E' } else { 'N' });
    stays(given, &header, extractable)?;
    fits(given, &header)?;
    Ok(Some(header))
}

/// Of a key whose block says that it is never exported, *Extractable* is false.
fn stays(given: &[Given], header: &KeyBlockHeader, extractable: &mut bool) -> Result<(), Refusal> {
    if !header.is_exportable() {
        if first!(given, Extractable) == Some(true) {
            return Err(wrong(
                "the Exportability N is of a key that is not Extractable",
            ));
        }
        *extractable = false;
    }
    Ok(())
}

/// Whether what the client says of a key that comes in a key block is what the block
/// says.
pub(super) fn agrees(
    given: &[Given],
    header: &KeyBlockHeader,
    extractable: &mut bool,
) -> Result<(), Refusal> {
    let says = said(header);
    for given in given.iter().filter(|given| is_ours(given)) {
        let Given::Vendor(vendor) = given else {
            continue;
        };
        // Those of its check value are of the key, and not of the block.
        let of_the_key = [names::CHECK_VALUE.name, names::CHECK_METHOD.name];
        if !of_the_key.contains(&vendor.attribute_name.as_str()) && !says.contains(given) {
            let name = &vendor.attribute_name;
            return Err(wrong(format!(
                "the attribute {name:?} is not what the key block says"
            )));
        }
    }
    stays(given, header, extractable)?;
    fits(given, header)
}

/// The attributes of a header.
pub(super) fn said(header: &KeyBlockHeader) -> Vec<Given> {
    let text = |which, text: String| written(which, Value::TextString(text));
    let mut said = vec![
        text(&names::KEY_USAGE, header.usage.clone()),
        text(&names::MODE_OF_USE, header.mode_of_use.to_string()),
        text(&names::VERSION_NUMBER, header.version_number.clone()),
        text(&names::EXPORTABILITY, header.exportability.to_string()),
    ];
    let blocks = blocks_of(header).filter(|blocks| !blocks.is_empty());
    said.extend(blocks.map(|blocks| text(&names::OPTIONAL_BLOCKS, blocks)));
    said
}

/// The attributes of what a backend says of the key block and the check value of a
/// key: what the object is kept with.
pub(super) fn of_the_facts(facts: &KeyFacts) -> Result<Vec<Given>, &'static str> {
    let mut all = Vec::new();
    if let Some(header) = &facts.header {
        if !header.is_well_formed() || blocks_of(header).is_none() {
            return Err("it says of a key what no key block can");
        }
        all.extend(said(header));
    }
    if let Some(CheckValue { method, value, .. }) = &facts.check_value
        && let Some(name) = method_name(*method)
    {
        let value = Value::ByteString(value.clone());
        all.push(written(&names::CHECK_VALUE, value));
        let name = Value::TextString(name.to_owned());
        all.push(written(&names::CHECK_METHOD, name));
    }
    Ok(all)
}

/// What a new key has by what the backend says of its key block, which is the one it was
/// asked for: that one, with an optional block more or less exportable
/// ([`KeyBlockHeader::answers`]).
pub(super) fn made(
    asked: Option<&KeyBlockHeader>,
    facts: &KeyFacts,
) -> Result<Vec<Given>, &'static str> {
    if asked.is_some_and(|asked| !answers(facts, asked)) {
        return Err("it made a key whose key block says another thing than the client");
    }
    of_the_facts(facts)
}

/// Whether what a backend says of the key block of a key is what it was asked for.
pub(super) fn answers(facts: &KeyFacts, asked: &KeyBlockHeader) -> bool {
    let said = facts.header.as_ref();
    said.is_some_and(|said| said.answers(asked))
}

/// Whether a key may leave for somebody else: what *Extractable* says of it. Not if its key
/// block says that it is never exported, whatever else the backend says.
pub(super) fn leaves(facts: &KeyFacts) -> bool {
    let header = facts.header.as_ref();
    facts.leaves() && header.is_none_or(KeyBlockHeader::is_exportable)
}

/// What a key that came in the clear has from its backend. What is wrong with what the
/// client says of it goes to `wrong`, with the words for the client.
pub(super) fn brought(
    given: &[Given],
    request: &ImportKey,
    created: &Created,
    wrong: &RefCell<Option<Refusal>>,
) -> Result<Vec<Given>, &'static str> {
    let facts = &created.facts;
    if let Err(refused) = is_checked(given, facts) {
        wrong.replace(Some(refused));
        return Err("it is another key than the check value of the client says");
    }
    // They were written once already, to count them.
    let mut all = made(request.header.as_ref(), facts)?;
    all.extend(attributes::fixed(&request.parameters, facts)?);
    Ok(all)
}

/// The header of an object, from its attributes. `None`: its key was made without one.
pub(super) fn of(kept: &[Given]) -> Option<KeyBlockHeader> {
    let mode = text(kept, &names::MODE_OF_USE)?.chars().next()?;
    let mut header = KeyBlockHeader::new(text(kept, &names::KEY_USAGE)?, mode);
    text(kept, &names::VERSION_NUMBER)?.clone_into(&mut header.version_number);
    header.exportability = text(kept, &names::EXPORTABILITY)?.chars().next()?;
    if let Some(blocks) = text(kept, &names::OPTIONAL_BLOCKS) {
        header.optional = blocks_in(blocks)?.optional;
    }
    Some(header)
}

/// Whether the key is the one whose check value the client gives.
pub(super) fn is_checked(given: &[Given], facts: &KeyFacts) -> Result<(), Refusal> {
    let Some(value) = value(given, &names::CHECK_VALUE) else {
        return Ok(());
    };
    let Value::ByteString(asked) = value else {
        return Ok(());
    };
    let has = facts.check_value.as_ref().ok_or_else(|| {
        let why = "the backend gives no Key Check Value to compare that of the request with";
        refusal(ResultReason::FeatureNotSupported, why)
    })?;
    let of_the_method = text(given, &names::CHECK_METHOD)
        .and_then(method)
        .is_none_or(|asked| asked == has.method);
    // People write three bytes of one, or five.
    let same = has.value.starts_with(asked) || asked.starts_with(&has.value);
    match of_the_method && same && !has.value.is_empty() {
        true => Ok(()),
        false => Err(wrong("the Key Check Value is not that of the key")),
    }
}

/// Whether an attribute says which key it is, by its check value.
pub(super) fn is_of_the_check(given: &Given) -> bool {
    let of_the_key = [names::CHECK_VALUE.name, names::CHECK_METHOD.name];
    is_ours(given)
        && matches!(given, Given::Vendor(one) if of_the_key.contains(&one.attribute_name.as_str()))
}

/// Whether the check value that a client gives of a key that is still to be made has three bytes at least,
/// which is what people write of one: with fewer, another key would have it soon.
pub(super) fn is_whole_check(given: &[Given]) -> Result<(), Refusal> {
    match value(given, &names::CHECK_VALUE) {
        Some(Value::ByteString(value)) if value.len() < 3 => Err(wrong(
            "the Key Check Value of the key has three bytes or more",
        )),
        _ => Ok(()),
    }
}

/// Of a key this server makes, the backend says the check value.
pub(super) fn is_not_checked(given: &[Given]) -> Result<(), Refusal> {
    let mut all = [names::CHECK_VALUE, names::CHECK_METHOD].into_iter();
    match all.any(|one| value(given, &one).is_some()) {
        false => Ok(()),
        true => {
            let why = "the Key Check Value of a key this server makes is its own";
            Err(refusal(ResultReason::AttributeReadOnly, why))
        }
    }
}

/// Whether a key may be used so by what its key block says. A key without one is used
/// by its mask alone.
///
/// The families are those of X9.143: `D` for data, `K` for wrapping, `M` for MACs and
/// `S` for signatures.
/// Every other one is for something that no operation of this server does, and its keys
/// are kept and given wrapped.
pub(super) fn allows(kept: &[Given], what: Use) -> Result<(), Refusal> {
    // What it says of a part is what its key will do.
    if what == Use::Join {
        return Ok(());
    }
    let Some(header) = of(kept) else {
        return Ok(());
    };
    let usage = header.usage.as_str();
    let bits = bits_of(&header);
    let shares = |bit| {
        usage.starts_with('K') && { bits.contains(bit) || bits.contains(Mask::KEY_AGREEMENT) }
    };
    let (of_the_usage, bit) = match what {
        Use::Encrypt => (matches!(usage, "D0" | "D1" | "D3"), Mask::ENCRYPT),
        Use::Decrypt => (matches!(usage, "D0" | "D1" | "D3"), Mask::DECRYPT),
        Use::Mac => (usage.starts_with('M'), Mask::MAC_GENERATE),
        Use::VerifyMac => (usage.starts_with('M'), Mask::MAC_VERIFY),
        Use::Wrap => (usage.starts_with('K'), Mask::WRAP_KEY),
        Use::Unwrap => (usage.starts_with('K'), Mask::UNWRAP_KEY),
        Use::Sign => (usage.starts_with('S'), Mask::SIGN),
        Use::Verify => (usage.starts_with('S'), Mask::VERIFY),
        // To share a secret has two bits (decision 0080, point 13).
        Use::Encapsulate => (shares(Mask::WRAP_KEY), Mask::default()),
        Use::Decapsulate => (shares(Mask::UNWRAP_KEY), Mask::default()),
        // Of a signature, and of an authority. The devices write either in a key that signs
        // certificates.
        Use::Certify => (matches!(usage, "S0" | "S1"), Mask::CERTIFICATE_SIGN),
        Use::Join => (true, Mask::default()),
        // Which ones are derived so is of the method (the module `derive`).
        Use::Derive => (usage.starts_with(['B', 'E', 'K']), Mask::DERIVE_KEY),
    };
    if of_the_usage && bits.contains(bit) {
        return Ok(());
    }
    let mode = header.mode_of_use;
    let why =
        format!("a key with the Key Usage {usage} and the Mode of Use {mode} is not for this");
    Err(refusal(
        ResultReason::IncompatibleCryptographicUsageMask,
        why,
    ))
}

/// The *Key Role Type* of a key of a MAC by the usage of its key block: KMIP has one for those
/// of ISO 9797-1.
fn role_of(usage: &str) -> Option<Role> {
    match usage {
        "M2" => Some(Role::Mac97972),
        "M3" => Some(Role::Mac97973),
        "M4" => Some(Role::Mac97974),
        "M5" => Some(Role::Mac97975),
        _ => None,
    }
}

/// The parameters of a MAC, with what the key block of the key says and they do not: which
/// one of ISO 9797-1 a CBC-MAC is.
pub(super) fn which_mac(kept: &[Given], said: &CryptographicParameters) -> CryptographicParameters {
    let mut said = said.clone();
    if said.block_cipher_mode == Some(BlockCipherMode::CbcMac.into())
        && said.key_role_type.is_none()
    {
        let role = of(kept).and_then(|header| role_of(&header.usage));
        said.key_role_type = role.map(Into::into);
    }
    said
}

/// Whether a key makes this MAC by what its key block says: each usage of a MAC is of one
/// algorithm, whatever the request asks for. `mac` is settled (the module `signing`).
pub(super) fn makes(kept: &[Given], mac: &CryptographicParameters) -> Result<(), Refusal> {
    let Some(header) = of(kept) else {
        return Ok(());
    };
    let is = |mode: BlockCipherMode| mac.block_cipher_mode == Some(mode.into());
    let role = mac.key_role_type.and_then(Enumerated::known);
    let of_the_usage = match header.usage.as_str() {
        // ISO 16609, and algorithm 1 of ISO 9797-1.
        "M0" | "M1" => is(BlockCipherMode::CbcMac) && role.is_none(),
        "M6" => is(BlockCipherMode::Cmac),
        "M7" => mac.block_cipher_mode.is_none(),
        usage => role.is_some() && role == role_of(usage),
    };
    match of_the_usage {
        true => Ok(()),
        false => {
            let why = format!(
                "a key with the Key Usage {} makes another MAC",
                header.usage
            );
            Err(refusal(ResultReason::BadCryptographicParameters, why))
        }
    }
}

/// What the key block of a key says that it may do, when that is less than what it was made with:
/// by its mask, which only takes away, and, if it is `over`, with nothing but to process what is
/// protected already. `None`: what it was made with.
///
/// Whoever gets a key block believes it, and this server does too if it comes back.
pub(super) fn now_does(
    kept: &[Given],
    header: &KeyBlockHeader,
    over: bool,
) -> Result<Option<char>, Refusal> {
    let all = bits_of(header);
    let said = first!(kept, CryptographicUsageMask).unwrap_or_default();
    // Of a use that KMIP has no word for, the mask says nothing.
    let has_words = matches!(header.usage.as_str(), "D0" | "D1" | "D3")
        || header.usage.starts_with(['B', 'E', 'K', 'M', 'S']);
    let says_nothing = said == Mask::default() && !has_words;
    if says_nothing && !over {
        return Ok(None);
    }
    let mut may = if says_nothing { all } else { said };
    if over {
        let processes = Mask::DECRYPT | Mask::UNWRAP_KEY | Mask::MAC_VERIFY | Mask::VERIFY;
        may = Mask::from_bits(may.bits() & processes.bits());
    }
    let mode = mode_of(may);
    // `N` is all that the usage lets, and says it only of a key that does all of it.
    let same = mode == header.mode_of_use && (mode != 'N' || may == all);
    let nothing = may == Mask::default();
    if (same && !nothing) || (all == Mask::default() && !over) {
        return Ok(None);
    }
    let mut less = header.clone();
    less.mode_of_use = mode;
    match may != Mask::default()
        && mode != 'N'
        && bits_of(&less).contains(may)
        && less.gives_no_more_than(header)
    {
        true => Ok(Some(mode)),
        false => {
            let why = "no Mode of Use of a key block says what this key may do now, which is less \
                       than what its own says";
            Err(refusal(ResultReason::PermissionDenied, why))
        }
    }
}

/// Whether a key wraps others with no key block, by what its own says: `K0`, "key encryption or
/// wrapping". `K1` is of the keys of key blocks alone.
pub(super) fn wraps_bare(kept: &[Given]) -> Result<(), Refusal> {
    match of(kept).is_none_or(|header| header.usage == "K0") {
        true => Ok(()),
        false => {
            let why = "a key that wraps with no key block has the Key Usage K0, or has none";
            let reason = ResultReason::IncompatibleCryptographicUsageMask;
            Err(refusal(reason, why))
        }
    }
}

/// Whether a key may leave, or come, in a form that does not say what it is for: only
/// one for data, for MACs, for wrapping or for signatures. Whoever got a key for PINs so would
/// have one for anything.
pub(super) fn may_be_bare(header: Option<&KeyBlockHeader>) -> Result<(), Refusal> {
    let bare = |header: &KeyBlockHeader| header.usage.starts_with(['D', 'K', 'M', 'S']);
    match header.is_none_or(bare) {
        true => Ok(()),
        false => {
            let why =
                "a key with this Key Usage goes in a key block, which says it: this form does not";
            Err(refusal(ResultReason::PermissionDenied, why))
        }
    }
}

/// The mark of a key that others may leave wrapped with.
pub(super) fn trusted() -> Given {
    written(&names::TRUSTED, Value::Boolean(true))
}

/// The name of the row of that mark in the catalogue.
pub(super) const TRUSTED_ROW: &str = "KMIPKit:TrustedForWrapping";

pub(super) fn is_trusted(kept: &[Given]) -> bool {
    value(kept, &names::TRUSTED) == Some(&Value::Boolean(true))
}

/// Whether a *Vendor Attribute* of a key is of the one that replaces it too.
pub(super) fn is_of_the_next(given: &Given) -> bool {
    let of_the_key = [
        names::CHECK_VALUE,
        names::CHECK_METHOD,
        names::TRUSTED,
        names::CAME_AS,
    ];
    let is =
        |vendor: &VendorAttribute| of_the_key.iter().any(|it| it.name == vendor.attribute_name);
    !matches!(given, Given::Vendor(vendor) if is_ours(given) && is(vendor))
}

/// How a key came, for whoever is asked to trust it: who brought it in the clear knows it, and one
/// that came as its backend keeps it may have been for something else.
pub(super) fn came_as(how: &str) -> Given {
    written(&names::CAME_AS, Value::TextString(how.to_owned()))
}

/// Whether an attribute is that one, which only this server says.
pub(super) fn says_how_it_came(given: &Given) -> bool {
    matches!(given, Given::Vendor(vendor)
        if is_ours(given) && vendor.attribute_name == names::CAME_AS.name)
}

/// The check value of a key that has a key block, and how it was made.
pub(super) fn check_value(kept: &[Given]) -> Option<(&str, &[u8])> {
    match (
        text(kept, &names::CHECK_METHOD),
        value(kept, &names::CHECK_VALUE),
    ) {
        (Some(method), Some(Value::ByteString(value))) => Some((method, value)),
        _ => None,
    }
}

/// Whether the attribute with this *Vendor Identification* and this name is that mark.
pub(super) fn is_the_mark(vendor: &str, name: &str) -> bool {
    vendor == names::VENDOR && name == names::TRUSTED.name
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::OptionalBlock;

    use super::*;

    fn text(which: &Extension, value: &str) -> Given {
        written(which, Value::TextString(value.to_owned()))
    }

    fn mask(mask: Mask) -> Given {
        Given::CryptographicUsageMask(mask)
    }

    #[test]
    fn a_header_goes_to_the_attributes_and_comes_back() {
        let mut header = KeyBlockHeader::new("B1", 'X');
        for optional in [vec![], vec![("KS", "00604B12"), ("CT", ""), ("20", " a~")]] {
            header.optional = optional
                .into_iter()
                .map(|(id, data)| OptionalBlock {
                    id: id.to_owned(),
                    data: data.to_owned(),
                })
                .collect();
            header.version_number = "c1".to_owned();
            header.exportability = 'S';
            let kept = said(&header);
            assert_eq!(of(&kept), Some(header.clone()));
            for given in &kept {
                let Given::Vendor(vendor) = given else {
                    panic!()
                };
                let which = known(&vendor.attribute_name).unwrap();
                heard(which, vendor.attribute_value.as_ref()).unwrap();
            }
        }
        assert_eq!(of(&[mask(Mask::ENCRYPT)]), None);
    }

    #[test]
    fn a_value_that_no_key_block_has_is_refused() {
        let bad = |which: &Extension, value: Value| heard(which, Some(&value)).is_err();
        for (which, good, wrong) in [
            (names::KEY_USAGE, "P0", ["P", "p0", "P00"]),
            (names::MODE_OF_USE, "N", ["", "n", "NN"]),
            (names::VERSION_NUMBER, "c1", ["1", "é", "1!"]),
            (names::EXPORTABILITY, "S", ["X", "e", ""]),
            (names::OPTIONAL_BLOCKS, "KS0800AA", ["KS", "KS0900AA", "é"]),
            (names::CHECK_METHOD, "CMAC", ["cmac", "", "Zero"]),
            (names::CHECK_METHOD, "HMAC", ["HMAC-SHA256", "hmac", "MAC"]),
        ] {
            assert!(!bad(&which, Value::TextString(good.to_owned())), "{good}");
            for wrong in wrong {
                assert!(bad(&which, Value::TextString(wrong.to_owned())), "{wrong}");
            }
            assert!(bad(&which, Value::Integer(1)));
        }
        assert!(bad(&names::CHECK_VALUE, Value::ByteString(vec![1])));
        assert!(!bad(&names::CHECK_VALUE, Value::ByteString(vec![1; 3])));
        assert!(bad(&names::TRUSTED, Value::Integer(1)));
        assert!(heard(&names::TRUSTED, None).is_err());
    }

    #[test]
    fn what_the_client_does_not_say_is_filled_in() {
        let both = Mask::ENCRYPT | Mask::DECRYPT;
        let wraps = Mask::WRAP_KEY | Mask::UNWRAP_KEY;
        let macs = Mask::MAC_GENERATE | Mask::MAC_VERIFY;
        for (usage, bits, mode) in [
            ("D0", both, 'B'),
            ("P0", Mask::ENCRYPT, 'E'),
            ("K0", Mask::UNWRAP_KEY, 'D'),
            ("K1", wraps, 'B'),
            ("M7", macs, 'C'),
            ("M3", Mask::MAC_VERIFY, 'V'),
            ("B0", Mask::DERIVE_KEY, 'X'),
            ("E0", Mask::default(), 'N'),
        ] {
            let given = [text(&names::KEY_USAGE, usage), mask(bits)];
            let mut extractable = true;
            let header = asked(&given, &mut extractable).unwrap().unwrap();
            assert_eq!(header, KeyBlockHeader::new(usage, mode));
            let mut stays = false;
            let header = asked(&given, &mut stays).unwrap().unwrap();
            assert_eq!(header.exportability, 'N');
        }
        let mut extractable = true;
        assert_eq!(asked(&[mask(both)], &mut extractable), Ok(None));
        let given = [
            text(&names::KEY_USAGE, "D0"),
            text(&names::EXPORTABILITY, "N"),
            mask(both),
        ];
        asked(&given, &mut extractable).unwrap();
        assert!(!extractable);
        let further = [
            text(&names::KEY_USAGE, "D0"),
            text(&names::EXPORTABILITY, "S"),
            mask(both),
            Given::Extractable(false),
        ];
        assert!(asked(&further, &mut false).is_err());
        assert!(asked(&further[..3], &mut true).is_ok());
        let contradicts = [&given[..], &[Given::Extractable(true)]].concat();
        assert!(asked(&contradicts, &mut true).is_err());
        assert!(asked(&given[1..], &mut true).is_err());
    }

    #[test]
    fn the_mask_and_the_role_are_of_what_the_block_says() {
        let role = |role: Role| {
            Given::CryptographicParameters(CryptographicParameters {
                key_role_type: Some(role.into()),
                ..CryptographicParameters::default()
            })
        };
        let both = Mask::ENCRYPT | Mask::DECRYPT;
        for (usage, mode, bits, of, good) in [
            ("D0", 'B', both, Some(Role::Dek), true),
            ("D0", 'E', both, None, false),
            ("D0", 'B', Mask::WRAP_KEY, None, false),
            ("K0", 'B', both, None, false),
            (
                "C0",
                'C',
                Mask::MAC_GENERATE | Mask::MAC_VERIFY,
                Some(Role::Cvk),
                true,
            ),
            ("E1", 'E', Mask::DERIVE_KEY, Some(Role::Mksmc), true),
            ("S0", 'S', Mask::SIGN | Mask::CERTIFICATE_SIGN, None, true),
            ("S0", 'S', Mask::DECRYPT, None, false),
            ("K2", 'X', Mask::KEY_AGREEMENT, None, true),
            ("K0", 'B', Mask::WRAP_KEY, Some(Role::Kek), true),
            ("K0", 'B', Mask::WRAP_KEY, Some(Role::Zpk), false),
            ("P0", 'B', both, Some(Role::Zpk), true),
            ("P0", 'B', both, Some(Role::Dek), false),
            ("C0", 'N', both, None, false),
            ("M3", 'C', Mask::MAC_VERIFY, Some(Role::Mac97973), true),
            ("M3", 'G', Mask::MAC_VERIFY, None, false),
        ] {
            let mut given = vec![
                text(&names::KEY_USAGE, usage),
                text(&names::MODE_OF_USE, &mode.to_string()),
                mask(bits),
            ];
            given.extend(of.map(role));
            assert_eq!(asked(&given, &mut true).is_ok(), good, "{usage} {mode}");
        }
        // No usage has two roles.
        let mut seen = Vec::new();
        for entry in <Role as kmipkit::spec::Enumeration>::ENTRIES {
            let alone = [role(entry.item)];
            let usage = by_the_role(&alone).expect("every role has a usage");
            assert_eq!(usage_said(&[usage]), by_the_role(&alone));
            let usages = usages_of(entry.item);
            assert!(!usages.is_empty() && !usages.iter().any(|one| seen.contains(one)));
            seen.extend(usages);
        }
    }

    /// The usage decides, whatever the mask has: also of a key whose backend says
    /// another thing than its mask.
    #[test]
    fn a_key_is_used_for_what_its_block_says() {
        let everything = mask(bits_of(&KeyBlockHeader::new("D0", 'N')) | Mask::WRAP_KEY);
        let uses = |usage: &str, mode| {
            let mut kept = said(&KeyBlockHeader::new(usage, mode));
            kept.push(everything.clone());
            let all = [
                Use::Encrypt,
                Use::Decrypt,
                Use::Mac,
                Use::VerifyMac,
                Use::Wrap,
                Use::Unwrap,
            ];
            all.map(|what| allows(&kept, what).is_ok())
        };
        assert_eq!(uses("D0", 'B'), [true, true, false, false, false, false]);
        assert_eq!(uses("D0", 'D'), [false, true, false, false, false, false]);
        assert_eq!(uses("M6", 'C'), [false, false, true, true, false, false]);
        assert_eq!(uses("K0", 'E'), [false, false, false, false, true, false]);
        for usage in [
            "B0", "B1", "C0", "D2", "E0", "E6", "I0", "P0", "P1", "V0", "V2", "00", "S0",
        ] {
            assert_eq!(uses(usage, 'N'), [false; 6], "{usage}");
        }
        assert!(allows(&[everything], Use::Encrypt).is_ok());
    }

    /// Each usage of a MAC is of one algorithm, and the mask has a word for all of them.
    #[test]
    fn a_key_makes_the_mac_that_its_key_block_says() {
        let by = |mode| CryptographicParameters::new().block_cipher_mode(mode);
        let hmac = CryptographicParameters::default();
        for (usage, expected) in [
            ("M0", [false, true, false]),
            ("M1", [false, true, false]),
            ("M8", [false; 3]),
            ("M6", [true, false, false]),
            ("M7", [false, false, true]),
        ] {
            let kept = said(&KeyBlockHeader::new(usage, 'C'));
            let made = [
                &by(BlockCipherMode::Cmac),
                &by(BlockCipherMode::CbcMac),
                &hmac,
            ];
            let made = made.map(|how| makes(&kept, how).is_ok());
            assert_eq!(made, expected, "{usage}");
        }
        assert!(makes(&[], &hmac).is_ok());

        // Which one of ISO 9797-1, if the request does not say it.
        let cbc = by(BlockCipherMode::CbcMac);
        let third = said(&KeyBlockHeader::new("M3", 'C'));
        let filled = which_mac(&third, &cbc);
        assert_eq!(filled.key_role_type, Some(Role::Mac97973.into()));
        assert!(makes(&third, &filled).is_ok() && makes(&third, &cbc).is_err());
        let mut other = cbc.clone();
        other.key_role_type = Some(Role::Mac97975.into());
        assert_eq!(which_mac(&third, &other), other);
        assert!(makes(&third, &other).is_err());
        assert_eq!(which_mac(&[], &cbc), cbc);
        assert_eq!(which_mac(&third, &hmac), hmac);
    }

    /// The two of a signature, and the bit of certificates.
    #[test]
    fn a_key_signs_certificates_by_the_usage_of_its_key_block() {
        for (usage, mode, good) in [
            ("S0", 'S', true),
            ("S1", 'S', true),
            ("S1", 'V', false),
            ("S2", 'S', false),
            ("D1", 'N', false),
        ] {
            let kept = said(&KeyBlockHeader::new(usage, mode));
            assert_eq!(allows(&kept, Use::Certify).is_ok(), good, "{usage}{mode}");
        }
    }

    /// With a mask that says nothing the key leaves with the mode it has, if KMIP has no word for its
    /// usage; and if it has one, with no mask the key does nothing, and does not leave.
    #[test]
    fn a_key_with_an_empty_mask_leaves_with_its_own_mode_or_does_not() {
        for mode in "BCDEGNSTVX".chars() {
            for usage in ["P0", "P1", "V0", "V1", "C0", "I0"] {
                let header = KeyBlockHeader::new(usage, mode);
                assert_eq!(
                    now_does(&[], &header, false).ok(),
                    Some(None),
                    "{usage} {mode}"
                );
                // One that is over leaves with less, or does not.
                if let Ok(over) = now_does(&[], &header, true) {
                    let processes = |mode| "DV".contains::<char>(mode);
                    assert!(processes(over.unwrap_or(mode)), "{usage} {mode} {over:?}");
                }
            }
            for usage in ["B0", "D0", "E0", "K0", "M3", "S0"] {
                let header = KeyBlockHeader::new(usage, mode);
                // A mode that is of no such usage says nothing that a mask could take away.
                let says_something = bits_of(&header) != Mask::default();
                let refused = now_does(&[], &header, false).is_err();
                assert_eq!(refused, says_something, "{usage} {mode}");
            }
        }
        // With one, N becomes what the mask says.
        let of = |mask| [Given::CryptographicUsageMask(mask)];
        let free = KeyBlockHeader::new("D0", 'N');
        let both = Mask::ENCRYPT | Mask::DECRYPT;
        assert_eq!(now_does(&of(both), &free, false).unwrap(), Some('B'));
        assert_eq!(
            now_does(&of(Mask::ENCRYPT), &free, false).unwrap(),
            Some('E')
        );
    }

    #[test]
    fn a_check_value_is_compared_as_far_as_both_go() {
        let spec = kmipkit_plugin::KeySpec::new(kmipkit_plugin::KeyClass::Symmetric, None, 128);
        let mut facts = KeyFacts::new(spec, true);
        let given = |bytes: &[u8]| written(&names::CHECK_VALUE, Value::ByteString(bytes.to_vec()));
        assert!(is_checked(&[given(&[1, 2, 3])], &facts).is_err());
        facts.check_value = Some(CheckValue::new(CheckMethod::Cmac, [1, 2, 3, 4, 5]));
        assert!(is_checked(&[], &facts).is_ok());
        assert!(is_checked(&[given(&[1, 2, 3])], &facts).is_ok());
        assert!(is_checked(&[given(&[1, 2, 4])], &facts).is_err());
        let of = |name| [given(&[1, 2, 3]), text(&names::CHECK_METHOD, name)];
        assert!(is_checked(&of("CMAC"), &facts).is_ok());
        assert!(is_checked(&of("Zeros"), &facts).is_err());
        assert!(is_not_checked(&of("CMAC")).is_err());
    }
}
