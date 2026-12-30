//! X.509 as *Certify* reads it and writes it (RFC 5280 and RFC 2986).
//!
//! What a client sends is taken apart here, and what of it goes in a
//! certificate is written again from the parts that were understood: no byte
//! of a request is copied. What is not understood is refused, so that a
//! certificate never says what nobody looked at.
//!
//! OpenSSL reads the keys and verifies the signatures. The rest is written by
//! hand because the key that signs is in the backend, and the crate `openssl`
//! signs a certificate only with a key it has.

use std::net::IpAddr;

use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Public};
use openssl::x509::X509Req;

use crate::core::material::element;

pub(super) const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0C;
const PRINTABLE_STRING: u8 = 0x13;
const IA5_STRING: u8 = 0x16;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
/// The names of a *Subject Alternative Name* that are read.
const DNS_NAME: u8 = 0x82;
const IP_ADDRESS: u8 = 0x87;

/// The parts of a subject a certificate may have, each with its OID.
pub const PARTS: [(&str, &[u8]); 6] = [
    ("C", &[0x55, 4, 6]),
    ("ST", &[0x55, 4, 8]),
    ("L", &[0x55, 4, 7]),
    ("O", &[0x55, 4, 10]),
    ("OU", &[0x55, 4, 11]),
    ("CN", &[0x55, 4, 3]),
];

/// The most characters of a part of a subject (RFC 5280, appendix A.1, where
/// each has its own from this one up).
const PART_MOST: usize = 64;

/// What the key of a certificate may do, by the names of the configuration, and
/// the bit of *Key Usage* of each. To sign certificates and revocation lists is
/// not here: no certificate of this server does.
pub const KEY_USES: [(&str, u8); 5] = [
    ("digital_signature", 0x80),
    ("content_commitment", 0x40),
    ("key_encipherment", 0x20),
    ("data_encipherment", 0x10),
    ("key_agreement", 0x08),
];
/// Those a key of RSA does not do, and those a key on a curve does not.
const NOT_OF_RSA: u8 = 0x08;
const NOT_OF_A_CURVE: u8 = 0x20 | 0x10;
/// Nor does one of Ed25519 agree on keys (RFC 8410, section 5).
const NOT_OF_ED25519: u8 = NOT_OF_A_CURVE | 0x08;

/// What a certificate may be shown for, by the names of the configuration, and
/// the OID of each. Neither *any* nor the one that answers for the revocation of
/// others (*OCSP Signing*) is here.
pub const EXTENDED_USES: [(&str, &[u8]); 3] = [
    ("server_auth", &[0x2B, 6, 1, 5, 5, 7, 3, 1]),
    ("client_auth", &[0x2B, 6, 1, 5, 5, 7, 3, 2]),
    ("code_signing", &[0x2B, 6, 1, 5, 5, 7, 3, 3]),
];

const SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 14];
const KEY_USAGE: &[u8] = &[0x55, 0x1D, 15];
const SUBJECT_ALTERNATIVE_NAME: &[u8] = &[0x55, 0x1D, 17];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 19];
const AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 35];
const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1D, 37];
/// *extensionRequest* of PKCS#9 (RFC 2985, section 5.4.2).
const EXTENSION_REQUEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 14];

/// The AlgorithmIdentifier of a signature, by the key that makes it.
pub(super) const RSA_SHA256: &[u8] = &[
    0x30, 13, 6, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 11, 5, 0,
];
pub(super) const ECDSA_SHA256: &[u8] = &[0x30, 10, 6, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2];
pub(super) const ECDSA_SHA384: &[u8] = &[0x30, 10, 6, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 3];
/// RFC 8410, section 3: with no parameters.
pub(super) const ED25519: &[u8] = &[0x30, 5, 6, 3, 0x2B, 0x65, 0x70];
pub(super) const ECDSA_SHA512: &[u8] = &[0x30, 10, 6, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 4];

type Read<T> = Result<T, String>;

/// Who a certificate is of, and for what: what a client asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Names {
    /// The parts of the subject, in their order, each by its place in [`PARTS`].
    pub subject: Vec<(usize, String)>,
    pub dns: Vec<String>,
    pub addresses: Vec<IpAddr>,
}

/// What a request or a certificate says that this server reads.
pub(super) struct Said {
    pub key: PKey<Public>,
    pub names: Names,
    /// The bits of *Key Usage*, if it is said.
    pub key_usage: Option<u8>,
    /// The OIDs of *Extended Key Usage*, if it is said.
    pub extended_key_usage: Option<Vec<Vec<u8>>>,
}

// --- DER --------------------------------------------------------------------------

/// An element with this tag, of these contents one after the other.
fn tlv(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let length = contents.iter().map(|part| part.len()).sum::<usize>();
    let mut der = vec![tag];
    if length < 0x80 {
        der.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let bytes = &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..];
        der.push(0x80 | bytes.len() as u8);
        der.extend(bytes);
    }
    der.extend(contents.concat());
    der
}

/// The contents of the next element, if it has this tag.
fn take<'a>(from: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    if from.first() != Some(&tag) {
        return None;
    }
    let (contents, rest) = element(from)?;
    *from = rest;
    Some(contents)
}

/// The next element whole, its tag and its length too.
fn whole<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let before = *from;
    let (_, rest) = element(before)?;
    *from = rest;
    Some(&before[..before.len() - rest.len()])
}

/// Seconds since 1970 as a time of a certificate (RFC 5280, section 4.1.2.5):
/// *UTCTime* until 2049, and *GeneralizedTime* from 2050.
fn time(seconds: i64) -> Vec<u8> {
    // Days to a date of the Gregorian calendar, whose years begin here in March.
    let (days, of_day) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let from_march = days + 719_468;
    let era = from_march.div_euclid(146_097);
    let day = from_march.rem_euclid(146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (of_day / 3600, of_day / 60 % 60, of_day % 60);
    let rest = format!("{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    match (1950..2050).contains(&year) {
        true => tlv(UTC_TIME, &[format!("{:02}{rest}", year % 100).as_bytes()]),
        false => tlv(GENERALIZED_TIME, &[format!("{year:04}{rest}").as_bytes()]),
    }
}

// --- What a client sends ----------------------------------------------------------

/// A text of a name, if a certificate of this server may have it.
fn text(tag: u8, bytes: &[u8]) -> Read<String> {
    let read = [UTF8_STRING, PRINTABLE_STRING, IA5_STRING].contains(&tag);
    let text = std::str::from_utf8(bytes).ok().filter(|_| read);
    let text = text.ok_or("a name is not a text in UTF-8, Printable or IA5")?;
    part(text)
}

/// The same, of a text that came as one.
pub(super) fn part(text: &str) -> Read<String> {
    let length = text.chars().count();
    match (1..=PART_MOST).contains(&length) && !text.chars().any(char::is_control) {
        true => Ok(text.to_owned()),
        false => Err(format!(
            "a part of a subject has from 1 to {PART_MOST} characters, and none of control"
        )),
    }
}

/// The parts of a *Name*, given its DER.
pub(super) fn subject(mut name: &[u8]) -> Read<Vec<(usize, String)>> {
    let wrong = || "the subject is not a name in DER".to_owned();
    let mut sequence = take(&mut name, SEQUENCE).ok_or_else(wrong)?;
    if !name.is_empty() {
        return Err(wrong());
    }
    let mut parts = Vec::new();
    while !sequence.is_empty() {
        let mut set = take(&mut sequence, SET).ok_or_else(wrong)?;
        let mut pair = take(&mut set, SEQUENCE).ok_or_else(wrong)?;
        if !set.is_empty() {
            return Err("a part of the subject has two values at once".to_owned());
        }
        let oid = take(&mut pair, OID).ok_or_else(wrong)?;
        let of = PARTS.iter().position(|(_, known)| *known == oid);
        let of = of.ok_or("the subject has a part that is none of C, ST, L, O, OU and CN")?;
        let tag = *pair.first().ok_or_else(wrong)?;
        let value = take(&mut pair, tag).ok_or_else(wrong)?;
        if !pair.is_empty() {
            return Err(wrong());
        }
        parts.push((of, text(tag, value)?));
    }
    Ok(parts)
}

/// Whether a text is a name of DNS, which may begin with `*.`: letters, digits
/// and hyphens between dots (RFC 5280, section 4.2.1.6).
pub(super) fn is_dns_name(name: &str) -> bool {
    let labels = name.strip_prefix("*.").unwrap_or(name);
    let good = |label: &str| {
        let letters = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        (1..=63).contains(&label.len())
            && label.bytes().all(letters)
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    name.len() <= 253 && labels.split('.').all(good)
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    let four = <[u8; 4]>::try_from(bytes).map(IpAddr::from);
    four.or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from))
        .ok()
}

/// The name of an *X.509 Certificate Subject* of KMIP, whose alternative names
/// are bytes that say nothing of their kind: a name of DNS if they are one, and
/// an address if not. Either is held to what the authority allows.
pub(super) fn alternative(names: &mut Names, bytes: &[u8]) -> Read<()> {
    let text = std::str::from_utf8(bytes).ok().filter(|t| is_dns_name(t));
    match (text, address(bytes)) {
        (Some(name), _) => names.dns.push(name.to_owned()),
        (None, Some(address)) => names.addresses.push(address),
        (None, None) => {
            return Err("an alternative name is neither of DNS nor an address".to_owned());
        }
    }
    Ok(())
}

/// The extensions of a request or of a certificate, each with its OID, whether
/// it is critical and its value.
type Extension<'a> = (&'a [u8], bool, &'a [u8]);

fn extensions(mut from: &[u8]) -> Option<Vec<Extension<'_>>> {
    let mut all = Vec::new();
    let mut sequence = take(&mut from, SEQUENCE)?;
    while !sequence.is_empty() {
        let mut one = take(&mut sequence, SEQUENCE)?;
        let oid = take(&mut one, OID)?;
        let critical = take(&mut one, BOOLEAN) == Some(&[0xFF]);
        let value = take(&mut one, OCTET_STRING)?;
        all.push((oid, critical, value));
    }
    from.is_empty().then_some(all)
}

/// Whether *Basic Constraints* say that it is of an authority.
fn is_an_authority(mut value: &[u8]) -> Option<bool> {
    let mut inside = take(&mut value, SEQUENCE)?;
    Some(take(&mut inside, BOOLEAN).is_some_and(|says| says != [0]))
}

/// The bits of *Key Usage*: those of [`KEY_USES`], and `None` if it has others.
fn key_usage(mut value: &[u8]) -> Option<u8> {
    let bits = take(&mut value, BIT_STRING)?;
    let (_unused, bits) = bits.split_first()?;
    let known = KEY_USES.iter().fold(0, |all, (_, bit)| all | bit);
    let (first, more) = bits.split_first().unwrap_or((&0, &[]));
    (first & !known == 0 && more.iter().all(|byte| *byte == 0)).then_some(*first)
}

/// Reads the extensions that a certificate of this server may have. The keys'
/// identifiers are written anew, so what a request says of them is passed over.
fn read_extensions(said: &mut Said, all: &[Extension<'_>]) -> Read<()> {
    let wrong = |what: &str| format!("the extension {what} cannot be read");
    let mut seen: Vec<&[u8]> = Vec::new();
    for (oid, _, value) in all {
        if seen.contains(oid) {
            return Err("an extension comes twice".to_owned());
        }
        seen.push(oid);
        let mut value = *value;
        match *oid {
            SUBJECT_KEY_IDENTIFIER | AUTHORITY_KEY_IDENTIFIER => {}
            BASIC_CONSTRAINTS => {
                if is_an_authority(value).ok_or_else(|| wrong("Basic Constraints"))? {
                    return Err("this server certifies no authority".to_owned());
                }
            }
            KEY_USAGE => {
                let why = "it asks for a Key Usage that no certificate of this server has";
                said.key_usage = Some(key_usage(value).ok_or(why)?);
            }
            EXTENDED_KEY_USAGE => {
                let unread = || wrong("Extended Key Usage");
                let mut uses = take(&mut value, SEQUENCE).ok_or_else(unread)?;
                let mut asked = Vec::new();
                while !uses.is_empty() {
                    asked.push(take(&mut uses, OID).ok_or_else(unread)?.to_vec());
                }
                said.extended_key_usage = Some(asked);
            }
            SUBJECT_ALTERNATIVE_NAME => {
                let unread = || wrong("Subject Alternative Name");
                let mut names = take(&mut value, SEQUENCE).ok_or_else(unread)?;
                while !names.is_empty() {
                    if let Some(name) = take(&mut names, DNS_NAME) {
                        let name = std::str::from_utf8(name).ok().filter(|t| is_dns_name(t));
                        let name = name.ok_or("an alternative name is not one of DNS")?;
                        said.names.dns.push(name.to_owned());
                    } else if let Some(bytes) = take(&mut names, IP_ADDRESS) {
                        let address = address(bytes).ok_or_else(unread)?;
                        said.names.addresses.push(address);
                    } else {
                        let why = "an alternative name is neither of DNS nor an address";
                        return Err(why.to_owned());
                    }
                }
            }
            _ => {
                let why = "it asks for an extension that no certificate of this server has";
                return Err(why.to_owned());
            }
        }
    }
    Ok(())
}

/// A public key in DER, read by OpenSSL. Nothing is left of what it complains.
pub(super) fn public_key(spki: &[u8]) -> Read<PKey<Public>> {
    let key = PKey::public_key_from_der(spki);
    let _ = ErrorStack::get();
    let key = key.map_err(|_| "its public key cannot be read".to_owned())?;
    match crate::core::material::is_of_nobody(&key) {
        true => Err("its public key is a point of small order, for which anybody signs".to_owned()),
        false => Ok(key),
    }
}

/// Reads a request of PKCS#10, in DER or in PEM. `right` says whether its key is
/// one that is certified, before its signature is verified: that takes longer
/// the larger the key is.
pub(super) fn request(
    bytes: &[u8],
    pem: bool,
    right: impl FnOnce(&PKey<Public>) -> Read<()>,
) -> Read<Said> {
    let wrong = || "it is not a certificate request of PKCS#10".to_owned();
    let read = match pem {
        true => X509Req::from_pem(bytes),
        false => X509Req::from_der(bytes),
    };
    let _ = ErrorStack::get();
    let request = read.map_err(|_| wrong())?;
    let der = request.to_der().map_err(|_| wrong())?;
    let mut der = &der[..];
    let mut outside = take(&mut der, SEQUENCE).ok_or_else(wrong)?;
    let mut info = take(&mut outside, SEQUENCE).ok_or_else(wrong)?;
    take(&mut info, INTEGER).ok_or_else(wrong)?;
    let name = whole(&mut info).ok_or_else(wrong)?;
    let key = public_key(whole(&mut info).ok_or_else(wrong)?)?;
    right(&key)?;
    let signed = request.verify(&key).unwrap_or(false);
    let _ = ErrorStack::get();
    if !signed {
        return Err("its key did not sign it".to_owned());
    }
    let mut said = Said {
        key,
        names: Names {
            subject: subject(name)?,
            ..Names::default()
        },
        key_usage: None,
        extended_key_usage: None,
    };
    let mut attributes = take(&mut info, 0xA0).unwrap_or_default();
    let mut asked = false;
    while !attributes.is_empty() {
        let mut attribute = take(&mut attributes, SEQUENCE).ok_or_else(wrong)?;
        let oid = take(&mut attribute, OID).ok_or_else(wrong)?;
        // A password for the authority, and what a program says of itself: none
        // of it goes in a certificate.
        if oid != EXTENSION_REQUEST {
            continue;
        }
        if asked {
            return Err("it asks for extensions twice".to_owned());
        }
        asked = true;
        let values = take(&mut attribute, SET).ok_or_else(wrong)?;
        read_extensions(&mut said, &extensions(values).ok_or_else(wrong)?)?;
    }
    Ok(said)
}

/// The fields of a certificate from its subject on: the subject, the key and the
/// extensions, each in DER.
fn fields(certificate: &[u8]) -> Option<(&[u8], &[u8], Vec<Extension<'_>>)> {
    let mut der = certificate;
    let mut outside = take(&mut der, SEQUENCE)?;
    let mut fields = take(&mut outside, SEQUENCE)?;
    take(&mut fields, 0xA0);
    take(&mut fields, INTEGER)?;
    // How it is signed, by whom and when.
    for _ in 0..3 {
        take(&mut fields, SEQUENCE)?;
    }
    let (subject, key) = (whole(&mut fields)?, whole(&mut fields)?);
    let extensions = match take(&mut fields, 0xA3) {
        Some(all) => extensions(all)?,
        None => Vec::new(),
    };
    Some((subject, key, extensions))
}

/// Reads a certificate that this server made, to make another like it.
pub(super) fn certificate(der: &[u8]) -> Read<Said> {
    let wrong = "the certificate cannot be read";
    let (name, key, extensions) = fields(der).ok_or(wrong)?;
    let mut said = Said {
        key: public_key(key)?,
        names: Names {
            subject: subject(name)?,
            ..Names::default()
        },
        key_usage: None,
        extended_key_usage: None,
    };
    read_extensions(&mut said, &extensions)?;
    Ok(said)
}

/// The subject of the certificate of an authority, in DER, if it may sign
/// certificates.
pub(super) fn authority(der: &[u8]) -> Read<Vec<u8>> {
    let (subject, _, extensions) = fields(der).ok_or("it cannot be read as X.509")?;
    let of = |oid: &[u8]| extensions.iter().find(|(known, ..)| *known == oid);
    let is_one = of(BASIC_CONSTRAINTS).and_then(|(.., value)| is_an_authority(value));
    if is_one != Some(true) {
        return Err("it is not the certificate of an authority (Basic Constraints)".to_owned());
    }
    if let Some((_, _, mut value)) = of(KEY_USAGE).copied() {
        let bits = take(&mut value, BIT_STRING).and_then(|bits| bits.get(1).copied());
        if bits.unwrap_or(0) & 0x04 == 0 {
            return Err("its Key Usage does not let it sign certificates".to_owned());
        }
    }
    if subject == [SEQUENCE, 0] {
        return Err("it has no subject".to_owned());
    }
    Ok(subject.to_vec())
}

// --- What this server writes --------------------------------------------------------

/// What a certificate is made of.
pub(super) struct New<'a> {
    pub serial: [u8; 16],
    /// The *AlgorithmIdentifier* of the signature.
    pub signed_with: &'a [u8],
    /// The subject of the authority, in DER.
    pub issuer: &'a [u8],
    /// The *Subject Key Identifier* of the authority, if it has one.
    pub issuer_key_id: Option<&'a [u8]>,
    pub from: i64,
    pub to: i64,
    pub names: &'a Names,
    pub key: &'a PKey<Public>,
    pub key_usage: u8,
    pub extended_key_usage: &'a [Vec<u8>],
}

/// The bits of these uses that a key of this kind can do.
pub(super) fn uses_of(key: &PKey<Public>, uses: u8) -> u8 {
    match key.id() {
        openssl::pkey::Id::RSA => uses & !NOT_OF_RSA,
        openssl::pkey::Id::ED25519 => uses & !NOT_OF_ED25519,
        _ => uses & !NOT_OF_A_CURVE,
    }
}

fn name(parts: &[(usize, String)]) -> Vec<u8> {
    let part = |(of, value): &(usize, String)| {
        let (short, oid) = PARTS[*of];
        // RFC 5280, appendix A.1: a country is Printable, and no other.
        let tag = if short == "C" {
            PRINTABLE_STRING
        } else {
            UTF8_STRING
        };
        let pair = tlv(
            SEQUENCE,
            &[&tlv(OID, &[oid]), &tlv(tag, &[value.as_bytes()])],
        );
        tlv(SET, &[&pair])
    };
    tlv(
        SEQUENCE,
        &[&parts.iter().flat_map(part).collect::<Vec<_>>()],
    )
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if critical {
        &[BOOLEAN, 1, 0xFF][..]
    } else {
        &[]
    };
    let value = tlv(OCTET_STRING, &[value]);
    tlv(SEQUENCE, &[&tlv(OID, &[oid]), critical, &value])
}

/// What the authority signs: the *TBSCertificate*, version 3.
pub(super) fn to_be_signed(new: &New<'_>) -> Result<Vec<u8>, ErrorStack> {
    let spki = new.key.public_key_to_der()?;
    // RFC 7093, section 2, method 1: of the bits of the key, without its
    // algorithm.
    let mut inside = &spki[..];
    let mut inside = take(&mut inside, SEQUENCE).unwrap_or_default();
    take(&mut inside, SEQUENCE);
    let bits = take(&mut inside, BIT_STRING).unwrap_or_default();
    let key_id = &openssl::sha::sha256(bits.get(1..).unwrap_or_default())[..20];

    let Names {
        subject,
        dns,
        addresses,
    } = new.names;
    let mut names: Vec<u8> = Vec::new();
    for one in dns {
        names.extend(tlv(DNS_NAME, &[one.as_bytes()]));
    }
    for address in addresses {
        names.extend(match address {
            IpAddr::V4(address) => tlv(IP_ADDRESS, &[&address.octets()]),
            IpAddr::V6(address) => tlv(IP_ADDRESS, &[&address.octets()]),
        });
    }
    let unused = new.key_usage.trailing_zeros() as u8;
    let key_usage = tlv(BIT_STRING, &[&[unused, new.key_usage]]);
    let uses = new.extended_key_usage.iter();
    let uses: Vec<u8> = uses.flat_map(|one| tlv(OID, &[one])).collect();
    let mut extensions = vec![
        // It is of no authority: the default, which is not written.
        extension(BASIC_CONSTRAINTS, true, &tlv(SEQUENCE, &[])),
        extension(KEY_USAGE, true, &key_usage),
        extension(EXTENDED_KEY_USAGE, false, &tlv(SEQUENCE, &[&uses])),
        extension(SUBJECT_KEY_IDENTIFIER, false, &tlv(OCTET_STRING, &[key_id])),
    ];
    if let Some(id) = new.issuer_key_id {
        let id = tlv(SEQUENCE, &[&tlv(0x80, &[id])]);
        extensions.push(extension(AUTHORITY_KEY_IDENTIFIER, false, &id));
    }
    if !names.is_empty() {
        // Section 4.2.1.6: critical where there is no subject.
        let names = tlv(SEQUENCE, &[&names]);
        extensions.push(extension(
            SUBJECT_ALTERNATIVE_NAME,
            subject.is_empty(),
            &names,
        ));
    }
    // Positive, and with no zeros that say nothing.
    let mut serial = new.serial;
    serial[0] = serial[0] & 0x7F | 0x40;
    Ok(tlv(
        SEQUENCE,
        &[
            &[0xA0, 3, INTEGER, 1, 2],
            &tlv(INTEGER, &[&serial]),
            new.signed_with,
            new.issuer,
            &tlv(SEQUENCE, &[&time(new.from), &time(new.to)]),
            &name(subject),
            &spki,
            &tlv(0xA3, &[&tlv(SEQUENCE, &[&extensions.concat()])]),
        ],
    ))
}

/// The certificate, once it is signed.
pub(super) fn signed(to_be_signed: &[u8], signed_with: &[u8], signature: &[u8]) -> Vec<u8> {
    let signature = tlv(BIT_STRING, &[&[0], signature]);
    tlv(SEQUENCE, &[to_be_signed, signed_with, &signature])
}

#[cfg(test)]
mod tests {
    use openssl::asn1::Asn1Time;

    use super::*;

    #[test]
    fn a_time_is_that_of_openssl() {
        // The ends of leap years and of centuries, and each side of 2050.
        for seconds in [
            0,
            951_782_399,
            951_782_400,
            951_868_800,
            1_798_588_800,
            1_835_395_199,
            2_524_607_999,
            2_524_608_000,
            4_107_542_399,
            4_107_542_400,
            13_574_563_200,
        ] {
            let der = time(seconds);
            let text = std::str::from_utf8(&der[2..]).unwrap();
            let long = if der[0] == UTC_TIME {
                let century = if &text[..2] < "50" { "20" } else { "19" };
                format!("{century}{text}")
            } else {
                assert_eq!(der[0], GENERALIZED_TIME);
                text.to_owned()
            };
            let read = Asn1Time::from_str(&long).unwrap();
            let right = Asn1Time::from_unix(seconds).unwrap();
            assert!(read == right, "{seconds}: {long}");
        }
    }

    #[test]
    fn a_name_of_dns_has_letters_digits_and_hyphens() {
        for good in ["a", "a.example.com", "*.example.com", "xn--a-1.test", "1.2"] {
            assert!(is_dns_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "a.",
            ".a",
            "a..b",
            "*",
            "a.*.b",
            "**.a",
            "-a",
            "a-",
            "a b",
            "a_b",
            "ñ.test",
            "a\0.test",
            "a/b",
            &"a".repeat(64),
            &"a.".repeat(130),
        ] {
            assert!(!is_dns_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn what_is_cut_or_changed_is_an_error_and_never_a_panic() {
        let key = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1);
        let key = openssl::ec::EcKey::generate(&key.unwrap()).unwrap();
        let spki = key.public_key_to_der().unwrap();
        let names = Names {
            subject: vec![(3, "Example".to_owned()), (5, "a".to_owned())],
            dns: vec!["a.test".to_owned()],
            addresses: vec!["2001:db8::1".parse().unwrap()],
        };
        let tbs = to_be_signed(&New {
            serial: [0xFF; 16],
            signed_with: ECDSA_SHA256,
            issuer: &[SEQUENCE, 0],
            issuer_key_id: Some(&[7; 20]),
            from: 0,
            to: 1,
            names: &names,
            key: &public_key(&spki).unwrap(),
            key_usage: 0x80,
            extended_key_usage: &[EXTENDED_USES[0].1.to_vec()],
        });
        let der = signed(&tbs.unwrap(), ECDSA_SHA256, &[1, 2, 3]);
        let said = certificate(&der).unwrap();
        assert_eq!((said.names, said.key_usage), (names, Some(0x80)));
        assert_eq!(said.extended_key_usage.unwrap(), [EXTENDED_USES[0].1]);
        for cut in 0..der.len() {
            let _ = certificate(&der[..cut]);
            for bit in [1, 0x80, 0xFF] {
                let mut changed = der.clone();
                changed[cut] ^= bit;
                let _ = (certificate(&changed), authority(&changed));
            }
        }
    }
}
