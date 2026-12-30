//! What the operator says of an authority: whose it is, and what it may sign
//! (decision 0111).

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{CryptographicAlgorithm, HashingAlgorithm, PaddingMethod, RecommendedCurve};
use kmipkit_plugin::ObjectId;
use openssl::asn1::Asn1Time;
use openssl::pkey::{PKey, Public};
use openssl::x509::X509;

use super::x509::{self, Names, PARTS};
use crate::core::material::{algorithm_of, bits_of, curve_of};
use crate::door::Network;

/// An authority of the configuration file: a key of the backend that signs
/// certificates, for whom and which. What is not written is not allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// What the operator calls it, for the log and the audit trail.
    pub name: String,
    /// The tenant of its key and of its clients.
    pub tenant: String,
    /// The clients that may certify with it.
    pub clients: Vec<String>,
    /// The *Unique Identifier* of its private key.
    pub key: ObjectId,
    /// Its certificate.
    pub certificate: Certificate,
    /// The most days a certificate lasts, and how many one does that says none.
    pub max_days: u32,
    /// Which values each part of a subject may have, by the name of the part.
    pub subject: Vec<(&'static str, Vec<String>)>,
    /// The names of DNS a certificate may have.
    pub dns_names: Vec<String>,
    /// The addresses it may have.
    pub addresses: Vec<Network>,
    /// The bits of *Key Usage* it may have ([`KEY_USES`](super::KEY_USES)).
    pub key_usage: u8,
    /// The OIDs of *Extended Key Usage* it may have
    /// ([`EXTENDED_USES`](super::EXTENDED_USES)).
    pub extended_key_usage: Vec<&'static [u8]>,
}

/// The certificate of an authority, read and looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub(super) der: Vec<u8>,
    pub(super) subject: Vec<u8>,
    pub(super) key_id: Option<Vec<u8>>,
    pub(super) ends: i64,
}

/// Every certificate in a PEM, in DER.
pub fn certificates_in(pem: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let all =
        X509::stack_from_pem(pem).and_then(|all| all.iter().map(|one| one.to_der()).collect());
    all.map_err(|_| "it cannot be read as PEM certificates".to_owned())
}

impl Certificate {
    /// Reads one certificate in PEM. An error says why it is of no authority
    /// that may sign here.
    pub fn from_pem(pem: &[u8]) -> Result<Certificate, String> {
        let unread = |_| "it cannot be read as a PEM certificate".to_owned();
        let all = X509::stack_from_pem(pem).map_err(unread)?;
        let [certificate] = all.as_slice() else {
            return Err("it must have one certificate, that of the authority alone".to_owned());
        };
        let der = certificate.to_der().map_err(unread)?;
        let key = certificate.public_key().map_err(unread)?;
        strong(&key)?;
        let since_1970 = Asn1Time::from_unix(0).map_err(unread)?;
        let ends = since_1970.diff(certificate.not_after()).map_err(unread)?;
        Ok(Certificate {
            subject: x509::authority(&der)?,
            key_id: certificate
                .subject_key_id()
                .map(|id| id.as_slice().to_vec()),
            ends: i64::from(ends.days) * 86_400 + i64::from(ends.secs),
            der,
        })
    }

    pub(super) fn x509(&self) -> Option<X509> {
        X509::from_der(&self.der).ok()
    }

    /// Whether this is the key of the authority.
    pub fn has_key(&self, key: &PKey<Public>) -> bool {
        let own = self.x509().and_then(|own| own.public_key().ok());
        own.is_some_and(|own| own.public_eq(key))
    }

    /// How it signs, by its key: the parameters for the backend, and what the
    /// certificate says.
    pub(super) fn signs(&self) -> Option<(CryptographicParameters, &'static [u8])> {
        let key = self.x509()?.public_key().ok()?;
        let (hash, says) = match curve_of(&key) {
            // It hashes what it signs by itself (RFC 8410, section 3).
            None if algorithm_of(&key)? == CryptographicAlgorithm::Ed25519 => (None, x509::ED25519),
            None => (Some(HashingAlgorithm::Sha256), x509::RSA_SHA256),
            Some(RecommendedCurve::P384) => (Some(HashingAlgorithm::Sha384), x509::ECDSA_SHA384),
            Some(RecommendedCurve::P521) => (Some(HashingAlgorithm::Sha512), x509::ECDSA_SHA512),
            Some(_) => (Some(HashingAlgorithm::Sha256), x509::ECDSA_SHA256),
        };
        let rsa = algorithm_of(&key)? == CryptographicAlgorithm::Rsa;
        let parameters = CryptographicParameters {
            cryptographic_algorithm: Some(algorithm_of(&key)?.into()),
            hashing_algorithm: hash.map(Into::into),
            padding_method: rsa.then_some(PaddingMethod::Pkcs1V1_5.into()),
            ..CryptographicParameters::default()
        };
        Some((parameters, says))
    }
}

/// Whether a key is one that is certified, or that certifies: 112 bits of
/// strength or more (NIST SP 800-57 Part 1 Rev. 5, section 5.6), and no larger
/// than what is read elsewhere.
pub(super) fn strong(key: &PKey<Public>) -> Result<(), String> {
    let good = match algorithm_of(key) {
        Some(CryptographicAlgorithm::Rsa) => (2048..=8192).contains(&bits_of(key)),
        // The other curves are for who asks for them by name, and a certificate is for anybody
        // (decision 0119).
        Some(CryptographicAlgorithm::Ec) => matches!(
            curve_of(key),
            Some(RecommendedCurve::P256 | RecommendedCurve::P384 | RecommendedCurve::P521)
        ),
        Some(CryptographicAlgorithm::Ed25519) => true,
        _ => false,
    };
    match good {
        true => Ok(()),
        false => {
            let why = "its key is neither of RSA, from 2048 to 8192 bits, nor of Ed25519, nor on P-256, \
                       P-384 or P-521";
            Err(why.to_owned())
        }
    }
}

/// The most names of one certificate, which whoever reads it goes through.
const MOST_NAMES: usize = 100;

/// Whether a rule of the operator allows this text: the same text, or, of one
/// that begins with a dot, a name of DNS under it. One with an asterisk is only
/// what is written so.
fn allows(rule: &str, text: &str) -> bool {
    match rule.starts_with('.') {
        false => rule == text,
        true => {
            let under = text.len().checked_sub(rule.len()).filter(|at| *at > 0);
            let ends = under.and_then(|at| text.get(at..));
            ends.is_some_and(|end| end.eq_ignore_ascii_case(rule))
                && !text.starts_with('*')
                && x509::is_dns_name(text)
        }
    }
}

impl Authority {
    /// Whether a certificate may have these names, or which it may not.
    pub(super) fn allows(&self, names: &Names) -> Result<(), String> {
        if names.subject.is_empty() && names.dns.is_empty() && names.addresses.is_empty() {
            return Err("a certificate has a subject or an alternative name".to_owned());
        }
        if names.subject.len() + names.dns.len() + names.addresses.len() > MOST_NAMES {
            return Err(format!("a certificate has {MOST_NAMES} names at most"));
        }
        for (part, value) in &names.subject {
            let part = PARTS[*part].0;
            let rules = self.subject.iter().find(|(name, _)| *name == part);
            let mut rules = rules.into_iter().flat_map(|(_, rules)| rules);
            if !rules.any(|rule| allows(rule, value)) {
                return Err(format!("the authority does not allow that {part}"));
            }
        }
        for name in &names.dns {
            let same = |rule: &String| rule.eq_ignore_ascii_case(name) || allows(rule, name);
            if !self.dns_names.iter().any(same) {
                return Err("the authority does not allow that name of DNS".to_owned());
            }
        }
        for address in &names.addresses {
            // As `has` reads it, one of IPv4 written in one of IPv6 is that one, and
            // a certificate would have the other.
            let written_so = *address == address.to_canonical();
            if !written_so || !self.addresses.iter().any(|network| network.has(*address)) {
                return Err("the authority does not allow that address".to_owned());
            }
        }
        Ok(())
    }

    /// Whether what is written of it can be: the setting that cannot, and why.
    pub fn check(&self) -> Result<(), (&'static str, String)> {
        let dns = |rule: &str| x509::is_dns_name(rule.strip_prefix('.').unwrap_or(rule));
        for (part, rules) in &self.subject {
            for rule in rules {
                let why = match x509::part(rule) {
                    Err(why) => why,
                    Ok(_) if rule.starts_with('.') && !dns(rule) => {
                        "after a dot goes a name of DNS".to_owned()
                    }
                    Ok(_)
                        if *part == "C"
                            && !(rule.len() == 2
                                && rule.bytes().all(|b| b.is_ascii_uppercase())) =>
                    {
                        "a country is two capital letters".to_owned()
                    }
                    Ok(_) => continue,
                };
                return Err(("subject", format!("{part}: {why}")));
            }
        }
        if !self.dns_names.iter().all(|rule| dns(rule)) {
            let why = "must be names of DNS, or begin with a dot for all under one";
            return Err(("dns_names", why.to_owned()));
        }
        if self.subject.iter().all(|(_, rules)| rules.is_empty())
            && self.dns_names.is_empty()
            && self.addresses.is_empty()
        {
            let why = "say which names a certificate may have, here, in dns_names or in \
                       ip_addresses: with none, there is none it could sign";
            return Err(("subject", why.to_owned()));
        }
        if self.key_usage == 0 {
            return Err(("key_usage", "has none".to_owned()));
        }
        if self.extended_key_usage.is_empty() {
            let why = "say what the certificates are for: one that does not say it is good for \
                       everything";
            return Err(("extended_key_usage", why.to_owned()));
        }
        Ok(())
    }

    /// Whether a certificate that it may sign, by its rules, has this subject, in
    /// DER.
    pub fn may_be_given(&self, subject: &[u8]) -> bool {
        // A name that this server does not write is of no certificate it signs.
        x509::subject(subject).is_ok_and(|subject| {
            let names = Names {
                subject,
                ..Names::default()
            };
            self.allows(&names).is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_is_the_same_text_or_what_is_under_a_dot() {
        for (rule, text) in [
            ("app", "app"),
            ("a.example.com", "a.example.com"),
            (".example.com", "a.example.com"),
            (".example.com", "a.b.EXAMPLE.com"),
            ("*.example.com", "*.example.com"),
        ] {
            assert!(allows(rule, text), "{rule} {text}");
        }
        for (rule, text) in [
            ("app", "App"),
            ("app", "app2"),
            ("a.example.com", "b.a.example.com"),
            (".example.com", "example.com"),
            (".example.com", ".example.com"),
            (".example.com", "aexample.com"),
            (".example.com", "*.example.com"),
            (".example.com", "a.example.com.evil.test"),
            (".example.com", "evil.test/.example.com"),
            (".example.com", "a b.example.com"),
            (".example.com", "ñ.example.com"),
            ("*.example.com", "a.example.com"),
        ] {
            assert!(!allows(rule, text), "{rule} {text}");
        }
    }
}
