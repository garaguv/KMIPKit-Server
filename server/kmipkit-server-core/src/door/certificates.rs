//! Certificates made on the spot, for a laboratory and for the tests: an
//! authority, and what it signs. Nothing here is for a server whose keys
//! matter: the authority of one is kept by whoever answers for it.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509NameBuilder};

/// A certificate and its private key.
pub struct Identity {
    certificate: X509,
    key: PKey<Private>,
}

impl Identity {
    /// A new authority, with a key of its own, whatever its name. It is
    /// valid from `days.0` to `days.1` days from now.
    pub fn authority(name: &str, days: (i64, i64)) -> Result<Identity, ErrorStack> {
        make(name, None, in_seconds(days))
    }

    /// A certificate with this name and a new key, signed by this
    /// authority: for a client, or for a server at `localhost` or
    /// `127.0.0.1`. It is valid from `days.0` to `days.1` days from now.
    pub fn issue(&self, name: &str, days: (i64, i64)) -> Result<Identity, ErrorStack> {
        make(name, Some(self), in_seconds(days))
    }

    /// The same, valid from yesterday until `seconds` from now.
    pub fn issue_until(&self, name: &str, seconds: i64) -> Result<Identity, ErrorStack> {
        make(name, Some(self), (-DAY, seconds))
    }

    /// The certificate.
    pub fn certificate(&self) -> &X509 {
        &self.certificate
    }

    /// The certificate, in PEM.
    pub fn certificate_pem(&self) -> Result<Vec<u8>, ErrorStack> {
        self.certificate.to_pem()
    }

    /// The private key, in PEM.
    pub fn key_pem(&self) -> Result<Vec<u8>, ErrorStack> {
        self.key.private_key_to_pem_pkcs8()
    }

    /// Writes `<name>.pem` and `<name>.key` in `folder`, the key for its
    /// owner alone, and answers the two paths. Files of those names are
    /// replaced, not written into: a key never takes the permissions of
    /// the file that was there.
    pub fn write(&self, folder: &Path, name: &str) -> std::io::Result<(PathBuf, PathBuf)> {
        let certificate = folder.join(format!("{name}.pem"));
        let key = folder.join(format!("{name}.key"));
        std::fs::write(&certificate, self.certificate_pem()?)?;
        match std::fs::remove_file(&key) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut options = std::fs::OpenOptions::new();
        let file = options.write(true).create_new(true).mode(0o600);
        let pem = kmipkit::Secret::new(self.key_pem()?);
        file.open(&key)?.write_all(&pem)?;
        Ok((certificate, key))
    }
}

/// Whether the certificate `pem` is still valid `days` days from now.
pub fn is_valid_in(pem: &[u8], days: u32) -> Result<bool, ErrorStack> {
    let certificate = X509::from_pem(pem)?;
    Ok(certificate.not_after() > &*Asn1Time::days_from_now(days)?)
}

const DAY: i64 = 24 * 60 * 60;

fn in_seconds(days: (i64, i64)) -> (i64, i64) {
    (days.0 * DAY, days.1 * DAY)
}

/// `valid` is from when until when, in seconds from now.
fn make(name: &str, issuer: Option<&Identity>, valid: (i64, i64)) -> Result<Identity, ErrorStack> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_text("CN", name)?;
    let subject = subject.build();
    let mut serial = BigNum::new()?;
    serial.rand(64, MsbOption::MAYBE_ZERO, false)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |now| now.as_secs() as i64);

    let mut certificate = X509::builder()?;
    certificate.set_version(2)?;
    certificate.set_serial_number(&*serial.to_asn1_integer()?)?;
    certificate.set_subject_name(&subject)?;
    certificate.set_pubkey(&key)?;
    certificate.set_not_before(&*Asn1Time::from_unix(now + valid.0)?)?;
    certificate.set_not_after(&*Asn1Time::from_unix(now + valid.1)?)?;
    match issuer {
        None => {
            certificate.set_issuer_name(&subject)?;
            certificate.append_extension(BasicConstraints::new().critical().ca().build()?)?;
            certificate.append_extension(KeyUsage::new().key_cert_sign().build()?)?;
            // With the identifier of its key, and that of the issuer's in
            // what it signs, OpenSSL tells two authorities of one name
            // apart, as a real one may have to.
            let context = certificate.x509v3_context(None, None);
            let identifier = SubjectKeyIdentifier::new().build(&context)?;
            certificate.append_extension(identifier)?;
            certificate.sign(&key, MessageDigest::sha256())?;
        }
        Some(issuer) => {
            certificate.set_issuer_name(issuer.certificate.subject_name())?;
            let mut names = SubjectAlternativeName::new();
            let names = names.dns("localhost").ip("127.0.0.1");
            let context = certificate.x509v3_context(Some(&issuer.certificate), None);
            let names = names.build(&context)?;
            let issued_by = AuthorityKeyIdentifier::new().keyid(true).build(&context)?;
            certificate.append_extension(names)?;
            certificate.append_extension(issued_by)?;
            certificate.sign(&issuer.key, MessageDigest::sha256())?;
        }
    }
    Ok(Identity {
        certificate: certificate.build(),
        key,
    })
}
