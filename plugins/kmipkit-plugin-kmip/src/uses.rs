//! What a key does in the other server: to encrypt and decrypt, to sign, and
//! to make and verify a MAC.

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::protocol::operations::{
    DecryptRequest, EncryptRequest, MacRequest, MacVerifyRequest, SignRequest,
};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode as Mode, CryptographicAlgorithm as Algorithm, DigitalSignatureAlgorithm,
    HashingAlgorithm as Hash, ValidityIndicator,
};
use kmipkit_plugin::{
    BackendError, Crypt, Crypted, Direction, ErrorKind, Mac, Maced, ObjectId, Sign, Signed, Step,
    StreamRef, ToSign, Verified, VerifyMac,
};
use kmipkit_plugin_common::oaep::Oaep;
use kmipkit_plugin_common::signature::{
    self, Hashed, Hashing, Input, Plan, Scheme, applied_to_a_mac,
};
use kmipkit_plugin_common::streams::{Name, Streams, other_use};

use crate::failure::{bad, error, unsupported};
use crate::keys::Reference;
use crate::talk::Talk;

/// What is done with long data.
pub(crate) enum Work {
    /// To sign, or to verify a signature: hashed here.
    Hash(Hashing),
    /// Half way in the other server, which knows it by this *Correlation
    /// Value*.
    There(Use, Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Use {
    Encrypt,
    Decrypt,
    Mac,
    /// With the bytes the MAC must have, if they are known.
    VerifyMac(Option<usize>),
}

impl From<Hashing> for Work {
    fn from(hashing: Hashing) -> Work {
        Work::Hash(hashing)
    }
}

impl TryFrom<Work> for Hashing {
    type Error = ();

    fn try_from(work: Work) -> Result<Hashing, ()> {
        match work {
            Work::Hash(hashing) => Ok(hashing),
            Work::There(..) => Err(()),
        }
    }
}

/// Where a request is in long data, as KMIP says it (2.1, section 6.1.15,
/// for one): the *Init Indicator* of the first piece, the *Correlation
/// Value* of the ones after it, and the *Final Indicator* of the last.
struct Piece {
    name: Option<Name>,
    what: Use,
    correlation: Option<Vec<u8>>,
    init: Option<bool>,
    last: Option<bool>,
    ends: bool,
}

impl Piece {
    fn of(
        streams: &Streams<Work>,
        id: &ObjectId,
        step: &Step,
        what: Use,
    ) -> Result<Piece, BackendError> {
        let mut piece = Piece {
            name: None,
            what,
            correlation: None,
            init: None,
            last: None,
            ends: matches!(step, Step::Whole | Step::Finish(_)),
        };
        match step {
            Step::Whole => {}
            Step::Begin => piece.init = Some(true),
            Step::Continue(stream) | Step::Finish(stream) => {
                let (name, work) = streams.take(stream, id.0.as_bytes())?;
                let Work::There(began, correlation) = work else {
                    return Err(other_use());
                };
                if std::mem::discriminant(&began) != std::mem::discriminant(&what) {
                    return Err(other_use());
                }
                (piece.name, piece.what) = (Some(name), began);
                piece.correlation = Some(correlation);
                piece.last = piece.ends.then_some(true);
            }
        }
        Ok(piece)
    }

    /// Keeps what the other server knows the data by, for the next piece.
    /// `None`: this was the last.
    fn next(
        self,
        streams: &Streams<Work>,
        id: &ObjectId,
        correlation: Option<Vec<u8>>,
    ) -> Result<Option<StreamRef>, BackendError> {
        if self.ends {
            return Ok(None);
        }
        // Each answer says it. One that does not took the piece for the
        // whole data.
        let correlation = correlation.ok_or_else(|| {
            unsupported(
                "the other server does not take this data in pieces: it gave no Correlation Value",
            )
        })?;
        let work = Work::There(self.what, correlation);
        streams.put(self.name, id.0.as_bytes(), work).map(Some)
    }
}

fn nothing(what: &str) -> BackendError {
    error(
        ErrorKind::Internal,
        format!("the other server answered no {what}"),
    )
}

pub(crate) fn crypt(
    talk: &mut Talk<'_>,
    streams: &Streams<Work>,
    (id, key): (&ObjectId, &Reference),
    req: &Crypt<'_>,
) -> Result<Crypted, BackendError> {
    // Asked before the other server is, and in what follows a refusal is of
    // the data.
    let private = key.public_key.is_some();
    if private {
        Oaep::of(req)?;
    }
    let mode = req
        .parameters
        .block_cipher_mode
        .and_then(|mode| mode.known());
    let has_tag = matches!(mode, Some(Mode::Gcm | Mode::Ccm | Mode::Aead));
    if req.direction == Direction::Decrypt && req.step == Step::Begin && has_tag {
        // The contract gives the tag with the last piece, and in KMIP it
        // goes with the first (2.1, section 6.1.11, *Authenticated
        // Encryption Tag*).
        return Err(unsupported(
            "the bridge does not decrypt in pieces with a mode that has a tag",
        ));
    }
    // INTEROP 2026-12-22, Cosmian KMS 5.30.0.
    // Change:   in Encrypt and Decrypt, a refusal as Invalid Field is
    //           BadParameters.
    // Reason:   it refuses an IV of the wrong length with Invalid Field.
    // Standard: KMIP 2.1, Encrypt and Decrypt, Error Handling: Bad
    //           Cryptographic Parameters is in the list, Invalid Field is
    //           not.
    talk.field = ErrorKind::BadParameters;
    let what = match req.direction {
        Direction::Encrypt => Use::Encrypt,
        Direction::Decrypt => Use::Decrypt,
    };
    let piece = Piece::of(streams, id, &req.step, what)?;
    let begins = piece.correlation.is_none();
    let mut parameters = begins.then(|| req.parameters.clone());
    // With no IV the backend chooses it. KMIP asks a server for that with
    // Random IV (2.1, section 4.16).
    let chooses = req.direction == Direction::Encrypt
        && begins
        && req.iv.is_none()
        && mode != Some(Mode::Ecb);
    if let Some(parameters) = parameters.as_mut().filter(|_| chooses) {
        parameters.random_iv.get_or_insert(true);
    }
    let unique_identifier = Some(key.uid.as_str().into());
    let data = Some(req.data.to_vec().into());
    let iv_counter_nonce = req.iv.map(<[u8]>::to_vec);
    let authenticated_encryption_additional_data = req.aad.map(<[u8]>::to_vec);
    // A use changes no key: an answer that is lost is not a change.
    let (mut crypted, correlation) = match req.direction {
        Direction::Encrypt => {
            let answer = talk.ask(&EncryptRequest {
                unique_identifier,
                cryptographic_parameters: parameters,
                data,
                iv_counter_nonce,
                correlation_value: piece.correlation.clone(),
                init_indicator: piece.init,
                final_indicator: piece.last,
                authenticated_encryption_additional_data,
            })?;
            // A piece may be kept until there is a whole block.
            let data = match answer.data {
                None if req.step == Step::Whole => return Err(nothing("Data")),
                data => data.unwrap_or_default(),
            };
            let mut crypted = Crypted::new(data);
            crypted.iv = answer.iv_counter_nonce.filter(|_| req.iv.is_none());
            crypted.tag = answer.authenticated_encryption_tag;
            // Without them nobody could decrypt it.
            let known = matches!(mode, Some(Mode::Cbc | Mode::Ctr | Mode::Gcm));
            if chooses && known && crypted.iv.is_none() {
                return Err(nothing("IV/Counter/Nonce, and it chose one"));
            }
            if piece.ends && mode == Some(Mode::Gcm) && crypted.tag.is_none() {
                return Err(nothing("Authenticated Encryption Tag"));
            }
            (crypted, answer.correlation_value)
        }
        Direction::Decrypt => {
            let answer = talk.ask(&DecryptRequest {
                unique_identifier,
                cryptographic_parameters: parameters,
                data,
                iv_counter_nonce,
                correlation_value: piece.correlation.clone(),
                init_indicator: piece.init,
                final_indicator: piece.last,
                authenticated_encryption_additional_data,
                authenticated_encryption_tag: req.tag.map(<[u8]>::to_vec),
            });
            let answer = answer.map_err(|failed| match failed.kind {
                // Servers have several names for it, and to tell one from
                // another gives the message away (decision 0079).
                ErrorKind::CryptoFailure | ErrorKind::BadParameters | ErrorKind::Internal
                    if private =>
                {
                    error(ErrorKind::CryptoFailure, "the data did not decrypt")
                }
                _ => failed,
            })?;
            let data = match answer.data {
                None if req.step == Step::Whole => return Err(nothing("Data")),
                data => data.unwrap_or_default(),
            };
            (Crypted::new(data), answer.correlation_value)
        }
    };
    crypted.stream = piece.next(streams, id, correlation)?;
    Ok(crypted)
}

/// The scheme of a signature, by its one name.
///
/// INTEROP 2026-12-24, Cosmian KMS 5.30.0.
/// Change:   the parameters of a Sign name the scheme twice: with the
///           *Padding Method* and the *Hashing Algorithm*, and with the
///           *Digital Signature Algorithm*.
/// Reason:   with the first two alone it signs PKCS#1 v1.5 as PSS, and
///           ECDSA with SHA-256 always (D10 and D11 of the report of
///           KMIPKit on that server).
/// Standard: KMIP 2.1, section 4.16: they are fields of equal standing, and
///           the two say the same.
fn named(plan: &Plan) -> Option<DigitalSignatureAlgorithm> {
    use DigitalSignatureAlgorithm as D;
    match (plan.scheme, plan.hash.name) {
        (Scheme::Pkcs1, Hash::Sha224) => Some(D::Sha224WithRsaEncryption),
        (Scheme::Pkcs1, Hash::Sha256) => Some(D::Sha256WithRsaEncryption),
        (Scheme::Pkcs1, Hash::Sha384) => Some(D::Sha384WithRsaEncryption),
        (Scheme::Pkcs1, Hash::Sha512) => Some(D::Sha512WithRsaEncryption),
        (Scheme::Ecdsa, Hash::Sha224) => Some(D::EcdsaWithSha224),
        (Scheme::Ecdsa, Hash::Sha256) => Some(D::EcdsaWithSha256),
        (Scheme::Ecdsa, Hash::Sha384) => Some(D::EcdsaWithSha384),
        (Scheme::Ecdsa, Hash::Sha512) => Some(D::EcdsaWithSha512),
        _ => None,
    }
}

/// Signs in the other server, and looks at the signature before it is given
/// to anybody.
///
/// Long data is hashed here, and its digest is what is signed: `talk`, which
/// takes a connection, is called once and at the end.
pub(crate) fn sign<'a>(
    talk: impl FnOnce() -> Result<Talk<'a>, BackendError>,
    streams: &Streams<Work>,
    (id, key): (&ObjectId, &Reference),
    req: &Sign<'_>,
) -> Result<Signed, BackendError> {
    let spki = key.public_key.as_deref();
    let spki = spki.ok_or_else(|| unsupported("the bridge does not know the public key"))?;
    let (public, spec) = signature::public_key(spki)?;
    let request = Input {
        of: id.0.as_bytes(),
        signs: true,
        step: &req.step,
        input: req.input,
        plan: Plan::of(&spec, req.parameters, true)?,
    };
    let (plan, digest) = match signature::hashed(streams, &request)? {
        Hashed::More(stream) => return Ok(Signed::more(stream)),
        Hashed::All(plan, digest) => (plan, digest),
    };
    let mut parameters = CryptographicParameters::clone(req.parameters);
    if matches!(plan.scheme, Scheme::Ecdsa) {
        parameters.cryptographic_algorithm = Some(Algorithm::Ecdsa.into());
    }
    parameters.digital_signature_algorithm = named(&plan).map(Into::into);
    let mut request = SignRequest {
        unique_identifier: Some(key.uid.as_str().into()),
        cryptographic_parameters: Some(parameters),
        ..SignRequest::default()
    };
    match (&req.step, req.input) {
        (Step::Whole, ToSign::Data(data)) => request.data = Some(data.to_vec().into()),
        _ => request.digested_data = Some(digest.clone()),
    }
    let signature = talk()?.ask(&request)?.signature_data;
    let signature = signature.ok_or_else(|| nothing("Signature Data"))?;
    // There are servers that sign with another scheme, another salt or
    // another hash than those they are asked for, and answer that all went
    // well. Who verifies it would find out later.
    match plan.verify(&public, &digest, &signature)? {
        true => Ok(Signed::new(signature)),
        false => Err(unsupported(
            "the other server made a signature that is not the one it was asked for",
        )),
    }
}

/// The bytes of a MAC, if the bridge knows it.
fn mac_bytes(parameters: &CryptographicParameters) -> Option<usize> {
    let algorithm = parameters.cryptographic_algorithm?.known()?;
    MACS.iter()
        .find(|(known, _)| *known == algorithm)
        .map(|(_, bytes)| *bytes)
}

/// The MACs the bridge says it has, and their bytes.
pub(crate) const MACS: [(Algorithm, usize); 5] = [
    (Algorithm::HmacSha256, 32),
    (Algorithm::HmacSha384, 48),
    (Algorithm::HmacSha512, 64),
    (Algorithm::HmacSha224, 28),
    (Algorithm::HmacSha1, 20),
];

pub(crate) fn mac(
    talk: &mut Talk<'_>,
    streams: &Streams<Work>,
    (id, key): (&ObjectId, &Reference),
    req: &Mac<'_>,
) -> Result<Maced, BackendError> {
    applied_to_a_mac(req.parameters)?;
    let piece = Piece::of(streams, id, &req.step, Use::Mac)?;
    let begins = piece.correlation.is_none();
    let answer = talk.ask(&MacRequest {
        unique_identifier: Some(key.uid.as_str().into()),
        cryptographic_parameters: begins.then(|| req.parameters.clone()),
        data: Some(req.data.to_vec().into()),
        correlation_value: piece.correlation.clone(),
        init_indicator: piece.init,
        final_indicator: piece.last,
    })?;
    match piece.next(streams, id, answer.correlation_value)? {
        Some(stream) => Ok(Maced::more(stream)),
        None => answer
            .mac_data
            .map(Maced::new)
            .ok_or_else(|| nothing("MAC Data")),
    }
}

pub(crate) fn verify_mac(
    talk: &mut Talk<'_>,
    streams: &Streams<Work>,
    (id, key): (&ObjectId, &Reference),
    req: &VerifyMac<'_>,
) -> Result<Verified, BackendError> {
    applied_to_a_mac(req.parameters)?;
    let what = Use::VerifyMac(mac_bytes(req.parameters));
    let piece = Piece::of(streams, id, &req.step, what)?;
    if piece.ends {
        let mac = req.mac.ok_or_else(|| bad("there is no MAC to verify"))?;
        let Use::VerifyMac(bytes) = piece.what else {
            return Err(other_use());
        };
        // Half a MAC is not one, whatever the other server says of it.
        if mac.is_empty() || bytes.is_some_and(|bytes| bytes != mac.len()) {
            return Ok(Verified::new(false));
        }
    }
    let begins = piece.correlation.is_none();
    let answer = talk.ask(&MacVerifyRequest {
        unique_identifier: Some(key.uid.as_str().into()),
        cryptographic_parameters: begins.then(|| req.parameters.clone()),
        data: Some(req.data.to_vec().into()),
        mac_data: req.mac.map(<[u8]>::to_vec),
        correlation_value: piece.correlation.clone(),
        init_indicator: piece.init,
        final_indicator: piece.last,
    })?;
    if let Some(stream) = piece.next(streams, id, answer.correlation_value)? {
        return Ok(Verified::more(stream));
    }
    match answer.validity_indicator.and_then(|said| said.known()) {
        Some(ValidityIndicator::Valid) => Ok(Verified::new(true)),
        Some(ValidityIndicator::Invalid) => Ok(Verified::new(false)),
        _ => Err(nothing("Validity Indicator that says something")),
    }
}
