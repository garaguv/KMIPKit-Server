//! Ciphers, and the parameters a token is given.

use cryptoki::context::Function;
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsOaepParams, PkcsOaepSource, PkcsPssParams};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::ObjectHandle;
use cryptoki::session::Session;
use cryptoki::types::Ulong;
use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm as A, HashingAlgorithm as H, PaddingMethod,
};
use kmipkit_plugin::{BackendError, Crypt, Crypted, Direction, ErrorKind, Step};
use kmipkit_plugin_common::oaep::Oaep;
use kmipkit_plugin_common::signature::{Hash, Plan as Signature, Scheme};
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use zeroize::Zeroizing;

use crate::able::Able;
use crate::failure::{bad, crypting, decrypting_rsa, error, read, unsupported};
use crate::keys::{Kind, Reference, field_bytes};

/// The bytes of the tag of GCM that are taken: those NIST SP 800-38D allows
/// for any use, as the software plugin.
const TAGS: std::ops::RangeInclusive<usize> = 12..=16;
/// The longest IV of GCM, in bytes, as the software plugin.
const GCM_MOST_IV: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Ecb,
    Cbc { padded: bool },
    Gcm { tag: usize },
}

/// A request with a block cipher, checked against the key and the token.
#[derive(Debug)]
pub(crate) struct Plan {
    des3: bool,
    mode: Mode,
    /// The IV of the request.
    iv: Option<Vec<u8>>,
}

impl Plan {
    /// The request is the whole data or the first piece of long data.
    pub(crate) fn of(kind: Kind, able: &Able, req: &Crypt<'_>) -> Result<Plan, BackendError> {
        let (des3, algorithm, modes) = match kind {
            Kind::Aes => (false, A::Aes, able.aes_modes),
            Kind::Des3 => (true, A::TripleDes, able.des3_modes),
            _ => {
                return Err(unsupported(
                    "the plugin does not encrypt with a key of this kind",
                ));
            }
        };
        let parameters = req.parameters;
        if parameters
            .cryptographic_algorithm
            .is_some_and(|named| named != algorithm)
        {
            return Err(bad("the parameters name another algorithm than the key's"));
        }
        // What says how the IV is built or counted, and no token is told:
        // refused, never ignored.
        if parameters.fixed_field_length.is_some()
            || parameters.invocation_field_length.is_some()
            || parameters.counter_length.is_some()
            || parameters.initial_counter_value.is_some()
        {
            return Err(unsupported(
                "the plugin does not build an IV from fields, nor counts from another number",
            ));
        }
        let padded = match parameters.padding_method.map(Enumerated::known) {
            None | Some(Some(PaddingMethod::None)) => false,
            Some(Some(PaddingMethod::Pkcs5)) => true,
            Some(_) => return Err(unsupported("a token pads with PKCS5, or not at all")),
        };
        let mode = parameters
            .block_cipher_mode
            .ok_or_else(|| bad("a block cipher needs a block cipher mode"))?;
        let (has, mode) = match mode.known() {
            Some(BlockCipherMode::Ecb) if padded => {
                return Err(unsupported("no mechanism of PKCS#11 pads ECB"));
            }
            Some(BlockCipherMode::Ecb) => (modes.ecb, Mode::Ecb),
            Some(BlockCipherMode::Cbc) if padded => (modes.cbc_pad, Mode::Cbc { padded }),
            Some(BlockCipherMode::Cbc) => (modes.cbc, Mode::Cbc { padded }),
            Some(BlockCipherMode::Gcm) if padded => {
                return Err(bad("this mode takes no padding"));
            }
            Some(BlockCipherMode::Gcm) => {
                let tag = usize::try_from(parameters.tag_length.unwrap_or(16));
                let tag = tag.ok().filter(|tag| TAGS.contains(tag));
                let tag = tag.ok_or_else(|| bad("the tag of GCM has from 12 to 16 bytes"))?;
                (modes.gcm, Mode::Gcm { tag })
            }
            _ => (false, Mode::Ecb),
        };
        if !has {
            return Err(unsupported("the token does not have this mode"));
        }
        let plan = Plan {
            des3,
            mode,
            iv: req.iv.map(<[u8]>::to_vec),
        };
        if plan.tag().is_none() && (parameters.tag_length.is_some() || req.aad.is_some()) {
            return Err(bad(
                "this mode authenticates nothing, and a tag or additional data are given",
            ));
        }
        let fits = |iv: &[u8]| match mode {
            Mode::Ecb => false,
            Mode::Cbc { .. } => iv.len() == plan.block(),
            Mode::Gcm { .. } => (1..=GCM_MOST_IV).contains(&iv.len()),
        };
        match (&plan.iv, req.direction) {
            (Some(iv), _) if !fits(iv) => {
                return Err(bad(format!(
                    "an IV of {} bytes is not one this mode takes",
                    iv.len()
                )));
            }
            (None, Direction::Decrypt) if mode != Mode::Ecb => {
                return Err(bad("to decrypt, this mode needs its IV"));
            }
            _ => {}
        }
        let iv_bits = plan.iv.as_ref().map_or(plan.iv_bytes(), Vec::len) * 8;
        if parameters
            .iv_length
            .is_some_and(|bits| usize::try_from(bits) != Ok(iv_bits))
        {
            return Err(bad(format!(
                "the IV has {iv_bits} bits, and the parameters say another length"
            )));
        }
        check_tag(req.direction, plan.tag(), req.step == Step::Whole, req.tag)?;
        Ok(plan)
    }

    fn block(&self) -> usize {
        if self.des3 { 8 } else { 16 }
    }

    fn tag(&self) -> Option<usize> {
        match self.mode {
            Mode::Gcm { tag } => Some(tag),
            _ => None,
        }
    }

    /// The bytes of the IV the plugin chooses.
    fn iv_bytes(&self) -> usize {
        match self.mode {
            Mode::Ecb => 0,
            Mode::Cbc { .. } => self.block(),
            Mode::Gcm { .. } => 12,
        }
    }

    /// The bytes of the IV to choose, if the request has none and the mode
    /// needs it: `random` of the calls below.
    pub(crate) fn chooses(&self) -> Option<u32> {
        let none = self.iv.is_none() && self.mode != Mode::Ecb;
        none.then_some(self.iv_bytes() as u32)
    }

    /// Gives `work` the mechanism, with this IV. A token may write another
    /// over it: at once, or in any call until the data ends.
    fn mechanism<T>(
        &self,
        iv: &mut [u8],
        aad: &[u8],
        work: impl FnOnce(&mut Mechanism<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let short = |_| Error::InvalidValue;
        work(&mut match (self.mode, self.des3) {
            (Mode::Gcm { tag }, _) => {
                let bits = Ulong::try_from(tag * 8)?;
                Mechanism::AesGcm(GcmParams::new(iv, aad, bits)?)
            }
            (Mode::Ecb, false) => Mechanism::AesEcb,
            (Mode::Ecb, true) => Mechanism::Des3Ecb,
            (Mode::Cbc { padded: true }, false) => {
                Mechanism::AesCbcPad((&*iv).try_into().map_err(short)?)
            }
            (Mode::Cbc { padded: false }, false) => {
                Mechanism::AesCbc((&*iv).try_into().map_err(short)?)
            }
            (Mode::Cbc { padded: true }, true) => {
                Mechanism::Des3CbcPad((&*iv).try_into().map_err(short)?)
            }
            (Mode::Cbc { padded: false }, true) => {
                Mechanism::Des3Cbc((&*iv).try_into().map_err(short)?)
            }
        })
    }

    /// Does whole data, and answers the IV if the request had none.
    ///
    /// PKCS#11 2.40 has no way to ask for the IV of an encryption, and the
    /// tokens that choose one write it over the one they are given. So the
    /// plugin asks the token for random bytes, uses them, and reads them
    /// again when the token has answered.
    ///
    /// Some of those tokens refuse an IV that is not zeros, which says that
    /// they are to choose it. They are asked again so, and never first. What
    /// comes with the zeros still there goes nowhere: it may be encrypted with
    /// them, and two messages with one IV break GCM.
    fn with_iv<T>(
        &self,
        aad: &[u8],
        random: Option<Vec<u8>>,
        work: impl Fn(&mut Mechanism<'_>) -> Result<T, Error>,
    ) -> Result<(T, Option<Vec<u8>>), BackendError> {
        use RvError as R;
        let chosen = random.is_some();
        let given = random.or_else(|| self.iv.clone()).unwrap_or_default();
        let mut iv = given.clone();
        let mut done = self.mechanism(&mut iv, aad, &work);
        let refused = matches!(
            done,
            Err(Error::Pkcs11(
                R::MechanismParamInvalid | R::ArgumentsBad,
                Function::EncryptInit
            ))
        );
        if refused && chosen && self.tag().is_some() {
            iv.fill(0);
            done = self.mechanism(&mut iv, aad, &work);
            if done.is_ok() && iv.iter().all(|byte| *byte == 0) {
                return Err(unsupported(
                    "the token wants to choose the IV, and does not say which it used",
                ));
            }
        }
        let done = done.map_err(crypting)?;
        if !chosen && iv != given {
            return Err(own_iv());
        }
        Ok((done, chosen.then_some(iv)))
    }

    /// Whole data.
    pub(crate) fn whole(
        &self,
        session: &Session,
        key: ObjectHandle,
        req: &Crypt<'_>,
        random: Option<Vec<u8>>,
    ) -> Result<Crypted, BackendError> {
        // What is decrypted is erased if it goes no further.
        let (mut output, iv) = self.with_iv(req.aad.unwrap_or_default(), random, |mechanism| {
            match (req.direction, req.tag) {
                (Direction::Encrypt, _) => session.encrypt(mechanism, key, req.data),
                (Direction::Decrypt, None) => session.decrypt(mechanism, key, req.data),
                // The tag comes after the ciphertext.
                (Direction::Decrypt, Some(tag)) => {
                    session.decrypt(mechanism, key, &[req.data, tag].concat())
                }
            }
            .map(Zeroizing::new)
        })?;
        let mut crypted = ended(std::mem::take(&mut *output), req.direction, self.tag())?;
        crypted.iv = iv;
        Ok(crypted)
    }

    /// The first piece of long data.
    pub(crate) fn begin(
        &self,
        session: Session,
        key: ObjectHandle,
        req: &Crypt<'_>,
        random: Option<Vec<u8>>,
    ) -> Result<(Work, Crypted), BackendError> {
        let chosen = random.is_some();
        let given = random.or_else(|| self.iv.clone()).unwrap_or_default();
        let mut iv = given.clone();
        let aad = req.aad.unwrap_or_default().to_vec();
        self.mechanism(&mut iv, &aad, |mechanism| match req.direction {
            Direction::Encrypt => session.encrypt_init(mechanism, key),
            Direction::Decrypt => session.decrypt_init(mechanism, key),
        })
        .map_err(crypting)?;
        // From here on the token has the two buffers, also if this fails.
        let work = Work {
            session,
            direction: req.direction,
            tag: self.tag(),
            told: iv.clone(),
            iv,
            _aad: aad,
        };
        if !chosen && work.told != given {
            return Err(own_iv());
        }
        let mut crypted = work.piece(req)?;
        crypted.iv = chosen.then(|| work.told.clone());
        Ok((work, crypted))
    }
}

fn own_iv() -> BackendError {
    unsupported("the token encrypts with an IV of its own, and the request gives one")
}

/// The tag of a request is there when it must be, and only then: with the
/// last piece of what is decrypted by a mode that authenticates.
fn check_tag(
    direction: Direction,
    length: Option<usize>,
    last: bool,
    tag: Option<&[u8]>,
) -> Result<(), BackendError> {
    let wanted = length.filter(|_| last && direction == Direction::Decrypt);
    match wanted == tag.map(<[u8]>::len) {
        true => Ok(()),
        false => Err(bad(
            "the tag is not of the length of the parameters, or is given where none is verified",
        )),
    }
}

/// The answer to the end of the data: a token puts the tag after the
/// ciphertext.
fn ended(
    mut output: Vec<u8>,
    direction: Direction,
    tag: Option<usize>,
) -> Result<Crypted, BackendError> {
    let tag = match (direction, tag) {
        (Direction::Encrypt, Some(tag)) => {
            let cut = output
                .len()
                .checked_sub(tag)
                .ok_or_else(|| error(ErrorKind::Internal, "the token gave less than the tag"))?;
            Some(output.split_off(cut))
        }
        _ => None,
    };
    let mut crypted = Crypted::new(output);
    crypted.tag = tag;
    Ok(crypted)
}

/// Long data half way. The token has it, in a session that does nothing
/// else until the data ends.
///
/// The token was given where the IV and the additional data are, and not a
/// copy: it may read them, and write the IV, until the data ends. So they live
/// here, and after the session, which goes first.
pub(crate) struct Work {
    pub(crate) session: Session,
    direction: Direction,
    tag: Option<usize>,
    /// What the token may write.
    iv: Vec<u8>,
    /// What it had when the client was told.
    told: Vec<u8>,
    _aad: Vec<u8>,
}

impl Work {
    /// Whether a piece goes on with what was begun.
    pub(crate) fn goes_on(&self, req: &Crypt<'_>) -> Result<(), BackendError> {
        if self.direction != req.direction {
            return Err(kmipkit_plugin_common::streams::other_use());
        }
        if req.iv.is_some() || req.aad.is_some() {
            return Err(bad(
                "the IV and the additional data come with the first piece only",
            ));
        }
        Ok(())
    }

    /// The output of these bytes. A call with none is not made: there are
    /// libraries that take it for an error.
    fn feed(&self, data: &[u8]) -> Result<Vec<u8>, BackendError> {
        match (data.is_empty(), self.direction) {
            (true, _) => Ok(Vec::new()),
            (_, Direction::Encrypt) => self.session.encrypt_update(data).map_err(crypting),
            (_, Direction::Decrypt) => self.session.decrypt_update(data).map_err(crypting),
        }
    }

    /// The client was told the IV with the first piece, and cannot be told
    /// another. A token that writes its own later does no long data.
    fn same_iv(&self) -> Result<(), BackendError> {
        match self.iv == self.told {
            true => Ok(()),
            false => Err(unsupported(
                "the token chose another IV when the data had begun: this one encrypts whole data \
                 only",
            )),
        }
    }

    /// A piece that is not the last.
    pub(crate) fn piece(&self, req: &Crypt<'_>) -> Result<Crypted, BackendError> {
        check_tag(self.direction, self.tag, false, req.tag)?;
        let crypted = Crypted::new(self.feed(req.data)?);
        self.same_iv()?;
        Ok(crypted)
    }

    /// The last piece.
    pub(crate) fn end(&self, req: &Crypt<'_>) -> Result<Crypted, BackendError> {
        check_tag(self.direction, self.tag, true, req.tag)?;
        // Each part of a plaintext is erased, and not only the whole.
        let mut parts = vec![Secret::new(self.feed(req.data)?)];
        if let Some(tag) = req.tag {
            parts.push(Secret::new(self.feed(tag)?));
        }
        parts.push(Secret::new(
            match self.direction {
                Direction::Encrypt => self.session.encrypt_final(),
                Direction::Decrypt => self.session.decrypt_final(),
            }
            .map_err(crypting)?,
        ));
        self.same_iv()?;
        let parts: Vec<&[u8]> = parts.iter().map(|part| part.as_slice()).collect();
        ended(parts.concat(), self.direction, self.tag)
    }
}

// --- RSA and curves -----------------------------------------------------------

/// The hash, as a mechanism, and the MGF1 that uses it.
fn hash(name: H) -> Result<(MechanismType, PkcsMgfType), BackendError> {
    Ok(match name {
        H::Sha1 => (MechanismType::SHA1, PkcsMgfType::MGF1_SHA1),
        H::Sha224 => (MechanismType::SHA224, PkcsMgfType::MGF1_SHA224),
        H::Sha256 => (MechanismType::SHA256, PkcsMgfType::MGF1_SHA256),
        H::Sha384 => (MechanismType::SHA384, PkcsMgfType::MGF1_SHA384),
        H::Sha512 => (MechanismType::SHA512, PkcsMgfType::MGF1_SHA512),
        other => {
            return Err(unsupported(format!(
                "the plugin does not do this with {other:?}"
            )));
        }
    })
}

/// Decrypts what was encrypted with RSA-OAEP and the public key of a pair.
pub(crate) fn oaep(
    session: &Session,
    key: ObjectHandle,
    req: &Crypt<'_>,
) -> Result<Crypted, BackendError> {
    let oaep = Oaep::of(req)?;
    let label = match oaep.label {
        [] => PkcsOaepSource::empty(),
        label => PkcsOaepSource::data_specified(label),
    };
    let (hash, mask) = (hash(oaep.hash.name)?.0, hash(oaep.mask.name)?.1);
    let mechanism = Mechanism::RsaPkcsOaep(PkcsOaepParams::new(hash, mask, label));
    let data = session.decrypt(&mechanism, key, req.data);
    data.map(Crypted::new).map_err(decrypting_rsa)
}

/// The DER before a digest in a signature of PKCS#1 v1.5 (RFC 8017, section
/// 9.2, note 1): the token pads what it is given, and this is of the
/// message and not of the padding.
fn digest_info(name: H, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
    let hash: u8 = match name {
        H::Sha256 => 1,
        H::Sha384 => 2,
        H::Sha512 => 3,
        H::Sha224 => 4,
        other => {
            return Err(unsupported(format!(
                "the plugin does not sign with {other:?}"
            )));
        }
    };
    let bytes = digest.len() as u8;
    let mut info = vec![0x30, 17 + bytes, 0x30, 13, 6, 9];
    info.extend([0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, hash]);
    info.extend([5, 0, 4, bytes]);
    info.extend(digest);
    Ok(info)
}

/// The parameters of PSS, checked against the key.
fn pss(
    reference: &Reference,
    plan: &Signature,
    mask: Option<Hash>,
    salt: Option<i32>,
) -> Result<PkcsPssParams, BackendError> {
    // To sign, `Plan` has seen that both are said.
    let mask = mask.unwrap_or(plan.hash);
    let salt = usize::try_from(salt.unwrap_or_default()).unwrap_or_default();
    // Not asked for, though PKCS#11 allows it: the same data would
    // always have the same signature.
    if salt == 0 {
        return Err(unsupported(
            "the plugin does not ask a token for a PSS with no salt",
        ));
    }
    // RFC 8017, section 9.1.1, step 3.
    let room = (usize::from(reference.bits) - 1).div_ceil(8);
    if plan.hash.bytes + salt + 2 > room {
        return Err(bad("the salt is too long for the key"));
    }
    Ok(PkcsPssParams {
        hash_alg: hash(plan.hash.name)?.0,
        mgf: hash(mask.name)?.1,
        s_len: Ulong::try_from(salt).map_err(read)?,
    })
}

/// How the token signs data, and not its digest: with PSS, if it has it only
/// joined to this hash. `None`: it signs a digest ([`sign`]). PSS with a hash
/// it does not have is refused here, and not when long data has ended.
pub(crate) fn signs_data(
    reference: &Reference,
    able: &Able,
    plan: &Signature,
) -> Result<Option<Mechanism<'static>>, BackendError> {
    let Scheme::Pss { mask, salt } = plan.scheme else {
        return Ok(None);
    };
    if able.rsa_pss {
        return Ok(None);
    }
    if !able.rsa_pss_of_data.contains(&plan.hash.name) {
        return Err(unsupported("the token does not sign so"));
    }
    let pss = pss(reference, plan, mask, salt)?;
    Ok(match plan.hash.name {
        H::Sha256 => Some(Mechanism::Sha256RsaPkcsPss(pss)),
        H::Sha384 => Some(Mechanism::Sha384RsaPkcsPss(pss)),
        H::Sha512 => Some(Mechanism::Sha512RsaPkcsPss(pss)),
        _ => None,
    })
}

/// Signs a digest the plugin made: one way for data, for a digest and for
/// long data, whatever hashes the token has.
pub(crate) fn sign(
    session: &Session,
    key: ObjectHandle,
    reference: &Reference,
    able: &Able,
    plan: &Signature,
    digest: &[u8],
) -> Result<Vec<u8>, BackendError> {
    let has = |has: bool| match has {
        true => Ok(()),
        false => Err(unsupported("the token does not sign so")),
    };
    match plan.scheme {
        Scheme::Pkcs1 => {
            has(able.rsa_pkcs1)?;
            let info = digest_info(plan.hash.name, digest)?;
            session.sign(&Mechanism::RsaPkcs, key, &info).map_err(read)
        }
        Scheme::Pss { mask, salt } => {
            has(able.rsa_pss)?;
            let pss = pss(reference, plan, mask, salt)?;
            let signature = session.sign(&Mechanism::RsaPkcsPss(pss), key, digest);
            signature.map_err(read)
        }
        Scheme::Ecdsa => {
            has(able.curves.contains(&u32::from(reference.bits)))?;
            let field = field_bytes(reference.bits.into());
            // The leftmost bits, as many as the order of the curve has (FIPS
            // 186-5, section 6.4.1): there are tokens that do not cut.
            let digest = &digest[..digest.len().min(field)];
            let raw = session.sign(&Mechanism::Ecdsa, key, digest).map_err(read)?;
            der(&raw, field)
        }
    }
}

/// The signature of a curve as KMIP has it, a DER *Ecdsa-Sig-Value*, of the
/// one PKCS#11 gives, `r` and `s` one after the other.
fn der(raw: &[u8], field: usize) -> Result<Vec<u8>, BackendError> {
    if raw.len() != 2 * field {
        return Err(error(
            ErrorKind::Internal,
            "the token gave a signature of another length than its curve",
        ));
    }
    let (r, s) = raw.split_at(field);
    BigNum::from_slice(r)
        .and_then(|r| EcdsaSig::from_private_components(r, BigNum::from_slice(s)?))
        .and_then(|signature| signature.to_der())
        .map_err(|_| error(ErrorKind::Internal, "OpenSSL failed with a signature"))
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;

    use super::*;
    use crate::able::Modes;

    #[allow(clippy::field_reassign_with_default)] // The others are private.
    fn able() -> Able {
        let all = Modes {
            ecb: true,
            cbc: true,
            cbc_pad: true,
            gcm: true,
        };
        let mut able = Able::default();
        able.aes_modes = all;
        able.des3_modes = Modes { gcm: false, ..all };
        able
    }

    fn mode(mode: BlockCipherMode) -> CryptographicParameters {
        CryptographicParameters::new().block_cipher_mode(mode)
    }

    fn refused(kind: Kind, req: &Crypt<'_>) -> Option<ErrorKind> {
        let refused = Plan::of(kind, &able(), req).err();
        refused.map(|refused| refused.kind)
    }

    /// With PSS only of data, a hash it does not have is refused before long
    /// data begins. With PSS of a digest the plugin hashes, whichever it is.
    #[test]
    fn a_hash_the_token_does_not_have_for_pss_is_refused_at_once() {
        use kmipkit_plugin::kmipkit::spec::MaskGenerator;
        let bits = 2048;
        let reference = Reference {
            kind: Kind::Rsa,
            bits,
            id: Vec::new(),
        };
        let spec = reference.signs().unwrap();
        let signs = |able: &Able, hash: H| {
            let mut pss = CryptographicParameters::new()
                .cryptographic_algorithm(A::Rsa)
                .hashing_algorithm(hash)
                .padding_method(PaddingMethod::Pss);
            pss.mask_generator = Some(MaskGenerator::Mgf1.into());
            pss.mask_generator_hashing_algorithm = Some(hash.into());
            pss.salt_length = Some(20);
            let plan = Signature::of(&spec, &pss, true).unwrap();
            let how = signs_data(&reference, able, &plan);
            how.map(|how| how.is_some()).map_err(|refused| refused.kind)
        };
        let mut able = able();
        able.rsa_pss_of_data = vec![H::Sha256];
        assert_eq!(signs(&able, H::Sha256), Ok(true));
        let not = Err(ErrorKind::UnsupportedParameters);
        assert_eq!(signs(&able, H::Sha224), not);
        able.rsa_pss_of_data.clear();
        assert_eq!(signs(&able, H::Sha256), not, "it has no PSS at all");
        able.rsa_pss = true;
        assert_eq!(signs(&able, H::Sha224), Ok(false));
    }

    #[test]
    fn a_request_is_checked_before_the_token_sees_it() {
        use BlockCipherMode as B;
        use ErrorKind::{BadParameters as Bad, UnsupportedParameters as Not};
        let pkcs5 = |b| mode(b).padding_method(PaddingMethod::Pkcs5);
        let iv = [7; 16];
        for (kind, parameters, iv, tag, answer) in [
            (Kind::Aes, mode(B::Ecb), None, None, None),
            (Kind::Aes, mode(B::Ecb), Some(&iv[..]), None, Some(Bad)),
            (Kind::Aes, pkcs5(B::Ecb), None, None, Some(Not)),
            (Kind::Aes, mode(B::Cbc), Some(&iv[..]), None, None),
            (Kind::Aes, pkcs5(B::Cbc), Some(&iv[..]), None, None),
            (Kind::Aes, mode(B::Cbc), None, None, Some(Bad)),
            (Kind::Aes, mode(B::Cbc), Some(&iv[..8]), None, Some(Bad)),
            (Kind::Aes, mode(B::Cbc), Some(&iv[..]), Some(16), Some(Bad)),
            (Kind::Aes, mode(B::Gcm), Some(&iv[..12]), Some(16), None),
            (Kind::Aes, mode(B::Gcm), Some(&iv[..12]), None, Some(Bad)),
            (
                Kind::Aes,
                mode(B::Gcm),
                Some(&iv[..12]),
                Some(12),
                Some(Bad),
            ),
            (
                Kind::Aes,
                mode(B::Gcm).tag_length(12),
                Some(&iv[..12]),
                Some(12),
                None,
            ),
            (
                Kind::Aes,
                mode(B::Gcm).tag_length(4),
                Some(&iv[..12]),
                Some(4),
                Some(Bad),
            ),
            (
                Kind::Aes,
                pkcs5(B::Gcm),
                Some(&iv[..12]),
                Some(16),
                Some(Bad),
            ),
            (Kind::Aes, mode(B::Ctr), Some(&iv[..]), None, Some(Not)),
            (
                Kind::Aes,
                CryptographicParameters::new(),
                None,
                None,
                Some(Bad),
            ),
            (Kind::Des3, mode(B::Cbc), Some(&iv[..8]), None, None),
            (Kind::Des3, mode(B::Cbc), Some(&iv[..]), None, Some(Bad)),
            (
                Kind::Des3,
                mode(B::Gcm),
                Some(&iv[..12]),
                Some(16),
                Some(Not),
            ),
            (Kind::Secret, mode(B::Ecb), None, None, Some(Not)),
        ] {
            let tag = tag.map(|bytes| vec![0; bytes]);
            let mut req = Crypt::new(Direction::Decrypt, &parameters, &[]);
            (req.iv, req.tag) = (iv, tag.as_deref());
            assert_eq!(refused(kind, &req), answer, "{kind:?} {req:?}");
        }
    }

    #[test]
    fn a_token_that_changes_the_iv_is_believed_or_refused() {
        let parameters = mode(BlockCipherMode::Gcm);
        let mut req = Crypt::new(Direction::Encrypt, &parameters, b"data");
        let run = |req: &Crypt<'_>, writes: bool| {
            let plan = Plan::of(Kind::Aes, &able(), req).unwrap();
            let random = plan.chooses().map(|bytes| vec![1; bytes as usize]);
            plan.with_iv(&[], random, |mechanism| {
                let Mechanism::AesGcm(gcm) = mechanism else {
                    panic!("another mechanism");
                };
                assert_eq!(gcm.tag_bits(), 128_u64.into());
                if writes {
                    // What a token does, through the pointer it was given.
                    gcm.iv().fill(9);
                }
                Ok(())
            })
        };
        assert_eq!(run(&req, false).unwrap().1, Some(vec![1; 12]));
        assert_eq!(run(&req, true).unwrap().1, Some(vec![9; 12]));
        req.iv = Some(&[3; 12]);
        assert_eq!(run(&req, false).unwrap().1, None);
        let kind = run(&req, true).unwrap_err().kind;
        assert_eq!(kind, ErrorKind::UnsupportedParameters);
    }

    #[test]
    fn a_token_that_wants_zeros_to_choose_the_iv_is_asked_again() {
        use std::cell::RefCell;

        let parameters = mode(BlockCipherMode::Gcm);
        let mut req = Crypt::new(Direction::Encrypt, &parameters, b"data");
        // What the token saw, and what it writes over zeros.
        let run = |req: &Crypt<'_>, writes: u8| {
            let plan = Plan::of(Kind::Aes, &able(), req).unwrap();
            let random = plan.chooses().map(|bytes| vec![1; bytes as usize]);
            let saw = RefCell::new(Vec::new());
            let answer = plan.with_iv(&[], random, |mechanism| {
                let Mechanism::AesGcm(gcm) = mechanism else {
                    panic!("another mechanism");
                };
                saw.borrow_mut().push(gcm.iv().to_vec());
                if gcm.iv().iter().any(|byte| *byte != 0) {
                    let no = RvError::MechanismParamInvalid;
                    return Err(Error::Pkcs11(no, Function::EncryptInit));
                }
                gcm.iv().fill(writes);
                Ok(())
            });
            (answer, saw.into_inner())
        };
        let (answer, saw) = run(&req, 9);
        assert_eq!(answer.unwrap().1, Some(vec![9; 12]));
        assert_eq!(saw, [vec![1; 12], vec![0; 12]], "zeros are never the first");
        // One that leaves them may have used them.
        let refused = run(&req, 0).0.unwrap_err();
        assert_eq!(refused.kind, ErrorKind::UnsupportedParameters);
        // With an IV of the request nothing else is tried.
        req.iv = Some(&[3; 12]);
        let (answer, saw) = run(&req, 9);
        let kind = answer.unwrap_err().kind;
        assert_eq!(kind, ErrorKind::UnsupportedParameters);
        assert_eq!(saw, [vec![3; 12]]);
    }

    /// OpenSSL reads what the plugin writes before a digest and around the
    /// numbers of a curve.
    #[test]
    fn a_digest_and_a_signature_are_written_as_openssl_reads_them() {
        use openssl::hash::MessageDigest;
        use openssl::rsa::{Padding, Rsa};

        let rsa = Rsa::generate(2048).unwrap();
        let key = openssl::pkey::PKey::from_rsa(rsa.clone()).unwrap();
        for (name, md) in [
            (H::Sha224, MessageDigest::sha224()),
            (H::Sha256, MessageDigest::sha256()),
            (H::Sha384, MessageDigest::sha384()),
            (H::Sha512, MessageDigest::sha512()),
        ] {
            let digest = openssl::hash::hash(md, b"data").unwrap();
            let info = digest_info(name, &digest).unwrap();
            let mut signature = vec![0; 256];
            rsa.private_encrypt(&info, &mut signature, Padding::PKCS1)
                .unwrap();
            let mut verifier = openssl::sign::Verifier::new(md, &key).unwrap();
            assert!(verifier.verify_oneshot(&signature, b"data").unwrap());
        }
        assert!(digest_info(H::Sha1, &[0; 20]).is_err());

        // A number that begins with zeros, and one that needs one before.
        let mut raw = [0; 64];
        (raw[31], raw[32]) = (5, 0x80);
        let written = der(&raw, 32).unwrap();
        let read = EcdsaSig::from_der(&written).unwrap();
        assert_eq!(read.r().to_vec(), [5]);
        assert_eq!(read.s().to_vec_padded(32).unwrap(), raw[32..]);
        assert!(der(&raw[1..], 32).is_err());
    }
}
