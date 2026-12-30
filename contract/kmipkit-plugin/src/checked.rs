//! The rules of the contract that do not depend on the plugin.

use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, RecommendedCurve, Tag};

use crate::backend::Backend;
use crate::derive::{DeriveKey, DeriveMethod};
use crate::error::{BackendError, ErrorKind};
use crate::join::{JoinKey, MOST_PARTS};
use crate::key_block::KeyBlockHeader;
use crate::types::{
    AttributeChange, Call, Capabilities, Context, CreateKey, Created, Crypt, Crypted, Cursor,
    Decapsulate, Destroyed, Direction, Encapsulate, Encapsulated, Found, Health, ImportKey,
    KeyFacts, KeyPage, KeyRef, KeySpec, Mac, Maced, Material, ObjectId, Sign, Signed, StateChange,
    Step, StreamRef, ToSign, UnwrapKey, Verified, Verify, VerifyMac, WrapForm, WrapKey, Wrapped,
};

/// Wraps a backend, and enforces the rules that do not depend on the
/// plugin. A call that breaks one is answered here, and never reaches the
/// backend:
///
/// - **A call that is not declared** answers
///   [`NotSupported`](ErrorKind::NotSupported). The optional calls are
///   declared in [`Capabilities::supports`];
///   [`set_state`](Backend::set_state) with
///   [`Tag::State`] in [`Capabilities::keeps`];
///   [`set_attributes`](Backend::set_attributes) with the tag of each
///   attribute it changes in `keeps`.
/// - **A feature the backend does not understand** ([`Context::must`])
///   answers [`MustUnderstand`](ErrorKind::MustUnderstand).
/// - **A request larger than [`Capabilities::most_bytes`] of its call** answers
///   [`NoSpace`](ErrorKind::NoSpace). The size of a message is the bytes of
///   its data: the material of a key; the data and the additional data of a
///   [`Crypt`]; or the data of any other call. An IV, a tag, a signature, a MAC
///   and a public key do not count: what was encrypted or signed at the limit
///   could not be decrypted or verified.
/// - **An IV to encrypt with, in a mode of [`Capabilities::makes_iv`]**,
///   answers [`UnsupportedParameters`](ErrorKind::UnsupportedParameters).
/// - **An IV that AES cannot have in its mode** answers
///   [`BadParameters`](ErrorKind::BadParameters): in CBC, CFB and OFB the
///   IV is one block, 16 bytes. The rule holds when the parameters name
///   AES and the mode. A backend may take a shorter IV and fill it by
///   itself, so the rule is here and not in each plugin.
/// - **A form of wrapping that is not declared** ([`Capabilities::wraps`] and
///   [`Capabilities::unwraps`]) answers
///   [`UnsupportedParameters`](ErrorKind::UnsupportedParameters).
/// - **What a key block says of a key, to a backend whose keys have none**
///   ([`Capabilities::headers`]), answers `UnsupportedParameters` too: it would make
///   a key for anything.
/// - **A MAC of a block cipher that is not declared** ([`Capabilities::cipher_macs`])
///   answers `UnsupportedParameters`: a backend that passed over what it does not know
///   would make another MAC. So does **a method of derivation that is not declared**
///   ([`Capabilities::derives`]).
/// - **A piece that is not what its step says** answers
///   [`BadParameters`](ErrorKind::BadParameters): a digest comes whole, and
///   the signature or the MAC to verify comes with the last piece.
///
/// An answer of `crypt` with more data than the limit is `NoSpace` too: data
/// that is padded grows, and nothing was changed.
///
/// Four answers are turned into [`Internal`](ErrorKind::Internal): material, or a
/// wrapped key, larger than the limit; a wrapped key of no bytes; one that does not say what its step asks for, since
/// the last piece has the signature, the MAC or whether it is valid, and any
/// other has the reference to go on; and random bytes that are not as many as
/// were asked for.
///
/// **An encapsulation with no data, or with more than fits, is
/// [`OutcomeUnknown`](ErrorKind::OutcomeUnknown)**: the secret was made, and
/// any other error would say that nothing was.
///
/// Two answers to a question about keys are turned into
/// [`Unavailable`](ErrorKind::Unavailable), because they say nothing of what
/// the backend has: a page of `list_keys` with more keys than its limit, and
/// **a key with another label from `find_key`**, which the server would
/// destroy.
///
/// A plugin returns its backend wrapped from
/// [`open`](crate::Plugin::open). The capabilities are read once, here.
/// Wrapping twice does no harm.
pub fn checked(backend: Box<dyn Backend>) -> Box<dyn Backend> {
    let capabilities = backend.capabilities();
    Box::new(Checked {
        backend,
        capabilities,
    })
}

struct Checked {
    backend: Box<dyn Backend>,
    capabilities: Capabilities,
}

impl Checked {
    /// The two rules of every call with a context: declared, and understood.
    fn admit(&self, ctx: &Context<'_>, declared: bool, call: &str) -> Result<(), BackendError> {
        if !declared {
            return Err(BackendError::new(
                ErrorKind::NotSupported,
                format!("the backend does not declare {call}"),
            ));
        }
        match ctx
            .must
            .iter()
            .find(|feature| !self.capabilities.understands.contains(feature))
        {
            Some(feature) => Err(BackendError::new(
                ErrorKind::MustUnderstand,
                format!("the backend does not understand {:?}", feature.0),
            )),
            None => Ok(()),
        }
    }

    fn declared(&self, ctx: &Context<'_>, call: Call, name: &str) -> Result<(), BackendError> {
        self.admit(ctx, self.capabilities.declares(call), name)
    }

    /// A message of `bytes` fits in this call, or the error is of `kind`.
    fn fits(
        &self,
        call: Call,
        bytes: usize,
        kind: ErrorKind,
        what: &str,
    ) -> Result<(), BackendError> {
        let limit = self.capabilities.most_bytes(call);
        if u32::try_from(bytes).is_ok_and(|bytes| bytes <= limit) {
            Ok(())
        } else {
            Err(BackendError::new(
                kind,
                format!("{what} has {bytes} bytes; the backend takes {limit}"),
            ))
        }
    }

    /// The backend wraps or unwraps in this form.
    fn has_form(&self, forms: &[WrapForm], form: WrapForm) -> Result<(), BackendError> {
        match forms.contains(&form) {
            true => Ok(()),
            false => Err(BackendError::new(
                ErrorKind::UnsupportedParameters,
                format!("the backend does not declare the form {form:?} for this call"),
            )),
        }
    }

    /// What a key block says is only told to a backend that hears it.
    fn header_is_heard(&self, header: Option<&KeyBlockHeader>) -> Result<(), BackendError> {
        if header.is_some() && !self.capabilities.headers {
            let why = "the keys of this backend have nothing of what a key block says";
            return Err(BackendError::new(ErrorKind::UnsupportedParameters, why));
        }
        if header.is_some_and(|header| !header.is_well_formed()) {
            let why = "this is not what a key block can say of its key";
            return Err(BackendError::new(ErrorKind::BadParameters, why));
        }
        Ok(())
    }

    /// A private key is on one of the three curves of always, or on one that the backend declares.
    fn has_curve(&self, spec: &KeySpec) -> Result<(), BackendError> {
        let always = [
            RecommendedCurve::P256,
            RecommendedCurve::P384,
            RecommendedCurve::P521,
        ];
        match spec.curve.is_none_or(|curve| {
            always.iter().any(|known| curve == *known) || self.capabilities.curves.contains(&curve)
        }) {
            true => Ok(()),
            false => Err(BackendError::new(
                ErrorKind::UnsupportedParameters,
                "the backend does not declare this curve",
            )),
        }
    }

    /// Whether the backend makes the MAC that is asked for, if it is of a block cipher.
    fn makes_mac(&self, parameters: &CryptographicParameters) -> Result<(), BackendError> {
        match parameters.block_cipher_mode.is_none()
            || self.capabilities.makes_cipher_mac(parameters)
        {
            true => Ok(()),
            false => Err(BackendError::new(
                ErrorKind::UnsupportedParameters,
                "the backend does not declare this MAC of a block cipher",
            )),
        }
    }

    /// Whether the backend keeps an attribute other than the state.
    fn keeps(&self, tag: impl PartialEq<Tag>) -> bool {
        self.capabilities
            .keeps
            .iter()
            .any(|kept| *kept != Tag::State && tag == *kept)
    }
}

impl Checked {
    /// A backend that always chooses the IV is given none to encrypt with.
    fn iv_is_taken(&self, req: &Crypt<'_>) -> Result<(), BackendError> {
        let encrypts = req.direction == Direction::Encrypt;
        if encrypts && req.iv.is_some() && self.capabilities.makes_iv_of(req.parameters) {
            let why = "the backend always chooses the IV in this mode, and takes none";
            return Err(BackendError::new(ErrorKind::UnsupportedParameters, why));
        }
        Ok(())
    }
}

/// The IV of AES in a mode whose IV is one block is 16 bytes.
fn iv_fits(req: &Crypt<'_>) -> Result<(), BackendError> {
    let parameters = req.parameters;
    let aes =
        parameters.cryptographic_algorithm == Some(Enumerated::Known(CryptographicAlgorithm::Aes));
    let one_block = [
        BlockCipherMode::Cbc,
        BlockCipherMode::Cfb,
        BlockCipherMode::Ofb,
    ]
    .iter()
    .any(|mode| parameters.block_cipher_mode == Some(Enumerated::Known(*mode)));
    match req.iv {
        Some(iv) if aes && one_block && iv.len() != 16 => Err(BackendError::new(
            ErrorKind::BadParameters,
            format!("the IV has {} bytes; AES takes 16 in this mode", iv.len()),
        )),
        _ => Ok(()),
    }
}

/// Whether this step ends the data.
fn is_last(step: &Step) -> bool {
    matches!(step, Step::Whole | Step::Finish(_))
}

/// A digest comes whole.
fn digest_fits(step: &Step, input: &ToSign<'_>) -> Result<(), BackendError> {
    match (step, input) {
        (Step::Whole, _) | (_, ToSign::Data(_)) => Ok(()),
        _ => Err(BackendError::new(
            ErrorKind::BadParameters,
            "a digest comes whole, not in pieces",
        )),
    }
}

/// What is verified comes with the last piece, and with no other.
fn proof_fits(step: &Step, proof: Option<&[u8]>) -> Result<(), BackendError> {
    if proof.is_some() == is_last(step) {
        Ok(())
    } else {
        Err(BackendError::new(
            ErrorKind::BadParameters,
            "what is verified comes with the last piece of the data, and with no other",
        ))
    }
}

/// The answer to a piece says what its step asks for: the end result, or
/// how to go on.
fn answered(step: &Step, result: bool, stream: Option<&StreamRef>) -> Result<(), BackendError> {
    if (result, stream.is_some()) == (is_last(step), !is_last(step)) {
        Ok(())
    } else {
        Err(BackendError::new(
            ErrorKind::Internal,
            "the answer has not what the step of its request asks for",
        ))
    }
}

impl Backend for Checked {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn health(&self, deadline: Instant) -> Health {
        self.backend.health(deadline)
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.admit(ctx, true, "describe_key")?;
        self.backend.describe_key(ctx, id, key)
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.admit(ctx, true, "destroy_key")?;
        self.backend.destroy_key(ctx, id, key)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.declared(ctx, Call::CreateKey, "create_key")?;
        self.header_is_heard(req.header.as_ref())?;
        self.backend.create_key(ctx, req)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.declared(ctx, Call::ImportKey, "import_key")?;
        let bytes = req.material.bytes.len();
        self.fits(Call::ImportKey, bytes, ErrorKind::NoSpace, "the material")?;
        self.has_curve(&req.spec)?;
        self.header_is_heard(req.header.as_ref())?;
        self.backend.import_key(ctx, req)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.declared(ctx, Call::ExportKey, "export_key")?;
        let material = self.backend.export_key(ctx, id, key)?;
        let bytes = material.bytes.len();
        self.fits(Call::ExportKey, bytes, ErrorKind::Internal, "the material")?;
        Ok(material)
    }

    fn wrap_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &WrapKey,
    ) -> Result<Wrapped, BackendError> {
        self.declared(ctx, Call::WrapKey, "wrap_key")?;
        self.has_form(&self.capabilities.wraps, req.with.form())?;
        let wrapped = self.backend.wrap_key(ctx, id, key, req)?;
        let bytes = wrapped.bytes.len();
        let internal = ErrorKind::Internal;
        self.fits(Call::WrapKey, bytes, internal, "the wrapped key")?;
        if bytes == 0 {
            let why = "wrap_key gave a wrapped key of no bytes";
            return Err(BackendError::new(internal, why));
        }
        Ok(wrapped)
    }

    fn unwrap_key(&self, ctx: &Context<'_>, req: &UnwrapKey) -> Result<Created, BackendError> {
        self.declared(ctx, Call::UnwrapKey, "unwrap_key")?;
        self.has_form(&self.capabilities.unwraps, req.with.form())?;
        let bytes = req.wrapped.len();
        self.fits(
            Call::UnwrapKey,
            bytes,
            ErrorKind::NoSpace,
            "the wrapped key",
        )?;
        self.header_is_heard(req.header.as_ref())?;
        self.backend.unwrap_key(ctx, req)
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        let declared = self.capabilities.keeps.contains(&Tag::State);
        self.admit(ctx, declared, "set_state")?;
        self.backend.set_state(ctx, id, key, change)
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        let declared = self
            .capabilities
            .keeps
            .iter()
            .any(|kept| *kept != Tag::State)
            && change
                .set
                .iter()
                .all(|attribute| self.keeps(attribute.tag()))
            && change.delete.iter().all(|tag| self.keeps(*tag));
        self.admit(ctx, declared, "set_attributes of these attributes")?;
        self.backend.set_attributes(ctx, id, key, change)
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        self.declared(ctx, Call::Crypt, "crypt")?;
        let request = req.data.len() + req.aad.map_or(0, <[u8]>::len);
        self.fits(Call::Crypt, request, ErrorKind::NoSpace, "the request")?;
        self.iv_is_taken(req)?;
        iv_fits(req)?;
        let crypted = self.backend.crypt(ctx, id, key, req)?;
        let answer = crypted.data.len();
        self.fits(Call::Crypt, answer, ErrorKind::NoSpace, "the answer")?;
        answered(&req.step, is_last(&req.step), crypted.stream.as_ref())?;
        Ok(crypted)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.declared(ctx, Call::CreateKeyPair, "create_key_pair")?;
        self.has_curve(&req.spec)?;
        self.header_is_heard(req.header.as_ref())?;
        self.backend.create_key_pair(ctx, req)
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        self.declared(ctx, Call::Sign, "sign")?;
        let request = req.input.bytes().len();
        self.fits(Call::Sign, request, ErrorKind::NoSpace, "the request")?;
        digest_fits(&req.step, &req.input)?;
        let signed = self.backend.sign(ctx, id, key, req)?;
        answered(
            &req.step,
            signed.signature.is_some(),
            signed.stream.as_ref(),
        )?;
        Ok(signed)
    }

    fn verify(&self, ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        self.declared(ctx, Call::Verify, "verify")?;
        let request = req.input.bytes().len();
        self.fits(Call::Verify, request, ErrorKind::NoSpace, "the request")?;
        digest_fits(&req.step, &req.input)?;
        proof_fits(&req.step, req.signature)?;
        let verified = self.backend.verify(ctx, req)?;
        answered(
            &req.step,
            verified.valid.is_some(),
            verified.stream.as_ref(),
        )?;
        Ok(verified)
    }

    fn mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Mac<'_>,
    ) -> Result<Maced, BackendError> {
        self.declared(ctx, Call::Mac, "mac")?;
        let request = req.data.len();
        self.fits(Call::Mac, request, ErrorKind::NoSpace, "the request")?;
        self.makes_mac(req.parameters)?;
        let maced = self.backend.mac(ctx, id, key, req)?;
        answered(&req.step, maced.mac.is_some(), maced.stream.as_ref())?;
        Ok(maced)
    }

    fn verify_mac(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &VerifyMac<'_>,
    ) -> Result<Verified, BackendError> {
        self.declared(ctx, Call::VerifyMac, "verify_mac")?;
        let request = req.data.len();
        self.fits(Call::VerifyMac, request, ErrorKind::NoSpace, "the request")?;
        self.makes_mac(req.parameters)?;
        proof_fits(&req.step, req.mac)?;
        let verified = self.backend.verify_mac(ctx, id, key, req)?;
        answered(
            &req.step,
            verified.valid.is_some(),
            verified.stream.as_ref(),
        )?;
        Ok(verified)
    }

    fn encapsulate(
        &self,
        ctx: &Context<'_>,
        req: &Encapsulate<'_>,
    ) -> Result<Encapsulated, BackendError> {
        self.declared(ctx, Call::Encapsulate, "encapsulate")?;
        let encapsulated = self.backend.encapsulate(ctx, req)?;
        // The secret is there by now: not `Internal`, which promises that
        // nothing changed.
        let bytes = encapsulated.data.len();
        let unknown = ErrorKind::OutcomeUnknown;
        self.fits(Call::Encapsulate, bytes, unknown, "the answer")?;
        if bytes == 0 {
            let why = "encapsulate gave a secret and no data for the other party";
            return Err(BackendError::new(ErrorKind::OutcomeUnknown, why));
        }
        Ok(encapsulated)
    }

    fn decapsulate(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Decapsulate<'_>,
    ) -> Result<Created, BackendError> {
        self.declared(ctx, Call::Decapsulate, "decapsulate")?;
        let request = req.data.len();
        self.fits(
            Call::Decapsulate,
            request,
            ErrorKind::NoSpace,
            "the request",
        )?;
        self.backend.decapsulate(ctx, id, key, req)
    }

    fn derive_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &DeriveKey<'_>,
    ) -> Result<Created, BackendError> {
        self.declared(ctx, Call::DeriveKey, "derive_key")?;
        if !self.capabilities.derives_by(req.method, req.parameters) {
            return Err(BackendError::new(
                ErrorKind::UnsupportedParameters,
                format!("the backend does not declare the method {:?}", req.method),
            ));
        }
        let request = req.data.len();
        self.fits(Call::DeriveKey, request, ErrorKind::NoSpace, "the request")?;
        if (req.method == DeriveMethod::Agree) != req.public_key.is_some()
            || (req.method == DeriveMethod::Pbkdf2) != (req.iterations > 0)
        {
            let why = "a public key is of an agreement and iterations of PBKDF2, and of no other";
            return Err(BackendError::new(ErrorKind::BadParameters, why));
        }
        self.header_is_heard(req.new.header.as_ref())?;
        self.backend.derive_key(ctx, id, key, req)
    }

    fn join_key(&self, ctx: &Context<'_>, req: &JoinKey) -> Result<Created, BackendError> {
        self.declared(ctx, Call::JoinKey, "join_key")?;
        if !(2..=MOST_PARTS).contains(&req.parts.len()) {
            let why = format!("a key has from 2 to {MOST_PARTS} parts");
            return Err(BackendError::new(ErrorKind::BadParameters, why));
        }
        self.header_is_heard(req.new.header.as_ref())?;
        self.backend.join_key(ctx, req)
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.declared(ctx, Call::Random, "random")?;
        // The answer is as large as what is asked.
        let asked = bytes as usize;
        self.fits(Call::Random, asked, ErrorKind::NoSpace, "the random data")?;
        let random = self.backend.random(ctx, bytes)?;
        if random.len() != bytes as usize {
            let why = format!(
                "random was asked for {bytes} bytes and gave {}",
                random.len()
            );
            return Err(BackendError::new(ErrorKind::Internal, why));
        }
        Ok(random)
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        self.declared(ctx, Call::ListKeys, "list_keys")?;
        let page = self.backend.list_keys(ctx, after, limit)?;
        if page.keys.len() > limit as usize {
            let why = format!(
                "list_keys was asked for {limit} keys and gave {}",
                page.keys.len()
            );
            return Err(BackendError::new(ErrorKind::Unavailable, why));
        }
        Ok(page)
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.declared(ctx, Call::FindKey, "find_key")?;
        let found = self.backend.find_key(ctx, id)?;
        // Not `Internal`: the journal would take it for the last word.
        if found.iter().any(|key| key.id.as_ref() != Some(id)) {
            let why = "find_key gave a key with another label";
            return Err(BackendError::new(ErrorKind::Unavailable, why));
        }
        Ok(found)
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.declared(ctx, Call::RefreshRef, "refresh_ref")?;
        self.backend.refresh_ref(ctx, id, key)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use kmipkit::protocol::attributes::{Attribute, Name};
    use kmipkit::spec::{CryptographicUsageMask, ProtectionStorageMask};

    use super::*;
    use crate::join::KeyPart;
    use crate::types::{
        CipherMac, Feature, KeyClass, KeySpec, RequestId, Storage, Support, UnwrapWith, WrapWith,
    };

    /// A backend that answers every call, and counts the calls it gets.
    struct Open {
        capabilities: Capabilities,
        calls: Arc<AtomicU32>,
        /// What `crypt` and `export_key` answer.
        answer: usize,
        /// Answers each piece as if it were the last, and the last as if it
        /// were not.
        backwards: bool,
    }

    impl Open {
        fn called<T>(&self, answer: T) -> Result<T, BackendError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(answer)
        }

        /// A key with the label the tests ask for.
        fn found(&self) -> Found {
            let id = ObjectId("id".to_owned());
            Found::new(KeyRef(vec![1]), Some(id), KeyFacts::new(spec(), true))
        }

        /// The answer to a step: the end result, or how to go on.
        fn piece<T>(
            &self,
            step: &Step,
            end: T,
            more: impl FnOnce(StreamRef) -> T,
        ) -> Result<T, BackendError> {
            self.called(match is_last(step) == self.backwards {
                true => more(StreamRef(vec![1])),
                false => end,
            })
        }
    }

    fn spec() -> KeySpec {
        KeySpec::new(KeyClass::Opaque, None, 8)
    }

    impl Backend for Open {
        fn capabilities(&self) -> Capabilities {
            self.capabilities.clone()
        }
        fn health(&self, _: Instant) -> Health {
            Health::Ok
        }
        fn describe_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<KeyFacts, BackendError> {
            self.called(KeyFacts::new(spec(), true))
        }
        fn destroy_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<Destroyed, BackendError> {
            self.called(Destroyed::Now)
        }
        fn create_key(&self, _: &Context<'_>, _: &CreateKey) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }
        fn import_key(&self, _: &Context<'_>, _: &ImportKey) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }
        fn export_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<Material, BackendError> {
            self.called(Material::clear(KeyClass::Opaque, vec![0; self.answer]))
        }
        fn wrap_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            _: &WrapKey,
        ) -> Result<Wrapped, BackendError> {
            self.called(Wrapped::new(vec![0; self.answer]))
        }
        fn unwrap_key(&self, _: &Context<'_>, _: &UnwrapKey) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }
        fn set_state(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            _: &StateChange,
        ) -> Result<(), BackendError> {
            self.called(())
        }
        fn set_attributes(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            _: &AttributeChange,
        ) -> Result<(), BackendError> {
            self.called(())
        }
        fn crypt(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            req: &Crypt<'_>,
        ) -> Result<Crypted, BackendError> {
            let end = Crypted::new(vec![0; self.answer]);
            self.piece(&req.step, end, |stream| {
                let mut more = Crypted::new(Vec::new());
                more.stream = Some(stream);
                more
            })
        }
        fn create_key_pair(&self, _: &Context<'_>, _: &CreateKey) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }
        fn sign(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            req: &Sign<'_>,
        ) -> Result<Signed, BackendError> {
            self.piece(&req.step, Signed::new(vec![0; self.answer]), Signed::more)
        }
        fn verify(&self, _: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
            self.piece(&req.step, Verified::new(true), Verified::more)
        }
        fn mac(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            req: &Mac<'_>,
        ) -> Result<Maced, BackendError> {
            self.piece(&req.step, Maced::new(vec![0; self.answer]), Maced::more)
        }
        fn verify_mac(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            req: &VerifyMac<'_>,
        ) -> Result<Verified, BackendError> {
            self.piece(&req.step, Verified::new(true), Verified::more)
        }
        fn encapsulate(
            &self,
            _: &Context<'_>,
            _: &Encapsulate<'_>,
        ) -> Result<Encapsulated, BackendError> {
            let secret = Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true));
            self.called(Encapsulated::new(secret, vec![0; self.answer]))
        }

        fn decapsulate(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            _: &Decapsulate<'_>,
        ) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }

        fn derive_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            _: &DeriveKey<'_>,
        ) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }

        fn join_key(&self, _: &Context<'_>, _: &JoinKey) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }

        fn random(&self, _: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
            let more = usize::from(self.backwards);
            self.called(Secret::new(vec![0; bytes as usize + more]))
        }
        fn list_keys(
            &self,
            _: &Context<'_>,
            _: Option<&Cursor>,
            _: u32,
        ) -> Result<KeyPage, BackendError> {
            let keys = vec![self.found(); 3];
            self.called(KeyPage::new(keys, None))
        }
        fn find_key(&self, _: &Context<'_>, _: &ObjectId) -> Result<Vec<Found>, BackendError> {
            self.called(vec![self.found()])
        }
        fn refresh_ref(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<Option<KeyRef>, BackendError> {
            self.called(None)
        }
    }

    const LIMIT: u32 = 64;
    const CALLS: [Call; 19] = [
        Call::CreateKey,
        Call::ImportKey,
        Call::ExportKey,
        Call::Crypt,
        Call::Random,
        Call::ListKeys,
        Call::FindKey,
        Call::RefreshRef,
        Call::CreateKeyPair,
        Call::Sign,
        Call::Verify,
        Call::Mac,
        Call::VerifyMac,
        Call::Encapsulate,
        Call::Decapsulate,
        Call::WrapKey,
        Call::UnwrapKey,
        Call::DeriveKey,
        Call::JoinKey,
    ];

    fn parts(count: usize) -> Vec<KeyPart> {
        let part = KeyPart {
            id: ObjectId("a part".to_owned()),
            key: KeyRef(vec![1]),
        };
        vec![part; count]
    }

    /// A key has from two to nine parts, or the backend is not asked.
    #[test]
    fn a_key_has_from_two_to_nine_parts() {
        let (backend, calls) = wrap(everything_declared(), 8);
        for count in 0..12 {
            let before = calls.load(Ordering::SeqCst);
            let new = CreateKey::new(
                ObjectId("a key".to_owned()),
                spec(),
                CryptographicUsageMask::ENCRYPT,
                true,
            );
            let made = backend.join_key(&context(&[]), &JoinKey::new(new, parts(count)));
            let good = (2..=MOST_PARTS).contains(&count);
            assert_eq!(made.is_ok(), good, "{count}");
            assert_eq!(calls.load(Ordering::SeqCst) - before, u32::from(good));
        }
    }

    fn nothing_declared() -> Capabilities {
        let mut capabilities =
            Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, LIMIT);
        // That a form is there declares no call.
        capabilities.wraps = vec![WrapForm::AsKept];
        capabilities.unwraps = vec![WrapForm::AsKept];
        capabilities.derives = vec![DeriveMethod::Hash];
        capabilities
    }

    fn everything_declared() -> Capabilities {
        let mut capabilities = nothing_declared();
        capabilities.supports = CALLS.into_iter().map(Support::new).collect();
        capabilities.keeps = vec![Tag::State, Tag::CryptographicUsageMask];
        capabilities.understands = vec![Feature("known".to_owned())];
        capabilities
    }

    fn wrap(capabilities: Capabilities, answer: usize) -> (Box<dyn Backend>, Arc<AtomicU32>) {
        let calls = Arc::new(AtomicU32::new(0));
        let backend = Open {
            capabilities,
            calls: Arc::clone(&calls),
            answer,
            backwards: false,
        };
        (checked(Box::new(backend)), calls)
    }

    fn context<'a>(must: &'a [Feature]) -> Context<'a> {
        let mut ctx = Context::new(RequestId([7; 16]), Instant::now() + Duration::from_secs(5));
        ctx.must = must;
        ctx
    }

    fn import(bytes: usize) -> ImportKey {
        ImportKey::new(
            ObjectId("id".to_owned()),
            spec(),
            CryptographicUsageMask::default(),
            true,
            Material::clear(KeyClass::Opaque, vec![0; bytes]),
        )
    }

    fn unwrap(with: UnwrapWith, bytes: usize) -> UnwrapKey {
        UnwrapKey::new(
            ObjectId("id".to_owned()),
            KeyClass::Symmetric,
            CryptographicUsageMask::default(),
            true,
            with,
            vec![0; bytes],
        )
    }

    fn usage() -> AttributeChange {
        AttributeChange::new(
            vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::ENCRYPT,
            )],
            Vec::new(),
        )
    }

    /// Every call that has a context, each as the kind of its error.
    fn call_all(
        backend: &dyn Backend,
        ctx: &Context<'_>,
    ) -> Vec<(&'static str, Option<ErrorKind>)> {
        let id = ObjectId("id".to_owned());
        let key = KeyRef(vec![1]);
        let create = CreateKey::new(id.clone(), spec(), CryptographicUsageMask::default(), true);
        let parameters = CryptographicParameters::new();
        let crypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
        let data = ToSign::Data(b"data");
        fn kind<T>(result: Result<T, BackendError>) -> Option<ErrorKind> {
            result.err().map(|error| error.kind)
        }
        vec![
            ("describe_key", kind(backend.describe_key(ctx, &id, &key))),
            ("destroy_key", kind(backend.destroy_key(ctx, &id, &key))),
            ("create_key", kind(backend.create_key(ctx, &create))),
            ("import_key", kind(backend.import_key(ctx, &import(8)))),
            ("export_key", kind(backend.export_key(ctx, &id, &key))),
            (
                "set_state",
                kind(backend.set_state(ctx, &id, &key, &StateChange::Activate)),
            ),
            (
                "set_attributes",
                kind(backend.set_attributes(ctx, &id, &key, &usage())),
            ),
            ("crypt", kind(backend.crypt(ctx, &id, &key, &crypt))),
            (
                "create_key_pair",
                kind(backend.create_key_pair(ctx, &create)),
            ),
            (
                "sign",
                kind(backend.sign(ctx, &id, &key, &Sign::new(&parameters, data))),
            ),
            (
                "verify",
                kind(backend.verify(ctx, &Verify::new(b"key", &parameters, data, b"signature"))),
            ),
            (
                "mac",
                kind(backend.mac(ctx, &id, &key, &Mac::new(&parameters, b"data"))),
            ),
            (
                "verify_mac",
                kind(backend.verify_mac(
                    ctx,
                    &id,
                    &key,
                    &VerifyMac::new(&parameters, b"data", b"mac"),
                )),
            ),
            (
                "encapsulate",
                kind(
                    backend
                        .encapsulate(ctx, &Encapsulate::new(create.clone(), &parameters, b"key")),
                ),
            ),
            (
                "decapsulate",
                kind(backend.decapsulate(
                    ctx,
                    &id,
                    &key,
                    &Decapsulate::new(create.clone(), &parameters, b"data"),
                )),
            ),
            (
                "derive_key",
                kind(backend.derive_key(
                    ctx,
                    &id,
                    &key,
                    &DeriveKey::new(create.clone(), DeriveMethod::Hash, &parameters, b""),
                )),
            ),
            (
                "join_key",
                kind(backend.join_key(ctx, &JoinKey::new(create.clone(), parts(2)))),
            ),
            (
                "wrap_key",
                kind(backend.wrap_key(ctx, &id, &key, &WrapKey::new(WrapWith::AsKept))),
            ),
            (
                "unwrap_key",
                kind(backend.unwrap_key(ctx, &unwrap(UnwrapWith::AsKept, 8))),
            ),
            ("random", kind(backend.random(ctx, 8))),
            ("list_keys", kind(backend.list_keys(ctx, None, 10))),
            ("find_key", kind(backend.find_key(ctx, &id))),
            ("refresh_ref", kind(backend.refresh_ref(ctx, &id, &key))),
        ]
    }

    #[test]
    fn what_is_declared_reaches_the_backend() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let known = [Feature("known".to_owned())];
        for (call, error) in call_all(backend.as_ref(), &context(&known)) {
            assert_eq!(error, None, "{call}");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 23);
        assert_eq!(backend.health(Instant::now()), Health::Ok);
        assert_eq!(backend.capabilities(), everything_declared());
    }

    #[test]
    fn what_is_not_declared_is_not_supported_and_does_not_reach_the_backend() {
        let (backend, calls) = wrap(nothing_declared(), 8);
        for (call, error) in call_all(backend.as_ref(), &context(&[])) {
            let required = call == "describe_key" || call == "destroy_key";
            let expected = (!required).then_some(ErrorKind::NotSupported);
            assert_eq!(error, expected, "{call}");
        }
        // Only the two required calls.
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn each_optional_call_is_declared_on_its_own() {
        for declared in CALLS {
            let mut capabilities = nothing_declared();
            capabilities.supports = vec![Support::new(declared)];
            let (backend, calls) = wrap(capabilities, 8);
            let passed = call_all(backend.as_ref(), &context(&[]))
                .into_iter()
                .filter(|(_, error)| error.is_none())
                .count();
            // The two required calls and the one declared.
            assert_eq!(passed, 3, "{declared:?}");
            assert_eq!(calls.load(Ordering::Relaxed), 3, "{declared:?}");
        }
    }

    #[test]
    fn keys_that_were_not_asked_for_are_not_given() {
        let (backend, _) = wrap(everything_declared(), 8);
        let ctx = context(&[]);
        let page = backend.list_keys(&ctx, None, 3).unwrap();
        assert_eq!(page.keys.len(), 3);
        let more = backend.list_keys(&ctx, None, 2).unwrap_err();
        assert_eq!(more.kind, ErrorKind::Unavailable);

        let find = |id: &str| backend.find_key(&ctx, &ObjectId(id.to_owned()));
        assert_eq!(find("id").unwrap().len(), 1);
        assert_eq!(find("another").unwrap_err().kind, ErrorKind::Unavailable);
    }

    #[test]
    fn set_state_needs_the_state_among_what_the_backend_keeps() {
        let mut capabilities = nothing_declared();
        capabilities.keeps = vec![Tag::CryptographicUsageMask];
        let (backend, _) = wrap(capabilities, 8);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let error = backend
            .set_state(&context(&[]), &id, &key, &StateChange::Activate)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotSupported);
    }

    #[test]
    fn set_attributes_needs_each_attribute_among_what_the_backend_keeps() {
        let mut capabilities = nothing_declared();
        capabilities.keeps = vec![Tag::State, Tag::CryptographicUsageMask];
        let (backend, calls) = wrap(capabilities, 8);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let ctx = context(&[]);
        let set = |change: &AttributeChange| {
            backend
                .set_attributes(&ctx, &id, &key, change)
                .err()
                .map(|error| error.kind)
        };

        assert_eq!(set(&usage()), None);
        let delete = AttributeChange::new(Vec::new(), vec![Tag::CryptographicUsageMask]);
        assert_eq!(set(&delete), None);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // One attribute the backend does not keep spoils the change; and
        // the state does not travel as an attribute.
        let mut mixed = usage();
        mixed.set.push(Attribute::Name(Name::new("a name")));
        assert_eq!(set(&mixed), Some(ErrorKind::NotSupported));
        let name = AttributeChange::new(Vec::new(), vec![Tag::Name]);
        assert_eq!(set(&name), Some(ErrorKind::NotSupported));
        let state = AttributeChange::new(Vec::new(), vec![Tag::State]);
        assert_eq!(set(&state), Some(ErrorKind::NotSupported));
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // A backend that keeps only the state has no set_attributes.
        let mut capabilities = nothing_declared();
        capabilities.keeps = vec![Tag::State];
        let (backend, _) = wrap(capabilities, 8);
        let error = backend
            .set_attributes(
                &ctx,
                &id,
                &key,
                &AttributeChange::new(Vec::new(), Vec::new()),
            )
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotSupported);
    }

    #[test]
    fn a_feature_the_backend_does_not_understand_stops_every_call() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let must = [Feature("known".to_owned()), Feature("new".to_owned())];
        for (call, error) in call_all(backend.as_ref(), &context(&must)) {
            assert_eq!(error, Some(ErrorKind::MustUnderstand), "{call}");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_request_too_large_does_not_reach_the_backend() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let limit = LIMIT as usize;

        assert!(backend.import_key(&ctx, &import(limit)).is_ok());
        let error = backend.import_key(&ctx, &import(limit + 1)).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);

        assert!(backend.random(&ctx, LIMIT).is_ok());
        let error = backend.random(&ctx, LIMIT + 1).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);

        // The data and the additional data count together. The IV and the tag
        // do not: what was encrypted at the limit decrypts.
        let parameters = CryptographicParameters::new();
        let data = vec![0; limit - 1];
        let mut crypt = Crypt::new(Direction::Decrypt, &parameters, &data);
        (crypt.iv, crypt.tag) = (Some(&[1; 12][..]), Some(&[3; 16][..]));
        crypt.aad = Some(&[2]);
        assert!(backend.crypt(&ctx, &id, &key, &crypt).is_ok());
        crypt.aad = Some(&[2, 2]);
        let error = backend.crypt(&ctx, &id, &key, &crypt).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);

        // Nor does what goes with what is verified, or a public key.
        let most = vec![0; limit];
        let more = vec![0; limit + 1];
        let verify = |data: &[u8]| {
            let request = Verify::new(&more, &parameters, ToSign::Data(data), &more);
            backend.verify(&ctx, &request).map_err(|error| error.kind)
        };
        assert!(verify(&most).is_ok());
        assert_eq!(verify(&more), Err(ErrorKind::NoSpace));
        let verify_mac = |data: &[u8]| {
            let request = VerifyMac::new(&parameters, data, &more);
            let answer = backend.verify_mac(&ctx, &id, &key, &request);
            answer.map_err(|error| error.kind)
        };
        assert!(verify_mac(&most).is_ok());
        assert_eq!(verify_mac(&more), Err(ErrorKind::NoSpace));
        let data = vec![0; limit + 1];
        let sign = Sign::new(&parameters, ToSign::Data(&data));
        let error = backend.sign(&ctx, &id, &key, &sign).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);
        let mac = Mac::new(&parameters, &data);
        let error = backend.mac(&ctx, &id, &key, &mac).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);
        let secret = CreateKey::new(id.clone(), spec(), CryptographicUsageMask::default(), true);
        let to_peer = Encapsulate::new(secret.clone(), &parameters, &data);
        assert!(backend.encapsulate(&ctx, &to_peer).is_ok());
        let of_peer = Decapsulate::new(secret, &parameters, &data);
        let error = backend.decapsulate(&ctx, &id, &key, &of_peer);
        assert_eq!(error.unwrap_err().kind, ErrorKind::NoSpace);

        assert_eq!(calls.load(Ordering::Relaxed), 6);
    }

    #[test]
    fn a_call_that_takes_less_refuses_more_and_the_others_do_not() {
        let mut capabilities = everything_declared();
        // One that says more than the whole takes no more than the whole.
        capabilities.limits = vec![(Call::Crypt, 10), (Call::Mac, LIMIT + 9)];
        let (backend, calls) = wrap(capabilities, 10);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let parameters = CryptographicParameters::new();
        let data = vec![0; LIMIT as usize + 1];
        let crypt = |bytes: usize| {
            let request = Crypt::new(Direction::Encrypt, &parameters, &data[..bytes]);
            let answer = backend.crypt(&ctx, &id, &key, &request);
            answer.err().map(|error| error.kind)
        };
        let mac = |bytes: usize| {
            let answer = backend.mac(&ctx, &id, &key, &Mac::new(&parameters, &data[..bytes]));
            answer.err().map(|error| error.kind)
        };
        let whole = LIMIT as usize;
        assert_eq!((crypt(10), mac(whole)), (None, None));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        let refused = Some(ErrorKind::NoSpace);
        assert_eq!((crypt(11), mac(whole + 1)), (refused, refused));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_backend_that_chooses_the_iv_is_given_none_to_encrypt_with() {
        let mut capabilities = everything_declared();
        capabilities.makes_iv = vec![BlockCipherMode::Gcm.into()];
        let (backend, calls) = wrap(capabilities, 8);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let gcm = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Gcm);
        let cbc = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Cbc);
        let crypt = |direction, parameters, iv| {
            let mut request = Crypt::new(direction, parameters, b"data");
            request.iv = iv;
            let answer = backend.crypt(&ctx, &id, &key, &request);
            answer.err().map(|error| error.kind)
        };
        let iv: Option<&[u8]> = Some(&[7; 16]);
        assert_eq!(
            crypt(Direction::Encrypt, &gcm, iv),
            Some(ErrorKind::UnsupportedParameters)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(crypt(Direction::Encrypt, &gcm, None), None);
        assert_eq!(crypt(Direction::Decrypt, &gcm, iv), None);
        assert_eq!(crypt(Direction::Encrypt, &cbc, iv), None);
    }

    #[test]
    fn an_iv_that_aes_cannot_have_does_not_reach_the_backend() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let cbc = CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Cbc);
        let gcm = cbc.clone().block_cipher_mode(BlockCipherMode::Gcm);
        // The algorithm is not named: the key says it, and the wrapper
        // does not know the key.
        let unnamed = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Cbc);

        let crypt = |parameters, iv| {
            let mut crypt = Crypt::new(Direction::Encrypt, parameters, &[]);
            crypt.iv = iv;
            backend.crypt(&ctx, &id, &key, &crypt).map_err(|e| e.kind)
        };
        assert_eq!(crypt(&cbc, Some(&[0; 3])), Err(ErrorKind::BadParameters));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(crypt(&cbc, Some(&[0; 16])).is_ok());
        assert!(crypt(&cbc, None).is_ok());
        assert!(crypt(&gcm, Some(&[0; 3])).is_ok());
        assert!(crypt(&unnamed, Some(&[0; 3])).is_ok());
        assert_eq!(calls.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn an_answer_with_too_much_data_is_refused_and_a_signature_is_no_data() {
        let (backend, _) = wrap(everything_declared(), LIMIT as usize + 1);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let parameters = CryptographicParameters::new();
        let crypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
        let error = backend.crypt(&ctx, &id, &key, &crypt).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);
        let error = backend.export_key(&ctx, &id, &key).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Internal);
        let sign = Sign::new(&parameters, ToSign::Data(b"data"));
        assert!(backend.sign(&ctx, &id, &key, &sign).is_ok());
        let mac = Mac::new(&parameters, b"data");
        assert!(backend.mac(&ctx, &id, &key, &mac).is_ok());
    }

    /// The secret of such an answer is in the backend, and the error does not
    /// deny it.
    #[test]
    fn an_encapsulation_whose_data_is_no_use_is_an_outcome_nobody_knows() {
        let parameters = CryptographicParameters::new();
        for (bytes, expected) in [
            (0, Some(ErrorKind::OutcomeUnknown)),
            (LIMIT as usize, None),
            (LIMIT as usize + 1, Some(ErrorKind::OutcomeUnknown)),
        ] {
            let (backend, _) = wrap(everything_declared(), bytes);
            let id = ObjectId("id".to_owned());
            let secret = CreateKey::new(id, spec(), CryptographicUsageMask::default(), true);
            let request = Encapsulate::new(secret, &parameters, b"key");
            let error = backend.encapsulate(&context(&[]), &request).err();
            assert_eq!(error.map(|error| error.kind), expected, "{bytes}");
        }
    }

    /// Each call that takes long data, with this step. What is verified goes
    /// with the last piece.
    fn pieces(backend: &dyn Backend, step: &Step) -> Vec<Option<ErrorKind>> {
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let parameters = CryptographicParameters::new();
        let data = ToSign::Data(b"data");
        let proof: Option<&[u8]> = is_last(step).then_some(b"proof");
        let mut crypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
        crypt.step = step.clone();
        let mut sign = Sign::new(&parameters, data);
        sign.step = step.clone();
        let mut verify = Verify::new(b"key", &parameters, data, &[]);
        (verify.step, verify.signature) = (step.clone(), proof);
        let mut mac = Mac::new(&parameters, b"data");
        mac.step = step.clone();
        let mut verify_mac = VerifyMac::new(&parameters, b"data", &[]);
        (verify_mac.step, verify_mac.mac) = (step.clone(), proof);
        vec![
            backend.crypt(&ctx, &id, &key, &crypt).err(),
            backend.sign(&ctx, &id, &key, &sign).err(),
            backend.verify(&ctx, &verify).err(),
            backend.mac(&ctx, &id, &key, &mac).err(),
            backend.verify_mac(&ctx, &id, &key, &verify_mac).err(),
        ]
        .into_iter()
        .map(|error| error.map(|error| error.kind))
        .collect()
    }

    #[test]
    fn an_answer_that_is_not_what_the_step_asks_for_is_an_internal_error() {
        let stream = StreamRef(vec![1]);
        let steps = [
            Step::Whole,
            Step::Begin,
            Step::Continue(stream.clone()),
            Step::Finish(stream),
        ];
        for backwards in [false, true] {
            let backend = checked(Box::new(Open {
                capabilities: everything_declared(),
                calls: Arc::default(),
                answer: 8,
                backwards,
            }));
            let expected = backwards.then_some(ErrorKind::Internal);
            for step in &steps {
                assert_eq!(pieces(backend.as_ref(), step), [expected; 5], "{step:?}");
            }
        }
    }

    #[test]
    fn random_bytes_are_as_many_as_asked() {
        for backwards in [false, true] {
            let backend = checked(Box::new(Open {
                capabilities: everything_declared(),
                calls: Arc::default(),
                answer: 8,
                backwards,
            }));
            let random = backend.random(&context(&[]), 8);
            let error = random.err().map(|error| error.kind);
            assert_eq!(error, backwards.then_some(ErrorKind::Internal));
        }
    }

    #[test]
    fn a_digest_in_pieces_or_a_proof_out_of_place_does_not_reach_the_backend() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let parameters = CryptographicParameters::new();
        let bad = Some(ErrorKind::BadParameters);
        let kind = |error: Option<BackendError>| error.map(|error| error.kind);

        let digest = ToSign::Digest(b"digest");
        let mut sign = Sign::new(&parameters, digest);
        assert_eq!(kind(backend.sign(&ctx, &id, &key, &sign).err()), None);
        sign.step = Step::Begin;
        assert_eq!(kind(backend.sign(&ctx, &id, &key, &sign).err()), bad);
        let mut verify = Verify::new(b"key", &parameters, digest, b"signature");
        assert_eq!(kind(backend.verify(&ctx, &verify).err()), None);
        (verify.step, verify.signature) = (Step::Begin, None);
        assert_eq!(kind(backend.verify(&ctx, &verify).err()), bad);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // A signature with the first piece, and none with the last.
        for (step, proof) in [(Step::Begin, Some(&b"proof"[..])), (Step::Whole, None)] {
            let mut verify = Verify::new(b"key", &parameters, ToSign::Data(b"data"), &[]);
            (verify.step, verify.signature) = (step.clone(), proof);
            assert_eq!(kind(backend.verify(&ctx, &verify).err()), bad, "{step:?}");
            let mut verify = VerifyMac::new(&parameters, b"data", &[]);
            (verify.step, verify.mac) = (step.clone(), proof);
            let error = backend.verify_mac(&ctx, &id, &key, &verify).err();
            assert_eq!(kind(error), bad, "{step:?}");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_key_is_wrapped_in_the_forms_that_are_declared_and_no_longer_than_fits() {
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let ctx = context(&[]);
        let internal = Some(ErrorKind::Internal);
        for (bytes, expected) in [(0, internal), (1, None), (65, internal)] {
            let (backend, _) = wrap(everything_declared(), bytes);
            let wrapped = backend.wrap_key(&ctx, &id, &key, &WrapKey::new(WrapWith::AsKept));
            assert_eq!(wrapped.err().map(|error| error.kind), expected, "{bytes}");
        }
        let (backend, calls) = wrap(everything_declared(), 8);
        let (kek, kek_ref) = (id.clone(), key.clone());
        let with = WrapWith::KeyBlock {
            id: kek.clone(),
            key: kek_ref.clone(),
        };
        let error = backend.wrap_key(&ctx, &id, &key, &WrapKey::new(with));
        assert_eq!(error.unwrap_err().kind, ErrorKind::UnsupportedParameters);
        let with = UnwrapWith::KeyBlock {
            id: kek,
            key: kek_ref,
        };
        let error = backend.unwrap_key(&ctx, &unwrap(with, 8)).unwrap_err();
        assert_eq!(error.kind, ErrorKind::UnsupportedParameters);
        let error = backend.unwrap_key(&ctx, &unwrap(UnwrapWith::AsKept, 65));
        assert_eq!(error.unwrap_err().kind, ErrorKind::NoSpace);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn what_a_key_block_says_is_told_only_to_a_backend_that_hears_it() {
        let ctx = context(&[]);
        let kinds = |headers: bool, usage: &str| {
            let mut capabilities = everything_declared();
            capabilities.headers = headers;
            let (backend, calls) = wrap(capabilities, 8);
            let header = Some(KeyBlockHeader::new(usage, 'E'));
            let id = ObjectId("id".to_owned());
            let mut create = CreateKey::new(id, spec(), CryptographicUsageMask::default(), true);
            create.header = header.clone();
            let (mut import, mut unwrap) = (import(8), unwrap(UnwrapWith::AsKept, 8));
            (import.header, unwrap.header) = (header.clone(), header);
            let kinds = [
                backend.create_key(&ctx, &create),
                backend.create_key_pair(&ctx, &create),
                backend.import_key(&ctx, &import),
                backend.unwrap_key(&ctx, &unwrap),
            ];
            let kinds = kinds.map(|made| made.err().map(|error| error.kind));
            (kinds, calls.load(Ordering::Relaxed))
        };
        assert_eq!(kinds(true, "P0"), ([None; 4], 4));
        let unsupported = Some(ErrorKind::UnsupportedParameters);
        assert_eq!(kinds(false, "P0"), ([unsupported; 4], 0));
        assert_eq!(kinds(true, "P"), ([Some(ErrorKind::BadParameters); 4], 0));
    }

    #[test]
    fn a_mac_of_a_block_cipher_is_asked_only_if_it_is_declared() {
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let aes = CryptographicAlgorithm::Aes;
        let mut capabilities = everything_declared();
        capabilities.cipher_macs = vec![CipherMac::cmac(aes)];
        let (backend, calls) = wrap(capabilities, 8);
        let of = |mode| {
            CryptographicParameters::new()
                .cryptographic_algorithm(aes)
                .block_cipher_mode(mode)
        };
        for (parameters, expected) in [
            (of(BlockCipherMode::Cmac), None),
            (
                of(BlockCipherMode::CbcMac),
                Some(ErrorKind::UnsupportedParameters),
            ),
        ] {
            let made = backend.mac(&context(&[]), &id, &key, &Mac::new(&parameters, b"data"));
            assert_eq!(made.err().map(|error| error.kind), expected);
            let request = VerifyMac::new(&parameters, b"data", b"mac");
            let verified = backend.verify_mac(&context(&[]), &id, &key, &request);
            assert_eq!(verified.err().map(|error| error.kind), expected);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_key_is_derived_in_the_ways_that_are_declared_and_with_what_is_of_each() {
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let mut capabilities = everything_declared();
        capabilities.derives = vec![
            DeriveMethod::Hmac,
            DeriveMethod::Agree,
            DeriveMethod::Pbkdf2,
        ];
        let (backend, calls) = wrap(capabilities, 8);
        let nothing = CryptographicParameters::new();
        let new = CreateKey::new(id.clone(), spec(), CryptographicUsageMask::default(), true);
        let long = [0; LIMIT as usize + 1];
        let ask = |method, data, public_key, iterations, usage: Option<&str>| {
            let mut new = new.clone();
            new.header = usage.map(|usage| KeyBlockHeader::new(usage, 'X'));
            let mut request = DeriveKey::new(new, method, &nothing, data);
            (request.public_key, request.iterations) = (public_key, iterations);
            let made = backend.derive_key(&context(&[]), &id, &key, &request);
            made.err().map(|error| error.kind)
        };
        let (bad, unsupported) = (ErrorKind::BadParameters, ErrorKind::UnsupportedParameters);
        let peer: Option<&[u8]> = Some(b"key");
        for (method, data, public_key, iterations, usage, expected) in [
            (DeriveMethod::Hmac, &long[..8], None, 0, None, None),
            (DeriveMethod::Agree, &long[..0], peer, 0, None, None),
            (DeriveMethod::Pbkdf2, &long[..0], None, 1, None, None),
            (
                DeriveMethod::Hash,
                &long[..0],
                None,
                0,
                None,
                Some(unsupported),
            ),
            (
                DeriveMethod::Hmac,
                &long[..],
                None,
                0,
                None,
                Some(ErrorKind::NoSpace),
            ),
            (DeriveMethod::Hmac, &long[..8], peer, 0, None, Some(bad)),
            (DeriveMethod::Hmac, &long[..8], None, 1, None, Some(bad)),
            (DeriveMethod::Agree, &long[..0], None, 0, None, Some(bad)),
            (DeriveMethod::Pbkdf2, &long[..0], None, 0, None, Some(bad)),
            // The keys of this backend have no key block.
            (
                DeriveMethod::Hmac,
                &long[..8],
                None,
                0,
                Some("D0"),
                Some(unsupported),
            ),
        ] {
            let made = ask(method, data, public_key, iterations, usage);
            assert_eq!(made, expected, "{method:?} {iterations} {usage:?}");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn wrapping_twice_changes_nothing() {
        let (once, calls) = wrap(everything_declared(), 8);
        let twice = checked(once);
        for (call, error) in call_all(twice.as_ref(), &context(&[])) {
            assert_eq!(error, None, "{call}");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 23);
    }
}
