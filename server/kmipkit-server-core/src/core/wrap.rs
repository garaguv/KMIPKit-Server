//! Keys that leave and come wrapped: *Get* and *Export* with a *Key Wrapping
//! Specification*, *Register* and *Import* with *Key Wrapping Data* (decision 0110).
//!
//! The backend wraps and unwraps. No key that it does so with, nor any that it does it
//! to, comes here in the clear.
//!
//! There are four forms:
//!
//! - *TR-31*: a key block, under a symmetric key of the backend.
//! - *Encrypt*, with a key of RSA and OAEP: a symmetric key.
//! - *Encrypt*, with a key of AES and *AESKeyWrapPadding*: the PKCS#8 of a private key
//!   (decision 0117).
//! - *As Kept By The Backend*, an extension of this server ([`AS_KEPT`]): under a key
//!   that never leaves the backend. It has a permission of its own, for who gets it uses
//!   the key without this server.
//!
//! What keeps a wrapped key from being a way out for every key:
//!
//! - **A key leaves only under one that is trusted**, which is not for the client that
//!   brought that one to say ([`may_be_trusted`]).
//! - **A key that comes wrapped is *Sensitive*, always**: it does not turn into one that
//!   leaves in the clear.
//! - **A key that wraps does nothing else.** One that also decrypted would open what it
//!   wrapped.

use std::cell::RefCell;
use std::time::Instant;

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters, Link};
use kmipkit::protocol::objects::{KeyInformation, KeyWrappingData, ManagedObject};
use kmipkit::protocol::operations::KeyWrappingSpecification;
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask as Mask, EncodingOption,
    Enumeration, KeyCompressionType, KeyFormatType, KeyWrapType, LinkType, Mask as _, ObjectType,
    Operation, ResultReason, State, WrappingMethod,
};
use kmipkit_plugin::{
    Created, KeyBlock, KeyBlockHeader, KeyClass, KeyRef, KeySpec, ObjectId, StateChange, UnwrapKey,
    UnwrapWith, WrapForm, WrapKey, WrapWith,
};

use super::crypt::{Part, Piece, Use, key_of};
use super::journal::{self, Making};
use super::operations::{Body, Registered, first, named, not_destroyed, refusal, told_use, ways};
use super::signing::{RSA_PROTECTS, unsupported};
use super::{Core, attributes, backend_refusal, catalogue_refusal, key_block, material, oaep};
use super::{outcome, rekey::linked};
use crate::door::{Call, Wrapping};
use crate::extensions::AS_KEPT;
use crate::store::{JournalKind, Object, Search, StoreError, Transaction};

/// How a key is wrapped, and with what.
#[derive(Clone)]
pub(super) struct Asked {
    form: WrapForm,
    method: Enumerated<WrappingMethod>,
    /// The key that wraps or unwraps, and the parameters said of it.
    kek: Option<(ObjectId, Option<CryptographicParameters>)>,
}

/// A wrapped key that a client brings.
pub(super) struct Incoming {
    asked: Asked,
    bytes: Vec<u8>,
    class: KeyClass,
    /// What the client says it is, if it does.
    spec: Option<KeySpec>,
    usage: Mask,
    /// What its key block says of it, or the client if it has none.
    header: Option<KeyBlockHeader>,
}

/// An object once its key was unwrapped.
pub(super) struct Came {
    pub key: KeyRef,
    pub class: KeyClass,
    pub format: Option<Enumerated<KeyFormatType>>,
    pub shell: Vec<u8>,
    /// The attributes it has from its key.
    pub made: Vec<Given>,
    pub leaves: bool,
}

impl Asked {
    /// *Encrypt* is of two forms, and what is wrapped says which.
    fn of(mut self, object_type: Enumerated<ObjectType>) -> Asked {
        if self.form == WrapForm::Rsa && object_type == ObjectType::PrivateKey {
            self.form = WrapForm::Pkcs8;
        }
        self
    }
}

impl Came {
    /// Whether it may leave, its attributes and the rest of its object.
    pub(super) fn apart(self, object_type: ObjectType) -> (bool, Vec<Given>, Body) {
        let body = Body {
            object_type,
            key: Some(self.key),
            class: Some(self.class),
            format: self.format,
            shell: Some(self.shell),
        };
        (self.leaves, self.made, body)
    }
}

/// The most objects with one key that are looked at. Only who has the private key makes more of
/// them, or an authority of this server.
const MOST_TWINS: u32 = 100;

/// Why a public key does not wrap: it says nothing of whose the private one is.
const HALF_IS_HERE: &str =
    "the private key of this one is in this server: a key leaves for another place";

fn not_here(why: &str) -> Refusal {
    refusal(ResultReason::FeatureNotSupported, why)
}

fn denied(why: &str) -> Refusal {
    refusal(ResultReason::PermissionDenied, why)
}

/// Reads how a key is wrapped: what a *Key Wrapping Specification* and *Key Wrapping
/// Data* say alike.
fn read(
    call: &Call<'_>,
    method: Enumerated<WrappingMethod>,
    encryption: Option<KeyInformation>,
    mac_or_signature: bool,
    encoding: Option<Enumerated<EncodingOption>>,
) -> Result<Asked, Refusal> {
    let form = match method.known() {
        Some(WrappingMethod::Tr31) => WrapForm::KeyBlock,
        Some(WrappingMethod::Encrypt) => WrapForm::Rsa,
        _ if method.value() == AS_KEPT => WrapForm::AsKept,
        _ => {
            return Err(not_here(
                "this server wraps with TR-31, with Encrypt and as the backend keeps the key",
            ));
        }
    };
    if mac_or_signature {
        return Err(not_here(
            "this server wraps with no MAC/Signature Key Information",
        ));
    }
    let bare = encoding.is_some_and(|one| one == EncodingOption::NoEncoding);
    // The default is TTLV (KMIP 2.1, section 6.1.19, table 249). A key block has an
    // encoding of its own, and RSA would take the TTLV for the key.
    if !(bare || encoding.is_none() && form != WrapForm::Rsa) {
        let why = "what is wrapped is the key alone: the Encoding Option is No Encoding";
        return Err(refusal(ResultReason::EncodingOptionError, why));
    }
    let kek = match (form, encryption) {
        (WrapForm::AsKept, None) => None,
        (WrapForm::AsKept, Some(_)) => {
            let why = "as the backend keeps it, a key is under no key that has a name";
            return Err(refusal(ResultReason::InvalidField, why));
        }
        (_, Some(information)) => Some((
            named(call, Some(information.unique_identifier))?,
            information.cryptographic_parameters,
        )),
        (_, None) => {
            let why = "Encryption Key Information says with which key";
            return Err(refusal(ResultReason::InvalidField, why));
        }
    };
    if form == WrapForm::AsKept
        && !(call.permissions).may_with_wrapped_keys(call.client, Wrapping::AsKept)
    {
        return Err(denied(
            "a key as the backend keeps it has a permission of its own: wrapped_keys, as_kept",
        ));
    }
    Ok(Asked { form, method, kek })
}

/// How a *Get* or an *Export* asks for the key. `None`: in the clear.
pub(super) fn asked(
    call: &Call<'_>,
    specification: Option<KeyWrappingSpecification>,
    wrap: Option<Enumerated<KeyWrapType>>,
) -> Result<Option<Asked>, Refusal> {
    let as_it_is = wrap.is_none_or(|wrap| wrap.known() == Some(KeyWrapType::NotWrapped));
    if !as_it_is {
        let why = "this server keeps no key wrapped: a Key Wrapping Specification says with what";
        return Err(refusal(ResultReason::KeyWrapTypeNotSupported, why));
    }
    let Some(asked) = specification else {
        return Ok(None);
    };
    if wrap.is_some() {
        let why = "the request asks for the key wrapped and not wrapped";
        return Err(refusal(ResultReason::InvalidField, why));
    }
    if !asked.attribute_names.is_empty() {
        let why = "what is wrapped is the key alone, with no attributes";
        return Err(refusal(ResultReason::EncodingOptionError, why));
    }
    read(
        call,
        asked.wrapping_method,
        asked.encryption_key_information,
        asked.mac_signature_key_information.is_some(),
        asked.encoding_option,
    )
    .map(Some)
}

/// Whether an object leaves as it is asked for: its attributes, or why not.
pub(super) fn retrievable(
    call: &Call<'_>,
    object: &Object,
    how: Option<&Asked>,
) -> Result<Vec<Given>, Refusal> {
    let Some(asked) = how else {
        return super::operations::retrievable(object, call.version);
    };
    let kept = not_destroyed(object, call.version)?;
    may_go(call, object, &kept)?;
    // As the backend keeps it, nobody but the backend has it.
    if asked.form != WrapForm::AsKept && first!(kept, Extractable) == Some(false) {
        let why = "the object is not extractable";
        return Err(refusal(ResultReason::NotExtractable, why));
    }
    Ok(kept)
}

/// Whether a key does no more than process what is protected already: one that is past its
/// dates, or was revoked.
fn is_over(object: &Object, kept: &[Given]) -> Option<State> {
    let now = attributes::now();
    // As KMIP 3.0 says it, whichever version asks: a *Protect Stop Date* that has come
    // deactivates.
    match attributes::state_at(object.state.known(), kept, Version::V3_0, now) {
        Some(State::PreActive | State::Active) => None,
        state => Some(state.unwrap_or(State::Compromised)),
    }
}

/// A key that is over does not begin again somewhere else, or here as another object: it leaves
/// wrapped for a client that may use it in that state alone (decision 0028).
fn may_go(call: &Call<'_>, object: &Object, kept: &[Given]) -> Result<(), Refusal> {
    match is_over(object, kept) {
        Some(state) if !call.permissions.processes_with(call.client, state) => Err(denied(
            "a key that is Deactivated or Compromised, or past its Protect Stop Date, leaves \
             wrapped only for a client that may use it so: process_with_keys",
        )),
        _ => Ok(()),
    }
}

/// Whether an object of this type may leave by where the client asks, as it asks.
pub(super) fn may_leave(
    call: &Call<'_>,
    object_type: Enumerated<ObjectType>,
    how: Option<&Asked>,
) -> Result<(), Refusal> {
    match how {
        // Encrypted under a key that this server has, and says.
        Some(asked) if asked.form != WrapForm::AsKept => Ok(()),
        _ => material::may_leave(call, object_type),
    }
}

/// What the audit trail says of a key that left or came wrapped.
pub(super) fn said(how: Option<&Asked>) -> String {
    let with = match how {
        None => String::new(),
        Some(Asked { kek: None, .. }) => ": as the backend keeps it".to_owned(),
        Some(Asked {
            kek: Some((id, _)), ..
        }) => format!(": wrapped with {}", id.0),
    };
    outcome(None) + &with
}

/// The bits of a key that wraps and does nothing else.
fn only_wraps(kept: &[Given]) -> bool {
    let mask = first!(kept, CryptographicUsageMask).unwrap_or_default();
    (Mask::WRAP_KEY | Mask::UNWRAP_KEY).contains(mask)
}

/// Whether a key that this server makes is trusted from the start: nobody can have
/// seen it, and nobody will. `clear`: whether it could ever leave in the clear.
pub(super) fn is_born_trusted(
    given: &[Given],
    header: Option<&KeyBlockHeader>,
    clear: bool,
) -> bool {
    let mask = first!(given, CryptographicUsageMask).unwrap_or_default();
    let wraps = mask.contains(Mask::WRAP_KEY) && only_wraps(given);
    wraps && !clear && header.is_none_or(|header| header.usage.starts_with('K'))
}

/// Whether an object can be trusted to wrap others, whoever says it. `half_is_here`: whether the
/// private half of a public key is an object of this server
/// ([`Core::has_the_private_half`]).
pub(super) fn may_be_trusted(
    object: &Object,
    kept: &[Given],
    half_is_here: bool,
) -> Result<(), Refusal> {
    let wrong = |why: &str| Err(refusal(ResultReason::InvalidAttributeValue, why));
    let mask = first!(kept, CryptographicUsageMask).unwrap_or_default();
    if !mask.contains(Mask::WRAP_KEY) {
        return wrong("only a key whose Cryptographic Usage Mask has Wrap Key is trusted to wrap");
    }
    match object.object_type.known() {
        Some(ObjectType::SymmetricKey) if !only_wraps(kept) => {
            wrong("a key that is trusted to wrap does nothing else: its mask has more")
        }
        Some(ObjectType::SymmetricKey) => key_block::allows(kept, Use::Wrap),
        // What it wraps, this server would open, and keep as a key for anything.
        Some(ObjectType::PublicKey)
            if half_is_here || linked(kept, LinkType::PrivateKeyLink).is_some() =>
        {
            wrong(HALF_IS_HERE)
        }
        Some(ObjectType::PublicKey) => Ok(()),
        _ => wrong("a symmetric or a public key is trusted to wrap, and nothing else"),
    }
}

/// Whether the client may look at an object of another to say whether it is trusted:
/// at its attributes, never at the key.
pub(super) fn may_judge(call: &Call<'_>, object: &Object) -> bool {
    let of_the_judge = matches!(
        call.item.operation.known(),
        Some(
            Operation::GetAttributes
                | Operation::GetAttributeList
                | Operation::AddAttribute
                | Operation::ModifyAttribute
                | Operation::SetAttribute
                | Operation::DeleteAttribute
        )
    );
    let is_one = matches!(
        object.object_type.known(),
        Some(ObjectType::SymmetricKey | ObjectType::PublicKey)
    );
    of_the_judge && is_one && (call.permissions).may_with_wrapped_keys(call.client, Wrapping::Trust)
}

/// Whether the key that a request names may wrap or unwrap in this form.
fn is_one_that_wraps(
    object: &Object,
    kept: &[Given],
    form: WrapForm,
    what: Use,
) -> Result<(), Refusal> {
    let takes = match (form, what) {
        (WrapForm::KeyBlock | WrapForm::Pkcs8, _) => ObjectType::SymmetricKey,
        (_, Use::Wrap) => ObjectType::PublicKey,
        _ => ObjectType::PrivateKey,
    };
    if object.object_type.known() != Some(takes) {
        let why = format!("to wrap or unwrap so takes a {}", takes.name());
        return Err(refusal(ResultReason::InvalidObjectType, why));
    }
    if takes == ObjectType::SymmetricKey && !only_wraps(kept) {
        let why = "a key that wraps does nothing else: the Cryptographic Usage Mask has more";
        let reason = ResultReason::IncompatibleCryptographicUsageMask;
        return Err(refusal(reason, why));
    }
    if what == Use::Wrap && !key_block::is_trusted(kept) {
        return Err(denied(
            "the key is not trusted to wrap others: its attribute \"TrustedForWrapping\", of the \
             Vendor Identification \"KMIPKit\", is given with a permission of its own",
        ));
    }
    Ok(())
}

/// The parameters of a key of RSA that wraps, settled. Those a request says are among
/// those of the key, if it has any (KMIP 2.1, section 6.1.19.1).
fn settled(
    call: &Call<'_>,
    said: Option<&CryptographicParameters>,
    kept: &[Given],
) -> Result<CryptographicParameters, Refusal> {
    let of_the_key: Vec<_> = kept
        .iter()
        .filter_map(|given| match given {
            Given::CryptographicParameters(one) => Some(one),
            _ => None,
        })
        .collect();
    let bad = |why| refusal(ResultReason::BadCryptographicParameters, why);
    let settle = |one: &CryptographicParameters| oaep::settled(one, kept, call.version);
    let parameters = match (said, &of_the_key[..]) {
        (Some(said), of_the_key) => {
            let said = settle(said)?;
            let mut theirs = of_the_key.iter().filter_map(|one| settle(one).ok());
            if !of_the_key.is_empty() && !theirs.any(|one| one == said) {
                return Err(bad(
                    "the Cryptographic Parameters are not among those of the key that wraps",
                ));
            }
            said
        }
        (None, [first, ..]) => settle(first)?,
        (None, []) => {
            return Err(bad(
                "nothing says how the key of RSA wraps: give Cryptographic Parameters",
            ));
        }
    };
    attributes::made_for(kept, &parameters)?;
    Ok(parameters)
}

/// Those of a key of AES that wraps private keys: *AESKeyWrapPadding*, which somebody says,
/// and nothing else.
fn wraps_in_pkcs8(
    said: Option<&CryptographicParameters>,
    kept: &[Given],
) -> Result<CryptographicParameters, Refusal> {
    key_block::wraps_bare(kept)?;
    let aes = CryptographicAlgorithm::Aes;
    if first!(kept, CryptographicAlgorithm) != Some(aes.into()) {
        return Err(unsupported("a private key is wrapped with a key of AES"));
    }
    let way = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::AESKeyWrapPadding);
    let is_it = |one: &CryptographicParameters| {
        *one == way || *one == way.clone().cryptographic_algorithm(aes)
    };
    let mut of_the_key = kept.iter().filter_map(|given| match given {
        Given::CryptographicParameters(one) => Some(one),
        _ => None,
    });
    let good = match said {
        Some(said) => is_it(said) && (of_the_key.clone().next().is_none() || of_the_key.any(is_it)),
        None => of_the_key.next().is_some_and(is_it),
    };
    if !good {
        let why = "a private key is wrapped with the Block Cipher Mode AESKeyWrapPadding: the \
                   Cryptographic Parameters say it, or the first of the key that wraps, and nothing \
                   else";
        return Err(refusal(ResultReason::BadCryptographicParameters, why));
    }
    attributes::made_for(kept, &way)?;
    Ok(way)
}

/// Those of a key that wraps in a key block, which has nothing to choose.
fn nothing_to_choose(
    said: Option<&CryptographicParameters>,
    kept: &[Given],
) -> Result<(), Refusal> {
    let is_it =
        |given: &Given| matches!(given, Given::CryptographicParameters(one) if Some(one) == said);
    match said.is_none() || kept.iter().any(is_it) {
        true => Ok(()),
        false => {
            let why = "the Cryptographic Parameters are not among those of the key that wraps";
            Err(refusal(ResultReason::BadCryptographicParameters, why))
        }
    }
}

/// The refusal of a key that wraps, with the reasons of the table of errors of the
/// operation. *Get* and *Export* have some for it, and none for its state; *Register* and
/// *Import* have none.
pub(super) fn of_the_table(operation: Enumerated<Operation>, mut refused: Refusal) -> Refusal {
    use ResultReason as R;
    let gives = matches!(operation.known(), Some(Operation::Get | Operation::Export));
    refused.reason = match (gives, refused.reason) {
        (true, R::ObjectNotFound) => R::WrappingObjectNotFound,
        (true, R::KeyValueNotPresent | R::ObjectDestroyed) => R::WrappingObjectDestroyed,
        (_, R::WrongKeyLifecycleState) => R::PermissionDenied,
        (false, R::IncompatibleCryptographicUsageMask) => R::PermissionDenied,
        (
            false,
            R::ObjectNotFound
            | R::KeyValueNotPresent
            | R::ObjectDestroyed
            | R::InvalidObjectType
            | R::EncodingOptionError
            | R::BadCryptographicParameters
            | R::CryptographicFailure,
        ) => R::InvalidField,
        (false, R::UnsupportedCryptographicParameters | R::OperationNotSupported) => {
            R::FeatureNotSupported
        }
        (_, reason) => reason,
    };
    refused
}

impl Core {
    /// Whether an object of the tenant is of one of these types and has these attributes, whoever
    /// has it. What the client may see is not asked, so no answer to it says whose it is.
    pub(super) fn is_there(
        &self,
        call: &Call<'_>,
        object_type: ObjectType,
        marks: &[&Given],
        left_in: Option<&[State]>,
        owner: Option<&str>,
    ) -> Result<bool, Refusal> {
        let conditions: Option<Vec<_>> = marks.iter().map(|one| attributes::by_mark(one)).collect();
        let search = Search {
            object_type: Some(object_type.into()),
            conditions: conditions.unwrap_or_default(),
            left_in: left_in.map(<[State]>::to_vec),
            limit: 1,
            ..Search::default()
        };
        let found = self.transact(|tx| tx.find_of_every_client(call.tenant, owner, &search, None));
        found.map(|found| !found.is_empty()).map_err(|error| {
            log::error!("request {}: the catalogue: {error}", call.correlation);
            catalogue_refusal("the catalogue is not available")
        })
    }

    /// The objects of the tenant of this type with a mark that few have, whoever has them. They are
    /// for the server to decide with: neither they nor whose they are go in an answer.
    pub(super) fn found_by(
        &self,
        call: &Call<'_>,
        object_type: ObjectType,
        mark: &Given,
    ) -> Result<Vec<Object>, Refusal> {
        let search = Search {
            object_type: Some(object_type.into()),
            conditions: attributes::by_mark(mark).into_iter().collect(),
            limit: MOST_TWINS,
            ..Search::default()
        };
        let found = self.transact(|tx| {
            let ids = tx.find_of_every_client(call.tenant, None, &search, None)?;
            let ids = ids.into_iter();
            let all = ids.map(|(_, id)| tx.object(call.tenant, &id));
            let all = all.collect::<Result<Vec<_>, _>>()?;
            Ok(all.into_iter().flatten().map(|it| it.object).collect())
        });
        found.map_err(|error| {
            log::error!("request {}: the catalogue: {error}", call.correlation);
            catalogue_refusal("the catalogue is not available")
        })
    }

    /// Who has the private key of a public one: they had to bring it, or it was made for them.
    pub(super) fn who_has_the_private_half(
        &self,
        call: &Call<'_>,
        mark: &Given,
    ) -> Result<Vec<String>, Refusal> {
        let found = self.found_by(call, ObjectType::PrivateKey, mark)?;
        // Some were not looked at, and one of them may be the one that matters.
        if found.len() >= MOST_TWINS as usize {
            return Err(denied("the private key of this one is in too many objects"));
        }
        let mut owners: Vec<_> = found.into_iter().map(|object| object.owner).collect();
        owners.sort();
        owners.dedup();
        Ok(owners)
    }

    /// Whether the private half of a public key is an object of the tenant: what the key wraps
    /// would be opened here. It is asked when a key is trusted and each time it wraps, because
    /// the private one may come later.
    pub(super) fn has_the_private_half(
        &self,
        call: &Call<'_>,
        kept: &[Given],
    ) -> Result<bool, Refusal> {
        match attributes::public_key_mark(kept) {
            Some(mark) => self.is_there(
                call,
                ObjectType::PrivateKey,
                &[mark],
                Some(&super::locate::ON_LINE),
                None,
            ),
            None => Ok(false),
        }
    }

    /// Refuses to open anything with a private key whose public half is trusted to take keys out
    /// of this server: it came later, and what was wrapped before would be opened here.
    pub(super) fn opens_what_left(&self, call: &Call<'_>, kept: &[Given]) -> Result<(), Refusal> {
        let trusted = key_block::trusted();
        let Some(mark) = attributes::public_key_mark(kept) else {
            return Ok(());
        };
        match self.is_there(call, ObjectType::PublicKey, &[mark, &trusted], None, None)? {
            false => Ok(()),
            true => Err(denied(
                "the public half of this key is trusted to wrap keys that leave this server, so \
                 nothing is opened with it here",
            )),
        }
    }

    fn wraps_so(&self, form: WrapForm, unwraps: bool) -> Result<(), Refusal> {
        let capabilities = self.gate.capabilities();
        let forms = match unwraps {
            true => &capabilities.unwraps,
            false => &capabilities.wraps,
        };
        match forms.contains(&form) {
            true => Ok(()),
            false => Err(not_here("the backend does not wrap or unwrap in this form")),
        }
    }

    /// An object with its key wrapped by the backend. Whether it may leave was asked
    /// before ([`retrievable`]).
    pub(super) fn wrapped(
        &self,
        call: &Call<'_>,
        (object, kept): (&Object, &[Given]),
        asked: &Asked,
        (format, compression): (
            Option<Enumerated<KeyFormatType>>,
            Option<Enumerated<KeyCompressionType>>,
        ),
    ) -> Result<ManagedObject, Refusal> {
        let asked = &asked.clone().of(object.object_type);
        // As the backend keeps it, whoever reaches the backend would sign with it.
        if self.is_an_authority(call.tenant, &object.id) {
            return Err(denied(
                "the key of an authority certifies, and does nothing else: it is not given",
            ));
        }
        let good = match (object.object_type.known(), asked.form) {
            (Some(ObjectType::SymmetricKey), _) => {
                format.is_none_or(|format| format == KeyFormatType::Raw)
            }
            (Some(ObjectType::PrivateKey), WrapForm::AsKept) => format.is_none(),
            // Not said, it would be the default of its algorithm, which is another.
            (Some(ObjectType::PrivateKey), WrapForm::Pkcs8) => {
                is_wrapped_in_pkcs8(first!(kept, CryptographicAlgorithm))?;
                format.is_some_and(|format| format == KeyFormatType::Pkcs8)
            }
            _ => {
                let why = "of what this server has, a symmetric key is wrapped; and a private one \
                           with Encrypt or as the backend keeps it";
                return Err(refusal(ResultReason::InvalidObjectType, why));
            }
        };
        if !good || compression.is_some() {
            let why = "a wrapped key is given in the one format it has: a symmetric one in Raw, and \
                       a private one, with Encrypt, in PKCS#8, which the request says";
            return Err(refusal(ResultReason::KeyFormatTypeNotSupported, why));
        }
        self.wraps_so(asked.form, false)?;
        let header = key_block::of(kept);
        match asked.form {
            WrapForm::KeyBlock if header.is_none() => {
                return Err(not_here(
                    "the key was not made with what a key block would say of it: its KeyUsage",
                ));
            }
            WrapForm::Rsa | WrapForm::Pkcs8 => key_block::may_be_bare(header.as_ref())?,
            // It would come back as a key for anything, and open what this one wrapped.
            WrapForm::AsKept if header.is_none() && key_block::is_trusted(kept) => {
                return Err(denied(
                    "a key that is trusted to wrap, and has no KeyUsage to say what it is for, is \
                     not given as the backend keeps it",
                ));
            }
            _ => {}
        }
        let narrower = match &header {
            Some(header) if asked.form == WrapForm::KeyBlock => {
                key_block::now_does(kept, header, is_over(object, kept).is_some())?
            }
            _ => None,
        };
        let header = header.map(|mut header| {
            header.mode_of_use = narrower.unwrap_or(header.mode_of_use);
            header
        });
        let (label, key) = key_of(object)?;
        let mut parameters = None;
        let with = match &asked.kek {
            None => WrapWith::AsKept,
            Some((id, said)) => {
                let bits = first!(kept, CryptographicLength).unwrap_or(0);
                let piece = Piece {
                    id,
                    what: Use::Wrap,
                    part: &Part::Whole,
                    bytes: usize::try_from(bits).unwrap_or(0).div_ceil(8),
                };
                let (with, _) = self.may_use(call, piece, |kek, kek_kept| {
                    is_one_that_wraps(kek, kek_kept, asked.form, Use::Wrap)?;
                    if asked.form == WrapForm::KeyBlock {
                        nothing_to_choose(said.as_ref(), kek_kept)?;
                        parameters.clone_from(said);
                        let (id, key) = key_of(kek)?;
                        return Ok(WrapWith::KeyBlock { id, key });
                    }
                    if asked.form == WrapForm::Pkcs8 {
                        parameters = Some(wraps_in_pkcs8(said.as_ref(), kek_kept)?);
                        let (id, key) = key_of(kek)?;
                        return Ok(WrapWith::Pkcs8 { id, key });
                    }
                    if self.has_the_private_half(call, kek_kept)? {
                        return Err(denied(HALF_IS_HERE));
                    }
                    let bits = first!(kek_kept, CryptographicLength).unwrap_or(0);
                    if bits < RSA_PROTECTS {
                        let why = format!("an RSA key wraps from {RSA_PROTECTS} bits");
                        return Err(unsupported(why));
                    }
                    let settled = settled(call, said.as_ref(), kek_kept)?;
                    parameters = Some(settled.clone());
                    let shell = kek.public.as_deref();
                    let public_key = shell.and_then(material::public_key_of).ok_or_else(|| {
                        catalogue_refusal("the catalogue does not have the form of this key")
                    })?;
                    Ok(WrapWith::Rsa {
                        public_key,
                        parameters: settled,
                    })
                })?;
                with
            }
        };

        let deadline = Instant::now() + self.settings.call_timeout;
        let asker = journal::Asked::of(call);
        let context = asker.context(deadline);
        let mut request = WrapKey::new(with);
        request.mode_of_use = narrower;
        let given = self.gate.call(deadline, |backend| {
            backend.wrap_key(&context, &label, &key, &request)
        });
        let given = given.map_err(|error| {
            self.heard(call.tenant, &object.id, &error);
            log::warn!(
                "request {}: the backend did not wrap the key of {}: {error}",
                call.correlation,
                object.id.0
            );
            backend_refusal(&error, false)
        });
        let given = given.and_then(|given| {
            // A block that says more than the key has gives whoever opens it a key for
            // something else.
            let more = match (&given.header, &header) {
                (Some(said), Some(has)) => !said.gives_no_more_than(has),
                (said, _) => asked.form == WrapForm::KeyBlock || said.is_some(),
            };
            if more && asked.form != WrapForm::AsKept {
                log::error!(
                    "request {}: the backend wrapped the key of {} and says more of it than it \
                     has: {:?}",
                    call.correlation,
                    object.id.0,
                    given.header
                );
                return Err(catalogue_refusal(
                    "the backend made what is not given: another key block than that of the key",
                ));
            }
            Ok(given)
        });
        // The key that wraps was used: with its line, or nothing is given.
        let given = match &asked.kek {
            Some((id, _)) => self.answer(call, id, given)?,
            None => given?,
        };
        let information = |(id, _): &(ObjectId, _)| KeyInformation {
            unique_identifier: Identifier::Id(id.0.clone()),
            cryptographic_parameters: parameters.clone(),
        };
        let data = KeyWrappingData {
            wrapping_method: asked.method,
            encryption_key_information: asked.kek.as_ref().map(information),
            mac_signature_key_information: None,
            mac_signature: None,
            iv_counter_nonce: None,
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        };
        let mut whole = material::wrapped(object.public.as_deref(), given.bytes, data)?;
        if let (WrapForm::Pkcs8, ManagedObject::PrivateKey(block)) = (asked.form, &mut whole) {
            block.key_format_type = KeyFormatType::Pkcs8.into();
        }
        material::unnamed_in(&mut whole, call.version);
        Ok(whole)
    }

    /// What a request says of the wrapped key it brings, checked as far as it can be
    /// before the backend opens it.
    pub(super) fn incoming(
        &self,
        call: &Call<'_>,
        registered: &mut Registered,
        object: &ManagedObject,
    ) -> Result<Option<Incoming>, Refusal> {
        let Some(bytes) = registered.brought.wrapped.take() else {
            return Ok(None);
        };
        let (spec, usage) = (registered.came_as.take(), registered.usage);
        let of_the_table = |refused| of_the_table(call.item.operation, refused);
        let data = object
            .key_block()
            .and_then(|it| it.key_wrapping_data.clone());
        let data = data.ok_or_else(|| {
            let why = "the key is wrapped, and no Key Wrapping Data says how";
            refusal(ResultReason::InvalidField, why)
        })?;
        let asked = read(
            call,
            data.wrapping_method,
            data.encryption_key_information,
            data.mac_signature_key_information.is_some() || data.mac_signature.is_some(),
            data.encoding_option,
        )
        .map_err(of_the_table)?
        .of(registered.brought.object_type.into());
        self.wraps_so(asked.form, true)?;
        let class = match (registered.brought.object_type, asked.form) {
            (ObjectType::SymmetricKey, _) => KeyClass::Symmetric,
            (ObjectType::PrivateKey, WrapForm::AsKept) => KeyClass::Private,
            (ObjectType::PrivateKey, WrapForm::Pkcs8) => {
                if registered.brought.format != Some(KeyFormatType::Pkcs8.into()) {
                    let why = "a private key that comes with Encrypt is in PKCS#8";
                    return Err(refusal(ResultReason::KeyFormatTypeNotSupported, why));
                }
                KeyClass::Private
            }
            _ => {
                return Err(not_here(
                    "a symmetric key comes wrapped, and a private one with Encrypt or as the \
                     backend keeps it",
                ));
            }
        };
        let wanted = &mut registered.wanted;
        if first!(wanted.given, Sensitive) == Some(false) {
            let why = "a key that comes wrapped is Sensitive: it does not leave in the clear";
            return Err(refusal(ResultReason::InvalidAttributeValue, why));
        }
        wanted.sensitive = true;
        let header = match asked.form {
            WrapForm::KeyBlock => {
                let block = KeyBlock::read(&bytes).ok_or_else(|| {
                    refusal(
                        ResultReason::InvalidField,
                        "the wrapped key is no key block",
                    )
                })?;
                key_block::agrees(&wanted.given, &block.header, &mut wanted.extractable)?;
                Some(block.header)
            }
            WrapForm::Rsa => {
                if spec.is_none() {
                    let why = "RSA wraps bytes alone: the Cryptographic Algorithm and the \
                               Cryptographic Length say what key they are";
                    return Err(refusal(ResultReason::InvalidField, why));
                }
                let header = self.header_asked(&wanted.given, &mut wanted.extractable)?;
                key_block::may_be_bare(header.as_ref())?;
                header
            }
            // What it is, its PKCS#8 says.
            WrapForm::Pkcs8 => {
                let header = self.header_asked(&wanted.given, &mut wanted.extractable)?;
                key_block::may_be_bare(header.as_ref())?;
                header
            }
            _ => None,
        };
        Ok(Some(Incoming {
            asked,
            bytes,
            class,
            spec,
            usage,
            header,
        }))
    }

    /// The header of a new key, if the client says one and the backend hears it.
    pub(super) fn header_asked(
        &self,
        given: &[Given],
        extractable: &mut bool,
    ) -> Result<Option<KeyBlockHeader>, Refusal> {
        // With a backend that hears it, the Key Role Type alone says it too. With another,
        // it is a parameter, and no more.
        let hears = self.gate.capabilities().headers;
        let role = key_block::by_the_role(given).filter(|_| hears);
        let given: Vec<Given> = given.iter().cloned().chain(role).collect();
        self.heard_header(key_block::asked(&given, extractable)?)
    }

    /// A header, if the backend hears it.
    pub(super) fn heard_header(
        &self,
        header: Option<KeyBlockHeader>,
    ) -> Result<Option<KeyBlockHeader>, Refusal> {
        if header.is_some() && !self.gate.capabilities().headers {
            return Err(not_here(
                "the backend keeps nothing of what a key block says of its key",
            ));
        }
        Ok(header)
    }

    /// Unwraps a key into the backend, through the journal, and keeps the object that
    /// `object` makes of it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn unwrap(
        &self,
        call: &Call<'_>,
        (id, label): (&ObjectId, Option<&ObjectId>),
        (registered, incoming): (&Registered, &Incoming),
        told: &[StateChange],
        object: impl Fn(Came) -> Result<Object, Refusal>,
        beside: impl Fn(&mut dyn Transaction) -> Result<(), StoreError>,
    ) -> Result<(), Refusal> {
        let of_the_table = |refused| of_the_table(call.item.operation, refused);
        let mut special: Option<State> = None;
        let with = match &incoming.asked.kek {
            None => UnwrapWith::AsKept,
            Some((kek, said)) => {
                let form = incoming.asked.form;
                let piece = Piece {
                    id: kek,
                    what: Use::Unwrap,
                    part: &Part::Whole,
                    bytes: incoming.bytes.len(),
                };
                let (with, state) = self.may_use(call, piece, |kek, kept| {
                    is_one_that_wraps(kek, kept, form, Use::Unwrap)?;
                    if form == WrapForm::KeyBlock {
                        nothing_to_choose(said.as_ref(), kept)?;
                        let (id, key) = key_of(kek)?;
                        return Ok(UnwrapWith::KeyBlock { id, key });
                    }
                    if form == WrapForm::Pkcs8 {
                        wraps_in_pkcs8(said.as_ref(), kept)?;
                        let (id, key) = key_of(kek)?;
                        return Ok(UnwrapWith::Pkcs8 { id, key });
                    }
                    self.opens_what_left(call, kept)?;
                    let parameters = settled(call, said.as_ref(), kept)?;
                    let (id, key) = key_of(kek)?;
                    Ok(UnwrapWith::Rsa {
                        id,
                        key,
                        parameters,
                    })
                })?;
                special = state;
                with
            }
        };
        let wanted = &registered.wanted;
        let of_the_backend = label.unwrap_or(id);
        let mut request = UnwrapKey::new(
            of_the_backend.clone(),
            incoming.class,
            told_use(incoming.usage),
            wanted.extractable,
            with,
            &incoming.bytes[..],
        );
        request.spec.clone_from(&incoming.spec);
        request.header.clone_from(&incoming.header);
        let unknown = KeySpec::new(incoming.class, None, 0);
        let spec = incoming.spec.as_ref().unwrap_or(&unknown);
        request.parameters = ways(&wanted.given, spec, call.version);

        let used = |refused: Option<&Refusal>| {
            let state = special.map(|state| format!(" ({state:?} key)"));
            outcome(refused) + &state.unwrap_or_default()
        };
        let asker = journal::Asked::of(call);
        // Why the key that came is not kept, in words for the client.
        let wrong: RefCell<Option<Refusal>> = RefCell::new(None);
        let made = self.journal_create(
            &asker,
            &Making {
                id,
                label,
                kind: JournalKind::Import,
                spec: None,
                told,
            },
            |backend, context| backend.unwrap_key(context, &request),
            |created| {
                let came = came(registered, incoming, &request.parameters, created);
                let kept = came.and_then(&object);
                let kept = kept.map_err(|refused| {
                    wrong.replace(Some(refused));
                    "it unwrapped another key than the request says"
                })?;
                Ok(vec![kept])
            },
            |tx| {
                beside(tx)?;
                match &incoming.asked.kek {
                    Some((kek, _)) => tx.audit(call.tenant, &[asker.line(kek, Some(used(None)))]),
                    None => Ok(()),
                }
            },
        );
        made.map_err(|refused| {
            let refused = of_the_table(wrong.take().unwrap_or(refused));
            if let Some((kek, _)) = &incoming.asked.kek {
                let said = used(Some(&refused));
                let line = self.answer_said(call, kek, said, None, Err::<(), _>(refused));
                return line.expect_err("the refusal it was given");
            }
            refused
        })
    }
}

/// Whether this server gives and takes private keys of this algorithm wrapped in PKCS#8. Those
/// of ML-KEM have two forms there, and no backend was asked which one it gives.
fn is_wrapped_in_pkcs8(
    algorithm: Option<Enumerated<CryptographicAlgorithm>>,
) -> Result<(), Refusal> {
    use CryptographicAlgorithm as A;
    match algorithm.and_then(Enumerated::known) {
        Some(A::Rsa | A::Ec | A::Ecdsa | A::Dsa | A::Ed25519) => Ok(()),
        _ => Err(unsupported(
            "of the private keys, those of RSA, DSA, a curve and Ed25519 are wrapped in PKCS#8",
        )),
    }
}

/// What the object has of a key that was unwrapped, if it is the key that the request
/// says.
fn came(
    registered: &Registered,
    incoming: &Incoming,
    parameters: &[CryptographicParameters],
    created: &Created,
) -> Result<Came, Refusal> {
    let wrong = |why: &str| refusal(ResultReason::InvalidAttributeValue, why);
    let backend = |why: &str| {
        log::error!("the backend unwrapped a key: {why}");
        catalogue_refusal("the backend made what is not kept")
    };
    let facts = &created.facts;
    let given = &registered.wanted.given;
    let algorithm = facts.spec.algorithm.map(material::of_a_key);
    let length = i32::try_from(facts.spec.length_bits).unwrap_or(0);
    if facts.spec.class != incoming.class {
        return Err(wrong("the wrapped key is not of the type of the object"));
    }
    let all = || registered.brought.said.iter().chain(given);
    for said in all() {
        let good = match said {
            Given::CryptographicAlgorithm(said) => Some(material::of_a_key(*said)) == algorithm,
            Given::CryptographicLength(said) => *said == length,
            Given::CryptographicDomainParameters(said) => {
                said.recommended_curve == facts.spec.curve
            }
            _ => true,
        };
        if !good {
            return Err(wrong(
                "the wrapped key has another algorithm, length or curve than the request says",
            ));
        }
    }
    match (&incoming.header, &facts.header) {
        (Some(asked), _) if !key_block::answers(facts, asked) => {
            return Err(backend(
                "it says another key block of it than the one it has",
            ));
        }
        (None, Some(header)) => {
            key_block::agrees(given, header, &mut { key_block::leaves(facts) })?
        }
        (None, None) => {
            // Of what is as the backend keeps it, nothing was compared before.
            let of_a_block = key_block::asked(given, &mut true)?;
            if of_a_block.is_some() {
                return Err(wrong("the wrapped key has nothing of a key block"));
            }
        }
        _ => {}
    }
    key_block::is_checked(given, facts)?;
    // What comes as the backend keeps it may have been a key that was not to leave, and
    // the object that said so is of another. So the word of the client is not enough.
    let says = facts
        .header
        .as_ref()
        .is_some_and(KeyBlockHeader::is_exportable);
    let kept = incoming.asked.form == WrapForm::AsKept;
    if kept && !says && first!(given, Extractable) == Some(true) {
        return Err(wrong(
            "a key that comes as its backend keeps it is Extractable only if its key block says \
             that it is exported",
        ));
    }

    let algorithm = algorithm.ok_or_else(|| backend("it does not say its algorithm"))?;
    if incoming.asked.form == WrapForm::Pkcs8 {
        is_wrapped_in_pkcs8(Some(algorithm))?;
    }
    let shell = material::shell_of_a_new_key(incoming.class, algorithm, length);
    let (shell, format) = shell.ok_or_else(|| backend("this server has no key like it"))?;
    let mut made = vec![
        Given::CryptographicAlgorithm(algorithm),
        Given::CryptographicLength(length),
        Given::KeyFormatType(format.into()),
    ];
    let curve = facts.spec.curve.and_then(Enumerated::known);
    made.extend(curve.map(material::on_curve));
    attributes::quantum_safe(given.iter().chain(&made))?;
    if incoming.class == KeyClass::Private {
        // Without it nobody would know that the other half of a public key is here.
        let mark = material::marked_by_its_facts(facts);
        made.push(mark.ok_or_else(|| backend("it does not say the public key of a private one"))?);
    }
    made.extend(facts.digests.iter().cloned().map(Given::Digest));
    made.extend(attributes::fixed(parameters, facts).map_err(backend)?);
    made.extend(key_block::of_the_facts(facts).map_err(backend)?);
    if let Some((kek, _)) = &incoming.asked.kek {
        // KMIP 2.1, section 6.1.43: "the server SHALL create a Link attribute of Link
        // Type Wrapping Key Link".
        let link = Link::new(LinkType::WrappingKeyLink, kek.0.as_str());
        let link = Given::Link(link);
        made.extend((!given.contains(&link)).then_some(link));
    }
    Ok(Came {
        key: created.key.clone(),
        class: incoming.class,
        format: Some(format.into()),
        shell,
        made,
        leaves: key_block::leaves(facts) && (says || !kept),
    })
}
