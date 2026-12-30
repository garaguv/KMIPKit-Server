//! *Create Split Key* and *Join Split Key* (KMIP 2.0, sections 6.1.10 and 6.1.26; 2.1, 6.1.10 and
//! 6.1.27; 3.0, 6.1.12 and 6.1.33): a key in parts, and the key that its parts make (decision 0121).
//!
//! **The key is nowhere until it is joined.** The backend makes each part as a key of its own, at
//! random, and what they make is their exclusive or. Neither a part nor the key is ever here.
//!
//! What it must not open:
//!
//! - **A part does nothing but to be joined**: it is of a type of its own, which no other use of a
//!   key takes (the module `crypt`), and it leaves and comes in a key block that says which part it is.
//! - **A part is of one set, for good**, and a set makes one key, for one thing. It is written with
//!   the hash of the part in what the tenant remembers ([`super::facts`]), and not in the object, so that a
//!   part that comes back, or that somebody brings with other bytes in the place of another, is
//!   seen. With another part a client that knows one would have a key that differs from the
//!   first in what it chose.
//! - **The key has no more than its parts**: what they say of its use, and who may have seen them.

use std::cell::{Cell, RefCell};

use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::operations::{
    CreateSplitKeyRequest, CreateSplitKeyResponse, JoinSplitKeyRequest, Payload, Raw,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicUsageMask as Mask, KeyFormatType, Mask as _, ObjectType, ResultReason,
    SplitKeyMethod,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{
    Call as Declared, Capabilities, CreateKey, Created, JoinKey, KeyBlockHeader, KeyClass,
    KeyFacts, KeyPart, KeySpec, MOST_PARTS, ObjectId,
};

use super::crypt::{Part as Piecewise, Piece, Use, key_of, usable};
use super::derive::hash_of_parts;
use super::journal::{self, Making};
use super::operations::{
    Body, activated, first, identifier, invalid, key_wanted, made_here, made_now, named, new_id,
    no_dates, no_masks, refusal, too_large, visible, wanted, ways,
};
use super::{Core, attributes, catalogue_refusal, key_block, material, outcome};
use crate::door::Call;
use crate::store::{JournalKind, Object, StoreError, Transaction};

/// What ends a transaction that only looked.
const LOOKED: &str = "it was only looked at";

fn field(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::InvalidField, why)
}

fn value(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::InvalidAttributeValue, why)
}

/// The reasons that the tables of errors of the two operations have.
fn of_the_table(mut refused: Refusal) -> Refusal {
    use ResultReason as R;
    refused.reason = match refused.reason {
        R::AttributeReadOnly | R::AttributeSingleValued | R::UnsupportedAttribute => {
            R::InvalidAttribute
        }
        R::WrongKeyLifecycleState => R::PermissionDenied,
        R::KeyValueNotPresent | R::ObjectDestroyed => R::ObjectNotFound,
        reason => reason,
    };
    refused
}

/// What this server says of a part, wherever it is said: which one, of how many and how.
pub(super) fn of_a_part(number: i32, parts: i32) -> [Given; 4] {
    [
        Given::KeyPartIdentifier(number),
        Given::SplitKeyMethod(SplitKeyMethod::Xor.into()),
        Given::SplitKeyParts(parts),
        Given::SplitKeyThreshold(parts),
    ]
}

pub(super) fn says_which_part(given: &Given) -> bool {
    matches!(
        given,
        Given::KeyPartIdentifier(_)
            | Given::SplitKeyMethod(_)
            | Given::SplitKeyParts(_)
            | Given::SplitKeyThreshold(_)
    )
}

/// Whether a key in parts may be so: by exclusive or, which needs all of them (KMIP 2.1, section 13.1:
/// *Split Key Parts*, "identical to Split Key Threshold").
pub(super) fn may_be(
    method: Enumerated<SplitKeyMethod>,
    (parts, threshold): (i32, i32),
    prime: bool,
) -> Result<(), Refusal> {
    if method != SplitKeyMethod::Xor {
        let why = "this server has the Split Key Method XOR: with the others the parts, or the key, \
                   would be in the clear in whoever computes them";
        return Err(refusal(ResultReason::FeatureNotSupported, why));
    }
    if prime {
        return Err(field("the Split Key Method XOR has no Prime Field Size"));
    }
    let good = usize::try_from(parts).is_ok_and(|parts| (2..=MOST_PARTS).contains(&parts));
    if !good {
        return Err(field(format!("a key has from 2 to {MOST_PARTS} parts")));
    }
    match parts == threshold {
        true => Ok(()),
        false => Err(field(
            "with the Split Key Method XOR all the parts are needed: the Split Key Threshold is the \
             Split Key Parts",
        )),
    }
}

/// Whether a part says that its key does all that its *Mode of Use* lets. A key block of one part
/// that said less would be of another key than the rest.
pub(super) fn says_all_of_it(given: &[Given], header: &KeyBlockHeader) -> Result<(), Refusal> {
    match key_block::now_does(given, header, false) {
        Ok(None) => Ok(()),
        _ => Err(value(
            "the Cryptographic Usage Mask of a part says all that its ModeOfUse does",
        )),
    }
}

/// Which bytes a part has, by what the backend says of it. `None`: it does not say it, and
/// nobody would know whether a part that comes is one that was here.
///
/// By a check value, which has a few bytes, it is that of its owner alone: another client may have a part with
/// the same one, by chance or because it looked for it.
///
/// # Errors
///
/// What the backend says is no fingerprint.
pub(super) fn which_part(facts: &KeyFacts, owner: &str) -> Result<Option<String>, &'static str> {
    if let Some(all) = facts.whole_fingerprint()? {
        return Ok(Some(hash_of_parts(&[b"part", b"fingerprint", all])));
    }
    let Some(check) = &facts.check_value else {
        return Ok(None);
    };
    let (method, length) = (format!("{:?}", check.method), facts.spec.length_bits);
    let (method, length) = (method.as_bytes(), length.to_be_bytes());
    let known = [b"part", method, &check.value, &length, owner.as_bytes()];
    Ok(Some(hash_of_parts(&known)))
}

/// What is remembered of a key that was joined, by its bytes, so that a copy of it is seen to be it.
fn of_the_key(facts: &KeyFacts) -> Result<Option<String>, &'static str> {
    let known = facts.whole_fingerprint()?;
    Ok(known.map(|all| hash_of_parts(&[b"joined", all])))
}

/// Which set these parts are, in their order.
fn which_set<'a>(parts: impl Iterator<Item = &'a str>) -> String {
    let parts = std::iter::once(&b"set"[..]).chain(parts.map(str::as_bytes));
    hash_of_parts(&parts.collect::<Vec<_>>())
}

fn not_of_one_set() -> Refusal {
    refusal(
        ResultReason::PermissionDenied,
        "one of these parts is of another set: a part is joined with the same ones always",
    )
}

/// Which of the two operations a backend lets: to join, it hears what a key block says. No part is
/// made that could not be joined.
pub(super) fn offered(capabilities: &Capabilities) -> (bool, bool) {
    let joins = capabilities.declares(Declared::JoinKey) && capabilities.headers;
    (joins && capabilities.declares(Declared::CreateKey), joins)
}

/// A part that may be joined now, as it was read.
struct Ready {
    id: ObjectId,
    key: KeyPart,
    number: i32,
    parts: i32,
    spec: KeySpec,
    usage: Mask,
    header: KeyBlockHeader,
    /// Its hash.
    which: String,
    extractable: bool,
    always_sensitive: bool,
    never_extractable: bool,
    /// Whether somebody brought it.
    came: bool,
}

impl Ready {
    fn of(object: &Object, kept: &[Given]) -> Result<Ready, Refusal> {
        let lacks = || catalogue_refusal("the catalogue does not say which part of a key this is");
        let is = |attribute: Option<bool>| attribute == Some(true);
        let (id, key) = key_of(object)?;
        let length = first!(kept, CryptographicLength).and_then(|bits| u32::try_from(bits).ok());
        Ok(Ready {
            id: object.id.clone(),
            key: KeyPart { id, key },
            number: first!(kept, KeyPartIdentifier).ok_or_else(lacks)?,
            parts: first!(kept, SplitKeyParts).ok_or_else(lacks)?,
            spec: KeySpec::new(
                KeyClass::Symmetric,
                first!(kept, CryptographicAlgorithm),
                length.ok_or_else(lacks)?,
            ),
            usage: first!(kept, CryptographicUsageMask).unwrap_or_default(),
            header: key_block::of(kept).ok_or_else(lacks)?,
            which: attributes::split_mark(kept).ok_or_else(lacks)?.to_owned(),
            extractable: first!(kept, Extractable) != Some(false),
            always_sensitive: is(first!(kept, AlwaysSensitive)),
            never_extractable: is(first!(kept, NeverExtractable)),
            came: kept.iter().any(key_block::says_how_it_came),
        })
    }

    /// What the key block of the key says, but for its *Exportability*.
    fn says(&self) -> (&KeySpec, Mask, &str, char, char) {
        let header = &self.header;
        (
            &self.spec,
            self.usage,
            &header.usage,
            header.mode_of_use,
            header.exportability,
        )
    }
}

/// The parts in their order, if they are all those of one key, each once.
fn all_of_one(mut parts: Vec<Ready>) -> Result<Vec<Ready>, Refusal> {
    parts.sort_by_key(|part| part.number);
    let count = i32::try_from(parts.len()).unwrap_or(0);
    let in_place = (1..)
        .zip(&parts)
        .all(|(place, part)| part.number == place && part.parts == count);
    if !in_place {
        return Err(field(
            "to join a key takes all its parts, each once, and nothing else",
        ));
    }
    if !parts.iter().all(|part| part.says() == parts[0].says()) {
        return Err(field(
            "the parts of a key have its algorithm, its length and its use, all the same",
        ));
    }
    let twice = |(at, part): (usize, &Ready)| parts[..at].iter().any(|it| it.which == part.which);
    if parts.iter().enumerate().any(twice) {
        return Err(field(
            "two of the parts are the same, and cancel each other",
        ));
    }
    Ok(parts)
}

/// The attributes of the key that these parts make: what the client says, which says nothing else
/// than they do, and the rest of what they do.
fn inherited(
    said: Vec<Given>,
    parts: &[Ready],
    header: &KeyBlockHeader,
) -> Result<Vec<Given>, Refusal> {
    let (one, leaves) = (&parts[0], parts.iter().all(|part| part.extractable));
    let length = i32::try_from(one.spec.length_bits).unwrap_or(0);
    let mut own = vec![
        Given::CryptographicLength(length),
        Given::CryptographicUsageMask(one.usage),
        Given::Extractable(leaves),
        Given::Sensitive(true),
    ];
    own.extend(one.spec.algorithm.map(Given::CryptographicAlgorithm));
    let blocks = key_block::said(header);
    for given in &said {
        let other = match given {
            // Which key it is to be: it is compared when the key is made.
            _ if key_block::is_of_the_check(given) => false,
            Given::Vendor(_) if key_block::is_ours(given) => !blocks.contains(given),
            Given::Vendor(_) => false,
            _ => own
                .iter()
                .any(|own| own.tag() == given.tag() && own != given),
        };
        if other {
            return Err(value(format!(
                "the attribute {} of a key is that of its parts",
                given.tag()
            )));
        }
    }
    own.extend(blocks);
    own.retain(|own| !said.contains(own));
    Ok(said.into_iter().chain(own).collect())
}

impl Core {
    /// *Create Split Key*.
    pub(super) fn create_split_key(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let made = self.create_parts(call);
        made.map_err(of_the_table)
    }

    fn parts_asked(&self, call: &Call<'_>) -> Result<Parts, Refusal> {
        let request =
            CreateSplitKeyRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        if request.object_type != ObjectType::SplitKey {
            let why = "Create Split Key makes the parts of a key, whose Object Type is Split Key";
            return Err(refusal(ResultReason::InvalidObjectType, why));
        }
        if request.unique_identifier.is_some() {
            let why =
                "a key that exists is not split here: whoever had it whole would have it still";
            return Err(refusal(ResultReason::FeatureNotSupported, why));
        }
        if request.protection_storage_masks.is_some() {
            return Err(no_masks());
        }
        let count = request.split_key_parts;
        let prime = request.prime_field_size.is_some();
        may_be(
            request.split_key_method,
            (count, request.split_key_threshold),
            prime,
        )?;
        // What the request says itself may be among the attributes too.
        let own = of_a_part(0, count);
        let mut said = request.attributes;
        for given in said.iter().filter(|given| says_which_part(given)) {
            if matches!(given, Given::KeyPartIdentifier(_)) || !own.contains(given) {
                let why = format!("the attribute {} is not what the request says", given.tag());
                return Err(value(why));
            }
        }
        said.retain(|given| !says_which_part(given));
        let mut wanted = wanted(&said, &self.settings)?;
        let (algorithm, bits, usage) = key_wanted(&wanted.given)?;
        attributes::quantum_safe(&wanted.given)?;
        made_here(&mut wanted)?;
        key_block::is_not_checked(&wanted.given)?;
        if wanted.dated && self.keeps_state() {
            return Err(no_dates());
        }
        if first!(wanted.given, Name).is_some() {
            let why =
                "a Name is of one object, and this makes several: give each part its own then";
            return Err(refusal(ResultReason::NonUniqueNameAttribute, why));
        }
        if first!(wanted.given, Sensitive) == Some(false) {
            return Err(value(
                "a part of a key never leaves in the clear: it is Sensitive",
            ));
        }
        wanted.sensitive = true;
        // What it is for goes in the key block of each part, so somebody says it.
        // By its *Key Role Type* before its mask, as a *Create* has it.
        let is_said = key_block::usage_said(&wanted.given).is_some()
            || key_block::by_the_role(&wanted.given).is_some();
        let own = (!is_said).then(|| key_block::usage_for(usage, algorithm));
        let own = own.transpose()?.map(key_block::usage_is);
        let given: Vec<Given> = wanted.given.iter().cloned().chain(own).collect();
        let header = self.header_asked(&given, &mut wanted.extractable)?;
        let header = header.ok_or_else(|| catalogue_refusal("the server failed"))?;
        says_all_of_it(&given, &header)?;

        let spec = KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits);
        let capabilities = self.gate.capabilities();
        if ![Declared::JoinKey, Declared::CreateKey]
            .iter()
            .all(|call| capabilities.declares_for(*call, &spec))
        {
            let why =
                "the backend does not make the parts of a key like this, or does not join them";
            return Err(refusal(
                ResultReason::UnsupportedCryptographicParameters,
                why,
            ));
        }
        let ids = (0..count)
            .map(|_| new_id())
            .collect::<Result<Vec<_>, _>>()?;
        let response = CreateSplitKeyResponse {
            unique_identifiers: ids.iter().map(|id| Identifier::Id(id.0.clone())).collect(),
            raw_ttlv: Raw::default(),
            raw_json: Raw::default(),
            raw_xml: Raw::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        let payload = response.encode(call.version);
        let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
        // Asked before anything changes (decision 0013, point 8).
        match call.fits(&payload) {
            true => Ok(Parts {
                count,
                wanted,
                spec,
                header,
                ids,
                payload,
            }),
            false => Err(too_large()),
        }
    }

    fn create_parts(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let asked = match self.parts_asked(call) {
            Ok(asked) => asked,
            Err(refused) => return self.refuse(call, of_the_table(refused)),
        };
        let requests: Vec<CreateKey> = (1..)
            .zip(&asked.ids)
            .map(|(number, id)| {
                // It has no use, and leaves in its key block.
                let (spec, leaves) = (asked.spec.clone(), asked.wanted.extractable);
                let mut request = CreateKey::new(id.clone(), spec, Mask::default(), leaves);
                let mut header = asked.header.clone();
                header.version_number = format!("c{number}");
                request.header = Some(header);
                request
            })
            .collect();
        let told = activated(asked.wanted.active);
        let making: Vec<Making<'_>> = asked
            .ids
            .iter()
            .map(|id| Making {
                id,
                label: None,
                kind: JournalKind::Create,
                spec: None,
                told,
            })
            .collect();
        // Which part each one is, once they are made.
        let which: RefCell<Vec<String>> = RefCell::default();
        let alike = Cell::new(false);
        let made = self.journal_create_all(
            &journal::Asked::of(call),
            &making,
            |at, backend, context| backend.create_key(context, &requests[at]),
            |created| {
                let mut objects = Vec::new();
                for (request, created) in requests.iter().zip(created) {
                    let number = which.borrow().len() + 1;
                    let known = which_part(&created.facts, call.client)?.ok_or(
                        "it does not say which key each part is, by a fingerprint or a check value",
                    )?;
                    if which.borrow().contains(&known) {
                        return Err("two of the parts that it made cannot be told from each other");
                    }
                    let object = self.part_made(call, &asked, (number, request), created, &known);
                    objects.push(object?);
                    which.borrow_mut().push(known);
                }
                Ok(objects)
            },
            |tx| {
                let which = which.borrow();
                let set = which_set(which.iter().map(String::as_str));
                let mut parts = which.iter();
                let tied = parts.try_for_each(|part| tx.made_for(call.tenant, part, &set));
                alike.set(tied == Err(StoreError::OtherUse));
                tied
            },
        );
        made.map_err(|refused| match alike.get() {
            true => catalogue_refusal(
                "the backend made a part that has the check value of another of this client, and nobody \
                 could tell one from the other: ask again",
            ),
            false => refused,
        })?;
        // "The ID Placeholder value SHALL be set to the Unique Identifier of the split whose Key
        // Part Identifier is 1."
        *call.placeholder = asked.ids.into_iter().next().map(|id| id.0);
        Ok(asked.payload)
    }

    /// The object of a part that the backend made.
    fn part_made(
        &self,
        call: &Call<'_>,
        asked: &Parts,
        (number, request): (usize, &CreateKey),
        created: &Created,
        which: &str,
    ) -> Result<Object, &'static str> {
        let facts = &created.facts;
        if facts.spec != asked.spec {
            return Err("it made a part of another key than the one asked for");
        }
        let number = i32::try_from(number).unwrap_or(0);
        let length = i32::try_from(facts.spec.length_bits).unwrap_or(0);
        let mut made = vec![
            Given::CryptographicLength(length),
            // KMIP 2.1, section 4.26: the default of a split key.
            Given::KeyFormatType(KeyFormatType::Raw.into()),
            attributes::of_a_split_key(which),
        ];
        made.extend(facts.spec.algorithm.map(Given::CryptographicAlgorithm));
        made.extend(of_a_part(number, asked.count));
        made.extend(made_now(attributes::now()));
        made.extend(key_block::made(request.header.as_ref(), facts)?);
        let algorithm = facts
            .spec
            .algorithm
            .ok_or("it does not say the algorithm of a part")?;
        let shell = material::shell_of_a_part((number, asked.count), algorithm, length);
        let body = Body {
            object_type: ObjectType::SplitKey,
            key: Some(created.key.clone()),
            class: Some(KeyClass::Symmetric),
            format: None,
            shell: Some(shell.ok_or("the part of a key cannot be written")?),
        };
        let leaves = key_block::leaves(facts);
        let now = attributes::now();
        Ok(self.new_object(call, &request.id, now, &asked.wanted, leaves, made, body))
    }

    /// *Join Split Key*.
    pub(super) fn join_split_key(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = JoinSplitKeyRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                if request.object_type != ObjectType::SymmetricKey {
                    let why = "the parts of this server make a Symmetric Key";
                    return Err(refusal(ResultReason::InvalidObjectType, why));
                }
                if request.secret_data_type.is_some() {
                    return Err(field("a Symmetric Key has no Secret Data Type"));
                }
                if request.protection_storage_masks.is_some() {
                    return Err(no_masks());
                }
                if !(2..=MOST_PARTS).contains(&request.unique_identifiers.len()) {
                    return Err(field(format!("a key has from 2 to {MOST_PARTS} parts")));
                }
                let ids = request.unique_identifiers.into_iter();
                let ids = ids.map(|id| named(call, Some(id)));
                let ids = ids.collect::<Result<Vec<_>, _>>()?;
                Ok((ids, request.attributes.unwrap_or_default()))
            });
        let (ids, said) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, of_the_table(refused)),
        };
        self.join(call, &ids, said).map_err(of_the_table)
    }

    fn join(
        &self,
        call: &mut Call<'_>,
        ids: &[ObjectId],
        said: Vec<Given>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let mut parts = Vec::new();
        for id in ids {
            let piece = Piece {
                id,
                what: Use::Join,
                part: &Piecewise::Whole,
                bytes: 0,
            };
            // Each is looked at as any key that is used: whose it is, its state and its dates.
            let (part, _) = self.may_use(call, piece, Ready::of)?;
            parts.push(part);
        }
        let ready = all_of_one(parts).and_then(|parts| {
            let mut header = parts[0].header.clone();
            header.version_number = "00".to_owned();
            header.optional.clear();
            let given = inherited(said, &parts, &header)?;
            let mut wanted = wanted(&given, &self.settings)?;
            attributes::quantum_safe(&wanted.given)?;
            made_here(&mut wanted)?;
            key_block::is_whole_check(&wanted.given)?;
            if wanted.dated && self.keeps_state() {
                return Err(no_dates());
            }
            if !(self.gate.capabilities()).declares_for(Declared::JoinKey, &parts[0].spec) {
                let why = "the backend does not join the parts of a key like this";
                return Err(refusal(
                    ResultReason::UnsupportedCryptographicParameters,
                    why,
                ));
            }
            self.names_free(call, &wanted.given)?;
            let id = new_id()?;
            let payload = vec![identifier(&id, call.version)?];
            // Asked before anything changes (decision 0013, point 8).
            match call.fits(&payload) {
                true => Ok((parts, header, wanted, id, payload)),
                false => Err(too_large()),
            }
        });
        let (parts, header, wanted, id, payload) = match ready {
            Ok(ready) => ready,
            Err(refused) => return self.answer(call, &ids[0], Err(refused)),
        };

        let one = &parts[0];
        let set = which_set(parts.iter().map(|part| part.which.as_str()));
        let leaves = wanted.extractable;
        let what = format!(
            "{:08x} {}{} {}",
            one.usage.bits(),
            header.usage,
            header.mode_of_use,
            if leaves { "leaves" } else { "stays" }
        );
        let asker = journal::Asked::of(call);
        // Why it may not be done, in words for the client.
        let why: RefCell<Option<Refusal>> = RefCell::default();
        let may = |tx: &mut dyn Transaction| -> Result<(), StoreError> {
            let no = |refused: Refusal| {
                let said = refused.message.clone();
                why.replace(Some(refused));
                StoreError::Invalid(said)
            };
            let mut compromised = tx.key_fact(call.tenant, &set)?.revoked;
            for part in &parts {
                // Read again, with what is written: somebody may have revoked it meanwhile.
                let stored = tx.object(call.tenant, &part.id)?;
                let object = visible(call, stored.as_ref()).map_err(no)?;
                usable(call, object, Use::Join).map_err(no)?;
                compromised |= tx.key_fact(call.tenant, &part.which)?.revoked;
            }
            if compromised {
                let why = "one of these parts, or the key that they make, was compromised";
                return Err(no(refusal(ResultReason::PermissionDenied, why)));
            }
            for part in &parts {
                let same = tx.made_for(call.tenant, &part.which, &set);
                same.map_err(|error| match error {
                    StoreError::OtherUse => no(not_of_one_set()),
                    error => error,
                })?;
            }
            let same = tx.made_for(call.tenant, &set, &what);
            same.map_err(|error| match error {
                StoreError::OtherUse => no(refusal(
                    ResultReason::PermissionDenied,
                    "these parts made a key already that is Extractable and this one is not, or the \
                     other way round",
                )),
                error => error,
            })
        };
        // Looked at before the backend makes anything, with nothing left written: parts that are not joined
        // in the end are of no set for it. It is asked again when the key is written.
        let looked = self.change(|tx| match may(tx) {
            Ok(()) => Err(StoreError::Invalid(LOOKED.to_owned())),
            Err(error) => Err::<(), _>(error),
        });
        if let Some(refused) = why.take() {
            return self.answer(call, &ids[0], Err(refused));
        }
        match looked {
            Err(StoreError::Invalid(said)) if said == LOOKED => {}
            looked => {
                log::error!("request {}: the catalogue: {looked:?}", call.correlation);
                let refused = catalogue_refusal("the catalogue is not available");
                return self.answer(call, &ids[0], Err(refused));
            }
        }

        let mut new = CreateKey::new(
            id.clone(),
            one.spec.clone(),
            super::operations::told_use(one.usage),
            leaves,
        );
        new.parameters = ways(&wanted.given, &one.spec, call.version);
        new.header = Some(header);
        let request = JoinKey::new(new, parts.iter().map(|part| part.key.clone()).collect());
        let now = attributes::now();
        let copy: RefCell<Option<String>> = RefCell::default();
        let made = self.journal_create(
            &asker,
            &Making {
                id: &id,
                label: None,
                kind: JournalKind::Create,
                spec: None,
                told: activated(wanted.active),
            },
            |backend, context| backend.join_key(context, &request),
            |created| {
                // Before anything is written: parts of other keys are tied to nothing.
                if let Err(refused) = key_block::is_checked(&wanted.given, &created.facts) {
                    why.replace(Some(refused));
                    return Err("it is another key than the check value of the client says");
                }
                copy.replace(of_the_key(&created.facts)?);
                let object = self.joined(call, (&id, now), &wanted, &request, created)?;
                Ok(vec![of_its_parts(object, &parts, &set)?])
            },
            |tx| {
                may(tx)?;
                if let Some(copy) = &*copy.borrow() {
                    // It has one use, and it is known by its parts.
                    let same = tx.made_for(call.tenant, copy, &set);
                    same.map_err(|error| match error {
                        StoreError::OtherUse => {
                            let said = "the key that these parts make was joined of other parts \
                                        before: a key is of the same parts always";
                            why.replace(Some(refusal(ResultReason::PermissionDenied, said)));
                            StoreError::Invalid(said.to_owned())
                        }
                        error => error,
                    })?;
                }
                let line = |part: &Ready| asker.line(&part.id, Some(outcome(None)));
                tx.audit(call.tenant, &parts.iter().map(line).collect::<Vec<_>>())
            },
        );
        if let Err(refused) = made {
            let refused = why.take().unwrap_or(refused);
            return self.answer(call, &ids[0], Err(refused));
        }
        *call.placeholder = Some(id.0);
        Ok(payload)
    }

    /// The mark of the parts of which a key that comes was joined here before, if it was: what becomes
    /// of the copy is of the key.
    pub(super) fn parts_of(
        &self,
        tenant: &str,
        facts: &KeyFacts,
    ) -> Result<Option<Given>, &'static str> {
        let Some(copy) = of_the_key(facts)? else {
            return Ok(None);
        };
        let known = self.transact(|tx| tx.key_fact(tenant, &copy));
        let known = known.map_err(|_| "the catalogue does not say whether it was joined here")?;
        Ok(known.made_for.as_deref().map(attributes::of_a_split_key))
    }

    /// The object of a key that was joined, as that of any key that is made.
    fn joined(
        &self,
        call: &Call<'_>,
        (id, now): (&ObjectId, i64),
        wanted: &super::operations::Wanted,
        request: &JoinKey,
        created: &Created,
    ) -> Result<Object, &'static str> {
        let facts = &created.facts;
        if facts.spec != request.new.spec {
            return Err("it joined another key than the one asked for");
        }
        let algorithm = facts
            .spec
            .algorithm
            .ok_or("it does not say its algorithm")?;
        let length = i32::try_from(facts.spec.length_bits).unwrap_or(0);
        let mut made = vec![
            Given::CryptographicAlgorithm(algorithm),
            Given::CryptographicLength(length),
            Given::KeyFormatType(KeyFormatType::Raw.into()),
        ];
        made.extend(made_now(now));
        made.extend(facts.digests.iter().cloned().map(Given::Digest));
        made.extend(attributes::fixed(&request.new.parameters, facts)?);
        made.extend(key_block::made(request.new.header.as_ref(), facts)?);
        let shell = material::shell_of_a_new_key(KeyClass::Symmetric, algorithm, length);
        let body = Body {
            object_type: ObjectType::SymmetricKey,
            key: Some(created.key.clone()),
            class: Some(KeyClass::Symmetric),
            format: None,
            shell: shell.map(|(shell, _)| shell),
        };
        let leaves = key_block::leaves(facts);
        Ok(self.new_object(call, id, now, wanted, leaves, made, body))
    }
}

/// What a client asks of the parts of a key.
struct Parts {
    count: i32,
    wanted: super::operations::Wanted,
    spec: KeySpec,
    /// What the key block of the key says, but for its version.
    header: KeyBlockHeader,
    ids: Vec<ObjectId>,
    payload: Vec<Ttlv>,
}

/// What a key has from its parts: whoever may have seen all of them may have it.
fn of_its_parts(mut object: Object, parts: &[Ready], set: &str) -> Result<Object, &'static str> {
    let all = |is: fn(&Ready) -> bool| parts.iter().all(is);
    let mut own = vec![
        attributes::of_a_split_key(set),
        Given::AlwaysSensitive(all(|part| part.always_sensitive && !part.came)),
    ];
    let stays = attributes::read_all(&object).map_err(|_| "its attributes cannot be read")?;
    let stays = first!(stays, Extractable) == Some(false);
    own.push(Given::NeverExtractable(
        stays && all(|part| part.never_extractable && !part.came),
    ));
    if parts.iter().any(|part| part.came) {
        own.push(key_block::came_as("Wrapped"));
    }
    for given in &own {
        attributes::set(&mut object.attributes, given)
            .map_err(|_| "its attributes cannot be kept")?;
    }
    // KMIP 3.0, section 4.35.8: it has one for each part, and KMIP 2.x has no such link.
    for part in parts {
        let link = Given::JoinedSplitKeyPartsLink(Identifier::Reference(part.id.0.clone()));
        let row = attributes::kept(&link).map_err(|_| "a link to its parts cannot be kept")?;
        object.attributes.push(row);
    }
    Ok(object)
}
