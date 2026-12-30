//! The keys the backend had before this server, taken into the catalogue
//! (`docs/adopt.md`, decision 0067).
//!
//! [`Core::adopt`] goes through the keys of the backend, one at a time. Of
//! each that no object has it makes the object, in one transaction with its
//! line of the audit trail. Nothing changes in the backend, so there is no row
//! in the journal: a key was adopted or it was not, and whoever runs it again
//! goes on where it was cut.

use std::collections::HashSet;

use kmipkit::protocol::attributes::{
    Attribute as Given, CryptographicParameters, Link, Name, UsageLimits,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    CryptographicUsageMask, Enumeration, HashingAlgorithm, KeyFormatType, LinkType, Mask,
    ObjectClass, ObjectType, PaddingMethod, ProtectionStorageMask, State, Tag,
};
use kmipkit_plugin::{Call as Declared, Found, KeyClass, KeyFacts, KeyRef, ObjectId, Sign, ToSign};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Verifier;

use super::compare::{Whose, asked_as, catalogue, its_identifier};
use super::import::chosen;
use super::journal::own_request;
use super::material::ml_kem::Set;
use super::operations::{first, new_id, room};
use super::{Core, attributes, key_block, material, outcome};
use crate::store::{Attribute, AuditLine, Object, StoreError, Transaction};

/// What whoever runs the server asks for.
#[derive(Debug, Clone)]
pub struct Adoption {
    /// The client the objects are of from then on, and its tenant. The caller
    /// knows that it is one: nobody but it sees them.
    pub owner: String,
    /// The tenant of that client.
    pub tenant: String,
    /// The state of the keys, *Pre-Active*, *Active* or *Deactivated*, for a
    /// backend that keeps none. One that does says it of each key.
    pub state: Option<State>,
    /// The keys to take, by their name in the backend or by their label.
    /// None: every key that no object has.
    pub chosen: Vec<String>,
    /// Whether it is done. If not, it is only said.
    pub apply: bool,
}

/// What was done, or would be, counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Adopted {
    /// The keys of the backend.
    pub listed: u64,
    /// Those an object had already.
    pub known: u64,
    /// Those that were adopted, or would be.
    pub adopted: u64,
    /// Those that were not, each with its line, and the names that are of no
    /// key.
    pub left_out: u64,
}

/// A key as people know it: what the backend and the label call it. What the
/// backend wrote is quoted, with its control characters escaped.
fn called(found: &Found) -> String {
    let name = found.facts.backend_id.as_ref();
    match (name, &found.id) {
        (Some(name), Some(label)) => format!("the key {name:?} with the label {:?}", label.0),
        (Some(name), None) => format!("the key {name:?}, with no label"),
        (None, Some(label)) => format!("the key with the label {:?}", label.0),
        (None, None) => "a key with no name and no label".to_owned(),
    }
}

/// Whether a label is one a KMIPKit-Server writes, the identifier of an object
/// ([`new_id`]): its catalogue was lost, or it was another server.
fn is_of_a_server(label: &str) -> bool {
    label.len() == 36
        && label.char_indices().all(|(place, c)| match place {
            8 | 13 | 18 | 23 => c == '-',
            14 => c == '4',
            19 => matches!(c, '8' | '9' | 'a' | 'b'),
            _ => matches!(c, '0'..='9' | 'a'..='f'),
        })
}

/// What a public key is for, when its private key is for this.
fn counterpart(private: CryptographicUsageMask) -> CryptographicUsageMask {
    type Usage = CryptographicUsageMask;
    let pairs = [
        (Usage::SIGN, Usage::VERIFY),
        (Usage::DECRYPT, Usage::ENCRYPT),
        (Usage::UNWRAP_KEY, Usage::WRAP_KEY),
        (Usage::KEY_AGREEMENT, Usage::KEY_AGREEMENT),
    ];
    let its = pairs
        .into_iter()
        .filter(|(mine, _)| private.contains(*mine));
    its.fold(Usage::empty(), |mask, (_, its)| mask | its)
}

/// What the backend knows of a key, as an object says it.
struct Known {
    object_type: ObjectType,
    state: State,
    format: Option<Enumerated<KeyFormatType>>,
    shell: Vec<u8>,
    /// Its attributes but its names and its links.
    rows: Vec<Attribute>,
    names: Vec<Name>,
    extractable: bool,
    sensitive: bool,
    /// What only the backend can say: that it never was otherwise, and that
    /// nobody was given it.
    never_left: bool,
    always_sensitive: bool,
    fresh: bool,
    /// The attributes the backend has and the object will not.
    not_taken: Vec<String>,
}

/// The attributes that say when and how much a key may be used. An object
/// without one of them would allow more than the backend was told.
fn restrains(tag: Option<Tag>) -> bool {
    matches!(
        tag,
        Some(
            Tag::ActivationDate
                | Tag::CryptographicUsageMask
                | Tag::DeactivationDate
                | Tag::ProcessStartDate
                | Tag::ProtectStopDate
                | Tag::UsageLimits
        )
    )
}

/// One attribute the backend keeps, as this server would. `None`: this server
/// does not keep it, or its value cannot be kept and restrains nothing.
fn taken(given: &Given) -> Result<Option<Attribute>, String> {
    let tag = given.tag().known();
    let row = match given {
        // The server alone sets these, when a *Revoke* or a *Deactivate*
        // asks it. The backend
        // had one.
        Given::CompromiseDate(_)
        | Given::CompromiseOccurrenceDate(_)
        | Given::DeactivationReason(_)
        | Given::RevocationReason(_) => attributes::kept(given),
        // What is left of them, which a new object has whole.
        Given::UsageLimits(UsageLimits {
            total,
            count: Some(left),
            ..
        }) if (0..=*total).contains(left) => {
            attributes::given(std::slice::from_ref(given)).and_then(|_| attributes::kept(given))
        }
        _ => attributes::given(std::slice::from_ref(given))
            .and_then(|heard| attributes::kept(heard.first().unwrap_or(given))),
    };
    match row {
        Ok(row) => Ok(Some(row)),
        Err(refused) if restrains(tag) => Err(format!(
            "what the backend says of its use cannot be kept: {}",
            refused.message
        )),
        Err(_) => Ok(None),
    }
}

impl Known {
    /// Reads what the backend says. The error is why the key is left out.
    fn read(core: &Core, facts: &KeyFacts, state: Option<State>) -> Result<Known, String> {
        let spec = &facts.spec;
        let object_type = match spec.class {
            KeyClass::Symmetric => ObjectType::SymmetricKey,
            KeyClass::Private => ObjectType::PrivateKey,
            class => {
                return Err(format!(
                    "it is {class:?}, and the backend does not say of which type, which every \
                     answer about it has to"
                ));
            }
        };
        if first!(facts.kept, ObjectClass).is_some_and(|class| class != ObjectClass::User) {
            return Err("it is a key of the backend itself: its Object Class is not User".into());
        }
        let part = facts.header.as_ref().and_then(|header| header.part());
        if let Some(part) = part {
            return Err(format!(
                "it is the part {part} of a key, and the backend does not say of how many"
            ));
        }
        let algorithm = spec.algorithm.map(material::of_a_key);
        let algorithm = algorithm.ok_or("the backend does not say its algorithm")?;
        let length = i32::try_from(spec.length_bits).unwrap_or(0);
        if length <= 0 {
            return Err("the backend does not say its length".to_owned());
        }
        let state = match state {
            Some(state) => state,
            None => first!(facts.kept, State)
                .and_then(Enumerated::known)
                .filter(|state| !matches!(state, State::Destroyed | State::DestroyedCompromised))
                .ok_or("the backend does not say its state")?,
        };
        let (shell, format) = material::shell_of_a_new_key(spec.class, algorithm, length)
            .ok_or_else(|| format!("this server has no private keys of {algorithm}"))?;

        let sensitive = first!(facts.kept, Sensitive).unwrap_or(false);
        let mut known = Known {
            object_type,
            state,
            format: (spec.class == KeyClass::Private).then(|| format.into()),
            shell,
            rows: Vec::new(),
            names: Vec::new(),
            extractable: key_block::leaves(facts),
            sensitive,
            never_left: !key_block::leaves(facts)
                && first!(facts.kept, NeverExtractable) == Some(true),
            always_sensitive: sensitive && first!(facts.kept, AlwaysSensitive) == Some(true),
            fresh: first!(facts.kept, Fresh) == Some(true),
            not_taken: Vec::new(),
        };
        let mut made = vec![
            Given::CryptographicAlgorithm(algorithm),
            Given::CryptographicLength(length),
            Given::KeyFormatType(format.into()),
        ];
        let curve = spec.curve.and_then(Enumerated::known);
        made.extend(curve.map(material::on_curve));
        made.extend(facts.digests.iter().cloned().map(Given::Digest));
        made.extend(material::marked_by_its_facts(facts));
        made.extend(attributes::fixed(&[], facts)?);
        made.extend(key_block::of_the_facts(facts)?);
        let rows = made.iter().map(attributes::kept);
        known.rows = rows
            .collect::<Result<_, _>>()
            .map_err(|refused| refused.message)?;
        for given in &facts.kept {
            let tag = given.tag().known();
            match given {
                Given::Name(name) => known.names.push(name.clone()),
                // Their objects are of the backend, and may not be here.
                link if link.as_link().is_some() => known.does_not_take(given),
                Given::GroupLink(_) => known.does_not_take(given),
                Given::QuantumSafe(true)
                    if attributes::quantum_safe(made.iter().chain([given])).is_err() =>
                {
                    known.does_not_take(given);
                }
                _ => match tag {
                    // Read above, or of this server and not of the other.
                    Some(
                        Tag::AlwaysSensitive
                        | Tag::CryptographicAlgorithm
                        | Tag::CryptographicDomainParameters
                        | Tag::CryptographicLength
                        | Tag::Digest
                        | Tag::Extractable
                        | Tag::Fresh
                        | Tag::InitialDate
                        | Tag::KeyFormatType
                        | Tag::KeyValuePresent
                        | Tag::LastChangeDate
                        | Tag::LeaseTime
                        | Tag::NeverExtractable
                        | Tag::ObjectClass
                        | Tag::ObjectType
                        | Tag::ProtectionStorageMask
                        | Tag::Sensitive
                        | Tag::ShortUniqueIdentifier
                        | Tag::State
                        | Tag::UniqueIdentifier,
                    ) => {}
                    _ => match taken(given)? {
                        Some(row) if known.rows.contains(&row) => {}
                        Some(row) => {
                            let one = tag.is_some_and(|tag| attributes::single(tag).is_some());
                            if one && known.rows.iter().any(|had| had.name == row.name) {
                                return Err(format!("the backend says its {} twice", row.name));
                            }
                            known.rows.push(row);
                        }
                        None => known.does_not_take(given),
                    },
                },
            }
        }
        room(&known.rows, &core.settings).map_err(|refused| refused.message)?;
        Ok(known)
    }

    fn does_not_take(&mut self, given: &Given) {
        let name = match given {
            Given::Vendor(vendor) => format!("{:?}", vendor.attribute_name),
            link if link.as_link().is_some() => Tag::Link.name().to_owned(),
            other => {
                let tag = other.tag().known();
                tag.map_or("attribute with no name", Enumeration::name)
                    .to_owned()
            }
        };
        if !self.not_taken.contains(&name) {
            self.not_taken.push(name);
        }
    }

    /// The object, with this identifier, these names and this link.
    fn object(
        &self,
        core: &Core,
        id: &ObjectId,
        owner: &str,
        key: Option<(&KeyRef, KeyClass, Option<&ObjectId>)>,
        more: &[Given],
    ) -> Result<Object, StoreError> {
        let born = attributes::born(&attributes::Born {
            id,
            // "The date and time when the Managed Object was first created or
            // registered at the server" (KMIP 2.1, section 4.25): at this one.
            now: attributes::now(),
            extractable: self.extractable,
            sensitive: self.sensitive,
            fresh: self.fresh,
            lease: core.settings.lease_time,
            protection: match key {
                Some(_) => core.gate.capabilities().protection,
                None => ProtectionStorageMask::SOFTWARE,
            },
        });
        // Sections 4.3 and 4.33: true "if the attribute has always been". This
        // server was not there to see it.
        let born = born.into_iter().map(|given| match given {
            Given::NeverExtractable(_) => Given::NeverExtractable(self.never_left),
            Given::AlwaysSensitive(_) => Given::AlwaysSensitive(self.always_sensitive),
            given => given,
        });
        let mut rows = self.rows.clone();
        for given in born.chain(more.iter().cloned()) {
            let row = attributes::kept(&given);
            rows.push(row.map_err(|refused| StoreError::Invalid(refused.message))?);
        }
        let label = key.and_then(|(_, _, label)| label);
        Ok(Object {
            id: id.clone(),
            object_type: self.object_type.into(),
            state: self.state.into(),
            owner: owner.to_owned(),
            key: key.map(|(key, ..)| key.clone()),
            class: key.map(|(_, class, _)| class),
            format: self.format,
            public: Some(self.shell.clone()),
            label: label.filter(|label| *label != id).cloned(),
            attributes: rows,
        })
    }
}

/// What a rehearsal gave to the keys before: nothing of it is in the
/// catalogue.
#[derive(Default)]
struct Rehearsed {
    ids: HashSet<ObjectId>,
    names: HashSet<String>,
}

/// What became of a key that nobody had a moment ago.
enum Fate {
    /// The object, that of its public key, and the names it could not have.
    Made {
        id: ObjectId,
        public: Option<ObjectId>,
        names: Vec<String>,
        taken: Vec<String>,
    },
    /// Another adoption was first.
    Known,
    Changing,
}

impl Core {
    /// Makes an object of each key of the backend that no object has, or of
    /// the chosen ones, or says what it would make. `tell` is given a line for
    /// each. An error says why it did not get to its end; what it did until
    /// then is done.
    pub fn adopt(
        &self,
        asked: &Adoption,
        stop: &dyn Fn() -> bool,
        tell: &mut dyn FnMut(String),
    ) -> Result<Adopted, String> {
        if !self.gate.capabilities().declares(Declared::ListKeys) {
            return Err("the backend does not list its keys".to_owned());
        }
        match (asked.state, self.keeps_state()) {
            (Some(_), true) => {
                return Err("the backend says the state of each key: it is not to be given".into());
            }
            (None, false) => {
                let why = "the backend does not know the state of its keys: it has to be given";
                return Err(why.to_owned());
            }
            (Some(State::PreActive | State::Active | State::Deactivated), false) => {}
            (Some(state), false) => return Err(format!("no key is adopted {state:?}")),
            (None, true) => {}
        }
        let mut done = Adopted::default();
        let mut rehearsed = Rehearsed::default();
        let mut met = vec![false; asked.chosen.len()];
        let listed = self.each_listed(stop, &mut |found, known| {
            if !asked.chosen.is_empty() {
                let mut is_chosen = false;
                for (name, met) in asked.chosen.iter().zip(&mut met) {
                    if found.facts.backend_id.as_ref() == Some(name)
                        || found.id.as_ref().is_some_and(|label| label.0 == *name)
                    {
                        (*met, is_chosen) = (true, true);
                    }
                }
                if !is_chosen {
                    return Ok(());
                }
            }
            let whose = match known {
                true => None,
                false => Some(self.whose(&found, stop)?),
            };
            let left_out = match whose {
                None | Some(Whose::Known) => {
                    done.known += 1;
                    if !asked.chosen.is_empty() {
                        tell(format!(
                            "nothing to do: {}: an object has it",
                            called(&found)
                        ));
                    }
                    return Ok(());
                }
                Some(Whose::Gone) => return Ok(()),
                Some(Whose::Changing) => Err("an operation is making or changing it".to_owned()),
                Some(Whose::Nobody {
                    now: Err(error), ..
                }) => Err(format!(
                    "the backend does not give it by its label: {:?}",
                    error.kind
                )),
                Some(Whose::Nobody { now: Ok(facts), .. }) => {
                    self.adopt_one(asked, &found, &facts, &mut rehearsed, stop)?
                }
            };
            match left_out {
                Ok(Some(line)) => {
                    done.adopted += 1;
                    tell(line);
                }
                Ok(None) => done.known += 1,
                Err(why) => {
                    done.left_out += 1;
                    tell(format!("left out: {}: {why}", called(&found)));
                }
            }
            Ok(())
        })?;
        done.listed = listed;
        for (name, _) in asked.chosen.iter().zip(met).filter(|(_, met)| !met) {
            done.left_out += 1;
            tell(format!(
                "left out: no key of the backend is called {name:?}"
            ));
        }
        Ok(done)
    }

    /// One key that nobody had: the line that says what was made of it,
    /// nothing if another adoption was first, or why it is left out.
    fn adopt_one(
        &self,
        asked: &Adoption,
        found: &Found,
        facts: &KeyFacts,
        rehearsed: &mut Rehearsed,
        stop: &dyn Fn() -> bool,
    ) -> Result<Result<Option<String>, String>, String> {
        // The copy may be of before some keys, and of others have open what
        // ended long ago. A rehearsal would say what will not be so.
        if self.held().is_some() {
            return Err("the catalogue was restored from a copy, and is not accepted".to_owned());
        }
        // As of any request that changes something.
        if self.audit_is_stuck() {
            return Err("the audit trail is not sent out, and nothing is done".to_owned());
        }
        let mut known = match Known::read(self, facts, asked.state) {
            Ok(known) => known,
            Err(why) => return Ok(Err(why)),
        };
        let half = match known.object_type {
            ObjectType::PrivateKey => Some(self.public_half(asked, found, facts, &known, stop)?),
            _ => None,
        };
        let label = found.id.as_ref();
        let ours = label.is_some_and(|label| is_of_a_server(&label.0));
        // The first of these that is free. The label of a KMIPKit-Server was
        // the identifier its clients knew.
        let identifier = its_identifier(facts);
        let of_ours = label.filter(|_| ours);
        let ids = [of_ours, identifier.as_ref(), label].into_iter().flatten();
        let good = |id: &ObjectId| chosen(Identifier::Id(id.0.clone())).ok();
        let ids: Vec<ObjectId> = ids.filter_map(good).collect();
        match label {
            // It was written for this server, and names the object to nobody.
            Some(label) if ours => known.names.retain(|name| name.value != label.0),
            Some(label) if known.names.is_empty() => known.names.push(Name::new(label.0.as_str())),
            _ => {}
        }
        // What is new in both: made once, though the transaction is tried again.
        let new = || new_id().map_err(|_| "the server has no random numbers".to_owned());
        let (new_key, new_public) = (new()?, new()?);
        let linked = facts.kept.iter().filter_map(Given::as_link);
        let linked = linked.filter(|link| link.link_type == LinkType::PublicKeyLink);
        let linked: Vec<ObjectId> = linked
            .filter_map(|link| chosen(link.linked_object).ok())
            .collect();

        let (request, tenant) = (own_request(), asked.tenant.as_str());
        let made = self.transact(|tx| {
            if tx.object_of_key(&found.key)?.is_some() {
                return Ok(Fate::Known);
            }
            if let Some(label) = label
                && let Some((theirs, id)) = tx.labelled(label)?
                && tx.journal_open_on(&theirs, &id)?.is_some()
            {
                return Ok(Fate::Changing);
            }
            let id = self.first_free(tx, tenant, &ids, &rehearsed.ids, &new_key)?;
            let (mut names, mut taken) = (Vec::new(), Vec::new());
            for name in &known.names {
                match rehearsed.names.contains(&name.value)
                    || names.contains(name)
                    || tx.name_taken(tenant, &name.value)?
                {
                    true => taken.push(name.value.clone()),
                    false => names.push(name.clone()),
                }
            }
            let mut objects = Vec::new();
            let mut more: Vec<Given> = names.iter().cloned().map(Given::Name).collect();
            let mut public = None;
            if let Some(Ok(half)) = &half {
                let its = self.first_free(tx, tenant, &linked, &rehearsed.ids, &new_public)?;
                let link = |of, id: &ObjectId| Given::Link(Link::new(of, id.0.as_str()));
                more.push(link(LinkType::PublicKeyLink, &its));
                let back = [link(LinkType::PrivateKeyLink, &id)];
                objects.push(half.object(self, &its, &asked.owner, None, &back)?);
                public = Some(its);
            }
            let key = Some((&found.key, facts.spec.class, label));
            objects.insert(0, known.object(self, &id, &asked.owner, key, &more)?);
            if asked.apply {
                let mut lines = Vec::new();
                for object in &objects {
                    // It was free in this transaction: another took it
                    // since, and may have taken the key. Look again.
                    tx.insert_object(tenant, object)
                        .map_err(|error| match error {
                            StoreError::AlreadyExists => StoreError::Conflict,
                            other => other,
                        })?;
                    let what = match object.key {
                        Some(_) => called(found),
                        None => format!("the public key of {:?}", id.0),
                    };
                    lines.push(AuditLine {
                        request,
                        client: None,
                        user: None,
                        door: None,
                        operation: "Adopt".to_owned(),
                        object: Some(object.id.clone()),
                        outcome: Some(format!(
                            "{}: {what} is an object of {:?} from now on, {}",
                            outcome(None),
                            asked.owner,
                            object.state
                        )),
                    });
                }
                tx.audit(tenant, &lines)?;
            }
            let names = names.into_iter().map(|name| name.value).collect();
            Ok(Fate::Made {
                id,
                public,
                names,
                taken,
            })
        });
        let (id, public, names, taken) = match made {
            Ok(Fate::Made {
                id,
                public,
                names,
                taken,
            }) => (id, public, names, taken),
            Ok(Fate::Known) => return Ok(Ok(None)),
            Ok(Fate::Changing) => {
                return Ok(Err("an operation is making or changing it".to_owned()));
            }
            // Not of the catalogue, but of this key.
            Err(StoreError::Invalid(why)) => return Ok(Err(why)),
            Err(StoreError::OtherHalf) => {
                let why = "its public half is or was trusted in the tenant to wrap keys that leave";
                return Ok(Err(why.to_owned()));
            }
            // Nobody knows whether this one was saved. Whoever runs it again
            // finds it.
            Err(error) => return Err(catalogue(error)),
        };

        let mut line = match asked.apply {
            true => format!("adopted: {}", id.0),
            false if id == new_key => "would be adopted, with a new identifier".to_owned(),
            false => format!("would be adopted: {}", id.0),
        };
        line += &format!(": {}: {}", called(found), known.state.name());
        match (&half, &public) {
            (Some(Ok(_)), Some(its)) if asked.apply => {
                line += &format!("; its public key is {}", its.0);
            }
            (Some(Ok(_)), _) => line += "; with its public key, if a signature proves it",
            (Some(Err(why)), _) => line += &format!("; without its public key: {why}"),
            _ => {}
        }
        for name in &taken {
            line += &format!("; without its Name {name:?}, which another object has");
        }
        if !known.not_taken.is_empty() {
            line += &format!("; not taken: {}", known.not_taken.join(", "));
        }
        if !asked.apply {
            rehearsed.ids.extend(std::iter::once(id).chain(public));
            rehearsed.names.extend(names);
        }
        Ok(Ok(Some(line)))
    }

    /// The first of these identifiers that no object has and no operation is
    /// giving, or the new one.
    fn first_free(
        &self,
        tx: &mut dyn Transaction,
        tenant: &str,
        ids: &[ObjectId],
        rehearsed: &HashSet<ObjectId>,
        new: &ObjectId,
    ) -> Result<ObjectId, StoreError> {
        for id in ids {
            if !rehearsed.contains(id)
                && tx.object(tenant, id)?.is_none()
                && tx.journal_open_on(tenant, id)?.is_none()
            {
                return Ok(id.clone());
            }
        }
        Ok(new.clone())
    }

    /// The public key of a private one, as an object: if the backend says it,
    /// and the private key signs what it verifies. The backend may only
    /// know that somebody put the two together, with a link or with the same
    /// label. What is encrypted with a public key that is not its own is lost.
    ///
    /// NIST SP 800-57, part 1, section 7.1: a key that is not active yet may
    /// prove who has it, and nothing else. One that was deactivated signs
    /// nothing.
    fn public_half(
        &self,
        asked: &Adoption,
        found: &Found,
        facts: &KeyFacts,
        private: &Known,
        stop: &dyn Fn() -> bool,
    ) -> Result<Result<Known, &'static str>, String> {
        let Some(spki) = facts.public_key.as_deref() else {
            return Ok(Err("the backend does not say it"));
        };
        let of_ml_kem = Set::named(facts.spec.algorithm);
        let is_said = |said: &Vec<Given>| {
            said.iter()
                .filter(|said| {
                    matches!(
                        said,
                        Given::CryptographicAlgorithm(_)
                            | Given::CryptographicLength(_)
                            | Given::CryptographicDomainParameters(_)
                    )
                })
                .all(|said| match (said, of_ml_kem) {
                    // Each half has its own.
                    (Given::CryptographicLength(_), Some(_)) => true,
                    _ => attributes::has(&private.rows, said),
                })
        };
        let brought = material::made_public_key(spki).filter(|brought| is_said(&brought.said));
        let Some(brought) = brought else {
            return Ok(Err("the one the backend says is not one of its kind"));
        };
        let usage = first!(facts.kept, CryptographicUsageMask);
        let signs = of_ml_kem.is_none()
            && usage.is_none_or(|usage| usage.contains(CryptographicUsageMask::SIGN))
            && matches!(private.state, State::PreActive | State::Active)
            && first!(facts.kept, UsageLimits).is_none()
            && self.gate.capabilities().declares(Declared::Sign);
        if !signs {
            return Ok(Err("the key may not sign, and nothing else proves it"));
        }
        if asked.apply && !self.is_proved((&asked.tenant, found), facts, spki, stop)? {
            return Ok(Err("no signature of the key proved it"));
        }
        let mut rows = Vec::new();
        for said in &brought.said {
            rows.push(attributes::kept(said).map_err(|refused| refused.message)?);
        }
        let usage = usage.map(counterpart).map(Given::CryptographicUsageMask);
        let made = first!(facts.kept, OriginalCreationDate).map(Given::OriginalCreationDate);
        let fixed = attributes::fixed(&[], facts)?;
        for given in [usage, made, fixed].into_iter().flatten() {
            rows.push(attributes::kept(&given).map_err(|refused| refused.message)?);
        }
        Ok(Ok(Known {
            object_type: ObjectType::PublicKey,
            state: private.state,
            format: brought.format,
            shell: brought.shell,
            rows,
            names: Vec::new(),
            extractable: true,
            sensitive: false,
            never_left: false,
            always_sensitive: false,
            fresh: false,
            not_taken: Vec::new(),
        }))
    }

    /// Whether the key signs what this public key verifies. OpenSSL verifies,
    /// and not the backend, which is who says that they go together.
    fn is_proved(
        &self,
        (tenant, found): (&str, &Found),
        facts: &KeyFacts,
        spki: &[u8],
        stop: &dyn Fn() -> bool,
    ) -> Result<bool, String> {
        let rsa = facts.spec.curve.is_none();
        let parameters = CryptographicParameters {
            cryptographic_algorithm: facts.spec.algorithm.map(material::of_a_key),
            hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
            padding_method: rsa.then(|| PaddingMethod::Pkcs1V1_5.into()),
            ..CryptographicParameters::default()
        };
        // It says what it is for: a signature of it is of no use elsewhere.
        let mut text = b"KMIPKit-Server: which is the public key of this key? ".to_vec();
        text.extend(own_request().0);
        let signed = self.ask(tenant, stop, |backend, context| {
            let request = Sign::new(&parameters, ToSign::Data(&text));
            backend.sign(context, &asked_as(found), &found.key, &request)
        })?;
        let Some(signature) = signed.ok().and_then(|signed| signed.signature) else {
            return Ok(false);
        };
        let verified = PKey::public_key_from_der(spki).and_then(|key| {
            let mut verifier = Verifier::new(MessageDigest::sha256(), &key)?;
            verifier.verify_oneshot(&signature, &text)
        });
        if verified.is_err() {
            // What OpenSSL left in its queue is of nobody else.
            openssl::error::ErrorStack::get();
        }
        Ok(verified.unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_of_a_server_is_an_identifier_it_would_make() {
        assert!(is_of_a_server(&new_id().unwrap().0));
        for other in [
            "",
            "payroll",
            // Version 1, and one in capital letters.
            "6fa459ea-ee8a-11eb-9a03-0242ac130003",
            "6FA459EA-EE8A-41EB-9A03-0242AC130003",
        ] {
            assert!(!is_of_a_server(other), "{other}");
        }
    }
}
