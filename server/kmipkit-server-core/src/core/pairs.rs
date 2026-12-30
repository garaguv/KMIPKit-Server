//! *Create Key Pair* (KMIP 2.0 and 2.1, section 6.1.9; 3.0, section
//! 6.1.11): one key of the backend and two objects, linked to each other
//! (decision 0033).
//!
//! The private key is in the backend and never comes here. The public one
//! is not secret: the backend says it, and the catalogue keeps it whole,
//! as it keeps one that a client registers. Both objects are written in one
//! transaction, the one that ends the row of the journal, so whatever cuts
//! the operation leaves both or neither.

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute as Given, Link};
use kmipkit::protocol::operations::{CreateKeyPairRequest, CreateKeyPairResponse, Payload, Raw};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, LinkType, ObjectType,
    RecommendedCurve, ResultReason, Tag,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{CreateKey, Created, KeyBlockHeader, KeyClass, KeySpec, ObjectId};

use super::journal::{self, Making};
use super::material::ml_kem::{Set, here};
use super::operations::{
    Body, Wanted, activated, bits, defined, few, first, invalid, made_here, made_now, missing,
    new_id, no_dates, no_masks, refusal, told_use, too_large, wanted, ways,
};
use super::{Core, Settings, attributes, catalogue_refusal, key_block, material};
use crate::door::Call;
use crate::store::{JournalKind, Object, StoreError, Transaction};

/// What a pair is made of.
struct Pair {
    algorithm: CryptographicAlgorithm,
    curve: Option<RecommendedCurve>,
    /// Of each half: the same, but in ML-KEM.
    length: i32,
    public_length: i32,
    /// What it is, for the backend.
    spec: KeySpec,
    /// What the private key may be used for.
    usage: CryptographicUsageMask,
}

/// What a request asks of each half, and of both.
pub(super) struct Asked {
    private: Wanted,
    public: Wanted,
    pair: Pair,
    /// What a key block says of each half, if the client says it.
    headers: Option<(KeyBlockHeader, KeyBlockHeader)>,
    /// When it was read: the *Initial Date* of both.
    now: i64,
}

fn value(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::InvalidAttributeValue, why)
}

/// The value of an attribute that "SHALL contain the same value for both
/// Private and Public Key" (KMIP 2.1, table 191), of the half that says it.
fn same<T: PartialEq>(
    private: Option<T>,
    public: Option<T>,
    name: &str,
) -> Result<Option<T>, Refusal> {
    match (private, public) {
        (Some(private), Some(public)) if private != public => Err(value(format!(
            "the two keys of a pair have the same {name}"
        ))),
        (private, public) => Ok(private.or(public)),
    }
}

/// What the attributes of a request say that both keys are.
fn pair_wanted(private: &Wanted, public: &Wanted, settings: &Settings) -> Result<Pair, Refusal> {
    let rsa_most_bits = settings.rsa_most_bits;
    let (private, public) = (&private.given, &public.given);
    macro_rules! both {
        ($attribute:ident, $name:literal) => {
            same(
                first!(private, $attribute),
                first!(public, $attribute),
                $name,
            )
        };
    }
    let algorithm = both!(CryptographicAlgorithm, "Cryptographic Algorithm")?;
    let domain = both!(
        CryptographicDomainParameters,
        "Cryptographic Domain Parameters"
    )?;
    let missing = |name| missing("a key pair", name);
    let algorithm = algorithm.ok_or_else(|| missing("Cryptographic Algorithm"))?;
    let usage = first!(private, CryptographicUsageMask).zip(first!(public, CryptographicUsageMask));
    let (usage, _) = usage.ok_or_else(|| missing("Cryptographic Usage Mask, in each key,"))?;

    // "Of that specific key" (KMIP 3.0, section 3.1): in ML-KEM each half has
    // its own, and in the others they have the same.
    let ml_kem = Set::named(Some(algorithm));
    let length = match ml_kem {
        Some(_) => None,
        None => both!(CryptographicLength, "Cryptographic Length")?,
    };

    let (algorithm, curve, length) = match algorithm.known() {
        Some(CryptographicAlgorithm::Rsa) => {
            if domain.is_some() {
                let why = "an RSA key has no Cryptographic Domain Parameters";
                return Err(value(why));
            }
            let length = length.ok_or_else(|| missing("Cryptographic Length"))?;
            if bits(length)? > rsa_most_bits {
                let why = format!("this server makes RSA keys of up to {rsa_most_bits} bits");
                return Err(refusal(ResultReason::ServerLimitExceeded, why));
            }
            (CryptographicAlgorithm::Rsa, None, length)
        }
        Some(CryptographicAlgorithm::Ec) => {
            if domain
                .as_ref()
                .is_some_and(|domain| domain.qlength.is_some())
            {
                return Err(value("a key on a curve has no Qlength"));
            }
            let named = domain.and_then(|domain| domain.recommended_curve);
            if named.is_none() && length.is_none() {
                return Err(missing("Cryptographic Domain Parameters"));
            }
            let (curve, length) = material::curve_for(named, length).ok_or_else(|| {
                value(
                    "this server has the curves P-224, P-256, P-384 and P-521, whose Cryptographic \
                     Length is 224, 256, 384 and 521, three of Brainpool and secp256k1",
                )
            })?;
            is_let(curve, settings).map_err(|refused| value(refused.message))?;
            (CryptographicAlgorithm::Ec, Some(curve), length)
        }
        Some(CryptographicAlgorithm::Ed25519) => {
            if domain.is_some() || length.is_some_and(|length| length != 256) {
                let why = "a key of Ed25519 has 256 bits and no Cryptographic Domain Parameters";
                return Err(value(why));
            }
            (CryptographicAlgorithm::Ed25519, None, 256)
        }
        _ => {
            let set = ml_kem.ok_or_else(|| {
                value(
                    "this server makes key pairs of RSA, of Ed25519, of ML-KEM and, with a curve, of \
                     EC",
                )
            })?;
            here()?;
            if domain.is_some() {
                let why = "a key of ML-KEM has no Cryptographic Domain Parameters";
                return Err(value(why));
            }
            let lengths = [
                first!(private, CryptographicLength),
                first!(public, CryptographicLength),
            ];
            set.lengths(lengths).map_err(value)?;
            (set.algorithm, None, set.bits(true))
        }
    };
    let mut spec = KeySpec::new(KeyClass::Private, Some(algorithm.into()), bits(length)?);
    spec.curve = curve.map(Into::into);
    Ok(Pair {
        algorithm,
        curve,
        length,
        public_length: ml_kem.map_or(length, |set| set.bits(false)),
        spec,
        usage,
    })
}

/// Whether the operator lets private keys be on a curve that NIST allows and does not recommend.
/// A public key on one is read, and verifies, whatever it says.
pub(super) fn is_let(curve: RecommendedCurve, settings: &Settings) -> Result<(), Refusal> {
    match !material::APART.contains(&curve) || settings.other_curves.contains(&curve) {
        true => Ok(()),
        false => {
            let why = format!(
                "this server has no private keys on {}: key_pairs.other_curves",
                curve.name()
            );
            Err(refusal(
                ResultReason::UnsupportedCryptographicParameters,
                why,
            ))
        }
    }
}

/// The same, by the attributes of a private key.
pub(super) fn is_on_one_of_them(kept: &[Given], settings: &Settings) -> Result<(), Refusal> {
    let curve = first!(kept, CryptographicDomainParameters).and_then(|it| it.recommended_curve);
    curve
        .and_then(Enumerated::known)
        .map_or(Ok(()), |curve| is_let(curve, settings))
}

/// *Cryptographic Parameters* are the same for both keys (KMIP 2.1, table
/// 191), so those of one alone are of the other too.
fn same_parameters(private: &mut Wanted, public: &mut Wanted) -> Result<(), Refusal> {
    let name = Tag::CryptographicParameters.name();
    let of = |wanted: &Wanted| -> Vec<_> {
        let rows = wanted.rows.iter().filter(|row| row.name == name);
        rows.cloned().collect()
    };
    let (of_private, of_public) = (of(private), of(public));
    match (of_private.is_empty(), of_public.is_empty()) {
        (true, false) => private.rows.extend(of_public),
        (false, true) => public.rows.extend(of_private),
        _ if of_private.len() == of_public.len()
            && of_private.iter().all(|row| of_public.contains(row)) => {}
        _ => {
            let why = "the two keys of a pair have the same Cryptographic Parameters";
            return Err(value(why));
        }
    }
    Ok(())
}

/// Refuses the links of these kinds, which the server alone makes.
pub(super) fn no_links(given: &[Given], kinds: &[LinkType]) -> Result<(), Refusal> {
    let mut links = given.iter().filter_map(Given::as_link);
    match links.any(|link| link.link_type.known().is_some_and(|of| kinds.contains(&of))) {
        true => {
            let why = "the server makes the links between the keys of a pair, and between a key \
                       and the one that replaces it or is derived from it";
            Err(refusal(ResultReason::AttributeReadOnly, why))
        }
        false => Ok(()),
    }
}

/// The identifiers of a new pair, the private key first, and the answer
/// that says them, which *Create Key Pair* and *Re-key Key Pair* write
/// alike. Refused if it does not fit: asked before anything changes
/// (decision 0013, point 8).
pub(super) fn pair_ids(call: &Call<'_>) -> Result<((ObjectId, ObjectId), Vec<Ttlv>), Refusal> {
    let ids = (new_id()?, new_id()?);
    let response = CreateKeyPairResponse {
        private_key_unique_identifier: Identifier::Id(ids.0.0.clone()),
        public_key_unique_identifier: Identifier::Id(ids.1.0.clone()),
        raw_ttlv: Raw::default(),
        raw_json: Raw::default(),
        raw_xml: Raw::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
        message_extensions: Vec::new(),
    };
    let payload = response
        .encode(call.version)
        .map_err(|_| catalogue_refusal("the server failed"))?;
    match call.fits(&payload) {
        true => Ok((ids, payload)),
        false => Err(too_large()),
    }
}

impl Core {
    fn pair_asked(&self, call: &Call<'_>) -> Result<Asked, Refusal> {
        let request =
            CreateKeyPairRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        if request.common_protection_storage_masks.is_some()
            || request.private_protection_storage_masks.is_some()
            || request.public_protection_storage_masks.is_some()
        {
            return Err(no_masks());
        }
        if request.seed.is_some() {
            let why = "this server makes no key from a Seed";
            return Err(refusal(ResultReason::FeatureNotSupported, why));
        }
        let common = request.common_attributes.unwrap_or_default();
        few(common.len(), &self.settings)?;
        let half = |own: Option<Vec<Given>>| {
            let own = own.unwrap_or_default();
            few(own.len(), &self.settings)?;
            Ok(attributes::merged(&common, &own))
        };
        let [private, public] = self.with_defaults(
            call.tenant,
            [
                (
                    ObjectType::PrivateKey,
                    half(request.private_key_attributes)?,
                ),
                (ObjectType::PublicKey, half(request.public_key_attributes)?),
            ],
        )?;
        let (private, public) = (self.half(&private)?, self.half(&public)?);
        let asked = self.pair_of(call.version, private, public, attributes::now())?;
        // Together: a Name in the Common Attributes would be of two objects.
        let given = [&asked.private.given[..], &asked.public.given[..]].concat();
        self.names_free(call, &given)?;
        Ok(asked)
    }

    /// What the attributes of one key of a pair say of it.
    pub(super) fn half(&self, attributes: &[Given]) -> Result<Wanted, Refusal> {
        let mut half = wanted(attributes, &self.settings)?;
        made_here(&mut half)?;
        key_block::is_not_checked(&half.given)?;
        no_links(
            &half.given,
            &[LinkType::PublicKeyLink, LinkType::PrivateKeyLink],
        )?;
        Ok(half)
    }

    /// A pair of these two keys, if they can be one, and `version` has a name
    /// for their algorithm: whether the client says it, a default does or the
    /// pair it replaces has it.
    pub(super) fn pair_of(
        &self,
        version: Version,
        mut private: Wanted,
        mut public: Wanted,
        now: i64,
    ) -> Result<Asked, Refusal> {
        for half in [&private, &public] {
            defined(first!(half.given, CryptographicAlgorithm), version)?;
        }
        // The backend has the private key alone: the public one is of the
        // catalogue, which counts any date.
        if private.dated && self.keeps_state() {
            return Err(no_dates());
        }
        let pair = pair_wanted(&private, &public, &self.settings)?;
        attributes::quantum_safe(private.given.iter().chain(&public.given))?;
        same_parameters(&mut private, &mut public)?;
        let headers = self.headers_of(&mut private, &public)?;
        Ok(Asked {
            private,
            public,
            pair,
            headers,
            now,
        })
    }

    /// What a key block is to say of each half. The usage is one, and the half that does
    /// not say it has it too; what each does with it is its own.
    fn headers_of(
        &self,
        private: &mut Wanted,
        public: &Wanted,
    ) -> Result<Option<(KeyBlockHeader, KeyBlockHeader)>, Refusal> {
        let said = [&private.given, &public.given].map(|given| key_block::usage_said(given));
        let usage = same(said[0].clone(), said[1].clone(), "KeyUsage")?;
        let of = |given: &[Given], extractable: &mut bool| {
            let own = key_block::usage_said(given);
            let more = usage.clone().filter(|_| own.is_none());
            let given: Vec<Given> = given.iter().cloned().chain(more).collect();
            key_block::asked(&given, extractable)
        };
        let of_private = of(&private.given, &mut private.extractable)?;
        let of_public = of(&public.given, &mut true)?;
        Ok(self.heard_header(of_private)?.zip(of_public))
    }

    /// *Create Key Pair*.
    pub(super) fn create_key_pair(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let ready = self.pair_asked(call).and_then(|asked| {
            let (ids, payload) = pair_ids(call)?;
            Ok((asked, ids, payload))
        });
        let (asked, ids, payload) = match ready {
            Ok(ready) => ready,
            Err(refused) => return self.refuse(call, refused),
        };
        self.make_pair(call, &asked, (&ids.0, &ids.1), |_| Ok(()))?;
        // "The ID Placeholder value SHALL be set to the Unique Identifier
        // of the Private Key."
        *call.placeholder = Some(ids.0.0);
        Ok(payload)
    }

    /// Makes a pair in the backend, and its two objects: of a *Create Key
    /// Pair*, and of a *Re-key Key Pair*, which changes the old pair `beside`
    /// it ([`journal_create`](Core::journal_create)).
    pub(super) fn make_pair(
        &self,
        call: &Call<'_>,
        asked: &Asked,
        (id, public_id): (&ObjectId, &ObjectId),
        beside: impl Fn(&mut dyn Transaction) -> Result<(), StoreError>,
    ) -> Result<(), Refusal> {
        let pair = &asked.pair;
        let mut request = CreateKey::new(
            id.clone(),
            pair.spec.clone(),
            told_use(pair.usage),
            asked.private.extractable,
        );
        // Of one key alone, they are of both (`same_parameters`).
        let halves = [&asked.private, &asked.public];
        let said = halves.map(|half| ways(&half.given, &pair.spec, call.version));
        let said = said.into_iter().find(|ways| !ways.is_empty());
        request.parameters = said.unwrap_or_default();
        request.header = asked.headers.as_ref().map(|(private, _)| private.clone());
        self.journal_create(
            &journal::Asked::of(call),
            &Making {
                id,
                label: None,
                kind: JournalKind::Create,
                spec: (request.parameters.is_empty() && request.header.is_none())
                    .then_some(&request.spec),
                told: activated(asked.private.active),
            },
            |backend, context| backend.create_key_pair(context, &request),
            |created| {
                let fixed = attributes::fixed(&request.parameters, &created.facts)?;
                self.pair_made(call, asked, (id, public_id), created, fixed)
            },
            beside,
        )
        .map_err(|mut refused| {
            // The reason has a name for each key of a pair (KMIP 2.1, table
            // 192).
            if refused.reason == ResultReason::ProtectionStorageUnavailable {
                refused.reason = ResultReason::PrivateProtectionStorageUnavailable;
            }
            refused
        })
    }

    /// The two objects of a pair the backend made. If it did not say a
    /// public key that is the one asked for, there is no pair to keep.
    fn pair_made(
        &self,
        call: &Call<'_>,
        asked: &Asked,
        (id, public_id): (&ObjectId, &ObjectId),
        created: &Created,
        fixed: Option<Given>,
    ) -> Result<Vec<Object>, &'static str> {
        let facts = &created.facts;
        let pair = &asked.pair;
        let is = |what: Given| move |said: &Given| *said == what;
        let algorithm = pair.algorithm.into();
        let brought = facts
            .public_key
            .as_deref()
            .and_then(material::made_public_key)
            .filter(|brought| {
                let said = &brought.said;
                said.iter()
                    .any(is(Given::CryptographicAlgorithm(algorithm)))
                    && said
                        .iter()
                        .any(is(Given::CryptographicLength(pair.public_length)))
                    && pair
                        .curve
                        .is_none_or(|curve| said.iter().any(is(material::on_curve(curve))))
            })
            .ok_or("it made a pair and did not say the public key that was asked for")?;
        let (shell, format) =
            material::shell_of_a_new_key(KeyClass::Private, algorithm, pair.length)
                .ok_or("the private key of the pair cannot be written")?;

        let now = asked.now;
        let link = |link_type, id: &ObjectId| Given::Link(Link::new(link_type, id.0.as_str()));
        let mut of_private = vec![
            Given::CryptographicAlgorithm(algorithm),
            Given::CryptographicLength(pair.length),
            Given::KeyFormatType(format.into()),
        ];
        of_private.extend(pair.curve.map(material::on_curve));
        of_private.extend(attributes::public_key_mark(&brought.said).cloned());
        // The server never sees the private key, so its Digest is the one
        // the backend gives, if it does (KMIP 2.1, section 4.21).
        of_private.extend(facts.digests.iter().cloned().map(Given::Digest));
        let of_private_block = asked.headers.as_ref().map(|(private, _)| private);
        of_private.extend(key_block::made(of_private_block, facts)?);
        let mut of_public = brought.said;
        // Those the client says or, if the backend says one by itself, what faces it.
        let faces = asked.headers.as_ref().map(|(_, public)| public.clone());
        let faces = faces.or_else(|| facts.header.as_ref().map(key_block::facing));
        of_public.extend(faces.iter().flat_map(key_block::said));
        for (made, other) in [
            (&mut of_private, link(LinkType::PublicKeyLink, public_id)),
            (&mut of_public, link(LinkType::PrivateKeyLink, id)),
        ] {
            made.extend(made_now(now));
            made.push(other);
            // Of both: the server encrypts and verifies with the public key.
            made.extend(fixed.clone());
        }
        let private = Body {
            object_type: ObjectType::PrivateKey,
            key: Some(created.key.clone()),
            class: Some(KeyClass::Private),
            format: Some(format.into()),
            shell: Some(shell),
        };
        let public = Body {
            object_type: ObjectType::PublicKey,
            key: None,
            class: None,
            format: brought.format,
            shell: Some(brought.shell),
        };
        let leaves = key_block::leaves(facts);
        let private = self.new_object(call, id, now, &asked.private, leaves, of_private, private);
        let public = self.new_object(call, public_id, now, &asked.public, true, of_public, public);
        Ok(vec![private, public])
    }
}
