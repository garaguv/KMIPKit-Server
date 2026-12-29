//! *Set Defaults* (KMIP 2.1, section 6.1.53; 3.0, section 6.1.60): what the
//! server gives a key it makes when the client that asks for it leaves it out
//! (`docs/decisions/0078-the-rest-of-the-baseline-server.md`).
//!
//! It changes what the server does for **every** client of a tenant, so it is off unless
//! [`Settings::set_defaults`](super::Settings::set_defaults) says otherwise.
//! The setting wins: when it is off, what an operation left is there and is
//! not used.
//!
//! The defaults are one row of the catalogue for each tenant, an object of an
//! owner no client can be, and are read from it each time they are needed: what
//! one server sets, another on the same catalogue has.

use std::time::UNIX_EPOCH;

use kmipkit::Version;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::operations::{
    DefaultsInformation, ObjectDefaults, Payload, SetDefaultsRequest,
};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{ObjectType, ResultReason, State, Tag};
use kmipkit::ttlv::{self, Ttlv};
use openssl::asn1::Asn1Time;

use super::material::ml_kem::Set;
use super::operations::{bits, first, invalid, new_id, refusal, too_large};
use super::users::done_line;
use super::{Core, attributes, catalogue_refusal, no_tenant, of_tenant};
use crate::door::{Call, SERVER_OWNER};
use crate::store::{Object, Search, Store as _, StoreError, Stored, Transaction};

/// The version they are kept in: the one that can write every value of the
/// other two.
const KEPT_AS: Version = Version::V3_0;

/// What may have a default, all of it said when a key is asked for.
const MAY: [Tag; 7] = [
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicDomainParameters,
    Tag::CryptographicParameters,
    Tag::CryptographicUsageMask,
    Tag::Extractable,
    Tag::Sensitive,
];

/// The types of object a default is for.
fn types(defaults: &ObjectDefaults) -> Vec<Option<ObjectType>> {
    let several = defaults.object_types.iter().flat_map(|of| &of.object_types);
    let all = defaults.object_type.iter().chain(several);
    all.map(|of| of.known()).collect()
}

/// The defaults of the keys of this type.
fn of_type(all: &DefaultsInformation, object_type: ObjectType) -> &[Given] {
    let found = all.object_defaults.iter();
    let mut found = found.filter(|defaults| types(defaults).contains(&Some(object_type)));
    found.next().map_or(&[], |defaults| &defaults.attributes)
}

/// Whether this server can give these defaults. What it could not do with
/// one is said here, to whoever sets it, and not later to every client.
fn accepted(all: &DefaultsInformation) -> Result<(), Refusal> {
    let field = |why: &str| Err(refusal(ResultReason::InvalidField, why));
    let mut seen = Vec::new();
    for defaults in &all.object_defaults {
        if defaults.object_groups.is_some() {
            let why = "this server has no defaults for an Object Group";
            return Err(refusal(ResultReason::FeatureNotSupported, why));
        }
        let types = types(defaults);
        if types.is_empty() {
            return field("some defaults say no Object Type");
        }
        for of in types {
            let Some(
                of @ (ObjectType::SymmetricKey | ObjectType::PrivateKey | ObjectType::PublicKey),
            ) = of
            else {
                let why = "this server has defaults for the keys it makes, and for nothing else";
                return Err(refusal(ResultReason::InvalidObjectType, why));
            };
            if seen.contains(&of) {
                return field("an Object Type has its defaults more than once");
            }
            seen.push(of);
        }
        for given in attributes::given(&defaults.attributes)? {
            if !given.tag().known().is_some_and(|tag| MAY.contains(&tag)) {
                let why = format!(
                    "this server gives no default to the attribute {}",
                    given.tag()
                );
                return Err(refusal(ResultReason::UnsupportedAttribute, why));
            }
            match given {
                Given::CryptographicLength(length) => _ = bits(length)?,
                Given::CryptographicAlgorithm(algorithm) if algorithm.known().is_none() => {
                    let why = "unknown Cryptographic Algorithm";
                    return Err(refusal(ResultReason::InvalidAttributeValue, why));
                }
                _ => {}
            }
        }
    }
    let (private, public) = (
        of_type(all, ObjectType::PrivateKey),
        of_type(all, ObjectType::PublicKey),
    );
    let algorithm = first!(private, CryptographicAlgorithm);
    let of_public = first!(public, CryptographicAlgorithm);
    let lengths = [
        first!(private, CryptographicLength),
        first!(public, CryptographicLength),
    ];
    // Each half of ML-KEM has its own length (KMIP 3.0, table 285).
    let ml_kem = Set::named(algorithm.or(of_public));
    if let Some(set) = ml_kem
        && let Err(why) = set.lengths(lengths)
    {
        return field(&why);
    }
    let differ = algorithm
        .zip(of_public)
        .is_some_and(|(private, public)| private != public)
        || ml_kem.is_none()
            && lengths[0]
                .zip(lengths[1])
                .is_some_and(|(private, public)| private != public)
        || first!(private, CryptographicDomainParameters)
            .zip(first!(public, CryptographicDomainParameters))
            .is_some_and(|(private, public)| private != public);
    if differ {
        return field("the two keys of a pair have the same algorithm, length and curve");
    }
    Ok(())
}

/// What a client asks of a key, and what the defaults add to it: each
/// attribute it says nothing of.
///
/// `both` is all the request says: in a pair the algorithm may be in the
/// half of the other key. **A length, a curve and parameters go with their
/// algorithm**: a request for another algorithm is not given them, nor the
/// length to one that says the curve, or the curve to one that says the
/// length. So a request that was whole asks for the same with defaults and
/// without them.
fn filled(own: &[Given], both: &[Given], defaults: &[Given]) -> Vec<Given> {
    let says = |all: &[Given], tags: &[Tag]| {
        let mut all = all.iter().filter_map(|given| given.tag().known());
        all.any(|tag| tags.contains(&tag))
    };
    let asked = first!(both, CryptographicAlgorithm);
    let another = asked
        .zip(first!(defaults, CryptographicAlgorithm))
        .is_some_and(|(asked, default)| asked != default);
    let size = [Tag::CryptographicLength, Tag::CryptographicDomainParameters];
    let left_out = |default: &&Given| match default.tag().known() {
        Some(tag @ Tag::CryptographicAlgorithm) => !says(both, &[tag]),
        Some(tag) if size.contains(&tag) => !another && !says(both, &size),
        Some(tag @ Tag::CryptographicParameters) => !another && !says(both, &[tag]),
        Some(tag) => !says(own, &[tag]),
        None => false,
    };
    let added = defaults.iter().filter(left_out).cloned();
    own.iter().cloned().chain(added).collect()
}

/// The row of the defaults of a tenant, if an operation set them.
fn row(tx: &mut dyn Transaction, tenant: &str) -> Result<Option<Stored>, StoreError> {
    let search = Search {
        owners: vec![SERVER_OWNER.to_owned()],
        limit: 1,
        ..Search::default()
    };
    match tx.find_objects(tenant, &search)?.first() {
        Some(id) => tx.object(tenant, id),
        None => Ok(None),
    }
}

/// Reads what [`Core::set_defaults`] wrote.
fn read(object: &Object) -> Option<DefaultsInformation> {
    let item = ttlv::decode(object.public.as_deref()?).ok()?;
    let request = SetDefaultsRequest::decode(&[item], KEPT_AS).ok()?;
    request.defaults_information
}

impl Core {
    /// The defaults an operation set, if the configuration lets one.
    pub(super) fn defaults_set(
        &self,
        tenant: &str,
    ) -> Result<Option<DefaultsInformation>, Refusal> {
        if !self.settings.set_defaults {
            return Ok(None);
        }
        let row = self.transact(|tx| row(tx, tenant)).map_err(|error| {
            log::error!("the defaults of the catalogue: {error}");
            catalogue_refusal("the catalogue is not available")
        })?;
        let unreadable = || catalogue_refusal("the catalogue has defaults the server cannot read");
        row.map(|row| read(&row.object).ok_or_else(unreadable))
            .transpose()
    }

    /// What a request asks of each key it makes, with the defaults for what
    /// it leaves out.
    pub(super) fn with_defaults<const N: usize>(
        &self,
        tenant: &str,
        asked: [(ObjectType, Vec<Given>); N],
    ) -> Result<[Vec<Given>; N], Refusal> {
        let Some(defaults) = self.defaults_set(tenant)? else {
            return Ok(asked.map(|(_, own)| own));
        };
        let both: Vec<_> = asked.iter().flat_map(|(_, own)| own.clone()).collect();
        Ok(asked.map(|(of, own)| filled(&own, &both, of_type(&defaults, of))))
    }

    /// *Set Defaults*: these in the place of all there were. With none, what
    /// an operation set is gone.
    pub(super) fn set_defaults(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = SetDefaultsRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                if !call.fits(&[]) {
                    return Err(too_large());
                }
                let all = request.defaults_information.unwrap_or_default();
                accepted(&all)?;
                if all.object_defaults.is_empty() {
                    return Ok(None);
                }
                let request = SetDefaultsRequest {
                    defaults_information: Some(all),
                };
                let kept = request.encode(KEPT_AS).map_err(invalid)?;
                let kept = kept.first().and_then(|item| ttlv::encode(item).ok());
                let failed = || catalogue_refusal("the server cannot write these defaults");
                Ok(Some((new_id()?, kept.ok_or_else(failed)?)))
            });
        let new = match read {
            Ok(new) => new,
            Err(refused) => return self.refuse(call, refused),
        };
        // One row, which is there or not, with its line of the audit trail.
        let tenant = call.tenant;
        let done = self.change(|tx| {
            let id = match (row(tx, tenant)?, &new) {
                (None, None) => None,
                (Some(old), None) => {
                    tx.delete_object(tenant, old.version, &old.object.id)?;
                    Some(old.object.id)
                }
                (Some(old), Some((_, kept))) => {
                    let mut object = old.object;
                    object.public = Some(kept.clone());
                    tx.replace_object(tenant, old.version, &object)?;
                    Some(object.id)
                }
                (None, Some((id, kept))) => {
                    let object = Object {
                        id: id.clone(),
                        object_type: ObjectType::OpaqueObject.into(),
                        state: State::PreActive.into(),
                        owner: SERVER_OWNER.to_owned(),
                        key: None,
                        class: None,
                        format: None,
                        public: Some(kept.clone()),
                        label: None,
                        attributes: Vec::new(),
                    };
                    tx.insert_object(tenant, &object)?;
                    Some(object.id)
                }
            };
            tx.audit(tenant, &[done_line(call, id.as_ref())])
        });
        if done == Err(StoreError::NoTenant) {
            return self.refuse(call, no_tenant());
        }
        if let Err(error) = done {
            log::error!("request {}: the catalogue: {error}", call.correlation);
            return Err(catalogue_refusal("the catalogue is not available"));
        }
        log::warn!(
            "request {}: THE DEFAULTS OF THE KEYS OF EVERY CLIENT{} were {} by {:?}, user {:?}",
            call.correlation,
            of_tenant(tenant),
            if new.is_some() { "set" } else { "taken out" },
            call.client,
            call.user.unwrap_or("none")
        );
        Ok(Vec::new())
    }

    /// Says in the log of a server that starts what an operation left, in each
    /// tenant.
    pub(super) fn tell_defaults(&self) {
        match self.store.tenants() {
            Ok(tenants) => tenants
                .iter()
                .for_each(|one| self.tell_defaults_of(&one.name)),
            Err(error) => log::warn!("the defaults of the catalogue: {error}"),
        }
    }

    fn tell_defaults_of(&self, tenant: &str) {
        let found = self.transact(|tx| {
            let Some(row) = row(tx, tenant)? else {
                return Ok(None);
            };
            // A line for each time they were set, all of them successes.
            Ok(tx.audit_of_object(tenant, &row.object.id)?.pop())
        });
        let line = match found {
            Ok(Some(line)) => line,
            Ok(None) => return,
            Err(error) => return log::warn!("the defaults of the catalogue: {error}"),
        };
        let since = line.at.duration_since(UNIX_EPOCH).unwrap_or_default();
        let at = i64::try_from(since.as_secs()).unwrap_or_default();
        let at = Asn1Time::from_unix(at).map_or_else(|_| String::new(), |at| at.to_string());
        let client = line.line.client.unwrap_or_default();
        let user = line.line.user.unwrap_or_else(|| "none".to_owned());
        let what = match self.settings.set_defaults {
            true => {
                "THE KEYS OF EVERY CLIENT HAVE DEFAULTS that an operation set. A Set Defaults \
                 with nothing takes them out, and with objects.set_defaults false they are not \
                 used"
            }
            false => {
                "the catalogue has defaults that an operation set, and they are not used: \
                 objects.set_defaults is false"
            }
        };
        let of = of_tenant(tenant);
        log::warn!("{what}. Set by {client:?}{of}, user {user:?}, on {at}");
    }
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::attributes::CryptographicDomainParameters;
    use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, RecommendedCurve};

    use super::*;

    fn algorithm(of: CryptographicAlgorithm) -> Given {
        Given::CryptographicAlgorithm(of.into())
    }

    fn curve(of: RecommendedCurve) -> Given {
        Given::CryptographicDomainParameters(CryptographicDomainParameters {
            recommended_curve: Some(of.into()),
            ..CryptographicDomainParameters::default()
        })
    }

    /// Whoever says all of a key is given that key, whatever the defaults.
    #[test]
    fn a_default_is_only_for_what_is_left_out_and_goes_with_its_algorithm() {
        use CryptographicAlgorithm::{Aes, Ec, Rsa};
        let length = Given::CryptographicLength;
        let mask = Given::CryptographicUsageMask(CryptographicUsageMask::SIGN);
        let defaults = [
            algorithm(Ec),
            curve(RecommendedCurve::P256),
            mask.clone(),
            Given::Extractable(false),
        ];
        let of = |own: &[Given], both: &[Given]| filled(own, both, &defaults);
        let alone = |own: &[Given]| of(own, own);
        assert_eq!(alone(&[]), defaults);
        let rsa = [algorithm(Rsa), length(2048)];
        let rest = [mask.clone(), Given::Extractable(false)];
        assert_eq!(alone(&rsa), [&rsa[..], &rest].concat());
        // The curve goes with the length: P-384 is asked for, and made.
        let larger = [length(384), Given::Extractable(true)];
        let expected = [&larger[..], &[algorithm(Ec), mask.clone()]].concat();
        assert_eq!(alone(&larger), expected);
        // What the other half of the pair says counts, but not its mask.
        let other = [algorithm(Rsa), length(2048), mask];
        assert_eq!(of(&[], &other), rest);
        // A length with no algorithm is for any.
        let own = [algorithm(Aes)];
        let filled = filled(&own, &own, &[length(256)]);
        assert_eq!(filled, [algorithm(Aes), length(256)]);
    }
}
