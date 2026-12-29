//! *Locate*: a search in the catalogue, by the attributes of the objects
//! (KMIP 2.0, section 6.1.27; 2.1, section 6.1.28; 3.0, section 6.1.34;
//! decision 0021).
//!
//! - **What a client may see, and nothing else.** The catalogue is asked
//!   for the objects of the owners the client sees, and for no other: it
//!   never finds, and never counts, an object the client may not know of.
//! - **Never the whole catalogue.** A search has a limit, the one of the
//!   request or the one of the server, and the catalogue is asked for that
//!   many identifiers. The count of *Located Items* stops too.
//! - **The state is counted, not waited for.** A search by *State* finds
//!   the objects that are in that state now, as *Get Attributes* says it:
//!   the catalogue is asked by the state the last operation left and by
//!   the dates ([`StateAt`]).
//! - **Nothing a client sends is part of a statement.** What it sends
//!   becomes a [`Search`], and the catalogue compares its values as values
//!   (`store`, and the battery).

use kmipkit::Version;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::operations::{LocateRequest, Payload};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    Mask, ObjectClassMask, ObjectGroupMember, ResultReason, State, StorageStatusMask, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};

use super::operations::{identifier, invalid, refusal, too_large};
use super::{Core, attributes, catalogue_refusal, users};
use crate::door::users::users_owner;
use crate::door::{Call, Operations};
use crate::store::{Condition, Match, ObjectId, Search, StateAt};

/// The states of an object that is on-line, and of one that is destroyed
/// (KMIP 2.1, section 12.3, *Storage Status Mask*). This server archives
/// nothing.
pub(super) const ON_LINE: [State; 4] = [
    State::PreActive,
    State::Active,
    State::Deactivated,
    State::Compromised,
];
const DESTROYED: [State; 2] = [State::Destroyed, State::DestroyedCompromised];

impl Core {
    /// *Locate*.
    pub(super) fn locate(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = LocateRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| self.sought(call, &request));
        let found = read.and_then(|search| match search {
            // Nothing can be what the request asks: nothing is read.
            None => Ok((Vec::new(), Some(0))),
            Some(search) => self.found(call, &search),
        });
        let answer = found.and_then(|(found, located)| {
            let located = located.map(|items| Ttlv::new(Tag::LocatedItems, Value::Integer(items)));
            let mut payload: Vec<Ttlv> = located.into_iter().collect();
            for id in &found {
                payload.push(identifier(id, call.version)?);
            }
            match call.fits(&payload) {
                true => Ok((payload, found)),
                false => Err(too_large()),
            }
        });
        let (payload, mut found) = match answer {
            Ok(answer) => answer,
            Err(refused) => return self.refuse(call, refused),
        };
        self.audit(call, None)?;
        // "If a single Unique Identifier is returned to the client, then
        // the server SHALL copy [it] into the ID Placeholder variable",
        // and with more than one it "SHALL empty the ID Placeholder", so
        // that what follows in the batch goes on "only if a single object
        // is returned by Locate": with none, it is emptied too.
        *call.placeholder = match found.len() {
            1 => found.pop().map(|id| id.0),
            _ => None,
        };
        Ok(payload)
    }

    /// What a *Locate* asks of the catalogue, or `None` when no object of
    /// this server can be what it asks.
    fn sought(&self, call: &Call<'_>, request: &LocateRequest) -> Result<Option<Search>, Refusal> {
        let field = |why: &str| refusal(ResultReason::InvalidField, why);
        let limit = match request.maximum_items {
            None => self.settings.locate_most,
            Some(items) => {
                let items = u32::try_from(items);
                let items = items.map_err(|_| field("Maximum Items is not a number of objects"))?;
                // "The maximum number of object identifiers the server MAY
                // return": it may return fewer.
                items.min(self.settings.locate_most)
            }
        };
        let offset = u64::try_from(request.offset_items.unwrap_or(0))
            .map_err(|_| field("Offset Items is not a number of objects"))?;
        let now = attributes::now();
        let mut search = Search {
            owners: call.permissions.owners_seen(call.client),
            offset,
            limit,
            ..Search::default()
        };
        let most = self.settings.locate_most_attributes;
        if request.attributes.len() > most {
            let why = format!("a search names at most {most} attributes here");
            return Err(refusal(ResultReason::ServerLimitExceeded, why));
        }
        // Finding an object by it says whether a guess of its secret is right, as
        // reading it does.
        if !call.gives_secrets && request.attributes.iter().any(attributes::tells_of_a_secret) {
            let why = "the console does not search by Digest, Input Key Material nor Random: \
                       console.kmip_secret_material";
            return Err(refusal(ResultReason::PermissionDenied, why));
        }
        let mut possible = asked(&request.attributes, &mut search, call.version, now)?;

        // "If omitted, then only on-line objects SHALL be returned."
        let storage = request
            .storage_status_mask
            .unwrap_or(StorageStatusMask::ON_LINE_STORAGE);
        let on_line = storage.contains(StorageStatusMask::ON_LINE_STORAGE);
        let destroyed = storage.contains(StorageStatusMask::DESTROYED_STORAGE);
        search.left_in = match (on_line, destroyed) {
            (true, true) => None,
            (true, false) => Some(ON_LINE.to_vec()),
            (false, true) => Some(DESTROYED.to_vec()),
            // Archived, or of a storage this server does not have.
            (false, false) => Some(Vec::new()),
        };
        possible &= on_line || destroyed;

        // KMIP 3.0, section 6.1.34: "If omitted, then only User Objects
        // SHALL be returned". The System Objects are the users, the groups
        // and the credentials, whose owner is another.
        let class = request.object_class_mask.unwrap_or(ObjectClassMask::USER);
        if !class.contains(ObjectClassMask::USER) {
            search.owners.clear();
        }
        let of_users = users_owner(call.client);
        if class.contains(ObjectClassMask::SYSTEM) && users::manages(call, &of_users) {
            search.owners.push(of_users);
        }
        possible &= !search.owners.is_empty();

        match request.object_group_member.map(|member| member.known()) {
            None => {}
            Some(Some(ObjectGroupMember::GroupMemberFresh)) => {
                // "Matching candidate objects SHALL be fresh objects from
                // the object group": the flag says nothing without a group.
                let grouped = |given: &Given| matches!(given, Given::ObjectGroup(_));
                if !request.attributes.iter().any(grouped) {
                    let why = "Object Group Member is for a search by Object Group";
                    return Err(field(why));
                }
                let fresh = attributes::sought(&Given::Fresh(true))?;
                search.conditions.push(fresh.0);
            }
            // "The default object as defined by server policy", and this
            // server has no policy that makes one object of a group so.
            Some(_) => {
                let why = "this server has no default object in a group";
                return Err(refusal(ResultReason::FeatureNotSupported, why));
            }
        }
        Ok(possible.then_some(search))
    }

    /// A page of a search, and how many objects the whole search finds, if
    /// counting them is within what the server counts.
    fn found(
        &self,
        call: &Call<'_>,
        search: &Search,
    ) -> Result<(Vec<ObjectId>, Option<i32>), Refusal> {
        let most = self.settings.locate_count_most;
        let found = self.transact(|tx| {
            let found = match search.limit {
                0 => Vec::new(),
                _ => tx.find_objects(call.tenant, search)?,
            };
            // A page that is not full is the last one: what was left out
            // and what it has are all there is.
            let length = u64::try_from(found.len()).unwrap_or(u64::MAX);
            let last = length < u64::from(search.limit) && (length > 0 || search.offset == 0);
            let located = match last {
                true => Some(search.offset.saturating_add(length)),
                false => {
                    // One more than it tells: to know that there are more.
                    let counted = tx.count_objects(call.tenant, search, most.saturating_add(1))?;
                    (counted <= most).then_some(u64::from(counted))
                }
            };
            Ok((found, located))
        });
        let (found, located) = found.map_err(|error| {
            log::error!("request {}: the catalogue: {error}", call.correlation);
            catalogue_refusal("the catalogue is not available")
        })?;
        // "A server MAY elect to omit this value from the Response if it
        // is unable or unwilling to determine the total count".
        let located = located.and_then(|located| i32::try_from(located).ok());
        Ok((found, located))
    }
}

/// Reads the attributes of a *Locate* into a search: "Returned objects
/// SHALL match all of the attributes in the request". Answers whether any
/// object can.
pub(super) fn asked(
    given: &[Given],
    search: &mut Search,
    version: Version,
    now: i64,
) -> Result<bool, Refusal> {
    let mut possible = true;
    // The dates of each attribute, to see whether one is a range.
    let mut dates: Vec<(String, Vec<i64>)> = Vec::new();
    for attribute in given {
        match attribute {
            // No identifier has a zero byte, nor can the catalogue be asked
            // for one.
            Given::UniqueIdentifier(Identifier::Id(id)) if id.contains('\0') => possible = false,
            Given::UniqueIdentifier(Identifier::Id(id)) => {
                let id = ObjectId(id.clone());
                possible &= search.id.as_ref().is_none_or(|other| *other == id);
                search.id = Some(id);
            }
            Given::UniqueIdentifier(_) => {
                let why = "this server finds an object by its Unique Identifier";
                return Err(refusal(ResultReason::InvalidAttribute, why));
            }
            Given::ObjectType(object_type) => {
                let other = search.object_type.replace(*object_type);
                possible &= other.is_none_or(|other| other == *object_type);
            }
            Given::State(state) => match state.known() {
                // A state KMIP does not have: no object is in it.
                None => possible = false,
                Some(state) => {
                    let at = StateAt {
                        states: vec![state],
                        now,
                        // The transition only KMIP 3.0 has (section 4.67).
                        protect_stop: version == Version::V3_0,
                    };
                    let other = search.state_at.replace(at.clone());
                    possible &= other.is_none_or(|other| other == at);
                }
            },
            // "A matching candidate object has all of the bits set in its
            // mask that are set in the requested mask, but MAY have
            // additional bits set": two masks ask for the bits of both.
            Given::CryptographicUsageMask(mask) => {
                *search.usage.get_or_insert(0) |= i64::from(mask.bits());
            }
            other => match attributes::sought(other)? {
                (condition, Some(date)) => {
                    match dates.iter_mut().find(|(name, _)| *name == condition.name) {
                        Some((_, of_it)) => of_it.push(date),
                        None => dates.push((condition.name, vec![date])),
                    }
                }
                (condition, None) => search.conditions.push(condition),
            },
        }
    }
    // "If a single instance of a given Date attribute is used in the
    // request ... objects with the same Date attribute"; "if two instances
    // ... objects for which the Date attribute is inside or at a limit of
    // the range"; and "if a Date attribute is set to its largest possible
    // value, then it is equivalent to an undefined attribute".
    for (name, dates) in dates {
        let matches = match dates[..] {
            [i64::MAX] => continue,
            [date] => Match::Number(date),
            [one, other] => Match::Between(one.min(other), one.max(other)),
            _ => {
                let why = format!("{name} is given more than twice: a date, or the two of a range");
                return Err(refusal(ResultReason::InvalidAttribute, why));
            }
        };
        search.conditions.push(Condition { name, matches });
    }
    Ok(possible)
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::attributes::Name;
    use kmipkit::spec::{CryptographicUsageMask, ObjectType};

    use super::*;

    fn read(given: &[Given], version: Version) -> Result<(bool, Search), Refusal> {
        let mut search = Search::default();
        let possible = asked(given, &mut search, version, 100)?;
        Ok((possible, search))
    }

    fn conditions(given: &[Given]) -> Vec<(String, Match)> {
        let (possible, search) = read(given, Version::V2_1).unwrap();
        assert!(possible);
        let conditions = search.conditions.into_iter();
        conditions.map(|one| (one.name, one.matches)).collect()
    }

    #[test]
    fn a_date_is_a_moment_a_range_or_nothing() {
        let date = Given::ActivationDate;
        let named = |matches| vec![("Activation Date".to_owned(), matches)];
        assert_eq!(conditions(&[date(5)]), named(Match::Number(5)));
        // The two of a range, in any order, with what is between them.
        let range = [date(9), Given::Name(Name::new("a")), date(5)];
        let found = conditions(&range);
        assert_eq!(found[0], ("Name".to_owned(), Match::Text("a".to_owned())));
        assert_eq!(found[1..], named(Match::Between(5, 9)));
        // The largest date is no date at all; in a range, it is its end.
        assert_eq!(conditions(&[date(i64::MAX)]), []);
        let open = conditions(&[date(5), date(i64::MAX)]);
        assert_eq!(open, named(Match::Between(5, i64::MAX)));
        let thrice = read(&[date(1), date(2), date(3)], Version::V2_1);
        assert_eq!(thrice.unwrap_err().reason, ResultReason::InvalidAttribute);
        // Each date attribute by itself.
        let two = conditions(&[date(1), Given::DeactivationDate(2)]);
        assert_eq!(two.len(), 2);
    }

    #[test]
    fn a_mask_asks_for_its_bits_and_a_structure_for_itself() {
        let mask = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
        let sign = Given::CryptographicUsageMask(CryptographicUsageMask::SIGN);
        let both = [Given::CryptographicUsageMask(mask), sign];
        let (_, search) = read(&both, Version::V2_1).unwrap();
        let bits = (mask | CryptographicUsageMask::SIGN).bits();
        assert_eq!(search.usage, Some(i64::from(bits)));
        assert!(search.conditions.is_empty());
        let found = conditions(&[Given::Sensitive(true), Given::CryptographicLength(256)]);
        assert_eq!(found[0].1, Match::Number(1));
        assert_eq!(found[1].1, Match::Number(256));
    }

    #[test]
    fn what_the_object_itself_says_is_asked_of_the_object() {
        let key = Given::ObjectType(ObjectType::SymmetricKey.into());
        let id = |id: &str| Given::UniqueIdentifier(Identifier::Id(id.to_owned()));
        let active = Given::State(State::Active.into());
        let (possible, search) = read(&[key.clone(), id("a"), active], Version::V3_0).unwrap();
        assert!(possible && search.conditions.is_empty());
        assert_eq!(search.id, Some(ObjectId("a".to_owned())));
        assert_eq!(search.object_type, Some(ObjectType::SymmetricKey.into()));
        let at = search.state_at.unwrap();
        assert_eq!(
            (at.states, at.now, at.protect_stop),
            (vec![State::Active], 100, true)
        );
        let (_, search) = read(&[Given::State(State::Active.into())], Version::V2_0).unwrap();
        assert!(!search.state_at.unwrap().protect_stop);
        // Two things no object is at once: none is read.
        let certificate = Given::ObjectType(ObjectType::Certificate.into());
        assert!(!read(&[key.clone(), certificate], Version::V2_1).unwrap().0);
        assert!(!read(&[id("a"), id("b")], Version::V2_1).unwrap().0);
        assert!(
            read(&[id("a"), id("a"), key.clone(), key], Version::V2_1)
                .unwrap()
                .0
        );
        // An object named some other way is not what this server finds.
        let by_name = Given::UniqueIdentifier(Identifier::Name("a key".to_owned()));
        let refused = read(&[by_name], Version::V3_0).unwrap_err();
        assert_eq!(refused.reason, ResultReason::InvalidAttribute);
    }
}
