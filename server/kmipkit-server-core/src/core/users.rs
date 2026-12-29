//! *Create Credential*, *Create User* and *Create Group* (KMIP 3.0, sections
//! 6.1.9, 6.1.13 and 6.1.10), who a user that was made is, and its
//! destruction (`docs/decisions/0070-users-made-by-kmip.md`).
//!
//! - **They are objects of the catalogue with an owner that is no client**
//!   ([`users_owner`]). So no operation finds them: each looks for an object
//!   of the client that asks. Those that do ([`manages`]) are named here, and
//!   an operation that is added later is not one of them.
//! - **One transaction.** Nothing of them is in the backend: a cut leaves the
//!   whole object, or none.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::protocol::attributes::{Attribute as Given, Name};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{
    CreateCredentialRequest, CreateGroupRequest, CreateUserRequest, Payload,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{CredentialType, ObjectClass, ObjectType, Operation, ResultReason, State};
use kmipkit::ttlv::Ttlv;

use super::look::{BYTES_OF_A_PAGE, written};
use super::operations::{
    identifier, invalid, missing, name_taken, named, new_id, refusal, room, too_large, visible,
};
use super::{Core, attributes, catalogue_refusal, journal, locate, material, no_tenant, outcome};
use crate::door::clients::UNKNOWN_USER;
use crate::door::users::users_owner;
use crate::door::{Call, MadeUser, PasswordHash, Who};
use crate::store::{
    Attribute, AuditLine, Object, ObjectId, Search, StoreError, Stored, Transaction,
};

/// The longest name of a user, in bytes: what the audit trail keeps of it.
const LONGEST_NAME: usize = 1024;

/// Whether the client may be told of an object of this owner because the
/// request manages its users, whatever its permissions say of the owner. In
/// KMIP 3.0 alone: the others have no word for a user.
pub(super) fn manages(call: &Call<'_>, owner: &str) -> bool {
    let sees = matches!(
        call.item.operation.known(),
        Some(
            Operation::Locate
                | Operation::GetAttributes
                | Operation::GetAttributeList
                | Operation::Destroy
        )
    );
    sees && call.manager.is_some()
        && call.version >= kmipkit::Version::V3_0
        && owner == users_owner(call.client)
}

/// What a request says of a user, a group or a credential.
struct Described {
    name: Option<String>,
    credentials: Vec<ObjectId>,
    groups: Vec<ObjectId>,
    /// Those of its attributes the client gave.
    rows: Vec<Attribute>,
}

fn link(id: &ObjectId, make: fn(Identifier) -> Given) -> Given {
    make(Identifier::Reference(id.0.clone()))
}

fn is_there(object: &Object) -> bool {
    !matches!(
        object.state.known(),
        Some(State::Destroyed | State::DestroyedCompromised) | None
    )
}

/// The objects of the users of this client, in its tenant, of this type, that have this
/// attribute and are not destroyed: two at most.
fn having(
    tx: &mut dyn Transaction,
    (tenant, client): (&str, &str),
    object_type: ObjectType,
    attribute: &Given,
) -> Result<Vec<ObjectId>, StoreError> {
    // What the catalogue cannot keep, nothing in it has.
    let Ok((condition, _)) = attributes::sought(attribute) else {
        return Ok(Vec::new());
    };
    let search = Search {
        owners: vec![users_owner(client)],
        object_type: Some(object_type.into()),
        left_in: Some(locate::ON_LINE.to_vec()),
        conditions: vec![condition],
        limit: 2,
        ..Search::default()
    };
    tx.find_objects(tenant, &search)
}

/// An object of the users of this client that is not destroyed.
fn of_users(
    tx: &mut dyn Transaction,
    (tenant, client): (&str, &str),
    id: &ObjectId,
) -> Result<Option<Object>, StoreError> {
    let object = tx.object(tenant, id)?.map(|stored| stored.object);
    let owner = users_owner(client);
    Ok(object.filter(|object| object.owner == owner && is_there(object)))
}

fn of_type(object: &Object, object_type: ObjectType) -> bool {
    object.object_type == object_type
}

impl Core {
    /// *Create Credential*, of a password or of a certificate.
    pub(super) fn create_credential(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = CreateCredentialRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                let described = self.described(call, &request.attributes, &[])?;
                let of = request.credential_type;
                Ok((of, described, credential(of, &request.credential)?))
            });
        let (of, described, credential) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let mut said = vec![Given::CredentialType(of)];
        said.extend(credential.said);
        let digest = said.iter().find(|said| matches!(said, Given::Digest(_)));
        let digest = digest.cloned();
        let clients = call.manager.map(|manager| manager.clients());
        self.make(
            call,
            credential.object_type,
            described,
            said,
            credential.kept,
            |tx| {
                // A certificate says who a connection is of: it is of one, in
                // all the tenants (decision 0089, point 6).
                for client in clients.iter().flatten() {
                    if let Some(digest) = &digest
                        && !having(tx, *client, ObjectType::Certificate, digest)?.is_empty()
                    {
                        let why = "this certificate is a credential already";
                        return Ok(Err(refusal(ResultReason::InvalidField, why)));
                    }
                }
                Ok(Ok(()))
            },
        )
    }

    /// *Create Group*: a name. What its users may do is written in the
    /// configuration, and nowhere else.
    pub(super) fn create_group(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = CreateGroupRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| self.described(call, &request.attributes, &[]))
            .and_then(|described| match described.name {
                Some(_) => Ok(described),
                None => Err(missing("a group", "Name")),
            });
        let described = match read {
            Ok(described) => described,
            Err(refused) => return self.refuse(call, refused),
        };
        self.make(call, ObjectType::Group, described, Vec::new(), None, |_| {
            Ok(Ok(()))
        })
    }

    /// *Create User*: a name, its credentials and its groups, which are there
    /// already.
    pub(super) fn create_user(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let links = ["Credential Link", "Group Link"];
        let read = CreateUserRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| self.described(call, &request.attributes, &links))
            .and_then(|described| {
                let taken = |name: &str| {
                    // A user of the file always wins: this one would be nobody.
                    name == UNKNOWN_USER || call.manager.is_some_and(|all| all.has_user(name))
                };
                match &described.name {
                    None => Err(missing("a user", "Name")),
                    // KMIP 3.0, table 3: a user has a Credential Link.
                    Some(_) if described.credentials.is_empty() => {
                        Err(missing("a user", "Credential Link"))
                    }
                    Some(name) if taken(name) => Err(name_taken()),
                    Some(_) => Ok(described),
                }
            });
        let described = match read {
            Ok(described) => described,
            Err(refused) => return self.refuse(call, refused),
        };
        let (credentials, groups) = (described.credentials.clone(), described.groups.clone());
        let client = (call.tenant, call.client);
        self.make(call, ObjectType::User, described, Vec::new(), None, |tx| {
            let refused = |why| Ok(Err(refusal(ResultReason::InvalidAttributeValue, why)));
            let mut passwords = 0;
            for id in &credentials {
                match of_users(tx, client, id)? {
                    Some(object) if of_type(&object, ObjectType::PasswordCredential) => {
                        passwords += 1;
                    }
                    Some(object) if of_type(&object, ObjectType::Certificate) => {}
                    _ => return refused("a Credential Link names no credential"),
                }
                let of = link(id, Given::CredentialLink);
                if !having(tx, client, ObjectType::User, &of)?.is_empty() {
                    return refused("a Credential Link names the credential of another user");
                }
            }
            if passwords > 1 {
                return refused("a user has one password at most here");
            }
            for id in &groups {
                let group = of_users(tx, client, id)?;
                if !group.is_some_and(|object| of_type(&object, ObjectType::Group)) {
                    return refused("a Group Link names no group");
                }
            }
            Ok(Ok(()))
        })
    }

    /// Reads the attributes of a request. `links` are those it may have besides
    /// a name and what a person writes for another.
    fn described(
        &self,
        call: &Call<'_>,
        given: &[Given],
        links: &[&str],
    ) -> Result<Described, Refusal> {
        // The door let it in, and this holds without it.
        if call.manager.is_none() {
            let why = "only a user of the configuration file manages users";
            return Err(refusal(ResultReason::PermissionDenied, why));
        }
        super::operations::few(given.len(), &self.settings)?;
        let (mut credentials, mut groups) = (Vec::new(), Vec::new());
        let mut others = Vec::new();
        for attribute in given {
            let (ids, id) = match attribute {
                Given::CredentialLink(id) if !links.is_empty() => (&mut credentials, id),
                Given::GroupLink(id) if !links.is_empty() => (&mut groups, id),
                Given::Name(_)
                | Given::Comment(_)
                | Given::Description(_)
                | Given::ContactInformation(_) => {
                    others.push(attribute.clone());
                    continue;
                }
                _ => {
                    let mut taken = vec!["Name", "Comment", "Description", "Contact Information"];
                    taken.extend(links);
                    let why = format!("the attributes taken here are {}", taken.join(", "));
                    return Err(refusal(ResultReason::UnsupportedAttribute, why));
                }
            };
            let id = match id {
                Identifier::Reference(id) => Identifier::Id(id.clone()),
                other => other.clone(),
            };
            let id = named(call, Some(id))
                .map_err(|refused| refusal(ResultReason::InvalidAttributeValue, refused.message))?;
            if ids.contains(&id) {
                let why = "a link is given twice";
                return Err(refusal(ResultReason::InvalidAttributeValue, why));
            }
            ids.push(id);
        }
        let mut name = None;
        for given in &others {
            let Given::Name(given) = given else { continue };
            if name.replace(given.value.clone()).is_some() {
                let why = "a user, a group and a credential have one Name";
                return Err(refusal(ResultReason::AttributeSingleValued, why));
            }
            if given.value.is_empty() || given.value.len() > LONGEST_NAME {
                let why = format!("a Name here has from 1 to {LONGEST_NAME} bytes");
                return Err(refusal(ResultReason::InvalidAttributeValue, why));
            }
        }
        let mut rows = Vec::new();
        for given in attributes::given(&others)? {
            rows.push(attributes::kept(&given)?);
        }
        for id in &credentials {
            rows.push(attributes::kept(&link(id, Given::CredentialLink))?);
        }
        for id in &groups {
            rows.push(attributes::kept(&link(id, Given::GroupLink))?);
        }
        room(&rows, &self.settings)?;
        Ok(Described {
            name,
            credentials,
            groups,
            rows,
        })
    }

    /// Adds the object, if `allowed` says so in the same transaction, with
    /// its line of the audit trail.
    fn make(
        &self,
        call: &mut Call<'_>,
        object_type: ObjectType,
        described: Described,
        said: Vec<Given>,
        kept: Option<Vec<u8>>,
        allowed: impl Fn(&mut dyn Transaction) -> Result<Result<(), Refusal>, StoreError>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let made = new_id().and_then(|id| {
            let payload = vec![identifier(&id, call.version)?];
            // Asked before anything changes (decision 0013, point 8).
            if !call.fits(&payload) {
                return Err(too_large());
            }
            let now = attributes::now();
            let short = openssl::sha::sha256(id.0.as_bytes()).to_vec();
            let mut rows = Vec::new();
            for given in [
                Given::InitialDate(now),
                Given::LastChangeDate(now),
                Given::ShortUniqueIdentifier(short),
                Given::ObjectClass(ObjectClass::System.into()),
            ]
            .iter()
            .chain(&said)
            {
                rows.push(attributes::kept(given)?);
            }
            rows.extend(described.rows);
            let object = Object {
                id,
                object_type: object_type.into(),
                state: State::PreActive.into(),
                owner: users_owner(call.client),
                key: None,
                class: None,
                format: None,
                public: kept,
                label: None,
                attributes: rows,
            };
            Ok((payload, object))
        });
        let (payload, object) = match made {
            Ok(made) => made,
            Err(refused) => return self.refuse(call, refused),
        };
        let (line, tenant) = (done_line(call, Some(&object.id)), call.tenant);
        let done = self.transact(|tx| {
            if let Err(refused) = allowed(tx)? {
                return Ok(Err(refused));
            }
            tx.insert_object(tenant, &object)?;
            tx.audit(tenant, std::slice::from_ref(&line))?;
            Ok(Ok(()))
        });
        match done {
            Ok(Ok(())) => {}
            Ok(Err(refused)) => return self.refuse(call, refused),
            // Nothing of the transaction was saved, its line neither.
            Err(StoreError::NameTaken) => return self.refuse(call, name_taken()),
            Err(StoreError::NoTenant) => return self.refuse(call, no_tenant()),
            Err(error) => {
                // The object and its line are saved together or not at all, and
                // a commit that is cut does not say which.
                log::error!("request {}: the catalogue: {error}", call.correlation);
                return Err(catalogue_refusal("the catalogue is not available"));
            }
        }
        *call.placeholder = Some(object.id.0);
        Ok(payload)
    }

    /// Whether the object is one of those of the users of the client, and the
    /// request may destroy it. An error when the catalogue does not say: it is
    /// not destroyed then as an object of the client would be.
    pub(super) fn is_of_users(&self, call: &Call<'_>, id: &ObjectId) -> Result<bool, Refusal> {
        if call.manager.is_none() {
            return Ok(false);
        }
        match self.look(call, id) {
            Ok(stored) => Ok(manages(call, &stored.object.owner)),
            Err(refused) if refused.reason == ResultReason::ObjectNotFound => Ok(false),
            Err(refused) => Err(refused),
        }
    }

    /// *Destroy* of a user, a group or a credential: it is nobody's from now
    /// on, and the hash of a password is gone. What a user has is destroyed
    /// after the user: one that had a certificate and a password would be left
    /// with one of the two.
    pub(super) fn destroy_made(&self, call: &Call<'_>, id: &ObjectId) -> Result<(), Refusal> {
        let (tenant, client) = (call.tenant, call.client);
        let done = self.transact(|tx| {
            let stored = tx.object(tenant, id)?;
            let object = match unmade(call, stored.as_ref()) {
                Ok(object) => object,
                Err(refused) => return Ok(Err(refused)),
            };
            for make in [Given::CredentialLink, Given::GroupLink] {
                if !having(tx, (tenant, client), ObjectType::User, &link(id, make))?.is_empty() {
                    let why = "a user has this: destroy the user first";
                    return Ok(Err(refusal(ResultReason::PermissionDenied, why)));
                }
            }
            let version = stored.as_ref().map_or(0, |stored| stored.version);
            tx.replace_object(tenant, version, &object)?;
            tx.audit(tenant, &[done_line(call, Some(id))])?;
            Ok(Ok(()))
        });
        match done {
            Ok(Ok(())) => Ok(()),
            Ok(Err(refused)) => self.answer(call, id, Err(refused)),
            Err(error) => {
                log::error!("request {}: the catalogue: {error}", call.correlation);
                let why = "the catalogue failed: read the object to see whether it changed";
                Err(catalogue_refusal(why))
            }
        }
    }

    /// The user that is this one, if there is one and no more.
    pub(super) fn find_user(
        &self,
        clients: &[(&str, &str)],
        who: &Who<'_>,
    ) -> Result<Option<MadeUser>, Refusal> {
        self.transact(|tx| who_is(tx, clients, who))
            .map_err(|error| {
                log::error!("the users of the catalogue: {error}");
                catalogue_refusal("the catalogue is not available")
            })
    }

    /// The users of a client that KMIP made and are not destroyed, the newest
    /// first: `most` at most, after this one; and the last of them, if there may be more.
    /// A page of users with many groups ends before: there is one user at least.
    /// `client`: after its tenant.
    pub fn made_users(
        &self,
        client: (&str, &str),
        after: Option<&ObjectId>,
        most: u32,
    ) -> Result<(Vec<SeenUser>, Option<ObjectId>), StoreError> {
        let search = Search {
            owners: vec![users_owner(client.1)],
            object_type: Some(ObjectType::User.into()),
            left_in: Some(locate::ON_LINE.to_vec()),
            after: after.cloned(),
            // One more, to know whether there are more.
            limit: most.saturating_add(1),
            ..Search::default()
        };
        self.transact(|tx| {
            let mut seen: Vec<SeenUser> = Vec::new();
            let (mut groups, mut bytes, mut last) = (0, 0, None);
            for (number, id) in tx.find_objects(client.0, &search)?.into_iter().enumerate() {
                if number == most as usize {
                    return Ok((seen, last));
                }
                if let Some(user) = see_user(tx, client, id.clone())? {
                    groups += user.groups.len();
                    bytes += user
                        .groups
                        .iter()
                        .map(|group| written(group))
                        .sum::<usize>();
                    if !seen.is_empty() && (groups > GROUPS_OF_A_PAGE || bytes > BYTES_OF_A_PAGE) {
                        return Ok((seen, last));
                    }
                    seen.push(user);
                }
                last = Some(id);
            }
            Ok((seen, None))
        })
    }
}

/// How many groups the users of a page have, if it has more than one: each is looked
/// up.
const GROUPS_OF_A_PAGE: usize = 1000;

/// A user made by KMIP, for who looks at them: nothing of what it proves to be
/// it with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenUser {
    /// Its *Unique Identifier*.
    pub id: ObjectId,
    /// Its *Name*.
    pub name: String,
    /// The names of its groups that are not destroyed.
    pub groups: Vec<String>,
    /// Whether a password is a credential of it.
    pub has_password: bool,
    /// Whether a certificate is.
    pub has_certificate: bool,
    /// When it was made.
    pub made_at: SystemTime,
}

/// The user that is this one, if there is one and no more.
pub(super) fn who_is(
    tx: &mut dyn Transaction,
    clients: &[(&str, &str)],
    who: &Who<'_>,
) -> Result<Option<MadeUser>, StoreError> {
    let mut found = Vec::new();
    // One search for each client: one of several owners reads every object of
    // the catalogue.
    for client in clients.iter().copied() {
        match who {
            Who::Name(name) => {
                let name = Given::Name(Name::new(*name));
                let users = having(tx, client, ObjectType::User, &name)?;
                found.extend(users.into_iter().map(|user| (client, user)));
            }
            Who::Certificate(hash) => {
                let digest = material::certificate_digest(hash.to_vec());
                for of in having(tx, client, ObjectType::Certificate, &digest)? {
                    let of = link(&of, Given::CredentialLink);
                    let users = having(tx, client, ObjectType::User, &of)?;
                    found.extend(users.into_iter().map(|user| (client, user)));
                }
            }
        }
    }
    match &found[..] {
        [(client, user)] => read_user(tx, *client, user),
        // Two would not say who asks: the rules let nobody make them.
        _ => Ok(None),
    }
}

fn unreadable(id: &ObjectId) -> StoreError {
    StoreError::Invalid(format!("the user {} cannot be read", id.0))
}

/// The *Name* of a group.
fn name_of(group: &Object) -> Result<Option<String>, Refusal> {
    let mut given = attributes::read_all(group)?.into_iter();
    Ok(given.find_map(|given| match given {
        Given::Name(name) => Some(name.value),
        _ => None,
    }))
}

/// A user as it is written, also one that nobody can come in as.
fn see_user(
    tx: &mut dyn Transaction,
    client: (&str, &str),
    id: ObjectId,
) -> Result<Option<SeenUser>, StoreError> {
    let Some(object) = of_users(tx, client, &id)? else {
        return Ok(None);
    };
    let mut user = SeenUser {
        id,
        name: String::new(),
        groups: Vec::new(),
        has_password: false,
        has_certificate: false,
        made_at: UNIX_EPOCH,
    };
    for given in attributes::read_all(&object).map_err(|_| unreadable(&user.id))? {
        match given {
            Given::Name(name) => user.name = name.value,
            Given::InitialDate(at) => {
                let since = Duration::from_secs(u64::try_from(at).unwrap_or_default());
                user.made_at = UNIX_EPOCH + since;
            }
            Given::CredentialLink(Identifier::Reference(id)) => {
                if let Some(credential) = of_users(tx, client, &ObjectId(id))? {
                    let is_certificate = of_type(&credential, ObjectType::Certificate);
                    user.has_certificate |= is_certificate;
                    user.has_password |= !is_certificate;
                }
            }
            Given::GroupLink(Identifier::Reference(id)) => {
                if let Some(group) = of_users(tx, client, &ObjectId(id))? {
                    let name = name_of(&group).map_err(|_| unreadable(&user.id))?;
                    user.groups.extend(name);
                }
            }
            _ => {}
        }
    }
    Ok(Some(user))
}

/// A user, with what its links name. One whose credential is not there is
/// nobody, and not a user that needs one less.
fn read_user(
    tx: &mut dyn Transaction,
    client: (&str, &str),
    id: &ObjectId,
) -> Result<Option<MadeUser>, StoreError> {
    let unreadable = |_| unreadable(id);
    let Some(object) = of_users(tx, client, id)? else {
        return Ok(None);
    };
    let mut user = MadeUser {
        client: client.1.to_owned(),
        name: String::new(),
        password: None,
        has_certificate: false,
        groups: Vec::new(),
    };
    for given in attributes::read_all(&object).map_err(unreadable)? {
        match given {
            Given::Name(name) => user.name = name.value,
            Given::CredentialLink(Identifier::Reference(id)) => {
                match of_users(tx, client, &ObjectId(id))? {
                    Some(of) if of_type(&of, ObjectType::Certificate) => {
                        user.has_certificate = true;
                    }
                    Some(of) => {
                        let hash = of.public.and_then(|hash| String::from_utf8(hash).ok());
                        let hash = hash.and_then(|hash| PasswordHash::parse(&hash).ok());
                        user.password = Some(hash.ok_or(()).map_err(unreadable_hash)?);
                    }
                    None => return Ok(None),
                }
            }
            Given::GroupLink(Identifier::Reference(id)) => {
                if let Some(group) = of_users(tx, client, &ObjectId(id))? {
                    user.groups.extend(name_of(&group).map_err(unreadable)?);
                }
            }
            _ => {}
        }
    }
    Ok(
        (!user.name.is_empty() && (user.has_certificate || user.password.is_some()))
            .then_some(user),
    )
}

fn unreadable_hash((): ()) -> StoreError {
    StoreError::Invalid("the hash of a password cannot be read".to_owned())
}

/// The object of a *Destroy*, as it is afterwards.
fn unmade(call: &Call<'_>, stored: Option<&Stored>) -> Result<Object, Refusal> {
    let mut object = visible(call, stored)?.clone();
    if !is_there(&object) {
        let why = "the object is destroyed already";
        return Err(refusal(ResultReason::ObjectDestroyed, why));
    }
    journal::destroyed_now(&mut object)?;
    Ok(object)
}

pub(super) fn done_line(call: &Call<'_>, id: Option<&ObjectId>) -> AuditLine {
    AuditLine {
        request: call.request,
        client: Some(call.client.to_owned()),
        user: call.user.map(str::to_owned),
        door: Some(call.door.text().to_owned()),
        operation: call.item.operation.to_string(),
        object: id.cloned(),
        outcome: Some(outcome(None)),
    }
}

/// A credential, as the catalogue keeps it.
struct Kept {
    object_type: ObjectType,
    /// The hash of a password, as the configuration file has one, or the
    /// certificate.
    kept: Option<Vec<u8>>,
    said: Vec<Given>,
}

fn credential(of: Enumerated<CredentialType>, credential: &ManagedObject) -> Result<Kept, Refusal> {
    match (of.known(), credential) {
        (Some(CredentialType::Password), ManagedObject::PasswordCredential(given)) => {
            // KMIP 3.0, section 2.1.3: a password in the clear, or salted. One
            // salted elsewhere would be checked as whoever salted it chose.
            let password = given.password.as_ref().filter(|_| {
                given.password_salt.is_none()
                    && given.password_salt_algorithm.is_none()
                    && given.salted_password.is_none()
                    && given.iteration_count.is_none()
            });
            let password = password.ok_or_else(|| {
                let why = "this server takes a password in the clear, and salts it itself";
                refusal(ResultReason::FeatureNotSupported, why)
            })?;
            let hash = PasswordHash::of(password.as_str())
                .map_err(|why| refusal(ResultReason::InvalidField, why))?;
            Ok(Kept {
                object_type: ObjectType::PasswordCredential,
                kept: Some(hash.text().into_bytes()),
                said: Vec::new(),
            })
        }
        (Some(CredentialType::Certificate), ManagedObject::Certificate(_)) => {
            let brought = material::brought(credential)?;
            Ok(Kept {
                object_type: ObjectType::Certificate,
                kept: Some(brought.shell),
                said: brought.said,
            })
        }
        (Some(CredentialType::Password | CredentialType::Certificate), _) => {
            let why = "the credential is not of its Credential Type";
            Err(refusal(ResultReason::InvalidField, why))
        }
        _ => {
            let why = "the credentials of this server are a password and a certificate";
            Err(refusal(ResultReason::FeatureNotSupported, why))
        }
    }
}
