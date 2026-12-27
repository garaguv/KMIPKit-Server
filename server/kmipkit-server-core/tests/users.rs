//! The users a client makes with KMIP 3.0, through the door and on a real
//! catalogue: who makes them, what they may do, who sees them, and what a cut
//! leaves (decision 0070).

use kmipkit::protocol::credential::{Credential, Ticket};
use kmipkit::protocol::objects::{Certificate, PasswordCredential};
use kmipkit::protocol::operations::{
    CreateCredentialRequest, CreateGroupRequest, CreateUserRequest, LoginRequest, LoginResponse,
    QueryResponse,
};
use kmipkit::spec::{
    CertificateType, CredentialType, ObjectClass, ObjectClassMask, StorageStatusMask,
};
use kmipkit_server_core::door::certificates::Identity;
use kmipkit_server_core::door::{Clients, PasswordHash};

mod lab;
use lab::*;

const V: Version = Version::V3_0;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
/// The user of the file.
const ADMIN: Option<(&str, &str)> = Some(("admin", "the password of the file"));
/// What the group `makers` may.
const MAKERS: [Operation; 5] = [
    Operation::Create,
    Operation::Locate,
    Operation::GetAttributes,
    Operation::GetAttributeList,
    Operation::Destroy,
];

fn all() -> Vec<Operation> {
    Operation::ENTRIES.iter().map(|entry| entry.item).collect()
}

/// A door on the core of a lab. The clients `house` and `next` have the user
/// of the file and may have others; `off` has the user alone.
struct House {
    lab: Lab,
    desk: Desk,
}

fn desk(lab: &Lab) -> Desk {
    let (mut clients, mut permissions) = (Clients::default(), WrittenPermissions::default());
    let (name, password) = ADMIN.unwrap();
    for client in ["house", "next", "off"] {
        let hash = PasswordHash::of(password).unwrap();
        clients.add_user(client, name, hash).unwrap();
        // Of the operations of its groups, one is not of the client.
        let but_get = all().into_iter().filter(|one| *one != Operation::Get);
        permissions.allow(client, but_get.collect());
        if client != "off" {
            let mut makers = MAKERS.to_vec();
            makers.extend([Operation::Get, Operation::Login]);
            clients.allow_made_users(client, vec![("makers".to_owned(), makers)]);
        }
    }
    let core = Box::new(Arc::clone(&lab.core));
    Desk::with_users(clients, Box::new(permissions), core)
}

impl House {
    fn new() -> House {
        let lab = Lab::new();
        let desk = desk(&lab);
        House { lab, desk }
    }

    fn restart(&mut self) {
        self.lab.restart();
        self.desk = desk(&self.lab);
    }

    fn send(
        &self,
        client: &str,
        certificate: Option<[u8; 32]>,
        user: Option<(&str, &str)>,
        mut request: RequestMessage,
    ) -> ResponseMessage {
        request.header.credentials = user
            .map(|(username, password)| Credential::UsernameAndPassword {
                username: username.to_owned(),
                password: Some(password.to_owned().into()),
            })
            .into_iter()
            .collect();
        self.sent(client, certificate, &request)
    }

    /// The same, with the credentials the request has.
    fn sent(
        &self,
        client: &str,
        certificate: Option<[u8; 32]>,
        request: &RequestMessage,
    ) -> ResponseMessage {
        let identity = certificate.unwrap_or([7; 32]);
        let identity = Client::new(client, identity, "CN=a client", "CN=the authority");
        let bytes = ttlv::encode(&request.encode().unwrap()).unwrap();
        let answer = self.desk.answer_to(&identity, certificate, &bytes);
        ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap()
    }

    fn ask(
        &self,
        user: Option<(&str, &str)>,
        version: Version,
        item: RequestBatchItem,
    ) -> Answer<Vec<ttlv::Ttlv>> {
        let request = RequestMessage::new(version, vec![item]);
        answer_of(&self.send("house", None, user, request), 0)
    }

    /// Makes something as the user of the file.
    fn make(&self, item: RequestBatchItem) -> Answer<String> {
        self.ask(ADMIN, V, item).map(|fields| id_of(&fields))
    }

    fn password(&self, password: &str) -> String {
        self.make(password_item(password)).unwrap()
    }

    fn group(&self, name: &str) -> String {
        self.make(group_item(named(name))).unwrap()
    }

    fn user(&self, name: &str, links: &[Attribute]) -> Answer<String> {
        self.make(user_item(name, links))
    }

    fn destroy(&self, id: &str) -> Answer<()> {
        self.ask(ADMIN, V, destroy_item(V, Some(id))).map(drop)
    }

    /// The system objects the user finds, destroyed or not.
    fn system(&self, user: Option<(&str, &str)>) -> Answer<Vec<String>> {
        let request = LocateRequest {
            object_class_mask: Some(ObjectClassMask::SYSTEM),
            storage_status_mask: Some(
                StorageStatusMask::ON_LINE_STORAGE | StorageStatusMask::DESTROYED_STORAGE,
            ),
            ..locate_request(Vec::new())
        };
        let item = RequestBatchItem::new(Operation::Locate, request.encode(V).unwrap());
        let fields = self.ask(user, V, item)?;
        Ok(ids_of(&fields))
    }
}

fn ids_of(fields: &[ttlv::Ttlv]) -> Vec<String> {
    let ids = fields
        .iter()
        .filter(|field| field.tag == Tag::UniqueIdentifier);
    ids.map(|id| match Identifier::decode(id, V) {
        Ok(Identifier::Id(id)) => id,
        other => panic!("{other:?}"),
    })
    .collect()
}

fn id_of(fields: &[ttlv::Ttlv]) -> String {
    ids_of(fields).pop().unwrap()
}

fn named(name: &str) -> Vec<Attribute> {
    vec![Attribute::Name(Name::new(name))]
}

fn credential_of(id: &str) -> Attribute {
    Attribute::CredentialLink(Identifier::Reference(id.to_owned()))
}

fn in_group(id: &str) -> Attribute {
    Attribute::GroupLink(Identifier::Reference(id.to_owned()))
}

fn item(operation: Operation, request: &impl Payload) -> RequestBatchItem {
    RequestBatchItem::new(operation, request.encode(V).unwrap())
}

fn credential_item(
    of: CredentialType,
    credential: ManagedObject,
    attributes: Vec<Attribute>,
) -> RequestBatchItem {
    let request = CreateCredentialRequest {
        credential_type: of.into(),
        attributes,
        credential,
    };
    item(Operation::CreateCredential, &request)
}

fn in_the_clear(password: &str) -> PasswordCredential {
    PasswordCredential {
        password: Some(password.to_owned().into()),
        password_salt: None,
        password_salt_algorithm: None,
        salted_password: None,
        iteration_count: None,
    }
}

fn password_item(password: &str) -> RequestBatchItem {
    let credential = ManagedObject::PasswordCredential(in_the_clear(password));
    credential_item(CredentialType::Password, credential, Vec::new())
}

fn certificate_item(der: &[u8]) -> RequestBatchItem {
    let certificate = Certificate::new(CertificateType::X509, der.to_vec());
    let credential = ManagedObject::Certificate(certificate);
    credential_item(CredentialType::Certificate, credential, Vec::new())
}

fn group_item(attributes: Vec<Attribute>) -> RequestBatchItem {
    item(Operation::CreateGroup, &CreateGroupRequest { attributes })
}

fn user_item(name: &str, links: &[Attribute]) -> RequestBatchItem {
    let mut attributes = named(name);
    attributes.extend_from_slice(links);
    item(Operation::CreateUser, &CreateUserRequest { attributes })
}

/// A certificate in DER, and its SHA-256.
fn certificate(name: &str) -> (Vec<u8>, [u8; 32]) {
    let identity = Identity::authority(name, (-1, 1)).unwrap();
    let der = identity.certificate().to_der().unwrap();
    let hash = openssl::sha::sha256(&der);
    (der, hash)
}

const NOBODY: ResultReason = ResultReason::AuthenticationNotSuccessful;
const DENIED: ResultReason = ResultReason::PermissionDenied;

#[test]
fn a_user_may_what_its_group_may_and_with_no_group_nothing() {
    let house = House::new();
    let makers = house.group("makers");
    // Nothing is written for this one.
    let others = house.group("others");
    let ana = Some(("ana", "the password of ana"));
    let bo = Some(("bo", "the password of bo"));
    let links = [
        credential_of(&house.password("the password of ana")),
        in_group(&makers),
    ];
    house.user("ana", &links).unwrap();
    let links = [
        credential_of(&house.password("the password of bo")),
        in_group(&others),
    ];
    house.user("bo", &links).unwrap();
    let cy = Some(("cy", "the password of cy"));
    house
        .user(
            "cy",
            &[credential_of(&house.password("the password of cy"))],
        )
        .unwrap();

    for version in VERSIONS {
        house.ask(ana, version, create_item(version)).unwrap();
        let query = QueryRequest {
            query_functions: vec![QueryFunction::QueryOperations.into()],
            ..QueryRequest::default()
        };
        let query = || RequestBatchItem::new(Operation::Query, query.encode(version).unwrap());
        // The client may, and it is not written for the group.
        assert_eq!(house.ask(ana, version, query()), Err(DENIED));
        // It is written for the group, and the client may not.
        let get = get_item(version, Some("any"), None);
        assert_eq!(house.ask(ana, version, get), Err(DENIED));
        for user in [bo, cy] {
            assert_eq!(house.ask(user, version, create_item(version)), Err(DENIED));
            assert_eq!(house.ask(user, version, query()), Err(DENIED));
        }
        for wrong in [
            Some(("ana", "the password of bo")),
            Some(("ana", "")),
            Some(("dee", "the password of ana")),
            Some(("zero\0", "the password of ana")),
            None,
        ] {
            assert_eq!(house.ask(wrong, version, create_item(version)), Err(NOBODY));
        }
    }
    // A user is of the client that made it, and of no other.
    let request = || RequestMessage::new(V, vec![create_item(V)]);
    assert_eq!(
        answer_of(&house.send("next", None, ana, request()), 0),
        Err(NOBODY)
    );
    house.lab.settled();
}

#[test]
fn only_a_user_of_the_file_makes_users_and_only_where_it_is_on() {
    let house = House::new();
    let makers = house.group("makers");
    let ana = Some(("ana", "the password of ana"));
    let links = [
        credential_of(&house.password("the password of ana")),
        in_group(&makers),
    ];
    house.user("ana", &links).unwrap();
    let made = house.system(ADMIN).unwrap();
    assert_eq!(made.len(), 3);

    let items = || {
        [
            password_item("a good password"),
            group_item(named("a group")),
            user_item("x", &links),
        ]
    };
    for asked in items() {
        assert_eq!(house.ask(ana, V, asked.clone()), Err(DENIED));
        assert_eq!(house.ask(None, V, asked.clone()), Err(NOBODY));
        let request = || RequestMessage::new(V, vec![asked.clone()]);
        let off = answer_of(&house.send("off", None, ADMIN, request()), 0);
        assert_eq!(off, Err(ResultReason::OperationNotSupported));
        // A client nothing is written for.
        assert_eq!(
            answer_of(&house.send("stranger", None, None, request()), 0),
            Err(DENIED)
        );
    }
    // Nor does one see what another made, with the operations its group has.
    assert_eq!(house.system(ana).unwrap(), [""; 0]);
    let missing = Err(ResultReason::ObjectNotFound);
    for id in &made {
        assert_eq!(
            house
                .ask(ana, V, get_attributes_item(V, Some(id), &[]))
                .map(drop),
            missing
        );
        assert_eq!(
            house.ask(ana, V, destroy_item(V, Some(id))).map(drop),
            missing
        );
        let request = RequestMessage::new(V, vec![destroy_item(V, Some(id))]);
        let next = house.send("next", None, ADMIN, request);
        assert_eq!(answer_of(&next, 0).map(drop), missing);
    }
    assert_eq!(house.system(ADMIN).unwrap(), made);
    // A link to what another client made says what one to nothing does.
    let next = |item| house.send("next", None, ADMIN, RequestMessage::new(V, vec![item]));
    let theirs = answer_of(&next(password_item("the password of next")), 0).unwrap();
    let theirs = credential_of(&id_of(&theirs));
    for id in &made {
        for (kind, own) in [
            (credential_of as fn(&str) -> Attribute, None),
            (in_group, Some(theirs.clone())),
        ] {
            let user = |id: &str| {
                let links: Vec<_> = own.clone().into_iter().chain([kind(id)]).collect();
                next(user_item("theirs", &links)).batch_items
            };
            let answer = user(id);
            assert_eq!(answer, user("no such object"));
            let refused = Some(ResultReason::InvalidAttributeValue.into());
            assert_eq!(answer[0].result_reason, refused);
        }
    }

    // Query says it to the client that may have them, in the version that has
    // the operations.
    for (client, version, says) in [
        ("house", Version::V3_0, true),
        ("house", Version::V2_1, false),
        ("house", Version::V2_0, false),
        ("off", Version::V3_0, false),
    ] {
        let functions = vec![
            QueryFunction::QueryOperations.into(),
            QueryFunction::QueryObjects.into(),
        ];
        let query = QueryRequest {
            query_functions: functions,
            ..QueryRequest::default()
        }
        .encode(version)
        .unwrap();
        let item = RequestBatchItem::new(Operation::Query, query);
        let answer = house.send(client, None, None, RequestMessage::new(version, vec![item]));
        let answer = answer_of(&answer, 0).unwrap();
        let answer = QueryResponse::decode(&answer, version).unwrap();
        for operation in kmipkit_server_core::door::MAKE_USERS {
            assert_eq!(
                answer.operations.contains(&operation.into()),
                says,
                "{client} {version}"
            );
        }
        assert_eq!(answer.object_types.contains(&ObjectType::User.into()), says);
    }
}

#[test]
fn what_was_made_is_seen_and_undone_and_nothing_else_is_done_to_it() {
    let house = House::new();
    let (group, secret) = (house.group("makers"), "the password of ana");
    let credential = house.password(secret);
    let links = [credential_of(&credential), in_group(&group)];
    let user = house.user("ana", &links).unwrap();
    assert_eq!(
        house.system(ADMIN).unwrap(),
        [&*user, &*credential, &*group]
    );
    // An ordinary search finds none of them (section 6.1.34).
    let plain = RequestBatchItem::new(
        Operation::Locate,
        locate_request(Vec::new()).encode(V).unwrap(),
    );
    assert_eq!(ids_of(&house.ask(ADMIN, V, plain).unwrap()), [""; 0]);

    let said = |id: &str| {
        let fields = house
            .ask(ADMIN, V, get_attributes_item(V, Some(id), &[]))
            .unwrap();
        GetAttributesResponse::decode(&fields, V)
            .unwrap()
            .attributes
    };
    // What table 3 and table 6 of the specification require of each.
    let system = Attribute::ObjectClass(ObjectClass::System.into());
    let of_user = said(&user);
    for has in [
        system.clone(),
        Attribute::ObjectType(ObjectType::User.into()),
        Attribute::Name(Name::new("ana")),
        credential_of(&credential),
        in_group(&group),
    ] {
        assert!(of_user.contains(&has), "{has:?} in {of_user:?}");
    }
    let of_credential = said(&credential);
    let of = Attribute::CredentialType(CredentialType::Password.into());
    assert!(of_credential.contains(&system) && of_credential.contains(&of));
    let whole = format!("{of_credential:?}");
    assert!(!whole.contains(secret) && !whole.contains("pbkdf2"));

    // In KMIP 2.x there is no such thing.
    let missing = Err(ResultReason::ObjectNotFound);
    for version in [Version::V2_0, Version::V2_1] {
        for id in [&user, &credential, &group] {
            let item = get_attributes_item(version, Some(id), &[]);
            assert_eq!(house.ask(ADMIN, version, item).map(drop), missing);
            let item = destroy_item(version, Some(id));
            assert_eq!(house.ask(ADMIN, version, item).map(drop), missing);
        }
    }
    // Every other operation finds nothing there.
    for id in [&user, &credential, &group] {
        for item in [
            activate_item(V, Some(id)),
            obliterate_item(V, id),
            check_item(V, Some(id), Some(CryptographicUsageMask::ENCRYPT)),
            Change::Add(Attribute::Comment("x".to_owned())).item(V, Some(id)),
            Change::Add(in_group(&group)).item(V, Some(id)),
        ] {
            let what = item.operation;
            assert_eq!(house.ask(ADMIN, V, item).map(drop), missing, "{what}");
        }
    }

    // First the user, and then what it has.
    let hashes = "SELECT count(*)::text FROM objects WHERE \
                  encode(public_part, 'escape') LIKE '%pbkdf2%'";
    let kept = || house.lab.texts(hashes)[0][0].clone().unwrap();
    let ana = Some(("ana", secret));
    assert_eq!(house.destroy(&credential), Err(DENIED));
    assert_eq!(house.destroy(&group), Err(DENIED));
    house.ask(ana, V, create_item(V)).unwrap();
    house.destroy(&user).unwrap();
    assert_eq!(house.ask(ana, V, create_item(V)), Err(NOBODY));
    assert_eq!(house.destroy(&user), Err(ResultReason::ObjectDestroyed));
    assert_eq!(kept(), "1");
    house.destroy(&credential).unwrap();
    house.destroy(&group).unwrap();
    assert_eq!(kept(), "0");
    // The name is free, and what was destroyed gives nothing.
    assert_eq!(
        house.user("ana", &links),
        Err(ResultReason::InvalidAttributeValue)
    );
    let again = house.password("another password");
    house.user("ana", &[credential_of(&again)]).unwrap();
    assert_eq!(house.ask(ana, V, create_item(V)), Err(NOBODY));

    // Who made what, and who it was afterwards.
    let sql = "SELECT client, user_name, operation, object_id, outcome FROM audit ORDER BY seq";
    let lines = house.lab.texts(sql);
    let line = |user: &str, operation: &str, id: &str, outcome: &str| {
        let line = ["house", user, operation, id, outcome];
        line.map(|text| Some(text.to_owned())).to_vec()
    };
    for line in [
        line("admin", "Create Credential", &credential, "success"),
        line("admin", "Create Group", &group, "success"),
        line("admin", "Create User", &user, "success"),
        line("admin", "Destroy", &group, "failed: PermissionDenied"),
        line("admin", "Destroy", &user, "success"),
    ] {
        assert!(lines.contains(&line), "{line:?} in {lines:#?}");
    }
    let made = |line: &&Vec<Option<String>>| line[1].as_deref() == Some("ana");
    assert!(
        lines
            .iter()
            .filter(made)
            .any(|line| line[2].as_deref() == Some("Create"))
    );
    assert!(!format!("{lines:?}").contains(secret));
}

#[test]
fn a_user_with_a_certificate_comes_with_it() {
    let house = House::new();
    let makers = house.group("makers");
    let ((der, hash), (other, other_hash)) = (certificate("one"), certificate("two"));
    let alone = house.make(certificate_item(&der)).unwrap();
    let links = [credential_of(&alone), in_group(&makers)];
    let robot = house.user("robot", &links).unwrap();
    let both = [
        credential_of(&house.make(certificate_item(&other)).unwrap()),
        credential_of(&house.password("the password of ana")),
        in_group(&makers),
    ];
    house.user("ana", &both).unwrap();
    let ask = |certificate: Option<[u8; 32]>, user, item: RequestBatchItem| {
        let request = RequestMessage::new(V, vec![item]);
        answer_of(&house.send("house", certificate, user, request), 0).map(drop)
    };
    let ana = Some(("ana", "the password of ana"));
    let create = || create_item(V);
    // The certificate alone, and nothing beside it that nobody would check.
    assert_eq!(ask(Some(hash), None, create()), Ok(()));
    for user in [ana, ADMIN, Some(("robot", ""))] {
        assert_eq!(ask(Some(hash), user, create()), Err(NOBODY));
    }
    // The two.
    assert_eq!(ask(Some(other_hash), ana, create()), Ok(()));
    for user in [None, ADMIN, Some(("ana", "another password"))] {
        assert_eq!(ask(Some(other_hash), user, create()), Err(NOBODY));
    }
    assert_eq!(ask(None, ana, create()), Err(NOBODY));
    // On its connection it is that user, and never the user of the file.
    assert_eq!(ask(Some(hash), None, group_item(named("x"))), Err(DENIED));

    // A certificate says who a connection is of: one user, of one client.
    let taken = Err(ResultReason::InvalidField);
    assert_eq!(house.make(certificate_item(&der)), taken);
    let request = RequestMessage::new(V, vec![certificate_item(&der)]);
    let next = answer_of(&house.send("next", None, ADMIN, request), 0);
    assert_eq!(next.map(drop), Err(ResultReason::InvalidField));

    house.destroy(&robot).unwrap();
    assert_eq!(ask(Some(hash), None, create()), Err(NOBODY));
    house.destroy(&alone).unwrap();
    house.make(certificate_item(&der)).unwrap();
}

/// A ticket gives what its user may now, and nothing once the user is not
/// there: whatever it is that makes it so.
#[test]
fn a_ticket_of_a_user_that_was_made_ends_with_it() {
    let house = House::new();
    let makers = house.group("makers");
    let log_in = |certificate, user| {
        let login = item(Operation::Login, &LoginRequest::default());
        let request = RequestMessage::new(V, vec![login]);
        let fields = answer_of(&house.send("house", certificate, user, request), 0);
        LoginResponse::decode(&fields.unwrap(), V).unwrap().ticket
    };
    let ask = |certificate, ticket: &Ticket, item| {
        let mut request = RequestMessage::new(V, vec![item]);
        request.header.credentials = vec![Credential::Ticket(ticket.clone())];
        answer_of(&house.sent("house", certificate, &request), 0).map(drop)
    };
    let create = || create_item(V);
    let bad = Err(ResultReason::InvalidTicket);

    // With a password.
    let password = house.password("the password of ana");
    let links = [credential_of(&password), in_group(&makers)];
    let ana = house.user("ana", &links).unwrap();
    let ticket = log_in(None, Some(("ana", "the password of ana")));
    assert_eq!(ask(None, &ticket, create()), Ok(()));
    // Not what a user of the file may, nor what its client may and it not.
    assert_eq!(ask(None, &ticket, group_item(named("x"))), Err(DENIED));
    let ping = || RequestBatchItem::new(Operation::Ping, Vec::new());
    assert_eq!(ask(None, &ticket, ping()), Err(DENIED));
    house.destroy(&ana).unwrap();
    assert_eq!(ask(None, &ticket, create()), bad);
    // Another with the same name and the same password is another.
    let password = house.password("the password of ana");
    let ana = [credential_of(&password), in_group(&makers)];
    house.user("ana", &ana).unwrap();
    assert_eq!(ask(None, &ticket, create()), bad);
    let ticket = log_in(None, Some(("ana", "the password of ana")));
    assert_eq!(ask(None, &ticket, create()), Ok(()));

    // With a certificate alone: on its connection, and no other.
    let (der, hash) = certificate("one");
    let alone = house.make(certificate_item(&der)).unwrap();
    let links = [credential_of(&alone), in_group(&makers)];
    let robot = house.user("robot", &links).unwrap();
    let ticket = log_in(Some(hash), None);
    assert_eq!(ask(Some(hash), &ticket, create()), Ok(()));
    assert_eq!(ask(None, &ticket, create()), bad);
    house.destroy(&robot).unwrap();
    assert_eq!(ask(Some(hash), &ticket, create()), Err(NOBODY));

    // That of a user of the file makes users, as its password does.
    let ticket = log_in(None, ADMIN);
    assert_eq!(ask(None, &ticket, group_item(named("y"))), Ok(()));
    // No value of a ticket is anywhere in the audit trail.
    let lines = format!("{:?}", house.lab.audit());
    let value: String = ticket
        .ticket_value
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!lines.to_lowercase().contains(&value));
}

#[test]
fn what_cannot_be_made_is_refused_and_leaves_nothing() {
    use ResultReason::*;
    let house = House::new();
    let (group, one) = (house.group("makers"), house.password("the first password"));
    let two = house.password("the second password");
    house.user("ana", &[credential_of(&one)]).unwrap();
    let key = house
        .ask(ADMIN, V, create_item(V))
        .map(|fields| id_of(&fields))
        .unwrap();
    let before = house.system(ADMIN).unwrap();

    let salted = PasswordCredential {
        password: None,
        password_salt: Some(vec![1; 16]),
        salted_password: Some(vec![2; 32].into()),
        ..in_the_clear("")
    };
    let password = |credential| {
        let credential = ManagedObject::PasswordCredential(credential);
        credential_item(CredentialType::Password, credential, Vec::new())
    };
    let kind = |of| {
        credential_item(
            of,
            ManagedObject::PasswordCredential(in_the_clear("a good password")),
            Vec::new(),
        )
    };
    let two_names = [named("a"), named("b")].concat();
    let mask = Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
    let long = "x".repeat(1025);
    let by_name = Attribute::CredentialLink(Identifier::Name("ana".to_owned()));
    for (item, reason) in [
        (password(in_the_clear("short")), InvalidField),
        (password(salted), FeatureNotSupported),
        (certificate_item(b"not a certificate"), InvalidField),
        (kind(CredentialType::Certificate), InvalidField),
        (kind(CredentialType::Device), FeatureNotSupported),
        (group_item(Vec::new()), InvalidField),
        (group_item(two_names), AttributeSingleValued),
        (group_item(vec![mask]), UnsupportedAttribute),
        (
            group_item([named("g"), vec![in_group(&group)]].concat()),
            UnsupportedAttribute,
        ),
        (group_item(named("makers")), NonUniqueNameAttribute),
        // A user needs a credential, that is one, of nobody else.
        (user_item("bo", &[]), InvalidField),
        (
            user_item("bo", &[credential_of("no such thing")]),
            InvalidAttributeValue,
        ),
        (
            user_item("bo", &[credential_of(&group)]),
            InvalidAttributeValue,
        ),
        (
            user_item("bo", &[credential_of(&key)]),
            InvalidAttributeValue,
        ),
        (
            user_item("bo", &[credential_of(&one)]),
            InvalidAttributeValue,
        ),
        (
            user_item("bo", &[credential_of(&two), credential_of(&two)]),
            InvalidAttributeValue,
        ),
        (
            user_item("bo", &[credential_of(&two), in_group(&two)]),
            InvalidAttributeValue,
        ),
        (user_item("bo", &[by_name]), InvalidAttributeValue),
        // The names: of another, of a user of the file, of nobody.
        (
            user_item("ana", &[credential_of(&two)]),
            NonUniqueNameAttribute,
        ),
        (
            user_item("admin", &[credential_of(&two)]),
            NonUniqueNameAttribute,
        ),
        (
            user_item("(unknown)", &[credential_of(&two)]),
            NonUniqueNameAttribute,
        ),
        (user_item("", &[credential_of(&two)]), InvalidAttributeValue),
        (
            user_item(&long, &[credential_of(&two)]),
            InvalidAttributeValue,
        ),
    ] {
        let what = format!("{item:?}");
        assert_eq!(house.make(item), Err(reason), "{what}");
    }
    let three = house.password("the third password");
    let passwords = [credential_of(&two), credential_of(&three)];
    assert_eq!(house.user("bo", &passwords), Err(InvalidAttributeValue));
    house.destroy(&three).unwrap();
    let after = house.system(ADMIN).unwrap();
    assert_eq!(after.len(), before.len() + 1);

    // In one batch, with the ID Placeholder of the item before.
    let of_the_batch = Attribute::CredentialLink(Identifier::placeholder());
    let items = vec![
        password_item("the fourth password"),
        user_item("bo", &[of_the_batch]),
    ];
    let answer = house.send("house", None, ADMIN, RequestMessage::new(V, items));
    assert!(
        answer_of(&answer, 0).is_ok() && answer_of(&answer, 1).is_ok(),
        "{answer:?}"
    );
}

#[test]
fn a_cut_leaves_the_whole_or_nothing_and_a_restart_changes_nothing() {
    let mut house = House::new();
    let makers = house.group("makers");
    let (secret, of) = ("the password of ana", |id: &str| credential_of(id));
    let credential = house.password(secret);
    let links = [of(&credential), in_group(&makers)];
    let ana = Some(("ana", secret));
    let free = house.password("the password of nobody");
    let created = |house: &House| house.ask(ana, V, create_item(V)).map(drop);

    // Each write that a request makes, and then its commit with its answer
    // lost.
    let items = [
        password_item("a good password"),
        group_item(named("others")),
        user_item("ana", &links),
        destroy_item(V, Some(&free)),
    ];
    for item in items {
        let whole = |house: &House| {
            let rows = "SELECT id, state::text, (public_part IS NULL)::text, \
                        (SELECT count(*) FROM attributes a WHERE a.object_id = o.id)::text \
                        FROM objects o WHERE owner LIKE '(users)%' ORDER BY seq";
            house.lab.texts(rows)
        };
        let before = whole(&house);
        let mut cuts = 0;
        for number in 1.. {
            house.lab.store.fail_at(number);
            let answer = house.ask(ADMIN, V, item.clone());
            let reached = house.lab.store.writes() >= number;
            house.lab.store.fail_at(0);
            if !reached {
                // Nothing was cut.
                answer.unwrap();
                break;
            }
            assert_eq!(answer.map(drop), Err(ResultReason::GeneralFailure));
            house.restart();
            assert_eq!(
                whole(&house),
                before,
                "write {number} of {:?}",
                item.operation
            );
            cuts = number;
        }
        // The object, its line and the commit, at least.
        assert!(cuts >= 3, "{cuts}");
        let after = whole(&house);
        assert_ne!(after, before);
        house.restart();
        assert_eq!(whole(&house), after);
    }
    assert_eq!(created(&house), Ok(()));

    // The commit is saved and nobody is told: it is there, whole.
    let bo = house.password("the password of bo");
    let writes = {
        house.lab.store.fail_at(0);
        house.group("counted");
        house.lab.store.writes()
    };
    house.lab.store.lose_the_answer_at(writes);
    let answer = house.user("bo", &[of(&bo), in_group(&makers)]);
    assert_eq!(answer, Err(ResultReason::GeneralFailure));
    house.lab.store.fail_at(0);
    house.restart();
    let bo = Some(("bo", "the password of bo"));
    house.ask(bo, V, create_item(V)).unwrap();

    // While the catalogue is away nobody knows who asks.
    house.lab.store.away(true);
    assert_eq!(created(&house), Err(ResultReason::GeneralFailure));
    house.lab.store.away(false);
    assert_eq!(created(&house), Ok(()));
    house.lab.settled();
}
