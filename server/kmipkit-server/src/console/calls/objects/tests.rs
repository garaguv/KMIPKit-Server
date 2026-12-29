//! The objects of every client in every state, what is searched for, the pages, what is
//! half done; and that nothing of a key, nor what it could be guessed by, is ever told.

use std::sync::atomic::AtomicBool;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    CryptographicParameters, Link, RevocationReason, VendorAttribute,
};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::objects::{
    Certificate, KeyBlock, ManagedObject, OpaqueObject, PasswordCredential, SecretData,
};
use kmipkit::protocol::operations::{
    AddAttributeRequest, CreateCredentialRequest, CreateGroupRequest, CreateKeyPairRequest,
    CreateRequest, DeactivateRequest, DestroyRequest, GetRequest, GetResponse, Payload,
    RegisterRequest, RevokeRequest,
};
use kmipkit::spec::{
    CertificateType, CredentialType, CryptographicAlgorithm, CryptographicUsageMask, Enumeration,
    KeyFormatType, LinkType, ObjectType, Operation, ResultStatus, RevocationReasonCode,
    SecretDataType, State,
};
use kmipkit::ttlv::Value as Item;
use kmipkit_plugin::{Client, Config, Context, Plugin as _, RequestId};
use kmipkit_server_core::core::Settings;
use kmipkit_server_core::core::tenants::add_tenant;
use kmipkit_server_core::door::testing::{Authority, Desk, cheap_hash};
use kmipkit_server_core::door::{Clients, WrittenPermissions};
use kmipkit_server_core::store::{self, JournalEnd, JournalKind, Object, ObjectId, Store as _};

use super::super::testing::{Lab, fits};
use super::*;
use crate::console::tests::LOOKS;

const TENANT: &str = Context::DEFAULT_TENANT;
const V: Version = Version::V3_0;
/// What is searched for where it must not be.
const KEY: [u8; 32] = *b"the key of a test, of 32 bytes!!";
const PASSWORD: &[u8] = b"a password that is registered";
const OPAQUE: &[u8] = b"an opaque object that is kept";
const INPUT: [u8; 32] = [0xA7; 32];
const RANDOM: [u8; 32] = [0xB9; 32];
const OF_A_USER: &str = "the password of a user made by KMIP";

/// The clients `app` and `reports`, and `manager`, whose users are made by KMIP: at the
/// door of KMIP, in front of the core that the console looks at.
struct Kmip<'a> {
    lab: &'a Lab,
    desk: Desk,
}

impl<'a> Kmip<'a> {
    fn of(lab: &'a Lab) -> Kmip<'a> {
        let all: Vec<_> = Operation::ENTRIES.iter().map(|entry| entry.item).collect();
        let mut permissions = WrittenPermissions::default();
        for client in ["app", "reports", "manager"] {
            permissions.allow(client, all.clone());
        }
        let mut clients = Clients::default();
        let user = clients.add_user("manager", "admin", cheap_hash("password"));
        user.unwrap();
        clients.allow_made_users("manager", Vec::new());
        let core = Box::new(std::sync::Arc::clone(&lab.server.core));
        let desk = Desk::with_users(clients, Box::new(permissions), core);
        Kmip { lab, desk }
    }

    fn tries(&self, client: &str, operation: Operation, asked: &impl Payload) -> Option<Vec<Ttlv>> {
        let item = RequestBatchItem::new(operation, asked.encode(V).unwrap());
        let mut request = RequestMessage::new(V, vec![item]);
        if client == "manager" {
            request.header.credentials = vec![Credential::UsernameAndPassword {
                username: "admin".to_owned(),
                password: Some("password".into()),
            }];
        }
        let client = Client::new(client, [7; 32], "CN=a client", "CN=the authority");
        let request = ttlv::encode(&request.encode().unwrap()).unwrap();
        let answer = ttlv::decode(&self.desk.answer(&client, &request)).unwrap();
        let mut answer = ResponseMessage::decode(&answer).unwrap();
        let item = answer.batch_items.remove(0);
        (item.result_status == ResultStatus::Success).then(|| item.payload.unwrap_or_default())
    }

    /// The identifiers it answers.
    fn asks(&self, client: &str, operation: Operation, asked: &impl Payload) -> Vec<String> {
        let answer = self.tries(client, operation, asked);
        let answer = answer.unwrap_or_else(|| panic!("{operation:?} is refused"));
        let ids = answer.into_iter().filter_map(|item| match &item.value {
            Item::Identifier(id) | Item::Reference(id) => Some(id.clone()),
            _ => None,
        });
        ids.collect()
    }

    fn create(&self, client: &str, more: Vec<Attribute>) -> String {
        let mut attributes = vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(256),
            uses(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT),
        ];
        attributes.extend(more);
        let create = CreateRequest {
            object_type: ObjectType::SymmetricKey.into(),
            attributes,
            protection_storage_masks: None,
        };
        self.asks(client, Operation::Create, &create).remove(0)
    }

    /// The private key and the public one.
    fn pair(&self, client: &str) -> [String; 2] {
        let pair = CreateKeyPairRequest {
            common_attributes: Some(vec![
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
                Attribute::CryptographicLength(2048),
            ]),
            private_key_attributes: Some(vec![uses(CryptographicUsageMask::SIGN)]),
            public_key_attributes: Some(vec![uses(CryptographicUsageMask::VERIFY)]),
            ..CreateKeyPairRequest::default()
        };
        let made = self.asks(client, Operation::CreateKeyPair, &pair);
        made.try_into().expect("two identifiers")
    }

    fn register(&self, client: &str, object: ManagedObject, attributes: Vec<Attribute>) -> String {
        let register = RegisterRequest {
            object_type: object.object_type().into(),
            attributes,
            object,
            protection_storage_masks: None,
        };
        self.asks(client, Operation::Register, &register).remove(0)
    }

    /// A user of `manager`, which is a credential for the catalogue.
    fn credential(&self) -> String {
        let credential = PasswordCredential {
            password: Some(OF_A_USER.to_owned().into()),
            password_salt: None,
            password_salt_algorithm: None,
            salted_password: None,
            iteration_count: None,
        };
        let create = CreateCredentialRequest {
            attributes: Vec::new(),
            credential_type: CredentialType::Password.into(),
            credential: ManagedObject::PasswordCredential(credential),
        };
        self.asks("manager", Operation::CreateCredential, &create)
            .remove(0)
    }

    fn add(&self, client: &str, id: &str, new_attribute: Attribute) {
        let add = AddAttributeRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            new_attribute,
        };
        self.asks(client, Operation::AddAttribute, &add);
    }

    fn deactivate(&self, client: &str, id: &str) {
        let deactivate = DeactivateRequest {
            unique_identifier: Identifier::Id(id.to_owned()),
            deactivation_reason: None,
            deactivation_date: None,
        };
        self.asks(client, Operation::Deactivate, &deactivate);
    }

    /// As one that somebody else knows.
    fn revoke(&self, client: &str, id: &str) {
        let revoke = RevokeRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            revocation_reason: Some(RevocationReason {
                code: RevocationReasonCode::KeyCompromise.into(),
                message: None,
            }),
            compromise_occurrence_date: None,
        };
        self.asks(client, Operation::Revoke, &revoke);
    }

    /// Whether it is destroyed.
    fn destroy(&self, client: &str, id: &str) -> bool {
        let destroy = DestroyRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
        };
        self.tries(client, Operation::Destroy, &destroy).is_some()
    }

    /// The bytes of a key, as its client is given them.
    fn material(&self, client: &str, id: &str) -> Vec<u8> {
        let get = GetRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            ..GetRequest::default()
        };
        let got = self.tries(client, Operation::Get, &get).expect("a key");
        let got = GetResponse::decode(&got, V).unwrap();
        got.object.key_bytes().expect("its bytes").to_vec()
    }

    /// Somebody destroys a key in the backend, and a comparison misses it.
    fn lose(&self, id: &str) {
        let backend = self.lab.plugin.open(&Config::new("{}")).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let context = Context::new(RequestId([0; 16]), deadline);
        let label = ObjectId(id.to_owned());
        let key = backend.find_key(&context, &label).unwrap().remove(0);
        backend.destroy_key(&context, &label, &key.key).unwrap();
        let (core, stop) = (&self.lab.server.core, AtomicBool::new(false));
        assert!(core.compare_now(&stop));
        core.confirm(&stop);
    }
}

fn uses(mask: CryptographicUsageMask) -> Attribute {
    Attribute::CryptographicUsageMask(mask)
}

fn named(name: &str) -> Vec<Attribute> {
    vec![Attribute::Name(Name::new(name))]
}

fn aes() -> ManagedObject {
    let block = KeyBlock::raw(KEY.to_vec(), CryptographicAlgorithm::Aes, 256);
    ManagedObject::SymmetricKey(block)
}

fn password() -> ManagedObject {
    let block = KeyBlock::new(KeyFormatType::Raw, PASSWORD.to_vec());
    ManagedObject::SecretData(SecretData::new(SecretDataType::Password, block))
}

fn opaque() -> ManagedObject {
    ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: 0x8012_3456,
        opaque_data_value: OPAQUE.to_vec().into(),
    })
}

fn certificate() -> ManagedObject {
    let pem = Authority::new("a test").pem();
    let der = openssl::x509::X509::from_pem(&pem).unwrap().to_der();
    ManagedObject::Certificate(Certificate::new(CertificateType::X509, der.unwrap()))
}

fn lab() -> Lab {
    Lab::with(Settings {
        compare_confirm_after: Duration::ZERO,
        locate_count_most: 100,
        ..Settings::default()
    })
}

fn items(page: &Value) -> &[Value] {
    page["items"].as_array().unwrap()
}

fn ids(page: &Value) -> Vec<String> {
    let ids = items(page).iter().map(|item| item["id"].as_str().unwrap());
    ids.map(str::to_owned).collect()
}

/// The value of the attribute with this tag, in the JSON of KMIP.
fn attribute<'a>(object: &'a Value, tag: &str) -> Option<&'a Value> {
    let mut all = object["attributes"].as_array().unwrap().iter();
    all.find(|one| one["tag"] == tag).map(|one| &one["value"])
}

/// Refused, for this parameter.
fn is_wrong(lab: &Lab, path: &str, at: &str) {
    let said = lab.asks("GET", path);
    assert_eq!((said.status, &*said.code()), (400, "bad_request"), "{path}");
    assert_eq!(said.json()["errors"][0]["path"], at, "{path}");
}

/// A key in the catalogue alone, that nobody asked for by KMIP.
pub fn plant(lab: &Lab, id: &str, owner: &str, attributes: &[Attribute]) {
    plant_in(lab, TENANT, id, owner, attributes);
}

/// The same, of another tenant.
pub fn plant_in(lab: &Lab, tenant: &str, id: &str, owner: &str, attributes: &[Attribute]) {
    // As the core keeps it: as 2.1 writes it or, if it cannot, as 3.0 does.
    let kept = |given: &Attribute| given.encode(Version::V2_1).or_else(|_| given.encode(V));
    let row = |given: &Attribute| store::Attribute {
        name: given.tag().known().unwrap().name().to_owned(),
        value: ttlv::encode(&kept(given).unwrap()).unwrap(),
        key: match given {
            Attribute::InitialDate(date) => store::SearchKey::Number(*date),
            _ => store::SearchKey::None,
        },
    };
    let object = Object {
        id: ObjectId(id.to_owned()),
        object_type: ObjectType::SymmetricKey.into(),
        state: State::PreActive.into(),
        owner: owner.to_owned(),
        key: None,
        class: None,
        format: None,
        public: None,
        label: None,
        attributes: attributes.iter().map(row).collect(),
    };
    let mut transaction = lab.store.begin().unwrap();
    transaction.insert_object(tenant, &object).unwrap();
    transaction.commit().unwrap();
}

/// A *Protect Stop Date* that has come, which this backend takes from no client.
fn stop(lab: &Lab, id: &str) {
    let date = Attribute::ProtectStopDate(2_000);
    let row = store::Attribute {
        name: "Protect Stop Date".to_owned(),
        value: ttlv::encode(&date.encode(Version::V2_1).unwrap()).unwrap(),
        key: store::SearchKey::Number(2_000),
    };
    let mut transaction = lab.store.begin().unwrap();
    let stored = transaction.object(TENANT, &ObjectId(id.to_owned()));
    let mut stored = stored.unwrap().unwrap();
    stored.object.attributes.push(row);
    let written = transaction.replace_object(TENANT, stored.version, &stored.object);
    written.unwrap();
    transaction.commit().unwrap();
}

fn take_away(lab: &Lab, id: &str) {
    let id = ObjectId(id.to_owned());
    let mut transaction = lab.store.begin().unwrap();
    let version = transaction.object(TENANT, &id).unwrap().unwrap().version;
    transaction.delete_object(TENANT, version, &id).unwrap();
    transaction.commit().unwrap();
}

#[test]
fn an_object_of_any_type_in_any_state_is_shown() {
    let lab = lab();
    let kmip = Kmip::of(&lab);
    let come = || vec![Attribute::ActivationDate(1_000)];
    let over = |is_known: bool, destroyed: bool| {
        let id = kmip.create("app", come());
        match is_known {
            true => kmip.revoke("app", &id),
            false => kmip.deactivate("app", &id),
        }
        assert!(!destroyed || kmip.destroy("app", &id));
        id
    };
    let stopped = kmip.create("app", come());
    stop(&lab, &stopped);
    let registered = kmip.register("app", aes(), vec![uses(CryptographicUsageMask::ENCRYPT)]);
    let lost = kmip.create("reports", named("lost"));
    let [private, public] = kmip.pair("app");
    let (key, symmetric) = ("SymmetricKey", Some("Symmetric"));
    let all = [
        (kmip.create("app", vec![]), key, "PreActive", symmetric),
        (private, "PrivateKey", "PreActive", Some("Private")),
        (public, "PublicKey", "PreActive", None),
        (registered, key, "PreActive", symmetric),
        (
            kmip.register("app", password(), vec![]),
            "SecretData",
            "PreActive",
            Some("SecretData"),
        ),
        (
            kmip.register("app", opaque(), vec![]),
            "OpaqueObject",
            "PreActive",
            Some("Opaque"),
        ),
        (
            kmip.register("app", certificate(), vec![]),
            "Certificate",
            "PreActive",
            None,
        ),
        (kmip.create("app", come()), key, "Active", symmetric),
        // By a date that only KMIP 3.0 looks at.
        (stopped, key, "Deactivated", symmetric),
        (over(false, false), key, "Deactivated", symmetric),
        (over(true, false), key, "Compromised", symmetric),
        (over(false, true), key, "Destroyed", None),
        (over(true, true), key, "DestroyedCompromised", None),
        (lost.clone(), key, "PreActive", symmetric),
    ];
    kmip.lose(&lost);

    let page = lab.looks("/objects");
    let count = json!({ "count": all.len(), "or_more": false });
    assert_eq!((&page["found"], items(&page).len()), (&count, all.len()));
    for (id, object_type, state, class) in &all {
        let object = lab.looks(&format!("/objects/{id}"));
        assert_eq!(object["object_type"], *object_type);
        assert_eq!(object["state"], *state, "{object}");
        let key = class.map(|class| json!({ "class": class, "label": id }));
        assert_eq!(object["key"], json!(key), "{object_type} {state}");
        assert_eq!(object["key_gone"], *id == lost);
        let owner = if *id == lost { "reports" } else { "app" };
        assert_eq!(object["owner"], owner);
        assert_eq!(object["half_done"], Value::Null);
        for (tag, value) in [
            ("UniqueIdentifier", &json!(id)),
            ("State", &json!(state)),
            ("InitialDate", &object["initial_date"]),
        ] {
            assert_eq!(attribute(&object, tag), Some(value));
        }
        // Two that only some have.
        let is_public = matches!(*object_type, "PublicKey" | "Certificate");
        let digest = attribute(&object, "Digest");
        assert_eq!(digest.is_some(), is_public, "{object_type}");
        let counted = !matches!(*object_type, "SecretData" | "OpaqueObject");
        let counter = attribute(&object, "SignCounter");
        assert_eq!(counter.is_some(), counted, "{object_type}");
        // The list says the same of it.
        let item = items(&page).iter().find(|item| item["id"] == **id);
        for (field, value) in item.unwrap().as_object().unwrap() {
            assert_eq!(*value, object[field], "{field}");
        }
    }
    // And a search counts the state in the same way.
    for state in State::ENTRIES.iter().map(|entry| entry.wire_name) {
        let found = lab.looks(&format!("/objects?state={state}"));
        let of_it = all.iter().filter(|one| one.2 == state);
        assert_eq!(items(&found).len(), of_it.count(), "{state}");
    }
    let first = lab.looks(&format!("/objects/{}", all[0].0));
    assert_eq!(
        (&first["algorithm"], &first["length"]),
        (&json!("AES"), &json!(256))
    );
    assert_eq!(first["version"], 1);
}

#[test]
fn the_objects_are_searched_for_by_each_filter() {
    let lab = lab();
    let kmip = Kmip::of(&lab);
    let plain = &kmip.create("app", named("50% & a+b ' OR 1=1 --"));
    let odd = "name=50%25%20%26%20a%2Bb%20%27%20OR%201%3D1%20--";
    let active = &kmip.create("reports", vec![Attribute::ActivationDate(1_000)]);
    let [private, public] = &kmip.pair("reports");
    let secret = &kmip.register("app", password(), named("payroll"));
    let lost = &kmip.create("app", vec![]);
    kmip.lose(lost);
    let destroyed = &kmip.create("app", vec![]);
    assert!(kmip.destroy("app", destroyed));

    for (query, found) in [
        (
            "limit=200",
            vec![destroyed, lost, secret, public, private, active, plain],
        ),
        ("owner=app", vec![destroyed, lost, secret, plain]),
        ("owner=ap", vec![]),
        ("owner=App", vec![]),
        ("owner=%25", vec![]),
        ("object_type=PrivateKey", vec![private]),
        ("object_type=Certificate", vec![]),
        ("state=Active", vec![active]),
        ("state=Destroyed", vec![destroyed]),
        (
            "state=PreActive",
            vec![lost, secret, public, private, plain],
        ),
        ("name=payroll", vec![secret]),
        ("name=payrol", vec![]),
        (odd, vec![plain]),
        ("algorithm=RSA", vec![public, private]),
        ("algorithm=AES&owner=reports", vec![active]),
        ("length=2048", vec![public, private]),
        ("length=0", vec![]),
        ("usage=Sign", vec![private]),
        (
            "usage=Decrypt%7CEncrypt",
            vec![destroyed, lost, active, plain],
        ),
        ("usage=Encrypt%7CSign", vec![]),
        ("key_gone=true", vec![lost]),
        ("key_gone=true&owner=reports", vec![]),
    ] {
        let page = lab.looks(&format!("/objects?{query}"));
        assert_eq!(ids(&page).iter().collect::<Vec<_>>(), found, "{query}");
        let count = json!({ "count": found.len(), "or_more": false });
        assert_eq!(page["found"], count, "{query}");
    }
    for (query, at) in [
        ("object_type=Key", "object_type"),
        ("object_type=0x00000002", "object_type"),
        ("object_type=symmetricKey", "object_type"),
        ("state=active", "state"),
        ("algorithm=ROT13", "algorithm"),
        ("algorithm=%22%7D", "algorithm"),
        ("length=-1", "length"),
        ("length=%2B1", "length"),
        ("length=99999999999", "length"),
        ("length=many", "length"),
        ("usage=Fly", "usage"),
        ("usage=Encrypt%2CDecrypt", "usage"),
        ("key_gone=false", "key_gone"),
        ("limit=0", "limit"),
        ("limit=201", "limit"),
        ("name=", "name"),
    ] {
        is_wrong(&lab, &format!("/objects?{query}"), at);
    }
}

#[test]
fn the_pages_have_every_object_once_also_while_there_are_others() {
    let lab = lab();
    let born = [Attribute::InitialDate(1_000)];
    for number in 0..120 {
        let owner = ["app", "reports"][number % 2];
        plant(&lab, &format!("k{number}"), owner, &born);
    }
    let mut page = lab.looks("/objects");
    // More than the server counts. It says so in the first page.
    assert_eq!(page["found"], json!({ "count": 100, "or_more": true }));
    let (mut seen, mut lengths) = (ids(&page), vec![items(&page).len()]);
    while let Some(next) = page["next"].as_str().map(str::to_owned) {
        // One more, and one less of those that were given.
        plant(&lab, &format!("new{}", seen.len()), "app", &born);
        take_away(&lab, seen.last().unwrap());
        page = lab.looks(&format!("/objects?cursor={next}"));
        assert_eq!(page["found"], Value::Null);
        seen.extend(ids(&page));
        lengths.push(items(&page).len());
    }
    assert_eq!(lengths, [50, 50, 20]);
    let every: Vec<_> = (0..120).rev().map(|number| format!("k{number}")).collect();
    assert_eq!(seen, every);

    // After a page that is just full there is none.
    for number in 0..4 {
        plant(&lab, &format!("few{number}"), "few", &born);
    }
    let first = lab.looks("/objects?owner=few&limit=2");
    assert_eq!(first["found"], json!({ "count": 4, "or_more": false }));
    let next = first["next"].as_str().unwrap();
    let second = lab.looks(&format!("/objects?owner=few&limit=2&cursor={next}"));
    assert_eq!(
        [ids(&first), ids(&second)].concat(),
        ["few3", "few2", "few1", "few0"]
    );
    assert_eq!(second["next"], Value::Null);
    // A cursor is of its question.
    for path in [
        format!("/objects?owner=app&limit=2&cursor={next}"),
        format!("/objects?limit=2&cursor={next}"),
        format!("/journal?limit=2&cursor={next}"),
        "/objects?cursor=31".to_owned(),
        "/journal?cursor=zz".to_owned(),
    ] {
        assert_eq!(lab.asks("GET", &path).code(), "bad_cursor", "{path}");
    }
}

#[test]
fn what_is_of_no_client_is_not_there() {
    let lab = lab();
    let kmip = Kmip::of(&lab);
    let credential = kmip.credential();
    let group = CreateGroupRequest {
        attributes: named("a group"),
    };
    let group = kmip
        .asks("manager", Operation::CreateGroup, &group)
        .remove(0);
    plant(&lab, "defaults", "(server)", &[]);
    let key = kmip.create("app", vec![]);
    kmip.add(
        "app",
        &key,
        Attribute::GroupLink(Identifier::Reference(group.clone())),
    );

    assert_eq!(ids(&lab.looks("/objects")), [&*key]);
    for owner in ["(users)%20manager", "(server)", "("] {
        let page = lab.looks(&format!("/objects?owner={owner}"));
        assert_eq!(
            (items(&page).len(), &page["found"]["count"]),
            (0, &json!(0))
        );
    }
    // It is said that the group is there, and no more of it.
    let link = json!([{ "type": "GroupLink", "id": group, "exists": true }]);
    assert_eq!(lab.looks(&format!("/objects/{key}"))["links"], link);
    let long = "x".repeat(1024);
    let strange = [
        "no-such-object",
        "%27%20OR%201%3D1",
        "%2F..%2F",
        "%25",
        &long,
    ];
    let hidden = [&*credential, &group, "defaults"];
    for id in hidden.iter().chain(&strange) {
        let said = lab.asks("GET", &format!("/objects/{id}"));
        assert_eq!((said.status, &*said.code()), (404, "not_found"), "{id}");
    }
    // The line of each has who asked, and not that there is such an object.
    let lines = "SELECT client, user_name, object_id, outcome FROM audit \
                 WHERE operation = 'console: getObject' AND outcome <> 'success'";
    let lines = lab.catalogue.look(|client| client.query(lines, &[]));
    let lines = lines.unwrap();
    assert_eq!(lines.len(), hidden.len() + strange.len());
    for line in lines {
        let line: Vec<Option<String>> = (0..4).map(|column| line.get(column)).collect();
        let line = line.iter().map(Option::as_deref);
        let expected = [Some("admin"), Some("ana"), None, Some("failed: not_found")];
        assert!(line.eq(expected));
    }
}

#[test]
fn a_link_says_whether_its_other_end_is_there() {
    let lab = lab();
    let kmip = Kmip::of(&lab);
    let [private, public] = kmip.pair("app");
    let of_another = kmip.create("reports", vec![]);
    let link = |id: &str| Identifier::Reference(id.to_owned());
    for given in [
        Attribute::ParentLink(link(&of_another)),
        Attribute::ChildLink(link("gone")),
        // What PostgreSQL cannot be asked for.
        Attribute::NextLink(link("a\0b")),
        Attribute::PreviousLink(Identifier::Name("by its name".to_owned())),
    ] {
        kmip.add("app", &private, given);
    }
    let one = |kind, id: &str, exists| json!({ "type": kind, "id": id, "exists": exists });
    let links = [
        one("PublicKeyLink", &public, true),
        one("ParentLink", &of_another, true),
        one("ChildLink", "gone", false),
        one("NextLink", "a\0b", false),
        one("PreviousLink", "by its name", false),
    ];
    let path = format!("/objects/{private}");
    let object = lab.looks(&path);
    assert_eq!(object["links"], json!(links));
    for link in &links {
        let kind = link["type"].as_str().unwrap();
        assert_eq!(attribute(&object, kind), Some(&link["id"]));
    }
    // One that is destroyed is there still, and one that was removed is not.
    assert!(kmip.destroy("app", &public));
    assert_eq!(lab.looks(&path)["links"][0]["exists"], true);
    take_away(&lab, &public);
    assert_eq!(lab.looks(&path)["links"][0]["exists"], false);
}

#[test]
fn what_is_half_done_is_said_of_its_object_and_in_the_journal() {
    let lab = lab();
    let kmip = Kmip::of(&lab);
    let key = kmip.create("app", vec![]);
    assert_eq!(lab.looks("/journal"), json!({ "items": [], "next": null }));
    // The backend destroys the key, and the catalogue fails before it knows. One session
    // looks each time: with one for each, the console ends the first ones by itself, and
    // the line it writes of that would be the write that fails.
    let mut browser = lab.console.signed_in(&lab.console.admin);
    let open = (1..10).find_map(|write| {
        lab.store.fail_at(write);
        let destroyed = kmip.destroy("app", &key);
        lab.store.fail_at(0);
        let journal = browser.asks("GET", "/api/v1/journal", &LOOKS, "");
        let journal = journal.expect("an answer").json();
        let open = items(&journal).first().cloned();
        assert!(
            open.is_some() || !destroyed,
            "it is destroyed, and was never cut"
        );
        open
    });
    let open = open.expect("a cut that leaves it open");
    assert_eq!(open["kind"], "Destroy");
    assert_eq!(
        (&open["object"], &open["label"]),
        (&json!(key), &json!(key))
    );
    assert_eq!(open["tenant"], TENANT);
    let object = lab.looks(&format!("/objects/{key}"));
    assert_eq!(
        (&object["half_done"], &object["state"]),
        (&open, &json!("PreActive"))
    );

    // Many more, one of another tenant, one with a label and an error, one that ended.
    add_tenant(&*lab.store, "other").unwrap();
    let mut transaction = lab.store.begin().unwrap();
    let label = ObjectId("a label".to_owned());
    for number in 0..70 {
        let tenant = if number == 5 { "other" } else { TENANT };
        let id = ObjectId(format!("o{number}"));
        let label = (number == 6).then_some(&label);
        let row = transaction.journal_open(tenant, &id, label, JournalKind::Create, Duration::ZERO);
        let row = row.unwrap();
        if number == 6 {
            let minute = Duration::from_secs(60);
            let retried = transaction.journal_retry(tenant, row, "no answer", minute);
            retried.unwrap();
        }
        if number == 7 {
            let closed = transaction.journal_close(tenant, row, JournalEnd::Done, None);
            closed.unwrap();
        }
    }
    transaction.commit().unwrap();
    let first = lab.looks("/journal");
    let next = first["next"].as_str().unwrap();
    let second = lab.looks(&format!("/journal?cursor={next}"));
    assert_eq!((items(&first).len(), &second["next"]), (50, &Value::Null));
    let all = [items(&first), items(&second)].concat();
    let objects: Vec<_> = all
        .iter()
        .map(|row| row["object"].as_str().unwrap())
        .collect();
    let others = (0..70).filter(|one| *one != 7).map(|one| format!("o{one}"));
    assert_eq!(objects, [key].into_iter().chain(others).collect::<Vec<_>>());
    assert_eq!(all[6]["tenant"], "other");
    let of_it = lab.looks("/journal?tenant=other");
    assert_eq!(items(&of_it), &all[6..7]);
    assert_eq!(items(&lab.looks("/journal?tenant=nobody")), &[] as &[Value]);
    let retried = &all[7];
    assert_eq!(
        (&retried["label"], &retried["attempts"]),
        (&json!("a label"), &json!(1))
    );
    assert_eq!(retried["last_error"], "no answer");
    assert!(retried["due_at"].as_str() > retried["opened_at"].as_str());
    is_wrong(&lab, "/journal?limit=0", "limit");
    is_wrong(&lab, "/journal?limit=1&limit=1", "limit");
}

/// 64 is the deepest item the catalogue is read with, and more than `serde_json` reads.
#[test]
fn an_attribute_as_deep_as_there_can_be_is_shown() {
    let deepest = (1..=64).rev().find_map(|depth| {
        let mut value = Item::Structure(vec![]);
        for _ in 2..depth {
            value = Item::Structure(vec![Ttlv::new(Tag::AttributeValue, value)]);
        }
        let vendor = Attribute::Vendor(VendorAttribute {
            vendor_identification: "x".to_owned(),
            attribute_name: "y".to_owned(),
            attribute_value: Some(value),
        });
        let bytes = ttlv::encode(&vendor.encode(Version::V2_1).ok()?).ok()?;
        ttlv::decode(&bytes).ok().map(|_| (depth, vendor))
    });
    let (depth, vendor) = deepest.unwrap();
    assert_eq!(depth, 64);
    let shown = item(&vendor).unwrap();
    assert_eq!(shown["value"][1]["value"], "y");
    let mut inside = &shown["value"][2];
    let mut levels = 1;
    while let Some(next) = inside["value"].get(0) {
        (inside, levels) = (next, levels + 1);
    }
    assert_eq!(levels, depth - 1);
}

#[test]
fn what_an_object_does_not_say_is_null() {
    let lab = lab();
    plant(&lab, "bare", "app", &[]);
    let object = lab.looks("/objects/bare");
    // What none of its attributes says is `null`.
    let none = ["algorithm", "length", "initial_date"].map(|field| object[field].is_null());
    assert_eq!((none, &object["names"]), ([true; 3], &json!([])));
}

#[test]
fn without_the_catalogue_there_is_no_answer_and_without_the_backend_there_is() {
    let lab = lab();
    let key = Kmip::of(&lab).create("app", vec![]);
    let paths = ["/objects", &format!("/objects/{key}"), "/journal"];
    lab.plugin.set_away(true);
    lab.server.core.pass();
    for path in paths {
        lab.looks(path);
    }
    let mut browser = lab.console.signed_in(&lab.console.admin);
    lab.store.away(true);
    for path in paths {
        let said = browser.asks("GET", &format!("/api/v1{path}"), &LOOKS, "");
        let said = said.unwrap();
        fits("GET", path, said.status, &said.json());
        assert_eq!((said.status, &*said.code()), (503, "catalogue_unavailable"));
    }
}

/// As it is, in hexadecimal and in base64.
fn is_in(answer: &str, secret: &[u8]) -> bool {
    let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
    let base64 = openssl::base64::encode_block(secret).replace('\n', "");
    // Without the end, which depends on what comes after.
    let base64 = &base64[..secret.len() / 3 * 4];
    let as_it_is = answer.as_bytes().windows(secret.len());
    { as_it_is }.any(|window| window == secret)
        || answer.to_lowercase().contains(&hex)
        || answer.contains(base64)
        || answer.contains(&base64.replace('+', "-").replace('/', "_"))
}

#[test]
fn nothing_of_a_key_is_ever_told() {
    let lab = lab();
    let kmip = Kmip::of(&lab);
    let made = kmip.create("app", vec![]);
    let [private, _] = kmip.pair("app");
    kmip.register("app", aes(), vec![uses(CryptographicUsageMask::ENCRYPT)]);
    kmip.register("app", password(), vec![]);
    kmip.register("reports", opaque(), vec![]);
    kmip.register("reports", certificate(), vec![]);
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let rsa = rsa.private_key_to_der().unwrap();
    let block = KeyBlock::new(KeyFormatType::Pkcs1, rsa.clone())
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .cryptographic_length(2048);
    let sign = vec![uses(CryptographicUsageMask::SIGN)];
    kmip.register("app", ManagedObject::PrivateKey(block), sign);
    let parameters = CryptographicParameters::new()
        .tag_length(16)
        .input_key_material(INPUT.to_vec())
        .random(RANDOM.to_vec());
    kmip.add("app", &made, Attribute::CryptographicParameters(parameters));
    kmip.credential();

    let mut secrets = vec![
        ("a registered key", KEY.to_vec()),
        ("secret data", PASSWORD.to_vec()),
        ("an opaque object", OPAQUE.to_vec()),
        ("a private key that was registered", rsa),
        ("a field of an attribute", INPUT.to_vec()),
        ("another field", RANDOM.to_vec()),
        ("the password of a user", OF_A_USER.as_bytes().to_vec()),
        ("a key that was made", kmip.material("app", &made)),
        (
            "a private key that was made",
            kmip.material("app", &private),
        ),
    ];
    // A key may be guessed by its hash.
    for (_, secret) in secrets.clone() {
        secrets.push(("a hash", openssl::sha::sha256(&secret).to_vec()));
    }
    // What the catalogue keeps: what a plugin that keeps its keys there sealed, which is
    // written here in the place of the references of this one; and the objects.
    let digests = |types: &str| -> Vec<Vec<u8>> {
        let sql = format!(
            "SELECT value FROM attributes a JOIN objects o ON o.id = a.object_id \
             WHERE a.name = 'Digest' AND o.owner NOT LIKE '(%' AND {types} (1, 3)"
        );
        let rows = lab.catalogue.look(|client| client.query(&sql, &[]));
        let value = |bytes: Vec<u8>| {
            let read = Attribute::decode(&ttlv::decode(&bytes).unwrap(), Version::V2_1);
            match read.unwrap() {
                Attribute::Digest(digest) => digest.digest_value.unwrap(),
                other => panic!("no digest: {other:?}"),
            }
        };
        rows.unwrap().iter().map(|row| value(row.get(0))).collect()
    };
    let of_secrets = digests("o.object_type NOT IN");
    // Of what was registered: the server never had those it asked for.
    assert_eq!(of_secrets.len(), 4);
    secrets.extend(of_secrets.into_iter().map(|digest| ("a digest", digest)));
    for (what, sql) in [
        (
            "a sealed key",
            "UPDATE objects SET key_ref = sha512(convert_to(id, 'UTF8')) \
             WHERE key_ref IS NOT NULL RETURNING key_ref",
        ),
        (
            "an object",
            "SELECT public_part FROM objects WHERE public_part IS NOT NULL",
        ),
    ] {
        let rows = lab.catalogue.look(|client| client.query(sql, &[]));
        let rows = rows.unwrap();
        assert!(!rows.is_empty(), "{what}");
        secrets.extend(rows.iter().map(|row| (what, row.get(0))));
    }
    let mut transaction = lab.store.begin().unwrap();
    let id = ObjectId(made.clone());
    let row = transaction.journal_open(TENANT, &id, None, JournalKind::State, Duration::ZERO);
    row.unwrap();
    transaction.commit().unwrap();

    let all = ids(&lab.looks("/objects"));
    assert_eq!(all.len(), 8);
    let of_each = all.iter().map(|id| format!("/objects/{id}"));
    let lists = ["/objects", "/journal", "/objects?name=x", "/objects/none"].map(str::to_owned);
    let mut answers = String::new();
    for path in lists.into_iter().chain(of_each) {
        let answer = lab.asks("GET", &path).json().to_string();
        for (what, secret) in &secrets {
            assert!(!is_in(&answer, secret), "{what} is in {path}: {answer}");
        }
        answers += &answer;
    }
    // They would be found: the digest of what is public is.
    let public = digests("o.object_type IN");
    assert_eq!(public.len(), 2);
    assert!(public.iter().all(|digest| is_in(&answers, digest)));
    // And the attribute that had two is there, with the rest of it.
    let object = lab.looks(&format!("/objects/{made}"));
    let rest = json!([{ "tag": "TagLength", "type": "Integer", "value": 16 }]);
    assert_eq!(attribute(&object, "CryptographicParameters"), Some(&rest));
}

/// The console is of whoever operates the server, and shows every tenant (decision
/// 0089, point 21): two may have the same identifier, and neither is hidden.
#[test]
fn the_objects_of_every_tenant_are_shown_and_none_for_that_of_another() {
    let lab = lab();
    add_tenant(&*lab.store, "acme").unwrap();
    let name = |name: &str| Attribute::Name(Name::new(name));
    let link = Attribute::Link(Link::new(LinkType::PublicKeyLink, "alone"));
    plant(&lab, "same", "app", &[name("ours")]);
    plant_in(
        &lab,
        "acme",
        "same",
        "acme-app",
        &[name("theirs"), link.clone()],
    );
    plant(&lab, "alone", "app", &[link]);
    plant_in(&lab, "acme", "hidden", "(server)", &[]);

    let said = |page: &Value| -> Vec<[String; 3]> {
        let of =
            |one: &Value| ["tenant", "id", "owner"].map(|key| one[key].as_str().unwrap().into());
        items(page).iter().map(of).collect()
    };
    let all = [
        ["default", "alone", "app"],
        ["acme", "same", "acme-app"],
        ["default", "same", "app"],
    ];
    let page = lab.looks("/objects");
    assert_eq!(said(&page), all);
    assert_eq!(page["found"], json!({ "count": 3, "or_more": false }));
    // A page after another goes through the tenants as if they were one.
    let mut path = "/objects?limit=1".to_owned();
    for (number, one) in all.iter().enumerate() {
        let page = lab.looks(&path);
        assert_eq!(said(&page), [*one]);
        let found = json!({ "count": 3, "or_more": false });
        assert_eq!(page["found"], if number == 0 { found } else { Value::Null });
        match page["next"].as_str() {
            Some(next) => path = format!("/objects?limit=1&cursor={next}"),
            None => assert_eq!(number, 2),
        }
    }
    assert_eq!(said(&lab.looks("/objects?tenant=acme")), all[1..2]);
    assert_eq!(said(&lab.looks("/objects?tenant=acme&owner=app")), all[..0]);
    let nobody = lab.looks("/objects?tenant=nobody");
    assert_eq!(
        (said(&nobody).len(), &nobody["found"]["count"]),
        (0, &json!(0))
    );

    // One of them is that of the tenant that is said, or of the default one.
    for (query, tenant, names) in [
        ("", "default", "ours"),
        ("?tenant=default", "default", "ours"),
        ("?tenant=acme", "acme", "theirs"),
    ] {
        let object = lab.looks(&format!("/objects/same{query}"));
        assert_eq!(
            (&object["tenant"], &object["names"]),
            (&json!(tenant), &json!([names]))
        );
    }
    // A link leads to nothing of another tenant.
    let exists = |path: &str| lab.looks(path)["links"][0]["exists"].clone();
    assert_eq!(exists("/objects/alone"), true);
    assert_eq!(exists("/objects/same?tenant=acme"), false);
    for path in [
        "alone?tenant=acme",
        "same?tenant=nobody",
        "hidden?tenant=acme",
        "hidden",
    ] {
        let said = lab.asks("GET", &format!("/objects/{path}"));
        assert_eq!((said.status, &*said.code()), (404, "not_found"), "{path}");
    }
}

/// A client writes as many names as it may, as long as they may be: a page has what
/// fits, and the next ones the rest, each object once.
#[test]
fn a_page_of_objects_with_many_names_ends_before_it_is_full() {
    const OBJECTS: usize = 6;
    let lab = lab();
    let kmip = Kmip::of(&lab);
    // Each some 400 KiB: two in a page.
    for object in 0..OBJECTS {
        let name =
            |n: usize| Attribute::Name(Name::new(format!("{object}-{n}-{}", "n".repeat(1000))));
        kmip.create("app", (0..400).map(name).collect());
    }
    let (mut seen, mut path) = (Vec::new(), "/objects?limit=200".to_owned());
    loop {
        let page = lab.looks(&path);
        let size = page.to_string().len();
        assert!(size < (1 << 20) + (64 << 10), "{size}");
        seen.push(items(&page).len());
        for object in items(&page) {
            assert_eq!(object["names"].as_array().unwrap().len(), 400);
        }
        match page["next"].as_str() {
            Some(next) => path = format!("/objects?limit=200&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(seen, [2, 2, 2]);
    // One alone that is larger than a page is given all the same, and the list goes on.
    let large = (0..900).map(|n| Attribute::Name(Name::new(format!("{n}{}", "\u{1}".repeat(400)))));
    plant(&lab, "large", "app", &large.collect::<Vec<_>>());
    let page = lab.looks("/objects?limit=200");
    assert_eq!((items(&page).len(), page["next"].is_null()), (1, false));
    assert_eq!(items(&page)[0]["id"], "large");
}

/// The lines of the console that are of `getObject`: the object, and how it went.
fn lines_of_objects(lab: &Lab) -> Vec<(Option<String>, String)> {
    let lines =
        "SELECT object_id, outcome FROM audit WHERE operation = 'console: getObject' ORDER BY seq";
    let lines = lab
        .catalogue
        .look(|client| client.query(lines, &[]))
        .unwrap();
    lines
        .iter()
        .map(|line| (line.get(0), line.get(1)))
        .collect()
}

#[test]
fn the_line_of_an_object_says_the_tenant_it_is_of() {
    let lab = lab();
    add_tenant(&*lab.store, "acme").unwrap();
    plant(&lab, "same", "app", &[]);
    plant_in(&lab, "acme", "same", "acme-app", &[]);
    for query in ["", "?tenant=default", "?tenant=acme"] {
        lab.looks(&format!("/objects/same{query}"));
    }
    let same = |outcome: &str| (Some("same".to_owned()), outcome.to_owned());
    let expected = [
        same("success"),
        same("success"),
        same("success: of the tenant \"acme\""),
    ];
    assert_eq!(lines_of_objects(&lab), expected);
}

#[test]
fn an_identifier_that_no_object_has_leaves_no_line_that_says_success_of_it() {
    let lab = lab();
    plant(&lab, "there", "app", &[]);
    assert_eq!(lab.asks("GET", "/objects/nobody's").code(), "not_found");
    assert_eq!(
        lab.asks("GET", "/objects/there?tenant=made-up").code(),
        "not_found"
    );
    lab.looks("/objects/there");
    // What no identifier has is not looked for, nor written.
    for id in ["x%0A%1B%5B2Jy", "%7F", "a%C2%85"] {
        is_wrong(&lab, &format!("/objects/{id}"), "id");
    }
    let nobody = || (None, "failed: not_found".to_owned());
    let there = (Some("there".to_owned()), "success".to_owned());
    assert_eq!(lines_of_objects(&lab), [nobody(), nobody(), there]);
}

#[test]
fn the_links_of_an_object_are_looked_for_in_one_question() {
    let lab = lab();
    let link = |id: &str| Attribute::Link(Link::new(LinkType::PublicKeyLink, id));
    plant(&lab, "there", "app", &[]);
    plant(&lab, "server's", "(server)", &[]);
    let mut links = vec![link("there"), link("server's"), link("there")];
    links.extend((0..500).map(|n| link(&format!("none-{n}"))));
    plant(&lab, "many", "app", &links);
    let before = lab.store.questions();
    let object = lab.looks("/objects/many");
    // For the object, and for all of its links.
    assert_eq!(lab.store.questions() - before, 2);
    let links = object["links"].as_array().unwrap();
    let exists = |link: &Value| link["exists"].as_bool().unwrap();
    assert_eq!(
        links.iter().map(exists).collect::<Vec<_>>()[..4],
        [true, false, true, false]
    );
    assert_eq!(
        (
            links.len(),
            links.iter().filter(|link| exists(link)).count()
        ),
        (503, 2)
    );
}

/// A group is of no client: it is looked for among those of the users, in the tenant of
/// the object alone.
#[test]
fn a_link_to_a_group_says_whether_the_group_is_there() {
    let lab = lab();
    add_tenant(&*lab.store, "acme").unwrap();
    let kmip = Kmip::of(&lab);
    let [there, gone] = ["there", "gone"].map(|name| {
        let request = CreateGroupRequest {
            attributes: named(name),
        };
        kmip.asks("manager", Operation::CreateGroup, &request)
            .remove(0)
    });
    assert!(kmip.destroy("manager", &gone));
    let key = kmip.create("app", vec![]);
    let to = |id: &str| Attribute::GroupLink(Identifier::Reference(id.to_owned()));
    // One that is an object of a client is no group; one by its name is not looked for.
    let by_name = Attribute::GroupLink(Identifier::Name("there".to_owned()));
    for link in [to(&there), to(&gone), to("nobody"), to(&key), by_name] {
        kmip.add("app", &key, link);
    }
    let before = lab.store.questions();
    let object = lab.looks(&format!("/objects/{key}"));
    assert_eq!(lab.store.questions() - before, 2);
    let link = |id: &str, exists: bool| json!({ "type": "GroupLink", "id": id, "exists": exists });
    let expected = [
        link(&there, true),
        link(&gone, false),
        link("nobody", false),
        link(&key, false),
        link("there", false),
    ];
    assert_eq!(object["links"], json!(expected));

    // The same identifier, from an object of another tenant.
    let link = Attribute::Link(Link::new(LinkType::PublicKeyLink, &*key));
    plant_in(&lab, "acme", "theirs", "acme-app", &[link]);
    plant_in(&lab, "acme", "with a group", "acme-app", &[to(&there)]);
    for object in ["theirs", "with%20a%20group"] {
        let object = lab.looks(&format!("/objects/{object}?tenant=acme"));
        let links = object["links"].as_array().unwrap();
        assert_eq!(
            (links.len(), &links[0]["exists"]),
            (1, &json!(false)),
            "{object}"
        );
    }
}

/// The path of a list with these filters, each a field, an op and its values.
fn by(filters: &[(&str, &str, &[&str])]) -> String {
    let all = filters
        .iter()
        .map(|(field, op, values)| json!({ "field": field, "op": op, "values": values }));
    raw(&Value::Array(all.collect()).to_string())
}

/// The same, with any text as the filters.
fn raw(filter: &str) -> String {
    let encoded: String = filter.bytes().map(|byte| format!("%{byte:02X}")).collect();
    format!("/objects?limit=200&filter={encoded}")
}

/// Whoever wrote a part of a name was told that there was nothing: the parameter `name`
/// is of the whole of it, as in KMIP.
#[test]
fn an_object_is_found_by_a_part_of_its_name() {
    let lab = lab();
    let link = &Kmip::of(&lab).create("app", named("repaso enlace"));
    assert!(ids(&lab.looks("/objects?name=repaso")).is_empty());
    for part in ["repaso", "REPASO", "so en", "enlace", &link[4..20]] {
        let found = lab.looks(&by(&[("text", "contains", &[part])]));
        assert_eq!(ids(&found), std::slice::from_ref(link), "{part}");
    }
}

#[test]
fn a_list_is_filtered_by_what_an_object_is_and_by_what_it_is_not() {
    let lab = lab();
    add_tenant(&*lab.store, "acme").unwrap();
    let kmip = Kmip::of(&lab);
    let odd = &kmip.create("app", named("100%_a\\b ' OR 1=1 --"));
    let accents = &kmip.create("app", named("\u{d1}and\u{fa} Pay"));
    let active = &kmip.create("reports", vec![Attribute::ActivationDate(1_000)]);
    let [private, public] = &kmip.pair("reports");
    let secret = &kmip.register("app", password(), named("payroll"));
    let blob = &kmip.register("app", opaque(), vec![]);
    let lost = &kmip.create("app", vec![]);
    kmip.lose(lost);
    let destroyed = &kmip.create("app", vec![]);
    assert!(kmip.destroy("app", destroyed));
    let theirs = &"theirs".to_owned();
    plant_in(
        &lab,
        "acme",
        theirs,
        "acme-app",
        &[Attribute::InitialDate(1_000)],
    );
    let every = [
        theirs, destroyed, lost, blob, secret, public, private, active, accents, odd,
    ];
    let but = |these: &[&String]| {
        let left = every.iter().filter(|one| !these.contains(one));
        left.copied().collect::<Vec<_>>()
    };
    let of = |filters: &[(&str, &str, &[&str])], found: Vec<&String>| {
        let page = lab.looks(&by(filters));
        assert_eq!(ids(&page).iter().collect::<Vec<_>>(), found, "{filters:?}");
        let count = json!({ "count": found.len(), "or_more": false });
        assert_eq!(page["found"], count, "{filters:?}");
    };
    of(&[], every.to_vec());
    // Each field by what it is, and the rest by what it is not: the two are all of them.
    for (field, op, denied, values, found) in [
        (
            "text",
            "contains",
            "does_not_contain",
            &["pay"][..],
            vec![secret, accents],
        ),
        (
            "text",
            "contains",
            "does_not_contain",
            &["\u{f1}AND\u{da}"],
            vec![accents],
        ),
        // Each is that letter, and stands for no other.
        ("text", "contains", "does_not_contain", &["%"], vec![odd]),
        ("text", "contains", "does_not_contain", &["_"], vec![odd]),
        ("text", "contains", "does_not_contain", &["\\"], vec![odd]),
        (
            "text",
            "contains",
            "does_not_contain",
            &["' OR 1=1 --"],
            vec![odd],
        ),
        ("text", "contains", "does_not_contain", &["p%l"], vec![]),
        (
            "text",
            "contains",
            "does_not_contain",
            &[theirs, "0%_A"],
            vec![theirs, odd],
        ),
        ("name", "is", "is_not", &["payroll", "nobody"], vec![secret]),
        ("name", "is", "is_not", &["Payroll", "pay"], vec![]),
        (
            "name",
            "contains",
            "does_not_contain",
            &["PAY"],
            vec![secret, accents],
        ),
        ("name", "contains", "does_not_contain", &[&lost[..]], vec![]),
        (
            "name",
            "exists",
            "does_not_exist",
            &[],
            vec![secret, accents, odd],
        ),
        ("id", "is", "is_not", &[&lost[..], "none"], vec![lost]),
        (
            "id",
            "contains",
            "does_not_contain",
            &["HEIR"],
            vec![theirs],
        ),
        (
            "owner",
            "is",
            "is_not",
            &["reports"],
            vec![public, private, active],
        ),
        (
            "owner",
            "contains",
            "does_not_contain",
            &["ACME"],
            vec![theirs],
        ),
        ("tenant", "is", "is_not", &["acme"], vec![theirs]),
        (
            "tenant",
            "contains",
            "does_not_contain",
            &["CM"],
            vec![theirs],
        ),
        ("tenant", "contains", "does_not_contain", &["%"], vec![]),
        (
            "object_type",
            "is",
            "is_not",
            &["SecretData", "PublicKey"],
            vec![secret, public],
        ),
        (
            "state",
            "is",
            "is_not",
            &["Active", "Destroyed"],
            vec![destroyed, active],
        ),
        ("algorithm", "is", "is_not", &["RSA"], vec![public, private]),
        (
            "algorithm",
            "exists",
            "does_not_exist",
            &[],
            but(&[theirs, blob, secret]),
        ),
        (
            "length",
            "is",
            "is_not",
            &["2048", "1"],
            vec![public, private],
        ),
        (
            "length",
            "exists",
            "does_not_exist",
            &[],
            but(&[theirs, blob, secret]),
        ),
        (
            "usage",
            "is",
            "is_not",
            &["Sign", "Verify"],
            vec![public, private],
        ),
        ("usage", "is", "is_not", &["Encrypt|Sign"], vec![]),
        (
            "usage",
            "exists",
            "does_not_exist",
            &[],
            but(&[theirs, blob, secret]),
        ),
        ("key_gone", "is", "is_not", &["true"], vec![lost]),
        (
            "key_gone",
            "is",
            "is_not",
            &["true", "false"],
            every.to_vec(),
        ),
    ] {
        let rest = but(&found);
        of(&[(field, op, values)], found);
        of(&[(field, denied, values)], rest);
    }
    of(&[("key_gone", "is", &["false"])], but(&[lost]));
    of(
        &[("length", "less", &["2048"])],
        vec![destroyed, lost, active, accents, odd],
    );
    of(&[("length", "at_least", &["2048"])], vec![public, private]);
    of(&[("length", "at_least", &["2049"])], vec![]);
    of(&[("length", "less", &["0"])], vec![]);
    let moment = "1970-01-01T00:16:40Z";
    of(&[("initial_date", "before", &[moment])], vec![]);
    of(&[("initial_date", "after", &[moment])], every.to_vec());
    let later = "1970-01-01T00:16:40.5Z";
    of(&[("initial_date", "before", &[later])], vec![theirs]);
    of(&[("initial_date", "after", &[later])], but(&[theirs]));
    // All of them together, twice of one field too.
    of(
        &[
            ("owner", "is", &["app"]),
            ("object_type", "is", &["SymmetricKey"]),
            ("state", "is_not", &["Destroyed"]),
            ("state", "is", &["PreActive", "Destroyed"]),
            ("text", "contains", &["a"]),
            ("name", "exists", &[]),
            ("key_gone", "is", &["false"]),
        ],
        vec![accents, odd],
    );
    of(
        &[
            ("state", "is", &["Active"]),
            ("state", "is", &["Destroyed"]),
        ],
        vec![],
    );
    of(
        &[("tenant", "is", &["acme"]), ("tenant", "is_not", &["acme"])],
        vec![],
    );
    // And with the parameters that there were.
    let both = by(&[("state", "is_not", &["PreActive"])]);
    for (more, found) in [
        ("state=Active", vec![active.clone()]),
        ("state=PreActive", vec![]),
        ("tenant=acme", vec![]),
        ("owner=reports", vec![active.clone()]),
    ] {
        assert_eq!(ids(&lab.looks(&format!("{both}&{more}"))), found, "{more}");
    }
    // A cursor is of its filters, and of any limit.
    let page = by(&[("owner", "is", &["app"])]).replace("limit=200", "limit=2");
    let first = lab.looks(&page);
    assert_eq!(items(&first).len(), 2);
    let next = first["next"].as_str().unwrap();
    let rest = lab.looks(&format!(
        "{}&cursor={next}",
        page.replace("limit=2", "limit=200&refresh=true")
    ));
    assert_eq!(items(&rest).len(), 4);
    let other = by(&[("owner", "is", &["reports"])]);
    let said = lab.asks("GET", &format!("{other}&cursor={next}"));
    assert_eq!(said.code(), "bad_cursor");
}

/// Whoever signed in may send anything: it is refused by its place, which quotes nothing of
/// it, and the server goes on.
#[test]
fn a_filter_that_cannot_be_is_refused_by_its_place() {
    let lab = lab();
    let one = |field: &str, op: &str, values: Value| {
        json!([{ "field": field, "op": op, "values": values }]).to_string()
    };
    let many = |count: usize| json!(vec!["a"; count]);
    let filters = |count: usize| {
        let filter = json!({ "field": "text", "op": "contains", "values": ["a"] });
        Value::Array(vec![filter; count]).to_string()
    };
    assert_eq!(lab.asks("GET", &raw(&filters(16))).status, 200);
    assert_eq!(
        lab.asks("GET", &raw(&one("id", "is", many(32)))).status,
        200
    );
    let longest = one("text", "contains", json!(["\u{f1}".repeat(256)]));
    assert_eq!(lab.asks("GET", &raw(&longest)).status, 200);
    for (filter, at) in [
        ("x".to_owned(), "filter"),
        ("{}".to_owned(), "filter"),
        ("null".to_owned(), "filter"),
        ("[".repeat(300), "filter"),
        (filters(17), "filter"),
        ("[1]".to_owned(), "filter[0]"),
        ("[{}]".to_owned(), "filter[0]"),
        (r#"[{"field":"id","op":"is"}]"#.to_owned(), "filter[0]"),
        (
            r#"[{"field":"id","op":"is","values":["a"],"or":1}]"#.to_owned(),
            "filter[0]",
        ),
        (one("id", "is", json!("a")), "filter[0]"),
        (one("o.id", "is", json!(["a"])), "filter[0].field"),
        (one("version", "is", json!(["a"])), "filter[0].field"),
        (one("id", "=", json!(["a"])), "filter[0].op"),
        (one("id", "exists", json!([])), "filter[0].op"),
        (one("text", "is", json!(["a"])), "filter[0].op"),
        (one("state", "contains", json!(["Act"])), "filter[0].op"),
        (one("id", "is", json!([])), "filter[0].values"),
        (one("name", "exists", json!(["a"])), "filter[0].values"),
        (one("length", "less", json!(["1", "2"])), "filter[0].values"),
        (one("id", "is", many(33)), "filter[0].values"),
        (one("id", "is", json!(["a", ""])), "filter[0].values[1]"),
        (one("id", "is", json!([1])), "filter[0].values[0]"),
        (one("id", "is", json!(["a\0"])), "filter[0].values[0]"),
        (
            one("id", "is", json!(["a".repeat(257)])),
            "filter[0].values[0]",
        ),
        (one("state", "is", json!(["active"])), "filter[0].values[0]"),
        (
            one("state", "is", json!(["0x00000002"])),
            "filter[0].values[0]",
        ),
        (
            one("object_type", "is", json!(["Key"])),
            "filter[0].values[0]",
        ),
        (
            one("algorithm", "is", json!(["ROT13"])),
            "filter[0].values[0]",
        ),
        (one("usage", "is", json!(["Fly"])), "filter[0].values[0]"),
        (one("length", "is", json!(["-1"])), "filter[0].values[0]"),
        (
            one("length", "at_least", json!(["1e3"])),
            "filter[0].values[0]",
        ),
        (one("key_gone", "is", json!(["yes"])), "filter[0].values[0]"),
        (
            one("initial_date", "before", json!(["today"])),
            "filter[0].values[0]",
        ),
    ] {
        is_wrong(&lab, &raw(&filter), at);
    }
}

/// What the list says besides of what kind an object is.
#[test]
fn the_list_says_the_kind_of_a_certificate_of_a_secret_datum_and_the_curve_of_a_key() {
    let lab = lab();
    let kmip = Kmip::of(&lab);
    let secret = kmip.register("app", password(), vec![]);
    let certificate = kmip.register("app", certificate(), vec![]);
    let plain = kmip.create("app", vec![]);
    let on = kmipkit::protocol::attributes::CryptographicDomainParameters::curve(
        kmipkit::spec::RecommendedCurve::P256,
    );
    let curve = "of a curve";
    plant(
        &lab,
        curve,
        "app",
        &[Attribute::CryptographicDomainParameters(on)],
    );
    let page = lab.looks("/objects");
    for (id, kinds) in [
        (&*secret, json!([null, null, "Password"])),
        (&*certificate, json!([null, "X_509", null])),
        (&*plain, json!([null, null, null])),
        (curve, json!(["P_256", null, null])),
    ] {
        let mut all = items(&page).iter();
        let item = all.find(|item| item["id"] == id).unwrap();
        let said = json!([
            item["curve"],
            item["certificate_type"],
            item["secret_data_type"]
        ]);
        assert_eq!(said, kinds, "{id}");
    }
    // What it was is known once it is destroyed too, and is no secret.
    assert!(kmip.destroy("app", &secret));
    let gone = lab.looks(&format!("/objects/{secret}"));
    assert_eq!(gone["state"], "Destroyed");
    assert_eq!(gone["secret_data_type"], "Password");
}
