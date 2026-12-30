//! Two tenants of one server: what one has is, for the other, as what does not
//! exist, though they use the same names and the same identifiers; and how one is
//! removed (`docs/tenants.md`, decision 0089).
//!
//! The clients of the lab are of the tenant `acme` ([`Lab::moved`]), beside
//! [`NEIGHBOUR`], of the default one. A cut at every step beside another tenant is
//! in `tests/cuts.rs`.

use kmipkit::protocol::objects::Certificate;
use kmipkit::protocol::operations::{
    CreateCredentialRequest, DefaultsInformation, ObjectDefaults, SetDefaultsRequest,
};
use kmipkit::spec::{CertificateType, CredentialType};
use kmipkit_plugin::{CreateKey, KeySpec};
use kmipkit_server_core::core::adopt::Adoption;
use kmipkit_server_core::core::compare::Difference;
use kmipkit_server_core::core::tenants::{Keys, Removal, Removed};
use kmipkit_server_core::door::certificates::Identity;
use kmipkit_server_core::store::StoreError;

mod lab;
use lab::asks::{ASKS, client, credential, encrypt, group, made, user};
use lab::authority::certifying;
use lab::makings::{aes, bytes_of, importing, pair, pair_with, registered};
use lab::*;

const V: Version = Version::V2_1;
const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];

fn name(text: &str) -> Attribute {
    Attribute::Name(Name::new(text))
}

/// `from` changed for `to` wherever it is in the bytes: the two are as long.
fn changed(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let (from, mut bytes) = (from.as_bytes(), bytes.to_vec());
    for at in 0..=bytes.len().saturating_sub(from.len()) {
        if bytes[at..].starts_with(from) {
            bytes[at..at + from.len()].copy_from_slice(to.as_bytes());
        }
    }
    bytes
}

/// The item of the answer to these bytes, as text, and whether it went well.
fn answered(lab: &Lab, client: &str, request: &[u8]) -> (String, bool) {
    let client = Client::new(client, [7; 32], "CN=a client", "CN=the authority");
    let answer = lab.desk.answer(&client, request);
    let answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
    let [item] = &answer.batch_items[..] else {
        panic!("one item: {answer:?}")
    };
    (format!("{item:?}"), item.is_success())
}

/// Every operation, in every version that has it, asked by a client of one tenant
/// about the objects of another: it is told, word for word, what it is told of
/// identifiers that nobody has; the backend hears nothing; and nothing changes.
#[test]
fn an_object_of_another_tenant_is_as_one_that_does_not_exist() {
    // Each has an authority, or nobody of the other would certify anything.
    let (lab, _) = certifying(Lab::keeping(), false);
    let mut of_the_neighbours = lab.settings.authorities[0].clone();
    of_the_neighbours.clients = vec![NEIGHBOUR.to_owned()];
    let (mut lab, _) = certifying(lab.moved(), false);
    lab.settings.authorities.push(of_the_neighbours);
    lab.restart();
    let mut about_an_object = 0;
    for ask in ASKS {
        for version in VERSIONS {
            if !ask.operation.is_defined_in(version) {
                continue;
            }
            let what = format!("{:?} {}, {version}", ask.operation, ask.how);
            // An Import names its object by how many operations there were.
            lab.create().unwrap();
            let item = (ask.item)(&lab, version);
            let mut request = RequestMessage::new(version, vec![item]);
            let asks = match client(ask) {
                MANAGER => THEIR_MANAGER,
                _ => NEIGHBOUR,
            };
            if asks == THEIR_MANAGER {
                request.header.credentials.push(of_the_manager());
            }
            let request = ttlv::encode(&request.encode().unwrap()).unwrap();
            // The same, of objects that are of nobody.
            let mut of_nobody = request.to_vec();
            for (number, (id, ..)) in lab.objects().iter().enumerate() {
                let nobody = format!("{number:0>width$}", width = id.len());
                of_nobody = changed(&of_nobody, id, &nobody);
            }

            let before = lab.all_of(ACME);
            lab.cuts.calls();
            let told = answered(&lab, asks, &request);
            let calls = lab.cuts.calls();
            assert_eq!(lab.all_of(ACME), before, "{what}: {told:?}");
            if of_nobody == *request {
                // It names no object: a creation, a search, a hash.
                assert!(told.1, "{what}: {told:?}");
                continue;
            }
            about_an_object += 1;
            // One that comes wrapped names the key that wraps it, which is not here.
            if ask.operation == Operation::Import && ask.how != "a wrapped key" {
                // The identifier is free here: it is a new object.
                assert!(told.1, "{what}: {told:?}");
                continue;
            }
            assert!(!told.1, "{what}: {told:?}");
            assert_eq!(calls, [""; 0], "{what}");
            assert_eq!(told, answered(&lab, asks, &of_nobody), "{what}");
        }
    }
    assert!(about_an_object > 50, "{about_an_object}");
    // What the neighbour made is of it, and no search of the others finds it.
    assert!(!lab.all_of(DEFAULT_TENANT).is_empty());
    let found = lab.locate(V, vec![]);
    let of_acme: Vec<_> = lab.objects().into_iter().map(|(id, ..)| id).collect();
    assert!(found.iter().all(|id| of_acme.contains(id)));
}

/// One identifier and one name in two tenants are two objects, in the three
/// versions, from the first operation to the last.
#[test]
fn two_tenants_use_the_same_identifiers_and_names() {
    let lab = Lab::keeping().moved();
    let secret = |of: &ManagedObject| bytes_of(of);
    for version in VERSIONS {
        let id = format!("the payroll key {version}");
        let with = |byte| {
            let mut attributes = key_attributes();
            attributes.push(name(&id));
            importing(&id, &aes(byte), attributes, None)
        };
        for (client, byte) in [("lab", 1), (NEIGHBOUR, 2)] {
            lab.import_as(client, version, &with(byte)).unwrap();
            // Of its own tenant it is there already, whoever has it.
            let taken = lab.import_as(client, version, &with(3));
            assert_eq!(taken, Err(ResultReason::ObjectAlreadyExists));
        }
        for (client, byte) in [("lab", 1), (NEIGHBOUR, 2)] {
            let got = lab.one(client, version, get_item(version, Some(&id), None));
            let got = GetResponse::decode(&got.unwrap(), version).unwrap();
            assert_eq!(secret(&got.object), [byte; 32]);
            let found = lab.locate_as(client, version, &locate_request(vec![name(&id)]));
            assert_eq!(found.unwrap(), (vec![id.clone()], Some(1)));
        }

        // Each is changed, used, replaced and destroyed alone.
        let theirs = lab.all_of(DEFAULT_TENANT);
        let comment = Attribute::Comment("of acme".to_owned());
        lab.change_as("lab", version, &id, Change::Add(comment))
            .unwrap();
        lab.one("lab", version, activate_item(version, Some(&id)))
            .unwrap();
        let again = importing(&id, &aes(4), key_attributes(), Some(true));
        lab.import_as("lab", version, &again).unwrap();
        lab.one("lab", version, destroy_item(version, Some(&id)))
            .unwrap();
        assert_eq!(lab.all_of(DEFAULT_TENANT), theirs, "{version}");
        let got = lab.one(NEIGHBOUR, version, get_item(version, Some(&id), None));
        let got = GetResponse::decode(&got.unwrap(), version).unwrap();
        assert_eq!(secret(&got.object), [2; 32]);
        // The name is free where its object was destroyed, and only there.
        let named = vec![name(&id)];
        lab.create_with(version, named.clone()).unwrap();
        let attributes = [key_attributes(), named].concat();
        let taken = lab.one(NEIGHBOUR, version, create_with(version, attributes));
        assert!(taken.is_err());
    }
    // In the backend each has its own label, which says no tenant.
    let labels = lab.texts("SELECT coalesce(key_label, id) FROM objects WHERE key_ref IS NOT NULL");
    let labels: std::collections::HashSet<_> = labels.into_iter().flatten().flatten().collect();
    assert_eq!(labels.len(), lab.keys().len());
    assert!(labels.iter().all(|label| !label.contains(ACME)));
    lab.settled();
}

/// The number of times a key was used, its limits and what the audit trail says
/// are of each tenant.
#[test]
fn what_is_counted_and_audited_is_of_each_tenant() {
    let lab = Lab::keeping().moved();
    let come = Attribute::ActivationDate(makings::COME);
    let of = |byte| {
        let attributes = [key_attributes(), vec![come.clone()]].concat();
        importing("one", &aes(byte), attributes, None)
    };
    lab.import(V, &of(1)).unwrap();
    lab.import_as(NEIGHBOUR, V, &of(2)).unwrap();
    // The lines of the two at once, as a server with many clients has them.
    std::thread::scope(|scope| {
        for (client, times) in [("lab", 7), (NEIGHBOUR, 4)] {
            for _ in 0..times {
                let lab = &lab;
                scope.spawn(move || lab.one(client, V, encrypt("one", V)).unwrap());
            }
        }
    });
    let version = Version::V3_0;
    for (client, uses) in [("lab", 7), (NEIGHBOUR, 4)] {
        let said = lab.attributes_as(client, version, "one", &[Tag::EncryptCounter]);
        assert_eq!(said.unwrap(), [Attribute::EncryptCounter(uses)]);
    }
    let lines = |tenant: &str| {
        let of = format!(
            "SELECT DISTINCT client FROM audit WHERE operation = 'Encrypt' AND tenant = '{tenant}'"
        );
        lab.texts(&of)
            .into_iter()
            .flatten()
            .flatten()
            .collect::<Vec<_>>()
    };
    assert_eq!(lines(ACME), ["lab"]);
    assert_eq!(lines(DEFAULT_TENANT), [NEIGHBOUR]);
}

/// *Set Defaults* changes the keys of the tenant of who asks for it, and what
/// *Query* says to it.
#[test]
fn the_defaults_are_of_a_tenant() {
    let settings = Settings {
        set_defaults: true,
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings).moved();
    let all = DefaultsInformation {
        object_defaults: vec![ObjectDefaults {
            object_type: Some(ObjectType::SymmetricKey.into()),
            object_types: None,
            attributes: key_attributes(),
            object_groups: None,
        }],
    };
    let set = SetDefaultsRequest {
        defaults_information: Some(all),
    };
    // KMIP 2.0 does not have the operation.
    for version in &VERSIONS[1..] {
        let version = *version;
        let item = |request: &SetDefaultsRequest| {
            RequestBatchItem::new(Operation::SetDefaults, request.encode(version).unwrap())
        };
        lab.one("lab", version, item(&set)).unwrap();
        let bare = |client| {
            lab.one(client, version, create_with(version, vec![]))
                .is_ok()
        };
        assert_eq!((bare("lab"), bare(NEIGHBOUR)), (true, false), "{version}");
        let query = QueryRequest {
            query_functions: vec![QueryFunction::QueryDefaultsInformation.into()],
            ..QueryRequest::default()
        };
        let says = |client| {
            let query = query.encode(version).unwrap();
            let said = lab.one(
                client,
                version,
                RequestBatchItem::new(Operation::Query, query),
            );
            format!("{:?}", said.unwrap()).contains("CryptographicLength")
        };
        assert_eq!((says("lab"), says(NEIGHBOUR)), (true, false), "{version}");
        // The neighbour takes out its own, which are none.
        let none = SetDefaultsRequest {
            defaults_information: None,
        };
        lab.one(NEIGHBOUR, version, item(&none)).unwrap();
        assert!(bare("lab"));
    }
}

/// An operation that is open on an object of one tenant, in this node or in
/// another, does not make a request of another wait for its own object with that
/// identifier.
#[test]
fn nobody_waits_for_another_tenant() {
    let lab = Lab::keeping().moved();
    let asked = importing("one", &aes(1), key_attributes(), None);
    lab.import_as(NEIGHBOUR, V, &asked).unwrap();
    let id = ObjectId("one".to_owned());
    // This process is at it, and so is another node.
    let _taken = lab.core.take(&id);
    let mut open = lab.store.begin().unwrap();
    let hour = Duration::from_secs(3600);
    open.journal_open(DEFAULT_TENANT, &id, None, JournalKind::Destroy, hour)
        .unwrap();
    open.commit().unwrap();

    let start = Instant::now();
    lab.import(V, &asked).unwrap();
    lab.activate("one").unwrap();
    let reason = Some(RevocationReasonCode::KeyCompromise);
    lab.revoke(V, "one", reason, None).unwrap();
    lab.destroy("one").unwrap();
    // One that waits does it for as long as a call may take.
    assert!(start.elapsed() < Settings::default().call_timeout / 2);
}

fn certificate_item(der: &[u8]) -> RequestBatchItem {
    let certificate = Certificate::new(CertificateType::X509, der.to_vec());
    let request = CreateCredentialRequest {
        credential_type: CredentialType::Certificate.into(),
        attributes: Vec::new(),
        credential: ManagedObject::Certificate(certificate),
    };
    let request = request.encode(Version::V3_0).unwrap();
    RequestBatchItem::new(Operation::CreateCredential, request)
}

/// The users and the groups that KMIP makes are of a tenant, and their names are
/// free in another. A certificate is the exception: it says whose a connection is,
/// so it is a credential once in the whole server (decision 0089, point 6).
#[test]
fn users_are_of_a_tenant_and_a_certificate_is_of_one_in_the_server() {
    let lab = Lab::new().moved();
    let v = Version::V3_0;
    for manager in [MANAGER, THEIR_MANAGER] {
        lab.one(manager, v, group(v, name("makers of keys")))
            .unwrap();
        let again = lab.one(manager, v, group(v, name("makers of keys")));
        assert!(again.is_err());
    }
    // A link to a credential of another tenant names none.
    let theirs = made(&lab, v, credential(v));
    let item = user(&lab, v, theirs, None);
    let refused = lab.one(THEIR_MANAGER, v, item);
    assert_eq!(refused.map(drop), Err(ResultReason::InvalidAttributeValue));

    let identity = Identity::authority("ana", (-1, 1)).unwrap();
    let der = identity.certificate().to_der().unwrap();
    lab.one(MANAGER, v, certificate_item(&der)).unwrap();
    let before = lab.all_of(DEFAULT_TENANT);
    for manager in [MANAGER, THEIR_MANAGER] {
        let again = lab.one(manager, v, certificate_item(&der));
        assert_eq!(again.map(drop), Err(ResultReason::InvalidField));
    }
    assert_eq!(lab.all_of(DEFAULT_TENANT), before);
}

/// What is left half done in two tenants at once, with one identifier, is
/// finished in each, with its lines in each. The backend of the lab says if a key
/// was ever asked for as that of another tenant.
#[test]
fn the_journal_finishes_the_work_of_each_tenant() {
    let mut lab = Lab::keeping().moved();
    let asked = |byte| importing("one", &aes(byte), key_attributes(), None);
    for (client, call) in [("lab", "import_key"), (NEIGHBOUR, "import_key")] {
        lab.cuts.next(call, Cut::AnswerLost);
        assert!(lab.import_as(client, V, &asked(1)).is_err());
    }
    assert_eq!(lab.keys().len(), 2);
    lab.restart();
    lab.pass();
    assert!(lab.keys().is_empty());
    let undone = "SELECT tenant FROM journal WHERE phase = 'undone' ORDER BY tenant";
    let both = [[Some(ACME.to_owned())], [Some("default".to_owned())]];
    assert_eq!(lab.texts(undone), both);
    let lines = "SELECT DISTINCT tenant FROM audit WHERE operation LIKE 'journal: %' ORDER BY 1";
    assert_eq!(lab.texts(lines), both);

    // And a destruction is finished in the one that asked for it.
    for client in ["lab", NEIGHBOUR] {
        lab.import_as(client, V, &asked(1)).unwrap();
    }
    lab.cuts.next("destroy_key", Cut::AnswerLost);
    assert!(lab.destroy("one").is_err());
    lab.pass();
    assert_eq!(lab.state("one"), State::Destroyed);
    lab.one(NEIGHBOUR, V, get_item(V, Some("one"), None))
        .unwrap();
    lab.settled();
}

/// Another node of the server has the same tenants, and tells nobody of another
/// what changed.
#[test]
fn two_nodes_have_the_same_tenants() {
    let one = Lab::new().moved();
    let two = one.node();
    let listening = [ACME, DEFAULT_TENANT].map(|tenant| one.core.listen(tenant));
    let id = two.create().unwrap();
    assert_eq!(one.state(&id), State::PreActive);
    let theirs = two.one(NEIGHBOUR, V, get_item(V, Some(&id), None));
    assert_eq!(theirs.map(drop), Err(ResultReason::ObjectNotFound));
    two.activate(&id).unwrap();
    let theirs = two.create_as(NEIGHBOUR, V).unwrap();
    two.one(NEIGHBOUR, V, activate_item(V, Some(&theirs)))
        .unwrap();
    let mut heard = [Vec::new(), Vec::new()];
    // Any transaction of the whole PostgreSQL may delay it, of another test too.
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(1050));
        one.core.hear();
        for (heard, listening) in heard.iter_mut().zip(&listening) {
            let told = listening.try_iter().flat_map(|told| told.to_vec());
            heard.extend(told.map(|told| told.object.0));
        }
        if heard.iter().all(|heard| !heard.is_empty()) {
            break;
        }
    }
    assert_eq!(heard, [vec![id], vec![theirs]]);
}

// --- The comparison and the adoption --------------------------------------------

fn compared(lab: &Lab) -> Vec<Difference> {
    let mut found = Vec::new();
    lab.core
        .compare(&|| false, &mut |one| found.push(one.clone()))
        .unwrap();
    found
}

/// The backend is compared with all the tenants: a key of any of them is known,
/// and what is said of an object says whose it is.
#[test]
fn the_comparison_and_the_adoption_know_the_tenants() {
    let lab = Lab::keeping().moved();
    let id = lab.create().unwrap();
    lab.create_as(NEIGHBOUR, V).unwrap();
    assert_eq!(compared(&lab), []);
    let (label, key) = (ObjectId(id.clone()), lab.stored(&id).key.unwrap());
    let context = Context::new(RequestId([0; 16]), Instant::now() + Duration::from_secs(10));
    lab.truth.destroy_key(&context, &label, &key).unwrap();
    let found = compared(&lab);
    let said: Vec<_> = found.iter().map(Difference::to_string).collect();
    let expected = format!("gone: {id} of the tenant acme: the backend does not have its key");
    assert!(
        said.len() == 1 && said[0].starts_with(&expected),
        "{said:?}"
    );

    // A key of nobody is adopted by the tenant of its owner, and then no other
    // finds it to adopt.
    let spec = KeySpec::new(
        KeyClass::Symmetric,
        Some(CryptographicAlgorithm::Aes.into()),
        256,
    );
    let usage = CryptographicUsageMask::ENCRYPT;
    let request = CreateKey::new(ObjectId("strange".to_owned()), spec, usage, true);
    lab.truth.create_key(&context, &request).unwrap();
    let adopt = |owner: &str, tenant: &str| {
        let asked = Adoption {
            owner: owner.to_owned(),
            tenant: tenant.to_owned(),
            state: None,
            chosen: Vec::new(),
            apply: true,
        };
        let done = lab.core.adopt(&asked, &|| false, &mut |_| ()).unwrap();
        (done.known, done.adopted)
    };
    assert_eq!(adopt("lab", ACME), (1, 1));
    assert_eq!(adopt(NEIGHBOUR, DEFAULT_TENANT), (2, 0));
    let named = vec![name("strange")];
    assert_eq!(lab.locate(V, named.clone()).len(), 1);
    let theirs = lab.locate_as(NEIGHBOUR, V, &locate_request(named));
    assert_eq!(theirs.unwrap().0, [""; 0]);
}

// --- The end of a tenant ----------------------------------------------------------

fn remove(lab: &Lab, keys: Keys, apply: bool) -> (Result<Removed, String>, Vec<String>) {
    let asked = Removal {
        tenant: ACME.to_owned(),
        keys,
        apply,
    };
    let mut lines = Vec::new();
    let done = lab
        .core
        .remove_tenant(&asked, &|| false, &mut |line| lines.push(line));
    (done, lines)
}

/// A bit of everything: a key in use, one that is not, a pair, two that came, one
/// destroyed and a credential. Eight objects, and five keys. It answers the public
/// key of the pair.
fn furnished(lab: &Lab) -> ManagedObject {
    let id = lab.create_with(V, vec![name("in use")]).unwrap();
    lab.activate(&id).unwrap();
    lab.create().unwrap();
    let (_, public) = pair_with(lab, vec![], vec![]).unwrap();
    let public = lab.get(V, &public, None).unwrap();
    registered(lab).unwrap();
    let asked = importing("imported", &aes(3), key_attributes(), None);
    lab.import(V, &asked).unwrap();
    let gone = lab.create().unwrap();
    lab.destroy(&gone).unwrap();
    let v = Version::V3_0;
    lab.one(MANAGER, v, credential(v)).unwrap();
    // The neighbour has one with the same name and one with the same identifier.
    lab.import_as(NEIGHBOUR, V, &asked).unwrap();
    let attributes = [key_attributes(), vec![name("in use")]].concat();
    lab.one(NEIGHBOUR, V, create_with(V, attributes)).unwrap();
    public
}

#[test]
fn a_tenant_is_removed_with_its_keys_and_nothing_of_another() {
    let lab = Lab::keeping().moved();
    let public = furnished(&lab);
    let (theirs, all) = (lab.all_of(DEFAULT_TENANT), lab.all_of(ACME));
    let keys = lab.keys().len();

    // It is said first, and nothing changes.
    let whole = Removed {
        objects: 8,
        keys: 5,
        left: 8,
        later: false,
    };
    assert_eq!(
        remove(&lab, Keys::Destroy, false),
        (Ok(whole.clone()), vec![])
    );
    assert_eq!((lab.all_of(ACME), lab.keys().len()), (all, keys));
    lab.create().unwrap();

    let (done, lines) = remove(&lab, Keys::Destroy, true);
    let whole = Removed {
        objects: 9,
        keys: 6,
        left: 0,
        later: false,
    };
    assert_eq!((done, lines), (Ok(whole), vec![]));
    assert!(lab.all_of(ACME).is_empty());
    assert_eq!(lab.all_of(DEFAULT_TENANT), theirs);
    assert_eq!(lab.keys().len(), 2);

    // Its clients find nothing and add nothing, by any node, and are told why;
    // and each refusal has its line, with the tenant.
    let other = lab.node();
    for lab in [&lab, &other] {
        for version in VERSIONS {
            assert_eq!(lab.locate(version, vec![]), [""; 0]);
            assert_eq!(
                lab.create_as("lab", version),
                Err(ResultReason::PermissionDenied)
            );
            // The first goes to the backend, and the second does not.
            assert_eq!(registered(lab), Err(ResultReason::PermissionDenied));
            let uses = Attribute::CryptographicUsageMask(CryptographicUsageMask::VERIFY);
            let registered = lab.register(version, &public, vec![uses]);
            assert_eq!(registered, Err(ResultReason::PermissionDenied));
        }
        let v = Version::V3_0;
        let refused = lab.one(MANAGER, v, group(v, name("a group")));
        assert_eq!(refused.map(drop), Err(ResultReason::PermissionDenied));
        let asked = importing("imported", &aes(3), key_attributes(), None);
        assert_eq!(lab.import(V, &asked), Err(ResultReason::PermissionDenied));
    }
    let refused = lab.audit().into_iter().rev().take(16);
    for (client, _, _, outcome) in refused {
        assert!(["lab", MANAGER].contains(&client.as_str()));
        assert!(
            outcome == "success" || outcome == "failed: PermissionDenied",
            "{outcome}"
        );
    }
    assert_eq!(lab.keys().len(), 2);
    lab.create_as(NEIGHBOUR, V).unwrap();

    // Again: there is nothing to do. And nobody is called so any more.
    let (done, _) = remove(&lab, Keys::Destroy, true);
    assert_eq!(done, Ok(Removed::default()));
    assert_eq!(
        add_tenant(&*lab.store, ACME),
        Err(StoreError::AlreadyExists)
    );
    let closed = lab.core.tenants().unwrap();
    let closed = closed
        .iter()
        .map(|one| (one.name.as_str(), one.closed.is_some()));
    assert!(closed.eq([(DEFAULT_TENANT, false), (ACME, true)]));
    lab.settled();
}

#[test]
fn the_keys_of_a_tenant_can_be_left_in_the_backend() {
    let lab = Lab::keeping().moved();
    furnished(&lab);
    let theirs = lab.all_of(DEFAULT_TENANT);
    let keys = lab.keys();
    let label = lab.stored("imported").label().0.clone();
    let (done, lines) = remove(&lab, Keys::Leave, true);
    let whole = Removed {
        objects: 8,
        keys: 5,
        left: 0,
        later: false,
    };
    assert_eq!((done, lines), (Ok(whole), vec![]));
    assert!(lab.all_of(ACME).is_empty());
    assert_eq!(lab.all_of(DEFAULT_TENANT), theirs);
    // Each is where it was, of nobody: the audit trail says its label.
    assert_eq!(lab.keys(), keys);
    let unknown = compared(&lab);
    assert_eq!(unknown.len(), 5);
    assert!(
        unknown
            .iter()
            .all(|one| matches!(one, Difference::Unknown { .. }))
    );
    let said = lab
        .audit()
        .into_iter()
        .filter(|line| line.1 == "Remove Tenant");
    let said: Vec<_> = said.map(|line| line.3).collect();
    assert!(
        said.iter()
            .any(|line| line.contains(&format!("{label:?} stays")))
    );
}

/// A plugin that keeps its keys in the catalogue has nowhere to leave them.
#[test]
fn keys_that_are_in_the_catalogue_are_not_left() {
    let lab = Lab::declaring(|declared| declared.storage = Storage::InReference);
    let lab = lab.moved();
    lab.create().unwrap();
    let before = lab.all_of(ACME);
    for apply in [false, true] {
        let (done, _) = remove(&lab, Keys::Leave, apply);
        assert!(done.unwrap_err().contains("in the catalogue"));
    }
    assert_eq!(lab.all_of(ACME), before);
    lab.create().unwrap();
    let (done, _) = remove(&lab, Keys::Destroy, true);
    assert_eq!(done.unwrap().left, 0);
}

/// A backend that erases its keys later (decision 0087): it is refused unless the
/// operator allows it, and then the keys are said to be there still, and until when.
#[test]
fn keys_that_are_erased_later_are_said_to_be_there_still() {
    let lab = Lab::destroying_later(false).moved();
    lab.create().unwrap();
    let before = lab.all_of(ACME);
    for apply in [false, true] {
        let (done, _) = remove(&lab, Keys::Destroy, apply);
        assert!(done.unwrap_err().contains("plugin.may_destroy_later"));
    }
    assert_eq!(lab.all_of(ACME), before);
    assert!(!remove(&lab, Keys::Leave, true).0.unwrap().later);

    let lab = Lab::destroying_later(true).moved();
    lab.create().unwrap();
    assert!(remove(&lab, Keys::Destroy, false).0.unwrap().later);
    let (done, lines) = remove(&lab, Keys::Destroy, true);
    let done = done.unwrap();
    assert!(
        done.later && done.left == 0 && lines.is_empty(),
        "{lines:?}"
    );
    let dates = lab.audit().into_iter();
    let dates = dates.filter(|line| line.3.contains("the backend erases the key on"));
    assert_eq!(dates.count(), 1);
}

/// A creation has no object until its end, and the backend may have its key: it is
/// not said that nothing is left until the journal has finished with it.
#[test]
fn a_creation_that_is_not_finished_is_left() {
    for keys in [Keys::Destroy, Keys::Leave] {
        let lab = Lab::new().moved();
        lab.cuts.next("create_key", Cut::AnswerLost);
        lab.create().unwrap_err();
        assert_eq!((lab.objects().len(), lab.keys().len()), (0, 1));
        let ended = || lab.audit().pop().unwrap().3;

        let (done, lines) = remove(&lab, keys, true);
        assert_eq!(done.unwrap().left, 1);
        assert!(
            lines.len() == 1 && lines[0].starts_with("left: 1 creations"),
            "{lines:?}"
        );
        assert!(ended().starts_with("not ended: 0 objects and 1 creations"));

        lab.pass();
        assert!(lab.keys().is_empty());
        let (done, lines) = remove(&lab, keys, true);
        assert_eq!((done.unwrap().left, lines.len()), (0, 0));
        assert!(ended().starts_with("success: nothing of it is left"));
        lab.settled();
    }
}

#[test]
fn what_is_not_removed() {
    let lab = Lab::keeping().moved();
    let asked = |tenant: &str| Removal {
        tenant: tenant.to_owned(),
        keys: Keys::Destroy,
        apply: true,
    };
    for (tenant, why) in [(DEFAULT_TENANT, "is not removed"), ("globex", "no tenant")] {
        let refused = lab
            .core
            .remove_tenant(&asked(tenant), &|| false, &mut |_| ());
        assert!(refused.unwrap_err().contains(why));
    }

    // A key the backend does not let go keeps its object, and it is said. The
    // others go, and the next time so does it.
    let ids = [lab.create().unwrap(), lab.create().unwrap()];
    let first = ids.iter().min().unwrap();
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Denied));
    let (done, lines) = remove(&lab, Keys::Destroy, true);
    assert_eq!(done.unwrap().left, 1);
    let expected = format!("left: {first}: the backend refuses");
    assert!(
        lines.len() == 1 && lines[0].starts_with(&expected),
        "{lines:?}"
    );
    assert_eq!(lab.objects().len(), 1);
    // It is there, and its client may still use it and destroy it.
    lab.activate(first).unwrap();
    assert_eq!(lab.create(), Err(ResultReason::PermissionDenied));
    let (done, _) = remove(&lab, Keys::Destroy, true);
    assert_eq!(done.unwrap().left, 0);
    lab.settled();
}

/// The end of a tenant, cut at every write of the catalogue and at every call to
/// the backend, in the three ways: the next time ends it, no key of it is left, and
/// the other tenant is as it was.
#[test]
fn the_end_of_a_tenant_that_is_cut_is_ended_the_next_time() {
    #[derive(Debug, Clone)]
    enum Step {
        Lost(u64),
        Unheard(u64),
        Call(&'static str, Cut),
    }
    let ready = || {
        let lab = Lab::keeping().moved();
        let id = lab.create().unwrap();
        lab.activate(&id).unwrap();
        pair(&lab).unwrap();
        lab.create_as(NEIGHBOUR, V).unwrap();
        lab.store.fail_at(0);
        lab.cuts.calls();
        lab
    };
    for keys in [Keys::Destroy, Keys::Leave] {
        let lab = ready();
        remove(&lab, keys, true).0.unwrap();
        let writes = lab.store.writes();
        let mut steps: Vec<_> = (1..=writes)
            .flat_map(|write| [Step::Lost(write), Step::Unheard(write)])
            .collect();
        let mut calls = lab.cuts.calls();
        calls.sort_unstable();
        calls.dedup();
        for call in calls {
            for cut in [Cut::RequestLost, Cut::AnswerLost, Cut::Panic] {
                steps.push(Step::Call(call, cut));
            }
        }
        assert!(steps.len() > 8, "{steps:?}");
        for step in steps {
            let mut lab = ready();
            let theirs = lab.all_of(DEFAULT_TENANT);
            let kept = lab.keys().len();
            match step.clone() {
                Step::Lost(write) => lab.store.fail_at(write),
                Step::Unheard(write) => lab.store.lose_the_answer_at(write),
                Step::Call(call, cut) => lab.cuts.next(call, cut),
            }
            let cut = remove(&lab, keys, true);
            // The server falls with it.
            lab.restart();
            lab.ended();
            let (done, lines) = remove(&lab, keys, true);
            let why = format!("{keys:?}, {step:?}: {cut:?} and then {lines:?}");
            assert_eq!(done.unwrap().left, 0, "{why}");
            assert!(lab.all_of(ACME).is_empty(), "{why}");
            assert_eq!(lab.all_of(DEFAULT_TENANT), theirs, "{why}");
            let left = match keys {
                Keys::Destroy => 1,
                Keys::Leave => kept,
            };
            assert_eq!(lab.keys().len(), left, "{why}");
            let refused = lab.create();
            assert_eq!(refused, Err(ResultReason::PermissionDenied), "{why}");
        }
    }
}
