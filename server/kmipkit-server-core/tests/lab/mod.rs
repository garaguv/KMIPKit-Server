//! The laboratory of the tests of the core: a core on a catalogue of its
//! own, a real PostgreSQL (`CONTRIBUTING.md`), behind the store that fails
//! on purpose, and the fake backend, behind the backend that fails on
//! purpose.

// Each file of tests uses a part of it, and of what it brings.
#![allow(dead_code, unused_imports)]

pub use std::sync::Arc;
pub use std::time::{Duration, Instant};

pub use kmipkit::Version;
pub use kmipkit::protocol::Identifier;
pub use kmipkit::protocol::attributes::Attribute;
pub use kmipkit::protocol::attributes::{Name, RevocationReason};
pub use kmipkit::protocol::credential::{Credential, Ticket};
pub use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
pub use kmipkit::protocol::objects::ManagedObject;
pub use kmipkit::protocol::operations::{
    ActivateRequest, AddAttributeRequest, AdjustAttributeRequest, AdjustmentValue,
    AttributeReference, CheckRequest, CreateRequest, CreateResponse, DeleteAttributeRequest,
    DestroyRequest, GetAttributeListRequest, GetAttributeListResponse, GetAttributesRequest,
    GetAttributesResponse, GetRequest, GetResponse, LocateRequest, LocateResponse, LoginRequest,
    LoginResponse, LogoutRequest, ModifyAttributeRequest, ObliterateRequest, Payload, QueryRequest,
    RegisterRequest, RegisterResponse, RevokeRequest, SetAttributeRequest,
};
pub use kmipkit::spec::{
    AdjustmentType, CryptographicAlgorithm, CryptographicUsageMask, Enumeration, KeyFormatType,
    ObjectType, Operation, QueryFunction, ResultReason, ResultStatus, RevocationReasonCode, State,
    Tag,
};
pub use kmipkit::ttlv;
pub use kmipkit_plugin::{
    Backend, Call, Capabilities, Client, Config, Context, ErrorKind, KeyClass, KeyRef, ObjectId,
    Plugin, RequestId, StateChange, Storage,
};
pub use kmipkit_plugin_fake::FakePlugin;

pub mod asks;
pub mod authority;
mod keeper;
pub mod makings;
pub mod other;
pub mod wrapping;
pub use keeper::{ASTRAY, Descriptions, Keeper};
pub use kmipkit_server_core::core::tenants::add_tenant;
pub use kmipkit_server_core::core::{Core, Settings};
pub use kmipkit_server_core::door::testing::{Desk, cheap_hash};
pub use kmipkit_server_core::door::{
    Clients, MAKE_USERS, Operations, Permissions, Wrapping, WrittenPermissions,
};
pub use kmipkit_server_core::gate::{Cut, Cuts, FailingBackend, Gate, Stop};
pub use kmipkit_server_core::store::{
    DEFAULT_TENANT, FailingStore, JournalEnd, JournalKind, Object, Store, Transaction,
};
pub use kmipkit_server_postgres::testing::TestCatalogue;

/// A core on a catalogue of its own and a fake backend, both able to fail
/// when told.
pub struct Lab {
    pub catalogue: Arc<TestCatalogue>,
    pub plugin: Arc<dyn Plugin>,
    /// What the backend holds, with nothing that fails in between.
    pub truth: Arc<dyn Backend>,
    /// The labels of the keys that were in a real backend before the lab.
    pub others: Vec<Option<String>>,
    /// What a backend that keeps *Description* has, if this one does.
    pub descriptions: Option<Descriptions>,
    pub settings: Settings,
    pub store: Arc<FailingStore>,
    pub cuts: Cuts,
    pub core: Arc<Core>,
    pub desk: Desk,
    /// The tenant of its clients, and that of what [`objects`](Lab::objects) and
    /// the others that look say.
    pub tenant: &'static str,
}

/// What a client was answered: the reason of a failure.
pub type Answer<T> = Result<T, ResultReason>;

impl Lab {
    /// A backend that keeps its keys and labels them.
    pub fn new() -> Lab {
        Lab::with(FakePlugin::new(), Settings::default())
    }

    /// A backend that declares something else.
    pub fn declaring(change: impl FnOnce(&mut Capabilities)) -> Lab {
        let mut capabilities = FakePlugin::full_capabilities();
        change(&mut capabilities);
        let plugin = FakePlugin::new().with_capabilities(capabilities);
        Lab::with(plugin, Settings::default())
    }

    /// A backend that erases a key some time after it is asked, and whether the
    /// operator allows it for a *Destroy*.
    pub fn destroying_later(may_destroy_later: bool) -> Lab {
        let mut capabilities = FakePlugin::full_capabilities();
        capabilities.destroy = kmipkit_plugin::DestroyKind::Scheduled;
        let settings = Settings {
            may_destroy_later,
            ..Settings::default()
        };
        Lab::with(FakePlugin::new().with_capabilities(capabilities), settings)
    }

    pub fn with(plugin: FakePlugin, settings: Settings) -> Lab {
        Lab::built(plugin, settings, None)
    }

    /// A backend that keeps the *Description* of its keys itself.
    pub fn keeping() -> Lab {
        let descriptions = Some(Descriptions::default());
        Lab::built(FakePlugin::new(), Settings::default(), descriptions)
    }

    fn built(plugin: FakePlugin, settings: Settings, descriptions: Option<Descriptions>) -> Lab {
        let plugin = Arc::new(plugin);
        Lab::reaching(Arc::clone(&plugin), &*plugin, settings, descriptions)
    }

    /// The fake backend, reached through something else.
    pub fn reaching(
        plugin: Arc<FakePlugin>,
        through: &dyn Plugin,
        settings: Settings,
        descriptions: Option<Descriptions>,
    ) -> Lab {
        let truth = Arc::from(plugin.open(&Config::new("{}")).unwrap());
        let backend = opened(through, descriptions.as_ref());
        Lab::on(plugin, truth, backend, settings, descriptions)
    }

    /// A real backend, open: it is asked what it holds through the same
    /// connection the core has, because it may have no other. It does not
    /// [`restart`](Lab::restart).
    pub fn real(plugin: Arc<dyn Plugin>, backend: Box<dyn Backend>, settings: Settings) -> Lab {
        let truth: Arc<dyn Backend> = Arc::from(backend);
        let others = labels(&*truth);
        let mut lab = Lab::on(plugin, Arc::clone(&truth), truth, settings, None);
        lab.others = others;
        lab
    }

    /// The software plugin, in this process: what it encrypts is what others would. It does not
    /// list its keys.
    pub fn software() -> Lab {
        let plugin = Arc::new(Software::new());
        let truth: Arc<dyn Backend> = Arc::from(plugin.open(&Config::new("{}")).unwrap());
        Lab::on(plugin, Arc::clone(&truth), truth, Settings::default(), None)
    }

    fn on(
        plugin: Arc<dyn Plugin>,
        truth: Arc<dyn Backend>,
        backend: Arc<dyn Backend>,
        settings: Settings,
        descriptions: Option<Descriptions>,
    ) -> Lab {
        let catalogue = Arc::new(TestCatalogue::new());
        let (store, cuts, core, desk) = started(&catalogue, backend, &settings);
        Lab {
            catalogue,
            plugin,
            truth,
            others: Vec::new(),
            descriptions,
            settings,
            store,
            cuts,
            core,
            desk,
            tenant: DEFAULT_TENANT,
        }
    }

    /// Its clients are of another tenant from now on, [`ACME`], which is added,
    /// but for [`NEIGHBOUR`] and its manager, which stay in the default one.
    pub fn moved(mut self) -> Lab {
        add_tenant(&*self.store, ACME).unwrap();
        self.tenant = ACME;
        self.desk = desk_of(&self.core, self.tenant);
        self
    }

    /// A *Login* of the client `lab`: its ticket, for so many requests.
    pub fn log_in(&self, request_count: Option<i32>) -> Ticket {
        let login = LoginRequest {
            request_count,
            ..LoginRequest::default()
        };
        let login = login.encode(Version::V2_1).unwrap();
        let login = RequestBatchItem::new(Operation::Login, login);
        let fields = self.one("lab", Version::V2_1, login).unwrap();
        LoginResponse::decode(&fields, Version::V2_1)
            .unwrap()
            .ticket
    }

    /// The client `lab` asks for it with a ticket.
    pub fn with_ticket(&self, ticket: &Ticket, item: RequestBatchItem) -> Answer<()> {
        let mut request = RequestMessage::new(Version::V2_1, vec![item]);
        request.header.credentials = vec![Credential::Ticket(ticket.clone())];
        answer_of(&self.ask_as("lab", &request), 0).map(drop)
    }

    /// Another node of the server: a core of its own, on the same catalogue
    /// and the same backend.
    pub fn node(&self) -> Lab {
        let (store, cuts, core, _) =
            started(&self.catalogue, Arc::clone(&self.truth), &self.settings);
        let desk = desk_of(&core, self.tenant);
        Lab {
            catalogue: Arc::clone(&self.catalogue),
            plugin: Arc::clone(&self.plugin),
            truth: Arc::clone(&self.truth),
            others: self.others.clone(),
            descriptions: self.descriptions.clone(),
            settings: self.settings.clone(),
            store,
            cuts,
            core,
            desk,
            tenant: self.tenant,
        }
    }

    /// The server stops and starts: another core, on the same catalogue
    /// and the same backend. Nothing of the first is left but what they
    /// hold.
    pub fn restart(&mut self) {
        let backend = opened(&*self.plugin, self.descriptions.as_ref());
        let (store, cuts, core, desk) = started(&self.catalogue, backend, &self.settings);
        (self.store, self.cuts, self.core, self.desk) = (store, cuts, core, desk);
        self.desk = desk_of(&self.core, self.tenant);
    }

    /// The same, on a catalogue that does not answer while the server starts: it is held, and
    /// attends when a pass finds that it answers.
    pub fn restart_with_the_catalogue_away(&mut self) {
        self.restart_with_the_catalogue_away_and(|_| ());
    }

    /// The same, with what `cut` makes of the backend before the catalogue answers.
    pub fn restart_with_the_catalogue_away_and(&mut self, cut: impl FnOnce(&Cuts)) {
        let backend = opened(&*self.plugin, self.descriptions.as_ref());
        let store = FailingStore::new(Box::new(self.catalogue.open("fake").unwrap()));
        let store = Arc::new(store);
        store.away(true);
        let (backend, cuts) = FailingBackend::new(backend);
        let (shared, gate) = (Box::new(Arc::clone(&store)), Gate::new(Box::new(backend)));
        let core = Arc::new(Core::new(shared, gate, self.settings.clone()));
        assert!(core.held().is_some());
        cut(&cuts);
        store.away(false);
        core.pass();
        assert_eq!(core.held(), None);
        (self.store, self.cuts, self.core) = (store, cuts, core);
        self.desk = desk_of(&self.core, self.tenant);
    }

    /// Lets a client process with its keys in this state, until the lab starts again.
    pub fn permit(&mut self, client: &str, state: State) {
        self.desk = desk_with(&self.core, self.tenant, Some((client, state)));
    }

    // --- What a client asks ----------------------------------------------------

    pub fn ask_as(&self, client: &str, request: &RequestMessage) -> ResponseMessage {
        self.ask_changed(client, request, |_| ())
    }

    /// As [`ask_as`](Lab::ask_as), with the message changed before it is
    /// sent: what the library would not write.
    pub fn ask_changed(
        &self,
        client: &str,
        request: &RequestMessage,
        change: impl FnOnce(&mut ttlv::Ttlv),
    ) -> ResponseMessage {
        let mut request = request.clone();
        if [MANAGER, THEIR_MANAGER].contains(&client) && request.header.credentials.is_empty() {
            request.header.credentials.push(of_the_manager());
        }
        let client = Client::new(client, [7; 32], "CN=a client", "CN=the authority");
        let mut message = request.encode().unwrap();
        change(&mut message);
        let bytes = ttlv::encode(&message).unwrap();
        let response = self.desk.answer(&client, &bytes);
        ResponseMessage::decode(&ttlv::decode(&response).unwrap()).unwrap()
    }

    /// One item, asked by `client`: the fields of its answer.
    pub fn one(
        &self,
        client: &str,
        version: Version,
        item: RequestBatchItem,
    ) -> Answer<Vec<ttlv::Ttlv>> {
        let response = self.ask_as(client, &RequestMessage::new(version, vec![item]));
        answer_of(&response, 0)
    }

    pub fn create_as(&self, client: &str, version: Version) -> Answer<String> {
        let fields = self.one(client, version, create_item(version))?;
        let response = CreateResponse::decode(&fields, version).unwrap();
        assert_eq!(response.object_type, ObjectType::SymmetricKey);
        match response.unique_identifier {
            Identifier::Id(id) => Ok(id),
            other => panic!("not an identifier: {other:?}"),
        }
    }

    pub fn create(&self) -> Answer<String> {
        self.create_as("lab", Version::V2_1)
    }

    pub fn destroy_as(&self, client: &str, id: &str) -> Answer<()> {
        let version = Version::V2_1;
        self.one(client, version, destroy_item(version, Some(id)))
            .map(|_| ())
    }

    pub fn destroy(&self, id: &str) -> Answer<()> {
        self.destroy_as("lab", id)
    }

    /// A key with these attributes besides the three every key needs.
    pub fn create_with(&self, version: Version, more: Vec<Attribute>) -> Answer<String> {
        let mut attributes = key_attributes();
        attributes.extend(more);
        let fields = self.one("lab", version, create_with(version, attributes))?;
        match CreateResponse::decode(&fields, version)
            .unwrap()
            .unique_identifier
        {
            Identifier::Id(id) => Ok(id),
            other => panic!("not an identifier: {other:?}"),
        }
    }

    /// *Get Attributes*: those the references name, or all with none.
    pub fn attributes_as(
        &self,
        client: &str,
        version: Version,
        id: &str,
        references: &[Tag],
    ) -> Answer<Vec<Attribute>> {
        let item = get_attributes_item(version, Some(id), references);
        let fields = self.one(client, version, item)?;
        let response = GetAttributesResponse::decode(&fields, version).unwrap();
        assert_eq!(response.unique_identifier, Identifier::Id(id.to_owned()));
        Ok(response.attributes)
    }

    pub fn attributes(&self, version: Version, id: &str) -> Vec<Attribute> {
        self.attributes_as("lab", version, id, &[]).unwrap()
    }

    /// The state of an object, as a request in `version` is told it.
    pub fn state_in(&self, version: Version, id: &str) -> State {
        let said = self.attributes_as("lab", version, id, &[Tag::State]);
        match said.unwrap().as_slice() {
            [Attribute::State(state)] => state.known().unwrap(),
            other => panic!("not a state: {other:?}"),
        }
    }

    /// The object as the catalogue has it.
    pub fn stored(&self, id: &str) -> Object {
        let id = kmipkit_server_core::store::ObjectId(id.to_owned());
        let mut transaction = self.store.begin().unwrap();
        let stored = transaction.object(self.tenant, &id).unwrap();
        stored.unwrap().object
    }

    /// Every row the catalogue has of a tenant, but for the journal and the audit
    /// trail: what nothing that is done in another one changes.
    pub fn all_of(&self, tenant: &str) -> Vec<Vec<Option<String>>> {
        let mut all = Vec::new();
        for table in ["objects", "attributes", "names", "counters", "tickets"] {
            let rows = format!(
                "SELECT '{table}', (r.*)::text FROM {table} r WHERE tenant = '{tenant}' \
                 ORDER BY 2"
            );
            all.extend(self.texts(&rows));
        }
        all
    }

    pub fn state(&self, id: &str) -> State {
        self.state_in(Version::V2_1, id)
    }

    pub fn activate(&self, id: &str) -> Answer<()> {
        let version = Version::V2_1;
        self.one("lab", version, activate_item(version, Some(id)))
            .map(drop)
    }

    /// *Revoke*, with this reason and a message, and this *Compromise
    /// Occurrence Date*.
    pub fn revoke(
        &self,
        version: Version,
        id: &str,
        code: Option<RevocationReasonCode>,
        occurred: Option<i64>,
    ) -> Answer<()> {
        self.revoke_as("lab", version, id, code, occurred)
    }

    pub fn revoke_as(
        &self,
        client: &str,
        version: Version,
        id: &str,
        code: Option<RevocationReasonCode>,
        occurred: Option<i64>,
    ) -> Answer<()> {
        let request = RevokeRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            revocation_reason: code.map(|code| RevocationReason {
                code: code.into(),
                message: Some("said by a test".to_owned()),
            }),
            compromise_occurrence_date: occurred,
        };
        let item = RequestBatchItem::new(Operation::Revoke, request.encode(version).unwrap());
        self.one(client, version, item).map(drop)
    }

    pub fn register(
        &self,
        version: Version,
        object: &ManagedObject,
        attributes: Vec<Attribute>,
    ) -> Answer<String> {
        let request = RegisterRequest {
            object_type: object.object_type().into(),
            attributes,
            object: object.clone(),
            protection_storage_masks: None,
        };
        let item = RequestBatchItem::new(Operation::Register, request.encode(version).unwrap());
        let fields = self.one("lab", version, item)?;
        match RegisterResponse::decode(&fields, version)
            .unwrap()
            .unique_identifier
        {
            Identifier::Id(id) => Ok(id),
            other => panic!("not an identifier: {other:?}"),
        }
    }

    /// *Get*, in this format or in the one the object has.
    pub fn get(
        &self,
        version: Version,
        id: &str,
        format: Option<KeyFormatType>,
    ) -> Answer<ManagedObject> {
        let fields = self.one("lab", version, get_item(version, Some(id), format))?;
        let response = GetResponse::decode(&fields, version).unwrap();
        assert_eq!(response.unique_identifier, Identifier::Id(id.to_owned()));
        assert_eq!(response.object_type, response.object.object_type());
        Ok(response.object)
    }

    /// *Locate*: the identifiers it answers, and its *Located Items*.
    pub fn locate_as(
        &self,
        client: &str,
        version: Version,
        request: &LocateRequest,
    ) -> Answer<(Vec<String>, Option<i32>)> {
        let item = RequestBatchItem::new(Operation::Locate, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        let response = LocateResponse::decode(&fields, version).unwrap();
        let id = |id| match id {
            Identifier::Id(id) => id,
            other => panic!("not an identifier: {other:?}"),
        };
        let found = response.unique_identifiers.into_iter().map(id).collect();
        Ok((found, response.located_items))
    }

    /// The identifiers a *Locate* by these attributes answers to `lab`.
    pub fn locate(&self, version: Version, attributes: Vec<Attribute>) -> Vec<String> {
        let found = self.locate_as("lab", version, &locate_request(attributes));
        found.unwrap().0
    }

    /// One of the five operations that change an attribute
    /// ([`Change::item`]), which answer the identifier and nothing else.
    pub fn change_as(
        &self,
        client: &str,
        version: Version,
        id: &str,
        change: Change,
    ) -> Answer<()> {
        let fields = self.one(client, version, change.item(version, Some(id)))?;
        let said = Identifier::Id(id.to_owned())
            .encode(Tag::UniqueIdentifier, version)
            .unwrap();
        assert_eq!(fields, [said]);
        Ok(())
    }

    /// The same, asked by `lab` in KMIP 2.1.
    pub fn change(&self, id: &str, change: Change) -> Answer<()> {
        self.change_as("lab", Version::V2_1, id, change)
    }

    /// *Get Attribute List*.
    pub fn list(&self, version: Version, id: &str) -> Answer<Vec<AttributeReference>> {
        let request = GetAttributeListRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
        };
        let operation = Operation::GetAttributeList;
        let item = RequestBatchItem::new(operation, request.encode(version).unwrap());
        let fields = self.one("lab", version, item)?;
        let response = GetAttributeListResponse::decode(&fields, version).unwrap();
        assert_eq!(response.unique_identifier, Identifier::Id(id.to_owned()));
        Ok(response.attribute_references)
    }

    /// *Check*, of a mask.
    pub fn check(&self, id: &str, mask: CryptographicUsageMask) -> Answer<()> {
        let version = Version::V2_1;
        self.one("lab", version, check_item(version, Some(id), Some(mask)))
            .map(drop)
    }

    /// *Obliterate*, which only KMIP 3.0 has.
    pub fn obliterate(&self, client: &str, id: &str) -> Answer<()> {
        let version = Version::V3_0;
        let fields = self.one(client, version, obliterate_item(version, id))?;
        assert!(fields.is_empty());
        Ok(())
    }

    /// The key of an object in the backend, and the backend, with nothing
    /// of the server in between.
    fn in_the_backend(&self, id: &str) -> (&dyn Backend, ObjectId, KeyRef) {
        let backend = &*self.truth;
        let label = self.stored(id).label().clone();
        let deadline = Instant::now() + Duration::from_secs(10);
        let context = Context::new(RequestId([0; 16]), deadline);
        let page = backend.list_keys(&context, None, 1000).unwrap();
        let of_the_object = |key: &kmipkit_plugin::Found| key.id.as_ref() == Some(&label);
        let key = page.keys.into_iter().find(of_the_object).unwrap().key;
        (backend, label, key)
    }

    /// The state the backend has for the key of an object.
    pub fn backend_state(&self, id: &str) -> State {
        let (backend, label, key) = self.in_the_backend(id);
        let deadline = Instant::now() + Duration::from_secs(10);
        let context = Context::new(RequestId([0; 16]), deadline);
        let facts = backend.describe_key(&context, &label, &key);
        let state = facts.unwrap().kept.into_iter().find_map(|kept| match kept {
            Attribute::State(state) => state.known(),
            _ => None,
        });
        state.unwrap()
    }

    /// Something changes the state of a key in the backend, and the
    /// server is not told.
    pub fn backend_tell(&self, id: &str, change: &StateChange) {
        let (backend, label, key) = self.in_the_backend(id);
        let deadline = Instant::now() + Duration::from_secs(10);
        let context = Context::new(RequestId([0; 16]), deadline);
        backend.set_state(&context, &label, &key, change).unwrap();
    }

    // --- What is left ----------------------------------------------------------

    /// The labels of the keys the backend holds since the lab began.
    pub fn keys(&self) -> Vec<Option<String>> {
        let mut labels = labels(&*self.truth);
        labels.retain(|label| !self.others.contains(label));
        labels
    }

    /// The rows of a query whose columns are all texts.
    pub fn texts(&self, sql: &str) -> Vec<Vec<Option<String>>> {
        let rows = self.catalogue.look(|client| client.query(sql, &[]));
        let rows = rows.unwrap();
        rows.iter()
            .map(|row| {
                (0..row.len())
                    .map(|column| row.get::<usize, Option<String>>(column))
                    .collect()
            })
            .collect()
    }

    /// The objects of the catalogue: identifier, state, and whether the
    /// catalogue has a reference to a key.
    pub fn objects(&self) -> Vec<(String, State, bool)> {
        let sql = format!(
            "SELECT id, state::text, (key_ref IS NOT NULL)::text FROM objects \
             WHERE tenant = '{}' ORDER BY seq",
            self.tenant
        );
        let object = |row: Vec<Option<String>>| {
            let state = row[1].as_ref().unwrap().parse::<u32>().unwrap();
            let state = State::ENTRIES.iter().find(|entry| entry.value == state);
            let has_key = row[2].as_deref() == Some("true");
            (row[0].clone().unwrap(), state.unwrap().item, has_key)
        };
        self.texts(&sql).into_iter().map(object).collect()
    }

    /// The rows of the journal, the oldest first: kind, phase, and the
    /// last note.
    pub fn rows(&self) -> Vec<(String, String, String)> {
        let sql = format!(
            "SELECT kind, phase, coalesce(last_error, '') FROM journal \
             WHERE tenant = '{}' ORDER BY seq",
            self.tenant
        );
        let row = |row: Vec<Option<String>>| {
            let mut texts = row.into_iter().map(Option::unwrap);
            (
                texts.next().unwrap(),
                texts.next().unwrap(),
                texts.next().unwrap(),
            )
        };
        self.texts(&sql).into_iter().map(row).collect()
    }

    /// The phase of each row of the journal.
    pub fn phases(&self) -> Vec<String> {
        self.rows().into_iter().map(|(_, phase, _)| phase).collect()
    }

    /// The audit trail: client, operation, whether it names an object,
    /// and the outcome.
    pub fn audit(&self) -> Vec<(String, String, bool, String)> {
        let sql = format!(
            "SELECT coalesce(client, '-'), operation, (object_id IS NOT NULL)::text, \
             coalesce(outcome, '-') FROM audit WHERE tenant = '{}' ORDER BY seq",
            self.tenant
        );
        let line = |row: Vec<Option<String>>| {
            let texts: Vec<String> = row.into_iter().map(Option::unwrap).collect();
            let object = texts[2] == "true";
            (texts[0].clone(), texts[1].clone(), object, texts[3].clone())
        };
        self.texts(&sql).into_iter().map(line).collect()
    }

    /// Time passes for the open rows of the journal.
    pub fn later(&self, seconds: u32) {
        let sql = format!(
            "UPDATE journal SET due_at = due_at - interval '{seconds} seconds', \
             opened_at = opened_at - interval '{seconds} seconds' WHERE phase = 'open'"
        );
        let moved = self.catalogue.look(|client| client.batch_execute(&sql));
        moved.unwrap();
    }

    /// One pass of the task, when the rows that are open have come due.
    pub fn pass(&self) {
        self.later(120);
        self.core.pass();
    }

    /// The catalogue and the backend are back, the task has all the passes
    /// and the time it wants, and then no row is open.
    pub fn ended(&self) {
        self.store.fail_at(0);
        self.store.away(false);
        for _ in 0..4 {
            self.later(1000);
            self.core.pass();
        }
        assert!(
            !self.phases().contains(&"open".to_owned()),
            "{:?}",
            self.rows()
        );
    }

    /// The end of every test: no row is open, and the keys of the backend
    /// are those of the objects.
    pub fn settled(&self) {
        self.ended();
        if !self.truth.capabilities().declares(Call::ListKeys) {
            return;
        }
        let labels = "SELECT coalesce(key_label, id) FROM objects WHERE key_ref IS NOT NULL";
        let mut of_objects: Vec<_> = self.texts(labels).into_iter().flatten().collect();
        of_objects.sort();
        assert_eq!(
            self.keys(),
            of_objects,
            "the keys of the backend, and of the objects"
        );
        if let Some(descriptions) = &self.descriptions {
            let astray = descriptions.lock().unwrap().get(ASTRAY).cloned();
            assert_eq!(astray, None);
        }
        // An object that is destroyed has no key. One that is not may
        // have none: the catalogue keeps a public key and a certificate.
        for (id, state, has_key) in self.objects() {
            let gone = matches!(state, State::Destroyed | State::DestroyedCompromised);
            assert!(!(gone && has_key), "{id} is {state:?}");
        }
    }
}

/// The labels of every key of a backend.
fn labels(backend: &dyn Backend) -> Vec<Option<String>> {
    let (mut labels, mut after) = (Vec::new(), None);
    loop {
        let deadline = Instant::now() + Duration::from_secs(30);
        let context = Context::new(RequestId([0; 16]), deadline);
        let page = backend.list_keys(&context, after.as_ref(), 1000).unwrap();
        labels.extend(page.keys.into_iter().map(|key| key.id.map(|id| id.0)));
        after = page.next;
        if after.is_none() {
            labels.sort();
            return labels;
        }
    }
}

/// The software plugin with a master key of its own, whatever settings it is opened with.
struct Software(std::path::PathBuf);

impl Software {
    fn new() -> Software {
        static LABS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let lab = LABS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("lab-{}-{lab}", std::process::id());
        // Cargo says it to tests, and the fuzzers have this file too.
        let Some(folder) = option_env!("CARGO_TARGET_TMPDIR") else {
            panic!("only a test has a folder of its own");
        };
        let folder = std::path::Path::new(folder).join(name);
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        kmipkit_plugin_software::create_master_key_file(&folder.join("master.key")).unwrap();
        Software(folder)
    }
}

impl Drop for Software {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Plugin for Software {
    fn info(&self) -> kmipkit_plugin::PluginInfo {
        kmipkit_plugin_software::SoftwarePlugin.info()
    }

    fn open(&self, _: &Config) -> Result<Box<dyn Backend>, kmipkit_plugin::BackendError> {
        let file = self.0.join("master.key");
        let settings =
            format!(r#"{{"master_keys": [{{"number": 1, "file": {file:?}}}], "seal_with": 1}}"#);
        kmipkit_plugin_software::SoftwarePlugin.open(&Config::new(settings))
    }
}

fn opened(plugin: &dyn Plugin, descriptions: Option<&Descriptions>) -> Arc<dyn Backend> {
    let inner = plugin.open(&Config::new("{}")).unwrap();
    match descriptions.map(Arc::clone) {
        Some(descriptions) => Arc::new(Keeper {
            inner,
            descriptions,
        }),
        None => inner.into(),
    }
}

/// The client that says which keys are trusted to wrap others.
pub const CUSTODIAN: &str = "custodian";
/// The client whose users are made by KMIP, and its user of the file, which a
/// request of it gives unless it says another.
pub const MANAGER: &str = "manager";
/// The group whose users may do all it may but make others.
pub const MAKERS: &str = "makers";

pub fn of_the_manager() -> Credential {
    Credential::UsernameAndPassword {
        username: "admin".to_owned(),
        password: Some("password".into()),
    }
}

pub fn started(
    catalogue: &TestCatalogue,
    backend: Arc<dyn Backend>,
    settings: &Settings,
) -> (Arc<FailingStore>, Cuts, Arc<Core>, Desk) {
    started_on(catalogue.open("fake").unwrap(), backend, settings)
}

/// The same, on a catalogue that is reached in another way.
pub fn started_on(
    catalogue: impl Store + 'static,
    backend: Arc<dyn Backend>,
    settings: &Settings,
) -> (Arc<FailingStore>, Cuts, Arc<Core>, Desk) {
    let store = Arc::new(FailingStore::new(Box::new(catalogue)));
    let (backend, cuts) = FailingBackend::new(backend);
    let shared: Box<dyn Store> = Box::new(Arc::clone(&store));
    let core = Arc::new(Core::new(
        shared,
        Gate::new(Box::new(backend)),
        settings.clone(),
    ));
    let desk = desk_of(&core, DEFAULT_TENANT);
    (store, cuts, core, desk)
}

/// The tenant of the labs that have more than the default one.
pub const ACME: &str = "acme";
/// A client that is always of the default tenant, whose users another makes.
pub const NEIGHBOUR: &str = "neighbour";
pub const THEIR_MANAGER: &str = "the manager of the neighbours";

/// The door of a core, whose clients are of this tenant but for those of
/// [`NEIGHBOUR`].
fn desk_of(core: &Arc<Core>, tenant: &str) -> Desk {
    desk_with(core, tenant, None)
}

/// The same, where a client has one special permission more (decision 0028).
fn desk_with(core: &Arc<Core>, tenant: &str, more: Option<(&str, State)>) -> Desk {
    let (mut clients, mut permissions) = who();
    if let Some((client, state)) = more {
        permissions.allow_processing_with(client, vec![state]);
    }
    let mut names = vec!["lab", "other", "reader", "importer", CUSTODIAN, MANAGER];
    names.extend(["Deactivated", "Compromised"]);
    names
        .into_iter()
        .for_each(|name| clients.put_in(name, tenant));
    let all: Vec<Operation> = Operation::ENTRIES.iter().map(|entry| entry.item).collect();
    for name in [NEIGHBOUR, THEIR_MANAGER] {
        permissions.allow(name, all.clone());
    }
    let user = clients.add_user(THEIR_MANAGER, "admin", cheap_hash("password"));
    user.unwrap();
    clients.allow_made_users(THEIR_MANAGER, Vec::new());
    Desk::with_users(clients, Box::new(permissions), Box::new(Arc::clone(core)))
}

/// The clients of the lab and what each may, with no certificate.
pub fn who() -> (Clients, WrittenPermissions) {
    let mut permissions = WrittenPermissions::default();
    let all: Vec<Operation> = Operation::ENTRIES.iter().map(|entry| entry.item).collect();
    permissions.allow("lab", all.clone());
    permissions.allow("other", all.clone());
    // Each with the special permission of its name, and not the other
    // (decision 0028).
    for state in [State::Deactivated, State::Compromised] {
        let client = format!("{state:?}");
        permissions.allow(&client, all.clone());
        permissions.allow_processing_with(&client, vec![state]);
    }
    permissions.allow("reader", vec![Operation::Query]);
    // Those of decision 0110, each to one.
    permissions.allow(CUSTODIAN, all.clone());
    permissions.allow_with_wrapped_keys(CUSTODIAN, vec![Wrapping::Trust]);
    permissions.allow_with_wrapped_keys("lab", vec![Wrapping::AsKept]);
    // One that may replace nothing that is not destroyed.
    let but_destroy = |operation: &Operation| *operation != Operation::Destroy;
    permissions.allow(
        "importer",
        all.iter().copied().filter(but_destroy).collect(),
    );
    // One whose user of the file makes others (decision 0070).
    permissions.allow(MANAGER, all.clone());
    let mut clients = Clients::default();
    let user = clients.add_user(MANAGER, "admin", cheap_hash("password"));
    user.unwrap();
    let made: Vec<_> = all
        .iter()
        .copied()
        .filter(|one| !MAKE_USERS.contains(one))
        .collect();
    clients.allow_made_users(MANAGER, vec![(MAKERS.to_owned(), made)]);
    (clients, permissions)
}

/// The three attributes a symmetric key is asked with.
pub fn key_attributes() -> Vec<Attribute> {
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(256),
        Attribute::CryptographicUsageMask(usage),
    ]
}

pub fn create_item(version: Version) -> RequestBatchItem {
    create_with(version, key_attributes())
}

pub fn get_attributes_item(
    version: Version,
    id: Option<&str>,
    references: &[Tag],
) -> RequestBatchItem {
    let request = GetAttributesRequest {
        unique_identifier: id.map(|id| Identifier::Id(id.to_owned())),
        attribute_references: references.iter().map(|tag| (*tag).into()).collect(),
    };
    RequestBatchItem::new(Operation::GetAttributes, request.encode(version).unwrap())
}

/// A *Locate* by these attributes, and nothing else said.
pub fn locate_request(attributes: Vec<Attribute>) -> LocateRequest {
    LocateRequest {
        maximum_items: None,
        offset_items: None,
        storage_status_mask: None,
        object_group_member: None,
        object_class_mask: None,
        attributes,
    }
}

/// What a client asks of one attribute of an object.
pub enum Change {
    Add(Attribute),
    Modify(Option<Attribute>, Attribute),
    Set(Attribute),
    Adjust(AttributeReference, AdjustmentType, Option<AdjustmentValue>),
    Delete(Option<Attribute>, Option<AttributeReference>),
}

impl Change {
    pub fn item(self, version: Version, id: Option<&str>) -> RequestBatchItem {
        let unique_identifier = id.map(|id| Identifier::Id(id.to_owned()));
        let (operation, payload) = match self {
            Change::Add(new_attribute) => {
                let request = AddAttributeRequest {
                    unique_identifier,
                    new_attribute,
                };
                (Operation::AddAttribute, request.encode(version))
            }
            Change::Modify(current_attribute, new_attribute) => {
                let request = ModifyAttributeRequest {
                    unique_identifier,
                    current_attribute,
                    new_attribute,
                };
                (Operation::ModifyAttribute, request.encode(version))
            }
            Change::Set(new_attribute) => {
                let request = SetAttributeRequest {
                    unique_identifier,
                    new_attribute,
                };
                (Operation::SetAttribute, request.encode(version))
            }
            Change::Adjust(attribute_reference, how, adjustment_value) => {
                let request = AdjustAttributeRequest {
                    unique_identifier,
                    attribute_reference,
                    adjustment_type: how.into(),
                    adjustment_value,
                };
                (Operation::AdjustAttribute, request.encode(version))
            }
            Change::Delete(current_attribute, attribute_reference) => {
                let request = DeleteAttributeRequest {
                    unique_identifier,
                    current_attribute,
                    attribute_reference,
                };
                (Operation::DeleteAttribute, request.encode(version))
            }
        };
        RequestBatchItem::new(operation, payload.unwrap())
    }
}

pub fn check_item(
    version: Version,
    id: Option<&str>,
    mask: Option<CryptographicUsageMask>,
) -> RequestBatchItem {
    let request = CheckRequest {
        unique_identifier: id.map(|id| Identifier::Id(id.to_owned())),
        usage_limits_count: None,
        cryptographic_usage_mask: mask,
        lease_time: None,
    };
    RequestBatchItem::new(Operation::Check, request.encode(version).unwrap())
}

pub fn activate_item(version: Version, id: Option<&str>) -> RequestBatchItem {
    let request = ActivateRequest {
        unique_identifier: id.map(|id| Identifier::Id(id.to_owned())),
    };
    RequestBatchItem::new(Operation::Activate, request.encode(version).unwrap())
}

pub fn logout_item(ticket: &Ticket) -> RequestBatchItem {
    let request = LogoutRequest {
        ticket: ticket.clone(),
    };
    RequestBatchItem::new(Operation::Logout, request.encode(Version::V2_1).unwrap())
}

pub fn get_item(
    version: Version,
    id: Option<&str>,
    format: Option<KeyFormatType>,
) -> RequestBatchItem {
    let request = GetRequest {
        unique_identifier: id.map(|id| Identifier::Id(id.to_owned())),
        key_format_type: format.map(Into::into),
        ..GetRequest::default()
    };
    RequestBatchItem::new(Operation::Get, request.encode(version).unwrap())
}

pub fn obliterate_item(version: Version, id: &str) -> RequestBatchItem {
    let request = ObliterateRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
    };
    RequestBatchItem::new(Operation::Obliterate, request.encode(version).unwrap())
}

/// Seconds since 1970-01-01 UTC, as KMIP counts a date.
pub fn now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.unwrap().as_secs() as i64
}

pub fn create_with(version: Version, attributes: Vec<Attribute>) -> RequestBatchItem {
    let request = CreateRequest {
        object_type: ObjectType::SymmetricKey.into(),
        attributes,
        protection_storage_masks: None,
    };
    RequestBatchItem::new(Operation::Create, request.encode(version).unwrap())
}

pub fn destroy_item(version: Version, id: Option<&str>) -> RequestBatchItem {
    let request = DestroyRequest {
        unique_identifier: id.map(|id| Identifier::Id(id.to_owned())),
    };
    RequestBatchItem::new(Operation::Destroy, request.encode(version).unwrap())
}

/// A request of several items, each with the number a batch needs.
pub fn batch(version: Version, items: Vec<RequestBatchItem>) -> RequestMessage {
    let mut request = RequestMessage::new(version, items);
    for (number, item) in request.batch_items.iter_mut().enumerate() {
        item.unique_batch_item_id = Some(vec![number as u8]);
    }
    request
}

/// This number in each field of a message with this tag.
pub fn set(item: &mut ttlv::Ttlv, tag: Tag, to: i32) {
    match &mut item.value {
        ttlv::Value::Integer(value) if item.tag == tag => *value = to,
        ttlv::Value::Structure(fields) => fields.iter_mut().for_each(|field| set(field, tag, to)),
        _ => {}
    }
}

pub fn answer_of(response: &ResponseMessage, item: usize) -> Answer<Vec<ttlv::Ttlv>> {
    let item = &response.batch_items[item];
    if item.result_status == ResultStatus::Success {
        return Ok(item.payload.clone().unwrap_or_default());
    }
    Err(item
        .result_reason
        .and_then(|reason| reason.known())
        .unwrap())
}

pub fn open(phases: &[String]) -> usize {
    phases.iter().filter(|phase| *phase == "open").count()
}
