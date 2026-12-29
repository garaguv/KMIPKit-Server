//! What the journal does with a backend that is not the fake one, whichever
//! it is: each way it has to make a key, cut at each step.

use kmipkit::protocol::attributes::{
    CryptographicDomainParameters, CryptographicParameters, UsageLimits,
};
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue};
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateKeyPairResponse, EncryptRequest, EncryptResponse, ExportRequest,
    ExportResponse, ImportRequest, ImportResponse, ReKeyKeyPairRequest, ReKeyKeyPairResponse,
    ReKeyRequest, ReKeyResponse,
};
use kmipkit::spec::{BlockCipherMode, PaddingMethod, RecommendedCurve, UsageLimitsUnit};
use kmipkit_plugin::{CreateKey, KeyClass, KeySpec};
use kmipkit_server_core::core::adopt::Adoption;
use kmipkit_server_core::core::compare::{Compared, Difference};
use openssl::symm::{self, Cipher};

use super::*;

/// As in `tests/journal.rs`: the writes of the result of a creation, and of
/// the result of a destruction.
const RESULT: std::ops::RangeInclusive<u64> = 4..=7;
const DESTROYED: std::ops::RangeInclusive<u64> = 5..=9;

const V: Version = Version::V2_1;

pub fn pair(lab: &Lab) -> Answer<String> {
    pair_with(lab, vec![], vec![]).map(|ids| ids.0)
}

/// A pair whose private and whose public key have these attributes too: the
/// identifiers of the two.
pub fn pair_with(
    lab: &Lab,
    private: Vec<Attribute>,
    public: Vec<Attribute>,
) -> Answer<(String, String)> {
    pair_of(lab, "lab", private, public)
}

/// The same, of this client.
pub fn pair_of(
    lab: &Lab,
    client: &str,
    private: Vec<Attribute>,
    public: Vec<Attribute>,
) -> Answer<(String, String)> {
    let request = request_of(&a_pair_of(lab), private, public);
    let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
    let fields = lab.one(client, V, item)?;
    let response = CreateKeyPairResponse::decode(&fields, V).unwrap();
    match (
        response.private_key_unique_identifier,
        response.public_key_unique_identifier,
    ) {
        (Identifier::Id(private), Identifier::Id(public)) => Ok((private, public)),
        other => panic!("not two identifiers: {other:?}"),
    }
}

/// A kind of pair: the private key, and what each half is for.
struct Kind {
    spec: KeySpec,
    uses: [CryptographicUsageMask; 2],
}

/// The pair of P-256 that signs, which is the one asked for unless the backend
/// does not make it.
fn p256() -> Kind {
    let ec = Some(CryptographicAlgorithm::Ec.into());
    let mut spec = KeySpec::new(KeyClass::Private, ec, 256);
    spec.curve = Some(RecommendedCurve::P256.into());
    let uses = [CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY];
    Kind { spec, uses }
}

/// A pair that the backend says it makes: of P-256 if it does, and else of RSA,
/// that decrypts or, if the backend does not do it, signs.
fn a_pair_of(lab: &Lab) -> Kind {
    let supports = lab.truth.capabilities().supports;
    let says = |call, spec: &KeySpec| {
        supports.iter().any(|it| {
            it.call == call
                && it.class.is_none_or(|class| class == KeyClass::Private)
                && (it.algorithm.is_none() || it.algorithm == spec.algorithm)
                && (it.lengths.is_empty() || it.lengths.contains(&spec.length_bits))
        })
    };
    if says(Call::CreateKeyPair, &p256().spec) {
        return p256();
    }
    let rsa = |bits| {
        let algorithm = Some(CryptographicAlgorithm::Rsa.into());
        KeySpec::new(KeyClass::Private, algorithm, bits)
    };
    let mut sizes = [2048, 3072, 4096].map(rsa).into_iter();
    let spec = sizes.find(|spec| says(Call::CreateKeyPair, spec));
    let spec = spec.expect("the backend makes no pair that the tests know");
    let uses = match says(Call::Crypt, &spec) {
        true => [
            CryptographicUsageMask::DECRYPT,
            CryptographicUsageMask::ENCRYPT,
        ],
        false => p256().uses,
    };
    Kind { spec, uses }
}

/// The request of [`pair_with`], with a backend that has P-256.
pub fn pair_request(private: Vec<Attribute>, public: Vec<Attribute>) -> CreateKeyPairRequest {
    request_of(&p256(), private, public)
}

fn request_of(
    kind: &Kind,
    private: Vec<Attribute>,
    public: Vec<Attribute>,
) -> CreateKeyPairRequest {
    let algorithm = kind.spec.algorithm.unwrap();
    let mut common = vec![Attribute::CryptographicAlgorithm(algorithm)];
    common.push(match kind.spec.curve {
        Some(curve) => Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
            recommended_curve: Some(curve),
            ..CryptographicDomainParameters::default()
        }),
        None => Attribute::CryptographicLength(kind.spec.length_bits as i32),
    });
    let [of_private, of_public] = kind.uses;
    let uses = |mask, mut more: Vec<Attribute>| {
        more.push(Attribute::CryptographicUsageMask(mask));
        Some(more)
    };
    CreateKeyPairRequest {
        common_attributes: Some(common),
        private_key_attributes: uses(of_private, private),
        public_key_attributes: uses(of_public, public),
        ..CreateKeyPairRequest::default()
    }
}

pub fn registered(lab: &Lab) -> Answer<String> {
    registered_with(lab, vec![])
}

pub fn registered_with(lab: &Lab, mut more: Vec<Attribute>) -> Answer<String> {
    let block = KeyBlock::new(KeyFormatType::Raw, vec![7; 32])
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .cryptographic_length(256);
    let key = ManagedObject::SymmetricKey(block);
    let uses = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    more.push(Attribute::CryptographicUsageMask(uses));
    lab.register(V, &key, more)
}

/// How to make a key, and the call of the contract that makes it.
pub type Making = (&'static str, fn(&Lab) -> Answer<String>);

/// The ways this backend declares.
pub fn makings(lab: &Lab) -> Vec<Making> {
    declared(lab, [Lab::create, pair, registered])
}

/// The same, of a key whose *Activation Date* has come.
fn active(lab: &Lab) -> Vec<Making> {
    fn come() -> Vec<Attribute> {
        vec![Attribute::ActivationDate(COME)]
    }
    declared(
        lab,
        [
            |lab| lab.create_with(V, come()),
            |lab| pair_with(lab, come(), vec![]).map(|ids| ids.0),
            |lab| registered_with(lab, come()),
        ],
    )
}

/// An *Activation Date* that has come.
pub const COME: i64 = 1_000_000;

fn declared(lab: &Lab, [create, pair, import]: [fn(&Lab) -> Answer<String>; 3]) -> Vec<Making> {
    let all: [(Call, Making); 3] = [
        (Call::CreateKey, ("create_key", create)),
        (Call::CreateKeyPair, ("create_key_pair", pair)),
        (Call::ImportKey, ("import_key", import)),
    ];
    let capabilities = lab.truth.capabilities();
    let declared = |(call, making)| capabilities.declares(call).then_some(making);
    let makings: Vec<Making> = all.into_iter().filter_map(declared).collect();
    // Or a test that goes over them would pass and prove nothing.
    assert!(!makings.is_empty(), "the plugin makes no keys");
    makings
}

pub fn a_key_that_is_made_and_not_saved_is_not_left(lab: &Lab) {
    for (call, make) in makings(lab) {
        println!("real: {call}");
        let before = lab.objects().len();
        // The catalogue does not save it: destroyed before the answer. A
        // pair is saved in more writes, and these are its first.
        for write in RESULT {
            lab.store.fail_at(write);
            assert_eq!(make(lab).unwrap_err(), ResultReason::GeneralFailure);
            assert!(lab.keys().is_empty(), "{call}, write {write}");
        }
        lab.store.fail_at(0);
        // The plugin does it, and nobody hears it: the task finds the key by
        // its label.
        for cut in [Cut::AnswerLost, Cut::Panic, Cut::RequestLost] {
            let is_made = matches!(cut, Cut::AnswerLost);
            lab.cuts.next(call, cut);
            make(lab).unwrap_err();
            assert_eq!(lab.keys().len(), usize::from(is_made));
            assert_eq!(lab.phases().last().unwrap(), "open");
            lab.pass();
            assert!(lab.keys().is_empty(), "{call}");
        }
        // It cannot be destroyed at once.
        lab.store.fail_at(*RESULT.start());
        let away = Cut::Refused(ErrorKind::Unavailable);
        lab.cuts.next("destroy_key", away);
        make(lab).unwrap_err();
        lab.store.fail_at(0);
        assert_eq!(lab.keys().len(), 1);
        lab.pass();
        assert!(lab.keys().is_empty());
        assert_eq!(lab.objects().len(), before);
    }
    lab.settled();
}

/// For a backend that keeps *State*. A key whose *Activation Date* has come
/// is Active in both, or it is in neither: cut at each step, and its undo
/// too.
pub fn a_key_is_born_active_or_is_not_left(lab: &Lab) {
    /// The writes of a creation of two calls: the row says that the second
    /// is sent, and then the result.
    const STEPS: std::ops::RangeInclusive<u64> = 4..=9;
    let away = || Cut::Refused(ErrorKind::Unavailable);
    for (call, make) in active(lab) {
        println!("real: {call}, Active");
        let before = lab.objects().len();
        let gone = |why: &str| {
            assert!(lab.keys().is_empty(), "{call}: {why}");
            assert_eq!(lab.phases().last().unwrap(), "undone", "{call}: {why}");
        };
        for write in STEPS {
            lab.store.fail_at(write);
            assert_eq!(make(lab).unwrap_err(), ResultReason::GeneralFailure);
            lab.store.fail_at(0);
            gone(&format!("write {write}"));
        }
        // The backend does not activate it, and says so: undone before the
        // answer.
        for (kind, reason) in [
            (ErrorKind::WrongState, ResultReason::WrongKeyLifecycleState),
            (ErrorKind::Denied, ResultReason::PermissionDenied),
        ] {
            lab.cuts.next("set_state", Cut::Refused(kind));
            assert_eq!(make(lab).unwrap_err(), reason);
            gone("a clear no");
        }
        // Nobody knows whether it did: the task asks, and undoes either.
        for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic] {
            lab.cuts.next("set_state", cut);
            make(lab).unwrap_err();
            assert_eq!(lab.keys().len(), 1);
            assert_eq!(lab.phases().last().unwrap(), "open");
            lab.pass();
            gone("an unknown");
        }
        // The undo is cut too, in each of its calls. What is left is a row
        // that is open, and never a key that nobody knows.
        for (undo, cut) in [
            ("describe_key", away()),
            ("set_state", away()),
            ("set_state", Cut::AnswerLost),
            ("set_state", Cut::RequestLost),
            ("destroy_key", away()),
            // The activation arrived after it was asked for its state.
            ("destroy_key", Cut::Refused(ErrorKind::WrongState)),
        ] {
            lab.cuts.next("set_state", Cut::AnswerLost);
            make(lab).unwrap_err();
            lab.cuts.next(undo, cut);
            lab.pass();
            assert_eq!(lab.keys().len(), 1, "{call}: {undo}");
            assert_eq!(lab.phases().last().unwrap(), "open", "{call}: {undo}");
            lab.pass();
            gone(undo);
        }
        assert_eq!(lab.objects().len(), before);

        // And whole: Active in both, with the date the client gave.
        let id = make(lab).unwrap();
        assert_eq!(lab.state(&id), State::Active);
        assert_eq!(lab.backend_state(&id), State::Active);
        let date = lab.attributes_as("lab", V, &id, &[Tag::ActivationDate]);
        assert_eq!(date.unwrap(), [Attribute::ActivationDate(COME)]);
        // It is deactivated and destroyed as any other.
        let reason = Some(RevocationReasonCode::CessationOfOperation);
        lab.revoke(V, &id, reason, None).unwrap();
        lab.destroy(&id).unwrap();
        assert!(lab.keys().is_empty());
    }
    lab.settled();
}

pub fn a_destruction_that_is_cut_is_finished(lab: &Lab) {
    for (call, make) in makings(lab) {
        println!("real: destroy, after {call}");
        for write in DESTROYED {
            let id = make(lab).unwrap();
            lab.store.fail_at(write);
            assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
            lab.store.fail_at(0);
            assert!(lab.keys().is_empty(), "write {write}");
            lab.pass();
            assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::ObjectDestroyed);
        }
        for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic] {
            let id = make(lab).unwrap();
            lab.cuts.next("destroy_key", cut);
            assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
            assert_eq!(lab.phases().last().unwrap(), "open");
            lab.pass();
            assert!(lab.keys().is_empty());
            assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::ObjectDestroyed);
        }
    }
    lab.settled();
}

fn id_of(identifier: Identifier) -> String {
    match identifier {
        Identifier::Id(id) => id,
        other => panic!("not an identifier: {other:?}"),
    }
}

impl Lab {
    /// *Re-key*: the identifier of the new key.
    pub fn re_key(&self, client: &str, version: Version, request: &ReKeyRequest) -> Answer<String> {
        let item = RequestBatchItem::new(Operation::ReKey, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        let response = ReKeyResponse::decode(&fields, version).unwrap();
        Ok(id_of(response.unique_identifier))
    }

    /// *Re-key Key Pair*: the identifiers of the new private key and of the
    /// new public one.
    pub fn re_key_pair(
        &self,
        version: Version,
        request: &ReKeyKeyPairRequest,
    ) -> Answer<(String, String)> {
        let item = RequestBatchItem::new(Operation::ReKeyKeyPair, request.encode(version).unwrap());
        let fields = self.one("lab", version, item)?;
        let response = ReKeyKeyPairResponse::decode(&fields, version).unwrap();
        Ok((
            id_of(response.private_key_unique_identifier),
            id_of(response.public_key_unique_identifier),
        ))
    }
}

/// An *Import* of `object` as `id`.
pub fn importing(
    id: &str,
    object: &ManagedObject,
    attributes: Vec<Attribute>,
    replace: Option<bool>,
) -> ImportRequest {
    ImportRequest {
        unique_identifier: Identifier::Id(id.to_owned()),
        object_type: object.object_type().into(),
        replace_existing: replace,
        key_wrap_type: None,
        attributes,
        object: object.clone(),
    }
}

/// An AES key of 256 bits, all of this byte.
pub fn aes(byte: u8) -> ManagedObject {
    ManagedObject::SymmetricKey(
        KeyBlock::new(KeyFormatType::Raw, vec![byte; 32])
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .cryptographic_length(256),
    )
}

impl Lab {
    pub fn import_as(&self, client: &str, version: Version, request: &ImportRequest) -> Answer<()> {
        let item = RequestBatchItem::new(Operation::Import, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        let response = ImportResponse::decode(&fields, version).unwrap();
        assert_eq!(response.unique_identifier, request.unique_identifier);
        Ok(())
    }

    pub fn import(&self, version: Version, request: &ImportRequest) -> Answer<()> {
        self.import_as("lab", version, request)
    }

    pub fn export_as(&self, client: &str, version: Version, id: &str) -> Answer<ExportResponse> {
        let request = ExportRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            ..ExportRequest::default()
        };
        let item = RequestBatchItem::new(Operation::Export, request.encode(version).unwrap());
        let fields = self.one(client, version, item)?;
        Ok(ExportResponse::decode(&fields, version).unwrap())
    }

    pub fn export(&self, version: Version, id: &str) -> Answer<ExportResponse> {
        self.export_as("lab", version, id)
    }

    /// A block of zeros encrypted with this AES key.
    fn one_block(&self, id: &str) -> Vec<u8> {
        let mode = CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::Ecb.into()),
            padding_method: Some(PaddingMethod::None.into()),
            ..CryptographicParameters::default()
        };
        let request = EncryptRequest {
            unique_identifier: Some(Identifier::Id(id.to_owned())),
            cryptographic_parameters: Some(mode),
            data: Some(vec![0; 16].into()),
            ..EncryptRequest::default()
        };
        let item = RequestBatchItem::new(Operation::Encrypt, request.encode(V).unwrap());
        let fields = self.one("lab", V, item).unwrap();
        let response = EncryptResponse::decode(&fields, V).unwrap();
        response.data.unwrap().to_vec()
    }
}

/// An *Import* is made whole, or what was there is as it was: cut at each
/// step, with nothing under the identifier and with a key in use to replace.
pub fn an_import_that_is_cut_leaves_what_there_was_or_the_new_object(lab: &Lab) {
    let capabilities = lab.truth.capabilities();
    if !capabilities.declares(Call::ImportKey) {
        return;
    }
    let keeps = capabilities.keeps.contains(&Tag::State);
    let attributes = |name: &str| {
        let mut attributes = key_attributes();
        attributes.push(Attribute::ActivationDate(COME));
        attributes.push(Attribute::Name(Name::new(name)));
        attributes
    };
    let has = |name: &str| lab.locate(V, vec![Attribute::Name(Name::new(name))]);
    let mut round = 0;
    // One try with something cut: whether the client was told that it was done.
    let mut tried = |replaces: bool, cut: Box<dyn FnOnce() + '_>| -> bool {
        round += 1;
        let (id, name) = (format!("import {round}"), format!("name {round}"));
        let import = |byte, replace| {
            let request = importing(&id, &aes(byte), attributes(&name), Some(replace));
            lab.import(V, &request)
        };
        if replaces {
            import(1, false).unwrap();
        }
        let before = replaces.then(|| lab.stored(&id));
        let (objects, keys) = (lab.objects().len(), lab.keys().len());
        cut();
        let made = import(2, true);
        lab.store.fail_at(0);
        let said = format!("round {round}: {made:?}");
        // Before the task has a pass, and after it.
        for passed in [false, true] {
            if passed {
                // A key that is not found is looked for again, later.
                for _ in 0..4 {
                    lab.later(1000);
                    lab.core.pass();
                }
                let more = usize::from(made.is_ok() && !replaces);
                assert_eq!(lab.keys().len(), keys + more, "{said}");
                assert_eq!(open(&lab.phases()), 0, "{said}");
            }
            // The key of an open row is no key that nobody knows.
            assert_eq!(compared(lab).1, [], "{said}");
            let byte = match (&before, &made) {
                (None, Err(_)) => {
                    assert_eq!(lab.objects().len(), objects, "{said}");
                    assert!(has(&name).is_empty(), "{said}");
                    continue;
                }
                (Some(before), Err(_)) => {
                    assert_eq!(lab.stored(&id), *before, "{said}");
                    1
                }
                (_, Ok(())) => 2,
            };
            assert_eq!(has(&name), [id.as_str()], "{said}");
            assert_eq!(lab.state(&id), State::Active, "{said}");
            if keeps {
                assert_eq!(lab.backend_state(&id), State::Active, "{said}");
            }
            match lab.export(V, &id) {
                Ok(whole) => assert_eq!(bytes_of(&whole.object), [byte; 32], "{said}"),
                // A key that does not leave its backend is known by what it does.
                Err(why) => {
                    assert_eq!(why, ResultReason::PermissionDenied, "{said}");
                    assert_eq!(lab.one_block(&id), one_block([byte; 32]), "{said}");
                }
            }
        }
        made.is_ok()
    };
    for replaces in [false, true] {
        // Each write of the catalogue in turn, the commits too, and some
        // more than there are.
        let writes = 1..=15_u64;
        let done = writes.map(|write| tried(replaces, Box::new(move || lab.store.fail_at(write))));
        let done: Vec<bool> = done.collect();
        let first = done.iter().position(|done| *done).unwrap();
        // The row, its line and the commit; the object, its line, the end of
        // the row and the commit; and the row of the key that goes.
        assert!(first >= 7 + usize::from(replaces), "{done:?}");
        assert!(done[first..].iter().all(|done| *done), "{done:?}");

        let mut calls = vec!["import_key"];
        calls.extend(keeps.then_some("set_state"));
        for call in calls {
            let refused = Cut::Refused(ErrorKind::Denied);
            for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic, refused] {
                let cut = Box::new(move || lab.cuts.next(call, cut));
                assert!(!tried(replaces, cut), "{call}");
            }
        }
    }
    // The new object is there, and the old key is what is not gone yet.
    for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic] {
        assert!(tried(
            true,
            Box::new(move || lab.cuts.next("destroy_key", cut))
        ));
    }
    let left = lab.objects().into_iter().filter(|(_, _, has_key)| *has_key);
    for (id, ..) in left.filter(|(id, ..)| id.starts_with("import ")) {
        let why = Some(RevocationReasonCode::Superseded);
        lab.revoke(V, &id, why, None).unwrap();
        lab.destroy(&id).unwrap();
    }
    lab.settled();
}

/// What [`Lab::one_block`] is with a key of these bytes.
fn one_block(key: [u8; 32]) -> Vec<u8> {
    let mut sealed = symm::encrypt(Cipher::aes_256_ecb(), &key, None, &[0; 16]).unwrap();
    // The other block is the padding.
    sealed.truncate(16);
    sealed
}

/// The bytes of a symmetric key.
pub fn bytes_of(object: &ManagedObject) -> Vec<u8> {
    let ManagedObject::SymmetricKey(block) = object else {
        panic!("not a symmetric key: {object:?}");
    };
    match &block.key_value {
        Some(KeyValue::Plain {
            key_material: KeyMaterial::Bytes(bytes),
            ..
        }) => bytes.to_vec(),
        other => panic!("not its bytes: {other:?}"),
    }
}

/// The *Re-key* of this key, with nothing more.
pub fn of_key(id: &str) -> ReKeyRequest {
    ReKeyRequest {
        unique_identifier: Some(Identifier::Id(id.to_owned())),
        ..ReKeyRequest::default()
    }
}

/// The *Re-key Key Pair* of this pair, with nothing more.
pub fn of_pair(private: &str) -> ReKeyKeyPairRequest {
    ReKeyKeyPairRequest {
        private_key_unique_identifier: Some(Identifier::Id(private.to_owned())),
        ..ReKeyKeyPairRequest::default()
    }
}

/// A key that replaces another is made whole, or the old one is as it was
/// and has its name: cut at each step, of a key and of a pair, whose dates
/// have come.
pub fn a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one(lab: &Lab) {
    let named = |name: &str| {
        let name = Attribute::Name(Name::new(name));
        vec![Attribute::ActivationDate(COME), name]
    };
    type Again = fn(&Lab, &str) -> Answer<String>;
    let of_a_key: Again = |lab, id| lab.re_key("lab", V, &of_key(id));
    let of_a_pair: Again = |lab, id| lab.re_key_pair(V, &of_pair(id)).map(|ids| ids.0);
    let capabilities = lab.truth.capabilities();
    let keeps = capabilities.keeps.contains(&Tag::State);
    let mut tried = 0;
    for (call, again) in [("create_key", of_a_key), ("create_key_pair", of_a_pair)] {
        let (declared, pair) = match call {
            "create_key" => (Call::CreateKey, false),
            _ => (Call::CreateKeyPair, true),
        };
        if !capabilities.declares(declared) {
            continue;
        }
        tried += 1;
        println!("real: re-key, {call}");
        let (name, public_name) = (format!("{call} d"), format!("{call} Q"));
        let olds = match pair {
            false => vec![lab.create_with(V, named(&name)).unwrap()],
            true => {
                let made = pair_with(lab, named(&name), named(&public_name));
                let (private, public) = made.unwrap();
                vec![private, public]
            }
        };
        let names = &[name.clone(), public_name][..olds.len()];
        let has = |name: &str| lab.locate(V, vec![Attribute::Name(Name::new(name))]);
        let before: Vec<Object> = olds.iter().map(|id| lab.stored(id)).collect();
        let (objects, keys) = (lab.objects().len(), lab.keys().len());
        let as_it_was = |why: &str| {
            for (old, before) in olds.iter().zip(&before) {
                assert_eq!(lab.stored(old), *before, "{call}: {why}");
            }
            for (old, name) in olds.iter().zip(names) {
                assert_eq!(has(name), [old.as_str()], "{call}: {why}");
            }
            assert_eq!(lab.objects().len(), objects, "{call}: {why}");
        };

        // Each write of the catalogue in turn, the commits too.
        let mut writes = 0;
        let new = loop {
            lab.store.fail_at(writes + 1);
            let made = again(lab, &olds[0]);
            lab.store.fail_at(0);
            match made {
                Ok(new) => break new,
                Err(reason) => assert_eq!(reason, ResultReason::GeneralFailure),
            }
            writes += 1;
            as_it_was(&format!("write {writes}"));
            lab.pass();
            assert_eq!(lab.keys().len(), keys, "{call}: write {writes}");
        };
        // The row and its line; the old objects and their lines; the new
        // ones, their lines and the end of the row; and the commits.
        let least = 2 + 1 + 2 * olds.len() as u64 + olds.len() as u64 + 2 + 1;
        assert!(writes >= least, "{call}: {writes}");
        // And whole.
        assert_eq!(lab.objects().len(), objects + olds.len());
        assert_eq!(lab.keys().len(), keys + 1);
        assert_eq!(lab.state(&new), State::Active);
        assert_eq!(has(&name), [new.as_str()]);
        for old in &olds {
            assert_eq!(lab.state(old), State::Active);
        }
        if keeps {
            assert_eq!(lab.backend_state(&new), State::Active);
            assert_eq!(lab.backend_state(&olds[0]), State::Active);
        }

        // The new key is replaced now, and it is the backend that is cut.
        let before = lab.stored(&new);
        let (objects, keys) = (lab.objects().len(), lab.keys().len());
        let as_it_was = |why: &str| {
            assert_eq!(lab.stored(&new), before, "{call}: {why}");
            assert_eq!(has(&name), [new.as_str()], "{call}: {why}");
            assert_eq!(lab.objects().len(), objects, "{call}: {why}");
        };
        let mut cuts = vec![(call, Cut::Refused(ErrorKind::NoSpace))];
        for cut in [call, "set_state"] {
            if cut == call || keeps {
                cuts.extend([
                    (cut, Cut::AnswerLost),
                    (cut, Cut::RequestLost),
                    (cut, Cut::Panic),
                ]);
            }
        }
        if keeps {
            cuts.push(("set_state", Cut::Refused(ErrorKind::Denied)));
        }
        for (cut, how) in cuts {
            let why = format!("{cut} {how:?}");
            lab.cuts.next(cut, how);
            again(lab, &new).unwrap_err();
            as_it_was(&why);
            lab.pass();
            lab.later(1000);
            lab.core.pass();
            assert_eq!(lab.keys().len(), keys, "{call}: {why}");
        }
        // Saved, and the answer lost: it is read again, and it is there.
        lab.store.lose_the_answer_at(writes);
        let last = again(lab, &new).unwrap();
        lab.store.fail_at(0);
        assert_eq!(has(&name), [last.as_str()]);
        // Not saved, and the catalogue gone: the task undoes the new key.
        lab.store.fail_at(writes);
        lab.store.and_go_away();
        assert_eq!(again(lab, &last), Err(ResultReason::GeneralFailure));
        lab.store.away(false);
        lab.store.fail_at(0);
        assert_eq!(has(&name), [last.as_str()]);
        assert_eq!(lab.keys().len(), keys + 2);
        lab.pass();
        assert_eq!(lab.keys().len(), keys + 1);

        // Nothing is left in a backend that is not the lab's.
        let reason = Some(RevocationReasonCode::CessationOfOperation);
        for (id, _, has_key) in lab.objects() {
            if has_key {
                lab.revoke(V, &id, reason, None).unwrap();
                lab.destroy(&id).unwrap();
            }
        }
        assert!(lab.keys().is_empty());
    }
    assert!(tried > 0, "the plugin makes no keys");
    lab.settled();
}

/// The comparison, and what is different but the keys that were there before
/// the lab.
fn compared(lab: &Lab) -> (Compared, Vec<Difference>) {
    let mut found = Vec::new();
    let ended = lab
        .core
        .compare(&|| false, &mut |difference| found.push(difference.clone()));
    let strange = |found: &Difference| !matches!(found, Difference::Unknown { .. });
    let unknown = found.iter().filter(|found| !strange(found)).count();
    assert!(unknown <= lab.others.len(), "{found:?}");
    found.retain(strange);
    (ended.unwrap(), found)
}

/// What the backend says of the keys it has just made is what the catalogue
/// says, each is known in its list, and one that somebody destroys is gone.
pub fn the_comparison_is_right_about_every_key(lab: &Lab) {
    let mut made = Vec::new();
    for (_, make) in makings(lab).into_iter().chain(active(lab)) {
        made.push(make(lab).unwrap());
    }
    let compared = || compared(lab);
    let (ended, found) = compared();
    assert_eq!(found, []);
    assert_eq!(ended.objects, made.len() as u64);

    let object = ObjectId(made[0].clone());
    let key = lab.stored(&made[0]).key.unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let context = Context::new(RequestId([0; 16]), deadline);
    lab.truth.destroy_key(&context, &object, &key).unwrap();
    let gone = Difference::Gone {
        object: (Context::DEFAULT_TENANT.to_owned(), object),
        noted: false,
    };
    assert_eq!(compared().1, [gone]);
    for id in &made {
        if lab.state(id) == State::Active {
            let reason = Some(RevocationReasonCode::CessationOfOperation);
            lab.revoke(V, id, reason, None).unwrap();
        }
        lab.destroy(id).unwrap();
    }
    assert_eq!(compared().1, []);
    lab.settled();
}

/// Keys somebody made in the backend, with a label that is an identifier of
/// this server and with one that is not, are of a client once they are
/// adopted, each once, wherever the adoption is cut.
pub fn a_key_the_backend_had_is_adopted_once(lab: &Lab) {
    let capabilities = lab.truth.capabilities();
    let context = || {
        let deadline = Instant::now() + Duration::from_secs(30);
        Context::new(RequestId([0; 16]), deadline)
    };
    let keeps_state = capabilities.keeps.contains(&Tag::State);
    let (mut labels, mut keys) = (Vec::new(), Vec::new());
    // As a server writes them, and of no object of this one.
    let random = || {
        let mut id = lab.create().unwrap();
        lab.destroy(&id).unwrap();
        let last = id.pop();
        id.push(if last == Some('0') { '1' } else { '0' });
        id
    };
    for (call, prefix) in [
        (Call::CreateKey, ""),
        // What any backend can write: the server's own have no other characters.
        (Call::CreateKey, "payroll-"),
        (Call::CreateKeyPair, "pair-"),
    ] {
        if !capabilities.declares(call) {
            continue;
        }
        let label = ObjectId(format!("{prefix}{}", random()));
        let created = match call {
            Call::CreateKey => {
                let aes = Some(CryptographicAlgorithm::Aes.into());
                let spec = KeySpec::new(KeyClass::Symmetric, aes, 256);
                let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
                let request = CreateKey::new(label.clone(), spec, usage, false);
                lab.truth.create_key(&context(), &request).unwrap()
            }
            _ => {
                let Kind { spec, uses } = a_pair_of(lab);
                let request = CreateKey::new(label.clone(), spec, uses[0], false);
                lab.truth.create_key_pair(&context(), &request).unwrap()
            }
        };
        if keeps_state {
            let change = StateChange::Activate;
            let told = &lab.truth;
            told.set_state(&context(), &label, &created.key, &change)
                .unwrap();
        }
        labels.push(label.0);
        keys.push(created.key);
    }
    let asked = |apply| Adoption {
        owner: "lab".to_owned(),
        tenant: "default".to_owned(),
        state: (!keeps_state).then_some(State::Active),
        chosen: labels.clone(),
        apply,
    };
    let adopt = |apply| {
        let mut lines = Vec::new();
        let done = lab
            .core
            .adopt(&asked(apply), &|| false, &mut |line| lines.push(line));
        (done, lines)
    };
    let of_keys = || {
        let gone = |state| matches!(state, State::Destroyed | State::DestroyedCompromised);
        let all = lab.objects().into_iter();
        all.filter(|object| object.2 && !gone(object.1)).count()
    };
    let (done, lines) = adopt(false);
    assert_eq!(done.unwrap().adopted, labels.len() as u64, "{lines:?}");
    assert_eq!(of_keys(), 0, "a rehearsal changes nothing");
    // Each write of the first key and of the next, and then the answer lost.
    for write in 1..=8 {
        lab.store.fail_at(write);
        if write % 2 == 0 {
            lab.store.lose_the_answer_at(write);
        }
        let _ = adopt(true);
        lab.store.fail_at(0);
    }
    let (done, lines) = adopt(true);
    let done = done.unwrap();
    assert_eq!(done.left_out, 0, "{lines:?}");
    assert_eq!(done.known + done.adopted, labels.len() as u64, "{lines:?}");
    assert_eq!(of_keys(), labels.len());

    let mut unknown = Vec::new();
    lab.core
        .compare(&|| false, &mut |found| {
            if let Difference::Unknown { label, .. } = found {
                unknown.extend(label.clone().map(|label| label.0));
            }
        })
        .unwrap();
    assert!(!labels.iter().any(|label| unknown.contains(label)));
    let adopted = lab.objects().into_iter().filter(|object| object.2);
    let adopted: Vec<String> = adopted.map(|object| object.0).collect();
    assert!(adopted.contains(&labels[0]), "the identifier it had");
    for id in &adopted {
        let object = lab.stored(id);
        assert!(labels.contains(&object.label().0));
        assert!(keys.contains(object.key.as_ref().unwrap()));
        assert_eq!(lab.state(id), State::Active);
        if object.class == Some(KeyClass::Private) {
            let kept = lab.attributes(V, id);
            // Of a key that may not sign nothing proves which is its public key.
            let signs = a_pair_of(lab).uses[0] == CryptographicUsageMask::SIGN;
            let link = kept.iter().find_map(Attribute::as_link);
            assert_eq!(link.is_some(), signs, "the public key was proved");
            if let Some(link) = link {
                let Identifier::Id(public) = link.linked_object else {
                    panic!("not an identifier");
                };
                lab.get(V, &public, None).unwrap();
            }
        }
        let reason = Some(RevocationReasonCode::CessationOfOperation);
        lab.revoke(V, id, reason, None).unwrap();
        lab.destroy(id).unwrap();
    }
    lab.settled();
}

/// *Usage Limits* of this total, none of it used.
pub fn limits(total: i64, unit: UsageLimitsUnit) -> Attribute {
    Attribute::UsageLimits(UsageLimits {
        total,
        count: None,
        unit: unit.into(),
    })
}
