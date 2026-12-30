//! The keys a backend had before the server, adopted: what the objects say,
//! whose they are, and that each is adopted once, whatever happens meanwhile.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use kmipkit_plugin::{CreateKey, KeyClass, KeySpec, ObjectId};
use kmipkit_plugin_fake::Fault;
use kmipkit_server_core::core::adopt::{Adopted, Adoption};

mod lab;
use lab::makings::{self, aes, importing};
use lab::*;

const V: Version = Version::V2_1;
const OLD: &str = "6fa459ea-ee8a-41eb-9a03-0242ac130003";

fn context() -> Context<'static> {
    Context::new(RequestId([0; 16]), Instant::now() + Duration::from_secs(10))
}

/// Somebody made a key in the backend, with this label.
fn stranger(lab: &Lab, label: &str) -> KeyRef {
    let spec = KeySpec::new(
        KeyClass::Symmetric,
        Some(CryptographicAlgorithm::Aes.into()),
        128,
    );
    let usage = CryptographicUsageMask::ENCRYPT;
    let request = CreateKey::new(ObjectId(label.to_owned()), spec, usage, true);
    lab.truth.create_key(&context(), &request).unwrap().key
}

fn asked(apply: bool) -> Adoption {
    Adoption {
        owner: "lab".to_owned(),
        tenant: "default".to_owned(),
        state: None,
        chosen: Vec::new(),
        apply,
    }
}

fn adopted(lab: &Lab, asked: &Adoption) -> (Result<Adopted, String>, Vec<String>) {
    let mut lines = Vec::new();
    let done = lab
        .core
        .adopt(asked, &|| false, &mut |line| lines.push(line));
    (done, lines)
}

fn counts(done: Result<Adopted, String>) -> (u64, u64, u64) {
    let done = done.unwrap();
    (done.known, done.adopted, done.left_out)
}

/// A backend that keeps no state of its keys.
fn stateless() -> Lab {
    Lab::declaring(|can| can.keeps = vec![Tag::CryptographicUsageMask])
}

/// The keys of the backend, and those the objects have, with no repeat.
fn each_has_one(lab: &Lab) {
    lab.settled();
    let sql = "SELECT count(DISTINCT key_ref)::text, count(key_ref)::text FROM objects";
    let row = lab.texts(sql).remove(0);
    assert_eq!(row[0], row[1]);
}

#[test]
fn a_rehearsal_says_what_is_done_and_changes_nothing() {
    let plugin = FakePlugin::new().with_fault(Fault::DuplicatesOnRepeat);
    let lab = Lab::with(plugin, Settings::default());
    let mine = lab.create().unwrap();
    let keys = [
        stranger(&lab, "payroll"),
        stranger(&lab, "payroll"),
        stranger(&lab, OLD),
        stranger(&lab, &mine),
    ];
    stranger(&lab, "\0some\nbody");
    let secret = KeySpec::new(KeyClass::SecretData, None, 128);
    let secret = CreateKey::new(
        ObjectId("a password".to_owned()),
        secret,
        CryptographicUsageMask::DERIVE_KEY,
        true,
    );
    lab.truth.create_key(&context(), &secret).unwrap();

    let (objects, audit, held) = (lab.objects(), lab.audit(), lab.keys());
    let (done, said) = adopted(&lab, &asked(false));
    assert_eq!(counts(done), (1, 4, 2));
    assert_eq!((lab.objects(), lab.audit()), (objects, audit));
    assert!(said[0].starts_with("would be adopted: payroll: the key \"fake-"));
    assert!(said[1].starts_with("would be adopted, with a new identifier: "));
    assert!(said[1].ends_with("without its Name \"payroll\", which another object has"));
    assert!(said[2].starts_with(&format!("would be adopted: {OLD}: ")));
    assert!(said[3].starts_with("would be adopted, with a new identifier: "));
    assert!(
        said[4].starts_with("left out: ") && said[4].contains("U+0000"),
        "{said:?}"
    );
    assert!(said[5].contains("it is SecretData, and the backend does not say of which type"));
    assert!(!said.concat().contains(char::is_control));

    let (done, really) = adopted(&lab, &asked(true));
    assert_eq!(counts(done), (1, 4, 2));
    assert_eq!(said.len(), really.len());
    assert_eq!(lab.keys(), held, "the backend is as it was");
    let of = |key: &KeyRef| {
        let ids = lab
            .objects()
            .into_iter()
            .map(|object| lab.stored(&object.0));
        ids.into_iter()
            .find(|object| object.key.as_ref() == Some(key))
            .unwrap()
    };
    assert_eq!(of(&keys[0]).id.0, "payroll");
    assert_eq!(of(&keys[0]).label, None);
    assert_eq!(of(&keys[2]).id.0, OLD);
    for (key, label) in [(&keys[1], "payroll"), (&keys[3], mine.as_str())] {
        let object = of(key);
        assert_eq!(object.label().0, label, "it stays as it was there");
        assert_ne!(object.id.0, label);
        // It is this key that goes, and not the one with the same label.
        lab.destroy(&object.id.0).unwrap();
        assert_eq!(lab.stored(&object.id.0).key, None);
    }
    lab.get(V, "payroll", None).unwrap();
    lab.get(V, &mine, None).unwrap();

    // One line for each, of the server alone, that says whose it is.
    let lines = lab.audit().into_iter().filter(|line| line.1 == "Adopt");
    let lines: Vec<_> = lines.collect();
    assert_eq!(lines.len(), 4);
    for (client, _, object, outcome) in lines {
        assert!(client == "-" && object);
        assert!(outcome.starts_with("success: the key \"fake-"), "{outcome}");
        assert!(outcome.ends_with("is an object of \"lab\" from now on, Pre-Active"));
    }
}

#[test]
fn an_object_says_what_the_backend_knows_and_nothing_else() {
    let lab = stateless();
    stranger(&lab, "payroll");
    stranger(&lab, OLD);
    let before = now();
    for (state, why) in [
        (None, "it has to be given"),
        (Some(State::Compromised), "no key is adopted"),
        (Some(State::Destroyed), "no key is adopted"),
    ] {
        let refused = adopted(
            &lab,
            &Adoption {
                state,
                ..asked(true)
            },
        )
        .0;
        assert!(refused.unwrap_err().contains(why));
    }
    assert_eq!(lab.objects(), []);
    let one = |state, name: &str| Adoption {
        state: Some(state),
        chosen: vec![name.to_owned(), "nobody".to_owned()],
        ..asked(true)
    };
    let (done, lines) = adopted(&lab, &one(State::Active, "payroll"));
    assert_eq!(counts(done), (0, 1, 1));
    assert_eq!(
        lines[1],
        "left out: no key of the backend is called \"nobody\""
    );
    let (done, _) = adopted(&lab, &one(State::Deactivated, OLD));
    assert_eq!(counts(done), (0, 1, 1));
    let (done, lines) = adopted(&lab, &one(State::Active, OLD));
    assert_eq!(counts(done), (1, 0, 1));
    assert!(lines[0].ends_with("an object has it"), "{lines:?}");

    for version in Version::ALL {
        assert_eq!(lab.state_in(version, "payroll"), State::Active);
        assert_eq!(lab.state_in(version, OLD), State::Deactivated);
        let kept = lab.attributes(version, "payroll");
        for said in [
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(128),
            Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT),
            Attribute::Extractable(true),
            Attribute::NeverExtractable(false),
            Attribute::AlwaysSensitive(false),
            Attribute::Fresh(false),
        ] {
            assert!(kept.contains(&said), "{said:?}: {kept:?}");
        }
        let initial = kept.iter().find_map(|kept| match kept {
            Attribute::InitialDate(date) => Some(*date),
            _ => None,
        });
        assert!(initial.is_some_and(|date| date >= before));
        for unknown in [
            Tag::ActivationDate,
            Tag::DeactivationDate,
            Tag::OriginalCreationDate,
            Tag::RandomNumberGenerator,
        ] {
            assert!(
                !kept.iter().any(|kept| kept.tag() == unknown),
                "{unknown:?}"
            );
        }
    }
    let name = Attribute::Name(kmipkit::protocol::attributes::Name::new("payroll"));
    assert_eq!(lab.locate(V, vec![name]), ["payroll"]);
    // Of its owner, and nobody else knows of it.
    let refused = lab.attributes_as("other", V, "payroll", &[]);
    assert_eq!(refused.unwrap_err(), ResultReason::ObjectNotFound);
    assert_eq!(
        lab.locate_as("other", V, &locate_request(vec![]))
            .unwrap()
            .0,
        [""; 0]
    );
    // Its owner may say when it was made.
    let made = Attribute::OriginalCreationDate(1_500_000_000);
    lab.change("payroll", Change::Add(made)).unwrap();
    each_has_one(&lab);
}

#[test]
fn an_adoption_that_is_cut_is_run_again() {
    // An object, its line and the commit, after the looks at the catalogue,
    // which end in a commit too: of two keys.
    let mut cuts = 0;
    for lost in [false, true] {
        for write in 1.. {
            let lab = Lab::new();
            stranger(&lab, "payroll");
            stranger(&lab, OLD);
            match lost {
                true => lab.store.lose_the_answer_at(write),
                false => lab.store.fail_at(write),
            }
            let done = adopted(&lab, &asked(true)).0;
            if lab.store.writes() < write {
                break;
            }
            cuts += 1;
            assert!(done.unwrap_err().starts_with("the catalogue: "));
            lab.store.fail_at(0);
            let had = lab.objects().len();
            let lines = || lab.audit().iter().filter(|line| line.1 == "Adopt").count();
            assert_eq!(lines(), had, "write {write}");
            let (done, _) = adopted(&lab, &asked(true));
            assert_eq!(counts(done), (had as u64, 2 - had as u64, 0));
            assert_eq!((lab.objects().len(), lines()), (2, 2));
            each_has_one(&lab);
        }
    }
    assert!(cuts >= 12, "{cuts}");

    // The backend, at each of its calls; and whoever asked is gone.
    let lab = Lab::new();
    stranger(&lab, "payroll");
    for call in ["list_keys", "describe_key"] {
        lab.cuts.next(call, Cut::Refused(ErrorKind::Internal));
        let (done, _) = adopted(&lab, &asked(true));
        assert!(done.is_err() || counts(done) == (0, 0, 1), "{call}");
        assert_eq!(lab.objects(), []);
    }
    let stopped = lab.core.adopt(&asked(true), &|| true, &mut |_| ());
    assert!(stopped.is_err());
    assert_eq!(lab.objects(), []);
}

#[test]
fn two_adoptions_at_once_adopt_each_key_once() {
    let lab = Lab::new();
    for number in 0..60 {
        stranger(&lab, &format!("key {number}"));
    }
    // Another server on the same catalogue and the same backend.
    let (_, _, second, _) = started(&lab.catalogue, Arc::clone(&lab.truth), &lab.settings);
    let made = AtomicU64::new(0);
    let failed = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for core in [&lab.core, &second, &lab.core] {
            let (made, failed) = (&made, &failed);
            scope.spawn(
                move || match core.adopt(&asked(true), &|| false, &mut |_| ()) {
                    Ok(done) => {
                        assert_eq!((done.listed, done.left_out), (60, 0));
                        made.fetch_add(done.adopted, Ordering::SeqCst);
                    }
                    Err(why) => failed.lock().unwrap().push(why),
                },
            );
        }
    });
    assert_eq!(*failed.lock().unwrap(), [""; 0]);
    assert_eq!(made.load(Ordering::SeqCst), 60);
    assert_eq!(lab.objects().len(), 60);
    each_has_one(&lab);
}

#[test]
fn a_key_an_operation_is_making_is_not_adopted() {
    let lab = Lab::new();
    let import = importing("chosen by a client", &aes(1), key_attributes(), None);
    // The label of an import is not the identifier of its object.
    let makes: [(&str, &(dyn Fn() + Sync)); 2] = [
        ("create_key", &|| drop(lab.create().unwrap())),
        ("import_key", &|| lab.import(V, &import).unwrap()),
    ];
    for (call, make) in makes {
        let stop = Stop::default();
        lab.cuts.next(call, Cut::Stopped(stop.clone()));
        std::thread::scope(|scope| {
            let making = scope.spawn(make);
            stop.wait();
            let (done, lines) = adopted(&lab, &asked(true));
            // First, or a test that fails would wait for ever.
            stop.go();
            making.join().unwrap();
            assert_eq!(done.unwrap().adopted, 0, "{call}");
            let left = |line: &String| line.ends_with("an operation is making or changing it");
            assert!(lines.iter().any(left), "{call}: {lines:?}");
        });
    }
    // Made, and nobody knows: it is the journal's to destroy.
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    assert_eq!(adopted(&lab, &asked(true)).0.unwrap().adopted, 0);
    // Destroyed after it was listed.
    let id = lab.create().unwrap();
    let stop = Stop::default();
    lab.cuts.next("list_keys", Cut::Stopped(stop.clone()));
    std::thread::scope(|scope| {
        let adoption = scope.spawn(|| adopted(&lab, &asked(true)));
        stop.wait();
        lab.destroy(&id).unwrap();
        stop.go();
        assert_eq!(adoption.join().unwrap().0.unwrap().adopted, 0);
    });
    each_has_one(&lab);
}

#[test]
fn a_backend_without_labels_and_one_that_does_not_list() {
    let lab = Lab::declaring(|can| can.labels = false);
    stranger(&lab, "nobody sees it");
    // This one gives a key by its label only: it could not be used.
    let (done, lines) = adopted(&lab, &asked(true));
    assert_eq!(counts(done), (0, 0, 1), "{lines:?}");
    assert!(lines[0].contains("does not give it by its label"));

    let lab = Lab::declaring(|can| {
        can.listing = kmipkit_plugin::Listing::No;
        can.supports.retain(|able| able.call != Call::ListKeys);
    });
    let refused = adopted(&lab, &asked(true)).0.unwrap_err();
    assert_eq!(refused, "the backend does not list its keys");
}

/// How long it takes is in `docs/adopt.md`.
#[test]
fn thousands_of_keys_are_adopted() {
    let lab = Lab::new();
    for number in 0..3000 {
        stranger(&lab, &format!("key {number}"));
    }
    let (start, mut at) = (Instant::now(), Vec::new());
    let mut each = |_| at.push(start.elapsed());
    let done = lab.core.adopt(&asked(true), &|| false, &mut each);
    assert_eq!(counts(done), (0, 3000, 0));
    let (took, first, last) = (at[2999], at[999], at[2999] - at[1999]);
    println!("3000 keys in {took:?}: the first 1000 in {first:?}, the last in {last:?}");
    // It does not cost more the more there are.
    assert!(last < first * 3, "{first:?}, {last:?}");
    let start = Instant::now();
    assert_eq!(counts(adopted(&lab, &asked(true)).0), (3000, 0, 0));
    println!("and seen again in {:?}", start.elapsed());
    each_has_one(&lab);
}

/// The suite for a real plugin asks for the pair that the backend says it makes:
/// here, of RSA that decrypts, and of RSA that only signs.
#[test]
fn the_suite_takes_the_pair_that_the_backend_makes() {
    let rsa = Some(CryptographicAlgorithm::Rsa.into());
    for decrypts in [true, false] {
        let lab = Lab::declaring(|can| {
            can.supports.retain(|it| {
                let private = it.class == Some(KeyClass::Private);
                !private || (it.algorithm == rsa && (decrypts || it.call != Call::Crypt))
            });
        });
        makings::a_key_the_backend_had_is_adopted_once(&lab);
        assert!(lab.keys().is_empty());
    }
}

/// A private key whose public half was trusted to take keys out is left out, by its reason, and the
/// others are adopted.
#[test]
fn the_private_half_of_a_key_that_was_trusted_is_not_adopted() {
    let lab = Lab::new();
    let mut spec = KeySpec::new(
        KeyClass::Private,
        Some(CryptographicAlgorithm::Rsa.into()),
        2048,
    );
    spec.curve = None;
    let label = ObjectId("a pair of somebody".to_owned());
    let request = CreateKey::new(label, spec, CryptographicUsageMask::UNWRAP_KEY, true);
    let made = lab.truth.create_key_pair(&context(), &request).unwrap();
    let mut block = kmipkit::protocol::objects::KeyBlock::new(
        KeyFormatType::X509,
        made.facts.public_key.unwrap(),
    );
    block.cryptographic_algorithm = Some(CryptographicAlgorithm::Rsa.into());
    block.cryptographic_length = Some(2048);
    let wraps = Attribute::CryptographicUsageMask(CryptographicUsageMask::WRAP_KEY);
    let public = lab.register(V, &ManagedObject::PublicKey(block), vec![wraps]);
    let trusted = lab::wrapping::trusted(true);
    let trusts = lab.change_as(CUSTODIAN, V, &public.unwrap(), Change::Set(trusted));
    assert_eq!(trusts, Ok(()));
    stranger(&lab, "payroll");
    let (done, said) = adopted(&lab, &asked(true));
    assert_eq!(counts(done), (0, 1, 1));
    let why = "its public half is or was trusted";
    assert!(said.iter().any(|line| line.contains(why)), "{said:?}");
}
