//! A request that the library has read, whatever it says, to the core on a
//! real catalogue and the fake backend, with one thing that fails in the
//! middle: a write of the catalogue, or a call to the backend.
//!
//! Whatever it was, the answer is a response that can be read; the journal
//! has no row that the task cannot end; the keys of the backend are those of
//! the objects; and what was answered "success" was done.
//!
//! The input is two bytes, which say what fails and who asks, and the TTLV of
//! the request, whose identifiers are the names of `lab::asks::slot_name`. One
//! with a credential is of the client that makes users, with the right one. The library
//! fuzzes its own decoder: here it is the tree that changes, not its bytes.
#![no_main]

#[path = "../../server/kmipkit-server-core/tests/lab/mod.rs"]
mod lab;

use std::sync::Mutex;

use kmipkit::protocol::objects::Certificate;
use kmipkit::protocol::operations::CreateCredentialRequest;
use kmipkit::spec::{CertificateType, CredentialType};
use kmipkit_server_core::door::certificates::Identity;
use lab::asks::{each_text, group, made, slot_name, slots, user};
use lab::*;
use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};

/// The server of the fuzzer, and the objects a request may name.
struct Server {
    lab: Lab,
    slots: [String; 4],
    /// The certificate of a user made by KMIP.
    certificate: [u8; 32],
    /// As they were made: a server whose objects changed is made again, so
    /// that a request finds the same in every run.
    before: Vec<Object>,
}

impl Server {
    fn new() -> Server {
        let mut lab = Lab::keeping();
        // A request waits this long for an object whose row is open.
        lab.settings.call_timeout = Duration::from_millis(200);
        lab.restart();
        let slots = slots(&lab);
        let certificate = with_a_certificate(&lab);
        let before = slots.iter().map(|id| lab.stored(id)).collect();
        Server {
            lab,
            slots,
            certificate,
            before,
        }
    }

    /// Whether the objects a request may name are as they were, and there are
    /// few of those that others left.
    fn is_as_new(&self) -> bool {
        let objects = self.lab.objects();
        let as_it_was = |(id, before): (&String, &Object)| {
            objects.iter().any(|(there, ..)| there == id) && self.lab.stored(id) == *before
        };
        objects.len() < 40 && self.slots.iter().zip(&self.before).all(as_it_was)
    }
}

/// Makes a user that may do what its client may but make others, and comes with
/// a certificate, whose SHA-256 it gives. Nothing is hashed for it, as it is for
/// a password.
fn with_a_certificate(lab: &Lab) -> [u8; 32] {
    let authority = Identity::authority("a user", (-1, 30)).unwrap();
    let der = authority.certificate().to_der().unwrap();
    let request = CreateCredentialRequest {
        credential_type: CredentialType::Certificate.into(),
        attributes: Vec::new(),
        credential: ManagedObject::Certificate(Certificate::new(
            CertificateType::X509,
            der.clone(),
        )),
    };
    let version = Version::V3_0;
    let payload = request.encode(version).unwrap();
    let credential = RequestBatchItem::new(Operation::CreateCredential, payload);
    let credential = made(lab, version, credential);
    let name = Attribute::Name(Name::new(MAKERS));
    let group = made(lab, version, group(version, name));
    made(lab, version, user(lab, version, credential, Some(group)));
    openssl::sha::sha256(&der)
}

/// The first item with this tag, at any depth.
fn first(item: &mut ttlv::Ttlv, tag: Tag) -> Option<&mut ttlv::Ttlv> {
    if item.tag == tag {
        return Some(item);
    }
    match &mut item.value {
        ttlv::Value::Structure(items) => items.iter_mut().find_map(|item| first(item, tag)),
        _ => None,
    }
}

/// Whether a message gives a credential, and then the right one in its place:
/// after some that were wrong the server would look at none.
fn authenticated(message: &mut ttlv::Ttlv) -> bool {
    let Some(given) = first(message, Tag::Authentication) else {
        return false;
    };
    let mut right = RequestMessage::new(Version::V3_0, vec![create_item(Version::V3_0)]);
    right.header.credentials.push(of_the_manager());
    let mut right = right.encode().unwrap();
    given.clone_from(first(&mut right, Tag::Authentication).unwrap());
    true
}

/// Not of the thread: what is of it is dropped when the fuzzer ends, after
/// what the connections to the catalogue need.
static SERVER: Mutex<Option<Server>> = Mutex::new(None);

/// The calls that are cut, and how: no refusal that is the last word of a
/// backend, which leaves what `docs/journal.md` says for a person to look at.
fn cut_a_call(lab: &Lab, which: u8) {
    const CALLS: [&str; 13] = [
        "create_key",
        "create_key_pair",
        "import_key",
        "destroy_key",
        "set_state",
        "set_attributes",
        "describe_key",
        "export_key",
        "crypt",
        "sign",
        "mac",
        "encapsulate",
        "decapsulate",
    ];
    let how = match which / 13 % 4 {
        0 => Cut::Refused(ErrorKind::Unavailable),
        1 => Cut::Refused(ErrorKind::NoSpace),
        2 => Cut::RequestLost,
        _ => Cut::AnswerLost,
    };
    lab.cuts.next(CALLS[usize::from(which % 13)], how);
}

fn ask(server: &mut Server, how: u8, which: u8, message: &ttlv::Ttlv) {
    let Server {
        lab,
        slots,
        certificate,
        ..
    } = server;
    let mut message = message.clone();
    each_text(&mut message, &|text| {
        if let Some(slot) = (0..slots.len()).find(|slot| *text == slot_name(*slot)) {
            text.clone_from(&slots[slot]);
        }
    });
    let manager = authenticated(&mut message);
    let bytes = ttlv::encode(&message).expect("what was read can be written");

    let write = u64::from(which % 32) + 1;
    lab.store.fail_at(0);
    lab.cuts.forget();
    match how % 6 {
        0 => {}
        1 => lab.store.fail_at(write),
        2 => lab.store.lose_the_answer_at(write),
        3 | 4 => {
            match how % 6 {
                3 => lab.store.fail_at(write),
                _ => lab.store.lose_the_answer_at(write),
            }
            lab.store.and_go_away();
        }
        _ => cut_a_call(lab, which),
    }
    let (client, certificate) = match (manager, how / 6 % 2) {
        (true, _) => (MANAGER, None),
        (false, 0) => ("lab", None),
        (false, _) => (MANAGER, Some(*certificate)),
    };
    let client = Client::new(client, [7; 32], "CN=a client", "CN=the authority");
    let response = lab.desk.answer_to(&client, certificate, &bytes);
    let response = ttlv::decode(&response).expect("the server writes TTLV");
    let response = ResponseMessage::decode(&response).expect("the server writes a response");

    let done = |item: &&kmipkit::protocol::message::ResponseBatchItem| {
        item.result_status == ResultStatus::Success
    };
    let done: Vec<_> = response.batch_items.iter().filter(done).collect();
    if done.is_empty() && how % 6 == 0 {
        return;
    }
    lab.cuts.forget();
    lab.settled();

    // What was answered "success" was done.
    let objects = lab.objects();
    let of = |id: &str| objects.iter().find(|(there, ..)| there == id);
    let operation = |item: &kmipkit::protocol::message::ResponseBatchItem| {
        item.operation.and_then(|operation| operation.known())
    };
    let erased = done
        .iter()
        .any(|item| operation(item) == Some(Operation::Obliterate));
    for item in done {
        let gone = match operation(item) {
            Some(
                Operation::Create
                | Operation::CreateKeyPair
                | Operation::ReKey
                | Operation::ReKeyKeyPair
                | Operation::Register
                | Operation::Import,
            ) => false,
            Some(Operation::Destroy) => true,
            _ => continue,
        };
        for mut field in item.payload.clone().unwrap_or_default() {
            let tag = field.tag.known();
            if !matches!(
                tag,
                Some(
                    Tag::UniqueIdentifier
                        | Tag::PrivateKeyUniqueIdentifier
                        | Tag::PublicKeyUniqueIdentifier
                )
            ) {
                continue;
            }
            each_text(&mut field, &|id| match of(id) {
                None => assert!(erased, "{id} was answered, and is not there"),
                Some((_, state, _)) => assert!(
                    !gone || matches!(state, State::Destroyed | State::DestroyedCompromised),
                    "{id} was destroyed, and is {state:?}"
                ),
            });
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let [how, which, message @ ..] = data else {
        return;
    };
    let Ok(message) = ttlv::decode(message) else {
        return;
    };
    let mut kept = SERVER.lock().unwrap();
    let mut server = kept.take().unwrap_or_else(Server::new);
    ask(&mut server, *how, *which, &message);
    *kept = server.is_as_new().then_some(server);
});

// --- The tree that changes ---------------------------------------------------------

/// Numbers that are not random enough for anything else (Knuth's constants).
struct Dice(u64);

impl Dice {
    fn below(&mut self, most: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % most.max(1)
    }
}

fn count(item: &ttlv::Ttlv) -> usize {
    match &item.value {
        ttlv::Value::Structure(items) => 1 + items.iter().map(count).sum::<usize>(),
        _ => 1,
    }
}

/// The item number `number` of a tree, the tree itself being 0.
fn nth<'a>(item: &'a mut ttlv::Ttlv, number: &mut usize) -> Option<&'a mut ttlv::Ttlv> {
    if *number == 0 {
        return Some(item);
    }
    *number -= 1;
    match &mut item.value {
        ttlv::Value::Structure(items) => items.iter_mut().find_map(|item| nth(item, number)),
        _ => None,
    }
}

fn change_value(value: &mut ttlv::Value, dice: &mut Dice) {
    use ttlv::Value;
    const NUMBERS: [i64; 12] = [
        0,
        1,
        -1,
        2,
        7,
        128,
        256,
        65_536,
        i32::MAX as i64,
        i32::MIN as i64,
        i64::MAX,
        i64::MIN,
    ];
    let near = dice.below(5) as i64 - 2;
    let number = |now: i64, dice: &mut Dice| match dice.below(2) {
        0 => now.wrapping_add(near),
        _ => NUMBERS[dice.below(NUMBERS.len())],
    };
    match value {
        Value::Integer(now) => *now = number(i64::from(*now), dice) as i32,
        Value::Enumeration(now) => *now = now.wrapping_add_signed(near as i32),
        Value::Interval(now) => *now = number(i64::from(*now), dice) as u32,
        Value::LongInteger(now) | Value::DateTime(now) | Value::DateTimeExtended(now) => {
            *now = number(*now, dice);
        }
        Value::Boolean(now) => *now = !*now,
        Value::ByteString(bytes) | Value::BigInteger(bytes) => match dice.below(4) {
            0 => bytes.clear(),
            1 => bytes.push(dice.below(256) as u8),
            2 => bytes.truncate(dice.below(bytes.len())),
            _ => {
                let at = dice.below(bytes.len());
                if let Some(byte) = bytes.get_mut(at) {
                    *byte = dice.below(256) as u8;
                }
            }
        },
        Value::TextString(text)
        | Value::Identifier(text)
        | Value::Reference(text)
        | Value::NameReference(text) => match dice.below(4) {
            0 => text.clear(),
            1 => text.push(['\0', '%', '\'', 'ñ', '\u{10FFFF}', '\n'][dice.below(6)]),
            2 => *text = text.repeat(2),
            _ => *text = slot_name(dice.below(5)),
        },
        Value::Structure(items) if items.len() > 1 => {
            let (one, other) = (dice.below(items.len()), dice.below(items.len()));
            items.swap(one, other);
        }
        _ => {}
    }
}

/// Another tree near this one: an item that goes, comes twice, takes the
/// place, the tag or the type of another, or says another thing.
fn change_tree(tree: &mut ttlv::Ttlv, dice: &mut Dice) {
    let items = count(tree);
    let (one, other) = (dice.below(items), dice.below(items));
    let copied = nth(tree, &mut other.clone())
        .expect("it was counted")
        .clone();
    let item = nth(tree, &mut one.clone()).expect("it was counted");
    match dice.below(7) {
        0 => *item = copied,
        1 => item.tag = copied.tag,
        2 => item.value = copied.value.clone(),
        what => match &mut item.value {
            ttlv::Value::Structure(items) if what < 6 => {
                let at = dice.below(items.len() + 1);
                match what {
                    3 if at < items.len() => drop(items.remove(at)),
                    4 if at < items.len() => items.insert(at, items[at].clone()),
                    _ => items.insert(at, copied),
                }
            }
            value => change_value(value, dice),
        },
    }
}

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let mut dice = Dice(u64::from(seed));
    let tree = data[..size]
        .get(2..)
        .and_then(|message| ttlv::decode(message).ok());
    let Some(mut tree) = tree else {
        return fuzzer_mutate(data, size, max_size);
    };
    if dice.below(3) == 0 {
        data[0] = dice.below(12) as u8;
        data[1] = dice.below(256) as u8;
    }
    for _ in 0..=dice.below(4) {
        change_tree(&mut tree, &mut dice);
    }
    match ttlv::encode(&tree) {
        Ok(message) if message.len() + 2 <= max_size => {
            data[2..message.len() + 2].copy_from_slice(&message);
            message.len() + 2
        }
        _ => size,
    }
});
