//! What the fuzzers start from (`fuzz/README.md`): the requests, the
//! messages of a plugin and the files that are right, written in the form
//! each fuzzer reads into `fuzz/corpus`, which is not committed.
//!
//! ```bash
//! cargo test -p kmipkit-server-core --test fuzz_seeds -- --ignored
//! ```

use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use kmipkit::spec::BatchErrorContinuationOption;
use kmipkit::transport::Encoding;
use kmipkit_server_grpc::testing::Served;
use kmipkit_server_grpc::{PluginProcess, Socket};

mod http;
mod lab;
use lab::asks::{ASKS, each_text, slot_name, slots};
use lab::authority::certifying;
use lab::*;

struct Corpus(PathBuf, usize);

impl Corpus {
    fn of(fuzzer: &str) -> Corpus {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
        let folder = folder.join(fuzzer);
        std::fs::create_dir_all(&folder).unwrap();
        Corpus(folder, 0)
    }

    fn add(&mut self, seed: &[u8]) {
        self.1 += 1;
        std::fs::write(self.0.join(format!("seed-{:03}", self.1)), seed).unwrap();
    }
}

/// The header of a balancer: of a client in each family, of itself, and of
/// what is refused.
#[test]
#[ignore = "writes the seeds of the fuzzers"]
fn headers_of_a_balancer() {
    let mut corpus = Corpus::of("balancer");
    for (command, family, rest) in [
        (0x21, 0x11, 12),
        (0x21, 0x11, 40),
        (0x21, 0x21, 36),
        (0x20, 0x00, 0),
        (0x21, 0x12, 12),
        (0x21, 0x31, 216),
    ] {
        let first = [b"\r\n\r\n\0\r\nQUIT\n", &[command, family, 0, rest][..]].concat();
        corpus.add(&[&first[..], &vec![7; rest.into()], b"the TLS"].concat());
    }
    corpus.add(b"PROXY TCP4 203.0.113.7 10.0.0.5 49153 5696\r\n");
}

/// KMIP 3.0 has a value for "the object the batch left", and no field that is
/// missing: what is named `LEFT` is written so.
fn left_by_the_batch(item: &mut ttlv::Ttlv) {
    match &mut item.value {
        ttlv::Value::Structure(items) => items.iter_mut().for_each(left_by_the_batch),
        ttlv::Value::TextString(text) | ttlv::Value::Identifier(text) if text == LEFT => {
            let placeholder = kmipkit::spec::UniqueIdentifier::IdPlaceholder;
            let placeholder = Identifier::Placeholder(placeholder.into());
            *item = placeholder
                .encode(Tag::UniqueIdentifier, Version::V3_0)
                .unwrap();
        }
        _ => {}
    }
}

const LEFT: &str = "left by the batch";

/// A request as the fuzzer `request` reads it: with nothing cut, and the
/// objects of the lab by the number of the slot that is like each.
fn request(lab: &Lab, slots: &[String; 4], request: &RequestMessage) -> Vec<u8> {
    let like = |id: &String| {
        let stored = lab.stored(id);
        (stored.object_type, stored.state)
    };
    let objects = lab.objects();
    let mut message = request.encode().unwrap();
    each_text(&mut message, &|text| {
        if objects.iter().any(|(id, ..)| id == text) {
            let slot = slots.iter().position(|slot| like(slot) == like(text));
            // A public key that is not in use is of the slot that has one.
            *text = slot_name(slot.unwrap_or(3));
        }
    });
    left_by_the_batch(&mut message);
    [&[0, 0][..], &ttlv::encode(&message).unwrap()].concat()
}

#[test]
#[ignore = "writes the seeds of the fuzzers"]
fn requests() {
    let lab = Lab::keeping();
    let slots = slots(&lab);
    let mut corpus = Corpus::of("request");
    for version in Version::ALL {
        for ask in ASKS {
            if !ask.operation.is_defined_in(version) {
                continue;
            }
            let mut one = RequestMessage::new(version, vec![(ask.item)(&lab, version)]);
            if asks::client(ask) == MANAGER {
                one.header.credentials.push(of_the_manager());
            }
            corpus.add(&request(&lab, &slots, &one));
        }
        // A user and what it has, in one batch.
        if version == Version::V3_0 {
            let user = asks::user(&lab, version, Identifier::placeholder(), None);
            let items = vec![asks::credential(version), user];
            let mut both = RequestMessage::new(version, items);
            both.header.credentials.push(of_the_manager());
            corpus.add(&request(&lab, &slots, &both));
        }
        // A whole life in one batch, and one that is undone.
        let id = (version == Version::V3_0).then_some(LEFT);
        let text = || Attribute::Description("a text".to_owned());
        let life = || {
            let items = vec![
                create_item(version),
                activate_item(version, id),
                get_attributes_item(version, id, &[]),
                Change::Set(text()).item(version, id),
                destroy_item(version, id),
            ];
            // The number of each item is of KMIP 2.x alone.
            match version {
                Version::V3_0 => RequestMessage::new(version, items),
                _ => batch(version, items),
            }
        };
        corpus.add(&request(&lab, &slots, &life()));
        let mut undone = life();
        undone.header.batch_error_continuation_option =
            Some(BatchErrorContinuationOption::Undo.into());
        corpus.add(&request(&lab, &slots, &undone));
    }
}

#[test]
#[ignore = "writes the seeds of the fuzzers"]
fn messages_of_a_plugin() {
    let folder = PathBuf::from(format!("/tmp/kmipkit-seeds-{}", std::process::id()));
    let mut private = std::fs::DirBuilder::new();
    private.mode(0o700).create(&folder).unwrap();
    let fake = Arc::new(FakePlugin::new());
    let served = Served::new(fake.clone(), &folder.join("plugin.sock")).unwrap();
    let user = std::fs::metadata(&folder).unwrap().uid();
    let socket = Socket::new(folder.join("plugin.sock"), user).unwrap();
    let plugin = PluginProcess::find(socket, Duration::from_secs(5)).unwrap();
    let lab = Lab::reaching(fake, &plugin, Settings::default(), None);
    let (lab, _) = certifying(lab, false);

    let (mut messages, mut answers) = (Corpus::of("plugin_messages"), Corpus::of("plugin_answers"));
    let mut seen = Vec::new();
    let mut add = |ask: Option<usize>| {
        for (name, request, reply) in served.exchanges() {
            let call = asks::CALLS.iter().position(|call| *call == name).unwrap() as u8;
            if !seen.contains(&call) {
                seen.push(call);
                messages.add(&[&[call, 0][..], &request].concat());
                messages.add(&[&[call, 1][..], &reply].concat());
            }
            if let Some(ask) = ask {
                answers.add(&[&[ask as u8, call][..], &reply].concat());
            }
        }
    };
    add(None);
    for (number, ask) in ASKS.iter().enumerate() {
        let version = asks::version(ask);
        let item = (ask.item)(&lab, version);
        add(None);
        lab.one(asks::client(ask), version, item).unwrap();
        add(Some(number));
    }
    // The calls the task makes.
    lab.store.fail_at(7);
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
    lab.create().unwrap_err();
    lab.settled();
    add(Some(0));
    drop(lab);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
#[ignore = "writes the seeds of the fuzzers"]
fn files() {
    let mut corpus = Corpus::of("config");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    corpus.add(&std::fs::read(root.join("deploy/lab.yaml")).unwrap());
    // Every example of the page of the settings.
    let page = std::fs::read_to_string(root.join("docs/configuration.md")).unwrap();
    for example in page.split("```yaml\n").skip(1) {
        corpus.add(example.split("```").next().unwrap().as_bytes());
    }

    // The complete one with the web console, which is a comment in it.
    let whole = page.split("```yaml\n").nth(1).unwrap();
    let whole = whole.split("```").next().unwrap();
    let open = whole
        .replace("\n# console:\n", "\nconsole:\n")
        .replace("\n#   ", "\n  ")
        .replace(
            "    kmip_users:\n",
            "    console: change\n    kmip_users:\n",
        );
    for line in [
        "\nconsole:\n  address: ",
        "\n  allow_changes: ",
        "    console: change\n",
    ] {
        assert!(open.contains(line), "{line:?}: {open}");
    }
    corpus.add(open.as_bytes());

    // `<1` and `>1` are the two halves of the first line that was sent.
    let mut corpus = Corpus::of("audit_lines");
    for lines in [
        "<1>1\n<2>2\n<3>3\n",
        "<2>2\n<3>3\n<4>4\n<3>3\n<4>4\n<5>5\n",
        "of a log\n<1>1\n{\"place\":0}\n<2\n<2>2",
        "<1>1\n<3>3\n",
        "<1>2\n",
        "{\"place\":1,\"version\":1}\n",
    ] {
        corpus.add(lines.as_bytes());
    }
}

#[test]
#[ignore = "writes the seeds of the fuzzers"]
fn to_the_console() {
    let mut corpus = Corpus::of("console");
    let page = "GET / HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: none\r\n\r\n";
    let cookie = "0".repeat(64);
    let session = format!(
        "GET /api/v1/session HTTP/1.1\r\nHost: localhost\r\nX-KMIPKit-Console: 1\r\n\
         Sec-Fetch-Site: same-origin\r\nCookie: __Host-console={cookie}\r\n\r\n"
    );
    let out = session.replace("GET", "DELETE").replace(
        "\r\n\r\n",
        "\r\nOrigin: https://localhost\r\nContent-Type: application/json\r\n\r\n",
    );
    for all in [
        page,
        &session,
        &out,
        &format!("{page}{session}"),
        &page.replace("GET", "HEAD"),
    ] {
        corpus.add(&[&[0][..], all.as_bytes()].concat());
    }
    for path in [
        "/",
        "/assets/index-B1x2Yz_9.js",
        "/objects/a%2Fb?x=1",
        "/api/v1/session",
        "/../x",
    ] {
        corpus.add(&[&[1][..], path.as_bytes()].concat());
    }
    for body in [
        r#"{"user":"ana","password":"x"}"#,
        r#"{"user":"","password":"\u0000\""}"#,
    ] {
        corpus.add(&[&[2][..], body.as_bytes()].concat());
    }
    // With a session, whose cookie the fuzzer adds.
    for path in [
        "/api/v1/session",
        "/api/v1/things?limit=1&name=a%20b",
        "/api/v1/things?cursor=00",
        "/api/v1/things/a%2Fb?name=%C3%B1",
        "/api",
        "/",
    ] {
        corpus.add(&[&[3][..], path.as_bytes()].concat());
    }
    for all in [&session, &out] {
        let (head, _) = all.split_once("\r\nCookie: ").unwrap();
        let more = all.split_once("\r\nOrigin: ").map_or("", |(_, more)| more);
        let more = more.trim_end();
        let head = match more {
            "" => head.to_owned(),
            more => format!("{head}\r\nOrigin: {more}"),
        };
        corpus.add(&[&[4][..], head.as_bytes()].concat());
    }
    for cookies in ["theme=dark", "__Host-console=0", "=; ;a=b=c"] {
        corpus.add(&[&[5][..], cookies.as_bytes()].concat());
    }
    for (operation, body) in [
        (Operation::Get, r#"{"UniqueIdentifier":"a"}"#),
        (Operation::Login, "{}"),
        (Operation::Query, r#"{"QueryFunction":["QueryOperations"]}"#),
        (
            Operation::Create,
            r#"{"ObjectType":"SymmetricKey","Attributes":{"CryptographicLength":256,
                "CryptographicUsageMask":["Encrypt","0x80000000"],"Name":["a\u0041\n"],
                "ActivationDate":"2026-12-28T10:00:00Z","UsageLimits":
                {"UsageLimitsTotal":"0x1000000000000000","UsageLimitsUnit":"Byte"},
                "GroupLink":[{"type":"NameReference","value":"b"}]}}"#,
        ),
        (
            Operation::Register,
            r#"{"ObjectType":"SecretData","Attributes":{},"SecretData":{"SecretDataType":
                "Password","KeyBlock":{"KeyFormatType":"Raw","KeyValue":{"KeyMaterial":"2A"}}}}"#,
        ),
    ] {
        // Which operation, as the fuzzer reads it.
        let mut all = Operation::ENTRIES.iter();
        let which = all.position(|entry| entry.item == operation).unwrap();
        let which = u8::try_from(which).unwrap();
        corpus.add(&[&[6, which], body.as_bytes()].concat());
    }
}

#[test]
#[ignore = "writes the seeds of the fuzzers"]
fn over_https() {
    let mut corpus = Corpus::of("https");
    let encodings = [Encoding::Ttlv, Encoding::Json, Encoding::Xml];
    for (operation, payload) in [
        (Operation::Query, Vec::new()),
        (Operation::DiscoverVersions, Vec::new()),
        (
            Operation::Locate,
            vec![ttlv::Ttlv::new(Tag::MaximumItems, ttlv::Value::Integer(5))],
        ),
    ] {
        let item = RequestBatchItem::new(operation, payload);
        let request = RequestMessage::new(Version::V2_1, vec![item]);
        let request = ttlv::encode(&request.encode().unwrap()).unwrap();
        for (way, encoding) in (1..).zip(encodings) {
            let (content_type, body) = http::written(encoding, &request);
            corpus.add(&[&[way], &body[..]].concat());
            corpus.add(&[&[0], &http::post(content_type, &body)[..]].concat());
        }
    }
    for text in [
        "POST /kmip HTTP/1.1\r\nHost: a\r\nContent-Type: text/xml\r\n\
         Transfer-Encoding: chunked\r\n\r\n3;a=b\r\n<a>\r\n4\r\n</a>\r\n0\r\nb: c\r\n\r\n",
        "POST /kmip HTTP/1.1\r\nExpect: 100-continue\r\nContent-Type: application/json; \
         charset=utf-8\r\nContent-Length: 2\r\n\r\n{}",
        "GET /kmip HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
    ] {
        corpus.add(&[&[0], text.as_bytes()].concat());
    }
}
