//! `src/generated/` is what `proto/plugin.proto` says, and the `.proto`
//! keeps its own rules.
//!
//! After a change of the `.proto`, this writes the code again:
//!
//! ```text
//! KMIPKIT_GENERATE=1 cargo test -p kmipkit-plugin-grpc --test generated
//! ```
//!
//! It is all in Rust: `protox` reads the `.proto` in the place of `protoc`.

use std::path::Path;

use prost_build::Config;
use protox::prost_reflect::prost_types::FileDescriptorSet;
use protox::prost_reflect::{Cardinality, DescriptorPool, Kind, MessageDescriptor};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn read_proto() -> FileDescriptorSet {
    let folder = Path::new(ROOT).join("proto");
    protox::compile(["plugin.proto"], [folder]).expect("the .proto is right")
}

#[test]
fn the_generated_code_is_what_the_proto_says() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("generated");
    std::fs::create_dir_all(&folder).unwrap();
    Config::new()
        // Written by hand, in src/secret.rs.
        .extern_path(".kmipkit.plugin.Secret", "crate::secret::Secret")
        .out_dir(&folder)
        .compile_fds(read_proto())
        .unwrap();
    let made = std::fs::read_to_string(folder.join("kmipkit.plugin.rs")).unwrap();

    let committed = Path::new(ROOT).join("src/generated/kmipkit.plugin.rs");
    if std::env::var_os("KMIPKIT_GENERATE").is_some() {
        std::fs::create_dir_all(committed.parent().unwrap()).unwrap();
        std::fs::write(&committed, &made).unwrap();
    }
    assert!(
        std::fs::read_to_string(&committed).is_ok_and(|code| code == made),
        "src/generated/ is not what the .proto says: \
         KMIPKIT_GENERATE=1 cargo test -p kmipkit-plugin-grpc --test generated"
    );
}

/// The rules the head of the `.proto` gives, but for the first: that a
/// number never changes is seen in the difference of the two files.
#[test]
fn the_proto_keeps_its_own_rules() {
    let pool = DescriptorPool::from_file_descriptor_set(read_proto()).unwrap();
    let messages = || {
        pool.all_messages()
            .filter(|message| message.full_name().starts_with("kmipkit.plugin."))
    };
    assert!(messages().count() > 60);

    for message in messages() {
        let name = message.name();
        // Absent and zero are told apart; `Secret` says why it does not.
        for field in message.fields() {
            let told = field.cardinality() == Cardinality::Repeated || field.supports_presence();
            assert!(told || name == "Secret", "{}", field.full_name());
        }
        // 1, 2 and 3 of a request about a key are the same in all of them.
        let shared = ["context", "id", "key"];
        if message.fields().any(|field| field.name() == "context") {
            for field in message.fields() {
                let number = field.number() as usize;
                let expected = shared.get(number - 1).copied();
                assert_eq!(
                    expected.unwrap_or(field.name()),
                    field.name(),
                    "{}",
                    field.full_name()
                );
                assert_eq!(shared.contains(&field.name()), number <= 3, "{name}");
            }
        }
        // 1 of an answer is the error, and 2 the answer.
        if let Some(result) = message.oneofs().find(|oneof| oneof.name() == "result") {
            let numbers: Vec<_> = result.fields().map(|field| field.number()).collect();
            assert_eq!(numbers, [1, 2], "{name}");
            let error = message.get_field(1).unwrap();
            assert!(
                matches!(error.kind(), Kind::Message(kind) if kind.name() == "BackendError"),
                "{name}"
            );
        }
    }
    for enumeration in pool.all_enums() {
        let zero = enumeration.get_value(0).unwrap();
        assert!(zero.name().ends_with("_UNSPECIFIED"), "{}", zero.name());
    }
}

/// Each function of the trait `Backend` has its call and there is no other,
/// but for the greeting, the opening and the closing.
#[test]
fn the_service_is_the_trait() {
    let pool = DescriptorPool::from_file_descriptor_set(read_proto()).unwrap();
    let service = pool.get_service_by_name("kmipkit.plugin.Plugin").unwrap();
    let mut calls: Vec<String> = service.methods().map(|m| m.name().to_owned()).collect();
    for method in service.methods() {
        assert_eq!(method.input().name(), format!("{}Request", method.name()));
        assert_eq!(method.output().name(), format!("{}Reply", method.name()));
        assert!(!method.is_client_streaming() && !method.is_server_streaming());
    }

    let source = include_str!("../../kmipkit-plugin/src/backend.rs");
    let (_, backend) = source.split_once("pub trait Backend").unwrap();
    let functions = backend.lines().filter_map(|line| {
        let (name, _) = line.strip_prefix("    fn ")?.split_once('(')?;
        let words = name.split('_');
        Some(words.map(|w| w[..1].to_uppercase() + &w[1..]).collect())
    });
    let mut expected: Vec<String> = functions.collect();
    assert_eq!(expected.len(), 24);
    expected.extend(["Greet", "Open", "Close"].map(str::to_owned));
    calls.sort();
    expected.sort();
    assert_eq!(calls, expected);
}

/// Where the lists of a message are: what `bounded` counts. A list of
/// numbers is not one: a number is no larger read than written, or four
/// times.
fn lists(message: &MessageDescriptor) -> Vec<Vec<u32>> {
    let mut all = Vec::new();
    for field in message.fields() {
        let scalar = !matches!(field.kind(), Kind::Message(_) | Kind::String | Kind::Bytes);
        if field.is_list() && !scalar {
            all.push(vec![field.number()]);
        }
        if let Kind::Message(inside) = field.kind() {
            for mut path in lists(&inside) {
                path.insert(0, field.number());
                all.push(path);
            }
        }
    }
    all
}

/// A list the contract adds to an answer, and `bounded` does not count,
/// fails here.
#[test]
fn every_list_of_every_answer_is_counted() {
    let pool = DescriptorPool::from_file_descriptor_set(read_proto()).unwrap();
    let service = pool.get_service_by_name("kmipkit.plugin.Plugin").unwrap();
    let counted = kmipkit_plugin_grpc::every_list();
    assert_eq!(service.methods().count(), counted.len());
    for method in service.methods() {
        let reply = method.output();
        let mut expected = lists(&reply);
        let (_, paths) = counted
            .iter()
            .find(|(name, _)| *name == reply.name())
            .unwrap();
        let mut paths = paths.clone();
        expected.sort();
        paths.sort();
        assert_eq!(paths, expected, "{}", reply.name());
    }
}
