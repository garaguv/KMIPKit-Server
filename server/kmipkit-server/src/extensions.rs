//! What the server has that the standard has not is said in three places: the code, for
//! the server; `vendor.yaml`, for a client library; and `docs/extensions.md`, for people.
//! Here they are held to say the same.

use crate::config::{Node, parse};
use kmipkit::vendors;
use kmipkit_server_core::extensions::{AS_KEPT, ATTRIBUTES, Kind, VENDOR};

const FILE: &str = include_str!("../../../vendor.yaml");
const PAGE: &str = include_str!("../../../docs/extensions.md");

fn entry<'a>(node: &'a Node, name: &str) -> &'a Node {
    let Node::Map(entries) = node else {
        panic!("{name}: not in a map");
    };
    let found = entries.iter().find(|(key, _)| key == name);
    &found.unwrap_or_else(|| panic!("no {name}")).1
}

fn text<'a>(node: &'a Node, name: &str) -> &'a str {
    match entry(node, name) {
        Node::Text(text, _) => text,
        _ => panic!("{name}: not a text"),
    }
}

fn rows(node: &Node) -> &[Node] {
    match entry(node, "rows") {
        Node::List(rows) => rows,
        _ => panic!("rows: not a list"),
    }
}

/// The library reads the file: every number is of a vendor, and every type is one of
/// KMIP.
#[test]
fn the_file_is_one_of_the_library() {
    if let Err(wrong) = vendors::check(FILE) {
        panic!("{wrong}");
    }
}

#[test]
fn the_code_the_file_and_the_page_say_the_same() {
    let file = parse(FILE).unwrap();
    let attributes = entry(&file, "attributes");
    assert_eq!(text(attributes, "vendor_identification"), VENDOR);
    let written = rows(attributes).iter();
    let written: Vec<_> = written
        .map(|row| (text(row, "attribute_name"), text(row, "type")))
        .collect();
    let kind = |kind| match kind {
        Kind::Text => "Text String",
        Kind::Bytes => "Byte String",
        Kind::Boolean => "Boolean",
    };
    let known: Vec<_> = ATTRIBUTES
        .iter()
        .map(|one| (one.name, kind(one.kind)))
        .collect();
    assert_eq!(written, known);

    let methods = rows(entry(entry(&file, "enumerations"), "Wrapping Method"));
    let [method] = methods else {
        panic!("one wrapping method");
    };
    let value = u32::from_str_radix(text(method, "value"), 16).unwrap();
    assert_eq!(value, AS_KEPT);

    // The tables of the page, and nothing that is not here.
    let row = format!("| *{}* | `0x{AS_KEPT:08X}` |", text(method, "name"));
    assert!(PAGE.lines().any(|line| line.starts_with(&row)), "{row}");
    let on_the_page: Vec<_> = PAGE
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split_once("` | "))
        .map(|(name, rest)| (name, rest.split(" |").next().unwrap()))
        .collect();
    assert_eq!(on_the_page, known);
}
