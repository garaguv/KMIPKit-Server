//! What the server has that the standard has not is said in three places: the code, for
//! the server; `vendor.yaml`, for a client library; and `docs/extensions.md`, for people.
//! Here they are held to say the same.

use crate::config::{Node, parse};
use kmipkit::vendors;
use kmipkit_server_core::extensions::{ATTRIBUTES, Kind, VALUES, VENDOR};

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

    // Each value in the file, and in the tables of the page: and nothing that is not here.
    let Node::Map(enumerations) = entry(&file, "enumerations") else {
        panic!("enumerations: not a map");
    };
    let mut written = Vec::new();
    for (name, one) in enumerations {
        for row in rows(one) {
            let value = u32::from_str_radix(text(row, "value"), 16).unwrap();
            written.push((name.as_str(), value, text(row, "name")));
        }
    }
    assert_eq!(written, VALUES);
    let listed = PAGE.lines().filter(|line| line.contains("* | `0x")).count();
    assert_eq!(listed, VALUES.len());
    for (_, value, name) in VALUES {
        let row = format!("| *{name}* | `0x{value:08X}` |");
        assert!(PAGE.lines().any(|line| line.starts_with(&row)), "{row}");
    }
    let on_the_page: Vec<_> = PAGE
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split_once("` | "))
        .map(|(name, rest)| (name, rest.split(" |").next().unwrap()))
        .collect();
    assert_eq!(on_the_page, known);
}
