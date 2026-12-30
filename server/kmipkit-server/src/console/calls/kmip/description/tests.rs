//! The description of KMIP: that nothing it names is missing, that it is of this
//! server, and that the page is built with it.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::super::super::testing::Lab;
use super::super::tests::lets_in;
use super::plain;

fn lab() -> Lab {
    let lab = Lab::new();
    lets_in(&lab.console, false);
    lab
}

fn described(lab: &Lab, version: &str) -> Value {
    lab.looks(&format!("/kmip/description?version={version}"))
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().expect("a list").iter()
}

fn names<'a>(all: &'a Value, by: &str) -> BTreeSet<&'a str> {
    list(all).map(|one| one[by].as_str().unwrap()).collect()
}

fn one<'a>(all: &'a Value, by: &str, name: &str) -> &'a Value {
    let found = list(all).find(|one| one[by] == name);
    found.unwrap_or_else(|| panic!("no {name}"))
}

/// The example is this answer, and the page and its tests are built with it: a form
/// that lacks a field fails there.
#[test]
fn the_example_of_the_contract_is_what_is_answered() {
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../console/api/examples/v1/kmip/description.GET.json"
    );
    let answer = described(&lab(), "3.0");
    let read: Value = serde_json::from_slice(&std::fs::read(example).unwrap()).unwrap();
    if answer != read {
        let there = std::env::temp_dir().join("description.GET.json");
        std::fs::write(&there, format!("{answer:#}\n")).unwrap();
        panic!(
            "the example is not what is answered: copy {} to {example}, and run the tests of the page",
            there.display()
        );
    }
}

/// In the three versions all that is named is there, and nothing that nobody names.
#[test]
fn it_has_all_that_it_names_and_nothing_else() {
    let lab = lab();
    for version in ["2.0", "2.1", "3.0"] {
        let kmip = described(&lab, version);
        assert_eq!(kmip["version"], version);
        let mut fields: Vec<&Value> = Vec::new();
        for operation in list(&kmip["operations"]) {
            fields.extend(list(&operation["request"]).chain(list(&operation["response"])));
        }
        fields.extend(list(&kmip["attributes"]));
        let structures = kmip["structures"].as_object().unwrap();
        fields.extend(structures.values().flat_map(list));
        let mut named = BTreeSet::new();
        for field in fields {
            for form in list(&field["values"]) {
                let (kind, of) = (form["type"].as_str().unwrap(), form["of"].as_str());
                match (kind, of) {
                    (_, None) => assert_ne!(kind, "Structure", "{version}: {field}"),
                    ("Structure", Some("@object")) => assert_eq!(field["tag"], Value::Null),
                    (_, Some("@attributes" | "@attribute")) => {}
                    ("Structure", Some(of)) => drop(named.insert(("structures", of))),
                    ("Enumeration", Some(of)) => drop(named.insert(("enumerations", of))),
                    ("Integer", Some(of)) => drop(named.insert(("masks", of))),
                    _ => panic!("{version}: {form}"),
                }
            }
        }
        named.extend(list(&kmip["objects"]).map(|object| {
            let of = object["structure"].as_str().unwrap();
            ("structures", of)
        }));
        let there = ["structures", "enumerations", "masks"]
            .into_iter()
            .flat_map(|of| {
                kmip[of]
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(move |one| (of, &**one))
            });
        assert_eq!(named, there.collect(), "{version}");
        assert_eq!(list(&kmip["objects"]).count(), 8, "{version}");
        // A text is for a person: it has no mark of Markdown, nor of Rust.
        let marks = |text: &str| text.contains(['*', '`', '[', ']']) || text.contains("::");
        for operation in list(&kmip["operations"]) {
            let text = operation["summary"].as_str().expect("a summary");
            assert!(!marks(text), "{version}: {text}");
        }
        for attribute in list(&kmip["attributes"]) {
            let text = attribute["summary"].as_str().unwrap_or_default();
            assert!(!marks(text), "{version}: {text}");
        }
    }
}

/// None that `getKmip` offers is missing, and one that a version does not have is not
/// in it.
#[test]
fn it_has_every_operation_that_the_page_offers() {
    let lab = lab();
    let offered = lab.looks("/kmip");
    let offered: BTreeSet<_> = list(&offered["operations"])
        .map(|name| name.as_str().unwrap())
        .collect();
    let newest = described(&lab, "3.0");
    let newest = names(&newest["operations"], "name");
    assert!(newest.is_superset(&offered), "{offered:?}");
    let oldest = described(&lab, "2.0");
    let oldest = names(&oldest["operations"], "name");
    assert!(oldest.contains("Create") && !oldest.contains("Encapsulate"));
    for name in ["Login", "SetEndpointRole", "Notify"] {
        assert!(!newest.contains(name), "{name} does nothing here");
    }
}

/// The rules are those of this server, each with the name the version gives it.
#[test]
fn an_attribute_has_the_rules_of_this_server() {
    let lab = lab();
    let (old, new) = (described(&lab, "2.1"), described(&lab, "3.0"));
    let rules = |kmip: &Value, tag: &str| {
        let one = one(&kmip["attributes"], "tag", tag);
        json!([one["many"], one["set_by"], one["change"], one["delete"]])
    };
    for (tag, are) in [
        ("Name", json!([true, "client", "always", true])),
        ("State", json!([false, "server", "never", false])),
        (
            "CryptographicLength",
            json!([false, "request", "never", false]),
        ),
        (
            "ActivationDate",
            json!([false, "client", "pre_active", false]),
        ),
        ("ProtectStopDate", json!([false, "client", "in_use", false])),
        ("Attribute", json!([true, "client", "always", true])),
        (
            "CertificateSubjectCN",
            json!([true, "server", "never", false]),
        ),
    ] {
        assert_eq!(rules(&old, tag), are, "{tag}");
        assert_eq!(rules(&new, tag), are, "{tag}");
    }
    let link = json!([true, "client", "always", true]);
    assert_eq!(rules(&old, "Link"), link);
    assert_eq!(rules(&new, "PublicKeyLink"), link);
    assert_eq!(
        rules(&new, "CredentialLink"),
        json!([true, "request", "never", false])
    );
    let (old, new) = (
        names(&old["attributes"], "tag"),
        names(&new["attributes"], "tag"),
    );
    assert!(!old.contains("PublicKeyLink") && !new.contains("Link"));
    // The standard has it, and this server does not keep it.
    assert!(!old.contains("ArchiveDate") && !new.contains("ArchiveDate"));
}

#[test]
fn what_may_be_a_secret_says_so() {
    let kmip = described(&lab(), "3.0");
    for (structure, tag, secret) in [
        ("KeyValue", "KeyMaterial", true),
        ("CryptographicParameters", "InputKeyMaterial", true),
        ("CryptographicParameters", "Random", true),
        ("PasswordCredential", "Password", true),
        ("Certificate", "CertificateValue", false),
    ] {
        let field = one(&kmip["structures"][structure], "tag", tag);
        assert_eq!(field["secret"], secret, "{tag}");
    }
}

#[test]
fn it_is_of_one_version_that_the_server_speaks() {
    let lab = lab();
    for query in ["", "?version=1.4", "?version=3", "?version=3.0%20"] {
        let said = lab.asks("GET", &format!("/kmip/description{query}"));
        assert_eq!(
            (said.status, &*said.code()),
            (400, "bad_request"),
            "{query}"
        );
        assert_eq!(said.json()["errors"][0]["path"], "version", "{query}");
    }
}

#[test]
fn a_text_in_markdown_is_read_without_its_marks() {
    for (markdown, text) in [
        (
            " *Object Type*: `what`\n to  create.",
            Some("Object Type: what to create."),
        ),
        (
            "See [the module](super::x) (*KMIP* 3.0).",
            Some("See the module (KMIP 3.0)."),
        ),
        ("One of [`Tag`]s.", Some("One of Tags.")),
        (" ", None),
    ] {
        assert_eq!(plain(markdown).as_deref(), text);
    }
}
