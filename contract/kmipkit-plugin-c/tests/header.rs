//! The two headers: the numbers of KMIP are those of `kmipkit::spec`, and
//! compilers of C and of C++ read both with every warning on.
//!
//! After a change of the library `kmipkit`, this writes the numbers again:
//!
//! ```text
//! KMIPKIT_GENERATE=1 cargo test -p kmipkit-plugin-c --test header
//! ```

use std::fmt::Write;
use std::path::Path;
use std::process::Command;

use kmipkit_plugin::kmipkit::Version;
use kmipkit_plugin::kmipkit::protocol::attributes::Attribute;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, DigitalSignatureAlgorithm,
    Entry, Enumeration, HashingAlgorithm, KemAlgorithm, KeyFormatType, KeyRoleType, Mask,
    MaskGenerator, PaddingMethod, ProtectionStorageMask, RecommendedCurve, RevocationReasonCode,
    State, Tag,
};
use kmipkit_plugin::kmipkit::ttlv::{Ttlv, Value};

const HEAD: &str = "\
/* SPDX-License-Identifier: Apache-2.0
 *
 * The numbers of KMIP that a plugin meets, written from `kmipkit::spec` by
 * `KMIPKIT_GENERATE=1 cargo test -p kmipkit-plugin-c --test header`. Not edited
 * by hand.
 *
 * KMIPKIT_<ENUMERATION>_<VALUE>, or _<BIT> of a mask, with the names of the
 * specification. Of the tags, those of the attributes. A client may send a
 * number that is not here.
 */
#ifndef KMIPKIT_PLUGIN_KMIP_H
#define KMIPKIT_PLUGIN_KMIP_H
";

/// A name of the specification as one of C.
fn name(text: &str) -> String {
    let word = |c: char| if c.is_ascii_alphanumeric() { c } else { '_' };
    text.chars().map(word).collect::<String>().to_uppercase()
}

fn write<T: 'static>(
    out: &mut String,
    table: &str,
    entries: impl Iterator<Item = &'static Entry<T>>,
) {
    let table = name(table);
    writeln!(out, "\n/* {table} */").unwrap();
    for entry in entries {
        let name = name(entry.name);
        writeln!(out, "#define KMIPKIT_{table}_{name} 0x{:08X}u", entry.value).unwrap();
    }
}

fn enumeration<T: Enumeration>(out: &mut String) {
    write(out, T::SPEC_NAME, T::ENTRIES.iter());
}

/// Whether the library has a place for the attribute of this tag: it refuses
/// one whose value is of no attribute, and keeps what it does not know as it
/// is.
fn is_attribute(tag: Tag) -> bool {
    let item = Ttlv::new(tag, Value::Interval(1));
    [Version::V2_1, Version::V3_0]
        .into_iter()
        .any(|version| !matches!(Attribute::decode(&item, version), Ok(Attribute::Other(_))))
}

fn numbers() -> String {
    let mut out = HEAD.to_owned();
    enumeration::<CryptographicAlgorithm>(&mut out);
    enumeration::<RecommendedCurve>(&mut out);
    enumeration::<BlockCipherMode>(&mut out);
    enumeration::<PaddingMethod>(&mut out);
    enumeration::<HashingAlgorithm>(&mut out);
    enumeration::<KeyRoleType>(&mut out);
    enumeration::<DigitalSignatureAlgorithm>(&mut out);
    enumeration::<MaskGenerator>(&mut out);
    enumeration::<KemAlgorithm>(&mut out);
    enumeration::<KeyFormatType>(&mut out);
    enumeration::<RevocationReasonCode>(&mut out);
    enumeration::<State>(&mut out);
    let usage = CryptographicUsageMask::FLAGS;
    write(&mut out, CryptographicUsageMask::SPEC_NAME, usage.iter());
    let storage = ProtectionStorageMask::FLAGS;
    write(&mut out, ProtectionStorageMask::SPEC_NAME, storage.iter());
    let tags = Tag::ENTRIES.iter().filter(|entry| is_attribute(entry.item));
    write(&mut out, Tag::SPEC_NAME, tags);
    out.push_str("\n#endif /* KMIPKIT_PLUGIN_KMIP_H */\n");
    out
}

#[test]
fn the_numbers_are_those_of_the_library() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("include/kmipkit_plugin_kmip.h");
    let made = numbers();
    if std::env::var_os("KMIPKIT_GENERATE").is_some() {
        std::fs::write(&path, &made).unwrap();
    }
    assert!(
        std::fs::read_to_string(&path).is_ok_and(|committed| committed == made),
        "include/kmipkit_plugin_kmip.h is old: \
         KMIPKIT_GENERATE=1 cargo test -p kmipkit-plugin-c --test header"
    );
}

/// Many libraries of an HSM are in C++, and some in an old C.
#[test]
fn c_and_cpp_read_the_headers() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/c/headers.c");
    for (compiler, language, standard) in [
        ("cc", "c", "-std=c99"),
        ("cc", "c", "-std=c17"),
        ("c++", "c++", "-std=c++11"),
        ("c++", "c++", "-std=c++20"),
    ] {
        let done = Command::new(compiler)
            .args(["-x", language, standard, "-fsyntax-only", "-I"])
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/include"))
            .args(["-Wall", "-Wextra", "-Wpedantic", "-Wconversion", "-Werror"])
            .arg(&source)
            .status();
        assert!(done.unwrap().success(), "{compiler} {standard}");
    }
}
