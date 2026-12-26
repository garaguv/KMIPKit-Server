//! The adapter leaves no copy of a secret in the memory of the process. Alone
//! in its file: nothing else runs while the memory is read.

mod common;

use std::fs::{File, read_to_string};
use std::os::unix::fs::FileExt;

use common::{context, load};
use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::spec::CryptographicUsageMask;
use kmipkit_plugin::{Config, ImportKey, KeyClass, KeyRef, KeySpec, Material, ObjectId, Plugin};

/// A secret is 32 times one byte, so that none is written here.
const LONG: usize = 32;

/// How many times `letter` is 32 times in a row in the memory that can be
/// written.
fn copies(letter: u8) -> usize {
    const PIECE: usize = 1 << 20;
    let memory = File::open("/proc/self/mem").unwrap();
    let mut piece = vec![0; PIECE];
    let mut found = 0;
    for line in read_to_string("/proc/self/maps").unwrap().lines() {
        let mut fields = line.split_whitespace();
        let (range, access) = (fields.next().unwrap(), fields.next().unwrap());
        if !access.starts_with("rw") {
            continue;
        }
        let (from, to) = range.split_once('-').unwrap();
        let address = |text| u64::from_str_radix(text, 16).unwrap();
        let (mut from, to) = (address(from), address(to));
        let mut row = 0;
        while from < to {
            let most = usize::try_from(to - from).unwrap().min(PIECE);
            let Ok(read @ 1..) = memory.read_at(&mut piece[..most], from) else {
                break;
            };
            for byte in &mut piece[..read] {
                row = if *byte == letter { row + 1 } else { 0 };
                found += usize::from(row == LONG);
                // Not to find it here.
                *byte = 0;
            }
            from += read as u64;
        }
    }
    found
}

#[test]
fn no_secret_is_left_in_the_memory() {
    let library = load("secrets", "tests/c/secrets.c", &[]).unwrap();
    let ctx = &context();
    let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));

    // It is JSON for the library, which is not asked here.
    let config = Config::new("\u{15}".repeat(LONG));
    assert!(copies(0x15) > 0, "a secret that is there is not found");
    let backend = library.open(&config).unwrap();
    drop(config);
    assert_eq!(copies(0x15), 0, "the settings");

    let spec = KeySpec::new(KeyClass::Symmetric, None, 256);
    let material = Secret::new(vec![0xE2; LONG]);
    let material = Material::clear(KeyClass::Symmetric, &material[..]);
    let usage = CryptographicUsageMask::ENCRYPT;
    let request = ImportKey::new(id.clone(), spec, usage, true, material);
    backend.import_key(ctx, &request).unwrap();
    assert!(copies(0xE2) > 0);
    drop(request);
    assert_eq!(copies(0xE2), 0, "a key that is imported");

    let material = backend.export_key(ctx, &id, &key).unwrap();
    assert!(copies(0xE3) > 0);
    drop(material);
    assert_eq!(copies(0xE3), 0, "a key that is exported");

    let random = backend.random(ctx, 32).unwrap();
    assert!(copies(0xE4) > 0);
    drop(random);
    assert_eq!(copies(0xE4), 0, "data the library gives");
}
