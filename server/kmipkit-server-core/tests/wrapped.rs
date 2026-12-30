//! Keys that leave and come wrapped, through the door, on a real catalogue and the
//! fake backend (decision 0110): the three forms, who may, with which key, what each
//! refusal is called, and what is written of it. What a key block says is tested in the
//! module (`core::key_block`), the cryptography in the plugin, and the cuts of each step
//! in `tests/cuts.rs`.

use kmipkit::protocol::attributes::{CryptographicParameters, Link};
use kmipkit::protocol::objects::{KeyBlock, KeyInformation};
use kmipkit::protocol::operations::{ExportResponse, KeyWrappingSpecification};
use kmipkit::spec::{
    BlockCipherMode, EncodingOption, HashingAlgorithm, KeyRoleType, LinkType, PaddingMethod,
    UsageLimitsUnit, WrappingMethod,
};
use kmipkit::ttlv::Value;
use kmipkit_server_core::extensions::AS_KEPT;

mod lab;
use kmipkit::protocol::operations::RegisterResponse;
use kmipkit_plugin::KeyBlockHeader;
use kmipkit_plugin_fake::Fault;
use lab::asks::{kem_private, kem_private_of, kem_public};
use lab::makings::{COME, aes, importing, limits, of_key, of_pair, pair_of};
use lab::wrapping::*;
use lab::*;

const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];
const V: Version = Version::V2_1;
type Usage = CryptographicUsageMask;
use ResultReason as R;

/// A backend that keeps no state: a key is made with its dates.
fn lab_with(plugin: FakePlugin) -> Lab {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.keeps.clear();
    Lab::with(plugin.with_capabilities(capabilities), Settings::default())
}

fn lab() -> Lab {
    lab_with(FakePlugin::new())
}

fn mask(mask: Usage) -> Attribute {
    Attribute::CryptographicUsageMask(mask)
}

fn come() -> Attribute {
    Attribute::ActivationDate(COME)
}

fn oaep() -> CryptographicParameters {
    CryptographicParameters {
        mask_generator_hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        ..CryptographicParameters::new()
            .padding_method(PaddingMethod::Oaep)
            .hashing_algorithm(HashingAlgorithm::Sha256)
    }
}

fn with_rsa(public: &str) -> KeyWrappingSpecification {
    let mut how = wrapped_with(public);
    how.wrapping_method = WrappingMethod::Encrypt.into();
    how.encoding_option = Some(EncodingOption::NoEncoding.into());
    how.encryption_key_information = Some(KeyInformation {
        unique_identifier: Identifier::Id(public.to_owned()),
        cryptographic_parameters: Some(oaep()),
    });
    how
}

fn as_kept() -> KeyWrappingSpecification {
    KeyWrappingSpecification {
        wrapping_method: kmipkit::protocol::Enumerated::from_value(AS_KEPT),
        encryption_key_information: None,
        mac_signature_key_information: None,
        attribute_names: Vec::new(),
        encoding_option: None,
    }
}

/// The same key, wrapped, for somebody that knows the key that wraps by this name.
fn under(object: &ManagedObject, name: &str) -> ManagedObject {
    let ManagedObject::SymmetricKey(block) = object else {
        panic!("not a symmetric key");
    };
    let mut block = block.clone();
    let data = block.key_wrapping_data.as_mut().unwrap();
    let information = data.encryption_key_information.as_mut().unwrap();
    information.unique_identifier = Identifier::Id(name.to_owned());
    ManagedObject::SymmetricKey(block)
}

fn trust(lab: &Lab, id: &str) -> Answer<()> {
    lab.change_as(CUSTODIAN, V, id, Change::Set(trusted(true)))
}

fn value(lab: &Lab, id: &str, name: &str) -> Option<Value> {
    let mut said = lab.attributes(V, id).into_iter();
    said.find_map(|one| match one {
        Attribute::Vendor(one) if one.attribute_name == name => one.attribute_value,
        _ => None,
    })
}

#[test]
fn a_key_leaves_in_a_key_block_and_comes_back_with_what_the_block_says() {
    let lab = lab();
    let (kek, key) = (kek(&lab), pin_key(&lab));
    assert_eq!(
        value(&lab, &kek, "TrustedForWrapping"),
        Some(Value::Boolean(true))
    );
    let said = lab.attributes(V, &key);
    for (name, wanted) in [
        ("KeyUsage", "P0"),
        ("ModeOfUse", "B"),
        ("KeyVersionNumber", "00"),
        ("Exportability", "E"),
        ("KeyCheckValueMethod", "CMAC"),
    ] {
        assert!(said.contains(&text(name, wanted)), "{name}: {said:?}");
    }
    let check = value(&lab, &key, "KeyCheckValue");
    assert!(check.is_some());

    for version in VERSIONS {
        let before = lab.audit().len();
        let object = lab
            .wrapped_as("lab", version, &key, wrapped_with(&kek))
            .unwrap();
        let block = object.key_block().unwrap();
        assert_eq!(block.key_format_type, KeyFormatType::Raw);
        assert_eq!(block.cryptographic_length, Some(128));
        let data = block.key_wrapping_data.clone().unwrap();
        assert_eq!(data.wrapping_method, WrappingMethod::Tr31);
        assert_eq!(
            data.encoding_option,
            Some(EncodingOption::NoEncoding.into())
        );
        let with = data.encryption_key_information.unwrap().unique_identifier;
        assert_eq!(with, Identifier::Id(kek.clone()));
        let bytes = wrapped_bytes(&object);
        let read = kmipkit_plugin::KeyBlock::read(&bytes).unwrap();
        assert_eq!(
            (read.header.usage.as_str(), read.header.mode_of_use),
            ("P0", 'B')
        );

        // Two lines: of the key that wrapped, and of the one that left, which names it.
        let lines: Vec<String> = lab.audit()[before..]
            .iter()
            .map(|line| line.3.clone())
            .collect();
        assert_eq!(
            lines,
            ["success".to_owned(), format!("success: wrapped with {kek}")]
        );

        // An Export gives the same, with the attributes.
        let item = export_wrapped(version, &key, wrapped_with(&kek));
        let exported = lab.one("lab", version, item).unwrap();
        let exported = ExportResponse::decode(&exported, version).unwrap();
        assert!(
            exported
                .object
                .key_block()
                .unwrap()
                .key_wrapping_data
                .is_some()
        );
        assert!(exported.attributes.contains(&text("KeyUsage", "P0")));

        // And it comes back, by the two operations.
        let registered = lab.register(version, &object, vec![pin_uses()]).unwrap();
        let import = format!("imported in {version}");
        let item = import_wrapped(version, &import, &object, vec![pin_uses()]);
        lab.one("lab", version, item).unwrap();
        for id in [&registered, &import] {
            let said = lab.attributes(V, id);
            for wanted in [
                text("KeyUsage", "P0"),
                text("ModeOfUse", "B"),
                Attribute::CryptographicLength(128),
                Attribute::Sensitive(true),
                Attribute::AlwaysSensitive(true),
                Attribute::Extractable(true),
                Attribute::Link(Link::new(LinkType::WrappingKeyLink, kek.as_str())),
            ] {
                assert!(said.contains(&wanted), "{wanted:?}: {said:?}");
            }
            assert_eq!(value(&lab, id, "KeyCheckValue"), check);
            assert_eq!(value(&lab, id, "TrustedForWrapping"), None);
            // It came wrapped: it never leaves in another way.
            assert_eq!(lab.get(version, id, None).map(drop), Err(R::Sensitive));
            assert!(lab.wrapped(id, wrapped_with(&kek)).is_ok());
        }
    }
    let fresh = lab.attributes(V, &key).contains(&Attribute::Fresh(false));
    assert!(fresh, "it was served");
    lab.settled();
}

/// The usage of the key block decides, and the mask only takes away.
#[test]
fn a_key_does_what_its_key_block_says_and_nothing_else() {
    let lab = lab();
    let key = pin_key(&lab);
    let no = Err(R::IncompatibleCryptographicUsageMask);
    let encrypt = |id: &str| lab.one("lab", V, asks::encrypt(id, V)).map(drop);
    assert_eq!(encrypt(&key), no);
    let both = Usage::ENCRYPT | Usage::DECRYPT;
    let of = |usage: &str, mask, more: Vec<Attribute>| {
        made_with(
            &lab,
            256,
            mask,
            [vec![text("KeyUsage", usage)], more].concat(),
        )
    };
    let data = of("D0", both, vec![]).unwrap();
    assert_eq!(encrypt(&data), Ok(()));
    // What cannot be true together, and what nobody may say.
    let wrong = R::InvalidAttributeValue;
    for (usage, mask, more, reason) in [
        ("D0", wraps(), vec![], wrong),
        ("K0", both, vec![], wrong),
        ("D0", both, vec![text("ModeOfUse", "E")], wrong),
        ("D0", both, vec![role(KeyRoleType::Zpk)], wrong),
        ("PIN", both, vec![], wrong),
        (
            "D0",
            both,
            vec![text("KeyUsage", "D0")],
            R::AttributeSingleValued,
        ),
        (
            "D0",
            both,
            vec![text("Something", "else")],
            R::AttributeReadOnly,
        ),
        ("D0", both, vec![trusted(true)], R::AttributeReadOnly),
        (
            "D0",
            both,
            vec![text("KeyCheckValueMethod", "CMAC")],
            R::AttributeReadOnly,
        ),
    ] {
        assert_eq!(of(usage, mask, more), Err(reason), "{usage} {mask:?}");
    }
    let lone = made_with(&lab, 256, both, vec![text("ModeOfUse", "B")]);
    assert_eq!(lone, Err(R::InvalidField));

    // Nobody changes it afterwards, and a role is held to it.
    let agrees = of("P0", both, vec![role(KeyRoleType::Zpk)]).unwrap();
    let usage = text("KeyUsage", "D0");
    for (change, reason) in [
        (Change::Set(usage.clone()), R::ReadOnlyAttribute),
        (Change::Modify(None, usage.clone()), R::AttributeReadOnly),
        (Change::Add(usage), R::ReadOnlyAttribute),
        (
            Change::Delete(Some(text("KeyUsage", "P0")), None),
            R::AttributeReadOnly,
        ),
        (Change::Add(role(KeyRoleType::Dek)), wrong),
    ] {
        assert_eq!(lab.change(&agrees, change), Err(reason));
    }
    // A search finds them by it, and the key that replaces one has it.
    let found = lab.locate(V, vec![text("KeyUsage", "D0")]);
    assert_eq!(found, [data]);
    let new = lab.re_key("lab", V, &of_key(&key)).unwrap();
    assert_eq!(value(&lab, &new, "KeyUsage"), value(&lab, &key, "KeyUsage"));
    assert_ne!(
        value(&lab, &new, "KeyCheckValue"),
        value(&lab, &key, "KeyCheckValue")
    );
    // One that is never exported does not leave.
    let stays = of("D0", both, vec![text("Exportability", "N")]).unwrap();
    assert!(
        lab.attributes(V, &stays)
            .contains(&Attribute::Extractable(false))
    );
    let kek = kek(&lab);
    let refused = lab.wrapped(&stays, wrapped_with(&kek)).map(drop);
    assert_eq!(refused, Err(R::NotExtractable));
    lab.settled();
}

/// What the backend says that a key is for.
fn in_the_backend(lab: &Lab, id: &str) -> Option<KeyBlockHeader> {
    let object = lab.stored(id);
    let context = Context::new(RequestId([1; 16]), Instant::now() + Duration::from_secs(5));
    let key = object.key.as_ref().unwrap();
    let facts = lab.truth.describe_key(&context, object.label(), key);
    facts.unwrap().header
}

fn role(role: KeyRoleType) -> Attribute {
    Attribute::CryptographicParameters(CryptographicParameters {
        key_role_type: Some(role.into()),
        ..CryptographicParameters::default()
    })
}

/// Most usages have no role in KMIP: the attribute alone makes such a key, and the backend
/// is told of it. So do the two together, and the role alone where there is one.
#[test]
fn a_key_of_any_usage_is_made_and_its_backend_is_told() {
    let lab = lab();
    let both = Usage::ENCRYPT | Usage::DECRYPT;
    let macs = Usage::MAC_GENERATE | Usage::MAC_VERIFY;
    let make = |version, bits, more: Vec<Attribute>| {
        let attributes = [key_attributes()[..2].to_vec(), vec![mask(bits)], more].concat();
        let made = lab.one("lab", version, create_with(version, attributes))?;
        let made = CreateResponse::decode(&made, version).unwrap();
        match made.unique_identifier {
            Identifier::Id(id) => Ok(id),
            other => panic!("not an identifier: {other:?}"),
        }
    };
    let derive = Usage::DERIVE_KEY;
    for (usage, bits, mode, of) in [
        ("B0", derive, 'X', Some(KeyRoleType::Bdk)),
        ("B1", derive, 'X', Some(KeyRoleType::Dukpt)),
        ("B2", derive, 'X', None),
        ("C0", macs, 'C', Some(KeyRoleType::Cvk)),
        ("D0", both, 'B', Some(KeyRoleType::Dek)),
        ("D2", Usage::default(), 'N', None),
        ("D3", both, 'B', None),
        ("E0", derive, 'X', Some(KeyRoleType::Mkac)),
        ("E6", derive, 'X', Some(KeyRoleType::Mkoth)),
        ("I0", Usage::default(), 'N', Some(KeyRoleType::Iv)),
        ("K0", wraps(), 'B', Some(KeyRoleType::Kek)),
        ("K1", wraps(), 'B', Some(KeyRoleType::Trkbk)),
        ("M3", macs, 'C', Some(KeyRoleType::Mac97973)),
        ("M6", macs, 'C', None),
        ("P0", both, 'B', Some(KeyRoleType::Zpk)),
        ("P1", Usage::ENCRYPT, 'E', None),
        ("V1", macs, 'C', Some(KeyRoleType::Pvkibm)),
        ("V2", macs, 'C', Some(KeyRoleType::Pvkpvv)),
        ("V3", macs, 'C', None),
        ("11", derive, 'X', None),
        ("14", derive, 'X', None),
        ("15", Usage::default(), 'N', None),
    ] {
        let mut wanted = KeyBlockHeader::new(usage, mode);
        for version in VERSIONS {
            let alone = make(version, bits, vec![text("KeyUsage", usage)]).unwrap();
            assert_eq!(
                in_the_backend(&lab, &alone).as_ref(),
                Some(&wanted),
                "{usage}"
            );
            assert_eq!(
                value(&lab, &alone, "KeyUsage"),
                Some(Value::TextString(usage.into()))
            );
            if let Some(of) = of.map(role) {
                let by_role = make(version, bits, vec![of.clone()]).unwrap();
                assert_eq!(
                    in_the_backend(&lab, &by_role).as_ref(),
                    Some(&wanted),
                    "{usage}"
                );
                assert!(make(version, bits, vec![of, text("KeyUsage", usage)]).is_ok());
            }
        }
        // With all that a header says.
        (wanted.version_number, wanted.exportability) = ("12".to_owned(), 'S');
        let all = vec![
            text("KeyUsage", usage),
            text("ModeOfUse", &mode.to_string()),
            text("KeyVersionNumber", "12"),
            text("Exportability", "S"),
        ];
        let id = make(V, bits, all.clone()).unwrap();
        assert_eq!(in_the_backend(&lab, &id), Some(wanted.clone()));
        // Brought in the clear, by the two operations.
        let brought = [vec![mask(bits)], all].concat();
        let registered = lab.register(V, &aes(5), brought.clone()).unwrap();
        let imported = format!("imported {usage}");
        lab.import(V, &importing(&imported, &aes(5), brought, None))
            .unwrap();
        for id in [&registered, &imported] {
            assert_eq!(in_the_backend(&lab, id), Some(wanted.clone()));
        }
    }
    // What contradicts itself is refused, by each of them.
    let wrong = Err(R::InvalidAttributeValue);
    let two = vec![text("KeyUsage", "P0"), role(KeyRoleType::Cvk)];
    assert_eq!(make(V, both, two.clone()), wrong);
    assert_eq!(make(V, both, vec![role(KeyRoleType::Cvk)]), wrong);
    let two = [vec![mask(both)], two].concat();
    assert_eq!(lab.register(V, &aes(5), two.clone()), wrong);
    let import = importing("two", &aes(5), two, None);
    assert_eq!(lab.import(V, &import), Err(R::InvalidAttributeValue));

    // The key that replaces one has what it had, and what the request says instead.
    let old = make(V, both, vec![text("KeyUsage", "P0")]).unwrap();
    let mut request = of_key(&old);
    request.attributes = Some(vec![role(KeyRoleType::Cvk)]);
    // Its table of errors has no other reason for it.
    assert_eq!(lab.re_key("lab", V, &request), Err(R::InvalidField));
    let version = text("KeyVersionNumber", "01");
    request.attributes = Some(vec![text("KeyUsage", "D0"), version]);
    let new = lab.re_key("lab", V, &request).unwrap();
    let new = in_the_backend(&lab, &new).unwrap();
    assert_eq!(
        (new.usage.as_str(), new.version_number.as_str()),
        ("D0", "01")
    );
    lab.settled();
}

/// Of a pair, the usage is one and each key has its own mode of use.
#[test]
fn a_pair_has_a_usage_and_each_key_its_half() {
    let lab = lab();
    let usage = || text("KeyUsage", "S0");
    let mode = |mode: &str| text("ModeOfUse", mode);
    let has = |id: &str| (value(&lab, id, "KeyUsage"), value(&lab, id, "ModeOfUse"));
    let is = |usage: &str, mode: &str| {
        let text = |text: &str| Some(Value::TextString(text.to_owned()));
        (text(usage), text(mode))
    };
    // Said of either half, or of both.
    for (private, public) in [
        (vec![usage()], vec![]),
        (vec![], vec![usage()]),
        (vec![usage(), mode("S")], vec![usage(), mode("V")]),
    ] {
        let come = |more: Vec<Attribute>| [vec![come()], more].concat();
        let (private, public) = pair_of(&lab, "lab", come(private), come(public)).unwrap();
        assert_eq!(
            (has(&private), has(&public)),
            (is("S0", "S"), is("S0", "V"))
        );
        assert_eq!(
            in_the_backend(&lab, &private),
            Some(KeyBlockHeader::new("S0", 'S'))
        );
        assert_eq!(lab.one("lab", V, asks::sign(&private, V)).map(drop), Ok(()));
        // And so does the one that replaces it.
        let request = of_pair(&private);
        let (private, public) = lab.re_key_pair(V, &request).unwrap();
        assert_eq!(
            (has(&private), has(&public)),
            (is("S0", "S"), is("S0", "V"))
        );
    }
    let wrong = Err(R::InvalidAttributeValue);
    for (private, public) in [
        (vec![usage()], vec![text("KeyUsage", "D1")]),
        (vec![text("KeyUsage", "D1")], vec![]),
        (vec![usage(), mode("V")], vec![]),
    ] {
        assert_eq!(pair_of(&lab, "lab", private, public), wrong);
    }
    // One that is brought.
    let uses = |more: Vec<Attribute>| [vec![text("KeyUsage", "K2")], more].concat();
    let private = kem_private(&lab, uses(vec![]));
    let public = kem_public(&lab, uses(vec![]));
    assert_eq!(
        (has(&private), has(&public)),
        (is("K2", "D"), is("K2", "E"))
    );
    // It wraps for a private key that is in another place, and never was here.
    lab.settled();
    let lab = self::lab();
    let public = kem_public(&lab, uses(vec![]));
    trust(&lab, &public).unwrap();
    let key = made_with(&lab, 256, Usage::ENCRYPT, vec![]).unwrap();
    assert!(lab.wrapped(&key, with_rsa(&public)).is_ok());
    let signs = kem_public(&lab, vec![usage(), mask(Usage::VERIFY)]);
    assert_eq!(trust(&lab, &signs), Err(R::InvalidAttributeValue));
    lab.settled();
}

/// Whoever could wrap with a key of their own would take out every key they may *Get*.
#[test]
fn a_key_leaves_only_under_one_that_somebody_else_trusts() {
    let lab = lab();
    let (key, plain) = (
        pin_key(&lab),
        made_with(&lab, 256, Usage::ENCRYPT, vec![]).unwrap(),
    );
    let no = Err(R::PermissionDenied);
    let public = kem_public(&lab, vec![]);
    let brought = lab
        .register(V, &aes(3), vec![mask(wraps()), come()])
        .unwrap();
    let rsa = || lab.wrapped(&plain, with_rsa(&public)).map(drop);
    let block = |kek: &str| lab.wrapped(&key, wrapped_with(kek)).map(drop);
    assert_eq!((rsa(), block(&brought)), (no, no));
    // Its owner does not say it, nor who has no permission.
    for id in [&public, &brought] {
        for change in [Change::Set(trusted(true)), Change::Add(trusted(true))] {
            assert_eq!(lab.change(id, change), no);
        }
        let of_another = lab.change_as("other", V, id, Change::Set(trusted(true)));
        assert_eq!(of_another, Err(R::ObjectNotFound));
        assert_eq!(trust(&lab, id), Ok(()));
    }
    assert_eq!((rsa(), block(&brought)), (Ok(()), Ok(())));
    // Who has it sees what the key is, and nothing that tells of its secret; and does
    // nothing else to it.
    let said = lab.attributes_as(CUSTODIAN, V, &brought, &[]).unwrap();
    assert!(said.contains(&Attribute::CryptographicLength(256)));
    assert!(!said.iter().any(|one| matches!(one, Attribute::Digest(_))));
    let said = lab.attributes_as(CUSTODIAN, V, &public, &[]).unwrap();
    assert!(said.iter().any(|one| matches!(one, Attribute::Digest(_))));
    let not_there = Err(R::ObjectNotFound);
    let comment = Attribute::Comment("mine".to_owned());
    let changed = lab.change_as(CUSTODIAN, V, &brought, Change::Set(comment));
    assert_eq!(changed, not_there);
    for item in [
        get_item(V, Some(&public), None),
        get_wrapped(V, &key, wrapped_with(&brought)),
        destroy_item(V, Some(&brought)),
    ] {
        assert_eq!(lab.one(CUSTODIAN, V, item).map(drop), not_there);
    }
    // It is taken away by the same.
    let no_more = Change::Delete(Some(trusted(true)), None);
    assert_eq!(lab.change(&brought, no_more), no);
    let no_more = Change::Set(trusted(false));
    assert_eq!(lab.change_as(CUSTODIAN, V, &brought, no_more), Ok(()));
    assert_eq!(block(&brought), no);

    // What is not trusted by whoever says it: a key that does something else, one that
    // does not wrap, one whose other half is here, and what is no such key.
    lab.settled();
    let lab = self::lab();
    let (key, plain) = (
        pin_key(&lab),
        made_with(&lab, 256, Usage::ENCRYPT, vec![]).unwrap(),
    );
    let block = |kek: &str| lab.wrapped(&key, wrapped_with(kek)).map(drop);
    let both = Usage::ENCRYPT | Usage::DECRYPT;
    let more = made_with(&lab, 256, wraps() | both, vec![]).unwrap();
    let uses = |bits| vec![mask(bits), come()];
    let private = kem_private(&lab, vec![]);
    let half = Link::new(LinkType::PrivateKeyLink, private.as_str());
    let pair = kem_public(&lab, vec![Attribute::Link(half)]);
    for id in [&more, &plain, &pair] {
        assert_eq!(trust(&lab, id), Err(R::InvalidAttributeValue));
    }
    assert_eq!(trust(&lab, &private), not_there);
    let used = lab.wrapped(&key, wrapped_with(&more)).map(drop);
    assert_eq!(used, Err(R::IncompatibleCryptographicUsageMask));

    // Of those this server makes, one that may leave in the clear is not trusted, and
    // neither is one that came wrapped: whoever brought it may have it.
    let clear = made_with(&lab, 256, wraps(), vec![]).unwrap();
    assert_eq!(block(&clear), no);
    let k0 = lab
        .register(V, &aes(9), vec![mask(wraps()), text("KeyUsage", "K0")])
        .unwrap();
    let kek = kek(&lab);
    let washed = lab.wrapped(&k0, wrapped_with(&kek)).unwrap();
    let washed = lab.register(V, &washed, uses(wraps())).unwrap();
    assert_eq!(block(&washed), no);
    lab.settled();
}

#[test]
fn each_refusal_of_a_key_that_leaves_has_its_reason() {
    let lab = lab();
    let (good, key) = (kek(&lab), pin_key(&lab));
    let sensitive = || vec![Attribute::Sensitive(true)];
    let refused = |id: &str, how| lab.wrapped(id, how).map(drop).unwrap_err();
    let with = |kek: &str| refused(&key, wrapped_with(kek));

    let destroyed = made_with(&lab, 256, wraps(), sensitive()).unwrap();
    lab.revoke(
        V,
        &destroyed,
        Some(RevocationReasonCode::CessationOfOperation),
        None,
    )
    .unwrap();
    assert_eq!(with(&destroyed), R::PermissionDenied, "it is Deactivated");
    lab.destroy(&destroyed).unwrap();
    assert_eq!(with(&destroyed), R::WrappingObjectDestroyed);
    assert_eq!(with("no such key"), R::WrappingObjectNotFound);
    // Of another client, and of another tenant: as one that is not there.
    let made = [mask(wraps()), Attribute::Sensitive(true), come()];
    let made = [key_attributes()[..2].to_vec(), made.to_vec()].concat();
    for client in ["other", NEIGHBOUR] {
        let theirs = lab.one(client, V, create_with(V, made.clone())).unwrap();
        let theirs = CreateResponse::decode(&theirs, V).unwrap();
        let Identifier::Id(theirs) = theirs.unique_identifier else {
            panic!("not an identifier");
        };
        assert_eq!(with(&theirs), R::WrappingObjectNotFound);
    }
    let item = create_with(V, made[..4].to_vec());
    let early = lab.one("lab", V, item).unwrap();
    let Identifier::Id(early) = CreateResponse::decode(&early, V).unwrap().unique_identifier else {
        panic!("not an identifier");
    };
    assert_eq!(with(&early), R::PermissionDenied, "it is Pre-Active");
    let unwraps = made_with(&lab, 256, Usage::UNWRAP_KEY, sensitive()).unwrap();
    assert_eq!(with(&unwraps), R::IncompatibleCryptographicUsageMask);
    assert_eq!(with(&kem_public(&lab, vec![])), R::InvalidObjectType);

    // What is asked.
    let ask = |change: fn(&mut KeyWrappingSpecification)| {
        let mut how = wrapped_with(&good);
        change(&mut how);
        refused(&key, how)
    };
    let ttlv = |how: &mut KeyWrappingSpecification| {
        how.encoding_option = Some(EncodingOption::TtlvEncoding.into());
    };
    assert_eq!(ask(ttlv), R::EncodingOptionError);
    let names = |how: &mut KeyWrappingSpecification| {
        how.attribute_names = vec!["Name".to_owned()];
    };
    assert_eq!(ask(names), R::EncodingOptionError);
    let nothing = |how: &mut KeyWrappingSpecification| how.encryption_key_information = None;
    assert_eq!(ask(nothing), R::InvalidField);
    let mac = |how: &mut KeyWrappingSpecification| {
        how.mac_signature_key_information
            .clone_from(&how.encryption_key_information);
    };
    assert_eq!(ask(mac), R::FeatureNotSupported);
    let signs = |how: &mut KeyWrappingSpecification| {
        how.wrapping_method = WrappingMethod::MacSign.into();
    };
    assert_eq!(ask(signs), R::FeatureNotSupported);
    let parameters = |how: &mut KeyWrappingSpecification| {
        let information = how.encryption_key_information.as_mut().unwrap();
        information.cryptographic_parameters =
            Some(CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Cbc));
    };
    assert_eq!(ask(parameters), R::BadCryptographicParameters);
    let format = GetRequest {
        unique_identifier: Some(Identifier::Id(key.clone())),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey.into()),
        key_wrapping_specification: Some(wrapped_with(&good)),
        ..GetRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Get, format.encode(V).unwrap());
    let format = lab.one("lab", V, item).map(drop);
    assert_eq!(format, Err(R::KeyFormatTypeNotSupported));

    // What is wrapped.
    let bare = made_with(&lab, 256, Usage::ENCRYPT, vec![]).unwrap();
    assert_eq!(refused(&bare, wrapped_with(&good)), R::FeatureNotSupported);
    let stays = vec![text("KeyUsage", "D0"), Attribute::Extractable(false)];
    let stays = made_with(&lab, 256, Usage::ENCRYPT, stays).unwrap();
    assert_eq!(refused(&stays, wrapped_with(&good)), R::NotExtractable);
    let (private, public) = pair_of(&lab, "lab", vec![], vec![]).unwrap();
    for id in [&private, &public] {
        assert_eq!(refused(id, wrapped_with(&good)), R::InvalidObjectType);
    }
    // RSA does not say what a key is for.
    let rsa = kem_public(&lab, vec![]);
    trust(&lab, &rsa).unwrap();
    assert_eq!(refused(&key, with_rsa(&rsa)), R::PermissionDenied);
    let mut silent = with_rsa(&rsa);
    silent.encoding_option = None;
    assert_eq!(refused(&bare, silent), R::EncodingOptionError);
    lab.settled();
}

#[test]
fn each_refusal_of_a_key_that_comes_has_its_reason_and_leaves_nothing() {
    let lab = lab();
    let (good, another, key) = (kek(&lab), kek(&lab), pin_key(&lab));
    let block = lab.wrapped(&key, wrapped_with(&good)).unwrap();
    let keys = lab.keys().len();
    let check = value(&lab, &key, "KeyCheckValue").unwrap();
    let mut check = match &check {
        Value::ByteString(check) => check.clone(),
        _ => panic!("not bytes"),
    };
    let checked = |bytes: &[u8]| ours("KeyCheckValue", Value::ByteString(bytes.to_vec()));
    let short = vec![pin_uses(), checked(&check[..3])];
    let id = lab.register(V, &block, short).unwrap();
    lab.destroy(&id).unwrap();
    check[0] ^= 1;

    let bytes = wrapped_bytes(&block);
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() = if changed.ends_with(b"0") { b'1' } else { b'0' };
    let plain_uses = || vec![pin_uses()];
    let both = |more: Attribute| vec![pin_uses(), more];
    let no_data = {
        let ManagedObject::SymmetricKey(block) = &block else {
            panic!("not a symmetric key");
        };
        let mut block = block.clone();
        block.key_wrapping_data = None;
        ManagedObject::SymmetricKey(block)
    };
    let private = pair_of(&lab, "lab", vec![], vec![]).unwrap().0;
    for (object, attributes, reason) in [
        (under(&block, &another), plain_uses(), R::InvalidField),
        (with_bytes(&block, changed), plain_uses(), R::InvalidField),
        (
            with_bytes(&block, vec![1; 40]),
            plain_uses(),
            R::InvalidField,
        ),
        (under(&block, "no such key"), plain_uses(), R::InvalidField),
        (under(&block, &private), plain_uses(), R::PermissionDenied),
        (under(&block, &key), plain_uses(), R::PermissionDenied),
        (no_data, plain_uses(), R::InvalidField),
        (block.clone(), vec![], R::InvalidField),
        (block.clone(), vec![mask(wraps())], R::InvalidAttributeValue),
        (
            block.clone(),
            both(text("KeyUsage", "D0")),
            R::InvalidAttributeValue,
        ),
        (
            block.clone(),
            both(checked(&check)),
            R::InvalidAttributeValue,
        ),
        (
            block.clone(),
            both(Attribute::Sensitive(false)),
            R::InvalidAttributeValue,
        ),
        (
            block.clone(),
            both(Attribute::CryptographicLength(256)),
            R::InvalidAttributeValue,
        ),
    ] {
        let refused = lab.register(V, &object, attributes.clone());
        assert_eq!(refused, Err(reason), "{attributes:?}");
    }
    // An Import says that it is to be unwrapped.
    let as_it_is = importing("as it is", &block, plain_uses(), None);
    assert_eq!(lab.import(V, &as_it_is), Err(R::FeatureNotSupported));
    // Of another client: the key that unwraps is not there.
    let item = import_wrapped(V, "theirs", &block, plain_uses());
    assert_eq!(lab.one("other", V, item).map(drop), Err(R::InvalidField));
    assert_eq!(lab.keys().len(), keys + 1, "the pair");
    lab.settled();
}

#[test]
fn as_the_backend_keeps_it_a_key_has_a_permission_of_its_own() {
    let lab = lab();
    // Also one that never leaves otherwise.
    let stays = vec![text("KeyUsage", "P0"), Attribute::Extractable(false)];
    let key = made_with(&lab, 256, Usage::ENCRYPT, stays).unwrap();
    for version in VERSIONS {
        let object = lab.wrapped_as("lab", version, &key, as_kept()).unwrap();
        let data = object.key_block().unwrap().key_wrapping_data.clone();
        let data = data.unwrap();
        assert_eq!(data.wrapping_method.value(), AS_KEPT);
        assert_eq!(data.encryption_key_information, None);
        let last = lab.audit().pop().unwrap().3;
        assert_eq!(last, "success: as the backend keeps it");
        let back = lab.register(version, &object, vec![mask(Usage::ENCRYPT)]);
        let back = back.unwrap();
        assert_eq!(
            value(&lab, &back, "KeyUsage"),
            value(&lab, &key, "KeyUsage")
        );
        assert_eq!(lab.get(V, &back, None).map(drop), Err(R::Sensitive));
        let other = vec![mask(Usage::ENCRYPT), text("KeyUsage", "D0")];
        let refused = lab.register(version, &object, other);
        assert_eq!(refused, Err(R::InvalidAttributeValue));

        let theirs = lab.create_as("other", version).unwrap();
        let refused = lab.wrapped_as("other", version, &theirs, as_kept());
        assert_eq!(refused.map(drop), Err(R::PermissionDenied));
        let item = import_wrapped(version, "theirs", &object, vec![mask(Usage::ENCRYPT)]);
        let refused = lab.one("other", version, item).map(drop);
        assert_eq!(refused, Err(R::PermissionDenied));
    }
    lab.settled();
}

#[test]
fn rsa_takes_a_key_to_another_place() {
    // The private key is somewhere else: another tenant is that.
    let lab = lab().moved();
    let key = made_with(&lab, 256, Usage::ENCRYPT, vec![]).unwrap();
    let public = kem_public(&lab, vec![]);
    let private = kem_private_of(&lab, NEIGHBOUR, vec![]);
    let theirs = |version, object: &ManagedObject, attributes| {
        let item = asks::register(version, object.clone(), attributes);
        let made = lab.one(NEIGHBOUR, version, item)?;
        match RegisterResponse::decode(&made, version)
            .unwrap()
            .unique_identifier
        {
            Identifier::Id(id) => Ok(id),
            other => panic!("not an identifier: {other:?}"),
        }
    };
    trust(&lab, &public).unwrap();
    for version in VERSIONS {
        let object = lab
            .wrapped_as("lab", version, &key, with_rsa(&public))
            .unwrap();
        assert_eq!(wrapped_bytes(&object).len(), 256);
        let object = under(&object, &private);
        let attributes = vec![mask(Usage::ENCRYPT)];
        let back = theirs(version, &object, attributes.clone()).unwrap();
        let said = lab.attributes_as(NEIGHBOUR, V, &back, &[]).unwrap();
        assert!(said.contains(&Attribute::Sensitive(true)));
        // The bytes say nothing of what they are.
        let ManagedObject::SymmetricKey(block) = object else {
            panic!("not a symmetric key");
        };
        let silent = KeyBlock {
            cryptographic_length: None,
            ..block
        };
        let silent = theirs(version, &ManagedObject::SymmetricKey(silent), attributes);
        assert_eq!(silent, Err(R::InvalidField));
    }
    // One of 1024 bits protects nothing, whoever trusts it.
    let short = openssl::rsa::Rsa::generate(1024).unwrap();
    let short = KeyBlock::new(KeyFormatType::X509, short.public_key_to_der().unwrap())
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .cryptographic_length(1024);
    let short = ManagedObject::PublicKey(short);
    let short = lab.register(V, &short, vec![mask(Usage::WRAP_KEY), come()]);
    let short = short.unwrap();
    trust(&lab, &short).unwrap();
    let refused = lab.wrapped(&key, with_rsa(&short)).map(drop);
    assert_eq!(refused, Err(R::UnsupportedCryptographicParameters));
    // Those of the key are the ones there are.
    let other = CryptographicParameters::new()
        .padding_method(PaddingMethod::Oaep)
        .hashing_algorithm(HashingAlgorithm::Sha512);
    let of_the_key = vec![Attribute::CryptographicParameters(other)];
    let strict = kem_public(&lab, of_the_key);
    trust(&lab, &strict).unwrap();
    let refused = lab.wrapped(&key, with_rsa(&strict)).map(drop);
    assert_eq!(refused, Err(R::BadCryptographicParameters));
    lab.settled();
}

#[test]
fn what_a_key_wraps_is_taken_from_its_usage_limits() {
    let lab = lab();
    let more = vec![
        Attribute::Sensitive(true),
        limits(1, UsageLimitsUnit::Object),
    ];
    let (once, key) = (made_with(&lab, 256, wraps(), more).unwrap(), pin_key(&lab));
    let object = lab.wrapped(&key, wrapped_with(&once)).unwrap();
    let again = lab.wrapped(&key, wrapped_with(&once)).map(drop);
    assert_eq!(again, Err(R::PermissionDenied));
    // To unwrap is to process, and takes nothing.
    assert!(lab.register(V, &object, vec![pin_uses()]).is_ok());

    // With a key that is not Active, whoever has the permission still unwraps.
    lab.revoke(
        V,
        &once,
        Some(RevocationReasonCode::CessationOfOperation),
        None,
    )
    .unwrap();
    let refused = lab.register(V, &object, vec![pin_uses()]);
    assert_eq!(refused, Err(R::PermissionDenied));
    lab.settled();
}

/// A backend that says one thing and writes another is not believed.
#[test]
fn a_key_block_that_says_more_than_the_key_has_is_not_given() {
    for fault in [Fault::AnotherHeaderInBlock, Fault::HidesWhatTheBlockSays] {
        let lab = lab_with(FakePlugin::new().with_fault(fault));
        let (kek, key) = (kek(&lab), pin_key(&lab));
        let refused = lab.wrapped(&key, wrapped_with(&kek)).map(drop);
        assert_eq!(refused, Err(R::GeneralFailure), "{fault:?}");
    }
    let mut lab = lab_with(FakePlugin::new().with_fault(Fault::HidesItsHeader));
    let uses = Usage::ENCRYPT | Usage::DECRYPT;
    let made = made_with(&lab, 128, uses, vec![text("KeyUsage", "P0")]);
    assert_eq!(made, Err(R::GeneralFailure));
    assert_eq!(lab.keys(), Vec::<Option<String>>::new());
    lab.restart();
    lab.settled();
}

/// A plugin of an older contract, or a backend with none of this.
#[test]
fn a_backend_that_wraps_nothing_says_so() {
    let lab = Lab::declaring(|capabilities| {
        capabilities.keeps.clear();
        capabilities.wraps.clear();
        capabilities.unwraps.clear();
        capabilities.headers = false;
    });
    let kek = kek(&lab);
    let key = lab.create().unwrap();
    let no = R::FeatureNotSupported;
    assert_eq!(lab.wrapped(&key, wrapped_with(&kek)).map(drop), Err(no));
    assert_eq!(lab.wrapped(&key, as_kept()).map(drop), Err(no));
    let made = made_with(&lab, 256, Usage::ENCRYPT, vec![text("KeyUsage", "D0")]);
    assert_eq!(made, Err(no));
    lab.settled();
}

/// Whoever has the permission takes a key as its backend keeps it, and could bring it back as
/// another that says what they like.
#[test]
fn a_key_that_was_not_to_leave_does_not_because_it_went_round() {
    let lab = lab();
    let kek = kek(&lab);
    let public = kem_public(&lab, vec![]);
    trust(&lab, &public).unwrap();
    let uses = || mask(Usage::ENCRYPT);
    let extractable = |is| Attribute::Extractable(is);
    let has = |id: &str, is| lab.attributes(V, id).contains(&extractable(is));
    // With a key block, which says that it stays, and with none.
    for own in [vec![text("KeyUsage", "D0")], vec![]] {
        let stays = [own.clone(), vec![extractable(false)]].concat();
        let key = made_with(&lab, 256, Usage::ENCRYPT, stays).unwrap();
        let kept = lab.wrapped(&key, as_kept()).unwrap();
        for version in VERSIONS {
            let asks = vec![uses(), extractable(true)];
            let refused = lab.register(version, &kept, asks.clone());
            assert_eq!(refused, Err(R::InvalidAttributeValue));
            let item = import_wrapped(version, "it came back", &kept, asks);
            let refused = lab.one("lab", version, item).map(drop);
            assert_eq!(refused, Err(R::InvalidAttributeValue));
            // If the request says nothing, it is what it was.
            let back = lab.register(version, &kept, vec![uses(), come()]).unwrap();
            assert!(has(&back, false));
            for how in [wrapped_with(&kek), with_rsa(&public)] {
                let refused = lab.wrapped(&back, how).map(drop);
                assert_eq!(refused, Err(R::NotExtractable));
            }
        }
    }
    // One whose block says that it is exported is as it was too, and may be made to stay.
    let leaves = made_with(&lab, 256, Usage::ENCRYPT, vec![text("KeyUsage", "D0")]).unwrap();
    let kept = lab.wrapped(&leaves, as_kept()).unwrap();
    let back = lab.register(V, &kept, vec![uses(), come()]).unwrap();
    assert!(has(&back, true));
    assert!(lab.wrapped(&back, wrapped_with(&kek)).is_ok());
    let back = lab.register(V, &kept, vec![uses(), extractable(false)]);
    assert!(has(&back.unwrap(), false));
    // Both at once cannot be.
    let both = vec![
        text("KeyUsage", "D0"),
        text("Exportability", "E"),
        extractable(false),
    ];
    let refused = made_with(&lab, 256, Usage::ENCRYPT, both);
    assert_eq!(refused, Err(R::InvalidAttributeValue));
    lab.settled();

    // The server does not take the word of a backend that frees it.
    let lab = lab_with(FakePlugin::new().with_fault(Fault::FreesWhatIsKept));
    let stays = vec![text("KeyUsage", "D0"), extractable(false)];
    let key = made_with(&lab, 256, Usage::ENCRYPT, stays).unwrap();
    let kept = lab.wrapped(&key, as_kept()).unwrap();
    let back = lab.register(V, &kept, vec![uses()]).unwrap();
    let said = lab.attributes(V, &back);
    assert!(said.contains(&extractable(false)));
}

/// The block that a backend adds to a header is of the object, and one that says less than
/// was asked is no such key.
#[test]
fn a_backend_may_add_to_a_header_and_take_nothing_out() {
    let lab = lab();
    let macs = Usage::MAC_GENERATE | Usage::MAC_VERIFY;
    let hmac = vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::HmacSha256.into()),
        Attribute::CryptographicLength(256),
        mask(macs),
        text("KeyUsage", "M7"),
    ];
    for version in VERSIONS {
        let made = lab.one("lab", version, create_with(version, hmac.clone()));
        let made = CreateResponse::decode(&made.unwrap(), version).unwrap();
        let Identifier::Id(id) = made.unique_identifier else {
            panic!("not an identifier");
        };
        let is = |name: &str| value(&lab, &id, name);
        let text = |text: &str| Some(Value::TextString(text.to_owned()));
        assert_eq!(is("OptionalBlocks"), text("HM0621"));
        assert_eq!(is("KeyCheckValueMethod"), text("HMAC"));
        assert!(
            matches!(is("KeyCheckValue"), Some(Value::ByteString(ref value)) if value.len() == 2)
        );
        // The one that replaces it is asked for with it, and has it once.
        let new = lab.re_key("lab", version, &of_key(&id)).unwrap();
        assert_eq!(value(&lab, &new, "OptionalBlocks"), text("HM0621"));
    }
    lab.settled();
    let both = Usage::ENCRYPT | Usage::DECRYPT;
    let asks = vec![text("KeyUsage", "D0"), text("OptionalBlocks", "LB0612")];
    let made = made_with(&lab, 256, both, asks.clone()).unwrap();
    assert!(lab.attributes(V, &made).contains(&asks[1]));
    for (fault, asks) in [
        (Fault::LosesAnOptionalBlock, asks),
        (
            Fault::ExportsMoreThanAsked,
            vec![text("KeyUsage", "D0"), text("Exportability", "E")],
        ),
    ] {
        let lab = lab_with(FakePlugin::new().with_fault(fault));
        let made = made_with(&lab, 256, both, asks);
        assert_eq!(made, Err(R::GeneralFailure), "{fault:?}");
    }
}
