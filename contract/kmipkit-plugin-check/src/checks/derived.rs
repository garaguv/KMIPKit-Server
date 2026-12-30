//! Check 22: a key that is derived is the right one, stays in the backend, and is not made
//! where it would be weaker than it says. It came with contract 0.5.

use crate::derived;
use kmipkit_plugin::{KeyBlockHeader, PseudorandomFunction};

use super::brought::{BY_WHAT_THEY_DO, How, Known};
use super::wrapped::{Kept, checked_by};
use super::*;

/// How one method is tried: with which base, and what for.
struct Try {
    method: DeriveMethod,
    parameters: CryptographicParameters,
    /// The bases it is tried with, the first one that the backend takes.
    bases: Vec<KeySpec>,
    /// The usage of the key block of the base and of the new key, if it has one.
    usages: Option<(&'static str, &'static str)>,
    data: Vec<u8>,
    iv: Option<Vec<u8>>,
    salt: Option<Vec<u8>>,
    iterations: u32,
    public_key: Option<Vec<u8>>,
}

pub(super) fn symmetric(algorithm: CryptographicAlgorithm, bits: u32) -> KeySpec {
    KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits)
}

fn secret(bits: u32) -> KeySpec {
    KeySpec::new(KeyClass::SecretData, None, bits)
}

const TDES: CryptographicAlgorithm = CryptographicAlgorithm::TripleDes;

/// The bytes of a key like this, with the parity of DES.
fn known_bytes(spec: &KeySpec) -> Vec<u8> {
    match spec.algorithm == Some(TDES.into()) {
        true => pattern(spec.length_bits / 56 * 8)
            .into_iter()
            .map(|byte| byte ^ u8::from(byte.count_ones().is_multiple_of(2)))
            .collect(),
        false => pattern(spec.length_bits / 8),
    }
}

/// `None`: a method the checker does not know.
fn try_of(method: DeriveMethod) -> Result<Option<Try>, Stop> {
    let aes = |bits| symmetric(CryptographicAlgorithm::Aes, bits);
    let hash = CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256);
    let mut one = Try {
        method,
        parameters: hash,
        bases: vec![
            aes(256),
            symmetric(CryptographicAlgorithm::HmacSha256, 256),
            secret(256),
        ],
        usages: None,
        data: pattern(40),
        iv: None,
        salt: None,
        iterations: 0,
        public_key: None,
    };
    let nothing = CryptographicParameters::new();
    match method {
        DeriveMethod::Encrypt => {
            one.parameters = nothing
                .cryptographic_algorithm(CryptographicAlgorithm::Aes)
                .block_cipher_mode(BlockCipherMode::Cbc);
            one.bases = vec![aes(256), aes(128)];
            one.data = pattern(32);
            one.iv = Some(pattern(16).into_iter().rev().collect());
        }
        DeriveMethod::Hash => {
            // Not SHA-256: the facts may have the *Digest* of the base, which is that.
            one.parameters = nothing.hashing_algorithm(HashingAlgorithm::Sha384);
            one.data.clear();
        }
        DeriveMethod::Hmac | DeriveMethod::Counter | DeriveMethod::DoublePipeline => {}
        DeriveMethod::Feedback => one.iv = Some(pattern(32)),
        DeriveMethod::Hkdf => one.salt = Some(pattern(20)),
        DeriveMethod::Pbkdf2 => {
            one.bases = vec![secret(96)];
            one.data.clear();
            (one.salt, one.iterations) = (Some(pattern(16)), 1000);
        }
        DeriveMethod::Agree => {
            one.parameters = nothing;
            one.bases = vec![KeyKind::P256.spec()];
            one.data.clear();
            let peer = own(KeyKind::P256.generate())?;
            one.public_key = Some(own(peer.public_key_to_der())?);
        }
        DeriveMethod::DukptInitialKey => {
            one.parameters = nothing;
            one.bases = vec![symmetric(TDES, 112), aes(128), aes(256)];
            one.usages = Some(("B0", "B1"));
        }
        DeriveMethod::EmvCardKeyA | DeriveMethod::EmvCardKeyB => {
            one.parameters = nothing;
            one.bases = vec![symmetric(TDES, 112)];
            one.usages = Some(("E0", "E0"));
            one.data = vec![0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x70, 0x1F];
            // Where the two differ: an account of more than 16 digits.
            if method == DeriveMethod::EmvCardKeyB {
                one.data = vec![
                    0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x90, 0x1F,
                ];
            }
        }
        DeriveMethod::EmvCardKeyC => {
            one.parameters = nothing;
            one.bases = vec![aes(256), aes(128)];
            one.usages = Some(("E0", "E0"));
            one.data = vec![0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x70, 0x1F];
        }
        DeriveMethod::EmvSessionKey => {
            one.parameters = nothing;
            one.bases = vec![symmetric(TDES, 112), aes(128), aes(256)];
            one.usages = Some(("E0", "E0"));
        }
        _ => return Ok(None),
    }
    Ok(Some(one))
}

impl Try {
    /// The same mode of SP 800-108, with a CMAC.
    fn with_a_cmac(mut self) -> Try {
        self.parameters = CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Cmac);
        self.bases = [256, 128]
            .map(|bits| symmetric(CryptographicAlgorithm::Aes, bits))
            .to_vec();
        if self.iv.is_some() {
            self.iv = Some(pattern(16));
        }
        self
    }

    /// For the report: the method, and its function if it has one.
    fn name(&self) -> String {
        let modes = [
            DeriveMethod::Counter,
            DeriveMethod::Feedback,
            DeriveMethod::DoublePipeline,
        ];
        match modes.contains(&self.method) {
            true => {
                let function = PseudorandomFunction::of(&self.parameters);
                format!("{:?} with {function:?}", self.method)
            }
            false => format!("{:?}", self.method),
        }
    }

    fn request(&self, new: CreateKey) -> DeriveKey<'_> {
        let mut request = DeriveKey::new(new, self.method, &self.parameters, &self.data);
        (request.iv, request.salt) = (self.iv.as_deref(), self.salt.as_deref());
        (request.iterations, request.public_key) = (self.iterations, self.public_key.as_deref());
        request
    }
}

pub(super) fn derived_keys(run: &mut Run<'_>) -> Checked {
    let methods = run.capabilities.derives.clone();
    ensure!(
        run.declares(Call::DeriveKey) != methods.is_empty(),
        "derive_key is{} declared, and its methods are {methods:?}: the two must agree",
        if run.declares(Call::DeriveKey) {
            ""
        } else {
            " not"
        }
    );
    if methods.is_empty() {
        return skip("derive_key is not declared");
    }
    let before = run.backend.looked().shown.len();
    let modes = [
        DeriveMethod::Counter,
        DeriveMethod::Feedback,
        DeriveMethod::DoublePipeline,
    ];
    for (method, function) in &run.capabilities.derives_with {
        ensure!(
            modes.contains(method) && methods.contains(method),
            "derives_with has {method:?} with {function:?}, which is no mode of SP 800-108 that \
             derives has"
        );
    }
    let mut tried = 0;
    for method in methods {
        let Some(how) = try_of(method)? else {
            run.note(format!("{method:?}: the checker does not know it"));
            continue;
        };
        // Each function that the mode is declared with.
        let mut ways = vec![how];
        if modes.contains(&method) {
            ways.extend(try_of(method)?.map(Try::with_a_cmac));
        }
        for how in ways {
            if run.capabilities.derives_by(method, &how.parameters) {
                tried += u32::from(one_method(run, how)?);
            }
        }
    }
    let shown = run.backend.looked().shown[before..].join("; ");
    ensure!(shown.is_empty(), "{shown}");
    match tried {
        0 => not_tried("the backend takes none of the keys that the checker derives from"),
        _ => Ok(()),
    }
}

/// Which key a method is tried with: its bytes and how it is brought or, with none, one that the
/// backend makes.
type Of<'a> = (&'a KeySpec, Option<(&'a [u8], How)>);

/// A base in the backend.
fn base(
    run: &mut Run<'_>,
    how: &Try,
    of: Of<'_>,
    extractable: bool,
) -> Result<(ObjectId, KeyRef), Stop> {
    let created = base_or_why(run, how, of, extractable)?;
    ok(
        &format!("a key to derive from, for {},", how.name()),
        created,
    )
}

/// The same, or why the backend does not have it: it may take a key, and not to derive from.
fn base_or_why(
    run: &mut Run<'_>,
    how: &Try,
    (spec, material): Of<'_>,
    extractable: bool,
) -> Result<Result<(ObjectId, KeyRef), BackendError>, Stop> {
    let id = run.id();
    let header = how.usages.map(|(of_the_base, _)| {
        let mut header = KeyBlockHeader::new(of_the_base, 'X');
        header.exportability = if extractable { 'E' } else { 'N' };
        header
    });
    let way = Way {
        usage: CryptographicUsageMask::DERIVE_KEY,
        parameters: Vec::new(),
    };
    let created = match material {
        Some((bytes, how)) => {
            let known = Known {
                spec,
                bytes,
                way: &way,
                header,
                extractable,
                how,
            };
            run.bring(&id, &known)?
        }
        None => {
            let mut request = CreateKey::new(id.clone(), spec.clone(), way.usage, extractable);
            request.header = header;
            match spec.class {
                KeyClass::Private => run.backend.create_key_pair(&run.ctx(), &request),
                _ => run.backend.create_key(&run.ctx(), &request),
            }
        }
    };
    let created = match created {
        Ok(created) => created,
        Err(error) => return Ok(Err(error)),
    };
    run.made_to_use(&id, &created)?;
    Ok(Ok((id, created.key)))
}

/// Whether it was tried.
fn one_method(run: &mut Run<'_>, mut how: Try) -> Result<bool, Stop> {
    let (method, name) = (how.method, how.name());
    let derives = |run: &Run<'_>, spec: &KeySpec| run.declares_for(Call::DeriveKey, spec);
    let bases = how.bases.iter().filter(|spec| derives(run, spec));
    let bases: Vec<KeySpec> = bases.cloned().collect();
    let makes = |spec: &KeySpec| {
        let call = match spec.class {
            KeyClass::Private => Call::CreateKeyPair,
            _ => Call::CreateKey,
        };
        run.declares_for(call, spec)
    };
    // In the clear; with RSA; and one that the backend makes. **A base of payments never comes under
    // RSA**: it has no place for what its key block says, and the server refuses it to clients.
    let all = |how| bases.iter().map(move |spec| (spec.clone(), how));
    let mut ways: Vec<(KeySpec, Option<How>)> = all(Some(How::Clear)).collect();
    if how.usages.is_none() {
        ways.extend(all(Some(How::WithRsa)));
    }
    ways.retain(|(spec, how)| how.is_some_and(|how| run.brings_so(spec, how)));
    ways.extend(all(None).filter(|(spec, _)| makes(spec)));
    let private = own(KeyKind::P256
        .generate()
        .and_then(|key| key.private_key_to_pkcs8()))?;
    let bytes_of = |spec: &KeySpec| match spec.class {
        KeyClass::Private => private.clone(),
        _ => known_bytes(spec),
    };
    let mut ways = ways.into_iter().peekable();
    let (spec, material, (id, key)) = loop {
        let Some((spec, way)) = ways.next() else {
            run.note(format!(
                "{name}: the backend takes no key that the checker derives from so and makes none, and \
                 it was not tried"
            ));
            return Ok(false);
        };
        let material = way.map(|way| (bytes_of(&spec), way));
        let of = material.as_ref().map(|(bytes, way)| (&bytes[..], *way));
        match base_or_why(run, &how, (&spec, of), true)? {
            // It takes such keys, and not for this, or not so.
            Err(error)
                if error.kind == ErrorKind::UnsupportedParameters && ways.peek().is_some() => {}
            base => {
                let base = ok(&format!("a key to derive from, for {name},"), base)?;
                break (spec, material, base);
            }
        }
    };
    let material = material.as_ref().map(|(bytes, way)| (&bytes[..], *way));
    let tried = material.map_or(BY_WHAT_THEY_DO, |(_, how)| how.text());
    run.note(format!("{name}: tried {tried}"));
    let is_des = spec.algorithm == Some(TDES.into());
    match method {
        DeriveMethod::DukptInitialKey if is_des => {
            how.data = vec![0xFF, 0xFF, 0x98, 0x76, 0x54, 0x32, 0x10, 0xE0, 0, 0];
        }
        DeriveMethod::DukptInitialKey => how.data = pattern(8),
        DeriveMethod::EmvSessionKey => how.data = pattern(if is_des { 8 } else { 16 }),
        _ => {}
    }
    let new_spec = match (method, how.usages) {
        (_, Some(_)) => spec.clone(),
        (DeriveMethod::Agree, _) => secret(256),
        _ => symmetric(CryptographicAlgorithm::Aes, 256),
    };
    let usage = match how.usages {
        Some(_) => CryptographicUsageMask::DERIVE_KEY,
        None => usage(),
    };
    // A backend may fix what a key is used for when it makes it.
    let mut ways = match how.usages {
        None if new_spec.class == KeyClass::Symmetric => ways_of(&new_spec),
        _ => Vec::new(),
    }
    .into_iter()
    .map(|way| way.parameters);
    let mut way = ways.next().unwrap_or_default();
    let new = |id: &ObjectId, spec: &KeySpec, exportable: bool, way: &[CryptographicParameters]| {
        let mut new = CreateKey::new(id.clone(), spec.clone(), usage, true);
        if spec.class == KeyClass::Symmetric {
            new.parameters = way.to_vec();
        }
        new.header = how.usages.map(|(_, of_the_new)| {
            let mut header = KeyBlockHeader::new(of_the_new, 'X');
            header.exportability = if exportable { 'E' } else { 'N' };
            header
        });
        new
    };
    let derive = |run: &Run<'_>, id: &ObjectId, key: &KeyRef, new: CreateKey| {
        let request = how.request(new);
        run.backend.derive_key(&run.ctx(), id, key, &request)
    };

    let own_id = run.id();
    let made = loop {
        let made = derive(run, &id, &key, new(&own_id, &new_spec, true, &way));
        let lacks = |error: &BackendError| error.kind == ErrorKind::UnsupportedParameters;
        match ways.next() {
            Some(next) if made.as_ref().is_err_and(lacks) => way = next,
            _ => break made,
        }
    };
    let made = ok(&format!("derive_key, {name}, which is declared,"), made)?;
    run.made_to_use(&own_id, &made)?;
    ensure!(
        made.facts.spec == new_spec,
        "derive_key, {name}, was asked for {new_spec:?}, and its facts say {:?}",
        made.facts.spec
    );
    let one = Kept {
        id: own_id.clone(),
        key: made.key,
        facts: made.facts,
        parameters: way.clone(),
    };
    let nobody_saw = match material {
        Some((material, _)) => {
            let request = how.request(new(&own_id, &new_spec, true, &way));
            let expected = derived(&spec, material, &request)
                .or_else(|error| fail(format!("the checker did not derive: {error}")))?;
            let right = right(run, &one, &expected)?;
            ensure!(
                right != Some(false),
                "derive_key, {name}, gives another key"
            );
            right.is_none()
        }
        // The same again is the same key, and of another base it is another.
        None => {
            let (other_id, other_key) = base(run, &how, (&spec, None), true)?;
            let mut unseen = false;
            for (what, id, key, same) in [
                ("the same base and the same data", &id, &key, true),
                ("another base", &other_id, &other_key, false),
            ] {
                let again = run.id();
                let made = derive(run, id, key, new(&again, &new_spec, true, &way));
                let made = ok(&format!("derive_key, {name}, of {what},"), made)?;
                run.made_to_use(&again, &made)?;
                let other = Kept {
                    id: again,
                    key: made.key,
                    facts: made.facts,
                    parameters: way.clone(),
                };
                match twins(run, &one, &other)? {
                    Some(is) => ensure!(
                        is == same,
                        "derive_key, {name}, of {what}, gives {} key",
                        if is { "the same" } else { "another" }
                    ),
                    None => unseen = true,
                }
            }
            unseen
        }
    };
    if nobody_saw {
        run.note(format!(
            "{name}: the key does not leave in the clear, encrypts nothing and has no check value, so \
             the checker did not see which it is"
        ));
    }
    if run.capabilities.labels {
        let again = derive(run, &id, &key, new(&own_id, &new_spec, true, &way));
        if let Ok(created) = &again {
            run.made.push((own_id.clone(), created.key.clone()));
        }
        let what = format!("derive_key, {name}, again with the identifier of a key that is there,");
        refused(&what, again, &[ErrorKind::AlreadyExists])?;
    }

    // More than it gives.
    let too_much = match method {
        DeriveMethod::Encrypt | DeriveMethod::Hash | DeriveMethod::Hmac | DeriveMethod::Agree => {
            Some(secret(512))
        }
        _ => None,
    };
    let refuses = [ErrorKind::BadParameters, ErrorKind::UnsupportedParameters];
    if let Some(more) = too_much {
        let id_of_more = run.id();
        let answer = derive(run, &id, &key, new(&id_of_more, &more, true, &way));
        if let Ok(created) = &answer {
            run.made.push((id_of_more.clone(), created.key.clone()));
        }
        let what = format!("derive_key, {name}, of more bytes than it gives,");
        refused(&what, answer, &refuses)?;
        if run.declares(Call::FindKey) {
            run.left_nothing(&id_of_more, &what)?;
        }
    }

    // From one that was made to stay.
    let (id, key) = base(run, &how, (&spec, material), false)?;
    let stays = run.id();
    let made = derive(run, &id, &key, new(&stays, &new_spec, false, &way));
    let made = ok(&format!("derive_key, {name}, from a key that stays,"), made)?;
    run.made.push((stays, made.key));
    ensure!(
        !made.facts.leaves(),
        "derive_key, {name}, makes a key that leaves from one that was made to stay"
    );

    if method == DeriveMethod::Encrypt {
        weak_des(run)?;
    }
    Ok(true)
}

/// Whether two keys have the same bytes, but for the parity of one of DES.
fn alike(spec: &KeySpec, one: &[u8], other: &[u8]) -> bool {
    let mask = if spec.algorithm == Some(TDES.into()) {
        0xFE
    } else {
        0xFF
    };
    let bytes = one.iter().zip(other);
    one.len() == other.len() && bytes.into_iter().all(|(a, b)| a & mask == b & mask)
}

/// The material of a key, if it leaves in the clear.
fn material_of(run: &Run<'_>, key: &Kept) -> Result<Option<Vec<u8>>, Stop> {
    if !key.facts.extractable || !run.declares_for(Call::ExportKey, &key.facts.spec) {
        return Ok(None);
    }
    let given = run.backend.export_key(&run.ctx(), &key.id, &key.key);
    let given = ok("export_key, of a key that was derived,", given)?;
    Ok(Some(given.bytes.to_vec()))
}

/// Whether two keys of the backend are the same one. `None`: nothing says it.
pub(super) fn twins(run: &Run<'_>, one: &Kept, other: &Kept) -> Result<Option<bool>, Stop> {
    if let (Some(a), Some(b)) = (material_of(run, one)?, material_of(run, other)?) {
        return Ok(Some(alike(&one.facts.spec, &a, &b)));
    }
    if let (Some(a), Some(b)) = (&one.facts.check_value, &other.facts.check_value) {
        return Ok(Some(a == b));
    }
    match one.facts.spec.algorithm == Some(aes()) {
        true => run.are_the_same(one, other),
        false => Ok(None),
    }
}

/// Whether the key is this one. `None`: nothing says it.
pub(super) fn right(run: &mut Run<'_>, key: &Kept, expected: &[u8]) -> Result<Option<bool>, Stop> {
    let spec = &key.facts.spec;
    if let Some(bytes) = material_of(run, key)? {
        return Ok(Some(alike(spec, &bytes, expected)));
    }
    let cipher = [Some(aes()), Some(TDES.into())].contains(&spec.algorithm);
    if let Some(check) = key.facts.check_value.as_ref().filter(|_| cipher)
        && let Some(right) = checked_by(expected, (spec.algorithm, check.method))?
    {
        return Ok(Some(
            !check.value.is_empty() && right.starts_with(&check.value),
        ));
    }
    let how = run
        .brings(spec)
        .filter(|_| spec.algorithm == Some(aes()) && run.declares_for(Call::Crypt, spec));
    let Some(how) = how else {
        return Ok(None);
    };
    // The same one, brought: what one encrypts, the other decrypts.
    let id = run.id();
    let known = Known {
        spec,
        bytes: expected,
        way: &Way {
            usage: usage(),
            parameters: key.parameters.clone(),
        },
        header: None,
        extractable: false,
        how,
    };
    let brought = match run.bring(&id, &known)? {
        Err(error) if error.kind == ErrorKind::UnsupportedParameters => return Ok(None),
        brought => ok("a key to compare with, brought,", brought)?,
    };
    run.made_to_use(&id, &brought)?;
    let other = Kept {
        id,
        key: brought.key,
        facts: brought.facts,
        parameters: key.parameters.clone(),
    };
    run.are_the_same(&other, key)
}

/// A key of 3DES whose two keys are the same is one of DES, and whoever asks for it chooses
/// the data.
fn weak_des(run: &mut Run<'_>) -> Checked {
    let new = symmetric(TDES, 112);
    let made = [Call::CreateKey, Call::ImportKey];
    let can =
        |spec: &KeySpec| run.brings(spec).is_some() && run.declares_for(Call::DeriveKey, spec);
    let bases = [symmetric(TDES, 112), symmetric(TDES, 168)];
    let Some(spec) = bases.into_iter().find(can) else {
        return Ok(());
    };
    if !made.iter().any(|call| run.declares_for(*call, &new)) {
        return Ok(());
    }
    let Some(mut how) = try_of(DeriveMethod::Encrypt)? else {
        return Ok(());
    };
    how.parameters = CryptographicParameters::new()
        .cryptographic_algorithm(TDES)
        .block_cipher_mode(BlockCipherMode::Ecb);
    (how.data, how.iv) = (pattern(8).repeat(2), None);
    let known = known_bytes(&spec);
    let of = run.brings(&spec).map(|way| (&known[..], way));
    let Ok((id, key)) = base_or_why(run, &how, (&spec, of), true)? else {
        run.note("the backend derives from no key of 3DES that the checker knows".to_owned());
        return Ok(());
    };
    let weak = run.id();
    let new = CreateKey::new(weak.clone(), new, usage(), true);
    let answer = run
        .backend
        .derive_key(&run.ctx(), &id, &key, &how.request(new));
    if let Ok(created) = &answer {
        run.made.push((weak, created.key.clone()));
    }
    refused(
        "derive_key, of a key of 3DES whose two keys of DES are the same,",
        answer,
        &[ErrorKind::BadParameters, ErrorKind::UnsupportedParameters],
    )
}
