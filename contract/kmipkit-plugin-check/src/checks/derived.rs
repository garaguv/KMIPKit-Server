//! Check 22: a key that is derived is the right one, stays in the backend, and is not made
//! where it would be weaker than it says. It came with contract 0.5.

use crate::derived;
use kmipkit_plugin::KeyBlockHeader;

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

fn symmetric(algorithm: CryptographicAlgorithm, bits: u32) -> KeySpec {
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
    let mut tried = 0;
    for method in methods {
        match try_of(method)? {
            Some(how) => tried += u32::from(one_method(run, how)?),
            None => run.note(format!("{method:?}: the checker does not know it")),
        }
    }
    let shown = run.backend.looked().shown[before..].join("; ");
    ensure!(shown.is_empty(), "{shown}");
    match tried {
        0 => not_tried("the backend takes none of the keys that the checker derives from"),
        _ => Ok(()),
    }
}

/// Brings a base to the backend, and what it is.
fn base(
    run: &mut Run<'_>,
    how: &Try,
    spec: &KeySpec,
    material: &[u8],
    extractable: bool,
) -> Result<(ObjectId, KeyRef), Stop> {
    let id = run.id();
    let material = Material::clear(spec.class, material.to_vec());
    let usage = CryptographicUsageMask::DERIVE_KEY;
    let mut request = ImportKey::new(id.clone(), spec.clone(), usage, extractable, material);
    request.header = how.usages.map(|(of_the_base, _)| {
        let mut header = KeyBlockHeader::new(of_the_base, 'X');
        header.exportability = if extractable { 'E' } else { 'N' };
        header
    });
    let created = run.backend.import_key(&run.ctx(), &request);
    let call = format!("import_key, a key to derive from, for {:?},", how.method);
    let created = ok(&call, created)?;
    run.made_to_use(&id, &created)?;
    Ok((id, created.key))
}

/// Whether it was tried.
fn one_method(run: &mut Run<'_>, mut how: Try) -> Result<bool, Stop> {
    let method = how.method;
    let brought = |run: &Run<'_>, spec: &KeySpec| {
        run.declares_for(Call::ImportKey, spec) && run.declares_for(Call::DeriveKey, spec)
    };
    let Some(spec) = how.bases.iter().find(|spec| brought(run, spec)).cloned() else {
        run.note(format!(
            "{method:?}: the backend takes no key that the checker derives from so, and it was not \
             tried"
        ));
        return Ok(false);
    };
    let is_des = spec.algorithm == Some(TDES.into());
    match method {
        DeriveMethod::DukptInitialKey if is_des => {
            how.data = vec![0xFF, 0xFF, 0x98, 0x76, 0x54, 0x32, 0x10, 0xE0, 0, 0];
        }
        DeriveMethod::DukptInitialKey => how.data = pattern(8),
        DeriveMethod::EmvSessionKey => how.data = pattern(if is_des { 8 } else { 16 }),
        _ => {}
    }
    let material = match spec.class {
        KeyClass::Private => own(KeyKind::P256
            .generate()
            .and_then(|key| key.private_key_to_pkcs8()))?,
        _ => known_bytes(&spec),
    };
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
    let (id, key) = base(run, &how, &spec, &material, true)?;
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
    let made = ok(&format!("derive_key, {method:?}, which is declared,"), made)?;
    run.made_to_use(&own_id, &made)?;
    ensure!(
        made.facts.spec == new_spec,
        "derive_key, {method:?}, was asked for {new_spec:?}, and its facts say {:?}",
        made.facts.spec
    );
    let expected = derived(
        &spec,
        &material,
        &how.request(new(&own_id, &new_spec, true, &way)),
    );
    let expected =
        expected.or_else(|error| fail(format!("the checker did not derive: {error}")))?;
    match right(run, (&own_id, &made), &new_spec, &expected)? {
        Some(right) => ensure!(right, "derive_key, {method:?}, gives another key"),
        None => run.note(format!(
            "{method:?}: the key does not leave in the clear nor encrypts, so the checker did not \
             see which it is"
        )),
    }
    if run.capabilities.labels {
        let again = derive(run, &id, &key, new(&own_id, &new_spec, true, &way));
        if let Ok(created) = &again {
            run.made.push((own_id.clone(), created.key.clone()));
        }
        let what =
            format!("derive_key, {method:?}, again with the identifier of a key that is there,");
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
        let what = format!("derive_key, {method:?}, of more bytes than it gives,");
        refused(&what, answer, &refuses)?;
        if run.declares(Call::FindKey) {
            run.left_nothing(&id_of_more, &what)?;
        }
    }

    // From one that was made to stay.
    let (id, key) = base(run, &how, &spec, &material, false)?;
    let stays = run.id();
    let made = derive(run, &id, &key, new(&stays, &new_spec, false, &way));
    let made = ok(
        &format!("derive_key, {method:?}, from a key that stays,"),
        made,
    )?;
    run.made.push((stays, made.key));
    ensure!(
        !made.facts.leaves(),
        "derive_key, {method:?}, makes a key that leaves from one that was made to stay"
    );

    if method == DeriveMethod::Encrypt {
        weak_des(run)?;
    }
    Ok(true)
}

/// Whether the key is this one. `None`: nothing says it.
fn right(
    run: &mut Run<'_>,
    (id, made): (&ObjectId, &Created),
    spec: &KeySpec,
    expected: &[u8],
) -> Result<Option<bool>, Stop> {
    if made.facts.extractable && run.declares(Call::ExportKey) {
        let given = run.backend.export_key(&run.ctx(), id, &made.key);
        let given = ok("export_key, of a key that was derived,", given)?;
        return Ok(Some(*given.bytes == expected));
    }
    if spec.algorithm != Some(aes())
        || !run.declares_for(Call::Crypt, spec)
        || !run.declares_for(Call::ImportKey, spec)
    {
        return Ok(None);
    }
    // The same one, brought: what one encrypts, the other decrypts.
    let other = run.id();
    let material = Material::clear(KeyClass::Symmetric, expected.to_vec());
    let (way, brought) = {
        let ctx = run.ctx();
        run.ask_each_way(
            &ctx,
            &other,
            (Call::ImportKey, spec),
            false,
            Some(&material),
        )
    };
    let brought = ok("import_key, of a key to compare with,", brought)?;
    run.made_to_use(&other, &brought)?;
    let Some(parameters) = way.parameters.first() else {
        return Ok(None);
    };
    let data = pattern(48);
    let request = Crypt::new(Direction::Encrypt, parameters, &data);
    let sealed = run
        .backend
        .crypt(&run.ctx(), &other, &brought.key, &request);
    let sealed = ok("crypt, with a key to compare with,", sealed)?;
    let mut request = Crypt::new(Direction::Decrypt, parameters, &sealed.data);
    (request.iv, request.tag) = (sealed.iv.as_deref(), sealed.tag.as_deref());
    match run.backend.crypt(&run.ctx(), id, &made.key, &request) {
        Ok(clear) => Ok(Some(*clear.data == data)),
        Err(error) if error.kind == ErrorKind::CryptoFailure => Ok(Some(false)),
        Err(error) => fail(format!("crypt, with a key that was derived, {error}")),
    }
}

/// A key of 3DES whose two keys are the same is one of DES, and whoever asks for it chooses
/// the data.
fn weak_des(run: &mut Run<'_>) -> Checked {
    let new = symmetric(TDES, 112);
    let made = [Call::CreateKey, Call::ImportKey];
    let can = |spec: &KeySpec| {
        run.declares_for(Call::ImportKey, spec) && run.declares_for(Call::DeriveKey, spec)
    };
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
    let (id, key) = base(run, &how, &spec, &known_bytes(&spec), true)?;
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
