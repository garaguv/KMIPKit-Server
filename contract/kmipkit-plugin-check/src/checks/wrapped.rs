//! Check 21: the keys that leave and come wrapped, and what a key block says of
//! them. It came with contract 0.5, and is after the endurance part so that no other
//! check changes its number.

use kmipkit_plugin::{
    CheckMethod, KeyBlock, KeyBlockHeader, OptionalBlock, UnwrapKey, UnwrapWith, WrapForm, WrapKey,
    WrapWith, Wrapped,
};
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use openssl::symm::Cipher;

use super::*;

/// A key of the backend that a call may use or wrap.
pub(super) struct Kept {
    pub id: ObjectId,
    pub key: KeyRef,
    pub facts: KeyFacts,
    /// How it was asked to be used.
    pub parameters: Vec<CryptographicParameters>,
}

impl Kept {
    fn wraps(&self) -> WrapWith {
        WrapWith::KeyBlock {
            id: self.id.clone(),
            key: self.key.clone(),
        }
    }

    fn unwraps(&self) -> UnwrapWith {
        UnwrapWith::KeyBlock {
            id: self.id.clone(),
            key: self.key.clone(),
        }
    }
}

/// Whether the facts of a key say what was asked of its key block.
fn answers(said: Option<&KeyBlockHeader>, asked: Option<&KeyBlockHeader>) -> bool {
    match (said, asked) {
        (Some(said), Some(asked)) => said.answers(asked),
        (said, asked) => said == asked,
    }
}

/// The way of RSA the keys are wrapped in, if the backend does not say another.
fn rsa_way(capabilities: &Capabilities) -> Oaep {
    let sha256 = HashingAlgorithm::Sha256;
    let first = capabilities.oaep.first().copied();
    first.unwrap_or_else(|| Oaep::new(sha256, sha256))
}

/// What an AES key with these bytes has for a check value. `None`: with a method the
/// checker does not know.
pub(super) fn checked_by(
    key: &[u8],
    (algorithm, method): (Option<Enumerated<CryptographicAlgorithm>>, CheckMethod),
) -> Result<Option<Vec<u8>>, Stop> {
    let is_des = algorithm == Some(CryptographicAlgorithm::TripleDes.into());
    // One of two keys is that of three whose last is the first.
    let of_three = [key, &key[..8.min(key.len())]].concat();
    let key = if is_des && key.len() == 16 {
        &of_three
    } else {
        key
    };
    let (cbc, ecb) = match key.len() {
        _ if is_des => (Cipher::des_ede3_cbc(), Cipher::des_ede3()),
        16 => (Cipher::aes_128_cbc(), Cipher::aes_128_ecb()),
        24 => (Cipher::aes_192_cbc(), Cipher::aes_192_ecb()),
        _ => (Cipher::aes_256_cbc(), Cipher::aes_256_ecb()),
    };
    let zeros = vec![0; ecb.block_size()];
    Ok(Some(match method {
        CheckMethod::Cmac => own(PKey::cmac(&cbc, key)
            .and_then(|key| Signer::new_without_digest(&key)?.sign_oneshot_to_vec(&zeros)))?,
        CheckMethod::Zeros => own(openssl::symm::encrypt(ecb, key, None, &zeros))?,
        _ => return Ok(None),
    }))
}

impl Run<'_> {
    /// Makes an AES key with what its key block is to say, if the backend hears it.
    fn aes_for(
        &mut self,
        usage: CryptographicUsageMask,
        header: &KeyBlockHeader,
        extractable: bool,
    ) -> Result<Kept, Stop> {
        let Some(spec) = self
            .spec_for(Call::CreateKey)
            .filter(|spec| spec.algorithm == Some(aes()))
        else {
            return not_tried(
                "the backend creates no AES key, and the checker tries this with one",
            );
        };
        let id = self.id();
        let mut request = CreateKey::new(id.clone(), spec.clone(), usage, extractable);
        request.header = self.capabilities.headers.then(|| header.clone());
        // One that fixes how a key is used has to be told how.
        let ways = ways_of(&spec).into_iter().map(|way| way.parameters);
        let mut ways: Vec<_> = ways.collect();
        match usage == self::usage() {
            true => ways.push(Vec::new()),
            false => ways.insert(0, Vec::new()),
        }
        let mut ways = ways.into_iter().peekable();
        let lacks = |error: &BackendError| error.kind == ErrorKind::UnsupportedParameters;
        let answer = loop {
            request.parameters = ways.next().unwrap_or_default();
            let answer = self.backend.create_key(&self.ctx(), &request);
            if !answer.as_ref().is_err_and(lacks) || ways.peek().is_none() {
                break answer;
            }
        };
        let created = ok("create_key, of a key to wrap or to wrap with,", answer)?;
        self.made_to_use(&id, &created)?;
        let facts = created.facts;
        ensure!(
            answers(facts.header.as_ref(), request.header.as_ref()),
            "create_key was asked for a key whose key block says {:?}, and its facts say {:?}",
            request.header,
            facts.header
        );
        ensure!(
            extractable || !facts.leaves(),
            "a key made with extractable: false says in its facts that it leaves"
        );
        Ok(Kept {
            id,
            key: created.key,
            facts,
            parameters: request.parameters,
        })
    }

    fn wrap(&self, key: &Kept, with: &WrapWith) -> Result<Wrapped, BackendError> {
        let request = WrapKey::new(with.clone());
        self.backend
            .wrap_key(&self.ctx(), &key.id, &key.key, &request)
    }

    fn unwrap(&self, id: &ObjectId, asked: &UnwrapKey) -> Result<Created, BackendError> {
        let mut request = asked.clone();
        request.id = id.clone();
        self.backend.unwrap_key(&self.ctx(), &request)
    }

    /// Asks for a wrapped key that must be refused, and looks that it left no key.
    fn not_unwrapped(
        &mut self,
        what: &str,
        asked: &UnwrapKey,
        kinds: &[ErrorKind],
    ) -> Result<Option<BackendError>, Stop> {
        let id = self.id();
        let answer = self.unwrap(&id, asked);
        if let Ok(created) = &answer {
            self.made.push((id.clone(), created.key.clone()));
        }
        let error = answer.as_ref().err().cloned();
        refused(what, answer, kinds)?;
        if self.declares(Call::FindKey) {
            self.left_nothing(&id, what)?;
        }
        Ok(error)
    }

    /// The material of a key, if it leaves in the clear.
    fn bytes_of(&self, key: &Kept) -> Result<Option<Vec<u8>>, Stop> {
        if !self.declares_for(Call::ExportKey, &key.facts.spec) || !key.facts.extractable {
            return Ok(None);
        }
        let export = self.backend.export_key(&self.ctx(), &key.id, &key.key);
        Ok(Some(ok("export_key", export)?.bytes.to_vec()))
    }

    /// Whether two keys of the backend are the same one: what one encrypts, the other
    /// decrypts. `None`: the backend does not encrypt with them.
    pub(super) fn are_the_same(&self, one: &Kept, other: &Kept) -> Result<Option<bool>, Stop> {
        if !self.declares_for(Call::Crypt, &one.facts.spec) {
            return Ok(None);
        }
        let data = pattern(48);
        let of_modes = || modes().map(|mode| mode.parameters).to_vec();
        let ways = Some(one.parameters.clone()).filter(|ways| !ways.is_empty());
        for parameters in ways.unwrap_or_else(of_modes) {
            let mut request = Crypt::new(Direction::Encrypt, &parameters, &data);
            let answer = self.backend.crypt(&self.ctx(), &one.id, &one.key, &request);
            let lacks = |error: &BackendError| error.kind == ErrorKind::UnsupportedParameters;
            if answer.as_ref().is_err_and(lacks) {
                continue;
            }
            let encrypted = ok("crypt, with a key that is wrapped too,", answer)?;
            request = Crypt::new(Direction::Decrypt, &parameters, &encrypted.data);
            (request.iv, request.tag) = (encrypted.iv.as_deref(), encrypted.tag.as_deref());
            let answer = self
                .backend
                .crypt(&self.ctx(), &other.id, &other.key, &request);
            return match answer {
                Ok(clear) => Ok(Some(*clear.data == data)),
                Err(error) if error.kind == ErrorKind::CryptoFailure => Ok(Some(false)),
                Err(error) => fail(format!("crypt, with a key that was unwrapped, {error}")),
            };
        }
        Ok(None)
    }
}

pub(super) fn wrapped_keys(run: &mut Run<'_>) -> Checked {
    let before = run.backend.looked().shown.len();
    let tried = all(run);
    // Check 15 has ended: what is shown from there on is said here.
    let shown = run.backend.looked().shown[before..].join("; ");
    tried?;
    ensure!(shown.is_empty(), "{shown}");
    Ok(())
}

fn all(run: &mut Run<'_>) -> Checked {
    let capabilities = run.capabilities.clone();
    for (name, call, forms) in [
        ("wrap_key", Call::WrapKey, &capabilities.wraps),
        ("unwrap_key", Call::UnwrapKey, &capabilities.unwraps),
    ] {
        ensure!(
            run.declares(call) != forms.is_empty(),
            "{name} is{} declared, and its forms are {forms:?}: the two must agree",
            if run.declares(call) { "" } else { " not" }
        );
    }
    let wraps = run.declares(Call::WrapKey);
    if !wraps && !run.declares(Call::UnwrapKey) && !capabilities.headers {
        return skip("neither wrap_key nor unwrap_key is declared, nor headers");
    }

    // A key to wrap, and one to wrap with.
    let data = KeyBlockHeader::new("D0", 'B');
    let key = run.aes_for(usage(), &data, true)?;
    let described = run
        .backend
        .describe_key(&run.ctx(), &key.id, &key.key)
        .map(|facts| (facts.header, facts.check_value));
    ensure!(
        ok("describe_key", described)? == (key.facts.header.clone(), key.facts.check_value.clone()),
        "describe_key gives another header or check value than the creation did"
    );
    let bytes = run.bytes_of(&key)?;
    if let (Some(bytes), Some(check)) = (&bytes, &key.facts.check_value) {
        let right = checked_by(bytes, (Some(aes()), check.method))?;
        ensure!(
            !check.value.is_empty() && right.is_none_or(|right| right.starts_with(&check.value)),
            "the facts of a key have a check value that is not its own"
        );
    }
    if capabilities.headers {
        more_of_a_header(run)?;
    }
    if !wraps && !run.declares(Call::UnwrapKey) {
        return Ok(());
    }

    let block = capabilities.wraps.contains(&WrapForm::KeyBlock)
        || capabilities.unwraps.contains(&WrapForm::KeyBlock);
    let both = CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY;
    let kek = match block {
        true => Some(run.aes_for(both, &KeyBlockHeader::new("K0", 'B'), false)?),
        false => None,
    };
    let other = run.aes_for(usage(), &KeyBlockHeader::new("D0", 'B'), true)?;
    if let (Some(one), Some(other)) = (&key.facts.fingerprint, &other.facts.fingerprint) {
        ensure!(
            (16..=64).contains(&one.len()) && one != other,
            "the fingerprint of a key has from 16 to 64 bytes, and tells it from any other"
        );
    }
    if let Some(kek) = &kek {
        in_a_key_block(run, &key, kek)?;
    }
    if capabilities.wraps.contains(&WrapForm::AsKept) {
        as_kept(run, &key)?;
    }
    with_rsa(run, &key, bytes.as_deref())?;

    // What does not leave under another key.
    let mut stays = vec![("a key made with extractable: false", data.clone(), false)];
    if capabilities.headers {
        let mut never = data;
        never.exportability = 'N';
        stays.push(("a key whose key block says N", never, true));
    }
    for (what, header, extractable) in stays {
        let kept = run.aes_for(usage(), &header, extractable)?;
        ensure!(
            !kept.facts.wrappable,
            "{what} says in its facts that it leaves wrapped"
        );
        let with = kek.as_ref().map(Kept::wraps);
        if let Some(with) = with.filter(|with| capabilities.wraps.contains(&with.form())) {
            let answer = run.wrap(&kept, &with);
            refused(
                &format!("wrap_key, of {what},"),
                answer,
                &[ErrorKind::NotExtractable],
            )?;
        }
        if capabilities.wraps.contains(&WrapForm::AsKept) {
            let answer = run.wrap(&kept, &WrapWith::AsKept);
            let wrapped = ok(
                &format!("wrap_key, as the backend keeps it, of {what},"),
                answer,
            )?;
            stays_kept(run, what, &kept, wrapped)?;
        }
    }
    in_pkcs8(run, &key)?;
    of_two_algorithms(run)
}

/// A key that was made to stay does not leave because it went out as the backend keeps it and
/// came back, whatever the request says.
fn stays_kept(run: &mut Run<'_>, what: &str, kept: &Kept, wrapped: Wrapped) -> Checked {
    let exportable = |header: &KeyBlockHeader| header.is_exportable();
    // Then it is what the block says, and everybody has it from there.
    if kept.facts.header.as_ref().is_some_and(exportable)
        || !run.capabilities.unwraps.contains(&WrapForm::AsKept)
    {
        return Ok(());
    }
    let asked = request(kept, UnwrapWith::AsKept, wrapped);
    let id = run.id();
    let call = format!("unwrap_key, as the backend keeps it, of {what},");
    let created = ok(&call, run.unwrap(&id, &asked))?;
    run.made.push((id, created.key));
    ensure!(
        !created.facts.leaves(),
        "{call} makes a key that leaves: whoever brings it so takes it out"
    );
    Ok(())
}

/// Two objects with the same key have one fingerprint, if the backend gives them.
fn is_one_key(one: &Kept, other: &Kept) -> Checked {
    if let (Some(a), Some(b)) = (&one.facts.fingerprint, &other.facts.fingerprint) {
        ensure!(
            a == b,
            "a key that came back has another fingerprint than it had: it is of the bytes, and not of \
             the object"
        );
    }
    Ok(())
}

/// The same bytes as a key of AES and as one of HMAC have one fingerprint, if the backend derives by
/// a method that takes them as either: what one derives, the other would.
fn of_two_algorithms(run: &mut Run<'_>) -> Checked {
    let hash = CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256);
    let mut methods = run.capabilities.derives.iter();
    let asks = methods
        .any(|method| method.takes_any_bytes(&hash) && run.capabilities.derives_by(*method, &hash));
    let hmac = CryptographicAlgorithm::HmacSha256;
    let specs = [CryptographicAlgorithm::Aes, hmac];
    let specs = specs.map(|of| KeySpec::new(KeyClass::Symmetric, Some(of.into()), 256));
    if !asks
        || !specs
            .iter()
            .all(|spec| run.declares_for(Call::ImportKey, spec))
    {
        return Ok(());
    }
    let mut seen = Vec::new();
    for spec in &specs {
        let id = run.id();
        let bytes = Material::clear(KeyClass::Symmetric, pattern(32));
        let (_, answer) =
            run.ask_each_way(&run.ctx(), &id, (Call::ImportKey, spec), true, Some(&bytes));
        let Ok(created) = answer else {
            return Ok(());
        };
        run.made.push((id, created.key));
        seen.push(created.facts.fingerprint);
    }
    ensure!(
        seen[0] == seen[1],
        "the same bytes have two fingerprints as a key of AES and as one of HMAC, and the backend \
         derives by a method that takes them as either"
    );
    Ok(())
}

/// The optional blocks that are asked for, and a key of HMAC: some backends add one to its
/// header, and its check value is made in a way of its own.
fn more_of_a_header(run: &mut Run<'_>) -> Checked {
    let mut asked = KeyBlockHeader::new("D0", 'B');
    asked.optional = vec![OptionalBlock {
        id: "LB".to_owned(),
        data: "KMIPKIT".to_owned(),
    }];
    let aes = Some(aes());
    let hmac = Some(CryptographicAlgorithm::HmacSha256.into());
    let macs = CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
    let of_hmac = KeyBlockHeader::new("M7", 'C');
    let spec = |algorithm| {
        let bits = [256, 128].into_iter();
        let mut specs = bits.map(|bits| KeySpec::new(KeyClass::Symmetric, algorithm, bits));
        specs.find(|spec| run.declares_for(Call::CreateKey, spec))
    };
    let wanted = [
        ("with an optional block", spec(aes), usage(), asked),
        ("of HMAC-SHA256", spec(hmac), macs, of_hmac),
    ];
    for (what, spec, usage, header) in wanted {
        let Some(spec) = spec else {
            continue;
        };
        let id = run.id();
        let mut request = CreateKey::new(id.clone(), spec.clone(), usage, true);
        request.parameters = ways_of(&spec).swap_remove(0).parameters;
        request.header = Some(header.clone());
        let created = match run.backend.create_key(&run.ctx(), &request) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                run.note(format!("the backend makes no key {what}"));
                continue;
            }
            other => ok(&format!("create_key, of a key {what},"), other)?,
        };
        run.made.push((id.clone(), created.key.clone()));
        let facts = &created.facts;
        ensure!(
            answers(facts.header.as_ref(), Some(&header)),
            "create_key was asked for a key {what} whose key block says {header:?}, and its \
             facts say {:?}",
            facts.header
        );
        let key = Kept {
            id,
            key: created.key.clone(),
            facts: facts.clone(),
            parameters: request.parameters,
        };
        let Some(check) = facts.check_value.as_ref() else {
            continue;
        };
        let Some(bytes) = run.bytes_of(&key)? else {
            continue;
        };
        let right = match check.method {
            CheckMethod::Hmac => {
                let made = PKey::hmac(&bytes).and_then(|key| {
                    Signer::new(MessageDigest::sha256(), &key)?.sign_oneshot_to_vec(&[])
                });
                Some(own(made)?)
            }
            _ if spec.algorithm == aes => checked_by(&bytes, (aes, check.method))?,
            _ => None,
        };
        ensure!(
            !check.value.is_empty() && right.is_none_or(|right| right.starts_with(&check.value)),
            "the check value of a key {what} is not its own"
        );
    }
    Ok(())
}

/// A wrapped key as a request to unwrap it, with nothing said against it.
fn request(key: &Kept, with: UnwrapWith, wrapped: Wrapped) -> UnwrapKey {
    let facts = &key.facts;
    // That of the block, if it is one: it may turn round what the key does.
    let said = wrapped.header.or_else(|| facts.header.clone());
    let id = ObjectId(String::new());
    let class = facts.spec.class;
    let mut request = UnwrapKey::new(id, class, usage(), true, with, wrapped.bytes);
    request.spec = Some(facts.spec.clone());
    request.header = said;
    request.parameters.clone_from(&key.parameters);
    request
}

/// Unwraps a key, looks that it is the one that was wrapped, and then asks for it in
/// the ways that must be refused.
fn comes_back(run: &mut Run<'_>, form: &str, key: &Kept, asked: &UnwrapKey) -> Checked {
    let id = run.id();
    let call = format!("unwrap_key, {form},");
    let created = ok(&call, run.unwrap(&id, asked))?;
    run.made_to_use(&id, &created)?;
    let back = Kept {
        id: id.clone(),
        key: created.key,
        facts: created.facts,
        parameters: asked.parameters.clone(),
    };
    ensure!(
        back.facts.spec == key.facts.spec
            && answers(back.facts.header.as_ref(), asked.header.as_ref())
            && back.facts.check_value == key.facts.check_value,
        "{call} says that the key is {:?}, and the one that was wrapped is {:?}",
        back.facts,
        key.facts
    );
    let same = match (run.bytes_of(key)?, run.bytes_of(&back)?) {
        (Some(one), Some(other)) => Some(one == other),
        _ => run.are_the_same(key, &back)?,
    };
    match same {
        Some(same) => ensure!(
            same,
            "{call} gives another key than the one that was wrapped"
        ),
        None => run.note(format!(
            "{form}: neither key leaves in the clear or encrypts, so the checker did not see \
             whether they are the same"
        )),
    }
    is_one_key(key, &back)?;
    if run.capabilities.labels {
        let again = run.unwrap(&id, asked);
        if let Ok(created) = &again {
            run.made.push((id, created.key.clone()));
        }
        refused(
            &format!("{call} again with the identifier of a key that is there,"),
            again,
            &[ErrorKind::AlreadyExists],
        )?;
    }

    // Said of it, and not so.
    let mut other = asked.clone();
    let bits = if key.facts.spec.length_bits == 256 {
        128
    } else {
        256
    };
    other.spec = Some(KeySpec::new(KeyClass::Symmetric, Some(aes()), bits));
    let what = format!("{call} of a key that is said to have another length,");
    run.not_unwrapped(&what, &other, &[ErrorKind::BadParameters])?;
    if let Some(header) = &key.facts.header
        && !matches!(asked.with, UnwrapWith::Rsa { .. })
    {
        let mut other = asked.clone();
        let mut header = header.clone();
        header.version_number = "77".to_owned();
        other.header = Some(header);
        let what = format!("{call} of a key that is said to have another header,");
        run.not_unwrapped(&what, &other, &[ErrorKind::BadParameters])?;
    }
    Ok(())
}

/// Every wrapped key that is not whole fails in one way.
fn does_not_open(
    run: &mut Run<'_>,
    form: &str,
    asked: &UnwrapKey,
    wrong: Vec<(&str, Vec<u8>)>,
) -> Checked {
    let mut failures = Vec::new();
    for (what, bytes) in wrong {
        let mut other = asked.clone();
        // Of what does not open nothing is known, and nothing is said against it.
        (other.wrapped, other.header) = (bytes, None);
        let what = format!("unwrap_key, {form}, {what},");
        failures.extend(run.not_unwrapped(&what, &other, &[ErrorKind::CryptoFailure])?);
    }
    ensure!(
        failures.windows(2).all(|two| two[0] == two[1]),
        "how a wrapped key does not open ({form}) says why, which helps who is guessing"
    );
    Ok(())
}

fn in_a_key_block(run: &mut Run<'_>, key: &Kept, kek: &Kept) -> Checked {
    let form = "in a key block";
    let is_in = |forms: &[WrapForm]| forms.contains(&WrapForm::KeyBlock);
    if !is_in(&run.capabilities.wraps) {
        run.note("the backend takes key blocks and gives none: the checker makes none");
        return Ok(());
    }
    if key.facts.header.is_none() {
        let answer = run.wrap(key, &kek.wraps());
        run.note("the keys of the backend have no header, so it has nothing to put in a key block");
        return refused(
            "wrap_key, in a key block, of a key that has no header,",
            answer,
            &[ErrorKind::UnsupportedParameters],
        );
    }
    ensure!(
        key.facts.wrappable,
        "the facts of a key do not say that it leaves wrapped, and it was made to leave"
    );
    let wrapped = ok("wrap_key, in a key block,", run.wrap(key, &kek.wraps()))?;
    let Some(block) = KeyBlock::read(&wrapped.bytes) else {
        return fail("wrap_key gave what is not a key block of ASC X9.143");
    };
    ensure!(
        block.algorithm == 'A' && Some(&block.header) == wrapped.header.as_ref(),
        "the key block says that the key is {block:?}, and the answer of wrap_key that it says \
         {:?}",
        wrapped.header
    );
    let has = key.facts.header.as_ref();
    ensure!(
        has.is_none_or(|has| block.header.gives_no_more_than(has)),
        "the key block says that the key is {block:?}, which is more than its facts: {:?}",
        key.facts
    );
    let again = ok("wrap_key, a second time,", run.wrap(key, &kek.wraps()))?;
    if again.bytes == wrapped.bytes {
        run.note("two key blocks of one key are the same: the length of a shorter key shows");
    }

    // One that is to do less where it goes.
    if has.is_some_and(|has| has.mode_of_use == 'B') {
        let mut request = WrapKey::new(kek.wraps());
        request.mode_of_use = Some('E');
        let answer = run
            .backend
            .wrap_key(&run.ctx(), &key.id, &key.key, &request);
        let lacks = |error: &BackendError| error.kind == ErrorKind::UnsupportedParameters;
        if answer.as_ref().is_err_and(lacks) {
            run.note(
                "the backend makes no key block with a narrower mode of use than that of the key",
            );
        } else {
            let less = ok("wrap_key, with a narrower mode of use,", answer)?;
            let read = KeyBlock::read(&less.bytes);
            let mode = read.map(|block| block.header.mode_of_use);
            ensure!(
                matches!(mode, Some('E' | 'D'))
                    && less
                        .header
                        .is_some_and(|header| Some(header.mode_of_use) == mode),
                "wrap_key gave a key block with the mode of use {mode:?}, and it was asked to say less"
            );
        }
    }

    // With a key that is for something else, and with none.
    let refuses = [
        ErrorKind::UnsupportedParameters,
        ErrorKind::BadParameters,
        ErrorKind::Denied,
    ];
    let answer = run.wrap(key, &key.wraps());
    refused(
        "wrap_key, with a key that is not for wrapping,",
        answer,
        &refuses,
    )?;
    let gone = run.aes_for(
        CryptographicUsageMask::WRAP_KEY,
        &KeyBlockHeader::new("K0", 'E'),
        false,
    )?;
    if run.capabilities.storage == Storage::Resident {
        if run.keeps(Tag::State) {
            let revoke = compromised();
            let done = run
                .backend
                .set_state(&run.ctx(), &gone.id, &gone.key, &revoke);
            ok("set_state", done)?;
        }
        let destroyed = run.backend.destroy_key(&run.ctx(), &gone.id, &gone.key);
        ok("destroy_key", destroyed)?;
        let answer = run.wrap(key, &gone.wraps());
        refused(
            "wrap_key, with a key that was destroyed,",
            answer,
            &[ErrorKind::BadParameters],
        )?;
    }

    if !is_in(&run.capabilities.unwraps) {
        run.note("the backend gives key blocks and takes none: the checker did not open one");
        return Ok(());
    }
    let changed = |at: usize| {
        let mut bytes = wrapped.bytes.clone();
        bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
        bytes
    };
    let mut mode = wrapped.bytes.clone();
    mode[8] = b'N';
    let wrong = vec![
        ("with its MAC changed", changed(wrapped.bytes.len() - 1)),
        ("with the key changed", changed(block.written.len())),
        ("with its mode of use changed", mode),
        ("with nothing after its header", {
            let written = &block.written[5..];
            format!("{}{:04}{written}", block.version, block.written.len()).into_bytes()
        }),
        ("that is not one", b"not a key block".to_vec()),
    ];
    let asked = request(key, kek.unwraps(), wrapped.clone());
    does_not_open(run, form, &asked, wrong)?;
    comes_back(run, form, key, &asked)?;
    // The client may say nothing of it: the block does.
    let mut silent = asked;
    let header = silent.header.take();
    silent.spec = None;
    let id = run.id();
    let created = run.unwrap(&id, &silent);
    let created = ok(
        "unwrap_key, of a key block of which nothing is said,",
        created,
    )?;
    run.made.push((id, created.key));
    ensure!(
        created.facts.spec == key.facts.spec
            && answers(created.facts.header.as_ref(), header.as_ref()),
        "unwrap_key, of a key block of which nothing is said, says that it is {:?}",
        created.facts
    );
    Ok(())
}

fn as_kept(run: &mut Run<'_>, key: &Kept) -> Checked {
    let form = "as the backend keeps it";
    let wrapped = ok(&format!("wrap_key, {form},"), {
        run.wrap(key, &WrapWith::AsKept)
    })?;
    if !run.capabilities.unwraps.contains(&WrapForm::AsKept) {
        run.note("the backend gives a key as it keeps it, and does not take it back");
        return Ok(());
    }
    let asked = request(key, UnwrapWith::AsKept, wrapped);
    comes_back(run, form, key, &asked)
}

/// The checker does the other side with OpenSSL, if a key leaves in the clear or has a
/// check value: without either nobody can tell which key it is.
fn with_rsa(run: &mut Run<'_>, key: &Kept, bytes: Option<&[u8]>) -> Checked {
    let form = "with RSA";
    let way = rsa_way(&run.capabilities);
    let parameters = undone_by(&way);
    if run.capabilities.wraps.contains(&WrapForm::Rsa) {
        let pair = own(KeyKind::Rsa.generate())?;
        let with = WrapWith::Rsa {
            public_key: own(pair.public_key_to_der())?,
            parameters: parameters.clone(),
        };
        let wrapped = ok("wrap_key, with RSA,", run.wrap(key, &with))?;
        let clear = own(opened(&pair, &way, &wrapped.bytes))?;
        let Some(clear) = clear else {
            return fail("what wrap_key gives with RSA does not open with the private key");
        };
        let check = key.facts.check_value.as_ref();
        let by_check = match check {
            Some(check) => checked_by(&clear, (Some(aes()), check.method))?
                .map(|right| right.starts_with(&check.value)),
            None => None,
        };
        let same = bytes.map(|bytes| bytes == clear).or(by_check);
        ensure!(
            same != Some(false) && clear.len() * 8 == key.facts.spec.length_bits as usize,
            "what wrap_key gives with RSA is not the bytes of the key"
        );
        if same.is_none() {
            run.note(
                "with RSA the checker saw the length of the key alone: nothing says which it is",
            );
        }
    }

    if !run.capabilities.unwraps.contains(&WrapForm::Rsa) {
        return Ok(());
    }
    let spec = KeyKind::Rsa.spec();
    if !run.declares_for(Call::CreateKeyPair, &spec) {
        run.note("the backend unwraps with RSA and makes no pair of 2048 bits: it was not tried");
        return Ok(());
    }
    let pair = Way::new(CryptographicUsageMask::UNWRAP_KEY, parameters.clone());
    let id = run.id();
    let answer = run.ask(
        &run.ctx(),
        &id,
        (Call::CreateKeyPair, &spec, &pair),
        false,
        None,
    );
    let created = ok("create_key_pair, of a key that unwraps,", answer)?;
    run.made_to_use(&id, &created)?;
    let public = public_half(KeyKind::Rsa, "create_key_pair", &created.facts)?;
    let known = pattern(key.facts.spec.length_bits / 8);
    run.backend.hide("the material of a wrapped key", &known);
    let Some(wrapped) = sealed(&public, &way, None, &known)? else {
        run.note(format!("the checker does not know OAEP with {}", way.hash));
        return Ok(());
    };
    let mut changed = wrapped.clone();
    changed[255] ^= 1;
    let with = UnwrapWith::Rsa {
        id,
        key: created.key,
        parameters,
    };
    let asked = request(key, with, Wrapped::new(wrapped));
    does_not_open(run, form, &asked, vec![("with a bit changed", changed)])?;
    let id = run.id();
    let created = ok("unwrap_key, with RSA,", run.unwrap(&id, &asked))?;
    run.made_to_use(&id, &created)?;
    let back = Kept {
        id,
        key: created.key,
        facts: created.facts,
        parameters: asked.parameters.clone(),
    };
    ensure!(
        back.facts.spec == key.facts.spec
            && answers(back.facts.header.as_ref(), asked.header.as_ref()),
        "unwrap_key, with RSA, says that the key is {:?}, and it was asked for as {asked:?}",
        back.facts
    );
    if let Some(bytes) = run.bytes_of(&back)? {
        ensure!(
            bytes == known,
            "unwrap_key, with RSA, gives another key than the one that was wrapped"
        );
    } else if let Some(check) = &back.facts.check_value {
        let right = checked_by(&known, (Some(aes()), check.method))?;
        ensure!(
            right.is_none_or(|right| right.starts_with(&check.value)),
            "unwrap_key, with RSA, gives another key than the one that was wrapped"
        );
    }
    Ok(())
}

/// *AES Key Wrap with Padding* (RFC 5649) with OpenSSL and a key of 256 bits. `None`: it
/// does not open.
fn wrap_pad(key: &[u8], data: &[u8], wraps: bool) -> Option<Vec<u8>> {
    let mut ctx = CipherCtx::new().ok()?;
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    let cipher = openssl::cipher::Cipher::aes_256_wrap_pad();
    match wraps {
        true => ctx.encrypt_init(Some(cipher), Some(key), None).ok()?,
        false => ctx.decrypt_init(Some(cipher), Some(key), None).ok()?,
    }
    if !wraps && (data.len() < 16 || !data.len().is_multiple_of(8)) {
        return None;
    }
    // OpenSSL erases as many bytes as came when a key does not open, which is more than what
    // would be in it: the room is for all of them.
    let mut out = vec![0; data.len() + 16];
    let bytes = ctx.cipher_update(data, Some(&mut out)).ok()?;
    out.truncate(bytes);
    Some(out)
}

/// The key that private keys are wrapped with, and its bytes if the checker brought it.
struct Wraps {
    id: ObjectId,
    key: KeyRef,
    known: Option<[u8; 32]>,
}

impl Wraps {
    fn with(&self) -> WrapWith {
        WrapWith::Pkcs8 {
            id: self.id.clone(),
            key: self.key.clone(),
        }
    }
}

/// Private keys under an AES key. The checker does the other side with OpenSSL if the backend
/// takes a key that it knows to wrap with.
fn in_pkcs8(run: &mut Run<'_>, symmetric: &Kept) -> Checked {
    let is_in = |forms: &[WrapForm]| forms.contains(&WrapForm::Pkcs8);
    let wraps = is_in(&run.capabilities.wraps);
    if !wraps && !is_in(&run.capabilities.unwraps) {
        return Ok(());
    }
    let both = CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY;
    let spec = KeySpec::new(KeyClass::Symmetric, Some(aes()), 256);
    let known = sha256(b"the key that the checker wraps private keys with");
    let id = run.id();
    let brought = run.declares_for(Call::ImportKey, &spec).then(|| {
        let material = Material::clear(KeyClass::Symmetric, known);
        let request = ImportKey::new(id.clone(), spec, both, false, material);
        run.backend.import_key(&run.ctx(), &request)
    });
    let kek = match brought {
        Some(Ok(created)) => {
            run.backend.hide("the material of a key that wraps", &known);
            run.made_to_use(&id, &created)?;
            Wraps {
                id,
                key: created.key,
                known: Some(known),
            }
        }
        _ => {
            run.note(
                "the backend takes no key to wrap with, so nobody read what it gives in PKCS#8",
            );
            let kek = run.aes_for(both, &KeyBlockHeader::new("K0", 'B'), false)?;
            Wraps {
                id: kek.id,
                key: kek.key,
                known: None,
            }
        }
    };
    if wraps {
        let answer = run.wrap(symmetric, &kek.with());
        let refuses = [ErrorKind::UnsupportedParameters, ErrorKind::BadParameters];
        refused("wrap_key, in PKCS#8, of a symmetric key,", answer, &refuses)?;
    }
    let mut tried = false;
    for kind in KeyKind::ALL {
        let of = if wraps {
            Call::WrapKey
        } else {
            Call::UnwrapKey
        };
        let calls = [Call::ImportKey, Call::CreateKeyPair];
        let mut calls = calls.into_iter();
        let made = calls.find(|call| run.declares_for(*call, &kind.spec()));
        if let Some(call) = made.filter(|_| run.declares_for(of, &kind.spec())) {
            tried = true;
            a_private_key(run, (kind, call), &kek, symmetric)?;
        }
    }
    if !tried {
        run.note("no private key that the checker knows is wrapped in PKCS#8: it was not tried");
    }
    Ok(())
}

fn a_private_key(
    run: &mut Run<'_>,
    (kind, call): (KeyKind, Call),
    kek: &Wraps,
    symmetric: &Kept,
) -> Checked {
    let form = "in PKCS#8";
    let name = kind.name();
    let spec = kind.spec();
    let made = |run: &mut Run<'_>, extractable| -> Result<Kept, Stop> {
        let id = run.id();
        let material = match call {
            Call::ImportKey => {
                let pkcs8 = own(own(kind.generate())?.private_key_to_pkcs8())?;
                Some(Material::clear(KeyClass::Private, pkcs8))
            }
            _ => None,
        };
        let (way, answer) = run.ask_each_way(
            &run.ctx(),
            &id,
            (call, &spec),
            extractable,
            material.as_ref(),
        );
        let created = ok(&format!("a private key of {name} to wrap,"), answer)?;
        run.made_to_use(&id, &created)?;
        Ok(Kept {
            id,
            key: created.key,
            facts: created.facts,
            parameters: way.parameters,
        })
    };
    if !run.capabilities.wraps.contains(&WrapForm::Pkcs8) {
        run.note("the backend takes private keys in PKCS#8 and gives none: the checker makes none");
        return Ok(());
    }
    let key = made(run, true)?;
    ensure!(
        key.facts.wrappable,
        "the facts of a private key of {name} do not say that it leaves wrapped, and it was made to \
         leave"
    );
    let what = format!("wrap_key, {form}, of a key of {name},");
    let wrapped = ok(&what, run.wrap(&key, &kek.with()))?;
    ensure!(
        wrapped.header.is_none(),
        "{what} answers a header, and PKCS#8 has no place for one"
    );
    let public = public_half(kind, "the creation", &key.facts)?;
    if let Some(known) = &kek.known {
        let clear = wrap_pad(known, &wrapped.bytes, false);
        // The library takes other forms for one: a PrivateKeyInfo is its version, 0, and then a
        // structure that says the algorithm.
        let is_one = |clear: &Vec<u8>| {
            let after = |bytes: usize| clear.get(bytes..).unwrap_or_default();
            (2..6).any(|bytes| after(bytes).starts_with(&[2, 1, 0, 0x30]))
        };
        let clear = clear.filter(is_one);
        let clear = clear.and_then(|clear| PKey::private_key_from_pkcs8(&clear).ok());
        ensure!(
            clear.is_some_and(|clear| clear.public_eq(&public)),
            "{what} gives what is not the PKCS#8 of that key"
        );
    }
    let kept = made(run, false)?;
    ensure!(
        !kept.facts.wrappable,
        "a private key made with extractable: false says in its facts that it leaves wrapped"
    );
    refused(
        "wrap_key, in PKCS#8, of a private key that was made to stay,",
        run.wrap(&kept, &kek.with()),
        &[ErrorKind::NotExtractable],
    )?;
    let with = WrapWith::Pkcs8 {
        id: symmetric.id.clone(),
        key: symmetric.key.clone(),
    };
    refused(
        "wrap_key, in PKCS#8, with a key that is not for wrapping,",
        run.wrap(&key, &with),
        &[
            ErrorKind::UnsupportedParameters,
            ErrorKind::BadParameters,
            ErrorKind::Denied,
        ],
    )?;
    if !run.capabilities.unwraps.contains(&WrapForm::Pkcs8) {
        run.note("the backend gives private keys in PKCS#8 and takes none");
        return Ok(());
    }

    let mut changed = wrapped.bytes.clone();
    changed[9] ^= 1;
    let from = UnwrapWith::Pkcs8 {
        id: kek.id.clone(),
        key: kek.key.clone(),
    };
    let asked = request(&key, from, wrapped);
    let mut wrong = vec![
        ("with a bit changed", changed),
        ("that is not one", b"not wrapped at all".to_vec()),
    ];
    if let Some(known) = &kek.known {
        let nothing = wrap_pad(known, b"what is no private key", true);
        wrong.extend(nothing.map(|nothing| ("that is no private key", nothing)));
        let mixed = own(half_of_another(&public))?;
        let mixed = mixed.and_then(|mixed| wrap_pad(known, &mixed, true));
        wrong.extend(mixed.map(|mixed| ("whose public half is that of another key", mixed)));
    }
    does_not_open(run, form, &asked, wrong)?;
    let id = run.id();
    let what = format!("unwrap_key, {form}, of a key of {name},");
    let created = ok(&what, run.unwrap(&id, &asked))?;
    run.made_to_use(&id, &created)?;
    let back = public_half(kind, "unwrap_key", &created.facts)?;
    ensure!(
        back.public_eq(&public),
        "{what} gives another key than the one that was wrapped"
    );
    if run.capabilities.labels {
        let again = run.unwrap(&id, &asked);
        refused(
            &format!("{what} again with the identifier of a key that is there,"),
            again,
            &[ErrorKind::AlreadyExists],
        )?;
    }
    let mut other = asked;
    other.spec = Some(KeySpec::new(
        KeyClass::Private,
        Some(CryptographicAlgorithm::Rsa.into()),
        3072,
    ));
    let what = format!("{what} that is said to be another,");
    run.not_unwrapped(&what, &other, &[ErrorKind::BadParameters])?;
    Ok(())
}

/// The PKCS#8 of a private key that says it is of this public one, and is not. `None`: its format
/// has no place for the public half, or whoever reads it makes it.
fn half_of_another(public: &PKey<Public>) -> Result<Option<Vec<u8>>, openssl::error::ErrorStack> {
    let key = match public.id() {
        Id::EC => {
            let ec = public.ec_key()?;
            let other = EcKey::generate(ec.group())?;
            let (group, d) = (ec.group(), other.private_key());
            PKey::from_ec_key(EcKey::from_private_components(group, d, ec.public_key())?)?
        }
        Id::RSA => {
            let rsa = public.rsa()?;
            let small = |number| openssl::bn::BigNum::from_u32(number);
            let (n, e) = (rsa.n().to_owned()?, rsa.e().to_owned()?);
            let (d, p, q) = (small(3)?, small(5)?, small(7)?);
            let of = (small(3)?, small(3)?, small(3)?);
            PKey::from_rsa(Rsa::from_private_components(
                n, e, d, p, q, of.0, of.1, of.2,
            )?)?
        }
        _ => return Ok(None),
    };
    key.private_key_to_pkcs8().map(Some)
}

/// Opens with OpenSSL what was encrypted with OAEP. `None`: it does not open.
fn opened(
    key: &PKey<Private>,
    way: &Oaep,
    data: &[u8],
) -> Result<Option<Vec<u8>>, openssl::error::ErrorStack> {
    let md = |named: Enumerated<HashingAlgorithm>| match named.known() {
        Some(HashingAlgorithm::Sha1) => Md::sha1(),
        Some(HashingAlgorithm::Sha224) => Md::sha224(),
        Some(HashingAlgorithm::Sha384) => Md::sha384(),
        Some(HashingAlgorithm::Sha512) => Md::sha512(),
        _ => Md::sha256(),
    };
    let mut ctx = PkeyCtx::new(key)?;
    ctx.decrypt_init()?;
    ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
    ctx.set_rsa_oaep_md(md(way.hash))?;
    ctx.set_rsa_mgf1_md(md(way.mask_hash))?;
    let mut clear = Vec::new();
    Ok(ctx
        .decrypt_to_vec(data, &mut clear)
        .is_ok()
        .then_some(clear))
}
