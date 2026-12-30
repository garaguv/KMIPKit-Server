//! Check 23: a key that is made of its parts is their exclusive or, and a part does nothing else.
//! It came with contract 0.5.

use crate::joined;
use crate::key_block::{KEK_BYTES, sealed};
use kmipkit_plugin::{JoinKey, KeyBlockHeader, KeyPart, UnwrapKey, UnwrapWith, WrapForm};

use super::brought::{BY_WHAT_THEY_DO, How, Known};
use super::derived::{right, symmetric, twins};
use super::wrapped::Kept;
use super::*;

const TDES: CryptographicAlgorithm = CryptographicAlgorithm::TripleDes;

/// What a key says, or its part with this number.
fn header(usage: &str, number: usize, extractable: bool) -> KeyBlockHeader {
    let mut header = KeyBlockHeader::new(usage, 'B');
    if number > 0 {
        header.version_number = format!("c{number}");
    }
    header.exportability = if extractable { 'E' } else { 'N' };
    header
}

/// The bytes of a part that the checker knows, another for each number.
fn known_part(spec: &KeySpec, number: usize) -> Vec<u8> {
    let is_des = spec.algorithm == Some(TDES.into());
    let bytes = match is_des {
        true => spec.length_bits / 56 * 8,
        false => spec.length_bits / 8,
    };
    let number = u8::try_from(number).unwrap_or(0);
    let mut all = pattern(bytes);
    for (at, byte) in (0_u8..).zip(all.iter_mut()) {
        // Of 3DES, with halves that differ from each other in another way in each part.
        *byte = byte.wrapping_mul(2 * number + 1) ^ (at / 8 * number) << 4;
        if is_des {
            *byte ^= u8::from(byte.count_ones().is_multiple_of(2));
        }
    }
    all
}

/// How a part that the checker knows gets to the backend.
#[derive(Clone, Copy)]
enum Comes<'a> {
    Clear,
    /// In a key block, under this key of the backend, whose bytes are [`kek_bytes`].
    InABlock(&'a Kept),
}

impl Comes<'_> {
    fn text(self) -> &'static str {
        match self {
            Comes::Clear => How::Clear.text(),
            Comes::InABlock(_) => "with parts that the checker brought in a key block",
        }
    }
}

/// The key that the checker wraps parts under.
fn kek_bytes() -> [u8; KEK_BYTES] {
    let mut bytes = [0x5B; KEK_BYTES];
    bytes.iter_mut().zip(1..).for_each(|(byte, at)| *byte ^= at);
    bytes
}

/// That key in the backend: in the clear or, if it does not take it so, under RSA. `None`: it takes it in no way, or opens
/// no key block.
fn kek(run: &mut Run<'_>) -> Result<Option<Kept>, Stop> {
    let opens = run.capabilities.unwraps.contains(&WrapForm::KeyBlock);
    let spec = symmetric(CryptographicAlgorithm::Aes, 256);
    let way = Way {
        usage: CryptographicUsageMask::UNWRAP_KEY,
        parameters: Vec::new(),
    };
    for how in [How::Clear, How::WithRsa] {
        if !opens || !run.brings_so(&spec, how) {
            continue;
        }
        let id = run.id();
        let mut header = KeyBlockHeader::new("K0", 'D');
        header.exportability = 'N';
        let known = Known {
            spec: &spec,
            bytes: &kek_bytes(),
            way: &way,
            header: Some(header),
            extractable: false,
            how,
        };
        if let Ok(created) = run.bring(&id, &known)? {
            run.made_to_use(&id, &created)?;
            return Ok(Some(kept(id, created)));
        }
    }
    Ok(None)
}

/// A part that is to be in the backend: with these bytes or, with none, one that it makes.
struct Part<'a> {
    number: usize,
    usage: &'a str,
    extractable: bool,
    bytes: Option<(&'a [u8], Comes<'a>)>,
}

impl<'a> Part<'a> {
    fn new(number: usize, bytes: Option<(&'a [u8], Comes<'a>)>) -> Part<'a> {
        Part {
            number,
            usage: "D0",
            extractable: true,
            bytes,
        }
    }
}

fn kept(id: ObjectId, created: Created) -> Kept {
    Kept {
        id,
        key: created.key,
        facts: created.facts,
        parameters: Vec::new(),
    }
}

fn part_or_why(
    run: &mut Run<'_>,
    spec: &KeySpec,
    part: &Part<'_>,
) -> Result<Result<Kept, BackendError>, Stop> {
    let id = run.id();
    let header = header(part.usage, part.number, part.extractable);
    let way = Way {
        usage: CryptographicUsageMask::default(),
        parameters: Vec::new(),
    };
    let created = match part.bytes {
        Some((bytes, Comes::InABlock(kek))) => {
            let Some(block) = sealed(&kek_bytes(), &header, spec, bytes) else {
                return fail("the checker did not make the key block of a part");
            };
            run.backend.hide("a part of a key", bytes);
            let with = UnwrapWith::KeyBlock {
                id: kek.id.clone(),
                key: kek.key.clone(),
            };
            let (class, leaves) = (KeyClass::Symmetric, part.extractable);
            let mut request = UnwrapKey::new(id.clone(), class, way.usage, leaves, with, block);
            request.spec = Some(spec.clone());
            request.header = Some(header.clone());
            run.backend.unwrap_key(&run.ctx(), &request)
        }
        Some((bytes, Comes::Clear)) => {
            let known = Known {
                spec,
                bytes,
                way: &way,
                header: Some(header.clone()),
                extractable: part.extractable,
                how: How::Clear,
            };
            run.bring(&id, &known)?
        }
        None => {
            let mut new = CreateKey::new(id.clone(), spec.clone(), way.usage, part.extractable);
            new.header = Some(header.clone());
            run.backend.create_key(&run.ctx(), &new)
        }
    };
    let created = match created {
        Ok(created) => created,
        Err(error) => return Ok(Err(error)),
    };
    run.made_to_use(&id, &created)?;
    let said = created.facts.header.as_ref();
    ensure!(
        said.is_some_and(|said| said.answers(&header)),
        "a part of a key was made with the header {header:?}, and its facts say {said:?}"
    );
    Ok(Ok(kept(id, created)))
}

fn part(run: &mut Run<'_>, spec: &KeySpec, asked: &Part<'_>) -> Result<Kept, Stop> {
    let part = part_or_why(run, spec, asked)?;
    ok("a part of a key", part)
}

fn join(
    run: &mut Run<'_>,
    id: &ObjectId,
    spec: &KeySpec,
    parts: &[&Kept],
) -> Result<Kept, BackendError> {
    let mut new = CreateKey::new(id.clone(), spec.clone(), usage(), true);
    // As far as its parts go, and no further.
    let exports = |part: &&Kept| {
        part.facts
            .header
            .as_ref()
            .is_some_and(|it| it.is_exportable())
    };
    new.header = Some(header("D0", 0, parts.iter().all(exports)));
    let parts = parts.iter().map(|part| KeyPart {
        id: part.id.clone(),
        key: part.key.clone(),
    });
    let mut request = JoinKey::new(new, parts.collect());
    // One that fixes how a key is used has to be told how.
    let mut ways = ways_of(spec).into_iter().map(|way| way.parameters);
    loop {
        match (run.backend.join_key(&run.ctx(), &request), ways.next()) {
            (Err(error), Some(way)) if error.kind == ErrorKind::UnsupportedParameters => {
                request.new.parameters = way;
            }
            (Err(error), _) => return Err(error),
            (Ok(created), _) => {
                run.made.push((id.clone(), created.key.clone()));
                let mut key = kept(id.clone(), created);
                key.parameters = request.new.parameters;
                return Ok(key);
            }
        }
    }
}

/// Activates a key that was joined, as the server does before it uses one.
fn in_use(run: &mut Run<'_>, key: &Kept) -> Checked {
    let created = Created::new(key.key.clone(), key.facts.clone());
    run.made_to_use(&key.id, &created)
}

pub(super) fn joined_keys(run: &mut Run<'_>) -> Checked {
    if !run.declares(Call::JoinKey) {
        return skip("join_key is not declared");
    }
    ensure!(
        run.capabilities.headers,
        "join_key is declared and headers is not: nothing would say which part each one is"
    );
    let before = run.backend.looked().shown.len();
    let mut tried = 0;
    for spec in [
        symmetric(CryptographicAlgorithm::Aes, 256),
        symmetric(CryptographicAlgorithm::Aes, 128),
        symmetric(TDES, 112),
        symmetric(TDES, 168),
    ] {
        if run.declares_for(Call::JoinKey, &spec) {
            tried += u32::from(one_kind(run, &spec)?);
        }
    }
    let shown = run.backend.looked().shown[before..].join("; ");
    ensure!(shown.is_empty(), "{shown}");
    match tried {
        0 => not_tried("the backend joins no key of AES or of 3DES of which it has the parts"),
        _ => Ok(()),
    }
}

/// Whether it was tried.
fn one_kind(run: &mut Run<'_>, spec: &KeySpec) -> Result<bool, Stop> {
    let name = named(spec);
    let bytes: Vec<Vec<u8>> = (1..=3).map(|number| known_part(spec, number)).collect();
    // With parts that the checker knows, in the clear or in a key block; or, if the backend takes
    // none, with those it makes.
    let kek = kek(run)?;
    let mut ways = Vec::new();
    ways.extend(
        run.declares_for(Call::ImportKey, spec)
            .then_some(Comes::Clear),
    );
    let opens = run.declares_for(Call::UnwrapKey, spec);
    ways.extend(kek.as_ref().filter(|_| opens).map(Comes::InABlock));
    let mut first = None;
    for way in ways {
        let asked = Part::new(1, Some((&bytes[0], way)));
        match part_or_why(run, spec, &asked)? {
            Ok(part) => {
                first = Some((part, way));
                break;
            }
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => {}
            refused => return ok("a part of a key that the checker knows", refused).map(|_| true),
        }
    }
    let way = first.as_ref().map(|(_, way)| *way);
    let known = way.is_some();
    if !known && !run.declares_for(Call::CreateKey, spec) {
        run.note(format!(
            "{name}: the backend makes no part of one, and it was not tried"
        ));
        return Ok(false);
    }
    run.note(format!(
        "{name}: tried {}",
        way.map_or(BY_WHAT_THEY_DO, Comes::text)
    ));
    let of = |number: usize| way.map(|way| (&bytes[number - 1][..], way));
    let one = match first {
        Some((first, _)) => first,
        None => part(run, spec, &Part::new(1, None))?,
    };
    let two = part(run, spec, &Part::new(2, of(2)))?;
    let three = part(run, spec, &Part::new(3, of(3)))?;
    let all = [&one, &two, &three];

    let id = run.id();
    let key = join(run, &id, spec, &all);
    let key = ok(&format!("join_key, of three parts of {name},"), key)?;
    in_use(run, &key)?;
    ensure!(
        key.facts.spec == *spec,
        "join_key was asked for {spec:?}, and its facts say {:?}",
        key.facts.spec
    );
    let said = key.facts.header.as_ref();
    ensure!(
        said.is_some_and(|said| said.answers(&header("D0", 0, true))),
        "join_key was asked for a key whose key block says D0, B, 00 and E, and its facts say {said:?}"
    );
    is_right(run, spec, &key, &all, known.then_some(&bytes[..]))?;
    if run.capabilities.labels {
        let again = join(run, &id, spec, &all);
        refused(
            "join_key, again with the identifier of a key that is there,",
            again,
            &[ErrorKind::AlreadyExists],
        )?;
    }

    // What are not its parts, each in its place.
    let mut of_a_kek = Part::new(2, of(2));
    of_a_kek.usage = "K0";
    let of_a_kek = part(run, spec, &of_a_kek)?;
    let wrong = vec![
        ("parts in another order", vec![&two, &one]),
        ("the parts one and three", vec![&one, &three]),
        ("a part twice", vec![&one, &one]),
        ("a part of a key with another usage", vec![&one, &of_a_kek]),
        ("a whole key", vec![&one, &key]),
    ];
    for (what, parts) in wrong {
        let id = run.id();
        let answer = join(run, &id, spec, &parts);
        let what = format!("join_key, of {what},");
        let kinds = [ErrorKind::BadParameters, ErrorKind::UnsupportedParameters];
        refused(&what, answer, &kinds)?;
        if run.declares(Call::FindKey) {
            run.left_nothing(&id, &what)?;
        }
    }

    // What a backend may not see: the server looks at the parts too.
    let twin = match known {
        true => Some(part(run, spec, &Part::new(2, of(1)))?),
        false => None,
    };
    if let Some(twin) = &twin {
        let id = run.id();
        let answer = join(run, &id, spec, &[&one, twin]);
        let sees = one.facts.fingerprint.is_some();
        ensure!(
            !(answer.is_ok() && sees),
            "join_key, of two parts with the same bytes, which have one fingerprint, succeeded"
        );
        if answer.is_ok() {
            run.note(format!(
                "{name}: two parts with the same bytes are joined, and cancel each other"
            ));
        }
    }
    // Joined with the first, it leaves a key of DES, twice.
    let is_des = spec.algorithm == Some(TDES.into());
    let changed: Vec<u8> = bytes[0].iter().map(|byte| byte ^ 0x30).collect();
    let weak = match known && is_des {
        true => Some(part(
            run,
            spec,
            &Part::new(2, way.map(|way| (&changed[..], way))),
        )?),
        false => None,
    };
    if let Some(weak) = &weak {
        let id = run.id();
        if join(run, &id, spec, &[&one, weak]).is_ok() {
            run.note(format!(
                "{name}: a key is made that has the same key of DES twice"
            ));
        }
    }

    // A part does nothing.
    if run.declares_for(Call::Crypt, spec) {
        for way in modes() {
            let request = Crypt::new(Direction::Encrypt, &way.parameters, &[7; 48]);
            let answer = run.backend.crypt(&run.ctx(), &one.id, &one.key, &request);
            ensure!(answer.is_err(), "crypt, with a part of a key, succeeded");
        }
    }

    // Of parts that were made to stay.
    let mut stay = Vec::new();
    for number in 1..=2 {
        let mut stays = Part::new(number, of(number));
        stays.extractable = false;
        stay.push(part(run, spec, &stays)?);
    }
    let id = run.id();
    let made = join(run, &id, spec, &[&stay[0], &stay[1]]);
    let made = ok("join_key, of parts that stay,", made)?;
    ensure!(
        !made.facts.leaves(),
        "join_key makes a key that leaves of parts that were made to stay"
    );
    Ok(true)
}

/// Whether the key is the exclusive or of its parts, as far as it is seen.
fn is_right(
    run: &mut Run<'_>,
    spec: &KeySpec,
    key: &Kept,
    parts: &[&Kept; 3],
    bytes: Option<&[Vec<u8>]>,
) -> Checked {
    let seen = match bytes {
        Some(bytes) => {
            let bytes: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
            let expected = joined(spec, &bytes)
                .or_else(|error| fail(format!("the checker did not join: {error}")))?;
            right(run, key, &expected)?
        }
        // The same parts make the same key, and with one less it is another.
        None => {
            let mut seen = Vec::new();
            for (parts, same) in [(&parts[..], true), (&parts[..2], false)] {
                let id = run.id();
                let made = ok("join_key, again,", join(run, &id, spec, parts))?;
                in_use(run, &made)?;
                let is = twins(run, key, &made)?;
                seen.push(is.map(|is| is == same));
            }
            match seen.contains(&Some(false)) {
                true => Some(false),
                false => seen.into_iter().collect::<Option<Vec<_>>>().map(|_| true),
            }
        }
    };
    ensure!(
        seen != Some(false),
        "join_key gives a key that is not the exclusive or of its parts"
    );
    if seen.is_none() {
        let name = named(spec);
        run.note(format!(
            "{name}: the key does not leave in the clear, encrypts nothing and has no check value, so \
             the checker did not see which it is"
        ));
    }
    Ok(())
}
