//! The endurance part, checks 16 to 20: many calls, short deadlines, long
//! data that nobody ends, a backend that goes away, and what grows.
//!
//! It is played when the author says how long it may take
//! ([`Options::endurance`]). A machine that is slow fails nothing: what is
//! slow is measured and said in a note. What fails is what the contract
//! promises: a right answer, a deadline, a place that is free again, an
//! error that is the one it asks for.

use super::*;
use std::panic::{self, AssertUnwindSafe};

use crate::Process;

/// The checks of this part, by which its time is divided.
const PARTS: u32 = 5;
/// How long after its deadline a call may answer. A lot: a machine that does
/// other things is late too.
const LATE: Duration = Duration::from_secs(5);
/// A backend that comes back is waited for at least this long.
const RETURN: Duration = Duration::from_secs(30);
/// The most long data the checker leaves half way.
const MOST_LEFT: usize = 300;
/// The times the process is measured, once it is warm.
const ROUNDS: usize = 8;
/// The fewest times that say something, if there is no time for them all.
const FEWEST_ROUNDS: usize = 4;
/// Memory that grew less than this in all is not said to grow.
const LITTLE_KB: u64 = 1024;

/// A check of this part. It ends about when it is told, and tries each
/// thing once at least.
type Part = fn(&mut Run<'_>, Instant) -> Checked;

fn play(run: &mut Run<'_>, part: Part) -> Checked {
    let Some(whole) = run.options.endurance else {
        return not_tried(
            "the endurance part was not asked for: Options::endurance says how long it may take",
        );
    };
    let before = run.backend.looked().shown.len();
    let played = part(run, Instant::now() + whole / PARTS);
    // Check 15 has ended: what is shown from there on is said here.
    let shown = run.backend.looked().shown[before..].join("; ");
    if !shown.is_empty() {
        run.note(format!(
            "this check made the backend show a secret: {shown}"
        ));
    }
    if let Err(Stop::Failed(_)) = &played {
        // What it was left like is not the fault of the next check.
        let _ = run.reopen();
    }
    played?;
    ensure!(shown.is_empty(), "{shown}");
    Ok(())
}

pub(super) fn many_calls(run: &mut Run<'_>) -> Checked {
    play(run, calls_together)
}
pub(super) fn deadlines(run: &mut Run<'_>) -> Checked {
    play(run, short_deadlines)
}
pub(super) fn long_data(run: &mut Run<'_>) -> Checked {
    play(run, streams)
}
pub(super) fn away(run: &mut Run<'_>) -> Checked {
    play(run, goes_and_comes_back)
}
pub(super) fn growth(run: &mut Run<'_>) -> Checked {
    play(run, nothing_grows)
}

// --- What they share ----------------------------------------------------------

/// A key, and how it is used.
struct Used {
    made: Made,
    how: How,
}

enum How {
    /// Encrypting, and decrypting what came of it.
    Encrypts(Mode),
    /// Signing. OpenSSL looks at the signature, with the public key.
    Signs(Scheme, PKey<Public>),
    /// Asking for its facts, if the backend does neither with it.
    IsDescribed,
}

impl Used {
    fn mode(&self) -> Option<&Mode> {
        match &self.how {
            How::Encrypts(mode) => Some(mode),
            _ => None,
        }
    }
}

impl Run<'_> {
    /// A new key, ready to be used.
    fn used(&mut self) -> Result<Used, Stop> {
        let made = self.make(false)?;
        let spec = &made.asked;
        let encrypts = spec.algorithm == Some(aes()) && self.declares_for(Call::Crypt, spec);
        let signs =
            made.way.usage == CryptographicUsageMask::SIGN && self.declares_for(Call::Sign, spec);
        let mut hows = Vec::new();
        if encrypts {
            hows.extend(modes().map(How::Encrypts));
        }
        if let Some(kind) = KeyKind::of(spec).filter(|_| signs) {
            let was_said = |scheme: &Scheme| made.way.parameters.contains(&scheme.parameters);
            for scheme in kind.schemes().into_iter().filter(was_said) {
                let public = public_half(kind, "a creation", &made.facts)?;
                hows.push(How::Signs(scheme, public));
            }
        }
        if !hows.is_empty() && self.keeps(Tag::State) {
            let activate =
                self.backend
                    .set_state(&self.ctx(), &made.id, &made.key, &StateChange::Activate);
            ok("set_state, activating the key to use it,", activate)?;
        }
        let mut used = Used {
            made,
            how: How::IsDescribed,
        };
        for how in hows {
            used.how = how;
            match self.once(&self.ctx(), &used, 0) {
                Err(error) if error.kind == ErrorKind::UnsupportedParameters => {
                    used.how = How::IsDescribed;
                }
                other => {
                    let right = ok("using a key", other)?;
                    ensure!(right, "a key that is used alone gives a wrong answer");
                    break;
                }
            }
        }
        Ok(used)
    }

    /// A new key, ready to encrypt in this mode: a backend may make each for
    /// one. `None`: it does not encrypt so.
    fn used_with(&mut self, mode: Mode) -> Result<Option<Used>, Stop> {
        let makes = self.makes_with();
        let Some((call, asked)) = makes.filter(|(_, spec)| spec.algorithm == Some(aes())) else {
            return Ok(None);
        };
        let way = Way::new(usage(), mode.parameters.clone());
        let material = (call == Call::ImportKey).then(|| {
            let bytes = pattern(asked.length_bits / 8);
            Material::clear(KeyClass::Symmetric, bytes)
        });
        let lacks = |error: &BackendError| error.kind == ErrorKind::UnsupportedParameters;
        let id = self.id();
        let created = match self.ask(&self.ctx(), &id, (call, &asked, &way), false, material) {
            Err(error) if lacks(&error) => return Ok(None),
            other => ok("making a key to encrypt with", other)?,
        };
        self.made_to_use(&id, &created)?;
        let made = Made {
            id,
            key: created.key,
            facts: created.facts,
            asked,
            way,
        };
        let how = How::Encrypts(mode);
        let used = Used { made, how };
        match self.once(&self.ctx(), &used, 0) {
            Err(error) if lacks(&error) => Ok(None),
            other => {
                let right = ok("using a key", other)?;
                ensure!(right, "a key that is used alone gives a wrong answer");
                Ok(Some(used))
            }
        }
    }

    /// Uses the key once, and says whether the answer is right. `number`
    /// makes the data of this use different from others.
    fn once(&self, ctx: &Context<'_>, used: &Used, number: u32) -> Result<bool, BackendError> {
        let (id, key) = (&used.made.id, &used.made.key);
        let clear = numbered(number, 64);
        let mode = match &used.how {
            How::Encrypts(mode) => mode,
            How::Signs(scheme, public) => {
                let request = Sign::new(&scheme.parameters, ToSign::Data(&clear));
                let signed = self.backend.sign(ctx, id, key, &request)?;
                let signature = signed.signature.unwrap_or_default();
                return Ok(scheme.verifies(public, &clear, &signature));
            }
            How::IsDescribed => {
                // A key that is being used does not change.
                let facts = self.backend.describe_key(ctx, id, key)?;
                return Ok(facts.spec == used.made.facts.spec);
            }
        };
        let mut encrypt = Crypt::new(Direction::Encrypt, &mode.parameters, &clear);
        encrypt.aad = mode.aad;
        let encrypted = self.backend.crypt(ctx, id, key, &encrypt)?;
        let iv = encrypted.iv.as_deref().unwrap_or_default();
        let mut decrypt = mode.request(Direction::Decrypt, &encrypted.data, iv);
        decrypt.tag = encrypted.tag.as_deref();
        Ok(*self.backend.crypt(ctx, id, key, &decrypt)?.data == clear)
    }

    /// Looks for the key of a creation that was refused: `Unavailable`
    /// promises that nothing was done. After `OutcomeUnknown` there may be
    /// one, which is destroyed when the check ends.
    fn look_for(&mut self, id: &ObjectId, what: &str, error: &BackendError) -> Checked {
        let found = ok("find_key", self.backend.find_key(&self.ctx(), id))?;
        let left = !found.is_empty();
        let found = found.into_iter().map(|found| (id.clone(), found.key));
        self.made.extend(found);
        ensure!(
            !left || error.kind == ErrorKind::OutcomeUnknown,
            "{what} answered {error}, and left a key in the backend"
        );
        Ok(())
    }

    /// Asks the health until the backend is not down, as the server does. A
    /// call that had no answer may end the connection with a plugin in
    /// another process, and it is `health` that makes the next.
    fn wait_for_it(&self) -> Checked {
        let started = Instant::now();
        while let Health::Down(why) = self.backend.health(Instant::now() + LATE) {
            ensure!(
                started.elapsed() < RETURN,
                "health still says {:?} later that the backend is down: {why}",
                started.elapsed()
            );
            thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    /// A context whose deadline is so far from now.
    fn within(&self, time: Duration) -> Context<'static> {
        let mut ctx = self.ctx();
        ctx.deadline = Instant::now() + time;
        ctx
    }
}

/// The [`pattern`], another for each number.
fn numbered(number: u32, bytes: u32) -> Vec<u8> {
    let mut data = pattern(bytes);
    for (byte, other) in data.iter_mut().zip(number.to_be_bytes().iter().cycle()) {
        *byte ^= other;
    }
    data
}

/// The two ways of not answering that the contract has.
fn absent(error: &BackendError) -> bool {
    matches!(
        error.kind,
        ErrorKind::Unavailable | ErrorKind::OutcomeUnknown
    )
}

// --- 16 -----------------------------------------------------------------------

/// What came of many calls at the same time.
#[derive(Default)]
struct Met {
    right: u64,
    wrong: u64,
    refused: u64,
    /// The first refusal.
    why: Option<BackendError>,
}

/// So many callers use one key at the same time, again and again until it is
/// time: once each at least.
fn together(run: &Run<'_>, used: &Used, callers: u32, until: Instant) -> Met {
    let barrier = Barrier::new(callers as usize);
    let call = |caller: u32| {
        let mut met = Met::default();
        barrier.wait();
        for turn in 0_u32.. {
            match run.once(&run.ctx(), used, (turn << 8) | caller) {
                Ok(true) => met.right += 1,
                Ok(false) => met.wrong += 1,
                Err(error) => {
                    met.refused += 1;
                    met.why.get_or_insert(error);
                }
            }
            if Instant::now() >= until {
                break;
            }
        }
        met
    };
    thread::scope(|scope| {
        let call = &call;
        let callers: Vec<_> = (0..callers)
            .map(|caller| scope.spawn(move || call(caller)))
            .collect();
        let mut all = Met::default();
        for caller in callers {
            let met = caller.join().unwrap_or_else(|_| Met {
                refused: 1,
                why: Some(BackendError::new(ErrorKind::Internal, "the call panicked")),
                ..Met::default()
            });
            all.right += met.right;
            all.wrong += met.wrong;
            all.refused += met.refused;
            all.why = all.why.or(met.why);
        }
        all
    })
}

fn calls_together(run: &mut Run<'_>, until: Instant) -> Checked {
    let used = run.used()?;
    let declared = run.capabilities.max_concurrent.clamp(1, MOST_CALLERS);
    let half = Instant::now() + until.saturating_duration_since(Instant::now()) / 2;
    let all_right = |met: &Met, what: &str| {
        ensure!(
            met.wrong == 0,
            "{what} gave {} wrong answers: with one key, and data of its own in each call",
            met.wrong
        );
        match &met.why {
            None => Ok(()),
            Some(error) => fail(format!(
                "{what} were refused {} times: {error}",
                met.refused
            )),
        }
    };

    let met = together(run, &used, declared, half);
    all_right(
        &met,
        &format!("{declared} uses of one key at the same time"),
    )?;

    // Over what it declares, which the server never does: a refusal is an
    // answer, and a wrong answer is not.
    let over = 2 * declared + 1;
    let more = together(run, &used, over, until);
    ensure!(
        more.wrong == 0,
        "{over} uses of one key at the same time, over max_concurrent, gave {} wrong answers",
        more.wrong
    );
    run.note(format!(
        "{} right answers to {declared} callers at the same time; to {over}, which is over \
         max_concurrent, {} and {} refusals",
        met.right, more.right, more.refused
    ));
    let after = together(run, &used, declared, Instant::now());
    all_right(
        &after,
        &format!("after {over} calls at the same time, {declared}"),
    )
}

// --- 17 -----------------------------------------------------------------------

fn short_deadlines(run: &mut Run<'_>, until: Instant) -> Checked {
    let used = run.used()?;
    let far = Duration::from_secs(365 * 24 * 60 * 60);
    let right = ok(
        "a use of a key with a deadline in a year",
        run.once(&run.within(far), &used, 0),
    )?;
    ensure!(right, "a use of a key with a deadline in a year is wrong");

    let (mut done, mut cut) = (0_u32, 0_u32);
    let mut latest = Duration::ZERO;
    let mut cuts = Vec::new();
    while cuts.len() < MOST_LEFT {
        for time in [1, 2, 5, 10, 20, 50, 100, 250].map(Duration::from_millis) {
            let mut in_time = |what: &str, started: Instant| {
                let late = started.elapsed().saturating_sub(time);
                latest = latest.max(late);
                ensure!(
                    late < LATE,
                    "{what} with a deadline of {time:?} answered {late:?} after it"
                );
                Ok(())
            };
            let started = Instant::now();
            let answer = run.once(&run.within(time), &used, 0);
            in_time("a use of a key", started)?;
            match answer {
                Ok(right) => {
                    ensure!(right, "a use of a key with a deadline of {time:?} is wrong");
                    done += 1;
                }
                Err(error) if absent(&error) => cut += 1,
                Err(error) => {
                    return fail(format!(
                        "a use of a key with a deadline of {time:?} answered {error}; the \
                         contract asks for Unavailable, or OutcomeUnknown"
                    ));
                }
            }

            let id = run.id();
            let started = Instant::now();
            let Some((_, answer)) = run.request(&run.within(time), &id, false) else {
                continue;
            };
            in_time("a creation", started)?;
            match answer {
                Ok(created) => {
                    done += 1;
                    let destroyed = run.backend.destroy_key(&run.ctx(), &id, &created.key);
                    if destroyed.is_err() {
                        // The end of the check tries again, and says it.
                        run.made.push((id, created.key));
                    }
                }
                Err(error) if absent(&error) => {
                    cut += 1;
                    cuts.push((id, time, error));
                }
                Err(error) => {
                    return fail(format!(
                        "a creation with a deadline of {time:?} answered {error}; the contract \
                         asks for Unavailable, or OutcomeUnknown"
                    ));
                }
            }
        }
        if Instant::now() >= until {
            break;
        }
    }
    if cut > 0 {
        run.wait_for_it()?;
    }
    // What was cut may still be under way: a request that left is done a
    // little later, or never.
    if !cuts.is_empty() && run.declares(Call::FindKey) {
        thread::sleep(AT_ONCE);
        for (id, time, error) in cuts {
            let what = format!("a creation with a deadline of {time:?}");
            run.look_for(&id, &what, &error)?;
        }
    } else if !cuts.is_empty() {
        run.note("find_key is not declared: what was cut may have left keys in the backend");
    }
    run.note(format!(
        "of the calls with a deadline of 1 to 250 ms, {done} were done and {cut} were not; the \
         latest answered {latest:?} after its deadline"
    ));
    Ok(())
}

// --- 18 -----------------------------------------------------------------------

/// Long data that is being encrypted.
struct Long {
    /// Which one, for its data and its IV.
    number: u32,
    iv: Vec<u8>,
    pieces: Vec<u8>,
    stream: StreamRef,
}

/// The bytes of a piece, and the pieces of long data.
const PIECE: usize = 16;
const PIECES: usize = 3;

impl Run<'_> {
    /// The first piece of long data.
    fn begin(&self, used: &Used, mode: &Mode, number: u32) -> Result<Long, BackendError> {
        let data = numbered(number, (PIECE * PIECES) as u32);
        let mut iv = mode.iv.to_vec();
        iv.iter_mut()
            .zip(number.to_be_bytes())
            .for_each(|(byte, other)| *byte ^= other);
        let mut piece = mode.request(Direction::Encrypt, &data[..PIECE], &iv);
        if self.capabilities.makes_iv_of(&mode.parameters) {
            piece.iv = None;
        }
        piece.step = Step::Begin;
        let (id, key) = (&used.made.id, &used.made.key);
        let first = self.backend.crypt(&self.ctx(), id, key, &piece)?;
        Ok(Long {
            number,
            iv: first.iv.clone().unwrap_or(iv),
            pieces: first.data.to_vec(),
            // `checked` lets no answer without it through.
            stream: first.stream.clone().unwrap_or(StreamRef(Vec::new())),
        })
    }

    /// The piece in the middle.
    fn go_on(&self, used: &Used, mode: &Mode, long: &mut Long) -> Result<(), BackendError> {
        let data = numbered(long.number, (PIECE * PIECES) as u32);
        let mut piece = Crypt::new(
            Direction::Encrypt,
            &mode.parameters,
            &data[PIECE..2 * PIECE],
        );
        piece.step = Step::Continue(long.stream.clone());
        let (id, key) = (&used.made.id, &used.made.key);
        let answer = self.backend.crypt(&self.ctx(), id, key, &piece)?;
        long.pieces.extend_from_slice(&answer.data);
        long.stream = answer.stream.clone().unwrap_or(StreamRef(Vec::new()));
        Ok(())
    }

    /// The last piece; and whether the whole decrypts to what it was.
    fn end(&self, used: &Used, mode: &Mode, mut long: Long) -> Result<bool, BackendError> {
        let data = numbered(long.number, (PIECE * PIECES) as u32);
        let mut piece = Crypt::new(Direction::Encrypt, &mode.parameters, &data[2 * PIECE..]);
        piece.step = Step::Finish(long.stream);
        let (id, key) = (&used.made.id, &used.made.key);
        let last = self.backend.crypt(&self.ctx(), id, key, &piece)?;
        long.pieces.extend_from_slice(&last.data);
        let mut decrypt = mode.request(Direction::Decrypt, &long.pieces, &long.iv);
        decrypt.tag = last.tag.as_deref();
        match self.backend.crypt(&self.ctx(), id, key, &decrypt) {
            Ok(decrypted) => Ok(*decrypted.data == data),
            // Of what was encrypted wrong, the tag or the padding.
            Err(error) if error.kind == ErrorKind::CryptoFailure => Ok(false),
            Err(error) => Err(error),
        }
    }
}

fn streams(run: &mut Run<'_>, until: Instant) -> Checked {
    if !run.declares(Call::Crypt) {
        return skip("crypt is not declared: the checker leaves no signature nor MAC half way");
    }
    // The first mode that goes in pieces: a backend may take them in some.
    let (mut begun, mut whole_only) = (None, Vec::new());
    for mode in modes() {
        let name = mode.name;
        let Some(used) = run.used_with(mode)? else {
            continue;
        };
        let first = used.mode().map(|mode| run.begin(&used, mode, 1));
        match first {
            Some(Err(error))
                if matches!(
                    error.kind,
                    ErrorKind::NotSupported | ErrorKind::UnsupportedParameters
                ) =>
            {
                whole_only.push(name);
            }
            Some(first) => {
                begun = Some((ok("the first piece of long data", first)?, used));
                break;
            }
            None => {}
        }
    }
    let Some((mut long, used)) = begun else {
        return match whole_only.is_empty() {
            true => not_tried("the backend encrypts with none of the parameters the checker knows"),
            false => skip(format!(
                "the backend does not take long data in pieces with {}",
                whole_only.join(" nor with ")
            )),
        };
    };
    for name in whole_only {
        run.note(format!(
            "the backend does not take long data in pieces with {name}"
        ));
    }
    // It was begun with one.
    let How::Encrypts(mode) = &used.how else {
        return not_tried("the key does not encrypt");
    };

    // Crossed between keys: refused, and the long data is still there.
    let again = modes().into_iter().find(|one| one.name == mode.name);
    let other = again.map(|mode| run.used_with(mode)).transpose()?.flatten();
    let Some(other) = other else {
        return fail("the backend made a key to encrypt with, and then not another");
    };
    let mut crossed = Crypt::new(Direction::Encrypt, &mode.parameters, &[0; PIECE]);
    crossed.step = Step::Continue(long.stream.clone());
    let (id, key) = (&other.made.id, &other.made.key);
    refused(
        "crypt with a key, going on with the long data of another,",
        run.backend.crypt(&run.ctx(), id, key, &crossed),
        &[ErrorKind::BadParameters],
    )?;
    ok(
        "long data, after a call about another key used its reference,",
        run.go_on(&used, mode, &mut long),
    )?;

    // Crossed with another of the same key.
    match run.begin(&used, mode, 2) {
        Ok(mut second) => {
            let what = "one of two long data of one key, a piece of each in turn,";
            ok(what, run.go_on(&used, mode, &mut second))?;
            let first = ok(what, run.end(&used, mode, long))?;
            let second = ok(what, run.end(&used, mode, second))?;
            ensure!(
                first && second,
                "two long data of one key, a piece of each in turn, do not decrypt to the same"
            );
        }
        Err(error) => {
            run.note(format!("a second long data was refused: {error}"));
            let right = ok("the last piece of long data", run.end(&used, mode, long))?;
            ensure!(right, "long data does not decrypt to the same");
        }
    }

    // Begun and never ended, until the backend takes no more.
    let half = Instant::now() + until.saturating_duration_since(Instant::now()) / 2;
    let mut left = 0;
    let mut why = "the checker stopped there".to_owned();
    while left < MOST_LEFT && (left == 0 || Instant::now() < half) {
        if let Err(error) = run.begin(&used, mode, 3 + left as u32) {
            why = format!("the next was refused: {error}");
            break;
        }
        left += 1;
    }
    // They do not take the place of the other calls for good.
    let started = Instant::now();
    loop {
        match run.once(&run.ctx(), &used, 0) {
            Ok(right) => {
                ensure!(
                    right,
                    "with {left} long data half way, a whole call is wrong"
                );
                break;
            }
            Err(error) if started.elapsed() > AT_ONCE && Instant::now() >= until => {
                return fail(format!(
                    "{left} long data that nobody ends take the place of the other calls: {:?} \
                     later a whole call still answers {error}. If the plugin lets them expire \
                     after longer than that, give the endurance part more time",
                    started.elapsed()
                ));
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
    run.note(format!(
        "{left} long data were left half way, and {why}; a whole call was done {:?} later",
        started.elapsed()
    ));
    Ok(())
}

// --- 19 -----------------------------------------------------------------------

fn goes_and_comes_back(run: &mut Run<'_>, until: Instant) -> Checked {
    let Some(switch) = run.options.switch.clone() else {
        return not_tried(
            "the checker was given no way to take the backend away: Options::switch is one",
        );
    };
    let used = run.used()?;
    let long = used.mode().map(|mode| run.begin(&used, mode, 1));
    if let Err(why) = switch.turn(false) {
        let _ = switch.turn(true);
        return not_tried(format!("the backend was not taken away: {why}"));
    }
    // Whatever happens in between, it is brought back.
    let id = run.id();
    let gone = panic::catch_unwind(AssertUnwindSafe(|| while_away(run, &used, &id)));
    if let Err(why) = switch.turn(true) {
        return fail(format!("the backend was not brought back: {why}"));
    }
    let mut refused = None;
    let gone = gone
        .unwrap_or_else(|panic| fail(crate::message(panic)))
        .map(|creation| refused = creation);

    let back = Instant::now();
    let until = until.max(back + RETURN);
    loop {
        match run.once(&run.ctx(), &used, 0) {
            Ok(right) => {
                ensure!(
                    right,
                    "a key gives a wrong answer after the backend came back"
                );
                break;
            }
            Err(error) if !absent(&error) => {
                return fail(format!(
                    "a use of a key made before the backend went away answered {error} when it \
                     came back"
                ));
            }
            Err(error) if Instant::now() >= until => {
                gone?;
                let again = run.reopen().is_ok() && run.once(&run.ctx(), &used, 0).is_ok();
                return fail(format!(
                    "{:?} after the backend came back, a use of a key still answers {error}; the \
                     server does not open it again{}",
                    back.elapsed(),
                    match again {
                        true => ", and opened again it works",
                        false => "",
                    }
                ));
            }
            // The server asks it too, and a plugin may come back by it.
            Err(_) => {
                let _ = run.backend.health(Instant::now() + LATE);
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let took = back.elapsed();
    gone?;
    run.note(format!(
        "the key was used again {took:?} after the backend came back"
    ));

    // What was refused as `Unavailable` was not done.
    if let Some(error) = refused.filter(|_| run.declares(Call::FindKey)) {
        run.look_for(&id, "a creation while the backend was away", &error)?;
    }
    // Long data half way goes on, or is known no more.
    if let (Some(Ok(mut long)), Some(mode)) = (long, used.mode()) {
        match run
            .go_on(&used, mode, &mut long)
            .and_then(|()| run.end(&used, mode, long))
        {
            Err(error) if error.kind == ErrorKind::BadParameters => {}
            other => {
                let what = "long data that was half way when the backend went away,";
                ensure!(
                    ok(what, other)?,
                    "{what} went on, and does not decrypt to the same"
                );
            }
        }
    }
    run.reopen()?;
    let right = ok(
        "a use of a key, with the backend back and opened again,",
        run.once(&run.ctx(), &used, 0),
    )?;
    ensure!(
        right,
        "a key gives a wrong answer after the backend was opened again"
    );
    Ok(())
}

/// The calls while the backend is not there: `Unavailable`, or
/// `OutcomeUnknown` if something may have been done, and in time. Gives what
/// a creation answered, if it was refused.
fn while_away(run: &mut Run<'_>, used: &Used, id: &ObjectId) -> Result<Option<BackendError>, Stop> {
    let time = Duration::from_secs(2);
    let answer = |what: &str, started: Instant, error: Option<BackendError>| {
        let late = started.elapsed().saturating_sub(time);
        ensure!(
            late < LATE,
            "{what} while the backend was away answered {late:?} after its deadline"
        );
        match error {
            Some(error) if !absent(&error) => fail(format!(
                "{what} while the backend was away answered {error}; the contract asks for \
                 Unavailable, or OutcomeUnknown"
            )),
            other => Ok(other.is_some()),
        }
    };
    let started = Instant::now();
    let error = run.once(&run.within(time), used, 0).err();
    let mut refused = answer("a use of a key", started, error)?;

    let mut creation = None;
    let started = Instant::now();
    if let Some((_, created)) = run.request(&run.within(time), id, false) {
        let error = match created {
            Ok(created) => {
                run.made.push((id.clone(), created.key));
                None
            }
            Err(error) => Some(error),
        };
        refused |= answer("a creation", started, error.clone())?;
        creation = error;
    }
    if !refused {
        return not_tried(
            "with the backend away the plugin did all it was asked: it was not away, or the \
             plugin does not need it",
        );
    }
    // Some look at how the backend is only from time to time.
    let started = Instant::now();
    while run.backend.health(Instant::now() + time) == Health::Ok {
        ensure!(
            started.elapsed() < LATE,
            "health says Ok while the backend is away and its calls are refused"
        );
        thread::sleep(Duration::from_millis(50));
    }
    Ok(creation)
}

// --- 20 -----------------------------------------------------------------------

/// What a process has at one moment.
struct Measured {
    memory_kb: u64,
    /// `None` when they cannot be counted: a process that lets nobody look
    /// into it, as `kmipkit-plugin-process` does, hides them.
    files: Option<u64>,
    threads: u64,
}

/// Reads it where Linux says it.
fn measure(process: u32) -> std::io::Result<Measured> {
    let status = std::fs::read_to_string(format!("/proc/{process}/status"))?;
    let field = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        let number = line.and_then(|line| line.split_whitespace().next()?.parse().ok());
        number.ok_or_else(|| std::io::Error::other(format!("its status has no {name}")))
    };
    Ok(Measured {
        memory_kb: field("VmRSS:")?,
        files: std::fs::read_dir(format!("/proc/{process}/fd"))
            .ok()
            .map(|files| files.count() as u64),
        threads: field("Threads:")?,
    })
}

/// A key is made, used and destroyed, and a key that is not there is asked
/// for.
fn turn(run: &mut Run<'_>) -> Checked {
    let used = run.used()?;
    let right = ok(
        "a use of a key, after many,",
        run.once(&run.ctx(), &used, 0),
    )?;
    ensure!(right, "a use of a key, after many, is wrong");
    let _ = run
        .backend
        .describe_key(&run.ctx(), &used.made.id, &no_key());
    let notes = run.notes.len();
    run.clean();
    match run.notes.len() == notes {
        true => Ok(()),
        // The note says which.
        false => not_tried("a key could not be destroyed, and the checker makes no more"),
    }
}

fn nothing_grows(run: &mut Run<'_>, until: Instant) -> Checked {
    let process = match run.options.process {
        Process::This => std::process::id(),
        Process::Other(process) => process,
        Process::Unknown => {
            return not_tried(
                "the plugin is in another process, and the checker was not told which: \
                 Options::process says it",
            );
        }
    };
    let measured = |process| {
        measure(process).or_else(|error| {
            not_tried(format!(
                "what the process {process} has cannot be read: {error}"
            ))
        })
    };
    measured(process)?;

    // A quarter of the time to be warm: what is kept once is kept by then.
    let started = Instant::now();
    let warm = started + until.saturating_duration_since(started) / 4;
    let mut turns = 0;
    while turns == 0 || Instant::now() < warm {
        turn(run)?;
        turns += 1;
    }
    run.reopen()?;
    let each = (turns * 3 / ROUNDS).max(1);
    let mut rounds = vec![measured(process)?];
    while rounds.len() <= ROUNDS && (rounds.len() <= FEWEST_ROUNDS || Instant::now() < until) {
        for _ in 0..each {
            turn(run)?;
        }
        run.reopen()?;
        rounds.push(measured(process)?);
    }

    let calls = each * (rounds.len() - 1);
    let (first, last) = (&rounds[0], &rounds[rounds.len() - 1]);
    let files = match (first.files, last.files) {
        (Some(first), Some(last)) => format!("{first} and {last} files"),
        _ => "files that it lets nobody count".to_owned(),
    };
    run.note(format!(
        "the process {process}, before and after {calls} keys that were made, used and destroyed, \
         and {} openings: {} and {} KiB of memory, {files}, {} and {} threads. The sessions of \
         a device are not seen",
        rounds.len() - 1,
        first.memory_kb,
        last.memory_kb,
        first.threads,
        last.threads
    ));
    // What grew in every round grows with the calls.
    let grows = |what: fn(&Measured) -> u64, by: u64| {
        rounds.windows(2).all(|two| what(&two[0]) < what(&two[1])) && what(last) - what(first) >= by
    };
    type Of = fn(&Measured) -> u64;
    let grown: [(&str, Of, u64); 3] = [
        ("KiB of memory", |of| of.memory_kb, LITTLE_KB),
        ("open files", |of| of.files.unwrap_or_default(), 1),
        ("threads", |of| of.threads, 1),
    ];
    for (name, what, by) in grown {
        ensure!(
            !grows(what, by),
            "the process {process} has more {name} after each of {} rounds of {each} keys that \
             were made, used and destroyed, and of an opening: from {} to {}",
            rounds.len() - 1,
            what(first),
            what(last)
        );
    }
    Ok(())
}
