//! The audit trail once it is written: the task that chains its lines and
//! sends them out of the catalogue, and the command that checks them
//! (docs/audit.md).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kmipkit_server_core::core::restored::RESTORE;
use kmipkit_server_core::store::chain::{self, Chained, Unverified, microseconds};
use kmipkit_server_core::store::{Store, StoreError};
use kmipkit_server_postgres::PgStore;
use serde_json::{Value, json};

use crate::{complain, config};

/// How many lines are chained, sent or compared at once.
const PIECE: u32 = 1000;

/// How long the task rests when it has nothing left to do: for about that
/// long a line is in the catalogue and not yet in the chain.
const REST: Duration = Duration::from_secs(1);

/// The longest line of a file that is compared, which bounds what is read at
/// once. The longest the server writes is shorter: an outcome of 64 KiB and
/// five names of 1024 bytes, each byte of which JSON may write with six.
const LONGEST: u64 = 512 << 10;

/// What `audit verify` ends with when the chain, or a file, is not what the
/// server wrote. 1 is a mistake in the settings, and 2 in the command.
const BROKEN: u8 = 3;
/// And when it could not be read, so nobody knows.
const UNREAD: u8 = 4;

/// Where the lines are sent.
pub enum Outside {
    /// The standard output, which has nothing else of the server.
    Stdout,
    /// A file, which is opened each time: whoever rotates it only has to
    /// move it.
    File(PathBuf),
}

impl Outside {
    fn append(&self, lines: &[u8]) -> std::io::Result<()> {
        let path = match self {
            Outside::File(path) => path,
            Outside::Stdout => {
                let mut stdout = std::io::stdout().lock();
                return stdout.write_all(lines).and_then(|()| stdout.flush());
            }
        };
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true).mode(0o600);
        let mut file = options.open(path)?;
        // A line that was cut half way, by a full disk or a fall, is not
        // the start of the next: it is sent again, whole.
        if file.seek(SeekFrom::End(0))? > 0 {
            let mut last = [0];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                file.write_all(b"\n")?;
            }
        }
        file.write_all(lines)?;
        file.sync_data()?;
        // And the name of a file that is new.
        File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()
    }
}

/// A line as it is sent.
fn json(line: &Chained) -> Value {
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let audited = &line.audited;
    let door = &audited.line.door;
    let mut object = json!({
        "version": if door.is_some() { 2 } else { 1 },
        "place": line.place,
        "number": line.number,
        "at_microseconds": microseconds(audited.at),
        "tenant": line.tenant,
        "request": hex(&audited.line.request.0),
        "client": audited.line.client,
        "user": audited.line.user,
        "operation": audited.line.operation,
        "object": audited.line.object.as_ref().map(|object| &object.0),
        "outcome": audited.line.outcome,
        "line_hash": hex(&line.line_hash),
        "hash": hex(&line.hash),
    });
    // Not there, and not `null`, in the lines from before: what was sent of
    // them has to be the same.
    if let Some(door) = door {
        object["door"] = json!(door);
    }
    object
}

fn rewritten(place: u64) -> String {
    format!(
        "line {place} was sent out, and the one of the catalogue is not there or is another: \
         somebody wrote in the audit trail"
    )
}

/// The task of the audit trail.
pub struct Trail {
    store: Arc<dyn Store>,
    outside: Option<Outside>,
    /// The last line this server sent: its place and its hash. In memory,
    /// where who writes in the catalogue does not reach.
    last: Mutex<Option<(u64, [u8; 32])>>,
    /// Why the last pass failed: said once, and not every second.
    failure: Mutex<Option<String>>,
}

impl Trail {
    pub fn new(store: Arc<dyn Store>, outside: Option<Outside>) -> Trail {
        Trail {
            store,
            outside,
            last: Mutex::default(),
            failure: Mutex::default(),
        }
    }

    /// Where the lines are sent, if they are: a file, or `stdout`.
    pub fn sends_to(&self) -> Option<String> {
        self.outside.as_ref().map(|outside| match outside {
            Outside::Stdout => "stdout".to_owned(),
            Outside::File(path) => path.display().to_string(),
        })
    }

    /// Why the lines wait in the catalogue, if they do.
    pub fn failed(&self) -> Option<String> {
        let failure = self.failure.lock();
        failure.unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Until `stop` is set. `sent` is told each time the outside took what
    /// there was for it.
    pub fn run(&self, stop: &AtomicBool, sent: impl Fn()) {
        while !stop.load(Ordering::SeqCst) {
            if !self.pass(&sent) {
                std::thread::park_timeout(REST);
            }
        }
    }

    /// Chains some lines and sends some: whether there may be more. What
    /// fails is in the log, and is tried again in the next pass.
    pub fn pass(&self, sent: impl Fn()) -> bool {
        let done = self.piece();
        let mut failure = self.failure.lock().unwrap_or_else(PoisonError::into_inner);
        match done {
            Ok(more) => {
                sent();
                if failure.take().is_some() {
                    log::info!("the audit trail is chained and sent out again");
                }
                more
            }
            Err(why) => {
                if failure.as_ref() != Some(&why) {
                    log::error!("the audit trail waits in the catalogue: {why}");
                }
                *failure = Some(why);
                false
            }
        }
    }

    fn piece(&self) -> Result<bool, String> {
        let said = |error: StoreError| error.to_string();
        let chained = self.store.chain_audit(PIECE).map_err(said)?;
        let Some(outside) = &self.outside else {
            return Ok(chained == PIECE);
        };
        // From the last that was sent, which must be there still, and be the
        // same: somebody may have cut the chain and let it grow again.
        let sent = self.store.audit_head().map_err(said)?.sent;
        let after = (sent.saturating_sub(1), i64::MAX);
        let lines = self.store.audit_chained(after, PIECE).map_err(said)?;
        let mut known = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        match *known {
            // Another node has sent more since. The last of this one has to be
            // there all the same.
            Some((place, hash)) if place < sent => {
                let there = self.store.audit_chained((place - 1, i64::MAX), 1);
                let there = there.map_err(said)?;
                if !there.iter().any(|it| (it.place, it.hash) == (place, hash)) {
                    return Err(rewritten(place));
                }
            }
            // The catalogue went back: that is told apart (docs/backup.md).
            Some((place, _)) if place > sent => *known = None,
            _ => {}
        }
        let lines = match lines.split_first() {
            _ if sent == 0 => &lines[..],
            Some((first, new))
                if first.place == sent
                    && known.is_none_or(|last| last.0 != sent || last.1 == first.hash) =>
            {
                new
            }
            _ => return Err(rewritten(sent)),
        };
        let Some(last) = lines.last() else {
            return Ok(chained == PIECE);
        };
        let text: String = lines
            .iter()
            .map(|line| format!("{}\n", json(line)))
            .collect();
        outside
            .append(text.as_bytes())
            .map_err(|error| format!("it cannot be sent out: {error}"))?;
        // Cut here, they are sent again: at least once, and the place of each
        // says which it is.
        *known = Some((last.place, last.hash));
        self.store.audit_sent(last.place).map_err(said)?;
        Ok(true)
    }
}

/// `kmipkit-server audit verify`: reads and changes nothing.
pub fn verify(file: &Path, sent: &[&str]) -> ExitCode {
    let config = match config::load_catalogue(file) {
        Ok(config) => config,
        Err(error) => {
            complain(error);
            return ExitCode::FAILURE;
        }
    };
    let checked = || -> Result<(), Unverified> {
        let store = PgStore::look(&config)?;
        let head = chain::verify(&store, &config.audit_key)?;
        let hash: String = head.hash.iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "the chain fits: {} lines, and its last hash is {hash}",
            head.place
        );
        println!("{} more lines wait for their place in it", head.waiting);
        if !config.audit_key.is_there() {
            println!(
                "it has no key: whoever can write the catalogue can make another that fits, and \
                 only what was sent out says so"
            );
        }
        if sent.is_empty() {
            println!("not compared with what was sent out: no file was named");
            return Ok(());
        }
        let compared = compare(&store, sent)?;
        println!(
            "what was sent out fits: lines {} to {}, and the server sent up to {}",
            compared.first, compared.last, head.sent
        );
        if compared.others > 0 {
            println!(
                "{} lines of the files are not of the audit trail",
                compared.others
            );
        }
        Ok(())
    };
    match checked() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Unverified::Broken(why)) => {
            complain(format!("BROKEN: {why}"));
            ExitCode::from(BROKEN)
        }
        Err(Unverified::Unread(why)) => {
            complain(format!("not checked: {why}"));
            ExitCode::from(UNREAD)
        }
    }
}

/// What was found in the files.
#[derive(Debug, PartialEq, Eq)]
pub struct Compared {
    pub first: u64,
    pub last: u64,
    /// Lines that are not of the audit trail: those of a log it shares its
    /// place with, or one that was cut half way.
    others: u64,
}

/// The places that were seen, a bit for each, 64 in each entry.
#[derive(Default)]
struct Seen(BTreeMap<u64, u64>);

impl Seen {
    fn see(&mut self, place: u64) {
        *self.0.entry(place / 64).or_default() |= 1 << (place % 64);
    }

    /// The first place that is missing between two that were seen, and the
    /// next that was.
    fn hole(&self) -> Option<(u64, u64)> {
        let mut last: Option<u64> = None;
        for (word, bits) in &self.0 {
            let mut bits = *bits;
            while bits != 0 {
                let place = word * 64 + u64::from(bits.trailing_zeros());
                if let Some(last) = last.filter(|last| last + 1 != place) {
                    return Some((last + 1, place));
                }
                last = Some(place);
                bits &= bits - 1;
            }
        }
        None
    }
}

/// Compares the lines of the files with those of the catalogue. The nodes of a
/// server send each line once between them, so the files are of all of them,
/// and in any order. A line may be there twice, and none may be left out
/// between the first and the last. For the fuzzer of `fuzz/` too.
pub fn compare(store: &dyn Store, files: &[&str]) -> Result<Compared, Unverified> {
    let mut others = 0;
    let mut seen = Seen::default();
    // Lines whose places follow each other, and how long they are together:
    // whoever wrote the file may have made each as long as it can be.
    let mut piece: Vec<(u64, Value)> = Vec::new();
    let mut held = 0;
    for path in files {
        let unread = |error| Unverified::Unread(format!("{path}: {error}"));
        let mut file = BufReader::new(File::open(path).map_err(unread)?);
        loop {
            let mut line = Vec::new();
            let mut some = file.by_ref().take(LONGEST);
            if some.read_until(b'\n', &mut line).map_err(unread)? == 0 {
                break;
            }
            let length = line.len();
            let line = serde_json::from_slice::<Value>(&line).ok();
            let place = line.as_ref().and_then(|line| line["place"].as_u64());
            let (Some(line), Some(place)) = (line, place.filter(|&place| place > 0)) else {
                others += 1;
                continue;
            };
            let follows = piece.last().is_some_and(|(last, _)| last + 1 == place);
            held += length;
            if !follows || piece.len() == PIECE as usize || held > LONGEST as usize {
                same(store, &mut piece, &mut seen)?;
                held = length;
            }
            piece.push((place, line));
        }
    }
    same(store, &mut piece, &mut seen)?;
    if let Some((missing, next)) = seen.hole() {
        let why = format!("line {missing} is not in the files, and {next} is");
        return Err(Unverified::Broken(why));
    }
    let words = (seen.0.first_key_value(), seen.0.last_key_value());
    let (Some((first, low)), Some((last, high))) = words else {
        return Err(Unverified::Unread(
            "the files have no line of the audit trail".to_owned(),
        ));
    };
    Ok(Compared {
        first: first * 64 + u64::from(low.trailing_zeros()),
        last: last * 64 + 63 - u64::from(high.leading_zeros()),
        others,
    })
}

/// Whether the catalogue has these lines, each as it was sent. They are seen.
fn same(
    store: &dyn Store,
    piece: &mut Vec<(u64, Value)>,
    seen: &mut Seen,
) -> Result<(), Unverified> {
    let Some((first, _)) = piece.first() else {
        return Ok(());
    };
    let lines = store.audit_chained((first - 1, i64::MAX), piece.len() as u32)?;
    let mut lines = lines.iter();
    for (place, sent) in piece.drain(..) {
        let why = match lines.next() {
            Some(line) if line.place == place => match json(line) == sent {
                true => {
                    seen.see(place);
                    continue;
                }
                false => "is not the one that was sent out: one of the two was changed",
            },
            _ => "was sent out and is not in the catalogue",
        };
        let restored = restored_after(store, place)?;
        return Err(Unverified::Broken(format!("line {place} {why}{restored}")));
    }
    Ok(())
}

/// What the catalogue says of a copy that was restored, if a line from this
/// place on does: it may be why the lines that were sent out are not there.
fn restored_after(store: &dyn Store, place: u64) -> Result<String, Unverified> {
    let mut after = (place - 1, i64::MAX);
    loop {
        let lines = store.audit_chained(after, PIECE)?;
        let Some(last) = lines.last() else {
            return Ok(String::new());
        };
        after = (last.place, last.number);
        let restore = |line: &&Chained| line.audited.line.operation == RESTORE;
        if let Some(line) = lines.iter().find(restore) {
            return Ok(format!(
                ". Line {} of the catalogue says that a copy was restored: it explains this if \
                 the copy was made before line {place}, and nobody can tell from here",
                line.place
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Error;

    use kmipkit_server_core::store::chain::AuditKey;
    use kmipkit_server_core::store::{AuditLine, RequestId};
    use kmipkit_server_postgres::testing::TestCatalogue;

    use super::*;

    /// A catalogue, and a folder outside it.
    struct Lab {
        catalogue: TestCatalogue,
        store: Arc<PgStore>,
        folder: PathBuf,
    }

    impl Lab {
        fn new() -> Lab {
            let catalogue = TestCatalogue::new();
            let program = std::env::current_exe().unwrap();
            let folder = program.with_file_name(&catalogue.config().schema);
            std::fs::create_dir(&folder).unwrap();
            Lab {
                store: Arc::new(catalogue.open("software").unwrap()),
                catalogue,
                folder,
            }
        }

        fn write(&self, count: u8) {
            let line = |number| AuditLine {
                request: RequestId([number; 16]),
                client: Some("a \"client\"\n".to_owned()),
                user: Some("ana".to_owned()),
                door: (number % 2 == 0).then(|| "https json".to_owned()),
                operation: "Create".to_owned(),
                object: None,
                outcome: Some("failed: ItemNotFound".to_owned()),
            };
            let mut transaction = self.store.begin().unwrap();
            let lines: Vec<_> = (0..count).map(line).collect();
            transaction.audit("default", &lines).unwrap();
            transaction.commit().unwrap();
        }

        fn sql(&self, statement: &str) {
            self.catalogue.client().batch_execute(statement).unwrap();
        }

        fn path(&self, name: &str) -> String {
            self.folder.join(name).to_str().unwrap().to_owned()
        }

        fn trail(&self) -> Trail {
            Trail::new(
                self.store.clone(),
                Some(Outside::File(self.path("audit").into())),
            )
        }

        /// Writes lines, and sends them to the file `audit`.
        fn send(&self, count: u8) {
            self.write(count);
            let trail = self.trail();
            trail.pass(|| ());
            assert_eq!(trail.failed(), None);
        }

        /// The files against the catalogue: from where to where, and how
        /// many lines are others.
        fn compare(&self, files: &[&str]) -> Result<(u64, u64, u64), Unverified> {
            let files: Vec<_> = files.iter().map(|name| self.path(name)).collect();
            let files: Vec<_> = files.iter().map(String::as_str).collect();
            compare(&self.store, &files).map(|found| (found.first, found.last, found.others))
        }

        fn broken(&self, files: &[&str]) -> String {
            match self.compare(files) {
                Err(Unverified::Broken(why)) => why,
                other => panic!("it was not found: {other:?}"),
            }
        }

        fn chain(&self) -> Result<u64, Unverified> {
            chain::verify(&self.store, &AuditKey::default()).map(|head| head.place)
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.folder).ok();
        }
    }

    /// The server falls after the outside took some lines and before the
    /// catalogue knew: they are sent again, and a line it was half way
    /// through is not mixed with them.
    #[test]
    fn a_cut_between_the_two_repeats_lines_and_loses_none() -> Result<(), Error> {
        let lab = Lab::new();
        lab.send(5);
        assert_eq!(lab.compare(&["audit"]), Ok((1, 5, 0)));
        lab.sql("UPDATE audit_chain SET sent = 2");
        let mut file = OpenOptions::new().append(true).open(lab.path("audit"))?;
        file.write_all(b"{\"version\":1,\"place\":3,\"num")?;
        lab.send(1);
        let sent = std::fs::read_to_string(lab.path("audit"))?;
        assert_eq!(sent.lines().count(), 5 + 1 + 4);
        assert_eq!(lab.compare(&["audit"]), Ok((1, 6, 1)));
        Ok(())
    }

    /// While the outside takes nothing the lines wait, and it is said once.
    #[test]
    fn what_the_outside_does_not_take_waits_for_it() {
        let lab = Lab::new();
        let folder = PathBuf::from(lab.path("later"));
        let trail = Trail::new(lab.store.clone(), Some(Outside::File(folder.join("audit"))));
        lab.write(3);
        let sent = std::cell::Cell::new(0);
        let told = || sent.set(sent.get() + 1);
        for _ in 0..2 {
            assert!(!trail.pass(told));
            assert!(trail.failed().unwrap().contains("cannot be sent out"));
        }
        assert_eq!((sent.get(), lab.store.audit_head().unwrap().sent), (0, 0));
        // They are in the chain all the same.
        assert_eq!(lab.chain(), Ok(3));
        std::fs::create_dir(&folder).unwrap();
        trail.pass(told);
        assert_eq!((sent.get(), trail.failed()), (1, None));
        assert_eq!(lab.compare(&["later/audit"]), Ok((1, 3, 0)));
    }

    /// The file is moved by whoever rotates it, and the next lines are in a
    /// new one. All of them, or the last, can be compared; with one out of
    /// the middle, it is said.
    #[test]
    fn a_file_that_is_moved_is_followed_by_another() {
        let lab = Lab::new();
        for name in ["audit.1", "audit.2", "audit.3"] {
            lab.send(2);
            std::fs::rename(lab.path("audit"), lab.path(name)).unwrap();
        }
        let all = ["audit.1", "audit.2", "audit.3"];
        assert_eq!(lab.compare(&all), Ok((1, 6, 0)));
        assert_eq!(lab.compare(&all[2..]), Ok((5, 6, 0)));
        let why = lab.broken(&["audit.1", "audit.3"]);
        assert_eq!(why, "line 3 is not in the files, and 5 is");
        let unread = |files: &[&str]| matches!(lab.compare(files), Err(Unverified::Unread(_)));
        assert!(unread(&["audit.4"]));
        std::fs::write(lab.path("empty"), "nothing of ours\n").unwrap();
        assert!(unread(&["empty"]));
    }

    /// Without a key, who can write the table can make a chain that fits.
    /// The lines that were sent out say it is another.
    #[test]
    fn a_chain_that_fits_and_is_another_is_found_with_the_file() {
        let lab = Lab::new();
        lab.send(6);
        // The end cut, and where the chain ends written to match.
        lab.sql(
            "DELETE FROM audit WHERE place > 4; UPDATE audit_chain \
             SET place = 4, hash = (SELECT hash FROM audit WHERE audit.place = 4)",
        );
        assert_eq!(lab.chain(), Ok(4));
        assert_eq!(
            lab.broken(&["audit"]),
            "line 5 was sent out and is not in the catalogue"
        );
        // The server finds it too, the next time it sends something.
        let trail = lab.trail();
        trail.pass(|| ());
        let failure = trail.failed().unwrap();
        assert!(failure.starts_with("line 6 was sent out"), "{failure}");

        // And one that is running, when the chain has grown again.
        let lab = Lab::new();
        let trail = lab.trail();
        lab.write(6);
        trail.pass(|| ());
        lab.sql(
            "DELETE FROM audit WHERE place > 4; UPDATE audit_chain \
             SET place = 4, hash = (SELECT hash FROM audit WHERE audit.place = 4)",
        );
        lab.write(5);
        trail.pass(|| ());
        let failure = trail.failed().unwrap();
        assert!(failure.starts_with("line 6 was sent out"), "{failure}");

        // The second line changed, and all the hashes made again.
        let lab = Lab::new();
        lab.send(6);
        let mut line = lab.store.audit_chained((1, i64::MAX), 1).unwrap().remove(0);
        line.audited.line.outcome = Some("success".to_owned());
        let hash = AuditKey::default().line(line.number, &line.tenant, &line.audited);
        let hash: String = hash.unwrap().iter().map(|b| format!("{b:02x}")).collect();
        lab.sql(&format!(
            "UPDATE audit SET outcome = 'success', line_hash = decode('{hash}', 'hex') \
             WHERE place = 2; \
             UPDATE audit SET place = NULL, hash = NULL; \
             UPDATE audit_chain SET place = 0, hash = decode(repeat('00', 32), 'hex')"
        ));
        assert_eq!(lab.store.chain_audit(100), Ok(6));
        assert_eq!(lab.chain(), Ok(6));
        let why = lab.broken(&["audit"]);
        assert!(
            why.starts_with("line 2 is not the one that was sent out"),
            "{why}"
        );
    }

    /// More lines than one piece has, in the catalogue and in the file.
    /// Found by the fuzzer: the last line of a file and then its first were
    /// said to fit, whatever was missing between them.
    #[test]
    fn a_line_that_is_missing_is_found_whatever_the_order() {
        let lab = Lab::new();
        lab.send(4);
        let sent = std::fs::read_to_string(lab.path("audit")).unwrap();
        let lines: Vec<_> = sent.lines().collect();
        std::fs::write(lab.path("newest"), lines[3]).unwrap();
        std::fs::write(lab.path("oldest"), lines[0]).unwrap();
        for files in [["newest", "oldest"], ["oldest", "newest"]] {
            let why = lab.broken(&files);
            assert_eq!(why, "line 2 is not in the files, and 4 is");
        }
    }

    /// Two nodes send, each to its file: every line once between them. The two
    /// files are whole, in any order, and one alone is not; a line that is
    /// taken out of a file or of the catalogue is found; and a node finds that
    /// what it sent was changed though the other has sent more since.
    #[test]
    fn the_files_of_two_nodes_are_one_trail() {
        let lab = Lab::new();
        let other = Arc::new(lab.catalogue.open("software").unwrap());
        let to = |name: &str| Some(Outside::File(lab.path(name).into()));
        let nodes = [
            Trail::new(lab.store.clone(), to("one")),
            Trail::new(other, to("two")),
        ];
        for _ in 0..70 {
            for node in &nodes {
                lab.write(1);
                node.pass(|| ());
                assert_eq!(node.failed(), None);
            }
        }
        assert_eq!(lab.chain(), Ok(140));
        for files in [["one", "two"], ["two", "one"]] {
            assert_eq!(lab.compare(&files), Ok((1, 140, 0)));
        }
        assert_eq!(lab.broken(&["one"]), "line 2 is not in the files, and 3 is");
        let sent = std::fs::read_to_string(lab.path("two")).unwrap();
        let mut lines: Vec<_> = sent.lines().collect();
        lines.remove(34);
        std::fs::write(lab.path("cut"), lines.join("\n")).unwrap();
        let why = lab.broken(&["one", "cut"]);
        assert_eq!(why, "line 70 is not in the files, and 71 is");

        // The last line of the first node, which is not the last that was sent.
        lab.sql("DELETE FROM audit WHERE place = 139");
        assert!(matches!(lab.chain(), Err(Unverified::Broken(_))));
        let why = lab.broken(&["one", "two"]);
        assert_eq!(why, "line 139 was sent out and is not in the catalogue");
        nodes[1].pass(|| ());
        assert_eq!(nodes[1].failed(), None);
        nodes[0].pass(|| ());
        let failure = nodes[0].failed().unwrap();
        assert!(failure.starts_with("line 139 was sent out"), "{failure}");
    }

    /// A thousand lines, each as long as a line may be, would be gigabytes
    /// once they are read: the first are compared before there are more.
    #[test]
    fn long_lines_are_compared_before_there_are_many() {
        let lab = Lab::new();
        lab.send(4);
        let sent = std::fs::read_to_string(lab.path("audit")).unwrap();
        let long = format!("{{\"more\":\"{}\",", "x".repeat(LONGEST as usize * 2 / 3));
        let mut lines: Vec<_> = sent
            .lines()
            .map(|line| line.replacen('{', &long, 1))
            .collect();
        // Said of the whole file, once it was all in memory.
        lines.remove(2);
        std::fs::write(lab.path("audit"), lines.join("\n")).unwrap();
        let why = lab.broken(&["audit"]);
        assert!(
            why.starts_with("line 1 is not the one that was sent out"),
            "{why}"
        );
    }

    #[test]
    fn a_long_trail_is_read_in_pieces() {
        let lab = Lab::new();
        for _ in 0..9 {
            lab.write(250);
        }
        let trail = lab.trail();
        while trail.pass(|| ()) {}
        assert_eq!(trail.failed(), None);
        assert_eq!(lab.store.audit_head().unwrap().sent, 2250);
        assert_eq!(lab.chain(), Ok(2250));
        assert_eq!(lab.compare(&["audit"]), Ok((1, 2250, 0)));
    }
}
