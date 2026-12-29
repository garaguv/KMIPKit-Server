//! The audit trail, its chain and the comparison with the backend: the family `audit`
//! of the calls ([`calls`](super)).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::codec;
use kmipkit::ttlv::Value as Item;
use kmipkit_server_core::core::Core;
use kmipkit_server_core::store::chain::{AuditHead, AuditKey, Unverified, verify_to};
use kmipkit_server_core::store::{AuditSearch, Numbered, RequestId, Store};
use serde_json::{Value, json};

use super::server::comparison;
use super::{Answered, Ask, Refused};
use crate::audit::Trail;
use crate::configuration::{rfc3339, rfc3339_exact};

/// How many lines are gone through for a page, at most.
const LOOK_AT: u32 = 100_000;

/// The query of `listAuditLines`.
#[rustfmt::skip]
pub const FILTERS: &[&str] = &[
    "tenant", "object", "client", "user", "operation", "result", "request", "from", "to", "cursor", "limit",
];

/// `listAuditLines`: the trail, the newest first, as it was written.
pub fn list_audit_lines(ask: &Ask<'_>) -> Answered {
    let after = ask.after()?.map(|number| number.parse()).transpose();
    let after = after.map_err(Refused::internal)?;
    let found = (ask.server.store).audit_back(&search(ask)?, after, ask.limit()?, LOOK_AT)?;
    let next = found.back_to.filter(|_| found.more);
    let next = next.map(|(number, _)| number.to_string());
    let mut page = ask.page(found.lines.iter().map(line).collect(), next.as_deref())?;
    page["looked_at"] = json!(found.looked_at);
    page["back_to"] = json!(found.back_to.map(|(_, at)| rfc3339_exact(at)));
    Ok(page)
}

/// What the query looks for.
fn search(ask: &Ask<'_>) -> Result<AuditSearch, Refused> {
    let text = |name| ask.query(name).map(str::to_owned);
    let result = text("result");
    let known = ["success", "failed", "unknown", "intention"];
    if result.as_deref().is_some_and(|one| !known.contains(&one)) {
        let why = "must be success, failed, unknown or intention";
        return Err(Refused::bad_request(Some("result"), why));
    }
    let request = ask.query("request").map(|text| {
        let why = "must be 32 hexadecimal digits in lower case";
        request(text).ok_or_else(|| Refused::bad_request(Some("request"), why))
    });
    let time = |name| {
        let asked = ask.query(name).map(|text| {
            let why = "must be a time as 2026-12-27T18:20:33Z, with decimals or with none";
            time(text).ok_or_else(|| Refused::bad_request(Some(name), why))
        });
        asked.transpose()
    };
    Ok(AuditSearch {
        tenant: text("tenant"),
        object: text("object"),
        client: text("client"),
        user: text("user"),
        operation: text("operation"),
        result,
        request: request.transpose()?,
        from: time("from")?,
        to: time("to")?,
    })
}

fn request(text: &str) -> Option<RequestId> {
    let is_digit = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    let number = u128::from_str_radix(text, 16).ok();
    let number = number.filter(|_| text.len() == 32 && text.bytes().all(is_digit));
    number.map(|number| RequestId(number.to_be_bytes()))
}

/// A time of RFC 3339, whose years have four digits. What is less than a microsecond is
/// left out: the trail has none of it.
pub(super) fn time(text: &str) -> Option<SystemTime> {
    let year = text.split_once('-').map(|(year, _)| year.len());
    if year != Some(4) {
        return None;
    }
    // The library has the calendar, and leaves the decimals out.
    let date = json!({ "tag": "ActivationDate", "type": "DateTime", "value": text });
    let Item::DateTime(seconds) = codec::json::decode(&date.to_string()).ok()?.value else {
        return None;
    };
    let decimals = text.split_once('.').map_or("", |(_, rest)| rest);
    let digits = decimals.chars().map_while(|digit| digit.to_digit(10));
    let digits = digits.chain(std::iter::repeat(0)).take(6);
    let micros = digits.fold(0, |micros, digit| micros * 10 + u64::from(digit));
    let whole = Duration::from_secs(seconds.unsigned_abs());
    let whole = match seconds < 0 {
        true => UNIX_EPOCH.checked_sub(whole),
        false => UNIX_EPOCH.checked_add(whole),
    };
    whole?.checked_add(Duration::from_micros(micros))
}

/// An `AuditLine` of the contract.
fn line(line: &Numbered) -> Value {
    let written = &line.audited.line;
    json!({
        "number": line.number,
        "place": line.chained.map(|(place, _)| place),
        "at": rfc3339_exact(line.audited.at),
        "tenant": line.tenant,
        "request": hex(&written.request.0),
        "client": written.client,
        "user": written.user,
        "door": written.door,
        "operation": written.operation,
        "object": written.object.as_ref().map(|object| &object.0),
        "outcome": written.outcome,
        "line_hash": hex(&line.line_hash),
        "hash": line.chained.map(|(_, hash)| hex(&hash)),
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `getAuditChain`: where the chain ends, and whether it is sent out.
pub fn get_audit_chain(ask: &Ask<'_>) -> Answered {
    let server = ask.server;
    chain(
        &server.core,
        &*server.store,
        &server.trail,
        &server.verification.key,
    )
}

fn chain(core: &Core, store: &dyn Store, trail: &Trail, key: &AuditKey) -> Answered {
    let head = store.audit_head()?;
    let sent = trail.sends_to();
    let refuse_after = core.settings().audit_refuse_after;
    Ok(json!({
        "place": head.place,
        "hash": hex(&head.hash),
        "waiting": head.waiting,
        "has_key": key.is_there(),
        "sent": sent.map(|to| json!({ "to": to, "up_to": head.sent })),
        "failing": trail.failed(),
        "stops_the_server": core.audit_is_stuck(),
        "refuse_after_seconds": refuse_after.map(|after| after.as_secs()),
    }))
}

/// `getComparison`: the last one that the server did by itself.
pub fn get_comparison(ask: &Ask<'_>) -> Answered {
    Ok(comparison(&ask.server.core))
}

/// `getAuditVerification`: the last check that was asked for, under way or ended.
pub fn get_audit_verification(ask: &Ask<'_>) -> Answered {
    Ok(ask.server.verification.told())
}

/// `verifyAudit`: begins to check the whole chain, and does not wait for it.
pub fn verify_audit(ask: &Ask<'_>) -> Answered {
    if ask.json()? != json!({}) {
        return Err(Refused::bad_request(None, "the body must be {}"));
    }
    let server = ask.server;
    let under_way = UnderWay::begin(&server.under_way, "audit_verification")?;
    let head = server.store.audit_head()?;
    let verification = Arc::clone(&server.verification);
    *verification.last() = Some(Check {
        by: json!({ "client": ask.client(), "user": ask.user }),
        started_at: SystemTime::now(),
        head: head.clone(),
        lines: 0,
        ended: None,
    });
    let begun = verification.told();
    let store = Arc::clone(&server.store);
    let work = move || {
        verification.check(&*store, head);
        // Not before: who sees that it is over asks how it went.
        drop(under_way);
    };
    let thread = std::thread::Builder::new().name("audit verification".to_owned());
    if let Err(error) = thread.spawn(work) {
        server.verification.ends(|| Err(failed()));
        return Err(Refused::internal(error));
    }
    Ok(begun)
}

/// Its name in `under_way`, for as long as this is there.
struct UnderWay(Arc<Mutex<Vec<&'static str>>>, &'static str);

impl UnderWay {
    fn begin(all: &Arc<Mutex<Vec<&'static str>>>, name: &'static str) -> Result<Self, Refused> {
        let mut names = all.lock().unwrap_or_else(PoisonError::into_inner);
        if names.contains(&name) {
            let why = "the server is doing this for somebody: ask again when it has ended";
            return Err(Refused::new(409, "busy", why));
        }
        names.push(name);
        Ok(UnderWay(Arc::clone(all), name))
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        let mut names = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        names.retain(|name| *name != self.1);
    }
}

/// The check of the audit chain that was asked for last, in this node.
#[derive(Default)]
pub struct Verification {
    key: AuditKey,
    /// The server is told to stop.
    stop: Arc<AtomicBool>,
    last: Mutex<Option<Check>>,
}

struct Check {
    /// Who asked for it: a `Who` of the contract.
    by: Value,
    started_at: SystemTime,
    /// Where the chain ended then.
    head: AuditHead,
    /// How many have been read.
    lines: u64,
    ended: Option<(SystemTime, Result<(), Unverified>)>,
}

fn failed() -> Unverified {
    Unverified::Unread("the server failed: its log says why".to_owned())
}

impl Verification {
    pub fn new(key: AuditKey, stop: Arc<AtomicBool>) -> Verification {
        Verification {
            key,
            stop,
            last: Mutex::default(),
        }
    }

    fn last(&self) -> MutexGuard<'_, Option<Check>> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the whole chain, unless the server stops.
    fn check(&self, store: &dyn Store, head: AuditHead) {
        let mut goes_on = |lines| {
            if let Some(check) = &mut *self.last() {
                check.lines = lines;
            }
            !self.stop.load(Ordering::SeqCst)
        };
        self.ends(|| verify_to(store, &self.key, head, &mut goes_on).map(drop));
    }

    /// Does the check, and keeps what it found.
    fn ends(&self, work: impl FnOnce() -> Result<(), Unverified>) {
        // One that fell would be under way for ever.
        let found = catch_unwind(AssertUnwindSafe(work)).unwrap_or_else(|_| Err(failed()));
        if let Some(check) = &mut *self.last() {
            check.ended = Some((SystemTime::now(), found));
        }
    }

    /// An `AuditVerification` of the contract.
    fn told(&self) -> Value {
        let last = self.last();
        let last = last.as_ref();
        let ended = last.and_then(|check| check.ended.as_ref());
        let (state, why) = match ended.map(|(_, found)| found) {
            None if last.is_none() => ("never", None),
            None => ("running", None),
            Some(Ok(())) => ("fits", None),
            Some(Err(Unverified::Broken(why))) => ("broken", Some(why)),
            Some(Err(Unverified::Unread(why))) => ("unread", Some(why)),
        };
        json!({
            "state": state,
            "by": last.map(|check| &check.by),
            "started_at": last.map(|check| rfc3339(check.started_at)),
            "ended_at": ended.map(|(at, _)| rfc3339(*at)),
            "lines": last.map_or(0, |check| check.lines),
            "place": last.map(|check| check.head.place),
            "hash": last.map(|check| hex(&check.head.hash)),
            "waiting": last.map(|check| check.head.waiting),
            "has_key": self.key.is_there(),
            "why": why,
        })
    }
}

#[cfg(test)]
#[path = "audit/tests.rs"]
mod tests;
