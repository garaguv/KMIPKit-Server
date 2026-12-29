//! The chain of the audit trail on PostgreSQL. What is hashed is of the
//! core (`kmipkit_server_core::store::chain`).

use std::time::{Duration, SystemTime};

use kmipkit_server_core::store::chain::{AuditHead, AuditKey, Chained};
use kmipkit_server_core::store::{
    AuditLine, AuditSearch, Audited, LookedBack, Numbered, ObjectId, RequestId, StoreError,
};
use postgres::types::Type;
use postgres::{Client, GenericClient, Row};

use crate::config::unavailable;
use crate::sql;
use crate::store::{error, get, shape, unsigned};

/// How many of the lines a catalogue already has are read at once.
const PIECE: i64 = 1000;

/// How many are gone through at once, going back.
pub(crate) const PIECE_BACK: u32 = 10_000;

/// Two lines that were written at once may have their numbers in one order and their
/// times in the other. One that is older than what is asked for by more than this has
/// none after it that is not.
///
/// shortcut: but if the clock of PostgreSQL was put back by more. An index by time is
/// for the day that has to be found.
const CROSSED: Duration = Duration::from_secs(60);

/// Adds lines, each with its hash: checked already.
pub(crate) fn add(
    client: &mut Client,
    key: &AuditKey,
    tenant: &str,
    lines: &[AuditLine],
) -> Result<(), StoreError> {
    // The number and the time of each are in its hash, so they are asked for
    // before it is written. With the type of the parameter said, it is one
    // question to PostgreSQL and not two: every request waits for it.
    let count = i64::try_from(lines.len()).map_err(|_| shape())?;
    let stamps = client.query_typed(sql::AUDIT_STAMPS_ALL_TENANTS, &[(&count, Type::INT8)]);
    let (mut numbers, mut times, mut hashes) = (Vec::new(), Vec::new(), Vec::new());
    for (row, line) in stamps.map_err(error)?.iter().zip(lines) {
        let (number, at) = (get::<i64>(row, 0)?, get::<SystemTime>(row, 1)?);
        let line = line.clone();
        hashes.push(key.line(number, tenant, &Audited { at, line })?.to_vec());
        numbers.push(number);
        times.push(at);
    }
    let requests: Vec<&[u8]> = lines.iter().map(|line| &line.request.0[..]).collect();
    let clients: Vec<_> = lines.iter().map(|line| line.client.as_deref()).collect();
    let operations: Vec<_> = lines.iter().map(|line| &*line.operation).collect();
    let objects = lines.iter().map(|line| line.object.as_ref());
    let objects: Vec<_> = objects.map(|object| object.map(|id| &*id.0)).collect();
    let users: Vec<_> = lines.iter().map(|line| line.user.as_deref()).collect();
    let doors: Vec<_> = lines.iter().map(|line| line.door.as_deref()).collect();
    let outcomes: Vec<_> = lines.iter().map(|line| line.outcome.as_deref()).collect();
    let added = client.query_typed(
        sql::INSERT_AUDIT,
        &[
            (&tenant, Type::TEXT),
            (&numbers, Type::INT8_ARRAY),
            (&times, Type::TIMESTAMPTZ_ARRAY),
            (&requests, Type::BYTEA_ARRAY),
            (&clients, Type::TEXT_ARRAY),
            (&operations, Type::TEXT_ARRAY),
            (&objects, Type::TEXT_ARRAY),
            (&outcomes, Type::TEXT_ARRAY),
            (&users, Type::TEXT_ARRAY),
            (&doors, Type::TEXT_ARRAY),
            (&hashes, Type::BYTEA_ARRAY),
        ],
    );
    match added.map_err(error)?.len() {
        added if added == lines.len() => Ok(()),
        _ => Err(shape()),
    }
}

/// The columns of a line, as [`sql`] always asks for them.
pub(crate) fn audited(row: &Row) -> Result<Audited, StoreError> {
    let request: Vec<u8> = get(row, 1)?;
    Ok(Audited {
        at: get(row, 0)?,
        line: AuditLine {
            request: RequestId(request.try_into().map_err(|_| shape())?),
            client: get(row, 2)?,
            operation: get(row, 3)?,
            object: get::<Option<String>>(row, 4)?.map(ObjectId),
            outcome: get(row, 5)?,
            user: get(row, 8)?,
            door: get(row, 9)?,
        },
    })
}

fn hash(row: &Row, column: usize) -> Result<[u8; 32], StoreError> {
    let hash: Vec<u8> = get(row, column)?;
    hash.try_into().map_err(|_| shape())
}

/// Gives its place to the lines that wait for it. In a transaction that is
/// not serializable: what it reads once it has the lock is what the one
/// before it saved.
pub(crate) fn place(client: &mut Client, key: &AuditKey, most: u32) -> Result<u32, StoreError> {
    let head = client.query_one(sql::CHAIN_LOCK_ALL_TENANTS, &[]);
    let head = head.map_err(error)?;
    let (mut last, mut before) = (unsigned(get(&head, 0)?)?, hash(&head, 1)?);
    let waiting = client.query(sql::CHAIN_WAITING_ALL_TENANTS, &[&i64::from(most)]);
    let waiting = waiting.map_err(error)?;
    if waiting.is_empty() {
        return Ok(0);
    }
    let (mut numbers, mut places, mut hashes) = (Vec::new(), Vec::new(), Vec::new());
    for row in &waiting {
        last += 1;
        before = key.link(last, &before, &hash(row, 1)?)?;
        numbers.push(get::<i64>(row, 0)?);
        places.push(last as i64);
        hashes.push(before.to_vec());
    }
    let placed = client.execute(sql::CHAIN_PLACE_ALL_TENANTS, &[&numbers, &places, &hashes]);
    if placed.map_err(error)? != waiting.len() as u64 {
        return Err(shape());
    }
    let moved = client.execute(
        sql::CHAIN_END_ALL_TENANTS,
        &[&(last as i64), &before.as_slice()],
    );
    moved.map_err(error)?;
    Ok(waiting.len() as u32)
}

pub(crate) fn head(client: &mut Client) -> Result<AuditHead, StoreError> {
    let row = client.query_one(sql::CHAIN_HEAD_ALL_TENANTS, &[]);
    let row = row.map_err(error)?;
    Ok(AuditHead {
        place: unsigned(get(&row, 0)?)?,
        hash: hash(&row, 1)?,
        sent: unsigned(get(&row, 2)?)?,
        waiting: unsigned(get(&row, 3)?)?,
    })
}

pub(crate) fn chained(
    client: &mut Client,
    (place, number): (u64, i64),
    most: u32,
) -> Result<Vec<Chained>, StoreError> {
    let place = i64::try_from(place).unwrap_or(i64::MAX);
    let rows = client.query(
        sql::CHAIN_LINES_ALL_TENANTS,
        &[&place, &number, &i64::from(most)],
    );
    let line = |row: &Row| {
        Ok(Chained {
            audited: audited(row)?,
            number: get(row, 6)?,
            tenant: get(row, 7)?,
            place: unsigned(get(row, 10)?)?,
            line_hash: hash(row, 11)?,
            hash: hash(row, 12)?,
        })
    };
    rows.map_err(error)?.iter().map(line).collect()
}

/// Whether an object has so few lines that they can be gone through by themselves.
pub(crate) fn has_few(
    client: &mut Client,
    search: &AuditSearch,
    object: &str,
    few: u32,
) -> Result<bool, StoreError> {
    let count = client.query_one(
        sql::CHAIN_OF_OBJECT_ALL_TENANTS,
        &[&object, &(i64::from(few) + 1), &search.tenant],
    );
    Ok(get::<i64>(&count.map_err(error)?, 0)? <= i64::from(few))
}

/// Goes back through one piece more: whether there is another that may have something.
pub(crate) fn back(
    client: &mut Client,
    search: &AuditSearch,
    of_the_object: bool,
    found: &mut LookedBack,
    before: &mut i64,
    most: u32,
    look_at: u32,
) -> Result<bool, StoreError> {
    let piece = u64::from(look_at) - found.looked_at;
    let piece = piece.min(u64::from(PIECE_BACK));
    let left = most as usize - found.lines.len();
    let request = search.request.map(|request| request.0.to_vec());
    let statement = match of_the_object {
        true => sql::CHAIN_BACK_OF_OBJECT_ALL_TENANTS,
        false => sql::CHAIN_BACK_ALL_TENANTS,
    };
    let rows = client.query(
        statement,
        &[
            &*before,
            &(piece as i64),
            &(left as i64),
            &search.object,
            &search.client,
            &search.user,
            &search.operation,
            &search.result,
            &request,
            &search.from,
            &search.to,
            &search.tenant,
        ],
    );
    let rows = rows.map_err(error)?;
    let Some(last) = rows.last() else {
        // The one before was the end.
        found.more = false;
        return Ok(false);
    };
    for row in &rows {
        if get(row, 14)? {
            found.lines.push(numbered(row)?);
        }
    }
    let (at, gone_through) = (get(last, 0)?, unsigned(get(last, 13)?)?);
    found.looked_at += gone_through;
    *before = get(last, 6)?;
    found.back_to = Some((*before, at));
    let is_full = found.lines.len() >= most as usize;
    let is_older = search.from.is_some_and(|from| at + CROSSED < from);
    found.more = is_full || !is_older;
    Ok(found.more && !is_full && found.looked_at < u64::from(look_at))
}

fn numbered(row: &Row) -> Result<Numbered, StoreError> {
    let place: Option<i64> = get(row, 10)?;
    Ok(Numbered {
        number: get(row, 6)?,
        tenant: get(row, 7)?,
        audited: audited(row)?,
        line_hash: hash(row, 11)?,
        chained: match place {
            Some(place) => Some((unsigned(place)?, hash(row, 12)?)),
            None => None,
        },
    })
}

pub(crate) fn sent(client: &mut Client, place: u64) -> Result<(), StoreError> {
    let place = i64::try_from(place).map_err(|_| shape())?;
    let noted = client.execute(sql::CHAIN_SENT_ALL_TENANTS, &[&place]);
    noted.map(drop).map_err(error)
}

/// The part of the schema change that needs the key: the hash of the lines
/// that are there, and which key the chain is begun with.
pub(crate) fn begin(client: &mut impl GenericClient, key: &AuditKey) -> Result<(), StoreError> {
    let mut last = i64::MIN;
    loop {
        let rows = client.query(sql::CHAIN_UNHASHED_ALL_TENANTS, &[&last, &PIECE]);
        let rows = rows.map_err(unavailable)?;
        let (mut numbers, mut hashes) = (Vec::new(), Vec::new());
        for row in &rows {
            let (number, tenant): (i64, String) = (get(row, 6)?, get(row, 7)?);
            hashes.push(key.line(number, &tenant, &audited(row)?)?.to_vec());
            numbers.push(number);
        }
        let Some(number) = numbers.last() else {
            break;
        };
        last = *number;
        let hashed = client.execute(sql::CHAIN_HASHED_ALL_TENANTS, &[&numbers, &hashes]);
        hashed.map_err(unavailable)?;
    }
    let check = key.check()?;
    let begun = client.execute(sql::CHAIN_BEGUN_ALL_TENANTS, &[&check.as_slice()]);
    begun.map_err(unavailable)?;
    client
        .batch_execute(sql::CHAIN_CLOSED_ALL_TENANTS)
        .map_err(unavailable)
}

/// Refuses a key that is not the one the chain was begun with.
pub(crate) fn check_key(client: &mut Client, key: &AuditKey) -> Result<(), StoreError> {
    let row = client.query_one(sql::CHAIN_KEY_ALL_TENANTS, &[]);
    if hash(&row.map_err(unavailable)?, 0)? == key.check()? {
        return Ok(());
    }
    let given = match key.is_there() {
        true => "begun with another key, or with none",
        false => "begun with a key, and none is given",
    };
    Err(StoreError::Invalid(format!(
        "the key of the audit trail: the chain of this catalogue was {given}"
    )))
}
