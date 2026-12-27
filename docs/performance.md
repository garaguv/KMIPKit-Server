# Performance

The first measurement of the server, of 2026-12-23. **It is of one laptop,
with everything on it**: compare the rows with each other, and not with
another server.

## What was measured

- The server built in release, with the software plugin and `log_level:
  info`, and the PostgreSQL of the tests (`scripts/test-postgres.sh`:
  PostgreSQL 18 in a container of 512 MB, which writes to disk at each
  commit).
- `kmipkit-bench`, of KMIPKit at the commit the continuous integration
  uses, with TTLV over TLS. Each row is 5 seconds, after 1 of warm-up.
- The client, the server and PostgreSQL on one machine: an Intel Core
  i7-12700H with 20 threads and 7.6 GB, Linux under WSL 2. Other programs
  were running.

## One client, one request after another

| Operation | Operations/s | Median | 99 % below |
|---|---:|---:|---:|
| *Encrypt*, 64 bytes, AES-256-GCM | 461 | 2.13 ms | 3.11 ms |
| *Encrypt*, 1 KiB | 481 | 2.04 ms | 2.88 ms |
| *Encrypt*, 64 KiB | 384 | 2.58 ms | 3.34 ms |
| *Get* of an AES-256 key | 455 | 2.16 ms | 3.28 ms |
| *Create* of an AES-256 key | 99 | 10.04 ms | 12.21 ms |
| *Get*, with a new connection each time | 98 | 10.18 ms | 11.79 ms |

The cipher is not what takes the time: 1 KiB takes as long as 64 bytes. A
request reads its object from the catalogue and waits for its line of the
audit trail to be committed. A *Create* commits its intention, calls the
backend and commits its result ([`journal.md`](journal.md)).

## Several clients at once

*Get*, with a pool of threads. The two columns are two values of
`catalogue.idle_connections`.

| At once | 4, the default | 32 |
|---:|---:|---:|
| 1 | 478/s | 457/s |
| 4 | 1284/s | 1289/s |
| 16 | 1132/s | 1784/s |

- **More clients at once than `catalogue.idle_connections` is slower than
  fewer.** The server opens a connection to PostgreSQL for each request
  above them, and closes it after. Set it to how many requests you expect
  at once, and see that PostgreSQL allows as many connections.
- **The lines of the audit trail do go in groups.** In the run of the
  first column 53 273 lines of *Get* took 34 288 commits, most of them
  with one client, and in the second 42 227 took 15 784.

## The chain of the audit trail

Measured on 2026-12-26, on the same laptop: the server before the chain
([decision 0063](decisions/0063-the-chain-of-the-audit-trail.md)) and with it,
in turns, three times each, 4 seconds each time, with
`catalogue.idle_connections: 32`. Each number is the middle one of the three.
**The same program gave numbers up to a fifth apart from one time to the next**,
so only the first and the last row say something.

| Operation | At once | Before | With the chain |
|---|---:|---:|---:|
| *Encrypt*, 64 bytes | 1 | 436/s, 2.22 ms | 385/s, 2.57 ms |
| *Create* of an AES-256 key | 1 | 94/s, 10.49 ms | 92/s, 10.73 ms |
| *Get*, with a pool | 1 | 268/s | 249/s |
| *Get*, with a pool | 4 | 753/s | 714/s |
| *Get*, with a pool | 16 | 1176/s | 1785/s |

- **A request takes about a third of a millisecond more.** The number and the time
  of a line are asked of PostgreSQL before it is written, because they are in its
  hash. The hash itself is not seen.
- **With many clients at once it is faster than before**: the lines that go in a
  group are written with one statement, and were written with one each.
- No request waits for the chain. The task that gives the lines their places kept
  up with all of these.

With 300 000 lines that were in the catalogue before the chain, and no key:

| What | Time |
|---|---:|
| The schema change, which makes the hash of each, when the server starts | 7.3 s |
| Giving them their places, with the server attending | 7.4 s |
| `kmipkit-server audit verify` | 1.0 s, with 15 MB of memory |

## Many creations at once

Measured on 2026-12-26, on the same laptop with other programs running: the core
in a debug build, with the fake backend, which takes no time, and the PostgreSQL
of the tests. 320 *Create* of an AES-256 key, shared among the clients. **How many
were refused**, with *General Failure* and "the creation took too long", before
the changes that lose to each other took turns, and with it:

| Objects in the catalogue | 1 client | 4 | 16 | 64 |
|---|---:|---:|---:|---:|
| 0, before | 0 | 24 | 89 | 145 |
| 100, before | 0 | 5 | 56 | 113 |
| 10 000, before | 0 | 5 | 19 | 133 |
| Any of the three, now | 0 | 0 | 0 | 0 |

- **Any two creations at once lose to each other in PostgreSQL.** Transactions are
  serializable ([decision 0012](decisions/0012-serializable-transactions-and-a-version-per-object.md)),
  and PostgreSQL knows what each one read by whole pages of an index. Each reads the
  page of the open rows of the journal, the one of its last rows and, for the
  foreign key of its attributes, one of the objects. The first two are the same page
  for all with any number of objects; the third, on a small catalogue. No setting of
  PostgreSQL nor an `ANALYZE` changes it.
- **So the changes of one server that lose go one after the other**, and more
  clients do not make more keys in a second: the 320 took from 6 to 10 seconds with
  any number of them. **On a large catalogue that is slower than before**: with 10 000
  objects and 16 clients, 9 seconds and none refused, and before 4 with 19 refused.
  What only reads goes on beside them.
- **Two servers on one catalogue** do not wait for each other: they try again, up to
  16 times. On an empty catalogue, with the clients halved between two, 1 of the 320
  was refused with 4 clients, 1 with 16 and 6 with 64.

## What was not measured

- *Encrypt* with several clients at once: `kmipkit-bench` does not. It
  goes the same way as a *Get* that changes nothing.
- *Decrypt*, data in several requests, and a key with *Usage Limits*,
  which has one more transaction and makes those who use it wait for each
  other.
- A batch of 100, which the tool tries and the server refuses
  (`limits.max_batch_items` is 64).
- The chain with a key, and the audit trail sent out, which is done by a task
  apart from the requests.
- Anything on machines apart, or for longer than some seconds.

## To measure it again

Start the server ([`configuration.md`](configuration.md)) with
`limits.max_connections_per_client: 64` and a client that may do *Create*,
*Activate*, *Get*, *Get Attributes*, *Encrypt*, *Revoke* and *Destroy*.
Then, in a checkout of KMIPKit:

```bash
cargo run --release -p kmipkit-bench -- run --host 127.0.0.1 --tls-port 5696 \
  --wires ttlv-tls --concurrency 1,4,16 --server-name localhost \
  --ca clients-ca.pem --cert lab.pem --key lab.key --output report.md
```
