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
- **With [several nodes](nodes.md) they go one after the other too**, among all the
  nodes. On an empty catalogue, with the clients shared between two and between three,
  none of the 320 was refused with 4, 16 or 64 clients. Before the nodes took turns, 1,
  1 and 6 were, with two.

## Several nodes

Measured on 2026-12-27, on the same laptop: one, two and three [nodes](nodes.md) on one
PostgreSQL, with 24 clients shared between them. Each number is the median of five times
of 4 seconds, and between brackets the least and the most. **Here a node is the core of
the server, built in release, all of them in one process with a backend in memory, and no
TLS**: compare the columns, and not with the tables above.

| Operations a second | 1 node | 2 | 3 |
|---|---:|---:|---:|
| *Get* | 1059 (885–1197) | 1036 (804–1153) | 1133 (939–1193) |
| *Encrypt* | 1637 (1225–2018) | 1639 (1211–1983) | 1542 (1488–1760) |
| *Create* | 42 (33–72) | 41 (40–56) | 51 (36–59) |

The *Encrypt* of this table is from before a key had [counters](#the-counters-of-a-key).

- **More nodes do no more, and no less**: the columns differ less than two times of one
  column. Other programs were running.
- **The one chain of the audit trail keeps up.** At most 2318 lines waited for their
  place, a second or two of them, with one node as with three.
- **What the limit of a *Get* and an *Encrypt* is, is not known.** The processor was not
  full, and no lock of PostgreSQL stood out in the few times it was looked at.

## The counters of a key

Measured on 2026-12-27 in the same way as the nodes above, now seven times of 3 seconds
each, in turns with the same server without the counters. Each use of a key adds one to
its [counter](objects.md#the-counters), with its line of the audit trail. Every server
pays for it, one node too.

| *Encrypt* a second, with **one node** | Without the counters | With them | By the mean |
|---|---:|---:|---:|
| 1 client | 166 (124–196) | 116 (93–167) | 19 % less |
| 24 clients, one key for all | 1719 (1196–1888) | 1615 (921–1717) | 12 % less |
| 24 clients, a key for each | 1753 (1539–2064) | 1585 (1380–1940) | 10 % less |

**It is about a tenth, and with one client perhaps more**: the numbers of one case differ
more than that among themselves.

| *Encrypt* a second, with the counters and 24 clients | 1 node | 2 | 3 |
|---|---:|---:|---:|
| One key for all | 1615 (921–1717) | 1625 (1402–1856) | 1479 (1121–1786) |
| A key for each | 1585 (1380–1940) | 1417 (1133–1706) | 1640 (1105–1802) |

**One key for all the clients of all the nodes is as fast as a key for each.** The nodes
wait for each other at its counter, and each writes together the uses that came meanwhile.
None was refused.

## Telling who listens

Measured on 2026-12-27, on the same laptop with more programs running and its disk busy. Each change of
an object writes one row more, for the [clients that listen](objects.md#a-client-that-listens) to any node.
Every server pays for it, with nobody listening too. One client and one node; 547 pairs of the same
operation with the row and without it, one after the other.

| Time of one, the median | Without the row | With it | Difference |
|---|---:|---:|---:|
| *Activate* | 26.4 ms | 26.9 ms | 1.7 % (from −1.0 to 3.4) |
| *Modify Attribute* | 26.3 ms | 27.0 ms | 2.7 % (from 0.2 to 5.2) |
| *Create*, which writes none | 28.5 ms | 28.6 ms | 0.3 % (from −2.7 to 2.4) |

**What the row adds is from 0.4 to 0.8 ms.** The disk was slow here, so an operation took long: with a faster
one the row is less time too, but it can be a larger part of the whole than in this table. With several clients at once it was not known: the
numbers of the disk changed more than what was measured.

**However many listen to a node, it reads once a second.** With 200 clients that listen and nothing to tell,
PostgreSQL was asked 20 times in 20 seconds. The *Get* of another client took 6.5 to 12.6 ms then,
and 7.6 to 9.7 ms with nobody listening: no difference that can be seen.

## Over HTTPS, and in JSON and XML

Measured on 2026-12-27, on the same laptop with more programs running than in the first
measurement: compare these rows with each other alone. One client, *Get* of an AES-256 key,
5 seconds each, with `catalogue.idle_connections: 32`.

| The messages | Operations/s | Median | 99 % below |
|---|---:|---:|---:|
| TTLV over TLS | 109 | 8.78 ms | 14.73 ms |
| TTLV over HTTPS | 110 | 8.93 ms | 12.62 ms |
| JSON over HTTPS | 95 | 10.30 ms | 14.49 ms |
| XML over HTTPS | 90 | 10.26 ms | 21.52 ms |

**The door is not what takes the time, nor much the encoding**: a second pass of the same run
gave 102, 127 and 112 for the three of HTTPS. Most of a request is the catalogue and the
audit trail, which are the same by both.

## What was not measured

- Several nodes on several machines, and through a balancer.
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
