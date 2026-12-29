# 0105. The overview of the server

**Status:** Accepted · 2026-12-29

## Context

The overview is the first screen of [the console](0101-the-api-of-the-console.md), and it said little: whether the server serves, and what
has been counted since it started. Whoever opens it asks more: how much it is used now, whether that is much, whether something fails, whether
the machine has room, and what is listening. The metrics have a part of it, as totals that only grow. A page that begins
with nothing draws nothing for its first minutes, and nobody said how the machine is.

## Decision

1. **Two calls more: `getSummary`**, what the server does and has, **and `getInfrastructure`**, what it runs on. They are two because they fail
   apart: a PostgreSQL that hangs leaves the second waiting, and the requests are seen all the same.
2. **They leave no line in the audit trail and do not prolong a session**, as the status and the metrics do not
   (points 7 and 8 of decision 0101), and for the same reasons. The page asks for them by itself, every 10 seconds while somebody sees it. They name no
   object, key, client nor user: the objects are counted by their type and their state, and nothing else is said of them.
3. **What the server does not know is `null`, and the page says that it is not known.** No number is guessed, and none is the sum of
   things that were counted at different times.

### The requests

4. **The last hour is kept in memory, by minutes**, so that the page has its line when it is opened. Once a minute the counters of the metrics
   are copied, 61 times at most, and what is said of a minute or of the hour is the difference of two copies. A request costs nothing more.
   It is of this run and of this node, and is lost with it: whoever wants more has Prometheus.
5. **The requests per second of now are the mean of the last 10 seconds.** The peak is that of the busiest second of the hour, for which the
   total is looked at once a second.
6. **The 95th percentile is a bound of the histogram**: "no longer than 5 ms". A number between two bounds would be made up.

### The objects

7. **One count for everybody, when somebody looks, and every 30 seconds at most**, with its time (`counted_at`). PostgreSQL reads the whole table for
   it, so who comes while it is being counted gets the one before. It has the statement timeout of the catalogue. One that fails is
   not tried again for 30 seconds, and the one before stays, with its time.
8. The state is that of now, with the dates that have come, as `listObjects` says it, and the objects are those that it lists.

### The machine

9. **It is read from `/proc`, from the cgroup and with `statvfs`**, by the server itself, with no package more. On a system without them it is `null`.
10. **Inside of a limit, the limit is what counts.** With a limit of memory or of CPU in the cgroup (version 2), or in one above it, what is used and what there is
    are those of the cgroup that has the limit; and without one, those of the machine. The answer says which (`within`).
11. **Of the disks, those of the folders where the server writes or reads its file**: that of the audit trail, if it is sent to a file, and that of the configuration.
    They are said by what they are for and never by their path. That of PostgreSQL is of another program, and most often of another machine: only the size of
    the database is known.
12. **Of PostgreSQL**: whether it answers, how long a statement that does nothing takes, its version, the TLS of the connection, the size of the
    database, and the connections of the whole of it. It is asked every 5 seconds at most, for everybody. Neither its address, its user nor why
    it does not answer is said here: the configuration and the status have them.

### The services

13. **What listens and what the server uses is a list with what is off too**, so that one sees what could be on. A service is `active`, `off` or `failing`.
    `failing` is for what the server asks and does not answer: PostgreSQL, and a backend that is down. A door that is open is `active`:
    the server does not connect to itself to see it.

## Consequences

- With PostgreSQL gone `getInfrastructure` may take `catalogue.connect_timeout_seconds`, once every 5 seconds, as `getStatus` does.
- A count of the objects costs what the table is: `docs/console.md` has what it took.
- What is seen is of the node that answers, and the page says which when there are several.
