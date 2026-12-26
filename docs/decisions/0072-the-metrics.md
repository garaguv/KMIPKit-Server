# 0072. The metrics

**Status:** Accepted · 2026-12-26

## Context

Whoever runs the server knew how it was by its log and by `kmipkit-server status`,
which is a text for people and answers "now". Nothing said how much it is used, how
long it takes, or that something is getting slowly worse. The design left it for later
with the traces, and it depends on nothing that is missing.

## Decision

1. **The text format of Prometheus, over HTTP, written by hand.** The format is lines of
   text, and one path with one method is little HTTP. The crates that do it bring a
   registry where any part of the program can make a series with any label, which is
   what point 4 does not want, and an HTTP server would bring many more. No dependency
   is added.
2. **Its own port and four threads of its own**, off unless the file has
   `metrics.address`. The port of KMIP asks for a certificate, and is what stops
   answering first. A connection has 5 seconds in all, not between two bytes, so one that
   sends or reads slowly does not keep its thread. These limits are not settings: they
   are far above what Prometheus needs. The four threads are there from the start, so
   there is none to be refused at the worst moment.
3. **An address that other machines reach has to be said twice**
   (`metrics.beyond_this_machine: true`). It has no authentication, and `0.0.0.0` is what
   one writes to see it work. The metrics have no secret, but tell a stranger when the
   server fails and which limit is near. Refusing it always would leave out containers,
   where the network is what keeps it apart. The address is an IP address and not a name,
   so that the file alone says which it is.
4. **The names in the labels are closed lists that are made when the server starts**: the
   operations and the reasons KMIP has, the functions and the errors of the contract, and
   our own words. What is not in them is `other`. The type that counts
   (`counts::Done`) has no way to add a name. So no client can make the memory of the
   server or the series grow, and no name of a client, an object or a key can get there by
   mistake. The version of the plugin is the one text from outside: the plugin says it
   when the server starts, once.
5. **No lock to count.** A count is an addition to an atomic. The list of names is searched
   by comparing them, which is far less than what a request costs. The calls that wait for
   a turn are counted under the lock of the gate, which each call takes already.
6. **What is answered is what is counted**, item by item: with the *Result Reason* the client
   is given, which in KMIP 2.0 is sometimes another than that of the audit trail
   ([decision 0013](0013-what-the-door-answers-when-it-cannot-do-what-it-is-asked.md)).
7. **The calls to the plugin are counted around `checked`**, by a backend that passes on each
   function: the result is the one the server acts on. A test reads the contract and
   fails if a function or a kind of error is not there.
8. **Reading the metrics asks nothing of anybody.** With PostgreSQL gone, a question to it
   takes until it is given up, and Prometheus would lose all the metrics when they matter
   most. A task looks every 15 seconds, with one statement that reads the indexes of what
   waits and never a table. What it read is not given when it is older than three times
   that, nor while the catalogue fails: an old number would look like a good one.
9. **How long ago, and not at what time.** Prometheus recommends a time, for a value that
   stops being renewed to be seen. Here what is not renewed is taken away, and the clocks
   of the server and of PostgreSQL may not be the same.
10. **The objects are those the last comparison counted.** To count a table PostgreSQL reads
    it, and what it remembers of its size is a guess.

### The traces are not here

A trace (OpenTelemetry) would say, of one request, how long the catalogue, the plugin and
the audit trail took, and join it to what the client was doing.

- **What it costs**: the crates of OpenTelemetry with their exporter, which speaks gRPC or
  HTTP to a collector, and most likely an asynchronous runtime in a program that has none
  ([decision 0003](0003-a-synchronous-core-one-thread-per-connection.md)); a place to
  pass on in each step of the core; and one more way out for what a request says, that has to
  be watched as the log is.
- **What it gives over what there is**: the audit trail has who asked for what and how it
  went; the *Server Correlation Value* joins it to the log and to the plugin, which has the
  same number; and the histograms say whether it is the plugin that is slow. What is missing
  is the time of each step of one request, and to follow it from the program of the client.
  KMIP has no field for the context of a trace; the *Client Correlation Value* is the nearest.

So it waits for somebody who needs it, and would then be off by default and built apart.

## What was measured

On 2026-12-26, counting alone, built with optimization, on the laptop of
[`performance.md`](../performance.md). Each count is of the last name of its list, which is the
slowest to find:

| Threads that do nothing but count the same thing | Each count |
|---:|---:|
| 1 | 0.4 microseconds |
| 16 | 1.3 microseconds |

A request takes about 2000 microseconds there, and counts itself and one or a few calls to the
plugin. The server was not measured whole with the metrics and without them: the numbers of that
machine are a fifth apart from one time to the next, and this is a thousandth.

## Consequences

- An alarm on a series that was not there before misses its first count: `increase` needs two.
  The reasons for refusing a connection are there from the start, with a zero.
- `kmipkit-server health` counts as a connection that is refused, with a reason of its own.
- A new operation of KMIP, or a reason, is counted by its name as soon as the library has it.
- The lines, the names and the labels are what the alarms of others are written with: after the
  first release they change as a setting does.
