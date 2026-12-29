# Fuzzers

Programs that give the server whatever a client, a plugin or a file could,
many thousands of times, looking for an input that makes it panic, stop
answering, take memory without a limit, say that something was done that was
not, or leave in the journal what the server cannot settle.

They run in CI in every pull request and every push to `main`, thirty seconds
each from the seeds, and every night, ten minutes each from the corpus the
last nightly run kept ([`fuzz.yml`](../.github/workflows/fuzz.yml)).

| Fuzzer | What it reads |
|---|---|
| `request` | A request of KMIP, already read by the library, from a client, from the one that makes users or from a user made by KMIP, to the core on a real catalogue and the fake backend, while a write of the catalogue or a call to the backend fails. After it the journal is settled, the backend has the keys of the objects and no other, and what was answered *Success* was done. |
| `https` | What a client sends to the door over HTTPS, over TLS: any bytes as its HTTP, or as the body of a good one in TTLV, JSON or XML. A body has one answer, in its encoding, and the next request on the connection is answered. The operations do nothing here. |
| `balancer` | Any bytes as the header by which a balancer says who connected to it, before the TLS. What follows the header is left for the TLS, whole. |
| `console` | What a client with the [web console](../docs/console.md) sends to its door, over TLS: any bytes as its HTTP, as a path, or as the body of a request to sign in; and, with the cookie of a session, as a path, as the head of a request, as the other cookies, or as the fields of an operation of KMIP in one of its versions, whose answer always has a key that must not leave. The other calls it has give back what was read of the path and of the query. No call is answered without that cookie, which is in no answer; each one has every header, and the door goes on. |
| `plugin_messages` | Any bytes as the request and as the answer of every call of a plugin in a process of its own. What is read of an answer is written and read again. |
| `plugin_answers` | Any bytes as the answer to one call, through the socket, to a server in the middle of an operation. Afterwards the journal is settled. |
| `config` | Any text as the file of a server, of a lab, and as what `check-plugin` and `audit verify` read of it. |
| `audit_lines` | Any file as the lines `audit verify` compares with the catalogue. A file with a line that was changed, or without one, never fits. |

**What is not fuzzed here.** HTTP, TTLV, JSON, XML and the payloads of KMIP are
read by the library, [KMIPKit](https://github.com/garaguv/KMIPKit), which has its
own fuzzers: they try more inputs in a second than `https`, which goes through
TLS and the whole door. HTTP/2 is of the crate `h2`, TLS of OpenSSL, and the YAML of the
configuration of `saphyr-parser`, which `config` does go through. The plugins
are not fuzzed: `check-plugin` is what tries them. `request` cuts one thing in
each request, and cuts no call with a refusal that is the last word of a
backend: what that leaves is told in [`docs/journal.md`](../docs/journal.md).

## Running them

They need a nightly compiler and
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```bash
rustup toolchain install nightly --profile minimal
```

```bash
cargo install cargo-fuzz --locked
```

CI names a nightly by its date and a version of cargo-fuzz (`NIGHTLY` and the
install line in `fuzz.yml`): the same ones repeat what it ran.

`request`, `plugin_answers` and `audit_lines` need a PostgreSQL, as the tests
do ([`docs/catalogue.md`](../docs/catalogue.md), "Running the tests"). There
is no store in memory: what the catalogue does with a transaction that fails
is part of what is tried.

```bash
eval "$(scripts/test-postgres.sh start)"
```

They start from requests, messages and files that are right, written into
`fuzz/corpus`, which is not committed:

```bash
cargo test -p kmipkit-server-core --test fuzz_seeds -- --ignored
```

Then, from `fuzz/`, one fuzzer for as long as wanted, with the limits CI gives
(`LIMITS` in `fuzz.yml`):

```bash
cargo +nightly fuzz run request -- -max_total_time=600 -max_len=16384 -timeout=20 -rss_limit_mb=1024
```

## When a fuzzer fails

The input is left in `fuzz/artifacts/<fuzzer>/`, and running the fuzzer with
that file repeats the failure:

```bash
cargo +nightly fuzz run request artifacts/request/crash-...
```

Fix the server, and add a test next to the code that was wrong, which fails
without the fix. If it was the fuzzer that expected something wrong, fix the
fuzzer and say why in it.

## Adding a fuzzer

A file in `fuzz_targets/`, a `[[bin]]` in `Cargo.toml`, a line in the table
above and its seeds in `server/kmipkit-server-core/tests/fuzz_seeds.rs`. An
operation that is new needs none of that: it needs its line in
`server/kmipkit-server-core/tests/lab/asks.rs`, which a test asks for, and the
seeds and the cuts take it from there.
