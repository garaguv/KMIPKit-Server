# 0066. Fuzzing, and a cut at every step

**Status:** Accepted · 2026-12-26

## Context

The tests of the journal cut an operation where somebody thought of cutting
it: each has its own, with the numbers of the writes written by hand. An
operation that is new, or that gets another write, has a cut that is missing
and nothing says so. And what comes from outside was tried with the inputs
somebody thought of.

## Decision

### The cuts

1. **The steps are counted, not named.** `tests/cuts.rs` runs each operation
   whole, counts its writes of the catalogue and its calls to the backend, and
   then runs it once for each, cut there. Then it does the same with the task
   that settles what was left. The tests that were there stay: they say what
   the client is told and who repairs it, which this one does not.
2. **What must hold is the same for all**: no row is open, the backend has the
   keys, the states and the descriptions the catalogue says, and what there is
   is what the client was told. After "success", all of it. After a failure of a
   creation, nothing. After a failure of any other, all or nothing, because the
   task may finish it. After an *Obliterate* that failed, also a destroyed
   object.
3. **An operation the server offers and the test does not ask fails it**, and so
   does a kind of row no operation opens. So a new operation is written once,
   in `tests/lab/asks.rs`, and is cut at each step without anybody thinking
   of it. The table of [`journal.md`](../journal.md) is made there.
4. It cuts no call with a refusal that is the last word of a backend. What that
   leaves is told to a person and not settled, and each case has its own test.

### The fuzzers

5. **They are in `fuzz/`, a project of its own**, as in KMIPKit: they need a
   nightly compiler, and the workspace must not. What each one reads is in
   [its page](../../fuzz/README.md).
6. **What the library reads is not fuzzed again.** The fuzzer of the requests
   changes the tree of a message and not its bytes, so that every input gets
   past the decoder.
7. **There is no store in memory.** The requests go to a real PostgreSQL. A
   store written for this would be a second one to keep right, and what the
   catalogue does with a transaction that is cut is part of what is tried. It
   costs speed: some tens of requests in a second, and not thousands.
8. **The program is not made a library for them.** The fuzzers of the
   configuration and of the lines of the audit trail take its modules by their
   path.
9. **The lines of the audit trail are given by halves.** An input can say "the
   first half of line 3": no fuzzer would find a hash, and with whole lines
   alone it would try only their order.
10. **Thirty seconds each in a pull request, ten minutes each at night**, in a
    workflow of its own, with a gigabyte of memory at most. Only the nightly
    run keeps what it found and starts from it: a fuzzer reads all of it before
    it looks at its clock, and that of the answers does four inputs a second.

## Consequences

- What they found when they were written: `audit verify` said that files fitted
  with lines missing between a newer one and an older one after it; and, by
  reading the same code, that it could hold a thousand lines of half a
  megabyte each before it compared one.
- The cuts take about a minute and a half of the tests, and grow with each
  operation.
- A refusal, a delay and two failures at once are not in the sweep: a backend
  that is slow, a creation that arrives late and two servers on one catalogue
  have their own tests in `tests/journal.rs`.
- A plugin that lies is believed. The fuzzer of its answers asks that the
  server goes on, not that the backend has what the plugin said.
