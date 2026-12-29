# 0006. How the server depends on `kmipkit`

**Status:** Accepted · 2026-12-22

## Context

The server is built on the [`kmipkit`](https://github.com/garaguv/KMIPKit)
library: its messages, its types, its `Secret`, its TLS listener. The two
are developed at the same time, in two repositories, and the server will
often need something of KMIPKit that is merged but not published yet.

## Decision

1. **The workspace asks for `kmipkit` by version, from crates.io**, as any
   user does. Today: 1.5.1, and nothing that is not published.
2. **When the server needs a change of KMIPKit that is not published yet,
   the root `Cargo.toml` replaces the crate with one commit of
   <https://github.com/garaguv/KMIPKit>**: `[patch.crates-io]` with `rev`.
   Never a branch: a build must not change because someone else pushed.
   `deny.toml` allows that repository as a source, and no other.
3. Tools of KMIPKit that are not published as crates (the player of the
   OASIS test cases) are used from that same commit.
4. **No version of the server is released while a replacement is left.**
5. On a developer's machine, a Cargo configuration file that is not
   committed may point at a local copy of KMIPKit.
6. **What `kmipkit` lacks is added in KMIPKit, with its own pull request.
   It is never copied into the server.**

## Consequences

- A change the server needs takes two pull requests, in order: KMIPKit
  first, then the server with the new `rev` or version.
- The checks of points 3 and 4 are written when there is something to
  check: with the first replacement and with the first release.
- `Cargo.lock` is committed, and CI builds with `--locked`.
