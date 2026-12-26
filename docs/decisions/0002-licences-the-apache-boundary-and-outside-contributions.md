# 0002. Licences, the Apache boundary and contributions from outside

**Status:** Accepted · 2026-12-22. Where the source is goes on in
[0074](0074-a-server-of-a-vendor.md)

This record is not legal advice, and its author is not a lawyer. A lawyer
reads it before the first commercial licence is sold.

## Context

The server must be free software that anyone can run, read and change, and
it must be able to pay for its own work. And a vendor must be able to write
a plugin for its product without taking the licence of the server.

## Decision

- **The core (`server/`) and the plugins of this project (`plugins/`) are
  AGPL-3.0-only.** Who changes the server and offers it over a network
  gives their changes. Who does not want that buys another licence.
  "Only", not "or later": the choice can be widened later, and cannot be
  narrowed.
- **What the author of a plugin builds on (`contract/`) is Apache-2.0**:
  the contract (the trait and its types), the checker, the fake backend
  and, later, the plugin's side of the gRPC adapter and the example plugin.
- **Everything else in the repository** (`xtask/`, the documentation, the
  workflows) has the licence of the repository, AGPL-3.0-only.
- **The commercial licence is outside the repository.** The maintainers
  sell it. The repository has one line, on the front page, that says it
  exists and whom to ask.
- **The boundary is checked by a machine.** `cargo xtask check` fails when:
  1. a package of `contract/` depends, by path, on a package outside
     `contract/`, in any kind of dependency;
  2. the licence a package states is not the one of its folder:
     `Apache-2.0` in `contract/`, `AGPL-3.0-only` everywhere else.

  It reads what Cargo says of the workspace (`cargo metadata`), with
  `serde_json`, the one dependency of `xtask`. Each rule has a test with an
  example that breaks it.
- **Each package writes its licence in its own `Cargo.toml`**, not
  inherited from the workspace, so that nobody has to guess it.
- **Dependencies from outside have permissive licences only**: the list in
  `deny.toml`, the one of KMIPKit, checked by cargo-deny. With a GPL
  dependency the whole could not be offered under another licence.
- **Until a contributor agreement exists, nothing written by someone
  outside the project is merged, in any folder.** To sell another licence
  the project must hold every right to the code; a `Signed-off-by` says
  where code comes from and gives no such right. "Outside" is anyone but
  the owner of the project; what an agent writes in the owner's sessions
  is the owner's. A pull request from outside is thanked, answered and
  left unmerged, and its code is not copied by hand. Reports of bugs and
  ideas are not code, and are accepted. Version bumps made by a robot do
  not count. The agreement is written when the first contributor arrives.
  The rule is on the front page, in `CONTRIBUTING.md` and in the template
  of pull requests.
- **Commits are signed off all the same** (the Developer Certificate of
  Origin), and CI checks it: it is the record of where each commit comes
  from.

## Consequences

- A vendor that compiles its plugin into the server makes one program with
  the core: it publishes it under the AGPL or buys the licence. That is
  the case the commercial licence is for.
- A plugin in a process of its own uses Apache-2.0 packages only. Whether
  that is enough to keep it outside the AGPL is a question for the lawyer;
  this record does not answer it.
- The AGPL asks to offer the source to those who use the server over a
  network. The server will carry a setting for where its source is, shown
  to its users; it arrives with the executable.
- When a package is published, its `publish = false` goes away and
  `deny.toml` starts to see its licence: the AGPL ones will need their
  line there.
- An honest pull request waits, perhaps for long. The front page says so
  before anyone writes one.
