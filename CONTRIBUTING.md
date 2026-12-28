# Contributing to KMIPKit-Server

A vulnerability is not reported here: see [`SECURITY.md`](SECURITY.md).
Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Code from outside cannot be merged yet

**Until a contributor agreement exists, nothing written by someone outside
the project is merged. In any folder.**

- Why: the core is offered under the AGPL and under a commercial licence.
  To offer it under a second licence, the project must hold every right to
  its code. The `Signed-off-by` line of a commit says where the code comes
  from; it does not give that permission.
- The agreement will be written when the first contributor arrives. This
  page will say so, and how to sign it.
- A pull request from outside is welcome as a proposal: it is read and
  answered, and stays unmerged. Its code is not copied by hand either.
- **Reports of bugs and ideas are not code, and are accepted**: open an
  issue.
- Version bumps of dependencies made by a robot are not contributions in
  this sense.

The reasons are in
[decision 0002](docs/decisions/0002-licences-the-apache-boundary-and-outside-contributions.md).
The rest of this page is how the repository works, for those who can
commit to it today and for those who will later.

## Requirements

Rust 1.94 or later, OpenSSL with its headers and a C compiler (the
[`kmipkit`](https://github.com/garaguv/KMIPKit) library, which the server
is built on, uses OpenSSL).

## Licences, by folder

| Folder | Licence |
|---|---|
| `contract/` | Apache-2.0 |
| Everything else: `server/`, `plugins/`, `console/`, `xtask/` | AGPL-3.0-only |

- Each package writes its licence in its own `Cargo.toml`, with
  `publish = false` until it is released.
- What is in `contract/` never depends on a package outside `contract/`.
- A dependency from outside has a permissive licence, one of the list in
  [`deny.toml`](deny.toml): with a GPL dependency the core could not be
  offered under another licence.

`cargo xtask check` checks the first two, and `cargo deny check` the third.

## Rules

- No `unsafe` code. There are two exceptions, and each block in them says why it
  is right:
  - `contract/kmipkit-plugin-c/src/boundary.rs`, which speaks with a library in
    C ([decision 0076](docs/decisions/0076-a-plugin-as-a-c-library.md)).
  - `plugins/kmipkit-plugin-software/src/raw.rs`, two calls of OpenSSL that the
    crate `openssl` has not yet
    ([decision 0082](docs/decisions/0082-ml-kem.md)).
- No KMIP number written by hand: tags, enumeration values and masks come
  from `kmipkit::spec`.
- What may hold a secret is a `kmipkit` `Secret`.
- Nothing that arrives from outside (a client, a backend, a file) makes
  the server crash: it ends in an error.
- No SQL outside `kmipkit-server-postgres`, and none built from text
  that comes from outside: a statement is a constant, and values are its
  parameters ([`docs/catalogue.md`](docs/catalogue.md)).
- What `kmipkit` lacks is added in KMIPKit, with its own pull request, and
  never copied here
  ([decision 0006](docs/decisions/0006-how-the-server-depends-on-kmipkit.md)).
- Code written for one server or one device has a note that starts with
  `INTEROP` and says which, and why.
- What the operator decides is a setting, with a default and its row in
  `docs/configuration.md`. It is described in
  `server/kmipkit-server/src/settings/table.rs`, from which the web console draws it, and
  in the example of the contract,
  `console/api/examples/v1/configuration/description.GET.json`: a test fails without
  either.
- A new dependency is a decision, written in
  [`docs/decisions/`](docs/decisions/README.md). So is a package more in the web
  console ([decision 0102](docs/decisions/0102-how-the-console-is-built.md)).
- A change to the plugin contract (`contract/kmipkit-plugin`) is a
  decision too, with its record
  ([decision 0009](docs/decisions/0009-contract-0-1-is-closed.md)). It
  comes with its change in the checker, in the fake backend, in the
  messages of gRPC, in the header for C (`contract/kmipkit-plugin-c`, with
  `boundary.rs`) and in [`docs/contract.md`](docs/contract.md). A new call
  has its entry in the table of `contract/kmipkit-plugin-process`
  (`src/session.rs`), and a test fails without it.
- Generated code is not edited. After a change of `plugin.proto`, whose head
  has the rules of its numbers,
  `KMIPKIT_GENERATE=1 cargo test -p kmipkit-plugin-grpc --test generated`
  writes `contract/kmipkit-plugin-grpc/src/generated/` again; without the
  variable, the same test fails if it is old. In the same way,
  `KMIPKIT_GENERATE=1 cargo test -p kmipkit-plugin-c --test header` writes
  `kmipkit_plugin_kmip.h`, with the numbers of KMIP.
- A change comes with its tests, updates the documentation it makes false,
  and adds its line under *Unreleased* in [`CHANGELOG.md`](CHANGELOG.md).
- A new operation has its line in
  `server/kmipkit-server-core/tests/lab/asks.rs`: from there a test cuts it at
  each of its steps ([`docs/journal.md`](docs/journal.md)), and fails without
  it. `KMIPKIT_GENERATE=1 cargo test -p kmipkit-server-core --test cuts` writes
  the table of that page again.
- Documentation is in plain English: short sentences, the concrete thing
  first. A decision has its own numbered record; a record is never
  rewritten to change a decision, a new one supersedes it.

## Local checks

What CI runs (`.github/workflows/ci.yml`):

```bash
cargo fmt --all --check
cargo xtask check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo test --workspace --locked
cargo deny check        # cargo install --locked cargo-deny
scripts/test-plugin-outside.sh <new folder>     # the guide for authors, followed
```

The tests of the catalogue need a PostgreSQL, and fail without one. They
do not start it: `eval "$(scripts/test-postgres.sh start)"` does, in a
container, and sets the variable they read
([`docs/catalogue.md`](docs/catalogue.md), "Running the tests"). The other
tests need no database.

The tests of `kmipkit-plugin-c` build libraries in C, and need `cc`, `c++` and the
sanitizers of GCC (`libasan`): `build-essential` has them in Debian and Ubuntu.

The fuzzers need a nightly compiler and are run apart
([`fuzz/README.md`](fuzz/README.md)).

The web console needs Node and nothing of the above. Its checks are run apart too, in the
CI by `.github/workflows/console.yml`, and
[`console/README.md`](console/README.md) has its rules:

```bash
cd console && npm ci && npm run check
```

### The page of conformance

[`docs/conformance.md`](docs/conformance.md) is written by a program and
never by hand. CI makes it again on every change, and fails if it is not
the one that was committed. A change that makes a test case or a check
pass, or fail, commits the page it makes. It takes a lab with an empty
catalogue ([`docs/installation.md`](docs/installation.md)) and a checkout
of [KMIPKit](https://github.com/garaguv/KMIPKit), where the cases and the
programs that play them are, at the commit `.github/workflows/ci.yml`
names:

```bash
cargo xtask conformance ../KMIPKit lab-clients
```

It fails if a case fails that is not in `conformance/expect-fail-*.txt`,
or if one passes that is. A line is added to those files with a reason that
cites the specification, and a decision record.

**With the plugin in another process.** CI does it twice, the second time
with this at the end of the lab file, and the page must come out the same:

```yaml
plugin:
  name: software
  program: /usr/local/bin/kmipkit-plugin-software
```

It is the program of `cargo build -p kmipkit-plugin-software-process`
([`docs/installation.md`](docs/installation.md#a-plugin-the-lab-starts)).

**With the PKCS#11 plugin** the page is another,
[`docs/conformance-pkcs11.md`](docs/conformance-pkcs11.md), with its own cases
expected to fail, in `conformance/pkcs11/`. Its lab needs a PKCS#11 token: CI
has SoftHSM, and its log has the page when it is not the one that was
committed. **With the KMIP bridge** it is
[`docs/conformance-kmip.md`](docs/conformance-kmip.md), with `conformance/kmip/`,
and its lab needs a Cosmian KMS.

`git config core.hooksPath .githooks` turns on a hook that runs the first
two before each push.

## Branches, commits and pull requests

- One piece of work, one branch, one pull request to `main`. The branch is
  named `feature/...`, `fix/...`, `doc/...` or `chore/...`.
- A commit message, as `git log` shows it: a first line that says what the
  change does, in a plain sentence, short, with no full stop. A blank line;
  then why, as long as it needs.
- **Every commit is signed off**: it ends with
  `Signed-off-by: Name <address>`, with the address of the commit's author
  (`git commit -s`). It certifies the
  [Developer Certificate of Origin 1.1](https://developercertificate.org).
  The job `sign-off (DCO)` of CI fails a pull request with a commit that
  lacks it.
