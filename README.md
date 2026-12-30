# KMIPKit-Server

A standard KMIP server, written in Rust, that a vendor adapts to its product
with a plugin. The server carries the protocol, the clients, the permissions,
the catalogue of objects, their states and the audit trail; the plugin keeps
the keys and does the cryptography.

> **Not for production.** Do not put production keys behind it. It is a
> laboratory server, with no external audit and one maintainer. Nothing of
> it is released.

Read this first:

- **It speaks KMIP 2.0, 2.1 and 3.0, and never KMIP 1.x.** KMIP 3.0 is
  still an OASIS draft, and the server follows the drafts. A client that
  speaks only KMIP 1.x is answered an error: VMware vSphere, for one, asks
  for 1.1.
- **One server, one plugin.** A server serves one backend (an HSM, another
  key manager, an encrypted file). Two backends are two servers.
- **Code from outside cannot be merged yet.** Bug reports and ideas are
  welcome; pull requests are read and answered, and stay open
  ([Contributing](#contributing)).
- **It is AGPL-3.0, with a commercial licence for those who need one**
  ([Licences](#licences)).

## Try it

With Docker, from the root of the repository:

```bash
(umask 077; echo "POSTGRES_PASSWORD=$(openssl rand -hex 32)" > deploy/.env)
docker compose --file deploy/compose.yaml up --build --detach --wait
docker compose --file deploy/compose.yaml cp server:/home/nonroot/lab/clients lab-clients
```

A server listens on `127.0.0.1:5696`, for this machine alone, with its
PostgreSQL. `lab-clients` has the certificates of five clients. **They are
test certificates, made on the spot, and so is the master key: never give
it a real key.** [`docs/installation.md`](docs/installation.md) is the
guide, with Docker and without it.

## What it does

| | Today |
|---|---|
| Operations | *Create* of a symmetric key, *Create Key Pair*, *Re-key*, *Re-key Key Pair*, *Register*, *Import*, *Export*, *Get*, *Locate*, *Check*, *Activate*, *Deactivate* (3.0), *Revoke*, *Destroy*, *Obliterate* (3.0), *Get Usage Allocation*, those that read and change attributes, *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *MAC Verify*, *Encapsulate* and *Decapsulate* (3.0), *Derive Key*, *Create Split Key* and *Join Split Key*, *Certify*, *Re-certify* and *Validate* if the configuration turns them on, *Query*, *Discover Versions*, *Ping*, *Get Constraints*, *Login*, *Logout*, *Interop*, *Log* and *Set Endpoint Role*, after which the server sends *Notify* and *Put* |
| Objects | Symmetric keys (AES, 3DES, ChaCha20, and those of a MAC), secret data, opaque objects, certificates and requests for them, PGP keys, parts of keys, public keys, and RSA, DSA, EC, Ed25519 and ML-KEM private keys |
| Ciphers, with the software plugin | AES in ECB, CBC and GCM; 3DES in ECB and CBC; ChaCha20 and ChaCha20-Poly1305 |
| Signatures, with the software plugin | RSA with *PKCS1 v1.5* and *PSS*; ECDSA on P-224, P-256, P-384 and P-521, and on three curves of Brainpool and secp256k1 if they are turned on; with SHA-2 and SHA-3. Ed25519 |
| MACs, with the software plugin | HMAC with SHA-2 and SHA-3, and CMAC with AES and 3DES |
| Secrets to share, with the software plugin | `RSASVE` with RSA, and `DHKEM` on P-256, P-384 and P-521; ML-KEM (FIPS 203), with OpenSSL 3.5 or later |
| Clients | Each is a certificate, enrolled, with the operations it may ask for. What is not written is denied. A stolen one can be denied without a restart, and a client may be asked for a user and a password too. In KMIP 3.0 its users can be made with *Create User*, if the configuration turns it on |
| Audit trail | A line for each operation. What cannot be written there is not done |
| Transport | TTLV over TLS 1.2 or later; and, if the configuration opens that door, TTLV, JSON and XML over HTTPS |
| Web console | The door of one, in a program that is built with it: a certificate, and a user with its password ([`docs/console.md`](docs/console.md)). The server answers what its screens look at, and requests of KMIP; it does not change anything of its own from there yet |

**What it does not do**, among others: it does not replace a key by itself
when a date comes; it asks for no list of revoked certificates; with [several nodes](docs/nodes.md), data in several
requests goes on only in the node where it began; and nobody has tried it with an HSM: its
PKCS#11 plugin was tried with SoftHSM, which is a program. As it
is configured by default it claims no KMIP profile, because of the TLS they ask
for ([which it can claim](docs/configuration.md#the-profiles-of-kmip)).

**What it was tried with** is in
[`docs/conformance.md`](docs/conformance.md), which a program writes on
every change: the mandatory OASIS test cases of the server profiles, with
the reason of each that fails,
and the battery of KMIPKit. That is with the software plugin;
[`docs/conformance-pkcs11.md`](docs/conformance-pkcs11.md) is the same with the
PKCS#11 one, and [`docs/conformance-kmip.md`](docs/conformance-kmip.md) with the
KMIP bridge.

## Licences

Each folder has one licence, and each package states it in its `Cargo.toml`.

| Folder | What is in it | Licence |
|---|---|---|
| `server/` | The core: the server as a library, its catalogue on PostgreSQL, its side of a plugin in another process, the executable, an example of the program of a vendor | AGPL-3.0-only |
| `plugins/` | The plugins of this project: software, compiled in or in a process of its own; PKCS#11, in a process of its own, with its systemd unit; a bridge to another KMIP server, compiled in | AGPL-3.0-only |
| `contract/` | What the author of a plugin builds on: the contract (a Rust trait and its types), the checker a plugin must pass, a fake backend for tests, the contract as gRPC messages, the library that puts a plugin in a process of its own, an example plugin with its systemd unit, and for a plugin in C its headers, the program that loads it and an example | Apache-2.0 |
| `console/` | The web console: a page to operate the server from. A server built with it gives it ([`docs/console.md`](docs/console.md)). How it is built is in [`console/README.md`](console/README.md) | AGPL-3.0-only |
| Everything else | The image, the lab and the systemd unit of the server (`deploy/`), the cases expected to fail (`conformance/`), the rules of the repository (`xtask/`), the documentation, the workflows | AGPL-3.0-only |

The texts are [`LICENSE`](LICENSE) (the GNU Affero General Public License,
version 3) and [`contract/LICENSE`](contract/LICENSE) (the Apache License,
version 2.0).

Two rules keep the two apart, and `cargo xtask check` fails a change that
breaks either: what is in `contract/` never depends on the core nor on the
plugins of this project, and the licence of each package is the one of its
folder. So a vendor writes a plugin on Apache-2.0 code only. A program that
compiles the core in is a work with the core, under the AGPL. The reasons are
in [decision 0002](docs/decisions/0002-licences-the-apache-boundary-and-outside-contributions.md).
None of this is legal advice.

**A commercial licence**, for those who cannot use the core under the AGPL,
is available from the maintainers: write to vgarciaaguilar97@gmail.com.

## Contributing

**Code contributions are not accepted yet.** To offer the core under another
licence, the project must hold every right to its code, and that takes a
contributor agreement that is not written yet. Until it exists, nothing
written by someone outside the project is merged, in any folder; a sign-off
on a commit says where code comes from, and does not give that permission.

Reports of bugs and ideas are not code, and are welcome: open an issue.
[`CONTRIBUTING.md`](CONTRIBUTING.md) has the rule and how the repository
works.

## Security

A vulnerability is reported in private, never in an issue:
[`SECURITY.md`](SECURITY.md).

## Documentation

The decisions behind the design, each with its reasons, are in
[`docs/decisions/`](docs/decisions/README.md). What changes is in
[`CHANGELOG.md`](CHANGELOG.md).

How to start it is in [`docs/installation.md`](docs/installation.md), and
every setting of its configuration file in
[`docs/configuration.md`](docs/configuration.md). Before either, read what it
protects, from whom, and what it does not stop:
[`docs/threat-model.md`](docs/threat-model.md).

The contract a plugin is written against is the package `kmipkit-plugin`.
[`docs/plugin-author.md`](docs/plugin-author.md) goes from an empty folder to
a plugin that passes the checker, and
[`docs/plugin-author-c.md`](docs/plugin-author-c.md) does it in C.
[`docs/contract.md`](docs/contract.md) describes the contract for a vendor, and its
code has the exact text: `cargo doc --no-deps -p kmipkit-plugin --open`.
It is at version 0.5, and a change to it takes a written decision
([0009](docs/decisions/0009-contract-0-1-is-closed.md),
[0032](docs/decisions/0032-contract-0-2.md),
[0080](docs/decisions/0080-contract-0-3-key-encapsulation.md) and
[0090](docs/decisions/0090-contract-0-4.md)).
[`docs/contract-notes.md`](docs/contract-notes.md) says what changed in it
on the way, and why.

[`docs/vendor-program.md`](docs/vendor-program.md) is for a vendor that ships a
server under its own name, with its plugin compiled in: the whole server is a
library, and the `main` is a few lines.

The PKCS#11 plugin keeps the keys in a token, from where they never leave.
It was tried with SoftHSM and with no HSM:
[`docs/plugin-pkcs11.md`](docs/plugin-pkcs11.md) says what was tried, how to
install it and how its PIN is kept.

The KMIP bridge keeps the keys in another KMIP server, of which this one is
a client. It was tried with Cosmian KMS:
[`docs/plugin-kmip.md`](docs/plugin-kmip.md) says what was tried, what
happens when the two do not agree, and what is lost when the other is away.

The software plugin keeps the keys in the server itself, sealed with a
master key that lives in a file. It is not an HSM:
[`docs/plugin-software.md`](docs/plugin-software.md) says what it does
not protect, before anything else.

The catalogue, where the server keeps what it knows of every object, is
PostgreSQL behind an interface. [`docs/catalogue.md`](docs/catalogue.md)
describes its tables, its settings and how to run its tests, which need a
PostgreSQL. [`docs/objects.md`](docs/objects.md) has what an object is
made of, the attributes the server keeps of it, how each version of KMIP
is told them, and the states of an object. [`docs/crypt.md`](docs/crypt.md)
has how a client encrypts and decrypts with a key, and what it is answered
when it may not, and [`docs/hash.md`](docs/hash.md) how it asks a hash and
random bytes. [`docs/compare.md`](docs/compare.md) has how the server finds
that a backend lost a key, or has one nobody knows, and
[`docs/adopt.md`](docs/adopt.md) how the keys a backend had become objects.
[`docs/nodes.md`](docs/nodes.md) has how two or three servers are one, so that one
can stop, and [`docs/tenants.md`](docs/tenants.md) how one serves several organisations that do not
know of each other. [`docs/backup.md`](docs/backup.md) has how to copy the catalogue and restore
it, and why a restored one waits for somebody to say yes.
[`docs/metrics.md`](docs/metrics.md) has the numbers the server gives to
Prometheus, and the alarms worth having.
[`docs/performance.md`](docs/performance.md) has what was
measured.
