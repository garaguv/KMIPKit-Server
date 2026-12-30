# Changelog

What changes for someone who runs the server or writes a plugin. Nothing is
released yet.

## Unreleased

- The repository: the workspace with its empty packages, the licences
  (AGPL-3.0-only; Apache-2.0 in `contract/`), the rules that keep them apart
  (`cargo xtask check`), the first seven decisions and the continuous
  integration.
- The contract of the plugins, version 0.1:
  the package `kmipkit-plugin` (the traits `Plugin` and `Backend`, their
  types, the errors with the KMIP result reason of each, and `checked`),
  the checker `kmipkit-plugin-check` (eleven checks and a report) and the
  fake backend `kmipkit-plugin-fake`, which passes it.
- The spike bridge (`spikes/spike-bridge`): a throwaway plugin that keeps
  keys in another KMIP server, written to try the contract against a real
  backend, Cosmian KMS in continuous integration. It is not a plugin to
  use. It passes the checker against Cosmian KMS 5.30.0 and Utimaco ESKM
  8.54.9. What it changed in the contract: `find_key` answers every key
  that has the label, not one; the checker activates a key before it
  encrypts with it, and the fake backend uses a key only while it is
  Active; `checked` refuses an IV that AES cannot have in CBC, CFB or OFB.
  [`docs/contract-notes.md`](docs/contract-notes.md) has the reasons. The KMIP
  bridge below took its place, and it is gone.
- The PKCS#11 spike (`spikes/spike-softhsm`): a second throwaway plugin,
  which keeps AES keys in a PKCS#11 token through the crate `cryptoki`
  (decision 0008). It is tried with SoftHSM 2.6.1, in continuous
  integration only. The PKCS#11 plugin below took its place, and it is gone.
- A new kind of error, `BadSettings`: what `open` answers to settings the
  plugin cannot use, or the backend refuses, such as a wrong PIN. The
  checker asks for it, and the fake backend takes `{}` as its settings and
  nothing else.
- **Contract 0.1 is closed** (decision 0009). The same checker passes on
  the fake backend, on Cosmian KMS and on SoftHSM.
  [`docs/contract.md`](docs/contract.md) describes the whole contract for a
  vendor. A change to it now takes a written decision.
- The catalogue: the interface `Store` of the core
  (`kmipkit_server_core::store`) and its implementation on PostgreSQL,
  `kmipkit-server-postgres`, with the tables `meta`, `objects`,
  `attributes`, `journal`, `audit` and `schema_migrations`. An object, its
  audit line and its row of the journal are saved together or not at all;
  a change to an object names the version it read and is refused if the
  object changed since; every query names its tenant; a catalogue made
  with one plugin does not open with another, and one changed by a newer
  server does not open with an older one. The connection to PostgreSQL is
  over TLS unless the server is local. PostgreSQL 18 or later, through
  the crate `postgres` (decisions 0010, 0011 and 0012).
  [`docs/catalogue.md`](docs/catalogue.md) describes it.
- The tests of the catalogue need a PostgreSQL and fail without one:
  `scripts/test-postgres.sh start` runs it in a container.
- **The server starts.** `kmipkit-server run <file>` reads a configuration
  file in YAML, listens on TLS with client certificates and answers
  *Discover Versions*, *Query*, *Interop* and *Log* in KMIP 2.0, 2.1 and
  3.0; any other operation is answered *Operation Not Supported*, and a
  request in KMIP 1.x an error, not a closed connection. A client is a
  certificate enrolled by its fingerprint, or by its issuer and subject,
  and may ask for the operations written for it and no other. Limits, each
  a setting: connections in all and per client, the size of a request, the
  items of a batch, the depth of a structure, the time of the handshake,
  of silence and of stopping. `SIGTERM` and `SIGINT` stop it after what it
  is answering. `kmipkit-server validate <file>` checks a file and starts
  nothing. The server holds no keys yet, and does not open the catalogue
  yet. It says it is not for production each time it starts.
  [`docs/configuration.md`](docs/configuration.md) has every setting,
  the ones of the catalogue too (decisions 0013, 0014 and 0015).
- **The software plugin** (`plugins/kmipkit-plugin-software`): the server
  keeps the keys itself, with no HSM. A key is inside its reference,
  sealed with AES-256-GCM under a master key and bound to the identifier
  of its object; the plugin stores nothing. The master key is a file that
  only its owner may open, made on purpose and never when the plugin
  opens; it is replaced without closing the old references. Symmetric keys
  (AES, 3DES, ChaCha20, ChaCha20-Poly1305), secret data and opaque
  objects; AES in ECB, CBC and GCM, 3DES in ECB and CBC, whole or in
  pieces; random bytes. All the cryptography is OpenSSL's. It passes the
  checker and gives the known answers of the OASIS cases `CS-BC-M-*-30`.
  **It is not an HSM**: [`docs/plugin-software.md`](docs/plugin-software.md)
  says what it does not protect, and decision 0016 has the format and what
  an attacker gets.
- **The core, with the journal** (`kmipkit_server_core::core` and
  `gate`): *Create* of a symmetric key and *Destroy*, each in three
  steps, so that whatever is cut between the backend and the catalogue
  leaves a row that says what to do. A creation that was not answered
  "success" is undone, a destruction is finished, by the request if it
  can and by a task of the server if not. A commit cut half way is not
  guessed. The plugin is never called more times at once than it said it
  takes, and a call that finds no room before its deadline is answered
  *Server Limit Exceeded*. Every item of a batch has its line in the
  audit trail, and what cannot be audited is refused. A backend that
  keeps its keys and has no labels can be left with an orphan key, which
  the journal says and cannot repair.
  [`docs/journal.md`](docs/journal.md) has every case with its test, and
  decision 0017 the reasons.
- **The server keeps keys.** `kmipkit-server run` opens the catalogue and
  then the plugin the file names, and answers *Create* and *Destroy*. The
  file has two new blocks: `plugin` (its name, the time a call may take
  and its settings; required) and `journal` (how often its task runs and
  how long it looks for a key nobody knows about). A configuration file
  without `plugin` no longer starts. `kmipkit-server create-master-key
  <new file>` makes a master key for the software plugin; the server
  never makes one by itself. A catalogue made with another plugin stops
  the server before it opens anything else.
- A response has no *Server Correlation Value* when its request has a
  *Client Correlation Value*, as the OASIS test cases have it; the log
  has both. The cases SKFF-M-1 to SKFF-M-4 of KMIP 2.0, 2.1 and 3.0 pass
  against the server with the software plugin, in continuous integration.
- The attributes of an object. *Create* takes the attributes of the
  Baseline Server that an object can have today, a *Name* and vendor
  attributes among them, and refuses any other (*Unsupported Attribute*,
  *Attribute Read Only*, *Attribute Single Valued*). The server sets the
  dates, *Extractable*, *Sensitive*, *Fresh*, the *Digest* the backend
  gives and the rest of what only a server sets. *Get Attributes* reads
  them in KMIP 2.0, 2.1 and 3.0, each in its own shape: an object made in
  one version is read in the others. An *Activation Date* and a
  *Deactivation Date* move the state when they come, and *Destroy* sets
  the *Destroy Date*. A client needs `GetAttributes` among its
  `operations` to read them. [`docs/objects.md`](docs/objects.md) has
  the list, and decision 0018 the reasons. The case SKLC-M-1 of KMIP
  2.0, 2.1 and 3.0 passes, in continuous integration.
- *Activate* and *Revoke*, with the whole table of states and its dates.
  A *Revoke* for a compromise leaves the object Compromised; in KMIP 2.0
  and 2.1 any other reason deactivates an Active object, and in KMIP 3.0
  every *Revoke* compromises, as each specification says. A step the
  table does not have is answered *Wrong Key Lifecycle State*, and
  *Permission Denied* to a client of KMIP 2.0, as the test cases of each
  version expect. A plugin
  that keeps the state of its keys is told of each change through the
  journal: it goes first and may refuse, but a compromise is written in
  the catalogue at once and the plugin is told afterwards, until it has
  heard (decision 0019, and "A change of state" in
  [`docs/journal.md`](docs/journal.md)). A client needs `Activate` and
  `Revoke` among its `operations`. The case SKLC-M-2 of KMIP 2.0, 2.1 and
  3.0 passes, in continuous integration.
- *Register*, *Get* and *Obliterate*. A symmetric key, a secret datum and
  an opaque object are registered in the backend, through the journal; a
  public key and an X.509 certificate, in the catalogue, which keeps
  nothing secret: what cannot be seen to be a public key is not taken as
  one. *Get* gives an object in the format it was registered in, and
  refuses one that is sensitive, not extractable or destroyed. The server
  computes the *Digest* of what is registered, and reads the attributes
  of a certificate from it. *Destroy* also destroys an object the
  catalogue keeps whole. *Obliterate*, of KMIP 3.0, removes an object
  with its key and its attributes, and leaves its audit trail; a client
  needs `Obliterate` among its `operations`, as it needs `Register` and
  `Get` (decision 0020, and "What an object is made of" in
  [`docs/objects.md`](docs/objects.md)).
- *Locate*: a search by the attributes of the objects, those of a vendor
  too, with *Maximum Items*, *Offset Items*, *Located Items*, *Storage
  Status Mask*, *Object Group Member* and, in KMIP 3.0, *Object Class
  Mask*. A client finds its own objects and is told nothing of the
  others, not how many there are. A search by *State* finds what *Get
  Attributes* says, dates counted. No search reads the whole catalogue:
  it answers 1000 identifiers at most and counts up to 10000, which the
  new block `locate` of the configuration changes. The catalogue has its
  second schema change, which the server applies when it starts. A
  client needs `Locate` among its `operations` (decision 0021, and "A
  search" in [`docs/objects.md`](docs/objects.md)). The cases BL-M-1,
  BL-M-4 and SKFF-M-5 to SKFF-M-8 of KMIP 2.0, 2.1 and 3.0 pass, in
  continuous integration.
- The attributes of an object that exists: *Add Attribute*, *Modify
  Attribute*, *Set Attribute*, *Adjust Attribute*, *Delete Attribute*,
  *Get Attribute List* and *Check*, with the rules the specification
  gives each attribute (who may set it, change it and delete it, and
  whether it has one value) and the error each operation has for each
  fault. *Extractable* only becomes false and *Sensitive* only becomes
  true. Every object now has a *Lease Time* (the new setting
  `objects.lease_time_seconds`, 3600 unless told), a *Protection Storage
  Mask*, and in KMIP 3.0 an *Object Class*; a key the server makes has a
  *Random Number Generator*, *Unspecified*. **A *Name* is now of one
  object of the server that is not destroyed**: a second object with it
  is answered *Non Unique Name Attribute*, and it is the database that
  decides. The catalogue has its third schema change, which the server
  applies when it starts; where a catalogue already had two objects with
  one name, the older holds it. A client needs each operation among its
  `operations` (decision 0022, and "A change of an attribute" in
  [`docs/objects.md`](docs/objects.md)). The cases BL-M-3, 5, 6, 8, 10 and 12, SKFF-M-9 to
  12 and SKLC-M-3 of the three versions and BL-M-14 of KMIP 3.0 pass, in
  continuous integration, but SKFF-M-9 of KMIP 3.0: its answer of *Get
  Attribute List* is in another order than that of the three cases after
  it, and the player compares in order.
- A change of an attribute the backend keeps itself (`keeps` of its
  capabilities) goes to the backend first, with `set_attributes`,
  through the journal: the backend may refuse, and what is cut half way
  is settled by what the backend says of the key (decision 0023, and "A
  change of an attribute the backend keeps" in
  [`docs/journal.md`](docs/journal.md)). An attribute with several
  values is not changed in such a backend. Nothing changes with the
  software plugin, which keeps none.
- *Batch Error Continuation Option* *Undo*: when an item of the batch
  fails, what the items before it changed is put back, and they are
  answered *Operation Undone*. Only what is of the catalogue alone is
  undone: a change of state or of an attribute that the backend does not
  keep, and what only reads. A request with an item before its last that
  could not be undone (*Create*, *Register*, *Get*, *Destroy*...) is
  refused whole, *Feature Not Supported*, before anything is done.
  *Query* says *Batch Undo Capability* true with a backend that lets a
  change be undone, as the software plugin does (decision 0024). The
  case BL-M-2 of the three versions passes, in continuous integration.
- *Register* of a private key of RSA (*PKCS#1*, *PKCS#8*, *Transparent
  RSA Private Key*) and of DSA (*Transparent DSA Private Key*,
  *PKCS#8*), and *Get* of an RSA or a DSA key, private or public, in
  the format it came in or in another of its algorithm. OpenSSL reads
  and writes them. A key is checked before it is kept: what is not a
  key, a key above 8192 bits (RSA) or 3072 (DSA), and a *Key Block* or
  an attribute that says another algorithm or length than the key has,
  are refused. An RSA or a DSA public key now has its *Digest* in the
  default format of its algorithm too. A *Get* in a format the object
  is not given in is refused before the backend is asked for the key
  (decision 0025, and "The formats of a key" in
  [`docs/objects.md`](docs/objects.md)). The software plugin keeps RSA
  and DSA private keys, and does nothing with them yet. The cases
  BL-M-7, 9, 11 and 13 of the three versions pass, in continuous
  integration: the Baseline Server of KMIP 2.0 and 2.1 is whole.
- ***Encrypt* and *Decrypt*** with a symmetric key, in KMIP 2.0, 2.1 and
  3.0. The backend encrypts, and the key does not leave it. With the
  software plugin: AES in ECB, CBC and GCM, 3DES in ECB and CBC, ChaCha20
  and ChaCha20-Poly1305. A key is used while it is *Active* and its dates,
  its *Cryptographic Usage Mask* and its *Usage Limits* allow it. An IV is
  made at random when the request gives none, and answered. Data may come
  in several requests (*Correlation Value*); to decrypt with a tag, none
  of the clear data is given until the tag has verified. A client needs
  `Encrypt` and `Decrypt` among its `operations`. New settings: `streams`
  (decision 0026, and [`docs/crypt.md`](docs/crypt.md)). The CS-BC-M cases
  of the three versions pass, in continuous integration, but CS-BC-M-13
  of KMIP 2.0: it asks for a random IV and has the one of one run, which
  the player compares.
- The lines of the audit trail that change nothing are written in groups,
  one transaction for all those that wait.
- *Usage Limits* are no longer changed nor deleted once some are used.
- The software plugin takes a tag of 12 to 16 bytes with
  ChaCha20-Poly1305, and not of 16 alone.
- **The lab.** `kmipkit-server lab <lab file> <folder>` makes test
  certificates, four clients and a test master key, and serves with the
  software plugin: it needs a PostgreSQL and nothing else. It says that it
  is a lab each time it starts, listens on this machine unless told
  otherwise, and its catalogue is of no other server.
  `deploy/compose.yaml` starts it with its PostgreSQL, from an image built
  from the sources (`deploy/Dockerfile`) that has no shell, no root and no
  secret. No image is published.
  [`docs/installation.md`](docs/installation.md) is the guide (decision
  0027).
- `kmipkit-server health <address>` says whether a server attends there.
  A connection from the machine itself that ends without a word is now
  logged at `debug`, and not at `info`.
- **A key that is not *Active* may decrypt with a special permission**, as
  NIST SP 800-57 Part 1 Rev. 5 and KMIP have it (decision 0028). New setting
  of each client, `process_with_keys`: `Deactivated`, `Compromised`, both or,
  unless it is written, none. Such a key never encrypts, and no setting
  allows it. The audit trail tells these uses apart: `success (Deactivated
  key)`. The lab gives the permission to nobody.
- [`docs/conformance.md`](docs/conformance.md): which mandatory OASIS cases
  pass, case by case, and why the others do not (57 of 59 in KMIP 2.0, 58 of
  59 in 2.1, 60 of 68 in 3.0), and what the battery of KMIPKit says. `cargo
  xtask conformance` writes it, and the continuous integration checks it
  against the image. KMIPKit is taken at a later commit, whose player
  compares *Get Attribute List* in any order: SKFF-M-9 of KMIP 3.0 passes.
- **The contract of the plugins as gRPC messages**, for a plugin in a
  process of its own: the package `kmipkit-plugin-grpc` (Apache-2.0), with
  `proto/plugin.proto` and the conversion to the types of the contract and
  back (decision 0029). The contract does not change.
- **A plugin in a process of its own: the server's side** (decision 0030).
  New settings `plugin.process.socket` and `plugin.process.user_id`: a Unix
  socket, whose path, owner and mode are checked, and whose other end must
  be of that user. If the plugin falls, hangs or answers what cannot be read,
  the server goes on, connects again by itself, and settles its journal
  before it uses it.
- **A plugin in a process of its own: its own side** (decision 0031). The
  package `kmipkit-plugin-process` (Apache-2.0) makes a process of anything
  written against the contract, with a `main` of one line. It serves the user
  of the server and nobody else, one connection at a time; measures each
  request before it reads it; and ends the calls under way before it closes
  the backend. `kmipkit-plugin-example` is a whole plugin on it, and
  [`docs/plugin-author.md`](docs/plugin-author.md) the guide, from an empty
  folder.
- `kmipkit-server check-plugin <file>` plays the checker of the contract
  against a plugin, through its process.
- Units of systemd for the server and for a plugin, each as a user of its
  own ([`docs/installation.md`](docs/installation.md#with-systemd)).
- A line of the log of the server that cannot be written, on a full disk for
  one, is lost, and no longer ends the request or the thread that wrote it.
- A lab may start a plugin itself: `plugin.program` in the lab file. The
  software plugin is also a program, `kmipkit-plugin-software`, which the
  image has.
- The server has no core dumps, on Linux, whatever its plugin.
- What a request leaves to the journal is looked at in the next pass, and
  not after `journal.interval_seconds`; and a backend that was down is not
  used again until the pass got to the end of what was due. A row that cannot
  be settled in three attempts does not keep it closed.
- A call that waited for its place and has less than a tenth of
  `plugin.timeout_seconds` left is answered *Server Limit Exceeded*, and is
  not sent.
- **Contract 0.2** (decision 0032): five calls more, `create_key_pair`,
  `sign`, `verify`, `mac` and `verify_mac`, each declared on its own, with
  their gRPC messages. No call of 0.1 changes. The server works with a
  plugin process of 0.1, and offers nothing of what is new with it; a
  plugin of 0.2 does not work with a server of 0.1. A plugin in Rust is
  compiled again and changes nothing. The checker has two checks more, 12
  and 13, and holds a backend that keeps the usage mask to show it. `Debug`
  of `Crypt` and `Crypted` no longer shows the IV and the tag.
- ***Create Key Pair*, *Sign* and *Signature Verify*** in KMIP 2.0, 2.1 and
  3.0 (decision 0033, [`docs/signatures.md`](docs/signatures.md)). The
  software plugin makes pairs of RSA (2048, 3072 and 4096 bits) and of EC
  (P-256, P-384 and P-521), and signs with SHA-2. SHA-1 signs nothing, and
  is verified unless `signatures.verify_sha1` is `false`. A client needs
  `CreateKeyPair`, `Sign` and `SignatureVerify` among its `operations`. New
  settings: `key_pairs.rsa_max_bits` and `signatures.verify_sha1`.
- *Register* and *Get* of private and public keys on P-256, P-384 and P-521,
  in their transparent formats, *PKCS#8* and *X.509*. **A public key on one
  of those curves whose point is not on it is now refused**; before, it was
  kept without being read. A client may name such a key by `ECDSA` when it
  registers it: the object says `EC`. *Cryptographic Domain Parameters* is
  an attribute a client gives when it makes or registers a key, and not later.
- ***MAC* and *MAC Verify*** in KMIP 2.0, 2.1 and 3.0 (decision 0034,
  [`docs/signatures.md`](docs/signatures.md#macs)). The software plugin has
  HMAC with SHA-224, SHA-256, SHA-384 and SHA-512, and makes and takes keys
  for them, from 112 to 4096 bits. A client needs `MAC` and `MACVerify`
  among its `operations`.
- **The PKCS#11 plugin** (`plugins/kmipkit-plugin-pkcs11`, decision 0035,
  [`docs/plugin-pkcs11.md`](docs/plugin-pkcs11.md)): the keys are made in a
  token, are used in it and never leave it. AES and 3DES, RSA and EC pairs,
  HMAC, random numbers: what the token says it does, asked when it opens. It
  runs in a process of its own, with a systemd unit, and takes its PIN from a
  file or a credential of systemd; one that the token refused is not tried
  again. *Register* is off unless `import` is on. A token that is taken out and
  put in again is found by itself. **It was tried with SoftHSM 2.6.1 and with
  no HSM.** [`docs/conformance-pkcs11.md`](docs/conformance-pkcs11.md) has what
  the OASIS cases and the battery say of it.
- **The KMIP bridge** (`plugins/kmipkit-plugin-kmip`, decision 0036,
  [`docs/plugin-kmip.md`](docs/plugin-kmip.md)): `plugin.name: kmip`. The keys
  are made in another KMIP server and are used there: symmetric keys, RSA and
  EC pairs, signatures, MACs, what its *Query* says that it does. The state of a
  key is kept in both, and the other server is told first. The certificate of
  the other server is always checked. Every signature is verified before it is
  given. An answer that is lost is an outcome nobody knows only if something may
  have changed, and the journal settles it. The number of each request goes in
  its *Client Correlation Value*. **It was tried with Cosmian KMS 5.30.0.**
  [`docs/conformance-kmip.md`](docs/conformance-kmip.md) has the OASIS cases. A
  lab takes `name: kmip` too.
- **A key with an *Activation Date* that has come, in a backend that keeps the
  state of its keys** (decision 0037): *Create*, *Create Key Pair* and *Register*
  make it and activate it there. The client gets a key that is *Active*, or none.
  A key that is undone there is revoked first if it is *Active*. A date that is
  still to come, a *Deactivation Date* and a *Protect Stop Date* are refused as
  before.
- With two servers on one catalogue, a creation that took longer than its time in
  one could be saved with a key that the other had just destroyed, if the other
  fell at that moment. The journal says now that it takes a creation before it
  undoes it.
- `cargo xtask conformance` takes the plugin as a fourth argument, and writes
  the page of each.
- **The checker looks at every promise of the contract, or says why it
  cannot** (decision 0040,
  [`docs/contract-checks.md`](docs/contract-checks.md)). It has fourteen
  checks. The thirteen there were look at more: the tag apart and a tag that
  is wrong, the IV the backend chooses, a destroyed key in every call and in
  `find_key`, a `destroy_key` that arrives late, *Deactivate* and a *Revoke*
  that is not a compromise, a key that is used before it is Active, the
  capabilities when the backend is opened again, the hash of each library, a
  request that is too large, every size that is declared, a digest. The new
  one reads every error and every answer for a key, the data of a call or a
  secret of the settings. **A plugin that passed may fail now.**
  `check_with` takes what the author has to tell: the secrets of its
  settings. The fake backend has 51 ways of being wrong, `Fault::ALL`, and
  each makes its check fail.
- **The checker fails no plugin for a coarse declaration.** `supports` names
  a call and may name no algorithm, and `UnsupportedParameters` has the last
  word: a `create_key_pair`, a `verify` or a `verify_mac` that answers it is
  a note in the report, or a check that is skipped, and not a failure. A
  plugin of key pairs alone no longer has its first check skipped whole.
- **A plugin that panics in `open` or in `info` gets a report**, and the
  checks after it say that no backend is open: they went on against nothing.
- The fake backend no longer loses the long data of a key to a call about
  another key that uses its reference, and takes as an EC key on P-256 only
  a key on that curve.
- **A batch that asks for *Undo* is undone also when its answer is too
  large.** A failure that did not fit in the *Maximum Response Size* ended
  the batch with what the items before it had done still done, and answered
  as a success.
- *Obliterate* asks first whether its answer fits in the *Maximum Response
  Size*: it removed the object and its key, and answered that it had failed.
  It is not offered with a backend that destroys its keys some days later, as
  *Destroy* is not.
- A *Get* that waits for another operation on the same object looks at the
  object again before it gives the key: it gave one that had been destroyed,
  or made sensitive, in the meantime.
- In KMIP 2.0 and 2.1 only an item that makes or finds an object leaves the
  *ID Placeholder*, as their section 6.1 says. An *Activate* or a *Get* of
  another object replaced it, and the items that followed went to that one.
- An unknown *Revocation Reason Code*, *Batch Error Continuation Option* or
  *Asynchronous Indicator* is answered *Invalid Field*. Such a *Revoke*
  deactivated the key as if it had not been compromised, and the other two
  were ignored.
- The audit trail has a line for each item of a request that is refused
  whole, and for a change that waited for another until its time ended. An
  answer that did not fit is no longer written as a success.
- **An object has 1000 attributes at most, and 1 MiB of them; a response has
  16 MiB; a *Locate* names 64 attributes** (decision 0060). Four settings,
  `objects.max_attributes`, `objects.max_attribute_bytes`,
  `limits.max_response_bytes` and `locate.maximum_attributes`. One request
  could make two thousand million comparisons, ask for more memory than the
  server has, or leave PostgreSQL without an answer for anybody.
- In KMIP 3.0 a *Set Attribute* or a *Modify Attribute* of one kind of link
  put it in the place of a link of another kind, such as the one from a public
  key to its private key.
- A *Vendor Identification* with a character it cannot have is refused also in
  a *Delete Attribute*, an *Adjust Attribute* and a *Locate*. With a `:` in it,
  it reached the attribute of another name.
- *Locate* tells the types of a vendor attribute apart: an *Integer* 1 is not
  a *Boolean* true.
- *Register* refuses a *Cryptographic Length* below 1 and an unknown
  *Cryptographic Algorithm* where it does not read them in the object,
  *Cryptographic Domain Parameters* of what is not half of a key pair, two
  values of an attribute that has one, and a certificate with a name that has
  a zero byte, whose attribute was lost without a word.
- *Usage Limits* with a total below zero or an unknown unit are refused. An
  *Adjust Attribute* of a date the object does not have is *Invalid Data
  Type*: it was counted from 1970, and could make a key Active.
- *Query* answers the types of object of the server (*Query Objects*), and
  says that it takes long data also with a backend that signs or makes MACs
  and does not encrypt.
- A response that had a key or the data of a client left copies in memory that
  were not erased.
- **The report of the checker says what it is, and what it is not**
  (decision 0041, [`docs/plugin-report.md`](docs/plugin-report.md)). Its
  first line has the checker and its version, the plugin, its version and
  its author, the contract, the day, each library the plugin said it loaded
  with its SHA-256, that no KMIP was spoken, and that the core has had no
  external audit. A check ends in one of four ways: `Outcome::Skipped` is
  "not declared", and the new `Outcome::NotTried` is what the plugin
  declares and the checker does not know how to try. `Report::to_json`
  writes it for a machine, and `kmipkit-server check-plugin <file> --json
  <file>` to a file. What a backend must not show, and shows in an error, is
  `<hidden>` in the report. **The last line changed**: `9 passed, 0 failed,
  5 not declared, 5 not tried`.
- **The endurance part of the checker: checks 15 to 19** (decision 0042,
  [`docs/plugin-report.md`](docs/plugin-report.md#the-endurance-part)). Many
  uses of one key at the same time, up to `max_concurrent` and over it; short
  deadlines; long data that are crossed and left half way; a backend that
  goes away and comes back; and memory, files and threads that grow. They are
  tried when the author gives them a time, `Options::endurance` or
  `check-plugin --endurance <seconds>`, and are "not tried" without it. The
  fake backend goes away with `FakePlugin::set_away`, and has 17 faults more,
  in `Fault::ENDURANCE`.
- **The kit for authors is tried from outside.**
  `scripts/test-plugin-outside.sh` follows
  [`docs/plugin-author.md`](docs/plugin-author.md) in an empty folder that is
  not of the repository, with the blocks of the page itself, and the
  continuous integration runs it. Nothing the plugin is built on is under the
  AGPL: it looks at every crate. The page says what there is in the kit, and
  how to give the checker a switch that takes a backend away.
- **The example plugin no longer says that its keys are gone when its folder
  is.** With the folder away it answered `KeyNotFound`, which the server
  takes for a key that was destroyed. It answers `Unavailable`.
- **The endurance part is played in the continuous integration** against
  SoftHSM, with a token that is taken out, and against Cosmian KMS, with
  connections that are cut.
- **A call about another key no longer ends long data**, in the software
  plugin, the PKCS#11 one and the KMIP bridge. It was refused, and the long
  data was lost with it.
- **The KMIP bridge says `KeyNotFound` of a key that is gone, whatever the
  other server said first.** A server may say of a destroyed key that it
  does not leave, or that it is not in the state for it. After such a
  refusal the bridge looks at the key. A client that encrypts with a key
  the other server destroyed is answered *Key Value Not Present*, and no
  longer *Wrong Key Lifecycle State*. The new check 5 found it.
- **What an outside review found in the encryption, the signatures and the
  MACs.**
  - The page of the software plugin said that the server seals the old keys
    again after a new master key. It does not yet: **keep the old master key**
    in `master_keys` while one key sealed with it is alive.
  - A key whose *Usage Limits* are spent protects nothing, not even data of
    no bytes. A piece of long data that asks for more than is left is refused
    and the data goes on; it ended there.
  - A client has no more long data than `streams.max_per_client`, also when
    it sends their requests at the same time.
  - A *Decrypt* in several requests is refused at the first one if its tag
    has a wrong length, with *Bad Cryptographic Parameters*. It was refused at
    the last, with *Invalid Correlation Value*.
  - A new master key file is on the disk, with its folder, when
    `create_master_key_file` answers. If it cannot be, no file is left.
  - A key of HMAC-SHA1, HMAC-MD5 or Poly1305 no longer makes or verifies
    another MAC that the parameters name.
  - A *Signature Verify* with a negative *Salt Length* is *Bad Cryptographic
    Parameters* whatever the plugin.
  - A *Get* of a public key on a curve in another format is answered as what
    it is, not compressed: asked for a compressed point, it is *Key
    Compression Type Not Supported*.
  - With no IV and an *IV Length* the software plugin does not make, the
    error says that the IV is the plugin's.
- **What an outside review found in the program.**
  - **Two clients enrolled with the same subject of the same authority, from
    two files or by two paths to one, are refused.** The first was taken for
    the second, with its permissions and its keys.
  - `validate` refuses what `run` could not start with: an address that is not
    one, a certificate or an authority that cannot be read, a private key that
    is not of the certificate, a bad name of the schema, an empty setting. And
    a client whose name is empty, has more than 1024 bytes or has a U+0000:
    each of its requests was *General Failure*.
  - `kmipkit-server run server.yaml`, with the file named from its own folder
    and a master key named from there too, starts. It was refused.
  - A server that is told to stop no longer settles the whole journal first:
    it ends the row it is at, and the next start takes the rest. With many
    rows, or a request that hung, the system killed it.
    `deploy/compose.yaml` gives it 45 seconds.
  - Every command of the server turns its core dumps off before it reads
    anything. `create-master-key` and `validate` did not, and the others did
    after they had read their secrets.
  - `kmipkit-server health` fails if another program is at that address and
    says something first.
  - The folder of a plugin that a lab starts has a random name, and not the
    number of the process, which another user could take before.
  - The guide of systemd closes `/etc/kmipkit-server` to other users, and puts
    the user of the server in the group of the plugin, which `check-plugin`
    needs by hand.
  - `run` and `validate` warn if any user of the machine can read the
    configuration file: the `settings` of a plugin may have a secret.
- **What an outside review found in the contract and in a plugin in a process of
  its own.**
  - `checked` answers `Internal` when a backend gives more or fewer random
    bytes than it was asked for.
  - A plugin that is told to stop no longer serves the connection that waited
    for its turn.
  - The server does not take a reference of long data of more than 4 KiB from a
    plugin in another process. It kept up to 20 MiB for each.
- With two servers on one catalogue, a *Destroy* the backend refused to one of
  them, while the task of the other destroyed the key, left an object with no
  key that no operation could use or destroy.
- A *Destroy* or a change is answered *General Failure* when the backend
  refused it and the catalogue did not save so: the client was told that nothing
  was done, and the task did it a moment later.
- An operation that waits for another on the same object lets the task of the
  journal settle it: both waited until the time ended. A wait that ends in
  nothing has its line in the audit trail.
- An object whose name another one had before names were of one object alone
  could not be changed in anything, nor revoked.
- What a backend says of a failure is no longer in the audit trail. It is in the
  row of the journal.
- A key that was given no *Cryptographic Usage Mask* no longer gets one of no
  bits from a backend that keeps masks, and *Locate* no longer finds it by a
  mask of no bits.
- An identifier with a zero byte is *Object Not Found*, not *General Failure*.
- **What a second audit found.**
  - **The KMIP bridge finds a key pair that was destroyed by half.** If the
    undo of a *Create Key Pair* was cut after the public object was destroyed,
    the private key stayed in the other server for ever, and nothing looked
    for it again. The journal finds it by its name and destroys it.
  - **One machine with no certificate can no longer keep every client out.** 256
    connections that said nothing took every place. The TLS handshakes under way
    of one address (of one /64 in IPv6) are half of `limits.max_connections` at
    most. Several machines at once are for a firewall.
  - **The PKCS#11 plugin does not load a library that others can write.** The
    page said that only root may, and nobody looked: whoever ran code as the
    user of the server could have it load any file, beside the PIN. The file and
    each folder of its path must be of root or of the user the plugin runs as,
    and closed to writing by their group and by others. **A plugin whose library
    is in such a folder does not open now**, and says which one it is.
  - Every *Get* looks at the object again before it gives the key. Only the
    first one of each object did: a later one gave a key that was destroyed,
    obliterated or made sensitive while the backend answered.
  - A plugin in a process of its own that takes long to refuse its settings is
    not asked again. The server stopped waiting, took it for one that was not
    there and tried again, so a slow token was given a wrong PIN several times.
  - `max_streams` of the KMIP bridge is 64 unless told, and not 16: one client
    could take every long data of the bridge. In the PKCS#11 plugin it is still
    16, because each needs a session of the token. Its page says what to do.
  - **PostgreSQL cancels a statement of the server that takes more than 30
    seconds**, and nothing of its change is saved. A new setting,
    `catalogue.statement_timeout_seconds`. There was no limit. A commit and the
    changes of the schema have none.
  - `checked` refuses a key with another label from `find_key`, and a page of
    `list_keys` with more keys than were asked for. Only a plugin in a process
    of its own was held to it. The server destroys what `find_key` gives.
- **`check-plugin --endurance` does not fail a good plugin on a slow machine.** A
  creation that had no answer by its short deadline ended the connection with the
  plugin, which is right, and check 16 then asked for the key without asking
  `health`, which is what connects again. It asks it now, as the server does, and
  so does check 18.
- **The PKCS#11 plugin counts on less from a token.**
  - It looks at the length of a MAC to verify itself, and does not leave it to
    the token.
  - A change of the *Cryptographic Usage Mask* writes the uses that change and
    no other: a token may refuse to write one the key already has.
  - `CKR_SIGNATURE_INVALID` from a function that decrypts is a failure of the
    cryptography, as a GCM tag that does not verify is. It was an internal error.
  - A PIN its user has to change before it is good for anything stops the
    server when it starts, with the reason. Every call failed instead.
  - It does not ask the token for a PSS signature with a salt of 0 bytes: the
    answer is *Unsupported Cryptographic Parameters*. One that somebody else
    made is verified as before.
- A failure that does not fit in the *Maximum Response Size* of the client goes
  without its *Result Message*. It was sent whole, over the size, though without
  the message it could fit.
- ***Re-key* and *Re-key Key Pair*** (decision 0061), in KMIP 2.0, 2.1 and 3.0,
  with any plugin that makes keys. The new key takes the attributes and the names
  of the old one, each has a link to the other, and *Rotate Generation*, *Rotate
  Latest* and *Rotate Date* say which is the latest. The old key keeps its state:
  nothing deactivates it. A cut leaves the old key as it was, or the change
  whole. A client needs the new permissions `ReKey` and `ReKeyKeyPair`.
  [`docs/objects.md`](docs/objects.md#a-key-that-replaces-another) says what is
  copied and what is refused.
- **Who a client is** (decision 0062).
  - A client is enrolled by the serial number of its certificate too, with the
    authority that signed it: `issuer_and_serial_number`.
  - `denied_certificates`, a list that wins over every enrolment, by serial number or
    by fingerprint. Deny by serial number: the page says why.
  - `users` of a client: with them, each request has to bring the *Username and
    Password* of KMIP besides its certificate. Off unless they are written. The file
    has a PBKDF2 hash, which `kmipkit-server hash-password` makes. Whoever fails
    several times waits, and each time more. The audit trail has the user, in a new
    column, `user_name` (schema change 4, made when the server starts).
  - `SIGHUP` reads the clients and the denied certificates again, and closes the
    connections of those that left. It ended the server before. A file that is not
    valid changes nothing, and the log says it every minute.
  - `status_socket` and `kmipkit-server status`: whether the server can serve, and
    what is degraded.
- **The audit trail is a chain that can be checked** (decision 0063,
  [`docs/audit.md`](docs/audit.md)).
  - Each line has a hash of all its fields, written with it, and about a second
    later its place in a chain, with the hash of the line before in its own. No
    request waits for another because of it. With `audit.key_file` the hashes are
    made with a key that is not in the database.
  - `audit.send_to` sends each line to a file or to the standard output, at least
    once. If they are not taken the server goes on and says so, in its log and in
    `kmipkit-server status`; or it performs nothing more after
    `audit.refuse_after_seconds`.
  - `kmipkit-server audit verify` reads the whole chain, says the first line that
    does not fit and why, and compares it with what was sent out. It ends with 3
    if something is broken, and with 4 if it could not be read.
  - Schema change 5, made when the server starts: the lines that are there enter
    the chain. An older server does not open the catalogue after it.
  - The outcome of a line has 64 KiB at most. It had 64 MiB.
- **The catalogue is compared with the backend** (decision 0064,
  [`docs/compare.md`](docs/compare.md)).
  - `kmipkit-server compare <status_socket>` asks the running server and writes
    each difference: a key the backend no longer has, one whose state, algorithm,
    length or extractability is another, and one that no object has. It changes
    nothing, and ends with 3 if there is a difference and with 4 if nobody knows.
  - The server does it by itself when it starts and once a day
    (`compare.interval_seconds`). An object whose key is gone, said twice by the
    backend with `compare.confirm_after_seconds` between, gets *Key Value Present*,
    false. It loses it if the key comes back. The log, the audit trail and the
    status say it.
  - *Key Value Present* can be searched by. No client can give or change it.
  - `kmipkit-server status`: a backend that is down no longer makes a server that
    "cannot serve", because it answers what its catalogue knows. It is *degraded*,
    and the command ends with 3, where it ended with 1. There is a fifth line, the
    last comparison.
  - Schema change 6, made when the server starts: an index of the references.
- ***Import* and *Export*** (decision 0065), in KMIP 2.0, 2.1 and 3.0: an object
  goes from one server to another with its identifier and all its attributes.
  - *Import* takes the attributes as they come, those a server sets too, and
    refuses what the object shows to be false, an object that is destroyed and a
    key that is wrapped. An object may come *Deactivated* or *Compromised*, and is
    used as such.
  - *Replace Existing* puts the new object in the place of the old one, in any
    state, and destroys its key. A cut leaves one or the other, whole.
  - *Export* refuses what *Get* refuses. Of a destroyed object it gives the
    attributes: an object that is destroyed keeps now the form of its key, without
    the key.
  - A client needs the new permissions `Import` and `Export`, and `Destroy` too to
    replace what is not destroyed.
  - The label of an imported key in the backend is one of the server and not the
    identifier. Schema change 7, made when the server starts, adds the column. An
    older server does not open the catalogue after it.
- **The keys a backend had can be adopted** (decision 0067,
  [`docs/adopt.md`](docs/adopt.md)): `kmipkit-server key adopt <status_socket> --owner
  <client>` makes an object of each key that no object has, or of those chosen with
  `--key`.
  - It changes nothing without `--apply`, and says for each key what would be done, or why
    it is left out. It can be stopped and run again.
  - The object has what the backend says, the identifier it had there if it is free, and
    the state of the backend or the one of `--state`.
  - A public key is linked to its private key if a signature proves it.
  - The status socket can now change the catalogue. It is still of the user of the server
    alone.
  - `kmipkit-server compare` no longer shows as unknown a key that an *Import* is making.
- **A catalogue that is restored from a copy is known, and held** (decision 0068,
  [`docs/backup.md`](docs/backup.md)). The copies are made and restored with the
  tools of PostgreSQL.
  - The server performs nothing on it, and tells the backend nothing, until it is
    compared with the backend and `kmipkit-server restored accept <status_socket>`
    says yes. What the copy had half done is closed and told, never settled.
  - `kmipkit-server restored <file>` marks one that nothing shows, such as a disk
    or a virtual machine that was put back.
  - `catalogue.new_timeline_is_a_restore`: a PostgreSQL that began a new timeline
    counts as restored, a standby that took over among them. `true` unless told.
  - A schema that was restored in part does not open.
  - `kmipkit-server audit verify` says that a copy was restored, if a line does,
    when the files have lines the catalogue lost.
  - A schema change, made when the server starts: the place of the catalogue.
- **The threat model** ([`docs/threat-model.md`](docs/threat-model.md)): what is
  protected, who may attack, what stops each one with its test, what does not, and what
  whoever installs the server has to do.
  - A connection that is open when the certificate of its client expires is closed at its
    next request. Before, it went on for as long as it was used.
  - `run` and `validate` warn if others than its owner can change the configuration file.
- **The server has limits of its own for a plugin in another process** (decision
  0073, [`docs/configuration.md`](docs/configuration.md#how-far-the-server-goes-with-it)).
  - `plugin.max_message_bytes` (16 MiB) and `plugin.max_concurrent` (64) win over what
    the plugin says. Before, it could say 2 GiB. Whoever gave a plugin more than either
    raises these too: the log warns.
  - `plugin.libraries_sha256`: the libraries the plugin may load. A plugin that says it
    has loaded another is not used, when the server starts or when the plugin comes
    back. It stops an update nobody approved, and not a plugin that lies. Without it
    nothing changes, and the log says that nobody checks, with each SHA-256.
- **Metrics for Prometheus** (decision 0072, [`docs/metrics.md`](docs/metrics.md)): with
  `metrics.address` in the file the server gives them over plain HTTP, at `/metrics`, on a
  port of its own. They are off without it.
  - Requests by operation and result, and how long they took; connections, and why some were
    refused; the calls to the plugin; the state of the backend, the catalogue, the journal,
    the audit trail and the last comparison; and the versions.
  - No name, identifier or address of anybody is in them.
  - It asks nobody who they are, so an address that is not of the loopback needs
    `metrics.beyond_this_machine: true`.
  - `kmipkit-server metrics <status_socket>` writes the same.
- **A vendor can ship a server under its own name**, with its plugin compiled in
  (decision 0074, [`docs/vendor-program.md`](docs/vendor-program.md)): the package
  `kmipkit-server` is a library too, and the `main` of a program is a few lines.
  - `kmipkit-server --version`.
  - Each start says the version, the licence (AGPL-3.0-only) and where the source is;
    *Query* says it in *Build Level*.
  - `kmipkit-server status` has one more line, the last: the program and its version.
- **A plugin can be written in C, as a shared library** (decision 0076,
  [`docs/plugin-author-c.md`](docs/plugin-author-c.md)): two headers, an example and the
  program `kmipkit-plugin-c`, which loads the library and serves it to the server. All
  under Apache-2.0.
  - Every call of the contract can be written, long data in pieces too.
  - The server never loads the library. A library whose file others can write is not
    loaded, nor one built for another version of the interface.
  - What a library gives and makes no sense is an error of the plugin.
- **Clients that create keys at the same time all get them.** Before, with 4 clients or
  more, some were refused with "the creation took too long, and the server undoes it",
  above all on an empty catalogue: [`docs/performance.md`](docs/performance.md#many-creations-at-once)
  has the numbers. The changes of a server that lose to each other in PostgreSQL now go
  one after the other. What protects them is the same. With two servers on one catalogue
  it can still happen.
- **A catalogue that goes back while the server runs is held in
  `journal.interval_seconds` also when the backend is down.** Before, it was not until
  the backend was back, and the server answered from the old catalogue meanwhile.
- **Fuzzers, and a cut at every step of the journal** (decision 0066,
  [`fuzz/README.md`](fuzz/README.md)).
  - What a client, a plugin or a file may say is tried at random, in every pull
    request and every night.
  - Every operation that writes in the journal is cut at each of its writes and
    calls by one test, which makes the table of
    [`docs/journal.md`](docs/journal.md) and fails with an operation it does not
    know.
  - `kmipkit-server audit verify` said that the files fitted when a newer line
    came before an older one and those between them were missing. It ends with 4
    now, and says to name the files from the oldest to the newest.
  - It compares very long lines before it has read many: a file made on purpose
    could take gigabytes of memory.
- **Users made with KMIP** (decision 0070): *Create Credential*, *Create Group* and
  *Create User*, of KMIP 3.0. **Off unless the configuration turns them on** for a
  client, with `kmip_users`. Only a user written in the file makes them; one that was
  made may do what the file writes for its groups, and with no group nothing. It comes
  in with a password, a certificate or both, and *Destroy* ends it at once. No client
  can be called `(users) ` and something else any more.
- A request of nothing but *Interop*, *Query* and *Discover Versions* needs no
  password, from a client that has users: until now *Interop* did.
- The lab has a fifth client, `administrator`, with the user and password of the OASIS
  test cases. A lab that was made before makes all its certificates again.
- **What the *Baseline Server* of KMIP 2.0 and 2.1 still asked for** (decision
  0069):
  - A certificate has the attributes the standard says the server sets: *Cryptographic
    Algorithm* and *Cryptographic Length*, of its public key, and *X.509 Certificate
    Identifier*, *Issuer* and *Subject*. In KMIP 3.0 its *Key Format Type* is *Raw*.
    One registered before does not get them.
  - *Set Endpoint Role*: a client listens on its connection, and the server tells it
    of the changes in its objects with *Notify*, and sends it the key that replaces
    another with *Put*. It needs the new permission `SetEndpointRole`, and
    `GetAttributes` and `Get` for what it is told.
  - *Query* says the profiles the server fulfils as it is running, and none with the
    default settings: they ask for a TLS that is chosen with the new
    `listen.minimum_tls_version` and `listen.tls13_cipher_suites`. The defaults are
    the TLS there was.
  - *Query* with *Query RNGs* answers *Unspecified*, as the standard asks of a server
    that cannot say, where it answered nothing.
  - Two *Get* of a new key at once change its *Last Change Date* once, and not twice.
- **Several nodes of one server** (decision 0081): two or three `kmipkit-server` with
  one configuration, one PostgreSQL and one backend, so that one can stop and the
  clients go on. [`docs/nodes.md`](docs/nodes.md) says what it needs, what each thing
  does with several nodes, how to update them and **what does not work yet**: data in
  several requests goes on only in its node.
  With one node nothing has to change, and no setting is new.
  - A client that listens to a node is told what is changed through any, about a second
    later (decision 0084). It is told too what the server finishes after a failure, and
    what a batch undoes.
  - What a node left half done when it fell is ended by another, once.
  - Creations at once through two nodes are no longer refused on a small catalogue.
  - A key that is used through several nodes at once is counted without any use being
    refused.
  - A version that changes the schema of the catalogue does not start while other
    nodes run, and says how many there are.
  - `audit verify` takes the files that were sent out in any order, and of several
    nodes.
  - The log says when the clock of the machine is more than 5 seconds from that of
    PostgreSQL.
  - A server whose machine vanished no longer keeps what it had locked in PostgreSQL
    for hours: 40 seconds.
  - The server may no longer reach PostgreSQL through a pooler that shares sessions
    (PgBouncer in transaction mode).
- **The rest of the operations of a Baseline Server of KMIP 3.0** (decision 0078).
  - *Deactivate*, of KMIP 3.0, with its *Deactivation Reason*. A plugin that keeps the state
    of its keys is told as of the *Revoke* that deactivates in KMIP 2.x.
  - *Get Usage Allocation*: units of the *Usage Limits* of a key for what a client protects by
    itself.
  - *Login* and *Logout*: a ticket in the place of the user name and the password, on the
    same certificate, for an hour at most (`limits.ticket_longest_seconds`). It ends with
    its user and with its password. It is good in every node, and after a restart (decision 0083).
  - *Ping*, since KMIP 2.1.
  - *Set Defaults*: the algorithm, the length and the uses of the keys that a client asks for
    without saying them. **It is for every client, so it is off** unless
    `objects.set_defaults` turns it on, and it is a permission of its own. *Query* says the
    defaults, and a server that starts says who set them. *Get Constraints* answers that there
    are none.
  - No client can be called `(server)` any more.
  - The five counters of KMIP 3.0: how many times a key was used, in any version. The
    schema of the catalogue goes from 8 to 9 when the server starts, and what was used before
    is counted from the audit trail.
  - *Rotate Automatic*, *Rotate Interval*, *Rotate Name* and *Rotate Offset* are kept, and a
    *Re-key* copies them. The server replaces no key by itself, and refuses to be asked for it.
- ***Hash*, *RNG Retrieve* and *RNG Seed*** (decision 0079,
  [`docs/hash.md`](docs/hash.md)). *Hash* has SHA-2, SHA-3 and SHA-1, and MD5 only if
  `hash.md5` turns it on, with whole data or in several requests. The random bytes are of
  the backend, if it gives any. A seed is not used, and the answer says so. **A client
  needs them in its `operations`.**
- **An RSA public key encrypts and the private one decrypts**, with *OAEP*
  ([`docs/crypt.md`](docs/crypt.md#with-a-key-of-rsa)). *PKCS1 v1.5* is refused. The
  software plugin and the KMIP bridge decrypt now too, and the PKCS#11 plugin already did.
  - For who writes a plugin: a private key may be asked to decrypt, if the plugin
    declares it. The contract is the same, and the checker tries it in check 12.
  - *Encrypt* with a private key, or *Decrypt* with a public one, is *Invalid Object
    Type* now, and was *Feature Not Supported*.
- **KMIP over HTTPS** (decision 0077): a second door, in TTLV, JSON and XML. **Closed
  unless the configuration opens it**, with `listen.https`: an address of its own, and the
  same certificates, clients, permissions and limits as the first. With it, *Query*
  says the profiles *JSON Server* and *XML Server* where it says *Baseline Server*. The
  lab of `deploy/` opens it on the port 5697.
- The conformance page plays the mandatory cases of nine profiles more: HTTPS, JSON,
  XML, opaque objects, AES XTS, quantum safe, storage arrays, tape libraries and PKCS#11.
- **A line of the audit trail says by which door its request came, and in which
  encoding** (schema change 10). Those lines have the version 2 in what is sent out, with
  `door`, and their hash is made with it. The lines from before stay as they were, and
  `kmipkit-server audit verify` checks both.
- ***Encapsulate* and *Decapsulate*, of KMIP 3.0, and contract 0.3** (decision 0080): a
  secret shared with the owner of a public key, with RSA (`RSASVE`) and on P-256,
  P-384 and P-521 (`DHKEM`). It is a new *Secret Data* that the backend keeps
  ([`docs/crypt.md`](docs/crypt.md#a-secret-to-share)). Two new permissions,
  `Encapsulate` and `Decapsulate`.
  - The software plugin has both, and the KMIP bridge if the other server speaks
    KMIP 3.0 and has them. The PKCS#11 plugin does not.
  - For whoever writes a plugin: `encapsulate` and `decapsulate` in the contract, its
    messages and its header in C. Nothing of 0.2 changes. A plugin process of 0.1
    or 0.2 and a library built with the header of 0.2 work as they were.
  - The checker has twenty checks. The new one is number 14, and those after it have
    one number more.
- **ML-KEM, the standard FIPS 203 of NIST** (decision 0082): ML-KEM-512, ML-KEM-768 and
  ML-KEM-1024, in KMIP 3.0. *Create Key Pair*, *Register*, *Get* and *Export* in *PKCS#8*,
  *Seed Private Key*, *X.509* and *Raw*, and *Encapsulate* and *Decapsulate*.
  - **A wrong secret looks like a good one**: ML-KEM never says that the *Data* is wrong.
    Read [the warning](docs/crypt.md#a-secret-to-share) before you use it.
  - It needs OpenSSL 3.5 or later. With an older one the server says so, and the rest works.
  - The software plugin has it, and the KMIP bridge if the other server speaks KMIP 3.0
    and shares secrets. The bridge was tried with this server alone. The PKCS#11 plugin
    has none yet.
  - A client of KMIP 2.0 or 2.1 sees such a key without its algorithm, which has no name there.
  - ML-KEM-768, ML-KEM-1024 and the secrets they share may be *Quantum Safe*. ML-KEM-512 may
    not (decision 0086).
  - For whoever writes a plugin: check 14 tries it with examples of NIST, if the
    plugin declares it.
- **An algorithm that the version of a request does not define is refused**, *Invalid
  Attribute Value*, in *Create Key Pair*, *Register* and *Import*, and *Invalid Field* in
  *Re-key Key Pair*. Its number was taken before.
- The KMIP bridge lists the keys of a server that has a pair whose public key it does not
  read, as one of Ed25519: before, one such pair and it listed none.
- **A plugin refuses a parameter that would change a signature or a MAC and that it does
  not apply**, such as a *Context String*, with `UnsupportedParameters`. The contract said
  that it was ignored. The checker asks for it in checks 12 and 13. `ToSign` is
  `#[non_exhaustive]` now: a plugin in Rust that matches on it needs one more arm.
- **An object that asks to be *Quantum Safe* and is not is refused**, *General Failure*
  (decision 0086 has the table). Before, the server kept the attribute and did not look at it. An
  object that has it already is as it was, but a *Re-key* of an AES-128 key that has it is refused
  until the attribute is taken away.
- *Application Specific Information* is kept, and *Group Link* on any object in KMIP 3.0.
- **`plugin.may_destroy_later`** (decision 0087): with a backend that erases a key some
  time after it is asked, *Destroy* is offered if this is `true`. It is `false` unless
  it is written: the material still exists until the date that the audit trail says.
- **The PKCS#11 plugin works with tokens that do less than SoftHSM**, or that choose the
  IV (decision 0088, [`docs/plugin-pkcs11.md`](docs/plugin-pkcs11.md)). No such token
  was tried: a library that does each thing on purpose was.
  - **Fixed: with long data, a token that wrote its IV after the first call wrote it in
    memory that was free**, and the client was given an IV that was not used. The buffer
    lives as long as the data now, and an IV that changes is refused.
  - A template that is refused for an attribute is asked once more without what only says
    no. Every new key is read, and one that does more or less than was asked is destroyed.
  - An HMAC key works in a token with no `CKA_ALLOWED_MECHANISMS`: the plugin holds it to
    its MAC.
  - With no IV of the client, GCM works with a token that takes only zeros and writes its
    own. A token that leaves the zeros is refused.
  - A busy token (`CKR_FUNCTION_FAILED`) is not told as damaged data any more. With a
    private key every failure is still told in one way.
  - A token that does not say that it has a PIN (`CKF_USER_PIN_INITIALIZED`) is logged in.
  - A new setting, `known_by`: with `label`, the catalogue knows the token by its label
    and not by its serial number, for several devices that are one token.
  - A new setting, `change_uses`: with `false`, for a library with no
    `C_SetAttributeValue`, the server alone keeps a change of the usage mask.
  - A new setting, `other_keys`: with `false`, the list has only the keys the plugin made.
- **The base of a web console** (decision 0102, [`console/README.md`](console/README.md)): the page, its
  sign-in, its navigation and the components its screens are made of, in English and in Spanish. Its screens,
  which are below, were tried with the examples of its contract. **The server answers what the page looks at, and
  requests of KMIP; it changes nothing of its own from there yet**: [`docs/console.md`](docs/console.md) says what it answers, and
  a screen says that the server does not have the rest.
  - It has a control for each kind of setting and of value of KMIP that the server describes. What is wrong is
    said as it is written, and what the server refuses is put at the place it is about. The password of a user
    is hashed in the browser, and only its hash leaves it.
  - What KMIP answers, or why something was not done, comes into view when it arrives, and a link to a setting
    leaves it in the middle of the window.
- **A new look for the web console**: one graphite with a single accent, its own letters, which the server gives, the
  navigation in groups, and a mark for each key, cut by its identifier, that is the same wherever the key appears.
  - One signs in beside the logo and the name that the server gives itself, with the language and the theme a press away
    from the title: a flag, and a sun or a moon.
  - The bar says how the server is with four words, "Available", "Available, with warnings", "Unavailable" and "Unreachable",
    each with what it means, and that it is not for production, with the notices of the server behind.
  - Who is signed in is at the foot of the navigation. There they see what they may do and when the session ends, choose the
    language and the theme, and sign out.
  - KMIP goes by task, with a search among all its operations. Beside the form of a new object it says in words what will be
    made, and once made what comes next. A key to use is chosen by its mark and its name, and what comes back is beside what
    was given. What KMIP refuses and what nobody answers are told apart: with no answer it may have been done.
  - A client says first whether it is connected, what it may do in words, and any special permission.
  - **From anywhere to a screen or to an object**: Ctrl+K or the box of the bar, by its name or its identifier.
  - **The configuration has the list of its groups at the side**, which says what is changed, what waits for a restart
    and what is not at its default. Each setting is said in plain words, with its place in the file beside it. What is
    not at its default can be seen alone, and what was changed, before the server is asked for anything.
  - **The metrics have one chart that leads**, the requests, with what deserves an alarm beside it. How long things take
    is a distribution: in how long half of them ended and in how long nearly all.
  - Signing out with something that is not saved asks first, and going back finds a screen where it was left, once its rows
    are there again.
  - **An object is the same wherever it is named**: its mark, its name and its identifier under it, and in a list the same
    columns. What the server would refuse because the object is of another client says so before it is pressed.
  - **A form that lacks several things says all of them at its top**, each a way to its field, and beside each field until it
    is mended.
  - The two comparisons, that of the server and the one that is asked for, both say what they found and how many of each,
    those that were not compared too. When the server stops answering, the overview says how it was the last time and not
    how it is. What the server does in KMIP is with the backend, and who may only look can have the file checked.
- **The console says the [tenant](docs/tenants.md)** of each object, client, line of the audit trail, operation of the journal and
  difference, and filters by it, in a server that has more than one. In the others it is not named.
- What those screens ask the server ([`console/README.md`](console/README.md#ask-the-server)): a function for
  each call of the contract, and for any operation of KMIP. The bar says whether the server can serve. The
  contract and its examples are checked in every change.
- Four screens of the web console say how the server is, with what the contract gives. They were tried with its
  examples, and not with a server.
  - The overview: whether it can serve and, if something is wrong, why and in which screen it is mended.
  - The backend: the plugin, what it can do and what each thing means, its calls, and the profiles of KMIP.
  - The nodes that PostgreSQL sees, and which one is this.
  - The metrics: the numbers that [`docs/metrics.md`](docs/metrics.md#alarms-worth-having) has an alarm for, with it,
    and a line of each number while the screen is open. Nothing else keeps them.
- The console has the objects of the whole server: a list with the filters of the server, and each object with its
  attributes, its links and its lines of the audit trail. If the server lets it, from there an object is activated,
  deactivated, revoked, destroyed, replaced with a new key or downloaded, and its attributes are changed. What cannot
  be undone and stops or destroys something asks for the name of the object. What KMIP refuses is said by its reason.
- **KMIP from the console** (decision 0103), if the server lets it: a form for what is done every day, in the words of
  whoever operates the server and with the name of KMIP beside each thing. A symmetric key or a pair is made with what
  is recommended; a certificate, a key or a secret that there is already is registered, from its PEM or its bytes;
  objects are found; and a key is used on a small text, to see that it works. **Every other operation has its form
  too**, made from what the server describes, in each version of KMIP that it describes. What is asked is asked as the
  client that is signed in, and nothing of it is kept. What may be a secret in an answer goes to a file, and is never shown.
- The screens of the web console that say what happened and what is left half done: the audit trail, with its
  filters and the check of its chain; the journal, with what there is to do about each operation; and the
  comparison of the catalogue with the backend, from which the keys that a backend had are adopted and a
  catalogue that was restored is accepted.
- **The console shows who gets into the server**: each client, how its certificate is known and what that means
  when it is renewed, how much it may do, its users, its open connections and its tickets, and the certificates
  that are denied. It only looks: a client is changed in the configuration, and each part goes to its place there.
- **Every setting of the configuration file is described in the server**, for the web
  console to draw its forms from (decision 0101): the kind, the limits, the default, what
  it needs and when a change takes effect. Nothing gives it to anybody yet, so nothing changes
  for whoever runs a server.
  - For [the program of a vendor](docs/vendor-program.md): `BuiltIn` has two fields more,
    `about` and `settings`, which describe the plugin and its settings. `settings` may be
    `None`: then the console says that they are set, and never what they are.
- **The console has every setting of the server**, drawn from what the server says of each: what it does, its value, its
  default, its limits, what it needs and when a change takes effect. One that a server gains later appears by itself.
  - Who may change them does it in three steps: the change is checked, then the page says what it does to the file, and
    then it is written. What can shut somebody out says so and asks to type the name of the file.
  - If the server may not write its file, the page gives the difference to make it by hand. If the file changed meanwhile,
    it begins again from what the file says and keeps what was written where it still fits.
- **In Spanish, the web console has the help of the server in Spanish too**: what each setting does and what can go
  wrong with it, and what each operation, field and attribute of KMIP is. The Spanish is used only while the server
  says the English that it was written from: what a newer server says in another way is shown in English. A help that
  has only the name of its field is not shown any more, in either language.
- **Behind a balancer the server can know the address of each client** (decision 0085):
  `listen.proxy_protocol_from` names the balancers, which say it with the PROXY protocol, version 2.
  Without the setting nothing changes. A connection from one that is named and does not say it is closed.
  [`docs/nodes.md`](docs/nodes.md#the-balancer) says what a balancer has to do, with an example for HAProxy.
- **The PKCS#11 plugin starts the library of its token again by itself** (decision 0091,
  [`docs/plugin-pkcs11.md`](docs/plugin-pkcs11.md#when-the-library-is-lost)). No library
  that needs it was tried: one that does it on purpose was.
  - **Fixed: a library that lost its connection and said that it was not initialized left
    the server with no keys** until a person started the plugin again.
  - **Fixed: a key could be left in the token with nobody looking for it**, if the library,
    the token or the session was lost while it was made or destroyed. The plugin said that
    nothing had changed. Now it says that nobody knows, and the journal looks for the key.
  - A library that hangs while it is started or ended, when the server opens or closes the
    plugin too, ends the process of the plugin, with the code 75, and systemd starts another.
  - **Fixed: one search that failed ended what the journal was settling**, and a key was
    left in the token, or one that was gone stayed in the catalogue. It is asked again.
  - Two new settings: `restart_after_seconds` (30), how long the token may be lost before
    its library is started again, and `restart_limit_seconds` (60), how long a start may
    take.
- The PKCS#11 plugin signs with PSS in a token that has it only together with the hash
  (`CKM_SHA256_RSA_PKCS_PSS` and those of SHA-384 and SHA-512): data, whole or in pieces,
  and not a digest that comes made.
- **A new setting of the PKCS#11 plugin, `accept_unknown_key_history`** (false), for a token
  that does not have `CKA_ALWAYS_SENSITIVE` or `CKA_NEVER_EXTRACTABLE`. Without it such a
  token makes no key, as before, and the error now says which attribute is missing. **With
  it nobody can see whether a key was ever able to leave the token**
  ([`docs/plugin-pkcs11.md`](docs/plugin-pkcs11.md#a-token-that-does-not-say-what-a-key-was-before)).
  - In such a token a key that is brought is refused now, and a key that another program
    made is not in the list of keys, so it cannot be adopted.
- **Contract 0.4** (decision 0090): what a plugin for a service that keeps keys for others
  needs. A plugin process of 0.3, 0.2 or 0.1, and a library in C built with their headers,
  work as they were.

  > [!WARNING]
  > **The schema of the catalogue changes three times (13, 14 and 15), and there is no way back
  > but a copy**: an earlier version does not open it afterwards. Make a copy, stop every node,
  > start one with this version, and then the others
  > ([`docs/nodes.md`](docs/nodes.md#updating-the-nodes)). The last one, of the tenants, makes
  > indexes again: the first start of a big catalogue takes longer, and nobody is served meanwhile.

  - **What was encrypted near the largest message of the backend can be decrypted.** The IV
    and the tag counted in `max_message_bytes`, so what a client encrypted within 28 bytes
    of the limit was refused when it came back. Now the data and the additional data count,
    and nothing else. The same held for a signature and a MAC. Padded data that does not fit
    is *Server Limit Exceeded*, and was *General Failure*.
  - The KMIP bridge takes 1 KiB less by default in `max_message_bytes`. With 1 MiB, and
    another server that limits its message to that, what a client encrypted just under it
    was refused when it came back. To read data that was encrypted at the old limit, with a
    server that takes larger messages, write `max_message_bytes: 1048576`.
  - **The server does not start with another backend than the one its keys are in**, if the
    plugin says which it has (schema change 13). In another, every key looks lost, and a
    *Destroy* seems done while the key stays in the first one. The PKCS#11 plugin says the
    serial number of its token, or its label, and the KMIP bridge the address of the other
    server. Both have a new setting, `identity`, to give it a name. **With several nodes and the
    bridge, write the same one in all of them** if they reach the other server by different
    addresses. To accept another backend on purpose there is a new setting,
    [`plugin.backend`](docs/configuration.md#the-backend-of-a-catalogue): not while another node
    runs, and with a line in the audit trail.
  - **The server refuses to encrypt with the public key of a pair in a way that its backend
    does not decrypt**, if the plugin says which it has. The PKCS#11 plugin and the KMIP
    bridge have a new setting for it, `oaep_hashes`: **write it if your token or the other
    server has one hash for the data and for the mask**.
  - A backend that always chooses the IV says so, and a client that gives one is told to
    leave it out.
  - **A backend that fixes how a key is used when it makes it** is told the *Cryptographic
    Parameters* the client gave the new key, and makes it so or refuses. If the client gave
    none, it is what the operator wrote in the settings of the plugin. The object has the way
    in an attribute of the server, `y` *Fixed Cryptographic Parameters*, and a request for
    another is *Unsupported Cryptographic Parameters* ([`docs/crypt.md`](docs/crypt.md#a-key-that-is-for-one-way-of-use)).
    No plugin of this repository has such a backend.
  - For whoever writes a plugin: `CreateKey::parameters`, `ImportKey::parameters`,
    `KeyFacts::parameters`, and `oaep`, `limits`, `makes_iv` and `identity` in the
    capabilities, in the messages and in the header in C too; a
    `Cursor` of 16 KiB; a key that waits to be erased is `Scheduled` each time it is
    destroyed. [`docs/contract.md`](docs/contract.md#what-04-brought) has them.
  - The checker uses a private key where the backend makes no symmetric one, asks for a key
    to make a MAC with that use, tries long data in each mode, takes a backend that signs data
    and no digest, and looks at all of the above. **A plugin that does not say
    which ways of *OAEP* it lacks fails check 12.** The identifiers of its keys begin with
    `c4ec4ec4-`.
- **A key with no label that an *Import* replaces is destroyed, and not only said to be**
  (schema change 14). It could be adopted from a backend that has keys with no name. If the
  first try to destroy it failed, the journal looked for it by its label, found nothing, and
  wrote that it was destroyed, with the key still in the backend. Now the row has its
  reference. **If an *Import* replaced an adopted key before this version, run
  `kmipkit-server compare` once after the update**: a key that was left is `unknown` there.
- The line of the audit trail for a key that was replaced or undone says when the backend erases
  it, if it does it later, as that of a *Destroy* did.
- **The door of a web console**, for whoever operates the server
  ([`docs/console.md`](docs/console.md), decision 0100). It is in a program that is built
  with the feature `console`, and closed unless the file has the block `console`. To get in
  takes the certificate of a client with `console: look` or `console: change`, and a user of
  that client with its password. A session ends after 15 minutes with no request and after 8
  hours in any case (`console.session_idle_seconds`, `console.session_longest_seconds`). The audit
  trail has who signed in and out, and the metrics count its requests. A lab makes the file a
  browser imports.
- **The web console is told how the server is**, also with PostgreSQL down: whether it can serve, what it is, its plugin and
  its metrics; and which nodes have the catalogue open. Each call but those that say how the server is has its line in the
  audit trail before it is answered. A new setting, `console.kmip` (false), lets the console ask for operations of KMIP.
- **The web console is told who gets into the server**: the clients of the file, with the connections each has open in the
  node that is asked; the users that KMIP made; the tickets of *Login* that are good now; and the certificates that are
  denied. No password, no ticket and no hash of either is in an answer.
- **The web console is told what the catalogue has**: the objects of every client of every tenant, by owner, type, state, name, algorithm,
  length, use and whether the backend lost the key; each with its attributes and whether what it links to is there; and the
  operations that are half done. Never a key, nor the *Digest* of a secret, nor what a client wrote of one in an attribute.
- **KMIP from the web console**, with `console.kmip: true` ([`docs/console.md`](docs/console.md#kmip-from-the-console), decision
  0103): each operation has its address, `POST /api/v1/kmip/operations/Create`, which takes its fields as plain JSON and
  gives those of its answer, and the server makes the message (decision 0104). It is asked as the client and the user that signed in,
  with what they may at the door of KMIP. What KMIP refuses is an error as any other of the API, with its *Result Reason*. A key that is
  secret does not leave by it, nor its *Digest*, unless the new setting `console.kmip_secret_material` (false) is `true`.
- **The web console is told what KMIP is made of** (`describeKmip`): for a version, each operation that the server performs, with
  its fields and what they are made of, and who may write each attribute. The forms of KMIP are drawn from it. A key that comes
  or goes as JSON leaves no copy in memory.
- **The web console is told the configuration**: what the server runs with, what of the file waits for a restart, why the file
  was refused if it was read again, every setting there is, and whether another configuration would be valid, which changes
  nothing. No secret is in an answer, nor anything that is in a file the configuration names. For a client that may only
  look, no file is opened and no name is looked up that the configuration of the server does not have in the same setting.
- **The web console shows the audit trail**, the newest line first and as it was written, of every tenant, looked for by tenant, object, client,
  user, operation, result, request and time. A page goes through 100,000 lines at most and says until when it looked,
  so a search for something rare ends soon and goes on from there. It says where the chain ends and whether it is sent
  out, checks the whole chain while the server goes on, one check at a time in each node, and has the last comparison
  with the backend.
- With `listen.https.accept_other_forms`, a name in JSON or XML that differs from that of KMIP in upper and lower case is read too.
  In any case, a JSON item with two members `tag` is refused: the last one was taken.
- Every connection is a whole TLS handshake. A client that came back with a ticket of its last
  session was refused.
- The check of a password is the same work for a user that is not there as for one that is, also
  while it has to wait.
- **Tenants** (decision 0089, [`docs/tenants.md`](docs/tenants.md)): several organisations in one server that do not
  know of each other. What one has, its objects, names, identifiers, users and defaults, does not exist
  for another. **A server with none configured works as it did.**
  - `kmipkit-server tenant add`, `tenant list` and `tenant remove`, and `tenant` in a client of the configuration
    file. A file that names a tenant that nobody added is refused, and `validate` asks the catalogue for it.
  - **Removing one asks what becomes of its keys**, `--keys destroy` or `--keys leave`, and does nothing without
    `--apply`.
  - The schema of the catalogue goes from 14 to 15: see the warning of contract 0.4, above.
  - The [web console](docs/console.md) shows what all of them have, so only a client of `default` may have it.
  - A copy is of the whole server, and so is the chain of the audit trail. One tenant alone cannot be taken out.
- **The first screen of the web console is a dashboard** (decision 0105, [`docs/console.md`](docs/console.md#the-overview)), which comes again by itself:
  whether the server is available, the requests per second now and in the last hour, how many failed and why, how long each operation takes,
  the objects by type and by state, the processor, the memory and the disks, PostgreSQL, the backend, and a table of all that listens, with how
  to turn on what is off. Two calls more give it, `getSummary` and `getInfrastructure`: they leave no line in the audit trail, and the
  objects are counted once every 30 seconds at most for everybody.
- **The list of the objects of the web console finds by a part of a name**, whatever the capitals, by one of several values and by what an
  object is not: the parameter `filter` of `listObjects` (decision 0106). It says the curve of a key, the kind of a certificate and the kind
  of a secret datum, and the page brings the list up to date by itself. **To read a list of the console no longer leaves a line in the audit trail**; to open
  what is in it does. The schema of the catalogue goes from 15 to 16, and there is no way back.
- **Keys that leave and come wrapped** (decision 0110, [`docs/objects.md`](docs/objects.md#wrapped-keys)): *Get* and *Export* with a *Key
  Wrapping Specification*, *Register* and *Import* with *Key Wrapping Data*, in the three versions. In a key block of ASC X9.143 (*TR-31*),
  with RSA and *OAEP*, and as the backend keeps the key. The software plugin has the three.
  - What a key block says of a key is in attributes of the *Vendor Identification* `KMIPKit`, which a client gives when it makes the key
    ([`docs/extensions.md`](docs/extensions.md), and [`vendor.yaml`](vendor.yaml) for a client library). **It goes before the *Cryptographic
    Usage Mask***: a key for something that no operation does is kept and given wrapped, and not used.
  - **A key leaves only under one that is trusted**, which its owner does not say: `clients[].wrapped_keys` has the permission `trust`, and
    `as_kept` for a key as the backend keeps it. Neither is given unless it is written.
  - A client may not give a *Vendor Attribute* of `KMIPKit` that is not one of these.
  - **Contract 0.5**: two calls more, `wrap_key` and `unwrap_key`. A plugin of 0.4 or before, in a process of its own, works as it did. The
    checker has a check more, the 21. A backend may add an optional block to a header, and says which MACs of a block cipher it
    makes (decision 0114).
  - A key that comes as its backend keeps it is *Extractable* only if its key block says that it is exported.
  - The software plugin keeps 3DES keys of 112 bits, to wrap them. It encrypts nothing with them.
- ***Derive Key*, in the three versions** (decision 0115, [`docs/crypt.md`](docs/crypt.md#a-key-made-of-another)): *HKDF*, the three modes of NIST SP
  800-108, *HMAC*, *HASH*, *ENCRYPT*, *PBKDF2* of a password and *Asymmetric Key* (ECDH); and, as values of extension, the initial key of
  DUKPT and the keys of EMV for a card and for a session. The new key stays in the backend, and has no more than its base. The software plugin
  has them all. Contract 0.5 has a call for it, `derive_key`, and the checker a check, the 22. **A client needs `DeriveKey` in its
  `operations`.**
- **The server signs certificates, and says whether a chain is good**, in the three versions of KMIP and only if the configuration
  file says so (decision 0111, [`docs/certificates.md`](docs/certificates.md)):
  - ***Certify* and *Re-certify***, with an authority of the new setting `authorities`, whose key is in the backend: from a certificate
    request of PKCS#10, or for the public key of a pair of the server with none. The names, the uses, the days and the clients are
    those the operator wrote, and what is not written is refused. The key of an authority does nothing else, and is not given wrapped
    either.
  - ***Validate***, with the certificates of the new setting `validate.trusted_file`. No revocation list is read.
  - With none of the two settings the server offers what it did.
- **Two types of object more, in the three versions: *Certificate Request* and *PGP Key*** (decision 0112). A request of PKCS#10 is registered, and
  *Certify* and *Re-certify* take it by its identifier. A PGP key is kept as it came: in the catalogue if its text is seen to have nothing but a
  public key, and in the backend if not.
- ***MAC* and *MAC Verify* make a CMAC**, with a key of AES or of 3DES, asked for by the *Block Cipher Mode* `CMAC`, whole or cut to
  a *Tag Length* of 8 bytes or more (decision 0113). The software plugin makes it, with the known answers of NIST SP 800-38B. **CBC-MAC is there too,
  and off**: the new setting `macs.cbc_mac`, which turns on the algorithms 2 to 5 of ISO 9797-1 too, with a backend that has them.
  `macs.shortest_tag` lets a MAC be of 4 bytes. A key whose key block says which MAC it is for makes that one alone.
- **A private key leaves and comes wrapped by a key of AES** (decision 0117, [`docs/objects.md`](docs/objects.md#wrapped-keys)), in the three versions:
  its PKCS#8 with the *Block Cipher Mode* `AESKeyWrapPadding`, which is RFC 5649 and what PKCS#11 does. The key that wraps is one that is trusted, as for any other.
  Contract 0.5 has the form, `Pkcs8`, and the software plugin has it.
- **A base derives as many keys as it is asked for** (decision 0116). It has a link to the first 100, and each key has one to its base,
  by which *Locate* finds them all.
- **What is held of keys and certificates that went out** (decision 0118):
  - A tenant has the private half of a key or trusts the public one to take keys out, whichever came first and for good. A private key whose public half is or was trusted does not come in.
  - What is known of a compromised key, of a revoked certificate and of a trusted public key stays when its object is obliterated or replaced: a table more in the catalogue (schema change 17).
  - A private key that comes wrapped is one whole key, on a curve that is on. A public key of Ed25519 of small order is refused.
  - `CameAs`, a new attribute, says how a symmetric key that a client brought came.
  - A base derives for one thing, and what is derived derives nothing (decision 0115).
  - Contract 0.5 has `fingerprint` in the facts of a key, by which the server knows that two objects have the same bytes. No attribute shows it.
  - The numbers of a private key that comes wrapped are measured before they are checked.
  - A key that is *Deactivated* or *Compromised*, or past its *Protect Stop Date*, leaves wrapped only for a client that has that state in `process_with_keys`.
    Its key block says what it may do now, and no more.
  - *Re-certify* with no certificate request is for a certificate that the server signed, whose private key the client has. A key that was compromised gets no
    certificate again. *Validate* knows the certificates that the server signed and that were revoked, also by their value.
  - The software plugin stops deriving from a password at the deadline of the call.
- **What a device says of how it derives** (decision 0115): contract 0.5 has `derives_with`, for a backend whose modes of NIST SP 800-108 have a CMAC and no HMAC, or the other way round, and
  promises nothing of the parity bits of a key of 3DES. A base with the key block usage `B3` derives by the general methods. The option B of EMV is the option A with an account of 16 digits
  or fewer. The checker tries the MACs and the derivations of a backend that takes no key in the clear, and says how.
- **A key in parts** (decision 0121, [`docs/objects.md`](docs/objects.md#a-key-in-parts)): *Create Split Key* and *Join Split Key*, in the three versions, by exclusive or and with from 2 to 9 parts. The backend makes each part and joins them, and each
  leaves wrapped, in a key block that says which one it is. All the parts are of who asks for them. *Join Split Key* takes the check value of the key, and makes none if it is another. **A client needs `CreateSplitKey` and `JoinSplitKey` in its `operations`.** Contract 0.5 has a call for it, `join_key`, and the checker a check, the 23. The software plugin joins keys of AES and of 3DES.
- **More curves, Ed25519 and SHA-3** (decision 0119): pairs, signatures and registered keys on P-224 and with Ed25519, and on three curves of Brainpool and secp256k1 if the new
  setting `key_pairs.other_curves` turns them on. A public key on any of them verifies always. SHA-3 is where SHA-2 is, in signatures, HMAC and *Derive Key*. An authority and a certificate may be of
  Ed25519. Contract 0.5 has `curves` in the capabilities, and the software plugin has them all.
