# The KMIP bridge

The KMIP bridge (`plugins/kmipkit-plugin-kmip`) keeps the keys of the server
in another KMIP server: an ESKM, a Cosmian KMS, or any that speaks KMIP 2.0
or 2.1. The keys are made there and are used there. This server is its
client, with a certificate, and adds what is its own: its clients and their
permissions, its audit trail, KMIP 3.0.

## What was tried, and what was not

| | Tried | Not tried |
|---|---|---|
| Cosmian KMS 5.30.0 | The whole checker of the contract, with its endurance part and connections that are cut, the tests of the bridge, the journal cut at each step and the OASIS cases. In the continuous integration | |
| Utimaco ESKM 8.54.9 | The spike this bridge comes from: eleven checks of contract 0.1 | **This bridge**: its pairs, signatures and MACs. [How](#with-an-eskm) |
| Another server | This one, as the server at the other side: lost answers, silence, wrong certificates, keys that change there | Any other |
| A server of KMIP 3.0 alone | | It does not open: the bridge speaks 2.1 and 2.0 |
| Many keys | | A server with thousands of keys. [See below](#limits) |

[`conformance-kmip.md`](conformance-kmip.md) has the OASIS cases and the
battery of KMIPKit with this bridge.

**Before a server that matters**, play the checker against it with a user that
has no keys: `kmipkit-server check-plugin` makes keys and destroys them
([`configuration.md`](configuration.md#a-plugin-in-another-process)).

## What it does

It asks the other server what it does (*Query*) when it opens, and declares
that and nothing more:

| What | Kinds | Operations of the other server |
|---|---|---|
| Creates symmetric keys | Any algorithm and length it takes | *Create*, also for a *Re-key* |
| Makes pairs | RSA and the curves, and ML-KEM (see below). With the profile of an ESKM, RSA alone | *Create Key Pair*, also for a *Re-key Key Pair* |
| Imports | Symmetric keys, private keys of RSA, of the curves and of ML-KEM, secret data, opaque objects: the types it lists | *Register*, *Import* |
| Gives a key that may leave | The same | *Get* |
| Encrypts and decrypts, whole and in pieces | What it takes. Not to decrypt in pieces with a mode that has a tag | *Encrypt*, *Decrypt* |
| Decrypts with a private key | RSA with *OAEP*, whole data. The other server may have fewer hashes, and KMIP has no way to ask it: `oaep_hashes` says them | *Decrypt* |
| Signs | RSA with *PKCS1 v1.5* and *PSS*, and ECDSA, with SHA-2. Each signature is verified here before it is given | *Sign* |
| Verifies signatures | With OpenSSL, as [the software plugin](plugin-software.md#what-it-signs-with) | None |
| Makes and verifies MACs | HMAC with SHA-1 and SHA-2. A client can ask for SHA-2 alone: the server refuses SHA-1 ([decision 0034](decisions/0034-macs.md)) | *MAC*, *MAC Verify* |
| Shares secrets, if the other server speaks KMIP 3.0 | `RSASVE` with RSA, `DHKEM` on the curves and ML-KEM: what it takes. See [`crypt.md`](crypt.md#a-secret-to-share) | *Encapsulate* and *Register*, *Decapsulate* |
| Keeps the state | [See below](#two-servers-with-one-key) | *Activate*, *Revoke* |
| Gives random bytes | | *RNG Retrieve* |

It speaks KMIP 2.1 or 2.0 with the other server, and KMIP 3.0 for what the others do
not have: *Encapsulate*, *Decapsulate*, and whatever has to name ML-KEM. When it opens
it asks which versions there are (*Discover Versions*).

**ML-KEM** is declared if the other server speaks KMIP 3.0 and has *Encapsulate* or
*Decapsulate*, and the OpenSSL of this side is 3.5 or later. No *Query* says which algorithms a server has, so one that has no ML-KEM
refuses the pair when it is asked for, and the client is told *Unsupported Cryptographic
Parameters*. **It was tried with KMIPKit-Server on both sides and with no other
server**: before you depend on it, share a secret with a pair of the other server and
see that both sides have the same.

It does not open if the other server does not list *Get Attributes*, *Locate*,
*Activate*, *Revoke* and *Destroy*, or does not let this client ask them.

**What it does not do**, and why:

| What | Why |
|---|---|
| **A date that will move the state of a key later**: an *Activation Date* that is still to come, a *Deactivation Date*, a *Protect Stop Date* | Nothing tells the other server when a date comes, and this one answers *Feature Not Supported* ([decision 0037](decisions/0037-a-key-that-is-born-active.md)). An *Activation Date* that has already come is taken when the key is made |
| Undoing *Activate* or *Revoke* in a batch | KMIP has no operation for it |
| The *Digest* of a key, with Cosmian KMS | The one it gives is not of the key |
| DSA, Ed25519 and other private keys | The contract signs with RSA and the curves |
| Taking a key the other server already had | It is not an object of this server |
| Turning off the check of a certificate | [See below](#the-connection) |

## Two servers with one key

The other server has the key and its state. This one has its object, with its
attributes, its owner and its state too. The *Name* of the key there is the
*Unique Identifier* of the object here.

- **A change of state is asked there first.** *Activate* here is *Activate*
  there, and then the catalogue says so. A *Revoke* is a *Revoke*. If the other
  server refuses, the client is told, and nothing changes here. A compromise is
  the exception: it is written here first, and the other server is told until
  it hears.
- **A key that is made with an *Activation Date* that has come takes two
  requests there**, the creation and an *Activate*. The client gets a key that is
  *Active* in both, or none. The date here is the one the client gave. There it
  is the moment it was activated.
- **A key that is undone is revoked first if it is *Active* there**, with the
  reason *Cessation of Operation*, and then destroyed.
- **Both apply their rules, and it takes two to say yes.** A key that is
  *Active* here and *Deactivated* there does not encrypt.
- **This server is not told of what is done there.** It finds out when the key
  is used:

| What somebody did there | What a client of this server sees |
|---|---|
| Destroyed the key | *Encrypt* and the others: *Key Value Not Present*. A server may say first that the key is not in the state for it, or that it does not leave: after such a refusal the bridge looks at the key, and says that it is gone. The object goes on saying *Active* here, and that its key is gone ([`compare.md`](compare.md)). A *Revoke* for a compromise works, and *Destroy* after it |
| Revoked it | *Encrypt*: *Wrong Key Lifecycle State*. A *Revoke* for a compromise works, and *Destroy* after it |
| Activated it before this server did | *Destroy* is refused, *Wrong Key Lifecycle State*, and the key stays |
| Changed what it may be used for | *Permission Denied* for what it lost |
| Changed its *Name* | It works with it. If a creation was half way, the journal does not find it: **do not change the names** |
| Took its rights from the user of the bridge | As its server says: *Permission Denied*, or as a key that is not there |

- **The keys the other server had can be used from this one**: [`adopt.md`](adopt.md).
  Each keeps its *Unique Identifier* if it is free, its state and its attributes. The
  other server has to give them to the user of the bridge.
- **To move a key from one server to the other is not done.** A catalogue is
  of one plugin and of one server: with the settings of another server, its
  keys are not there.

## Settings

The block `plugin.settings` of the configuration of the server
([`configuration.md`](configuration.md#plugin-where-the-keys-are)). A name that is not here is
an error, and so is a value out of its range.

| Setting | Default | Range | What it is |
|---|---|---|---|
| `host` | none: it must be given | a text | The name or the address of the other server |
| `port` | 5696 | 1 to 65535 | Its port, of KMIP in TTLV over TLS |
| `server_name` | `host` | a text | The name its certificate must have, if it is not `host` |
| `server_ca_file` | none: it must be given | a file | The authorities that may have signed its certificate, in PEM |
| `certificate_file` | none: it must be given | a file | The certificate of this server for the other one, in PEM, with its chain |
| `key_file` | none: it must be given | a file | Its private key, in PEM. Of the user of the server and mode 0600: one that others can open is refused |
| `profile` | none: the standard | `product/version` | What the library `kmipkit` knows of that server: `cosmian_kms/5.30.0`, `utimaco_eskm/8.54.9`. **Give it if it is one of them**: without it a wrong *Digest* is passed on, and pairs are offered that cannot be made |
| `connections` | 8 | 1 to 256 | How many calls it takes at the same time, each with a connection. There is one more, to ask whether the other server is well, and up to as many again in KMIP 3.0, if it speaks it |
| `connect_seconds` | 5 | 1 to 600 | How long opening a connection may take. Less than `plugin.timeout_seconds` |
| `max_message_bytes` | 1047552 (1 MiB less 1 KiB) | 1 to 16777216 | The largest data of one call, with its additional data. More is *Server Limit Exceeded*: long data goes in pieces. **Write 1 KiB less than the largest message of the other server**, if it is another than 1 MiB. The request to decrypt is a little longer than the one to encrypt: with more, what was encrypted just under that limit would be refused when it comes back, and with a tag it does not decrypt in pieces here. `check-plugin` finds it |
| `max_streams` | 64 | 1 to 512 | How many long data may be half way at the same time, of all the clients. Keep it above `streams.max_per_client` of the server (16 unless told), or one client can take them all. The other server has a limit of its own, and this server is one client there |
| `stream_idle_seconds` | 60 | 1 to 86400 | How long a long data waits for its next piece before the bridge forgets it |
| `oaep_hashes` | none: the other server does not say, and the server encrypts in any way | a list of `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384` and `SHA-512` | The hashes with which the other server undoes RSA-*OAEP*, if it has **the same one for the data and for the mask, and no label**. The server then refuses to encrypt with the public key of a pair in another way. Without it, what it encrypts so is lost |
| `identity` | `host`:`port` | a text | Which server the other one is, for this one to refuse to start with another ([`plugin.backend`](configuration.md#the-backend-of-a-catalogue)). **The same in every node** |

A file is taken from the folder of the configuration unless it starts at the
root.

**The catalogue is of the server at `host` and `port`**, or of the one that `identity` names.
KMIP gives a server no name that all its nodes share, so this one takes its address, and another
server at the same address is not noticed.

**If you have [several nodes](nodes.md), write the same `identity` in every one**, a name of
yours for the other server. Without it, two nodes that reach it by two addresses are taken for
two backends, and the second does not start. A server that has run already has the address in its
catalogue: to give it a name later, write that name in
[`plugin.backend`](configuration.md#the-backend-of-a-catalogue) too, once.

```yaml
plugin:
  name: kmip
  settings:
    host: kms.example.com
    server_ca_file: kms-ca.pem
    certificate_file: bridge.pem
    key_file: bridge.key
    profile: cosmian_kms/5.30.0
```

## The connection

**The certificate of the other server is checked always, and its name.** No
setting turns it off, in a laboratory either. TLS is 1.2 or 1.3, whatever the
two agree on, and the bridge shows its certificate.

**The private key is in a file and nowhere else.** It is not in the settings,
in a log or in an error. The material of a key goes through the memory of this
server when a client registers it or gets it, and in no other operation. It is
in no log either.

**A certificate that is renewed needs no restart.** The files are read each
time a connection is opened. Write the new ones in the same places, the key
first with mode 0600. The connections that were open go on with the old one.

### Who is trusted with what

- **Give this server a user of its own in the other one**, which nobody else
  uses, with the operations above and no more. It is the owner of every key.
  The other server sees that user and never the client: who may do what is
  decided here.
- **Each request takes the number this server has in its audit trail**, in the
  *Client Correlation Value* of KMIP. If the other server keeps it, the two
  trails can be read together.
- **Whoever can write the catalogue can swap the keys of two objects**: what
  the catalogue has of a key is its identifier in the other server, and the
  bridge does not ask each time whose it is.
- **The administrator of the other server has the keys.** This server cannot
  tell whether they are in hardware, and says *Off System* of them, and no
  more.

## What happens when

| | The client is told | The bridge and the server |
|---|---|---|
| This server starts and the other one is not there | | It does not start, and says why. The unit of systemd does not start it again by itself: `Restart=on-failure`, in `systemctl edit kmipkit-server`, does |
| One of the two certificates is not good, or ended | | The same. With TLS 1.3 the other server may just close the connection when it does not take ours: the message says so |
| The other server goes away | *Protection Storage Unavailable* if it creates, *General Failure* if not. What only the catalogue answers goes on | The backend is down. No key is said to be gone |
| It is back | | The next call opens a connection |
| A certificate ends while this runs | As if it had gone away, when the open connections close | Write the new one in its place |
| It closes a connection nobody used | Nothing | The next call opens another |
| It does not answer | The same as if it had gone away, after `plugin.timeout_seconds` | The connection is thrown away: a late answer is not taken for another's |
| **The answer to a change is lost** | *Protection Storage Unavailable*, or *General Failure* | Nobody knows whether it was done. The journal looks for the key by its name, and undoes or finishes ([`journal.md`](journal.md)) |
| The answer to an *Encrypt*, a *Sign* or a *MAC* is lost | *General Failure* | Nothing changed. The client may ask again |
| It makes a key that is not as asked | *Unsupported Cryptographic Parameters* | The key is destroyed there |
| It makes a signature that is not as asked | The same | The signature is given to nobody |
| Two keys have the name of a creation that was half way | | The journal destroys both |

## What it answers when it refuses

| Kind | When |
|---|---|
| `BadSettings` | The bridge does not open: settings that cannot be, a certificate that is not the one, an operation it needs and does not have |
| `Unavailable` | It did not answer something that changes nothing, or nothing was sent |
| `OutcomeUnknown` | A change was sent and its answer was not read. Or a call failed when it had already changed something |
| `KeyNotFound` | It has no such key, or it is destroyed. Or the reference is not of this plugin |
| `AlreadyExists` | A key has the name of the one to create |
| `Denied` | *Permission Denied*, *Not Authorised*, or a key that is not for this use |
| `WrongState` | *Wrong Key Lifecycle State* |
| `NotExtractable` | The key may not leave it |
| `UnsupportedParameters` | What it does not do, says that is wrong, or did in another way |
| `BadParameters` | Parameters that cannot be, or long data that is not known, ended or waited too long |
| `CryptoFailure` | The data did not decrypt |
| `NoSpace` | *Server Limit Exceeded*, or `max_streams` long data are half way already |
| `Internal` | A reason with no kind, or an answer the bridge does not understand |

The detail, in the log of this server, has what the other one said.

## Limits

- **Each operation with a key is a round trip**, a creation is three at least,
  and a pair four.
- **An *Encapsulate* is seven requests and two connections.** KMIP encapsulates with
  a public key that is an object, so the one of the other party is registered
  there, with no name, and destroyed when it was used. If the connection is lost
  in the middle it may stay there. It is a public key, and nothing uses it.
- **To list the keys asks for all the identifiers for each page**, and then the
  attributes of each key. It is for some thousands of keys. The checker, the
  journal, the [comparison](compare.md) and the [adoption](adopt.md) list.
- **A pair whose public key the bridge does not read is listed without it**: one of
  Ed25519, or of ML-KEM if the OpenSSL of this side is older than 3.5. Its public key
  is not [adopted](adopt.md).
- **Opening a connection is not under the deadline of a call**: it takes
  `connect_seconds` at most, for each address `host` has.
- To decrypt in pieces with GCM or CCM is refused: KMIP gives the tag with the
  first piece, and the contract with the last.

## Its tests

```sh
cargo test -p kmipkit-plugin-kmip
cargo test -p kmipkit-server-core --test bridge
```

The first needs nothing. The second needs a PostgreSQL
([`catalogue.md`](catalogue.md)), and has another server of this project at the
other side, which loses answers, goes silent and shows wrong certificates.

Those against a server of others are ignored without one. They make keys and
destroy them, and say so if one is left:

```sh
export KMIPKIT_BRIDGE_SETTINGS='{"host": "...", "server_ca_file": "...",
    "certificate_file": "...", "key_file": "...", "profile": "..."}'
cargo test -p kmipkit-plugin-kmip --test server -- --ignored --nocapture --test-threads=1
cargo test -p kmipkit-server-core --test bridge -- --ignored --nocapture
```

### With an ESKM

By hand: it is a machine, and not in the continuous integration. The same
commands, with `"profile": "utimaco_eskm/8.54.9"` and a user of the ESKM that
has no keys.

**The check of the signatures is expected to fail with it**, where a digest is
signed: the ESKM hashes again what it is given as a digest, and the bridge does
not give a signature that is not the one it was asked for. Signing the data
itself, whole, does not have that problem.
