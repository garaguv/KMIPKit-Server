# Notes on the plugin contract

The contract is the package `kmipkit-plugin`
([decision 0004](decisions/0004-the-trait-is-the-contract.md)), and
[`contract.md`](contract.md) describes it. Version 0.1 was closed when two
plugins written against real backends had met it
([decision 0009](decisions/0009-contract-0-1-is-closed.md)). This page
notes each change made on the way, and why. A change takes a decision
record. What was noted against 0.1 and what 0.2 did with it is
[at the end](#contract-02).

## The first version, against the design

The design of the server described the trait before any code. Writing it,
with the checker and the fake backend, changed these points.

### Every call about a key gives the identifier of its object

**Before:** `describe_key`, `destroy_key`, `export_key`, `set_state`,
`set_attributes`, `crypt` and `refresh_ref` received the reference
(`KeyRef`) and nothing else.

**Now:** they also receive the `ObjectId`.

**Why:** the software plugin keeps the key inside the reference, encrypted,
and ties the reference to its object, so that a reference copied onto
another object of the catalogue is of no use. To check that, it must be
told which object the server thinks it is using. Nothing in the old calls
said so. A backend that needs only the reference ignores the identifier.

### `open` returns the backend wrapped in `checked`

`checked` refuses, before the backend, what it did not declare, the
features it does not understand and the requests too large for it. The
design did not say who calls it. The plugin does, in `open`; the checker
looks at what `open` returns, as it is, so a plugin that forgets fails the
check of features. The server may wrap it again: it changes nothing.

### The settings of a plugin are a secret

`Config.settings` is a `Secret<String>`, not a `String`: the block may hold
a password or a PIN, and what may hold a secret is a `Secret`
(`CONTRIBUTING.md`).

### What an error promises

The design said that `Unavailable` promises the backend did nothing. The
server, to decide what to undo, needs the same of every error: **every
kind but `OutcomeUnknown` promises that nothing changed**. The
documentation of `ErrorKind` says so.

`NoSpace` is also the answer to a request larger than
`max_message_bytes`; the client receives *Server Limit Exceeded* either
way. An answer of the backend larger than its own limit is `Internal`.

A call that arrives after its deadline answers `Unavailable`, having done
nothing; a call the deadline cuts half way answers `OutcomeUnknown`.

### A destroyed key is gone, even if the backend erases it later

Once `destroy_key` succeeds, every other call about the key answers
`KeyNotFound`, also in a backend that answers `Destroyed::Scheduled`. The
exception is a backend that keeps the key inside the reference
(`Storage::InReference`): it has nothing to erase, and the checker does
not ask it for `KeyNotFound`.

### Small additions

- Each `#[non_exhaustive]` type has a constructor: code outside the
  package could not make one otherwise.
- `Context::remaining`, the time left until the deadline.
- `Capabilities::declares`, whether an optional call is declared.
- `ErrorKind::result_reason`, the KMIP result reason a client receives.
- `RequestId` is written as 32 hexadecimal digits.
- The package re-exports `kmipkit`, so that a plugin uses the same version
  of its types as the contract.
- `Debug` shows the length of a `KeyRef`, a `StreamRef` and a `Cursor`,
  and of the data of a `Crypt`, never the bytes.

### The checker

The eleven checks are the ones of the design. Three do a little more:

- The first also checks that the capabilities do not contradict
  themselves, that `export_key` refuses a key made to stay, and that a
  change of the usage mask shows in `describe_key`.
- The third also follows `refresh_ref`: the old reference and the new one
  are both good.
- The sixth also encrypts long data in pieces, when the backend takes it.

## The spike bridge, against two real servers

`spikes/spike-bridge` was a throwaway plugin that kept its keys in another
KMIP server, with the client of `kmipkit`. It was written to try the
contract before it is closed. It passes the eleven checks against
**Cosmian KMS 5.30.0** (in continuous integration) and against **Utimaco
ESKM 8.54.9** (by hand), with the label as a *Name* and as a vendor
attribute. Its tests in `tests/server.rs` also look at what the checker
cannot see. This is what changed, and what was learnt.

### `find_key` answers every key that has the label

**Before:** `find_key` answered one key, or none.

**Now:** it answers a list: every key that has the label, never the first.
A destroyed key is not in it.

**Why:** a label is not unique in a real server. Cosmian keeps two keys
with one *Name*. The ESKM refuses the second *Name*, but keeps two keys
with one vendor attribute. After an outcome nobody knows, the server must
see that there are two keys and not pick one by chance. The checker asks
for exactly one key after a repeated creation.

### A repeated creation is "look, then create"

`create_key` with labels answers `AlreadyExists` when a key has the label.
No KMIP operation looks and creates in one step, so the bridge does a
*Locate* and then a *Create*. The documentation of `create_key` now says
that the rule holds between two calls made one after the other, which is
how the server makes them. Two calls at the same time can make two keys;
`find_key` then shows both.

### A key is used while it is Active

**Before:** check 6 encrypted with a new key.

**Now:** when the backend keeps the state, the checker activates the key
first. The fake backend answers `WrongState` to `crypt` with a key that is
not Active.

**Why:** both servers refuse *Encrypt* with a Pre-Active key. The fake did
not, so it hid the rule from the checker.

### `checked` refuses an IV that AES cannot have

**Before:** each backend had to refuse an IV of the wrong length.

**Now:** `checked` answers `BadParameters` when the parameters name AES in
CBC, CFB or OFB and the IV is not 16 bytes. The call does not reach the
backend.

**Why:** the ESKM encrypts with AES-CBC and an IV of 3 bytes: it fills the
IV with zeros. Check 6 asks for a refusal. The length does not depend on
the plugin, so the rule is written once. When the parameters do not name
the algorithm, only the server knows it, from the key: the server must
check then.

### Small clarifications

- `Crypt::iv`: with none, a backend that encrypts chooses the IV and gives
  it in `Crypted::iv`. Both servers do so when the request asks for a
  *Random IV*, so the bridge asks. The interoperability report of KMIPKit
  says that the ESKM refuses to encrypt with no IV otherwise.
- `KeyFacts::kept`: a backend may give more than it keeps, and some of it
  moves with every change of the key. Two answers are equal only if
  nothing was done to the key between them.

### What a real server answers

| | Cosmian KMS 5.30.0 | Utimaco ESKM 8.54.9 |
|---|---|---|
| The checker | 11 of 11 | 11 of 11 |
| The label as a *Name* | Kept. Two keys may have it | Kept. A second key with it is refused, as *Invalid Field* |
| The label as a vendor attribute | Kept, but *Locate* ignores it: the bridge reads each key | Kept, and *Locate* finds it. Two keys may have it |
| What moves in the attributes by itself, in two seconds | Nothing | Nothing |
| What an activation moves | *Activation Date*, *State* | The same, and *Last Change Date* |
| What an encryption moves | Nothing | Nothing |
| The digest of a key that never leaves | SHA-256 of the raw key | The same |
| Deactivate, sent as *Revoke* with the reason *Unspecified* | Deactivated | Deactivated |
| *Activate* of a deactivated key | *Wrong Key Lifecycle State* | The same |
| Encrypting with no IV and *Random IV* asked | The answer brings an IV of 12 bytes | The same |
| AES-CBC with an IV of 3 bytes | Refused, as *Invalid Field* | Encrypted: the IV is filled with zeros |

### Errors, with the connection cut on purpose

The tests put a proxy between the bridge and the server and cut at chosen
moments. The answers were the same with both servers:

| The cut | The answer | What really happened |
|---|---|---|
| Nobody listens, or the cut comes before the TLS handshake | `Unavailable` | Nothing |
| A read (*Locate*, *Get Attributes*) is lost | `Unavailable` | Nothing |
| The *Create* is lost on its way | `OutcomeUnknown` | No key |
| The answer to the *Create* never comes, deadline of 3 seconds | `OutcomeUnknown`, at the deadline | The key is there: `find_key` finds it, and the repeat answers `AlreadyExists` |
| The *Create* arrives after the bridge gave up | `OutcomeUnknown` | No key at once; the key appears later |
| The *Activate* is lost, or its answer | `OutcomeUnknown` | Pre-Active, or Active |
| The answer to the *Destroy* is lost | `OutcomeUnknown` | Destroyed; the repeat is not an error |

The promise holds: no kind but `OutcomeUnknown` was answered after a
change. The bridge cannot tell a request that left from one that arrived,
so every change that was sent and not answered is `OutcomeUnknown`.

### Different from the design

- **No Client Correlation Value** (the bridge that took its place sends
  it). The design asks the bridge to send the
  request identifier to the other server. `kmipkit` 1.1.0 has no way to
  set it. It must be added in KMIPKit (decision 0006), not here.
- **KMIP 2.0 and 2.1 only.** In KMIP 3.0 *Revoke* always means compromise
  and *Deactivate* is an operation. The spike does not write that path.
- **One certificate.** The tenant of a call is not used.
- **The reference is the *Unique Identifier*.** `refresh_ref` is not
  needed.
- **Three exchanges to create.** *Locate*, *Create*, *Get Attributes*. A
  failure after the *Create* is `OutcomeUnknown`, and the key may be
  there.
- **One attribute the client cannot read must not hide the key.** The
  test server of KMIPKit gives one, and with the default of the client
  every creation failed, after the *Create*. The bridge keeps what it
  cannot read and reads the rest.
- **A destroyed key is hidden.** KMIP keeps the record of a destroyed
  object, in the state Destroyed. The contract says `KeyNotFound`, so the
  bridge answers that for such a record.
- **Listing has no firm place.** The cursor is a number of keys to skip.
  A key destroyed during a listing moves the rest. The listing costs one
  *Get Attributes* for each key.
- **What protects the key is not known.** A bridge cannot say whether the
  other server keeps the key in hardware, so its protection mask is
  empty.
- **Opening a connection is not under the deadline.** A setting bounds
  it. The deadline bounds each exchange.
- **A reason is not enough to choose a kind.** Cosmian refuses a wrong IV
  with *Invalid Field*, and the ESKM refuses a repeated *Name* with the
  same reason. The bridge reads *Invalid Field* as `BadParameters` only
  in `crypt`.

## The PKCS#11 spike, against SoftHSM

The second throwaway plugin kept AES keys in a PKCS#11 token, through the
crate `cryptoki`
([decision 0008](decisions/0008-cryptoki-for-pkcs11.md)). The
[PKCS#11 plugin](#the-pkcs11-plugin-against-contract-02) took its place, and
it was deleted. It passed the
checker against **SoftHSM 2.6.1**, the package of Ubuntu 24.04: ten checks
passed, and the ninth is skipped, because PKCS#11 has no states. SoftHSM
is installed in continuous integration and nowhere else, so every result
here comes from that job. No real HSM was tried.

### Settings that are wrong have a kind of their own

**Before:** `open` had no kind for settings it could not use. The bridge
answered `Internal`.

**Now:** `BadSettings`. Only `open` answers it. It never reaches a client.
The checker opens the plugin with settings that are not JSON and asks for
it. The fake backend takes `{}` as its settings and nothing else.

**Why:** every plugin has settings, and the first thing a vendor meets is
a wrong one: a library that is not there, a token with another label, a
PIN the device refuses. The administrator must be told to change the
configuration. The server must also not try again by itself: a wrong PIN
tried again locks a real token. `Unavailable` says the other thing, a
backend that cannot be reached now.

The documentation of `open` also says that an `open` that fails leaves
nothing open. A PKCS#11 library is initialized once in a process: the
plugin finalizes it when `open` fails, or the next `open` could not start.

### Different from the design

The design described the PKCS#11 plugin from memory. This is what the
spike found.

- **The label is `CKA_LABEL`, not `CKA_ID`.** The design wrote the
  `ObjectId` in `CKA_ID`, and put `CKA_ID` in the reference. PKCS#11 keeps
  neither attribute unique. If two keys had the same `ObjectId`, they
  would have the same reference, and the server could not destroy one of
  them. So the `ObjectId` is the `CKA_LABEL`, and the `CKA_ID` is 16
  random bytes the plugin asks the token for. `find_key` finds both keys
  by the label, each with its own reference.
- **The token is found by its label, and the reference holds its serial
  number.** A reference of a key in another token answers `KeyNotFound`.
  A reference has 35 bytes.
- **The slots.** The design said that SoftHSM numbers its slots again
  when a token is made. It does less: a new token gets its number the
  next time the library is initialized, and the tokens that were there
  keep theirs. The reference holds no slot either way.
- **A handle is of one session.** The plugin looks for the key by its
  `CKA_ID` in every call.
- **The library is in the process**, not in a process of its own as the
  design said. A crash of the library is a crash of the server, and a
  call that never returns cannot be cut. The spike looks at the deadline
  before a call, never during it. The plugin of the project decides this
  again.
- **A login is of the whole process, and can be lost.** Logged out, the
  token hides its private keys and gives no error. `describe_key` would
  answer `KeyNotFound` and `find_key` nothing: the server would think its
  keys were destroyed. The plugin asks the state of its session before
  each call and answers `Unavailable`; `health` says the backend is down.
- **Two attributes say whether a key leaves.** `CKA_SENSITIVE` and
  `CKA_EXTRACTABLE`. The contract has one word. A key leaves in clear only
  if it is extractable and not sensitive; any other key is
  `extractable: false`.
- **A key that stays has no digest, and has a check value.** The token
  gives `CKA_CHECK_VALUE`, three bytes, also for a key it never gives.
  KMIP has no attribute for it. `KeyFacts::digests` is empty.
- **PKCS#11 2.40 takes the IV from the caller.** With no IV the plugin
  asks the token for random bytes and gives them in the answer.
- **The tag of AES-GCM comes at the end of the ciphertext.** The contract
  has it apart: the plugin cuts it off and puts it back.
- **Some uses of KMIP have no attribute.** A symmetric key has seven:
  encrypt, decrypt, wrap, unwrap, sign, verify and derive. A usage mask
  with another use is `UnsupportedParameters`: the token could not apply
  it.
- **PKCS#11 has no order and no pages.** `list_keys` reads every secret
  key and sorts by `CKA_ID`; the cursor is the last one of the page. A key
  with no `CKA_ID` cannot have a reference, and is not listed.
- **An error of the library does not always say what happened.** SoftHSM
  answers `CKR_GENERAL_ERROR` to a GCM tag that does not verify and to a
  padding that is wrong. From `C_Decrypt` the plugin reads it as
  `CryptoFailure`. It is the same lesson as the *Invalid Field* of the
  bridge.

As the design said: the reference has no slot and no session; a key that
stays answers `NotExtractable` to `export_key`; the token keeps the usage
mask and the server keeps the states; `max_concurrent` is the number of
sessions; the library is declared in `loaded` with its SHA-256.

### What SoftHSM answers

| | SoftHSM 2.6.1 |
|---|---|
| The checker | 10 passed, 1 skipped: no states |
| An identifier of 255, 4096 and 70 000 bytes as `CKA_LABEL` | Kept whole, and found by it |
| Two keys with one `CKA_LABEL` | Kept. `find_key` answers both |
| Two keys with one `CKA_ID` | Kept. `describe_key` by their reference answers `Internal` |
| A label that is not text | The key is listed with no identifier |
| What a session that did not log in sees | No secret key |
| A key made to stay | Sensitive, not extractable, always sensitive, never extractable, local. `CKA_VALUE` is not given |
| Decrypting with a key whose uses lost Decrypt | `CKR_KEY_FUNCTION_NOT_PERMITTED`: `Denied` |
| Giving Decrypt back to that key | Done |
| Changing the uses of a key with `CKA_MODIFIABLE` false | `CKR_ACTION_PROHIBITED`: `Denied` |
| Destroying a key with `CKA_DESTROYABLE` false | `CKR_ACTION_PROHIBITED`: `Denied`. The key is still there |
| Destroying | At once: the key is not found afterwards |
| A tag that does not verify, a padding that is wrong | `CKR_GENERAL_ERROR` |
| A wrong PIN, twelve times | `CKR_PIN_INCORRECT` each time. The token says the count is low and does not lock: the right PIN still opens it |
| Sessions | The token says it has no limit |
| A second token | It gets its slot number at the next `C_Initialize`. The first token keeps its number |

### Not tried

- A real HSM.
- A call that never returns, and a library that crashes.
- A token that is full (`CKR_DEVICE_MEMORY` would be `NoSpace`) and a PIN
  that is locked. SoftHSM does neither.
- Key pairs and the public key in `KeyFacts`.
- Long data in pieces. A PKCS#11 session would hold the state between
  pieces, and with it one of the places of `max_concurrent`.

## What was open, and how it ended

Answered by the bridge:

- The facts of a creation and of `describe_key` can be compared whole
  against both servers. Nothing moves by itself. *Last Change Date* moves
  with a change, so the comparison is good only with no change between.
- A real KMIP server writes the identifier as a label, and may keep two
  keys under one: `find_key` answers all.
- `Deactivate` has no operation in KMIP 2: it is a *Revoke* with a reason
  that is not compromise. For a KMIP backend, `Deactivate` and a `Revoke`
  that is not compromise are the same step.

Answered by the PKCS#11 spike:

- A PKCS#11 token writes the identifier as a label, of any length that
  was tried, and keeps two keys under one.
- A backend with no states passes the checker: `set_state` is not the
  backend's, and the ninth check is skipped.

Decided on closing 0.1
([decision 0009](decisions/0009-contract-0-1-is-closed.md)):

- Settings that are wrong have their kind, `BadSettings`.
- `Support` names no mode. A plugin that lacks a mode answers
  `UnsupportedParameters`. Neither backend had to lie for lack of it.
- How long the server looks again after an empty `find_key` is the
  journal's, not the contract's. The contract says that empty is not
  final.

Left open, and not part of 0.1:

- Another user of the backend can write our label on its key. A plugin
  cannot tell that key from ours.
- A use that is lost after a cut may count against the usage limits of the
  key in another KMIP server.
- When a backend keeps the label unique, two creations at the same time
  end in a refusal the bridge cannot name: it answers `Internal`.
- Two keys of a token can have the `CKA_ID` of one reference. The plugin
  answers `Internal` and changes nothing.
- A key that may leave an HSM only wrapped is `extractable: false`, until
  the contract has wrapped material.
- A plugin that keeps the usage mask keeps only the uses its backend has
  an attribute for.
- Whether a real HSM lets the uses of a key change after it is made.
  SoftHSM does.

## The software plugin, against contract 0.1

The software plugin (`plugins/kmipkit-plugin-software`,
[`plugin-software.md`](plugin-software.md)) is the first plugin written
after version 0.1 was closed. **It changed nothing in the contract**, and
it passes the checker: eight checks, and three skipped because it keeps no
labels, no states and no list. These are the points where the contract did
not say what the plugin needed. None stopped it; each is here for the day
the contract has a next version, and for the server, which must do its
part of some of them.

### Kinds of error the contract lacks

- **Long data that is not known**, because it ended, waited too long or
  never began. KMIP has a reason for it, *Invalid Correlation Value*; the
  contract has no kind. The plugin answers `BadParameters`. The server
  holds the correlation value of the client and can answer the KMIP
  reason itself.
- **A reference whose master key is not loaded.** The key is not gone and
  the reference is not wrong: the operator took a key file out of the
  settings too soon. The plugin answers `Unavailable`, as a PKCS#11 token
  that is not logged in would. `Unavailable` invites the server to try
  again, which here does not help until the operator acts. `KeyNotFound`
  would be worse: the server could take the key for destroyed.
- **A reference that does not open for its object** is `Denied`. The
  plugin cannot tell a reference of another object from a reference that
  was changed, and the contract has one kind for both, which is right:
  to say which would help only an attacker.

### What the OASIS cases expect, and who answers it

Four cases of the profile expect a reason the kinds of the contract do not
give:

| Case | Request | OASIS expects | The plugin answers |
|---|---|---|---|
| `CS-BC-M-11-30`, `CS-BC-M-12-30` | Decrypt in CBC with no IV | *Invalid Message* | `BadParameters` |
| `CS-BC-M-GCM-1-30`, `CS-BC-M-CHACHA20POLY1305-1-30` | A tag length the cipher cannot have (1 and 32 bytes) | *General Failure* | `BadParameters` |

`BadParameters` reaches the client as *Bad Cryptographic Parameters*.
For the server to pass these cases it answers the two itself, before the
plugin: a decryption in a mode with an IV and no IV in the request, and a
tag length out of range. The tests of the plugin hold both, with the kind
the plugin gives.

### Small points

- **A reference has at most 64 KiB**, so a plugin that keeps the key
  inside it holds at most 65493 bytes of material. More is `NoSpace`.
  It bounds secret data and opaque objects, and will bound a private key
  with a large algorithm.
- **The checker takes a key of `n` bits to have `n / 8` bytes.** A 3DES
  key of 168 bits has 24. The checker tries AES, so the plugin passes;
  a plugin with 3DES alone would not.
- **Nothing tells a plugin that every reference was refreshed.** After a
  master key is replaced, a server that asks `refresh_ref` for each key
  of the catalogue (this one does not yet) knows it has ended when each
  answers nothing. The
  plugin stores nothing, and cannot say when the old master key is free
  to go.
- **The tenant is not part of a call.** The seal binds the identifier of
  the object, which is unique in the whole catalogue. A plugin that
  wanted to keep the keys of each tenant under a key of its own cannot.
- **The parameters of a later piece of long data are not looked at.**
  The contract gives them with every piece, and the cipher was chosen
  with the first. The plugin refuses an IV or additional data in a later
  piece, and ignores the rest.
- **`random_iv` is the server's.** With no IV in a request to encrypt,
  the plugin chooses one and answers it, whether the client asked for a
  random IV or not. Whether to show it to the client is the server's.
- **The digest.** The plugin answers the SHA-256 of a symmetric key, in
  the Raw format, which is what the contract's material is. For secret
  data and opaque objects it answers none: their KMIP format is the
  server's to know.

### Different from the design

- **The key calls take the identifier of the object**, and settings that
  are wrong are `BadSettings`: both were changes of the contract, noted
  above, that this plugin was the reason for or uses.
- **Secret data and opaque objects are imported.** The design gave the
  software plugin symmetric keys only at this stage; *Register* of the
  other two needs the plugin, since the catalogue holds no material.
- **No private keys yet**, so no signatures: they come with the stage of
  the server that has asymmetric keys.
- **The known answer of 3DES is from `TC-STREAM-ENC-2-30`**, of the test
  cases document. No `CS-BC` case has a 3DES key.
- **`CS-BC-M-1`, `2`, `3`, `13` and `14` have no known answer**: the
  server creates their keys or their IVs. `CS-BC-M-13` (random IV) is a
  test of the plugin for every cipher.
- **The command that makes a master key is not here.** The plugin gives
  `create_master_key_file`; the executable calls it when it loads the
  plugin.

## The core and the journal, against contract 0.1

The core calls the plugin through the journal
([`journal.md`](journal.md),
[decision 0017](decisions/0017-the-journal-and-the-gate.md)): *Create* of
a symmetric key and *Destroy* so far. **It changed nothing in the
contract.** These are the points where the contract did not let the core
do it well, or left it to choose.

### What the contract does not let the core do

- **Find a key that has no label.** After `OutcomeUnknown` the core has
  no reference, and `find_key` is the only way to the key. A backend that
  keeps its keys (`Storage::Resident`) and declares no labels can be left
  with a key nobody knows. The core says so in the journal (`ORPHAN
  POSSIBLE`) and in the log, and repairs nothing. A next version of the
  contract could ask every backend that keeps keys for one of two things:
  labels, or a creation in two calls (reserve, then confirm) whose first
  answer is a reference. Until then: a plugin for a backend that keeps
  keys should label them.
- **Know when to stop looking.** Nothing in the contract says for how
  long a backend may still finish a call it answered `OutcomeUnknown`
  to. The core looks for a time that is a setting, 300 seconds unless
  told. A backend that creates a key later than that leaves an orphan
  with its label, which a comparison of `list_keys` with the catalogue
  would find; nothing does that comparison yet.
- **Cut a call short.** The deadline is the plugin's to keep. One that
  does not keep it holds one of the `max_concurrent` places, and the
  thread of its request, until it returns.

### What the core chose

- **`AlreadyExists` from `create_key`** is not a refusal when the
  identifier was made a moment ago by the server: it is the key of this
  very call, and the outcome is unknown. The journal looks for it and
  destroys it.
- **`Unavailable`, `NoSpace` and `OutcomeUnknown`** may be another answer
  later; any other kind is the last word of the backend. The task of the
  journal tries the first three again and ends the row on the others.
- **`Destroyed::Scheduled`** is accepted when a creation is undone: the
  key is gone for the contract. For a *Destroy* of a client the contract
  leaves it to the configuration: with a backend that declares
  `DestroyKind::Scheduled` the server offers *Destroy* only if
  [`plugin.may_destroy_later`](configuration.md#a-backend-that-erases-later)
  is `true`.
- **`max_concurrent` of zero** is a backend that takes no call: every
  call is answered `Unavailable` by the core.
- **`Health::Down`** stops the calls of requests, not those of the task,
  which is what finds out that the backend is back.
- **`Context::client`** is the client of the request in steps of a
  request, and `None` when the task finishes or undoes, and when a
  request undoes its own creation: by then the server is asking, not the
  client. The subject and the issuer are texts for people, `CN=lab,
  O=Example`, with no promise of a format.
- **`Context::request`** is the number of the request as the audit trail
  has it: sixteen bytes, the eight of the run of the server and the eight
  of the count, which the *Server Correlation Value* writes as text. A
  call of the task has a random one.
- **`extractable`** is true in every creation: the client cannot say
  otherwise yet, and KMIP's default is true.

### `set_state`, when the core came to call it

Written with *Activate* and *Revoke*
([decision 0019](decisions/0019-a-change-of-state-and-the-backend.md)).
The contract is closed, so none of this changed it.

- **`StateChange::Revoke` names the state by the reason**, which is the
  rule of KMIP 2.x: "to Compromised if the reason is a compromise, to
  Deactivated otherwise". KMIP 3.0 revokes to Compromised whatever the
  reason (section 6.1.51). The core has no way to say "Compromised, and
  the reason is *Superseded*". It tells the backend *Key Compromise*, so
  that the key goes where the catalogue is, and keeps the reason of the
  client in the catalogue. **For contract 0.2:** the change names the
  state it wants, and carries the reason apart.
- **`set_state` has no answer for "it is already so".** A second
  compromise of a key is `WrongState` in the fake backend, as it would be
  in a KMIP server. The task that tells a backend of a compromise asks
  `describe_key` first, and does not tell it twice. A plugin whose
  `describe_key` did not show its state in `kept` would be told again,
  refuse, and leave a row "failed" with a note that is not true. The
  contract already asks for it: "afterwards, `describe_key` shows the new
  state in `KeyFacts::kept`". The checker does not hold a plugin to it.
- **Nothing tells the backend that a date has come.** The contract has
  `Activate` and `Deactivate`, which is enough; what is missing is in the
  server, a task that finds the dates that are due. Until it exists a
  server whose plugin keeps *State* refuses the dates, but for an *Activation
  Date* that has come when the key is made ([`objects.md`](objects.md)).
- **`describe_key` is how a change whose outcome nobody knows is
  settled**: the catalogue follows the backend. So it is called by the
  task with `client` empty, as the other calls of the task are.
- **`keeps` with *Cryptographic Usage Mask*** has no consequence yet: the
  mask reaches the backend in `create_key`, and nothing changes it later.

### `import_key` and `export_key`, when the core came to call them

Written with *Register* and *Get*
([decision 0020](decisions/0020-an-object-in-two-parts-and-obliterate.md)).
The contract is closed, so none of this changed it.

- **A secret datum and an opaque object have no *Cryptographic Usage
  Mask*** in the test cases of the Baseline Server, and `ImportKey::usage`
  is not optional. They are imported with the empty mask. A backend that
  keeps *Cryptographic Usage Mask* then has a secret that may be used for
  nothing, which is right for a password.
- **Their size is `length_bits`**, eight times their bytes, with no
  algorithm. The software plugin and the fake take them so. The software
  plugin refuses an opaque object of no bytes, `UnsupportedParameters`,
  which a client reads as *Unsupported Cryptographic Parameters*: a
  strange answer for an empty object, and the contract does not say what
  the least size is.
- **`KeyFacts::digests` is not used after `import_key`.** The material
  passed through the core, which hashes it in the format it came in: the
  plugin knows one format, and not that one.
- **`export_key` gives the bytes and their class**, and the core checks
  the class against the object before it gives them to a client. A key
  the backend does not give (`NotExtractable`) is *Not Extractable* for
  the client, whatever the attribute *Extractable* says.
- **A backend that does not import** answers `NotSupported`, *Operation
  Not Supported* for the client. *Register* is offered in *Query* all the
  same, because a certificate and a public key need no backend. The
  capabilities do say which classes a backend imports
  (`Support::keys(Call::ImportKey, ..)`), and *Query* has no place to
  say "Register, but not of keys".
- **A backend that keeps *Fresh* is not told that a *Get* gave the
  object**, nor of any other attribute the server changes by itself.
  `set_attributes` is called for what a client changes
  ([decision 0023](decisions/0023-an-attribute-the-backend-keeps.md)):
  what the server changes waits for the first plugin that keeps such an
  attribute.

### The attributes the server gives, when the core came to write them

Written with the operations that change one attribute
([decision 0022](decisions/0022-the-attributes-one-at-a-time.md)). The
contract is closed, so none of this changed it.

- **A backend cannot say what generated a key.** KMIP has the attribute
  *Random Number Generator* for it (section 4.46), mandatory after a
  *Create*, and `KeyFacts` has no place for it. Every key the server
  makes says *Unspecified*, which the section allows "if the server does
  not know", and a *Create* that asks for a generator is refused. **For
  contract 0.2:** `KeyFacts` says the generator, or `Capabilities` does
  for the whole backend.
- **`AttributeChange` cannot say which of several values changes.** It
  has the attributes to set and the tags to delete. For an attribute
  with one value that is all there is to say. For *Name* or a *Link* it
  is not: a change of one value would have to send them all, and the
  contract does not say that `set` replaces every value of the tag. The
  server does not take a change of such an attribute to a backend that
  keeps it, and answers *Feature Not Supported*
  ([decision 0023](decisions/0023-an-attribute-the-backend-keeps.md)).
  **For contract 0.2:** `set` says it replaces all the values of each
  tag it names, or the change names the value it replaces.
- **`set_attributes` has no answer for "it is already so"**, as
  `set_state` has none. The task never calls it: a row that is left open
  is settled by `describe_key` alone, and the catalogue follows.
- **The checker does not hold a plugin to `KeyFacts::kept` having what
  `keeps` names**, and the settlement of a change depends on it. An
  attribute the backend does not say is deleted from the catalogue only
  when a client could have deleted it.
- **`Capabilities::protection` is of the backend, not of a key.** The
  *Protection Storage Mask* of every key is that one. A backend with
  keys in more than one kind of storage cannot say which.

### A private key, when the core came to register one

Written with the formats of a key
([decision 0025](decisions/0025-the-formats-of-a-key.md)). The contract
is closed, so none of this changed it.

- **The fake backend keeps no private key, and the checker makes none.**
  `import_key` of the class `Private` is `UnsupportedParameters` in the
  fake, so the core cannot be tried with a private key against it: its
  tests with the fake stop where the key reaches the backend, and a
  private key is tried whole through the program, with the software
  plugin. **For contract 0.2:** the fake imports a private key, and the
  checker has a check that imports one, exports it and compares
  `KeyFacts::public_key`.
- **PKCS#8 is the one format of a private key, and the contract does not
  say which PKCS#8.** The core gives the one OpenSSL writes: version 0,
  no attributes, DER. What a client registered besides its key (the
  attributes of its PKCS#8, the public key of a version 1) cannot be
  kept by any backend, and does not come back. **For contract 0.2:** the
  contract says so, as it says "PKCS#8 DER".
- **`KeySpec::length_bits` of a private key** is taken as the bits of
  the modulus of an RSA key and of the prime `p` of a DSA key, which is
  the *Cryptographic Length* of KMIP. The contract says "bits" and no
  more; the software plugin checks it against what OpenSSL calls the
  bits of the key, which is the same number for both.
- **`KeyFacts::public_key` is not used after `import_key`.** The core
  had the key in its hands, and keeps nothing of its public half
  (decision 0025, point 10). An operation that needs it asks
  `describe_key`.
- **`KeyFacts::digests` is not used either**, as for any imported key:
  the core hashes the key in the formats of KMIP, and the plugin knows
  one.
- **A backend that imports no private key of an algorithm** answers
  `UnsupportedParameters`, which a client reads as *Unsupported
  Cryptographic Parameters*. The capabilities say which algorithms a
  backend imports, and the core does not read them before it calls: the
  answer would be the same.

### `crypt`, when the core came to call it

- **The tag of long data comes too late.** The contract gives it to the
  plugin with the last piece; KMIP gives it to the server with the first
  request, "this data MUST be supplied on the initial Decrypt request".
  The core keeps it in between.
- **A plugin gives clear data before the tag has verified.** `Crypted`
  has no way to say that a piece is not to be used yet, and the contract
  does not forbid to give it. The core keeps the pieces until the end
  (decision 0026, point 10), so a plugin that waits and one that does not
  are the same for a client.
- **No capability says whether a backend takes long data.** One that does
  not answers `UnsupportedParameters` to the first piece. So *Query* says
  *Streaming Capability* true with any backend that encrypts, which may
  not be so.
- **Nothing tells a backend that long data is abandoned.** The core
  forgets it after `streams.idle_timeout_seconds` and when a request
  fails; the plugin, when its own time passes. Until then it counts
  towards the most the plugin takes.
- **`BadParameters` for long data that is not known** is *Invalid
  Correlation Value* for the client: a later piece brings no parameters of
  its own, so nothing else of it can be bad.
- **`Debug` of `Crypt` and of `Crypted` shows the IV and the tag.** The
  core never formats either. They should show a length, as they do of the
  data.
- **A backend with states of its own cannot be told of a special
  permission.** The core may let a client decrypt with a *Deactivated* or a
  *Compromised* key ([decision 0028](decisions/0028-a-key-that-is-not-active.md)),
  and the contract says that such a backend "uses a key only while it is
  Active". It answers `WrongState`, and the client is refused. **For contract
  0.2:** the call says that the use has the permission, or a backend that
  keeps *State* leaves the decision to the core.
- **The text of an error of `crypt` is not written in the log.** The
  contract asks that it has no key material and says nothing of the data.
  The core writes the kind alone.
- **A tag of 12 bytes with ChaCha20-Poly1305.** The cases
  CS-BC-M-CHACHA20POLY1305-1 of KMIP 2.0 and 2.1 decrypt with the first
  12 bytes of the tag, and that of 3.0 does not. The software plugin took
  16 alone, and now takes 12 to 16, as with GCM.

### Different from the design

- **A registered object is kept in two parts, and the catalogue has the
  one that is not secret** in `public_part`, a public key and a
  certificate whole. Section 8.2 has that column for "the public part of
  a key pair, a certificate"; it now also has the type and the format of
  everything, so that *Get* gives an object as it came.
- **An *Obliterate* that is cut is finished as a *Destroy*** by the task,
  and asked again by the client (section 12.1 said "through the journal,
  as *Destroy*", and no more). The journal has no kind of row for it.
- **A change of state by a date is not taken to the backend** (section
  3.6 says every change is). See above.
- **"The more restrictive state wins and is in the report"** (section
  3.6) is not written: the server obeys its catalogue, and says in the
  log and in the row when it finds the backend elsewhere while it settles
  a row. Since [decision 0064](decisions/0064-the-catalogue-and-the-backend-compared.md)
  the comparison looks at every key and says it too. It writes no state: a key is
  used only if both allow it.
- **The fake backend has no wrapper that fails on purpose**: the design
  and the plan spoke of two. The catalogue had one (`FailingStore`), and
  the one of the backend is written here
  (`kmipkit_server_core::gate::FailingBackend`), in the core, behind the
  feature of its tests: the fake stays what the checker needs.
- **An empty `find_key` is not believed at once** (section 5.4 said
  "if it is not there, failed"). See above.
- **A transaction that fails has three answers**, not two: a commit cut
  half way may have been saved. Section 5.4 has no row for it.
- **A row is the request's for twice the timeout of a call**, and inside
  a process for as long as the request lives. The design said "until its
  deadline".
- **The journal has no column for a reference**, so the row "the backend
  has no labels" of section 5.4 is as the design said: it is in the
  journal for a person to look at, and nothing more can be done.
- **The public half of a registered private key is not in the
  catalogue.** Section 3.5 says "the public part is kept in the
  catalogue", from `KeyFacts::public_key`. Nothing reads it yet, and a
  client that wants the public key as an object registers it. It is
  kept when an operation needs it, or when a key pair is made.
- **What is not converted in a *Register* is *Feature Not Supported*,
  not *Key Format Type Not Supported*** as section 12.1 said: the
  specification has that reason for a *Get* alone (decision 0025, point
  6).
- **The audit line of what the door answers** arrives here: the door was
  written before there was a catalogue to write it in.
- **Health has no endpoint yet.** It is asked at every pass of the task,
  written in the log when it changes, and a backend that is down is not
  called.

## The messages of gRPC, against contract 0.1

The contract as the messages of a plugin in a process of its own
([decision 0029](decisions/0029-the-messages-of-grpc.md)). **It changed
nothing in the contract**, and all of it can be said. These are the points
where the contract leaves a channel without an answer.

- **Texts, attributes, pages, stream references and cursors have no largest
  size.** Only the data and a `KeyRef` have one. The messages give 4 MiB to
  all the rest together. **For contract 0.2:** a limit for a `StreamRef` and
  for a `Cursor`, as a `KeyRef` has, and one in bytes for a page.
- **`find_key` answers every key with a label, in one answer.** `list_keys`
  has pages, and it does not. Thousands of keys with one label would not
  fit in a message. No backend that is right has them.
- **No kind of error says that a side does not understand the other.** In
  one process it cannot happen. It is told as `OutcomeUnknown` after a call
  that changes something, and as `Unavailable` after one that does not: the
  journal takes `Internal` as the last word of the backend
  ([decision 0030](decisions/0030-a-plugin-in-another-process.md), point 4).
- **`max_message_bytes` may be 4 GiB, and a message has at most 2 GiB.** A
  backend that says more is told `NoSpace` for what does not fit.
- **`Attribute` can hold what KMIP does not have**: an `Attribute::Other`
  with the tag of an attribute the library knows and another type. It
  would be read back as something else, or not at all. The messages refuse
  to write it.
- **A new field of a `#[non_exhaustive]` type is not seen by the
  compiler** in another package, so an adapter could lose it in silence.
  The version of the contract is what tells: a test of the messages fails
  when it changes.

### The core's side, when it came to send them

What `kmipkit-server-grpc` found
([decision 0030](decisions/0030-a-plugin-in-another-process.md)). Nothing
changed in the contract.

- **An answer does not say of which call it is.** `find_key` gives the label
  of each key, and the core looks at it. `describe_key`, `export_key` and
  the rest have nothing to look at: the answer of the same call about
  another key is believed. **For contract 0.2:** the identifier of the
  object in every answer about a key.
- **The contract does not say whether capabilities may change** when a
  backend is opened again. The core reads them once, so a plugin that comes
  back with others is not used until the server starts again.
- **A reference of long data has no rule about a restart.** A `KeyRef` is
  good for ever, and of a `StreamRef` the contract only says that the plugin
  lets it expire. The core takes it as good for one connection.
- **Nothing in the contract bounds what `health` may take** but its
  deadline, and the core gives it that of any call. A plugin that hangs is
  noticed that late.

### Different from the design

- **The path of the socket is looked at from the root**, and not only the
  socket: who can change a folder above can put another socket there.
- **A plugin that refuses its settings when it comes back is not tried
  again.** The design had one rule for every failure, to wait longer each
  time.
- **An answer has a largest number of entries**, besides its size.

### The plugin's side, when it came to serve them

What `kmipkit-plugin-process` found
([decision 0031](decisions/0031-a-plugin-in-another-process-its-own-side.md)).
Nothing changed in the contract.

- **A backend has no way to be told to stop a call.** A connection that ends
  leaves its calls running, and the next one waits for them. A call that
  never returns keeps the plugin until it is started again. **For contract
  0.2:** a token in the `Context` that says the answer is not wanted any
  more, which a backend that waits in pieces can look at.
- **`open` has no deadline.** The message has none either: the server stops
  waiting, and the plugin does not know when. **For contract 0.2:** one in
  `Config`.
- **Dropping a backend cannot fail.** One that could not log out of its
  device has only its own log to say it.

### Different from the design

- **The units and the example are Apache-2.0 but for the one of the
  server**, which is with the server (section 3.11 said all of them).
- **The software plugin has a process too**, for whoever wants the master
  key out of the server and for the continuous integration.
- **`check-plugin`** is not in the design: the checker is a library, and an
  author needs it through the socket.

## Contract 0.2

[Decision 0032](decisions/0032-contract-0-2.md) opened the contract once,
for key pairs, signatures and MACs. Each point noted above against 0.1 was
looked at then.

### What went in

| Noted above | In 0.2 |
|---|---|
| The fake keeps no private key, and the checker makes none | Both do. Check 12 imports one, exports it and compares its public key |
| Which PKCS#8 | `PrivateKeyInfo` of version 0, with no attributes, as OpenSSL writes it |
| `length_bits` of a private key | The modulus of RSA, the prime `p` of DSA, the size of the curve |
| `AttributeChange::set` and the several values of an attribute | It replaces every value of each tag it names. The server still answers *Feature Not Supported* for an attribute with several values: that is its own to change |
| `Debug` of `Crypt` and `Crypted` shows the IV and the tag | It shows their lengths |
| The checker does not hold a plugin to `kept` having what `keeps` names | It does for the usage mask, after a creation, as it already did after a change; and for the state, after each change of it |
| No limit for a `StreamRef` nor for a `Cursor` | 4 KiB each. The checker looks |
| For how long a `StreamRef` is good | Until the backend is closed, and for the call that gave it |
| Whether capabilities may change when a backend is opened again | They may not, but for `loaded` |

### What did not, and why

**It would break what is there.** A new minor version only adds.

- *Revoke* that names the state it wants. A plugin of 0.1 would not see the
  new field and would leave the key *Deactivated*. The server says *Key
  Compromise* for it, and the key ends in the right state.
- An identifier of the object in every answer.

**It can be added later, and nothing needs it yet.**

- An answer "it is already so" of `set_state` and `set_attributes`:
  `describe_key` says it.
- A token in `Context` that says the answer is not wanted any more. Only a
  backend that waits in pieces could look at it, and the project has none: a
  call into a PKCS#11 library cannot be left half way. `deadline` already says
  until when to wait.
- A deadline for `open`. The backends there are open at once. One that waits
  for a network needs a limit of its own, shorter than the
  `plugin.timeout_seconds` of the server ([`contract.md`](contract.md)); the
  first that cannot do with that brings the field.
- What generated a key, in `KeyFacts`. *Unspecified* is true meanwhile.
- A use with a special permission, for a backend that keeps *State*. The
  KMIP bridge is the first plugin of the project that keeps it, and has no
  need of it: the other server applies its own rules, and refuses.
- Wrapped material, and a key that leaves only wrapped.
- A capability for long data, and a call to abandon it. A backend that does
  not take pieces says so to the first one, and forgets by itself.
- A kind of error for long data that is not known, and one for a master key
  that is not loaded. The server gives the client the right reason without
  the first, and the operator reads the detail of the second in the log.
- The protection of each key, a page of `find_key`, a limit of a page in
  bytes, the tenant in a call, the end of a round of `refresh_ref`, and the
  least size of an opaque object.
- `n / 8` bytes for a symmetric key of `n` bits, in the checker. It is right
  for AES, which is what it tries.

**It is not the contract's.**

- Labels in every backend that keeps its keys, or a creation in two calls.
  PKCS#11 and KMIP have no creation in two calls, and both have labels.
- For how long to look for a key after an outcome nobody knows: a setting
  of the journal.
- Whether *Destroy* takes `Destroyed::Scheduled`: a setting of the server,
  `plugin.may_destroy_later`.
- *Fresh*, and what the server changes by itself.

## The PKCS#11 plugin, against contract 0.2

[`plugin-pkcs11.md`](plugin-pkcs11.md) describes the plugin, and
[decision 0035](decisions/0035-the-pkcs11-plugin.md) its reasons. It passes the
checker with SoftHSM 2.6.1: twelve checks, and the one of the states skipped.
Nothing in the contract had to change for it.

### What the contract does not let it say

None of these stops it. They are for the next version, if another plugin asks
for them too.

- **That a key of a cipher makes no MAC here.** `Support` says which keys make
  one, and the plugin declares those of HMAC alone. The client that asks with
  an AES key is told *Bad Cryptographic Parameters*, and not that another key
  would do.
- **Which uses of a usage mask it can hold a key to.** A creation with *CRL
  Sign* is refused by the plugin, when it is asked, and the server could have
  known before.
- **That a backend waits for a person.** When the login is lost and the PIN of
  the file is refused, the backend is `Down`, as one that comes back by
  itself. The words of `Down` say it, in the log.
- **The bytes of a key it takes from outside, apart from those it makes.**
  `Support` has them for each call, and an empty list of sizes says "any": RSA
  keys from 2048 to 8192 bits are that, and one of 1024 is refused when it
  arrives.
- **How many long data it takes at once.** Each has a session of the token.
  The one too many is `NoSpace`, which is right, and late.

### What it found of its own side

- **The checker and the journal saw nothing of a mechanism that was not
  declared.** `cryptoki` leaves out of the list of a token what it cannot
  name, so 3DES in CBC was not there and no check failed: what is not declared
  is not tried. The comparison with OpenSSL found it. A plugin needs a test
  that says what its backend must declare.

## The KMIP bridge, against contract 0.2

[`plugin-kmip.md`](plugin-kmip.md) describes the plugin, and
[decision 0036](decisions/0036-the-kmip-bridge.md) its reasons. It passes the
thirteen checks with Cosmian KMS 5.30.0. Nothing in the contract had to change
for it.

### What the contract does not let it do well

They are for the next version.

- **To create a key that is already *Active*.** KMIP does it in one request,
  with an *Activation Date* that has come, and a KMIP server at the other side
  could do it too. `CreateKey` and `ImportKey` have no state, so it takes two
  calls, and between them there is a key that is not what the client asked for.
  The journal carries the second as a step of its own, and has to undo a key
  that may be Active or not ([decision
  0037](decisions/0037-a-key-that-is-born-active.md)). A state in the two
  requests would take the step away.
- **To give the tag of a decryption in pieces with the first one.** The
  contract has it with the last piece (`Step::Finish`), and KMIP with the first.
  So the bridge refuses to decrypt in pieces with GCM.
- **To say that a backend signs data and not digests.** The ESKM hashes again a
  digest it is given. The bridge finds out when it verifies the signature, and
  the server could have known before.
- **To say what it does with each algorithm.** No *Query* says it, so the
  bridge declares every algorithm. An empty list of sizes says "any", and that
  is what it means.
- **To say that a key is of this object** without a request more. The PKCS#11
  plugin looks at the label at no cost. A KMIP server has to be asked for it
  each time, so the bridge trusts the reference.
- **A deadline for `open`**, as above: the bridge has a setting,
  `connect_seconds`.

### What it found of its own side

- **The checker passed when nothing was declared.** A server that lists no
  object types in its *Query*, as this one, left the bridge with no call to
  try, and the report said thirteen passed. As with the PKCS#11 plugin: a
  plugin needs a test that says what its backend must declare.
- **The public half of a pair that was destroyed there was taken for something
  that is not a key**, and *Destroy* gave an error instead of ending.
- **With TLS 1.3 the refusal of a certificate can look like a server that went
  away.** The words of the error say both.
- **To look at what was made is worth its request.** Cosmian KMS kept every
  HMAC and 3DES key that was registered as a key of AES, and said that all went
  well. The checker makes such keys and does not bring them, so it did not see
  it. The bridge refused each one, because it was not what was asked for, and
  that led to the reason.

## The checker, whole, against contract 0.2

[Decision 0040](decisions/0040-every-promise-has-a-check-or-a-reason.md)
went through [`contract.md`](contract.md) promise by promise, and
[`contract-checks.md`](contract-checks.md) is what came of it. Nothing in the
contract changed. These are the points where it did not say enough to write
a check, or where the check had to choose.

### What the contract does not say

- **Whether a call that arrives late may answer when it changes nothing.**
  The text is "does nothing and answers `Unavailable`", for every call. A
  `describe_key` that answers after its deadline harms nobody. The checker
  holds a plugin to the text, and takes `OutcomeUnknown` too.
- **Which kind a call about a destroyed key answers when its parameters are
  also wrong.** "Every other call about it answers `KeyNotFound`", and a
  backend may look at the parameters before it looks for the key. The
  checker takes `UnsupportedParameters` from `crypt` there.
- **After how long long data expires, and how many a backend takes at
  once.** Both are the plugin's. So nothing looks at the first, and the one
  too many has no kind of its own.
- **What a backend does with more calls than `max_concurrent`.** The server
  never sends them, and the contract stops there.
- **What is a secret.** "Put no secret in it" names none. The checker takes
  as secret the material of a key, the data of a call, a tag, a MAC, random
  bytes and what the author names of the settings. An IV, a signature, a
  public key, an identifier and a reference are not.
- **What a declaration in `supports` promises.** "A coarse filter", whose
  last word is `UnsupportedParameters`. So the checker cannot fail a backend
  that declares `sign` and signs in none of the ways it knows: the report has
  a note, and the reader must look for it. Only a size that `create_key`
  names for a symmetric key is held to: a list of sizes is not coarse.
- **That a backend with no IV in the request never chooses the same one
  twice.** It follows from "chooses it", and the contract does not write it.
  The checker asks for two different ones.
- **How a digest among the facts is made.** `KeyFacts::digests` is a list of
  KMIP *Digest*, each with its hash and its format. The checker looks at the
  SHA-256 of the Raw format of a symmetric key, which is what the software
  plugin gives, and at no other.

### What it cannot make a backend do

`contract-checks.md` has the list. The ones that matter most: a call that is
cut half way, a backend that goes away, two keys with one label, and a
restart of anything but the backend object.

### Different from the design

- **Section 3.11 has the first line of the report say "KMIP such".** The
  checker speaks no KMIP, and the contract knows no version of it.

## Contract 0.3

[Decision 0080](decisions/0080-contract-0-3-key-encapsulation.md) added
`encapsulate` and `decapsulate`. What was seen while three backends were written for
them:

- **A backend that holds nothing seals the secret as an import.** The software plugin
  makes the secret in memory and gives a reference of it. The rule "the server never
  sees it" is kept by the call, not by the process, when the plugin is inside the
  server.
- **A KMIP server takes no public key by value.** The bridge registers it, uses it and
  destroys it. If the connection is lost between the two a public key stays there,
  and the contract has no place to say so: a detail is of an error, and this is not
  one.
- **A KMIP server may say another size of the secret, or none.** KMIP 3.0 has it say
  the *Cryptographic Length* of a *Secret Data*, and 2.1 does not. The server of the
  contract compares what the facts say with what it asked, and undoes the secret.
- **The checker cannot tell a backend that has no RSA to encapsulate with from one
  that declares it by mistake.** `UnsupportedParameters` is a note in its report, as
  with `sign`.
- **ML-KEM came after**, in the software plugin and in the fake backend, which are two
  implementations. Its row of the contract did not have to change. What was missing was
  which PKCS#8 a private key is: RFC 9935 has three, and a client may have a key with
  no seed, so a backend that imports takes the three. Checked with examples of NIST.

Before ML-KEM was written, the contract was read again for the keys of FIPS 203, 204
and 205, while nothing of it is released:

- **"The backend ignores it" was wrong.** The contract said so of what a signature has
  no use for, and the plugins here did it with a *Context String*: they signed as if it
  was not there. The server never sent them one, because it refuses it first. Now a
  parameter that would change the result and is not applied is refused, and checks 12
  and 13 ask for it.
- **`ToSign` can grow**, and what a plugin does with a kind it does not know is written.
- **ML-DSA and SLH-DSA seem to need no new type.** Their parameters travel already, the
  *mu* of *External Mu* is a `Digest`, and a backend that cannot sign in pieces, as pure
  SLH-DSA cannot without keeping the data, already may say so. No plugin was written to
  prove it.

## Contract 0.4

[Decision 0090](decisions/0090-contract-0-4.md) says what the prototypes for services
that keep keys for others asked, what went in and what did not. What was open here and
is closed by it:

| Noted above | In 0.4 |
|---|---|
| "To say what it does with each algorithm", of the bridge | For *OAEP* alone, where the refusal comes too late: `oaep` |
| "`max_message_bytes`" counted what the message does not say, and `checked` alone knew | It counts the data and the additional data |
| "An answer larger than its own limit is `Internal`" | Of `crypt`, `NoSpace` |
| Whether *Destroy* takes `Destroyed::Scheduled` | A setting of the server; and a repeat says the date again |
| A page of `find_key` | Not needed: a search that does not end is `Unavailable`, and goes on in the next |

What was seen while it was written:

- **Two faults of the contract were in `checked` and in no plugin**, and no plugin could see
  them: each was right by itself, and what it had encrypted at its limit came back as a
  request that never reached it.
- **The checker had never used a key that is not of AES** but in the checks of pairs and of
  MACs, so a backend of pairs alone had seven checks "not tried". It asked for a key to make
  a MAC with the uses of one that encrypts.
- **A plugin cannot always say which ways of *OAEP* it has**: a token and another KMIP server
  have no way to ask them. It is a setting of those two plugins, and the checker says when it
  is missing.

## Contract 0.5

[Decision 0110](decisions/0110-contract-0-5-and-keys-that-leave-wrapped.md) has what went in
and why. What was open here and is closed by it: "A key that may leave an HSM only wrapped is
`extractable: false`, until the contract has wrapped material". It is `wrappable: true` now.

What was seen while it was written:

- **`supports` does not say which keys are wrapped with which.** The refusal of the backend does,
  and nothing is lost by then.
- **The facts have the header of the key and the answer of `wrap_key` that of the block.** They
  were one thing at first, and the checker asked for them to be the same. A device that turns
  the mode round would have failed for being right.
- **A plugin that says `KeyNotFound` of the key that wraps** would have the server take the other
  one for gone. So the rule has a check of its own.
- **Whoever wrote the first plugin of a device against it found three things in a day**: an optional block that the
  device adds by itself, a check value with no name, and a private key with no place for its exportability. The fake
  backend had none of the three, because whoever wrote it had written the contract. It has them now.
- **A capability that says "I have MACs" was not enough.** A plugin that reads the fields it knows and passes over the rest
  makes another MAC, and both sides say *Success*. What tells one algorithm from another is declared.
- **The hash of a key is not a secret if its facts say it.** The first trial of *HASH* in the checker used SHA-256, and what it
  derived was the *Digest* that the software plugin gives of the base. The server refuses it, and the checker tries SHA-384.
