# The plugin contract, version 0.5

This page is for a vendor who wants to put its product behind
KMIPKit-Server and has never seen the server. It describes the whole
contract. The exact text of each rule is the documentation of the package
`kmipkit-plugin`: `cargo doc --no-deps -p kmipkit-plugin --open`.

**Contract 0.5 is 0.4 and three calls more**: wrapping a key and unwrapping it, with what a
key block says of its key, and deriving one from another ([below](#what-05-brought)). Contract 0.4 has the calls of 0.3,
and says more with them: what a service that keeps keys for others needs to know, and what
it has to say of itself ([below](#what-04-brought)). Contract 0.3 is 0.2 and two calls more: encapsulating
a secret and decapsulating it. Contract 0.2 is 0.1 and five: creating a key pair,
signing, verifying a signature, making a MAC and verifying one. None changes
a call of the one before. Contract 0.1 was closed when three backends passed the same
checker: the fake backend in memory, Cosmian KMS through the [KMIP bridge](plugin-kmip.md),
and SoftHSM through the [PKCS#11 plugin](plugin-pkcs11.md). A change to the contract takes a
written decision in [`docs/decisions/`](decisions/README.md); that of 0.2 is
[0032](decisions/0032-contract-0-2.md), that of 0.3,
[0080](decisions/0080-contract-0-3-key-encapsulation.md), that of 0.4,
[0090](decisions/0090-contract-0-4.md), and that of 0.5,
[0110](decisions/0110-contract-0-5-and-keys-that-leave-wrapped.md).
[`contract-notes.md`](contract-notes.md) has what changed on the way, and
why.

## Who does what

KMIPKit-Server is a KMIP server. A plugin adapts it to one product.

| The server | The plugin |
|---|---|
| Speaks KMIP 2.0, 2.1 and 3.0 with the clients | Speaks to its backend, in the backend's own way |
| Knows the clients and decides what each may do | May refuse, never allow |
| Keeps the catalogue of objects and their attributes | Keeps the keys |
| Keeps the states of KMIP, unless the backend has its own | Does the cryptography with the keys |
| Writes the audit trail | Says what it really created |
| Finishes or undoes an operation that was cut | Remembers nothing between calls |

The *backend* is where the keys live: an HSM, another key manager, an
encrypted file. A server has one plugin and one backend
([decision 0007](decisions/0007-one-server-one-plugin.md)).

The contract is one Rust trait and its types
([decision 0004](decisions/0004-the-trait-is-the-contract.md)). It is
synchronous. It knows nothing of KMIP versions. What is KMIP in it
(algorithms, masks, attributes) is a type of the library `kmipkit`, which
the package re-exports.

## The two traits

A plugin writes two traits and nothing else.

**`Plugin`** says who the plugin is (`info`) and opens the backend
(`open`). The server calls `open` once, when it starts, with the `plugin`
block of its configuration as JSON text. The text may hold a password, so
it is a `Secret`.

**`Backend`** is the open backend. Dropping it closes it.

| Call | What it does | Declared with |
|---|---|---|
| `capabilities` | Says what the backend can do | Required |
| `health` | Says how the backend is | Required |
| `describe_key` | Says what is really behind a reference | Required |
| `destroy_key` | Destroys a key. A repeat is not an error | Required |
| `create_key` | Creates a key in the backend | `Call::CreateKey` |
| `import_key` | Keeps a key made elsewhere | `Call::ImportKey` |
| `export_key` | Gives the material of a key | `Call::ExportKey` |
| `wrap_key` | Gives a key wrapped: under another key, or as the backend keeps it | `Call::WrapKey` and `wraps` |
| `unwrap_key` | Keeps a key that comes wrapped | `Call::UnwrapKey` and `unwraps` |
| `create_key_pair` | Creates a private key in the backend, with its public key | `Call::CreateKeyPair` |
| `crypt` | Encrypts or decrypts with a key | `Call::Crypt` |
| `sign` | Signs with a private key | `Call::Sign` |
| `verify` | Verifies a signature with a public key, which comes in the call | `Call::Verify` |
| `mac` | Makes a MAC with a key | `Call::Mac` |
| `verify_mac` | Verifies a MAC with a key | `Call::VerifyMac` |
| `derive_key` | Makes a key from another one | `Call::DeriveKey` and `derives` |
| `join_key` | Makes a key of its parts | `Call::JoinKey`, with `headers` |
| `random` | Gives random bytes from the backend | `Call::Random` |
| `list_keys` | Lists the keys of the backend, a page at a time | `Call::ListKeys` and `listing` |
| `find_key` | Finds the keys that have a label | `Call::FindKey`, with `labels` |
| `refresh_ref` | Gives the newer reference of a key | `Call::RefreshRef` |
| `set_state` | Takes a change of state to a backend with states | `Tag::State` in `keeps` |
| `set_attributes` | Takes a change of attributes the backend applies | The tag of each attribute in `keeps` |

An optional call answers `NotSupported` until the plugin writes it. The
plugin declares the ones it wrote in its `Capabilities`. A call that is
not declared never reaches the backend.

The contract has no call to derive.

## What holds for every call

- **The server decided first.** The client is known and has permission,
  and the state of the object allows the operation. A backend may still
  say no (`Denied`). Nothing lets it allow what the server refused.
- **Who asks.** Every call brings a `Context`: the number of the request,
  the tenant, the client, the deadline and the features the backend must
  understand. The client is `None` when the server itself asks.
- **The deadline is the backend's to keep.** After `Context::deadline` the
  answer is of no use. Inside the server nothing can cut a call short. A
  call that arrives late does nothing and answers `Unavailable`. A call the
  deadline cuts half way answers `OutcomeUnknown`.
- **An error says whether something changed.** Every kind of error but
  `OutcomeUnknown` promises that the backend changed nothing.
- **At the same time.** The server sends at most `max_concurrent` calls at
  once, and never two changes of the same key at once. Uses of one key may
  come together.
- **No memory.** A plugin remembers nothing about an operation between
  calls, except long data in pieces. What must survive a restart is in the
  backend or in the reference. It may keep what it has read, to ask its backend
  less, if losing it costs time and nothing more.
- **A backend that is busy, or is asked more often than it takes, is waited
  for.** The plugin asks again while the deadline lets it, and then answers
  `NoSpace`. The server does not ask again for a client. It does for its own
  journal.

## Keys, references and labels

The server knows a key by two things.

**The `ObjectId`** is the *Unique Identifier* of the object in KMIP. Of an
object that was imported, whose identifier the client chose, it is another that
the server makes ([decision 0065](decisions/0065-import-and-export.md)). The
server chooses it before it calls the backend, never the same for two keys, and
gives it in every call about the key. **That of a new key is a UUID as text**: 36
characters, digits, letters from `a` to `f` and `-`. So a name in the backend can
have it inside. Only a key that the backend had before the server may have another:
the label that `list_keys` gave for it, which `find_key` and every other call then get
as it was.

**The `KeyRef`** is the reference: bytes the backend gives the server to
find the key again. Only the plugin understands them.

1. The server stores a reference and gives it back as it is. It never
   shows it to a client.
2. It is good for ever: after the server, the plugin or the backend
   restart.
3. So it holds no slot number, no session number, no handle: nothing that
   changes at a restart.
4. Its first byte is the version of its format. A plugin accepts its old
   formats for ever.
5. It has from 1 byte to 64 KiB. A wrapped key fits.
6. A plugin that wants another reference for a key says so in
   `refresh_ref`. The old one stays good.

Where the material lives is `Capabilities::storage`. `Resident`: in the
backend, and the reference points at it. `InReference`: inside the
reference, wrapped; the backend stores nothing.

**A label** is the `ObjectId`, written on the key in the backend. A backend
that can do it says `labels: true`. The label is how a key is found again
after a call whose outcome nobody knows. With labels:

- A creation whose identifier a key already has creates nothing and
  answers `AlreadyExists`. A backend that cannot look and create in one
  step looks first. The rule holds between two calls made one after the
  other, which is how the server makes them.
- **A `find_key` that does not end in time is `Unavailable`, and never empty.** A backend
  that cannot look by label reads all its keys, and an account may have thousands. The
  server asks again for as long as it takes. Keep the labels you have read, and go on from
  there: each try is then shorter.
- `find_key` answers **every** key that has the label, never the first
  one. A backend does not keep a label unique, and it is not the only one
  that writes there. A destroyed key is not in the answer.
- An empty answer says what the backend has now. A creation whose answer
  was lost may still arrive.

The label is in clear text in the backend. Who can read the keys of the
backend can read the identifiers of the server.

## The facts of a key

`create_key`, `create_key_pair`, `import_key`, `describe_key`, `list_keys`
and `find_key` answer the `KeyFacts` of a key: what the backend says is really there.

| Field | What it says |
|---|---|
| `spec` | The class, the algorithm, the size and the curve. It may differ from what was asked. The size of a private key is the bits of the modulus of RSA, of the prime `p` of DSA, or of the curve |
| `extractable` | Whether the backend would give the material in the clear, by `export_key` |
| `wrappable` | Whether it would give it under another key, by `wrap_key` |
| `header` | What its key block says of it, if it has one: [below](#keys-that-leave-and-come-wrapped) |
| `check_value` | A few bytes by which two people see that they have the same key, and how they were computed |
| `public_key` | The public key of a private key, as a DER *SubjectPublicKeyInfo* |
| `digests` | Digests of the material, if the backend can give them. An HSM gives none for a key that never leaves: the object then has no *Digest* attribute |
| `backend_id` | The name of the key in the backend, for people to read |
| `kept` | The KMIP attributes the backend stores for the key, with their values |

`describe_key` answers the same facts the creation gave, unless something
changed. A backend may give more attributes than it keeps, and some move
with every change of the key. Two answers are equal only if nothing was
done to the key between them.

The material of a key has one format for each class. A symmetric key, a
secret data and an opaque object are their bytes. A private key is PKCS#8
in DER: the `PrivateKeyInfo` of version 0, in the clear and with no
attributes, which is what OpenSSL writes. That of ML-KEM has the seed, the
expanded key of FIPS 203, or both (RFC 9935, section 6). `import_key` takes the
three, and a seed that is not of the key beside it is `BadParameters`;
`export_key` gives the seed if the backend has it. The server converts to the many
formats of KMIP. The material of `import_key` and `export_key` is clear; a wrapped key has
[calls of its own](#keys-that-leave-and-come-wrapped).

A key made with `extractable: false` must never leave the backend.
`export_key` answers `NotExtractable` for it, and so does `wrap_key`, but for `AsKept`.

## How a new key is going to be used

`usage` is the *Cryptographic Usage Mask*. **`parameters` has the *Cryptographic
Parameters* the client gave for the key**: the mode, the padding, the hash, the *Key
Role Type*. There may be several, and there are none if the client gave none.

Most backends pass them over, since each call brings its own. They are for you if your
backend **fixes how a key is used when it makes it**: one mode, one padding and one hash
for ever, or a single use by TR-31. The rule is **never against the client; in its silence,
what the operator chose**:

- **The client said it**: the key is made for that way, or it is not made
  (`UnsupportedParameters`, also if one key cannot be for all that it said).
- **The client said nothing**, which is what most do, because they say it when they encrypt
  or sign: use the way that your operator wrote in the settings of your plugin. If you have
  no such setting, or it is empty, answer `UnsupportedParameters`. Never choose in silence.
- **Either way, `KeyFacts::parameters` says the way the key has**: all of them, if it has
  more than one, each as a call would bring it. Give it in `create_key`, `create_key_pair`,
  `import_key` and `describe_key`. Leave it empty if you fixed nothing.
- Refuse to use the key in another way: `UnsupportedParameters`.

The server keeps the way with the object. A request for another is refused before you are
asked: *Unsupported Cryptographic Parameters*. It encrypts and verifies with the public key
of the pair in that way alone. If you make a key for another way than the client said, the
key is not kept. `is_the_way`, in the package `kmipkit-plugin`, is how two ways are compared.

> [!WARNING]
> **A way that is fixed and not said loses data**: the server encrypts with the public key by
> itself, and the private one does not decrypt it.

Those of a private key are settled, as in [a call](#key-pairs-and-signatures), with the
*Key Role Type* besides. What does not say enough to be settled is as the client wrote it,
and so are those of any other key.

## States and attributes

The server keeps the states of KMIP (Pre-Active, Active, Deactivated,
Compromised, Destroyed) and the attributes of each object, in its
catalogue.

A backend with states of its own, such as another KMIP server, puts
`Tag::State` in `keeps`. The server then calls `set_state` **before** it
changes its catalogue. If the backend refuses, the request of the client
fails and the catalogue does not change. A step the state does not allow
is `WrongState`. Such a backend uses a key only while it is Active.

A backend with no states, such as a PKCS#11 token, does not declare them.
The server keeps them alone.

The same holds for the other attributes in `keeps`, with `set_attributes`.
A PKCS#11 token keeps the usage mask: it applies the uses itself. An
attribute in `AttributeChange::set` replaces **every** value the key had
under that tag. An attribute with several values comes with all of them.

An attribute that the backend applies and **cannot change** is not in `keeps`. The server
keeps a change of it alone. Of the usage mask: a use that is taken away is refused by the server,
and one that is added, by the backend when it comes.

`StateChange::Deactivate` and a `Revoke` that is not a compromise both
take a key to Deactivated. A backend may do the same for both.

## Destroying

`destroy_key` answers `Destroyed::Now` when the key is gone, or was gone
already. A backend that erases later, as some clouds do, answers
`Destroyed::Scheduled` and declares `DestroyKind::Scheduled`. Either way,
once the call succeeds the key is gone for the contract: every other call
about it answers `KeyNotFound`. With the second, the server offers *Destroy* only if
[its operator allows it](configuration.md#a-backend-that-erases-later).

**A key that waits answers `Scheduled` each time it is destroyed**, with its date, and
never `Now`. The server repeats a destruction whose answer it lost, and what it writes in
the audit trail is the answer to the last.

The date is the last day the key may be there. Whoever runs the backend may erase it
sooner. They may also bring it back until then: the server is not told, and the object
stays *Destroyed*.

A backend that keeps a record of a destroyed key, as a KMIP server does,
hides it.

## Using a key

`crypt` takes the KMIP *Cryptographic Parameters* whole, the data, and
the IV, the additional data and the tag when there are any.

- With no IV, a backend that encrypts chooses it and gives it in the
  answer. **One that always chooses it, in some mode, says so in `makes_iv`.** It is
  then given none to encrypt with. A client that gave one is told to leave it out.
- **What it takes to encrypt, it takes to decrypt.** The request that decrypts has a tag and an
  IV more. If the limit of your backend is of its whole message, say so much less in
  `max_message_bytes`: what was encrypted under it and does not come back is lost, unless your
  backend takes it in pieces.
- The tag of a mode that has one travels apart from the ciphertext, in
  both directions.
- Parameters the backend does not have are `UnsupportedParameters`.
  Parameters that cannot be are `BadParameters`. A tag that does not
  verify, or a padding that is wrong, is `CryptoFailure`.
- Long data comes in pieces: `Step::Begin`, any number of
  `Step::Continue`, `Step::Finish`. The state between pieces lives in the
  plugin, which lets it expire by itself. A backend that does not take
  pieces answers `UnsupportedParameters`. The reference of long data is
  good for the call that gave it and until the backend is closed, and has
  at most 4 KiB.

**A private key decrypts too**, if the backend declares `Call::Crypt` for
`KeyClass::Private`: with RSA and OAEP, whole data and nothing else. It never
encrypts: the server does that itself, with the public key. The server settles
the parameters, and a plugin sees them all: *Cryptographic Algorithm* `RSA`,
*Padding Method* `OAEP`, *Hashing Algorithm*, *Mask Generator* `MGF1` and
*Mask Generator Hashing Algorithm*; and *P Source*, if it is not empty.

**Data that does not decrypt with it is one `CryptoFailure`, with one detail**,
whatever was wrong: its length, a number that is too large, the padding, the
label. Who can tell one from another reads the message without the key. Take
the same time for all, as far as your library lets you.

> [!WARNING]
> **What the server encrypts in a way your backend does not undo is lost.** The server
> encrypts with the public key by itself, so your refusal comes when it is too late. If
> your backend does not undo every pair of SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512,
> for the data and for the mask, with any *P Source*, say in `oaep` which it does undo.
> Many have one hash for both. KMIP makes the mask with SHA-1 when nobody says it.

## Key pairs and signatures

**A pair is one key of the backend, the private one.** `create_key_pair`
takes a `CreateKey` of the class `Private` and answers its reference. The
public key is in `KeyFacts::public_key`, and the server keeps it in its
catalogue. A backend may keep an object of its own for the public key, as a
PKCS#11 token does. That object is its affair: it goes when the private key
is destroyed, and neither `list_keys` nor `find_key` shows it. So one
creation leaves one thing to undo.

**The private key signs where it is.** The server never asks for its
material to use it. **The public key travels in `verify`**, as a DER
*SubjectPublicKeyInfo*, and no reference does: a public key that a client
registered is not in any backend, and the private key of a pair may be
destroyed long before its last signature is verified.

**The parameters are settled by the server.** KMIP lets a client say the
same thing in several ways, or leave it to the key. A plugin sees one:

| Parameter | `sign` | `verify` |
|---|---|---|
| *Cryptographic Algorithm* | Always: `RSA`, `EC` (never `ECDSA`), `Ed25519` | The same |
| *Digital Signature Algorithm* | Never: it is in the other three | Never |
| *Hashing Algorithm* | Always, but with an algorithm that signs the data itself: Ed25519, and ML-DSA and SLH-DSA in their pure form | The same |
| *Padding Method* | With RSA: `PKCS1 v1.5` or `PSS` | The same |
| *Mask Generator*, with PSS | Always `MGF1` | The same |
| *Mask Generator Hashing Algorithm*, with PSS | Always | If the client said it, or if the server does not verify with SHA-1. Without it, take a mask with the *Hashing Algorithm* or with SHA-1 |
| *Salt Length*, with PSS, in bytes | Always | If the client said it. Without it, take the length the signature has |

- **A parameter that would change the result, and that you do not apply, is
  `UnsupportedParameters`**: a *Context String*, for one, or *Deterministic*
  that is true. A signature without it is of something else than what was asked
  for. Pass over only what cannot change this signature: a *Padding Method* with
  a key on a curve, or a flag that is false. It holds for a MAC too: a *Tag
  Length*, or a *Context String*.
- **What is signed is the data or its digest** (`ToSign`). The backend
  hashes the data. A digest comes whole and never in pieces, and one that
  has not the length of its hash is `BadParameters`. The server looks at it
  too, and at the salt of PSS, before it calls. If *External Mu* is true, the
  digest is the 64 bytes of the *mu* of ML-DSA. A later version may add another
  kind: answer `UnsupportedParameters` to one you do not know, never a signature.
  A backend that has the hash inside and signs only data answers the same to a
  digest.
- **A signature on a curve is the DER of `r` and `s`**, as in KMIP.
  PKCS#11 gives the two one after the other: the plugin converts.
- **A wrong signature is an answer, not an error**: `Verified` with
  `valid: Some(false)`. So is one that cannot be read, or is empty. An
  error says that the backend could not look.

## MACs

`mac` and `verify_mac` name the MAC in *Cryptographic Algorithm*, such as
`HMAC-SHA256`. The key may be of another algorithm: KMIP lets a client make
an HMAC with a key that says it is of AES.

- **A CMAC and a CBC-MAC have a *Block Cipher Mode***, `CMAC` or `CBC-MAC`, and then the *Cryptographic
  Algorithm* is the cipher, that of the key. A CBC-MAC always has a *Padding Method*, `None` or
  `Zeros`. *Tag Length* asks for the first bytes alone, four or more.
- **List in `cipher_macs` those that you make**, each with its cipher, its mode and its *Key Role Type*: the
  server asks for no other. A CBC-MAC with none is algorithm 1 of ISO/IEC 9797-1, and `MAC97972` to
  `MAC97975` are its algorithms 2 to 5, in the numbers of 1999. A parameter that you do not apply
  is `UnsupportedParameters`.
- **A wrong MAC is an answer, not an error**, whatever its length.
- **Compare in constant time.** A comparison that stops at the first
  different byte tells an attacker how much of a MAC is right.
- Do not write the data, the key or the MAC in an error. `Debug` of these
  types shows their lengths.

Both, and `sign` and `verify`, take long data in pieces as `crypt` does. The
signature or the MAC to look at comes with the last piece.

## Secrets to share

`encapsulate` makes a secret for the owner of a public key, and the data that
gives it to them. `decapsulate` recovers the secret with the private key. They
are a *key encapsulation mechanism*, a KEM.

| Key | *KEM Algorithm* | The data | The secret |
|---|---|---|---|
| `RSA` | `RSASVE`: NIST SP 800-56B Rev. 2, section 7.2.1 | As many bytes as the modulus | The same |
| `EC` | `DHKEM`: RFC 9180, section 4.1 | The ephemeral point, not compressed | 32, 48 or 64 bytes with P-256, P-384 or P-521 |
| `ML-KEM-512`, `-768`, `-1024` | `MLKEM`: FIPS 203 | 768, 1088 or 1568 bytes | 32 bytes |

- **The secret is a new key of the backend**, of the class `SecretData`, and the
  server never sees it. The request describes it in `secret`, a `CreateKey`: its
  identifier, its size, its use and whether it may leave. All that holds for
  `create_key` holds for it, a repeat included. A device keeps it as one more
  object. A backend with no device keeps it as its `import_key` would.
- **The parameters are settled by the server**: *KEM Algorithm*, which is that
  of the key, and nothing else. Another one, and a secret of another size than
  the mechanism gives, are `BadParameters`. Never cut a secret.
- **The public key travels in `encapsulate`**, as in `verify`. One of ML-KEM that
  fails the checks of FIPS 203, section 7.2 (its length, a number over the
  modulus), is `BadParameters`.
- **Data that is wrong has one answer.** With `RSASVE` and `DHKEM`, data that no
  encapsulation for this key gives (its length, a point that is not on the
  curve, a number out of range) is `CryptoFailure`, and makes no key. With
  `MLKEM` only the length is: any other data gives the secret of the *implicit
  rejection* of FIPS 203, section 7.3, and no error. Do not report that it was
  one. The server tells the client the same whatever the cause.
- **Data made for another key is not an error.** It gives another secret, with
  the three.

A plugin that applies the usage mask of its keys takes *Key Agreement* or *Unwrap
Key* to decapsulate: KMIP has no bit of its own for it.

## Keys that leave and come wrapped

`wrap_key` gives a key wrapped, and `unwrap_key` keeps one that comes so. There are four
forms, and `wraps` and `unwraps` say which you have.

| Form | With what | What it gives |
|---|---|---|
| `KeyBlock` | A symmetric key of the backend, by its identifier and its reference | A key block of ASC X9.143, in ASCII. Version `D` under AES, `B` under 3DES |
| `Rsa` | A public key, which comes in the call. To unwrap, a private key of the backend | The bytes of a symmetric key, encrypted with *OAEP* |
| `Pkcs8` | A symmetric key of AES of the backend, in the same way | **A private key**: its PKCS#8 in DER, that of the material of a private key, with *AES Key Wrap with Padding* and its default IV (RFC 5649). It is what PKCS#11 gives with `CKM_AES_KEY_WRAP_KWP` |
| `AsKept` | What the backend protects its keys with, which nobody else has | The key in the form in which the backend keeps it |

- **What a key block says of its key is a `KeyBlockHeader`**: the usage, the mode of use, the
  version number, the exportability and the optional blocks, with the letters of X9.143. If your
  backend has blocks of another form, translate. Leave out the block that only fills (`PB`).
- **If you set `headers`, a new key may be asked for with one**, in `CreateKey::header` and
  `ImportKey::header`. Make the key say that and nothing else, or refuse: the server does not keep a
  key that says another thing. The facts of a key say its header from then on.
- **You may add an optional block of your own, and say that the key is less exportable**
  (`KeyBlockHeader::answers`). If a form that you keep has no place for the exportability, as that of a private
  key, answer `N`.
- **`Wrapped::header` is that of the block you made**, not that of the facts. If your backend turns
  round what the key does, so that whoever gets it does the other half, say it there. The server
  gives nothing whose header says more than the key has (`gives_no_more_than`).
- **`WrapKey::mode_of_use` is the *Mode of Use* that the key block is to say**, when it is less than that of the key: a
  key that does less now than when it was made. Write that one in the block. If your backend cannot, answer `UnsupportedParameters`,
  and never a block that says more.
- **`false` in `extractable`, or `N` in the exportability**: `NotExtractable`, with `KeyBlock`,
  with `Rsa` and with `Pkcs8`. With `AsKept` it is given.
- **With `AsKept`, what is kept says whether the key leaves**, and not `extractable`: true does not free a key
  that was made to stay. If what you keep does not say it, the key stays.
- **A wrapped key that does not open has one answer**: `CryptoFailure`, with the same words
  whatever was wrong. Do not say that the MAC was good and the rest was not, nor that it opened and is no private key.
- **A private key that comes is one whole key**: its public half is that of its private one, and the numbers of one of RSA go together. OpenSSL reads one that is not, and gives the public
  half that it claims: check it (`RSA_check_key`, `EC_KEY_check_key`). One that is not whole does not open, `CryptoFailure`, as what is no key; in the clear, `BadParameters`.
  **The server cannot see it**: it believes the public key of your facts, and gives certificates for it.
  **Measure its numbers first**: whoever sends the key chooses each of them. No number of a key of RSA is longer than its modulus, neither prime is longer than half that of the longest key that you take, nor is it one, and the two make the modulus, which is one product; and those of DSA are of the length of its own. To test
  whether a number of some thousand bytes is prime takes a minute, and no deadline stops OpenSSL. The same holds for the bytes of the key, before anything reads them. Of one that comes in the clear the server has tested the primes already: you need not do it again.
- **What the request says of the key is what the key is**, or `BadParameters`, and nothing is kept:
  its class, its `spec` if it is there, its `header` if it is there.
- **The key that wraps**: if it is not there, `BadParameters`. `KeyNotFound` is of the key that is
  wrapped, and is a promise that this one is gone. Refuse one that is weaker than the key it would
  wrap: `UnsupportedParameters`.
- `unwrap_key` is a creation: a repeat with the same identifier is `AlreadyExists`, and it answers
  the reference and the facts, as `import_key`.

**The server has decided the rest before it calls you**: that the client may, that the key that
wraps is [trusted](objects.md#which-keys-wrap), that it is *Active* and that it does nothing else.
Nothing keeps your backend from refusing more.

> [!WARNING]
> **`AsKept` takes a key out of the server**: whoever has it, and reaches the backend, uses it with
> no permission of the server. Declare it if your backend is one that keeps no keys, or if there is
> another reason for somebody to have them so.

## Keys that are derived

`derive_key` makes a key from another one, the base, and **answers a new key of the backend, and never its bytes**. All that
holds for `create_key` holds for the new one, which the request describes in `new`: its label, a repeat, its header, its facts.

- **List in `derives` the methods that you have**: the server asks for no other. The documentation of
  `DeriveMethod` has the table of what each takes: the parameters, the data, the IV, the salt. The server has settled it.
- **The new key is the first bytes of what the method gives.** If it is longer than that, `BadParameters`, and nothing is made.
- **Of a key of 3DES, the last bit of each byte is of nobody.** Set it so that the parity is odd, or leave what the method gave: it is the same key.
  The server compares none, and the checker compares the rest.
- **A mode of SP 800-108 iterates an HMAC or a CMAC.** If yours has one of them alone, say which in `derives_with`; a mode that is not there has both.
- **If the base was made to stay, so is the new key**, whatever the request says.
- **Refuse a key of 3DES with the same key of DES twice**: `BadParameters`. Whoever asks chooses the data, and only you see
  the key.
- **Add nothing to the data** of SP 800-108: neither a length nor a separator. The counter has 32 bits, and goes before it.
- The data may be the number of an account. **Do not write it**, nor in the detail of an error.
- The base is refused if it is not for deriving. The server has looked already: it does nothing else, and is *Active*.

## Keys in parts

`join_key` makes a key of others that are in the backend, its parts: their exclusive or. **It answers a new key, and never its bytes**, and all that holds for `create_key` holds for it.

- **Declare it for the keys that you join, and only if you do**, in this firmware and in this mode. It is apart from `headers`, which it needs. The server makes no part for a backend that would not join it.
- **A part is a key whose header has a *Key Version Number* from `c1` to `c9`** (`KeyBlockHeader::part`). The server makes it with `create_key`, at random as any other, and brings it with `unwrap_key` in a key block. Its `usage` is empty: it does nothing but to be joined and to
  leave in a key block, and any other call with it is refused.
- **They come in their order**, `c1` first. The server has looked that they are all there, and that their algorithm, length, *Key Usage*, *Mode of Use* and *Exportability* are the same, and those of the new key: you may leave them as they are. If they are not, `BadParameters`, and nothing is made.
- The *Key Version Number* of the new key is `00`. It has none of the optional blocks of its parts, and may have others of yours: say them in its facts.
- **Refuse two parts with the same bytes**, if you see it: `BadParameters`. They cancel each other. The server refuses them by their `fingerprint` or, with none, by their check value, so **give one of the two**: of a part that has neither the server keeps nothing.
- Refuse a key of 3DES that comes to have the same key of DES twice, if you see it.
- **The parity of a key of 3DES that was joined may be any.** Two odd bytes make an even one. Leave it or set it: it is the same key.
- What is made of parts that were made to stay stays.

## Errors

A call answers a `BackendError`: a kind and a detail. The detail goes to
the log of the server. The client never sees it. Put no secret in it.

| Kind | When | What the KMIP client receives |
|---|---|---|
| `NotSupported` | The backend does not have the call | *Operation Not Supported* |
| `MustUnderstand` | The call needs a feature the backend does not know | *Feature Not Supported* |
| `UnsupportedParameters` | Not for this algorithm, size or mode | *Unsupported Cryptographic Parameters* |
| `BadParameters` | The parameters contradict each other or the key | *Bad Cryptographic Parameters* |
| `Denied` | A rule of the backend forbids it. Also when it has one error for "not there" and "not allowed" | *Permission Denied* |
| `WrongState` | The state the key has in the backend does not allow it, or somebody stopped it there | *Wrong Key Lifecycle State* |
| `NotExtractable` | The backend never gives the material of this key | *Not Extractable* |
| `KeyNotFound` | The backend has no key for this reference. **It is a promise that the key is gone** | *Key Value Not Present* |
| `AlreadyExists` | A key already has this label: a repeat | Nothing: the server treats it as a repeat |
| `NoSpace` | No room for one more key, for a message this large, or for a call now: the backend is busy, or over a quota | *Server Limit Exceeded* |
| `Unavailable` | The backend cannot be reached, **and did nothing** | *Protection Storage Unavailable* when creating, else *General Failure* |
| `OutcomeUnknown` | Nobody knows whether the backend did it | The same as `Unavailable` |
| `CryptoFailure` | The cryptographic operation itself failed | *Cryptographic Failure* |
| `BadSettings` | The settings of the plugin are wrong. Only `open` answers it | Nothing: the server does not start |
| `Internal` | Anything else, a defect of the plugin included | *General Failure* |

**Every kind but `OutcomeUnknown` promises that nothing changed.** The
server relies on it. After `OutcomeUnknown` it keeps the operation open
and looks for the key later, by its label. After any other error it looks
for nothing.

A backend often cannot tell a request that left from one that arrived.
Then a change that was sent and not answered is `OutcomeUnknown`, never
`Unavailable`.

The error of a backend does not always say enough to choose a kind. A
PKCS#11 library may answer "general error" to a tag that does not verify.
Another KMIP server may answer *Invalid Field* to an IV of the wrong
length. The plugin chooses the kind, with the call in mind.

## Opening and settings

`open` reads the settings and opens the backend.

- Settings the plugin cannot use answer `BadSettings`. So does a backend
  that refuses what they say: a PIN that is wrong, a token that is not
  there. The server does not start, and does not try again by itself: a
  wrong PIN tried again locks a token.
- A backend that cannot be reached now answers `Unavailable`.
- An `open` that fails leaves nothing open.
- `open` receives no deadline. The server waits `plugin.timeout_seconds` for
  a plugin in a process of its own: one that waits for a network gives itself
  a shorter limit, and answers `Unavailable`.
- `open` returns the backend wrapped in `checked`.

**The server asks `health` every few seconds.** If your backend charges for each request,
or counts them, do not make one: while the calls are answered it works. Ask it when the
last call had no answer.

`Capabilities::loaded` lists the libraries of others that the plugin
loaded, each with the SHA-256 of its file. A PKCS#11 plugin lists the
library of the vendor. An operator may have written which of them they approve:
the server does not use a plugin that declares another.

## What `checked` does for every plugin

`checked` wraps a backend and enforces the rules that do not depend on the
plugin. A call that breaks one never reaches the backend.

- A call that is not declared answers `NotSupported`.
- A call with a feature the backend does not understand answers
  `MustUnderstand`.
- A request larger than its call takes (`max_message_bytes`, or less in `limits`)
  answers `NoSpace`. Its data counts, with the additional data. An IV, a tag, a
  signature, a MAC and a public key do not.
- An IV to encrypt with, in a mode of `makes_iv`, answers `UnsupportedParameters`.
- An IV that AES cannot have in CBC, CFB or OFB answers `BadParameters`,
  when the parameters name AES and the mode.
- A key to wrap or to unwrap in a form that is not in `wraps` or `unwraps`, and a new key with a
  header if the backend has not `headers`, answer `UnsupportedParameters`. A header that no key
  block can have answers `BadParameters`.
- A digest in pieces, and a signature or a MAC to verify that does not come
  with the last piece, answer `BadParameters`.

An answer that is not what its step asks for is `Internal`: the last piece
gives the end result, and any other the reference to go on. So are random bytes
that are not as many as were asked for. An answer of `crypt` with more data than the
call takes is `NoSpace`: padding makes data grow.

An encapsulation with no data, or with more than `max_message_bytes`, is
`OutcomeUnknown`: the secret was made, and any other error would deny it.

A page of `list_keys` with more keys than its limit, and a key with another label
from `find_key`, are `Unavailable`: they say nothing of what the backend has. The
server destroys what `find_key` gives, and it asks again.

## Capabilities

The server reads the capabilities once, after `open`. They must not change
while the backend is open, nor when it is closed and opened again with the
same settings, but for the libraries in `loaded`.

| Field | What it says |
|---|---|
| `understands` | The features the backend understands |
| `storage` | Where the material lives: `Resident` or `InReference` |
| `protection` | How the material is protected, as a KMIP *Protection Storage Mask* |
| `max_concurrent` | How many calls the backend takes at once |
| `max_message_bytes` | The largest request or answer of any call, counted as the bytes of its data and its additional data. **Do not add room for an IV or a tag.** The server may stop at less, here and in `max_concurrent` ([`configuration.md`](configuration.md#how-far-the-server-goes-with-it)) |
| `labels` | Whether the backend writes the `ObjectId` as the label of a key |
| `listing` | Whether it can list its keys: `No`, `Full` or `Since` |
| `limits` | The calls that take less than `max_message_bytes`, each with the most it takes. Of a mode or a key that takes less than its call, answer `NoSpace` |
| `keeps` | The KMIP attributes it keeps and applies itself |
| `destroy` | Whether a key is gone at once or later |
| `supports` | The optional calls it answers, and for which classes, algorithms and sizes |
| `loaded` | The libraries of others the plugin loaded |
| `makes_iv` | The modes in which it always chooses the IV of what it encrypts |
| `oaep` | The ways its private keys undo RSA with *OAEP*, if not all |
| `identity` | Which backend it is: [below](#which-backend-it-is) |
| `wraps`, `unwraps` | The forms in which it gives and takes a wrapped key: [above](#keys-that-leave-and-come-wrapped). `supports` has the calls |
| `curves` | The curves of its private keys besides P-256, P-384 and P-521. `supports` has their bits, and three curves have 256: the server asks for none that is not here |
| `derives`, `derives_with` | The methods with which it derives a key, and the functions of the modes of SP 800-108: [above](#keys-that-are-derived) |
| `headers` | Whether it hears what a key block says of a new key |

`supports` is a coarse filter, for the server to refuse early. It names no
mode of operation. The last word is the error `UnsupportedParameters`. A mode that
goes only whole answers it to the first piece.

### Which backend it is

**Say in `identity` which backend the keys are in**: the account and the region, the cluster,
the serial number of the token. The settings of a plugin are changed, copied and restored, and
one day they name another backend. There every key looks lost, and a *Destroy* seems done
while the key stays in the first one. If the two have labels in common, it is worse.

The server keeps the identity with its catalogue the first time it hears one. It does not start
with another until its operator accepts it
([`plugin.backend`](configuration.md#the-backend-of-a-catalogue)). A plugin process that comes
back with another identity is not used.

- One line of text, from 1 to 1024 bytes, for a person to read. It is in the log and in the
  catalogue: **no secret in it**.
- It stays the same for as long as the keys are there. So not the name of a node, a version,
  nor what changes when a device is replaced.
- Read it from the backend if you can. If the backend does not say it, take it from your
  settings: it then tells what the operator believes, and is better than nothing.
- `None` if there is no way to say it. The server then compares nothing.

## Versions and features

A version of the contract has two numbers. The minor number only adds:
calls that answer `NotSupported` until a plugin writes them, fields and
values. Most types are `#[non_exhaustive]`, so a field can be added: a
plugin makes them with `new` and sets the fields afterwards. `ToSign`,
`KeyClass`, `MaterialForm` and `StateChange` may get another value too, and a
plugin refuses one it does not know: with `NotSupported` a change of state, and
with `UnsupportedParameters` the rest.

Six enumerations do not grow without a new major number. `Direction` and `Step`
have no other case. `Storage`, `Listing`, `DestroyKind` and `Health` are what a
plugin answers, and the server has to handle each.

Something added that cannot be ignored safely has a name, a `Feature`. An
old plugin does not see a new field. If the field meant "never
extractable", it would create an extractable key. So a backend lists the
features it knows, the server names the ones a request uses, and a call
with a feature the backend does not know is refused before it reaches it.
The contract defines no feature so far. What 0.4 added can be ignored: a plugin that
does not see the parameters of a new key makes the key it always made. What 0.5 added cannot, and a
capability says who hears it, `headers`: without it no key is asked for with one.

`PluginInfo::contract` lists the versions a plugin speaks.
`Config::core` says the version that is spoken with it.

### Which goes with which

| The server | The plugin | What happens |
|---|---|---|
| 0.5 | 0.5 | All of it |
| 0.5 | 0.4, 0.3, 0.2 or 0.1, in a process of its own | It works, in that version. The plugin declares none of the new calls, so the server sends it none and offers its clients none of their operations |
| 0.4, 0.3, 0.2 or 0.1 | 0.5, in a process of its own | They do not greet each other: "this side speaks 0.4 and the other 0.5". The server does not start |
| Either | In the process of the server | Both are compiled with one version of the package |

A plugin of 0.5 declares calls a server of 0.4 has no name for, and a value
that is not known is an error. So a plugin lists one version, the one it was
compiled with.

### What 0.5 brought

Decisions [0110](decisions/0110-contract-0-5-and-keys-that-leave-wrapped.md),
[0114](decisions/0114-what-contract-0-5-lacked.md), [0115](decisions/0115-derive-key.md) and
[0117](decisions/0117-private-keys-that-leave-wrapped.md) have the reasons.

| What | Where |
|---|---|
| Keys that leave and come wrapped | `wrap_key`, `unwrap_key`, `wraps`, `unwraps` and `KeyFacts::wrappable`: [above](#keys-that-leave-and-come-wrapped) |
| What a key block says of its key | `KeyBlockHeader`, in `CreateKey`, `ImportKey` and `KeyFacts`, and `headers` |
| The check value of a key | `KeyFacts::check_value` |
| What tells a key from any other, from 16 to 64 bytes, and no attribute shows | `KeyFacts::fingerprint` |
| The MACs of a block cipher | `cipher_macs`, and what the parameters of `mac` say: [above](#macs) |
| A key made from another | `derive_key`, `derives` and `derives_with`: [above](#keys-that-are-derived) |
| A key made of its parts | `join_key`: [above](#keys-in-parts) |

**To take a plugin from 0.4 to 0.5**, compile it with the new package. No call it wrote has changed,
and what it does not write answers `NotSupported`. If its keys leave wrapped and never in the clear,
write `wrap_key` and set `wrappable` in their facts: with it, *Extractable* is true.

### What 0.4 brought

[Decision 0090](decisions/0090-contract-0-4.md) has the reasons, and what was left out.

| What | Where |
|---|---|
| How the client is going to use a new key, and the way that the backend fixed | `CreateKey::parameters`, `ImportKey::parameters` and `KeyFacts::parameters`: [above](#how-a-new-key-is-going-to-be-used) |
| What counts in `max_message_bytes`, and calls that take less | `limits`: [above](#capabilities) |
| A backend that always makes the IV; one that undoes *OAEP* in some ways | `makes_iv`, `oaep` |
| Which backend it is | `identity`: [above](#which-backend-it-is) |
| The place to go on from in `list_keys` has 16 KiB, and had 4 | `Cursor` |
| The form of the identifier of a new key; the answer to a repeat about a key that waits; what a busy backend answers | Words |

**To take a plugin from 0.3 to 0.4**, compile it with the new package. No call it wrote has
changed. [The decision](decisions/0090-contract-0-4.md#what-a-plugin-written-before-must-do) has
the list of what to look at. Then run the checker, which asks for `makes_iv` and `oaep` where
they are missing.

**To take a plugin from 0.2 to 0.3**, compile it with the new package. Nothing
it wrote has changed.

**To take a plugin from 0.1 to 0.2**, compile it with the new package. No
call it wrote has changed. What it does not write answers `NotSupported`.
`checked` is stricter with it in one thing: an answer of `crypt` with a
reference to go on after the last piece, or without one before it, is
`Internal`.

## The library of a vendor, inside the process

A plugin may load a C library of the vendor: a PKCS#11 library, for one.
The contract allows it, and cannot protect the server from it.

- If the library crashes, the server crashes.
- If a call never returns, nothing can cut it. The plugin looks at the
  deadline before the call, not during it. The place of that call among
  `max_concurrent` is lost.
- A PKCS#11 session is for one thread at a time. A plugin opens one for
  each call it takes at once, and `max_concurrent` is their number.
- A login is of the whole process, and can be lost. Logged out, a token
  hides its keys and gives no error. A plugin answers `Unavailable` then,
  never `KeyNotFound`: the server would think its keys were destroyed.

A plugin that cannot live with that runs the library in a process of its
own. The contract is the same either way.

## The contract as messages

A plugin in a process of its own speaks with the server over a local
socket, with gRPC. `plugin.process` in the configuration chooses it
([`configuration.md`](configuration.md#a-plugin-in-another-process)).
**In Rust, `kmipkit-plugin-process` makes a process of a plugin**, and does
all that is below: [`plugin-author.md`](plugin-author.md) is the guide. The
rest of this section is for a plugin in another language. **In C, or in what can
export functions as C does, none of it is needed**: you write a shared library, and
the program `kmipkit-plugin-c` makes the process of it
([`plugin-author-c.md`](plugin-author-c.md)). The messages are
in the package `kmipkit-plugin-grpc`:
[`plugin.proto`](../contract/kmipkit-plugin-grpc/proto/plugin.proto).

They say this contract and nothing more. Each call has a request and an
answer. What the messages have of their own:

- **A greeting.** Each side says the versions of the contract it speaks. If
  they have none in common, both say so there, and go no further.
- **A deadline is the time that is left**, not a time of day.
- **A field that is missing is an error**, never a zero or a `false`. So is
  a value that is not known.
- **What is secret is in a message `Secret`.** Do not print it, and erase it
  when you are done. In Rust the package does both.
- **A KMIP attribute is its TTLV**, with the version of KMIP it is written
  in. Everything else is plain fields.
- **A message has at most `max_message_bytes` and 4 MiB more.** The 4 MiB
  are for all that is not data: the reference, the texts, the attributes, a
  page of keys. The answer of a call that gives no data has the 4 MiB only.
- **An answer has at most 65536 entries in all its lists**: the keys of a
  page, their digests and their attributes.

What the server expects of the process, whatever language it is written in:

- **It opens its own socket**, in a folder that is its own (`chmod 750`),
  and the socket gives nothing to others (`chmod 660`). It does not take it
  from systemd: the kernel would say that root listens.
- **A new connection begins with `Greet`, `Close`, `Open` and
  `Capabilities`.** `Close` arrives also when nothing is open, and `Open`
  works again after it, any number of times. The capabilities are the same
  every time, but for the libraries loaded.
- **An error of the contract goes in the answer**, not in the status of
  gRPC. Any status that is not OK is a call with no answer.
- **The server stops waiting at its deadline**, and then what the plugin
  did is not known. If the call changed something, the connection is over: a
  plugin that is slow and does not look at its deadline is one that falls.
- **A reference of long data** is good for the connection it began on.
- What the plugin writes in an error goes to the log of the server, 500
  characters at most.

What it should do for its own sake: ask the kernel who connects and serve
the user of the server alone, serve one connection at a time, measure a
request before it reads it, and end the calls under way when it is told to
stop.

A plugin in Rust writes the two traits, as always, and never sees a
message. Decisions [0029](decisions/0029-the-messages-of-grpc.md),
[0030](decisions/0030-a-plugin-in-another-process.md) and
[0031](decisions/0031-a-plugin-in-another-process-its-own-side.md) have the
reasons.

## The checker

`kmipkit-plugin-check` is the checker a plugin must pass. It takes a
plugin and its configuration, calls the backend as the server would, and
writes a report of twenty-three checks: each passed, failed, was not declared by
the backend, or was not tried ([`plugin-report.md`](plugin-report.md)). A check that
needs a key takes one that your backend makes: a symmetric one or, if there is none, the
private key of a pair.
[`contract-checks.md`](contract-checks.md) takes this page promise by
promise: the check that looks at each, the broken backend that proves the
check, or why nothing can look.

```rust
use kmipkit_plugin::Config;
use kmipkit_plugin_check::check;

let report = check(&YourPlugin, &Config::new(settings));
assert!(report.passed(), "{report}");
```

Run it in a test, against a backend for tests, and through its process with
`kmipkit-server check-plugin`
([`plugin-author.md`](plugin-author.md#6-the-checker)). It creates a few dozen
keys, uses them and destroys them. It never touches a key it did not
create.

1. What is declared works, and what is not answers `NotSupported`. `open`
   answers `BadSettings` to settings that are not JSON. The capabilities are
   the same when the backend is opened again. A library that was loaded has
   the SHA-256 that is said. A request that is too large, for the backend or for
   its call, is `NoSpace`.
2. The facts of a new key are what was asked, and `describe_key` agrees. A
   digest among them is that of the key. If they say a way of use, it is the one that was
   asked.
3. A reference is good after the backend is closed and opened again.
4. With labels, a repeated creation creates no second key.
5. Destroying twice is not an error, and the key is gone: every call about
   it answers `KeyNotFound`, and `find_key` does not find it. One that waits to be
   erased says its date both times.
6. What is encrypted decrypts to the same, and impossible parameters are
   refused. The tag travels apart, and a wrong one is `CryptoFailure`, as are
   wrong additional data. With no IV the backend chooses one, gives it, and
   never the same twice. One that takes no IV says so in `makes_iv`. The most that it
   encrypts decrypts too. A key that is good for one mode alone says so in its facts, also
   when nobody asked for a mode.
7. A feature the backend does not understand is refused.
8. A call after its deadline returns at once, and neither creates nor
   destroys.
9. A change of state shows in `describe_key`, and an impossible one is
   `WrongState`. A key is used only while it is Active.
10. `list_keys`, page by page, shows everything created.
11. The backend takes `max_concurrent` calls at the same time.
12. A key pair signs, and its signatures verify and no others do. The
    checker looks at each signature with OpenSSL and the public key of the
    pair, and gives the backend right and wrong ones. A digest that has not
    the length of its hash is not signed. A private key that is
    imported comes back the same when it is exported. What OpenSSL encrypted with
    *OAEP* is decrypted, in each way that `oaep` says, or in two if it says none; or in
    the one that the facts of the key say.
13. A MAC is the right one, and no other verifies. If your backend takes no key in the clear, the checker brings one wrapped with
    RSA; and if it takes none so, it compares the MACs of two keys of the backend. The report says which.
14. A secret that is shared is the same for both parties, and is another each
    time. Data that no encapsulation gives is `CryptoFailure` and makes no key.
    The checker does the part of the other party with OpenSSL, and with the
    example of RFC 9180.
15. No error and no answer of the checks before shows the material of a
    key, the data, the tag or the MAC of a call, nor a secret of the
    settings that the author names: as it is, in hexadecimal, in base64 or
    as a list of numbers.

The last five are tried when the author says how long they may take
([`plugin-report.md`](plugin-report.md#the-endurance-part)).

16. Many uses of one key at the same time are right. Over `max_concurrent`
    a call may be refused, and afterwards all are taken again.
17. A call answers by its deadline, a short one and a far one.
18. Long data of a key is not gone on with by another, nor lost for it. Long
    data that nobody ends do not take the place of other calls for good.
19. While the backend is away calls answer `Unavailable` or
    `OutcomeUnknown`, and when it is back its keys are used again.
20. Memory, open files and threads do not grow with the calls.
21. A key that leaves wrapped comes back the same, in each form declared, and says what its
    key block says. A private one is the PKCS#8 that OpenSSL opens. One made to stay does not leave but as the backend keeps it. What does not open has
    one answer, what is not what the request says leaves nothing, and a key that is not one that wraps
    does not wrap.
22. A key that is derived is the right one, by each method declared and with each function that it has. Without a key that
    the checker knows, as in 13: the same base and data give the same key, and another base another. One that is longer than what the
    method gives, or of 3DES with one key of DES twice, is refused and leaves none. What comes of a
    key that was made to stay stays.

The checker cannot see everything. It signs with RSA of 2048 bits, on P-256
and with Ed25519, always with SHA-256, and its MAC is HMAC-SHA256. It shares
secrets with RSA of 2048 bits and on P-256. It cannot
see whether a reference survives a restart of the machine, whether a key that
must not leave is really kept in, whether a MAC is compared in constant time,
or what a plugin writes in its own log.

`kmipkit-plugin-fake` is a backend in memory that passes all the
checks, and that can be told to break each promise they look at
(`Fault`). It is also the example of every call. `kmipkit-plugin-example` is the
one of a whole plugin, in a process of its own.

## What 0.5 leaves open

These are known, and are not part of 0.5.
[Decision 0090](decisions/0090-contract-0-4.md#what-stays-out) and
[`contract-notes.md`](contract-notes.md#contract-02) have the rest, with the
reason of each. **The contract is not 1.0**: that is a promise not to break it, and a
plugin written by somebody outside the project comes first.

- **Deriving with a second secret**, which KMIP has as *Derivation Data*, and in a device: none was tried.
- **Private keys in a key block, or under RSA.** They leave in PKCS#8 and as the backend keeps them.
- **TR-34.** [Decision 0117](decisions/0117-private-keys-that-leave-wrapped.md#tr-34) says what is missing.
- **Wrapping in a device.** The software plugin does it, against the examples of the
  standards, and so does the fake backend. No device was tried.
- **Key pairs, signatures and MACs in a device.** The fake backend, the
  software plugin and SoftHSM have them
  ([`plugin-pkcs11.md`](plugin-pkcs11.md)). No HSM and no other server was
  tried with them.
- **Services that keep keys for others.** What 0.4 has for them comes from prototypes that
  were written from the documents of those services, and tried with none.
- **ML-KEM in a device.** The software plugin has it, with its key pairs, and so
  does the fake backend. No HSM was tried with it.
- **The usage mask of an HSM.** PKCS#11 has an attribute for some uses of
  KMIP and none for others. A plugin that keeps the mask refuses a use it
  cannot apply.
- **A reference that two keys answer to.** Nothing keeps the identifier of
  a key unique in PKCS#11. A plugin answers `Internal` and changes
  nothing.
- **How long to look after an outcome nobody knows.** That is the
  server's, in its journal, not the contract's.
