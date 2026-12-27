# Encrypting and decrypting

What the server does when a client asks *Encrypt* or *Decrypt*. The
reasons are in [decision 0026](decisions/0026-encrypt-and-decrypt.md), and
in [0028](decisions/0028-a-key-that-is-not-active.md) for a key that is not
*Active*.

The backend encrypts, with the key it keeps. The key does not leave it.
What each plugin has is in its own page: the ciphers of the software
plugin are in [`plugin-software.md`](plugin-software.md), "What it does".

## Before you use it

- **Prefer AES-GCM or ChaCha20-Poly1305.** They say when the data was
  changed. CBC, ECB and ChaCha20 do not.
- **Give no IV when you encrypt.** The server makes one at random and
  answers it. Keep it beside the data: *Decrypt* needs it. **A nonce you
  give twice with one key breaks GCM, ChaCha20 and ChaCha20-Poly1305**, and
  the server cannot tell you that you did: it keeps no IV.
- **A key makes at most 2^32 messages with a random nonce** in GCM or
  ChaCha20-Poly1305. *Usage Limits* of 4294967296 *Object*s on the key make
  the server hold it to that.
- **CBC with padding tells who may decrypt whether the padding was right**,
  because the answer is an error or not. Never let a stranger see which.
- ECB is here because the KMIP profiles ask for it. Do not choose it.

## Which key

A symmetric key of the client that asks, *Active*, with *Encrypt* or
*Decrypt* in its *Cryptographic Usage Mask*. A key that is *Deactivated* or
*Compromised* may decrypt [with a special
permission](#a-key-that-is-no-longer-active).

| What is wrong | KMIP 2.0 | KMIP 2.1 and 3.0 |
|---|---|---|
| There is no such object, or it is not the client's | *Object Not Found* | the same |
| It is a public or a private key | *Feature Not Supported* | the same |
| It is another kind of object | *Invalid Object Type* | the same |
| It is not *Active*, and the client has no permission for its state | *Permission Denied* | *Wrong Key Lifecycle State* |
| *Encrypt*, and it is not *Active* | *Permission Denied* | *Wrong Key Lifecycle State* |
| *Encrypt* from its *Protect Stop Date* on | *Permission Denied* | *Wrong Key Lifecycle State* |
| *Decrypt* before its *Process Start Date* | *Permission Denied* | *Wrong Key Lifecycle State* |
| The mask does not allow it | *Incompatible Cryptographic Usage Mask* | the same |
| Its *Usage Limits* do not allow that much, or are spent, even for no data (*Encrypt* only) | *Permission Denied* | the same |
| The backend does not have it | *Key Value Not Present* | the same |

## A key that is no longer Active

**To go on decrypting after you replace a key, do not revoke it. Leave it
*Active* and give it a *Protect Stop Date*.** From that date it does not
encrypt, and it decrypts what it had encrypted. That is what NIST calls the
recipient-usage period (SP 800-57 Part 1 Rev. 5, section 5.3.5). It needs no
permission. When nothing is left to decrypt, revoke the key and destroy it.

**In KMIP 3.0 that date deactivates the key.** The same key still decrypts
for a client that speaks 2.0 or 2.1. One that speaks 3.0 needs the permission
for *Deactivated*.

The permission is for the extraordinary case: a key was revoked, and
something it encrypted is still needed. It is given to a client, in the
configuration file, for one state or for both:

```yaml
    process_with_keys: [Deactivated, Compromised]
```

| The key is | *Encrypt* | *Decrypt* |
|---|---|---|
| *Pre-Active* | Never | Never |
| *Active* | Yes | Yes |
| *Deactivated* | Never | With `Deactivated` in `process_with_keys` |
| *Compromised* | Never | With `Compromised` in `process_with_keys` |
| *Compromised*, and it never was *Active* | Never | Never |
| Destroyed | Never | Never |

**A compromised key may be in the hands of somebody else.** Before you give
the permission for it, know what that means:

- Whoever has the key can read all it encrypted. That *Decrypt* works says
  nothing of who else has read the data.
- Whoever has the key can also make data that decrypts well, **with a tag
  that verifies**. Trust only what you know was stored, out of the reach of
  others, before the key was compromised.

So decrypt what you need, encrypt it with a new key, take the permission out
again, and destroy the old key.

- The permission is for all the keys of the client in that state, until the
  file is changed and the server started again.
- It is for *Signature Verify* and *MAC Verify* too
  ([`signatures.md`](signatures.md)).
- The client needs `Decrypt` in its `operations` too. The mask, the *Process
  Start Date* and the tag are checked as always.
- **It does not guard the key.** A client that may ask *Get* is given a key
  that is not *Sensitive* also when it is *Deactivated* or *Compromised*.
- A backend that keeps the state of its keys itself refuses all the same.
  The software plugin keeps none.
- Each of these uses is told apart in the audit trail
  ([below](#what-is-left-of-it)).

## With which parameters

The *Cryptographic Parameters* of the request, or else the first of the
key. They are not mixed.

| What is wrong | The answer, in every version |
|---|---|
| A cipher, a mode or a padding the backend lacks | *Unsupported Cryptographic Parameters* |
| Parameters that cannot be: no mode for a block cipher, an IV of another size, a tag in a mode that has none, a tag to verify that has not the *Tag Length*, or 12 to 16 bytes if none is said | *Bad Cryptographic Parameters* |
| A *Tag Length* that is not 12 to 16 | *General Failure* |
| *Decrypt* with no IV, or no tag, in a mode that needs it | *Invalid Message* |
| *Encrypt* with no IV and *Random IV* false | *Missing Initialization Vector* |
| No *Data*, when it comes in one request | *Invalid Message* |
| *Data* that is the output of another item | *Feature Not Supported* |
| The data does not decrypt: its tag, its padding or its length | *Cryptographic Failure*, always with the same text |
| More data than the backend takes at once | *Server Limit Exceeded* |

## Data in several requests

1. The first has *Init Indicator* true, and the parameters, the IV, the
   additional data and, to decrypt, the tag. The answer has a *Correlation
   Value*.
2. The next have the *Correlation Value* and more data.
3. The last has *Final Indicator* true too, and may have no data. To
   encrypt, its answer has the tag.

An answer has the *Data* that is ready, which may be none. **To decrypt
with a tag, no answer has any until the last**, which has it all if the
tag verifies. If it does not, the client gets *Cryptographic Failure* and
nothing of the data.

| What is wrong | The answer |
|---|---|
| The *Correlation Value* is not one of this client, this key and this operation, or it ended, or it waited too long | *Invalid Correlation Value*, which does not say which |
| Other parameters than the first, or an IV, additional data or a tag again | *Invalid Field* |
| More data than `streams.max_bytes`, or more at a time than `streams.max_per_client` | *Server Limit Exceeded* |

The key is looked at again in each request: one that is revoked half way is
used for no more of the data, unless the client has the permission to decrypt
with it. A request that fails ends the data, unless it is refused for its key
or its *Correlation Value*. A piece that asks for more than the *Usage Limits*
of the key have left is refused for its key: a smaller one may follow. Data
counts among those of its client from its first request to its last, also
while the backend has a piece of it. A restart of the server ends all of it. The
limits are settings ([`configuration.md`](configuration.md), `streams`).

## What is left of it

Nothing of the data, the IV or the tag, in the catalogue or in the log.
The audit trail has one line for each request: who, which operation, which
key, and how it went. An *Encrypt* that takes *Usage Limits* has two. If
the line cannot be written, the client gets *General Failure* and no data.

A *Decrypt* that needed the special permission has the state of the key at
the end of its outcome: `success (Deactivated key)`,
`failed: CryptographicFailure (Compromised key)`. To find them all, in the
schema of the catalogue:

```sql
SELECT at, client, operation, object_id, outcome FROM audit
WHERE outcome LIKE '% key)' ORDER BY seq;
```

The buffers of the data are erased from memory when the answer has been
sent, and those of data that nobody ended when it is forgotten. The
buffers of TLS are OpenSSL's, and with a plugin in another process those of
gRPC and of its socket are not erased.

## What it does not do yet

- No public or private key: no RSA. They sign and verify
  ([`signatures.md`](signatures.md)).
- In KMIP 3.0, a key whose *Usage Limits* are reached is still *Active*.
- Data in several requests is known to the process that began it alone.
