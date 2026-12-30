# Encrypting, decrypting and sharing a secret

What the server does when a client asks *Encrypt* or *Decrypt*, and at the end
[*Encapsulate* or *Decapsulate*](#a-secret-to-share), and the keys that
[*Derive Key*](#a-key-made-of-another) makes. The
reasons are in [decision 0026](decisions/0026-encrypt-and-decrypt.md), and
in [0028](decisions/0028-a-key-that-is-not-active.md) for a key that is not
*Active*. With a key of RSA, see [below](#with-a-key-of-rsa).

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

A symmetric key of the client that asks, or of a pair the public key to encrypt
and the private one to decrypt. It is *Active*, with *Encrypt* or
*Decrypt* in its *Cryptographic Usage Mask*. A key that is *Deactivated* or
*Compromised* may decrypt [with a special
permission](#a-key-that-is-no-longer-active).

| What is wrong | KMIP 2.0 | KMIP 2.1 and 3.0 |
|---|---|---|
| There is no such object, or it is not the client's | *Object Not Found* | the same |
| It is another kind of object, or the wrong half of a pair | *Invalid Object Type* | the same |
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
| *Encrypt* with an IV, and a backend that always chooses the IV of that mode | *Unsupported Cryptographic Parameters*. Ask without it: the answer has the one it chose |
| No *Data*, when it comes in one request | *Invalid Message* |
| *Data* that is the output of another item | *Feature Not Supported* |
| The data does not decrypt: its tag, its padding or its length | *Cryptographic Failure*, always with the same text |
| More data than the backend takes at once | *Server Limit Exceeded* |

## With a key of RSA

> [!WARNING]
> **A backend may decrypt with fewer hashes than the server encrypts with**, because
> the server encrypts and the backend decrypts: SoftHSM has SHA-1 alone. What is
> encrypted with a hash the backend does not have cannot be read by anybody through
> this server. The server refuses it if the plugin says what its backend has, and some
> plugins cannot know: [PKCS#11](plugin-pkcs11.md#settings) and [the KMIP
> bridge](plugin-kmip.md#settings) have a setting, `oaep_hashes`. Before you encrypt what
> matters, encrypt something and decrypt it, with the same *Cryptographic Parameters*.

The public key encrypts and the private one decrypts, with *OAEP*. **It is for a
key or another short secret**, and not for data: a key of 2048 bits with SHA-256
takes 190 bytes.

- **For a new pair, take 3072 bits, and SHA-256 for the hash and for the mask.**
  Put the *Cryptographic Parameters* on both keys when you make them, and *Encrypt*
  and *Decrypt* in their masks. Do not sign with the same pair.
- **Say the hash of the mask.** If nothing says it, it is SHA-1, whatever the
  other hash is: that is the default of KMIP. Many libraries take the hash of the
  data instead, and one does not decrypt what the other encrypted.
- **What decrypts proves nothing of who encrypted it**: anybody may have the
  public key.
- The server encrypts, with OpenSSL, because the public key is no secret. The
  backend decrypts. *Usage Limits* are of the public key.

| What the parameters say | If it is not said |
|---|---|
| *Padding Method*: `OAEP` | *Bad Cryptographic Parameters* |
| *Hashing Algorithm*: SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 | *Bad Cryptographic Parameters* in 2.0 and 2.1. SHA-1 in 3.0 |
| *Mask Generator*: MGF1 | MGF1 |
| *Mask Generator Hashing Algorithm*: one of the same | SHA-1 |
| *P Source*, the label | Empty |

| What is wrong | The answer, in every version |
|---|---|
| Another padding, *PKCS1 v1.5* too; another hash; a key of EC; to encrypt, an RSA key of less than 2048 bits | *Unsupported Cryptographic Parameters* |
| To encrypt with the public key of a pair in a way that its private key does not undo: the backend has not that hash, that mask or a label. The text says which it has | *Unsupported Cryptographic Parameters* |
| More data than fits: the bytes of the key, less two hashes, less 2 | *Bad Cryptographic Parameters* |
| An IV, additional data or a tag; parameters of another algorithm | *Bad Cryptographic Parameters* |
| Data in several requests | *Feature Not Supported* |
| The data does not decrypt | *Cryptographic Failure*, always with the same text, here and in the log |

## A key that is for one way of use

Some backends fix the mode, the padding or the hash of a key when they make it, and use it in
no other way. **Give the *Cryptographic Parameters* when you create the key**: it is made for
them, or refused with *Unsupported Cryptographic Parameters*. If you give none, it is made for
what the operator wrote in the settings of the plugin, or refused if nothing is written: the
page of the plugin says how.

- **To know which way a key has**, ask *Get Attributes* for the vendor attribute *Fixed
  Cryptographic Parameters*, of the *Vendor Identification* `y`. Its value is a structure with
  the *Cryptographic Parameters*, one after the other if there are several. Both keys of a pair
  have it. A key that has none is used in any way its backend has.
- Any other way is *Unsupported Cryptographic Parameters*, before anything is encrypted, and it
  is the same for signatures, MACs and shared secrets.
- **It is not in the attribute *Cryptographic Parameters***, which KMIP leaves to the client. If
  you did not set it, say the parameters in each request.

No plugin of this repository has such a backend: with them, no key has the attribute.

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

## A secret to share

*Encapsulate* and *Decapsulate* are of KMIP 3.0 alone, and are offered if the
backend has them: the [software plugin](plugin-software.md) does, and the [KMIP
bridge](plugin-kmip.md) if the other server does. The reasons are in the decisions
[0080](decisions/0080-contract-0-3-key-encapsulation.md) and, for ML-KEM,
[0082](decisions/0082-ml-kem.md).

> [!WARNING]
> **To encapsulate proves nothing of who can decapsulate.** A backend may have one of
> the two operations and not the other, or with fewer keys, and this server looks at the
> public key alone. If nobody can decapsulate, the *Data* gives the secret to nobody,
> and what is encrypted with it is lost with the object that holds it here. Before you
> depend on a pair, encapsulate with its public key, decapsulate with its private one,
> and see that both secrets are the same.

Whoever has a public key asks *Encapsulate* with it, and gets a new secret and some
*Data*. The *Data* goes to the owner of the key by any way: it is not secret. The
owner asks *Decapsulate* with the private key and the *Data*, and has the same
secret. Each one's secret is a new object in its server, and **neither answer has
the secret in it**.

| Key | *KEM Algorithm* | The *Data* | The secret |
|---|---|---|---|
| RSA, of 2048 bits or more | `RSASVE` (NIST SP 800-56B Rev. 2, section 7.2.1) | As many bytes as the modulus | As many bytes as the modulus |
| EC on P-256, P-384 or P-521 | `DHKEM` (RFC 9180, section 4.1) | 65, 97 or 133 bytes | 256, 384 or 512 bits |
| ML-KEM-512, ML-KEM-768 or ML-KEM-1024 | `MLKEM` (FIPS 203) | 768, 1088 or 1568 bytes | 256 bits |

> [!WARNING]
> **With ML-KEM a wrong secret looks like a good one.** *Data* of the right length
> always gives a secret, and *Decapsulate* always answers *Success*: also if the
> *Data* was damaged on its way, was made for another key, or was never encapsulated
> by anybody. FIPS 203 asks for it (section 7.3, the *implicit rejection*), because an
> error would help whoever attacks the key. Neither the answer, nor the audit trail,
> nor the log says that it happened. The same *Data* gives the same wrong secret each
> time, so asking twice shows nothing.
>
> So **prove that both have the same secret before you depend on it.** Send a first
> message under a key derived from it, with AES-GCM or with a MAC: if the other party
> cannot verify it, the secrets are not the same. Do not encrypt with it in a mode that
> has no tag, such as CBC: what comes out is rubbish and no error says so. And do not
> keep anything under it until that first message was verified.

**About ML-KEM:**

- **It is the standard of NIST, FIPS 203, and no draft.** What is called Kyber is
  another algorithm with keys of the same lengths, and does not agree with this one.
- **NIST recommends ML-KEM-768** if nothing asks for another (FIPS 203, section 8).
- **It needs OpenSSL 3.5 or later** where the server runs, and where the software
  plugin does. With an older one, *Create Key Pair* and *Register* answer *Feature
  Not Supported* and say why, and the software plugin does not declare it. The image of
  the server has it.
- **Its keys have a name in KMIP 3.0 alone.** What 2.0 and 2.1 see of them, and the
  formats, are in [`objects.md`](objects.md#the-formats-of-a-key). How to make a pair
  is in [`signatures.md`](signatures.md#making-a-pair).

**Before you use it:**

- **The secret is not a key yet.** [Derive one from it](#a-key-made-of-another), with *HKDF*, more so with
  `RSASVE`, whose secret is as long as the modulus.
- **Nothing says who encapsulated.** Anybody with the public key can. If it matters,
  the other party has to prove who it is in another way.
- **A secret that comes back is not a proof that both have the same.** *Data* that
  was made for another key gives another secret, and no error.

**The key** is of the client that asks: to encapsulate, a *Public Key* that is
*Active*. To decapsulate, a *Private Key* that is *Active*, or is not and the client
has [the special permission](#a-key-that-is-no-longer-active). Its *Cryptographic
Usage Mask* has *Key Agreement*, or *Wrap Key* to encapsulate and *Unwrap Key* to
decapsulate. KMIP has no use of its own for this, and *Encrypt* or *Decrypt* alone is
not enough. Its *Usage Limits* are taken by *Encapsulate* alone, by the bytes of the
secret if they count bytes.

**The new object** is a *Secret Data* of the type *Seed*, and the *ID Placeholder* of
the batch is that object. It has the *Attributes* of the request. Its *Cryptographic
Usage Mask* is *Derive Key* if the request gives none. It is *Active* if its
*Activation Date* has come, and *Pre-Active* if not.

| What is wrong | The answer |
|---|---|
| The key is of another type | *Invalid Object Type* |
| Its state, its dates, its mask or its limits do not allow it | [As to encrypt](#which-key) |
| The key shares no secret here: DSA, another curve, RSA of less than 2048 bits, or a kind of key that the backend shares none with | *Unsupported Cryptographic Parameters* |
| The *KEM Algorithm*, of the request or of the key, is not that of the key | *Bad Cryptographic Parameters* |
| Any other parameter, among them *Random*, *Input Key Material* and *Deterministic*, with which a client could know or choose the secret | *Unsupported Cryptographic Parameters* |
| A *Cryptographic Length* that is not that of the secret. It is never cut, nor made longer | *Invalid Attribute Value* |
| A *Cryptographic Algorithm* for the secret: a *Secret Data* has none | *Invalid Attribute* |
| The *Data* cannot be of this key, whatever is wrong with it. With ML-KEM only its length can be wrong | *Cryptographic Failure*, always with the same text |

The audit trail has the line of the key and those of the new object. If either
cannot be written there is no secret. An operation that is cut half way is undone
([`journal.md`](journal.md)).

## A key made of another

*Derive Key* makes a *Symmetric Key* or a *Secret Data* from a key or a secret that the server has. **The answer is the
identifier of a new object, and never its bytes.** It is offered in the three versions if the backend has it: the
[software plugin](plugin-software.md) does. The reasons are in decision
[0115](decisions/0115-derive-key.md).

```text
Derive Key
  Object Type             Symmetric Key
  Unique Identifier       (the base)
  Derivation Method       HKDF
  Derivation Parameters
    Cryptographic Parameters   Hashing Algorithm SHA-256
    Derivation Data            "orders, 2027"
    Salt                       (some random bytes)
  Attributes
    Cryptographic Algorithm    AES
    Cryptographic Length       256
    Cryptographic Usage Mask   Encrypt, Decrypt
```

| *Derivation Method* | The base | *Cryptographic Parameters* | *Derivation Data* | Besides |
|---|---|---|---|---|
| *HKDF* | A key or a secret | *Hashing Algorithm*. If not, SHA-256 | The info. It may be left out | *Salt*, if you have one |
| *NIST800-108-C*, *-F*, *-DPI* | The same | *Hashing Algorithm*, for an HMAC; or *Block Cipher Mode* `CMAC`, with a key of AES. If not, what the key is of | All the fixed input: *Label*, a zero, *Context* and, if you use it, the length. **Nothing is added** | With *-F*, the *Initialization Vector* may be there |
| *HMAC* | The same | *Hashing Algorithm*. A key of HMAC has its own, and they are passed over | What the HMAC is of | |
| *HASH* | The same | *Hashing Algorithm*: not SHA-256, which the *Digest* of the base tells | None | |
| *ENCRYPT* | A key of AES or of 3DES | *Block Cipher Mode* `ECB` or `CBC` | Whole blocks | With `CBC`, the *Initialization Vector* |
| *PBKDF2* | A *Secret Data* of the type *Password* | *Hashing Algorithm* | None | *Salt*, of 16 bytes or more, and *Iteration Count*, from 1000 to 1000000 |
| *Asymmetric Key* | **Two**: a private and a public key on one curve | None | None | It gives a *Secret Data* of 256, 384 or 528 bits: all that ECDH gives |
| *DUKPT Initial Key*, `0x80000001` | A base with the `KeyUsage` `B0` | None | The *Key Serial Number*, of 10 bytes and with its counter at zero; with AES, the *Initial Key ID*, of 8 | [An extension](extensions.md#values-of-derivation-method), as those below |
| *EMV Card Key A* and *B*, `0x80000002` and `3`, which are the same with an account of 16 digits or fewer; *C*, of AES, `4` | The key of an issuer, `E0` to `E6` | None | The digits of the account and the two of its sequence number, two in a byte, and an `F` at the end if they are odd | |
| *EMV Session Key*, `0x80000005` | The key of a card, `E0` to `E6` | None | The diversification value, of a block | |

- **If in doubt, *HKDF*** with a different *Derivation Data* for each thing that a key is for.
- **To agree on a key with somebody**: *Asymmetric Key* with your private key and their public one, both with *Derive Key* in
  their mask, and then *HKDF* of the *Secret Data* that it gives. What two keys agree on is not a key.
- **The base derives and does nothing else.** Its *Cryptographic Usage Mask* has *Derive Key*, and besides it no more than *Key
  Agreement*. It is *Active*. Its *Usage Limits* are taken: one each time, or the bytes of the new key.
- **The new key has no more than its base.** If the base is not *Extractable*, or is *Sensitive*, so is what comes of it. If it has a
  [key block](objects.md#wrapped-keys), the new key says its `KeyUsage`.
- **A key that wraps is not derived**, and neither is one for payments but by its own methods.
- **A base derives for one thing, the first that you ask for**: the type, the algorithm, the mask, the key block, and whether what comes of it leaves and is *Sensitive*. For another it is *Permission Denied*, with any data and by any
  method, because they have bytes in common. **To have keys of several kinds from one base use *HKDF*, with other *Derivation Data* for each, or *PBKDF2* with another *Salt***: *encrypt* and *authenticate*, for one.
- **What is derived derives nothing**: derive each key from the first base. What two keys agree on is the exception, and does nothing else.
- **A base with a [key block](objects.md#wrapped-keys)**: `B0` and `E0` to `E6` derive by the methods of payments; `B3`, which X9.143 has for keys that derive and nothing else, and those that begin with
  `K` and have the mode `X`, by the others.
- The new object has a link to its base. **To find all that was derived from a base, *Locate* by the *Derivation Base Object*
  link** (in KMIP 3.0, *Derivation Object Link*). The base has a link to the first 100 alone, and derives as many as it is asked for.

> [!WARNING]
> **The same base and the same data give the same key, always.** To destroy a key that was derived does not take it from who may
> derive it again: what has to be destroyed is the base. And a new key needs new data.

| What is wrong | The answer |
|---|---|
| The base is not there, or is of another client | *Object Not Found* |
| Its state or its dates do not allow it | *Wrong Key Lifecycle State* |
| Its mask has not *Derive Key*, or has more | *Incompatible Cryptographic Usage Mask* |
| Its *Usage Limits* have not that much left; *HASH* with the hash of its *Digest*; or a `KeyUsage` that this method does not make, or of another base | *Permission Denied* |
| It is not of the type that the method takes: *PBKDF2* of what is no password | *Invalid Object Type* |
| The new key is longer than what the method gives, has less than 112 bits or more than 8192, wraps, or has more than its base | *Invalid Field* |
| The data is missing, is not of the method or is not what it has to be: a block of zeros, two blocks alike in ECB, a serial number that counts | *Invalid Field* |
| A parameter is missing or is not of the method | *Bad Cryptographic Parameters* |
| The server or the backend has not that method, or that hash | *Unsupported Cryptographic Parameters* |

The audit trail has a line of each base and those of the new object. **The data is in none**, nor in the log.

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

- RSA with *PKCS1 v1.5*, which is refused on purpose
  ([decision 0079](decisions/0079-hash-random-and-rsa-that-encrypts.md)), and
  *Encapsulate* and *Decapsulate* of KMIP 3.0.
- In KMIP 3.0, a key whose *Usage Limits* are reached is still *Active*.
- Data in several requests is known to the process that began it alone.
