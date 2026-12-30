# Key pairs, signatures and MACs

What the server does when a client asks *Create Key Pair*, *Sign* or
*Signature Verify*, and [at the end](#macs) *MAC* or *MAC Verify*. The
reasons are in decisions
[0033](decisions/0033-key-pairs-and-signatures.md) and
[0034](decisions/0034-macs.md).

The backend makes the pair and signs, with the private key it keeps. The
key does not leave it to be used. What each plugin has is in its own page:
that of the software plugin is
[`plugin-software.md`](plugin-software.md), "What it signs with".

## Before you use it

- **For a new key, take EC on P-256 with SHA-256, or RSA of 3072 bits with
  PSS and SHA-256.** Take RSA with *PKCS1 v1.5* when the other side knows no
  other.
- **Put the *Cryptographic Parameters* on the key when you make it.** Then
  no request has to say them, and none signs in another way by mistake.
- **Let the public key live longer than the private one.** Destroy the
  private key when it signs no more, and keep the public one while there is
  a signature to verify.
- **Give the private key *Sensitive* true, or *Extractable* false,** unless
  you need to take it out. It signs all the same.

## Making a pair

*Create Key Pair* makes one key in the backend and two objects, a *Private
Key* and a *Public Key*, *Pre-Active* like any other. They are both there
or neither is, whatever is cut in between ([`journal.md`](journal.md)).

| | |
|---|---|
| **What the request must say** | The *Cryptographic Algorithm*: `RSA`, `EC`, `Ed25519` or, in KMIP 3.0, `ML-KEM-512`, `ML-KEM-768` or `ML-KEM-1024`, whose name says it all. For RSA, the *Cryptographic Length*. For EC, the curve, in the *Cryptographic Domain Parameters*, or the length of the curve. And the *Cryptographic Usage Mask* of each key |
| **What must be the same in both keys** | The algorithm, the length, the *Cryptographic Domain Parameters* and the *Cryptographic Parameters* (KMIP 2.1, section 6.1.9, table 191). But the two keys of ML-KEM [have not the same length](objects.md#the-formats-of-a-key): it may be left out, or said for each key, and not in the *Common Attributes*. Said for one key alone, they are of both. Said differently, the request is refused |
| **Where a value is taken from** | The attributes of the key itself come before the *Common Attributes*. Of an attribute that may have several values, both are taken |
| **What the server adds** | A link from each key to the other, the *Key Format Type*, the *Original Creation Date* and the *Random Number Generator*; the *Digest* of the public key, and that of the private one if the backend gives it |

| What is wrong | The answer, in every version |
|---|---|
| Something of the first row is missing | *Invalid Field* |
| Another algorithm; `ECDSA`, which is what the key does: it is made as `EC`; a curve that the server lacks, or that [`key_pairs.other_curves`](configuration.md#key_pairs-what-create-key-pair-may-ask) does not turn on; a length that is not that of the curve or of the key of ML-KEM; the *Cryptographic Domain Parameters* of a pair of ML-KEM; the two keys say different things | *Invalid Attribute Value* |
| RSA longer than `key_pairs.rsa_max_bits` | *Server Limit Exceeded* |
| ML-KEM, and the server runs with an OpenSSL older than 3.5 | *Feature Not Supported* |
| A key the backend does not make | *Unsupported Cryptographic Parameters* |
| A *Name* in the *Common Attributes*: it would be of two objects. Or a name that is taken | *Non Unique Name Attribute* |
| A link between the two keys, or an *Original Creation Date* | *Attribute Read Only* |
| A *Seed* (KMIP 3.0) or *Protection Storage Masks* | *Feature Not Supported* |
| Nobody knows whether the backend made it | *Private Protection Storage Unavailable* |

**What *Get* gives.** The public key, to its owner, as any public key. The
private key by the rules of a symmetric one: not if it is *Sensitive*, nor
if it is not *Extractable*, nor if the backend does not let it out; and its
state does not matter until it is destroyed ([`objects.md`](objects.md)).

**A pair is two objects.** Each is activated, revoked and destroyed by
itself. To destroy the public one touches nothing in the backend.

**To replace a pair** is *Re-key Key Pair*: see
[`objects.md`](objects.md#a-key-that-replaces-another).

**`ECDSA` and `EC`.** A key on a curve is of `EC`; `ECDSA` is what it does.
*Register* and the *Cryptographic Parameters* take either name, because the
key is there and says what it is: the object has `EC` as its *Cryptographic
Algorithm* ([`objects.md`](objects.md)). *Create Key Pair* has nothing but the name, and takes `EC` alone.

**The curves** are P-224, P-256, P-384 and P-521, and those of Brainpool and secp256k1 if the operator turns them on. With the *Cryptographic Length* alone it is one of the
first four; the rest are asked for by their name, in the *Cryptographic Domain Parameters* ([decision 0119](decisions/0119-more-curves-and-sha-3.md)). A public key on any of
them verifies, always.

## Which key

*Sign* takes a private key of the client that asks, *Active*, with *Sign*
in its *Cryptographic Usage Mask*. *Signature Verify* takes a public key,
with *Verify*.

| What is wrong | KMIP 2.0 | KMIP 2.1 and 3.0 |
|---|---|---|
| There is no such object, or it is not the client's | *Object Not Found* | the same |
| It is another kind of object: a public key to sign, a private one to verify | *Invalid Object Type* | the same |
| *Sign*, and it is not *Active* | *Permission Denied* | *Wrong Key Lifecycle State* |
| *Sign* from its *Protect Stop Date* on | *Permission Denied* | *Wrong Key Lifecycle State* |
| *Signature Verify*, it is not *Active*, and the client has no permission for its state | *Permission Denied* | *Wrong Key Lifecycle State* |
| *Signature Verify* before its *Process Start Date* | *Permission Denied* | *Wrong Key Lifecycle State* |
| The mask does not allow it | *Incompatible Cryptographic Usage Mask* | the same |
| Its *Usage Limits* do not allow that much (*Sign* only) | *Permission Denied* | the same |

Signing protects, as encrypting does; verifying processes, as decrypting
does. So a key that is *Deactivated* or *Compromised* never signs, and
verifies for a client with the state in its `process_with_keys`
([`crypt.md`](crypt.md#a-key-that-is-no-longer-active)). **A signature that
verifies with a compromised key proves nothing**, unless you know it was
made before: whoever has the private key can make another.

## With which parameters

The *Cryptographic Parameters* of the request, or else the first of the key.
They are not mixed. KMIP lets a signature be written by its parts, or by the
name of all of it (*Digital Signature Algorithm*), or both ways if they
agree.

| | What is needed | If it is not said |
|---|---|---|
| RSA | *Hashing Algorithm* and *Padding Method* (*PKCS1 v1.5* or *PSS*) | *Bad Cryptographic Parameters* |
| RSA with PSS | *Mask Generator*, its *Hashing Algorithm* and the *Salt Length* | **To sign:** MGF1 with the hash of the data, and a salt as long as that hash. **To verify:** the salt is found in the signature, and the hash of the mask is tried with that of the data and with SHA-1, or with that of the data alone if `signatures.verify_sha1` is `false`. A mask with any other hash has to be said: without it the signature is *Invalid* |
| EC | *Hashing Algorithm*. The *Cryptographic Algorithm* may be `EC` or `ECDSA` | *Bad Cryptographic Parameters* |
| Ed25519 | Nothing. It signs whole *Data*, in one request | A *Hashing Algorithm*, or a *Padding Method*, is *Bad Cryptographic Parameters*. *Digested Data* is *Unsupported Cryptographic Parameters* |

- **This is not the default KMIP writes for PSS**, which is a mask with
  SHA-1 and a salt of 64 bytes (KMIP 2.1, section 4.16, table 59). Here
  SHA-1 signs nothing. If the other side needs other values, say them.
- **A signature of EC is the DER of its two numbers**, as X.509 has it.
- **A parameter that cannot change the signature is passed over, and not refused**: a
  *Padding Method* with a key of EC, or a *Salt Length* with PKCS1 v1.5. The
  signature is the one the key and the other parameters ask for. The OASIS
  case TC-ECDSA-SIGN-DIGESTEDDATA-1 sends such a request, and expects an
  answer. One that would change it, such as a *Context String*, is *Unsupported
  Cryptographic Parameters*: this server applies none.

| What is wrong | The answer, in every version |
|---|---|
| A hash, a padding or a size the server or the backend does not sign with | *Unsupported Cryptographic Parameters* |
| A DSA key. The server keeps it and gives it, and that is all | *Unsupported Cryptographic Parameters* |
| **To sign** with SHA-1 or MD5, or with an RSA key of less than 2048 bits | *Unsupported Cryptographic Parameters* |
| To verify with MD5; or with SHA-1, if `signatures.verify_sha1` is `false` | *Unsupported Cryptographic Parameters* |
| The parameters contradict each other, or are of another algorithm than the key | *Bad Cryptographic Parameters* |
| **To sign** with PSS and a *Salt Length* that does not fit in the key: more than its bytes, less those of the hash, less 2 | *Bad Cryptographic Parameters* |
| To verify with PSS and a negative *Salt Length* | *Bad Cryptographic Parameters* |
| *Digested Data* whose length is not that of its hash | *Bad Cryptographic Parameters* |
| *Digested Data* with *Data*, or in several requests | *Invalid Field* |
| No *Data* and no *Digested Data*; no *Signature Data* to verify | *Invalid Message* |
| *Deterministic*, *Internal*, *External Mu*, *Context String* or *Random* (KMIP 3.0) | *Unsupported Cryptographic Parameters* |

**A signature that is not right is not an error.** The answer is *Success*,
with the *Validity Indicator* *Invalid*: also when the *Signature Data* is
not a signature at all.

## Data in several requests

As in *Encrypt* ([`crypt.md`](crypt.md#data-in-several-requests)), with the
same limits. The signature is in the answer to the last request. The
signature to verify comes in any one of the requests, and the *Validity
Indicator* is in the answer to the last.

## MACs

*MAC* and *MAC Verify* use one symmetric key, which stays in the backend.
Whoever may verify with it can also make a MAC, if its mask and the
`operations` of the client let them: **a MAC proves nothing to a third
party**, and a signature does.

**For a new key, *Create* one of `HMAC-SHA256` and 256 bits**, with *MAC
Generate* and *MAC Verify* in its mask. It says by itself which MAC it is
for, and does nothing else. A key of AES makes a MAC too, if the parameters
name one, because the test cases of KMIP do it. Do not encrypt with that
same key.

- **Which key.** The table of "Which key" holds, with a *Symmetric Key*,
  and with *MAC Generate* and *MAC Verify* in the mask. *MAC* protects, as
  *Sign*; *MAC Verify* processes, as *Signature Verify*.
- **A CMAC** (NIST SP 800-38B) is asked for with *Block Cipher Mode* `CMAC` and a key of AES or of
  3DES, whose *Cryptographic Algorithm* is the cipher and may be left out. `CBC-MAC`
  is there if [`macs.cbc_mac`](configuration.md#macs-what-makes-a-mac) turns it on, with *Padding
  Method* `None` or `Zeros`. A *Tag Length* of 8 bytes or more, or of
  [`macs.shortest_tag`](configuration.md#macs-what-makes-a-mac), gives the first ones, and
  *MAC Verify* compares that many
  ([decisions 0113](decisions/0113-macs-of-a-block-cipher.md) and
  [0114](decisions/0114-what-contract-0-5-lacked.md)).
- **A CBC-MAC is algorithm 1 of ISO 9797-1, or the one that the *Key Role Type* says**: `MAC97972`
  to `MAC97975` are its algorithms 2 to 5, and the third is the *retail MAC*. The backend says
  which it has: the software plugin has CMAC and algorithm 1.
- **A key with a [key block](objects.md#wrapped-keys) makes the MAC that its *Key Usage* says**, and no other:
  `M0` and `M1` algorithm 1, `M2` to `M5` the others, which need no *Key Role Type* then, `M6` a CMAC, and
  `M7` an HMAC.
- **Which HMAC.** The one the *Cryptographic Algorithm* of the parameters
  names, those of the request or else of the key. If they name none, the one
  the key is of.
- **Data in several requests** goes as for a signature, and the *MAC Data*
  to verify comes in any one of them.

| What is wrong | The answer, in every version |
|---|---|
| No MAC is named, or the server or the backend does not make it: HMAC with SHA-1 or MD5; a CMAC, with a backend that has none | *Bad Cryptographic Parameters* |
| The key is of another MAC than the parameters name, also one the server does not make | *Bad Cryptographic Parameters* |
| Of an HMAC, the parameters say another *Hashing Algorithm* than its own, or a *Tag Length* or a *Context String*. Of a CMAC, a *Hashing Algorithm*, a *Padding Method*, another cipher than the key's, or a *Tag Length* of less than `macs.shortest_tag` or of more than a block | *Bad Cryptographic Parameters* |
| A CBC-MAC that is not turned on, or one of ISO 9797-1 that the backend does not have; a MAC that is not the one of the key block of its key | *Bad Cryptographic Parameters* |
| ***MAC*, with a key of less than 112 bits** | *Bad Cryptographic Parameters* |
| No *Data*; no *MAC Data* to verify | *Invalid Message* |

KMIP does not have *Unsupported Cryptographic Parameters* among the errors
of these two operations, so all of it is *Bad*. **A MAC that is not right is
not an error**: *Success*, and *Invalid*. One that is cut short is not
right.

## What is left of it

Nothing of the data, its digest, the signature or the MAC, in the catalogue
or in the log. The audit trail has one line for each request, and two for a
*Sign* or a *MAC* that takes *Usage Limits*. **The line of a *Signature
Verify* or a *MAC Verify* that answered *Invalid* says `success`**: it says
how the operation went, and not what it found. A *Create Key Pair* has a line for each of its two objects,
and a *Re-key Key Pair* for those and for the two it replaces.

## What it does not do yet

- No Ed448, no DSA, no curve besides [those above](#making-a-pair), and none of the
  algorithms after quantum computers that KMIP 3.0 names.
- No MAC of ISO 9797-1 but the first, and no CMAC with the PKCS#11 plugin nor with the KMIP
  bridge. *Hash* is in [`hash.md`](hash.md), and RSA that encrypts in
  [`crypt.md`](crypt.md#with-a-key-of-rsa).
- *Signature Verify* does not answer the data recovered from a signature.
