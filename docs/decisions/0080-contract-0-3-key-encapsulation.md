# 0080. Contract 0.3: key encapsulation

**Status:** Accepted · 2026-12-27. It follows the rules of
[decision 0009](0009-contract-0-1-is-closed.md).

## Context

KMIP 3.0 adds *Encapsulate* and *Decapsulate* (sections 6.1.22 and 6.1.15): two
parties agree on a secret with the key pair of one of them. *Encapsulate*, with the
public key, makes a secret and the data to send. *Decapsulate*, with the private key
and that data, gives the same secret. Both answer the *Unique Identifier* of a new
*Secret Data* that the server keeps, and never the secret. KMIP 2.0 and 2.1 do not
have them.

The standard names three mechanisms (*KEM Algorithm*, table 572):

| | Key | Where it is defined | The secret |
|---|---|---|---|
| `RSASVE` | RSA | NIST SP 800-56B Rev. 2, section 7.2.1 | As many bytes as the modulus |
| `DHKEM` | On a curve | RFC 9180, section 4.1 | 32, 48 or 64 bytes, by the curve |
| `MLKEM` | ML-KEM | FIPS 203 | 32 bytes |

No call of contract 0.2 can do it: a secret made with `crypt` or `sign` would pass
through the server. Contract 1.0 is frozen soon, and a call is harder to add then.

The measure of what a device does is PKCS#11 3.2. `C_EncapsulateKey` takes a public
key, a mechanism and a template, and gives the data and the handle of a new key.
`C_DecapsulateKey` takes a private key, the data and a template, and gives a handle.

## Decision: the contract

1. **Two calls are added**, `encapsulate` and `decapsulate`. Each is optional and has
   its own `Call`: a token may do one and not the other.
2. **The secret is a new key of the backend, and the server never sees it.** The
   request brings a `CreateKey` for it, with its identifier, class, size, use and
   whether it may leave. The answer is the `Created` of any other key. So it has a
   reference and a label, and `find_key`, `destroy_key` and the journal are those of
   a key that was created. This is what PKCS#11 3.2 does.
3. **A backend that has the secret in its hands keeps it itself**, as its own
   `import_key` would. The contract has no answer with the secret in the clear: it
   would be a second way for the server to do the same, and a worse one.
4. **`encapsulate` takes the public key by value**, as `verify` does and for the same
   reasons ([0032](0032-contract-0-2.md), point 3): it is of the peer, who is
   somebody else, and it is in the catalogue and in no backend.
5. **The mechanism is that of the key**, one for each kind. The server settles the
   parameters, as those of a signature: *KEM Algorithm* is always there, and nothing
   else. A backend declares the calls by class and algorithm of the private key, as
   those of a signature, and needs no other field.
6. **What a client may not choose is not in the contract**: see point 12.
7. **What is wrong with the data is an error, when it can be known.** Data that is
   not of the length of the mechanism is `BadParameters`. Data that is not a point,
   or is out of range, is `CryptoFailure`. Data made for another key gives another
   secret, and no error: that is how these mechanisms work.
8. **An answer without its data is `OutcomeUnknown`** in `checked`, and not
   `Internal`: the secret is made by then, and `Internal` promises that nothing
   changed. The journal finds it and destroys it.
9. **The minor number goes up, and the server speaks the three.** 0.3 only adds. A
   plugin process of 0.2 or 0.1 and a C library built with the header of 0.2 go on
   as they were, and do not offer the two.
10. **They change something**, in the table of the process of a plugin: it is not
    told to stop in the middle of one.

## Decision: the server

11. **KMIP 3.0 only.** *Encapsulate* takes a public key of the catalogue, and
    *Decapsulate* a private one. The state is the rule of
    [0028](0028-a-key-that-is-not-active.md), which is that of NIST SP 800-57:
    encapsulating protects, and only an Active key does it; decapsulating processes
    what was protected.
12. **Refused**, because then a client could know or choose the secret: *Random*,
    *Input Key Material* and *Deterministic*. They are for the test of an algorithm.
13. **The *Cryptographic Usage Mask* of the key has *Key Agreement***, in both
    halves. KMIP has no bit for encapsulation. Its table says that no operation of a
    server uses *Key Agreement*, and it was written before these two. *Encrypt* and
    *Wrap Key* are of other operations, and a key with them is not a key for this
    (NIST SP 800-57 Part 1 Rev. 5, section 5.2). The client of KMIPKit asks for the
    same bit.
14. **The new object** is a *Secret Data* of type *Seed* and format *Raw*, with the
    attributes of the request. Without a *Cryptographic Usage Mask* it has *Derive
    Key*, the one use a shared secret has: a server gives a default (3.0, table 49).
15. **Both objects have their line in the audit trail**, and that of the key is
    written with the new object: a client is never told "failed" of a secret that is
    there and whose data it lost.

## Which backend does what

| Plugin | | Why |
|---|---|---|
| Software | `RSASVE` and `DHKEM` | OpenSSL 3.5 has the three, and the Rust package `openssl` has a call for none. The first two are made of what it does have: RSA with no padding, ECDH and HKDF. ML-KEM is not, and this repository has no `unsafe` code to reach it |
| KMIP bridge | What the other server has | With KMIP 3.0 |
| PKCS#11 | None | The binding has the calls of 3.2. No token here has them, so nothing would say whether they work |

**ML-KEM is in the contract and in no plugin.** A key pair of ML-KEM is refused by the
server before it reaches the plugin. The pair, its formats and its digest are a piece
of their own.

## Alternatives rejected

- **The secret in the answer, for the server to import.** See point 3.
- **`encapsulate` by reference.** The bridge and a token would have to keep the public
  keys of others.
- **A symmetric key as the new object.** PKCS#11 can do it. KMIP says *Secret Data*.
  `CreateKey` has the class, so the contract does not change if KMIP does.
- **A setting for the usage mask.** Nobody asked for another bit.

## Consequences

- A plugin written for 0.2 compiles with 0.3 and changes nothing.
- The secret of `RSASVE` is not a key: it is as long as the modulus, and a key is
  derived from it (SP 800-56B, section 5.5).
