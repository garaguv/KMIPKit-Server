# 0112. Certificate requests and PGP keys as objects

**Status:** Accepted · 2026-12-30

## Context

KMIP has nine types of object for keys, certificates and secrets, and the server kept six. Of the others, a *Split Key* waits for the operations that make and join it, which [0121](0121-a-key-in-parts.md) brought later. The
two of this decision have the same form in KMIP 2.0, 2.1 and 3.0, and need no operation of their own: they are registered, imported, given, found and destroyed.

## Decision

### *Certificate Request*

1. **The catalogue keeps it whole, as a certificate**: it is made to be handed out, and has nothing secret.
2. **PKCS#10 alone, in DER or in PEM, and nothing with it.** It is read before it is kept. A DER with something after it, or a PEM with a second block, is *Invalid Field*: the catalogue
   keeps this object in the clear, and people send a request and its private key in one file. **CRMF is *Feature Not Supported***: it may have the private key inside (RFC 4211,
   section 6.4), and nothing here would see it.
   - Its signature is not verified when it is registered. *Certify* verifies it.
3. **It says who it is of in KMIP 3.0, and not in 2.0 nor 2.1.** The *Certificate Attributes* of the subject and the *X.509 Certificate Subject* are of a certificate request only
   in 3.0 (section 4.6). Its *Key Format Type* is `PKCS#10` and its algorithm and length are those of its key, in the three.
   - The alternative names it asks for are not among its attributes.
4. **It is certified by its *Unique Identifier***, as *Certify* says in the three versions, and *Re-certify* takes one in *Certificate Request Unique Identifier*. The certificate has a *Certificate
   Request Link*, which only KMIP 3.0 has, and the *Certify Counter* of the request goes up. If the request has a *Public Key Link*, and that is its key, the public key is linked too.

### *PGP Key*

5. **The text is kept as it came, and nothing is said of what is in it.** The specification asks to treat it as "an opaque blob". Its algorithm and its length are attributes only if
   its *Key Block* says them. Its *Key Format Type* is `Raw`, and no other is taken.
6. **What is not seen to be public is a secret.** The same object is for a public key and for a private one, whatever the text calls itself. If it is one block in ASCII armor, and
   its packets are those of a public key and no other, the catalogue keeps it. Anything else goes to the backend.
   - **The backend is given it as an opaque object**, the class of the contract for bytes that it does not read, so the contract does not change. A backend that takes no opaque
     object takes no private PGP key, and the client is told so.
7. **For who asks, every PGP key is one that may be secret.** The web console gives none unless `console.kmip_secret_material` says so, nor its *Digest*.
8. **No operation uses it.** *Sign* or *Encrypt* with one is *Invalid Object Type*. Whoever knows PGP takes it apart and registers its keys, as the specification advises.

## Alternatives rejected

- **Every PGP key in the backend.** A device that keeps keys alone, as most do, would not keep a public one, which has nothing to protect.
- **To believe the text**, `PUBLIC KEY BLOCK` or `PRIVATE KEY BLOCK`. One word wrong in a program, and a private key is in the clear in PostgreSQL.

## What the test cases of OASIS ask

No mandatory case has either. TC-PGP-1, of the three versions, registers the two halves of a PGP key, links them, and reads and destroys them.

## Consequences

- *Query* names eight types of object; nine since [0121](0121-a-key-in-parts.md), with a backend that joins keys.
- A catalogue with one of them is not read by a program of before, which answers that it does not have the form of the object. The schema does not change.
