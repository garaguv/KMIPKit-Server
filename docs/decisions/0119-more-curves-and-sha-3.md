# 0119. More curves, Ed25519 and SHA-3

**Status:** Accepted · 2026-12-30. It extends [0033](0033-key-pairs-and-signatures.md), [0034](0034-macs.md) and
[0111](0111-certificates-that-the-server-signs.md).

## Context

The server had P-256, P-384 and P-521. Others ask for P-224, for the curves of Brainpool (RFC 5639), for secp256k1 and for Ed25519; and for SHA-3 where there is SHA-2.
KMIP has a name for all of them since its version 2.0. What NIST says of each is in SP 800-186:

| Curve | What it says |
|---|---|
| P-224, P-256, P-384, P-521 | Recommended |
| Ed25519 | Recommended, for EdDSA alone (FIPS 186-5) |
| Brainpool r1 of 256, 384 and 512 bits | Appendix H.1: "allowed to be used for interoperability reasons" |
| secp256k1 | Appendix H.2: "allowed to be used for blockchain-related applications" |

## Decision

1. **P-224 and Ed25519 are on.** They depend on what the backend has, as any other key.
2. **Those of appendix H are off, and `key_pairs.other_curves` turns each on.** It is of private keys: to make them, to register or import them, and to sign. If one is
   taken out of the list, the keys that are there stop signing.
   - **A public key on any of them is read, and verifies, always.** To verify a signature protects nothing, and to refuse it hides that it is good.
3. **A length with no curve is of one that NIST recommends.** 256 is P-256. The others are asked for by their name, and 512 says none.
4. **A backend declares its curves, in `Capabilities::curves`.** `supports` has the bits of a curve, and three have 256: without this a client would be told of a curve that the
   device lacks only after it was asked. P-256, P-384 and P-521 need no line. The check 12 tries each that is declared.
5. **Ed25519 signs the data, whole**, as FIPS 186-5, section 7.6, has it.
   - A *Hashing Algorithm* or a *Padding Method* is *Bad Cryptographic Parameters*, and *Digested Data* or data in several requests is refused. It goes through the data twice, so it cannot
     come in pieces. Ed25519ph is another algorithm, and KMIP has no word for it.
   - Its length is 256, with no *Cryptographic Domain Parameters*. KMIP names no default format: here it is PKCS#8 for the private key and X.509 for the public one, as RFC 8410
     writes them.
6. **They are for signatures.** *Encapsulate*, *Decapsulate* and the agreement of *Derive Key* are on P-256, P-384 and P-521: RFC 9180 has no mechanism for the
   others. No X25519: it was not asked for.
7. **A certificate is for a key of RSA, on P-256, P-384 or P-521, or of Ed25519**, and an authority may be of any of these. Whoever shows a certificate does not
   choose who reads it, and few read the others. A key of Ed25519 has no use but to sign (RFC 8410, section 5): what encrypts or agrees is taken out, as it is of a curve.
8. **SHA-3 is where SHA-2 is**: in signatures with RSA and ECDSA, in HMAC and in *Derive Key*, for FIPS 202 has the two for the same. Nobody gets it without asking for it.

## What follows

- The software plugin has them all. The other plugins say no curve more, so nothing changes with them.
- The console makes pairs on the curves of NIST and of Ed25519. The others are asked for with the form of *Create Key Pair*, which has every field.
