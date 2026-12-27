# 0086. Quantum Safe, Application Specific Information and Group Link

**Status:** Accepted · 2026-12-27

## Context

Three attributes stood between the server and mandatory cases of its profiles
([decision 0077](0077-kmip-over-https.md), point 11):

- *Quantum Safe* was kept and not looked at. It is "a flag to be set to indicate an object is
  required to be Quantum Safe for the given Protection Period and Protection Level" (KMIP 2.1,
  section 4.45; 3.0, section 4.51), and no version says what is. The case QS-M-2 asks for an
  AES-128 key with it, and expects *General Failure*, `NOT_SAFE`.
- *Application Specific Information* was not kept (TL-M-2 and TL-M-3).
- *Group Link*, of KMIP 3.0, was of the users alone (SASED-M-2 and SASED-M-3 of 3.0).

## Decision

1. **An object that asks to be *Quantum Safe* and is not by this table is refused**, *General
   Failure*, before the backend makes anything. NIST has five categories of security against a
   quantum computer, measured by what it costs to break AES and SHA-2: AES-128 is the first,
   AES-192 the third and AES-256 the fifth (FIPS 203, appendix A).

   | Algorithm | *Quantum Safe* | Why |
   |---|---|---|
   | AES of 192 and 256 bits | Yes | Categories 3 and 5 |
   | AES of 128 bits | **No** | Category 1. NIST does not withdraw it. The case QS-M-2 says that it is not, and the line is where the case has it |
   | HMAC with SHA-224 or longer, SHA-2 or SHA-3, and a key of 192 bits or more | Yes | A security strength of 192 bits or more (SP 800-57 Part 1 Rev. 5, section 5.6.1) |
   | HMAC with a shorter key, with SHA-1 or with MD5 | No | A strength under 192 bits |
   | ChaCha20 and ChaCha20-Poly1305 of 256 bits | Yes | Not of NIST. Their key is as long as that of AES-256 |
   | ML-KEM-768 and ML-KEM-1024 | Yes | Categories 3 and 5 (FIPS 203, section 8) |
   | ML-KEM-512 | **No** | Category 1, as AES-128 |
   | The secret that a key shares | As the key | It has no algorithm of its own. What finds the key finds the secret |
   | Triple DES | No | A strength of 112 bits at most |
   | RSA, DSA, Diffie-Hellman and every elliptic curve, of any length | No | Shor's algorithm breaks them. NIST IR 8547 (draft) withdraws them |
   | Any other, and an object with no *Cryptographic Algorithm* | No | The server cannot say that it is |

   The case is the only place where the standard draws a line. The list of algorithms of its
   *Quantum Safe Server* does not say which are safe: P-384 and P-521 are in it too, and
   ChaCha20 is in the table for its key, not for the list.
2. **Every way to have the attribute asks the same**: *Create*, *Create Key Pair* (either of the
   two keys), *Register*, *Import*, *Re-key*, *Re-key Key Pair*, the secret of *Encapsulate* and
   *Decapsulate*, the defaults of the server, and the operations that change an attribute. A key
   that the backend had is adopted without it, and the answer names it among what was not taken.
3. ***Protection Level* and *Protection Period* do not move the line.** The specification names
   them, and gives no measure of either. The server has one line, the strictest.
4. **An object that had it is as it was.** It is not looked at again until its attribute is
   changed or its key is replaced. A *Re-key* of an AES-128 key that has it is refused: the new
   key would have it as well.
5. ***Application Specific Information* is kept as given**, in the three versions, with many
   values. The data the server should write, when a client leaves it out, is of a namespace that
   the server supports. It supports none, as *Query Application Namespaces* says, and answers
   *Application Namespace Not Supported*. A *Locate* by a namespace without its data is *Feature
   Not Supported*.
6. ***Group Link* is an attribute of any object, in KMIP 3.0.** The group is not looked for, as
   the object of a *Link* is not: the case names one that nobody made. **It gives nobody a
   permission.** The groups of a user are those of its *Create User*, and it is still true that
   no operation changes them ([decision 0070](0070-users-made-by-kmip.md)).

## Consequences

- QS-M-2 and TL-M-2 pass in the three versions, and TL-M-3, SASED-M-2 and SASED-M-3 in 3.0.
  TL-M-3 of 2.0 and 2.1 expects the bytes of a key that the server made in TL-M-2, and the player
  does not know it: it is among the expected failures of [`conformance/`](../../conformance).
- No profile more is announced. *Quantum Safe Server* asks for operations this server does not
  have, such as *Certify*.
- A shared secret is asked for the attribute when it is made. Later it has no algorithm to say
  that it is, so true is refused when an attribute of it is changed to that, and when it is
  imported.
- A new algorithm is not *Quantum Safe* until it has its row here and in `quantum_safe`
  (`core/attributes.rs`).
