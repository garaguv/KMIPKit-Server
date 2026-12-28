# 0082. ML-KEM

**Status:** Accepted · 2026-12-27. It completes
[0080](0080-contract-0-3-key-encapsulation.md), and takes nothing back of it.

## Context

ML-KEM is the key encapsulation that NIST standardised in FIPS 203: a way to share a
secret that a quantum computer is not known to break. KMIP 3.0 names its three
parameter sets as *Cryptographic Algorithms*, its mechanism as a *KEM Algorithm*, and a
format of its own for a private key, *Seed Private Key*. KMIP 2.0 and 2.1 have none of
it. The contract had room for it (0080), and no plugin and no key of this server did.

OpenSSL has it from 3.5 on. The Rust package `openssl` reads and writes its keys, and
has no call to encapsulate.

KMIP leaves open which format is the default, and no OASIS case tries any of this.

## Decision: the keys

1. **Only the three sets of FIPS 203, by their names in KMIP 3.0.** The draft Kyber is
   another algorithm: no name of it is taken for ML-KEM.
2. **The algorithm says everything.** *Create Key Pair* needs no length. Each half has
   its own, "of that specific key" (KMIP 3.0, section 3.1): the bits of the key as FIPS
   203 writes it. So a length is taken of a half, and refused in the *Common
   Attributes*, where it would be of both.
3. **The default format is *PKCS#8* for the private key and *X.509* for the public
   one.** The table of KMIP (3.0, section 4.29) has no row for them. These two say their
   algorithm themselves, every library has them (RFC 9935), and the contract has PKCS#8
   already. *Seed Private Key* and *Raw* are taken and given too.
4. **The seed is kept if it came**, and the key is there always. RFC 9935 allows a
   PKCS#8 with the seed, the key or both. What OpenSSL writes has both if it knows the
   seed. One that came without its seed cannot have it back: nothing computes it.
5. **What comes is checked by OpenSSL**: the hash that the private key has of its public
   one, the key against its seed if both came, and the numbers of a public key (FIPS
   203, section 7.2).

## Decision: what KMIP 2.x sees

6. **The key is there, and its algorithm is not said.** An object that vanished in one
   version would be worse: it could not be revoked or destroyed. The *Cryptographic
   Algorithm* is left out, as any value that a version cannot write.
7. **It is given in *PKCS#8* or *X.509* alone.** A *Key Block* may leave its algorithm
   out only if the key says it (KMIP 2.1, section 3.1), and its length goes with it.
   Another format is refused with the reason.
8. **A number that a version does not define is refused**, in *Create Key Pair*,
   *Re-key Key Pair*, *Register* and *Import*, for every algorithm. If not, a client of
   2.1 could make by its number what it could not read after. A *Re-key Key Pair* of 2.x
   is refused too if the pair it replaces is of ML-KEM, whatever the request says: the
   new pair would be one that its client cannot name.

## Decision: a secret that is wrong

9. **The server says nothing of the *implicit rejection***, neither to the client nor in
   the audit trail or the log. It does not know of it: OpenSSL does not tell. And if it
   did, to say it would be the attack that FIPS 203 avoids. What it means for a client is
   a warning in [`crypt.md`](../crypt.md#a-secret-to-share).
10. **Only the length of the *Data* is refused**, with the one text of 0080, point 18.

## Decision: how it is computed

11. **The software plugin calls OpenSSL itself**, in one module,
    `plugins/kmipkit-plugin-software/src/raw.rs`, with two safe functions and nothing
    else. It is the second exception to the rule of no `unsafe`
    ([`CONTRIBUTING.md`](../../CONTRIBUTING.md)), done as the first
    ([0076](0076-a-plugin-as-a-c-library.md), point 5): the lint is lowered in that
    package alone, and each block says why it is right. The module compares the lengths
    that OpenSSL says with those of FIPS 203 before it makes a buffer.
    **It goes away the day the package `openssl` has the call.**
12. **An OpenSSL older than 3.5 is not an error.** The plugin does not declare ML-KEM,
    and the server answers *Feature Not Supported* to a pair or a key of it, and says
    why. It knows such a key by its object identifier, so it never says that it is no
    key. A job of the continuous integration compiles both with OpenSSL 3.0.
13. **The KMIP bridge has it if the other server speaks KMIP 3.0 and shares secrets**.
    What names the algorithm goes in 3.0: to make or register a key, and the public key
    that is lent. The rest goes on in 2.1 or 2.0
    ([0036](0036-the-kmip-bridge.md)). It was tried with this server on both sides, and
    with no other.
14. **The PKCS#11 plugin has none yet.** The calls are of PKCS#11 3.2, and there is no
    token here to try them with.

## Decision: how it is tested

15. **With examples of NIST**, of its *ACVP-Server*
    (<https://github.com/usnistgov/ACVP-Server>, version 1.1.0.38), taken from the copy
    that liboqs 0.13.0 carries. A few of them are in
    `contract/kmipkit-plugin-check/src/ml_kem.txt`. NIST lets them be copied and changed
    if its notice stays, the change is said and NIST is named as the source: the file has
    the three. Those of the implicit rejection matter most, since nothing else would show
    a backend that rejects in another way.
16. **The fake backend has another implementation**, the package `ml-kem`. With OpenSSL
    on both sides, a mistake in how it is called would agree with itself.

| New dependency | Where | Why |
|---|---|---|
| `ml-kem` (Apache-2.0 or MIT) | `kmipkit-plugin-fake`, which is for tests | Point 16. `deny.toml` lets no other package have it, and `cargo xtask check` lets no package that runs have the fake |
| `openssl-sys`, `foreign-types` (MIT; MIT or Apache-2.0) | `kmipkit-plugin-software` | Point 11. Both were in the tree already, below `openssl` |

## Alternatives rejected

- **The package `ml-kem` in the software plugin.** It has had no audit, says its own
  documentation, and it would be a second cryptographic library beside OpenSSL.
- **To wait for the package `openssl`.** Nobody knows when it will have the call.
- **To hide the key from KMIP 2.x**, or to give it a number that 2.x does not define.
- **To compile OpenSSL into the server**, so that it always is 3.5. Whoever runs it would
  wait for a release of this server for each fault of OpenSSL.

## Consequences

- *Encapsulate* with the bridge costs the same requests with ML-KEM as without it.
- **Left out**: the *Seed* of a *Create Key Pair*, with which a client chooses the key; a
  private key in *Raw*, which KMIP does not say how to read; the *NIST Security
  Category*; the hybrids with a curve; ML-DSA and SLH-DSA.
