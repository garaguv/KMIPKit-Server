# 0079. Hash, random bytes, and RSA that encrypts

**Status:** Accepted · 2026-12-27

## Context

Three profiles ask for what the server did not have (KMIP Profiles 2.0, 2.1 and
3.0):

- *RNG Cryptographic Server*: *RNG Retrieve* and *RNG Seed*. Case CS-RNG-M-1.
- *Advanced Cryptographic Server*: those two, *Hash*, and *Encrypt* and
  *Decrypt* with RSA and OAEP. Cases CS-AC-M-7 and CS-AC-M-OAEP-1 to 10. In 3.0,
  *Encapsulate* and *Decapsulate* too, which no case tries.
- *Asymmetric Key Lifecycle Server*: nothing. Its cases passed already.

## Decision

1. ***Hash* is done in the core, with OpenSSL.** It has no key, so no backend is
   asked. It has SHA-2 and SHA-3 always, SHA-1 unless `hash.sha1` is `false`,
   and MD5 only if `hash.md5` is `true`. NIST SP 800-131A Rev. 2, section 9,
   accepts SHA-1 for what is not a signature, and has no MD5.
2. **Another hash is *Feature Not Supported***, because *Unsupported
   Cryptographic Parameters* is not among the errors of *Hash* (KMIP 2.0, table
   219; 2.1, table 237; 3.0, table 343). No *Hashing Algorithm* is *Invalid
   Field*. The other parameters say nothing of a hash and are passed over.
3. **A hash in pieces is held to the limits of `streams`**, and counts with the
   other long data of its client. The cases TC-STREAM-HASH repeat the parameters
   in every request: another *Hashing Algorithm* than the first is *Invalid
   Field*, and does not end the data.
4. ***RNG Retrieve* gives the bytes of the backend, if it declares any**, and
   those of OpenSSL if it does not. A backend that declares them and fails is a
   failure: the client is not given other bytes with nothing said.
   `random.max_bytes` limits one request.
5. ***RNG Seed* is accepted and not used, and the answer says 0 bytes**, which
   KMIP has for this (2.1, section 6.1.50). The generator is of all the clients,
   and one of them does not choose what goes in it.
6. **The public key encrypts in the core, with OpenSSL.** It is in the catalogue
   and is no secret. The private key decrypts in the backend, through `crypt`,
   which had room for it: the contract does not change. The operations are offered
   if the backend declares `crypt`, as before.
7. **OAEP and nothing else.** *PKCS1 v1.5* is *Unsupported Cryptographic
   Parameters*: no mandatory case asks for it, and how it fails gives the message
   away (RFC 8017, section 7.2).
8. **What is not said has the value of the standard** (2.1, table 59): the mask
   is MGF1 with SHA-1, whatever the hash is, and the *P Source* is empty. The
   hash has no default in 2.0 and 2.1, so it must be said, and is SHA-1 in 3.0.
   This is not what decision 0033 does for the mask of PSS: there SHA-1 would sign,
   and here it protects nothing that depends on collisions.
9. **SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512**, those every plugin of this
   repository knows. The core would encrypt with SHA-3 too, and no plugin would
   decrypt it.
10. **An RSA key encrypts from 2048 bits** (NIST SP 800-131A Rev. 2, section 6)
    and decrypts with any size it was registered with, because what is encrypted
    already has to be read. The state, the dates, the mask and the *Usage Limits* are those
    of any key (decisions 0026 and 0028).
11. **A decryption that fails says one thing**: *Cryptographic Failure*, with one
    text, whatever the backend calls it. The core settled the parameters before, so
    what the backend did not like after taking them is the data. The log says no
    more. The plugins do the same on their side, and the checker looks at it.

## Alternatives rejected

- **To take the seed and add it to OpenSSL's generator.** It adds entropy and
  takes none away, so it would not be a hole. It would be work for a client to give
  the server, and nothing would be better for it.
- **To say which failure it was at `debug`.** Who reads the log would have the
  oracle that the client does not.
- **A key pair whose public key encrypts in the backend.** It would take a call
  the contract does not have, for no secret.

## Consequences

- ***Query* may say two profiles more**, of KMIP 2.0 and 2.1, by the rules of
  [decision 0069](0069-the-baseline-server.md): *RNG Cryptographic Server* and
  *Advanced Cryptographic Server*.
- **CS-AC-M-OAEP-1, 3, 5, 7 and 9 of KMIP 2.0 and 2.1 are expected to fail,
  because of the player of KMIPKit.** They encrypt, and have as the answer the data
  of one run. OAEP is random (RFC 8017, section 7.1.1), and "the operation
  inherently contains variable output" (Profiles 2.1, section 4.1.1). The cases 2,
  4, 6, 8 and 10 decrypt that same data, and pass, and so do all of 3.0, which have
  a symbol there. So the profile is said, as *Basic Cryptographic Server* is with
  CS-BC-M-13.
  (2026-12-29: the player of KMIPKit after 1.5.1 lets that data vary, and they pass.)
- **The battery of KMIPKit says that three hashes are wrong with *RSA-OAEP*.** It names
  SHA-256, SHA-384 or SHA-512 and says nothing of the mask, and expects a mask with
  the same hash. The standard says SHA-1. When it names the mask, it passes.
  (2026-12-29: the battery of 1.5.0 names it.)
- **The *Advanced Cryptographic Server* of KMIP 3.0 is not whole.** *Decapsulate*
  uses a private key to make a new *Secret Data*, and the contract has no call for
  it. It needs a new version of the contract.
- *Query* goes on saying that the generator is *Unspecified*: the contract has no
  place where a backend says which one it has.
- **The time a decryption takes** is that of the backend. OpenSSL looks at the
  padding in constant time. A token or another server does what it does.
- A backend that decrypts OAEP with fewer hashes leaves a client with data that
  its public key encrypted here and nobody decrypts here. SoftHSM 2.6.1 has SHA-1
  alone. Try both ways before you depend on it.
