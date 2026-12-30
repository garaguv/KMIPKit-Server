# 0115. *Derive Key*: a key made of another

**Status:** Accepted · 2026-12-30. It adds a call to contract 0.5, which is not published, by the rules of
[decision 0009](0009-contract-0-1-is-closed.md).

## Context

KMIP has *Derive Key* in 2.0, 2.1 and 3.0, with the same text and the same methods in the three. The server had
the secrets of *Encapsulate*, whose mask is *Derive Key*, and nothing to do with them. Payments live by derivation:
a terminal has an initial key that comes of a base, and a card one that comes of its issuer.

**A derivation is a use of a key whose data the client chooses.** That is what makes it dangerous: the same
calculation is *Encrypt*, a MAC or a check value, by another name. So most of this is about what it must not do.

## Decision: the contract

1. **One call, `derive_key`, whose answer is a new key and never its bytes**: a reference and facts, as `create_key`. The
   request is typed: a `DeriveMethod`, settled *Cryptographic Parameters* and the data that the method has.
2. **`Capabilities::derives` lists the methods, and `derives_with` the function of each mode of SP 800-108.** A device has two or three of them, and many have
   a CMAC and no HMAC. A client is told before the device is asked.
3. **What comes of a key that was made to stay stays.** The server says it, and the backend holds it too.
4. **The backend refuses a key of 3DES that has one key of DES twice.** The server sees no key, so it cannot.
   - The parity bits of a key of 3DES are not promised. Some devices set them and others do not, and it is the same key.

## Decision: the methods

5. **All those of the standard but one.** *AWS Signature Version 4* is of one company, and what it ends in is a
   signature that *HMAC* makes in four steps.

   | *Derivation Method* | What is decided where the standard says nothing |
   |---|---|
   | *ENCRYPT* | In ECB and CBC, of whole blocks, with no padding |
   | *HASH* | The hash of the base. With *Derivation Data* it is refused: a key that is the hash of what a client sent is no secret |
   | *HMAC* | The hash is that of a key of HMAC, whatever the parameters say, as the standard asks. With any other secret, the *Hashing Algorithm* |
   | *NIST800-108-C*, *-F*, *-DPI* | *Derivation Data* is the whole fixed input. **Nothing is added to it**, neither a length nor a zero: whoever needs `[L]` writes it. The counter has 32 bits, and goes before it. The function is an HMAC with the *Hashing Algorithm*, or a CMAC with *Block Cipher Mode* `CMAC`; if nothing is said, what the key is of |
   | *Asymmetric Key* | ECDH, of a private and a public key of the server, in any order. **It gives a *Secret Data* with all that they agree on, and never a key** |
   | *HKDF* | As the standard says it. SHA-256 if nothing is said |
   | *PBKDF2* | Of a *Secret Data* whose type is *Password*. The *Hashing Algorithm* is said; the salt has 16 bytes or more and the iterations are from 1000 (NIST SP 800-132) to 1,000,000; 512 bits at most |

   - **Why two keys that agree give no key.** What they agree on is not a string of random bits, and NIST SP 800-56A
     puts a derivation after it. KMIP has no field to say which, and each server would choose its own. With *HKDF*
     of the *Secret Data*, both sides know what was done.
6. **What has no standard way is a value of extension**, of the vendor `KMIPKit`: the initial key of DUKPT and the keys
   of EMV for a card and for a session. **They make keys.** No cryptogram, no PIN and no value of a card is made by any
   of them, and none is planned.
   - The option B of EMV is the option A for accounts of 16 digits or fewer. The text of EMV Book 2 was not at hand: the manual of a device says it so, and has an
     example of 19 digits, which this gives.
   - The working keys of DUKPT are left out: there is one for each transaction, and who needs it has the initial key
     wrapped.
   - *ENCRYPT* could make the key of a card by option A. The client would then prepare the data, and nothing
     would hold the new key to the usage of its base.

## Decision: what it does not open

7. **A key that others are derived from does nothing else.** Its *Cryptographic Usage Mask* has *Derive Key*, *Key
   Agreement* or both. With *Encrypt* beside, *Encrypt* would give the bytes of what *Derive Key* keeps. The mask of
   an object never changes, so it holds for its whole life.
   - The key block goes first, as always: only a usage that begins with `B`, `E` or `K` derives. `B0` and `E0` to `E6` do it by the methods of payments, and `B3`,
     which is of keys that derive and are of no method of ASC X9.24, by the others. Nothing for payments comes of these.
8. **The new key has no more than its base.** If the base is not *Extractable* or is *Sensitive*, so is the new key;
   its *Exportability* goes no further; and *Always Sensitive* and *Never Extractable* are true only if they are of the base. Neither says that nobody has seen the key ([0118](0118-what-is-held-of-keys-and-certificates-that-went-out.md)). What the client
   says against it is refused, and what it leaves out is as the base. **This is what keeps a client that may not
   *Encrypt* from encrypting**: it would have to read the result.
9. **What tells of the base is refused:**
   - ***HASH* with the algorithm of a *Digest* of the base.** The *Digest* is that hash, and every client that sees the
     object has it. In practice, SHA-256.
   - **A block of zeros in *ENCRYPT*, and nothing at all in *HMAC***: check values are made so, and the first bytes of the new
     key would be known.
   - **The modes of a stream** (CTR, OFB, CFB): what the client writes in the data would be in the key, bit for bit. Whoever knew one key
     would know them all.
10. **No weak key.** Two blocks alike in ECB give two halves alike, and with 3DES that is DES. A new key has 112 bits
    at least, in whole bytes: with fewer somebody tries them all, and then derives the same with a byte more. More bytes
    than the method gives is an error, as the standard says.
11. **The same bytes are never for two things.** The same request gives the same bytes again, for whatever the new object says it is. With one object that encrypts and another that derives, *Encrypt* gives the bytes of what
    *Derive Key* keeps. So:
    - **A base derives for one thing, the first that it is asked for**: the type of the new object, its algorithm, its *Cryptographic Usage Mask*, its key block, and whether it leaves and is *Sensitive*. Not for each data, because other data gives bytes in common: a block of
      *ENCRYPT* is that of any data that has it, the first bytes of a longer key are those of a shorter one, and what SP 800-108 gives first is an *HMAC* of other data. Whoever needs two kinds of keys has two bases, or HKDF.
    - **With *HKDF* it is for each *Salt* and *Derivation Data*, and with *PBKDF2* for each *Salt* and *Iteration Count***. What they give comes of no other method.
    - **It is of the bytes of the base, and not of its object**: a key that left in a key block and came back, or a secret that is shared again, is the same base. It is known by what the secret was made of or by the `fingerprint` that its backend gives of its
      bytes, which is long, and which no attribute shows. A device may give another to the same bytes in another cipher, unless it derives by a method that takes them as they are (*HASH*, *HMAC*, *HKDF*, *PBKDF2* and SP 800-108 with an HMAC). A secret that a client brought is compared with those of that client alone: it may be a password, and nobody has to find out that another has it. It is written in `key_facts` ([0118](0118-what-is-held-of-keys-and-certificates-that-went-out.md)), with a hash and neither the data nor the object, and it stays.
    - **A backend that gives no fingerprint** leaves the *Digest*, or else the check value of a key block, which has three to five bytes. Two bases of a tenant that share it are taken for one, and what the second would derive for something
      else is refused, whoever they are of. It is not so of a base that this server made at random and that cannot leave: it is known by its object, for nobody else has its bytes nor will. *Extractable* goes from true to false alone, and the backend gives no key as it keeps it. It is the side to err on: the other would be one key with two uses. Of a key of 3DES the check value goes before the *Digest*, which is of its bits of parity too: two that differ in them are one key with two digests, and the
      server does not ask for a key in the clear to compute another. A plugin that derives gives a fingerprint, and the software one does.
    - The salt of HKDF is what HMAC takes: one that is longer than a block of the hash is its hash, and zeros at its end are nothing.
    - What two keys agree on is for one thing, and each party says of its own whether it leaves and is *Sensitive*. What they derive from it is for one thing by all of it: they ask for the same, *Encrypt* and *Decrypt* both, for
      one, and *Sensitive* if one of them needs it.
    - **It does not hold for who may take a key as the backend keeps it** (`wrapped_keys`, `as_kept`). A base with no *KeyUsage* comes back so as a key for what that client says, for nothing in it says what it was. It is what that permission is, and
      why nobody has it by default. A base with a *KeyUsage* comes back with it.
    - **Nothing that is derived derives another key**, but by the methods of payments and from what two keys agree on, whose mask is *Derive Key* alone.
    - A method of payments has one usage: `B0` gives `B1`, and `E0` to `E6` give the same. Their base has a key block, or it is
      refused.
    - The other methods make no key of payments, and derive from none.
    - **A key that wraps is not derived.** It could be derived again as one that decrypts, and open what it wrapped.
12. **It protects**, as KMIP says in its usage guide. So only an *Active* key derives, no special permission changes that,
    and its *Usage Limits* are taken: one each time, or the bytes of the new key.
13. **The key of an authority derives nothing**, as it does nothing else.

## Decision: the operation

14. **Its permission is its own**, `DeriveKey`, and it is offered if the backend declares the call.
15. **It is a creation of the journal.** The links, *Derivation Base Object* in the new object and *Derived Key* in each base, are written
    in the transaction of the new object, and so are the lines of the audit trail: one of the base and one of the new
    object. A client that says those links itself is refused. If the base was destroyed meanwhile the new key is undone.
    - **A base has a link to the first hundred keys, and no more** ([0116](0116-the-links-of-a-base.md)). Each key says its base.
16. **The data is written nowhere**: it may be the number of an account. Neither the audit trail, the log nor the
    detail of an error has it.

## Alternatives rejected

- **To give the bytes in the answer.** The standard answers an identifier.
- ***Derivation Data* that is a *Secret Data* of the server**, which the standard has. The contract would need a second secret, and no device that
  was looked at takes one. It is *Invalid Field*.
- **A key straight from *Asymmetric Key* with a derivation of ours.** It would be a value of extension for something
  that two requests of the standard do.
- **To refuse the same data for another usage, and no more.** Other data gives the same bytes, by the same method or by another.

## What follows

- **The software plugin has every method**, with the published examples of NIST for the counter mode, of RFC 5869 and of RFC 7914,
  those of ASC X9.24-1 and X9.24-3 for the initial key, and those of a public library, `pyemv`, for EMV. For the feedback and the double pipeline there
  is no published example at hand: the first was compared with OpenSSL, and the second worked out apart. Option C of EMV is compared
  with another implementation of ours, and with nothing else.
- With a key of 3DES of 112 bits it derives the keys of payments, which have no other size, and nothing by encrypting.
- The PKCS#11 plugin and the KMIP bridge derive nothing.
- No test case of OASIS asks for *Derive Key*. **Not tried with any device.**
