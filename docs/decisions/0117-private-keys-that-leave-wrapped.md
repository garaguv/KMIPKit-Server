# 0117. Private keys that leave and come wrapped, and TR-34

**Status:** Accepted · 2026-12-30. It changes one of the alternatives that [decision
0110](0110-contract-0-5-and-keys-that-leave-wrapped.md) rejected, and adds a form to contract 0.5, which is not
published.

## Context

Decision 0110 left private keys out of a key block and of RSA: "the devices do not agree on how". A pair could be moved only
between two places with the same backend. There is one form that the standards define from end to end, and it was not looked
at then because it is no key block:

| What | Who says it |
|---|---|
| That a key is wrapped by another, with which *Block Cipher Mode*, and that with *No Encoding* what is wrapped is the bytes of the *Key Material* | KMIP: *Key Wrapping Specification* and *Key Wrapping Data*, in 2.0, 2.1 and 3.0. Its usage guides have AES Key Wrap as their first example |
| What those bytes are | The *Key Format Type* `PKCS#8`: a `PrivateKeyInfo` in DER (RFC 5208) |
| How they are encrypted | The *Block Cipher Mode* `AESKeyWrapPadding`: RFC 5649, which is *KWP* in NIST SP 800-38F |

It is also what a token of PKCS#11 gives with `CKM_AES_KEY_WRAP_KWP`, because PKCS#11 wraps a private key as its
`PrivateKeyInfo`. So the other side needs nothing of ours.

## Decision

1. **A private key leaves, and comes, in one form: its PKCS#8 under a key of AES with *AESKeyWrapPadding***, by the *Wrapping Method* *Encrypt*. In
   the contract it is `WrapForm::Pkcs8`, for private keys alone.
2. **The client says all of it.** The *Key Format Type* is `PKCS#8`: not said, KMIP makes it the default of the algorithm, which is
   another. The *Encoding Option* is *No Encoding*, and the *Block Cipher Mode* is in the request or is the first of the key that wraps.
3. **The rules of 0110 hold for it**: a key that wraps is trusted, *Active* and does nothing else; what is not *Extractable* does not leave; what came is
   *Sensitive*; the key of an authority is not given.
4. **The form says nothing of what the key is for.** So it is given only of a key with no key block, or whose usage is of data, of
   wrapping or of signatures. A key block that says `N` is held to it before.
   - 0110 let RSA do the same with a symmetric key, but for signatures, of which there is none.
5. **The key that wraps has the usage `K0`, or no key block.** `K1` is of keys that protect key blocks and nothing else.
6. **It has one way of not opening.** What does not decrypt and what decrypts and is no private key are the same `CryptoFailure`.
7. **Keys of RSA, of DSA, on a curve and of Ed25519.** One of ML-KEM has two forms in PKCS#8, a seed and an expanded key, and which one a backend gives is not settled:
   *Unsupported Cryptographic Parameters*.
8. **The key that wraps is as strong as the other**, which is of the backend, as in a key block: AES of 128 bits up to RSA of 7680 bits and P-256.

## What was weighed and left

| What | Why not |
|---|---|
| *NISTKeyWrap*, RFC 3394 | It takes whole blocks of 8 bytes, and a PKCS#8 has any length |
| CBC with a padding, which some devices use | With no integrity, somebody who changes the wrapped key learns of it from the errors |
| An encrypted PKCS#8 (PBES2) with a password | KMIP has *PKCS#12* for that. It would be a password in place of a key that is trusted |
| A key block of ASC X9.143 for a private key | The text of the standard for asymmetric keys was not at hand, and what one device writes another does not read |
| Symmetric keys with *AESKeyWrapPadding* | A key block says more of them. It is one form less to hold to the rules |

## TR-34

**It is left out.** KMIP has room for one pass of it: a value of extension of *Wrapping Method*, the certificate of who receives in *Encryption Key
Information*, and the key of who sends in *MAC/Signature Key Information*. The trust would be that of `TrustedForWrapping`.

What is missing is the standard, and nothing else says it whole. To make a token that another device opens, and to hold one that comes to what it has to be, takes:

- the profile of CMS of ASC X9 TR-34: which attributes are signed and in which order, how the header of the key block is tied to the encrypted
  key, and the identifiers of each algorithm;
- the profile of the certificates, and how a list of revoked ones goes with the token;
- the time stamp of one pass, and how old it may be;
- its examples, without which nobody here could say that a token is right.

The manuals of devices that were at hand say which commands make it, and not its inside. **A pass that needs a number of who receives has no place in KMIP**, and
is not planned.

## What follows

- **Whoever has the key that wraps has the private key, for anything.** That is what `TrustedForWrapping` is for.
- The software plugin has the form, with the examples of RFC 5649. The checker opens with OpenSSL what a backend gives, if it takes a key to wrap with. The PKCS#11
  plugin and the KMIP bridge have it not yet. **Not tried with any device.**
