# 0113. MACs of a block cipher: CMAC and CBC-MAC

**Status:** Accepted · 2026-12-30. It changes one of the alternatives that
[decision 0034](0034-macs.md) rejected. [0114](0114-what-contract-0-5-lacked.md) does what it leaves "for another version", and
lets the operator have MACs of four bytes.

## Context

Decision 0034 left CMAC out: KMIP has no *Cryptographic Algorithm* for it, only a *Block Cipher Mode*, and no test case shows how a request asks for one. Clients that keep keys of
payments and of cards need it, and KMIP has names enough to ask for it with no doubt: *Block Cipher Mode* has `CMAC`, "Cipher-based MAC specified in [SP800-38B]", and `CBC-MAC`; *Padding Method*, *Tag
Length* and *Key Role Type* say the rest.

## Decision

1. **A MAC of a block cipher is asked for by its *Block Cipher Mode***, `CMAC` or `CBC-MAC`, with a key of AES or of 3DES. The *Cryptographic Algorithm* is the cipher, and may be left out: it
   is that of the key. With no *Block Cipher Mode* all is as it was, HMAC.
   - A key that is of an HMAC makes none, and a mode with the name of an HMAC is *Bad Cryptographic Parameters*: they are two MACs at once.
2. **CMAC is always there, if the backend makes it.** It has a padding of its own, so a *Padding Method* is refused.
3. **CBC-MAC is a setting, `macs.cbc_mac`, and is off.** It is algorithm 1 of ISO 9797-1, and ISO 16609. With texts of several lengths, two MACs give a third with no key, and NIST has it in no
   standard that is in force. It is for who speaks with a program that knows no other.
   - *Padding Method* `None`, the default, takes whole blocks alone; `Zeros` fills the last one (padding method 1 of ISO 9797-1). There is no other: KMIP has no name for methods 2 and 3.
   - *Key Role Type* `MAC16609` and `MAC97971` are this one, and may be said.
4. **A MAC may be cut short with *Tag Length***, in bytes, from 8 to the block: 64 bits, below which NIST SP 800-38B (appendix A.2) asks to analyse who may guess and how many times. *MAC Verify* compares
   that many, no more and no fewer. An HMAC is still whole.
5. **3DES makes them too.** NIST no longer lets it protect anything new. Whoever may encrypt with such a key may make a MAC with it, and programs of payments have no other.
6. **The contract does not change.** The backend is told it with the fields it has: *Cryptographic Algorithm*, which is the cipher; *Block Cipher Mode*; *Padding Method*, always, of a CBC-MAC; and *Tag Length*.
   A plugin that does not know them had to refuse them already (contract, "Key pairs and signatures"), and those of this repository do. `supports` says nothing of it, as it says nothing of an HMAC with a key of AES.
7. **The software plugin makes both.** CMAC gives the sixteen answers of NIST SP 800-38B, appendix D, with AES of 128, 192 and 256 bits and with 3DES of three keys. CBC-MAC gives that of FIPS 113, appendix 2.

## What it needs of the contract, for another version

- **To say the MACs of ISO 9797-1 that are not algorithm 1.** KMIP has the roles `MAC97972` to `MAC97975`, and payments use the third (*retail MAC*). `is_the_way` passes over the *Key Role Type*, and no page of the
  contract says that `mac` brings one. A plugin that did not look at it would make another MAC and say nothing, so this server refuses them until the contract says that they are looked at.
- **To declare which MACs a key makes.** Today the client is told it by the error of the call.
- The padding methods 2 and 3 of ISO 9797-1 need a value of extension of *Padding Method*.

## Consequences

- The PKCS#11 plugin and the KMIP bridge make no CMAC: they answer that they do not, and the client is told *Bad Cryptographic Parameters*. PKCS#11 has mechanisms for it.
- No case of OASIS asks for any of this, so another server may read a request of a CMAC in another way.
