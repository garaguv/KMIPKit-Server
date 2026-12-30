# 0114. What contract 0.5 lacked for keys of a key block and for MACs

**Status:** Accepted · 2026-12-30. Contract 0.5 is not published, so this changes it, and there is no 0.6.
It follows [decision 0110](0110-contract-0-5-and-keys-that-leave-wrapped.md), and closes what
[decision 0113](0113-macs-of-a-block-cipher.md) left "for another version".

## Context

A plugin for a device that keeps no keys was written against contract 0.5 before anybody else had it, and
the server came to make MACs of a block cipher. Six things could not be said, or were wrong.

## Decision

1. **A backend may answer more than it was asked in a header, and never something else.**
   `KeyBlockHeader::answers` is the rule: the same usage, mode of use and version number; every optional block
   that was asked for, and others if the backend adds them; and an exportability that goes no further.
   - Devices write the hash of a key of HMAC in an optional block (`HM`). Until now the server refused such a
     key, or the plugin had to hide the block. The object has what the backend says.
2. **The check value of a key of HMAC is the HMAC of no data** (`CheckMethod::Hmac`, `HMAC` in
   `KeyCheckValueMethod`), with the hash of the key. It is what devices of payments show.
3. **A private key whose form has no place for the exportability is `N`.** By the first point a backend may say
   it, whatever it was asked. It is the truth: such a key leaves as the backend keeps it and in no other way.
   - So with `N` in the facts an object is not *Extractable*, whatever else they say.
   - A key that a client asks to be not *Extractable* and exportable at once is refused: its block would go
     on saying that it may leave, wherever it went.
4. **A backend says which MACs of a block cipher it makes**: `Capabilities::cipher_macs`. It is asked for no
   other, and a client is refused before the backend hears of it.
   - **The algorithms 2 to 5 of ISO/IEC 9797-1 have a *Key Role Type***, `MAC97972` to `MAC97975`, which `mac` brings
     in its parameters. None is algorithm 1. They are asked for with it, or with a key whose key block says it: `M3` is
     the third.
   - **It had to be declared.** A plugin that passed over a role that it does not know would make algorithm 1,
     and nobody would see it until the other side did not agree.
   - The numbers are those of the edition of 1999, as in X9.143. In that of 2011, the fifth is CMAC.
   - `macs.cbc_mac` turns all of them on. *Padding Method* has no value for the padding methods 2 and 3 of
     ISO 9797-1, and no extension is made for them: who needs one fills the data.
5. **A MAC may be cut to four bytes, if the operator says so**: `macs.shortest_tag`, which is 8. Payments use
   four. NIST SP 800-38B, appendix A.2, asks how many tries somebody has, and only the operator knows.
6. **A key that comes as its backend keeps it is *Extractable* only if its key block says that it is
   exported.** Without a key block, it never is. A request that says otherwise is refused.
   - **What it closes**: a client with `as_kept` took a key that is not *Extractable*, registered it again as one that
     is, and got it under a key of a partner.
   - The backend holds it too: what is kept says whether it leaves, and not the request (`UnwrapKey::extractable`).
   - **There is no permission that says otherwise.** Whoever brings a company's keys from a device has their key
     blocks, and those say it.
   - It does not reach a client that sets *Extractable* to false **afterwards**: the key block was
     made before, and still says `E`. Who has it can give it to the device, which will export it. So that has to be
     said when the key is made.

## What follows

- **A plugin that makes MACs of a block cipher declares them now**, or is not asked. The software plugin has CMAC and
  algorithm 1, with AES and with 3DES of 168 bits. It makes no *retail MAC*: its key has 112 bits, and NIST SP
  800-131A Rev. 2 lets such a key protect nothing.
- The fake backend makes the third too, so that the checker and the server are tried with it. The checker
  compares it with an example that others have published, and has none for algorithms 2, 4 and 5.
- **`WrapWith::Rsa` still brings a public key and no certificate.** It waits for private keys that leave
  wrapped.
