# 0110. Contract 0.5, and keys that leave wrapped

**Status:** Accepted · 2026-12-30. It follows the rules of
[decision 0009](0009-contract-0-1-is-closed.md). [0114](0114-what-contract-0-5-lacked.md) changes three things of it, before it is
published: what a backend answers of a header, a check value, and a key that comes as its backend keeps it.
[0117](0117-private-keys-that-leave-wrapped.md) gives private keys a form of their own.

## Context

Some devices keep no keys. They give each key they make, encrypted under one that never
leaves the device, and are given it back in every command. Others keep them and let one
leave only under another. Keys go from one to the next in *key blocks*: ASC X9.143, which
was TR-31 before, has a header that says what the key is for and is tied to it.

Until contract 0.4 a key left in the clear or did not leave. With such a device, no key
could be given to whoever has to use it, nor brought from a partner. KMIP has had all that
is needed since 1.0: the *Key Wrapping Specification* of *Get* and *Export*, and the *Key
Wrapping Data* of *Register* and *Import*. *TR-31* is one of its *Wrapping Methods*. What it
does not have is a name for what a header says of a key, but for the *Key Role Type*.

**Giving wrapped keys opens a door.** A client that may *Get* a key, and may register a key
of its own to wrap with, takes out every key it sees, whatever *Sensitive* says. PKCS#11 has
known it for twenty years, and answers with *trusted* keys.

## Decision: the contract

1. **Two calls more, `wrap_key` and `unwrap_key`, in three forms.** A key block under another
   key of the backend; RSA with *OAEP*, under a public key that comes in the call; and *as
   kept*, in the form in which the backend keeps its keys. `Capabilities::wraps` and `unwraps`
   say which.
2. **`KeyBlockHeader`: what a key block says of its key**, in the words of X9.143: usage, mode
   of use, version number, exportability and optional blocks. A new key is asked for with it
   (`CreateKey::header`, `ImportKey::header`) and its facts say it (`KeyFacts::header`). A
   backend with another format of block says the same with these. `Capabilities::headers` says
   that it hears them: an older plugin is not asked, instead of making a key that says nothing.
3. **`KeyFacts::wrappable`**, beside `extractable`, which is of the clear alone. *Extractable*
   in KMIP is either.
4. **`KeyFacts::check_value`**: a few bytes by which two people see that they have the same
   key. These devices give no hash of one.
5. **`wrap_key` answers the header of the block it made** (`Wrapped::header`). A device may
   turn round what the key does, because whoever gets it does the other half: what one
   encrypts, the other decrypts. The server compares it with that of the key, and gives nothing
   that says more.
6. **A key that does not open has one answer**, `CryptoFailure`, whatever was wrong. A key that
   wraps and is not there is `BadParameters`: `KeyNotFound` is a promise about the key that is
   wrapped.

## Decision: how a client asks

7. **With the standard, and nothing else.** *Get*, *Export*, *Register* and *Import*, in the
   three versions. No operation is added. The *Encoding Option* is always *No Encoding*: what is
   wrapped is the key alone. A key block has an encoding of its own, so there it may be left out;
   with RSA it has to be said, because without it KMIP says TTLV.
8. **What the standard has not is an extension of one vendor, `KMIPKit`**, all of it in
   [one table](../extensions.md) and in a file for client libraries: a value of *Wrapping
   Method* and eight *Vendor Attributes*. A test holds the table, the file and the code to be
   the same. Their names have no spaces, because the format of the file takes none. The attributes are read-only once the key is made, and are searched by as any other.
9. **A key of any usage is made with KMIP**: by *Create*, *Create Key Pair*, *Register*, *Import*
   and *Re-key*. `KeyUsage` says it, alone or with the *Key Role Type*, because X9.143 has many
   usages that have no role. The role alone says it too, by the table of X9.143, with a backend that
   hears it; with another it is a parameter, as it was. If the two contradict each other the request is
   refused, also when a client changes the *Cryptographic Parameters* later. Of a pair the usage is
   one, and each key has its own mode: one signs and the other verifies.
10. **An *Import* of a wrapped key says *Not Wrapped***, which is "unwrap it". The server keeps
    no key wrapped by another: it could not say what it is, nor use it.
11. **A key that comes wrapped has a link to the key that opened it**, *Wrapping Key Link*, as
    *Register* says.

## Decision: what a key may do

12. **The usage of the key block goes before the *Cryptographic Usage Mask*, in every use.**
    The usage decides and the mask only takes away. A mask with more than the usage and the
    mode allow is refused when the key is made. If the backend made another key than the mask
    says, the usage holds.
13. **A key whose usage is of none of the operations of this server is kept and given wrapped,
    and used by nobody.** `D0`, `D1` and `D3` encrypt and decrypt, `M` makes MACs, `S` signs and
    verifies, `K` wraps.
    Any other, such as a key for PINs, encrypts nothing here whatever its mask has.
14. **A key that wraps does nothing else.** With *Decrypt* beside *Wrap Key*, its owner would
    open what it wrapped. A mask with more is refused when it is used to wrap.

## Decision: which keys wrap

15. **A key leaves only under one that is trusted**, by the attribute `TrustedForWrapping`.
    - **It is given with a permission of its own, `trust`, and never by registering the key.**
      In a request that makes an object the attribute is refused, whoever asks.
    - **Who has the permission may give it to the keys of other clients of its tenant**, and for
      that sees their attributes, but for what tells of a secret, and nothing else of them. If it
      could only be given to one's own, the only useful way to configure it would be to give
      the permission to whoever brings the keys.
    - **The same for a symmetric key that a client registers in the clear**: whoever brought it
      knows it.
    - **The server gives it by itself to a key that it makes**, when the key only wraps and can
      never leave in the clear: *Sensitive*, or not *Extractable*, or of a backend that gives
      none. Nobody has seen it and nobody will, and neither attribute goes back.
    - **Not to a key that came wrapped.** Its owner may have registered it in the clear first,
      taken it out under a trusted key and brought it back.
    - **Not to a public key whose private one is or was here**, with a link or without it, whoever has or had it: what it
      wraps would be opened in this server. And once it is trusted, the private one does not come in
      ([0118](0118-what-is-held-of-keys-and-certificates-that-went-out.md)).
16. **A key that comes wrapped is *Sensitive*, always**, and a request that says otherwise is
    refused. Without it a *Sensitive* key would leave wrapped, come back as another that is not,
    and leave in the clear.
17. **RSA gives no key whose usage it would lose**: only those with no key block, or for data,
    for MACs or for wrapping. A key for PINs would arrive as a key for anything.
18. **The state of the key that wraps counts as that of a key that encrypts**
    ([0028](0028-a-key-that-is-not-active.md)): only an *Active* one wraps, and with the special
    permission one that is not still unwraps. Its *Usage Limits* are taken. That of the key that is wrapped counts
    too since [0118](0118-what-is-held-of-keys-and-certificates-that-went-out.md).

## Decision: as the backend keeps it

19. **It has a permission of its own, `as_kept`**, to be given a key so and to bring one.
    Whoever has it and reaches the backend uses the key without this server. It is what an
    application that speaks to the device needs, and it takes the key out of every control of
    this one. So it is not a kind of *Get* that a client finds it has.
20. **It is given also of a key that is not *Extractable***: nobody but the backend can open it.
21. **It is a value of *Wrapping Method***, `0x80000001`, and not one of *Key Format Type* nor of
    *Key Wrap Type*: the key is wrapped, and the *Encryption Key Information* is not there because
    that key has no name in KMIP. The standard says that a method it does not have is an
    extension.
22. **The console gives it only with `console.kmip_secret_material`**: the server cannot tell
    that what a backend calls wrapped is.

## What was weighed and left

| What | Why not |
|---|---|
| A wrapped key kept as it came, *As Registered* | The server would keep a key that it cannot say anything of |
| The formats of a manufacturer, as *Wrapping Methods* | They say the same as a key block with other letters. A backend translates |
| To trust each public key that has a certificate of an authority | Who is trusted would be decided outside the configuration of this server |
| Private keys in a key block or under RSA | The devices do not agree on how. As the backend keeps them, they leave and come; and in PKCS#8 under AES since [0117](0117-private-keys-that-leave-wrapped.md) |
| *Encrypt* with AES Key Wrap (RFC 3394, 5649) | No backend here has it, and a key block says more. It is a form more when one does |
| The *MAC/Signature* of KMIP over a wrapped key | A key block has its own, tied to the header, which that one does not cover |

## What follows

- **3DES with keys of 112 bits, and DES, go through if the backend declares them.** Many
  devices still move them. NIST SP 800-131A Rev. 2 disallows both to protect anything: the
  software plugin keeps and wraps 3DES of 112 bits, and encrypts nothing with it.
- **A plugin of 0.4 works as it did**, in a process of its own: it declares no form, and the
  server says *Feature Not Supported*.
- An object of a client with a *Vendor Attribute* of `KMIPKit` was possible until now, and is
  not. One that is in a catalogue stays, and nobody changes it.
- **Not tried with any device.** The software plugin does all of it, against the examples of
  the standards, and the fake backend too.
