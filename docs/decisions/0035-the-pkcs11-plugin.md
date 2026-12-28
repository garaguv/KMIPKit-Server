# 0035. The PKCS#11 plugin

**Status:** Accepted · 2026-12-25. Point 9 goes on in
[decision 0050](0050-what-is-left-of-a-pair-in-a-token.md), points 7, 13 and 14
in [decision 0088](0088-tokens-that-do-less-or-choose-more.md), and points 5, 10 and 19
in [decision 0091](0091-a-library-that-is-started-again.md), which replaces point
21.

## Context

A plugin for the tokens that speak PKCS#11: HSMs, and SoftHSM, which is a
program that speaks as one. The spike of [decision 0008](0008-cryptoki-for-pkcs11.md)
made AES keys in SoftHSM and tried the contract with them
([`contract-notes.md`](../contract-notes.md#different-from-the-design)). This
is the plugin that is meant to stay. It does what contract 0.2 has and a
token can do. It was written with SoftHSM alone: **nobody has tried it with
an HSM**.

What is decided here is what somebody who uses it, or audits it, would ask
why.

## Decision

### Where it runs

1. **In a process of its own, and only there.** The library of a token is C
   code of its vendor, loaded into the process that uses it. In the server,
   a crash of it is a crash of the server, and a defect of it reads the
   memory of the server. Decision 0008 left this open.

### What it says it can do

2. **It asks the token.** When it opens, it asks what each mechanism the
   plugin knows is for and which sizes it takes, and declares what comes out.
   There is no list of tokens. A token without AES-GCM has no AES-GCM, and one
   that cannot generate RSA keys has no RSA pairs.
3. **It asks by mechanism, and does not read the list** of the token:
   `cryptoki` 0.12.1 leaves out of that list what it cannot name, 3DES in CBC
   among them.
4. **What it does not ask for, though a token may have it**: RSA of less than
   2048 bits, which NIST no longer accepts to sign (SP 800-131A, section 3)
   and the software plugin does not make either; DSA and Ed25519, with which
   the software plugin does not sign either; ChaCha20, which came with
   PKCS#11 3.0. **ECB with padding has no mechanism** in PKCS#11, and the
   plugin does not pad by itself what the token would then encrypt.

### A key

5. **A key that is in the token does not leave it, whatever is asked.** Each
   one is made, or brought, with `CKA_SENSITIVE` true and `CKA_EXTRACTABLE`
   false. Then the plugin **reads them again**, and `CKA_ALWAYS_SENSITIVE`
   and `CKA_NEVER_EXTRACTABLE` of the ones the token made. If they are not
   so, the key is destroyed and the creation is refused. PKCS#11 lets a token
   change what a template asks. The plugin does not declare `export_key`, so
   *Get* of such a key is *Not Extractable*, and wrapping is not a way round:
   contract 0.2 has none.
6. **A key is made where it stays, and `import` is off.** With *Register* a
   client brings a key it already has. The token holds it from then on, and
   nothing takes back where it was before: a memory, a file, a network. Who
   asks for an HSM usually asks for keys that were never outside of it, and
   the one who does not must write `import: true`. The token itself tells the
   two apart for ever, with `CKA_LOCAL`.
7. **The reference is the serial number of the token, the `CKA_ID` and the
   kind of the key**, with its size. Never a slot, a session or a handle,
   which are good for a while. The `CKA_ID` is 16 random bytes, and the label
   is the identifier of the object. Every call looks for the key by both. A
   reference whose key has the label of another object is `Denied`: someone
   who can write the catalogue does not make a key of one object serve
   another.
8. **The uses of the key are in the token, which applies them.** A usage
   mask with a use PKCS#11 has no attribute for is refused when the key is
   made. To leave it out in silence would make a key the server believes to
   be held to something, and is not.
9. **A pair is two objects of the token and one key of the contract.** To
   destroy it, the private one goes first. If the public one stays, the
   answer is `OutcomeUnknown`: the journal repeats, and the repeat takes it
   away.

### What it does with a key

10. **The plugin hashes and the token signs the digest**, with `CKM_RSA_PKCS`,
   `CKM_RSA_PKCS_PSS` and `CKM_ECDSA`. The contract signs data, a digest and
   long data: this is one way for the three, whatever hashes the token has.
   What is hashed is no secret. A signature of a curve comes as two numbers,
   and KMIP has it as a DER: the plugin writes it.
11. **OpenSSL verifies the signatures**, as in the software plugin. It takes
    a public key and no secret, and the token has nothing to add.
12. **The token verifies its MACs**, with `C_Verify`. The right MAC never
    leaves it to be compared.
13. **A MAC takes a key made for that MAC**, which the token is told with
    `CKA_ALLOWED_MECHANISMS`. KMIP lets an AES key make an HMAC, and a token
    does not: `CKK_AES` is no key for `CKM_SHA256_HMAC`. The mandatory cases
    CS-AC-M-4 to 6 do that, and fail with this plugin.
14. **The IV that nobody gives is random, and asked of the token.** PKCS#11
    2.40 has no way to ask for it with the encryption. Some HSMs choose their
    own for GCM and write it over the one they are given: the plugin reads it
    again after the call and answers that one. If the request gave an IV and
    the token used another, it is refused. PKCS#11 3.0 has
    `C_MessageEncrypt`, with a generator (`CKG_GENERATE_RANDOM`): SoftHSM does
    not have it, and what cannot be tried is not here.
15. **A decryption that fails says one thing**, whatever was wrong. **RSA
    decrypts with OAEP and never with PKCS#1 v1.5**, whose failures tell of
    the plaintext (RFC 8017, section 7.2).

### The PIN

16. **It is in a file or in a credential of systemd, and nowhere else.** The
    settings have no field for it, and say why if one is written. The file
    must be of the user of the plugin and closed to the rest. It is read when
    a login is made and erased after it.
17. **A PIN that was refused is not given to that token again**, by that
    process, until the file has another. A token is asked for its flags
    first: with `CKF_USER_PIN_FINAL_TRY` or `CKF_USER_PIN_LOCKED` nothing is
    tried. The answer is `BadSettings`, with which the server does not ask
    again by itself ([decision 0030](0030-a-plugin-in-another-process.md)).

### Sessions

18. **A bounded pool.** `sessions` is how many calls it takes at once, and is
    `max_concurrent`. Each long data that is encrypted, decrypted or MACed
    has a session more, up to `max_streams`. One more holds the login. If the
    token says that it has fewer, the plugin does not open: better than a
    call that finds none.
19. **What is lost is found again, once, by the next call.** A session that
    died, a login somebody ended, a token that was taken out: the token is
    looked for by its serial number, and the plugin logs in. Nobody starts
    anything. Meanwhile every call is `Unavailable`, **never `KeyNotFound`**:
    a token with nobody logged in hides its keys and gives no error, so who
    finds nothing asks whether the login is still there.
20. **A library that is not thread safe** says so (`CKR_CANT_LOCK`), and takes
    one call at a time.

### What an error means

21. *(Replaced by [decision 0091](0091-a-library-that-is-started-again.md), point 11:
    a session or a token that was not there is `OutcomeUnknown` too, because a
    library may not know when it went.)* **A failure of the device in a function that changes the token is
    `OutcomeUnknown`**, though PKCS#11 does not say whether it did it. The
    journal looks for the key by its label. So is a session or a token that
    went "during the execution of the function" (PKCS#11 2.40, section
    5.1.2). A session or a token that was not there when the function was
    called is `Unavailable`: it did nothing.

## Dependencies

None is new to the build but `cryptoki`, accepted in decision 0008. The
package uses `openssl`, `rustix`, `serde_json`, `log` and `zeroize`, which
were there.

What the two plugins of this repository do the same way (the check of how a
request signs, the verification of a signature, the table of long data) is in
`kmipkit-plugin-common`, under the AGPL as they are. It is not in `contract/`:
it is a part of our plugins, and not of the contract.

## Consequences

- **A key made in the token has no *Digest*.** The token does not show the
  key, and gives no digest of one that is sensitive. KMIP asks for it
  "provided that the server has access to the Key Material or the Digest
  Value" (2.1, section 4.21). Of a key that was registered, and of the public
  key of a pair, the server makes it.
- **Its *Extractable* is false from the start**, though KMIP says of a client
  that asks for nothing that the server "SHALL set its value to True" (2.1,
  section 4.23). True would be a promise the token breaks. *Get* is refused,
  and the profiles that ask for it (*Symmetric Key Foundry*, and *Baseline* in
  part) do not pass. It is what an HSM is for.
- [`conformance-pkcs11.md`](../conformance-pkcs11.md) has every OASIS case. Of
  59, 59 and 68 of KMIP 2.0, 2.1 and 3.0, 27, 28 and 28 pass; with the software
  plugin, 57, 58 and 60.
- A token has no place for secret data nor for an opaque object that this
  plugin would hold to anything, so it takes neither.
- **A call that is in the library cannot be cut.** The deadline is looked at
  before each step. A library that hangs keeps its call; the server gives up
  on the plugin, and the journal settles it when it is started again.
- **A plugin that is started again has forgotten that a PIN was refused.**
  The server has not, and does not ask until it is started too. Who restarts
  both, again and again, with a wrong PIN, can lock the token.
- One page of `list_keys` asks the place of every key of the token.

## Alternatives

- **The library in the process of the server.** One program less to install,
  against point 1.
- **`export_key` for a key that asks to be extractable.** The attributes
  exist. An AES key that leaves in the clear is one the token does not
  protect, and the software plugin already does that without a token.
- **To sign with the mechanisms that hash** (`CKM_SHA256_RSA_PKCS`). Three ways
  for one signature, and a digest that comes made would need the other way all
  the same.
- **To drop from a usage mask what has no attribute.** Against point 8.
- **To take the first token that has the label.** With two, the plugin asks
  for the serial number.
