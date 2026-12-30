# Objects, attributes and states

What the server keeps of an object, what a client may give and read, and
what state an object is in. The reasons are in decisions
[0018](decisions/0018-attributes-in-one-form-and-a-state-that-is-counted.md),
[0019](decisions/0019-a-change-of-state-and-the-backend.md),
[0020](decisions/0020-an-object-in-two-parts-and-obliterate.md),
[0022](decisions/0022-the-attributes-one-at-a-time.md),
[0025](decisions/0025-the-formats-of-a-key.md),
[0033](decisions/0033-key-pairs-and-signatures.md) and
[0061](decisions/0061-a-key-that-replaces-another.md).
Where the attributes are kept is in [`catalogue.md`](catalogue.md).

Section numbers are those of the KMIP 2.1 specification unless another
version is named. The three versions give the same rules for these
attributes; where they differ, this page says so.

## The operations

| Operation | What it does | Versions |
|---|---|---|
| *Create* | A new symmetric key in the backend, of a cipher or of a MAC, with the attributes the client gives | 2.0, 2.1, 3.0 |
| *Create Key Pair* | A new private key in the backend, and its public key: two objects, linked. See [`signatures.md`](signatures.md) | 2.0, 2.1, 3.0 |
| *Re-key* | A new symmetric key that takes the place of another: see "A key that replaces another" | 2.0, 2.1, 3.0 |
| *Re-key Key Pair* | The same, of a pair | 2.0, 2.1, 3.0 |
| *Register* | An object made elsewhere: a symmetric key, a private key, a public key, a secret datum, an opaque object, a certificate, a certificate request, a PGP key | 2.0, 2.1, 3.0 |
| *Import* | An object of another server, with its identifier and its attributes: see "From one server to another" | 2.0, 2.1, 3.0 |
| *Export* | The object, as *Get*, with all its attributes: see the same | 2.0, 2.1, 3.0 |
| *Get* | The object, with its secret if it has one and it may leave, in the format it came in or in another the request asks for | 2.0, 2.1, 3.0 |
| *Get Attributes* | The attributes a client names, or all of them when it names none | 2.0, 2.1, 3.0 |
| *Get Attribute List* | The names of the attributes the object has, each once | 2.0, 2.1, 3.0 |
| *Add Attribute* | One more attribute, or one more value of an attribute that may have several | 2.0, 2.1, 3.0 |
| *Modify Attribute* | Another value in the place of one the object has | 2.0, 2.1, 3.0 |
| *Set Attribute* | The value of an attribute that has one value, whether the object had it or not | 2.0, 2.1, 3.0 |
| *Adjust Attribute* | A number, a date or an interval made larger or smaller; a truth value or a number negated | 2.0, 2.1, 3.0 |
| *Delete Attribute* | One value of an attribute, or all of them | 2.0, 2.1, 3.0 |
| *Check* | Whether the object may be used as the request says: see "A change of an attribute" | 2.0, 2.1, 3.0 |
| *Locate* | The objects of the client that have the attributes it names: see "A search" | 2.0, 2.1, 3.0 |
| *Activate* | A Pre-Active object becomes Active | 2.0, 2.1, 3.0 |
| *Deactivate* | An Active object becomes Deactivated: see "The state" | 3.0 |
| *Set Defaults* | What the server gives a key that a client asks for without saying it: see "What a client leaves out". **Off unless the configuration turns it on** | 2.1, 3.0 |
| *Get Usage Allocation* | Units of the *Usage Limits* of a key, for what the client protects by itself: see "The units of a key" | 2.0, 2.1, 3.0 |
| *Revoke* | The object becomes Compromised, or Deactivated: see "The state" | 2.0, 2.1, 3.0 |
| *Destroy* | The key is gone from the backend; the object stays, Destroyed | 2.0, 2.1, 3.0 |
| *Encapsulate*, *Decapsulate* | A secret shared with the owner of a public key, as a new secret datum: see [`crypt.md`](crypt.md#a-secret-to-share) | 3.0 |
| *Derive Key* | A key, or a secret datum, made of another that the server has, **if the backend does it**: see [`crypt.md`](crypt.md#a-key-made-of-another) | 2.0, 2.1, 3.0 |
| *Create Split Key*, *Join Split Key* | A new key in parts, and the key that they make, **if the backend joins them**: see "[A key in parts](#a-key-in-parts)" | 2.0, 2.1, 3.0 |
| *Certify*, *Re-certify* | A certificate for a public key, signed by an authority whose key is in the backend, **if the configuration has one**: see [`certificates.md`](certificates.md) | 2.0, 2.1, 3.0 |
| *Validate* | Whether a chain of certificates is good, **if the configuration says which to trust**: see the same | 2.0, 2.1, 3.0 |
| *Obliterate* | The object is gone, with its key and its attributes. Its audit trail stays | 3.0 |
| *Create Credential*, *Create Group*, *Create User* | The users of a client, if the configuration turns them on: see [`configuration.md`](configuration.md#users-made-by-kmip) | 3.0 |

- In KMIP 2.x a request that names no object means the *ID Placeholder*:
  the object an earlier item of the same batch left (section 6.1). In
  KMIP 2.0 and 2.1 that is the last object the batch made or found
  (*Create*, *Create Key Pair*, *Re-key*, *Re-key Key Pair*, *Register*, *Import*,
  *Export*, *Locate*, *Derive Key*, *Create Split Key*, whose first part it is, *Join Split Key*, *Certify*, *Re-certify*), as their section 6.1 and each of them say, and reading or changing another object in between does not
  replace it. In KMIP 3.0 it is the object of the last item that answered
  a *Unique Identifier* (section 6.1: "any operations that successfully
  completes and returns a Unique Identifier"), except the operations that
  use a key, which leave it as it was. A *Check* that fails empties it in
  every version.
- *Get Attributes* answers the attributes that have a value. One the
  object does not have is not in the answer, and if none of those named
  exists the answer is the *Unique Identifier* alone (section 6.1.20).
  Their order means nothing (KMIP Profiles 2.1, section 4.1.2).
- A batch whose *Batch Error Continuation Option* is *Undo* is undone
  when an item fails, if every item before its last is one that can be:
  what reads, and what changes the catalogue alone
  ([decision 0024](decisions/0024-the-undo-of-a-batch.md)).
- Each of them writes its line in the audit trail, with the object, also
  when it is refused. The line of a *Locate* names no object.

## What an object is made of

An object is kept in two parts
([decision 0020](decisions/0020-an-object-in-two-parts-and-obliterate.md)):

- **What is secret is in the backend**, given to the plugin in the one
  format of its class: the bytes of a symmetric key, of a secret datum,
  of an opaque object; the PKCS#8 of a private key.
- **The rest is in the catalogue**: the object as KMIP 2.1 writes it,
  without its secret. A certificate, a request for one and a public key have
  nothing secret, and are whole in the catalogue: no call to the backend is
  made for them.

| *Register* of | Formats taken | Where it is kept |
|---|---|---|
| A symmetric key | *Raw*, *Transparent Symmetric Key* | The key in the backend |
| A secret datum | *Raw*, *Opaque* | Its bytes in the backend; its *Secret Data Type* in the catalogue |
| An opaque object | — | Its bytes in the backend; its *Opaque Data Type* in the catalogue |
| A private key | Of RSA: *PKCS#1*, *PKCS#8*, *Transparent RSA Private Key*. Of DSA: *Transparent DSA Private Key*, *PKCS#8*. Of EC, on [one of its curves](signatures.md#making-a-pair): *Transparent EC Private Key*, *PKCS#8*. Of Ed25519: *PKCS#8* | The key in the backend, as its PKCS#8 |
| A public key | *PKCS#1*, *X.509*, and the four *Transparent* public formats (RSA, DSA, DH, EC) | The catalogue |
| A certificate | X.509 | The catalogue |
| A certificate request | PKCS#10, in DER or in PEM, and nothing with it. Not CRMF | The catalogue |
| A PGP key | *Raw*: its text in ASCII armor | The catalogue, if the text is seen to have a public key and nothing else. If not, its text in the backend, as that of an opaque object |
| A part of a key | *Raw*, wrapped in a key block and in no other way | The part in the backend; which one it is, in the catalogue |
| Any other object | — | Not yet: *Feature Not Supported* |

- **What cannot be seen to be public is not kept as a public key.** A
  key in *PKCS#1* or *X.509* is opened, and one that is not a public key
  is refused: *PKCS#1* is also the format of a private key. A public key
  in *Raw* says nothing of itself, and is refused.
- A symmetric key may come wrapped, and a private one in two of the ways: see
  "[Wrapped keys](#wrapped-keys)". One with attributes inside its *Key Value* is answered
  *Feature Not Supported*.
- **A PGP key is kept as it came, and no operation uses it**
  ([decision 0112](decisions/0112-certificate-requests-and-pgp-keys.md)). The server
  says nothing of what is in its text: its algorithm and its length are those the
  *Key Block* says, if it says them.
- **A certificate request says who it is of in KMIP 3.0 alone**, in its *Certificate
  Attributes*: before it they are of a certificate.
- A key is registered with its *Cryptographic Algorithm*, its
  *Cryptographic Length* and its *Cryptographic Usage Mask* (section
  6.1.43, table 293). The first two may be in the *Key Block* alone, and
  the request says them even where the server reads them in the key. A
  secret datum, an opaque object, a certificate, a request for one and a PGP key need none: the test
  cases of the Baseline Server register them so.
- **What a request says twice it says alike.** An attribute the object
  itself gives (the algorithm of a *Key Block*, the *Certificate Type*)
  may also be among the attributes of the request, with the same value.
  With another it is answered *Invalid Attribute Value*.
- *Get* gives a key in the format it was registered in, which is what
  section 6.1.19 asks, or in another the request names: "The formats of
  a key" has which.

| *Get* of | The answer |
|---|---|
| An object that is not there, or that the client does not see | *Object Not Found* |
| A destroyed object | *Object Destroyed* (section 11.46) |
| An object whose *Sensitive* is true | *Sensitive*: "sensitive keys may not be retrieved unwrapped". Ask for it [wrapped](#wrapped-keys) |
| An object whose *Extractable* is false, or a key the backend does not give | *Not Extractable* |
| A *Key Format Type* this server does not give that object in | *Key Format Type Not Supported*, before the backend is asked for the key |
| A *Key Wrapping Specification* | The key, wrapped: see "[Wrapped keys](#wrapped-keys)" |
| A *Key Wrap Type* other than *Not Wrapped* | *Key Wrap Type Not Supported* |
| A *Key Compression Type* | *Key Compression Type Not Supported*, unless the object is a public key whose *Key Block* says that same one: it is given as it came. In another format its point is written whole, which is *EC Public Key Type Uncompressed* |

- *Sensitive* and *Extractable* are obeyed for every object, a public key
  and a certificate too: the test cases BL-M-12 expect it.
- A key the backend does not give (it is not extractable there, or it is
  kept in an HSM) is answered *Not Extractable* whatever format is asked
  for, and any other refusal of the backend as the table of
  [`contract.md`](contract.md) says.
- The first *Get* that gives an object sets its *Fresh* to false, in the
  transaction that writes the line of the audit trail (section 4.24). If
  that is not saved, nothing is given.

### The formats of a key

The server reads an RSA key, a DSA key, a key on the curves P-224, P-256, P-384 and P-521, on three of Brainpool
and on secp256k1, one of Ed25519 and, with OpenSSL 3.5 or later, one of ML-KEM, private or public, and gives it in any format of its algorithm
([decision 0025](decisions/0025-the-formats-of-a-key.md)). OpenSSL reads
it and writes it: the server parses no key by hand. The first format of
each row is the default one of KMIP for that key (section 4.26, table
81; KMIP 3.0, section 4.29).

| Key | Registered as, and given as | Kept | What does not come back |
|---|---|---|---|
| RSA private | *PKCS#1*, *PKCS#8*, *Transparent RSA Private Key* | Its PKCS#8, as OpenSSL writes it, in the backend | The attributes of a *PKCS#8* and the public key of its second version (RFC 5958); an encoding that is not DER; bytes after the key; which numbers a *Transparent RSA Private Key* came with: it comes back with its eight |
| DSA private | *Transparent DSA Private Key*, *PKCS#8* | The same | The same of a *PKCS#8*. The public number is computed, and is not in the transparent format |
| RSA public | *PKCS#1*, *X.509*, *Transparent RSA Public Key* | As it came, in the catalogue | Nothing in the format it came in. In another it is as OpenSSL writes it |
| DSA public | *Transparent DSA Public Key*, *X.509* | The same | The same |
| EC private | *Transparent EC Private Key*, *PKCS#8* | Its PKCS#8, in the backend | As of RSA. The public point is computed, and is not in the transparent format |
| EC public | *Transparent EC Public Key*, *X.509* | As it came, in the catalogue | As of RSA. A compressed point is given whole in another format than the one it came in |
| ML-KEM private | *PKCS#8* (RFC 9935), *Seed Private Key* | Its PKCS#8, in the backend | As of a *PKCS#8*. It has the seed if the seed came, and the key always: one that came as its seed alone is given with both |
| ML-KEM public | *X.509*, *Raw* | As it came, in the catalogue | As of RSA |
| Symmetric | *Raw*, *Transparent Symmetric Key* | Its bytes, in the backend | Nothing: both are the same bytes |
| Any other public key (EC on another curve, DH, an *X.509* of another algorithm) | The format it came in, and no other | As it came, in the catalogue | Nothing |

- **"The same key" is the same numbers.** A key registered in one format
  and read in another is the key OpenSSL writes from those numbers, and
  a number comes back as the fewest bytes that hold it, which the
  encoding pads (section 10.1.2). A private key registered and read in
  the same format comes back with the same bytes if it came in DER with
  nothing added.
- **A private key comes back with its algorithm and its length** in its
  *Key Block*, whether the block it came in had them or only the
  attributes of the request.
- **What is not a key is refused**, *Invalid Field*: bytes OpenSSL does
  not read as that format, a *PKCS#8* that is encrypted, a number that is
  negative, an RSA key that does not pass the check of OpenSSL
  (`RSA_check_key`) or has more than two primes, a DSA key whose
  parameters make no group (`p` and `q` prime, `q` a divisor of `p - 1`,
  `g` of order `q`) or whose numbers are not of it, a point that is not on
  its curve, a private number that is not from 1 to the order of the curve
  less one, a public key that is in fact a private one.
- **What the request says of the key is what the key is.** A *Key Block*
  with another algorithm or another length than its key has is *Invalid
  Field*; an attribute of the request with another, *Invalid Attribute
  Value*. The length of an RSA key is that of its modulus, of a DSA key
  that of its prime `p`, and of a key on a curve that of the curve.
- **`ECDSA` is taken for `EC`** in a key on a curve that the server reads, and the
  object says `EC`. The *Key Block* of a public key given in the format it
  came in still says what it said. A key on another curve is not read, and
  keeps the name it came with.
- **KMIP says no default format for ML-KEM nor for Ed25519**, and its table has no row for them. Here they
  are the first of each row, which say the algorithm themselves
  ([decision 0082](decisions/0082-ml-kem.md)).
- **Each half of an ML-KEM pair has its own length**, in the bits of that key as FIPS
  203 writes it: 13056, 19200 or 25344 the private one, and 6400, 9472 or 12544 the
  public one. The number in the name of the algorithm is no length.
- **A *Seed Private Key* whose seed does not give its key** is *Invalid Field*, as is a
  private key of ML-KEM whose parts do not agree, or a public one with a number out of
  range (FIPS 203, section 7.2).
- **KMIP 2.0 and 2.1 have no name for ML-KEM.** A client of theirs finds such a key by
  its *Object Type*, its *Name* or its length, and not by any algorithm. Its attributes
  come without the *Cryptographic Algorithm*. *Get* and *Export* give it in *PKCS#8* or
  *X.509*, whose bytes say what it is, with no algorithm and no length in the *Key
  Block*. Any other format is *Key Format Type Not Supported*, and the message says
  why. They can neither make one nor register it, nor replace one with *Re-key Key Pair*.
- **A size the server takes**: an RSA key of 512 to 8192 bits and a DSA
  key of 512 to 3072. A key in DER has at most 6 KiB, and a number 1032
  bytes. A larger one is *Invalid Field*, before it is read: checking a
  key costs the test of its primes.
- **A *Transparent RSA Private Key* has its two exponents and its two
  primes.** Section 3.7 lets a client leave some out; without them the
  key cannot be written as a PKCS#8, and it is answered *Feature Not
  Supported*. The three values of the Chinese remainder theorem may be
  missing: they are computed.
- **What this server does not register** is answered *Feature Not
  Supported*: a private key of another algorithm or curve (DH, Ed448,
  X25519, ML-DSA, SLH-DSA), a format of another kind of key, *PKCS#12*. *Register*
  has no *Key Format Type Not Supported* among its errors (section
  6.1.43.1): that one is of a *Get*.
- **The two halves of a pair are not matched.** A *Link* from a private
  key to its public key is kept as the client gives it, and nothing is
  looked for: the specification asks for no check (section 4.31).

***Obliterate*** (KMIP 3.0, section 6.1.41) removes the object: its key
in the backend, if it still has one, through the journal as *Destroy*
does, and then the object and its attributes from the catalogue. After
it, whatever names that identifier is answered *Object Not Found*.

- **The audit trail stays.** It says what was done to the object and who
  asked, the *Obliterate* too. It is of the server, not of the object.
- **It is its own permission.** A client may ask for it only if
  `Obliterate` is among the `operations` written for it
  ([`configuration.md`](configuration.md)): no client has it otherwise.
- An object in any state is removed, an Active key too: the
  specification names no state, and has no *Wrong Key Lifecycle State*
  among its errors. A backend with states of its own may refuse to
  destroy a key in use, and then nothing is removed.
- KMIP 2.0 and 2.1 do not have the operation: a message of theirs that
  names it is answered *Invalid Message*, and *Query* does not offer it
  to them.
- With a backend that erases its keys some days after it is asked, it is
  not offered. *Destroy* is, if
  [a setting](configuration.md#a-backend-that-erases-later) allows it.
- Like every operation that changes something, it asks first whether its
  answer fits in the *Maximum Response Size* of the request, and removes
  nothing if it does not.

## The attributes

"Client" means a client may give it in the request that makes the object.
"Server" means only the server sets it: a client that gives one is
refused. What a client may do to it afterwards is in "A change of an
attribute".

| Attribute | Section | Set by | Values | Notes |
|---|---|---|---|---|
| Activation Date | 4.1 | Client | One | See "The state". When the backend keeps *State*, only one that has already come, given when the object is made |
| Alternative Name | 4.2 | Client | Many | |
| Always Sensitive | 4.3 | Server | One | The first value of *Sensitive*. **It is of the object, and does not say that nobody has seen the key** |
| Application Specific Information | 4.4 | Client | Many | With its data: the server writes that of no namespace, and without it answers *Application Namespace Not Supported* |
| Certificate Subject CN, O, OU, Email, C, ST, L, UID, Serial Number, Title, DC, DN Qualifier; and the same of the issuer | 4.6 | Server | Many | Read from a certificate when it is registered. A part that is not text is left out |
| Certificate Type | 4.7 | Server | One | X.509 |
| Certificate Length | 4.8 | Server | One | The bytes of the *Certificate Value* |
| Comment | 4.9 | Client | One | |
| Compromise Date | 4.10 | Server | One | When a *Revoke* compromised it |
| Compromise Occurrence Date | 4.11 | Server | One | The one of the *Revoke*, or else the *Initial Date* |
| Contact Information | 4.12 | Client | One | |
| Certify, Decrypt, Encrypt, Sign and Signature Verify Counter | 4.13 of 3.0 | Server | One | KMIP 3.0 alone. See "The counters" |
| Cryptographic Algorithm | 4.13 | Client | One | Needed by *Create*. Kept as the backend says it made the key. In a *Register*, the one of the *Key Block*, which is the one of the key where the server reads it (RSA, DSA, ML-KEM, and EC on P-256, P-384 and P-521) |
| Cryptographic Domain Parameters | 4.14 | Client | One | The curve of a pair, in *Create Key Pair* and in the *Register* of a public or private key that is not RSA. Any other object is refused with it |
| Cryptographic Length | 4.15 | Client | One | The same. Both are the server's of a certificate: those of its public key |
| Cryptographic Parameters | 4.16 | Client | Many | The first is what *Encrypt* and *Decrypt* use when the request has none ([`crypt.md`](crypt.md)) |
| Cryptographic Usage Mask | 4.17 | Client | One | Needed by *Create*, and given to the backend. *Encrypt* and *Decrypt* obey it |
| Deactivation Date | 4.18 | Client | One | See "The state". Refused when the backend keeps *State* |
| Deactivation Reason | 4.21 of 3.0 | Server | One | The reason of the *Deactivate*, with its message. KMIP 3.0 alone |
| Description | 4.19 | Client | One | |
| Destroy Date | 4.20 | Server | One | When *Destroy* succeeded |
| Digest | 4.21 | Server | Many | See "The Digest" |
| Digital Signature Algorithm | 4.22 | Server | One | How a certificate is signed. Left out if KMIP has no name for it |
| Extractable | 4.23 | Client | One | True unless the client says no. False when the backend would not give the key |
| Fresh | 4.24 | Client | One | True unless the client says no. False once a *Get* has given the object |
| Group Link | 4.35.7 of 3.0 | Client | Many | KMIP 3.0 only. The group is not looked for, and it gives nobody a permission. That of a user is given in its *Create User* |
| Initial Date | 4.25 | Server | One | When the object was made |
| Key Format Type | 4.26 | Server | One | *Raw* for a key the server made. The format an object was registered in; *Opaque* for an opaque object; for a certificate, the default of each version: *X.509* in 2.0 and 2.1, *Raw* in 3.0, and the same in its *Digest*. A search finds it by *X.509* |
| Key Part Identifier, Split Key Method, Split Key Parts, Split Key Threshold | 3.0: 4.30 and 4.64 to 4.66 | Server | One each | Of a part of a key. KMIP 2.x has them in the object alone |
| Joined Split Key Parts Link | 3.0: 4.35.8 | Client or server | Many | Of a key that was made of its parts: one for each |
| Key Value Location | 4.27 | Client | Many | |
| Key Value Present | 4.28 | Server | One | False, once the backend no longer has the key. Any other object does not have it ([`compare.md`](compare.md)) |
| Lease Time | 4.30 | Server | One | The setting `objects.lease_time_seconds`, 3600 unless told. No lease is granted yet |
| Last Change Date | 4.29 | Server | One | When it was made, and each time an operation changes it |
| Link | 4.31 | Client | Many | In KMIP 3.0, one attribute for each kind of link. The object it names is not looked for |
| Name | 4.32 | Client | Many | A structure in KMIP 2.x, a text in 3.0. Of one object of the server: see "A name" |
| Never Extractable | 4.33 | Server | One | True if *Extractable* was false from the start, of the object too |
| NIST Key Type | 4.34 | Client | Many | |
| Object Class | 3.0, 4.40 | Server | One | *User*, and *System* of a user, a group and a credential. KMIP 3.0 only |
| Object Group | 4.35 | Client | Many | KMIP 2.0 and 2.1 only |
| Object Type | 4.36 | Server | One | |
| Opaque Data Type | 4.37 | Server | One | The one of the opaque object |
| Original Creation Date | 4.38 | Client, in *Register* | One | The *Initial Date* of a key the server made, where a client that gives one is answered *Attribute Read Only*. A registered object has it only if the client gives it |
| Process Start Date | 4.40 | Client | One | Before it the key does not *Decrypt* |
| Protect Stop Date | 4.41 | Client | One | From it on the key does not *Encrypt*. In KMIP 3.0 it moves the state. Refused when the backend keeps *State* |
| Protection Level | 4.42 | Client | One | |
| Protection Period | 4.43 | Client | One | |
| Protection Storage Mask | 4.44 | Server | One | What the plugin says of itself for a key it keeps; *Software* for an object the catalogue keeps whole |
| Quantum Safe | 4.45 | Client | One | True only of an object that is, by the table of [decision 0086](decisions/0086-the-attributes-of-the-storage-profiles.md): AES and HMAC of 192 bits or more, ChaCha20, ML-KEM-768 and ML-KEM-1024, and the secret that one of these two shares. For any other, AES-128, ML-KEM-512, RSA and the curves among them, true is *General Failure* |
| Random Number Generator | 4.46 | Server in *Create*; client in *Register* | One | *Unspecified* for a key the server made: the backend cannot say what made it. A *Create* that asks for another is refused. For a registered object, what the client says, then or once with *Add Attribute* |
| Revocation Reason | 4.47 | Server | One | The reason of the *Revoke*, with its message |
| Rotate Automatic | 4.48 | Client | One | KMIP 2.1 and 3.0. True together with a *Rotate Interval* is *Feature Not Supported*: this server replaces no key by itself |
| Rotate Date, Rotate Generation, Rotate Latest | 4.49, 4.50, 4.52 | Server | One | KMIP 2.1 and 3.0. See "A key that replaces another" |
| Rotate Interval, Rotate Offset | 4.51, 4.54 | Client | One | KMIP 2.1 and 3.0. Kept, and copied to the key that replaces it |
| Rotate Name | 4.53 | Client | One | KMIP 2.1 and 3.0. The name of the set of keys that replace one another |
| Sensitive | 4.55 | Client | One | False unless the client says so |
| Short Unique Identifier | 4.56 | Server | One | The SHA-256 of the *Unique Identifier* |
| State | 4.57 | Server | One | See "The state" |
| Unique Identifier | 4.58 | Server | One | A random UUID |
| Usage Limits | 4.59 | Client | One | The count starts at the total, whatever the request says. *Encrypt* takes from it before it encrypts |
| X.509 Certificate Identifier | 4.61 | Server | One | Of a certificate: its issuer, and its serial number as the certificate has it, with the tag and the length of DER |
| X.509 Certificate Issuer | 4.62 | Server | One | Of a certificate: the name of its issuer, in DER, and its other names |
| X.509 Certificate Subject | 4.63 | Server | One | The same, of its subject. An alternative name is an e-mail address, a DNS name, a URI or the bytes of an IP address; those of other kinds are left out |
| Vendor Attribute | 4.60 | Client | Many | Any *Vendor Identification* of letters, digits, `_` and `.`, but `y` and `KMIPKit`, which are the server's |
| Vendor Attributes of `KMIPKit` | 4.60 | Client, in the request that makes the object, or server | One | What a key block says of the key, its check value, and whether it is trusted to wrap others: [`extensions.md`](extensions.md) |
| Vendor Attribute `y`, *Public Key Hash* | 4.60 | Server | One | Of a private key, a public key and a certificate: a SHA-256 of the public key, in hexadecimal. The two halves of a pair have the same |
| Vendor Attribute `y`, *Split Key Hash* | 4.60 | Server | One | Of a part of a key, which one it is by its bytes; of the key that parts made, which they were |
| Vendor Attribute `y`, *Made Of* | 4.60 | Server | One | Of a secret that two keys share: a hash of which two, and of what |
| Vendor Attributes `y`, *Signed Here* and *Signed Here Key Hash* | 4.60 | Server | One | Of a certificate that an authority of this server signed, and of no copy of it ([decision 0118](decisions/0118-what-is-held-of-keys-and-certificates-that-went-out.md)) |
| Vendor Attribute `y`, *Fixed Cryptographic Parameters* | 4.60 | Server | One | Of a key whose backend fixed how it is used, and of the public key of its pair: the only ways it can be used in ([`crypt.md`](crypt.md#a-key-that-is-for-one-way-of-use)). No plugin of this repository has one |

Any other attribute of the specification is answered *Unsupported
Attribute*.

### The counters

KMIP 3.0 (section 4.13) has five numbers that a certificate, a private, a public
and a symmetric key always have: how many times it was used.

- **What is counted**: each *Encrypt*, *Decrypt*, *Sign* and *Signature Verify* that ends
  well, asked in any version of KMIP, in the object it was asked of. Data in several requests is one
  use, counted with its last piece. A signature that is not valid is counted: the
  operation was done. A *MAC*, a *Hash*, the random bytes, an *Encapsulate* and a
  *Decapsulate* have no counter in the specification, and are not counted in another. *Certify Counter* is always
  0: this server certifies nothing.
- **A use is counted with its line of the audit trail**, in one transaction: both are
  saved, or neither, and then the client has no answer. What was cut is counted if its line is there.
  A counter never goes back, not when the rest of a batch is undone either.
- **What was used before the server had counters** is counted once from the audit trail, when the
  catalogue is brought up to date. There, each request of data in several is one use.
- A key that is imported brings those it had, if the client says them, and a *Re-key*
  makes a key that begins from 0.
- They are read in KMIP 3.0 and nobody changes them. A *Locate* by one is *Feature Not Supported*.

## A change of an attribute

Each attribute has the rules of its section of the specification: who
gives it, whether it has one value or many, and what a client may do to
it once the object exists.

| What a client may do | Attributes |
|---|---|
| Add, change and delete, at any time | Alternative Name, Application Specific Information, Comment, Contact Information, Cryptographic Parameters, Description, Group Link, Key Value Location, Link, Name, Object Group, Protection Level, Protection Period, Quantum Safe, a vendor attribute; and Usage Limits, until some are used |
| Add if the object has none, and change while the state allows | Activation Date (while Pre-Active), Deactivation Date (while Pre-Active or Active), Process Start Date and Protect Stop Date (until the date arrives) |
| Add if the object has none, and change one way | Extractable (to false), Sensitive (to true) |
| Add one more, and nothing after | NIST Key Type |
| Add if the object has none, and nothing after | Cryptographic Usage Mask, Fresh, Original Creation Date, Random Number Generator |
| Nothing | Cryptographic Algorithm, Cryptographic Domain Parameters and Cryptographic Length, which are of the request that makes the object, and every attribute the server sets |

- **Each operation names a fault as its own section does.** What a
  client may not touch is *Read Only Attribute* to an *Add*, a *Set* or
  an *Adjust*, and *Attribute Read Only* to a *Modify* or a *Delete*. A
  second value of an attribute that has one is *Attribute Single Valued*.
  A value the object does not have is *Attribute Instance Not Found*,
  and an attribute it does not have, *Attribute Not Found*. The whole
  table is in decision 0022.
- **A date out of its time** is *Wrong Key Lifecycle State*, and
  *Permission Denied* to a client of KMIP 2.0. A *Process Start Date* or a
  *Protect Stop Date* that has arrived is read-only, in every version.
- **In KMIP 3.0 each kind of link is an attribute of its own**: a *Set* or a
  *Modify* of one leaves the others as they are. In 2.x they are the values
  of one attribute, *Link*.
- **A change is of any state otherwise**, of a destroyed object too.
- **Every change sets the *Last Change Date*** and writes its line in the
  audit trail. The line never has a value.
- ***Modify Attribute* without a *Current Attribute*** changes the only
  value, and is refused if there are several. ***Delete Attribute*** by
  a reference deletes every value.
- ***Get Attribute List*** names the attributes in the order of the test
  cases, which the specification leaves free.
- ***Check*** (section 6.1.7) answers for a *Cryptographic Usage Mask*,
  a *Usage Limits Count* and a *Lease Time*: *Incompatible Cryptographic
  Usage Mask* (*Illegal Object Type* if the object has no mask), *Usage
  Limit Exceeded* and *Permission Denied*. A check that fails has no
  payload. It does not look at the state.
- **An attribute the backend keeps** (`keeps` of its capabilities), of
  an object with a key in it, is changed in the backend first, through
  the journal, and the backend may refuse
  ([decision 0023](decisions/0023-an-attribute-the-backend-keeps.md),
  [`journal.md`](journal.md)). One with several values is not: *Feature
  Not Supported*. With the software plugin there is none.

### A name

"Names SHALL be unique within a given key management server" (section
4.32). A name is of one object of the server that is not destroyed,
whoever owns it, and *Create*, *Register*, *Add Attribute*, *Modify
Attribute* and *Set Attribute* answer *Non Unique Name Attribute* to a
name that is taken. An *Add* of a name the object has already is refused
too; a *Modify* or a *Set* that leaves it the name it has is not. The
catalogue decides: of two
requests at once, one gets the name.

- A destroyed object keeps its names as attributes, and they are free
  for another object. A search by a name may then find both, if the
  search asks for destroyed objects.
- A client that is refused learns that some object has the name, also
  one it may not see. It learns nothing else.

### The Digest

SHA-256 of the material, in the format the attribute names (section
4.21), kept in the clear: a secret that can be guessed can be guessed from it
([`threat-model.md`](threat-model.md#somebody-who-reads-a-copy-of-the-catalogue)).
Who computes it:

| The object | Who | Which |
|---|---|---|
| Registered | The server: the material passes through it | Of a key the server converts (symmetric, RSA, DSA, EC, ML-KEM), the one of its default format and the one of the format it came in if that is another (section 4.26). Of a secret datum and of any other public key, the one of the format it came in. Of an opaque object and of a certificate, the one of its bytes, with no format |
| Made by the backend, which gives its digest | The plugin; of the public key of a pair, the server | What it gives: the software plugin, the one of the default format of the key |
| Made by the backend, which gives none | Nobody | The object has no *Digest*: "if the server has access to the Digest Value or the Key Material" |

- A material that is a structure is hashed as that structure in TTLV:
  the *Key Material* item, tag and length included.
- **Each digest is of the key as a *Get* gives it in that format.** For
  a private key that is the key as OpenSSL writes it, not the bytes that
  came, when the two differ ("The formats of a key").
- A public key the server does not read has no digest in the default
  format of its algorithm unless it came in it.

| The request gives | The answer |
|---|---|
| An attribute the server does not keep | *Unsupported Attribute* |
| One only the server sets | *Attribute Read Only* |
| A second value of one that has one value | *Attribute Single Valued* |
| A value the catalogue cannot hold (a text with U+0000), a vendor attribute with a bad *Vendor Identification* or with no value, a *Name* of an unknown type | *Invalid Attribute Value* |

Nothing is made when a request is refused so.

## What each version is told

An attribute is kept once, in one form, and written in the version of
each request:

| Attribute | KMIP 2.0 and 2.1 | KMIP 3.0 |
|---|---|---|
| *Unique Identifier* | A text | An identifier |
| *Name* | A structure: value and type | A text. A name whose type is not *Uninterpreted Text String* is left out |
| A link | *Link*, with its type | *Public Key Link*, *Parent Link* and so on. A link by the name of its object is left out in 2.x |
| *Object Group* | As given | Left out |
| *Cryptographic Algorithm* of a key of ML-KEM | Left out | As it is |

What a version cannot write is left out of its answer and stays on the
object: a client of another version reads it.

## The state

An object is made Pre-Active. Its state changes by an operation, and by
itself when a date comes. The catalogue keeps the state the last operation
left, and the dates; the state a client is told is counted from them when
it asks (section 4.57; KMIP 2.0, section 4.50; KMIP 3.0, section 4.67).

| From | To | When |
|---|---|---|
| Pre-Active | Active | *Activate*: the *Activation Date* becomes the moment it is asked |
| Pre-Active | Active | The *Activation Date* has come. One that had already come when the object was made makes it Active at once, and stays as the client gave it |
| Active | Deactivated | The *Deactivation Date* has come |
| Active | Deactivated | In KMIP 2.x only: *Revoke* with a reason that is no compromise. The *Deactivation Date* becomes that moment |
| Active | Deactivated | In KMIP 3.0 only: *Deactivate*. The *Deactivation Date* becomes that moment, or the one the request gives, which is not to come nor before the *Activation Date* |
| Active | Deactivated | In KMIP 3.0 only: the *Protect Stop Date* has come |
| Pre-Active, Active, Deactivated | Compromised | *Revoke* for a compromise: in KMIP 2.x, the reason *Key Compromise* or *CA Compromise*; in KMIP 3.0, any *Revoke* |
| Pre-Active, Deactivated | Destroyed | *Destroy* |
| Compromised | Destroyed Compromised | *Destroy* |
| Destroyed | Destroyed Compromised | *Revoke* for a compromise |

- "Only the transitions described above are permitted". Any other step
  is answered *Wrong Key Lifecycle State*: *Activate* of an object that
  is not Pre-Active, *Destroy* of an Active one (section 6.1.15), a
  *Revoke* or a *Deactivate* of an object that is not Active, a second
  compromise. *Destroy* of a destroyed object is answered *Object
  Destroyed* (section 11.46).
- **A client of KMIP 2.0 is told *Permission Denied*** where one of 2.1
  or 3.0 is told *Wrong Key Lifecycle State*: it is what the test cases
  of each version expect
  ([decision 0019](decisions/0019-a-change-of-state-and-the-backend.md)).
  The audit trail says *Wrong Key Lifecycle State* for all.
- A *Deactivation Date* does not move an object that was never Active.
- Only an Active key encrypts. What a Deactivated or a Compromised one may
  still do is in [`crypt.md`](crypt.md#a-key-that-is-no-longer-active).
- A key past its *Protect Stop Date* is Active for a client of KMIP 2.x
  and Deactivated for one of 3.0, and each is answered as its own
  specification says.
- **KMIP 3.0 does not deactivate with *Revoke***: every *Revoke* of 3.0
  compromises (section 6.1.51 of KMIP 3.0), and with no reason the reason
  is *Unspecified*. To deactivate, 3.0 has the operation *Deactivate*,
  whose reason is kept in the *Deactivation Reason*: *Unspecified* if it gives
  none. A client of KMIP 2.x sees the state and the date, and not that reason,
  which its version does not have.
- A compromise sets the *Compromise Date* and the *Compromise Occurrence
  Date*, which is the one of the request or else the *Initial Date*. In
  KMIP 2.x a request that gives that date with another reason is answered
  *Invalid Field* (section 6.1.44).
- Every change sets the *Last Change Date*.
- The column `state` of the catalogue is the state the last operation
  left, not always the one a client is told.

**A backend with states of its own.** A plugin that keeps *State* is told
of a change when an operation makes it, and nothing tells it that a date
has come. So for a key such a plugin has:

- An *Activation Date* that has already come is taken when the key is made
  (*Create*, *Create Key Pair*, *Register*): the plugin is told to activate it,
  and the client gets a key that is Active, or none
  ([decision 0037](decisions/0037-a-key-that-is-born-active.md)).
- An *Activation Date* that is still to come, a *Deactivation Date* and a
  *Protect Stop Date* are answered *Feature Not Supported*. So is any of the
  dates that is given later, with *Add Attribute* and the others.

A public key and a certificate are of the catalogue, and take any date. The
software plugin keeps no state, and takes them all.

Such a plugin is told of *Activate*, of *Deactivate* and of *Revoke* through the journal:
[`journal.md`](journal.md), "A change of state", has what happens when
that is cut, and
[decision 0019](decisions/0019-a-change-of-state-and-the-backend.md) the
reasons. A compromise is written in the catalogue first, and the client
is answered, whatever the backend does.

## What a client leaves out

A *Create* and a *Create Key Pair* have to say the algorithm, the length and the uses of the
key. With *Set Defaults* (KMIP 2.1 and 3.0) the server has those a request does not say.

> [!WARNING]
> **It is for the whole server**, or for the whole [tenant](tenants.md) if there are several. Defaults that
> one client sets are for the keys of every client of it,
> in every version of KMIP, and stay after a restart. It is **off** unless the configuration has
> [`objects.set_defaults`](configuration.md#objects-what-every-object-is-given-and-how-much-it-may-have),
> and then only a client with `SetDefaults` in its `operations` may ask for it.

- **What may have a default**: *Cryptographic Algorithm*, *Cryptographic Length*,
  *Cryptographic Domain Parameters*, *Cryptographic Parameters*, *Cryptographic Usage Mask*,
  *Extractable* and *Sensitive*, of a *Symmetric Key*, a *Private Key* and a *Public Key* that the
  server makes. An object that is registered or imported has none.
- **What a client says is what it gets.** A default is for what it leaves out. And a length, a
  curve and parameters go with their algorithm: a request for another algorithm is not given them.
  A request that says all it has to gets the same key with defaults and without them.
- **Each *Set Defaults* takes the place of the one before**, whole.
- **To see them**: *Query* with *Query Defaults Information*. The audit trail has who set
  them, the log says it when they are set, and a server that starts and has them says who set them
  and when.
- **To put it back**: a *Set Defaults* with nothing takes them out. Or `objects.set_defaults:
  false` and a restart: what the file says wins, and the defaults that are in the catalogue are not used.
  If it is turned on again, they are.
- Defaults the server could not give are refused when they are set: another attribute
  (*Unsupported Attribute*), another type (*Invalid Object Type*), those of an *Object Group*
  (*Feature Not Supported*), a type twice, or a pair with two algorithms, two lengths or two curves
  (*Invalid Field*). Of a pair of ML-KEM each half has its own length, and any other is refused.

## The units of a key

A key with *Usage Limits* protects so many bytes, or so many objects, and no more. What the
server does with it, an *Encrypt*, a *Sign*, a *MAC* or an *Encapsulate*, takes its units by itself
([`crypt.md`](crypt.md)). A client that takes the key out with *Get* and protects with it by
itself asks for them first, with *Get Usage Allocation*:

- They are taken when they are answered, for good. Nothing gives back what the
  client did not use, nor what a lost answer had. Asked again, they are others.
- Several clients at once never get more than there are.
- Do not ask for what the server is going to encrypt: it would be counted twice.

| What is wrong | The answer |
|---|---|
| More than there is left | *Usage Limit Exceeded*, and nothing is taken |
| The key has no *Usage Limits* | *Attribute Not Found* |
| Its *Cryptographic Usage Mask* has no use that protects. *Key Agreement* is one in a public key, which encapsulates with it, and not in a private key | *Invalid Object Type* |
| It is not Active, or its *Protect Stop Date* has come | *Permission Denied* |
| A count of 0 or less | *Invalid Field* |

## A key that replaces another

*Re-key* makes a new symmetric key from one the client has, and *Re-key Key
Pair* a new pair from the private key of another. The new key has the names of
the old one from the moment it exists: a client that finds its key by name
starts to use the new one. The old one is still there, to decrypt.

| | The new key | The old key |
|---|---|---|
| *Name* | All those of the old key, and those of the request | None |
| Links | *Replaced Object Link* to the old one; in a pair, also from each to the other | *Replacement Object Link* to the new one is added |
| State | Counted from its dates | **As it was.** To retire it, ask *Revoke* |
| *Usage Limits* | The same total, and the count starts from it | The count it had |
| *Rotate Generation*, *Rotate Latest* and *Rotate Date* (2.1 and 3.0) | One more than that of the old key, true, and now | The generation it had, or 0, and false |
| *Initial Date*, *Original Creation Date*, *Last Change Date* | Now | *Last Change Date* is now |
| The rest of what a client gives, with the vendor attributes | Copied | As it was |

- **What the request says comes before what is copied.** So the new key may have
  another length, or another algorithm.
- **The dates are copied as they are**, unless there is an *Offset*. A key that
  is *Deactivated* gives a new one that is *Deactivated* too: give it another
  *Deactivation Date* in the request.
- **With an *Offset***, in seconds, the *Activation Date* is now and the offset,
  and the *Process Start Date*, the *Protect Stop Date* and the *Deactivation
  Date* are as far from it as they were in the old key. If that one had no
  *Activation Date*, they are copied as they are.
- **With a backend that keeps states** ("The state", above) an *Offset* larger
  than 0, and a key that has a *Deactivation Date* or a *Protect Stop Date*, are
  answered *Feature Not Supported*.

| What is wrong | The answer, in every version |
|---|---|
| The key is destroyed; or one of the two of the pair | *Key Value Not Present* |
| It is not a symmetric key; or, for a pair, not a private key | *Invalid Object Type* |
| It is not there, or it is of another client | *Object Not Found* |
| It was replaced already. Replace the new one, or delete the *Replacement Object Link* first | *Invalid Field* |
| A private key with no *Public Key Link* | *Invalid Field* |
| An *Offset* and an *Activation Date*, both | *Invalid Field* |
| An attribute *Create* would not take: a name that is taken, one that only the server sets | *Invalid Field* |
| An attribute the server does not keep, and *Protection Storage Masks* | *Feature Not Supported* |
| The old key was changed while the new one was made. Ask again | *General Failure* |

The client needs the permission `ReKey` or `ReKeyKeyPair`
([`configuration.md`](configuration.md)). A cut leaves the old key as it was or
the change whole ([`journal.md`](journal.md)).

## From one server to another

*Export* gives an object with all its attributes, and *Import* takes one with
its *Unique Identifier* and its attributes as the client gives them (KMIP 2.0,
sections 6.1.18 and 6.1.24; 2.1, 6.1.18 and 6.1.25; 3.0, 6.1.24 and 6.1.31;
[decision 0065](decisions/0065-import-and-export.md)). What one answers the other
takes, in the same version.

### *Export*

- **It gives what a *Get* gives**, in the formats of a *Get*, and refuses what a
  *Get* refuses. A *Sensitive* object and one that is not *Extractable* are
  *Permission Denied*: the table of errors of *Export* has neither of the reasons
  of *Get*. The message says which it is.
- **It changes nothing.** The object is as *Fresh* as it was: only a *Get* makes
  it not *Fresh*.
- **A destroyed object** is answered with its attributes, and with no key: a key
  block without its key value, or an empty certificate or opaque value. One this
  server destroyed before it had *Export*, if it was a public key or a
  certificate, is *Key Value Not Present*.

### *Import*

An object is read as a *Register* reads it. What is different:

| | What the object has |
|---|---|
| *Unique Identifier* | That of the request: a text of 1 to 1024 bytes without control characters |
| The attributes a server sets: *Initial Date*, *Last Change Date*, *Original Creation Date*, *Always Sensitive*, *Never Extractable*, *Fresh*, *Lease Time*, *Short Unique Identifier*, *Revocation Reason*, the dates of a compromise, *Rotate Date*, *Rotate Generation*, *Rotate Latest*, the five counters of KMIP 3.0 | What the request says. What it does not say, the server sets as of any new object |
| *State* | See below |
| *Usage Limits* | With the count of the request: what is left |
| *Protection Storage Mask* | That of this server, whatever the request says: it is where the key is |
| The algorithm, the length, the curve, the format, a *Digest* of SHA-256 in a format this server has, what is said of a certificate | Those of the object. If the request says another thing it is refused |

| The *State* of the request | The object |
|---|---|
| None, or *Pre-Active* | Its dates count, as of any object |
| *Active* | *Active*, until a date moves it |
| *Deactivated*, *Compromised* | That state for good. What such a key may still do is in [`crypt.md`](crypt.md#a-key-that-is-no-longer-active) |
| *Destroyed*, *Destroyed Compromised* | Refused, *Feature Not Supported* |

A backend that keeps *State* is told of it before the object exists. It takes no
date that is still to come, nor a *Deactivation Date* or a *Protect Stop Date*,
unless the object comes *Deactivated* or *Compromised*.

**If an object has the identifier**, the request is refused, unless it has
*Replace Existing*. Then the new object takes its place, whatever it was and in
whatever state: its key is destroyed, and nothing of it is left but its lines in
the audit trail, which say that it was replaced. The client must see it, and have
the permission `Destroy` if it is not destroyed yet. A cut leaves the old object
as it was or the new one whole ([`journal.md`](journal.md)).

| What is wrong | The answer, in every version |
|---|---|
| An object has the identifier, and there is no *Replace Existing*; or it is of another client | *Object Already Exists* |
| It is a private key whose public one is or was [trusted](#which-keys-wrap) | *Permission Denied* |
| The identifier is not a text that can be one | *Invalid Field* |
| The key is wrapped, and the *Key Wrap Type* is not *Not Wrapped*, which asks the server to unwrap it. It keeps no key that it cannot use | *Feature Not Supported* |
| The key is wrapped, and does not open or is not what the request says | As in "[Wrapped keys](#wrapped-keys)" |
| An attribute is not what the object is, or two of them cannot be true together: *Active* with an *Activation Date* to come, a sign of a compromise without the state *Compromised*, *Always Sensitive* without *Sensitive*, *Never Extractable* with *Extractable* | *Invalid Attribute Value* |
| An attribute this server does not keep | *Feature Not Supported* |
| An attribute that says what the object is, and the object does not have | *Attribute Read Only* |
| A name another object has | *Non Unique Name Attribute* |

## Wrapped keys

A key may leave, and come, encrypted under another: with a *Key Wrapping Specification* in
*Get* and *Export*, and with *Key Wrapping Data* in *Register* and *Import*. **The backend
wraps and unwraps**, and no key is in the clear in the server. Decision
[0110](decisions/0110-contract-0-5-and-keys-that-leave-wrapped.md) has the reasons.

| *Wrapping Method* | *Encryption Key Information* | *Encoding Option* | What is given |
|---|---|---|---|
| *TR-31* | A symmetric key that wraps | *No Encoding*, or none | A key block of ASC X9.143, version D under AES and B under 3DES |
| *Encrypt* | A public key of RSA that wraps, of 2048 bits or more; to bring one, its private key. *Cryptographic Parameters* with *OAEP* and its hashes, or those the key has | *No Encoding* | The bytes of the key, encrypted |
| *Encrypt* | A symmetric key of AES that wraps. *Cryptographic Parameters* with the *Block Cipher Mode* `AESKeyWrapPadding`, or those the key has | *No Encoding* | **A private key**: its PKCS#8, encrypted as RFC 5649 says. The request has the *Key Format Type* `PKCS#8` |
| *As Kept By The Backend*, `0x80000001`, an [extension](extensions.md) | None | *No Encoding*, or none | The key as its backend keeps it. **It needs the permission `as_kept`** |

Which of the four there are is of the backend: the software plugin has them all, and the
PKCS#11 plugin and the KMIP bridge none. A form it has not is answered *Feature Not Supported*.

- **A symmetric key is wrapped with *TR-31* and with RSA, a private one with AES, and both as the backend keeps them** (decision
  [0117](decisions/0117-private-keys-that-leave-wrapped.md)). A key
  that is not *Extractable* leaves only as the backend keeps it. A *Sensitive* one leaves
  wrapped in any.
- The answer has the *Key Block* of the object, with the wrapped key as the bytes of its *Key
  Value* and the *Key Wrapping Data* that says how. *Get* makes the object not *Fresh*, as always.
- **To take a key out, a client needs `Get` or `Export`** and a key that wraps, which it sees and
  is *Active*. Each time leaves two lines in the audit trail: one of the key that wraps, and one
  of the key that left, which names the other.
- **A key that is *Deactivated* or *Compromised*, or past its *Protect Stop Date*, leaves only for a client that may still use it so**
  ([`process_with_keys`](configuration.md#clients-who-gets-in-and-what-each-may-do)): *Permission Denied*. One that is *Pre-Active* leaves.
- *Import* needs *Key Wrap Type* with *Not Wrapped*, which is "unwrap it".

### What a key block says

A key block has a header, in the clear and tied to the key, that says what the key is for. **A
client says it when it makes or brings the key** (*Create*, *Create Key Pair*, *Register*, *Import*,
*Re-key*, *Re-key Key Pair*), with *Vendor Attributes* of the *Vendor Identification*
`KMIPKit` ([the table](extensions.md#the-attributes)): `KeyUsage`, and the others if it wants.

```text
Create
  Object Type            Symmetric Key
  Attributes
    Cryptographic Algorithm   AES
    Cryptographic Length      256
    Cryptographic Usage Mask  Wrap Key, Unwrap Key
    Sensitive                 True
    Attribute   Vendor Identification KMIPKit, Attribute Name "KeyUsage", Attribute Value "K0"
```

- **The usage goes before the *Cryptographic Usage Mask*, in every use.** `D0`, `D1` and `D3`
  encrypt and decrypt, those that begin with `M` make MACs, those that begin with `S` sign and
  verify, and those that begin with `K` wrap and unwrap. **A key with any other is kept and given wrapped, and no operation uses it**:
  *Incompatible Cryptographic Usage Mask*. The mask can only take away, and one that has more
  than the usage and the mode is refused, *Invalid Attribute Value*.
- **A key of any usage is made so**, whether or not an operation uses it: `C0`, `V2`, `P0`, `B0` and
  those of a country or of a maker, such as `11`. `KeyUsage` alone is enough. Which ones a backend makes
  is its own to say.
- **The *Key Role Type* of the *Cryptographic Parameters* says it too**, for the usages that have one:
  `KEK` is `K0`, `ZPK` is `P0`, `CVK` is `C0`, `DEK` is `D0`. With both, they agree or the request is
  refused. With a backend that keeps nothing of a key block, the role is a parameter and no more.
- **A key that is not *Extractable* has the `Exportability` `N`**, and one with `N` is not *Extractable*. Said both ways, it is
  refused.
- **The object says what its backend made**: it may have an optional block that nobody asked for, such as `HM`, the
  hash of a key of HMAC, and be less exportable than it was asked.
- **Of a pair, the usage is one**, said of either key or in the *Common Attributes*, and each key has its
  own `ModeOfUse`: `S` and `V` with `S0`. So give a `ModeOfUse` in the attributes of its key, or leave it
  out.
- **The block that leaves says what the key may do now**: a key with the mode `B` whose mask only encrypts leaves with `E`, and one that is over, with `D`. If no
  letter says it, *Permission Denied*.

> [!WARNING]
> ***Usage Limits* and dates do not travel in a key block**, nor in any other form. Whoever gets the key has it with no limit and for ever. If that matters, give a
> new key instead.

- They never change. A *Re-key* gives them to the new key, but for what its request says instead.
- **A key made without them is used by its mask, and has no key block**: *TR-31* is answered
  *Feature Not Supported*. It leaves with RSA or as the backend keeps it.
- A key that comes in a key block has what the block says. What the request says too is the same,
  or it is refused.
- The software plugin gives a key only wrapped if its usage is not of data or of signatures: in the
  clear it is *Not Extractable*.

### Which keys wrap

> [!WARNING]
> **A client that could choose the key that wraps could take out every key it may ask for**, a
> *Sensitive* one too. So a key leaves only under one that is **trusted**: its attribute
> `TrustedForWrapping` is true. Give the permission to say it to somebody who brings no keys.

- **The server trusts a key that it made**, if its mask has *Wrap Key* and nothing but *Wrap Key*
  and *Unwrap Key*, and it never leaves in the clear: it was asked for *Sensitive* or not
  *Extractable*, or its backend gives none in the clear. The *Create* above makes one.
- **Any other is trusted by a client with the permission `trust`**
  ([`configuration.md`](configuration.md#wrapped-keys)), with *Set Attribute*: a public key of
  RSA, or a symmetric key that somebody registered. It may be of another client of its tenant,
  whose attributes it can read for that. Before you trust a public key, know who has the private
  one.
- It is refused for a key that does something besides wrapping, and for a public key whose private one is or was in
  this server, whoever had it.
- **Look at `CameAs` before you trust a symmetric key.** Whoever brought it in the clear knows it, and may open what it wraps. `Wrapped` and `AsKept` do not mean that nobody knows it: they say how it came the last time, and it may have
  been in the clear before.

> [!WARNING]
> **Once a public key is trusted, its private one never comes into this tenant**, neither if the trust is taken away nor if the public key is destroyed: *Permission Denied*. Trust the keys of other
> places alone ([decision 0118](decisions/0118-what-is-held-of-keys-and-certificates-that-went-out.md)).
- **A key that came wrapped is not trusted by itself**: whoever brought it may have it.
- To unwrap, a key need not be trusted: its mask has *Unwrap Key*.
- **To wrap private keys**, its `KeyUsage` is `K0`, or it has none.

```text
Get
  Unique Identifier          (the private key)
  Key Format Type            PKCS#8
  Key Wrapping Specification
    Wrapping Method            Encrypt
    Encryption Key Information
      Unique Identifier          (the key of AES)
      Cryptographic Parameters   Block Cipher Mode AESKeyWrapPadding
    Encoding Option            No Encoding
```

Whoever has the same key of AES opens it with no server: `openssl enc -d -id-aes256-wrap-pad -iv A65959A6 -K (the key, in hexadecimal)`.

**A key that comes wrapped is always *Sensitive***: it leaves wrapped, and never in the clear.

**A key that comes as its backend keeps it is *Extractable* only if its key block says so**, with the `Exportability` `E` or
`S`. If it has no key block, it is not. Otherwise a key that was not to leave would, once it had gone round.

| What is wrong | *Get*, *Export* | *Register*, *Import* |
|---|---|---|
| The key that wraps is not there, or is of another client or another tenant | *Wrapping Object Not Found* | *Invalid Field* |
| It is destroyed | *Wrapping Object Destroyed* | *Invalid Field* |
| It is not *Active*, has no *Usage Limits* left, or is not trusted | *Permission Denied* | *Permission Denied* |
| It is not for wrapping, or does something else too | *Incompatible Cryptographic Usage Mask* | *Permission Denied* |
| It is not of the type that the method asks for | *Invalid Object Type* | *Invalid Field* |
| The *Encoding Option* is *TTLV Encoding*, or attributes are asked for in the wrapped key | *Encoding Option Error* | *Invalid Field* |
| The *Key Format Type* is not the one of the form: `Raw`, or `PKCS#8` for a private key with *Encrypt*, which has to be said | *Key Format Type Not Supported* | *Key Format Type Not Supported* |
| The *Cryptographic Parameters* are not among those of the key that wraps | *Bad Cryptographic Parameters* | *Invalid Field* |
| The client has not the permission `as_kept` | *Permission Denied* | *Permission Denied* |
| The key is not *Extractable* | *Not Extractable*; in *Export*, *Permission Denied* | — |
| With *Encrypt*, the `KeyUsage` is not of data, of MACs, of wrapping or of signatures: it would be lost | *Permission Denied* | *Permission Denied* |
| The wrapped key does not open. The answer does not say why | — | *Invalid Field* |
| It is not what the request says: its algorithm, its length, its usage, its check value; or the request says that it is not *Sensitive*, or that a key which came as its backend keeps it is *Extractable* and its key block does not | — | *Invalid Attribute Value*, and nothing is left of it |

The reasons are those that the table of errors of each operation has: *Register* and *Import* have
none for the key that wraps.

## A key in parts

*Create Split Key* makes a new key in from 2 to 9 parts, and *Join Split Key* makes the key of them all: their exclusive or. **The backend makes each part at random and joins them**, and neither a part nor the key is ever in
the clear in the server, in an answer, in the log or in the audit trail. Decision [0121](decisions/0121-a-key-in-parts.md) has the reasons.

> [!WARNING]
> **Whoever asks for the parts has them all, so this alone does not share the key among people.** They may join them at once. For that, send each part, wrapped, to another place and under another key, and destroy it here; and
> join them there. **Only who has all the parts joins them**, in the other place too: those who bring them do it as one client, by turns.

To make one in a place and have it in another:

1. *Create Split Key* with the *Split Key Method* `XOR`, as many *Split Key Parts* as people, the same *Split Key Threshold*, and the attributes that the key is to have. It answers the identifiers of the parts, in their order.
2. *Get* or *Export* each part with *TR-31*, each under a key that is [trusted](#which-keys-wrap): that of the place where it goes. *Destroy* it, once it got there.
3. In the other place, *Register* each part, with its *Key Wrapping Data*, its *Key Part Identifier* and the *Split Key Parts*.
4. *Activate* the parts, if they have no *Activation Date* that came, and *Join Split Key* with the identifiers of all of them, in any order.

- **The key has the algorithm, the length, the mask and the key block of its parts**, and a request that says another is *Invalid Attribute Value*. Say in *Join Split Key* what is of the object: a *Name*, an *Activation Date*.
- **It says what it is for in a key block**, and so do its parts. If you do not say its [`KeyUsage`](extensions.md), it is by its mask: `D0` for *Encrypt* and *Decrypt*, `K0` for *Wrap Key* and *Unwrap Key*, `B3` for *Derive Key*, and `M6` or `M7`
  for a MAC. With a mask of several of them, say it. The mask says all that its *ModeOfUse* does.
- **A part does nothing else**, and is given in no other way: *Invalid Object Type*. It is *Sensitive*, and so is the key.
- **A part is joined with the same parts always**, and they make one key. Another in the place of one, though it says the same number, is *Permission Denied*; and so is anything that was *Compromised*, a part or the key.
- **A key is of the same parts always**: the same one in other parts is *Permission Denied*, also when the first are destroyed. To share it among others, make another key.
- **Say its `KeyCheckValue` in *Join Split Key*, if you know it**: at least three bytes. Only as many as the backend gives are compared, which are five of AES and three of 3DES with the software plugin. If the parts are of two keys that somebody mixed, the answer is *Invalid Attribute Value* and nothing changes. Without it they make a third key, and are joined with no others from then on.
- To destroy the parts does not destroy the key, nor the other way round.

| Answer | When |
|---|---|
| *Feature Not Supported* | Another *Split Key Method*, or the *Unique Identifier* of a key that exists |
| *Invalid Field* | A number of parts that is not from 2 to 9, another *Split Key Threshold*, or parts that are not all those of one key, each once |
| *Non Unique Name Attribute* | *Create Split Key* with a *Name*: it would be of several objects |
| *Permission Denied* | A part of another set, a key that was joined of other parts, a part that is not *Active*, or one that was compromised |
| *Unsupported Cryptographic Parameters* | The backend does not join keys of that algorithm or length |
| *Operation Not Supported* | The backend joins none |

The software plugin joins keys of AES and of 3DES. The PKCS#11 plugin and the KMIP bridge join none.

## A key the backend had

An object may be made of a key that was in the backend before the server. A client does
not ask for it: whoever runs the server does. What such an object says, and what it
does not know of itself, is in [`adopt.md`](adopt.md).

## A search

*Locate* (KMIP 2.0, section 6.1.27; 2.1, section 6.1.28; 3.0, section
6.1.34) answers the identifiers of the objects that have every attribute
the request names, the most recently created first
([decision 0021](decisions/0021-locate-a-search-in-the-catalogue.md)).

- **A client finds what it may see**: its own objects. The others are not
  found and not counted, and *Located Items* is the number of its own.
- **Any attribute of the table above can be asked**, and *Unique
  Identifier*, *Object Type* and *State*. One this server keeps of no
  object is refused, *Invalid Attribute*.

| What is asked | What is found |
|---|---|
| No attribute | Every object |
| A text, a number, an enumeration, a boolean | The objects that have exactly that value. A *Name* is found by its text |
| A vendor attribute | The objects that have one with that *Vendor Identification*, that *Attribute Name* and that value, of that type: an *Integer* 1 is not a *Boolean* true |
| A date once | The objects with that very date |
| A date twice | The objects whose date is between the two, both included |
| The largest date there is | Nothing is asked: "it is equivalent to an undefined attribute" |
| *Cryptographic Usage Mask* | The objects whose mask has every bit asked for, and any other |
| *State* | The objects that are in that state now, as *Get Attributes* says it in the version of the request: the dates count ("The state") |
| A structure (*Link*, *Digest*, *Alternative Name*...) | The objects that have the whole structure |
| *Usage Limits* | *Feature Not Supported* |

| Field of the request | What it does |
|---|---|
| *Maximum Items* | The most identifiers to answer. The server has a most of its own, 1000 unless the operator says another ([`configuration.md`](configuration.md)), which is also what it answers without this field |
| *Offset Items* | How many of the first to leave out: the next page |
| *Storage Status Mask* | Without it, only objects that are not destroyed. With *Destroyed Storage*, the destroyed ones; with both, all. This server archives nothing |
| *Object Group Member* (2.x) | *Fresh*, with an *Object Group*: the members of the group no *Get* has served. *Default*: *Feature Not Supported* |
| *Object Class Mask* (3.0) | Without it, or with *User*, the objects of the client. With *System*, the users, groups and credentials it made, for [who may see them](configuration.md#users-made-by-kmip); for anybody else, nothing |

- ***Located Items*** is how many objects the whole search finds,
  whatever the page. The server counts up to a number, 10000 unless the
  operator says another, and a search that finds more does not say it.
- **Pages do not overlap**, and an object that is created or removed
  between two of them moves the ones after it by one.
- **The *ID Placeholder*** is the object found, if it is one. With more,
  or none, it is emptied, and an item that follows in the batch and
  names no object fails.

## A client that listens

A client asks for the changes of its objects on the connection it has. It sends
*Set Endpoint Role*, and from its answer on the server asks and the client
answers ([decision 0069](decisions/0069-the-baseline-server.md)). It is what
`Client::serve` of `kmipkit` does. A request that came with a
[ticket](configuration.md#tickets) is refused, *Permission Denied*.

1. The server sends *Query*, to know what the client does. To a client that does
   neither *Notify* nor *Put* it sends *Set Endpoint Role* back, and the
   connection is as it was.
2. For each change that is saved it sends:
   - ***Notify***, if an attribute of an object is another: the attributes that
     changed, with the values they have now, and the names of those that are gone.
     It needs the permission `GetAttributes`.
   - ***Put***, when a *Re-key* or a *Re-key Key Pair* made an object that
     replaces another: the new object, and the identifier of the old one. It needs
     the permission `Get`, and what a *Get* would refuse is not sent: a key that is
     *Sensitive* or not *Extractable*. As a *Get*, it leaves the object not *Fresh*.
   Of an object the client may not see it says nothing. Each has its line in the
   audit trail, *Notify* or *Put*, with the name of the client.
3. When there is nothing to say for a third of `limits.idle_timeout_seconds` it
   sends *Discover Versions*. A client that does not answer is let go.

A client that is asked for a user and its password gives them with the *Set
Endpoint Role*. It is let go when the file is read again and that user is not there,
or has another password. A user [made by KMIP](decisions/0070-users-made-by-kmip.md) is
looked for before each message: it is told what its groups may see, and is let go once it
is destroyed, or its name has another password or certificate. Any client that listens is let go when its certificate
expires.

The connection does not get its role back but in the first case: a client that
wants to ask opens another. **Nothing is kept for a client that is not
listening**: one that connects again reads what it wants to know. The server
closes the connection when a change may have been missed: a thousand messages
wait for that client, the catalogue does not answer, or it was not read for nine
minutes.

With [several nodes](nodes.md) it hears of what is changed through any of them
([decision 0084](decisions/0084-the-listeners-of-several-nodes.md)). A node asks PostgreSQL for it
once a second, however many listen to it, and not at all when nobody does.

What is not told:

- That an object was made, but for one that replaces another, and that one was
  removed by *Obliterate*.
- A state that changes because a date came: nothing is written then.

The two values of the *Endpoint Role* are the same to this server: either
exchanges the roles.

## What it does not do yet

- No change of an attribute the backend keeps that has several values.
- *Delete Attribute* of a link of KMIP 3.0 by a reference to its kind:
  it is deleted by its value.
- No key is replaced by itself when a date comes: a client that asks for it, with *Rotate
  Automatic* and a *Rotate Interval*, is refused.
- A key that exists is not split, and there is no *Split Key Method* but *XOR*.
- No lease: *Obtain Lease* is not there, and *Lease Time* is only read.
- No key on another curve than those that [the server reads](#the-formats-of-a-key) is converted, nor
  registered if it is private. No private key but of RSA, of DSA, of EC, of Ed25519 and of
  ML-KEM is registered. On a curve of Brainpool or secp256k1, only if the operator turns it on: *Feature Not Supported*.
- The public half of a registered private key is not an object: a client
  registers it too, if it wants it.
- No key is wrapped with its attributes nor with a *MAC/Signature* of KMIP, and no symmetric one
  with AES Key Wrap; no secret datum is wrapped at all.
- A certificate is not checked: its dates, its chain and its signature
  are not looked at. Nor is a public key that is not of RSA, of DSA, of
  ML-KEM or of those curves matched with its algorithm and its length, nor a private key with the
  public key a *Link* names.
- A search by a part of a structure, such as a *Link* without its type,
  and a search by *Usage Limits*.
- The 3.0 transition to Deactivated by a *Usage Limit*.
- No task takes a date to a backend that keeps *State*.
