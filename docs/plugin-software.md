# The software plugin

The software plugin (`plugins/kmipkit-plugin-software`) is the plugin with
which the server keeps the keys itself. It needs nothing else: no HSM and
no other server. It is the plugin a person tries first, and the one a
laboratory uses.

## What it does not protect

**This plugin is not an HSM.** Read this before a key that matters goes
into it.

- **Who has the master key file and a copy of the catalogue, of any date,
  has every key that copy holds.** The administrator of the machine is one
  such person. So is any process of the user the server runs as.
- **A destroyed key is not erased from an old backup.** To destroy a key
  is, for this plugin, that the server forgets its reference. A copy of
  the catalogue made before still holds the key, encrypted, and the master
  key still opens it. The one way to take destroyed keys out of old
  backups is to [replace the master key](#replacing-the-master-key) and
  destroy the old file. **A copy that is restored has them again**, and
  nothing shows it ([`backup.md`](backup.md#what-the-comparison-says-now)).
- **Who can write the catalogue can make the server use a key for them.**
  The seal ties a key to the identifier of its object, and to nothing
  else: not to its owner, its state or its usage mask, which are in the
  catalogue in the clear. The seal protects from someone who reads a copy
  of the catalogue, not from someone who changes the live one.
- **The seal does not protect a registered secret that can be guessed.** The
  catalogue has the *Digest* of each object, as KMIP asks: the SHA-256 of its
  material, with no key. Who reads a copy can try passwords against it. A random
  key is not affected; a *Secret Data* or an *Opaque Object* with a password or a
  short text is. Do not register one, or look after the copies as if they had it
  in the clear ([`threat-model.md`](threat-model.md#somebody-who-reads-a-copy-of-the-catalogue)).
- **The keys are in the memory of the server while it uses them.** The
  plugin erases its copies when it drops them, and not before. The server
  has no core dumps, but its memory is not locked: swap can hold a key. Turn
  it off on a machine that matters
  ([`installation.md`](installation.md#a-server-that-is-not-a-lab)).
- **If the master key is lost, every key is lost.** There is no other copy
  and no way back.
- **3DES and ECB are here because the KMIP profiles ask for them**, and
  neither is a cipher to choose today. 3DES has a block of 64 bits: after
  some tens of gigabytes under one key, equal blocks appear. ECB shows
  which blocks of the data are equal. The plugin does both when a request
  asks, the same as any other cipher, and never by itself. **Nothing turns
  them off**: the plugin has no setting for it, and the server has none
  yet. A client that may encrypt may encrypt with them.
- **A 3DES key that is registered is taken as it comes.** If its first and
  second part are equal, or its second and third, what it does is single DES,
  with a key of 56 bits, and the object still says 168. NIST SP 800-67 does
  not allow such a key, and an OASIS test case registers one
  (`TC-STREAM-ENC-2`), so the server does not refuse it: **whoever registers
  3DES keys has to check them**.

What an attacker gets in each case is in
[decision 0016](decisions/0016-the-reference-and-the-master-key-of-the-software-plugin.md).

## In a process of its own

It is compiled into the server, and it can also run apart, as another user:
the program `kmipkit-plugin-software`, of the package
`kmipkit-plugin-software-process`. Then the master key is of that user and
is not in the memory of the server. The keys a client asks for still cross
it. All that is above holds: this is not an HSM either.

It is installed as any other
([`installation.md`](installation.md#with-systemd)): copy the unit of the
example plugin, and change its name. It needs no `StateDirectory=`. The
paths of the master keys in its settings are whole, and the files belong to
its user. **The catalogue is the same either way**: the name of the plugin
is `software` in both.

The server has then [limits of its
own](configuration.md#how-far-the-server-goes-with-it) for the plugin, with the
same defaults as `max_message_bytes` and `max_concurrent` below: to raise one of
these, raise the other too.

## How it keeps a key

The plugin stores nothing. A key is **inside its reference**: its bytes,
encrypted with AES-256-GCM under a master key. The server keeps the
reference in the catalogue, as it does for every plugin. The master key is
in a file.

The seal is bound to the identifier of the object. A reference copied onto
another object of the catalogue does not open, and neither does one with a
byte changed.

All the cryptography is OpenSSL's. None is written in the plugin.

## The master key file

A master key is 32 random bytes, written in a file as **one line of 64
hexadecimal digits**. Only its owner may open the file: the plugin refuses
a file that its group or anyone else can read or write, as the server
refuses its other secret files.

**The plugin never makes a master key when it opens.** A file that is
missing is an error: a new key in its place would open none of the keys
the catalogue holds already, and nobody would know until a key was needed.
A master key is made on purpose, in one of two ways:

- By the operator, with OpenSSL:

  ```sh
  (umask 077; openssl rand -hex 32 > /etc/kmipkit-server/master-1.key)
  ```

- By the server, with the command made for it, which calls
  `kmipkit_plugin_software::create_master_key_file`. It makes the file
  for its owner only and never writes over a file that is there:

  ```sh
  kmipkit-server create-master-key /etc/kmipkit-server/master-1.key
  ```

**Keep a copy of the file, and never beside the copies of the catalogue.**
Without the file the catalogue opens no key. With the file, any copy of
the catalogue opens all of its keys.

The file is read once, when the plugin opens. The key is then in the
memory of the server until it stops.

## Settings

The server gives a plugin its settings as JSON text: they are the block
`plugin.settings` of its configuration file, written in YAML
([`configuration.md`](configuration.md)). The server takes a `file` that
does not start at the root from the folder of that file, and gives the
plugin the whole path. Every setting but the
first two has a default. A name that is not in this table is an error, and
so is a value out of its range: the plugin does not open
(`BadSettings`). No error quotes a value.

| Setting | Default | Range | What it is |
|---|---|---|---|
| `master_keys` | none: it must be given | at least one | The master keys the plugin opens references with. Each is a `number`, from 1, and a `file`, as a path from the root. Two keys cannot have the same number, and the same key cannot be under two numbers |
| `seal_with` | none: it must be given | one of the numbers | The master key that seals new references |
| `max_concurrent` | 64 | 1 to 1024 | How many calls the plugin takes at the same time |
| `max_message_bytes` | 16777216 (16 MiB) | 1 to 1073741824 | The largest data of one call. The server answers *Server Limit Exceeded* to more |
| `max_streams` | 256 | 1 to 65536 | How many long data in pieces may be half way at the same time |
| `stream_idle_seconds` | 60 | 1 to 86400 | How long a long data in pieces waits for its next piece before the plugin forgets it |

```json
{
  "master_keys": [{ "number": 1, "file": "/etc/kmipkit-server/master-1.key" }],
  "seal_with": 1
}
```

**A number is of one key for ever.** A reference says the number of the
key that sealed it, and nothing else about it. Give a new key a number that
was never used.

The settings hold no secret. They are read when the server starts: a
change needs a new start.

## Replacing the master key

1. Make a new master key file, as above.
2. Add it to `master_keys` with a new number, and write that number in
   `seal_with`. Leave the old key in the list. Start the server again.
3. From now on, a new key is sealed with the new master key. The old
   references still open, with the old master key, and they stay as they
   are: **this version of the server does not seal them again.** The
   plugin can give a new reference of a key (`refresh_ref`), and the
   server does not ask for it yet.
4. **Leave the old master key in `master_keys`** as long as one key that
   was made before step 2 is in the catalogue. Take it out, and every one
   of those keys answers *General Failure*.

A reference whose master key is not in the settings does not open: the
call answers `Unavailable`, and the key is not said to be destroyed. Put
the old key back in the settings and it opens again.

**Never destroy the old file while a key sealed with it is in the
catalogue, or in a copy of the catalogue that may have to be restored.**
Destroy it, and those keys are closed for ever.

**If a master key file may have been copied by someone**, replacing it is
not enough. Whoever has the old file opens every copy of the catalogue
made before step 4. The keys themselves must be replaced.

**One master key seals at most 2^32 references**, counting every key
created or imported and every reference made again. It is the limit of
NIST for AES-GCM with a random nonce. A laboratory never gets there; a
server that makes a thousand keys a second gets there in fifty days. The
plugin cannot count them, because it stores nothing: replace the master
key before.

## What it does

| What | Kinds |
|---|---|
| Creates and imports symmetric keys | AES of 128, 192 and 256 bits; 3DES of 168 bits (three keys, 24 bytes), and of 112 bits (two keys, 16 bytes), to keep and to wrap alone; ChaCha20 and ChaCha20-Poly1305 of 256 bits |
| Creates and imports keys of a MAC | HMAC with SHA-224, SHA-256, SHA-384 and SHA-512, and with the four of SHA-3, of 112 to 4096 bits, in whole bytes |
| Imports | Secret data and opaque objects, of at most 65493 bytes |
| Makes key pairs | RSA of 2048, 3072 and 4096 bits; EC on P-224, P-256, P-384, P-521, those of Brainpool r1 of 256, 384 and 512 bits, and secp256k1; Ed25519; ML-KEM-512, ML-KEM-768 and ML-KEM-1024, if its OpenSSL is 3.5 or later |
| Imports private keys | RSA, DSA, EC on the same curves, Ed25519, and ML-KEM with that OpenSSL, as PKCS#8, which is the format of the contract. It answers the public key of each |
| Signs and verifies | See "What it signs with". Whole data, long data in pieces, or a digest |
| Makes and verifies MACs | See "What it signs with". Whole data, or long data in pieces |
| Shares secrets | `RSASVE` with RSA of 2048 to 8192 bits, and `DHKEM` on P-256, P-384 and P-521: see [`crypt.md`](crypt.md#a-secret-to-share). And ML-KEM, with OpenSSL 3.5 or later: [its warning](crypt.md#a-secret-to-share) is for whoever uses it |
| Exports | Any of them, in the clear, if it was made to leave. One with a `KeyUsage` that is not of data nor of signatures leaves only wrapped |
| Wraps and unwraps | See "[Key blocks](#key-blocks)" |
| Encrypts and decrypts | See the table below. Whole data, or long data in pieces |
| Decrypts with a private key | RSA of 1024 to 8192 bits, with *OAEP*: SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512, any of them for the mask (MGF1), and a label (*P Source*). Whole data |
| Gives random bytes | From the generator of OpenSSL |
| Makes a reference again | After the master key was replaced |

It decrypts nothing with *PKCS1 v1.5*
([decision 0079](decisions/0079-hash-random-and-rsa-that-encrypts.md)). It
keeps a DSA key and gives it back, and that is all. A PKCS#8 is opened with OpenSSL when
it is imported, and must be a key of the algorithm and the size the
server says: what is not is refused, `BadParameters`. It keeps no labels, no
states and no list of its keys: it stores nothing, and the catalogue is
the only place where a key is.

| Key | Mode | Padding | IV or nonce | Tag |
|---|---|---|---|---|
| AES | ECB | none or PKCS5 | none | none |
| AES | CBC | none or PKCS5 | 16 bytes | none |
| AES | GCM | none | 1 to 128 bytes; the plugin chooses 12 | 12 to 16 bytes; 16 if not said |
| 3DES | ECB | none or PKCS5 | none | none |
| 3DES | CBC | none or PKCS5 | 8 bytes | none |
| ChaCha20 | none | none | 8 or 12 bytes; the plugin chooses 12 | none |
| ChaCha20-Poly1305 | none, or AEAD | none | 12 bytes | 12 to 16 bytes; 16 if not said |

- **To encrypt with no IV**, the plugin chooses a random one and gives it
  back. To decrypt, the IV must come in the request.
- **The same IV twice with one key** breaks GCM, ChaCha20 and
  ChaCha20-Poly1305. A client that gives the IV itself must never repeat
  one. The plugin cannot know: it does not remember the IVs it saw.
- **ChaCha20 with a nonce of 8 bytes** is the first form of the cipher, and
  with 12 bytes the one of RFC 8439. The counter starts at zero in both.
- **With no padding**, the data of ECB and CBC is whole blocks.
- **A mode the plugin lacks** (CTR, CFB, XTS and the others) and the
  parameters that say how to build an IV or where to start a counter are
  refused: `UnsupportedParameters`.
- **Long data in pieces** takes its parameters, its IV and its additional
  data with the first piece. The tag to check comes with the last. A piece
  that is refused ends the long data, unless it is about another key. To
  decrypt in pieces with GCM or ChaCha20-Poly1305 gives each piece back
  before the tag is checked. The server keeps those pieces, and a client
  gets none of them until the tag has verified ([`crypt.md`](crypt.md)).

## Key blocks

It wraps and unwraps in the four forms of the contract ([`objects.md`](objects.md#wrapped-keys)).

| Form | The key that wraps | The keys it wraps |
|---|---|---|
| Key block of ASC X9.143, version D (ISO 20038) | AES of 128, 192 and 256 bits | AES and 3DES |
| Key block of ASC X9.143, version B | 3DES of 112 and 168 bits | AES and 3DES that are not stronger |
| RSA with *OAEP* | A public key of 2048 bits or more | AES and 3DES |
| *AES Key Wrap with Padding*, over PKCS#8 | AES of 128, 192 and 256 bits | Private keys: of RSA of less than 7680 bits, on P-256 and of Ed25519 with any; those that are stronger, with a longer one |
| As it keeps it | The master key | Any that it keeps |

- **It opens the examples of the standards**: those of TR-31:2018, sections A.7.2.2, A.7.3.2 and
  A.7.4; of X9.143:2021, 8.1 and 8.4.2; of ISO 20038:2017, B.3; and of RFC 5649, section 6. The versions A and C, which
  X9.143 withdrew, are refused.
- **A key is not wrapped under a weaker one** (NIST SP 800-57 Part 1 Rev. 5, section 5.6.1): AES of
  256 bits is not under AES of 128 nor under 3DES. *Unsupported Cryptographic Parameters*.
- The length of a block says the algorithm of its key, and not how long the key is: what fills is
  random.
- **A key made with a `KeyUsage` that is not of data (`D`) nor of signatures (`S`) never leaves in the
  clear**, and its *Digest* is not said. A key with any `KeyUsage` has a `KeyCheckValue`: five bytes of the CMAC of zeros with AES, and three of zeros encrypted
  with 3DES.
- **3DES with two keys, of 112 bits, encrypts nothing here.** NIST SP 800-131A Rev. 2, section 2,
  disallows it. It is kept and wrapped, for whoever has to move those that are left. The
  *Cryptographic Length* is 112, and its bytes are 16.
- **As it keeps it**, a key is its reference with no owner: whoever has it needs this plugin and the
  same master key. If the master key was replaced, the old one has to be in the settings for it to come
  back.

> [!WARNING]
> **Whoever has the file of the master key opens every key that left as the plugin keeps it.**
> Replacing the master key does not change those that are out.

## What it signs with

| Key | Signs | Verifies | How |
|---|---|---|---|
| RSA | 2048 to 8192 bits | 1024 to 8192 bits | *PKCS1 v1.5*, and *PSS* with MGF1 |
| EC | P-224, P-256, P-384, P-521, Brainpool r1 of 256, 384 and 512 bits, secp256k1 | The same | ECDSA. The signature is the DER of its two numbers |
| Ed25519 | Yes | Yes | Whole data, with no hash said (FIPS 186-5) |

**The server asks for the curves of Brainpool and secp256k1 only if [`key_pairs.other_curves`](configuration.md#key_pairs-what-create-key-pair-may-ask) has them.**

- **The hashes** are SHA-224, SHA-256, SHA-384 and SHA-512, the four of SHA-3 of the same lengths, and to verify
  SHA-1 too. The mask of PSS takes the same ones.
- **To verify with PSS**, if the request does not say the length of the salt
  it is read in the signature, and if it does not say the hash of the mask
  that of the data is tried, and then SHA-1, which is what KMIP writes as
  the default.
- **Any hash goes with any curve.** One as long as the curve is the usual:
  SHA-256 with P-256, SHA-384 with P-384, SHA-512 with P-521.
- **All the rest is refused**, `UnsupportedParameters`: Ed448, DSA,
  other curves, MD5, and what KMIP 3.0 adds
  ([decisions 0033](decisions/0033-key-pairs-and-signatures.md) and [0119](decisions/0119-more-curves-and-sha-3.md)).

**Its MACs** are HMAC with SHA-224, SHA-256, SHA-384 and SHA-512, and with the four of SHA-3. A key of
one of them makes that one alone, and a key of a cipher makes any. A MAC is
compared in constant time, and whole: one cut short is wrong. HMAC with
SHA-1 or MD5 is refused, `UnsupportedParameters`
([decision 0034](decisions/0034-macs.md)). A key of AES or of 3DES makes a CMAC and a CBC-MAC
too, if the *Block Cipher Mode* says it, whole or cut to the *Tag Length*
([decision 0113](decisions/0113-macs-of-a-block-cipher.md)): with the known answers of NIST SP 800-38B
and of FIPS 113. Of ISO 9797-1 it has algorithm 1 alone.

## What it derives

[Every method](crypt.md#a-key-made-of-another) of *Derive Key* that the server has, with the hashes of SHA-2 and SHA-3
([decision 0115](decisions/0115-derive-key.md)). What each gives is that of the published examples of NIST SP 800-108 (the
counter mode), RFC 5869, RFC 7914, ASC X9.24-1 and X9.24-3 for the initial key, and of the library `pyemv` for the options A and B and the
session of EMV. For the rest there is none at hand.

A key of 3DES of 112 bits derives those of payments, which have no other size, and makes nothing by *ENCRYPT* nor by CMAC: NIST SP 800-131A
Rev. 2 lets it protect nothing.

## What it joins

[A key in parts](objects.md#a-key-in-parts), of AES and of 3DES ([decision 0121](decisions/0121-a-key-in-parts.md)). A part leaves in a key block alone, and is used for nothing: a call that would is refused. What is joined has its parity set, if it is of 3DES, and
two parts with the same bytes, or a key of 3DES with the same key of DES twice, are refused.

## What it answers when it refuses

| Kind | When |
|---|---|
| `BadSettings` | The plugin does not open: settings that cannot be, or a master key file that is missing, open to others or not a master key |
| `Denied` | The reference does not open for this object: it is of another object, or it was changed |
| `Unavailable` | The master key that sealed the reference is not in the settings. Also, a call that arrives after its deadline |
| `KeyNotFound` | The reference is not one of this plugin |
| `NotExtractable` | The key was made to stay |
| `CryptoFailure` | The data did not encrypt or did not decrypt, or a wrapped key does not open |
| `BadParameters` | Parameters that cannot be: an IV of a wrong length, a tag where there is none, a mode for a key that has none. Also, long data that is not known, ended or waited too long |
| `UnsupportedParameters` | What the plugin does not do: a key, a mode or a padding it lacks |
| `NoSpace` | Material too large for a reference, data larger than `max_message_bytes`, or `max_streams` long data half way already |

**A decryption that fails says that it failed, and nothing more.** A wrong
tag, a wrong padding and a wrong length give the same kind and the same
words. So does everything that can be wrong in OAEP, and OpenSSL looks at its
padding in constant time. A client that can ask to decrypt in CBC still learns whether the
padding was right, because the answer is an error or not: it is the nature
of CBC with padding. Use GCM or ChaCha20-Poly1305.

No error and no log of the plugin holds key material, a master key or a
reference.

## Running its tests

```sh
cargo test -p kmipkit-plugin-software
```

They need nothing but OpenSSL. They run the checker of the contract, the
known answers of the OASIS test cases (`CS-BC-M-*-30`, with
`TC-STREAM-ENC-2-30` and `TC-STREAM-ENCDEC-1-30`) and the tests of the
seal and of the master key.
