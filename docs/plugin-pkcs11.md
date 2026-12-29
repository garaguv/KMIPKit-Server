# The PKCS#11 plugin

The PKCS#11 plugin (`plugins/kmipkit-plugin-pkcs11`) keeps the keys of the
server in a token: an HSM, or what speaks as one. The keys are made in the
token, are used in it, and never leave it.

## What was tried, and what was not

**It is tried with SoftHSM 2.6.1, in every change.** SoftHSM is a program: it
protects no key as an HSM does. Nobody has tried this plugin with an HSM, and
it claims none.

| | Tried with SoftHSM 2.6.1, in the continuous integration | Not tried |
|---|---|---|
| Tokens | SoftHSM | **Any HSM**, a smart card, a token in the network |
| Contract | The first fourteen checks, in the process and through it, and the endurance part with a token that is taken out and put in again. One is not declared: the plugin keeps no states | |
| Ciphers | AES and 3DES, each mode of the table below, against OpenSSL, whole and in pieces | |
| Signatures | RSA of 2048 and 3072 bits, and the three curves, verified by OpenSSL | RSA of 4096 bits and more. PSS with a mask of another hash: SoftHSM refuses it |
| MACs | The four HMAC, against OpenSSL | |
| RSA-OAEP | With SHA-1, of data OpenSSL encrypted | With SHA-2: SoftHSM refuses it. So its settings have `oaep_hashes: [SHA-1]` |
| The IV of a token that chooses its own | With a library that does so on purpose: it writes over the one it is given, wants zeros, says nothing, or writes it when the data ends | One that really does |
| A token that refuses a template for an attribute its keys do not have | With a library that refuses it on purpose, in front of SoftHSM | One that really does |
| A library that cannot change a key, with `change_uses: false` | With a library that says so on purpose, in front of SoftHSM: the checker of the contract passes | One that really does |
| The token is taken out and put in again | With a library that says so on purpose, in front of SoftHSM | A real one, pulled out |
| An answer that is lost, a device that fails | The same | The errors of a real device |
| A library that is lost, and has to be started again | With a library that says so on purpose, in front of SoftHSM and of a token in memory: under a creation, a destruction, a change and long data, with many calls at once | One that really loses its connection |
| A library that hangs while it is started again | With one that does so on purpose, in front of the token in memory: the process ends | One that really hangs |
| A token that signs with PSS only together with the hash | SoftHSM, behind a library that says that it has no `CKM_RSA_PKCS_PSS` | One that really has no other |
| A wrong PIN, a PIN that is locked or in its last try | Wrong: SoftHSM, which never locks. The other two: the flags, set on purpose | A token that locks |
| A library of one thread | With a library that says so on purpose | One that really is |
| A login that another part of the process ends | SoftHSM | |
| The process of the plugin, killed under its clients | SoftHSM: no key without its object, and none lost | |
| A token that is full | | `CKR_DEVICE_MEMORY` is `NoSpace`, as written |
| A token that does not say what a key was before | With a library that does not have `CKA_ALWAYS_SENSITIVE` or `CKA_NEVER_EXTRACTABLE` on purpose, in front of SoftHSM and of the token in memory | One that really does not have them |
| A library that hangs in a call, or crashes | | See [below](#what-happens-when) |
| PKCS#11 3.0 and later | | The plugin uses what 2.40 has. So it shares no secrets, and the server does not offer *Encapsulate* and *Decapsulate* with it: `C_EncapsulateKey` and `C_DecapsulateKey` are of 3.2, and no token that has them was at hand to try them with. It has no ML-KEM yet either, for the same reason: neither its key pairs nor its keys |

[`conformance-pkcs11.md`](conformance-pkcs11.md) has the OASIS cases and the
battery of KMIPKit with this plugin.

**Before a token that matters**, play the checker against one of its
partitions with no keys: `kmipkit-server check-plugin` makes keys and destroys
them ([`configuration.md`](configuration.md#a-plugin-in-another-process)).

## What it does

It asks the token for its mechanisms when it opens, and declares what the
token says and nothing more. This is what it can ask for:

| What | Kinds | Mechanisms of the token |
|---|---|---|
| Creates and imports AES keys | 128, 192 and 256 bits | `CKM_AES_KEY_GEN` |
| Creates and imports 3DES keys | 168 bits, three keys | `CKM_DES3_KEY_GEN` |
| Creates and imports keys of a MAC | HMAC with SHA-224, SHA-256, SHA-384 and SHA-512, from the length of the hash to 4096 bits | `CKM_GENERIC_SECRET_KEY_GEN` |
| Makes pairs | RSA of 2048, 3072 and 4096 bits; EC on P-256, P-384 and P-521 | `CKM_RSA_PKCS_KEY_PAIR_GEN`, `CKM_EC_KEY_PAIR_GEN` |
| Imports private keys | RSA of 2048 to 8192 bits; EC on the same curves | |
| Encrypts and decrypts | AES in ECB, CBC and GCM; 3DES in ECB and CBC. CBC with PKCS5 or with no padding | `CKM_AES_ECB`, `CKM_AES_CBC`, `CKM_AES_CBC_PAD`, `CKM_AES_GCM`, `CKM_DES3_ECB`, `CKM_DES3_CBC`, `CKM_DES3_CBC_PAD` |
| Signs | RSA with *PKCS1 v1.5* and *PSS*, and ECDSA, with SHA-2 | `CKM_RSA_PKCS`, `CKM_RSA_PKCS_PSS` or `CKM_SHA256_RSA_PKCS_PSS` and those of SHA-384 and SHA-512, `CKM_ECDSA` |
| Makes and verifies MACs | HMAC, with the key of that MAC | `CKM_SHA224_HMAC` and the others |
| Decrypts with a private key | RSA-OAEP, with SHA-1 and SHA-2 as far as the token has them. *PKCS1 v1.5* is refused | `CKM_RSA_PKCS_OAEP` |
| Verifies signatures | With OpenSSL, as [the software plugin](plugin-software.md#what-it-signs-with) | None |
| Gives random bytes | Of the token. One with no generator does not offer them; what the plugin needs itself, for a `CKA_ID` and an IV, it then takes from OpenSSL | `C_GenerateRandom` |

A key that is not in this table, or that the token said it does not make or
cannot use, is refused (`UnsupportedParameters`), and the token is not asked: a pair of
RSA of 2560 bits, or a pair on a curve the token makes and does not sign
with.

**What it does not do**, and why:

| What | Why |
|---|---|
| *Get* of a key, in any format | It does not leave the token. *Not Extractable* |
| The *Digest* of a key the token made | The token does not say it, and the object has no *Digest*, as KMIP allows (2.1, section 4.21). A key that is registered has it, and so has the public key of a pair |
| *Register* and *Import*, unless `import` is on | [See below](#bringing-a-key-from-outside) |
| Secret data and opaque objects | The token would keep them and hold them to nothing |
| RSA of less than 2048 bits, DSA, Ed25519, ChaCha20 | Not asked for, though a token may have them ([decision 0035](decisions/0035-the-pkcs11-plugin.md), point 4) |
| ECB with PKCS5 | PKCS#11 has no mechanism that pads ECB |
| To sign with PSS and a salt of 0 bytes | Not asked for: the same data would always have the same signature. One that somebody else made is verified |
| An HMAC with an AES key | A token takes a key made for it. Create one with *Cryptographic Algorithm* `HMAC-SHA256` |
| A key with a use such as *Certificate Sign*, *CRL Sign* or *Key Agreement* | PKCS#11 has no attribute for it, so the token could not hold the key to it |
| States | PKCS#11 has none. The server keeps them, and does not use a key that is not *Active* |

In every other thing (the lengths of an IV and of a tag, the hashes, the
longest salt) it asks and refuses the same as the software plugin.

### The parameters

- **With no IV, the plugin asks the token for random bytes** and answers the
  IV. An HSM that chooses its own for GCM writes it over the one it is given:
  the plugin answers that one. If the request gave an IV and the token used
  another, the answer is an error.
- **Some HSMs take only zeros for the IV of GCM**, which means that they choose
  it. When a token refuses the random bytes, and only if the request gave no IV,
  the plugin asks once more with zeros, and answers the IV the token wrote. If
  the zeros are still there, the data may be encrypted with them, and two
  messages with one IV break GCM: the answer is an error, and what was
  encrypted goes nowhere.
- **Long data in GCM needs a token that keeps the IV it was given.** The client
  is told the IV with the first piece. If the token has written another by the
  end of a later one, that piece is an error, and there is no tag. Such a token
  encrypts whole data only.
- **The tag of GCM** is at the end of the ciphertext in PKCS#11, and apart in
  KMIP: the plugin cuts it and puts it back.
- **PSS** needs its hash, its salt and its mask from the request or from the
  attributes of the key. SoftHSM takes the mask with the hash of the data
  and no other.
- **A token may have PSS only together with the hash** (`CKM_SHA256_RSA_PKCS_PSS`, and
  no `CKM_RSA_PKCS_PSS`). It then signs data, whole or in pieces, and hashes it
  itself. A digest the client made is refused (`UnsupportedParameters`), and so is
  SHA-224. Long data takes one of the `max_streams` with a session of the token.
  `check-plugin` says it in a note of its check 12.
- **OAEP** has MGF1 with SHA-1 for the mask unless the request says another,
  which is what KMIP says. PKCS#11 has no way to ask a token which hashes it has:
  **write them in `oaep_hashes`** before anybody encrypts for its keys. `check-plugin`
  fails, and says why, if it finds that one is missing.
- **A signature of a curve** comes from the token as two numbers one after the
  other. The client gets the DER of the two, as from the software plugin.
- **A MAC to verify** has to be whole: the plugin looks at its length, and the
  token compares it.

## Where a key is, and how it is found

| In KMIP | In the token |
|---|---|
| The *Unique Identifier* | `CKA_LABEL`, as text |
| | `CKA_ID`: `KMIPKit`, a byte with the MAC the key is for, or 0, and 16 random bytes |
| The *Cryptographic Usage Mask* | `CKA_ENCRYPT`, `CKA_DECRYPT`, `CKA_SIGN`, `CKA_VERIFY`, `CKA_WRAP`, `CKA_UNWRAP`, `CKA_DERIVE` |
| The algorithm of a key of a MAC | `CKA_ALLOWED_MECHANISMS`, with that one. In a token that does not have it, the `CKA_ID` alone |
| A private key | Two objects, `CKO_PRIVATE_KEY` and `CKO_PUBLIC_KEY`, with the same label and `CKA_ID` |

The catalogue has the serial number of the token, or its label, and the `CKA_ID`,
never a slot. A token that is moved to another slot, or put in another machine with
its serial number, is the same token.

**Do not change the label nor the `CKA_ID` of a key with another tool.** The
server would not find it, or would refuse to use it: *Permission Denied*. A
label is how the server finds what was left half done.

**The keys the token had can be used too**, once they are
[adopted](adopt.md). A token does not know the state of a key: whoever adopts it says
it. A key without a label, or whose label is not text, is left out.

**Every key it makes is sensitive and not extractable.** The plugin asks for it, and
then reads it from the token. A key that is not so is destroyed, and the
creation is refused.

**A key it makes also has to say that it never could leave the token**
(`CKA_ALWAYS_SENSITIVE` and `CKA_NEVER_EXTRACTABLE`). A token that does not have those
two attributes makes no key, unless [a
setting](#a-token-that-does-not-say-what-a-key-was-before) takes them without that.

**A key does what was asked, and nothing else.** The uses are read from the token
too. If it gave the key one more, or one less, the key is destroyed and the
creation is refused.

**A token may refuse a whole template for one attribute** that its keys do not have:
that a key on a curve does not decrypt, or that a public object is not
`CKA_PRIVATE`. The plugin then asks once more without what only says no to a
thing that kind of key never does. It never leaves out what holds the key in the
token, and reads the uses as above.

**In a token with no `CKA_ALLOWED_MECHANISMS`, the plugin holds a key to its MAC,
and the token does not.** The server cannot make another HMAC with it. A program
with the PIN can.

**Who has the PIN can use every key of the token**, and destroy it, with any
program. The PIN protects from who has the machine and not the PIN. An
attacker who gets into the process of the plugin uses the keys while they are
there, and does not take them.

### A token that is several devices

Some makers give several devices as one token: a group with the same keys in each.
Its serial number may be that of the device that answers, and change when one is
replaced. The catalogue has that number in every reference, so to the server
every key would be gone. **Ask the maker what the number is before the first key.**

With `known_by: label`, the catalogue has the label in its place, and the serial
number is not looked at.

- When it opens, and each time it finds the token again, exactly one token must have
  the label. If two do, it does not open.
- **The label cannot change**: with another, every reference is of another token.
- `serial` is not taken with it.

> [!WARNING]
> **Two groups with the same label are not told apart.** If the library is pointed at
> another one with that label, each key is not there, and a *Destroy* ends well: **the
> client is told that the key is destroyed, and it is still in the first group.** With
> the serial number that *Destroy* fails. Give each group a label of its own. If it
> ever happened, look at the list of the keys of the first group, and destroy there
> what the catalogue has as destroyed.

**A catalogue is of one of the two.** If the setting changes with keys made, each
of them is *General Failure*, and none is said to be gone nor is destroyed. Put it back.

### A token that does not say what a key was before

PKCS#11 has two attributes for it: `CKA_ALWAYS_SENSITIVE` and `CKA_NEVER_EXTRACTABLE`. In
a token that does not have one of them every creation is *Unsupported Cryptographic
Parameters*, and the log of the server says which one is missing.

With `accept_unknown_key_history: true`, a key that the token has just made for this plugin
is taken if the token says three things of it, read after it is made: that it was made there
(`CKA_LOCAL`), that it is sensitive, and that it is not extractable. A token that says that
the key could leave once is refused all the same.

> [!WARNING]
> **With this setting nobody can see whether a key was ever able to leave the token.** The
> plugin trusts that the token never lets `CKA_EXTRACTABLE` go back to true, nor
> `CKA_SENSITIVE` to false, which PKCS#11 forbids. If your token breaks that rule, a program
> with the PIN could take a key out, and nothing would show it. **The server still says
> *Never Extractable* of these keys in *Get Attributes***, and *Always Sensitive* of those
> that were asked to be sensitive, and here nobody can confirm either. Ask the maker of the
> token before you turn it on, and do not turn it on for a token that has the two
> attributes.

**A key that the plugin did not make is never taken from such a token**, with the setting or
without it, because nobody knows what it was before:

- *Register* and *Import* are refused, also with `import: true`.
- A key of another program is not in the list of keys, so it cannot be
  [adopted](adopt.md). The log of the plugin says how many were left out. The plugin
  knows its own keys by their `CKA_ID`, and a program with the PIN can write one like
  those: in such a token, adopt no key that you did not expect.

## Bringing a key from outside

*Register*, and *Import* like it, is refused unless the settings say `import: true`. **Think before
you turn it on.** A key that is registered was somewhere else first: in the
memory of the client, in a file, in the network and in the memory of the
server. The token protects the copy it has and none of the others. If an
audit asks whether the keys were made in the HSM, with `import` off the
answer is yes for each one.

With it on, a key that was brought says so in the token for ever:
`CKA_LOCAL`, `CKA_ALWAYS_SENSITIVE` and `CKA_NEVER_EXTRACTABLE` are false.
It does not leave again either.

## Settings

The block `plugin.settings` of the configuration of the server
([`configuration.md`](configuration.md#a-plugin-in-another-process)). A name
that is not here is an error, and so is a value out of its range.

| Setting | Default | Range | What it is |
|---|---|---|---|
| `library` | none: it must be given | a path from the root | The PKCS#11 library of the token, a `.so` of its vendor. It runs in the process of the plugin, beside the PIN. **Nobody but root and the user the plugin runs as may write it, nor any folder of its path**, links followed: else it is not loaded. A folder with the sticky bit, as `/tmp`, is not enough |
| `token` | none: it must be given | a text | The label of the token |
| `serial` | none | a text | Its serial number. Needed if two tokens have that label |
| `known_by` | `serial` | `serial`, `label` | By what the catalogue knows the token. [See below](#a-token-that-is-several-devices). **Do not change it with keys** |
| `pin_file` | none: one of the two | a path from the root | The file of the PIN, of the user of the plugin and mode 0600 |
| `pin_credential` | none: one of the two | a name | The credential of systemd that has the PIN |
| `import` | `false` | `true`, `false` | Whether *Register* and *Import* may bring a key to the token |
| `other_keys` | `true` | `true`, `false` | Whether the list of the keys of the token has those the plugin did not make, which is what [`adopt`](adopt.md) and [`compare`](compare.md) see. With `false`, only those with a `CKA_ID` of the plugin. It takes no right away: who has the PIN has every key |
| `change_uses` | `true` | `true`, `false` | Whether the token takes a change of the *Cryptographic Usage Mask*. Say `false` if its library has no `C_SetAttributeValue`. The server then keeps the change alone: it refuses a use that was taken away, and a use that was added is refused by the token. A program with the PIN has the uses the key was made with |
| `accept_unknown_key_history` | `false` | `true`, `false` | Whether a key the token has just made is taken though the token does not have `CKA_ALWAYS_SENSITIVE` or `CKA_NEVER_EXTRACTABLE`. [Read what you give up](#a-token-that-does-not-say-what-a-key-was-before) first |
| `sessions` | 8 | 1 to 512 | How many calls it takes at the same time, each with a session of the token. An HSM says how many it does well. Over 64, raise [`plugin.max_concurrent`](configuration.md#how-far-the-server-goes-with-it) too |
| `max_message_bytes` | 1048576 (1 MiB) | 1 to 67108864 | The largest data of one call. More is *Server Limit Exceeded*: long data goes in pieces. Over 16 MiB, raise `plugin.max_message_bytes` too |
| `max_streams` | 16 | 1 to 512 | How many long data may be half way at the same time. Each has a session of its own, but for signatures, which are hashed in the plugin |
| `stream_idle_seconds` | 60 | 1 to 86400 | How long a long data waits for its next piece before the plugin forgets it |
| `identity` | the serial number of the token, or its label with `known_by: label` | a text | Which token this is, for the server to refuse to start with another ([`plugin.backend`](configuration.md#the-backend-of-a-catalogue)). Write it if all your tokens have the same label: the name you give to the cluster |
| `restart_after_seconds` | 30 | 1 to 3600 | How long the token may be lost, with no call that finds it, before its library is started again. One that says itself that it is not initialized is started again at once. [See below](#when-the-library-is-lost) |
| `restart_limit_seconds` | 60 | 1 to 3600 | How long one start of the library may take. It counts too for the first, when the server opens the plugin, and for the end of the library when it is closed. **After it the process of the plugin ends**, for systemd to start another. Raise it if the library needs longer to connect |
| `oaep_hashes` | none: the token does not say, and the server encrypts in any way | a list of `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384` and `SHA-512` | The hashes with which the token undoes RSA-*OAEP*, if it has **the same one for the data and for the mask, and no label**. The server then refuses to encrypt with the public key of a pair in another way. Without it, what it encrypts so is lost |

The token must allow `sessions` + `max_streams` + 1 sessions, which is 25 with
the defaults. If it says that it has fewer, in all or of those that write, the
plugin does not open.

**With the defaults one client can take every long data**: `max_streams` is of
all the clients, and `streams.max_per_client` of the server is 16 too
([`configuration.md`](configuration.md)). It is not larger because not every
token has the sessions. With several clients that use long data, raise
`max_streams` if the token has them, or lower `max_per_client`.

**A 3DES key that is registered goes to the token as it comes.** If its first and
second part are equal, or its second and third, what it does is single DES, with
a key of 56 bits. NIST SP 800-67 does not allow such a key, and an OASIS test
case registers one (`TC-STREAM-ENC-2`), so the plugin does not refuse it: whoever
registers 3DES keys has to check them. A token may refuse one by itself.

## The PIN

It is in a file or in a credential, as **one line**. Never in the settings,
in the command line nor in a variable of the environment, which other
programs can read. The plugin reads it when it logs in and erases it after.
It is in no log and in no error.

**With systemd**, which is how the unit of this plugin does it:

```ini
LoadCredential=pin:/etc/kmipkit-plugin-pkcs11/pin
```

The file is of root and mode 0600. systemd gives the plugin a copy in memory
that no other user can open. To have it encrypted in the disk, with the TPM of
the machine or a key of root:

```bash
systemd-ask-password --no-tty "PIN:" | tr -d '\n' |
  sudo systemd-creds encrypt --name=pin - /etc/kmipkit-plugin-pkcs11/pin.cred
```

and, in `systemctl edit kmipkit-plugin-pkcs11`:

```ini
[Service]
LoadCredential=
LoadCredentialEncrypted=pin:/etc/kmipkit-plugin-pkcs11/pin.cred
```

(The continuous integration tries the first and not the second.)

**Give the server a PIN of its own**: the one of the user of a token, or a
partition, that nothing else uses. Never the one of the *Security Officer*.

### A wrong PIN

A token locks after a few wrong ones, and then its keys are of no use until
somebody unlocks it. So:

- **A PIN the token refused is not tried again.** The plugin remembers it, in
  memory, and says so. It tries when the file has another one.
- **It does not take the last try.** If the token says that one more wrong
  PIN locks it, or that it is locked, the plugin tries nothing. Log in with
  the tool of the vendor, which sets the count to zero.
- **The server does not ask again by itself.** When it starts, a PIN that is
  wrong stops it. While it runs, it says so once and waits for a new start.
- **Do not write `Restart=always` in the unit of the server.** A server and a
  plugin that both start again have forgotten all this, and try the PIN each
  time.

To change it: stop the server, change it in the token, write the file, start
the plugin again and then the server.

## Installing it

Linux with systemd, the server as in
[`installation.md`](installation.md#with-systemd), and the library of the
token, installed as its vendor says.

```bash
cargo build --release -p kmipkit-plugin-pkcs11
sudo install target/release/kmipkit-plugin-pkcs11 /usr/local/bin
sudo install --mode 644 plugins/kmipkit-plugin-pkcs11/systemd/kmipkit-plugin-pkcs11.service /etc/systemd/system
sudo useradd --system --gid kmipkit-plugin --shell /usr/sbin/nologin kmipkit-plugin-pkcs11
sudo install --directory --mode 700 /etc/kmipkit-plugin-pkcs11
sudo install --mode 600 /dev/stdin /etc/kmipkit-plugin-pkcs11/pin   # type the PIN, Enter, Ctrl-D
```

(The group `kmipkit-plugin` and `/etc/kmipkit-plugin.env` are those of
[`installation.md`](installation.md#with-systemd).)

**The unit gives the plugin nothing but its socket.** What the library needs
goes in `sudo systemctl edit kmipkit-plugin-pkcs11`, and only what it needs:

| The token | What to add under `[Service]` |
|---|---|
| A card in the machine | `PrivateDevices=no`, `DevicePolicy=closed`, `DeviceAllow=/dev/the-card rw`, and `SupplementaryGroups=` if the device has a group |
| An HSM in the network | `PrivateNetwork=no`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `IPAddressAllow=` with its address |
| A library with a configuration file | `Environment=` with the variable that names it |
| A library that writes files (SoftHSM) | `StateDirectory=kmipkit-plugin-pkcs11` and `StateDirectoryMode=0700`: without the second, systemd makes the folder open to every user of the machine to list |
| A library that writes code while it runs | `MemoryDenyWriteExecute=no`. Ask the vendor why |

Only the last but one was tried.

In `/etc/kmipkit-server/server.yaml`:

```yaml
plugin:
  name: pkcs11
  process:
    socket: /run/kmipkit-plugin-pkcs11/plugin.sock
    user_id: 989    # what id -u kmipkit-plugin-pkcs11 says
  libraries_sha256: [9f2c...]    # what sha256sum says of the library: 64 digits
  settings:
    library: /usr/lib/the-vendor/libpkcs11.so
    token: kmipkit
    pin_credential: pin
    # If the token has one hash for the data and for the mask of OAEP. SoftHSM: [SHA-1]
    # oaep_hashes: [SHA-256]
```

Then the plugin, **the checker, and the server when the checker passes**. The checker makes
keys in the token and destroys them: play it before the token is in use, and not after.

```bash
sudo systemctl enable --now kmipkit-plugin-pkcs11
sudo -u kmipkit-server kmipkit-server check-plugin /etc/kmipkit-server/server.yaml
sudo systemctl enable --now kmipkit-server
```

> [!WARNING]
> **If its check 12 fails and says "OAEP ... is refused", write `oaep_hashes` before anybody
> encrypts.** The token does not say which hashes it has, and the server encrypts with the
> public key by itself: what the token does not undo is lost. [`crypt.md`](crypt.md) says how a
> client then asks for it.

**With `libraries_sha256`, an update of the library that nobody approved is not
used.** It does not stop a plugin that lies
([what it stops](configuration.md#how-far-the-server-goes-with-it)). A library
that loads others by itself does not say so, and they are not in it.

**A catalogue is of one plugin**: one that was made with the software plugin
does not open with this one, and its keys are not taken to the token.

**Keep a copy of the token** as its vendor says. The catalogue has references,
and not one key: without the token, or with one whose serial number is
another, no key opens (but see [`known_by`](#a-token-that-is-several-devices)). A copy in another token has another serial number:
this version does not take it.

### With SoftHSM, in a laboratory

It is a package of most distributions (`softhsm2`). `softhsm2-util
--init-token --free --label kmipkit` makes a token, and the library is
`/usr/lib/softhsm/libsofthsm2.so`. A [lab](installation.md#a-plugin-the-lab-starts)
starts the plugin by itself:

```yaml
plugin:
  name: pkcs11
  program: target/debug/kmipkit-plugin-pkcs11
  settings:
    library: /usr/lib/softhsm/libsofthsm2.so
    token: kmipkit
    pin_file: /home/me/softhsm/pin
    oaep_hashes: [SHA-1]
```

**SoftHSM has *OAEP* with SHA-1 and no other hash**, so its settings say it. Without that line the
server encrypts with any hash, SoftHSM does not decrypt it, and `check-plugin` fails at its check
12.

## What happens when

| | The client is told | The plugin and the server |
|---|---|---|
| The server starts and the token is not there | | The server does not start, and says why |
| The PIN is wrong, or could be the last | | The same. [See above](#a-wrong-pin) |
| The token is taken out | *Protection Storage Unavailable* if it creates, *General Failure* if not. What only the catalogue answers goes on | The backend is down. No key is said to be gone, and none is said to be destroyed |
| It is put in again | | The next call finds it by its serial number, and logs in. Long data that was half way is lost: its sessions are closed before any is opened, and its places among `max_streams` are free |
| A session dies, or somebody ends the login | Nothing: the call opens another. One that had found its key and not yet used it is answered as with the token out, and the next one finds it | It says so in its log |
| The PIN is changed while it runs | Nothing, until the login is lost. Then as with the token out | It reads the PIN again. `pin_file` has the new one. A credential of systemd is a copy made when the plugin started: it has the old one until the plugin is started again. An old one is tried once, and never again until the server starts |
| The token locks its PIN while the plugin runs | Nothing, while the login lasts. Then as with the token out | Its health says so (`Degraded`), before the login is lost |
| The library loses the token, and says that it is not initialized | As with the token out, until it is back | The plugin starts the library again by itself. [See below](#when-the-library-is-lost) |
| The device fails, or the session, the token or the library is lost, while it creates or destroys | *Protection Storage Unavailable*, or *General Failure* | Nobody knows. The journal looks for the key by its label, and undoes or finishes ([`journal.md`](journal.md)). Of a pair that was cut between its two objects it finds the one that is left, the public one too ([decision 0050](decisions/0050-what-is-left-of-a-pair-in-a-token.md)) |
| A key is destroyed with another tool | *Encrypt* and the others are *Key Value Not Present*, and *Destroy* works | The catalogue has its object until somebody destroys it, and says that its key is gone ([`compare.md`](compare.md)) |
| Its uses are changed with another tool | *Permission Denied* for what it lost | The token applies them, and the server what the catalogue says: both |
| Two keys have one label and one `CKA_ID` | *General Failure* | The plugin does not choose. A list of the keys of the token may show only one of them |
| The library crashes | As any plugin that falls | systemd starts the plugin again, and the journal settles what was under way |
| The library hangs in a call | As any plugin that does not answer, after `plugin.timeout_seconds` | The call cannot be cut: `systemctl restart kmipkit-plugin-pkcs11`, which kills it after 90 seconds |
| The library hangs while it is started again, or while the server opens or closes the plugin | As with the token out | After `restart_limit_seconds` the process of the plugin ends, with the code 75. systemd starts it again, and again while the library hangs, and the journal settles what was under way |
| There are no more sessions, or the token is full | *Server Limit Exceeded* if the token says that it is full | With no more sessions the next call looks for the token again, as when it is put in again |

### When the library is lost

The library of a token in the network may lose its connection, and be good for
nothing until it is started again (`C_Finalize` and `C_Initialize`). The plugin does it
by itself, and nobody has to start anything:

1. It begins when the library says that it is not initialized, or when no call has
   found the token for `restart_after_seconds`.
2. No new call enters. Each is answered at once, as with the token out, and the health
   of the backend is `Down`. The calls that were in the library leave it.
3. The sessions are closed, and long data that was half way is lost. The library is
   ended and started, the token is found by its serial number, or by its label with
   `known_by: label`, and the plugin logs in. If another token is there, it is not used.
4. If it fails, it is done again after 1, 2, 4 and 8 seconds, and then every 16.
5. The server asks again every few seconds. It settles its journal first, and then
   lets the requests in.

What was being created, destroyed or changed when the library was lost is an outcome
nobody knows, and the journal looks for the key. What was being destroyed is asked again
in a few seconds, and until then what is asked of that object is refused, a *Revoke* for
*Key Compromise* too. A creation that made nothing is looked for during six minutes
(`journal.look_for_seconds`, and the time of the request), and nobody waits for it. The
PIN is given once for each start
that finds the token, and a PIN that was refused is not given again.

In the log of the plugin:

```text
WARN  the PKCS#11 library is started again: it says that it is not initialized
WARN  the PKCS#11 library was not started again: C_Initialize answered CKR FunctionFailed. The next time is in 1 s
WARN  the sessions of the token were lost, and it is there again
WARN  the login of the token was lost, and is made again
WARN  the PKCS#11 library was started again, and has the token
```

There is also a line `ERROR Failed to close session` for each session that was open. It is of
the package that calls the library, and there is nothing to do about it: a library that is
lost closes none.

**If a start takes more than `restart_limit_seconds`, the process ends.** So it does if
the library takes more than that when the server opens the plugin, or closes it. A library
that hangs cannot be stopped in any other way. It ends at once, with the code 75, and nothing
of its memory, where the PIN may be, is written to a file. The last line says why:

```text
ERROR the PKCS#11 library does not answer: it had 60 s to start or to end. This process ends, with the code 75, for another to be started
```

What happens then depends on who started the plugin:

- **systemd**, with the unit of this repository, starts it again after 5 seconds
  (`Restart=on-failure`), and the server opens it. In a unit of yours, keep that line.
- **[A lab](installation.md#a-plugin-the-lab-starts)** does not start it again: start the
  lab again.

> [!WARNING]
> **If you build a program of your own with this plugin compiled in, that program ends
> too, and with it your server.** The server of this repository never has it so: the
> plugin runs in a process of its own. Do the same.

## What it answers when it refuses

| Kind | When |
|---|---|
| `BadSettings` | The plugin does not open: settings that cannot be, a library that does not load or that others can write, a file of the PIN that is open to others, a PIN the token refuses or wants changed, few sessions |
| `Unavailable` | A search that fails, whatever the token says. No token, no login, a library that is being started again, a device that fails while it reads. A key the token knew when the call looked for it and not when it used it: destroyed meanwhile, or the login ended, and the next call says which. Also, a call that arrives after its deadline |
| `KeyNotFound` | The token has no key with that `CKA_ID`. Or the reference is of another token: another serial number, or another label with `known_by: label` |
| `Denied` | The label of the key is of another object, or the token says that the key is not for this use, cannot be changed or cannot be destroyed |
| `AlreadyExists` | A key of the token has the label |
| `UnsupportedParameters` | What the token does not do, or the plugin does not ask for. A new key that the token does not say to be held in it: it was destroyed |
| `BadParameters` | Parameters that cannot be, or long data that is not known, ended or waited too long |
| `CryptoFailure` | The data did not decrypt: its tag, its padding or its length, without saying which. With a private key, any failure of the decryption that is not of the device, the session or the key, whatever code the token gives it: a client that could tell them apart could find out the plaintext |
| `NoSpace` | The token is full, or `max_streams` long data are half way already |
| `OutcomeUnknown` | The token, its session or its library failed or was lost while it changed something. Also when the library says that it was so before the change began: it may not know |
| `Internal` | Two keys where there must be one, or an answer the plugin does not understand. `CKR_FUNCTION_FAILED` among them, which a busy token gives: it does not say that the data is damaged. Or `known_by` was another when the key was made |

The detail, in the log of the server, has the function and the code of PKCS#11
(`C_SignInit answered CKR MechanismInvalid`).

## Running its tests

```sh
cargo test -p kmipkit-plugin-pkcs11
```

runs those that need no token, and those of [a library that is
lost](#when-the-library-is-lost) and of [the history of a
key](#a-token-that-does-not-say-what-a-key-was-before), with a token in memory that is built with `cc`. The
others are ignored, and need a PKCS#11 library: `tests/token.rs` says how to give them one. They make tokens and
keys: not with a token that has keys. The job `PKCS#11 plugin / SoftHSM` of
the continuous integration runs them all, with those of the journal
(`server/kmipkit-server-core/tests/real.rs`) and the OASIS cases.
`tests/failures.rs` needs besides a library that fails on purpose, in front of
SoftHSM: `tests/shim/shim.c`. So does the one of the journal that loses the library in
the middle of each change.
