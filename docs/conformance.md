# Conformance

> **Generated file.** `cargo xtask conformance` writes it, with what the
> player of the OASIS cases and the battery of KMIPKit say. Do not edit it:
> run them again ([how](#to-run-it-again)). The continuous integration
> runs them on every change, against the lab of `deploy/compose.yaml`, and
> fails if this page is not what they say.

What was played: `kmipkit-server lab`, with the software plugin and
PostgreSQL, over TTLV on TLS. Another plugin may do less: this page is of
this one. There is one of the PKCS#11 plugin
([`conformance-pkcs11.md`](conformance-pkcs11.md)) and one of the KMIP bridge
([`conformance-kmip.md`](conformance-kmip.md)).

**Passing the cases is not claiming the profiles.** The profiles ask for
more than their mandatory cases try, and the server does not do all of it
yet. *Query* announces no profile.

## The OASIS test cases

OASIS publishes test cases with each version of KMIP. These are the
mandatory ones of five server profiles, and seven of a sixth, *Advanced
Cryptographic Server*: those of signatures and MACs. The rest of that
profile is not played, because the server does not do it yet: *Hash*
(CS-AC-M-7) and encryption with RSA (CS-AC-M-OAEP). Those of KMIP 3.0 are of
a draft.

| KMIP | Cases | Pass | Fail, as expected |
|---|---:|---:|---:|
| 2.0 | 59 | 57 | 2 |
| 2.1 | 59 | 58 | 1 |
| 3.0 | 68 | 60 | 8 |

No other case fails: one that did would fail the run, and so would one of
these that passed.

### The cases that fail, and why

| Case | Why |
|---|---|
| CS-AC-M-6-20 | The player, not the server. The case asks a MAC, and then verifies `$MAC_DATA`; it does not write that symbol where the MAC came, so nothing says that they are the same. The player puts bytes of its own in place of a symbol nobody gave a value, "a reasonable appearing datum of the expected type" (KMIP Profiles 2.0, section 4), and the server answers Invalid, which is right. The MAC of the step before is the one of the case, and CS-AC-M-5 verifies that same one (decision 0034) |
| CS-BC-M-13-20 | The player, not the server. The case asks for a random IV and has as the answer the IV and the data of one run. The profiles let both vary, where "the operation inherently contains variable output" (KMIP Profiles 2.0, section 4.1.1), and the player lets them vary only for a key the server made. The same case of 2.1 and 3.0 has symbols in their place, and passes (decision 0026) |
| CS-AC-M-6-21 | The player, not the server. The case asks a MAC, and then verifies `$MAC_DATA`; it does not write that symbol where the MAC came, so nothing says that they are the same. The player puts bytes of its own in place of a symbol nobody gave a value, "a reasonable appearing datum of the expected type" (KMIP Profiles 2.1, section 4), and the server answers Invalid, which is right. The MAC of the step before is the one of the case, and CS-AC-M-5 verifies that same one (decision 0034) |
| BL-M-15-30 | Users: it enters with the user name and password of an administrator and asks Create Credential (KMIP 3.0, section 6.1.9), of a password. The users of this server are written in its file, and the lab has none (decision 0062) |
| BL-M-16-30 | Users: as BL-M-15-30, with the credential of a certificate (KMIP 3.0, section 6.1.9) |
| BL-M-17-30 | Users: as BL-M-15-30, and Create User (KMIP 3.0, section 6.1.13) with a password |
| BL-M-18-30 | Users: as BL-M-15-30, and Create User (KMIP 3.0, section 6.1.13) with a certificate |
| BL-M-19-30 | Users: as BL-M-15-30, and Create User (KMIP 3.0, section 6.1.13) with a password and a certificate |
| BL-M-20-30 | The case and the specification disagree. After an Obliterate the case expects Item Not Found of Get Attributes, and the specification says of what was obliterated: "Any attempt to reference an object with the Unique Identifier SHALL return an Object Not Found error" (KMIP 3.0, section 6.1.41); Item Not Found is not among the errors of Get Attributes (section 6.1.26.1). The server follows the specification: every step but that one passes (decision 0020) |
| BL-M-21-30 | Users: it enters as BL-M-15-30 and asks Create Group (KMIP 3.0, section 6.1.10) |
| CS-AC-M-6-30 | The player, not the server. The case asks a MAC, and then verifies `$MAC_DATA`; it does not write that symbol where the MAC came, so nothing says that they are the same. The player puts bytes of its own in place of a symbol nobody gave a value, "a reasonable appearing datum of the expected type" (KMIP Profiles 3.0, section 4), and the server answers Invalid, which is right. The MAC of the step before is the one of the case, and CS-AC-M-5 verifies that same one (decision 0034) |

The reasons are those of the files in [`conformance/`](../conformance).

### Case by case

**Baseline Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| BL-M-1 | pass | pass | pass |
| BL-M-2 | pass | pass | pass |
| BL-M-3 | pass | pass | pass |
| BL-M-4 | pass | pass | pass |
| BL-M-5 | pass | pass | pass |
| BL-M-6 | pass | pass | pass |
| BL-M-7 | pass | pass | pass |
| BL-M-8 | pass | pass | pass |
| BL-M-9 | pass | pass | pass |
| BL-M-10 | pass | pass | pass |
| BL-M-11 | pass | pass | pass |
| BL-M-12 | pass | pass | pass |
| BL-M-13 | pass | pass | pass |
| BL-M-14 | | | pass |
| BL-M-15 | | | **fails** |
| BL-M-16 | | | **fails** |
| BL-M-17 | | | **fails** |
| BL-M-18 | | | **fails** |
| BL-M-19 | | | **fails** |
| BL-M-20 | | | **fails** |
| BL-M-21 | | | **fails** |

**Symmetric Key Lifecycle Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| SKLC-M-1 | pass | pass | pass |
| SKLC-M-2 | pass | pass | pass |
| SKLC-M-3 | pass | pass | pass |

**Symmetric Key Foundry Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| SKFF-M-1 | pass | pass | pass |
| SKFF-M-2 | pass | pass | pass |
| SKFF-M-3 | pass | pass | pass |
| SKFF-M-4 | pass | pass | pass |
| SKFF-M-5 | pass | pass | pass |
| SKFF-M-6 | pass | pass | pass |
| SKFF-M-7 | pass | pass | pass |
| SKFF-M-8 | pass | pass | pass |
| SKFF-M-9 | pass | pass | pass |
| SKFF-M-10 | pass | pass | pass |
| SKFF-M-11 | pass | pass | pass |
| SKFF-M-12 | pass | pass | pass |

**Asymmetric Key Lifecycle Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| AKLC-M-1 | pass | pass | pass |
| AKLC-M-2 | pass | pass | pass |
| AKLC-M-3 | pass | pass | pass |

**Basic Cryptographic Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| CS-BC-M-1 | pass | pass | pass |
| CS-BC-M-2 | pass | pass | pass |
| CS-BC-M-3 | pass | pass | pass |
| CS-BC-M-4 | pass | pass | pass |
| CS-BC-M-5 | pass | pass | pass |
| CS-BC-M-6 | pass | pass | pass |
| CS-BC-M-7 | pass | pass | pass |
| CS-BC-M-8 | pass | pass | pass |
| CS-BC-M-9 | pass | pass | pass |
| CS-BC-M-10 | pass | pass | pass |
| CS-BC-M-11 | pass | pass | pass |
| CS-BC-M-12 | pass | pass | pass |
| CS-BC-M-13 | **fails** | pass | pass |
| CS-BC-M-14 | pass | pass | pass |
| CS-BC-M-CHACHA20-1 | pass | pass | pass |
| CS-BC-M-CHACHA20-2 | pass | pass | pass |
| CS-BC-M-CHACHA20-3 | pass | pass | pass |
| CS-BC-M-CHACHA20-4 | | | pass |
| CS-BC-M-CHACHA20POLY1305-1 | pass | pass | pass |
| CS-BC-M-GCM-1 | pass | pass | pass |
| CS-BC-M-GCM-2 | pass | pass | pass |
| CS-BC-M-GCM-3 | pass | pass | pass |

**Advanced Cryptographic Server, the cases of signatures and MACs**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| CS-AC-M-1 | pass | pass | pass |
| CS-AC-M-2 | pass | pass | pass |
| CS-AC-M-3 | pass | pass | pass |
| CS-AC-M-4 | pass | pass | pass |
| CS-AC-M-5 | pass | pass | pass |
| CS-AC-M-6 | **fails** | **fails** | **fails** |
| CS-AC-M-8 | pass | pass | pass |

## The battery of KMIPKit

`verifications/rust` of KMIPKit tries everything KMIP defines, one check
at a time, whether a server says that it does it or not. A server of the
first stage does a part of KMIP, so most checks are refused: *server
refuses* is an operation, an object, an algorithm or an attribute that the
server does not have, and says so.

| Configuration | Checks | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Not in this version | Transport error |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 629 | 307 | 0 | 241 | 1 | 15 | 65 | 0 |
| 2.1 TTLV/TLS | 629 | 311 | 0 | 265 | 1 | 15 | 37 | 0 |
| 3.0 TTLV/TLS | 629 | 301 | 0 | 294 | 1 | 24 | 9 | 0 |
| **Total** | 1887 | 919 | 0 | 800 | 3 | 54 | 111 | 0 |

*Flexible only*: it passed with an option of the library for servers that
depart from the standard. *Not in this version*: that version of KMIP does
not define it.

### The checks that end in a wrong result

What the server answered, and is not what the check expects. The battery
says of each what it expected; run it to read it.

| Check | KMIP |
|---|---|
| AES-CBC (PKCS#5 padding) / AES-256, no Padding Method: the server pads (the standard gives no default) | 2.0, 2.1, 3.0 |
| Batch Error Continuation Option: Undo / a failure after a Create | 2.0, 2.1, 3.0 |
| Certify Counter / 0 for a key never used | 3.0 |
| Deactivation Date / set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy | 3.0 |
| Decrypt Counter / 0 for a key never used | 3.0 |
| EC Private Key: Transparent EC Private Key / the default format of Get | 2.0, 2.1, 3.0 |
| EC Public Key: Transparent EC Public Key / the default format of Get | 2.0, 2.1, 3.0 |
| Encrypt Counter / goes up with each Encrypt | 3.0 |
| Extension Information / returned by Query Extension List | 2.0, 2.1, 3.0 |
| Extension Information / returned by Query Extension Map | 2.0, 2.1, 3.0 |
| Get / a Deactivated key | 3.0 |
| Profile Information / returned by Query Profiles | 2.0, 2.1, 3.0 |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2) / Protection Level High, Protection Period 409968000 seconds, Quantum Safe true | 2.0, 2.1, 3.0 |
| RNG Parameters / returned by Query RNGs | 2.0, 2.1, 3.0 |
| RSA Private Key: PKCS#1 / the default format of Get | 2.0, 2.1, 3.0 |
| RSA Public Key: PKCS#1 / the default format of Get | 2.0, 2.1, 3.0 |
| Revoke / Cessation of Operation | 3.0 |
| Sign Counter / goes up with each Sign | 3.0 |
| Signature Verify Counter / goes up with each Signature Verify | 3.0 |
| State / set by the server: State after Create (AES-256); Activate; Revoke; Destroy | 3.0 |
| Validation Information / returned by Query Validations | 2.0, 2.1, 3.0 |
| Wrapped for a cloud (RSA-OAEP, then RFC 5649) / a private key, PKCS#8; unwrap with OpenSSL | 2.0, 2.1, 3.0 |
| X.509 Certificate Identifier / set by the server: X.509 Certificate Identifier after Register (Certificate, X.509, self-signed here) | 2.0, 2.1, 3.0 |
| X.509 Certificate Issuer / set by the server: X.509 Certificate Issuer after Register (Certificate, X.509, self-signed here) | 2.0, 2.1, 3.0 |
| X.509 Certificate Subject / set by the server: X.509 Certificate Subject after Register (Certificate, X.509, self-signed here) | 2.0, 2.1, 3.0 |

## To run it again

A lab that is running, with an empty catalogue
([`installation.md`](installation.md)), the certificates of its clients in
a folder, and a checkout of [KMIPKit](https://github.com/garaguv/KMIPKit)
at the commit that `.github/workflows/ci.yml` names:

```bash
cargo xtask conformance ../KMIPKit lab-clients
```

A port other than 5696 is a third argument, and the name of the plugin a
fourth. It writes this page. **The catalogue must be empty**: some cases
leave an object with a name, and a second run finds the name taken.
