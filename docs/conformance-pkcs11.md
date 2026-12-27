# Conformance of the PKCS#11 plugin

> **Generated file.** `cargo xtask conformance` writes it, with what the
> player of the OASIS cases and the battery of KMIPKit say. Do not edit it:
> run them again ([how](#to-run-it-again)). The continuous integration
> runs them on every change, against a lab with SoftHSM 2.6.1, and
> fails if this page is not what they say.

What was played: `kmipkit-server lab`, with the PKCS#11 plugin in
its process, SoftHSM 2.6.1 behind it, `import: true`, and
PostgreSQL, over TTLV on TLS; and the cases of the HTTPS, JSON and XML profiles
over HTTPS, each in its encoding. **It was played with
no HSM**: what another token does depends on its mechanisms
([`plugin-pkcs11.md`](plugin-pkcs11.md)). The page of the software plugin is
[`conformance.md`](conformance.md).

**Passing the cases is not claiming the profiles.** The profiles ask for
more than their mandatory cases try, the TLS among it. *Query* announces a
profile only when the server fulfils it as it is configured
([how](configuration.md#the-profiles-of-kmip)); the one played here announces
none.

## The OASIS test cases

OASIS publishes test cases with each version of KMIP. These are the
mandatory ones of its server profiles. Those of KMIP 3.0 are of a draft, and
none of them tries *Encapsulate* and *Decapsulate*, which its *Advanced
Cryptographic Server* asks for: the tests of this repository do.

| KMIP | Cases | Pass | Fail, as expected |
|---|---:|---:|---:|
| 2.0 | 86 | 35 | 51 |
| 2.1 | 86 | 36 | 50 |
| 3.0 | 95 | 47 | 48 |

No other case fails: one that did would fail the run, and so would one of
these that passed.

### The cases that fail, and why

| Case | Why |
|---|---|
| AKLC-M-1-20 | As SKLC-M-1-20 |
| AKLC-M-2-20 | As SKLC-M-1-20 |
| AKLC-M-3-20 | As SKLC-M-1-20 |
| AX-M-1-20 | It creates keys and gets them in one batch with *Undo*, which asks to undo every operation before the one that fails (KMIP 2.0, section 9.6). A key that was made and given cannot be undone, so the batch is refused before it starts (decision 0024) |
| AX-M-2-20 | As AX-M-1-20 |
| BL-M-1-20 | It asks *Get* of a key, and no key leaves the token. The attribute *Extractable* says so, and "If False then the server SHALL prevent the object value being retrieved" (KMIP 2.0, section 4.23). The answer is Not Extractable (decision 0035) |
| BL-M-11-20 | It registers a private key to encrypt with, of RSA of 1024 bits: as BL-M-7-20, with `CKA_ENCRYPT` |
| BL-M-13-20 | It registers a DSA key of 512 bits, which the plugin does not keep (decision 0035) |
| BL-M-3-20 | As BL-M-1-20 |
| BL-M-4-20 | It registers a password. The plugin keeps keys, and a token has nothing to do with a password but to give it back, which it does not (decision 0035) |
| BL-M-5-20 | It registers an opaque object: as BL-M-4-20 |
| BL-M-7-20 | It registers a private key to wrap with, of RSA of 1024 bits. PKCS#11 has no attribute for that use of a private key (`CKA_WRAP` is of the public one), so the token could not hold the key to its *Cryptographic Usage Mask* (KMIP 2.0, section 12.1); and the plugin takes RSA from 2048 bits (decision 0035) |
| BL-M-9-20 | It registers a private key of RSA of 1024 bits, and the plugin takes them from 2048 (decision 0035) |
| CS-AC-M-4-20 | It makes an HMAC with a key it registered as AES. KMIP lets it, and PKCS#11 does not: a key of the type `CKK_AES` is no key for `CKM_SHA256_HMAC`, and the type of a key is fixed when it is made (decision 0035) |
| CS-AC-M-5-20 | As CS-AC-M-4-20 |
| CS-AC-M-6-20 | As CS-AC-M-4-20 |
| CS-AC-M-OAEP-1-20 | The player, not the server. The case encrypts with OAEP, which takes random bytes each time (RFC 8017, section 7.1.1, step 2d), and has as the answer the data of one run. The profiles let it vary, where "the operation inherently contains variable output" (KMIP Profiles 2.0, section 4.1.1), and the player does not. The same case of KMIP 3.0 writes `$DATA` there, and passes; and CS-AC-M-OAEP-2-20 decrypts what this one expects (decision 0079) |
| CS-AC-M-OAEP-10-20 | As CS-AC-M-OAEP-2-20 |
| CS-AC-M-OAEP-2-20 | It decrypts with OAEP and SHA-256. SoftHSM 2.6.1 has OAEP with SHA-1 and no other hash; another token may have them. What the token refuses, the plugin refuses (decision 0079) |
| CS-AC-M-OAEP-3-20 | As CS-AC-M-OAEP-1-20 |
| CS-AC-M-OAEP-4-20 | As CS-AC-M-OAEP-2-20 |
| CS-AC-M-OAEP-5-20 | As CS-AC-M-OAEP-1-20 |
| CS-AC-M-OAEP-6-20 | As CS-AC-M-OAEP-2-20 |
| CS-AC-M-OAEP-7-20 | As CS-AC-M-OAEP-1-20 |
| CS-AC-M-OAEP-8-20 | As CS-AC-M-OAEP-2-20 |
| CS-AC-M-OAEP-9-20 | As CS-AC-M-OAEP-1-20 |
| CS-BC-M-13-20 | The player, not the server. The case asks for a random IV and has as the answer the IV and the data of one run. The profiles let both vary, where "the operation inherently contains variable output" (KMIP Profiles 2.0, section 4.1.1), and the player lets them vary only for a key the server made. The same case of 2.1 and 3.0 has symbols in their place, and passes (decision 0026) |
| CS-BC-M-8-20 | It encrypts with ECB and the padding of PKCS#5, and PKCS#11 has no mechanism that pads ECB. ECB with no padding does work: CS-BC-M-1 to 7 (decision 0035) |
| CS-BC-M-9-20 | As CS-BC-M-8-20 |
| CS-BC-M-CHACHA20-1-20 | ChaCha20 came with PKCS#11 3.0. The plugin speaks 2.40, as SoftHSM does, and does not ask for it (decision 0035) |
| CS-BC-M-CHACHA20-2-20 | As CS-BC-M-CHACHA20-1-20 |
| CS-BC-M-CHACHA20-3-20 | As CS-BC-M-CHACHA20-1-20 |
| CS-BC-M-CHACHA20POLY1305-1-20 | As CS-BC-M-CHACHA20-1-20 |
| OMOS-M-1-20 | It registers an opaque object: as BL-M-4-20 |
| PKCS11-M-1-20 | The library, which reads the cases, does not read this one: it calls a function `C_Initialize`, and KMIP 2.0 gives the functions of PKCS#11 no names but numbers. The server does not do the operation *PKCS#11* either |
| QS-M-2-20 | It asks for an AES-128 key with *Quantum Safe*, and has the answer that it is not. The server makes the key: it keeps the attribute, and does not look yet at whether the algorithm is what it asks for |
| SASED-M-2-20 | It registers a password: as BL-M-4-20 |
| SASED-M-3-20 | It reads the password of SASED-M-2-20 |
| SKFF-M-10-20 | As BL-M-1-20 |
| SKFF-M-11-20 | As BL-M-1-20 |
| SKFF-M-12-20 | As BL-M-1-20 |
| SKFF-M-5-20 | As BL-M-1-20 |
| SKFF-M-6-20 | As BL-M-1-20 |
| SKFF-M-7-20 | As BL-M-1-20 |
| SKFF-M-8-20 | As BL-M-1-20 |
| SKFF-M-9-20 | As BL-M-1-20 |
| SKLC-M-1-20 | It asks the *Digest* of a key the token made and does not show. The server sets it "provided that the server has access to the Key Material or the Digest Value" (KMIP 2.0, section 4.21), and here it has neither. In a pair it is the private key that has none (decision 0035) |
| SKLC-M-2-20 | As SKLC-M-1-20 |
| SKLC-M-3-20 | As SKLC-M-1-20 |
| TL-M-2-20 | It creates a key with *Application Specific Information*, an attribute that the server does not keep yet |
| TL-M-3-20 | It looks for the key of TL-M-2-20 by the same attribute |
| AKLC-M-1-21 | As SKLC-M-1-21 |
| AKLC-M-2-21 | As SKLC-M-1-21 |
| AKLC-M-3-21 | As SKLC-M-1-21 |
| AX-M-1-21 | It creates keys and gets them in one batch with *Undo*, which asks to undo every operation before the one that fails (KMIP 2.1, section 9.6). A key that was made and given cannot be undone, so the batch is refused before it starts (decision 0024) |
| AX-M-2-21 | As AX-M-1-21 |
| BL-M-1-21 | It asks *Get* of a key, and no key leaves the token. The attribute *Extractable* says so, and "If False then the server SHALL prevent the object value being retrieved" (KMIP 2.1, section 4.23). The answer is Not Extractable (decision 0035) |
| BL-M-11-21 | It registers a private key to encrypt with, of RSA of 1024 bits: as BL-M-7-21, with `CKA_ENCRYPT` |
| BL-M-13-21 | It registers a DSA key of 512 bits, which the plugin does not keep (decision 0035) |
| BL-M-3-21 | As BL-M-1-21 |
| BL-M-4-21 | It registers a password. The plugin keeps keys, and a token has nothing to do with a password but to give it back, which it does not (decision 0035) |
| BL-M-5-21 | It registers an opaque object: as BL-M-4-21 |
| BL-M-7-21 | It registers a private key to wrap with, of RSA of 1024 bits. PKCS#11 has no attribute for that use of a private key (`CKA_WRAP` is of the public one), so the token could not hold the key to its *Cryptographic Usage Mask* (KMIP 2.1, section 12.1); and the plugin takes RSA from 2048 bits (decision 0035) |
| BL-M-9-21 | It registers a private key of RSA of 1024 bits, and the plugin takes them from 2048 (decision 0035) |
| CS-AC-M-4-21 | It makes an HMAC with a key it registered as AES. KMIP lets it, and PKCS#11 does not: a key of the type `CKK_AES` is no key for `CKM_SHA256_HMAC`, and the type of a key is fixed when it is made (decision 0035) |
| CS-AC-M-5-21 | As CS-AC-M-4-21 |
| CS-AC-M-6-21 | As CS-AC-M-4-21 |
| CS-AC-M-OAEP-1-21 | The player, not the server. The case encrypts with OAEP, which takes random bytes each time (RFC 8017, section 7.1.1, step 2d), and has as the answer the data of one run. The profiles let it vary, where "the operation inherently contains variable output" (KMIP Profiles 2.1, section 4.1.1), and the player does not. The same case of KMIP 3.0 writes `$DATA` there, and passes; and CS-AC-M-OAEP-2-21 decrypts what this one expects (decision 0079) |
| CS-AC-M-OAEP-10-21 | As CS-AC-M-OAEP-2-21 |
| CS-AC-M-OAEP-2-21 | It decrypts with OAEP and SHA-256. SoftHSM 2.6.1 has OAEP with SHA-1 and no other hash; another token may have them. What the token refuses, the plugin refuses (decision 0079) |
| CS-AC-M-OAEP-3-21 | As CS-AC-M-OAEP-1-21 |
| CS-AC-M-OAEP-4-21 | As CS-AC-M-OAEP-2-21 |
| CS-AC-M-OAEP-5-21 | As CS-AC-M-OAEP-1-21 |
| CS-AC-M-OAEP-6-21 | As CS-AC-M-OAEP-2-21 |
| CS-AC-M-OAEP-7-21 | As CS-AC-M-OAEP-1-21 |
| CS-AC-M-OAEP-8-21 | As CS-AC-M-OAEP-2-21 |
| CS-AC-M-OAEP-9-21 | As CS-AC-M-OAEP-1-21 |
| CS-BC-M-8-21 | It encrypts with ECB and the padding of PKCS#5, and PKCS#11 has no mechanism that pads ECB. ECB with no padding does work: CS-BC-M-1 to 7 (decision 0035) |
| CS-BC-M-9-21 | As CS-BC-M-8-21 |
| CS-BC-M-CHACHA20-1-21 | ChaCha20 came with PKCS#11 3.0. The plugin speaks 2.40, as SoftHSM does, and does not ask for it (decision 0035) |
| CS-BC-M-CHACHA20-2-21 | As CS-BC-M-CHACHA20-1-21 |
| CS-BC-M-CHACHA20-3-21 | As CS-BC-M-CHACHA20-1-21 |
| CS-BC-M-CHACHA20POLY1305-1-21 | As CS-BC-M-CHACHA20-1-21 |
| OMOS-M-1-21 | It registers an opaque object: as BL-M-4-21 |
| PKCS11-M-1-21 | The library, which reads the cases, does not read this one: it calls a function `C_Initialize`, and KMIP 2.1 gives the functions of PKCS#11 no names but numbers. The server does not do the operation *PKCS#11* either |
| QS-M-2-21 | It asks for an AES-128 key with *Quantum Safe*, and has the answer that it is not. The server makes the key: it keeps the attribute, and does not look yet at whether the algorithm is what it asks for |
| SASED-M-2-21 | It registers a password: as BL-M-4-21 |
| SASED-M-3-21 | It reads the password of SASED-M-2-21 |
| SKFF-M-10-21 | As BL-M-1-21 |
| SKFF-M-11-21 | As BL-M-1-21 |
| SKFF-M-12-21 | As BL-M-1-21 |
| SKFF-M-5-21 | As BL-M-1-21 |
| SKFF-M-6-21 | As BL-M-1-21 |
| SKFF-M-7-21 | As BL-M-1-21 |
| SKFF-M-8-21 | As BL-M-1-21 |
| SKFF-M-9-21 | As BL-M-1-21 |
| SKLC-M-1-21 | It asks the *Digest* of a key the token made and does not show. The server sets it "provided that the server has access to the Key Material or the Digest Value" (KMIP 2.1, section 4.21), and here it has neither. In a pair it is the private key that has none (decision 0035) |
| SKLC-M-2-21 | As SKLC-M-1-21 |
| SKLC-M-3-21 | As SKLC-M-1-21 |
| TL-M-2-21 | It creates a key with *Application Specific Information*, an attribute that the server does not keep yet |
| TL-M-3-21 | It looks for the key of TL-M-2-21 by the same attribute |
| AKLC-M-1-30 | As SKLC-M-1-30 |
| AKLC-M-2-30 | As SKLC-M-1-30 |
| AKLC-M-3-30 | As SKLC-M-1-30 |
| AX-M-1-30 | It creates keys and gets them in one batch with *Undo*, which asks to undo every operation before the one that fails (KMIP 3.0, section 11.5). A key that was made and given cannot be undone, so the batch is refused before it starts (decision 0024). And its responses have a *Server Correlation Value*, which this server does not send: the other cases have none |
| AX-M-2-30 | As AX-M-1-30 |
| BL-M-1-30 | It asks *Get* of a key, and no key leaves the token. The attribute *Extractable* says so, and "If False then the server SHALL prevent the object value being retrieved" (KMIP 3.0, section 4.26). The answer is Not Extractable (decision 0035) |
| BL-M-11-30 | It registers a private key to encrypt with, of RSA of 1024 bits: as BL-M-7-30, with `CKA_ENCRYPT` |
| BL-M-13-30 | It registers a DSA key of 512 bits, which the plugin does not keep (decision 0035) |
| BL-M-14-30 | As BL-M-1-30 |
| BL-M-20-30 | The case and the specification disagree. After an Obliterate the case expects Item Not Found of Get Attributes, and the specification says of what was obliterated: "Any attempt to reference an object with the Unique Identifier SHALL return an Object Not Found error" (KMIP 3.0, section 6.1.41); Item Not Found is not among the errors of Get Attributes (section 6.1.26.1). The server follows the specification: every step but that one passes (decision 0020) |
| BL-M-3-30 | As BL-M-1-30 |
| BL-M-4-30 | It registers a password. The plugin keeps keys, and a token has nothing to do with a password but to give it back, which it does not (decision 0035) |
| BL-M-5-30 | It registers an opaque object: as BL-M-4-30 |
| BL-M-7-30 | It registers a private key to wrap with, of RSA of 1024 bits. PKCS#11 has no attribute for that use of a private key (`CKA_WRAP` is of the public one), so the token could not hold the key to its *Cryptographic Usage Mask* (KMIP 3.0, section 12.1); and the plugin takes RSA from 2048 bits (decision 0035) |
| BL-M-9-30 | It registers a private key of RSA of 1024 bits, and the plugin takes them from 2048 (decision 0035) |
| CS-AC-M-4-30 | It makes an HMAC with a key it registered as AES. KMIP lets it, and PKCS#11 does not: a key of the type `CKK_AES` is no key for `CKM_SHA256_HMAC`, and the type of a key is fixed when it is made (decision 0035) |
| CS-AC-M-5-30 | As CS-AC-M-4-30 |
| CS-AC-M-6-30 | As CS-AC-M-4-30 |
| CS-AC-M-OAEP-10-30 | As CS-AC-M-OAEP-2-30 |
| CS-AC-M-OAEP-2-30 | It decrypts with OAEP and SHA-256. SoftHSM 2.6.1 has OAEP with SHA-1 and no other hash; another token may have them. What the token refuses, the plugin refuses (decision 0079) |
| CS-AC-M-OAEP-4-30 | As CS-AC-M-OAEP-2-30 |
| CS-AC-M-OAEP-6-30 | As CS-AC-M-OAEP-2-30 |
| CS-AC-M-OAEP-8-30 | As CS-AC-M-OAEP-2-30 |
| CS-BC-M-8-30 | It encrypts with ECB and the padding of PKCS#5, and PKCS#11 has no mechanism that pads ECB. ECB with no padding does work: CS-BC-M-1 to 7 (decision 0035) |
| CS-BC-M-9-30 | As CS-BC-M-8-30 |
| CS-BC-M-CHACHA20-1-30 | ChaCha20 came with PKCS#11 3.0. The plugin speaks 2.40, as SoftHSM does, and does not ask for it (decision 0035) |
| CS-BC-M-CHACHA20-2-30 | As CS-BC-M-CHACHA20-1-30 |
| CS-BC-M-CHACHA20-3-30 | As CS-BC-M-CHACHA20-1-30 |
| CS-BC-M-CHACHA20-4-30 | As CS-BC-M-CHACHA20-1-30 |
| CS-BC-M-CHACHA20POLY1305-1-30 | As CS-BC-M-CHACHA20-1-30 |
| OMOS-M-1-30 | It registers an opaque object: as BL-M-4-30 |
| PKCS11-M-1-30 | The library, which reads the cases, does not read this one: it calls a function `C_Initialize`, and KMIP 3.0 gives the functions of PKCS#11 no names but numbers. The server does not do the operation *PKCS#11* either |
| QS-M-2-30 | It asks for an AES-128 key with *Quantum Safe*, and has the answer that it is not. The server makes the key: it keeps the attribute, and does not look yet at whether the algorithm is what it asks for |
| SASED-M-2-30 | It registers a password: as BL-M-4-30 |
| SASED-M-3-30 | It reads the password of SASED-M-2-30 |
| SKFF-M-10-30 | As BL-M-1-30 |
| SKFF-M-11-30 | As BL-M-1-30 |
| SKFF-M-12-30 | As BL-M-1-30 |
| SKFF-M-5-30 | As BL-M-1-30 |
| SKFF-M-6-30 | As BL-M-1-30 |
| SKFF-M-7-30 | As BL-M-1-30 |
| SKFF-M-8-30 | As BL-M-1-30 |
| SKFF-M-9-30 | As BL-M-1-30 |
| SKLC-M-1-30 | It asks the *Digest* of a key the token made and does not show. The server sets it "provided that the server has access to the Key Material or the Digest Value" (KMIP 3.0, section 4.24), and here it has neither. In a pair it is the private key that has none (decision 0035) |
| SKLC-M-2-30 | As SKLC-M-1-30 |
| SKLC-M-3-30 | As SKLC-M-1-30 |
| TL-M-2-30 | It creates a key with *Application Specific Information*, an attribute that the server does not keep yet |
| TL-M-3-30 | It looks for the key of TL-M-2-30 by the same attribute |

The reasons are those of the files in [`conformance/pkcs11/`](../conformance/pkcs11).

### Case by case

**Baseline Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| BL-M-1 | **fails** | **fails** | **fails** |
| BL-M-2 | pass | pass | pass |
| BL-M-3 | **fails** | **fails** | **fails** |
| BL-M-4 | **fails** | **fails** | **fails** |
| BL-M-5 | **fails** | **fails** | **fails** |
| BL-M-6 | pass | pass | pass |
| BL-M-7 | **fails** | **fails** | **fails** |
| BL-M-8 | pass | pass | pass |
| BL-M-9 | **fails** | **fails** | **fails** |
| BL-M-10 | pass | pass | pass |
| BL-M-11 | **fails** | **fails** | **fails** |
| BL-M-12 | pass | pass | pass |
| BL-M-13 | **fails** | **fails** | **fails** |
| BL-M-14 | | | **fails** |
| BL-M-15 | | | pass |
| BL-M-16 | | | pass |
| BL-M-17 | | | pass |
| BL-M-18 | | | pass |
| BL-M-19 | | | pass |
| BL-M-20 | | | **fails** |
| BL-M-21 | | | pass |

**Symmetric Key Lifecycle Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| SKLC-M-1 | **fails** | **fails** | **fails** |
| SKLC-M-2 | **fails** | **fails** | **fails** |
| SKLC-M-3 | **fails** | **fails** | **fails** |

**Symmetric Key Foundry Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| SKFF-M-1 | pass | pass | pass |
| SKFF-M-2 | pass | pass | pass |
| SKFF-M-3 | pass | pass | pass |
| SKFF-M-4 | pass | pass | pass |
| SKFF-M-5 | **fails** | **fails** | **fails** |
| SKFF-M-6 | **fails** | **fails** | **fails** |
| SKFF-M-7 | **fails** | **fails** | **fails** |
| SKFF-M-8 | **fails** | **fails** | **fails** |
| SKFF-M-9 | **fails** | **fails** | **fails** |
| SKFF-M-10 | **fails** | **fails** | **fails** |
| SKFF-M-11 | **fails** | **fails** | **fails** |
| SKFF-M-12 | **fails** | **fails** | **fails** |

**Asymmetric Key Lifecycle Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| AKLC-M-1 | **fails** | **fails** | **fails** |
| AKLC-M-2 | **fails** | **fails** | **fails** |
| AKLC-M-3 | **fails** | **fails** | **fails** |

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
| CS-BC-M-8 | **fails** | **fails** | **fails** |
| CS-BC-M-9 | **fails** | **fails** | **fails** |
| CS-BC-M-10 | pass | pass | pass |
| CS-BC-M-11 | pass | pass | pass |
| CS-BC-M-12 | pass | pass | pass |
| CS-BC-M-13 | **fails** | pass | pass |
| CS-BC-M-14 | pass | pass | pass |
| CS-BC-M-CHACHA20-1 | **fails** | **fails** | **fails** |
| CS-BC-M-CHACHA20-2 | **fails** | **fails** | **fails** |
| CS-BC-M-CHACHA20-3 | **fails** | **fails** | **fails** |
| CS-BC-M-CHACHA20-4 | | | **fails** |
| CS-BC-M-CHACHA20POLY1305-1 | **fails** | **fails** | **fails** |
| CS-BC-M-GCM-1 | pass | pass | pass |
| CS-BC-M-GCM-2 | pass | pass | pass |
| CS-BC-M-GCM-3 | pass | pass | pass |

**RNG Cryptographic Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| CS-RNG-M-1 | pass | pass | pass |

**Advanced Cryptographic Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| CS-AC-M-1 | pass | pass | pass |
| CS-AC-M-2 | pass | pass | pass |
| CS-AC-M-3 | pass | pass | pass |
| CS-AC-M-4 | **fails** | **fails** | **fails** |
| CS-AC-M-5 | **fails** | **fails** | **fails** |
| CS-AC-M-6 | **fails** | **fails** | **fails** |
| CS-AC-M-7 | pass | pass | pass |
| CS-AC-M-8 | pass | pass | pass |
| CS-AC-M-OAEP-1 | **fails** | **fails** | pass |
| CS-AC-M-OAEP-2 | **fails** | **fails** | **fails** |
| CS-AC-M-OAEP-3 | **fails** | **fails** | pass |
| CS-AC-M-OAEP-4 | **fails** | **fails** | **fails** |
| CS-AC-M-OAEP-5 | **fails** | **fails** | pass |
| CS-AC-M-OAEP-6 | **fails** | **fails** | **fails** |
| CS-AC-M-OAEP-7 | **fails** | **fails** | pass |
| CS-AC-M-OAEP-8 | **fails** | **fails** | **fails** |
| CS-AC-M-OAEP-9 | **fails** | **fails** | pass |
| CS-AC-M-OAEP-10 | **fails** | **fails** | **fails** |

**HTTPS Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| MSGENC-HTTPS-M-1 | pass | pass | pass |

**JSON Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| MSGENC-JSON-M-1 | pass | pass | pass |

**XML Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| MSGENC-XML-M-1 | pass | pass | pass |

**Opaque Managed Object Store Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| OMOS-M-1 | **fails** | **fails** | **fails** |

**AES XTS Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| AX-M-1 | **fails** | **fails** | **fails** |
| AX-M-2 | **fails** | **fails** | **fails** |

**Quantum Safe Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| QS-M-1 | pass | pass | pass |
| QS-M-2 | **fails** | **fails** | **fails** |

**Storage Array with Self-Encrypting Drives Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| SASED-M-1 | pass | pass | pass |
| SASED-M-2 | **fails** | **fails** | **fails** |
| SASED-M-3 | **fails** | **fails** | **fails** |

**Tape Library Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| TL-M-1 | pass | pass | pass |
| TL-M-2 | **fails** | **fails** | **fails** |
| TL-M-3 | **fails** | **fails** | **fails** |

**PKCS#11 Server**

| Case | 2.0 | 2.1 | 3.0 |
|---|:---:|:---:|:---:|
| PKCS11-M-1 | **fails** | **fails** | **fails** |

## The battery of KMIPKit

`verifications/rust` of KMIPKit tries everything KMIP defines, one check
at a time, whether a server says that it does it or not. A server of the
first stage does a part of KMIP, so most checks are refused: *server
refuses* is an operation, an object, an algorithm or an attribute that the
server does not have, and says so.

| Configuration | Checks | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Not in this version | Transport error |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.0 TTLV/TLS | 630 | 256 | 0 | 293 | 0 | 16 | 65 | 0 |
| 2.1 TTLV/TLS | 630 | 274 | 0 | 303 | 0 | 16 | 37 | 0 |
| 3.0 TTLV/TLS | 630 | 274 | 0 | 327 | 0 | 20 | 9 | 0 |
| **Total** | 1890 | 804 | 0 | 923 | 0 | 52 | 111 | 0 |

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
| Deactivation Date / set by the server: Deactivation Date after Create (AES-256); Activate; Revoke; Destroy | 3.0 |
| Digest / set by the server: Digest after Create (AES-256) | 2.0, 2.1, 3.0 |
| EC Public Key: Transparent EC Public Key / the default format of Get | 2.0, 2.1, 3.0 |
| Extension Information / returned by Query Extension List | 2.0, 2.1, 3.0 |
| Extension Information / returned by Query Extension Map | 2.0, 2.1, 3.0 |
| Extractable / set by the server: Extractable after Create (AES-256) | 2.0, 2.1, 3.0 |
| Get / a Deactivated key | 3.0 |
| Locate / by Extractable | 2.0, 2.1, 3.0 |
| Never Extractable / set by the server: Never Extractable after Create (AES-256) | 2.0, 2.1, 3.0 |
| Profile Information / returned by Query Profiles | 2.0, 2.1, 3.0 |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2) / Protection Level High, Protection Period 409968000 seconds, Quantum Safe true | 2.0, 2.1, 3.0 |
| RSA Public Key: PKCS#1 / the default format of Get | 2.0, 2.1, 3.0 |
| RSA-OAEP / Hashing Algorithm SHA-256 | 2.0, 2.1, 3.0 |
| RSA-OAEP / Hashing Algorithm SHA-384 | 2.0, 2.1, 3.0 |
| RSA-OAEP / Hashing Algorithm SHA-512 | 2.0, 2.1, 3.0 |
| Revoke / Cessation of Operation | 3.0 |
| State / set by the server: State after Create (AES-256); Activate; Revoke; Destroy | 3.0 |
| Validation Information / returned by Query Validations | 2.0, 2.1, 3.0 |

## To run it again

A lab that is running, with an empty catalogue
([`installation.md`](installation.md)), the certificates of its clients in
a folder, and a checkout of [KMIPKit](https://github.com/garaguv/KMIPKit)
at the commit that `.github/workflows/ci.yml` names:

```bash
cargo xtask conformance ../KMIPKit lab-clients 5696 pkcs11
```

A port other than 5696 is a third argument, and the name of the plugin a
fourth. The door over HTTPS ([`listen.https`](configuration.md)) must be on the
port after. It writes this page. **The catalogue must be empty**: some cases
leave an object with a name, and a second run finds the name taken.
