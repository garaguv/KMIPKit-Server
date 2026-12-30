# What this server adds to KMIP

Everything here is of KMIPKit-Server and of no version of the standard. All the
rest that the server does is KMIP. **No operation is added**: these are the values
and the attributes that KMIP leaves to each vendor (KMIP 2.1, sections 4.60 and 11).

A client library reads them from [`vendor.yaml`](../vendor.yaml), in the format of
[KMIPKit](https://github.com/garaguv/KMIPKit/blob/main/vendors/README.md). A test
holds that file, this page and the code to be the same.

They are for keys that leave or come wrapped, for what a *key block* says of a
key, that of ASC X9.143, which was TR-31 before, and for deriving the keys of payments. How a client uses them is in
[`objects.md`](objects.md#wrapped-keys); the reasons, in decision
[0110](decisions/0110-contract-0-5-and-keys-that-leave-wrapped.md).

## A value of *Wrapping Method*

| Name | Value | What it is |
|---|---|---|
| *As Kept By The Backend* | `0x80000001` | The key in the form in which its backend keeps it, under a key that never leaves the backend. It goes with no *Encryption Key Information* |

It has a permission of its own, `as_kept`
([`configuration.md`](configuration.md#wrapped-keys)).

## Values of *Derivation Method*

Those of payments, for *Derive Key*. **Each makes a key**, and gives no cryptogram, no PIN and no value of a card. What each takes is in
[`crypt.md`](crypt.md#a-key-made-of-another), and the reasons in decision [0115](decisions/0115-derive-key.md).

| Name | Value | What it is |
|---|---|---|
| *DUKPT Initial Key* | `0x80000001` | The initial key of a terminal, of a base derivation key: ASC X9.24-1 with 3DES, and ASC X9.24-3 with AES. `B0` gives `B1` |
| *EMV Card Key A* | `0x80000002` | The key of a card, of that of its issuer, by the option A of EMV Book 2, annex A1.4. The new key has the usage of the base |
| *EMV Card Key B* | `0x80000003` | The same by the option B: with an account of more than 16 digits, of their hash. With fewer it is the option A |
| *EMV Card Key C* | `0x80000004` | The same by the option C, which is of AES |
| *EMV Session Key* | `0x80000005` | The key of a session, of that of a card: the *common session key* of annex A1.3 |

## The attributes

They are *Vendor Attributes* with the *Vendor Identification* `KMIPKit`. A client may
not give another attribute with that identification. Each has one value.

| Name | Type | What it says | Its values |
|---|---|---|---|
| `KeyUsage` | Text String | What the key is for | Two characters of X9.143: `D0` data, `K0` and `K1` wrapping, `M3` a MAC, `S0` signatures, `C0` card verification, `P0` PINs, or any other |
| `ModeOfUse` | Text String | What may be done with it | One character: `B` both ways, `E` encrypt or wrap, `D` decrypt or unwrap, `C` make and verify a MAC, `G` make it, `V` verify it or a signature, `S` sign, `X` derive, `N` no restriction |
| `KeyVersionNumber` | Text String | The version of the key | Two characters. `00`: it has none |
| `Exportability` | Text String | Whether it may leave under another key | `E` under a trusted one, `N` never, `S` under any |
| `OptionalBlocks` | Text String | The optional blocks of its key block | One after the other, as the key block writes them: `KS1800604B120F9292800000` |
| `KeyCheckValue` | Byte String | A few bytes by which two people see that they have the same key | From 2 to 16 bytes |
| `KeyCheckValueMethod` | Text String | How that is computed | `Zeros`, a block of zeros encrypted, which is done with 3DES; `CMAC`, the CMAC of one, with AES; `HMAC`, the HMAC of no data, with a key of HMAC |
| `TrustedForWrapping` | Boolean | Whether other keys may leave wrapped with this one | `true` or `false` |
| `CameAs` | Text String | How a symmetric key that a client brought came | `Clear`, `Wrapped` under another key, or `AsKept`, as the backend keeps it |

- The first five are given in the request that makes or brings the key, or each key
  of a pair, with `KeyUsage` at least, and **nobody changes them afterwards**. What the client
  does not say, the server fills in from the *Cryptographic Usage Mask* and
  *Extractable*. A key that is made without them has none.
- The two of the check value are the server's, if its backend gives one. A client
  that brings a key may give them, and the server compares.
- `TrustedForWrapping` is given and taken away with *Set Attribute*, *Add
  Attribute*, *Modify Attribute* and *Delete Attribute*, by a client with the
  permission `trust`. In a request that makes an object it is refused. The server
  gives it by itself to some keys that it makes
  ([which](objects.md#which-keys-wrap)).
- `KeyVersionNumber` from `c1` to `c9` is of a part of a key, and the server gives it: a client that says one is refused ([`objects.md`](objects.md#a-key-in-parts)).
- `CameAs` is the server's, and no client says it nor changes it. **Look at it before you trust a key, and do not trust one for what it says**: `Wrapped` and `AsKept` are how it came the last time, and it may have been in the clear before. As for `Clear`: whoever brought it in the clear knows it, and may
  open what it wraps; so may who had the key that wrapped it. A key that this server made has none.
- *Locate* finds objects by any of them.
