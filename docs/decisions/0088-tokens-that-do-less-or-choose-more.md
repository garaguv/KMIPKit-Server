# 0088. Tokens that do less than PKCS#11 has, or choose more

**Status:** Accepted · 2026-12-27. It changes points 7, 13 and 14 of
[decision 0035](0035-the-pkcs11-plugin.md). What a token may lack goes on in points 13
and 14 of [decision 0091](0091-a-library-that-is-started-again.md).

## Context

The PKCS#11 plugin was written with SoftHSM, which takes every attribute of a
template and does what it is told. PKCS#11 2.40 lets a token do less: refuse an
attribute (`CKR_TEMPLATE_INCONSISTENT`, `CKR_ATTRIBUTE_TYPE_INVALID`), give a
key uses nobody asked for, or choose the IV of GCM. With such a token the
plugin made no pair, or did not open. And it had a defect: with long data, the
buffer of the IV was freed when the data had begun, and a token that writes its
IV later would have written in memory that is of something else.

## Decision

1. **A refused template is asked once more, without what only says no.** What is
   left out: that a key does not do what its kind never does, that a public
   object is not `CKA_PRIVATE`, and `CKA_ALLOWED_MECHANISMS`. Never what holds
   the key in the token (`CKA_SENSITIVE`, `CKA_EXTRACTABLE`, `CKA_PRIVATE` of a
   key), nor a use that kind of key may have. A template that was refused made
   nothing, so to ask again makes no second key. After any other failure it is
   not asked again.
2. **The uses are read from every new key**, and `CKA_SIGN_RECOVER` of a private
   one. If they are not those that were asked, the key is destroyed and the
   creation refused.
3. **The `CKA_ID` says who made the key and which MAC it is for**: `KMIPKit`, a
   byte with the number KMIP gives that HMAC, or 0, and 16 random bytes. In a
   token with no `CKA_ALLOWED_MECHANISMS`, nothing else says the MAC. The plugin
   refuses another MAC with that key itself. This is less than what point 13 of
   decision 0035 has, because another program with the PIN is not held to it.
   The alternative was to have no HMAC there.
4. **`other_keys: false` leaves out of the list the keys that do not begin so.**
   It is for a token that others use. The default is as before: all.
5. **With GCM and no IV of the client, a token that refuses random bytes is asked
   again with zeros**, never first. If it leaves the zeros, the answer is
   refused: they may be the IV, and a second message with it breaks GCM (NIST SP
   800-38D, section 8).
6. **Long data owns its IV and its additional data for as long as it lasts**, and
   gives them up after its session. The IV is compared with the one the client
   was told after each piece. If it changed, that piece is refused.
7. **`CKR_FUNCTION_FAILED` is not damaged data.** A busy token says it. With a
   private key it is told as damaged data all the same, as every failure of the
   call is: to tell them apart is to help who looks for the plaintext (RFC 8017,
   section 7.1.2).
8. **A token with no `CKF_USER_PIN_INITIALIZED` is logged in.** `C_Login` has its
   own answer for a PIN that is not there. No PIN was wrong then, so none is
   remembered as refused.
9. **A function the library does not have did nothing**: `UnsupportedParameters`,
   and not an outcome nobody knows.
10. **A token is known by its serial number, or by its label if `known_by: label`
   says so.** Several devices may be one token, whose serial number is that of the
   one that answers: when it is replaced, every reference would be of another token.
   With the label, exactly one token must have it each time it is looked for. The
   price is that two groups with one label are not told apart: in the wrong one a
   *Destroy* ends well, and the key stays in the other. A reference says by which of
   the two it was made (its first byte), and one of the other kind is `Internal`,
   not `KeyNotFound`: the key may be there, and a *Destroy* must not believe that
   it is gone.
11. **`change_uses: false` is for a library with no `C_SetAttributeValue`.** The
    plugin then does not declare that the token keeps the usage mask, and the server
    keeps a change of it alone. PKCS#11 has no way to ask for this before there is a
    key: a function that is there may only answer that it is not supported.

## Consequences

- A key made before this has a `CKA_ID` of 16 random bytes. Its reference works,
  and `other_keys: false` does not list it. Nothing is released yet.
- A creation takes one more attribute read in the calls it already made, and one
  more call in a token that refuses.
- The tests have a library that does each of these on purpose, in front of
  SoftHSM. No token that does them was tried.
