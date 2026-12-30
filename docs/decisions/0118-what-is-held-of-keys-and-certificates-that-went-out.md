# 0118. What the server holds to, of keys and certificates that went out

**Status:** Accepted · 2026-12-30. It corrects points of [0110](0110-contract-0-5-and-keys-that-leave-wrapped.md),
[0111](0111-certificates-that-the-server-signs.md) and [0115](0115-derive-key.md). None of them was published.

## Context

A key that leaves wrapped can come back as another object, and a certificate is public, so anybody can register a copy. What the
server knew was of the first object: its links, its state, that it was revoked. The new one had none of it.

A link is the word of a client. So is a certificate that it registers. And an object may be taken away by its owner, with all that was known of it.

## Decision: what the server writes

1. **Marks, in attributes of the *Vendor Identification* `y`**, which is that of the attributes a server makes and no client sets (KMIP 2.1, section 4.60):
   - *Public Key Hash*, in a private key, a public one and a certificate. Two halves are found by it, whatever their links say. Of a private key that
     comes wrapped, the backend says the public half, and one that does not say it is not kept. It is of what whoever has a private key cannot choose: the modulus of RSA, whatever the
     exponent, and of a point on a curve the first of its numbers.
   - *Signed Here* and *Signed Here Key Hash*, in a certificate that an authority of this server signed. No copy of it has them.
   - *Made Of*, in a secret that two keys share: which two, and of what.
2. **Facts, in a table of the catalogue, `key_facts`, by the tenant and one of those hashes.** Of a key: which half of it came first, the private one here or the public one trusted to take
   keys out; and whether it was compromised. Of a certificate signed here: whether it was revoked.
   - **They are written with the object, in its transaction, by the two functions of the catalogue through which every object goes**, `insert_object` and `replace_object`. No operation writes
     them, so none can forget it.
   - **They stay when the object is gone**, by *Destroy*, *Obliterate* or an *Import* in its place. No row names an object nor a client, so an object that is obliterated is gone: what is left is that some key,
     which nobody can tell from its hash without having it, was compromised.

## Decision: a key leaves for another place

3. **Of the two halves of a key, a tenant has the private one or trusts the public one, and never both.** Whichever came first, for good:
   - the private half of a public key that is or was trusted **does not come in**, by *Register*, *Import*, wrapped, as the backend keeps it nor by an adoption: *Permission Denied*;
   - a public key whose private half is or was here **is not trusted**: *Invalid Attribute Value*. It may have left wrapped, and come back.
   - It is the same two functions that refuse it. The row has the tenant and the hash as its key, so of two transactions at once one waits for the other, and loses.
   - **One gate where keys come in, and not one for each use.** To ask in each operation that opens something had been tried, and one was left out. A new operation writes its object as all do.
4. **And a private key opens something only if that is known of it**: *Decrypt*, *Decapsulate*, unwrapping and *Derive Key*. It is asked in the one function through which every use of a key goes, and each use
   says there whether it opens, or the server does not compile. It is for what a catalogue had from before:
   - the server gives its mark to each key and certificate that has none, the public ones first, from what it keeps or, of a private key, from its backend. **Nothing is attended before**, however it comes to attend: when it starts, when a
     catalogue that did not answer does, or when one that was restored is accepted. If it cannot, it goes on holding the catalogue, says why, and tries again;
   - a private key whose public half was trusted already, or whose backend does not say which it is, **opens nothing**. It signs, and it is destroyed, as any other.
   - It is said that the private key is or was in the server, and not whose it is. In another tenant it is in another place, and nothing is said.
5. **Of a symmetric key**, the server cannot see that two are the same: a device gives no hash of a key. What it can keep is that a key that it made to wrap does not come
   back as one for something else:
   - in a key block it comes back with the usage it had;
   - with no key block (`KeyUsage`), one that is trusted is not given as the backend keeps it.
   - One that a client registered in the clear is known to that client. Whoever trusts it knows that.

## Decision: a key that is over

6. **A key that is *Deactivated* or *Compromised*, or past its *Protect Stop Date*, leaves wrapped only for a client with the permission of [decision 0028](0028-a-key-that-is-not-active.md)
   for that state** (`process_with_keys`). Without it, a copy would be a new object, *Active* and with new limits. One that is *Pre-Active* leaves: it is given before it is used.
7. **A key block says what the key may do now.** If its mask is narrower than its mode of use, or the key is over and only processes, the block has the mode that says that: `B` is
   `E` for a key that only encrypts, and `D` for one that is over. If X9.143 has no letter for it, the key does not leave in a block.
   - The contract has a field for it, `WrapKey::mode_of_use`. A backend that cannot says so, and the key does not leave.
   - Of a usage that KMIP has no word for, as that of a key for PINs, an empty mask says nothing, and the mode is that of the key, whichever it is: `N` leaves as `N`. To write `B` there would be less, and nobody asked for less.
   - Of a usage that it has a word for, a key with an empty mask does nothing, and does not leave in a block.
   - As the backend keeps it, a key says what it was made with: nobody can change that. It is one reason more for its permission.
8. ***Usage Limits* and dates do not travel in a key block**, and the pages say it. Who gives a key away gives it whole.

## Decision: a certificate proves nothing of who shows it

9. ***Re-certify* with no certificate request is for a certificate that this server signed, and with the proof that *Certify* asks**: the certificate has a link to a public key,
   that one to a private key of the client, and the backend says that it is its half. Any other renewal has a request, which the key signs.
   - **So the backend has to be right.** A private key in PKCS#8 says which its public half is, and may say that of another. The contract asks the backend to see that they go together, and the checker tries it: whoever
     had the public key of another would get its certificates, and end them. It measures the numbers before it tests them: they are of whoever sends the key.
10. **A key that was compromised gets no certificate again**, by *Certify* nor by *Re-certify*, with a new request or with a copy of its certificate. It counts if
    it was revoked so:
    - in a private key object of it, whoever has it: they had the key;
    - in a certificate that this server signed, whose owner proved to have the key;
    - in its public key object, if its owner has the private one too, whichever came first.
    - It does not count in a copy that a client registered. Anybody could end the certificates of another.
11. **A certificate that this server signed and that was revoked is not renewed through a copy**, and is *Invalid* for *Validate* by its value too, by its issuer and serial number.
12. **An *Export* leaves the marks out**, because they are of this server, and an *Import* that brings one is refused.
13. **A public key of Ed25519 of small order is refused** in a *Register*, a certificate request and a certificate, and a chain with one is *Invalid*. There are eight such points, and anybody makes with them a signature that
    verifies: no private key has them.

## Decision: who trusts a symmetric key sees how it came

14. **`CameAs`, an attribute of `KMIPKit`, says of a symmetric key that a client brought whether it came in the clear, wrapped or as the backend keeps it.** The server writes it, and nobody else. Whoever brought it in the clear knows
    it, and may open what it wraps. A ceremony needs such keys, so they can be trusted: it is for whoever trusts them to know.
    - **It says how it came the last time.** A key that came in the clear, left and was brought again says `Wrapped` or `AsKept`. So `Clear` is a reason not to trust a key, and the other two are none to trust it.

## *Always Sensitive* and *Never Extractable*

They stay as they were, true for an object that was registered *Sensitive*, or not *Extractable*, and never changed. The specification says of the first: "set it to True if the
Sensitive attribute has always been True" (KMIP 2.1, section 4.3; 3.0, the same), and of the second, "if the Extractable attribute has always been False" (4.33). It is of the attribute of
the object, and not of the life of its key before. **So neither says that nobody has seen the key**, and nothing in the server takes them for that: trust is given by what was asked
when the server made the key ([0110](0110-contract-0-5-and-keys-that-leave-wrapped.md), point 15), and *Derive Key* only passes them on.

## What follows

- **A pair that is made here never takes keys out, not even after its private key was moved to another place and destroyed here.** The pair is made there, and its public key brought.
- Each object with a key that is written, each private key that opens and each certificate has a row of a table read more, by its key. No operation of KMIP searches the objects of other clients.
- **A batch that is undone puts its objects back, and not what was remembered of them.** A key that was revoked as compromised in it gets no certificate again. It is the side to err on.
- **What is not remembered**: that a certificate from before the marks was signed here, for nothing tells it from a copy; and of a key that was destroyed before them, anything. No version was published with them.
- `key_facts` only grows: a row for each pair, for each certificate that was revoked and for each base that derives.
