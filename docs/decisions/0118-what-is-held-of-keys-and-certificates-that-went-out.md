# 0118. What the server holds to, of keys and certificates that went out

**Status:** Accepted · 2026-12-30. It corrects points of [0110](0110-contract-0-5-and-keys-that-leave-wrapped.md),
[0111](0111-certificates-that-the-server-signs.md) and [0115](0115-derive-key.md). None of them was published.

## Context

A key that leaves wrapped can come back as another object, and a certificate is public, so anybody can register a copy. What the
server knew was of the first object: its links, its state, that it was revoked. The new one had none of it.

A link is the word of a client. So is a certificate that it registers.

## Decision: what the server writes

1. **Two facts, in attributes of the *Vendor Identification* `y`**, which is that of the attributes a server makes and no client sets (KMIP 2.1, section 4.60). Each is a text,
   which a search has an index for:
   - *Public Key Hash*, in a private key, a public one and a certificate. Two halves are found by it, whatever their links say. Of a private key that
     comes wrapped, the backend says the public half, and one that does not say it is not kept.
   - *Signed Here* and *Signed Here Key Hash*, in a certificate that an authority of this server signed. No copy of it has them.

## Decision: a key leaves for another place

2. **A public key whose private half is in the server wraps nothing**, whatever the links say and whoever has it. It is asked when somebody trusts it, and again each time it
   wraps, because the private one may come later, or at the same moment.
3. **A private key whose public half is trusted opens nothing here**, neither by *Decrypt* nor to unwrap: it came after, and what left before would be read here.
   - So to take the trust away of a public key lets its private half open what left under it. Do it when nobody needs those copies.
4. **It is said that the private key is in the server, and not whose it is.** In another tenant it is in another place, and nothing is said.
   - **This is the one search of an operation of KMIP that goes past what its client may see.** It is in one file, `wrap.rs`, and a test holds the list of the files that do it. A
     client learns that somebody of its tenant has the other half of a key that it holds itself, and no more.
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
   - Of a usage that KMIP has no word for, an empty mask says nothing, and the mode is that of the key.
   - As the backend keeps it, a key says what it was made with: nobody can change that. It is one reason more for its permission.
8. ***Usage Limits* and dates do not travel in a key block**, and the pages say it. Who gives a key away gives it whole.

## Decision: a certificate proves nothing of who shows it

9. ***Re-certify* with no certificate request is for a certificate that this server signed, and with the proof that *Certify* asks**: the certificate has a link to a public key,
   that one to a private key of the client, and the backend says that it is its half. Any other renewal has a request, which the key signs.
10. **A key that was compromised gets no certificate again**, by *Certify* nor by *Re-certify*, with a new request or with a copy of its certificate. It counts if
    it was revoked so:
    - in a private key object of it, whoever has it: they had the key;
    - in a certificate that this server signed, whose owner proved to have the key;
    - in its public key object, if its owner has the private one too.
    - It does not count in a copy that a client registered. Anybody could end the certificates of another.
11. **A certificate that this server signed and that was revoked is not renewed through a copy**, and is *Invalid* for *Validate* by its value too, by its issuer and serial number.
12. **An *Import* does not replace a certificate that this server signed, nor a key that was compromised**: what is known of them would be lost. An *Export* leaves these
    marks out, because they are facts of this server, and an *Import* that brings one is refused.
13. **An *Obliterate* takes the memory away**: it removes the object, and with it what was known. It is an operation of its own that the operator gives.

## *Always Sensitive* and *Never Extractable*

They stay as they were, true for an object that was registered *Sensitive*, or not *Extractable*, and never changed. The specification says of the first: "set it to True if the
Sensitive attribute has always been True" (KMIP 2.1, section 4.3; 3.0, the same), and of the second, "if the Extractable attribute has always been False" (4.33). It is of the attribute of
the object, and not of the life of its key before. **So neither says that nobody has seen the key**, and nothing in the server takes them for that: trust is given by what was asked
when the server made the key ([0110](0110-contract-0-5-and-keys-that-leave-wrapped.md), point 15), and *Derive Key* only passes them on.

## What follows

- Each use of a public key to wrap, of a private key of RSA to open, and each certificate, has one or two searches more, by an index.
- **Objects that a catalogue has from before this have no *Public Key Hash***, so their other half is not seen. No version was published with them.
