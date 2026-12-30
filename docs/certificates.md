# Certificates

What the server does with certificates of X.509: it keeps them, and the requests for them, as any other
object ([`objects.md`](objects.md)); it **signs** them, with *Certify* and
*Re-certify*; and it says whether a chain is good, with *Validate*. The reasons are
in [decision 0111](decisions/0111-certificates-that-the-server-signs.md).

**The last three are not there unless the configuration file has them**:
[`authorities`](configuration.md#authorities-who-signs-certificates) and
[`validate`](configuration.md#validate-what-validate-trusts).

> [!WARNING]
> **Whoever trusts your authority believes what it signs.** Write the names that each may
> sign as narrow as you can, and only the clients that need it.

It was tried with the software plugin and with the fake backend of the tests, with
authorities of RSA, on P-256 and of Ed25519.

## To make an authority

The key of the authority is a private key of the server, and its certificate is a file. Take one
that is signed by an authority of yours which is not in this server: if this one has to be
changed, what everybody trusts stays.

1. **Make the pair**, with a client that will not certify: *Create Key Pair*, with *Certificate Sign*
   and *Sign* in the mask of the private key, *Extractable* false and an *Activation Date*
   that has come.
2. **Make its certificate request and have it signed.** Any program that signs by KMIP
   makes one, with *Sign*. Your authority signs it as that of an authority: `CA:TRUE`, and
   *Certificate Sign* in its *Key Usage*.
3. **Write it in the file**, with the *Unique Identifier* of the private key, and restart. From
   then on the key certifies and does nothing else: *Sign* is *Permission Denied*.

> [!WARNING]
> Until step 3, whoever may *Sign* with that key can sign a certificate by hand. Do the three at
> once, and look in the [audit trail](audit.md) at what it signed before.

**If the pair has a [key block](objects.md#wrapped-keys)**, its *Key Usage* is `S0` or `S1`: that goes before the mask.

**From step 3 the key is given to nobody**, neither wrapped nor
[as the backend keeps it](objects.md#wrapped-keys). A client with `as_kept` could have taken it before.

An authority that you have already may be registered: *Register* its private key with *Certificate Sign*
alone. It has been out of the backend, and may have been copied.

## *Certify*

**With a certificate request**, in PKCS#10, which the client makes and signs with its key:

| In the request | What it is |
|---|---|
| *Certificate Request Type* and *Certificate Request* (*Certificate Request Value* in KMIP 3.0) | `PKCS#10`, in DER, or `PEM` |
| *Unique Identifier* | Not needed. If the public key is an object of the server, name it, and the two are linked. **Or a *Certificate Request* that is an object**, and then no value |
| *Attributes* | A *Name* for the certificate, an *Activation Date*, a *Deactivation Date* and any other of an object |

**With no request**, of a pair that the server made: the *Unique Identifier* of its **public** key, and in the
*Attributes*:

| Attribute | |
|---|---|
| *Certificate Type* | `X.509`. It must be there |
| *Certificate Subject CN*, *O*, *OU*, *C*, *ST*, *L* | The parts of the subject, in the order they come |
| or *X.509 Certificate Subject* | The whole subject in DER, or empty, and the alternative names: the text of each name of DNS, and the 4 or 16 bytes of each address |

The answer has the *Unique Identifier* of the certificate. *Get* gives it.

**What the certificate has**: the names, if the authority allows all of them; the dates; the *Key Usage* and the *Extended Key
Usage* that the request asked for, or all that the authority allows if it asked for none; that it is of no
authority; the identifiers of both keys; and a random serial number.

| What is asked | The answer |
|---|---|
| A name, an address, a use or a purpose that the authority does not allow. No name at all. It lasts for longer than `max_days`, or than the authority | *Permission Denied* |
| No authority certifies for this client | *Permission Denied* |
| Several do, and the request does not say which with an *X.509 Certificate Issuer* | *Invalid Field* |
| A request that cannot be read, that its key did not sign, or of another key than the public key it comes with. To be an authority, to sign certificates or revocation lists. An extension or a part of a subject that the server does not know. A key of RSA of less than 2048 bits, or that is neither of Ed25519 nor on P-256, P-384 or P-521; or one of Ed25519 of small order, which is of nobody | *Invalid CSR* |
| CRMF, or a certificate that is not of X.509 | *Feature Not Supported* |
| A public key whose private key is not in the backend, or is not of this client, with no request | *Permission Denied*: give a certificate request |
| A public key, or its private one, that is not *Pre-Active* nor *Active* | *Permission Denied* |
| The key of the authority is not ready: it is not Active, it may leave, it is not that of `certificate_file` | *General Failure*, and the log says why |

**The dates.** Without them the certificate lasts from now and for `max_days`, and from an *Activation Date* that has passed it lasts from now too. The object of the certificate has an *Activation Date* and
a *Deactivation Date* only if you give them, so without them it is *Pre-Active*, though the certificate is good.
**Give an *Activation Date* if you may have to revoke it**: a *Pre-Active* object is revoked as compromised and for no other reason, unless it is
activated before.

## *Re-certify*

A certificate more for the same key, from the authority that signed the one it replaces. With nothing but its *Unique Identifier*, it has the
same names and the same uses. With a certificate request of the same key, by its value or by its *Certificate Request Unique Identifier*, those of the request. **The rules are those of today**: a name that is no longer
allowed is not renewed.

- It takes the names and the attributes of the old one, and each has a link to the other. The link of the public key goes to the new one. It is
  done once: then it is the new one that is renewed.
- **If the old one has dates they are copied, and the new one ends the same day.** Give an *Offset*, 0 for now, and it lasts as long as the old one did;
  or give the dates.
- One that expired is renewed. One that was revoked is not, nor is one that another authority signed: ask for a *Certify*.
- **Without a certificate request, it is only for a certificate that this server signed for a public key that is an object of yours**, with its private key in
  the backend. A certificate is public, and to have one proves nothing. Any other needs the request, which the key signs: *Permission Denied*.

> [!WARNING]
> **A key that was revoked as compromised gets no certificate again**, by *Certify* nor by *Re-certify*: neither with a new request nor with another copy of
> its certificate, nor when those objects are gone. It counts if it was revoked so in its certificate of this server, or in its private key. Make another key.

## *Validate*

Give a chain, each certificate by its value or by its *Unique Identifier*, in any order, 10 at most, and a *Validity Date* if it is not now.
**Give all of it but the end**, which is in `trusted_file`: the server looks for no certificate by itself.

| Answer | What it means |
|---|---|
| *Valid* | Each is signed by the next, the last by one of `trusted_file`, all are of that date, and none is weak: SHA-1, or RSA of less than 2048 bits |
| *Invalid* | One of them is not so, or was revoked in this server |
| *Unknown* | The chain does not get to one of `trusted_file`: one is missing, or nobody trusts its end |

A chain that is not one, such as two certificates that nothing joins, is *Invalid Field*.

> [!WARNING]
> **A certificate that another authority revoked is *Valid*.** The server reads no revocation list (CRL) and asks no OCSP responder. It knows of a certificate that
> it signed itself and that was revoked here with *Revoke*, however it is given; and of any other object of yours that was, if it is given by its *Unique Identifier*. A copy
> that somebody registered and revoked says nothing.

It does not say what the certificate is for, nor whether its name is that of who shows it: whoever asked looks at that.

## What it does not do

- **No revocation list and no OCSP**, neither made nor read. *Revoke* of a certificate changes its object, and nobody outside knows. Keep `max_days`
  short, and renew.
- No certificate for an authority, no CRMF, and no name of mail nor URI.
- No certificate of ML-DSA, nor of a key on P-224, on a curve of Brainpool or on secp256k1.
- No limit to how many a client asks for.
