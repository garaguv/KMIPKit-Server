# 0111. Certificates that the server signs, and those it looks at

**Status:** Accepted · 2026-12-30

## Context

KMIP has *Certify*, *Re-certify* and *Validate*, and the server had none of them. It kept certificates that others had signed.

An authority that signs whatever a client writes is worse than none: whoever trusts it believes that client to be anybody. The specification leaves to the
server who may certify, what is taken of a request, which authority signs and what *Validate* trusts, so all of that is decided here.

## Decision

### Who signs

1. **Nothing of it is there unless the file has it.** With no `authorities`, *Certify* and *Re-certify* are not in *Query* and are *Operation Not Supported*.
   With no `validate`, neither is *Validate*.
2. **The server writes the certificate and the backend signs it**, with the call `sign` of the contract. Any plugin that signs serves, the contract does not
   change, and what a certificate may say is decided in one place. The other way, a backend that builds the certificate, would have as many rules as backends.
3. **An authority is written in the configuration file**: its certificate, the *Unique Identifier* of its private key, which is an object of the server like any
   other, and its rules. A client cannot make one: an attribute or a mask that did would let whoever has a key be an authority.
4. **Its key does nothing else.** From when the file names it, every other use of it is *Permission Denied*, to its owner too. Whoever signed with it, or
   decrypted with it if it is of RSA, would make a certificate past every rule.
   - It must be Active, have *Certificate Sign* in its mask, be not *Extractable* and have no *Usage Limits*. If something of this is not so, the client is told
     *General Failure* and the log says what: it is for who runs the server.
   - The backend is told that it signs (*Sign*), as the contract has a call to sign and none to certify. That it signs nothing else is said by the server.
5. **What the backend signed is looked at before it is kept.** OpenSSL must find it good with the certificate of the file as all it trusts. A key that is not that of
   the certificate, or a rule of the authority above (its *Name Constraints*), ends there.
6. **It signs with SHA-256, or with the hash of its curve** (SHA-384 on P-384, SHA-512 on P-521). RSA signs with *PKCS1 v1.5*, which every reader knows. No client chooses.

### Who may, and what

7. **Two permissions, and both are needed.** The operation in the `operations` of the client, as any other; and the name of the client in the `clients` of the
   authority. All of them are of one tenant, and the key is of that one.
   - With several authorities for one client, it says which with the *X.509 Certificate Issuer* (KMIP 3.0, section 6.1.6, and here in the three versions).
     To say none is *Invalid Field*. A renewal is of the authority that signed the certificate, and nobody says it.
8. **The names are those the operator wrote.** A subject has C, ST, L, O, OU and CN, each with its list of values. An alternative name is one of DNS or an
   address, of its own lists. A rule is the text itself, or a dot and a name of DNS for all that is under it. `*.example.com` is allowed only if it is written so.
   A name of another kind (a mail address, a URI) is refused.
   - **What is not allowed is refused, and never left out.** A certificate with less than was asked is a surprise that is found late.
   - No byte of a request is copied: each part is read, held to the rules and written again. A text with a control character, a zero among them, is refused.
9. **It lasts from its *Activation Date* to its *Deactivation Date*, if the request says them**, and else from now and for `max_days`. An *Activation Date* that has
   passed is taken as now, also that of a renewal: a certificate is not of before it was made. The object keeps the date. Refused: more than `max_days`, a beginning later than that, and an end later than that of the
   authority.
   - **The two dates are of the object only if the client gave them**, as in a *Register*. So a certificate may be good, by its own dates, while its object is Pre-Active.
     If the server wrote them, *Re-certify*, which copies them, would give a certificate that ends the same day.
10. **What it is for.** *Key Usage* and *Extended Key Usage* are those the request asks for, if the authority allows all of them, or all that are allowed if it asks
    for none: a certificate that said nothing would be good for everything. What the key cannot do (to encipher, on a curve) is left out. The second has no
    default, and the operator must choose.
    - *Basic Constraints* always say that it is of no authority. A request to be one, to sign certificates or revocation lists, or to answer for the revocation of
      others is refused, and so is any extension that is not one of these.
    - A *Cryptographic Usage Mask* in the request is an attribute of the object, and changes nothing in the certificate.
11. **The serial number has 126 random bits** of OpenSSL, is positive and has 16 bytes. No counter is shared by several nodes, and nobody guesses the next.

### What is certified

12. **A certificate request of PKCS#10**, in DER or in PEM. **CRMF is not read**: *Feature Not Supported*. Its key must have signed it, which is the proof that the client has
    it. A challenge password, and what a program says of itself, is passed over.
    - The specification says that what the request has "takes precedence" over the *Attributes*. So a subject in the attributes is not looked at if there is a request.
    - With a *Unique Identifier* too, that public key must be the one of the request, or it is *Invalid CSR*: its object would have a link to a certificate of
      another key.
13. **A public key of the server, with no request.** The names are in the *Certificate Attributes* or in the *X.509 Certificate Subject*, which are the server's in any other
    request, and the attributes must say the *Certificate Type*, as the specification asks.
    - **The proof is that the backend has the private key.** The public key has a link to a private key that the client sees, and the backend says which public key that
      one has (`describe_key`). The link by itself proves nothing: a client writes it. A public key that was registered needs a certificate request.
    - It serves for a pair that cannot sign, which can make no request.
14. **Keys of RSA from 2048 to 8192 bits, and on P-256, P-384 and P-521.** The size is looked at before the signature of the request is verified.
15. **A key that is not Pre-Active nor Active gets no certificate**, nor does one whose private key is not. The key of an authority gets none either.

### Renewing

16. ***Re-certify* is for the same key**, by the authority that signed the certificate, under the rules of today: names that are no longer allowed are not renewed. With no
    certificate request the new one has the names and the uses of the old one; with one, those of the request, whose key is the same.
    - One that was revoked, for any reason, is not renewed. One that expired is.
    - **A certificate is public, and is no proof.** With no certificate request it is renewed only if this server signed it and the client has its private
      key here, as in point 13. Any other needs a request ([0118](0118-what-is-held-of-keys-and-certificates-that-went-out.md)).
    - **A key that was revoked as compromised gets no certificate again**, by any way, nor when its object is gone.
    - The names of the object, the links, the *Offset* and the dates are as in a *Re-key* ([decision 0061](0061-a-key-that-replaces-another.md)). It is done once.

### What is written

17. **There is no row of the journal**: nothing is made in the backend. A line of the audit trail says that a certificate is going to be signed; the backend signs; and one
    transaction has the certificate, the links, the *Certify Counter* and the line of the result, with the name of the authority and the serial number.
    What is cut in between leaves a line with no result, and a certificate that nobody was given and nobody keeps.
18. **Neither is asynchronous**, as no operation of this server is, and a batch with one of them cannot be undone.

### *Validate*

19. **It is done by the server, with no backend**: nothing of it is secret. OpenSSL looks at the signatures, the dates, who may sign and the strength: 112 bits at
    least, so nothing with SHA-1 nor with RSA of less than 2048.
20. **It trusts the certificates of `validate.trusted_file` and no other**: not those of the system, not those of `listen`, not the authorities of the server.
21. **The certificates of a request are one chain, in any order.** The one that signed none of the others is what is validated, and each of the others must be of use. If they
    are not one chain, it is *Invalid Field*.
22. ***Unknown* is that the chain does not get to one that is trusted**; *Invalid*, that something in it is wrong.
23. **Of revocation it knows what this server knows.** A certificate that is given by its *Unique Identifier* and was revoked here is *Invalid*. **No revocation list is read
    and no OCSP responder is asked.** One given by its value counts as revoked if this server signed it and it was revoked here. A copy
    that a client registered and revoked says nothing: it could be the certificate of another.

## What the test cases of OASIS ask

No mandatory case asks for any of the three. **TC-REKEY-9 to 12**, of KMIP 2.1 and 3.0, do *Certify* and *Re-certify*, and **do not pass**: they make a pair in
the server, and certify its public key with a certificate request that has another key, the same in every run. That is what point 12 refuses. The rest of what
they look at, the names and the rotation, is tried by `tests/certify.rs` with a request of the right key.

## Consequences

- A server with an authority is an authority: who can write its configuration file can have any certificate signed.
- **A client that is enrolled by `issuer_and_subject_of` is whoever has that subject from that authority.** If one of `authorities` could sign it, the file is refused.
- There is no revocation list, so what was signed is good until it ends. The default is 90 days.
- To make the certificate of the authority itself, its key has to sign once: *Certificate Sign* and *Sign* in its mask, before the file names it
  ([`certificates.md`](../certificates.md#to-make-an-authority)). A command that did it for a key that only certifies would be better, and there is none.
