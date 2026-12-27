# 0069. What the Baseline Server still asked for

**Status:** Accepted · 2026-12-26

## Context

Every server profile of KMIP asks for the *Baseline Server* (Profiles 2.0 and
2.1, section 5.1.2). The server passed its mandatory cases, and did not do all of it. What was
missing:

- **Attributes of a certificate.** Section 4 of the specification says of each
  attribute which objects "SHALL always have a value" and who sets it. Of a
  certificate the server sets, at *Register*, *Certificate Type*, *Certificate
  Length*, *Certificate Attributes* and *Digital Signature Algorithm*, which it had,
  and *Cryptographic Algorithm* (4.13), *Cryptographic Length* (4.15), *X.509
  Certificate Identifier* (4.61), *Issuer* (4.62) and *Subject* (4.63), which it had
  not.
- ***Set Endpoint Role*, and *Notify* and *Put* from the server.** The profile lists
  *Discover Versions*, *Notify*, *Put*, *Query* and *Set Endpoint Role* under
  "Supports Server-to-Client Operations". No mandatory case plays them. So a server
  that does not send them passes every case and is not a *Baseline Server*.
- **The *Basic Authentication Suite*** (section 3.1), which each conformance clause
  asks for: TLS 1.3 with `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_256_GCM_SHA384`,
  TLS 1.2 only with some old suites in CBC, port 5696, and "SHALL NOT support any
  cipher suite not listed above". The three suites of TLS 1.3 that OpenSSL turns on
  are one too many, and there was no setting.

*Baseline Server* of KMIP 3.0 asks for more operations (credentials, users, *Login*,
*Deactivate* and others) that are not there.

## Decision

### The certificate

1. **The five attributes are read from the certificate**, at *Register* and at
   *Import*. The serial number is the field of the certificate as it is, the DER of a
   number with its tag and its length, because TC-IMPEXP-5 and TC-CERTATTR-1 have it so and the
   specification says only that it is bytes.
2. **Its format is said as each version says its default**: *X.509* in KMIP 2.0 and
   2.1 (table 81 of 2.1) and *Raw* in 3.0 (table 117), in *Key Format Type* and in its
   *Digest*. The catalogue keeps one, *X.509*.
3. A certificate registered before keeps what it had: nothing is released.

### Who listens, and to what

4. **A client asks to be told with *Set Endpoint Role*, and in no other way.** There
   are no subscriptions, no filters and no list kept in the catalogue: the
   specification has none. A transaction that had begun when it asked is told too.
5. **Either value of the *Endpoint Role* exchanges the roles.** The table of the
   payload calls it "the endpoint role for the server to apply" and the text says that
   after it "the server assumes the client role". A client that follows the table
   sends *Client*, and `kmipkit` sends *Server*. There is one thing it can mean on a
   connection where the server is the server, so both mean it, and the answer
   repeats the value.
6. **What the server sends, and with whose permission.** *Notify*, for a change of
   attributes, to who may *Get Attributes*. *Put*, for the object that replaces
   another in a *Re-key*, to who may *Get*, and through the same code as a *Get*: what
   is *Sensitive* does not leave, and there is a line in the audit trail before
   anything is sent. In both, of the objects the client sees. The permissions are looked at each time, so
   that a client that was taken out, or that lost one, hears nothing more. So is the
   user that asked, with its password: the connection ends when it has another. A user
   made by KMIP ([decision 0070](0070-users-made-by-kmip.md)) is asked for in the
   catalogue before each message, with its password and its certificate, and is told
   what its groups may *Get* and *Get Attributes* of. If the catalogue does not
   answer, the connection ends. It ends too when `SetEndpointRole` is taken away. Nobody
   is told of the users, groups and credentials themselves.
   A new key is not sent if it does not replace another: who made it has its
   identifier, and nobody else sees it.
7. **The changes are taken where they are saved**, in a layer over the catalogue that
   sees every transaction. So no operation can forget to tell, those of the
   journal and of the comparison included, and nothing is told that was not saved.
8. **It is the best that can be done with no memory.** What happens while a client
   is not listening is not told later. When something may have been missed (a
   thousand changes wait, or a commit lost its answer) the connection is closed: the
   client that comes back knows it has to look.
9. **A silent connection is asked** with *Discover Versions* every third of the time a
   connection may say nothing, which is twenty seconds by default: under the thirty
   that `kmipkit` waits for by default.

### The profiles that are announced

10. ***Query Profiles* is computed, and never a list that is written.** A profile is
    said when the server has each operation and object it names; the backend declares
    each key that its mandatory cases make, keep or use; and the door has the TLS, the
    suites and the port of the *Basic Authentication Suite* exactly.
11. **Only a profile whose mandatory cases the continuous integration plays, and that
    pass, can be said**: *Baseline Server*, *Symmetric Key Lifecycle Server*,
    *Symmetric Key Foundry Server*, *Asymmetric Key Lifecycle Server* and *Basic
    Cryptographic Server*, of KMIP 2.0 and 2.1, with the version of each. None of 3.0
    until its *Baseline Server* is done.
12. **The default TLS does not change, so by default no profile is announced.** Without TLS 1.2 a client that is there today
    would be left out, and with it the profiles ask for suites with no forward secrecy
    (`TLS_RSA_WITH_AES_*_CBC_SHA256`) and forbid others that are better. Two settings
    let the operator choose. `docs/configuration.md` says which values.
13. ***Query RNGs* answers *Unspecified***, which the specification asks of a server
    that cannot say more. The contract of the plugins does not ask a backend for it.

The cases that are not mandatory, played by hand: TC-IMPEXP-5, TC-CREG-1 and
TC-Q-RNGS-1 of KMIP 3.0 pass, and TC-IMPEXP-5 and TC-CERTATTR-1 of 2.1 and TC-CERTATTR-1 of
3.0 with the date of today. (TC-CERTATTR-1 also names a use of keys, *Content
Commitment*, that the library does not read, and was played with another.) The two of 2.0 say *Raw* in the *Digest*, where
the table of 2.0 has *X.509*: they pass with the table's.

### Other clients

14. **No client of another maker is played against the server yet.** PyKMIP speaks
    KMIP 1.x. The image of Cosmian KMS that the continuous integration already runs
    has a client, `ckms`, but it sends KMIP over HTTP, to `/kmip/2_1`, and this server
    speaks TTLV over TLS alone. It can be tried when the server has HTTPS. What is
    played is the cases of OASIS and the battery of KMIPKit, whose player and client
    are of the same library as the server: an error the library makes in both
    directions would not be seen.

## Consequences

- A client needs a new permission, `SetEndpointRole`, and a listening connection counts
  among those of the client (`limits.max_connections_per_client`).
- A client that listens and may *Get* is sent the new key of each *Re-key* of its
  objects. One that should not have it must not have `Get`.
- *Put* leaves the object not *Fresh*, as a *Get* does, and that is a change that is
  told.
- What is told is of this server: with two servers on one catalogue, each tells what it
  changed. A state that changes because a date came is not told, because nothing is
  written then.
- The profile says what the server finds of itself. If a proxy gives the port another
  number, the server does not know.
