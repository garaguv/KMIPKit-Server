# 0062. The identity of the clients

**Status:** Accepted · 2026-12-26

## Context

A client is an enrolled certificate
([decision 0014](0014-a-client-is-an-enrolled-certificate.md)). Four things
were missing:

- a certificate could not be tied by its serial number;
- a stolen one could only be kept out by taking its client out of the file and
  starting the server again;
- a user name and a password of KMIP were refused, always;
- nothing in the file could change without a restart.

## Decision

### Certificates

1. **A third way to enrol: by issuer and serial number.** The issuer is the key
   of an authority of `client_ca_file`, never its name, as in decision 0014.
   When a certificate fits several, the most exact one says who the client is:
   the fingerprint, then the serial number, then the subject.
2. **A list of denied certificates wins over every enrolment.** It is by
   fingerprint, or by issuer and serial number.
3. **The page says to deny by serial number.** Anybody can write a certificate
   that was signed with ECDSA in a second form: its signature (r, s) is as
   valid as (r, n − s). OpenSSL verifies it, and its fingerprint is another. So a denied fingerprint does not stop a thief whose client is
   enrolled by issuer and subject. The serial number is in what the authority
   signed. The server warns at each start and at each reload if the file has
   both. (Test:
   `the_twin_of_a_certificate_escapes_a_fingerprint_and_not_a_serial_number`.)

### Users and passwords

4. **They are off unless a client has `users`, and then they are obligatory for
   that client.** A password that could be left out would protect from nothing.
   A user belongs to its client: the server looks it up among the users of the
   client the certificate is of, and nowhere else. A password never gets in
   without its certificate, nor with that of another client.
5. **A user has no permissions of its own.** What is allowed and what is seen are
   the client's. The user is in the audit trail.
6. **The file has a hash: PBKDF2 with HMAC-SHA-256, a random salt of 128 bits and
   600000 iterations.** The function is the one of NIST SP 800-132, and the cost
   the one OWASP gives for it. The cost and the salt are in the text of the hash.
   One of less than 600000 is refused, and one of more than 10000000 too, which
   would take seconds. scrypt resists special hardware better, but each check
   takes 128 MiB at the cost OWASP gives, and somebody who guesses would
   take the memory of the server.
7. **What a request is answered**, in the three versions. The specification
   leaves to the server which requests need a credential, and says that "Query
   operations used to interrogate server features and functions SHOULD NOT
   require authentication" (KMIP 2.0, 2.1 and 3.0, *Authentication*). It has one
   reason for a credential that "could not be validated, or was not found":
   *Authentication Not Successful*.

   | The client | The request | The answer |
   |---|---|---|
   | Has no users | Has no credential | It is performed |
   | Has no users | Has any credential | *Authentication Not Successful*: accepting one nobody checks would accept a wrong one |
   | Has users | Has the user and password of one of them | It is performed |
   | Has users | Has no credential, and every item is *Query* or *Discover Versions* | It is performed, if the client has the permission |
   | Has users | Has no credential, and has any other item | *Authentication Not Successful* |
   | Has users | Has a credential of another kind, or more than one | *Authentication Not Successful*. The specification says all of them "must ALL be satisfied", and this server can check one kind; two users in one request would not say who asks |
   | Has users | The user or the password is wrong, or has to wait | *Authentication Not Successful*, with the same words in the three cases |

   The refusal is of the whole request, with its line of the audit trail for each
   item.
8. **Whoever fails waits.** Five failures in a row are free. The next brings a
   wait of one second, and each one after it doubles it, up to 15 minutes. While it
   lasts nothing is checked, not even the right password. It is counted for each
   client, user and address (an IPv6 one by its /64). A success starts again
   from nothing, and a day without failures too. The two numbers are settings.
   Ten thousand are remembered at most: when there is no room, the one with the
   fewest failures is forgotten.
9. **A user that does not exist costs the same as a wrong password**: the same
   words, the same work and the same wait.
10. **A connection proves its password once.** The next requests, which bring it
    again, are compared with a digest that is made with a random secret of this
    process. Without it every request would cost 600000 iterations. A
    password that is changed in the file has to be proved again.
11. **The audit trail has the user in a column of its own**, `user_name`
    (schema change 4). A user the file does not have is written `(unknown)`, and never the
    text that arrived: people type passwords in the field of the name. No user
    can be called so.

### Reading the file again

12. **`SIGHUP` reads the file again, and applies the clients, their permissions,
    their users and the denied certificates.** Nothing else. The whole file is
    checked, as at the start.
13. **A file that is not valid changes nothing.** The server goes on with what it
    had, is *degraded*, and says so in the log as an error at once and every
    minute, until a `SIGHUP` finds a good file.
14. **A change is audited before it is applied**: a line for each thing that comes
    in and for each that goes out, with no client and the operation
    `Configuration`. If the lines cannot be written the change is not applied, and
    the server is degraded and tries again every minute by itself. With no
    catalogue no request of KMIP is performed either. Who had signed in to the [web
    console](0100-the-console-and-who-may-use-it.md) is still answered then, so the sessions
    the change would end are ended at once.
15. **The connections of a certificate that is no longer that client are closed**,
    whether it was denied or taken out. A request that is being performed ends,
    and its answer is not sent.
16. **A lab does not read its file again.** `SIGHUP` ends it, as it ends any
    program when its terminal is closed.

### Health

17. **Two questions.** `kmipkit-server health <address>`, as before, says that the
    server is alive. `kmipkit-server status <socket>` says whether it can serve,
    and if it is degraded and why, with the backend apart. The server answers it on
    a Unix socket, `status_socket`, which is off unless the file has it. It is
    text: no HTTP and no new dependency.

## Consequences

- A stolen certificate, with its key, is the client until the file denies it and
  the server reads it. No list of revoked certificates (CRL) and no OCSP is asked.
- Somebody with many addresses and the certificate has the five free failures in
  each of them.
- The failures are forgotten when the server stops, and two servers do not
  share them.
- Whoever reads the file can try to guess the passwords in it, at the cost of
  each hash.
- The certificate of the server and `client_ca_file` need a restart: a new
  authority is not accepted before it.
