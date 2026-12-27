# 0077. KMIP over HTTPS, in TTLV, JSON and XML

**Status:** Accepted · 2026-12-27

## Context

The Profiles define, beside TTLV over TLS, an HTTPS profile, a JSON one and an XML one. The
three have the same text in KMIP 2.0, 2.1 and 3.0:

| What | The Profiles say | The server |
|---|---|---|
| HTTP | SHALL support 1.0 and 1.1, over TLS | Both |
| Method | The client uses `POST` | `POST`, and 405 to any other |
| Path | SHOULD support `/kmip` | `/kmip`, or `listen.https.path` |
| `Content-Type` | SHALL be `application/octet-stream`, `application/json` or `text/xml` | The three. It answers in that of the request, and 415 to any other |
| `Content-Length` | SHALL be there | In every answer |
| `Cache-Control` | SHALL be `no-cache` | In every answer |
| Status | SHALL be 200 if there is a KMIP response | 200, also when the response is a failure |
| Port | SHOULD be 5696 for HTTPS too; MAY be another | It is a setting. One port cannot have both here, so with the first door on 5696 this one has another |
| TLS and who the client is | As in the Basic Authentication Suite | The settings and the certificates of the first door |
| JSON, XML | A Baseline Server, in that encoding. *Maximum Response Size* counts the size in TTLV | The same code answers, in TTLV, and its response is written in the encoding at the end |
| Server to client | A server that does it SHALL behave as an HTTPS client | It does not over HTTPS: point 7 |

The mandatory cases are one in each: MSGENC-HTTPS-M-1, MSGENC-JSON-M-1 and MSGENC-XML-M-1,
for each version.

The Profiles do not say what to do with an HTTP request that is wrong, nor how much of one
to read. HTTP faces the network, and two readers that understand a request in two ways are a
known way in.

## Decision

1. **A second door, closed unless the file opens it** (`listen.https`), at an address of
   its own. Everything else is that of the first: the certificate, the authorities, the
   clients and their users, the permissions, the limits and the count of connections.
2. **The reader of HTTP is that of `kmipkit`.** These were compared:

   | Reader | For | Against |
   |---|---|---|
   | The listener of `kmipkit` | It is the listener the server has, with its TLS, its limits and its timeouts. It reads what KMIP needs and no more: a line, headers, a body. Its fuzzer is there | It is ours: nobody else tries it |
   | `httparse` | Small, and very used | It reads the head alone. The length, the chunks, the limits and the time, which is where the faults are, would be ours. One crate more |
   | `hyper` | The most used, whole | Asynchronous, and the server is not ([decision 0003](0003-a-synchronous-core-one-thread-per-connection.md)). It would need a second TLS and its own count of time |
   | A reader in the server | None that the first has not | [Decision 0006](0006-how-the-server-depends-on-kmipkit.md), point 6: what the library lacks is added in the library |

   What it lacked was added there: that a name of a header with a space, a lone carriage
   return, and `Transfer-Encoding` in HTTP/1.0 are refused; a status for a wrong head and for a large
   body; the encoding of each request; that the server hears of a text it cannot
   read; and that the depth of an XML is looked at before it is parsed.
3. **What can be understood in two ways is refused**, and the connection closed: a length and
   chunks together, two lengths, a name with a space. **Chunks alone are read**, within the
   limit of the body: HTTP/1.1 obliges whoever reads it (RFC 9112, section 7.1), and the
   Profiles ask for HTTP/1.1.
4. **An error of HTTP is a status and nothing else.** No body, no name of the server. What
   KMIP can answer, it answers: a JSON or an XML that is not a request has a KMIP response, in
   its encoding, with *Invalid Message*, and the connection goes on. It was read whole, so
   the next one starts where it should. XML has no way to write some characters, those of
   control among them: an answer that has one, such as the name of an object that was given in
   TTLV, is *General Failure* there, and says that what was asked may be done.
5. **It is not for a browser.** The three types are not among those a page may send to
   another site without asking (`OPTIONS`), and the answer to that is 405, with no header of
   CORS.
6. **JSON and XML are read as the Profiles write them.** Two forms more, which other programs
   write, are read with `accept_other_forms`, which is off.
7. **The server never asks first over HTTPS.** *Set Endpoint Role*
   ([decision 0069](0069-the-baseline-server.md)) is answered *Operation Not Supported*
   there, and *Query* over HTTPS does not say it. A connection of HTTP has one side that
   asks. To send *Notify* and *Put* the server would have to open connections to
   an address of the client, which is another thing: nothing in the configuration says one. It
   sends them on the first door.
8. **The audit trail says the door and the encoding of each request**, in a column of
   its own: `tls ttlv`, `https ttlv`, `https json`, `https xml`. A line that has it is hashed
   as `KMIPKit-Server audit line 2`, with the door at the end; the lines from before are as they
   were, and stay checked. It is not hidden in the number of the request: the trail is read by people,
   with SQL, and by other programs.
9. **A ticket of *Login*** ([decision 0078](0078-the-rest-of-the-baseline-server.md)) **is of
   the server and of the certificate it was given on, and not of the door**: one that a door
   gives is taken by the other, and ended by it.
10. **With this door, *Query Profiles* says *JSON Server* and *XML Server* too**, in KMIP 2.0
   and 2.1, and under the same conditions as *Baseline Server*, which both ask for. They ask
   for the TLS and the port of the first door as well (Profiles 2.1, section 3.1), and it has
   them; the port of HTTPS may be another (section 3.2). **It never says *HTTPS Server***,
   though its case passes: "KMIP servers that support server to client operations SHALL behave
   as a HTTPS client" (section 5.3.2), this server supports them, and it does not (point 7).
11. **The mandatory cases of nine server profiles more are played**: HTTPS, JSON, XML, *Opaque
    Managed Object Store*, *AES XTS*, *Quantum Safe*, *Storage Array with Self-Encrypting Drives*,
    *Tape Library* and *PKCS#11*. The first three over HTTPS, each in its encoding, and the rest over
    TLS. What does not pass is in [`conformance/`](../../conformance), with its reason, and none of the
    last six is announced.

## Consequences

- One path of code answers: a request is TTLV when it reaches it, whatever it was. No
  permission, quota or journal knows of the doors.
- A JSON or an XML takes several times its size in memory while it is read. The limits of the
  file bound it, and
  [`configuration.md`](../configuration.md#listenhttps-a-second-door-over-https) says how much.
- Until the changes of point 2 are in a version of `kmipkit`, `Cargo.toml` takes one commit of
  it, as decision 0006 says. `cargo xtask check` looks that it is a commit, and refuses it once
  the first heading of `CHANGELOG.md` is a version and not *Unreleased*.
