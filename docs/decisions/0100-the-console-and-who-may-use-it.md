# 0100. The console, and who may use it

**Status:** Accepted · 2026-12-27

## Context

The server was looked at with commands on its machine, a file in YAML and the metrics. A
web console shows the same to whoever operates it, in a browser, and may later change
things. It is a new way into a server that keeps keys, and a browser is an odd client: it
sends the certificate and the cookies of a site by itself, to whatever page asks it to.

This decision is about the door: who gets in, the session, what is checked of each request, and how
the page gets into the program. What the API gives is in decisions 0101 and 0103, and the page is in 0102.

## Decision

1. **A door of its own, closed unless the file opens it** (`console`), at an address that no
   other door has. The program has it only if it was built with the feature `console`; one that
   was not refuses a file that has the block, and does not pass it over.
2. **The TLS is that of the door of KMIP**: the same listener of `kmipkit`, certificate,
   versions, cipher suites and authorities. What the listener lacked was that it gave nothing
   but messages of KMIP. As [decision 0006](0006-how-the-server-depends-on-kmipkit.md) says,
   it was added there: `Connection::receive_http` and `reply_http`, with the reader of HTTP that
   the [door over HTTPS](0077-kmip-over-https.md) has. So there is no second TLS and no second
   reader of HTTP.
3. **Two things to get in: a certificate, and a user with its password.**
   - The certificate is of a client that has the console: `console: look` or `console: change`
     in its block, none unless it is written. Without it the connection ends as it does on the
     door of KMIP: nothing is read, nothing is said, and the log has the fingerprint. It is the
     same code, with one question more.
   - The user is one of the `users` of that client in the file. `validate` refuses a client that
     has the console and no user. The password is checked by the same code as in KMIP, and
     whoever fails waits by the same count
     ([decision 0062](0062-the-identity-of-the-clients.md), points 6 to 9). **The users made by
     KMIP have no console**: they can do less than their client, and the catalogue would have to
     answer for them.
4. **The console is of whoever operates the whole server**, and not of one of its clients: that is
   whom `console` is given to. What each call of the API gives, and what else it asks for, is in decisions
   0101 and 0103.
5. **What it may change is a second question to the file**: `console.allow_changes`, off unless it
   is written, and `change` in the client. Both are read again with `SIGHUP`, as the clients are.
   Nothing can be changed yet.
6. **A session is a cookie of 32 random bytes** that no script can read (`__Host-`, `Secure`,
   `HttpOnly`, `SameSite=Strict`). The server keeps its SHA-256. It is good only on the certificate it was
   made with. It ends after 15 minutes with no request, after 8 hours in any case, when it is
   signed out, when somebody signs in with its cookie, when the file takes away the user, its password, the console or the certificate, and
   with the server. What the page asks by itself does not count as a request.
7. **The sessions are in the memory of the process, and are not the tickets of *Login***
   ([decision 0078](0078-the-rest-of-the-baseline-server.md)), which are in the catalogue so that every node
   has them. A session in the catalogue could not be looked at while PostgreSQL is down, and the status of the
   server has to be seen then, by who had signed in (decision 0101, point 7). A ticket also has no time without
   use, and its limit for each user is shared with the programs that log in. The price: a restart asks for the
   password again, and so does each node.
8. **One session more than there may be takes the place of the one used the longest ago**: of the
   same user, and then of all. Refusing the new one would keep out whoever closed a browser
   without signing out.
9. **Every request is checked before anything is done with it**, in one function:

   | What | Why |
   |---|---|
   | The API asks for the header `X-KMIPKit-Console: 1` | A page of another site cannot send it without asking first, and that question (`OPTIONS`) is refused |
   | `Sec-Fetch-Site`, when it comes, is `same-origin`, or `none` for the page alone | The browser says where a request comes from, and no page can change it |
   | What is not `GET` nor `HEAD` has an `Origin` that is `https://` and the `Host` of the request, and is `application/json` | The same, for what changes something |
   | A header of these that is there twice is refused | It could be read in two ways |

   `Origin` is compared with `Host`, and there is no setting with the address of the console. A
   browser writes both and a page can write neither; and nothing can stand between that reads HTTP,
   because the TLS and its client certificate end in this server.
   **A person who opens the console from another page is refused with a page**, and not with JSON: a browser says that
   of who goes on from its own warning about the certificate, too. It has one link, to `/`, and nothing of the
   request, so another site still chooses neither the screen nor a word of it.
   An `Origin` that is `null` is refused: the page asks with `referrerPolicy: "same-origin"`, or a browser would
   write that in every request that is not a look, for the policy `no-referrer` the page is given with (point 11).
10. **One place asks whether somebody signed in**, before it looks at what is asked. So a call that is
    added later cannot forget it, and whoever has not signed in is not told which calls there are.
11. **Every answer has the same headers**, an error and one to what cannot be read too: a policy that
    lets the page load only its own files, none in a frame, no type guessed, no referrer, and
    `Strict-Transport-Security`. There is none of CORS.
12. **The files are a table in the program**, made when it is built. A path is compared as it came,
    and nothing of it is decoded, joined or looked for on a disk. What is not in the table is the page, whose
    routes are its own, but in the folder of the files with a hash, where it is missing.
13. **Its connections are counted apart**, 64 at most. Whoever fills one door does not close the other,
    and it is when the clients cannot get in that somebody has to look. The rest of the limits are those
    of `limits`.
14. **The audit trail has who signs in, who signs out and which session was ended by the server.** To sign in is
    written before it is answered, and refused if it cannot be: with PostgreSQL down nobody signs in,
    and it costs no try. **The end of a session waits for nothing**, whoever ends it: it only takes away, and to
    refuse it would keep open what somebody wants closed. Its line is written after, when PostgreSQL takes it, and
    the log has it at once. That holds for a file that is read again too: a change waits until its lines are
    written ([decision 0062](0062-the-identity-of-the-clients.md), point 14), and the sessions it would end do not.
    Asking for the session has no line, or a page that is left open would fill a chain that only grows. **A request that came from elsewhere** (403, point 9) **has one, once a minute for each client and call**: how many there
    are is decided by a page of somebody else, and each line stays for ever. The log says it as often, and the
    metrics count all. **So has a session that comes with a certificate that did not make it**, once a minute for each
    session: it is close to a proof that somebody took the cookie.

## Consequences

- With several nodes, each has its console, which shows that node. It is opened by the address of each.
- A browser remembers for a year that the *name* of the console speaks HTTPS alone, in every port
  (`Strict-Transport-Security`). Another program of that name that speaks plain HTTP, the
  [metrics](../metrics.md) among them, cannot be opened there in that browser.
- A cookie is of a name and not of a port: another program of the same name is sent it too. Without the
  certificate it is of no use.
- The body of a sign-in and the password that is read of it are erased. **`serde_json` may leave a copy of the
  password in the memory**, which it frees and does not erase:
  - of one that has a quote, a backslash or another character that JSON writes with one;
  - of one in a body that is not a user and a password as they should be: JSON that is cut or wrong after it, the
    field written twice, or the password in another field. The page sends none of these.
- Until `receive_http` is in a version of `kmipkit`, `Cargo.toml` takes one commit of it.
