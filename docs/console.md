# The web console

A page, served by the server itself, for whoever operates it.
[Decision 0100](decisions/0100-the-console-and-who-may-use-it.md) has the reasons.

**The server answers all that the screens look at, and the requests of KMIP. It does not change anything of its own yet**: not the
configuration, nor does it run a comparison, adopt keys or accept a catalogue that was restored. A screen says what the server does not have. It answers:

| What | Its calls | A line in the audit trail |
|---|---|---|
| Whether the server can serve and what is wrong, as [`status`](configuration.md#status_socket-whether-it-can-serve) says it | `getStatus` | No: it answers with PostgreSQL down too |
| What the server is, where it listens, the operations and the profiles of KMIP it has | `getServer` | No |
| The plugin, what it can do and how its backend is | `getPlugin` | No |
| The [metrics](metrics.md), the same as `/metrics` gives, whether the file has the block `metrics` or not | `getMetrics` | No |
| [What this node does](#the-overview): its requests of the last hour by minutes, how they went and how long they took, and how many objects there are by type and by state | `getSummary` | No |
| What this node runs on: the processor, the memory, the disks, PostgreSQL and the plugin; and what listens, on and off | `getInfrastructure` | No |
| The [nodes](nodes.md) that have the catalogue open | `listNodes` | No |
| The clients of the file: the tenant of each, how the certificate of each is recognised, what it may ask for, its users, and how many connections it has open in this node | `listClients` | No |
| One client, with each of those connections | `getClient` | Yes |
| The [users that KMIP made](configuration.md#users-made-by-kmip) for a client: their groups, what they may ask for, and whether they have a password or a certificate | `listKmipUsers` | No |
| The [tickets](configuration.md#tickets) of a client that are good now: whose, until when and for how many requests. Never a ticket, nor its hash | `listTickets` | No |
| The certificates that are [denied](configuration.md#denied_certificates-a-stolen-certificate) | `listDeniedCertificates` | No |
| The objects of every client of every [tenant](tenants.md), by what they are, and one of them with its attributes, its links and what is half done with it. Never the material of a key, nor the hash of a secret one. A page ends when its names take 1 MiB, and says how to go on | `listObjects`, `getObject` | The list no, and one of them yes |
| The operations that are open in the [journal](journal.md), of every tenant | `listJournal` | No |
| What whoever is signed in may ask of [KMIP](#kmip-from-the-console) here | `getKmip` | No |
| An operation of [KMIP](#kmip-from-the-console), and its answer | `askKmip` | That of the operation, as at the door of KMIP |
| What the operations of KMIP are made of, field by field, in one version | `describeKmip` | No |
| The [configuration](configuration.md) that the server runs with, what of the file waits for a restart, and why the file was refused if it was read again and it was | `getConfiguration` | Yes |
| Every setting there is, described | `describeConfiguration` | No |
| Whether another configuration would be valid. It changes nothing. For a client that may only look, a file or a name that the configuration of the server does not have in the same setting is not looked at, and the answer says which. One is looked at at a time: another meanwhile is told that the server is busy | `validateConfiguration` | Yes |
| The [audit trail](audit.md), of every tenant, the newest line first, by its tenant, object, client, user, operation, result, request and time | `listAuditLines` | No |
| Where its chain ends, and whether it is sent out | `getAuditChain` | Yes |
| A check of the whole chain, which this node does while the page goes on, and how the last one went | `verifyAudit`, `getAuditVerification` | Yes |
| The last [comparison](compare.md) with the backend that the server did by itself | `getComparison` | Yes |

- **The list of the objects is filtered** by what each object is, by a part of its name or of its identifier, whatever the capitals, and by what it is not: the
  parameter `filter` of `listObjects`, of 16 filters at most. The search of a part reads all the names, with no index.
- **To read a list leaves no line in the audit trail**, and to open one of the things that are in it does. So the trail does not say who looked at the list
  of the objects, of the clients or of the trail itself: only who signed in, and what they opened, asked of KMIP or changed
  ([decision 0106](decisions/0106-a-list-that-is-filtered-and-looks-by-itself.md)). What is refused leaves its line, whatever it was.
- **It is for whoever operates the whole server**, and not for one of its clients. Do not give it to
  somebody who should see what is of one client alone. It shows what every [tenant](tenants.md) has, so a file that gives
  it to a client of another tenant than `default` is refused.
- **This page is about its door**: how it is opened, who gets in, the session and what is refused. What the
  calls give is in decisions 0101, 0103 and 0104.
- **It is not in a program unless it is built in**, and not open unless the file says so.

> [!WARNING]
> **It is one more way into a server that keeps keys.** Open it at an address that only those who
> operate it reach: `127.0.0.1` and a tunnel, or a network of administration. Give it to a certificate
> that is used for nothing else, in a client of its own.

## To build it in

The page is a project of its own, in `console/`, and is built before the program:

```bash
cd console && npm ci && npm run build && cd ..
cargo build --release --locked --package kmipkit-server --features console
```

If the page is not there the build stops and says those commands.

**A program of a [vendor](vendor-program.md)** turns the feature on in its dependency on `kmipkit-server`. Cargo takes
that package from Git, where the built page is not: build the page in a checkout of the same commit, and say where it is.
The page has the name of the vendor.

```bash
KMIPKIT_SERVER_CONSOLE_DIST=/path/to/KMIPKit-Server/console/dist cargo build --release
```

## To open it

```yaml
console:
  address: 127.0.0.1:9443

clients:
  - name: operations
    certificate_sha256: "5F:2A:91:..."
    console: look
    users:
      - name: ana
        password_hash: $pbkdf2-sha256$i=600000$...
```

[`configuration.md`](configuration.md#console-the-web-console) has every setting. Two things are asked for, and
both are needed:

1. **The certificate** of a client with `console`. The browser shows it to the server before anything is
   read. It is one of an authority of `listen.client_ca_file`, as any other client.
2. **A user of that client, and its password.** `kmipkit-server hash-password` makes what goes in
   the file. The users that are [made by KMIP](configuration.md#users-made-by-kmip) cannot sign in.

A client with no `operations` can do nothing in KMIP: it is what one for the console alone should have.

### Through a tunnel

`127.0.0.1` and a tunnel is what the fewest can reach. But **the server sees everybody who comes through the tunnel as one
machine**, the one where it runs:

- **Any program of that machine can keep all of them out**, with no certificate. Of the 64 connections of the console, one machine may
  have 32 that are still in their handshake. So 32 that say nothing, opened again each `limits.handshake_timeout_seconds`, leave no
  place. The clients of KMIP do not notice. `kmipkit_console_connections_refused_total` grows with `reason="handshake_limit"`,
  and the log says it.
- **The wait after wrong passwords is of the user and of the tunnel**: who guesses the password of `ana` through it makes `ana` wait
  too, wherever they are.

If programs that you do not trust run on that machine, open the console at an address of a network of administration.

### The certificate in the browser

A browser takes a certificate and its key in one file, PKCS#12:

```bash
openssl pkcs12 -export -inkey operations.key -in operations.pem -out operations.p12
```

It is imported where the browser, or the system, keeps the certificates of the user. The browser also has to
trust the authority of the certificate **of the server** (`listen.certificate_file`), and to be given a name that
is in it.

- With no certificate, or with one that has not the console, **there is no page that says so**: the connection
  ends, and the browser shows an error of its own. The log of the server has why, and the fingerprint.
- The browser remembers which certificate it gave until it is closed.
- **It remembers for a year that this name speaks HTTPS alone**, in every port. If something else of the same name
  speaks plain HTTP, as [the metrics](metrics.md) do, give the console a name of its own, or open it by its IP
  address, for which browsers do not remember it.

### In a lab

A [lab](installation.md#from-the-sources) opens its console by itself, if the program has it, and makes what the browser needs.
From an empty checkout:

1. **Build the page and then the program**, as [above](#to-build-it-in).
2. **Start the lab** with a lab file that says where PostgreSQL is:

   ```bash
   target/release/kmipkit-server lab lab.yaml lab
   ```

   It says where the files are, and then `the console is at https://127.0.0.1:9443/`. For another port, write `console` with its
   `address` in the lab file.
3. **Read the password**: it is the one line of `lab/clients/test-console-password`. The lab made it, and it is for the two things
   that follow.
4. **Import `lab/clients/test-administrator.p12` in the browser**, as a certificate of yours. It asks for that password. In Firefox it
   is in *Settings*, *Privacy & Security*, *View Certificates*, *Your Certificates*, *Import*. Chrome and Edge use the certificates of the
   system: in Windows, open the file and say *Current User*.
5. **Import `lab/clients/test-ca.pem` as an authority**, trusted to identify websites. Without it the browser warns that it does not know who
   signed the certificate of the server. If you go on from that warning, the console says that it was opened from another page, which is that
   one: press *Open the console*.
6. **Open `https://127.0.0.1:9443/`.** The browser asks which certificate to show: *TEST administrator of a KMIPKit-Server lab*.
   Imported after the browser had tried that address, it may need to be closed and opened again.
7. **Sign in as `operator`**, with the password of step 3.

`administrator`, the other user of that client, gets in too, with the password that everybody knows
([`installation.md`](installation.md#what-lab-does)).

> [!WARNING]
> **Take both out of the browser when you have finished.** Whoever can read the folder of the lab has that certificate and its key. The key of
> its authority is written nowhere, so nobody can sign another with it.

## The overview

The first screen: whether the server can serve and what is wrong, how much it is used, what it runs on and what listens. It comes again by
itself every 10 seconds while somebody sees it, and that leaves no line in the audit trail and does not keep the session open.
[Decision 0105](decisions/0105-the-overview-of-the-server.md) has the reasons.

- **All of it is of the node that answers**, but the objects, which are of the catalogue. What there is of the last hour is in the memory of that
  node, and begins again with it. For longer there is [Prometheus](metrics.md).
- **The objects are counted every 30 seconds at most**, however many look, and the page says when. PostgreSQL reads the whole table for it,
  which took a tenth of a second with 100,000 objects, in a machine with other work. Any other time the two calls take some 2 thousandths.
- **With a limit, as in a container, the processor and the memory are those of the limit**, and the page says so. It reads version 2 of the cgroups.
- **The disks are those of the folders of the configuration and of the audit trail**, if it is [sent to a file](audit.md). The server does not know the disk of
  PostgreSQL: look at it there. Its connections are those of every program that uses that PostgreSQL.
- From 80 % on what may be full is a warning, and from 90 % a danger. It is a colour in the page, and no alarm: those are
  [of Prometheus](metrics.md#alarms-worth-having).
- What the system does not say is *Not known here*. Out of Linux that is the processor and the memory.

## The session

- It ends after 15 minutes with no request and after 8 hours in any case
  (`session_idle_seconds`, `session_longest_seconds`). What the page asks by itself does not keep it open: how the server is, and the list of the objects, which it
  brings up to date every few seconds.
- It ends when the user signs out, or signs in again in the same browser; when the file is [read again](configuration.md#reading-the-file-again) and the user, its
  password, the console or the certificate is not there; and when the server stops.
- **It is good on the certificate that made it, and on no other.** One that comes with another is answered as if nobody had
  signed in, and the log and the [audit trail](audit.md) say it: unless somebody changed the certificate of a browser, that cookie was
  taken from the machine it was in.
- One user has 4 at once, and all of them 64. One more ends the one that was used the longest ago.
- **With [several nodes](nodes.md) it is of one of them.** Open the console of each by its own address: behind a balancer
  the other nodes would ask for the password again.
- **From a machine that is named as a balancer** ([`listen.proxy_protocol_from`](configuration.md#listenproxy_protocol_from-behind-a-balancer))
  a connection has to say who it is of, as at the doors of KMIP. So a browser on that machine, or a tunnel that ends in it, is
  closed, and the log says that it is a balancer with no header.
- **With PostgreSQL down nobody signs in**, because it cannot be written in the audit trail, and the answer says why.
  Who was in stays, and can sign out. The line of each session that ends is written when PostgreSQL is back; the log has it
  at once.
- **With PostgreSQL down a file that is read again is not taken**, and what it takes away from the console ends at once all the
  same: the sessions of a user, a password, a client or a certificate that is not in it. Nobody can sign in again until PostgreSQL is
  back. The server tries the file again each minute, so **for a minute after that the old file still says who may sign in**: send the
  `SIGHUP` again when PostgreSQL is back.

## KMIP from the console

With `console.kmip: true` whoever is signed in can ask for operations of KMIP. Each has its address,
`POST /api/v1/kmip/operations/Create`, which takes its fields as plain JSON and answers with those of its answer. The server makes
the message of KMIP. Decisions [0103](decisions/0103-kmip-from-the-console.md) and
[0104](decisions/0104-an-address-for-each-operation-of-kmip.md) have the reasons, and there is an example [below](#with-a-program).

- **It is what that client and that user could ask at the door of KMIP**: the same `operations`, their own objects and no other, the
  same limits. That the console shows the objects of every client gives no right on them here: one of another client, or of another
  tenant, is not found.
- **Who asks is who signed in**, and no field says another. One operation is asked for at a time.
- **`?version=` is `2.0`, `2.1` or `3.0`**, and `3.0` if it is not said.
- **The status is 200 if it is done.** What KMIP refuses is `kmip_refused`, with the *Result Reason* in `reason` and the *Result
  Message* in `detail`. Its status is 403 if it is not allowed, 404 if a thing is not there, 500 if the server or a cryptographic
  operation failed, and 422 for any other reason.
- **What cannot be is 400, `bad_request`, and KMIP is not asked**: a field that the operation does not have or that is there twice, one that
  is missing, or a value that is not of its type. `errors` says where, `Attributes.Name[1]`, and none of what was sent.
- **An operation that is not done here is 404, `no_such_operation`**: one that this server does not have in that version, and *Login*
  and *Set Endpoint Role*, which have no use in the console.
- **`limits.max_request_bytes` is of the JSON, and of the message that is made of it.** If only the second is larger, it is
  `kmip_refused`, *Server Limit Exceeded*. Lists and objects go up to 32 one inside another.
- **What each operation takes and answers is told by `describeKmip`**, `GET /api/v1/kmip/description?version=3.0`, for a page or a program
  that writes none by hand: the fields, what they are made of, and who may write each attribute. It is what the standard has. A
  field that this server does not do is refused when it comes.

**No secret leaves by it, unless `console.kmip_secret_material` is `true`:**

| What an answer has | Without the setting |
|---|---|
| A certificate, a certificate request or a public key | It is given |
| A symmetric key, a private key, a secret datum, an opaque object, a PGP key | *Permission Denied*, before the backend is asked for it. A key [wrapped](objects.md#wrapped-keys) under another is given; as the backend keeps it, it is not |
| The *Digest* of one of those, against which it can be guessed | It is left out, and *Locate* does not search by it |
| The *Input Key Material* and the *Random* of *Cryptographic Parameters* | They are left out, and *Locate* does not search by them |
| What *Decrypt* answers, random bytes, a signature, a MAC | It is given: it is data, and the server does not know what it is. Whoever does not want it leaves `Decrypt` out of the `operations` of that client |

**A known limit**: *Modify Attribute* and *Delete Attribute* take the value that an attribute has now, and say if it is not that one. So
a client can still try guesses of the *Input Key Material* and the *Random* that are written in an object **of its own**.

Then the whole answer is looked at once more, whatever was asked for. If it still has a secret, which would be a fault of
the server, it is *General Failure* and the log says it.

> [!WARNING]
> **A key that is destroyed from a browser does not come back.** The page asks before it does; the server does what it is asked.

What comes and an answer that has a key are erased from the memory of the server once it is sent. Neither leaves a copy of the key in it on the
way from JSON or to it.

### How the values are written

| In KMIP | In the JSON |
|---|---|
| A structure | An object with its fields, in any order |
| An enumeration, a text, an identifier | A text |
| A date | A text as RFC 3339 has it, with its time zone: `2026-12-28T10:00:00Z` |
| Bytes | Hexadecimal digits |
| A mask, such as *Cryptographic Usage Mask* | The list of its names, `["Encrypt", "Decrypt"]`. `[]` is none |
| A number | A number. From 2^52 on, which JSON may round, its hexadecimal: `"0x1000000000000000"` |
| A field that may be there several times | The list of its values. In an answer it is a list with one too |
| A value that is not of the usual type for its field | `{ "type": "NameReference", "value": "payroll" }` |
| The dates between which *Locate* looks | The list of both, in the attribute: `"InitialDate": ["2026-12-01T00:00:00Z", "2026-12-28T00:00:00Z"]` |

- The usual type of a field is the first of those that `describeKmip` gives for it that such a JSON can be. An answer says the type only if
  the value alone would be taken for one of another.
- A value of an enumeration or a bit that the standard does not name is its number, `"0x80000001"`.
- A field that is not there is left out: `null` is no value.

## What is refused

| What | The answer |
|---|---|
| No certificate, one of another authority or that has expired, one that is not enrolled, is [denied](configuration.md#denied_certificates-a-stolen-certificate) or has not the console | None: the connection ends |
| A call before signing in | 401, `not_signed_in` |
| A wrong user or a wrong password, with the same words | 401, `wrong_user_or_password` |
| Any password after too many wrong ones: the [same wait](configuration.md#users-and-passwords) as in KMIP, and one count for both | 429, `too_many_attempts` |
| To sign in with PostgreSQL down | 503, `catalogue_unavailable` |
| What a page of another site asks | 403, `not_from_the_console` |
| To open the console by a link of another site, or straight after a warning of the browser about its certificate | 403, with a page that says so and has a link that opens it. It opens at its first screen, whatever the other page asked for |
| A request to the API without `X-KMIPKit-Console: 1`; and a `POST` or a `DELETE` without the `Origin` of the console | 403, `not_from_the_console` |
| A `POST` or a `DELETE` that does not say `Content-Type: application/json` | 415, `not_json` |
| Another method, `OPTIONS` among them | 405, `method_not_allowed` |
| A path that no call has, for who has signed in. It leaves no line in the audit trail | 404, `no_such_call` |
| What the client may not do: to change things with `console: look`, or while `console.allow_changes` is not `true`; operations of KMIP while `console.kmip` is not | 403, `not_allowed`, `changes_off` or `kmip_off` |
| An operation of KMIP with a field or a value that cannot be, or without one that it needs | 400, `bad_request` |
| An operation of KMIP that this server does not do in the console, or not in that version | 404, `no_such_operation` |
| What KMIP refuses, with its *Result Reason* in `reason` | 403, 404, 422 or 500, `kmip_refused` |
| A call that leaves a line in the audit trail or reads the catalogue, with PostgreSQL down | 503, `catalogue_unavailable` |
| A parameter that the call does not have, that is there twice, that is empty or that cannot be read | 400, `bad_request` |
| The next page of a list, asked of another server, after a restart or with other filters | 400, `bad_cursor` |
| A request with no `Host`, or with two of a header that is looked at; what is not a path; or a sign-in without its user or its password | 400, `bad_request` |
| A line over 8 KiB, more than 100 headers, or a length that can be read in two ways | 400, and the connection ends |
| A sign-in over 8 KiB, which is not looked at | 413, `too_large` |
| A body over `limits.max_request_bytes` | 413, `too_large`, and the connection ends |

An error is JSON as RFC 9457 writes it, with a `code`, but for that page. To sign out with no session is not one: it is 204, as with it.

**A request whose `Origin` is `null` is refused as one from elsewhere.** A browser writes that for a page that tells nobody where
it is. The page of the console is given with `Referrer-Policy: no-referrer`, so that a link in it tells nothing to another site. But
each request it makes says `referrerPolicy: "same-origin"`, and has its true `Origin`. A page of yours that asks the API from this
address has to do the same. The browser then sends this server the address of the screen too, in `Referer`, with what
somebody looks for in it: **the server writes it nowhere**, neither in the log, the audit trail nor an error.

A request that came from elsewhere is said in the log and in the [audit trail](audit.md), once a minute at most for each
client and call, and all are counted in the [metrics](metrics.md#the-web-console).

**Each try to sign in leaves a line in the audit trail**, also one that has to wait, and there is no limit to how many a client
makes, as with the requests of KMIP. The trail has neither the address nor the certificate of a sign-in, as it has not those of a
request: the log has the address of each wrong password, and both of each sign-in.

## With a program

What the page does, another program can do, with the certificate and a user. Each request to the API takes the header
`X-KMIPKit-Console: 1`, and one that is neither `GET` nor `HEAD` also `Origin` and `Content-Type`:

```bash
curl --cacert ca.pem --cert operations.pem --key operations.key --cookie-jar session \
  -H 'X-KMIPKit-Console: 1' -H 'Origin: https://127.0.0.1:9443' -H 'Content-Type: application/json' \
  --data @user.json https://127.0.0.1:9443/api/v1/session
```

`user.json` is `{"user":"ana","password":"..."}`. The API is not stable before version 1.0.

With that session, a [key is made](#kmip-from-the-console), if the file has `console.kmip: true` and the client `Create` among its `operations`:

```bash
curl --cacert ca.pem --cert operations.pem --key operations.key --cookie session \
  -H 'X-KMIPKit-Console: 1' -H 'Origin: https://127.0.0.1:9443' -H 'Content-Type: application/json' \
  --data '{ "ObjectType": "SymmetricKey",
            "Attributes": { "Name": ["payroll"], "CryptographicAlgorithm": "AES", "CryptographicLength": 256,
                            "CryptographicUsageMask": ["Encrypt", "Decrypt"] } }' \
  https://127.0.0.1:9443/api/v1/kmip/operations/Create
```

It answers with the identifier of the key, `{"ObjectType":"SymmetricKey","UniqueIdentifier":"..."}`. To ask for that key at
`.../operations/Get`, with `{"UniqueIdentifier":"..."}`, is refused with the status 403 while no secret may leave:

```json
{ "type": "about:blank", "title": "Forbidden", "status": 403, "code": "kmip_refused", "reason": "PermissionDenied",
  "detail": "the console gives no secret that is not wrapped: console.kmip_secret_material" }
```

**A program does not try again by itself what changes something.** If the connection is lost before the answer, nobody knows whether it was
done: look for it with *Locate* first. The fields of every operation of KMIP 3.0 are in
[`console/api/kmip.openapi.json`](../console/api/kmip.openapi.json), a document of OpenAPI from which a client can be made.

## What was tried, and what was not

Tried, by the tests of this repository: every row of the table above, over TLS, with a client written for it; the
headers of each kind of answer; the two times of a session; and the file read again under a session that is open. A
fuzzer sends its door anything ([`fuzz/README.md`](../fuzz/README.md)).

Tried by hand, on 2026-12-28: a lab with the page of `console/` built in, opened with `curl` as above. Each file came as
it was built, and the sign-in and the sign-out are those of this page.

Tried by hand, on 2026-12-29: a lab with `console.kmip: true`, and the key of [the example](#with-a-program) made, asked for and activated with
`curl`.

Tried in a browser, on 2026-12-28, Chrome on Windows with a lab whose authority it did not trust: the page loads and works under its
policy; a user signs in, signs out, and signs in again where it was. The page that says that the console was opened from another one was made
after that, and has been tried by the tests alone.

**Not tried**: any other browser. What this page says of them is what they document, and a test sends what the Fetch standard says
that one adds to what the page writes. Nor a balancer in front of it, which has to pass the
TLS on as it comes: a test sends the header that one would.
