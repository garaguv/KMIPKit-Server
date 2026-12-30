# The configuration file

The server starts from one file, in YAML. It says where to listen, who the
clients are and what each may do, the limits of a connection, where the
catalogue is, and which plugin keeps the keys.

```bash
kmipkit-server validate server.yaml          # reads the file and starts nothing
kmipkit-server create-master-key master-1.key  # for the software plugin, once
kmipkit-server hash-password                 # the hash of the password of a user
kmipkit-server run server.yaml               # serves until SIGTERM or SIGINT
kmipkit-server health 127.0.0.1:5696         # whether one attends there
kmipkit-server status status.sock            # whether it can serve, and what is wrong
kmipkit-server metrics status.sock           # its metrics, for Prometheus
kmipkit-server compare status.sock           # what the catalogue and the backend do not say alike
kmipkit-server key adopt status.sock --owner c  # what keys of the backend would be of the client c
kmipkit-server tenant list server.yaml       # the tenants, if there are more than one
kmipkit-server audit verify server.yaml      # whether the audit trail is what was written
```

**Not for production.** The server says so each time it starts.

**To try the server, start with the lab**
([`installation.md`](installation.md)): it makes its certificates and its
master key, and its file is this one with most of it left out. This page is
the reference of every setting, for the lab and for a server you set up
yourself.

What works today, in KMIP 2.0, 2.1 and 3.0:

- *Discover Versions*, *Query*, *Interop* and *Log*, and since KMIP 2.1 *Ping*;
- *Login* and *Logout* ([Tickets](#tickets));
- since KMIP 2.1 *Get Constraints*, and *Set Defaults* if `objects.set_defaults` turns it on;
- *Create* of a symmetric key, *Create Key Pair*, *Re-key*, *Re-key Key Pair*,
  *Register*, *Import*, *Export*, *Get*, *Activate*, *Revoke* and *Destroy*, and in KMIP 3.0 *Deactivate* and *Obliterate*;
- *Locate*, *Check*, *Get Usage Allocation*, and *Get Attributes*, *Get Attribute List*, *Add*,
  *Modify*, *Set*, *Adjust* and *Delete Attribute*;
- *Encrypt* and *Decrypt* with a symmetric key ([`crypt.md`](crypt.md));
- *Sign* and *Signature Verify*, *MAC* and *MAC Verify*
  ([`signatures.md`](signatures.md));
- *Certify* and *Re-certify* if [`authorities`](#authorities-who-signs-certificates) has one, and
  *Validate* if [`validate`](#validate-what-validate-trusts) is written ([`certificates.md`](certificates.md));
- *Derive Key*, if the backend does it ([`crypt.md`](crypt.md#a-key-made-of-another));
- in KMIP 3.0, *Encapsulate* and *Decapsulate*
  ([`crypt.md`](crypt.md#a-secret-to-share)).

Any other operation is answered *Operation Not Supported*.
[`objects.md`](objects.md) has what an object is made of, its attributes and
its states, and [`conformance.md`](conformance.md) what all of it was tried
with.

## How it starts

1. It reads the file, and the files it names. What is wrong in them stops
   the server here, and `validate` says the same without starting anything. If
   a client has a [`tenant`](tenants.md), both ask the catalogue whether there is
   such a one: `validate` needs PostgreSQL then, and only then.
   Not looked at yet: whether a file with a master key, or with a key of the
   KMIP bridge, is there, which the plugin says when it opens.
2. If the plugin runs in a process of its own, it connects to it, looks at
   who is there and greets it. A plugin that is not there, or is another,
   stops the server.
3. It opens the catalogue, and makes or changes its tables if it must
   ([`catalogue.md`](catalogue.md)). **A catalogue belongs to one
   plugin**: one that was made with another name does not open, and the
   server stops before it touches the backend.
4. It opens the plugin, with its settings, and asks its backend how it
   is. A plugin that does not open stops the server. A backend that is
   down does not: the server says so and what needs it fails until it is
   back.
5. It listens. A task settles what an earlier run left half done in the
   backend, now and every few seconds ([`journal.md`](journal.md)). Another
   compares the catalogue with the backend, now and once a day
   ([`compare.md`](compare.md)).

## A complete example

Every setting, with its default where it has one. `audit.send_to` and
`audit.refuse_after_seconds` have none: without them nothing is sent, and
nothing is refused for it.

```yaml
listen:
  address: 0.0.0.0:5696
  certificate_file: server.pem
  key_file: server.key
  client_ca_file: clients-ca.pem
  minimum_tls_version: 1.2
  tls13_cipher_suites: [TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256]
  proxy_protocol_from: []      # the addresses of the balancers
  https:                       # without this block there is no HTTPS
    address: 0.0.0.0:8443
    path: /kmip
    accept_other_forms: false

limits:
  max_connections: 256
  max_connections_per_client: 16
  max_request_bytes: 1048576
  max_batch_items: 64
  max_response_bytes: 16777216
  max_depth: 32
  handshake_timeout_seconds: 10
  idle_timeout_seconds: 60
  shutdown_timeout_seconds: 10
  password_failures: 5
  password_longest_wait_seconds: 900
  ticket_longest_seconds: 3600
  tickets_per_user: 16

clients:
  - name: backup
    certificate_sha256: "5F:2A:91:0C:7E:44:B8:D3:19:6A:E0:57:C2:8B:3D:F1:04:9E:63:AA:71:0B:CD:25:86:F4:1E:D9:38:57:C0:6B"
    operations: [DiscoverVersions, Query]
  - name: app
    tenant: default
    issuer_and_subject_of: clients/app.pem
    operations: [DiscoverVersions, Query, Interop, Log]
    process_with_keys: []
    # What it may do with wrapped keys besides asking for them: as_kept, trust.
    wrapped_keys: []
  # Only for a program built with the web console, with its block below:
  # - name: operations
  #   certificate_sha256: "..."
  #   console: look
  #   users: [...]
  - name: reports
    issuer_and_serial_number:
      issuer_file: clients-ca.pem
      serial_number: "4C:01:9A:77:E2"
    operations: [DiscoverVersions, Query, Get, GetAttributes, Locate, Destroy, CreateCredential, CreateGroup, CreateUser]
    # Only for a client that has to give a password too:
    users:
      - name: ana
        password_hash: $pbkdf2-sha256$i=600000$wMIia0SoV/cQuBiVHmW4Zw$SUI2vlMPiN0cUe2gLJpQNOlDfdgPte7fwPiAjE3hMGs
    # Only for a client whose users can be made with KMIP 3.0 too:
    kmip_users:
      groups:
        - name: readers
          operations: [Get]

denied_certificates:
  - issuer_and_serial_number:
      issuer_file: clients-ca.pem
      serial_number: "4C:01:9A:77:D0"

catalogue:
  host: db.example.com
  port: 5432
  database: kmipkit
  user: kmipkit_server
  password_file: catalogue-password
  schema: kmipkit
  ca_file: catalogue-ca.pem
  connect_timeout_seconds: 10
  statement_timeout_seconds: 30
  idle_connections: 4
  new_timeline_is_a_restore: true

plugin:
  name: software
  # Only for a plugin in a process of its own:
  # process:
  #   socket: /run/kmipkit-acme/plugin.sock
  #   user_id: 990
  # libraries_sha256: [9f2c...]
  # max_message_bytes: 16777216
  # max_concurrent: 64
  timeout_seconds: 30
  # Read what it allows first:
  # may_destroy_later: true
  # Only to accept another backend than the one the keys are in:
  # backend: the token with the serial number 0077
  settings:
    master_keys:
      - number: 1
        file: master-1.key
    seal_with: 1

journal:
  interval_seconds: 5
  look_for_seconds: 300

compare:
  interval_seconds: 86400
  confirm_after_seconds: 60

locate:
  maximum_items: 1000
  count_up_to: 10000
  maximum_attributes: 64

audit:
  # Only for a chain with a key:
  # key_file: audit.key
  send_to: audit.jsonl
  refuse_after_seconds: 300

objects:
  lease_time_seconds: 3600
  max_attributes: 1000
  max_attribute_bytes: 1048576
  set_defaults: false

streams:
  max_bytes: 16777216
  idle_timeout_seconds: 60
  max_per_client: 16

key_pairs:
  rsa_max_bits: 4096
  other_curves: []

signatures:
  verify_sha1: true

hash:
  sha1: true
  md5: false

macs:
  cbc_mac: false
  shortest_tag: 8

random:
  max_bytes: 65536

# Only for a server that signs certificates:
# authorities:
#   - name: web servers
#     certificate_file: issuing.pem
#     key: 6b948af5-3d1e-494a-9092-35f1a75abbfe
#     clients: [app]
#     max_days: 90
#     subject:
#       O: [Example]
#       CN: [.example.com]
#     dns_names: [.example.com]
#     ip_addresses: [192.0.2.0/24]
#     key_usage: [digital_signature]
#     extended_key_usage: [server_auth]

# Only for a server that validates chains of certificates:
# validate:
#   trusted_file: roots.pem

status_socket: /run/kmipkit-server/status.sock

metrics:
  address: 127.0.0.1:9464
  beyond_this_machine: false

# Only for a program built with the web console:
# console:
#   address: 127.0.0.1:9443
#   session_idle_seconds: 900
#   session_longest_seconds: 28800
#   sessions_per_user: 4
#   max_sessions: 64
#   allow_changes: false
#   kmip: false
#   kmip_secret_material: false

log_level: info
```

## The rules of the file

- **A key that is not a setting is an error**, and the server does not
  start. So is a key written twice, a second document, an anchor, an alias
  or a tag: the file is plain YAML.
- **The file holds no secret.** The private key, the password of the
  catalogue and the master key of the software plugin are in files of
  their own, and the file names them. It can be kept in a repository.
  The `settings` of a plugin of another maker may have a secret: `run` and
  `validate` warn if any user of the machine can read the file, and go on.
- **Who can write the file can give itself any permission.** `run` and
  `validate` warn if others than its owner can, and go on.
- **A file with a secret that others can open is refused.** `key_file`,
  `password_file`, `audit.key_file` and a master key must be files that only their owner can
  read or write (`chmod 600`).
- **A secret is never written** to the log or to an error. An error about
  the file names the key that is wrong, and never quotes its value.
- A path that does not start at the root is taken from the folder of the
  configuration file.
- **The hash of a password is not the password, and is not for everybody
  either**: whoever has it can try to guess the password on a machine of
  their own. Keep a file that has one from other users (`chmod 600`).
- The file is read when the server starts. The clients, their permissions and
  users, and the denied certificates can be
  [read again](#reading-the-file-again) while it runs. To change any other
  setting, stop the server and start it again.

## `listen`: where, and as whom

| Setting | Default | What it is |
|---|---|---|
| `address` | none | The address and port to listen on: `0.0.0.0:5696`, `[::]:5696`. 5696 is the port of KMIP |
| `certificate_file` | none | The certificate of the server, in PEM, followed by its chain |
| `key_file` | none | Its private key, in PEM, not encrypted. Refused if others than its owner can open it |
| `client_ca_file` | none | The authorities that may have signed the certificate of a client, in PEM |
| `minimum_tls_version` | 1.2 | The oldest TLS that is spoken: `1.2` or `1.3`. The cipher suites of TLS 1.2 are those of the `kmipkit` library |
| `tls13_cipher_suites` | the three | The cipher suites of TLS 1.3, one or more of `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256`, the preferred first |
| `proxy_protocol_from` | `[]` | The balancers that say who connected to them, for both doors and for that of the [web console](#console-the-web-console): addresses (`10.0.0.5`) or networks (`10.0.1.0/24`). See below |

Messages are TTLV, straight over TLS. Every client must show a
certificate. **Every connection is a whole handshake**: the server gives no session of TLS to
take up later, so the certificate, its dates and its authority are looked at each time.

### `listen.proxy_protocol_from`: behind a balancer

A balancer connects to the server by itself, and the address of the client is lost. With
the PROXY protocol, version 2, it says that address in a short header before the TLS
([decision 0085](decisions/0085-behind-a-balancer.md)). The setting names the balancers
that do:

- **A connection from one of them must begin with the header.** Without it, with version 1, or
  with one that is not of TCP, it is closed, with a `WARN` in the log and a count in the
  [metrics](metrics.md). It has `limits.handshake_timeout_seconds` to come, apart from those of the TLS.
- **A connection from any other address is TLS from its first byte**, as always. If it sends
  the header, its handshake fails: it cannot say that it is another.
- The address of the header is what the waits for wrong passwords, the handshakes of one
  address and the log go by. The log has that of the balancer too: `203.0.113.7:49153 through 10.0.0.10:40112`.
- What else the header has is not used.

> [!WARNING]
> **Name only machines that are yours, and only the balancers.** Nothing proves what the header
> says: whoever holds a machine that is named can say any address. That lets nobody in, because
> it still takes the certificate of a client, but it gives as many guesses of a password as wanted.

A program of your own on that machine that connects without the balancer is refused too, but
for `kmipkit-server health`. How to set up a balancer is in [`nodes.md`](nodes.md#the-balancer).

### The profiles of KMIP

*Query* with *Query Profiles* says which profiles of OASIS the server fulfils as
it is running ([decision 0069](decisions/0069-the-baseline-server.md)). With the
default settings it says **none**, because each of them asks for this TLS and no
other (Profiles 2.0 and 2.1, section 3.1):

```yaml
listen:
  address: 0.0.0.0:5696
  minimum_tls_version: 1.3
  tls13_cipher_suites: [TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256]
```

It is not the default because a client that speaks TLS 1.2 alone could not come
in. With it, and the software plugin, the server says *Baseline Server*,
*Symmetric Key Lifecycle Server*, *Symmetric Key Foundry Server*, *Asymmetric Key
Lifecycle Server*, *Basic Cryptographic Server*, *RNG Cryptographic Server* and
*Advanced Cryptographic Server*, each of KMIP 2.0 and of 2.1.
With [`listen.https`](#listenhttps-a-second-door-over-https) it says *JSON Server*
and *XML Server* as well, and never *HTTPS Server*, which asks for a server that
opens connections to its clients ([decision
0077](decisions/0077-kmip-over-https.md), point 10).
**None of KMIP 3.0**, though the server has all that its *Baseline Server* asks for: one of its
mandatory cases, BL-M-20-30, expects another answer than the specification gives, and does
not pass ([decision 0078](decisions/0078-the-rest-of-the-baseline-server.md)). With a
backend that does less it says less: no profile with the PKCS#11 plugin nor with the KMIP
bridge.

It is what the server finds of itself, and not a certification of anybody. The
port is the one in `address`: if something in front of the server gives it another,
the server does not know.

### `listen.https`: a second door, over HTTPS

It is closed unless the file has this block. With it, the server listens at one
more address, where the messages of KMIP come in HTTP requests, in TTLV, JSON or
XML ([decision 0077](decisions/0077-kmip-over-https.md)).

| Setting | Default | What it is |
|---|---|---|
| `address` | none | The address and port, another than `listen.address`: a port has one of the two |
| `path` | `/kmip` | The path of the requests, the one the Profiles recommend |
| `accept_other_forms` | `false` | Whether JSON and XML are read also in two forms that other programs write and the Profiles do not define: a name that differs only in underscores or in upper and lower case (`SHA256` for `SHA_256`), and a hexadecimal number with fewer digits than its width (`0x8`). What the server writes does not change |

**It is another way in to the same server, and nothing more.** The certificate of the
server, its TLS, the authorities, the clients, their users, what each may do and the
[limits](#limits-how-much-a-client-may-take) are the same, and the connections of both
count together. The [audit trail](audit.md) says by which one each request came, and in
which encoding.

A client sends `POST`, with one of these as its `Content-Type`, and is answered in the same:

| The message is in | `Content-Type` |
|---|---|
| TTLV | `application/octet-stream` |
| JSON | `application/json` |
| XML | `text/xml` |

Anything that KMIP has an answer for has the status 200, a refusal too: whether the
operation was done is in the message. The other statuses have no body:

| Status | Why | The connection |
|---|---|---|
| 400 | It is not HTTP/1.0 or 1.1, a line has more than 8 KiB, there are more than 100 headers, or its length can be understood in two ways | Closed |
| 404 | Another path | Stays |
| 405 | Another method than `POST` | Stays |
| 413 | The body is larger than `max_request_bytes` | Closed |
| 415 | Another `Content-Type`, or none | Stays |

A client that asks before it sends the body (`Expect: 100-continue`, as some versions of
`curl` do) is told `100 Continue`. If it is refused, it is told the status instead, and the
connection closes.

*Set Endpoint Role* is *Operation Not Supported* there: over HTTP one side asks and the
other answers. A client that wants to be told of changes listens on the first door.

**It is not for a browser.** A page cannot send any of those types to another site
without asking first, and the server does not answer that question.

> [!WARNING]
> **A text takes more memory than its size while it is read**: the most that was measured is 8
> times in JSON and 35 in XML. With the defaults that is up to 35 MiB for a request of
> `max_request_bytes`, 560 MiB for a client that sends one on each of its
> `max_connections_per_client`, and as much again for each other client, up to
> `max_connections` at once. If not all who hold a certificate are trusted, lower
> `max_request_bytes` and `max_connections_per_client`.

## `limits`: how much a client may take

Each is a whole number, 1 or more. With [several nodes](nodes.md) they are of each
one.

| Setting | Default | What it is | When it is reached |
|---|---|---|---|
| `max_connections` | 256 | Connections open at once, the ones still in their TLS handshake too. Each is a thread | The new connection is closed, before TLS |
| `max_connections_per_client` | 16 | Connections open at once of one client | The new connection is closed, after the handshake |
| `max_request_bytes` | 1048576 (1 MiB) | The largest request | *Server Limit Exceeded*, and the connection is closed: the rest of the message is not read |
| `max_batch_items` | 64 | The most items in one request | *Server Limit Exceeded* |
| `max_response_bytes` | 16777216 (16 MiB) | The largest response, also for a client that gives a larger *Maximum Response Size* or none. 4294967295 at most ([decision 0060](decisions/0060-how-much-an-object-and-an-answer-may-take.md)) | *Response Too Large*, in the item that does not fit |
| `max_depth` | 32 | The deepest nesting of structures in a request. 128 at most | *Server Limit Exceeded* |
| `handshake_timeout_seconds` | 10 | How long the whole TLS handshake may take | The connection is closed |
| `idle_timeout_seconds` | 60 | How long a connection may say nothing: between two requests, and between two parts of one | The connection is closed |
| `shutdown_timeout_seconds` | 10 | How long the requests being answered have to end when the server is told to stop | The server stops without them |
| `password_failures` | 5 | Wrong passwords in a row, of one [user](#users-and-passwords) from one address, that bring no wait. 100 at most | The next one brings a wait of a second, and each one after it doubles it |
| `password_longest_wait_seconds` | 900 | The longest of those waits | It grows no more |
| `ticket_longest_seconds` | 3600 | The longest a [ticket](#tickets) lasts, and how long one lasts that asks for nothing. 86400 at most | *Invalid Field*, to a *Login* that asks for more |
| `tickets_per_user` | 16 | Tickets of one user of one client that are good at once. 1000 at most | *Server Limit Exceeded*, to the next *Login* |

A client that keeps a connection open and silent for longer than
`idle_timeout_seconds` finds it closed, and connects again.

Whoever reaches the port takes a place before it shows a certificate, until its
TLS handshake ends or `handshake_timeout_seconds` pass. So that one machine
cannot keep the clients out, **the handshakes under way of one address are half
of `max_connections` at most**; one more is closed, before TLS. An IPv6 address
counts by its /64. This does not stop:

- **Several machines at once.** Together they take every place, and no new client
  gets in while they go on. The clients that are connected stay. That is for a
  firewall.
- **What comes through a proxy or a balancer that hides the address of the
  client.** All of it counts as one address, so one machine can use up the half
  that is for all. A balancer that says the address does not hide it
  ([`listen.proxy_protocol_from`](#listenproxy_protocol_from-behind-a-balancer)).
- **Whoever connects to such a balancer and never gets to the header.** Until it is read
  nobody knows whose the connection is. The balancer sends it at once, so this is of a balancer that fails.

## `clients`: who gets in, and what each may do

A client is a certificate that was enrolled. A list of them; without the
key, nobody gets in.

| Setting | What it is |
|---|---|
| `name` | The name of the client, of your choice. It is what the log says, and who owns what the client creates. 1024 bytes at most, 1016 with `kmip_users`, and written once. It does not start with `(users) `, which the server keeps for itself |
| `tenant` | The [tenant](tenants.md) of the client, which `kmipkit-server tenant add` made before. Without it, `default`, which is the only one of a server that has no others |
| `certificate_sha256` | Enrols one certificate: its SHA-256 fingerprint, 64 hexadecimal digits, with or without `:` |
| `issuer_and_serial_number` | Enrols one certificate too, by two things: `issuer_file`, a PEM file with the certificate of the authority that signed it and nothing else, which must be one of `client_ca_file`; and `serial_number`, in hexadecimal, with or without `:` |
| `issuer_and_subject_of` | Enrols a certificate and those that renew it: a PEM file with a certificate of the client. Two clients cannot have the same subject from the same authority, in whatever file |
| `operations` | The operations the client may ask for, named as KMIP writes them in JSON and XML: `DiscoverVersions`, `GetAttributes` |
| `process_with_keys` | Special permissions, none unless they are written: `Deactivated` and `Compromised`, the states other than *Active* in which the client may still decrypt with its keys. Never encrypt. See below |
| `wrapped_keys` | Special permissions over [wrapped keys](objects.md#wrapped-keys), none unless they are written: `as_kept` and `trust`. See [below](#wrapped-keys) |
| `users` | The users of the client, each with a `name` and a `password_hash`. None unless they are written, and then each request has to give one. See [below](#users-and-passwords) |
| `kmip_users` | Users of the client can be made with KMIP 3.0. Off unless it is written. See [below](#users-made-by-kmip) |
| `console` | Whether the users of the client may sign in to the [web console](#console-the-web-console): `look`, or `change`, which looks too. None unless it is written. It needs `users` and the block `console`. **It is of the whole server**, and not of what is of this client. It is for a client of the tenant `default` alone |

Each client has `certificate_sha256`, `issuer_and_serial_number` or
`issuer_and_subject_of`, one of the three.

```bash
openssl x509 -in client.pem -noout -fingerprint -sha256
openssl x509 -in client.pem -noout -serial
```

**Which to choose.**

| | Who gets in | When it is renewed | Choose it |
|---|---|---|---|
| `certificate_sha256` | That certificate, and nobody else whatever an authority signs | It has to be written again | **Unless you have a reason not to.** It trusts nobody |
| `issuer_and_serial_number` | The certificate with that number. The authority must not give a number twice | It has to be written again | When you have the list of the authority, and not the certificates |
| `issuer_and_subject_of` | Every certificate the authority signs with that subject, now and later | Nothing to do | When certificates are renewed often, by an authority that gives that subject to that client alone. A stolen certificate is still good after it is renewed: [deny it](#denied_certificates-a-stolen-certificate) |

**How a certificate is compared.** Never by a text: two different names
can be written as the same text, and an authority chooses what it writes.

- `certificate_sha256`: the SHA-256 of the whole certificate. That
  certificate and no other. A certificate that renews it has another
  fingerprint and needs its own entry.
- `issuer_and_serial_number`: the number the authority signed in the
  certificate, and the **key of the authority**. As below, its name is not
  looked at.
- `issuer_and_subject_of`: the server takes two things from the file. The
  **subject**, as its bytes (the DER encoding); and the **key of the
  authority** that signed the certificate, which must be one of
  `client_ca_file`. A certificate is of this client if its subject has the
  same bytes and that key signed it. The name of the authority is not
  looked at: another authority with the same name is another authority.
  The certificate in the file may have expired; one with no subject is
  refused.
- A certificate that fits several is the client of the most exact: the
  fingerprint, then the serial number, then the subject.

**What gets nothing.** These connections end without one byte of KMIP:

- a certificate that no authority of `client_ca_file` signed, one that has
  expired and one that is not valid yet: the TLS handshake fails, enrolled
  or not. **A connection that is open when its certificate expires is closed at
  its next request**;
- a certificate of the right authority that is not enrolled, or that is
  denied: the handshake ends and the connection is closed. Nothing is read from it. The log has
  its fingerprint, to enrol it if it should be a client.

**What is not written is denied.** A client that asks for an operation
that is not in its `operations` is answered *Permission Denied*, whether
the server performs the operation or not, and whether KMIP has it or not:
the answer says nothing about the server. A client with no `operations`
gets in and may do nothing.

**To use a key a client needs `Encrypt` and `Decrypt`**, `Sign` and
`SignatureVerify`, `MAC` and `MACVerify`, or `Encapsulate` and `Decapsulate`; to make one `Create`, `CreateKeyPair` or `Register`, `DeriveKey` from another, or `CreateSplitKey` and `JoinSplitKey` in parts; to
replace one `ReKey` or `ReKeyKeyPair`; and `Activate`: each is given by its name, and none brings another.
`Hash`, `RNGRetrieve` and `RNGSeed` use no key.

**`process_with_keys` is for the extraordinary case**
([decision 0028](decisions/0028-a-key-that-is-not-active.md)). Leave it out,
or empty, unless a client must decrypt something with a key that was revoked:

- `Deactivated`: a key that was retired. To decrypt after a rotation it is
  not needed in KMIP 2.x: give the old key a *Protect Stop Date* and leave it
  *Active*. In KMIP 3.0 that date deactivates the key, and it is needed.
- `Compromised`: a key that somebody else may have, who can have read the
  data, or written it. Neither of the two brings the other.
- No setting lets a key that is not *Active* encrypt, sign or make a MAC.
  What it opens is *Decrypt*, *Signature Verify* and *MAC Verify*, to a
  client that may ask for them.

[`crypt.md`](crypt.md#a-key-that-is-no-longer-active) says what each risks,
and how to find these uses in the audit trail. Take the permission out when
the data has been encrypted again with a new key. A lab gives it to none of
its clients.

**`Import` and `Export` are permissions of their own**, and `Register` and `Get`
do not bring them ([`objects.md`](objects.md)). Give `Import` only to a client
that moves objects from another server: it chooses the identifier, the dates and
the state of what it brings, so it can bring a key with a past that nobody here
saw. The audit trail says *Import*. To replace an object that is not destroyed
the client needs `Destroy` too.

***Obliterate* is given by name, as any other.** It removes an object for
good, with its key and its attributes, in any state
([`objects.md`](objects.md)): write `Obliterate` in the `operations` of
the clients that are to remove objects, and of no other. What it removed
stays in the audit trail.

A client sees the objects it owns. One it may not see is answered as one
that does not exist: *Object Not Found*, with the same words.

To take a client out, remove it from the file and have the server
[read it again](#reading-the-file-again).

### Wrapped keys

To get a key wrapped under one that is trusted, `Get` or `Export` is enough, and to bring one,
`Register` or `Import`. `wrapped_keys` has the two permissions that these do not give
([`objects.md`](objects.md#wrapped-keys), decision
[0110](decisions/0110-contract-0-5-and-keys-that-leave-wrapped.md)):

- `as_kept`: to be given a key in the form in which the backend keeps it, and to bring one.
- `trust`: to say which keys are trusted to wrap others, its own and those of the other clients of
  its tenant. To do it, it needs `SetAttribute` too, and `GetAttributes` to look at them.

> [!WARNING]
> **`as_kept` takes keys out of the control of this server.** Whoever has a key so, and reaches the
> backend, uses it with no permission of this file, with no line in the audit trail and after it was
> destroyed here. `Destroy` does not reach the copies. Whoever may bring keys so can bring one that
> another client took out, or another tenant.

> [!WARNING]
> **Do not give `trust` to a client that brings keys.** It could register a public key of its own,
> trust it, and take out every key it may ask for.

```yaml
clients:
  - name: custodian
    certificate_sha256: ...
    operations: [GetAttributes, SetAttribute]
    wrapped_keys: [trust]
```

A user made by KMIP never has either. A lab gives them to none of its clients.

### Users and passwords

They are off: a client is its certificate, and a request that brings a
credential is refused. **A client that has `users` has to give the name and the
password of one of them in each request**, in the *Username and Password*
credential of KMIP, besides its certificate:

- A password without its certificate never gets in. The connection ends before
  a request is read.
- Nor does it with the certificate of another client. A user is looked up among
  those of the client the certificate is of.
- A user written here has no permissions of its own. What it may do and see are the client's.
  The audit trail says which user it was.

| Setting of a user | What it is |
|---|---|
| `name` | What the client sends as *Username*. Written once in each client, 1024 bytes at most, and not `(unknown)` |
| `password_hash` | The hash of its password, made by `kmipkit-server hash-password`. A password written here is an error |

```bash
kmipkit-server hash-password                 # asks for it twice, and does not show it
kmipkit-server hash-password < password-file # one line
```

The command writes the hash and nothing else. A password has 8 characters or
more. The hash is PBKDF2 with HMAC-SHA-256, a random salt and 600000 iterations
(NIST SP 800-132, with the cost OWASP gives), and says its own cost: one of less
than 600000 iterations is refused.

**Which requests need it.** All, but for one with no credential in which every item is
*Query*, *Discover Versions* or *Interop*: KMIP says that questions about what a server
does "SHOULD NOT require authentication", and the OASIS test cases send the marks
of *Interop*, which change nothing, with no credential. They still need the certificate and
the permission. A [ticket](#tickets) does in the place of the password. Another kind of
credential, or more than one, is refused.

**Whoever guesses waits.** After `password_failures` wrong ones in a row of a user
from an address, the next brings a wait of one second, and each one after it
doubles it, up to `password_longest_wait_seconds`. During the wait not even the
right password is looked at. A right one starts the count again. What this does
not stop is somebody with the certificate and many addresses: each has its own
count.

**Every refusal is the same**, *Authentication Not Successful* with the same
words, whether the user is not there, the password is wrong or it has to wait. A
user that is not there takes as long as a wrong password, too. The log and the
audit trail write such a user as `(unknown)`, and never what was sent: people
type passwords where the name goes.

**It costs time.** The first request of a connection takes a tenth of a second or more
of a processor more; the next ones do not. Keep connections open.

### Tickets

*Login* gives a ticket, and *Logout* ends it. A client sends it in the *Ticket* credential,
in the place of its user name and its password, and does not have to keep the password at
hand. A client with no users may have one too. Both operations are given by name in
`operations`, as any other; without `Login` there are no tickets
([decision 0078](decisions/0078-the-rest-of-the-baseline-server.md)).

- **It gives nothing that who logged in does not have.** It is good only on a connection with
  the same client certificate. The user is looked up again in each request: if it is not
  there, or its password is another, the ticket is over; and its permissions are those it has
  then. A certificate that expires or is denied ends the connection, as always.
- **It lasts** what the *Lease Time* of the *Login* says, an interval or a date, and
  `ticket_longest_seconds` at most and if it says nothing or 0. A *Request Count* is for
  so many requests, whatever each has in it; two at once never take the last one both.
- **A ticket gives no other ticket**: *Permission Denied*. When it is over, whoever wants
  another gives the password again. Nor does it open a connection the server tells of
  changes: *Set Endpoint Role* needs the password.
- *Logout* ends the ticket it names, and no other of the same user.
- **It is a secret.** Whoever has it, and the key of the certificate, is that user until it
  is over. The server keeps its SHA-256, in the catalogue, and never its value, and writes neither in
  the log or the audit trail. After `password_failures` tickets in a row that were never
  given to the client, from an address, its tickets wait as the passwords do.
- **They are in the catalogue** ([decision 0083](decisions/0083-the-tickets-of-login-in-the-catalogue.md)).
  A ticket is good in every [node](nodes.md), and after a restart. Each request with one is a read more of
  PostgreSQL, and a write if it has a *Request Count*. While PostgreSQL does not answer, a request with a
  ticket is *General Failure*.
- **Only the time, a *Logout* or its user ends one**: neither `SIGHUP` nor a restart does. To end those of a
  user of the file at once, change its password.
- The yes to a [catalogue that was restored](backup.md) ends all of them.
- *Usage Limits* in a *Login*: *Feature Not Supported*.

### Users made by KMIP

KMIP 3.0 has operations to make users: *Create User*, *Create Group* and *Create
Credential*. They are **off**. A client has them if it has the block `kmip_users`,
which may be empty, and the operations are among those it may ask for
([decision 0070](decisions/0070-users-made-by-kmip.md)).

| Setting | What it is |
|---|---|
| `groups` | What the users that are made may do: a list, each with a `name` and its `operations`. None unless they are written |
| `name` | The *Name* of a group of KMIP. 1024 bytes at most, and written once |
| `operations` | What a user in that group may ask for. An error if the client may not, or if it is one of the three that make users |

**Who makes them.** Only a user written in this file, under `users`, with its
password. So the client must have one: without it the file is not valid. A user
that was made never makes another, nor sees or destroys one, whatever its group.

**What a user that was made may do.** What is written here for its groups, and of that
only what the client may. **In no group, or in groups that are not written here, it may do
nothing.** Making a group with KMIP gives no permission: it does something once its
name is in this file. Whoever makes users chooses their groups, so whoever has the
password of a user of the file can give out everything written here for a group,
and nothing else. The objects a user sees are those of the client, as those of a user of
the file, and `process_with_keys` is not for users that were made.

**How one is made**, in KMIP 3.0, each step with the user and password of the file:

1. *Create Group*, with the *Name* that is written in `groups`.
2. *Create Credential*, of a password in the clear, 8 characters or more, or of an X.509
   certificate. The server salts the password and keeps its hash, as
   `hash-password` does. One that comes salted is refused.
3. *Create User*, with a *Name*, a *Credential Link* for each credential, one of
   them a password at most, and a *Group Link* for each group.

**How one comes in.**

| Its credentials | How |
|---|---|
| A password | On a connection of the client, with its certificate, giving its *Name* and its password, as a user of the file |
| A certificate | On a connection of its own, with that certificate and no credential. `client_ca_file` must have the authority that signed it. It is enrolled nowhere else |
| Both | With its certificate, and its name and password |

**How one is seen and undone.** *Locate* with an *Object Class Mask* of *System* finds the
users, groups and credentials of the client; *Get Attributes* and *Get Attribute List*
say what each is; and *Destroy* ends it. All three with a user of the file, in KMIP
3.0. No other operation finds them.

- **To take a user out at once, destroy the user**: from its next request on it is
  nobody, on the connections it has open too. Its credentials and groups can be destroyed
  after it, and not before.
- What a user has cannot be changed. For another password or another group, destroy the
  user and make it again.
- To take them all out, take `kmip_users` out and have the file
  [read again](#reading-the-file-again). They stay in the catalogue, and come back with the
  block. They come back too if a client is taken out and another is written with its name,
  as its keys do.
- **A catalogue restored from a copy has the users of that day**, those destroyed since
  among them ([`backup.md`](backup.md#what-the-comparison-says-now)).
- A certificate that is enrolled in this file, or denied in it, is what the file says.
- A name that a user of the file has is refused; and one written in the file later wins.

The audit trail says who made and destroyed each, and has the name of a user that was made
in the lines of what it asks for. Wrong passwords are counted as those of any other user.

## `denied_certificates`: a stolen certificate

A list. A certificate in it gets nothing, whatever client it is enrolled as: it
wins over everything in `clients`. Each entry has `issuer_and_serial_number` or
`certificate_sha256`, as in a client.

```yaml
denied_certificates:
  - issuer_and_serial_number:
      issuer_file: clients-ca.pem
      serial_number: "4C:01:9A:77:D0"
```

Write it and have the server [read the file again](#reading-the-file-again): the
connections that certificate has open are closed.

**Deny by serial number.** A fingerprint is of the whole file, and somebody who has a
certificate signed with ECDSA can write it in a second form that is as valid and
has another fingerprint. If its client is enrolled by `issuer_and_subject_of`, the
second form gets in. The serial number is in what the authority signed, and
cannot be changed. The server warns if the file has both.

If the client is enrolled by `certificate_sha256`, take that line out: nothing
else is needed.

## `catalogue`: PostgreSQL

The server opens it before the plugin, and does not start without it.
[`catalogue.md`](catalogue.md) describes it.

| Setting | Default | What it is |
|---|---|---|
| `host` | none | The name or address of PostgreSQL, or the folder of its Unix socket |
| `port` | 5432 | Its port |
| `database` | none | The database |
| `user` | none | The role the server connects as. It must be able to create the schema, or own it |
| `password_file` | none | A file with its password and nothing else, in one line. Refused if others than its owner can open it |
| `schema` | `kmipkit` | The schema of the catalogue, made if it is not there. One catalogue per schema |
| `ca_file` | none | The authorities that may have signed the certificate of PostgreSQL, in PEM. Added to those of the system. Giving it asks for TLS with a local server too |
| `connect_timeout_seconds` | 10 | How long connecting may take |
| `statement_timeout_seconds` | 30 | How long PostgreSQL may take for one statement. Then PostgreSQL cancels it: nothing of the change is saved, and the client is answered *General Failure*. It is of each statement, and a request has several. A commit has no limit, nor do the changes of the schema when the server starts |
| `idle_connections` | 4 | How many connections stay open when nobody uses them. With more requests at once than this, the server opens a connection for each of the rest and is slower ([`performance.md`](performance.md)) |
| `new_timeline_is_a_restore` | `true` | Whether a PostgreSQL that began a new timeline is taken as one that went back to a copy: the server then performs nothing until somebody accepts it. A standby that takes over begins one too. `false` only if the standby lacks nothing, because its replication is synchronous ([`backup.md`](backup.md#a-standby-that-takes-over)) |

**Set `idle_connections` to how many requests you expect at once.** With 16
clients at once, on one laptop, the server gave 1132 keys a second with the
default of 4 and 1784 with 32 ([`performance.md`](performance.md)). See that
`max_connections` of PostgreSQL, 100 unless told, leaves room for them.

The connection is over TLS unless PostgreSQL is local, and no setting
turns that off ([`catalogue.md`](catalogue.md), "Settings").

## `plugin`: where the keys are

A server has exactly one plugin
([decision 0007](decisions/0007-one-server-one-plugin.md)), and this
block is required.

| Setting | Default | What it is |
|---|---|---|
| `name` | none | The plugin. This program has two: `software`, which keeps the keys itself, sealed inside the catalogue ([`plugin-software.md`](plugin-software.md)), and `kmip`, which keeps them in another KMIP server ([`plugin-kmip.md`](plugin-kmip.md)). With `process`, the name the plugin gives itself. [The program of a vendor](vendor-program.md) has its own |
| `process` | none | Where the plugin is, if it runs in a process of its own. [See below](#a-plugin-in-another-process) |
| `timeout_seconds` | 30 | How long one call to the plugin may take, its wait for a place among the calls of the others included. From 1 to 86400. A call that finds no place in nine tenths of that time is answered *Server Limit Exceeded* |
| `backend` | none | The backend the keys of the catalogue are in, as the backend calls itself. Only to accept another: [see below](#the-backend-of-a-catalogue) |
| `may_destroy_later` | `false` | For a backend that erases a key some time after it is asked. `true`: *Destroy* is offered with it. `false`: it is not, and the log says so when the server starts. It changes nothing with a backend that erases at once. [Read what it allows](#a-backend-that-erases-later) |
| `settings` | none | The settings of the plugin, which are its own: the server passes them on and the plugin checks them. Those of `software` are in [`plugin-software.md`](plugin-software.md), "Settings", and those of `kmip` in [`plugin-kmip.md`](plugin-kmip.md#settings) |
| `libraries_sha256`, `max_message_bytes`, `max_concurrent` | [below](#how-far-the-server-goes-with-it) | How far the server goes with a plugin in a process of its own. An error with any other |

- **The settings are written in YAML and reach the plugin as JSON.** A
  value without quotes is a whole number if it reads as one, `true` or
  `false` if it is one of the two, and a text otherwise. A value in quotes
  is a text.
- A file the settings of `software` or of `kmip` name is taken from the folder of the
  configuration file unless it starts at the root, as any other file.
- `validate` checks the settings as far as it can without opening a file.
  A file with a key that is missing, or that others can read, is found
  when the server starts, and stops it.
- **The plugin of a catalogue is not changed.** To use another, start
  with an empty schema.

### The backend of a catalogue

The catalogue has the objects and the backend has their keys, so the two go together. A
plugin may say which backend it has, such as the serial number of a token, and the server
writes it in the catalogue the first time. From then on **it does not start with another**:

```text
the catalogue: its keys are in the backend "the token with the serial number 0042", and the plugin now has "the token with the serial number 0077", where they would all look lost. ...
```

Most times the settings of the plugin name the wrong one: correct them. If the keys really are
in the other too, because they were moved, the token was replaced by a copy, or the backend has
another name, write what the message says it is now:

```yaml
plugin:
  backend: the token with the serial number 0077
```

The server starts, and the catalogue is of that backend. The audit trail has a line for it, with
the two names. Then compare the two with `kmipkit-server compare` ([`compare.md`](compare.md)),
**and take the setting out**: a node that starts first with an old file would take the catalogue
back. While it is there the server does not start if the backend is not the one it says.

With [several nodes](nodes.md), stop them all first. A server does not change the backend while
another node runs: it waits 5 seconds for them to go, and then it does not start.

> [!WARNING]
> **Do not write it to make the message go away.** With a backend that does not have the keys,
> none can be used. A *Destroy* answers "success", the object says that its key is destroyed,
> and the key is still in the first backend, with nobody to destroy it.

Of the plugins of this project, `kmip` says the address of the other server, and the PKCS#11
plugin the serial number or the label of the token. `software` says nothing: its keys are in the
catalogue. If a plugin that said it no longer does, the server goes on and compares nothing, and
its log has a `WARN`.

### A backend that erases later

Some backends never erase a key when they are asked: they stop it at once, and
erase it days later. KMIP lets a *Destroy* be that, "destroyed or rendered
inaccessible" (2.0, 2.1 and 3.0), and an operator may not. So it is a setting:

```yaml
plugin:
  may_destroy_later: true
```

> [!WARNING]
> **With `may_destroy_later: true`, a client is told that a key was destroyed while its
> material still exists.** Until the backend erases it, somebody with access to the
> backend may bring it back, and use it there. Nobody tells the server: only
> [the comparison](compare.md) shows it, as a key that is `unknown`, if the backend lists
> its keys. If you must have a key gone at once, do not turn this on: use a backend that
> erases when it is asked.

- **For the server the key is destroyed.** The object is *Destroyed*, or
  *Destroyed Compromised*, and no operation uses the key again, though somebody
  brings it back in the backend.
- **When it will be erased is in the [audit trail](audit.md)**, in the line of the
  *Destroy*, as the backend said it:
  `success: the backend erases the key on Jan  1 00:00:00 2100 GMT`. The answer of
  KMIP has no place for it, so the client is not told.
- *Obliterate* is not offered with such a backend, with the setting or without it: the
  object would be gone, and nothing would say that its key is still there.
- Without the setting, the server still undoes a creation that failed half way, and
  still destroys the key of an object that an *Import* replaced. Those keys are erased
  later too.

The reasons are in
[decision 0087](decisions/0087-a-backend-that-erases-later.md).

### A plugin in another process

A plugin can run in a process of its own, as another user, so that a defect
in it, or in the library of a vendor, does not reach the memory of the
server ([decision 0030](decisions/0030-a-plugin-in-another-process.md)).
The two speak over a Unix socket.

[`installation.md`](installation.md#with-systemd) says how to install one,
and [`plugin-author.md`](plugin-author.md) how to write it, or
[`plugin-author-c.md`](plugin-author-c.md) in C. The
[PKCS#11 plugin](plugin-pkcs11.md), for an HSM, runs only so. The software
plugin can run so too ([`plugin-software.md`](plugin-software.md#in-a-process-of-its-own)).

```yaml
plugin:
  name: acme
  process:
    socket: /run/kmipkit-acme/plugin.sock
    user_id: 990
  settings:
    pin_file: /etc/kmipkit-acme/pin
```

| Setting | Default | What it is |
|---|---|---|
| `socket` | none | The whole path of the socket of the plugin, in a folder of its own. With no `..` and no symbolic link in it: `/run`, and not `/var/run` |
| `user_id` | none | The number of the user the plugin runs as: `id -u kmipkit-acme`. Not root, nor 65534, which is what the kernel calls a user that it cannot name |

It can only be on this machine: an address or a port is not a path, and
keys travel in the clear in that socket.

- **`name` is the name the plugin gives itself.** The server does not start
  with another, and the catalogue is of that name.
- **`settings` are passed on as they are written.** The server and
  `validate` do not know what is right in them. A path in them is for the
  other process: write it whole.

**What the server checks, each time it connects.** Any of them that is not
so, and it does not connect. `kmipkit-server check-plugin <file>` tries it
with the block `plugin` of a file, and plays the checker of the contract
against the plugin. **It creates keys and destroys them**: not with a
backend in use.

| What | What it must be |
|---|---|
| Every folder of the path | Of root, of `user_id` or of the user of the server. Nobody else can write in it, except in a folder as `/tmp` |
| The folder of the socket | The same, and nothing for others nor writing for its group: `chmod 750`, or `700` |
| The socket | Of `user_id`, and nothing for others: `chmod 660`, or `600` |
| The process that listens | Of `user_id`: the kernel says it, not the process |
| The greeting | A version of the contract that both speak, and the `name` |
| The libraries it says it has loaded | Those of `libraries_sha256`, [if it is written](#how-far-the-server-goes-with-it) |

So the user of the server must be in the group of the folder and of the
socket. The two can be the same user only in a laboratory: nothing keeps
one from the other then, and the log warns of it.

The server does not start the plugin: the system does. Only a lab may be
told the `program` of one
([`installation.md`](installation.md#a-plugin-the-lab-starts)).

#### How far the server goes with it

In the block `plugin`, beside `process`:

| Setting | Default | What it is |
|---|---|---|
| `libraries_sha256` | none: nobody checks | A list with the SHA-256 of each library of others the plugin may load, such as the PKCS#11 library of a vendor: 64 hexadecimal digits each, with or without `:` |
| `max_message_bytes` | 16777216 (16 MiB) | The most data of one call, though the plugin says it takes more. From 1 to 1073741824. A client that asks for more gets *Server Limit Exceeded*. An answer that has more is refused, that call fails, and the log says the two sizes |
| `max_concurrent` | 64 | The most calls at once, though the plugin says it takes more. From 1 to 1024. The others wait |

- **`libraries_sha256` stops a mistake, and not an attacker.** The plugin says
  which libraries it has loaded, each time the server connects.
  - *It stops* an update of the library that nobody approved. The server does not
    start, or does not use the plugin that came back, and names the file and its
    SHA-256.
  - *It does not stop* a plugin that lies, nor a library the plugin does not
    declare, nor another version of the plugin itself. For its files, use the
    permissions of the machine and the signatures of its packages
    ([decision 0073](decisions/0073-how-far-the-server-goes-with-a-plugin.md)).
  - *It comes late for the PIN.* A plugin says what it has loaded once it is open,
    so the library had the `settings` by then. The server closes it at once.
  - A plugin that loads none, such as `software`, is refused with this setting.
- **To know what to write**, start the server without it: the log has each file
  with its SHA-256. Compare it with what the vendor gives, or with `sha256sum` of
  the file you installed. Before an update, write the new one beside the old one.
- **The two limits together bound the memory** the answers of the plugin take:
  `max_concurrent` times `max_message_bytes` and 4 MiB more, which is 1.3 GiB
  with the defaults, if every answer is as large as it can be. While an answer is
  read it takes up to three times its size. On a small machine, lower them: with
  clients that send 1 MiB at most, 4 MiB is plenty.
- The log warns when the plugin says more than either.

**When the plugin is down:**

| | |
|---|---|
| The server starts and the plugin is not there | It does not start, and says why. Start the plugin first |
| The plugin falls, hangs or answers what cannot be read | What needs it fails: *Protection Storage Unavailable* when a client creates or registers, *General Failure* in the rest. What only the catalogue answers goes on: *Locate*, *Get Attributes* |
| A creation or a destruction was under way | The client is told that nobody knows. The journal finds out when the plugin is back, before anything new is sent to it ([`journal.md`](journal.md#a-plugin-in-another-process-that-falls)) |
| A use of a key in several requests was half way | It is lost: *Invalid Correlation Value*, and the client begins again |
| The plugin comes back | The server connects by itself, some seconds later. It waits longer after each attempt that fails, up to 30 seconds |
| It comes back with a library that is not in `libraries_sha256` | It is not used, and the log says which. It is asked again until it has one that is |
| It comes back with another name, or able to do other things than before | It is not used, and the log says it. Start the server again |
| It refuses its settings when it comes back | It is not asked again until the server starts again: a wrong PIN tried many times locks a token. Also if it takes longer to refuse them than the server waits |
| It takes long to open when it comes back | The backend is down until it opens. It is not asked a second time meanwhile |

A plugin that hangs is noticed by the task of the journal, which asks it how
it is every `journal.interval_seconds` and gives it `timeout_seconds` to
answer: after the two together, and up to `timeout_seconds` more if all the
places for calls are taken.

The master key of the software plugin is made once, on purpose, and never
by a server that starts:

```bash
kmipkit-server create-master-key /etc/kmipkit-server/master-1.key
```

The file is for its owner only, and a file that is there is never written
over. **Keep a copy, and never beside the copies of the catalogue.**

## `journal`: what was left half done

An operation that makes or destroys a key changes the backend and the
catalogue, and something may be cut in between. The journal is what
settles it ([`journal.md`](journal.md)). The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `interval_seconds` | 5 | How often the task of the journal runs: it asks the backend how it is, and settles the operations no request answers for any more. From 1 to 86400 |
| `look_for_seconds` | 300 | After a creation whose outcome nobody knows, how long the task keeps looking for the key in the backend before it decides that none was made. A real server was seen to create a key six seconds after it stopped answering. Shorter, and a key that arrives late stays in the backend with nobody knowing. From 1 to 86400 |

## `compare`: looking for keys that are gone

The server compares its catalogue with what the backend has, and says what is
different: [`compare.md`](compare.md). The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `interval_seconds` | 86400 (a day) | How often, from the end of one comparison to the start of the next. The first is when the server starts. It asks the backend about each key, one at a time. It cannot be turned off. From 1 to 2678400, 31 days |
| `confirm_after_seconds` | 60 | How long after a backend said that it does not have a key the server asks again, before the object says that its key is gone. Shorter, and a fault of a moment is taken for a lost key, until the next comparison. From 1 to 86400 |

## `audit`: the key of the audit trail, and where it is sent

The lines of the audit trail are a chain, and `kmipkit-server audit verify`
checks it: [`audit.md`](audit.md) says how, and what each of these protects
from. The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `key_file` | None | A file with the key of the chain, 64 hexadecimal digits, as `openssl rand -hex 32` makes them. Without it, whoever can write in the database can make a chain that fits. **A catalogue keeps for good the key it was first opened with, or none**: with another it does not open. Keep a copy, and not beside those of the catalogue: without it nobody can check the chain |
| `send_to` | Nowhere | Where each line is sent too: a file, or `stdout`. Send it, or have it taken, to where who administers this server cannot write |
| `refuse_after_seconds` | Never | For how long the lines may fail to be chained and sent before the server performs nothing more: every operation of a client is *General Failure*, but the ones the server answers of itself, such as *Query*, until the lines are sent again. It needs `send_to`. From 1 to 86400 |

## `locate`: how much a search answers

A *Locate* never reads the whole catalogue
([decision 0021](decisions/0021-locate-a-search-in-the-catalogue.md)).
The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `maximum_items` | 1000 | The most identifiers one *Locate* answers, and how many it answers when the client names no *Maximum Items*. A client reads the rest in pages, with *Offset Items*. From 1 to 100000 |
| `count_up_to` | 10000 | Up to how many objects a *Locate* counts to say its *Located Items*. A search that finds more is answered without it. Higher, and a search that finds many objects costs more each time. From 1 to 10000000 |
| `maximum_attributes` | 64 | The most attributes a *Locate* names. More is *Server Limit Exceeded*. The time PostgreSQL takes grows much faster than their number: on one machine, 0.1 seconds with 64 and 1.4 with 200. From 1 to 200 |

## `objects`: what every object is given, and how much it may have

The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `lease_time_seconds` | 3600 | The *Lease Time* of every object made from then on: the longest lease the server would give for it, which a *Check* is held to. The server grants no lease yet (*Obtain Lease*), so today it is what a client reads and no more. From 1 to 4294967295 |
| `max_attributes` | 1000 | The most attributes an object may have. Those the server gives are counted when a client adds one more, and not when the object is made. More is *Server Limit Exceeded*; an object that has more already keeps them, and may lose some. From 1 to 10000 |
| `max_attribute_bytes` | 1048576 (1 MiB) | The most bytes the attributes of an object may have together, counted in the same way. From 1 to 4294967295 |
| `set_defaults` | `false` | `true`: the operation *Set Defaults* is performed, for the clients that have `SetDefaults` in their `operations`, and the defaults it set are used for the clients of its [tenant](tenants.md). `false`: neither, and *Query* does not offer it |

> [!WARNING]
> **With `set_defaults: true`, a client changes the keys of every other client.** The
> algorithm, the length and the uses that a *Set Defaults* leaves are those of each key that
> anybody asks for without saying them, from then on and after a restart. Leave it out unless
> that is what you want, and give `SetDefaults` to one client, that of an administrator.
> [`objects.md`](objects.md#what-a-client-leaves-out) says what may have a default, how to see
> what there is and how to put it back.

**The other limits of the server are those of this file.** No operation changes them: *Set
Constraints* is not performed, and *Get Constraints* answers that there are none, which are
those that operation would set.

## `streams`: data in several requests

An *Encrypt*, a *Decrypt*, a *Sign*, a *Signature Verify*, a *MAC*, a
*MAC Verify* or a *Hash* whose data comes in several requests
([`crypt.md`](crypt.md), [`signatures.md`](signatures.md),
[`hash.md`](hash.md)) is kept in memory between them. The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `max_bytes` | 16777216 (16 MiB) | The most data of one of them, in all its requests. More is *Server Limit Exceeded*, and ends it. From 1 to 4294967295 |
| `idle_timeout_seconds` | 60 | How long it waits for its next request. Then the server forgets it and erases what it kept, at most `journal.interval_seconds` later. The plugin forgets by itself too: with a longer time here, give the software plugin a longer `stream_idle_seconds`. From 1 to 86400 |
| `max_per_client` | 16 | How many of them one client may have half way. One more is *Server Limit Exceeded*. From 1 to 65536 |

**What it takes of memory:** a *Decrypt* with a tag keeps its clear data
until the tag has verified. The most a client makes the server keep is
`max_bytes` times `max_per_client`: 256 MiB with the defaults. With ten
clients enrolled that is 2.5 GiB: lower one of the two if the machine has
not that much to give. Data that comes in one request is held to
`limits.max_request_bytes` instead.

**It is of one process.** What is half way is lost when the server stops,
and is not shared between [nodes](nodes.md): in another the client
is answered *Invalid Correlation Value* and begins again.

## `key_pairs`: what *Create Key Pair* may ask

The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `rsa_max_bits` | 4096 | The largest RSA key a client may have made. More is *Server Limit Exceeded*. Finding the two primes takes a processor for longer the larger the key is, and a client may ask again and again: where this was written, 4096 bits took up to half a second and 8192 up to eleven ([decision 0033](decisions/0033-key-pairs-and-signatures.md)). The plugin has its own list besides ([`plugin-software.md`](plugin-software.md)). A key that is registered is not held to it. From 1 to 8192, the largest RSA key the server reads: less than 2048, and no RSA key is made |
| `other_curves` | none | Curves on which private keys may be made, registered and used to sign, besides P-224, P-256, P-384 and P-521: `BRAINPOOLP256R1`, `BRAINPOOLP384R1`, `BRAINPOOLP512R1` and `SECP256K1`. NIST SP 800-186, appendix H, allows those of Brainpool "for interoperability reasons" and secp256k1 for "blockchain-related applications", and recommends none, so they are off ([decision 0119](decisions/0119-more-curves-and-sha-3.md)). A public key on any of them is registered and verifies, whatever this says |

## `signatures`: what is verified

The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `verify_sha1` | `true` | Whether a signature made with SHA-1 is verified. **None is made, whatever this says.** NIST SP 800-131A Rev. 2, section 9, allows to verify them as "legacy use": the signature is old, and is known to be. Who can make two texts with one SHA-1 can have one signed and show the other, so with `false` the server answers *Unsupported Cryptographic Parameters*. It is so of the hash of the data and of that of the mask of PSS. **If a request does not say the hash of the mask**, it is taken to be that of the data, and a signature whose mask is made with SHA-1 is *Invalid* |

## `hash`: what *Hash* hashes with

The block is optional. The hashes of SHA-2 and SHA-3 are always there
([`hash.md`](hash.md)). One that is off is answered *Feature Not Supported*.
Neither setting changes what signs, verifies or makes a MAC.

| Setting | Default | What it is |
|---|---|---|
| `sha1` | `true` | Whether *Hash* hashes with SHA-1. NIST SP 800-131A Rev. 2, section 9, allows it for what is not a signature. **It does not say that two texts are the same** if somebody could choose them: two with one SHA-1 can be made |
| `md5` | `false` | Whether *Hash* hashes with MD5. No standard of NIST has it. Turn it on for a client that has sums of old files to compare, and nothing else |

## `macs`: what makes a MAC

The block is optional. HMAC, with the hashes of SHA-2 and SHA-3, and CMAC are always there, if the
backend makes them ([`signatures.md`](signatures.md#macs)).

| Setting | Default | What it is |
|---|---|---|
| `cbc_mac` | `false` | Whether *MAC* and *MAC Verify* make a CBC-MAC, with a key of AES or of 3DES: ISO 16609, and the algorithms 1 to 5 of ISO 9797-1, as far as the backend has them. If not, one that asks for it is answered *Bad Cryptographic Parameters* |
| `shortest_tag` | 8 | The fewest bytes of a CMAC or of a CBC-MAC that a *Tag Length* may ask for. From 4 to 8 |

> [!WARNING]
> **With `cbc_mac: true`, whoever may ask for the CBC-MAC of texts of several lengths can make that of another
> text**, with no key. Turn it on only for who has to speak with a program that knows no other, and where every text
> has the same length, or begins with it. CMAC is the same with that mended.
>
> **With `shortest_tag: 4`, a MAC is guessed once in some four thousand million tries**, and nothing here counts
> those of *MAC Verify*. NIST SP 800-38B, appendix A.2, asks to look at how many somebody may make. Programs of
> payments use four bytes, and that is what it is for.

## `random`: what *RNG Retrieve* gives

The block is optional.

| Setting | Default | What it is |
|---|---|---|
| `max_bytes` | 65536 (64 KiB) | The most bytes one *RNG Retrieve* is given. More is *Server Limit Exceeded*. A backend that gives random bytes may have a lower limit of its own, and answers the same. From 1 to 1048576 |

## `authorities`: who signs certificates

A list, none unless it is written. Without it *Certify* and *Re-certify* are not
offered. [`certificates.md`](certificates.md) has what a client asks and how an authority is made.

```yaml
authorities:
  - name: web servers
    certificate_file: issuing.pem
    key: 6b948af5-3d1e-494a-9092-35f1a75abbfe
    clients: [deployer]
    max_days: 90
    subject:
      O: [Example]
      CN: [.example.com]
    dns_names: [.example.com]
    extended_key_usage: [server_auth]
```

| Setting | Default | What it is |
|---|---|---|
| `name` | none | Its name, of your choice, for the log and the audit trail |
| `certificate_file` | none | Its certificate, in PEM, and nothing else. It is of an authority (`CA:TRUE`), of RSA from 2048 bits, on P-256, P-384 or P-521, or of Ed25519. No certificate lasts longer than it |
| `key` | none | The *Unique Identifier* of its private key, an object of this server: Active, with *Certificate Sign* in its mask, not *Extractable* and with no *Usage Limits*. **From then on it only certifies**, for its owner too |
| `clients` | none | The names of the clients that may certify with it. Each needs `Certify` or `ReCertify` in its `operations` too. All of them are of one [tenant](tenants.md), which is that of the key |
| `max_days` | 90 | The most days a certificate lasts, and how many one lasts if the client does not say. From 1 to 36500 |
| `subject` | none | What the subject may have: a block with `C`, `ST`, `L`, `O`, `OU` and `CN`, each a list of the values it may have. A part that is not written is not allowed |
| `dns_names` | none | The names of DNS a certificate may have among its alternative names |
| `ip_addresses` | none | The addresses it may have: `192.0.2.1`, or a network, `192.0.2.0/24` |
| `key_usage` | `digital_signature` | What the key may do: `digital_signature`, `content_commitment`, `key_encipherment`, `data_encipherment` and `key_agreement` |
| `extended_key_usage` | none | What the certificate may be shown for: `server_auth`, `client_auth` and `code_signing`. One at least |

**A value is the text itself, or a dot and a name of DNS**: `.example.com` allows `a.example.com` and
`a.b.example.com`, and neither `example.com` nor `*.example.com`. The last one is allowed only if
it is written so. The same authority may be written several times, with other clients and other names.

> [!WARNING]
> **Who trusts the authority believes every certificate it signs.** A client that may certify can have one with any
> name that is written here. If a client of this server is enrolled by `issuer_and_subject_of`, and one of
> `authorities` could sign that subject, the file is refused: whoever certified would be that client.

## `validate`: what *Validate* trusts

Without this block *Validate* is not offered.

| Setting | Default | What it is |
|---|---|---|
| `trusted_file` | none | The certificates at which a chain may end, in PEM. They are not those of `listen.client_ca_file` nor of `authorities`, unless you write them here |

> [!WARNING]
> **No revocation list is read.** A certificate that its authority revoked is *Valid*, unless it is an object of this
> server that was [revoked here](certificates.md#validate).

## `log_level`

`off`, `error`, `warn`, `info` (the default), `debug` or `trace`. The log
goes to the standard error, one line each, with no time: what runs the
server stamps it.

- `info`: the address, what was refused and why, what *Interop* and *Log*
  were told, and each operation the journal settles.
- `warn`: a wrong password, with its address, client and user; a connection of a certificate that is not enrolled or is denied, with
  its fingerprint, and one that is closed because the clients are others; and what
  the catalogue and the backend do not say alike.
- `error`: a file that could not be read again, a backend that is down, a catalogue that fails in the middle
  of an operation, an audit trail that cannot be chained or sent out, a catalogue that was restored from a copy, a key that may have been left in a backend with
  nobody knowing, and the keys a backend no longer has.
- `debug`: each connection and each request, with its *Server Correlation
  Value* and the *Client Correlation Value* of the client. With a plugin in
  another process, each call to it: its name, its sizes and its time, and
  never what is in it.

What a client sends is written between quotes, with its line breaks
escaped: a client cannot write a line of its own in the log.

## What a client is answered

| What arrives | The answer |
|---|---|
| A request in KMIP 2.0, 2.1 or 3.0 | A response in the same version, with *Time Stamp*, and with *Server Correlation Value* unless the request has a *Client Correlation Value*, as the OASIS test cases have it (decision 0017). The log has both, at `debug` |
| A request in another version, KMIP 1.x among them | *Unsupported Protocol Version*, in the nearest version the server speaks: 2.0 for KMIP 1.x. The connection stays open |
| What is not a request | *Invalid Message*, in KMIP 2.0 if it does not say its version, and in the encoding it was in |
| A batch | Its items in order. After a failure the batch stops, or goes on if the request says *Continue* |
| *Batch Error Continuation Option* *Undo*, with an item before the last that cannot be undone | *Feature Not Supported*, and nothing is performed. What can be undone is in [decision 0024](decisions/0024-the-undo-of-a-batch.md): what changes nothing, and what changes the catalogue alone |
| *Asynchronous Indicator* *Mandatory* | *Feature Not Supported* |
| A user name and a password in the header, from a client with no `users` | *Authentication Not Successful*: a client is its certificate, and a password nobody checks is not accepted |
| No credential, a wrong one, one of another kind or more than one, from a client with `users` | *Authentication Not Successful*, for every item. With none, a request of *Query*, *Discover Versions* and *Interop* alone is answered ([Users and passwords](#users-and-passwords)) |
| A ticket that was not given to this client on this certificate, that is over, or whose user is no longer the one that logged in | *Invalid Ticket*, for every item ([Tickets](#tickets)) |
| A ticket whose *Request Count* was used | *Usage Limit Exceeded*, for every item |
| A critical *Message Extension* | *Unknown Message Extension*, for every item of the request |
| A response larger than *Maximum Response Size* | The item that makes it larger fails with *Response Too Large* |

The reasons are in
[decision 0013](decisions/0013-what-the-door-answers-when-it-cannot-do-what-it-is-asked.md).

## Reading the file again

```bash
kill -HUP <the process of the server>     # or: systemctl reload kmipkit-server
```

`SIGHUP` makes the server read the file again and take its `clients`, with their
permissions and users, and its `denied_certificates`. **Nothing else**: another
address, limit, authority, certificate of the server, catalogue or plugin waits
for the next start. A new authority in `client_ca_file` too, so a client of one is
enrolled and does not get in until then.

- **The whole file is checked, as when it starts.** Look first with `validate`.
- **If it is not valid nothing changes.** The server goes on with the clients it
  had. It says `THE CONFIGURATION WAS NOT READ AGAIN` in the log, as an error, at
  once and every minute, and its [status](#status_socket-whether-it-can-serve) is
  *degraded*, until a `SIGHUP` finds a good file. So a certificate that was to be
  denied may still be getting in: look at the log after each change.
- **The change is in the audit trail before it is made**: a line for each thing
  that goes out and each that comes in, with the operation `Configuration` and no
  client. A client that changed is in both. A user is there by its name, and a new
  password as the same user out and in. If the lines cannot be written the change
  is not made, the server says it in the same way and tries again every minute.
- **The connections of a certificate that is no longer the same client are
  closed**, and so are those of a client that is of another [tenant](tenants.md) now. What it had asked for and was being done ends, and is not answered. The
  other connections stay, with their new permissions from the next request on.
- A lab does not read its file again: `SIGHUP` ends it.

> [!WARNING]
> With [several nodes](nodes.md) each reads its own file. **A certificate that you
> deny still gets in through every node that has not read it again**: change the file
> in all, and send `SIGHUP` to all.

## `status_socket`: whether it can serve

`kmipkit-server health <address>` says that a server is alive. With
`status_socket`, the path of a Unix socket the server makes, it also says whether
it can serve:

```bash
kmipkit-server status /run/kmipkit-server/status.sock
```

```text
alive
can serve
degraded: the configuration was not read again: /etc/kmipkit-server/server.yaml: clients[1].name: is missing
backend: ok
comparison: 3605 s ago: 1200 objects with a key and 1200 keys of the backend: 0 gone, 0 back, 0 different, 0 unknown, 0 not compared because they were changing
server: KMIPKit-Server 0.1.0, on KMIPKit-Server 0.1.0
```

- The second line is `can serve`, or `cannot serve: ` and why: PostgreSQL does not
  answer, the audit trail has not been sent out for
  `audit.refuse_after_seconds`, or the catalogue was restored from a copy and
  nobody has accepted it ([`backup.md`](backup.md)).
- The third is `nothing is degraded`, or `degraded: ` and why. A server that is
  degraded goes on serving. An audit trail that cannot be chained or sent out is
  there, and so are a backend that is down and a key that it no longer has.
- The fourth is the backend alone, as the task of the journal last found it
  (`journal.interval_seconds`): `ok`, `degraded: ` and why, `down: ` and why, or
  `not used yet`, when it is back and the server first settles what was left half
  done. **With the backend down the server serves what the catalogue knows**:
  *Locate*, the attributes, certificates and public keys. What needs a key fails.
- The fifth is the last [comparison](compare.md) with the backend.
- The last is the program and the version of KMIPKit-Server it is built on, which
  are not the same in [that of a vendor](vendor-program.md).
- The command ends with 0 if it can serve, degraded or not; with 3 if it can and
  its backend is down; and with 1 if it cannot or nobody answers. **To be told of
  a file that was not read, or of a key that is gone, look for `degraded`.**
- Only the user of the server, and root, can ask. Without the setting there is no
  socket, and the log is the only place that says it.
- **Who can write in the socket can also give the keys of the backend to a client**
  ([`adopt.md`](adopt.md)). Do not open it to others.

## `metrics`: numbers for Prometheus

Without this block there are none. [`metrics.md`](metrics.md) has each of them, and the
alarms worth having.

| Setting | Default | What it is |
|---|---|---|
| `address` | | The IP address and the port where the server gives its metrics, over plain HTTP, at `/metrics`. Not a name. It is another port than that of `listen` |
| `beyond_this_machine` | `false` | Whether the address may be one that other machines reach. **Who asks for the metrics proves nothing**, so with `false` the server does not start with an address that is not of the loopback. Say `true` only if the address is in a network of its own |

## `console`: the web console

Without this block it is closed. [`console.md`](console.md) says what it is, how it is opened and what it
refuses. Only a program that was built with it takes the block: any other refuses the file.

| Setting | Default | What it is |
|---|---|---|
| `address` | none | The address and port, which no other door of the server has. Its TLS, its certificate and its authorities are those of [`listen`](#listen-where-and-as-whom) |
| `session_idle_seconds` | 900 | How long a session lasts with no request. 86400 at most, and no more than the next |
| `session_longest_seconds` | 28800 | How long it lasts in any case. 86400 at most |
| `sessions_per_user` | 4 | Sessions of one user at once. One more ends the one that was used the longest ago. 100 at most, and less than the next |
| `max_sessions` | 64 | The same, of all the users. From 2 to 10000 |
| `allow_changes` | `false` | Whether a client with `console: change` may change things in it. There is nothing to change yet |
| `kmip` | `false` | Whether the console may ask for [operations of KMIP](console.md#kmip-from-the-console), each client for those of its `operations` |
| `kmip_secret_material` | `false` | Whether an answer of KMIP in the console may have a secret that is not wrapped. It needs `kmip` to be written. It changes nothing at the doors of KMIP |

Who may sign in is in [`clients`](#clients-who-gets-in-and-what-each-may-do). It has 64 connections of its own, which
are not counted in `limits.max_connections`; the other [limits](#limits-how-much-a-client-may-take) are the same.

> [!WARNING]
> **The console is of the whole server, and not of one client.** Give `console` to a client that is for that alone, and open
> `address` only to those who operate the server.

> [!WARNING]
> **With `kmip_secret_material: true` keys go to a browser in the clear**: to its memory, to the file somebody downloads, and to
> whatever else runs there. Nothing calls them back. With `false` whoever is signed in can use the keys of their client and destroy
> them, and not take them out.

## Stopping

`SIGTERM` and `SIGINT` stop the server: it accepts no connection and no
new request, answers the requests under way, for
`shutdown_timeout_seconds` at most, and ends. The other connections end
with it.

The sessions of the [web console](console.md) end with it too. It waits for their lines of
the audit trail within that same time. If PostgreSQL does not take them by then, they are only in the log.

The task of the journal ends too. If it is in the middle of a call to the
plugin it waits for that one, `plugin.timeout_seconds` at most, and leaves
the rest for the next start. The lines of the audit trail the last requests
wrote are chained and sent before the server ends. So what stops the server must give it the longer
of the two times before it kills it: the unit of systemd gives 90 seconds, and
`deploy/compose.yaml` 45.

## What it does not do yet

- **No setting for how long a whole message may take.** The limit is that
  of the listener of `kmipkit`: 120 seconds from its first byte to its last,
  or `idle_timeout_seconds` if that is more. A client that sends a request a
  little at a time is cut then.
- No setting for the cipher suites of TLS 1.2.
- **Over HTTPS the server answers and never asks.** What a server sends to a client goes
  straight over TLS alone: *Set Endpoint Role* is refused there.
- No encrypted private key, and no PKCS#12.
- Only the clients, the denied certificates, `console.allow_changes`, `console.kmip` and
  `console.kmip_secret_material` are read again: any other change to the file needs a restart.
- **No list of revoked certificates (CRL) and no OCSP.** What an authority revoked
  still gets in, until the file denies it.
- One certificate, or one issuer and subject, per client.
- No quota for a [tenant](tenants.md#what-they-do-share): the limits are of a client, or of the server.
- The wrong passwords are counted in the memory of the server: they are forgotten
  when it stops, and [several nodes](nodes.md) do not add theirs: with N of them,
  whoever guesses has N times the guesses.
- No credential but a user name and its password, and the ticket that *Login* gives for
  them. No roles, and no approval by several people. No asynchronous operations.
- No *Undo* of what reaches the backend: a key that is made, given or
  destroyed, a state or an attribute the backend keeps.
- Linux and other Unix systems only.
