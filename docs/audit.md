# Checking the audit trail

For whoever has to know whether the audit trail is what the server wrote. What
goes in a line, and when, is in [`journal.md`](journal.md#the-audit-trail);
why the chain is as it is, in
[decision 0063](decisions/0063-the-chain-of-the-audit-trail.md).

## What it shows, and what it does not

Each line has a hash of all its fields, and its place in a chain: 1, 2, 3...
with the hash of the line before in its own. A line that is changed, taken
out, put in or moved does not fit.

**Whoever can write the catalogue can make the whole chain again**, with
SHA-256 and this page, and it will fit. Two things are against that:

| | What it takes to deceive it |
|---|---|
| Nothing but the chain | Writing in the database, and some care |
| **A key** (`audit.key_file`): the hashes are HMAC-SHA-256 | The key too, which is in a file of the server and never in the database. The administrator of the machine can read it |
| **The lines sent out** (`audit.send_to`) | Writing where they were sent too. It protects as much as that place is out of reach of who administers the server: a file on the same machine is not, until something takes it elsewhere |

What none of them shows:

- **The last second.** A line is saved with what it tells of, and gets its
  place about a second later, or when the server is started again if it
  falls. Who takes a line out of the database before that leaves no trace.
  Who changes one is found if there is a key.
- **The end of the chain, without the lines sent out.** If somebody takes the
  last lines and also corrects the row that says where the chain ends, what is
  left fits.
- **What the server was made to do.** Who controls the machine can ask the
  server for things, and its lines will be true.
- What came before the chain. The lines of a catalogue older than it entered
  it as they were that day.

## To check it

```console
$ kmipkit-server audit verify server.yaml /var/log/kmipkit/audit.jsonl
the chain fits: 48213 lines, and its last hash is 9c1f…
0 more lines wait for their place in it
what was sent out fits: lines 1 to 48213, and the server sent up to 48213
```

- It reads the whole chain, a thousand lines at a time, and **stops at the
  first line that does not fit**. The server may be running.
- It changes nothing, and starts no server. Of the configuration file it reads
  the blocks `catalogue` and `audit`: the auditor may have a file with those
  two alone, and a role of PostgreSQL that only reads:

  ```sql
  GRANT USAGE ON SCHEMA kmipkit TO auditor;
  GRANT SELECT ON kmipkit.audit, kmipkit.audit_chain, kmipkit.schema_migrations TO auditor;
  ```

  If the chain has a key, the auditor needs it, and who has it can also make
  hashes with it.
- After the configuration file go the files that were sent out, in any order and
  of all the [nodes](nodes.md): some or all. Between the first of their lines and the
  last none may be missing. With no file, only the chain is checked.
- **Write down how many lines there were and the last hash.** The next time,
  the line at that place must have it. It is the smallest thing that can be
  kept outside.

| It ends with | It means |
|---|---|
| 0 | Everything fits |
| 1 | The configuration file has a mistake |
| 2 | The command is not written so |
| 3 | **Broken**: the message names the first line that does not fit |
| 4 | It could not be read: the database, a file, files in another order, or the key is another. Nobody knows whether it is broken |

| What a broken chain says | What happened |
|---|---|
| `was changed` | A field of the line, or its hash, is not the one it was written with. Or the server did not write the line |
| `is missing` | It was taken out |
| `is missing, and all after it` | The end was cut |
| `is repeated` | A line was put in at a place that was taken |
| `is out of order` | The line is whole and does not follow the one before: lines were moved, or taken out and the rest numbered again |
| `is not the one the server ended the chain with` | The chain, or the row that says where it ends, was written again |
| `was sent out and is not in the catalogue` | The end was cut, and the chain made to match |
| `is not the one that was sent out` | The line was changed here or in the file |
| `is not in the files, and … is` | A file is missing, that of another node perhaps, or a line was taken out of one |

**A database restored from a copy is broken too**, against the files from
before: the lines written after the copy are in the files alone. If the server
was told, or saw, that it was restored, the chain has a line `Restore`, and the
message names it. The check cannot tell that from somebody who cut the end and
restored a copy to hide it. The new lines have places that the old files already
have, so begin a new file: [`backup.md`](backup.md) has the whole procedure.

A broken chain is not repaired: the server goes on after it, and the check
goes on finding the same line. Keep a copy of the database and of the files
before anything else.

**The [web console](console.md) checks the chain too**, in the node it is of, and while the server goes on. It is the
server that says it of itself, and it does not compare the chain with what was sent out: who has to know it from outside
uses the command. A check ends with the server, and what it found is kept until the next one or until the server stops.

## Where the lines are sent

`audit.send_to` is a file or `stdout` ([`configuration.md`](configuration.md)).
Each line is a JSON object:

| Key | What it is |
|---|---|
| `version` | 1 or 2: how this object and the hashes are made. 2 has `door` |
| `place` | Its place in the chain. **To discard the repeated ones, look at this** |
| `number` | Its number in the table. Some are left out: a transaction that was not saved had them |
| `at_microseconds` | When, since 1970-01-01 UTC |
| `tenant`, `client`, `user`, `operation`, `object`, `outcome` | As in the table: `null` is none. The chain is one for all the [tenants](tenants.md#the-audit-trail) |
| `door` | Only with version 2: the door the request came by and the encoding of its messages, `tls ttlv`, `https ttlv`, `https json` or `https xml`, or `console json` for the [web console](console.md). The lines of what the server does by itself, and those from before the server wrote it, are of version 1 |
| `request` | The number of the request, in hexadecimal |
| `line_hash`, `hash` | The hash of the line, and that of the chain |

- **The lines of the [web console](console.md)** have an `operation` that starts with `console: `, and its user:
  - `console: signIn`, with `success`, `failed: wrong_user_or_password` or `failed: too_many_attempts`;
  - `console: ` and the name of [each other call](console.md), as `console: getObject`, but those that only say how the
    server is and those that **read the list of a table, which leave no line**: who looked at a list of objects, clients or lines of this trail is not in it
    ([decision 0106](decisions/0106-a-list-that-is-filtered-and-looks-by-itself.md)). It is written **before** anything is done, so `success` says that whoever asked may ask, and not what the answer
    was; `failed: not_allowed`, `failed: changes_off` and `failed: kmip_off` say that they may not. `object` is the one it is about.
    The line of `getObject` is written when the object was found and before it is answered: `failed: not_found`, with no `object`, is
    that there was none.
    One that looks at a client says which after it, `success: of the client "payments"`, or `success: of a client that is not
    there`, without the name that was sent. One that looks at an object of another tenant than `default` says which: `success: of
    the tenant "acme"`. The line itself is of `default`, as all those of the console;
  - a request of KMIP has the lines of any request, one for each operation with its own name, and `console json` as its `door`.
    `console: sendKmip` is there only if it was refused before it got to KMIP, or if KMIP could not read it and there is no
    operation to name: `failed: InvalidMessage`, `failed: UnsupportedProtocolVersion` or, with too many operations at once,
    `failed: ServerLimitExceeded`;
  - `console: signOut`, which is written after the session ended: later, if PostgreSQL was down;
  - `console: endSession` for one the server ended, with why: `idle_too_long`, `lasted_too_long`,
    `user_changed`, `client_changed`, `replaced_by_another`, `signed_in_again` (in the same browser) or
    `server_stopped`;
  - any of them, or `console: getSession` or `console: (unknown)`, with `failed: session_of_another_certificate` and no
    user: **the cookie of a session came with a certificate that did not make it**. `client` is that of the certificate it
    came with, and the log has whose session it is. If nobody changed the certificate of a browser, somebody took that
    cookie. There is one a minute at most for each session;
  - the same calls with `failed: not_from_the_console` and no user: a
    page of another site asked in the name of the client. There is one a minute at most for each client and call,
    however many there were.
- **Each line is sent once or more.** The catalogue keeps up to where they were
  sent; if the server falls before it writes that down, it sends them again.
- **If the place takes nothing**, the lines wait in the catalogue and the log
  has one `ERROR`, and one `INFO` when it is over. The server goes on, unless
  `audit.refuse_after_seconds` says for how long. `kmipkit-server status` says it
  too ([`configuration.md`](configuration.md#status_socket-whether-it-can-serve)).
- **The file** is made for its owner only, written at its end, and saved to the
  disk before the catalogue is told. It is opened each time, so to rotate it
  is to move it, and nobody has to be told:

  ```text
  /var/log/kmipkit/audit.jsonl {
      daily
      rotate 400
      dateext
      compress
      delaycompress
      nocreate
  }
  ```

  Never with `copytruncate`, which loses what is written in between. A
  compressed file is decompressed to compare it.
- **`stdout`** has these lines and nothing else: the log goes to the standard
  error. A line counts as sent when the pipe took it, which is before whoever
  reads it has saved it.
- **With [several nodes](nodes.md) each line is sent once, by any of them.** So no
  node has them all: keep what every one of them sent, and give `audit verify` the
  files of all.

There is no syslog over TLS (RFC 5425): the program that collects the logs of
the machine can take the file or the standard output there.

## How the hashes are made

For whoever wants to check them with another program. Whole numbers go with
their most significant byte first; a text is in UTF-8. `H` is SHA-256, or
HMAC-SHA-256 with the 32 bytes of the key.

```text
line_hash = H( "KMIPKit-Server audit line 1" 00
               number            8 bytes
               at_microseconds   8 bytes
               request           16 bytes
               tenant, client, user, operation, object, outcome:
                                 00 if there is none; if there is,
                                 01, its length in 8 bytes, and its text )

line_hash of a line with a door (version 2), the same with:
            H( "KMIPKit-Server audit line 2" 00
               ... and after outcome, door, written as they are )

hash      = H( "KMIPKit-Server audit chain 1" 00
               place             8 bytes
               the hash of the place before, 32 bytes: zeros for the first
               line_hash         32 bytes )
```
