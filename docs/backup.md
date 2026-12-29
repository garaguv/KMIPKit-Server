# Copying the catalogue and restoring it

For whoever administers the server. The catalogue is a schema of PostgreSQL, so
**PostgreSQL's own tools copy it and restore it**: `pg_dump` and `pg_restore`,
or a copy of the whole PostgreSQL with its archive of changes, which can go
back to a point in time. The server makes no copies.

What the server does is know that its catalogue was restored. The keys are in a
backend that went on living after the copy was made, and a server that went on
as if nothing had happened could destroy keys that are in use. So it performs
nothing until you compare the two and say yes. The reasons are in [decision
0068](decisions/0068-a-catalogue-that-was-restored.md).

## What to copy

| What | Where it is | Notes |
|---|---|---|
| The catalogue | One schema of PostgreSQL ([`catalogue.md`](catalogue.md)) | The whole schema, never some of its tables |
| The keys | The backend | With the tools of the backend. The software plugin is the exception: its keys are in the catalogue, sealed |
| The master keys of the software plugin | Files | **Apart from the copies of the catalogue.** Without them the copy opens no key. Keep an old one for as long as a copy sealed with it |
| `audit.key_file`, if there is one | A file | Without it a restored catalogue does not open |
| The configuration file, the certificates, the other secrets | Files | |
| What `audit.send_to` wrote | Outside | It is what says what was done after the copy |

## What a copy tells who steals it

A copy is not encrypted. `pg_dump` has no way to do it: encrypt the file with
the tool you use for the others, and keep that key apart.

| In the copy | Who can read it |
|---|---|
| Names, attributes, owners, states, dates, certificates, public keys, and the audit trail | Whoever has the copy |
| Keys of the software plugin | Whoever has the copy **and** the master key that sealed them. **A key you destroyed is still in the copies from before**: it is gone when they are, or when the master key is |
| The references to the keys of an HSM or of another KMIP server | They are not keys. They serve who can also enter that backend |
| The passwords of the users of the configuration file, and of PostgreSQL | They are not there. They are in the files of the configuration, those of the users as hashes |
| The passwords of the [users made by KMIP](configuration.md#users-made-by-kmip) | Their hashes are there, salted: whoever has the copy can try guesses against them |

## Making a copy

```bash
pg_dump --format=custom --schema=kmipkit --file=kmipkit.dump \
    --host=db.example.com --username=kmipkit_server --dbname=kmipkit
```

- The server may be running: the copy is of one moment.
- It is of all the [tenants](tenants.md#copies). One alone cannot be taken out, nor put back.
- `kmipkit` is `catalogue.schema`. The format `custom` matters: `pg_restore`
  says so if the file was cut, and a file of SQL that was cut is restored up to
  where it goes.
- Look at how it ended. 0 is good.
- What was done after the copy is lost with the catalogue. With the archive of
  changes of PostgreSQL little is; that is its own documentation, "Continuous
  Archiving and Point-in-Time Recovery".

## Restoring it

1. **Stop every server of the catalogue that was lost, and keep them stopped.**
   If you cannot reach one, take from it the way into the backend. See [two
   servers alive](#two-servers-alive).
2. **Move the file of `audit.send_to`** to another name, and keep it. The new
   lines have places that the old ones had.
3. **Restore**, in a database where the schema is not:

   ```bash
   pg_restore --single-transaction --exit-on-error \
       --host=db.example.com --username=kmipkit_server --dbname=kmipkit \
       kmipkit.dump
   ```

   With `--single-transaction`, one that is cut leaves nothing, and is done
   again. Without it, what is left lacks tables or their keys, and the server
   does not open it: remove the schema and begin again. **Look that it ended
   with 0 before you start the server**, which makes an empty catalogue where
   there is none.
4. **If you did not use `pg_restore`, say that it was restored:**

   ```bash
   kmipkit-server restored server.yaml
   ```

   The server sees by itself what `pg_restore` made, a database that was
   copied, and a PostgreSQL that went back to a point in time. **It cannot see
   a disk, a volume or a virtual machine that was put back**: nothing in the
   database shows it. The command is never wrong after a restore, so use it if
   in doubt.
5. **Let nobody but you in**: leave your own client alone in `clients`, for
   step 8.
6. **Start the server.** It needs a
   [`status_socket`](configuration.md#status_socket-whether-it-can-serve), and
   says `THE CATALOGUE WAS RESTORED`. Whatever it is asked it answers *General
   Failure*, and `kmipkit-server status` says that it cannot serve.
7. **Compare, and say yes:**

   ```bash
   kmipkit-server compare /run/kmipkit-server/status.sock
   kmipkit-server restored accept /run/kmipkit-server/status.sock
   ```

   [What each line means after a restore](#what-the-comparison-says-now) is
   below. The second command is refused if no comparison got to its end since
   the server started. It writes what the copy had half done, and ends the
   [tickets](configuration.md#tickets) of *Login* the copy had: whoever used one logs in again.
8. **Do again what was done since the copy and matters**: above all the
   *Revoke* and the *Destroy*. The old file of the audit trail has them:
   `kmipkit-server audit verify` with that file stops at the first line that
   the catalogue does not have, and those from there on are what was done
   since.
9. **Let the others in**: write the clients again, and [have the file
   read](configuration.md#reading-the-file-again).

## A server that was running

A PostgreSQL that goes back under a server that runs, or a schema that is put in
the place of the one it uses, is seen by the server in
`journal.interval_seconds` (5 unless told), whether its backend answers or not.
**Until then it answers from the old catalogue**: an object that was destroyed
since is there again, one that was revoked is Active, and a change is written on
them. If the backend answers, their keys can be used too, those it still has. So
stop the server first, as step 1 says.

## What the comparison says now

| Since the copy | The comparison | What the server does |
|---|---|---|
| A key was created, registered, or made by a *Re-key* | `unknown`, and its label is the identifier the clients know, unless it was imported | Nothing: no object has it, and it is never destroyed. The clients are told *Object Not Found* until [it is adopted](#the-keys-made-since-the-copy) |
| A key was destroyed | `gone` | A minute after the yes the object gets *Key Value Present*, false ([`compare.md`](compare.md)) |
| A key was activated, revoked or deactivated | `different`, **if the backend keeps states** | Nothing. A key is used if both allow it, so the stricter of the two holds |
| The same, in a backend with no states: a PKCS#11 token, the software plugin | **Nothing shows it** | **It lets the key be used as yesterday.** *Revoke* it again |
| A key was replaced twice | Two `unknown` | The key of the copy has its name again: who looks for the name finds the old key |
| Attributes and names changed | Nothing, but those the backend keeps | They are those of the copy |
| A [user made by KMIP](configuration.md#users-made-by-kmip) was destroyed | **Nothing shows it** | **It lets the user in again**, with the password it had. *Destroy* it again before you let the others in |
| A [tenant](tenants.md) was added | **Nothing**: the server does not start with a file that names it. Add it again before step 9; its keys are `unknown` | Nothing |
| A tenant was removed | `gone`, of each key that was destroyed with it | **It is there again**, with its users. Remove it again before you let the others in |
| With the software plugin, a key was destroyed | **Nothing**: the key was in the catalogue, and came back with it | *Destroy* it again |

An identifier the server gave since is not given again: they are random.

## The keys made since the copy

After the yes, [`kmipkit-server key adopt`](adopt.md) makes an object of each key
that is `unknown`, with the identifier its clients know. Before it, it is refused.
Choose the keys with `--key`: those that a client destroyed in the catalogue alone, or
replaced, are `unknown` too. It does not bring back what only the catalogue had, such
as whose the key was: the old file of the audit trail says which client made it. A key
that was imported has a label of the server's own, and gets that as its identifier.

## What was half done

A copy of a server that is running may have operations open in its
[journal](journal.md). They ended long ago, and the copy does not know how. To
finish them as after a power cut would destroy a key that a client was told it
has, or one whose *Destroy* was refused. So **the server never settles them**.
When you say yes they are closed as failed, the backend is not called, and each
is written in the answer of the command and in the audit trail:

| Half done in the copy | What to look at |
|---|---|
| `Create`, `Import` | If the backend made the key it is `unknown` in the comparison |
| `Replace`: an *Import* that put an object in the place of another | The object is the new one, and it is whole. The old key, by the label the line says, is `unknown` in the comparison if it is there: destroy it with the tools of the backend |
| `Destroy` | The object is there. If its key is too, *Destroy* it again if it was to be destroyed |
| `State`, `Attributes` | If the two do not say the same it is `different`. A compromise stops the key here in any case |

## The audit trail

The chain of a restored catalogue fits: it ends where the copy did, and goes on
with a line whose operation is `Restore`, and one for each thing that was half
done.

`kmipkit-server audit verify` with the files from before **says that it is
broken**, and ends with 3: they have lines that the catalogue lost. It names
the line that says that a copy was restored, if there is one. **It cannot tell
whether that is the whole reason**: somebody who took lines out and restored a
copy to hide it leaves the same. The lines of the old files are the proof of
what was done. With `audit.key_file`, the line `Restore` was written by who has
the key; without it, whoever writes in the database can write one.

With the files from after, it fits.

## Two servers alive

Two servers on two copies of a catalogue, with one backend:

- Neither destroys what the other made: a server only undoes what its own
  journal opened, and what the copy brought is never settled.
- **What a client destroys in one is destroyed for both**, and a state changed
  in a backend that has them, too. A key revoked in one goes on in the other.
- The keys of each are `unknown` to the other.

The one that was not restored does not know of the other, and nothing in the
backend says that there are two. So: the old one stopped, or without its way
into the backend, before you say yes. Until then the restored one only asks the
backend, and changes nothing in it.

Several servers on **one** catalogue are [another thing](nodes.md): one yes is for all of
them, and the others know in a few seconds.

## A standby that takes over

A PostgreSQL that is promoted begins a new timeline, as one that went back to a
point in time does, and the server cannot tell the two apart. It holds the
catalogue, also if it was running, and waits for you.

- **If the standby may lack changes**, because its replication is asynchronous,
  that is right: it is a catalogue from some moments before.
- **If it has them all**, because its replication is synchronous, set
  [`catalogue.new_timeline_is_a_restore`](configuration.md#catalogue-postgresql)
  to `false`. Then going back to a point in time is not seen either, and step 4
  is not optional.

`pg_upgrade` makes another PostgreSQL, and the server holds the catalogue after
it too.

## Rehearse it

A copy that was never restored is not one yet. In another database, with the
first server working:

1. Make a copy and restore it: `createdb rehearsal`, and steps 3 and 6 with a
   configuration file whose `catalogue.database`, `listen.address`,
   `status_socket` and `audit.send_to` are others.
2. Compare. With the backend of the first server this changes nothing in it.
   What it says is what was done since the copy.
3. **Do not say yes with the backend of the first server.** Stop it and remove
   the database. To go to the end, use a backend that is a copy too. The
   software plugin has nothing outside the catalogue, so with it you can.

Write down how long it took.

The tests do it on every change, with `pg_dump` and `pg_restore` of PostgreSQL
18: a server that is copied, lost, restored in another database, compared and
accepted (`server/kmipkit-server/tests/server.rs`); each row of the tables
above, with the fake backend (`server/kmipkit-server-core/tests/restored.rs`);
and a restore that is cut (`server/kmipkit-server-postgres/tests/postgres.rs`).
Going back to a point in time was tried by hand, to see what changes in
PostgreSQL; the tests write that change themselves. A copy with a real HSM, and
`pg_upgrade`, were not tried.
