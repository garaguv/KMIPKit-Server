# Tenants: several organisations in one server

For whoever has one server, one backend and one catalogue, and several organisations,
or parts of one, that must not know of each other. Each is a **tenant**: a name that
the operator of the server adds, and that some of the clients have.

**What a tenant has does not exist for another**: its objects, their names and
identifiers, its users and groups, its defaults, what is counted and what a client that
listens is told. An object of another tenant is answered as one that nobody has, word
for word, by every operation. A name or an identifier that another tenant uses is free.

**You do not need this page if you have one organisation.** A server with no tenants has
one, called `default`, and works as it always did.

## Adding one

```bash
kmipkit-server tenant add server.yaml acme
```

The name has from 1 to 64 letters, digits, `.`, `_` and `-`. It is written in the
catalogue, so it is added once, whatever the number of [nodes](nodes.md), and the server
may be running or not. **Nothing else makes a tenant**: a configuration file that names
one that was not added is refused.

Then give it clients, in the configuration file of every node:

```yaml
clients:
  - name: acme-payroll
    tenant: acme
    certificate_sha256: "…"
    operations: [Create, Get, Locate, Activate, Encrypt, Decrypt]
```

and [have the file read again](configuration.md#reading-the-file-again).

- **The certificate says who the client is, and the client says the tenant.** Nothing in a
  request can choose another. A client with no `tenant` is of `default`.
- **The `name` of a client is of one in the whole server**, whatever its tenant: it is what
  the log says and what the limits count by.
- The [users made by KMIP](configuration.md#users-made-by-kmip) are of the tenant of the
  client that made them.
- **A client that is moved to another tenant leaves its objects behind.** Its connections are
  closed, and it finds what the new one has. Moved back, it finds the first ones again.
- Whoever listens after a *Set Endpoint Role* is told the changes of its tenant.

`kmipkit-server tenant list server.yaml` says which there are:

```text
default: in use since Dec 27 18:00:00 2026 GMT: 12 objects, 10 with a key; 3 clients here
acme: in use since Dec 27 18:05:12 2026 GMT: 0 objects, 0 with a key; 1 clients here
```

`here` is the file that was given. A line that ends in `NOT IN THE CATALOGUE` is of a
tenant that the file names and nobody added.

## What they do share

- **The backend, and one plugin.** The keys of all the tenants are in one place, with one
  way in. **Who administers the backend, or its plugin, has the keys of all of them.** What
  they see there is each key with its label, and no tenant: a label is a random identifier
  that the server makes. The catalogue alone says whose each is. So a copy of the backend
  without its catalogue does not say which tenant had what.
  A plugin is told the tenant in each call (`Context::tenant`), for one that wants to keep them
  apart. None of this project does.
- **PostgreSQL**, and who administers it. The rows of all are in the same tables, each with its
  tenant.
- **The limits of the server.** `max_connections`, the calls to the backend at once and the
  speed are for all. There is no quota for a tenant: one whose clients take every connection
  keeps the others out. `limits.max_connections_per_client` is what there is; add it up for the
  clients of each.
- **The [metrics](metrics.md)**, which name nobody.
- **The configuration, and who writes it.** There is no administrator of one tenant.
- **The [web console](console.md)**, which is of whoever operates the server and shows what all of them have. **Only a client
  of `default` may have it**: a file that gives `console` to one of another tenant is refused.

> [!WARNING]
> **A certificate is a credential of one user in the whole server.** *Create Credential* with a
> certificate that a user of another tenant has is refused, in the same words as within one
> tenant: *this certificate is a credential already*. It is the only thing that one tenant can
> find out of another: **who holds a certificate, and may make users, learns whether some user of
> the server has it**, and not whose it is, nor of which tenant.
> It is refused because a certificate says whose a connection is. If two tenants could have it,
> one of them could take the connections of a user of the other, or shut it out.
> If it happens to you with a certificate that is yours, tell the operator of the server: somebody
> gave it as theirs.

## The audit trail

Each line has its tenant, which is part of its hash, also when a request was refused. **There
is one chain for the whole server**, which its operator verifies: `kmipkit-server audit verify`
([`audit.md`](audit.md)). No operation of KMIP reads the audit trail, so a tenant sees
its lines if you give them to it: they are the ones that have its name in `tenant`, in what
`audit.send_to` writes.

What the server does by itself about an object is in the tenant of the object. What it does
about no object, such as reading the configuration again, is in `default`.

## Copies

**A [copy](backup.md) is of the whole server, and so is restoring it.** One tenant alone
cannot be taken out, nor put back: its rows are among those of the others, the chain of the audit
trail is one, and its keys are in a backend that a copy of the catalogue does not have. If a
tenant needs that, give it a server of its own.

## Keys the backend had

[`key adopt`](adopt.md) gives them to the tenant of the client in `--owner`. The
[comparison](compare.md) is of the backend with all the tenants, and says the tenant of each
object it names, but for those of `default`.

## Removing one

First take its clients out of the configuration file, in every node, and have the files read
again. Then ask what it would do, which changes nothing:

```bash
kmipkit-server tenant remove /run/kmipkit-server/status.sock acme --keys destroy
```

```text
done: nothing was changed. acme has 12 objects, 10 of them with a key, which would be DESTROYED. --apply does it, and nothing undoes it
```

> [!WARNING]
> **`--keys destroy --apply` destroys every key of the tenant in the backend, those in use too.**
> What was encrypted with them is lost, and nothing brings them back but a copy of the backend.
>
> **`--keys leave --apply` forgets the objects and leaves the keys in the backend**, with nobody to
> use them: no name, no owner and no tenant. The audit trail has the label of each, and
> [`key adopt`](adopt.md) can give them to another client. **From then on nobody destroys them but
> you**, with the tools of the backend.
>
> **In [a backend that erases later](configuration.md#a-backend-that-erases-later)** a key that was destroyed is still there
> until the date that the audit trail has in its line, and somebody with access to the backend may bring it back until
> then. The command says so, before and after. Without `plugin.may_destroy_later` it refuses `--keys destroy`.
>
> One of the two has to be said: there is no default. With both, certificates, public keys, names,
> users, groups and everything else the catalogue had of the tenant is gone.

It asks the server that runs, on its
[`status_socket`](configuration.md#status_socket-whether-it-can-serve): only its user, and
root, can.

1. **The tenant is closed**, in the catalogue. From that moment no node adds anything to it,
   whatever its file says.
2. Each key is destroyed, one [operation of the journal](journal.md) each, or left.
3. The objects are forgotten, with a line of the audit trail for each.

**It can be cut at any step and asked for again**, and it goes on. It ends with:

| | |
|---|---|
| 0 | All of it is done, or would be |
| 3 | Something is left, with a line that says why: an object whose key the backend refuses to destroy, or that another operation is at; or a creation that was not finished, whose key the backend may have. The [journal](journal.md) finishes it, in some minutes, **if a server is running**. Ask again |
| 4 | It did not begin, or did not get to its end, and the last line says why |

- **`default` cannot be removed.**
- **With the software plugin `--keys leave` is refused.** Its keys are in the catalogue, and go
  with their objects.
- **It is refused if the file of the server that is asked has clients of the tenant.** It does not
  see the files of the other nodes. A client that still gets in by one of them finds what is left,
  and is refused, *Permission Denied*, whatever it would add.
- **The lines of the audit trail stay, and so does the name**: nobody else is ever called so,
  because the lines would be of the two.
- A file that names a tenant that was removed is taken, with an `ERROR` in the log: a node has to
  be able to start again after another removed it.
- **If the backend refused for good to undo a creation**, its key is still there and the journal has given it up. That
  key is of nobody: the log said so then, and the [comparison](compare.md) finds it.
- The copies from before still have all of it.

## How it was tried

With two tenants that use the same identifiers and the same names: every operation, in the
three versions of KMIP, about an object of the other and about one of nobody, comparing the
two answers; a cut at every step of every operation, beside another tenant; two nodes; and
the removal, cut at every step (`server/kmipkit-server-core/tests/tenants.rs` and `cuts.rs`,
with the fake backend, and `server/kmipkit-server/tests/server.rs`, with the software plugin).
**What was not tried**: hundreds of tenants, one with many objects beside others, and removing one
from a real HSM or from another KMIP server. That the time of an answer says nothing of another
tenant was looked at in how the catalogue is read, which never touches a row of another, and not with a
clock.

The reasons are in [decision 0089](decisions/0089-tenants.md).
