# 0089. Tenants

**Status:** Accepted · 2026-12-27

## Context

The design has several tenants in one server for the organisation that runs one for others
(its piece 43). The store took the tenant in each call from the start
([decision 0005](0005-always-postgresql-behind-store.md)), and the contract has it in
`Context`. The core had one, as a constant.

KMIP does not have the word. Its *Object Group* and *Group Link* are attributes that a client
writes, and keep nobody out.

## Decision

### What a tenant is

1. **A row of the table `tenants`**, that `kmipkit-server tenant add` writes. `default` is
   always there. A file that names one that nobody added is refused, by `validate`, at the start and
   at `SIGHUP`: a mistake in a letter would be a new tenant, whose client finds none of its keys.
2. **A client is of one tenant, by its block in the configuration file** (`clients[].tenant`), and it is
   the client by its certificate ([decision 0062](0062-the-identity-of-the-clients.md)). Nothing of a request
   says a tenant.
3. **The name of a client stays unique in the server.** The limits, the waits for wrong passwords, the data
   in several requests and the log go by it, and so they are of a tenant with nothing more.

### What keeps them apart

4. **What another tenant has is not found**, instead of being found and refused. Each statement of a request
   has the tenant as its first parameter, which a test holds, and every index a request walks begins by it.
   So the answer is that of what does not exist, and so is the work.
5. **An identifier is unique in its tenant**, and no longer in the catalogue. The client of an *Import*
   chooses it: with one for all, it would be told that another has it. For the same reason an object has one
   operation open *in its tenant*, in the journal and in the memory of the process: an operation of another
   on the same identifier would make it wait. (Schema change 15.)
6. **One exception: a certificate is a credential of one user in the server**
   ([decision 0070](0070-users-made-by-kmip.md), point 14). It says whose a connection is. *Create Credential*
   refuses one that another tenant has, in the words it had, and whoever holds that certificate learns
   that some user has it. The other ways are worse: if the first who registers it kept it and the second was
   told nothing, a tenant could register the certificate of somebody else's user before them, and have their
   connections; if it was nobody's, it could shut them out.
7. ***Set Defaults* is of the tenant of who asks for it.** It was for every client of the server
   ([decision 0078](0078-the-rest-of-the-baseline-server.md)).
8. **Who listens is told the changes of its tenant**, and those of another do not fill its queue. A node reads
   the changes of all at once, as before.
9. **A search by a text** used an index of all the tenants: how long it took told how many had that text. The
   index begins by the tenant now.

### The backend

10. **The label of a key does not say its tenant.** It is what it was: a random identifier of the server's own. It
    is unique in the backend whatever the tenant, also of an object that was imported, whose identifier the client
    chose. The catalogue is what says whose it is.
    - A tenant in the label would be read by whoever sees the token, and would take room in backends that
      give a label few bytes.
    - It would be a second place that says whose a key is, and the two could disagree.
    - What it would give is to know whose the keys are with no catalogue. Without it they have no owner, name or
      state either: the copy of the catalogue is what brings that back.
11. **`Context::tenant` has the tenant of the key**, in each call about one, also in those of the journal, of the
    comparison and of a removal. A call about no key, or about one of nobody, has `default`. The contract does not
    change. A plugin that keeps the tenants apart has to list the keys of all when it is asked for its keys.
12. **The comparison is of the backend with all the tenants**: a key of any is known. A key that is adopted goes to the
    tenant of its owner.

### The audit trail, and copies

13. **One chain for the server, and not one for each tenant.** Who has to verify it is its operator, who answers for
    all of it. With one for each:
    - somebody who takes out all of a tenant, its lines and the end of its chain, would leave no hole;
    - nothing would say the order between the lines of two;
    - a tenant would not verify its own any better: it has the hashes that the operator gives it. With a key
      ([decision 0063](0063-the-chain-of-the-audit-trail.md)) it could not at all.

    Each line had its tenant inside its hash already.
14. **A copy is of the whole server.** To take out one tenant would be to take out its rows, its keys from the
    backend and its part of a chain that is one. A tenant that needs that needs a server of its own.

### Removing one

15. **What becomes of the keys is said each time, and there is no default**: they are destroyed, or left in the
    backend for nobody. Without `--apply` it says what it would do, as `key adopt` does.
16. **It is closed first, in the catalogue, and the statements that add an object or begin a creation ask it.** So no
    node adds anything to it after, whatever it had in its memory or in its file: of a creation and of the end of its
    tenant at once, one loses.
17. **Each key is an operation of the journal**, the same as a *Destroy*, and is finished in the same way if it is cut.
    A key that is *Active* is destroyed too: in a backend with states of its own it is revoked first, as when a creation
    is undone. **In a backend that erases later** ([decision 0087](0087-a-backend-that-erases-later.md)) it is done if
    *Destroy* is offered, and what the command says, before and after, is that the keys are still there until the date
    that the audit trail has for each.
    **A creation that is not finished is counted as left**: it has no object, and the backend may have its key. It is
    counted in the transaction that writes the last line, so that one that began before the tenant was closed is seen
    or is never saved. One that the journal gave up is not counted: its key, if there is one, is of nobody, and the
    comparison finds it.
18. **A name is never used again.** The audit trail has lines of it, and a second tenant called so would have them.
19. **It is not a request of KMIP.** No client removes, adds or lists tenants. Whoever has the configuration file adds and
    lists; whoever may write in the status socket removes, because it takes the backend.
20. **A file that names a tenant that was removed is taken**, and the log has an error. If it were refused, a node could not
    start again after a removal that was asked to another.

### The web console

21. **Only a client of `default` may have `console`**: a file that gives it to another is refused. The console is of whoever operates
    the whole server ([decision 0100](0100-the-console-and-who-may-use-it.md)), and shows what every client has
    ([decision 0101](0101-the-api-of-the-console.md)). A console of one tenant would have to leave out of each call what is of
    the others, and of most of them, the configuration, the plugin and the chain, nothing would be left. The lines of
    its sessions are of `default`.

## What is not here

- **A quota for each tenant**, of objects or connections. There is none for the server to divide either.
- **A certificate of the KMIP bridge for each tenant**, so that the other server tells them apart. The plugin has
  what it needs for it.
- **An administrator of one tenant**, roles, a tenant inside another, and moving an object or a name from one to
  another.
- **Tenants in the lab**, which makes its own clients.
- **A console for one tenant** (point 21).
- **Metrics by tenant**: they name nobody ([decision 0072](0072-the-metrics.md)).

## Consequences

- [`tenants.md`](../tenants.md) is what an operator reads.
- The schema goes from 14 to 15. It makes two indexes and a primary key again: on a catalogue with many objects the first
  start takes longer.
- A creation asks one row more of PostgreSQL, in a statement it already made.
- **A serializable transaction of somebody else that writes, and stays open while the server makes many of its own**,
  can make the creations of a tenant added meanwhile fail, *General Failure*, until it ends: PostgreSQL joins what it
  remembers of old transactions, and sees conflicts that are not. Nothing is kept of a creation that fails so. It was
  seen with the tests, beside others in the same PostgreSQL. The transactions of the server are short.
- **Two nodes whose files disagree on the tenant of a client** each go by their own. Nothing crosses: at each moment the
  client is of one, and finds what that one has. The page says to change them together.
- Who administers the server, PostgreSQL or the backend is of all the tenants. This separates clients.
