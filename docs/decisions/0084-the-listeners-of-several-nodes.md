# 0084. The listeners of several nodes

**Status:** Accepted · 2026-12-27

## Context

A client that sends *Set Endpoint Role* is told what changes in its objects, with *Notify* and
*Put* ([decision 0069](0069-the-baseline-server.md)). The changes were taken where they are saved, in
the memory of the process. So with [several nodes](0081-several-nodes-of-one-server.md) a client heard of the node it
was connected to, and nothing said that something was missing.

## Decision

1. **What changed is a row of the catalogue**, in the table `changes`, written in the transaction that
   makes the change. What was not saved is not told, and no operation can forget to tell: the layer that
   wrote it in memory writes the row.
2. **The row has names, and no value**: the object, which attributes have another value, which have none
   now, and which object it replaces. The values are read when the client is told, as before. A link is
   named by its kind, as in KMIP 3.0, and each version is told the names it has.
3. **Who may see the object is looked at when the client is told**, and not when the row is written: the
   owner is not in the row.
4. **A new object has no row**, unless it replaces another: nobody was told of it before either.
5. **A change is read when no transaction before it goes on.** Each row has the number of its transaction,
   and is read once every one with a smaller number ended (`pg_snapshot_xmin`). To read by the order they
   were written in would skip one that began before and is saved after.
6. **One read for all that listen to a node**, once a second, and at once when that same node changed something. Whoever
   listens and comes first reads, and gives the rest what it found. There is no task for it, and with nobody
   listening nothing is read.
7. **A change is kept for ten minutes at least.** A node notes the number the transactions go by, and ten
   minutes later deletes the rows from before it. Whoever did not read for nine minutes is let go, and so
   is one that waits for a number that did not come yet: the catalogue is a copy of before. The client that
   comes back knows that it has to look.
8. **The yes to a catalogue that was restored empties the table.**

### What was not chosen

- **`LISTEN` and `NOTIFY` of PostgreSQL.** Who was away when something was notified does not get it, so
  the table is needed all the same; and with it, reading once a second is enough.
- **No row when no client may *Set Endpoint Role*.** Each node reads the configuration on its own. When the permission is
  given and one node did not read the file again yet, what is changed through it would not be told to who listens to
  another, and nothing would say so. That is what this decision takes away.

## Consequences

- Who listens hears the change of another node about a second later, and that of its own at once.
- **A transaction that goes on for long delays what is told, whoever's it is**: the numbers are of the whole
  PostgreSQL, and the ones of its other databases count too. Nothing is lost, and the rows wait.
- **Every change of an object costs one more row**, with one node and with nobody listening too: 0.4 to
  0.8 ms with a slow disk, 2 or 3 % of an *Activate* or a *Modify Attribute*
  ([`performance.md`](../performance.md#telling-who-listens)). A *Create*, a *Get* and an *Encrypt* pay
  nothing.
- When the catalogue does not say whether a change was saved, who listens is not let go any more: if it
  was, the row is there.
- The schema has a change, so all the nodes stop to be updated
  ([`nodes.md`](../nodes.md#updating-the-nodes)).
