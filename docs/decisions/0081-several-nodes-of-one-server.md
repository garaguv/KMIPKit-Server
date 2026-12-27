# 0081. Several nodes of one server, first part

**Status:** Accepted · 2026-12-27

## Context

The design wants a server that can run in two or three nodes, with one catalogue
and one backend, so that one can stop and the clients go on. Much was right already,
because the catalogue decides and not the memory of a process: transactions are
serializable, an object has a version, and an operation has its row in the journal.
What was not, was found by going through everything a process keeps in memory or does
on a timer.

The design was written before the audit trail had a chain, and asked for one chain for
each node. **This record replaces that part of it.**

## Decision

1. **The nodes speak through PostgreSQL alone.** No node knows the address of another,
   none is the chief, and there is no new dependency and no new setting. One node goes
   on as it was.
2. **One audit chain for all the nodes, and not one each.** The places are given by
   whoever has the row of `audit_chain`, in a transaction of its own, so no request
   waits for it ([decision 0063](0063-the-chain-of-the-audit-trail.md)). One chain also
   says the order between the lines of two nodes, which several do not. It keeps up:
   [`performance.md`](../performance.md#several-nodes) has the numbers. So a node
   needs no name, and nothing has to refuse two with the same one.
3. **What is sent out is of all the nodes together.** Each line is sent by one of them.
   `audit verify` took the files from the oldest to the newest, and two nodes write at
   once: it takes them now in any order, notes which places it saw, and looks for a hole
   when it has read all. A node also goes on checking that the last line *it* sent is
   there and is the same, though another sent more since.
4. **A row of the journal that is due is taken before it is settled**
   (`journal_take`). Two tasks could settle one row at once. No key was lost by it, but the
   backend was told twice, the audit trail had two lines, and a row could say "failed" of
   a key that was destroyed.
   - It is taken for a time, twice `plugin.timeout_seconds`, which is more than the calls
     of one settlement may take. A lock of the session would be free sooner when a
     process dies, and not for a long time when a machine vanishes.
   - The time is in the column that says when the row is due (`due_at`), so there is
     no change of the schema. It is no attempt: what is counted does not change.
   - A task writes in a row only while `due_at` is what it left there. One that was so
     slow that its time passed writes nothing, whatever the backend told it. There is one
     exception: when the key was destroyed and the other *ended* the row, the object is
     still said to be destroyed, because it is.
5. **The changes that lose to each other take turns among the nodes too.** Two servers
   on an empty catalogue refused a few creations of 320. The change that has the turn of
   its process begins with a lock on the table `meta`. It is a lock on a table because
   `LOCK` is the one way to wait before a serializable transaction sees the catalogue:
   what waits on an advisory lock has seen it already, and loses again. Nobody waits for
   more than 5 seconds.
6. **What only adds waits, and does not lose.** Every node adds to the one row of a counter
   ([decision 0078](0078-the-rest-of-the-baseline-server.md)). In a serializable transaction the
   one that waited for the row is told that it lost, and begins again: with 24 clients at one
   key, two nodes did about half of what one did, three less, in the few runs there were, and some uses were refused after 16
   tries. The lines of the audit trail and the uses that go with them are now in a transaction
   that is not serializable (`begin_adding`), as that of the chain is. Nothing is decided in
   it, and a sum is the same in any order. The rows are written in one order, so two nodes never
   wait each for the other. With two and three nodes it is now as fast as with one.
7. **The schema is not changed under nodes that run.** This is what
   [decision 0011](0011-how-the-schema-changes.md) left open.
   - Each connection of a node holds a shared advisory lock, and checks the schema *after*
     it has it. So a node that lost PostgreSQL while a newer one changed the schema does
     not come back to write in tables it does not know.
   - A version with a change to make waits 5 seconds for those locks to go. If they do
     not, it does not start, changes nothing, and says how many nodes there are.
   - **A version with no change of the schema is put in one node at a time. One that has
     a change needs all of them stopped.** The other way, changes that two versions can
     both use, asks for two releases for each change and for tests between versions, for
     a stop of seconds. It can come later without undoing this.
   - From here on, **what a version writes in the catalogue that the version before cannot
     read comes with a change of the schema**, even if no table changes. It is what keeps
     the two apart.
8. **A machine that vanishes is missed in 40 seconds.** PostgreSQL waits two hours to ask a
   connection that says nothing whether it is there, and meanwhile keeps what it had locked.
   The server asks for 20 seconds, and 4 questions 5 seconds apart, on both ends.
9. **A clock that is wrong is said, and stops nothing.** The dates of a key come by the
   clock of the node, so each compares its own with that of PostgreSQL. More than
   5 seconds apart is a `WARN`. To refuse would stop a server for a clock that may be that
   of PostgreSQL.

### What stays of each node

- **The wrong passwords.** With N nodes, N times the guesses. To share them is a write in
  the catalogue for each wrong password, by somebody who proved nothing but a certificate.
  The waits double up to 15 minutes, so N times is still very few.
- **The limits, and the calls to the backend at once.** What they protect is the memory of a
  process. The operator divides what the backend stands.
- **The comparison with the backend.** Each node does it, and what it finds is noted once.
- **Reading the configuration again.** The file is of the machine.

### Not in this piece

- **Data in several requests**, whose bytes and place in the backend are in the memory of
  one node, the tickets of *Login* and those of TLS sessions.
- **What a client that listens is told of the changes of another node.** It needs
  `LISTEN` and a connection that stays, and a way to tell a change without the object as
  it was, which is what is compared today. Until then it hears of its node, and the
  pages warn of it.
- **The PROXY protocol**, for a balancer that hides the address of the client.
- **A guide of balancers.**

## Consequences

- [`nodes.md`](../nodes.md) is what an operator reads.
- A pooler of PostgreSQL that shares a connection among clients for each transaction gives
  away the locks of point 7. The server does not find it out: the page says not to use one.
- A server alone that is updated and still has its old process running is refused too. That
  is on purpose.
- Each new connection to PostgreSQL costs two more questions. They are kept open
  (`catalogue.idle_connections`).
- A row whose task falls waits for up to a minute, with the default, before another takes it.
