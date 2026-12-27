# 0083. The tickets of Login in the catalogue

**Status:** Accepted · 2026-12-27

## Context

[Decision 0078](0078-the-rest-of-the-baseline-server.md) left the tickets of *Login* in the
memory of one process, until several nodes are one server. Since
[decision 0081](0081-several-nodes-of-one-server.md) they are.

In another node the client was answered *Invalid Ticket*, and "log in again" is not enough. A
client with a pool of connections has them spread over the nodes, and has one ticket: some of its
connections refuse it, it logs in, and then the others do. Such a client is who a ticket is for.
What it was told of the *Lease Time* was not true either when the server was updated.

## Decision

1. **The tickets are a table of the catalogue**, `tickets`. Every node takes every ticket,
   a *Logout* ends it in all of them, and it outlives the process that gave it. This replaces
   point 7 of decision 0078, and the end of its point 4.
2. **What is kept is no secret.** The SHA-256 of the ticket, which is 32 random bytes, and never
   its value. To know that the password of its user is the same still, the SHA-256 of
   *what the server keeps to check it*, and never of the password: that has a salt of 16 bytes,
   which is not in the table. So who reads the table has nothing to try passwords against. A ticket
   is found by its SHA-256, so how long that takes tells nothing of the value.
3. **To a client nothing else changes**: how many one user has at once, how long one lasts, that one
   that is over is told apart from one that was never given, and for how long.
4. **A *Request Count* goes down in the statement that looks at it.** Of two nodes at the last
   use, one has it. That transaction is not serializable, as that of the counters of a key
   (decision 0081, point 6): it waits for the other and does not begin again.
5. **A ticket with no *Request Count* writes nothing.** Each request with a ticket is one
   more read, by the primary key. A *Login* and a *Logout* are one write each. Who uses no ticket pays
   nothing. Measured with *Get*, on a busy machine, so take it as a rough idea: a tenth fewer requests a
   second with a ticket, and with a *Request Count* a quarter fewer with 24 clients and a third with one.
6. **The time is that of PostgreSQL**, one for all the nodes. A *Lease Time* that is a date
   is turned into how long is left by the clock of the node.
7. **With no catalogue a ticket is refused**, *General Failure*, and it does not count as
   a guess.
8. **The yes to a catalogue that was restored ends every ticket**, and before it none is
   taken. A copy has the ones that somebody logged out of since.

### What stays of each node

- The wait of whoever guesses tickets, as that of the passwords.

### Data in several requests, and the TLS sessions, are not shared

**For the client to begin again is enough there**, and it is what is right:

- What is half way of a cipher, a signature or a hash is in the memory of OpenSSL or in a session of
  a token. The contract says that a plugin knows it at most until its backend is closed
  ([`contract.md`](../contract.md)), and a token cannot give it to another process. The
  clear data that waits for its tag to be verified would have to be written in the catalogue.
  A connection stays in one node, so only who changes connection half way notices.
- A TLS session that another node does not know is a whole handshake, and nothing fails.
  To share them is a secret key in all the nodes, that has to be changed from time to time.

## Consequences

- **A standby of PostgreSQL that takes over and lacks the last changes may bring back a ticket
  whose *Logout* it did not receive**, until its time comes. With `new_timeline_is_a_restore`,
  which is the default, the server takes it for a restored one and point 8 ends them all.
- The schema has a change, so all the nodes stop to be updated
  ([`nodes.md`](../nodes.md#updating-the-nodes)).
