# 0078. The rest of the Baseline Server of KMIP 3.0

**Status:** Accepted · 2026-12-27

## Context

The profile *Baseline Server* of KMIP 3.0 (KMIP Profiles 3.0, section 5.1.2) asks for seven
operations the server did not have (*Deactivate*, *Get Constraints*, *Get Usage Allocation*,
*Login*, *Logout*, *Ping* and *Set Defaults*), for *Query Defaults Information*, the credential
*Ticket* and ten attributes: the five counters, *Deactivation Reason*, and *Rotate Automatic*,
*Interval*, *Name* and *Offset*. The specification leaves open who may ask for
them, for how long what they say is good, and what they mean with a key that is in another server.

## Decision

### Deactivate and Get Usage Allocation

1. ***Deactivate* is the *Revoke* that deactivates in KMIP 2.x**, by its own name: the same change
   of state, the same row of the journal and the same call to a plugin that keeps the state. What
   a deactivated key may still do is of [decision 0028](0028-a-key-that-is-not-active.md).
2. ***Get Usage Allocation* takes the units when it answers.** They are gone from the *Usage
   Limits Count* in the transaction that has the line of the audit trail, whether the client uses
   them or not: two clients at once never get more than the total. If the answer is lost, the units
   are too: to give them again would be to give them twice. In a batch that is undone they go back,
   because then the client was told so.

### Tickets

3. **A ticket is as good as the password it was given for, and no better.** It is bound to the
   certificate that asked for it, and every request that comes with it looks at the user again: the
   ticket stops at once when the user is destroyed or taken out of the file, when its password is another, when its
   group goes, and with the certificate it came on. What the user may do is read each time, not
   kept with the ticket.
4. **It is a secret.** 32 random bytes; the server keeps their SHA-256, and compares it in
   constant time. It is not in the log, the audit trail nor the catalogue. A ticket that is not
   good counts for the wait as a wrong password does.
5. **It lasts an hour at most, whatever the client asks** (`limits.ticket_longest_seconds`), and a
   user has 16 at most (`limits.tickets_per_user`). The *Request Count* of a *Login* is
   obeyed: of two requests at once, one takes the last use.
6. ***Logout* ends the ticket it came with** and no other.
   *Set Endpoint Role* is refused to a ticket: the connection it opens would go on when the
   ticket is over.
7. **Tickets are in the memory of one server.** They end with it, and another server on the same
   catalogue does not know them. To share them is for when several nodes are one server.

### Set Defaults

8. **It changes the keys of every client, so it is off** unless `objects.set_defaults` is true in
   the file, and then it is a permission by itself, `SetDefaults`. The file wins: with the
   setting off, what an operation left is not used, and the log says at the start that it is there.
9. **A server that starts with defaults set by an operation says it in the log**, with who set
   them and when, which it reads from the audit trail.
10. **They are for what a client leaves out**, of the keys the server makes. A length, a curve and
    parameters are only given with their algorithm. What a request says is never changed.
11. **They are one row of the catalogue**, of an owner that no client can be, `(server)`. They are
    read each time, so that every server on the catalogue has the same.
12. Defaults for an *Object Group* are *Feature Not Supported*. What the server could not give is
    refused when it is set, not later to everybody.
13. ***Get Constraints* answers that there are none.** *Set Constraints* is not in the profile and is
    not performed. The limits of the server are those of its file.

### The counters

14. **A use is counted in the transaction of its line of the audit trail.** So a cut leaves both or
    neither, and a counter never goes back. The specification counts what was "successful": what
    failed is not counted. A use in a batch whose rest is undone stays counted, as its line
    stays, because it was done.
15. Data in several requests is one operation, counted with its last piece.
16. They are a table, not attributes in the rows of the object: a use is no change of an object,
    and *Last Change Date* does not move.
17. An old catalogue gets them from its audit trail, once. A key that is imported brings the
    numbers the client says.

**What it costs.** One key, the fake plugin, which takes no time, the catalogue on the same
machine, in turns with the server from before, on a machine that did other work at the same time:

| Encrypts a second | Before | With the counters | |
|---|---|---|---|
| 16 clients at once, mean of 9 runs of 4 s | 619 | 578 | -7 % |
| 1 client, mean of 9 runs of 4 s | 132 | 144 | The noise is larger than the difference |

The first way of writing it lost 15 % (681 to 580, 12 runs). What was lost was not in waiting
for the row: one thread writes the lines of all that end together
([`trail.rs`](../../server/kmipkit-server-core/src/core/trail.rs)), and their count with them. It was
two more questions to PostgreSQL. The count is now one, and the line of the audit trail, which was
two, is one too. So the count of a key is not spread over several rows. That would be for several
servers that use one key at once, who do wait for each other's row.
`how_many_times_a_second_one_key_encrypts`, in `tests/crypt.rs`, repeats the measure.

### The Rotate attributes

18. *Rotate Automatic*, *Interval*, *Name* and *Offset* are kept and copied by a *Re-key*. **What would
    ask the server to replace a key by itself is refused**, *Feature Not Supported*: *Rotate
    Automatic* true with a *Rotate Interval*. To accept it and do nothing would leave a key in use
    that its owner believes replaced.

### Why no profile of KMIP 3.0 is announced

19. *Query* says no profile of KMIP 3.0. **One mandatory case of Baseline does not pass, BL-M-20-30, and it
    is on purpose**: after an *Obliterate* it expects *Item Not Found*, and the specification says
    *Object Not Found* (sections 6.1.41 and 6.1.26.1,
    [decision 0020](0020-an-object-in-two-parts-and-obliterate.md)). The server performs every
    operation, and has every object, attribute and query function, that the profile asks for. It will
    say the profile when the draft no longer contradicts itself.

The cases that are not mandatory, of KMIP 2.1 and 3.0, played by hand with `objects.set_defaults` on:
TC-MD-1, 2 and 21 pass, and TC-REKEY-1 to 8. TC-LOGIN-1 to 3 pass without the list of operations that
one of their steps expects, which is that of the server they were written with. TC-PING-1 and
TC-REKEY-9 to 12 want a *Server Correlation Value* where the mandatory cases have none
([decision 0017](0017-the-journal-and-the-gate.md)). TC-MD-3 to 6 set defaults for an *Object
Group*, and TC-MD-22 to 24 are of *Set Constraints*.

## What is not done

- The change to *Deactivated* of KMIP 3.0 when the *Usage Limits* of a key end: such a key
  protects nothing more, and its *State* says *Active*.
- No automatic rotation.
- No *Locate* by a counter.
- Tickets are not shared by several servers.
