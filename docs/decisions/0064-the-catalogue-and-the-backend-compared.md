# 0064. The catalogue and the backend, compared

**Status:** Accepted · 2026-12-26

## Context

The server decides with its catalogue, and the key is in the backend. If somebody
destroys a key there, or changes it, the server found out only when a client used
it, and told nobody else. Nothing looked for keys of the backend that no object
has. The contract has what is needed: `describe_key`, and `list_keys` for the
backends that can.

Two things pull against a simple answer:

- **What a backend says once may be a fault of that moment**: a token that is
  being changed, a cluster whose node is behind.
- **KMIP says of *Key Value Present***: "The value of Key Value Present SHALL NOT
  be modified by either the client or the server" (2.0, 2.1, section 4.28; 3.0,
  section 4.32). It is made for a key registered without its value, and is then
  false. The design of this server asked for it to "become false".

## Decision

1. **The keys of the catalogue are asked for one by one, with `describe_key`**, and
   then the list of the backend, if it has one, is looked up in the catalogue. So
   the first half works with every plugin. A key is looked up by its reference,
   with an index (schema change 6), and one that is not found by its label.
2. **What is half done is no difference.** The object is read before the backend
   is asked. If something is different it is read again: if it has another
   version, or an open row in the journal, nothing is said. An operation opens
   its row before it calls the backend, so there is no moment in between. A key
   nobody knows is asked for again too: it may have been destroyed since it was
   listed.
3. **One page in memory, no lock, one call at a time.** Reading a page is a short
   transaction that is not serializable, so no request loses to it. The calls go
   through the gate as those of a request. After each the comparison rests as long
   as the call took, or it would take the only place of a backend with one before
   whoever waits for it.
4. ***Key Value Present* is added with the value false, and taken away: it is never
   modified.** An object whose key is there does not have it. That keeps to the
   words of KMIP, and not to all of its table, which has it set "during Register
   operation" alone: the key is lost later, and no other attribute says it. A
   client cannot give, change or delete it, and a *Re-key* does not copy it.
5. **It takes two answers.** The second comes `compare.confirm_after_seconds`
   after the first, 60 unless told. The first may be to a comparison or to a
   request. A backend that is down, or that does not answer, is no answer.
   Between the two the server remembers the key in its memory, 10000 of them at
   most; a comparison that finds more waits.
6. **It comes back with one answer.** To say that a key is there, a backend has
   to describe it. The comparison is what finds it, so it cannot be turned off,
   only made rarer, up to 31 days.
7. **The mark stops nothing.** A request about the key still goes to the
   backend, which is who knows, and the state of the object does not change.
8. **A state or a fact that is different is told and not repaired.** The design
   says that the stricter state wins. It does already: a key is used only if both
   allow it. To write in the catalogue what somebody did behind it would invent
   dates and a reason.
9. **The report is made by the server that runs**, and `kmipkit-server compare`
   asks it on the status socket. A command that opened the plugin itself would
   not work beside a server whose plugin is in another process, which takes one
   connection. It ends with 0, 3 and 4 as `audit verify` does.
10. **The change is one transaction of the catalogue**, with its line of the audit
    trail. It touches one place, so it has no row in the journal.
11. **The status tells three things apart.** `alive` is that it answers. `can
    serve` is the catalogue and the audit trail. The backend has its own line,
    and one that is down makes the server *degraded*: it answers what the
    catalogue knows. The command ends with 3 then. It said `cannot serve`, and
    ended with 1 ([decision 0062](0062-the-identity-of-the-clients.md), point 17).
    A backend that is back and not used yet, because the journal goes first, says
    so; and so does one that has not been heard for too long.

## Consequences

- A backend that answers "no such key" for longer than a minute, because it was
  opened on the wrong partition, marks its keys. Nothing is lost by it: the first
  comparison after it is mended takes the marks away.
- With several servers on one catalogue each compares. The change is made once.
- The report shows of a key nobody knows its label, its name in the backend and
  its facts. That is what adopting the keys of a backend, which comes later, will
  start from.
- A key changed for another of the same algorithm and length is not seen.
