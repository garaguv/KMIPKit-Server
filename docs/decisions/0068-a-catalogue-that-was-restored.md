# 0068. A catalogue that was restored

**Status:** Accepted · 2026-12-26

## Context

The design asks for the copy and the restore of the catalogue, comparing with
the backend when it is restored, and names two commands, `backup` and
`restore`.

The catalogue is a schema of PostgreSQL, and who runs a PostgreSQL has a way to
copy it already. What no tool of PostgreSQL knows is that the keys are
elsewhere. A catalogue of yesterday meets a backend of today, and the first
thing a server does when it starts is to settle the open rows of its journal
([decision 0017](0017-the-journal-and-the-gate.md)). A copy of a server that is
working has some. The creation that was open then ended a moment later, a
client has used that key since, and the journal of the copy would look for it
by its label and destroy it.

## Decision

1. **PostgreSQL's tools make and restore the copies.** There is no `backup` and
   no format of ours. A program that copies tables would have to follow every
   change of the schema, and would do worse what `pg_dump` does.
   [`backup.md`](../backup.md) has the procedure, and the tests run it.
2. **A catalogue knows its place** (a schema change): the identifier of the
   PostgreSQL, the numbers of the database and of the table of the objects, and
   the timeline. A copy brings the place of the original. If it is not the one
   it is in, it was restored. `pg_restore` makes another table, a copied
   database is another, and going back to a point in time begins a timeline.
3. **What shows nothing, somebody says**: `kmipkit-server restored <file>`. A
   disk or a virtual machine that is put back changes none of the four, which
   was tried. Only something outside the database could show it, and the server
   keeps nothing outside.
4. **A restored catalogue is held.** Every operation is refused, those that
   only read too: a key that was revoked since is Active in the copy. The
   journal settles nothing and the comparison notes nothing. *Query* and what
   else the door answers itself go on. It is looked at when the server starts
   and in each pass of the journal, before any row: a PostgreSQL can go back
   under a server that runs.
5. **Somebody says yes, after a comparison.** `kmipkit-server restored accept`
   asks the server that runs, on the status socket, and it refuses unless a
   comparison ([decision 0064](0064-the-catalogue-and-the-backend-compared.md))
   got to its end since it knows that the catalogue was restored. It does not
   ask that they agree: after a restore they do not. While the catalogue is
   held the comparison does not leave out the objects with an open row, which
   are the ones to look at.
6. **The yes closes the open rows as failed and calls the backend for none.**
   Not even a compromise the backend was not told of: the key is stopped here
   already, and the comparison goes on saying that the two differ. The rows, a
   line of the audit trail for each, the line `Restore` and the new place are
   one transaction.
7. **`audit verify` goes on saying that it is broken** when the files have
   lines the catalogue lost, and adds that a line says that a copy was
   restored. It cannot say that this is the reason, and does not.
8. **A new timeline counts as a restore, and is a setting**,
   `catalogue.new_timeline_is_a_restore`. A standby that takes over begins one
   too. With asynchronous replication it is a catalogue from before; with
   synchronous replication it is not, and the operator is who knows.
9. **A schema that was restored in part does not open.** `pg_restore` makes the
   foreign keys last: without them it did not get to its end.

## Consequences

- After a restore the server is stopped until a person comes. That is the
  intention.
- With a backend that does not answer nobody can say yes, because nothing can
  be compared.
- A key left by an operation that was half done in the copy stays in the
  backend, and is told. A key too many can be destroyed; one that was destroyed
  cannot be made again.
- With a backend that has no states, a key that was revoked since the copy is
  Active again and nothing shows it. The audit trail that was sent out does.
- Two servers alive on two copies are not found out. The backend would have to
  say who uses it, and the contract has nothing for that.
- A catalogue from before this change is taken to be in its place when it is
  opened. A copy from then has to be marked with the command.
- The role of the server has to be able to call `pg_control_system()`, which
  PostgreSQL allows to every role unless it is taken away.
