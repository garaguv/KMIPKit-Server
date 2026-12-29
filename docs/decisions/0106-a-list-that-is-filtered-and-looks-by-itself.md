# 0106. A list that is filtered, and that looks by itself

**Status:** Accepted · 2026-12-29

## Context

The console lists the objects of the server. It could be filtered by the whole name of an object and by one value of each thing,
which is what a *Locate* has. Whoever wrote a part of a name was told that there was none. And the list was that of the moment in which it
was asked for: each question left a line in the audit trail for ever and prolonged the session ([decision 0101](0101-the-api-of-the-console.md),
[decision 0102](0102-how-the-console-is-built.md), point 7), so the page never asked by itself.

## Decision

### The filters

1. **One parameter more, `filter`: a JSON array of `{field, op, values}`.** An object is in the list if it is every one of them (AND), and
   is one of the `values` of each (OR). There are no parentheses and no OR between two fields. The parameters there were stay.
2. **The page reads the language of its search bar, and the server never does.** The server is given fields and operators from a closed
   list, so there is no parser of a language at the door, and another list can have the same bar.
3. **What a filter denies is found where there is nothing to look at.** `algorithm` `is_not` `AES` finds a password too, which has no algorithm.
4. **Every value is a parameter of SQL.** The text of a statement is made of constants of the program and of the numbers of its parameters. A part of a text is
   looked for with `strpos` and not with `LIKE`, so `%`, `_` and `\` are those three letters and there is nothing to escape.
   Capitals are compared with `pg_c_utf8`, which every PostgreSQL 18 has, and not as the database was made.
5. **It is bounded**: 16 filters, 32 values in all, 256 characters each.
   The time of each statement is that of `catalogue.statement_timeout_seconds`, as always.
6. **The names of an object are in its row too, in small letters** (schema change 16, `names_lower`), and a part of one is looked for there: all of them are read, with
   no index. An index for it (`pg_trgm`) is an extension that not every server has, and a catalogue that could not be opened for a search of the console would
   be a bad exchange. In the table of the attributes the names are one row in twenty, and to read them took more than a second with 100,000 objects.
   Of the names of an object the first 65,536 characters are kept: beyond that a part is not found, and the whole name is.
7. **The list is not read in a serializable transaction.** PostgreSQL would remember all that it read, and a request of KMIP that writes
   there meanwhile could be made to begin again. With a list that is read every few seconds that would be all day. So a list may have an object as it was a
   moment after another, which is what a list that goes on by itself is.

### The list that looks by itself

8. **To read a table leaves no line in the audit trail**: `listObjects`, `listNodes`, `listClients`, `listKmipUsers`, `listTickets`,
   `listDeniedCertificates`, `listJournal` and `listAuditLines`. A line for ever each time that somebody looks at a list says little, and there would be one every few
   seconds.
   - **What stays in the trail**: the page of one thing (`getObject`, `getClient`), the configuration, the audit chain and its check, who
     signs in and out, all that changes something, every operation of KMIP, and what is refused (403).
   - **The cost: who read a list is not known afterwards.** Somebody with the console can learn which keys there are, whose, their names and
     their states, and the trail has only that they signed in. The metrics count the calls, and not whose they were.
   - A call for a list that a client may not ask for leaves its line, so a list that needs more than `look` one day is held to it too.
9. **What the page asks by itself says so, with `refresh=true`, and does not prolong the session.** It is only that: the answer is the same. A
   page that is left open signs out as before. A call takes it by having it in its query, and `listObjects` alone has it today.
10. **A list with PostgreSQL down is still 503**, because it is read from there. The clients and the denied certificates are of the file, and are answered.
11. **A list is asked for again whole, in one question**, with as many as are seen for its `limit`, and not page by page. Beyond the 200 of the largest page it
    does not go on by itself, and says so. For this a cursor is good for any `limit`: it is of a place in a list.

### What an object is

12. **`listObjects` says of each object what makes its type exact**: the kind of a certificate, the kind of a secret datum, and the curve of a key. They
    are names of the standard and nothing secret.
13. **The page says a state with the word of the standard** (KMIP 3.0, table 604: *Pre-Active*), the same in every language, and explains it
    in the language of the page.

## How long it takes

A server of a lab, not built to be fast, with 100,009 objects and 1.9 million rows of attributes, on a machine that was busy with other work, 2026-12-29. The
whole answer of `listObjects`, with its count: the first time, and then the middle one of three.

| Asked | Found | First | Then |
|---|---|---|---|
| Nothing, a page of 50 | More than 10,000 | 205 ms | 150 ms |
| Nothing, one of 200, as the page brings it up to date | More than 10,000 | 651 ms | 540 ms |
| A part of a name that one has | 1 | 100 ms | 84 ms |
| A part that nobody has | 0 | 107 ms | 89 ms |
| A part that nearly all have | More than 10,000 | 189 ms | 203 ms |
| A state | More than 10,000 | 695 ms | 202 ms |
| A type | 1 | 40 ms | 37 ms |
| Not AES, which nearly all are | 5 | 722 ms | 647 ms |
| That have no name | 0 | 2.6 s | 329 ms |
| Six things at once | 2,184 | 2.8 s | 995 ms |
| 16 filters of parts, 32 values | 0 | 142 ms | 125 ms |

`tests/big.rs` measures the statements again, with no server: `cargo test -p kmipkit-server-postgres --test big -- --ignored --nocapture a_filtered`.

## Consequences

- Points 6 and 7 of [decision 0101](0101-the-api-of-the-console.md) are of all but these lists, and point 7 of decision 0102 has one more call on a timer, which is the first
  that names objects.
- **The schema of the catalogue goes from 15 to 16**, and a program of before does not open it.
- A search for a part of a name reads the row of every object of a tenant. With millions of them it takes seconds, each time the list is brought up to date, and may
  end at the time limit.
