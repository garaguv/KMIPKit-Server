# The journal

A KMIP operation that makes or destroys a key changes two things: the
backend, which holds the key, and the catalogue, which says the key
exists. They are two systems, and no transaction covers both. The journal
is how the server keeps them together when something is cut in between:
the power, the network, the backend, the database, or the server itself.

The rule is one:

> **An operation that was not answered "success": a creation is undone, a
> destruction is finished.**

So there is never a key in the backend that the catalogue does not know
(an orphan), nor an object in the catalogue whose key is gone (a ghost).
The one exception is written below, under "The three kinds of plugin".

The code is `kmipkit_server_core::core` (the journal) and
`kmipkit_server_core::gate` (the calls to the plugin). The reasons are in
[decision 0017](decisions/0017-the-journal-and-the-gate.md). Today the
journal carries *Create* of a symmetric key, *Create Key Pair*, *Re-key*, *Re-key Key Pair*, *Register* and *Import*
of what has a secret, *Encapsulate* and *Decapsulate*, *Derive Key*, *Create Split Key* and *Join Split Key*, *Destroy* and *Obliterate*, and the changes of state of a key
whose backend has states of its own: *Activate*, *Deactivate* and *Revoke*
([decision 0019](decisions/0019-a-change-of-state-and-the-backend.md)).
A certificate and a public key have nothing in the backend: registering
one, destroying it and removing it are one transaction of the catalogue
each, with its audit line, and nothing can be cut in between.

## The steps

| Step | What | Where |
|---|---|---|
| 1 | **The intention.** The row of the journal and the audit line with no outcome, in one transaction | Catalogue |
| 2 | **The call.** `create_key`, `create_key_pair`, `import_key`, `encapsulate`, `decapsulate`, `derive_key`, `join_key`, `destroy_key`, `set_state` or `set_attributes`, with the deadline of the request | Backend |
| 3 | **The result.** What changes in the catalogue (the new object; or the state *Destroyed* and no reference; or, for an *Obliterate*, no object), the audit line with the outcome, the end of the row and what is told to [who listens](objects.md#a-client-that-listens), in one transaction | Catalogue |

- The identifier of a new object is made by the server before step 1: a
  random UUID. It is the label of the key in the backend, and what the
  task looks for. An *Import* has its identifier from the client, and only its
  label is made so: the row has both.
- Whether the response fits in the *Maximum Response Size* of the request
  is asked before step 1
  ([decision 0013](decisions/0013-what-the-door-answers-when-it-cannot-do-what-it-is-asked.md),
  point 8).
- A row belongs to the request that opened it for twice the time a call
  to the plugin may take. After that it is *due*, and the task of a
  server takes it: of one, if there are [several nodes](nodes.md). It has the row for the
  same time, and until it passes the others leave it alone. Inside one server the task also knows which objects a
  request is working on, and leaves them alone however long it takes.
- The task writes that it takes a row before it tells the backend anything
  again. From then on the request that opened it, if it is still alive in
  another server, does not end it as something that was not done.
- While an object has an open row, another operation on it waits, until
  its own deadline, and then fails, with its line in the audit trail. The
  task can settle the row meanwhile
  (`a_request_that_waits_lets_the_task_settle_what_it_waits_for`).
- **The journal never repeats a creation.** It looks for the key and
  destroys it: "look, then undo". The client asks again, and gets another
  object.

### Which operations have these steps, and how many

This table is made by a test, which runs each operation of the server against
a backend that keeps *State* and *Description*: what has the most steps. A
write is one change of the catalogue, and each commit is one more.

<!-- steps: written by tests/cuts.rs -->
| Operation | Its row | Writes | Calls to the backend |
|---|---|---|---|
| *Create* | `create` | 7 | `create_key` |
| *Create*, born Active | `create` | 9 | `create_key`, `set_state` |
| *Create Key Pair* | `create` | 8 | `create_key_pair` |
| *Create Key Pair*, born Active | `create` | 10 | `create_key_pair`, `set_state` |
| *Re-key* | `create` | 11 | `create_key` |
| *Re-key*, of a key in use | `create` | 13 | `create_key`, `set_state` |
| *Re-key Key Pair*, of a pair in use | `create` | 17 | `create_key_pair`, `set_state` |
| *Register*, a key | `import` | 8 | `import_key` |
| *Register*, a key, born Active | `import` | 10 | `import_key`, `set_state` |
| *Register*, a wrapped key | `import` | 10 | `unwrap_key` |
| *Register*, a wrapped key, born Active | `import` | 12 | `unwrap_key`, `set_state` |
| *Import*, a wrapped key | `import` | 11 | `unwrap_key` |
| *Import*, a key | `import` | 9 | `import_key` |
| *Import*, a key that replaces another | `import`, `replace` | 15 | `import_key`, `describe_key`, `set_state`, `destroy_key` |
| *Import*, a public key that replaces a key | `replace` | 10 | `describe_key`, `set_state`, `destroy_key` |
| *Destroy* | `destroy` | 9 | `destroy_key` |
| *Obliterate* | `destroy` | 8 | `destroy_key` |
| *Activate* | `state` | 9 | `set_state` |
| *Deactivate* | `state` | 9 | `set_state` |
| *Revoke*, deactivates | `state` | 9 | `set_state` |
| *Revoke*, a compromise | `state` | 8 | `set_state` |
| *Add Attribute*, one the backend keeps | `attributes` | 9 | `set_attributes` |
| *Modify Attribute*, one the backend keeps | `attributes` | 9 | `set_attributes` |
| *Set Attribute*, one the backend keeps | `attributes` | 9 | `set_attributes` |
| *Delete Attribute*, one the backend keeps | `attributes` | 9 | `set_attributes` |
| *Encapsulate* | `create` | 9 | `encapsulate` |
| *Encapsulate*, born Active | `create` | 11 | `encapsulate`, `set_state` |
| *Decapsulate* | `create` | 10 | `decapsulate` |
| *Decapsulate*, born Active | `create` | 12 | `decapsulate`, `set_state` |
| *Derive Key* | `create` | 12 | `describe_key`, `derive_key` |
| *Derive Key*, born Active | `create` | 14 | `describe_key`, `derive_key`, `set_state` |
| *Create Split Key*, of two parts | `create`, `create` | 12 | `create_key`, `create_key` |
| *Create Split Key*, of two parts, born Active | `create`, `create` | 16 | `create_key`, `set_state`, `create_key`, `set_state` |
| *Join Split Key* | `create` | 17 | `join_key` |
| *Join Split Key*, born Active | `create` | 19 | `join_key`, `set_state` |

With no row, in the same lab: *Destroy*, a public key; *Adjust Attribute*; *Get*; *Export*; *Get*, a key, wrapped; *Export*, a key, wrapped; *Get Attributes*; *Get Attribute List*; *Check*; *Get Usage Allocation*; *Locate*; *Encrypt*; *Decrypt*; *Sign*; *Signature Verify*; *MAC*; *MAC Verify*; *Hash*; *RNG Retrieve*; *RNG Seed*; *Certify*, of a certificate request; *Certify*, of a public key of the server; *Re-certify*; *Validate*; *Create Credential*; *Create Group*; *Create User*.
<!-- end of steps -->

**Each of those writes and calls is cut by a test**, and those of the task
that settles what is left: `server/kmipkit-server-core/tests/cuts.rs`. It
counts the steps and does not name them, so an operation that gets another
step has it cut too, and an operation of the server that is not in
`tests/lab/asks.rs` fails it. A write is not saved, or is saved and nobody
hears it, with the server going on or falling there; a call is refused, lost
before or after the backend does it, or makes the plugin panic. Then the
task passes, and no row is open, the backend has the keys and states the
catalogue says, and what is there is what the client was told. The sections
below say the same case by case.

## When something is cut

Every row has a test in `server/kmipkit-server-core/tests/journal.rs`,
against a real PostgreSQL and the fake backend, each behind a wrapper that
fails on purpose. Every test ends by checking that no row is open and that
the keys of the backend are exactly those of the objects of the catalogue.

### *Create*, *Create Key Pair* and *Register*

A *Register* of an object with a secret is a creation whose call is
`import_key`, in a row of kind `import`: every row of this table is its
own, and the task undoes it the same way
(`a_register_that_is_cut_leaves_no_key_and_no_object`, in
`tests/register.rs`). The journal never repeats it either: the client has
the key, and registers it again.

**A *Create Key Pair* is a creation too**, whose call is `create_key_pair`,
in a row of kind `create`. The row is of the private key: it is the one the
backend has, and its label is that of the private object. Step 3 writes both
objects, a line for each, and the end of the row, in one transaction. So the
rows of this table hold for the pair as for one object: both objects and the
key, or nothing (`a_pair_that_is_cut_in_the_catalogue_leaves_both_objects_or_neither`,
which cuts each write in turn, and
`a_pair_that_is_cut_in_the_backend_leaves_both_objects_or_neither`, in
`tests/pairs.rs`). It has one row more: **the backend makes the pair and
does not say its public key, or says another.** The request destroys the key
at once, ends the row "undone", and the client is told *General Failure*.

**A *Re-key* and a *Re-key Key Pair* are creations too**, in a row of kind
`create` that is of the new key ([decision 0061](decisions/0061-a-key-that-replaces-another.md)).
Step 3 also changes the old key, or the two of the old pair, in the same
transaction: its names go to the new one, it gets its link, and it has its own
line in the audit trail. So the rows of this table hold, and where they say that
nothing is left, the old key is as it was, with its names
(`a_re_key_that_is_cut_leaves_the_old_key_or_the_new_one`, in `tests/rekey.rs`,
which cuts each write and each call in turn). It has two rows more:

- **The old key changed while the backend made the new one**: it was destroyed,
  replaced, or given another attribute. Nothing is saved, the request destroys
  the new key at once, and the client is told *General Failure*, to ask again
  (`a_key_that_changes_meanwhile_is_not_replaced`).
- **Another operation has the old key** when step 3 comes. The request waits for
  it until its deadline (`a_key_that_another_operation_has_is_waited_for`).

**An *Import* is a creation too**, whose call is `import_key`, in a row of kind
`import` that is of the identifier the client gives
([decision 0065](decisions/0065-import-and-export.md)). The rows of this table
hold. With *Replace Existing* there is an old object, and two keys in the backend
for a moment, each with its label:

- **Until step 3 is saved the old object is as it was**, with its key. What is
  undone is the new key.
- **Step 3 puts the new object in the place of the old one**, and opens a row of
  kind `replace` for the old key, in the same transaction. From there the new
  object is whole, and the client is answered success. The request destroys the
  old key at once and ends that row; if it cannot, the task does, "done". The row
  has the reference of the old key until it ends: a key that was adopted may have
  no label, and no object has it any more. While that row is open another
  operation that changes the object waits, and the old key is not adopted and is
  no difference for the comparison. A row that a version from before left open has
  no reference: if no key has its label, it ends with a note that says that the key
  may be left.
- An object the catalogue keeps whole, a certificate or a public key, has no step
  1 nor 2, and the same step 3.
- With a backend that keeps its keys without labels, an old key the request could
  not destroy stays, as the last row of "The three kinds of plugin" says.

`an_import_that_is_cut_leaves_what_there_was_or_the_new_object`, in
`tests/import.rs`, cuts each write and each call in turn, with nothing under the
identifier and with a key in use; `tests/bridge.rs` does it with a KMIP server at
the other side.

| Where it is cut | The client is told | What is left | Who repairs it | Test |
|---|---|---|---|---|
| Step 1 is not saved | *General Failure* | Nothing. The backend was not called | Nobody | `create_when_the_intention_is_not_saved_the_backend_is_not_called` |
| The commit of step 1 is cut half way, and it was saved | Nothing: the creation goes on | — | The request: it finds its row | `create_when_the_commit_of_the_intention_is_cut_half_way` |
| The same, and the catalogue cannot be asked | *General Failure* | An open row. The backend was not called | The task: it finds no key, and ends the row "failed" when the time to look is up | the same |
| The backend says no (`Unavailable`, `Denied`, `NoSpace`...) | Its reason | Nothing: every error but one promises that nothing changed | The request ends the row "failed" at once | `create_when_the_backend_says_no_the_row_is_ended_at_once` |
| Nobody knows what the backend did (`OutcomeUnknown`: the deadline passed, the plugin fell, the answer was lost) | *Protection Storage Unavailable* (of a pair, *Private Protection Storage Unavailable*) | Perhaps a key. An open row | The task: `find_key`, destroys every key with the label, "undone". If there is none it **keeps looking** for the time of the setting, and only then says "failed" | `create_when_nobody_knows_what_the_backend_did`, `create_that_arrives_after_the_plugin_gave_up_is_found_later_and_undone` |
| The backend made the key and step 3 is not saved | *General Failure* | A key the catalogue does not know. An open row | The request destroys the key at once, with its reference in hand, and ends the row "undone" | `create_when_the_object_is_not_saved_the_key_is_destroyed_at_once` |
| The same, and the key cannot be destroyed, or the server falls before it does | *General Failure*, or nothing | The same | The task, also the one of the server that starts: `find_key`, destroy, "undone" | `create_when_the_object_is_not_saved_and_the_key_cannot_be_destroyed_the_task_does_it` |
| The same, and the end of the row cannot be written | *General Failure* | An open row, and no key | The task: it finds none, "failed" | `create_when_the_catalogue_goes_while_the_key_is_undone` |
| The commit of step 3 is cut half way, and it was saved | Success | The object and its key | Nobody: the request finds the object | `create_when_the_commit_of_the_object_is_cut_half_way` |
| The same, and the catalogue cannot be asked | *General Failure* | **The key is not touched.** Either the object is whole, a success whose answer did not arrive; or it is not there and the row is open | Nobody, or the task: "undone" | the same |
| The success was saved and the response did not reach the client | Nothing | The object and its key | Nobody. A client that asks again creates another: KMIP is so | — |

**A key that is born Active** in a backend that keeps *State* takes two calls
in step 2: the creation, and `set_state` with *Activate*
([decision 0037](decisions/0037-a-key-that-is-born-active.md)). The row says when
the second is sent, and the client gets a key that is Active, or none. The rows
above hold for it, and it has these more. One test has them all, for each of the
three operations: `a_key_is_born_active_in_the_backend_too_or_is_not_left`, in
`tests/states.rs`. `tests/bridge.rs` does the same with a KMIP server at the
other side.

| Where it is cut | The client is told | What is left | Who repairs it |
|---|---|---|---|
| The note of the second call is not saved | *General Failure* | A key in Pre-Active. The activation was not sent | The request destroys it at once: "undone" |
| The backend says no to the activation (`Denied`, `WrongState`...) | Its reason | The same | The same |
| Nobody knows whether it activated it | *Protection Storage Unavailable* (of a pair, *Private Protection Storage Unavailable*) | A key that is Active or not. An open row | The task: `find_key`, and undoes it as below |
| It is Active, and step 3 is not saved | *General Failure* | A key that is Active, which the catalogue does not know | The request, or the task if it cannot |

**Two tasks at one row.** With [several nodes](nodes.md) each has its task, and one
takes the row before it does anything. If it falls, or is slower than twice the time
of a call to the plugin, another takes it. **The one that was slow then writes
nothing**, whatever the backend told it: the row is not as it left it
(`a_task_whose_time_passed_does_not_end_the_row`, in `tests/nodes.rs`). But for a key
that it destroyed when the other had ended the row already: the object is said to be
destroyed, because it is.

**Two servers on one catalogue.** The task saves that it takes a row before it
destroys anything. A request that is still at that row in the other server finds
it so when it goes to save its object, in the same transaction: every write of a
row counts in its `attempts`, and there is one it did not make. It saves nothing
and leaves the row to the task. The client is told *General Failure*, and that
the server undoes it. In `tests/journal.rs`, with two servers:

| Where the task is | What is left | Test |
|---|---|---|
| It ended | No key and no object. The row is "undone" | `a_request_does_not_save_what_a_task_of_another_node_undid` |
| It took the row, and fell before it destroyed, or could not destroy | No object, and an open row. A later pass of any of the two undoes it | `a_row_a_task_took_and_did_not_end_is_ended_by_a_later_pass` |
| It found the key and has not taken the row | The object and its key: the request was first, and the task destroys nothing | `a_task_of_another_node_does_not_undo_what_the_request_saved_first` |

**To undo a key in such a backend is up to three calls**, whether it had a date
or not: `describe_key`, for the state it has there; `set_state`, a *Revoke* that
deactivates, if it is Active; and `destroy_key`. Cut in any of them, the row
stays open with the reason, and the next pass asks again from the start. A key
that is refused because its state moved meanwhile is asked again too.

### *Destroy*

| Where it is cut | The client is told | What is left | Who repairs it | Test |
|---|---|---|---|---|
| Step 1 is not saved | *General Failure* | Nothing changed | Nobody | `destroy_when_the_intention_is_not_saved_nothing_changes` |
| The commit of step 1 is cut half way and the catalogue cannot be asked | *General Failure* | Perhaps an open row | The task **finishes** the destruction: the client asked for it | `destroy_when_the_commit_of_the_intention_is_cut_half_way_is_finished` |
| The backend says no, `Unavailable` too | Its reason | Nothing changed | The request ends the row "failed". It is not left in a queue: the client asks again | `destroy_when_the_backend_says_no_nothing_is_left_to_do` |
| The same, and the end of the row is not saved | *General Failure*: "nothing was done" would not be true for long | The object as it was. An open row | The task finishes the destruction | `a_refusal_the_catalogue_does_not_save_is_not_what_the_client_is_told` |
| The same, and the task of another server had taken the row | *General Failure* | What the task leaves | The task | `a_request_that_is_refused_does_not_end_what_the_task_of_another_node_does` |
| Nobody knows whether the backend destroyed | *General Failure* | The catalogue says the key exists; the backend may not have it | The task repeats `destroy_key`, which is not an error for a key that is gone, and the object becomes *Destroyed* | `destroy_when_nobody_knows_what_the_backend_did_is_finished` |
| The backend destroyed and step 3 is not saved | *General Failure* | The same, for certain | The same | `destroy_when_the_catalogue_does_not_save_it_is_finished_by_the_task` |
| The commit of step 3 is cut half way | Success if it was saved and can be read; else *General Failure* | The object is *Destroyed*, or the row is open | Nobody, or the task | `destroy_when_the_commit_is_cut_half_way` |
| The task is refused for good by the backend (`Denied`...) | — | The object as it was, with its key | The task ends the row "failed": the backend did nothing | `destroy_that_the_backend_refuses_for_good_is_ended_by_the_task` |
| The task was slower than its time and another node took the row: the backend destroys for the slow one, and refuses the other, which ends the row first | — | The object is *Destroyed*, which is what is true of the key. The row says "failed" | Nobody | `a_key_that_was_destroyed_is_said_to_be_although_another_node_ended_the_row` |

A client that was told a destruction failed may find the object destroyed
a moment later. That is the rule: it asked to destroy it.

### *Obliterate*

An *Obliterate* of an object with a key is a *Destroy* whose last step
deletes the object instead of saying it is destroyed: the same row, the
same call. So every row of the table of *Destroy* is its own, with one
difference: **the task does not know that a row was an *Obliterate***.
It finishes it as a destruction.

| Where it is cut | The client is told | What is left | Who repairs it | Test |
|---|---|---|---|---|
| Nobody knows whether the backend destroyed; or it did, and step 3 is not saved | *General Failure* | The object, with its key or without | The task finishes the destruction: the object is *Destroyed*, and still there. The client asks again, and an object with no key is removed in one transaction | `an_obliterate_that_is_cut_leaves_the_object_destroyed_and_is_asked_again` |

The audit lines and the rows of the journal of an object that was
removed stay
(`obliterate_removes_the_object_and_its_key_and_the_audit_trail_stays`).

### A change of state: *Activate*, *Deactivate* and *Revoke*

The journal carries a change of state only when the backend keeps the
state of its keys (`keeps` has *State*) and the object has a key in it.
Otherwise the change is one transaction of the catalogue, with its audit
line, and nothing can be cut in between; it waits for an operation of the
journal that has the object, until its deadline
(`a_change_of_the_catalogue_waits_for_the_operation_that_has_the_object`).

The tests of this section are in
`server/kmipkit-server-core/tests/states.rs`. There are two orders, and
each has its rule.

**The backend first**: *Activate*, the *Deactivate* of KMIP 3.0 and the
*Revoke* of KMIP 2.x that deactivates. The steps are the three above, with `set_state` as the call.
If the backend refuses, the catalogue does not change. What is left open
is settled by what the backend says:

> **The catalogue follows the backend.**

| Where it is cut | The client is told | What is left | Who repairs it | Test |
|---|---|---|---|---|
| Step 1 is not saved | *General Failure* | Nothing changed. The backend was not called | Nobody | `activate_when_the_intention_is_not_saved_the_backend_is_not_called` |
| The backend says no (`WrongState`, `Denied`, `Unavailable`...) | Its reason: *Wrong Key Lifecycle State*, *Permission Denied*... | Nothing changed: no state, no date, no reason | The request ends the row "failed" | `set_state_that_the_backend_refuses_leaves_the_catalogue_as_it_was` |
| Nobody knows what the backend did, and it did it | *General Failure* | The backend has the new state and the catalogue the old one. An open row | The task asks the backend (`describe_key`) and writes its state in the catalogue, with the date of that moment: "done" | `activate_when_nobody_knows_what_the_backend_did_and_it_did` |
| The same, and it did not | *General Failure* | Nothing changed. An open row | The task looks again for `look_for_seconds`, as for a creation, and then ends the row "failed". The client asks again | `activate_when_nobody_knows_what_the_backend_did_and_it_did_not` |
| The same, and it does it later | *General Failure* | The same as the first of the three | The task, at the pass that finds it | `a_change_that_arrives_after_the_plugin_gave_up_is_found_later` |
| The backend changed and step 3 is not saved | *General Failure* | The backend has the new state and the catalogue the old one. An open row | The task, as above | `activate_when_the_catalogue_does_not_save_it_is_finished_by_the_task` |
| The commit of step 3 is cut half way, and it was saved | Success | The new state in both | Nobody: the request finds it | `activate_when_the_commit_is_cut_half_way` |
| The task finds the backend in a state no change of the server explains | — | The two differ | Nobody. The task ends the row "failed" with the note `THE STATES DIFFER`, and an error in the log | `states_that_differ_with_no_change_to_explain_it_are_reported_and_left` |

A *Revoke* that deactivated or a *Deactivate*, and that the task finishes, **loses its
reason**: only the request had it, and the client was told it failed
(`a_deactivation_whose_answer_is_lost_is_finished_without_its_reason`).
A request that finds its change made, and not its reason, is told it failed
too.
The object is Deactivated, with its date, and has no *Revocation Reason* nor
*Deactivation Reason*.

**The catalogue first**: a compromise, which is a *Revoke* with the
reason *Key Compromise* or *CA Compromise* and, in KMIP 3.0, every
*Revoke*. One transaction writes the state *Compromised*, its dates, its
reason, the audit line "success" and the row of the journal. The client
is answered. Only then is the backend told. **The use of the key is cut
at that moment, whatever the backend does.** What is left open is the
backend not told yet:

> **The backend follows the catalogue.**

| Where it is cut | The client is told | What is left | Who repairs it | Test |
|---|---|---|---|---|
| The first transaction is not saved | *General Failure* | Nothing changed. The backend was not called | Nobody | `a_compromise_that_is_not_saved_changes_nothing_and_the_backend_is_not_called` |
| The backend is not told: it is away, it does not answer, the plugin falls | Success | The object is *Compromised*. The backend has the old state. An open row | The task tells it, at each pass, until it has heard: "done" | `a_compromise_cuts_the_use_at_once_and_the_backend_is_told_when_it_is_back` |
| The backend heard, and its answer was lost | Success | The object is *Compromised* in both. An open row | The task asks the backend first, finds it compromised, and tells it nothing: "done" | `a_compromise_the_backend_heard_and_whose_answer_was_lost_is_not_told_twice` |
| The backend heard, and the end of the row is not saved | Success | The same | The same | `a_compromise_whose_row_is_not_ended_is_ended_by_the_task` |
| The backend refuses for good (`Denied`, `NotSupported`...) | Success | The object is *Compromised*; the backend refuses to say so | The task ends the row "failed" with the note `THE BACKEND WAS NOT TOLD`, and an error in the log. The catalogue is the stricter of the two, and the one the server obeys | `a_compromise_the_backend_refuses_for_good_stays_in_the_catalogue_and_is_reported` |

While the row is open no other operation of the journal takes the object:
a *Destroy* waits, and then fails, until the backend has been told
(`while_a_compromise_is_being_told_the_object_is_not_destroyed`).

### A commit that is cut half way

When the connection to the catalogue is lost while `COMMIT` is on its
way, the transaction may have been saved, may not, and **may still be
saved**: PostgreSQL may be at it. Reading on another connection can answer
too early. So the core first writes the same row of the journal in a
transaction it never saves: PostgreSQL answers that write only when the
lost transaction is over. Then it reads. If it cannot ask at all, or
PostgreSQL does not answer in time (`catalogue.statement_timeout_seconds`), the
answer is "nobody knows", and the table above says what each step does
with that. `a_write_on_a_row_of_the_journal_waits_for_the_transaction_that_has_it`
holds PostgreSQL to this.

The task saves that it takes a row before it destroys the keys of a
creation, in a transaction of its own, and ends the row in another. A request
that is still alive in another server, and whose backend answers at last, finds
that the row has an attempt it did not make, and does not save its object: see
"Two servers on one catalogue", above
(`the_task_destroys_no_key_that_a_request_of_another_node_saves_meanwhile`).

## The three kinds of plugin

What a cut between the answer of the backend and the commit of the
catalogue leaves depends on where the plugin keeps its keys.

| The plugin | A creation whose result was not saved | A creation whose outcome nobody knows |
|---|---|---|
| **Keeps its keys, with labels** (`Storage::Resident`, `labels`, `find_key`): an HSM, another KMIP server | The request destroys the key with its reference. If it cannot, the task finds it by its label | The task finds it by its label, now or later, and destroys it |
| **Keeps nothing** (`Storage::InReference`): the software plugin | Nothing to undo: the key was inside the reference, which was not saved. `destroy_key` is called all the same, and the row is "undone" | Nothing to undo. The task ends the row "failed" without calling the backend |
| **Keeps its keys, without labels** | The request destroys the key with its reference. If it cannot (the backend is away, the server falls), **the key stays** | **A key may stay.** Nothing can find it |

The last row is the exception to the rule. The journal has no column for
a reference, and with an unknown outcome there is no reference to keep.
The task ends such a row "failed" with a note that starts `ORPHAN
POSSIBLE`, and writes an error in the log, for a person to look at the
backend (`a_backend_without_labels_may_keep_an_orphan_and_the_journal_says_so`).
A plugin for a backend that keeps keys should label them.

The tests: `a_backend_that_keeps_its_keys_in_the_reference_leaves_nothing_to_undo`
and `a_backend_without_labels_undoes_with_the_reference_in_hand`, besides
those of the tables, which are of the first kind.

A destruction is the same in the three: `destroy_key` takes the reference
the catalogue has, and repeating it is not an error.

## A catalogue restored from a copy

The rows a copy has open are of operations that ended after it was made, nobody
knows how. **They are never settled**: to undo such a creation would destroy a
key that is in use. The server performs nothing and settles nothing until the
catalogue is compared with the backend and somebody accepts it, and then it
closes them as failed without calling the backend
(`what_a_copy_has_half_done_is_never_settled`, in `tests/restored.rs`). Cut in
any write, that was done whole or not at all
(`a_yes_that_is_cut_was_said_or_was_not`). [`backup.md`](backup.md) has the
procedure.

## The task

One thread of the server. It runs when the server starts and then every
few seconds. Each pass:

1. It asks the backend how it is (`health`). If it says it is down,
   requests are answered *Unavailable* without calling it, and the pass
   ends. Whether the catalogue was [restored from a
   copy](#a-catalogue-restored-from-a-copy) is looked at as often apart from the
   passes, so a backend that does not answer does not delay it.
2. It takes the rows that are due, and for each: a creation is undone, a
   destruction finished, and a change of state settled by what the
   backend says or told to the backend, as the tables say; or it notes
   why not and when to look again, after the interval of the task,
   doubled with each attempt up to 64 times. A row a request left is due at
   once.
3. Only then do requests reach a backend that had been down: what it left
   half done is settled before it is used again. **They go on waiting for the
   next pass** if the journal could not be read, if there were more rows than
   a pass takes (100), if the backend fell again, or if a row is still due:
   the catalogue failed, or a request had the object. While requests wait, a
   row that could not be settled is due at once, for its first three
   attempts. To take a row nobody had tried yet counts as one of them.

The pass that finds the backend back first waits for the requests that were
changing something when it fell, no longer than a call may take: until they
end, their rows are theirs.

**A creation whose key is not in the backend yet does not keep requests
waiting.** The task looks for it for `look_for_seconds`, and most likely it
was never made. Nor does a row that could not be settled in three attempts,
even if the plugin falls each time because of it: one bad key would stop
the server.

### A plugin in another process that falls

The socket is cut, or the plugin does not answer. What the core does is
the same as with any backend that is down, in this order:

1. The call under way is answered `OutcomeUnknown` if it changes something,
   and its row stays open. Nothing else is sent, though the socket is open.
2. The next pass finds the backend down, and the gate closes.
3. A later pass connects again and settles the journal.
4. The gate opens.

The tests are in `server/kmipkit-server-core/tests/far.rs`:
`nothing_new_is_sent_before_what_was_left_open_is_settled` looks at every
call that arrives at the other end, and
`a_plugin_that_falls_again_and_again_leaves_nothing_behind` has clients that
do not stop. `a_key_that_makes_the_plugin_fall_each_time_does_not_stop_the_server`
has a plugin that falls on one key, always. In `journal.rs`,
`a_backend_that_was_down_waits_for_the_whole_journal` has a journal that
cannot be read and one that is long, and two more tests have a row the
catalogue does not let settle and one whose object is taken.

Each row it ends has its audit line, with no client, and its note in the
row.

## The gate

Every call to the plugin goes through `Gate`:

- **No more calls at once than the backend said** (`max_concurrent`). A
  call that finds no room waits, and the wait counts towards its
  deadline. One that is still waiting when a tenth of its time is left is
  answered `NoSpace`, *Server Limit Exceeded* for the client, and never
  reaches the backend: with no time to answer, nobody would know what it
  did.
- **The deadline** is the moment the operation starts plus the setting; for
  one that waited for its object, the moment it has it.
  It goes to the plugin in the context of the call. Nothing can cut short a
  plugin in the process of the server
  ([decision 0003](decisions/0003-a-synchronous-core-one-thread-per-connection.md)):
  one that does not keep its deadline holds its place until it returns. With
  one in a process of its own the server stops waiting at the deadline
  ([decision 0030](decisions/0030-a-plugin-in-another-process.md)).
- **`checked` again**, whatever the plugin did in its `open`.
- **A plugin that panics** is answered as `OutcomeUnknown`, and its place
  is given back.

## The audit trail

- An operation that changes something in the backend writes two lines:
  the intention, with no outcome, in the transaction of step 1; and the
  result, in the transaction of step 3. A compromise writes one, its
  result, in its first transaction. A change of the catalogue alone
  writes one, in its only transaction.
- An *Encrypt* or a *Decrypt* changes nothing and writes one line, its
  result, before the client is answered. An *Encrypt* that takes *Usage
  Limits* writes the intention too, in the transaction that takes them.
- Every other item of a batch writes one line: the four operations the
  door answers itself, and every refusal. **What cannot be audited is
  refused**, with *General Failure*.
- **The lines that change nothing are written in groups.** While one
  thread writes, the lines of the others wait; the next takes them all in
  one transaction (`core/trail.rs`). Each waits for its own to be saved.
  If the group is not saved, every request in it is refused.
- A line says who, what, on which object and how it went. Who is the client,
  and the user of KMIP if the request gave one
  ([decision 0062](decisions/0062-the-identity-of-the-clients.md)). It says too
  by which door the request came, and in which encoding: `tls ttlv` or, over
  HTTPS, `https ttlv`, `https json` or `https xml`; and `console json` for the
  [web console](console.md). How it went is `success`,
  `failed: ` and the name of the result reason, or `unknown: left to the
  journal`. A *Decrypt* that needed a special permission has the state of the
  key after it, as in `success (Deactivated key)`
  ([decision 0028](decisions/0028-a-key-that-is-not-active.md)). Never the message of an error, a value or a reference: what the backend
  said is in the row of the journal
  (`what_a_backend_says_is_not_in_the_audit_trail`).
- **Each line has its place in a chain of hashes**, about a second after it
  is saved, and may be sent out of the catalogue: [`audit.md`](audit.md).
- A request the door refuses whole, because it cannot be read, is in the
  log of the server and not in the audit trail: it has no client's item
  to audit.

## Settings

They are fields of `kmipkit_server_core::core::Settings`, and settings of
the configuration file ([`configuration.md`](configuration.md)).

| What | Setting | Default | Why |
|---|---|---|---|
| The time one call to the plugin may take, its wait for a place included | `plugin.timeout_seconds` | 30 seconds | A cloud KMS answers in tenths of a second; a busy HSM in seconds |
| How often the task runs | `journal.interval_seconds` | 5 seconds | A row that was left to it is settled soon |
| How long the task keeps looking for the key of a creation whose outcome nobody knows | `journal.look_for_seconds` | 300 seconds | A real server was seen to create a key six seconds after the plugin gave up ([`contract-notes.md`](contract-notes.md)). Shorter, and a key that arrives late is an orphan |

### A change of an attribute the backend keeps

The journal carries a change of one attribute (*Add Attribute*, *Modify
Attribute*, *Set Attribute*, *Adjust Attribute*, *Delete Attribute*)
only when the backend keeps that attribute (`keeps` has it) and the
object has a key in it
([decision 0023](decisions/0023-an-attribute-the-backend-keeps.md)).
Otherwise the change is one transaction of the catalogue. The rules of
the attribute are looked at in step 1, and what they refuse never
reaches the backend.

The backend first, with `set_attributes` as the call: **the catalogue
follows the backend.** The tests are in
`server/kmipkit-server-core/tests/attributes.rs`.

| Where it is cut | The client is told | What is left | Who repairs it | Test |
|---|---|---|---|---|
| Step 1 is not saved | *General Failure* | Nothing changed. The backend was not called | Nobody | `a_change_whose_intention_is_not_saved_does_not_reach_the_backend` |
| The backend says no | Its reason | Nothing changed: not the value, not the *Last Change Date* | The request ends the row "failed" | `an_attribute_the_backend_keeps_is_changed_there_first` |
| Nobody knows what the backend did, and it did it | *General Failure* | The backend has the new value, or none after a deletion, and the catalogue the old one. An open row | The task asks the backend (`describe_key`) and writes in the catalogue what it has of each attribute it keeps: "done" | `a_change_nobody_knows_whether_the_backend_made_is_read_from_the_backend` |
| The same, and it did not | *General Failure* | Nothing changed. An open row | The task looks again for `look_for_seconds`, and then ends the row "failed". The client asks again | The same test |
| The backend changed and step 3 is not saved | *General Failure* | The backend has the new value and the catalogue the old one. An open row | The task, as above | `a_change_the_catalogue_does_not_save_is_finished_by_the_task` |
| The commit of step 3 is cut half way, and it was saved | Success | The new value in both | Nobody: the request finds it | The same test |

- The row does not say which attribute was asked, nor its value: the
  task writes every attribute the backend keeps that has one value and
  differs.
- An attribute the backend no longer says is deleted from the catalogue
  only if a client may delete it.

## What it does not do yet

- An attribute the backend keeps that has several values is not changed:
  the contract cannot say which value.
- A date that comes later is not taken to a backend that keeps *State*: such a
  backend gets no date but an *Activation Date* that has come when the key is
  made ([`objects.md`](objects.md)).
- A state or an attribute changed in the backend behind the server is said by the
  [comparison](compare.md), and is not repaired.
- *Obliterate* with a backend that erases a key some days after it is asked
  (`DestroyKind::Scheduled`). *Destroy* is offered with one if
  [`plugin.may_destroy_later`](configuration.md#a-backend-that-erases-later) says
  so, with the same steps and the same cuts as any other
  (`a_destruction_for_later_cut_at_each_step_is_finished_or_was_not_begun`).
- No report: the rows that ended "failed" are in the table `journal`,
  with their notes, and nothing lists them. A key that was left in a backend is
  in the [comparison](compare.md), if the backend lists its keys.
- To [adopt](adopt.md) a key has no row: it changes the catalogue and nothing in the
  backend.
- Waiting for a commit that was cut takes `catalogue.statement_timeout_seconds`
  twice at most. If PostgreSQL has not ended it by then, nobody knows whether it
  was saved: the client is answered *General Failure* and the task finds out.
