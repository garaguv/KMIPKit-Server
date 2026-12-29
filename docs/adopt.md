# Adopting the keys the backend had

For whoever puts this server in front of an HSM or of a KMIP server that has keys
already. To *adopt* a key is to make an object of it in the catalogue: from then on
a client uses it through KMIP. The key does not move, and nothing of it changes in
the backend. The reasons for how it is done are in
[decision 0067](decisions/0067-the-keys-a-backend-had.md).

## How to do it

First to look, which **changes nothing**:

```bash
kmipkit-server key adopt /run/kmipkit-server/status.sock --owner payroll --state active
```

```text
would be adopted: salaries 2024: the key "CKA_ID 0a1b" with the label "salaries 2024": Active
would be adopted, with a new identifier: the key "CKA_ID 0a1c" with the label "salaries 2024": Active; without its Name "salaries 2024", which another object has
left out: the key "CKA_ID 0a1d", with no label: the backend does not give it by its label: Denied
some were left out: 1203 keys of the backend: 1200 of an object already, 2 would be adopted, 1 left out. Nothing was changed: --apply does it
```

And then the same with `--apply`.

| | |
|---|---|
| `--owner <client>` | Whose they are from then on: the name of a client in [`clients`](configuration.md). Always needed. **Only that client sees them**. They are of its [tenant](tenants.md) |
| `--state <state>` | `pre-active`, `active` or `deactivated`: the state of all those of this run. Needed if the backend does not know the state of its keys, as a PKCS#11 token. Refused if it does, as the KMIP bridge: each key has the state it says |
| `--key <name>` | Only this key, by its label or by what the backend calls it. As many times as needed. Without it, every key that no object has |
| `--apply` | To do it |

It asks the server that is running, on its
[`status_socket`](configuration.md#status_socket-whether-it-can-serve). So only the
user of the server, and root, can do it. It tells one who asks at a time. It ends
with:

| | |
|---|---|
| 0 | All was done, or would be |
| 3 | The same, and some keys were left out. Each has its line, with why |
| 4 | It did not get to its end, or nobody answered. What has a line `adopted` is done |

**It can be stopped and run again.** Each key is one transaction of the catalogue. A
key that an object has is counted and left alone, whoever adopted it, also with two
of these commands at once. A key that an operation is making or changing at that
moment is left out, and the next run takes it.

**In an HSM that other programs use, choose the keys.** Without `--key` every key of
the token is adopted, those of others too, and the client that owns them can destroy
them.

## What the object says

What the backend says, and nothing that nobody knows:

| | |
|---|---|
| *Unique Identifier* | The first of these that is free: the label, if a KMIPKit-Server wrote it; the *Unique Identifier* the other KMIP server gives; the label. If none is, a new one |
| *Name* | Those the backend keeps. If it keeps none, the label. A name another object has is left out, and the line says so |
| Class, algorithm, length, curve, *Extractable* | As the backend says. A key without one of the first three is left out |
| *State* | Of the backend, or of `--state`. Never a guess |
| *Initial Date* | The moment it was adopted: when it came to this server |
| *Original Creation Date* | Only if the backend keeps it. If not, the object does not have it, and its owner may add it |
| *Activation Date* and the other dates | Only if the backend keeps them. An *Active* key may have no *Activation Date*: nobody knows it |
| *Always Sensitive*, *Never Extractable* | False, unless the backend says they are true. KMIP makes them true only if it "has always been" so, and this server was not there |
| *Fresh* | False, unless the backend says it is true: somebody may have been given the key |
| Any other attribute the backend keeps | As it is there. The line says which are not taken: links, and what this server does not keep |

The label is not changed in the backend: **do not change it there afterwards**
either, or the server will not find the key.

Set the dates you know. For how long a key was in use before is not known here, and
NIST SP 800-57 counts it: its owner can add a *Deactivation Date*, if the backend
does not keep the state.

## A key pair

A private key and its public key are two objects of KMIP, with a *Link* each. They
are made so only if it is **proved** that they go together: the server asks the
private key for one signature of a text of its own, and verifies it with the public
key the backend says. That two keys have the same label proves nothing, and what is
encrypted with a public key that is not its own is lost.

If it cannot be proved the private key is adopted alone, and the line says why: the
backend does not say the public key, the key may not sign, it is *Deactivated*, or its
uses are counted. Its owner can register the public key.

A rehearsal does not use any key. So it says "if a signature proves it".

## What is left out

- **Secret data and opaque objects.** KMIP has a type for each, which every answer
  has to say, and the backend does not know it.
- A key without a label, or whose label is not text, in a backend that gives a key by
  its label, as a PKCS#11 token. Give it one there, and run it again.
- A key whose state the backend should say and does not, and one that is destroyed.
- A key whose use the backend restrains in a way this server cannot keep: the object
  would allow more.
- A key that is of the backend itself: its *Object Class* is not *User*.

Nothing is adopted in a catalogue that [was restored from a copy](backup.md) until it is
accepted. After that, it is how the keys made since the copy come back.

A backend that does not list its keys has nothing to adopt, and the command says so.
The software plugin is one: it keeps no key.

## What is written

- One line of the [audit trail](audit.md) for each object, with the operation
  `Adopt`, no client, the name of the key in the backend and whose it is.
- A `WARN` in the log when it gets to its end, with how many and whose.
- Nothing in the [journal](journal.md): only the catalogue changes, so there is
  nothing to be left half done.

## What it takes

3000 keys took between 58 and 91 seconds, 20 to 30 ms each, and the last thousand as long
as the first. To run it again over them took a tenth of a second. It was measured on
2026-12-26 on one laptop with other work, with a build that is not optimized, the
PostgreSQL of the tests and the fake backend, which answers at once. With a real one,
add what it takes to list its keys, to describe each and to make a signature for each
pair. The test `thousands_of_keys_are_adopted` measures it.

It rests between two calls to the backend as the
[comparison](compare.md#from-time-to-time) does, so that requests go on.

## What it does not see

- **A key of a KMIP server whose reference changes**, that had no name and whose
  identifier was taken here, would be adopted twice.
- Whether somebody else uses the key. Who used it before still can.
- Whether the state you gave is right.
