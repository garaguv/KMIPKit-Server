# Comparing the catalogue with the backend

For whoever has to know whether the keys are still where the server believes.
Somebody may destroy a key with the tools of the HSM, change its state in the
other KMIP server, or restore one of the two from a copy. The reasons for how
it is done are in
[decision 0064](decisions/0064-the-catalogue-and-the-backend-compared.md).

## The report

```bash
kmipkit-server compare /run/kmipkit-server/status.sock
```

```text
gone: 6f0c...: the backend does not have its key. The server asks again before it notes it
different: 91b2...: its State is Active here and Deactivated in the backend
unknown: a key no object has: Symmetric, AES, 256 bits, never leaves; the backend calls it "CKA_ID 0a1b"; its label is "payroll"
they differ: 1200 objects with a key and 1200 keys of the backend: 1 gone, 0 back, 1 different, 1 unknown, 0 not compared because they were changing
```

It asks the server that is running, on its
[`status_socket`](configuration.md#status_socket-whether-it-can-serve), and **it
changes nothing**. The server writes each line as it finds it, and tells one
who asks at a time.

| Line | What it means | What to do |
|---|---|---|
| `gone` | The object has a key, and the backend says it has none | Look for it in the backend. If it is lost for good, *Destroy* the object |
| `back` | The object says its key is gone, and the backend has it | Nothing: the next comparison of the server takes the mark away |
| `different` | The key is there and is not what the catalogue says: its class, its algorithm, its length, whether it may leave, or an attribute the backend keeps, such as its state. Or the backend does not say what it is | See [below](#a-state-or-a-fact-that-is-different) |
| `unknown` | The backend has a key that no object has: it is of somebody else, or was left there | If nobody uses it, destroy it with the tools of the backend. If a client of this server is to use it, [adopt it](adopt.md) |

The backend is compared with all the [tenants](tenants.md) at once, and a line says the tenant of its
object, but for `default`: `gone: 6f0c... of the tenant acme: ...`.

It ends with:

| | |
|---|---|
| 0 | They agree |
| 3 | There is a difference, of any of the four kinds. **An HSM shared with other programs always has `unknown` keys** |
| 4 | They were not compared to the end, or nobody answered: nobody knows |

A key that an operation is changing, or that the
[journal](journal.md) has not finished with, is no difference. It is counted in
the last line, and the next comparison looks at it.

## From time to time

The server compares by itself when it starts and then once a day
([`compare.interval_seconds`](configuration.md#compare-looking-for-keys-that-are-gone)).
What is different goes to its log, the first hundred lines of each time, and
the count to `kmipkit-server status`: a key that is gone or different is
*degraded*, and an unknown one is not.

It costs the backend one question for each key and a list of its keys. They go
one at a time, and between two of them the server rests as long as the last one
took, a second at most: a request waits for one of them at most, and only if the
backend takes no more calls at once.

## A key that is gone

1. The backend says it does not have it, to a comparison or to the request of a
   client, who is answered *Key Value Not Present*.
2. `compare.confirm_after_seconds` later, a minute, the server asks again. A
   backend that is away, or does not answer, says nothing of any key.
3. If it says the same, the object gets *Key Value Present*, with the value
   false. The log has an `ERROR`, `THE BACKEND NO LONGER HAS`, the audit trail
   a line with the operation `Comparison`, and the status counts it.

**Nothing else changes.** The object keeps its state, and a client that asks to
use the key is still told what the backend says. A client finds these objects
with a *Locate* by *Key Value Present*, false. No object has it true, so a search
for true finds nothing.

If the key comes back, the next comparison takes the attribute away, with its
line in the log and in the audit trail.

## A state or a fact that is different

The server says it and changes nothing, because it does not know who is right.

- **To use a key both must agree**: the server refuses what its catalogue does
  not allow, and the backend what its own state does not. So the stricter of
  the two holds meanwhile.
- A state that a date moved is not a difference: the backend is not told of
  dates ([`objects.md`](objects.md)).
- *Extractable* that a client changed to false is not one either: the server
  keeps to it, and the backend is not told. What is said is a key that was made
  never to leave and that the backend would give.

## After a copy of the catalogue is restored

The server performs nothing until you compare and accept it, and what the lines
mean then is in [`backup.md`](backup.md#what-the-comparison-says-now). Meanwhile
an object with an operation open in the journal is compared too: nobody is
changing it.

## What it does not see

- **Another key in the place of the first**, with the same algorithm and length:
  neither the digests nor the public keys are compared.
- What the backend does not say. A backend that does not list its keys has no
  `unknown` ones in the report, and its last line says so. The software plugin
  is one: it keeps no key.
- With a backend that lists its keys and has no labels, a key that is being
  made at that moment may be shown as `unknown`. Ask again.
- The PKCS#11 plugin and the KMIP bridge look at every key of the backend for each
  hundred they list. With many thousands it takes long, and each of those calls
  too: with a backend that takes one call at once, requests wait for it.
