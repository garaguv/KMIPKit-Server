# 0076. A plugin as a C library

**Status:** Accepted · 2026-12-26

## Context

A plugin is written in Rust ([0004](0004-the-trait-is-the-contract.md)), or in any
language that speaks gRPC over a socket ([0029](0029-the-messages-of-grpc.md)). A maker
of an HSM has C, and often a library in C already. For them the first asks for a
language and the second for a generator, a library of HTTP/2 and the care of a
socket. The design left a third form for later: a C library that is loaded. How the
data goes through was to be decided here.

The contract does not change. The form is one more adapter: it adds no call, no
field and no error.

## Decision

### 1. It is loaded in a process of its own, by a program that is ours

`kmipkit-plugin-c` is a program: it loads one library and serves it through
`kmipkit-plugin-process` ([0031](0031-a-plugin-in-another-process-its-own-side.md)),
as any other plugin.

- **The server never loads a library.** The design said that this form has "no more
  guarantee than Rust compiled in", because it loaded the library in the server. In
  a process it has all those of the other form: a crash is of that process, a call
  is cut at its time, the user is another, and the limits of
  [0073](0073-how-far-the-server-goes-with-a-plugin.md) hold.
- **It is the least there is to do.** The socket, who connects, the end, the unit of
  systemd and `check-plugin` are there already. The server does not change, and its
  static build does not matter.
- **There is no setting to load it inside.** Nobody asked for it. A vendor that
  compiles a server of its own ([0074](0074-a-server-of-a-vendor.md)) writes Rust
  already, and calls its library from there.

The library is `--library <path>`, and not a setting of the plugin: its name has to
be known at the greeting, before the settings come. `plugin.program` of a lab gives
three options and no more, so there it is a script of two lines.

### 2. A function for each call, with structures

`include/kmipkit_plugin.h` has a table of functions, one for each call of the
contract, and the structures they take. The library exports one symbol, which gives
the table.

| What was looked at | Why not |
|---|---|
| One function that takes and gives a message of `plugin.proto` | The author needs a generator and a library of Protocol Buffers, or writes a parser by hand for keys that come from outside. The design had said that C does not inherit those messages |
| The library gives structures that the program frees later | Each field needs a rule of who frees it and when, and a secret lives until then |

**What the library answers, it gives by calling a function of the program**, which
is in the `kmipkit_call` it receives. So there is one rule for memory, and it is the
same both ways:

> What you are given is good until you return. What you give is copied before the
> function you gave it to returns.

Nobody frees what the other made. A key can be in a buffer of the stack, which its
author erases in the next line.

- **What is not there** is a null pointer, or 0 in a number of KMIP, where no value is
  0. Bytes that are there and are none have a pointer and the length 0.
- **A KMIP attribute is its TTLV**, with its version, as in gRPC. The *Cryptographic
  Parameters* are a structure with a field for each.
- **The numbers of KMIP** are in a second header, `kmipkit_plugin_kmip.h`, which is
  written from `kmipkit::spec`. A test fails if it is old.
- **The header is written by hand**, for people. A test compiles it with the place
  and the size of every field as Rust has them.

### 3. How the header grows, and the version of the ABI

- **Each structure begins with its `size`**, as in the C library of KMIPKit. What is
  added goes at the end. Who reads an older one finds "not there" in what it lacks.
  The small ones that go in lists or inside others (bytes, a digest, an attribute,
  a specification) are for ever as they are.
- **A field the program does not know and that is not zero is refused**, and not
  ignored.
- **`KMIPKIT_PLUGIN_ABI` is 1.** It changes only if what is built stops working. The
  size, the ABI and the version of the contract are the first fields of the table
  for ever, so any program can read them in any library.
- **A library of another ABI is not used**: the program ends before it listens, and
  says which of the two each speaks. So it does with a library made for a contract
  newer than the one it knows. One made for an older contract says so in the
  greeting, and the server decides, as with any plugin.

### 4. What makes no sense is an error of the plugin

The program looks at everything it can see before it believes it: null pointers,
sizes, lengths over the limit of that field, texts that do not end or are not UTF-8,
a `bool` that is neither 0 nor 1, a number of no value, an answer of another call,
two answers, an answer and an error together, and none.

- In a call that changes something it is `OutcomeUnknown`: the key may be there. In
  the rest it is `Internal`. Never the kind the library gave, which would promise
  something.
- The detail names the field, and quotes nothing.
- **What cannot be seen is still undefined**: a pointer to memory that is not there,
  a length that is longer than the buffer and under the limit. It is why it runs
  apart.

### 5. `unsafe`, in one file

The workspace forbids it, and calling C cannot be done without. The package
`kmipkit-plugin-c` allows it in `src/boundary.rs` alone, where each has its reason.
The lints of that package are otherwise those of the workspace.

`libloading` loads the library. It was in the build, through `cryptoki`
([0008](0008-cryptoki-for-pkcs11.md)), with its ISC licence allowed. The other way was
to declare `dlopen` by hand.

### 6. The file of the library

- **Nobody but root and the user of the plugin may be able to write it**, nor any
  folder above it, or it is not loaded. It is the rule of the
  [PKCS#11 plugin](0035-the-pkcs11-plugin.md), whose code is under another licence: the
  lines are written again here.
- **The program adds it to `loaded`, with its SHA-256**, whatever the library says of
  itself. So `plugin.libraries_sha256` holds for it with nothing to do for its author.
- It is never unloaded: a library may have threads.

### 7. Secrets

- **What goes in is not copied**: keys and data are pointers to the `Secret` of the
  contract, which is erased when the call ends. The settings are copied once, to end
  in a zero, and the copy is erased when `open` returns.
- **What comes out is copied once**, into a `Secret`. An answer that is refused is
  erased too.
- **What the library copies is its own to erase.** The header and the guide say so,
  and nobody can check it.

## What cannot be done from C

- **A text with a zero inside.** A text in C ends there. A call with one is
  `UnsupportedParameters`, and does not reach the library: two identifiers could look
  the same.
- **To log through the program.** The contract has no log. The library writes to the
  standard error, where that of the program goes.
- **Another system than Linux**, as every plugin in a process.

## Consequences

- A change of the contract has one more place to go: the header, `boundary.rs` and
  the test that takes every field through C.
- The checker does not run from C: `kmipkit-server check-plugin` does it from outside,
  without the switch that takes the backend away.
- Who writes the library has all the keys, as any plugin
  ([`threat-model.md`](../threat-model.md)).
