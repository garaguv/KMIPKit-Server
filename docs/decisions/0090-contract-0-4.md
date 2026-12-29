# 0090. Contract 0.4: what a service that keeps keys for others asks

**Status:** Accepted · 2026-12-27. It follows the rules of
[decision 0009](0009-contract-0-1-is-closed.md).

## Context

The backends of contracts 0.1 to 0.3 were software, a PKCS#11 token and another KMIP
server. Prototypes of plugins were then written for services that keep the keys of
others behind an interface of their own: they charge for each request, count them, fix
what a key is for when they make it, and erase it days later. The contract served, and
each prototype wrote down what it lacked or had wrong. None was tried with the service
itself: they were written from its documents.

A thing is in 0.4 if a backend needs it and nothing that is there does it. One that two
backends asked for, each by itself, weighs more than one that one did.

## Decision: what is corrected

1. **`max_message_bytes` counts the data and the additional data, and nothing else.**
   `checked` counted the IV, the tag, the signature, the MAC and the public key too. The
   request to decrypt has an IV and a tag that the one to encrypt had not. So what was
   encrypted within 28 bytes of the limit **could never be decrypted**, with any backend
   that has a mode with a tag; and what was signed there could not be verified. Now data
   that was taken is taken back.
   A backend behind a protocol that limits the whole message has the same fault by itself,
   and its plugin has to say less. The KMIP bridge did not: the new check found it, and its
   default is 1 KiB lower.
2. **An answer of `crypt` that does not fit is `NoSpace`, and not `Internal`.** Padding
   makes data grow. Nothing was changed, and the client is told that it is a limit.
3. **A key that waits to be erased is answered `Scheduled`, with its date, each time it
   is destroyed.** The contract let a plugin answer `Now` to a repeat. The journal repeats
   a destruction whose answer was lost, and the audit trail would say that the key was
   gone. The date is what the backend says: whoever runs it may erase the key sooner, or
   bring it back, and the object stays *Destroyed*
   ([0087](0087-a-backend-that-erases-later.md)).

## Decision: what is added

4. **`CreateKey::parameters` and `ImportKey::parameters`**: the KMIP *Cryptographic
   Parameters* the client gave the new object, all its values. They are for a backend
   that fixes the mode, the padding or the hash of a key when it makes it, and for one
   whose keys have a single use by TR-31, which KMIP calls the *Key Role Type*. Those of
   a private key are settled by the server, as those of a call are
   ([0032](0032-contract-0-2.md), point 4). The rule for such a backend is **never against
   the client; in its silence, what the operator chose**:
   - What the client said is what the key is made for, or it is not made.
   - Most clients say nothing when they create. Of the mandatory test cases of the KMIP
     profiles, 8 of 25 *Create* have *Cryptographic Parameters* and none of 3 *Create Key
     Pair* do, in 2.0, 2.1 and 3.0 alike. For them the plugin takes the way that its
     operator wrote in its settings. One with no such setting refuses: the choice is of a
     person, and not of the code.
5. **`KeyFacts::parameters`: the only ways a key can be used in, if the backend fixed
   them**, whoever chose them. The server keeps them with both halves of a pair, and refuses
   another way before it calls the backend and before it encrypts or verifies with the public
   key by itself. A key that was made for another way than the client said is not kept.
   - **Where the client reads them.** Not in *Cryptographic Parameters*: in KMIP 2.0 and 2.1
     (table 60 of both) and in 3.0 (table 94) that attribute is "Initially set by: Client" and
     "Modifiable by server: No". They are in an attribute of the server, with the *Vendor
     Identification* `y`, which KMIP gives to those that a server creates and no client
     changes, and the name *Fixed Cryptographic Parameters*. The error names it.
   - The client may still set or change *Cryptographic Parameters*. It is what a request with
     none is done with, and it changes nothing of the key.
   - The comparison looks at what both say. The label of *OAEP* and the length of an IV do not
     tell two ways apart.
6. **`Capabilities::oaep`: the ways the backend undoes RSA with *OAEP*, if not all.** It is
   the one place where the refusal of the backend comes too late. The server encrypts with
   the public key by itself ([0079](0079-hash-random-and-rsa-that-encrypts.md)), so by the
   time the backend says that it does not decrypt so, **the data is lost**. And it is easy
   to get there: KMIP makes the mask with SHA-1 when nobody says it, and four of the
   backends that were looked at have only one hash for the data and for the mask.
7. **`Capabilities::limits`: the calls that take less data than the others.** Two backends
   take 4 or 8 KiB to encrypt and more to sign or to make a MAC. With one number, a plugin
   says the smallest and refuses what its backend would take, or says the largest and the
   checker cannot know. A call that is not there has `max_message_bytes`, as before.
8. **`Capabilities::makes_iv`: the modes in which the backend always chooses the IV.** Two
   backends take none from a client in AES-GCM. A refusal is not enough: the plugin may
   only say `UnsupportedParameters`, which does not tell the client that the same request
   without its IV would work. The server knows it before it calls, and says so. The *Result
   Reason* is *Unsupported Cryptographic Parameters*, "valid in the specification but
   unsupported by the Server": KMIP has none of its own for it.
9. **`Capabilities::identity`: which backend it is**, and the server keeps it. This one no
   backend needs to work, and all need for the day when something is wrong: the settings
   name another account, another cluster or a restored copy. Then every key looks lost. A
   *Destroy* finds no key, which is "gone already", and the client is told that a key was
   destroyed which is still in the first backend. The contract could not tell the two apart.
   - The server writes it in the catalogue the first time, and does not start with another.
     The message says both, and how to accept the new one: the setting `plugin.backend`
     with its name. A setting that names it, and not a switch: it accepts one backend and no
     other, and it can be written before the server starts, in a file that is reviewed. It
     changes nothing while another node runs, because an old file in one node would take the
     catalogue from the others. The audit trail has a line with the two names.
   - It is among the capabilities because a plugin process that comes back must have the same
     ones, so one that comes back with another backend is refused already.
   - The PKCS#11 plugin says the serial number of its token or its label, and the KMIP bridge
     the address of the other server, which is all there is to say. Both have a setting,
     `identity`, for tokens that share a label and for a server that has several addresses. The
     software plugin has its keys in the catalogue. **What a plugin says unless told is in
     catalogues, and is not to change.**
   - A plugin that stops saying it, because an older one was installed, is not refused. The log
     says that nobody looks.
10. **A `Cursor` has 16 KiB**, and had 4. The place to go on from that one service gives has
   up to 8.
11. **The identifier of a new key is promised to be a UUID as text**: 36 characters of
    `0` to `9`, `a` to `f` and `-`. It always was. A backend that takes few characters in a
    name can build one with it. The label of a key that the server did not make may be any
    text that `list_keys` gave.

## Decision: what is said, and was not

12. **A backend that is busy, or over a quota, is waited for by the plugin until the
    deadline, and then the answer is `NoSpace`.** The server gives the same for a call that
    finds no place in time: *Server Limit Exceeded* for the client, and the journal tries
    again. A kind of error of its own would change neither.
13. **`health` is asked every few seconds and need not cost a request.**
14. **`list_keys` has the keys the plugin made.** Those of others in the same backend are
    there only if a setting of the plugin says so: what is listed can be adopted, and then
    destroyed.
15. **`KeyNotFound` is a promise that the key is gone.** A backend with one error for "not
    there" and "not allowed" answers `Denied`.
16. **What a plugin has read it may keep**, to ask less, if losing it costs only time.
17. **A backend that has the hash inside, and signs only data, answers
    `UnsupportedParameters` to a digest.** The words allowed it, and the checker took it for
    a failure. It takes it now, with a note, as it does with long data.
18. **An attribute that the backend applies and cannot change is not in `keeps`.** The
    server then keeps a change of it alone.

## Decision: the server and the checker

19. **The server refuses to *Encrypt* with the public key of a pair in a way its private
    key does not undo**, by points 5 and 6. If a client brought the two halves apart, what the
    backend fixed is of the private one, and the server reads it there by the *Private Key Link*
    of the other. A public key with no such link is of nobody known, and nothing is refused.
20. **The PKCS#11 plugin and the KMIP bridge have a setting, `oaep_hashes`.** Neither a
    token nor another KMIP server says which hashes it has for *OAEP*.
21. **The checker uses the key the backend has.** Where there is no symmetric key, a check
    that needs one takes a private key and signs, and the report says so. It asks for a key
    to make a MAC with that use, makes a key for each way of use where the backend fixes
    it, and tries *OAEP* with no label where the backend takes none. It tries long data in
    each mode it knows, until one goes in pieces: it stopped at the first.

## What stays out

| What was asked | Why not |
|---|---|
| A kind of error for "busy" | Point 12 |
| A limit for each mode or algorithm | `NoSpace` of the backend tells the client the same, and nothing is lost: it is refused before it is encrypted. The checker looks for the most that is taken, and decrypts it |
| Which modes and hashes there are | Decided in [0009](0009-contract-0-1-is-closed.md), and it holds: but for *OAEP*, the refusal comes in time |
| A cursor for `find_key` | It breaks every plugin, and two backends need it: those that cannot look by label, with more than about a thousand keys in the account. The answer of a search that did not end is `Unavailable`, and the journal asks again without an end: only an empty answer uses up `journal.look_for_seconds`. With point 16 each try goes on from what the one before read, so it ends with any number of keys. The words say it now |
| In `supports`: a mode, a limit for a mode, "whole data only" | Known limits. Each is told by the answer: `UnsupportedParameters`, `NoSpace`, and `UnsupportedParameters` to the first piece. They come before anything is lost, and a plugin that answers so needs no change when the contract can say it |
| What a pair may do: sign, decrypt, both | `supports` says it already: `Sign` and `Crypt` of the class `Private`, each with its algorithm and its lengths. One key for both, where the backend makes it for one, is refused when it is made. The tests of a real plugin and the checker read it there |
| States of the backend | Two have "stopped" and "started", which are not those of KMIP. A key that somebody stopped answers `WrongState` when it is used, and the server keeps the states alone |
| A state for a new key | The bridge would save a call ([0037](0037-a-key-that-is-born-active.md)). None of the new backends has such states |
| A length that is not known | *Cryptographic Length* is mandatory in KMIP. The operator can know it: it is a setting of the plugin |
| Days before a key is erased, regions, tags, rings | They are of the account and not of the key: settings of the plugin |
| Wrapping and deriving | The server does neither |
| CMAC | The contract can say it: a `Mac` with an AES key and the mode CMAC. It is the server that makes HMAC alone |
| That a call is slow, or paid for | The server would do nothing with it. Points 12, 13 and 16 are what it can do: not to ask twice, not to ask for its health, and to let the plugin remember |
| `extractable` that tells "the client asked" from "nobody said" | A plugin that exports nothing makes no key that leaves, whatever is asked, and says it in the facts |
| **The name 1.0** | It is a promise not to break. The design asks first for a plugin written by somebody outside the project |

## What a plugin written before must do

- **In a process of its own, nothing.** One of 0.3, 0.2 or 0.1 is taken as it was, and a
  library in C with their headers too. The server encrypts with OAEP as before, and an old
  plugin goes on counting the IV and the tag, until it is compiled again.
- **To take a plugin to 0.4**, compile it with the new package. No call has changed. Then:
  - `max_message_bytes`: take out the room for an IV and a tag, if it had some. If the limit of
    the backend is of its whole message, say so much less.
  - `identity`: say which backend it is.
  - `oaep`, `makes_iv` and `limits`, if the backend does less than all. The checker asks for the
    first two where they are missing.
  - If the backend fixes how a key is used: read `parameters` in the two requests, and say the
    way in the facts.
  - If it erases later: `Scheduled` each time. If it has one error for "not there" and "not
    allowed": `Denied`.
  - What cleans up after a checker that was cut looks for identifiers that begin with
    `c4ec4ec4-`, and no longer with `kmipkit-plugin-check-`.
- A plugin of 0.4 lists 0.4 alone, and an older server does not take it, with both versions
  in the message ([0032](0032-contract-0-2.md), point 10).

## Alternatives rejected

- **To refuse every creation in which the client says no way of use.** It was in the first
  draft. Such a backend could make no key for an ordinary client.
- **To say that a backend fixes the way in `keeps`, and the way in `kept`.** *Cryptographic
  Parameters* would then be two things: what the client wrote, and what the backend chose.
- **`oaep` alone, or the facts of each key alone.** A backend that has the same limits for all
  its keys says them once. One that makes each key for a way says it of each.
- **A `Support` with parameters.** It could say all of points 5 to 8, and a plugin would
  have to say all its modes to say one thing.
- **To count the IV and the tag in both directions**, so that less is encrypted. What is
  encrypted without additional data can be decrypted with none, and the server would have
  to know how large the tag will be.

## Consequences

- A client that encrypts with the defaults of KMIP is refused by a server whose backend has
  one hash for both, and told which to say. Before, it lost its data.
- A plugin whose backend lacks a way of *OAEP* and does not say so fails check 12, and one
  that fixes how a key is used and does not say it fails check 6 or 12.
- *Re-key* asks for the new key with what the client said of the old one. If it said nothing,
  the new key is made for what the operator has written now, which may be another way.
- An object that is exported has the attribute of the server, and *Import* refuses it: it takes
  nothing with the *Vendor Identification* `y`, as no operation of a client does. Whoever
  imports the object takes the attribute out.
- The checker makes a few more keys, and encrypts once as much as the backend takes.
