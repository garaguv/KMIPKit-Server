# 0091. A PKCS#11 library that is started again, and what else a token may lack

**Status:** Accepted · 2026-12-27. It replaces point 21 of
[decision 0035](0035-the-pkcs11-plugin.md), and adds to its points 5, 10 and 19. Points
13 and 14 go on with the list of [decision 0088](0088-tokens-that-do-less-or-choose-more.md).

## Context

The library of a token in the network may lose its connection, and then answer
every call with `CKR_CRYPTOKI_NOT_INITIALIZED` until the program calls
`C_Finalize` and `C_Initialize`. The plugin did that only when it was closed. It
looked for the token again in each call, and each time the library said the same:
the server had no keys until a person started the plugin again.

And the plugin answered that code as `Unavailable`, also from a function that
creates or destroys. `Unavailable` promises that nothing changed, so the journal
does not look for a key. If the connection fell when the token had made it, a key
was left that nobody would ever find.

Two more things that a token may not have came out of the same reading: PSS of a
digest, and the two attributes that say what a key was before.

## Decision

### When the library is started again

1. **At once, when any function of any call answers
   `CKR_CRYPTOKI_NOT_INITIALIZED`.** It is the only code of PKCS#11 2.40 and 3.1
   that says that `C_Initialize` is missing (section 5.1.6).
2. **After `restart_after_seconds` (30) in which no call gets a session**, whatever
   the library says. PKCS#11 has codes for a device that is gone
   (`CKR_DEVICE_REMOVED`, `CKR_TOKEN_NOT_PRESENT`), for one that fails
   (`CKR_DEVICE_ERROR`) and for an "unrecoverable error" (`CKR_GENERAL_ERROR`), and
   none of them says that a new start mends it. But of a token that comes back it
   says that "it may be necessary to successfully call `C_Initialize`" for the
   library to see it (section 5.5, `C_GetSlotList`). It is not done sooner: most
   libraries see it in the next call, which is faster and closes nothing.
3. **Never for a PIN the token refused.** Point 17 of decision 0035 stays: that PIN
   is not given again, and each call says why.

### How

4. **No call is in the library when it is finalized.** With another thread in it "the
   behavior of `C_Finalize` is nevertheless undefined" (section 5.4). From the moment
   the library is lost no call enters. Those that are inside leave by themselves.
5. **A call that arrives meanwhile does not wait.** It is `Unavailable` at once, and
   the health is `Down` with the reason. The server then closes its gate, asks again
   every few seconds, and settles its journal before a request reaches the plugin
   ([decision 0017](0017-the-journal-and-the-gate.md)). It needed no change.
6. **Every session is closed first**: those nobody uses, the one that keeps the
   login, and those of long data, which is lost. A library may give the number of an
   old session to a new one, and to close the old one later would close the other.
7. **The token is found as when it was lost before**, by its serial number or its
   label ([decision 0088](0088-tokens-that-do-less-or-choose-more.md), point 10). If
   it is another, the PIN is not given to it, no key is said to be gone, and the
   plugin goes on looking.
8. **A thread of the plugin does it, and not a call**: it may take longer than a call
   has. If it fails it is done again after 1, 2, 4 and 8 seconds, and then every 16,
   with a line in the log for each.

### A library that hangs

9. **A start has `restart_limit_seconds` (60), and then the process of the plugin
   ends**, with the code 75. So has the start of `open`: the process that comes after
   one that ended does it, and a library that hangs there again would keep the server
   from ever opening another. And so has the end of the library when the plugin is
   closed, for the same reason. In the time of a new start the calls that are inside must leave,
   `C_Finalize` and `C_Initialize` must answer, and the token must take the login.
   Nothing can stop a thread that is in C code, and while there is one inside, the
   library can never be finalized. So the only way on is another process. systemd
   starts it (`Restart=on-failure`, which the unit already had), and the server
   opens it and settles its journal, as with any plugin that falls.
10. **It ends with `_exit`.** `exit` runs what the library left to be done at the
    end, which may hang too. An abort may write the memory of the process, with the
    PIN in it, to a file. `_exit` does neither. Before it there is a line in the log
    that says why. `signal-hook`, which was in the build, has it as a safe function.

### What a failure promises

11. **In a function that changes the token, `Unavailable` is only for a code that
    says no to what was asked**: a handle of a key that is not good, nobody logged
    in, no more sessions. All the others that say that the library, the token, the
    session or the device is not there are `OutcomeUnknown`, and the journal looks
    for the key. Decision 0035 kept the promise for `CKR_SESSION_HANDLE_INVALID`,
    `CKR_TOKEN_NOT_PRESENT` and `CKR_CRYPTOKI_NOT_INITIALIZED`, which PKCS#11 has for
    what was so "at the time that the function was invoked". But section 5.1.8 says
    that a library "may not be able to make a distinction" between a token that went
    before the function and one that went during it.
12. **What each other answer promises was looked at too, and stays.** A code that
    refuses the mechanism, the template, the key or the data says that nothing was
    done: `C_GenerateKeyPair` "will never create just one key and return", and the
    same is said of the others that create (sections 5.7 and 5.13). So does
    `CKR_DEVICE_MEMORY`: the token has no room for it. A function that only reads
    changes nothing, whatever it says.

### PSS joined to its hash

13. **A token with `CKM_SHA256_RSA_PKCS_PSS` (or 384, or 512) and no
    `CKM_RSA_PKCS_PSS` signs data, and not a digest.** The plugin gives it the data,
    whole or in pieces, with a session of its own for long data. A digest that comes
    made is refused (`UnsupportedParameters`). A token that has both signs as before:
    point 10 of decision 0035 has one way for the three, and it is still better.

### A token that does not say what a key was before

14. **A key the token makes must say that it never could leave it**
    (`CKA_ALWAYS_SENSITIVE` and `CKA_NEVER_EXTRACTABLE`): that is point 5 of decision
    0035, and it stays. A token that does not have one of the two makes no key, and the
    error says which it lacks.
    - **`accept_unknown_key_history: true` takes such a key, if this very call made it.**
      The token must then say, after it is made, that it made the key (`CKA_LOCAL`), that
      it is sensitive and that it is not extractable. PKCS#11 lets nobody undo the last two
      (2.40, tables 25 and 27), and the plugin asked for them when the key was made, so
      from the three the two that are missing follow. But it is the token that has to keep
      that rule, and with the setting nothing would show that it did not. So it is off
      unless the operator says so.
    - **"No" is not "I do not have it".** A token that says false is always refused. So is
      one that has the attribute and does not say it: the plugin asks for each alone,
      because of several a token may give either code (section 5.7, `C_GetAttributeValue`).
    - **A key the plugin does not make is never taken from such a token**, with the setting
      or without it. One that is brought is refused. One that another program made is left
      out of the list of keys, so it cannot be adopted, and the log says how many were.
      Those the plugin made before stay in the list, by their `CKA_ID`: the catalogue has
      them, and without them it would seem that they are gone. A program with the PIN can
      give a key of its own a `CKA_ID` like those, and it passes for one of them.

## Consequences

- The server is without keys while the library starts, and no longer until somebody
  comes. What a client asked meanwhile fails, and it asks again.
- **A program that has this plugin compiled in ends with it.** The server of this
  repository does not: the plugin is always in a process of its own (point 1 of
  decision 0035). A vendor may build a program with any plugin
  ([decision 0074](0074-a-server-of-a-vendor.md)), and one that does so with this one
  loses its server when the library hangs. The alternative is a server that never
  has its keys again and says nothing else, with a thread of the library still in it.
- A library that hangs in a call, and never says to another that it is lost, is
  not seen by this: the call is not cut, as before.
- **What an outcome that nobody knows costs**, where the answer was "nothing changed"
  before:
  - A creation that made nothing is looked for until `journal.look_for_seconds` (300)
    and the time of its request (60) are over, less often each time. No client waits for
    it: nobody was told its identifier.
  - A destruction is asked again in the next pass, a few seconds later. Until then the
    object is held, and what is asked of it is refused, a *Revoke* for *Key Compromise*
    too.
  - A change of the uses of a key that did nothing would hold the key for the whole six
    minutes. **No client can ask for one**: KMIP says of the *Cryptographic Usage Mask*
    that a client does not modify it, and it is the only attribute that this plugin
    keeps. With a plugin that keeps one a client can change, a *Key Compromise* of that
    key would wait those minutes. That is of the journal, and not of this decision
    ([`journal.md`](../journal.md)).
- **A search that fails is `Unavailable`, whatever its code.** The journal takes
  `Internal` as the last word of the backend, and gave up a key because of one
  `CKR_GENERAL_ERROR` of a search. A search asks nothing that a token could refuse, so it
  can be asked again. The other functions keep their answers.
- The tests have a token in memory (`tests/shim/token.c`), behind the library that
  fails on purpose, so those of this decision run with no SoftHSM. The continuous
  integration also runs the journal with SoftHSM, and the library lost in each
  function that makes or destroys a key. **No library that does this was tried.**

- With `accept_unknown_key_history` the server says *Never Extractable* of a key all the
  same: it says it of every key that is not extractable, and the contract has no way to
  say that nobody can confirm it.

## Alternatives

- **To wait in the call until the library is there.** The client would see no
  failure if it is quick. But every place of the server would be taken by calls that
  wait, and one that changes something could reach its deadline half way.
- **To end the process each time the library is lost**, and never start the library
  again in it. Less code. But every use of the plugin would stop for the five
  seconds systemd waits, and a laboratory, where nobody starts it again, would be
  left without it.
- **To start it again for `CKR_GENERAL_ERROR` and `CKR_DEVICE_ERROR` too, at once.**
  Tokens give both for one call that went wrong, with the others working.
