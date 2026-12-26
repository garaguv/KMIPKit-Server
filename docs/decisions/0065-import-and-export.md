# 0065. Import and Export

**Status:** Accepted · 2026-12-26

## Context

*Export* gives an object with all its attributes and *Import* takes one, with the
*Unique Identifier* and the attributes the client gives (KMIP 2.0, sections 6.1.18
and 6.1.24; 2.1, 6.1.18 and 6.1.25; 3.0, 6.1.24 and 6.1.31). Of an *Import* the
text says that the rules "Initially set by" and "When implicitly set" are not
enforced, "as all attributes MUST be set to the supplied values rather than any
server generated values", and that with *Replace Existing* "any existing object
with the same Unique Identifier SHALL be replaced".

It says no more. Three things follow from it that no other operation has:

- The identifier is the client's, and until now it was also the label of the key
  in the backend, which the journal looks for and destroys
  ([decision 0017](0017-the-journal-and-the-gate.md)).
- The object may have a past: a state, dates, a use of its limits.
- A replacement destroys a key and makes another under one identifier.

No mandatory case of the OASIS profiles this server is played with uses them.
Of the cases that do, played by hand: in KMIP 3.0 TC-IMPEXP-1 to 4 pass. In 2.0
and 2.1 the same four carry the dates of a day in 2018, which no server answers;
with the date of today they pass, but TC-IMPEXP-3 of 2.0, which has a *Short
Unique Identifier* written in it. TC-IMPEXP-5 fails in the three: its *Export* is
of a certificate this server registered, and a *Register* here does not give it a
*Cryptographic Algorithm*.

## Decision

### The label

1. **The label of an imported key is a random UUID of this server, always**, and
   the catalogue keeps it beside the object: `objects.key_label`, empty when the
   label is the identifier, as of every object that was not imported. The contract
   of the plugins does not change: to a plugin it is a name like any other.

   Why. If the client chose the label, an *Import* with the label of a key that is
   in the backend and not in the catalogue would fail, and its undoing would find
   and destroy that key, which is another's. And with labels a backend refuses a
   second key with the same one, so the old key of a replacement would have to go
   before the new one came: a cut between the two would leave neither.
2. **Everything that says something of a key to the backend uses that label**:
   the uses of the key, *Get*, *Destroy* and *Obliterate*, the changes of state and
   of attributes, the task that settles the journal, and the comparison with the
   backend ([decision 0064](0064-the-catalogue-and-the-backend-compared.md)), which
   looks for the object of a key it does not know by that label. The row of the journal has
   both, the identifier and the label. A *Re-key* tells the backend nothing of the
   old key, and its new one has its identifier as its label. The audit trail says
   the identifier alone, which is the name a client knows.
3. **Data in several requests is of a key and not of an identifier.** What began
   with the old key does not go on with the new one.

### The replacement

4. **The new key is made beside the old one, and one transaction changes the
   object from one to the other**: it closes the row of the *Import*, writes the
   object and its line, and opens a row of a new kind, `replace`, for the old key.
   Then the old key is destroyed. Before that transaction the old object is as it
   was; after it the new one is whole, and the client is answered success also if
   the old key is still to be destroyed.
5. **An object in any state is replaced**, also one that is *Active*: "any existing
   object". Its owner stays. The type may be another. Its names are free for the
   new one.
6. **It takes the permission `Destroy` too**, unless the old object is destroyed:
   without it `Import` would be a way to destroy keys.
7. **An object the client may not see is *Object Already Exists***, with *Replace
   Existing* or without it. It tells a client that the identifier is taken, which
   cannot be refused without saying it.
8. **The audit trail** has the line of the *Import*, which says that it replaced an
   object, and one more when the old key is gone.

### What the object has

9. **What the request gives is what the object has. What it does not give, the
   server sets as in a *Register***. So nobody has to know the attributes of this
   server to bring a key.
10. **What can be seen in the object is held to it**: the algorithm, the length,
    the curve, the format of a key, the *Digest* of a hash and a format the server
    computes, and what is said of a certificate. The "supplied values" cannot make
    a key of 128 bits one of 256. Another hash, or another format, is the word of
    the client. The *Key Format Type* of a certificate may be X.509, or Raw as in
    the test case TC-IMPEXP-5.
11. **What cannot be true together is refused**, *Invalid Attribute Value*:
    *Always Sensitive* without *Sensitive*, *Never Extractable* with *Extractable*,
    a count of the *Usage Limits* over their total, *Active* with an *Activation
    Date* to come.
12. **The *Protection Storage Mask* is that of this server.** It is accepted, and
    the object says where the key is now. The specification would have the value of
    the other server, which would be false. The *Object Class* is *User* or it is
    refused.
13. **An attribute this server does not keep is refused**, as everywhere
    ([decision 0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md)):
    an object that arrived without one of its attributes would not be the same.
    The reason is *Feature Not Supported*: *Unsupported Attribute* is not in the
    table of errors of *Import*.

### The state

14. **An object may come *Pre-Active*, *Active*, *Deactivated* or *Compromised***,
    and what its key may do then is what
    [decision 0028](0028-a-key-that-is-not-active.md) says, which follows NIST SP
    800-57: a key that comes *Compromised* protects nothing.
15. **A sign of a compromise without the state *Compromised* is refused**: a key
    somebody else may have does not come in as a good one by mistake. If the state
    comes without a *Compromise Date*, it is now.
16. **One that is destroyed is refused.** There is no key to keep.
17. **A backend that keeps *State* is told of it in the creation**, as of a key
    that is born *Active* ([decision 0037](0037-a-key-that-is-born-active.md)):
    *Activate*, or *Activate* and *Revoke*, or *Revoke* for a compromise. The dates
    it cannot be given are refused as there, unless the object is *Deactivated* or
    *Compromised*, which no date moves.

### What is refused besides

18. **A key that is wrapped**, whatever the *Key Wrap Type*: *Feature Not
    Supported*. The specification has the server unwrap it or "store the object as
    provided". This server unwraps nothing yet, and a key it cannot use nor check
    is not kept.
19. **An identifier** that is empty, has more than 1024 bytes or a control
    character is *Invalid Field*: it goes to an index, to logs and to the audit
    trail.

### *Export*

20. **The rules of *Get***, its formats too. *Sensitive* and *Not Extractable* are
    not in its table of errors, so they are *Permission Denied*, with a message
    that says why.
21. **It does not change *Fresh***, which is of *Get* alone (2.1, section 4.24).
    It leaves its object as the *ID Placeholder*, in the three versions.
22. **A destroyed object** is given without its key material. For that, what
    *Destroy* leaves in the catalogue is now the form of the object, emptied. Before,
    it was nothing of a public key or of a certificate.

### The permissions

23. **`Import` and `Export`**, each by its name. An *Import* makes a past nobody
    here saw, and an *Export* is a copy meant for another server: neither comes
    with *Register* or *Get*.

## Alternatives considered

- **To refuse an identifier that a key of the backend has as its label.** The look
  and the creation are two calls, and another could come between them.
- **To destroy the old key first.** A cut leaves the client with no key, and it is
  the one that was in use.
- **To keep the reference of the old key in the journal.** It would let the task
  destroy it in a backend that has no labels. Those are the exception the journal
  has already, and a reference may hold a wrapped key.
- **To keep the key of a *Replace Existing*, retired.** Nothing would name it.

## Consequences

- Schema change 7. An older server does not open the catalogue after it.
- Who looks for an imported key in the backend by hand needs its label, which is
  in the catalogue ([`catalogue.md`](../catalogue.md)).
- `tests/import.rs` has all of this in the three versions, with each write of the
  catalogue and each call to the backend cut in turn, and `tests/bridge.rs` repeats
  the cuts with a KMIP server behind.
- The *Lease Time* an *Import* gives is the longest a *Check* allows for that
  object, also if it is longer than the setting of the operator.
