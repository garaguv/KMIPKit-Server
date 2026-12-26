# 0067. The keys a backend had

**Status:** Accepted · 2026-12-26

## Context

A backend may have keys before this server: those of an HSM in use, those of another
KMIP server, or those of this one if its catalogue was lost. The
[comparison](0064-the-catalogue-and-the-backend-compared.md) says which they are, and
nothing could be done with them. The design asks to adopt them "keeping the
identifier if it can".

KMIP has no operation for it: *Register* and *Import* bring the value of a key, and
these must not leave. The contract has what is needed: `list_keys`, `describe_key`,
and labels the catalogue keeps apart from the identifier
([decision 0065](0065-import-and-export.md)).

## Decision

### Who, and how

1. **It is a command of whoever runs the server, not of a client**: `kmipkit-server
   key adopt`, on the status socket, whose permissions are those of the user of the
   server. A client that could adopt could take a key of anybody.
2. **The server that runs does it**, as the comparison. A plugin in another process
   takes one connection, and this one knows what its operations are making.
3. **It is a rehearsal unless it is told `--apply`.** The two run the same code and
   the same transaction, without the writes.
4. **It needs an owner, and one that is a client of the configuration.** An object is
   seen by who owns it. One of nobody would be lost, or everybody's.
5. **One transaction for each key, and no row of the journal**: only the catalogue
   changes. It looks for the reference of the key, and for an operation on its label,
   and writes the object and its audit line. The transactions are serializable: of
   two that adopt one key, in one server or in two, one is refused and looks again.
6. **An operation writes its row, with the label, before the backend has the key**. So
   the key of a creation or of an *Import* that is half way is found by its label, and
   is left out.

### What the object says

7. **The state is told, and never guessed.** If the backend keeps *State* it is that
   one. If not, whoever runs the command says it: *Pre-Active*, *Active* or
   *Deactivated*. NIST SP 800-57 says what each may do, and a key that is *Active* by
   default would be one that somebody retired. A compromise is said by a *Revoke*,
   which has its reason and its date.
8. ***Initial Date* is now**: "The date and time when the Managed Object was first
   created or registered at the server". *Original Creation Date* only if the backend
   keeps it. No *Activation Date* is made up for an *Active* key.
9. ***Always Sensitive*, *Never Extractable* and *Fresh* are false unless the backend
   says they are true.** The first two say what "has always been", and this server does
   not know. False is the answer that promises nothing.
10. **What restrains a key is kept or the key is left out**: its mask, its dates and its
    *Usage Limits*, with the count that is left. Any other attribute that cannot be kept
    is said in the line. Links are not taken: their objects are of the backend.
11. **Secret data and opaque objects are left out**: the contract does not say the
    *Secret Data Type* nor the *Opaque Data Type*, which are required.

### The identifier

12. **The label if it is one a KMIPKit-Server writes, the *Unique Identifier* of the
    other server, the label, a new one**: the first that is free and that a client could
    give in an *Import*. The first is the case of a catalogue that was lost: its clients
    know their keys by it.
13. **The label stays as it is in the backend**, and the catalogue keeps it if it is not
    the identifier. To change it would be a change in two places, for nothing.
14. **The names are those of the backend, or the label.** A *Name* is of one object, so
    one that is taken is left out and said. The key is adopted all the same.

### A pair

15. **A public key is linked if a signature proves it.** The private key signs a text
    that says what it is for, with a random part, and OpenSSL verifies it in the server
    with the public key the backend says. NIST SP 800-57 part 1, section 7.1, allows a
    proof of possession also to a key that is not active yet. It is not asked of one that
    is *Deactivated* or *Compromised*, that may not sign, or whose uses are counted. Then
    the private key is adopted alone.
16. **It is one transaction for the two objects**, or a cut would leave a link to nothing.

## What was left out

- **A state for each key in one run.** Whoever has keys in several states runs it once for
  each, with `--key`.
- **To adopt them by themselves when the server finds them.** Nobody would have said whose
  they are.
- **To give the object its past by hand**: the owner adds what KMIP lets a client add.
- **The proof of a pair that only decrypts.** It would encrypt with the public key and ask
  the private one to decrypt. It is to be done when somebody has such keys.

## Consequences

- The status socket, which only read, now can change the catalogue. It is still of the
  user of the server alone.
- A key that was adopted is this server's to destroy, and other programs may be using it.
- The comparison looks for a key by its label and by its identifier in the backend, and no
  longer shows as unknown one that an *Import* is making.
- The changes to the store are two reads, by label and by reference. The schema does not
  change.
