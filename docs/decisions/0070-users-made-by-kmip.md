# 0070. Users made by KMIP

**Status:** Accepted · 2026-12-26

## Context

KMIP 3.0 has *Create Credential*, *Create Group* and *Create User* (sections 6.1.9,
6.1.10 and 6.1.13). Six mandatory cases of its Baseline profile use them, BL-M-15-30 to
BL-M-19-30 and BL-M-21-30: they enter with the user `administrator` and the password
`password`, and make one of each.

The draft says how they are asked for, and that a user, a group and a credential are
*System* objects (section 2.1). It does not say who may make them, what a user that was
made may do, whether a group gives anything, nor what happens to a user whose credential is
destroyed.

Until now a user is written in the configuration file
([decision 0062](0062-the-identity-of-the-clients.md)), and so is every permission.

## Decision

### Who makes them

1. **It is off.** A client has the operations if its block in the file has `kmip_users`,
   and they are among its `operations`. Otherwise the answer is *Operation Not Supported*,
   and *Query* does not say them. *Query* says them, and the object types, in KMIP 3.0 alone.
2. **Only a user written in the file makes, sees and destroys them.** `kmip_users` in a
   client with no `users` is an error of the file. There is no first user who arrives and
   becomes the administrator. And a client with no users is asked for no password: a user
   it made could leave its own out, and be the client.
3. **A user that was made never makes another**, whatever its group. A group with one of
   the three operations is an error of the file.
4. **What is made belongs to the client that made it.** Another client does not see it, and
   its users are not found there.

### What they may do

5. **KMIP gives no permission. The file does.** `kmip_users.groups` says what the users of
   the group with that *Name* may ask for. A user may what is written for any of its groups,
   and of that only what its client may. A user with no group, or whose groups are not in
   the file, may do nothing: *Permission Denied*, to *Query* too when it says who it is.
6. A group with an operation its client may not ask for is an error of the file.
7. The objects a user sees are those of its client, as those of a user of the file.
   *Group Link* on a key, which the draft has for keeping objects apart by group, is not taken
   for that.
8. The special permission of decision 0028 is not for them.
9. **The user of the file can give what is written for the groups, and no more.** So the
   administrator of the server decides what can be given out before it is.

### Who one is

10. A credential is a password or an X.509 certificate. The other types of the draft are
    *Feature Not Supported*.
11. **A password comes in the clear, inside TLS, and the server salts it**, with the
    `PasswordHash` of the users of the file and its least length. One salted by the client is
    refused: its cost and its salt would be of whoever sent it.
12. A user has one credential or more, as table 3 of the draft requires, and **needs all the
    kinds it has**. With a password alone it comes on the enrolled certificate of its client.
    With a certificate, on a connection of its own. With both, both. A credential in a request
    that has nothing to compare it with is refused, as decision 0062 has it.
13. A user has one password at most. Two would be two ways in with one name.
14. **A credential is of one user, and a certificate is a credential once** in all the
    clients. If what is looked for is of two users it is nobody's.
15. **The file wins.** A certificate it enrols or denies is what it says. A name one of its
    users has is refused in *Create User*; and one that is written later is the one that is
    looked at.
16. Wrong passwords are counted, waited for and answered as decision 0062 says. A name that is
    no user's is compared with a hash all the same.

    What is left: a name that is made costs some questions more to the catalogue than one that
    is not. Beside the hash that is little, and whoever measures it already has a
    certificate of the client.
17. **The catalogue is asked in each request**, and the door keeps no copy. A user that was
    destroyed is nobody from its next request on, on the connections it has.

### Where they are

18. **They are rows of `objects`**, with their attributes in `attributes`. The schema does not
    change. Their owner is `(users) ` and the name of the client, which no client may be
    called. Every operation looks for the objects of the owners a client may see, and that is
    never one: so *Get*, *Export*, *Obliterate* and those that change an attribute answer
    *Object Not Found*, and so will an operation that is added. *Locate*, *Get Attributes*,
    *Get Attribute List* and *Destroy* are named one by one as those that do find them.
19. **The hash of a password is in the public part of its row**, which had nothing secret until
    now. It is in no answer: no operation reads it to a client. It is as secret as the file that
    has the others, and so is a copy of the catalogue. *Destroy* takes it out.
20. **One transaction makes each, with its line of the audit trail**, and one destroys it. The
    backend has nothing of them, so there is no row of the journal: a cut leaves all or
    nothing.
21. The line has the client, the user of the file and the identifier of what it made. In a
    batch with *Undo* they can only be the last item, as what cannot be undone.

### How they are undone

22. ***Destroy* of the user first, and then of what it has.** A credential or a group a user
    has is refused, *Permission Denied*: a user with a certificate and a password that lost
    one of the two would come in with the other alone.
23. **They are not changed.** Another password or another group is another user. Taking the
    attributes of a user would need rules for each of them, and what the profile asks for
    does not have it.
24. A name is free again once what had it is destroyed.

### Interop

25. A request of nothing but *Query*, *Discover Versions* and *Interop* needs no credential.
    The cases send the marks of *Interop* with none, and a mark changes nothing. The permission
    is still needed.

### The lab

26. The lab has one more client, `administrator`, with the user and password of the cases, and
    `kmip_users` with no group. **That password is in the code of the lab and nowhere else**: a
    server that is not a lab has no user until its file has one. The six cases are played with
    that client.

## Alternatives

- **The first user who arrives is the administrator.** Whoever is first may be anybody.
- **A permission of the client is enough to make users**, with no user in the file. The key of
  a client is in a program: whoever has it would make users that stay after the key is
  changed.
- **A group of KMIP gives a permission**, by an attribute or a name with a meaning. Then
  whoever writes groups writes permissions, and the file no longer says who may do what.
- **Tables of their own.** Four more, with their questions and their schema change, to keep
  what `objects` and `attributes` keep; and *Locate* and *Get Attributes* to be written twice.
- **A copy of the users in the door, read now and then.** Faster, and a user that was destroyed
  would still come in for a while.

## Consequences

- A client that uses them asks the catalogue some questions more in each request, and one that
  does not asks none.
- The copies of the catalogue have hashes of passwords, and
  [`catalogue.md`](../catalogue.md) says so.
- A user that was destroyed keeps its row and its attributes, as a key does, and nothing takes
  the row out: *Obliterate* does not find it.
- A catalogue restored from a copy brings back the users destroyed since.
- *Login* and *Logout*, roles, and approval by several people are not here.
