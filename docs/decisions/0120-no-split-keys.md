# 0120. No split keys

**Status:** Replaced by [0121](0121-a-key-in-parts.md) · 2026-12-30. What it says of parts with several owners still holds. *Create Split Key*, *Join Split Key* and the object *Split Key* are not offered. It says what they need, for whoever takes it up again.

## Context

A split key is a key in several parts, "each of which MAY then be distributed" to somebody else (KMIP 2.1, section 2.8), so that no one alone has it. *Create Split Key* makes the parts, and *Join Split
Key* makes the key of them (sections 6.1.10 and 6.1.27; the same in 2.0 and 3.0). With *XOR* all the parts are needed; with the three polynomial methods, some of them.

For this to protect anything in this server, three things have to be so:

1. neither a part nor the key is ever in the clear in the server, or in an answer;
2. each part is of another owner;
3. the key is made again only if each owner agrees.

## Decision

**They are not offered**: *Operation Not Supported*, and a *Split Key* is not registered nor imported. The first of the three can be had. The other two need this server to do what it promises not to do.

- **Whoever asks for a *Create Split Key* gets all the parts.** The request has no place to say whose each one is. The server would have to make objects in the name of clients that did not ask,
  by a rule of its configuration.
- **Whoever asks for a *Join Split Key* names all the parts.** If each is of another client, it names objects that it may not see, and here the answer to that is *Object Not Found*, whatever the
  operation. It is the wall that everything else stands on ([0014](0014-a-client-is-an-enrolled-certificate.md)).
- **KMIP has no message with which an owner agrees.** To *Activate* a part could be taken for it, and no other client or server would understand it so.

With all the parts of one owner, both operations are easy, and are worth nothing: one client has the key, with more steps. A page that said "split key" of that would be believed.

## What it would take

It is not impossible. This is what was thought of, and it would need the two exceptions above to be accepted first:

- *XOR* alone, with as many parts as the threshold, from 2 to 9. The backend makes each part as a key of its own, at random, so the key that they make was never anywhere. A key that is there already is not
  split: who had it has it.
- The configuration file says who creates and joins, and who has each part; and no one is in both lists.
- A part does nothing. It leaves only wrapped, in a key block of X9.143 whose version says that it is a part (`c1` to `c9`), under a key of its owner that is trusted.
- A call more in the contract, which joins keys that are in the backend, and refuses equal parts.
- The polynomial methods need the parts, or the key, in the clear in whoever computes them, and few devices do. They would stay out.

## What there is instead

To take a key to another place in the custody of several people, wrap it under a key that the device of the other side made from their components: that ceremony is of the devices, and
no part passes through here. To need two people for something in this server, give the permissions to two clients: whoever [trusts](0110-contract-0-5-and-keys-that-leave-wrapped.md) a key to wrap others is not whoever takes them out.
