# 0121. A key in parts, all of who asks for them

**Status:** Accepted · 2026-12-30. It replaces [0120](0120-no-split-keys.md), which left *Create Split Key*, *Join Split Key* and the object *Split Key* out.

## Context

KMIP has the three since its version 1.0, and other servers and devices have them. 0120 left them out because they do not give what their name promises unless each part is of another owner, and in KMIP whoever asks for them has them all.
That is still so. But the parts serve for something else: **to take a key to another place, or to keep it, in pieces that travel apart**, each under another key and by another way.

## Decision

**They are offered as the standard says, and nothing is added to them.** All the parts are of the client that asks, as any object that it makes. There are no custodians, no approval and no exception to who sees what. The
page says so at its beginning: **with this alone the key is not shared among people**. What does it is to send each part, wrapped, to another place.

1. **By exclusive or alone.** The *Split Key Threshold* is the *Split Key Parts*, from 2 to 9: with *XOR* they are "identical" (KMIP 2.1, section 13.1), and a key block has a digit to say which part it is. The polynomial methods are
   *Feature Not Supported*: they need the parts, or the key, in the clear in whoever computes them, and few devices do.
2. **The key is new, and nowhere until it is joined.** The backend makes each part at random, as a key of its own. A *Unique Identifier* of a key that is there is *Feature Not Supported*: whoever had it whole would have it still.
3. **A part does nothing but to be joined.** It is of a type of its own, which no other use of a key takes. Its *Cryptographic Usage Mask* and its key block say what its key will do.
4. **It leaves and comes in a key block alone**, whose *Key Version Number* says which part it is, from `c1` to `c9`, as ASC X9.143 has for a component; and is *Sensitive*. A block with such a number is not taken as a whole key, nor another as a part. A part that is over does not leave.
5. **To join takes all the parts of one key, each once**, *Active*, of who asks, with the same algorithm, length, use and *Exportability*. The key has those, and a request that says others is *Invalid Attribute Value*: a device may be unable to change them.
6. **One more call in contract 0.5, `join_key`**, which a backend declares for the keys that it joins. With a backend that does not, neither operation is offered: nobody has parts that could not be joined.

## Decision: what the server remembers

The facts of [0118](0118-what-is-held-of-keys-and-certificates-that-went-out.md) are of the bytes, and stay when the objects go. So are these:

7. **A part is of one set, for good.** Those that are made together are, from the start; of those that come, the ones that are joined first. Whoever brought a part that they know, in the place of another, would have keys that differ from the first in what they chose, and use them to find it.
8. **A set makes one key, for one thing**, however many times it is joined: with one use, which is that of its parts, and either *Extractable* or not. And it is one base of what is derived, as any key that comes back ([0115](0115-derive-key.md), point 11).
   - **And a key is of one set.** With a backend that gives a fingerprint, the same key in other parts is refused, also when the first ones and the key are destroyed: by other parts it would have another use. To share a key again, make another.
9. **Two parts with the same bytes are refused**: they cancel each other. The parity of 3DES does not count.
10. **What was compromised is not joined again**: neither a part nor the key that they made, whatever became of its object. A copy of the key that left and came back, in any way, is known by its fingerprint and counts too. With a backend that gives none, a copy is another key; and so is, with any, an object with the same bytes that was here before the key was joined.
11. **The key has what is known of its parts**: *Never Extractable* and *Always Sensitive* only if they all were, and `CameAs` if somebody brought any.
12. **A part is known by the fingerprint that its backend gives** or, with none, by its check value and its owner. Another client of the tenant may have a part with the same few bytes, by chance or because it looked for one, and what it does with it is of its own. If two parts of one client share it, those that were being made are
    undone, and the client asks again. A backend that gives neither makes no parts, and takes none.
    - **It opens no second use.** Two clients that bring the same part have each their key, and what it is for is in the key block, which neither can change. What is lost, with such a backend, is that a part of one is not seen to be that of the other: rules 7, 9 and 10 hold for each client and not between two of them.
13. **Who joins may say which key it is to be**, by its `KeyCheckValue`, of three bytes or more. If the backend makes another, that one is undone, the parts are tied to nothing, and the answer is *Invalid Attribute Value*. Only the bytes that both give are compared: of what the client says beyond those of the backend, nothing is seen. The parts of two keys that somebody mixed would make a third, and each of them
    would be tied to it for good. The answer says no more than the attribute of a key that is joined, and each try makes a key in the backend and leaves its lines in the audit trail.

## Alternatives rejected

- **Parts of several owners**, with an approval of each. KMIP has no message for it, and it would take an exception to who sees what (0120 has the detail). To need two people here, give the permissions to two clients.
- **To mark the set in its parts, and not in what is remembered.** A part that left and came back would have no mark, and one that somebody brought could have any.
- **To let the *Threshold* be less than the parts.** With an exclusive or there is no such thing.
- ***Import* of a part.** *Register* brings it, and an *Import* would let whoever sends it say what a server says of it.

## What follows

- The parts are made one after the other within the time of one call, and all are kept or none is: the journal has a row for each ([`journal.md`](../journal.md)).
- *Create Split Key* takes no *Name*: a name is of one object. It is given to each part later.
- In KMIP 3.0 a part has the attributes *Key Part Identifier*, *Split Key Method*, *Split Key Parts* and *Split Key Threshold*, and the key a *Joined Split Key Parts Link* to each part. KMIP 2.x says the first four in the object, and has no such link.
- `key_facts` has a row more for each part, for each set and for each key that was joined.
