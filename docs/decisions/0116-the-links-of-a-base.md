# 0116. The links of a base that derives many keys

**Status:** Accepted · 2026-12-30. It changes point 15 of [decision 0115](0115-derive-key.md).

## Context

*Derive Key* wrote a link in the new key, to its base, and another in the base, to the new key. An object has as many
attributes as `objects.max_attributes`, 1000 if nobody says another. So a base of cards or of terminals stopped at the
thousandth, and each derivation read and wrote all the links of the ones before.

KMIP says that the server "SHALL create" both links (2.1, section 6.1.14; 3.0, 6.1.19). It says too that no object has to
have one, and that the server may change them.

## Decision

1. **A key that was derived always says its base**, with *Derivation Base Object*. All the keys of a base are found with a
   *Locate* by that link, a page at a time, however many they are.
2. **A base has links to the first 100 keys that were derived from it**, and to no more. It is not written after that.
   - If a link is deleted, the next key takes its place.
   - If the base has no room for one link more, by `objects.max_attributes` or by `objects.max_attribute_bytes`, it has none, and the
     key is derived.
3. **It is no setting.** Who needs all of them searches, which was the only way to be sure before too: a client may delete a link.

## Alternatives rejected

- **No link in the base.** Most bases have a few keys, and the standard asks for it.
- **The last 100.** Every derivation would go on writing the base, and two at the same time would wait for each other.
- **To read them from the keys when somebody asks for the attributes of the base.** The answer would have no limit, and *Locate* has
  pages.

## What follows

- A base that was destroyed meanwhile still undoes the new key, though nothing is written in it.
- To count what was derived from a base, count what *Locate* finds.
