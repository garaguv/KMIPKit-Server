# 0087. A backend that erases later

**Status:** Accepted · 2026-12-27

## Context

- Some backends do not erase a key when they are asked. They stop it at once and erase it
  days later, and until then somebody with access to the backend may bring it back.
- The contract has had `DestroyKind::Scheduled` and `Destroyed::Scheduled` since 0.1, and
  says that the server accepts them only if its configuration allows it. There was no
  setting, so with such a backend no key could be destroyed through KMIP.
- KMIP says of *Destroy* that the material "SHALL be destroyed or rendered inaccessible"
  (2.0, 2.1 and 3.0, the same words). A key that is stopped and waits is inaccessible to
  whoever uses it through the server. It is not to an administrator of the backend.

## Decision

1. **`plugin.may_destroy_later`, `false` by default.** Without it all is as before:
   *Destroy* is not offered, and *Query* does not say it. The standard allows it, but
   someone who reads "destroyed" may count on the material being gone, so it is the
   operator who says yes.
2. **With it, a *Destroy* is any other**: the same row of the journal, the same steps, the
   same states, and the catalogue forgets the reference of the key. If somebody brings the
   key back in the backend, the object stays *Destroyed*.
3. **The line of the audit trail says when**, in the text of its outcome, as the backend
   said it. The schema does not change. If the task of the journal is the one that
   finishes, its line has the date too. The date is said of any backend that answers
   `Destroyed::Scheduled`, also of one that did not declare it.
4. ***Obliterate* is not offered, with the setting or without it.** The words of *Destroy*
   are not said of it. It removes the object, which is the one thing that says that there
   was a key, while the key is still there.
5. **The fake backend answers `Destroyed::Scheduled` if it declares it.** It answered
   `Destroyed::Now` whatever it declared. The contract does not change.

## What was left out

- An attribute with the date, for the client. KMIP has none for it, and one of ours would
  be read by nobody.
- Bringing a key back through KMIP. No operation leaves *Destroyed*.
- Asking the backend, when the date has come, whether the key is gone.
