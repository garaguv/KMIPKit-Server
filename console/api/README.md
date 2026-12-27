# The API of the console

What the page of the console asks the server, and what it is answered. **The page and the server are both built from
here**: a change of the API begins in this folder. The reasons are in
[decision 0101](../../docs/decisions/0101-the-api-of-the-console.md), and those of the calls of KMIP in
[decision 0103](../../docs/decisions/0103-kmip-from-the-console.md).

| File | What it is |
|---|---|
| [`openapi.yaml`](openapi.yaml) | The contract, in OpenAPI 3.1. Its head has what holds for every call: errors, pages, times, secrets |
| `examples/v1/` | The answer of each call that goes well, at the path of the call |
| `examples/problems/` | Some errors, each by its `code` |
| `examples/kmip/` | Other answers of `sendKmip`, for the tests: a *Get* that is refused |

The examples were made once by a script that is not here, and are edited by hand from now on.
`v1/configuration/description.GET.json` is more than an example: it is the text of
every setting, which the server has to give, and changes with
[`configuration.md`](../../docs/configuration.md).

`v1/kmip/description.GET.json` has nine operations of KMIP 3.0 and all they are made of. It was read out of the source of
`kmipkit`, at the commit that `Cargo.toml` names. The server gives every operation it performs.

**For the page in other languages**: what is translated is found by a name (the `code`, the `id` of a setting, a value of
an `enum`), and what is a `Sentence` is not translated. The head of `openapi.yaml` says which is which.

## The mock

For development and tests, `vite` answers `/api/v1/…` with these files.

- `GET /api/v1/objects/6f0c…` is `v1/objects/_id.GET.json`: a segment that begins with `_` takes any value. The query is
  not looked at, so every list has one page.
- The status is 200, but for `POST` of `audit/verification`, `comparison/run` and `adoption`, which is 202. A problem has
  the `status` it says, and `application/problem+json`.
- `POST /api/v1/kmip` is answered `v1/kmip.POST.json`, whatever the message says: the answer of a *Create*.
- **It keeps in memory whether somebody has signed in, and starts with nobody.** Until then every call is
  `problems/not_signed_in.json`. `POST /api/v1/session` with any user and password signs in, and answers
  `v1/session.POST.json`. `DELETE /api/v1/session` signs out: 204, with no body and no file.

## How it is checked

`npm run check:contract`, in `console/`, which `npm run check` and the CI run too. It refuses:

- A document that is not valid OpenAPI 3.1, or that names a schema it has not.
- A call with no example, an example of no call, or one that does not fit. Every object is closed for it, because a field
  with a misspelt name fits an open one.
- A code of an error that is in the table of the head and not in `Problem`, or the other way round; a schema that nothing
  uses; a text for a person that does not say it is a `Sentence`.
- Two settings with one `id`; one that needs what is no setting, or whose `page` is not in `docs/`; a default out of its limits.
- A configuration of the examples that its description does not take: the kind of each value, its limits, what is required,
  and a secret in sight.
- A description of KMIP that names what it lacks; the attributes of the object of the example and the answer of the *Create*,
  if they cannot be read with it.

[`check-contract.test.ts`](../scripts/check-contract.test.ts) breaks the contract in each of these ways, and fails if one is
not found. **When you add a rule, add how it is broken.**

What nothing here checks is that the description has every setting that `config.rs` takes, with its limits and its defaults. That
is of the server.
