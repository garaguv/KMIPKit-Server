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
[`configuration.md`](../../docs/configuration.md). The tests of the server
([`settings/tests.rs`](../../server/kmipkit-server/src/settings/tests.rs)) fail if it is not what the server gives, or if
a setting that the server takes is missing there, or has another limit or another default.

`v1/kmip/description.GET.json` has the 44 operations of KMIP 3.0 that this server performs through the console, and all they
are made of. It was read out of the source of `kmipkit`, at the commit that `Cargo.toml` names, and it reads the messages of
the test cases of OASIS for KMIP 3.0 that have them. The answers in `examples/kmip/` have the shape of one of those cases each,
and values that fit the other examples. *Get Usage Allocation*, *Encapsulate* and *Decapsulate* are in no case, and have
that of the specification.

`examples/problems/` has an error for each `code` of the table in the head of `openapi.yaml`, with a `detail` as the server
writes it.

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

Nothing in the repository does it yet. It was done with these packages of npm, on 2026-12-27:

| What | With |
|---|---|
| The document is valid OpenAPI 3.1 | `@seriousme/openapi-schema-validator` 2, and `redocly lint` of `@redocly/cli` 2 (`REDOCLY_TELEMETRY=off`, or it sends statistics) |
| Each call has its example and each example its call, and it fits. Every object was closed for it, because a field with a misspelt name fits an open one | `ajv` 8 with JSON Schema 2020-12, and `ajv-formats` |
| The table of the codes is the list of `Problem`; no two settings have one `id`; every sentence says it is one | A script |
| The configuration of the example fits its description: kinds, limits, what is required, and no secret in sight | A script |
| The description of KMIP names nothing that it lacks, and the attributes of the object of the example and the answer of the *Create* can be read with it | A script |
| The types can be generated, and used with TypeScript in its strictest | `openapi-typescript` 7 and `tsc` |
| The description has every setting `config.rs` takes, with its limits, and the defaults of "A complete example" of the page | A script |

The one that comes to stay has to do the same, and to fail when a document is broken on purpose: a field with another name, a
hash in the place of a secret, a number out of its range.
