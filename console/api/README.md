# The API of the console

What the page of the console asks the server, and what it is answered. **The page and the server are both built from
here**: a change of the API begins in this folder. The reasons are in
[decision 0101](../../docs/decisions/0101-the-api-of-the-console.md), and those of the calls of KMIP in
decisions [0103](../../docs/decisions/0103-kmip-from-the-console.md) and
[0104](../../docs/decisions/0104-an-address-for-each-operation-of-kmip.md).

| File | What it is |
|---|---|
| [`openapi.yaml`](openapi.yaml) | The contract, in OpenAPI 3.1. Its head has what holds for every call: errors, pages, times, secrets |
| [`kmip.openapi.json`](kmip.openapi.json) | Each operation of KMIP 3.0 with its address and the schemas of what it takes and gives, in OpenAPI 3.1, for a program that calls them or for who reads. It is made: see below |
| [`headers.json`](headers.json) | The headers that the page puts in a request, for each method. A test of the page fails if it sends another, and the tests of the server send these |
| `examples/v1/` | The answer of each call that goes well, at the path of the call |
| `examples/problems/` | An error for each `code` |
| `examples/kmip/` | The other answers of `askKmip`: one for each operation, by its name, and two problems of KMIP that refuses one |

The examples were made once by a script that is not here, and are edited by hand from now on.
`v1/configuration/description.GET.json` is more than an example: it is the text of
every setting, which the server has to give, and changes with
[`configuration.md`](../../docs/configuration.md). The tests of the server
([`settings/tests.rs`](../../server/kmipkit-server/src/settings/tests.rs)) fail if it is not what the server gives, or if
a setting that the server takes is missing there, or has another limit or another default.

`v1/kmip/description.GET.json` is more than an example too: it is what the server answers for KMIP 3.0, with the operations that it
performs through the console and all they are made of, so the tests of the page draw their forms from the real answer. A test of
the server ([`description/tests.rs`](../../server/kmipkit-server/src/console/calls/kmip/description/tests.rs)) fails if it is another,
as after a change of `kmipkit`, and says which file to copy here. **After it, `npm run kmip:openapi` in `console/` writes `kmip.openapi.json` again**: `npm run check` fails if it is not the one that the description
makes. The answers in `examples/kmip/` have the shape of one of those cases each,
and values that fit the other examples. *Get Usage Allocation*, *Derive Key*, *Create Split Key*, *Join Split Key*, *Encapsulate* and *Decapsulate* are in no case, and have
that of the specification.

`examples/problems/` has an error for each `code` of the table in the head of `openapi.yaml`, with a `detail` as the server
writes it.

`headers.json` has what the page writes. A browser adds `Origin` and `Sec-Fetch-Site`, and what it says of the first depends
on how it is asked: with `mode: "same-origin"` and the `Referrer-Policy: no-referrer` of the page it would be `null` in all
that is not a look. So a request has a policy of its own, `same-origin`, and the server is told in `Referer` the address of the
screen. The test that joins the page and the contract adds the two headers as the Fetch standard says.

**For the page in other languages**: what is translated is found by a name (the `code`, the `id` of a setting, a value of
an `enum`), and what is a `Sentence` is not translated. The head of `openapi.yaml` says which is which.

## The mock

For development, `vite` answers `/api/v1/…` with these files ([`scripts/mock.ts`](../scripts/mock.ts)), and the tests take
them from here too.

- `GET /api/v1/objects/6f0c…` is `v1/objects/_id.GET.json`: `_id` stands for the `{id}` of the path. The query is
  not looked at, so every list has one page.
- The status is that of the contract.
- `POST /api/v1/kmip/operations/Encrypt` is answered `kmip/Encrypt.json`. That of a *Create* is
  `v1/kmip/operations/_operation.POST.json`, which is the example of the call.
- **It refuses what the server refuses for how it is asked**, with its code ([`scripts/requests.ts`](../scripts/requests.ts)):
  a header of the contract that is missing or another, a parameter that is not one, that comes twice or that cannot be, a
  body that does not fit its schema (that of an operation of KMIP is in `kmip.openapi.json`, and `errors` says where), an operation
  that is not described, a body that is too large, a method that a path has not, and what the user `look` may
  not do. A test sends what the page sends for each call through it.
- It does not look at the certificate nor at the cookie: who has signed in is the same for every browser. It gives no
  `Allow` with `method_not_allowed`. Nor does it know a cursor, or a `version` of the configuration, that it did not give.
- What takes long is under way for 20 seconds since it is asked for, and the status says so.
- **It keeps in memory whether somebody has signed in, and starts with nobody.** Until then every call is
  `problems/not_signed_in.json`. `POST /api/v1/session` with any user and password signs in, but for three
  users, and answers with that name. `DELETE /api/v1/session` signs out: 204, with no body and no file.

How each state of a screen is seen is in [the page of the console](../README.md#run-it).

## How it is checked

`npm run check:contract`, in `console/`, which `npm run check` and the CI run too. It refuses:

- A document that is not valid OpenAPI 3.1, or that names a schema it has not.
- A call with no example, an example of no call, or one that does not fit. Every object is closed for it, because a field
  with a misspelt name fits an open one.
- A code of an error that is in the table of the head and not in `Problem`, or the other way round; one with no example, or
  with another status in it; a schema that nothing uses; a text for a person that does not say it is a `Sentence`.
- Two settings with one `id`; one that needs what is no setting, or whose `page` is not in `docs/`; a default out of its limits.
- A configuration of the examples that its description does not take: the kind of each value, its limits, what is required,
  and a secret in sight.
- A description of KMIP that names what it lacks, or that lacks an operation that `getKmip` offers; an operation with no
  answer among the examples; an answer that does not fit the schema that is made of it, or attributes of the object of the example
  that cannot be read with it; a refusal that does not say why, or that has the status of another reason; and what may be
  a secret inside of an attribute of the object.

[`check-contract.test.ts`](../scripts/check-contract.test.ts) breaks the contract in each of these ways, and fails if one is
not found. **When you add a rule, add how it is broken.**

That the description has every setting that `config.rs` takes, with its limits and its defaults, is held by the tests of the
server: [`settings/tests.rs`](../../server/kmipkit-server/src/settings/tests.rs).
