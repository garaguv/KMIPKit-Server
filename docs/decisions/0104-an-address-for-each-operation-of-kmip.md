# 0104. An address for each operation of KMIP in the console

**Status:** Accepted · 2026-12-29

## Context

[Decision 0103](0103-kmip-from-the-console.md) gave the API of the console one call for KMIP, `sendKmip`: the page wrote a
whole *Request Message* in the JSON of the standard, and read a whole *Response Message*. So the page knew how a message
is made, in which order its fields go and what each version asks for, and so did any other program that used the API. The rest
of the API is plain REST, and this was not.

A call written by hand for each operation would be the same work done twice. It does not have to be: the server
already describes every operation, field by field (`describeKmip`).

## Decision

1. **Each operation has its address**: `POST /api/v1/kmip/operations/{operation}`, with the name that the JSON of KMIP gives
   it: `/api/v1/kmip/operations/CreateKeyPair`. `?version=` is `2.0`, `2.1` or `3.0`, and `3.0` if it is not said.
   One that this server does not perform in that version, or does not perform in the console, is 404 `no_such_operation`.
2. **What is sent is the fields of the operation as plain JSON**, by their names, in any order:

   ```json
   { "ObjectType": "SymmetricKey",
     "Attributes": { "CryptographicAlgorithm": "AES", "CryptographicLength": 256,
                     "CryptographicUsageMask": ["Encrypt", "Decrypt"] } }
   ```

   | In KMIP | In the JSON |
   |---|---|
   | A structure | An object with its fields |
   | An enumeration, a text, an identifier | A text |
   | A date | RFC 3339, with its time zone |
   | Bytes | Hexadecimal digits |
   | A mask | The list of its names |
   | A number that JSON may round: 2^52 or more | Its hexadecimal, `"0x…"`, as in the JSON of KMIP |
   | A field that may be there several times | The list of its values |
   | A value that is not of the usual type for its field | `{ "type": "NameReference", "value": "payroll" }` |

3. **The answer is the same, the other way round**: 200 with the fields of the answer, `{}` if the operation answers nothing.
4. **What KMIP refuses is a `Problem`**, as any other refusal of the API, with the code `kmip_refused`, the *Result Reason* in
   `reason` and the *Result Message* in `detail`. Its status says the kind, for a program that looks at nothing else:

   | *Result Reason* | Status |
   |---|---|
   | *Permission Denied*, *Authentication Not Successful* | 403 |
   | *Item Not Found*, *Object Not Found*, and the like of a thing that is not there | 404 |
   | *General Failure*, *Cryptographic Failure* | 500 |
   | Any other | 422 |

   A field that the operation does not have, one that is missing, or a value that cannot be, is 400 `bad_request` before
   KMIP is asked, and `errors` says where: `Attributes.CryptographicLength`.
5. **The server makes the message, and one piece of code makes them all**, from the description that the library gives and that
   `describeKmip` shows. No operation is written by hand, so one that is added to the server has its address the same day.
6. **From the message on nothing changes.** It goes to the same core as a message of any door, inside the same program and
   by no network: the same permissions, limits, audit trail and rules of decision 0103 on what may leave, points 2 to 5 and 7 to 13.
   A key is not left in memory by the conversion where it was not left before.
7. **`sendKmip` is gone.** Two ways to ask the same would be two to look after, and nothing of this is released. With it goes
   the batch: a request is one operation.
8. **Each operation is in a document of OpenAPI**, `console/api/kmip.openapi.json`, with its address and the schemas of what it takes
   and gives, for programs and for whoever reads. A script makes it from the description, and a test fails if it is another.
   `openapi.yaml` has the one path with `{operation}`.

This takes the place of points 1, 5, 6 and 14 of decision 0103 in what they say of the message. `describeKmip` stays: a page draws its
forms from it.

## Consequences

- The page, and any program, asks for an operation knowing nothing of how a message of KMIP is made.
- A program that has messages of KMIP already sends them to the door over HTTPS, which is made for that.
- An operation is not retried by the server. If the connection is lost, whoever asked does not know whether it was done, as before.
- `limits.max_request_bytes` is of the plain JSON, and the message that is made of it is under the same limit.
