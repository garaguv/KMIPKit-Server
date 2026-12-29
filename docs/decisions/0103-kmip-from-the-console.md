# 0103. KMIP from the console

**Status:** Accepted · 2026-12-27

## Context

[Decision 0101](0101-the-api-of-the-console.md) made a console that looks at the server and changes its
configuration. Whoever operates it also has to do what a client does: make a key, revoke it, destroy it, encrypt a
text to see that a key works. Without the console that takes a program.

With the software plugin the server has 46 operations, in three versions of KMIP. A call of the API for each would be the same work done
twice, and always one operation behind.

## Decision

### One call, and the same core

1. **`sendKmip` carries a request of KMIP in the JSON of the standard**, and is answered with its response. It is
   not another way to do things: it is another door to the same one. What each door has in front, today:

   | | KMIP over TLS and over HTTPS | The console |
   |---|---|---|
   | The message | The listener gives it in TTLV, whatever it came in ([decision 0077](0077-kmip-over-https.md)) | The JSON of the body, made TTLV by the same library |
   | The client | The certificate of the connection | The same |
   | The user | The credential in the header of each message | The one that signed in |
   | From there on | `Responder::respond`: the permissions, the limits, the batch, the core | The same |
   | The line of the audit trail | `tls ttlv`, `https json`… | `console json` |

2. **It is off unless `console.kmip: true`.** What a client may ask is its `operations`, as at the other doors, whether its
   `console` is `look` or `change`: those two are about the server, and with the same certificate and password it could ask
   the same at the door of KMIP. An auditor's client has no operations, and gets none here.
3. **The message does not say who asks.** The session does, and the server does not have the password to put in a
   credential. A message that brings one is *Authentication Not Successful*, whole: to pass over it would answer
   as one user what was asked as another.
4. **A line of the trail for each operation, by its own name**, as any request leaves. One more for the call would say
   the same twice.
5. **The status is 200 whenever KMIP answers**, as over HTTPS. A page reads the *Result Status*.
6. **A batch is taken, and the page sends none.** One operation at a time has one result to show and one thing to
   confirm. What two would save is a round trip. Data in several requests is the same: it is taken, and the page sends a
   text whole.
7. ***Login* and *Set Endpoint Role* do nothing here.** A ticket is a secret that would stay in a browser, and a
   ticket gives no other ticket, which is what a session is like. The roles need a connection that stays, as over HTTPS.

### What may leave

8. **A key that is secret does not reach a browser, unless `console.kmip_secret_material: true`.** The rule is of the
   object, and not of the operation:

   | The object in the answer | It leaves |
   |---|---|
   | A certificate, a certificate request, a public key | Yes |
   | Any other, wrapped | Yes |
   | Any other, not wrapped | Only with the setting |

   - The first row is a list of what may leave, so a type that KMIP adds later does not until somebody writes it there.
   - **Wrapped is encrypted.** KMIP calls wrapping also to sign a key (*MAC/sign*, section 11.64 of KMIP 3.0), and such a
     key is in the clear. So: a *Key Block* whose *Key Wrapping Data* has any other *Wrapping Method*.
   - An opaque object has no *Key Block*. It cannot be wrapped, and only the setting lets it out.
   - **Today this server wraps nothing**, so with the setting off no secret object leaves by here.
9. **It is looked at twice.** In the core, when the object has been found and before the backend is asked for its key: the
   key does not leave the backend, the object is still *Fresh*, and the trail says `failed: PermissionDenied`. And over the whole
   answer before it is written, whatever the operation was: what is found there is a fault of the server, the answer is
   *General Failure*, and the log says it.
10. **Which operations have an object in their answer** was looked for in the specifications and in the types of the library:

    | Operation | What it answers | Here |
    |---|---|---|
    | *Get*, *Export* | The object | Point 8 |
    | *Get Attributes*, *Export* | The attributes, and among them the *Digest* | Without the *Digest* of what may not leave, for the reason of decision 0101, nor the *Input Key Material* and the *Random* of *Cryptographic Parameters* |
    | *Query* | The defaults of the server, which may have *Cryptographic Parameters* | Without the same two fields |
    | *Locate* | Which objects have what is asked for | Refused by *Digest*, and by *Cryptographic Parameters* with one of those two: to find the object would confirm a guess |
    | *Login*, *Delegated Login* | A ticket | Never |
    | *Decrypt*, *Signature Verify*, *RNG Retrieve*, *Hash*, *Encapsulate* | Data | Given |
    | *Derive Key*, *Create Split Key*, *Join Split Key*, *Decapsulate*, *Re-key* | Identifiers of new objects | Given |
    | *Poll*, *PKCS#11* | The answer of another operation; whatever a function gives | The server has neither. The second look of point 9 is for them |

11. **What *Decrypt* answers is data, though somebody may have encrypted a key.** The server cannot know, and to decrypt a small
    text is one of the reasons for this. Whoever does not want it leaves `Decrypt` out of the `operations` of that client.
    What *RNG Retrieve* gives is of no object: a key made of it was made in a browser.
12. **The refusal is of KMIP, *Permission Denied*.** The other items of a batch have their answers, and it is in the trail
    as any other. The page does not have to find out why: `getKmip` said that the setting is off, and it offers nothing
    that needs it.
13. **What comes in is another matter.** A *Register* brings a key from the browser, and a *Create Credential* a password.
    Whoever sends it has it already. The server erases the body once it is answered, and writes it nowhere.

### What the page knows of KMIP

14. **The server describes KMIP as it describes its settings**, and the page writes no operation by hand. `describeKmip` gives, for
    one version, each operation that this server performs, with the fields of its request and of its answer; and what they are
    made of. The names are those of the JSON. A page draws a form for any of them, and reads any answer.
    - The rules of each attribute, such as who gives it and when it may change, are those **of this server**
      ([decision 0022](0022-the-attributes-one-at-a-time.md)).
    - The fields are those **of the standard**. One that the server does not do is refused when it comes.
15. **What the library lacks for it.** `kmipkit` has it all in its source, and gives a program that runs only a part:

    | | In the source | For a program that runs |
    |---|---|---|
    | Tags, enumerations and masks, with their versions | Tables | Yes: `Tag::ENTRIES`, `Enumeration::ENTRIES`, `Mask::FLAGS` |
    | Which enumeration or mask a tag has | A table | No: `tag_values` is of the library alone |
    | The 132 payloads of its 66 operations | 125 are tables (`payload!`). 7 are written by hand, because the tag of a field is that of the object: *Register*, *Import*, *Get*, *Export*, *Put*, *Poll* and *Create Credential* | No: the tables become the code that reads and writes, and nothing else |
    | The structures | 19 are tables (`structure!`), and 40 are written by hand | No |
    | The attributes, with the type of each | A table (`attributes!`) | No |

    What it needs is a function that answers, for an operation and a version, its fields: the tag, the types, whether it is
    required and repeated, and what it is made of. The tables can give theirs, and the 47 by hand need one, with a test
    that what is written and read is what it says. **It is added in the library**
    ([decision 0006](0006-how-the-server-depends-on-kmipkit.md)), whose own tools read those tables today to write
    its other languages. Until it is there, `sendKmip` works and the general form does not. The simple ones can be made with the
    example of this call, which was read out of that source for the 44 operations.
16. **What no description says is in `getKmip`**: the operations of this client that the server performs, whether a secret may leave,
    whether *Set Defaults* fills what is left out, and the limits. The algorithms and lengths a key may be made with are what
    the plugin says it supports.
17. **The page speaks KMIP 3.0 where it chooses.** It has every operation, and the state of an object is told as in the rest of
    the API. The general form has the three versions.

### On what another client owns

18. **It is a power apart, and it is built after.** With `clients[].acts_for: [app, reports]`, whoever is signed in as that client may
    ask in the console for what those own, naming one in each request (`owner`). Off unless it is written, name by name: there
    is no word for all.
    - The operations are those of **who asks**. Those of the owner say what its program needs, which is another thing.
    - What is made is of the owner. What is found is what the owner would find.
    - The trail has who asked as the client, and whose it was in the outcome: `success (for the client "app")`.
    - **Never the material of a secret**, whatever the settings say. To put a key in order nobody has to have it.
    - The name may be of a client that is no longer in the file. Its keys are there and nobody reaches them, and today they are
      reached by writing the client again.
19. **What it adds, and what it does not.** Whoever may change the configuration can enrol their own certificate as `app`, and be it.

    | | To be `app` by the configuration | To act for `app` |
    |---|---|---|
    | It needs | To change the file | To be named in it |
    | `app` meanwhile | Is shut out: a client has one certificate | Goes on |
    | The trail says it was | `app`, after two lines of `Configuration` | Who it was |
    | A key in the clear | As `app` may | No |

    So it protects from nobody who may change the file. It lets somebody who may not do this work, and leaves their name.

> [!WARNING]
> **Whoever acts for every client can destroy every key of the server**, from a browser. A key that was destroyed does not come back.

20. **It is real work, and that is why it waits.** In the core, who asks and whose the object is are one field (`Call::client`), read in
    30 places. Each has to be told which of the two it means, and one that is told wrong gives somebody the key of another.

## What is not here

- A list of the keys of a backend that no object has. That is the [comparison](../compare.md).
- To wrap a key, so that it can leave encrypted. The server does not do it yet, at any door.
- What a client that listens is told (*Notify*, *Put*). The page asks, and is not told.

## Consequences

- **A page in a browser can now destroy keys.** What stands before it is what the console has for any call: the certificate, the session, the
  header and the origin (decision 0100). The page asks to type the name of what it destroys, and the server does not see
  whether it did.
- An operation that is added to the server is in the console the same day, in the general form.
- `limits.max_request_bytes` is of the JSON here, which is larger than the same message in TTLV: a key or a text that fits at the door
  of KMIP may not fit in the console.
