# 0101. The API of the console

**Status:** Accepted · 2026-12-27

## Context

The web console is a page that the server gives, for whoever operates the whole of it. Who may use
it is decision 0100, and how the page is made decision 0102. This one is what the page asks the server
and what it is answered: [`console/api/openapi.yaml`](../../console/api/openapi.yaml), from which the
two sides are built apart.

Most of what the page shows exists already, as text for a person: `status`, `compare`, `audit verify`, the
log. The configuration does not: the settings are in the code that reads the file and in
[`configuration.md`](../configuration.md), and nothing else can list them.

## Decision

### The calls

1. **A document of OpenAPI 3.1 is the contract**, with an example of each answer. The types of the
   page are generated from it, and the examples are what it is tried with. In each call, `x-needs` says
   what the server lacks to answer it. One that it answers has none, and a test holds which are.
2. **Two stages.** The first only looks. The second changes things, and is there only with
   `console.allow_changes: true`, for a client whose `console` is `change`: the configuration, and what
   is done today through the [status socket](../configuration.md#status_socket-whether-it-can-serve)
   (`compare`, `key adopt`, `restored accept`). The operations of KMIP are apart from both, with a setting of their
   own: [decision 0103](0103-kmip-from-the-console.md).
3. **What takes long is started and then asked for**: the check of the audit chain, a comparison, an
   adoption. An answer of HTTP does not wait for the backend to say something of each key. They are of the
   node that was asked. The status says which are under way, so the page knows that one ended without asking for
   it again and again, which would leave a line in the audit trail each time.
4. **What changes a lot is said first**, with `apply: false`, and done with `apply: true`, as `key adopt`
   does.
5. **A page of the audit trail is of the lines that were looked at**, 100000 at most, and says how many and
   until when. The trail has an index by object and none by client, by operation or by time: a search
   for something rare would read all of it, and end when PostgreSQL cuts it. An index for each would
   be written by every request of KMIP, for a page that is seldom opened.

### The audit trail

6. **A call leaves its line before it is answered, and is refused if it cannot**, as an operation of
   KMIP. Signing out alone is not refused: it only takes away, and its line is written after. Its door is `console json` and its operation `console: ` and the name of the call. It is written before anything is done, so its
   `success` says that whoever asked may ask, and not what the answer was. That of `getObject` alone is written when it is known
   whether there is such an object, and before it is told: what somebody made up has no line that says success of it. A request of KMIP that
   goes through the console has the line of any request, with that door. **A request that the
   page did not make** (403 `not_from_the_console`) leaves one a minute at most for each client and call, and the metrics count them all: a page
   of somebody else decides how many there are, and would fill a trail that only grows.
   **The lists of the tables leave none either** since [decision 0106](0106-a-list-that-is-filtered-and-looks-by-itself.md), which says what that
   costs. What is opened from one of them does.
7. **The calls that say how the server is, or what whoever asks may do, leave none**: the session, the status, the
   server, the plugin, the metrics, and the descriptions of the settings and of KMIP. They name no other client, no
   object and no key.
   - With PostgreSQL gone no line can be written, and that is when somebody has to see the status.
   - A page asks for the status by itself. Each time would be a line, in a trail that only grows.
   - `kmipkit-server status` and the [metrics](../metrics.md) leave none either.
8. **What the page asks by itself does not prolong a session**: the session, the status and the metrics; since
   [decision 0105](0105-the-overview-of-the-server.md) the summary and the infrastructure; and a list that is brought up to date with
   `refresh=true` ([decision 0106](0106-a-list-that-is-filtered-and-looks-by-itself.md)). If
   they did, a page left open would never sign out.

### The configuration

9. **The server describes its settings, and the page knows none.** `describeConfiguration` gives each one:
   its kind, its limits, its default, what it needs, whether it waits for a restart, and its text. A setting
   that is added appears in the page by itself. The kinds are those that `config.rs` has today, and
   three that say how some go together: a block whose being there turns something on (`listen.https`), one of
   several (the three ways to enrol a certificate), and one that depends on others (`plugin.settings`).
10. **What the description does not describe is given as a secret.** The settings of a plugin in a process of its own
    may have a PIN, and the server does not know which one it is. And a setting that somebody forgets to describe is
    hidden and seen to be missing, instead of shown.
11. **A secret is replaced by where it is**: `{"secret": "set", "from": "clients[2].users[0].password_hash"}`.
    Sent back, it means the one that was there, so a page can change the rest of the file without having
    it. It is taken only in the setting it came from. Otherwise whoever may change the file could move
    a hash into the name of a client, and read it there.
12. **The version of a configuration is not a hash of the file.** Who looks sees all of the file but its
    secrets, so with a hash of the whole they could try PINs until one fits. It is a name that the server gives to each
    reading.
13. **`validate` with `look` alone opens no file and looks up no name that the server does not use already.** They are in
    `not_checked`. The command `validate` is run by who has the machine. Over the network the same code would tell whoever may
    only look which files there are, and would read whole a path that has no end, such as `/dev/zero`. With `change` they are
    opened: regular files, of 1 MiB at most.
14. **The password of a user is hashed in the browser.** The page makes the text of `password_hash`, and the
    password does not reach the server.

### Changing the file

15. **The file is edited in place, and only where it changes.** People write comments in it that say why a client
    has a permission. A file written again from its settings would lose them, with its order and its quotes.
    - The server reads what it is about to write, and compares it with what was asked for. If it is not
      exactly that, nothing is written.
    - The one there was stays beside it.
    - The other ways were a second file with what the console says, laid over the first, which leaves two places
      to look at when somebody asks who may do what; and the catalogue, which the file is needed to open.
16. **It is refused if the file is not the one that was read.** Somebody wrote in it since.
17. **Whether the console may write it is what the permissions of the file say, and there is no setting for it.** With
    [the units of systemd](../installation.md#with-systemd) the server cannot write in `/etc`, nor in a file that a
    container mounts read only.
18. **A file that is kept in Git is not written by the console.** The next deployment would undo it, and nobody
    would have reviewed it. The console says the change as a `diff`, to commit there. Once the file is brought,
    `readConfigurationAgain` takes it. The operator makes it so by not letting the server write the file.
19. **The `diff` has only the lines that change**, with none around them, and no secret: a comment beside them may
    say anything.

### The languages

20. **The page is in several languages, and the server in one.** To translate in the server would put every text in it once for each
    language, and a log or an error in the words of whoever reads them last. So each text for a person has beside it a name that does not
    change, and the page translates by it: the `code` of a problem, the `id` of a setting, the values of an enumeration.
    - **What has no such name is a `Sentence`**, and is shown as the server says it: it has values inside, or a file, a client or a
      backend wrote a part. A page that looked for words in it would break the day it is written better.
    - Where the core had a sentence made of a name and two values, as what is different in a key, the API gives the three.
    - The `path` of a setting is not enough: `plugin.settings.max_streams` is of two plugins. So each has an `id`.
    - The names of KMIP stay as the standard writes them, which is where people look them up.

### What is not given

21. **No material of a key, no reference of a plugin, no password or hash of one, no ticket and no token.** Nor what is
    inside a file that the configuration names. A request of KMIP has its own rule, in decision 0103.
22. **No *Digest* of a secret.** KMIP has the server keep the SHA-256 of an object, with no salt, and whoever has it can
    try passwords against it ([the threat model](../threat-model.md#somebody-who-reads-a-copy-of-the-catalogue)). It is left out
    of symmetric keys, private keys, secret data and opaque objects. That of a certificate, a certificate
    request or a public key is given.
23. **No field of an attribute that the description of KMIP marks as a secret.** *Cryptographic Parameters* may have an
    *Input Key Material* and a *Random*, and a client may leave them written in an object. Who looks sees that the attribute is
    there, and the rest of it.
24. **The audit trail is given letter by letter**, with the names of operations as they were written, and not as
    everywhere else in the API: its hashes are of that text.

## What is not here

- The restart of the server. Whatever runs it does that.
- The operations of the journal that ended, which nothing lists yet.
- What other nodes are doing. A node knows that the others are there, by PostgreSQL, and nothing else
  ([decision 0081](0081-several-nodes-of-one-server.md)). Each has its own console.
- An object whose identifier is `.` or `..`, which only an *Import* can give, can be seen in the list and not asked for:
  a browser takes those two out of a path.

## Consequences

- The settings are in three places: the code that reads them, the page of the documentation and the table that describes them.
  A test has to hold the first and the last together.
- **Whoever has the console sees what every client has.** Its objects and its lines of the trail are of the whole
  server, which no client of KMIP can see.
- A field can be added and the page passes over it. What is taken away or means another thing is another version of the
  path, `/api/v2`.
- An identifier is unique in its [tenant](0089-tenants.md) and not in the catalogue. So whatever names an object says its tenant,
  and `getObject` is told which with `tenant`, `default` unless it is given. `listObjects`, `listJournal` and `listAuditLines` give
  those of every tenant, or of one. The name of a client is unique in the server: `Client` says its tenant, and what is asked
  under a client needs no more. The session says the tenants of the file, so that the page knows from the beginning
  whether there is more than one.
