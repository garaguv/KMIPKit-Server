# Writing a plugin in C

From an empty folder to a plugin in C that passes the checker and serves keys to
KMIPKit-Server. You need no Rust, no generator and no library besides that of your
device: two headers, this page and an example.

The plugin of this page is
[`kmipkit_plugin_example.c`](../contract/kmipkit-plugin-c/example/kmipkit_plugin_example.c):
some 400 lines in one file. Its backend is a folder with a file for each key. **It
protects nothing**: it shows how a plugin is written, and is not for keys that
matter. It does what [the example in Rust](plugin-author.md) does.

[`contract.md`](contract.md) has the rules a plugin keeps, whatever it is written in.
Read it before you write one for a real backend.

## What you write, and who loads it

You write a shared library, `libacme.so`. A program of this project,
`kmipkit-plugin-c`, loads it and serves it to the server over a Unix socket:

```
kmipkit-server  <-- socket -->  kmipkit-plugin-c  <-- loads --  libacme.so
```

- **The server never loads your library.** A fault in it ends the program that
  loaded it, and not the server. A call that hangs is cut for the server at its time.
- The program makes the socket, looks at who connects, reads the messages and ends
  when it is told: [what the library does](plugin-author.md#what-the-library-does)
  of the guide in Rust is what it does for you.
- The headers, the program and the example are under Apache-2.0, and depend on
  nothing under the AGPL. Your library is yours. (This is not legal advice.)
- Linux only.

| | What it is |
|---|---|
| [`kmipkit_plugin.h`](../contract/kmipkit-plugin-c/include/kmipkit_plugin.h) | The table of functions you fill, and the structures. Compilers of C99 and of C++11 read it |
| [`kmipkit_plugin_kmip.h`](../contract/kmipkit-plugin-c/include/kmipkit_plugin_kmip.h) | The numbers of KMIP: algorithms, modes, masks, attributes |
| [`kmipkit_plugin_example.c`](../contract/kmipkit-plugin-c/example/kmipkit_plugin_example.c) | The plugin of this page, to copy |

## 1. The folder

You need a C compiler. To build the program and the server, which have no package
yet, also Rust 1.94 or later ([rustup](https://rustup.rs)) and OpenSSL 3 with its
headers. In Debian and Ubuntu, all but Rust is
`sudo apt install build-essential pkg-config libssl-dev git`.

```bash
mkdir kmipkit-acme-c
cd kmipkit-acme-c
git clone https://github.com/garaguv/KMIPKit-Server
cp KMIPKit-Server/contract/kmipkit-plugin-c/include/*.h .
cp KMIPKit-Server/contract/kmipkit-plugin-c/example/kmipkit_plugin_example.c acme.c
```

Build your library, and the two programs:

```bash
cc -std=c11 -Wall -Wextra -Werror -fPIC -shared -fvisibility=hidden -o libacme.so acme.c
cargo build --manifest-path KMIPKit-Server/Cargo.toml --package kmipkit-server --package kmipkit-plugin-c
mkdir -m 700 keys
```

`-fvisibility=hidden` leaves one symbol in sight, `kmipkit_plugin_entry`.

A script starts the program with your library, `run.sh`:

```sh
#!/bin/sh
here="$(dirname "$(realpath "$0")")"
exec "$here/KMIPKit-Server/target/debug/kmipkit-plugin-c" --library "$here/libacme.so" "$@"
```

And a file `plugin.yaml` says what to try:

```yaml
plugin:
  name: example-c
  program: run.sh
  settings:
    folder: keys
```

Now the checker plays the contract against it, as the server would reach it:

```bash
chmod 755 run.sh
KMIPKit-Server/target/debug/kmipkit-server check-plugin plugin.yaml
```

It ends with 0 if nothing failed, and its last line is:

```
9 passed, 0 failed, 9 not declared, 5 not tried
```

[`plugin-report.md`](plugin-report.md) says how to read the report. **The checker
creates keys and destroys them**: give it a backend for tests. From here on, change
the example into yours.

If the program says that others can write a file or a folder, it did not load your
library: take that permission away (`chmod go-w`). Who can write it would have your
keys.

## 2. The table

Your library exports one function, which gives a table with a function for each call
of the contract:

```c
    static const kmipkit_plugin plugin = {
        KMIPKIT_PLUGIN_INIT,
        .name = "example-c",
        .vendor = "KMIPKit",
        .version = "0.1.0",
        .open = open_folder,
        .close = close_folder,
```

- **Choose the name once.** The catalogue of a server remembers it, and does not
  open with another.
- `open`, `close`, `capabilities`, `health`, `describe_key` and `destroy_key` are
  required. Leave out the calls your backend does not have.
- In C++, which has these names only since C++20, write the fields in their order,
  with `nullptr` where there is none. Let no exception out of a function: it ends the
  process.

## 3. One rule for memory

> What you are given is good until you return. What you give is copied before the
> function you gave it to returns.

You do not free anything of the program, and it frees nothing of yours. You answer by
calling a function of the `call` you receive, and then you return:

```c
    kmipkit_facts facts;
    KMIPKIT_INIT(facts);
    facts.spec = *spec;
    facts.extractable = request->extractable;
    call->created(call, key, &facts);
    return KMIPKIT_OK;
```

- `KMIPKIT_INIT` empties a structure and sets its size. **Use it for each structure
  you fill**: what you do not set is then "not there".
- What is not there is a null pointer, or a number of KMIP that is 0. Bytes that are
  there and are none have a pointer and the length 0: an empty message to encrypt is
  one.
- `call` is of the thread that received it, until you return.

## 4. Opening

`open` receives the settings the operator wrote for you, as JSON, and leaves in
`backend` whatever you want to receive in each call.

```c
static uint32_t open_folder(const kmipkit_config *config, kmipkit_call *call, void **backend)
{
```

- Settings that are wrong return `KMIPKIT_ERROR_BAD_SETTINGS`, and so does a PIN the
  device refuses. The server does not try again by itself.
- A backend that cannot be reached now is `KMIPKIT_ERROR_UNAVAILABLE`. The server
  tries again.
- If it fails it leaves nothing open: `close` is not called.
- There is no deadline here. **Give a limit of your own to what you wait for.**
- **Do not take a secret in the settings if you can help it.** Take the path of a
  file that only the user of the plugin can read.
- The example reads its one setting by hand. With more than one, use a library of
  JSON.

`capabilities` says what the backend can do. The optional calls are declared there one
by one, and the server does not send the others:

```c
        {.call = KMIPKIT_CALL_EXPORT_KEY},
        {.call = KMIPKIT_CALL_FIND_KEY},
        {.call = KMIPKIT_CALL_RANDOM},
```

## 5. The calls

Each returns `KMIPKIT_OK` when it has given its answer, or an error. The text of an
error goes before it, in `call->detail`. **It is for the log of the server: put no
secret in it.**

```c
static uint32_t fail(kmipkit_call *call, uint32_t error, const char *why)
{
    call->detail(call, why);
    return error;
}
```

What decides whether a plugin is right is what it does when something goes wrong. The
guide in Rust [says it at length](plugin-author.md#5-the-calls), and it is the same
here:

- **Look at the deadline first**, and give it to whatever you wait for. Nothing can
  cut a thread that is waiting.

  ```c
  static bool late(const kmipkit_call *call)
  {
      return call->remaining_ms(call) == 0;
  }
  ```

- **Return `KMIPKIT_ERROR_OUTCOME_UNKNOWN` when you do not know.** Any other error
  promises that nothing changed.
- **A creation that is repeated creates nothing**, if your backend has labels, and
  **one that is cut leaves nothing behind**.
- **A backend that is away has not lost its keys**: it is
  `KMIPKIT_ERROR_UNAVAILABLE`, never `KMIPKIT_ERROR_KEY_NOT_FOUND`.
- **A reference is for ever.** It holds nothing that changes at a restart, and its
  first byte is the version of its format.

Your functions are called from many threads at once, up to the `max_concurrent` you
said.

### Long data

A request to encrypt, sign or make a MAC says in `step` which piece it has. After
`KMIPKIT_STEP_BEGIN` and `KMIPKIT_STEP_CONTINUE` give some bytes of your own with
`KMIPKIT_GIVE_STREAM`; the next piece brings them back in `stream`. They are how you
find the operation again: a number is enough. After the last piece give the result,
and no stream. Let one that nobody goes on with expire by itself.

### Secrets to share

`encapsulate` and `decapsulate` make a key, so they answer with `call->created` as
`create_key` does, and all that is said of a creation holds for them. `encapsulate`
gives the data for the other party too, with `KMIPKIT_GIVE_DATA`: the secret itself is
never given. Data that no encapsulation gives is `KMIPKIT_ERROR_CRYPTO_FAILURE`,
whatever is wrong with it, and leaves no key.
[`contract.md`](contract.md#secrets-to-share) has the three mechanisms.

### Derived keys

`derive_key` makes a key too: answer with `call->created`, and never with its bytes. The table of what each method takes is
beside `kmipkit_derivation`, in the header. [`contract.md`](contract.md#keys-that-are-derived) has what to refuse.

### Keys in parts

`join_key` makes a key of others that you have, in the order of `kmipkit_joining`: answer with `call->created`. A part is a key whose `version_number` is from `c1` to `c9`, that `create_key` made or that came in a key block.
[`contract.md`](contract.md#keys-in-parts) has what they are and what to refuse.

### Wrapped keys

`wrap_key` answers with `call->wrapped`: the wrapped key and, if it is a key block, the header it has.
`unwrap_key` answers as `import_key` does. Both are told how in a `kmipkit_wrapping`, whose `form` is
one of `KMIPKIT_WRAP_KEY_BLOCK`, `KMIPKIT_WRAP_RSA`, `KMIPKIT_WRAP_PKCS8` and `KMIPKIT_WRAP_AS_KEPT`. The forms your library
has go in `wraps` and `unwraps` of its capabilities, and `headers` says that it hears what a key block
says of a new key ([`contract.md`](contract.md#keys-that-leave-and-come-wrapped)).

### Attributes

If your backend keeps KMIP attributes, each comes and goes as its TTLV: the bytes KMIP
writes for it. Most are 16 bytes, and the header has one written out. A backend that
keeps none, as most, never sees one.

## 6. Secrets

- **What you are given** is erased by the program: the settings when `open` returns,
  and a key or data when the call ends.
- **What you give** is copied once, and the program erases its copy.
- **What you copy is yours to erase**, on the stack too. Use `explicit_bzero`: the
  compiler may take a `memset` away.

```c
    /* The program has its copy: this one is ours to erase. */
    explicit_bzero(content, sizeof(content));
```

- Do not read a key with `fread`: its buffer keeps a copy.
- The process makes no core dumps, and the unit of systemd turns its swap off.

### The log

The contract has no call to write in the log. What you want the operator to read when
a call fails goes in `call->detail`, and ends in the log of the server.

**What your library prints goes where the program prints.** What you, or the library of
your device, write on the standard error is mixed with the log of the program, line by
line. With systemd, the standard output goes to the same journal. When the server
starts the program itself, in a lab or in `check-plugin`, the standard output is
thrown away.

**The libraries of some devices print keys and PINs when they are in debug.** Nothing
here can see it or stop it. Before you install one, look for its variables of
environment and its configuration file, turn its debug off, and read the journal once
with everything in use.

## 7. Before you give it to anybody

**Build it with the sanitizers of your compiler**, and play the checker again. They end
the process at the first error in memory:

```bash
cc -std=c11 -Wall -Wextra -Werror -fPIC -shared -fvisibility=hidden -g -fsanitize=address,undefined -fno-sanitize-recover=all -o libacme.so acme.c
export LD_PRELOAD="$(realpath "$(cc -print-file-name=libasan.so)")" ASAN_OPTIONS=detect_leaks=0
KMIPKit-Server/target/debug/kmipkit-server check-plugin plugin.yaml
unset LD_PRELOAD ASAN_OPTIONS
```

`LD_PRELOAD` is there because the program was not built with them. What is never freed
is not looked for: that part of the sanitizer has to read the memory of the process
from outside, which the program does not let anybody do.

**Then look at what grows**, with the library built without them, which keep what is
freed for a while: `check-plugin plugin.yaml --endurance 300` makes calls for five
minutes.

**The checker cannot take your backend away by itself.** Do it by hand while the server
runs: unplug the device or stop its service, see that calls fail and that no key is
said to be destroyed, and bring it back.

## 8. Installing it

As any plugin in a process of its own:
[`installation.md`](installation.md#with-systemd) has the steps. Copy
[the unit of the example in Rust](../contract/kmipkit-plugin-example/systemd/kmipkit-plugin-example.service),
change its name everywhere, and start the program with your library:

```
ExecStart=/usr/local/bin/kmipkit-plugin-c --library /usr/local/lib/libacme.so --socket %t/kmipkit-acme/plugin.sock --server-user ${SERVER_USER}
```

- **The file of the library, and each folder above it, must be of root or of the user
  of the plugin, and nobody else may write there.** If not, it is not loaded.
- What your device needs in the unit is
  [in the other guide](plugin-author.md#8-installing-it).
- The program tells the server the SHA-256 of your library, though you say nothing. An
  operator can write in `plugin.libraries_sha256` which one they approve
  ([`configuration.md`](configuration.md#how-far-the-server-goes-with-it)). Declare in
  `loaded` the other libraries that yours loads.

## When your library makes no sense

The program looks at what you give before it uses it: a null pointer where there must
be something, a structure with no size, a length over the limit, a text that is not
UTF-8 or does not end, a number that is none, two answers, or `KMIPKIT_OK` with no
answer. The call fails and the log of the server says which field. If the call was to
change something, the server is told that nobody knows whether it did.

**It cannot see everything.** A pointer to memory that is not there, or a length that is
longer than your buffer, ends the process or gives away what is beside it. That is what
the sanitizers are for.

## When the header changes

- `KMIPKIT_PLUGIN_ABI` is the version of the interface. A library that was built with
  another is not loaded, and the program says both numbers. It changes only if a
  library that is built would stop working.
- A structure can grow at its end, and your library goes on as it is. To use a new
  field of a structure you are given, look first:
  `if (KMIPKIT_HAS(request, field))`.
- A library made for a newer contract than that of the program is not loaded: use the
  program that came with the header.
- The contract is version 0.5, and while it begins with 0 a new version may ask for
  changes. 0.5 has four functions more at the end of the table, `wrap_key`, `unwrap_key`, `derive_key` and `join_key`, fields more
  at the end of `kmipkit_new_key`, of `kmipkit_facts` and of `kmipkit_capabilities`, and an answer more
  in `kmipkit_call` ([`contract.md`](contract.md#what-05-brought)). 0.4 has fields more at the end of `kmipkit_new_key`, of `kmipkit_facts` and of
  `kmipkit_capabilities`: how a new key is going to be used, the way it was made for, and
  what a backend can say of itself, `identity` among it ([`contract.md`](contract.md#what-04-brought)). 0.3 has two functions more at the
  end of the table, `encapsulate` and `decapsulate`. A library built with the header of
  either, or of 0.2, is loaded as it is, and has nothing of what is newer.
- **The `parameters` of a new key and of its facts are a list of pointers**, as many as
  `parameters_count` says, so that the structure they lead to can grow.

[Decision 0076](decisions/0076-a-plugin-as-a-c-library.md) has the reasons.
