# Writing a plugin

From an empty folder to a plugin that runs in a process of its own, passes
the checker and serves keys to KMIPKit-Server.

The plugin of this page is
[`contract/kmipkit-plugin-example`](../contract/kmipkit-plugin-example/src/main.rs):
some 300 lines in one file, under Apache-2.0, as all you need to write
yours. Its backend is a folder with a file for each key. **It protects
nothing**: it shows how a plugin is written, and is not for keys that
matter.

[`contract.md`](contract.md) has the rules a plugin keeps. Read it before you
write one for a real backend.

## What there is for you

Everything here is under Apache-2.0, and depends on nothing under the AGPL.

| | What it is |
|---|---|
| [`kmipkit-plugin`](../contract/kmipkit-plugin/src/backend.rs) | The contract: the two traits you write, and their types. [`contract.md`](contract.md) has its rules |
| [`kmipkit-plugin-process`](../contract/kmipkit-plugin-process/src/lib.rs) | Makes a process of your plugin: the socket, who may connect, the messages, the end |
| [`kmipkit-plugin-check`](../contract/kmipkit-plugin-check/src/lib.rs) | The checker. [`contract-checks.md`](contract-checks.md) says what it looks at, and [`plugin-report.md`](plugin-report.md) how to read what it says |
| [`kmipkit-plugin-fake`](../contract/kmipkit-plugin-fake/src/lib.rs) | A backend in memory with every call. To read, and to try what calls a plugin |
| [`kmipkit-plugin-c`](../contract/kmipkit-plugin-c/include/kmipkit_plugin.h) | For a plugin in C: its headers, the program that loads it and an example. [`plugin-author-c.md`](plugin-author-c.md) is its guide |
| [`kmipkit-plugin-grpc`](../contract/kmipkit-plugin-grpc/proto/plugin.proto) | The messages, for a plugin in any other language |
| [`kmipkit-plugin-example`](../contract/kmipkit-plugin-example/src/main.rs) | The plugin of this page, to copy, with its [unit of systemd](../contract/kmipkit-plugin-example/systemd/kmipkit-plugin-example.service) |

## Why a process of its own

A plugin can be compiled into the server, or run apart. Apart:

- A defect in it, or in the library of your HSM, does not reach the memory
  of the server, nor makes it fall.
- It runs as another user, and the system can take the network and the files
  away from it.
- It is a program of yours. It is not linked with the server, which is under
  the AGPL, and everything it is built on is under Apache-2.0 or as
  permissive. (This is not legal advice.)

You write the same code either way: two traits. To compile it in, and ship a
server under your own name, go on with [`vendor-program.md`](vendor-program.md)
once you have a plugin.

## 1. The folder

You need Linux, Rust 1.94 or later ([rustup](https://rustup.rs)), a C
compiler, and OpenSSL 3 with its headers. In Debian and Ubuntu, all but Rust
is `sudo apt install build-essential pkg-config libssl-dev git curl`.
Nothing is published yet, so the packages come from the repository.

```bash
cargo new kmipkit-acme
cd kmipkit-acme
```

In `Cargo.toml`:

```toml
[dependencies]
kmipkit-plugin = { git = "https://github.com/garaguv/KMIPKit-Server" }
kmipkit-plugin-process = { git = "https://github.com/garaguv/KMIPKit-Server" }
serde_json = "1"

[dev-dependencies]
kmipkit-plugin-check = { git = "https://github.com/garaguv/KMIPKit-Server" }
```

`Cargo.lock` keeps the commit you began with. The contract is version 0.5,
and while it begins with 0 a new version may ask for changes in a plugin.

Then put the example in the place of `src/main.rs`, and follow the page with
it at hand:

```bash
curl --fail --output src/main.rs https://raw.githubusercontent.com/garaguv/KMIPKit-Server/main/contract/kmipkit-plugin-example/src/main.rs
cargo test
```

The test is the checker, and it passes. From here on, change it into yours.

## 2. `main`

```rust
fn main() -> ExitCode {
    kmipkit_plugin_process::run(Example)
}
```

That is the whole of the process. `run` reads the command line, makes the
socket, lets in the server alone, and ends when it is told.
[What it does](#what-the-library-does) is below.

## 3. Who it is, and how it opens

```rust
impl Plugin for Example {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("example", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }
```

**Choose the name once.** The catalogue of a server remembers it, and does
not open with another.

`open` receives the settings the operator wrote for your plugin, as JSON:

```rust
        let settings: serde_json::Value = serde_json::from_str(&config.settings)
            .map_err(|_| wrong("the settings are not JSON"))?;
```

- Settings that are wrong answer `BadSettings`, and so does a PIN the device
  refuses. The server does not try again by itself.
- A backend that cannot be reached now is `Unavailable`. The server tries
  again.
- **Give `open` a limit of its own**, if it waits for a network: it receives
  no deadline. The server waits for `plugin.timeout_seconds`.
- The process may be opened, closed and opened again many times: the server
  does it each time it connects.
- **Do not take a secret in the settings if you can help it.** They are in
  the configuration file of the server. Take the path of a file that only
  the user of the plugin can read.

## 4. What it can do

```rust
        let mut capabilities = Capabilities::new(Storage::Resident, software, 8, 64 * 1024);
```

The keys live in the backend and not in the reference; it takes 8 calls at
once, and up to 64 KiB of data in each. The optional calls are declared one
by one, and the server does not send the others. They must be the same each
time the backend is opened.

If your backend is a service that keeps keys for others, or a device that chooses, look
also at these. Each has a default that says "nothing special":

| Your backend | Say |
|---|---|
| Fixes the mode, the padding or the hash of a key when it makes it, or has one use for each key | Make it for `CreateKey::parameters` or refuse; if they are empty, for what your operator wrote in a setting of yours, or refuse. Say the way in `KeyFacts::parameters` ([`contract.md`](contract.md#how-a-new-key-is-going-to-be-used)). In the page of your plugin, tell how that setting is written |
| Makes the IV itself, and takes none | `makes_iv`, with the modes |
| Undoes RSA-OAEP with some hashes, or with one for the data and for the mask | `oaep`. **Without it, what the server encrypts in another way is lost** |
| Takes less data in some calls | `limits` |
| Is one of several that the settings could name: an account, a cluster, a token | `identity`. **Without it, a server whose settings come to name another believes that all its keys are gone** ([`contract.md`](contract.md#which-backend-it-is)) |
| Erases a key days later | `DestroyKind::Scheduled`, and answer `Destroyed::Scheduled` each time |
| Charges for each request, or counts them | Nothing. Answer `health` without asking it, and wait when it says that it is asked too often: `NoSpace` at the deadline |
| Has the keys of others too | Nothing. List only those you made, unless a setting of yours says otherwise |

## 5. The calls

Four are required: `capabilities`, `health`, `describe_key` and
`destroy_key`. The example has four more: `create_key`, `export_key`,
`find_key` and `random`. It does not encrypt, make key pairs, sign, make
MACs nor share secrets, does not declare it, and so the server never asks for it. Those calls
are yours to add, with the cryptography of your backend:
[`contract.md`](contract.md) has the rules of each, and
[`kmipkit-plugin-fake`](../contract/kmipkit-plugin-fake/src/lib.rs) has them
all, written.

What decides whether a plugin is right is what it does when something goes
wrong:

- **Look at the deadline first**, and give it to whatever you wait for: a
  thread that is waiting cannot be cut.

  ```rust
  fn in_time(ctx: &Context<'_>) -> Result<(), BackendError> {
  ```

- **Say `OutcomeUnknown` when you do not know.** Any other error promises
  that nothing changed. The example does it when a key is in its place and
  the disk does not say that it will stay.
- **A creation that is repeated creates nothing**, if your backend has
  labels: `AlreadyExists`. The example writes the key under another name and
  then gives it its own, which fails if there is one.
- **A creation that is cut leaves nothing behind.** The process can be
  killed at any line. The example takes away what one left when it opens: a
  file with a key that nobody would destroy.
- **A backend that is away has not lost its keys.** `KeyNotFound` says that
  a key was destroyed. If the network is down, the device is off or the
  login was lost, the answer is `Unavailable`. The example looks at its
  folder before it says that a file is not there:

  ```rust
        match self.0.is_dir() {
            true => nothing_done(error),
            false => BackendError::new(ErrorKind::Unavailable, "the folder is not there"),
        }
  ```

- **A reference is for ever.** It holds nothing that changes at a restart,
  and its first byte is the version of its format:

  ```rust
        let key = KeyRef([&[1], req.id.0.as_bytes()].concat());
  ```

- **An error is read by people**, in the log of the server. Put nothing
  secret in it.

## 6. The checker

In a test, against your code:

```rust
        let report = check(&Example, &Config::new(settings));
```

And **through the process**, as the server will reach it. Build the server
from a copy of the repository, and write a file `plugin.yaml` beside your
`Cargo.toml`:

```bash
git clone https://github.com/garaguv/KMIPKit-Server
cargo build --manifest-path KMIPKit-Server/Cargo.toml --package kmipkit-server
cargo build
mkdir -m 700 keys
```

```yaml
plugin:
  name: example
  program: target/debug/kmipkit-acme
  settings:
    folder: keys
```

```bash
KMIPKit-Server/target/debug/kmipkit-server check-plugin plugin.yaml
```

It starts your program where you are, plays the checks over its
socket, stops it and ends with 0 if none failed. The report ends with:

```
9 passed, 0 failed, 9 not declared, 5 not tried
```

A check is not declared when the backend does not say it does what the
check is about: the example does not encrypt, sign, make MACs, share secrets, wrap keys, derive them nor join them, keeps no
states and does not list its keys. It is not tried when the backend says so
and the checker does not know how to try it, or was not asked to: the last
five are the
[endurance part](plugin-report.md#the-endurance-part), which `--endurance
<seconds>` asks for. With `--json <file>` the same
report is written for a machine. [`plugin-report.md`](plugin-report.md) says
how to read a report, and what one with no failure does not say. **The
checker creates keys and destroys them**: give it a backend for tests.

For a plugin that is running already, write `process` with its socket and
its user in the place of `program`
([`configuration.md`](configuration.md#a-plugin-in-another-process)). It has
one connection: stop the server first.

### Before you give it to anybody

Run the checker with a time, from a test.
[The endurance part](plugin-report.md#the-endurance-part) makes many calls at
once, takes your backend away and brings it back, and looks at what grows.

**Only you know how to take your backend away**, so you give the checker a
switch: a function that does it with `false`, and brings it back with `true`.
It returns when it is done, and an error says why it could not. That of the
example moves its folder:

```rust
        let (here, away) = (folder.clone(), folder.with_extension("away"));
        let switch = Switch::new(move |there| {
            let (from, to) = match there {
                true => (&away, &here),
                false => (&here, &away),
            };
            std::fs::rename(from, to).map_err(|error| error.to_string())
        });
        let mut options = Options::default();
        options.endurance = Some(Duration::from_secs(5));
        options.switch = Some(switch);
        let report = check_with(&Example, &Config::new(settings), &options);
```

| Your backend | A switch |
|---|---|
| Is another server | Stop its container and start it, or put a proxy in front that closes the connections: [the tests of the KMIP bridge](../plugins/kmipkit-plugin-kmip/tests/server.rs) have one |
| Is a device with a library | A library in front that fails when it is told: [the tests of the PKCS#11 plugin](../plugins/kmipkit-plugin-pkcs11/tests/failures.rs) have one. Or a person who takes the token out |

The plugin stays open meanwhile. A switch that starts the device again tries
that its keys are there after a restart. Without a switch that check is "not
tried", and `check-plugin` has none.

Give it minutes and not seconds the last time, and tell it your secrets
(`Options::secrets`), so that it looks for them in your errors.

## 7. A server with it

The [lab](installation.md#from-the-sources) takes the same block, in its lab
file. It starts your program, and ends it when it stops:

```bash
KMIPKit-Server/target/debug/kmipkit-server lab lab.yaml lab
```

**Only a lab does this.** Your program is then of the same user as the
server, so nothing keeps one from the memory and the files of the other. If
it falls, nobody starts it again. If the server is killed, it stays.

## 8. Installing it

With systemd, as a user of its own:
[`installation.md`](installation.md#with-systemd) has the steps, and
[`kmipkit-plugin-example.service`](../contract/kmipkit-plugin-example/systemd/kmipkit-plugin-example.service)
is the unit to copy. Change its name everywhere. What yours may need besides:

| Your backend | In the unit |
|---|---|
| Is in the network | Take out `PrivateNetwork=`, and write `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`. In `IPAddressAllow=`, its address. **`IPAddressDeny=any` stays**: without it every address is allowed |
| Is a device of this machine | `PrivateDevices=no`, `DevicePolicy=closed` and `DeviceAllow=` for that device |
| Has a library that makes code as it runs | `MemoryDenyWriteExecute=no`. Ask its author why first |

Without systemd, start it before the server:

```
kmipkit-acme --socket <whole path> --server-user <number> [--log-level <level>]
```

`--socket` is in a folder of its own, which it makes if it is missing.
`--server-user` is what `id -u` says of the user of the server. The group of
the process must be one that the user of the server is in: the folder and
the socket are of it.

## What the library does

[Decision 0031](decisions/0031-a-plugin-in-another-process-its-own-side.md)
has the reasons.

| When | What happens |
|---|---|
| Another user connects, though it is in the group | It is closed before a byte is read. The log says who |
| A second connection comes | It waits up to 5 seconds for the first to end, and is closed |
| The connection is cut | The calls under way end, the backend is closed, and then the next connection is served |
| A request is too large, is broken or comes late | It does not reach your code |
| More calls come than your `max_concurrent` | They wait, until little of their time is left. The server is told that you take 512 at most |
| Your code panics | The server is told `OutcomeUnknown`. The log has the line of the code, and not the text of the panic. The process goes on |
| `SIGTERM` | The calls under way have 30 seconds to end and be answered, and then the backend is closed. One that changes something and is slower is waited for, though its answer is lost. The library never cuts it. The system does: in the unit, 90 seconds after the `SIGTERM` |

**What is left to you:**

- **A call that never returns keeps its place, and at the end the whole
  plugin**: no other connection is served while it runs. Give every wait a
  limit.
- **Your log.** The library writes no secret in it. Use the crate `log`, and
  do not write a request. Not `eprintln!`, which panics when it cannot write.
- **The memory you use.** What the contract gives in a `Secret` is erased
  when it is dropped. The copies you make are yours to erase. Those of the
  HTTP/2 library, of the kernel and of a library in C are out of reach: a
  key that is exported stays for a while in the memory of the process. There
  are no core dumps. Swap is turned off in the unit.
- **Threads.** `Backend` is called from many at once.

## In another language

**In C or C++**, write a shared library: [`plugin-author-c.md`](plugin-author-c.md) is
its guide, from an empty folder. The program that loads it does what is above.

In any other, the messages are in
[`plugin.proto`](../contract/kmipkit-plugin-grpc/proto/plugin.proto), under
Apache-2.0, and [`contract.md`](contract.md#the-contract-as-messages) has
what the server expects of the process. What the library above does is what
yours has to do. `check-plugin` works with it, whatever it is written in;
with `program`, it must take the three options of the command line.
