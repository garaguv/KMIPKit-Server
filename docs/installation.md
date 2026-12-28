# Installing it: the lab

> **This is a laboratory. Not for production, and not for a real key.**
> The lab makes its own test certificates and its own test master key.
> Whoever can read its folder, or is an administrator of the machine, has
> every key in it. The server says so each time it starts.

**What "at your own risk" means today.** Nobody from outside has audited
this server. One person maintains it. There is no release, and no promise that
the next version opens the catalogue of this one. A backup can be restored
([`backup.md`](backup.md)), and only its tests have done it. If the server loses
your keys or gives them to somebody, there is nobody to call. So put in it only what you can lose and
what anybody may read. [`threat-model.md`](threat-model.md) says what the server
stops and what it does not, and what is left to whoever installs it.

There are two ways to run the lab. Both need the sources: nothing is
published, neither a program nor an image.

| | You need | Use it to |
|---|---|---|
| [With Docker](#with-docker) | Docker with Compose, and `openssl` | Try the server |
| [From the sources](#from-the-sources) | Rust, OpenSSL with its headers, and a PostgreSQL 18 | Change the server, or try it without its image |

## With Docker

From the root of the repository:

```bash
(umask 077; echo "POSTGRES_PASSWORD=$(openssl rand -hex 32)" > deploy/.env)
docker compose --file deploy/compose.yaml up --build --detach --wait
```

The first line makes the password of PostgreSQL, in a file that is not
committed ([`deploy/.env.example`](../deploy/.env.example)). The second
builds the image, which takes some minutes the first time, and ends when
the server listens. It listens on `127.0.0.1:5696`, and over HTTPS on
`127.0.0.1:5697`, for this machine and nobody else. For other ports, write
`KMIP_PORT=5796` and `KMIP_HTTPS_PORT=5797` in `deploy/.env`.

Take out what a client needs:

```bash
docker compose --file deploy/compose.yaml cp server:/home/nonroot/lab/clients lab-clients
```

Then [use it](#using-it). The rest of its life:

```bash
docker compose --file deploy/compose.yaml logs server      # what it says
docker compose --file deploy/compose.yaml stop             # everything stays
docker compose --file deploy/compose.yaml down --volumes   # EVERYTHING GOES: keys, catalogue, certificates
```

### What is in it

- **The server**, in an image built from this repository
  ([`deploy/Dockerfile`](../deploy/Dockerfile)). It runs as the user 65532,
  not root, with no capability of the system. The image has the server, the
  software plugin as a program of its own, their licence, the C library and
  OpenSSL. It has no shell, and no secret.
- **PostgreSQL 18**, the official image. It has no network: the server
  reaches it through a Unix socket in a volume the two share, with the
  password of `deploy/.env`.
- **Three volumes**: `lab`, with the certificates and the master key;
  `postgres-data`, with the catalogue; and the socket. **The first two go
  together**: the catalogue without its master key opens no key.
- **Two health checks.** That of the server is `kmipkit-server health`
  ([below](#is-it-there)).

Its settings are in [`deploy/lab.yaml`](../deploy/lab.yaml). After changing
them: `docker compose --file deploy/compose.yaml restart server`.

## From the sources

Rust 1.94 or later, a C compiler, and OpenSSL 3 with its headers: 3.5 or later for
[ML-KEM](crypt.md#a-secret-to-share), and the rest works without it. And a
PostgreSQL 18 or later, with a database and a role that owns it. If you have
none, the script of the tests starts one in a container, on port 15432, and
prints its address, `postgresql://kmipkit:<password>@127.0.0.1:15432/kmipkit`:

```bash
scripts/test-postgres.sh start
```

Write the password, alone, in a file `postgres-password`, and beside it a
**lab file**, `lab.yaml`, that says where PostgreSQL is:

```yaml
catalogue:
  host: 127.0.0.1
  port: 15432
  database: kmipkit
  user: kmipkit
  password_file: postgres-password
```

```bash
chmod 600 postgres-password
cargo build --release --locked --package kmipkit-server
target/release/kmipkit-server lab lab.yaml lab
```

The last argument is the folder of what the lab makes. The server runs until
`Ctrl+C` or `SIGTERM`.

## What `lab` does

```
kmipkit-server lab <lab file> <folder>
```

1. It says that it is not for production, that it is a lab, and what version it is,
   with its licence and where its source is. Always, whatever its `log_level`.
2. It makes in the folder what is not there:

   | File | What it is |
   |---|---|
   | `clients/test-ca.pem` | The authority that signed the certificates. **Its key is written nowhere**: nothing else can be signed with it |
   | `clients/test-client-1.pem` and `.key`, to `test-client-4` | Four clients |
   | `clients/test-administrator.pem` and `.key` | A fifth, which has to give a user and a password too: `administrator` and `password`, those of the OASIS test cases. It may [make users](configuration.md#users-made-by-kmip) |
   | `clients/test-administrator.p12` and `clients/test-console-password` | Only in a program built with the [web console](console.md#in-a-lab): the same certificate and key, for a browser, and the password of that file and of a second user, `operator`. It is made for each lab |
   | `test-server.pem` and `.key` | The certificate of the server, for `localhost` and `127.0.0.1` |
   | `test-master.key` | The master key of the software plugin |

   Every name starts with `test-`, and the name in every certificate with
   `TEST`. The keys are for their owner alone.
3. It starts a server with them and with the software plugin.

- **The lab file is a [configuration file](configuration.md) without what
  the lab makes.** `clients` is refused, `listen` has `address` alone, and
  `plugin` is only for [a plugin the lab starts](#a-plugin-the-lab-starts)
  and for the [KMIP bridge](plugin-kmip.md).
  Any other setting may be written, with the same meaning and default.
- **It listens on `127.0.0.1:5696`** unless `listen.address` says otherwise.
  If it is asked to listen beyond the machine it does, and warns each time.
  With `listen.https` it opens [the door over
  HTTPS](configuration.md#listenhttps-a-second-door-over-https) too, with the same
  certificates.
- **The clients may ask for every operation**, *Obliterate* too. None
  sees the objects of another, and none has the special permission to decrypt
  with a key that is *Deactivated* or *Compromised*
  ([`crypt.md`](crypt.md#a-key-that-is-no-longer-active)).
- **The certificates end after 60 days.** A lab that starts on their last
  day, or later, makes all of them again: take the files of the clients out
  again. The clients keep their objects. The master key is never made again.
- **The catalogue of a lab is of a lab.** `kmipkit-server run` does not open
  it, and `lab` does not open the catalogue of a server.
- **Do not lose the folder and keep the catalogue**: without its master key
  no key opens. Throw both away.

### A plugin the lab starts

A lab can have its plugin in a process of its own, and start it. In the lab
file:

```yaml
plugin:
  name: acme
  program: target/debug/kmipkit-acme
  settings:
    pin_file: /home/me/acme/pin
```

- **`program`** is the path of the plugin, from the folder of the lab file
  unless it is whole. It is started with `--socket`, `--server-user` and
  `--log-level`, which is what a plugin made with
  [`kmipkit-plugin-process`](plugin-author.md) takes. For a
  [library in C](plugin-author-c.md#1-the-folder) it is a script of two lines, which
  adds `--library`. The socket is in a
  folder of its own, with a new name each time, in the temporary folder of
  the system (`TMPDIR`, or `/tmp`).
- `name`, `settings` and `timeout_seconds` are those of any
  [`plugin`](configuration.md#a-plugin-in-another-process). The software
  plugin with no `settings` takes the master key of the lab: with
  `name: software`, its program is `kmipkit-plugin-software`, of the package
  `kmipkit-plugin-software-process`. The image has it in `/usr/local/bin`.
- When the lab stops, it tells the plugin to stop and waits for it.

**It is only for a lab.** `kmipkit-server run` refuses `program`. The plugin
runs as the same user as the server, so nothing keeps one from the memory
and the files of the other. If it falls, nobody starts it again. If the
server is killed, it stays running.

## Using it

Any client of KMIP 2.0, 2.1 or 3.0 that speaks TTLV over TLS and has a
certificate. For one, the command line of
[KMIPKit](https://github.com/garaguv/KMIPKit)
(`cargo install --locked kmipkit-cli`):

```bash
export KMIP="--host 127.0.0.1 --ca lab-clients/test-ca.pem
  --cert lab-clients/test-client-1.pem --key lab-clients/test-client-1.key"
kmipkit config check $KMIP
kmipkit key create --name payments --activate $KMIP
kmipkit key list $KMIP
```

(From the sources the folder is `lab/clients`.) A client on another machine
finds a certificate that is not for the name it used: the lab is for this
machine.

### When something does not work

The server says why in its log, and nothing to the client.

| What happens | Why |
|---|---|
| The TLS handshake fails | The client shows no certificate of this lab. After a `down --volumes` the lab is another, and so are its certificates: take them out again |
| `the catalogue was made with the plugin ...` | The catalogue is of a server and not of a lab, or the other way round. Use an empty one |
| `its keys are in the backend ..., and the plugin now has ...` | The settings of the plugin name another token or another server. Correct them, or [accept it](configuration.md#the-backend-of-a-catalogue) |
| The keys of before are listed, and *Get* and *Encrypt* give *Permission Denied* | The master key is not the one of the catalogue: the folder of the lab was lost. Start with both empty |
| `others than its owner can open it` | `chmod 600` on the file it names |

## Is it there?

```bash
kmipkit-server health 127.0.0.1:5696
```

It ends with 0 if a server attends at that address, and with 1 if not. It
opens a connection, says nothing and waits for the server to close it, so a
server that hangs with its port open is not well, and a program that says
something first is another. It needs no certificate,
asks for nothing, and leaves no line in the audit trail; in the log, one at
`debug`.

It does not say how PostgreSQL or the backend are. A server with its
database down attends, and answers errors. `kmipkit-server status`, for a
server whose file has a `status_socket`, says whether it can serve and, apart,
whether its backend answers
([`configuration.md`](configuration.md#status_socket-whether-it-can-serve)).
For something that watches it all the time there are [its metrics](metrics.md).

## A server that is not a lab

There is no guide for one, because it is not for production. How `run`
starts, with certificates and a master key of your own and the clients you
enrol, is in [`configuration.md`](configuration.md). The image runs it too:
its entry point is the program, and what it reads is given to it in volumes.
Read first [what you have to do yourself](threat-model.md#what-whoever-installs-it-has-to-do).

**Its memory has keys.** The server, and each of its commands, turns its own
core dumps off before it reads anything, on Linux, and so does a plugin made with `kmipkit-plugin-process`.
Swap is of the machine: turn it off, or keep the services out of it, as the
units below do.

### With systemd

The units, for the server and for a plugin in a process of its own:

| Unit | What it is |
|---|---|
| [`kmipkit-server.service`](../deploy/systemd/kmipkit-server.service) | The server, with `/etc/kmipkit-server/server.yaml` |
| [`kmipkit-plugin-example.service`](../contract/kmipkit-plugin-example/systemd/kmipkit-plugin-example.service) | The [example plugin](plugin-author.md), which protects nothing. Copy it for yours, and change its name everywhere. A [library in C](plugin-author-c.md#8-installing-it) changes `ExecStart` too |
| [`kmipkit-plugin-pkcs11.service`](../plugins/kmipkit-plugin-pkcs11/systemd/kmipkit-plugin-pkcs11.service) | The [PKCS#11 plugin](plugin-pkcs11.md#installing-it), whose keys are in a token |

Each side has its user, and they share the group of the socket:

```bash
sudo groupadd --system kmipkit-plugin
sudo useradd --system --user-group --groups kmipkit-plugin --shell /usr/sbin/nologin kmipkit-server
sudo useradd --system --gid kmipkit-plugin --shell /usr/sbin/nologin kmipkit-plugin-example
sudo install kmipkit-server kmipkit-plugin-example /usr/local/bin
sudo install --mode 644 kmipkit-server.service kmipkit-plugin-example.service /etc/systemd/system
echo "SERVER_USER=$(id -u kmipkit-server)" | sudo tee /etc/kmipkit-plugin.env
sudo install --directory --owner kmipkit-server --group kmipkit-server --mode 700 /etc/kmipkit-server
sudo install --owner kmipkit-server --group kmipkit-server --mode 600 server.yaml server.key postgres-password /etc/kmipkit-server   # and every other file it names
```

`SERVER_USER` is the only user the plugin serves. In
`/etc/kmipkit-server/server.yaml`, which is of the user `kmipkit-server` as
every file it names. Nobody else reads it: it says who the clients are, and
the `settings` of a plugin may have a secret:

```yaml
plugin:
  name: example
  process:
    socket: /run/kmipkit-plugin-example/plugin.sock
    user_id: 990    # what id -u kmipkit-plugin-example says
  settings:
    folder: /var/lib/kmipkit-plugin-example
```

```bash
sudo systemctl enable --now kmipkit-plugin-example
sudo -u kmipkit-server kmipkit-server validate /etc/kmipkit-server/server.yaml
sudo systemctl enable --now kmipkit-server
```

- **The plugin starts first**: the server does not start without it. The
  unit of the server knows it by the name `kmipkit-plugin.service`, which is
  an alias in the unit of each plugin. A server has one plugin, and the
  system does not enable a second with that name.
- **A plugin that is started again is found by the server** in some seconds,
  which goes on running.
- **After a change of the clients or of the denied certificates**, `sudo systemctl
  reload kmipkit-server` has the server read them, with no restart. `systemctl` says
  that the server was told, and not that the file was good: look at the log, or at
  the status
  ([`configuration.md`](configuration.md#reading-the-file-again)).
- **For a `status_socket`** the unit makes the folder `/run/kmipkit-server`.
- **The server is not started again if it ends with an error.** That is how
  it ends when the plugin refuses its settings, and a wrong PIN that is
  tried many times locks a token. So it does when PostgreSQL is not there
  yet: look at its log, and start it.
- **What the units take away from both**: every capability, new privileges,
  writing outside their own folders, the homes, the devices, the kernel, the
  processes of others, core dumps and swap. **From the plugin, the network
  too**: it has the socket and nothing else.
- **Do not add `PrivateUsers=yes`**: each side would see the other as the
  user 65534, and refuse it. Do not write a `.socket` unit either: the
  server would find that root listens.
- To stop, the plugin has 90 seconds: 30 for the calls under way, 10 for its
  backend, and the rest for one that changes something and is slow. Then the
  system kills it.
- **There is no `MemoryMax=`.** With one, the system kills the plugin when it
  passes it, though it is creating a key. Write it if you know what your
  backend takes.

The continuous integration installs the units and tries this.
[`configuration.md`](configuration.md#a-plugin-in-another-process) has what
the server checks of the plugin, and what happens when it is down.

### Before it holds anything

Make a copy of the catalogue and restore it, once, as
[`backup.md`](backup.md#rehearse-it) says.

## What it does

[`conformance.md`](conformance.md) has what it was tried with and what does
not pass. [`configuration.md`](configuration.md),
["What it does not do yet"](configuration.md#what-it-does-not-do-yet), has
what is missing.
