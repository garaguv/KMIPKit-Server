# A server under your own name

For a vendor that wants to ship a KMIP server for its product: from an empty
folder to a program of yours, with your plugin compiled in, that answers a
client.

You write a `main` of a few lines and a plugin. The rest is KMIPKit-Server as a
library: the same commands, the same [configuration file](configuration.md) and
the same behaviour as `kmipkit-server`, which is built in the same way.

The program of this page is in the repository, and the continuous integration
builds it, starts it and speaks KMIP to it:
[`server/kmipkit-server-vendor-example`](../server/kmipkit-server-vendor-example/src/main.rs).

> **Not for production**, as the server it is built on: no external audit, and
> one maintainer. Nothing is released. The four names this page uses of the
> library (`main`, `Product`, `BuiltIn` and `settings`) are not stable: until
> version 1.0, any version may change them.

## First, the licence

**Your program is one work with KMIPKit-Server, which is under the
AGPL-3.0-only.** You have two ways:

| | What you do |
|---|---|
| The AGPL | You give your whole program, your plugin too, under the AGPL-3.0-only: its source to whoever you give the program to, and to whoever uses it over a network |
| A commercial licence | You buy it from the maintainers. The [front page](../README.md#licences) says whom to write to |

If you want neither, do not compile your plugin in: a [plugin in a process of its
own](plugin-author.md) is a program of yours, built on Apache-2.0 packages alone. So
is [a library in C](plugin-author-c.md), which a program of this project loads.

This is not legal advice. Ask a lawyer before you ship.

## Compiled in, or in a process of its own?

| | Compiled in | [In a process of its own](plugin-author.md) |
|---|---|---|
| What you ship | One program, with your name | Your plugin, beside `kmipkit-server` |
| A defect in the plugin, or in the library of your device | Reaches the memory of the server, with every key that is in it, and can make it fall | Stays in its process |
| A call that does not end | **Cannot be cut**: the client waits, and the place it takes is lost | Is cut at its time |
| The licence | The table above | Yours |

The plugin is the same code: two traits. You can begin in one way and go to the
other. A [library in C](plugin-author-c.md) is always in a process of its own.
[`threat-model.md`](threat-model.md) says what the server protects, and from whom.

## 1. The folder

You need what [`plugin-author.md`](plugin-author.md#1-the-folder) says, and a
PostgreSQL 18 for the catalogue.

```bash
cargo new acme-kms
cd acme-kms
```

In `Cargo.toml`:

```toml
[dependencies]
kmipkit-plugin = { git = "https://github.com/garaguv/KMIPKit-Server" }
kmipkit-plugin-fake = { git = "https://github.com/garaguv/KMIPKit-Server" }
kmipkit-server = { git = "https://github.com/garaguv/KMIPKit-Server" }
serde_json = "1"
```

`Cargo.lock` keeps the commit you began with. `kmipkit-plugin-fake` stands for your
device in this page: **it protects nothing**, and its keys are gone when the
program ends.

## 2. `main`

```rust
use std::process::ExitCode;

use kmipkit_server::settings::{Setting, block, count, file};
use kmipkit_server::{BuiltIn, Product};

mod plugin;

static ACME: Product = Product {
    vendor: "Acme",
    name: "Acme KMS",
    version: env!("CARGO_PKG_VERSION"),
    source: Some("https://example.com/acme-kms/source"),
    // Acme says it to its customers in its own manual.
    notice: false,
    plugins: &[BuiltIn {
        plugin: || Box::new(plugin::Acme::default()),
        check: |settings| plugin::Settings::read(settings).map(drop),
        files: &[],
        secret_files: &["pin_file"],
        about: "Keeps the keys in the device of Acme.",
        settings: Some(settings),
    }],
};

/// The settings of the plugin, for the web console.
fn settings() -> Setting {
    let settings = vec![
        count("slot", "The slot of the device.", None, 7)
            .minimum(0)
            .required(),
        file("pin_file", "The file with the PIN, in one line.")
            .private()
            .required(),
    ];
    block("settings", "The settings of the plugin of Acme.", settings)
        .required()
        .page("https://example.com/acme-kms/settings")
}

fn main() -> ExitCode {
    kmipkit_server::main(&ACME)
}
```

| Of `Product` | What it is |
|---|---|
| `vendor` | Who you are: the *Vendor Identification* that *Query* answers |
| `name`, `version` | Of your product: the *Product Name* and the *Server Version* |
| `source` | Where the source of **your** program is, all of it. The AGPL (section 13) asks you to offer it to whoever uses it over a network. `None` only with a commercial licence |
| `notice` | Whether each start says what the server is not fit for. [Below](#what-you-may-take-away-and-what-you-may-not) |
| `plugins` | Yours. Those of `kmipkit-server`, `software` and `kmip`, are not in your program. A plugin in a process of its own can still be used, with `plugin.process` |

## 3. The plugin

Copy [`plugin.rs`](../server/kmipkit-server-vendor-example/src/plugin.rs) to `src/`.
How a plugin is written is in [`plugin-author.md`](plugin-author.md), and its rules in
[`contract.md`](contract.md). What is of this page is `BuiltIn`, which says how the
server treats it:

| Of `BuiltIn` | What it is |
|---|---|
| `plugin` | Makes the plugin, and opens nothing. The name in its `info` is the one the file writes in `plugin.name`. **Never change it**: a catalogue opens with the plugin it was made with, and with no other |
| `check` | Says whether the settings are right, and opens nothing. `validate`, each start and each time the file is read again ask it |
| `files` | The settings that are the path of a file. One that does not start at the root is taken from the folder of the configuration file |
| `secret_files` | The same, for files with a secret. The server refuses one that others than its owner can open, before your plugin sees it |
| `about` | What your plugin does, in one line, for whoever chooses it in the web console |
| `settings` | Your settings, described for the web console with the functions of `kmipkit_server::settings`. [Below](#its-settings) |

### Its settings

They are the block `plugin.settings` of the configuration file:

```yaml
plugin:
  name: acme
  settings:
    slot: 1
    pin_file: pin
```

Your plugin has them as JSON text, twice: in `check`, and in `Plugin::open`, once,
when the server starts. [`configuration.md`](configuration.md#plugin-where-the-keys-are)
says how the YAML becomes JSON.

- **Refuse a setting you do not know**, as the rest of the file does. The server
  cannot do it for you: it does not know your settings.
- **A secret is never a setting.** It is in a file of its own, and the setting is
  its path.
- **Describe each one in `settings`** if your program has the web console: its name, what
  it is, its limits, its default, and whether it is required. The console draws its form
  from that. One you do not describe is never shown there, because it may be a secret: the
  console says that it is set, and not what it is. With `settings: None` it says so of all.
- **An error quotes no value.** It is shown on the terminal and in the log. Mind the
  errors of `serde`, which quote what they found: name the setting and say what it
  must be.
- Keep a secret in a `Secret` of `kmipkit`, which erases it.

What your plugin writes with the crate `log` is in the log of the server from `warn` up.

## 4. A server that answers

The [lab](installation.md) makes test certificates, so that you can try it with
nothing but a PostgreSQL. In `lab.yaml`, with where yours is:

```yaml
catalogue:
  host: 127.0.0.1
  database: kmipkit
  user: kmipkit
  password_file: catalogue-password
plugin:
  name: acme
  settings:
    slot: 1
    pin_file: pin
```

```bash
(umask 077; echo 123456 > pin; echo "the password of the catalogue" > catalogue-password)
cargo run -- lab lab.yaml lab
```

It says what it is, and then `listening on 127.0.0.1:5696`. `lab/clients` has the
certificates of four clients: [`installation.md`](installation.md#using-it) says how
to use them. For a server that is not a lab, write a
[configuration file](configuration.md) and use `run`.

Before you give it to anybody, play the checker of the contract against it:

```bash
cargo run -- check-plugin lab.yaml
```

## What it says of itself

| Where | What |
|---|---|
| `acme-kms --version`, and the first lines of `run` and `lab` | Your name, version, vendor and source; and the version of KMIPKit-Server under it, its licence and its source |
| `acme-kms status` | The last line: `server: Acme KMS 1.2.0, on KMIPKit-Server 0.1.0` |
| The [web console](console.md), if you build it with the feature `console` of `kmipkit-server` | Your name and version, those of KMIPKit-Server under it, its licence, and where the two sources are |
| *Query*, *Query Server Information* | Your vendor, name and version in their fields. In *Build Level*, the text of `--version`: it is how a client over the network learns where the source is |
| The [metrics](metrics.md) | `kmipkit_build_info` has the version of KMIPKit-Server, not yours |
| How to use it, and errors | The name of the program file |

The documentation of this repository says `kmipkit-server` where yours has its own
name.

## What you may take away, and what you may not

- **You may take away the notice** of each start, which says what the server is not
  fit for and what it does not cover: `notice: false`. What it says is still true.
  Today it says **not for production**: if you take it away, tell your customers
  yourself.
- **You may not take away what it is built on**: the version of KMIPKit-Server, its
  licence and where its source is. The AGPL keeps the legal notices of a work, and
  there is no setting for it.
- A lab always says that it is a lab.
