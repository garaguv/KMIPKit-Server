# The report of the checker

`kmipkit-plugin-check` ends with a report. It is what the author of a plugin
shows to say "this plugin was checked", and what somebody else reads to know
what that means. This page says how to read it, and what it does not say.

## How to get it

In a test, or in any program of yours:

```rust
use kmipkit_plugin::Config;
use kmipkit_plugin_check::{Options, check_with};
use kmipkit_plugin_fake::FakePlugin; // your plugin here

let report = check_with(&FakePlugin::new(), &Config::new("{}"), &Options::default());
println!("{report}");
std::fs::write("plugin-report.json", report.to_json())?;
assert!(report.passed(), "{report}");
# std::fs::remove_file("plugin-report.json")?;
# Ok::<(), std::io::Error>(())
```

Through the process of the plugin, as the server reaches it
([`plugin-author.md`](plugin-author.md#6-the-checker)):

```bash
kmipkit-server check-plugin plugin.yaml --json plugin-report.json
```

## The first line

```text
kmipkit-plugin-check 0.1.0: the plugin example 0.1.0, by KMIPKit, tried against contract 0.5 of KMIPKit-Server on 2026-12-25 (UTC). No KMIP was spoken: the server speaks KMIP 2.0, 2.1 and 3.0, and the contract knows no version of it. Libraries the plugin says it loaded: none. The core of KMIPKit-Server has had no external audit.
```

| It says | What that is |
|---|---|
| The checker and its version | The package that made the report. Another version may look at more |
| The plugin, its version and who wrote it | What the plugin says of itself (`PluginInfo`) |
| The contract | The version of [`contract.md`](contract.md) the checks are of |
| The day | When it ended, in UTC, by the clock of the machine |
| "No KMIP was spoken" | The checker calls the two traits of the contract. It sends no KMIP message, so it says nothing of how the server and the plugin together answer a KMIP client: [`conformance.md`](conformance.md) is where that is tried |
| The libraries | Each library of somebody else the plugin said it loaded, with the SHA-256 the plugin gave, and whether the checker read the same from the file. A library the plugin did not name is not there |
| "No external audit" | Nobody outside the project has reviewed the server. A plugin that passes is one part that was tried, in a server that was not |

The second line is the same in every report: it is what the checker saw on
that day, on the machine and with the backend of whoever ran it, and nothing
in it is signed.

## The checks

Each check has one of four ends.

| The report says | It means |
|---|---|
| `passed` | The backend did what the contract asks, in what the check tried |
| `FAILED` | It did not. The line below says what was asked and what came |
| `not declared` | The plugin does not say it does this, so the server will not ask for it. The line below says what is not declared |
| `not tried` | The plugin declares it, and the checker did not try it: it does not know the cipher or the key, or it was not asked to or given what it needs. The line below says why |

A `note` under a check is something it could not look at, something it
measured, or the key it used if that was not one of AES: a backend that makes only key
pairs is checked with a private key. The last line counts the four.

`<hidden>` in the reason of a check is where the backend wrote something it
must not show: a key, the data of a call, or a secret of the settings.
Check 15 fails for it, and the report does not repeat it. Only what the
checker knows to be secret is taken out: tell it the secrets of your
settings with `Options::secrets`, and read a report before you send it.
`kmipkit-server check-plugin` cannot know which of the settings are secret,
and takes out what the checker itself made or was given.

**A report with no `FAILED` does not say that the plugin does everything.**
Read what is not declared and what was not tried: a plugin that declares
nothing but `create_key` passes too.

## The endurance part

Checks 1 to 15, and 21, take a few seconds. Checks 16 to 20 are tried when they are
given a time, and are `not tried` without it:

```rust
use std::time::Duration;

use kmipkit_plugin::Config;
use kmipkit_plugin_check::{Options, Switch, check_with};
use kmipkit_plugin_fake::FakePlugin; // your plugin here

let plugin = FakePlugin::new();
let device = plugin.clone(); // what you have to turn your backend off
let mut options = Options::default();
options.endurance = Some(Duration::from_secs(2)); // give it minutes
options.switch = Some(Switch::new(move |there| {
    device.set_away(!there);
    Ok(())
}));
let report = check_with(&plugin, &Config::new("{}"), &options);
assert!(report.passed(), "{report}");
```

```bash
kmipkit-server check-plugin plugin.yaml --endurance 300
```

| Check | It needs | It says in a note |
|---|---|---|
| 16. Many uses of one key at the same time, up to `max_concurrent` and over it | | How many were answered, and refused over it |
| 17. Short deadlines, and a far one | | How many calls were done, and how late the latest was |
| 18. Long data that are crossed, and left half way | | How many were left, and how long a whole call waited |
| 19. The backend goes away and comes back | `Options::switch`: a function that stops the backend and starts it. The command has none | How long it took to use a key again |
| 20. What grows | Linux, and the process of the plugin, `Options::process`. The command knows it if it started the program | Memory, files and threads, before and after. A process of `kmipkit-plugin-process` lets nobody count its files: they are seen when the plugin runs inside the test |

The time is divided among the five. **It is a measure and not a limit**: each
thing is tried once at least, and a backend that is late takes longer. A
machine that is slow fails nothing. Memory fails check 20 when it grew after
each round of calls, once the process was warm, and 1 MiB or more in all. A
plugin that fills a cache for longer than that needs more time.

## What it does not say

- **That the plugin is safe to use.** The checks look at what the contract
  promises and a caller can see. [`contract-checks.md`](contract-checks.md)
  has each promise, and the ones nothing looks at: where the keys really
  are, whether a key that must stay can leave by another way, what the
  plugin writes in its own log, how the device behaves when it fails.
- **That it was tried with your backend.** The report is of the backend the
  author had: often one for tests.
- **That anybody but the author made it.** It is a text and a JSON file.
  Nothing signs it, and nobody keeps a list of them.
- **Anything of the server.** See the first line.

## The JSON

One object, in one line. `format` is 1; it changes when a field goes or
changes its meaning. New fields may come.

| Field | What it has |
|---|---|
| `report` | `"kmipkit-plugin-check"` |
| `format` | `1` |
| `checker` | The version of the checker |
| `contract` | The version of the contract, such as `"0.5"` |
| `kmip_spoken` | `false` |
| `date` | The day, in UTC, such as `"2026-12-25"` |
| `plugin` | `name`, `vendor`, `version`, and `contract`: the versions it speaks |
| `libraries` | For each: `path`, `sha256` in hexadecimal, and `file`: `"same"`, `"different"` or `"not_read"` |
| `core_externally_audited` | `false` |
| `signed` | `false` |
| `no_check_failed` | Whether no check failed |
| `totals` | `passed`, `failed`, `not_declared`, `not_tried` |
| `checks` | For each: `number`, `name`, `outcome` (`"passed"`, `"failed"`, `"not_declared"` or `"not_tried"`), `why` (text, or `null` when it passed) and `notes` |
