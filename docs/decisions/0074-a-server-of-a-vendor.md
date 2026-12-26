# 0074. A server of a vendor

**Status:** Accepted · 2026-12-26

## Context

The design asks for the core as a library, so that a vendor has a program of its
own, with its plugin compiled in and its name in *Query*. Everything a program
does (the commands, the configuration file, the start and the stop) was in the
executable `kmipkit-server`, which knew its two plugins by name.

## Decision

1. **The package `kmipkit-server` is a library with a program in it.** The program
   is a `main` that gives a `Product`, as that of a vendor does. There is one way
   in, and every test of the executable is a test of it. It is not another package:
   the licence is the same and so are the dependencies.
2. **Three names are public**: `main`, `Product` and `BuiltIn`. The rest is private.
   They are plain structures with every field in sight, so that a field that is
   added stops the build of a vendor until they have read what it is. They are not
   stable before 1.0.
3. **The plugins of a program are a list its `main` gives.** Ours has `software` and
   `kmip`; that of a vendor has its own. The contract does not change. What the
   server needs of a plugin before it opens is beside it, in `BuiltIn`: a function
   that checks the settings, and which of them are files, and files with a secret.
4. **The settings of a plugin are `plugin.settings`**, as they were. The server takes
   the paths from the folder of the file, and refuses a secret file that others
   than its owner can open. What a setting is called only the plugin knows, so it
   is the plugin that refuses one it does not know: the check is a field that cannot
   be left out.
5. **Every program says what it is built on**: the version of KMIPKit-Server, that it
   is AGPL-3.0-only and where its source is, in `--version`, in each start and in
   *Query*. No field takes it away.
6. **Where the source is, is of the program and not a setting.**
   [Decision 0002](0002-licences-the-apache-boundary-and-outside-contributions.md)
   foresaw a setting. Who changes the server has to compile it, and who only runs it
   has nothing to say about its source; and a setting could be wrong or left out.
   This replaces that line of 0002.
7. **In *Query* it goes in *Build Level***. *Server Information* has no field for a
   licence, and its texts have no format. An item of our own would be read by no
   client.
8. **The notice of each start may be taken away by a vendor**, as the design says of
   "at your own risk". Today's notice is still "not for production", and the same
   field takes it away: a second one, for as long as this text lasts, would protect
   nobody. The guide says to tell the customers. The notice of a lab stays.
9. **The licence of the program is said, and not enforced.** There is no field for a
   commercial licence: `source: None` is for who has one, and what it lets out of
   the notices is for its text to say.

## Consequences

- A plugin that is compiled in shares the memory of the server, and a call to it
  cannot be cut. The [guide](../vendor-program.md) says it before anything is written.
- `create-master-key` is in every program, and is of use only to one with the
  software plugin.
- The lab takes the plugin of a vendor as it takes the KMIP bridge: its block
  `plugin` has to be written.
- Texts of the core that name a command do not name the program.
