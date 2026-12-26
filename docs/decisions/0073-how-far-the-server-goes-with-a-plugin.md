# 0073. How far the server goes with a plugin

**Status:** Accepted · 2026-12-26

## Context

The threat model found two gaps between the design and the code, for a plugin in
a process of its own ([decision 0030](0030-a-plugin-in-another-process.md)):

- The design asks for the SHA-256 approved for the plugin and for the libraries it
  loads, checked at each start. Nothing checked any.
- A plugin says how large its messages are and how many calls it takes at once.
  The server believed both: a plugin that said 2 GiB could take that much
  memory, for each call.

## What the server can know of the program

The kernel gives the server the process at the other end of the socket
(`SO_PEERCRED`). `/proc/<pid>/exe` is the program of that process, whatever its
file is now. It was tried on Linux 6.18, with a process of the user 1001:

| Who reads `/proc/<pid>/exe` and `/proc/<pid>/maps` | |
|---|---|
| The same user | It can |
| Another user | *Permission denied* |
| Another user, with `CAP_SYS_PTRACE` | It can |

- **The server is another user, on purpose**, so it cannot. Nor could the same
  user: `kmipkit-plugin-process` tells the kernel to make no core dumps, and that
  closes those files too.
- With `CAP_SYS_PTRACE` the server could read the memory of every process of the
  machine. That is much more to lose than what it would check.
- What anybody may read, such as `/proc/<pid>/cmdline`, the process writes itself.
- The unit of systemd goes further (`ProtectProc=invisible`): the server does not
  even see that other users have processes.
- To read the file at the path where the plugin is installed says what is on the
  disk, and not what is running.

So the server cannot prove which program it speaks to. What is left is what the
plugin says of itself, which stops a mistake and not an attacker.

## Decision

1. **`plugin.libraries_sha256`** is the list of the libraries the plugin may say it
   has loaded (`Capabilities::loaded`). The server compares it each time it
   connects, and does not use a plugin that says another. The error names the file
   and its SHA-256.
2. **By the SHA-256 and not by the path**: an operator writes the new one beside the
   old one before an update. One that is written and not loaded is no error.
3. **A plugin that says it loaded none is refused if the list is written.** Else
   the setting would seem to check something. An empty list is an error for the
   same reason.
4. **Without the setting nothing changes.** The log says that nobody checks, with
   each file and its SHA-256, which is where they are copied from. There is no
   command for it: `check-plugin`, whose report has them too, makes keys.
5. **A plugin that is refused is closed at once**, and asked again as any that is
   down: it is used when it comes back with a library of the list.
6. **`plugin.max_message_bytes`, 16 MiB, and `plugin.max_concurrent`, 64, win over
   what the plugin says.** They are what the software plugin says by default, and no
   other plugin of this repository says more by default. The core sees the smaller
   number, so a request that is larger is *Server Limit Exceeded* and never sent.
   An answer that is larger is refused by its header, before it is received, and the
   connection goes on.
7. **Two limits and not one**, because the memory is their product. Without the
   second, it was bounded by `limits.max_connections` alone: 256 calls of 20 MiB.
8. **The three are for a plugin in a process of its own.** One inside the server
   shares its memory, and no limit holds it: there they are an error.

## What was left out

- **The program of the plugin itself.** The contract has no place where a plugin
  says its own SHA-256: `loaded` is for libraries of others. Adding one would change
  the contract, for one more thing the plugin says of itself.
- **To check before the plugin has its settings.** A plugin says what it has loaded
  once it is open, and the contract would have to change. A library nobody
  approved has had the PIN by the time it is refused.
- **A limit for the memory of all the answers together.** It would let more small
  calls in at once. It is to be done if somebody needs them.

## Consequences

- An operator who gave a plugin more than 16 MiB or 64 calls writes it in two
  places. The log warns if it is only in one.
- With the defaults, the answers take 1.3 GiB at most, if all are as large as they
  can be at once. While one is read there is the message, in a buffer that may be
  twice its size, and the copy of what is in it: three times, for a moment.
