# Several nodes of one server

A **node** is a machine, or a container, that runs `kmipkit-server`. Two or
three nodes with the same configuration, the same backend and the same
PostgreSQL are **one server**: a client connects to any of them and finds the
same objects, under the same rules.

You want it for one reason: **a node can stop, for an update or because it
fails, and the clients go on with the others.**

**It is not to go faster.** On one machine, three nodes did no more in a second than
one. On several machines nobody has measured it. See [How fast it is](#how-fast-it-is).

You do not need it to begin with. One node is a whole server, needs none of
what this page says, and a second one can come later without changing the first.

```text
                      +--> node 1 --+--> PostgreSQL (one catalogue)
clients --> balancer -+             |
                      +--> node 2 --+--> the backend (one)
```

The nodes do not talk to each other, and none is the chief. What they share is
in PostgreSQL.

> [!WARNING]
> **PostgreSQL and the backend are still one each.** If either stops, every node
> stops serving what needs it. Several nodes protect from the loss of a node, and
> of nothing else.

## What it needs

| What | Why |
|---|---|
| **The same configuration file** in every node, but for the addresses and paths of each machine | Nothing compares them. A client that is in one file and not in the other gets in or not by chance |
| **The same `catalogue`** block: database and `schema` | It is what makes them one server. A node with another plugin, or another `audit.key_file`, does not start |
| **The same backend**, and what the plugin needs to open it: with the software plugin, the same master key file in each | A node that opens another backend does not find the keys. If the plugin says which backend it has, that node **does not start**. The PKCS#11 plugin and the KMIP bridge say it; `software` does not, and a key does not open with another master key |
| **The same name of the backend** in every node: with the KMIP bridge write the same [`identity`](plugin-kmip.md#settings) in each, if they reach the other server by different addresses | The name is the address unless told, and the second node would not start |
| **[`plugin.backend`](configuration.md#the-backend-of-a-catalogue) in no node**, but while you move the keys to another backend | It accepts another backend. A node does not take the catalogue to another while the others run: it does not start |
| **A connection to PostgreSQL of its own, not through a pooler** in transaction or statement mode, such as PgBouncer | The nodes know of each other by locks that last as long as a connection. Such a pooler gives them to somebody else. The server cannot tell |
| **Clocks that agree**, with NTP | A date of a key comes when the clock of the node that is asked says. See the warning below |
| **A [balancer](#the-balancer) of TCP**, which passes the bytes and does not open the TLS | Each node checks the certificate of the client itself |
| The name of the balancer in the certificate of every node | The clients connect to that name |
| Room in PostgreSQL: `max_connections` for all of them together | Each node opens its own, up to one for each request at once |

> [!WARNING]
> **A clock that is late lets a key be used after its *Deactivation Date*.** Each
> node compares its clock with that of PostgreSQL when it starts and every
> `journal.interval_seconds`. If they are more than 5 seconds apart its log has a
> `WARN`, and it goes on serving.

## The balancer

Any that does this will do:

| What | Why |
|---|---|
| **Passes TCP as it is**, also for the door over HTTPS | The certificate of the client is in the TLS, and has to get to the node |
| **Keeps the address of the client**, or says it with the PROXY protocol, **version 2** | See [below](#the-address-of-the-client) |
| Leaves a connection that says nothing open for longer than `limits.idle_timeout_seconds` (60) | Else it cuts clients that the node still attends |
| Looks now and then whether each node attends, best by a TLS handshake | A node that hangs still opens connections: only the handshake shows it |
| Sends new connections to any node: a client need not come back to the same one | But for [data in several requests](#what-does-not-work-yet), which a client sends on one connection |

`kmipkit-server health <address>` asks a node whether it attends, without a
certificate, for a balancer that can run a command.

### An example: HAProxy

The balancer is at 10.0.0.10, and the nodes at 10.0.0.11 and 10.0.0.12. In each node:

```yaml
listen:
  address: 10.0.0.11:5696            # 10.0.0.12:5696 in the other
  proxy_protocol_from: [10.0.0.10]
```

And in HAProxy:

```haproxy
global
    maxconn 1000

defaults
    mode tcp
    timeout connect 5s
    # Longer than limits.idle_timeout_seconds of the nodes.
    timeout client 75s
    timeout server 75s

frontend kmip
    bind :5696
    default_backend nodes

backend nodes
    balance leastconn
    # Each look is a handshake of TLS. "verify none" is of the looks alone:
    # the clients check the certificate of the node themselves.
    default-server check check-ssl verify none send-proxy-v2
    server one 10.0.0.11:5696
    server two 10.0.0.12:5696
```

- **The setting of the node and `send-proxy-v2` go together.** With one and not the other,
  no client gets in. Change both at once, with the nodes stopped.
- `maxconn` is for all the clients: no more than `limits.max_connections` of all the nodes together.
- **The balancer is one machine.** If it stops, nobody gets to the nodes. That is of the
  balancer to solve, and this page does not say how.

It is tried in each change, as it is written here, with HAProxy 3.4.10 in front of two nodes in one
machine: clients get to both with their own address, and a node that hangs gets no more
of them until it goes on. **No other balancer was tried.**

### The address of the client

> [!WARNING]
> **The nodes have to know the address of the client.** If they see that of
> the balancer, all the clients are one address for them, and one client that fails
> makes the others wait:
>
> - **The wrong passwords** count by user *and address*. Somebody who guesses the
>   password of a user makes that user wait wherever it comes from. If the address
>   cannot be kept, lower `limits.password_longest_wait_seconds`, which is how long
>   that lasts.
> - **The TLS handshakes under way** of one address are half of
>   `limits.max_connections` at most. One client that opens many and says nothing
>   takes the places of all. Raise `max_connections`, and lower
>   `handshake_timeout_seconds`.
>
> Name the balancer in
> [`listen.proxy_protocol_from`](configuration.md#listenproxy_protocol_from-behind-a-balancer),
> as in the example, and it says the address of each client.

## What each thing does with several nodes

**The same in every node, at once.** It is in the catalogue, and PostgreSQL
sees that two nodes do not write over each other:

- The objects, their attributes, states and names, and *Locate*.
- **The *Usage Limits* of a key.** One that may be used 20 times is used 20 times
  between all the nodes, and not 20 in each.
- **The [counters](objects.md#the-counters) of a key** (KMIP 3.0): each use through any node is counted, once.
- The [defaults](objects.md#what-a-client-leaves-out) that *Set Defaults* leaves.
- **The [tickets](configuration.md#tickets) of *Login*.** One that a node gave is good in all, a
  *Logout* ends it in all, and its *Request Count* is one for all. That of a user of the file needs
  the same file in every node, copied and not made again: the same password written twice is not the same line.
  **A standby of PostgreSQL that takes over
  without the last changes may bring back a ticket whose *Logout* it did not receive**, until its time
  comes, if `catalogue.new_timeline_is_a_restore` is `false`.
- **What a [client that listens](objects.md#a-client-that-listens) is told.** It hears of what is changed through any node: in the
  one it is connected to at once, and in another about a second later. **A transaction that goes on for
  long delays it**, also one of another program in another database of the same PostgreSQL. It comes when that one ends,
  and nothing is lost.
- The [tenants](tenants.md). One that is removed in a node has nothing added by any other from that moment on.
- The users and the groups made by KMIP. One that is destroyed does not come in
  through another node.
- One operation at a time on one object. A request waits for another, whatever
  node it is in.
- That a catalogue was restored from a copy, and the yes to it, which is said in one
  node. The others know in `journal.interval_seconds`.

**What a node does by itself, from time to time:**

| Task | With several nodes |
|---|---|
| The [journal](journal.md): ending what was left half done | Every node looks. One takes each operation, for twice `plugin.timeout_seconds`, and the others leave it alone. If it dies, or is slower than that, another takes it then, and what the slow one finds at last is not written |
| The [comparison](compare.md) with the backend | Each node does its own when it starts and every `compare.interval_seconds`: the backend is asked as many times as there are nodes. What is found is noted once |
| The [chain of the audit trail](audit.md) | It is one, with the lines of all, whichever node gives them their places |
| Sending the audit trail out | Each line is sent once, by any of the nodes. **What was sent is the lines of all the nodes together**: `audit verify` takes the files of all, in any order |

**What each node has for itself:**

| What | So |
|---|---|
| `limits`, and `streams.max_per_client` | They are of each node. A client may have `max_connections_per_client` in each |
| The calls to the backend at once | With `max_concurrent: 64` and three nodes, the backend may get 192. Divide what it stands between them |
| The wrong passwords and their waits | Each node counts its own: **with N nodes, whoever guesses has N times the guesses**. With the defaults, that is 5 and then one every 15 minutes in each. For as many as one node gives, divide `limits.password_failures` by N and multiply `limits.password_longest_wait_seconds` by N. Guessing still needs the certificate of the client |
| `status`, `metrics`, `compare` and `key adopt` | They ask one node, by its `status_socket`. How that node is, and what it answered, are of it. What waits in the journal and in the audit trail, and the objects, are of the catalogue: **every node says the same number, so do not add them up** |
| Whether the backend answers | Each node finds out for itself. One that lost its way to the backend refuses what needs it, and the balancer does not know: look at `kmipkit-server status` in each |

> [!WARNING]
> **The configuration is read by each node on its own.** A client that you take out
> of the file, or a certificate that you add to `denied_certificates`, **still gets
> in through every node that has not read the file again**. Change the file in all of them,
> send `SIGHUP` to all of them, and look at the `status` of each
> ([configuration](configuration.md#reading-the-file-again)).
>
> **The same goes for the [tenant](tenants.md) of a client.** While two files disagree, the client
> is of one tenant in a node and of another in the other: it finds the keys of the one and then those of
> the other, and what it creates is left in the tenant of the node it was connected to. Nothing of
> one is seen in the other. Take the client out of every file first, and put it back in all with its
> new tenant.

These act on the catalogue or the backend, so they are for all the nodes though
you say them to one:

> [!WARNING]
> `kmipkit-server key adopt --apply` gives the keys to a client in every node.
> `kmipkit-server restored accept` lets every node serve again, closes what
> any of them had half done, and ends every ticket of *Login*. `kmipkit-server restored <file>` makes every node
> stop performing in a few seconds.

## What does not work yet

- **Data in several requests** (a *Correlation Value*, in *Encrypt*, *Decrypt*,
  *Sign*, *Signature Verify* and *MAC*) goes on only in the node where it began. In another the client is
  answered *Invalid Correlation Value*, and begins again. **A client that keeps its
  connection stays on its node**, and does not notice; one that opens a connection
  for each request does. If the node stops, the data begins again too.
- ***Hash* in several requests** is the same: it goes on only in the node where it
  began.
- **A TLS session is not resumed in another node.** The client makes a whole
  handshake, which is slower. Nothing fails.

## When a node falls

- **Its connections are cut.** A client connects again and gets another node.
- **A request that was not answered may have been done or not**, as when a server
  alone falls. The journal ends it: a key that was being made is undone, and a
  destruction is finished. Another node does it when the time of that request passes,
  twice `plugin.timeout_seconds`: a minute, with the default. Until then another
  operation on that object waits, and may be refused.
- **If the machine vanished**, or its network, PostgreSQL finds out in 40 seconds.
  Until then what that node was writing at that moment is locked.
- Nothing has to be done in the others. The node starts again as it did.

## Updating the nodes

Look first in [`CHANGELOG.md`](../CHANGELOG.md) whether the new version **changes
the schema** of the catalogue.

> [!WARNING]
> **A version that changes the schema has no way back but a copy.** The old one does
> not open the catalogue afterwards. Make the [copy](backup.md) before you start the new
> one, and stop every node first.

- **If it does not**, one by one: stop a node, start it with the new version, look
  that its `status` is well, and go to the next.
- **If it does, all have to stop.**
  1. Make a [copy of the catalogue](backup.md): there is no way back but it.
  2. Stop every node.
  3. Start one with the new version. It changes the schema, and says that it listens.
  4. Start the others with the new version.

You cannot do it wrong in silence. A new version that has to change the schema
waits 5 seconds for the others to go, and if they do not it **does not start and
changes nothing**:

```text
the catalogue: this version changes the schema of the catalogue, and 2 other nodes
that are running use it. Nothing was changed. Stop all of them, start this one, and
then start the others with this version (docs/nodes.md)
```

- `kmipkit-server audit verify` counts as a node while it runs.
- A node whose machine vanished counts for 40 seconds more.
- An old version does not start on a schema that is newer. One that was running and
  had lost PostgreSQL meanwhile does not write on it either: it checks the schema on
  each new connection, and answers *General Failure* until it is updated.
- Versions from before this page do not say that they are running. Stop them all.

## How fast it is

**The same as one node**, as far as it was measured: with one, two and three on one
laptop, a *Get*, an *Encrypt* and a *Create* gave the same but for the noise
([the numbers](performance.md#several-nodes)). So did 24 clients with one key, whose
counter all the nodes write. Creations that lose to each other take
turns among all the nodes, so more nodes do not make more keys. What holds back a *Get*
and an *Encrypt* is not known. With the nodes and PostgreSQL on machines of their own,
nobody has measured it.

## How it was tried

Two or three cores, or two whole servers, on one PostgreSQL and one backend, in one machine:
`server/kmipkit-server-core/tests/nodes.rs` and `journal.rs`,
`server/kmipkit-server-postgres/tests/postgres.rs`, and
`two_nodes_are_one_server_and_one_is_enough` and `the_balancer_of_the_guide_is_right` in
`server/kmipkit-server/tests/server.rs`: in the first one of the two is killed, and in the second one
hangs behind HAProxy. **What was not tried**: machines apart, another balancer, a
network that is cut in the middle, and two versions that were released, because there is none yet.

The reasons are in
[decision 0081](decisions/0081-several-nodes-of-one-server.md), and those of the balancer in
[decision 0085](decisions/0085-behind-a-balancer.md).
