# The metrics

What the server counts of itself, in the text format that Prometheus reads: how
many requests, how they went and how long they took, the connections, the calls
to the plugin, and how the backend, the catalogue and the audit trail are.
[Decision 0072](decisions/0072-the-metrics.md) has the reasons.

## To turn them on

They are off until the file of the server has the address where they are given
([`configuration.md`](configuration.md#metrics-numbers-for-prometheus)):

```yaml
metrics:
  address: 127.0.0.1:9464
```

```bash
curl http://127.0.0.1:9464/metrics
kmipkit-server metrics /run/kmipkit-server/status.sock   # the same, by the status_socket
```

The second needs `status_socket` and not `metrics`. For Prometheus on the same
machine:

```yaml
scrape_configs:
  - job_name: kmipkit-server
    static_configs:
      - targets: ["127.0.0.1:9464"]
```

- **It is plain HTTP and asks nobody who they are.** Keep it on the loopback, or in
  a network that only Prometheus reaches. An address that is not of this machine
  needs `beyond_this_machine: true` too. In a container the address is `0.0.0.0`,
  and what keeps it apart is a network of its own.
- **Who reads them learns no name**: not of a client, a user, an object or a key, no
  identifier, no address and no text of an error. They do learn how much the server
  is used, for what, and when it is failing.
- **With [several nodes](nodes.md), ask each one.** What it counts is its own, but what
  waits in the journal and in the audit trail and how many objects there are is of the catalogue, and every
  node says the same: use `max` for those, and not `sum`.
- One path, `/metrics`, and one method, `GET`. Anything else is answered 404 or 405.
- **It does not share the limits of KMIP.** It has its own port and its own threads, so
  it answers when `limits.max_connections` is reached. It attends four connections
  at once, for 5 seconds each at most, and requests of up to 8 KiB; the others wait.
  Whoever can reach the port can make Prometheus wait, and not the clients of KMIP.
- **It asks nothing of the catalogue or of the backend when it is read**: it answers
  while they do not. The server looks at the catalogue every 15 seconds, and at the
  backend every `journal.interval_seconds`.
- When the server is told to stop, the metrics stop at once, before the last requests
  are answered.

## What there is

The counters are of this run of the server: they start at zero with it. Times are in
seconds. A `duration` is a histogram, with the bounds 0.0005, 0.001, 0.0025, 0.005,
0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10 and 30.

**The values of a label are of a closed list**, whatever a client sends: an operation
or a reason that KMIP does not have is `other`. So a client cannot make the server or
Prometheus keep more and more series. An operation, a function or a result has
no series until there is one of it.

### Requests

| Metric | Type | What it is |
|---|---|---|
| `kmipkit_requests_total` | counter | Items of requests answered. A request with a batch has several. `operation` is the name in JSON and XML, as in the permissions of the file. `result` is `success` or the *Result Reason* the client was given, such as `PermissionDenied`. A message that could not be read is one, of the operation `other` |
| `kmipkit_request_duration_seconds` | histogram | How long each took, by `operation`, its line of the audit trail included. Not the TLS, the reading of the message or the check of a password |

An item that was done and then undone with its batch counts as it went first.
What the server asks of [a client that listens](objects.md) is not counted.

### Connections

| Metric | Type | What it is |
|---|---|---|
| `kmipkit_connections_open` | gauge | Those open now, the ones in their handshake too |
| `kmipkit_connections_limit` | gauge | `limits.max_connections` |
| `kmipkit_connections_accepted_total` | counter | Those of a client, that were let in |
| `kmipkit_connections_refused_total` | counter | Those closed before any request. The `reason` is in the table below |

| `reason` | Why it was closed |
|---|---|
| `limit` | `limits.max_connections` were open |
| `handshake_limit` | Half of them were handshakes of its machine |
| `balancer_header` | It came from an address of `listen.proxy_protocol_from`, and not with the header of a balancer |
| `client_limit` | Its client had `limits.max_connections_per_client` |
| `tls` | The handshake failed: no certificate, one that has expired or one of another authority, among others |
| `silent` | It ended before it said anything. `kmipkit-server health` does it each time, and so do most balancers. The look of a balancer that says it is its own counts here however it ends |
| `not_enrolled` | Its certificate is good and is not of a client of the file |
| `denied` | Its certificate is in `denied_certificates` |
| `system` | The system had no file or no thread for it. Each try to accept one counts |

### The web console

Only while [the console](console.md) is open. Its connections are not in those above.

| Metric | Type | What it is |
|---|---|---|
| `kmipkit_console_connections_open` | gauge | Those open now, the ones in their handshake too |
| `kmipkit_console_connections_limit` | gauge | The most there may be: 64 |
| `kmipkit_console_connections_refused_total` | counter | Those closed before any request. The `reason` is one of the table above, or `no_console`: the certificate is of a client that has not the console |
| `kmipkit_console_sessions` | gauge | Users signed in |
| `kmipkit_console_requests_total` | counter | Requests answered, by `call` (`page` for its files, `getSession`, `signIn`, `signOut` and [each of the others](console.md) that the server answers, and `other` for a call that is not there and for what is not a request of HTTP) and by `result`: `success` or the `code` of the error |
| `kmipkit_console_request_duration_seconds` | histogram | How long each took, by `call` |

`result="not_from_the_console"` that grows is a page of another site that asks in the name of somebody who has the console.

### The plugin and the backend

| Metric | Type | What it is |
|---|---|---|
| `kmipkit_plugin_calls_total` | counter | Calls by `function` of the [contract](contract.md), and by `result`: `success` or the kind of error, such as `KeyNotFound`. Those the server makes on its own are there too |
| `kmipkit_plugin_call_duration_seconds` | histogram | How long each took, by `function`, without its wait for a turn |
| `kmipkit_plugin_calls_running` | gauge | Those in the plugin now |
| `kmipkit_plugin_calls_waiting` | gauge | Those waiting for their turn now ([the gate](journal.md#the-gate)) |
| `kmipkit_plugin_calls_limit` | gauge | How many the plugin takes at once |
| `kmipkit_plugin_calls_not_made_total` | counter | Those that failed without reaching the plugin. `reason` is `no_turn`, when none came in time, or `down`, when the backend was |
| `kmipkit_backend_state` | gauge | 1 in the `state` the backend is in, and 0 in the others: `ok`, `degraded`, `down`, or `settling`, when it is back and the server first settles what was left half done |

### The catalogue, the journal and the audit trail

| Metric | Type | What it is |
|---|---|---|
| `kmipkit_catalogue_up` | gauge | 1 if PostgreSQL answered the last time it was asked, in the last 45 seconds |
| `kmipkit_journal_open` | gauge | Operations open in the [journal](journal.md): those a request is at, and those left half done |
| `kmipkit_journal_oldest_seconds` | gauge | How long the oldest has been open, or 0. A request is at one for `plugin.timeout_seconds` and little more |
| `kmipkit_audit_waiting_lines` | gauge | Lines of the [audit trail](audit.md) that have no place in the chain yet or, with `audit.send_to`, that were not sent |
| `kmipkit_audit_oldest_seconds` | gauge | How long the oldest has waited, or 0 |
| `kmipkit_audit_failing` | gauge | 1 if the last try to chain them and send them failed |

**The four that are read from the catalogue are not there while it does not answer.**

### The comparison with the backend

| Metric | Type | What it is |
|---|---|---|
| `kmipkit_comparison_age_seconds` | gauge | How long ago the last [comparison](compare.md) of the server ended |
| `kmipkit_comparison_failing` | gauge | 1 if the last one did not get to its end |
| `kmipkit_comparison_objects` | gauge | The objects with a key in the backend, as that comparison counted them. No other count of the objects is given: PostgreSQL would read a whole index each time |
| `kmipkit_comparison_differences` | gauge | What it found, by `kind`: `gone`, `back`, `different` and `unknown` |

Until one has ended, only `kmipkit_comparison_failing` is there.

### The server

| Metric | Type | What it is |
|---|---|---|
| `kmipkit_build_info` | gauge | Always 1. The labels are the `version` of the server, the `plugin`, as the file names it, and its `plugin_version` |
| `kmipkit_can_serve` | gauge | 1 if the catalogue answers, it is not a [restored copy](backup.md) that nobody accepted, and the audit trail does not stop the server (`audit.refuse_after_seconds`). A server whose backend is down can serve |
| `kmipkit_configuration_failing` | gauge | 1 while the file could not be [read again](configuration.md#reading-the-file-again). A certificate that was to be denied may still get in |

## Alarms worth having

As rules for Prometheus. The times are for the settings by default. The log of the
server says why, in each case.

```yaml
groups:
  - name: kmipkit-server
    rules:
      - alert: KmipServerCannotServe
        expr: up{job="kmipkit-server"} == 0 or kmipkit_can_serve == 0
        for: 1m
      - alert: KmipBackendDown
        expr: kmipkit_backend_state{state="down"} == 1
        for: 1m
      - alert: KmipJournalStuck
        expr: kmipkit_journal_oldest_seconds > 900
        for: 5m
      - alert: KmipAuditWaits
        expr: kmipkit_audit_oldest_seconds > 60 or kmipkit_audit_failing == 1
        for: 1m
      - alert: KmipKeysGone
        expr: sum without (kind) (kmipkit_comparison_differences{kind=~"gone|different"}) > 0
      - alert: KmipConnectionsRefused
        expr: >-
          sum without (reason) (increase(
          kmipkit_connections_refused_total{reason=~".*limit|denied|system"}[5m])) > 0
```

| Alarm | What to do |
|---|---|
| `KmipServerCannotServe` | Ask [its status](configuration.md#status_socket-whether-it-can-serve), which says why: PostgreSQL ([`catalogue`](configuration.md#catalogue-postgresql)), the audit trail ([`audit.md`](audit.md#where-the-lines-are-sent)), or a copy that was restored and waits to be accepted ([`backup.md`](backup.md)). If nobody answers, the server is not there: look at its log and [start it](installation.md#with-systemd) |
| `KmipBackendDown` | Bring the backend back: the server finds it by itself, and [settles what was half done](journal.md#the-task) before it uses it. Meanwhile it answers what the catalogue knows |
| `KmipJournalStuck` | Something half done cannot be finished or undone. The log has each try and why; [the journal](journal.md#when-something-is-cut) says what each operation leaves. A creation whose outcome nobody knows waits for `journal.look_for_seconds`, 300, so give the alarm more than that |
| `KmipAuditWaits` | See that [the place the lines go to](audit.md#where-the-lines-are-sent) takes them: a full disk, a folder that is not there. With `audit.refuse_after_seconds` the server stops performing when that time is over |
| `KmipKeysGone` | Run `kmipkit-server compare`, which names the objects, and [see whether the key can come back](compare.md#a-key-that-is-gone) from a copy of the backend. It ends with the next comparison that finds none |
| `KmipConnectionsRefused` | Look at `reason`. A limit: a client that opens too many, or [a limit that is too low](configuration.md#limits-how-much-a-client-may-take). `denied`: somebody uses [a certificate that was denied](configuration.md#denied_certificates-a-stolen-certificate), and the log has the address |

If the clients see errors and none of these says why, look at which of them grow:

```text
sum by (operation, result) (rate(kmipkit_requests_total{result!="success"}[5m]))
```
