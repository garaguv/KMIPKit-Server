# 0085. Behind a balancer: the PROXY protocol

**Status:** Accepted · 2026-12-27

## Context

[Several nodes](0081-several-nodes-of-one-server.md) have a balancer of TCP in front. It opens a
connection of its own to the node, which sees its address and not that of the client. Two limits go by
the address: the waits for wrong passwords, and the handshakes under way of one machine. With one
address for all, a client that fails makes the others wait.

A balancer can say who connected with the
[PROXY protocol](https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt), in a header before the TLS.
KMIP says nothing of this: it is below the TLS.

## Decision

1. **`listen.proxy_protocol_from` names the balancers**, by address or network, for both doors. It is
   empty unless told, and then nothing changes. All the addresses there are (`0.0.0.0/0`) are refused.
2. **From one of them the header has to be there.** The document asks not to guess: a server that takes
   connections with it and without it lets a client write one.
3. **From any other address it is not read.** The first byte is of the TLS, so a header is a handshake that
   fails.
4. **Version 2 alone, and TCP over IPv4 or IPv6.** Version 1 is a line of text of a length that is not known
   before it is read. What is not of TCP, or has more than 4 KiB, is refused.
5. **`LOCAL` is the balancer itself**, looking whether the server is there. It goes on with its own address, and
   how it ends is no failure. So is a connection from it that ends before the first byte.
6. **The address of the header takes the place of the other** in the limits and in the log, where that of the
   balancer is beside it. Nothing is allowed for an address, neither before nor now.
7. **The header is read on the thread of the connection**, exactly to its length, within
   `limits.handshake_timeout_seconds`. Until then it counts among `max_connections` and of no address.
8. **What else the header has is skipped**: a name or a certificate that a balancer says is proved by nobody here.
9. **The guide has one example, HAProxy, and the integration runs it** as it is written. Of the others it says what
   they need to do, and names none.

### What was not chosen

- **To take the identity of the client from the balancer**, which would open the TLS. Each node checks the
  certificate itself ([decision 0062](0062-the-identity-of-the-clients.md)).
- **The headers of HTTP** (`Forwarded`, `X-Forwarded-For`), for the door over HTTPS: only who opens the TLS can write them.

## Consequences

- The balancer and the nodes are changed together: with one of the two alone, no client gets in.
- Whoever holds a machine that is named can say any address.
