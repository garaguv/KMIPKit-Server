# Hashes and random bytes

What the server does when a client asks *Hash*, *RNG Retrieve* or *RNG Seed*.
None of them uses a key. The reasons are in
[decision 0079](decisions/0079-hash-random-and-rsa-that-encrypts.md).

Each needs its name in the `operations` of the client: `Hash`, `RNGRetrieve`,
`RNGSeed` ([`configuration.md`](configuration.md)).

## Hash

The server hashes, with OpenSSL. No plugin is asked.

| *Hashing Algorithm* | |
|---|---|
| SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256 | Always |
| SHA3-224, SHA3-256, SHA3-384, SHA3-512 | Always |
| SHA-1 | Unless `hash.sha1` is `false` |
| MD5 | If `hash.md5` is `true` |

**A hash is not a proof.** It says that data did not change if you keep the hash
where nobody can change it. Otherwise use a MAC or a signature
([`signatures.md`](signatures.md)).

**Data in several requests** goes as in *Encrypt*
([`crypt.md`](crypt.md#data-in-several-requests)), with the same limits. The
difference: every request says the *Hashing Algorithm*.

| What is wrong | The answer, in every version |
|---|---|
| A hash that is not in the table, or is off | *Feature Not Supported* |
| No *Hashing Algorithm*, or another than the first request said | *Invalid Field* |
| No *Data*, when it comes in one request | *Invalid Message* |
| The *Correlation Value* is not one of this client, or it ended, or it waited too long | *Invalid Correlation Value* |
| More data than `streams.max_bytes`, or more at a time than `streams.max_per_client` | *Server Limit Exceeded* |

## RNG Retrieve

The bytes are of the backend if its plugin gives any, and of OpenSSL in the
server if it does not. A backend that fails is a failure: the client does not get
other bytes instead. The audit trail does not say which it was. *Query* answers
that the generator is *Unspecified*, because no plugin says which one it has.

| What is wrong | The answer, in every version |
|---|---|
| A *Data Length* of 0 or less | *Invalid Field* |
| More than `random.max_bytes` | *Server Limit Exceeded* |

## RNG Seed

**The seed is not used.** The answer is *Success* with a *Data Length* of 0, which
is how KMIP says so. The generator gives the keys of every client, and no client
puts anything in it.

## What is left of it

Nothing of the data, the hash, the random bytes or the seed, in the catalogue or
in the log. The audit trail has one line for each request. If it cannot be
written, the client gets *General Failure* and nothing else.
