# Decision records

Each record explains one decision: the context, what was decided, and its
consequences. A record is never rewritten to change a decision; a new
record supersedes the old one and both stay.

| # | Decision | Status |
|---|---|---|
| [0001](0001-scope-kmip-2-0-2-1-and-3-0-no-1-x.md) | Scope: KMIP 2.0, 2.1 and 3.0, no 1.x | Accepted |
| [0002](0002-licences-the-apache-boundary-and-outside-contributions.md) | Licences, the Apache boundary and contributions from outside | Accepted; where the source is goes on in 0074 |
| [0003](0003-a-synchronous-core-one-thread-per-connection.md) | A synchronous core, one thread per connection | Accepted |
| [0004](0004-the-trait-is-the-contract.md) | The trait is the contract | Accepted |
| [0005](0005-always-postgresql-behind-store.md) | Always PostgreSQL, behind `Store` | Accepted |
| [0006](0006-how-the-server-depends-on-kmipkit.md) | How the server depends on `kmipkit` | Accepted |
| [0007](0007-one-server-one-plugin.md) | One server, one plugin | Accepted |
| [0008](0008-cryptoki-for-pkcs11.md) | `cryptoki` to speak PKCS#11 | Accepted |
| [0009](0009-contract-0-1-is-closed.md) | Contract 0.1 is closed | Accepted |
| [0010](0010-postgresql-18-and-the-postgres-crate.md) | PostgreSQL 18, spoken to with the crate `postgres` | Accepted |
| [0011](0011-how-the-schema-changes.md) | How the schema of the catalogue changes | Accepted; what it left open, with several nodes, is in 0081 |
| [0012](0012-serializable-transactions-and-a-version-per-object.md) | Serializable transactions, and a version on each object | Accepted |
| [0013](0013-what-the-door-answers-when-it-cannot-do-what-it-is-asked.md) | What the door answers when it cannot do what it is asked | Accepted |
| [0014](0014-a-client-is-an-enrolled-certificate.md) | A client is an enrolled certificate | Accepted; goes on in 0062 |
| [0015](0015-the-dependencies-of-the-door.md) | The dependencies of the door | Accepted |
| [0016](0016-the-reference-and-the-master-key-of-the-software-plugin.md) | The reference and the master key of the software plugin | Accepted |
| [0017](0017-the-journal-and-the-gate.md) | The journal and the gate | Accepted |
| [0018](0018-attributes-in-one-form-and-a-state-that-is-counted.md) | Attributes in one form, and a state that is counted | Accepted |
| [0019](0019-a-change-of-state-and-the-backend.md) | A change of state, and the backend | Accepted |
| [0020](0020-an-object-in-two-parts-and-obliterate.md) | An object in two parts, and Obliterate | Accepted |
| [0021](0021-locate-a-search-in-the-catalogue.md) | Locate: a search in the catalogue | Accepted |
| [0022](0022-the-attributes-one-at-a-time.md) | The attributes, one at a time | Accepted |
| [0023](0023-an-attribute-the-backend-keeps.md) | An attribute the backend keeps | Accepted |
| [0024](0024-the-undo-of-a-batch.md) | The undo of a batch | Accepted |
| [0025](0025-the-formats-of-a-key.md) | The formats of a key | Accepted |
| [0026](0026-encrypt-and-decrypt.md) | Encrypt and Decrypt | Accepted; point 4 replaced by 0028 |
| [0027](0027-the-lab-and-its-image.md) | The lab, its image, and how conformance is shown | Accepted |
| [0028](0028-a-key-that-is-not-active.md) | A key that is not Active | Accepted |
| [0029](0029-the-messages-of-grpc.md) | The messages of gRPC | Accepted; the end of point 8 replaced by 0030 |
| [0030](0030-a-plugin-in-another-process.md) | A plugin in another process: the core's side | Accepted |
| [0031](0031-a-plugin-in-another-process-its-own-side.md) | A plugin in another process: its own side | Accepted |
| [0032](0032-contract-0-2.md) | Contract 0.2: key pairs, signatures and MACs | Accepted |
| [0033](0033-key-pairs-and-signatures.md) | Key pairs and signatures | Accepted |
| [0034](0034-macs.md) | MACs | Accepted; CMAC is in 0113 |
| [0035](0035-the-pkcs11-plugin.md) | The PKCS#11 plugin | Accepted; point 9 goes on in 0050, 7, 13 and 14 in 0088, and 5, 10 and 19 in 0091, which replaces 21 |
| [0036](0036-the-kmip-bridge.md) | The KMIP bridge | Accepted |
| [0037](0037-a-key-that-is-born-active.md) | A key that is born Active in a backend with states of its own | Accepted |
| [0040](0040-every-promise-has-a-check-or-a-reason.md) | Every promise has a check, or a reason | Accepted |
| [0041](0041-the-report-of-the-checker.md) | The report of the checker | Accepted |
| [0042](0042-the-endurance-part-of-the-checker.md) | The endurance part of the checker | Accepted |
| [0050](0050-what-is-left-of-a-pair-in-a-token.md) | What is left of a pair in a token | Accepted |
| [0060](0060-how-much-an-object-and-an-answer-may-take.md) | How much an object and an answer may take | Accepted |
| [0061](0061-a-key-that-replaces-another.md) | A key that replaces another | Accepted |
| [0062](0062-the-identity-of-the-clients.md) | The identity of the clients | Accepted |
| [0063](0063-the-chain-of-the-audit-trail.md) | The chain of the audit trail | Accepted; the order of the files that are compared replaced by 0081 |
| [0064](0064-the-catalogue-and-the-backend-compared.md) | The catalogue and the backend, compared | Accepted |
| [0065](0065-import-and-export.md) | Import and Export | Accepted |
| [0066](0066-fuzzing-and-a-cut-at-every-step.md) | Fuzzing, and a cut at every step | Accepted |
| [0067](0067-the-keys-a-backend-had.md) | The keys a backend had | Accepted |
| [0068](0068-a-catalogue-that-was-restored.md) | A catalogue that was restored | Accepted |
| [0069](0069-the-baseline-server.md) | What the Baseline Server still asked for | Accepted; how the changes reach who listens (points 7 and 8), replaced by 0084 |
| [0070](0070-users-made-by-kmip.md) | Users made by KMIP | Accepted |
| [0072](0072-the-metrics.md) | The metrics | Accepted |
| [0073](0073-how-far-the-server-goes-with-a-plugin.md) | How far the server goes with a plugin | Accepted |
| [0074](0074-a-server-of-a-vendor.md) | A server of a vendor | Accepted |
| [0076](0076-a-plugin-as-a-c-library.md) | A plugin as a C library | Accepted |
| [0077](0077-kmip-over-https.md) | KMIP over HTTPS, in TTLV, JSON and XML | Accepted |
| [0078](0078-the-rest-of-the-baseline-server.md) | The rest of the Baseline Server of KMIP 3.0 | Accepted; where the tickets are, replaced by 0083; for whom the defaults are, by 0089 |
| [0079](0079-hash-random-and-rsa-that-encrypts.md) | Hash, random bytes, and RSA that encrypts | Accepted |
| [0080](0080-contract-0-3-key-encapsulation.md) | Contract 0.3: key encapsulation | Accepted |
| [0081](0081-several-nodes-of-one-server.md) | Several nodes of one server, first part | Accepted |
| [0082](0082-ml-kem.md) | ML-KEM | Accepted |
| [0083](0083-the-tickets-of-login-in-the-catalogue.md) | The tickets of Login in the catalogue | Accepted |
| [0084](0084-the-listeners-of-several-nodes.md) | The listeners of several nodes | Accepted |
| [0085](0085-behind-a-balancer.md) | Behind a balancer: the PROXY protocol | Accepted |
| [0086](0086-the-attributes-of-the-storage-profiles.md) | Quantum Safe, Application Specific Information and Group Link | Accepted |
| [0087](0087-a-backend-that-erases-later.md) | A backend that erases later | Accepted |
| [0088](0088-tokens-that-do-less-or-choose-more.md) | Tokens that do less than PKCS#11 has, or choose more | Accepted |
| [0089](0089-tenants.md) | Tenants | Accepted |
| [0090](0090-contract-0-4.md) | Contract 0.4: what a service that keeps keys for others asks | Accepted |
| [0091](0091-a-library-that-is-started-again.md) | A PKCS#11 library that is started again, and what else a token may lack | Accepted |
| [0100](0100-the-console-and-who-may-use-it.md) | The console, and who may use it | Accepted |
| [0101](0101-the-api-of-the-console.md) | The API of the console | Accepted; the operations of KMIP are in 0103 |
| [0102](0102-how-the-console-is-built.md) | How the console is built | Accepted |
| [0103](0103-kmip-from-the-console.md) | KMIP from the console | Accepted; how an operation is asked for is in 0104 |
| [0104](0104-an-address-for-each-operation-of-kmip.md) | An address for each operation of KMIP in the console | Accepted |
| [0105](0105-the-overview-of-the-server.md) | The overview of the server | Accepted |
| [0106](0106-a-list-that-is-filtered-and-looks-by-itself.md) | A list that is filtered, and that looks by itself | Accepted |
| [0110](0110-contract-0-5-and-keys-that-leave-wrapped.md) | Contract 0.5, and keys that leave wrapped | Accepted |
| [0111](0111-certificates-that-the-server-signs.md) | Certificates that the server signs, and those it looks at | Accepted |
| [0112](0112-certificate-requests-and-pgp-keys.md) | Certificate requests and PGP keys as objects | Accepted |
| [0113](0113-macs-of-a-block-cipher.md) | MACs of a block cipher: CMAC and CBC-MAC | Accepted |
| [0114](0114-what-contract-0-5-lacked.md) | What contract 0.5 lacked for keys of a key block and for MACs | Accepted |
| [0115](0115-derive-key.md) | *Derive Key*: a key made of another | Accepted; the links of a base are in 0116 |
| [0116](0116-the-links-of-a-base.md) | The links of a base that derives many keys | Accepted |
| [0117](0117-private-keys-that-leave-wrapped.md) | Private keys that leave and come wrapped, and TR-34 | Accepted |
| [0118](0118-what-is-held-of-keys-and-certificates-that-went-out.md) | What the server holds to, of keys and certificates that went out | Accepted |
| [0119](0119-more-curves-and-sha-3.md) | More curves, Ed25519 and SHA-3 | Accepted |
| [0120](0120-no-split-keys.md) | No split keys | Replaced by 0121 |
| [0121](0121-a-key-in-parts.md) | A key in parts, all of who asks for them | Accepted |
