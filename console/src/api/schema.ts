// Written by `npm run api:types` from api/openapi.yaml: do not edit it.
import type { Sentence } from "#lib/sentence";
export interface paths {
    "/adoption": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The last adoption somebody asked for here */
        get: operations["getAdoption"];
        put?: never;
        /**
         * Make objects of the keys the backend had
         * @description What `kmipkit-server key adopt` does. With `apply: false` it says what it would do and changes
         *     nothing.
         *
         *     **With `apply: true` the client `owner` has those keys from then on, in every node, and may destroy
         *     them.** With no `keys` it is every key of the backend that no object has, those of other programs too.
         */
        post: operations["adoptKeys"];
        /** Stop the adoption that is under way */
        delete: operations["stopAdoption"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audit": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The audit trail
         * @description The newest first, those that wait for their place in the chain too. Each is as it was written.
         *
         *     **A page is of what was found among the lines that were looked at**, 100000 at most. So one that asks
         *     for something rare may have few lines, or none, and a `next`: `looked_at` says how many were gone
         *     through, and `back_to` until when.
         */
        get: operations["listAuditLines"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audit/chain": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Where the chain ends, and whether it is sent out */
        get: operations["getAuditChain"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audit/verification": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Whether the chain holds, as it was last checked */
        get: operations["getAuditVerification"];
        put?: never;
        /**
         * Check the whole chain
         * @description It reads every line, a thousand at a time, and stops at the first that does not fit. It changes
         *     nothing. One at a time: `busy`.
         *
         *     **It does not compare the chain with what was sent out**, and it is the server that says it of
         *     itself. Who has to know it from outside runs `kmipkit-server audit verify` with the files.
         */
        post: operations["verifyAudit"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/clients": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The clients of the configuration file
         * @description As the file was last read. It comes whole, in the order of the file.
         */
        get: operations["listClients"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/clients/{name}": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description The name of the client. */
                name: components["parameters"]["ClientName"];
            };
            cookie?: never;
        };
        /** One client, and its connections */
        get: operations["getClient"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/clients/{name}/kmip-users": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description The name of the client. */
                name: components["parameters"]["ClientName"];
            };
            cookie?: never;
        };
        /**
         * The users of the client that KMIP made
         * @description Those that are not destroyed, the newest first. They are in the catalogue, and stay there though the client has no `kmip_users` any more: then none of them comes in.
         */
        get: operations["listKmipUsers"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/clients/{name}/tickets": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description The name of the client. */
                name: components["parameters"]["ClientName"];
            };
            cookie?: never;
        };
        /**
         * The tickets of the client that are good now
         * @description Those that *Login* gave. Never a ticket, nor its hash. They are in the catalogue, and good in every node.
         */
        get: operations["listTickets"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/comparison": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The last comparison of the catalogue with the backend
         * @description The one the server does by itself, now and then. It counts what is different and does not keep which: the objects whose key is gone are `listObjects` with `key_gone`, and the rest is in the log of the server or in a comparison that is asked for (`runComparison`).
         */
        get: operations["getComparison"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/comparison/run": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The last comparison somebody asked for here */
        get: operations["getComparisonRun"];
        put?: never;
        /**
         * Compare the catalogue with the backend now
         * @description What `kmipkit-server compare` does. It changes nothing, and asks the backend about each key. One at a time with it and with an adoption, whoever asks: `busy`.
         */
        post: operations["runComparison"];
        /** Stop the comparison that is under way */
        delete: operations["stopComparison"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/configuration": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The configuration the server runs with */
        get: operations["getConfiguration"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/configuration/change": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Change the configuration file
         * @description With `apply: false` it says what it would do and writes nothing. With `apply: true` it does it.
         *
         *     **The file is edited where it changes, and nowhere else.** The comments, the order, the
         *     quotes and the empty lines of the rest stay as they were. What is taken out goes with the
         *     comments inside it. Before it writes, the server reads the new text and compares it with what
         *     was asked for: if it does not say exactly that, nothing is written (`file_not_editable`).
         *
         *     **It is refused if the file is not the one that was read** (`configuration_changed`): somebody
         *     wrote in it since. It is refused too if the server may not write it, or if the path is a
         *     link (`file_not_writable`), as in the installation of `docs/installation.md` and in a
         *     container. For a file that is kept in Git that is how it should be: `diff` is the change to
         *     commit there, and `readConfigurationAgain` takes it once it has been brought.
         *
         *     The change is in the audit trail before it is made, as when the file is read again. The file
         *     is replaced whole, with its owner and its mode, and the one there was stays beside it, with
         *     `.before` at the end of its name. Then it is read again. What needs a restart waits for it.
         *
         *     Codes: `configuration_invalid`, `configuration_changed`, `file_not_writable`,
         *     `file_not_editable`.
         */
        post: operations["changeConfiguration"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/configuration/description": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Every setting there is
         * @description In the order and with the blocks of `docs/configuration.md`. The page draws the whole form from it and knows no setting of its own, so a new one appears by itself.
         */
        get: operations["describeConfiguration"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/configuration/read-again": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Read the configuration file again
         * @description What `SIGHUP` does: it takes the clients, their users and permissions, and the denied certificates, and closes the connections of a certificate that is no longer the same client. If the file is not valid nothing changes (`configuration_invalid`). It is of this node alone.
         */
        post: operations["readConfigurationAgain"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/configuration/validate": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Whether a configuration would be valid
         * @description What `kmipkit-server validate` would say of it. It changes nothing.
         *
         *     **With `look` alone, the server opens no file and looks up no name that the configuration it
         *     runs with does not have**: they are in `not_checked`, and `valid` is then about the rest. Otherwise
         *     whoever may only look could find out which files the machine has, or have the server read
         *     one that has no end. With `change` all are looked at: regular files, of 1 MiB at most.
         */
        post: operations["validateConfiguration"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/denied-certificates": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The certificates that get nothing
         * @description As the file was last read. It comes whole, in the order of the file.
         */
        get: operations["listDeniedCertificates"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/infrastructure": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * What this node runs on, and its services
         * @description The processor, the memory and the disks of its machine or of its container, PostgreSQL, the plugin, and what listens. What the system does not say is `null`. With PostgreSQL gone it may take `catalogue.connect_timeout_seconds`.
         */
        get: operations["getInfrastructure"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/journal": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * What is half done
         * @description The operations that are open in the journal, the oldest first: those a request is at now, and those that were cut, which the server settles by itself.
         */
        get: operations["listJournal"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/kmip": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * What whoever is signed in may ask of KMIP here
         * @description What a page needs to offer the right things and that no description of KMIP says. The rest of what
         *     a form for a new key needs is in `getPlugin`: `supports` has the algorithms and the lengths of
         *     `CreateKey` and `CreateKeyPair`.
         */
        get: operations["getKmip"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/kmip/description": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The operations of KMIP, field by field
         * @description For a page to draw a form for any operation, and to show any answer, knowing none. It has every operation
         *     that this server performs through the console, in one version, and everything they are made of: none that
         *     `getKmip` offers is missing.
         *
         *     It says what the standard has, and not what the server takes of it: a field that the server does not
         *     do is refused when it comes, with its reason.
         */
        get: operations["describeKmip"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/kmip/operations/{operation}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Do an operation of KMIP, as who is signed in
         * @description The body has the fields of the operation as plain JSON, by their names and in any order, and the answer has
         *     those of its answer: `{}` if it has none. The server makes the message of KMIP. `describeKmip` says which fields
         *     each operation has, and `kmip.openapi.json` has the schemas of those of KMIP 3.0.
         *
         *     | In KMIP | In the JSON |
         *     |---|---|
         *     | A structure | An object with its fields |
         *     | An enumeration, a text, an identifier | A text |
         *     | A date | RFC 3339, with its time zone |
         *     | Bytes | Hexadecimal digits |
         *     | A mask | The list of its names |
         *     | A number that JSON may round: 2^52 or more | Its hexadecimal, `"0x…"`, as in the JSON of KMIP |
         *     | A field that may be there several times | The list of its values, with one too |
         *     | A value that is not of the usual type for its field | `{ "type": "NameReference", "value": "payroll" }` |
         *
         *     **The usual type** is the first of the `values` that `describeKmip` gives for the field that the JSON can be: a type is
         *     said only where the value alone would be taken for one of another. An attribute that an object has once may be a
         *     list of two dates in a *Locate*: from one to the other.
         *
         *     **What cannot be is 400 `bad_request`, and KMIP is not asked**: a field that the operation does not have, one that is
         *     missing, or a value that is not of its type. `errors` says where: `Attributes.CryptographicLength`, `Attributes.Name[1]`.
         *
         *     **What KMIP does not do is `kmip_refused`**, with the *Result Reason* in `reason` and the *Result Message* in `detail`:
         *
         *     | *Result Reason* | Status |
         *     |---|---|
         *     | `PermissionDenied`, `AuthenticationNotSuccessful` | 403 |
         *     | `ItemNotFound`, `ObjectNotFound`, and any other whose name ends in `NotFound` | 404 |
         *     | `GeneralFailure`, `CryptographicFailure` | 500 |
         *     | Any other | 422 |
         *
         *     It is the same core as at the doors of KMIP: the same permissions, objects, limits and audit trail. An operation that the
         *     client may not ask for is `kmip_refused`, *Permission Denied*. `limits.max_request_bytes` is of this JSON, and of
         *     the message that is made of it. **The server does not try an operation again**: if no answer comes, nobody knows whether it was done.
         *
         *     **It carries no secret out unless the configuration has `console.kmip_secret_material: true`:**
         *
         *     - An object leaves in the answer of a *Get* or an *Export* only if it is a certificate, a certificate request or
         *       a public key, or if it is wrapped. Any other is *Permission Denied*, before the backend is asked for it.
         *     - *Wrapped* is a *Key Block* whose *Key Wrapping Data* has a method that encrypts. *MAC/sign* does not. An
         *       opaque object has no *Key Block*, and cannot be.
         *     - The *Digest* of what may not leave is left out of the attributes.
         *     - *Login* gives no ticket here, with the setting or without it.
         *
         *     What *Decrypt* and *RNG Retrieve* answer is data and no object, and is given: the server does not know what it is.
         */
        post: operations["askKmip"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/metrics": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The metrics, as data
         * @description The same numbers as `/metrics` gives to Prometheus, with the same names, whether the file has the block `metrics` or not. They name no client, no object and no address.
         */
        get: operations["getMetrics"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/nodes": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The nodes that share the catalogue
         * @description Those that are running, as PostgreSQL knows them by their connections. The nodes do not know each other: how another one is, only its own console says. `kmipkit-server audit verify` counts as one while it runs, and a machine that vanished counts for 40 seconds more.
         */
        get: operations["listNodes"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/objects": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * The objects of the clients
         * @description The newest first. Those of every client of every tenant, also of one that is no longer in the file. The users, groups
         *     and credentials that KMIP made are not here (`listKmipUsers`), nor what the server keeps for itself.
         *
         *     The parameters are those a *Locate* has, together: an object is found if it is every one of them, and a name
         *     is compared whole and exactly. What asks for a part of a name, for one of several values or for what is not, is
         *     `filter`, which goes with them.
         *
         *     A page may ask for the list again by itself, now and then, with `refresh`.
         *
         *     **A page may have fewer than `limit` and a `next`**: it ends when its names take 1 MiB.
         */
        get: operations["listObjects"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/objects/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Its *Unique Identifier*. */
                id: string;
            };
            cookie?: never;
        };
        /**
         * One object, with its attributes and never its key
         * @description What its clients did with it is in `listAuditLines` with `object` and `tenant`. That somebody looked at it here is a line of the tenant `default`, as all those of the console, whose outcome has the tenant of the object if it is another. One that is of no client is `not_found`, as in the list. **An identifier is of one object in its tenant**, and another tenant may have it too: whoever has the object from a list gives the `tenant` it had there.
         */
        get: operations["getObject"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/plugin": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** The plugin, its backend and what it can do */
        get: operations["getPlugin"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/restored/accept": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Use a catalogue that was restored from a copy
         * @description What `kmipkit-server restored accept` does, for every node. What the copy had half done is closed as failed, the backend is told nothing, and each is in the answer. Before it, a comparison has to get to its end (`not_compared`).
         */
        post: operations["acceptRestored"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/server": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** What this server is, and the KMIP it speaks */
        get: operations["getServer"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/session": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Who has signed in, and what they may do */
        get: operations["getSession"];
        put?: never;
        /**
         * Sign in, with a user of the client and its password
         * @description The user is one of those the client of the certificate has in the configuration file. A wrong user
         *     and a wrong password are the same answer. The password is not in the log, in the audit
         *     trail nor in an error. A user with as many sessions as it may have loses the one that has been idle
         *     for longest, and the session of the cookie that comes with a sign-in that is right ends. A body over
         *     8 KiB is `too_large`, and is not looked at. Codes: `wrong_user_or_password`, `too_many_attempts`,
         *     `catalogue_unavailable`.
         */
        post: operations["signIn"];
        /**
         * Sign out
         * @description It ends the session, if there is one, and clears the cookie. It does it while the catalogue does not answer too.
         */
        delete: operations["signOut"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/status": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Whether the server can serve, and what is wrong
         * @description What `kmipkit-server status` says, as data, of the node that is asked. It asks the catalogue at that moment, so with PostgreSQL gone it may take `catalogue.connect_timeout_seconds`.
         */
        get: operations["getStatus"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/summary": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * What this node does, and how many objects there are
         * @description The requests of the last hour by minutes, what they were and how they went, and the objects by type and state. It names no client, no object and no key. What the page shows first.
         */
        get: operations["getSummary"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
}
export type webhooks = Record<string, never>;
export interface components {
    schemas: {
        AddressSetting: components["schemas"]["AnySetting"] & {
            /**
             * @description An address and a port: `0.0.0.0:5696`, `[::]:5696`.
             * @constant
             */
            kind: "address";
            /** @description Whether it may be a name and not only an IP address. */
            names: boolean;
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "address";
        };
        Adoption: {
            asked: null | components["schemas"]["AdoptionRequest"];
            by: null | components["schemas"]["Who"];
            /** @description `null` until it gets to its end. */
            done: null | {
                /** @description Those that were adopted or, with `apply: false`, would be. */
                adopted: number;
                /** @description Those an object had already. */
                known: number;
                left_out: number;
                /** @description The keys of the backend. */
                listed: number;
            };
            ended_at: null | components["schemas"]["Time"];
            /** @description One for each key, as `kmipkit-server key adopt` writes it. The server keeps the first 1000. */
            lines: components["schemas"]["Sentence"][];
            lines_left_out: number;
            started_at: null | components["schemas"]["Time"];
            state: components["schemas"]["RunState"];
            /** @description Why it did not get to its end. What has its line is done. */
            why: null | components["schemas"]["Sentence"];
        };
        AdoptionRequest: {
            /** @description Whether it is done. If not, it is only said. */
            apply: boolean;
            /** @description By what the backend calls each, or by its label. Empty is every key that no object has. */
            keys: string[];
            /** @description The client the keys are of from then on. */
            owner: string;
            /**
             * @description The state of all of them, for a backend that keeps none. `null` for one that does (`State` is in the `keeps` of the plugin).
             * @enum {string|null}
             */
            state: "PreActive" | "Active" | "Deactivated" | null;
        };
        /** @description What every setting has. */
        AnySetting: {
            /** @description The rest, if there is more. Plain text: an empty line between paragraphs, and between backticks a value or a name of the file. No other mark means anything. */
            description?: components["schemas"]["Sentence"];
            /** @description Its name, which no other setting has and does not change: what the page translates its texts by. It is its `path`, but where two would have one: the settings of a plugin have the name of their case, `plugin.settings(software).max_streams`, and a `one_of` has its own, `clients[](certificate)`. */
            id: string;
            /** @description Its name in its block. `null` for the items of a list, and for a `one_of`, which are not written. */
            key: string | null;
            /** @description The settings that have to be written for this one to be. With `[]`, those of the same item. */
            needs?: string[];
            /** @description Where it is explained: `docs/configuration.md#clients-…`. It is shown as text. */
            page: string;
            /** @description Where it is: `listen.https.path`. `[]` is each item of a list: `clients[].users[].name`. */
            path: string;
            /** @description Whether the file is not valid without it. Inside a block, whether the block is not. */
            required: boolean;
            /** @description What it is, in one line. */
            summary: components["schemas"]["Sentence"];
            takes_effect: components["schemas"]["TakesEffect"];
            /** @description A heading for it, if it has one. The blocks at the top have. */
            title?: components["schemas"]["Sentence"];
            /** @description What can go wrong for the whole server, if it can. It is shown before the setting is changed. */
            warning?: components["schemas"]["Sentence"];
            /** @description What happens if it is not written, when it has no default and is not required. */
            without?: components["schemas"]["Sentence"];
        };
        AuditChain: {
            /** @description Why the lines wait in the catalogue. `null` if they do not. */
            failing: null | components["schemas"]["Sentence"];
            /** @description Without a key, whoever can write in the database can make a chain that fits. */
            has_key: boolean;
            /** @description The hash of the chain there. Whoever writes the two down somewhere else can tell later if it was cut. */
            hash: components["schemas"]["Sha256"];
            /** @description The last one. */
            place: number;
            refuse_after_seconds: number | null;
            /** @description Where the lines are sent. `null` if they are not. */
            sent: null | {
                /** @description A file, or `stdout`. */
                to: string;
                /** @description The last place that was. */
                up_to: number;
            };
            /** @description Whether the server performs nothing because of it. */
            stops_the_server: boolean;
            /** @description The lines with no place yet. */
            waiting: number;
        };
        /** @description The fields are those of the lines that are sent out (`docs/audit.md`). */
        AuditLine: {
            /** @description With its microseconds, which are in its hash. */
            at: components["schemas"]["Time"];
            /** @description `null`: the server by itself. */
            client: string | null;
            /** @description `tls ttlv`, `https json`, `console json`… */
            door: string | null;
            /** @description That of the chain at its place. */
            hash: null | components["schemas"]["Sha256"];
            line_hash: components["schemas"]["Sha256"];
            /** @description The one the catalogue gave it. Some are left out. */
            number: number;
            object: string | null;
            operation: string;
            /** @description `success`, `failed: ` and why, or `unknown: ` and why. `null`: what is about to be tried. */
            outcome: string | null;
            /** @description Its place in the chain. `null`: it waits for it, about a second. */
            place: number | null;
            request: components["schemas"]["RequestNumber"];
            tenant: string;
            /** @description `(unknown)`: one that is not there. What was sent is not written. */
            user: string | null;
        };
        AuditLines: {
            /** @description The time of the last of them. `null` if there was none. */
            back_to: null | components["schemas"]["Time"];
            items: components["schemas"]["AuditLine"][];
            /** @description How many lines were gone through for this page. */
            looked_at: number;
            next: components["schemas"]["Next"];
        };
        AuditVerification: {
            by: null | components["schemas"]["Who"];
            ended_at: null | components["schemas"]["Time"];
            has_key: boolean;
            hash: null | components["schemas"]["Sha256"];
            /** @description How many have been read. */
            lines: number;
            /** @description Where the chain ended when it began. */
            place: number | null;
            started_at: null | components["schemas"]["Time"];
            /**
             * @description `fits`: the whole chain does. `broken`: `why` names the first line that does not. `unread`: it could not be read to the end, and nobody knows. `never`: nobody has asked.
             * @enum {string}
             */
            state: "never" | "running" | "fits" | "broken" | "unread";
            waiting: number | null;
            why: null | components["schemas"]["Sentence"];
        };
        BackendState: {
            /**
             * @description `settling`: it is back, and the server first settles what was left half done. With `down` the server answers what the catalogue knows, and what needs a key fails.
             * @enum {string}
             */
            state: "ok" | "settling" | "degraded" | "down";
            /** @description `null` when it is `ok`. */
            why: null | components["schemas"]["Sentence"];
        };
        BlockSetting: components["schemas"]["AnySetting"] & {
            /** @constant */
            kind: "block";
            settings: components["schemas"]["Setting"][];
            /** @description `true`: writing the block, though it is empty, is what turns the thing on, and without it none of its defaults holds. `false`: without it they hold. */
            turns_on: boolean;
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "block";
        };
        BooleanSetting: components["schemas"]["AnySetting"] & {
            default: boolean;
            /** @constant */
            kind: "boolean";
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "boolean";
        };
        CasesSetting: components["schemas"]["AnySetting"] & {
            /** @description The first one whose `when` holds. That of the last is empty, and always holds. */
            cases: {
                /** @description Of the case: what the `id` of its settings has. */
                name: string;
                setting: components["schemas"]["Setting"];
                /** @description All of them. */
                when: {
                    /** @description The value it has. */
                    is?: string;
                    path: string;
                    /** @description Whether that setting is written. */
                    written?: boolean;
                }[];
            }[];
            /**
             * @description What it is depends on other settings. Whether it is required, and the rest, is what the setting of the case says.
             * @constant
             */
            kind: "cases";
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "cases";
        };
        ChoiceSetting: components["schemas"]["AnySetting"] & {
            choices: components["schemas"]["KnownValue"][];
            default?: string;
            /** @constant */
            kind: "choice";
            /**
             * @description If the values are names of KMIP, of what. Which operations this server performs, and in which versions, `getServer` says.
             * @enum {string}
             */
            names_of_kmip?: "operation";
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "choice";
        };
        Client: {
            certificate: components["schemas"]["Enrolment"];
            /** @description Those open now, in this node. */
            connections: number;
            /**
             * @description What it may do in the console. `null` if it has not the console.
             * @enum {string|null}
             */
            console: "look" | "change" | null;
            /** @description What the users KMIP makes may do, by their group. `null` if there can be none. */
            kmip_users: null | {
                groups: {
                    name: string;
                    operations: components["schemas"]["Operation"][];
                }[];
            };
            /** @description It is of one client in the whole server, whatever its tenant. */
            name: string;
            operations: components["schemas"]["Operation"][];
            /** @description The states other than `Active` in which it may still decrypt with its keys. */
            process_with_keys: ("Deactivated" | "Compromised")[];
            /** @description What the client finds is of it, and so are the users KMIP made for it. `default` if the file says none. */
            tenant: string;
            /** @description Those of the file. If there are any, each request has to give one and its password. */
            users: {
                name: string;
            }[];
            /** @description What it may do with wrapped keys besides asking for them: `as_kept`, to get a key as the backend keeps it and to bring one; and `trust`, to say which keys are trusted to wrap others. */
            wrapped_keys: ("as_kept" | "trust")[];
        };
        ClientDetail: components["schemas"]["Client"] & {
            /** @description Its connections, in this node. */
            open: {
                address: string;
                certificate_sha256: components["schemas"]["Sha256"];
                /** @description Whether its certificate is the credential of a user that KMIP made. */
                kmip_user: boolean;
            }[];
        };
        Clients: {
            items: components["schemas"]["Client"][];
        };
        Compared: {
            /** @description Keys that were gone and are there again. */
            back: number;
            /** @description Not compared: an operation was changing them. */
            changing: number;
            /** @description Keys that are not what the catalogue says. */
            different: number;
            /** @description Keys the backend does not have. */
            gone: number;
            /** @description The keys of the backend. `null`: it does not list them. */
            listed: number | null;
            /** @description The objects that have a key. */
            objects: number;
            /** @description Keys of the backend that no object has. */
            unknown: number;
        };
        Comparison: {
            /** @description `compare.interval_seconds`. */
            every_seconds: number;
            /** @description Why the last one did not get to its end. `null` if it did. */
            failed: null | components["schemas"]["Sentence"];
            /** @description The last that got to its end. `null` if none has. */
            last: null | {
                ended_at: components["schemas"]["Time"];
                found: components["schemas"]["Compared"];
            };
        };
        ComparisonRun: {
            by: null | components["schemas"]["Who"];
            /** @description As they are found. The server keeps the first 1000. */
            differences: components["schemas"]["Difference"][];
            differences_left_out: number;
            ended_at: null | components["schemas"]["Time"];
            /** @description `null` until it is done. */
            found: null | components["schemas"]["Compared"];
            started_at: null | components["schemas"]["Time"];
            state: components["schemas"]["RunState"];
            why: null | components["schemas"]["Sentence"];
        };
        Configuration: {
            /** @description Whether the file is another now than when it was last read, well or not: somebody wrote in it, and nobody has told the server to read it. If it is `false` and `not_read_again` says why, the file is still the one that was refused. */
            changed_since: boolean;
            /** @description What the server runs with. */
            configuration: components["schemas"]["ConfigurationTree"];
            /** @description The whole path. `null` in a lab, which makes a part of it and does not read it again. */
            file: string | null;
            /** @description Why the last try to read it again failed. `null` if it did not. */
            not_read_again: null | components["schemas"]["Finding"];
            /** @description When it was last read well. */
            read_at: components["schemas"]["Time"];
            /** @description The name of this reading of the file, for a change to say what it was made from. It is opaque, and tells nothing of what is in the file. */
            version: string;
            /** @description What the file said otherwise when it was last read, and waits for the server to start again. With these in their places `configuration` is what the file says, which is what a change begins from. */
            waits_for_a_restart: {
                /** @description A setting. A list is one whole. */
                path: string;
                /** @description What the file says. It is left out if the file no longer has the setting. */
                value?: unknown;
            }[];
        };
        ConfigurationChange: {
            /** @description Whether it is done. If not, it is only said. */
            apply: boolean;
            configuration: components["schemas"]["ConfigurationTree"];
            version: string;
        };
        ConfigurationChanged: {
            applied: boolean;
            changes: {
                /** @enum {string} */
                how: "added" | "removed" | "changed";
                path: string;
                takes_effect: components["schemas"]["TakesEffect"];
            }[];
            /** @description The change of the text, as `diff -U0` writes it: only the lines that change, because a comment beside them may say anything. In the place of a secret it has `<secret>`. */
            diff: string;
            /** @description Why the server may not write the file. `null` if it may. */
            not_writable: null | components["schemas"]["Sentence"];
            /** @description The one the file has now. With `applied` false, the same as before. */
            version: string;
            warnings: components["schemas"]["Finding"][];
        };
        /**
         * @description The file as JSON: a block is an object, a list is an array, and each value has the type of its
         *     setting (`Setting`). It has what is written and nothing else: **a setting that is not here has its
         *     default**, which the description says. A secret is a `SecretValue`.
         */
        ConfigurationTree: {
            [key: string]: components["schemas"]["ConfigurationValue"];
        };
        ConfigurationValue: string | number | boolean | (string | number | boolean | components["schemas"]["ConfigurationTree"])[] | components["schemas"]["SecretValue"] | components["schemas"]["ConfigurationTree"];
        Connections: {
            /** @description The most there may be. */
            most: number;
            open: number;
        };
        Credentials: {
            /** Format: password */
            password: string;
            user: string;
        };
        DeniedCertificates: {
            items: components["schemas"]["Enrolment"][];
            /** @description Whether one is denied by its fingerprint and some client is enrolled by its subject. Then a thief may give the certificate another fingerprint: deny it by its serial number. */
            may_be_rewritten: boolean;
        };
        Description: {
            /** @description Those at the top of the file, in the order of `docs/configuration.md`. Most are a block. */
            settings: components["schemas"]["Setting"][];
        };
        Difference: {
            /** @constant */
            kind: "gone";
            /** @description Whether the object says so already: *Key Value Present*, false. */
            noted: boolean;
            object: string;
            tenant: string;
        } | {
            /** @constant */
            kind: "back";
            object: string;
            tenant: string;
        } | {
            /** @constant */
            kind: "different";
            object: string;
            tenant: string;
            what: {
                /** @description In the catalogue. `null` if it is not said. */
                here: string | null;
                /** @description `class`, `algorithm`, `length`, or the attribute of KMIP that the two do not say alike: `State`. `null` if the backend does not say what the key is. */
                name: string | null;
                text: components["schemas"]["Sentence"];
                /** @description In the backend. */
                there: string | null;
            }[];
        } | {
            algorithm: string | null;
            /** @description What the backend calls it. `adoptKeys` takes it, or the label. */
            backend_id: string | null;
            class: components["schemas"]["KeyClass"];
            curve: string | null;
            extractable: boolean;
            /** @constant */
            kind: "unknown";
            label: string | null;
            /**
             * @description What the catalogue has with that label. `null` if nothing.
             * @enum {string|null}
             */
            label_is_of: "object_without_key" | "object_with_another_key" | null;
            length: number;
            /** @description `null` if the backend keeps none. */
            state: string | null;
        };
        /** @description Which certificate it is of, as the server compares it. */
        Enrolment: {
            /** @constant */
            by: "certificate_sha256";
            sha256: components["schemas"]["Sha256"];
        } | {
            /** @constant */
            by: "issuer_and_serial_number";
            issuer_key_sha256: components["schemas"]["Sha256"];
            /** @description In hexadecimal. */
            serial_number: string;
        } | {
            /** @constant */
            by: "issuer_and_subject_of";
            issuer_key_sha256: components["schemas"]["Sha256"];
            /** @description For a person: `CN=app, O=Example`. The server compares its bytes, whose hash is the next. */
            subject: string;
            subject_sha256: components["schemas"]["Sha256"];
        };
        FileSetting: components["schemas"]["AnySetting"] & {
            /**
             * @description A path, taken from the folder of the configuration file unless it starts at the root.
             * @constant
             */
            kind: "file";
            /** @description Values that are not a path. */
            known?: components["schemas"]["KnownValue"][];
            /** @description It has a secret: the server refuses it if others than its owner can open it. */
            private: boolean;
            /** @description It has to start at the root. */
            whole_path: boolean;
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "file";
        };
        /** @description Something that is wrong, and where. */
        Finding: {
            /** @description The place, as the errors of the server write it: `clients[1].name`, `Attributes.CryptographicLength`. `null` if it is of the whole. */
            path: string | null;
            why: components["schemas"]["Sentence"];
        };
        FingerprintSetting: components["schemas"]["AnySetting"] & {
            /**
             * @description A SHA-256: 64 hexadecimal digits, with or without `:`.
             * @constant
             */
            kind: "fingerprint";
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "fingerprint";
        };
        FreeSetting: components["schemas"]["AnySetting"] & {
            /**
             * @description A block of which the server knows nothing. It is given whole as a `SecretValue`, and sent as any JSON object.
             * @constant
             */
            kind: "free";
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "free";
        };
        Histogram: {
            help: components["schemas"]["Sentence"];
            name: string;
            samples: {
                /** @description How many took no longer than each bound, those of the bounds before among them. */
                buckets: {
                    count: number;
                    /** @description In seconds. `null` is all of them. */
                    up_to: number | null;
                }[];
                count: number;
                labels: components["schemas"]["Labels"];
                /** @description How long they took together, in seconds. */
                sum: number;
            }[];
            /** @constant */
            type: "histogram";
        };
        Infrastructure: {
            at: components["schemas"]["Time"];
            /** @description Those of the folders that the server writes in or reads its file from, once each. No path is said. That of PostgreSQL is not known. */
            disks: {
                /** @description What the server may still write: some systems keep a part for their administrator. */
                free_bytes: number;
                total_bytes: number;
                used_bytes: number;
                used_for: ("audit_trail" | "configuration")[];
            }[];
            /** @description Those that this process has open, its connections among them. */
            files: {
                /** @description `null` if there is no limit, or nobody says it. */
                most: number | null;
                open: number | null;
            };
            memory: {
                /** @description What this process has in memory. */
                server_bytes: number | null;
                total_bytes: number | null;
                /** @description What cannot be given to who asks for more. */
                used_bytes: number | null;
                within: components["schemas"]["Within"];
            };
            node: components["schemas"]["Node"];
            plugin: {
                backend: components["schemas"]["BackendState"];
                calls: {
                    /** @description The most there may be. */
                    at_once: number;
                    running: number;
                    waiting: number;
                };
                name: string;
                version: string;
                /** @description The calls to it, those that the server makes on its own among them. */
                work: components["schemas"]["Work"];
            };
            /** @description `null` if it does not answer. `getStatus` says why. */
            postgresql: null | {
                /** @description How long a statement that does nothing took. */
                answer_seconds: number;
                /** @description Those of every program that uses that PostgreSQL, and not of this server alone. */
                connections: components["schemas"]["Connections"];
                database_bytes: number;
                version: string;
            };
            processor: {
                /** @description How many there are to use. A limit may be a part of one. */
                cores: number | null;
                /** @description The mean load of the machine in 1, 5 and 15 minutes, whatever the limit is. */
                load: null | number[];
                /** @description Which part of them was busy in the last seconds, from 0 to 1. */
                used: number | null;
                /** @description Which part this process kept busy. */
                used_by_server: number | null;
                within: components["schemas"]["Within"];
            };
            /** @description What listens and what the server uses, always the seven and in this order, on or off. */
            services: {
                /** @description Where it listens: an address or the path of a socket. `null` if it is off, if it is inside of the server, and for PostgreSQL, whose address is in the configuration. */
                address: string | null;
                /** @description `null` if nobody counts them. Those of `https` are in `kmip`: they have one limit. */
                connections: null | components["schemas"]["Connections"];
                /** @enum {string} */
                name: "kmip" | "https" | "console" | "metrics" | "status_socket" | "plugin" | "postgresql";
                /**
                 * @description `failing`: the server asks it and it does not answer. A door of the server that is open is `active`: nobody connects to it to see.
                 * @enum {string}
                 */
                state: "active" | "off" | "failing";
                /** @description The versions of TLS that it speaks; of PostgreSQL, that of the connection. Empty: none, or it is not known. */
                tls: string[];
            }[];
            /** @description For how long this node runs. */
            up_seconds: number;
        };
        Journal: {
            items: components["schemas"]["JournalEntry"][];
            next: components["schemas"]["Next"];
        };
        JournalEntry: {
            /** @description Those that did not settle it. */
            attempts: number;
            /** @description Until then it is of the request that opened it, or of the node that took it, or waits to be looked at again. */
            due_at: components["schemas"]["Time"];
            id: number;
            kind: components["schemas"]["JournalKind"];
            /** @description What its key is called in the backend. */
            label: string;
            /** @description Why the last one did not. A backend may have written it. */
            last_error: null | components["schemas"]["Sentence"];
            object: string;
            opened_at: components["schemas"]["Time"];
            tenant: string;
        };
        /** @enum {string} */
        JournalKind: "Create" | "Import" | "Destroy" | "State" | "Attributes" | "Replace";
        /**
         * @description What a key is for the plugin.
         * @enum {string}
         */
        KeyClass: "Symmetric" | "Private" | "SecretData" | "Opaque";
        Kmip: {
            /** @description Who the requests are of, and who owns what they make. */
            client: string;
            /** @description Whether `objects.set_defaults` is on. With `false`, a new key needs its algorithm, its length and its uses. With `true` they may be left out, and *Query* with *Query Defaults Information* says what is given then. */
            defaults_are_set: boolean;
            /** @description More than any of them is refused. */
            limits: {
                /** @description `locate.maximum_attributes`. */
                attributes_of_a_search: number;
                /** @description `locate.maximum_items`. */
                items_of_a_search: number;
                /** @description `random.max_bytes`. */
                random_bytes: number;
                /** @description `limits.max_request_bytes`, which is counted in the JSON. */
                request_bytes: number;
                /** @description `limits.max_response_bytes`, which is counted in TTLV. */
                response_bytes: number;
                /** @description `key_pairs.rsa_max_bits`. */
                rsa_bits: number;
            };
            /** @description Those the client may ask for and this server performs through the console. Any other is refused, and what it does to an object still depends on its state. */
            operations: components["schemas"]["Operation"][];
            /** @description `console.kmip_secret_material`. With `false` there is no use in offering to download a secret key. */
            secret_material: boolean;
        };
        KmipAttribute: {
            /**
             * @description When a client may change it. `pre_active`: while the object is *Pre-Active*. `in_use`: while it is
             *     *Pre-Active* or *Active*, and its date has not come.
             * @enum {string}
             */
            change: "never" | "always" | "pre_active" | "in_use";
            /** @description Whether a client may delete it. */
            delete: boolean;
            /** @description Whether an object may have several. */
            many: boolean;
            /**
             * @description Who gives it its first value. `client`: in the request that makes the object, or later with *Add
             *     Attribute*. `request`: the client too, and only in the request that makes it. `server`: nobody else.
             * @enum {string}
             */
            set_by: "client" | "request" | "server";
            summary: null | components["schemas"]["Sentence"];
            tag: string;
            values: components["schemas"]["KmipValue"][];
        };
        KmipDescription: {
            /** @description Those this server keeps in this version, with who may write each. */
            attributes: components["schemas"]["KmipAttribute"][];
            /** @description The names of the values of each, those of this version. */
            enumerations: {
                [key: string]: string[];
            };
            /** @description The names of the bits of each. In `attributes` of `getObject` they are joined: `Encrypt|Decrypt`. */
            masks: {
                [key: string]: string[];
            };
            /** @description What `@object` may be. Which one it is, the *Object Type* beside it says. */
            objects: {
                object_type: string;
                structure: string;
                tag: string;
            }[];
            operations: {
                name: components["schemas"]["Operation"];
                /** @description The items of the *Request Payload*, in their order. */
                request: components["schemas"]["KmipField"][];
                /** @description Those of the *Response Payload*. */
                response: components["schemas"]["KmipField"][];
                summary: components["schemas"]["Sentence"];
            }[];
            /** @description Each by its name. The ones of a key that is not a string of bytes have the name of their *Key Format Type*. */
            structures: {
                [key: string]: components["schemas"]["KmipField"][];
            };
            version: components["schemas"]["KmipVersion"];
        };
        KmipField: {
            /** @description Whether there may be several, one after another. */
            repeated: boolean;
            /** @description In this version. */
            required: boolean;
            /** @description Whether it may hold a secret, or something inside it. A page does not draw it nor keep it. */
            secret: boolean;
            /** @description `null` if the library says nothing. */
            summary: null | components["schemas"]["Sentence"];
            /** @description Its name in the JSON. `null` for an `@object`. */
            tag: string | null;
            /** @description The forms it may have, the usual one first. */
            values: components["schemas"]["KmipValue"][];
        };
        /** @description An item of KMIP in its own JSON (KMIP Profiles, "JSON Profile"). The value of a structure is the list of its items, and it has no `type`. */
        KmipItem: {
            tag: string;
            type?: string;
            value: string | number | boolean | components["schemas"]["KmipItem"][];
        };
        KmipUsers: {
            items: {
                /** @description Those that are not destroyed. */
                groups: string[];
                has_certificate: boolean;
                has_password: boolean;
                /** @description Its *Unique Identifier*. */
                id: string;
                made_at: components["schemas"]["Time"];
                name: string;
                /** @description What it may ask for, by its groups and its client. */
                operations: components["schemas"]["Operation"][];
            }[];
            next: components["schemas"]["Next"];
        };
        /**
         * @description A form a value may have. `of` says what it is made of: the name of an enumeration, of a mask (an `Integer`) or of
         *     a structure. Three names begin with `@`, and are none of those:
         *
         *     - `@attributes`: a structure with any number of `attributes`.
         *     - `@attribute`: a structure with one of them or, in an `Enumeration`, the name of one.
         *     - `@object`: one of `objects`, under its own tag.
         */
        KmipValue: {
            of: string | null;
            /**
             * @description The name of a type of KMIP, as it goes in the JSON.
             * @enum {string}
             */
            type: "Structure" | "Integer" | "LongInteger" | "BigInteger" | "Enumeration" | "Boolean" | "TextString" | "ByteString" | "DateTime" | "Interval" | "DateTimeExtended" | "Identifier" | "Reference" | "NameReference";
        };
        /** @description The fields of an operation or of its answer, by their names, as plain values. `askKmip` says how each is written. */
        KmipValues: {
            [key: string]: unknown;
        };
        /** @enum {string} */
        KmipVersion: "2.0" | "2.1" | "3.0";
        KnownValue: {
            /** @description It is left out if the value is a name of KMIP. */
            summary?: components["schemas"]["Sentence"];
            value: string;
        };
        /** @description Each is of a closed list. */
        Labels: {
            [key: string]: string;
        };
        ListSetting: components["schemas"]["AnySetting"] & {
            /** @description It is left out if it is the empty list. */
            default?: components["schemas"]["ConfigurationValue"][];
            items: components["schemas"]["Setting"];
            /** @constant */
            kind: "list";
            minimum_items: number;
            /** @description The setting that names an item, for a list of blocks. No two items have the same. */
            named_by?: string;
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "list";
        };
        Metrics: {
            at: components["schemas"]["Time"];
            /** @description In the order of `/metrics`. One with no samples has no value yet, as those of the catalogue while it does not answer. */
            items: (components["schemas"]["PlainMetric"] | components["schemas"]["Histogram"])[];
            node: components["schemas"]["Node"];
        };
        /** @description The `cursor` of the next page. `null` in the last one. */
        Next: string | null;
        Node: {
            /** @description A number the node takes at each start, in hexadecimal. A node has no name: to tell two apart, the address of their consoles is what a person knows. */
            id: string;
            started_at: components["schemas"]["Time"];
        };
        Nodes: {
            items: {
                /** @description From where it connects to PostgreSQL. `null` if it is by a Unix socket. */
                address: string | null;
                id: string;
                /** @description Since when its oldest connection is open. */
                since: components["schemas"]["Time"];
            }[];
            /** @description The `id` of the node that answers. */
            this: string;
        };
        NumberSetting: components["schemas"]["AnySetting"] & {
            /** @description It is left out if there is none. */
            default?: number;
            /**
             * @description A whole number. A `duration` is in seconds and a `size` in bytes.
             * @enum {string}
             */
            kind: "integer" | "duration" | "size";
            /** @description `null`: the server has no limit of its own. */
            maximum: number | null;
            minimum: number;
            /**
             * @description Of an `integer`, if it has one.
             * @enum {string}
             */
            unit?: "bits";
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "integer" | "duration" | "size";
        };
        ObjectDetail: components["schemas"]["ObjectSummary"] & {
            /** @description All that a client of KMIP 3.0 would be told, and what only KMIP 2.x can write, such as *Object Group*. Without the *Digest* of what is secret, nor any field that `describeKmip` marks as `secret`. */
            attributes: components["schemas"]["KmipItem"][];
            /** @description The operation that is open on it in the journal. `null` if there is none. */
            half_done: null | components["schemas"]["JournalEntry"];
            /** @description Its key in the backend. `null` if the catalogue has the object whole, or it was destroyed. */
            key: null | {
                class: components["schemas"]["KeyClass"];
                /** @description What it is called there, to look for it with the tools of the backend. */
                label: string;
            };
            /** @description The links among its attributes. KMIP does not look for the other end, and this does. It is of the tenant of this object: nothing links two. */
            links: {
                /** @description Whether it is there: an object that `getObject` would find or, with `GroupLink`, a group of the users that KMIP made that is not destroyed, which `getObject` does not give. One that is named by its *Name* and not by its identifier is `false`: it is not looked for. */
                exists: boolean;
                id: string;
                /** @description `PublicKeyLink`. */
                type: string;
            }[];
            /** @description Which change of the object this is: 1 when it was made. */
            version: number;
        };
        /**
         * @description | `op` | An object is found if | Of the fields |
         *     |---|---|---|
         *     | `is`, `is_not` | It is one of the values, whole and exactly; it is none | All but `text` and `initial_date` |
         *     | `contains`, `does_not_contain` | It has one of the values anywhere, whatever the capitals; it has none | `text`, `name`, `id`, `owner`, `tenant` |
         *     | `exists`, `does_not_exist` | It has one; it has none. With no values | `name`, `algorithm`, `length`, `usage` |
         *     | `less`, `at_least` | It is under the value; it is the value or more | `length` |
         *     | `before`, `after` | It is before the value; it is then or after | `initial_date` |
         *
         *     `text` is its identifier and its names. A `usage` is all that its value says: `Encrypt|Decrypt` is what may do
         *     the two. What denies finds what has no such thing too: `is_not` `AES` finds a password.
         *
         *     A value is written as in the parameter of that name: a `state` is `PreActive`, `length` is `256`, `key_gone` is `true` or
         *     `false`, and a time is RFC 3339 in UTC.
         */
        ObjectFilter: {
            /** @enum {unknown} */
            field: "text" | "name" | "id" | "object_type" | "state" | "owner" | "tenant" | "algorithm" | "length" | "usage" | "key_gone" | "initial_date";
            /** @enum {unknown} */
            op: "is" | "is_not" | "contains" | "does_not_contain" | "exists" | "does_not_exist" | "less" | "at_least" | "before" | "after";
            values: string[];
        };
        ObjectFilters: components["schemas"]["ObjectFilter"][];
        Objects: {
            /** @description How many there are in all pages. Only in the first page, and `null` in the others. */
            found: null | {
                /** @description Counted up to `locate.count_up_to`. */
                count: number;
                or_more: boolean;
            };
            items: components["schemas"]["ObjectSummary"][];
            next: components["schemas"]["Next"];
        };
        ObjectSummary: {
            algorithm: string | null;
            /** @description Of a certificate: `X_509`. */
            certificate_type: string | null;
            /** @description That of its *Cryptographic Domain Parameters*: `P_256`. */
            curve: string | null;
            id: string;
            /** @description As KMIP writes it. */
            initial_date: string | null;
            /** @description Whether the backend no longer has its key. */
            key_gone: boolean;
            /** @description In bits. */
            length: number | null;
            names: string[];
            object_type: components["schemas"]["ObjectType"];
            /** @description The name of a client, which may no longer be in the file. */
            owner: string;
            /** @description Of a secret datum: `Password`. */
            secret_data_type: string | null;
            state: components["schemas"]["State"];
            /** @description The tenant of its owner. `getObject` is asked with it. */
            tenant: string;
        };
        /** @enum {string} */
        ObjectType: "Certificate" | "SymmetricKey" | "PublicKey" | "PrivateKey" | "SecretData" | "OpaqueObject" | "PGPKey" | "CertificateRequest" | "SplitKey";
        OneOfSetting: components["schemas"]["AnySetting"] & {
            /**
             * @description One of several settings and no more than one, each with its own key in the same block. It is not written itself.
             * @constant
             */
            kind: "one_of";
            options: components["schemas"]["Setting"][];
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "one_of";
        };
        /** @description An operation of KMIP by its name in JSON: `DiscoverVersions`. */
        Operation: string;
        PlainMetric: {
            help: components["schemas"]["Sentence"];
            name: string;
            samples: {
                labels: components["schemas"]["Labels"];
                value: number;
            }[];
            /** @enum {string} */
            type: "counter" | "gauge";
        };
        Plugin: {
            backend: components["schemas"]["BackendState"];
            calls: {
                /** @description The most there may be. */
                at_once: number;
                running: number;
                timeout_seconds: number;
                waiting: number;
            };
            /** @description What it says of itself, with the limits of the server applied. */
            capabilities: {
                /**
                 * @description Whether a key is gone at once, or some time later.
                 * @enum {string}
                 */
                destroy: "Immediate" | "Scheduled";
                /** @description The attributes it keeps and applies by itself: `State`. */
                keeps: string[];
                /** @description Whether it writes the identifier of a key as its label. */
                labels: boolean;
                /**
                 * @description Whether it can list its keys. Without it there is nothing to adopt, and no unknown key is found.
                 * @enum {string}
                 */
                listing: "No" | "Full" | "Since";
                /** @description The libraries of others it says it has loaded. */
                loaded: {
                    path: string;
                    sha256: components["schemas"]["Sha256"];
                }[];
                max_message_bytes: number;
                /** @description The names of the KMIP *Protection Storage Mask*. */
                protection: string[];
                /**
                 * @description `Resident`: the keys are in the backend. `InReference`: they are sealed inside the catalogue, and the backend keeps nothing.
                 * @enum {string}
                 */
                storage: "Resident" | "InReference";
                /** @description The optional calls it answers, and for which keys. */
                supports: {
                    /** @description `null`: any. */
                    algorithm: string | null;
                    /** @description As the contract names it: `CreateKey`. */
                    call: string;
                    /** @description `null`: any, or it is not about a key. */
                    class: null | components["schemas"]["KeyClass"];
                    /** @description In bits. Empty is any. */
                    lengths: number[];
                }[];
                understands: string[];
            };
            /** @description The versions of the contract it speaks. */
            contract: string[];
            name: string;
            /** @description Where it is, if it runs in a process of its own. `null` if it is inside the server. */
            process: null | {
                socket: string;
                user_id: number;
            };
            vendor: string;
            version: string;
        };
        Problem: {
            /**
             * @description The table at the top says when each is given.
             * @enum {string}
             */
            code: "bad_request" | "bad_cursor" | "not_signed_in" | "wrong_user_or_password" | "not_from_the_console" | "not_allowed" | "changes_off" | "kmip_off" | "kmip_refused" | "not_found" | "no_such_operation" | "no_such_call" | "method_not_allowed" | "busy" | "configuration_changed" | "file_not_writable" | "file_not_editable" | "not_restored" | "not_compared" | "too_large" | "not_json" | "configuration_invalid" | "adoption_refused" | "too_many_attempts" | "internal" | "catalogue_unavailable";
            /** @description What happened. It quotes no value that was sent. */
            detail: components["schemas"]["Sentence"];
            /** @description Only with `bad_request` and `configuration_invalid`. */
            errors?: components["schemas"]["Finding"][];
            /** @description Only with `kmip_refused`: the *Result Reason*, as the JSON of KMIP writes it, `PermissionDenied`. */
            reason?: string;
            status: number;
            /** @description What the status means, in English. The page has its own by the `code`. */
            title: string;
            /** @constant */
            type: "about:blank";
        };
        ProposedConfiguration: {
            configuration: components["schemas"]["ConfigurationTree"];
            /** @description That of the `Configuration` it was made from. If it is not the last one the answer is `configuration_changed`. */
            version: string;
        };
        Reason: {
            /**
             * @description - `catalogue`: PostgreSQL does not answer.
             *     - `restored`: the catalogue was restored from a copy, and nobody has accepted it.
             *     - `audit`: the audit trail cannot be chained or sent out.
             *     - `backend`: the backend is degraded, down, or not used yet.
             *     - `configuration`: the file could not be read again.
             *     - `keys`: the backend lacks keys of the catalogue, or has them different.
             *     - `comparison`: the last comparison did not get to its end.
             * @enum {string}
             */
            code: "catalogue" | "restored" | "audit" | "backend" | "configuration" | "keys" | "comparison";
            /** @description As `kmipkit-server status` says it. */
            text: components["schemas"]["Sentence"];
        };
        /** @description 16 bytes, in hexadecimal. */
        RequestNumber: string;
        RestoredAccepted: {
            /** @description What was open in the copy. It is not finished, so look at the key of each in the backend. */
            half_done: {
                kind: components["schemas"]["JournalKind"];
                label: string;
                object: string;
                tenant: string;
            }[];
        };
        /**
         * @description `never`: nobody has asked for it here since the server started, and everything else is empty. `failed`: it did not get to its end, and `why` says it. `stopped`: somebody stopped it.
         * @enum {string}
         */
        RunState: "never" | "running" | "done" | "failed" | "stopped";
        SecretSetting: components["schemas"]["AnySetting"] & {
            /**
             * @description `password_hash`: `$pbkdf2-sha256$i=600000$<salt>$<hash>`, which is PBKDF2 with HMAC-SHA-256 of a
             *     password of 8 characters or more in UTF-8, with 16 random bytes of salt, 600000 iterations and
             *     32 bytes of result, the last two parts in Base64 with no padding. **The page makes it
             *     in the browser** (`crypto.subtle`), so that the password never leaves it.
             * @enum {string}
             */
            format: "password_hash";
            /**
             * @description It is given as a `SecretValue`.
             * @constant
             */
            kind: "secret";
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "secret";
        };
        /**
         * @description What there is in the place of a secret. Sent back as it is, it means the one that was there:
         *     the server takes it from `from`, in the reading of the file that `version` names, so an item of
         *     a list may move. **It is taken only in the same setting it came from**, and otherwise it is an
         *     error: a secret cannot be moved to where it would be seen. The settings of a plugin are kept only
         *     if its `name` and its `process` are the same. To write another, send its text or its value.
         *
         *     **What the description does not describe is given as a secret**, and so are the settings of a
         *     plugin that the server knows nothing about.
         */
        SecretValue: {
            /** @description Its place: `clients[2].users[0].password_hash`. */
            from: string;
            /** @constant */
            secret: "set";
        };
        /** @description A text of the server for a person, in English. It is shown as it is, and never translated. */
        Sentence: Sentence;
        Server: {
            /** @description Where it listens. `null` where it does not. */
            addresses: {
                console: string;
                https: string | null;
                kmip: string;
                metrics: string | null;
            };
            /** @description Whether it is a laboratory, whose certificates and master key are test ones. */
            in_lab: boolean;
            kmip: {
                object_types: components["schemas"]["ObjectType"][];
                /** @description What it performs with this plugin and this configuration. The three that make users are only for a client with `kmip_users`. */
                operations: {
                    name: components["schemas"]["Operation"];
                    versions: string[];
                }[];
                /** @description The profiles of OASIS that *Query* announces. It is what the server finds of itself, and not a certification of anybody. Empty with the settings of TLS by default. */
                profiles: {
                    name: string;
                    version: string;
                }[];
                versions: string[];
            };
            node: components["schemas"]["Node"];
            notices: components["schemas"]["Sentence"][];
            product: {
                built_on: components["schemas"]["Sentence"];
                name: string;
                /** @description Where the source of this program is. It is shown as text. */
                source: string | null;
                vendor: string;
                version: string;
            };
        };
        Session: {
            client: {
                name: string;
            };
            /** @description How long the session has, as seconds left, because the clock of the browser may be wrong. */
            ends_in: {
                /** @description If nothing is asked that prolongs it. */
                idle_seconds: number;
                /** @description Whatever is asked. */
                longest_seconds: number;
            };
            /** @description `look`, always; `change` if the client has it and the configuration has `console.allow_changes: true`; and `kmip` if the configuration has `console.kmip: true`: then `getKmip` says what. */
            may: ("look" | "change" | "kmip")[];
            /** @description What the server prints at each start. There may be none. */
            notices: components["schemas"]["Sentence"][];
            product: {
                /** @description The core under it, with its licence and where its source is, as the server prints it. It is always shown: the licence asks for it. */
                built_on: components["schemas"]["Sentence"];
                name: string;
                /** @description Where the source of this program is. It is shown as text. */
                source: string | null;
                version: string;
            };
            /** @description The [tenants](../../docs/tenants.md) of the clients of the file, `default` first, which is always there. An answer may name another: one that was removed, or that the file no longer has. */
            tenants: string[];
            user: {
                name: string;
            };
        };
        /**
         * @description One setting. `kind` says what it is and which other fields it has. A page that does not know a
         *     kind shows its `path` and its texts, and does not let it be changed.
         */
        Setting: components["schemas"]["BooleanSetting"] | components["schemas"]["NumberSetting"] | components["schemas"]["TextSetting"] | components["schemas"]["ChoiceSetting"] | components["schemas"]["FileSetting"] | components["schemas"]["AddressSetting"] | components["schemas"]["FingerprintSetting"] | components["schemas"]["SecretSetting"] | components["schemas"]["FreeSetting"] | components["schemas"]["ListSetting"] | components["schemas"]["BlockSetting"] | components["schemas"]["OneOfSetting"] | components["schemas"]["CasesSetting"];
        Sha256: string;
        /** @description A `Problem` with the code `not_signed_in`, and the name of the product. */
        SignedOut: {
            /** @constant */
            code: "not_signed_in";
            detail: components["schemas"]["Sentence"];
            product: {
                name: string;
            };
            /** @constant */
            status: 401;
            title: string;
            /** @constant */
            type: "about:blank";
        };
        /**
         * @description The state of an object. The dates that have come count, as KMIP 3.0 says: one that is past its *Protect Stop Date* is `Deactivated` here, and still `Active` for a client of KMIP 2.x.
         * @enum {string}
         */
        State: "PreActive" | "Active" | "Deactivated" | "Compromised" | "Destroyed" | "DestroyedCompromised";
        Status: {
            at: components["schemas"]["Time"];
            backend: components["schemas"]["BackendState"];
            can_serve: boolean;
            /** @description Why it cannot. Empty if it can. */
            cannot_serve: components["schemas"]["Reason"][];
            comparison: components["schemas"]["Comparison"];
            /** @description What is wrong though it serves. Empty if nothing is. */
            degraded: components["schemas"]["Reason"][];
            node: components["schemas"]["Node"];
            /** @description `null` unless the catalogue was restored from a copy and waits to be accepted. */
            restored: null | {
                /** @description Whether a comparison got to its end since, without which it cannot be accepted. */
                compared: boolean;
                why: components["schemas"]["Sentence"];
            };
            /** @description What somebody asked for in this node and has not ended. The comparison the server does by itself is not here. */
            under_way: ("audit_verification" | "comparison" | "adoption")[];
        };
        Summary: {
            at: components["schemas"]["Time"];
            /** @description Those of KMIP, by its two doors together. */
            connections: components["schemas"]["Connections"];
            node: components["schemas"]["Node"];
            /** @description Those that `listObjects` lists, of every tenant and destroyed or not. They are counted every 30 seconds at most, for everybody. `null` if they were never counted: PostgreSQL did not answer, or they are being counted for the first time. */
            objects: null | {
                counted_at: components["schemas"]["Time"];
                /** @description A type and a state that no object has are not here. */
                items: {
                    count: number;
                    object_type: components["schemas"]["ObjectType"];
                    state: components["schemas"]["State"];
                }[];
                total: number;
            };
            /** @description The items of requests of KMIP that this node answered, as the metrics count them, in the last hour, or since it started if that is less. */
            requests: {
                all: components["schemas"]["Work"];
                /** @description Why, the most frequent first. */
                failures: {
                    count: number;
                    /** @description The *Result Reason*, or `other`. */
                    reason: string;
                }[];
                /** @description From the oldest to the one that goes on, which is shorter. */
                minutes: {
                    /** @description When it ended, or now. */
                    at: components["schemas"]["Time"];
                    count: number;
                    failed: number;
                    /** @description How many of each. */
                    operations: {
                        [key: string]: number;
                    };
                    seconds: number;
                }[];
                /** @description The most asked for first. */
                operations: {
                    /** @description Or `other`. */
                    operation: components["schemas"]["Operation"];
                    work: components["schemas"]["Work"];
                }[];
                per_second: {
                    /** @description In the busiest second of all these. */
                    most: number;
                    /** @description In the last 10 seconds, on average. */
                    now: number;
                };
                /** @description How long all this is of: an hour, and a minute more, at most. */
                seconds: number;
            };
        };
        /**
         * @description `read_again`: when the file is read again. `restart`: when the server starts again.
         * @enum {string}
         */
        TakesEffect: "read_again" | "restart";
        TextSetting: components["schemas"]["AnySetting"] & {
            default?: string;
            /** @constant */
            kind: "text";
            /** @description Values to offer. Any other is taken too. */
            known?: components["schemas"]["KnownValue"][];
            /** @description In UTF-8. */
            max_bytes?: number;
            /** @description A regular expression of ECMA-262 that the whole text fits. */
            pattern?: string;
        } & {
            /**
             * @description discriminator enum property added by openapi-typescript
             * @enum {string}
             */
            kind: "text";
        };
        Tickets: {
            items: {
                certificate_sha256: components["schemas"]["Sha256"];
                ends_at: components["schemas"]["Time"];
                /** @description `null` if there is no limit. */
                requests_left: number | null;
                /** @description `null` if the client has no users. */
                user: string | null;
            }[];
            next: components["schemas"]["Next"];
        };
        /**
         * Format: date-time
         * @description RFC 3339, in UTC.
         */
        Time: string;
        Validation: {
            /** @description At least one if it is not valid. The server may stop at the first, so there may be more. */
            errors: components["schemas"]["Finding"][];
            /** @description The settings with a file or a name that was not looked at, because the client may only look. */
            not_checked: string[];
            /** @description That there are no errors, of what was checked. */
            valid: boolean;
            /** @description What the server would say in its log and go on. */
            warnings: components["schemas"]["Finding"][];
        };
        /** @description Who asked for it, in the console. */
        Who: {
            client: string;
            user: string;
        };
        /**
         * @description Of what the numbers are: `limit`, of the limit that the system puts to this process, as in a container; or `machine`, of the whole of it.
         * @enum {string}
         */
        Within: "machine" | "limit";
        /** @description Some things that were done in the last hour, or since the node started if that is less. */
        Work: {
            count: number;
            /** @description Those of `count` that were refused or failed. */
            failed: number;
            /** @description How long one took. `null` if there was none. */
            mean_seconds: number | null;
            /** @description 95 of each 100 took no longer than this. It is a bound of the histogram of the metrics, and not a number between two of them. `null` if there was none, or if it is more than the last bound, 30 seconds. */
            p95_seconds: number | null;
        };
    };
    responses: {
        /** @description It was not done. `code` says why. */
        Problem: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/problem+json": components["schemas"]["Problem"];
            };
        };
    };
    parameters: {
        /** @description The name of the client. */
        ClientName: string;
        /** @description The `next` of the page before. The other parameters are the same as in it, but `limit` and `refresh`. */
        Cursor: string;
        /** @description The most items of the page. */
        Limit: number;
        /** @description `true`: nobody asked for this now, and the page brings up to date by itself what it shows. It does not prolong the session, and the answer is the same. */
        Refresh: true;
        /** @description Those of this [tenant](../../docs/tenants.md) alone. Without it, those of all. */
        Tenant: string;
    };
    requestBodies: {
        /** @description There is nothing to say. */
        Nothing: {
            content: {
                "application/json": Record<string, never>;
            };
        };
    };
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export interface operations {
    getAdoption: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Under way or ended, with what it has done so far. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Adoption"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    adoptKeys: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["AdoptionRequest"];
            };
        };
        responses: {
            /** @description It began. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Adoption"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    stopAdoption: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description It stops after the key it is at. What was adopted stays adopted. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Adoption"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    listAuditLines: {
        parameters: {
            query?: {
                /** @description The name of the client, whole. */
                client?: string;
                /** @description The `next` of the page before. The other parameters are the same as in it, but `limit` and `refresh`. */
                cursor?: components["parameters"]["Cursor"];
                /** @description Not before this time. */
                from?: string;
                /** @description The most items of the page. */
                limit?: components["parameters"]["Limit"];
                /** @description The *Unique Identifier* of an object. Those of one that was removed are still there. */
                object?: string;
                /** @description The operation as the trail writes it: `Get Attributes`, `Configuration`, `journal: Create`. */
                operation?: string;
                /** @description The number of a request, for all of its lines. */
                request?: components["schemas"]["RequestNumber"];
                /** @description How it went: `intention` is the line that is written before the backend is called, and has no outcome. */
                result?: "success" | "failed" | "unknown" | "intention";
                /** @description Those of this [tenant](../../docs/tenants.md) alone. Without it, those of all. */
                tenant?: components["parameters"]["Tenant"];
                /** @description Before this time. */
                to?: string;
                /** @description The name of the user, whole. */
                user?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description A page. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AuditLines"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getAuditChain: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description The chain now. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AuditChain"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getAuditVerification: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description The last check that was asked for in this node since it started, under way or ended. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AuditVerification"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    verifyAudit: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: components["requestBodies"]["Nothing"];
        responses: {
            /** @description It began. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["AuditVerification"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    listClients: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description All of them. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Clients"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getClient: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description The name of the client. */
                name: components["parameters"]["ClientName"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description The client. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ClientDetail"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    listKmipUsers: {
        parameters: {
            query?: {
                /** @description The `next` of the page before. The other parameters are the same as in it, but `limit` and `refresh`. */
                cursor?: components["parameters"]["Cursor"];
                /** @description The most items of the page. */
                limit?: components["parameters"]["Limit"];
            };
            header?: never;
            path: {
                /** @description The name of the client. */
                name: components["parameters"]["ClientName"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description A page. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["KmipUsers"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    listTickets: {
        parameters: {
            query?: {
                /** @description The `next` of the page before. The other parameters are the same as in it, but `limit` and `refresh`. */
                cursor?: components["parameters"]["Cursor"];
                /** @description The most items of the page. */
                limit?: components["parameters"]["Limit"];
            };
            header?: never;
            path: {
                /** @description The name of the client. */
                name: components["parameters"]["ClientName"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description A page, those that end first before. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Tickets"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getComparison: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description How it went. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Comparison"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getComparisonRun: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Under way or ended, with what it has found so far. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ComparisonRun"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    runComparison: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: components["requestBodies"]["Nothing"];
        responses: {
            /** @description It began. */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ComparisonRun"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    stopComparison: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description It stops after the key it is at. One that had ended stays as it was. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ComparisonRun"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getConfiguration: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description What it runs with, and what of the file waits for a restart. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Configuration"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    changeConfiguration: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ConfigurationChange"];
            };
        };
        responses: {
            /** @description What it does, or what it did. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ConfigurationChanged"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    describeConfiguration: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description It does not change while the server runs. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Description"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    readConfigurationAgain: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: components["requestBodies"]["Nothing"];
        responses: {
            /** @description It was read, and taken. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Configuration"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    validateConfiguration: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ProposedConfiguration"];
            };
        };
        responses: {
            /** @description Looked at, valid or not. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Validation"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    listDeniedCertificates: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description All of them. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeniedCertificates"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getInfrastructure: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description How it is now. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Infrastructure"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    listJournal: {
        parameters: {
            query?: {
                /** @description The `next` of the page before. The other parameters are the same as in it, but `limit` and `refresh`. */
                cursor?: components["parameters"]["Cursor"];
                /** @description The most items of the page. */
                limit?: components["parameters"]["Limit"];
                /** @description Those of this [tenant](../../docs/tenants.md) alone. Without it, those of all. */
                tenant?: components["parameters"]["Tenant"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description A page. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Journal"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getKmip: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description It changes when the configuration is read again. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Kmip"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    describeKmip: {
        parameters: {
            query: {
                version: components["schemas"]["KmipVersion"];
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description It does not change while the server runs. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["KmipDescription"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    askKmip: {
        parameters: {
            query?: {
                /**
                 * @description **Built after: until then it is `bad_request`.** The client whose objects the request is about, and who
                 *     owns what it makes, for a client whose block has that name in `acts_for`. The operations are those of who asks.
                 *     Never the material of a secret, whatever the configuration says.
                 */
                owner?: string;
                /** @description The version of KMIP that it is asked in. */
                version?: components["schemas"]["KmipVersion"];
            };
            header?: never;
            path: {
                /** @description Its name in the JSON of KMIP: `CreateKeyPair`. One that is not done here is `no_such_operation`. */
                operation: string;
            };
            cookie?: never;
        };
        /** @description It may have a secret, in a *Register*, an *Import* or a *Create Credential*. The server erases it once it is answered, and the page keeps none of it. */
        requestBody: {
            content: {
                "application/json": components["schemas"]["KmipValues"];
            };
        };
        responses: {
            /** @description It is done. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["KmipValues"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getMetrics: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description What has been counted since the server started. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Metrics"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    listNodes: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description This node, and the others. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Nodes"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    listObjects: {
        parameters: {
            query?: {
                /** @description Its *Cryptographic Algorithm*: `AES`. */
                algorithm?: string;
                /** @description The `next` of the page before. The other parameters are the same as in it, but `limit` and `refresh`. */
                cursor?: components["parameters"]["Cursor"];
                /** @description A JSON array of `ObjectFilter`: 16 at most, with 32 values in all, of 256 characters each. An object is found if it is every one of them. What is wrong in one is at `filter[2].values[0]`. */
                filter?: string;
                /** @description `true`: those whose key the backend no longer has. */
                key_gone?: true;
                /** @description Its *Cryptographic Length*, in bits. */
                length?: number;
                /** @description The most items of the page. */
                limit?: components["parameters"]["Limit"];
                /** @description One of its *Names*, whole. */
                name?: string;
                object_type?: components["schemas"]["ObjectType"];
                /** @description The name of the client. */
                owner?: string;
                /** @description `true`: nobody asked for this now, and the page brings up to date by itself what it shows. It does not prolong the session, and the answer is the same. */
                refresh?: components["parameters"]["Refresh"];
                /** @description The state it is in now, with the dates that have come. */
                state?: components["schemas"]["State"];
                /** @description Those of this [tenant](../../docs/tenants.md) alone. Without it, those of all. */
                tenant?: components["parameters"]["Tenant"];
                /** @description What it may be used for, all of them: `Encrypt|Decrypt`. */
                usage?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description A page. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Objects"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getObject: {
        parameters: {
            query?: {
                /** @description The tenant of the object. */
                tenant?: string;
            };
            header?: never;
            path: {
                /** @description Its *Unique Identifier*. */
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description The object. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ObjectDetail"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getPlugin: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description The one plugin of the server. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Plugin"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    acceptRestored: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: components["requestBodies"]["Nothing"];
        responses: {
            /** @description The server performs what it is asked. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["RestoredAccepted"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getServer: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description It does not change while the server runs. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Server"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getSession: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description There is a session. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Session"];
                };
            };
            /** @description `not_signed_in`. It has the name of the product, for the page to title itself, and nothing else of the server. */
            401: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/problem+json": components["schemas"]["SignedOut"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    signIn: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["Credentials"];
            };
        };
        responses: {
            /** @description Signed in. */
            200: {
                headers: {
                    /** @description `__Host-console=…; Path=/; Secure; HttpOnly; SameSite=Strict`. It ends with the browser, and the page cannot read it. */
                    "Set-Cookie"?: string;
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Session"];
                };
            };
            /** @description `too_many_attempts`. */
            429: {
                headers: {
                    /** @description In how many seconds to try again. */
                    "Retry-After"?: number;
                    [name: string]: unknown;
                };
                content: {
                    "application/problem+json": components["schemas"]["Problem"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    signOut: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description There is no session. */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            default: components["responses"]["Problem"];
        };
    };
    getStatus: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description How it is now. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Status"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
    getSummary: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description How much it is used now. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Summary"];
                };
            };
            default: components["responses"]["Problem"];
        };
    };
}
/** The method and the path of each call, by its operationId. */
export const calls = {
    acceptRestored: ["POST", "/restored/accept"],
    adoptKeys: ["POST", "/adoption"],
    askKmip: ["POST", "/kmip/operations/{operation}"],
    changeConfiguration: ["POST", "/configuration/change"],
    describeConfiguration: ["GET", "/configuration/description"],
    describeKmip: ["GET", "/kmip/description"],
    getAdoption: ["GET", "/adoption"],
    getAuditChain: ["GET", "/audit/chain"],
    getAuditVerification: ["GET", "/audit/verification"],
    getClient: ["GET", "/clients/{name}"],
    getComparison: ["GET", "/comparison"],
    getComparisonRun: ["GET", "/comparison/run"],
    getConfiguration: ["GET", "/configuration"],
    getInfrastructure: ["GET", "/infrastructure"],
    getKmip: ["GET", "/kmip"],
    getMetrics: ["GET", "/metrics"],
    getObject: ["GET", "/objects/{id}"],
    getPlugin: ["GET", "/plugin"],
    getServer: ["GET", "/server"],
    getSession: ["GET", "/session"],
    getStatus: ["GET", "/status"],
    getSummary: ["GET", "/summary"],
    listAuditLines: ["GET", "/audit"],
    listClients: ["GET", "/clients"],
    listDeniedCertificates: ["GET", "/denied-certificates"],
    listJournal: ["GET", "/journal"],
    listKmipUsers: ["GET", "/clients/{name}/kmip-users"],
    listNodes: ["GET", "/nodes"],
    listObjects: ["GET", "/objects"],
    listTickets: ["GET", "/clients/{name}/tickets"],
    readConfigurationAgain: ["POST", "/configuration/read-again"],
    runComparison: ["POST", "/comparison/run"],
    signIn: ["POST", "/session"],
    signOut: ["DELETE", "/session"],
    stopAdoption: ["DELETE", "/adoption"],
    stopComparison: ["DELETE", "/comparison/run"],
    validateConfiguration: ["POST", "/configuration/validate"],
    verifyAudit: ["POST", "/audit/verification"],
} as const satisfies Record<keyof operations, readonly [string, string]>;
