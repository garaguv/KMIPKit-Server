//! What each setting is, one after another in the order of
//! `docs/configuration.md`, whose texts these are. rustfmt leaves this file as
//! it is: it would put each word of the table in a line.

use kmipkit::spec::{Enumeration, Operation};
use kmipkit_server_core::door::{MAKE_USERS, SUITES};
use serde_json::{Value, json};

use super::*;

const DAY: u64 = 24 * 60 * 60;
const U16: u64 = u16::MAX as u64;
const U32: u64 = u32::MAX as u64;

/// The whole file as a block, in the order of "A complete example" of the page.
pub(crate) fn file_of(plugins: &[BuiltIn]) -> Setting {
    let settings = vec![
        listen(),
        limits(),
        clients(),
        denied_certificates(),
        catalogue(),
        plugin(plugins),
        journal(),
        compare(),
        locate(),
        audit(),
        objects(),
        streams(),
        key_pairs(),
        signatures(),
        hash(),
        macs(),
        random(),
        authorities(),
        validate(),
        status_socket(),
        metrics(),
        console(),
        log_level(),
    ];
    let mut file = block(None, "The configuration file.", settings);
    file.place("", "", &"restart".into(), &PAGE.into());
    file
}

fn listen() -> Setting {
    block("listen", "Where the server listens, and as whom.", vec![
        address("address", "The address and the port of KMIP over TLS.", true)
            .required()
            .more("5696 is the port of KMIP. A name is looked up when the server starts."),
        file("certificate_file", "The certificate of the server, in PEM, followed by its chain.")
            .required(),
        file("key_file", "The private key of the server, in PEM, not encrypted.")
            .private()
            .required()
            .more("It is the key of `listen.certificate_file`."),
        file("client_ca_file",
            "The authorities that may have signed the certificate of a client, in PEM.")
            .required()
            .more("Every client must show a certificate. A new authority waits for a restart, so \
                   a client of one is enrolled and does not get in until then."),
        choice("minimum_tls_version", "The oldest TLS that is spoken.", &[
                ("1.2", "TLS 1.2 and TLS 1.3."),
                ("1.3", "TLS 1.3 alone. A client that speaks no other than 1.2 cannot come in."),
            ])
            .default("1.2")
            .more("The profiles of OASIS ask for 1.3 and for its first two cipher suites, and no \
                   other: with the defaults the server announces none."),
        list("tls13_cipher_suites", "The cipher suites of TLS 1.3, the preferred first.",
            choice(None, "A cipher suite of TLS 1.3.", &[
                ("TLS_AES_256_GCM_SHA384", "AES-256 in GCM."),
                ("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20 with Poly1305."),
                ("TLS_AES_128_GCM_SHA256", "AES-128 in GCM. The profiles of OASIS ask for a \
                                            server without it."),
            ]))
            .default(SUITES.to_vec())
            .more("Those of TLS 1.2 are not a setting."),
        list("proxy_protocol_from",
            "The balancers that say who connected to them, with the PROXY protocol, for both doors and the console.",
            text(None, "The address of a balancer, `10.0.0.5`, or the network where they are, \
                        `10.0.1.0/24`.")
                .pattern("^[0-9A-Fa-f:.]+(/[0-9]+)?$")
                .more("A network is written with its first address: `10.0.1.5/24` is refused. So \
                       is one that is of every address, `0.0.0.0/0`, and an IPv4 address that is \
                       written as one of IPv6."))
            .more("A connection from one of them must begin with the header of the PROXY \
                   protocol, version 2, and is closed if it does not. A connection from any \
                   other address is TLS from its first byte.")
            .without("The address of a client is the one that connects: behind a balancer, that \
                      of the balancer.")
            .page("#listenproxy_protocol_from-behind-a-balancer")
            .warning("Name only machines that are yours, and only the balancers. Nothing proves \
                      what the header says: whoever holds a machine that is named can say any \
                      address. That lets nobody in, but it gives as many guesses of a password \
                      as wanted."),
        block("https",
            "A second door: the messages of KMIP in HTTP requests, in TTLV, JSON or XML.", vec![
            address("address", "The address and the port, another than `listen.address`.", true)
                .required(),
            text("path", "The path of the requests.")
                .default("/kmip")
                .pattern("^/[!-~]*$")
                .more("The one the Profiles recommend is `/kmip`. It starts with `/`, and has no \
                       spaces and nothing beyond ASCII."),
            flag("accept_other_forms",
                "Whether two forms of JSON and XML that KMIP does not define are read too.", false)
                .more("A name that differs only in underscores or in upper and lower case (`SHA256` \
                       for `SHA_256`), and a hexadecimal number with fewer digits than its width \
                       (`0x8`), which other programs write. What the server writes does not change."),
        ])
            .turns_on()
            .more("It is another way in to the same server: the certificates, the TLS, the \
                   clients, their users, what each may do and the limits are the same.")
            .without("There is no door over HTTPS.")
            .page("#listenhttps-a-second-door-over-https")
            .warning("A text takes more memory than its size while it is read: up to 8 times in \
                      JSON and 35 in XML. If not all who hold a certificate are trusted, lower \
                      `limits.max_request_bytes` and `limits.max_connections_per_client`."),
    ])
        .required()
        .title("Where, and as whom")
        .page("#listen-where-and-as-whom")
}

fn limits() -> Setting {
    block("limits", "How much a client may take. With several nodes they are of each one.", vec![
        count("max_connections",
            "Connections open at once, those in their TLS handshake too.", 256, None)
            .more("Each is a thread. One more is closed before TLS. The handshakes under way of \
                   one address are half of them at most."),
        count("max_connections_per_client", "Connections open at once of one client.", 16, None)
            .more("One more is closed after the handshake."),
        size("max_request_bytes", "The largest request.", 1_048_576, U32)
            .more("A larger one is Server Limit Exceeded, and the connection is closed."),
        count("max_batch_items", "The most items in one request.", 64, None)
            .more("More is Server Limit Exceeded."),
        size("max_response_bytes", "The largest response.", 16_777_216, U32)
            .more("Also for a client that gives a larger Maximum Response Size, or none. What \
                   does not fit is Response Too Large, in its item."),
        count("max_depth", "The deepest nesting of structures in a request.", 32, 128)
            .more("Deeper is Server Limit Exceeded."),
        seconds("handshake_timeout_seconds", "How long the whole TLS handshake may take.", 10, DAY),
        seconds("idle_timeout_seconds", "How long a connection may say nothing.", 60, DAY)
            .more("Between two requests, and between two parts of one. Then it is closed, and the \
                   client connects again."),
        seconds("shutdown_timeout_seconds",
            "How long the requests being answered have to end when the server is told to stop.",
            10, DAY),
        count("password_failures",
            "Wrong passwords in a row, of one user from one address, that bring no wait.", 5, 100)
            .more("The next one brings a wait of a second, and each one after it doubles it. With \
                   several nodes each counts its own."),
        seconds("password_longest_wait_seconds", "The longest of those waits.", 900, DAY),
        seconds("ticket_longest_seconds",
            "The longest a ticket of Login lasts, and how long one lasts that asks for nothing.",
            3600, DAY)
            .more("A Login that asks for more is Invalid Field."),
        count("tickets_per_user",
            "Tickets of one user of one client that are good at once.", 16, 1000)
            .more("The next Login is Server Limit Exceeded."),
    ])
        .title("How much a client may take")
        .page("#limits-how-much-a-client-may-take")
}

/// The name of a client, of a user or of a group: what the audit trail keeps.
fn name(summary: &str) -> Setting {
    text("name", summary)
        .pattern("^[^\\u0000]+$")
        .max_bytes(1024)
        .required()
}

/// A list of operations of KMIP, all but those `left_out`.
fn operations(summary: &str, left_out: &[Operation]) -> Setting {
    let is_left_out = |name| left_out.iter().any(|one| one.wire_name() == name);
    let each = Operation::ENTRIES.iter().filter(|one| !is_left_out(one.wire_name));
    let all: Value = each.map(|one| json!({"value": one.wire_name})).collect();
    let operation = choice(None, "An operation, by its name in the JSON of KMIP.", &[])
        .with("choices", all)
        .with("names_of_kmip", "operation");
    list("operations", summary, operation).without("It may ask for nothing.")
}

fn issuer_and_serial_number() -> Setting {
    block("issuer_and_serial_number",
        "The certificate with that number that an authority signed.", vec![
        file("issuer_file",
            "The certificate of the authority that signed it, in PEM, and nothing else.")
            .required()
            .more("It must be one of `listen.client_ca_file`."),
        text("serial_number",
            "The serial number of the certificate, in hexadecimal, with or without `:`.")
            .pattern("^:*([0-9A-Fa-f]:*){1,64}$")
            .required()
            .more("64 digits at most: `openssl x509 -in client.pem -noout -serial` says it."),
    ])
    .turns_on()
}

fn clients() -> Setting {
    list("clients", "Who gets in, and what each may do.", client())
        .named_by("name")
        .title("Who gets in, and what each may do")
        .more(
            "A certificate that is of none of them gets nothing: the connection is closed with \
             nothing read.",
        )
        .without("Nobody gets in.")
        .read_again()
        .page("#clients-who-gets-in-and-what-each-may-do")
}

fn client() -> Setting {
    block(None, "A client: a certificate that was enrolled, and what it may do.", vec![
        name("Its name, of your choice.")
            .more("It is what the log and the audit trail say, and who owns what the client \
                   creates: another name is another client, which does not see the objects of \
                   this one. It is not `(server)`, and does not start with `(users) `, which the \
                   server keeps for itself. With `kmip_users` it has 1016 bytes at most."),
        text("tenant", "The tenant it is of: it sees nothing of another.")
            .default("default")
            .pattern("^[A-Za-z0-9._-]{1,64}$")
            .more("`kmipkit-server tenant add` makes one, and a file that names one that nobody \
                   made is refused. A client that is moved to another leaves its objects behind.")
            .page("docs/tenants.md"),
        one_of("certificate", "Which certificate it is.", vec![
            fingerprint("certificate_sha256", "That certificate and no other, by its SHA-256.")
                .more("One that renews it has another and has to be written: `openssl x509 -in \
                       client.pem -noout -fingerprint -sha256`."),
            issuer_and_serial_number()
                .more("The authority must not give a number twice. One that renews it has to be \
                       written."),
            file("issuer_and_subject_of", "Every certificate with the subject and the authority \
                                           of the one in this file, in PEM.")
                .more("Those that renew it need nothing. A stolen one is still good after it is \
                       renewed: deny it. Two clients cannot have the same subject from the same \
                       authority."),
        ])
        .required()
        .title("Certificate")
        .more("By its fingerprint unless you have a reason not to: it trusts nobody. The serial \
               number, when you have the list of the authority and not the certificates. The \
               subject, when certificates are renewed often by an authority that gives that \
               subject to that client alone."),
        operations("The operations it may ask for.", &[])
            .more("What is not written is denied, and each is given by its own name: `Encrypt` \
                   does not bring `Decrypt`."),
        choice("console", "What it may do in this console.", &[
            ("look", "To see everything the console shows. It changes nothing of the server."),
            ("change", "To change the server too, if `console.allow_changes` is `true`."),
        ])
        .more("Somebody gets in with the certificate of the client and the password of one of its \
               `users`. What it may do to its own objects from there is in its `operations`, if \
               `console.kmip` is `true`.")
        .without("It has not the console.")
        .needs(&["clients[].users", "console"])
        .warning("Whoever has the console sees the objects and the audit trail of every client, of \
                  every tenant, and the configuration. So only a client of the tenant `default` \
                  may have it."),
        list("process_with_keys",
            "The states other than Active in which it may still decrypt with its keys.",
            choice(None, "A state of a key.", &[
                ("Deactivated", "Its time of use is over."),
                ("Compromised", "Somebody else may have it."),
            ]))
        .more("Never to encrypt nor to sign. It is for the extraordinary case: leave it out.")
        .without("It uses only keys that are Active."),
        list("wrapped_keys",
            "What it may do with wrapped keys besides asking for them.",
            choice(None, "A permission over wrapped keys.", &[
                ("as_kept", "To get a key as the backend keeps it, and to bring one."),
                ("trust", "To say which keys are trusted to wrap others, of any client of its \
                           tenant."),
            ]))
        .more("To get a key wrapped with one that is trusted, `Get` or `Export` is enough. Give \
               `trust` to somebody who brings no keys: a key leaves only under one that is \
               trusted, and who could trust their own would take out every key they may ask for.")
        .without("It has none of the two.")
        .warning("Who has a key as the backend keeps it, and reaches the backend, uses the key \
                  without this server: with no permissions, no audit trail and after it was \
                  destroyed here."),
        list("users", "The users of the client.", user())
            .named_by("name")
            .more("With one or more, each request has to give the name and the password of one of \
                   them, besides the certificate. A user has no permissions of its own: they are \
                   those of the client.")
            .without("The client is asked for no password.")
            .page("#users-and-passwords"),
        kmip_users(),
    ])
}

fn user() -> Setting {
    block(None, "A user of the client.", vec![
        name("What the client sends as Username.").more("It is not `(unknown)`."),
        password_hash("password_hash", "The hash of its password. Never the password.")
            .required()
            .more("It is PBKDF2 with HMAC-SHA-256, a random salt and 600000 iterations. \
                   `kmipkit-server hash-password` makes one too."),
    ])
}

fn kmip_users() -> Setting {
    let group = block(None, "What the users in one group may ask for.", vec![
        name("The Name of a group of KMIP."),
        operations("What a user in that group may ask for.", &MAKE_USERS)
            .more("Of what the client may, and none of `CreateUser`, `CreateGroup` and \
                   `CreateCredential`."),
    ]);
    block("kmip_users", "Users of the client can be made with KMIP 3.0.", vec![
        list("groups", "What the users that are made may do, by their group.", group)
            .named_by("name")
            .more("One in no group, or in groups that are not written here, may do nothing.")
            .without("They may do nothing."),
    ])
    .turns_on()
    .more("Only a user of the file makes them, so the client must have one. They are in the \
           catalogue, and what their groups may do is here.")
    .without("No user can be made.")
    .needs(&["clients[].users"])
    .page("#users-made-by-kmip")
    .warning("Whoever has the password of a user of the file can make others, which stay after it \
              is changed.")
}

fn denied_certificates() -> Setting {
    let which = one_of("certificate", "Which certificate it is.", vec![
        issuer_and_serial_number()
            .more("It is in what the authority signed, and cannot be changed: deny by it."),
        fingerprint("certificate_sha256", "The certificate with that SHA-256.")
            .more("Somebody who has a certificate signed with ECDSA can give it another \
                   fingerprint, and it gets in if its client is enrolled by \
                   `issuer_and_subject_of`."),
    ]);
    let denied = vec![which.required().title("Certificate")];
    list("denied_certificates", "Certificates that get nothing, whatever client they are of.",
        block(None, "A certificate that is denied.", denied))
    .title("A stolen certificate")
    .more("It wins over everything in `clients`. When the file is read again, the connections \
           that such a certificate has open are closed.")
    .without("None is denied.")
    .read_again()
    .page("#denied_certificates-a-stolen-certificate")
    .warning("With several nodes each reads its own file: it still gets in through every node \
              that has not read it again.")
}

fn catalogue() -> Setting {
    block("catalogue", "The PostgreSQL where the server keeps everything but the keys.", vec![
        text("host", "The name or the address of PostgreSQL, or the folder of its Unix socket.")
            .required()
            .more("The connection is over TLS unless PostgreSQL is local, and no setting turns \
                   that off."),
        count("port", "Its port.", 5432, U16),
        text("database", "The database.")
            .required(),
        text("user", "The role the server connects as.")
            .required()
            .more("It must be able to create the schema, or own it."),
        file("password_file", "A file with the password of the role and nothing else, in one line.")
            .private()
            .required(),
        text("schema", "The schema of the catalogue, made if it is not there.")
            .default("kmipkit")
            .pattern("^[a-z_][a-z0-9_]{0,62}$")
            .more("One catalogue in each. Lower-case letters, digits and `_`, 63 at most, not \
                   starting with a digit."),
        file("ca_file",
            "The authorities that may have signed the certificate of PostgreSQL, in PEM.")
            .more("They are added to those of the system. Giving it asks for TLS with a local \
                   PostgreSQL too.")
            .without("Only those of the system."),
        seconds("connect_timeout_seconds", "How long connecting may take.", 10, DAY),
        seconds("statement_timeout_seconds",
            "How long PostgreSQL may take for one statement.", 30, DAY)
            .more("Then nothing of the change is saved, and the client is answered General \
                   Failure."),
        count("idle_connections", "How many connections stay open when nobody uses them.", 4, 1024)
            .more("Set it to how many requests you expect at once, and see that `max_connections` \
                   of PostgreSQL leaves room for them."),
        flag("new_timeline_is_a_restore",
            "Whether a PostgreSQL that began a new timeline is taken as one that went back to a \
             copy.", true)
            .more("Then the server performs nothing until somebody accepts it. A standby that \
                   takes over begins one too.")
            .page("docs/backup.md#a-standby-that-takes-over")
            .warning("With `false`, a PostgreSQL that goes back to a point in time is not seen, \
                      and keys that were destroyed or revoked since may be used. Only if the \
                      standby lacks nothing, because its replication is synchronous."),
    ])
        .required()
        .title("PostgreSQL")
        .page("#catalogue-postgresql")
}

/// What a program has compiled in describes its own settings. Those of a plugin
/// in a process of its own nobody knows here, and they are never shown.
fn plugin(plugins: &[BuiltIn]) -> Setting {
    let mut names = Vec::new();
    let free = |why: &str| {
        setting(
            "free",
            "settings",
            "The settings of the plugin, which are its own.",
            Within::Nothing,
        )
        .more(why)
        .without("The plugin is given none.")
    };
    let mut cases = vec![Case {
        name: "process".to_owned(),
        when: vec![json!({"path": "plugin.process", "written": true})],
        setting: free(
            "The server passes them on as they are written, and does not know what is right in \
             them. They may have a secret, so they are never shown. A path in them is for the \
             other process: write it whole.",
        ),
    }];
    for one in plugins {
        let name = (one.plugin)().info().name;
        names.push(json!({"value": name, "summary": one.about}));
        cases.extend(one.settings.map(|settings| Case {
            when: vec![json!({"path": "plugin.name", "is": name})],
            name,
            setting: settings(),
        }));
    }
    cases.push(Case {
        name: "other".to_owned(),
        when: Vec::new(),
        setting: free("The plugin does not describe them, so they are never shown."),
    });
    let settings = setting(
        "cases",
        "settings",
        "The settings of the plugin.",
        Within::Cases(cases),
    )
    .without("The plugin is given none.");
    block("plugin", "What keeps the keys. A server has exactly one.", vec![
        text("name", "The plugin, by the name it gives itself.")
            .with("known", names)
            .required()
            .more("With `process`, the name that plugin says; otherwise one of those this program \
                   has.")
            .warning("A catalogue belongs to one plugin, and does not open with another. To use \
                      another, start with an empty schema."),
        block("process", "Where the plugin is, if it runs in a process of its own.", vec![
            file("socket", "The path of the socket of the plugin, in a folder of its own.")
                .not_opened()
                .with("whole_path", true)
                .required()
                .more("With no `..` and no symbolic link in it."),
            count("user_id", "The number of the user the plugin runs as.", None, U32)
                .required()
                .more("Neither root nor 65534, which is what the kernel calls a user that it \
                       cannot name: `id -u` says it."),
        ])
            .turns_on()
            .more("The system starts it, and not the server. Without it the server does not start.")
            .without("The plugin is inside the server.")
            .page("#a-plugin-in-another-process"),
        list("libraries_sha256",
            "The libraries of others the plugin may load, by the SHA-256 of each.",
            fingerprint(None, "The SHA-256 of a library."))
            .at_least(1)
            .more("It stops an update that nobody approved, and not a plugin that lies. The log \
                   of the server has each file it loads with its SHA-256.")
            .without("Nobody checks them.")
            .needs(&["plugin.process"])
            .page("#how-far-the-server-goes-with-it"),
        size("max_message_bytes",
            "The most data of one call, though the plugin says it takes more.",
            16_777_216, 1_073_741_824)
            .needs(&["plugin.process"])
            .page("#how-far-the-server-goes-with-it"),
        count("max_concurrent",
            "The most calls at once, though the plugin says it takes more.", 64, 1024)
            .more("This times `max_message_bytes` bounds the memory that its answers take: 1.3 \
                   GiB with the defaults.")
            .needs(&["plugin.process"])
            .page("#how-far-the-server-goes-with-it"),
        seconds("timeout_seconds",
            "How long one call to the plugin may take, its wait for a place included.", 30, DAY),
        flag("may_destroy_later",
            "Whether Destroy is offered with a backend that erases a key some time after it is \
             asked.", false)
            .more("It changes nothing with a backend that erases at once. When a key will be \
                   erased is in the audit trail, in the line of its Destroy.")
            .page("#a-backend-that-erases-later")
            .warning("With `true`, a client is told that a key was destroyed while its material \
                      still exists. Until the backend erases it, somebody with access to the \
                      backend may bring it back, and use it there."),
        text("backend",
            "The backend the keys of the catalogue are in, as the backend calls itself.")
            .more("Only to accept another, when the keys were moved: the server says the name when \
                   it does not start. Take it out afterwards.")
            .without("The server does not start with another backend than the one it has had.")
            .page("#the-backend-of-a-catalogue")
            .warning("With a backend that does not have the keys, none can be used, and a Destroy \
                      answers success while the key stays in the first backend. Stop the other \
                      nodes first."),
        settings,
    ])
        .required()
        .title("Where the keys are")
        .page("#plugin-where-the-keys-are")
}

fn journal() -> Setting {
    block("journal", "What settles the operations that were left half done.", vec![
        seconds("interval_seconds", "How often its task runs.", 5, DAY)
            .more("It asks the backend how it is, and settles what no request answers for any \
                   more."),
        seconds("look_for_seconds",
            "How long it looks for a key after a creation whose outcome nobody knows.", 300, DAY)
            .more("Shorter, and a key that arrives late stays in the backend with nobody knowing."),
    ])
        .title("What was left half done")
        .page("#journal-what-was-left-half-done")
}

fn compare() -> Setting {
    block("compare", "The comparison of the catalogue with what the backend has.", vec![
        seconds("interval_seconds",
            "How often, from the end of one to the start of the next.", DAY, 31 * DAY)
            .more("It asks the backend about each key, one at a time. It cannot be turned off."),
        seconds("confirm_after_seconds",
            "How long after a backend said that it does not have a key it is asked again.", 60, DAY)
            .more("Shorter, and a fault of a moment is taken for a lost key until the next \
                   comparison."),
    ])
        .title("Looking for keys that are gone")
        .page("#compare-looking-for-keys-that-are-gone")
}

fn locate() -> Setting {
    block("locate", "How much a search answers.", vec![
        count("maximum_items", "The most identifiers one Locate answers.", 1000, 100_000)
            .more("A client reads the rest in pages."),
        count("count_up_to",
            "Up to how many objects a search counts to say how many there are.", 10_000, 10_000_000)
            .more("Higher, and a search that finds many costs more each time."),
        count("maximum_attributes", "The most attributes a Locate names.", 64, 200)
            .more("More is Server Limit Exceeded. The time PostgreSQL takes grows much faster \
                   than their number."),
    ])
        .title("How much a search answers")
        .page("#locate-how-much-a-search-answers")
}

fn audit() -> Setting {
    block("audit", "The key of the audit trail, and where it is sent.", vec![
        file("key_file", "A file with the key of the chain, 64 hexadecimal digits.")
            .private()
            .more("`openssl rand -hex 32` makes one. Without it, whoever can write in the \
                   database can make a chain that fits.")
            .without("The chain has no key.")
            .warning("A catalogue keeps for good the key it was first opened with, or none: with \
                      another it does not open. Keep a copy, and not beside those of the \
                      catalogue."),
        file("send_to", "Where each line is sent too: a file, or `stdout`.")
            .not_opened()
            .known(&[
                ("stdout", "The standard output, which has nothing else."),
            ])
            .more("Have it taken to where who administers this server cannot write.")
            .without("The lines are only in the catalogue."),
        seconds("refuse_after_seconds",
            "For how long the lines may fail to be sent before the server performs nothing more.",
            None, DAY)
            .without("The server goes on, and says so in its log and its status.")
            .needs(&["audit.send_to"])
            .warning("After that time every operation of a client is General Failure, until the \
                      lines are sent again."),
    ])
        .title("The key of the audit trail, and where it is sent")
        .page("#audit-the-key-of-the-audit-trail-and-where-it-is-sent")
}

fn objects() -> Setting {
    block("objects", "What every object is given, and how much it may have.", vec![
        seconds("lease_time_seconds",
            "The Lease Time of every object made from then on.", 3600, U32),
        count("max_attributes", "The most attributes an object may have.", 1000, 10_000)
            .more("More is Server Limit Exceeded. An object that has more already keeps them."),
        size("max_attribute_bytes",
            "The most bytes the attributes of an object may have together.", 1_048_576, U32),
        flag("set_defaults",
            "Whether the operation Set Defaults is performed, and what it left is used.", false)
            .more("For the clients that have `SetDefaults` in their `operations`.")
            .warning("With `true`, a client changes the keys of every other client: the \
                      algorithm, the length and the uses it leaves are those of each key that \
                      anybody asks for without saying them, also after a restart."),
    ])
        .title("What every object is given, and how much it may have")
        .page("#objects-what-every-object-is-given-and-how-much-it-may-have")
}

fn streams() -> Setting {
    block("streams", "Data that comes in several requests, kept in memory between them.", vec![
        size("max_bytes", "The most data of one of them, in all its requests.", 16_777_216, U32)
            .more("More is Server Limit Exceeded, and ends it."),
        seconds("idle_timeout_seconds", "How long it waits for its next request.", 60, DAY)
            .more("The plugin forgets by itself too: with a longer time here, give it a longer \
                   one."),
        count("max_per_client", "How many of them one client may have half way.", 16, 65_536)
            .more("This times `max_bytes` is the most memory a client makes the server keep: 256 \
                   MiB with the defaults."),
    ])
        .title("Data in several requests")
        .page("#streams-data-in-several-requests")
}

fn key_pairs() -> Setting {
    block("key_pairs", "What Create Key Pair may ask.", vec![
        count("rsa_max_bits", "The largest RSA key a client may have made.", 4096, 8192)
            .with("unit", "bits")
            .more("Making one takes a processor for longer the larger it is. With less than 2048 \
                   no RSA key is made. One that is registered is not held to it."),
        list("other_curves", "The curves that NIST allows and does not recommend, for private keys.",
            choice(None, "A curve, by its name in KMIP.", &[
                ("BRAINPOOLP256R1", "Of Brainpool, of 256 bits."),
                ("BRAINPOOLP384R1", "Of Brainpool, of 384 bits."),
                ("BRAINPOOLP512R1", "Of Brainpool, of 512 bits."),
                ("SECP256K1", "That of Bitcoin and of others like it."),
            ]))
            .more("They are made, registered and sign only if they are written here. With a public key on one \
                   of them the server verifies always. If the backend has not one of them, it is refused all \
                   the same.")
            .without("There are P-224, P-256, P-384 and P-521 alone, and Ed25519."),
    ])
        .title("What Create Key Pair may ask")
        .page("#key_pairs-what-create-key-pair-may-ask")
}

fn signatures() -> Setting {
    block("signatures", "What is verified.", vec![
        flag("verify_sha1",
            "Whether a signature made with SHA-1 is verified. None is made, whatever this says.",
            true)
            .more("NIST SP 800-131A Rev. 2 allows it for signatures that are old and known to be. \
                   Who can make two texts with one SHA-1 can have one signed and show the other."),
    ])
        .title("What is verified")
        .page("#signatures-what-is-verified")
}

fn hash() -> Setting {
    block("hash", "What the operation Hash hashes with, besides SHA-2 and SHA-3.", vec![
        flag("sha1", "Whether it hashes with SHA-1.", true)
            .more("It does not say that two texts are the same if somebody could choose them."),
        flag("md5", "Whether it hashes with MD5.", false)
            .more("No standard of NIST has it. For a client that has sums of old files to \
                   compare, and nothing else."),
    ])
        .title("What Hash hashes with")
        .more("Neither changes what signs, verifies or makes a MAC.")
        .page("#hash-what-hash-hashes-with")
}

fn macs() -> Setting {
    block("macs", "What MAC and MAC Verify make, besides HMAC and CMAC.", vec![
        flag("cbc_mac", "Whether they make a CBC-MAC.", false)
            .more("ISO 9797-1, algorithms 1 to 5, and ISO 16609, with a key of AES or of 3DES: \
                   those that the backend has. For a client that speaks with one that knows no \
                   other.")
            .warning("With `true`, whoever may ask for the CBC-MAC of texts of several lengths can \
                      make that of another text. Only where every text has the same length, or \
                      begins with it."),
        count("shortest_tag", "The fewest bytes of a CMAC or of a CBC-MAC that is cut short.", 8, 8)
            .with("minimum", 4)
            .more("Programs of payments use 4.")
            .warning("One of 4 bytes is guessed once in some four thousand million tries, and \
                      nothing here counts the tries of MAC Verify."),
    ])
        .title("What makes a MAC")
        .page("#macs-what-makes-a-mac")
}

fn random() -> Setting {
    block("random", "What RNG Retrieve gives.", vec![
        size("max_bytes", "The most bytes one RNG Retrieve is given.", 65_536, 1_048_576)
            .more("More is Server Limit Exceeded."),
    ])
        .title("What RNG Retrieve gives")
        .page("#random-what-rng-retrieve-gives")
}

/// Those a part of a subject may have.
fn part(key: &'static str, summary: &str) -> Setting {
    list(key, summary, text(None, "A text, or a dot and a name of DNS: any name under it."))
        .without("No certificate has it.")
}

fn authorities() -> Setting {
    let one = block(None, "An authority: a key that signs certificates, for whom and which.", vec![
        name("Its name, of your choice.")
            .more("It is what the log and the audit trail say."),
        file("certificate_file", "The certificate of the authority, in PEM, and nothing else.")
            .required()
            .more("It must be of an authority. No certificate lasts longer than it."),
        text("key", "The Unique Identifier of its private key, a key of this server.")
            .required()
            .more("Active, with Certificate Sign in its Cryptographic Usage Mask, not Extractable \
                   and with no Usage Limits. From then on it does nothing but certify."),
        list("clients", "The clients that may certify with it.",
            text(None, "The name of a client of this file."))
            .required()
            .at_least(1)
            .more("Each needs `Certify` or `ReCertify` in its `operations` too. The key is of the \
                   tenant of these clients, which is one."),
        count("max_days", "The most days a certificate lasts.", 90, 36_500)
            .more("One lasts that long when the client does not say. Nobody publishes which were \
                   revoked, so the shorter the better."),
        block("subject", "What the subject of a certificate may have.", vec![
            part("C", "The countries, in two capital letters."),
            part("ST", "The states or provinces."),
            part("L", "The places."),
            part("O", "The organizations."),
            part("OU", "The units of an organization."),
            part("CN", "The common names."),
        ])
            .more("A request with another part, or another value, is refused."),
        list("dns_names", "The names of DNS a certificate may have.",
            text(None, "A name, `a.example.com`, or all under one, `.example.com`."))
            .more("One with an asterisk is allowed only if it is written with it.")
            .without("No certificate has one."),
        list("ip_addresses", "The addresses a certificate may have.",
            text(None, "An address, `192.0.2.1`, or a network, `192.0.2.0/24`.")
                .pattern("^[0-9A-Fa-f:.]+(/[0-9]+)?$"))
            .without("No certificate has one."),
        list("key_usage", "What the key of a certificate may do (Key Usage).",
            choice(None, "A use of a key.", &[
                ("digital_signature", "To sign, as a server and a client do in TLS."),
                ("content_commitment", "To sign what cannot be denied later."),
                ("key_encipherment", "To encrypt keys. Not of a key on a curve."),
                ("data_encipherment", "To encrypt data. Not of a key on a curve."),
                ("key_agreement", "To agree on keys. Not of a key of RSA."),
            ]))
            .more("A certificate has those its request asks for, or all of these if it asks for \
                   none. To sign certificates is not one: no authority is certified.")
            .without("`digital_signature` alone."),
        list("extended_key_usage", "What a certificate may be shown for (Extended Key Usage).",
            choice(None, "A purpose.", &[
                ("server_auth", "A server of TLS."),
                ("client_auth", "A client of TLS."),
                ("code_signing", "Who signs a program."),
            ]))
            .required()
            .at_least(1)
            .more("A certificate has those its request asks for, or all of these if it asks for \
                   none."),
    ]);
    list("authorities", "Who signs certificates, for whom and which.", one)
        .named_by("name")
        .needs(&["clients"])
        .title("Who signs certificates")
        .more("What is not written of one is not allowed.")
        .without("Certify and Re-certify are not offered.")
        .page("#authorities-who-signs-certificates")
        .warning("A client that may certify gets a certificate with any name that is written \
                  here, and everybody who trusts the authority believes it.")
}

fn validate() -> Setting {
    block("validate", "What Validate trusts.", vec![
        file("trusted_file", "The certificates at which a chain may end, in PEM.")
            .required()
            .more("Those of the authorities you trust. They are not those of `listen`, nor of \
                   `authorities`, unless you write them."),
    ])
        .turns_on()
        .title("What Validate trusts")
        .without("Validate is not offered.")
        .page("#validate-what-validate-trusts")
        .warning("No revocation list is read: a certificate that its authority revoked is Valid, \
                  unless it is an object of this server that was revoked here.")
}

fn status_socket() -> Setting {
    file("status_socket",
        "The path of a Unix socket the server makes, which says whether it can serve.")
        .not_opened()
        .title("Whether it can serve")
        .more("`kmipkit-server status`, `metrics`, `compare`, `key adopt` and `restored accept` \
               ask there.")
        .without("There is no socket, and a catalogue that is restored from a copy cannot be \
                  accepted.")
        .page("#status_socket-whether-it-can-serve")
        .warning("Who can write in the socket can also give the keys of the backend to a client: \
                  do not open it to others.")
}

fn metrics() -> Setting {
    block("metrics", "Numbers for Prometheus, over plain HTTP.", vec![
        address("address",
            "The IP address and the port where they are given, at `/metrics`.", false)
            .required()
            .more("Another port than that of `listen`."),
        flag("beyond_this_machine",
            "Whether the address may be one that other machines reach.", false)
            .more("With `false`, an address that is not of the loopback is an error.")
            .warning("Who asks for the metrics proves nothing: say `true` only if the address is \
                      in a network of its own."),
    ])
        .turns_on()
        .title("Numbers for Prometheus")
        .without("They are given to nobody over HTTP.")
        .page("#metrics-numbers-for-prometheus")
}

fn console() -> Setting {
    block("console", "This console, on an address of its own.", vec![
        address("address", "The address and the port of the console, over TLS.", true)
            .required()
            .more("Another than those of `listen` and `metrics`. It has the certificate, the TLS \
                   and the authorities of `listen`."),
        seconds("session_idle_seconds", "How long a session lasts with nothing asked.", 900, DAY)
            .more("No more than `console.session_longest_seconds`. What the page asks by itself \
                   does not count."),
        seconds("session_longest_seconds", "How long a session lasts at most.", 28_800, DAY),
        count("sessions_per_user", "Sessions of one user that are open at once.", 4, 100)
            .more("Less than `console.max_sessions`. One more ends the one that has been idle for \
                   longest."),
        count("max_sessions", "Sessions that are open at once, of everybody.", 64, 10_000)
            .minimum(2)
            .more("One more ends the one that has been idle for longest."),
        flag("allow_changes", "Whether the console may change things, and not only look.", false)
            .more("Only for the clients whose `console` is `change`.")
            .read_again()
            .warning("Who can change the configuration can give itself any permission."),
        flag("kmip", "Whether the console may ask for operations of KMIP.", false)
            .more("As the client that is signed in: what it may ask is in its `operations`, and \
                   it reaches its own objects.")
            .read_again()
            .warning("Whoever is signed in can destroy from a browser the keys their client may \
                      destroy."),
        flag("kmip_secret_material",
            "Whether a key that is secret may reach the browser, not wrapped.", false)
            .more("With `false` a Get or an Export of one is Permission Denied in the console, \
                   and nothing changes at the door of KMIP.")
            .needs(&["console.kmip"])
            .read_again()
            .warning("With `true`, keys go to a browser in the clear: to its memory, to the file \
                      somebody downloads, and to whatever else runs there. Nothing calls them \
                      back."),
    ])
        .turns_on()
        .title("This console")
        .more("A client gets in if its block has `console`, with its certificate and the password \
               of one of its users.")
        .without("There is no console.")
        .page("#console-the-web-console")
}

fn log_level() -> Setting {
    choice("log_level", "How much the server logs.", &[
            ("off", "Nothing."),
            ("error", "What fails and somebody has to look at."),
            ("warn", "Also who was refused at the door, and what the catalogue and the backend do \
                      not say alike."),
            ("info", "Also what was refused and why, and each operation the journal settles."),
            ("debug", "Also each connection, each request and each call to the plugin."),
            ("trace", "Everything."),
        ])
        .default("info")
        .title("How much is logged")
        .more("The log goes to the standard error, one line each.")
        .page("#log_level")
}
