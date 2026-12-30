# The threat model

For whoever decides whether to run this server, and for whoever audits it: what
it protects, from whom, and **what it does not stop**.

**The server is not for production, and nobody from outside has audited it**
([`SECURITY.md`](../SECURITY.md)). This page is the work of who writes the code.
Each thing it says is stopped has the file that stops it and a test that fails if it
does not. A test here is the name of a function: `git grep` finds it.

## What is protected, and where data comes in

| What | Where it is | How |
|---|---|---|
| The keys, and the other secrets a client registers | In the backend. With the software plugin, sealed inside the catalogue | [The plugin](plugin-software.md) decides it |
| The catalogue: owner, state, dates, usage mask, names and attributes of each object | PostgreSQL, **in the clear** | Its permissions, and those of the machine |
| The audit trail | PostgreSQL, and where `audit.send_to` says | A chain of hashes ([`audit.md`](audit.md)) |
| Who each client is and what it may do | The configuration file | Its permissions |
| The [users made by KMIP](configuration.md#users-made-by-kmip), if they are turned on | PostgreSQL, and what their groups may do in the configuration file | As the catalogue. Of a password there is a salted hash |

| Boundary | Who is on the other side | What is asked of it |
|---|---|---|
| The TLS port | Anybody who reaches it | A certificate of an authority of the file, and enrolled |
| The port of HTTPS, if the file has one | Anybody who reaches it | The same certificate, before one byte of HTTP is read. It is the same server behind: the same clients, permissions, limits and audit trail ([decision 0077](decisions/0077-kmip-over-https.md)) |
| The port of the [web console](console.md), if the file has one | Anybody who reaches it, and any page that the browser of an operator has open | A certificate of a client with the console, before one byte of HTTP is read; then a user and its password. Each request is asked whether the page of the console made it ([decision 0100](decisions/0100-the-console-and-who-may-use-it.md)). From a machine named in `listen.proxy_protocol_from`, **the address that is believed is the one it says**: whoever can write to the door from there chooses it, and with it who waits after a wrong password |
| PostgreSQL | Its administrator, and the roles that can write | TLS and its certificate, or a connection inside the machine; and a password. **What its rows say is believed** |
| The socket of a plugin in another process | The user of the plugin | The kernel says which user it is. Its answers have a limit of size and a form |
| The backend behind a plugin | A token, or another KMIP server | What its plugin asks. [The KMIP bridge](plugin-kmip.md#who-is-trusted-with-what) checks its certificate |
| The status socket | The user of the server, and root | The permissions of the file. **It can give a key of the backend to a client** ([`adopt.md`](adopt.md)), accept a catalogue that was restored, and **remove a [tenant](tenants.md#removing-one) with all its keys** |
| The port of the metrics, if the file has one | Anybody who reaches it: on this machine alone, unless the file says otherwise | **Nothing** ([`metrics.md`](metrics.md)). They have no name, identifier or address |
| The configuration file and the files it names | Who can write in their folder | A file with a secret must be of its owner alone |
| The file the audit trail is sent to | Who can write there | Nothing. It is made for its owner alone |

## Who may attack

### Somebody in the network, with no certificate

They want to get in, to learn something, or to keep the clients out.

| What is stopped | Where | Test |
|---|---|---|
| Any request. TLS 1.2 or later asks for the certificate before one byte of KMIP is read; one that no authority signed, or expired, ends there. One that is not enrolled is closed with nothing said | [`door.rs`](../server/kmipkit-server-core/src/door.rs) | `a_client_is_its_enrolled_certificate_and_nothing_it_says_of_itself`, `an_expired_certificate_gets_nothing_though_it_is_enrolled` |
| Taking every connection from one machine: it has half of `max_connections` at most in handshakes, and each ends in 10 seconds | The same | `one_machine_that_says_nothing_does_not_take_every_place`, `a_handshake_that_takes_too_long_is_cut`, `no_more_connections_than_the_limit_in_all` |

**What is not stopped:**

- **Several machines at once, or one behind a proxy that hides addresses.** They
  can keep new clients out for as long as they go on. That is for a firewall. A
  balancer that says the address of each client does not hide it
  ([`nodes.md`](nodes.md#the-address-of-the-client)).
- **A balancer that lies.** Whoever holds a machine named in `listen.proxy_protocol_from`
  can say any address, and so guess passwords without a wait and make another address
  wait. It does not get in: that takes the certificate of a client.
- **Knowing that the server is there**, and reading its certificate.
- **Reading the metrics, if their port is open to the network**: how much the server is
  used, for what, and when it fails. Names are not in them
  (`the_metrics_say_what_was_done_and_name_nobody`), and who holds that port does not hold
  that of KMIP (`it_answers_one_path_to_one_method_and_nobody_holds_it`).

### A client with a certificate and few permissions

They want the objects of another client, an operation they were not given, or to
stop the server.

| What is stopped | Where | Test |
|---|---|---|
| An operation that is not written for it. It is refused before the server says whether it has it | [`clients.rs`](../server/kmipkit-server-core/src/door/clients.rs) | `what_is_not_written_is_denied_whatever_the_server_can_do` |
| Reading, using, changing or destroying the object of another, by any operation. The answer is that of an object that does not exist, word for word | The same, `seen` | `no_operation_says_or_does_anything_to_the_object_of_another` |
| Reaching it by a link in an object of its own, by a search, by the *ID Placeholder* or by the *Correlation Value* of somebody else | [`rekey.rs`](../server/kmipkit-server-core/src/core/rekey.rs), [`locate.rs`](../server/kmipkit-server-core/src/core/locate.rs), [`request.rs`](../server/kmipkit-server-core/src/door/request.rs), [`crypt.rs`](../server/kmipkit-server-core/src/core/crypt.rs) | `a_link_to_the_object_of_another_leads_nowhere`, `a_client_finds_what_it_may_see_and_is_not_told_how_many_more_there_are`, `the_placeholder_goes_from_one_item_to_the_next_and_not_to_the_next_request`, `a_correlation_value_is_of_the_client_that_began_and_not_of_the_key` |
| Learning anything of another [tenant](tenants.md), or changing it, by any operation, with the same identifiers and names. **But who holds a certificate, and may make users, learns whether it is a credential of some user of the server** | [`sql.rs`](../server/kmipkit-server-postgres/src/sql.rs), [`tenants.md`](tenants.md) | `an_object_of_another_tenant_is_as_one_that_does_not_exist`, `two_tenants_use_the_same_identifiers_and_names`, `nobody_waits_for_another_tenant`, `every_statement_names_its_tenant`, `users_are_of_a_tenant_and_a_certificate_is_of_one_in_the_server` |
| Having a certificate signed with a name that is not its own, or that makes it an authority. The names, the uses and the days are those the operator wrote; each part of a request is read, held to that and written again; and what is not known is refused | [`certify.rs`](../server/kmipkit-server-core/src/core/certify.rs), and `x509.rs` and `authority.rs` beside it | `what_the_authority_does_not_allow_is_refused_and_nothing_is_signed` |
| Having a certificate for the key of somebody else: its key signs the request, or the backend says that it has the private one | The same | `nobody_certifies_a_key_that_is_not_theirs` |
| Signing a certificate by hand with the key of the authority, by *Sign*, *Decrypt* or *Decapsulate*, also its owner; or having it in the clear | The same, and `crypt.rs` | `the_key_of_an_authority_does_nothing_but_certify` |
| Being another client, with a certificate that the server signed for it: a file where that can be is refused | [`config.rs`](../server/kmipkit-server/src/config.rs) | `an_authority_that_could_sign_a_client_is_refused` |
| Making *Validate* say that the certificate of another was revoked, by registering it and revoking it | [`validate.rs`](../server/kmipkit-server-core/src/core/validate.rs) | `a_chain_is_valid_only_to_who_the_operator_trusts` |
| Making a MAC of a text that nobody asked for out of those of others: a CBC-MAC is not made unless [`macs.cbc_mac`](configuration.md#macs-what-makes-a-mac) says so, and a MAC is cut to 8 bytes at least, or to those of `macs.shortest_tag` | [`signing.rs`](../server/kmipkit-server-core/src/core/signing.rs) | `a_mac_of_a_cipher_is_named_by_its_mode` |
| Replacing an object with *Import* without the permission to destroy it | [`import.rs`](../server/kmipkit-server-core/src/core/import.rs) | `who_may_not_destroy_replaces_nothing_but_what_is_destroyed` |
| Learning why some *Data* does not decapsulate, by sending many: the answer is the same word for word. What is not said is how long it took | [`kem.rs`](../server/kmipkit-server-core/src/core/kem.rs) | `data_that_is_wrong_has_one_answer` |
| Choosing the secret of an *Encapsulate*, or making it come out again | The same | `what_is_not_the_mechanism_of_the_key_is_refused_and_never_passed_over` |
| Taking out a key that it may not have in the clear, by wrapping it with a key of its own. A key leaves only under one that is trusted, and registering a key does not trust it | [`wrap.rs`](../server/kmipkit-server-core/src/core/wrap.rs) | `a_key_leaves_only_under_one_that_somebody_else_trusts` |
| Opening in this server what left it, with the private half of the key that wrapped it, whoever brings it, however and whenever, and whatever became of the public one | [`facts.rs`](../server/kmipkit-server-core/src/core/facts.rs), and the catalogue, that refuses it as it writes any object ([decision 0118](decisions/0118-what-is-held-of-keys-and-certificates-that-went-out.md)) | `the_private_half_of_a_key_that_was_trusted_comes_in_by_no_way`, `a_public_key_whose_private_half_was_here_is_not_trusted`, `of_the_two_halves_at_once_one_comes`, `a_private_key_whose_public_half_was_trusted_or_is_not_known_opens_nothing` |
| Saying that the private half of the key of another is one's own, to have its certificates or to end them | The backend, that keeps no private key that is not one whole key | `a_private_key_that_is_not_one_whole_key_is_not_kept`, `nobody_ends_or_gets_the_certificates_of_the_key_of_another`, and the check 21 of the [checker](contract-checks.md) |
| Making the server forget that a key was compromised or a certificate revoked, by taking its object away or putting another in its place | `facts.rs`: it is not of the object | `what_was_compromised_stays_so_when_its_object_is_gone` |
| Stopping the server with a private key that takes long to check: its numbers are measured before what costs is begun, in the clear and wrapped | `keys.rs`, and [`signature.rs`](../plugins/kmipkit-plugin-common/src/signature.rs) of the plugins | `a_wrapped_private_key_is_measured_before_it_is_checked`, `a_number_that_is_too_long_is_seen_before_what_costs`, `a_prime_is_half_as_long_as_its_modulus` |
| Keeping another client from deriving, with a key that has the check value of its base | `derive.rs`: a base is its fingerprint | `a_base_is_its_bytes_and_not_its_check_value` |
| Using a private key of a catalogue from before the marks while nobody knows what its public half was trusted for | [`restored.rs`](../server/kmipkit-server-core/src/core/restored.rs): nothing is attended before | `the_marks_are_there_before_anything_is_attended` |
| Using a part of a key for anything, or having it in the clear | [`crypt.rs`](../server/kmipkit-server-core/src/core/crypt.rs) and `wrap.rs`: a part is of a type that no use of a key takes ([decision 0121](decisions/0121-a-key-in-parts.md)) | `a_part_does_nothing_else`, `the_parts_leave_each_under_another_key_and_come_back` |
| Making another key out of the parts of one, with a part that the client chose, with one twice or by joining them for another use | [`split.rs`](../server/kmipkit-server-core/src/core/split.rs), and what the tenant remembers of each part | `a_part_that_somebody_chose_makes_no_other_key`, `two_parts_that_are_the_same_make_no_key`, `a_key_that_is_joined_twice_has_one_use` |
| Bringing a part as a key, or a key as a part | `wrap.rs`: its key block says it | `a_part_comes_as_what_its_key_block_says` |
| Having again a key that was compromised, by joining its parts | `facts.rs` | `what_was_compromised_is_not_joined_again`, `a_copy_of_the_key_that_was_compromised_counts` |
| Using a public key with which anybody signs | [`keys.rs`](../server/kmipkit-server-core/src/core/material/keys.rs) | `a_public_key_that_is_of_nobody_is_refused_wherever_it_comes` |
| Reading a derived key with another that has the same bytes, or some of them, and is for something else | [`derive.rs`](../server/kmipkit-server-core/src/core/derive.rs): a base derives for one thing | `the_same_bytes_are_never_for_two_things`, `a_base_is_for_one_thing_by_any_method_and_as_any_object`, `a_secret_that_is_agreed_again_is_the_same_base` |
| Using again a key that is over, or for more than its mask lets, by taking it out wrapped and bringing it back | The same, and [`key_block.rs`](../server/kmipkit-server-core/src/core/key_block.rs) | `a_key_that_is_over_leaves_wrapped_for_who_may_use_it_so`, `a_block_says_no_more_than_the_mask_of_its_key` |
| Having a certificate renewed by showing a copy of it, or a new one for a key that was compromised | [`certify.rs`](../server/kmipkit-server-core/src/core/certify.rs) | `a_copy_of_a_certificate_is_not_renewed_without_its_key`, `a_key_that_was_compromised_gets_no_certificate_again` |
| Getting a key in the clear by taking it out wrapped and bringing it back | The same: what comes wrapped is *Sensitive*, always | `a_key_leaves_in_a_key_block_and_comes_back_with_what_the_block_says`, `each_refusal_of_a_key_that_comes_has_its_reason_and_leaves_nothing` |
| Learning why a wrapped private key does not open, or using a key of key blocks to wrap one | The same | `what_comes_and_is_not_what_it_says_leaves_nothing`, `a_private_key_leaves_in_no_other_way_and_under_no_other_key` |
| Using a key for something else than its key block says, with a mask that has more | [`key_block.rs`](../server/kmipkit-server-core/src/core/key_block.rs) | `a_key_does_what_its_key_block_says_and_nothing_else` |
| Taking out a key that is not *Extractable*, as its backend keeps it, and bringing it back as one that is | The same: it is only if its key block says so. The backend holds it too | `a_key_that_was_not_to_leave_does_not_because_it_went_round`, and the check 21 of the [checker](contract-checks.md) |
| Reading what a key would encrypt, by deriving a key from data of one's choice: what is derived is no more *Extractable* than its base, and the base does nothing else | [`derive.rs`](../server/kmipkit-server-core/src/core/derive.rs) | `what_is_derived_has_no_more_than_its_base`, `a_key_that_others_are_derived_from_does_nothing_else` |
| Deriving a key that something else tells, its *Digest* or its check value, or that is weak | The same. That two halves of a key of 3DES are alike, only the backend sees | `data_that_would_tell_of_a_key_or_make_a_weak_one_is_refused`, and the check 22 of the [checker](contract-checks.md) |
| Deriving again the key of a PIN as one that decrypts data | The same: a method of payments has one usage, and the others make none of payments | `a_key_of_payments_is_derived_for_what_its_base_is_and_nothing_else` |
| Learning why a wrapped key does not open, by sending many | The backend has one answer, and the server too | `each_refusal_of_a_key_that_comes_has_its_reason_and_leaves_nothing`, and the check 21 of the [checker](contract-checks.md) |
| A key given after it was destroyed, by a *Get* that had begun before | [`operations.rs`](../server/kmipkit-server-core/src/core/operations.rs) | `a_get_that_waited_for_a_destroy_gives_nothing` |
| A statement of SQL in a name or in an attribute | [`sql.rs`](../server/kmipkit-server-postgres/src/sql.rs) | `what_a_client_sends_is_a_value_and_never_a_statement`, `requests_have_no_statement_outside_this_file` |
| A request that is too large, too deep, too slow or not KMIP, and too many connections | `door.rs`, `request.rs` | `the_limits_of_a_request_are_kept`, `a_request_larger_than_the_limit_is_refused_and_the_connection_closed`, `a_client_that_falls_silent_is_cut_between_requests_and_inside_one`, `requests_damaged_at_random_are_always_answered`, `no_more_connections_of_one_client_than_its_limit` |
| Doing by the door over HTTPS what the other refuses | `door.rs`: both give the request to the same code, in TTLV | `what_one_door_refuses_does_not_pass_by_the_other`, `every_operation_is_the_same_by_each_door_and_in_each_encoding`, `a_ticket_that_one_door_gives_is_taken_and_ended_by_the_other` |
| An HTTP request that two readers would understand in two ways, or one with no end | The listener of `kmipkit` | `what_is_not_kmip_over_http_is_refused_and_told_nothing`, `a_client_that_falls_silent_over_https_is_cut` |
| A JSON or an XML that is small and nests without end, or brings its own entities | The same: the depth is looked at before it is parsed, and an XML with a DTD is refused | `a_text_that_is_no_request_is_told_so_in_its_encoding` |
| A page in the browser of somebody who has a certificate, asking in their name | The types of the contents need a question first, which is answered 405 | `what_is_not_kmip_over_http_is_refused_and_told_nothing` |
| A connection that was open when its certificate was denied, or expired | `door.rs` | `a_certificate_that_is_denied_loses_its_connections`, `a_connection_ends_with_its_certificate`, `a_connection_that_listens_ends_with_its_certificate` |
| Making a user without being a user of the configuration file, or while it is turned off; and a user that was made doing what the file does not write for its groups | [`request.rs`](../server/kmipkit-server-core/src/door/request.rs), [`users.rs`](../server/kmipkit-server-core/src/core/users.rs) | `only_a_user_of_the_file_makes_users_and_only_where_it_is_on`, `a_user_may_what_its_group_may_and_with_no_group_nothing` |
| A user made by KMIP coming in after it was destroyed, denied or turned off | `door.rs`, `users.rs` | `a_user_made_by_kmip_comes_in_until_it_is_destroyed_denied_or_turned_off`, `a_user_made_by_kmip_that_listens_is_looked_at_before_each_message` |
| Guessing the password of a user of the same client: each failure makes the next wait longer. And which users there are: the check of a password is the same work for one that is not there, also while it waits | [`passwords.rs`](../server/kmipkit-server-core/src/door/passwords.rs) | `whoever_guesses_a_password_waits_at_its_address`, `guesses_at_once_are_counted_one_by_one`, `a_user_that_is_not_there_is_as_much_work_as_one_that_is` |
| Changing what the server does for the others: *Set Defaults* is off unless the file turns it on, and then for the clients the file says | [`defaults.rs`](../server/kmipkit-server-core/src/core/defaults.rs) | `what_is_set_is_for_every_client_and_every_version_until_it_is_taken_out`, `what_is_not_written_is_denied_whatever_the_server_can_do` |
| Using the [ticket](configuration.md#tickets) of another client or on another certificate, one that is over, or one whose user was destroyed or has another password; and guessing one | [`tickets.rs`](../server/kmipkit-server-core/src/door/tickets.rs), `request.rs` | `a_ticket_stands_for_its_user_and_its_password_and_for_nothing_else`, `a_ticket_of_a_user_that_was_made_ends_with_it`, `whoever_guesses_a_ticket_waits`, `what_is_kept_of_a_ticket_is_no_secret`, `a_ticket_that_was_ended_does_not_come_back_with_a_copy` |

**What is not stopped:**

- **Memory, with many large texts at once.** A JSON or an XML takes [several times its
  size](configuration.md#listenhttps-a-second-door-over-https) while it is read, up to
  `max_request_bytes`, in each connection of the client. It ends with the request.
- **A stolen certificate** is that client until you [deny
  it](configuration.md#denied_certificates-a-stolen-certificate). The server asks
  for no list of revoked certificates.
- **A client with [`trust`](configuration.md#wrapped-keys) that also brings keys** can take out every
  key that it may ask for. It is a permission for somebody else.
- **A client with [`as_kept`](configuration.md#wrapped-keys)** takes keys out of this server for good:
  who has one and reaches the backend uses it, and nothing here knows. It can also bring one that
  another tenant took out, because the backend does not know of tenants, and a key that has no key block
  with other uses than it had. One that is [trusted](objects.md#which-keys-wrap) and has none is not given so: it would then decrypt what it wrapped.
- **Whoever has all the parts of a key has the key**, and who makes them has them all. They are apart only if they are sent apart ([`objects.md`](objects.md#a-key-in-parts)).
- **With a backend that gives no fingerprint, a base that came or may leave is known by its check value**, of a few bytes. A client that makes another with the same one, or chance, has what the first derives for something else refused, and nothing undoes it. Give *Derive Key* and *Register* in a tenant to those
  that trust each other, or have a plugin that gives it: the software one does. A base that was made here and never leaves is out of reach ([0115](decisions/0115-derive-key.md), point 11), and so is the part of a key that is of another client ([0121](decisions/0121-a-key-in-parts.md), point 12).
- **Whoever brought in the clear a symmetric key that is trusted** opens what it wraps, and so does whoever had the key under which it came. Its attribute
  [`CameAs`](extensions.md) says it to whoever trusts it.
- **Whoever has the private key of a public one that is trusted** has every key that left under it. The
  server sees that it is not in the same tenant, and no more.
- **What a client may do, it may do to everything it owns.** There is no
  permission for one object. Two programs with the same client name share all.
- **A user of the configuration file is a name in the audit trail and not a
  permission**: it can do what the client can. One made by KMIP can do less, and sees
  every object of the client all the same.
- **Guessing through [several nodes](nodes.md)**: each counts the wrong passwords by
  itself, so with N of them there are N times the guesses. The certificate of the client
  is needed all the same.
- **The password of a user of the file, where users can be made**, makes others that
  stay after it is changed: look at the audit trail for each *Create User*.
- **Learning that a name or an identifier is taken** by an object it may not see:
  a *Name* is of one object, and an *Import* does not take the identifier of
  another. And no promise is made about time: a refusal for an object of another
  may take longer than one for an object that does not exist.
- **Filling the disk or taking the time of the others.** There is no limit to how
  many requests a client makes, nor to how many objects it creates. Each one also
  adds a line to the audit trail, which only grows.
- **A request that had begun when the file was read again** ends with the
  permissions it began with.

### Whoever wants the web console

Somebody with a certificate that has not the console, or that has it and no password; or a page of another site, in the
browser of somebody who signed in.

| What is stopped | Where | Test |
|---|---|---|
| Learning anything with a certificate that has not the console, is not enrolled, is denied or has expired: the connection ends with nothing read and nothing said | [`door.rs`](../server/kmipkit-server-core/src/door.rs) | `only_the_certificate_of_a_client_with_the_console_is_heard` |
| With the certificate and no password: any call. One place asks for the session, before it looks at what is asked | [`console.rs`](../server/kmipkit-server/src/console.rs) | `whoever_has_not_signed_in_is_told_the_name_of_the_product_and_nothing_else` |
| Opening an object, a client or the configuration with no line in the audit trail; and changing things with `console: look`. One place asks, for every call | [`console/frame.rs`](../server/kmipkit-server/src/console/frame.rs) | `a_call_has_its_line_before_anything_is_done`, `what_the_client_may_not_do_is_refused_and_has_its_line` |
| Reading a password, a hash or the token of a session in what the server says of itself | [`calls/server.rs`](../server/kmipkit-server/src/console/calls/server.rs) | `no_secret_is_in_what_the_server_says_of_itself` |
| Reading a secret of the configuration, or anything that is in a file it names, in what the console is told of it | [`configuration.rs`](../server/kmipkit-server/src/configuration.rs) | `no_secret_leaves` |
| With `console: look`, learning whether a file is there, what it has or whether a name is known, by asking if a configuration that names it would be valid | [`configuration.rs`](../server/kmipkit-server/src/configuration.rs) | `who_may_only_look_does_not_learn_what_the_machine_has` |
| Guessing the password, or which users there are: the check, the words and the waits of KMIP | [`door/console.rs`](../server/kmipkit-server-core/src/door/console.rs), `passwords.rs` | `a_wrong_user_and_a_wrong_password_are_one_answer_and_who_guesses_waits` |
| The cookie of somebody else: it is good on its certificate alone, and one that comes with another is said in the log and in the audit trail | `door/console.rs` | `a_session_is_of_the_certificate_that_made_it_until_it_is_signed_out`, `a_session_that_comes_with_another_certificate_is_said_and_not_each_time` |
| A page of another site that asks with the certificate and the cookie of the browser; and showing the console in a frame | `console.rs` | `what_the_page_did_not_ask_is_refused`, `who_opens_the_console_from_another_page_is_shown_the_way_in`, `every_answer_has_the_same_headers_and_none_of_cors` |
| Reading a file of the machine by a path | `console.rs`: the files are a table in the program | `a_file_is_one_of_the_table_and_any_other_path_is_the_page` |
| Staying in after the file took away the user, its password, the console or the certificate, also with PostgreSQL down | `door.rs`, `door/console.rs`, `reload.rs` | `a_connection_ends_when_the_console_is_taken_from_its_client`, `a_session_ends_with_its_user_and_with_its_password`, `a_change_that_waits_for_the_catalogue_ends_the_sessions_it_would_end` |
| Keeping a session open that its user wants to end, by having PostgreSQL down | `door/console.rs` | `with_the_catalogue_down_nobody_signs_in_and_who_was_in_stays` |
| Taking a key out by an operation of KMIP, unless `console.kmip_secret_material` says so: the core refuses it before the backend is asked, and the whole answer is looked at again before it is written | `core/material.rs`, [`door/withheld.rs`](../server/kmipkit-server-core/src/door/withheld.rs) | `what_is_secret_leaves_only_with_the_setting_and_what_is_public_always`, `no_operation_gives_a_secret_without_the_setting`, `the_whole_answer_is_looked_at_again_before_it_is_written` |
| Reaching by KMIP what is of another client, or asking as another user | `door/request.rs` | `it_is_asked_as_who_signed_in_and_an_object_of_another_client_is_not_there`, `a_message_that_says_who_asks_is_refused_whole_and_no_ticket_is_given` |
| Keeping the clients of KMIP out by filling this door, or the other way round | `door.rs` | `a_connection_has_the_limits_of_the_others_and_places_of_its_own` |

**What is not stopped:**

- **Who has the certificate, its key and the password is the operator.** So is a program on the machine where the
  browser runs, or an extension of the browser that may read the page.
- **Keeping the operators out of this door.** The clients of KMIP do not notice.
  - With no certificate: one machine may have 32 of the 64 connections in their handshake, so two machines take all of them.
    **One is enough for those who come from the same machine**: with the console at `127.0.0.1` and
    [a tunnel](console.md#through-a-tunnel), any program of the machine of the server keeps everybody out.
  - With a certificate that has the console: its client has 16 connections (`limits.max_connections_per_client`), for all its users.
- **Making a user wait** by guessing with its name, from the same address: through a tunnel, that of everybody who uses it. It takes
  a certificate with the console.
- **Reading the lists with no trace**, with that certificate and a password: which keys there are, whose and in which state. The audit trail
  has who signed in and what they opened, and not which lists they read
  ([decision 0106](decisions/0106-a-list-that-is-filtered-and-looks-by-itself.md)).
- **Filling the audit trail**, with such a certificate: each try to sign in adds a line, also one that has to wait, and there is no
  limit to how many it makes, as there is none to the requests of KMIP.
- **Signing in by the file as it was**, for a minute at most: with PostgreSQL down a file that is read again is not taken,
  and once it is back the server tries it again each minute. The sessions it takes away have ended by then.
- **Knowing that the door is there**, as with that of KMIP.
- **Knowing why PostgreSQL does not answer**, with the certificate and no password: to sign in then is refused with the
  words of the status, for whoever has to mend it. They may name its address or its role, and never its password.

### Somebody who writes in PostgreSQL

They want a key, or to hide something.

| What is stopped | Where | Test |
|---|---|---|
| Opening with the software plugin a reference that was changed, or put on another object | [`seal.rs`](../plugins/kmipkit-plugin-software/src/seal.rs) | `a_reference_changed_anywhere_does_not_open`, `a_reference_pasted_on_another_object_does_not_open` |
| Changing the audit trail unseen, **if there is an `audit.key_file`** | [`chain.rs`](../server/kmipkit-server-core/src/store/chain.rs) | `whoever_writes_in_the_table_is_found`, `a_line_the_server_did_not_write_is_chained_and_found` |
| Putting an old copy of the catalogue in its place with `pg_restore`, to have back what was destroyed or revoked: the server performs nothing until somebody accepts it | [`restored.rs`](../server/kmipkit-server-core/src/core/restored.rs) | `a_catalogue_restored_from_a_copy_says_so_until_it_is_accepted`, `a_catalogue_that_goes_back_under_a_server_is_held_by_it`, `a_catalogue_that_goes_back_while_the_backend_is_away_is_held_too` |

**What is not stopped:**

- **Making the server give them a key, or use it.** They change the owner of an
  object, its state, its usage mask or whether it may leave, or put an old row
  back. Where users can be made by KMIP, they make one, with any group. The server
  believes it. It cannot see a disk or a virtual machine that was put
  back either ([`backup.md`](backup.md#restoring-it)), nor a mark of a restore that was
  taken out. Only the audit trail is chained: a change in any
  other table is not found.
- **With another plugin, swapping the keys of two objects**: the
  [KMIP bridge](plugin-kmip.md#who-is-trusted-with-what) says so of itself.
- **Without `audit.key_file`, making the whole chain again.** With it, taking out a
  line in its first second, or the last lines, unless they were sent out
  ([what the chain does not show](audit.md#what-it-shows-and-what-it-does-not)).
- **Deleting everything.**

### Somebody who reads a copy of the catalogue

A backup, a replica, a disk that was thrown away.

| What is stopped | Where | Test |
|---|---|---|
| Reading a private key that a client gave as something public: the text of a PGP key that is not seen to have a public one alone goes to the backend, and a certificate request with anything beside it is refused | [`pgp.rs`](../server/kmipkit-server-core/src/core/material/pgp.rs), `material.rs` | `a_private_pgp_key_is_in_the_backend_alone`, `what_is_not_seen_to_be_one_is_not_kept` |
| Reading a key or a secret of the software plugin without its master key: AES-256-GCM | `seal.rs`, [`material.rs`](../server/kmipkit-server-core/src/core/material.rs) | `the_secret_of_an_object_is_not_in_what_the_catalogue_keeps` |

**What is not stopped:**

- **Everything else is in the clear**: clients, users, names, attributes, dates,
  public keys, certificates and the audit trail.
- **Guessing the password of a user made by KMIP**, against its hash: PBKDF2 with a
  salt and 600000 iterations, as those of the configuration file. *Destroy* takes it out,
  and not from the copies made before.
- **Guessing a secret that can be guessed.** KMIP has a server keep the
  [*Digest*](objects.md#the-digest) of an object (KMIP 2.1, section 4.21): the
  SHA-256 of its material, with no key and no salt. Whoever has it tries
  passwords against it, as fast as their machine can.
  - *Who is affected*: a *Secret Data* or an *Opaque Object* with a password, a
    PIN or a short text. So is a key that somebody derived from one and
    registered.
  - *Who is not*: a random key, made by the backend or by the client.
  - *Who can read it*: whoever has the copy; and, of the clients, only the owner
    of the object, with the permission for *Get Attributes*, *Export* or *Locate*.
    So an owner without the permission for *Get* can still try guesses.
  - *For how long*: *Destroy* does not take it away, because the attributes stay.
    *Obliterate* does, and not from the copies made before.
  - *What to do*: do not register what can be guessed. If you have to, look after
    the disk of PostgreSQL and its copies as if they had it in the clear.
- **With the copy and the master key, every key it holds**, also those destroyed
  after it was made ([`plugin-software.md`](plugin-software.md#what-it-does-not-protect)).

### A plugin that is malicious or faulty

| What is stopped, of a plugin in a process of its own | Where | Test |
|---|---|---|
| Reading the memory and the files of the server, if its user is another: the kernel says who it is each time the server connects, and the log warns if it is the same | [`socket.rs`](../server/kmipkit-server-grpc/src/socket.rs) | `a_process_of_another_user_is_not_the_plugin` |
| Stopping the server: a call that hangs is cut, and an answer that is too large or has no sense is an error | [`channel.rs`](../server/kmipkit-server-grpc/src/channel.rs), [`checked.rs`](../contract/kmipkit-plugin/src/checked.rs) | `a_plugin_that_hangs_is_cut_at_the_deadline`, `an_answer_that_is_not_one_is_not_believed`, `an_answer_too_large_is_an_internal_error` |
| Taking the memory of the server by saying that its messages are very large, or that it takes very many calls: the server has [limits of its own](configuration.md#how-far-the-server-goes-with-it) | [`lib.rs`](../server/kmipkit-server-grpc/src/lib.rs) | `a_plugin_that_says_it_is_very_large_is_cut_to_the_limit_of_the_server` |
| A library of a vendor that was updated and nobody approved, **if there is a `plugin.libraries_sha256`** and the plugin says the truth | The same | `a_library_nobody_approved_is_not_used` |
| Of a plugin that is a [library in C](plugin-author-c.md): reaching the server. The server never loads it, and its program is a process as any other | [`main.rs`](../contract/kmipkit-plugin-c/src/main.rs) | Those of the rows above. [`test-plugin-outside.sh`](../scripts/test-plugin-outside.sh) runs one behind the server |
| Of a library in C: going on with what makes no sense, as a null pointer, a structure of another size, a number that is none or two answers. The call fails, and if it was to change something the server knows that nobody knows | [`boundary.rs`](../contract/kmipkit-plugin-c/src/boundary.rs) | `an_answer_that_makes_no_sense_is_an_error_of_the_plugin`, `a_table_that_makes_no_sense_is_not_used` |
| Of a library in C: its file, or a folder above it, that others can write. It is not loaded | [`lib.rs`](../contract/kmipkit-plugin-c/src/lib.rs) | `a_library_others_can_write_is_not_loaded` |
| Writing in the audit trail or to a client what it wants to say: its words go to the log and to the status, in one line | [`journal.rs`](../server/kmipkit-server-core/src/core/journal.rs) | `what_a_backend_says_is_not_in_the_audit_trail` |

**What is not stopped:**

- **It has the keys.** It can copy them, use them and send them where its user can
  write. The unit of systemd takes the network from it: keep it so.
- **It can lie.** It can make weak keys, give back data it did not encrypt, or say
  that it destroyed a key. The server checks the form, and not the truth.
- **The server does not check which program it is**: it knows the user of the
  process and the name it says. Who can replace the file of the plugin is the
  plugin. Linux does not let the server look at the program of another user
  ([decision 0073](decisions/0073-how-far-the-server-goes-with-a-plugin.md)).
- **It can lie about the libraries it has loaded**, or leave one out. And one that
  is refused for its library has had its settings by then, the PIN among them.
- **It can take as much memory as the limits let it**: 1.3 GiB with the defaults, and
  up to three times that for a moment.
- **A library in C has all the process that loads it**: the settings, with a PIN if
  there is one, the keys and the data that go by, and the socket. A pointer that is
  wrong or a length that lies is seen only when it is null, or over the limit. The rest
  ends that process, or gives away what is in its memory. What the library prints, or
  the library of the device under it, goes to the log as it is: **some print keys and
  PINs when they are in debug**
  ([`plugin-author-c.md`](plugin-author-c.md#the-log)).
- **A plugin inside the server**, as the software plugin is unless you say
  otherwise, shares its memory: nothing here protects from it. If it hangs, it is not
  cut: it keeps one of the places for calls.

### Another process of the machine

| What is stopped | Where | Test |
|---|---|---|
| Of another user: putting itself in the place of the plugin, by the path of its socket | `socket.rs` | `a_place_others_can_change_is_not_used`, `a_symbolic_link_is_not_followed_wherever_it_is` |
| Of another user: speaking to the plugin as if it were the server | [`process.rs`](../contract/kmipkit-plugin-process/src/process.rs) | `a_user_who_is_not_the_server_is_told_nothing` |
| Of another user: the status socket | [`status.rs`](../server/kmipkit-server/src/status.rs) | `the_socket_of_the_status_takes_nothing_that_is_there` |
| Of another user: a secret in a file that others can open. The server does not start with it | [`config.rs`](../server/kmipkit-server/src/config.rs), [`master.rs`](../plugins/kmipkit-plugin-software/src/master.rs) | `a_file_with_a_secret_that_others_can_open_is_refused`, `a_master_key_file_others_can_open_is_refused` |
| A core dump with keys in it, on Linux | [`lib.rs`](../server/kmipkit-server/src/lib.rs) | `the_memory_is_closed_before_the_file_is_read` |

**What is not stopped:**

- **A process of the user of the server is the server**: it reads the master key
  and the certificates, and gives the keys of the backend to a client through the
  status socket. Give the server a user that nothing else has.
- **A configuration file that others can write.** Who writes it enrols itself. The
  server warns and goes on (`a_file_that_others_can_read_or_change_is_said`).
- **The swap of the machine.** The memory of the server is not locked in it.

### The administrator

**Nothing stops them.** Who administers the machine has the master key, the PIN,
the memory and the file of permissions. Who administers PostgreSQL is [above](#somebody-who-writes-in-postgresql).
A backend in hardware can keep a key from being copied, and not from being used.
What is left is to find out afterwards: an audit trail with a key, sent to where
that administrator cannot write.

## Where a secret is not

The secrets are not in the log, in an error, or in the audit trail:

| Which | Test |
|---|---|
| The secrets of the configuration | `a_secret_is_in_no_error`, `the_password_is_in_no_error_and_in_no_log` |
| The password of a user in the web console | `a_wrong_user_and_a_wrong_password_are_one_answer_and_who_guesses_waits` |
| The password of a user | `a_user_is_in_the_audit_trail_and_its_password_nowhere`, `a_user_made_by_kmip_comes_in_until_it_is_destroyed_denied_or_turned_off` |
| A ticket of *Login* | `a_user_is_in_the_audit_trail_and_its_password_nowhere`, `a_ticket_of_a_user_that_was_made_ends_with_it` |
| What a client encrypts or signs | `what_is_encrypted_is_nowhere_but_in_the_answers`, `what_is_signed_is_nowhere_but_in_the_answers` |
| The rows of the catalogue, in an error of PostgreSQL | `an_error_of_the_server_does_not_repeat_the_row` |

The log does have what is not secret: the names of the clients and users, their
addresses, the identifiers of the objects, and what a client says with the
operation *Log*.

## What whoever installs it has to do

| The server does not protect | So |
|---|---|
| **The network** | Put a firewall before the port, and let in only the clients. Do not open PostgreSQL or [the metrics](metrics.md) to others |
| **The disk** of the server and of PostgreSQL | Encrypt it. The files of the server are in the clear in it |
| **The memory** | Turn swap off, or use [the units of systemd](installation.md#with-systemd). Give the server and the plugin a user each |
| **The backups** | Encrypt them, and restore one before you need it ([`backup.md`](backup.md)). An old one has the keys of the software plugin that were destroyed since, sealed |
| **The master key** | Keep a copy, or every key is lost with it. Never beside the backups of the catalogue |
| **The clock** | Keep it right, from a source you trust. The dates of the keys, the certificates and the audit trail all believe it: who moves it can make a key active, or an expired certificate good |
| **The audit trail** | Give it a key the first time the server starts, for it cannot be given later. Send it out, and run `kmipkit-server audit verify` |
| **The authorities of the clients** | Enrol by fingerprint if you can. Whoever has the key of an authority can be any client enrolled by its subject or by its serial number |
| **The size of all of it** | Watch the disk, and the memory |
