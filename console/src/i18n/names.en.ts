import type { Names } from "./names";

/**
 * In English, what the server does not say, or says for a program. The rest is not here: the help of the settings and
 * of KMIP is that of the server, but for a few in `help.en.ts`. A metric has its title here, because what the server says of it is a sentence that
 * is read under its name.
 */
export const en = {
  backend: {
    degraded: "Degraded",
    down: "Down",
    ok: "Working",
    settling: "Back, settling what was left half done",
  },
  capability: {
    "call.CreateKey": "Makes a key",
    "call.CreateKeyPair": "Makes a private key, with its public one",
    "call.Crypt": "Encrypts and decrypts",
    "call.Decapsulate": "Gets a shared secret, with a private key",
    "call.DeriveKey": "Makes a key from another one",
    "call.Encapsulate": "Makes a secret to share with whoever has a private key",
    "call.ExportKey": "Gives the material of a key",
    "call.FindKey": "Finds the keys that have a label",
    "call.ImportKey": "Keeps a key that was made elsewhere",
    "call.JoinKey": "Makes a key of its parts",
    "call.ListKeys": "Lists the keys it has",
    "call.Mac": "Makes a MAC",
    "call.Random": "Gives random bytes",
    "call.RefreshRef": "Gives the newer reference of a key",
    "call.Sign": "Signs",
    "call.Verify": "Verifies a signature",
    "call.VerifyMac": "Verifies a MAC",
    "class.Opaque": "Opaque objects",
    "class.Private": "Private keys",
    "class.SecretData": "Secret data",
    "class.Symmetric": "Symmetric keys",
    "destroy.Immediate": "A key that is destroyed is gone at once.",
    "destroy.Scheduled": "A key that is destroyed is erased by the backend some time later.",
    "labels.false": "It does not write the identifier of a key as its label.",
    "labels.true": "It writes the identifier of a key as its label.",
    "listing.Full": "It can list its keys, from the first to the last.",
    "listing.No":
      "It cannot list its keys: there is nothing to adopt, and a key that no object has is not found.",
    "listing.Since": "It can list its keys, and later only those that are new.",
    "storage.InReference":
      "The keys are sealed inside the catalogue, and the backend keeps nothing.",
    "storage.Resident": "The keys are in the backend.",
  },
  error: {
    adoption_refused: "The keys cannot be taken like that.",
    bad_cursor: "This page of the list is no longer there: go back to the first.",
    bad_request: "The server does not understand what it was asked.",
    busy: "The server is doing this already, or something that excludes it. Try again later.",
    catalogue_unavailable: "The catalogue of the server does not answer.",
    changes_off: "The configuration of the server lets the console change nothing.",
    configuration_changed: "The configuration file is not the one that was read: read it again.",
    configuration_invalid: "The configuration is not valid.",
    file_not_editable: "This change has to be made in the configuration file, by hand.",
    file_not_writable: "The server may not write its configuration file.",
    internal: "The server failed, and its log says why.",
    kmip_off:
      "The configuration of the server does not let the console ask for operations of KMIP.",
    kmip_refused: "KMIP refused it.",
    method_not_allowed: "The server does not do this here.",
    not_allowed: "This client may look, and not do this.",
    not_compared: "No comparison has ended since the catalogue was restored.",
    not_found: "The server does not have it.",
    not_from_the_console: "The server did not take this as a request of the console.",
    not_json: "The server does not understand what it was sent.",
    not_restored: "The catalogue does not come from a copy, or was accepted already.",
    not_signed_in: "Nobody is signed in.",
    no_such_call: "This server does not do this yet.",
    no_such_operation: "This server does not do that operation of KMIP here.",
    timeout: "The server did not answer in time.",
    too_large: "It is too large for the server.",
    too_many_attempts: "Too many attempts.",
    unexpected_answer: "What answered is not the server, or something is between them.",
    unreachable: "The server does not answer.",
    wrong_user_or_password: "The user or the password is wrong.",
    // The Result Reasons of KMIP, each with its name in the standard: it is what is looked up there.
    ApplicationNamespaceNotSupported:
      "Application Namespace Not Supported: the server cannot write the data of that Application Namespace.",
    AttestationFailed:
      "Attestation Failed: what the client gave to prove what it is does not hold.",
    AttestationRequired: "Attestation Required: the client has to prove first what it is.",
    AttributeInstanceNotFound:
      "Attribute Instance Not Found: the attribute of the object does not have that value.",
    AttributeNotFound: "Attribute Not Found: the object does not have that attribute.",
    AttributeReadOnly: "Attribute Read Only: a client does not change this attribute.",
    AttributeSingleValued:
      "Attribute Single Valued: the attribute has one value alone, and the object has it.",
    AuthenticationNotSuccessful: "Authentication Not Successful: KMIP does not accept who asks.",
    BadCryptographicParameters:
      "Bad Cryptographic Parameters: the cryptographic parameters are wrong.",
    BadPassword:
      "Bad Password: the password that protects the key in PKCS#12 is missing, or cannot be used.",
    CircularLinkError: "Circular Link Error: with that link an object would be its own parent.",
    CodecError: "Codec Error: the message is badly written, and cannot be read.",
    ConstraintViolation:
      "Constraint Violation: a rule of the server for the attributes of an object does not allow it.",
    CryptographicFailure: "Cryptographic Failure: the cryptographic operation failed.",
    DuplicateProcessRequest:
      "Duplicate Process Request: it was asked for again, and was done already.",
    EncodingOptionError:
      "Encoding Option Error: the server does not wrap a key with that Encoding Option.",
    FeatureNotSupported:
      "Feature Not Supported: the server does the operation, but not in this way.",
    GeneralFailure: "General Failure: the server could not do it.",
    IllegalObjectType: "Illegal Object Type: this is not asked of an object of this type.",
    IncompatibleCryptographicUsageMask:
      "Incompatible Cryptographic Usage Mask: the Cryptographic Usage Mask of the key does not have this use.",
    InternalServerError: "Internal Server Error: the server failed, and its log says why.",
    InvalidAsynchronousCorrelationValue:
      "Invalid Asynchronous Correlation Value: nothing is under way with that Asynchronous Correlation Value.",
    InvalidAttribute:
      "Invalid Attribute: this attribute does not go in this operation, or in this object.",
    InvalidAttributeValue: "Invalid Attribute Value: the attribute cannot have that value.",
    InvalidCorrelationValue:
      "Invalid Correlation Value: the server has nothing half done with that Correlation Value.",
    InvalidCSR: "Invalid CSR: the certificate request is not valid.",
    InvalidDataType: "Invalid Data Type: the value is not of the type that goes there.",
    InvalidField: "Invalid Field: something in the request cannot have that value.",
    InvalidMessage: "Invalid Message: KMIP does not understand the request.",
    InvalidObjectType: "Invalid Object Type: this operation is not for an object of this type.",
    InvalidTicket: "Invalid Ticket: the ticket is not good, or is not any more.",
    ItemNotFound: "Item Not Found: the server does not have it.",
    KeyCompressionTypeNotSupported:
      "Key Compression Type Not Supported: the server does not give this key compressed in that way.",
    KeyFormatTypeNotSupported:
      "Key Format Type Not Supported: the server does not give this object in that format.",
    KeyValueNotPresent: "Key Value Not Present: the server has the object, and not its key.",
    KeyWrapTypeNotSupported:
      "Key Wrap Type Not Supported: the server does not give a key wrapped in that way.",
    MissingData: "Missing Data: the request lacks something that the operation needs.",
    MissingInitializationVector:
      "Missing Initialization Vector: the operation needs an initialization vector, and there is none.",
    MultiValuedAttribute:
      "Multi Valued Attribute: the attribute has several values, and which one is not said.",
    NonUniqueNameAttribute:
      "Non Unique Name Attribute: another object of the server has that name.",
    NotAuthorised: "Not Authorised: who asks may not do this.",
    NotExtractable: "Not Extractable: the key does not leave the server.",
    NumericRange: "Numeric Range: the number does not fit in its type.",
    ObjectAlreadyExists: "Object Already Exists: another object has that identifier.",
    ObjectArchived: "Object Archived: the object is archived, and has to be recovered first.",
    ObjectDestroyed: "Object Destroyed: the object is destroyed, and its key does not come back.",
    ObjectNotFound: "Object Not Found: there is no such object, or it is of another client.",
    OperationCanceledByRequester:
      "Operation Canceled By Requester: whoever asked for it canceled it.",
    OperationNotSupported: "Operation Not Supported: this server does not do this operation here.",
    PermissionDenied: "Permission Denied: this may not be done by who asks, or here.",
    PKCS_11CodecError:
      "PKCS#11 Codec Error: what is given to the PKCS#11 function is badly written.",
    PKCS_11InvalidFunction: "PKCS#11 Invalid Function: PKCS#11 does not have that function.",
    PKCS_11InvalidInterface:
      "PKCS#11 Invalid Interface: the server does not have that interface of PKCS#11.",
    PrivateProtectionStorageUnavailable:
      "Private Protection Storage Unavailable: the server cannot keep the private key where it is asked to.",
    ProtectionStorageUnavailable:
      "Protection Storage Unavailable: the server cannot keep the key where it is asked to.",
    PublicProtectionStorageUnavailable:
      "Public Protection Storage Unavailable: the server cannot keep the public key where it is asked to.",
    ReadOnlyAttribute: "Read Only Attribute: a client does not set this attribute.",
    ResponseTooLarge:
      "Response Too Large: the answer is larger than what may be given, and nothing was done.",
    Sensitive: "Sensitive: the key does not leave the server in the clear.",
    ServerLimitExceeded: "Server Limit Exceeded: it is more than what the server allows.",
    UnknownEnumeration:
      "Unknown Enumeration: the server does not know one of the names of the request.",
    UnknownMessageExtension:
      "Unknown Message Extension: the server does not know the extension that comes with the request.",
    UnknownObjectGroup: "Unknown Object Group: the server does not have that Object Group.",
    UnknownTag: "Unknown Tag: the server does not know one of the tags of the request.",
    UnsupportedAttribute:
      "Unsupported Attribute: the standard has this attribute, and this server does not.",
    UnsupportedCryptographicParameters:
      "Unsupported Cryptographic Parameters: the standard has these cryptographic parameters, and this server does not.",
    UnsupportedProtocolVersion:
      "Unsupported Protocol Version: the server does not do this in that version of KMIP.",
    UsageLimitExceeded: "Usage Limit Exceeded: the key has not that many uses left.",
    WrappingObjectArchived: "Wrapping Object Archived: the key that wraps is archived.",
    WrappingObjectDestroyed: "Wrapping Object Destroyed: the key that wraps is destroyed.",
    WrappingObjectNotFound:
      "Wrapping Object Not Found: there is no such key to wrap with, or it is of another client.",
    WrongKeyLifecycleState: "Wrong Key Lifecycle State: the state of the object does not allow it.",
  },
  journal: {
    Attributes: "Changing attributes",
    Create: "Creating a key",
    Destroy: "Destroying a key",
    Import: "Taking in a key",
    Replace: "Destroying a key that another replaced",
    State: "Changing a state",
  },
  metric: {
    kmipkit_audit_failing: "The last try to chain and send the audit trail failed",
    kmipkit_audit_oldest_seconds: "How long the oldest audit line has waited",
    kmipkit_audit_waiting_lines: "Audit lines that wait",
    kmipkit_backend_state: "State of the backend",
    kmipkit_build_info: "The versions of the server and of its plugin",
    kmipkit_can_serve: "The server can serve",
    kmipkit_catalogue_up: "The catalogue answers",
    kmipkit_comparison_age_seconds: "Time since the last comparison",
    kmipkit_comparison_differences: "Differences in the last comparison",
    "kmipkit_comparison_differences{kind=back}": "The key was gone and is there again",
    "kmipkit_comparison_differences{kind=different}": "The key is not what the catalogue says",
    "kmipkit_comparison_differences{kind=gone}": "The backend does not have the key",
    "kmipkit_comparison_differences{kind=unknown}": "No object has the key",
    kmipkit_comparison_failing: "The last comparison did not get to its end",
    kmipkit_comparison_objects: "Objects with a key, in the last comparison",
    kmipkit_configuration_failing: "The configuration file could not be read again",
    kmipkit_connections_accepted_total: "Connections let in",
    kmipkit_connections_limit: "The most connections at once",
    kmipkit_connections_open: "Connections open",
    kmipkit_connections_refused_total: "Connections refused",
    "kmipkit_connections_refused_total{reason=balancer_header}":
      "It came from a balancer, without its header",
    "kmipkit_connections_refused_total{reason=client_limit}":
      "Its client had as many open as it may",
    "kmipkit_connections_refused_total{reason=denied}": "Its certificate is denied",
    "kmipkit_connections_refused_total{reason=handshake_limit}":
      "Too many TLS handshakes of its machine at once",
    "kmipkit_connections_refused_total{reason=limit}": "As many were open as there may be",
    "kmipkit_connections_refused_total{reason=not_enrolled}": "Its certificate is of no client",
    "kmipkit_connections_refused_total{reason=silent}": "It ended before it said anything",
    "kmipkit_connections_refused_total{reason=system}":
      "The system had no file or no thread for it",
    "kmipkit_connections_refused_total{reason=tls}": "The TLS handshake failed",
    kmipkit_console_connections_limit: "The most connections to the console at once",
    kmipkit_console_connections_open: "Connections open to the console",
    kmipkit_console_connections_refused_total: "Connections to the console refused",
    "kmipkit_console_connections_refused_total{reason=balancer_header}":
      "It came from a balancer, without its header",
    "kmipkit_console_connections_refused_total{reason=client_limit}":
      "Its client had as many open as it may",
    "kmipkit_console_connections_refused_total{reason=denied}": "Its certificate is denied",
    "kmipkit_console_connections_refused_total{reason=handshake_limit}":
      "Too many TLS handshakes of its machine at once",
    "kmipkit_console_connections_refused_total{reason=limit}": "As many were open as there may be",
    "kmipkit_console_connections_refused_total{reason=no_console}":
      "Its client has not the console",
    "kmipkit_console_connections_refused_total{reason=not_enrolled}":
      "Its certificate is of no client",
    "kmipkit_console_connections_refused_total{reason=silent}": "It ended before it said anything",
    "kmipkit_console_connections_refused_total{reason=system}":
      "The system had no file or no thread for it",
    "kmipkit_console_connections_refused_total{reason=tls}": "The TLS handshake failed",
    kmipkit_console_request_duration_seconds: "How long the requests of the console take",
    kmipkit_console_requests_total: "Requests of the console answered",
    "kmipkit_console_requests_total{call=other}": "Something that is no call",
    "kmipkit_console_requests_total{call=page}": "The files of the page",
    kmipkit_console_sessions: "Users signed in to the console",
    kmipkit_journal_oldest_seconds: "How long the oldest operation has been open in the journal",
    kmipkit_journal_open: "Operations open in the journal",
    kmipkit_plugin_call_duration_seconds: "How long the calls to the plugin take",
    kmipkit_plugin_calls_limit: "The most calls to the plugin at once",
    kmipkit_plugin_calls_not_made_total: "Calls that did not reach the plugin",
    "kmipkit_plugin_calls_not_made_total{reason=down}": "The backend was down",
    "kmipkit_plugin_calls_not_made_total{reason=no_turn}": "No turn came in time",
    kmipkit_plugin_calls_running: "Calls in the plugin",
    kmipkit_plugin_calls_total: "Calls to the plugin",
    kmipkit_plugin_calls_waiting: "Calls that wait for their turn",
    kmipkit_request_duration_seconds: "How long the requests take",
    kmipkit_requests_total: "Requests answered",
  },
  node: {
    degraded: "Available, with warnings",
    not_serving: "Unavailable",
    serving: "Available",
  },
  outcome: {
    failed: "Failed",
    intention: "About to be tried",
    success: "Done",
    unknown: "Nobody knows",
  },
  reason: {
    audit: "The audit trail cannot be chained or sent out",
    backend: "Something is wrong with the backend",
    catalogue: "PostgreSQL does not answer",
    comparison: "The last comparison did not get to its end",
    configuration: "The configuration file could not be read again",
    keys: "The backend lacks keys, or has them different",
    restored: "The catalogue was restored from a copy, and nobody has accepted it",
  },
  run: {
    done: "Done",
    failed: "Failed",
    never: "Never asked for",
    running: "Under way",
    stopped: "Stopped",
  },
  secret_data: {
    Password: "Password",
    Seed: "Seed",
  },
  /** Those of table 604 of KMIP 3.0, as the standard writes them, in every language. */
  state: {
    Active: "Active",
    Compromised: "Compromised",
    Deactivated: "Deactivated",
    Destroyed: "Destroyed",
    DestroyedCompromised: "Destroyed Compromised",
    PreActive: "Pre-Active",
  },
  state_means: {
    Active: "It is in use: it encrypts and signs, and it decrypts and verifies.",
    Compromised:
      "Somebody else may have it. It protects nothing new, and what it protected is opened with care, if the configuration lets the client. It can be destroyed.",
    Deactivated:
      "It protects nothing new. What it protected can still be opened, if the configuration lets the client (process_with_keys). It can be destroyed.",
    Destroyed: "Its key is erased and does not come back. What is known of it stays.",
    DestroyedCompromised:
      "Its key is erased, and somebody else may have had it: what it protected may be known.",
    PreActive:
      "It is made and is not in use yet: it neither protects nor opens anything. It can be activated, or destroyed.",
  },
  task: {
    adoption: "The adoption of keys of the backend",
    audit_verification: "The check of the audit chain",
    comparison: "The comparison of the catalogue with the backend",
  },
  type: {
    Certificate: "Certificate",
    CertificateRequest: "Certificate request",
    OpaqueObject: "Opaque object",
    PGPKey: "PGP key",
    PrivateKey: "Private key",
    PublicKey: "Public key",
    SecretData: "Secret data",
    SplitKey: "Split key",
    SymmetricKey: "Symmetric key",
  },
  verification: {
    broken: "Broken",
    fits: "It fits",
    never: "Never checked",
    running: "Being checked",
    unread: "Not read to the end",
  },
} satisfies Names;
