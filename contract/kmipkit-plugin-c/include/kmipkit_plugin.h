/* SPDX-License-Identifier: Apache-2.0
 *
 * A plugin of KMIPKit-Server, as a C library.
 *
 * The library exports one function, `kmipkit_plugin_entry`, which gives a
 * table with a function for each call of the contract. The program
 * `kmipkit-plugin-c` loads it and serves it to the server.
 *
 * docs/plugin-author-c.md writes one from an empty folder. What a call must
 * do is in docs/contract.md, and holds here word for word: this header says
 * only how it is said in C.
 *
 * MEMORY: ONE RULE, BOTH WAYS
 *
 *   What you are given is good until you return.
 *   What you give is copied before the function you gave it to returns.
 *
 * Nobody frees what the other made. The copies you make of a key, of data or
 * of the settings are yours to erase: use `explicit_bzero`, which the
 * compiler does not take away as it may a `memset`.
 *
 * WHAT IS NOT THERE
 *
 * A pointer that is null, bytes whose `data` is null, a number of KMIP that is
 * 0. Bytes that are there and are none have a `data` that is not null and the
 * `length` 0.
 *
 * SIZES
 *
 * A structure whose first field is `size` can grow at its end. One you fill
 * begins with `KMIPKIT_INIT(it)`. In one you are given, a field that a later
 * header adds is there only if `KMIPKIT_HAS(pointer, field)`.
 *
 * TEXTS end in a zero and are UTF-8.
 *
 * THREADS. The functions of a backend are called from many threads at once, up
 * to `max_concurrent`; `open` and `close` are not. A `kmipkit_call` is of the
 * thread it was given to, until that function returns.
 */
#ifndef KMIPKIT_PLUGIN_H
#define KMIPKIT_PLUGIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The numbers of KMIP: KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES and the rest. */
#include "kmipkit_plugin_kmip.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The version of this interface. It changes only when a library that is built
 * stops working. */
#define KMIPKIT_PLUGIN_ABI 1

/* The version of the contract this header says. */
#define KMIPKIT_CONTRACT_MAJOR 0
#define KMIPKIT_CONTRACT_MINOR 5

/* Empties a structure and sets its size: `kmipkit_facts facts;
 * KMIPKIT_INIT(facts);` */
#define KMIPKIT_INIT(it) (memset(&(it), 0, sizeof(it)), (void)((it).size = sizeof(it)))

/* Whether a structure you were given has a field. */
#define KMIPKIT_HAS(pointer, field)                                                                \
    ((pointer)->size >=                                                                            \
     (size_t)((const char *)(&(pointer)->field + 1) - (const char *)(pointer)))

/* What `kmipkit_plugin_entry` is declared with. */
#if defined(__GNUC__)
#define KMIPKIT_EXPORT __attribute__((visibility("default")))
#else
#define KMIPKIT_EXPORT
#endif

/* --- What a function returns ---------------------------------------------- */

/* Every error but KMIPKIT_ERROR_OUTCOME_UNKNOWN promises that nothing changed
 * in the backend. */
enum {
    /* Done, and the answer was given. */
    KMIPKIT_OK = 0,
    /* The backend does not have this call. */
    KMIPKIT_ERROR_NOT_SUPPORTED = 1,
    /* The call needs a feature the backend does not know. */
    KMIPKIT_ERROR_MUST_UNDERSTAND = 2,
    /* Not for this algorithm, size, mode or other parameter. */
    KMIPKIT_ERROR_UNSUPPORTED_PARAMETERS = 3,
    /* The parameters contradict each other or the key. */
    KMIPKIT_ERROR_BAD_PARAMETERS = 4,
    /* A rule of the backend says no. */
    KMIPKIT_ERROR_DENIED = 5,
    /* The state of the key in the backend does not allow it. */
    KMIPKIT_ERROR_WRONG_STATE = 6,
    /* The key may not leave the backend. */
    KMIPKIT_ERROR_NOT_EXTRACTABLE = 7,
    /* The key is not there, or was destroyed. Never what a backend that
     * cannot be reached answers. */
    KMIPKIT_ERROR_KEY_NOT_FOUND = 8,
    /* There is a key with this label already. */
    KMIPKIT_ERROR_ALREADY_EXISTS = 9,
    /* There is no room, the message is too large, or the backend is busy or
     * is asked more often than it takes. */
    KMIPKIT_ERROR_NO_SPACE = 10,
    /* The backend cannot be reached now, or the deadline had passed. */
    KMIPKIT_ERROR_UNAVAILABLE = 11,
    /* Nobody knows whether it was done. */
    KMIPKIT_ERROR_OUTCOME_UNKNOWN = 12,
    /* The tag does not verify, or the data cannot be decrypted. */
    KMIPKIT_ERROR_CRYPTO_FAILURE = 13,
    /* The settings cannot be used, or the backend refuses them. */
    KMIPKIT_ERROR_BAD_SETTINGS = 14,
    /* Anything else: a defect. */
    KMIPKIT_ERROR_INTERNAL = 15
};

/* What `health` returns. The text goes in `call->detail`. */
enum {
    KMIPKIT_HEALTH_OK = 0,
    /* It works, with a problem worth telling the administrator. */
    KMIPKIT_HEALTH_DEGRADED = 1,
    KMIPKIT_HEALTH_DOWN = 2
};

/* --- The small pieces ------------------------------------------------------ */

/* These have no size: they are as they are for ever. */

typedef struct kmipkit_bytes {
    const uint8_t *data;
    size_t length;
} kmipkit_bytes;

/* What kind of secret a key is. It fixes the format of its material. */
enum {
    /* The bytes of the key. */
    KMIPKIT_CLASS_SYMMETRIC = 1,
    /* PKCS#8 in DER, version 0 and with no attributes. Of ML-KEM, with the
     * seed, the expanded key or both (RFC 9935, section 6). */
    KMIPKIT_CLASS_PRIVATE = 2,
    /* The bytes of a KMIP Secret Data. */
    KMIPKIT_CLASS_SECRET_DATA = 3,
    /* The bytes of a KMIP Opaque Object. */
    KMIPKIT_CLASS_OPAQUE = 4
};

typedef struct kmipkit_key_spec {
    /* KMIPKIT_CLASS_ */
    uint32_t key_class;
    /* KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_, or 0: secret data and opaque objects
     * have none. */
    uint32_t algorithm;
    /* The size, in bits. */
    uint32_t length_bits;
    /* KMIPKIT_RECOMMENDED_CURVE_, or 0. */
    uint32_t curve;
} kmipkit_key_spec;

/* A KMIP Digest of the material of a key. */
typedef struct kmipkit_digest {
    /* KMIPKIT_HASHING_ALGORITHM_ */
    uint32_t hashing_algorithm;
    /* KMIPKIT_KEY_FORMAT_TYPE_ of what was hashed, or 0. */
    uint32_t key_format_type;
    kmipkit_bytes value;
} kmipkit_digest;

/* A KMIP attribute: the whole item in TTLV, as KMIP of this version writes it.
 * The State Active, for one, of 2.1:
 *
 *   42 00 8D  05  00 00 00 04  00 00 00 02  00 00 00 00
 */
typedef struct kmipkit_attribute {
    uint32_t kmip_major;
    uint32_t kmip_minor;
    kmipkit_bytes ttlv;
} kmipkit_attribute;

/* --- What comes with a call ------------------------------------------------ */

/* The client of the server that asks. */
typedef struct kmipkit_client {
    size_t size;
    /* Its name in the configuration of the server. */
    const char *name;
    uint8_t certificate_sha256[32];
    const char *subject;
    const char *issuer;
    /* Null: it gave none. */
    const char *username;
} kmipkit_client;

/* Who asks. The server has decided already that it is allowed. */
typedef struct kmipkit_context {
    size_t size;
    /* The number of the request, which the audit trail shows. */
    uint8_t request[16];
    const char *tenant;
    /* Null: the server itself asks. */
    const kmipkit_client *client;
    /* The features this call needs. All are of those you said you
     * understand: with another, the call does not reach you. */
    const char *const *must;
    size_t must_count;
} kmipkit_context;

typedef struct kmipkit_capabilities kmipkit_capabilities;
typedef struct kmipkit_facts kmipkit_facts;
typedef struct kmipkit_material kmipkit_material;
typedef struct kmipkit_parameters kmipkit_parameters;
typedef struct kmipkit_key_block_header kmipkit_key_block_header;
typedef struct kmipkit_call kmipkit_call;

/* What the bytes given with `call->bytes` are. */
enum {
    /* crypt: the ciphertext or the plaintext. random: the bytes. */
    KMIPKIT_GIVE_DATA = 1,
    /* crypt: the IV, counter or nonce, if you chose it. */
    KMIPKIT_GIVE_IV = 2,
    /* crypt: the authentication tag, after encrypting. */
    KMIPKIT_GIVE_TAG = 3,
    /* Long data: what will come back with the next piece. 4 KiB at most. */
    KMIPKIT_GIVE_STREAM = 4,
    /* sign: the signature. */
    KMIPKIT_GIVE_SIGNATURE = 5,
    /* mac: the whole MAC. */
    KMIPKIT_GIVE_MAC = 6,
    /* refresh_ref: the newer reference. */
    KMIPKIT_GIVE_KEY = 7,
    /* list_keys: where the next page begins. Not given: this was the last.
     * 16 KiB at most. */
    KMIPKIT_GIVE_CURSOR = 8
};

/* The call you are answering. Each function of it copies what you give. An
 * answer that makes no sense, that is of another call or that is given twice
 * is a defect of the plugin, and the call fails. */
struct kmipkit_call {
    size_t size;
    /* Of the program. Leave it as it is. */
    void *program;
    /* Null in `open`, `capabilities` and `health`. */
    const kmipkit_context *context;

    /* The milliseconds left until the deadline, now. 0: it has passed, and the
     * answer is of no use. Nothing cuts you: look at it first, and give it as
     * the limit of whatever you wait for. UINT32_MAX: there is no deadline. */
    uint32_t (*remaining_ms)(const kmipkit_call *call);
    /* What went wrong, for the log of the server. NO SECRET IN IT. */
    void (*detail)(kmipkit_call *call, const char *text);

    /* The answer of `capabilities`. */
    void (*capabilities)(kmipkit_call *call, const kmipkit_capabilities *capabilities);
    /* The answer of `create_key`, `import_key`, `create_key_pair`,
     * `encapsulate`, `decapsulate`, `unwrap_key`, `derive_key` and `join_key`: the reference of the new key and its
     * facts. The reference has from 1 byte to
     * 64 KiB, is good for ever, and its first byte is the version of its
     * format. */
    void (*created)(kmipkit_call *call, kmipkit_bytes key, const kmipkit_facts *facts);
    /* The answer of `describe_key`. */
    void (*facts)(kmipkit_call *call, const kmipkit_facts *facts);
    /* A key of the answer of `find_key` and `list_keys`: once for each. `id` is
     * its label, or null. */
    void (*found)(kmipkit_call *call, kmipkit_bytes key, const char *id,
                  const kmipkit_facts *facts);
    /* The answer of `export_key`. */
    void (*material)(kmipkit_call *call, const kmipkit_material *material);
    /* In `destroy_key`: the backend will erase the key then, in seconds since
     * 1970-01-01 UTC. A key that waits is told so again, with its date. Not
     * called: the key is gone now. */
    void (*scheduled)(kmipkit_call *call, int64_t at);
    /* The answer of `verify` and `verify_mac`, with the last piece. */
    void (*valid)(kmipkit_call *call, bool valid);
    /* Any other answer. `what` is KMIPKIT_GIVE_ */
    void (*bytes)(kmipkit_call *call, uint32_t what, kmipkit_bytes bytes);
    /* The answer of `wrap_key`: the wrapped key and, if it is a key block, what it
     * says of the key, which may be the other half of what the key does. Null: it is
     * no key block. Since the contract 0.5. */
    void (*wrapped)(kmipkit_call *call, kmipkit_bytes bytes,
                    const kmipkit_key_block_header *header);
};

/* --- Opening --------------------------------------------------------------- */

typedef struct kmipkit_config {
    size_t size;
    /* What the operator wrote for you, as JSON. It may have a secret. */
    const char *settings;
    /* The version of the contract the server speaks. */
    uint32_t contract_major;
    uint32_t contract_minor;
    /* The features the server understands in an answer. */
    const char *const *understands;
    size_t understands_count;
} kmipkit_config;

/* Where the material of the keys lives. */
enum {
    /* In the backend. */
    KMIPKIT_STORAGE_RESIDENT = 1,
    /* Inside the reference, wrapped. */
    KMIPKIT_STORAGE_IN_REFERENCE = 2
};

/* Whether the backend can list its keys. */
enum {
    KMIPKIT_LISTING_NO = 0,
    KMIPKIT_LISTING_FULL = 1,
    /* And a cursor is good for a later pass, which gets what is new. */
    KMIPKIT_LISTING_SINCE = 2
};

enum {
    KMIPKIT_DESTROY_IMMEDIATE = 0,
    KMIPKIT_DESTROY_SCHEDULED = 1
};

/* The optional calls, to declare them. `set_state` and `set_attributes` are
 * declared in `keeps`. */
enum {
    KMIPKIT_CALL_CREATE_KEY = 1,
    KMIPKIT_CALL_IMPORT_KEY = 2,
    KMIPKIT_CALL_EXPORT_KEY = 3,
    KMIPKIT_CALL_CRYPT = 4,
    KMIPKIT_CALL_CREATE_KEY_PAIR = 5,
    KMIPKIT_CALL_SIGN = 6,
    KMIPKIT_CALL_VERIFY = 7,
    KMIPKIT_CALL_MAC = 8,
    KMIPKIT_CALL_VERIFY_MAC = 9,
    KMIPKIT_CALL_RANDOM = 10,
    KMIPKIT_CALL_LIST_KEYS = 11,
    KMIPKIT_CALL_FIND_KEY = 12,
    KMIPKIT_CALL_REFRESH_REF = 13,
    /* Since the contract 0.3, as the one below. Its class is that of the key
     * that will decapsulate. */
    KMIPKIT_CALL_ENCAPSULATE = 14,
    KMIPKIT_CALL_DECAPSULATE = 15,
    /* Since the contract 0.5, as the one below. The class and the algorithm are
     * those of the key that is wrapped, and the forms are in `wraps` and in
     * `unwraps`. */
    KMIPKIT_CALL_WRAP_KEY = 16,
    KMIPKIT_CALL_UNWRAP_KEY = 17,
    /* Its class and its algorithm are those of the base, and the methods are in
     * `derives`. */
    KMIPKIT_CALL_DERIVE_KEY = 18,
    /* Its class and its algorithm are those of the key that is made. */
    KMIPKIT_CALL_JOIN_KEY = 19
};

/* How a key is derived from another, the base. What each takes is beside
 * `kmipkit_derivation`. Since the contract 0.5. */
enum {
    KMIPKIT_DERIVE_ENCRYPT = 1,
    KMIPKIT_DERIVE_HASH = 2,
    KMIPKIT_DERIVE_HMAC = 3,
    /* The three modes of NIST SP 800-108. */
    KMIPKIT_DERIVE_COUNTER = 4,
    KMIPKIT_DERIVE_FEEDBACK = 5,
    KMIPKIT_DERIVE_DOUBLE_PIPELINE = 6,
    KMIPKIT_DERIVE_HKDF = 7,
    KMIPKIT_DERIVE_PBKDF2 = 8,
    /* What ECDH gives, with nothing done to it. */
    KMIPKIT_DERIVE_AGREE = 9,
    /* Of payments. */
    KMIPKIT_DERIVE_DUKPT_INITIAL_KEY = 10,
    KMIPKIT_DERIVE_EMV_CARD_KEY_A = 11,
    KMIPKIT_DERIVE_EMV_CARD_KEY_B = 12,
    KMIPKIT_DERIVE_EMV_CARD_KEY_C = 13,
    KMIPKIT_DERIVE_EMV_SESSION_KEY = 14
};

/* How a key is wrapped. Since the contract 0.5. */
enum {
    /* A key block of ASC X9.143, which was TR-31, under another key of the
     * backend: its text, in ASCII. */
    KMIPKIT_WRAP_KEY_BLOCK = 1,
    /* The bytes of a symmetric key, encrypted with a public key of RSA and
     * OAEP. */
    KMIPKIT_WRAP_RSA = 2,
    /* As the backend keeps it: what its own commands take. */
    KMIPKIT_WRAP_AS_KEPT = 3,
    /* The PKCS#8 of a private key, in DER, under an AES key of the backend: AES Key
     * Wrap with Padding (RFC 5649), with its default IV. */
    KMIPKIT_WRAP_PKCS8 = 4
};

/* An optional call the backend answers, and for which keys. */
typedef struct kmipkit_support {
    /* KMIPKIT_CALL_ */
    uint32_t call;
    /* 0: any, or the call is not about a key. */
    uint32_t key_class;
    /* 0: any. */
    uint32_t algorithm;
    /* The sizes, in bits. None: any. */
    const uint32_t *lengths;
    size_t length_count;
} kmipkit_support;

/* A library of somebody else that you have loaded. Yours is declared by the
 * program. */
typedef struct kmipkit_loaded {
    const char *path;
    uint8_t sha256[32];
} kmipkit_loaded;

/* A way to undo RSA with OAEP and MGF1. Since the contract 0.4. */
typedef struct kmipkit_oaep {
    /* KMIPKIT_HASHING_ALGORITHM_: that of the data, and that of the mask. */
    uint32_t hash;
    uint32_t mask_hash;
    /* Whether it takes a P Source that is not empty. */
    bool p_source;
} kmipkit_oaep;

/* The most data of a call that takes less than the others. Since the contract
 * 0.4. */
typedef struct kmipkit_limit {
    /* KMIPKIT_CALL_ */
    uint32_t call;
    uint32_t bytes;
} kmipkit_limit;

/* A MAC of a block cipher that you make and verify, in the words of the parameters of
 * `mac`. Since the contract 0.5. */
typedef struct kmipkit_cipher_mac {
    /* KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_: the cipher, which is that of the key. */
    uint32_t algorithm;
    /* KMIPKIT_BLOCK_CIPHER_MODE_CMAC or KMIPKIT_BLOCK_CIPHER_MODE_CBC_MAC. */
    uint32_t mode;
    /* 0: a CMAC, or algorithm 1 of ISO/IEC 9797-1. For its algorithms 2 to 5, of
     * the edition of 1999, KMIPKIT_KEY_ROLE_TYPE_MAC97972 to
     * KMIPKIT_KEY_ROLE_TYPE_MAC97975. */
    uint32_t role;
} kmipkit_cipher_mac;

/* What a mode of NIST SP 800-108 iterates. Since the contract 0.5. */
enum {
    /* An HMAC, with the hash that the parameters say. */
    KMIPKIT_FUNCTION_HMAC = 1,
    /* The CMAC of the cipher of the base. */
    KMIPKIT_FUNCTION_CMAC = 2
};

/* A mode of NIST SP 800-108 that you have, and a function that it has. Since the contract
 * 0.5. */
typedef struct kmipkit_derive_with {
    /* KMIPKIT_DERIVE_COUNTER, _FEEDBACK or _DOUBLE_PIPELINE */
    uint32_t method;
    /* KMIPKIT_FUNCTION_ */
    uint32_t function;
} kmipkit_derive_with;

/* What the backend can do. It is asked once, after `open`, and must be the same
 * each time the same settings are opened. */
struct kmipkit_capabilities {
    size_t size;
    /* The features you understand. Contract 0.5 defines none. */
    const char *const *understands;
    size_t understands_count;
    /* KMIPKIT_STORAGE_ */
    uint32_t storage;
    /* How the material is protected: bits of
     * KMIPKIT_PROTECTION_STORAGE_MASK_ */
    uint32_t protection;
    /* How many calls you take at once: at least 1. */
    uint32_t max_concurrent;
    /* The most data of a request, with its additional data, or of an answer: at
     * least 1. Nothing else counts. The calls that take less are in `limits`. */
    uint32_t max_message_bytes;
    /* Whether the identifier of a key is written as its label. */
    bool labels;
    /* KMIPKIT_LISTING_ */
    uint32_t listing;
    /* The attributes the backend keeps and applies: KMIPKIT_TAG_ */
    const uint32_t *keeps;
    size_t keeps_count;
    /* KMIPKIT_DESTROY_ */
    uint32_t destroy;
    const kmipkit_support *supports;
    size_t supports_count;
    const kmipkit_loaded *loaded;
    size_t loaded_count;
    /* The ways your private keys undo RSA with OAEP. None: all. The server
     * encrypts with the public key itself, and in no other way. Since the
     * contract 0.4. */
    const kmipkit_oaep *oaep;
    size_t oaep_count;
    /* The calls that take less than `max_message_bytes`. */
    const kmipkit_limit *limits;
    size_t limits_count;
    /* The modes in which you always choose the IV of what you encrypt:
     * KMIPKIT_BLOCK_CIPHER_MODE_. You are given none in them. */
    const uint32_t *makes_iv;
    size_t makes_iv_count;
    /* Which backend this is, among those your settings could name: a cluster, a
     * serial number. One line, with no secret, the same for as long as the keys
     * are there. NULL: it cannot be said. The server does not start with
     * another unless its operator accepts it. */
    const char *identity;
    /* The forms in which you give a key wrapped, and those in which you take one:
     * KMIPKIT_WRAP_. Since the contract 0.5, as the next. */
    const uint32_t *wraps;
    size_t wraps_count;
    const uint32_t *unwraps;
    size_t unwraps_count;
    /* Whether your keys have what a key block says of them, and are used by it.
     * False: you are given no `header`. */
    bool headers;
    /* The MACs of a block cipher that you make. You are asked for no other. */
    const kmipkit_cipher_mac *cipher_macs;
    size_t cipher_macs_count;
    /* The methods with which you derive a key: KMIPKIT_DERIVE_. */
    const uint32_t *derives;
    size_t derives_count;
    /* The functions of the modes of NIST SP 800-108 among them. A mode that is not here
     * has both. */
    const kmipkit_derive_with *derives_with;
    size_t derives_with_count;
    /* The curves of your private keys, besides P-256, P-384 and P-521:
     * KMIPKIT_RECOMMENDED_CURVE_. You are asked for a key on no other. */
    const uint32_t *curves;
    size_t curves_count;
};

/* --- Keys ------------------------------------------------------------------ */

/* How the bytes of a material are protected. */
enum {
    /* They are the key. */
    KMIPKIT_FORM_CLEAR = 1
};

/* The secret bytes of a key, in the format of its class. */
struct kmipkit_material {
    size_t size;
    /* KMIPKIT_CLASS_ */
    uint32_t key_class;
    /* KMIPKIT_FORM_ */
    uint32_t form;
    kmipkit_bytes bytes;
};

/* An Optional Block of a key block: its two characters, and what it has. Since the
 * contract 0.5. */
typedef struct kmipkit_optional_block {
    const char *id;
    const char *data;
} kmipkit_optional_block;

/* What a key block says of its key, but for its algorithm: each as ASC X9.143
 * writes it. None of the texts is null. Since the contract 0.5. */
struct kmipkit_key_block_header {
    size_t size;
    /* Key Usage: two characters. */
    const char *usage;
    /* Mode of Use: one. */
    const char *mode_of_use;
    /* Key Version Number: two. "00": it has none. */
    const char *version_number;
    /* Exportability: "E", "N" or "S". */
    const char *exportability;
    /* But for the one that only fills. */
    const kmipkit_optional_block *optional_blocks;
    size_t optional_count;
};

/* How the check value of a key is made. */
enum {
    /* The key encrypts a block of zeros. */
    KMIPKIT_CHECK_ZEROS = 1,
    /* The CMAC of a block of zeros. */
    KMIPKIT_CHECK_CMAC = 2,
    /* The HMAC of no data, with the hash the key is for. */
    KMIPKIT_CHECK_HMAC = 3
};

/* What to create, or to keep. */
typedef struct kmipkit_new_key {
    size_t size;
    /* The identifier of the new object: the label of the key. */
    const char *id;
    kmipkit_key_spec spec;
    /* What it may be used for: bits of KMIPKIT_CRYPTOGRAPHIC_USAGE_MASK_ */
    uint32_t usage;
    /* False: you must never give the material of this key. In `unwrap_key` with
     * KMIPKIT_WRAP_AS_KEPT, true does not make a key leave: it leaves only if what is
     * kept says so. */
    bool extractable;
    /* What to keep, in `import_key`. Null in the others. */
    const kmipkit_material *material;
    /* How the client says it is going to use the key. None: it did not say.
     * Only for a backend that fixes it when it makes the key: in these ways, or
     * KMIPKIT_ERROR_UNSUPPORTED_PARAMETERS. With none, in the way your operator
     * wrote in the settings, or the same error. Since the contract 0.4. */
    const kmipkit_parameters *const *parameters;
    size_t parameters_count;
    /* What the key block of the key says of it, whole. Null: the client said
     * nothing of it. Since the contract 0.5. */
    const kmipkit_key_block_header *header;
} kmipkit_new_key;

/* What a key really is. */
struct kmipkit_facts {
    size_t size;
    kmipkit_key_spec spec;
    bool extractable;
    /* Of a private key, the public one: a SubjectPublicKeyInfo in DER. Always
     * there in the answer of `create_key_pair`. */
    kmipkit_bytes public_key;
    const kmipkit_digest *digests;
    size_t digest_count;
    /* The name of the key in the backend, for people. Null: none. */
    const char *backend_id;
    /* The attributes the backend stores for this key. */
    const kmipkit_attribute *kept;
    size_t kept_count;
    /* The only ways this key can be used in, if you fixed them when you made
     * it: each begins with KMIPKIT_INIT. None: you fixed none. Since the contract
     * 0.4. */
    const kmipkit_parameters *const *parameters;
    size_t parameters_count;
    /* Whether you would give it wrapped by another key. Since the contract 0.5, as
     * those below. */
    bool wrappable;
    /* What the key block of the key says of it: what you were asked for. You may
     * add an optional block to it, and say that the key is less exportable: "N" of a
     * private key, if you have no place for it. Null: it has none. */
    const kmipkit_key_block_header *header;
    /* Its check value, and how it was made: KMIPKIT_CHECK_. 0: you give none. */
    uint32_t check_method;
    kmipkit_bytes check_value;
    /* What tells this key from any other: the same for two keys of one algorithm with the same
     * bytes, whatever their objects, their headers and the moment. From 16 to 64 bytes: a digest,
     * or what the key makes of a constant, and never a check value. Of 3DES the parity does
     * not count, and K1 K2 is K1 K2 K1. If you derive with KMIPKIT_DERIVE_HASH, HMAC, HKDF, PBKDF2 or
     * a mode of SP 800-108 with an HMAC, it is one for all the algorithms. The server shows
     * it to nobody. Null: you cannot say it. */
    kmipkit_bytes fingerprint;
};

enum {
    KMIPKIT_CHANGE_ACTIVATE = 1,
    KMIPKIT_CHANGE_DEACTIVATE = 2,
    KMIPKIT_CHANGE_REVOKE = 3
};

typedef struct kmipkit_state_change {
    size_t size;
    /* KMIPKIT_CHANGE_. The rest is only of KMIPKIT_CHANGE_REVOKE. */
    uint32_t change;
    /* KMIPKIT_REVOCATION_REASON_CODE_ */
    uint32_t reason;
    /* In seconds since 1970-01-01 UTC. Null: nobody said. */
    const int64_t *compromised_at;
    /* Null: none. */
    const char *message;
} kmipkit_state_change;

typedef struct kmipkit_attribute_change {
    size_t size;
    /* The new values. Together they are all the values of each tag that is
     * here. */
    const kmipkit_attribute *set;
    size_t set_count;
    /* What to delete: KMIPKIT_TAG_ */
    const uint32_t *remove;
    size_t remove_count;
} kmipkit_attribute_change;

/* --- Use ------------------------------------------------------------------- */

enum {
    KMIPKIT_ENCRYPT = 1,
    KMIPKIT_DECRYPT = 2
};

/* Which piece of the data a request has. */
enum {
    /* All of it. */
    KMIPKIT_STEP_WHOLE = 1,
    /* The first one. Give KMIPKIT_GIVE_STREAM. */
    KMIPKIT_STEP_BEGIN = 2,
    /* One in the middle, with the `stream` you gave. Give another, or the
     * same. */
    KMIPKIT_STEP_CONTINUE = 3,
    /* The last one, with the `stream` you gave. */
    KMIPKIT_STEP_FINISH = 4
};

/* The KMIP Cryptographic Parameters. An enumeration that is not there is 0,
 * and a number or a Boolean a null pointer. */
struct kmipkit_parameters {
    size_t size;
    uint32_t block_cipher_mode;
    uint32_t padding_method;
    uint32_t hashing_algorithm;
    uint32_t key_role_type;
    uint32_t digital_signature_algorithm;
    uint32_t cryptographic_algorithm;
    const bool *random_iv;
    /* In bits. */
    const int32_t *iv_length;
    /* In bytes. */
    const int32_t *tag_length;
    const int32_t *fixed_field_length;
    const int32_t *invocation_field_length;
    const int32_t *counter_length;
    const int32_t *initial_counter_value;
    /* In bytes. */
    const int32_t *salt_length;
    uint32_t mask_generator;
    uint32_t mask_generator_hashing_algorithm;
    kmipkit_bytes p_source;
    const int32_t *trailer_field;
    uint32_t kem_algorithm;
    const bool *deterministic;
    kmipkit_bytes context_string;
    kmipkit_bytes input_key_material;
    const bool *internal;
    const bool *external_mu;
    kmipkit_bytes random;
};

typedef struct kmipkit_crypt {
    size_t size;
    /* KMIPKIT_ENCRYPT or KMIPKIT_DECRYPT */
    uint32_t direction;
    /* KMIPKIT_STEP_ */
    uint32_t step;
    kmipkit_bytes stream;
    const kmipkit_parameters *parameters;
    kmipkit_bytes data;
    /* With the first piece. Not there, and you encrypt: choose it, and give
     * KMIPKIT_GIVE_IV. */
    kmipkit_bytes iv;
    /* With the first piece. */
    kmipkit_bytes aad;
    /* The tag to verify, with the last piece. */
    kmipkit_bytes tag;
} kmipkit_crypt;

/* Of `sign` and `verify`. */
typedef struct kmipkit_sign {
    size_t size;
    /* KMIPKIT_STEP_ */
    uint32_t step;
    kmipkit_bytes stream;
    /* One that would change the signature and that you do not apply, such as
     * `context_string`, is KMIPKIT_UNSUPPORTED_PARAMETERS. */
    const kmipkit_parameters *parameters;
    /* The data to hash and sign; or its digest, if `is_digest`. If
     * `external_mu` is true in the parameters, the digest is the 64 bytes of
     * the mu of ML-DSA. */
    kmipkit_bytes data;
    bool is_digest;
    /* In `verify`, with every piece: a SubjectPublicKeyInfo in DER. */
    kmipkit_bytes public_key;
    /* In `verify`, with the last piece. */
    kmipkit_bytes signature;
} kmipkit_sign;

/* Of `mac` and `verify_mac`. */
typedef struct kmipkit_mac {
    size_t size;
    /* KMIPKIT_STEP_ */
    uint32_t step;
    kmipkit_bytes stream;
    /* With a `block_cipher_mode`, a MAC of `cipher_macs`: the `key_role_type` says
     * which of ISO/IEC 9797-1. The `tag_length` cuts it. */
    const kmipkit_parameters *parameters;
    kmipkit_bytes data;
    /* In `verify_mac`, with the last piece. Compare it in constant time. */
    kmipkit_bytes mac;
} kmipkit_mac;

/* Of `encapsulate` and `decapsulate`. Since the contract 0.3. */
typedef struct kmipkit_kem {
    size_t size;
    /* The new key that the secret is. */
    const kmipkit_new_key *secret;
    /* The `kem_algorithm`, and nothing more. */
    const kmipkit_parameters *parameters;
    /* In `encapsulate`: a SubjectPublicKeyInfo in DER. */
    kmipkit_bytes public_key;
    /* In `decapsulate`: what came from the other party. */
    kmipkit_bytes data;
} kmipkit_kem;

/* Of `wrap_key` and `unwrap_key`. Since the contract 0.5. */
typedef struct kmipkit_wrapping {
    size_t size;
    /* KMIPKIT_WRAP_ */
    uint32_t form;
    /* The key of the backend that wraps or unwraps: its identifier and its
     * reference. With KMIPKIT_WRAP_KEY_BLOCK and KMIPKIT_WRAP_PKCS8, and in
     * `unwrap_key` with KMIPKIT_WRAP_RSA too. */
    const char *wrapping_id;
    kmipkit_bytes wrapping_key;
    /* In `wrap_key` with KMIPKIT_WRAP_RSA: a SubjectPublicKeyInfo in DER. */
    kmipkit_bytes public_key;
    /* With KMIPKIT_WRAP_RSA: how, as in `crypt`. */
    const kmipkit_parameters *parameters;
    /* In `unwrap_key`: the wrapped key, and the new key it is. If the client did
     * not say what it is, its `spec` has a `key_class` and nothing more. */
    kmipkit_bytes wrapped;
    const kmipkit_new_key *new_key;
    /* In `wrap_key` with KMIPKIT_WRAP_KEY_BLOCK: the Mode of Use that the key block is to
     * say, one character, which is less than that of the key. NULL: that of the key. If
     * you cannot, KMIPKIT_UNSUPPORTED_PARAMETERS. */
    const char *mode_of_use;
} kmipkit_wrapping;

/* Of `derive_key`: the new key is the first bytes of what the method gives. Since the
 * contract 0.5.
 *
 * ENCRYPT          `data`, whole blocks and with no padding, encrypted with the base in
 *                  the `block_cipher_mode` ECB or CBC, with `iv`.
 * HASH             The hash of the base. No data.
 * HMAC             The HMAC of `data`.
 * COUNTER, FEEDBACK, DOUBLE_PIPELINE
 *                  `data` is the whole fixed input. The function is an HMAC with the
 *                  `hashing_algorithm`, or a CMAC if that is the `block_cipher_mode`.
 *                  The counter has 32 bits and goes before the data. FEEDBACK
 *                  may have an `iv`.
 * HKDF             `data` is the info, and may be empty. `salt` may be missing.
 * PBKDF2           `salt` and `iterations`. No data.
 * AGREE            The base is a private key on a curve, and `public_key` that of the
 *                  other party. The new key is all that they agree on.
 * DUKPT_INITIAL_KEY
 *                  `data` is the Key Serial Number, 10 bytes, or with AES the Initial
 *                  Key ID, 8 bytes.
 * EMV_CARD_KEY_    `data` is the account and its sequence number, two digits in a byte,
 *                  and an F at the end if they are odd.
 * EMV_SESSION_KEY  `data` is the diversification value, a block. */
typedef struct kmipkit_derivation {
    size_t size;
    /* KMIPKIT_DERIVE_ */
    uint32_t method;
    /* What to make. If the base was made to stay, so is this, whatever it says. */
    const kmipkit_new_key *new_key;
    /* The hash, the mode or the function. */
    const kmipkit_parameters *parameters;
    /* It may be the number of an account: do not write it anywhere. */
    kmipkit_bytes data;
    kmipkit_bytes iv;
    kmipkit_bytes salt;
    /* 0, but in PBKDF2. */
    uint32_t iterations;
    /* In AGREE: a SubjectPublicKeyInfo in DER. */
    kmipkit_bytes public_key;
} kmipkit_derivation;

/* A part of a key, which is a key of the backend. Since the contract 0.5. */
typedef struct kmipkit_key_part {
    const char *id;
    kmipkit_bytes key;
} kmipkit_key_part;

/* Of `join_key`: the new key is the exclusive or of its parts. Since the contract 0.5.
 *
 * The `version_number` of the header of a part says which one it is, from "c1" to "c9", and its
 * `usage` is 0: a part does nothing but to be joined and to leave in a key block. */
typedef struct kmipkit_joining {
    size_t size;
    const kmipkit_new_key *new_key;
    /* From 2 to 9: the first is "c1", the second "c2", and so on. */
    const kmipkit_key_part *parts;
    size_t parts_count;
} kmipkit_joining;

/* --- The table ------------------------------------------------------------- */

/* Each function returns KMIPKIT_OK or a KMIPKIT_ERROR_, but for `close` and
 * `health`. `id` is the identifier the server knows the key by, and `key` the
 * reference you made for it. One that is null is a call the plugin does not
 * have. */
typedef struct kmipkit_plugin {
    /* These four are KMIPKIT_PLUGIN_INIT. */
    size_t size;
    uint32_t abi;
    uint32_t contract_major;
    uint32_t contract_minor;

    /* The name never changes: the catalogue of a server remembers it. */
    const char *name;
    const char *vendor;
    const char *version;

    /* REQUIRED. */

    /* Leaves in `backend` whatever you want to receive in every call. If it
     * fails it leaves nothing open, and `close` is not called. */
    uint32_t (*open)(const kmipkit_config *config, kmipkit_call *call, void **backend);
    void (*close)(void *backend);
    /* Answers with `call->capabilities`. */
    uint32_t (*capabilities)(void *backend, kmipkit_call *call);
    /* Returns KMIPKIT_HEALTH_ */
    uint32_t (*health)(void *backend, kmipkit_call *call);
    /* Answers with `call->facts`. */
    uint32_t (*describe_key)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key);
    /* A key that is gone already is KMIPKIT_OK. */
    uint32_t (*destroy_key)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key);

    /* OPTIONAL, and each declared in the capabilities. */

    /* These two answer with `call->created`. */
    uint32_t (*create_key)(void *backend, kmipkit_call *call, const kmipkit_new_key *request);
    uint32_t (*import_key)(void *backend, kmipkit_call *call, const kmipkit_new_key *request);
    /* Answers with `call->material`. */
    uint32_t (*export_key)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key);
    uint32_t (*set_state)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                          const kmipkit_state_change *change);
    uint32_t (*set_attributes)(void *backend, kmipkit_call *call, const char *id,
                               kmipkit_bytes key, const kmipkit_attribute_change *change);
    /* Answers with KMIPKIT_GIVE_DATA, always, though it has no bytes; and with
     * KMIPKIT_GIVE_IV, KMIPKIT_GIVE_TAG and KMIPKIT_GIVE_STREAM. */
    uint32_t (*crypt)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                      const kmipkit_crypt *request);
    /* Answers with `call->created`: the private key, and the public one in its
     * facts. */
    uint32_t (*create_key_pair)(void *backend, kmipkit_call *call, const kmipkit_new_key *request);
    /* Answers with KMIPKIT_GIVE_SIGNATURE or KMIPKIT_GIVE_STREAM. */
    uint32_t (*sign)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                     const kmipkit_sign *request);
    /* Answers with `call->valid` or KMIPKIT_GIVE_STREAM. */
    uint32_t (*verify)(void *backend, kmipkit_call *call, const kmipkit_sign *request);
    /* Answers with KMIPKIT_GIVE_MAC or KMIPKIT_GIVE_STREAM. */
    uint32_t (*mac)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                    const kmipkit_mac *request);
    /* Answers with `call->valid` or KMIPKIT_GIVE_STREAM. */
    uint32_t (*verify_mac)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                           const kmipkit_mac *request);
    /* Answers with KMIPKIT_GIVE_DATA: exactly `length` bytes. */
    uint32_t (*random)(void *backend, kmipkit_call *call, uint32_t length);
    /* Answers with `call->found`, `limit` times at most, and with
     * KMIPKIT_GIVE_CURSOR if there are more. `after` is the cursor of the page
     * before, or is not there. */
    uint32_t (*list_keys)(void *backend, kmipkit_call *call, kmipkit_bytes after, uint32_t limit);
    /* Answers with `call->found`, once for each key with this label. */
    uint32_t (*find_key)(void *backend, kmipkit_call *call, const char *id);
    /* Answers with KMIPKIT_GIVE_KEY, or with nothing: the reference is the
     * current one. */
    uint32_t (*refresh_ref)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key);

    /* Since the contract 0.3. */

    /* Answers with `call->created`, which is the secret, and with
     * KMIPKIT_GIVE_DATA for the other party. */
    uint32_t (*encapsulate)(void *backend, kmipkit_call *call, const kmipkit_kem *request);
    /* Answers with `call->created`. `id` and `key` are of the private key. */
    uint32_t (*decapsulate)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                            const kmipkit_kem *request);

    /* Since the contract 0.5. */

    /* Answers with `call->wrapped`. `id` and `key` are of the key that is
     * wrapped. When the one that wraps is not there, the error is
     * KMIPKIT_ERROR_BAD_PARAMETERS: KMIPKIT_ERROR_KEY_NOT_FOUND is of the first. */
    uint32_t (*wrap_key)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                         const kmipkit_wrapping *request);
    /* Answers with `call->created`. What does not open is
     * KMIPKIT_ERROR_CRYPTO_FAILURE, with one detail whatever was wrong. */
    uint32_t (*unwrap_key)(void *backend, kmipkit_call *call, const kmipkit_wrapping *request);
    /* Answers with `call->created`. `id` and `key` are of the base. A new key that is longer
     * than what the method gives is KMIPKIT_ERROR_BAD_PARAMETERS, and so is one of 3DES
     * that has the same key of DES twice. */
    uint32_t (*derive_key)(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                           const kmipkit_derivation *request);
    /* Answers with `call->created`. The parts come in their order, "c1" first, and have the
     * algorithm, the length, the usage, the mode of use and the exportability of the new
     * key, whose version is "00" and which may have optional blocks of yours. If not, or if
     * you see that two have the same bytes or that the new key is of 3DES with the same key of DES
     * twice, KMIPKIT_ERROR_BAD_PARAMETERS, and nothing is made. If a part was made to stay, so
     * is the new key. */
    uint32_t (*join_key)(void *backend, kmipkit_call *call, const kmipkit_joining *request);
} kmipkit_plugin;

/* The first fields of the table: `{ KMIPKIT_PLUGIN_INIT, "acme", ... }` */
#define KMIPKIT_PLUGIN_INIT                                                                        \
    sizeof(kmipkit_plugin), KMIPKIT_PLUGIN_ABI, KMIPKIT_CONTRACT_MAJOR, KMIPKIT_CONTRACT_MINOR

/* What the library exports. The table is good for as long as the process
 * lives. */
KMIPKIT_EXPORT const kmipkit_plugin *kmipkit_plugin_entry(void);

#ifdef __cplusplus
}
#endif

#endif /* KMIPKIT_PLUGIN_H */
