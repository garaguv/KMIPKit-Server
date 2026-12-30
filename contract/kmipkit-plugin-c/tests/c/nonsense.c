/* SPDX-License-Identifier: Apache-2.0
 *
 * A library that gives what makes no sense, for tests/nonsense.rs. What it does
 * wrong is said by -DWRONG_TABLE when it is built, by the settings when it is
 * opened, and by the identifier of the key in a call.
 *
 * With -DOF_0_3 it is as one built with the header of the contract 0.3: its
 * structures end where those did, and what is after is no pointer. With -DOF_0_4,
 * that of the contract 0.4. */
#include "kmipkit_plugin.h"

/* The first field that such a header does not have. */
#ifdef OF_0_3
#define NEW_IN_FACTS parameters
#define NEW_IN_CAPABILITIES oaep
#define NEW_IN_KEY parameters
#endif
#ifdef OF_0_4
#define NEW_IN_FACTS wrappable
#define NEW_IN_CAPABILITIES wraps
#define NEW_IN_KEY header
#endif

#include <stddef.h>
#include <stdio.h>

static bool is(const char *id, const char *text) { return strcmp(id, text) == 0; }

static const uint8_t SOME[4] = {1, 2, 3, 4};
/* A text that does not end where one should. */
static char endless[70000];
static int is_open;

/* A structure of a header that is newer. */
typedef struct newer_facts {
    kmipkit_facts known;
    size_t more;
} newer_facts;

static void give(kmipkit_call *call, bool creates, const kmipkit_facts *facts)
{
    kmipkit_bytes key = {SOME, sizeof(SOME)};
    if (creates)
        call->created(call, key, facts);
    else
        call->facts(call, facts);
}

static uint32_t answer(kmipkit_call *call, const char *id, bool creates)
{
    newer_facts newer;
    kmipkit_facts *facts = &newer.known;
    kmipkit_digest digest = {KMIPKIT_HASHING_ALGORITHM_SHA_256, 0, {SOME, 4}};
    kmipkit_attribute attribute = {2, 1, {SOME, 4}};
    memset(&newer, 0, sizeof(newer));
    KMIPKIT_INIT(newer.known);
    facts->spec.key_class = KMIPKIT_CLASS_SYMMETRIC;
    facts->spec.length_bits = 8;
    facts->extractable = true;
#ifdef NEW_IN_FACTS
    facts->size = offsetof(kmipkit_facts, NEW_IN_FACTS);
    memset(&facts->NEW_IN_FACTS, 0x5a, sizeof(*facts) - facts->size);
#endif

    if (is(id, "ok, and no answer"))
        return KMIPKIT_OK;
    if (is(id, "null"))
        facts = NULL;
    if (is(id, "an error and an answer")) {
        give(call, creates, facts);
        return KMIPKIT_ERROR_UNAVAILABLE;
    }
    if (is(id, "an error that is none"))
        return 99;
    if (is(id, "an error with no text"))
        return KMIPKIT_ERROR_DENIED;
    if (is(id, "an error with a null text")) {
        call->detail(call, NULL);
        return KMIPKIT_ERROR_DENIED;
    }
    if (is(id, "an error with a text that is not one")) {
        call->detail(call, "\xff\xfe");
        return KMIPKIT_ERROR_DENIED;
    }
    if (is(id, "an error with a text that does not end")) {
        call->detail(call, endless);
        return KMIPKIT_ERROR_DENIED;
    }
    if (is(id, "twice"))
        give(call, creates, facts);
    if (is(id, "an answer of another call"))
        call->valid(call, true);
    if (is(id, "bytes of nothing"))
        call->bytes(call, 99, digest.value);
    if (is(id, "a stream that is too long"))
        call->bytes(call, KMIPKIT_GIVE_STREAM, (kmipkit_bytes){(uint8_t *)endless, 4097});
    if (is(id, "no size"))
        newer.known.size = 0;
    if (is(id, "a size that is too large"))
        newer.known.size = SIZE_MAX;
    if (is(id, "an older header"))
        newer.known.size = offsetof(kmipkit_facts, extractable);
    if (is(id, "a newer header"))
        newer.known.size = sizeof(newer);
    if (is(id, "a newer header, used")) {
        newer.known.size = sizeof(newer);
        newer.more = 1;
    }
    if (is(id, "a bool that is none"))
        memset(&newer.known.extractable, 7, 1);
    if (is(id, "a class that is none"))
        newer.known.spec.key_class = 9;
    if (is(id, "bytes at null"))
        newer.known.public_key.length = 5;
    if (is(id, "bytes that are too long")) {
        newer.known.public_key.data = SOME;
        newer.known.public_key.length = SIZE_MAX / 2;
    }
    if (is(id, "a text that is not one"))
        newer.known.backend_id = "\xff\xfe";
    if (is(id, "a text that does not end"))
        newer.known.backend_id = endless;
    if (is(id, "a list at null"))
        newer.known.digest_count = 1;
    if (is(id, "a list that is too long")) {
        newer.known.digests = &digest;
        newer.known.digest_count = SIZE_MAX / 2;
    }
    if (is(id, "a digest of no hash")) {
        digest.hashing_algorithm = 0;
        newer.known.digests = &digest;
        newer.known.digest_count = 1;
    }
    if (is(id, "an attribute that is not TTLV") || is(id, "an attribute of no KMIP") ||
        is(id, "an attribute with no bytes")) {
        if (is(id, "an attribute of no KMIP"))
            attribute.kmip_major = 9;
        if (is(id, "an attribute with no bytes"))
            attribute.ttlv.data = NULL, attribute.ttlv.length = 0;
        newer.known.kept = &attribute;
        newer.known.kept_count = 1;
    }
    if (is(id, "a way of use at null")) {
        static const kmipkit_parameters *const ways[] = {NULL};
        newer.known.parameters = ways;
        newer.known.parameters_count = 1;
    }
    kmipkit_key_block_header header;
    KMIPKIT_INIT(header);
    header.usage = "P0", header.mode_of_use = "E";
    header.version_number = "00", header.exportability = "N";
    if (is(id, "a header with no size"))
        header.size = 0;
    if (is(id, "a header with no usage"))
        header.usage = NULL;
    if (is(id, "a header of no key block"))
        header.usage = "PIN";
    if (strncmp(id, "a header ", 9) == 0)
        newer.known.header = &header;
    if (is(id, "a check value of no method"))
        newer.known.check_value = digest.value;
    if (is(id, "a method of no check value"))
        newer.known.check_method = KMIPKIT_CHECK_ZEROS;
    give(call, creates, facts);
    return KMIPKIT_OK;
}

static uint32_t open_it(const kmipkit_config *config, kmipkit_call *call, void **backend)
{
    static char settings[100];
    if (is_open) {
        call->detail(call, "it was not closed");
        return KMIPKIT_ERROR_INTERNAL;
    }
    snprintf(settings, sizeof(settings), "%s", config->settings);
    if (is(settings, "open: an error that is none"))
        return 99;
    if (is(settings, "open: refused")) {
        call->detail(call, "a wrong PIN");
        return KMIPKIT_ERROR_BAD_SETTINGS;
    }
    is_open = true;
    *backend = settings;
    if (is(settings, "open: an answer"))
        call->valid(call, true);
    return KMIPKIT_OK;
}

static void close_it(void *backend)
{
    (void)backend;
    is_open = false;
}

static uint32_t capabilities(void *backend, kmipkit_call *call)
{
    static const kmipkit_support supports[] = {
        {.call = KMIPKIT_CALL_CREATE_KEY}, {.call = KMIPKIT_CALL_EXPORT_KEY},
        {.call = KMIPKIT_CALL_VERIFY},     {.call = KMIPKIT_CALL_RANDOM},
        {.call = KMIPKIT_CALL_SIGN},       {.call = 99},
    };
    static const kmipkit_support shares[] = {
        {.call = KMIPKIT_CALL_ENCAPSULATE}, {.call = KMIPKIT_CALL_DECAPSULATE},
    };
    static const kmipkit_loaded loaded = {NULL, {0}};
    static const kmipkit_oaep oaep = {KMIPKIT_HASHING_ALGORITHM_SHA_256, 0, false};
    static const kmipkit_limit limit = {99, 1};
    static const uint32_t no_mode = 0;
    static const uint32_t no_form = 99;
    static const uint32_t no_method = 15;
    static const kmipkit_cipher_mac no_mac = {0, 0, 0};
    static const uint32_t no_tag = 5;
    static const char *const no_text = NULL;
    const char *wrong = backend;
    kmipkit_capabilities can;
    KMIPKIT_INIT(can);
    can.storage = KMIPKIT_STORAGE_RESIDENT;
    can.max_concurrent = 1;
    can.max_message_bytes = 16;
    can.supports = supports;
    can.supports_count = 5;
#ifdef NEW_IN_CAPABILITIES
    can.size = offsetof(kmipkit_capabilities, NEW_IN_CAPABILITIES);
    memset(&can.NEW_IN_CAPABILITIES, 0x5a, sizeof(can) - can.size);
#endif
    if (is(wrong, "no answer"))
        return KMIPKIT_OK;
    if (is(wrong, "an error"))
        return KMIPKIT_ERROR_UNAVAILABLE;
    if (is(wrong, "twice"))
        call->capabilities(call, &can);
    if (is(wrong, "storage"))
        can.storage = 0;
    if (is(wrong, "max_concurrent"))
        can.max_concurrent = 0;
    if (is(wrong, "max_message_bytes"))
        can.max_message_bytes = 0;
    if (is(wrong, "listing"))
        can.listing = 3;
    if (is(wrong, "destroy"))
        can.destroy = 2;
    if (is(wrong, "supports"))
        can.supports_count = 6;
    if (is(wrong, "shares"))
        can.supports = shares, can.supports_count = 2;
    if (is(wrong, "keeps"))
        can.keeps = &no_tag, can.keeps_count = 1;
    if (is(wrong, "understands"))
        can.understands = &no_text, can.understands_count = 1;
    if (is(wrong, "loaded"))
        can.loaded = &loaded, can.loaded_count = 1;
    if (is(wrong, "oaep"))
        can.oaep = &oaep, can.oaep_count = 1;
    if (is(wrong, "limits"))
        can.limits = &limit, can.limits_count = 1;
    if (is(wrong, "makes_iv"))
        can.makes_iv = &no_mode, can.makes_iv_count = 1;
    if (is(wrong, "identity"))
        can.identity = "\xff\xfe";
    if (is(wrong, "wraps"))
        can.wraps = &no_form, can.wraps_count = 1;
    if (is(wrong, "headers"))
        memset(&can.headers, 7, 1);
    if (is(wrong, "cipher_macs"))
        can.cipher_macs = &no_mac, can.cipher_macs_count = 1;
    if (is(wrong, "derives"))
        can.derives = &no_method, can.derives_count = 1;
    call->capabilities(call, is(wrong, "null") ? NULL : &can);
    return KMIPKIT_OK;
}

static uint32_t health(void *backend, kmipkit_call *call)
{
    static bool asked;
    (void)backend;
    if (!asked) {
        asked = true;
        return 99;
    }
    call->valid(call, true);
    return KMIPKIT_HEALTH_OK;
}

static uint32_t describe_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)backend, (void)key;
    return answer(call, id, false);
}

static uint32_t create_key(void *backend, kmipkit_call *call, const kmipkit_new_key *request)
{
    kmipkit_facts facts;
#ifdef NEW_IN_KEY
    /* All that it knows of the request. */
    kmipkit_new_key known;
    memset(&known, 0, sizeof(known));
    memcpy(&known, request, offsetof(kmipkit_new_key, NEW_IN_KEY));
    request = &known;
#endif
    (void)backend;
    KMIPKIT_INIT(facts);
    facts.spec = request->spec;
    if (is(request->id, "a reference that is empty")) {
        call->created(call, (kmipkit_bytes){SOME, 0}, &facts);
        return KMIPKIT_OK;
    }
    if (is(request->id, "a reference that is too long")) {
        call->created(call, (kmipkit_bytes){(uint8_t *)endless, 65537}, &facts);
        return KMIPKIT_OK;
    }
    return answer(call, request->id, true);
}

static uint32_t destroy_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)backend, (void)key;
    if (is(id, "twice"))
        call->scheduled(call, 1);
    call->scheduled(call, 1);
    return KMIPKIT_OK;
}

static uint32_t export_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    kmipkit_material material;
    (void)backend, (void)key;
    KMIPKIT_INIT(material);
    material.key_class = KMIPKIT_CLASS_SYMMETRIC;
    material.form = KMIPKIT_FORM_CLEAR;
    material.bytes.data = SOME;
    material.bytes.length = sizeof(SOME);
    if (is(id, "a form that is none"))
        material.form = 0;
    if (is(id, "more than it said"))
        material.bytes.length = 17;
    if (is(id, "nothing"))
        material.bytes.data = NULL, material.bytes.length = 0;
    call->material(call, &material);
    return KMIPKIT_OK;
}

static uint32_t sign(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                     const kmipkit_sign *request)
{
    (void)backend, (void)id, (void)key, (void)request;
    /* One or the other. */
    call->bytes(call, KMIPKIT_GIVE_SIGNATURE, key);
    call->bytes(call, KMIPKIT_GIVE_STREAM, key);
    return KMIPKIT_OK;
}

static uint32_t verify(void *backend, kmipkit_call *call, const kmipkit_sign *request)
{
    /* As a `bool` of a library that was built wrong. */
    void (*valid)(kmipkit_call *, uint8_t);
    (void)backend, (void)request;
    memcpy(&valid, &call->valid, sizeof(valid));
    valid(call, 7);
    return KMIPKIT_OK;
}

static uint32_t give_random(void *backend, kmipkit_call *call, uint32_t length)
{
    (void)backend;
    call->bytes(call, KMIPKIT_GIVE_DATA, (kmipkit_bytes){NULL, length});
    return KMIPKIT_OK;
}

typedef struct newer_table {
    kmipkit_plugin known;
    void (*more)(void);
} newer_table;

#ifndef NO_ENTRY
const kmipkit_plugin *kmipkit_plugin_entry(void)
{
    static newer_table table = {
        .known = {
            KMIPKIT_PLUGIN_INIT,
            .name = "nonsense",
            .vendor = "Acme",
            .version = "1",
            .open = open_it,
            .close = close_it,
            .capabilities = capabilities,
            .health = health,
            .describe_key = describe_key,
            .destroy_key = destroy_key,
            .create_key = create_key,
            .export_key = export_key,
            .sign = sign,
            .verify = verify,
            .random = give_random,
        },
    };
    memset(endless, 'a', sizeof(endless) - 1);
#ifdef WRONG_TABLE
    WRONG_TABLE;
#endif
    return &table.known;
}
#endif
