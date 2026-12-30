/* SPDX-License-Identifier: Apache-2.0
 *
 * Looks at every field it is given and gives every field there is, for
 * tests/library.rs, which has the same values. Of each call there are two: with
 * the identifier "all" everything is there, and with "none" nothing that may
 * not be. */
#include "kmipkit_plugin.h"

#include <stdio.h>

#define CHECK(right)                                                                               \
    do {                                                                                           \
        if (!(right)) {                                                                            \
            char text[200];                                                                        \
            snprintf(text, sizeof(text), "line %d: %s", __LINE__, #right);                         \
            call->detail(call, text);                                                              \
            return KMIPKIT_ERROR_INTERNAL;                                                         \
        }                                                                                          \
    } while (0)

static bool same(kmipkit_bytes bytes, const char *text)
{
    return bytes.data != NULL && bytes.length == strlen(text) &&
           memcmp(bytes.data, text, bytes.length) == 0;
}

static kmipkit_bytes give(const char *text)
{
    kmipkit_bytes bytes = {(const uint8_t *)text, strlen(text)};
    return bytes;
}

static bool filled(const uint8_t *bytes, uint8_t with, size_t length)
{
    for (size_t at = 0; at < length; at++)
        if (bytes[at] != with)
            return false;
    return true;
}

static bool is(const char *id, const char *text) { return strcmp(id, text) == 0; }

/* --- What is given --------------------------------------------------------- */

static uint32_t context_is_right(kmipkit_call *call, bool all)
{
    const kmipkit_context *context = call->context;
    CHECK(call->size == sizeof(kmipkit_call));
    CHECK(context->size == sizeof(kmipkit_context));
    CHECK(KMIPKIT_HAS(context, must_count));
    CHECK(filled(context->request, 7, 16));
    CHECK(call->remaining_ms(call) > 3500000 && call->remaining_ms(call) <= 3600000);
    if (!all) {
        CHECK(is(context->tenant, "default"));
        CHECK(context->client == NULL && context->must_count == 0);
        return KMIPKIT_OK;
    }
    CHECK(is(context->tenant, "tenant \xc3\xb1"));
    CHECK(context->must_count == 2 && is(context->must[0], "f1") && is(context->must[1], "f2"));
    const kmipkit_client *client = context->client;
    CHECK(client->size == sizeof(kmipkit_client));
    CHECK(is(client->name, "app") && is(client->subject, "CN=app") && is(client->issuer, "CN=ca"));
    CHECK(filled(client->certificate_sha256, 9, 32));
    CHECK(is(client->username, "user"));
    return KMIPKIT_OK;
}

/* The context, the identifier and the reference. */
#define CHECK_KEY()                                                                                \
    bool all = is(id, "all");                                                                      \
    CHECK(all || is(id, "none"));                                                                  \
    CHECK(same(key, "key"));                                                                       \
    if (context_is_right(call, all) != KMIPKIT_OK)                                                 \
        return KMIPKIT_ERROR_INTERNAL

static uint32_t parameters_are_right(kmipkit_call *call, const kmipkit_parameters *is, bool all)
{
    CHECK(is->size == sizeof(kmipkit_parameters));
    if (!all) {
        CHECK(!is->block_cipher_mode && !is->padding_method && !is->hashing_algorithm);
        CHECK(!is->key_role_type && !is->digital_signature_algorithm);
        CHECK(!is->cryptographic_algorithm && !is->random_iv && !is->iv_length);
        CHECK(!is->tag_length && !is->fixed_field_length && !is->invocation_field_length);
        CHECK(!is->counter_length && !is->initial_counter_value && !is->salt_length);
        CHECK(!is->mask_generator && !is->mask_generator_hashing_algorithm);
        CHECK(!is->p_source.data && !is->trailer_field && !is->kem_algorithm);
        CHECK(!is->deterministic && !is->context_string.data && !is->input_key_material.data);
        CHECK(!is->internal && !is->external_mu && !is->random.data);
        return KMIPKIT_OK;
    }
    CHECK(is->block_cipher_mode == KMIPKIT_BLOCK_CIPHER_MODE_GCM);
    CHECK(is->padding_method == KMIPKIT_PADDING_METHOD_OAEP);
    CHECK(is->hashing_algorithm == KMIPKIT_HASHING_ALGORITHM_SHA_256);
    CHECK(is->key_role_type == KMIPKIT_KEY_ROLE_TYPE_CVK);
    CHECK(is->digital_signature_algorithm == 0x12345);
    CHECK(is->cryptographic_algorithm == KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES);
    CHECK(*is->random_iv == true);
    CHECK(*is->iv_length == 1 && *is->tag_length == 2 && *is->fixed_field_length == 3);
    CHECK(*is->invocation_field_length == 4 && *is->counter_length == 5);
    CHECK(*is->initial_counter_value == -6 && *is->salt_length == 0);
    CHECK(is->mask_generator == KMIPKIT_MASK_GENERATOR_MGF1);
    CHECK(is->mask_generator_hashing_algorithm == KMIPKIT_HASHING_ALGORITHM_SHA_512);
    CHECK(same(is->p_source, "p source"));
    CHECK(*is->trailer_field == 8);
    CHECK(is->kem_algorithm == 0x54321);
    CHECK(*is->deterministic == false);
    CHECK(same(is->context_string, "context"));
    CHECK(same(is->input_key_material, "ikm"));
    CHECK(*is->internal == true && *is->external_mu == false);
    CHECK(same(is->random, "random"));
    return KMIPKIT_OK;
}

#define CHECK_PARAMETERS()                                                                         \
    if (parameters_are_right(call, request->parameters, all) != KMIPKIT_OK)                        \
    return KMIPKIT_ERROR_INTERNAL

/* --- What it gives --------------------------------------------------------- */

static const kmipkit_parameters no_parameter = {.size = sizeof(kmipkit_parameters)};

/* The same that `parameters_are_right` looks for. */
static const kmipkit_parameters *every_parameter(void)
{
    static const bool yes = true, no = false;
    static const int32_t numbers[] = {1, 2, 3, 4, 5, -6, 0, 8};
    static kmipkit_parameters it;
    KMIPKIT_INIT(it);
    it.block_cipher_mode = KMIPKIT_BLOCK_CIPHER_MODE_GCM;
    it.padding_method = KMIPKIT_PADDING_METHOD_OAEP;
    it.hashing_algorithm = KMIPKIT_HASHING_ALGORITHM_SHA_256;
    it.key_role_type = KMIPKIT_KEY_ROLE_TYPE_CVK;
    it.digital_signature_algorithm = 0x12345;
    it.cryptographic_algorithm = KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES;
    it.random_iv = &yes;
    it.iv_length = &numbers[0];
    it.tag_length = &numbers[1];
    it.fixed_field_length = &numbers[2];
    it.invocation_field_length = &numbers[3];
    it.counter_length = &numbers[4];
    it.initial_counter_value = &numbers[5];
    it.salt_length = &numbers[6];
    it.mask_generator = KMIPKIT_MASK_GENERATOR_MGF1;
    it.mask_generator_hashing_algorithm = KMIPKIT_HASHING_ALGORITHM_SHA_512;
    it.p_source = give("p source");
    it.trailer_field = &numbers[7];
    it.kem_algorithm = 0x54321;
    it.deterministic = &no;
    it.context_string = give("context");
    it.input_key_material = give("ikm");
    it.internal = &yes;
    it.external_mu = &no;
    it.random = give("random");
    return &it;
}

static const kmipkit_optional_block BLOCKS[] = {{"KS", "FFFF"}, {"TS", ""}};
static const kmipkit_key_block_header HEADER = {
    .size = sizeof(kmipkit_key_block_header),
    .usage = "P0",
    .mode_of_use = "E",
    .version_number = "12",
    .exportability = "S",
    .optional_blocks = BLOCKS,
    .optional_count = 2,
};

static uint32_t header_is_right(kmipkit_call *call, const kmipkit_key_block_header *header)
{
    CHECK(header->size == sizeof(kmipkit_key_block_header));
    CHECK(is(header->usage, "P0") && is(header->mode_of_use, "E"));
    CHECK(is(header->version_number, "12") && is(header->exportability, "S"));
    CHECK(header->optional_count == 2);
    for (int at = 0; at < 2; at++) {
        CHECK(is(header->optional_blocks[at].id, BLOCKS[at].id));
        CHECK(is(header->optional_blocks[at].data, BLOCKS[at].data));
    }
    return KMIPKIT_OK;
}

static const uint8_t ACTIVE[16] = {0x42, 0x00, 0x8D, 0x05, 0, 0, 0, 4, 0, 0, 0, 2};

/* `then` with the facts of the example: with everything, or with nothing. */
#define WITH_FACTS(all, then)                                                                      \
    do {                                                                                           \
        kmipkit_facts facts;                                                                       \
        const kmipkit_digest digests[] = {                                                         \
            {KMIPKIT_HASHING_ALGORITHM_SHA_256, KMIPKIT_KEY_FORMAT_TYPE_RAW, give("digest")},      \
            {KMIPKIT_HASHING_ALGORITHM_SHA_1, 0, {NULL, 0}},                                       \
        };                                                                                         \
        const kmipkit_attribute kept[] = {{2, 1, {ACTIVE, sizeof(ACTIVE)}}};                       \
        const kmipkit_parameters *const ways[] = {every_parameter(), &no_parameter};               \
        KMIPKIT_INIT(facts);                                                                       \
        facts.spec.key_class = KMIPKIT_CLASS_SYMMETRIC;                                            \
        facts.spec.length_bits = 8;                                                                \
        if (all) {                                                                                 \
            facts.spec.key_class = KMIPKIT_CLASS_PRIVATE;                                          \
            facts.spec.algorithm = KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_EC;                             \
            facts.spec.length_bits = 256;                                                          \
            facts.spec.curve = KMIPKIT_RECOMMENDED_CURVE_P_256;                                    \
            facts.extractable = true;                                                              \
            facts.public_key = give("public");                                                     \
            facts.digests = digests;                                                               \
            facts.digest_count = 2;                                                                \
            facts.backend_id = "slot \xc3\xb1";                                                    \
            facts.kept = kept;                                                                     \
            facts.kept_count = 1;                                                                  \
            facts.parameters = ways;                                                               \
            facts.parameters_count = 2;                                                            \
            facts.wrappable = true;                                                                \
            facts.header = &HEADER;                                                                \
            facts.check_method = KMIPKIT_CHECK_CMAC;                                               \
            facts.check_value = give("kcv");                                                       \
            facts.fingerprint = give("sixteen bytes...");                                          \
        }                                                                                          \
        then;                                                                                      \
    } while (0)

/* --- The calls ------------------------------------------------------------- */

static int backend_of_this = 42;

static uint32_t open_it(const kmipkit_config *config, kmipkit_call *call, void **backend)
{
    CHECK(config->size == sizeof(kmipkit_config));
    CHECK(is(config->settings, "{\"a\": \"\xc3\xb1\"}"));
    CHECK(config->contract_major == KMIPKIT_CONTRACT_MAJOR);
    CHECK(config->contract_minor == KMIPKIT_CONTRACT_MINOR);
    CHECK(config->understands_count == 1 && is(config->understands[0], "core"));
    CHECK(call->context == NULL && call->remaining_ms(call) == UINT32_MAX);
    *backend = &backend_of_this;
    return KMIPKIT_OK;
}

static void close_it(void *backend) { (void)backend; }

static uint32_t capabilities(void *backend, kmipkit_call *call)
{
    static const char *const understands[] = {"f1", "f2"};
    static const uint32_t keeps[] = {KMIPKIT_TAG_STATE, KMIPKIT_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                     KMIPKIT_TAG_CONTACT_INFORMATION};
    static const uint32_t lengths[] = {128, 256};
    static const kmipkit_oaep oaep[] = {
        {KMIPKIT_HASHING_ALGORITHM_SHA_256, KMIPKIT_HASHING_ALGORITHM_SHA_1, false},
        {KMIPKIT_HASHING_ALGORITHM_SHA_512, 0x12345, true},
    };
    static const kmipkit_limit limits[] = {{KMIPKIT_CALL_DECAPSULATE, 1024},
                                           {KMIPKIT_CALL_RANDOM, 4095}};
    static const uint32_t makes_iv[] = {KMIPKIT_BLOCK_CIPHER_MODE_CCM, 0x12345};
    static const uint32_t derives[] = {KMIPKIT_DERIVE_PBKDF2, KMIPKIT_DERIVE_AGREE,
                                       KMIPKIT_DERIVE_EMV_SESSION_KEY};
    static const kmipkit_derive_with derives_with[] = {
        {KMIPKIT_DERIVE_COUNTER, KMIPKIT_FUNCTION_CMAC}};
    static const uint32_t curves[] = {KMIPKIT_RECOMMENDED_CURVE_SECP256K1, 0x12345};
    static const kmipkit_cipher_mac cipher_macs[] = {
        {KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES, KMIPKIT_BLOCK_CIPHER_MODE_CMAC, 0},
        {KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_3DES, KMIPKIT_BLOCK_CIPHER_MODE_CBC_MAC,
         KMIPKIT_KEY_ROLE_TYPE_MAC97973},
        /* No MAC, but what the test asks for with every parameter. */
        {KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES, KMIPKIT_BLOCK_CIPHER_MODE_GCM,
         KMIPKIT_KEY_ROLE_TYPE_CVK}};
    static const uint32_t wraps[] = {KMIPKIT_WRAP_KEY_BLOCK, KMIPKIT_WRAP_RSA,
                                     KMIPKIT_WRAP_AS_KEPT, KMIPKIT_WRAP_PKCS8};
    kmipkit_support supports[19];
    kmipkit_loaded loaded = {"/lib/acme.so", {0}};
    kmipkit_capabilities can;
    CHECK(backend == &backend_of_this);
    memset(supports, 0, sizeof(supports));
    for (uint32_t at = 0; at < 19; at++)
        supports[at].call = at + 1;
    supports[0].key_class = KMIPKIT_CLASS_SYMMETRIC;
    supports[0].algorithm = KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES;
    supports[0].lengths = lengths;
    supports[0].length_count = 2;
    memset(loaded.sha256, 3, 32);
    KMIPKIT_INIT(can);
    can.understands = understands;
    can.understands_count = 2;
    can.storage = KMIPKIT_STORAGE_IN_REFERENCE;
    can.protection = KMIPKIT_PROTECTION_STORAGE_MASK_HARDWARE;
    can.max_concurrent = 3;
    can.max_message_bytes = 4096;
    can.labels = true;
    can.listing = KMIPKIT_LISTING_SINCE;
    can.keeps = keeps;
    can.keeps_count = 3;
    can.destroy = KMIPKIT_DESTROY_SCHEDULED;
    can.supports = supports;
    can.supports_count = 19;
    can.loaded = &loaded;
    can.loaded_count = 1;
    can.oaep = oaep;
    can.oaep_count = 2;
    can.limits = limits;
    can.limits_count = 2;
    can.makes_iv = makes_iv;
    can.makes_iv_count = 2;
    can.identity = "cluster \xc3\xb1";
    can.wraps = wraps;
    can.wraps_count = 4;
    can.unwraps = wraps;
    can.unwraps_count = 4;
    can.headers = true;
    can.cipher_macs = cipher_macs;
    can.cipher_macs_count = 3;
    can.derives = derives;
    can.derives_count = 3;
    can.curves = curves;
    can.curves_count = 2;
    can.derives_with = derives_with;
    can.derives_with_count = 1;
    call->capabilities(call, &can);
    return KMIPKIT_OK;
}

static uint32_t health(void *backend, kmipkit_call *call)
{
    static uint32_t next = KMIPKIT_HEALTH_OK;
    CHECK(backend == &backend_of_this && call->context == NULL);
    CHECK(call->remaining_ms(call) <= 3600000);
    call->detail(call, "how it is");
    return next++;
}

static uint32_t describe_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    CHECK(backend == &backend_of_this);
    CHECK_KEY();
    WITH_FACTS(all, call->facts(call, &facts));
    return KMIPKIT_OK;
}

static uint32_t destroy_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)backend;
    CHECK_KEY();
    if (all)
        call->scheduled(call, -1234567890123);
    return KMIPKIT_OK;
}

static uint32_t new_key(kmipkit_call *call, const kmipkit_new_key *request, bool all)
{
    if (context_is_right(call, all) != KMIPKIT_OK)
        return KMIPKIT_ERROR_INTERNAL;
    CHECK(request->size == sizeof(kmipkit_new_key));
    if (all) {
        CHECK(request->spec.key_class == KMIPKIT_CLASS_PRIVATE);
        CHECK(request->spec.algorithm == KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_EC);
        CHECK(request->spec.length_bits == 256);
        CHECK(request->spec.curve == KMIPKIT_RECOMMENDED_CURVE_P_256);
        CHECK(request->usage == (KMIPKIT_CRYPTOGRAPHIC_USAGE_MASK_SIGN |
                                 KMIPKIT_CRYPTOGRAPHIC_USAGE_MASK_VERIFY));
        CHECK(request->extractable);
        CHECK(request->parameters_count == 2);
        for (int at = 0; at < 2; at++)
            if (parameters_are_right(call, request->parameters[at], at == 0) != KMIPKIT_OK)
                return KMIPKIT_ERROR_INTERNAL;
        if (header_is_right(call, request->header) != KMIPKIT_OK)
            return KMIPKIT_ERROR_INTERNAL;
    } else {
        CHECK(request->parameters_count == 0 && request->header == NULL);
        CHECK(request->spec.key_class == KMIPKIT_CLASS_OPAQUE);
        CHECK(request->spec.algorithm == 0 && request->spec.curve == 0);
        CHECK(request->spec.length_bits == 8 && request->usage == 0 && !request->extractable);
    }
    WITH_FACTS(all, call->created(call, give("new"), &facts));
    return KMIPKIT_OK;
}

static uint32_t create_key(void *backend, kmipkit_call *call, const kmipkit_new_key *request)
{
    (void)backend;
    CHECK(request->material == NULL);
    return new_key(call, request, is(request->id, "all"));
}

static uint32_t import_key(void *backend, kmipkit_call *call, const kmipkit_new_key *request)
{
    (void)backend;
    bool all = is(request->id, "all");
    const kmipkit_material *material = request->material;
    CHECK(material->size == sizeof(kmipkit_material));
    CHECK(material->key_class == (all ? KMIPKIT_CLASS_PRIVATE : KMIPKIT_CLASS_OPAQUE));
    CHECK(material->form == KMIPKIT_FORM_CLEAR);
    CHECK(same(material->bytes, all ? "material" : ""));
    return new_key(call, request, all);
}

static uint32_t export_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    kmipkit_material material;
    (void)backend;
    CHECK_KEY();
    KMIPKIT_INIT(material);
    material.key_class = all ? KMIPKIT_CLASS_SECRET_DATA : KMIPKIT_CLASS_SYMMETRIC;
    material.form = KMIPKIT_FORM_CLEAR;
    material.bytes = give(all ? "material" : "");
    call->material(call, &material);
    return KMIPKIT_OK;
}

static uint32_t set_state(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                          const kmipkit_state_change *change)
{
    static uint32_t next = KMIPKIT_CHANGE_ACTIVATE;
    (void)backend;
    CHECK_KEY();
    CHECK(change->size == sizeof(kmipkit_state_change));
    if (all) {
        CHECK(change->change == KMIPKIT_CHANGE_REVOKE);
        CHECK(change->reason == KMIPKIT_REVOCATION_REASON_CODE_KEY_COMPROMISE);
        CHECK(*change->compromised_at == -5 && is(change->message, "why"));
        return KMIPKIT_OK;
    }
    CHECK(change->change == next++);
    CHECK(change->compromised_at == NULL && change->message == NULL);
    return KMIPKIT_OK;
}

static uint32_t set_attributes(void *backend, kmipkit_call *call, const char *id,
                               kmipkit_bytes key, const kmipkit_attribute_change *change)
{
    static const uint8_t usage[16] = {0x42, 0x00, 0x2C, 0x02, 0, 0, 0, 4, 0, 0, 0, 0x0C};
    (void)backend;
    CHECK_KEY();
    CHECK(change->size == sizeof(kmipkit_attribute_change));
    if (!all) {
        CHECK(change->set_count == 0 && change->remove_count == 0);
        return KMIPKIT_OK;
    }
    CHECK(change->set_count == 1 && change->remove_count == 1);
    CHECK(change->set[0].kmip_major == 2 && change->set[0].kmip_minor == 1);
    CHECK(change->set[0].ttlv.length == 16 && memcmp(change->set[0].ttlv.data, usage, 16) == 0);
    CHECK(change->remove[0] == KMIPKIT_TAG_CONTACT_INFORMATION);
    return KMIPKIT_OK;
}

static uint32_t crypt_data(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                           const kmipkit_crypt *request)
{
    (void)backend;
    CHECK_KEY();
    CHECK_PARAMETERS();
    CHECK(request->size == sizeof(kmipkit_crypt));
    if (!all) {
        CHECK(request->direction == KMIPKIT_ENCRYPT && request->step == KMIPKIT_STEP_WHOLE);
        CHECK(request->stream.data == NULL && request->iv.data == NULL);
        CHECK(request->tag.data == NULL && same(request->data, ""));
        /* It is there, and has no bytes. */
        CHECK(same(request->aad, ""));
        call->bytes(call, KMIPKIT_GIVE_DATA, give(""));
        return KMIPKIT_OK;
    }
    CHECK(request->direction == KMIPKIT_DECRYPT && request->step == KMIPKIT_STEP_CONTINUE);
    CHECK(same(request->stream, "stream") && same(request->data, "data"));
    CHECK(same(request->iv, "iv") && same(request->aad, "aad") && same(request->tag, "tag"));
    call->bytes(call, KMIPKIT_GIVE_DATA, give("DATA"));
    call->bytes(call, KMIPKIT_GIVE_IV, give("IV"));
    call->bytes(call, KMIPKIT_GIVE_TAG, give("TAG"));
    call->bytes(call, KMIPKIT_GIVE_STREAM, give("STREAM"));
    return KMIPKIT_OK;
}

static uint32_t create_key_pair(void *backend, kmipkit_call *call, const kmipkit_new_key *request)
{
    return create_key(backend, call, request);
}

static uint32_t sign(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                     const kmipkit_sign *request)
{
    (void)backend;
    CHECK_KEY();
    CHECK_PARAMETERS();
    CHECK(request->size == sizeof(kmipkit_sign));
    CHECK(request->public_key.data == NULL && request->signature.data == NULL);
    CHECK(same(request->data, "data") && request->is_digest == !all);
    if (all) {
        CHECK(request->step == KMIPKIT_STEP_BEGIN && request->stream.data == NULL);
        call->bytes(call, KMIPKIT_GIVE_STREAM, give("STREAM"));
    } else {
        CHECK(request->step == KMIPKIT_STEP_WHOLE);
        call->bytes(call, KMIPKIT_GIVE_SIGNATURE, give("SIGNATURE"));
    }
    return KMIPKIT_OK;
}

static uint32_t verify(void *backend, kmipkit_call *call, const kmipkit_sign *request)
{
    bool all = request->signature.data != NULL;
    (void)backend;
    if (context_is_right(call, all) != KMIPKIT_OK)
        return KMIPKIT_ERROR_INTERNAL;
    CHECK_PARAMETERS();
    CHECK(same(request->public_key, "public") && same(request->data, "data"));
    CHECK(!request->is_digest);
    if (all) {
        CHECK(request->step == KMIPKIT_STEP_FINISH && same(request->stream, "stream"));
        CHECK(same(request->signature, "signature"));
        call->valid(call, true);
    } else {
        CHECK(request->step == KMIPKIT_STEP_BEGIN);
        call->bytes(call, KMIPKIT_GIVE_STREAM, give("STREAM"));
    }
    return KMIPKIT_OK;
}

static uint32_t mac(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                    const kmipkit_mac *request)
{
    (void)backend;
    CHECK_KEY();
    CHECK_PARAMETERS();
    CHECK(request->size == sizeof(kmipkit_mac));
    CHECK(request->mac.data == NULL && same(request->data, "data"));
    if (all) {
        CHECK(request->step == KMIPKIT_STEP_CONTINUE && same(request->stream, "stream"));
        call->bytes(call, KMIPKIT_GIVE_STREAM, give("STREAM"));
    } else {
        CHECK(request->step == KMIPKIT_STEP_WHOLE);
        call->bytes(call, KMIPKIT_GIVE_MAC, give("MAC"));
    }
    return KMIPKIT_OK;
}

static uint32_t verify_mac(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                           const kmipkit_mac *request)
{
    (void)backend;
    CHECK_KEY();
    CHECK_PARAMETERS();
    CHECK(same(request->data, "data"));
    if (all) {
        CHECK(request->step == KMIPKIT_STEP_FINISH && same(request->stream, "stream"));
        CHECK(same(request->mac, "mac"));
        call->valid(call, false);
    } else {
        CHECK(request->step == KMIPKIT_STEP_BEGIN && request->mac.data == NULL);
        call->bytes(call, KMIPKIT_GIVE_STREAM, give("STREAM"));
    }
    return KMIPKIT_OK;
}

static uint32_t give_random(void *backend, kmipkit_call *call, uint32_t length)
{
    (void)backend;
    CHECK(length == 6);
    call->bytes(call, KMIPKIT_GIVE_DATA, give("RANDOM"));
    return KMIPKIT_OK;
}

static uint32_t list_keys(void *backend, kmipkit_call *call, kmipkit_bytes after, uint32_t limit)
{
    (void)backend;
    CHECK(limit == 5);
    if (after.data == NULL) {
        WITH_FACTS(true, call->found(call, give("one"), "label", &facts));
        WITH_FACTS(false, call->found(call, give("two"), NULL, &facts));
        call->bytes(call, KMIPKIT_GIVE_CURSOR, give("cursor"));
    } else {
        CHECK(same(after, "cursor"));
    }
    return KMIPKIT_OK;
}

static uint32_t find_key(void *backend, kmipkit_call *call, const char *id)
{
    (void)backend;
    if (is(id, "all")) {
        WITH_FACTS(true, call->found(call, give("one"), id, &facts));
        WITH_FACTS(false, call->found(call, give("two"), id, &facts));
    }
    return KMIPKIT_OK;
}

static uint32_t refresh_ref(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)backend;
    CHECK_KEY();
    if (all)
        call->bytes(call, KMIPKIT_GIVE_KEY, give("newer"));
    return KMIPKIT_OK;
}

static uint32_t encapsulate(void *backend, kmipkit_call *call, const kmipkit_kem *request)
{
    bool all = is(request->secret->id, "all");
    CHECK(request->size == sizeof(kmipkit_kem));
    CHECK_PARAMETERS();
    CHECK(same(request->public_key, all ? "public" : "") && request->data.data == NULL);
    call->bytes(call, KMIPKIT_GIVE_DATA, give("DATA"));
    return create_key(backend, call, request->secret);
}

static uint32_t decapsulate(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                            const kmipkit_kem *request)
{
    CHECK_KEY();
    CHECK(request->size == sizeof(kmipkit_kem));
    CHECK_PARAMETERS();
    CHECK(same(request->data, all ? "data" : "") && request->public_key.data == NULL);
    return create_key(backend, call, request->secret);
}

/* The key that wraps is there or not as the form asks. */
static uint32_t wrapping_is_right(kmipkit_call *call, const kmipkit_wrapping *request, bool unwraps)
{
    bool rsa = request->form == KMIPKIT_WRAP_RSA;
    CHECK(request->size == sizeof(kmipkit_wrapping));
    bool symmetric =
        request->form == KMIPKIT_WRAP_KEY_BLOCK || request->form == KMIPKIT_WRAP_PKCS8;
    CHECK(rsa || symmetric || request->form == KMIPKIT_WRAP_AS_KEPT);
    if (symmetric || (rsa && unwraps))
        CHECK(is(request->wrapping_id, "kek") && same(request->wrapping_key, "KEK"));
    else
        CHECK(request->wrapping_id == NULL && request->wrapping_key.data == NULL);
    if (rsa && !unwraps)
        CHECK(same(request->public_key, "public"));
    else
        CHECK(request->public_key.data == NULL);
    if (rsa)
        return parameters_are_right(call, request->parameters, true);
    CHECK(request->parameters == NULL);
    return KMIPKIT_OK;
}

static uint32_t wrap_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                         const kmipkit_wrapping *request)
{
    (void)backend;
    CHECK_KEY();
    if (wrapping_is_right(call, request, false) != KMIPKIT_OK)
        return KMIPKIT_ERROR_INTERNAL;
    CHECK(request->wrapped.data == NULL && request->new_key == NULL);
    if (request->form == KMIPKIT_WRAP_KEY_BLOCK)
        CHECK(is(request->mode_of_use, "E"));
    else
        CHECK(request->mode_of_use == NULL);
    call->wrapped(call, give("WRAPPED"), all ? &HEADER : NULL);
    return KMIPKIT_OK;
}

static uint32_t unwrap_key(void *backend, kmipkit_call *call, const kmipkit_wrapping *request)
{
    if (wrapping_is_right(call, request, true) != KMIPKIT_OK)
        return KMIPKIT_ERROR_INTERNAL;
    CHECK(same(request->wrapped, "wrapped"));
    if (request->new_key->spec.length_bits == 0) {
        /* The client did not say what the key is. */
        CHECK(is(request->new_key->id, "unsaid") && request->new_key->spec.algorithm == 0);
        CHECK(request->new_key->spec.key_class == KMIPKIT_CLASS_SYMMETRIC);
        WITH_FACTS(false, call->created(call, give("new"), &facts));
        return KMIPKIT_OK;
    }
    return create_key(backend, call, request->new_key);
}

static uint32_t derive_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key,
                           const kmipkit_derivation *request)
{
    CHECK_KEY();
    CHECK(request->size == sizeof(kmipkit_derivation));
    CHECK_PARAMETERS();
    CHECK(same(request->data, all ? "data" : ""));
    if (all) {
        CHECK(request->method == KMIPKIT_DERIVE_PBKDF2 && request->iterations == 4294967295u);
        CHECK(same(request->iv, "iv") && same(request->salt, "salt"));
        CHECK(request->public_key.data == NULL);
    } else {
        CHECK(request->method == KMIPKIT_DERIVE_AGREE && request->iterations == 0);
        CHECK(request->iv.data == NULL && request->salt.data == NULL);
        CHECK(same(request->public_key, "public"));
    }
    return create_key(backend, call, request->new_key);
}

static uint32_t join_key(void *backend, kmipkit_call *call, const kmipkit_joining *request)
{
    CHECK(request->size == sizeof(kmipkit_joining));
    CHECK(request->parts_count == 2);
    CHECK(is(request->parts[0].id, "one") && same(request->parts[0].key, "first"));
    CHECK(is(request->parts[1].id, "two") && same(request->parts[1].key, "second"));
    return create_key(backend, call, request->new_key);
}

const kmipkit_plugin *kmipkit_plugin_entry(void)
{
    static const kmipkit_plugin plugin = {
        KMIPKIT_PLUGIN_INIT,
        .name = "every-field",
        .vendor = "Acme \xc3\xb1",
        .version = "1.2.3",
        .open = open_it,
        .close = close_it,
        .capabilities = capabilities,
        .health = health,
        .describe_key = describe_key,
        .destroy_key = destroy_key,
        .create_key = create_key,
        .import_key = import_key,
        .export_key = export_key,
        .set_state = set_state,
        .set_attributes = set_attributes,
        .crypt = crypt_data,
        .create_key_pair = create_key_pair,
        .sign = sign,
        .verify = verify,
        .mac = mac,
        .verify_mac = verify_mac,
        .random = give_random,
        .list_keys = list_keys,
        .find_key = find_key,
        .refresh_ref = refresh_ref,
        .encapsulate = encapsulate,
        .decapsulate = decapsulate,
        .wrap_key = wrap_key,
        .unwrap_key = unwrap_key,
        .derive_key = derive_key,
        .join_key = join_key,
    };
    return &plugin;
}
