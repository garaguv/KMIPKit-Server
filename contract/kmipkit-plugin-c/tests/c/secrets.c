/* SPDX-License-Identifier: Apache-2.0
 *
 * A library that keeps no secret it is given, and gives one, for
 * tests/secrets.rs: what is left in the memory was left by the adapter. */
#define _DEFAULT_SOURCE
#include "kmipkit_plugin.h"

static uint32_t open_it(const kmipkit_config *config, kmipkit_call *call, void **backend)
{
    (void)call, (void)backend;
    return strlen(config->settings) == 32 ? KMIPKIT_OK : KMIPKIT_ERROR_BAD_SETTINGS;
}

static void close_it(void *backend) { (void)backend; }

static uint32_t capabilities(void *backend, kmipkit_call *call)
{
    static const kmipkit_support supports[] = {{.call = KMIPKIT_CALL_IMPORT_KEY},
                                               {.call = KMIPKIT_CALL_EXPORT_KEY},
                                               {.call = KMIPKIT_CALL_RANDOM}};
    kmipkit_capabilities can;
    (void)backend;
    KMIPKIT_INIT(can);
    can.storage = KMIPKIT_STORAGE_RESIDENT;
    can.max_concurrent = 1;
    can.max_message_bytes = 4096;
    can.supports = supports;
    can.supports_count = 3;
    call->capabilities(call, &can);
    return KMIPKIT_OK;
}

static uint32_t health(void *backend, kmipkit_call *call)
{
    (void)backend, (void)call;
    return KMIPKIT_HEALTH_OK;
}

static uint32_t describe_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)backend, (void)call, (void)id, (void)key;
    return KMIPKIT_ERROR_KEY_NOT_FOUND;
}

static uint32_t destroy_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)backend, (void)call, (void)id, (void)key;
    return KMIPKIT_OK;
}

static uint32_t import_key(void *backend, kmipkit_call *call, const kmipkit_new_key *request)
{
    static const uint8_t key[1] = {1};
    kmipkit_facts facts;
    (void)backend;
    if (request->material->bytes.length != 32)
        return KMIPKIT_ERROR_UNSUPPORTED_PARAMETERS;
    KMIPKIT_INIT(facts);
    facts.spec = request->spec;
    facts.extractable = request->extractable;
    call->created(call, (kmipkit_bytes){key, 1}, &facts);
    return KMIPKIT_OK;
}

/* 32 times one letter, which is in no other place. */
static void secret(uint8_t *bytes, volatile uint8_t letter)
{
    for (size_t at = 0; at < 32; at++)
        bytes[at] = letter;
}

static uint32_t export_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    uint8_t bytes[32];
    kmipkit_material material;
    (void)backend, (void)id, (void)key;
    secret(bytes, 0xE3);
    KMIPKIT_INIT(material);
    material.key_class = KMIPKIT_CLASS_SYMMETRIC;
    material.form = KMIPKIT_FORM_CLEAR;
    material.bytes.data = bytes;
    material.bytes.length = sizeof(bytes);
    call->material(call, &material);
    explicit_bzero(bytes, sizeof(bytes));
    return KMIPKIT_OK;
}

static uint32_t give_random(void *backend, kmipkit_call *call, uint32_t length)
{
    uint8_t bytes[32];
    (void)backend, (void)length;
    secret(bytes, 0xE4);
    call->bytes(call, KMIPKIT_GIVE_DATA, (kmipkit_bytes){bytes, sizeof(bytes)});
    explicit_bzero(bytes, sizeof(bytes));
    return KMIPKIT_OK;
}

const kmipkit_plugin *kmipkit_plugin_entry(void)
{
    static const kmipkit_plugin plugin = {
        KMIPKIT_PLUGIN_INIT,
        .name = "secrets",
        .vendor = "Acme",
        .version = "1",
        .open = open_it,
        .close = close_it,
        .capabilities = capabilities,
        .health = health,
        .describe_key = describe_key,
        .destroy_key = destroy_key,
        .import_key = import_key,
        .export_key = export_key,
        .random = give_random,
    };
    return &plugin;
}
