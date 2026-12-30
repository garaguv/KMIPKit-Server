/* SPDX-License-Identifier: Apache-2.0
 *
 * What a header is used for, in what C and C++ have in common. It is compiled
 * and not run. */
#include "kmipkit_plugin.h"

static uint32_t open_it(const kmipkit_config *config, kmipkit_call *call, void **backend)
{
    *backend = NULL;
    if (KMIPKIT_HAS(config, understands_count) && config->understands_count > 0)
        call->detail(call, "not used");
    return KMIPKIT_OK;
}

static void close_it(void *backend) { (void)backend; }

static uint32_t say_what_it_can(void *backend, kmipkit_call *call)
{
    kmipkit_capabilities can;
    (void)backend;
    KMIPKIT_INIT(can);
    can.storage = KMIPKIT_STORAGE_RESIDENT;
    can.protection = KMIPKIT_PROTECTION_STORAGE_MASK_HARDWARE;
    can.max_concurrent = 1;
    can.max_message_bytes = 1024;
    call->capabilities(call, &can);
    return KMIPKIT_OK;
}

static uint32_t health(void *backend, kmipkit_call *call)
{
    (void)backend;
    return call->remaining_ms(call) == 0 ? KMIPKIT_HEALTH_DOWN : KMIPKIT_HEALTH_OK;
}

static uint32_t on_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)backend, (void)call, (void)id, (void)key;
    return KMIPKIT_ERROR_KEY_NOT_FOUND;
}

const kmipkit_plugin *kmipkit_plugin_entry(void)
{
    static const kmipkit_plugin plugin = {
        KMIPKIT_PLUGIN_INIT, "acme", "Acme", "1.0", open_it, close_it, say_what_it_can, health,
        on_key, on_key, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    };
    return &plugin;
}
