/* SPDX-License-Identifier: Apache-2.0
 *
 * A plugin of KMIPKit-Server as a C library, small enough to read whole.
 * docs/plugin-author-c.md builds it step by step.
 *
 * Its backend is a folder with a file for each key. IT PROTECTS NOTHING: the
 * keys are in the clear, for whoever can read the folder. It is here to show
 * how a plugin is written, and not to keep keys that matter. It does what the
 * example in Rust does, contract/kmipkit-plugin-example, in the same files.
 */
#define _DEFAULT_SOURCE /* explicit_bzero */

#include "kmipkit_plugin.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

/* The backend: a folder with a file for each key. */
typedef struct folder {
    char path[PATH_MAX];
} folder;

/* A reference is the version of its format, which is 1, and the identifier of
 * the object. Up to 100 bytes, because the name of a file has 255 at most. */
enum { FORMAT = 1, LONGEST_ID = 100 };

/* What a file has: whether the key can leave, and the key. */
enum { LONGEST_KEY = 32, LONGEST_FILE = 1 + LONGEST_KEY };

/* The path of the file of a key, or of its draft. */
typedef char file_path[PATH_MAX + 2 * LONGEST_ID + 8];

/* --- What goes wrong ------------------------------------------------------- */

static uint32_t fail(kmipkit_call *call, uint32_t error, const char *why)
{
    call->detail(call, why);
    return error;
}

/* What went wrong with a file of the folder, when nothing was changed. If the
 * folder is not there, as when its disk was taken out, the backend is away and
 * its keys are not destroyed: never KEY_NOT_FOUND. */
static uint32_t failed(const folder *folder, kmipkit_call *call, int error)
{
    struct stat about;
    if (stat(folder->path, &about) != 0)
        return fail(call, KMIPKIT_ERROR_UNAVAILABLE, "the folder is not there");
    switch (error) {
    case ENOENT:
        return fail(call, KMIPKIT_ERROR_KEY_NOT_FOUND, "there is no such key");
    case EEXIST:
        return fail(call, KMIPKIT_ERROR_ALREADY_EXISTS, "there is a key with this identifier");
    case ENOSPC:
    case EDQUOT:
        return fail(call, KMIPKIT_ERROR_NO_SPACE, "the disk is full");
    default:
        return fail(call, KMIPKIT_ERROR_UNAVAILABLE, "a file of the folder cannot be used");
    }
}

/* A call that arrives after its deadline does nothing. */
static bool late(const kmipkit_call *call)
{
    return call->remaining_ms(call) == 0;
}

static uint32_t too_late(kmipkit_call *call)
{
    return fail(call, KMIPKIT_ERROR_UNAVAILABLE, "the deadline had passed");
}

/* Makes sure that a change of the folder is on the disk. If it fails, the
 * change was made and may be lost: nobody knows. */
static uint32_t keep(const folder *folder, kmipkit_call *call)
{
    int handle = open(folder->path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int done = handle < 0 ? -1 : fsync(handle);
    if (handle >= 0)
        close(handle);
    if (done != 0)
        return fail(call, KMIPKIT_ERROR_OUTCOME_UNKNOWN, "the disk does not say that it is kept");
    return KMIPKIT_OK;
}

/* --- Files ----------------------------------------------------------------- */

/* The file of a key. In hexadecimal: an identifier is any text, `../` too. */
static bool file_of(const folder *folder, kmipkit_bytes key, const char *ending, file_path path)
{
    if (key.length < 2 || key.length > 1 + LONGEST_ID || key.data[0] != FORMAT)
        return false;
    size_t used = (size_t)snprintf(path, sizeof(file_path), "%s/", folder->path);
    for (size_t at = 1; at < key.length; at++)
        used += (size_t)snprintf(path + used, sizeof(file_path) - used, "%02x", key.data[at]);
    snprintf(path + used, sizeof(file_path) - used, "%s", ending);
    return true;
}

/* Reads a key. Not with `fread`, whose buffer would keep a copy of it. */
static uint32_t read_key(const folder *folder, kmipkit_call *call, kmipkit_bytes key,
                         uint8_t content[LONGEST_FILE], kmipkit_facts *facts)
{
    file_path path;
    if (!file_of(folder, key, "", path))
        return fail(call, KMIPKIT_ERROR_KEY_NOT_FOUND, "not a reference of this plugin");
    int handle = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t length = handle < 0 ? -1 : read(handle, content, LONGEST_FILE);
    int error = errno;
    if (handle >= 0)
        close(handle);
    if (length < 0)
        return failed(folder, call, error);
    if (length < 2)
        return fail(call, KMIPKIT_ERROR_UNAVAILABLE, "a file that is not a key");
    KMIPKIT_INIT(*facts);
    facts->spec.key_class = KMIPKIT_CLASS_SYMMETRIC;
    facts->spec.algorithm = KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES;
    facts->spec.length_bits = (uint32_t)(length - 1) * 8;
    facts->extractable = content[0] == 1;
    return KMIPKIT_OK;
}

/* Writes a key whole under another name, and then gives it its own, which fails
 * if there is one: two creations never leave two keys, and one that is cut
 * leaves none. Returns 0, or what `errno` says. */
static int write_key(const char *draft, const char *path, const uint8_t *content, size_t length)
{
    int handle = open(draft, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (handle < 0)
        return errno;
    ssize_t written = write(handle, content, length);
    int error = written < 0 ? errno : (size_t)written < length ? ENOSPC : 0;
    if (error == 0 && fsync(handle) != 0)
        error = errno;
    close(handle);
    if (error == 0 && link(draft, path) != 0)
        error = errno;
    unlink(draft);
    return error;
}

static bool random_bytes(uint8_t *bytes, size_t length)
{
    while (length > 0) {
        ssize_t done = getrandom(bytes, length, 0);
        if (done < 0 && errno != EINTR)
            return false;
        if (done > 0) {
            bytes += done;
            length -= (size_t)done;
        }
    }
    return true;
}

/* --- Opening --------------------------------------------------------------- */

/* Moves over spaces and then over `text`, if it is there. */
static bool take(const char **at, const char *text)
{
    *at += strspn(*at, " \t\r\n");
    size_t length = strlen(text);
    if (strncmp(*at, text, length) != 0)
        return false;
    *at += length;
    return true;
}

/* Reads `{"folder": "/some/path"}`, and nothing else: no other setting, and no
 * path with a `\` in it. A plugin with more settings takes a library of JSON. */
static bool read_settings(const char *settings, folder *folder)
{
    const char *at = settings;
    if (!take(&at, "{") || !take(&at, "\"folder\"") || !take(&at, ":") || !take(&at, "\""))
        return false;
    size_t length = strcspn(at, "\"\\");
    if (length == 0 || length >= sizeof(folder->path) || at[length] != '"')
        return false;
    memcpy(folder->path, at, length);
    folder->path[length] = '\0';
    at += length + 1;
    return take(&at, "}") && take(&at, "") && *at == '\0';
}

/* What a creation left when it was cut has a key in it, which nobody would
 * destroy. None is under way: a backend is open once at a time. */
static bool remove_drafts(const folder *folder)
{
    DIR *files = opendir(folder->path);
    if (files == NULL)
        return false;
    bool done = true;
    for (struct dirent *file = readdir(files); file != NULL; file = readdir(files)) {
        const char *ending = strrchr(file->d_name, '.');
        if (ending != NULL && strcmp(ending, ".draft") == 0)
            done = unlinkat(dirfd(files), file->d_name, 0) == 0 && done;
    }
    closedir(files);
    return done;
}

static uint32_t open_folder(const kmipkit_config *config, kmipkit_call *call, void **backend)
{
    folder *opened = malloc(sizeof(*opened));
    if (opened == NULL)
        return fail(call, KMIPKIT_ERROR_UNAVAILABLE, "there is no memory");
    const char *wrong = NULL;
    if (!read_settings(config->settings, opened))
        wrong = "the settings must be {\"folder\": \"<where the keys are>\"}";
    else if (!remove_drafts(opened))
        wrong = "folder: it cannot be read and written";
    if (wrong != NULL) {
        free(opened);
        return fail(call, KMIPKIT_ERROR_BAD_SETTINGS, wrong);
    }
    *backend = opened;
    return KMIPKIT_OK;
}

static void close_folder(void *backend)
{
    free(backend);
}

static uint32_t capabilities(void *backend, kmipkit_call *call)
{
    static const uint32_t sizes[] = {128, 192, 256};
    static const kmipkit_support supports[] = {
        {
            .call = KMIPKIT_CALL_CREATE_KEY,
            .key_class = KMIPKIT_CLASS_SYMMETRIC,
            .algorithm = KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES,
            .lengths = sizes,
            .length_count = 3,
        },
        {.call = KMIPKIT_CALL_EXPORT_KEY},
        {.call = KMIPKIT_CALL_FIND_KEY},
        {.call = KMIPKIT_CALL_RANDOM},
    };
    (void)backend;
    kmipkit_capabilities can;
    KMIPKIT_INIT(can);
    can.storage = KMIPKIT_STORAGE_RESIDENT;
    can.protection = KMIPKIT_PROTECTION_STORAGE_MASK_SOFTWARE;
    can.max_concurrent = 8;
    can.max_message_bytes = 64 * 1024;
    can.labels = true;
    can.supports = supports;
    can.supports_count = sizeof(supports) / sizeof(supports[0]);
    call->capabilities(call, &can);
    return KMIPKIT_OK;
}

static uint32_t health(void *backend, kmipkit_call *call)
{
    const folder *folder = backend;
    if (access(folder->path, R_OK | W_OK | X_OK) != 0)
        return fail(call, KMIPKIT_HEALTH_DOWN, "the folder cannot be used");
    return KMIPKIT_OK;
}

/* --- Keys ------------------------------------------------------------------ */

static uint32_t create_key(void *backend, kmipkit_call *call, const kmipkit_new_key *request)
{
    const folder *folder = backend;
    if (late(call))
        return too_late(call);
    const kmipkit_key_spec *spec = &request->spec;
    uint32_t bits = spec->length_bits;
    if (spec->key_class != KMIPKIT_CLASS_SYMMETRIC || spec->curve != 0 ||
        spec->algorithm != KMIPKIT_CRYPTOGRAPHIC_ALGORITHM_AES ||
        (bits != 128 && bits != 192 && bits != 256))
        return fail(call, KMIPKIT_ERROR_UNSUPPORTED_PARAMETERS,
                    "only AES keys of 128, 192 and 256 bits");

    size_t length = strlen(request->id);
    if (length == 0 || length > LONGEST_ID)
        return fail(call, KMIPKIT_ERROR_UNSUPPORTED_PARAMETERS,
                    "an identifier has from 1 to 100 bytes");
    uint8_t reference[1 + LONGEST_ID] = {FORMAT};
    memcpy(reference + 1, request->id, length);
    kmipkit_bytes key = {reference, 1 + length};
    file_path path, draft;
    file_of(folder, key, "", path);
    file_of(folder, key, ".draft", draft);

    uint8_t content[LONGEST_FILE] = {request->extractable ? 1 : 0};
    int error = EIO;
    if (random_bytes(content + 1, bits / 8))
        error = write_key(draft, path, content, 1 + bits / 8);
    explicit_bzero(content, sizeof(content));
    if (error != 0)
        return failed(folder, call, error);
    uint32_t kept = keep(folder, call);
    if (kept != KMIPKIT_OK)
        return kept;

    kmipkit_facts facts;
    KMIPKIT_INIT(facts);
    facts.spec = *spec;
    facts.extractable = request->extractable;
    call->created(call, key, &facts);
    return KMIPKIT_OK;
}

static uint32_t describe_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)id;
    if (late(call))
        return too_late(call);
    uint8_t content[LONGEST_FILE];
    kmipkit_facts facts;
    uint32_t status = read_key(backend, call, key, content, &facts);
    explicit_bzero(content, sizeof(content));
    if (status == KMIPKIT_OK)
        call->facts(call, &facts);
    return status;
}

static uint32_t export_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    (void)id;
    if (late(call))
        return too_late(call);
    uint8_t content[LONGEST_FILE];
    kmipkit_facts facts;
    uint32_t status = read_key(backend, call, key, content, &facts);
    if (status == KMIPKIT_OK && !facts.extractable)
        status = fail(call, KMIPKIT_ERROR_NOT_EXTRACTABLE, "it was created so");
    if (status == KMIPKIT_OK) {
        kmipkit_material material;
        KMIPKIT_INIT(material);
        material.key_class = KMIPKIT_CLASS_SYMMETRIC;
        material.form = KMIPKIT_FORM_CLEAR;
        material.bytes.data = content + 1;
        material.bytes.length = facts.spec.length_bits / 8;
        call->material(call, &material);
    }
    /* The program has its copy: this one is ours to erase. */
    explicit_bzero(content, sizeof(content));
    return status;
}

static uint32_t destroy_key(void *backend, kmipkit_call *call, const char *id, kmipkit_bytes key)
{
    const folder *folder = backend;
    (void)id;
    if (late(call))
        return too_late(call);
    file_path path;
    if (file_of(folder, key, "", path) && unlink(path) != 0) {
        uint32_t error = failed(folder, call, errno);
        /* Destroying a key that is gone already is not an error. */
        if (error != KMIPKIT_ERROR_KEY_NOT_FOUND)
            return error;
    }
    return keep(folder, call);
}

static uint32_t find_key(void *backend, kmipkit_call *call, const char *id)
{
    if (late(call))
        return too_late(call);
    size_t length = strlen(id);
    if (length == 0 || length > LONGEST_ID)
        return KMIPKIT_OK; /* No key has it. */
    uint8_t reference[1 + LONGEST_ID] = {FORMAT};
    memcpy(reference + 1, id, length);
    kmipkit_bytes key = {reference, 1 + length};
    uint8_t content[LONGEST_FILE];
    kmipkit_facts facts;
    uint32_t status = read_key(backend, call, key, content, &facts);
    explicit_bzero(content, sizeof(content));
    if (status == KMIPKIT_OK)
        call->found(call, key, id, &facts);
    return status == KMIPKIT_ERROR_KEY_NOT_FOUND ? KMIPKIT_OK : status;
}

static uint32_t give_random(void *backend, kmipkit_call *call, uint32_t length)
{
    (void)backend;
    if (late(call))
        return too_late(call);
    /* One more: `malloc(0)` may be null, and null is that there are none. */
    uint8_t *bytes = malloc((size_t)length + 1);
    if (bytes == NULL || !random_bytes(bytes, length)) {
        free(bytes);
        return fail(call, KMIPKIT_ERROR_UNAVAILABLE, "there are no random bytes");
    }
    call->bytes(call, KMIPKIT_GIVE_DATA, (kmipkit_bytes){bytes, length});
    explicit_bzero(bytes, length);
    free(bytes);
    return KMIPKIT_OK;
}

/* --- The table ------------------------------------------------------------- */

const kmipkit_plugin *kmipkit_plugin_entry(void)
{
    static const kmipkit_plugin plugin = {
        KMIPKIT_PLUGIN_INIT,
        .name = "example-c",
        .vendor = "KMIPKit",
        .version = "0.1.0",
        .open = open_folder,
        .close = close_folder,
        .capabilities = capabilities,
        .health = health,
        .describe_key = describe_key,
        .destroy_key = destroy_key,
        .create_key = create_key,
        .export_key = export_key,
        .random = give_random,
        .find_key = find_key,
    };
    return &plugin;
}
