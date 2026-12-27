/* A token in memory, for the tests of the plugin that have no SoftHSM: what is
 * behind `shim.c` then. It has one slot, and makes and takes AES keys. IT ENCRYPTS
 * NOTHING: `C_Encrypt` changes each byte in a way anybody undoes.
 *
 * Its keys are there while the library is loaded, also when it is finalized: a
 * token does not lose them because its library ended. The sessions and the
 * login end with it, and the numbers of the sessions begin again, as those of
 * a library may.
 */
#include <pthread.h>
#include <string.h>
#include <sys/random.h>

#include "pkcs11.h"

#define COUNT(LIST) (sizeof(LIST) / sizeof *(LIST))

typedef struct {
    CK_ATTRIBUTE_TYPE type;
    CK_ULONG len;
    CK_BYTE value[256];
} attribute;

static struct {
    CK_OBJECT_HANDLE handle; /* 0: there is no object here. */
    CK_ULONG count;
    attribute has[32];
} objects[512];

static struct {
    int open;
    CK_OBJECT_HANDLE found[COUNT(objects)];
    CK_ULONG count, given;
} sessions[600];

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static CK_OBJECT_HANDLE last;
static int initialized, logged_in;

/* Each function is whole: one thread at a time. */
#define BEGIN                                                                  \
    CK_RV answer = CKR_OK;                                                     \
    pthread_mutex_lock(&mutex);                                                \
    if (!initialized) END(CKR_CRYPTOKI_NOT_INITIALIZED)
#define END(ANSWER)                                                            \
    {                                                                          \
        answer = ANSWER;                                                       \
        goto end;                                                              \
    }
#define DONE                                                                   \
    end:                                                                       \
    pthread_mutex_unlock(&mutex);                                              \
    return answer;
#define SESSION(S)                                                             \
    if (S == 0 || S > COUNT(sessions) || !sessions[S - 1].open)                \
    END(CKR_SESSION_HANDLE_INVALID)
/* A key is private: with nobody logged in it is not there. */
#define OBJECT(O, I)                                                           \
    int I = 0;                                                                 \
    while (I < (int)COUNT(objects) && (O == 0 || objects[I].handle != O)) I++; \
    if (!logged_in || I == (int)COUNT(objects)) END(CKR_OBJECT_HANDLE_INVALID)

static attribute *of(int object, CK_ATTRIBUTE_TYPE type) {
    for (CK_ULONG i = 0; i < objects[object].count; i++)
        if (objects[object].has[i].type == type) return &objects[object].has[i];
    return NULL;
}

static void put(int object, CK_ATTRIBUTE_TYPE type, const void *value, CK_ULONG len) {
    attribute *it = of(object, type);
    if (!it) it = &objects[object].has[objects[object].count++];
    it->type = type;
    it->len = len;
    memcpy(it->value, value, len);
}

static CK_RV initialize(CK_VOID_PTR args) {
    (void)args;
    pthread_mutex_lock(&mutex);
    CK_RV answer = initialized ? CKR_CRYPTOKI_ALREADY_INITIALIZED : CKR_OK;
    initialized = 1;
    pthread_mutex_unlock(&mutex);
    return answer;
}

static CK_RV finalize(CK_VOID_PTR reserved) {
    (void)reserved;
    BEGIN;
    initialized = logged_in = 0;
    memset(sessions, 0, sizeof sessions);
    DONE
}

static CK_RV get_slot_list(CK_BBOOL present, CK_SLOT_ID_PTR slots, CK_ULONG_PTR count) {
    (void)present;
    BEGIN;
    if (slots) slots[0] = 0;
    *count = 1;
    DONE
}

static CK_RV get_slot_info(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info) {
    BEGIN;
    if (slot != 0) END(CKR_SLOT_ID_INVALID);
    memset(info, 0, sizeof *info);
    memset(info->slotDescription, ' ', sizeof info->slotDescription);
    memset(info->manufacturerID, ' ', sizeof info->manufacturerID);
    info->flags = CKF_TOKEN_PRESENT;
    DONE
}

static CK_RV get_token_info(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info) {
    BEGIN;
    if (slot != 0) END(CKR_SLOT_ID_INVALID);
    memset(info, 0, sizeof *info);
    memset(info->label, ' ', sizeof info->label);
    memcpy(info->label, "kmipkit", 7);
    memset(info->manufacturerID, ' ', sizeof info->manufacturerID);
    memset(info->model, ' ', sizeof info->model);
    memcpy(info->serialNumber, "0000000000000042", sizeof info->serialNumber);
    info->flags = CKF_RNG | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED;
    info->ulMaxPinLen = 64;
    DONE
}

static CK_RV get_mechanism_info(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    BEGIN;
    if (slot != 0) END(CKR_SLOT_ID_INVALID);
    if (type != CKM_AES_KEY_GEN && type != CKM_AES_ECB) END(CKR_MECHANISM_INVALID);
    info->ulMinKeySize = 16;
    info->ulMaxKeySize = 32;
    info->flags = type == CKM_AES_ECB ? CKF_ENCRYPT | CKF_DECRYPT : CKF_GENERATE;
    DONE
}

static CK_RV open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR application,
                          CK_NOTIFY notify, CK_SESSION_HANDLE_PTR session) {
    (void)flags, (void)application, (void)notify;
    BEGIN;
    if (slot != 0) END(CKR_SLOT_ID_INVALID);
    CK_ULONG i = 0;
    while (i < COUNT(sessions) && sessions[i].open) i++;
    if (i == COUNT(sessions)) END(CKR_SESSION_COUNT);
    sessions[i].open = 1;
    *session = i + 1;
    DONE
}

static CK_RV close_session(CK_SESSION_HANDLE session) {
    BEGIN;
    SESSION(session);
    sessions[session - 1].open = 0;
    /* The login ends with the last one. */
    int left = 0;
    for (CK_ULONG i = 0; i < COUNT(sessions); i++) left |= sessions[i].open;
    if (!left) logged_in = 0;
    DONE
}

static CK_RV close_all_sessions(CK_SLOT_ID slot) {
    BEGIN;
    if (slot != 0) END(CKR_SLOT_ID_INVALID);
    memset(sessions, 0, sizeof sessions);
    logged_in = 0;
    DONE
}

static CK_RV get_session_info(CK_SESSION_HANDLE session, CK_SESSION_INFO_PTR info) {
    BEGIN;
    SESSION(session);
    info->slotID = 0;
    info->state = logged_in ? CKS_RW_USER_FUNCTIONS : CKS_RW_PUBLIC_SESSION;
    info->flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
    info->ulDeviceError = 0;
    DONE
}

static CK_RV login(CK_SESSION_HANDLE session, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG len) {
    BEGIN;
    SESSION(session);
    if (user != CKU_USER) END(CKR_USER_TYPE_INVALID);
    if (len != 4 || memcmp(pin, "1234", 4)) END(CKR_PIN_INCORRECT);
    if (logged_in) END(CKR_USER_ALREADY_LOGGED_IN);
    logged_in = 1;
    DONE
}

static CK_RV logout(CK_SESSION_HANDLE session) {
    BEGIN;
    SESSION(session);
    logged_in = 0;
    DONE
}

static CK_RV generate_random(CK_SESSION_HANDLE session, CK_BYTE_PTR bytes, CK_ULONG len) {
    BEGIN;
    SESSION(session);
    if (getrandom(bytes, len, 0) != (ssize_t)len) END(CKR_FUNCTION_FAILED);
    DONE
}

/* `made` here, or brought: then it says that it could have left. */
static CK_RV new_key(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR t, CK_ULONG n, CK_BBOOL made,
                     CK_OBJECT_HANDLE_PTR object) {
    static const CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
    static const CK_KEY_TYPE aes = CKK_AES;
    BEGIN;
    SESSION(session);
    if (!logged_in) END(CKR_USER_NOT_LOGGED_IN);
    int i = 0;
    while (i < (int)COUNT(objects) && objects[i].handle) i++;
    if (i == (int)COUNT(objects) || n > COUNT(objects[i].has) - 6) END(CKR_DEVICE_MEMORY);
    for (CK_ULONG a = 0; a < n; a++)
        if (t[a].ulValueLen > sizeof objects[i].has->value) END(CKR_ATTRIBUTE_VALUE_INVALID);
    objects[i].count = 0;
    for (CK_ULONG a = 0; a < n; a++) {
        put(i, t[a].type, t[a].pValue, t[a].ulValueLen);
        if (t[a].type == CKA_VALUE) put(i, CKA_VALUE_LEN, &t[a].ulValueLen, sizeof(CK_ULONG));
    }
    put(i, CKA_CLASS, &secret, sizeof secret);
    put(i, CKA_KEY_TYPE, &aes, sizeof aes);
    put(i, CKA_ALWAYS_SENSITIVE, &made, sizeof made);
    put(i, CKA_NEVER_EXTRACTABLE, &made, sizeof made);
    put(i, CKA_LOCAL, &made, sizeof made);
    *object = objects[i].handle = ++last;
    DONE
}

static CK_RV generate_key(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism, CK_ATTRIBUTE_PTR t,
                          CK_ULONG n, CK_OBJECT_HANDLE_PTR object) {
    if (mechanism->mechanism != CKM_AES_KEY_GEN) return CKR_MECHANISM_INVALID;
    return new_key(session, t, n, CK_TRUE, object);
}

static CK_RV create_object(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR t, CK_ULONG n,
                           CK_OBJECT_HANDLE_PTR object) {
    return new_key(session, t, n, CK_FALSE, object);
}

static CK_RV destroy_object(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object) {
    BEGIN;
    SESSION(session);
    OBJECT(object, i);
    objects[i].handle = 0;
    DONE
}

static CK_RV get_attribute_value(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object,
                                 CK_ATTRIBUTE_PTR t, CK_ULONG n) {
    BEGIN;
    SESSION(session);
    OBJECT(object, i);
    for (CK_ULONG a = 0; a < n; a++) {
        attribute *it = of(i, t[a].type);
        if (!it) {
            t[a].ulValueLen = CK_UNAVAILABLE_INFORMATION;
            answer = CKR_ATTRIBUTE_TYPE_INVALID;
        } else {
            if (t[a].pValue && t[a].ulValueLen >= it->len) memcpy(t[a].pValue, it->value, it->len);
            t[a].ulValueLen = it->len;
        }
    }
    DONE
}

static CK_RV set_attribute_value(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object,
                                 CK_ATTRIBUTE_PTR t, CK_ULONG n) {
    BEGIN;
    SESSION(session);
    OBJECT(object, i);
    for (CK_ULONG a = 0; a < n; a++)
        if (!of(i, t[a].type)) END(CKR_ATTRIBUTE_TYPE_INVALID);
    for (CK_ULONG a = 0; a < n; a++) put(i, t[a].type, t[a].pValue, t[a].ulValueLen);
    DONE
}

static CK_RV find_objects_init(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR t, CK_ULONG n) {
    BEGIN;
    SESSION(session);
    sessions[session - 1].count = sessions[session - 1].given = 0;
    for (int i = 0; logged_in && i < (int)COUNT(objects); i++) {
        int same = objects[i].handle != 0;
        for (CK_ULONG a = 0; same && a < n; a++) {
            attribute *it = of(i, t[a].type);
            same = it && it->len == t[a].ulValueLen && !memcmp(it->value, t[a].pValue, it->len);
        }
        if (same) sessions[session - 1].found[sessions[session - 1].count++] = objects[i].handle;
    }
    DONE
}

static CK_RV find_objects(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE_PTR found, CK_ULONG most,
                          CK_ULONG_PTR count) {
    BEGIN;
    SESSION(session);
    *count = 0;
    while (*count < most && sessions[session - 1].given < sessions[session - 1].count)
        found[(*count)++] = sessions[session - 1].found[sessions[session - 1].given++];
    DONE
}

static CK_RV find_objects_final(CK_SESSION_HANDLE session) {
    BEGIN;
    SESSION(session);
    DONE
}

static CK_RV crypt_init(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key) {
    BEGIN;
    SESSION(session);
    if (mechanism->mechanism != CKM_AES_ECB) END(CKR_MECHANISM_INVALID);
    OBJECT(key, i);
    (void)i;
    DONE
}

/* The same to encrypt and to decrypt, whole and in pieces. */
static CK_RV crypt(CK_SESSION_HANDLE session, CK_BYTE_PTR in, CK_ULONG len, CK_BYTE_PTR out,
                   CK_ULONG_PTR out_len) {
    BEGIN;
    SESSION(session);
    if (out && *out_len < len) END(CKR_BUFFER_TOO_SMALL);
    for (CK_ULONG i = 0; out && i < len; i++) out[i] = in[i] ^ 0x5A;
    *out_len = len;
    DONE
}

static CK_RV crypt_final(CK_SESSION_HANDLE session, CK_BYTE_PTR out, CK_ULONG_PTR out_len) {
    (void)out;
    BEGIN;
    SESSION(session);
    *out_len = 0;
    DONE
}

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
    static CK_FUNCTION_LIST functions = {
        .version = {2, 40},
        .C_Initialize = initialize,
        .C_Finalize = finalize,
        .C_GetFunctionList = C_GetFunctionList,
        .C_GetSlotList = get_slot_list,
        .C_GetSlotInfo = get_slot_info,
        .C_GetTokenInfo = get_token_info,
        .C_GetMechanismInfo = get_mechanism_info,
        .C_OpenSession = open_session,
        .C_CloseSession = close_session,
        .C_CloseAllSessions = close_all_sessions,
        .C_GetSessionInfo = get_session_info,
        .C_Login = login,
        .C_Logout = logout,
        .C_GenerateRandom = generate_random,
        .C_GenerateKey = generate_key,
        .C_CreateObject = create_object,
        .C_DestroyObject = destroy_object,
        .C_GetAttributeValue = get_attribute_value,
        .C_SetAttributeValue = set_attribute_value,
        .C_FindObjectsInit = find_objects_init,
        .C_FindObjects = find_objects,
        .C_FindObjectsFinal = find_objects_final,
        .C_EncryptInit = crypt_init,
        .C_Encrypt = crypt,
        .C_EncryptUpdate = crypt,
        .C_EncryptFinal = crypt_final,
        .C_DecryptInit = crypt_init,
        .C_Decrypt = crypt,
        .C_DecryptUpdate = crypt,
        .C_DecryptFinal = crypt_final,
    };
    *list = &functions;
    return CKR_OK;
}
