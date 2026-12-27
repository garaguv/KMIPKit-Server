/* A PKCS#11 library that is another one, SoftHSM or the token in memory of
 * `token.c`, with failures on purpose: what the tests of the plugin put between
 * it and the token. For tests alone; `.github/workflows/ci.yml` builds it, and
 * so does `tests/restart.rs`:
 *
 *     cc -shared -fPIC -Wall -Wextra -I <folder of pkcs11.h> -o shim.so shim.c
 *
 * KMIPKIT_SHIM_REAL is the library behind, and with none it is the file
 * `token.so` beside this one. KMIPKIT_SHIM_CONTROL is a file the tests write,
 * and with none it is `orders`, there too. It has one order in each line, and
 * is read in every call:
 *
 *     cant-lock              C_Initialize says CKR_CANT_LOCK to who has threads
 *     removed                the token is out: its sessions die, and with them
 *                            the login
 *     flags N                these flags of the token are on, besides its own
 *     sessions N             the token has this many sessions that write
 *     all-sessions N         the token has this many sessions in all
 *     no-exponent            the token does not say the public exponent of an
 *                            RSA key, of its private object or of its public one
 *     no-always-sensitive    the token does not have this attribute of a key
 *     no-never-extractable   the same
 *     hides-history          the token has both, and does not say them
 *     was-extractable        the token says that its keys could leave it once
 *     not-local              the token says that it did not make its keys
 *     no-flags N             these flags of the token are off
 *     other-serial           the token has another serial number
 *     own-iv                 the token writes an IV of its own over that of GCM
 *     zero-iv                the token refuses an IV of GCM that is not zeros
 *     late-iv                the token writes the IV of GCM when the data ends
 *     narrow                 the token refuses a template with an attribute that
 *                            not every kind of key has: those of `extra` below.
 *                            Not for AES keys, nor for RSA keys that are brought
 *     wide                   with `narrow`: a use that was not said is one the
 *                            key has
 *     extractable            the token says that its keys may leave it
 *     logout                 the login ends when a search has found something:
 *                            between the search and the use of what it found
 *     no-mechanism N         the token does not have this mechanism, nor signs
 *                            with it
 *     stays N                an object of this class (CKA_CLASS) is not
 *                            destroyed: the device fails
 *     short-mac              the length of a MAC is not looked at
 *     uses-only-go           a use of a key can be taken away and not written
 *                            again, not even one the key has
 *     before NAME CODE       the function answers this, and does nothing
 *     after NAME CODE        the function does its work, and answers this
 *     fall-before NAME N     the function loses the library, and does nothing:
 *                            it and every other say that the library is not
 *                            initialized, until C_Finalize and C_Initialize.
 *                            Once for each number N, which is not 0
 *     fall-after NAME N      the same, when the function has done its work
 *     slow NAME N            the function takes N milliseconds more
 *
 * A number is decimal, or hexadecimal with 0x. What the tests count is added
 * to the file KMIPKIT_SHIM_CONTROL with `.log` at the end: each C_Login with
 * its answer, each C_OpenSession that opened one and each C_CloseSession with
 * the session, `overlap` if two threads are in the library at once, each
 * C_Finalize with how many calls were in the library, each C_Initialize, and
 * `unloaded` if the process runs what a library leaves for its end.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "pkcs11.h"

static CK_FUNCTION_LIST *real;
static CK_FUNCTION_LIST mine;
static atomic_int inside;
static atomic_int is_out;
/* The library was lost, and the last number of an order that lost it. */
static atomic_int fallen;
static atomic_ulong fell;
/* The sessions that are open, 0 where there is none: they are closed one by
 * one too, and C_CloseAllSessions is not counted on. */
static atomic_ulong open_[1024];

static void swap(unsigned long from, unsigned long to) {
    for (size_t i = 0; i < sizeof open_ / sizeof *open_; i++) {
        unsigned long expected = from;
        if (atomic_compare_exchange_strong(&open_[i], &expected, to)) return;
    }
}

/* The file of the tests in the variable, or the one with this name beside this
 * library. */
static const char *file_of(const char *variable, const char *name, char path[4096]) {
    Dl_info me;
    const char *given = getenv(variable);
    if (given) return given;
    if (!dladdr(&real, &me)) return NULL;
    const char *slash = strrchr(me.dli_fname, '/');
    snprintf(path, 4096, "%.*s/%s", slash ? (int)(slash - me.dli_fname) : 1,
             slash ? me.dli_fname : ".", name);
    return path;
}

static void note(const char *what, unsigned long number) {
    char path[4200], beside[4096];
    const char *control = file_of("KMIPKIT_SHIM_CONTROL", "orders", beside);
    if (!control) return;
    snprintf(path, sizeof path, "%s.log", control);
    FILE *file = fopen(path, "a");
    if (file) {
        fprintf(file, "%s 0x%lx\n", what, number);
        fclose(file);
    }
}

/* Whether there is an order. `name`: of this function. `number`: where its
 * number is put. */
static int ordered(const char *order, const char *name, unsigned long *number) {
    char line[256], first[64], second[64], third[64], beside[4096];
    int found = 0;
    const char *control = file_of("KMIPKIT_SHIM_CONTROL", "orders", beside);
    FILE *file = control ? fopen(control, "r") : NULL;
    if (!file) return 0;
    while (!found && fgets(line, sizeof line, file)) {
        int words = sscanf(line, "%63s %63s %63s", first, second, third);
        if (words < 1 || strcmp(first, order)) continue;
        if (name && (words < 3 || strcmp(second, name))) continue;
        if (number) *number = strtoul(name ? third : second, NULL, 0);
        found = 1;
    }
    fclose(file);
    return found;
}

/* A token that is taken out takes its sessions with it. */
static int out(void) {
    int now = ordered("removed", NULL, NULL);
    if (now && !atomic_exchange(&is_out, 1)) {
        CK_SLOT_ID slots[64];
        CK_ULONG count = 64;
        if (real->C_GetSlotList(CK_TRUE, slots, &count) == CKR_OK)
            for (CK_ULONG i = 0; i < count; i++) real->C_CloseAllSessions(slots[i]);
        for (size_t i = 0; i < sizeof open_ / sizeof *open_; i++) {
            unsigned long session = atomic_exchange(&open_[i], 0);
            if (session) real->C_CloseSession(session);
        }
    }
    if (!now) atomic_store(&is_out, 0);
    return now;
}

/* Whether the library is lost in this function, by an order that did not lose
 * it before. */
static int falls(const char *order, const char *name) {
    unsigned long number;
    if (!ordered(order, name, &number) || atomic_exchange(&fell, number) == number) return 0;
    atomic_store(&fallen, 1);
    return 1;
}

static int enter(const char *name, CK_RV gone, CK_RV *answer) {
    unsigned long code;
    if (atomic_fetch_add(&inside, 1)) note("overlap", 1);
    if (ordered("slow", name, &code)) usleep(code * 1000);
    if (falls("fall-before", name) || atomic_load(&fallen)) *answer = CKR_CRYPTOKI_NOT_INITIALIZED;
    else if (gone && out()) *answer = gone;
    else if (ordered("before", name, &code)) *answer = code;
    else return 1;
    atomic_fetch_sub(&inside, 1);
    return 0;
}

static CK_RV leave(const char *name, CK_RV answer) {
    unsigned long code;
    if (answer == CKR_OK && ordered("after", name, &code)) answer = code;
    if (falls("fall-after", name) || atomic_load(&fallen)) answer = CKR_CRYPTOKI_NOT_INITIALIZED;
    atomic_fetch_sub(&inside, 1);
    return answer;
}

/* GONE: what the function answers when the token is out; 0: it goes on. */
#define PASS(NAME, GONE, PARAMETERS, ARGUMENTS)                                \
    CK_RV NAME PARAMETERS {                                                    \
        CK_RV answer;                                                          \
        if (!enter(#NAME, GONE, &answer)) return answer;                       \
        return leave(#NAME, real->NAME ARGUMENTS);                             \
    }

#define S CK_SESSION_HANDLE s
#define O CK_OBJECT_HANDLE o
#define M CK_MECHANISM_PTR m
#define IN(N) CK_BYTE_PTR N, CK_ULONG N##_len
#define OUT(N) CK_BYTE_PTR N, CK_ULONG_PTR N##_len
#define GONE CKR_DEVICE_REMOVED

PASS(C_GetSessionInfo, GONE, (S, CK_SESSION_INFO_PTR i), (s, i))
PASS(C_FindObjectsInit, GONE, (S, CK_ATTRIBUTE_PTR t, CK_ULONG n), (s, t, n))
PASS(C_Encrypt, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_EncryptUpdate, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_DecryptInit, GONE, (S, M, O), (s, m, o))
PASS(C_Decrypt, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_DecryptUpdate, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_DecryptFinal, GONE, (S, OUT(b)), (s, b, b_len))
PASS(C_Sign, GONE, (S, IN(a), OUT(b)), (s, a, a_len, b, b_len))
PASS(C_SignUpdate, GONE, (S, IN(a)), (s, a, a_len))
PASS(C_SignFinal, GONE, (S, OUT(b)), (s, b, b_len))
PASS(C_VerifyInit, GONE, (S, M, O), (s, m, o))
PASS(C_VerifyUpdate, GONE, (S, IN(a)), (s, a, a_len))
PASS(C_GetSlotInfo, 0, (CK_SLOT_ID i, CK_SLOT_INFO_PTR p), (i, p))
PASS(C_GenerateRandom, GONE, (S, IN(a)), (s, a, a_len))

/* What `narrow` refuses, and says "no" for unless it is `wide`: the library
 * behind has uses a key gets when nobody says them. */
static const CK_ATTRIBUTE_TYPE extra[] = {CKA_ENCRYPT, CKA_DECRYPT,     CKA_WRAP,
                                          CKA_UNWRAP,  CKA_SIGN_RECOVER, CKA_VERIFY_RECOVER,
                                          CKA_ALLOWED_MECHANISMS};
/* Those that each kind of key does not have, as bits of `extra`. */
enum { SECRET = 0x0F, PRIVATE = 0x1A, PUBLIC = 0x25, RSA_PRIVATE = 0x10, RSA_PUBLIC = 0x20 };

/* 0: the template is refused. Else `whole` is what the library behind is
 * given, with room for `n` attributes and those of `extra`. */
static int narrowed(CK_ATTRIBUTE_PTR t, CK_ULONG *n, unsigned which, CK_ATTRIBUTE *whole) {
    static CK_BBOOL no = CK_FALSE;
    memcpy(whole, t, *n * sizeof *t);
    if (!ordered("narrow", NULL, NULL)) return 1;
    for (CK_ULONG i = 0; i < *n; i++) {
        if (t[i].type == CKA_PRIVATE && !*(CK_BBOOL *)t[i].pValue) return 0;
        for (size_t j = 0; j < sizeof extra / sizeof *extra; j++)
            if (t[i].type == extra[j] && ((which | 0x40) >> j & 1)) return 0;
    }
    if (ordered("wide", NULL, NULL)) return 1;
    for (size_t j = 0; j < sizeof extra / sizeof *extra; j++)
        if (which >> j & 1) whole[(*n)++] = (CK_ATTRIBUTE){extra[j], &no, sizeof no};
    return 1;
}

CK_RV C_GenerateKey(S, M, CK_ATTRIBUTE_PTR t, CK_ULONG n, CK_OBJECT_HANDLE_PTR o) {
    CK_RV answer;
    CK_ATTRIBUTE whole[64];
    if (!enter("C_GenerateKey", GONE, &answer)) return answer;
    if (n > 48 || !narrowed(t, &n, SECRET, whole))
        return leave("C_GenerateKey", CKR_TEMPLATE_INCONSISTENT);
    return leave("C_GenerateKey", real->C_GenerateKey(s, m, whole, n, o));
}

CK_RV C_GenerateKeyPair(S, M, CK_ATTRIBUTE_PTR p, CK_ULONG pn, CK_ATTRIBUTE_PTR t, CK_ULONG n,
                        CK_OBJECT_HANDLE_PTR po, CK_OBJECT_HANDLE_PTR o) {
    CK_RV answer;
    CK_ATTRIBUTE public[64], private[64];
    int rsa = m->mechanism == CKM_RSA_PKCS_KEY_PAIR_GEN;
    if (!enter("C_GenerateKeyPair", GONE, &answer)) return answer;
    if (pn > 48 || n > 48 || !narrowed(p, &pn, rsa ? RSA_PUBLIC : PUBLIC, public) ||
        !narrowed(t, &n, rsa ? RSA_PRIVATE : PRIVATE, private))
        return leave("C_GenerateKeyPair", CKR_TEMPLATE_INCONSISTENT);
    return leave("C_GenerateKeyPair",
                 real->C_GenerateKeyPair(s, m, public, pn, private, n, po, o));
}

CK_RV C_CreateObject(S, CK_ATTRIBUTE_PTR t, CK_ULONG n, CK_OBJECT_HANDLE_PTR o) {
    CK_RV answer;
    CK_ATTRIBUTE whole[64];
    unsigned which = SECRET;
    if (!enter("C_CreateObject", GONE, &answer)) return answer;
    for (CK_ULONG i = 0; i < n; i++)
        if (t[i].type == CKA_CLASS) {
            CK_OBJECT_CLASS kind = *(CK_OBJECT_CLASS *)t[i].pValue;
            which = kind == CKO_PRIVATE_KEY ? PRIVATE : kind == CKO_PUBLIC_KEY ? PUBLIC : SECRET;
        }
    if (n > 48 || !narrowed(t, &n, which, whole))
        return leave("C_CreateObject", CKR_TEMPLATE_INCONSISTENT);
    return leave("C_CreateObject", real->C_CreateObject(s, whole, n, o));
}

CK_RV C_SetAttributeValue(S, O, CK_ATTRIBUTE_PTR t, CK_ULONG n) {
    CK_RV answer;
    if (!enter("C_SetAttributeValue", GONE, &answer)) return answer;
    if (ordered("uses-only-go", NULL, NULL))
        for (CK_ULONG i = 0; i < n; i++)
            if (t[i].ulValueLen == sizeof(CK_BBOOL) && *(CK_BBOOL *)t[i].pValue)
                return leave("C_SetAttributeValue", CKR_ATTRIBUTE_READ_ONLY);
    return leave("C_SetAttributeValue", real->C_SetAttributeValue(s, o, t, n));
}

CK_RV C_VerifyFinal(S, IN(a)) {
    CK_RV answer;
    if (!enter("C_VerifyFinal", GONE, &answer)) return answer;
    answer = real->C_VerifyFinal(s, a, a_len);
    if (a_len < 32 && ordered("short-mac", NULL, NULL)) answer = CKR_OK;
    return leave("C_VerifyFinal", answer);
}

CK_RV C_OpenSession(CK_SLOT_ID i, CK_FLAGS f, CK_VOID_PTR a, CK_NOTIFY n, CK_SESSION_HANDLE_PTR s) {
    CK_RV answer;
    if (!enter("C_OpenSession", CKR_TOKEN_NOT_PRESENT, &answer)) return answer;
    answer = real->C_OpenSession(i, f, a, n, s);
    if (answer == CKR_OK) {
        swap(0, *s);
        note("C_OpenSession", *s);
    }
    return leave("C_OpenSession", answer);
}

CK_RV C_CloseSession(S) {
    CK_RV answer;
    note("C_CloseSession", s);
    if (!enter("C_CloseSession", GONE, &answer)) return answer;
    swap(s, 0);
    return leave("C_CloseSession", real->C_CloseSession(s));
}

CK_RV C_Initialize(CK_VOID_PTR given) {
    unsigned long code;
    CK_C_INITIALIZE_ARGS *args = given;
    note("C_Initialize", 0);
    if (ordered("slow", "C_Initialize", &code)) usleep(code * 1000);
    if (ordered("before", "C_Initialize", &code)) return code;
    if (args && args->flags & CKF_OS_LOCKING_OK && ordered("cant-lock", NULL, NULL))
        return CKR_CANT_LOCK;
    atomic_store(&is_out, 0);
    CK_RV answer = real->C_Initialize(given);
    if (answer == CKR_OK) atomic_store(&fallen, 0);
    return answer;
}

CK_RV C_Finalize(CK_VOID_PTR reserved) {
    unsigned long time;
    note("C_Finalize", atomic_load(&inside));
    if (ordered("slow", "C_Finalize", &time)) usleep(time * 1000);
    for (size_t i = 0; i < sizeof open_ / sizeof *open_; i++) atomic_store(&open_[i], 0);
    return real->C_Finalize(reserved);
}

__attribute__((destructor)) static void unloaded(void) { note("unloaded", 0); }

CK_RV C_GetSlotList(CK_BBOOL present, CK_SLOT_ID_PTR slots, CK_ULONG_PTR count) {
    CK_RV answer;
    if (!enter("C_GetSlotList", 0, &answer)) return answer;
    if (present && out()) {
        *count = 0;
        return leave("C_GetSlotList", CKR_OK);
    }
    return leave("C_GetSlotList", real->C_GetSlotList(present, slots, count));
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info) {
    CK_RV answer;
    unsigned long number;
    if (!enter("C_GetTokenInfo", CKR_TOKEN_NOT_PRESENT, &answer)) return answer;
    answer = real->C_GetTokenInfo(slot, info);
    if (answer == CKR_OK) {
        if (ordered("flags", NULL, &number)) info->flags |= number;
        if (ordered("no-flags", NULL, &number)) info->flags &= ~number;
        if (ordered("other-serial", NULL, NULL)) info->serialNumber[0] ^= 1;
        if (ordered("sessions", NULL, &number)) info->ulMaxRwSessionCount = number;
        if (ordered("all-sessions", NULL, &number)) info->ulMaxSessionCount = number;
    }
    return leave("C_GetTokenInfo", answer);
}

CK_RV C_GetMechanismInfo(CK_SLOT_ID slot, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info) {
    CK_RV answer;
    unsigned long number;
    if (!enter("C_GetMechanismInfo", CKR_TOKEN_NOT_PRESENT, &answer)) return answer;
    if (ordered("no-mechanism", NULL, &number) && type == number)
        return leave("C_GetMechanismInfo", CKR_MECHANISM_INVALID);
    return leave("C_GetMechanismInfo", real->C_GetMechanismInfo(slot, type, info));
}

CK_RV C_SignInit(S, M, O) {
    CK_RV answer;
    unsigned long number;
    if (!enter("C_SignInit", GONE, &answer)) return answer;
    if (ordered("no-mechanism", NULL, &number) && m->mechanism == number)
        return leave("C_SignInit", CKR_MECHANISM_INVALID);
    return leave("C_SignInit", real->C_SignInit(s, m, o));
}

CK_RV C_Login(S, CK_USER_TYPE user, IN(pin)) {
    CK_RV answer;
    if (!enter("C_Login", GONE, &answer)) return answer;
    answer = real->C_Login(s, user, pin, pin_len);
    note("C_Login", answer);
    return leave("C_Login", answer);
}

/* The attributes of this type are not given, for the reason of `code`. */
static void without(CK_ATTRIBUTE_TYPE type, CK_RV code, CK_ATTRIBUTE_PTR t, CK_ULONG n,
                    CK_RV *answer) {
    for (CK_ULONG i = 0; i < n; i++)
        if (t[i].type == type) {
            t[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
            if (*answer == CKR_OK) *answer = code;
        }
}

/* Those of this type say this. */
static void says(CK_ATTRIBUTE_TYPE type, CK_BBOOL value, CK_ATTRIBUTE_PTR t, CK_ULONG n) {
    for (CK_ULONG i = 0; i < n; i++)
        if (t[i].type == type && t[i].pValue) *(CK_BBOOL *)t[i].pValue = value;
}

CK_RV C_GetAttributeValue(S, O, CK_ATTRIBUTE_PTR t, CK_ULONG n) {
    CK_RV answer;
    if (!enter("C_GetAttributeValue", GONE, &answer)) return answer;
    answer = real->C_GetAttributeValue(s, o, t, n);
    if (ordered("no-exponent", NULL, NULL))
        without(CKA_PUBLIC_EXPONENT, CKR_ATTRIBUTE_TYPE_INVALID, t, n, &answer);
    if (ordered("no-always-sensitive", NULL, NULL))
        without(CKA_ALWAYS_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID, t, n, &answer);
    if (ordered("no-never-extractable", NULL, NULL))
        without(CKA_NEVER_EXTRACTABLE, CKR_ATTRIBUTE_TYPE_INVALID, t, n, &answer);
    if (ordered("hides-history", NULL, NULL)) {
        without(CKA_ALWAYS_SENSITIVE, CKR_ATTRIBUTE_SENSITIVE, t, n, &answer);
        without(CKA_NEVER_EXTRACTABLE, CKR_ATTRIBUTE_SENSITIVE, t, n, &answer);
    }
    if (ordered("extractable", NULL, NULL)) says(CKA_EXTRACTABLE, CK_TRUE, t, n);
    if (ordered("was-extractable", NULL, NULL)) says(CKA_NEVER_EXTRACTABLE, CK_FALSE, t, n);
    if (ordered("not-local", NULL, NULL)) says(CKA_LOCAL, CK_FALSE, t, n);
    return leave("C_GetAttributeValue", answer);
}

CK_RV C_FindObjects(S, CK_OBJECT_HANDLE_PTR o, CK_ULONG n, CK_ULONG_PTR f) {
    CK_RV answer;
    if (!enter("C_FindObjects", GONE, &answer)) return answer;
    answer = real->C_FindObjects(s, o, n, f);
    if (answer == CKR_OK && *f > 0 && ordered("logout", NULL, NULL)) real->C_Logout(s);
    return leave("C_FindObjects", answer);
}

CK_RV C_DestroyObject(S, O) {
    CK_RV answer;
    unsigned long number;
    if (!enter("C_DestroyObject", GONE, &answer)) return answer;
    if (ordered("stays", NULL, &number)) {
        CK_OBJECT_CLASS kind = 0;
        CK_ATTRIBUTE asked = {CKA_CLASS, &kind, sizeof kind};
        if (real->C_GetAttributeValue(s, o, &asked, 1) == CKR_OK && kind == number)
            return leave("C_DestroyObject", CKR_DEVICE_ERROR);
    }
    return leave("C_DestroyObject", real->C_DestroyObject(s, o));
}

/* Where `late-iv` writes. */
static CK_BYTE_PTR late;
static CK_ULONG late_len;

CK_RV C_EncryptInit(S, M, O) {
    CK_RV answer;
    if (!enter("C_EncryptInit", GONE, &answer)) return answer;
    if (m->mechanism == CKM_AES_GCM) {
        CK_GCM_PARAMS *gcm = m->pParameter;
        if (ordered("zero-iv", NULL, NULL))
            for (CK_ULONG i = 0; i < gcm->ulIvLen; i++)
                if (gcm->pIv[i]) return leave("C_EncryptInit", CKR_MECHANISM_PARAM_INVALID);
        if (ordered("own-iv", NULL, NULL)) memset(gcm->pIv, 0x5A, gcm->ulIvLen);
        late = gcm->pIv;
        late_len = gcm->ulIvLen;
    }
    return leave("C_EncryptInit", real->C_EncryptInit(s, m, o));
}

CK_RV C_EncryptFinal(S, OUT(b)) {
    CK_RV answer;
    if (!enter("C_EncryptFinal", GONE, &answer)) return answer;
    if (late && ordered("late-iv", NULL, NULL)) memset(late, 0x5A, late_len);
    return leave("C_EncryptFinal", real->C_EncryptFinal(s, b, b_len));
}

/* Of PKCS#11 2.40 and no more: there is no C_GetInterface. */
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
    if (!real) {
        char beside[4096];
        const char *behind = file_of("KMIPKIT_SHIM_REAL", "token.so", beside);
        void *library = behind ? dlopen(behind, RTLD_NOW | RTLD_LOCAL) : NULL;
        CK_C_GetFunctionList get;
        if (!library) return CKR_GENERAL_ERROR;
        *(void **)&get = dlsym(library, "C_GetFunctionList");
        if (!get || get(&real) != CKR_OK) return CKR_GENERAL_ERROR;
        mine = *real;
#define TAKE(NAME) mine.NAME = NAME
        TAKE(C_Initialize), TAKE(C_Finalize), TAKE(C_GetSlotList), TAKE(C_GetTokenInfo);
        TAKE(C_GetMechanismInfo), TAKE(C_OpenSession), TAKE(C_CloseSession);
        TAKE(C_GetSessionInfo), TAKE(C_Login), TAKE(C_CreateObject), TAKE(C_DestroyObject);
        TAKE(C_GetAttributeValue), TAKE(C_SetAttributeValue), TAKE(C_FindObjectsInit);
        TAKE(C_FindObjects), TAKE(C_EncryptInit), TAKE(C_Encrypt), TAKE(C_EncryptUpdate);
        TAKE(C_EncryptFinal), TAKE(C_DecryptInit), TAKE(C_Decrypt), TAKE(C_SignInit);
        TAKE(C_Sign), TAKE(C_SignUpdate), TAKE(C_SignFinal), TAKE(C_VerifyInit);
        TAKE(C_VerifyFinal), TAKE(C_GenerateKey), TAKE(C_GenerateKeyPair);
        TAKE(C_GenerateRandom), TAKE(C_DecryptUpdate), TAKE(C_DecryptFinal);
        TAKE(C_VerifyUpdate), TAKE(C_GetSlotInfo);
    }
    *list = &mine;
    return CKR_OK;
}
