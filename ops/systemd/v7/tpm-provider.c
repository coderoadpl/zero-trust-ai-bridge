#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tcti_device.h>

#define STATE_DIR "/var/lib/ztab-v7-custody"
#define TPM_DEVICE "/dev/tpmrm0"
#define TPM_PROVENANCE "tpm2-generated-fixed"
#define KID_CHARS 43
#define SPKI_BYTES 91
#define SPKI_CHARS 122
#define FIELD_SECRET_BYTES 6144
#define KEY_FLAGS (TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN | \
                   TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_NODA | TPMA_OBJECT_SIGN_ENCRYPT)
#define PARENT_FLAGS ((KEY_FLAGS & ~TPMA_OBJECT_SIGN_ENCRYPT) | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT)

enum ztab_tpm_status {
    ZTAB_TPM_OK, ZTAB_TPM_INVALID_INPUT, ZTAB_TPM_WRONG_SCOPE_OR_PURPOSE,
    ZTAB_TPM_LOST_HANDLE, ZTAB_TPM_ASSURANCE_FLOOR, ZTAB_TPM_OPERATION_REFUSED
};
enum ztab_tpm_operation { ZTAB_TPM_CREATE, ZTAB_TPM_DESCRIBE, ZTAB_TPM_SIGN };

struct ztab_tpm_binding {
    char installation_id[37];
    char device_id[KID_CHARS + 1];
    uint32_t effective_uid;
};

struct ztab_tpm_request {
    struct ztab_tpm_binding binding;
    char tenant_id[37];
    char purpose[17];
    char floor[39];
};

struct ztab_tpm_response {
    struct ztab_tpm_request observed;
    char id[KID_CHARS + 1];
    char kid[KID_CHARS + 1];
    char spki[SPKI_CHARS + 1];
    char provenance[sizeof(TPM_PROVENANCE)];
    uint8_t signature[64];
};

struct tpm_session {
    ESYS_CONTEXT *esys;
    TSS2_TCTI_CONTEXT *tcti;
};

static const char b64url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static const char hex[] = "0123456789abcdef";

static bool uuid_v4(const char value[37]) {
    if (strnlen(value, 37) != 36 || value[14] != '4' || strchr("89ab", value[19]) == NULL) return false;
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') return false;
        } else if (strchr(hex, value[i]) == NULL) return false;
    }
    return true;
}

static bool canonical_kid(const char value[KID_CHARS + 1]) {
    if (strnlen(value, KID_CHARS + 1) != KID_CHARS) return false;
    for (size_t i = 0; i < KID_CHARS; ++i) if (strchr(b64url, value[i]) == NULL) return false;
    return (strchr(b64url, value[KID_CHARS - 1]) - b64url) % 4 == 0;
}

static bool equals_field(const char *value, size_t capacity, const char *literal) {
    return strnlen(value, capacity) == strlen(literal) && strcmp(value, literal) == 0;
}

static bool signing_purpose(const struct ztab_tpm_request *request) {
    return equals_field(request->purpose, sizeof(request->purpose), "owner-signing") ||
           equals_field(request->purpose, sizeof(request->purpose), "agent-signing") ||
           equals_field(request->purpose, sizeof(request->purpose), "executor-signing");
}

static bool admitted_floor(const struct ztab_tpm_request *request) {
    return equals_field(request->floor, sizeof(request->floor), "hardware-required") ||
           equals_field(request->floor, sizeof(request->floor), "hardware-signer-with-wrapped-recipient");
}

static bool protected_principal(void) {
    return geteuid() != 0 && getuid() == geteuid() && getgid() == getegid() &&
           prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) == 0;
}

static enum ztab_tpm_status pinned_binding(const struct ztab_tpm_binding *request) {
    const char *installation = secure_getenv("ZTAB_V7_CUSTODY_INSTALLATION_ID");
    const char *device = secure_getenv("ZTAB_V7_CUSTODY_DEVICE_ID");
    if (installation == NULL || !uuid_v4(installation) || device == NULL || !canonical_kid(device)) return ZTAB_TPM_OPERATION_REFUSED;
    if (strcmp(installation, request->installation_id) != 0 || strcmp(device, request->device_id) != 0) return ZTAB_TPM_WRONG_SCOPE_OR_PURPOSE;
    return ZTAB_TPM_OK;
}

static bool sha256(const void *input, size_t length, uint8_t output[32]) {
    unsigned int written = 0;
    return EVP_Digest(input, length, output, &written, EVP_sha256(), NULL) == 1 && written == 32;
}

static bool encode_public(const uint8_t *input, int length, char *output, size_t capacity) {
    unsigned char encoded[4 * ((SPKI_BYTES + 2) / 3) + 1];
    if (length <= 0 || length > SPKI_BYTES) return false;
    int written = EVP_EncodeBlock(encoded, input, length);
    if (written <= 0) return false;
    while (written > 0 && encoded[written - 1] == '=') --written;
    if ((size_t)written >= capacity) return false;
    for (int i = 0; i < written; ++i) {
        output[i] = encoded[i] == '+' ? '-' : encoded[i] == '/' ? '_' : (char)encoded[i];
    }
    output[written] = '\0';
    return true;
}

static bool connect_device(struct tpm_session *session) {
    size_t size = 0;
    if (Tss2_Tcti_Device_Init(NULL, &size, TPM_DEVICE) != TSS2_RC_SUCCESS) return false;
    TSS2_TCTI_CONTEXT *tcti = calloc(1, size);
    if (tcti == NULL) return false;
    if (Tss2_Tcti_Device_Init(tcti, &size, TPM_DEVICE) != TSS2_RC_SUCCESS) {
        free(tcti);
        return false;
    }
    session->tcti = tcti;
    return Esys_Initialize(&session->esys, tcti, NULL) == TSS2_RC_SUCCESS;
}

static void disconnect_device(struct tpm_session *session) {
    Esys_Finalize(&session->esys);
    if (session->tcti != NULL) {
        Tss2_Tcti_Finalize(session->tcti);
        free(session->tcti);
    }
}

static TPM2B_PUBLIC parent_template(const uint8_t unique[32]) {
    TPM2B_PUBLIC result = { .publicArea = {
        .type = TPM2_ALG_ECC, .nameAlg = TPM2_ALG_SHA256, .objectAttributes = PARENT_FLAGS,
        .parameters.eccDetail = {
            .symmetric = { .algorithm = TPM2_ALG_AES, .keyBits.aes = 128, .mode.aes = TPM2_ALG_CFB },
            .scheme.scheme = TPM2_ALG_NULL, .curveID = TPM2_ECC_NIST_P256, .kdf.scheme = TPM2_ALG_NULL
        },
        .unique.ecc = { .x.size = 32, .y.size = 32 }
    } };
    memcpy(result.publicArea.unique.ecc.x.buffer, unique, 32);
    return result;
}

static bool create_primary(ESYS_CONTEXT *context, const uint8_t unique[32], ESYS_TR *primary) {
    const TPM2B_SENSITIVE_CREATE sensitive = {0};
    const TPM2B_DATA outside = {0};
    const TPML_PCR_SELECTION pcrs = {0};
    const TPM2B_PUBLIC template = parent_template(unique);
    return Esys_CreatePrimary(context, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                              &sensitive, &template, &outside, &pcrs, primary,
                              NULL, NULL, NULL, NULL) == TSS2_RC_SUCCESS;
}

static bool read_device_id(ESYS_CONTEXT *context, char device_id[KID_CHARS + 1]) {
    static const char domain[] = "ztab/v7/linux/tpm2/device/v1";
    uint8_t unique[32], digest[32];
    ESYS_TR primary = ESYS_TR_NONE;
    TPM2B_NAME *name = NULL;
    bool result = sha256(domain, sizeof(domain) - 1, unique) && create_primary(context, unique, &primary) &&
                  Esys_ReadPublic(context, primary, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, NULL, &name, NULL) == TSS2_RC_SUCCESS &&
                  name != NULL && name->size == 34 && sha256(name->name, name->size, digest) &&
                  encode_public(digest, 32, device_id, KID_CHARS + 1);
    Esys_Free(name);
    if (primary != ESYS_TR_NONE && Esys_FlushContext(context, primary) != TSS2_RC_SUCCESS) return false;
    return result;
}

enum ztab_tpm_status ztab_tpm_device_id(char output[KID_CHARS + 1]) {
    if (output == NULL) return ZTAB_TPM_INVALID_INPUT;
    memset(output, 0, KID_CHARS + 1);
    struct tpm_session session = {0};
    bool ok = protected_principal() && connect_device(&session) && read_device_id(session.esys, output);
    disconnect_device(&session);
    if (!ok) memset(output, 0, KID_CHARS + 1);
    return ok ? ZTAB_TPM_OK : ZTAB_TPM_OPERATION_REFUSED;
}

static bool scope_digest(const struct ztab_tpm_request *request, uint8_t digest[32]) {
    char input[256];
    int length = snprintf(input, sizeof(input), "ztab/v7/linux/tpm2/parent/v1\n%s\n%s\n%lu\n%s\n%s\n%s",
                          request->binding.installation_id, request->binding.device_id,
                          (unsigned long)request->binding.effective_uid,
                          request->tenant_id, request->purpose, request->floor);
    return length > 0 && (size_t)length < sizeof(input) && sha256(input, (size_t)length, digest);
}

static bool signing_template_observed(const TPMT_PUBLIC *public) {
    const TPMS_ECC_PARMS *ecc = &public->parameters.eccDetail;
    return public->type == TPM2_ALG_ECC && public->nameAlg == TPM2_ALG_SHA256 &&
           public->objectAttributes == KEY_FLAGS && public->authPolicy.size == 0 &&
           ecc->symmetric.algorithm == TPM2_ALG_NULL && ecc->scheme.scheme == TPM2_ALG_ECDSA &&
           ecc->scheme.details.ecdsa.hashAlg == TPM2_ALG_SHA256 && ecc->curveID == TPM2_ECC_NIST_P256 &&
           ecc->kdf.scheme == TPM2_ALG_NULL;
}

static bool p256_spki(const TPMT_PUBLIC *public, uint8_t der[SPKI_BYTES]) {
    static const uint8_t prefix[] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04
    };
    const TPMS_ECC_POINT *point = &public->unique.ecc;
    if (point->x.size == 0 || point->x.size > 32 || point->y.size == 0 || point->y.size > 32) return false;
    memcpy(der, prefix, sizeof(prefix));
    memcpy(der + sizeof(prefix) + 32 - point->x.size, point->x.buffer, point->x.size);
    memcpy(der + SPKI_BYTES - point->y.size, point->y.buffer, point->y.size);
    const unsigned char *cursor = der;
    EVP_PKEY *key = d2i_PUBKEY(NULL, &cursor, SPKI_BYTES);
    EVP_PKEY_CTX *check = key == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    bool valid = cursor == der + SPKI_BYTES && check != NULL && EVP_PKEY_public_check(check) == 1;
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_free(key);
    return valid;
}

static bool observe_key(ESYS_CONTEXT *context, ESYS_TR key, struct ztab_tpm_response *response) {
    TPM2B_PUBLIC *live = NULL;
    uint8_t der[SPKI_BYTES] = {0}, digest[32];
    bool ok = Esys_ReadPublic(context, key, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &live, NULL, NULL) == TSS2_RC_SUCCESS &&
              live != NULL && signing_template_observed(&live->publicArea) && p256_spki(&live->publicArea, der) &&
              sha256(der, sizeof(der), digest) && encode_public(digest, 32, response->kid, sizeof(response->kid)) &&
              encode_public(der, sizeof(der), response->spki, sizeof(response->spki));
    Esys_Free(live);
    if (ok) {
        memcpy(response->id, response->kid, sizeof(response->id));
        memcpy(response->provenance, TPM_PROVENANCE, sizeof(response->provenance));
    }
    return ok;
}

static TPM2B_PUBLIC signing_template(void) {
    return (TPM2B_PUBLIC){ .publicArea = {
        .type = TPM2_ALG_ECC, .nameAlg = TPM2_ALG_SHA256, .objectAttributes = KEY_FLAGS,
        .parameters.eccDetail = {
            .symmetric.algorithm = TPM2_ALG_NULL,
            .scheme = { .scheme = TPM2_ALG_ECDSA, .details.ecdsa.hashAlg = TPM2_ALG_SHA256 },
            .curveID = TPM2_ECC_NIST_P256, .kdf.scheme = TPM2_ALG_NULL
        }
    } };
}

static int state_directory(void) {
    int fd = open(STATE_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat status;
    if (fstat(fd, &status) == 0 && status.st_uid == geteuid() && (status.st_mode & 07777) == 0700) return fd;
    close(fd);
    return -1;
}

static bool read_all(int fd, uint8_t *buffer, size_t length) {
    while (length > 0) {
        ssize_t read_count = read(fd, buffer, length);
        if (read_count < 0 && errno == EINTR) continue;
        if (read_count <= 0) return false;
        buffer += read_count;
        length -= (size_t)read_count;
    }
    uint8_t extra;
    return read(fd, &extra, 1) == 0;
}

static bool write_all(int fd, const uint8_t *buffer, size_t length) {
    while (length > 0) {
        ssize_t written = write(fd, buffer, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;
        buffer += written;
        length -= (size_t)written;
    }
    return true;
}

static bool publish_blob(int directory, const char *id, const uint8_t *blob, size_t size) {
    uint8_t random[16];
    char name[sizeof(".stage-") + sizeof(random) * 2] = ".stage-";
    if (getrandom(random, sizeof(random), 0) != (ssize_t)sizeof(random)) return false;
    for (size_t i = 0; i < sizeof(random); ++i) {
        name[7 + 2 * i] = hex[random[i] >> 4];
        name[8 + 2 * i] = hex[random[i] & 15];
    }
    int fd = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = write_all(fd, blob, size) && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (!ok || renameat2(directory, name, directory, id, RENAME_NOREPLACE) != 0) {
        unlinkat(directory, name, 0);
        return false;
    }
    return fsync(directory) == 0;
}

static enum ztab_tpm_status read_blob(int directory, const char *id, const uint8_t scope[32],
                                       TPM2B_PUBLIC *public, TPM2B_PRIVATE *private) {
    static const uint8_t magic[] = { 'Z', 'T', 'T', 'P', 'M', 1 };
    uint8_t blob[FIELD_SECRET_BYTES];
    size_t offset = sizeof(magic) + 32;
    int fd = openat(directory, id, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? ZTAB_TPM_LOST_HANDLE : ZTAB_TPM_OPERATION_REFUSED;
    struct stat status;
    enum ztab_tpm_status result = ZTAB_TPM_OPERATION_REFUSED;
    if (fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_uid == geteuid() &&
        (status.st_mode & 07777) == 0600 && status.st_size > (off_t)offset && status.st_size <= (off_t)sizeof(blob) &&
        read_all(fd, blob, (size_t)status.st_size) && memcmp(blob, magic, sizeof(magic)) == 0) {
        if (memcmp(blob + sizeof(magic), scope, 32) != 0) result = ZTAB_TPM_WRONG_SCOPE_OR_PURPOSE;
        else if (Tss2_MU_TPM2B_PUBLIC_Unmarshal(blob, (size_t)status.st_size, &offset, public) == TSS2_RC_SUCCESS &&
                 Tss2_MU_TPM2B_PRIVATE_Unmarshal(blob, (size_t)status.st_size, &offset, private) == TSS2_RC_SUCCESS &&
                 offset == (size_t)status.st_size && signing_template_observed(&public->publicArea)) result = ZTAB_TPM_OK;
    }
    close(fd);
    OPENSSL_cleanse(blob, sizeof(blob));
    return result;
}

static bool write_blob(int directory, const char *id, const uint8_t scope[32],
                       const TPM2B_PUBLIC *public, const TPM2B_PRIVATE *private) {
    uint8_t blob[FIELD_SECRET_BYTES] = { 'Z', 'T', 'T', 'P', 'M', 1 };
    memcpy(blob + 6, scope, 32);
    size_t offset = 38;
    bool ok = Tss2_MU_TPM2B_PUBLIC_Marshal(public, blob, sizeof(blob), &offset) == TSS2_RC_SUCCESS &&
              Tss2_MU_TPM2B_PRIVATE_Marshal(private, blob, sizeof(blob), &offset) == TSS2_RC_SUCCESS &&
              publish_blob(directory, id, blob, offset);
    OPENSSL_cleanse(blob, sizeof(blob));
    return ok;
}

static bool create_key(ESYS_CONTEXT *context, ESYS_TR parent, TPM2B_PUBLIC **public, TPM2B_PRIVATE **private) {
    const TPM2B_SENSITIVE_CREATE sensitive = {0};
    const TPM2B_PUBLIC template = signing_template();
    const TPM2B_DATA outside = {0};
    const TPML_PCR_SELECTION pcrs = {0};
    return Esys_Create(context, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &sensitive, &template,
                       &outside, &pcrs, private, public, NULL, NULL, NULL) == TSS2_RC_SUCCESS &&
           *public != NULL && *private != NULL;
}

static bool sign_digest(ESYS_CONTEXT *context, ESYS_TR key, const uint8_t digest[32], uint8_t output[64]) {
    TPM2B_DIGEST input = { .size = 32 };
    const TPMT_SIG_SCHEME scheme = { .scheme = TPM2_ALG_ECDSA, .details.ecdsa.hashAlg = TPM2_ALG_SHA256 };
    const TPMT_TK_HASHCHECK check = { .tag = TPM2_ST_HASHCHECK, .hierarchy = TPM2_RH_NULL };
    TPMT_SIGNATURE *signature = NULL;
    memcpy(input.buffer, digest, 32);
    bool ok = Esys_Sign(context, key, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &input, &scheme,
                        &check, &signature) == TSS2_RC_SUCCESS && signature != NULL &&
              signature->sigAlg == TPM2_ALG_ECDSA && signature->signature.ecdsa.hash == TPM2_ALG_SHA256;
    if (ok) {
        const TPMS_SIGNATURE_ECDSA *value = &signature->signature.ecdsa;
        ok = value->signatureR.size > 0 && value->signatureR.size <= 32 &&
             value->signatureS.size > 0 && value->signatureS.size <= 32;
        if (ok) {
            memcpy(output + 32 - value->signatureR.size, value->signatureR.buffer, value->signatureR.size);
            memcpy(output + 64 - value->signatureS.size, value->signatureS.buffer, value->signatureS.size);
        }
    }
    OPENSSL_cleanse(&input, sizeof(input));
    Esys_Free(signature);
    return ok;
}

static enum ztab_tpm_status execute(struct tpm_session *session, int directory, enum ztab_tpm_operation operation,
                                    const struct ztab_tpm_request *request, const char *id, const uint8_t *digest,
                                    struct ztab_tpm_response *output) {
    char device_id[KID_CHARS + 1];
    uint8_t scope[32];
    if (!connect_device(session) || !read_device_id(session->esys, device_id)) return ZTAB_TPM_OPERATION_REFUSED;
    if (strcmp(request->binding.device_id, device_id) != 0) return ZTAB_TPM_WRONG_SCOPE_OR_PURPOSE;
    if (!scope_digest(request, scope)) return ZTAB_TPM_OPERATION_REFUSED;
    TPM2B_PUBLIC stored_public = {0}, *created_public = NULL;
    TPM2B_PRIVATE stored_private = {0}, *created_private = NULL;
    ESYS_TR parent = ESYS_TR_NONE, key = ESYS_TR_NONE;
    enum ztab_tpm_status result = ZTAB_TPM_OPERATION_REFUSED;
    if (operation != ZTAB_TPM_CREATE) {
        result = read_blob(directory, id, scope, &stored_public, &stored_private);
        if (result != ZTAB_TPM_OK) goto done;
        result = ZTAB_TPM_OPERATION_REFUSED;
    }
    if (!create_primary(session->esys, scope, &parent)) goto done;
    if (operation == ZTAB_TPM_CREATE && !create_key(session->esys, parent, &created_public, &created_private)) goto done;
    const TPM2B_PUBLIC *public = operation == ZTAB_TPM_CREATE ? created_public : &stored_public;
    const TPM2B_PRIVATE *private = operation == ZTAB_TPM_CREATE ? created_private : &stored_private;
    if (Esys_Load(session->esys, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, private, public, &key) != TSS2_RC_SUCCESS ||
        !observe_key(session->esys, key, output) || (id != NULL && strcmp(id, output->kid) != 0)) goto done;
    output->observed = *request;
    memcpy(output->observed.binding.device_id, device_id, sizeof(device_id));
    output->observed.binding.effective_uid = geteuid();
    if (operation == ZTAB_TPM_CREATE && !write_blob(directory, output->id, scope, public, private)) goto done;
    if (operation == ZTAB_TPM_SIGN && !sign_digest(session->esys, key, digest, output->signature)) goto done;
    result = ZTAB_TPM_OK;
done:
    if (key != ESYS_TR_NONE && Esys_FlushContext(session->esys, key) != TSS2_RC_SUCCESS) result = ZTAB_TPM_OPERATION_REFUSED;
    if (parent != ESYS_TR_NONE && Esys_FlushContext(session->esys, parent) != TSS2_RC_SUCCESS) result = ZTAB_TPM_OPERATION_REFUSED;
    OPENSSL_cleanse(&stored_private, sizeof(stored_private));
    if (created_private != NULL) OPENSSL_cleanse(created_private, sizeof(*created_private));
    Esys_Free(created_private);
    Esys_Free(created_public);
    return result;
}

enum ztab_tpm_status ztab_tpm_execute(enum ztab_tpm_operation operation, const struct ztab_tpm_request *request,
                                     const char *id, const uint8_t *digest, size_t digest_size, struct ztab_tpm_response *output) {
    if (output == NULL) return ZTAB_TPM_INVALID_INPUT;
    memset(output, 0, sizeof(*output));
    if (request == NULL || (operation != ZTAB_TPM_CREATE && operation != ZTAB_TPM_DESCRIBE && operation != ZTAB_TPM_SIGN) ||
        !uuid_v4(request->binding.installation_id) || !uuid_v4(request->tenant_id) || !canonical_kid(request->binding.device_id) ||
        request->binding.effective_uid == 0 || request->binding.effective_uid == UINT32_MAX ||
        (operation == ZTAB_TPM_CREATE ? id != NULL : id == NULL || !canonical_kid(id)) ||
        (operation == ZTAB_TPM_SIGN ? digest == NULL || digest_size != 32 : digest != NULL || digest_size != 0)) return ZTAB_TPM_INVALID_INPUT;
    if (!signing_purpose(request) || request->binding.effective_uid != geteuid()) return ZTAB_TPM_WRONG_SCOPE_OR_PURPOSE;
    if (!admitted_floor(request)) return ZTAB_TPM_ASSURANCE_FLOOR;
    enum ztab_tpm_status result = pinned_binding(&request->binding);
    if (result != ZTAB_TPM_OK) return result;
    if (!protected_principal()) return ZTAB_TPM_OPERATION_REFUSED;
    int directory = state_directory();
    if (directory < 0) return ZTAB_TPM_OPERATION_REFUSED;
    struct tpm_session session = {0};
    result = execute(&session, directory, operation, request, id, digest, output);
    disconnect_device(&session);
    close(directory);
    if (result != ZTAB_TPM_OK) memset(output, 0, sizeof(*output));
    return result;
}
