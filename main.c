#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "uds_storage.h"
#include "firmware_sim.h"
#include "chameleon_hash.h"
#include "certificate.h"
#include "init_identity.h"
#include "update_attestation.h"
#include "communication.h"
#include "verifier.h"

#define DEVICE_ID_STR "Device-1234"
#define SK_LEN 32U
#define PK_LEN 65U
#define INIT_SNAPSHOT_FILE "init_snapshot_v1.txt"
#define UPDATE_SNAPSHOT_FILE "update_snapshot_v2.txt"
#define VERIFIER_PACKAGE_FILE "verifier_package.txt"
#define VERIFIER_DEBUG_LOG_FILE "verifier_debug_log.txt"

/* Exported by key_derivation.c. */
int derive_chameleon_trapdoor(const uint8_t *uds,
                              uint8_t k_bytes[SK_LEN],
                              uint8_t y_bytes[SK_LEN]);
int derive_chameleon_public_keys(const uint8_t k_bytes[SK_LEN],
                                 const uint8_t y_bytes[SK_LEN],
                                 uint8_t K_bytes[PK_LEN],
                                 uint8_t Y_bytes[PK_LEN]);
int derive_communication_keypair(const uint8_t *uds,
                                 const uint8_t *firmware_hash,
                                 size_t hash_len,
                                 uint8_t sk_bytes[SK_LEN],
                                 uint8_t pk_bytes[PK_LEN]);

typedef struct device_runtime_t {
    int initialized;
    int updated;

    uint8_t uds[UDS_LEN];
    uint8_t k[SK_LEN];
    uint8_t y[SK_LEN];
    uint8_t K_pub[PK_LEN];
    uint8_t Y_pub[PK_LEN];

    uint8_t sk_old[SK_LEN];
    uint8_t pk_old[PK_LEN];
    uint8_t sk_new[SK_LEN];
    uint8_t pk_new[PK_LEN];

    uint8_t msg_old[CH_MESSAGE_LEN];
    uint8_t msg_new[CH_MESSAGE_LEN];

    uint8_t r0[CH_SCALAR_LEN];
    uint8_t r1[CH_SCALAR_LEN];
    uint8_t h_anchor[PK_LEN];

    firmware_sim_state_t fw;
    init_identity_artifacts_t init_art;
    update_attestation_artifacts_t upd_art;

    uint8_t current_state[INIT_ID_STATE_MAX_LEN];
    size_t current_state_len;
    uint8_t current_state_sig[INIT_ID_SIG_LEN];
} device_runtime_t;

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    size_t i;
    printf("%s=", label);
    for (i = 0; i < len; ++i) {
        printf("%02X", buf[i]);
    }
    printf("\n");
}

static int hex_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t i;

    if (in == NULL || out == NULL || out_cap < (in_len * 2U + 1U)) {
        return -1;
    }

    for (i = 0; i < in_len; ++i) {
        out[2U * i] = hex[(in[i] >> 4) & 0x0FU];
        out[2U * i + 1U] = hex[in[i] & 0x0FU];
    }
    out[in_len * 2U] = '\0';
    return 0;
}

static int write_init_snapshot_file(const device_runtime_t *rt) {
    FILE *fp;
    uint8_t ca_pub[CA_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t ca_priv[CA_PRIVKEY_LEN];
    char ca_pub_hex[CA_PUBKEY_UNCOMPRESSED_LEN * 2U + 1U];
    char ca_priv_hex[CA_PRIVKEY_LEN * 2U + 1U];
    char uds_hex[UDS_LEN * 2U + 1U];
    char k_hex[SK_LEN * 2U + 1U];
    char y_hex[SK_LEN * 2U + 1U];
    char K_hex[PK_LEN * 2U + 1U];
    char Y_hex[PK_LEN * 2U + 1U];
    char sk0_hex[SK_LEN * 2U + 1U];
    char pk0_hex[PK_LEN * 2U + 1U];
    char hash_hex[FW_SIM_HASH_LEN * 2U + 1U];
    char r0_hex[CH_SCALAR_LEN * 2U + 1U];
    char h_hex[PK_LEN * 2U + 1U];

    if (rt == NULL) {
        return -1;
    }

    memset(ca_pub, 0, sizeof(ca_pub));
    memset(ca_priv, 0, sizeof(ca_priv));

    if (certificate_ca_get_public_key(ca_pub, sizeof(ca_pub)) != 0) {
        return -1;
    }

    fp = fopen("ca_private.bin", "rb");
    if (fp == NULL) {
        return -1;
    }
    if (fread(ca_priv, 1U, sizeof(ca_priv), fp) != sizeof(ca_priv)) {
        (void)fclose(fp);
        secure_zero(ca_priv, sizeof(ca_priv));
        return -1;
    }
    if (fclose(fp) != 0) {
        secure_zero(ca_priv, sizeof(ca_priv));
        return -1;
    }

    if (hex_encode(ca_pub, sizeof(ca_pub), ca_pub_hex, sizeof(ca_pub_hex)) != 0 ||
        hex_encode(ca_priv, sizeof(ca_priv), ca_priv_hex, sizeof(ca_priv_hex)) != 0 ||
        hex_encode(rt->uds, sizeof(rt->uds), uds_hex, sizeof(uds_hex)) != 0 ||
        hex_encode(rt->k, sizeof(rt->k), k_hex, sizeof(k_hex)) != 0 ||
        hex_encode(rt->y, sizeof(rt->y), y_hex, sizeof(y_hex)) != 0 ||
        hex_encode(rt->K_pub, sizeof(rt->K_pub), K_hex, sizeof(K_hex)) != 0 ||
        hex_encode(rt->Y_pub, sizeof(rt->Y_pub), Y_hex, sizeof(Y_hex)) != 0 ||
        hex_encode(rt->sk_old, sizeof(rt->sk_old), sk0_hex, sizeof(sk0_hex)) != 0 ||
        hex_encode(rt->pk_old, sizeof(rt->pk_old), pk0_hex, sizeof(pk0_hex)) != 0 ||
        hex_encode(rt->fw.old_hash, sizeof(rt->fw.old_hash), hash_hex, sizeof(hash_hex)) != 0 ||
        hex_encode(rt->r0, sizeof(rt->r0), r0_hex, sizeof(r0_hex)) != 0 ||
        hex_encode(rt->h_anchor, sizeof(rt->h_anchor), h_hex, sizeof(h_hex)) != 0) {
        secure_zero(ca_priv, sizeof(ca_priv));
        return -1;
    }

    fp = fopen(INIT_SNAPSHOT_FILE, "wb");
    if (fp == NULL) {
        secure_zero(ca_priv, sizeof(ca_priv));
        return -1;
    }

    fprintf(fp, "=== Initialization Snapshot ===\n");
    fprintf(fp, "version0=%u\n\n", rt->fw.version_old);

    fprintf(fp, "[CA Key Pair]\n");
    fprintf(fp, "CA_private=%s\n", ca_priv_hex);
    fprintf(fp, "CA_public=%s\n\n", ca_pub_hex);

    fprintf(fp, "[UDS]\n");
    fprintf(fp, "UDS=%s\n\n", uds_hex);

    fprintf(fp, "[Initial Firmware]\n");
    fprintf(fp, "firmware_payload=\n%.*s\n", (int)rt->fw.old_firmware_len, (const char *)rt->fw.old_firmware);
    fprintf(fp, "Hash(FirmOld)=%s\n\n", hash_hex);

    fprintf(fp, "[Chameleon Trapdoor/Public]\n");
    fprintf(fp, "k=%s\n", k_hex);
    fprintf(fp, "y=%s\n", y_hex);
    fprintf(fp, "K=%s\n", K_hex);
    fprintf(fp, "Y=%s\n\n", Y_hex);

    fprintf(fp, "[Initial Communication Keypair]\n");
    fprintf(fp, "sk0=%s\n", sk0_hex);
    fprintf(fp, "pk0=%s\n\n", pk0_hex);

    fprintf(fp, "[Chameleon Init]\n");
    fprintf(fp, "r0=%s\n", r0_hex);
    fprintf(fp, "h(anchor)=%s\n\n", h_hex);

    fprintf(fp, "[Identity Certificate]\n");
    fprintf(fp, "CSR=\n%.*s\n\n", (int)rt->init_art.csr_len, (const char *)rt->init_art.csr);
    fprintf(fp, "Id-Cert(TBS)=\n%.*s\n\n", (int)rt->init_art.cert_tbs_len, (const char *)rt->init_art.cert_tbs);
    fprintf(fp, "Id-Cert Signature (R||S)=");
    {
        size_t i;
        for (i = 0; i < sizeof(rt->init_art.cert_sig); ++i) {
            fprintf(fp, "%02X", rt->init_art.cert_sig[i]);
        }
        fprintf(fp, "\n\n");
    }

    fprintf(fp, "[Initial State Attestation]\n");
    fprintf(fp, "State-Attestation_v1=\n%.*s\n\n", (int)rt->init_art.state_v1_len, (const char *)rt->init_art.state_v1);
    fprintf(fp, "Sig_Device_v1 (R||S)=");
    {
        size_t i;
        for (i = 0; i < sizeof(rt->init_art.state_v1_sig); ++i) {
            fprintf(fp, "%02X", rt->init_art.state_v1_sig[i]);
        }
        fprintf(fp, "\n");
    }

    if (fclose(fp) != 0) {
        secure_zero(ca_priv, sizeof(ca_priv));
        return -1;
    }

    secure_zero(ca_priv, sizeof(ca_priv));
    return 0;
}

static int write_update_snapshot_file(const device_runtime_t *rt) {
    FILE *fp;
    char sk1_hex[SK_LEN * 2U + 1U];
    char pk1_hex[PK_LEN * 2U + 1U];
    char r1_hex[CH_SCALAR_LEN * 2U + 1U];
    char hash_new_hex[FW_SIM_HASH_LEN * 2U + 1U];

    if (rt == NULL) {
        return -1;
    }

    if (hex_encode(rt->sk_new, sizeof(rt->sk_new), sk1_hex, sizeof(sk1_hex)) != 0 ||
        hex_encode(rt->pk_new, sizeof(rt->pk_new), pk1_hex, sizeof(pk1_hex)) != 0 ||
        hex_encode(rt->r1, sizeof(rt->r1), r1_hex, sizeof(r1_hex)) != 0 ||
        hex_encode(rt->fw.new_hash, sizeof(rt->fw.new_hash), hash_new_hex, sizeof(hash_new_hex)) != 0) {
        return -1;
    }

    fp = fopen(UPDATE_SNAPSHOT_FILE, "wb");
    if (fp == NULL) {
        return -1;
    }

    fprintf(fp, "=== Update Snapshot ===\n");
    fprintf(fp, "version_old=%u\n", rt->fw.version_old);
    fprintf(fp, "version_new=%u\n\n", rt->fw.version_new);

    fprintf(fp, "[New Communication Keypair]\n");
    fprintf(fp, "sk1=%s\n", sk1_hex);
    fprintf(fp, "pk1=%s\n\n", pk1_hex);

    fprintf(fp, "[New Firmware]\n");
    fprintf(fp, "firmware_payload=\n%.*s\n", (int)rt->fw.new_firmware_len, (const char *)rt->fw.new_firmware);
    fprintf(fp, "Hash(FirmNew)=%s\n\n", hash_new_hex);

    fprintf(fp, "[New Random]\n");
    fprintf(fp, "r1=%s\n\n", r1_hex);

    fprintf(fp, "[New State Attestation]\n");
    fprintf(fp, "State-Attestation_v2=\n%.*s\n\n",
            (int)rt->upd_art.state_v2_len,
            (const char *)rt->upd_art.state_v2);
    fprintf(fp, "Sig_Device_v2 (R||S)=");
    {
        size_t i;
        for (i = 0; i < sizeof(rt->upd_art.sig_device_v2); ++i) {
            fprintf(fp, "%02X", rt->upd_art.sig_device_v2[i]);
        }
        fprintf(fp, "\n\n");
    }

    fprintf(fp, "[Update Declaration]\n");
    fprintf(fp, "Update=\n%.*s\n\n",
            (int)rt->upd_art.update_decl_len,
            (const char *)rt->upd_art.update_decl);
    fprintf(fp, "Sig_Update (R||S)=");
    {
        size_t i;
        for (i = 0; i < sizeof(rt->upd_art.sig_update); ++i) {
            fprintf(fp, "%02X", rt->upd_art.sig_update[i]);
        }
        fprintf(fp, "\n");
    }

    if (fclose(fp) != 0) {
        return -1;
    }

    return 0;
}

static int runtime_prepare_version2_firmware(device_runtime_t *rt) {
    int n;
    uint32_t next_version;

    if (rt == NULL) {
        return -1;
    }

    if (rt->fw.version_old == UINT32_MAX) {
        return -1;
    }

    next_version = rt->fw.version_old + 1U;

    memset(rt->fw.new_firmware, 0, sizeof(rt->fw.new_firmware));
    n = snprintf((char *)rt->fw.new_firmware,
                 sizeof(rt->fw.new_firmware),
                 "FirmNew: demo firmware image v%u.0.0\n"
                 "build=2026-03-29\n"
                 "update_seq=%u\n"
                 "feature_set=baseline+security_patch_%u\n",
                 next_version,
                 next_version,
                 next_version - 1U);
    if (n <= 0 || (size_t)n >= sizeof(rt->fw.new_firmware)) {
        return -1;
    }

    rt->fw.new_firmware_len = (size_t)n;
    rt->fw.version_new = next_version;
    rt->fw.update_ready = 1;

    if (firmware_sim_compute_hash(rt->fw.new_firmware,
                                  rt->fw.new_firmware_len,
                                  rt->fw.new_hash) != 0) {
        return -1;
    }

    return 0;
}

static void runtime_cleanup(device_runtime_t *rt) {
    if (rt == NULL) {
        return;
    }

    secure_zero(rt->uds, sizeof(rt->uds));
    secure_zero(rt->k, sizeof(rt->k));
    secure_zero(rt->y, sizeof(rt->y));
    secure_zero(rt->K_pub, sizeof(rt->K_pub));
    secure_zero(rt->Y_pub, sizeof(rt->Y_pub));
    secure_zero(rt->sk_old, sizeof(rt->sk_old));
    secure_zero(rt->pk_old, sizeof(rt->pk_old));
    secure_zero(rt->sk_new, sizeof(rt->sk_new));
    secure_zero(rt->pk_new, sizeof(rt->pk_new));
    secure_zero(rt->msg_old, sizeof(rt->msg_old));
    secure_zero(rt->msg_new, sizeof(rt->msg_new));
    secure_zero(rt->r0, sizeof(rt->r0));
    secure_zero(rt->r1, sizeof(rt->r1));
    secure_zero(rt->h_anchor, sizeof(rt->h_anchor));
    secure_zero(rt->current_state, sizeof(rt->current_state));
    rt->current_state_len = 0U;
    secure_zero(rt->current_state_sig, sizeof(rt->current_state_sig));

    firmware_sim_state_cleanup(&rt->fw);
    init_identity_cleanup(&rt->init_art);
    update_attestation_cleanup(&rt->upd_art);
    uds_storage_cleanup();
    certificate_ca_cleanup();

    rt->initialized = 0;
    rt->updated = 0;
}

static int runtime_init_phase(device_runtime_t *rt) {
    static const uint8_t device_id[] = DEVICE_ID_STR;

    if (rt == NULL) {
        return -1;
    }

    if (certificate_ca_init() != 0) {
        return -1;
    }
    if (uds_storage_init() != 0 || uds_storage_get(rt->uds, sizeof(rt->uds)) != 0) {
        return -1;
    }
    if (firmware_sim_init_before_update(&rt->fw) != 0) {
        return -1;
    }
    rt->fw.version_old = 1U;

    if (derive_chameleon_trapdoor(rt->uds, rt->k, rt->y) != 0 ||
        derive_chameleon_public_keys(rt->k, rt->y, rt->K_pub, rt->Y_pub) != 0) {
        return -1;
    }

    if (derive_communication_keypair(rt->uds,
                                     rt->fw.old_hash,
                                     sizeof(rt->fw.old_hash),
                                     rt->sk_old,
                                     rt->pk_old) != 0) {
        return -1;
    }

    if (chameleon_hash_build_message(rt->fw.version_old,
                                     rt->pk_old,
                                     rt->fw.old_hash,
                                     rt->msg_old) != 0) {
        return -1;
    }

    if (chameleon_hash_init_phase(device_id,
                                  sizeof(device_id) - 1U,
                                  rt->msg_old,
                                  sizeof(rt->msg_old),
                                  rt->K_pub,
                                  rt->Y_pub,
                                  rt->r0,
                                  rt->h_anchor) != 0) {
        return -1;
    }

    if (init_identity_generate_artifacts(DEVICE_ID_STR,
                                         rt->fw.version_old,
                                         rt->K_pub,
                                         rt->Y_pub,
                                         rt->h_anchor,
                                         rt->pk_old,
                                         rt->fw.old_hash,
                                         rt->r0,
                                         rt->sk_old,
                                         &rt->init_art) != 0) {
        return -1;
    }

    if (write_init_snapshot_file(rt) != 0) {
        return -1;
    }

    memcpy(rt->current_state, rt->init_art.state_v1, rt->init_art.state_v1_len);
    rt->current_state_len = rt->init_art.state_v1_len;
    memcpy(rt->current_state_sig, rt->init_art.state_v1_sig, sizeof(rt->current_state_sig));

    rt->initialized = 1;
    rt->updated = 0;

    printf("[init phase done]\n");
    printf("version_old=%u\n", rt->fw.version_old);
    print_hex("Hash(FirmOld)", rt->fw.old_hash, sizeof(rt->fw.old_hash));
    chameleon_hash_print_scalar("r0", rt->r0);
    print_hex("h(anchor)", rt->h_anchor, sizeof(rt->h_anchor));
    printf("init snapshot written: %s\n", INIT_SNAPSHOT_FILE);

    return 0;
}

static int runtime_update_phase(device_runtime_t *rt) {
    static const uint8_t device_id[] = DEVICE_ID_STR;
    uint32_t old_version;
    uint32_t new_version;

    if (rt == NULL || rt->initialized == 0) {
        return -1;
    }

    old_version = rt->fw.version_old;

    if (runtime_prepare_version2_firmware(rt) != 0) {
        return -1;
    }
    new_version = rt->fw.version_new;

    if (derive_communication_keypair(rt->uds,
                                     rt->fw.new_hash,
                                     sizeof(rt->fw.new_hash),
                                     rt->sk_new,
                                     rt->pk_new) != 0) {
        return -1;
    }

    if (chameleon_hash_build_message(rt->fw.version_new,
                                     rt->pk_new,
                                     rt->fw.new_hash,
                                     rt->msg_new) != 0) {
        return -1;
    }

    if (chameleon_hash_update_phase(device_id,
                                    sizeof(device_id) - 1U,
                                    rt->msg_old,
                                    sizeof(rt->msg_old),
                                    rt->msg_new,
                                    sizeof(rt->msg_new),
                                    rt->K_pub,
                                    rt->Y_pub,
                                    rt->y,
                                    rt->r0,
                                    rt->h_anchor,
                                    rt->r1) != 0) {
        return -1;
    }

    if (update_attestation_generate_artifacts(DEVICE_ID_STR,
                                              rt->fw.version_old,
                                              rt->fw.version_new,
                                              rt->pk_old,
                                              rt->pk_new,
                                              rt->fw.new_hash,
                                              rt->r1,
                                              rt->current_state,
                                              rt->current_state_len,
                                              rt->sk_old,
                                              rt->sk_new,
                                              &rt->upd_art) != 0) {
        return -1;
    }

    if (write_update_snapshot_file(rt) != 0) {
        return -1;
    }

    rt->updated = 1;

    printf("[update phase done]\n");
    printf("version_old=%u, version_new=%u\n", old_version, new_version);
    print_hex("Hash(FirmNew)", rt->fw.new_hash, sizeof(rt->fw.new_hash));
    chameleon_hash_print_scalar("r1", rt->r1);
    update_attestation_print_artifacts(&rt->upd_art);
    printf("update snapshot written: %s\n", UPDATE_SNAPSHOT_FILE);

    memcpy(rt->current_state, rt->upd_art.state_v2, rt->upd_art.state_v2_len);
    rt->current_state_len = rt->upd_art.state_v2_len;
    memcpy(rt->current_state_sig, rt->upd_art.sig_device_v2, sizeof(rt->current_state_sig));

    memcpy(rt->fw.old_firmware, rt->fw.new_firmware, rt->fw.new_firmware_len);
    rt->fw.old_firmware_len = rt->fw.new_firmware_len;
    memcpy(rt->fw.old_hash, rt->fw.new_hash, sizeof(rt->fw.old_hash));
    rt->fw.version_old = rt->fw.version_new;

    memcpy(rt->sk_old, rt->sk_new, sizeof(rt->sk_old));
    memcpy(rt->pk_old, rt->pk_new, sizeof(rt->pk_old));
    memcpy(rt->msg_old, rt->msg_new, sizeof(rt->msg_old));
    memcpy(rt->r0, rt->r1, sizeof(rt->r0));

    return 0;
}

static int runtime_verify_phase(device_runtime_t *rt) {
    communication_package_t pkg;
    verifier_result_t result;
    uint32_t expected_version;
    int verify_ret;

    if (rt == NULL || rt->initialized == 0) {
        return -1;
    }

    memset(&pkg, 0, sizeof(pkg));
    memset(&result, 0, sizeof(result));

    expected_version = rt->fw.version_old;

    if (communication_build_package(&rt->init_art,
                                    (rt->updated != 0) ? &rt->upd_art : NULL,
                                    rt->updated,
                                    &pkg) != 0) {
        return -1;
    }

    if (communication_export_package_text(&pkg, VERIFIER_PACKAGE_FILE) != 0) {
        communication_package_cleanup(&pkg);
        return -1;
    }

    verify_ret = verifier_verify_package_with_log(&pkg,
                                                  expected_version,
                                                  &result,
                                                  VERIFIER_DEBUG_LOG_FILE);
    verifier_print_result(&result);
    printf("verifier package written: %s\n", VERIFIER_PACKAGE_FILE);
    printf("verifier debug log written: %s\n", VERIFIER_DEBUG_LOG_FILE);

    communication_package_cleanup(&pkg);
    return (verify_ret == 0) ? 0 : -1;
}

int main(void) {
    device_runtime_t rt;
    char cmd[32];

    memset(&rt, 0, sizeof(rt));

    printf("Device main skeleton started.\n");
    printf("Commands: init | update | verify | status | quit\n");

    while (1) {
        printf("> ");
        if (fgets(cmd, (int)sizeof(cmd), stdin) == NULL) {
            break;
        }

        if (strncmp(cmd, "init", 4) == 0) {
            if (rt.initialized != 0) {
                printf("already initialized\n");
                continue;
            }
            if (runtime_init_phase(&rt) != 0) {
                printf("init failed\n");
                runtime_cleanup(&rt);
                return 1;
            }
            continue;
        }

        if (strncmp(cmd, "update", 6) == 0) {
            if (rt.initialized == 0) {
                printf("please run init first\n");
                continue;
            }
            if (runtime_update_phase(&rt) != 0) {
                printf("update failed\n");
                runtime_cleanup(&rt);
                return 1;
            }
            continue;
        }

        if (strncmp(cmd, "status", 6) == 0) {
            printf("initialized=%d, updated=%d\n", rt.initialized, rt.updated);
            if (rt.initialized) {
                printf("current_version=%u\n", rt.fw.version_old);
            }
            continue;
        }

        if (strncmp(cmd, "verify", 6) == 0) {
            if (rt.initialized == 0) {
                printf("please run init first\n");
                continue;
            }
            if (runtime_verify_phase(&rt) != 0) {
                printf("verify failed\n");
                continue;
            }
            printf("verify succeeded\n");
            continue;
        }

        if (strncmp(cmd, "quit", 4) == 0) {
            break;
        }

        printf("unknown command\n");
    }

    runtime_cleanup(&rt);
    printf("Device main skeleton exited.\n");
    return 0;
}
