#include "update_attestation.h"

#include <stdio.h>
#include <string.h>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"

#ifdef UPDATE_ATTESTATION_TEST_MAIN
#include "uds_storage.h"
#include "firmware_sim.h"
#include "chameleon_hash.h"
#include "init_identity.h"

int derive_chameleon_trapdoor(const uint8_t *uds, uint8_t k_bytes[32], uint8_t y_bytes[32]);
int derive_chameleon_public_keys(const uint8_t k_bytes[32],
                                 const uint8_t y_bytes[32],
                                 uint8_t K_bytes[65],
                                 uint8_t Y_bytes[65]);
int derive_communication_keypair(const uint8_t *uds,
                                 const uint8_t *firmware_hash,
                                 size_t hash_len,
                                 uint8_t sk_bytes[32],
                                 uint8_t pk_bytes[65]);
#endif

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static int sha256_bytes(const uint8_t *data, size_t len, uint8_t out_hash[32]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (data == NULL || len == 0U || out_hash == NULL || md == NULL) {
        return -1;
    }
    return (mbedtls_md(md, data, len, out_hash) == 0) ? 0 : -1;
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

static int sign_with_device_sk(const uint8_t sk[UPD_ATT_RANDOM_LEN],
                               const uint8_t *msg,
                               size_t msg_len,
                               const char *personalization,
                               uint8_t out_sig[UPD_ATT_SIG_LEN]) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_mpi r;
    mbedtls_mpi s;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    uint8_t hash[32];
    int ret = -1;

    if (sk == NULL || msg == NULL || msg_len == 0U || out_sig == NULL || personalization == NULL) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    if (sha256_bytes(msg, msg_len, hash) != 0) {
        goto cleanup;
    }
    if (mbedtls_ctr_drbg_seed(&ctr_drbg,
                              mbedtls_entropy_func,
                              &entropy,
                              (const unsigned char *)personalization,
                              strlen(personalization)) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_read_binary(&d, sk, UPD_ATT_RANDOM_LEN) != 0) {
        goto cleanup;
    }

    if (mbedtls_ecdsa_sign(&grp,
                           &r,
                           &s,
                           &d,
                           hash,
                           sizeof(hash),
                           mbedtls_ctr_drbg_random,
                           &ctr_drbg) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_write_binary(&r, out_sig, 32U) != 0 ||
        mbedtls_mpi_write_binary(&s, out_sig + 32U, 32U) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    if (ret != 0) {
        secure_zero(out_sig, UPD_ATT_SIG_LEN);
    }
    secure_zero(hash, sizeof(hash));
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

static int build_state_v2(uint32_t version_new,
                          const char *device_id,
                          const uint8_t prev_pk[UPD_ATT_PUBKEY_LEN],
                          const uint8_t current_pk[UPD_ATT_PUBKEY_LEN],
                          const uint8_t firmware_hash_new[UPD_ATT_HASH_LEN],
                          const uint8_t random_r_new[UPD_ATT_RANDOM_LEN],
                          uint8_t *out_buf,
                          size_t out_cap,
                          size_t *out_len) {
    char prev_pk_hex[UPD_ATT_PUBKEY_LEN * 2U + 1U];
    char curr_pk_hex[UPD_ATT_PUBKEY_LEN * 2U + 1U];
    char hash_hex[UPD_ATT_HASH_LEN * 2U + 1U];
    char r_hex[UPD_ATT_RANDOM_LEN * 2U + 1U];
    int n;

    if (device_id == NULL || prev_pk == NULL || current_pk == NULL || firmware_hash_new == NULL ||
        random_r_new == NULL || out_buf == NULL || out_len == NULL) {
        return -1;
    }

    if (hex_encode(prev_pk, UPD_ATT_PUBKEY_LEN, prev_pk_hex, sizeof(prev_pk_hex)) != 0 ||
        hex_encode(current_pk, UPD_ATT_PUBKEY_LEN, curr_pk_hex, sizeof(curr_pk_hex)) != 0 ||
        hex_encode(firmware_hash_new, UPD_ATT_HASH_LEN, hash_hex, sizeof(hash_hex)) != 0 ||
        hex_encode(random_r_new, UPD_ATT_RANDOM_LEN, r_hex, sizeof(r_hex)) != 0) {
        return -1;
    }

    n = snprintf((char *)out_buf,
                 out_cap,
                 "State-Attestation_v%u{version=%u;deviceID=%s;prevPK=%s;currentPK=%s;firmwareHash=%s;randomR=%s}",
                 version_new,
                 version_new,
                 device_id,
                 prev_pk_hex,
                 curr_pk_hex,
                 hash_hex,
                 r_hex);
    if (n <= 0 || (size_t)n >= out_cap) {
        return -1;
    }

    *out_len = (size_t)n;
    return 0;
}

static int build_update_decl(const uint8_t *state_v1,
                             size_t state_v1_len,
                             const uint8_t *state_v2,
                             size_t state_v2_len,
                             uint32_t version_old,
                             uint32_t version_new,
                             uint8_t *out_buf,
                             size_t out_cap,
                             size_t *out_len) {
    uint8_t old_hash[32];
    uint8_t new_hash[32];
    char old_hash_hex[65];
    char new_hash_hex[65];
    int n;

    if (state_v1 == NULL || state_v1_len == 0U || state_v2 == NULL || state_v2_len == 0U ||
        out_buf == NULL || out_len == NULL) {
        return -1;
    }

    if (sha256_bytes(state_v1, state_v1_len, old_hash) != 0 ||
        sha256_bytes(state_v2, state_v2_len, new_hash) != 0) {
        goto fail;
    }

    if (hex_encode(old_hash, sizeof(old_hash), old_hash_hex, sizeof(old_hash_hex)) != 0 ||
        hex_encode(new_hash, sizeof(new_hash), new_hash_hex, sizeof(new_hash_hex)) != 0) {
        goto fail;
    }

    n = snprintf((char *)out_buf,
                 out_cap,
                 "Update{old_state_hash=%s;new_state_hash=%s;version_old=%u;version_new=%u}",
                 old_hash_hex,
                 new_hash_hex,
                 version_old,
                 version_new);
    if (n <= 0 || (size_t)n >= out_cap) {
        goto fail;
    }

    *out_len = (size_t)n;
    secure_zero(old_hash, sizeof(old_hash));
    secure_zero(new_hash, sizeof(new_hash));
    return 0;

fail:
    secure_zero(old_hash, sizeof(old_hash));
    secure_zero(new_hash, sizeof(new_hash));
    return -1;
}

int update_attestation_generate_artifacts(const char *device_id,
                                          uint32_t version_old,
                                          uint32_t version_new,
                                          const uint8_t prev_pk[UPD_ATT_PUBKEY_LEN],
                                          const uint8_t current_pk[UPD_ATT_PUBKEY_LEN],
                                          const uint8_t firmware_hash_new[UPD_ATT_HASH_LEN],
                                          const uint8_t random_r_new[UPD_ATT_RANDOM_LEN],
                                          const uint8_t *state_v1,
                                          size_t state_v1_len,
                                          const uint8_t sk_old[UPD_ATT_RANDOM_LEN],
                                          const uint8_t sk_new[UPD_ATT_RANDOM_LEN],
                                          update_attestation_artifacts_t *out) {
    if (device_id == NULL || prev_pk == NULL || current_pk == NULL || firmware_hash_new == NULL ||
        random_r_new == NULL || state_v1 == NULL || state_v1_len == 0U ||
        sk_old == NULL || sk_new == NULL || out == NULL || version_new <= version_old) {
        return -1;
    }

    memset(out, 0, sizeof(*out));

    if (build_state_v2(version_new,
                       device_id,
                       prev_pk,
                       current_pk,
                       firmware_hash_new,
                       random_r_new,
                       out->state_v2,
                       sizeof(out->state_v2),
                       &out->state_v2_len) != 0) {
        goto fail;
    }

    if (sign_with_device_sk(sk_new,
                            out->state_v2,
                            out->state_v2_len,
                            "sig-device-v2",
                            out->sig_device_v2) != 0) {
        goto fail;
    }

    if (build_update_decl(state_v1,
                          state_v1_len,
                          out->state_v2,
                          out->state_v2_len,
                          version_old,
                          version_new,
                          out->update_decl,
                          sizeof(out->update_decl),
                          &out->update_decl_len) != 0) {
        goto fail;
    }

    if (sign_with_device_sk(sk_old,
                            out->update_decl,
                            out->update_decl_len,
                            "sig-update",
                            out->sig_update) != 0) {
        goto fail;
    }

    return 0;

fail:
    update_attestation_cleanup(out);
    return -1;
}

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    size_t i;
    printf("%s=", label);
    for (i = 0; i < len; ++i) {
        printf("%02X", buf[i]);
    }
    printf("\n");
}

void update_attestation_print_artifacts(const update_attestation_artifacts_t *artifacts) {
    if (artifacts == NULL) {
        return;
    }

    printf("=== Update State Artifacts ===\n");
    printf("State-Attestation_v2:\n%.*s\n", (int)artifacts->state_v2_len, (const char *)artifacts->state_v2);
    print_hex("Sig_Device_v2(R||S)", artifacts->sig_device_v2, sizeof(artifacts->sig_device_v2));

    printf("Update Declaration:\n%.*s\n", (int)artifacts->update_decl_len, (const char *)artifacts->update_decl);
    print_hex("Sig_Update(R||S)", artifacts->sig_update, sizeof(artifacts->sig_update));
}

void update_attestation_cleanup(update_attestation_artifacts_t *artifacts) {
    if (artifacts == NULL) {
        return;
    }

    secure_zero(artifacts, sizeof(*artifacts));
}

#ifdef UPDATE_ATTESTATION_TEST_MAIN
int main(void) {
    static const char device_id[] = "Device-1234";

    uint8_t uds[UDS_LEN];
    uint8_t k[32], y[32];
    uint8_t K_pub[65], Y_pub[65];
    uint8_t sk0[32], pk0[65];
    uint8_t sk1[32], pk1[65];
    uint8_t msg0[CH_MESSAGE_LEN], msg1[CH_MESSAGE_LEN];
    uint8_t r0[32], r1[32], h0[65];
    firmware_sim_state_t fw;
    init_identity_artifacts_t init_art;
    update_attestation_artifacts_t upd_art;

    firmware_sim_state_cleanup(&fw);
    init_identity_cleanup(&init_art);
    update_attestation_cleanup(&upd_art);

    if (uds_storage_init() != 0 || uds_storage_get(uds, sizeof(uds)) != 0) {
        printf("uds init/get failed\n");
        return 1;
    }
    if (firmware_sim_init_before_update(&fw) != 0) {
        printf("firmware_sim init failed\n");
        return 1;
    }

    if (derive_chameleon_trapdoor(uds, k, y) != 0 ||
        derive_chameleon_public_keys(k, y, K_pub, Y_pub) != 0) {
        printf("chameleon key derivation failed\n");
        return 1;
    }
    if (derive_communication_keypair(uds, fw.old_hash, sizeof(fw.old_hash), sk0, pk0) != 0) {
        printf("old keypair derivation failed\n");
        return 1;
    }

    if (chameleon_hash_build_message(fw.version_old, pk0, fw.old_hash, msg0) != 0 ||
        chameleon_hash_init_phase((const uint8_t *)device_id,
                                  strlen(device_id),
                                  msg0,
                                  sizeof(msg0),
                                  K_pub,
                                  Y_pub,
                                  r0,
                                  h0) != 0) {
        printf("initial chameleon hash failed\n");
        return 1;
    }

    if (init_identity_generate_artifacts(device_id,
                                         fw.version_old,
                                         K_pub,
                                         Y_pub,
                                         h0,
                                         pk0,
                                         fw.old_hash,
                                         r0,
                                         sk0,
                                         &init_art) != 0) {
        printf("init identity artifacts failed\n");
        return 1;
    }

    if (firmware_sim_apply_update_command(&fw) != 0) {
        printf("apply update command failed\n");
        return 1;
    }
    if (derive_communication_keypair(uds, fw.new_hash, sizeof(fw.new_hash), sk1, pk1) != 0) {
        printf("new keypair derivation failed\n");
        return 1;
    }
    if (chameleon_hash_build_message(fw.version_new, pk1, fw.new_hash, msg1) != 0 ||
        chameleon_hash_update_phase((const uint8_t *)device_id,
                                    strlen(device_id),
                                    msg0,
                                    sizeof(msg0),
                                    msg1,
                                    sizeof(msg1),
                                    K_pub,
                                    Y_pub,
                                    y,
                                    r0,
                                    h0,
                                    r1) != 0) {
        printf("update phase random compute failed\n");
        return 1;
    }

    if (update_attestation_generate_artifacts(device_id,
                                              fw.version_old,
                                              fw.version_new,
                                              pk0,
                                              pk1,
                                              fw.new_hash,
                                              r1,
                                              init_art.state_v1,
                                              init_art.state_v1_len,
                                              sk0,
                                              sk1,
                                              &upd_art) != 0) {
        printf("update attestation artifacts failed\n");
        return 1;
    }

    update_attestation_print_artifacts(&upd_art);

    update_attestation_cleanup(&upd_art);
    init_identity_cleanup(&init_art);
    firmware_sim_state_cleanup(&fw);
    secure_zero(uds, sizeof(uds));
    secure_zero(k, sizeof(k));
    secure_zero(y, sizeof(y));
    secure_zero(sk0, sizeof(sk0));
    secure_zero(pk0, sizeof(pk0));
    secure_zero(sk1, sizeof(sk1));
    secure_zero(pk1, sizeof(pk1));
    secure_zero(msg0, sizeof(msg0));
    secure_zero(msg1, sizeof(msg1));
    secure_zero(r0, sizeof(r0));
    secure_zero(r1, sizeof(r1));
    secure_zero(h0, sizeof(h0));
    uds_storage_cleanup();
    return 0;
}
#endif
