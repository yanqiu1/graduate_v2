#include "init_identity.h"

#include <stdio.h>
#include <string.h>

#include "certificate.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"

#ifdef INIT_IDENTITY_TEST_MAIN
#include "uds_storage.h"
#include "firmware_sim.h"
#include "chameleon_hash.h"

int derive_chameleon_trapdoor(const uint8_t *uds,
                              uint8_t k_bytes[32],
                              uint8_t y_bytes[32]);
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

static int build_csr_bytes(const char *device_id,
                           const uint8_t K_pub[INIT_ID_PUBKEY_LEN],
                           const uint8_t Y_pub[INIT_ID_PUBKEY_LEN],
                           const uint8_t h_anchor[INIT_ID_PUBKEY_LEN],
                           uint8_t *out_csr,
                           size_t out_cap,
                           size_t *out_len) {
    char k_hex[INIT_ID_PUBKEY_LEN * 2U + 1U];
    char y_hex[INIT_ID_PUBKEY_LEN * 2U + 1U];
    char h_hex[INIT_ID_PUBKEY_LEN * 2U + 1U];
    int n;

    if (device_id == NULL || K_pub == NULL || Y_pub == NULL || h_anchor == NULL ||
        out_csr == NULL || out_len == NULL) {
        return -1;
    }

    if (hex_encode(K_pub, INIT_ID_PUBKEY_LEN, k_hex, sizeof(k_hex)) != 0 ||
        hex_encode(Y_pub, INIT_ID_PUBKEY_LEN, y_hex, sizeof(y_hex)) != 0 ||
        hex_encode(h_anchor, INIT_ID_PUBKEY_LEN, h_hex, sizeof(h_hex)) != 0) {
        return -1;
    }

    n = snprintf((char *)out_csr,
                 out_cap,
                 "CSR{subject=%s;subjectPublicKeyInfo={K=%s,Y=%s};ext.anchor_h=%s}",
                 device_id,
                 k_hex,
                 y_hex,
                 h_hex);
    if (n <= 0 || (size_t)n >= out_cap) {
        return -1;
    }

    *out_len = (size_t)n;
    return 0;
}

static int build_state_v1_bytes(uint32_t version0,
                                const char *device_id,
                                const uint8_t pk0[INIT_ID_PUBKEY_LEN],
                                const uint8_t H0[INIT_ID_HASH_LEN],
                                const uint8_t r0[INIT_ID_RANDOM_LEN],
                                uint8_t *out_state,
                                size_t out_cap,
                                size_t *out_len) {
    char pk_hex[INIT_ID_PUBKEY_LEN * 2U + 1U];
    char h0_hex[INIT_ID_HASH_LEN * 2U + 1U];
    char r0_hex[INIT_ID_RANDOM_LEN * 2U + 1U];
    int n;

    if (device_id == NULL || pk0 == NULL || H0 == NULL || r0 == NULL ||
        out_state == NULL || out_len == NULL) {
        return -1;
    }

    if (hex_encode(pk0, INIT_ID_PUBKEY_LEN, pk_hex, sizeof(pk_hex)) != 0 ||
        hex_encode(H0, INIT_ID_HASH_LEN, h0_hex, sizeof(h0_hex)) != 0 ||
        hex_encode(r0, INIT_ID_RANDOM_LEN, r0_hex, sizeof(r0_hex)) != 0) {
        return -1;
    }

    n = snprintf((char *)out_state,
                 out_cap,
                 "State-Attestation_v1{version=%u;deviceID=%s;prevPK=NONE;currentPK=%s;firmwareHash=%s;randomR=%s}",
                 version0,
                 device_id,
                 pk_hex,
                 h0_hex,
                 r0_hex);
    if (n <= 0 || (size_t)n >= out_cap) {
        return -1;
    }

    *out_len = (size_t)n;
    return 0;
}

static int sign_with_device_sk(const uint8_t sk[INIT_ID_RANDOM_LEN],
                               const uint8_t *msg,
                               size_t msg_len,
                               uint8_t out_sig[INIT_ID_SIG_LEN]) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_mpi r;
    mbedtls_mpi s;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    uint8_t hash[32];
    int ret = -1;
    static const char personalization[] = "state-v1-sign";

    if (sk == NULL || msg == NULL || msg_len == 0U || out_sig == NULL) {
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
                              sizeof(personalization) - 1U) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_read_binary(&d, sk, INIT_ID_RANDOM_LEN) != 0) {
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
        secure_zero(out_sig, INIT_ID_SIG_LEN);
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

int init_identity_generate_artifacts(const char *device_id,
                                     uint32_t version0,
                                     const uint8_t K_pub[INIT_ID_PUBKEY_LEN],
                                     const uint8_t Y_pub[INIT_ID_PUBKEY_LEN],
                                     const uint8_t h_anchor[INIT_ID_PUBKEY_LEN],
                                     const uint8_t pk0[INIT_ID_PUBKEY_LEN],
                                     const uint8_t H0[INIT_ID_HASH_LEN],
                                     const uint8_t r0[INIT_ID_RANDOM_LEN],
                                     const uint8_t sk0[INIT_ID_RANDOM_LEN],
                                     init_identity_artifacts_t *out) {
    if (device_id == NULL || K_pub == NULL || Y_pub == NULL || h_anchor == NULL ||
        pk0 == NULL || H0 == NULL || r0 == NULL || sk0 == NULL || out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));

    if (certificate_ca_init() != 0) {
        return -1;
    }

    if (build_csr_bytes(device_id,
                        K_pub,
                        Y_pub,
                        h_anchor,
                        out->csr,
                        sizeof(out->csr),
                        &out->csr_len) != 0) {
        goto fail;
    }

    /* Simplified identity cert TBS: in this software simulation we use CSR as TBS payload. */
    if (out->csr_len > sizeof(out->cert_tbs)) {
        goto fail;
    }
    memcpy(out->cert_tbs, out->csr, out->csr_len);
    out->cert_tbs_len = out->csr_len;

    if (certificate_ca_sign_tbs(out->cert_tbs,
                                out->cert_tbs_len,
                                out->cert_sig,
                                sizeof(out->cert_sig)) != 0) {
        goto fail;
    }

    if (build_state_v1_bytes(version0,
                             device_id,
                             pk0,
                             H0,
                             r0,
                             out->state_v1,
                             sizeof(out->state_v1),
                             &out->state_v1_len) != 0) {
        goto fail;
    }

    if (sign_with_device_sk(sk0,
                            out->state_v1,
                            out->state_v1_len,
                            out->state_v1_sig) != 0) {
        goto fail;
    }

    return 0;

fail:
    init_identity_cleanup(out);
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

void init_identity_print_artifacts(const init_identity_artifacts_t *artifacts) {
    if (artifacts == NULL) {
        return;
    }

    printf("=== Identity Certificate Artifacts ===\n");
    printf("CSR:\n%.*s\n", (int)artifacts->csr_len, (const char *)artifacts->csr);
    printf("Id-Cert(TBS):\n%.*s\n", (int)artifacts->cert_tbs_len, (const char *)artifacts->cert_tbs);
    print_hex("Id-Cert Signature(CA, R||S)", artifacts->cert_sig, sizeof(artifacts->cert_sig));

    printf("=== Initial State Attestation ===\n");
    printf("State-Attestation_v1:\n%.*s\n", (int)artifacts->state_v1_len, (const char *)artifacts->state_v1);
    print_hex("Sig_Device_v1(R||S)", artifacts->state_v1_sig, sizeof(artifacts->state_v1_sig));
}

void init_identity_cleanup(init_identity_artifacts_t *artifacts) {
    if (artifacts == NULL) {
        return;
    }

    secure_zero(artifacts, sizeof(*artifacts));
}

#ifdef INIT_IDENTITY_TEST_MAIN
int main(void) {
    static const char device_id[] = "Device-1234";

    uint8_t uds[UDS_LEN];
    uint8_t k[32], y[32];
    uint8_t K_pub[65], Y_pub[65];
    uint8_t sk0[32], pk0[65];
    uint8_t msg0[CH_MESSAGE_LEN];
    uint8_t r0[32], h0[65];
    firmware_sim_state_t fw;
    init_identity_artifacts_t artifacts;

    firmware_sim_state_cleanup(&fw);
    init_identity_cleanup(&artifacts);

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
    if (derive_communication_keypair(uds,
                                     fw.old_hash,
                                     sizeof(fw.old_hash),
                                     sk0,
                                     pk0) != 0) {
        printf("initial comm keypair derivation failed\n");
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
        printf("initial chameleon hash generation failed\n");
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
                                         &artifacts) != 0) {
        printf("init identity artifact generation failed\n");
        return 1;
    }

    init_identity_print_artifacts(&artifacts);

    init_identity_cleanup(&artifacts);
    secure_zero(uds, sizeof(uds));
    secure_zero(k, sizeof(k));
    secure_zero(y, sizeof(y));
    secure_zero(sk0, sizeof(sk0));
    secure_zero(pk0, sizeof(pk0));
    secure_zero(msg0, sizeof(msg0));
    secure_zero(r0, sizeof(r0));
    secure_zero(h0, sizeof(h0));
    firmware_sim_state_cleanup(&fw);
    uds_storage_cleanup();
    certificate_ca_cleanup();
    return 0;
}
#endif
