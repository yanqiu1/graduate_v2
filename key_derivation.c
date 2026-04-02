#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "uds_storage.h"

#define SCALAR_LEN 32U
#define PUBKEY_UNCOMPRESSED_LEN 65U

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int simulate_firmware_hash(const uint8_t *firmware,
                                  size_t firmware_len,
                                  uint8_t firmware_hash[32]) {
    const mbedtls_md_info_t *md = NULL;
    int ret;

    if (firmware == NULL || firmware_len == 0U || firmware_hash == NULL) {
        return -1;
    }

    md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) {
        return -1;
    }

    ret = mbedtls_md(md, firmware, firmware_len, firmware_hash);
    if (ret != 0) {
        return -1;
    }

    return 0;
}

int derive_scalar_from_uds(const uint8_t *uds,
                           size_t uds_len,
                           const char *label,
                           uint8_t *output,
                           size_t output_len) {
    const mbedtls_md_info_t *md = NULL;
    int ret;

    if (uds == NULL || label == NULL || output == NULL) {
        return -1;
    }
    if (uds_len != UDS_LEN || output_len == 0U) {
        return -1;
    }

    md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) {
        return -1;
    }

    ret = mbedtls_hkdf(md,
                       NULL,
                       0,
                       uds,
                       uds_len,
                       (const unsigned char *)label,
                       strlen(label),
                       output,
                       output_len);
    if (ret != 0) {
        
        return -1;
    }

    return 0;
}

int derive_chameleon_trapdoor(const uint8_t *uds,
                              uint8_t k_bytes[SCALAR_LEN],
                              uint8_t y_bytes[SCALAR_LEN]) {
    if (uds == NULL || k_bytes == NULL || y_bytes == NULL) {
        return -1;
    }

    if (derive_scalar_from_uds(uds, UDS_LEN, "Chameleon-Hash-k", k_bytes, SCALAR_LEN) != 0) {
        return -1;
    }

    if (derive_scalar_from_uds(uds, UDS_LEN, "Chameleon-Hash-y", y_bytes, SCALAR_LEN) != 0) {
        secure_zero(k_bytes, SCALAR_LEN);
        return -1;
    }

    return 0;
}

int derive_chameleon_public_keys(const uint8_t k_bytes[SCALAR_LEN],
                                 const uint8_t y_bytes[SCALAR_LEN],
                                 uint8_t K_bytes[PUBKEY_UNCOMPRESSED_LEN],
                                 uint8_t Y_bytes[PUBKEY_UNCOMPRESSED_LEN]) {
    mbedtls_mpi k;
    mbedtls_mpi y;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point K;
    mbedtls_ecp_point Y;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    size_t olen = 0;
    int ret = -1;
    static const char personalization[] = "chameleon-public-keys";

    if (k_bytes == NULL || y_bytes == NULL || K_bytes == NULL || Y_bytes == NULL) {
        return -1;
    }

    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&y);
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&K);
    mbedtls_ecp_point_init(&Y);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    ret = mbedtls_ctr_drbg_seed(&ctr_drbg,
                                mbedtls_entropy_func,
                                &entropy,
                                (const unsigned char *)personalization,
                                sizeof(personalization) - 1U);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_mpi_read_binary(&k, k_bytes, SCALAR_LEN);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_mpi_read_binary(&y, y_bytes, SCALAR_LEN);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_mul(&grp,
                          &K,
                          &k,
                          &grp.G,
                          mbedtls_ctr_drbg_random,
                          &ctr_drbg);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_mul(&grp,
                          &Y,
                          &y,
                          &grp.G,
                          mbedtls_ctr_drbg_random,
                          &ctr_drbg);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_point_write_binary(&grp,
                                         &K,
                                         MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &olen,
                                         K_bytes,
                                         PUBKEY_UNCOMPRESSED_LEN);
    if (ret != 0 || olen != PUBKEY_UNCOMPRESSED_LEN) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_point_write_binary(&grp,
                                         &Y,
                                         MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &olen,
                                         Y_bytes,
                                         PUBKEY_UNCOMPRESSED_LEN);
    if (ret != 0 || olen != PUBKEY_UNCOMPRESSED_LEN) {
        ret = -1;
        goto cleanup;
    }

    ret = 0;

cleanup:
    if (ret != 0) {
        secure_zero(K_bytes, PUBKEY_UNCOMPRESSED_LEN);
        secure_zero(Y_bytes, PUBKEY_UNCOMPRESSED_LEN);
    }
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_ecp_point_free(&Y);
    mbedtls_ecp_point_free(&K);
    mbedtls_ecp_group_free(&grp);
    mbedtls_mpi_free(&y);
    mbedtls_mpi_free(&k);
    return ret;
}

int derive_communication_keypair(const uint8_t *uds,
                                 const uint8_t *firmware_hash,
                                 size_t hash_len,
                                 uint8_t sk_bytes[SCALAR_LEN],
                                 uint8_t pk_bytes[PUBKEY_UNCOMPRESSED_LEN]) {
    const mbedtls_md_info_t *md = NULL;
    mbedtls_mpi d;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    uint8_t seed[SCALAR_LEN];
    size_t olen = 0;
    int ret = -1;
    static const char personalization[] = "key-derivation-ecp";

    if (uds == NULL || firmware_hash == NULL || sk_bytes == NULL || pk_bytes == NULL) {
        return -1;
    }
    if (hash_len == 0U) {
        return -1;
    }

    mbedtls_mpi_init(&d);
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) {
        goto cleanup;
    }

    ret = mbedtls_md_hmac(md, uds, UDS_LEN, firmware_hash, hash_len, seed);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ctr_drbg_seed(&ctr_drbg,
                                mbedtls_entropy_func,
                                &entropy,
                                (const unsigned char *)personalization,
                                sizeof(personalization) - 1U);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    if (derive_scalar_from_uds(seed, SCALAR_LEN, "CommKey", sk_bytes, SCALAR_LEN) != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_mpi_read_binary(&d, sk_bytes, SCALAR_LEN);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_mul(&grp,
                          &q,
                          &d,
                          &grp.G,
                          mbedtls_ctr_drbg_random,
                          &ctr_drbg);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_point_write_binary(&grp,
                                         &q,
                                         MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &olen,
                                         pk_bytes,
                                         PUBKEY_UNCOMPRESSED_LEN);
    if (ret != 0 || olen != PUBKEY_UNCOMPRESSED_LEN) {
        ret = -1;
        goto cleanup;
    }

    ret = 0;

cleanup:
    if (ret != 0) {
        secure_zero(sk_bytes, SCALAR_LEN);
        secure_zero(pk_bytes, PUBKEY_UNCOMPRESSED_LEN);
    }
    secure_zero(seed, sizeof(seed));
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);

    return ret;
}

static int verify_public_key_matches_private(const uint8_t sk_bytes[SCALAR_LEN],
                                             const uint8_t pk_bytes[PUBKEY_UNCOMPRESSED_LEN]) {
    mbedtls_mpi d;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    uint8_t expected_pk[PUBKEY_UNCOMPRESSED_LEN];
    size_t olen = 0;
    int ret = -1;
    static const char personalization[] = "key-verify-ecp";

    mbedtls_mpi_init(&d);
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    ret = mbedtls_ctr_drbg_seed(&ctr_drbg,
                                mbedtls_entropy_func,
                                &entropy,
                                (const unsigned char *)personalization,
                                sizeof(personalization) - 1U);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_mpi_read_binary(&d, sk_bytes, SCALAR_LEN);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_mul(&grp,
                          &q,
                          &d,
                          &grp.G,
                          mbedtls_ctr_drbg_random,
                          &ctr_drbg);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_point_write_binary(&grp,
                                         &q,
                                         MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &olen,
                                         expected_pk,
                                         sizeof(expected_pk));
    if (ret != 0 || olen != sizeof(expected_pk)) {
        ret = -1;
        goto cleanup;
    }

    ret = (memcmp(expected_pk, pk_bytes, PUBKEY_UNCOMPRESSED_LEN) == 0) ? 0 : -1;

cleanup:
    secure_zero(expected_pk, sizeof(expected_pk));
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int key_derivation_self_test(void) {
    static const uint8_t firmware_old[] =
        "FirmOld: demo firmware image v1.0.0\\n"
        "build=2026-03-23\\n"
        "feature_set=baseline\\n";

    uint8_t uds[UDS_LEN];
    uint8_t firmware_hash[32];
    uint8_t k1[SCALAR_LEN], y1[SCALAR_LEN];
    uint8_t k2[SCALAR_LEN], y2[SCALAR_LEN];
    uint8_t K1_pub[PUBKEY_UNCOMPRESSED_LEN], Y1_pub[PUBKEY_UNCOMPRESSED_LEN];
    uint8_t K2_pub[PUBKEY_UNCOMPRESSED_LEN], Y2_pub[PUBKEY_UNCOMPRESSED_LEN];
    uint8_t sk1[SCALAR_LEN], pk1[PUBKEY_UNCOMPRESSED_LEN];
    uint8_t sk2[SCALAR_LEN], pk2[PUBKEY_UNCOMPRESSED_LEN];
    int ret = -1;

    if (uds_storage_init() != 0) {
        goto cleanup;
    }
    if (uds_storage_get(uds, sizeof(uds)) != 0) {
        goto cleanup;
    }
    if (simulate_firmware_hash(firmware_old, sizeof(firmware_old) - 1U, firmware_hash) != 0) {
        goto cleanup;
    }

    if (derive_chameleon_trapdoor(uds, k1, y1) != 0) {
        goto cleanup;
    }
    if (derive_chameleon_trapdoor(uds, k2, y2) != 0) {
        goto cleanup;
    }
    if (memcmp(k1, k2, SCALAR_LEN) != 0 || memcmp(y1, y2, SCALAR_LEN) != 0) {
        goto cleanup;
    }

    if (derive_chameleon_public_keys(k1, y1, K1_pub, Y1_pub) != 0) {
        goto cleanup;
    }
    if (derive_chameleon_public_keys(k2, y2, K2_pub, Y2_pub) != 0) {
        goto cleanup;
    }
    if (memcmp(K1_pub, K2_pub, PUBKEY_UNCOMPRESSED_LEN) != 0 ||
        memcmp(Y1_pub, Y2_pub, PUBKEY_UNCOMPRESSED_LEN) != 0) {
        goto cleanup;
    }

    if (derive_communication_keypair(uds, firmware_hash, sizeof(firmware_hash), sk1, pk1) != 0) {
        goto cleanup;
    }
    if (derive_communication_keypair(uds, firmware_hash, sizeof(firmware_hash), sk2, pk2) != 0) {
        goto cleanup;
    }

    if (memcmp(sk1, sk2, SCALAR_LEN) != 0 || memcmp(pk1, pk2, PUBKEY_UNCOMPRESSED_LEN) != 0) {
        goto cleanup;
    }

    if (verify_public_key_matches_private(sk1, pk1) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    secure_zero(uds, sizeof(uds));
    secure_zero(firmware_hash, sizeof(firmware_hash));
    secure_zero(k1, sizeof(k1));
    secure_zero(y1, sizeof(y1));
    secure_zero(k2, sizeof(k2));
    secure_zero(y2, sizeof(y2));
    secure_zero(K1_pub, sizeof(K1_pub));
    secure_zero(Y1_pub, sizeof(Y1_pub));
    secure_zero(K2_pub, sizeof(K2_pub));
    secure_zero(Y2_pub, sizeof(Y2_pub));
    secure_zero(sk1, sizeof(sk1));
    secure_zero(pk1, sizeof(pk1));
    secure_zero(sk2, sizeof(sk2));
    secure_zero(pk2, sizeof(pk2));
    uds_storage_cleanup();
    return ret;
}

#ifdef KEY_DERIVATION_TEST_MAIN
static void print_hex(const char *label, const uint8_t *data, size_t len) {
    size_t i;
    printf("%s=", label);
    for (i = 0; i < len; ++i) {
        printf("%02X", data[i]);
    }
    printf("\n");
}

int main(void) {
    static const uint8_t firmware_old[] =
        "FirmOld: demo firmware image v1.0.0\\n"
        "build=2026-03-23\\n"
        "feature_set=baseline\\n";

    uint8_t uds[UDS_LEN];
    uint8_t firmware_hash[32];
    uint8_t k[SCALAR_LEN], y[SCALAR_LEN];
    uint8_t K_pub[PUBKEY_UNCOMPRESSED_LEN], Y_pub[PUBKEY_UNCOMPRESSED_LEN];
    uint8_t sk[PUBKEY_UNCOMPRESSED_LEN / 2U];
    uint8_t pk[PUBKEY_UNCOMPRESSED_LEN];
    int ret = key_derivation_self_test();
    if (ret == 0) {
        printf("key_derivation_self_test passed\n");
    } else {
        printf("key_derivation_self_test failed\n");
        return 1;
    }

    if (uds_storage_init() != 0 || uds_storage_get(uds, sizeof(uds)) != 0) {
        printf("uds_storage init/get failed\n");
        return 1;
    }
    if (simulate_firmware_hash(firmware_old, sizeof(firmware_old) - 1U, firmware_hash) != 0) {
        printf("simulate_firmware_hash failed\n");
        secure_zero(uds, sizeof(uds));
        uds_storage_cleanup();
        return 1;
    }

    if (derive_chameleon_trapdoor(uds, k, y) != 0 ||
        derive_chameleon_public_keys(k, y, K_pub, Y_pub) != 0 ||
        derive_communication_keypair(uds,
                                     firmware_hash,
                                     sizeof(firmware_hash),
                                     sk,
                                     pk) != 0) {
        printf("key derivation failed\n");
        secure_zero(uds, sizeof(uds));
        secure_zero(firmware_hash, sizeof(firmware_hash));
        secure_zero(k, sizeof(k));
        secure_zero(y, sizeof(y));
        secure_zero(K_pub, sizeof(K_pub));
        secure_zero(Y_pub, sizeof(Y_pub));
        secure_zero(sk, sizeof(sk));
        secure_zero(pk, sizeof(pk));
        uds_storage_cleanup();
        return 1;
    }

    print_hex("Hash(FirmOld)", firmware_hash, sizeof(firmware_hash));
    print_hex("sk", sk, sizeof(sk));
    print_hex("pk", pk, sizeof(pk));
    print_hex("k", k, sizeof(k));
    print_hex("y", y, sizeof(y));
    print_hex("K", K_pub, sizeof(K_pub));
    print_hex("Y", Y_pub, sizeof(Y_pub));

    secure_zero(uds, sizeof(uds));
    secure_zero(firmware_hash, sizeof(firmware_hash));
    secure_zero(k, sizeof(k));
    secure_zero(y, sizeof(y));
    secure_zero(K_pub, sizeof(K_pub));
    secure_zero(Y_pub, sizeof(Y_pub));
    secure_zero(sk, sizeof(sk));
    secure_zero(pk, sizeof(pk));
    uds_storage_cleanup();
    return 0;
}
#endif
