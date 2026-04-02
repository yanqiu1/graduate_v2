#include "chameleon_hash.h"

#include <stdio.h>
#include <string.h>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"
#include "mbedtls/bignum.h"

#ifdef CHAMELEON_HASH_TEST_MAIN
#include "uds_storage.h"
#include "firmware_sim.h"

int derive_chameleon_trapdoor(const uint8_t *uds,
                              uint8_t k_bytes[CH_SCALAR_LEN],
                              uint8_t y_bytes[CH_SCALAR_LEN]);
int derive_chameleon_public_keys(const uint8_t k_bytes[CH_SCALAR_LEN],
                                 const uint8_t y_bytes[CH_SCALAR_LEN],
                                 uint8_t K_bytes[CH_PUBKEY_UNCOMPRESSED_LEN],
                                 uint8_t Y_bytes[CH_PUBKEY_UNCOMPRESSED_LEN]);
int derive_communication_keypair(const uint8_t *uds,
                                 const uint8_t *firmware_hash,
                                 size_t hash_len,
                                 uint8_t sk_bytes[CH_SCALAR_LEN],
                                 uint8_t pk_bytes[CH_PUBKEY_UNCOMPRESSED_LEN]);
#endif

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static int sha256_buffer(const uint8_t *data,
                         size_t len,
                         uint8_t out[CH_SCALAR_LEN]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (data == NULL || out == NULL || len == 0U || md == NULL) {
        return -1;
    }

    if (mbedtls_md(md, data, len, out) != 0) {
        return -1;
    }

    return 0;
}

static int sha256_concat(const uint8_t *a,
                         size_t a_len,
                         const uint8_t *b,
                         size_t b_len,
                         uint8_t out[CH_SCALAR_LEN]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_context_t ctx;
    int ret = -1;

    if (a == NULL || b == NULL || out == NULL || a_len == 0U || b_len == 0U || md == NULL) {
        return -1;
    }

    mbedtls_md_init(&ctx);
    if (mbedtls_md_setup(&ctx, md, 0) != 0) {
        goto cleanup;
    }
    if (mbedtls_md_starts(&ctx) != 0) {
        goto cleanup;
    }
    if (mbedtls_md_update(&ctx, a, a_len) != 0) {
        goto cleanup;
    }
    if (mbedtls_md_update(&ctx, b, b_len) != 0) {
        goto cleanup;
    }
    if (mbedtls_md_finish(&ctx, out) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    mbedtls_md_free(&ctx);
    return ret;
}

static int bytes_to_nonzero_scalar_mod_q(const uint8_t *bytes,
                                         size_t bytes_len,
                                         const mbedtls_mpi *q,
                                         mbedtls_mpi *out_scalar) {
    mbedtls_mpi tmp;
    mbedtls_mpi q_minus_1;
    int ret = -1;

    if (bytes == NULL || q == NULL || out_scalar == NULL || bytes_len == 0U) {
        return -1;
    }

    mbedtls_mpi_init(&tmp);
    mbedtls_mpi_init(&q_minus_1);

    if (mbedtls_mpi_read_binary(&tmp, bytes, bytes_len) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_copy(&q_minus_1, q) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_sub_int(&q_minus_1, &q_minus_1, 1U) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mod_mpi(&tmp, &tmp, &q_minus_1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_add_int(out_scalar, &tmp, 1U) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    mbedtls_mpi_free(&q_minus_1);
    mbedtls_mpi_free(&tmp);
    return ret;
}

static int generate_random_scalar_mod_q(const mbedtls_mpi *q,
                                        mbedtls_ctr_drbg_context *ctr_drbg,
                                        mbedtls_mpi *out_scalar) {
    uint8_t rnd[48];
    int ret = -1;

    if (q == NULL || ctr_drbg == NULL || out_scalar == NULL) {
        return -1;
    }

    if (mbedtls_ctr_drbg_random(ctr_drbg, rnd, sizeof(rnd)) != 0) {
        goto cleanup;
    }

    if (bytes_to_nonzero_scalar_mod_q(rnd, sizeof(rnd), q, out_scalar) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    secure_zero(rnd, sizeof(rnd));
    return ret;
}

static int compute_h_scalar(const uint8_t *message,
                            size_t message_len,
                            const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                            const mbedtls_mpi *q,
                            mbedtls_mpi *out_h) {
    uint8_t m_buf[CH_PUBKEY_UNCOMPRESSED_LEN + CH_FIRMWARE_HASH_LEN];
    uint8_t digest[CH_SCALAR_LEN];
    int ret = -1;

    if (message == NULL || K_pub == NULL || q == NULL || out_h == NULL ||
        message_len != CH_MESSAGE_LEN) {
        return -1;
    }

    memcpy(m_buf, message + 4U, sizeof(m_buf));

    if (sha256_concat(m_buf, sizeof(m_buf), K_pub, CH_PUBKEY_UNCOMPRESSED_LEN, digest) != 0) {
        goto cleanup;
    }
    if (bytes_to_nonzero_scalar_mod_q(digest, sizeof(digest), q, out_h) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    secure_zero(m_buf, sizeof(m_buf));
    secure_zero(digest, sizeof(digest));
    return ret;
}

static int compute_x_scalar(const uint8_t *device_id,
                            size_t device_id_len,
                            uint32_t version,
                            const mbedtls_mpi *q,
                            mbedtls_mpi *out_x) {
    uint8_t in[4U + 128U];
    uint8_t digest[CH_SCALAR_LEN];
    int ret = -1;

    if (device_id == NULL || device_id_len == 0U || q == NULL || out_x == NULL ||
        device_id_len > 128U) {
        return -1;
    }

    in[0] = (uint8_t)((version >> 24) & 0xFFU);
    in[1] = (uint8_t)((version >> 16) & 0xFFU);
    in[2] = (uint8_t)((version >> 8) & 0xFFU);
    in[3] = (uint8_t)(version & 0xFFU);
    memcpy(in + 4U, device_id, device_id_len);

    if (sha256_buffer(in, 4U + device_id_len, digest) != 0) {
        goto cleanup;
    }
    if (bytes_to_nonzero_scalar_mod_q(digest, sizeof(digest), q, out_x) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    secure_zero(in, sizeof(in));
    secure_zero(digest, sizeof(digest));
    return ret;
}

static int compute_anchor_with_r(const uint8_t *device_id,
                                 size_t device_id_len,
                                 const uint8_t *message,
                                 size_t message_len,
                                 const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                 const uint8_t Y_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                 const uint8_t r_bytes[CH_SCALAR_LEN],
                                 uint8_t h_out[CH_PUBKEY_UNCOMPRESSED_LEN]) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Y_point;
    mbedtls_ecp_point h_point;
    mbedtls_mpi x0;
    mbedtls_mpi h1;
    mbedtls_mpi coeff;
    mbedtls_mpi r;
    size_t olen = 0;
    int ret = -1;

    if (device_id == NULL || message == NULL || K_pub == NULL || Y_pub == NULL ||
        r_bytes == NULL || h_out == NULL || device_id_len == 0U || message_len == 0U) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Y_point);
    mbedtls_ecp_point_init(&h_point);
    mbedtls_mpi_init(&x0);
    mbedtls_mpi_init(&h1);
    mbedtls_mpi_init(&coeff);
    mbedtls_mpi_init(&r);

    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_point_read_binary(&grp, &Y_point, Y_pub, CH_PUBKEY_UNCOMPRESSED_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_read_binary(&r, r_bytes, CH_SCALAR_LEN) != 0) {
        goto cleanup;
    }

    {
        uint32_t version;
        version = ((uint32_t)message[0] << 24) |
                  ((uint32_t)message[1] << 16) |
                  ((uint32_t)message[2] << 8) |
                  (uint32_t)message[3];
        if (compute_x_scalar(device_id, device_id_len, version, &grp.N, &x0) != 0) {
            goto cleanup;
        }
    }
    if (compute_h_scalar(message, message_len, K_pub, &grp.N, &h1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mul_mpi(&coeff, &x0, &h1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mod_mpi(&coeff, &coeff, &grp.N) != 0) {
        goto cleanup;
    }

    if (mbedtls_ecp_muladd(&grp, &h_point, &coeff, &grp.G, &r, &Y_point) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_point_write_binary(&grp,
                                       &h_point,
                                       MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen,
                                       h_out,
                                       CH_PUBKEY_UNCOMPRESSED_LEN) != 0 ||
        olen != CH_PUBKEY_UNCOMPRESSED_LEN) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    if (ret != 0) {
        secure_zero(h_out, CH_PUBKEY_UNCOMPRESSED_LEN);
    }
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&coeff);
    mbedtls_mpi_free(&h1);
    mbedtls_mpi_free(&x0);
    mbedtls_ecp_point_free(&h_point);
    mbedtls_ecp_point_free(&Y_point);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int chameleon_hash_build_message(uint32_t version,
                                 const uint8_t pk[CH_PUBKEY_UNCOMPRESSED_LEN],
                                 const uint8_t firmware_hash[CH_FIRMWARE_HASH_LEN],
                                 uint8_t out_message[CH_MESSAGE_LEN]) {
    if (pk == NULL || firmware_hash == NULL || out_message == NULL) {
        return -1;
    }

    out_message[0] = (uint8_t)((version >> 24) & 0xFFU);
    out_message[1] = (uint8_t)((version >> 16) & 0xFFU);
    out_message[2] = (uint8_t)((version >> 8) & 0xFFU);
    out_message[3] = (uint8_t)(version & 0xFFU);
    memcpy(out_message + 4U, pk, CH_PUBKEY_UNCOMPRESSED_LEN);
    memcpy(out_message + 4U + CH_PUBKEY_UNCOMPRESSED_LEN, firmware_hash, CH_FIRMWARE_HASH_LEN);

    return 0;
}

int chameleon_hash_compute_initial_h(const uint8_t *device_id,
                                     size_t device_id_len,
                                     const uint8_t *message,
                                     size_t message_len,
                                     const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                     const uint8_t Y_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                     uint8_t r0_out[CH_SCALAR_LEN],
                                     uint8_t h_out[CH_PUBKEY_UNCOMPRESSED_LEN]) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Y_point;
    mbedtls_ecp_point h_point;
    mbedtls_mpi x0;
    mbedtls_mpi h1;
    mbedtls_mpi coeff;
    mbedtls_mpi r0;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    size_t olen = 0;
    int ret = -1;
    static const char personalization[] = "chameleon-hash-initial";

    if (device_id == NULL || message == NULL || K_pub == NULL || Y_pub == NULL ||
        r0_out == NULL || h_out == NULL || device_id_len == 0U || message_len == 0U) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Y_point);
    mbedtls_ecp_point_init(&h_point);
    mbedtls_mpi_init(&x0);
    mbedtls_mpi_init(&h1);
    mbedtls_mpi_init(&coeff);
    mbedtls_mpi_init(&r0);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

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
    if (mbedtls_ecp_point_read_binary(&grp, &Y_point, Y_pub, CH_PUBKEY_UNCOMPRESSED_LEN) != 0) {
        goto cleanup;
    }

    {
        uint32_t version;
        version = ((uint32_t)message[0] << 24) |
                  ((uint32_t)message[1] << 16) |
                  ((uint32_t)message[2] << 8) |
                  (uint32_t)message[3];
        if (compute_x_scalar(device_id, device_id_len, version, &grp.N, &x0) != 0) {
            goto cleanup;
        }
    }
    if (compute_h_scalar(message, message_len, K_pub, &grp.N, &h1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mul_mpi(&coeff, &x0, &h1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mod_mpi(&coeff, &coeff, &grp.N) != 0) {
        goto cleanup;
    }

    if (generate_random_scalar_mod_q(&grp.N, &ctr_drbg, &r0) != 0) {
        goto cleanup;
    }

    if (mbedtls_ecp_muladd(&grp, &h_point, &coeff, &grp.G, &r0, &Y_point) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_write_binary(&r0, r0_out, CH_SCALAR_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_point_write_binary(&grp,
                                       &h_point,
                                       MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen,
                                       h_out,
                                       CH_PUBKEY_UNCOMPRESSED_LEN) != 0 ||
        olen != CH_PUBKEY_UNCOMPRESSED_LEN) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    if (ret != 0) {
        secure_zero(r0_out, CH_SCALAR_LEN);
        secure_zero(h_out, CH_PUBKEY_UNCOMPRESSED_LEN);
    }
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_mpi_free(&r0);
    mbedtls_mpi_free(&coeff);
    mbedtls_mpi_free(&h1);
    mbedtls_mpi_free(&x0);
    mbedtls_ecp_point_free(&h_point);
    mbedtls_ecp_point_free(&Y_point);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int chameleon_hash_compute_new_random(const uint8_t *device_id,
                                      size_t device_id_len,
                                      const uint8_t *message_old,
                                      size_t message_old_len,
                                      const uint8_t *message_new,
                                      size_t message_new_len,
                                      const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                      const uint8_t y_bytes[CH_SCALAR_LEN],
                                      const uint8_t r_old[CH_SCALAR_LEN],
                                      uint8_t r_new_out[CH_SCALAR_LEN]) {
    mbedtls_ecp_group grp;
    mbedtls_mpi x_old;
    mbedtls_mpi x_new;
    mbedtls_mpi h_old;
    mbedtls_mpi h_new;
    mbedtls_mpi old_term;
    mbedtls_mpi new_term;
    mbedtls_mpi delta;
    mbedtls_mpi y;
    mbedtls_mpi y_inv;
    mbedtls_mpi term;
    mbedtls_mpi r_old_mpi;
    mbedtls_mpi r_new;
    int ret = -1;

    if (device_id == NULL || message_old == NULL || message_new == NULL ||
        K_pub == NULL || y_bytes == NULL || r_old == NULL || r_new_out == NULL ||
        device_id_len == 0U || message_old_len == 0U || message_new_len == 0U) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&x_old);
    mbedtls_mpi_init(&x_new);
    mbedtls_mpi_init(&h_old);
    mbedtls_mpi_init(&h_new);
    mbedtls_mpi_init(&old_term);
    mbedtls_mpi_init(&new_term);
    mbedtls_mpi_init(&delta);
    mbedtls_mpi_init(&y);
    mbedtls_mpi_init(&y_inv);
    mbedtls_mpi_init(&term);
    mbedtls_mpi_init(&r_old_mpi);
    mbedtls_mpi_init(&r_new);

    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    {
        uint32_t version_old;
        uint32_t version_new;
        version_old = ((uint32_t)message_old[0] << 24) |
                      ((uint32_t)message_old[1] << 16) |
                      ((uint32_t)message_old[2] << 8) |
                      (uint32_t)message_old[3];
        version_new = ((uint32_t)message_new[0] << 24) |
                      ((uint32_t)message_new[1] << 16) |
                      ((uint32_t)message_new[2] << 8) |
                      (uint32_t)message_new[3];
        if (compute_x_scalar(device_id, device_id_len, version_old, &grp.N, &x_old) != 0 ||
            compute_x_scalar(device_id, device_id_len, version_new, &grp.N, &x_new) != 0) {
            goto cleanup;
        }
    }
    if (compute_h_scalar(message_old, message_old_len, K_pub, &grp.N, &h_old) != 0) {
        goto cleanup;
    }
    if (compute_h_scalar(message_new, message_new_len, K_pub, &grp.N, &h_new) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_mul_mpi(&old_term, &x_old, &h_old) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mod_mpi(&old_term, &old_term, &grp.N) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mul_mpi(&new_term, &x_new, &h_new) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mod_mpi(&new_term, &new_term, &grp.N) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_sub_mpi(&delta, &old_term, &new_term) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mod_mpi(&delta, &delta, &grp.N) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_read_binary(&y, y_bytes, CH_SCALAR_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_inv_mod(&y_inv, &y, &grp.N) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_mul_mpi(&term, &delta, &y_inv) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mod_mpi(&term, &term, &grp.N) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_read_binary(&r_old_mpi, r_old, CH_SCALAR_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_add_mpi(&r_new, &r_old_mpi, &term) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_mod_mpi(&r_new, &r_new, &grp.N) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_write_binary(&r_new, r_new_out, CH_SCALAR_LEN) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    if (ret != 0) {
        secure_zero(r_new_out, CH_SCALAR_LEN);
    }
    mbedtls_mpi_free(&r_new);
    mbedtls_mpi_free(&r_old_mpi);
    mbedtls_mpi_free(&term);
    mbedtls_mpi_free(&y_inv);
    mbedtls_mpi_free(&y);
    mbedtls_mpi_free(&delta);
    mbedtls_mpi_free(&new_term);
    mbedtls_mpi_free(&old_term);
    mbedtls_mpi_free(&h_new);
    mbedtls_mpi_free(&h_old);
    mbedtls_mpi_free(&x_new);
    mbedtls_mpi_free(&x_old);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int chameleon_hash_init_phase(const uint8_t *device_id,
                              size_t device_id_len,
                              const uint8_t *message_old,
                              size_t message_old_len,
                              const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                              const uint8_t Y_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                              uint8_t r0_out[CH_SCALAR_LEN],
                              uint8_t h_anchor_out[CH_PUBKEY_UNCOMPRESSED_LEN]) {
    return chameleon_hash_compute_initial_h(device_id,
                                            device_id_len,
                                            message_old,
                                            message_old_len,
                                            K_pub,
                                            Y_pub,
                                            r0_out,
                                            h_anchor_out);
}

int chameleon_hash_update_phase(const uint8_t *device_id,
                                size_t device_id_len,
                                const uint8_t *message_old,
                                size_t message_old_len,
                                const uint8_t *message_new,
                                size_t message_new_len,
                                const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                const uint8_t Y_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                const uint8_t y_bytes[CH_SCALAR_LEN],
                                const uint8_t r_old[CH_SCALAR_LEN],
                                const uint8_t h_anchor[CH_PUBKEY_UNCOMPRESSED_LEN],
                                uint8_t r_new_out[CH_SCALAR_LEN]) {
    uint8_t expected_anchor[CH_PUBKEY_UNCOMPRESSED_LEN];

    if (device_id == NULL || message_old == NULL || message_new == NULL ||
        K_pub == NULL || Y_pub == NULL || y_bytes == NULL || r_old == NULL ||
        h_anchor == NULL || r_new_out == NULL ||
        device_id_len == 0U || message_old_len == 0U || message_new_len == 0U) {
        return -1;
    }

    if (compute_anchor_with_r(device_id,
                              device_id_len,
                              message_old,
                              message_old_len,
                              K_pub,
                              Y_pub,
                              r_old,
                              expected_anchor) != 0) {
        return -1;
    }

    if (memcmp(expected_anchor, h_anchor, CH_PUBKEY_UNCOMPRESSED_LEN) != 0) {
        secure_zero(expected_anchor, sizeof(expected_anchor));
        return -1;
    }
    secure_zero(expected_anchor, sizeof(expected_anchor));

    return chameleon_hash_compute_new_random(device_id,
                                             device_id_len,
                                             message_old,
                                             message_old_len,
                                             message_new,
                                             message_new_len,
                                             K_pub,
                                             y_bytes,
                                             r_old,
                                             r_new_out);
}

void chameleon_hash_print_scalar(const char *label,
                                 const uint8_t scalar[CH_SCALAR_LEN]) {
    size_t i;
    if (label == NULL || scalar == NULL) {
        return;
    }

    printf("%s=", label);
    for (i = 0; i < CH_SCALAR_LEN; ++i) {
        printf("%02X", scalar[i]);
    }
    printf("\n");
}

#ifdef CHAMELEON_HASH_TEST_MAIN
static void print_hex(const char *label, const uint8_t *data, size_t len) {
    size_t i;
    printf("%s=", label);
    for (i = 0; i < len; ++i) {
        printf("%02X", data[i]);
    }
    printf("\n");
}

int main(void) {
    static const uint8_t device_id[] = "Device-1234";
    firmware_sim_state_t fw_state;

    uint8_t uds[UDS_LEN];
    uint8_t k[CH_SCALAR_LEN], y[CH_SCALAR_LEN];
    uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN], Y_pub[CH_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t sk0[CH_SCALAR_LEN], pk0[CH_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t sk1[CH_SCALAR_LEN], pk1[CH_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t h0[CH_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t r0[CH_SCALAR_LEN], r1[CH_SCALAR_LEN];
    uint8_t msg0[CH_MESSAGE_LEN], msg1[CH_MESSAGE_LEN];

    firmware_sim_state_cleanup(&fw_state);

    if (uds_storage_init() != 0 || uds_storage_get(uds, sizeof(uds)) != 0) {
        printf("uds storage failed\n");
        return 1;
    }
    if (firmware_sim_init_before_update(&fw_state) != 0) {
        printf("firmware_sim init-before-update failed\n");
        return 1;
    }

    if (derive_chameleon_trapdoor(uds, k, y) != 0 ||
        derive_chameleon_public_keys(k, y, K_pub, Y_pub) != 0) {
        printf("chameleon key pair derivation failed\n");
        return 1;
    }

    if (derive_communication_keypair(uds,
                                     fw_state.old_hash,
                                     sizeof(fw_state.old_hash),
                                     sk0,
                                     pk0) != 0) {
        printf("communication key derivation failed\n");
        return 1;
    }

    if (chameleon_hash_build_message(fw_state.version_old, pk0, fw_state.old_hash, msg0) != 0) {
        printf("message build failed\n");
        return 1;
    }

    if (chameleon_hash_init_phase(device_id,
                                  sizeof(device_id) - 1U,
                                  msg0,
                                  sizeof(msg0),
                                  K_pub,
                                  Y_pub,
                                  r0,
                                  h0) != 0) {
        printf("initial h computation failed\n");
        return 1;
    }

    if (firmware_sim_apply_update_command(&fw_state) != 0) {
        printf("firmware_sim update command failed\n");
        return 1;
    }
    if (derive_communication_keypair(uds,
                                     fw_state.new_hash,
                                     sizeof(fw_state.new_hash),
                                     sk1,
                                     pk1) != 0) {
        printf("new communication key derivation failed\n");
        return 1;
    }
    if (chameleon_hash_build_message(fw_state.version_new, pk1, fw_state.new_hash, msg1) != 0) {
        printf("new message build failed\n");
        return 1;
    }

    if (chameleon_hash_update_phase(device_id,
                                    sizeof(device_id) - 1U,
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
        printf("new random computation failed\n");
        return 1;
    }

    print_hex("Hash(FirmOld)", fw_state.old_hash, sizeof(fw_state.old_hash));
    print_hex("Hash(FirmNew)", fw_state.new_hash, sizeof(fw_state.new_hash));
    chameleon_hash_print_scalar("r0 (initial random)", r0);
    chameleon_hash_print_scalar("r1 (updated random)", r1);
    print_hex("h (initial anchor)", h0, sizeof(h0));

    secure_zero(uds, sizeof(uds));
    secure_zero(k, sizeof(k));
    secure_zero(y, sizeof(y));
    secure_zero(sk0, sizeof(sk0));
    secure_zero(sk1, sizeof(sk1));
    secure_zero(r0, sizeof(r0));
    secure_zero(r1, sizeof(r1));
    firmware_sim_state_cleanup(&fw_state);
    uds_storage_cleanup();
    return 0;
}
#endif
