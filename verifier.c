#include "verifier.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "certificate.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/md.h"

#define VERIFIER_SCALAR_LEN 32U
#define VERIFIER_PUBKEY_LEN 65U
#define VERIFIER_HASH_LEN 32U
#define VERIFIER_STATE_MAX 2048U
#define VERIFIER_DEVICE_ID_MAX 128U

typedef struct parsed_cert_t {
    char subject[VERIFIER_DEVICE_ID_MAX];
    uint8_t K_pub[VERIFIER_PUBKEY_LEN];
    uint8_t Y_pub[VERIFIER_PUBKEY_LEN];
    uint8_t h_anchor[VERIFIER_PUBKEY_LEN];
} parsed_cert_t;

typedef struct parsed_state_t {
    uint32_t version;
    char device_id[VERIFIER_DEVICE_ID_MAX];
    int prev_pk_is_none;
    uint8_t prev_pk[VERIFIER_PUBKEY_LEN];
    uint8_t current_pk[VERIFIER_PUBKEY_LEN];
    uint8_t firmware_hash[VERIFIER_HASH_LEN];
    uint8_t random_r[VERIFIER_SCALAR_LEN];
} parsed_state_t;

typedef struct verifier_debug_t {
    int cert_parsed;
    int state_parsed;
    int chameleon_computed;
    uint8_t K_pub[VERIFIER_PUBKEY_LEN];
    uint8_t Y_pub[VERIFIER_PUBKEY_LEN];
    uint8_t h_anchor[VERIFIER_PUBKEY_LEN];
    uint8_t x_scalar[VERIFIER_SCALAR_LEN];
    uint8_t h1_scalar[VERIFIER_SCALAR_LEN];
    uint8_t h_prime[VERIFIER_PUBKEY_LEN];
    uint8_t hash_id_cert_tbs[VERIFIER_HASH_LEN];
    uint8_t hash_state[VERIFIER_HASH_LEN];
    uint8_t hash_update[VERIFIER_HASH_LEN];
    int has_update_hash;
} verifier_debug_t;

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static int sha256_bytes(const uint8_t *data, size_t len, uint8_t out_hash[VERIFIER_HASH_LEN]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (data == NULL || len == 0U || out_hash == NULL || md == NULL) {
        return -1;
    }
    return (mbedtls_md(md, data, len, out_hash) == 0) ? 0 : -1;
}

static int hex_value(int c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int hex_to_bytes_exact(const char *hex, uint8_t *out, size_t out_len) {
    size_t i;
    if (hex == NULL || out == NULL) {
        return -1;
    }

    for (i = 0; i < out_len; ++i) {
        int hi = hex_value((unsigned char)hex[2U * i]);
        int lo = hex_value((unsigned char)hex[2U * i + 1U]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }

    if (hex[out_len * 2U] != '\0') {
        return -1;
    }
    return 0;
}

static int copy_between(const char *src,
                        const char *start_tag,
                        const char *end_tag,
                        char *out,
                        size_t out_cap) {
    const char *s;
    const char *e;
    size_t len;

    if (src == NULL || start_tag == NULL || end_tag == NULL || out == NULL || out_cap == 0U) {
        return -1;
    }

    s = strstr(src, start_tag);
    if (s == NULL) {
        return -1;
    }
    s += strlen(start_tag);

    e = strstr(s, end_tag);
    if (e == NULL || e < s) {
        return -1;
    }

    len = (size_t)(e - s);
    if (len + 1U > out_cap) {
        return -1;
    }

    memcpy(out, s, len);
    out[len] = '\0';
    return 0;
}

static int parse_u32(const char *s, uint32_t *out_val) {
    char *endptr;
    unsigned long v;

    if (s == NULL || out_val == NULL) {
        return -1;
    }

    v = strtoul(s, &endptr, 10);
    if (endptr == s || *endptr != '\0') {
        return -1;
    }

    *out_val = (uint32_t)v;
    return 0;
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

static int verify_ecdsa_raw_sig(const uint8_t pubkey[VERIFIER_PUBKEY_LEN],
                                const uint8_t *msg,
                                size_t msg_len,
                                const uint8_t sig_raw[64]) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_mpi r;
    mbedtls_mpi s;
    uint8_t hash[VERIFIER_HASH_LEN];
    int ret = -1;

    if (pubkey == NULL || msg == NULL || msg_len == 0U || sig_raw == NULL) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    if (sha256_bytes(msg, msg_len, hash) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_point_read_binary(&grp, &q, pubkey, VERIFIER_PUBKEY_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_read_binary(&r, sig_raw, 32U) != 0 ||
        mbedtls_mpi_read_binary(&s, sig_raw + 32U, 32U) != 0) {
        goto cleanup;
    }

    ret = (mbedtls_ecdsa_verify(&grp, hash, sizeof(hash), &q, &r, &s) == 0) ? 0 : -1;

cleanup:
    secure_zero(hash, sizeof(hash));
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

static int parse_id_cert_tbs(const uint8_t *cert_tbs,
                             size_t cert_tbs_len,
                             parsed_cert_t *out) {
    char text[COMM_TEXT_MAX_LEN + 1U];
    char k_hex[VERIFIER_PUBKEY_LEN * 2U + 1U];
    char y_hex[VERIFIER_PUBKEY_LEN * 2U + 1U];
    char h_hex[VERIFIER_PUBKEY_LEN * 2U + 1U];

    if (cert_tbs == NULL || cert_tbs_len == 0U || out == NULL || cert_tbs_len > COMM_TEXT_MAX_LEN) {
        return -1;
    }

    memset(text, 0, sizeof(text));
    memcpy(text, cert_tbs, cert_tbs_len);

    if (copy_between(text,
                     "CSR{subject=",
                     ";subjectPublicKeyInfo=",
                     out->subject,
                     sizeof(out->subject)) != 0) {
        return -1;
    }
    if (copy_between(text, "K=", ",Y=", k_hex, sizeof(k_hex)) != 0) {
        return -1;
    }
    if (copy_between(text, ",Y=", "};ext.anchor_h=", y_hex, sizeof(y_hex)) != 0) {
        return -1;
    }
    if (copy_between(text, ";ext.anchor_h=", "}", h_hex, sizeof(h_hex)) != 0) {
        return -1;
    }

    if (hex_to_bytes_exact(k_hex, out->K_pub, sizeof(out->K_pub)) != 0 ||
        hex_to_bytes_exact(y_hex, out->Y_pub, sizeof(out->Y_pub)) != 0 ||
        hex_to_bytes_exact(h_hex, out->h_anchor, sizeof(out->h_anchor)) != 0) {
        return -1;
    }

    return 0;
}

static int parse_state(const uint8_t *state,
                       size_t state_len,
                       parsed_state_t *out) {
    char text[VERIFIER_STATE_MAX + 1U];
    char version_s[16];
    char pk_prev_hex[VERIFIER_PUBKEY_LEN * 2U + 1U];
    char pk_curr_hex[VERIFIER_PUBKEY_LEN * 2U + 1U];
    char hash_hex[VERIFIER_HASH_LEN * 2U + 1U];
    char r_hex[VERIFIER_SCALAR_LEN * 2U + 1U];

    if (state == NULL || state_len == 0U || out == NULL || state_len > VERIFIER_STATE_MAX) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    memset(text, 0, sizeof(text));
    memcpy(text, state, state_len);

    if (copy_between(text, "version=", ";deviceID=", version_s, sizeof(version_s)) != 0 ||
        parse_u32(version_s, &out->version) != 0) {
        return -1;
    }
    if (copy_between(text, ";deviceID=", ";prevPK=", out->device_id, sizeof(out->device_id)) != 0) {
        return -1;
    }
    if (copy_between(text, ";prevPK=", ";currentPK=", pk_prev_hex, sizeof(pk_prev_hex)) != 0) {
        return -1;
    }
    if (copy_between(text, ";currentPK=", ";firmwareHash=", pk_curr_hex, sizeof(pk_curr_hex)) != 0) {
        return -1;
    }
    if (copy_between(text, ";firmwareHash=", ";randomR=", hash_hex, sizeof(hash_hex)) != 0) {
        return -1;
    }
    if (copy_between(text, ";randomR=", "}", r_hex, sizeof(r_hex)) != 0) {
        return -1;
    }

    if (strcmp(pk_prev_hex, "NONE") == 0) {
        out->prev_pk_is_none = 1;
    } else {
        if (hex_to_bytes_exact(pk_prev_hex, out->prev_pk, sizeof(out->prev_pk)) != 0) {
            return -1;
        }
        out->prev_pk_is_none = 0;
    }

    if (hex_to_bytes_exact(pk_curr_hex, out->current_pk, sizeof(out->current_pk)) != 0 ||
        hex_to_bytes_exact(hash_hex, out->firmware_hash, sizeof(out->firmware_hash)) != 0 ||
        hex_to_bytes_exact(r_hex, out->random_r, sizeof(out->random_r)) != 0) {
        return -1;
    }

    return 0;
}

static int parse_update_versions(const uint8_t *update_decl,
                                 size_t update_decl_len,
                                 uint32_t *version_old,
                                 uint32_t *version_new) {
    char text[COMM_UPDATE_MAX_LEN + 1U];
    char old_s[16];
    char new_s[16];

    if (update_decl == NULL || update_decl_len == 0U || version_old == NULL || version_new == NULL ||
        update_decl_len > COMM_UPDATE_MAX_LEN) {
        return -1;
    }

    memset(text, 0, sizeof(text));
    memcpy(text, update_decl, update_decl_len);

    if (copy_between(text, "version_old=", ";version_new=", old_s, sizeof(old_s)) != 0) {
        return -1;
    }
    if (copy_between(text, ";version_new=", "}", new_s, sizeof(new_s)) != 0) {
        return -1;
    }
    if (parse_u32(old_s, version_old) != 0 || parse_u32(new_s, version_new) != 0) {
        return -1;
    }

    return 0;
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

static int verifier_write_debug_log(const char *log_path,
                                    const verifier_result_t *result,
                                    const verifier_debug_t *dbg,
                                    const parsed_cert_t *cert,
                                    const parsed_state_t *state,
                                    uint32_t expected_version) {
    FILE *fp;
    char buf[VERIFIER_PUBKEY_LEN * 2U + 1U];

    if (log_path == NULL || result == NULL || dbg == NULL || cert == NULL || state == NULL) {
        return -1;
    }

    fp = fopen(log_path, "wb");
    if (fp == NULL) {
        return -1;
    }

    fprintf(fp, "=== Verifier Debug Log ===\n");
    fprintf(fp, "expected_version=%u\n\n", expected_version);

    fprintf(fp, "[Step 3.1 Id-Cert Verify]\n");
    fprintf(fp, "id_cert_verify=%s\n", result->id_cert_ok ? "PASS" : "FAIL");
    if (hex_encode(dbg->hash_id_cert_tbs, sizeof(dbg->hash_id_cert_tbs), buf, sizeof(buf)) == 0) {
        fprintf(fp, "SHA256(Id-Cert TBS)=%s\n", buf);
    }
    if (dbg->cert_parsed) {
        fprintf(fp, "subject=%s\n", cert->subject);
        if (hex_encode(dbg->K_pub, sizeof(dbg->K_pub), buf, sizeof(buf)) == 0) {
            fprintf(fp, "K=%s\n", buf);
        }
        if (hex_encode(dbg->Y_pub, sizeof(dbg->Y_pub), buf, sizeof(buf)) == 0) {
            fprintf(fp, "Y=%s\n", buf);
        }
        if (hex_encode(dbg->h_anchor, sizeof(dbg->h_anchor), buf, sizeof(buf)) == 0) {
            fprintf(fp, "h(anchor from cert)=%s\n", buf);
        }
    }
    fprintf(fp, "\n");

    fprintf(fp, "[Step 3.2 Chameleon Consistency]\n");
    fprintf(fp, "chameleon_verify=%s\n", result->chameleon_ok ? "PASS" : "FAIL");
    if (dbg->state_parsed) {
        fprintf(fp, "state.deviceID=%s\n", state->device_id);
        fprintf(fp, "state.version=%u\n", state->version);
    }
    if (dbg->chameleon_computed) {
        if (hex_encode(dbg->x_scalar, sizeof(dbg->x_scalar), buf, sizeof(buf)) == 0) {
            fprintf(fp, "X=H2(version||deviceID)=%s\n", buf);
        }
        if (hex_encode(dbg->h1_scalar, sizeof(dbg->h1_scalar), buf, sizeof(buf)) == 0) {
            fprintf(fp, "H1(m,K)=%s\n", buf);
        }
        if (hex_encode(dbg->h_prime, sizeof(dbg->h_prime), buf, sizeof(buf)) == 0) {
            fprintf(fp, "h'=%s\n", buf);
        }
    }
    fprintf(fp, "\n");

    fprintf(fp, "[Step 3.3 Signature Verify]\n");
    fprintf(fp, "state_sig_verify=%s\n", result->state_sig_ok ? "PASS" : "FAIL");
    if (hex_encode(dbg->hash_state, sizeof(dbg->hash_state), buf, sizeof(buf)) == 0) {
        fprintf(fp, "SHA256(State-Attestation)=%s\n", buf);
    }
    fprintf(fp, "update_sig_verify=%s\n", result->update_sig_ok ? "PASS" : "FAIL");
    if (dbg->has_update_hash) {
        if (hex_encode(dbg->hash_update, sizeof(dbg->hash_update), buf, sizeof(buf)) == 0) {
            fprintf(fp, "SHA256(Update)=%s\n", buf);
        }
    } else {
        fprintf(fp, "SHA256(Update)=N/A\n");
    }
    fprintf(fp, "\n");

    fprintf(fp, "[Decision]\n");
    fprintf(fp, "overall=%s\n", result->overall_ok ? "ACCEPT" : "REJECT");

    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

static int verify_chameleon_anchor(const parsed_cert_t *cert,
                                   const parsed_state_t *state,
                                   verifier_debug_t *dbg) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Y_point;
    mbedtls_ecp_point h_prime;
    mbedtls_mpi x;
    mbedtls_mpi h1;
    mbedtls_mpi coeff;
    mbedtls_mpi r;
    uint8_t x_buf[4U + VERIFIER_DEVICE_ID_MAX];
    uint8_t m_buf[VERIFIER_PUBKEY_LEN + VERIFIER_HASH_LEN];
    uint8_t h1_digest[VERIFIER_HASH_LEN];
    uint8_t x_digest[VERIFIER_HASH_LEN];
    uint8_t h_prime_bin[VERIFIER_PUBKEY_LEN];
    size_t x_len;
    size_t olen = 0;
    int ret = -1;

    if (cert == NULL || state == NULL) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Y_point);
    mbedtls_ecp_point_init(&h_prime);
    mbedtls_mpi_init(&x);
    mbedtls_mpi_init(&h1);
    mbedtls_mpi_init(&coeff);
    mbedtls_mpi_init(&r);
    memset(x_buf, 0, sizeof(x_buf));
    memset(m_buf, 0, sizeof(m_buf));
    memset(h1_digest, 0, sizeof(h1_digest));
    memset(x_digest, 0, sizeof(x_digest));
    memset(h_prime_bin, 0, sizeof(h_prime_bin));

    x_buf[0] = (uint8_t)((state->version >> 24) & 0xFFU);
    x_buf[1] = (uint8_t)((state->version >> 16) & 0xFFU);
    x_buf[2] = (uint8_t)((state->version >> 8) & 0xFFU);
    x_buf[3] = (uint8_t)(state->version & 0xFFU);
    x_len = strlen(state->device_id);
    if (x_len == 0U || x_len > VERIFIER_DEVICE_ID_MAX - 4U) {
        goto cleanup;
    }
    memcpy(x_buf + 4U, state->device_id, x_len);

    memcpy(m_buf, state->current_pk, VERIFIER_PUBKEY_LEN);
    memcpy(m_buf + VERIFIER_PUBKEY_LEN, state->firmware_hash, VERIFIER_HASH_LEN);

    if (sha256_bytes(x_buf, 4U + x_len, x_digest) != 0) {
        goto cleanup;
    }

    {
        const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        mbedtls_md_context_t ctx;
        mbedtls_md_init(&ctx);
        if (md == NULL) {
            mbedtls_md_free(&ctx);
            goto cleanup;
        }
        if (mbedtls_md_setup(&ctx, md, 0) != 0 ||
            mbedtls_md_starts(&ctx) != 0 ||
            mbedtls_md_update(&ctx, m_buf, sizeof(m_buf)) != 0 ||
            mbedtls_md_update(&ctx, cert->K_pub, sizeof(cert->K_pub)) != 0 ||
            mbedtls_md_finish(&ctx, h1_digest) != 0) {
            mbedtls_md_free(&ctx);
            goto cleanup;
        }
        mbedtls_md_free(&ctx);
    }

    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (bytes_to_nonzero_scalar_mod_q(x_digest, sizeof(x_digest), &grp.N, &x) != 0 ||
        bytes_to_nonzero_scalar_mod_q(h1_digest, sizeof(h1_digest), &grp.N, &h1) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_mul_mpi(&coeff, &x, &h1) != 0 ||
        mbedtls_mpi_mod_mpi(&coeff, &coeff, &grp.N) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_read_binary(&r, state->random_r, VERIFIER_SCALAR_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_point_read_binary(&grp, &Y_point, cert->Y_pub, VERIFIER_PUBKEY_LEN) != 0) {
        goto cleanup;
    }

    if (mbedtls_ecp_muladd(&grp, &h_prime, &coeff, &grp.G, &r, &Y_point) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_point_write_binary(&grp,
                                       &h_prime,
                                       MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen,
                                       h_prime_bin,
                                       sizeof(h_prime_bin)) != 0 ||
        olen != sizeof(h_prime_bin)) {
        goto cleanup;
    }

    if (dbg != NULL) {
        (void)mbedtls_mpi_write_binary(&x, dbg->x_scalar, sizeof(dbg->x_scalar));
        (void)mbedtls_mpi_write_binary(&h1, dbg->h1_scalar, sizeof(dbg->h1_scalar));
        memcpy(dbg->h_prime, h_prime_bin, sizeof(dbg->h_prime));
        dbg->chameleon_computed = 1;
    }

    ret = (memcmp(h_prime_bin, cert->h_anchor, sizeof(h_prime_bin)) == 0) ? 0 : -1;

cleanup:
    secure_zero(x_buf, sizeof(x_buf));
    secure_zero(m_buf, sizeof(m_buf));
    secure_zero(h1_digest, sizeof(h1_digest));
    secure_zero(x_digest, sizeof(x_digest));
    secure_zero(h_prime_bin, sizeof(h_prime_bin));
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&coeff);
    mbedtls_mpi_free(&h1);
    mbedtls_mpi_free(&x);
    mbedtls_ecp_point_free(&h_prime);
    mbedtls_ecp_point_free(&Y_point);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int verifier_verify_package(const communication_package_t *pkg,
                            uint32_t expected_version,
                            verifier_result_t *out_result) {
    return verifier_verify_package_with_log(pkg, expected_version, out_result, NULL);
}

int verifier_verify_package_with_log(const communication_package_t *pkg,
                                     uint32_t expected_version,
                                     verifier_result_t *out_result,
                                     const char *log_path) {
    parsed_cert_t cert;
    parsed_state_t state;
    verifier_debug_t dbg;
    uint32_t upd_old = 0U;
    uint32_t upd_new = 0U;
    int ret = -1;

    if (pkg == NULL || out_result == NULL) {
        return -1;
    }

    memset(&cert, 0, sizeof(cert));
    memset(&state, 0, sizeof(state));
    memset(&dbg, 0, sizeof(dbg));
    memset(out_result, 0, sizeof(*out_result));

    (void)sha256_bytes(pkg->id_cert_tbs, pkg->id_cert_tbs_len, dbg.hash_id_cert_tbs);
    (void)sha256_bytes(pkg->current_state, pkg->current_state_len, dbg.hash_state);
    if (pkg->has_update != 0 && pkg->latest_update_len > 0U) {
        if (sha256_bytes(pkg->latest_update, pkg->latest_update_len, dbg.hash_update) == 0) {
            dbg.has_update_hash = 1;
        }
    }

    if (certificate_ca_verify_tbs(pkg->id_cert_tbs,
                                  pkg->id_cert_tbs_len,
                                  pkg->id_cert_sig,
                                  sizeof(pkg->id_cert_sig)) == 0 &&
        parse_id_cert_tbs(pkg->id_cert_tbs, pkg->id_cert_tbs_len, &cert) == 0) {
        out_result->id_cert_ok = 1;
        dbg.cert_parsed = 1;
        memcpy(dbg.K_pub, cert.K_pub, sizeof(dbg.K_pub));
        memcpy(dbg.Y_pub, cert.Y_pub, sizeof(dbg.Y_pub));
        memcpy(dbg.h_anchor, cert.h_anchor, sizeof(dbg.h_anchor));
    }

    if (out_result->id_cert_ok == 1 &&
        parse_state(pkg->current_state, pkg->current_state_len, &state) == 0 &&
        strcmp(state.device_id, cert.subject) == 0 &&
        state.version == expected_version &&
        verify_chameleon_anchor(&cert, &state, &dbg) == 0) {
        out_result->chameleon_ok = 1;
    }

    if (state.version != 0U) {
        dbg.state_parsed = 1;
    }

    if (verify_ecdsa_raw_sig(state.current_pk,
                             pkg->current_state,
                             pkg->current_state_len,
                             pkg->current_state_sig) == 0) {
        out_result->state_sig_ok = 1;
    }

    if (pkg->has_update != 0) {
        if (state.prev_pk_is_none == 0 &&
            parse_update_versions(pkg->latest_update, pkg->latest_update_len, &upd_old, &upd_new) == 0 &&
            upd_new == state.version &&
            upd_old < upd_new &&
            verify_ecdsa_raw_sig(state.prev_pk,
                                 pkg->latest_update,
                                 pkg->latest_update_len,
                                 pkg->latest_update_sig) == 0) {
            out_result->update_sig_ok = 1;
        }
    } else {
        out_result->update_sig_ok = 1;
    }

    if (out_result->id_cert_ok == 1 &&
        out_result->chameleon_ok == 1 &&
        out_result->state_sig_ok == 1 &&
        out_result->update_sig_ok == 1) {
        out_result->overall_ok = 1;
        ret = 0;
    }

    if (log_path != NULL) {
        (void)verifier_write_debug_log(log_path, out_result, &dbg, &cert, &state, expected_version);
    }

    secure_zero(&cert, sizeof(cert));
    secure_zero(&state, sizeof(state));
    secure_zero(&dbg, sizeof(dbg));
    return ret;
}

void verifier_print_result(const verifier_result_t *result) {
    if (result == NULL) {
        return;
    }

    printf("=== Verifier Result ===\n");
    printf("IDCert verify: %s\n", result->id_cert_ok ? "PASS" : "FAIL");
    printf("Chameleon hash verify: %s\n", result->chameleon_ok ? "PASS" : "FAIL");
    printf("State signature verify: %s\n", result->state_sig_ok ? "PASS" : "FAIL");
    printf("Update signature verify: %s\n", result->update_sig_ok ? "PASS" : "FAIL");
    printf("Verifier decision: %s\n", result->overall_ok ? "ACCEPT" : "REJECT");
}
