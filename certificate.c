#include "certificate.h"

#include <stdio.h>
#include <string.h>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"

#define CA_PRIV_FILE "ca_private.bin"
#define CA_PUB_FILE "ca_public.bin"

static uint8_t g_ca_priv[CA_PRIVKEY_LEN];
static uint8_t g_ca_pub[CA_PUBKEY_UNCOMPRESSED_LEN];
static int g_ca_ready = 0;

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static int read_exact_file(const char *path, uint8_t *buf, size_t len) {
    FILE *fp;
    size_t nread;

    if (path == NULL || buf == NULL || len == 0U) {
        return -1;
    }

    fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }

    nread = fread(buf, 1U, len, fp);
    if (fclose(fp) != 0) {
        return -1;
    }

    return (nread == len) ? 0 : -1;
}

static int write_exact_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *fp;
    size_t nwritten;

    if (path == NULL || buf == NULL || len == 0U) {
        return -1;
    }

    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }

    nwritten = fwrite(buf, 1U, len, fp);
    if (fflush(fp) != 0) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }

    return (nwritten == len) ? 0 : -1;
}

static int sha256_bytes(const uint8_t *data, size_t len, uint8_t out_hash[32]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (data == NULL || len == 0U || out_hash == NULL || md == NULL) {
        return -1;
    }

    if (mbedtls_md(md, data, len, out_hash) != 0) {
        return -1;
    }

    return 0;
}

static int derive_public_from_private(const uint8_t priv[CA_PRIVKEY_LEN],
                                      uint8_t out_pub[CA_PUBKEY_UNCOMPRESSED_LEN]) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_mpi d;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    size_t olen = 0;
    int ret = -1;
    static const char personalization[] = "ca-derive-public";

    if (priv == NULL || out_pub == NULL) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_mpi_init(&d);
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
    if (mbedtls_mpi_read_binary(&d, priv, CA_PRIVKEY_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_mul(&grp,
                        &q,
                        &d,
                        &grp.G,
                        mbedtls_ctr_drbg_random,
                        &ctr_drbg) != 0) {
        goto cleanup;
    }

    if (mbedtls_ecp_point_write_binary(&grp,
                                       &q,
                                       MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen,
                                       out_pub,
                                       CA_PUBKEY_UNCOMPRESSED_LEN) != 0 ||
        olen != CA_PUBKEY_UNCOMPRESSED_LEN) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    if (ret != 0) {
        secure_zero(out_pub, CA_PUBKEY_UNCOMPRESSED_LEN);
    }
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

static int load_ca_keypair(void) {
    uint8_t derived_pub[CA_PUBKEY_UNCOMPRESSED_LEN];

    if (read_exact_file(CA_PRIV_FILE, g_ca_priv, sizeof(g_ca_priv)) != 0) {
        return -1;
    }
    if (read_exact_file(CA_PUB_FILE, g_ca_pub, sizeof(g_ca_pub)) != 0) {
        secure_zero(g_ca_priv, sizeof(g_ca_priv));
        return -1;
    }

    if (derive_public_from_private(g_ca_priv, derived_pub) != 0) {
        secure_zero(g_ca_priv, sizeof(g_ca_priv));
        secure_zero(g_ca_pub, sizeof(g_ca_pub));
        return -1;
    }

    if (memcmp(derived_pub, g_ca_pub, sizeof(derived_pub)) != 0) {
        secure_zero(derived_pub, sizeof(derived_pub));
        secure_zero(g_ca_priv, sizeof(g_ca_priv));
        secure_zero(g_ca_pub, sizeof(g_ca_pub));
        return -1;
    }

    secure_zero(derived_pub, sizeof(derived_pub));
    return 0;
}

static int generate_ca_keypair(void) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point q;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    size_t olen = 0;
    int ret = -1;
    static const char personalization[] = "ca-keygen";

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&q);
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
    if (mbedtls_ecp_gen_keypair(&grp,
                                &d,
                                &q,
                                mbedtls_ctr_drbg_random,
                                &ctr_drbg) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_write_binary(&d, g_ca_priv, CA_PRIVKEY_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_point_write_binary(&grp,
                                       &q,
                                       MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen,
                                       g_ca_pub,
                                       CA_PUBKEY_UNCOMPRESSED_LEN) != 0 ||
        olen != CA_PUBKEY_UNCOMPRESSED_LEN) {
        goto cleanup;
    }

    if (write_exact_file(CA_PRIV_FILE, g_ca_priv, sizeof(g_ca_priv)) != 0 ||
        write_exact_file(CA_PUB_FILE, g_ca_pub, sizeof(g_ca_pub)) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    if (ret != 0) {
        secure_zero(g_ca_priv, sizeof(g_ca_priv));
        secure_zero(g_ca_pub, sizeof(g_ca_pub));
    }
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_ecp_point_free(&q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int certificate_ca_init(void) {
    if (g_ca_ready != 0) {
        return 0;
    }

    if (load_ca_keypair() != 0) {
        if (generate_ca_keypair() != 0) {
            return -1;
        }
    }

    g_ca_ready = 1;
    return 0;
}

int certificate_ca_get_public_key(uint8_t *out_pubkey,
                                  size_t out_len) {
    if (out_pubkey == NULL || out_len < CA_PUBKEY_UNCOMPRESSED_LEN || g_ca_ready == 0) {
        return -1;
    }

    memcpy(out_pubkey, g_ca_pub, CA_PUBKEY_UNCOMPRESSED_LEN);
    return 0;
}

int certificate_ca_sign_tbs(const uint8_t *tbs,
                            size_t tbs_len,
                            uint8_t *out_sig,
                            size_t sig_len) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_mpi r;
    mbedtls_mpi s;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    uint8_t hash[32];
    int ret = -1;
    static const char personalization[] = "ca-sign";

    if (tbs == NULL || tbs_len == 0U || out_sig == NULL || sig_len < CA_SIG_RAW_LEN || g_ca_ready == 0) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    if (sha256_bytes(tbs, tbs_len, hash) != 0) {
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
    if (mbedtls_mpi_read_binary(&d, g_ca_priv, CA_PRIVKEY_LEN) != 0) {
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
        secure_zero(out_sig, sig_len);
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

int certificate_ca_verify_tbs(const uint8_t *tbs,
                              size_t tbs_len,
                              const uint8_t *sig,
                              size_t sig_len) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_mpi r;
    mbedtls_mpi s;
    uint8_t hash[32];
    int ret = -1;

    if (tbs == NULL || tbs_len == 0U || sig == NULL || sig_len != CA_SIG_RAW_LEN || g_ca_ready == 0) {
        return -1;
    }

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    if (sha256_bytes(tbs, tbs_len, hash) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_point_read_binary(&grp, &q, g_ca_pub, CA_PUBKEY_UNCOMPRESSED_LEN) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_read_binary(&r, sig, 32U) != 0 ||
        mbedtls_mpi_read_binary(&s, sig + 32U, 32U) != 0) {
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

void certificate_ca_cleanup(void) {
    secure_zero(g_ca_priv, sizeof(g_ca_priv));
    secure_zero(g_ca_pub, sizeof(g_ca_pub));
    g_ca_ready = 0;
}

#ifdef CERTIFICATE_TEST_MAIN
static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    size_t i;
    printf("%s=", label);
    for (i = 0; i < len; ++i) {
        printf("%02X", buf[i]);
    }
    printf("\n");
}

int main(void) {
    static const uint8_t tbs[] =
        "subject=Device-1234;"
        "pubkey=04AABBCCDDEEFF;"
        "anchor=04FFEEDDCCBBAA;"
        "version=1";

    uint8_t ca_pub[CA_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t sig[CA_SIG_RAW_LEN];

    if (certificate_ca_init() != 0) {
        printf("certificate_ca_init failed\n");
        return 1;
    }

    if (certificate_ca_get_public_key(ca_pub, sizeof(ca_pub)) != 0) {
        printf("certificate_ca_get_public_key failed\n");
        certificate_ca_cleanup();
        return 1;
    }

    if (certificate_ca_sign_tbs(tbs, sizeof(tbs) - 1U, sig, sizeof(sig)) != 0) {
        printf("certificate_ca_sign_tbs failed\n");
        certificate_ca_cleanup();
        return 1;
    }

    if (certificate_ca_verify_tbs(tbs, sizeof(tbs) - 1U, sig, sizeof(sig)) != 0) {
        printf("certificate_ca_verify_tbs failed\n");
        certificate_ca_cleanup();
        return 1;
    }

    print_hex("CA Public Key", ca_pub, sizeof(ca_pub));
    print_hex("CA Signature(R||S)", sig, sizeof(sig));
    printf("certificate module test passed\n");

    secure_zero(ca_pub, sizeof(ca_pub));
    secure_zero(sig, sizeof(sig));
    certificate_ca_cleanup();
    return 0;
}
#endif
