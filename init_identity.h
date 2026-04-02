#ifndef INIT_IDENTITY_H
#define INIT_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#define INIT_ID_SUBJECT_MAX 64U
#define INIT_ID_SIG_LEN 64U
#define INIT_ID_PUBKEY_LEN 65U
#define INIT_ID_HASH_LEN 32U
#define INIT_ID_RANDOM_LEN 32U
#define INIT_ID_CSR_MAX_LEN 2048U
#define INIT_ID_CERT_TBS_MAX_LEN 2048U
#define INIT_ID_STATE_MAX_LEN 2048U

typedef struct init_identity_artifacts_t {
    uint8_t csr[INIT_ID_CSR_MAX_LEN];
    size_t csr_len;

    uint8_t cert_tbs[INIT_ID_CERT_TBS_MAX_LEN];
    size_t cert_tbs_len;
    uint8_t cert_sig[INIT_ID_SIG_LEN];

    uint8_t state_v1[INIT_ID_STATE_MAX_LEN];
    size_t state_v1_len;
    uint8_t state_v1_sig[INIT_ID_SIG_LEN];
} init_identity_artifacts_t;

/*
 * Build initialization artifacts:
 * 1) CSR bytes (subject + hk(K,Y) + anchor h)
 * 2) Identity certificate (TBS + CA signature)
 * 3) State-Attestation_v1 bytes + device signature by sk0
 *
 * Returns 0 on success, -1 on failure.
 */
int init_identity_generate_artifacts(const char *device_id,
                                     uint32_t version0,
                                     const uint8_t K_pub[INIT_ID_PUBKEY_LEN],
                                     const uint8_t Y_pub[INIT_ID_PUBKEY_LEN],
                                     const uint8_t h_anchor[INIT_ID_PUBKEY_LEN],
                                     const uint8_t pk0[INIT_ID_PUBKEY_LEN],
                                     const uint8_t H0[INIT_ID_HASH_LEN],
                                     const uint8_t r0[INIT_ID_RANDOM_LEN],
                                     const uint8_t sk0[INIT_ID_RANDOM_LEN],
                                     init_identity_artifacts_t *out);

/* Pretty-print artifact bytes as hex and text for debugging/demo. */
void init_identity_print_artifacts(const init_identity_artifacts_t *artifacts);

/* Clear artifact memory. */
void init_identity_cleanup(init_identity_artifacts_t *artifacts);

#endif /* INIT_IDENTITY_H */
