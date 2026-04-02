#ifndef UPDATE_ATTESTATION_H
#define UPDATE_ATTESTATION_H

#include <stddef.h>
#include <stdint.h>

#define UPD_ATT_SIG_LEN 64U
#define UPD_ATT_PUBKEY_LEN 65U
#define UPD_ATT_HASH_LEN 32U
#define UPD_ATT_RANDOM_LEN 32U
#define UPD_ATT_STATE_MAX_LEN 2048U
#define UPD_ATT_UPDATE_MAX_LEN 1024U

typedef struct update_attestation_artifacts_t {
    uint8_t state_v2[UPD_ATT_STATE_MAX_LEN];
    size_t state_v2_len;
    uint8_t sig_device_v2[UPD_ATT_SIG_LEN];

    uint8_t update_decl[UPD_ATT_UPDATE_MAX_LEN];
    size_t update_decl_len;
    uint8_t sig_update[UPD_ATT_SIG_LEN];
} update_attestation_artifacts_t;

/*
 * Build update-phase artifacts:
 * 1) State-Attestation_v2 + Sig_Device_v2 (signed by sk1)
 * 2) Update declaration + Sig_Update (signed by sk0)
 *
 * Returns 0 on success, -1 on failure.
 */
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
                                          update_attestation_artifacts_t *out);

/* Pretty-print generated artifacts for visualization. */
void update_attestation_print_artifacts(const update_attestation_artifacts_t *artifacts);

/* Clear in-memory artifact buffer. */
void update_attestation_cleanup(update_attestation_artifacts_t *artifacts);

#endif /* UPDATE_ATTESTATION_H */
