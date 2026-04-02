#ifndef FIRMWARE_SIM_H
#define FIRMWARE_SIM_H

#include <stddef.h>
#include <stdint.h>

#define FW_SIM_HASH_LEN 32U
#define FW_SIM_IMAGE_MAX_LEN 256U

typedef struct firmware_sim_state_t {
    uint8_t old_firmware[FW_SIM_IMAGE_MAX_LEN];
    size_t old_firmware_len;
    uint8_t old_hash[FW_SIM_HASH_LEN];
    uint32_t version_old;

    uint8_t new_firmware[FW_SIM_IMAGE_MAX_LEN];
    size_t new_firmware_len;
    uint8_t new_hash[FW_SIM_HASH_LEN];
    uint32_t version_new;

    int initialized;
    int update_ready;
} firmware_sim_state_t;

/* Initialize simulation state before update command (only old firmware/hash are prepared). */
int firmware_sim_init_before_update(firmware_sim_state_t *state);

/* Apply update command and generate new firmware/hash/version (must be called after init). */
int firmware_sim_apply_update_command(firmware_sim_state_t *state);

/* Clear in-memory simulation state. */
void firmware_sim_state_cleanup(firmware_sim_state_t *state);

/* Get fixed initial firmware image bytes (deterministic across runs). */
int firmware_sim_get_initial_image(uint8_t *out_firmware,
                                   size_t out_capacity,
                                   size_t *out_len);

/*
 * Generate updated firmware image bytes.
 * The generated image is unique per update by using a persisted update version.
 */
int firmware_sim_generate_updated_image(uint8_t *out_firmware,
                                        size_t out_capacity,
                                        size_t *out_len,
                                        uint32_t *out_version);

/* Compute SHA-256 hash for firmware bytes. */
int firmware_sim_compute_hash(const uint8_t *firmware,
                              size_t firmware_len,
                              uint8_t out_hash[FW_SIM_HASH_LEN]);

/*
 * End-to-end simulation:
 * 1) Compute Hash(FirmOld/FirmNew)
 * 2) Derive (pk,sk) from Hash(FirmOld/FirmNew)
 * 3) Build chameleon messages and compute r0/r1
 * 4) Print key intermediate values for visualization
 */
int firmware_sim_run_upgrade_demo(const uint8_t *device_id,
                                  size_t device_id_len,
                                  const uint8_t *firmware_old,
                                  size_t firmware_old_len,
                                  const uint8_t *firmware_new,
                                  size_t firmware_new_len,
                                  uint32_t version_old,
                                  uint32_t version_new);

#endif /* FIRMWARE_SIM_H */
