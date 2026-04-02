#include "firmware_sim.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "uds_storage.h"
#include "chameleon_hash.h"
#include "mbedtls/md.h"

/* Exported by key_derivation.c. */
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

#define FW_SIM_VERSION_FILE "firmware_update_version.txt"

static const char FW_SIM_INITIAL_IMAGE[] =
    "FirmOld: demo firmware image v1.0.0\n"
    "build=2026-03-23\n"
    "feature_set=baseline\n";

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    size_t i;
    if (label == NULL || data == NULL) {
        return;
    }

    printf("%s=", label);
    for (i = 0; i < len; ++i) {
        printf("%02X", data[i]);
    }
    printf("\n");
}

static int load_last_update_version(uint32_t *out_version) {
    FILE *fp;
    char buf[32];
    char *endptr;
    unsigned long val;

    if (out_version == NULL) {
        return -1;
    }

    fp = fopen(FW_SIM_VERSION_FILE, "rb");
    if (fp == NULL) {
        *out_version = 0U;
        return 0;
    }

    memset(buf, 0, sizeof(buf));
    if (fgets(buf, (int)sizeof(buf), fp) == NULL) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }

    val = strtoul(buf, &endptr, 10);
    if (endptr == buf) {
        return -1;
    }

    *out_version = (uint32_t)val;
    return 0;
}

static int save_last_update_version(uint32_t version) {
    FILE *fp = fopen(FW_SIM_VERSION_FILE, "wb");
    if (fp == NULL) {
        return -1;
    }

    if (fprintf(fp, "%u\n", version) < 0) {
        (void)fclose(fp);
        return -1;
    }
    if (fflush(fp) != 0) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }

    return 0;
}

void firmware_sim_state_cleanup(firmware_sim_state_t *state) {
    if (state == NULL) {
        return;
    }

    secure_zero(state, sizeof(*state));
}

int firmware_sim_get_initial_image(uint8_t *out_firmware,
                                   size_t out_capacity,
                                   size_t *out_len) {
    const size_t len = sizeof(FW_SIM_INITIAL_IMAGE) - 1U;

    if (out_firmware == NULL || out_len == NULL || out_capacity < len) {
        return -1;
    }

    memcpy(out_firmware, FW_SIM_INITIAL_IMAGE, len);
    *out_len = len;
    return 0;
}

int firmware_sim_generate_updated_image(uint8_t *out_firmware,
                                        size_t out_capacity,
                                        size_t *out_len,
                                        uint32_t *out_version) {
    uint32_t last_version = 0U;
    uint32_t new_version;
    int written;

    if (out_firmware == NULL || out_len == NULL || out_version == NULL) {
        return -1;
    }

    if (load_last_update_version(&last_version) != 0) {
        return -1;
    }

    new_version = last_version + 1U;
    written = snprintf((char *)out_firmware,
                       out_capacity,
                       "FirmNew: demo firmware image v2.%u.0\n"
                       "update_seq=%u\n"
                       "feature_set=baseline+hotfix\n",
                       new_version,
                       new_version);
    if (written <= 0 || (size_t)written >= out_capacity) {
        return -1;
    }

    if (save_last_update_version(new_version) != 0) {
        return -1;
    }

    *out_len = (size_t)written;
    *out_version = new_version;
    return 0;
}

int firmware_sim_compute_hash(const uint8_t *firmware,
                              size_t firmware_len,
                              uint8_t out_hash[FW_SIM_HASH_LEN]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (firmware == NULL || firmware_len == 0U || out_hash == NULL || md == NULL) {
        return -1;
    }

    if (mbedtls_md(md, firmware, firmware_len, out_hash) != 0) {
        return -1;
    }

    return 0;
}

int firmware_sim_init_before_update(firmware_sim_state_t *state) {
    if (state == NULL) {
        return -1;
    }

    firmware_sim_state_cleanup(state);

    if (firmware_sim_get_initial_image(state->old_firmware,
                                       sizeof(state->old_firmware),
                                       &state->old_firmware_len) != 0) {
        return -1;
    }
    if (firmware_sim_compute_hash(state->old_firmware,
                                  state->old_firmware_len,
                                  state->old_hash) != 0) {
        firmware_sim_state_cleanup(state);
        return -1;
    }

    state->version_old = 0U;
    state->initialized = 1;
    state->update_ready = 0;
    return 0;
}

int firmware_sim_apply_update_command(firmware_sim_state_t *state) {
    if (state == NULL || state->initialized == 0) {
        return -1;
    }

    if (firmware_sim_generate_updated_image(state->new_firmware,
                                            sizeof(state->new_firmware),
                                            &state->new_firmware_len,
                                            &state->version_new) != 0) {
        return -1;
    }
    if (state->version_new <= state->version_old) {
        return -1;
    }
    if (firmware_sim_compute_hash(state->new_firmware,
                                  state->new_firmware_len,
                                  state->new_hash) != 0) {
        return -1;
    }

    state->update_ready = 1;
    return 0;
}

int firmware_sim_run_upgrade_demo(const uint8_t *device_id,
                                  size_t device_id_len,
                                  const uint8_t *firmware_old,
                                  size_t firmware_old_len,
                                  const uint8_t *firmware_new,
                                  size_t firmware_new_len,
                                  uint32_t version_old,
                                  uint32_t version_new) {
    uint8_t uds[UDS_LEN];
    uint8_t k[CH_SCALAR_LEN], y[CH_SCALAR_LEN];
    uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN], Y_pub[CH_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t sk_old[CH_SCALAR_LEN], pk_old[CH_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t sk_new[CH_SCALAR_LEN], pk_new[CH_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t hash_old[FW_SIM_HASH_LEN], hash_new[FW_SIM_HASH_LEN];
    uint8_t msg_old[CH_MESSAGE_LEN], msg_new[CH_MESSAGE_LEN];
    uint8_t h_anchor[CH_PUBKEY_UNCOMPRESSED_LEN];
    uint8_t r0[CH_SCALAR_LEN], r1[CH_SCALAR_LEN];
    int ret = -1;

    if (device_id == NULL || firmware_old == NULL || firmware_new == NULL ||
        device_id_len == 0U || firmware_old_len == 0U || firmware_new_len == 0U ||
        version_new <= version_old) {
        return -1;
    }

    if (uds_storage_init() != 0 || uds_storage_get(uds, sizeof(uds)) != 0) {
        goto cleanup;
    }

    if (firmware_sim_compute_hash(firmware_old, firmware_old_len, hash_old) != 0 ||
        firmware_sim_compute_hash(firmware_new, firmware_new_len, hash_new) != 0) {
        goto cleanup;
    }

    /* Hash(FirmOld/FirmNew) are directly used by communication key derivation. */
    if (derive_communication_keypair(uds, hash_old, sizeof(hash_old), sk_old, pk_old) != 0 ||
        derive_communication_keypair(uds, hash_new, sizeof(hash_new), sk_new, pk_new) != 0) {
        goto cleanup;
    }

    if (derive_chameleon_trapdoor(uds, k, y) != 0 ||
        derive_chameleon_public_keys(k, y, K_pub, Y_pub) != 0) {
        goto cleanup;
    }

    if (chameleon_hash_build_message(version_old, pk_old, hash_old, msg_old) != 0 ||
        chameleon_hash_build_message(version_new, pk_new, hash_new, msg_new) != 0) {
        goto cleanup;
    }

    if (chameleon_hash_compute_initial_h(device_id,
                                         device_id_len,
                                         msg_old,
                                         sizeof(msg_old),
                                         K_pub,
                                         Y_pub,
                                         r0,
                                         h_anchor) != 0) {
        goto cleanup;
    }

    if (chameleon_hash_compute_new_random(device_id,
                                          device_id_len,
                                          msg_old,
                                          sizeof(msg_old),
                                          msg_new,
                                          sizeof(msg_new),
                                          K_pub,
                                          y,
                                          r0,
                                          r1) != 0) {
        goto cleanup;
    }

    printf("=== Firmware Simulation (Upgrade Demo) ===\n");
    printf("version_old=%u, version_new=%u\n", version_old, version_new);
    print_hex("Hash(FirmOld)", hash_old, sizeof(hash_old));
    print_hex("Hash(FirmNew)", hash_new, sizeof(hash_new));
    print_hex("sk_old", sk_old, sizeof(sk_old));
    print_hex("pk_old", pk_old, sizeof(pk_old));
    print_hex("sk_new", sk_new, sizeof(sk_new));
    print_hex("pk_new", pk_new, sizeof(pk_new));
    chameleon_hash_print_scalar("r0 (initial random)", r0);
    chameleon_hash_print_scalar("r1 (updated random)", r1);
    print_hex("h (anchor)", h_anchor, sizeof(h_anchor));

    ret = 0;

cleanup:
    secure_zero(uds, sizeof(uds));
    secure_zero(k, sizeof(k));
    secure_zero(y, sizeof(y));
    secure_zero(sk_old, sizeof(sk_old));
    secure_zero(pk_old, sizeof(pk_old));
    secure_zero(sk_new, sizeof(sk_new));
    secure_zero(pk_new, sizeof(pk_new));
    secure_zero(hash_old, sizeof(hash_old));
    secure_zero(hash_new, sizeof(hash_new));
    secure_zero(msg_old, sizeof(msg_old));
    secure_zero(msg_new, sizeof(msg_new));
    secure_zero(h_anchor, sizeof(h_anchor));
    secure_zero(r0, sizeof(r0));
    secure_zero(r1, sizeof(r1));
    uds_storage_cleanup();
    return ret;
}

#ifdef FIRMWARE_SIM_TEST_MAIN
int main(void) {
    firmware_sim_state_t state;
    firmware_sim_state_cleanup(&state);

    if (firmware_sim_init_before_update(&state) != 0) {
        printf("firmware_sim init-before-update failed\n");
        return 1;
    }

    printf("[before update command]\n");
    printf("old firmware payload:\n%.*s", (int)state.old_firmware_len, (char *)state.old_firmware);
    print_hex("Hash(FirmOld)", state.old_hash, sizeof(state.old_hash));

    if (firmware_sim_apply_update_command(&state) != 0) {
        printf("firmware_sim apply update command failed\n");
        firmware_sim_state_cleanup(&state);
        return 1;
    }

    printf("[after update command]\n");
    printf("new firmware payload:\n%.*s", (int)state.new_firmware_len, (char *)state.new_firmware);
    printf("version_old=%u, version_new=%u\n", state.version_old, state.version_new);
    print_hex("Hash(FirmNew)", state.new_hash, sizeof(state.new_hash));

    firmware_sim_state_cleanup(&state);

    printf("firmware_sim staged test passed\n");
    return 0;
}
#endif
