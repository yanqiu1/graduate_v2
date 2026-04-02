#ifndef CHAMELEON_HASH_H
#define CHAMELEON_HASH_H

#include <stddef.h>
#include <stdint.h>

#define CH_SCALAR_LEN 32U
#define CH_PUBKEY_UNCOMPRESSED_LEN 65U
#define CH_FIRMWARE_HASH_LEN 32U
#define CH_MESSAGE_LEN (4U + CH_PUBKEY_UNCOMPRESSED_LEN + CH_FIRMWARE_HASH_LEN)

/* Build m = version || pk || firmware_hash for H1(m, K). */
int chameleon_hash_build_message(uint32_t version,
                                 const uint8_t pk[CH_PUBKEY_UNCOMPRESSED_LEN],
                                 const uint8_t firmware_hash[CH_FIRMWARE_HASH_LEN],
                                 uint8_t out_message[CH_MESSAGE_LEN]);

/*
 * Compute initial anchor:
 * X0 = H2(device_id), h = X0 * H1(message, K) * G + r0 * Y
 * r0 is generated inside and returned to caller.
 */
int chameleon_hash_compute_initial_h(const uint8_t *device_id,
                                     size_t device_id_len,
                                     const uint8_t *message,
                                     size_t message_len,
                                     const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                     const uint8_t Y_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                     uint8_t r0_out[CH_SCALAR_LEN],
                                     uint8_t h_out[CH_PUBKEY_UNCOMPRESSED_LEN]);

/*
 * Update random after firmware change:
 * r_new = r_old + ( X0 * (H1(m_old,K) - H1(m_new,K)) * y^{-1} ) mod q
 */
int chameleon_hash_compute_new_random(const uint8_t *device_id,
                                      size_t device_id_len,
                                      const uint8_t *message_old,
                                      size_t message_old_len,
                                      const uint8_t *message_new,
                                      size_t message_new_len,
                                      const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                      const uint8_t y_bytes[CH_SCALAR_LEN],
                                      const uint8_t r_old[CH_SCALAR_LEN],
                                      uint8_t r_new_out[CH_SCALAR_LEN]);

            /*
             * Initialization phase (before first update):
             * computes initial random r0 and anchor h from old message.
             */
            int chameleon_hash_init_phase(const uint8_t *device_id,
                                size_t device_id_len,
                                const uint8_t *message_old,
                                size_t message_old_len,
                                const uint8_t K_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                const uint8_t Y_pub[CH_PUBKEY_UNCOMPRESSED_LEN],
                                uint8_t r0_out[CH_SCALAR_LEN],
                                uint8_t h_anchor_out[CH_PUBKEY_UNCOMPRESSED_LEN]);

            /*
             * Update phase (after update command):
             * validates old anchor consistency, then computes r1 from old/new messages.
             */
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
                                  uint8_t r_new_out[CH_SCALAR_LEN]);

/* Print scalar in hex for visualization. */
void chameleon_hash_print_scalar(const char *label,
                                 const uint8_t scalar[CH_SCALAR_LEN]);

#endif /* CHAMELEON_HASH_H */
