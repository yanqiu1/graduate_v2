#ifndef CERTIFICATE_H
#define CERTIFICATE_H

#include <stddef.h>
#include <stdint.h>

#define CA_PRIVKEY_LEN 32U
#define CA_PUBKEY_UNCOMPRESSED_LEN 65U
#define CA_SIG_RAW_LEN 64U

/*
 * Initialize CA simulator.
 * Load key pair from local files if present; otherwise generate and persist a new one.
 * Returns 0 on success, -1 on failure.
 */
int certificate_ca_init(void);

/*
 * Export CA public key in uncompressed P-256 format (65 bytes).
 * Returns 0 on success, -1 on failure.
 */
int certificate_ca_get_public_key(uint8_t *out_pubkey,
                                  size_t out_len);

/*
 * Sign certificate TBS bytes with CA private key.
 * Signature format is fixed raw R||S, 64 bytes.
 * Returns 0 on success, -1 on failure.
 */
int certificate_ca_sign_tbs(const uint8_t *tbs,
                            size_t tbs_len,
                            uint8_t *out_sig,
                            size_t sig_len);

/*
 * Verify TBS bytes with CA public key and raw R||S signature.
 * Returns 0 if signature is valid, -1 otherwise.
 */
int certificate_ca_verify_tbs(const uint8_t *tbs,
                              size_t tbs_len,
                              const uint8_t *sig,
                              size_t sig_len);

/* Clear in-memory CA key material. */
void certificate_ca_cleanup(void);

#endif /* CERTIFICATE_H */
