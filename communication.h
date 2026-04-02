#ifndef COMMUNICATION_H
#define COMMUNICATION_H

#include <stddef.h>
#include <stdint.h>

#include "init_identity.h"
#include "update_attestation.h"

#define COMM_SIG_LEN 64U
#define COMM_TEXT_MAX_LEN 2048U
#define COMM_UPDATE_MAX_LEN 1024U

typedef struct communication_package_t {
    uint8_t id_cert_tbs[COMM_TEXT_MAX_LEN];
    size_t id_cert_tbs_len;
    uint8_t id_cert_sig[COMM_SIG_LEN];

    uint8_t current_state[COMM_TEXT_MAX_LEN];
    size_t current_state_len;
    uint8_t current_state_sig[COMM_SIG_LEN];

    uint8_t latest_update[COMM_UPDATE_MAX_LEN];
    size_t latest_update_len;
    uint8_t latest_update_sig[COMM_SIG_LEN];

    int has_update;
} communication_package_t;

/*
 * Build a transport package for verifier:
 * 1) Id-Cert (TBS + signature)
 * 2) Current state declaration + signature
 * 3) Latest update declaration + signature (if update is available)
 *
 * has_update = 0: current state uses v1, update fields are empty.
 * has_update = 1: current state uses v2, update fields are filled.
 *
 * Returns 0 on success, -1 on failure.
 */
int communication_build_package(const init_identity_artifacts_t *init_art,
                                const update_attestation_artifacts_t *upd_art,
                                int has_update,
                                communication_package_t *out_pkg);

/* Export package as readable text file for demo/inspection. */
int communication_export_package_text(const communication_package_t *pkg,
                                      const char *file_path);

/* Print package to stdout for visualization. */
void communication_print_package(const communication_package_t *pkg);

/* Clear package buffer in memory. */
void communication_package_cleanup(communication_package_t *pkg);

#endif /* COMMUNICATION_H */
