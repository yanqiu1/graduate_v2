#ifndef VERIFIER_H
#define VERIFIER_H

#include <stdint.h>

#include "communication.h"

typedef struct verifier_result_t {
    int id_cert_ok;
    int chameleon_ok;
    int state_sig_ok;
    int update_sig_ok;
    int overall_ok;
} verifier_result_t;

/*
 * Verify transport package from device side.
 * expected_version is the verifier-expected current version.
 * Returns 0 on successful verification, -1 on any failed check.
 */
int verifier_verify_package(const communication_package_t *pkg,
                            uint32_t expected_version,
                            verifier_result_t *out_result);

/* Verify package and dump intermediate values to log_path if not NULL. */
int verifier_verify_package_with_log(const communication_package_t *pkg,
                                     uint32_t expected_version,
                                     verifier_result_t *out_result,
                                     const char *log_path);

/* Print verifier node-by-node result report. */
void verifier_print_result(const verifier_result_t *result);

#endif /* VERIFIER_H */
