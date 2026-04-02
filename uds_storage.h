#ifndef UDS_STORAGE_H
#define UDS_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#define UDS_LEN 32U  /* UDS fixed length in bytes. */

/*
 * Initialize UDS storage.
 * Load UDS from file if available; otherwise generate and persist a new UDS.
 * Returns 0 on success, -1 on failure.
 */
int uds_storage_init(void);

/*
 * Copy UDS into caller-provided buffer.
 * Returns 0 on success, -1 on failure (not initialized, bad args, or short buffer).
 */
int uds_storage_get(uint8_t *buffer, size_t len);

/*
 * Clear in-memory UDS and reset module state.
 */
void uds_storage_cleanup(void);

#endif /* UDS_STORAGE_H */
