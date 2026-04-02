#include "uds_storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "Advapi32.lib")
#endif
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#define UDS_FILE "uds.bin"

static uint8_t uds_value[UDS_LEN];
static int uds_initialized = 0;

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static int load_uds_from_file(uint8_t out[UDS_LEN]) {
    FILE *fp = fopen(UDS_FILE, "rb");
    size_t nread;

    if (fp == NULL) {
        return -1;
    }

    nread = fread(out, 1U, UDS_LEN, fp);
    if (fclose(fp) != 0) {
        return -1;
    }

    if (nread != UDS_LEN) {
        return -1;
    }

    return 0;
}

static int save_uds_to_file(const uint8_t in[UDS_LEN]) {
    FILE *fp = fopen(UDS_FILE, "wb");
    size_t nwritten;

    if (fp == NULL) {
        return -1;
    }

    nwritten = fwrite(in, 1U, UDS_LEN, fp);
    if (fflush(fp) != 0) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }

    if (nwritten != UDS_LEN) {
        return -1;
    }

    return 0;
}

static int fill_with_fallback_rand(uint8_t *buffer, size_t len) {
    size_t i;
    static int seeded = 0;

    if (buffer == NULL) {
        return -1;
    }

    if (!seeded) {
        srand((unsigned int)time(NULL));
        seeded = 1;
    }

    fprintf(stderr, "[uds_storage] WARNING: secure RNG unavailable; using rand() fallback.\n");
    for (i = 0; i < len; ++i) {
        buffer[i] = (uint8_t)(rand() & 0xFF);
    }

    return 0;
}

static int generate_random_bytes(uint8_t *buffer, size_t len) {
    if (buffer == NULL || len == 0U) {
        return -1;
    }

#ifdef _WIN32
    {
        HCRYPTPROV hprov = 0;

        if (CryptAcquireContext(&hprov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) != 0) {
            if (CryptGenRandom(hprov, (DWORD)len, (BYTE *)buffer) != 0) {
                CryptReleaseContext(hprov, 0);
                return 0;
            }
            CryptReleaseContext(hprov, 0);
        }
    }
#else
    {
        int fd = open("/dev/urandom", O_RDONLY);
        size_t off = 0;

        if (fd >= 0) {
            while (off < len) {
                ssize_t got = read(fd, buffer + off, len - off);
                if (got <= 0) {
                    break;
                }
                off += (size_t)got;
            }
            (void)close(fd);

            if (off == len) {
                return 0;
            }
        }
    }
#endif

    return fill_with_fallback_rand(buffer, len);
}

int uds_storage_init(void) {
    uint8_t tmp[UDS_LEN];

    if (uds_initialized != 0) {
        return 0;
    }

    if (load_uds_from_file(tmp) != 0) {
        if (generate_random_bytes(tmp, UDS_LEN) != 0) {
            secure_zero(tmp, sizeof(tmp));
            return -1;
        }

        if (save_uds_to_file(tmp) != 0) {
            secure_zero(tmp, sizeof(tmp));
            return -1;
        }
    }

    memcpy(uds_value, tmp, UDS_LEN);
    secure_zero(tmp, sizeof(tmp));
    uds_initialized = 1;
    return 0;
}

int uds_storage_get(uint8_t *buffer, size_t len) {
    if (buffer == NULL || len < UDS_LEN || uds_initialized == 0) {
        return -1;
    }

    memcpy(buffer, uds_value, UDS_LEN);
    return 0;
}

void uds_storage_cleanup(void) {
    secure_zero(uds_value, sizeof(uds_value));
    uds_initialized = 0;
}

#ifdef UDS_STORAGE_TEST_MAIN
static void print_hex(const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        printf("%02X", data[i]);
    }
    printf("\n");
}

int main(void) {
    uint8_t uds1[UDS_LEN];
    uint8_t uds2[UDS_LEN];

    if (uds_storage_init() != 0) {
        fprintf(stderr, "uds_storage_init #1 failed\n");
        return 1;
    }

    if (uds_storage_get(uds1, sizeof(uds1)) != 0) {
        fprintf(stderr, "uds_storage_get #1 failed\n");
        return 1;
    }

    uds_storage_cleanup();

    if (uds_storage_init() != 0) {
        fprintf(stderr, "uds_storage_init #2 failed\n");
        return 1;
    }

    if (uds_storage_get(uds2, sizeof(uds2)) != 0) {
        fprintf(stderr, "uds_storage_get #2 failed\n");
        return 1;
    }

    if (memcmp(uds1, uds2, UDS_LEN) != 0) {
        fprintf(stderr, "UDS persistence test failed\n");
        return 1;
    }

    printf("UDS persistence test passed\n");
    printf("UDS: ");
    print_hex(uds2, UDS_LEN);

    uds_storage_cleanup();
    secure_zero(uds1, sizeof(uds1));
    secure_zero(uds2, sizeof(uds2));
    return 0;
}
#endif
