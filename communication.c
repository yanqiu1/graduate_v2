#include "communication.h"

#include <stdio.h>
#include <string.h>

#include "chameleon_hash.h"
#include "firmware_sim.h"
#include "certificate.h"

/* Exported by key_derivation.c. */
int derive_chameleon_trapdoor(const uint8_t *uds,
                              uint8_t k_bytes[32],
                              uint8_t y_bytes[32]);
int derive_chameleon_public_keys(const uint8_t k_bytes[32],
                                 const uint8_t y_bytes[32],
                                 uint8_t K_bytes[65],
                                 uint8_t Y_bytes[65]);
int derive_communication_keypair(const uint8_t *uds,
                                 const uint8_t *firmware_hash,
                                 size_t hash_len,
                                 uint8_t sk_bytes[32],
                                 uint8_t pk_bytes[65]);

static void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    size_t i;
    if (label == NULL || buf == NULL) {
        return;
    }

    printf("%s=", label);
    for (i = 0; i < len; ++i) {
        printf("%02X", buf[i]);
    }
    printf("\n");
}

void communication_package_cleanup(communication_package_t *pkg) {
    if (pkg == NULL) {
        return;
    }
    secure_zero(pkg, sizeof(*pkg));
}

int communication_build_package(const init_identity_artifacts_t *init_art,
                                const update_attestation_artifacts_t *upd_art,
                                int has_update,
                                communication_package_t *out_pkg) {
    if (init_art == NULL || out_pkg == NULL) {
        return -1;
    }

    communication_package_cleanup(out_pkg);

    if (init_art->cert_tbs_len == 0U || init_art->cert_tbs_len > sizeof(out_pkg->id_cert_tbs) ||
        init_art->state_v1_len == 0U || init_art->state_v1_len > sizeof(out_pkg->current_state)) {
        return -1;
    }

    memcpy(out_pkg->id_cert_tbs, init_art->cert_tbs, init_art->cert_tbs_len);
    out_pkg->id_cert_tbs_len = init_art->cert_tbs_len;
    memcpy(out_pkg->id_cert_sig, init_art->cert_sig, sizeof(out_pkg->id_cert_sig));

    if (has_update != 0) {
        if (upd_art == NULL) {
            return -1;
        }
        if (upd_art->state_v2_len == 0U || upd_art->state_v2_len > sizeof(out_pkg->current_state) ||
            upd_art->update_decl_len == 0U || upd_art->update_decl_len > sizeof(out_pkg->latest_update)) {
            return -1;
        }

        memcpy(out_pkg->current_state, upd_art->state_v2, upd_art->state_v2_len);
        out_pkg->current_state_len = upd_art->state_v2_len;
        memcpy(out_pkg->current_state_sig, upd_art->sig_device_v2, sizeof(out_pkg->current_state_sig));

        memcpy(out_pkg->latest_update, upd_art->update_decl, upd_art->update_decl_len);
        out_pkg->latest_update_len = upd_art->update_decl_len;
        memcpy(out_pkg->latest_update_sig, upd_art->sig_update, sizeof(out_pkg->latest_update_sig));
        out_pkg->has_update = 1;
    } else {
        memcpy(out_pkg->current_state, init_art->state_v1, init_art->state_v1_len);
        out_pkg->current_state_len = init_art->state_v1_len;
        memcpy(out_pkg->current_state_sig, init_art->state_v1_sig, sizeof(out_pkg->current_state_sig));
        out_pkg->has_update = 0;
    }

    return 0;
}

int communication_export_package_text(const communication_package_t *pkg,
                                      const char *file_path) {
    FILE *fp;
    size_t i;

    if (pkg == NULL || file_path == NULL || pkg->id_cert_tbs_len == 0U || pkg->current_state_len == 0U) {
        return -1;
    }

    fp = fopen(file_path, "wb");
    if (fp == NULL) {
        return -1;
    }

    fprintf(fp, "=== Verifier Transport Package ===\n");
    fprintf(fp, "has_update=%d\n\n", pkg->has_update);

    fprintf(fp, "[Id-Cert]\n");
    fprintf(fp, "Id-Cert(TBS)=\n%.*s\n\n", (int)pkg->id_cert_tbs_len, (const char *)pkg->id_cert_tbs);
    fprintf(fp, "Id-Cert Signature (R||S)=");
    for (i = 0; i < sizeof(pkg->id_cert_sig); ++i) {
        fprintf(fp, "%02X", pkg->id_cert_sig[i]);
    }
    fprintf(fp, "\n\n");

    fprintf(fp, "[Current State]\n");
    fprintf(fp, "State-Attestation(Current)=\n%.*s\n\n",
            (int)pkg->current_state_len,
            (const char *)pkg->current_state);
    fprintf(fp, "Sig_State(Current) (R||S)=");
    for (i = 0; i < sizeof(pkg->current_state_sig); ++i) {
        fprintf(fp, "%02X", pkg->current_state_sig[i]);
    }
    fprintf(fp, "\n\n");

    fprintf(fp, "[Latest Update]\n");
    if (pkg->has_update != 0 && pkg->latest_update_len > 0U) {
        fprintf(fp, "Update=\n%.*s\n\n", (int)pkg->latest_update_len, (const char *)pkg->latest_update);
        fprintf(fp, "Sig_Update (R||S)=");
        for (i = 0; i < sizeof(pkg->latest_update_sig); ++i) {
            fprintf(fp, "%02X", pkg->latest_update_sig[i]);
        }
        fprintf(fp, "\n");
    } else {
        fprintf(fp, "Update=NONE\n");
        fprintf(fp, "Sig_Update=NONE\n");
    }

    if (fclose(fp) != 0) {
        return -1;
    }

    return 0;
}

void communication_print_package(const communication_package_t *pkg) {
    if (pkg == NULL) {
        return;
    }

    printf("=== Verifier Transport Package ===\n");
    printf("has_update=%d\n", pkg->has_update);
    printf("Id-Cert(TBS):\n%.*s\n", (int)pkg->id_cert_tbs_len, (const char *)pkg->id_cert_tbs);
    print_hex("Id-Cert Signature (R||S)", pkg->id_cert_sig, sizeof(pkg->id_cert_sig));

    printf("State-Attestation(Current):\n%.*s\n", (int)pkg->current_state_len, (const char *)pkg->current_state);
    print_hex("Sig_State(Current) (R||S)", pkg->current_state_sig, sizeof(pkg->current_state_sig));

    if (pkg->has_update != 0 && pkg->latest_update_len > 0U) {
        printf("Update:\n%.*s\n", (int)pkg->latest_update_len, (const char *)pkg->latest_update);
        print_hex("Sig_Update (R||S)", pkg->latest_update_sig, sizeof(pkg->latest_update_sig));
    } else {
        printf("Update: NONE\n");
        printf("Sig_Update: NONE\n");
    }
}

#ifdef COMMUNICATION_TEST_MAIN
#include "uds_storage.h"

int main(void) {
    static const uint8_t device_id[] = "Device-1234";
    static const uint8_t firmware_v2[] =
        "FirmNew: demo firmware image v2.0.0\n"
        "build=2026-03-27\n"
        "feature_set=baseline+security_patch_1\n";
    uint8_t uds[UDS_LEN];
    uint8_t k[32], y[32], K_pub[65], Y_pub[65];
    uint8_t sk0[32], pk0[65], sk1[32], pk1[65];
    uint8_t msg0[CH_MESSAGE_LEN], msg1[CH_MESSAGE_LEN];
    uint8_t r0[32], r1[32], h_anchor[65];
    firmware_sim_state_t fw;
    init_identity_artifacts_t init_art;
    update_attestation_artifacts_t upd_art;
    communication_package_t pkg;

    memset(&fw, 0, sizeof(fw));
    memset(&init_art, 0, sizeof(init_art));
    memset(&upd_art, 0, sizeof(upd_art));
    memset(&pkg, 0, sizeof(pkg));

    if (certificate_ca_init() != 0 || uds_storage_init() != 0 || uds_storage_get(uds, sizeof(uds)) != 0) {
        printf("init failed\n");
        return 1;
    }

    if (firmware_sim_init_before_update(&fw) != 0) {
        printf("firmware init failed\n");
        return 1;
    }
    fw.version_old = 1U;

    if (derive_chameleon_trapdoor(uds, k, y) != 0 ||
        derive_chameleon_public_keys(k, y, K_pub, Y_pub) != 0) {
        printf("chameleon keys failed\n");
        return 1;
    }

    if (derive_communication_keypair(uds, fw.old_hash, sizeof(fw.old_hash), sk0, pk0) != 0) {
        printf("derive sk0/pk0 failed\n");
        return 1;
    }
    if (chameleon_hash_build_message(fw.version_old, pk0, fw.old_hash, msg0) != 0 ||
        chameleon_hash_init_phase(device_id,
                                  sizeof(device_id) - 1U,
                                  msg0,
                                  sizeof(msg0),
                                  K_pub,
                                  Y_pub,
                                  r0,
                                  h_anchor) != 0) {
        printf("init phase failed\n");
        return 1;
    }

    if (init_identity_generate_artifacts("Device-1234",
                                         fw.version_old,
                                         K_pub,
                                         Y_pub,
                                         h_anchor,
                                         pk0,
                                         fw.old_hash,
                                         r0,
                                         sk0,
                                         &init_art) != 0) {
        printf("init artifacts failed\n");
        return 1;
    }

    memset(fw.new_firmware, 0, sizeof(fw.new_firmware));
        memcpy(fw.new_firmware, firmware_v2, sizeof(firmware_v2) - 1U);
        fw.new_firmware_len = sizeof(firmware_v2) - 1U;
    fw.version_new = 2U;
    if (firmware_sim_compute_hash(fw.new_firmware, fw.new_firmware_len, fw.new_hash) != 0) {
        printf("new hash failed\n");
        return 1;
    }

    if (derive_communication_keypair(uds, fw.new_hash, sizeof(fw.new_hash), sk1, pk1) != 0) {
        printf("derive sk1/pk1 failed\n");
        return 1;
    }
    if (chameleon_hash_build_message(fw.version_new, pk1, fw.new_hash, msg1) != 0 ||
        chameleon_hash_update_phase(device_id,
                                    sizeof(device_id) - 1U,
                                    msg0,
                                    sizeof(msg0),
                                    msg1,
                                    sizeof(msg1),
                                    K_pub,
                                    Y_pub,
                                    y,
                                    r0,
                                    h_anchor,
                                    r1) != 0) {
        printf("update phase failed\n");
        return 1;
    }

    if (update_attestation_generate_artifacts("Device-1234",
                                              fw.version_old,
                                              fw.version_new,
                                              pk0,
                                              pk1,
                                              fw.new_hash,
                                              r1,
                                              init_art.state_v1,
                                              init_art.state_v1_len,
                                              sk0,
                                              sk1,
                                              &upd_art) != 0) {
        printf("update artifacts failed\n");
        return 1;
    }

    if (communication_build_package(&init_art, &upd_art, 1, &pkg) != 0) {
        printf("communication build failed\n");
        return 1;
    }
    communication_print_package(&pkg);
    if (communication_export_package_text(&pkg, "verifier_package.txt") != 0) {
        printf("export package failed\n");
        return 1;
    }
    printf("package written: verifier_package.txt\n");

    communication_package_cleanup(&pkg);
    update_attestation_cleanup(&upd_art);
    init_identity_cleanup(&init_art);
    firmware_sim_state_cleanup(&fw);
    secure_zero(uds, sizeof(uds));
    secure_zero(k, sizeof(k));
    secure_zero(y, sizeof(y));
    secure_zero(sk0, sizeof(sk0));
    secure_zero(sk1, sizeof(sk1));
    secure_zero(r0, sizeof(r0));
    secure_zero(r1, sizeof(r1));
    uds_storage_cleanup();
    certificate_ca_cleanup();
    return 0;
}
#endif
