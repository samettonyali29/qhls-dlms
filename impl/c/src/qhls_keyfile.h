// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* TEST key file written by impl/tools/provision_test_keys.py (meter view: the head-end bundles keep only
 * their public parts). Real commissioning exchanges public bundles only (spec §4.2). */
#ifndef QHLS_KEYFILE_H
#define QHLS_KEYFILE_H
#include "qhls.h"

typedef struct {
    qhls_bundle own[2]; size_t n_own;   /* meter bundles with private parts, one per ML-KEM rank */
    qhls_bundle hes512, hes768;          /* head-end bundles, public parts */
    qhls_client client;                  /* sap, st, b512, b768 */
    uint8_t st_s[8];
    uint16_t lda;
} qhls_keyfile;

/* 0 on success; -1 and a message on stderr otherwise. */
int qhls_keyfile_load(const char *path, qhls_keyfile *kf);
/* The same from a NUL-terminated text in memory (firmware without a file system). 0 on success, -1 otherwise. */
int qhls_keyfile_parse(const char *text, qhls_keyfile *kf);

/* Where the meter keeps its static ML-KEM decapsulation keys (spec §4.3), per rank (index 0: ML-KEM-512, 1: ML-KEM-768):
 * - nothing set: seed form, re-expanded for every decapsulation (the default);
 * - cache[i]: the seed from the key file is expanded once into this buffer (qhls_dk_len bytes, typically RAM);
 * - dk[i]: a provisioned expanded key (e.g. in flash); the key file's seed for that rank is ignored.
 * check_each_use reruns the FIPS 203 §7.3 checks before every decapsulation (expanded forms). */
typedef struct { const uint8_t *dk[2]; uint8_t *cache[2]; int check_each_use; } qhls_dk_store;
int qhls_keyfile_parse_store(const char *text, qhls_keyfile *kf, const qhls_dk_store *st);
#endif
