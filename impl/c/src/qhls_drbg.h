// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* CTR_DRBG with AES-256 and the derivation function (NIST SP 800-90A Rev. 1, §10.2.1 with Block_Cipher_df, §10.3.2),
 * the meter's DRBG (spec §2 RNG, rule N2). Same construction as OpenSSL's default DRBG. No prediction resistance in
 * normal use; the _pr calls exist for the CAVP tests. Uses qc_aes256_* from qhls_crypto.h; no heap.
 * All functions return 0 on success; generate returns QHLS_DRBG_RESEED when the reseed interval is exhausted
 * (the caller reseeds from its entropy source and retries) and -1 on a bad argument or an uninstantiated state. */
#ifndef QHLS_DRBG_H
#define QHLS_DRBG_H
#include <stddef.h>
#include <stdint.h>

#define QHLS_DRBG_SEEDLEN 48            /* keylen 32 + blocklen 16 */
#define QHLS_DRBG_MAX_REQUEST 65536u    /* bytes per generate call (SP 800-90A allows 2^19 bits) */
#define QHLS_DRBG_MAX_INPUT 1024u       /* entropy, nonce, personalisation and additional input, each */
#define QHLS_DRBG_RESEED 1

typedef struct {
    uint8_t key[32], v[16];
    uint32_t reseed_counter, reseed_interval;
    int instantiated;
} qhls_drbg;

int qhls_drbg_instantiate(qhls_drbg *d, const uint8_t *entropy, size_t elen, const uint8_t *nonce, size_t nlen,
                          const uint8_t *pers, size_t plen, uint32_t reseed_interval);
int qhls_drbg_reseed(qhls_drbg *d, const uint8_t *entropy, size_t elen, const uint8_t *add, size_t alen);
int qhls_drbg_generate(qhls_drbg *d, uint8_t *out, size_t n, const uint8_t *add, size_t alen);
void qhls_drbg_uninstantiate(qhls_drbg *d);
#endif
