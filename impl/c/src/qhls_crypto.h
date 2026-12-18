// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Crypto backend interface for the Q-HLS meter. x86: qhls_crypto_openssl.c (OpenSSL 3.5 EVP).
 * STM32 (later): ML-KEM from pqm4/mlkem-native, P-256 and AES-GCM from a vetted Cortex-M4 library.
 * All functions return 0 on success and a negative value on failure. */
#ifndef QHLS_CRYPTO_H
#define QHLS_CRYPTO_H
#include <stddef.h>
#include <stdint.h>

/* ML-KEM, k = 2 (ML-KEM-512) or 3 (ML-KEM-768). Decapsulation keys are kept in seed form (d || z), spec §4.3.
 * Encaps takes its 32-byte message m from the caller (FIPS 203 internal interface), so randomness stays labelled. */
int qc_mlkem_keygen(int k, const uint8_t seed[64], uint8_t *ek);
int qc_mlkem_encaps(int k, const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32]);
int qc_mlkem_decaps(int k, const uint8_t seed[64], const uint8_t *ct, uint8_t ss[32]);
/* Expanded form (§4.3): dk is the FIPS 203 decapsulation key, 1,632 (k = 2) or 2,400 (k = 3) bytes. */
int qc_mlkem_expand(int k, const uint8_t seed[64], uint8_t *dk);
int qc_mlkem_decaps_dk(int k, const uint8_t *dk, const uint8_t *ct, uint8_t ss[32]);
int qc_sha3_256(const uint8_t *in, size_t n, uint8_t out[32]);   /* FIPS 203 §7.3 hash check */

/* P-256 with raw 64-byte public keys (x || y). valid() is the full public-key check of V1. */
int qc_p256_valid(const uint8_t pub[64]);            /* 1 = valid, 0 = invalid */
int qc_p256_public(const uint8_t d[32], uint8_t pub[64]);
int qc_p256_ecdh(const uint8_t d[32], const uint8_t peer[64], uint8_t z[32]);

/* AES-256-GCM, 12-byte IV, 12-byte tag appended to the ciphertext. decrypt returns -2 on a tag mismatch. */
int qc_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *pt, size_t n, uint8_t *ct_tag);
int qc_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *ct_tag, size_t n_with_tag, uint8_t *pt);

/* AES-256 block encryption with an expanded key (the DRBG, qhls_drbg.c). The context is opaque and fixed-size, so the
 * caller needs no heap; free() wipes it (and releases the backend's state). */
typedef struct { uint32_t w[128]; } qc_aes256;
int qc_aes256_init(qc_aes256 *c, const uint8_t key[32]);
void qc_aes256_ecb(const qc_aes256 *c, const uint8_t *in, uint8_t *out, size_t nblocks);
void qc_aes256_free(qc_aes256 *c);
#endif
