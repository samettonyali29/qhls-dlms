// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* SHA-256 (FIPS 180-4), HMAC-SHA-256 (FIPS 198-1), HKDF (RFC 5869). Portable C99, no allocation.
 * A context can be copied by assignment, which is how the transcript hash is cloned (spec §7). */
#ifndef QH_SHA256_H
#define QH_SHA256_H
#include <stddef.h>
#include <stdint.h>

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } qh_sha256_ctx;
void qh_sha256_init(qh_sha256_ctx *c);
void qh_sha256_update(qh_sha256_ctx *c, const uint8_t *d, size_t n);
void qh_sha256_final(qh_sha256_ctx *c, uint8_t out[32]);
void qh_sha256(const uint8_t *d, size_t n, uint8_t out[32]);

typedef struct { qh_sha256_ctx inner, outer; } qh_hmac_ctx;
void qh_hmac_init(qh_hmac_ctx *c, const uint8_t *key, size_t klen);
void qh_hmac_update(qh_hmac_ctx *c, const uint8_t *d, size_t n);
void qh_hmac_final(qh_hmac_ctx *c, uint8_t out[32]);

void qh_hkdf_extract(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen, uint8_t prk[32]);
void qh_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t ilen, uint8_t *out, size_t olen);

/* Erasure the compiler cannot remove (spec §12.3). */
void qh_memzero(void *p, size_t n);
#endif
