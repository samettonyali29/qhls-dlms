// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
#include "sha256.h"
#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64], a, b, c, d, e, f, g, hh, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 64; i++) {
        t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void qh_sha256_init(qh_sha256_ctx *c) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}

void qh_sha256_update(qh_sha256_ctx *c, const uint8_t *d, size_t n) {
    c->len += n;
    while (n > 0) {
        size_t take = 64 - c->n < n ? 64 - c->n : n;
        memcpy(c->buf + c->n, d, take); c->n += take; d += take; n -= take;
        if (c->n == 64) { block(c->h, c->buf); c->n = 0; }
    }
}

void qh_sha256_final(qh_sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0, l[8];
    int i;
    qh_sha256_update(c, &pad, 1);
    while (c->n != 56) qh_sha256_update(c, &z, 1);
    for (i = 0; i < 8; i++) l[i] = (uint8_t)(bits >> (56 - 8 * i));
    qh_sha256_update(c, l, 8);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24); out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8); out[4 * i + 3] = (uint8_t)c->h[i];
    }
    qh_memzero(c, sizeof *c);
}

void qh_sha256(const uint8_t *d, size_t n, uint8_t out[32]) {
    qh_sha256_ctx c; qh_sha256_init(&c); qh_sha256_update(&c, d, n); qh_sha256_final(&c, out);
}

void qh_hmac_init(qh_hmac_ctx *c, const uint8_t *key, size_t klen) {
    uint8_t k[64], pad[64];
    int i;
    memset(k, 0, 64);
    if (klen > 64) qh_sha256(key, klen, k); else memcpy(k, key, klen);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    qh_sha256_init(&c->inner); qh_sha256_update(&c->inner, pad, 64);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    qh_sha256_init(&c->outer); qh_sha256_update(&c->outer, pad, 64);
    qh_memzero(k, 64); qh_memzero(pad, 64);
}
void qh_hmac_update(qh_hmac_ctx *c, const uint8_t *d, size_t n) { qh_sha256_update(&c->inner, d, n); }
void qh_hmac_final(qh_hmac_ctx *c, uint8_t out[32]) {
    uint8_t ih[32];
    qh_sha256_final(&c->inner, ih);
    qh_sha256_update(&c->outer, ih, 32);
    qh_sha256_final(&c->outer, out);
    qh_memzero(ih, 32);
}

void qh_hkdf_extract(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen, uint8_t prk[32]) {
    qh_hmac_ctx c; qh_hmac_init(&c, salt, slen); qh_hmac_update(&c, ikm, ilen); qh_hmac_final(&c, prk);
}

void qh_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t ilen, uint8_t *out, size_t olen) {
    uint8_t t[32], ctr = 1;
    size_t tl = 0, off = 0;
    while (off < olen) {
        qh_hmac_ctx c;
        size_t n;
        qh_hmac_init(&c, prk, 32);
        qh_hmac_update(&c, t, tl); qh_hmac_update(&c, info, ilen); qh_hmac_update(&c, &ctr, 1);
        qh_hmac_final(&c, t); tl = 32; ctr++;
        n = olen - off < 32 ? olen - off : 32;
        memcpy(out + off, t, n); off += n;
    }
    qh_memzero(t, 32);
}

void qh_memzero(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}
