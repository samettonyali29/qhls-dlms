// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* CTR_DRBG, AES-256, derivation function: SP 800-90A Rev. 1 §10.2.1.2–§10.2.1.5.2 and §10.3.2–§10.3.3. */
#include "qhls_drbg.h"
#include "qhls_crypto.h"
#include <string.h>

static void wipe(void *p, size_t n) { volatile uint8_t *q = p; while (n--) *q++ = 0; }

/* The df input string S = L || N || input || 0x80 || 0^pad, read block by block from up to four pieces. */
typedef struct { const uint8_t *p[4]; size_t n[4]; int i; size_t off; int marker; } stream;

/* Block_Cipher_df(input = a || b || c, 48 bytes), §10.3.2, with BCC (§10.3.3). */
static int block_cipher_df(const uint8_t *a, size_t al, const uint8_t *b, size_t bl, const uint8_t *c, size_t cl,
                           uint8_t out[QHLS_DRBG_SEEDLEN])
{
    static const uint8_t K0[32] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                                   16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
    uint8_t ln[8], temp[QHLS_DRBG_SEEDLEN], iv[16], blk[16], x[16];
    uint32_t L = (uint32_t)(al + bl + cl), i;
    qc_aes256 k;
    size_t j;
    ln[0] = (uint8_t)(L >> 24); ln[1] = (uint8_t)(L >> 16); ln[2] = (uint8_t)(L >> 8); ln[3] = (uint8_t)L;
    ln[4] = 0; ln[5] = 0; ln[6] = 0; ln[7] = QHLS_DRBG_SEEDLEN;
    if (qc_aes256_init(&k, K0) != 0) return -1;
    for (i = 0; i < 3; i++) {                          /* temp = BCC(K, IV_i || S), i = 0..2 */
        stream s = {{ln, a, b, c}, {8, al, bl, cl}, 0, 0, 0};
        memset(iv, 0, 16); iv[3] = (uint8_t)i;
        qc_aes256_ecb(&k, iv, x, 1);                   /* chaining value after the IV block (chain 0 xor IV) */
        for (;;) {
            size_t got = 0;
            while (got < 16) {
                if (s.i < 4) {
                    if (s.off < s.n[s.i]) { blk[got++] = s.p[s.i][s.off++]; continue; }
                    s.i++; s.off = 0; continue;
                }
                if (s.marker == 0) { blk[got++] = 0x80; s.marker = 1; continue; }
                if (got == 0) break;
                blk[got++] = 0;
            }
            if (got == 0) break;
            for (j = 0; j < 16; j++) blk[j] ^= x[j];
            qc_aes256_ecb(&k, blk, x, 1);              /* separate buffers: no backend is asked to work in place */
        }
        memcpy(temp + 16 * i, x, 16);
    }
    qc_aes256_free(&k);
    if (qc_aes256_init(&k, temp) != 0) return -1;      /* K = temp[0..31], X = temp[32..47] */
    memcpy(x, temp + 32, 16);
    for (i = 0; i < 3; i++) { qc_aes256_ecb(&k, x, out + 16 * i, 1); memcpy(x, out + 16 * i, 16); }
    qc_aes256_free(&k);
    wipe(temp, sizeof temp); wipe(x, sizeof x); wipe(blk, sizeof blk);
    return 0;
}

static void inc128(uint8_t v[16]) { int i = 15; while (i >= 0 && ++v[i] == 0) i--; }

/* CTR_DRBG_Update(provided_data, Key, V), §10.2.1.2 (ctr_len = blocklen), with k already keyed with Key. */
static void update_k(qhls_drbg *d, const qc_aes256 *k, const uint8_t *provided)
{
    uint8_t ctr[48], temp[48];
    int i;
    for (i = 0; i < 3; i++) { inc128(d->v); memcpy(ctr + 16 * i, d->v, 16); }
    qc_aes256_ecb(k, ctr, temp, 3);
    for (i = 0; i < 48; i++) temp[i] ^= provided ? provided[i] : 0;
    memcpy(d->key, temp, 32); memcpy(d->v, temp + 32, 16);
    wipe(temp, sizeof temp); wipe(ctr, sizeof ctr);
}
static int update(qhls_drbg *d, const uint8_t provided[QHLS_DRBG_SEEDLEN])
{
    qc_aes256 k;
    if (qc_aes256_init(&k, d->key) != 0) return -1;
    update_k(d, &k, provided);
    qc_aes256_free(&k);
    return 0;
}

int qhls_drbg_instantiate(qhls_drbg *d, const uint8_t *entropy, size_t elen, const uint8_t *nonce, size_t nlen,
                          const uint8_t *pers, size_t plen, uint32_t reseed_interval)
{
    uint8_t seed[QHLS_DRBG_SEEDLEN];
    int r;
    if (!d || !entropy || elen < 32 || elen > QHLS_DRBG_MAX_INPUT || nlen > QHLS_DRBG_MAX_INPUT || plen > QHLS_DRBG_MAX_INPUT
        || (nlen && !nonce) || (plen && !pers) || reseed_interval == 0) return -1;
    if (block_cipher_df(entropy, elen, nonce, nlen, pers, plen, seed) != 0) return -1;
    memset(d->key, 0, 32); memset(d->v, 0, 16);
    r = update(d, seed);
    wipe(seed, sizeof seed);
    if (r != 0) { qhls_drbg_uninstantiate(d); return -1; }
    d->reseed_counter = 1; d->reseed_interval = reseed_interval; d->instantiated = 1;
    return 0;
}

int qhls_drbg_reseed(qhls_drbg *d, const uint8_t *entropy, size_t elen, const uint8_t *add, size_t alen)
{
    uint8_t seed[QHLS_DRBG_SEEDLEN];
    int r;
    if (!d || !d->instantiated || !entropy || elen < 32 || elen > QHLS_DRBG_MAX_INPUT || alen > QHLS_DRBG_MAX_INPUT
        || (alen && !add)) return -1;
    if (block_cipher_df(entropy, elen, add, alen, NULL, 0, seed) != 0) return -1;
    r = update(d, seed);
    wipe(seed, sizeof seed);
    if (r != 0) { qhls_drbg_uninstantiate(d); return -1; }
    d->reseed_counter = 1;
    return 0;
}

int qhls_drbg_generate(qhls_drbg *d, uint8_t *out, size_t n, const uint8_t *add, size_t alen)
{
    uint8_t a[QHLS_DRBG_SEEDLEN], ctr[64], ks[64];
    const uint8_t *ap = NULL;
    qc_aes256 k;
    size_t m, j;
    int i;
    if (!d || !d->instantiated || (n && !out) || n > QHLS_DRBG_MAX_REQUEST || alen > QHLS_DRBG_MAX_INPUT || (alen && !add))
        return -1;
    if (d->reseed_counter > d->reseed_interval) return QHLS_DRBG_RESEED;
    if (alen) {                                         /* additional_input = df(add); Update(additional_input) */
        if (block_cipher_df(add, alen, NULL, 0, NULL, 0, a) != 0 || update(d, a) != 0) goto fail;
        ap = a;
    }
    if (qc_aes256_init(&k, d->key) != 0) goto fail;
    while (n > 0) {
        size_t nb = (n + 15) / 16;
        if (nb > 4) nb = 4;
        for (i = 0; i < (int)nb; i++) { inc128(d->v); memcpy(ctr + 16 * i, d->v, 16); }
        qc_aes256_ecb(&k, ctr, ks, nb);
        m = n < nb * 16 ? n : nb * 16;
        for (j = 0; j < m; j++) out[j] = ks[j];
        out += m; n -= m;
    }
    update_k(d, &k, ap);                                /* Update(additional_input) (zero when none): same Key */
    qc_aes256_free(&k);
    wipe(ks, sizeof ks);
    wipe(a, sizeof a);
    d->reseed_counter++;
    return 0;
fail:
    wipe(a, sizeof a); wipe(ks, sizeof ks);
    qhls_drbg_uninstantiate(d);
    return -1;
}

void qhls_drbg_uninstantiate(qhls_drbg *d)
{
    if (d) wipe(d, sizeof *d);
}
