// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Q-HLS crypto backend for Cortex-M4 (STM32F407), same interface as impl/c/src/qhls_crypto_openssl.c.
 *   ML-KEM-512/768 : pqm4 (m4fstack by default), wrapped in mlkem_wrap.c
 *   P-256          : P256-Cortex-M4 (E. Lenngren, MIT), constant time; the point decoder does the full V1 check
 *   AES-256-GCM    : pqm4 fixsliced AES-256 (constant time) in CTR mode + BearSSL br_ghash_ctmul (constant time
 *                    on the M4, whose UMULL is fixed-latency); 12-byte IV, 12-byte tag
 * Every call adds its cycles to qc_prof[] so a host can split a handshake step into primitives. */
#include "qhls_crypto.h"
#include "qhls_m4_prof.h"
#include "p256-cortex-m4.h"
#include "aes.h"
#include <string.h>

void br_ghash_ctmul(void *y, const void *h, const void *data, size_t len);
int qc_mlkem512_keygen(const uint8_t seed[64], uint8_t *ek);
int qc_mlkem512_encaps(const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32]);
int qc_mlkem512_decaps(const uint8_t seed[64], const uint8_t *ct, uint8_t ss[32]);
int qc_mlkem768_keygen(const uint8_t seed[64], uint8_t *ek);
int qc_mlkem768_encaps(const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32]);
int qc_mlkem768_decaps(const uint8_t seed[64], const uint8_t *ct, uint8_t ss[32]);
int qc_mlkem512_expand(const uint8_t seed[64], uint8_t *dk);
int qc_mlkem768_expand(const uint8_t seed[64], uint8_t *dk);
int qc_mlkem512_decaps_dk(const uint8_t *dk, const uint8_t *ct, uint8_t ss[32]);
int qc_mlkem768_decaps_dk(const uint8_t *dk, const uint8_t *ct, uint8_t ss[32]);
void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);   /* pqm4 fips202 */

qc_prof_t qc_prof[QP_N];
const char *const qc_prof_name[QP_N] = {"kem_keygen", "kem_encaps", "kem_decaps", "p256_valid", "p256_public",
                                        "p256_ecdh", "gcm"};
#define T0 uint32_t t0_ = QC_CYCCNT
#define T1(i) do { qc_prof[i].cyc += QC_CYCCNT - t0_; qc_prof[i].n++; } while (0)

static void wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }

/* ---------------------------------------------------------------- ML-KEM */
int qc_mlkem_keygen(int k, const uint8_t seed[64], uint8_t *ek)
{
    int r;
    T0;
    r = k == 3 ? qc_mlkem768_keygen(seed, ek) : k == 2 ? qc_mlkem512_keygen(seed, ek) : -1;
    T1(QP_KEM_KEYGEN);
    return r;
}
int qc_mlkem_encaps(int k, const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32])
{
    int r;
    T0;
    r = k == 3 ? qc_mlkem768_encaps(ek, m, ct, ss) : k == 2 ? qc_mlkem512_encaps(ek, m, ct, ss) : -1;
    T1(QP_KEM_ENC);
    return r;
}
int qc_mlkem_decaps(int k, const uint8_t seed[64], const uint8_t *ct, uint8_t ss[32])
{
    int r;
    T0;
    r = k == 3 ? qc_mlkem768_decaps(seed, ct, ss) : k == 2 ? qc_mlkem512_decaps(seed, ct, ss) : -1;
    T1(QP_KEM_DEC);
    return r;
}

/* Expanded form: expand counts as keygen, decapsulation from dk as decaps in the profile. */
int qc_mlkem_expand(int k, const uint8_t seed[64], uint8_t *dk)
{
    int r;
    T0;
    r = k == 3 ? qc_mlkem768_expand(seed, dk) : k == 2 ? qc_mlkem512_expand(seed, dk) : -1;
    T1(QP_KEM_KEYGEN);
    return r;
}
int qc_mlkem_decaps_dk(int k, const uint8_t *dk, const uint8_t *ct, uint8_t ss[32])
{
    int r;
    T0;
    r = k == 3 ? qc_mlkem768_decaps_dk(dk, ct, ss) : k == 2 ? qc_mlkem512_decaps_dk(dk, ct, ss) : -1;
    T1(QP_KEM_DEC);
    return r;
}
int qc_sha3_256(const uint8_t *in, size_t n, uint8_t out[32])
{
    sha3_256(out, in, n);
    return 0;
}

/* ---------------------------------------------------------------- P-256 (raw x || y, big-endian) */
static int decode(const uint8_t pub[64], uint32_t x[8], uint32_t y[8])
{
    uint8_t b[65];
    b[0] = 0x04;
    memcpy(b + 1, pub, 64);
    /* checks x, y < p and y^2 = x^3 - 3x + b; the point at infinity has no affine encoding */
    return p256_octet_string_to_point(x, y, b, 65) ? 0 : -1;
}
int qc_p256_valid(const uint8_t pub[64])
{
    uint32_t x[8], y[8];
    int r;
    T0;
    r = decode(pub, x, y) == 0;
    T1(QP_P256_VALID);
    return r;
}
int qc_p256_public(const uint8_t d[32], uint8_t pub[64])
{
    uint32_t dl[8], x[8], y[8];
    int r = 0;
    T0;
    p256_convert_endianness(dl, d, 32);
    if (!p256_keygen(x, y, dl)) r = -1;          /* rejects d = 0 and d >= n */
    else { p256_convert_endianness(pub, x, 32); p256_convert_endianness(pub + 32, y, 32); }
    wipe(dl, sizeof dl);
    T1(QP_P256_PUB);
    return r;
}
int qc_p256_ecdh(const uint8_t d[32], const uint8_t peer[64], uint8_t z[32])
{
    uint32_t dl[8], x[8], y[8];
    int r = 0;
    T0;
    p256_convert_endianness(dl, d, 32);
    if (decode(peer, x, y) != 0 || !p256_ecdh_calc_shared_secret(z, dl, x, y)) r = -1;
    wipe(dl, sizeof dl);
    T1(QP_P256_ECDH);
    return r;
}

/* ---------------------------------------------------------------- AES-256-GCM */
static void ctr_xor(const aes256ctx *c, const uint8_t iv[12], const uint8_t *in, uint8_t *out, size_t n)
{
    uint8_t cb[128], ks[128];
    uint32_t ctr = 2;                              /* inc32(J0), J0 = IV || 0^31 || 1 */
    while (n > 0) {
        size_t nb = (n + 15) / 16, m, j;
        if (nb > 8) nb = 8;
        for (j = 0; j < nb; j++, ctr++) {
            memcpy(cb + 16 * j, iv, 12);
            cb[16 * j + 12] = (uint8_t)(ctr >> 24); cb[16 * j + 13] = (uint8_t)(ctr >> 16);
            cb[16 * j + 14] = (uint8_t)(ctr >> 8);  cb[16 * j + 15] = (uint8_t)ctr;
        }
        aes256_ecb(ks, cb, nb, c);
        m = n < nb * 16 ? n : nb * 16;
        for (j = 0; j < m; j++) out[j] = in[j] ^ ks[j];
        in += m; out += m; n -= m;
    }
    wipe(ks, sizeof ks);
}
/* tag[16] = GHASH_H(A, C) xor E_K(J0) */
static void gcm_tag(const aes256ctx *c, const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                    const uint8_t *ct, size_t n, uint8_t tag[16])
{
    uint8_t in[32], hk[32], y[16], len[16];
    size_t i;
    memset(in, 0, 16);                             /* block 0: H = E_K(0^128) */
    memcpy(in + 16, iv, 12); in[28] = 0; in[29] = 0; in[30] = 0; in[31] = 1;   /* block 1: J0 */
    aes256_ecb(hk, in, 2, c);
    memset(y, 0, 16);
    br_ghash_ctmul(y, hk, aad, aadlen);
    br_ghash_ctmul(y, hk, ct, n);
    for (i = 0; i < 8; i++) {
        len[i] = (uint8_t)((uint64_t)aadlen * 8 >> (56 - 8 * i));
        len[8 + i] = (uint8_t)((uint64_t)n * 8 >> (56 - 8 * i));
    }
    br_ghash_ctmul(y, hk, len, 16);
    for (i = 0; i < 16; i++) tag[i] = y[i] ^ hk[16 + i];
    wipe(hk, sizeof hk); wipe(y, sizeof y);
}
int qc_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *pt, size_t n, uint8_t *ct_tag)
{
    aes256ctx c;
    uint8_t tag[16];
    T0;
    aes256_ecb_keyexp(&c, key);
    ctr_xor(&c, iv, pt, ct_tag, n);
    gcm_tag(&c, iv, aad, aadlen, ct_tag, n, tag);
    memcpy(ct_tag + n, tag, 12);
    wipe(&c, sizeof c); wipe(tag, sizeof tag);
    T1(QP_GCM);
    return 0;
}
int qc_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *ct_tag, size_t n_with_tag, uint8_t *pt)
{
    aes256ctx c;
    uint8_t tag[16], d = 0;
    size_t n, i;
    int r = 0;
    T0;
    if (n_with_tag < 12) { T1(QP_GCM); return -2; }
    n = n_with_tag - 12;
    aes256_ecb_keyexp(&c, key);
    gcm_tag(&c, iv, aad, aadlen, ct_tag, n, tag);
    for (i = 0; i < 12; i++) d |= (uint8_t)(tag[i] ^ ct_tag[n + i]);
    if (d != 0) r = -2;                            /* plaintext is released only after the tag check */
    else ctr_xor(&c, iv, ct_tag, pt, n);
    wipe(&c, sizeof c); wipe(tag, sizeof tag);
    T1(QP_GCM);
    return r;
}

/* ---------------------------------------------------------------- AES-256 block (DRBG) */
typedef char qc_aes256_fits[sizeof(qc_aes256) >= sizeof(aes256ctx) ? 1 : -1];
int qc_aes256_init(qc_aes256 *c, const uint8_t key[32])
{
    aes256_ecb_keyexp((aes256ctx *)(void *)c->w, key);
    return 0;
}
void qc_aes256_ecb(const qc_aes256 *c, const uint8_t *in, uint8_t *out, size_t nblocks)
{
    aes256_ecb(out, in, nblocks, (const aes256ctx *)(const void *)c->w);
}
void qc_aes256_free(qc_aes256 *c) { wipe(c, sizeof *c); }
