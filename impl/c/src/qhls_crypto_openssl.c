// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* OpenSSL 3.5 backend for qhls_crypto.h (x86 meter build and tests). */
#define OPENSSL_SUPPRESS_DEPRECATED   /* only qc_p256_public uses EC_POINT_mul; EVP everywhere else */
#include "qhls_crypto.h"
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <string.h>

static const char *kem_name(int k) { return k == 3 ? "ML-KEM-768" : k == 2 ? "ML-KEM-512" : NULL; }
static size_t ek_len(int k) { return k == 3 ? 1184 : 800; }
static size_t ct_len(int k) { return k == 3 ? 1088 : 768; }

static EVP_PKEY *kem_from_seed(int k, const uint8_t seed[64]) {
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, kem_name(k), NULL);
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed, 64), OSSL_PARAM_END};
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_CTX_set_params(c, p) <= 0 || EVP_PKEY_keygen(c, &pk) <= 0) pk = NULL;
    EVP_PKEY_CTX_free(c);
    return pk;
}

int qc_mlkem_keygen(int k, const uint8_t seed[64], uint8_t *ek) {
    size_t n = ek_len(k);
    EVP_PKEY *pk;
    int r;
    if (kem_name(k) == NULL || (pk = kem_from_seed(k, seed)) == NULL) return -1;
    r = EVP_PKEY_get_raw_public_key(pk, ek, &n) > 0 && n == ek_len(k) ? 0 : -1;
    EVP_PKEY_free(pk);
    return r;
}

int qc_mlkem_encaps(int k, const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32]) {
    EVP_PKEY *pk;
    EVP_PKEY_CTX *c = NULL;
    size_t cl = ct_len(k), sl = 32;
    int r = -1;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, (void *)m, 32), OSSL_PARAM_END};
    if (kem_name(k) == NULL) return -1;
    pk = EVP_PKEY_new_raw_public_key_ex(NULL, kem_name(k), NULL, ek, ek_len(k));
    if (pk != NULL && (c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL)) != NULL
        && EVP_PKEY_encapsulate_init(c, p) > 0 && EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl) > 0
        && cl == ct_len(k) && sl == 32) r = 0;
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(pk);
    return r;
}

int qc_mlkem_decaps(int k, const uint8_t seed[64], const uint8_t *ct, uint8_t ss[32]) {
    EVP_PKEY *pk;
    EVP_PKEY_CTX *c = NULL;
    size_t sl = 32;
    int r = -1;
    if (kem_name(k) == NULL || (pk = kem_from_seed(k, seed)) == NULL) return -1;
    if ((c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL)) != NULL && EVP_PKEY_decapsulate_init(c, NULL) > 0
        && EVP_PKEY_decapsulate(c, ss, &sl, ct, ct_len(k)) > 0 && sl == 32) r = 0;
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(pk);
    return r;
}

static size_t dk_len(int k) { return k == 3 ? 2400 : 1632; }

/* Expanded form: OpenSSL's ML-KEM private key encoding is the FIPS 203 dk. */
int qc_mlkem_expand(int k, const uint8_t seed[64], uint8_t *dk) {
    EVP_PKEY *pk;
    size_t n = 0;
    int r;
    if (kem_name(k) == NULL || (pk = kem_from_seed(k, seed)) == NULL) return -1;
    r = EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, dk, dk_len(k), &n) > 0 && n == dk_len(k) ? 0 : -1;
    EVP_PKEY_free(pk);
    return r;
}

int qc_mlkem_decaps_dk(int k, const uint8_t *dk, const uint8_t *ct, uint8_t ss[32]) {
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *f, *c = NULL;
    size_t sl = 32;
    int r = -1;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void *)dk, kem_name(k) ? dk_len(k) : 0), OSSL_PARAM_END};
    if (kem_name(k) == NULL || (f = EVP_PKEY_CTX_new_from_name(NULL, kem_name(k), NULL)) == NULL) return -1;
    if (EVP_PKEY_fromdata_init(f) > 0 && EVP_PKEY_fromdata(f, &pk, EVP_PKEY_KEYPAIR, p) > 0
        && (c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL)) != NULL && EVP_PKEY_decapsulate_init(c, NULL) > 0
        && EVP_PKEY_decapsulate(c, ss, &sl, ct, ct_len(k)) > 0 && sl == 32) r = 0;
    EVP_PKEY_CTX_free(c); EVP_PKEY_CTX_free(f); EVP_PKEY_free(pk);
    return r;
}

int qc_sha3_256(const uint8_t *in, size_t n, uint8_t out[32]) {
    unsigned int len = 0;
    return EVP_Digest(in, n, out, &len, EVP_sha3_256(), NULL) == 1 && len == 32 ? 0 : -1;
}

/* ---------------------------------------------------------------- P-256 */
static EVP_PKEY *ec_key(const uint8_t *d32, const uint8_t *pub64) {
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    OSSL_PARAM *p = NULL;
    EVP_PKEY_CTX *c = NULL;
    EVP_PKEY *pk = NULL;
    BIGNUM *d = NULL;
    uint8_t pt[65];
    if (b == NULL) return NULL;
    OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0);
    if (pub64 != NULL) { pt[0] = 0x04; memcpy(pt + 1, pub64, 64); OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pt, 65); }
    if (d32 != NULL) { d = BN_bin2bn(d32, 32, NULL); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, d); }
    if ((p = OSSL_PARAM_BLD_to_param(b)) != NULL && (c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) != NULL
        && EVP_PKEY_fromdata_init(c) > 0)
        if (EVP_PKEY_fromdata(c, &pk, d32 != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, p) <= 0) pk = NULL;
    EVP_PKEY_CTX_free(c); OSSL_PARAM_free(p); OSSL_PARAM_BLD_free(b); BN_clear_free(d);
    return pk;
}

int qc_p256_valid(const uint8_t pub[64]) {
    EVP_PKEY *pk = ec_key(NULL, pub);
    EVP_PKEY_CTX *c;
    int r = 0;
    if (pk == NULL) return 0;
    if ((c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL)) != NULL) r = EVP_PKEY_public_check(c) == 1;  /* SP 800-56A 5.6.2.3.3 */
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(pk);
    return r;
}

int qc_p256_public(const uint8_t d32[32], uint8_t pub[64]) {
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *q = g ? EC_POINT_new(g) : NULL;
    BIGNUM *d = BN_bin2bn(d32, 32, NULL);
    uint8_t pt[65];
    int r = -1;
    if (q && d && EC_POINT_mul(g, q, d, NULL, NULL, NULL) == 1
        && EC_POINT_point2oct(g, q, POINT_CONVERSION_UNCOMPRESSED, pt, 65, NULL) == 65) { memcpy(pub, pt + 1, 64); r = 0; }
    EC_POINT_free(q); EC_GROUP_free(g); BN_clear_free(d);
    return r;
}

int qc_p256_ecdh(const uint8_t d[32], const uint8_t peer[64], uint8_t z[32]) {
    EVP_PKEY *sk = ec_key(d, NULL), *pk = ec_key(NULL, peer);
    EVP_PKEY_CTX *c = NULL;
    size_t zl = 32;
    int r = -1;
    if (sk && pk && (c = EVP_PKEY_CTX_new_from_pkey(NULL, sk, NULL)) != NULL && EVP_PKEY_derive_init(c) > 0
        && EVP_PKEY_derive_set_peer(c, pk) > 0 && EVP_PKEY_derive(c, z, &zl) > 0 && zl == 32) r = 0;
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(sk); EVP_PKEY_free(pk);
    return r;
}

/* ---------------------------------------------------------------- AES-256-GCM */
int qc_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *pt, size_t n, uint8_t *ct_tag) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l, r = -1;
    if (c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv) == 1
        && EVP_EncryptUpdate(c, NULL, &l, aad, (int)aadlen) == 1
        && EVP_EncryptUpdate(c, ct_tag, &l, pt, (int)n) == 1 && EVP_EncryptFinal_ex(c, ct_tag + l, &l) == 1
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 12, ct_tag + n) == 1) r = 0;
    EVP_CIPHER_CTX_free(c);
    return r;
}

int qc_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *ct_tag, size_t n_with_tag, uint8_t *pt) {
    EVP_CIPHER_CTX *c;
    int l, r = -1;
    size_t n;
    if (n_with_tag < 12) return -2;
    n = n_with_tag - 12;
    if ((c = EVP_CIPHER_CTX_new()) == NULL) return -1;
    if (EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv) == 1
        && EVP_DecryptUpdate(c, NULL, &l, aad, (int)aadlen) == 1
        && EVP_DecryptUpdate(c, pt, &l, ct_tag, (int)n) == 1
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 12, (void *)(ct_tag + n)) == 1)
        r = EVP_DecryptFinal_ex(c, pt + l, &l) == 1 ? 0 : -2;
    EVP_CIPHER_CTX_free(c);
    return r;
}

/* ---------------------------------------------------------------- AES-256 block (DRBG) */
int qc_aes256_init(qc_aes256 *c, const uint8_t key[32])
{
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    memset(c, 0, sizeof *c);
    if (x == NULL || EVP_EncryptInit_ex(x, EVP_aes_256_ecb(), NULL, key, NULL) != 1 || EVP_CIPHER_CTX_set_padding(x, 0) != 1) {
        EVP_CIPHER_CTX_free(x); return -1;
    }
    memcpy(c->w, &x, sizeof x);
    return 0;
}
void qc_aes256_ecb(const qc_aes256 *c, const uint8_t *in, uint8_t *out, size_t nblocks)
{
    EVP_CIPHER_CTX *x;
    int len = 0;
    memcpy(&x, c->w, sizeof x);
    if (x == NULL || EVP_EncryptUpdate(x, out, &len, in, (int)(16 * nblocks)) != 1 || len != (int)(16 * nblocks))
        memset(out, 0, 16 * nblocks);   /* not reached with a valid context; never leaves plaintext-like output */
}
void qc_aes256_free(qc_aes256 *c)
{
    EVP_CIPHER_CTX *x;
    memcpy(&x, c->w, sizeof x);
    EVP_CIPHER_CTX_free(x);
    OPENSSL_cleanse(c, sizeof *c);
}
