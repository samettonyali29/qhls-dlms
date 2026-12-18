// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* One pqm4 ML-KEM parameter set as qc_mlkem<QC_K>_{keygen,encaps,decaps} (FIPS 203 internal interface).
 * Built with -I<pqm4 scheme dir> -DQC_K=512|768. kem.c is included so its static derandomised functions
 * (keypair_derand, enc_derand) are reachable without editing pqm4. The Makefile links this file with the
 * scheme's objects (ld -r) and then keeps only the three wrappers global, so ML-KEM-512 and ML-KEM-768,
 * whose pqm4 symbols clash, fit in one firmware. */
#include "kem.c"

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)
#define FN(x) CAT(CAT(qc_mlkem, QC_K), x)

int FN(_keygen)(const uint8_t seed[64], uint8_t *ek);
int FN(_encaps)(const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32]);
int FN(_decaps)(const uint8_t seed[64], const uint8_t *ct, uint8_t ss[32]);
int FN(_expand)(const uint8_t seed[64], uint8_t *dk);
int FN(_decaps_dk)(const uint8_t *dk, const uint8_t *ct, uint8_t ss[32]);

static void wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }

/* seed = d || z (spec §4.3); pqm4 takes the same 64 coins in the same order. */
int FN(_keygen)(const uint8_t seed[64], uint8_t *ek)
{
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    crypto_kem_keypair_derand(ek, sk, seed);
    wipe(sk, sizeof sk);
    return 0;
}

int FN(_encaps)(const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32])
{
    return crypto_kem_enc_derand(ct, ss, ek, m);
}

/* Expanded form (spec §4.3): pqm4's secret key is the FIPS 203 dk (dk_PKE || ek || H(ek) || z). */
int FN(_expand)(const uint8_t seed[64], uint8_t *dk)
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    crypto_kem_keypair_derand(pk, dk, seed);
    return 0;
}
int FN(_decaps_dk)(const uint8_t *dk, const uint8_t *ct, uint8_t ss[32])
{
    return crypto_kem_dec(ss, ct, dk);
}

/* Seed form: the expanded key is rebuilt for every decapsulation. */
int FN(_decaps)(const uint8_t seed[64], const uint8_t *ct, uint8_t ss[32])
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    int r;
    crypto_kem_keypair_derand(pk, sk, seed);
    r = crypto_kem_dec(ss, ct, sk);
    wipe(sk, sizeof sk);
    return r;
}
