// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Q-HLS meter (server S) state machine, spec QHLS_spec_v0.md v0.2 §5–§12.
 * No dynamic allocation. Crypto through qhls_crypto.h; hashing in sha256.c. */
#ifndef QHLS_H
#define QHLS_H
#include <stddef.h>
#include <stdint.h>
#include "sha256.h"

#define QHLS_EK_MAX 1184
#define QHLS_APDU_MAX 2560     /* largest meter APDU: AARE carriage (b), Standard = 2,353 B */

#define QHLS_DK_MAX 2400       /* expanded ML-KEM-768 decapsulation key (FIPS 203 dk); ML-KEM-512: 1,632 B */

/* Static key bundle B = ek || P (§4.1). Own bundles hold the ML-KEM private part in one of two forms (§4.3):
 * seed form (dk_seed, re-expanded for every decapsulation) or expanded form (dk points to the FIPS 203 dk, in flash or a
 * RAM cache; it passed the §7.3 checks when the bundle was made, and again before every use if dk_check_each_use). */
typedef struct {
    uint8_t k;                 /* ML-KEM rank: 2 = ML-KEM-512, 3 = ML-KEM-768 */
    uint8_t ek[QHLS_EK_MAX];
    uint8_t pub[64];
    uint8_t h[32], kid[8];
    uint8_t has_private;
    uint8_t dk_seed[64];       /* (d || z), §4.3 seed form; zero in expanded form */
    uint8_t ecdh_d[32];
    const uint8_t *dk;         /* §4.3 expanded form, or NULL */
    uint8_t dk_check_each_use;
} qhls_bundle;

int qhls_bundle_own(qhls_bundle *b, uint8_t k, const uint8_t seed[64], const uint8_t ecdh_d[32]);
int qhls_bundle_peer(qhls_bundle *b, uint8_t k, const uint8_t *ek, const uint8_t pub[64]);
size_t qhls_dk_len(uint8_t k);
/* FIPS 203 §7.3 decapsulation-key checks (length is implied by k): H(ek part) equals the stored hash; with ek non-NULL the
 * embedded ek must also equal ek (the advertised key). 0 = pass. */
int qhls_dk_check(uint8_t k, const uint8_t *dk, const uint8_t *ek);
/* Own bundle from a provisioned expanded key (no seed): ek is taken from dk after the §7.3 checks. dk must outlive b. */
int qhls_bundle_own_expanded(qhls_bundle *b, uint8_t k, const uint8_t *dk, const uint8_t ecdh_d[32]);
/* Expands a seed-form own bundle once into buf (qhls_dk_len(k) bytes, must outlive b), checks it against b->ek, wipes
 * the seed and switches the bundle to expanded form. */
int qhls_bundle_cache_dk(qhls_bundle *b, uint8_t *buf);

/* A head-end the meter accepts: B_C per static type (§4.2, v0.2). */
typedef struct { uint16_t sap; uint8_t st[8]; const qhls_bundle *b512, *b768; } qhls_client;

/* Labelled randomness; a deterministic test source can replay the Appendix B draws. */
typedef int (*qhls_rng_fn)(void *ctx, const char *label, uint8_t *out, size_t n);

typedef struct {
    uint8_t st_s[8];
    const qhls_bundle *bundles; size_t n_bundles;     /* own bundles, selected by kid_S (V7) */
    const qhls_client *clients; size_t n_clients;     /* V8 */
    uint8_t allowed[8]; size_t n_allowed;             /* A_S */
    uint8_t carriage_b;
    uint32_t conformance; uint16_t max_pdu;
    uint8_t clock[12];                                /* the one readable object: clock 0.0.1.0.0.255 attr 2 */
    qhls_rng_fn rng; void *rng_ctx;
} qhls_meter_cfg;

typedef enum { QHLS_IDLE, QHLS_AARE_SENT, QHLS_MSG4_SENT, QHLS_ASSOCIATED } qhls_state;

typedef struct {
    uint8_t code, stat_k, eph_k;   /* eph_k = 0: no ephemeral KEM (Static) */
} qhls_profile;

typedef struct {
    const qhls_meter_cfg *cfg;
    qhls_state state;
    const char *last_fail;         /* check name of the last failure, as in the Java reference */
    /* pending exchange */
    uint8_t carriage;
    const qhls_profile *sel;
    const qhls_bundle *own, *client;
    qh_sha256_ctx tr; int tr_last;
    uint8_t st_c[8], q_c[64], q_s_d[32];
    /* session */
    uint8_t prk[32], k_fin_s[32], k_fin_c[32], k_ded[32], ak[32], k_exp[32];
    uint8_t mac_c_exp[16];
    uint32_t ic_s; uint64_t exp_ic_c;  /* expected IC kept wider, so IC = 2^32-1 cannot wrap it */
    uint32_t conf_neg; uint16_t client_max_pdu;   /* from the InitiateRequest, for a host stack */
} qhls_meter;

void qhls_meter_init(qhls_meter *m, const qhls_meter_cfg *cfg);
/* One APDU in, one APDU out (always produced). Returns 0, or -1 if out_cap is too small or the backend failed. */
int qhls_meter_handle(qhls_meter *m, const uint8_t *in, size_t in_len, uint16_t sap_c, uint16_t lda_s,
                      uint8_t *out, size_t out_cap, size_t *out_len);
/* Host-stack integration (spec §14): after an ASSOCIATED transition, hand K_ded, AK_sess and ST_C to the
 * stack that protects the xDLMS APDUs. The module erases its copies and returns to IDLE. 0, or -1 if not ASSOCIATED. */
int qhls_meter_take_session(qhls_meter *m, uint8_t k_ded[32], uint8_t ak[32], uint8_t st_c[8]);
#endif
