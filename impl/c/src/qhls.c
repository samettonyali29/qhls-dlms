// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Q-HLS meter (S), spec v0.2. Mirrors impl/java Meter.java check by check, so the check names in
 * last_fail and every response byte agree with the Java reference (verified by test/test_vectors.c). */
#include "qhls.h"
#include "qhls_crypto.h"
#include <string.h>

static const uint8_t CTX[7] = {0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x03};
static const uint8_t MECH[7] = {0x60, 0x85, 0x74, 0x05, 0x08, 0x02, 0x7F};
static const uint8_t ACTION_HEAD[10] = {0x00, 0x0F, 0, 0, 40, 0, 0, 255, 0x01, 0x01};   /* class 15, 0.0.40.0.0.255, method 1, params */
static const uint8_t CLOCK_LN[6] = {0, 0, 1, 0, 0, 255};
static const qhls_profile PROFILES[4] = {{0x01, 3, 3}, {0x02, 3, 2}, {0x03, 2, 2}, {0x04, 3, 0}};
static const char *const L_S_FIN = "DLMS-QHLS-v0 s finished", *const L_C_FIN = "DLMS-QHLS-v0 c finished",
                         *const L_DED = "DLMS-QHLS-v0 ded key", *const L_AK = "DLMS-QHLS-v0 auth key", *const L_EXP = "DLMS-QHLS-v0 exporter";
static const uint8_t P256_N[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};

static size_t ek_len(int k) { return k == 3 ? 1184 : 800; }
static size_t ct_len(int k) { return k == 3 ? 1088 : 768; }
static size_t body4_len(const qhls_profile *p) { return ct_len(p->stat_k) + (p->eph_k ? ct_len(p->eph_k) : 0) + 16; }
static const qhls_profile *profile_of(unsigned code) {
    size_t i;
    for (i = 0; i < 4; i++) if (PROFILES[i].code == code) return &PROFILES[i];
    return NULL;
}

/* ---------------------------------------------------------------- strict reader (first failure sticks) */
typedef struct { const uint8_t *p; size_t n, i; const char *chk, *err; } rd;
static rd rd_init(const uint8_t *p, size_t n, const char *chk) { rd r; r.p = p; r.n = n; r.i = 0; r.chk = chk; r.err = NULL; return r; }
static int need(rd *r, size_t k) { if (r->err) return 0; if (k > r->n - r->i) { r->err = r->chk; return 0; } return 1; }
static unsigned u8(rd *r) { return need(r, 1) ? r->p[r->i++] : 0; }
static unsigned u16(rd *r) { unsigned v; if (!need(r, 2)) return 0; v = ((unsigned)r->p[r->i] << 8) | r->p[r->i + 1]; r->i += 2; return v; }
static const uint8_t *take(rd *r, size_t k) { const uint8_t *q; if (!need(r, k)) return NULL; q = r->p + r->i; r->i += k; return q; }
static void expect(rd *r, unsigned v) { unsigned g = u8(r); if (!r->err && g != v) r->err = r->chk; }
static void end(rd *r) { if (!r->err && r->i != r->n) r->err = r->chk; }
static size_t berlen(rd *r) {
    unsigned f = u8(r), v;
    if (r->err) return 0;
    if (f < 0x80) return f;
    if (f == 0x81) { v = u8(r); if (!r->err && v < 0x80) r->err = r->chk; return v; }
    if (f == 0x82) { v = u16(r); if (!r->err && v < 0x100) r->err = r->chk; return v; }
    r->err = r->chk; return 0;
}
/* inner(): tag, length (exact if want >= 0), value, nothing after. */
static const uint8_t *inner(const uint8_t *v, size_t n, unsigned tag, long want, const char *chk, size_t *len, const char **err) {
    rd r = rd_init(v, n, chk);
    const uint8_t *x;
    size_t l;
    expect(&r, tag); l = berlen(&r);
    if (!r.err && want >= 0 && l != (size_t)want) r.err = chk;
    x = take(&r, l); end(&r);
    if (r.err) { *err = r.err; return NULL; }
    *len = l; return x;
}

/* ---------------------------------------------------------------- writer */
typedef struct { uint8_t *p; size_t cap, n; int ovf; } wr;
static void put(wr *w, const void *d, size_t k) { if (w->ovf || k > w->cap - w->n) { w->ovf = 1; return; } memcpy(w->p + w->n, d, k); w->n += k; }
static void put8(wr *w, unsigned v) { uint8_t b = (uint8_t)v; put(w, &b, 1); }
static void put16(wr *w, unsigned v) { put8(w, v >> 8); put8(w, v); }
static void put32(wr *w, uint32_t v) { put16(w, v >> 16); put16(w, v & 0xFFFF); }
static size_t blsize(size_t n) { return n < 0x80 ? 1 : n < 0x100 ? 2 : 3; }
static void putlen(wr *w, size_t n) { if (n >= 0x100) { put8(w, 0x82); put16(w, (unsigned)n); } else { if (n >= 0x80) put8(w, 0x81); put8(w, (unsigned)n); } }
static void puttl(wr *w, unsigned tag, size_t n) { put8(w, tag); putlen(w, n); }
static uint8_t *reserve(wr *w, size_t k) { uint8_t *q; if (w->ovf || k > w->cap - w->n) { w->ovf = 1; return NULL; } q = w->p + w->n; w->n += k; return q; }

static void aare_rejected(wr *w, unsigned result, unsigned diag, const uint8_t *hint, size_t hl) {
    size_t aa_in = hint ? 1 + blsize(hl) + hl : 0, aa = hint ? 1 + blsize(aa_in) + aa_in : 0;
    puttl(w, 0x61, 23 + aa);
    put8(w, 0xA1); put8(w, 9); put8(w, 0x06); put8(w, 7); put(w, CTX, 7);
    put8(w, 0xA2); put8(w, 3); put8(w, 0x02); put8(w, 1); put8(w, result);
    put8(w, 0xA3); put8(w, 5); put8(w, 0xA1); put8(w, 3); put8(w, 0x02); put8(w, 1); put8(w, diag);
    if (hint) { puttl(w, 0xAA, aa_in); puttl(w, 0x80, hl); put(w, hint, hl); }
}
static void action_rsp(wr *w, unsigned inv, unsigned result) { put8(w, 0xC7); put8(w, 0x01); put8(w, inv); put8(w, result); put8(w, 0x00); }

/* ---------------------------------------------------------------- transcript (§7) */
static void tr_add(qhls_meter *m, int tag, const uint8_t *v, size_t n) {
    uint8_t h[3];
    h[0] = (uint8_t)tag; h[1] = (uint8_t)(n >> 8); h[2] = (uint8_t)n;
    m->tr_last = tag;
    qh_sha256_update(&m->tr, h, 3); qh_sha256_update(&m->tr, v, n);
}
static void tr_hash(const qhls_meter *m, uint8_t out[32]) { qh_sha256_ctx c = m->tr; qh_sha256_final(&c, out); }

/* ---------------------------------------------------------------- checks */
static int ek_check(int k, const uint8_t *ek) {      /* V2: FIPS 203 §7.2 modulus check */
    size_t i;
    for (i = 0; i < (size_t)384 * k; i += 3) {
        unsigned b0 = ek[i], b1 = ek[i + 1], b2 = ek[i + 2];
        if ((b0 | ((b1 & 0x0F) << 8)) >= 3329 || ((b1 >> 4) | (b2 << 4)) >= 3329) return 0;
    }
    return 1;
}
static int all_zero(const uint8_t *p, size_t n) { uint8_t a = 0; while (n--) a |= *p++; return a == 0; }
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t d = 0; size_t i; for (i = 0; i < n; i++) d |= a[i] ^ b[i]; return d == 0; }   /* V11 */

int qhls_bundle_peer(qhls_bundle *b, uint8_t k, const uint8_t *ek, const uint8_t pub[64]) {
    qh_sha256_ctx c;
    memset(b, 0, sizeof *b);
    if (k != 2 && k != 3) return -1;
    b->k = k; memcpy(b->ek, ek, ek_len(k)); memcpy(b->pub, pub, 64);
    if (!ek_check(k, b->ek) || !qc_p256_valid(b->pub)) return -1;
    qh_sha256_init(&c); qh_sha256_update(&c, b->ek, ek_len(k)); qh_sha256_update(&c, b->pub, 64); qh_sha256_final(&c, b->h);
    memcpy(b->kid, b->h, 8);
    return 0;
}
size_t qhls_dk_len(uint8_t k) { return k == 3 ? 2400 : k == 2 ? 1632 : 0; }

/* dk = dk_PKE (384k) || ek (384k + 32) || H(ek) (32) || z (32), FIPS 203 Algorithm 16. */
int qhls_dk_check(uint8_t k, const uint8_t *dk, const uint8_t *ek) {
    uint8_t h[32];
    size_t o = 384u * k, n = ek_len(k);
    int r;
    if ((k != 2 && k != 3) || dk == NULL || qc_sha3_256(dk + o, n, h) != 0) return -1;
    r = ct_equal(h, dk + o + n, 32) && (ek == NULL || ct_equal(dk + o, ek, n)) ? 0 : -1;
    memset(h, 0, sizeof h);
    return r;
}
int qhls_bundle_own_expanded(qhls_bundle *b, uint8_t k, const uint8_t *dk, const uint8_t ecdh_d[32]) {
    uint8_t pub[64];
    if ((k != 2 && k != 3) || qhls_dk_check(k, dk, NULL) != 0 || qc_p256_public(ecdh_d, pub) != 0
        || qhls_bundle_peer(b, k, dk + 384u * k, pub) != 0) return -1;
    b->has_private = 1; b->dk = dk; memcpy(b->ecdh_d, ecdh_d, 32);
    return 0;
}
int qhls_bundle_cache_dk(qhls_bundle *b, uint8_t *buf) {
    if (!b->has_private || b->dk != NULL || qc_mlkem_expand(b->k, b->dk_seed, buf) != 0 || qhls_dk_check(b->k, buf, b->ek) != 0) return -1;
    b->dk = buf; memset(b->dk_seed, 0, sizeof b->dk_seed);
    return 0;
}

int qhls_bundle_own(qhls_bundle *b, uint8_t k, const uint8_t seed[64], const uint8_t ecdh_d[32]) {
    uint8_t ek[QHLS_EK_MAX], pub[64];
    if (qc_mlkem_keygen(k, seed, ek) != 0 || qc_p256_public(ecdh_d, pub) != 0 || qhls_bundle_peer(b, k, ek, pub) != 0) return -1;
    b->has_private = 1; memcpy(b->dk_seed, seed, 64); memcpy(b->ecdh_d, ecdh_d, 32);
    return 0;
}

/* ---------------------------------------------------------------- state */
static void reset(qhls_meter *m) {
    qh_memzero(m->q_s_d, 32); qh_memzero(m->prk, 32); qh_memzero(m->k_fin_s, 32); qh_memzero(m->k_fin_c, 32);
    qh_memzero(m->k_ded, 32); qh_memzero(m->ak, 32); qh_memzero(m->k_exp, 32); qh_memzero(m->mac_c_exp, 16);
    qh_memzero(&m->tr, sizeof m->tr);
    m->sel = NULL; m->own = NULL; m->client = NULL; m->tr_last = -1;
    m->state = QHLS_IDLE;
}
static void abort_(qhls_meter *m, const char *chk) { m->last_fail = chk; reset(m); }

void qhls_meter_init(qhls_meter *m, const qhls_meter_cfg *cfg) {
    memset(m, 0, sizeof *m); m->cfg = cfg; reset(m);
}

static int draw(qhls_meter *m, const char *label, uint8_t *out, size_t n) { return m->cfg->rng(m->cfg->rng_ctx, label, out, n); }
/* Scalar in [1, n-1] by rejection sampling (as P256.generate in the Java reference). */
static int draw_scalar(qhls_meter *m, const char *label, uint8_t d[32]) {
    int tries;
    for (tries = 0; tries < 64; tries++) {
        if (draw(m, label, d, 32) != 0) return -1;
        if (!all_zero(d, 32) && memcmp(d, P256_N, 32) < 0) return 0;
    }
    return -1;
}

/* §8 key schedule and MAC_S; writes ct_C || ct_e || MAC_S at out. Returns NULL or the failed check. */
static const char *process_msg3(qhls_meter *m, const uint8_t *ct_s, const uint8_t *epk, uint8_t *out) {
    const qhls_profile *p = m->sel;
    uint8_t ikm[192], *z = ikm, *k_s = ikm + 96, *k_c = ikm + 128, *k_e = ikm + 160;
    uint8_t mc[32], me[32], th2[32], th3[32], mac[32];
    uint8_t *ct_c = out, *ct_e = out + ct_len(p->stat_k), *mac_s = out + body4_len(p) - 16;
    size_t ikm_len = p->eph_k ? 192 : 160;
    qh_hmac_ctx h;
    const char *f = NULL;
    if (p->eph_k && !ek_check(p->eph_k, epk)) return "V2";
    tr_add(m, 0x0D, ct_s, ct_len(p->stat_k));
    if (p->eph_k) tr_add(m, 0x0E, epk, ek_len(p->eph_k));
    if (m->own->dk ? (m->own->dk_check_each_use && qhls_dk_check(m->own->k, m->own->dk, m->own->ek) != 0)
                     || qc_mlkem_decaps_dk(m->own->k, m->own->dk, ct_s, k_s) != 0
                   : qc_mlkem_decaps(m->own->k, m->own->dk_seed, ct_s, k_s) != 0) { f = "V3"; goto out; }   /* V3, V4 */
    if (draw(m, "m_C", mc, 32) != 0 || !ek_check(p->stat_k, m->client->ek) || qc_mlkem_encaps(p->stat_k, m->client->ek, mc, ct_c, k_c) != 0) { f = "V2"; goto out; }
    if (p->eph_k && (draw(m, "m_e", me, 32) != 0 || qc_mlkem_encaps(p->eph_k, epk, me, ct_e, k_e) != 0)) { f = "V2"; goto out; }
    if (qc_p256_ecdh(m->q_s_d, m->q_c, z) != 0 || qc_p256_ecdh(m->own->ecdh_d, m->q_c, z + 32) != 0
        || qc_p256_ecdh(m->q_s_d, m->client->pub, z + 64) != 0) { f = "V1"; goto out; }
    tr_add(m, 0x0F, ct_c, ct_len(p->stat_k));
    if (p->eph_k) tr_add(m, 0x10, ct_e, ct_len(p->eph_k));
    tr_hash(m, th2);
    qh_hkdf_extract(th2, 32, ikm, ikm_len, m->prk);
    qh_hkdf_expand(m->prk, (const uint8_t *)L_S_FIN, strlen(L_S_FIN), m->k_fin_s, 32);
    qh_hkdf_expand(m->prk, (const uint8_t *)L_C_FIN, strlen(L_C_FIN), m->k_fin_c, 32);
    qh_hkdf_expand(m->prk, (const uint8_t *)L_DED, strlen(L_DED), m->k_ded, 32);
    qh_hkdf_expand(m->prk, (const uint8_t *)L_AK, strlen(L_AK), m->ak, 32);
    qh_hkdf_expand(m->prk, (const uint8_t *)L_EXP, strlen(L_EXP), m->k_exp, 32);
    qh_hmac_init(&h, m->k_fin_s, 32); qh_hmac_update(&h, th2, 32); qh_hmac_final(&h, mac);
    memcpy(mac_s, mac, 16);
    tr_add(m, 0x11, mac_s, 16);
    tr_hash(m, th3);
    qh_hmac_init(&h, m->k_fin_c, 32); qh_hmac_update(&h, th3, 32); qh_hmac_final(&h, mac);
    memcpy(m->mac_c_exp, mac, 16);
out:  /* §12.3: after msg4, erase q_S, the ECDH values, the KEM keys and IKM */
    qh_memzero(m->q_s_d, 32); qh_memzero(ikm, sizeof ikm); qh_memzero(mc, 32); qh_memzero(me, 32); qh_memzero(mac, 32);
    return f;
}

/* ---------------------------------------------------------------- AARQ (§6.1, §9.2) */
typedef struct { unsigned tag; const uint8_t *v; size_t n; } el_t;
static const unsigned AARQ_TAGS[6] = {0xA1, 0xA6, 0x8A, 0x8B, 0xAC, 0xBE};

static void on_aarq(qhls_meter *m, const uint8_t *in, size_t n, uint16_t sap_c, uint16_t lda_s, wr *w) {
    const qhls_meter_cfg *cfg = m->cfg;
    const char *f = NULL;
    el_t el[6];
    size_t ne = 0, i, j, L, alen, ilen, clen, body1_off, body1_len;
    const uint8_t *content, *x, *auth, *init, *n_c, *kid, *codes, *q_c, *ct_s = NULL, *epk = NULL;
    unsigned type, enc = 0, nn;
    uint32_t conf;
    uint8_t n_s[16], q_s[64], init_rsp[14], hdr[2], t00[2], u16b[2];
    rd r;
    reset(m);
    /* V9: outer TLV and exactly the six §6.1 fields in order */
    r = rd_init(in, n, "V9"); expect(&r, 0x60); L = berlen(&r); content = take(&r, L); end(&r);
    if (r.err) { f = r.err; goto fail; }
    r = rd_init(content, L, "V9");
    while (!r.err && r.i < r.n) {
        unsigned t = u8(&r); size_t l = berlen(&r); const uint8_t *v = take(&r, l);
        if (r.err) break;
        if (ne < 6) { el[ne].tag = t; el[ne].v = v; el[ne].n = l; }
        ne++;
    }
    if (r.err || ne != 6) { f = "V9"; goto fail; }
    for (i = 0; i < 6; i++) if (el[i].tag != AARQ_TAGS[i]) { f = "V9"; goto fail; }
    if ((x = inner(el[0].v, el[0].n, 0x06, 7, "V9", &clen, &f)) == NULL) goto fail;
    if (memcmp(x, CTX, 7) != 0) { f = "V9"; goto fail; }
    if ((x = inner(el[1].v, el[1].n, 0x04, 8, "V6", &clen, &f)) == NULL) goto fail;
    memcpy(m->st_c, x, 8);
    if (el[2].n != 2 || el[2].v[0] != 0x07 || el[2].v[1] != 0x80) { f = "V9"; goto fail; }
    if (el[3].n != 7 || memcmp(el[3].v, MECH, 7) != 0) { f = "MECH"; goto fail; }
    if ((auth = inner(el[4].v, el[4].n, 0x80, -1, "V9", &alen, &f)) == NULL) goto fail;
    if (alen > (cfg->carriage_b ? 2560u : 128u)) { f = "V9"; goto fail; }
    if ((init = inner(el[5].v, el[5].n, 0x04, -1, "V9", &ilen, &f)) == NULL) goto fail;
    /* V5: blob */
    r = rd_init(auth, alen, "V5"); expect(&r, 0x00); type = u8(&r);
    if (r.err) { f = r.err; goto fail; }
    if (type == 0x01) m->carriage = 0x0A;
    else if (type == 0x11 && cfg->carriage_b) m->carriage = 0x0B;
    else { f = "V5"; goto fail; }
    if (m->carriage == 0x0B) enc = u8(&r);
    body1_off = r.i;
    n_c = take(&r, 16); kid = take(&r, 8); nn = u8(&r);
    if (r.err) { f = r.err; goto fail; }
    if (nn < 1 || nn > 8) { f = "V5"; goto fail; }
    codes = take(&r, nn);
    if (r.err) { f = r.err; goto fail; }
    for (i = 0; i < nn; i++) for (j = i + 1; j < nn; j++) if (codes[i] == codes[j]) { f = "V5"; goto fail; }
    q_c = take(&r, 64);
    body1_len = r.i - body1_off;
    if (m->carriage == 0x0A) end(&r);
    if (r.err) { f = r.err; goto fail; }
    (void)n_c;
    /* V6, V1, V7, V9 (initiate) */
    if (all_zero(m->st_c, 8) || all_zero(cfg->st_s, 8) || memcmp(m->st_c, cfg->st_s, 8) == 0) { f = "V6"; goto fail; }
    if (!qc_p256_valid(q_c)) { f = "V1"; goto fail; }
    memcpy(m->q_c, q_c, 64);
    for (i = 0; i < cfg->n_bundles; i++) if (memcmp(cfg->bundles[i].kid, kid, 8) == 0) m->own = &cfg->bundles[i];
    if (m->own == NULL) { f = "V7"; goto fail; }
    { static const uint8_t ireq_head[9] = {0x01, 0x00, 0x00, 0x00, 0x06, 0x5F, 0x1F, 0x04, 0x00};
      rd q = rd_init(init, ilen, "V9");
      for (i = 0; i < 9; i++) expect(&q, ireq_head[i]);
      conf = (uint32_t)u8(&q) << 16; conf |= (uint32_t)u8(&q) << 8; conf |= u8(&q);
      m->client_max_pdu = u16(&q); end(&q);
      if (q.err) { f = q.err; goto fail; } }
    /* §10.1 Nego */
    for (i = 0; i < nn && m->sel == NULL; i++) {
        const qhls_profile *p = profile_of(codes[i]);
        int ok = 0;
        if (p == NULL || p->stat_k != m->own->k) continue;
        for (j = 0; j < cfg->n_allowed; j++) if (cfg->allowed[j] == p->code) ok = 1;
        if (ok) m->sel = p;
    }
    if (m->sel == NULL) { m->last_fail = "NEGO"; aare_rejected(w, 1, 11, NULL, 0); return; }
    /* V8 */
    for (i = 0; i < cfg->n_clients; i++)
        if (cfg->clients[i].sap == sap_c && memcmp(cfg->clients[i].st, m->st_c, 8) == 0)
            m->client = m->sel->stat_k == 3 ? cfg->clients[i].b768 : cfg->clients[i].b512;
    if (m->client == NULL) { f = "V8"; goto fail; }
    /* §10.4 retry hint */
    if (m->carriage == 0x0B && enc != m->sel->code) {
        uint8_t hint[3]; hint[0] = 0x00; hint[1] = 0x1E; hint[2] = m->sel->code;
        reset(m);
        aare_rejected(w, 2, 1, hint, 3);
        return;
    }
    if (m->carriage == 0x0B) {
        ct_s = take(&r, ct_len(m->sel->stat_k));
        if (m->sel->eph_k) epk = take(&r, ek_len(m->sel->eph_k));
        end(&r);
        if (r.err) { f = r.err; goto fail; }
    }
    /* fresh values, transcript T00-T0C */
    if (draw(m, "N_S", n_s, 16) != 0 || draw_scalar(m, "q_S", m->q_s_d) != 0 || qc_p256_public(m->q_s_d, q_s) != 0) { f = "RNG"; goto fail; }
    init_rsp[0] = 0x08; init_rsp[1] = 0x00; init_rsp[2] = 0x06; init_rsp[3] = 0x5F; init_rsp[4] = 0x1F; init_rsp[5] = 0x04; init_rsp[6] = 0x00;
    conf &= cfg->conformance;
    m->conf_neg = conf;
    init_rsp[7] = (uint8_t)(conf >> 16); init_rsp[8] = (uint8_t)(conf >> 8); init_rsp[9] = (uint8_t)conf;
    init_rsp[10] = (uint8_t)(cfg->max_pdu >> 8); init_rsp[11] = (uint8_t)cfg->max_pdu; init_rsp[12] = 0x00; init_rsp[13] = 0x07;
    qh_sha256_init(&m->tr);
    qh_sha256_update(&m->tr, (const uint8_t *)"DLMS-QHLS-v0 transcript", 23);
    t00[0] = 0x00; t00[1] = m->carriage;
    tr_add(m, 0x00, t00, 2); tr_add(m, 0x01, CTX, 7); tr_add(m, 0x02, MECH, 7);
    u16b[0] = (uint8_t)(sap_c >> 8); u16b[1] = (uint8_t)sap_c; tr_add(m, 0x03, u16b, 2);
    u16b[0] = (uint8_t)(lda_s >> 8); u16b[1] = (uint8_t)lda_s; tr_add(m, 0x04, u16b, 2);
    tr_add(m, 0x05, m->st_c, 8); tr_add(m, 0x06, init, ilen); tr_add(m, 0x07, auth + body1_off, body1_len);
    tr_add(m, 0x08, cfg->st_s, 8); tr_add(m, 0x09, init_rsp, 14);
    {   uint8_t body2[81];
        uint8_t code = m->sel->code;
        size_t blen = m->carriage == 0x0A ? 83 : 2 + 81 + body4_len(m->sel);
        size_t aa_in = 1 + blsize(blen) + blen, aa = 1 + blsize(aa_in) + aa_in;
        uint8_t *b4;
        memcpy(body2, n_s, 16); body2[16] = code; memcpy(body2 + 17, q_s, 64);
        tr_add(m, 0x0A, body2, 81); tr_add(m, 0x0B, m->own->h, 32); tr_add(m, 0x0C, m->client->h, 32);
        /* AARE accepted (§6.2): A1 A2 A3 A4 88 89 (48 B) + AA + BE (18 B) */
        puttl(w, 0x61, 48 + aa + 18);
        put8(w, 0xA1); put8(w, 9); put8(w, 0x06); put8(w, 7); put(w, CTX, 7);
        put8(w, 0xA2); put8(w, 3); put8(w, 0x02); put8(w, 1); put8(w, 0);
        put8(w, 0xA3); put8(w, 5); put8(w, 0xA1); put8(w, 3); put8(w, 0x02); put8(w, 1); put8(w, 14);
        put8(w, 0xA4); put8(w, 10); put8(w, 0x04); put8(w, 8); put(w, cfg->st_s, 8);
        put8(w, 0x88); put8(w, 2); put8(w, 0x07); put8(w, 0x80);
        put8(w, 0x89); put8(w, 7); put(w, MECH, 7);
        puttl(w, 0xAA, aa_in); puttl(w, 0x80, blen);
        hdr[0] = 0x00; hdr[1] = m->carriage == 0x0A ? 0x02 : 0x12; put(w, hdr, 2); put(w, body2, 81);
        if (m->carriage == 0x0B) {
            if ((b4 = reserve(w, body4_len(m->sel))) == NULL) return;
            if ((f = process_msg3(m, ct_s, epk, b4)) != NULL) { w->n = 0; goto fail; }
        }
        put8(w, 0xBE); put8(w, 16); put8(w, 0x04); put8(w, 14); put(w, init_rsp, 14);
    }
    m->state = m->carriage == 0x0A ? QHLS_AARE_SENT : QHLS_MSG4_SENT;
    return;
fail:
    abort_(m, f);
    w->n = 0; w->ovf = 0;
    aare_rejected(w, 1, strcmp(f, "MECH") == 0 ? 11 : 13, NULL, 0);
}

/* ---------------------------------------------------------------- ACTION carriage (§6.3) */
static const char *parse_action(const uint8_t *in, size_t n, unsigned *inv, const uint8_t **blob, size_t *bl) {
    rd r = rd_init(in, n, "V5");
    const uint8_t *h;
    expect(&r, 0xC3); expect(&r, 0x01); *inv = u8(&r);
    h = take(&r, 10);
    if (!r.err && memcmp(h, ACTION_HEAD, 10) != 0) r.err = "V5";
    expect(&r, 0x09); *bl = berlen(&r); *blob = take(&r, *bl); end(&r);
    return r.err;
}

static const char *on_msg3(qhls_meter *m, const uint8_t *in, size_t n, wr *w) {
    unsigned inv;
    const uint8_t *blob, *ct_s, *epk = NULL;
    size_t bl, ml = 2 + body4_len(m->sel);
    uint8_t *b4;
    const char *f;
    rd r;
    if ((f = parse_action(in, n, &inv, &blob, &bl)) != NULL) return f;
    r = rd_init(blob, bl, "V5"); expect(&r, 0x00); expect(&r, 0x03);
    ct_s = take(&r, ct_len(m->sel->stat_k));
    if (m->sel->eph_k) epk = take(&r, ek_len(m->sel->eph_k));
    end(&r);
    if (r.err) return r.err;
    put8(w, 0xC7); put8(w, 0x01); put8(w, inv); put8(w, 0x00); put8(w, 0x01); put8(w, 0x00); put8(w, 0x09); putlen(w, ml);
    put8(w, 0x00); put8(w, 0x04);
    if ((b4 = reserve(w, body4_len(m->sel))) == NULL) return NULL;
    if ((f = process_msg3(m, ct_s, epk, b4)) != NULL) return f;
    m->state = QHLS_MSG4_SENT;
    return NULL;
}

static const char *on_msg5(qhls_meter *m, const uint8_t *in, size_t n, wr *w) {
    unsigned inv;
    const uint8_t *blob, *mac;
    size_t bl;
    const char *f;
    rd r;
    if ((f = parse_action(in, n, &inv, &blob, &bl)) != NULL) return f;
    r = rd_init(blob, bl, "V5"); expect(&r, 0x00); expect(&r, 0x05); mac = take(&r, 16); end(&r);
    if (r.err) return r.err;
    if (!ct_equal(mac, m->mac_c_exp, 16)) return "MAC_C";
    /* accept_S (§9.2); erase PRK, K_fin_*, K_exp (§12.3) */
    qh_memzero(m->prk, 32); qh_memzero(m->k_fin_s, 32); qh_memzero(m->k_fin_c, 32); qh_memzero(m->k_exp, 32);
    m->ic_s = 1; m->exp_ic_c = 1;
    m->state = QHLS_ASSOCIATED;
    action_rsp(w, inv, 0);
    return NULL;
}

/* ---------------------------------------------------------------- protected GET (§11) */
static const char *on_get(qhls_meter *m, const uint8_t *in, size_t n, wr *w) {
    const qhls_meter_cfg *cfg = m->cfg;
    rd r = rd_init(in, n, "DECIPHER");
    const uint8_t *c, *icb, *ct;
    size_t L, ctl, pl;
    uint32_t ic;
    uint8_t iv[12], aad[33], req[13], rsp[18], *ctout;
    unsigned inv, cls, attr;
    const uint8_t *ln;
    expect(&r, 0xD0); L = berlen(&r); c = take(&r, L); end(&r);
    if (!r.err) { r = rd_init(c, L, "DECIPHER"); expect(&r, 0x3F); icb = take(&r, 4); ctl = r.n - r.i; ct = take(&r, ctl); }
    if (r.err || ctl < 12 || ctl - 12 > w->cap) { m->last_fail = "DECIPHER"; put8(w, 0xD8); put8(w, 0x02); put8(w, 0x05); return NULL; }
    ic = ((uint32_t)icb[0] << 24) | ((uint32_t)icb[1] << 16) | ((uint32_t)icb[2] << 8) | icb[3];
    memcpy(iv, m->st_c, 8); memcpy(iv + 8, icb, 4);
    aad[0] = 0x3F; memcpy(aad + 1, m->ak, 32);
    pl = ctl - 12;
    if (qc_gcm_decrypt(m->k_ded, iv, aad, 33, ct, ctl, w->p) != 0) {    /* the output buffer is scratch until the response is written */
        m->last_fail = "DECIPHER"; put8(w, 0xD8); put8(w, 0x02); put8(w, 0x05); return NULL;
    }
    if (ic < m->exp_ic_c) {     /* rule I1 */
        m->last_fail = "I1"; put8(w, 0xD8); put8(w, 0x02); put8(w, 0x06); put32(w, (uint32_t)m->exp_ic_c); return NULL;
    }
    m->exp_ic_c = (uint64_t)ic + 1;
    r = rd_init(w->p, pl, "GET");
    expect(&r, 0xC0); expect(&r, 0x01); inv = u8(&r); cls = u16(&r); ln = take(&r, 6); attr = u8(&r); expect(&r, 0x00); end(&r);
    if (r.err) return r.err;
    (void)req;
    rsp[0] = 0xC4; rsp[1] = 0x01; rsp[2] = (uint8_t)inv;
    if (cls == 8 && memcmp(ln, CLOCK_LN, 6) == 0 && attr == 2) { rsp[3] = 0x00; rsp[4] = 0x09; rsp[5] = 0x0C; memcpy(rsp + 6, cfg->clock, 12); pl = 18; }
    else { rsp[3] = 0x01; rsp[4] = 0x04; pl = 5; }   /* data-access-result object-undefined */
    memcpy(iv, cfg->st_s, 8); iv[8] = (uint8_t)(m->ic_s >> 24); iv[9] = (uint8_t)(m->ic_s >> 16); iv[10] = (uint8_t)(m->ic_s >> 8); iv[11] = (uint8_t)m->ic_s;
    put8(w, 0xD4); putlen(w, 5 + pl + 12); put8(w, 0x3F); put(w, iv + 8, 4);
    if ((ctout = reserve(w, pl + 12)) == NULL) return NULL;
    if (qc_gcm_encrypt(m->k_ded, iv, aad, 33, rsp, pl, ctout) != 0) { w->ovf = 1; return NULL; }
    m->ic_s++;
    return NULL;
}

/* ---------------------------------------------------------------- dispatch (§9.2) */
int qhls_meter_handle(qhls_meter *m, const uint8_t *in, size_t in_len, uint16_t sap_c, uint16_t lda_s,
                      uint8_t *out, size_t out_cap, size_t *out_len) {
    wr w;
    int tag = in_len ? in[0] : -1;
    const char *f = NULL;
    w.p = out; w.cap = out_cap; w.n = 0; w.ovf = 0;
    if (tag == 0x60) on_aarq(m, in, in_len, sap_c, lda_s, &w);   /* a new AARQ replaces any pending state */
    else if (m->state == QHLS_AARE_SENT && tag == 0xC3) f = on_msg3(m, in, in_len, &w);
    else if (m->state == QHLS_MSG4_SENT && tag == 0xC3) f = on_msg5(m, in, in_len, &w);
    else if (m->state == QHLS_ASSOCIATED && tag == 0xD0) f = on_get(m, in, in_len, &w);
    else {   /* single attempt: anything else aborts */
        abort_(m, "UNEXPECTED");
        if (tag == 0xC3 && in_len > 2) action_rsp(&w, in[2], 3); else { put8(&w, 0xD8); put8(&w, 0x01); put8(&w, 0x02); }
    }
    if (f != NULL) {
        abort_(m, f);
        w.n = 0; w.ovf = 0;
        if (tag == 0xC3) action_rsp(&w, in_len > 2 ? in[2] : 0, 3); else { put8(&w, 0xD8); put8(&w, 0x01); put8(&w, 0x02); }
    }
    if (w.ovf) return -1;
    *out_len = w.n;
    return 0;
}

int qhls_meter_take_session(qhls_meter *m, uint8_t k_ded[32], uint8_t ak[32], uint8_t st_c[8]) {
    if (m->state != QHLS_ASSOCIATED) return -1;
    memcpy(k_ded, m->k_ded, 32); memcpy(ak, m->ak, 32); memcpy(st_c, m->st_c, 8);
    reset(m);               /* erases K_ded and AK here; the host stack now owns the session (§12.3) */
    return 0;
}
