// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Q-HLS meter on the STM32F407 (Cortex-M4): on-target known-answer test and benchmark.
 *
 * 1. Self-tests of SHA-256, HKDF and AES-256-GCM.
 * 2. Replays every test vector (impl/c/build/vectors.txt, embedded by vectors.S) through the unchanged meter
 *    state machine impl/c/src/qhls.c on top of the M4 backend: bundles are rebuilt from their seeds and must
 *    equal the recorded ek/P/h/kid, and every meter APDU must equal the Java reference byte for byte.
 *    Each qhls_meter_handle() call is timed (DWT cycle counter), its stack depth measured (stack spraying)
 *    and its cycles split into the crypto primitives (qc_prof).
 * 3. Times each primitive alone.
 * Output: text lines over USART2 (PA2), read on the PC through the Pico debug probe (impl/fw/qhls_m4/run.sh).
 * Line formats are listed in README.md of this directory. */
#include "qhls.h"
#include "qhls_crypto.h"
#include "qhls_drbg.h"
#include "../../c/test/drbg_kat.h"
#include "qhls_m4_prof.h"
#include "sha256.h"
#include "hal.h"
#include <libopencm3/cm3/dwt.h>
#include <string.h>

#ifndef REPS
#define REPS 3
#endif
#ifndef QHLS_CLOCK
#define QHLS_CLOCK CLOCK_BENCHMARK
#endif
#ifndef VARIANT
#define VARIANT "?"
#endif

extern const char vec_txt[], vec_txt_end[];

/* ---------------------------------------------------------------- output */
static char line[512];
static size_t lp;
static void s(const char *x) { while (*x && lp < sizeof line - 1) line[lp++] = *x++; }
static void u(uint32_t v)
{
    char b[11];
    int i = 10;
    b[10] = 0;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    s(b + i);
}
static void sp(void) { s(" "); }
static void flush(void) { line[lp] = 0; hal_send_str(line); lp = 0; }

/* ---------------------------------------------------------------- tokens over the embedded text */
typedef struct { const char *p; size_t n; } tok_t;
static const char *cur;
static int next_tok(tok_t *t)                       /* within the current line; 0 at end of line */
{
    while (cur < vec_txt_end && *cur == ' ') cur++;
    t->p = cur; t->n = 0;
    if (cur >= vec_txt_end || *cur == '\n') return 0;
    t->p = cur;
    while (cur < vec_txt_end && *cur != ' ' && *cur != '\n') cur++;
    t->n = (size_t)(cur - t->p);
    return 1;
}
static void end_line(void) { while (cur < vec_txt_end && *cur != '\n') cur++; if (cur < vec_txt_end) cur++; }
static int teq(const tok_t *t, const char *x) { return strlen(x) == t->n && memcmp(t->p, x, t->n) == 0; }
static void tcpy(char *d, size_t cap, const tok_t *t) { size_t n = t->n < cap - 1 ? t->n : cap - 1; memcpy(d, t->p, n); d[n] = 0; }
static int hv(char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
static size_t unhex(const tok_t *t, uint8_t *o, size_t cap)
{
    size_t n = t->n / 2, i;
    if (n > cap) n = cap;
    for (i = 0; i < n; i++) o[i] = (uint8_t)(hv(t->p[2 * i]) << 4 | hv(t->p[2 * i + 1]));
    return n;
}
static uint32_t tnum(const tok_t *t, int base)
{
    uint32_t v = 0;
    size_t i;
    for (i = 0; i < t->n; i++) v = v * (uint32_t)base + (uint32_t)hv(t->p[i]);
    return v;
}

/* ---------------------------------------------------------------- checks */
static uint32_t checks, fails;
static int ok(int c) { checks++; if (!c) fails++; return c; }

/* ---------------------------------------------------------------- recorded randomness, served by label */
typedef struct { char label[40]; uint8_t v[64]; uint8_t n; } draw_t;
typedef struct { draw_t d[48]; size_t nd; char used[24][40]; int count[24]; size_t nu; } trng_t;
static int test_rng(void *ctx, const char *label, uint8_t *out, size_t n)
{
    trng_t *t = ctx;
    size_t i, L;
    int k;
    char name[48];
    for (i = 0; i < t->nu; i++) if (strcmp(t->used[i], label) == 0) break;
    if (i == t->nu) {
        if (t->nu == 24) return -1;
        strncpy(t->used[t->nu], label, 39); t->used[t->nu][39] = 0; t->count[t->nu++] = 0;
    }
    k = ++t->count[i];
    L = strlen(label);
    if (L > 40) return -1;
    memcpy(name, label, L);
    if (k == 1) name[L] = 0; else { name[L] = '#'; name[L + 1] = (char)('0' + k); name[L + 2] = 0; }
    for (i = 0; i < t->nd; i++)
        if (strcmp(t->d[i].label, name) == 0) {
            if (t->d[i].n != n) return -1;
            memcpy(out, t->d[i].v, n);
            return 0;
        }
    return -1;
}

/* ---------------------------------------------------------------- timing helpers */
static uint32_t t_cyc, t_stack;
#define MEASURE(stmt) do { uint32_t a_; hal_spraystack(); a_ = QC_CYCCNT; stmt; t_cyc = QC_CYCCNT - a_; \
                           t_stack = (uint32_t)hal_checkstack(); } while (0)

static void prof_line(void)
{
    int i;
    for (i = 0; i < QP_N; i++)
        if (qc_prof[i].n) { sp(); s(qc_prof_name[i]); s("="); u(qc_prof[i].cyc); s(":"); u(qc_prof[i].n); }
}

/* ---------------------------------------------------------------- self-tests */
static int eq(const uint8_t *a, const char *hex)
{
    tok_t t;
    uint8_t b[96];
    size_t n;
    t.p = hex; t.n = strlen(hex);
    n = unhex(&t, b, sizeof b);
    return memcmp(a, b, n) == 0;
}
static void self_tests(void)
{
    static uint8_t h[32], prk[32], okm[42], ikm[22], salt[13], info[10], k[32], iv[12], a[20], p[60], c[72], d[60];
    size_t i;
    tok_t t;
    int r;
    qh_sha256((const uint8_t *)"abc", 3, h);
    s("self sha256 "); s(ok(eq(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) ? "ok" : "FAIL"); flush();
    memset(ikm, 0x0b, 22);
    for (i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    qh_hkdf_extract(salt, 13, ikm, 22, prk);
    qh_hkdf_expand(prk, info, 10, okm, 42);
    s("self hkdf "); s(ok(eq(okm, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")) ? "ok" : "FAIL"); flush();
    /* McGrew-Viega test case 16 (AES-256, 60-byte P, 20-byte A), tag truncated to 12 bytes */
    t.p = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"; t.n = 64; unhex(&t, k, 32);
    t.p = "cafebabefacedbaddecaf888"; t.n = 24; unhex(&t, iv, 12);
    t.p = "feedfacedeadbeeffeedfacedeadbeefabaddad2"; t.n = 40; unhex(&t, a, 20);
    t.p = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
    t.n = 120; unhex(&t, p, 60);
    qc_gcm_encrypt(k, iv, a, 20, p, 60, c);
    r = eq(c, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
        && eq(c + 60, "76fc6ece0f4e1768cddf8853");
    r = r && qc_gcm_decrypt(k, iv, a, 20, c, 72, d) == 0 && memcmp(d, p, 60) == 0;
    c[5] ^= 1;
    r = r && qc_gcm_decrypt(k, iv, a, 20, c, 72, d) == -2;
    s("self gcm "); s(ok(r) ? "ok" : "FAIL"); flush();
}

/* ---------------------------------------------------------------- vector replay */
typedef struct {
    char name[64], expect_fail[24], expect_state[24];
    qhls_meter_cfg cfg; qhls_bundle own, c768, c512; qhls_client client;
    trng_t rng; qhls_meter m; int started, n_apdu, have_out, f0;
    uint8_t out[QHLS_APDU_MAX]; size_t out_len;
    uint16_t sap_c, lda_s;
} case_t;
static case_t c;
static uint8_t buf[4096];

/* Key storage form of the meter's own bundle during a replay pass (spec §4.3); results must not change.
 * 0 seed; 1 RAM cache (expanded once from the seed); 2 provisioned expanded key (here a RAM buffer standing in for
 * flash); 3 as 2 with the FIPS 203 §7.3 check before every decapsulation. Passes 1-3 print their lines with "dk<form> ". */
static uint8_t dk_buf[QHLS_DK_MAX];
static int dk_form;
static void pfx(void) { if (dk_form) { s("dk"); u((uint32_t)dk_form); sp(); } }

static void replay(int rep)
{
    tok_t t, a, v;
    int ncases = 0;
    cur = vec_txt;
    while (cur < vec_txt_end) {
        if (!next_tok(&t)) { end_line(); continue; }
        if (teq(&t, "case")) {
            memset(&c, 0, sizeof c);
            next_tok(&a); tcpy(c.name, sizeof c.name, &a);
            c.f0 = (int)fails; ncases++;
        } else if (teq(&t, "expect_fail")) { next_tok(&a); tcpy(c.expect_fail, sizeof c.expect_fail, &a); }
        else if (teq(&t, "expect_state")) { next_tok(&a); tcpy(c.expect_state, sizeof c.expect_state, &a); }
        else if (teq(&t, "cfg")) {
            while (next_tok(&a) && next_tok(&v)) {
                if (teq(&a, "st_c")) unhex(&v, c.client.st, 8);
                else if (teq(&a, "st_s")) unhex(&v, c.cfg.st_s, 8);
                else if (teq(&a, "sap_c")) c.sap_c = (uint16_t)tnum(&v, 10);
                else if (teq(&a, "lda_s")) c.lda_s = (uint16_t)tnum(&v, 10);
                else if (teq(&a, "allowed")) c.cfg.n_allowed = unhex(&v, c.cfg.allowed, 8);
                else if (teq(&a, "conformance")) c.cfg.conformance = tnum(&v, 16);
                else if (teq(&a, "max_pdu")) c.cfg.max_pdu = (uint16_t)tnum(&v, 10);
                else if (teq(&a, "clock")) unhex(&v, c.cfg.clock, 12);
            }
        } else if (teq(&t, "bundle")) {
            tok_t bn, kk, seed, sc, ek, pub, h, kid;
            uint8_t s64[64], d32[32];
            qhls_bundle *b;
            int k, good;
            next_tok(&bn); next_tok(&kk); next_tok(&seed); next_tok(&sc); next_tok(&ek); next_tok(&pub); next_tok(&h); next_tok(&kid);
            k = (int)tnum(&kk, 10);
            b = teq(&bn, "S") ? &c.own : teq(&bn, "C_768") ? &c.c768 : &c.c512;
            unhex(&seed, s64, 64); unhex(&sc, d32, 32);
            memset(qc_prof, 0, sizeof qc_prof);
            if (b == &c.own && dk_form >= 2) {         /* provisioning (not measured), then loading the expanded key */
                qc_mlkem_expand(k, s64, dk_buf);
                memset(qc_prof, 0, sizeof qc_prof);
                MEASURE(good = qhls_bundle_own_expanded(b, (uint8_t)k, dk_buf, d32) == 0);
                b->dk_check_each_use = dk_form == 3;
            } else if (b == &c.own && dk_form == 1) {
                MEASURE(good = qc_mlkem_expand(k, s64, dk_buf) == 0 && qhls_bundle_own_expanded(b, (uint8_t)k, dk_buf, d32) == 0);
            } else
                MEASURE(good = qhls_bundle_own(b, (uint8_t)k, s64, d32) == 0);
            unhex(&ek, buf, sizeof buf);
            good = good && memcmp(b->ek, buf, k == 3 ? 1184 : 800) == 0;
            unhex(&pub, buf, 64); good = good && memcmp(b->pub, buf, 64) == 0;
            unhex(&h, buf, 32); good = good && memcmp(b->h, buf, 32) == 0;
            unhex(&kid, buf, 8); good = good && memcmp(b->kid, buf, 8) == 0;
            if (b != &c.own) { qhls_bundle tmp = *b; good = good && qhls_bundle_peer(b, (uint8_t)k, tmp.ek, tmp.pub) == 0; }
            ok(good);
            if (rep == 0 && ncases <= 1) {      /* bundle generation is the same work in every case: report once */
                pfx(); s("bundle "); tcpy((char *)buf, 16, &bn); s((char *)buf); sp(); u((uint32_t)k); sp(); s(good ? "ok" : "FAIL");
                sp(); u(t_cyc); sp(); u(t_stack); prof_line(); flush();
            } else if (!good) { s("bundle FAIL "); s(c.name); flush(); }
        } else if (teq(&t, "draw")) {
            draw_t *d = &c.rng.d[c.rng.nd < 47 ? c.rng.nd++ : 47];
            next_tok(&a); tcpy(d->label, sizeof d->label, &a);
            next_tok(&v); d->n = (uint8_t)unhex(&v, d->v, 64);
        } else if (teq(&t, "c2s")) {
            size_t n;
            int r;
            next_tok(&a);
            n = unhex(&a, buf, sizeof buf);
            if (!c.started) {
                c.cfg.bundles = &c.own; c.cfg.n_bundles = 1;
                c.client.sap = c.sap_c; c.client.b768 = &c.c768; c.client.b512 = &c.c512;
                c.cfg.clients = &c.client; c.cfg.n_clients = 1; c.cfg.carriage_b = 1;
                c.cfg.rng = test_rng; c.cfg.rng_ctx = &c.rng;
                qhls_meter_init(&c.m, &c.cfg); c.started = 1;
            }
            ok(!c.have_out);
            memset(qc_prof, 0, sizeof qc_prof);
            MEASURE(r = qhls_meter_handle(&c.m, buf, n, c.sap_c, c.lda_s, c.out, sizeof c.out, &c.out_len));
            ok(r == 0);
            c.have_out = 1;
            pfx(); s("apdu "); u((uint32_t)rep); sp(); s(c.name); sp(); u((uint32_t)c.n_apdu); sp(); u((uint32_t)n); sp();
            u((uint32_t)c.out_len); sp(); u(t_cyc); sp(); u(t_stack); prof_line();
            c.n_apdu++;
        } else if (teq(&t, "s2c")) {
            size_t n;
            int same;
            next_tok(&a);
            n = unhex(&a, buf, sizeof buf);
            same = c.have_out && n == c.out_len && memcmp(buf, c.out, n) == 0;
            ok(same);
            s(same ? " match" : " DIFF"); flush();
            c.have_out = 0; c.n_apdu++;
        } else if (teq(&t, "end")) {
            const char *lf = c.m.last_fail ? c.m.last_fail : "-";
            if (c.have_out) { ok(0); s(" unmatched"); flush(); }
            ok(strcmp(lf, c.expect_fail) == 0);
            if (strcmp(c.expect_state, "ASSOCIATED") == 0) ok(c.m.state == QHLS_ASSOCIATED);
            pfx(); s("case "); u((uint32_t)rep); sp(); s(c.name); sp(); s(lf); sp(); s((int)fails == c.f0 ? "ok" : "FAIL"); flush();
        }
        end_line();
    }
    s("replay "); u((uint32_t)rep); sp(); u((uint32_t)ncases); s(" cases"); flush();
}

/* ---------------------------------------------------------------- primitive timings */
#define ITER 10
extern const char drbg_txt[];
static void drbg_report(unsigned i, const char *why) { s("FAIL drbg cavp vector "); u(i); sp(); s(why); flush(); }
static void drbg_cavp(void)
{
    unsigned n = 0, f;
    uint32_t t0 = QC_CYCCNT;
    f = drbg_kat_run(drbg_txt, &n, drbg_report);
    checks += n; fails += f;
    s("drbg cavp "); u(n - f); s("/"); u(n); s(" cycles "); u(QC_CYCCNT - t0); s(f ? " FAIL" : " ok"); flush();
}

static void prim(const char *name, int which)
{
    static qhls_drbg dr;
    static uint8_t dkx[QHLS_DK_MAX];
    static uint8_t seed[64], ek[1184], ct[1088], ss[32], ss2[32], d[32], pub[64], z[32], key[32], iv[12], pt[1024], ctt[1040], h[32];
    uint32_t mn = 0xFFFFFFFFu, mx = 0, sum = 0, st = 0;
    int i, r = 0;
    for (i = 0; i < 64; i++) seed[i] = (uint8_t)(i * 7 + 1);
    for (i = 0; i < 32; i++) { d[i] = (uint8_t)(i + 1); key[i] = (uint8_t)i; }
    memset(iv, 0x42, 12); memset(pt, 0x5a, sizeof pt);
    qc_mlkem_keygen(which >= 100 ? 2 : 3, seed, ek);
    qc_mlkem_encaps(which >= 100 ? 2 : 3, ek, d, ct, ss2);
    qc_p256_public(d, pub);
    qhls_drbg_instantiate(&dr, pt, 64, pt + 64, 16, pt + 80, 28, 1u << 30);
    qc_mlkem_expand(which >= 100 ? 2 : 3, seed, dkx);
    for (i = 0; i < ITER; i++) {
        int k = which >= 100 ? 2 : 3, w = which % 100;
        if (w == 1) seed[0] = (uint8_t)i;                  /* decaps keeps the seed that ct was made for */
        switch (w) {
            case 1: MEASURE(r |= qc_mlkem_keygen(k, seed, ek)); break;
            case 2: MEASURE(r |= qc_mlkem_encaps(k, ek, d, ct, ss)); break;
            case 3: MEASURE(r |= qc_mlkem_decaps(k, seed, ct, ss)); break;
            case 4: MEASURE(r |= qc_p256_valid(pub) ? 0 : 1); break;
            case 5: MEASURE(r |= qc_p256_public(d, pub)); break;
            case 6: MEASURE(r |= qc_p256_ecdh(d, pub, z)); break;
            case 7: MEASURE(r |= qc_gcm_encrypt(key, iv, h, 17, pt, 16, ctt)); break;
            case 8: MEASURE(r |= qc_gcm_encrypt(key, iv, h, 17, pt, 64, ctt)); break;
            case 9: MEASURE(r |= qc_gcm_encrypt(key, iv, h, 17, pt, 1024, ctt)); break;
            case 10: MEASURE(qh_sha256(pt, 1024, h)); break;
            case 11: MEASURE((qh_hkdf_extract(key, 32, pt, 96, h), qh_hkdf_expand(h, pt, 40, z, 32))); break;
            case 12: MEASURE(r |= qhls_drbg_generate(&dr, z, 32, NULL, 0)); break;
            case 13: MEASURE(r |= qhls_drbg_reseed(&dr, pt, 64, NULL, 0)); break;
            case 14: MEASURE(r |= qhls_drbg_instantiate(&dr, pt, 64, pt + 64, 16, pt + 80, 28, 1u << 30)); break;
            case 15: MEASURE(r |= qc_mlkem_expand(k, seed, dkx)); break;
            case 16: MEASURE(r |= qc_mlkem_decaps_dk(k, dkx, ct, ss)); break;
            case 17: MEASURE(r |= qhls_dk_check((uint8_t)k, dkx, ek)); break;
            default: return;
        }
        if (t_cyc < mn) mn = t_cyc;
        if (t_cyc > mx) mx = t_cyc;
        sum += t_cyc;
        if (t_stack > st) st = t_stack;
    }
    s("prim "); s(name); sp(); u(ITER); sp(); u(mn); sp(); u(mx); sp(); u(sum / ITER); sp(); u(st); s(r ? " FAIL" : " ok"); flush();
}

int main(void)
{
    int rep;
    hal_setup(QHLS_CLOCK);
    dwt_enable_cycle_counter();
    s("# qhls_m4 clock="); s(QHLS_CLOCK == CLOCK_FAST ? "168MHz" : "24MHz"); s(" mlkem="); s(VARIANT); s(" reps="); u(REPS); flush();
    s("size qhls_meter "); u(sizeof(qhls_meter)); s(" qhls_bundle "); u(sizeof(qhls_bundle)); s(" qhls_meter_cfg "); u(sizeof(qhls_meter_cfg)); flush();
    self_tests();
    drbg_cavp();
    for (rep = 0; rep < REPS; rep++) replay(rep);
    for (dk_form = 1; dk_form <= 3; dk_form++) replay(0);
    dk_form = 0;
    prim("mlkem768_keygen", 1); prim("mlkem768_encaps", 2); prim("mlkem768_decaps_seed", 3);
    prim("mlkem512_keygen", 101); prim("mlkem512_encaps", 102); prim("mlkem512_decaps_seed", 103);
    prim("p256_valid", 4); prim("p256_public", 5); prim("p256_ecdh", 6);
    prim("gcm_enc_16B", 7); prim("gcm_enc_64B", 8); prim("gcm_enc_1024B", 9);
    prim("sha256_1024B", 10); prim("hkdf_extract_expand", 11);
    prim("mlkem768_expand", 15); prim("mlkem768_decaps_dk", 16); prim("mlkem768_dk_check", 17);
    prim("mlkem512_expand", 115); prim("mlkem512_decaps_dk", 116); prim("mlkem512_dk_check", 117);
    prim("drbg_generate_32B", 12); prim("drbg_reseed_64B", 13); prim("drbg_instantiate", 14);
    s("done checks="); u(checks); s(" fails="); u(fails); s(fails ? " FAILED" : " ALL PASSED"); flush();
    for (;;) ;
    return 0;
}
