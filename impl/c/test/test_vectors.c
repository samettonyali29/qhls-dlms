// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Replays Q-HLS test vectors (flattened by impl/tools/vec2flat.py) through the C meter.
 * For every C>S APDU the meter's response must equal the recorded S>C APDU byte for byte; the final
 * state and the check named in last_fail must match the Java reference. Also runs primitive self-tests. */
#define _POSIX_C_SOURCE 200809L
#include "qhls.h"
#include "qhls_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0, checks = 0;
static void ok(int c, const char *what, const char *cs) {
    checks++;
    if (!c) { fails++; printf("  FAIL %s %s\n", cs, what); }
}
static size_t unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = strlen(s) / 2, i;
    if (n > cap) { fprintf(stderr, "hex too long\n"); exit(2); }
    for (i = 0; i < n; i++) { unsigned v; sscanf(s + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
    return n;
}
static int eqhex(const uint8_t *b, size_t n, const char *hex) { uint8_t t[4096]; size_t m = unhex(hex, t, sizeof t); return m == n && memcmp(t, b, n) == 0; }

/* ---------------------------------------------------------------- deterministic RNG: serves the recorded draws by label */
typedef struct { char label[40]; uint8_t v[64]; size_t n; } draw_t;
typedef struct { draw_t d[64]; size_t nd; char used[32][40]; int count[32]; size_t nu; } trng_t;
static int test_rng(void *ctx, const char *label, uint8_t *out, size_t n) {
    trng_t *t = ctx;
    size_t i;
    int k = 0;
    char name[48];
    for (i = 0; i < t->nu; i++) if (strcmp(t->used[i], label) == 0) break;
    if (i == t->nu) { snprintf(t->used[t->nu], 40, "%s", label); t->count[t->nu++] = 0; }
    k = ++t->count[i];
    if (k == 1) snprintf(name, sizeof name, "%s", label); else snprintf(name, sizeof name, "%s#%d", label, k);
    for (i = 0; i < t->nd; i++)
        if (strcmp(t->d[i].label, name) == 0) {
            if (t->d[i].n != n) { printf("  rng: %s has %zu bytes, meter wants %zu\n", name, t->d[i].n, n); return -1; }
            memcpy(out, t->d[i].v, n); return 0;
        }
    printf("  rng: no recorded draw %s\n", name);
    return -1;
}

/* ---------------------------------------------------------------- self-tests */
static void self_tests(void) {
    uint8_t h[32], prk[32], okm[42], ikm[22], salt[13], info[10];
    size_t i;
    qh_sha256((const uint8_t *)"abc", 3, h);
    ok(eqhex(h, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "SHA-256 abc", "self");
    qh_sha256((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, h);
    ok(eqhex(h, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "SHA-256 two blocks", "self");
    memset(ikm, 0x0b, 22); for (i = 0; i < 13; i++) salt[i] = (uint8_t)i; for (i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    qh_hkdf_extract(salt, 13, ikm, 22, prk); qh_hkdf_expand(prk, info, 10, okm, 42);
    ok(eqhex(okm, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"), "HKDF RFC 5869 case 1", "self");
    printf("self-tests: %s\n", fails ? "FAILED" : "ok");
}

/* ---------------------------------------------------------------- one case */
typedef struct {
    char name[96], expect_fail[24], expect_state[24];
    qhls_meter_cfg cfg; qhls_bundle own, c768, c512; qhls_client client;
    trng_t rng; qhls_meter m; int started, n_apdu, n_bad;
    uint8_t out[QHLS_APDU_MAX]; size_t out_len; int have_out;
    uint16_t sap_c, lda_s;
    uint8_t *c2s[16]; size_t c2s_len[16]; int n_c2s;      /* kept for the fuzz mode */
} case_t;

/* ---------------------------------------------------------------- mutation fuzzing (--fuzz N)
 * For a positive case: replay C>S APDUs 0..i-1 exactly (recorded randomness), then feed a mutated APDU i.
 * The meter must always return 0 and a non-empty response; ASan/UBSan builds catch memory errors. */
static uint64_t fz = 0x9E3779B97F4A7C15ull;
static uint32_t frand(void) { fz ^= fz << 13; fz ^= fz >> 7; fz ^= fz << 17; return (uint32_t)fz; }
static void fuzz_case(case_t *c, int rounds) {
    static uint8_t in[4096], out[QHLS_APDU_MAX];
    int r, i, k, bad = 0;
    for (r = 0; r < rounds; r++) {
        size_t n, ol, j;
        trng_t rng = c->rng;
        qhls_meter m;
        rng.nu = 0;
        c->cfg.rng_ctx = &rng;
        qhls_meter_init(&m, &c->cfg);
        i = (int)(frand() % (unsigned)c->n_c2s);
        for (k = 0; k < i; k++) qhls_meter_handle(&m, c->c2s[k], c->c2s_len[k], c->sap_c, c->lda_s, out, sizeof out, &ol);
        n = c->c2s_len[i]; memcpy(in, c->c2s[i], n);
        switch (frand() % 5) {
            case 0: for (j = 0, k = 1 + (int)(frand() % 4); k > 0; k--) { j = frand() % n; in[j] ^= (uint8_t)(1u << (frand() % 8)); } break;
            case 1: n = frand() % n; break;                                                    /* truncate */
            case 2: for (k = 1 + (int)(frand() % 64); k > 0 && n < sizeof in; k--) in[n++] = (uint8_t)frand(); break;   /* extend */
            case 3: j = frand() % (n < 12 ? n : 12); in[j] = (uint8_t)frand(); break;          /* header / length bytes */
            default: j = frand() % n; in[j] = (uint8_t)(frand() & 1 ? 0x81 : 0x82); break;    /* length-form confusion */
        }
        if (qhls_meter_handle(&m, in, n, c->sap_c, c->lda_s, out, sizeof out, &ol) != 0 || ol == 0) bad++;
    }
    c->cfg.rng_ctx = &c->rng;
    ok(bad == 0, "fuzz: handle() failed or gave no response", c->name);
    printf("%-58s fuzz %d rounds, %d bad\n", c->name, rounds, bad);
}
static int fuzz_rounds = 0;

static void finish(case_t *c) {
    const char *lf = c->m.last_fail ? c->m.last_fail : "-";
    int f0 = fails;
    ok(!c->have_out, "unmatched meter output at end", c->name);
    ok(strcmp(lf, c->expect_fail) == 0, "last_fail differs from the Java meter", c->name);
    if (strcmp(lf, c->expect_fail) != 0) printf("       last_fail C=%s Java=%s\n", lf, c->expect_fail);
    if (strcmp(c->expect_state, "ASSOCIATED") == 0) ok(c->m.state == QHLS_ASSOCIATED, "meter not ASSOCIATED", c->name);
    printf("%-58s %3d APDUs  %s\n", c->name, c->n_apdu, fails == f0 ? "ok" : "FAIL");
    if (fuzz_rounds > 0 && strcmp(c->expect_state, "ASSOCIATED") == 0) fuzz_case(c, fuzz_rounds);
    while (c->n_c2s > 0) free(c->c2s[--c->n_c2s]);
}

/* Key storage (§4.3): which form the meter's own bundle uses while the vectors replay; results must not change. */
enum { DK_SEED, DK_RAM, DK_FLASH, DK_FLASHCHECK };
static int dk_form = DK_SEED;
static uint8_t dk_buf[QHLS_DK_MAX];

static void dk_tests(void) {
    static uint8_t seed[64], seed2[64], dk[QHLS_DK_MAX], dk2[QHLS_DK_MAX], bad[QHLS_DK_MAX], ek[1184], ct[1088], m[32], d32[32];
    uint8_t ss_e[32], ss_s[32], ss_d[32];
    qhls_bundle b;
    int k, i;
    for (i = 0; i < 64; i++) { seed[i] = (uint8_t)(3 * i + 1); seed2[i] = (uint8_t)(5 * i + 2); }
    for (i = 0; i < 32; i++) { m[i] = (uint8_t)(i ^ 0x5a); d32[i] = (uint8_t)(i + 1); }
    for (k = 2; k <= 3; k++) {
        size_t n = qhls_dk_len((uint8_t)k), o = 384u * (size_t)k, ekn = k == 3 ? 1184 : 800;
        const char *name = k == 3 ? "dk ML-KEM-768" : "dk ML-KEM-512";
        ok(qc_mlkem_keygen(k, seed, ek) == 0 && qc_mlkem_expand(k, seed, dk) == 0, "expand", name);
        ok(memcmp(dk + o, ek, ekn) == 0, "expanded dk embeds ek (FIPS 203 layout)", name);
        ok(qhls_dk_check((uint8_t)k, dk, ek) == 0, "section 7.3 check passes", name);
        ok(qc_mlkem_encaps(k, ek, m, ct, ss_e) == 0 && qc_mlkem_decaps(k, seed, ct, ss_s) == 0
           && qc_mlkem_decaps_dk(k, dk, ct, ss_d) == 0 && memcmp(ss_e, ss_s, 32) == 0 && memcmp(ss_e, ss_d, 32) == 0,
           "seed and expanded decaps agree", name);
        memcpy(bad, dk, n); bad[o + ekn + 5] ^= 1;
        ok(qhls_dk_check((uint8_t)k, bad, NULL) != 0 && qhls_bundle_own_expanded(&b, (uint8_t)k, bad, d32) != 0, "corrupted H(ek) rejected", name);
        memcpy(bad, dk, n); bad[o + 7] ^= 1;
        ok(qhls_dk_check((uint8_t)k, bad, NULL) != 0 && qhls_bundle_own_expanded(&b, (uint8_t)k, bad, d32) != 0, "corrupted ek part rejected", name);
        ok(qc_mlkem_expand(k, seed2, dk2) == 0 && qhls_dk_check((uint8_t)k, dk2, NULL) == 0 && qhls_dk_check((uint8_t)k, dk2, ek) != 0,
           "valid dk for another ek rejected against the advertised ek", name);
        /* dk_PKE is not covered by the 7.3 hash. The backend either refuses the key (OpenSSL's import pairwise test) or
         * decapsulates to a different secret (implicit rejection, pqm4): the handshake fails at V3 or at the MAC. */
        memcpy(bad, dk, n); bad[3] ^= 1;
        ok(qhls_dk_check((uint8_t)k, bad, ek) == 0 && (qc_mlkem_decaps_dk(k, bad, ct, ss_d) != 0 || memcmp(ss_d, ss_e, 32) != 0),
           "corrupted dk_PKE: 7.3 check passes, decaps refuses or yields a different secret", name);
        ok(qhls_bundle_own(&b, (uint8_t)k, seed, d32) == 0 && qhls_bundle_cache_dk(&b, bad) == 0 && b.dk == bad
           && b.dk_seed[0] == 0 && b.dk_seed[63] == 0 && memcmp(bad, dk, n) == 0, "cache expands, checks and wipes the seed", name);
        ok(qhls_bundle_cache_dk(&b, dk2) != 0, "cache refuses a bundle already in expanded form", name);
        ok(qhls_bundle_own_expanded(&b, (uint8_t)k, dk, d32) == 0 && memcmp(b.ek, ek, ekn) == 0 && b.dk == dk, "bundle from expanded dk", name);
    }
}

int main(int argc, char **argv) {
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    static case_t c;
    static uint8_t buf[4096];
    int ncases = 0;
    int ai, argbad = argc < 2;
    for (ai = 2; ai < argc; ai += 2) {
        if (ai + 1 >= argc) { argbad = 1; break; }
        if (strcmp(argv[ai], "--fuzz") == 0) fuzz_rounds = atoi(argv[ai + 1]);
        else if (strcmp(argv[ai], "--dk") == 0) {
            const char *f = argv[ai + 1];
            dk_form = !strcmp(f, "seed") ? DK_SEED : !strcmp(f, "ram") ? DK_RAM : !strcmp(f, "flash") ? DK_FLASH
                    : !strcmp(f, "flashcheck") ? DK_FLASHCHECK : (argbad = 1, DK_SEED);
        } else argbad = 1;
    }
    if (argbad || (fp = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: test_vectors FLAT.txt [--fuzz N] [--dk seed|ram|flash|flashcheck]\n"); return 2;
    }
    self_tests();
    dk_tests();
    while (getline(&line, &cap, fp) > 0) {
        char *tok = strtok(line, " \n"), *a;
        if (tok == NULL) continue;
        if (strcmp(tok, "case") == 0) {
            memset(&c, 0, sizeof c);
            snprintf(c.name, sizeof c.name, "%s", strtok(NULL, " \n"));
            ncases++;
        } else if (strcmp(tok, "expect_fail") == 0) snprintf(c.expect_fail, sizeof c.expect_fail, "%s", strtok(NULL, " \n"));
        else if (strcmp(tok, "expect_state") == 0) snprintf(c.expect_state, sizeof c.expect_state, "%s", strtok(NULL, " \n"));
        else if (strcmp(tok, "cfg") == 0) {
            while ((a = strtok(NULL, " \n")) != NULL) {
                char *v = strtok(NULL, " \n");
                if (strcmp(a, "st_c") == 0) unhex(v, c.client.st, 8);
                else if (strcmp(a, "st_s") == 0) unhex(v, c.cfg.st_s, 8);
                else if (strcmp(a, "sap_c") == 0) c.sap_c = (uint16_t)atoi(v);
                else if (strcmp(a, "lda_s") == 0) c.lda_s = (uint16_t)atoi(v);
                else if (strcmp(a, "allowed") == 0) c.cfg.n_allowed = unhex(v, c.cfg.allowed, 8);
                else if (strcmp(a, "conformance") == 0) c.cfg.conformance = (uint32_t)strtoul(v, NULL, 16);
                else if (strcmp(a, "max_pdu") == 0) c.cfg.max_pdu = (uint16_t)atoi(v);
                else if (strcmp(a, "clock") == 0) unhex(v, c.cfg.clock, 12);
            }
        } else if (strcmp(tok, "bundle") == 0) {
            char *bn = strtok(NULL, " \n"); int k = atoi(strtok(NULL, " \n"));
            char *seed = strtok(NULL, " \n"), *sc = strtok(NULL, " \n"), *ek = strtok(NULL, " \n"), *pub = strtok(NULL, " \n"), *h = strtok(NULL, " \n"), *kid = strtok(NULL, " \n");
            uint8_t s64[64], d32[32];
            qhls_bundle *b = strcmp(bn, "S") == 0 ? &c.own : strcmp(bn, "C_768") == 0 ? &c.c768 : &c.c512;
            unhex(seed, s64, 64); unhex(sc, d32, 32);
            if (b == &c.own && (dk_form == DK_FLASH || dk_form == DK_FLASHCHECK)) {   /* provisioned expanded key */
                ok(qc_mlkem_expand(k, s64, dk_buf) == 0 && qhls_bundle_own_expanded(b, (uint8_t)k, dk_buf, d32) == 0,
                   "bundle from expanded dk", c.name);
                b->dk_check_each_use = dk_form == DK_FLASHCHECK;
            } else {
                ok(qhls_bundle_own(b, (uint8_t)k, s64, d32) == 0, "bundle generation", c.name);
                if (b == &c.own && dk_form == DK_RAM) ok(qhls_bundle_cache_dk(b, dk_buf) == 0, "dk cache", c.name);
            }
            ok(eqhex(b->ek, k == 3 ? 1184 : 800, ek) && eqhex(b->pub, 64, pub) && eqhex(b->h, 32, h) && eqhex(b->kid, 8, kid),
               "bundle from seed (OpenSSL keygen, P-256, h, kid) differs from the vector", c.name);
            if (b != &c.own) { qhls_bundle t = *b; ok(qhls_bundle_peer(b, (uint8_t)k, t.ek, t.pub) == 0, "peer bundle", c.name); }
        } else if (strcmp(tok, "draw") == 0) {
            draw_t *d = &c.rng.d[c.rng.nd++];
            snprintf(d->label, sizeof d->label, "%s", strtok(NULL, " \n"));
            d->n = unhex(strtok(NULL, " \n"), d->v, 64);
        } else if (strcmp(tok, "c2s") == 0) {
            size_t n = unhex(strtok(NULL, " \n"), buf, sizeof buf);
            if (!c.started) {
                c.cfg.bundles = &c.own; c.cfg.n_bundles = 1;
                c.client.sap = c.sap_c; c.client.b768 = &c.c768; c.client.b512 = &c.c512;
                c.cfg.clients = &c.client; c.cfg.n_clients = 1; c.cfg.carriage_b = 1;
                c.cfg.rng = test_rng; c.cfg.rng_ctx = &c.rng;
                qhls_meter_init(&c.m, &c.cfg); c.started = 1;
            }
            ok(!c.have_out, "two C>S in a row", c.name);
            ok(qhls_meter_handle(&c.m, buf, n, c.sap_c, c.lda_s, c.out, sizeof c.out, &c.out_len) == 0, "handle() error", c.name);
            c.have_out = 1; c.n_apdu++;
            if (c.n_c2s < 16) { c.c2s[c.n_c2s] = malloc(n); memcpy(c.c2s[c.n_c2s], buf, n); c.c2s_len[c.n_c2s++] = n; }
        } else if (strcmp(tok, "s2c") == 0) {
            char *hex = strtok(NULL, " \n");
            size_t n = unhex(hex, buf, sizeof buf);
            int same = c.have_out && n == c.out_len && memcmp(buf, c.out, n) == 0;
            ok(same, "meter response differs from the Java meter", c.name);
            if (!same) {
                size_t i = 0;
                while (i < n && i < c.out_len && buf[i] == c.out[i]) i++;
                printf("       APDU %d: C produced %zu B, Java %zu B, first difference at byte %zu\n", c.n_apdu, c.out_len, n, i);
            }
            c.have_out = 0; c.n_apdu++;
        } else if (strcmp(tok, "end") == 0) finish(&c);
    }
    free(line); fclose(fp);
    printf("%d cases, %d checks, %s\n", ncases, checks, fails ? "FAILED" : "ALL PASSED");
    return fails ? 1 : 0;
}
