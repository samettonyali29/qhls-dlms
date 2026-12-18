// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* x86 test of qhls_drbg: the 720 CAVP CTR_DRBG AES-256 df vectors plus the API's guard rails.
 * usage: build/test_drbg ../../spec/vectors/ctr_drbg_aes256_df.txt */
#include "drbg_kat.h"
#include "qhls_drbg.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks, fails;
#define CHECK(c, msg) do { checks++; if (!(c)) { fails++; printf("FAIL: %s\n", msg); } } while (0)
static void report(unsigned i, const char *why) { printf("FAIL: CAVP vector %u: %s\n", i, why); }

int main(int argc, char **argv)
{
    FILE *fp;
    char *text;
    long sz;
    unsigned n = 0, kf;
    qhls_drbg d;
    uint8_t ent[48] = {1}, out[64], out2[64];
    int r, i;
    if (argc != 2 || !(fp = fopen(argv[1], "rb"))) { fprintf(stderr, "usage: test_drbg VECTORS\n"); return 2; }
    fseek(fp, 0, SEEK_END); sz = ftell(fp); rewind(fp);
    text = malloc((size_t)sz + 1);
    if (!text || fread(text, 1, (size_t)sz, fp) != (size_t)sz) return 2;
    text[sz] = 0; fclose(fp);

    kf = drbg_kat_run(text, &n, report);
    checks += n; fails += kf;
    printf("CAVP CTR_DRBG AES-256 df: %u/%u vectors match\n", n - kf, n);
    CHECK(n == 720, "720 vectors expected");

    /* guard rails */
    memset(&d, 0, sizeof d);
    CHECK(qhls_drbg_generate(&d, out, 16, NULL, 0) == -1, "generate before instantiate fails");
    CHECK(qhls_drbg_instantiate(&d, ent, 31, NULL, 0, NULL, 0, 4) == -1, "fewer than 32 entropy bytes refused");
    CHECK(qhls_drbg_instantiate(&d, ent, 48, NULL, 0, NULL, 0, 0) == -1, "reseed interval 0 refused");
    CHECK(qhls_drbg_instantiate(&d, ent, 48, NULL, 0, (const uint8_t *)"meter", 5, 3) == 0, "instantiate");
    for (i = 0; i < 3; i++) CHECK(qhls_drbg_generate(&d, out, 64, NULL, 0) == 0, "generate within the interval");
    r = qhls_drbg_generate(&d, out2, 64, NULL, 0);
    CHECK(r == QHLS_DRBG_RESEED, "interval exhausted -> reseed required");
    CHECK(qhls_drbg_reseed(&d, ent, 32, NULL, 0) == 0, "reseed");
    CHECK(qhls_drbg_generate(&d, out2, 64, NULL, 0) == 0 && memcmp(out, out2, 64) != 0, "generate after reseed");
    CHECK(qhls_drbg_generate(&d, out, QHLS_DRBG_MAX_REQUEST + 1, NULL, 0) == -1, "oversized request refused");
    CHECK(qhls_drbg_generate(&d, out, 0, NULL, 0) == 0, "empty request");
    qhls_drbg_uninstantiate(&d);
    CHECK(d.instantiated == 0, "uninstantiate wipes the state");
    CHECK(qhls_drbg_generate(&d, out, 16, NULL, 0) == -1, "generate after uninstantiate fails");
    printf("%s: %u checks, %u failed\n", fails ? "FAILED" : "ALL PASSED", checks, fails);
    free(text);
    return fails != 0;
}
