// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Writes the meter's static ML-KEM keys from a TEST key file in expanded form (spec §4.3): OUTDIR/dk512.bin and
 * OUTDIR/dk768.bin (FIPS 203 dk, 1,632 / 2,400 B), the provisioned keys of the firmware's flash variant. It then parses
 * the key file in all three storage forms and checks they give the same bundles (ek, h, kid).
 * usage: dk_export KEYFILE OUTDIR */
#include "qhls_keyfile.h"
#include "qhls_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    long n;
    char *t;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); n = ftell(f); rewind(f);
    t = malloc((size_t)n + 1);
    if (t && fread(t, 1, (size_t)n, f) != (size_t)n) { free(t); t = NULL; }
    if (t) t[n] = 0;
    fclose(f);
    return t;
}

int main(int argc, char **argv) {
    static qhls_keyfile seed, ram, ext;
    static uint8_t dk[2][QHLS_DK_MAX], cache[2][QHLS_DK_MAX];
    qhls_dk_store s_ram, s_ext;
    char *text, path[512];
    size_t i;
    int bad = 0;
    if (argc != 3 || (text = slurp(argv[1])) == NULL) { fprintf(stderr, "usage: dk_export KEYFILE OUTDIR\n"); return 2; }
    if (qhls_keyfile_parse(text, &seed) != 0) { fprintf(stderr, "key file does not parse\n"); return 1; }
    for (i = 0; i < seed.n_own; i++) {
        const qhls_bundle *b = &seed.own[i];
        FILE *f;
        snprintf(path, sizeof path, "%s/dk%d.bin", argv[2], b->k == 3 ? 768 : 512);
        if (qc_mlkem_expand(b->k, b->dk_seed, dk[b->k - 2]) != 0 || (f = fopen(path, "wb")) == NULL
            || fwrite(dk[b->k - 2], 1, qhls_dk_len(b->k), f) != qhls_dk_len(b->k) || fclose(f) != 0) { fprintf(stderr, "cannot write %s\n", path); return 1; }
        printf("%s: %zu B, kid %02x%02x%02x%02x%02x%02x%02x%02x\n", path, qhls_dk_len(b->k),
               b->kid[0], b->kid[1], b->kid[2], b->kid[3], b->kid[4], b->kid[5], b->kid[6], b->kid[7]);
    }
    memset(&s_ram, 0, sizeof s_ram); memset(&s_ext, 0, sizeof s_ext);
    for (i = 0; i < 2; i++) { s_ram.cache[i] = cache[i]; s_ext.dk[i] = dk[i]; }
    s_ext.check_each_use = 1;
    bad |= qhls_keyfile_parse_store(text, &ram, &s_ram) != 0 || qhls_keyfile_parse_store(text, &ext, &s_ext) != 0;
    for (i = 0; !bad && i < seed.n_own; i++) {
        const qhls_bundle *a = &seed.own[i], *r = &ram.own[i], *e = &ext.own[i];
        bad |= memcmp(a->kid, r->kid, 8) || memcmp(a->kid, e->kid, 8) || memcmp(a->h, e->h, 32) || memcmp(a->ek, e->ek, sizeof a->ek)
               || r->dk != cache[a->k - 2] || e->dk != dk[a->k - 2] || !e->dk_check_each_use || r->dk_seed[0] || e->dk_seed[0]
               || memcmp(cache[a->k - 2], dk[a->k - 2], qhls_dk_len(a->k));
    }
    printf("seed, RAM-cache and provisioned-expanded parses agree: %s\n", bad ? "NO" : "yes");
    free(text);
    return bad;
}
