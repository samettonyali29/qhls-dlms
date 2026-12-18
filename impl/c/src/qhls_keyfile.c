// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
#include "qhls_keyfile.h"
#include "qhls_crypto.h"
#include <stdio.h>
#include <string.h>

static int unhex(const char *s, uint8_t *o, size_t n) {
    size_t i;
    if (strlen(s) != 2 * n) return -1;
    for (i = 0; i < n; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1; o[i] = (uint8_t)v; }
    return 0;
}

/* One line of the key file; 0 = ok or ignored, 1 = malformed. */
static int parse_line(const char *line, qhls_keyfile *kf, const qhls_dk_store *st) {
    char key[32], a[160], c[80];
    int k = 0, bad = 0;
    if (line[0] == '#' || sscanf(line, "%31s", key) != 1) return 0;
    if (strcmp(key, "meter_st") == 0) bad = sscanf(line, "%*s %16s", a) != 1 || unhex(a, kf->st_s, 8) != 0;
    else if (strcmp(key, "hes_st") == 0) bad = sscanf(line, "%*s %16s", a) != 1 || unhex(a, kf->client.st, 8) != 0;
    else if (strcmp(key, "hes_sap") == 0) { bad = sscanf(line, "%*s %d", &k) != 1 || k < 1 || k > 0xFFFF; kf->client.sap = (uint16_t)k; }
    else if (strcmp(key, "lda") == 0) { bad = sscanf(line, "%*s %d", &k) != 1 || k < 0 || k > 0xFFFF; kf->lda = (uint16_t)k; }
    else if ((strcmp(key, "meter_bundle") == 0 || strcmp(key, "hes_bundle") == 0) && sscanf(line, "%*s %d %128s %64s", &k, a, c) == 3) {
        uint8_t seed[64], d[32];
        int meter = strcmp(key, "meter_bundle") == 0;
        qhls_bundle *t;
        if ((k != 2 && k != 3) || (meter && kf->n_own == 2) || unhex(a, seed, 64) != 0 || unhex(c, d, 32) != 0) return 1;
        t = meter ? &kf->own[kf->n_own++] : k == 3 ? &kf->hes768 : &kf->hes512;
        if (meter && st && st->dk[k - 2]) bad = qhls_bundle_own_expanded(t, (uint8_t)k, st->dk[k - 2], d) != 0;
        else if (meter && st && st->cache[k - 2])        /* one FIPS 203 key generation: ek is read from the dk */
            bad = qc_mlkem_expand(k, seed, st->cache[k - 2]) != 0 || qhls_bundle_own_expanded(t, (uint8_t)k, st->cache[k - 2], d) != 0;
        else bad = qhls_bundle_own(t, (uint8_t)k, seed, d) != 0;
        if (!bad && meter && st) t->dk_check_each_use = (uint8_t)(st->check_each_use != 0);
        if (!bad && !meter) { qhls_bundle pub = *t; bad = qhls_bundle_peer(t, pub.k, pub.ek, pub.pub) != 0; }
        memset(seed, 0, sizeof seed); memset(d, 0, sizeof d);
    } else bad = 1;
    return bad;
}

static void start(qhls_keyfile *kf) { memset(kf, 0, sizeof *kf); kf->lda = 1; }

static int finish(qhls_keyfile *kf, int bad) {
    if (bad || kf->n_own == 0 || kf->client.sap == 0) return -1;
    kf->client.b512 = kf->hes512.k ? &kf->hes512 : NULL;
    kf->client.b768 = kf->hes768.k ? &kf->hes768 : NULL;
    return 0;
}

int qhls_keyfile_parse(const char *text, qhls_keyfile *kf) { return qhls_keyfile_parse_store(text, kf, NULL); }

int qhls_keyfile_parse_store(const char *text, qhls_keyfile *kf, const qhls_dk_store *st) {
    char line[512];
    int bad = 0;
    start(kf);
    while (!bad && *text) {
        size_t n = 0;
        while (text[n] && text[n] != '\n') n++;
        if (n >= sizeof line) return -1;
        memcpy(line, text, n); line[n] = 0;
        bad = parse_line(line, kf, st);
        text += n + (text[n] == '\n');
    }
    return finish(kf, bad);
}

#ifndef QHLS_NO_FILE
int qhls_keyfile_load(const char *path, qhls_keyfile *kf) {
    char line[512];
    int bad = 0;
    FILE *f = fopen(path, "r");
    start(kf);
    if (f == NULL) { perror(path); return -1; }
    while (!bad && fgets(line, sizeof line, f)) bad = parse_line(line, kf, NULL);
    fclose(f);
    if (finish(kf, bad) != 0) { fprintf(stderr, "%s: malformed key file\n", path); return -1; }
    return 0;
}
#endif
