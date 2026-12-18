// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
#include "drbg_kat.h"
#include "qhls_drbg.h"
#include <string.h>

#define F_MAX 256
enum { E, N, P, RE, RA, PA, PB, AA, AB, O, NF };
static const char *const TAG[NF] = {"E", "N", "P", "RE", "RA", "PA", "PB", "AA", "AB", "O"};

static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }

unsigned drbg_kat_run(const char *t, unsigned *ntests, void (*report)(unsigned, const char *))
{
    static uint8_t f[NF][F_MAX], out[F_MAX];
    size_t len[NF];
    unsigned fails = 0, n = 0, bytes = 0;
    int pr = 0;
    qhls_drbg d;
    while (*t) {
        const char *e = t;
        while (*e && *e != '\n') e++;
        if (!strncmp(t, "drbg ", 5)) {
            const char *q = strstr(t, "pr="), *b = strstr(t, "bytes=");
            pr = q && q < e && q[3] == '1';
            bytes = 0;
            if (b && b < e) for (b += 6; b < e && *b >= '0' && *b <= '9'; b++) bytes = bytes * 10 + (unsigned)(*b - '0');
            memset(len, 0, sizeof len);
        } else if (!strncmp(t, "end", 3) && e - t == 3) {
            const char *why = NULL;
            int r;
            if (bytes == 0 || bytes > F_MAX || len[O] != bytes) why = "malformed vector";
            else {
                r = qhls_drbg_instantiate(&d, f[E], len[E], f[N], len[N], f[P], len[P], 1000);
                if (r == 0 && len[RE]) r = qhls_drbg_reseed(&d, f[RE], len[RE], f[RA], len[RA]);
                if (r == 0 && pr) r = qhls_drbg_reseed(&d, f[PA], len[PA], f[AA], len[AA]);
                if (r == 0) r = qhls_drbg_generate(&d, out, bytes, pr ? NULL : f[AA], pr ? 0 : len[AA]);
                if (r == 0 && pr) r = qhls_drbg_reseed(&d, f[PB], len[PB], f[AB], len[AB]);
                if (r == 0) r = qhls_drbg_generate(&d, out, bytes, pr ? NULL : f[AB], pr ? 0 : len[AB]);
                if (r != 0) why = "call failed";
                else if (memcmp(out, f[O], bytes) != 0) why = "output differs";
                qhls_drbg_uninstantiate(&d);
            }
            if (why) { fails++; if (report) report(n, why); }
            n++;
        } else {
            int k;
            for (k = 0; k < NF; k++) {
                size_t tl = strlen(TAG[k]), m = 0;
                const char *h;
                if (strncmp(t, TAG[k], tl) || t[tl] != ' ') continue;
                for (h = t + tl + 1; h + 1 < e && m < F_MAX; h += 2) {
                    int hi = hexval(h[0]), lo = hexval(h[1]);
                    if (hi < 0 || lo < 0) break;
                    f[k][m++] = (uint8_t)(hi << 4 | lo);
                }
                len[k] = m;
                break;
            }
        }
        t = *e ? e + 1 : e;
    }
    if (ntests) *ntests = n;
    return fails;
}
