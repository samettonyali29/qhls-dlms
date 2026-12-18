// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* The meter's DRBG (spec §2 RNG, rule N2): CTR_DRBG AES-256 with the derivation function (impl/c/src/qhls_drbg.c)
 * over the health-tested STM32 RNG (board_entropy). All randomness of the meter comes from here: Q-HLS (glue sys_rng),
 * Gurux challenges (gx_secureRandomBytes) and pqm4's randombytes all call board_rng.
 * - Health test (SP 800-90A §11.3): a CAVP known-answer test of instantiate, reseed and generate at boot; on failure
 *   rng_init returns -1 and the meter does not serve.
 * - Instantiate: 64 B entropy (twice the 256-bit strength: the STM32F4 RNG has no SP 800-90B min-entropy claim) and a
 *   16 B nonce, both from board_entropy; personalisation string = label || the chip's 96-bit unique ID.
 * - Reseed with 64 B after every association (meter.c) and when 1,024 requests have been served since the last one.
 * - Entropy failures are retried three times; then the request fails (fail closed: the handshake aborts). */
#include "board.h"
#include "qhls_drbg.h"
#include "drbg_kat_vec.h"
#include <libopencm3/stm32/desig.h>
#include <string.h>

#define ENTROPY_BYTES 64
#define NONCE_BYTES 16
#define RESEED_INTERVAL 1024u

static qhls_drbg drbg;
uint32_t rng_reseeds, rng_kat_cycles, rng_init_cycles, rng_reseed_cycles;

static void wipe(void *p, size_t n) { volatile uint8_t *q = p; while (n--) *q++ = 0; }
static int entropy(uint8_t *b, size_t n)
{
    int i;
    for (i = 0; i < 3; i++) if (board_entropy(b, n) == 0) return 0;
    return -1;
}

static int kat(void)
{
    qhls_drbg t;
    uint8_t out[sizeof KAT_O];
    int r = qhls_drbg_instantiate(&t, KAT_E, sizeof KAT_E, KAT_N, sizeof KAT_N, KAT_P, sizeof KAT_P, 4);
    if (r == 0) r = qhls_drbg_reseed(&t, KAT_RE, sizeof KAT_RE, KAT_RA, sizeof KAT_RA);
    if (r == 0) r = qhls_drbg_generate(&t, out, sizeof out, KAT_AA, sizeof KAT_AA);
    if (r == 0) r = qhls_drbg_generate(&t, out, sizeof out, KAT_AB, sizeof KAT_AB);
    if (r == 0 && memcmp(out, KAT_O, sizeof out) != 0) r = -1;
    qhls_drbg_uninstantiate(&t); wipe(out, sizeof out);
    return r;
}

int rng_init(void)
{
    static const char label[16] = "Q-HLS meter DRBG";
    uint8_t e[ENTROPY_BYTES], n[NONCE_BYTES], pers[16 + 12];
    uint32_t uid[3], t0 = board_cycles();
    int r;
    if (kat() != 0) return -1;
    rng_kat_cycles = board_cycles() - t0;
    t0 = board_cycles();
    desig_get_unique_id(uid);
    memcpy(pers, label, 16); memcpy(pers + 16, uid, 12);
    r = entropy(e, sizeof e) == 0 && entropy(n, sizeof n) == 0
        ? qhls_drbg_instantiate(&drbg, e, sizeof e, n, sizeof n, pers, sizeof pers, RESEED_INTERVAL) : -1;
    wipe(e, sizeof e); wipe(n, sizeof n);
    rng_init_cycles = board_cycles() - t0;
    return r;
}

int rng_reseed(void)
{
    uint8_t e[ENTROPY_BYTES];
    uint32_t t0 = board_cycles();
    int r = entropy(e, sizeof e) == 0 ? qhls_drbg_reseed(&drbg, e, sizeof e, NULL, 0) : -1;
    wipe(e, sizeof e);
    rng_reseed_cycles = board_cycles() - t0;
    if (r == 0) rng_reseeds++;
    return r;
}

int board_rng(uint8_t *out, size_t n)
{
    int r = qhls_drbg_generate(&drbg, out, n, NULL, 0);
    if (r == QHLS_DRBG_RESEED) r = rng_reseed() == 0 ? qhls_drbg_generate(&drbg, out, n, NULL, 0) : -1;
    return r == 0 ? 0 : -1;
}

int randombytes(uint8_t *out, size_t n) { return board_rng(out, n); }   /* referenced by pqm4 kem.c */
