// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Replays the CAVP CTR_DRBG AES-256 df vectors (flat file from impl/tools/drbg_vectors.py) against qhls_drbg.
 * Works on a NUL-terminated text in memory (x86 test and the STM32 harness). Returns the number of failures. */
#ifndef DRBG_KAT_H
#define DRBG_KAT_H
unsigned drbg_kat_run(const char *text, unsigned *ntests, void (*report)(unsigned index, const char *why));
#endif
