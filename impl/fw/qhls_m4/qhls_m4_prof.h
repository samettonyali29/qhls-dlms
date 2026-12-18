// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Cycle accounting per crypto primitive (DWT CYCCNT), filled by qhls_crypto_m4.c. */
#ifndef QHLS_M4_PROF_H
#define QHLS_M4_PROF_H
#include <stdint.h>
enum { QP_KEM_KEYGEN, QP_KEM_ENC, QP_KEM_DEC, QP_P256_VALID, QP_P256_PUB, QP_P256_ECDH, QP_GCM, QP_N };
typedef struct { uint32_t cyc, n; } qc_prof_t;
extern qc_prof_t qc_prof[QP_N];
extern const char *const qc_prof_name[QP_N];
#define QC_CYCCNT (*(volatile uint32_t *)0xE0001004u)
#endif
