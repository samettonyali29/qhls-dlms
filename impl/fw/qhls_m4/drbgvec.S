/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Samet Tonyalı
 */
/* Embeds the CAVP CTR_DRBG AES-256 df vectors (spec/vectors/ctr_drbg_aes256_df.txt) in flash, NUL-terminated. */
    .section .rodata.drbgvec,"a",%progbits
    .global drbg_txt
drbg_txt:
    .incbin DRBGFILE
    .byte 0
