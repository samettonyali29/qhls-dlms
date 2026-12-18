/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Samet Tonyalı
 */
/* Provisioned expanded ML-KEM decapsulation keys in flash (spec §4.3; DK=flash|flashcheck): FIPS 203 dk, written from
 * the TEST key file by impl/c/build/dk_export. */
    .section .rodata.qhls_dk,"a",%progbits
    .balign 4
    .global qhls_dk512
qhls_dk512:
    .incbin DK512
    .balign 4
    .global qhls_dk768
qhls_dk768:
    .incbin DK768
