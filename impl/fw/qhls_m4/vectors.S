/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Samet Tonyalı
 */
/* Embeds the flattened Q-HLS test vectors (impl/c/build/vectors.txt) in flash, NUL-terminated. */
    .section .rodata.vectors,"a",%progbits
    .global vec_txt
    .global vec_txt_end
vec_txt:
    .incbin VECFILE
vec_txt_end:
    .byte 0
