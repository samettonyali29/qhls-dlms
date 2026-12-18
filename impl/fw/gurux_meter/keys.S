/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Samet Tonyalı
 */
/* Links the Q-HLS TEST key file (Makefile KEYS=) into flash as a NUL-terminated text. */
    .section .rodata.qhls_keys,"a",%progbits
    .global qhls_keys_txt
qhls_keys_txt:
    .incbin KEYFILE
    .byte 0
