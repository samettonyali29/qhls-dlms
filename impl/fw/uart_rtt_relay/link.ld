/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Samet Tonyalı
 */
MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 1024K
         RAM (rwx)  : ORIGIN = 0x20000000, LENGTH = 128K }
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
  .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) } > FLASH
  .rtt (NOLOAD) : { *(.rtt) } > RAM
  /DISCARD/ : { *(.data*) *(.bss*) *(.ARM.*) }
}
