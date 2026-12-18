/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Samet Tonyalı
 */
/* STM32F407: 1 MB flash, 128 KB SRAM (SRAM1 + SRAM2 as one block), 64 KB CCM unused.
 * The RTT control block comes first in SRAM (NOLOAD) so OpenOCD finds it with "rtt setup 0x20000000 0x80". */
EXTERN(vector_table)
ENTRY(reset_handler)
MEMORY
{
 rom (rx)  : ORIGIN = 0x08000000, LENGTH = 1024K
 ram (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}
SECTIONS
{
 .text : { *(.vectors) *(.text*) . = ALIGN(4); *(.rodata*) . = ALIGN(4); } >rom
 .preinit_array : { . = ALIGN(4); __preinit_array_start = .; KEEP (*(.preinit_array)) __preinit_array_end = .; } >rom
 .init_array : { . = ALIGN(4); __init_array_start = .; KEEP (*(SORT(.init_array.*))) KEEP (*(.init_array)) __init_array_end = .; } >rom
 .fini_array : { . = ALIGN(4); __fini_array_start = .; KEEP (*(.fini_array)) KEEP (*(SORT(.fini_array.*))) __fini_array_end = .; } >rom
 .ARM.extab : { *(.ARM.extab*) } >rom
 .ARM.exidx : { __exidx_start = .; *(.ARM.exidx*) __exidx_end = .; } >rom
 . = ALIGN(4);
 _etext = .;
 .rtt (NOLOAD) : { KEEP(*(.rtt_cb)) *(.rtt) . = ALIGN(4); } >ram
 .data : { _data = .; *(.data*) . = ALIGN(4); _edata = .; } >ram AT >rom
 _data_loadaddr = LOADADDR(.data);
 .bss : { *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; end = .; } >ram
 /DISCARD/ : { *(.eh_frame) }
 . = ALIGN(4);
}
PROVIDE(_stack = ORIGIN(ram) + LENGTH(ram));
