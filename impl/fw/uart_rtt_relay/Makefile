# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
# STM32F407G-DISC1 USART2 <-> RTT relay for the HDLC line (E5). make; then flash with OpenOCD:
#   openocd -f interface/stlink.cfg -f target/stm32f4x.cfg -c "program relay9600.elf verify reset exit"
CC = arm-none-eabi-gcc
CFLAGS = -mcpu=cortex-m4 -mthumb -O2 -Wall -Wextra -ffreestanding -nostdlib -T link.ld
all: relay9600.elf relay19200.elf relay115200.elf
relay%.elf: relay.c link.ld
	$(CC) $(CFLAGS) -DBAUD=$*u -o $@ relay.c
clean:
	rm -f relay*.elf
.PHONY: all clean
