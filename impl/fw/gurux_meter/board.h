// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Board layer of the Gurux Q-HLS meter firmware (STM32F407G-DISC1). */
#ifndef BOARD_H
#define BOARD_H
#include <stddef.h>
#include <stdint.h>

void board_init(void);                 /* clock (METER_MHZ), USART2 at BAUD with RX interrupt, RNG, RTT, SysTick */
int board_entropy(uint8_t *out, size_t n); /* health-tested hardware RNG output: the DRBG's entropy input only */
int board_rng(uint8_t *out, size_t n);     /* CTR_DRBG output (rng.c): every consumer of randomness uses this */
int rng_init(void);                        /* boot KAT, then instantiate from board_entropy; -1 = do not serve */
int rng_reseed(void);                      /* fresh entropy into the DRBG (after every association) */
extern uint32_t rng_reseeds, rng_kat_cycles, rng_init_cycles, rng_reseed_cycles;
double board_ms(void);                 /* ms since start, from the cycle counter (fine-grained) */
uint32_t board_millis(void);           /* ms since start, SysTick (for Gurux timeouts) */
uint32_t board_cycles(void);
int board_rx(void);                    /* next received byte, or -1 */
void board_tx(const uint8_t *p, size_t n);
void board_poll(void);                 /* closes an idle UART burst record */
size_t board_heap_peak(void);
#ifdef MALLOC_TRACE
extern uint32_t board_alloc_caller[8], board_alloc_calls, board_alloc_bytes;   /* callers of newlib's allocator */
#endif
size_t board_stack_peak(void);         /* deepest stack use since the last board_stack_repaint() */
void board_stack_repaint(void);        /* restart the stack high-water mark (called after boot) */
extern uint32_t board_uart_errors, board_rx_overflows, board_log_drops, board_rng_errors;
#define METER_HZ (METER_MHZ * 1000000u)
#endif
