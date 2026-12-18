// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* STM32F407 USART2 (PA2 TX, PA3 RX) <-> SEGGER RTT channel 0 byte relay, bare metal, HSI 16 MHz.
 * Meter-in-the-loop for the HDLC run: the head-end reaches USART2 through the Pico
 * USB-UART bridge; the PC-side meter reaches RTT through the ST-LINK (OpenOCD "rtt server").
 * In P5 the relay is replaced by the meter firmware on the same UART.
 * Channel 1 (up) reports each UART burst as 12 bytes, little-endian: u32 dir << 24 | count (dir 1 = received
 * from the head-end, 2 = sent to it), u32 cycle count at the first byte, u32 at the last byte (16 MHz HSI).
 * A burst ends on a direction change or after 20 ms without a byte. The time the PC meter holds a turnaround
 * (first TX byte - last RX byte) can then be measured at the meter's own UART and replaced.
 * LEDs: green = running, orange = RTT overflow, red = UART error, blue toggles per byte. */
#include <stdint.h>
#define REG(a) (*(volatile uint32_t *)(a))
#define RCC_AHB1ENR REG(0x40023830u)
#define RCC_APB1ENR REG(0x40023840u)
#define GPIOA_MODER REG(0x40020000u)
#define GPIOA_AFRL  REG(0x40020020u)
#define GPIOD_MODER REG(0x40020C00u)
#define GPIOD_ODR   REG(0x40020C14u)
#define U2_SR  REG(0x40004400u)
#define U2_DR  REG(0x40004404u)
#define U2_BRR REG(0x40004408u)
#define U2_CR1 REG(0x4000440Cu)
#ifndef BAUD
#define BAUD 9600u
#endif
#define BUF 4096u
#define EVBUF 8192u
#define DEMCR      REG(0xE000EDFCu)
#define DWT_CTRL   REG(0xE0001000u)
#define DWT_CYCCNT REG(0xE0001004u)
#define IDLE_CYC   (16000000u / 50u)

typedef struct {
    const char *name; uint8_t *buf; uint32_t size;
    volatile uint32_t wr, rd; uint32_t flags;
} rtt_ring;
typedef struct {
    volatile char id[16]; int32_t max_up, max_down;
    rtt_ring up[2], down[1];
} rtt_cb;

/* Fixed address (start of SRAM, section .rtt, NOLOAD), so "rtt setup 0x20000000 ..." finds it at once. */
__attribute__((section(".rtt"))) static rtt_cb cb;
/* Counters readable over SWD: bytes UART->RTT, RTT->UART, overflows, UART errors. */
__attribute__((section(".rtt"))) static volatile uint32_t stats[4];
__attribute__((section(".rtt"))) static uint8_t up_buf[BUF], down_buf[BUF], ev_buf[EVBUF];
__attribute__((section(".rtt"))) static volatile uint32_t burst[4];   /* dir, count, first, last */

static void ev_put(uint32_t w)
{
    uint32_t k, wr = cb.up[1].wr;
    for (k = 0; k < 4; k++) {
        uint32_t n = (wr + 1u) % EVBUF;
        if (n == cb.up[1].rd) { stats[2]++; GPIOD_ODR |= (1u << 13); return; }
        ev_buf[wr] = (uint8_t)(w >> (8 * k)); wr = n;
    }
    __asm volatile ("dmb" ::: "memory");
    cb.up[1].wr = wr;
}
static void burst_end(void)
{
    if (burst[0] == 0) return;
    ev_put(burst[0] << 24 | (burst[1] & 0xFFFFFFu)); ev_put(burst[2]); ev_put(burst[3]);
    burst[0] = 0; burst[1] = 0;
}
static void burst_byte(uint32_t dir)
{
    uint32_t t = DWT_CYCCNT;
    if (burst[0] != dir) { burst_end(); burst[0] = dir; burst[2] = t; }
    burst[1]++; burst[3] = t;
}

void reset_handler(void)
{
    static const char NAME[] = "uart2";
    static const char ID[] = "SEGGER RTT";
    uint32_t i;
    RCC_AHB1ENR |= (1u << 0) | (1u << 3);
    RCC_APB1ENR |= (1u << 17);
    GPIOA_MODER = (GPIOA_MODER & ~(0xFu << 4)) | (0xAu << 4);
    GPIOA_AFRL  = (GPIOA_AFRL & ~(0xFFu << 8)) | (0x77u << 8);
    GPIOD_MODER = (GPIOD_MODER & ~(0xFFu << 24)) | (0x55u << 24);
    U2_BRR = (16000000u + BAUD / 2u) / BAUD;
    U2_CR1 = (1u << 13) | (1u << 3) | (1u << 2);

    for (i = 0; i < 16; i++) cb.id[i] = 0;
    for (i = 0; i < 4; i++) stats[i] = 0;
    for (i = 0; i < 4; i++) burst[i] = 0;
    DEMCR |= (1u << 24); DWT_CYCCNT = 0; DWT_CTRL |= 1u;
    cb.max_up = 2; cb.max_down = 1;
    cb.up[1].name = "bursts"; cb.up[1].buf = ev_buf; cb.up[1].size = EVBUF; cb.up[1].wr = 0; cb.up[1].rd = 0; cb.up[1].flags = 0;
    cb.up[0].name = NAME; cb.up[0].buf = up_buf; cb.up[0].size = BUF; cb.up[0].wr = 0; cb.up[0].rd = 0; cb.up[0].flags = 0;
    cb.down[0].name = NAME; cb.down[0].buf = down_buf; cb.down[0].size = BUF; cb.down[0].wr = 0; cb.down[0].rd = 0; cb.down[0].flags = 0;
    __asm volatile ("dmb" ::: "memory");
    for (i = 0; i < sizeof ID; i++) cb.id[i] = ID[i];     /* ID last: the block is complete when found */
    GPIOD_ODR = (1u << 12);

    for (;;) {
        uint32_t sr = U2_SR;
        if (burst[0] != 0 && DWT_CYCCNT - burst[3] > IDLE_CYC) burst_end();
        if (sr & 0x0Fu) { (void)U2_DR; stats[3]++; GPIOD_ODR |= (1u << 14); continue; }
        if (sr & (1u << 5)) {                                 /* UART -> up buffer */
            uint8_t c = (uint8_t)U2_DR;
            uint32_t w = cb.up[0].wr, n = (w + 1u) % BUF;
            if (n == cb.up[0].rd) { stats[2]++; GPIOD_ODR |= (1u << 13); }
            else { up_buf[w] = c; __asm volatile ("dmb" ::: "memory"); cb.up[0].wr = n; stats[0]++; }
            burst_byte(1u);
            GPIOD_ODR ^= (1u << 15);
        }
        if ((sr & (1u << 7)) && cb.down[0].rd != cb.down[0].wr) {   /* down buffer -> UART */
            uint32_t r = cb.down[0].rd;
            U2_DR = down_buf[r];
            burst_byte(2u);
            cb.down[0].rd = (r + 1u) % BUF; stats[1]++;
        }
    }
}

extern uint32_t _estack;
__attribute__((section(".vectors"), used))
const void *vectors[2] = { &_estack, (const void *)reset_handler };
