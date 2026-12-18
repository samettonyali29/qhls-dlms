// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Board layer: libopencm3 clocks and USART2 (PA2 TX, PA3 RX), SEGGER RTT control block for OpenOCD.
 * RTT up channel 0 = text log (printf), up channel 1 = UART burst records, in the format of
 * ../uart_rtt_relay (12 bytes LE: dir << 24 | count, cycle count at the first byte, at the last byte;
 * dir 1 = received from the head-end, 2 = sent to it; a burst ends on a direction change or 20 ms idle),
 * so impl/tools/e5_analyze.py works unchanged (pass METER_HZ). */
#include "board.h"
#include <libopencm3/stm32/rcc.h>
#include <libopencm3/stm32/gpio.h>
#include <libopencm3/stm32/usart.h>
#include <libopencm3/stm32/rng.h>
#include <libopencm3/stm32/flash.h>
#include <libopencm3/cm3/nvic.h>
#include <libopencm3/cm3/systick.h>
#include <libopencm3/cm3/dwt.h>
#include <libopencm3/cm3/cortex.h>
#include <errno.h>
#include <string.h>
#include <sys/stat.h>

#ifndef BAUD
#define BAUD 9600
#endif
#define DWT_CYC (*(volatile uint32_t *)0xE0001004u)

/* ---------------------------------------------------------------- RTT */
typedef struct { const char *name; uint8_t *buf; uint32_t size; volatile uint32_t wr, rd; uint32_t flags; } rtt_ring;
typedef struct { volatile char id[16]; int32_t max_up, max_down; rtt_ring up[2], down[1]; } rtt_cb;
#define LOGBUF 8192u
#define EVBUF 8192u
__attribute__((section(".rtt_cb"), used)) static rtt_cb cb;         /* at 0x20000000: "rtt setup 0x20000000 0x80" */
__attribute__((section(".rtt"))) static uint8_t log_buf[LOGBUF], ev_buf[EVBUF], down_buf[16];
uint32_t board_uart_errors, board_rx_overflows, board_log_drops;

static void ring_put(rtt_ring *r, const uint8_t *p, size_t n, int all_or_nothing)
{
    uint32_t wr = r->wr, rd = r->rd, fre = (rd + r->size - wr - 1u) % r->size;
    size_t i;
    if (n > fre) { if (all_or_nothing) { board_log_drops++; return; } n = fre; board_log_drops++; }
    for (i = 0; i < n; i++) { r->buf[wr] = p[i]; wr = (wr + 1u) % r->size; }
    __asm volatile ("dmb" ::: "memory");
    r->wr = wr;
}

/* newlib: stdout and stderr go to RTT channel 0 (dropped if the host does not read) */
int _write(int fd, const char *p, int n)
{
    (void)fd;
    ring_put(&cb.up[0], (const uint8_t *)p, (size_t)n, 0);
    return n;
}

/* ---------------------------------------------------------------- bursts */
static volatile uint32_t burst[4];      /* dir, count, first, last */
static void burst_end(void)
{
    uint32_t w[3];
    if (burst[0] == 0) return;
    w[0] = burst[0] << 24 | (burst[1] & 0xFFFFFFu); w[1] = burst[2]; w[2] = burst[3];
    ring_put(&cb.up[1], (const uint8_t *)w, 12, 1);
    burst[0] = 0; burst[1] = 0;
}
static void burst_byte(uint32_t dir, uint32_t t)
{
    if (burst[0] != dir) { burst_end(); burst[0] = dir; burst[2] = t; }
    burst[1]++; burst[3] = t;
}
void board_poll(void)
{
    cm_disable_interrupts();
    if (burst[0] != 0 && DWT_CYC - burst[3] > METER_HZ / 50u) burst_end();
    cm_enable_interrupts();
}

/* ---------------------------------------------------------------- UART */
#define RXBUF 4096u
static uint8_t rxb[RXBUF];
static volatile uint32_t rx_wr, rx_rd;
void usart2_isr(void)
{
    uint32_t sr = USART_SR(USART2);
    if (sr & (USART_SR_ORE | USART_SR_FE | USART_SR_NE | USART_SR_PE)) {
        (void)USART_DR(USART2); board_uart_errors++; return;
    }
    if (sr & USART_SR_RXNE) {
        uint32_t t = DWT_CYC, n = (rx_wr + 1u) % RXBUF;
        uint8_t c = (uint8_t)USART_DR(USART2);
        if (n == rx_rd) board_rx_overflows++;
        else { rxb[rx_wr] = c; rx_wr = n; }
        burst_byte(1u, t);
    }
}
int board_rx(void)
{
    int c;
    if (rx_rd == rx_wr) return -1;
    c = rxb[rx_rd];
    rx_rd = (rx_rd + 1u) % RXBUF;
    return c;
}
void board_tx(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        while (!(USART_SR(USART2) & USART_SR_TXE)) ;
        cm_disable_interrupts();
        USART_DR(USART2) = p[i];
        burst_byte(2u, DWT_CYC);
        cm_enable_interrupts();
    }
    while (!(USART_SR(USART2) & USART_SR_TC)) ;
}

/* ---------------------------------------------------------------- time, RNG */
static volatile uint32_t millis;
void sys_tick_handler(void) { millis++; }
uint32_t board_millis(void) { return millis; }
uint32_t board_cycles(void) { return DWT_CYC; }
double board_ms(void)
{
    static uint32_t last;
    static uint64_t hi;
    uint32_t now;
    cm_disable_interrupts();
    now = DWT_CYC;
    if (now < last) hi += 1ull << 32;   /* called at least once per wrap (25 s at 168 MHz) by the main loop */
    last = now;
    cm_enable_interrupts();
    return (double)(hi | now) / (METER_HZ / 1000.0);
}
/* Entropy source for the DRBG (rng.c): the STM32F407 RNG with the checks of RM0090 §24.3.1. The first word after
 * (re)enabling is never output, only kept for the continuous test, which fails a word equal to the previous one; a seed
 * error (SECS/SEIS) restarts the RNG, a clock error (CECS/CEIS) or a 10 ms timeout fails. Every failure returns -1
 * (the caller retries or fails closed) and counts in board_rng_errors. */
uint32_t board_rng_errors;
static uint32_t rng_prev;
static int rng_primed;
static int rng_word(uint32_t *w)
{
    uint32_t t0 = DWT_CYC;
    for (;;) {
        uint32_t sr = RNG_SR;
        if (sr & (RNG_SR_SEIS | RNG_SR_SECS)) {
            RNG_SR = sr & ~RNG_SR_SEIS;
            (void)RNG_DR;
            RNG_CR &= ~RNG_CR_RNGEN; RNG_CR |= RNG_CR_RNGEN;
            rng_primed = 0; board_rng_errors++;
            return -1;
        }
        if (sr & (RNG_SR_CEIS | RNG_SR_CECS)) { RNG_SR = sr & ~RNG_SR_CEIS; rng_primed = 0; board_rng_errors++; return -1; }
        if (sr & RNG_SR_DRDY) { *w = RNG_DR; return 0; }
        if (DWT_CYC - t0 > METER_HZ / 100u) { rng_primed = 0; board_rng_errors++; return -1; }
    }
}
int board_entropy(uint8_t *out, size_t n)
{
    while (n > 0) {
        uint32_t w;
        size_t k = n < 4 ? n : 4;
        if (!rng_primed) { if (rng_word(&rng_prev) != 0) return -1; rng_primed = 1; }
        if (rng_word(&w) != 0) return -1;
        if (w == rng_prev) { rng_primed = 0; board_rng_errors++; return -1; }
        rng_prev = w;
        memcpy(out, &w, k); out += k; n -= k;
    }
    return 0;
}

/* ---------------------------------------------------------------- heap and stack accounting */
extern char _ebss[], _stack[];
#define STACK_RESERVE (32u * 1024u)
#define STACK_LOW ((uintptr_t)_stack - STACK_RESERVE)
static char *heap_end = _ebss, *heap_peak = _ebss;
void *_sbrk(ptrdiff_t incr)
{
    char *prev = heap_end;
    if ((uintptr_t)(heap_end + incr) > STACK_LOW) { errno = ENOMEM; return (void *)-1; }
    heap_end += incr;
    if (heap_end > heap_peak) heap_peak = heap_end;
    return prev;
}
size_t board_heap_peak(void) { return (size_t)(heap_peak - _ebss); }

#ifdef MALLOC_TRACE
/* No-malloc builds link with --wrap=_malloc_r --wrap=_calloc_r: every allocation that still happens (newlib's own,
 * e.g. printf) records its caller, so the log can name what uses the heap. */
struct _reent;
void *__real__malloc_r(struct _reent *r, size_t n);
void *__real__calloc_r(struct _reent *r, size_t m, size_t n);
uint32_t board_alloc_caller[8];
uint32_t board_alloc_calls, board_alloc_bytes;
static void note(uint32_t lr, size_t n)
{
    unsigned i;
    board_alloc_calls++; board_alloc_bytes += (uint32_t)n;
    for (i = 0; i < 8 && board_alloc_caller[i] != 0 && board_alloc_caller[i] != lr; i++) ;
    if (i < 8) board_alloc_caller[i] = lr;
}
void *__wrap__malloc_r(struct _reent *r, size_t n)
{
    note((uint32_t)__builtin_return_address(0), n);
    return __real__malloc_r(r, n);
}
void *__wrap__calloc_r(struct _reent *r, size_t m, size_t n)
{
    note((uint32_t)__builtin_return_address(0) | 1u << 31, m * n);   /* bit 31 marks calloc (flash is below it) */
    return __real__calloc_r(r, m, n);
}
#endif
#define PAINT 0xA5A5A5A5u
static void paint_stack(void)
{
    volatile uint32_t *p = (volatile uint32_t *)STACK_LOW;
    uint32_t *sp;
    __asm volatile ("mov %0, sp" : "=r"(sp));
    while (p < (volatile uint32_t *)(sp - 16)) *p++ = PAINT;
}
void board_stack_repaint(void) { paint_stack(); }
size_t board_stack_peak(void)
{
    const uint32_t *p = (const uint32_t *)STACK_LOW;
    while ((uintptr_t)p < (uintptr_t)_stack && *p == PAINT) p++;
    return (size_t)((uintptr_t)_stack - (uintptr_t)p);
}
int _close(int f) { (void)f; errno = ENOSYS; return -1; }
int _fstat(int f, struct stat *s) { (void)f; s->st_mode = S_IFCHR; return 0; }
int _isatty(int f) { (void)f; return 1; }
int _lseek(int f, int o, int w) { (void)f; (void)o; (void)w; return 0; }
int _read(int f, char *p, int n) { (void)f; (void)p; (void)n; return 0; }
int _getpid(void) { return 1; }
int _kill(int p, int s) { (void)p; (void)s; errno = EINVAL; return -1; }

/* ---------------------------------------------------------------- init */
#if METER_MHZ == 24
static const struct rcc_clock_scale clk24 = {   /* pqm4's benchmark clock: HSE 8 MHz, PLL 192/8, 0 wait states */
    .pllm = 8, .plln = 192, .pllp = 8, .pllq = 4, .pllr = 0,
    .hpre = RCC_CFGR_HPRE_DIV_NONE, .ppre1 = RCC_CFGR_PPRE_DIV_2, .ppre2 = RCC_CFGR_PPRE_DIV_NONE,
    .pll_source = RCC_CFGR_PLLSRC_HSE_CLK, .voltage_scale = PWR_SCALE1,
    .flash_config = FLASH_ACR_DCEN | FLASH_ACR_ICEN | FLASH_ACR_LATENCY_0WS,
    .ahb_frequency = 24000000, .apb1_frequency = 12000000, .apb2_frequency = 24000000,
};
#endif

void board_init(void)
{
    static const char ID[] = "SEGGER RTT";
    size_t i;
#if METER_MHZ == 24
    rcc_clock_setup_pll(&clk24);
#elif METER_MHZ == 168
    rcc_clock_setup_pll(&rcc_hse_8mhz_3v3[RCC_CLOCK_3V3_168MHZ]);
#else
#error METER_MHZ must be 24 or 168
#endif
    flash_prefetch_enable();
    paint_stack();
    /* RTT */
    for (i = 0; i < 16; i++) cb.id[i] = 0;
    cb.max_up = 2; cb.max_down = 1;
    cb.up[0].name = "log"; cb.up[0].buf = log_buf; cb.up[0].size = LOGBUF; cb.up[0].wr = cb.up[0].rd = 0; cb.up[0].flags = 0;
    cb.up[1].name = "bursts"; cb.up[1].buf = ev_buf; cb.up[1].size = EVBUF; cb.up[1].wr = cb.up[1].rd = 0; cb.up[1].flags = 0;
    cb.down[0].name = "none"; cb.down[0].buf = down_buf; cb.down[0].size = sizeof down_buf; cb.down[0].wr = cb.down[0].rd = 0; cb.down[0].flags = 0;
    __asm volatile ("dmb" ::: "memory");
    for (i = 0; i < sizeof ID; i++) cb.id[i] = ID[i];
    /* cycle counter, 1 ms SysTick */
    dwt_enable_cycle_counter();
    systick_set_clocksource(STK_CSR_CLKSOURCE_AHB);
    systick_set_reload(METER_HZ / 1000u - 1u);
    systick_interrupt_enable();
    systick_counter_enable();
    /* RNG (PLL48CLK = 48 MHz in both clock settings) */
    rcc_periph_clock_enable(RCC_RNG);
    rng_enable();
    /* USART2 on PA2/PA3, 8N1 */
    rcc_periph_clock_enable(RCC_GPIOA);
    rcc_periph_clock_enable(RCC_USART2);
    gpio_mode_setup(GPIOA, GPIO_MODE_AF, GPIO_PUPD_PULLUP, GPIO2 | GPIO3);
    gpio_set_af(GPIOA, GPIO_AF7, GPIO2 | GPIO3);
    usart_set_baudrate(USART2, BAUD);
    usart_set_databits(USART2, 8);
    usart_set_stopbits(USART2, USART_STOPBITS_1);
    usart_set_parity(USART2, USART_PARITY_NONE);
    usart_set_flow_control(USART2, USART_FLOWCONTROL_NONE);
    usart_set_mode(USART2, USART_MODE_TX_RX);
    usart_enable_rx_interrupt(USART2);
    nvic_enable_irq(NVIC_USART2_IRQ);
    usart_enable(USART2);
}
