# E5 on the real line: the meter's own CTR_DRBG supplying all randomness

Source: `results/raw/board/drbg1/`. Compare with `line_board_sweep.md`: the same line and the same tools, measured before the
meter's DRBG existed, when the meter drew its random bytes straight from the STM32 RNG.
Both meters generate their own randomness on the board; the host supplies none.

Java head-end → Pico USB-UART bridge → wires → STM32 USART2 → GuruxDLMS.c meter with the Q-HLS module on the Cortex-M4 backend. Times from the head-end (`runs.csv`, s); split at the meter's UART from the burst records (`analyze.txt`: wire = bytes × 10/baud, head-end and meter turnaround = gaps before each frame; up to the accepting frame); meter compute from the meter's log (`meter.log`, ms per Q-HLS step).

## 24MHz_9600_512

| Design | Carr. | ok/n | accept med | GET med | GET p90 | ≤ 5 s | wire | head-end turnaround | meter turnaround | meter compute (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | a | 10/10 | 5.98 | 6.13 | 6.13 | 0/10 | 5.37 | 0.33 | 0.272 | 264.6 |
| Standard | b | 10/10 | 5.91 | 6.06 | 6.06 | 0/10 | 5.32 | 0.31 | 0.272 | 264.6 |
| Compact | a | 10/10 | 5.13 | 5.28 | 5.28 | 0/10 | 4.60 | 0.26 | 0.258 | 251.5 |
| Compact | b | 10/10 | 5.11 | 5.26 | 5.26 | 0/10 | 4.57 | 0.28 | 0.258 | 251.4 |
| Light | a | 10/10 | 4.43 | 4.58 | 4.58 | 10/10 | 3.93 | 0.27 | 0.222 | 216.2 |
| Light | b | 10/10 | 4.36 | 4.51 | 4.51 | 10/10 | 3.88 | 0.25 | 0.222 | 216.2 |
| Static | a | 10/10 | 3.38 | 3.53 | 3.53 | 10/10 | 2.92 | 0.21 | 0.234 | 229.8 |
| Static | b | 10/10 | 3.30 | 3.45 | 3.45 | 10/10 | 2.87 | 0.17 | 0.234 | 229.8 |
| HLS-GMAC | - | 10/10 | 0.53 | 0.68 | 0.68 | 10/10 | - | - | - | - |

Meter: heap peak 1716 B, stack peak 8448 B (associations), UART errors 0, RX overflows 0.

