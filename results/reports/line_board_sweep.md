# E5 on the real line: baseline sweep across clock, baud and info length

Source: `results/raw/board/sweep1/`.

Java head-end → Pico USB-UART bridge → wires → STM32 USART2 → GuruxDLMS.c meter with the Q-HLS module on the Cortex-M4 backend. Times from the head-end (`runs.csv`, s); split at the meter's UART from the burst records (`analyze.txt`: wire = bytes × 10/baud, head-end and meter turnaround = gaps before each frame; up to the accepting frame); meter compute from the meter's log (`meter.log`, ms per Q-HLS step).

## 168MHz_19200_512

| Design | Carr. | ok/n | accept med | GET med | GET p90 | ≤ 5 s | wire | head-end turnaround | meter turnaround | meter compute (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | a | 10/10 | 2.95 | 3.02 | 3.03 | 10/10 | 2.69 | 0.22 | 0.045 | 43.7 |
| Standard | b | 10/10 | 2.91 | 2.99 | 2.99 | 10/10 | 2.66 | 0.20 | 0.045 | 43.7 |
| Compact | a | 10/10 | 2.52 | 2.60 | 2.60 | 10/10 | 2.30 | 0.18 | 0.043 | 41.4 |
| Compact | b | 10/10 | 2.51 | 2.59 | 2.60 | 10/10 | 2.28 | 0.18 | 0.042 | 41.4 |
| Light | a | 10/10 | 2.18 | 2.26 | 2.26 | 10/10 | 1.97 | 0.18 | 0.036 | 35.0 |
| Light | b | 10/10 | 2.15 | 2.22 | 2.22 | 10/10 | 1.94 | 0.17 | 0.036 | 35.0 |
| Static | a | 10/10 | 1.65 | 1.73 | 1.73 | 10/10 | 1.46 | 0.14 | 0.039 | 37.8 |
| Static | b | 10/10 | 1.62 | 1.69 | 1.69 | 10/10 | 1.44 | 0.14 | 0.039 | 37.8 |
| HLS-GMAC | - | 10/10 | 0.27 | 0.34 | 0.34 | 10/10 | - | - | - | - |

Meter: heap peak 1804 B, stack peak 8448 B (associations), UART errors 0, RX overflows 0.

## 168MHz_9600_128

| Design | Carr. | ok/n | accept med | GET med | GET p90 | ≤ 5 s | wire | head-end turnaround | meter turnaround | meter compute (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | a | 10/10 | 7.22 | 7.37 | 7.40 | 0/10 | 5.93 | 1.30 | 0.046 | 43.7 |
| Standard | b | 10/10 | 7.19 | 7.34 | 7.34 | 0/10 | 5.90 | 1.30 | 0.046 | 43.7 |
| Compact | a | 10/10 | 6.23 | 6.38 | 6.38 | 0/10 | 5.09 | 1.13 | 0.044 | 41.4 |
| Compact | b | 10/10 | 6.21 | 6.36 | 6.36 | 0/10 | 5.06 | 1.15 | 0.044 | 41.4 |
| Light | a | 10/10 | 5.29 | 5.44 | 5.44 | 0/10 | 4.32 | 0.97 | 0.037 | 35.0 |
| Light | b | 10/10 | 5.21 | 5.36 | 5.36 | 0/10 | 4.27 | 0.93 | 0.037 | 35.0 |
| Static | a | 10/10 | 3.90 | 4.05 | 4.06 | 10/10 | 3.19 | 0.68 | 0.039 | 37.8 |
| Static | b | 10/10 | 3.90 | 4.05 | 4.05 | 10/10 | 3.16 | 0.71 | 0.039 | 37.8 |
| HLS-GMAC | - | 10/10 | 0.48 | 0.63 | 0.63 | 10/10 | - | - | - | - |

Meter: heap peak 1804 B, stack peak 8448 B (associations), UART errors 0, RX overflows 0.

## 24MHz_19200_128

| Design | Carr. | ok/n | accept med | GET med | GET p90 | ≤ 5 s | wire | head-end turnaround | meter turnaround | meter compute (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | a | 10/10 | 3.87 | 3.95 | 3.96 | 10/10 | 2.96 | 0.65 | 0.277 | 261.0 |
| Standard | b | 10/10 | 3.85 | 3.93 | 3.93 | 10/10 | 2.95 | 0.65 | 0.277 | 260.9 |
| Compact | a | 10/10 | 3.35 | 3.44 | 3.44 | 10/10 | 2.54 | 0.57 | 0.261 | 247.9 |
| Compact | b | 10/10 | 3.34 | 3.43 | 3.44 | 10/10 | 2.53 | 0.57 | 0.261 | 247.8 |
| Light | a | 10/10 | 2.85 | 2.94 | 2.94 | 10/10 | 2.16 | 0.49 | 0.224 | 212.6 |
| Light | b | 10/10 | 2.82 | 2.90 | 2.90 | 10/10 | 2.13 | 0.48 | 0.224 | 212.5 |
| Static | a | 10/10 | 2.17 | 2.26 | 2.27 | 10/10 | 1.59 | 0.35 | 0.235 | 227.1 |
| Static | b | 10/10 | 2.18 | 2.26 | 2.27 | 10/10 | 1.58 | 0.38 | 0.235 | 227.1 |
| HLS-GMAC | - | 10/10 | 0.27 | 0.35 | 0.35 | 10/10 | - | - | - | - |

Meter: heap peak 1804 B, stack peak 8448 B (associations), UART errors 0, RX overflows 0.

## 24MHz_19200_512

| Design | Carr. | ok/n | accept med | GET med | GET p90 | ≤ 5 s | wire | head-end turnaround | meter turnaround | meter compute (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | a | 10/10 | 3.18 | 3.26 | 3.27 | 10/10 | 2.69 | 0.23 | 0.268 | 261.0 |
| Standard | b | 10/10 | 3.13 | 3.21 | 3.22 | 10/10 | 2.66 | 0.20 | 0.268 | 260.9 |
| Compact | a | 10/10 | 2.74 | 2.82 | 2.82 | 10/10 | 2.30 | 0.18 | 0.254 | 247.8 |
| Compact | b | 10/10 | 2.73 | 2.81 | 2.81 | 10/10 | 2.28 | 0.18 | 0.254 | 247.8 |
| Light | a | 10/10 | 2.36 | 2.45 | 2.45 | 10/10 | 1.97 | 0.18 | 0.218 | 212.6 |
| Light | b | 10/10 | 2.33 | 2.41 | 2.41 | 10/10 | 1.94 | 0.17 | 0.218 | 212.5 |
| Static | a | 10/10 | 1.84 | 1.92 | 1.93 | 10/10 | 1.46 | 0.14 | 0.232 | 227.1 |
| Static | b | 10/10 | 1.81 | 1.89 | 1.89 | 10/10 | 1.44 | 0.13 | 0.231 | 227.1 |
| HLS-GMAC | - | 10/10 | 0.28 | 0.36 | 0.36 | 10/10 | - | - | - | - |

Meter: heap peak 1804 B, stack peak 8448 B (associations), UART errors 0, RX overflows 0.

## 24MHz_9600_128

| Design | Carr. | ok/n | accept med | GET med | GET p90 | ≤ 5 s | wire | head-end turnaround | meter turnaround | meter compute (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | a | 10/10 | 7.44 | 7.59 | 7.60 | 0/10 | 5.93 | 1.29 | 0.277 | 261.0 |
| Standard | b | 10/10 | 7.41 | 7.56 | 7.56 | 0/10 | 5.90 | 1.28 | 0.277 | 260.9 |
| Compact | a | 10/10 | 6.44 | 6.59 | 6.59 | 0/10 | 5.09 | 1.13 | 0.261 | 247.8 |
| Compact | b | 10/10 | 6.41 | 6.56 | 6.56 | 0/10 | 5.06 | 1.13 | 0.261 | 247.8 |
| Light | a | 10/10 | 5.48 | 5.63 | 5.63 | 0/10 | 4.32 | 0.96 | 0.224 | 212.6 |
| Light | b | 10/10 | 5.39 | 5.54 | 5.54 | 0/10 | 4.27 | 0.93 | 0.224 | 212.5 |
| Static | a | 10/10 | 4.11 | 4.26 | 4.26 | 10/10 | 3.19 | 0.70 | 0.235 | 227.1 |
| Static | b | 10/10 | 4.09 | 4.25 | 4.25 | 10/10 | 3.16 | 0.72 | 0.235 | 227.1 |
| HLS-GMAC | - | 10/10 | 0.50 | 0.65 | 0.65 | 10/10 | - | - | - | - |

Meter: heap peak 1804 B, stack peak 8448 B (associations), UART errors 0, RX overflows 0.

## 24MHz_9600_512

| Design | Carr. | ok/n | accept med | GET med | GET p90 | ≤ 5 s | wire | head-end turnaround | meter turnaround | meter compute (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | a | 10/10 | 5.98 | 6.13 | 6.13 | 0/10 | 5.37 | 0.33 | 0.268 | 261.0 |
| Standard | b | 10/10 | 5.91 | 6.06 | 6.06 | 0/10 | 5.32 | 0.31 | 0.268 | 260.9 |
| Compact | a | 10/10 | 5.13 | 5.28 | 5.28 | 0/10 | 4.60 | 0.27 | 0.254 | 247.8 |
| Compact | b | 10/10 | 5.11 | 5.26 | 5.26 | 0/10 | 4.57 | 0.28 | 0.254 | 247.8 |
| Light | a | 10/10 | 4.43 | 4.58 | 4.58 | 10/10 | 3.93 | 0.27 | 0.218 | 212.6 |
| Light | b | 10/10 | 4.36 | 4.51 | 4.51 | 10/10 | 3.88 | 0.25 | 0.218 | 212.5 |
| Static | a | 10/10 | 3.38 | 3.53 | 3.53 | 10/10 | 2.92 | 0.21 | 0.232 | 227.1 |
| Static | b | 10/10 | 3.30 | 3.45 | 3.45 | 10/10 | 2.87 | 0.18 | 0.231 | 227.1 |
| HLS-GMAC | - | 10/10 | 0.53 | 0.68 | 0.68 | 10/10 | - | - | - | - |

Meter: heap peak 1804 B, stack peak 8448 B (associations), UART errors 0, RX overflows 0.

Analysis: dropped 1 leading burst(s) received before the first logged frame: 48 B.

