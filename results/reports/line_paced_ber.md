# E5 on the paced line: fixed bit error rate instead of whole-frame loss (PC meter)

Source: `results/raw/paced/sweep2_ber/`. Compare with `line_paced_sweep.md` (same line, frame loss).

This sweep used 128 B and 512 B information fields only. The harness still creates a lane
directory per size, so `lane{0,1,2}/meter256/` exists with an empty `meter.log`: that lane
was never driven. Nothing is missing.

## Time to accept and to the first protected GET (paced line)

| Design | Car. | Baud | Info | FER | n | ok | accept med | accept p90 | GET med | GET p90 | GET max | ≤5 s (95 % CI) | ≤30 s (95 % CI) | retx/assoc | restarts |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Standard | a | 9600 | 128 | 4.6e-05 | 30 | 30 | 7.54 | 9.71 | 7.71 | 10.35 | 12.93 | 0/30 (0.00–0.12) | 30/30 (0.88–1.00) | 2.9 | 0 |
| Compact | a | 9600 | 128 | 4.6e-05 | 30 | 30 | 6.64 | 7.51 | 6.77 | 7.70 | 9.17 | 0/30 (0.00–0.12) | 30/30 (0.88–1.00) | 1.7 | 0 |
| Static | a | 9600 | 128 | 4.6e-05 | 30 | 30 | 4.06 | 5.54 | 4.19 | 5.85 | 7.61 | 23/30 (0.58–0.90) | 30/30 (0.88–1.00) | 1.7 | 0 |
| HLS-GMAC | - | 9600 | 128 | 4.6e-05 | 30 | 30 | 0.42 | 0.42 | 0.54 | 0.55 | 1.99 | 30/30 (0.88–1.00) | 30/30 (0.88–1.00) | 0.2 | 0 |
| Standard | a | 9600 | 512 | 4.6e-05 | 30 | 30 | 8.35 | 11.35 | 8.47 | 11.50 | 13.04 | 0/30 (0.00–0.12) | 30/30 (0.88–1.00) | 2.3 | 0 |
| Compact | a | 9600 | 512 | 4.6e-05 | 30 | 30 | 7.13 | 10.77 | 7.26 | 10.89 | 14.99 | 8/30 (0.12–0.46) | 30/30 (0.88–1.00) | 1.9 | 1 |
| Static | a | 9600 | 512 | 4.6e-05 | 30 | 30 | 4.11 | 5.91 | 4.24 | 6.04 | 8.11 | 21/30 (0.51–0.85) | 30/30 (0.88–1.00) | 1.2 | 0 |
| HLS-GMAC | - | 9600 | 512 | 4.6e-05 | 30 | 30 | 0.45 | 1.62 | 0.57 | 1.74 | 2.80 | 30/30 (0.88–1.00) | 30/30 (0.88–1.00) | 0.4 | 0 |
| Standard | a | 19200 | 128 | 4.6e-05 | 30 | 30 | 4.31 | 5.04 | 4.38 | 5.10 | 5.63 | 21/30 (0.51–0.85) | 30/30 (0.88–1.00) | 2.0 | 0 |
| Compact | a | 19200 | 128 | 4.6e-05 | 30 | 30 | 3.88 | 5.18 | 3.94 | 5.30 | 6.40 | 26/30 (0.69–0.96) | 30/30 (0.88–1.00) | 2.1 | 0 |
| Static | a | 19200 | 128 | 4.6e-05 | 30 | 30 | 2.32 | 3.02 | 2.39 | 3.08 | 4.28 | 30/30 (0.88–1.00) | 30/30 (0.88–1.00) | 1.2 | 0 |
| HLS-GMAC | - | 19200 | 128 | 4.6e-05 | 30 | 30 | 0.21 | 0.22 | 0.28 | 0.36 | 1.52 | 30/30 (0.88–1.00) | 30/30 (0.88–1.00) | 0.1 | 0 |
| Standard | a | 19200 | 512 | 4.6e-05 | 30 | 30 | 4.41 | 5.40 | 4.47 | 5.46 | 6.38 | 22/30 (0.54–0.88) | 30/30 (0.88–1.00) | 1.8 | 0 |
| Compact | a | 19200 | 512 | 4.6e-05 | 30 | 30 | 3.84 | 5.69 | 3.90 | 5.76 | 7.76 | 20/30 (0.47–0.83) | 30/30 (0.88–1.00) | 2.0 | 0 |
| Static | a | 19200 | 512 | 4.6e-05 | 30 | 30 | 2.46 | 4.69 | 2.53 | 4.75 | 5.78 | 28/30 (0.78–0.99) | 30/30 (0.88–1.00) | 1.3 | 0 |
| HLS-GMAC | - | 19200 | 512 | 4.6e-05 | 30 | 30 | 0.23 | 0.84 | 0.29 | 1.10 | 1.14 | 30/30 (0.88–1.00) | 30/30 (0.88–1.00) | 0.2 | 0 |

## Peak reassembly buffer (largest APDU incl. LLC, loss-free) and window-7 model

Window-7 model: same I-frames; a message of n frames needs ⌈n/7⌉ − 1 RR polls instead of n − 1, and the direction changes drop with them. Saving = saved RR wire time + saved direction changes × turnaround, with the paced-line turnaround (measured here) or the real-UART turnaround. Model, not measured.

| Design | Car. | Baud | Info | max APDU C→S | max APDU S→C | changes w1 → w7 | τ paced ms | accept w1 (meas.) | accept w7, τ paced | w7 saving, τ UART |
|---|---|---|---|---|---|---|---|---|---|---|
