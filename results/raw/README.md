# Raw data

What the experiments actually wrote, kept as the tools left it. The curated copies, with a
title and a `Source:` line, are in [`../reports/`](../reports/); `../csv/` is generated from
those by `../../scripts/make_csv.py`.

| Path | What it holds |
|---|---|
| `board/` | The STM32 meter on a real serial line: `sweep1/` (baseline), `drbg1/` (with the meter's CTR_DRBG), `dk1/` (key-storage forms), `nomalloc1,2/` (Gurux built without malloc), `loss1/` (frame-loss sweep), and `t1,t2/`. Per run: `runs.csv`, `frames.csv`, `bursts.csv`, `meter.log`, `analyze.txt`. `t1,t2/` are two single captures with no `runs.csv`: they carry the frame and burst records `e5_analyze.py` reduces to the per-direction UART turnaround quoted in `impl/tools/e5_report.py`, and no report is built from them directly |
| `paced/` | The PC meter over a paced virtual line: `sweep1/` (whole-frame loss) and `sweep2_ber/` (fixed bit error rate), three lanes each, one meter per information-field size |
| `m4/` | The Cortex-M4 replay of every vector: one log per build and clock, plus `maps/`, the three linker maps the footprint table is computed from |

## The `.raw` files are test-meter state, including test keys

Each `paced/*/lane*/meter*/` directory holds the Gurux meter's persisted state at the end of
the run: `settings.raw` (the object model), two OBIS profile buffers, and **`security.raw`**.

`security.raw` is 56 bytes: three 16-byte DLMS keys — the published DLMS default
(`00 01 02 … 0f`), one generated per meter instance, and ASCII `1111111111111111` — followed
by a frame counter. These are bench keys for a simple-server example meter on a desk,
generated fresh at each provisioning (hence eleven distinct values across the eighteen dumps).
They protect nothing, and no real device, network or account appears anywhere in this work.

A secret scanner will flag them, because a scanner cannot tell a test key from a real one.
This note is the answer: they are test keys, by construction and by purpose.
