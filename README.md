# Q-HLS: a hybrid KEM-authenticated handshake for DLMS/COSEM — research artifact

This archive contains everything behind a study of authentication in **DLMS/COSEM**
(IEC 62056), the application protocol used by the large majority of the world's electricity
meters, and of **Q-HLS**, an experimental post-quantum replacement for its high-level
security (HLS) handshake.

It holds four things:

1. **A specification** of Q-HLS, a hybrid (ML-KEM + P-256) KEM-authenticated handshake that
   fits inside DLMS/COSEM's existing association machinery as an experimental authentication
   mechanism, with four size/strength profiles and two message carriages.
2. **Symbolic security models** in Tamarin — of the three existing DLMS HLS mechanisms as
   two open-source stacks implement them, and of Q-HLS — together with every proof log.
3. **Reference implementations** — Java, portable C with an OpenSSL backend, and a
   Cortex-M4 build — plus the integration that runs the handshake inside an existing
   open-source DLMS meter.
4. **Measurements** — on a real microcontroller and over a real serial line — as raw logs,
   as reports, and as CSV.

Everything here is **experimental**. Q-HLS uses provisional identifiers, is not a DLMS User
Association specification, and makes no conformance claim.

---

## Layout

| Path | What is in it |
|---|---|
| `spec/` | The Q-HLS specification (`QHLS_spec_v0.md`), the key-combiner proof, the rule-provenance table, the size calculator, and the interoperability test vectors |
| `formal/m0/` | Tamarin models of DLMS HLS mechanisms 5, 6 and 7 as implemented, 13 configurations |
| `formal/m1/` | Tamarin models of Q-HLS, 26 configurations, including the compromise and control variants |
| `formal/m2/` | Tamarin models of profile negotiation, downgrade and retry, 12 configurations |
| `formal/*/proofs/` | The prover's own output: one `.log` per configuration, with `.meta`/`.rss` cost records where they were captured |
| `impl/java/` | Java reference implementation; also the head-end used in every line experiment, and the generator of the test vectors |
| `impl/c/` | Portable C meter with an OpenSSL 3.5 backend, the DRBG, and the vector/fuzz test harness |
| `impl/gurux/` | Patches and glue that run Q-HLS inside GuruxDLMS.c |
| `impl/fw/qhls_m4/` | Cortex-M4 build: on-target replay of every vector, with cycle, stack and footprint measurement |
| `impl/fw/gurux_meter/` | The full DLMS meter on an STM32F407, speaking HDLC on a real UART |
| `impl/fw/uart_rtt_relay/` | Firmware that timestamps bytes at the meter's UART |
| `impl/tools/` | Line driver, sweep drivers, analysis and reporting scripts |
| `results/csv/` | **Every result as CSV, with headers** — start at `results/csv/INDEX.csv` |
| `results/reports/` | The same results as written reports |
| `results/raw/` | The unprocessed logs and per-frame records the reports were computed from |
| `scripts/make_csv.py` | Regenerates `results/csv/` from this archive's own reports, logs and models |
| `docs/REPRODUCE.md` | Step-by-step instructions for re-running each part |

---

## Reproducibility statement

### What was measured, and where the numbers in `results/` come from

| Result | Produced by | Depends on hardware? |
|---|---|---|
| Lemma verdicts and proof costs | Tamarin, driven by `formal/m*/run_m*.py` | No (verdicts); yes (times, memory) |
| Message and frame sizes | `spec/qhls_sizes.py`, a closed-form calculation over the wire format | No — deterministic |
| Meter cycle counts, stack and flash | `impl/fw/qhls_m4` on an STM32F407G-DISC1 | Yes |
| Key-storage variants | `impl/fw/qhls_m4`, `dk_report.py` | Yes |
| Line timing, real serial link | `impl/fw/gurux_meter` + `impl/tools/e5_board*.py` | Yes |
| Line timing, paced virtual link | `impl/tools/e5_sweep.py` (PC meter, no boards) | No boards; timing is host-dependent |
| Frame-loss sweeps | `impl/tools/e5_board_loss.py` with injected frame errors | Yes |
| Energy figures | `impl/tools/e5_energy.py` — **datasheet currents × measured times** | Derived, not metered |

### Software versions used

These are the versions the archived results were produced with. Other versions are likely to
work; none of the results were reproduced on other versions.

| Component | Version |
|---|---|
| Tamarin prover | 1.12.0 |
| Maude | 3.5.1 |
| Python | 3.14.4 (the scripts need no third-party package) |
| JDK | OpenJDK 25.0.5.1 — **25 or later is required**: ML-KEM comes from JEP 496 |
| OpenSSL | 3.5.10 (the C backend needs 3.5 or later for ML-KEM) |
| Host C compiler | GCC 15.2.0 |
| Cross compiler | `arm-none-eabi-gcc` 14.2.1 (Debian 15:14.2.rel1-1) |
| OpenOCD | as packaged in `_install/openocd` in the original tree; any build with RTT support |
| Host OS | Ubuntu 26.04.1, Linux 7.0.0 |

### Third-party source, by commit

None of it is vendored here. Fetch each at the pin below and point the build at it.

| Component | Pin | Licence | Used for |
|---|---|---|---|
| [pqm4](https://github.com/mupq/pqm4) | `1e8dc49` | Apache-2.0 / CC0 per scheme | ML-KEM-512/768 (`m4fstack`, `m4fspeed`), Keccak, fixsliced AES-256, HAL |
| libopencm3 (pqm4 submodule) | `1f3abd4` | LGPL-3.0 | STM32F4 peripheral layer |
| [P256-Cortex-M4](https://github.com/Emill/P256-Cortex-M4) (E. Lenngren) | `ecd3ec2` (2021-03-04) | MIT | P-256 keygen, ECDH, point decoding |
| [BearSSL](https://bearssl.org/) | `7bea48e` | MIT | `br_ghash_ctmul`, constant-time GHASH |
| [GuruxDLMS.c](https://github.com/gurux/GuruxDLMS.c) | `8e239a4` (9.0.2612.1401) | GPL-2.0 / commercial | The DLMS stack the integration patches |
| [Gurux.DLMS.Java](https://github.com/gurux/Gurux.DLMS.java) | as of 2026-12-15 | GPL-2.0 / commercial | Second stack read for the rule-provenance table |

`impl/gurux/c/*.patch` applies to GuruxDLMS.c at the pin above and nowhere else; at any other
commit the hunks will need rebasing.

### Hardware used

| Role | Device |
|---|---|
| Meter | STM32F407G-DISC1 (Cortex-M4F, 1 MB flash, 192 KB RAM), run at **24 MHz with 0 flash wait states** and at **168 MHz with 5 wait states and the ART accelerator** |
| Serial bridge | Raspberry Pi Pico (RP2040), USB-UART between host and the meter's USART2 |
| Debug / trace | ST-LINK on-board, SEGGER RTT over OpenOCD |
| Host | Intel Core i5-4590 (4 cores, 3.30 GHz), 15 GB RAM, 3 GB swap |

The 24 MHz / 0-wait-state setting is pqm4's benchmark configuration, chosen so the cycle
counts are comparable with published pqm4 figures rather than inflated by flash stalls.

### What is deterministic, and what is not

**Bit-for-bit reproducible, on any machine:**

- Every test vector in `spec/vectors/`. The Java reference regenerates them; the C meter and
  the Cortex-M4 build must answer each one byte-for-byte, and the harnesses fail if not.
- Every size in `results/csv/message_sizes.csv` — closed-form, no measurement.
- Every lemma **verdict** in `results/csv/formal_lemma_results.csv`.
- `results/csv/` as a whole: `scripts/make_csv.py` reads only this archive and rewrites them.

**Reproducible in value, not to the digit:**

- **Cycle counts** vary by a few tens of cycles between replays. The SysTick interrupt of the
  pqm4 HAL lands inside the measured region; `meter_cycles_by_step.csv` carries that spread
  per step. Reported figures are the **minimum over replays**.
- **Stack figures** come from pqm4's stack-painting, measured from the caller of
  `qhls_meter_handle()`. They are stable for a given build, and change with compiler version.
- **Proof times and peak memory** (`formal_proof_cost.csv`) are machine-specific. On the host
  above, the 51 configurations took **3,556 s** in total (M0 80 s, M1 3,439 s, M2 37 s) and
  peaked at **4,927 MB** of resident memory for a single configuration. Budget 8 GB of RAM
  for M1; several configurations will not finish in 6 GB.

**Not reproducible without the same hardware:**

- Everything in `results/csv/line_*.csv` and `results/raw/board/`. Line timings depend on the
  board, the bridge, the host's USB scheduling and the cable.
- Frame-loss sweeps additionally depend on a seeded error injector. The seeds are recorded
  in the sweep driver's arguments in `results/raw/board/*/`, so a rerun on the same hardware
  draws the same error pattern; the resulting times still differ in the third digit.

### Known limitations of the measurements

- **Energy is estimated, not metered.** No ammeter was available. `results/reports/energy_estimate.md`
  multiplies STM32F405/407 datasheet currents (DS8626 Rev 12, cited per table) by measured
  times. Board items — LEDs, the ST-LINK, the line interface — are not included. Treat these
  as an order-of-magnitude comparison between designs, not as a measurement.
- **One board, one host.** Every hardware figure comes from a single specimen of each device.
  Nothing here speaks to part-to-part variation.
- **The classical baseline is a reimplementation.** The HLS-GMAC comparison runs against the
  same Gurux meter and the same line, but with a head-end written here (`impl/java/src/qhls/Gmac.java`),
  not a commercial one.
- **Line rates above 19,200 Bd were not measured.** Figures quoted for higher rates elsewhere
  are projections from the measured line.
- **The symbolic models are abstractions.** They prove properties of the models, not of the
  code. `spec/rule_sources.md` records, rule by rule, which lines of which stack each
  modelling decision came from, so the abstraction can be audited rather than trusted.
- **The key-combiner argument is pen-and-paper** (`spec/combiner_proof.md`), not machine-checked,
  and its open items are listed in its §8.

### Re-running it

`docs/REPRODUCE.md` gives the commands. In short:

```sh
# 1. deterministic, no hardware, minutes
impl/java/build.sh                              # reference + regenerate spec/vectors/
make -C impl/c test                             # C meter must match the Java meter byte-for-byte
python3 -I spec/qhls_sizes.py --md              # the size tables

# 2. symbolic analysis, no hardware, ~1 hour wall, 8 GB RAM
python3 -I formal/m0/run_m0.py                  # 13 configurations
python3 -I formal/m1/run_m1.py                  # 26 configurations -- the long one
python3 -I formal/m2/run_m2.py                  # 12 configurations

# 3. rebuild every CSV from the archive's own logs and reports
python3 -I scripts/make_csv.py

# 4. hardware, needs the STM32 and the Pico -- see docs/REPRODUCE.md
```

Running `scripts/make_csv.py` on a fresh checkout must leave `results/csv/` unchanged; that is
the cheapest check that this archive is internally consistent.

### Paths in the logs

Absolute paths in the archived logs were rewritten to `<ARCHIVE>/…`, `<INSTALL_PREFIX>/…` and
`<OPENSSL_PREFIX>/…`. Nothing else in any log was altered.

---

## Not included

- **The DLMS/COSEM standard documents** (the Blue, Green and Yellow Books). They are not
  freely redistributable. `spec/rule_sources.md` cites them by clause and page.
- **Third-party source trees.** Fetch them at the pins above.
- **Build output** — object files, ELF images and linker maps.
- **A reproducer for one unreported implementation finding.** One experiment in this work
  exercised a weakness in a specific open-source stack. The maintainers and the standards
  body have not yet responded, so the captured session logs and the recomputation script for
  that experiment are held back. The underlying weakness is a property of the standardised
  mechanism and is already described in the published literature; the symbolic model of it
  (`formal/m0/proofs/mech6_n4.log` and its theory) is included, since it targets the
  mechanism rather than any product. The held-back files will be added once disclosure
  closes.

## Licence

Three licences, by what the file is. Every source file carries an SPDX line; the full
breakdown is in **`LICENSE-SUMMARY.md`**.

| Licence | Covers |
|---|---|
| **MIT** (`LICENSE`) | Everything executable — the implementations, the tools, the Tamarin theories and their runners |
| **GPL-2.0-only** (`impl/gurux/LICENSE-NOTE.md`) | `impl/gurux/` alone: patches and glue for GuruxDLMS.c, which is GPL-2.0-only or commercial |
| **CC-BY-4.0** (`LICENSE-DATA`) | Everything that is prose or data — the specification, the proofs, the vectors, the prover output, and all of `results/` |

MIT rather than Apache-2.0 deliberately: Apache-2.0 cannot be combined with GPL-2.0-only
code, and the Gurux integration needs that combination to be possible. **No patent is held
or sought on Q-HLS, and none will be asserted against implementers** — see
`LICENSE-SUMMARY.md`.

Third-party components are not included; fetch them at the commits above. Only Gurux's
licence reaches work built on this archive, and only for the parts built against it:
`impl/c/`, `impl/java/` and `impl/fw/qhls_m4/` are a complete Gurux-free implementation.
