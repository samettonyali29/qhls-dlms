# Reproducing the results

Four stages, in increasing order of what they need. Stage 1 and 2 need no hardware. Read the
reproducibility statement in `README.md` first: it says which numbers are deterministic and
which are not.

Throughout, `$A` is this archive's root. The scripts are run with `python3 -I` so that no
module is picked up from the working directory.

---

## 0. Prerequisites

```sh
# host toolchain
python3 --version          # 3.11 or later
java -version              # JDK 25 or later -- required, ML-KEM arrives in JEP 496
openssl version            # 3.5 or later -- required, ML-KEM in EVP
gcc --version

# for the firmware
arm-none-eabi-gcc --version
openocd --version          # needs RTT support

# for the symbolic analysis
tamarin-prover --version   # 1.12.0, with Maude 3.5.1 on PATH
```

Fetch the third-party sources at the pins in `README.md`:

```sh
git clone https://github.com/mupq/pqm4 && git -C pqm4 checkout 1e8dc49
git -C pqm4 submodule update --init --recursive
git clone https://github.com/Emill/P256-Cortex-M4 p256m4 && git -C p256m4 checkout ecd3ec2
git clone https://www.bearssl.org/git/BearSSL bearssl && git -C bearssl checkout 7bea48e
git clone https://github.com/gurux/GuruxDLMS.c && git -C GuruxDLMS.c checkout 8e239a4
```

---

## 1. Deterministic checks — no hardware, a few minutes

These must give identical bytes on any machine. If any of them fails, stop: nothing later
is meaningful. [`spec/vectors/README.md`](../spec/vectors/README.md) says what each vector
file holds and which spec version produced it. Run against this archive on the machine that produced it, they give:

```
35 cases, 618 checks, ALL PASSED        (seed key storage)
35 cases, 653 checks, ALL PASSED        (--dk ram)
35 cases, 618 checks, ALL PASSED        (--dk flash)
35 cases, 618 checks, ALL PASSED        (--dk flashcheck)
CAVP CTR_DRBG AES-256 df: 720/720 vectors match
ALL PASSED: 735 checks, 0 failed
```

and `impl/java/build.sh` rewrites `spec/vectors/` byte-identically to the copies shipped here.

The C Makefile looks for OpenSSL at `../../_install/openssl-3.5.10`, the layout of the tree
this archive was cut from. **Point `OSSL` at your own OpenSSL 3.5 prefix**, or the build will
not find `<openssl/evp.h>`:

```sh
export OSSL=/path/to/openssl-3.5      # must be 3.5 or later: ML-KEM in EVP
```

```sh
# Java reference: self-tests, then regenerate every vector in spec/vectors/
$A/impl/java/build.sh
git diff --stat spec/vectors/          # must be empty

# C meter: replay every vector, compare byte-for-byte against the Java meter
make -C $A/impl/c OSSL=$OSSL test

# `make test` also runs the DRBG against the 720 NIST CAVP vectors in
# spec/vectors/ctr_drbg_aes256_df.txt; there is no separate target.

# and under the sanitizers, with mutation fuzzing. CFLAGS is `?=` in the Makefile, so pass
# the whole flag set -- there is no CFLAGS_EXTRA, and -Werror is dropped because the
# sanitizers warn.
make -C $A/impl/c clean
make -C $A/impl/c OSSL=$OSSL CFLAGS="-std=c99 -O2 -g -Wall -Wextra -pedantic -fsanitize=address,undefined" test
$A/impl/c/build/test_vectors $A/impl/c/build/vectors.txt --fuzz 2000

# an independent check of the vectors, without any of our own code:
#   ML-KEM from the OpenSSL CLI, P-256 in plain Python, hashes from the stdlib
python3 -I $A/impl/tools/check_vectors.py <OPENSSL_PREFIX> \
        $A/spec/vectors/qhls_v0_0*.json $A/spec/vectors/qhls_v0_retry_b.json

# sizes: closed-form, no measurement
python3 -I $A/spec/qhls_sizes.py --md
python3 -I $A/spec/qhls_sizes.py --per-message
```

---

## 2. Symbolic analysis — no hardware, about an hour, 8 GB RAM

The runners look for `tamarin-prover` in `$TAMARIN_BIN`, then beside the archive, then on
`PATH`. Set `TAMARIN_BIN` if yours lives somewhere else.

```sh
python3 -I $A/formal/m0/run_m0.py --list     # the 13 configurations
python3 -I $A/formal/m0/run_m0.py            # all of them
python3 -I $A/formal/m2/run_m2.py            # 12 configurations
python3 -I $A/formal/m1/run_m1.py            # 26 configurations -- the long one
```

Each run writes `proofs/<name>.log`, and for M1 a `.meta` with wall time and peak RSS. To
rebuild the summary tables from logs you already have, without re-proving:

```sh
python3 -I $A/formal/m1/run_m1.py --table $(python3 -I $A/formal/m1/run_m1.py --list)
```

**Memory.** M1's heaviest configuration peaked at 4,927 MB here. `run_m1.py` passes
`+RTS -M6G -RTS`; several configurations do not finish inside 6 GB on a smaller machine.
Raise the cap, or give the machine swap, before concluding that a lemma does not terminate.

**Two configurations cannot be re-run.** `kem_branch` and `nodh` are reduced probe
theories from the early feasibility work (theories `QHLS_M1_KemBranch` and
`QHLS_M1_Spike_NoDH`). They were superseded by the branch variants in `variants/` and the
theory files no longer exist; only their logs survive, in `proofs/`. They are 2 of the 51
configurations. `run_m1.py` declares the other 24 M1 configurations, so a full re-run
reproduces 49 of 51.

Three further logs in `proofs/` record runs that produced no lemma output, and are kept
because a failure is a result: `m1/dh_branch.log` and `m1/full.log` are empty because those
spike runs hit the timeout — their `.err` files end `Command exited with non-zero status
124`, which is why M1 was split into branch theories in the first place — and
`m0/repair.log` holds only the command line of an interrupted run.

**What to compare.** Verdicts and step counts, against `results/csv/formal_lemma_results.csv`.
Verdicts are deterministic. Step counts are stable for a given Tamarin version and may shift
on another. Times and memory will differ.

---

## 3. Firmware measurements — STM32F407G-DISC1

Connect the board by USB (ST-LINK). For the line experiments also wire the Pico bridge:
Pico UART TX/RX to the board's PA3/PA2 (USART2), grounds common.

Nothing here is pinned to one machine. The tools take these environment variables; each
falls back to the layout this archive was cut from, and says what is missing if it is not
there:

| Variable | What it points at |
|---|---|
| `QHLS_PICO` | The Pico debug probe's serial device. Unset, the tools pick the one matching `usb-Raspberry_Pi_Debugprobe*-if01`, so any probe works |
| `QHLS_OPENOCD` | The `openocd` binary. Unset, whatever is on `PATH` |
| `QHLS_KEYS` | The Q-HLS key file, made by `impl/tools/provision_test_keys.py` |
| `QHLS_GMAC` | The HLS-GMAC key file (`BK:AK:ST_C`, from the meter's start-up print) |
| `QHLS_GURUX_SERVER` | Your `GuruxDLMSSimpleServerExample` directory, patched and built |
| `TAMARIN_BIN` | The directory holding `tamarin-prover` (stage 2). Unset, the pinned build beside the archive, then `PATH` |

The Makefiles take `PQM4`, `P256`, `BEARSSL`, `GURUX` and `OSSL` the same way.

### 3a. Cycles, stack and footprint

*Reproduces* [`results/reports/meter_cycles.md`](../results/reports/meter_cycles.md) and, with
`VARIANT=m4fspeed`, [`meter_cycles_m4fspeed.md`](../results/reports/meter_cycles_m4fspeed.md).

The firmware Makefiles take the third-party trees as variables, defaulting to the layout of
the original tree. Point them at wherever you cloned them:

```sh
export PQM4=/path/to/pqm4  P256=/path/to/p256m4/src  BEARSSL=/path/to/bearssl/src
export GURUX=/path/to/GuruxDLMS.c            # gurux_meter only
```

```sh
cd $A/impl/fw/qhls_m4
make -C $A/impl/c build/vectors.txt          # the vectors the firmware replays
make                                         # both ELFs: qhls_m4_24.elf and qhls_m4_168.elf
python3 -I capture.py qhls_m4_24.elf results/m4fstack_24.log
python3 -I capture.py qhls_m4_168.elf results/m4fstack_168.log
python3 -I report.py                         # -> results/report.md

make VARIANT=m4fspeed                        # the speed-optimised ML-KEM variant
```

The firmware prints `done checks=<n> fails=0 ALL PASSED` when every vector replayed
correctly. **A run with any `fails` is not a measurement** — the cycle counts in that log
describe a meter that computed the wrong answer.

### 3b. Key-storage variants

*Reproduces* [`results/reports/key_storage.md`](../results/reports/key_storage.md).

```sh
make -C $A/impl/c OSSL=$OSSL build/dk_export
$A/impl/c/build/dk_export <keyfile> dk512.bin dk768.bin
python3 -I dk_report.py                      # -> results/keystore.md
```

### 3c. The whole meter on the board, over a real line

```sh
cd $A/impl/fw/gurux_meter
make MHZ=24 BAUD=9600 INFO=128
./start.sh gurux_meter_24_9600_128.elf OUT    # flash, then OpenOCD with RTT

python3 -I $A/impl/tools/hdlc_line.py board --listen 4071 --uart <pico-tty> --baud 9600 \
        --rtt 9090 --meter-log OUT/meter.log --rtt-bursts 9091 \
        --bursts OUT/bursts.csv --log OUT/frames.csv &

java -cp $A/impl/java/out qhls.HdlcRun <keyfile> 4071 1 \
        --profiles 01,02,03,04,G --carriages a,b --baud 9600 --gmac <BK:AK:STC>

python3 -I $A/impl/tools/e5_analyze.py OUT/frames.csv OUT/bursts.csv 9600 24e6
```

Or the whole sweep, which builds, flashes and runs each configuration in turn:

```sh
python3 -I $A/impl/tools/e5_board.py OUT --rounds 10 --configs 24:9600:128,168:19200:512
python3 -I $A/impl/tools/e5_board_report.py OUT      # -> report.md
```

*Reproduces* [`results/reports/line_board_drbg.md`](../results/reports/line_board_drbg.md).

**Not** [`line_board_sweep.md`](../results/reports/line_board_sweep.md), despite the same
commands. That baseline was measured before the meter had a DRBG, when it drew random bytes
straight from the STM32 RNG. The DRBG is not a build option — `rng.c` routes all meter
randomness through it unconditionally — so a run today gives the DRBG figures. The two differ
by about 3.6 ms of meter compute per association (spec §14); the baseline cannot be
reproduced from this archive.

### 3d. Frame-loss sweeps

*Reproduces* [`results/reports/line_board_loss.md`](../results/reports/line_board_loss.md) and,
from the second command, [`line_board_loss_vs_paced.md`](../results/reports/line_board_loss_vs_paced.md).

```sh
python3 -I $A/impl/tools/e5_board_loss.py OUT        # resumable; seeds are recorded per cell
python3 -I $A/impl/tools/e5_loss_compare.py OUT <paced-sweep-dir>
```

### 3e. Energy estimate

*Reproduces* [`results/reports/energy_estimate.md`](../results/reports/energy_estimate.md).

```sh
python3 -I $A/impl/tools/e5_energy.py OUT            # datasheet currents x measured times
```

This is a calculation over the timing data, not a measurement. See the limitations in
`README.md`.

---

## 4. Without the boards: the paced virtual line

Every line experiment also runs against the PC meter over a virtual serial line that
reproduces a given baud rate, and can inject frame errors. No hardware is needed, but the
timings are then host-dependent and are not comparable with the board figures.

```sh
make -C $A/impl/c OSSL=$OSSL build/meter_server
python3 -I $A/impl/tools/e5_sweep.py OUT --lanes 3 --reps 30 --reps0 5   # whole-frame loss
python3 -I $A/impl/tools/e5_report.py OUT
```

*Reproduces* [`results/reports/line_paced_sweep.md`](../results/reports/line_paced_sweep.md).
For a fixed bit error rate instead of whole-frame loss, which gives
[`line_paced_ber.md`](../results/reports/line_paced_ber.md):

```sh
python3 -I $A/impl/tools/e5_sweep.py OUT_BER --lanes 3 --reps 30 --ber 4.6e-5
python3 -I $A/impl/tools/e5_report.py OUT_BER
```

---

## 5. Rebuilding the CSVs

```sh
python3 -I $A/scripts/make_csv.py
```

It reads only `results/reports/`, `results/raw/`, `formal/` and `spec/qhls_sizes.py`, and
rewrites `results/csv/`. On an unmodified archive the output is byte-identical to what is
already there — `git diff --stat results/csv/` should be empty. The script exits non-zero if
a report's table has gained or lost a column, so a stale CSV cannot be produced silently.

---

## 6. The Gurux integration

```sh
cd GuruxDLMS.c && git checkout 8e239a4
git apply $A/impl/gurux/c/gurux-c-lib-qhls.patch
git apply $A/impl/gurux/c/gurux-c-simple-server.patch

# the patched main.c includes qhls_glue.h; neither patch adds it
cp $A/impl/gurux/c/qhls_glue.c $A/impl/gurux/c/qhls_glue.h GuruxDLMSSimpleServerExample/src/

# the library, then the example (run from inside it, so src/*.c resolve)
make -C development OBJDIR=obj_qhls BINDIR=lib_qhls \
     CFLAGS='-g -std=c90 -pedantic-errors -Wall -Wextra -fPIC -DDLMS_SECURE_RANDOM_GENERATOR -DDLMS_QHLS'
make -C GuruxDLMSSimpleServerExample -f $A/impl/gurux/c/makefile.qhls OSSL=$OSSL
```

The patches apply at that commit and nowhere else. The library patch is confined to
`#ifdef DLMS_QHLS` except for one change that is needed in any case: the security-control
suite nibble is masked with `& 0x3` on the `glo-`/`ded-` paths and with `& 0x0F` on the
general-ciphering path, so a suite ID of 4 or above is misread on the masked paths. See
`spec/rule_sources.md`, rule S4.
