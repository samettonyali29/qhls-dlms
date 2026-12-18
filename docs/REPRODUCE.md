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
is meaningful.

```sh
# Java reference: self-tests, then regenerate every vector in spec/vectors/
$A/impl/java/build.sh
git diff --stat spec/vectors/          # must be empty

# C meter: replay every vector, compare byte-for-byte against the Java meter
make -C $A/impl/c test

# and under the sanitizers, with mutation fuzzing
make -C $A/impl/c clean
make -C $A/impl/c CFLAGS_EXTRA=-fsanitize=address,undefined test
$A/impl/c/build/test_vectors $A/impl/c/build/vectors.txt --fuzz 2000

# the DRBG against the 720 NIST CAVP vectors
make -C $A/impl/c test_drbg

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

**What to compare.** Verdicts and step counts, against `results/csv/formal_lemma_results.csv`.
Verdicts are deterministic. Step counts are stable for a given Tamarin version and may shift
on another. Times and memory will differ.

---

## 3. Firmware measurements — STM32F407G-DISC1

Connect the board by USB (ST-LINK). For the line experiments also wire the Pico bridge:
Pico UART TX/RX to the board's PA3/PA2 (USART2), grounds common.

### 3a. Cycles, stack and footprint

The firmware Makefiles take the third-party trees as variables, defaulting to the layout of
the original tree. Point them at wherever you cloned them:

```sh
export PQM4=/path/to/pqm4  P256=/path/to/p256m4/src  BEARSSL=/path/to/bearssl/src
export GURUX=/path/to/GuruxDLMS.c            # gurux_meter only
```

```sh
cd $A/impl/fw/qhls_m4
make -C $A/impl/c build/vectors.txt          # the vectors the firmware replays
make MHZ=24                                  # m4fstack, the default ML-KEM variant
python3 -I capture.py qhls_m4_24.elf results/m4fstack_24.log
make MHZ=168 && python3 -I capture.py qhls_m4_168.elf results/m4fstack_168.log
python3 -I report.py                         # -> results/report.md

make VARIANT=m4fspeed MHZ=24                 # the speed-optimised ML-KEM variant
```

The firmware prints `done checks=<n> fails=0 ALL PASSED` when every vector replayed
correctly. **A run with any `fails` is not a measurement** — the cycle counts in that log
describe a meter that computed the wrong answer.

### 3b. Key-storage variants

```sh
make -C $A/impl/c build/dk_export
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

### 3d. Frame-loss sweeps

```sh
python3 -I $A/impl/tools/e5_board_loss.py OUT        # resumable; seeds are recorded per cell
python3 -I $A/impl/tools/e5_loss_compare.py OUT <paced-sweep-dir>
```

### 3e. Energy estimate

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
make -C $A/impl/c build/meter_server
python3 -I $A/impl/tools/e5_sweep.py OUT --rounds 5
python3 -I $A/impl/tools/e5_report.py OUT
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
make -f $A/impl/gurux/c/makefile.qhls
```

The patches apply at that commit and nowhere else. The library patch is confined to
`#ifdef DLMS_QHLS` except for one change that is needed in any case: the security-control
suite nibble is masked with `& 0x3` on the `glo-`/`ded-` paths and with `& 0x0F` on the
general-ciphering path, so a suite ID of 4 or above is misread on the masked paths. See
`spec/rule_sources.md`, rule S4.
