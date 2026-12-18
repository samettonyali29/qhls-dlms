# qhls_m4: the Q-HLS meter module on the STM32F407 (Cortex-M4)

On-target known-answer test and benchmark of the unchanged meter state machine (`impl/c/src/qhls.c`,
`sha256.c`) on a Cortex-M4 crypto backend. Results: `results/reports/meter_cycles.md` (raw logs in
`results/raw/m4/`); summary in spec §13.4.

| File | Role |
|---|---|
| `qhls_crypto_m4.c` | `qhls_crypto.h` for the M4; per-primitive cycle accounting (`qhls_m4_prof.h`) |
| `mlkem_wrap.c` | pqm4 ML-KEM as `qc_mlkem{512,768}_{keygen,encaps,decaps}` (FIPS 203 internal interface, keys in seed form) |
| `main.c` | self-tests, vector replay (timed, stack-sprayed, split by primitive), primitive timings |
| `vectors.S` | embeds `impl/c/build/vectors.txt` (make it with `make -C impl/c build/vectors.txt`) |
| `capture.py` | flashes through the ST-LINK (OpenOCD) and reads the report from USART2 through the Pico probe |
| `report.py` | logs + linker map → a cycles report; this archive's copy is `results/reports/meter_cycles.md` |

Third-party code (built in place, not copied):

| Library | Make variable (default) | Version | Licence | Used for |
|---|---|---|---|---|
| [pqm4](https://github.com/mupq/pqm4) | `PQM4` (`pqm4/`) | 1e8dc49 | Apache-2.0 / CC0 (per scheme) | ML-KEM-512/768 `m4fstack` (or `m4fspeed`), Keccak, fixsliced AES-256, HAL, libopencm3 |
| [P256-Cortex-M4](https://github.com/Emill/P256-Cortex-M4) (E. Lenngren) | `P256` | ecd3ec2 (2021-03-04) | MIT | P-256 key generation, ECDH, point decoding (V1) |
| [BearSSL](https://bearssl.org/) | `BEARSSL` | 7bea48e | MIT | `br_ghash_ctmul` (constant-time GHASH) |

pqm4's `kem.c` is `#include`d by `mlkem_wrap.c` (its derandomised functions are `static`). Each parameter set is
`ld -r` linked and `objcopy --keep-global-symbol` leaves only the three wrappers global, so both sets coexist.

None of the three is in this archive. Fetch each at the pin above and point the Make variable at it,
e.g. `make PQM4=/path/to/pqm4 P256=/path/to/P256-Cortex-M4 BEARSSL=/path/to/BearSSL/src`.
`capture.py` finds the Pico debug probe by its USB id (`$QHLS_PICO` overrides) and runs `openocd`
from `PATH` (`$QHLS_OPENOCD` overrides).

```sh
make -C ../../c build/vectors.txt
make                                   # qhls_m4_24.elf (24 MHz, 0 WS) and qhls_m4_168.elf (168 MHz); VARIANT=m4fspeed optional
python3 -I capture.py qhls_m4_24.elf results/m4fstack_24.log
python3 -I capture.py qhls_m4_168.elf results/m4fstack_168.log
python3 -I report.py results/report.md results/m4fstack_24.log results/m4fstack_168.log --map build/m4fstack/qhls_m4_24.map
```

USART2 runs at 115200 Bd (PA2 → Pico GP5). A full run (3 replays of 34 cases + primitives) takes about 1 min.
Flashing replaces the UART relay (`../uart_rtt_relay`); reflash `relay9600.elf`/`relay19200.elf` for HDLC runs.

Output lines:
- `apdu REP CASE IDX IN_B OUT_B CYCLES STACK_B [prim=cycles:calls ...] match|DIFF`
- `bundle NAME K ok CYCLES STACK_B [prim ...]`
- `case REP CASE LAST_FAIL ok|FAIL`
- `prim NAME 10 MIN MAX AVG STACK_B ok`
- `done checks=N fails=N ALL PASSED|FAILED`

Stack figures come from pqm4's stack spraying, measured from the caller of `qhls_meter_handle()`.
Cycles come from the DWT cycle counter. The SysTick interrupt of the pqm4 HAL adds up to ~35 cycles, visible as the spread between replays.
