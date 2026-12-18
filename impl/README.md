# Q-HLS implementations

Reference code for `spec/QHLS_spec_v0.md` (v0.2).

| Path | What |
|---|---|
| `java/src/qhls/` | Java reference: blob codec (§5), DLMS carriage (§6), transcript (§7), key schedule (§8), meter and head-end state machines (§9), negotiation and retry (§10), ded- protection (§11), erasure (§12). JDK 25 only: ML-KEM via JEP 496, P-256 ECDH, AES-GCM, HMAC. |
| `java/build.sh` | Compiles and runs `qhls.Vectors`: self-tests, the positive vectors for every profile and carriage, the retry vector and the negative vectors, written to `spec/vectors/`. Exits non-zero if any check fails. |
| `c/src/qhls.c`, `qhls.h` | C meter (S): the §9.2 state machine, strict parsing straight from the input buffer, msg4 written in place, no dynamic allocation. Check names and every response byte mirror the Java meter. |
| `c/src/sha256.c` | Portable SHA-256 / HMAC / HKDF (cloneable transcript state), `qh_memzero` for §12.3 erasure. |
| `c/src/qhls_crypto.h`, `qhls_crypto_openssl.c` | Crypto backend interface (ML-KEM in seed form, P-256, AES-256-GCM) and its OpenSSL 3.5.10 EVP implementation. The STM32 build will supply another backend. |
| `c/test/test_vectors.c` | Replays every vector through the C meter; responses must equal the Java meter's byte for byte; final state and failed check must match. `--fuzz N` adds mutation fuzzing. |
| `c/test/meter_server.c` | C meter over TCP with the DLMS wrapper (wPorts = SAP_C, LDA_S), real randomness. |
| `java/src/qhls/Interop.java` | Java head-end client for `meter_server`: every profile in both carriages, a protected GET, timings. |
| `c/src/qhls_keyfile.c` | Loads the TEST key file (length-checked); shared by `meter_server` and the Gurux glue. |
| `java/src/qhls/HostChecks.java` | Wire-level checks of a host-stack meter after association: object reads, IC replay, forged tag, unciphered request. |
| `gurux/c/` | Gurux C integration (spec §14): library patch, simple-server patch, `qhls_glue.c/.h`, `makefile.qhls`. Base: GuruxDLMS.c commit `8e239a4` (9.0.2612.1401). The simple-server patch also carries the earlier N4 test hunk (`N4_HLS6`). |
| `java/src/qhls/Hdlc.java`, `HdlcRun.java` | HDLC client (window 1): SNRM with the information-field proposal, segmentation, RR polling, DISC; a response deadline per frame (own wire time + longest reply + slack), frames with a bad HCS/FCS dropped, up to 3 resends. The E5 run driver adds association restarts and the HLS-GMAC design `G`, and records time to accept and to the first protected GET, frames, bytes, retransmissions. |
| `java/src/qhls/Gmac.java` | Classical baseline head-end: HLS-GMAC (mechanism 5, suite 0) with glo-ciphered initiate, reply_to_HLS_authentication and GET; the meter's f(CtoS) is verified. |
| `tools/hdlc_line.py` | HDLC line between head-end and meter: `direct`, `paced` (virtual serial line at a given baud, with frame errors: `--fer`, `--ber`, or `--hit C:k,S:k`; a hit frame keeps its wire time and fails the FCS check) or `uart` (Pico UART → STM32 relay → RTT). Logs every frame. |
| `tools/e5_*.py` | **E5** is the serial-line experiment: a full Q-HLS association, and then the first protected GET, carried over a 9,600 or 19,200 Bd HDLC link — on a paced virtual line with a PC meter, and on a real line with the STM32 meter. The tools below run it, inject frame loss or bit errors, and reduce the captures. |
| `tools/e5_sweep.py`, `tools/e5_report.py` | E5 sweep in parallel lanes (each with Gurux meters at 128/256/512 B) and its report: times, success within 5 s / 30 s with Clopper–Pearson intervals, retransmissions, peak buffer, window-7 model. |
| `tools/e5_analyze.py` | Matches frames to the relay's UART bursts and splits each association into wire time, head-end turnaround and meter turnaround, timed at the meter's UART. |
| `c/src/qhls_drbg.c`, `c/test/test_drbg.c`, `c/test/drbg_kat.c`, `tools/drbg_vectors.py` | The meter DRBG: CTR_DRBG AES-256 with the derivation function (SP 800-90A), no heap, over `qc_aes256_*`. Tested against the 720 NIST CAVP vectors extracted from OpenSSL 3.5.10's `evprand.txt` into `spec/vectors/ctr_drbg_aes256_df.txt` (x86: `make test`; STM32: `fw/qhls_m4`). |
| `fw/gurux_meter/` | The Gurux Q-HLS meter on the STM32F407: HDLC on USART2 (replaces the relay), Q-HLS on the M4 backend, HLS-GMAC on SAP 1. RTT 0 = meter log, RTT 1 = UART bursts (relay format). `start.sh` flashes and starts OpenOCD; `footprint.py` gives flash/RAM by component. |
| `tools/e5_board.py`, `tools/e5_board_report.py` | E5 sweep against the board meter (per MHz:baud:info: build, flash, run every design, split times at the meter UART) and its report. `--dk seed|ram|flash|flashcheck` selects the key-storage build. `--nomalloc` builds Gurux without malloc (spec §14). `hdlc_line.py board` is the line tool for this setup; it also injects frame errors (`--fer/--ber/--hit`). |
| `tools/e5_energy.py` | Energy estimate per association from the board runs: datasheet currents (DS8626 Rev 12, cited per table) × times from the UART burst records; scenarios polling / sleep between bytes / compute increment. |
| `tools/e5_board_loss.py`, `tools/e5_loss_compare.py` | Frame-loss sweep on the real line with the board meter (the paced sweep's cells, seeds and head-end options; resumable) and the paired comparison with the paced sweep. |
| `fw/qhls_m4/` | STM32F407 build of the meter module: Cortex-M4 crypto backend (pqm4 ML-KEM, P256-Cortex-M4, pqm4 AES + BearSSL GHASH), on-target replay of all vectors, cycles/stack/footprint (spec §13.4). The replay also runs in the three expanded key-storage forms; `dk_report.py` summarises them (`results/reports/key_storage.md`, spec §13.8). |
| `c/test/dk_export.c` | Writes the meter's static ML-KEM keys from a TEST key file in expanded form (`dk512.bin`, `dk768.bin`) for the flash key-storage variant, and checks that the seed, RAM-cache and expanded parses agree (spec §4.3, §13.8). |
| `fw/uart_rtt_relay/` | STM32F407 firmware: USART2 ↔ RTT channel 0 byte relay, UART burst timestamps (cycle counter) on RTT channel 1. |
| `tools/vec2flat.py` | Flattens the JSON vectors for the C test. |
| `tools/provision_test_keys.py` | Random **test** keys for the interop run. |
| `tools/CheckHlsGmac.java` | Standalone check of the HLS-GMAC pass-3/pass-4 values against a capture, independent of both Gurux stacks (`java impl/tools/CheckHlsGmac.java`). Evidence for rule H5 in `spec/rule_sources.md`. |
| `tools/check_vectors.py` | Independent check of the vector files without the Java code: ML-KEM with the OpenSSL 3.5.10 CLI, P-256 in plain Python, SHA-256/HMAC/HKDF from the Python standard library. |

```sh
impl/java/build.sh                         # Java reference, self-tests, vectors
python3 -I impl/tools/check_vectors.py "$PWD/_install/openssl-3.5.10" spec/vectors/qhls_v0_0*.json spec/vectors/qhls_v0_retry_b.json
make -C impl/c test                        # C meter against all vectors
impl/c/build/test_vectors impl/c/build/vectors.txt --fuzz 2000   # build with -fsanitize=address,undefined for the fuzz run
# live interop (test keys):
python3 -I impl/tools/provision_test_keys.py work/test_keys.txt
impl/c/build/meter_server work/test_keys.txt 4063 40 &
java -cp impl/java/out qhls.Interop work/test_keys.txt 4063 5
```

**Results, 16 Dec 2026.**
- Java: 218 internal checks pass; the independent Python/OpenSSL check passes 215 checks.
- C meter: 34 cases (9 positive, 25 negative), 583 checks, every response byte-identical to the Java meter, including the AES-GCM protected GET. Clean under ASan/UBSan, and 18,000 mutated APDUs (2,000 per positive case, at every handshake step) gave no memory error and always a well-formed response.
- Live interop, Java head-end ↔ C meter over TCP, real randomness: 40/40 associations with a protected read (4 profiles × 2 carriages × 5). Standard (a) puts 4,845 handshake APDU bytes on the wire, as in spec §13.2. Loopback handshake medians of 14–28 ms on the PC are dominated by the Java side and are not meter measurements.
- C meter footprint on x86: `qhls_meter` state 496 B; deepest stack path in qhls.c (handle → on_aarq → process_msg3) about 1.8 KB, excluding the crypto backend; caller-supplied APDU buffer 2,560 B.

**Limits of the Java reference.**
- It is a protocol reference, not a hardened implementation. P-256 public-key derivation uses plain BigInteger arithmetic (not constant time), and Java cannot guarantee erasure (the JVM may keep copies); §12.3 erasure is a requirement on the C meter.
- Randomness goes through `Rand`: `Rand.system()` in normal use, `Rand.Test` (Appendix B) for vectors only.
- `Tamper` and the APDU hook in `Vectors` are test-only attacker models.
- Not yet implemented: release (RLRQ/RLRE), Mode K, comparison designs (Appendix A), HDLC framing, the Gurux hooks (spec §14), the STM32 crypto backend.
- The C meter supports one client record and one pending exchange per instance; the test server serves one connection at a time.

**Gurux C integration (16 Dec 2026).** Build and run from your GuruxDLMS.c checkout (`impl/gurux/c/` patches applied; see `impl/gurux/LICENSE-NOTE.md`):
```sh
cp <archive>/impl/gurux/c/qhls_glue.c <archive>/impl/gurux/c/qhls_glue.h GuruxDLMSSimpleServerExample/src/
make -C development OBJDIR=obj_qhls BINDIR=lib_qhls CFLAGS='-g -std=c90 -pedantic-errors -Wall -Wextra -fPIC -DDLMS_SECURE_RANDOM_GENERATOR -DDLMS_QHLS'
make -C GuruxDLMSSimpleServerExample -f <archive>/impl/gurux/c/makefile.qhls OSSL=/path/to/openssl-3.5
python3 -I impl/tools/provision_test_keys.py work/gurux_keys.txt 48     # client SAP 0x30
GuruxDLMSSimpleServerExample/bin/gurux.dlms.simple.server.qhls.bin -w -p 4064 -K <keys> &
java -cp impl/java/out qhls.Interop <keys> 4064 5
java -cp impl/java/out qhls.HostChecks <keys> 4064
```
Results:
- 40/40 associations with a protected GET of the Gurux clock object; 10/10 host checks; HLS-GMAC on SAP 1 still works between Q-HLS sessions.
- Clean under ASan/UBSan (library and server built with the sanitizers; 18 Q-HLS associations, all failure paths, one GMAC session).
- Meter-side handshake compute on the PC (OpenSSL): AARQ 0.1 ms in carriage (a) and 0.6–0.7 ms in carriage (b); msg3 0.5–0.6 ms. These are PC figures, not meter figures.

**HDLC over the real UART (16 Dec 2026).** Path: Java head-end → `hdlc_line.py uart` → Pico USB-UART bridge → 9600 Bd wires → STM32 USART2 → relay firmware → RTT (OpenOCD `rtt server`, ST-LINK) → Gurux Q-HLS meter on the PC (HDLC over TCP, no `-w`). The STM32 is the meter's UART end; the relay stands in for the meter firmware until P5.
```sh
make -C impl/fw/uart_rtt_relay; openocd -f interface/stlink.cfg -f target/stm32f4x.cfg -c "program impl/fw/uart_rtt_relay/relay9600.elf verify reset exit"
openocd -f interface/stlink.cfg -f target/stm32f4x.cfg -c init -c "rtt setup 0x20000000 0x80 {SEGGER RTT}" \
        -c "rtt polling_interval 1" -c "rtt start" -c "rtt server start 9090 0" -c "rtt server start 9091 1" &
GuruxDLMSSimpleServerExample/bin/gurux.dlms.simple.server.qhls.bin -p 4066 -K <keys> &
python3 -I impl/tools/hdlc_line.py uart --listen 4071 --meter 127.0.0.1:4066 --uart <Pico tty> --baud 9600 \
        --rtt 9090 --rtt-bursts 9091 --bursts bursts.csv --log frames.csv &
java -cp impl/java/out qhls.HdlcRun <keys> 4071 1
python3 -I impl/tools/e5_analyze.py frames.csv bursts.csv 9600
```
Results: 8/8 at 9600 Bd and 8/8 at 19,200 Bd; numbers in spec §13.2.

**E5 sweep on the paced line.** Needs the meter built with `makefile.qhls` (`-DDLMS_HDLC_ARQ`), a GMAC key file (`BK:AK:ST_C` for the HLS-GMAC client, from the meter's start-up print), and about 70 min on 3 lanes:
```sh
export QHLS_KEYS=work/gurux_keys.txt QHLS_GMAC=work/gmac_keys.txt
export QHLS_GURUX_SERVER=/path/to/GuruxDLMS.c/GuruxDLMSSimpleServerExample
python3 -I impl/tools/e5_sweep.py work/e5/sweep1 --lanes 3 --reps 30 --reps0 5      # FER grid
python3 -I impl/tools/e5_sweep.py work/e5/sweep2_ber --lanes 3 --reps 30 --ber 4.6e-5  # fixed BER
python3 -I impl/tools/e5_report.py work/e5/sweep1                                    # -> report.md
```
