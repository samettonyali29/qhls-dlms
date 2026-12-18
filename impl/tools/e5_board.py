# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""E5 on the real line with the real meter: the Gurux Q-HLS meter firmware on the STM32 (impl/fw/gurux_meter),
the Java head-end through the Pico USB-UART bridge. Per configuration MHZ:BAUD:INFO: build and flash the firmware,
start OpenOCD's RTT servers (meter log, UART bursts), run qhls.HdlcRun for ROUNDS rounds of every design
(Q-HLS 01-04 x carriage a/b, HLS-GMAC), then split the times at the meter's UART (e5_analyze.py).
usage: python3 -I e5_board.py OUTDIR --rounds N [--configs 24:9600:128,168:19200:512] [--port 4071] [--dk seed|ram|flash|flashcheck] [--nomalloc]
Outputs per configuration: OUTDIR/<cfg>/{runs.csv, frames.csv, bursts.csv, meter.log, analyze.txt}."""
import argparse, glob, os, signal, subprocess, sys, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
FW = os.path.join(ROOT, "impl/fw/gurux_meter")
# Test keys and the patched Gurux server are not in this archive: the keys are generated
# (impl/tools/provision_test_keys.py) and the server is third-party. Point the environment
# variables below at your own copies; the defaults are the layout this archive was cut from.
def _need(env, default, what):
    p = os.environ.get(env, default)
    if not os.path.exists(p):
        sys.exit(f"{what} not found: {p}\n"
                 f"Set ${env} to its path. Test keys are made with "
                 f"impl/tools/provision_test_keys.py; see docs/REPRODUCE.md.")
    return p

KEYS = _need("QHLS_KEYS", os.path.join(ROOT, "_work/interop/gurux_keys.txt"), "Q-HLS key file")
GMAC = open(_need("QHLS_GMAC", os.path.join(ROOT, "_work/interop/gmac_keys.txt"),
                  "HLS-GMAC key file")).read().strip()
# The Pico debug probe is found by its USB id, so any probe works; $QHLS_PICO overrides.
def _pico():
    p = os.environ.get("QHLS_PICO")
    if p:
        return p
    g = sorted(glob.glob("/dev/serial/by-id/usb-Raspberry_Pi_Debugprobe*-if01"))
    if not g:
        sys.exit("No Pico debug probe found under /dev/serial/by-id/.\n"
                 "Plug it in, or set $QHLS_PICO to its serial device.")
    return g[0]

PICO = _pico()

ap = argparse.ArgumentParser()
ap.add_argument("out"); ap.add_argument("--rounds", type=int, required=True)
ap.add_argument("--configs", default="24:9600:128,168:9600:128,24:19200:512,168:19200:512")
ap.add_argument("--port", type=int, default=4071)
ap.add_argument("--nomalloc", action="store_true", help="Gurux no-malloc build (DLMS_IGNORE_MALLOC)")
ap.add_argument("--dk", default="seed", choices=["seed", "ram", "flash", "flashcheck"], help="key storage of the meter (spec §4.3)")
a = ap.parse_args()

for cfg in a.configs.split(","):
    mhz, baud, info = cfg.split(":")
    sfx = ("" if a.dk == "seed" else f"_dk{a.dk}") + ("_nomalloc" if a.nomalloc else "")
    name = f"{mhz}MHz_{baud}_{info}{sfx}"
    d = os.path.join(os.path.abspath(a.out), name); os.makedirs(d, exist_ok=True)
    elf = os.path.join(FW, f"gurux_meter_{mhz}_{baud}_{info}{sfx}.elf")
    subprocess.run(["make", "-s", "-C", FW, f"MHZ={mhz}", f"BAUD={baud}", f"INFO={info}", f"DK={a.dk}", f"MALLOC={0 if a.nomalloc else 1}"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([os.path.join(FW, "start.sh"), elf, d], check=True)
    ocd = int(open(os.path.join(d, "openocd.pid")).read())
    line = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, "impl/tools/hdlc_line.py"), "board",
                             "--listen", str(a.port), "--uart", PICO, "--baud", baud, "--rtt", "9090",
                             "--meter-log", os.path.join(d, "meter.log"), "--rtt-bursts", "9091",
                             "--bursts", os.path.join(d, "bursts.csv"), "--log", os.path.join(d, "frames.csv")],
                            stdout=open(os.path.join(d, "line.out"), "w"), stderr=subprocess.STDOUT)
    time.sleep(1.5)
    t0 = time.time()
    r = subprocess.run(["java", "-cp", os.path.join(ROOT, "impl/java/out"), "qhls.HdlcRun", KEYS, str(a.port), str(a.rounds),
                        "--profiles", "01,02,03,04,G", "--carriages", "a,b", "--baud", baud, "--info", info,
                        "--gmac", GMAC, "--csv", os.path.join(d, "runs.csv"), "--tag", name],
                       capture_output=True, text=True)
    open(os.path.join(d, "headend.out"), "w").write(r.stdout + r.stderr)
    try: line.wait(timeout=10)
    except subprocess.TimeoutExpired: line.send_signal(signal.SIGTERM); line.wait()
    os.kill(ocd, signal.SIGTERM)
    time.sleep(1)
    an = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "impl/tools/e5_analyze.py"), os.path.join(d, "frames.csv"),
                         os.path.join(d, "bursts.csv"), baud, f"{int(mhz) * 1000000}"], capture_output=True, text=True)
    open(os.path.join(d, "analyze.txt"), "w").write(an.stdout + an.stderr)
    tail = [l for l in r.stdout.splitlines() if "associations completed" in l]
    print(f"{name}: {tail[-1] if tail else 'no summary (see headend.out)'}; {time.time() - t0:.0f} s", flush=True)
