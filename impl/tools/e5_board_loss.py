# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""E5 frame-loss sweep on the real line with the real meter (STM32 Gurux Q-HLS firmware, impl/fw/gurux_meter).
The cells, seeds and head-end options are those of the paced sweep (e5_sweep.py), so every cell has a paired
paced-line cell: Q-HLS 01-04 carriage (a) and HLS-GMAC; FER 0 (REPS0 rounds) and 0.01/0.02/0.05 (REPS rounds);
seed = crc32("<design><carriage>_<baud>_<info>_<fer>"). hdlc_line.py board corrupts the FCS of the selected frames:
head-end frames before they go on the wire (the meter drops them), meter frames after they crossed it.
The firmware is flashed once per MHZ:BAUD:INFO configuration; every cell gets its own line run and logs.
Resumable: cells listed in OUTDIR/done.txt are skipped.
usage: python3 -I e5_board_loss.py OUTDIR [--configs 24:9600:128,...] [--reps 30] [--reps0 5] [--fers 0,0.01,0.02,0.05]
       [--designs 01,02,03,04,G]
Outputs: OUTDIR/runs.csv (e5_sweep.py format; e5_report.py OUTDIR "real line" reads it),
OUTDIR/{frames,bursts,meter,line,analyze}/<cell>.*"""
import argparse, glob, os, signal, subprocess, sys, time, zlib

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
HEADER = "baud,fer,design,carriage,info,round,ok,accept_s,get_s,frTx,frRx,bytTx,bytRx,retx,timeouts,badRx,attempts,result\n"

ap = argparse.ArgumentParser()
ap.add_argument("out")
ap.add_argument("--configs", default="24:9600:128,24:9600:512,24:19200:128,24:19200:512")
ap.add_argument("--reps", type=int, default=30); ap.add_argument("--reps0", type=int, default=5)
ap.add_argument("--fers", default="0,0.01,0.02,0.05"); ap.add_argument("--designs", default="01,02,03,04,G")
ap.add_argument("--port", type=int, default=4071)
a = ap.parse_args()
out = os.path.abspath(a.out)
for sub in ("frames", "bursts", "meter", "line", "analyze"): os.makedirs(os.path.join(out, sub), exist_ok=True)
csv_path, done_path = os.path.join(out, "runs.csv"), os.path.join(out, "done.txt")
if not os.path.exists(csv_path): open(csv_path, "w").write(HEADER)
done = set(open(done_path).read().split()) if os.path.exists(done_path) else set()
fers = [float(x) for x in a.fers.split(",")]
designs = a.designs.split(",")

for cfg in a.configs.split(","):
    mhz, baud, info = cfg.split(":")
    cells = [(d, "a" if d != "G" else "-", fer) for fer in fers for d in designs]
    todo = [c for c in cells if f"{c[0]}{c[1]}_{baud}_{info}_{c[2]:g}" not in done]
    if not todo: continue
    elf = os.path.join(FW, f"gurux_meter_{mhz}_{baud}_{info}.elf")
    subprocess.run(["make", "-s", "-C", FW, f"MHZ={mhz}", f"BAUD={baud}", f"INFO={info}"], check=True, stdout=subprocess.DEVNULL)
    cdir = os.path.join(out, f"ocd_{mhz}_{baud}_{info}"); os.makedirs(cdir, exist_ok=True)
    subprocess.run([os.path.join(FW, "start.sh"), elf, cdir], check=True)
    ocd = int(open(os.path.join(cdir, "openocd.pid")).read())
    try:
        for d, car, fer in todo:
            name = f"{d}{car}_{baud}_{info}_{fer:g}"
            n = a.reps0 if fer == 0 else a.reps
            seed = zlib.crc32(name.encode())
            f = lambda sub, ext: os.path.join(out, sub, name + ext)
            line = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, "impl/tools/hdlc_line.py"), "board",
                                     "--listen", str(a.port), "--uart", PICO, "--baud", baud, "--rtt", "9090",
                                     "--meter-log", f("meter", ".log"), "--rtt-bursts", "9091", "--bursts", f("bursts", ".csv"),
                                     "--log", f("frames", ".csv"), "--fer", str(fer), "--seed", str(seed)],
                                    stdout=open(f("line", ".out"), "w"), stderr=subprocess.STDOUT)
            time.sleep(1.5)
            tmp = os.path.join(out, "cell.csv")
            if os.path.exists(tmp): os.remove(tmp)
            t0 = time.time()
            r = subprocess.run(["java", "-cp", os.path.join(ROOT, "impl/java/out"), "qhls.HdlcRun", KEYS, str(a.port), str(n),
                                "--profiles", d, "--carriages", car if car != "-" else "a", "--info", info, "--baud", baud,
                                "--slack", "0.5", "--retries", "3", "--attempts", "3", "--gmac", GMAC,
                                "--csv", tmp, "--tag", f"{baud},{fer:g}"], capture_output=True, text=True, timeout=7200)
            try: line.wait(timeout=10)
            except subprocess.TimeoutExpired: line.send_signal(signal.SIGTERM); line.wait()
            rows = open(tmp).read() if os.path.exists(tmp) else ""
            if not rows.strip():
                print(f"{name}: no rows; head-end said:\n{r.stdout[-1500:]}{r.stderr[-1500:]}", flush=True)
                sys.exit(1)
            open(csv_path, "a").write(rows)
            open(done_path, "a").write(name + "\n")
            an = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "impl/tools/e5_analyze.py"), f("frames", ".csv"),
                                 f("bursts", ".csv"), baud, f"{int(mhz) * 1000000}"], capture_output=True, text=True)
            open(f("analyze", ".txt"), "w").write(an.stdout + an.stderr)
            ok = sum(1 for l in rows.splitlines() if l.split(",")[6] == "1")
            hits = open(f("line", ".out")).read().strip().splitlines()
            print(f"{name}: {ok}/{n} ok, {time.time() - t0:.0f} s; {hits[-1].split('; ')[-1] if hits else ''}", flush=True)
    finally:
        os.kill(ocd, signal.SIGTERM)
        time.sleep(1)
print("loss sweep done", flush=True)
