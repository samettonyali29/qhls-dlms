# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""E5 sweep on the paced HDLC line (impl/tools/hdlc_line.py paced): design x carriage x baud x information field x
frame error rate, with repetitions, in parallel lanes. Each lane owns one Gurux Q-HLS meter per information field
(own working directory, a copy of the meter's .raw state) and runs its cells one after the other: a line tool
with the cell's error rate and seed, then qhls.HdlcRun for the cell's repetitions. Results go to one CSV.
--ber X: instead of the FER grid, one bit error rate X for every cell (designs 01, 02, 04, G; info 128 and 512);
the CSV column "fer" then holds X and the line tool draws per frame 1 - (1 - X)^(8 * length).
usage: python3 -I e5_sweep.py OUTDIR [--lanes 3] [--reps 30] [--reps0 5] [--quick] [--ber X]"""
import argparse, os, shutil, subprocess, sys, threading, time, queue, zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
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

SRV_DIR = os.environ.get("QHLS_GURUX_SERVER",
                         os.path.join(ROOT, "_work/gurux-c-base/GuruxDLMSSimpleServerExample"))
SRV = os.path.join(SRV_DIR, "bin/gurux.dlms.simple.server.qhls.bin")
if not os.path.exists(SRV):
    sys.exit(f"Patched Gurux server not found: {SRV}\n"
             "Set $QHLS_GURUX_SERVER to your GuruxDLMSSimpleServerExample directory, built\n"
             "with impl/gurux/c/ applied (see impl/README.md).")
KEYS = _need("QHLS_KEYS", os.path.join(ROOT, "_work/interop/gurux_keys.txt"), "Q-HLS key file")
GMAC = open(_need("QHLS_GMAC", os.path.join(ROOT, "_work/interop/gmac_keys.txt"),
                  "HLS-GMAC key file")).read().strip()
JAVA_OUT = os.path.join(ROOT, "impl/java/out")
LINE = os.path.join(ROOT, "impl/tools/hdlc_line.py")
INFOS = (128, 256, 512)

def cells(reps, reps0, quick, ber=0.0):
    out = []
    if ber:
        return [(d, "a" if d != "G" else "-", baud, info, ber, reps) for baud in (9600, 19200) for info in (128, 512)
                for d in ("01", "02", "04", "G")]
    fers = (0.0, 0.01, 0.02, 0.05)
    for baud in (9600, 19200):
        for info in INFOS:
            for fer in fers:
                n = reps0 if fer == 0 else reps
                for d in ("01", "02", "03", "04", "G"):
                    out.append((d, "a" if d != "G" else "-", baud, info, fer, n))
                if baud == 9600 and info == 128:
                    for d in ("01", "02", "03", "04"): out.append((d, "b", baud, info, fer, n))
    if quick: out = [c[:5] + (1,) for c in out if c[3] == 128 and c[4] in (0.0, 0.05)]
    out.sort(key=lambda c: -(c[5] * (4 if c[0] == "01" else 1) * (2 if c[2] == 9600 else 1)))   # long cells first
    return out

def lane(i, jobs, out, csv_path, lock, done, total, ber):
    base = 4100 + 20 * i
    wd = os.path.join(out, f"lane{i}"); os.makedirs(wd, exist_ok=True)
    procs = []
    for k, info in enumerate(INFOS):
        d = os.path.join(wd, f"meter{info}"); os.makedirs(d, exist_ok=True)
        for f in os.listdir(SRV_DIR):
            if f.endswith(".raw"): shutil.copy(os.path.join(SRV_DIR, f), d)
        log = open(os.path.join(d, "meter.log"), "w")
        procs.append(subprocess.Popen([SRV, "-p", str(base + k), "-F", str(info), "-K", KEYS], cwd=d,
                                      stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT))
    time.sleep(1.5)
    try:
        while True:
            try: d, car, baud, info, fer, n = jobs.get_nowait()
            except queue.Empty: return
            name = f"{d}{car}_{baud}_{info}_{fer:g}"
            seed = zlib.crc32(name.encode())
            lp = base + 10
            frames = os.path.join(out, "frames", name + ".csv")
            line = subprocess.Popen([sys.executable, "-I", LINE, "paced", "--listen", str(lp), "--meter",
                                     f"127.0.0.1:{base + INFOS.index(info)}", "--baud", str(baud), "--ber" if ber else "--fer", str(fer),
                                     "--seed", str(seed), "--log", frames],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            time.sleep(0.6)
            tmp = os.path.join(wd, "cell.csv")
            if os.path.exists(tmp): os.remove(tmp)
            r = subprocess.run(["java", "-cp", JAVA_OUT, "qhls.HdlcRun", KEYS, str(lp), str(n), "--profiles", d,
                                "--carriages", car if car != "-" else "a", "--info", str(info), "--baud", str(baud),
                                "--slack", "0.5", "--retries", "3", "--attempts", "3", "--gmac", GMAC,
                                "--csv", tmp, "--tag", f"{baud},{fer:g}"], capture_output=True, text=True, timeout=3600)
            lo = line.communicate(timeout=30)[0].strip().splitlines()
            rows = open(tmp).read() if os.path.exists(tmp) else ""
            with lock:
                with open(csv_path, "a") as f: f.write(rows)
                done[0] += 1
                print(f"[{time.strftime('%H:%M:%S')}] {done[0]}/{total} {name}: {r.stdout.strip().splitlines()[-1]} | "
                      f"{lo[-1] if lo else ''}", flush=True)
    finally:
        for p in procs: p.terminate()
        for p in procs: p.wait()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out"); ap.add_argument("--lanes", type=int, default=3)
    ap.add_argument("--reps", type=int, default=30); ap.add_argument("--reps0", type=int, default=5)
    ap.add_argument("--quick", action="store_true"); ap.add_argument("--ber", type=float, default=0.0)
    a = ap.parse_args()
    os.makedirs(os.path.join(a.out, "frames"), exist_ok=True)
    csv_path = os.path.join(a.out, "runs.csv")
    with open(csv_path, "w") as f:
        f.write("baud,fer,design,carriage,info,round,ok,accept_s,get_s,frTx,frRx,bytTx,bytRx,retx,timeouts,badRx,attempts,result\n")
    cs = cells(a.reps, a.reps0, a.quick, a.ber)
    jobs = queue.Queue()
    for c in cs: jobs.put(c)
    print(f"{len(cs)} cells, {sum(c[5] for c in cs)} associations, {a.lanes} lanes", flush=True)
    lock, done = threading.Lock(), [0]
    ts = [threading.Thread(target=lane, args=(i, jobs, a.out, csv_path, lock, done, len(cs), a.ber)) for i in range(a.lanes)]
    for t in ts: t.start()
    for t in ts: t.join()
    print("sweep done", flush=True)

if __name__ == "__main__":
    main()
