# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""E5 report from an e5_sweep.py run: per cell (design, carriage, baud, information field, frame error rate)
the time to accept and to the first protected GET response, success within 5 s / 30 s (to the GET response;
a failed association counts as a miss) with Clopper-Pearson 95 % intervals, retransmissions, association
attempts; per design the peak reassembly buffer (loss-free frame logs); and a window-7 model calibrated on
the measured window-1 turnaround (labelled as a model: the Gurux C meter sends one frame per poll).
The real-UART turnaround per direction change (e5_analyze.py on the UART captures): 18.7 ms at 9600 Bd and
13.7 ms at 19,200 Bd (Standard (a): head-end + meter turnaround / direction changes).
usage: python3 -I e5_report.py SWEEPDIR [LINE_LABEL]   (label default "paced line")"""
import csv, math, os, statistics, sys
from collections import defaultdict

D = sys.argv[1]
rows = list(csv.DictReader(open(os.path.join(D, "runs.csv"))))
NAME = {"01": "Standard", "02": "Compact", "03": "Light", "04": "Static", "G": "HLS-GMAC"}
OVH, RR = 11, 9            # I-frame overhead with 1-byte addresses; RR frame length
TAU_UART = {9600: 0.0187, 19200: 0.0137}

def binom_cdf(k, n, p):
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1))
def cp(k, n, a=0.05):
    def solve(f):
        lo, hi = 0.0, 1.0
        for _ in range(60):
            m = (lo + hi) / 2
            if f(m): hi = m
            else: lo = m
        return (lo + hi) / 2
    low = 0.0 if k == 0 else solve(lambda p: 1 - binom_cdf(k - 1, n, p) >= a / 2)
    up = 1.0 if k == n else solve(lambda p: binom_cdf(k, n, p) <= a / 2)
    return low, up
def pct(xs, q):
    xs = sorted(xs)
    if not xs: return float("nan")
    i = (len(xs) - 1) * q; f = math.floor(i)
    return xs[f] + (xs[min(f + 1, len(xs) - 1)] - xs[f]) * (i - f)

cells = defaultdict(list)
for r in rows:
    cells[(r["design"], r["carriage"], int(r["baud"]), int(r["info"]), float(r["fer"]))].append(r)
order = lambda k: (k[2], k[3], ["01", "02", "03", "04", "G"].index(k[0]), k[1], k[4])
out = []
P = out.append
LABEL = sys.argv[2] if len(sys.argv) > 2 else "paced line"
P(f"## Time to accept and to the first protected GET ({LABEL})\n")
P("| Design | Car. | Baud | Info | FER | n | ok | accept med | accept p90 | GET med | GET p90 | GET max | "
  "≤5 s (95 % CI) | ≤30 s (95 % CI) | retx/assoc | restarts |")
P("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for k in sorted(cells, key=order):
    rs = cells[k]; n = len(rs)
    ok = [r for r in rs if r["ok"] == "1"]
    acc = [float(r["accept_s"]) for r in ok]; get = [float(r["get_s"]) for r in ok]
    k5 = sum(1 for r in ok if float(r["get_s"]) <= 5); k30 = sum(1 for r in ok if float(r["get_s"]) <= 30)
    l5, u5 = cp(k5, n); l30, u30 = cp(k30, n)
    retx = statistics.mean(int(r["retx"]) for r in rs); rest = sum(int(r["attempts"]) - 1 for r in rs)
    P(f"| {NAME[k[0]]} | {k[1]} | {k[2]} | {k[3]} | {k[4]:g} | {n} | {len(ok)} | {statistics.median(acc):.2f} | "
      f"{pct(acc, .9):.2f} | {statistics.median(get):.2f} | {pct(get, .9):.2f} | {max(get):.2f} | "
      f"{k5}/{n} ({l5:.2f}–{u5:.2f}) | {k30}/{n} ({l30:.2f}–{u30:.2f}) | {retx:.1f} | {rest} |")

# message structure from loss-free frame logs: peak buffer and window model
def messages(path):
    fr = list(csv.DictReader(open(path)))
    starts = [i for i, f in enumerate(fr) if f["dir"] == "C" and f["ctrl"] == "93"] + [len(fr)]
    seq = fr[starts[0]:starts[1]]
    msgs, cur = [], None
    get_at = None
    for f in seq:
        c = int(f["ctrl"], 16)
        if c & 1: continue
        if cur is None or cur[0] != f["dir"]:
            cur = [f["dir"], [], f["apdu"]]; msgs.append(cur)
        cur[1].append(int(f["len"]))
    return msgs
P("\n## Peak reassembly buffer (largest APDU incl. LLC, loss-free) and window-7 model\n")
P("Window-7 model: same I-frames; a message of n frames needs ⌈n/7⌉ − 1 RR polls instead of n − 1, and the "
  "direction changes drop with them. Saving = saved RR wire time + saved direction changes × turnaround, with the "
  "paced-line turnaround (measured here) or the real-UART turnaround. Model, not measured.\n")
P("| Design | Car. | Baud | Info | max APDU C→S | max APDU S→C | changes w1 → w7 | τ paced ms | accept w1 (meas.) "
  "| accept w7, τ paced | w7 saving, τ UART |")
P("|---|---|---|---|---|---|---|---|---|---|---|")
for k in sorted(cells, key=order):
    if k[4] != 0: continue
    path = os.path.join(D, "frames", f"{k[0]}{k[1]}_{k[2]}_{k[3]}_0.csv")
    if not os.path.exists(path): continue
    msgs = messages(path)
    # handshake = messages before the GET; the GET request is the first message whose APDU is the ded/glo GET
    hs = []
    for m in msgs:
        if m[2] in ("d0", "c8"): break
        hs.append(m)
    mx = {d: max((sum(m[1]) - OVH * len(m[1]) for m in hs if m[0] == d), default=0) for d in "CS"}
    bt = 10.0 / k[2]
    rr1 = sum(len(m[1]) - 1 for m in hs); ch1 = 1 + sum(2 * (len(m[1]) - 1) + 1 for m in hs)
    rr7 = sum(math.ceil(len(m[1]) / 7) - 1 for m in hs); ch7 = 1 + sum(2 * (math.ceil(len(m[1]) / 7) - 1) + 1 for m in hs)
    acc = statistics.median(float(r["accept_s"]) for r in cells[k] if r["ok"] == "1")
    total_wire = (sum(sum(m[1]) for m in hs) + rr1 * RR + 32 + 9) * bt     # + UA and SNRM
    tau = (acc - total_wire) / ch1
    w7 = acc - (rr1 - rr7) * RR * bt - (ch1 - ch7) * tau
    su = (rr1 - rr7) * RR * bt + (ch1 - ch7) * TAU_UART[k[2]]
    P(f"| {NAME[k[0]]} | {k[1]} | {k[2]} | {k[3]} | {mx['C']} | {mx['S']} | {ch1} → {ch7} | {tau * 1e3:.1f} | {acc:.2f} | "
      f"{w7:.2f} | {su:.2f} s |")
rep = "\n".join(out)
open(os.path.join(D, "report.md"), "w").write(rep + "\n")
print(rep)
