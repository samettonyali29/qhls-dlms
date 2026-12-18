# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Paired comparison of the frame-loss sweeps: the paced line with the PC meter (e5_sweep.py) and the real line with the
STM32 meter (e5_board_loss.py). Same cells, same seeds, same head-end options. Per cell: success within 5 s and 30 s
(to the first protected GET response; failed associations count as misses) and median / p90 GET time on each line.
usage: python3 -I e5_loss_compare.py PACED_DIR REAL_DIR  -> REAL_DIR/compare.md"""
import csv, os, statistics, sys
from collections import defaultdict
NAME = {"01": "Standard", "02": "Compact", "03": "Light", "04": "Static", "G": "HLS-GMAC"}
def load(d):
    c = defaultdict(list)
    for r in csv.DictReader(open(os.path.join(d, "runs.csv"))):
        c[(r["design"], r["carriage"], int(r["baud"]), int(r["info"]), float(r["fer"]))].append(r)
    return c
def p90(v):
    v = sorted(v); return v[min(len(v) - 1, round(0.9 * (len(v) - 1)))] if v else float("nan")
def stats(rs):
    ok = [float(r["get_s"]) for r in rs if r["ok"] == "1"]
    return (len(rs), sum(g <= 5 for g in ok), sum(g <= 30 for g in ok), statistics.median(ok) if ok else float("nan"), p90(ok),
            statistics.mean(int(r["retx"]) for r in rs), sum(int(r["attempts"]) - 1 for r in rs))
P, R = load(sys.argv[1]), load(sys.argv[2])
L = ["## Frame loss: paced line (PC meter) vs real line (STM32 meter, 24 MHz)", "",
     "Same cells, seeds and head-end options (slack 0.5 s, 3 retries, 3 attempts). Time to the first protected GET response; "
     "a failed association counts as a miss.", "",
     "| Design | Baud | Info | FER | n | ≤5 s paced | ≤5 s real | ≤30 s paced | ≤30 s real | GET med paced | GET med real | GET p90 paced | GET p90 real | retx/assoc paced | retx/assoc real | restarts paced | restarts real |",
     "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
order = lambda k: (k[2], k[3], ["01", "02", "03", "04", "G"].index(k[0]), k[4])
for k in sorted(R, key=order):
    if k not in P: continue
    p, r = stats(P[k]), stats(R[k])
    L.append(f"| {NAME[k[0]]} | {k[2]} | {k[3]} | {k[4]:g} | {p[0]}/{r[0]} | {p[1]}/{p[0]} | {r[1]}/{r[0]} | {p[2]}/{p[0]} | {r[2]}/{r[0]} | "
             f"{p[3]:.2f} | {r[3]:.2f} | {p[4]:.2f} | {r[4]:.2f} | {p[5]:.1f} | {r[5]:.1f} | {p[6]} | {r[6]} |")
open(os.path.join(sys.argv[2], "compare.md"), "w").write("\n".join(L) + "\n")
print("\n".join(L))
