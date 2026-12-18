# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Report of an e5_board.py sweep (real line, STM32 Gurux Q-HLS meter).
usage: python3 -I e5_board_report.py OUTDIR    -> OUTDIR/report.md
Per configuration and design: completed/total, median time to accept and to the first protected GET (and p90),
share within 5 s, and the split at the meter's UART (wire, head-end and meter turnaround, e5_analyze.py), plus the
meter's own compute per handshake step from its log."""
import csv, glob, os, re, statistics, sys

out = sys.argv[1]
NAMES = {"01": "Standard", "02": "Compact", "03": "Light", "04": "Static", "G": "HLS-GMAC"}
med = lambda v: statistics.median(v) if v else float("nan")
def p90(v):
    v = sorted(v)
    return v[min(len(v) - 1, int(round(0.9 * (len(v) - 1))))] if v else float("nan")

L = ["# E5 with the real meter: Gurux Q-HLS firmware on the STM32F407", "",
     "Java head-end → Pico USB-UART bridge → wires → STM32 USART2 → GuruxDLMS.c meter with the Q-HLS module on the "
     "Cortex-M4 backend. Times from the head-end (`runs.csv`, s); split at the meter's UART from the burst records "
     "(`analyze.txt`: wire = bytes × 10/baud, head-end and meter turnaround = gaps before each frame; up to the accepting "
     "frame); meter compute from the meter's log (`meter.log`, ms per Q-HLS step).", ""]
for d in sorted(glob.glob(os.path.join(out, "*MHz_*"))):
    name = os.path.basename(d)
    rows = list(csv.reader(open(os.path.join(d, "runs.csv")))) if os.path.exists(os.path.join(d, "runs.csv")) else []
    rows = [r for r in rows if r and r[0] != "tag"]
    an = {}
    for ln in open(os.path.join(d, "analyze.txt")):
        w = ln.split()
        if len(w) >= 15 and w[0].isdigit(): an[int(w[0])] = dict(wire=float(w[9]), hes=float(w[10]), meter=float(w[11]))
    steps = {}
    for m in re.finditer(r"profile (\w\w) carriage (\w); meter time AARQ ([\d.]+) ms, msg3 ([\d.]+) ms", open(os.path.join(d, "meter.log")).read()):
        steps.setdefault((m.group(1), m.group(2)), []).append(float(m.group(3)) + float(m.group(4)))
    notes = [l.strip() for l in open(os.path.join(d, "analyze.txt")) if l.startswith(("dropped", "error"))]
    mem = re.findall(r"heap_peak (\d+) stack_peak (\d+) uart_err (\d+) rx_ovf (\d+)", open(os.path.join(d, "meter.log")).read())
    groups = {}
    for i, r in enumerate(rows):
        key = (r[1], r[2])
        groups.setdefault(key, []).append((i, r))
    L += [f"## {name}", "",
          "| Design | Carr. | ok/n | accept med | GET med | GET p90 | ≤ 5 s | wire | head-end turnaround | meter turnaround | meter compute (ms) |",
          "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for (prof, car), items in groups.items():
        ok = [r for _, r in items if r[5] == "1"]
        acc = [float(r[6]) for r in ok]; get = [float(r[7]) for r in ok]
        a = [an[i] for i, _ in items if i in an]
        comp = steps.get((prof, car), [])
        L.append("| %s | %s | %d/%d | %.2f | %.2f | %.2f | %d/%d | %s | %s | %s | %s |" % (
            NAMES.get(prof, prof), car, len(ok), len(items), med(acc), med(get), p90(get), sum(g <= 5 for g in get), len(get),
            "%.2f" % med([x["wire"] for x in a]) if a else "-", "%.2f" % med([x["hes"] for x in a]) if a else "-",
            "%.3f" % med([x["meter"] for x in a]) if a else "-", "%.1f" % med(comp) if comp else "-"))
    if mem:
        L += ["", "Meter: heap peak %s B, stack peak %s B (associations), UART errors %s, RX overflows %s." % (
            max(int(m[0]) for m in mem), max(int(m[1]) for m in mem), mem[-1][2], mem[-1][3])]
    L += ["", "Analysis: " + "; ".join(notes) + "."] if notes else []
    L.append("")
open(os.path.join(out, "report.md"), "w").write("\n".join(L) + "\n")
print("\n".join(L))
