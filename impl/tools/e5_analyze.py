# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""E5 analysis of an HDLC run on the real line (hdlc_line.py uart): matches each logged frame to the relay's UART
burst (STM32 cycle counter) and splits every association, measured at the meter's UART, into wire time,
head-end turnaround and meter turnaround. The meter turnaround is what the PC meter behind RTT costs; the
STM32 meter will replace it.
usage: python3 -I e5_analyze.py FRAMES.csv BURSTS.csv BAUD [CPU_HZ]"""
import csv, statistics, sys

frames = list(csv.DictReader(open(sys.argv[1])))
bursts = list(csv.DictReader(open(sys.argv[2])))
baud = int(sys.argv[3]); hz = float(sys.argv[4]) if len(sys.argv) > 4 else 16e6
bt = 10.0 / baud
# Bytes that reach the meter before the head-end's first frame (e.g. stale bytes the USB-UART bridge flushes when the
# port opens) form leading bursts with no logged frame: drop them, and say so.
lead = 0
while len(bursts) - lead > len(frames) and bursts[lead]["dir"] == "1" and \
        not (bursts[lead]["dir"] == "1" and frames and int(bursts[lead]["count"]) == int(frames[0]["len"])):
    lead += 1
if lead: print(f"dropped {lead} leading burst(s) received before the first logged frame: "
               + ", ".join(b["count"] + " B" for b in bursts[:lead]))
bursts = bursts[lead:]
if len(frames) != len(bursts): sys.exit(f"error: {len(frames)} frames but {len(bursts)} bursts")
for i, (f, b) in enumerate(zip(frames, bursts)):
    if (f["dir"] == "C") != (b["dir"] == "1") or int(f["len"]) != int(b["count"]):
        sys.exit(f"frame {i} does not match its burst: {f} {b}")
cyc = lambda x: int(x) & 0xFFFFFFFF
def dt(a, b): return ((cyc(b) - cyc(a)) & 0xFFFFFFFF) / hz     # cycle counter wraps every 268 s

# clock check: a burst of n back-to-back bytes spans (n - 1) byte times
spans = [(int(b["count"]) - 1, dt(b["first_cyc"], b["last_cyc"])) for b in bursts if b["dir"] == "1" and int(b["count"]) >= 100]
if spans:
    ratio = statistics.median(s / (n * bt) for n, s in spans)
    print(f"clock check: received bursts of >= 100 B span {ratio:.4f} x the nominal byte time ({len(spans)} bursts)")

starts = [i for i, f in enumerate(frames) if f["dir"] == "C" and f["ctrl"] == "93"] + [len(frames)]
print(f"{'assoc':>5} {'frC':>4} {'frS':>4} {'I_C':>4} {'I_S':>4} {'RR_C':>4} {'RR_S':>4} {'bytes':>6} "
      f"{'accept_s':>8} {'wire_s':>7} {'hes_s':>6} {'meter_s':>7} {'acc-meter':>9} {'med_hes_ms':>10} {'med_met_ms':>10}")
for k in range(len(starts) - 1):
    a, z = starts[k], starts[k + 1]
    get = next((i for i in range(a, z) if frames[i]["dir"] == "C" and frames[i]["apdu"] == "d0"), None)
    if get is None: continue
    acc = max(i for i in range(a, get) if frames[i]["dir"] == "S")        # the frame that completes the handshake
    seg = range(a, acc + 1)
    wire = sum(int(frames[i]["len"]) for i in seg) * bt
    hes, met = [], []
    for i in seg:
        if i == a: continue
        gap = dt(bursts[i - 1]["last_cyc"], bursts[i]["first_cyc"])
        (met if frames[i]["dir"] == "S" else hes).append(gap - (bt if frames[i]["dir"] == "C" else 0))
    total = dt(bursts[a]["first_cyc"], bursts[acc]["last_cyc"]) + bt
    ic = sum(1 for i in seg if frames[i]["dir"] == "C" and int(frames[i]["ctrl"], 16) & 1 == 0)
    isf = sum(1 for i in seg if frames[i]["dir"] == "S" and int(frames[i]["ctrl"], 16) & 1 == 0)
    rrc = sum(1 for i in seg if frames[i]["dir"] == "C" and int(frames[i]["ctrl"], 16) & 0x0F == 1)
    rrs = sum(1 for i in seg if frames[i]["dir"] == "S" and int(frames[i]["ctrl"], 16) & 0x0F == 1)
    nC = sum(1 for i in seg if frames[i]["dir"] == "C"); nS = len(seg) - nC
    print(f"{k:5d} {nC:4d} {nS:4d} {ic:4d} {isf:4d} {rrc:4d} {rrs:4d} {sum(int(frames[i]['len']) for i in seg):6d} "
          f"{total:8.3f} {wire:7.3f} {sum(hes):6.3f} {sum(met):7.3f} {total - sum(met):9.3f} "
          f"{statistics.median(hes) * 1e3:10.1f} {statistics.median(met) * 1e3:10.1f}")
print("accept_s: first SNRM byte in to the last byte of the accepting frame out, at the STM32 UART; "
      "acc-meter: the same with zero meter turnaround (lower bound for any meter)")
