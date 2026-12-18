# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""E5 energy estimate for the STM32F407 Gurux Q-HLS meter (no ammeter: measured times x datasheet currents).
usage: python3 -I e5_energy.py OUT.md CFGDIR [CFGDIR ...]      (e5_board.py configuration folders, e.g. 24MHz_9600_512)

Times, per association, from the board's UART burst records (cycle counter) matched to the frame log:
  t_awake  first SNRM byte in .. last byte of the GET response out (the protected GET ends the measured session)
  t_meter  sum of the meter's turnaround gaps in that span (last byte of a request in .. first byte of the reply out):
           the meter computing (Gurux + Q-HLS + crypto)
  bytes    bytes on the line in that span (per-byte UART handling, below)
Currents: STM32F405/407 datasheet DS8626 Rev 12 (_downloads/ds8626), typical, TA = 25 C, VDD = 3.3 V:
  Run, code in flash, ART on, all peripherals disabled (Table 20): 168 MHz 40 mA, 25 MHz 6 mA (24 MHz: the 25 MHz row)
  Sleep, all peripherals disabled (Table 22): 168 MHz 12 mA, 25 MHz 2 mA
  Peripherals clocked (Table 28, uA/MHz of the bus clock): GPIOA 2.70 and RNG 1.50 (HCLK), USART2 2.69 and PWR 1.00 (APB1)
  Main PLL (Table 36, VDD + VDDA, linear between VCO 100 MHz 0.45 mA and 432 MHz 1.00 mA): added at 24 MHz only (VCO
  192 MHz), because Tables 20/22 have the PLL on above 25 MHz only. The HSE oscillator is not included (Tables 20/22 use
  an external clock; Rev 12 gives no HSE oscillator current). Board items (LEDs, ST-LINK, line interface) are not included.
Scenarios:
  A (as built): the firmware polls; Run current for all of t_awake.
  B (sleep between bytes, WFI): Run current while computing (t_meter) and for per-byte UART handling (bytes x
    BYTE_CYCLES = 100, an assumption: interrupt entry/exit, ring buffer, TX by interrupt), Sleep current otherwise.
  Increment: the energy computing adds over sleeping, (I_run - I_sleep) x t_active: what the protocol itself costs a meter
    that is awake anyway (mains meter).
  The DRBG firmware (drbg1) also reseeds after the disconnect, outside the measured span: 129k cycles at 24 MHz, i.e.
    5.4 ms and an increment of about 0.07 mJ per association, not in the table."""
import csv, os, statistics, sys

V = 3.3
BYTE_CYCLES = 100
PLL = lambda vco: 0.45 + (vco - 100) / (432 - 100) * (1.00 - 0.45)          # mA
CLK = {  # HCLK MHz: (Run mA, Sleep mA, APB1 MHz, PLL mA added)
    24: (6.0, 2.0, 12, PLL(192)),
    168: (40.0, 12.0, 42, 0.0),
}
def currents(mhz):
    run, slp, apb1, pll = CLK[mhz]
    per = (2.70 * mhz + 1.50 * mhz + 2.69 * apb1 + 1.00 * apb1) / 1000.0
    return run + pll + per, slp + pll + per, per, pll
NAME = {"01": "Standard", "02": "Compact", "03": "Light", "04": "Static", "G": "HLS-GMAC"}

def sessions(d, hz, baud):
    frames = list(csv.DictReader(open(os.path.join(d, "frames.csv"))))
    bursts = list(csv.DictReader(open(os.path.join(d, "bursts.csv"))))
    while len(bursts) > len(frames) and bursts[0]["dir"] == "1" and int(bursts[0]["count"]) != int(frames[0]["len"]):
        bursts.pop(0)                                       # stale leading bytes (see e5_analyze.py)
    assert len(frames) == len(bursts), (d, len(frames), len(bursts))
    cyc = lambda x: int(x) & 0xFFFFFFFF
    dt = lambda a, b: ((cyc(b) - cyc(a)) & 0xFFFFFFFF) / hz
    bt = 10.0 / baud
    starts = [i for i, f in enumerate(frames) if f["dir"] == "C" and f["ctrl"] == "93"] + [len(frames)]
    out = []
    for k in range(len(starts) - 1):
        a, z = starts[k], starts[k + 1]
        get = next((i for i in range(a, z) if frames[i]["dir"] == "C" and frames[i]["apdu"] in ("d0", "c8")), None)
        if get is None: out.append(None); continue
        resp = next(i for i in range(get + 1, z) if frames[i]["dir"] == "S")
        awake = dt(bursts[a]["first_cyc"], bursts[resp]["last_cyc"]) + bt
        meter = sum(dt(bursts[i - 1]["last_cyc"], bursts[i]["first_cyc"]) for i in range(a + 1, resp + 1) if frames[i]["dir"] == "S")
        nbytes = sum(int(frames[i]["len"]) for i in range(a, resp + 1))
        out.append((awake, meter, nbytes))
    return out

L = ["# E5 energy estimate: STM32F407 Gurux Q-HLS meter (datasheet currents x measured times)", "",
     __doc__.split("\n", 2)[2].strip().replace("\n", "  \n"), ""]
for mhz in sorted(CLK):
    r, s, p, pll = currents(mhz)
    L.append(f"- {mhz} MHz: I_run = {r:.2f} mA, I_sleep = {s:.2f} mA (peripherals {p:.3f} mA, PLL {pll:.2f} mA); "
             f"P_run = {V * r:.1f} mW, P_sleep = {V * s:.1f} mW")
L += ["", "Energy per association in mJ (median over the runs); t in s.", "",
      "| Configuration | Design | n | t_awake | t_meter | bytes | A: polling | B: sleep between bytes | increment over sleep | B relative to HLS-GMAC |",
      "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
for d in sys.argv[2:]:
    cfg = os.path.basename(os.path.normpath(d))
    label = os.path.basename(os.path.dirname(os.path.normpath(d))) + "/" + cfg
    mhz, baud = int(cfg.split("MHz")[0]), int(cfg.split("_")[1])
    hz = mhz * 1e6
    I_run, I_slp, _, _ = currents(mhz)
    rows = [r for r in csv.reader(open(os.path.join(d, "runs.csv"))) if r and r[0] != "tag"]
    ss = sessions(d, hz, baud)
    assert len(ss) == len(rows), (d, len(ss), len(rows))
    per = {}
    for r, s in zip(rows, ss):
        if s is None or r[5] != "1": continue
        awake, meter, nb = s
        act = meter + nb * BYTE_CYCLES / hz
        eA = V * I_run * awake
        eB = V * (I_run * act + I_slp * (awake - act))
        inc = V * (I_run - I_slp) * act
        per.setdefault((r[1], r[2]), []).append((awake, meter, nb, eA, eB, inc))
    gB = statistics.median(x[4] for x in per.get(("G", "-"), [(0, 0, 0, 0, float("nan"), 0)]))
    for (p, c), v in per.items():
        m = lambda j: statistics.median(x[j] for x in v)
        L.append(f"| {label} | {NAME[p]}{' (' + c + ')' if c != '-' else ''} | {len(v)} | {m(0):.3f} | {m(1):.3f} | {m(2):.0f} | "
                 f"{m(3):.1f} | {m(4):.1f} | {m(5):.2f} | {m(4) / gB:.1f}x |")
open(sys.argv[1], "w").write("\n".join(L) + "\n")
print("\n".join(L))
