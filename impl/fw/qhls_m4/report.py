# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Summarise qhls_m4 runs: meter compute per association, primitive costs, stack and flash/RAM footprint.
usage: python3 -I report.py OUT.md LOG24 [LOG168] [--map build/m4fstack/qhls_m4_24.map]
LOG lines (main.c): apdu REP CASE IDX IN OUT CYCLES STACK [prim=cyc:n ...] match|DIFF; prim NAME N MIN MAX AVG STACK ok."""
import re, sys, collections

PROF = {"01": "Standard", "02": "Compact", "03": "Light", "04": "Static"}
PRIMS = ["kem_keygen", "kem_encaps", "kem_decaps", "p256_valid", "p256_public", "p256_ecdh", "gcm"]


def parse(path):
    apdus, prims, head, done = [], {}, "", ""
    for ln in open(path):
        w = ln.split()
        if not w: continue
        if w[0] == "#": head = ln.strip()
        elif w[0] == "done": done = ln.strip()
        elif w[0] == "prim":
            prims[w[1]] = dict(min=int(w[3]), max=int(w[4]), avg=int(w[5]), stack=int(w[6]), ok=w[7])
        elif w[0] == "apdu":
            d = dict(rep=int(w[1]), case=w[2], idx=int(w[3]), inl=int(w[4]), outl=int(w[5]), cyc=int(w[6]),
                     stack=int(w[7]), match=w[-1], prof={})
            for t in w[8:-1]:
                k, v = t.split("="); c, n = v.split(":"); d["prof"][k] = (int(c), int(n))
            apdus.append(d)
    return apdus, prims, head, done


def assoc(apdus):
    """Positive cases qhls_v0_0P_c: per (profile, carriage) the min over reps of each APDU, then summed."""
    per = collections.defaultdict(lambda: collections.defaultdict(list))
    for a in apdus:
        m = re.match(r"qhls_v0_(0\d)_([ab])$", a["case"])
        if m: per[(m.group(1), m.group(2))][a["idx"]].append(a)
    out = {}
    for key, idxs in sorted(per.items()):
        steps = []
        for idx in sorted(idxs):
            best = min(idxs[idx], key=lambda a: a["cyc"])
            steps.append(dict(best, stack=max(a["stack"] for a in idxs[idx]),
                              spread=max(a["cyc"] for a in idxs[idx]) - best["cyc"]))
        out[key] = steps
    return out


def footprint(mapfile):
    comp = collections.OrderedDict((k, [0, 0]) for k in [
        "Q-HLS state machine (qhls.c)", "SHA-256 / HMAC / HKDF (sha256.c)", "backend glue + GCM (qhls_crypto_m4.c)",
        "ML-KEM-768 (pqm4)", "ML-KEM-512 (pqm4)", "Keccak / FIPS 202 (pqm4)", "AES-256 fixsliced (pqm4)",
        "GHASH ctmul (BearSSL)", "P-256 (P256-Cortex-M4)", "libc / libgcc (memcpy etc.)", "harness: main, vectors, HAL, libopencm3"])
    def which(f):
        b = f.split("/")[-1]
        if b == "qhls.o": return 0
        if b == "sha256.o": return 1
        if b == "qhls_crypto_m4.o": return 2
        if b == "kem768.o": return 3
        if b == "kem512.o": return 4
        if b in ("fips202.o", "keccakf1600.o"): return 5
        if b.startswith("aes"): return 6
        if b == "ghash_ctmul.o": return 7
        if b.startswith("p256"): return 8
        if "libc" in f or "libgcc" in f or "libm" in f: return 9
        return 10
    keys = list(comp)
    txt = open(mapfile).read().split("Linker script and memory map", 1)[1]
    out_sec, pend = None, None
    for ln in txt.splitlines():
        m = re.match(r"^(\.\S+)\s", ln)
        if m and not ln.startswith(" "): out_sec = m.group(1); continue
        m = re.match(r"^ (\.\S+|COMMON)\s*$", ln)
        if m: pend = m.group(1); continue
        m = re.match(r"^ (\.\S+|COMMON)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+\.(o|a\(.*\)))\s*$", ln)
        if m and out_sec in (".text", ".data", ".bss", ".ram2", ".ccm"):
            size = int(m.group(3), 16)
            i = which(m.group(4))
            if out_sec in (".text", ".data"): comp[keys[i]][0] += size        # flash (text + rodata + data image)
            if out_sec in (".data", ".bss"): comp[keys[i]][1] += size         # static RAM
        pend = None
    return comp


def main():
    args = sys.argv[1:]
    mapf = None
    if "--map" in args:
        i = args.index("--map"); mapf = args[i + 1]; del args[i:i + 2]
    out, log24, log168 = args[0], args[1], (args[2] if len(args) > 2 else None)
    a24, p24, h24, d24 = parse(log24)
    A24 = assoc(a24)
    A168 = assoc(parse(log168)[0]) if log168 else {}
    p168 = parse(log168)[1] if log168 else {}
    L = ["# Q-HLS meter on the STM32F407 (Cortex-M4)", "",
         "Source: `%s`%s. %s." % (log24, " and `%s`" % log168 if log168 else "", d24), "",
         "All cycle counts are DWT cycles of `qhls_meter_handle()` (minimum over the replays; the spread is the "
         "max-min over replays, caused by the SysTick interrupt). 24 MHz = 0 flash wait states (pqm4 benchmark "
         "setting); 168 MHz = 5 wait states with the ART accelerator.", "",
         "## Meter compute per association (positive vectors)", "",
         "| Profile | Carr. | Steps (in→out B) | Cycles @24 MHz | ms @24 MHz | Cycles @168 MHz | ms @168 MHz | Peak stack B |"
         " ML-KEM | P-256 | GCM | Other (SHA-256, HKDF, codec) |",
         "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for (p, c), steps in A24.items():
        tot = sum(s["cyc"] for s in steps)
        kem = sum(s["prof"].get(k, (0, 0))[0] for s in steps for k in PRIMS[:3])
        ec = sum(s["prof"].get(k, (0, 0))[0] for s in steps for k in PRIMS[3:6])
        gcm = sum(s["prof"].get("gcm", (0, 0))[0] for s in steps)
        st = max(s["stack"] for s in steps)
        t168 = sum(s["cyc"] for s in A168.get((p, c), [])) if A168 else 0
        L.append("| %s | (%s) | %s | %s | %.1f | %s | %s | %d | %.0f%% | %.0f%% | %.1f%% | %.0f%% |" % (
            PROF[p], c, ", ".join("%d→%d" % (s["inl"], s["outl"]) for s in steps), f"{tot:,}", tot / 24e3,
            f"{t168:,}" if t168 else "-", "%.1f" % (t168 / 168e3) if t168 else "-", st,
            100 * kem / tot, 100 * ec / tot, 100 * gcm / tot, 100 * (tot - kem - ec - gcm) / tot))
    L += ["", "Per step (24 MHz):", "", "| Profile | Carr. | Step | in→out B | Cycles | Spread | Stack B | Primitives (cycles:calls) |",
          "|---|---|---:|---|---:|---:|---:|---|"]
    for (p, c), steps in A24.items():
        for s in steps:
            L.append("| %s | (%s) | %d | %d→%d | %s | %d | %d | %s |" % (
                PROF[p], c, s["idx"], s["inl"], s["outl"], f"{s['cyc']:,}", s["spread"], s["stack"],
                " ".join("%s=%s:%d" % (k, f"{v[0]:,}", v[1]) for k, v in s["prof"].items())))
    L += ["", "## Primitives (10 runs each)", "",
          "| Primitive | min @24 MHz | max | avg | ms @24 MHz | avg @168 MHz | ms @168 MHz | Stack B |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for n, v in p24.items():
        w = p168.get(n)
        L.append("| %s | %s | %s | %s | %.2f | %s | %s | %d |" % (
            n, f"{v['min']:,}", f"{v['max']:,}", f"{v['avg']:,}", v["avg"] / 24e3,
            f"{w['avg']:,}" if w else "-", "%.2f" % (w["avg"] / 168e3) if w else "-", v["stack"]))
    if mapf:
        comp = footprint(mapf)
        L += ["", "## Footprint (from `%s`)" % mapf, "", "| Component | Flash B | Static RAM B |", "|---|---:|---:|"]
        meter_f = meter_r = 0
        for i, (k, (f, r)) in enumerate(comp.items()):
            L.append("| %s | %s | %s |" % (k, f"{f:,}", f"{r:,}"))
            if i < 10: meter_f += f; meter_r += r
        L.append("| **meter total (all but the harness)** | **%s** | **%s** |" % (f"{meter_f:,}", f"{meter_r:,}"))
    open(out, "w").write("\n".join(L) + "\n")
    print("\n".join(L))


main()
