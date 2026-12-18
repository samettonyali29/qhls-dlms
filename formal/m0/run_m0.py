# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Run the M0 variants and write a result table.

usage: python3 -I run_m0.py [OUTDIR]        (default: proofs/)

Each variant is one set of -D flags. For every lemma the table says verified or falsified;
for an exists-trace lemma "verified" means the trace exists, so for the attack lemmas
verified = the attack is reachable and falsified = it is not.
"""
import os, re, shutil, subprocess, sys, time

# A runaway Tamarin search grows without bound. The RTS heap cap makes it abort with
# "heap overflow" instead of driving the machine into the OOM killer (which on 2026-12-16
# killed the whole terminal scope), and PER_VARIANT_TIMEOUT bounds the wall clock.
HEAP_CAP = os.environ.get("TAMARIN_HEAP", "4G")
PER_VARIANT_TIMEOUT = int(os.environ.get("TAMARIN_TIMEOUT", "1800"))

HERE = os.path.dirname(os.path.abspath(__file__))
# The prover: $TAMARIN_BIN if set, else the pinned build beside this archive, else PATH.
# Maude must be on PATH as well, or beside tamarin-prover.
_pin = os.path.normpath(os.path.join(HERE, "../../_install/tamarin/bin"))
BIN = os.environ.get("TAMARIN_BIN") or (_pin if os.path.isdir(_pin) else "")
TAMARIN = os.path.join(BIN, "tamarin-prover")
ENV = dict(os.environ, PATH=BIN + os.pathsep + os.environ.get("PATH", ""))   # tamarin calls maude

# (name, theory file, flags, note, group)
VARIANTS = [
    ("as_found", "hls_gmac.spthy", ["PlainAPDU"],
     "mechanism 5 as both Gurux stacks implement it, permissive policy", "mech5"),
    ("strict_policy", "hls_gmac.spthy", [],
     "every APDU authenticated and encrypted; handshake unchanged", "mech5"),
    ("hardened", "hls_gmac.spthy", ["H3Check", "ClientChecksTitle", "UniqueTitles"],
     "strict policy plus the H3 check, title validation and unique titles", "mech5"),
    ("per_meter_keys", "hls_gmac.spthy",
     ["H3Check", "ClientChecksTitle", "UniqueTitles", "PerMeterKeys"],
     "hardened, and each meter has its own key set instead of fleet-wide keys", "mech5"),
    ("title_distinct", "hls_gmac.spthy",
     ["H3Check", "ClientChecksTitle", "UniqueTitles", "PerMeterKeys", "ServerTitleDistinct"],
     "per-meter keys, and the meter rejects a caller claiming the meter's own title", "mech5"),
    ("bind_challenges", "hls_gmac_bindboth.spthy",
     ["H3Check", "ClientChecksTitle", "UniqueTitles"],
     "hardened, and f() covers both challenges but neither system title", "mech5"),
    ("bind_all", "hls_gmac_bindall.spthy",
     ["H3Check", "ClientChecksTitle", "UniqueTitles"],
     "hardened, and f() covers both titles and both challenges, as mechanisms 6/7 do", "mech5"),

    ("mech6", "hls_sha256.spthy", [],
     "mechanism 6 (SHA-256) exactly as specified, rule H6", "mech67"),
    ("mech6_titles", "hls_sha256.spthy", ["ClientChecksTitle", "UniqueTitles"],
     "mechanism 6 with the responding AP title validated and unique titles", "mech67"),
    ("mech6_n4", "hls_sha256_n4.spthy", [],
     "mechanism 6 as the Gurux C server computes it, finding N4, at both ends", "mech67"),
    ("mech7", "hls_ecdsa.spthy", [],
     "mechanism 7 (ECDSA) exactly as specified, rule H7", "mech67"),
    ("mech7_titles", "hls_ecdsa.spthy", ["ClientChecksTitle", "UniqueTitles"],
     "mechanism 7 with the responding AP title validated and unique titles", "mech67"),
    ("mech7_rogue_cert", "hls_ecdsa.spthy",
     ["ClientChecksTitle", "UniqueTitles", "RogueCert"],
     "mechanism 7 with certificates not bound to the system title, rule H8 off", "mech67"),
]

SUMMARY = re.compile(r"^  (\S+) \((all-traces|exists-trace)\): (verified|falsified)")


def run(name, src, flags, outdir, timeout):
    # No --auto-sources. The theory's raw sources are complete (the wellformedness report is
    # clean apart from the two documented pattern matches), so a sources lemma is not needed;
    # asking for one forces a refined-source computation that does not converge. See the long
    # note at the top of m0_prelude.inc for the measurements behind that.
    cmd = [TAMARIN, "+RTS", "-M" + HEAP_CAP, "-RTS", "--prove",
           os.path.join(HERE, src)]
    cmd += ["-D=" + f for f in flags]
    cmd += ["--output=" + os.path.join(outdir, name + ".spthy")]
    gnutime = shutil.which("/usr/bin/time")
    if gnutime:                                  # peak RSS on the last line
        cmd = [gnutime, "-f", "PEAK_RSS_KB %M"] + cmd
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=HERE, env=ENV)
        out = p.stdout + ("\n--- stderr ---\n" + p.stderr if p.stderr.strip() else "")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        out += "\nTIMEOUT\n"
    dt = time.time() - t0
    with open(os.path.join(outdir, name + ".log"), "w") as f:
        f.write(" ".join(cmd) + "\n\n" + out)
    rss = next((l.split()[1] for l in out.splitlines() if l.startswith("PEAK_RSS_KB")), None)
    if "heap overflow" in out:
        out += "\nHEAP CAP %s REACHED: the search did not terminate; add a proof oracle or\n" % HEAP_CAP
        out += "helper lemmas rather than raising the cap.\n"
    res = {}
    for line in out.splitlines():
        m = SUMMARY.match(line)
        if m:
            res[m.group(1)] = (m.group(2), m.group(3))
    return res, dt, rss


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "proofs")
    os.makedirs(outdir, exist_ok=True)
    results, times, peak, order = {}, {}, {}, []
    for name, src, flags, _, _g in VARIANTS:
        print("running", name, "...", flush=True)
        res, dt, rss = run(name, src, flags, outdir, PER_VARIANT_TIMEOUT)
        results[name], times[name] = res, dt
        peak[name] = rss
        for lem in res:
            if lem not in order:
                order.append(lem)
    lines = ["# M0 results (generated by run_m0.py)", "",
             "For an exists-trace lemma, verified means the trace exists: for the attack",
             "lemmas verified = reachable, falsified = unreachable.", ""]
    for group in ["mech5", "mech67"]:
        vs = [v for v in VARIANTS if v[4] == group]
        if not vs:
            continue
        lines += ["## " + ("Mechanism 5 (GMAC)" if group == "mech5"
                           else "Mechanisms 6 (SHA-256) and 7 (ECDSA)"), ""]
        for name, _src, flags, note, _g in vs:
            mb = "%.0f MB" % (int(peak[name]) / 1024.0) if peak.get(name) else "peak RSS unknown"
            lines.append("- **%s** (%s): %s, %.1f s, %s" %
                         (name, " ".join("-D=" + f for f in flags) or "no flags",
                          note, times[name], mb))
        lines += ["", "| Lemma | kind | " + " | ".join(v[0] for v in vs) + " |",
                  "|---|---|" + "---:|" * len(vs)]
        for lem in order:
            if not any(lem in results[v[0]] for v in vs):
                continue
            kind = next((results[v[0]][lem][0] for v in vs if lem in results[v[0]]), "?")
            cells = []
            for v in vs:
                r = results[v[0]].get(lem)
                cells.append("-" if r is None else r[1])
            lines.append("| `%s` | %s | %s |" %
                         (lem, "E" if kind == "exists-trace" else "A", " | ".join(cells)))
        lines.append("")
    text = "\n".join(lines) + "\n"
    with open(os.path.join(outdir, "results.md"), "w") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
