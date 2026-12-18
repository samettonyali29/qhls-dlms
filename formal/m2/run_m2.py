#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Run the M2 configurations and regenerate proofs/results.md.

No --auto-sources: as in M0, the raw sources are complete and asking for a refined-source
computation is a way to make Tamarin diverge for nothing. See formal/m0/README.md.
"""
import os, re, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
# The prover: $TAMARIN_BIN if set, else the pinned build beside this archive, else PATH.
# Maude must be on PATH as well, or beside tamarin-prover.
_pin = os.path.normpath(os.path.join(HERE, "../../_install/tamarin/bin"))
BIN = os.environ.get("TAMARIN_BIN") or (_pin if os.path.isdir(_pin) else "")
TAMARIN = os.path.join(BIN, "tamarin-prover")
ENV = dict(os.environ, PATH=BIN + os.pathsep + os.environ.get("PATH", ""))
HEAP = os.environ.get("TAMARIN_HEAP", "4G")
TIMEOUT = int(os.environ.get("TAMARIN_TIMEOUT", "1800"))
OUT = os.path.join(HERE, "proofs")

CONFIGS = [
    # part 1: profile negotiation (nego.spthy)
    ("bound",        ["-D=Bound"],
     "the transcript as specified: both the offered list and the selected code are bound"),
    ("bound_weakp3", ["-D=Bound", "-D=WeakP3"],
     "as specified, and profile p3's session keys are recoverable"),
    ("no_list",      ["-D=NoListInTranscript"],
     "control: the offered list is not in the transcript"),
    ("no_sel",       ["-D=NoSelInTranscript"],
     "control: the selected code is not in the transcript"),
]

# part 2: cross-mechanism fallback (fallback.spthy). Flags name the permissive behaviours,
# so no flags means both of spec 10.3's defences are on.
CONFIGS2 = [
    ("strict",       [],
     "HES pinning on, meter minimum = Q-HLS: spec 10.3 as written"),
    ("unpinned",     ["-D=ClientUnpinned"],
     "no HES pinning; the meter still refuses classical"),
    ("permissive_s", ["-D=MeterPermissive"],
     "meter accepts classical mechanisms; the client is still pinned"),
    ("permissive",   ["-D=ClientUnpinned", "-D=MeterPermissive"],
     "neither defence: the pre-migration status quo"),
]

# part 3: the carriage (b) retry hint (retry.spthy). Flags name DEVIATIONS from spec 10.4,
# so no flags is the spec as written. AllowHintLoop is deliberately absent: without the
# one-hint limit the retry state space is unbounded and only at_most_one_hint terminates
# (falsified, 9 steps). Run that one by hand; see README.
CONFIGS3 = [
    ("spec104",      [],
     "spec 10.4 as written: one hint, same list, fresh randomness, meter rechecks Nego"),
    ("no_recheck",   ["-D=NoNegoRecheck"],
     "deviation: the meter trusts enc instead of recomputing Nego on the retry"),
    ("list_shorten", ["-D=AllowListShorten"],
     "deviation: the client drops the entries above the hint from its list"),
    ("no_hintcheck", ["-D=NoHintCheck"],
     "deviation: the client accepts a hint whose code is not in its own list (V10 off)"),
]

SUMMARY = re.compile(r"^  (\S+) \((all-traces|exists-trace)\): (verified|falsified)")


def run(name, flags, src="nego.spthy"):
    cmd = [TAMARIN, "+RTS", "-M" + HEAP, "-RTS", "--prove",
           os.path.join(HERE, src)] + flags + \
          ["--output=" + os.path.join(OUT, name + ".spthy")]
    gnutime = shutil.which("/usr/bin/time")
    if gnutime:
        cmd = [gnutime, "-f", "PEAK_RSS_KB %M"] + cmd
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT,
                           cwd=HERE, env=ENV)
        out = p.stdout + ("\n--- stderr ---\n" + p.stderr if p.stderr.strip() else "")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        out += "\nTIMEOUT\n"
    dt = time.time() - t0
    with open(os.path.join(OUT, name + ".log"), "w") as f:
        f.write(" ".join(cmd) + "\n\n" + out)
    rss = next((l.split()[1] for l in out.splitlines() if l.startswith("PEAK_RSS_KB")), None)
    res = {}
    for line in out.splitlines():
        m = SUMMARY.match(line)
        if m:
            res[m.group(1)] = (m.group(2), m.group(3))
    return res, dt, rss


def table(f, configs, results, title, note):
    lemmas = []
    for name, _, _ in configs:
        for k in results[name]:
            if k not in lemmas:
                lemmas.append(k)
    f.write("\n## %s\n\n%s\n\n" % (title, note))
    for name, flags, desc, dt, mb in [c for c in ORDER if c[0] in dict((n, 1) for n, _, _ in configs)]:
        f.write("- **%s** (%s): %s, %.1f s, %s\n" %
                (name, " ".join(flags) or "no flags", desc, dt, mb))
    f.write("\n| Lemma | kind |" + "".join(" %s |" % n for n, _, _ in configs) + "\n")
    f.write("|---|---|" + "---:|" * len(configs) + "\n")
    for L in lemmas:
        kind = next((results[n][L][0] for n, _, _ in configs if L in results[n]), "")
        kind = "E" if kind == "exists-trace" else "A"
        row = "| `%s` | %s |" % (L, kind)
        for n, _, _ in configs:
            row += " %s |" % (results[n][L][1] if L in results[n] else "-")
        f.write(row + "\n")


ORDER = []


def main():
    os.makedirs(OUT, exist_ok=True)
    results = {}
    for src, configs in (("nego.spthy", CONFIGS), ("fallback.spthy", CONFIGS2),
                         ("retry.spthy", CONFIGS3)):
        for name, flags, desc in configs:
            res, dt, rss = run(name, flags, src)
            mb = "%d MB" % (int(rss) / 1024) if rss else "?"
            print("- **%s** (%s): %s, %.1f s, %s" %
                  (name, " ".join(flags) or "no flags", desc, dt, mb))
            results[name] = res
            ORDER.append((name, flags, desc, dt, mb))

    with open(os.path.join(OUT, "results.md"), "w") as f:
        f.write("# M2 results (generated by run_m2.py)\n\n")
        f.write("For an exists-trace lemma, verified means the trace exists.\n")
        table(f, CONFIGS, results,
              "Part 1: profile negotiation (`nego.spthy`)",
              "`exec_nego` must verify in every column; if it does not, that column is vacuous.")
        table(f, CONFIGS2, results,
              "Part 2: cross-mechanism fallback (`fallback.spthy`)",
              "`exec_classical` is the thing the defences are meant to make unreachable, so a "
              "falsification there is the result and not a failure.")
        table(f, CONFIGS3, results,
              "Part 3: the carriage (b) retry hint (`retry.spthy`)",
              "`exec_retry` must verify in every column, or the column says nothing about "
              "retrying. The AllowHintLoop deviation is not in the table: without the one-hint "
              "limit only `at_most_one_hint` terminates (falsified, 9 steps).")
    print("\nwrote", os.path.join(OUT, "results.md"))
    return 0


def _unused_main():
    results, order = {}, []
    for name, flags, desc in CONFIGS:
        res, dt, rss = run(name, flags)
        mb = "%d MB" % (int(rss) / 1024) if rss else "?"
        print("- **%s** (%s): %s, %.1f s, %s" % (name, " ".join(flags) or "no flags", desc, dt, mb))
        results[name] = res
        order.append((name, flags, desc, dt, mb))

    lemmas = []
    for name, _, _ in CONFIGS:
        for k in results[name]:
            if k not in lemmas:
                lemmas.append(k)

    with open(os.path.join(OUT, "results.md"), "w") as f:
        f.write("# M2 results (generated by run_m2.py)\n\n")
        f.write("For an exists-trace lemma, verified means the trace exists.\n\n")
        for name, flags, desc, dt, mb in order:
            f.write("- **%s** (%s): %s, %.1f s, %s\n" %
                    (name, " ".join(flags) or "no flags", desc, dt, mb))
        f.write("\n| Lemma | kind |" + "".join(" %s |" % n for n, _, _ in CONFIGS) + "\n")
        f.write("|---|---|" + "---:|" * len(CONFIGS) + "\n")
        for L in lemmas:
            kind = next((results[n][L][0] for n, _, _ in CONFIGS if L in results[n]), "")
            kind = "E" if kind == "exists-trace" else "A"
            row = "| `%s` | %s |" % (L, kind)
            for n, _, _ in CONFIGS:
                row += " %s |" % (results[n].get(L, ("", "-"))[1] if L in results[n] else "-")
            f.write(row + "\n")
    print("\nwrote", os.path.join(OUT, "results.md"))


if __name__ == "__main__":
    sys.exit(main())
