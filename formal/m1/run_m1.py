#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Run a set of M1 configurations and tabulate the per-lemma outcomes.

Usage:  ./run_m1.py NAME [NAME ...]      run those configurations
        ./run_m1.py --list              show the names
        ./run_m1.py --table NAME ...    rebuild the table from existing logs

Each configuration is (name, theory file, -D flags, timeout seconds). Logs, timings and peak
RSS go to proofs/<name>.log and proofs/<name>.meta.
"""
import os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
# $TAMARIN_BIN if set, else the pinned build beside this archive, else PATH.
_pin = os.path.join(HERE, "..", "..", "_install", "tamarin", "bin")
TAM  = os.environ.get("TAMARIN_BIN") or _pin
PROOFS = os.path.join(HERE, "proofs")
HEAP = os.environ.get("M1_HEAP", "6G")

CONFIGS = [
 # name                      file                              flags                  timeout
 # --- carriage (a), 6 messages: the KEM branch of the combiner
 ("a_kem",                   "variants/a_kem_branch.spthy",    [],                      1800),
 ("a_kem_malbind",           "variants/a_kem_branch.spthy",    ["-D=MalBind"],          1800),
 ("a_kem_fastget",           "variants/a_kem_branch.spthy",    ["-D=FastGet"],          1800),
 ("a_kem_fastget_unchecked", "variants/a_kem_branch.spthy",    ["-D=FastGetUnchecked"], 1800),
 # --- carriage (b), 4 messages: both orderings of open question Q7
 ("b_kem",                   "variants/b_kem_branch.spthy",    [],                      1800),
 ("b_kem_clientfirst",       "variants/b_kem_branch.spthy",    ["-D=ClientFirst"],      1800),
 ("b_kem_malbind",           "variants/b_kem_branch.spthy",    ["-D=MalBind"],          1800),
 ("b_kem_cf_malbind",        "variants/b_kem_branch.spthy",    ["-D=ClientFirst",
                                                                "-D=MalBind"],          1800),
 # --- MAL-BIND-K-CT, the companion binding failure. ML-KEM provides neither property, so
 # the *_malbind_both rows are the honest model of it; *_malbind_ct alone is the weaker
 # control (no rogue meter, so no in-fleet key the adversary can collide under).
 ("a_kem_malbind_ct",        "variants/a_kem_branch.spthy",    ["-D=MalBindCT"],        1800),
 ("a_kem_malbind_both",      "variants/a_kem_branch.spthy",    ["-D=MalBind",
                                                                "-D=MalBindCT"],        1800),
 ("b_kem_malbind_both",      "variants/b_kem_branch.spthy",    ["-D=MalBind",
                                                                "-D=MalBindCT"],        1800),
 ("b_kem_cf_malbind_both",   "variants/b_kem_branch.spthy",    ["-D=ClientFirst",
                                                                "-D=MalBind",
                                                                "-D=MalBindCT"],        1800),
 # --- the AEAD modelled with a real decryption equation (see the note in the masters)
 ("a_kem_realaead",          "variants/a_kem_branch.spthy",    ["-D=RealAEAD"],         7200),
 ("b_kem_realaead",          "variants/b_kem_branch.spthy",    ["-D=RealAEAD"],         7200),
 ("b_kem_cf_realaead",       "variants/b_kem_branch.spthy",    ["-D=RealAEAD",
                                                                "-D=ClientFirst"],      7200),
 # --- the DH branch, reachable only through the two-value sub-models (see README)
 ("a_dh2_no_ecdh",           "variants/a_dh2_no_ecdh.spthy",   [],                      7200),
 ("a_dh2_no_es",             "variants/a_dh2_no_es.spthy",     [],                      7200),
 ("a_dh2_no_se",             "variants/a_dh2_no_se.spthy",     [],                      7200),
 ("b_dh2_no_ecdh",           "variants/b_dh2_no_ecdh.spthy",   [],                      7200),
 ("b_dh2_no_es",             "variants/b_dh2_no_es.spthy",     [],                      7200),
 ("b_dh2_no_se",             "variants/b_dh2_no_se.spthy",     [],                      7200),
 ("b_dh2_no_ecdh_cf",        "variants/b_dh2_no_ecdh.spthy",   ["-D=ClientFirst"],      7200),
 # --- controls: each must break a named lemma
 ("ctrl_no_mac_check",       "variants/ctrl_no_mac_check.spthy",   [],                  1800),
 ("ctrl_no_bundle_hash",     "variants/ctrl_no_bundle_hash.spthy", [],                  1800),
]
BY_NAME = {c[0]: c for c in CONFIGS}

def run(name):
    _, f, flags, timeout = BY_NAME[name]
    env = dict(os.environ, PATH=os.path.abspath(TAM) + ":" + os.environ["PATH"])
    log = os.path.join(PROOFS, name + ".log")
    # -M caps the GHC heap: a run that would otherwise take the machine down dies on its own
    # with a heap-overflow message in the .err file, which is a result rather than an outage.
    # -D=RealAEAD brings partial deconstructions that only --auto-sources discharges; without
    # it the run does not finish in this machine's memory, so the two always travel together.
    auto = ["--auto-sources"] if "-D=RealAEAD" in flags else []
    cmd = ["tamarin-prover", "+RTS", "-M" + HEAP, "-RTS", "--prove"] + auto \
          + flags + [os.path.join(HERE, f)]
    # /usr/bin/time, not getrusage: RUSAGE_CHILDREN is a running maximum over every child
    # this process has reaped, so after one heavy run it reports that figure for all the rest.
    rssfile = log[:-4] + ".rss"
    timed = ["/usr/bin/time", "-f", "%M", "-o", rssfile] + cmd
    t0 = time.time()
    with open(log, "w") as out, open(log[:-4] + ".err", "w") as err:
        try:
            subprocess.run(timed, stdout=out, stderr=err, env=env, timeout=timeout, check=False)
            status = "done"
        except subprocess.TimeoutExpired:
            status = "TIMEOUT"
    if "heap overflow" in open(log[:-4] + ".err").read():
        status = "HEAP(" + HEAP + ")"
    wall = time.time() - t0
    try:
        rss = int(open(rssfile).read().strip().split("\n")[-1]) // 1024
    except Exception:
        rss = -1
    with open(log[:-4] + ".meta", "w") as m:
        m.write("cmd=%s\nstatus=%s\nwall=%.0f\npeak_rss_mb=%d\n"
                % (" ".join(cmd), status, wall, rss))
    print("%-26s %-8s wall=%5.0fs peak=%dMB" % (name, status, wall, rss))
    return status

RES = re.compile(r"^\s{2}(\w+) \((all-traces|exists-trace)\): (verified|falsified)[^(]*\((\d+) steps\)")

def outcomes(name):
    log = os.path.join(PROOFS, name + ".log")
    if not os.path.exists(log):
        return {}
    d = {}
    for line in open(log):
        m = RES.match(line)
        if m:
            d[m.group(1)] = ("V" if m.group(3) == "verified" else "F") + " %s" % m.group(4)
    return d

def table(names):
    cols = [n for n in names if outcomes(n)]
    lemmas = []
    for n in cols:
        for l in outcomes(n):
            if l not in lemmas:
                lemmas.append(l)
    w = max([len(l) for l in lemmas] + [6])
    out = ["| %-*s | %s |" % (w, "Lemma", " | ".join(cols)),
           "|%s|%s|" % ("-" * (w + 2), "|".join("---" for _ in cols))]
    for l in lemmas:
        out.append("| %-*s | %s |" % (w, l, " | ".join(outcomes(n).get(l, "-") for n in cols)))
    for n in cols:
        meta = os.path.join(PROOFS, n + ".meta")
        if os.path.exists(meta):
            d = dict(x.split("=", 1) for x in open(meta).read().split("\n") if "=" in x)
            out.append("<!-- %s: %ss, %sMB, %s -->" % (n, d.get("wall"), d.get("peak_rss_mb"),
                                                       d.get("status")))
    return "\n".join(out)

if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0] == "--list":
        for c in CONFIGS:
            print("%-26s %-38s %s" % (c[0], c[1], " ".join(c[2])))
    elif args[0] == "--table":
        print(table(args[1:] or [c[0] for c in CONFIGS]))
    else:
        for n in args:
            run(n)
        print()
        print(table(args))
