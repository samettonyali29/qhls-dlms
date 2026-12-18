#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Regenerate results/csv/ from the archive's own reports, raw logs and models.

Run from anywhere:   python3 -I scripts/make_csv.py
Reads only files inside this archive; writes only to results/csv/.
Every CSV carries a header row. Numbers are copied verbatim from the source
listed in results/csv/INDEX.csv -- this script reformats, it never recomputes.
"""
import csv, glob, io, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT  = os.path.join(ROOT, "results", "csv")
os.makedirs(OUT, exist_ok=True)
INDEX = []


def write(name, header, rows, source, what):
    # LF, not csv's default CRLF: these files live in git next to the script that writes
    # them, and a CRLF/LF mismatch would make `git diff results/csv/` permanently dirty
    # under core.autocrlf, breaking the "regeneration changes nothing" check.
    with open(os.path.join(OUT, name), "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)
    INDEX.append((name, str(len(rows)), what, source))
    print(f"{name}: {len(rows)} rows")


def clean(cell):
    """Strip markdown emphasis and digit-group separators from a table cell."""
    c = cell.strip().replace("**", "")
    if re.fullmatch(r"-?[\d,]+", c) and "," in c:
        c = c.replace(",", "")
    return c


def md_tables(path):
    """Yield (preceding_headings, header_cells, body_rows) for each pipe table."""
    heads, rows, hdr, h2 = [], [], None, {}
    for line in open(path, encoding="utf-8", errors="replace"):
        s = line.rstrip("\n")
        m = re.match(r"^(#{1,6})\s+(.*)", s)
        if m:
            h2[len(m.group(1))] = m.group(2).strip()
            for k in list(h2):
                if k > len(m.group(1)):
                    del h2[k]
            if hdr:
                heads.append((dict(h2), hdr, rows)); hdr, rows = None, []
            continue
        if s.startswith("|"):
            cells = [clean(c) for c in s.strip().strip("|").split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
                continue
            if hdr is None:
                hdr = cells
            else:
                rows.append(cells)
        elif hdr and not s.strip():
            heads.append((dict(h2), hdr, rows)); hdr, rows = None, []
    if hdr:
        heads.append((dict(h2), hdr, rows))
    return heads


def pick(path, want, index=0):
    """The index-th table in `path` whose header contains every string in `want`."""
    hits = [t for t in md_tables(path) if all(any(w == c for c in t[1]) for w in want)]
    if not hits:
        sys.exit(f"no table with columns {want} in {path}")
    return hits[index]


# Column labels exactly as the reports write them, mapped to stable CSV names. A table
# whose header holds a label that is not here is refused rather than guessed at: the one
# bug this file has had came from inferring a column's meaning from its position.
COLNAME = {
    # meter cycles
    "Profile": "profile", "Carr.": "carriage", "Steps (in\u2192out B)": "steps_in_out_B",
    "Cycles @24 MHz": "cycles_24MHz", "ms @24 MHz": "ms_24MHz",
    "Cycles @168 MHz": "cycles_168MHz", "ms @168 MHz": "ms_168MHz",
    "Peak stack B": "peak_stack_B", "ML-KEM": "pct_mlkem", "P-256": "pct_p256",
    "GCM": "pct_gcm", "Other (SHA-256, HKDF, codec)": "pct_other",
    "Step": "step", "in\u2192out B": "in_out_B", "Cycles": "cycles_24MHz",
    "Spread": "spread_cycles", "Stack B": "stack_B",
    "Primitives (cycles:calls)": "primitives_cycles_calls",
    "Primitive": "primitive", "min @24 MHz": "min_cycles_24MHz", "max": "max_cycles_24MHz",
    "avg": "avg_cycles_24MHz", "avg @168 MHz": "avg_cycles_168MHz",
    "Component": "component", "Flash B": "flash_B", "Static RAM B": "static_ram_B",
    # key storage
    "Form": "form", "cycles": "cycles", "stack": "stack_B",
    "seed (re-expand per use)": "seed", "expanded, RAM cache": "expanded_ram_cache",
    "expanded, provisioned (flash)": "expanded_flash",
    "expanded + 7.3 check per use": "expanded_plus_check",
    "saving (expanded vs seed)": "saving_expanded_vs_seed",
    # line timing
    "Design": "design", "Car.": "carriage", "Baud": "baud", "Info": "info_B",
    "FER": "fer", "n": "n", "ok": "ok", "ok/n": "ok_per_n",

    "accept med": "accept_med_s", "accept p90": "accept_p90_s",
    "GET med": "get_med_s", "GET p90": "get_p90_s", "GET max": "get_max_s",
    "\u2264 5 s": "ok_within_5s", "\u22645 s (95 % CI)": "ok_within_5s_95ci",
    "\u226430 s (95 % CI)": "ok_within_30s_95ci",
    "retx/assoc": "retx_per_assoc", "restarts": "restarts", "wire": "wire_s",
    "head-end turnaround": "headend_turnaround_s",
    "meter turnaround": "meter_turnaround_s", "meter compute (ms)": "meter_compute_ms",
    # paced vs real comparison
    "\u22645 s paced": "ok_within_5s_paced", "\u22645 s real": "ok_within_5s_real",
    "\u226430 s paced": "ok_within_30s_paced", "\u226430 s real": "ok_within_30s_real",
    "GET med paced": "get_med_s_paced", "GET med real": "get_med_s_real",
    "GET p90 paced": "get_p90_s_paced", "GET p90 real": "get_p90_s_real",
    "retx/assoc paced": "retx_per_assoc_paced", "retx/assoc real": "retx_per_assoc_real",
    "restarts paced": "restarts_paced", "restarts real": "restarts_real",
    # reassembly buffer and the window-7 model
    "max APDU C\u2192S": "max_apdu_c_to_s_B", "max APDU S\u2192C": "max_apdu_s_to_c_B",
    "changes w1 \u2192 w7": "frame_changes_w1_to_w7", "\u03c4 paced ms": "tau_paced_ms",
    "accept w1 (meas.)": "accept_w1_measured_s",
    "accept w7, \u03c4 paced": "accept_w7_modelled_s",
    "w7 saving, \u03c4 UART": "w7_saving_tau_uart",
    # energy
    "Configuration": "configuration", "t_awake": "t_awake_s", "t_meter": "t_meter_s",
    "bytes": "bytes", "A: polling": "mJ_polling",
    "B: sleep between bytes": "mJ_sleep_between_bytes",
    "increment over sleep": "mJ_increment_over_sleep",
    "B relative to HLS-GMAC": "ratio_vs_hls_gmac",
}

SEEN = set()        # (report, header tuple) consumed by a capture() call

# One report reuses a label for something else: in the paired comparison "n" is written
# "5/5" -- the paced and the real sample count -- not a single number.
COLNAME_OVERRIDE = {"line_board_loss_vs_paced.md": {"n": "n_paced_per_real"}}


def capture(name, sources, what, want, lead=None, empty_ok=False):
    """Every table in `sources` whose header matches the first one found.

    sources: [(report file, value for the leading column)] -- several reports feed one CSV.
    lead:    (column name, how to get its value) for a leading column; the value is either
             the per-source constant or, when it is None, taken from the table's own h2.
    """
    rows, hdr = [], None
    for src, leadval in sources:
        path = os.path.join(ROOT, "results", "reports", src)
        tabs = [t for t in md_tables(path) if all(w in t[1] for w in want)]
        tabs = [t for t in tabs if t[2]]                      # ignore empty tables
        if not tabs:
            if empty_ok:
                continue
            sys.exit(f"{src}: no non-empty table with {want}")
        labels = tabs[0][1]
        tabs = [t for t in tabs if t[1] == labels]            # one shape per CSV
        unknown = [c for c in labels if c not in COLNAME]
        if unknown:
            sys.exit(f"{src}: unmapped column labels {unknown}")
        ovr = COLNAME_OVERRIDE.get(src, {})
        this = [ovr.get(c, COLNAME[c]) for c in labels]
        if hdr is None:
            hdr = ([lead[0]] if lead else []) + this
        elif ([lead[0]] if lead else []) + this != hdr:
            sys.exit(f"{src}: header differs from the first source of {name}")
        for t in tabs:
            SEEN.add((src, tuple(t[1])))
            for r in t[2]:
                if len(r) != len(labels):
                    sys.exit(f"{src}: a row has {len(r)} cells, header has {len(labels)}")
                pre = []
                if lead:
                    v = leadval
                    if v in ("@h2", "@mhz"):      # derive it from the h2 heading
                        h = t[0].get(2, "")
                        if v == "@mhz":           # "...keystore_24.log (24MHz)" -> 24
                            g = re.search(r"\((\d+)\s*MHz\)", h)
                            v = g.group(1) if g else "-"
                        else:                     # the heading IS the configuration name
                            v = h if h and " " not in h else "-"
                    pre = [v]
                rows.append(pre + r)
    write(name, hdr, rows, "; ".join(s for s, _ in sources), what)


M4 = [("meter_cycles.md", "m4fstack"), ("meter_cycles_m4fspeed.md", "m4fspeed")]

capture("meter_cycles_by_profile.csv", M4,
        "Meter compute per association on the STM32F407, by ML-KEM build variant, "
        "profile and carriage",
        ["Profile", "Cycles @24 MHz", "Peak stack B"], lead=("variant", "m4fstack"))
capture("meter_cycles_by_step.csv", M4,
        "Meter compute per protocol step, STM32F407 at 24 MHz. In primitives_cycles_calls, "
        "name=C:N means primitive `name` cost C cycles IN TOTAL over N calls in that step "
        "(C is not per call: divide by N for that)",
        ["Step", "in\u2192out B", "Spread"], lead=("variant", "m4fstack"))
capture("meter_primitives.csv", M4,
        "Cryptographic primitive cost on the STM32F407, 10 runs each",
        ["Primitive", "min @24 MHz"], lead=("variant", "m4fstack"))
capture("meter_footprint.csv", M4,
        "Flash and static RAM by component, from the linker map",
        ["Component", "Flash B"], lead=("variant", "m4fstack"))

KS = [("key_storage.md", "@mhz")]
capture("key_storage_load.csv", KS,
        "Cost of loading the meter's own static ML-KEM key, by storage form and clock",
        ["Form", "cycles"], lead=("mhz", None))
capture("key_storage_per_association.csv", KS,
        "Meter cycles per association in each key-storage form",
        ["Profile", "seed (re-expand per use)"], lead=("mhz", None))
capture("key_storage_primitives.csv", KS,
        "Primitive cost measured during the key-storage runs",
        ["Primitive", "cycles"], lead=("mhz", None))

capture("line_board_sweep.csv", [("line_board_sweep.md", "@h2")],
        "Time to accept and to the first protected GET, real serial line, STM32 meter; "
        "split at the meter's UART",
        ["Design", "ok/n", "meter compute (ms)"], lead=("config", None))
capture("line_board_drbg.csv", [("line_board_drbg.md", "@h2")],
        "The same line measurement with the meter's CTR_DRBG supplying all randomness",
        ["Design", "ok/n", "meter compute (ms)"], lead=("config", None))
capture("line_paced_sweep.csv", [("line_paced_sweep.md", "@h2")],
        "Time to accept and to the first protected GET, paced virtual line, PC meter",
        ["Design", "FER", "\u226430 s (95 % CI)"])
capture("line_paced_ber.csv", [("line_paced_ber.md", "@h2")],
        "Paced virtual line with bit errors rather than whole-frame loss",
        ["Design", "FER", "\u226430 s (95 % CI)"])
capture("line_loss_sweep.csv", [("line_board_loss.md", "@h2")],
        "Frame-loss sweep on the real serial line, STM32 meter at 24 MHz",
        ["Design", "FER", "\u226430 s (95 % CI)"])
capture("line_loss_paced_vs_real.csv", [("line_board_loss_vs_paced.md", "@h2")],
        "Paired comparison of the same loss cells on the paced line and the real line",
        ["Design", "\u22645 s paced", "\u22645 s real"])
capture("reassembly_buffer.csv",
        [("line_paced_sweep.md", "paced"), ("line_board_loss.md", "real_line")],
        "Peak reassembly buffer per association, and the window-7 timing model",
        ["Design", "max APDU C\u2192S"], lead=("line", "paced"), empty_ok=True)
capture("energy_estimate.csv", [("energy_estimate.md", "@h2")],
        "Energy per association in mJ: datasheet currents x measured times, median over "
        "runs. Estimated, not metered",
        ["Configuration", "A: polling"])

# --------------------------------------------------------- raw head-end runs
# Two layouts, written by two drivers. The loss sweep writes one runs.csv with a header
# row and two extra leading columns (baud, fer); the other sweeps write one per build
# configuration, headerless, with the configuration in the directory name. The loss
# sweep's header is the authority for what the shared columns mean -- do not guess them
# from position.
LOSS_HDR = ["baud", "fer", "design", "carriage", "info", "round", "ok", "accept_s",
            "get_s", "frTx", "frRx", "bytTx", "bytRx", "retx", "timeouts", "badRx",
            "attempts", "result"]
OUT_HDR = ["group", "config", "mhz", "baud", "fer", "design", "carriage", "info_B",
           "round", "ok", "accept_s", "get_s", "frames_tx", "frames_rx", "bytes_tx",
           "bytes_rx", "retx", "timeouts", "bad_rx", "attempts", "result"]
CFG = re.compile(r"^(\d+)MHz_(\d+)_(\d+)")

rows = []
for f in sorted(glob.glob(os.path.join(ROOT, "results", "raw", "board", "**", "runs.csv"),
                          recursive=True)):
    rel = os.path.relpath(f, os.path.join(ROOT, "results", "raw", "board"))
    parts = rel.split(os.sep)
    group = parts[0]
    lines = [l.strip() for l in open(f) if l.strip()]
    if lines[0].split(",") == LOSS_HDR:            # the loss sweep's own layout
        for line in lines[1:]:
            c = line.split(",")
            if len(c) != 18:
                sys.exit(f"{rel}: {len(c)} columns, expected 18")
            rows.append([group, "", "", c[0], c[1]] + c[2:])
    else:                                          # one directory per build configuration
        cfg = parts[1] if len(parts) > 1 else ""
        g = CFG.match(cfg)
        mhz, baud = (g.group(1), g.group(2)) if g else ("", "")
        for line in lines:
            c = line.split(",")
            if len(c) != 17:
                sys.exit(f"{rel}: {len(c)} columns, expected 17")
            rows.append([group, c[0], mhz, baud, ""] + c[1:])
bad = [r for r in rows if len(r) != len(OUT_HDR)]
if bad:
    sys.exit(f"raw runs: {len(bad)} rows do not match the header")
write("line_board_runs_raw.csv", OUT_HDR, rows,
      "results/raw/board/**/runs.csv",
      "Every head-end run behind the board experiments, one row per association")

# -------------------------------------------------------------- message sizes
sizes = os.path.join(ROOT, "spec", "qhls_sizes.py")
import subprocess
md = subprocess.run([sys.executable, "-I", sizes, "--md"], capture_output=True,
                    text=True, check=True).stdout
tmp = os.path.join(OUT, ".sizes.md")
open(tmp, "w").write(md)
ctx, hdr, rows = pick(tmp, ["Design", "Wire B"])
os.remove(tmp)
write("message_sizes.csv",
      ["design", "carriage", "payload_B", "apdu_B", "i_frames", "rr_frames",
       "transmissions", "wire_B", "wire_s_at_9600Bd"],
      rows, "spec/qhls_sizes.py --md",
      "Bytes and modelled line time per association, computed from the wire format")

# ------------------------------------------------------------- formal results
def results_md_costs():
    """Wall time, peak RSS and flags per configuration, from m0/m2 proofs/results.md,
    whose lines read: - **name** (flags): prose, 4.6 s, 133 MB"""
    out = {}
    line_re = re.compile(r"^- \*\*(\S+?)\*\*\s*\(([^)]*)\):\s*.*?,\s*"
                         r"([\d.]+)\s*s,\s*(\d+)\s*MB\s*$")
    for model in ("m0", "m2"):
        path = os.path.join(ROOT, "formal", model, "proofs", "results.md")
        if not os.path.exists(path):
            continue
        for line in io.open(path, encoding="utf-8", errors="replace"):
            g = line_re.match(line.strip())
            if g:
                flags = "" if g.group(2).startswith("no flags") else g.group(2)
                out[(model, g.group(1))] = (g.group(3), g.group(4), flags)
    return out


COST = results_md_costs()
LEM = re.compile(r"^\s+(\S+) \((all-traces|exists-trace)\): (verified|falsified)\b"
                 r".*?(?:\((\d+) steps\))?\s*$")
lem_rows, cost_rows = [], []
for model in ("m0", "m1", "m2"):
    for log in sorted(glob.glob(os.path.join(ROOT, "formal", model, "proofs", "*.log"))):
        cfg = os.path.basename(log)[:-4]
        found = False
        for line in open(log, errors="replace"):
            g = LEM.match(line)
            if g:
                found = True
                lem_rows.append([model, cfg, g.group(1), g.group(2), g.group(3),
                                 g.group(4) or ""])
        if not found:
            continue
        meta = log[:-4] + ".meta"
        if os.path.exists(meta):
            m = dict(l.strip().split("=", 1) for l in open(meta) if "=" in l)
            wall, rss = m.get("wall", ""), m.get("peak_rss_mb", "")
            args = re.sub(r"^.*?tamarin-prover\s*", "", m.get("cmd", "")).strip()
            # keep the command portable: paths relative to this archive, no home dir
            args = re.sub(r"\S*/formal/", "formal/", args)
        else:
            # m0 and m2: run_m0.py / run_m2.py record cost in proofs/results.md
            wall, rss, args = COST.get((model, cfg), ("", "", ""))
        cost_rows.append([model, cfg, wall, rss, args])
write("formal_lemma_results.csv",
      ["model", "configuration", "lemma", "quantifier", "verdict", "steps"],
      lem_rows, "formal/m*/proofs/*.log",
      "Every lemma verdict Tamarin produced, one row per lemma per configuration. "
      "499 verified, 125 falsified. Most falsifications are the intended result: M0 models "
      "the incumbent DLMS mechanisms, and M1 and M2 include deliberately weakened controls. "
      "The protocol as specified (m1 a_kem, b_kem) verifies every lemma. "
      "AUTO_typing is not in any theory file: Tamarin generates it under --auto-sources, "
      "which the three RealAEAD configurations use. See formal/m*/README.md")
write("formal_proof_cost.csv",
      ["model", "configuration", "wall_seconds", "peak_rss_mb", "tamarin_args"],
      cost_rows, "formal/m1/proofs/*.meta; formal/m0|m2/proofs/results.md",
      "Prover time and peak memory per configuration")

# ------------------------------------------------------- completeness check
# Every non-empty table in every report must have been captured above. The CSVs claim to
# be the complete results; without this, a report added later is silently left out.
missed = []
for rep in sorted(os.listdir(os.path.join(ROOT, "results", "reports"))):
    for ctx, hdr, body in md_tables(os.path.join(ROOT, "results", "reports", rep)):
        if body and (rep, tuple(hdr)) not in SEEN:
            missed.append(f"{rep}: {' / '.join(hdr)[:70]}")
if missed:
    sys.exit("tables in results/reports/ with no CSV:\n  " + "\n  ".join(missed))
print("completeness: every non-empty report table is captured")

# -------------------------------------------------------------------- index
with open(os.path.join(OUT, "INDEX.csv"), "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["file", "rows", "contents", "generated_from"])
    w.writerows(sorted(INDEX))
print(f"\nINDEX.csv: {len(INDEX)} files")
