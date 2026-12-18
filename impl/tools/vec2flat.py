# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Flatten Q-HLS JSON test vectors into a line format the C test reads without a JSON parser.

One block per case:
  case NAME | carriage a|b | expect_fail CHECK|- | expect_state ASSOCIATED|-
  cfg st_c HEX st_s HEX sap_c N lda_s N allowed HEX conformance HEX max_pdu N clock HEX
  bundle NAME K SEED SCALAR EK PUB H KID      (K = 2 or 3)
  draw LABEL HEX
  c2s HEX         (what the meter receives)
  s2c HEX         (what the meter must produce: the original if an attacker changed it on the wire)
  end
usage: python3 -I vec2flat.py OUT.txt VECTOR.json [...]
"""
import json, sys

def block(name, v, expect_fail, expect_state, out):
    c = v["config"]
    out.append(f"case {name.replace(' ', '_')}")
    out.append(f"carriage {v['carriage']}")
    out.append(f"expect_fail {expect_fail or '-'}")
    out.append(f"expect_state {expect_state}")
    out.append("cfg st_c {} st_s {} sap_c {} lda_s {} allowed {} conformance {} max_pdu {} clock {}".format(
        c["ST_C"], c["ST_S"], c["SAP_C"], c["LDA_S"], "".join(c["A_S"]), c["meter_conformance"], c["max_pdu_meter"], c["clock"]))
    for bn, b in v["bundles"].items():
        k = 3 if b["param"] == "ML-KEM-768" else 2
        out.append(f"bundle {bn} {k} {b['kem_seed_d_z']} {b['ecdh_scalar']} {b['ek']} {b['ecdh_pub']} {b['h']} {b['kid']}")
    for label, x in v["rng"]["draws"].items():
        out.append(f"draw {label} {x}")
    for a in v["apdus"]:
        if a["dir"] == "C>S": out.append(f"c2s {a['hex']}")
        else: out.append(f"s2c {a.get('original', a['hex'])}")
    out.append("end")

out = []
for path in sys.argv[2:]:
    v = json.load(open(path))
    if isinstance(v, list):
        for case in v: block(case["case"], case, case.get("meter_last_fail"), "-", out)
    else:
        block(path.rsplit("/", 1)[-1][:-5], v, None, "ASSOCIATED", out)
open(sys.argv[1], "w").write("\n".join(out) + "\n")
print(f"{sum(1 for l in out if l.startswith('case '))} cases -> {sys.argv[1]}")
