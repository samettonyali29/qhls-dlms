# Licensing

Three licences, by what the file is rather than where it sits. Every source file
carries an `SPDX-License-Identifier` line saying which one applies to it.

| Licence | Covers | File |
|---|---|---|
| **MIT** | Everything executable: `impl/` (except `impl/gurux/`), `scripts/`, the Tamarin theories and their runners in `formal/`, `spec/qhls_sizes.py` | `LICENSE` |
| **GPL-2.0-only** | `impl/gurux/` alone — the patches and glue for GuruxDLMS.c | `impl/gurux/LICENSE-NOTE.md` |
| **CC-BY-4.0** | Everything that is prose or data: the specification, the combiner proof, the rule-provenance table, the test vectors, every README, all prover output in `formal/*/proofs/`, and all of `results/` and `docs/` | `LICENSE-DATA` |

Tamarin theories (`.spthy`, `.inc`) are under MIT rather than CC-BY: they are
program input, and Creative Commons licences are a poor fit for anything executable.
The prover's *output* — the logs — is data, and is CC-BY-4.0.

## Why `impl/gurux/` is different

GuruxDLMS.c and Gurux.DLMS.java are **GPL-2.0-only, or a commercial licence from
Gurux Ltd**. `impl/gurux/` consists of patches against that code plus glue written to
be compiled with it, so it carries the same licence. Three consequences:

- Applying those patches and distributing the result puts the **whole combined work**
  under GPL-2.0, unless you hold a Gurux commercial licence.
- Nothing else in this archive is affected. The protocol implementations in
  `impl/c/`, `impl/java/` and `impl/fw/qhls_m4/` do not use any Gurux code, and are
  MIT.
- `impl/fw/gurux_meter/` is MIT source that is *built against* the Gurux library. The
  files are MIT; a binary you build from them and distribute is GPL-2.0.

GPL-2.0-only cannot be upgraded to GPL-3.0, which is why the code here is MIT rather
than Apache-2.0: Apache-2.0 and GPL-2.0 cannot be combined, and MIT and GPL-2.0 can.

## Third-party components

None are included here. Fetch each at the commit given in `README.md`.

| Component | Licence | Reaches your work? |
|---|---|---|
| pqm4 | Apache-2.0 / CC0, per scheme | No — attribution only |
| libopencm3 | LGPL-3.0 | Only the library. You must let users relink against a modified copy; shipping source satisfies that |
| P256-Cortex-M4 | MIT | No — attribution only |
| BearSSL | MIT | No — attribution only |
| GuruxDLMS.c, Gurux.DLMS.java | GPL-2.0-only or commercial | Yes, for anything built with them |

## Patents

No patent is held or sought on Q-HLS or on any mechanism described in `spec/`, and no
patent will be asserted against anyone who implements, uses or distributes it.

The protocol is published so that it can be examined, implemented and — if it proves
worth standardising — adopted. Nothing in this archive is intended to encumber that.

## Attribution

CC-BY-4.0 asks for appropriate credit when you reuse the specification, the models or
the measurements; in academic work a citation is the form that takes. MIT asks that the
copyright notice travel with the code.
