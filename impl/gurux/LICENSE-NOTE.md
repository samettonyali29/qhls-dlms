# Licence for `impl/gurux/`

**SPDX-License-Identifier: GPL-2.0-only**

Copyright (c) 2026 Samet Tonyalı

This directory is the exception to the archive's MIT licence.

`c/gurux-c-lib-qhls.patch` and `c/gurux-c-simple-server.patch` are diffs against
[GuruxDLMS.c](https://github.com/gurux/GuruxDLMS.c) at commit `8e239a4`, which is
distributed under **GNU General Public License version 2 only**, or under a separate
commercial licence from Gurux Ltd. A diff carries context from the work it patches, and
`c/qhls_glue.c` / `c/qhls_glue.h` are written against that library's internal interfaces.
Both are therefore licensed GPL-2.0-only, to match.

**What this means for you:**

- Apply these patches, build, and distribute the result, and the whole combined work is
  GPL-2.0 — you must offer its complete source. Unless you hold a Gurux commercial
  licence, in which case Gurux's terms govern instead.
- Use them to study the integration, or to run the experiments privately, and nothing
  is triggered: GPL-2.0 conditions attach to distribution.
- The Q-HLS protocol itself is **not** encumbered by this. `impl/c/`, `impl/java/` and
  `impl/fw/qhls_m4/` contain a complete, Gurux-free implementation under MIT. A vendor
  who wants Q-HLS in a proprietary meter should start there.

The full GPL-2.0 text ships with GuruxDLMS.c, and is at
https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt
