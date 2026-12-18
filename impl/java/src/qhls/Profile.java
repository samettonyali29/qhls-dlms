// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import qhls.MlKem.Param;

/** Profile codes (spec §3). The HES static key (ek_C) has the same ML-KEM parameter set as ek_S. */
public enum Profile {
    STANDARD(0x01, Param.K768, Param.K768),
    COMPACT(0x02, Param.K768, Param.K512),
    LIGHT(0x03, Param.K512, Param.K512),
    STATIC(0x04, Param.K768, null);

    public final int code; public final Param stat; public final Param eph;
    Profile(int code, Param stat, Param eph) { this.code = code; this.stat = stat; this.eph = eph; }

    public boolean hasEph() { return eph != null; }
    /** body(msg3) = ct_S || epk_e */
    public int msg3Body() { return stat.ctLen + (hasEph() ? eph.ekLen : 0); }
    /** body(msg4) = ct_C || ct_e || MAC_S */
    public int msg4Body() { return stat.ctLen + (hasEph() ? eph.ctLen : 0) + Ids.MAC; }

    public static Profile of(int code) {
        for (Profile p : values()) if (p.code == code) return p;
        return null;   // unknown codes are ignored in L_C but stay in the transcript (§3)
    }
}
