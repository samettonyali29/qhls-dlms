// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.util.Map;

/** Spec §8: PRK = HKDF-Extract(TH2, IKM); five labelled expansions; MACs truncated to 16 bytes. */
public final class Keys {
    public final byte[] prk, kFinS, kFinC, kDed, ak, kExp;
    private Keys(byte[] prk) {
        this.prk = prk;
        kFinS = Kdf.expand(prk, Ids.L_S_FIN, 32); kFinC = Kdf.expand(prk, Ids.L_C_FIN, 32);
        kDed = Kdf.expand(prk, Ids.L_DED, 32); ak = Kdf.expand(prk, Ids.L_AK, 32); kExp = Kdf.expand(prk, Ids.L_EXP, 32);
    }
    public static Keys derive(byte[] th2, byte[] ikm, Map<String, byte[]> trace, String side) {
        Keys k = new Keys(Kdf.extract(th2, ikm));
        if (trace != null) {
            trace.put(side + ".TH2", th2); trace.put(side + ".IKM", ikm.clone()); trace.put(side + ".PRK", k.prk.clone());
            trace.put(side + ".K_fin_S", k.kFinS.clone()); trace.put(side + ".K_fin_C", k.kFinC.clone());
            trace.put(side + ".K_ded", k.kDed.clone()); trace.put(side + ".AK_sess", k.ak.clone()); trace.put(side + ".K_exp", k.kExp.clone());
        }
        return k;
    }
    public byte[] macS(byte[] th2) { return Bytes.slice(Kdf.hmac(kFinS, th2), 0, Ids.MAC); }
    public byte[] macC(byte[] th3) { return Bytes.slice(Kdf.hmac(kFinC, th3), 0, Ids.MAC); }
    /** At acceptance (§12.3). */
    public void eraseHandshake() { Bytes.erase(prk, kFinS, kFinC, kExp); }
    /** At release. */
    public void eraseAll() { eraseHandshake(); Bytes.erase(kDed, ak); }
}
