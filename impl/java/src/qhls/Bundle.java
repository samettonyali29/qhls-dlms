// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

/** Static key bundle B = ek || P (spec §4.1). Private parts are null for a peer's bundle. */
public final class Bundle {
    public final MlKem.Param param; public final byte[] ek; public final byte[] pub;
    final MlKem.KeyPair kem; final P256.KeyPair ec;
    public final byte[] h; public final byte[] kid;

    private Bundle(MlKem.Param param, byte[] ek, byte[] pub, MlKem.KeyPair kem, P256.KeyPair ec) {
        if (!P256.valid(pub)) throw new Fail("V1", "bundle P-256 key invalid at provisioning");
        if (!MlKem.ekCheck(param, ek)) throw new Fail("V2", "bundle ek invalid at provisioning");
        this.param = param; this.ek = ek; this.pub = pub; this.kem = kem; this.ec = ec;
        this.h = Kdf.sha256(ek, pub);
        this.kid = Bytes.slice(h, 0, Ids.KID);
    }
    /** Generate an own bundle (provisioning). */
    public static Bundle generate(MlKem.Param p, Rand r, String who) {
        MlKem.KeyPair k = MlKem.keygen(p, r.bytes("seed_" + who + "_" + p.name, 64));
        P256.KeyPair e = P256.generate(r, "p_" + who + "_" + p.name);
        return new Bundle(p, k.ek, e.pub, k, e);
    }
    /** The public half, as handed to the peer at commissioning (§4.2). */
    public Bundle publicPart() { return new Bundle(param, ek, pub, null, null); }
    public byte[] bytes() { return Bytes.cat(ek, pub); }
}
