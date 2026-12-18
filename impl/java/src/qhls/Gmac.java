// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Classical baseline for E5: HLS-GMAC (mechanism 5, security suite 0, AES-128-GCM, global keys).
 *  AARQ with CtoS and a glo-initiateRequest; AARE with StoC; glo-ACTION reply_to_HLS_authentication carrying
 *  f(StoC) = SC 0x10 | IC | GMAC(SC | AK | StoC); the meter's f(CtoS) is verified; then a glo-GET.
 *  Wire format as in the Green Book, checked against the Gurux C meter. */
public final class Gmac {
    static final byte[] MECH_GMAC = Bytes.unhex("60857405080205");
    private final byte[] bk, ak, stC;
    private byte[] stS, ctos, stoc;
    private long ic;
    private int invoke = 1;
    public Gmac(byte[] bk, byte[] ak, byte[] stC, long firstIc) { this.bk = bk; this.ak = ak; this.stC = stC; this.ic = firstIc; }

    private byte[] gcm(int mode, int sc, byte[] st, long icv, byte[] aadTail, byte[] data) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(mode, new SecretKeySpec(bk, "AES"), new GCMParameterSpec(96, Bytes.cat(st, Bytes.u32(icv))));
            c.updateAAD(Bytes.cat(Bytes.u8(sc), ak, aadTail));
            return c.doFinal(data);
        } catch (java.security.GeneralSecurityException e) { throw new Fail("DECIPHER", "GMAC/GCM"); }
    }
    private byte[] glo(int tag, byte[] plain) {
        long i = ic++;
        return Bytes.tlv(tag, Bytes.cat(Bytes.u8(0x30), Bytes.u32(i), gcm(Cipher.ENCRYPT_MODE, 0x30, stC, i, new byte[0], plain)));
    }
    private byte[] unglo(int tag, byte[] apdu) {
        if ((apdu[0] & 0xFF) != tag) throw new Fail("GMAC", "unexpected APDU " + Bytes.hex(Arrays.copyOf(apdu, Math.min(8, apdu.length))));
        int[] p = {1}; int len = berLen(apdu, p);
        byte[] c = Arrays.copyOfRange(apdu, p[0], p[0] + len);
        if ((c[0] & 0xFF) != 0x30) throw new Fail("GMAC", "security control");
        return gcm(Cipher.DECRYPT_MODE, 0x30, stS, Bytes.getU32(c, 1), new byte[0], Arrays.copyOfRange(c, 5, c.length));
    }
    static int berLen(byte[] b, int[] p) {
        int l = b[p[0]++] & 0xFF;
        if (l < 0x80) return l;
        int n = l & 0x7F, v = 0;
        for (int k = 0; k < n; k++) v = v << 8 | (b[p[0]++] & 0xFF);
        return v;
    }

    public byte[] aarq() {
        ctos = new byte[16]; new SecureRandom().nextBytes(ctos);
        return Bytes.tlv(0x60, Bytes.cat(
                Bytes.tlv(0xA1, Bytes.tlv(0x06, Ids.CTX_LN_CIPHER)),
                Bytes.tlv(0xA6, Bytes.tlv(0x04, stC)),
                Bytes.unhex("8A020780"),
                Bytes.tlv(0x8B, MECH_GMAC),
                Bytes.tlv(0xAC, Bytes.tlv(0x80, ctos)),
                Bytes.tlv(0xBE, Bytes.tlv(0x04, glo(0x21, Apdu.initiateRequest(0x001E1D, 0xFFFF))))));
    }
    /** Parses the AARE; returns the ACTION request carrying f(StoC). */
    public byte[] onAare(byte[] aare) {
        if ((aare[0] & 0xFF) != 0x61) throw new Fail("GMAC", "not an AARE: " + Bytes.hex(Arrays.copyOf(aare, Math.min(8, aare.length))));
        int[] p = {1}; int end = berLen(aare, p) + p[0];
        Integer result = null; byte[] init = null;
        while (p[0] < end) {
            int tag = aare[p[0]++] & 0xFF; int l = berLen(aare, p);
            byte[] v = Arrays.copyOfRange(aare, p[0], p[0] + l); p[0] += l;
            if (tag == 0xA2) result = v[v.length - 1] & 0xFF;
            else if (tag == 0xA4) stS = Arrays.copyOfRange(v, 2, v.length);
            else if (tag == 0xAA) stoc = Arrays.copyOfRange(v, 2, v.length);
            else if (tag == 0xBE) init = Arrays.copyOfRange(v, 2, v.length);
        }
        if (result == null || result != 0) throw new Fail("GMAC", "association rejected");
        if (stS == null || stoc == null || init == null) throw new Fail("GMAC", "AARE fields");
        unglo(0x28, init);
        long i = ic;
        byte[] tag = Arrays.copyOf(gcm(Cipher.ENCRYPT_MODE, 0x10, stC, i, stoc, new byte[0]), 12);
        byte[] f = Bytes.cat(Bytes.u8(0x10), Bytes.u32(i), tag);
        ic++;
        byte[] act = Bytes.cat(Bytes.unhex("C301"), Bytes.u8(0xC0 | invoke++), Bytes.unhex("000F0000280000FF01"),
                Bytes.unhex("01"), Bytes.tlv(0x09, f));
        return glo(0xCB, act);
    }
    /** Verifies the meter's f(CtoS) in the ACTION response. */
    public void onActionResponse(byte[] apdu) {
        byte[] a = unglo(0xCF, apdu);
        // C7 01 invoke | result 00 | 01 (return parameters) 00 (data) 09 len f
        if ((a[0] & 0xFF) != 0xC7 || a[3] != 0 || a[4] != 1 || a[5] != 0 || (a[6] & 0xFF) != 0x09)
            throw new Fail("GMAC", "action response " + Bytes.hex(a));
        byte[] f = Arrays.copyOfRange(a, 8, 8 + (a[7] & 0xFF));
        long i = Bytes.getU32(f, 1);
        byte[] want = Arrays.copyOf(gcm(Cipher.ENCRYPT_MODE, 0x10, stS, i, ctos, new byte[0]), 12);
        if (f[0] != 0x10 || !Arrays.equals(want, Arrays.copyOfRange(f, 5, f.length))) throw new Fail("GMAC", "f(CtoS) wrong");
    }
    public byte[] get(int classId, byte[] ln, int attr) {
        return glo(0xC8, Bytes.cat(Bytes.unhex("C001"), Bytes.u8(0xC0 | invoke++), Bytes.u16(classId), ln, Bytes.u8(attr), Bytes.u8(0)));
    }
    public byte[] onGet(byte[] apdu) { return unglo(0xCC, apdu); }
    public long ic() { return ic; }
}
