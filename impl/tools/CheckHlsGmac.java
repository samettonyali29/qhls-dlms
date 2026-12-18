// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
// Checks rule H5 (spec/rule_sources.md) against a captured Gurux HLS-GMAC handshake.
// Decrypts the glo-action request/response (passes 3/4) and recomputes the f() tags:
//   f(x) = SC || IC || GMAC_12(key=EK, IV = ST_sender || IC, AAD = SC || AK || x),  SC = 0x10 | suite
// Usage: java CheckHlsGmac.java   (all values are the Gurux default test keys / captured bytes)
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

public class CheckHlsGmac {
    static final HexFormat HF = HexFormat.ofDelimiter("");
    static byte[] h(String s) { return HF.parseHex(s.replace(" ", "")); }
    static String x(byte[] b) { return HF.formatHex(b).toUpperCase(); }
    static byte[] cat(byte[]... a) {
        int n = 0; for (byte[] b : a) n += b.length;
        byte[] r = new byte[n]; int p = 0;
        for (byte[] b : a) { System.arraycopy(b, 0, r, p, b.length); p += b.length; }
        return r;
    }

    // Decrypt a DLMS glo- APDU body: SC(1) IC(4) ciphertext tag(12); AAD = SC || AK.
    static byte[] decrypt(byte[] ek, byte[] ak, byte[] st, byte[] body) throws Exception {
        byte sc = body[0];
        byte[] ic = Arrays.copyOfRange(body, 1, 5);
        byte[] ctTag = Arrays.copyOfRange(body, 5, body.length);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(ek, "AES"), new GCMParameterSpec(96, cat(st, ic)));
        c.updateAAD(cat(new byte[]{sc}, ak));
        return c.doFinal(ctTag);
    }

    // GMAC-12 over AAD = 0x10 || AK || challenge with IV = st || ic.
    static byte[] gmac(byte[] ek, byte[] ak, byte[] st, byte[] ic, byte[] chal) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(ek, "AES"), new GCMParameterSpec(96, cat(st, ic)));
        c.updateAAD(cat(new byte[]{0x10}, ak, chal));
        return c.doFinal(new byte[0]);
    }

    public static void main(String[] a) throws Exception {
        byte[] ek = h("000102030405060708090A0B0C0D0E0F");
        byte[] ak = h("D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF");
        byte[] stC = "GRX12345".getBytes(), stS = "ABCDEFGH".getBytes();
        byte[] ctoS = h("70 41 04 5C 49 0B 10 57 19 11 6D 52 62 4F 50 60");   // AARQ AC 80 10
        byte[] stoC = h("7A DE 9C D6 9C 05 A0 11 15 FB 86 B9 6A D0 4F D1");   // AARE AA 80 10
        // glo-action-request (CB 31 ...) and glo-action-response (CF 2A ...) bodies from the capture
        byte[] p3 = h("30 00 00 00 03 53 0C 5D 71 E6 71 9B 91 49 93 92 B3 ED 9A 5D B3 4D 3B B5 CA 13 59 57 63 81 73 D2 06 DB FC 40 5A 95 D1 C6 19 CD EE 91 AB F9 60 A7 50 4A FD"
                .substring(0));
        byte[] p4 = h("30 00 00 00 03 9F 75 D0 68 AC A8 59 5F 4B 15 53 F0 B1 61 E6 21 FC 2E F4 8B F4 89 C7 42 30 4B 2E 1F 33 E5 9A 84 28 3F FF F7 CB");
        // The HDLC info field ends with FCS(2); strip it from the captured slices.
        p3 = Arrays.copyOf(p3, 1 + 0x31 - 1);
        p4 = Arrays.copyOf(p4, 1 + 0x2A - 1);

        byte[] pt3 = decrypt(ek, ak, stC, p3);
        byte[] pt4 = decrypt(ek, ak, stS, p4);
        System.out.println("pass3 plaintext: " + x(pt3));
        System.out.println("pass4 plaintext: " + x(pt4));
        byte[] f3 = Arrays.copyOfRange(pt3, pt3.length - 17, pt3.length);
        byte[] f4 = Arrays.copyOfRange(pt4, pt4.length - 17, pt4.length);
        boolean ok = true;
        for (Object[] t : new Object[][]{{"pass3 f(StoC)", f3, stC, stoC}, {"pass4 f(CtoS)", f4, stS, ctoS}}) {
            byte[] f = (byte[]) t[1];
            byte[] tag = gmac(ek, ak, (byte[]) t[2], Arrays.copyOfRange(f, 1, 5), (byte[]) t[3]);
            boolean m = f[0] == 0x10 && Arrays.equals(Arrays.copyOf(tag, 12), Arrays.copyOfRange(f, 5, 17));
            ok &= m;
            System.out.printf("%s = %s  SC=%02X IC=%s  recomputed tag match: %b%n",
                    t[0], x(f), f[0], x(Arrays.copyOfRange(f, 1, 5)), m);
        }
        System.out.println(ok ? "RULE H5 CONFIRMED" : "RULE H5 MISMATCH");
    }
}
