// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.util.Arrays;

/** Q-HLS blob layouts (spec §5.3) with the exact-length rules of V5.
 *  v0.2: the carriage (b) blob 0x11 carries enc, the profile C encapsulated for (see spec change log). */
public final class Blobs {
    private Blobs() {}

    public record Msg1(byte[] nC, byte[] kidS, byte[] codes, byte[] qC) {
        public byte[] body() { return Bytes.cat(nC, kidS, Bytes.u8(codes.length), codes, qC); }
    }
    public record Msg2(byte[] nS, int sel, byte[] qS) {
        public byte[] body() { return Bytes.cat(nS, Bytes.u8(sel), qS); }
    }
    public record Msg3(byte[] ctS, byte[] epkE) {
        public byte[] body() { return Bytes.cat(ctS, epkE); }
    }
    public record Msg4(byte[] ctC, byte[] ctE, byte[] macS) {
        public byte[] body() { return Bytes.cat(ctC, ctE, macS); }
    }

    static byte[] blob(int type, byte[]... body) { return Bytes.cat(Bytes.u8(Ids.VER), Bytes.u8(type), Bytes.cat(body)); }

    public static byte[] msg1(Msg1 m) { return blob(Ids.T_MSG1, m.body()); }
    public static byte[] msg2(Msg2 m) { return blob(Ids.T_MSG2, m.body()); }
    public static byte[] msg3(Msg3 m) { return blob(Ids.T_MSG3, m.body()); }
    public static byte[] msg4(Msg4 m) { return blob(Ids.T_MSG4, m.body()); }
    public static byte[] msg5(byte[] macC) { return blob(Ids.T_MSG5, macC); }
    public static byte[] b1(int enc, Msg1 m1, Msg3 m3) { return blob(Ids.T_B1, Bytes.u8(enc), m1.body(), m3.body()); }
    public static byte[] b2(Msg2 m2, Msg4 m4) { return blob(Ids.T_B2, m2.body(), m4.body()); }
    public static byte[] hint(int sel) { return blob(Ids.T_HINT, Bytes.u8(sel)); }

    /** Returns the blob type after checking the version byte; the rest is parsed by the typed readers. */
    public static int type(byte[] blob) {
        Bytes.Reader r = new Bytes.Reader(blob, "V5");
        r.expect(Ids.VER, "blob version");
        return r.u8();
    }

    static Bytes.Reader open(byte[] blob, int type) {
        Bytes.Reader r = new Bytes.Reader(blob, "V5");
        r.expect(Ids.VER, "blob version");
        r.expect(type, "blob type");
        return r;
    }

    public static Msg1 readMsg1Body(Bytes.Reader r) {
        byte[] nC = r.take(Ids.NONCE), kid = r.take(Ids.KID);
        int n = r.u8();
        if (n < 1 || n > 8) throw new Fail("V5", "offered list length " + n);
        byte[] codes = r.take(n);
        for (int i = 0; i < n; i++) for (int j = i + 1; j < n; j++)
            if (codes[i] == codes[j]) throw new Fail("V5", "duplicate profile code");
        return new Msg1(nC, kid, codes, r.take(Ids.PT));
    }
    public static Msg2 readMsg2Body(Bytes.Reader r) { return new Msg2(r.take(Ids.NONCE), r.u8(), r.take(Ids.PT)); }
    public static Msg3 readMsg3Body(Bytes.Reader r, Profile p) {
        return new Msg3(r.take(p.stat.ctLen), p.hasEph() ? r.take(p.eph.ekLen) : null);
    }
    public static Msg4 readMsg4Body(Bytes.Reader r, Profile p) {
        return new Msg4(r.take(p.stat.ctLen), p.hasEph() ? r.take(p.eph.ctLen) : null, r.take(Ids.MAC));
    }

    public static Msg1 parseMsg1(byte[] b) { Bytes.Reader r = open(b, Ids.T_MSG1); Msg1 m = readMsg1Body(r); r.end(); return m; }
    public static Msg2 parseMsg2(byte[] b) { Bytes.Reader r = open(b, Ids.T_MSG2); Msg2 m = readMsg2Body(r); r.end(); return m; }
    public static Msg3 parseMsg3(byte[] b, Profile p) { Bytes.Reader r = open(b, Ids.T_MSG3); Msg3 m = readMsg3Body(r, p); r.end(); return m; }
    public static Msg4 parseMsg4(byte[] b, Profile p) { Bytes.Reader r = open(b, Ids.T_MSG4); Msg4 m = readMsg4Body(r, p); r.end(); return m; }
    public static byte[] parseMsg5(byte[] b) { Bytes.Reader r = open(b, Ids.T_MSG5); byte[] mac = r.take(Ids.MAC); r.end(); return mac; }
    public static int parseHint(byte[] b) { Bytes.Reader r = open(b, Ids.T_HINT); int s = r.u8(); r.end(); return s; }

    /** 0x11 = ver || 0x11 || enc || body(msg1) || body(msg3); msg3's layout follows from enc. */
    public record B1(int enc, Msg1 m1, Msg3 m3) {}
    public static B1 parseB1Head(Bytes.Reader r) { return new B1(r.u8(), readMsg1Body(r), null); }
    public static Bytes.Reader openB1(byte[] b) { return open(b, Ids.T_B1); }
    public static Bytes.Reader openB2(byte[] b) { return open(b, Ids.T_B2); }

    public static boolean contains(byte[] codes, int code) {
        for (byte c : codes) if ((c & 0xFF) == code) return true;
        return false;
    }
    public static String codes(byte[] c) { return Arrays.toString(Bytes.hex(c).split("(?<=\\G..)")); }
}
