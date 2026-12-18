// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.HexFormat;

/** Byte helpers: hex, concatenation, big-endian integers, BER lengths, erasure. */
public final class Bytes {
    private Bytes() {}
    private static final HexFormat HEX = HexFormat.of();

    public static String hex(byte[] b) { return b == null ? null : HEX.formatHex(b); }
    public static byte[] unhex(String s) { return HEX.parseHex(s.replace(" ", "")); }

    public static byte[] cat(byte[]... parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) if (p != null) o.writeBytes(p);
        return o.toByteArray();
    }
    public static byte[] u8(int v) { return new byte[] {(byte) v}; }
    public static byte[] u16(int v) { return new byte[] {(byte) (v >>> 8), (byte) v}; }
    public static byte[] u32(long v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }
    public static long getU32(byte[] b, int off) {
        return ((b[off] & 0xFFL) << 24) | ((b[off + 1] & 0xFFL) << 16) | ((b[off + 2] & 0xFFL) << 8) | (b[off + 3] & 0xFFL);
    }
    public static byte[] slice(byte[] b, int from, int to) { return Arrays.copyOfRange(b, from, to); }

    /** BER (and A-XDR) definite length. */
    public static byte[] berLen(int n) {
        if (n < 0x80) return u8(n);
        if (n < 0x100) return new byte[] {(byte) 0x81, (byte) n};
        if (n < 0x10000) return new byte[] {(byte) 0x82, (byte) (n >>> 8), (byte) n};
        throw new IllegalArgumentException("length too large: " + n);
    }
    /** TLV with BER length. */
    public static byte[] tlv(int tag, byte[] value) { return cat(u8(tag), berLen(value.length), value); }

    /** Overwrite secret material. Best effort in Java: the JVM may hold copies (§12.3 applies to the C meter). */
    public static void erase(byte[]... bufs) { for (byte[] b : bufs) if (b != null) Arrays.fill(b, (byte) 0); }

    /** Sequential reader with strict bounds; every violation is reported as the given check. */
    public static final class Reader {
        private final byte[] b; private int p; private final String check;
        public Reader(byte[] b, String check) { this(b, 0, check); }
        public Reader(byte[] b, int off, String check) { this.b = b; this.p = off; this.check = check; }
        public int pos() { return p; }
        public int remaining() { return b.length - p; }
        public int u8() { need(1); return b[p++] & 0xFF; }
        public int u16() { need(2); int v = ((b[p] & 0xFF) << 8) | (b[p + 1] & 0xFF); p += 2; return v; }
        public byte[] take(int n) { need(n); byte[] r = Arrays.copyOfRange(b, p, p + n); p += n; return r; }
        public byte[] rest() { return take(remaining()); }
        public int berLen() {
            int f = u8();
            if (f < 0x80) return f;
            if (f == 0x81) { int v = u8(); if (v < 0x80) throw new Fail(check, "non-minimal length"); return v; }
            if (f == 0x82) { int v = u16(); if (v < 0x100) throw new Fail(check, "non-minimal length"); return v; }
            throw new Fail(check, "unsupported length form");
        }
        public void expect(int v, String what) { int g = u8(); if (g != v) throw new Fail(check, what + ": got " + Integer.toHexString(g)); }
        public void end() { if (p != b.length) throw new Fail(check, (b.length - p) + " trailing bytes"); }
        private void need(int n) { if (n < 0 || p + n > b.length) throw new Fail(check, "truncated"); }
    }
}
