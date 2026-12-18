// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** HMAC-SHA-256 and HKDF (RFC 5869). */
public final class Kdf {
    private Kdf() {}
    public static byte[] hmac(byte[] key, byte[]... data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key.length == 0 ? new byte[32] : key, "HmacSHA256"));
            for (byte[] d : data) m.update(d);
            return m.doFinal();
        } catch (java.security.GeneralSecurityException e) { throw new IllegalStateException(e); }
    }
    public static byte[] extract(byte[] salt, byte[] ikm) { return hmac(salt, ikm); }
    public static byte[] expand(byte[] prk, byte[] info, int len) {
        byte[] out = new byte[len], t = new byte[0];
        for (int i = 1, off = 0; off < len; i++) {
            t = hmac(prk, t, info, new byte[] {(byte) i});
            int c = Math.min(t.length, len - off); System.arraycopy(t, 0, out, off, c); off += c;
        }
        return out;
    }
    public static byte[] sha256(byte[]... data) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            for (byte[] d : data) md.update(d);
            return md.digest();
        } catch (java.security.GeneralSecurityException e) { throw new IllegalStateException(e); }
    }
}
