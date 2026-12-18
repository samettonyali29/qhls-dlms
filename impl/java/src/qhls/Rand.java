// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;

/** Source of all protocol randomness. Every draw is labelled so test vectors can list it. */
public interface Rand {
    byte[] bytes(String label, int n);

    /** Production: the platform DRBG. */
    static Rand system() {
        SecureRandom sr = new SecureRandom();
        return (label, n) -> { byte[] b = new byte[n]; sr.nextBytes(b); return b; };
    }

    /** Appendix B deterministic mode, for testing only:
     *  draw = first n bytes of SHA-256(seed || label || 0) || SHA-256(seed || label || 1) || ...
     *  A label used twice gets a "#k" suffix, so no two draws in one run repeat. */
    final class Test implements Rand {
        private final byte[] seed;
        public final Map<String, byte[]> draws = new LinkedHashMap<>();
        public Test(String seed) { this.seed = seed.getBytes(java.nio.charset.StandardCharsets.US_ASCII); }
        @Override public byte[] bytes(String label, int n) {
            String l = label; int k = 1;
            while (draws.containsKey(l)) l = label + "#" + (++k);
            try {
                byte[] out = new byte[n];
                for (int i = 0, off = 0; off < n; i++) {
                    MessageDigest md = MessageDigest.getInstance("SHA-256");
                    md.update(seed); md.update(l.getBytes(java.nio.charset.StandardCharsets.US_ASCII)); md.update(Bytes.u32(i));
                    byte[] h = md.digest();
                    int c = Math.min(32, n - off); System.arraycopy(h, 0, out, off, c); off += c;
                }
                draws.put(l, out.clone());
                return out;
            } catch (java.security.GeneralSecurityException e) { throw new IllegalStateException(e); }
        }
    }

    /** Feeds fixed bytes to a JDK API that draws from a SecureRandom (ML-KEM keygen draws d||z, Encaps draws m). */
    final class Fixed extends SecureRandom {
        private final byte[] b; private int p;
        public Fixed(byte[] b) { this.b = b.clone(); }
        @Override public void nextBytes(byte[] out) {
            if (p + out.length > b.length) throw new IllegalStateException("fixed randomness exhausted");
            System.arraycopy(b, p, out, 0, out.length); p += out.length;
        }
        public boolean used() { return p == b.length; }
    }
}
