// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.KEM;

/** ML-KEM (FIPS 203) through the JDK (JEP 496). Keys are always generated from a 64-byte seed d||z,
 *  and encapsulation always takes its 32-byte message m from the caller, so test vectors can fix both.
 *  Checked against OpenSSL 3.5.10 (genpkey hexseed / pkeyutl -encap hexikme): identical ek, ct and K. */
public final class MlKem {
    private MlKem() {}

    public enum Param {
        K512("ML-KEM-512", 2, 800, 768), K768("ML-KEM-768", 3, 1184, 1088);
        public final String name; public final int k, ekLen, ctLen;
        private byte[] spkiPrefix;
        Param(String name, int k, int ekLen, int ctLen) { this.name = name; this.k = k; this.ekLen = ekLen; this.ctLen = ctLen; }
        synchronized byte[] prefix() {
            if (spkiPrefix == null) {   // derive the SubjectPublicKeyInfo header from a throwaway key
                byte[] enc = keygen(this, new byte[64]).jdkPub.getEncoded();
                spkiPrefix = Bytes.slice(enc, 0, enc.length - ekLen);
            }
            return spkiPrefix;
        }
    }

    public static final class KeyPair {
        public final Param param; public final byte[] seed; public final byte[] ek;
        final PrivateKey dk; final PublicKey jdkPub;
        KeyPair(Param p, byte[] seed, byte[] ek, PrivateKey dk, PublicKey pub) { param = p; this.seed = seed; this.ek = ek; this.dk = dk; jdkPub = pub; }
        public void erase() { Bytes.erase(seed); }   // the JDK key object cannot be wiped; see §12.3 note in Bytes.erase
    }

    /** KeyGen from the seed (d || z), FIPS 203 Algorithm 19 with fixed randomness. */
    public static KeyPair keygen(Param p, byte[] seed64) {
        if (seed64.length != 64) throw new IllegalArgumentException("seed must be 64 bytes");
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM");
            Rand.Fixed fr = new Rand.Fixed(seed64);
            g.initialize(new NamedParameterSpec(p.name), fr);
            java.security.KeyPair kp = g.generateKeyPair();
            if (!fr.used()) throw new IllegalStateException("JDK did not consume d||z as expected");
            byte[] enc = kp.getPublic().getEncoded();
            return new KeyPair(p, seed64.clone(), Bytes.slice(enc, enc.length - p.ekLen, enc.length), kp.getPrivate(), kp.getPublic());
        } catch (java.security.GeneralSecurityException e) { throw new IllegalStateException(e); }
    }

    /** Encaps with fixed m (FIPS 203 Algorithm 17 internals). Returns {ct, K}. Caller runs V2 on ek first. */
    public static byte[][] encaps(Param p, byte[] ek, byte[] m32) {
        if (!ekCheck(p, ek)) throw new Fail("V2", "encapsulation key check failed");
        try {
            PublicKey pk = KeyFactory.getInstance("ML-KEM").generatePublic(new X509EncodedKeySpec(Bytes.cat(p.prefix(), ek)));
            Rand.Fixed fr = new Rand.Fixed(m32);
            KEM.Encapsulated e = KEM.getInstance("ML-KEM").newEncapsulator(pk, null, fr).encapsulate();
            if (!fr.used()) throw new IllegalStateException("JDK did not consume m as expected");
            return new byte[][] {e.encapsulation(), e.key().getEncoded()};
        } catch (java.security.GeneralSecurityException e) { throw new Fail("V2", e.getMessage()); }
    }

    /** Decaps with implicit rejection. V3 (exact length) is checked here. */
    public static byte[] decaps(KeyPair kp, byte[] ct) {
        if (ct.length != kp.param.ctLen) throw new Fail("V3", "ciphertext length " + ct.length);
        try {
            return KEM.getInstance("ML-KEM").newDecapsulator(kp.dk).decapsulate(ct).getEncoded();
        } catch (java.security.GeneralSecurityException e) { throw new Fail("V3", e.getMessage()); }
    }

    /** V2: FIPS 203 §7.2 encapsulation-key check: exact length, and every 12-bit coefficient < q. */
    public static boolean ekCheck(Param p, byte[] ek) {
        if (ek == null || ek.length != p.ekLen) return false;
        for (int i = 0; i < 384 * p.k; i += 3) {
            int b0 = ek[i] & 0xFF, b1 = ek[i + 1] & 0xFF, b2 = ek[i + 2] & 0xFF;
            if ((b0 | ((b1 & 0x0F) << 8)) >= 3329 || ((b1 >> 4) | (b2 << 4)) >= 3329) return false;
        }
        return true;
    }
}
