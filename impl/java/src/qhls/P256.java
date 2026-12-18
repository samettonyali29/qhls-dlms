// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import javax.crypto.KeyAgreement;

/** P-256 with DLMS raw 64-byte public keys (x || y, no 0x04 prefix).
 *  ECDH uses the JDK. Public-key derivation from a scalar is plain affine arithmetic:
 *  correct but not constant time, acceptable for a reference head-end and test vectors only. */
public final class P256 {
    private P256() {}
    public static final BigInteger P = new BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    public static final BigInteger B = new BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    public static final BigInteger N = new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    static final BigInteger GX = new BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16);
    static final BigInteger GY = new BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16);
    static final BigInteger THREE = BigInteger.valueOf(3);
    static final ECParameterSpec SPEC;
    static {
        try {
            AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
            ap.init(new ECGenParameterSpec("secp256r1"));
            SPEC = ap.getParameterSpec(ECParameterSpec.class);
        } catch (Exception e) { throw new ExceptionInInitializerError(e); }
    }

    /** A static or ephemeral key pair: scalar d and raw public key. */
    public static final class KeyPair {
        public final byte[] d; public final byte[] pub;
        KeyPair(byte[] d, byte[] pub) { this.d = d; this.pub = pub; }
        public void erase() { Bytes.erase(d); }
    }

    /** Scalar in [1, n-1] by rejection sampling from the labelled draw. */
    public static KeyPair generate(Rand r, String label) {
        for (int i = 0; ; i++) {
            byte[] d = r.bytes(label, 32);
            BigInteger k = new BigInteger(1, d);
            if (k.signum() > 0 && k.compareTo(N) < 0) return new KeyPair(d, pub(k));
        }
    }

    /** V1: coordinates below p, point on the curve (P-256 has cofactor 1; (0,0) is not on the curve). */
    public static boolean valid(byte[] raw) {
        if (raw == null || raw.length != 64) return false;
        BigInteger x = new BigInteger(1, Bytes.slice(raw, 0, 32)), y = new BigInteger(1, Bytes.slice(raw, 32, 64));
        if (x.compareTo(P) >= 0 || y.compareTo(P) >= 0) return false;
        BigInteger rhs = x.pow(3).subtract(x.multiply(THREE)).add(B).mod(P);
        return y.multiply(y).mod(P).equals(rhs);
    }

    /** Z = x-coordinate of d * Q (SP 800-56A ECC CDH), computed by the JDK. Caller runs V1 on Q first. */
    public static byte[] ecdh(byte[] d, byte[] peerRaw) {
        if (!valid(peerRaw)) throw new Fail("V1", "invalid P-256 public key");
        try {
            KeyFactory kf = KeyFactory.getInstance("EC");
            ECPrivateKey sk = (ECPrivateKey) kf.generatePrivate(new ECPrivateKeySpec(new BigInteger(1, d), SPEC));
            ECPoint w = new ECPoint(new BigInteger(1, Bytes.slice(peerRaw, 0, 32)), new BigInteger(1, Bytes.slice(peerRaw, 32, 64)));
            ECPublicKey pk = (ECPublicKey) kf.generatePublic(new ECPublicKeySpec(w, SPEC));
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(sk); ka.doPhase(pk, true);
            return ka.generateSecret();
        } catch (java.security.GeneralSecurityException e) { throw new Fail("V1", "ECDH failed: " + e.getMessage()); }
    }

    static byte[] pub(BigInteger k) {
        BigInteger[] q = mul(k, new BigInteger[] {GX, GY});
        return Bytes.cat(fixed32(q[0]), fixed32(q[1]));
    }

    static byte[] fixed32(BigInteger v) {
        byte[] b = v.toByteArray(), o = new byte[32];
        int n = Math.min(b.length, 32);
        System.arraycopy(b, b.length - n, o, 32 - n, n);
        return o;
    }

    // Affine double-and-add; null is the point at infinity.
    static BigInteger[] mul(BigInteger k, BigInteger[] pt) {
        BigInteger[] r = null;
        for (int i = k.bitLength() - 1; i >= 0; i--) {
            r = add(r, r);
            if (k.testBit(i)) r = add(r, pt);
        }
        return r;
    }
    static BigInteger[] add(BigInteger[] a, BigInteger[] b) {
        if (a == null) return b;
        if (b == null) return a;
        BigInteger l;
        if (a[0].equals(b[0])) {
            if (!a[1].equals(b[1]) || a[1].signum() == 0) return null;
            l = a[0].pow(2).multiply(THREE).subtract(THREE).multiply(a[1].shiftLeft(1).modInverse(P)).mod(P);
        } else {
            l = b[1].subtract(a[1]).multiply(b[0].subtract(a[0]).modInverse(P)).mod(P);
        }
        BigInteger x = l.pow(2).subtract(a[0]).subtract(b[0]).mod(P);
        BigInteger y = l.multiply(a[0].subtract(x)).subtract(a[1]).mod(P);
        return new BigInteger[] {x, y};
    }
}
