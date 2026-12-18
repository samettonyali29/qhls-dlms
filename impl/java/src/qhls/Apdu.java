// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** DLMS carriage for Q-HLS (spec §6, §11): strict AARQ/AARE, unciphered xDLMS initiate, ACTION, ded- APDUs. */
public final class Apdu {
    private Apdu() {}

    // ---------------------------------------------------------------- xDLMS initiate (unciphered, §6.1)
    /** InitiateRequest: 01 | dedicated-key absent | response-allowed default | QoS absent | version 6 | conformance | max PDU. */
    public static byte[] initiateRequest(int conformance, int maxPdu) {
        return Bytes.cat(Bytes.unhex("0100000006 5F1F0400".replace(" ", "")), conf(conformance), Bytes.u16(maxPdu));
    }
    public record Initiate(int conformance, int maxPdu) {}
    /** Meter side: exactly the 14-byte unciphered form; a dedicated key or any optional field fails V9. */
    public static Initiate parseInitiateRequest(byte[] b) {
        Bytes.Reader r = new Bytes.Reader(b, "V9");
        r.expect(0x01, "InitiateRequest tag");
        r.expect(0x00, "dedicated-key must be absent");
        r.expect(0x00, "response-allowed must be default");
        r.expect(0x00, "proposed-quality-of-service must be absent");
        r.expect(0x06, "dlms-version");
        int c = readConf(r); int pdu = r.u16(); r.end();
        return new Initiate(c, pdu);
    }
    /** InitiateResponse: 08 | QoS absent | version 6 | conformance | server max PDU | vaa-name 0x0007. */
    public static byte[] initiateResponse(int conformance, int maxPdu) {
        return Bytes.cat(Bytes.unhex("0800065F1F0400"), conf(conformance), Bytes.u16(maxPdu), Bytes.unhex("0007"));
    }
    public static Initiate parseInitiateResponse(byte[] b) {
        Bytes.Reader r = new Bytes.Reader(b, "V9");
        r.expect(0x08, "InitiateResponse tag"); r.expect(0x00, "QoS"); r.expect(0x06, "dlms-version");
        int c = readConf(r); int pdu = r.u16(); r.expect(0x00, "vaa-name"); r.expect(0x07, "vaa-name"); r.end();
        return new Initiate(c, pdu);
    }
    static byte[] conf(int c) { return new byte[] {(byte) (c >>> 16), (byte) (c >>> 8), (byte) c}; }
    static int readConf(Bytes.Reader r) {
        r.expect(0x5F, "conformance tag"); r.expect(0x1F, "conformance tag"); r.expect(0x04, "conformance length"); r.expect(0x00, "unused bits");
        return (r.u8() << 16) | (r.u8() << 8) | r.u8();
    }

    // ---------------------------------------------------------------- ACSE elements
    record El(int tag, byte[] value) {}
    static List<El> elements(byte[] content, String check) {
        List<El> out = new ArrayList<>();
        Bytes.Reader r = new Bytes.Reader(content, check);
        while (r.remaining() > 0) { int t = r.u8(); out.add(new El(t, r.take(r.berLen()))); }
        return out;
    }
    static byte[] inner(byte[] v, int tag, int len, String check, String what) {
        Bytes.Reader r = new Bytes.Reader(v, check);
        r.expect(tag, what);
        int l = r.berLen();
        if (len >= 0 && l != len) throw new Fail(check, what + " length " + l);
        byte[] x = r.take(l); r.end(); return x;
    }
    static byte[] outer(byte[] apdu, int tag, String check) {
        Bytes.Reader r = new Bytes.Reader(apdu, check);
        r.expect(tag, "APDU tag");
        byte[] c = r.take(r.berLen()); r.end(); return c;
    }

    // ---------------------------------------------------------------- AARQ (§6.1)
    public static byte[] aarq(byte[] stC, byte[] authValue, byte[] initReq) {
        return Bytes.tlv(0x60, Bytes.cat(
                Bytes.tlv(0xA1, Bytes.tlv(0x06, Ids.CTX_LN_CIPHER)),
                Bytes.tlv(0xA6, Bytes.tlv(0x04, stC)),
                Bytes.unhex("8A020780"),
                Bytes.tlv(0x8B, Ids.MECH_QHLS),
                Bytes.tlv(0xAC, Bytes.tlv(0x80, authValue)),
                Bytes.tlv(0xBE, Bytes.tlv(0x04, initReq))));
    }
    public record Aarq(byte[] ctx, byte[] stC, byte[] mech, byte[] authValue, byte[] initReq) {}
    static final int[] AARQ_TAGS = {0xA1, 0xA6, 0x8A, 0x8B, 0xAC, 0xBE};

    /** V9: exactly the six fields of §6.1, in order, each once. A foreign mechanism is reported as "MECH". */
    public static Aarq parseAarq(byte[] apdu, int qAuthMax) {
        List<El> els = elements(outer(apdu, 0x60, "V9"), "V9");
        if (els.size() != AARQ_TAGS.length) throw new Fail("V9", "AARQ has " + els.size() + " fields");
        for (int i = 0; i < AARQ_TAGS.length; i++)
            if (els.get(i).tag != AARQ_TAGS[i]) throw new Fail("V9", "unexpected AARQ field " + Integer.toHexString(els.get(i).tag));
        byte[] ctx = inner(els.get(0).value, 0x06, 7, "V9", "application-context-name");
        if (!Arrays.equals(ctx, Ids.CTX_LN_CIPHER)) throw new Fail("V9", "application context");
        byte[] stC = inner(els.get(1).value, 0x04, 8, "V6", "calling-AP-title");
        if (!Arrays.equals(els.get(2).value, new byte[] {0x07, (byte) 0x80})) throw new Fail("V9", "sender-acse-requirements");
        byte[] mech = els.get(3).value;
        if (!Arrays.equals(mech, Ids.MECH_QHLS)) throw new Fail("MECH", "mechanism is not Q-HLS");
        byte[] auth = inner(els.get(4).value, 0x80, -1, "V9", "calling-authentication-value");
        if (auth.length > qAuthMax) throw new Fail("V9", "authentication value longer than Q_AUTH_MAX");
        byte[] init = inner(els.get(5).value, 0x04, -1, "V9", "user-information");
        return new Aarq(ctx, stC, mech, auth, init);
    }

    // ---------------------------------------------------------------- AARE (§6.2)
    static byte[] resultEls(int result, int diag) {
        return Bytes.cat(Bytes.tlv(0xA1, Bytes.tlv(0x06, Ids.CTX_LN_CIPHER)),
                Bytes.tlv(0xA2, Bytes.tlv(0x02, Bytes.u8(result))),
                Bytes.tlv(0xA3, Bytes.tlv(0xA1, Bytes.tlv(0x02, Bytes.u8(diag)))));
    }
    public static byte[] aareAccepted(byte[] stS, byte[] authValue, byte[] initResp) {
        return Bytes.tlv(0x61, Bytes.cat(resultEls(Ids.RESULT_ACCEPTED, Ids.DIAG_AUTH_REQUIRED),
                Bytes.tlv(0xA4, Bytes.tlv(0x04, stS)),
                Bytes.unhex("88020780"),
                Bytes.tlv(0x89, Ids.MECH_QHLS),
                Bytes.tlv(0xAA, Bytes.tlv(0x80, authValue)),
                Bytes.tlv(0xBE, Bytes.tlv(0x04, initResp))));
    }
    /** Rejection: result, diagnostic, and for the retry hint (§10.4) the 0x1E blob. */
    public static byte[] aareRejected(int result, int diag, byte[] hintBlob) {
        return Bytes.tlv(0x61, Bytes.cat(resultEls(result, diag), hintBlob == null ? null : Bytes.tlv(0xAA, Bytes.tlv(0x80, hintBlob))));
    }
    public record Aare(int result, int diag, byte[] stS, byte[] authValue, byte[] initResp) {}
    static final int[] AARE_TAGS = {0xA1, 0xA2, 0xA3, 0xA4, 0x88, 0x89, 0xAA, 0xBE};

    /** Head-end side V9: accepted AAREs carry exactly the eight fields of §6.2; rejections carry A1, A2, A3 and optionally AA. */
    public static Aare parseAare(byte[] apdu) {
        List<El> els = elements(outer(apdu, 0x61, "V9"), "V9");
        if (els.size() < 3) throw new Fail("V9", "AARE too short");
        for (int i = 0; i < 3; i++) if (els.get(i).tag != AARE_TAGS[i]) throw new Fail("V9", "AARE field order");
        if (!Arrays.equals(inner(els.get(0).value, 0x06, 7, "V9", "context"), Ids.CTX_LN_CIPHER)) throw new Fail("V9", "context echo");
        int result = inner(els.get(1).value, 0x02, 1, "V9", "result")[0] & 0xFF;
        byte[] d = inner(els.get(2).value, 0xA1, -1, "V9", "diagnostic");
        int diag = inner(d, 0x02, 1, "V9", "diagnostic")[0] & 0xFF;
        if (result != Ids.RESULT_ACCEPTED) {
            byte[] auth = null;
            if (els.size() == 4 && els.get(3).tag == 0xAA) auth = inner(els.get(3).value, 0x80, -1, "V9", "hint");
            else if (els.size() != 3) throw new Fail("V9", "unexpected fields in rejection");
            return new Aare(result, diag, null, auth, null);
        }
        if (els.size() != AARE_TAGS.length) throw new Fail("V9", "AARE has " + els.size() + " fields");
        for (int i = 3; i < AARE_TAGS.length; i++)
            if (els.get(i).tag != AARE_TAGS[i]) throw new Fail("V9", "unexpected AARE field " + Integer.toHexString(els.get(i).tag));
        if (diag != Ids.DIAG_AUTH_REQUIRED) throw new Fail("V9", "accepted AARE must carry diagnostic 14");
        byte[] stS = inner(els.get(3).value, 0x04, 8, "V6", "responding-AP-title");
        if (!Arrays.equals(els.get(4).value, new byte[] {0x07, (byte) 0x80})) throw new Fail("V9", "responder-acse-requirements");
        if (!Arrays.equals(els.get(5).value, Ids.MECH_QHLS)) throw new Fail("V9", "mechanism echo");
        byte[] auth = inner(els.get(6).value, 0x80, -1, "V9", "responding-authentication-value");
        byte[] init = inner(els.get(7).value, 0x04, -1, "V9", "user-information");
        return new Aare(result, diag, stS, auth, init);
    }

    // ---------------------------------------------------------------- ACTION carriage (§6.3)
    static final byte[] ACTION_HEAD = Bytes.cat(Bytes.unhex("000F"), Ids.ASSOC_LN, Bytes.unhex("0101"));
    public static byte[] actionRequest(int invokeId, byte[] blob) {
        return Bytes.cat(Bytes.unhex("C301"), Bytes.u8(invokeId), ACTION_HEAD, Bytes.u8(0x09), Bytes.berLen(blob.length), blob);
    }
    public record Action(int invokeId, byte[] blob) {}
    /** Strict: action-request-normal on Association LN method 1 with an octet-string parameter. */
    public static Action parseActionRequest(byte[] apdu, String check) {
        Bytes.Reader r = new Bytes.Reader(apdu, check);
        r.expect(0xC3, "action-request"); r.expect(0x01, "action-request-normal");
        int inv = r.u8();
        if (!Arrays.equals(r.take(ACTION_HEAD.length), ACTION_HEAD)) throw new Fail(check, "ACTION target is not Association LN method 1");
        r.expect(0x09, "octet-string");
        byte[] blob = r.take(r.berLen()); r.end();
        return new Action(inv, blob);
    }
    public static byte[] actionResponseData(int invokeId, byte[] blob) {
        return Bytes.cat(Bytes.unhex("C701"), Bytes.u8(invokeId), Bytes.unhex("000100"), Bytes.u8(0x09), Bytes.berLen(blob.length), blob);
    }
    public static byte[] actionResponse(int invokeId, int result) {
        return Bytes.cat(Bytes.unhex("C701"), Bytes.u8(invokeId), Bytes.u8(result), Bytes.u8(0x00));
    }
    public record ActionRsp(int result, byte[] blob) {}
    public static ActionRsp parseActionResponse(byte[] apdu, int invokeId) {
        Bytes.Reader r = new Bytes.Reader(apdu, "V5");
        r.expect(0xC7, "action-response"); r.expect(0x01, "action-response-normal"); r.expect(invokeId, "invoke-id");
        int result = r.u8();
        if (result != 0) { r.expect(0x00, "no data"); r.end(); return new ActionRsp(result, null); }
        int has = r.u8();
        if (has == 0) { r.end(); return new ActionRsp(0, null); }
        r.expect(0x00, "data choice"); r.expect(0x09, "octet-string");
        byte[] blob = r.take(r.berLen()); r.end();
        return new ActionRsp(0, blob);
    }

    // ---------------------------------------------------------------- ded- APDUs (§11)
    public static final int DED_GET_REQ = 0xD0, DED_GET_RSP = 0xD4;
    public static byte[] protect(int tag, byte[] key, byte[] ak, byte[] st, long ic, byte[] plain) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(96, Bytes.cat(st, Bytes.u32(ic))));
            c.updateAAD(Bytes.cat(Bytes.u8(Ids.SC_QHLS), ak));
            byte[] ct = c.doFinal(plain);
            return Bytes.tlv(tag, Bytes.cat(Bytes.u8(Ids.SC_QHLS), Bytes.u32(ic), ct));
        } catch (java.security.GeneralSecurityException e) { throw new IllegalStateException(e); }
    }
    public record Opened(long ic, byte[] plain) {}
    /** Parses and decrypts; "DECIPHER" on any failure. The IC check (rule I1) is the caller's. */
    public static Opened unprotect(int tag, byte[] apdu, byte[] key, byte[] ak, byte[] st) {
        byte[] c = outer(apdu, tag, "DECIPHER");
        Bytes.Reader r = new Bytes.Reader(c, "DECIPHER");
        r.expect(Ids.SC_QHLS, "security control");
        long ic = Bytes.getU32(r.take(4), 0);
        byte[] ct = r.rest();
        try {
            Cipher x = Cipher.getInstance("AES/GCM/NoPadding");
            x.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(96, Bytes.cat(st, Bytes.u32(ic))));
            x.updateAAD(Bytes.cat(Bytes.u8(Ids.SC_QHLS), ak));
            return new Opened(ic, x.doFinal(ct));
        } catch (java.security.GeneralSecurityException e) { throw new Fail("DECIPHER", "authentication tag"); }
    }
    /** Gurux-compatible exception-response: D8 | state-error service-not-allowed | service-error [| expected IC]. */
    public static byte[] exceptionIc(long expected) { return Bytes.cat(Bytes.unhex("D80206"), Bytes.u32(expected)); }
    public static final byte[] EXCEPTION_DECIPHER = Bytes.unhex("D80205");

    // ---------------------------------------------------------------- GET (the measurement endpoint, §11)
    public static byte[] getRequest(int invokeId, int classId, byte[] ln, int attr) {
        return Bytes.cat(Bytes.unhex("C001"), Bytes.u8(invokeId), Bytes.u16(classId), ln, Bytes.u8(attr), Bytes.u8(0));
    }
}
