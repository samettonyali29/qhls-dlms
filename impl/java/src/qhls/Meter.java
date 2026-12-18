// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Meter (S) state machine, spec §9.2. One pending Q-HLS exchange per instance (one SAP_C). */
public final class Meter {
    public enum State { IDLE, AARE_SENT, MSG4_SENT, ASSOCIATED }

    /** Meter configuration and provisioned material (§4). */
    public static final class Config {
        public byte[] stS; public int ldaS = 1;
        public final List<Bundle> bundles = new ArrayList<>();           // own bundles, selected by kid_S (V7)
        public final Map<String, Map<MlKem.Param, Bundle>> clients = new HashMap<>();   // (SAP_C, ST_C) -> B_C per type (V8)
        public Set<Integer> allowed = Set.of(0x01, 0x02, 0x03, 0x04);   // A_S
        public final Map<Integer, Set<Integer>> minimumPolicy = new HashMap<>();   // SAP_C -> acceptable codes; absent = any
        public boolean carriageB = true;
        public int conformance = 0x00181D, maxPdu = 0x1000;
        public byte[] clock = Bytes.unhex("07EA0C1003" + "0C000000" + "8000" + "00");   // date-time (12 B): 2026-12-16 Wed 12:00:00.00, deviation unspecified, status 0
        public void addClient(int sapC, byte[] stC, Bundle bC) {
            clients.computeIfAbsent(key(sapC, stC), k -> new HashMap<>()).put(bC.param, bC.publicPart());
        }
        static String key(int sap, byte[] st) { return sap + "/" + Bytes.hex(st); }
        int qAuthMax() { return carriageB ? Ids.Q_AUTH_MAX_B : Ids.Q_AUTH_MAX_A; }
    }

    private final Config cfg; private final Rand rand;
    public Map<String, byte[]> trace;                      // test vectors only
    public final List<String> events = new ArrayList<>();
    public String lastFail;

    private State state = State.IDLE;
    private Transcript tr; private Profile sel; private int carriage;
    private byte[] stC, qC; private Bundle own, client; private P256.KeyPair qS;
    private Keys keys; private byte[] macCExpected; private long icS, expIcC;

    public Meter(Config cfg, Rand rand) { this.cfg = cfg; this.rand = rand; }
    public State state() { return state; }
    public Transcript transcript() { return tr; }

    /** One APDU in, at most one APDU out. sapC and ldaS are the addresses this APDU arrived with (T03, T04). */
    public byte[] handle(byte[] apdu, int sapC, int ldaS) {
        int tag = apdu.length == 0 ? -1 : apdu[0] & 0xFF;
        try {
            if (tag == 0x60) return onAarq(apdu, sapC, ldaS);          // a new AARQ replaces any pending state (§12.2)
            switch (state) {
                case AARE_SENT: if (tag == 0xC3) return onMsg3(apdu); break;
                case MSG4_SENT: if (tag == 0xC3) return onMsg5(apdu); break;
                case ASSOCIATED: if (tag == Apdu.DED_GET_REQ) return onGet(apdu); break;
                default: break;
            }
            // Single attempt (§9.2): anything else aborts.
            String was = state.name();
            abort("UNEXPECTED", "APDU " + Integer.toHexString(tag) + " in state " + was);
            return tag == 0xC3 && apdu.length > 2 ? Apdu.actionResponse(apdu[2] & 0xFF, Ids.ACTION_RW_DENIED) : Bytes.unhex("D80102");
        } catch (Fail f) {
            int inv = apdu.length > 2 ? apdu[2] & 0xFF : 0;
            abort(f.check, f.getMessage());
            return tag == 0xC3 ? Apdu.actionResponse(inv, Ids.ACTION_RW_DENIED) : Bytes.unhex("D80102");
        }
    }

    // ------------------------------------------------------------------ AARQ (both carriages)
    private byte[] onAarq(byte[] apdu, int sapC, int ldaS) {
        reset();
        try {
            Apdu.Aarq q = Apdu.parseAarq(apdu, cfg.qAuthMax());                                   // V9
            int type = Blobs.type(q.authValue());
            if (type == Ids.T_MSG1) carriage = Ids.CARRIAGE_A;
            else if (type == Ids.T_B1 && cfg.carriageB) carriage = Ids.CARRIAGE_B;
            else throw new Fail("V5", "blob type " + type);
            Bytes.Reader r = carriage == Ids.CARRIAGE_A ? Blobs.open(q.authValue(), Ids.T_MSG1) : Blobs.openB1(q.authValue());
            int enc = carriage == Ids.CARRIAGE_B ? r.u8() : -1;
            Blobs.Msg1 m1 = Blobs.readMsg1Body(r);                                               // V5
            if (carriage == Ids.CARRIAGE_A) r.end();
            stC = q.stC();
            checkTitles(stC, cfg.stS);                                                            // V6
            if (!P256.valid(m1.qC())) throw new Fail("V1", "Q_C");                                // V1
            own = null;
            for (Bundle b : cfg.bundles) if (Arrays.equals(b.kid, m1.kidS())) own = b;
            if (own == null) throw new Fail("V7", "unknown kid_S");                               // V7
            Apdu.Initiate init = Apdu.parseInitiateRequest(q.initReq());                         // V9
            sel = nego(m1.codes(), sapC);
            if (sel == null) { lastFail = "NEGO"; events.add("reject: no common profile"); return Apdu.aareRejected(Ids.RESULT_REJ_PERMANENT, Ids.DIAG_MECH_NOT_RECOGNISED, null); }
            Map<MlKem.Param, Bundle> cb = cfg.clients.get(Config.key(sapC, stC));
            client = cb == null ? null : cb.get(sel.stat);
            if (client == null) throw new Fail("V8", "no B_C for (SAP_C, ST_C)");                // V8
            if (carriage == Ids.CARRIAGE_B && enc != sel.code) {                                  // §10.4 retry hint
                events.add("retry hint: enc=" + enc + " sel=" + sel.code);
                Profile s = sel; reset();
                return Apdu.aareRejected(Ids.RESULT_REJ_TRANSIENT, Ids.DIAG_NO_REASON, Blobs.hint(s.code));
            }
            Blobs.Msg3 m3 = null;
            if (carriage == Ids.CARRIAGE_B) { m3 = Blobs.readMsg3Body(r, sel); r.end(); }        // V5 for the msg3 body
            qC = m1.qC();
            byte[] nS = rand.bytes("N_S", Ids.NONCE);
            qS = P256.generate(rand, "q_S");
            byte[] initResp = Apdu.initiateResponse(init.conformance() & cfg.conformance, cfg.maxPdu);
            tr = new Transcript();
            tr.add(Transcript.T00, new byte[] {(byte) Ids.VER, (byte) carriage});
            tr.add(Transcript.T01, q.ctx()); tr.add(Transcript.T02, q.mech());
            tr.add(Transcript.T03, Bytes.u16(sapC)); tr.add(Transcript.T04, Bytes.u16(ldaS));
            tr.add(Transcript.T05, stC); tr.add(Transcript.T06, q.initReq()); tr.add(Transcript.T07, m1.body());
            tr.add(Transcript.T08, cfg.stS); tr.add(Transcript.T09, initResp);
            Blobs.Msg2 m2 = new Blobs.Msg2(nS, sel.code, qS.pub);
            tr.add(Transcript.T0A, m2.body()); tr.add(Transcript.T0B, own.h); tr.add(Transcript.T0C, client.h);
            if (carriage == Ids.CARRIAGE_A) {
                state = State.AARE_SENT;
                return Apdu.aareAccepted(cfg.stS, Blobs.msg2(m2), initResp);
            }
            Blobs.Msg4 m4 = processMsg3(m3);
            state = State.MSG4_SENT;
            return Apdu.aareAccepted(cfg.stS, Blobs.b2(m2, m4), initResp);
        } catch (Fail f) {
            int diag = f.check.equals("MECH") ? Ids.DIAG_MECH_NOT_RECOGNISED : Ids.DIAG_AUTH_FAILURE;   // §12.1, §10.3
            abort(f.check, f.getMessage());
            return Apdu.aareRejected(Ids.RESULT_REJ_PERMANENT, diag, null);
        }
    }

    /** §10.1: first code in L_C that is known, in A_S, meets the minimum policy for SAP_C and matches the static type of the bundle kid_S selected. */
    private Profile nego(byte[] lC, int sapC) {
        Set<Integer> min = cfg.minimumPolicy.get(sapC);
        for (byte c : lC) {
            Profile p = Profile.of(c & 0xFF);
            if (p != null && cfg.allowed.contains(p.code) && (min == null || min.contains(p.code)) && p.stat == own.param) return p;
        }
        return null;
    }

    static void checkTitles(byte[] a, byte[] b) {
        if (a.length != 8 || b.length != 8) throw new Fail("V6", "system title length");
        if (Arrays.equals(a, new byte[8]) || Arrays.equals(b, new byte[8])) throw new Fail("V6", "all-zero system title");
        if (Arrays.equals(a, b)) throw new Fail("V6", "ST_C = ST_S");
    }

    // ------------------------------------------------------------------ msg3 -> msg4
    private byte[] onMsg3(byte[] apdu) {
        Apdu.Action a = Apdu.parseActionRequest(apdu, "V5");
        Blobs.Msg3 m3 = Blobs.parseMsg3(a.blob(), sel);                                        // V5, V3 lengths
        Blobs.Msg4 m4 = processMsg3(m3);
        state = State.MSG4_SENT;
        return Apdu.actionResponseData(a.invokeId(), Blobs.msg4(m4));
    }

    private Blobs.Msg4 processMsg3(Blobs.Msg3 m3) {
        if (sel.hasEph() && !MlKem.ekCheck(sel.eph, m3.epkE())) throw new Fail("V2", "epk_e");  // V2
        tr.add(Transcript.T0D, m3.ctS());
        if (sel.hasEph()) tr.add(Transcript.T0E, m3.epkE());
        byte[] kS = MlKem.decaps(own.kem, m3.ctS());                                           // V3, implicit rejection
        byte[][] c = MlKem.encaps(sel.stat, client.ek, rand.bytes("m_C", 32));
        byte[][] e = sel.hasEph() ? MlKem.encaps(sel.eph, m3.epkE(), rand.bytes("m_e", 32)) : null;
        byte[] zEcdh = P256.ecdh(qS.d, qC), zEs = P256.ecdh(own.ec.d, qC), zSe = P256.ecdh(qS.d, client.pub);
        tr.add(Transcript.T0F, c[0]);
        if (e != null) tr.add(Transcript.T10, e[0]);
        byte[] th2 = tr.hash();
        byte[] ikm = Bytes.cat(zEcdh, zEs, zSe, kS, c[1], e == null ? null : e[1]);
        if (trace != null) {
            trace.put("S.Z_ecdh", zEcdh.clone()); trace.put("S.Z_es", zEs.clone()); trace.put("S.Z_se", zSe.clone());
            trace.put("S.K_S", kS.clone()); trace.put("S.K_C", c[1].clone()); if (e != null) trace.put("S.K_e", e[1].clone());
        }
        keys = Keys.derive(th2, ikm, trace, "S");
        byte[] macS = keys.macS(th2);
        tr.add(Transcript.T11, macS);
        byte[] th3 = tr.hash();
        macCExpected = keys.macC(th3);
        if (trace != null) { trace.put("S.MAC_S", macS.clone()); trace.put("S.TH3", th3); }
        qS.erase(); Bytes.erase(zEcdh, zEs, zSe, kS, c[1], ikm); if (e != null) Bytes.erase(e[1]);   // §12.3, after msg4
        return new Blobs.Msg4(c[0], e == null ? null : e[0], macS);
    }

    // ------------------------------------------------------------------ msg5 -> msg6, accept_S
    private byte[] onMsg5(byte[] apdu) {
        Apdu.Action a = Apdu.parseActionRequest(apdu, "V5");
        byte[] macC = Blobs.parseMsg5(a.blob());
        if (!MessageDigest.isEqual(macC, macCExpected)) throw new Fail("MAC_C", "MAC_C mismatch");   // V11
        events.add("accept_S");
        keys.eraseHandshake();                                                                   // §12.3, at acceptance
        icS = 1; expIcC = 1;
        state = State.ASSOCIATED;
        return Apdu.actionResponse(a.invokeId(), 0);
    }

    // ------------------------------------------------------------------ protected GET (§11)
    private byte[] onGet(byte[] apdu) {
        Apdu.Opened o;
        try { o = Apdu.unprotect(Apdu.DED_GET_REQ, apdu, keys.kDed, keys.ak, stC); }
        catch (Fail f) { lastFail = "DECIPHER"; events.add("deciphering error"); return Apdu.EXCEPTION_DECIPHER; }
        if (o.ic() < expIcC) { lastFail = "I1"; events.add("IC replay: " + o.ic() + " < " + expIcC); return Apdu.exceptionIc(expIcC); }  // rule I1
        expIcC = o.ic() + 1;
        if (trace != null) trace.put("S.get_request_plain", o.plain());
        Bytes.Reader r = new Bytes.Reader(o.plain(), "GET");
        r.expect(0xC0, "get-request"); r.expect(0x01, "get-request-normal");
        int inv = r.u8(), cls = r.u16(); byte[] ln = r.take(6); int attr = r.u8(); r.expect(0x00, "no selective access"); r.end();
        byte[] plain = (cls == 8 && Arrays.equals(ln, new byte[] {0, 0, 1, 0, 0, (byte) 255}) && attr == 2)
                ? Bytes.cat(Bytes.unhex("C401"), Bytes.u8(inv), Bytes.unhex("00090C"), cfg.clock)
                : Bytes.cat(Bytes.unhex("C401"), Bytes.u8(inv), Bytes.unhex("0104"));         // object-undefined
        if (trace != null) trace.put("S.get_response_plain", plain);
        return Apdu.protect(Apdu.DED_GET_RSP, keys.kDed, keys.ak, cfg.stS, icS++, plain);
    }

    // ------------------------------------------------------------------ errors and erasure (§12)
    private void abort(String check, String detail) {
        lastFail = check;
        events.add("fail " + check + " (" + detail + ") -> IDLE");
        reset();
    }
    private void reset() {
        if (qS != null) qS.erase();
        if (keys != null) keys.eraseAll();
        tr = null; sel = null; qS = null; keys = null; macCExpected = null; client = null; qC = null;
        state = State.IDLE;
    }
}
