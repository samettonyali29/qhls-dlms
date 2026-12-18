// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Head-end (C) state machine, spec §9.3. */
public final class HeadEnd {
    public enum State { IDLE, AARQ_SENT, MSG3_SENT, MSG5_SENT, ASSOCIATED }

    public static final class Config {
        public byte[] stC; public int sapC = 1, ldaS = 1;
        public final Map<MlKem.Param, Bundle> own = new HashMap<>();   // B_C per static type
        public byte[] stS; public Bundle meter;                         // commissioned B_S (public) and ST_S (§4.2)
        public boolean qhlsCapable = true;                              // pinning (§10.3)
        public byte[] offered = {0x01, 0x02, 0x03, 0x04};               // L_C, in order of preference
        public int carriage = Ids.CARRIAGE_A;
        public int conformance = 0x621E5D, maxPdu = 0x1000;
        public int invokeId = 0xC1;
    }

    private final Config cfg; private final Rand rand;
    public Map<String, byte[]> trace;
    public final List<String> events = new ArrayList<>();
    public String lastFail;
    /** Set when the meter answered with a retry hint that may be followed (§10.4). */
    public Integer retrySel;

    private State state = State.IDLE;
    private Transcript tr; private Profile enc, sel; private boolean retried;
    private byte[] initReq; private P256.KeyPair qC; private MlKem.KeyPair eph;
    private Blobs.Msg3 m3; private byte[] kS, qS; private Keys keys; private long icC, expIcS;

    public HeadEnd(Config cfg, Rand rand) { this.cfg = cfg; this.rand = rand; }
    public State state() { return state; }
    public Transcript transcript() { return tr; }
    public Profile selected() { return sel; }

    /** IDLE -> AARQ_SENT. forcedEnc is the profile from a retry hint; null for a first attempt. */
    public byte[] open(Integer forcedEnc) {
        reset();
        if (!cfg.qhlsCapable) throw new IllegalStateException("meter not commissioned for Q-HLS");
        retrySel = null;
        retried = forcedEnc != null;                                                           // at most one retry (§10.4)
        Meter.checkTitles(cfg.stC, cfg.stS);                                                   // V6 on own configuration
        byte[] nC = rand.bytes("N_C", Ids.NONCE);
        qC = P256.generate(rand, "q_C");
        Blobs.Msg1 m1 = new Blobs.Msg1(nC, cfg.meter.kid, cfg.offered.clone(), qC.pub);
        initReq = Apdu.initiateRequest(cfg.conformance, cfg.maxPdu);
        byte[] blob;
        if (cfg.carriage == Ids.CARRIAGE_B) {
            enc = forcedEnc != null ? Profile.of(forcedEnc) : firstUsable();
            if (enc == null) throw new IllegalStateException("no usable profile in L_C");
            m3 = makeMsg3(enc);
            blob = Blobs.b1(enc.code, m1, m3);
        } else {
            blob = Blobs.msg1(m1);
        }
        tr = new Transcript();
        tr.add(Transcript.T00, new byte[] {(byte) Ids.VER, (byte) cfg.carriage});
        tr.add(Transcript.T01, Ids.CTX_LN_CIPHER); tr.add(Transcript.T02, Ids.MECH_QHLS);
        tr.add(Transcript.T03, Bytes.u16(cfg.sapC)); tr.add(Transcript.T04, Bytes.u16(cfg.ldaS));
        tr.add(Transcript.T05, cfg.stC); tr.add(Transcript.T06, initReq); tr.add(Transcript.T07, m1.body());
        state = State.AARQ_SENT;
        return Apdu.aarq(cfg.stC, blob, initReq);
    }

    /** First code in L_C that is known and matches the static type of the commissioned B_S (§5.2). */
    private Profile firstUsable() {
        for (byte c : cfg.offered) { Profile p = Profile.of(c & 0xFF); if (p != null && p.stat == cfg.meter.param) return p; }
        return null;
    }

    private Blobs.Msg3 makeMsg3(Profile p) {
        byte[][] s = MlKem.encaps(p.stat, cfg.meter.ek, rand.bytes("m_S", 32));
        kS = s[1];
        eph = p.hasEph() ? MlKem.keygen(p.eph, rand.bytes("seed_e", 64)) : null;
        return new Blobs.Msg3(s[0], eph == null ? null : eph.ek);
    }

    /** Feed the meter's response. Returns the next APDU, or null when the exchange is finished or failed. */
    public byte[] onResponse(byte[] apdu) {
        try {
            switch (state) {
                case AARQ_SENT: return onAare(apdu);
                case MSG3_SENT: return onMsg4(apdu);
                case MSG5_SENT: return onMsg6(apdu);
                default: throw new Fail("UNEXPECTED", "response in state " + state);
            }
        } catch (Fail f) {
            lastFail = f.check; events.add("fail " + f.check + " (" + f.getMessage() + ") -> IDLE");
            reset();
            return null;
        }
    }

    private byte[] onAare(byte[] apdu) {
        Apdu.Aare a = Apdu.parseAare(apdu);                                                    // V9
        if (a.result() != Ids.RESULT_ACCEPTED) {
            if (a.result() == Ids.RESULT_REJ_TRANSIENT && a.authValue() != null && cfg.carriage == Ids.CARRIAGE_B) {
                int s = Blobs.parseHint(a.authValue());
                Profile p = Profile.of(s);
                // §10.4: the hint only changes which profile C encapsulates for first; L_C is never changed.
                if (retried) throw new Fail("RETRY", "second retry hint refused");
                if (p == null || !Blobs.contains(cfg.offered, s) || p.stat != cfg.meter.param) throw new Fail("V10", "hint outside L_C or pinning policy");
                events.add("retry hint -> encapsulate for " + s);
                reset();
                retrySel = s;
                return null;
            }
            throw new Fail("REJECTED", "AARE result " + a.result() + " diagnostic " + a.diag());
        }
        // V12 (spec 9.1). The code carried this check from the start, labelled V6; the
        // specification did not require it until 18 Dec 2026, when M1 showed its absence
        // costs meter-side KCI resistance. Relabelled, not added.
        if (!Arrays.equals(a.stS(), cfg.stS)) throw new Fail("V12", "responding-AP-title is not the commissioned ST_S");
        Meter.checkTitles(cfg.stC, a.stS());                                                   // V6
        Apdu.parseInitiateResponse(a.initResp());                                              // V9
        Bytes.Reader r = cfg.carriage == Ids.CARRIAGE_A ? Blobs.open(a.authValue(), Ids.T_MSG2) : Blobs.openB2(a.authValue());
        Blobs.Msg2 m2 = Blobs.readMsg2Body(r);                                                 // V5
        sel = Profile.of(m2.sel());
        if (sel == null || !Blobs.contains(cfg.offered, m2.sel()) || sel.stat != cfg.meter.param) throw new Fail("V10", "sel");   // V10
        if (cfg.carriage == Ids.CARRIAGE_B && sel != enc) throw new Fail("V10", "sel differs from the encapsulated profile");
        if (!P256.valid(m2.qS())) throw new Fail("V1", "Q_S");                                  // V1
        Bundle mine = cfg.own.get(sel.stat);
        if (mine == null) throw new Fail("V10", "no own bundle for the selected static type");
        qS = m2.qS();
        tr.add(Transcript.T08, a.stS()); tr.add(Transcript.T09, a.initResp()); tr.add(Transcript.T0A, m2.body());
        tr.add(Transcript.T0B, cfg.meter.h); tr.add(Transcript.T0C, mine.h);
        if (cfg.carriage == Ids.CARRIAGE_A) {
            r.end();
            m3 = makeMsg3(sel);
            addMsg3();
            state = State.MSG3_SENT;
            return Apdu.actionRequest(cfg.invokeId, Blobs.msg3(m3));
        }
        addMsg3();
        Blobs.Msg4 m4 = Blobs.readMsg4Body(r, sel); r.end();                                  // V5
        return processMsg4(m4, mine);
    }

    private void addMsg3() {
        tr.add(Transcript.T0D, m3.ctS());
        if (sel.hasEph()) tr.add(Transcript.T0E, m3.epkE());
    }

    private byte[] onMsg4(byte[] apdu) {
        Apdu.ActionRsp ar = Apdu.parseActionResponse(apdu, cfg.invokeId);
        if (ar.result() != 0 || ar.blob() == null) throw new Fail("REJECTED", "ACTION result " + ar.result());
        return processMsg4(Blobs.parseMsg4(ar.blob(), sel), cfg.own.get(sel.stat));          // V5, V3
    }

    private byte[] processMsg4(Blobs.Msg4 m4, Bundle mine) {
        byte[] kC = MlKem.decaps(mine.kem, m4.ctC());                                          // V3
        byte[] kE = sel.hasEph() ? MlKem.decaps(eph, m4.ctE()) : null;
        byte[] zEcdh = P256.ecdh(qC.d, qS), zEs = P256.ecdh(qC.d, cfg.meter.pub), zSe = P256.ecdh(mine.ec.d, qS);
        tr.add(Transcript.T0F, m4.ctC());
        if (sel.hasEph()) tr.add(Transcript.T10, m4.ctE());
        byte[] th2 = tr.hash();
        byte[] ikm = Bytes.cat(zEcdh, zEs, zSe, kS, kC, kE);
        if (trace != null) {
            trace.put("C.Z_ecdh", zEcdh.clone()); trace.put("C.Z_es", zEs.clone()); trace.put("C.Z_se", zSe.clone());
            trace.put("C.K_S", kS.clone()); trace.put("C.K_C", kC.clone()); if (kE != null) trace.put("C.K_e", kE.clone());
        }
        keys = Keys.derive(th2, ikm, trace, "C");
        if (!MessageDigest.isEqual(keys.macS(th2), m4.macS())) throw new Fail("MAC_S", "MAC_S mismatch");   // V11
        events.add("accept_C");
        tr.add(Transcript.T11, m4.macS());
        byte[] th3 = tr.hash();
        byte[] macC = keys.macC(th3);
        if (trace != null) { trace.put("C.TH3", th3); trace.put("C.MAC_C", macC.clone()); }
        qC.erase(); if (eph != null) eph.erase();                                              // §12.3, after msg5
        Bytes.erase(zEcdh, zEs, zSe, kS, kC, kE, ikm);
        state = State.MSG5_SENT;
        return Apdu.actionRequest(cfg.invokeId, Blobs.msg5(macC));
    }

    private byte[] onMsg6(byte[] apdu) {
        Apdu.ActionRsp ar = Apdu.parseActionResponse(apdu, cfg.invokeId);
        if (ar.result() != 0 || ar.blob() != null) throw new Fail("REJECTED", "msg6 result " + ar.result());
        keys.eraseHandshake();
        icC = 1; expIcS = 1;
        state = State.ASSOCIATED;
        events.add("associated");
        return null;
    }

    // ------------------------------------------------------------------ protected GET (§11)
    public byte[] get(int classId, byte[] ln, int attr) {
        if (state != State.ASSOCIATED) throw new IllegalStateException("not associated");
        byte[] plain = Apdu.getRequest(cfg.invokeId, classId, ln, attr);
        if (trace != null) trace.put("C.get_request_plain", plain);
        return Apdu.protect(Apdu.DED_GET_REQ, keys.kDed, keys.ak, cfg.stC, icC++, plain);
    }
    /** Returns the plaintext get-response; fails on a bad tag or a replayed IC (rule I1). */
    public byte[] onGetResponse(byte[] apdu) {
        Apdu.Opened o = Apdu.unprotect(Apdu.DED_GET_RSP, apdu, keys.kDed, keys.ak, cfg.stS);
        if (o.ic() < expIcS) throw new Fail("I1", "response IC replay");
        expIcS = o.ic() + 1;
        if (trace != null) trace.put("C.get_response_plain", o.plain());
        return o.plain();
    }

    private void reset() {
        if (qC != null) qC.erase();
        if (eph != null) eph.erase();
        if (keys != null) keys.eraseAll();
        Bytes.erase(kS);
        tr = null; sel = null; qC = null; eph = null; kS = null; keys = null; m3 = null; qS = null;
        state = State.IDLE;
    }
}
