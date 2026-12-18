// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.UnaryOperator;

/** Self-tests, Appendix B positive vectors (one JSON per profile and carriage) and negative vectors.
 *  usage: java -cp out qhls.Vectors <output-dir> */
public final class Vectors {
    static final byte[] ST_C = "HES00001".getBytes(), ST_S = "MTR00001".getBytes();
    static final byte[] CLOCK_LN = {0, 0, 1, 0, 0, (byte) 255};
    static int failures = 0;

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args.length > 0 ? args[0] : "vectors");
        Files.createDirectories(out);
        selfTests();
        // Positive vectors: each profile in both carriages.
        Object[][] plans = {
            {Profile.STANDARD, "01020304"}, {Profile.COMPACT, "02010403"}, {Profile.LIGHT, "03010204"}, {Profile.STATIC, "04010203"}};
        for (Object[] pl : plans) for (int car : new int[] {Ids.CARRIAGE_A, Ids.CARRIAGE_B}) {
            Profile p = (Profile) pl[0];
            Setup s = new Setup("QHLS-v0 TV " + p + " " + car, p.stat, car, Bytes.unhex((String) pl[1]), Set.of(0x01, 0x02, 0x03, 0x04));
            Map<String, Object> v = s.vector(p, null);
            write(out.resolve(String.format("qhls_v0_%02x_%s.json", p.code, car == Ids.CARRIAGE_A ? "a" : "b")), v);
        }
        // Carriage (b) retry: C encapsulates for Standard first, the meter allows only Compact and Static.
        Setup rs = new Setup("QHLS-v0 TV retry", MlKem.Param.K768, Ids.CARRIAGE_B, Bytes.unhex("01020403"), Set.of(0x02, 0x04));
        write(out.resolve("qhls_v0_retry_b.json"), rs.vector(Profile.COMPACT, null));
        // Negative vectors.
        write(out.resolve("qhls_v0_negative.json"), negatives());
        System.out.println(failures == 0 ? "ALL CHECKS PASSED" : failures + " CHECK(S) FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    static void check(boolean ok, String what) {
        System.out.println((ok ? "  ok   " : "  FAIL ") + what);
        if (!ok) failures++;
    }
    static void write(Path p, Object o) throws Exception { Files.writeString(p, Json.write(o)); System.out.println("wrote " + p); }

    // ------------------------------------------------------------------ primitive self-tests
    static void selfTests() throws Exception {
        System.out.println("self-tests");
        byte[] okm = Kdf.expand(Kdf.extract(Bytes.unhex("000102030405060708090a0b0c"), Bytes.unhex("0b".repeat(22))), Bytes.unhex("f0f1f2f3f4f5f6f7f8f9"), 42);
        check(Bytes.hex(okm).equals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"), "HKDF RFC 5869 test case 1");
        java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("EC");
        g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        java.security.KeyPair kp = g.generateKeyPair();
        java.math.BigInteger s = ((java.security.interfaces.ECPrivateKey) kp.getPrivate()).getS();
        java.security.spec.ECPoint w = ((java.security.interfaces.ECPublicKey) kp.getPublic()).getW();
        check(Arrays.equals(P256.pub(s), Bytes.cat(P256.fixed32(w.getAffineX()), P256.fixed32(w.getAffineY()))), "P-256 public key derivation agrees with the JDK");
        Rand.Test r = new Rand.Test("selftest");
        P256.KeyPair a = P256.generate(r, "a"), b = P256.generate(r, "b");
        check(Arrays.equals(P256.ecdh(a.d, b.pub), P256.ecdh(b.d, a.pub)), "ECDH is symmetric");
        byte[] bad = a.pub.clone(); bad[63] ^= 1;
        check(P256.valid(a.pub) && !P256.valid(bad) && !P256.valid(new byte[64]), "V1 accepts a valid point, rejects an off-curve point and (0,0)");
        MlKem.KeyPair k = MlKem.keygen(MlKem.Param.K768, r.bytes("k", 64));
        byte[] ek = k.ek.clone(); ek[0] = (byte) 0xFF; ek[1] |= 0x0F;
        check(MlKem.ekCheck(MlKem.Param.K768, k.ek) && !MlKem.ekCheck(MlKem.Param.K768, ek), "V2 modulus check");
        byte[][] e = MlKem.encaps(MlKem.Param.K768, k.ek, r.bytes("m", 32));
        check(Arrays.equals(MlKem.decaps(k, e[0]), e[1]), "ML-KEM-768 round trip");
    }

    // ------------------------------------------------------------------ deterministic setup and driver
    static final class Setup {
        final Rand.Test rand; final HeadEnd.Config cc = new HeadEnd.Config(); final Meter.Config mc = new Meter.Config();
        final HeadEnd c; final Meter m; final Bundle bS, bC768, bC512;
        final Map<String, byte[]> trace = new LinkedHashMap<>();
        final List<Map<String, Object>> wire = new ArrayList<>();

        Setup(String seed, MlKem.Param meterType, int carriage, byte[] offered, Set<Integer> allowed) {
            rand = new Rand.Test(seed);
            bS = Bundle.generate(meterType, rand, "S");
            bC768 = Bundle.generate(MlKem.Param.K768, rand, "C");
            bC512 = Bundle.generate(MlKem.Param.K512, rand, "C");
            mc.stS = ST_S.clone(); mc.bundles.add(bS); mc.allowed = allowed;
            mc.addClient(cc.sapC, ST_C, bC768); mc.addClient(cc.sapC, ST_C, bC512);
            cc.stC = ST_C.clone(); cc.stS = ST_S.clone(); cc.meter = bS.publicPart();
            cc.own.put(MlKem.Param.K768, bC768); cc.own.put(MlKem.Param.K512, bC512);
            cc.offered = offered; cc.carriage = carriage;
            c = new HeadEnd(cc, rand); m = new Meter(mc, rand);
            c.trace = trace; m.trace = trace;
        }

        /** Runs the handshake; apduTamper may rewrite any APDU on the wire ("C>S"/"S>C", index). */
        void handshake(BiFunction<String, byte[], byte[]> apduTamper) {
            byte[] req = c.open(null);
            int guard = 0;
            while (req != null && guard++ < 10) {
                byte[] sent = req;
                req = apduTamper == null ? req : apduTamper.apply("C>S#" + wire.size(), req);
                log("C>S", req, sent);
                byte[] produced = m.handle(req, cc.sapC, cc.ldaS);
                byte[] rsp = apduTamper == null ? produced : apduTamper.apply("S>C#" + wire.size(), produced);
                log("S>C", rsp, produced);
                req = c.onResponse(rsp);
                if (req == null && c.retrySel != null) req = c.open(c.retrySel);
            }
        }
        byte[] send(byte[] req) { log("C>S", req, req); byte[] rsp = m.handle(req, cc.sapC, cc.ldaS); log("S>C", rsp, rsp); return rsp; }
        /** hex = the bytes delivered; original = what the sender produced, present only if an attacker changed it. */
        void log(String dir, byte[] apdu, byte[] original) {
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("dir", dir); e.put("name", name(dir, apdu)); e.put("len", apdu.length); e.put("hex", apdu);
            if (!Arrays.equals(apdu, original)) e.put("original", original);
            wire.add(e);
        }
        static String name(String dir, byte[] a) {
            switch (a[0] & 0xFF) {
                case 0x60: return "AARQ";
                case 0x61: return "AARE";
                case 0xC3: return "ACTION-Request";
                case 0xC7: return "ACTION-Response";
                case 0xD0: return "ded-get-request";
                case 0xD4: return "ded-get-response";
                case 0xD8: return "exception-response";
                default: return "?";
            }
        }

        Map<String, Object> vector(Profile expect, int[] expectLens) {
            System.out.println("vector " + expect + " carriage " + (cc.carriage == Ids.CARRIAGE_A ? "a" : "b") + " L_C=" + Bytes.hex(cc.offered) + " A_S=" + mc.allowed);
            handshake(null);
            check(c.state() == HeadEnd.State.ASSOCIATED && m.state() == Meter.State.ASSOCIATED, "both sides ASSOCIATED");
            check(c.events.contains("accept_C") && m.events.contains("accept_S"), "accept_C and accept_S events");
            check(c.selected() == expect, "selected profile " + expect);
            // Both sides must hold the same transcript items and the same derived values.
            check(sameItems(c.transcript(), m.transcript()), "transcripts identical (" + m.transcript().items.size() + " items)");
            for (String k : List.of("Z_ecdh", "Z_es", "Z_se", "K_S", "K_C", "K_e", "IKM", "TH2", "PRK", "K_fin_S", "K_fin_C", "K_ded", "AK_sess", "K_exp", "TH3"))
                if (trace.containsKey("S." + k) || trace.containsKey("C." + k))
                    check(Arrays.equals(trace.get("S." + k), trace.get("C." + k)), "C and S agree on " + k);
            // First protected GET and a check that a replay is refused.
            byte[] getReq = c.get(8, CLOCK_LN, 2);
            byte[] getRsp = send(getReq);
            byte[] plain = c.onGetResponse(getRsp);
            check(mc.clock.length == 12 && Arrays.equals(plain, Bytes.cat(Bytes.unhex("C401C100090C"), mc.clock)), "protected GET returns the 12-byte clock");
            checkSizes(expect);
            return dump(expect, getReq, getRsp);
        }

        void checkSizes(Profile p) {
            // spec §13.1 / qhls_sizes.py --per-message (v0.2, carriage (b) AARQ includes the enc byte).
            Map<Profile, int[]> a = Map.of(Profile.STANDARD, new int[] {156, 156, 2291, 2204, 33, 5}, Profile.COMPACT, new int[] {156, 156, 1907, 1884, 33, 5},
                    Profile.LIGHT, new int[] {156, 156, 1587, 1564, 33, 5}, Profile.STATIC, new int[] {156, 156, 1107, 1116, 33, 5});
            Map<Profile, int[]> b = Map.of(Profile.STANDARD, new int[] {2434, 2353, 33, 5}, Profile.COMPACT, new int[] {2050, 2033, 33, 5},
                    Profile.LIGHT, new int[] {1730, 1713, 33, 5}, Profile.STATIC, new int[] {1250, 1265, 33, 5});
            int[] exp = (cc.carriage == Ids.CARRIAGE_A ? a : b).get(p);
            List<Map<String, Object>> hs = wire.subList(wire.size() - exp.length - 2, wire.size() - 2);   // last handshake, before the GET
            int[] got = hs.stream().mapToInt(e -> (Integer) e.get("len")).toArray();
            check(Arrays.equals(got, exp), "APDU sizes " + Arrays.toString(got) + " match spec §13.1 " + Arrays.toString(exp));
        }

        Map<String, Object> dump(Profile p, byte[] getReq, byte[] getRsp) {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("spec", "Q-HLS v0.2 (spec/QHLS_spec_v0.md), produced by impl/java qhls.Vectors");
            v.put("profile", String.format("0x%02x %s", p.code, p));
            v.putAll(context());
            return finish(v, getReq, getRsp);
        }

        /** Everything needed to replay the meter: carriage, randomness, configuration, bundles, wire. */
        Map<String, Object> context() {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("carriage", cc.carriage == Ids.CARRIAGE_A ? "a" : "b");
            Map<String, Object> rng = new LinkedHashMap<>();
            rng.put("mode", "Appendix B deterministic: draw = SHA-256(seed || label || u32 counter) || ..., truncated");
            rng.put("draws", rand.draws);
            v.put("rng", rng);
            Map<String, Object> cfg = new LinkedHashMap<>();
            cfg.put("ST_C", cc.stC); cfg.put("ST_S", mc.stS); cfg.put("SAP_C", cc.sapC); cfg.put("LDA_S", cc.ldaS);
            cfg.put("L_C", cc.offered); cfg.put("A_S", mc.allowed.stream().sorted().map(x -> String.format("%02x", x)).toList());
            cfg.put("client_conformance", String.format("%06x", cc.conformance)); cfg.put("meter_conformance", String.format("%06x", mc.conformance));
            cfg.put("max_pdu_client", cc.maxPdu); cfg.put("max_pdu_meter", mc.maxPdu); cfg.put("clock", mc.clock);
            v.put("config", cfg);
            Map<String, Object> bun = new LinkedHashMap<>();
            bun.put("S", bundle(bS)); bun.put("C_768", bundle(bC768)); bun.put("C_512", bundle(bC512));
            v.put("bundles", bun);
            v.put("apdus", wire);
            return v;
        }

        Map<String, Object> finish(Map<String, Object> v, byte[] getReq, byte[] getRsp) {
            List<Object> items = new ArrayList<>();
            for (Object[] it : m.transcript().items) {
                Map<String, Object> e = new LinkedHashMap<>(); e.put("tag", String.format("T%02X", (Integer) it[0])); e.put("value", it[1]); items.add(e);
            }
            v.put("transcript", items);
            Map<String, Object> sec = new LinkedHashMap<>();
            for (Map.Entry<String, byte[]> e : trace.entrySet()) if (e.getKey().startsWith("S.") && !e.getKey().contains("get_")) sec.put(e.getKey().substring(2), e.getValue());
            sec.put("MAC_C", trace.get("C.MAC_C"));
            v.put("handshake", sec);
            Map<String, Object> get = new LinkedHashMap<>();
            get.put("request_plain", trace.get("C.get_request_plain")); get.put("request_apdu", getReq);
            get.put("response_plain", trace.get("S.get_response_plain")); get.put("response_apdu", getRsp);
            v.put("first_protected_get", get);
            return v;
        }
        static Map<String, Object> bundle(Bundle b) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("param", b.param.name); m.put("kem_seed_d_z", b.kem.seed); m.put("ek", b.ek);
            m.put("ecdh_scalar", b.ec.d); m.put("ecdh_pub", b.pub); m.put("h", b.h); m.put("kid", b.kid);
            return m;
        }
    }

    static boolean sameItems(Transcript a, Transcript b) {
        if (a == null || b == null || a.items.size() != b.items.size()) return false;
        for (int i = 0; i < a.items.size(); i++)
            if (!a.items.get(i)[0].equals(b.items.get(i)[0]) || !Arrays.equals((byte[]) a.items.get(i)[1], (byte[]) b.items.get(i)[1])) return false;
        return true;
    }

    // ------------------------------------------------------------------ negative vectors (Appendix B item 4)
    static byte[] flip(byte[] b, int off) { byte[] x = b.clone(); x[off] ^= 0x01; return x; }

    /** On-path attacker that rewrites the named blob (msg1..msg5, b1, b2) inside whichever APDU carries it,
     *  re-encoding the APDU. The sender has already bound its own values into its transcript. */
    static BiFunction<String, byte[], byte[]> blob(String name, UnaryOperator<byte[]> f) {
        return (k, a) -> {
            switch (a[0] & 0xFF) {
                case 0x60: {
                    Apdu.Aarq q = Apdu.parseAarq(a, 0xFFFF);
                    String n = Blobs.type(q.authValue()) == Ids.T_B1 ? "b1" : "msg1";
                    return n.equals(name) ? Apdu.aarq(q.stC(), f.apply(q.authValue()), q.initReq()) : a;
                }
                case 0x61: {
                    Apdu.Aare r = Apdu.parseAare(a);
                    if (r.result() != Ids.RESULT_ACCEPTED) return a;
                    String n = Blobs.type(r.authValue()) == Ids.T_B2 ? "b2" : "msg2";
                    return n.equals(name) ? Apdu.aareAccepted(r.stS(), f.apply(r.authValue()), r.initResp()) : a;
                }
                case 0xC3: {
                    Apdu.Action x = Apdu.parseActionRequest(a, "test");
                    return ("msg" + x.blob()[1]).equals(name) ? Apdu.actionRequest(x.invokeId(), f.apply(x.blob())) : a;
                }
                case 0xC7: {
                    Apdu.ActionRsp r = Apdu.parseActionResponse(a, a[2] & 0xFF);
                    return r.blob() != null && "msg4".equals(name) ? Apdu.actionResponseData(a[2] & 0xFF, f.apply(r.blob())) : a;
                }
                default: return a;
            }
        };
    }

    static List<Object> negatives() {
        System.out.println("negative vectors (Q-HLS-Standard, L_C=01020304)");
        List<Object> out = new ArrayList<>();
        int ctS = 1088, ekE = 1184, ctC = 1088;
        int A = Ids.CARRIAGE_A, B = Ids.CARRIAGE_B;
        neg(out, "flip bit in ct_S (msg3)", A, blob("msg3", b -> flip(b, 2 + 10)), "C", "MAC_S");
        neg(out, "flip bit in epk_e rho (msg3)", A, blob("msg3", b -> flip(b, 2 + ctS + ekE - 1)), "C", "MAC_S");
        neg(out, "epk_e coefficient >= q (msg3)", A, blob("msg3", b -> { byte[] x = b.clone(); x[2 + ctS] = (byte) 0xFF; x[3 + ctS] |= 0x0F; return x; }), "S", "V2");
        neg(out, "flip bit in ct_C (msg4)", A, blob("msg4", b -> flip(b, 2 + 10)), "C", "MAC_S");
        neg(out, "flip bit in ct_e (msg4)", A, blob("msg4", b -> flip(b, 2 + ctC + 10)), "C", "MAC_S");
        neg(out, "flip bit in MAC_S (msg4)", A, blob("msg4", b -> flip(b, b.length - 1)), "C", "MAC_S");
        neg(out, "flip bit in MAC_C (msg5)", A, blob("msg5", b -> flip(b, b.length - 1)), "S", "MAC_C");
        neg(out, "flip bit in Q_C (msg1)", A, blob("msg1", b -> flip(b, b.length - 1)), "S", "V1");
        neg(out, "flip bit in Q_S (msg2)", A, blob("msg2", b -> flip(b, b.length - 1)), "C", "V1");
        neg(out, "flip bit in N_C (msg1)", A, blob("msg1", b -> flip(b, 2)), "C", "MAC_S");
        neg(out, "L_C first code 01 -> 00 (msg1)", A, blob("msg1", b -> flip(b, 27)), "C", "MAC_S");
        neg(out, "L_C duplicate code (msg1)", A, blob("msg1", b -> { byte[] x = b.clone(); x[28] = x[27]; return x; }), "S", "V5");
        neg(out, "sel 01 -> 00 (msg2)", A, blob("msg2", b -> flip(b, 18)), "C", "V10");
        neg(out, "sel 01 -> 03, in L_C but wrong static type (msg2)", A, blob("msg2", b -> { byte[] x = b.clone(); x[18] = 3; return x; }), "C", "V10");
        neg(out, "wrong kid_S (msg1)", A, blob("msg1", b -> flip(b, 18)), "S", "V7");
        neg(out, "truncated msg1", A, blob("msg1", b -> Bytes.slice(b, 0, b.length - 1)), "S", "V5");
        neg(out, "truncated msg3", A, blob("msg3", b -> Bytes.slice(b, 0, b.length - 1)), "S", "V5");
        neg(out, "truncated msg4", A, blob("msg4", b -> Bytes.slice(b, 0, b.length - 1)), "C", "V5");
        neg(out, "ST_C = ST_S in the AARQ", A, (k, a) -> k.equals("C>S#0") ? replaceTitle(a) : a, "S", "V6");
        neg(out, "extra AARQ field (calling-AE-qualifier)", A, (k, a) -> k.equals("C>S#0") ? extraField(a) : a, "S", "V9");
        // V12: a meter that answers under a system title the client was not commissioned for.
        // Not a bit flip -- the AARE is well formed and the title is a legitimate 8-byte value;
        // only the comparison against the commissioned ST_S rejects it. See spec 9.1 V12.
        neg(out, "responding-AP-title is not the commissioned ST_S (msg2)", A,
                (k, a) -> k.equals("S>C#1") ? replaceRespTitle(a) : a, "C", "V12");
        neg(out, "flip bit in ct_S (0x11, carriage b)", B, blob("b1", b -> flip(b, 3 + 93 + 10)), "C", "MAC_S");
        neg(out, "flip bit in ct_C (0x12, carriage b)", B, blob("b2", b -> flip(b, 2 + 81 + 10)), "C", "MAC_S");
        neg(out, "forged retry hint sel=04 (carriage b)", B,
                (k, a) -> k.equals("S>C#1") ? Apdu.aareRejected(Ids.RESULT_REJ_TRANSIENT, Ids.DIAG_NO_REASON, Blobs.hint(0x04)) : a, "C", "RETRY");
        // After a successful association: IC replay and a second msg5.
        Setup s = new Setup("QHLS-v0 NEG replay", MlKem.Param.K768, A, Bytes.unhex("01020304"), Set.of(0x01, 0x02, 0x03, 0x04));
        s.handshake(null);
        byte[] g = s.c.get(8, CLOCK_LN, 2);
        s.c.onGetResponse(s.send(g));
        byte[] rsp = s.send(g);
        record(out, s, "replayed ded-get-request (same IC)", "S", "I1", "S", s.m.lastFail,
                Arrays.equals(rsp, Apdu.exceptionIc(2)) && s.m.state() == Meter.State.ASSOCIATED, "exception-response D80206 with expected IC 2; association kept");
        Setup s2 = new Setup("QHLS-v0 NEG msg5 twice", MlKem.Param.K768, A, Bytes.unhex("01020304"), Set.of(0x01, 0x02, 0x03, 0x04));
        s2.handshake(null);
        byte[] msg5 = (byte[]) s2.wire.get(s2.wire.size() - 2).get("hex");
        rsp = s2.send(msg5);
        record(out, s2, "msg5 sent twice", "S", "UNEXPECTED", "S", s2.m.lastFail,
                Arrays.equals(rsp, Apdu.actionResponse(0xC1, Ids.ACTION_RW_DENIED)) && s2.m.state() == Meter.State.IDLE, "ACTION result 3; association aborted");
        return out;
    }

    /** Rewrite the AARE responding-AP-title (A4) to a title the client was never commissioned
     *  for. Chosen to differ from both ST_C and ST_S so that V6 cannot fire first. */
    static final byte[] ST_OTHER = "MTR09999".getBytes();
    static byte[] replaceRespTitle(byte[] aare) {
        byte[] x = aare.clone(); int i = indexOf(x, Bytes.cat(Bytes.unhex("A40A0408"), ST_S));
        System.arraycopy(ST_OTHER, 0, x, i + 4, 8); return x;
    }
    static byte[] replaceTitle(byte[] aarq) {
        byte[] x = aarq.clone(); int i = indexOf(x, Bytes.cat(Bytes.unhex("A60A0408"), ST_C));
        System.arraycopy(ST_S, 0, x, i + 4, 8); return x;
    }
    static byte[] extraField(byte[] aarq) {
        Bytes.Reader r = new Bytes.Reader(aarq, "t"); r.u8(); byte[] content = r.take(r.berLen());
        int i = indexOf(content, Bytes.unhex("8A020780"));
        byte[] c2 = Bytes.cat(Bytes.slice(content, 0, i), Bytes.unhex("A703020101"), Bytes.slice(content, i, content.length));
        return Bytes.tlv(0x60, c2);
    }
    static int indexOf(byte[] h, byte[] n) {
        outer: for (int i = 0; i + n.length <= h.length; i++) { for (int j = 0; j < n.length; j++) if (h[i + j] != n[j]) continue outer; return i; }
        throw new IllegalStateException("pattern not found");
    }

    static void neg(List<Object> out, String name, int carriage, BiFunction<String, byte[], byte[]> apduT, String side, String check) {
        Setup s = new Setup("QHLS-v0 NEG " + name, MlKem.Param.K768, carriage, Bytes.unhex("01020304"), Set.of(0x01, 0x02, 0x03, 0x04));
        s.handshake(apduT);
        String gotSide = s.m.lastFail != null && !"NEGO".equals(s.m.lastFail) ? "S" : s.c.lastFail != null ? "C" : "-";
        String got = "S".equals(gotSide) ? s.m.lastFail : s.c.lastFail;
        boolean noSession = s.c.state() != HeadEnd.State.ASSOCIATED && s.m.state() != Meter.State.ASSOCIATED;
        record(out, s, name, side, check, gotSide, got, noSession, "no session on either side");
    }

    static void record(List<Object> out, Setup s, String name, String side, String check, String gotSide, String got, boolean extra, String extraWhat) {
        boolean ok = side.equals(gotSide) && check.equals(got) && extra;
        check(ok, String.format("%-52s expected %s:%-10s got %s:%-10s %s", name, side, check, gotSide, got, extraWhat));
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("case", name); e.put("expected", side + ":" + check); e.put("observed", gotSide + ":" + got);
        e.put("meter_last_fail", s.m.lastFail); e.put("also", extraWhat); e.put("pass", ok);
        e.putAll(s.context());
        out.add(e);
    }
}
