// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.io.DataInputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Live interop: Java head-end against the C meter (impl/c test/meter_server) over TCP with the DLMS wrapper.
 *  Real randomness; test keys from impl/tools/provision_test_keys.py.
 *  usage: java -cp out qhls.Interop KEYFILE PORT ROUNDS   (opens 8 x ROUNDS connections) */
public final class Interop {
    public static void main(String[] a) throws Exception {
        Map<String, String[]> kv = new HashMap<>();
        Map<String, Bundle> b = new HashMap<>();
        for (String line : Files.readAllLines(Path.of(a[0]))) {
            if (line.startsWith("#") || line.isBlank()) continue;
            String[] t = line.trim().split("\\s+");
            if (t[0].endsWith("_bundle")) {
                MlKem.Param p = t[1].equals("3") ? MlKem.Param.K768 : MlKem.Param.K512;
                byte[] seed = Bytes.unhex(t[2]), d = Bytes.unhex(t[3]);
                Rand fixed = (label, n) -> label.startsWith("seed_") ? seed.clone() : d.clone();
                b.put(t[0] + p.name, Bundle.generate(p, fixed, t[0]));
            } else kv.put(t[0], t);
        }
        int port = Integer.parseInt(a[1]), rounds = Integer.parseInt(a[2]);
        String[][] plans = {{"01", "01020304"}, {"02", "02010403"}, {"03", "03010204"}, {"04", "04010203"}};
        System.out.printf("%-10s %-4s %5s %8s %8s %8s  %s%n", "profile", "car", "round", "hs_ms", "get_ms", "wire_B", "result");
        int okCount = 0, total = 0;
        Map<String, List<Double>> times = new HashMap<>();
        for (String[] plan : plans) for (int car : new int[] {Ids.CARRIAGE_A, Ids.CARRIAGE_B}) for (int r = 0; r < rounds; r++) {
            Profile p = Profile.of(Integer.parseInt(plan[0], 16));
            HeadEnd.Config cc = new HeadEnd.Config();
            cc.stC = Bytes.unhex(kv.get("hes_st")[1]); cc.stS = Bytes.unhex(kv.get("meter_st")[1]);
            cc.sapC = Integer.parseInt(kv.get("hes_sap")[1]); cc.ldaS = Integer.parseInt(kv.get("lda")[1]);
            cc.own.put(MlKem.Param.K768, b.get("hes_bundle" + MlKem.Param.K768.name));
            cc.own.put(MlKem.Param.K512, b.get("hes_bundle" + MlKem.Param.K512.name));
            cc.meter = b.get("meter_bundle" + p.stat.name).publicPart();
            cc.offered = Bytes.unhex(plan[1]); cc.carriage = car;
            HeadEnd c = new HeadEnd(cc, Rand.system());
            String result;
            long wire = 0, t0 = System.nanoTime(), t1 = 0, t2 = 0;
            try (Socket s = new Socket("127.0.0.1", port)) {
                s.setTcpNoDelay(true);
                DataInputStream in = new DataInputStream(s.getInputStream());
                OutputStream out = s.getOutputStream();
                byte[] req = c.open(null);
                while (req != null) {
                    byte[] rsp = exchange(in, out, cc, req);
                    wire += req.length + rsp.length + 16;
                    req = c.onResponse(rsp);
                    if (req == null && c.retrySel != null) req = c.open(c.retrySel);
                }
                t1 = System.nanoTime();
                if (c.state() != HeadEnd.State.ASSOCIATED) result = "FAILED at " + c.lastFail;
                else {
                    byte[] g = c.get(8, new byte[] {0, 0, 1, 0, 0, (byte) 255}, 2);
                    byte[] rsp = exchange(in, out, cc, g);
                    wire += g.length + rsp.length + 16;
                    byte[] plain = c.onGetResponse(rsp);
                    t2 = System.nanoTime();
                    byte[] ck = Arrays.copyOfRange(plain, 6, 18);
                    result = String.format("ok, sel=%02x, meter clock %04d-%02d-%02d %02d:%02d:%02d", c.selected().code,
                            ((ck[0] & 0xFF) << 8) | (ck[1] & 0xFF), ck[2], ck[3], ck[5], ck[6], ck[7]);
                    okCount++;
                }
            } catch (Exception e) { result = "ERROR " + e; }
            total++;
            double hs = t1 > 0 ? (t1 - t0) / 1e6 : 0, get = t2 > 0 ? (t2 - t1) / 1e6 : 0;
            if (t2 > 0 && r > 0) times.computeIfAbsent(p + "/" + (car == Ids.CARRIAGE_A ? "a" : "b"), k -> new ArrayList<>()).add(hs);
            System.out.printf("%-10s %-4s %5d %8.2f %8.2f %8d  %s%n", p, car == Ids.CARRIAGE_A ? "a" : "b", r, hs, get, wire, result);
        }
        System.out.println(okCount + "/" + total + " associations completed with a protected read");
        System.out.println("median handshake time (loopback, excluding round 0 = JVM warm-up):");
        for (Map.Entry<String, List<Double>> e : times.entrySet()) {
            List<Double> l = e.getValue(); l.sort(null);
            System.out.printf("  %-14s %7.2f ms  (n=%d)%n", e.getKey(), l.get(l.size() / 2), l.size());
        }
        System.exit(okCount == total ? 0 : 1);
    }

    /** DLMS wrapper: version 0x0001, source wPort (SAP_C), destination wPort (LDA_S), length. */
    static byte[] exchange(DataInputStream in, OutputStream out, HeadEnd.Config cc, byte[] apdu) throws Exception {
        out.write(Bytes.cat(Bytes.u16(1), Bytes.u16(cc.sapC), Bytes.u16(cc.ldaS), Bytes.u16(apdu.length), apdu));
        out.flush();
        byte[] h = new byte[8];
        in.readFully(h);
        if (h[0] != 0 || h[1] != 1) throw new IllegalStateException("wrapper version");
        int src = ((h[2] & 0xFF) << 8) | (h[3] & 0xFF), dst = ((h[4] & 0xFF) << 8) | (h[5] & 0xFF), len = ((h[6] & 0xFF) << 8) | (h[7] & 0xFF);
        if (src != cc.ldaS || dst != cc.sapC) throw new IllegalStateException("wrapper addresses");
        byte[] r = new byte[len];
        in.readFully(r);
        return r;
    }
}
