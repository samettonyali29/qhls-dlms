// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Q-HLS over HDLC (E5). The head-end reaches the line through a TCP byte stream (impl/tools/hdlc_line.py).
 *  Per association: SNRM/UA, handshake, one protected GET of the clock, DISC. Times from sending the SNRM:
 *  to accept (the frame completing the handshake) and to the first protected GET response.
 *  Recovery: frame level (Hdlc: response deadline, up to --retries resends of a frame), then association level
 *  (--attempts: drain the line and start again from SNRM). Times always run from the first SNRM.
 *  Design G = the classical HLS-GMAC baseline (client SAP 1; --gmac BK:AK:ST_C, carriage ignored).
 *  usage: java -cp out qhls.HdlcRun KEYFILE PORT ROUNDS [--profiles 01,02,03,04,G] [--carriages a,b] [--info 128]
 *         [--baud 9600] [--slack 1.0] [--retries 3] [--attempts 1] [--gmac BK:AK:STC] [--csv FILE] [--tag LABEL] */
public final class HdlcRun {
    static long lastGmacIc;
    static final Map<String, String> ORDER = Map.of("01", "01020304", "02", "02010403", "03", "03010204", "04", "04010203");
    static HeadEnd headEnd(String prof, String car, Map<String, String[]> kv, Map<String, Bundle> b) {
        Profile p = Profile.of(Integer.parseInt(prof, 16));
        HeadEnd.Config cc = new HeadEnd.Config();
        cc.stC = Bytes.unhex(kv.get("hes_st")[1]); cc.stS = Bytes.unhex(kv.get("meter_st")[1]);
        cc.sapC = Integer.parseInt(kv.get("hes_sap")[1]); cc.ldaS = Integer.parseInt(kv.get("lda")[1]);
        cc.own.put(MlKem.Param.K768, b.get("hes_bundle" + MlKem.Param.K768.name));
        cc.own.put(MlKem.Param.K512, b.get("hes_bundle" + MlKem.Param.K512.name));
        cc.meter = b.get("meter_bundle" + p.stat.name).publicPart();
        cc.offered = Bytes.unhex(ORDER.get(prof));
        cc.carriage = car.equals("a") ? Ids.CARRIAGE_A : Ids.CARRIAGE_B;
        return new HeadEnd(cc, Rand.system());
    }
    public static void main(String[] a) throws Exception {
        Map<String, String> opt = new HashMap<>();
        for (int i = 3; i + 1 < a.length; i += 2) opt.put(a[i], a[i + 1]);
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
        List<String> profiles = Arrays.asList(opt.getOrDefault("--profiles", "01,02,03,04").split(","));
        List<String> carriages = Arrays.asList(opt.getOrDefault("--carriages", "a,b").split(","));
        int info = Integer.parseInt(opt.getOrDefault("--info", "128"));
        double baud = Double.parseDouble(opt.getOrDefault("--baud", "9600"));
        double slack = Double.parseDouble(opt.getOrDefault("--slack", "1.0"));
        int retries = Integer.parseInt(opt.getOrDefault("--retries", "3"));
        int attempts = Integer.parseInt(opt.getOrDefault("--attempts", "1"));
        String[] gk = opt.getOrDefault("--gmac", "000102030405060708090A0B0C0D0E0F:D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF:4D4D4D0000000001").split(":");
        String tag = opt.getOrDefault("--tag", "run");
        PrintWriter csv = opt.containsKey("--csv") ? new PrintWriter(new FileWriter(opt.get("--csv"), true)) : null;
        System.out.printf("%-9s %-3s %5s %8s %8s %5s %5s %6s %6s %4s %4s %4s %3s  %s%n", "profile", "car", "round", "accept_s",
                "get_s", "frTx", "frRx", "bytTx", "bytRx", "retx", "tout", "bad", "att", "result");
        int ok = 0, total = 0;
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setTcpNoDelay(true);
            BufferedInputStream in = new BufferedInputStream(s.getInputStream());
            BufferedOutputStream out = new BufferedOutputStream(s.getOutputStream());
            for (String prof : profiles) for (String car : prof.equals("G") ? List.of("-") : carriages) for (int r = 0; r < rounds; r++) {
                boolean gmac = prof.equals("G");
                int sap = gmac ? 1 : Integer.parseInt(kv.get("hes_sap")[1]), lda = Integer.parseInt(kv.get("lda")[1]);
                Hdlc h = new Hdlc(s, in, out, sap, lda, info, baud, slack);
                h.maxRetries = retries;
                String result = "";
                boolean good = false;
                int att = 0;
                long t0 = System.nanoTime(), t1 = 0, t2 = 0;
                String name = gmac ? "HLS-GMAC" : Profile.of(Integer.parseInt(prof, 16)).toString();
                while (!good && att < attempts) {
                    att++;
                    t1 = t2 = 0;
                    try {
                        h.connect();
                        byte[] plain;
                        if (gmac) {
                            long ic = Math.max(lastGmacIc + 1, (System.currentTimeMillis() / 10) & 0xFFFFFFFFL);
                            Gmac g = new Gmac(Bytes.unhex(gk[0]), Bytes.unhex(gk[1]), Bytes.unhex(gk[2]), ic);
                            byte[] act = g.onAare(h.request(g.aarq()));
                            g.onActionResponse(h.request(act));
                            t1 = System.nanoTime();
                            byte[] get = g.get(8, new byte[] {0, 0, 1, 0, 0, (byte) 255}, 2);
                            lastGmacIc = g.ic();
                            plain = g.onGet(h.request(get));
                        } else {
                            HeadEnd c = headEnd(prof, car, kv, b);
                            byte[] req = c.open(null);
                            while (req != null) {
                                req = c.onResponse(h.request(req));
                                if (req == null && c.retrySel != null) req = c.open(c.retrySel);
                            }
                            if (c.state() != HeadEnd.State.ASSOCIATED) { result = "FAILED at " + c.lastFail; h.disconnect(); break; }
                            t1 = System.nanoTime();
                            plain = c.onGetResponse(h.request(c.get(8, new byte[] {0, 0, 1, 0, 0, (byte) 255}, 2)));
                        }
                        t2 = System.nanoTime();
                        good = plain.length >= 6 && (plain[0] & 0xFF) == 0xC4 && plain[3] == 0;
                        result = good ? "ok" : "GET " + Bytes.hex(plain);
                        try { h.disconnect(); } catch (Exception e) { h.events.append("DISC-lost "); }
                    } catch (Exception e) {
                        result = "ERROR " + e.getMessage();
                        h.events.append("| ");
                        try { h.drain(1.0); } catch (Exception ignored) { }
                    }
                }
                if (good) ok++;
                total++;
                double acc = t1 > 0 ? (t1 - t0) / 1e9 : 0, get = t2 > 0 ? (t2 - t0) / 1e9 : 0;
                System.out.printf("%-9s %-3s %5d %8.3f %8.3f %5d %5d %6d %6d %4d %4d %4d %3d  %s %s%n", name, car, r, acc, get,
                        h.framesTx, h.framesRx, h.bytesTx, h.bytesRx, h.retx, h.timeouts, h.badRx, att, result, h.events);
                System.out.flush();
                if (csv != null) {
                    csv.printf("%s,%s,%s,%d,%d,%d,%.4f,%.4f,%d,%d,%d,%d,%d,%d,%d,%d,%s%n", tag, prof, car, info, r, good ? 1 : 0, acc, get,
                            h.framesTx, h.framesRx, h.bytesTx, h.bytesRx, h.retx, h.timeouts, h.badRx, att, result.replace(',', ';'));
                    csv.flush();
                }
            }
        }
        if (csv != null) csv.close();
        System.out.println(ok + "/" + total + " associations completed with a protected read");
        System.exit(ok == total ? 0 : 1);
    }
}
