// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.io.DataInputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Wire-level checks of a host-stack meter (the Gurux Q-HLS build) after a Q-HLS association, spec §11:
 *  object-model reads under the session, IC replay and a forged tag (refused, association kept), and an
 *  unprotected request (ends the association). The attacker acts on the wire only.
 *  usage: java -cp out qhls.HostChecks KEYFILE PORT */
public final class HostChecks {
    static int failures = 0;
    static void check(boolean ok, String what, byte[] got) {
        System.out.printf("%-4s %-62s %s%n", ok ? "ok" : "FAIL", what, got == null ? "" : Bytes.hex(got));
        if (!ok) failures++;
    }
    static boolean startsWith(byte[] a, byte[] p) { return a.length >= p.length && Arrays.equals(Arrays.copyOf(a, p.length), p); }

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
        HeadEnd.Config cc = new HeadEnd.Config();
        cc.stC = Bytes.unhex(kv.get("hes_st")[1]); cc.stS = Bytes.unhex(kv.get("meter_st")[1]);
        cc.sapC = Integer.parseInt(kv.get("hes_sap")[1]); cc.ldaS = Integer.parseInt(kv.get("lda")[1]);
        cc.own.put(MlKem.Param.K768, b.get("hes_bundle" + MlKem.Param.K768.name));
        cc.own.put(MlKem.Param.K512, b.get("hes_bundle" + MlKem.Param.K512.name));
        cc.meter = b.get("meter_bundle" + MlKem.Param.K768.name).publicPart();
        cc.offered = Bytes.unhex("01020304"); cc.carriage = Ids.CARRIAGE_A;
        HeadEnd c = new HeadEnd(cc, Rand.system());
        byte[] clock = {0, 0, 1, 0, 0, (byte) 255}, current = {0, 0, 40, 0, 0, (byte) 255}, qhlsAa = {0, 0, 40, 0, 5, (byte) 255};
        try (Socket s = new Socket("127.0.0.1", Integer.parseInt(a[1]))) {
            s.setTcpNoDelay(true);
            DataInputStream in = new DataInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            byte[] req = c.open(null);
            while (req != null) req = c.onResponse(Interop.exchange(in, out, cc, req));
            check(c.state() == HeadEnd.State.ASSOCIATED, "Q-HLS association (Standard, carriage a)", null);

            byte[] g1 = c.get(8, clock, 2);
            byte[] p = c.onGetResponse(Interop.exchange(in, out, cc, g1));
            check(startsWith(p, Bytes.unhex("C401C100090C")), "ded-get clock 0.0.1.0.0.255/2 (IC 1)", p);
            p = c.onGetResponse(Interop.exchange(in, out, cc, c.get(15, current, 6)));
            check(startsWith(p, Bytes.unhex("C401C1000907608574050802")), "current association /6 mechanism name", p);
            p = c.onGetResponse(Interop.exchange(in, out, cc, c.get(15, qhlsAa, 8)));
            check(Arrays.equals(p, Bytes.unhex("C401C1001602")), "Q-HLS association 0.0.40.0.5.255/8 status = associated", p);

            byte[] r = Interop.exchange(in, out, cc, g1);   // replay of the IC 1 request
            check(Arrays.equals(r, Bytes.unhex("D8020600000004")), "replayed IC 1: invocation-counter error, expected IC 4", r);
            p = c.onGetResponse(Interop.exchange(in, out, cc, c.get(8, clock, 2)));
            check(startsWith(p, Bytes.unhex("C401C100090C")), "association kept: next ded-get (IC 4)", p);

            byte[] forged = c.get(8, clock, 2);
            forged[forged.length - 1] ^= 1;                 // last tag byte
            r = Interop.exchange(in, out, cc, forged);
            check(Arrays.equals(r, Bytes.unhex("D80205")), "forged GCM tag: deciphering error", r);
            p = c.onGetResponse(Interop.exchange(in, out, cc, c.get(8, clock, 2)));
            check(startsWith(p, Bytes.unhex("C401C100090C")), "association kept: next ded-get (IC 6)", p);

            r = Interop.exchange(in, out, cc, Apdu.getRequest(0xC1, 8, clock, 2));
            check(!startsWith(r, Bytes.unhex("C401")), "unprotected get-request inside the association: refused", r);
            r = Interop.exchange(in, out, cc, c.get(8, clock, 2));
            check(r[0] != (byte) 0xD4, "association ended: a ded-get is no longer served", r);
        }
        System.out.println(failures == 0 ? "ALL HOST CHECKS PASSED" : failures + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
