// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Arrays;

/** HDLC client for DLMS (IEC 62056-46, frame format type 3, no byte stuffing), window 1.
 *  SNRM proposes the information field length; each transmitted frame has a response deadline (own wire time +
 *  the longest possible reply + slack); a frame with a bad HCS/FCS is dropped silently; on a timeout the last
 *  frame is sent again, up to maxRetries times. Counts frames, bytes, retransmissions, timeouts, bad frames. */
public final class Hdlc {
    public static final int SNRM = 0x93, UA = 0x73, DISC = 0x53, DM = 0x1F, FRMR = 0x97;
    private final Socket sock; private final InputStream in; private final OutputStream out;
    private final byte[] client, server;
    private int ns, nr;
    public int maxInfoTx = 128, maxInfoRx = 128;
    private final int proposeInfo;
    private final double baud, slackS;
    public int maxRetries = 3;
    public long framesTx, framesRx, bytesTx, bytesRx, retx, timeouts, badRx;
    public final StringBuilder events = new StringBuilder();
    private byte[] pend = new byte[0];

    public Hdlc(Socket sock, InputStream in, OutputStream out, int clientSap, int serverLogical, int proposeInfo,
                double baud, double slackS) {
        this.sock = sock; this.in = in; this.out = out;
        client = new byte[] {(byte) (clientSap << 1 | 1)};
        server = new byte[] {(byte) (serverLogical << 1 | 1)};
        this.proposeInfo = proposeInfo; this.baud = baud; this.slackS = slackS;
    }

    static int fcs16(byte[] b, int off, int len) {
        int crc = 0xFFFF;
        for (int i = off; i < off + len; i++) {
            crc ^= b[i] & 0xFF;
            for (int k = 0; k < 8; k++) crc = (crc & 1) != 0 ? (crc >>> 1) ^ 0x8408 : crc >>> 1;
        }
        return ~crc & 0xFFFF;
    }

    private byte[] frame(int control, byte[] info, int off, int len, boolean segmented) {
        int hdr = 2 + server.length + client.length + 1;
        int total = hdr + (len > 0 ? 2 + len : 0) + 2;
        byte[] f = new byte[total + 2];
        int p = 0;
        f[p++] = 0x7E;
        f[p++] = (byte) (0xA0 | (segmented ? 0x08 : 0) | (total >> 8 & 0x07)); f[p++] = (byte) total;
        for (byte x : server) f[p++] = x;
        for (byte x : client) f[p++] = x;
        f[p++] = (byte) control;
        if (len > 0) {
            int h = fcs16(f, 1, hdr); f[p++] = (byte) h; f[p++] = (byte) (h >> 8);
            System.arraycopy(info, off, f, p, len); p += len;
        }
        int c = fcs16(f, 1, p - 1); f[p++] = (byte) c; f[p++] = (byte) (c >> 8);
        f[p] = 0x7E;
        return f;
    }

    private void write(byte[] f) throws IOException { out.write(f); out.flush(); framesTx++; bytesTx += f.length; }

    public record Frame(int control, boolean segmented, byte[] info) {}

    /** Parse one frame from pend, or null if incomplete. Bad frames are dropped (badRx). */
    private Frame parse() {
        for (;;) {
            int i = 0;
            while (i < pend.length && pend[i] != 0x7E) i++;
            if (i > 0) pend = Arrays.copyOfRange(pend, i, pend.length);
            while (pend.length > 1 && pend[1] == 0x7E) pend = Arrays.copyOfRange(pend, 1, pend.length);
            if (pend.length < 3) return null;
            int f1 = pend[1] & 0xFF, len = (f1 & 0x07) << 8 | (pend[2] & 0xFF);
            if ((f1 & 0xF0) != 0xA0 || len < 7) { pend = Arrays.copyOfRange(pend, 1, pend.length); continue; }
            if (pend.length < len + 2) return null;
            byte[] fr = Arrays.copyOfRange(pend, 1, len + 1);
            if (pend[len + 1] != 0x7E) { badRx++; pend = Arrays.copyOfRange(pend, 1, pend.length); continue; }
            pend = Arrays.copyOfRange(pend, len + 1, pend.length);     // keep the closing flag
            Frame f = check(fr, len);
            if (f == null) { badRx++; continue; }
            framesRx++;
            return f;
        }
    }

    private Frame check(byte[] fr, int len) {
        if (fcs16(fr, 0, len - 2) != ((fr[len - 2] & 0xFF) | (fr[len - 1] & 0xFF) << 8)) return null;
        int p = 2;
        if (fr[p] != client[0] || (fr[p] & 1) == 0) return null;
        p++;
        if (fr[p] != server[0] || (fr[p] & 1) == 0) return null;
        p++;
        int control = fr[p++] & 0xFF;
        byte[] info = new byte[0];
        if (len > p + 2) {
            if (fcs16(fr, 0, p) != ((fr[p] & 0xFF) | (fr[p + 1] & 0xFF) << 8)) return null;
            p += 2;
            info = Arrays.copyOfRange(fr, p, len - 2);
        }
        return new Frame(control, (fr[0] & 0x08) != 0, info);
    }

    /** Next valid frame before the deadline (System.nanoTime), or null on timeout. */
    private Frame receive(long deadline) throws IOException {
        byte[] buf = new byte[4096];
        for (;;) {
            Frame f = parse();
            if (f != null) return f;
            long left = (deadline - System.nanoTime()) / 1_000_000;
            if (left <= 0) return null;
            sock.setSoTimeout((int) Math.max(1, left));
            int n;
            try { n = in.read(buf); } catch (SocketTimeoutException e) { return null; }
            if (n < 0) throw new IOException("line closed");
            bytesRx += n;
            byte[] np = Arrays.copyOf(pend, pend.length + n);
            System.arraycopy(buf, 0, np, pend.length, n);
            pend = np;
        }
    }

    private double wire(int bytes) { return bytes * 10.0 / baud; }
    private long deadline(byte[] sent) {
        double s = wire(sent.length) + wire(Math.max(maxInfoRx, 128) + 16) + slackS;
        return System.nanoTime() + (long) (s * 1e9);
    }

    interface Handler { int on(Frame f) throws IOException; }   // ACCEPT, IGNORE, RESEND
    static final int ACCEPT = 0, IGNORE = 1, RESEND = 2;
    private Frame last;

    /** Send f, wait for a frame the handler accepts; resend on timeout or on request, maxRetries times. */
    private Frame transact(byte[] f, Handler h, String what) throws IOException {
        write(f);
        long dl = deadline(f);
        int tries = 0;
        for (;;) {
            Frame r = receive(dl);
            int act = r == null ? RESEND : h.on(r);
            if (act == ACCEPT) { last = r; return r; }
            if (act == RESEND) {
                if (r == null) timeouts++;
                if (++tries > maxRetries) throw new IOException("retries exhausted: " + what);
                retx++;
                events.append(r == null ? "T" : "R").append(what).append(' ');
                write(f);
                dl = deadline(f);
            }
        }
    }

    private static boolean isI(Frame f) { return (f.control() & 1) == 0; }
    private static boolean isRR(Frame f) { return (f.control() & 0x0F) == 0x01; }
    private static int nrOf(Frame f) { return f.control() >> 5 & 7; }
    private static int nsOf(Frame f) { return f.control() >> 1 & 7; }

    /** SNRM with the information field proposal (window 1); takes the negotiated sizes from the UA. */
    public void connect() throws IOException {
        ns = 0; nr = 0; pend = new byte[0];
        byte[] p = proposeInfo == 128 ? new byte[0] : Bytes.cat(Bytes.unhex("818014"),
                new byte[] {0x05, 0x02, (byte) (proposeInfo >> 8), (byte) proposeInfo},
                new byte[] {0x06, 0x02, (byte) (proposeInfo >> 8), (byte) proposeInfo},
                Bytes.unhex("070400000001"), Bytes.unhex("080400000001"));
        Frame f = transact(frame(SNRM, p, 0, p.length, false), r -> r.control() == UA ? ACCEPT : IGNORE, "SNRM");
        byte[] i = f.info();
        maxInfoTx = maxInfoRx = 128;
        for (int q = 3; q + 1 < i.length; ) {
            int id = i[q] & 0xFF, l = i[q + 1] & 0xFF, v = 0;
            for (int k = 0; k < l; k++) v = v << 8 | (i[q + 2 + k] & 0xFF);
            if (id == 0x05) maxInfoRx = v;
            if (id == 0x06) maxInfoTx = v;
            q += 2 + l;
        }
    }

    /** Send one APDU (LLC E6 E6 00 in front) and return the response APDU (LLC E6 E7 00 removed). */
    public byte[] request(byte[] apdu) throws IOException {
        byte[] pdu = Bytes.cat(new byte[] {(byte) 0xE6, (byte) 0xE6, 0x00}, apdu);
        Frame first = null;
        for (int off = 0; off < pdu.length; ) {
            int n = Math.min(maxInfoTx, pdu.length - off);
            boolean more = off + n < pdu.length;
            final int mine = ns, next = (ns + 1) & 7;
            byte[] f = frame(nr << 5 | 0x10 | mine << 1, pdu, off, n, more);
            off += n;
            ns = next;
            if (more) {
                transact(f, r -> isRR(r) && nrOf(r) == next ? ACCEPT : isRR(r) && nrOf(r) == mine ? RESEND : IGNORE, "seg");
            } else {
                // the response; an RR acknowledging the request means its first frame was lost: poll with RR
                Frame r = transact(f, x -> (isI(x) && nsOf(x) == nr) || (isRR(x) && nrOf(x) == next) ? ACCEPT
                        : isRR(x) && nrOf(x) == mine ? RESEND : IGNORE, "last");
                first = isI(r) ? r : poll();
            }
        }
        ByteArrayOutputStream rsp = new ByteArrayOutputStream();
        Frame f = first;
        for (;;) {
            nr = (nr + 1) & 7;
            rsp.write(f.info(), 0, f.info().length);
            if (!f.segmented()) break;
            f = poll();
        }
        byte[] r = rsp.toByteArray();
        if (r.length < 3 || (r[0] & 0xFF) != 0xE6 || (r[1] & 0xFF) != 0xE7 || r[2] != 0)
            throw new IOException("LLC header: " + Bytes.hex(Arrays.copyOf(r, Math.min(r.length, 12))) + " (" + r.length + " B)");
        return Arrays.copyOfRange(r, 3, r.length);
    }

    /** RR with N(R) = the next expected segment; wait for that I-frame. */
    private Frame poll() throws IOException {
        final int want = nr;
        return transact(frame(nr << 5 | 0x10 | 0x01, null, 0, 0, false), x -> isI(x) && nsOf(x) == want ? ACCEPT : IGNORE, "rr");
    }

    public void disconnect() throws IOException {
        transact(frame(DISC, null, 0, 0, false), r -> r.control() == UA || r.control() == DM ? ACCEPT : IGNORE, "DISC");
    }

    /** After a failure: discard whatever is still arriving for the given time. */
    public void drain(double seconds) throws IOException {
        long dl = System.nanoTime() + (long) (seconds * 1e9);
        while (receive(dl) != null) { }
        pend = new byte[0];
    }
}
