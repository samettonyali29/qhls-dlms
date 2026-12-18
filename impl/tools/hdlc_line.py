# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""HDLC line between the Java head-end (TCP client) and a meter speaking HDLC over TCP (the Gurux Q-HLS build).
One head-end connection per run; the tool exits when the head-end disconnects.

modes
  direct   byte pass-through
  paced    virtual serial line: each direction delivers bytes at baud/10 per second
  uart     real line: head-end <-> serial port (Pico USB-UART bridge) ... STM32 USART2 relay ... RTT channel 0
           (OpenOCD "rtt server") <-> meter. RTT channel 1 carries the relay's UART burst records.
  board    real line to the meter firmware on the STM32 (impl/fw/gurux_meter): head-end <-> serial port <->
           USART2. RTT channel 1 carries the same burst records; RTT channel 0 is the meter's text log
           (--rtt PORT --meter-log FILE). No --meter. Frame errors (--fer/--ber/--hit) are applied as in paced
           mode: a head-end frame is corrupted before it goes on the wire (the meter's FCS check rejects it), a
           meter frame after it has crossed the wire (the head-end rejects it).

Every HDLC frame the head-end sends or receives is logged (CSV): time, direction (C = head-end, S = meter),
frame length, control field, segmentation bit, first APDU byte of a segment that starts with an LLC header.
Frame errors (paced mode): each frame is hit independently with probability FER, or 1 - (1 - BER)^(8 * length)
when --ber is given, or by position (--hit C:5,S:12 = the 5th frame from the head-end, the 12th from the meter).
A hit frame still takes its full wire time; its last FCS byte is inverted, so the receiver discards it on the
FCS check (framing stays intact). Hit frames are logged with err = 1.
usage: python3 -I hdlc_line.py MODE --listen PORT --meter HOST:PORT --log FILE [--baud B]
                                 [--fer P | --ber P] [--seed N] [--hit C:k,S:k]
                                 [--uart DEV --rtt PORT --rtt-bursts PORT --bursts FILE] [--meter-log FILE]
"""
import argparse, random, selectors, socket, struct, sys, time

class FrameLog:
    """Parses one direction of an HDLC byte stream (format type 3, no stuffing) and logs complete frames."""
    def __init__(self, out, tag, t0):
        self.out, self.tag, self.t0, self.buf = out, tag, t0, bytearray()
        self.frames = 0
    def frame(self, raw, now, err):
        """Log one frame given with its flags (paced mode)."""
        self.feed(raw, now, err)
    def feed(self, data, now, err=0):
        self.buf += data
        while True:
            i = self.buf.find(0x7E)
            if i < 0: self.buf.clear(); return
            del self.buf[:i]
            while len(self.buf) > 1 and self.buf[1] == 0x7E: del self.buf[0]
            if len(self.buf) < 3: return
            n = ((self.buf[1] & 0x07) << 8) | self.buf[2]
            if (self.buf[1] & 0xF0) != 0xA0 or n < 7: del self.buf[0]; continue
            if len(self.buf) < n + 2: return
            f = bytes(self.buf[1:n + 1]); del self.buf[:n + 1]   # keep the closing flag as a possible opening flag
            p = 2
            while p < len(f) and not f[p] & 1: p += 1
            p += 1
            while p < len(f) and not f[p] & 1: p += 1
            p += 1
            ctrl = f[p] if p < len(f) else -1
            info = f[p + 3:-2] if len(f) > p + 3 else b""
            apdu = info[3] if len(info) > 3 and info[0] == 0xE6 else -1
            self.frames += 1
            self.out.write(f"{now - self.t0:.6f},{self.tag},{n + 2},{ctrl:02x},{1 if f[0] & 0x08 else 0},"
                           f"{'' if apdu < 0 else '%02x' % apdu},{err}\n")

class Splitter:
    """Cuts one direction of the byte stream into whole frames (flags included)."""
    def __init__(self): self.buf = bytearray()
    def feed(self, data):
        self.buf += data
        out = []
        while True:
            i = self.buf.find(0x7E)
            if i < 0: out.append(bytes(self.buf)); self.buf.clear(); break   # not HDLC: pass through
            if i: out.append(bytes(self.buf[:i])); del self.buf[:i]
            while len(self.buf) > 1 and self.buf[1] == 0x7E: del self.buf[0]
            if len(self.buf) < 3: break
            n = ((self.buf[1] & 0x07) << 8) | self.buf[2]
            if (self.buf[1] & 0xF0) != 0xA0 or n < 7: out.append(bytes(self.buf[:1])); del self.buf[0]; continue
            if len(self.buf) < n + 2: break
            out.append(bytes(self.buf[:n + 2])); del self.buf[:n + 2]
        return [x for x in out if x]

class Errors:
    def __init__(self, a):
        self.rng = random.Random(a.seed)
        self.fer, self.ber = a.fer, a.ber
        self.hit = {}
        for t in (a.hit.split(",") if a.hit else []):
            d, k = t.split(":"); self.hit.setdefault(d, set()).add(int(k))
        self.count = {"C": 0, "S": 0}; self.hits = {"C": 0, "S": 0}
    def apply(self, tag, raw):
        if len(raw) < 9 or raw[0] != 0x7E: return raw, 0
        self.count[tag] += 1
        p = 1 - (1 - self.ber) ** (8 * len(raw)) if self.ber else self.fer
        bad = self.count[tag] in self.hit.get(tag, ()) or (p > 0 and self.rng.random() < p)
        if not bad: return raw, 0
        self.hits[tag] += 1
        b = bytearray(raw); b[-2] ^= 0xFF
        return bytes(b), 1

class Paced:
    """One direction of a virtual serial line: a byte leaves when the previous one has been sent (10 bits each)."""
    def __init__(self, baud): self.bt, self.q, self.free = 10.0 / baud, [], 0.0
    def push(self, data, now, err=0):
        for i, b in enumerate(data):
            self.free = max(now, self.free) + self.bt
            self.q.append((self.free, b, data if i == len(data) - 1 else None, err))
    def due(self, now):
        """Bytes whose time has come, and the frames completed by them (raw, err)."""
        k = 0
        while k < len(self.q) and self.q[k][0] <= now: k += 1
        out = bytes(e[1] for e in self.q[:k])
        done = [(e[2], e[3]) for e in self.q[:k] if e[2] is not None]
        del self.q[:k]
        return out, done
    def next_time(self): return self.q[0][0] if self.q else None

def connect(hostport):
    h, p = hostport.rsplit(":", 1)
    s = socket.create_connection((h, int(p))); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["direct", "paced", "uart", "board"])
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--meter")
    ap.add_argument("--meter-log")
    ap.add_argument("--log", required=True)
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--uart"); ap.add_argument("--rtt", type=int); ap.add_argument("--rtt-bursts", type=int)
    ap.add_argument("--bursts")
    ap.add_argument("--fer", type=float, default=0.0); ap.add_argument("--ber", type=float, default=0.0)
    ap.add_argument("--seed", type=int, default=1); ap.add_argument("--hit")
    a = ap.parse_args()
    if (a.mode == "board") == bool(a.meter): sys.exit("--meter is needed in every mode except board")

    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", a.listen)); ls.listen(1)
    print(f"hdlc_line {a.mode}: waiting for the head-end on 127.0.0.1:{a.listen}", flush=True)
    sel = selectors.DefaultSelector()
    ser = rtt = ev = None; evf = None; evbuf = bytearray()
    mlog = open(a.meter_log, "a") if a.meter_log else None
    if a.mode in ("uart", "board"):
        import serial   # pyserial
        ser = serial.Serial(a.uart, a.baud, timeout=0)
        rtt = connect(f"127.0.0.1:{a.rtt}") if a.rtt else None
        if a.rtt_bursts: ev = connect(f"127.0.0.1:{a.rtt_bursts}"); evf = open(a.bursts, "w"); evf.write("dir,count,first_cyc,last_cyc\n")
        time.sleep(0.3); ser.reset_input_buffer()          # drop stale bytes on both sides of the relay
        if rtt and a.mode == "uart":
            rtt.setblocking(False)
            try:
                while rtt.recv(65536): pass
            except BlockingIOError: pass
        elif rtt: rtt.setblocking(False)
    hes, _ = ls.accept(); hes.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    meter = connect(a.meter) if a.meter else None
    t0 = time.monotonic()
    log = open(a.log, "w"); log.write("t_s,dir,len,ctrl,seg,apdu,err\n")
    errs = Errors(a)
    if a.mode not in ("paced", "board") and (a.fer or a.ber or a.hit): sys.exit("frame errors need paced or board mode")
    sc, ss = Splitter(), Splitter()
    fc, fs = FrameLog(log, "C", t0), FrameLog(log, "S", t0)
    up = Paced(a.baud) if a.mode == "paced" else None       # head-end -> meter
    down = Paced(a.baud) if a.mode == "paced" else None     # meter -> head-end
    for s in (hes, meter):
        if s: s.setblocking(False); sel.register(s, selectors.EVENT_READ)
    if ser: sel.register(ser.fileno(), selectors.EVENT_READ, "ser")
    if rtt: sel.register(rtt, selectors.EVENT_READ)
    if ev: ev.setblocking(False); sel.register(ev, selectors.EVENT_READ)
    done = False
    while not done:
        timeout = None
        if a.mode == "paced":
            nt = [t for t in (up.next_time(), down.next_time()) if t is not None]
            timeout = max(0.0, min(nt) - time.monotonic()) if nt else None
        for key, _ in sel.select(timeout):
            now = time.monotonic()
            src = key.fileobj
            if key.data == "ser":
                d = ser.read(4096)
                if d and a.mode == "board":
                    for raw in ss.feed(d):
                        raw, e = errs.apply("S", raw); fs.frame(raw, now, e); hes.sendall(raw)
                elif d: fs.feed(d, now); hes.sendall(d)
                continue
            try: d = src.recv(65536)
            except BlockingIOError: continue
            if not d:
                if src is hes or src is meter: done = True
                continue
            if src is hes:
                if a.mode == "board":
                    for raw in sc.feed(d):
                        raw, e = errs.apply("C", raw); fc.frame(raw, now, e); ser.write(raw)
                    continue
                if a.mode == "paced":
                    for raw in sc.feed(d):
                        raw, e = errs.apply("C", raw)
                        fc.frame(raw, now, e); up.push(raw, now, e)
                    continue
                fc.feed(d, now)
                if a.mode == "direct": meter.sendall(d)
                else: ser.write(d)
            elif src is meter:
                if a.mode == "direct": fs.feed(d, now); hes.sendall(d)
                elif a.mode == "paced":
                    for raw in ss.feed(d):
                        raw, e = errs.apply("S", raw); down.push(raw, now, e)
                else: rtt.sendall(d)
            elif src is rtt:
                if a.mode == "board":
                    if mlog: mlog.write(d.decode("ascii", "replace")); mlog.flush()
                else: meter.sendall(d)
            elif src is ev:
                evbuf += d
                while len(evbuf) >= 12:
                    w0, f, l = struct.unpack_from("<III", evbuf); del evbuf[:12]
                    evf.write(f"{w0 >> 24},{w0 & 0xFFFFFF},{f},{l}\n")
        if a.mode == "paced":
            now = time.monotonic()
            d, _ = up.due(now)
            if d: meter.sendall(d)
            d, done_frames = down.due(now)
            for raw, e in done_frames: fs.frame(raw, now, e)
            if d: hes.sendall(d)
    if ev:   # the relay closes a burst after 20 ms idle; collect the tail
        end = time.time() + 0.5
        while time.time() < end:
            try: evbuf += ev.recv(65536)
            except BlockingIOError: time.sleep(0.02)
        while len(evbuf) >= 12:
            w0, f, l = struct.unpack_from("<III", evbuf); del evbuf[:12]
            evf.write(f"{w0 >> 24},{w0 & 0xFFFFFF},{f},{l}\n")
        evf.close()
    log.close()
    if mlog:
        if rtt:
            end = time.time() + 0.3
            while time.time() < end:
                try: mlog.write(rtt.recv(65536).decode("ascii", "replace"))
                except BlockingIOError: time.sleep(0.02)
        mlog.close()
    print(f"hdlc_line: head-end sent {fc.frames} frames, received {fs.frames}; "
          f"frames hit: C {errs.hits['C']}/{errs.count['C']}, S {errs.hits['S']}/{errs.count['S']}", flush=True)

if __name__ == "__main__":
    main()
