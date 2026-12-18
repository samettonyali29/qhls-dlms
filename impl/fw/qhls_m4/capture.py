# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Flash a qhls_m4 firmware and capture its report from USART2 through the Pico debug probe.
usage: python3 -I capture.py ELF OUTFILE [--port P] [--baud 115200] [--timeout 600]
Stops at the 'done' line. Needs pyserial and OpenOCD (../../../_install/openocd/bin/openocd)."""
import argparse, os, subprocess, sys, time
import serial

here = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("elf"); ap.add_argument("out")
ap.add_argument("--port", default="/dev/serial/by-id/usb-Raspberry_Pi_Debugprobe_on_Pico__CMSIS-DAP__E660D0511343952C-if01")
ap.add_argument("--baud", type=int, default=115200)
ap.add_argument("--timeout", type=float, default=600)
a = ap.parse_args()
ocd = os.path.join(here, "../../../_install/openocd/bin/openocd")
ser = serial.Serial(a.port, a.baud, timeout=0.5)
ser.reset_input_buffer()
r = subprocess.run([ocd, "-f", "interface/stlink.cfg", "-f", "target/stm32f4x.cfg",
                    "-c", "program %s verify reset exit" % os.path.abspath(a.elf)], capture_output=True, text=True)
if r.returncode != 0:
    sys.exit("openocd failed:\n" + r.stderr[-2000:])
t0, buf, started = time.time(), b"", False
with open(a.out, "w") as f:
    while time.time() - t0 < a.timeout:
        buf += ser.read(4096)
        while b"\n" in buf:
            ln, buf = buf.split(b"\n", 1)
            s = ln.decode("ascii", "replace").rstrip("\r")
            if s.startswith("# qhls_m4"): started = True
            if not started: continue
            f.write(s + "\n"); f.flush()
            if s.startswith(("self", "case", "replay", "prim", "done", "bundle", "size", "#")) or " DIFF" in s:
                print(s, flush=True)
            if s.startswith("done"):
                sys.exit(0 if "ALL PASSED" in s else 1)
sys.exit("timeout")
