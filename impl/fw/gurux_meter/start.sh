#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
# Flash a gurux_meter ELF and start OpenOCD with RTT servers: 9090 = meter log (channel 0), 9091 = UART bursts.
# usage: ./start.sh ELF OUTDIR      (OpenOCD's PID goes to OUTDIR/openocd.pid; stop it with kill $(cat ...))
set -e
here=$(cd "$(dirname "$0")" && pwd)
OCD=${QHLS_OPENOCD:-openocd}
command -v "$OCD" >/dev/null 2>&1 || {
  echo "OpenOCD not found: $OCD. Install it, or set \$QHLS_OPENOCD to the binary." >&2
  exit 1
}
mkdir -p "$2"
"$OCD" -f interface/stlink.cfg -f target/stm32f4x.cfg -c "program $1 verify reset exit" > "$2/flash.log" 2>&1
grep -q "Verified OK" "$2/flash.log" || { echo "flash failed, see $2/flash.log"; exit 1; }
sleep 0.5
"$OCD" -f interface/stlink.cfg -f target/stm32f4x.cfg -c init -c "rtt setup 0x20000000 0x80 {SEGGER RTT}" \
      -c "rtt polling_interval 1" -c "rtt start" -c "rtt server start 9090 0" -c "rtt server start 9091 1" > "$2/openocd.log" 2>&1 &
echo $! > "$2/openocd.pid"
sleep 1.5
grep -q "rtt: Control block found" "$2/openocd.log" || { echo "RTT control block not found, see $2/openocd.log"; exit 1; }
echo "meter flashed ($1), OpenOCD pid $(cat "$2/openocd.pid"), RTT 9090 log / 9091 bursts"
