// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* ------------------------------------------------------------------ first exchange */

/* Authenticated and encrypted (SC = 0x30): the protection a strict policy requires. */
rule C_Get_Prot:
  let m = <'GETREQ', ~iid, 'clock'>
      c = <'SC30', ic, aenc(ek, <$STc, ic>, <'SC30', ak>, m)>
  in
  [ !CliAssoc($C, $ks, $STc, STs, ctos, stoc), !KeySet($ks, ek, ak), Fr(~iid), In(ic) ]
  --[ C_Req($C, $ks, $STc, STs, ~iid) ]->
  [ Out(c), StCReq($C, $ks, $STc, STs, ~iid) ]

rule S_Get_Prot:
  let req = <'SC30', ic, aenc(ek, <STc, ic>, <'SC30', ak>, <'GETREQ', iid, 'clock'>)>
      rsp = <'SC30', ics, aenc(ek, <$STs, ics>, <'SC30', ak>, <'GETRSP', iid, ~val>)>
  in
  [ !SrvAssoc($S, $ks, $STs, STc, ctos, stoc), !KeySet($ks, ek, ak),
    In(req), Fr(~val), In(ics) ]
  --[ S_Exec($S, $ks, $STs, STc, iid, 'prot'), S_Val($S, $ks, iid, ~val) ]->
  [ Out(rsp) ]

rule C_Rsp_Prot:
  let rsp = <'SC30', ics, aenc(ek, <STs, ics>, <'SC30', ak>, <'GETRSP', ~iid, val>)> in
  [ StCReq($C, $ks, $STc, STs, ~iid), !KeySet($ks, ek, ak), In(rsp) ]
  --[ C_Rsp($C, $ks, STs, ~iid, val, 'prot') ]->
  [ ]

#ifdef PlainAPDU
/* Permissive policy (P3, S5): the association also accepts an APDU with no security header.
   This is the receiving end of baseline items 1 and 2, tag stripping and degenerate SC. */
rule C_Get_Plain:
  [ !CliAssoc($C, $ks, $STc, STs, ctos, stoc), Fr(~iid) ]
  --[ C_Req($C, $ks, $STc, STs, ~iid) ]->
  [ Out(<'GETREQ', ~iid, 'clock'>), StCReq($C, $ks, $STc, STs, ~iid) ]

rule S_Get_Plain:
  [ !SrvAssoc($S, $ks, $STs, STc, ctos, stoc), In(<'GETREQ', iid, 'clock'>), Fr(~val) ]
  --[ S_Exec($S, $ks, $STs, STc, iid, 'plain'), S_Val($S, $ks, iid, ~val) ]->
  [ Out(<'GETRSP', iid, ~val>) ]

rule C_Rsp_Plain:
  [ StCReq($C, $ks, $STc, STs, ~iid), In(<'GETRSP', ~iid, val>) ]
  --[ C_Rsp($C, $ks, STs, ~iid, val, 'plain') ]->
  [ ]
#endif
