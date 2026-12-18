// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı

/*
  M0, part 1: standard DLMS/COSEM HLS authentication with mechanism 5 (GMAC), Association LN
  method 1 (reply_to_HLS_authentication), followed by the first application exchange.

  Every modelled rule comes from spec/rule_sources.md, which records its source (GuruxDLMS.c,
  Gurux.DLMS.Java, Luring 2018, Weith 2014, Hoffmann 2015, Huang 2023, Green Book Ed. 12 where
  the location is known) and a confidence grade. Rule IDs below refer to that table.

    H0   four passes; the meter associates after pass 3, the client after pass 4
    H2   CtoS and StoC are freshly generated challenges
    H3   the client must abort if StoC = CtoS. NOT FOUND in either stack  -> flag H3Check
    H5   f(x) = SC || IC || T, where T is the GMAC over AAD = SC || AK || x with
         IV = ST_sender || IC under the block cipher key. Pass 3 uses ST_C, pass 4 uses ST_S.
    H5a  the AARQ must carry the calling AP title ST_C
    H9   the client stores the AARE responding AP title without comparing it against a
         configured meter title (GuruxDLMS.c apdu.c:1885-1896, Gurux.DLMS.Java GXAPDU.java
         :1258 setSourceSystemTitle) -> flag ClientChecksTitle
    I2   (key, ST, IC) must never repeat, so system titles must be unique -> flag UniqueTitles
    I4   the pass-3 IC is not checked for freshness; the verifier reads it from the message
    S1-S3 security control byte: 0x10 authentication only, 0x30 authenticated encryption,
         AAD = SC || AK (|| plaintext when authentication only)
    P3/S5 the receiver's security policy decides whether an unprotected APDU is accepted
         -> flag PlainAPDU

  Deliberate abstractions, so that no result is over-read:
    - GMAC and AES-GCM are perfect symbolic primitives. Attacks needing keystream or tag
      algebra (keystream reuse under encryption-only, GCM weak keys, short-tag forgery) are
      outside this model; they are cited, never claimed as output of it.
    - Handshake invocation counters are supplied by the environment, the worst case that I4
      permits. Monotonic application counters (I1) and replay are model part 3.
    - The association's security context is the global key set (GUEK/GAK): standard DLMS
      derives no session key here. A dedicated key in the AARQ (P4) is part 2.
    - Two "not derivable" wellformedness notes are expected: iid and val are learned by
      decrypting, which is modelled as matching the ciphertext pattern.

  Flags (tamarin-prover -D=NAME):
    H3Check           the client rejects StoC = CtoS                            (hardening)
    ClientChecksTitle the client accepts only a provisioned meter's title        (hardening)
    UniqueTitles      no two devices share a system title                        (hardening)
    PerMeterKeys      each meter has its own key set instead of fleet-wide keys
    BindBoth          pass 3 and pass 4 cover both challenges, but not the peer identity
    BindAll           f() covers both system titles and both challenges, the shape of
                      mechanisms 6 and 7 (not standard for mechanism 5)
    PlainAPDU         the association also accepts unprotected APDUs            (permissive)
*/

/* aenc/4 and gmac/3 are free symbols: perfect symbolic primitives that no rewriting can
   open. Do NOT add a decryption equation adec(aenc(k,n,a,m),k) = m, and do not add an
   equivalent Adv_Decrypt rule. Both were tried and reverted on 2026-12-17.

   Why it looks necessary and is not. Taken on its own, a free aenc makes "the adversary
   never learns val" look vacuous, because no term can ever be opened. But value_secrecy is
   not stated on its own: it is conditioned on not (Ex #r. RevealKS(ks) @ r), and
   keys_secret proves that in exactly those traces KU(ek) never holds (Reveal_EK and
   Reveal_AK both raise RevealKS, so partial reveals are covered too). A decryption
   capability is usable only by an adversary who knows ek. It therefore cannot fire in any
   trace value_secrecy quantifies over, and cannot change the lemma's truth value.

   Nor is the lemma vacuous: as_found falsifies it, because the PlainAPDU rules put val on
   the wire in clear. What it tests is whether val reaches the adversary by a route other
   than breaking encryption -- in clear, by reflection, through a parallel session -- which
   under a never-revealed key is the right question.

   What it costs to add one anyway, measured on mech6_titles (baseline 4.1 s, 114 MB):
     equation + --auto-sources, 4 GB cap        heap exhausted after   653 s
     equation + --auto-sources, 8 GB, -c        heap exhausted after 2,841 s, 10.5 GB RSS
     equation + hand-written sources lemma      heap exhausted after   383 s
     equation, no sources handling at all       timed out at 900 s, no result
     Adv_Decrypt rule instead of the equation   heap exhausted after   683 s
   Giving the solver any way to open a ciphertext makes the source computation diverge, and
   doubling the heap bought 4.4x the runtime without finishing, so a larger machine is not
   a remedy either. Corroboration: of the 13 variants, the 5 that did complete with the
   equation returned verdicts identical to this baseline, value_secrecy included. */

functions: gmac/3, aenc/4

/* ------------------------------------------------------------------ restrictions */

restriction equality:   "All x y #i. Eq(x, y) @ i ==> x = y"
restriction inequality: "All x y #i. Neq(x, y) @ i ==> not(x = y)"
restriction once:       "All x #i #j. Once(x) @ i & Once(x) @ j ==> #i = #j"

#ifdef H3Check
/* Rule H3. apdu.c:1948-1951 stores StoC without comparing it with CtoS. */
restriction h3_stoc_neq_ctos:
  "All s c #i. C_Chal(s, c) @ i ==> not(s = c)"
#endif

#ifdef ClientChecksTitle
/* Rule H9 turned on: the responding AP title must belong to a meter provisioned with the
   client's own key set. */
restriction client_checks_title:
  "All ks STs #i. C_Peer(ks, STs) @ i ==> (Ex S #j. MeterUp(S, STs, ks) @ j)"
#endif

#ifdef ServerTitleDistinct
/* Proposed check, in neither stack: the meter rejects an AARQ whose calling AP title equals
   its own system title. Without it, pass 4 of one session is a valid pass 3 of another,
   because the two have the same shape and the caller chooses the title in the IV. */
restriction server_title_distinct:
  "All a b #i. S_Caller(a, b) @ i ==> not(a = b)"
#endif

#ifdef PerMeterKeys
/* Rule K1 deployment choice: each meter has its own key set, rather than one set shared by a
   fleet. Without this, any meter of the fleet can verify a tag meant for another. */
restriction per_meter_keys:
  "All S1 S2 t1 t2 ks #i #j. MeterUp(S1, t1, ks) @ i & MeterUp(S2, t2, ks) @ j ==> S1 = S2"
#endif

#ifdef UniqueTitles
/* Rule I2: a system title identifies exactly one device. */
restriction unique_titles:
  "All a b t #i #j. Title(a, t) @ i & Title(b, t) @ j ==> a = b"
#endif

/* ------------------------------------------------------------------ setup */

/* One key set: GUEK (ek) and GAK (ak). Several meters may share one, as fleet-wide keys are
   deployed in practice; a meter may equally have its own. */
rule Setup_KeySet:
  [ Fr(~ek), Fr(~ak) ]
  --[ KeySetUp($ks), KeyVals($ks, ~ek, ~ak), Once(<'ks', $ks>) ]->
  [ !KeySet($ks, ~ek, ~ak) ]

rule Setup_Meter:
  [ !KeySet($ks, ek, ak) ]
  --[ MeterUp($S, $STs, $ks), Once(<'dev', $S>), Title($S, $STs) ]->
  [ !Meter($S, $STs, $ks) ]

rule Setup_Client:
  [ !KeySet($ks, ek, ak) ]
  --[ ClientUp($C, $STc, $ks), Once(<'dev', $C>), Title($C, $STc) ]->
  [ !Client($C, $STc, $ks) ]

/* ------------------------------------------------------------------ compromise */

rule Reveal_KeySet:
  [ !KeySet($ks, ek, ak) ] --[ RevealKS($ks) ]-> [ Out(<ek, ak>) ]

/* Baseline item 8: the encryption key alone, with the authentication key still secret, and
   the mirror case. Both are recorded as RevealKS so the lemmas stay sound. */
rule Reveal_EK:
  [ !KeySet($ks, ek, ak) ] --[ RevealEK($ks), RevealKS($ks) ]-> [ Out(ek) ]

rule Reveal_AK:
  [ !KeySet($ks, ek, ak) ] --[ RevealAK($ks), RevealKS($ks) ]-> [ Out(ak) ]

/* ------------------------------------------------------------------ pass 1: AARQ */

rule C1_AARQ:
  [ !Client($C, $STc, $ks), Fr(~ctos) ]
  --[ C_AARQ($C, $ks, $STc, ~ctos) ]->
  [ Out(<'AARQ', $STc, ~ctos>), StC1($C, $ks, $STc, ~ctos) ]

/* ------------------------------------------------------------------ pass 2: AARE */

rule S2_AARE:
  [ !Meter($S, $STs, $ks), In(<'AARQ', STc, ctos>), Fr(~stoc) ]
  --[ S_AARE($S, $ks, $STs, STc, ctos, ~stoc), S_Caller($STs, STc) ]->
  [ Out(<'AARE', $STs, ~stoc>), StS1($S, $ks, $STs, STc, ctos, ~stoc) ]
