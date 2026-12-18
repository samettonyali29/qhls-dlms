// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Lemmas for mechanism 7: identical to m0_lemmas.inc except that the handshake lemmas
   also excuse a revealed signing key, because authentication there rests on per-device
   keys rather than a shared secret. */
/* ================================================================== helper lemma */

/* The global keys stay secret unless a Reveal rule is used: they only ever appear inside
   gmac and aenc, never on the wire. Marked reuse so the authentication proofs do not
   re-derive it; without it agreement_client_with_meter does not terminate. */
lemma keys_secret [reuse]:
  "All ks ek ak #i.
       KeyVals(ks, ek, ak) @ i & not (Ex #r. RevealKS(ks) @ r)
   ==> not (Ex #j. KU(ek) @ j) & not (Ex #j. KU(ak) @ j)"

/* ================================================================== sanity first */

lemma exec_association: exists-trace
  "Ex C S ks STc STs ctos stoc #i #j #k #l.
       C_AARQ(C, ks, STc, ctos) @ i
     & S_AARE(S, ks, STs, STc, ctos, stoc) @ j
     & S_Assoc(S, ks, STs, STc, ctos, stoc) @ k
     & C_Accept(C, ks, STc, STs, ctos, stoc) @ l
     & #i < #j & #j < #k & #k < #l
     & not (Ex ks2 #r. RevealKS(ks2) @ r)
     & not (Ex t #r. RevealLtk(t) @ r)"

lemma exec_protected_get: exists-trace
  "Ex C S ks STc STs iid val #i #j.
       S_Exec(S, ks, STs, STc, iid, 'prot') @ i
     & C_Rsp(C, ks, STs, iid, val, 'prot') @ j
     & #i < #j
     & not (Ex ks2 #r. RevealKS(ks2) @ r)
     & not (Ex t #r. RevealLtk(t) @ r)"

/* ================================================================== authentication */

/* Non-injective agreement first, then injectivity on top of it: proving both at once does
   not terminate, which is the usual Tamarin split for a Lowe-style agreement property. */
lemma agreement_client_noninj:
  "All C ks STc STs ctos stoc #i.
       C_Accept(C, ks, STc, STs, ctos, stoc) @ i
   ==> (Ex S #j. S_Assoc(S, ks, STs, STc, ctos, stoc) @ j & #j < #i)
     | (Ex #r. RevealKS(ks) @ r) | (Ex #r. RevealLtk(STc) @ r) | (Ex #r. RevealLtk(STs) @ r)"

/* Lowe injective agreement, meter to client. The client is the party that commits, so
   injectivity says no two accepts share one meter run; stating it as "no two meter runs"
   is a different and much harder claim, and does not terminate here. */
lemma agreement_client_injective:
  "All C ks STc STs ctos stoc #i.
       C_Accept(C, ks, STc, STs, ctos, stoc) @ i
   ==> ((Ex S #j. S_Assoc(S, ks, STs, STc, ctos, stoc) @ j & #j < #i)
        & not (Ex C2 #i2. C_Accept(C2, ks, STc, STs, ctos, stoc) @ i2 & not(#i2 = #i)))
     | (Ex #r. RevealKS(ks) @ r) | (Ex #r. RevealLtk(STc) @ r) | (Ex #r. RevealLtk(STs) @ r)"

/* Client to meter: when the meter associates, the client named by that system title ran
   pass 3 for these two challenges. Here the meter is the party that commits. */
lemma agreement_meter_noninj:
  "All S ks STs STc ctos stoc #i.
       S_Assoc(S, ks, STs, STc, ctos, stoc) @ i
   ==> (Ex C #j. C_Pass3(C, ks, STc, STs, ctos, stoc) @ j & #j < #i)
     | (Ex #r. RevealKS(ks) @ r) | (Ex #r. RevealLtk(STc) @ r) | (Ex #r. RevealLtk(STs) @ r)"

lemma agreement_meter_injective:
  "All S ks STs STc ctos stoc #i.
       S_Assoc(S, ks, STs, STc, ctos, stoc) @ i
   ==> ((Ex C #j. C_Pass3(C, ks, STc, STs, ctos, stoc) @ j & #j < #i)
        & not (Ex S2 #i2. S_Assoc(S2, ks, STs, STc, ctos, stoc) @ i2 & not(#i2 = #i)))
     | (Ex #r. RevealKS(ks) @ r) | (Ex #r. RevealLtk(STc) @ r) | (Ex #r. RevealLtk(STs) @ r)"

/* Weaker, to separate the two causes: the meter at least agrees on the challenge it issued. */
lemma agreement_meter_weak:
  "All S ks STs STc ctos stoc #i.
       S_Assoc(S, ks, STs, STc, ctos, stoc) @ i
   ==> (Ex C ctos2 #j. C_Pass3(C, ks, STc, STs, ctos2, stoc) @ j & #j < #i)
     | (Ex #r. RevealKS(ks) @ r) | (Ex #r. RevealLtk(STc) @ r) | (Ex #r. RevealLtk(STs) @ r)"

/* ================================================================== application layer */

/* Every request the meter executes was sent by a client holding that system title. */
lemma request_authenticity:
  "All S ks STs STc iid mode #i.
       S_Exec(S, ks, STs, STc, iid, mode) @ i
   ==> (Ex C STs2 #j. C_Req(C, ks, STc, STs2, iid) @ j & #j < #i)
     | (Ex #r. RevealKS(ks) @ r)"

/* The response the client accepts carries the value the meter produced for that request. */
lemma response_binding:
  "All C ks STs iid val mode #i.
       C_Rsp(C, ks, STs, iid, val, mode) @ i
   ==> (Ex S #j. S_Val(S, ks, iid, val) @ j & #j < #i)
     | (Ex #r. RevealKS(ks) @ r)"

lemma value_secrecy:
  "All S ks iid val #i.
       S_Val(S, ks, iid, val) @ i & not (Ex #r. RevealKS(ks) @ r)
   ==> not (Ex #k. KU(val) @ k)"

/* ================================================================== attack lemmas */

/* Baseline item 7: reflection. The client accepts an association although no meter ever
   associated and no key was revealed. */
lemma attack_reflection: exists-trace
  "Ex C ks STc STs c #i.
       C_Accept(C, ks, STc, STs, c, c) @ i
     & not (Ex ks2 #r. RevealKS(ks2) @ r)
     & not (Ex t #r. RevealLtk(t) @ r)
     & not (Ex S ks3 STs3 STc3 a b #j. S_Assoc(S, ks3, STs3, STc3, a, b) @ j)"

/* Baseline item 12: parallel session. The meter associates with a client system title on a
   challenge that no client holding that title ever saw. */
lemma attack_parallel_session: exists-trace
  "Ex S ks STs STc ctos stoc #i.
       S_Assoc(S, ks, STs, STc, ctos, stoc) @ i
     & not (Ex C STs2 stoc2 #j. C_Pass3(C, ks, STc, STs2, ctos, stoc2) @ j)
     & not (Ex ks2 #r. RevealKS(ks2) @ r)
     & not (Ex t #r. RevealLtk(t) @ r)"

/* Baseline items 1 and 2: the meter executes a request no client sent, with no key revealed.
   The handshake authenticates the association, not the APDUs that follow it. */
lemma attack_unauthenticated_request: exists-trace
  "Ex S ks STs STc iid mode #i.
       S_Exec(S, ks, STs, STc, iid, mode) @ i
     & not (Ex C STs2 #j. C_Req(C, ks, STc, STs2, iid) @ j)
     & not (Ex ks2 #r. RevealKS(ks2) @ r)
     & not (Ex t #r. RevealLtk(t) @ r)"
