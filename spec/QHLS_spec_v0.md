# Q-HLS: hybrid KEM-authenticated high-level security for DLMS/COSEM

**Specification v0.2.1 (draft), 16 Dec 2026.** Revised while writing the Java reference (`impl/java`); erratum v0.2.1 from the Gurux integration (§14).

**Changes in v0.2** (each one was forced by the reference implementation; v0.1 is superseded):
1. **Carriage (b) names the encapsulated profile.** The `0x11` blob gains a 1-byte `enc` field (§5.3). Without it the meter could only infer the profile from the msg3 body length, which breaks as soon as two designs share a length. The meter requires enc = sel, otherwise it sends the retry hint (§10.4). +1 byte on every carriage (b) AARQ.
2. **B_C is per static type.** The HES holds one bundle per ML-KEM parameter set it uses, and the meter stores B_C per (SAP_C, ST_C, type); V8 looks up the one matching sel (§4.2, §9.1).
3. **Foreign mechanism under minimum = Q-HLS** is rejected with diagnostic 11 (§12.1).
4. **At most one retry hint** is followed per association attempt; a second hint ends the attempt (§10.4).
5. **Errors on protected APDUs** follow Gurux: exception-response with deciphering error or invocation-counter error, and the association is kept (§11).
6. Sizes (§13) and test vectors (Appendix B) regenerated.

**Erratum v0.2.1** (found by the first Gurux integration run, §14): change 5 meant to copy the Gurux C server, but its bytes were taken from the wrong call site. Gurux C answers a tag failure or an IC error found while deciphering with state-error **service-unknown** (`D8 02 05`, `D8 02 06 ‖ IC`), not service-not-allowed (§11). The Java and C references and the negative vectors now use these bytes; nothing else changed.

**Status.**
- Experimental profile with **provisional identifiers**. It is not a DLMS UA specification and makes no conformance claim.
- Every classical DLMS rule this spec relies on is traced in `spec/rule_sources.md`, cited here by rule ID (H5, S4, I1, …).
- Sizes are computed by `spec/qhls_sizes.py`. Re-run it after any layout change; do not edit the size tables by hand.

**Contents.**
- §1 Scope and design goals
- §2 Notation and primitives
- §3 Provisional identifiers
- §4 Provisioning and key material
- §5 Message flow and blob layouts
- §6 DLMS carriage
- §7 Transcript
- §8 Key schedule and key confirmation
- §9 Processing rules and state machines
- §10 Negotiation and downgrade rules
- §11 Post-handshake protection
- §12 Errors, timeouts and erasure
- §13 Sizes
- §14 Changes to the Gurux stacks
- §15 Open questions for v1
- Appendix A: comparison designs
- Appendix B: test vectors

---

## 1. Scope and design goals

Q-HLS establishes a mutually authenticated session key between a head-end system (client C) and a meter (server S). It replaces the HLS 4-pass authentication and the ciphered xDLMS initiate (rules H0–H8, P4) for associations that select it.

**Design goals.** Each goal says which model checks it.

| ID | Goal | Checked by |
|---|---|---|
| G1 | Mutual authentication: injective agreement on ⟨ST_C, ST_S, client SAP, profile, session keys, transcript⟩ | M1 |
| G2 | Session-key secrecy against an adversary who breaks either all ML-KEM branches or all ECDH branches, but not both (hybrid, D1-ii) | M1 plus the combiner theorem (C3) |
| G3 | Harvest-now-decrypt-later (HNDL) secrecy: recorded sessions stay secret after a later QDay, while ML-KEM holds | **Verified 17 Dec 2026 by M1's KEM branch.** Corrected attribution: there is no "QDay rule" in the model and none is needed. The KEM branch replaces all three ECDH secrets with public constants, which *is* a post-QDay adversary, and every lemma verifies there. It is stronger than HNDL requires, since the capability is granted during the handshake and not only afterwards. |
| G4 | Forward secrecy for completed Full-mode sessions after later long-term key compromise, subject to erasure (§12.3) | **Verified 17 Dec 2026**, with KCI resistance in both directions. Proved on the KEM branch with every ECDH value public (fs 22/51 steps, kci 12/58), and independently on the DH sub-models with every KEM value public (`dh2_no_se` client side 20/16, `dh2_no_es` meter side 19/16). Identical in both carriages. So each property survives a total break of either primitive family. Note for implementers: the ephemeral KEM alone suffices, so the three ECDHs are redundancy against ML-KEM failing, not a functional requirement of G4. |
| G5 | No downgrade: honest peers complete only with Nego(L_C, A_S) (§10) | **Verified 17 Dec 2026 for profile negotiation** (M2 part 1, `formal/m2`): the client accepts only the first code of its own list that the meter allows, both ends agree on the whole negotiation, and a client preferring a sound profile cannot be driven onto a broken one. Controls show **both** halves of the binding are load-bearing: dropping the offered list and dropping the selected code each break G5 on their own, so neither T07 nor T0A is redundant (§10.2 should say "either, and each alone"). Cross-mechanism fallback (§10.3) and the retry hint (§10.4) are M2 parts 2 and 3, not yet modelled. |
| G6 | Independent of ML-KEM's binding properties: security holds with no MAL-BIND assumption (KEM binding rule, §7). **Necessary, not merely prudent:** Schmieg (ePrint 2024/523) proves ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK, so any design assuming either would assume something false of the standardised KEM. Note also Cremers et al. §5.1: the conventional symbolic KEM model satisfies every MAL binding property by construction, so the `-D=MalBind` configuration is where G6 is actually tested, not an optional extra. | M1 with the FormalKEM configurations. **Confirmed 17 Dec 2026** (`formal/m1`, `-D=MalBind`) for MAL-BIND-K-PK; MAL-BIND-K-CT is not separately modelled. The property comes from provisioning rather than from the transcript — see the rewritten §7 note, which also says when a future profile would lose it. |
| G7 | The first protected request and response are bound to the session | M1, separate lemma. **Verified 17 Dec 2026** for the Standard profile in both carriages, with and without the KEM binding failure, by three lemmas that each carry TH2 through the exchange (`request_authenticity`, `response_binding`, `value_secrecy`; `formal/m1` §8). Note for implementers: G7 rests on K_ded, not on key confirmation, so it survives even a meter that serves before MAC_C verifies -- what such a meter loses is the §11 state rule instead. |

**Out of scope for v0:**
- Mode K (key renewal through IC 64; placeholder in §15);
- broadcast and multicast keys;
- general-ciphering and general-signing inside Q-HLS associations;
- side channels.

---

## 2. Notation and primitives

**Notation.**
- `‖` is concatenation.
- `[a:b]` is the byte slice from a (inclusive) to b (exclusive).
- All integers are unsigned and big-endian.
- `H` = SHA-256.
- `HMAC` = HMAC-SHA-256.
- `HKDF-Extract` and `HKDF-Expand` are as defined in RFC 5869, with SHA-256.

| Primitive | Standard | Sizes used |
|---|---|---|
| ML-KEM-768 | FIPS 203 | ek 1,184; ct 1,088; shared secret 32; seed (d, z) 64 |
| ML-KEM-512 | FIPS 203 | ek 800; ct 768; shared secret 32 |
| ECDH P-256 | SP 800-56A Rev. 3, ECC CDH | public key 64 (raw x‖y, as in DLMS; no 0x04 prefix); Z = x-coordinate, 32 |
| SHA-256, HMAC, HKDF | FIPS 180-4, FIPS 198-1, RFC 5869 | 32 |
| AES-256-GCM | SP 800-38D, used as in DLMS (rules S2, S3) | key 32; IV = ST ‖ IC (12); tag 12 |
| RNG | SP 800-90A DRBG | on the meter: CTR_DRBG AES-256 with the derivation function (`impl/c/src/qhls_drbg.c`), fed by the health-tested STM32F407 hardware RNG (rule-table N2; §14) |

**Roles and names.**
- **C** is the head-end; **S** is the meter.
- ST_C and ST_S are the 8-byte system titles.
- SAP_C is the client SAP. LDA_S is the server logical-device address.

**Keys.**

| Key | Owner | Lifetime | Meaning |
|---|---|---|---|
| (ek_S, dk_S) | meter | static | ML-KEM key pair |
| (ek_C, dk_C) | HES | static | ML-KEM key pair, one per HES key, used across many meters |
| (P_S, p_S) and (P_C, p_C) | meter, HES | static | P-256 key pairs |
| (Q_C, q_C) and (Q_S, q_S) | HES, meter | ephemeral | P-256 key pairs |
| (epk_e, esk_e) | HES | ephemeral | ML-KEM key pair |

**Shared secrets.**

| Secret | Computed by C as | Computed by S as |
|---|---|---|
| Z_ecdh (ephemeral–ephemeral) | ECDH(q_C, Q_S) | ECDH(q_S, Q_C) |
| Z_es (C ephemeral, S static) | ECDH(q_C, P_S) | ECDH(p_S, Q_C) |
| Z_se (C static, S ephemeral) | ECDH(p_C, Q_S) | ECDH(q_S, P_C) |
| K_S | from Encaps(ek_S) → (ct_S, K_S) | Decaps(dk_S, ct_S) |
| K_C | Decaps(dk_C, ct_C) | from Encaps(ek_C) → (ct_C, K_C) |
| K_e | Decaps(esk_e, ct_e) | from Encaps(epk_e) → (ct_e, K_e) |

---

## 3. Provisional identifiers

These values are for testing only. They avoid the values already assigned in rule H1 (mechanisms 0–7) and rule K4 (suites 0–2), and they leave room for a future DLMS UA "Suite 3". All of them are collected in one header file in each stack, so they can be changed in one place.

| Identifier | Value (v0) | Where it appears |
|---|---|---|
| Mechanism name | OID 2.16.756.5.8.2.127, encoded `60 85 74 05 08 02 7F` (**provisional, unassigned**) | AARQ `8B` and AARE `89` mechanism-name |
| Application context | LN referencing with ciphering, `60 85 74 05 08 01 03` | AARQ/AARE `A1` |
| SC suite nibble after the handshake | `0xF` (Q-HLS symmetric profile = AES-256-GCM) | SC bits 0–3 (rule S1); requires removing the `& 0x3` mask (rule S4) |
| Blob version | `0x00` | first byte of every Q-HLS blob |

**Profile codes.** Each code is one byte in the offered list and in the selected field.

| Code | Profile | Static KEM | Ephemeral KEM | ECDH terms |
|---|---|---|---|---|
| `0x01` | Q-HLS-Standard (primary, D2) | ML-KEM-768 | ML-KEM-768 | Z_ecdh, Z_es, Z_se |
| `0x02` | Q-HLS-Compact | ML-KEM-768 | ML-KEM-512 | same |
| `0x03` | Q-HLS-Light | ML-KEM-512 | ML-KEM-512 | same |
| `0x04` | Q-HLS-Static | ML-KEM-768 | none | same |
| `0x41`–`0x63` | comparison designs (Appendix A) | — | — | — |

Codes `0x05`–`0x3F` are reserved. A receiver ignores unknown codes in an offered list, but they still enter the transcript.

**Blob types.** One byte, after the version byte.

| Type | Message | Carriage |
|---|---|---|
| `0x01` | msg1 (client hello) | (a) AARQ |
| `0x02` | msg2 (server hello) | (a) AARE |
| `0x03` | msg3 (client KEM) | (a) ACTION |
| `0x04` | msg4 (server KEM + MAC_S) | (a) ACTION response |
| `0x05` | msg5 (MAC_C) | (a) and (b) ACTION |
| `0x11` | enc ‖ msg1 ‖ msg3 bodies (v0.2) | (b) AARQ |
| `0x12` | msg2 ‖ msg4 bodies | (b) AARE |
| `0x1E` | retry hint (§10.4) | (b) AARE, rejected-transient |

---

## 4. Provisioning and key material

**4.1 Key bundles.**
- Each party has a static **key bundle**: B_S = ek_S ‖ P_S, and B_C = ek_C ‖ P_C.
- Its hash is **h_S = H(B_S)** (respectively h_C = H(B_C)), 32 bytes.
- The **key ID** is the selector **kid_S = h_S[0:8]**.
- The key ID is only a lookup handle. The full h_S and h_C enter the transcript locally (§7), so a key-ID collision cannot change the binding.

**4.2 Commissioning.**
- C learns B_S for each meter, together with ST_S and the profiles the meter supports.
- S learns B_C for each (SAP_C, ST_C) pair it accepts, one per ML-KEM parameter set the HES uses (v0.2). The HES static key has the same parameter set as the meter's (Static KEM column of §3), so V8 looks up the B_C whose type matches sel.
- Transfer uses IC 64 certificate import/export or a commissioning file; the method is outside this spec.
- **S stores** the static profile it was provisioned for: 768 or 512.
- **C marks** the meter as *Q-HLS-capable*, which triggers the pinning rule in §10.3.

**4.3 Meter storage of dk_S** (Schmieg 2024).

The meter stores dk_S in one of two forms:
- **seed form**: the 64-byte (d, z), re-expanded on each use;
- **expanded form**: 2,400 B for ML-KEM-768. In this case the meter runs the FIPS 203 §7.3 hash check on load.

This choice affects performance only; security comes from the binding rule in §7. Experiment E3 measures both forms.

The implementation offers three placements (`qhls_dk_store`, §14; measured in §13.8):
- **seed form**, the default;
- **RAM cache**: the seed is provisioned, and expanded once at boot into RAM;
- **provisioned expanded key** (e.g. in flash).

The expanded forms run the FIPS 203 §7.3 hash check when loaded and also require the embedded ek to equal the advertised one. Optionally, they rerun both checks before every decapsulation.

The hash covers ek and H(ek), not dk_PKE. A corrupted dk_PKE is caught either by the backend (OpenSSL's import pairwise test) or by implicit rejection, which makes the handshake fail at MAC_S/MAC_C.

**4.4 Uniqueness.** The provisioning tool rejects ST_C = ST_S, all-zero titles, and duplicate meter system titles within a fleet (rule I2, and the IV-collision item of the attack baseline).

---

## 5. Message flow and blob layouts

### 5.1 Carriage (a): 6 messages, 3 round trips (baseline)

```
 C (head-end)                                          S (meter)
   gen q_C, N_C
   AARQ{ ST_C, mech=Q-HLS, msg1 }  ---------------->   check §9.2; gen q_S, N_S; sel = Nego(L_C, A_S)
                                   <----------------   AARE{ ST_S, msg2 }  (result accepted, diag 14)
   Encaps(ek_S) -> ct_S, K_S; gen (epk_e, esk_e)
   ACTION reply_to_HLS(msg3)       ---------------->   K_S = Decaps(dk_S, ct_S)
                                                       Encaps(ek_C) -> ct_C, K_C; Encaps(epk_e) -> ct_e, K_e
                                                       ECDH x3; TH2; key schedule; MAC_S
                                   <----------------   ACTION-rsp(msg4 = ct_C, ct_e, MAC_S)
   Decaps x2; ECDH x3; TH2; key schedule
   verify MAC_S  ==> accept_C
   ACTION reply_to_HLS(msg5=MAC_C) ---------------->   verify MAC_C ==> accept_S; erase §12.3
                                   <----------------   ACTION-rsp(success, no data)
   first protected GET (ded-get-request, IC=1) ---->   served only in state ASSOCIATED
```

### 5.2 Carriage (b): 4 messages, 2 round trips

- The AARQ carries the msg1 and msg3 bodies under type `0x11`.
- The AARE carries the msg2 and msg4 bodies, including MAC_S, under type `0x12`. The meter therefore confirms first (PQ Noise-IK / AuthKEM-IKR ordering).
- msg5 and msg6 are as in carriage (a).
- C must choose the profile before S answers. It encapsulates for the first code in L_C that matches the provisioned static key type, and names that code in the `enc` byte of the `0x11` blob (v0.2). If Nego(L_C, A_S) ≠ enc, S answers with a retry hint (§10.4).

### 5.3 Blob layouts

Every blob starts with `ver(1) ‖ type(1)`. Field lengths are fixed by the profile; the only variable-length field is the offered list.

**msg1 (type `0x01`):** 91 + n bytes; 95 when n = 4.

| Offset | Length | Field | Rule |
|---|---|---|---|
| 0 | 1 | ver = `0x00` | |
| 1 | 1 | type = `0x01` | |
| 2 | 16 | N_C, fresh random | |
| 18 | 8 | kid_S | §4.1 |
| 26 | 1 | n, the length of the offered list, 1 ≤ n ≤ 8 | |
| 27 | n | L_C, profile codes in the client's order of preference, no duplicates | §10 |
| 27+n | 64 | Q_C | full public-key validation (§9.1 V1) |

ST_C travels in the AARQ calling-AP-title (rule P1). It is not repeated in the blob.

**msg2 (type `0x02`):** 83 bytes.

| Offset | Length | Field |
|---|---|---|
| 0 | 2 | ver, type = `0x02` |
| 2 | 16 | N_S |
| 18 | 1 | sel, the selected profile code |
| 19 | 64 | Q_S |

ST_S travels in the AARE responding-AP-title.

**msg3 (type `0x03`).** L_ctS and L_ek follow from sel.

| Offset | Length | Field |
|---|---|---|
| 0 | 2 | ver, type = `0x03` |
| 2 | L_ctS (1,088 or 768) | ct_S |
| 2+L_ctS | L_ek (1,184 or 800; absent for Static) | epk_e |

Size: Standard 2,274; Compact 1,890; Light 1,570; Static 1,090.

**msg4 (type `0x04`).**

| Offset | Length | Field |
|---|---|---|
| 0 | 2 | ver, type = `0x04` |
| 2 | L_ctC | ct_C |
| 2+L_ctC | L_cte (absent for Static) | ct_e |
| end−16 | 16 | MAC_S |

Size: Standard 2,194; Compact 1,874; Light 1,554; Static 1,106.

**msg5 (type `0x05`):** 18 bytes = ver, type ‖ MAC_C (16).

**Merged blobs for carriage (b).**
- Type `0x11` = `ver ‖ 0x11 ‖ enc ‖ body(msg1) ‖ body(msg3)`, where enc (1 byte) is the profile code C encapsulated for and fixes the layout of body(msg3). Standard size: 2,368. enc is not a separate transcript item: S accepts only enc = sel, and sel is in T0A.
- Type `0x12` = `ver ‖ 0x12 ‖ body(msg2) ‖ body(msg4)`. Standard size: 2,275.
- Here body(·) means a blob without its 2-byte header.

---

## 6. DLMS carriage

### 6.1 AARQ (client → meter)

For the Q-HLS mechanism the meter accepts **exactly** the following fields and rejects an AARQ containing any other ACSE field (rule V9). Each field is either bound in the transcript (§7) or rejected.

| Tag | Field | Content | Bound as |
|---|---|---|---|
| `A1` | application-context-name | LN with ciphering (§3) | T01 |
| `A6` | calling-AP-title | ST_C, an 8-byte octet string (rule P1) | T05 |
| `8A` | sender-acse-requirements | `07 80` (authentication) | implied by T02 |
| `8B` | mechanism-name | Q-HLS OID (§3) | T02 |
| `AC` | calling-authentication-value | `80 len` + msg1 blob (a) or `0x11` blob (b) | T07, T0D, T0E |
| `BE` | user-information | **Unciphered** xDLMS InitiateRequest. It carries no dedicated key, and its proposed conformance block and client-max-receive-pdu-size are used as is. | T06 |

**Notes on the AARQ.**
- **Initiate is unciphered.** The xDLMS InitiateRequest is sent in clear because no key exists yet. Its integrity comes from the transcript (T06), which closes the P4 downgrade surface.
- **Length check relaxed.** The classical 8–64-byte check on the authentication value (rule H2) does not apply to the Q-HLS mechanism. The meter accepts authentication values up to Q_AUTH_MAX:
  - 2,560 B for carriage (b) Standard;
  - 128 B if the meter supports carriage (a) only.

### 6.2 AARE (meter → client)

| Tag | Field | Content | Bound as |
|---|---|---|---|
| `A1` | application-context-name | echo | — (must equal T01) |
| `A2` | result | 0 = accepted | — |
| `A3` | result-source-diagnostic | acse-service-user 14 (authentication required) | — |
| `A4` | responding-AP-title | ST_S | T08 |
| `88` | responder-acse-requirements | `07 80` | — |
| `89` | mechanism-name | Q-HLS OID | must equal T02 |
| `AA` | responding-authentication-value | `80 len` + msg2 blob (a) or `0x12` blob (b) | T0A, T0F, T10, T11 |
| `BE` | user-information | **Unciphered** xDLMS InitiateResponse: negotiated conformance and server-max-receive-pdu-size | T09 |

The result is "accepted" with diagnostic 14 because the association is not usable before accept_S. The meter grants no access rights other than Association LN method 1 until accept_S.

### 6.3 ACTION carriage (msg3, msg5, and the responses)

- **Target:** Association LN, class 15, instance `0.0.40.0.0.255`, method 1 (`reply_to_HLS_authentication`), parameter = octet string containing the blob.
- **Encoding:** ACTION-Request-Normal `C3 01 C1 | 00 0F | 00 00 28 00 00 FF | 01 | 01 | 09 len | blob`.
- **Responses:**
  - msg4 is returned as action-response-with-data: `C7 01 C1 | 00 | 01 | 00 | 09 len | blob`.
  - msg6 is `C7 01 C1 00 00` (success, no data).
  - On any failure the meter returns result 3 (read-write-denied), as classical HLS does (rule H0), and goes to IDLE (§12).
- **PDU size:** carriage (a) needs a server-max-receive-pdu-size of at least the msg3 APDU size: 2,291 B for Standard, so 0x0900 or more. The v0 prototype advertises 0x1000 (4,096 B).
- **Block transfer:** the ACTION with-pblock path (service-level block transfer) is optional in v0. It becomes an experimental factor with GBT later ("carriage options").

### 6.4 HDLC

**Framing assumptions used in §13:**
- default maximum information field of 128 B in both directions (sensitivity check: 512 B);
- window size 1;
- 4-byte server address and 1-byte client address;
- LLC header `E6 E6 00` / `E6 E7 00` in the first segment.

**Overheads:**
- I-frame: 14 B (flags, format, addresses, control, HCS, FCS).
- RR: 12 B.

A message of k segments costs k I-frames and k−1 RR frames, and **every frame is one half-duplex transmission**.

**Transcript and retransmission.** The transcript is computed over APDU-layer content (§7). HDLC retransmissions and re-segmentation therefore never change it.

---

## 7. Transcript

**Construction.**
- The transcript is a sequence of items. Each item is encoded as `tag(1) ‖ len(2) ‖ value`.
- The items are hashed in the fixed order below, after the ASCII prefix `"DLMS-QHLS-v0 transcript"` (23 bytes, no terminator).
- The order follows the messages, so both sides can hash incrementally as data arrives. In carriage (b) the meter buffers the msg3 body, which arrives in the AARQ, until T08–T0C are hashed.

| Tag | Value | Source |
|---|---|---|
| T00 | `ver ‖ carriage` (carriage `0x0A` = a, `0x0B` = b) | local configuration, checked against the blob type |
| T01 | application-context-name OID content (7) | AARQ `A1` |
| T02 | mechanism-name OID content (7) | AARQ `8B` |
| T03 | SAP_C (2) | HDLC source address or wrapper source wPort, as received by S and as sent by C |
| T04 | LDA_S (2) | HDLC destination address or wrapper destination wPort |
| T05 | ST_C (8) | AARQ `A6` |
| T06 | xDLMS InitiateRequest A-XDR bytes, exactly as sent | AARQ `BE` |
| T07 | body(msg1) = N_C ‖ kid_S ‖ n ‖ L_C ‖ Q_C | msg1 / `0x11` blob |
| T08 | ST_S (8) | AARE `A4` |
| T09 | xDLMS InitiateResponse A-XDR bytes | AARE `BE` |
| T0A | N_S ‖ sel ‖ Q_S | msg2 / `0x12` blob |
| T0B | h_S = H(B_S), 32 bytes, computed locally from the stored bundle | §4.1 |
| T0C | h_C = H(B_C), 32 bytes, computed locally | §4.1 |
| T0D | ct_S | msg3 |
| T0E | epk_e, in full (absent for Static) | msg3 |
| T0F | ct_C | msg4 |
| T10 | ct_e (absent for Static) | msg4 |
| T11 | MAC_S | msg4 |

**Transcript hashes.**
- **TH2** = H(prefix ‖ T00 ‖ … ‖ T10). It covers everything up to, but not including, MAC_S.
- **TH3** = H(prefix ‖ T00 ‖ … ‖ T11).
- An implementation clones the SHA-256 state after T10.

**KEM binding rule (G6).** Q-HLS needs no MAL-BIND-K-CT or MAL-BIND-K-PK property from ML-KEM (Cremers–Dax–Medinger 2024; Schmieg 2024).

**Confirmed by M1, 17 Dec 2026** (`formal/m1`, `-D=MalBind`), which adds a KEM theory that takes MAL-BIND-K-PK away: a second secret key under which ciphertexts encapsulated to the first decapsulate to the same shared secret, constructible only from that first key, which is the malicious-key setting the MAL-BIND definitions describe. Every lemma still verifies, and the step counts rise under the flag, so the prover is exploring the binding-failure cases rather than ignoring them.

**The reason is not the one earlier drafts of this section gave.** It is not the transcript. A MAL-BIND failure needs a maliciously generated key pair, and every key Q-HLS encapsulates to is either provisioned at commissioning (ek_S, ek_C, §4.2) or the encapsulator's own (epk_e). An adversary can therefore never get an honest party to encapsulate to a colliding key at all, whatever the transcript covers. The control that removes h_S and h_C from TH2 verifies with the flag on, which is what showed this: **provisioning delivers G6, and the bundle hashes are defence in depth.**

This matters for future profiles. A profile that encapsulated to a key learned in-band rather than at commissioning would lose the argument above, and h_S and h_C would become load-bearing again. Any such profile must re-establish G6 rather than inherit it.

**Scope of the result.** The model covers MAL-BIND-K-PK (one ciphertext, two keys, one shared secret). MAL-BIND-K-CT, two ciphertexts under one key, is not separately modelled; restricted to malicious keys it is expected to be equally inert here, for the same reason, but that is an expectation and not a result.

**What the transcript binds that classical HLS does not:**
- the mechanism;
- the offered and selected profiles;
- both xDLMS initiate PDUs (conformance block, PDU sizes);
- SAP_C and LDA_S;
- both system titles.

This answers the downgrade surface recorded in the rule table (H-series, S4, P4).

---

## 8. Key schedule and key confirmation

**Input keying material.** IKM is a concatenation of 32-byte values in a fixed order. The profile is bound in TH2, so no length prefixes are needed.

| Profile | IKM |
|---|---|
| Standard, Compact, Light | Z_ecdh ‖ Z_es ‖ Z_se ‖ K_S ‖ K_C ‖ K_e (192 B) |
| Static | Z_ecdh ‖ Z_es ‖ Z_se ‖ K_S ‖ K_C (160 B) |

**Derivation.**
```
PRK      = HKDF-Extract(salt = TH2, IKM)                       // = HMAC(TH2, IKM)
K_fin_S  = HKDF-Expand(PRK, "DLMS-QHLS-v0 s finished", 32)
K_fin_C  = HKDF-Expand(PRK, "DLMS-QHLS-v0 c finished", 32)
K_ded    = HKDF-Expand(PRK, "DLMS-QHLS-v0 ded key",    32)     // AES-256 dedicated key
AK_sess  = HKDF-Expand(PRK, "DLMS-QHLS-v0 auth key",   32)     // DLMS AK, used in the GCM AAD (rule S3)
K_exp    = HKDF-Expand(PRK, "DLMS-QHLS-v0 exporter",   32)     // reserved for Mode K; erased if unused

MAC_S = HMAC(K_fin_S, TH2)[0:16]
MAC_C = HMAC(K_fin_C, TH3)[0:16]
```

**Rationale.**
- **One hash call over all secrets and all public values.** HMAC is keyed with TH2 and its input is IKM. Viewed in the random-oracle model, PRK = RO(TH2, IKM): one oracle call over every secret, every ciphertext and every public key. This matches the hash-everything combiner of the C3 theorem (Giacon–Heuer–Poettering).
- **Role-separated confirmation keys.** K_fin_S and K_fin_C are used only for MAC_S and MAC_C (SP 800-227 RS9). They are erased after accept_S or accept_C.
- **16-byte MAC.** Truncating to 16 bytes leaves only online forgery, which the single-attempt rule (§12) bounds at 2^-128.
- **SHA-256 rather than SHA3-256.** SHA-256 is already part of Suite 1 and HMAC is available in every stack. The cost of hashing about 4.4 KB of transcript on the meter is measured in E3. If the cost is high, v1 may switch to SHA3-256, whose Keccak permutation the meter already has for ML-KEM (§15, Q1).

---

## 9. Processing rules and state machines

### 9.1 Validation checks

Any failure leads to §12.

| ID | Check | Where |
|---|---|---|
| V1 | P-256 public keys (Q_C, Q_S, and P_S/P_C at provisioning) pass full validation: coordinates < p, point on the curve, not the point at infinity (SP 800-56A §5.6.2.3.3) | S on msg1; C on msg2 |
| V2 | epk_e passes the FIPS 203 §7.2 encapsulation-key check (length plus modulus check) | S on msg3 |
| V3 | Ciphertext lengths match the profile exactly (FIPS 203 decapsulation input check). Decapsulation uses implicit rejection, so a bad ciphertext shows up as a MAC failure. | both |
| V4 | dk_S passes the hash check on load (expanded form), or is re-derived from (d, z) | S at boot / before use |
| V5 | Blob version, type and length are exact. 1 ≤ n ≤ 8; no duplicate codes; sel ∈ L_C. | both |
| V6 | ST_C and ST_S are 8 bytes, not all zero, and ST_C ≠ ST_S | both |
| V7 | kid_S selects a current bundle of this meter whose static type matches the profile | S |
| V8 | B_C exists for (SAP_C, ST_C) with the static type of sel | S |
| V9 | The AARQ contains only the fields of §6.1; the AARE is checked against §6.2 | S; C |
| V10 | C checks that sel is in L_C and is consistent with its own pinning policy (§10.3) | C |
| V11 | MACs are compared in constant time | both |
| **V12** | **C checks that the AARE responding-AP-title equals the ST_S of the provisioned bundle B_S it is using.** Added 18 Dec 2026 after M1 falsified `kci_meter`; see the note below. The meter needs no mirror rule: V8 already *looks up* B_C by (SAP_C, ST_C), so the calling title and the bundle cannot disagree | **C on msg2 (carriage (a)); C on the `0x12` blob (carriage (b))** |

**Why V12 exists (18 Dec 2026).** ST_S is in the transcript as T08 and the meter's bundle hash
h_S as T0B, so it was assumed that a title/bundle mismatch could not survive key confirmation.
That was wrong, and the reason is worth stating: **binding is not checking.** The client hashes
the title it received and the bundle it holds. If both happen to belong to the meter that
answers, the two transcripts agree and both MACs verify; what differs is only the client's
*belief* about which meter it was provisioned for. Nothing in the protocol compared the two.

M1 found it as a falsification of `kci_meter` under `-D=MalBind` (16 steps, both carriages).
The trace: an honest meter's long-term keys are revealed -- which is the key-compromise
premise, so it is permitted -- and the adversary then has a client commissioned with that key
material under a *different* system title. The client associates with the real meter, both
sides compute identical keys, and the association succeeds, but the client believes it is
talking to the other title. For metering that is a real failure: readings and commands are
attributed to the wrong device.

*Implementation note (18 Dec 2026).* The Java reference client carried this comparison from
the start, at `HeadEnd.java:116`, but raised it under the label `V6`, a different rule; the
specification did not require it and the first M1 model did not have it. The check has been
relabelled `V12` and a negative vector added — "responding-AP-title is not the commissioned
ST_S (msg2)", a well-formed AARE answering under a title the client was never commissioned
for, which only this comparison rejects. The C implementation is meter-side only and needs no
mirror (V8 looks up B_C by (SAP_C, ST_C)). Java: 24 negative vectors, all pass. C replay: 35
cases, 618 checks, all pass.

Two things make this worth recording rather than quietly fixing. First, the trace does not use
the KEM binding failure at all; it needs only the adversary-commissioned meter that the
`MalBind` configuration happens to introduce. So the gap exists even for a perfectly binding
KEM, and the flag merely made it reachable. Second, **V12 is the check whose absence the
M0 analysis records as rule H9** -- the same missing comparison that breaks DLMS mechanisms
5, 6 and 7 (`rule_sources.md`, H9). The rule derived from the incumbent protocol's failure
was missing
from this one. It was invisible because G4 (which permits meter-key compromise) and G6 (which
introduces adversary-chosen commissioning) had each been verified, but never together.

With V12 the lemma verifies: `kci_meter` V178 under `-D=MalBind`, and `exec_handshake` still
verifies, so the check does not make the association unreachable.

### 9.2 Meter (S) state machine

| State | Input | Action | Next state |
|---|---|---|---|
| IDLE | AARQ with the Q-HLS mechanism, carriage (a) | V1, V5–V9. sel = Nego (§10); if none, reject. Generate N_S and q_S. Start the transcript (T00–T0C). Send the AARE with msg2. | AARE_SENT |
| IDLE | AARQ type `0x11`, carriage (b) | As above. If the profile used by C ≠ sel, send the retry hint (§10.4) and go to IDLE. Otherwise run the msg3 processing below and send the AARE with type `0x12`. | MSG4_SENT |
| AARE_SENT | ACTION method 1 with msg3 | V2, V3. K_S = Decaps. Encapsulate to ek_C and to epk_e. Compute the three ECDH values. Compute TH2, the key schedule and MAC_S. Send msg4. Erase q_S, the ECDH values and IKM (keep PRK-derived keys). | MSG4_SENT |
| MSG4_SENT | ACTION method 1 with msg5 | Verify MAC_C over TH3 (V11). On success: **accept_S**; install K_ded and AK_sess; set IC_S = 1 and expected IC_C = 1; erase K_fin_*, PRK and K_exp; send msg6. | ASSOCIATED |
| ASSOCIATED | ded-xxx APDUs (§11) | Serve according to the access rights of SAP_C | ASSOCIATED |
| any | timeout (§12.2), RLRQ, a new AARQ, a failed check, or any other APDU before ASSOCIATED | Erase all pending material; read-write-denied or abort as appropriate | IDLE |

**Single attempt.** In AARE_SENT and MSG4_SENT the meter accepts **only** the next expected Q-HLS message. Any other APDU, or a second msg5 attempt, aborts the association.

### 9.3 Head-end (C) state machine

| State | Input | Action | Next state |
|---|---|---|---|
| IDLE | open(meter) | Apply the pinning policy (§10.3). Generate N_C and q_C; for carriage (b), also (epk_e, esk_e) and the encapsulation to ek_S. Send the AARQ. | AARQ_SENT |
| AARQ_SENT | AARE accepted with msg2 (a) | V1, V5, V6, V9, V10. Encapsulate to ek_S. Generate (epk_e, esk_e). Send msg3. | MSG3_SENT |
| AARQ_SENT | AARE type `0x12` (b) | V-checks; then run the msg4 processing below | — |
| MSG3_SENT | msg4 | V3. Decapsulate ct_C and ct_e. Compute the three ECDH values, TH2 and the key schedule. Verify MAC_S. **accept_C.** Compute TH3 and MAC_C; send msg5. Erase esk_e, q_C and IKM. | MSG5_SENT |
| MSG5_SENT | msg6, success | Install keys; IC_C = 1; erase K_fin_*, PRK and K_exp | ASSOCIATED |
| any | failure, timeout or AARE reject | Erase. Retry only under §10.4. | IDLE |

**Acceptance events.**
- accept_C at MAC_S verification and accept_S at MAC_C verification are the Tamarin events for G1.
- C sends no protected request before msg6.
- Verifying the peer's MAC does not show that the peer has accepted.

---

## 10. Negotiation and downgrade rules

**10.1 Nego.**
- Input: the client's ordered list L_C, the meter's allowed set A_S, and the meter's minimum policy for SAP_C.
- Nego(L_C, A_S) = the **first** code in L_C that is in A_S, meets the minimum policy and matches the meter's provisioned static type.
- If no code qualifies, the meter rejects the association: result rejected-permanent, diagnostic 11 (authentication-mechanism-name-not-recognised).
- The selection is deterministic, which gives the M2 lemma its function.

**10.2 Binding.** L_C and sel are in the transcript (T07, T0A). An attacker who changes either causes MAC_S or MAC_C to fail.

**10.3 Cross-mechanism downgrade (classical fallback).**
- **HES pinning.** Once a meter is marked Q-HLS-capable (§4.2), C does not open a classical HLS-3…7 or LLS association with it. The only exception is an explicit, logged management override, which is outside the model.
- **Meter policy.** For each SAP_C, a meter configured with "minimum = Q-HLS" rejects any AARQ with another mechanism name.
- With both rules in place, stripping the Q-HLS AARQ yields only a failed association, never a classical session. **M2 part 2 (17 Dec 2026) confirms this for all four policy pairs, and shows the two rules protect different parties:** HES pinning keeps the *client* out of a classical association, the meter minimum keeps the *meter* out of one, and neither substitutes for the other. Either rule alone already prevents a complete classical session between a provisioned pair; the second is defence in depth against the half-open association, which is where M0's attacks on the classical mechanisms live. Implementers enabling only one should enable the meter minimum, since an attacker is not bound by the client's pinning policy.

**10.4 Retry (carriage (b) only).**
- If enc (the profile C used for its speculative encapsulation) ≠ Nego(L_C, A_S), S returns an AARE with result rejected-transient, diagnostic 1 (no reason given), and a `0x1E` blob: `ver ‖ 0x1E ‖ sel`.
- C starts a **new** association with fresh randomness and the **same, unchanged** L_C, encapsulating for sel.
- The hint is unauthenticated. It may only change which profile C encapsulates for first, never the list. S recomputes Nego on the new AARQ and rejects a mismatch, so a forged hint yields only denial of service.
- A client never shortens L_C in response to an unauthenticated failure.
- C follows **at most one** hint per association attempt. A second hint ends the attempt, so a forged hint cannot make C loop (negative vector "forged retry hint").
- **M2 part 3 (17 Dec 2026) verifies all four rules together:** a forged hint yields denial of service and nothing else. The controls separate their weight. **The meter's Nego recheck is the load-bearing rule** — remove it and the unauthenticated blob becomes a real downgrade in 5 steps; an implementation that keeps only one rule must keep that one. Removing the one-hint limit makes the retry state space unbounded, which is the looping the rule prevents. V10 (the hint names a code in L_C) is **not** load-bearing for any of the four properties: it is DoS hardening and should not be presented as carrying a security guarantee. Note also that the natural lemma "the hint cannot change what is selected" is **insufficient**: a client that shortened its list would satisfy it while still being downgraded, because the meter would negotiate the shortened list honestly. The list and the selection must be stated together.
- C accepts a hint only if its code is in L_C and matches the static type of the commissioned B_S (V10).

---

## 11. Post-handshake protection

**Protection of APDUs.**
- After accept_S, every APDU on the association is a **ded-** ciphered APDU (`D0` ded-get-request, …).
- SC = `0x30 | 0x0F` = `0x3F`: authenticated encryption, Q-HLS symmetric profile (rule S1).
- Key = K_ded. AK = AK_sess in the AAD, following rule S3.
- IV = ST_sender ‖ IC (rule S2). The tag is 12 bytes.
- glo- APDUs and the global keys are not used inside a Q-HLS association.

**Invocation counters.**
- Each direction starts at IC = 1 under the fresh K_ded.
- The receiver enforces received IC ≥ expected IC and sets expected = received + 1 (rule I1).
- An association must be released before IC reaches 2^32 − 1.
- K_ded is new for every association, so (key, IV) pairs never repeat across associations (rule I2), provided ST_C ≠ ST_S (V6).

**Measurement endpoint.** The first protected request is ded-get-request with IC_C = 1; its response is ded-get-response with IC_S = 1. This is the endpoint of every latency measurement. G7 (binding of this request and response to the session) is proved as a separate M1 lemma, because the handshake transcript does not cover it.

**Errors on protected APDUs** (v0.2.1, as the Gurux C server answers errors found while deciphering: `svr_handleRequest4`, `server.c` near line 5712, with the encoder at `server.c:544–575`). The meter answers in clear and keeps the association:
- authentication tag failure: exception-response `D8 02 05` (service-unknown, deciphering-error);
- received IC below the expected value: `D8 02 06 ‖ expected IC (4)` (service-unknown, invocation-counter-error).

A protected APDU cannot be attributed to a service until it is deciphered, so service-unknown is also the natural state-error.

**Release.** The RLRQ/RLRE pair is protected in the same way. On release, both sides erase K_ded and AK_sess.

---

## 12. Errors, timeouts and erasure

**12.1 Failure responses.**

| Situation | Meter response |
|---|---|
| AARQ parse or V-check failure, unknown kid_S, or unknown B_C | AARE rejected-permanent, diagnostic 13 (authentication failure) |
| No common profile | AARE rejected-permanent, diagnostic 11 |
| Another mechanism name while the minimum policy for SAP_C is Q-HLS (§10.3) | AARE rejected-permanent, diagnostic 11 |
| msg3 or msg5 check or MAC failure | ACTION result 3 (read-write-denied); the association is aborted |

- The meter never says which check failed.
- MAC failures and decapsulation failures look identical to the peer, because decapsulation uses implicit rejection.

**12.2 Timeout.**
- In AARE_SENT and MSG4_SENT the meter discards the pending state after **T_pending**.
- Default T_pending: 30 s on HDLC and IP. On LoRaWAN, use the bearer profile, at least 600 s.
- Only one pending Q-HLS exchange exists per SAP_C. A new AARQ replaces it (DLMS association semantics).

**12.3 Erasure.** "Erase" means overwriting with a call the compiler cannot remove, such as `explicit_bzero` or volatile stores, as in GC `cip_clearGeneralKeys`.

| When | What is erased |
|---|---|
| After msg4 is sent (meter) | q_S; Z_ecdh, Z_es, Z_se; K_S, K_C, K_e; IKM |
| After msg5 is sent (head-end) | esk_e; q_C; the three ECDH values; the three KEM keys; IKM |
| At acceptance | PRK, K_fin_S, K_fin_C, K_exp |
| At release | K_ded, AK_sess |

Forward secrecy (G4) is claimed only under these erasure rules.

**12.4 Retries.** A failed or abandoned exchange is never resumed. Every retry is a new association with fresh N, q, epk_e and encapsulation randomness. Transport retransmissions do not enter the transcript (§6.4).

**12.5 Weak meter RNG (optional).** Following SEEC from PQ Noise, the meter may pass H(dk_S seed ‖ N_C) as additional input to each DRBG generate call that produces q_S, N_S or Encaps randomness. This is off by default and becomes an M1 variant.

---

## 13. Sizes

Generated by `python3 -I spec/qhls_sizes.py --md`.
- n = 4 offered codes.
- System titles are counted as payload.
- APDU sizes include the BER/A-XDR framing of §6.
- Wire bytes include the HDLC I-frames and RR frames of §6.4.
- Wire time is bytes × 10 / baud. It excludes turnaround and processing delays, which E2/E5 measure.

### 13.1 Per message, Q-HLS-Standard

| Message | Dir | Blob B | APDU B |
|---|---|---|---|
| AARQ (msg1) | C→S | 95 | 156 |
| AARE (msg2) | S→C | 83 | 156 |
| ACTION msg3 | C→S | 2,274 | 2,291 |
| ACTION-rsp msg4 | S→C | 2,194 | 2,204 |
| ACTION msg5 | C→S | 18 | 33 |
| ACTION-rsp msg6 | S→C | 0 | 5 |
| **Carriage (b):** AARQ (msg1+3) | C→S | 2,368 | 2,434 |
| **Carriage (b):** AARE (msg2+4) | S→C | 2,275 | 2,353 |

Compact: msg3 1,890 / msg4 1,874 blob bytes. Light: 1,570 / 1,554. Static: 1,090 / 1,106. The script prints the full per-message table with `--per-message`.

### 13.2 All designs at carriage (a), with (b) for Standard and Compact; HDLC, 128-byte information field, 9600 Bd

| Design | Carr. | Payload B | APDU B | I-frames | RR | Transmissions | Wire B | Wire s |
|---|---|---|---|---|---|---|---|---|
| Q-HLS-Standard | (a) | 4,680 | 4,845 | 42 | 36 | 78 | 5,883 | 6.13 |
| Q-HLS-Standard | (b) | 4,677 | 4,825 | 41 | 37 | 78 | 5,855 | 6.10 |
| Q-HLS-Compact | (a) | 3,976 | 4,141 | 36 | 30 | 66 | 5,023 | 5.23 |
| Q-HLS-Compact | (b) | 3,973 | 4,121 | 35 | 31 | 66 | 4,995 | 5.20 |
| Q-HLS-Light | (a) | 3,336 | 3,501 | 32 | 26 | 58 | 4,279 | 4.46 |
| Q-HLS-Static | (a) | 2,408 | 2,573 | 24 | 18 | 42 | 3,143 | 3.27 |
| PQ-KEM-768 | (a) | 4,552 | 4,715 | 40 | 34 | 74 | 5,701 | 5.94 |
| PQ-KEM-512e | (a) | 3,848 | 4,011 | 34 | 28 | 62 | 4,841 | 5.04 |
| PQ-PSK-768 | (a) | 2,504 | 2,669 | 25 | 19 | 44 | 3,265 | 3.40 |
| PQ-PSK-512 | (a) | 1,800 | 1,965 | 20 | 14 | 34 | 2,431 | 2.53 |
| PQ-sig44-768 | (a) | 7,344 | 7,509 | 63 | 57 | 120 | 9,093 | 9.47 |
| PQ-sig44-512 | (a) | 6,640 | 6,805 | 58 | 52 | 110 | 8,259 | 8.60 |
| PQ-sig65-768 | (a) | 9,122 | 9,287 | 77 | 71 | 148 | 11,235 | 11.70 |

Carriage (b) for the other designs is omitted here only to keep the table short; `results/csv/message_sizes.csv` carries all 22 rows, computed by `spec/qhls_sizes.py`.

With a **512-byte information field**: Standard (a) needs 14 I-frames + 8 RR, 5,155 B, 5.37 s; Compact (a) needs 12 + 6, 4,399 B, 4.58 s.

**Measured on a real 9600 Bd line (16 Dec 2026).** The Gurux Q-HLS meter **on the PC**, behind the STM32 acting as a UART relay (§14), with the Java head-end over the Pico UART; SNRM to the accepting frame, 1-byte server address, one association per row. This is not the board sweep, where the meter itself runs on the STM32 — §13.5 reports that and compares the two (7.22 s there against 7.34 s here for Standard (a) at 9600 Bd). The per-run capture behind this table is not shipped; `results/raw/board/` holds the STM32-meter runs:

| Profile | Carr. | I-frames (model) | RR (model) | Wire B | Wire s | Accept s, 9600 Bd | Accept s, 19,200 Bd |
|---|---|---|---|---|---|---|---|
| Standard | (a) | 42 (42) | 36 (36) | 5,690 | 5.93 | 7.34 | 4.01 |
| Standard | (b) | 41 (41) | 37 (37) | 5,662 | 5.90 | 7.20 | 3.90 |
| Compact | (a) | 37 (36) | 31 (30) | 4,886 | 5.09 | 6.23 | 3.31 |
| Compact | (b) | 36 (35) | 32 (31) | 4,858 | 5.06 | 6.20 | 3.36 |
| Light | (a) | 32 (32) | 26 (26) | 4,146 | 4.32 | 5.28 | 2.82 |
| Static | (a) | 24 (24) | 18 (18) | 3,058 | 3.19 | 3.89 | 2.10 |

- Wire bytes include SNRM and UA. They are below the model because the model assumes a 4-byte server address (3 bytes more per frame).
- **Gurux fills meter-to-head-end frames with at most 125 information bytes**, keeping 3 bytes free in every segment, while the model (and the Java head-end) use the full 128. Compact therefore needs one more frame for msg4 (1,887 B: 16 frames, not 15).
- The time above wire time is turnaround: head-end 26 ms median at 9600 Bd and 16 ms at 19,200 Bd (Pico USB-UART bridge and Java), meter 7–8 ms median (here the PC meter behind RTT; the STM32 meter replaces it in P5). With zero meter turnaround, Standard (a) needs 7.03 s at 9600 Bd.
- One association each; the E5 sweep below adds repetitions, info-field sizes, window 7 and frame loss.

**E5 sweep on the paced line (16 Dec 2026, `results/raw/paced/sweep1/report.md`).** Java head-end ↔ `hdlc_line.py paced` ↔ Gurux Q-HLS meter (with `DLMS_HDLC_ARQ`, §14); HLS-GMAC on the same meter build as the classical reference. Factors: design × carriage ((b) only at 9600/128) × 9600/19,200 Bd × 128/256/512 B information field × frame error rate 0/1/2/5 % (each frame, both directions, independent; a hit frame keeps its wire time and fails the FCS check). 5 runs per loss-free cell, 30 per lossy cell: 136 cells, 3,230 associations. Head-end recovery: response deadline = own wire time + longest reply + 0.5 s, 3 resends per frame, then up to 3 association restarts.

| Design | 9600/128, 0 % | 9600/128, 5 % | 9600/512, 5 % | 19,200/128, 5 % | 19,200/512, 0 % | 19,200/512, 5 % |
|---|---|---|---|---|---|---|
| Standard (a) | 6.18 s, 0/5 | 9.04 s, 0/30 | 6.81 s, 0/30 | 6.11 s, 7/30 | 2.83 s, 5/5 | 3.63 s, 27/30 |
| Compact (a) | 5.33 s, 0/5 | 8.38 s, 0/30 | 6.31 s, 7/30 | 5.15 s, 9/30 | 2.43 s, 5/5 | 3.45 s, 28/30 |
| Light (a) | 4.54 s, 5/5 | 7.01 s, 2/30 | 5.21 s, 11/30 | 4.69 s, 22/30 | 2.09 s, 5/5 | 3.13 s, 29/30 |
| Static (a) | 3.42 s, 5/5 | 4.91 s, 18/30 | 4.71 s, 18/30 | 2.98 s, 27/30 | 1.58 s, 5/5 | 2.37 s, 30/30 |
| HLS-GMAC | 0.54 s, 5/5 | 0.54 s, 30/30 | 0.57 s, 30/30 | 0.28 s, 30/30 | 0.29 s, 5/5 | 0.29 s, 30/30 |

Each entry: median time to the first protected GET response, and the runs within the 5 s budget (Clopper–Pearson intervals in the report; 0/30 → [0, 0.12], 30/30 → [0.88, 1]).

- **Every one of the 3,230 associations completed**, and all within 30 s (no association restart was needed): with meter-side ARQ, window-1 HDLC carries any Q-HLS profile through 5 % frame loss. Retransmissions per association at 5 %: 4.4 (Standard, 128 B) down to 1.2 (512 B).
- **5 s budget (to the GET):** at 9600 Bd / 128 B only Static (1–2 % loss: 28–30/30), Light without loss, and HLS-GMAC meet it. 19,200 Bd with a 512 B field brings every profile to ≥ 27/30 at 5 % loss. The paced line has a 1.5–2 ms turnaround; the real UART adds about 17 ms per direction change at 9600 Bd (paced 6.06 s + 79 × 17 ms = 7.40 s for Standard (a) against 7.34 s measured), so these 5 s shares are upper bounds for a Pico-class head-end.
- **H5 check:** the frame-count model (Standard (a) 6.13 s wire) is within 3 % of the paced time to accept (6.06 s) and within 17 % of the real-UART time (7.34 s): not falsified.
- **Window 7 (model; the Gurux C meter sends one frame per poll):** direction changes drop from 79 to 15 for Standard (a) / 128 B; saving about 0.4 s at the paced turnaround and 1.5 s at the real-UART turnaround (9600 Bd), 0.37 s with 512 B frames.
- **Per-frame loss flatters large frames.** With a fixed bit error rate instead (BER 4.6 × 10⁻⁵, i.e. 5.0 % of 139-byte frames but 17.5 % of 523-byte frames; `results/raw/paced/sweep2_ber/`, 30 runs per cell), 512 B no longer helps: median time to the GET at 9600 Bd is 7.71 s (128 B) vs 8.47 s (512 B) for Standard (a), 6.77 vs 7.26 s for Compact, 4.19 vs 4.24 s for Static; at 19,200 Bd 4.38 vs 4.47 s (Standard). Within 5 s at 19,200 Bd: Standard 21/30 vs 22/30, Compact 26/30 vs 20/30, Static 30/30 vs 28/30. One association restart in 480 runs (Compact, 9600/512); all completed within 30 s. On a noisy line, the larger field is a remedy only together with a higher rate, and the frame-size choice should follow the measured error rate.
- **Peak buffer:** largest APDU incl. LLC 2,294 B head-end → meter and 2,207 B meter → head-end for Standard (a); 2,437 / 2,356 B in carriage (b); 1,110–1,268 B for Static; HLS-GMAC 98 / 110 B.

### 13.3 What the numbers show (input for H5 and E2)

1. **Payloads.** The v0 layout is 10 B smaller than the first design estimate: 4,680 vs 4,690 B (Standard) and 3,976 vs 3,986 B (Compact). The 8-byte key ID and the 64-byte points save bytes; the offered list and blob headers add some back.
2. **The 5 s budget at 9600 Bd and a 128 B information field is missed by every hybrid profile once HDLC is counted.**
   - Standard: 6.13 s of pure wire time. Compact: 5.23 s.
   - The earlier statement "Compact fits, Standard does not" counted payload only (a 4,800 B budget).
   - Only Light (4.46 s), Static and PQ-PSK fit.
   - Remedies to evaluate in E2: 19,200 Bd (halves the times), a larger negotiated information field (512 B saves about 0.8 s), or Static mode for serial links.
3. **Carriage (b) gains almost nothing on HDLC** (78 vs 78 transmissions for Standard), because segmentation and RR polling dominate. Its benefit is limited to high-RTT IP bearers such as NB-IoT, where APDU round trips dominate. This fits the crossover model RTT* = 8·ΔB/R.
4. **PQ-sig costs 1.6× the bytes of Q-HLS-Standard** (ML-DSA-44), and 2.0× with ML-DSA-65.

### 13.4 Meter compute on the STM32F407 (measured 16 Dec 2026, `results/reports/meter_cycles.md`)

The unchanged `impl/c` meter module runs on the STM32F407G-DISC1 behind a Cortex-M4 crypto backend:
- **ML-KEM-512/768:** pqm4 `m4fstack`.
- **P-256:** P256-Cortex-M4 by E. Lenngren (MIT licence, constant time).
- **AES-256-GCM:** pqm4's fixsliced AES-256 with BearSSL `ghash_ctmul`.

**Known-answer test on the board.** It replays all 34 vectors (`impl/c/build/vectors.txt`, embedded in flash):
- the meter rebuilds every bundle from its seed;
- every meter APDU, positive and negative, equals the Java reference byte for byte;
- 1,131/1,131 checks pass at both 24 MHz and 168 MHz.

Cycles are those of `qhls_meter_handle()` summed over one association, with the minimum taken over 3 replays. 24 MHz runs with 0 flash wait states (pqm4's setting); 168 MHz runs with 5 wait states and the ART accelerator.

| Profile | Cycles @24 MHz | ms @24 MHz | ms @168 MHz | ML-KEM | P-256 | Other (SHA-256, HKDF, GCM, codec) | Peak stack |
|---|---:|---:|---:|---:|---:|---:|---:|
| Standard (a) | 6.06 M | 252 | 43.2 | 43 % | 48 % | 9 % | 7.4 KB |
| Compact (a) | 5.76 M | 240 | 40.9 | 40 % | 51 % | 9 % | 7.4 KB |
| Light (a) | 4.94 M | 206 | 34.4 | 31 % | 59 % | 10 % | 5.7 KB |
| Static (a) | 5.27 M | 220 | 37.2 | 37 % | 56 % | 8 % | 7.4 KB |

Carriage (b) costs the same compute (±0.3 %) with 0.5 KB more stack. Almost all of it (5.4–5.7 M cycles in Standard and Compact) falls in the msg3 step (or the merged AARQ in (b)): ML-KEM Decaps plus one or two Encaps, and three P-256 ECDHs.

1. **P-256, not ML-KEM, dominates the meter's cost.** The three ECDHs take 2.63 M cycles (876 k each), 48–59 % of the total. ML-KEM-768 Encaps takes 628 k cycles. Decaps from the seed-form key takes 1.30 M, of which 629 k is the key expansion (§4.3).

2. **Two optional savings, with no change on the wire:**
   - Cache the expanded static decapsulation key (2.4 KB of RAM): saves 0.63 M cycles (10 %). Measured in §13.8, where it also halves the peak stack.
   - Compute the meter's ephemeral Q_S before the AARQ arrives: saves 0.31 M cycles.

3. **Footprint.** The meter needs 63 KB of flash: the state machine 8.7 KB, SHA-256/HKDF 3.6 KB, ML-KEM-768 12.7 KB, ML-KEM-512 12.7 KB, Keccak 9.4 KB, AES 5.8 KB, P-256 5.8 KB, plus GHASH, glue and libc. Dropping ML-KEM-512 (D2 = 768/768) saves 12.7 KB.
   - Static state: `qhls_meter` 480 B, plus 1,386 B per bundle (the meter's own, and one per client static type).
   - Peak stack: ≤ 7.9 KB.
   - pqm4 `m4fspeed` is 0.3 % faster but needs 11 KB of stack and 5 KB more flash, so `m4fstack` is the default.

4. **Consequence for E5.** The meter compute adds about 0.25 s per association at 24 MHz and about 0.04 s at 168 MHz to the paced-line times of §13.2 (which used a PC meter). At 9600 Bd and 128 B this gives Standard (a) ≈ 6.4 s, Light ≈ 4.8 s and Static ≈ 3.6 s for the first protected GET.
   - At 24 MHz this is small next to the wire time.
   - The ranking of §13.3 is unchanged.

### 13.5 E5 with the real meter (measured 16 Dec 2026, `results/raw/board/sweep1/report.md`)

**Setup.** The Gurux Q-HLS meter now runs on the STM32 (`impl/fw/gurux_meter`, §14) and speaks HDLC on USART2. The path is: Java head-end → Pico USB-UART bridge → wires → meter. No frames were lost.
- **Configurations:** six, each run for 10 rounds of every design (4 profiles × 2 carriages, plus HLS-GMAC).
- **Result:** 540/540 associations completed, each with a protected GET. There were no retransmissions, no UART errors and no receive overflows.

**Time to the first protected GET, median (s), carriage (a).** ✗ = above 5 s in every run; (b) is 0–0.09 s faster.

| Design (a) | 24 MHz, 9600 Bd, 128 B | 168 MHz, 9600 Bd, 128 B | 24 MHz, 9600 Bd, 512 B | 24 MHz, 19,200 Bd, 128 B | 24 MHz, 19,200 Bd, 512 B | 168 MHz, 19,200 Bd, 512 B |
|---|---:|---:|---:|---:|---:|---:|
| Standard | 7.59 ✗ | 7.37 ✗ | 6.13 ✗ | 3.95 | 3.26 | 3.02 |
| Compact | 6.59 ✗ | 6.38 ✗ | 5.28 ✗ | 3.44 | 2.82 | 2.60 |
| Light | 5.63 ✗ | 5.44 ✗ | 4.58 | 2.94 | 2.45 | 2.26 |
| Static | 4.26 | 4.05 | 3.53 | 2.26 | 1.92 | 1.73 |
| HLS-GMAC | 0.65 | 0.63 | 0.68 | 0.35 | 0.36 | 0.34 |

Spread over the 10 rounds: p90 is within 0.03 s of the median everywhere.

1. **The 5 s budget is decided by the line, not by the meter's clock.**
   - At 9600 Bd with 128 B, only Static and HLS-GMAC fit, at 24 MHz and at 168 MHz alike.
   - A 512 B information field adds Light.
   - At 19,200 Bd every profile fits, even with 128 B frames on a 24 MHz meter (Standard 3.95 s).
   - This extends §13.2: on the paced line, 19,200 Bd needed 512 B to be safe under 5 % frame loss.

2. **The meter's turnaround is its own compute.** In the timestamps at the meter's UART:
   - The meter spends 0.28 s per Standard association at 24 MHz: AARQ 15 ms + msg3 246 ms, plus 0.2 ms median per frame. At 168 MHz this is 0.045 s.
   - Moving from 24 to 168 MHz saves only 0.22 s.
   - The PC meter behind the RTT relay (§13.2) cost 7–8 ms per frame. The STM32 meter at 168 MHz is therefore faster end to end (7.22 vs 7.34 s to accept, Standard (a), 9600 Bd); at 24 MHz it is 0.1 s slower.

3. **The head-end side dominates the time above wire time.** At 9600 Bd and 128 B, the Pico bridge and Java take 1.29 s per Standard association (33 ms median per frame), against 0.28 s for the meter.
   - A head-end with a native UART would remove most of this.
   - The "acc-meter" column of `analyze.txt` is the lower bound for any meter.

4. **H5.** The measured time to accept departs from the frame-count model of §13.2 (Standard (a): 6.13 s wire time) by +21 % at 24 MHz and +18 % at 168 MHz. Both are within the 30 % falsification bound, so H5 is not falsified, and the excess is almost entirely head-end turnaround.

5. **Meter resources during associations:**
   - stack peak 8.4 KB;
   - heap peak 1.8 KB (Gurux in malloc mode; the heap does not grow after boot);
   - Q-HLS adds 63 KB of flash and 8.8 KB of static RAM to the 340 KB Gurux meter image (`impl/fw/gurux_meter/footprint.py`); with the DRBG added later (§14), 66.5 KB and 8.9 KB.
   - The 24 MHz meter also serves the protected GET (Gurux AES-256-GCM in software) in 12 ms.

6. **Stale bytes at the start of the last group.** In that group the bridge flushed 48 stale bytes from an interrupted earlier run onto the line when the port opened. The meter ignored them, and the analysis drops such leading bursts and reports them.

### 13.6 Frame loss on the real line (measured 16 Dec 2026, `results/raw/board/loss1/`)

**Setup.** The 24 MHz STM32 meter of §13.5 runs the cells of the paced-line loss sweep (§13.2): Q-HLS 01–04 carriage (a) and HLS-GMAC; 9600/19,200 Bd; 128/512 B information field; frame error rate 0/1/2/5 %; 5 runs per loss-free cell and 30 per lossy cell. That is 80 cells and 1,900 associations.
- **Pairing:** the cells use the paced sweep's seeds and head-end options, so each run has a paired paced-line run.
- **Error injection:** `hdlc_line.py board` corrupts the FCS of the selected frames. A head-end frame is corrupted before it crosses the wire, so the meter's own FCS check must reject it. A meter frame is corrupted after it crossed the wire.
- **Reports:** `report.md` (with Clopper–Pearson intervals) and `compare.md` (paired with the paced line).

**Time to the first protected GET response, median, and runs within 5 s.** Same layout as the paced-line table of §13.2.

| Design | 9600/128, 0 % | 9600/128, 5 % | 9600/512, 5 % | 19,200/128, 5 % | 19,200/512, 0 % | 19,200/512, 5 % |
|---|---|---|---|---|---|---|
| Standard (a) | 7.54 s, 0/5 | 10.28 s, 0/30 | 7.38 s, 0/30 | 6.84 s, 2/30 | 3.22 s, 5/5 | 4.00 s, 23/30 |
| Compact (a) | 6.56 s, 0/5 | 9.44 s, 0/30 | 6.79 s, 0/30 | 5.82 s, 5/30 | 2.80 s, 5/5 | 3.80 s, 26/30 |
| Light (a) | 5.58 s, 0/5 | 8.00 s, 0/30 | 5.64 s, 10/30 | 5.17 s, 14/30 | 2.41 s, 5/5 | 3.45 s, 29/30 |
| Static (a) | 4.21 s, 5/5 | 5.73 s, 9/30 | 5.11 s, 14/30 | 3.45 s, 27/30 | 1.90 s, 5/5 | 2.69 s, 30/30 |
| HLS-GMAC | 0.65 s, 5/5 | 0.65 s, 30/30 | 0.68 s, 30/30 | 0.35 s, 30/30 | 0.36 s, 5/5 | 0.37 s, 30/30 |

1. **Every one of the 1,900 associations completed within 30 s, with no association restart.** The meter reported no UART errors and no receive overflows. The board meter's HDLC recovery carries every profile through 5 % frame loss, as the PC meter did.

2. **The recovery is identical to the paced line.** All 1,900 paired runs have the same number of retransmissions and timeouts on both lines. The seeded error pattern hits the same frames, and the board meter answers each loss as the PC meter did. For loss, the paced line is therefore a faithful stand-in for the real meter, and the 3,230-run paced sweep (including 256 B and carriage (b)) carries over.

3. **The real line adds a near-constant offset that does not grow with loss.** Paired median, real minus paced, time to the GET:

   | Line | Standard | Compact | Light | Static | HLS-GMAC |
   |---|---:|---:|---:|---:|---:|
   | 9600 Bd, 128 B | +1.35 s | +1.20 s | +1.01 s | +0.81 s | +0.11 s |
   | 9600 Bd, 512 B | +0.55 s | +0.49 s | +0.45 s | +0.42 s | +0.11 s |
   | 19,200 Bd, 128 B | +0.75 s | +0.68 s | +0.57 s | +0.48 s | +0.07 s |
   | 19,200 Bd, 512 B | +0.40 s | +0.36 s | +0.32 s | +0.31 s | +0.07 s |

   - The offset scales with the number of direction changes: the head-end turnaround of the Pico bridge and Java (§13.5, item 3), plus the 24 MHz meter's compute (0.26 s for Standard).
   - It is the same at 0 % and 5 % loss: a lost frame costs the same deadline (wire time + 0.5 s) on both lines.

4. **The 5 s budget is met less often than on the paced line: 1,151 of the 1,800 lossy runs against 1,284.** This is the upper-bound caveat of §13.2, now measured.
   - Where the paced time sits just under 5 s, the offset pushes it over. Light at 9600/128 without loss drops from 5/5 to 0/5. Static at 9600/128 with 5 % loss drops from 18/30 to 9/30. Standard at 19,200/128 drops from 26/30 to 16/30 with 2 % loss, and from 27/30 to 24/30 with 1 % loss.
   - At 19,200 Bd with a 512 B field, every profile still meets the budget in at least 23/30 runs at 5 % loss; Light and Static do so in 29–30/30.

5. **Deployment reading** (window-1 HDLC, a Pico-class head-end and a 24 MHz meter):
   - On a clean 9600 Bd line, only Static (and HLS-GMAC) meets 5 s, and with 5 % loss not even Static reliably does.
   - At 19,200 Bd with a 512 B field, every hybrid profile meets 5 s in at least 23 of 30 runs at 5 % loss.
   - With a 30 s budget, every configuration measured is sufficient.

### 13.7 Energy per association (estimate, 16 Dec 2026, `results/raw/board/energy.md`)

**Method.** No ammeter was available, so energy = supply voltage × datasheet current × measured time (`impl/tools/e5_energy.py`).
- **Times** come from the E5 runs of §13.5, read from the board's UART timestamps. Per association: the awake span (first SNRM byte to the last byte of the GET response), the meter's compute time within it (its turnaround gaps), and the bytes on the line.
- **Currents** are the typical values of the STM32F405/407 datasheet (DS8626 Rev 12; TA = 25 °C, VDD = 3.3 V):
  - Run mode, code in flash, ART on (Table 20): 40 mA at 168 MHz and 6 mA at 25 MHz (the 25 MHz row stands in for our 24 MHz).
  - Sleep mode (Table 22): 12 mA and 2 mA.
  - The clocked peripherals GPIOA, RNG, USART2 and PWR (Table 28): 0.86 and 0.15 mA.
  - At 24 MHz, the main PLL (Table 36, interpolated at a 192 MHz VCO): 0.60 mA.
  - Totals: **I_run = 6.75 mA (22.3 mW) at 24 MHz and 40.9 mA (135 mW) at 168 MHz; I_sleep = 2.75 mA (9.1 mW) and 12.9 mA (42.4 mW).**
- **Scenarios:**
  - **A (as built):** the firmware polls, so Run current for the whole span.
  - **B (a meter that sleeps between bytes):** Run current while computing and for per-byte UART handling (assumed 100 cycles per byte), Sleep current otherwise.
  - **Increment:** what computing adds over sleeping, i.e. the protocol's own cost to a meter that is awake anyway.

**Energy per association, mJ** (median of 10 runs, carriage (a); (b) is within 3 %). Each cell gives B / increment; scenario A is 2.1–2.3× B at 24 MHz and 3.0–3.1× at 168 MHz.

| Design | 24 MHz, 9600, 128 B | 24 MHz, 9600, 512 B | 24 MHz, 19,200, 512 B | 168 MHz, 9600, 128 B | 168 MHz, 19,200, 512 B |
|---|---:|---:|---:|---:|---:|
| Standard | 72.8 / 4.13 | 59.4 / 3.99 | 33.5 / 3.99 | 316.5 / 4.77 | 132.4 / 4.61 |
| Compact | 63.5 / 3.88 | 51.4 / 3.76 | 29.2 / 3.76 | 273.8 / 4.47 | 114.0 / 4.34 |
| Light | 54.2 / 3.34 | 44.6 / 3.25 | 25.3 / 3.25 | 233.6 / 3.81 | 98.9 / 3.71 |
| Static | 41.9 / 3.43 | 35.2 / 3.38 | 20.7 / 3.38 | 174.4 / 3.95 | 76.6 / 3.89 |
| HLS-GMAC | 6.2 / 0.49 | 6.5 / 0.49 | 3.7 / 0.49 | 26.1 / 0.50 | 14.3 / 0.51 |

1. **The protocol's own cost is 3.3–4.8 mJ per Q-HLS association, against 0.5 mJ for HLS-GMAC.** It barely depends on the line, and slightly favours 24 MHz, which needs fewer cycles (§13.4) at the same Run-minus-Sleep current per MHz (0.17 mA/MHz at both clocks). The DRBG (§14) adds 0.05 mJ during the handshake and 0.07 mJ for the reseed after it.

2. **Staying awake for the line dominates.** In scenario B, compute is 6–16 % of a Q-HLS association's energy at 24 MHz and 2–5 % at 168 MHz; the rest is sleep current over the wire and turnaround time.
   - The levers are the line rate and the frame size: Standard drops from 72.8 to 33.5 mJ going from 9600/128 to 19,200/512.
   - The profile matters next: Static costs 58–62 % of Standard.
   - Relative to HLS-GMAC, Q-HLS costs 5.3–12× in scenario B, about the same ratio as the time.

3. **Run the meter slowly.** 168 MHz saves 0.2 s per association but costs 3.7–4.3× the energy in scenario B, because Sleep current at 168 MHz (12.9 mA) exceeds Run current at 24 MHz (6.75 mA).

4. **Sleeping between bytes matters more than any protocol choice.** The polling firmware (scenario A) uses 2.1–2.3× (24 MHz) and 3.0–3.1× (168 MHz) the energy of scenario B.

5. **Scale.** For a battery meter, Standard at 24 MHz / 9600 / 128 B in scenario B is 22 mC (6.1 µAh at 3.3 V) per association; Static at 19,200 / 512 B is 6.3 mC (1.7 µAh).

**Limitations.** These are estimates, not measurements:
- **Datasheet assumptions:** typical values at 25 °C and 3.3 V. The DISC1 supplies about 3 V (UM1472), and the Run figures come from CoreMark, not crypto code.
- **Clock and oscillator:** the 25 MHz row stands in for 24 MHz, and the HSE oscillator is not counted (Rev 12 gives no current for it).
- **Projections:** the per-byte cost and scenario B are projections; the firmware polls.
- **Outside the model:** deeper low-power modes, and the board's line interface (RS-485, optical port or PLC modem). The line interface would add its own current over the same awake span, which strengthens point 2.
- **Check:** JP1 on the DISC1 allows an ammeter to measure the MCU current directly, which would check these figures.

### 13.8 Key-storage variants (measured 16 Dec 2026; `results/reports/key_storage.md`, `results/raw/board/dk1/`)

**Setup.** Four placements of the meter's static ML-KEM decapsulation keys (§4.3), with ML-KEM-768 and ML-KEM-512 for the Light profile:
- **seed:** the default, re-expanded for every decapsulation;
- **RAM cache:** expanded once at boot, 2,400 + 1,632 B;
- **expanded in flash:** provisioned with `impl/c/build/dk_export`;
- **flash + check:** as above, with the FIPS 203 §7.3 check rerun before every use.

**Correctness.**
- **x86:** all 34 vectors give byte-identical meter output in every form (`make test`). Extra checks: seed and expanded decapsulation agree; a corrupted H(ek) or ek part is rejected; a valid key for another ek is rejected; caching wipes the seed.
- **STM32 harness:** 2,979 checks at 24 and 168 MHz, every form.
- **Real line:** 45/45 associations per variant with the Gurux meter (24 MHz, 19,200 Bd, 512 B).

**Per association at 24 MHz** (harness: all meter steps of the replayed vector; board: compute from the meter log, carriage (a)):

| | seed | RAM cache | expanded in flash | flash + check per use |
|---|---:|---:|---:|---:|
| Standard: cycles (harness) | 6.06 M | 5.43 M | 5.43 M | 5.53 M |
| Standard: compute on the Gurux meter | 264.6 ms | 237.1 ms | 237.1 ms | 241.3 ms |
| Light / Static: compute on the Gurux meter | 216.2 / 229.8 ms | 199.3 / 202.3 ms | 199.3 / 202.3 ms | 202.1 / 206.5 ms |
| ML-KEM-768 Decaps | 1.30 M | 0.67 M | 0.67 M | 0.67 M + 0.10 M check |
| Peak stack in an association (Gurux meter) | 8,448 B | 4,824 B | 4,824 B | 4,824 B |
| Static RAM for the keys | 0 | +4,032 B | 0 | 0 |
| Flash for the keys | 0 | 0 | +4,032 B | +4,032 B |
| Loading the 768 bundle at boot (harness) | 1.02 M | 1.10 M | 0.49 M | 0.49 M |
| Time to the first protected GET, Standard (a) | 3.227 s | 3.195 s | 3.193 s | 3.203 s |

1. **The expanded form saves 0.63 M cycles per association (10–12 %; Light 0.38 M, 8 %).** That is 27 ms at 24 MHz, as forecast in §13.4. On the line this is about 1 % of the time to the GET (§13.5: the line dominates).

2. **It also halves the peak stack: 8.4 → 4.8 KB.** Seed-form decapsulation runs FIPS 203 key generation inside the handshake, and that working set is the deepest point of the association. So the RAM cache's 4 KB of static storage costs only about 0.4 KB of total RAM. The flash form saves 3.6 KB of RAM outright, for 4 KB of flash.

3. **The per-use FIPS 203 §7.3 check costs 96 k cycles (ML-KEM-768; 64 k for 512), about 4 ms at 24 MHz.** It guards only ek and H(ek) against corruption after loading; dk_PKE is covered by implicit rejection (§4.3).

4. **Boot:** the flash form skips ML-KEM key generation for the meter's own bundles (0.49 M vs 1.02 M cycles per bundle). The board's 138 vs 175 ms boot still includes generating the head-end's public bundles from the TEST key file's seeds, which a commissioned meter would receive as public keys.

5. **Choice.** All forms are equally secure under the binding rule (§7). The trade-off is protected storage against cycles and RAM:
   - **RAM cache (recommended):** keeps the 64-byte RFC 9935 seed as the only provisioned secret, and gets the speed and the smaller stack for about 0.4 KB of RAM net.
   - **Expanded in flash:** for RAM-tight meters, at the cost of 4 KB of secret material to protect in flash.
   - **Seed form:** for the smallest secret footprint when 27 ms and 3.6 KB of stack do not matter.

---

## 14. Changes to the Gurux stacks

**Meter: GuruxDLMS.c (done, 16 Dec 2026; patches in `impl/gurux/c/`).** The handshake runs in the verified `impl/c` module; Gurux keeps framing, the object model and its own protected-APDU layer. Every change is under `#ifdef DLMS_QHLS`, so the default build is unchanged. Library: 221 lines added, 6 changed, in 8 files.

| File / area | Change | Rule |
|---|---|---|
| `include/enums.h` | `DLMS_SECURITY_SUITE_QHLS = 0xF`; `DLMS_AUTHENTICATION_QHLS = 127`, so the Association LN attribute 6 reads as the provisional OID `…02 7F` | H1, K4 |
| `include/ciphering.h`, `src/ciphering.c:1890, 2143`, `src/dlms.c:108, 111, 172` | `GX_SUITE_AES256(s)`: AES-256 and 32-byte keys for suite 2 or 0xF | K4 |
| `src/ciphering.c:2316` | SC suite mask `0x3` → `0x0F` | S4 |
| `src/server.c`, `include/server.h`, `include/serverevents.h`, `include/dlmssettings.h` | Dispatch: every unciphered AARQ or GET/SET/ACTION/ACCESS request of a client SAP bound to Q-HLS goes to the application (`svr_qhlsIsClient`, `svr_qhlsHandle`), after the same new-AARQ steps as `svr_HandleAarqRequest`. `svr_qhlsAccept` lends the session to the cipher layer: K_ded as dedicated key, AK_sess as AK, suite 0xF, security 0x30, IC_S = 1, expected IC_C = 1, ST_C as peer title. Every path that ends an association (`svr_setInitialize`, `svr_clearAarqAuthentication`) erases K_ded and AK_sess and restores the global AK, IC, suite and expected IC. | H0, I1, §12.3 |
| example `qhls_glue.c` (new, 144 lines), `main.c` | Association LN 0.0.40.0.5.255 for client SAP 0x30 (mechanism 127, context 3); TEST key file (`-K`); wrapper option (`-w`); PDU buffer 2,560 B; reset on TCP close; conformance converted between the Gurux enum (1 << bit) and the A-XDR bit string | N2 |

Not needed, unlike the earlier plan: no AARQ/AARE changes in `apdu.c` (the module parses and builds them, rule V9), no Q-HLS branch in `gxinvoke.c` (the dispatch takes method 1 before Gurux sees it), no change to the challenge-length check (H2).

Behaviour on the wire (`impl/java` `qhls.Interop` and `qhls.HostChecks`, 16 Dec 2026): 40/40 associations over the wrapper (4 profiles × 2 carriages × 5), each with a protected GET served by the Gurux clock object; IC replay → `D8 02 06 ‖ expected IC` and forged tag → `D8 02 05`, association kept; an unciphered request inside the association ends it; an HLS-GMAC association on SAP 1 works between Q-HLS sessions on the same server process; clean under ASan/UBSan. This run found erratum v0.2.1 (§11).

HDLC (same day): the dispatch adds the LLC header (`E6 E7 00`) to Q-HLS replies on HDLC, as every Gurux reply builder does; the glue maps the HDLC server address to LDA_S (1-byte address = upper address; 2 and 4 bytes as Gurux decodes them). 8/8 associations at 9600 and at 19,200 Bd over the real UART (§13.2). Library patch now 230 lines added, 6 changed (282 with the HDLC ARQ below, 10 files).

**HDLC ARQ (`DLMS_HDLC_ARQ`, separate from Q-HLS, 52 lines).** The Gurux C server (9.0.2612.1401) cannot recover from a lost frame: an RR that repeats N(R) for a lost I-frame is answered with FRMR (the window-1 N(R) check in `dlms.c` treats it as an error), and a frame failing the FCS check also discards the PDU reassembled so far. The option keeps the last I-frame sent (`dlmsServerSettings.hdlcArqFrame`), sends it again on an RR whose N(R) equals that frame's N(S), and drops only the damaged frame on an FCS error. Gurux's existing rule for a repeated I-frame (answer RR, do not execute twice) is kept. Every single-frame loss position of a Standard association was tested (`hdlc_line.py --hit`): one retransmission each, no request executed twice. The same build serves HLS-GMAC, so the classical baseline gets the same link layer. The example server also takes `-F` (information field offered in the UA; it overrides the saved HDLC setup object).

**Cortex-M4 crypto backend (16 Dec 2026, `impl/fw/qhls_m4/`).** `qhls_crypto_m4.c` implements `qhls_crypto.h` on the STM32F407. The KAT, cycle, stack and footprint results are in §13.4.
- pqm4 ML-KEM-512 and ML-KEM-768 are linked together; each set is relocatable-linked with only its wrapper functions kept global.
- P-256 uses P256-Cortex-M4; its point decoder performs the V1 check.
- AES-256-GCM is built from pqm4's AES-256 and BearSSL GHASH.
- `qhls.c` and `sha256.c` are unchanged.

**Gurux meter on the STM32 (16 Dec 2026, `impl/fw/gurux_meter/`).** The same patched library runs on the board, with no further library change. It is built with Gurux's own microcontroller flag set from `gxignore.h`. `DLMS_IGNORE_NOTIFY` is left out, because `server.c` calls `notify_handlePushConfirmation` without a guard.
- **Glue:** builds with `-DQHLS_BAREMETAL`. Randomness comes from the meter's DRBG (below), timing from the cycle counter, and the TEST key file is read from flash (`qhls_keyfile_parse`).
- **Object model:** the subset of the PC example the head-ends use (same LNs, SAPs, keys and access rules), with HDLC on USART2.
- **E5 on the real line:** §13.5.

**Meter DRBG (rule N2, 16 Dec 2026).** Every random byte of the board meter comes from one CTR_DRBG (SP 800-90A Rev. 1, AES-256 with the derivation function, no prediction resistance), the construction of OpenSSL's default DRBG that the PC meter already uses through `RAND_bytes`. Its consumers are the Q-HLS draws, Gurux's HLS challenges and pqm4's `randombytes`.
- **Code:** `impl/c/src/qhls_drbg.c` is portable, with no heap, over a new `qc_aes256_*` block primitive (OpenSSL backend on x86, pqm4 fixsliced AES on the M4). `impl/fw/gurux_meter/rng.c` wires it to the board.
- **Entropy source** (`board_entropy`): the STM32F407 RNG with the checks of RM0090 §24.3.1. The first word after enabling is not output, and a word equal to the previous one fails (continuous test). A seed error restarts the RNG; a clock error or a 10 ms timeout fails. Failures are retried three times, then the request fails and the handshake aborts (fail closed).
- **Instantiate:** 64 B of entropy (twice the 256-bit strength, as the STM32F4 RNG carries no SP 800-90B min-entropy claim) and a 16 B nonce; the personalisation string is a label plus the chip's 96-bit unique ID.
- **Reseed:** 64 B after every association and after 1,024 requests.
- **Health test** (SP 800-90A §11.3): a CAVP known-answer test of instantiate, reseed with additional input, and generate at boot. If it fails, the meter does not serve.
- **Validation:** all 720 NIST CAVP CTR_DRBG AES-256 df vectors (taken from OpenSSL 3.5.10's `evprand.txt`, `spec/vectors/ctr_drbg_aes256_df.txt`) pass on x86 (`impl/c`, `make test`) and on the STM32 at 24 and 168 MHz (`impl/fw/qhls_m4`, 1,851 checks). A mutated vector is caught.
- **Cost at 24 MHz:**
  - generate 32 B: 21.2k cycles (0.88 ms);
  - reseed: 119k cycles (5.0 ms, after the association, off the handshake path);
  - instantiate: 156k cycles;
  - boot KAT: 0.52 M cycles;
  - stack: 1.1 KB;
  - flash and RAM: 3,084 B and 76 B.
- **Effect on E5:** meter compute per association rises by 3.6 ms (Static 2.7 ms), about 1.4 %. In 90 associations at 24 MHz / 9600 / 512 B (`results/raw/board/drbg1`), time to the GET changes by under 1 ms against §13.5; 90/90 reseeds succeeded with no RNG errors.
- The DRBG takes additional input, so the optional SEEC rule (§12.5) is now a small change.

**Key storage (§4.3, 16 Dec 2026; results in §13.8).**
- **Library:** `qhls_bundle_own_expanded` loads a provisioned FIPS 203 dk, and `qhls_bundle_cache_dk` expands a seed bundle once. `qhls_dk_check` is the FIPS 203 §7.3 hash check plus the embedded-ek comparison; `dk_check_each_use` reruns it before every decapsulation.
- **Backends:** `qc_mlkem_expand`, `qc_mlkem_decaps_dk`, `qc_sha3_256` (OpenSSL: the provider's expanded-key import, which also runs its pairwise test; M4: pqm4).
- **Key file:** `qhls_keyfile_parse_store` takes a `qhls_dk_store` (per rank, a RAM cache buffer or a provisioned dk).
- **Meter build:** `make DK=seed|ram|flash|flashcheck`. The flash forms link `dk512.bin`/`dk768.bin` written by `impl/c/build/dk_export`, which also checks that the three forms parse to the same bundles.

**No-malloc build (16 Dec 2026; `make MALLOC=0`, `results/raw/board/nomalloc1`).** Gurux's `DLMS_IGNORE_MALLOC` build, in which cipher keys and system titles are fixed arrays, now carries the Q-HLS hooks.
- **Hooks:** `svr_qhlsAccept` copies the 32-byte K_ded and AK into the cipher's arrays and keeps a copy of the previous AK. `svr_qhlsRestore` copies the AK back and wipes the dedicated key and the copy. The malloc build is unchanged (40/40 PC interop associations and 10/10 host checks after the change).
- **Meter:** static storage for the request targets, the password, the HLS-GMAC ciphering info and the LDN value, as in Gurux's no-malloc Nordic example.
- **No allocation in the meter code:** no object of Gurux, the Q-HLS module, the crypto or the meter references `malloc` (checked per build against the linker's symbol trace; that trace is not part of this archive). Boot uses 0 B of heap.
- **The only heap use left is newlib's own:** the log's floating-point `printf` (`_Balloc` in its dtoa code) uses 516–580 B. The no-malloc builds wrap newlib's allocator to log every caller, and this was the only one. A meter without the measurement log would use no heap at all.
- **Results** (24 MHz, 19,200 Bd, 512 B; 45/45 associations; RAM-cache + no-malloc 45/45; 168 MHz 27/27):

| | malloc build | no-malloc |
|---|---:|---:|
| Gurux library flash | 207,804 B | 169,083 B (−38.7 KB) |
| Total flash | 344,683 B | 306,573 B |
| Static RAM | 43,356 B | 44,520 B (+1.2 KB of meter buffers) |
| Heap peak | 1,676 B | 556 B (newlib printf only) |
| Association stack peak | 8,448 B | 8,512 B |
| Meter compute, Standard (a) / time to GET | 264.6 ms / 3.227 s | 264.6 ms / 3.212 s |

With the RAM key cache (§13.8), the no-malloc meter needs 48.6 KB of static RAM, 0.6 KB of heap (log only) and 4.9 KB of association stack, in 307 KB of flash.

Still to do for the meter: Q-HLS release (RLRQ/RLRE), window > 1 (the Gurux C server negotiates it but sends one frame per poll).

**Head-end: Gurux.dlms.java fork (planned).**

| File / area | Change | Rule |
|---|---|---|
| `enums/Authentication.java`, `SecuritySuite` | add provisional values | H1, K4 |
| `GXAPDU.java` | strict generation and parsing; unciphered initiate; capture raw initiate bytes | P4 |
| `GXDLMSClient.java:997ff.`, `:1115ff.` | Q-HLS client path (msg3/msg5; verify msg4) | H0 |
| `secure/GXSecure.java:949` | remove `& 0x3` | S4 |
| `secure/GXSecure.java:355` | use `SecureRandom` everywhere | N1 |
| new `secure/QHls.java` | codec, transcript, HKDF, state machine; ML-KEM via JDK (JEP 496) or BouncyCastle | §5–§12 |

---

## 15. Open questions for v1

Each question is decided by a measurement or a model result.

| # | Question | Decided by |
|---|---|---|
| Q1 | SHA-256 vs SHA3-256 for the transcript, HKDF and MAC | E3 cycle counts |
| Q2 | Carry MAC_C together with the first protected GET, saving one round trip, while keeping "serve nothing before MAC_C verifies" | M1 (does G7 still hold?) and E2. **Answered yes by M1, 17 Dec 2026** (`formal/m1`, `-D=FastGet`): every lemma verifies, G7 included. The proviso is load-bearing and is the whole of it -- the control `-D=FastGetUnchecked`, which serves before MAC_C verifies, keeps G7 but loses the rule of §11 that the meter serves only in state ASSOCIATED. G7 itself comes from K_ded, not from key confirmation. Latency gain still to be measured by E2. |
| Q3 | Compressed P-256 points (saves 64 B per handshake, costs a square root) | E3 |
| Q4 | ACTION-with-pblock / GBT path for meters with a small max-receive-pdu-size | E2/E5 |
| Q5 | Should the meter postpone its ECDH work (and the generation of q_S) to msg3, limiting unauthenticated work at AARQ time? This would require moving Q_S to msg4. | DoS discussion; M1 unaffected |
| Q6 | Mode K: an IC 64 method carrying ct_S/ct_C under the existing association; renewal and activation rules | P2, M1 variant |
| Q7 | Both carriage (b) orderings (MAC_S in the AARE vs both MACs in the ACTION pair) | M1. **Decided for the §5.2 ordering, 17 Dec 2026** (`formal/m1/qhls_b.spthy`): with MAC_S in the AARE, carriage (b) reproduces carriage (a) lemma for lemma and step count for step count. With both MACs in the ACTION pair (`-D=ClientFirst`), injective agreement of the meter with the client is falsified in 14 steps -- the meter accepts an association whose client has only started, not accepted -- and only agreement with a *running* client survives. That ordering also costs the client half a round trip more to the first protected GET. |
| Q8 | Default information field and baud rate for the HDLC experiments (§13.3, item 2) | E2 design |

---

## Appendix A: Comparison designs

Each design removes fields from Q-HLS and keeps everything else: carriage, transcript construction, confirmation, the profile code in L_C, and the post-handshake protection.

| Code | Design | msg3 body | msg4 body | IKM | Transcript changes |
|---|---|---|---|---|---|
| `0x41` / `0x42` | PQ-KEM (768 / 512 ephemeral) | ct_S ‖ epk_e | ct_C ‖ ct_e ‖ MAC_S | K_S ‖ K_C ‖ K_e | Q_C, Q_S absent from T07/T0A; h_S, h_C cover the ek only |
| `0x51` / `0x52` | PQ-PSK (768 / 512) | epk_e | ct_e ‖ MAC_S | PSK ‖ Z_ecdh ‖ K_e | kid_S = the PSK identity; T0B/T0C = H("psk" ‖ kid); PSK ≥ 128-bit, per meter (RFC 9257) |
| `0x61` / `0x62` | PQ-sig ML-DSA-44 (768 / 512) | epk_e ‖ Sig_C | ct_e ‖ Sig_S ‖ MAC_S | Z_ecdh ‖ K_e | Sig_C = Sign(sk_C, H(prefix ‖ T00…T0E)); Sig_S = Sign(sk_S, H(prefix ‖ T00…T10)); the signatures enter as T0D′ and T0F′ |
| `0x63` | PQ-sig ML-DSA-65 (768) | as above | as above | as above | as above |

Sizes are in §13.2 and, for every design and both carriages, in `results/csv/message_sizes.csv`, which
labels them `PQ-KEM-768` / `PQ-KEM-512e` (`0x41` / `0x42`), `PQ-PSK-768` / `PQ-PSK-512` (`0x51` / `0x52`),
`PQ-sig44-768` / `PQ-sig44-512` (`0x61` / `0x62`) and `PQ-sig65-768` (`0x63`).
The Suite 1 HLS-7 baseline is the unmodified Gurux path; the experiments measure it, and this spec does not define it.

## Appendix B: Test vectors

1. **Deterministic mode, for testing only:**
   - ML-KEM key generation from fixed (d, z) seeds;
   - Encaps from a fixed message m (FIPS 203 internal interface);
   - P-256 scalars fixed;
   - N_C and N_S fixed.
2. **Vector file format:** one JSON file per profile and carriage. It lists every blob, every transcript item, TH2, TH3, IKM, PRK, all derived keys, MAC_S and MAC_C, and the first protected GET request and response.
3. **Process:** generate from the Java head-end, then check byte-for-byte against the C meter on x86, then on the STM32.
4. **Negative vectors:**
   - flipped bit in each of ct_S, ct_C, ct_e, epk_e, Q_C, Q_S, L_C and sel;
   - wrong kid_S;
   - ST_C = ST_S;
   - an extra AARQ field;
   - IC replay;
   - truncated blobs;
   - msg5 sent twice.

   Each negative vector must fail at the check named in §9.1, or at a MAC comparison.

**Status, 16 Dec 2026: produced.**
- **Files:** `spec/vectors/qhls_v0_<code>_<a|b>.json` for the four profiles in both carriages, `qhls_v0_retry_b.json` (C encapsulates for Standard, the meter allows only Compact and Static, one retry), and `qhls_v0_negative.json`.
- **Generator:** `impl/java` (`qhls.Vectors`), JDK 25 only. Each run checks that C and S hold identical transcripts and identical Z, K, IKM, TH2, PRK, derived keys and TH3, that the first protected GET returns the clock, and that every APDU size equals §13.1.
- **Deterministic randomness:** each labelled draw (N_C, q_C, m_S, seed_e, N_S, q_S, m_C, m_e, and the provisioning seeds) is the first n bytes of SHA-256(seed ‖ label ‖ 0) ‖ SHA-256(seed ‖ label ‖ 1) ‖ …; all draws are listed in the file. ML-KEM keys come from the 64-byte (d, z) seed and Encaps from the 32-byte m, so the vectors use the FIPS 203 internal interface.
- **Independent check:** `impl/tools/check_vectors.py` recomputes everything except AES-GCM without the Java code: ML-KEM with the OpenSSL 3.5.10 CLI (`genpkey hexseed`, `pkeyutl -encap hexikme`, `-decap`), P-256 in plain Python, SHA-256/HMAC/HKDF from the Python standard library, and every transcript item from the APDU bytes. 215 checks pass over the nine positive files. AES-GCM of the protected GET is checked by the C port.
- **C meter check (same day):** `impl/c` replays all 34 cases through the C meter (OpenSSL EVP backend, portable SHA-256/HKDF); every meter response is byte-identical to the Java meter's, including the AES-GCM protected GET, and the failed check names agree. A first run caught a 13-byte clock value in the Java generator (A-XDR said 12); fixed and regenerated. The negative cases record the meter's own output next to what an on-path attacker delivered (`original`).
- **Negative vectors (25):** flipped bits in ct_S, epk_e (ρ), ct_C, ct_e, MAC_S, MAC_C, Q_C, Q_S, N_C, L_C and sel; an epk_e coefficient ≥ q; sel in L_C but of the wrong static type; a duplicate code; wrong kid_S; truncated msg1, msg3 and msg4; ST_C = ST_S; an extra AARQ field; carriage (b) flips in ct_S and ct_C; a forged retry hint; an IC replay; msg5 sent twice. Each fails at the expected check (V1, V2, V5, V6, V7, V9, V10, MAC_S, MAC_C, I1, RETRY or the single-attempt rule) and leaves no session on either side, except the IC replay, which is refused while the association is kept.
