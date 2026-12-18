# Rule-source table for the classical DLMS/COSEM model (M0) and the Q-HLS baseline

Version 0.1, 15 Dec 2026.

## Purpose

We have no access to the normative Green Book text. Every DLMS rule that goes into a Tamarin model (M0, M1) or into the Q-HLS prototype must therefore have a traceable source. This file records, for each rule:
- the open-source implementation that realises it;
- the published papers that state it;
- the place in the Green Book where it is specified, as far as we can locate it from the table of contents;
- how much we trust it.

A reviewer who has the Green Book can then check each rule in one step.

## Sources used

| Key | Source | Version / location |
|---|---|---|
| **GC** | GuruxDLMS.c | `GuruxDLMS.c/development`, snapshot of 14 Dec 2026 (commit 8e239a45) |
| **GJ** | Gurux.dlms.java | `Gurux.dlms.java/development`, commit d207984 (14 Dec 2026) |
| **GB12** | Green Book Ed. 12 (DLMS UA 1000-2), front matter only | Table of contents, definitions and change lists only, read from the publicly available front matter. **Locations only, not the normative text**, which is not redistributable and is not included here. |
| **LU18** | Lüring et al., IEEE ISGT 2018, "Analysis of security features in DLMS/COSEM" | Based on Green Book Ed. 8 (2014). Table I gives the HLS passes. |
| **WE14** | Weith, TU/e MSc thesis 2014 | §5.3–5.5: ciphered APDU, security control byte, frame counter |
| **HO15** | Hoffmann, Massink, Bumiller, ISGT Asia 2015 | Suite 1/2 primitives |
| **HU23** | Huang et al., IoTBDS 2023 | HSM port of GuruxDLMS.c (2020-09-11 version); HLS-7 four passes; conformance test (CTT 3.1) results |
| **CL14** | Cleemput, FM-BIASED report v2.1, 2014 | Scyther model of abstract HLS, IEC 62056-5-3:2006 |

## Confidence scale

- **A:** at least one Gurux stack and at least one independent paper agree.
- **B:** code only; both Gurux stacks agree, or one stack with no contradiction.
- **C:** sources conflict, or the code looks non-conformant. **Check with a test before modelling.**
- **L:** location in GB12 only; the content cannot be verified without the Green Book.

Notation:
- ST_C, ST_S: client and server system titles (8 bytes).
- StoC: server-to-client challenge, sent in the AARE. CtoS: client-to-server challenge, sent in the AARQ.
- AK: authentication key. EK: block-cipher key (GUEK). IC: invocation counter. SC: security control byte.
- `‖`: concatenation.

---

## 1. HLS four-pass authentication (Association LN, method 1 `reply_to_HLS_authentication`)

**Common skeleton (all mechanisms).**

| Pass | Direction | Content |
|---|---|---|
| 1 | C → S | AARQ carrying CtoS (calling-authentication-value) and, for mechanisms 5–7, ST_C (calling-AP-title) |
| 2 | S → C | AARE carrying StoC (responding-authentication-value) and ST_S |
| 3 | C → S | ACTION `reply_to_HLS_authentication(f(StoC))` |
| 4 | S → C | ACTION response carrying `f(CtoS)` |

The association becomes "associated" only after pass 3 verifies. The client accepts only after pass 4 verifies.

| ID | Rule | GC | GJ | Literature | GB12 location | Conf. |
|---|---|---|---|---|---|---|
| H0 | Four-pass skeleton as above; the server sets `associationStatus` to ASSOCIATED after verifying pass 3; on failure it is NON_ASSOCIATED with READ_WRITE_DENIED | `gxinvoke.c:445–575` (method 1 handler); `client.c:448–535` (pass 3), `client.c:570–655` (pass 4 check) | `GXDLMSAssociationLogicalName.java:400–500`; `GXDLMSClient.java:997–1170` | LU18 Table I; HU23 Table 1; CL14 | Table 50 "DLMS/COSEM HLS authentication mechanisms", p. 260 | A |
| H1 | Mechanism IDs: 3 = MD5, 4 = SHA-1, 5 = GMAC, 6 = SHA-256, 7 = ECDSA (2 = HLS with manufacturer-specific function; 1 = LLS) | `include/enums.h:1092–1113` | `enums/Authentication.java` | LU18 Table I (it numbers them "methods 1–5", which are mechanisms 3–7) | Table 50, p. 260 | A |
| H2 | Challenge length: 8–64 bytes for mechanisms 2–6 and 32–64 bytes for mechanism 7; a shorter or longer challenge is rejected as INVALID_PARAMETER | Checks: `apdu.c:1343–1347` (CtoS) and `apdu.c:1939–1946` (StoC). Generation: `dlms.c:8176–8199` always produces 16 bytes, or 32 for ECDSA ("Texas Instruments accepts only 16 byte") | `GXSecure.java:355–370`: random length 8–64 bytes, or 32–63 for ECDSA | LU18 Table I ("64…512 bits") | Table 50 | A |
| H3 | **The client must abort if StoC = CtoS** (prevents reflection for mechanisms 3 and 4) | **Not found**: `apdu.c:1948–1951` stores StoC without comparing it with CtoS | Not found in `GXDLMSClient.java` | LU18 §II, citing Green Book Ed. 8 p. 149; CL14 found the reflection attack in the abstract 2006 HLS | Not located in the GB12 table of contents | **C**: the rule is from the literature; the Gurux client may lack it. Test in week 3, and model both variants in M0. |
| H4 | **Mechanisms 3 and 4:** f(x) = H(x ‖ secret), with H = MD5 or SHA-1. Pass 3 sends H(StoC ‖ secret) and pass 4 sends H(CtoS ‖ secret). No identities are bound. | `dlms.c:8356–8386` (challenge ‖ secret, then hash) | `GXSecure.java:268–286` | LU18 Table I and §II (offline brute force; reflection if StoC = CtoS; parallel-session attack if clients share a secret) | Table 50 | A |
| H5 | **Mechanism 5 (GMAC).** f(x) = SC ‖ IC ‖ T, a 17-byte value, where: <br>• SC = 0x10 \| suite (authentication only); <br>• IC is 4 bytes, big-endian; <br>• T = the first 12 bytes of GCM over empty plaintext, AAD = SC ‖ AK ‖ x, IV = ST_sender ‖ IC. <br>Pass 3 uses ST_C and the client's IC; pass 4 uses ST_S and the server's IC. The verifier takes IC from the received value and recomputes. | Tag: `dlms.c:8398–8418`; GHASH length `ciphering.c:317` (A = SC ‖ AK ‖ data); 12-byte truncation `ciphering.c:338`. Client sender ST: `client.c:478–487`. Server verify with ST_C: `gxinvoke.c:516–528`; server reply with ST_S and own IC: `gxinvoke.c:546–560`. Client verify: `client.c:596–611` | `GXSecure.java:292–302`; the server increments its IC after the reply (`GXDLMSAssociationLogicalName.java:471–474`) | LU18 Table I: "SC‖IC‖GMAC(SC‖AK‖StoC)"; LU18 says that a shared AK makes the parallel-session attack possible | Table 51 "HLS example using authentication-mechanism 5 with GMAC", p. 261 | A. **Confirmed on the wire, 16 Dec 2026**: a Gurux Java client and a Gurux C server produced a capture; both f() values matched the recomputed tags (`impl/tools/CheckHlsGmac.java`). |
| H5a | For mechanism 5 the server requires a calling-AP-title (ST_C) in the AARQ and permanently rejects the association without it | `apdu.c:2172–2181` | — | GB12 Ed. 9 change list item 3: "Inclusion of system title for HLS mechanisms as needed in Calling_AP_Title" (§9.3.2) | §9.3.2 | A |
| H6 | **Mechanism 6 (SHA-256):** <br>• pass 3 = SHA-256(secret ‖ ST_C ‖ ST_S ‖ StoC ‖ CtoS); <br>• pass 4 = SHA-256(secret ‖ ST_S ‖ ST_C ‖ CtoS ‖ StoC). <br>The identities are bound and the two directions are separated. | Client: `client.c:488–516` (pass 3), `client.c:613–631` (pass 4 check). **Server: `gxinvoke.c:530` passes only `object->secret`, and `dlms.c:8391` hashes only that secret; the concatenation is not built on the server side.** <br>**Refined by the M0 model (16 Dec 2026):** the separation is conditional, not structural. The two hash inputs coincide exactly when ST_C = ST_S *and* StoC = CtoS, so reflection succeeds against a client that enforces neither H3 nor H9, which is both stacks. Validating the responding AP title (H9) verifies every agreement lemma; the H3 check alone does not, because a second client sharing the secret still answers the first. | `GXDLMSClient.java:1018–1025`; server `GXDLMSAssociationLogicalName.java:478–486` | LU18 Table I ("SHA256(HLS Secret‖System…"); LU18 recommends only mechanisms 6 and 7; HU23 §4.2 says the 2020 Gurux C SHA-256 was "incomplete" | Table 50 | **A** for the rule. GC server: **A for pass 3 (confirmed by test N4, 16 Dec 2026)**, B for pass 4 (code only, `gxinvoke.c:561` reuses the same secret-only input) |
| H7 | **Mechanism 7 (ECDSA):** <br>• pass 3 = Sign_C(ST_C ‖ ST_S ‖ StoC ‖ CtoS); <br>• pass 4 = Sign_S(ST_S ‖ ST_C ‖ CtoS ‖ StoC). <br>The signature is raw r ‖ s (64 bytes for P-256 with SHA-256 in suite 1; 96 bytes for P-384 with SHA-384 in suite 2). Peer public keys come from certificates indexed by system title. | `apdu.c:254–258` (ST in AARQ); `apdu.c:1449` <br>**Refined by the M0 model (16 Dec 2026):** per-device signing keys do not by themselves prevent the client-to-client parallel session. The titles inside the signed string are attacker-supplied, so without H9 one client's pass 3 verifies as another's pass 4 under the first client's own certificate. With H9 and unique titles, mechanism 7 verifies every lemma. | `GXDLMSClient.java:1027–1052` (client message), `GXDLMSClient.java:1127–1146` (verification of pass 4); `GXSecure.java:304–340` (P1363 encoding) | HU23 Table 1 and §4.4 (passes 3/4 sign and verify; passed CTT APPL_OPEN_1); LU18 ("most secure"); HO15 | Table 52 "HLS example using authentication-mechanism 7 with ECDSA", p. 262 | A |
| H9 | **The client does not check the AARE's responding AP title.** It stores whatever title the AARE carries as the peer system title, with no comparison against a configured meter title, so a fake meter may claim any title including the client's own | `apdu.c:1885-1896` (stores into `settings->sourceSystemTitle`, no comparison) | `GXAPDU.java:1258` (`settings.setSourceSystemTitle(tmp)`) | — | not located | A (read in both stacks, 16 Dec 2026). Used by M0: with H3 absent this gives reflection, because the client's own pass-3 value then verifies as pass 4 |
| H10 | **The meter does not check that the calling AP title differs from its own.** Pass 3 and pass 4 have the same shape, f(x) = SC \|\| IC \|\| GMAC(IV = ST_sender \|\| IC, AAD = SC \|\| AK \|\| x), and the caller supplies the title that goes in the IV, so a pass-4 value is a valid pass-3 value when the caller claims the meter's own title | not found | not found | — | not located | **C**: proposed check, found by M0 (16 Dec 2026), not a rule from any source. Modelled as flag `ServerTitleDistinct`; it restores `agreement_meter_weak` |
| H8 | The ECDSA client and server keys are bound to system titles (certificate lookup by ST); PKI trust is assumed | `GXDLMSClient.java:1028–1044` (`getKey(DIGITAL_SIGNATURE, ST, …)`) <br>**Checked in the M0 model (16 Dec 2026):** switching this off (flag `RogueCert`) falsifies all five agreement lemmas and makes both reflection and the parallel session reachable again, even with H9 enforced. Confirms baseline item 13. | — | LU18 §III; HU23 §5 (keys hard-coded in their tests) | §9.2.8 attestation certificates (Ed. 12 change) | B |

**Points for M0.**
- H3 must be a switch. With it off, M0 should rediscover the CL14 reflection attack on mechanisms 3/4. With it on, the attack should disappear.
- Mechanisms 5–7 separate the two directions through the IV (mechanism 5) or the field order (mechanisms 6/7). M0 should show that the reflection attack fails there.
- None of mechanisms 3–7 bind the negotiated suite, the AARQ/AARE contents (conformance, max PDU size, xDLMS initiate) or the selected mechanism into f(). This is the **downgrade surface** that M2 must model. The downgrade lemma in M0 is written against this observation.

---

## 2. Security control byte (SC) and ciphered APDU header

| ID | Rule | GC | GJ | Literature | GB12 location | Conf. |
|---|---|---|---|---|---|---|
| S1 | Layout of SC: <br>• bits 0–3: security suite ID; <br>• bit 4 (0x10): authentication; <br>• bit 5 (0x20): encryption; <br>• bit 6 (0x40): key set (0 = unicast, 1 = broadcast); <br>• bit 7 (0x80): compression. | `enums.h:795,800` (0x10, 0x20); `ciphering.c:1812` (`GET_TAG` = broadcast \| security \| suite) | `GXSecure.java:949–967` | WE14 Table 5.2 (written MSB-first: reserved, key set, E, A, suite); WE14 saw only 0x10/0x20/0x30 with suite 0 in Dutch meters | Table 45 "Security control byte", p. 251 | A (bit 7 = compression: L) |
| S2 | Security header SH = SC ‖ IC. IC is 4 bytes, big-endian. GCM IV = ST_sender (8) ‖ IC (4). Tag is 12 bytes. | `ciphering.c:2328–2351`; tag `ciphering.c:338` | `AesGcmParameter` | GB12 definitions ("SH = SC ‖ IC"; "the invocation field is the invocation counter"); WE14 §5.5; LU18 Fig. 4 (IV = system title ‖ IC) | §3 definitions | A |
| S3 | Authentication only (0x10): AAD = SC ‖ AK ‖ plaintext, and the APDU is sent in clear. Authenticated encryption (0x30): AAD = SC ‖ AK. | `ciphering.c:313–326` (lenA / lenC split) | same | WE14 §5.2–5.4 | Table 45 | A |
| S4 | **Suite ID mask differs between code paths.** <br>• `glo-`/`ded-` APDUs: GC takes `SC & 0x3` (`ciphering.c:2316`), and GJ does the same (`GXSecure.java:949`). <br>• General-ciphering: GC takes `SC & 0x0F` (`ciphering.c:1150, 1210`). <br>With suite IDs only up to 2 this does not matter now. **A new suite ID ≥ 4 (e.g. a PQ suite) would be read as suite 0–3 on the masked paths.** | as given | as given | — | Table 27 "DLMS/COSEM security suites", p. 228 | B. The Q-HLS integration needed the `& 0x3` → `& 0x0F` change at `ciphering.c:2316` for SC 0x3F (applied under `DLMS_QHLS`; not run without it). Design input: Q-HLS must not reuse the suite nibble without a transcript-bound suite list (negotiation, spec §10). |
| S5 | The receiver rejects an APDU when: <br>• SC has no protection bits; <br>• the key-set bit does not match the broadcast setting; <br>• the suite differs from the configured suite; <br>• the security level differs from the configured level. | `ciphering.c:2313–2331` | — | — | Table 45 | B |
| S6 | Historic bug: the 2020 GuruxDLMS.c did not set the suite ID in SC for suite 1 (CTT rejected the AARE) | fixed in the current GC (`ciphering.c:1812`, `2060`) | — | HU23 §4.1 | — | A (historic) |
| S7 | **Exception state-error depends on where the error is found.** Errors found while deciphering (tag failure, IC below expected) are answered from `svr_handleRequest4` with state-error service-unknown: `D8 02 05`, `D8 02 06 ‖ expected IC`. Errors raised later in `svr_handleCommand` (e.g. an unciphered GET under a ciphered association) get service-not-allowed: `D8 01 05`. Found by the Q-HLS integration run; Q-HLS spec v0.2.1 follows the deciphering path. | `server.c` near 5712 (deciphering path), `server.c:5399` (command path), encoder `server.c:544–575` | — | — | exception-response, Green Book (not available, D8) | A for `D8 02 05` and `D8 02 06` (wire, 16 Dec 2026; the interop log is not part of this archive); B for the `D8 01` path (code) |

---

## 3. Invocation counter and replay protection

| ID | Rule | GC | GJ | Literature | GB12 location | Conf. |
|---|---|---|---|---|---|---|
| I1 | Received IC must be ≥ the expected IC. In the 32-bit build, IC = 0xFFFFFFFF is rejected. After the peer system title is accepted, expected IC is set to received IC + 1. | `apdu.c:574–610` (`expectedInvocationCounter`; optional `svr_validateInvocationCounter` hook) | — | WE14 §5.5 ("should represent the total number of frames transmitted") | §3 definitions; IC attribute of the Security Setup object (Blue Book IC 64) | A |
| I2 | The sender's IC is part of the GCM IV. Reusing (key, ST, IC) breaks GCM, so a key change must not reset IC to a value already used under the same key. | IV construction: `ciphering.c:84` (`gxgcm_transformBlock(systemTitle, frameCounter)`) | — | LU18 §IV (IV reuse; same IC with the same key is forbidden); WE14 (Grew/Viega on long-lived GCM keys) | — | A |
| I3 | Client system title check: if an expected client ST is set, a ciphered APDU from another ST is rejected | `apdu.c:592–600` | — | — | — | B |
| I4 | The HLS-GMAC pass-3 IC is not freshness-checked against the expected IC (it is only compared as part of the tag). Freshness comes from StoC. | `gxinvoke.c:520–526` ("IC is also compared") | — | — | — | B. M0: freshness of pass 3 rests on StoC only. |

---

## 4. Key establishment in Security Setup (IC 64) and general-ciphering

| ID | Rule | GC | GJ | Literature | GB12 location | Conf. |
|---|---|---|---|---|---|---|
| K1 | IC 64 method 2 `global_key_transfer`: an array of {key_id enum, wrapped key}, using AES key wrap (RFC 3394, IV = A6…A6) under the KEK. key_id: 0 = GUEK, 1 = GBEK, 2 = GAK, 3 = KEK. | `ciphering.c:2360` (WRAP_IV), `cip_encryptKey` / `cip_decryptKey` at `ciphering.c:2362`, `2427` | `GXDLMSSecuritySetup.java:446–461` | LU18 §II ("AES Key Wrap method"); HO15 table (key transport: AES key wrap); HU23 | Blue Book IC 64 (method 2) | A |
| K2 | IC 64 method 3 `key_agreement`, Ephemeral Unified Model **C(2e, 0s)**: <br>• each side sends key_id ‖ ephemeral public key (64 bytes) ‖ ECDSA signature over (key_id ‖ ephemeral public key), using the static **signing** key; <br>• Z = ECDH(e_C, e_S); <br>• key = the first 16 bytes of the SP 800-56A concatenation KDF with SHA-256 over Z, with OtherInfo = AlgID ‖ ST_C ‖ ST_S. | **GC meter: method 3 returns READ_WRITE_DENIED (`gxinvoke.c:1271–1274`), so it is not implemented.** | Client `GXDLMSSecuritySetup.java:532–560`; server `GXDLMSSecuritySetup.java:1066–1140`; KDF `GXSecure.java:385–398` | HO15 ("ECDHE"); LU18 §II ("KEK … Ephemeral Unified Model Scheme"); HU23 | Fig. 97 C(2e, 0s), p. 222; Annex C.1 test vector, p. 605 | A for the scheme; B for the details |
| K2a | GJ server accepts only key_id 0 (GUEK) for key agreement. It verifies the client's signature with `getKeyAgreementKeyPair().getPublic()`, not with a signing key. | — | `GXDLMSSecuritySetup.java:1069–1083` | — | — | **C**: looks like a Gurux simplification. Do not model it as a DLMS rule. |
| K2b | GJ AlgID is hard-coded to `60857405080300` (AES-GCM-128) even when suite 2 (AES-256) is configured | — | `GXSecure.java:972`; `GXDLMSSecuritySetup.java:1120` | — | — | **C** (Gurux-specific) |
| K3 | General-ciphering key-info, agreed key: <br>• agreement 1 = One-Pass DH **C(1e, 1s)**: the sender's ephemeral key is signed over (scheme ‖ ephemeral public key); Z = ECDH(e_U, s_V); OtherInfo = AlgID ‖ ST_orig ‖ ST_recip. <br>• agreement 2 = Static Unified Model **C(0e, 2s)**: Z = ECDH(s_U, s_V); OtherInfo = AlgID ‖ ST_orig ‖ transaction-id ‖ ST_recip. | `ciphering.c:445–498` (agreement 1 and 2; signed (agreement ‖ ephemeral public key)) | `GXSecure.java:978–1012` | HU23 §4.5 (ECDH plus general-signing inside general-ciphering) | Fig. 98 C(1e, 1s), p. 223; Fig. 99 C(0e, 2s), p. 225; Table 49 (ACCESS with general-ciphering, C(1e, 1s)) | A for the scheme; B for the OtherInfo layout |
| K4 | Suite → primitives: <br>• suite 0: AES-GCM-128, AES-128 key wrap; <br>• suite 1: plus ECDSA/ECDH P-256 and SHA-256; <br>• suite 2: AES-256, P-384, SHA-384. | `ciphering.c:1890` (AES-256 iff suite 2); `ciphering.c:447` (P-384 iff suite 2) | `GXSecure.java:305–310` | HO15 table; HU23 §1–2 | Table 21, p. 219; Table 27, p. 228; Annex A | A |
| K5 | No key confirmation in K2 or K3. Key use (the first protected APDU) is the only implicit confirmation. | (absent in both stacks) | (absent) | — | — | B. This motivates the explicit KC in Q-HLS (SP 800-227 RS9). |

---

## 5. Association parameters and policy

| ID | Rule | GC | GJ | Literature | GB12 location | Conf. |
|---|---|---|---|---|---|---|
| P1 | The calling-AP-title must be an 8-byte octet string. Otherwise the association is permanently rejected (diagnostic "calling AP title not recognized", or "no reason" if too long). | `apdu.c:1903–1925` | — | — | §9.3.2 | B |
| P2 | Missing sender-ACSE-requirements, mechanism name or calling-authentication-value with HLS gives a permanent rejection with diagnostic "authentication failure" | `apdu.c:2160–2210` | — | — | — | B |
| P3 | Security policy: if an expected policy is set, an AARQ or APDU below the policy is rejected (`settings_isRequestSecuritySatisfied`) | `apdu.c:566–569`, `apdu.c:2221–2229` | — | — | Blue Book IC 64 attribute 2 (security_policy) | B |
| P4 | The xDLMS InitiateRequest/Response inside AARQ/AARE is ciphered as glo/ded-initiate under the GUEK when security is used. The AARQ/AARE ACSE fields themselves are not covered by any MAC. | `apdu.c:540–563` | — | WE14 §5.1 (message identifiers) | — | A. **Downgrade surface for M2.** |

---

## 6. Implementation notes for our prototype (not DLMS rules)

| ID | Note | Source | Action |
|---|---|---|---|
| N1 | GJ creates challenges with `java.util.Random` (not `SecureRandom`), with bytes limited to 0x00–0x79 | `GXSecure.java:51, 355–370` | Our Java head-end must use `SecureRandom` for CtoS and for every Q-HLS nonce. Record this in the spec. |
| N2 | GC on a microcontroller without `DLMS_SECURE_RANDOM_GENERATOR` falls back to an LFSR | `dlms.c:8184–8197` comment; `helpers.c:1200` | Build the STM32 meter with `DLMS_SECURE_RANDOM_GENERATOR` and the STM32F407 hardware RNG. Consider the optional SEEC rule. **Done 16 Dec 2026:** CTR_DRBG AES-256 (df) over the health-tested hardware RNG, boot KAT, 720/720 CAVP vectors on x86 and the board (`QHLS_spec_v0.md` §14). |
| N3 | GC meter has no IC 64 `key_agreement` (K2) | `gxinvoke.c:1271–1274` | Q-HLS adds its own method. The classical C(2e,0s) baseline is measured on the Java side or added to GC. |
| N4 | **Confirmed 16 Dec 2026.** The GC server (library 9.0.2612, commit 8e239a4, x86 build) verifies HLS-6 pass 3 against SHA-256(secret) alone; the client hashes secret ‖ ST_C ‖ ST_S ‖ StoC ‖ CtoS (H6) | `gxinvoke.c:530–537`, `dlms.c:8391`; pass 4 by the same path at `gxinvoke.c:561` (code only) | **Test:** the simple server with association 0x12 switched to mechanism 6 (`-DN4_HLS6`), run under gdb with a breakpoint on `gxsha256_hash`, against the GJ client (`-a HighSha256 -P Gurux`). **Result:** the server hashed 5 bytes (`47 75 72 75 78` = "Gurux"). The client's pass-3 value matched SHA-256(secret ‖ ST_C ‖ ST_S ‖ StoC ‖ CtoS), recomputed independently; it did not match SHA-256(secret). The server answered the ACTION with result 3 (read-write denied), so GJ and GC do not interoperate on mechanism 6. HU23 §4.2 already called the 2020 GC SHA-256 code "incomplete", so we confirm a known issue in the current code rather than claim a discovery. Before reporting to Gurux, check their issue tracker for an existing report. The logs for this check are not part of this archive. |
| N5 | The StoC ≠ CtoS check is apparently missing from the GC client (H3) | `apdu.c:1948–1951` | Week-3 test with a server that echoes CtoS. Keep it as a confirmed finding only if the test shows it. |

---

## 7. What each model uses

| Model | Rules taken from this table |
|---|---|
| **M0** (classical, weeks 5–14) | H0–H8, with H3 as a switch; S1–S3; I1, I4; K2, K3, K5; P4. Exists-trace lemmas first. Reproduce CL14 (reflection with H3 off; parallel session with a shared secret). Then add the downgrade lemma on P4 and the unbound suite (S4). **Part 1 built 16 Dec 2026** (`formal/m0`, mechanism 5 + first APDU exchange): uses H0, H2, H3, H5, H5a, H9, H10, I2, I4, S1–S3, P3/S5, K1, each as a flag where the rule is disputed or a deployment choice. It added rows H9 and H10 above. Still to model here: H4, H6 (with N4), H7, H8, I1 with counters, K2, K3, K5, P4, S4. |
| **M1** (Q-HLS) | S2 (SH/IV format for protected GETs after the handshake); I1/I2 (IC reset rules after rekey); P1 (ST format); K4 (suite table extended with PQ IDs, see S4). |
| **M2** (negotiation) | P4, S4, H-series "nothing binds the mechanism": the Nego/DP formalism. |
| **Prototype** | N1–N5; S1–S3 byte formats; K1 for the classical key-transport baseline. |

## 8. Open items

- [x] **Prior formal analyses of DLMS/COSEM.** Searched 15 Dec 2026 by a search subagent (OpenAlex title/abstract/full-text, Crossref, arXiv API, IACR ePrint, web; English and Chinese queries; Google Scholar, IEEE Xplore and ACM DL not queried directly). The findings follow.

**Formal work in a DLMS setting (must be cited):**
- **Cleemput et al. 2014**, FM-BIASED Scyther report. It models HLS as an abstract challenge-response, and finds reflection, a parallel-session MITM and failed non-injective synchronisation.
- **S. Cleemput, PhD thesis, KU Leuven 2018**, Ch. 3: manual analysis plus STRIDE/DREAD, building on the Scyther work. It remarks that the HLS-GMAC response does not bind both challenges, and recommends mechanisms 6/7. M0 must confirm or refute the GMAC remark: rule H5 shows that the IV contains ST_sender and IC.
- **Zither** (Feng, Jing, Wu, Cheng, JISA 102:104570, 2026, doi:10.1016/j.jisa.2026.104570). It uses CPN state-space analysis and Tamarin, but only for its own PUF scheme (lemmas P1–P8, e.g. `executable_zither`, `session_key_secrecy`). The full text confirms that the standard suites appear only in an informal tick/cross table (Table 7). That table also mislabels the suites: "Suite 0 AES-GMAC", "Suite 1 AES-GCM".

**No formal analysis found** of HLS mechanisms 2–7, IC 64 key agreement, the suites, or negotiation/downgrade, in ProVerif, Tamarin, AVISPA, CryptoVerif, Verifpal, EasyCrypt or BAN logic.

**Non-formal DLMS security work (related work):**
- Lüring et al., ISGT 2018 (doi:10.1109/ISGT.2018.8403340);
- Weith 2014;
- ValiDLMS (DSN-W 2018, doi:10.1109/DSN-W.2018.00060);
- eFuzz (2014, doi:10.1145/2667190.2667194);
- Lee et al., iThings 2016;
- Wang et al., IET-ICETA 2022;
- Huang et al., IoTBDS 2023;
- Matoušek, FIT-TR-2017-13.

**New AKE proposals for smart metering, not modelling DLMS mechanisms** (seen as abstracts only):
- Sehhati et al., Energy Reports 2026, ProVerif;
- Byeon, IJIEEB 2026;
- Arias Roman, MSc thesis 2018, AVISPA;
- LSEG, arXiv 2511.07548, ROM only.

**Adjacent ICS protocols (for method and positioning):**
- **Cremers, Dehnel-Wild, Milner: DNP3 SAv5 in Tamarin**, ESORICS 2017 (doi:10.1007/978-3-319-66402-6_23) and JCS 2019 (doi:10.3233/JCS-181139). This is the closest precedent.
- Clark & Chothia, CRITIS 2025: Tamarin models of S7Comm-Plus, SSP-21, OPC UA and DNP3-SAv5, but not DLMS.
- OPC UA: Puys et al. 2016 (ProVerif); Diemunsch, Hirschi, Kremer, USENIX Security 2025.
- LonTalk: Feng & Wu, SCN 2022 (CPN).
- **Unverified items, check before citing:** Amoah et al., JNCA 2016 (DNP3-SA in CPN); the OSGP cryptanalysis references.

**Priority wording:**
- **Use:** "to our knowledge, the first mechanism-level symbolic (Tamarin) analysis of the standardised HLS-GMAC (mechanism 5) and HLS-ECDSA (mechanism 7) authentication, the Security Setup (IC 64) key agreement, and cross-suite negotiation/downgrade".
- **Do not use:** "first formal analysis of DLMS/COSEM" or "first Tamarin model of DLMS/COSEM".
- State that Cleemput abstracted HLS to f(challenge) and covered neither ECDSA, key agreement nor suites. State that Zither verifies only its own non-standard scheme.

**Remaining checks:**
- Ask KU Leuven COSIC whether any later, unpublished FM-BIASED model covers the standard mechanisms.
- Re-run the OpenAlex queries before any later revision.
- [x] Week 3: interop test N4 (confirmed, 16 Dec 2026).
- [ ] Interop test N5 (deferred until after the Java Q-HLS reference).
- [ ] If any colleague has Green Book Ed. 12 access, they can check the "L"-confidence rows and Table 50 in one pass. List the page numbers above in the request.
- [ ] HDLC and wrapper framing rules (frame size, segmentation) are not covered by this table; they are recorded in `QHLS_spec_v0.md` §6 and in the HDLC client (`impl/java/src/qhls/Hdlc.java`).
