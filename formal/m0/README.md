# M0: symbolic model of standard DLMS/COSEM authentication

Tamarin models of the DLMS/COSEM mechanisms as they are specified and as the two Gurux stacks
implement them. M0 is the classical baseline that Q-HLS (M1) is compared against; it is
not a model of Q-HLS.

## Files

| File | Contents |
|---|---|
| `m0_prelude.inc` | Shared: primitives, restrictions, setup, compromise, passes 1 and 2 |
| `m0_exchange.inc` | Shared: the first application exchange, identical for every mechanism |
| `m0_lemmas.inc` | Shared: every lemma, for the shared-secret mechanisms 5 and 6 |
| `m0_lemmas_pk.inc` | The same lemmas for mechanism 7, also excusing a revealed signing key |
| `hls_gmac.spthy` | Mechanism 5 as specified: f() covers only the challenge just received (H5) |
| `hls_gmac_bindboth.spthy` | Variant: f() covers both challenges, neither system title |
| `hls_gmac_bindall.spthy` | Variant: f() covers both titles and both challenges, as mechanisms 6/7 do |
| `hls_sha256.spthy` | Mechanism 6 (SHA-256) exactly as specified (H6) |
| `hls_sha256_n4.spthy` | Mechanism 6 as the Gurux C server computes it, finding N4, at both ends |
| `hls_ecdsa.spthy` | Mechanism 7 (ECDSA) with per-device signing keys and certificates (H7, H8) |
| `run_m0.py` | Runs every variant, writes `proofs/<variant>.{spthy,log}` and `proofs/results.md` |
| `proofs/` | Proof output and the result table (generated) |

## Running

```sh
python3 -I run_m0.py                 # all variants, result table in proofs/results.md
# or one variant by hand:
PATH=../../_install/tamarin/bin:$PATH tamarin-prover --prove hls_gmac.spthy -D=PlainAPDU
```

Tamarin 1.12.0 with Maude 3.5.1, both pinned in `<INSTALL_PREFIX>/tamarin`. Maude must be
on `PATH`; `run_m0.py` puts it there.

## Variants

Each variant is a set of `-D` flags. The flags are the rules whose status is disputed, absent
from the public sources, or a deployment choice, so that each result says exactly which
assumption it depends on.

| Flag | Rule | Meaning |
|---|---|---|
| `H3Check` | H3 | the client aborts when StoC = CtoS. Not found in either stack |
| `ClientChecksTitle` | H9 | the client accepts only a provisioned meter's system title |
| `UniqueTitles` | I2 | no two devices share a system title |
| `PerMeterKeys` | K1 | each meter has its own key set, instead of fleet-wide keys |
| `PlainAPDU` | P3, S5 | the association also accepts APDUs with no security header |

The shape of f() is chosen by picking one of the three theory files, not by a flag: Tamarin's
preprocessor mishandles an `#ifdef` nested inside a skipped `#else`, which silently drops
rules. Keeping the three f() definitions in three small files also lets a reader compare them
directly.

## Lemma structure

Agreement is stated in the textbook Lowe form, and each direction is split in two:
`agreement_*_noninj` (marked `reuse`) for existence, and `agreement_*_injective` for
existence plus uniqueness. Injectivity is uniqueness of the **commit** event, so no two
accepts share one peer run. Stating it the other way round, as uniqueness of the peer's run,
is a strictly different and much harder claim: it did not terminate at all, and was the
cause of the 2026-12-16 crash. `keys_secret` is a `reuse` helper so the authentication
proofs do not re-derive key secrecy; it is verified in every variant.

**`reuse` is only safe for a lemma that holds in every variant.** Tamarin assumes a `reuse`
lemma while proving the ones after it, even when that lemma has just been falsified, and
reports no error. A first attempt marked the two `noninj` lemmas `reuse`; they are false in
the weaker variants, and every later lemma then came out "verified" or the attack lemmas
"falsified" from a false hypothesis. The table looked clean and was wrong. Only
`keys_secret` carries `reuse` now, and any new one must be checked in all variants first.

## Provenance

Every protocol rule in the model carries the ID of its row in `spec/rule_sources.md`, which
gives the source (GuruxDLMS.c, Gurux.DLMS.Java, Lüring 2018, Weith 2014, Hoffmann 2015,
Huang 2023, and Green Book Ed. 12 where the location is known) and a confidence grade. The
model adds one row:

- **H9** — the client stores the AARE's responding AP title without comparing it against any
  configured value, in both stacks (`apdu.c:1885–1896`; `GXAPDU.java:1258`). Confidence A
  (read in both code bases). This is what makes the reflection trace reachable.

## What the model deliberately does not cover

- GMAC and AES-GCM are perfect symbolic primitives. Keystream reuse under encryption-only,
  GCM weak keys and short-tag forgery are computational, cited from the literature and never
  presented as output of this model.
- Handshake invocation counters are chosen by the environment, the worst case rule I4 allows.
  Monotonic application counters (I1) and replay are model part 3.
- Standard DLMS derives no session key in HLS, so the association's security context is the
  global key set. A dedicated key carried in the AARQ (P4) is part 2.
- Two "not derivable" wellformedness notes are expected and intended: `iid` and `val` are
  learned by decrypting, which is modelled by matching the ciphertext pattern.

## Results (16 Dec 2026)

The full table is `proofs/results.md`; every variant proves in about 3 s using 100-136 MB.
Each rung of the ladder adds one defence and removes exactly one attack class.

1. **As implemented, nothing holds.** With the permissive policy both stacks allow, every
   authentication, binding and secrecy lemma is falsified and all three attacks are reachable.
2. **Requiring protected APDUs** restores `request_authenticity`, `response_binding` and
   `value_secrecy`, and removes the unauthenticated-request attack, but repairs no handshake
   property. HLS authenticates the association, not the APDUs that follow it; standard DLMS
   derives no session key, so all protection rests on the pre-shared global keys.
3. **Reflection needs no duplicate provisioning.** Because the client never checks the
   responding AP title (H9), a fake meter can claim the client's own title, and the client's
   own pass-3 value then verifies as pass 4. The sender system title in the GMAC IV does not
   prevent this on its own. H3 plus title pinning removes it. This answers the question left
   open in the H5 row of `spec/rule_sources.md` about Cleemput's 2018 remark.
4. **Per-meter keys alone restore nothing.** Fleet-wide keys let one meter's tag verify at
   another, but removing them leaves both meter-side agreement lemmas falsified.
5. **The meter is an oracle for its own pass 3 (H10, new).** Pass 3 and pass 4 have the same
   shape and the caller chooses the title that goes in the IV, so a pass-4 value is a valid
   pass-3 value when the caller claims the meter's own system title. Adding the proposed
   check flips `agreement_meter_weak` to verified, which is how the diagnosis was confirmed.
6. **Pass 3 does not cover CtoS**, so the meter agrees with no one on the challenge it chose
   (the parallel-session attack). Binding both challenges removes it and restores both
   client-side agreement lemmas, but not the meter-side ones.
7. **Only binding both system titles and both challenges verifies everything.** That is the
   shape mechanisms 6 and 7 already use (H6, H7). Mechanism 5's f() is the structural weak
   point, and this is the evidence for full-transcript MACs in Q-HLS.

Not claimed: any attack needing keystream or tag algebra, and anything about replay or
counters, which part 3 adds.

## Results, part 2: mechanisms 6 and 7 (16 Dec 2026)

Mechanisms 6 and 7 run under exactly the same lemmas as mechanism 5; only f() and the
credential change. `m0_exchange.inc` is shared verbatim, so any difference in the table comes
from the handshake alone. Mechanism 7 uses `m0_lemmas_pk.inc`, which differs only in also
excusing a revealed signing key.

The headline is that **neither recommended mechanism is sound as the stacks implement them**,
and for both the missing piece is the same one part 1 found: H9, the client never checks that
the responding AP title belongs to a meter it was provisioned for.

1. **Mechanism 6's direction separation is conditional, not structural.** Row H6 records the
   usual reading, that ordering the operands differently in the two passes separates them.
   The model shows the two hash inputs are equal exactly when `ST_C = ST_S` **and**
   `StoC = CtoS`, because `<sec, A, A, x, x>` is symmetric. The trace confirms it: the pass 4
   the client accepts is `h(<~sec, STs, $STc, ~ctos, ~ctos>)`, produced by `C3_Action` — the
   client's own pass 3. So mechanism 6 is reflectable in exactly the degenerate case that
   neither stack rejects.

2. **The H3 check removes reflection from mechanism 6 but does not make it sound.** With
   `StoC ≠ CtoS` enforced, `attack_reflection` goes unreachable, yet `agreement_client_*`
   stays falsified, and adding `UniqueTitles` does not help either. The trace shows a second
   honest client's pass 3 serving as the first client's pass 4: the attacker tells client 2
   that the meter's title is client 1's, and replays each challenge into the other session.
   This is the parallel-session attack LU18 predicts for shared secrets — but mechanism 6
   *does* bind both identities, so binding alone was never the issue.

3. **Validating the responding title is what repairs mechanism 6, and the H3 check is then
   redundant.** `mech6_titles` (`ClientChecksTitle` + `UniqueTitles`, and no `H3Check`)
   verifies all five agreement lemmas and leaves all three attacks unreachable. The reason
   the H3 check becomes unnecessary is that case 1 needs `ST_C = ST_S`, which title
   validation already forbids.

4. **Mechanism 7 fails the same way, which per-device keys do not prevent.** As specified it
   falsifies all five agreement lemmas, with reflection and the parallel session both
   reachable. Signatures stop anyone forging a peer's value, but the titles inside the signed
   string are attacker-supplied, so one client's pass 3 verifies as another's pass 4 under
   that client's own genuine certificate. Strong per-device credentials buy nothing while the
   identity they certify is not the identity being checked.

5. **Mechanism 7 with validated titles is the only configuration that verifies everything
   without changing f().** `mech7_titles` verifies all five agreement lemmas. Mechanism 5
   needed f() itself changed (`bind_all`) to reach the same place.

6. **Rogue certificates undo it completely.** With `RogueCert` (rule H8 off, certificates not
   bound to the system title) all five agreement lemmas fall again and both attacks return,
   even with H9 enforced, because title validation is only as good as the binding behind it.
   Baseline item 13, confirmed.

7. **The N4 deviation removes authentication rather than weakening it.** Modelling both ends
   as the Gurux C server computes it, `f() = SHA-256(secret)`, falsifies every agreement
   lemma including `agreement_meter_weak`, and makes the parallel session reachable. The
   value carries no identity, no challenge and no direction, so one observed exchange is
   replayable indefinitely by anyone. Against the Gurux Java client the two simply fail to
   interoperate (result 3, read-write-denied), which is how N4 was found; the model covers
   the case of a client written to match the server.

Taken with part 1, one rule explains most of the table across all three mechanisms: **f() must
cover both identities and both challenges, and the verifier must independently know the peer
identity it is checking.** Mechanisms 6 and 7 get the first half right and are still broken by
the second. This is the direct argument for Q-HLS binding the full transcript and the
provisioned peer identity rather than relying on the KEM alone.

## Still to build

- Part 2 remainder: the dedicated key in the AARQ (P4). Mechanisms 6 and 7 are done.
- Part 3: invocation counters as natural numbers, replay, and the Security Setup (IC 64) key
  agreement C(2e,0s)/C(1e,1s)/C(0e,2s) with AES key wrap.
- M2: suite negotiation and downgrade.

## Why encryption stays a free symbol (17 Dec 2026)

`aenc/4` and `gmac/3` are free function symbols, with no decryption equation and no
adversary decryption rule. That is deliberate and was re-tested on 17 Dec 2026; the long
note at the top of `m0_prelude.inc` carries the detail. In short:

**The objection.** On its own, a free `aenc` makes "the adversary never learns `val`" look
vacuous: no term in the theory can ever be opened, so `not K(val)` would hold whatever the
adversary knows.

**Why it does not apply.** `value_secrecy` is not stated on its own. It is conditioned on
`not (Ex #r. RevealKS(ks) @ r)`, and `keys_secret` proves that in exactly those traces
`KU(ek)` never holds — `Reveal_EK` and `Reveal_AK` both raise `RevealKS`, so partial
reveals are covered. A decryption capability is usable only by an adversary who knows `ek`,
so it cannot fire in any trace `value_secrecy` quantifies over, and cannot change the
lemma's verdict. The lemma is not vacuous either: `as_found` **falsifies** it, because the
`PlainAPDU` rules put `val` on the wire in clear. What it tests is whether `val` reaches
the adversary by a route other than breaking encryption — in clear, by reflection, through
a parallel session — which under a never-revealed key is the right question.

**What adding one costs.** Measured on `mech6_titles`, whose baseline is 2.8 s / 114 MB:

| Attempt | Outcome |
|---|---|
| `adec` equation + `--auto-sources`, 4 GB cap | heap exhausted, 653 s |
| `adec` equation + `--auto-sources`, 8 GB cap, compacting GC | heap exhausted, 2,841 s, 10.5 GB RSS |
| `adec` equation + hand-written `[sources]` lemma | heap exhausted, 383 s |
| `adec` equation, no sources handling at all | timed out at 900 s, no result |
| `Adv_Decrypt` rule instead of the equation | heap exhausted, 683 s |

Any way of letting the solver open a ciphertext makes the source computation diverge.
Doubling the heap bought 4.4x the runtime and still failed, so a larger machine is not a
remedy; neither is swap, which for GHC's collector means thrashing rather than headroom.

**Corroboration.** Under the equation, 5 of the 13 variants completed before the rest
exhausted their heap. All 5 returned verdicts identical to this baseline, `value_secrecy`
included.

**Consequence for the suite.** `run_m0.py` does **not** pass `--auto-sources`. The raw
sources are complete apart from the two documented pattern matches (`iid` in `S_Get_Prot`,
`val` in `C_Rsp_Prot`), so no sources lemma is wanted; asking for one forces a refined-source
computation that does not converge.

M1 is a separate question and has **not** been changed. There `-D=RealAEAD` completes
(338–437 s) rather than failing, and the same argument is only plausible, not established:
M1's `key_secrecy` is stated at `C_Accept` while `value_secrecy` concerns the meter's
`S_Val`, so a meter-side key-secrecy lemma would be needed to close it. Until then M1 keeps
the flag and the evidence it produces.

## Resources needed

Measured on this machine (15.4 GB RAM, 4 cores), Tamarin 1.12.0:

| Run | Peak RSS | Time |
|---|---|---|
| One lemma, any variant | 62–98 MB | 1.5–3 s |
| A whole variant in one process (`--prove`) | 513 MB | 4–17 s |

M0 is therefore a small job, and a bigger machine would not help it.

On 2026-12-16 a run did exhaust the machine and the OOM killer took the whole terminal
scope with it. The cause was not model size: one lemma
(`agreement_client_with_meter` under `BindBoth`) does not terminate, and its search grows
without bound, so it will exhaust any amount of memory. The remedy is a proof oracle,
`reuse` helper lemmas or induction, never a larger heap. `run_m0.py` now runs Tamarin under
`+RTS -M4G` (`TAMARIN_HEAP`) and a 30-minute timeout (`TAMARIN_TIMEOUT`), so a runaway
aborts with "heap overflow" instead of killing the session.
