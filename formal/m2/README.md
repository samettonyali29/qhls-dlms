# M2: suite negotiation and downgrade

Spec goal **G5** — "honest peers complete only with Nego(L_C, A_S)" (spec §10). The analysis
contribution C2. Deliverable P3c.

**Status: complete, 17 Dec 2026.** Profile negotiation (§10.1–10.2), cross-mechanism
fallback (§10.3) and the carriage (b) retry hint (§10.4), each with controls. G5 is covered.

## Files

| File | What |
|---|---|
| `nego.spthy` | Part 1: profile negotiation. Four configurations by `-D=` flag. |
| `fallback.spthy` | Part 2: cross-mechanism fallback. Four configurations, one per policy pair. |
| `retry.spthy` | Part 3: the carriage (b) retry hint. Four configurations plus one run by hand. |
| `run_m2.py` | Runs all four and regenerates `proofs/results.md`. |
| `proofs/` | Generated: per-configuration log, proof object and the results table. |

```sh
python3 -I run_m2.py                 # all twelve, about 35 s total
# or one by hand:
PATH=../../_install/tamarin/bin:$PATH tamarin-prover --prove nego.spthy -D=Bound
```

## What is modelled, and what is abstracted

M2 does **not** redo M1's cryptography. M1 establishes injective agreement on the transcript
in both directions; M2 takes that as given and models the negotiation logic in detail
instead. This is the structure Bhargavan et al. (S&P 2016) use for downgrade analysis, and it
is what keeps the model at seconds rather than the hours M1's full model needs.

* The provisioned relationship between head-end and meter is abstracted to a shared secret
  `~psk`. Q-HLS is KEM-authenticated, not pre-shared: **what justifies the abstraction is
  M1's agreement result, not an implementation fact.** A downgrade found here is a
  negotiation-logic flaw, not a cryptographic one — which is the point of a separate model.
* The key schedule is one hash per label over `<psk, TH>`, matching spec §8's shape.
* Three abstract codes `p1 > p2 > p3` in client preference order stand for the four real
  codes of spec §3. Three is the smallest number that distinguishes "the attacker forced the
  *last* acceptable choice" from "the attacker forced *any other* choice", which is what a
  minimum-acceptable-suite policy turns on.
* `Nego` is one rule per list position (`S2_Sel1/2/3`), each requiring the earlier entries to
  be `!Denied`. Those premises are what make it **first** match rather than **any** match;
  drop them and the meter could pick any allowed entry, which is the classic
  downgrade-by-preference bug.

## Results (17 Dec 2026)

| Lemma | kind | bound | bound_weakp3 | no_list | no_sel |
|---|---|---:|---:|---:|---:|
| `exec_nego` | E | V11 | V11 | V11 | V11 |
| `exec_third_choice` | E | V7 | V7 | V7 | V7 |
| `g5_no_downgrade` | A | **V8** | **V8** | F6 | F6 |
| `g5_first_match` | A | **V8** | **V8** | F6 | F6 |
| `nego_agreement` | A | **V14** | **V14** | F7 | F7 |
| `key_secrecy` | A | V4 | V21 | V4 | V4 |
| `no_forced_weak_profile` | A | **V7** | **V7** | F6 | F6 |

3.7–5.5 s and 102–130 MB per configuration.

1. **G5 holds for Q-HLS profile negotiation.** A client accepts only the code its own list
   and the meter's own policy jointly determine, and both ends agree on the entire
   negotiation rather than merely on a key.
2. **Both halves of the binding are load-bearing.** Removing the offered list from the
   transcript breaks G5, and so does removing the selected code — each on its own. Spec
   §10.2 claims an attacker who changes "either" causes a MAC failure; this shows neither
   T07 nor T0A is redundant, which is a stronger statement than the spec currently makes.
3. **A forced downgrade to a broken profile is ruled out.** `no_forced_weak_profile` asks
   whether an honest client whose list prefers `p1` can be driven onto `p3`; it cannot,
   unless the meter itself denies `p1`. Under either control it can.
4. **`WeakP3` does not weaken the negotiation.** With `p3`'s session keys recoverable, every
   negotiation lemma still verifies and only `key_secrecy`'s step count moves (4 → 21), which
   is what shows the reveal is live rather than inert.

### A control that was not a control

The first version of the two controls guarded only the **client's** transcript and left the
meter binding the list. No MAC ever matched, no association completed, and the all-traces
lemmas came out vacuously true — `exec_nego` reporting "no trace found" is what exposed it.
The transcript is now a single `macros: TRANS(...)` definition switched by the flag, so a
control necessarily changes both sides at once. **`exec_nego` must verify in every
configuration**; if it does not, that configuration's other verdicts mean nothing.

(Tamarin 1.12 supports `macros:`, confirmed by a minimal test. Note `#ifdef` still works only
at rule level, not inside a rule body, so the macro definition is what varies, not the rule.)

## Part 2: cross-mechanism fallback (§10.3)

The question part 1 could not ask. Part 1 showed an attacker cannot move a client between
Q-HLS *profiles*; part 2 asks whether it can move one off Q-HLS altogether, onto a classical
mechanism M0 has already shown broken. That is the migration risk in a fleet where Suite 0/1
and Q-HLS meters coexist.

Spec §10.3 gives two defences. The matrix exists to show they protect **different parties**:

* **HES pinning** — once C marks a meter Q-HLS-capable (§4.2) it never opens a classical
  association with it. Protects the *client*.
* **Meter minimum** — a meter whose SAP_C policy is "minimum = Q-HLS" rejects any other
  mechanism name. Protects the *meter*, which pinning cannot, because an attacker is not
  bound by the client's policy.

The classical side is modelled as forgeable outright (`Adv_Classical_Assoc`), which is a
faithful summary of M0's verdicts — reflection without a duplicate title (H9), the meter as
an oracle for its own pass 3 (H10), N4 making authentication a static replayable value — and
is the conservative direction: it can only make a downgrade easier to find.

| Lemma | kind | strict | unpinned | permissive_s | permissive |
|---|---|---:|---:|---:|---:|
| `exec_qhls` | E | V5 | V6 | V5 | V6 |
| `exec_classical` | E | F2 | V4 | F2 | V4 |
| `client_never_classical` | A | **V2** | F5 | **V2** | F5 |
| `meter_never_classical` | A | **V2** | **V2** | F5 | F5 |
| `no_classical_session` | A | **V2** | **V2** | **V2** | F6 |

0.3–0.6 s and 46–49 MB per configuration.

1. **Spec §10.3 as written is sufficient.** With both rules on, no classical association is
   reachable at all, even though the adversary can forge classical AAREs at will.
2. **The two defences are independent and not interchangeable.** Pinning alone leaves the
   *meter* associating classically with an attacker; the meter minimum alone leaves the
   *client* doing so. Each lemma fails in exactly the configuration that drops its own
   defence. The spec presents the two rules as a pair without saying which protects whom;
   this is the evidence for stating it.
3. **Either defence alone already prevents a complete classical session** between a
   provisioned pair — `no_classical_session` holds in all three non-permissive columns, and
   needs *both* dropped to fail. So the second rule is defence in depth rather than strictly
   necessary for that property. It is still worth having, because the half-open association
   it prevents is exactly where M0's attacks live.

### Honesty about what the strict column proves

In the strict configuration the classical rules are **compiled out of the model**, so "no
classical association" holds largely by construction rather than by adversarial search — the
2-step proofs say so plainly. The content of part 2 is therefore not the strict column on its
own; it is the *matrix*: which defence is load-bearing for which party, and which property
survives dropping one. Read as "we proved classical fallback impossible", the strict column
would be overselling a tautology. The paper should present the policy separation, not the
2-step verdict.

## Part 3: the retry hint (§10.4)

Carriage (b) has the client encapsulate speculatively for one profile, `enc`, before it knows
what the meter will select. On a mismatch the meter returns rejected-transient with an
**unauthenticated** blob `ver ‖ 0x1E ‖ sel`, and the client retries. An unauthenticated
message that steers the client is the shape of a downgrade bug, so §10.4 fences it with four
rules. One configuration per rule removed.

| Lemma | kind | spec104 | no_recheck | list_shorten | no_hintcheck |
|---|---|---:|---:|---:|---:|
| `exec_direct` | E | V5 | V5 | V5 | V5 |
| `exec_retry` | E | V7 | V7 | V8 | V6 |
| `hint_cannot_downgrade` | A | **V18** | F5 | V28 | V10 |
| `list_never_shortened` | A | **V7** | V7 | F5 | V7 |
| `at_most_one_hint` | A | **V18** | V18 | V60 | V8 |
| `forged_hint_only_dos` | A | **V22** | F6 | F7 | V14 |

2.8–3.9 s and 76–90 MB. The `AllowHintLoop` deviation is **not** in the table: without the
one-hint limit the retry state space is unbounded. Measured: `at_most_one_hint` falsifies in
9 steps, while `list_never_shortened` and `hint_cannot_downgrade` each reach no result in
300 s (and the whole-file run reached none in 900 s). Run the one that terminates by hand:

```sh
tamarin-prover --prove=at_most_one_hint retry.spthy -D=AllowHintLoop
```

1. **§10.4 as written holds.** A forged hint yields denial of service and nothing else.
2. **The meter's Nego recheck is the load-bearing rule.** Drop it and `hint_cannot_downgrade`
   falsifies in 5 steps: the unauthenticated blob becomes a real downgrade, because the meter
   takes the client's `enc` as the selection. The other three rules are hardening around this
   one, and an implementation that keeps only one rule must keep this one.
3. **The obvious downgrade lemma is not sufficient — a methodological result.** Under
   `AllowListShorten`, `list_never_shortened` falsifies as expected but
   `hint_cannot_downgrade` still **verifies at 28 steps**. That is not a contradiction: a
   client that shortens its list to the hinted code causes the meter to negotiate *that*
   list honestly, so the selection does match a genuine `S_Nego`. The attacker downgraded by
   changing the **list**, not the selection. A model checking only the natural "the hint
   cannot change what is selected" lemma would call this safe. It is caught only by
   `forged_hint_only_dos`, which is why that property is stated jointly over the list and the
   selection rather than split into two lemmas.
4. **The one-hint limit shows up as non-termination, not as a counterexample.** Removing it
   makes the search unbounded, which is exactly the looping the rule prevents. Worth saying
   plainly in the paper: here a proof that does not terminate *is* the finding.
5. **V10 (the hint must name a code in L_C) is not load-bearing** for any of these four
   properties — `no_hintcheck` verifies everything. It is DoS hardening: it stops a client
   wasting an attempt encapsulating for a profile it cannot perform. Keep it, but do not
   claim it carries a security property.

## Still to build

* **Policy enumeration.** Only one policy shape is exercised per run (each profile gets its
  verdict once, by `Once`). Whether to enumerate the full policy space, as Bhargavan et al.
  do, or to argue it from the first-match structure, is open.
