# M1: Q-HLS in Tamarin

Model of the protocol this project proposes, `spec/QHLS_spec_v0.md`. M0 (`formal/m0`) models
the standard DLMS mechanisms it replaces; the two share a lemma vocabulary so the before and
after are comparable.

## Status (17 Dec 2026)

The full M1 is the longest-running part of the analysis. It began
as a spike whose only job was to measure the cost (sections 1-7 below); the spike's model is
now the carriage (a) master, `qhls_a.spthy`, and carriage (b) has been added alongside it.

Covered so far: the Standard profile in both carriages, the handshake and the first protected
exchange, the KEM-binding question G6, the session-binding question G7, and two of the spec's
open questions, Q2 and Q7, both of which the spec assigns to M1. Still to come: the Compact,
Light and Static profiles, forward secrecy and KCI, and key-confirmation erasure.

## Files

| File | Contents |
|---|---|
| `qhls_a.spthy` | **Master.** Standard profile, carriage (a), six messages, three ECDH values, three KEM encapsulations, full transcript and key schedule, and the first protected GET |
| `qhls_b.spthy` | **Master.** The same, carriage (b): 4 messages, 2 round trips. Both orderings of question Q7, the second behind `-D=ClientFirst` |
| `gen_variants.py` | Generates every derived model from the two masters, and refuses to run if they have drifted apart (see below) |
| `run_m1.py` | Runs named configurations, caps the heap, records wall time and peak RSS, and builds the results table |
| `variants/[ab]_kem_branch.spthy` | Generated: the three ECDH secrets are public, so only the KEMs can carry security |
| `variants/[ab]_dh_branch.spthy` | Generated: the three KEM secrets are public, so only ECDH can carry security |
| `variants/[ab]_dh2_no_*.spthy` | Generated: the DH branch with one more ECDH secret handed over, which is what makes it tractable (section 2) |
| `variants/ctrl_*.spthy` | Generated controls: mutations that must break a named lemma |
| `proofs/` | Logs, timings and peak RSS (generated) |

**How the two masters are kept honest.** Everything in `qhls_b.spthy` that is not a handshake
rule -- the KEM encoding and compromise model, the first protected exchange, and all eleven
lemmas -- is a verbatim copy from `qhls_a.spthy`. `gen_variants.py` compares those three
blocks byte for byte and refuses to generate anything if they differ. A difference between
the two columns of a results table is therefore a difference in the carriage and nothing
else.

## What the spike models

Messages, from spec 5.1:

```
msg1  AARQ        ST_C, N_C, L_C, Q_C
msg2  AARE        ST_S, N_S, sel, Q_S
msg3  ACTION      ct_S, epk_e
msg4  ACTION-rsp  ct_C, ct_e, MAC_S      -> accept_C on verifying MAC_S
msg5  ACTION      MAC_C                  -> accept_S on verifying MAC_C
```

The transcript (spec 7) keeps every item an attacker can vary: version and carriage, both
system titles, both nonces, the offered list and the selection, both ephemeral P-256 public
keys, both static bundle hashes h_S and h_C, and all four KEM values ct_S, epk_e, ct_C, ct_e.
It drops the fixed items (OIDs, SAP_C, LDA_S, the two xDLMS initiate PDUs), which are public
constants in this setting. The key schedule is the single-extraction form of spec 8:
`PRK = HKDFExtract(TH2, Z_ecdh || Z_es || Z_se || K_S || K_C || K_e)`.

### KEM encoding

The "no binding" configuration, following `tamarin_refs/Tamarin-multi-stage-model/protocol
/primitives.spthy`: `KEM_Encaps_ct` and `KEM_Encaps_ss` are independent functions of
(pk, coins), and `KEM_Decaps` reduces only on a well-formed ciphertext. This is the encoding
the KEMTLS work uses, but **it does not test the G6 claim of spec 7**, and the spike's
control experiment is what showed that. `KEM_Decaps(ct, sk)` rewrites only when
`ct = KEM_Encaps_ct(KEM_PK(sk), coins)`, and since `KEM_Encaps_ct` is a free symbol, one
ciphertext can reduce under two different keys only if those keys are equal. Full
MAL-BIND-K-CT and MAL-BIND-K-PK therefore hold *by construction* here, which is exactly the
assumption spec 7 claims Q-HLS does not need. Testing G6 needs a KEM theory that permits
binding failures, as Cremers-Dax-Medinger's models do. That is now a required piece of M1
proper, not an optional one.

One symbol set is used for all three encapsulations rather than KEMTLS's three. In Q-HLS all
three really are ML-KEM, and three separate symbol sets would make cross-use of a ciphertext
impossible by construction — which is a property the transcript is meant to earn, not one the
model should assume.

### Deliberately out of scope for the spike

The first protected APDU, carriage (b), the Compact/Light/Static profiles, key-confirmation
erasure (spec 12.3), negotiation and downgrade (that is M2), and the forward-secrecy and KCI
compromise cases. *The first two are now in (sections 8-10); the rest still stand.*

## Lemmas

| Lemma | Kind | Claim |
|---|---|---|
| `exec_handshake` | exists-trace | both sides accept with the same transcript and dedicated key |
| `key_secrecy` | all-traces | K_ded is unknown to the adversary absent a static-key reveal |
| `peer_identity` | all-traces | the meter the client ends up associated with is the one it was provisioned for |
| `agreement_client_injective` | all-traces | Lowe injective agreement of C with S on the whole transcript hash |
| `agreement_meter_injective` | all-traces | the mirror: the meter's peer has *accepted* the same transcript |
| `agreement_meter_running` | all-traces | the same weakened to a peer that has *started*; they come apart only under `-D=ClientFirst` (section 10) |
| `exec_protected_get` | exists-trace | a GET is issued, served and its response accepted, all in one session |
| `serve_only_when_associated` | all-traces | spec 11: the meter serves only inside an association it has accepted. No compromise escape -- it must hold on every trace |
| `request_authenticity` | all-traces | G7: a request the meter executes was issued by the client **in that session** |
| `response_binding` | all-traces | G7: a response the client accepts was produced by the meter for that request in that session |
| `value_secrecy` | all-traces | the value does not reach the adversary. Read section 9 before quoting this one |

Compromise is per-title and per-key-type: `RevKem` and `RevEcdh` for each of the meter's and
the client's static keys.

Every lemma carries the transcript hash TH2 as an argument, so each is a statement about one
session rather than about the key alone. The compromise escapes name the title the party was
*provisioned* for, never the one a message claimed; section 3 is what that cost to learn.

## Running

```
python3 gen_variants.py          # regenerate every derived model
./run_m1.py --list               # the configurations
./run_m1.py a_kem b_kem          # run some, then print their table
./run_m1.py --table              # rebuild the table from the logs already there
```

`run_m1.py` caps the heap at 6 GB (`M1_HEAP=8G ./run_m1.py ...` to change it) and records
wall time and peak RSS per run. Cap the heap by hand too if calling Tamarin directly, as M0
learned the hard way: `tamarin-prover +RTS -M6G -RTS --prove qhls_a.spthy`. A run that would
otherwise take the machine down then dies on its own with a heap-overflow message, which is a
result rather than an outage.

Flags, all of them off by default:

| Flag | Effect |
|---|---|
| `-D=MalBind` | ML-KEM's MAL-BIND-K-PK failure is available to the adversary (section 6) |
| `-D=RealAEAD` | the protected APDU gets a real decryption equation (section 9). `run_m1.py` adds `--auto-sources` with it, without which it does not finish |
| `-D=FastGet` | question Q2: MAC_C and the first GET in one PDU, verified then served (section 8) |
| `-D=FastGetUnchecked` | the control for Q2: the same, but served before MAC_C verifies |
| `-D=ClientFirst` | `qhls_b.spthy` only; question Q7's second ordering (section 10) |

## Results

Measured 16-17 Dec 2026 on the project machine (15.4 GB, 4 cores), heap capped with `-M`.

| Model | Live ECDH | Secrets given to the adversary | `--prove` | Outcome |
|---|---|---|---:|---|
| `kem_branch` | 0 | all three ECDH | **14 s** | **5/5 verified** |
| `kem_branch -D=MalBind` | 0 | all three ECDH, plus KEM binding | **26 s** | **5/5 verified** |
| `dh2_no_ecdh` | 2 | all three KEM, plus Z_ecdh | **268 s** | **5/5 verified** |
| `dh2_no_se` | 2 | all three KEM, plus Z_se | 75 s | 4/5; meter-side agreement falsified |
| `dh2_no_es` | 2 | all three KEM, plus Z_es | 81 s | 2/5; client-side properties falsified |
| `dh_branch` | 3 | all three KEM | >1,800 s | nothing finished |
| `qhls_spike` (combined) | 3 | none | >5,400 s | nothing finished |

Peak RSS never exceeded 624 MB in any run, including the ones that timed out.

### 1. Both branches of Q-HLS verify, and neither needs the monolithic model

The KEM branch verifies all five properties in 14 s with every ECDH secret public, and still
does so in 26 s with ML-KEM's binding guarantees removed as well (section 6). That is the
post-quantum claim, and it is the one the protocol exists to make.

The DH branch is covered by `dh2_no_ecdh`, which verifies all five in 268 s with every KEM
secret *and* Z_ecdh public. Because publishing a secret only strengthens the adversary, that
single tractable sub-model establishes the full three-value DH branch, which never finishes
on its own. The 1,800-second timeout therefore costs nothing: the result it would have
produced is already in hand, in a stronger form.

### 1a. Which ECDH value carries which property

The three two-value sub-models separate the roles cleanly, and the model derives this rather
than assuming it:

| Value | Pairing | What its loss breaks |
|---|---|---|
| Z_es | C-ephemeral x S-static | client-side: key secrecy, peer identity, client agreement |
| Z_se | C-static x S-ephemeral | meter-side agreement, and `request_authenticity` (added in section 11) |
| Z_ecdh | ephemeral x ephemeral | nothing in this lemma set |

Each static-ephemeral value authenticates exactly one direction, and the ephemeral-ephemeral
value authenticates neither - it is there for forward secrecy, which this lemma set does not
yet test. This is the pattern the Noise and KEMTLS designs assume; here it is a measured
property of Q-HLS, and it tells the implementation which value may never be dropped from a
profile. Note the discipline from section 2: these falsifications are statements about the
weakened sub-models, and they identify which value is load-bearing, not an attack on Q-HLS.

### 2. Why the sub-models are sound, and the one direction that does not transfer

Each variant is the spike with some secret replaced by a public constant. The adversary in
such a model is strictly more powerful than in the original, so:

- an **all-traces property verified** in a weakened model **also holds** in the full model;
- a **falsification does not transfer**: it is an attack on the weakened protocol only.

This is what makes the decomposition legitimate rather than a convenience. `dh2_no_se`
verifying is a *stronger* statement than the intractable `dh_branch` verifying would be, so
the 1,800-second timeout costs us nothing for those four properties. The discipline matters:
`dh1` and `dh2_no_es` are falsified, and reading those as breaks in Q-HLS would be wrong.

### 2a. What the falsifications do say: Z_es is the load-bearing ECDH value

Handing the adversary Z_es (C-ephemeral x S-static) breaks client-side authentication, while
handing it Z_ecdh or Z_se does not. That is the expected structure - Z_es is the only value
mixing the client's ephemeral with the meter's *static* key, so it is what authenticates the
meter to the client - and the model confirms it rather than assuming it. Z_se is predicted to
play the mirror role for meter-side agreement, which this spike has no lemma for; adding
meter-side agreement is M1 proper, and `dh2_no_se` is the variant expected to fail then.

### 2b. Cost is DH's AC unification, and it falls off a cliff between two and three values

Precomputation alone goes 6 s -> 45 s -> over 1,500 s for one, two and three live ECDH
values: roughly 7x and then more than 33x. Even `exec_handshake`, an exists-trace lemma that
only has to find one honest run, times out at three values under heuristics s, S and i. That
places the obstacle in the generation of case distinctions, not in proof search, with two
consequences:

- **A larger machine does not help.** Nothing came near the 15.4 GB available; the combined
  model peaked at 624 MB. The scarce resource is time in AC unification, not space.
- **A proof oracle does not help either.** Oracles steer goal selection during search, which
  is not the phase that fails. This is why no oracle was written.

It is also not a sources problem: the theory has no partial deconstructions, so
`--auto-sources` and hand-written `sources` lemmas have nothing to fix. That was checked
first because it would have been the cheapest fix.

### 3. A lemma bug that looked like a protocol break

The first run falsified both security lemmas, with `Reveal_Meter_Kem` appearing in a trace
whose hypothesis forbade revealing that meter. The compromise escape was keyed on the system
title **the AARE claimed** rather than the one the client was **provisioned for**. An
adversary then reveals the real meter's keys and puts a different title in the AARE: the
hypothesis holds while it knows every secret, so the lemma is falsifiable for free.

The escape now names the provisioned peer, and `peer_identity` was added to assert what the
broken version was quietly assuming. This is recorded because the same mistake in a model
with no cheap baseline to compare against would be very hard to notice, and M0 part 1 was
caught by a comparable near-miss with `reuse` lemmas.

### 4. Why the branch split is the right answer, not a workaround

Q-HLS extracts one PRK from `Z_ecdh || Z_es || Z_se || K_S || K_C || K_e`, and the
hash-everything combiner makes the session key secure if **any** branch is. Proving the two
branches separately is therefore a *stronger* statement than proving them jointly: each
branch assumes the other contributes nothing at all. It is also exactly the decomposition the
combiner proof (`spec/combiner_proof.md`) has to join, so the Tamarin side and the written theorem
line up instead of duplicating each other.

The KEM branch is the one that matters for the paper's thesis and it is done. The DH branch
is the classical fallback, and it is the intractable one.

### 5. Controls: the model is not verifying vacuously, and one control found a gap

A model that verifies everything in 8 seconds has to be checked for whether it *can* fail.
Two controls, each a generated mutation of the KEM branch:

| Control | Mutation | Result |
|---|---|---|
| `variants/ctrl_no_mac_check.spthy` | the client does not verify MAC_S | `peer_identity` and `agreement_client_injective` **falsified** (5 and 6 steps); executability and key secrecy still hold |
| `variants/ctrl_no_bundle_hash.spthy` | h_S and h_C removed from the transcript | **everything still verified** |

The first is the reassuring one: the lemmas have real content, and they fail precisely when
the mechanism that should establish them is removed. Key secrecy surviving is correct, not a
bug, since K_ded does not depend on the MAC check.

The second is the interesting one. Removing the static bundle hashes from the transcript
changes nothing, because in this KEM encoding the ciphertexts already bind the static public
keys: only the holder of dk_S can decapsulate ct_S, so K_S entering the PRK pins ek_S whether
or not h_S is hashed. Two things follow.

- Within this model, transcript items T0B and T0C are redundant for these four properties.
  That is **not** an argument for removing them from the spec: they are there for the G6
  binding claim and for negotiation, neither of which this spike tests.
- More importantly, it exposes the assumption above. The reason h_S looks redundant is that
  the encoding grants perfect binding for free. Under a KEM theory that permits binding
  failures, h_S and h_C are expected to become load-bearing, and the contrast between the two
  runs is how M1 should demonstrate G6: this same control should flip from "verified" to
  "falsified" once the KEM theory is weakened.

### 6. The G6 claim, tested: confirmed, but not for the reason the spec gives

Spec 7 (G6) asserts that Q-HLS needs no MAL-BIND-K-CT or MAL-BIND-K-PK property from ML-KEM,
*because* every static public key, the ephemeral public key and every ciphertext enter TH2.
Section 5 showed the default KEM encoding cannot test this, since it grants binding for free.
`-D=MalBind` adds a theory that takes it away: `KEM_Collide(sk)` is a second secret key under
which ciphertexts encapsulated to `KEM_PK(sk)` decapsulate to the same shared secret, which is
a MAL-BIND-K-PK failure. It is constructible only from `sk`, matching the malicious-key
setting of the MAL-BIND definitions, and a rogue-but-commissioned meter rule makes such a key
reachable in a real fleet.

| Model | `-D=MalBind` | Result |
|---|---|---|
| `kem_branch` | off | 5/5 verified, 14 s |
| `kem_branch` | **on** | **5/5 verified**, 26 s |
| `ctrl_no_bundle_hash` | off | 5/5 verified, 12 s |
| `ctrl_no_bundle_hash` | **on** | **5/5 verified**, 24 s |

**The theory is genuinely active.** Step counts rise under the flag - `key_secrecy` 17 -> 24,
`agreement_meter_injective` 52 -> 107 - so the prover is exploring the binding-failure cases
rather than ignoring them. Had the counts been unchanged, the result would mean nothing.

**G6 is confirmed:** all five properties survive a KEM with no MAL-BIND-K-PK guarantee.

**The predicted control flip did not happen, and the prediction was wrong.** Section 5
predicted that `ctrl_no_bundle_hash` would fall once binding failures were permitted. It does
not. The reason is structural: a MAL-BIND failure needs a maliciously generated key pair, and
every key Q-HLS encapsulates to is either provisioned (ek_S, ek_C) or the encapsulator's own
(epk_e). An adversary therefore cannot get an honest party to encapsulate to a colliding key
at all, so the failure has no purchase regardless of what the transcript covers.

So the safety margin G6 describes is real, but **provisioning is what delivers it, and the
transcript hashes are defence in depth** rather than the mechanism. That is a correction to
the rationale in spec 7, not to the claim, and it is worth making in the paper because it
says where the property would be lost: any future profile that encapsulates to a key learned
in-band rather than at commissioning would need h_S and h_C to be load-bearing again.

**Scope.** `KEM_Collide` models MAL-BIND-K-PK (one ciphertext, two keys, one shared secret).
MAL-BIND-K-CT, two ciphertexts under one key, is not separately modelled; restricted to
malicious keys it is expected to be equally inert here, for the same reason, but that is an
expectation and not a result.

### 7. Meter-side agreement

`agreement_meter_injective` is now in the lemma set and verifies everywhere above, including
under `-D=MalBind` (52 and 107 steps). In `ctrl_no_mac_check` it correctly keeps holding while
the two client-side properties fall: that control removes the *client's* MAC_S check, and the
meter still verifies MAC_C, so meter-side agreement should survive. The spike predicted that `dh2_no_se` would stop
verifying once meter-side lemmas existed, because Z_se should carry the mirror property. It
does, at 21 steps, and `dh2_no_ecdh` picks up the full set instead (section 1a).

## Results, part 2: the first protected exchange and carriage (b) (17 Dec 2026)

Eleven lemmas now, in two groups: the five handshake lemmas of part 1 plus
`agreement_meter_running`, and five for the first protected exchange. All on the KEM branch,
which is the post-quantum claim; the DH branch is in section 11. V/F is the verdict and the
number is Tamarin's step count.

| Lemma | a | a MalBind | a FastGet | a FastGet unchecked | b | b ClientFirst | b MalBind | b CF+MalBind | ctrl no MAC check | ctrl no bundle hash |
|---|---|---|---|---|---|---|---|---|---|---|
| `exec_handshake` (E) | V 15 | V 15 | V 16 | V 15 | V 15 | V 14 | V 15 | V 14 | V 14 | V 15 |
| `key_secrecy` | V 17 | V 24 | V 17 | V 17 | V 17 | V 16 | V 24 | V 23 | V 10 | V 17 |
| `peer_identity` | V 12 | V 17 | V 12 | V 12 | V 12 | V 11 | V 17 | V 16 | **F 5** | V 12 |
| `agreement_client_injective` | V 22 | V 29 | V 22 | V 22 | V 22 | V 19 | V 29 | V 26 | **F 6** | V 22 |
| `agreement_meter_injective` | V 52 | V 107 | V 113 | V 52 | V 52 | **F 14** | V 107 | **F 14** | V 52 | V 52 |
| `agreement_meter_running` | V 52 | V 107 | V 113 | V 52 | V 52 | V 52 | V 107 | V 107 | V 52 | V 52 |
| `exec_protected_get` (E) | V 17 | V 17 | V 18 | V 17 | V 17 | V 17 | V 17 | V 17 | V 16 | V 17 |
| `serve_only_when_associated` | V 3 | V 4 | V 6 | **F 15** | V 3 | V 3 | V 4 | V 4 | V 3 | V 3 |
| `request_authenticity` | V 49 | V 103 | V 157 | V 91 | V 49 | V 49 | V 103 | V 103 | V 49 | V 49 |
| `response_binding` | V 5 | V 6 | V 7 | V 6 | V 5 | V 5 | V 6 | V 6 | V 5 | V 5 |
| `value_secrecy` | V 3 | V 4 | V 7 | V 6 | V 3 | V 3 | V 4 | V 4 | V 3 | V 3 |

Wall time 18-62 s and peak RSS 520 MB - 1.7 GB for every column. The DH branch is section 11
and the real-AEAD runs are section 9; both agree with this table on every verdict.

### 8. G7 holds, and it does not come from key confirmation

Spec 11 asks for G7, "the first protected request and response are bound to the session", and
asks for it as a separate lemma because the handshake transcript does not cover the APDUs
that follow. Three lemmas carry the transcript hash TH2 through the exchange, so a request
accepted in one association cannot have been issued in another:
`request_authenticity`, `response_binding` and `value_secrecy`. All three verify, in both
carriages, with and without `-D=MalBind`. **G7 is established for the Standard profile.**

The informative result is the control. `-D=FastGetUnchecked` makes the meter serve the first
GET *before* MAC_C verifies, and I expected that to break G7. It does not:
`request_authenticity` still verifies, at 91 steps. The reason is worth stating in the paper,
because it is not obvious from the spec:

> The first protected request is authenticated by K_ded itself, not by key confirmation.
> Deriving K_ded needs Z_se and K_C, and both of those require the client's static keys, so a
> session the real client never ran cannot produce a well-formed ded-get-request at all.

What key confirmation buys is a different thing, and `serve_only_when_associated` is the
lemma that states it: the meter serves only inside an association it has accepted. That one
*is* falsified by the unchecked control, in 15 steps. So the rule in spec 11 is about the
association state machine, not about request authenticity, and the two should be argued
separately.

### 8a. Question Q2: carrying MAC_C with the first GET is safe

Q2 asks whether MAC_C may travel in the same PDU as the first protected GET, saving a round
trip, "while keeping serve nothing before MAC_C verifies". `-D=FastGet` models exactly that:
one rule takes the merged PDU, checks MAC_C, and serves. **Every lemma verifies, G7 included,
so Q2 can be answered yes** -- on the condition its own wording already names, which
`-D=FastGetUnchecked` shows is the load-bearing half: the check must precede the service.
Implementations that parse the merged PDU and dispatch the service before verifying lose
`serve_only_when_associated` and nothing else, but they lose it completely.

The client is not modelled as sending the two together. It does not need to be: the network
is the adversary, so it can pack two honest outputs into one PDU itself, which is the
stronger model.

### 9. What the AEAD encoding does and does not prove

`aenc/4` is declared as a free function symbol, following `formal/m0`. Nothing in such a
theory can ever open a ciphertext, so `not K(val)` holds **whether or not any key is secret**,
and `value_secrecy` at 3 steps proves nothing about confidentiality. It still rules out the
payload reaching the adversary by some other route, which is a real thing to check, but it is
not an AEAD result.

`-D=RealAEAD` adds `adec(aenc(k, n, a, m), k) = m` and makes the lemma mean what its name
says. The cost is steep, and was measured rather than guessed:

| KEM branch | wall | peak RSS | `value_secrecy` |
|---|---:|---:|---|
| carriage (a), default, free `aenc` | 23 s | 0.7 GB | V 3 steps |
| carriage (a), `-D=RealAEAD`, no `--auto-sources` | killed at 6 GB | - | - |
| carriage (a), `-D=RealAEAD --auto-sources` | 338 s | 4.0 GB | **V 48 steps** |
| carriage (b), `-D=RealAEAD --auto-sources` | 437 s | 4.7 GB | **V 48 steps** |
| carriage (b), `-D=RealAEAD -D=ClientFirst` | 180 s | 2.1 GB | **V 48 steps** |

(447 s / 3.4 GB in the first measurement of carriage (a), before the heap cap was in place;
338 s / 4.0 GB in the recorded run. Both are in `proofs/`.)

The equation brings partial deconstructions, which only `--auto-sources` discharges; without
it the run exhausts the heap. `run_m1.py` therefore adds that flag whenever `-D=RealAEAD` is
set. Every lemma still verifies, with step counts up across the board (`key_secrecy` 17 to
145, `peer_identity` 12 to 463, `agreement_client_injective` 22 to 531), which is the price of
giving the adversary a real decryption capability.

**It does not apply to M0 — tried, measured and reverted on 17 Dec 2026.** The reasoning
above was carried over to `formal/m0/m0_prelude.inc` on the assumption that its `value_secrecy`
column was vacuous for the same reason. It is not, and the fix does not work there:

* *Not needed.* M0's `value_secrecy` is conditioned on `not (Ex #r. RevealKS(ks) @ r)`, and
  M0's `keys_secret` proves `KU(ek)` never holds in those traces. A decryption capability is
  usable only by an adversary who knows `ek`, so it cannot fire in any trace the lemma
  quantifies over. Nor is the lemma vacuous: `as_found` falsifies it, because the `PlainAPDU`
  rules send the value in clear.
* *Not affordable.* Every way of granting decryption diverges in M0's source computation.
  `mech6_titles` (baseline 2.8 s) exhausted an 8 GB heap after 47 min under compacting GC,
  and an `Adv_Decrypt` rule in place of the equation failed the same way at 683 s.
* *Corroborated.* The 5 M0 variants that did finish under the equation returned verdicts
  identical to the baseline.

See `formal/m0/README.md`, "Why encryption stays a free symbol", for the full table.

**What is still open for M1.** The same argument is *plausible* here but is not established:
M1's `key_secrecy` is stated at `C_Accept`, while `value_secrecy` concerns the meter's
`S_Val`, so closing it would need a meter-side key-secrecy lemma. Until someone writes one,
M1 keeps `-D=RealAEAD` — it completes, and the evidence is worth its 338–437 s. The step
counts above (3 to 48 for `value_secrecy`) show the equation is doing real work in M1 even
if the verdict could not have differed.

### 9a. G4: forward secrecy and KCI (17 Dec 2026)

Four lemmas, in both masters: `forward_secrecy` and `forward_secrecy_meter` (every long-term
key of both parties may be revealed, provided every reveal is strictly after the accept) and
`kci_client` / `kci_meter` (one party's long-term keys are compromised with no timing
restriction at all; the adversary must still not be able to impersonate the *other* party).

| Sub-model | Live secrets | fs client | fs meter | kci client | kci meter |
|---|---|---|---|---|---|
| `kem_branch` | `K_S,K_C,K_e`, every ECDH public | **V22** | **V51** | **V12** | **V58** |
| `dh2_no_se` | `Z_ecdh,Z_es`, every KEM public | **V20** | F21 | **V16** | F20 |
| `dh2_no_es` | `Z_ecdh,Z_se`, every KEM public | F20 | **V19** | F19 | **V16** |
| `dh2_no_ecdh` | `Z_es,Z_se`, every KEM public | F26 | F26 | V16 | V16 |

Carriage (b) reproduces (a) verdict for verdict, and step for step except `b_dh2_no_es` on
the meter side (53 vs 19). Costs: 15-20 s for the KEM branch, 100-165 s for the DH
sub-models, peak RSS 0.4-1.6 GB.

**Reading the table.** The soundness rule applies as everywhere else in M1: replacing a
secret with a public constant only strengthens the adversary, so a *verified* cell transfers
to the full protocol; a falsified one does not.

1. **G4 holds, by two independent routes.** `kem_branch` verifies all four while handing the
   adversary every ECDH value, so the ephemeral KEM alone delivers forward secrecy and KCI
   resistance. `dh2_no_se` verifies both client-side lemmas and `dh2_no_es` both meter-side
   ones, each with every KEM value public and only two of three DH values live. **Either
   primitive family can be broken outright and both properties survive** -- the hybrid claim
   as a proof rather than an assumption.
2. **The ECDHs are not load-bearing for G4.** This was predicted the other way round and the
   prediction was wrong. Forward secrecy was the obvious candidate for justifying three
   P-256 ECDHs that cost 48-59% of meter time, but the KEM branch proves G4 with all three
   public. What the classical side buys is redundancy against ML-KEM failing, which is a
   defensible reason to keep it and an insurance argument, not a functional one. Papers
   should say so plainly.
3. **A mirror structure in the DH-only setting.** `Z_es` (meter's static, client's ephemeral)
   carries *both* client-side guarantees; `Z_se` (client's static, meter's ephemeral) carries
   both meter-side ones. Drop either and exactly that party's forward secrecy and KCI
   resistance fall while the peer's survive: each side's guarantee rests on the DH combining
   the peer's static key with its own ephemeral. This extends the earlier finding about
   `Z_se`, which now carries meter-side agreement, request authenticity, forward secrecy and
   KCI resistance.
4. **`dh2_no_ecdh` falsifies both forward-secrecy lemmas** at 26 steps with no ephemeral
   secret left anywhere. That falsification does not transfer, but it is what shows the
   lemmas have teeth rather than holding vacuously.

**What was tried and does not work.** `a_dh_branch` (all three DH live, no KEM) and the full
master `qhls_a.spthy` were both run on these lemmas and neither terminates: 1 h each for the
whole set, 15 min per individual lemma, all at well under 1 GB. That is non-termination, not
a resource wall, so a larger machine does not help. It is also already the documented
position of this directory -- `run_m1.py` has no config for the full model and comments the
DH branch as reachable only through the two-value sub-models. Branch-wise proofs plus the
combiner argument (P3d) is the method; these lemmas are no exception.

### 10. Question Q7: the meter should confirm first

Carriage (b) merges msg1 with msg3 and msg2 with msg4, reaching accept_S in two round trips
instead of three. The transcript is unchanged -- same items, same order, only T00 differs --
so TH2 and TH3 are the same function of the same values, and any difference in the table is a
difference in who learns what, when. Q7 asks which of two orderings to adopt.

**Ordering 1, the spec's (5.2): MAC_S rides in the AARE, so the meter confirms first.**
Carriage (b) then reproduces carriage (a) exactly: identical verdicts in every configuration
run, and identical step counts too on the KEM branch, under `-D=RealAEAD`, and in two of the
three DH sub-models. Only `dh2_no_es` differs, and only in how long the proof takes
(`agreement_meter_injective` 24 steps against 61), not in what it proves. Two round trips
cost nothing in security.

**Ordering 2 (`-D=ClientFirst`): the AARE carries no MAC_S, the client confirms first with
MAC_C, and the meter answers with MAC_S.** `agreement_meter_injective` is falsified in 14
steps while `agreement_meter_running` still verifies. That is not an attack. It is the Lowe
distinction appearing where the ordering puts it:

> When the client confirms first, the meter accepts an association whose client has only
> *started*, not accepted. The meter can be left holding a session the client never completes.
> With the meter confirming first, accept_C always precedes accept_S, and the meter's
> guarantee is the stronger one.

Ordering 2 is also slower for the thing being measured: the client cannot accept until msg4',
so the first protected GET costs 2.5 round trips against 2. **Q7 closes in favour of the
ordering 5.2 already specifies**, now for a reason rather than a preference. The falsification
is reproducible as `b_kem_clientfirst`, and it survives `-D=MalBind` unchanged, so it is a
property of the ordering and not of the KEM.

Carriage (b) introduces one thing carriage (a) does not have: the client commits Q_C, ct_S
and epk_e before it has seen anything from the meter. The model says that costs nothing here
-- ct_S is encapsulated to a provisioned ek_S named by kid_S, so a replay to another meter
fails at decapsulation, and the meter's fresh N_S and q_S keep each session's TH2 distinct.
The retry hint of spec 10.4, which is the part of carriage (b) that really does add an
unauthenticated input, is profile negotiation and stays in M2.

### 11. The DH branch carries the protected exchange too, and Z_se carries G7

Section 2 established that the three-value DH branch is out of reach but that `dh2_no_ecdh`
settles it, because handing the adversary one more secret only strengthens it. That argument
still works now that the models are bigger, and the runs are no slower than before:

| Model | Live ECDH | wall | peak RSS | Outcome |
|---|---|---:|---:|---|
| `a_dh2_no_ecdh` | 2 | 244 s | 0.6 GB | **11/11 verified** |
| `b_dh2_no_ecdh` | 2 | 148 s | 0.7 GB | **11/11 verified**, same step counts as (a) |
| `b_dh2_no_ecdh -D=ClientFirst` | 2 | 145 s | 0.5 GB | 10/11; `agreement_meter_injective` falsified at 13 steps |
| `a_dh2_no_es` | 2 | 82 s | 1.3 GB | 8/11; the client-side properties fall |
| `a_dh2_no_se` | 2 | 104 s | 2.1 GB | 8/11; meter-side agreement **and `request_authenticity`** fall |

So **G7 holds on both branches of the combiner**: on the KEM branch with every ECDH secret
public (section 8), and on the DH branch with every KEM secret public. It also holds under
`-D=RealAEAD`, where `value_secrecy` is a real confidentiality statement rather than a
tautology. That is the full hybrid claim for the first protected exchange.

Two things worth carrying into the paper.

**Z_se carries request authenticity, not just meter-side agreement.** Section 1a found that
Z_se (client-static x meter-ephemeral) is what gives the meter its agreement guarantee.
Publishing it now also falsifies `request_authenticity`, at 23 steps, in both carriages. The
reason is the one section 8 gives from the other direction: the meter's assurance that a
ded-get-request really came from its client is an assurance about K_ded, and K_ded needs
Z_se. The two results are the same fact seen from the handshake and from the data phase. A
profile that dropped Z_se would lose the first protected GET's authenticity along with
meter-side agreement, which makes it the one ECDH value that must never be negotiated away.

**The Q7 falsification is not an artefact of a single configuration.** Ordering 2 falsifies
`agreement_meter_injective` on the KEM branch (14 steps), on the KEM branch with the KEM
binding failure (14), under `-D=RealAEAD` (13) and on the DH sub-model (13), while
`agreement_meter_running` verifies in all four. The guarantee really does depend on the
message ordering and on nothing else.

## What M1 proper needs, in priority order

1. ~~A KEM theory permitting binding failures~~ **done** (`-D=MalBind`, section 6).
   Remaining: MAL-BIND-K-CT as a separate capability.
2. ~~Meter-side agreement lemmas~~ **done**, and the spike's prediction held: `dh2_no_se`
   now falsifies meter-side agreement, confirming Z_se carries it (section 1a).
3. ~~The first protected APDU~~ **done** (sections 8, 8a), which also answers the spec's open
   question Q2. It needed one lemma the M0 vocabulary did not have,
   `serve_only_when_associated`.
4. ~~Carriage (b)~~ **done** (section 10), which answers the spec's open question Q7.
   Remaining from this item: the Compact, Light and Static profiles.
5. Forward secrecy and KCI, which need a finer compromise model than the four reveals. This is
   the next one worth doing: it is also the only thing that would give Z_ecdh something to
   carry, since section 1a shows it currently carries neither authentication property.
6. Key-confirmation erasure (spec 12.3).
7. Re-run the M0 variants with a decryption equation, for the reason in section 9.

Negotiation and downgrade stay in M2, the retry hint of spec 10.4 with them.

## Method notes worth keeping

- **Always cap the heap** (`+RTS -M8G -RTS`). M0 lost a session to an OOM kill.
- **Weakened models are for positive results.** Record for every variant which secrets were
  handed to the adversary, and never read a falsification in one as an attack on Q-HLS.
- **State compromise escapes in terms of the provisioned peer**, never an identity taken from
  a message. Keying them on a received title makes a lemma falsifiable for free; that cost a
  debugging cycle here and the same shape of error nearly went unnoticed in M0.
- **Run controls.** A model that verifies everything quickly should be mutated to check it can
  still fail. One of the two controls here found a real limitation of the KEM encoding.
