# The Q-HLS key-combiner theorem (C3)

Written reduction proof for the Q-HLS key schedule. Scope: pen-and-paper, no
machine-checked proof.

Status: **draft 1, 17 Dec 2026.** Proof complete. Both citation checks are done — see
*Citation check completed* at the end — leaving §8 items 3 and 4 open: the multi-session
statement and the standard-model treatment.

---

## 1. Why this document exists

Every M1 result is proved in a *weakened sub-model*. The Tamarin "KEM branch" replaces all
three ECDH secrets with public constants; the "DH branch" replaces the KEM secrets with
public constants. By the soundness rule used throughout M1 — handing the adversary a secret
only strengthens it, so a verified all-traces property transfers upward — each branch result
reads:

> Q-HLS is secure **even if the adversary knows every secret of the other branch**.

That is already a combiner-shaped statement, and it is what licenses "secure if at least one
branch is good" at the symbolic level. What it does not give is the computational half: that
the derived keys are *indistinguishable from random* when at least one branch is good, with
concrete bounds. That is this theorem.

G4 now depends on this twice over (`formal/m1/README.md` §9a): forward secrecy and KCI
resistance are established once through the KEM branch with every ECDH value public, and once
through the DH sub-models with every KEM value public. Without the combiner argument, those
are two separate conditional statements rather than one unconditional one.

## 2. The construction

From spec §8. IKM is a concatenation of 32-byte values in fixed order; the profile is bound
in TH2, so no length prefixes are needed.

| Profile | IKM | n |
|---|---|---|
| Standard, Compact, Light | `Z_ecdh ‖ Z_es ‖ Z_se ‖ K_S ‖ K_C ‖ K_e` (192 B) | 6 |
| Static | `Z_ecdh ‖ Z_es ‖ Z_se ‖ K_S ‖ K_C` (160 B) | 5 |

```
PRK = HKDF-Extract(salt = TH2, IKM) = HMAC(TH2, IKM)
```

and every session key is `HKDF-Expand(PRK, label, 32)`.

Write `Z_1 ‖ … ‖ Z_n` for the components and `W(TH2, Z_1, …, Z_n) := HMAC(TH2, Z_1‖…‖Z_n)`.

**Note on the argument order.** HKDF-Extract puts the *salt* in HMAC's key slot and the
secret IKM in its *message* slot. A standard-model proof would therefore need HMAC to be a
dual-PRF (secure when keyed by its second argument). We do not take that route: §3 models
HMAC as a random oracle, where the issue does not arise. This is worth stating explicitly in
the paper, because a reader who expects the TLS 1.3 dual-PRF argument will look for it.

## 3. Model and assumptions

**A1 (ROM).** `HMAC` is modelled as a random oracle `H : {0,1}* → {0,1}^256`, queried by the
adversary at most `q_H` times. Classical oracle access only; see §7.

**A2 (KEM).** Each KEM branch instantiates ML-KEM at the profile's parameter set, with
IND-CCA advantage `Adv^cca_KEM(·)` and correctness error `δ`.

**A3 (ECDH).** The group is NIST P-256. For a *passive* branch adversary we assume CDH; for
an adversary that chooses the peer's share — which Q-HLS permits — we
assume **gap-CDH**, i.e. CDH in the presence of a DDH oracle. The gap assumption is needed
for a reduction that must recognise a correct candidate `Z` among the adversary's hash
queries; see the proof of Lemma 2.

**A4 (transcript binding).** TH2 covers both system titles, both nonces, the selected
profile, both ECDH shares, the bundle hashes `h_S` and `h_C`, and every KEM ciphertext and
ephemeral public key (spec §7, tags T00–T10).

## 4. Definition: split-key PRF

`W` is an **n-split-key PRF** if, for every `i ∈ {1,…,n}`, `W` is a secure PRF when `Z_i` is
uniform and secret and the adversary chooses every other `Z_j` and the salt.

This is the Giacon–Heuer–Poettering abstraction, and it is exactly the property a combiner
needs: security survives as long as *one* argument is good.

**Lemma 1 (hash-everything is a split-key PRF in the ROM).**
Under A1, `W(TH2, Z_1,…,Z_n) = H(TH2 ‖ Z_1 ‖ … ‖ Z_n)` is an n-split-key PRF, and for any
adversary making `q_H` oracle queries and any index `i`,

```
Adv^spkprf_{W,i}(A) ≤ q_H · max_x Pr[Z_i = x]
```

*Proof.* `H`'s output on a point never queried is uniform and independent of the adversary's
view. The adversary's view therefore depends on `PRK` only if it queries `H` at the exact
point `TH2 ‖ Z_1 ‖ … ‖ Z_n`, which contains `Z_i` in full. Each of the `q_H` queries matches
with probability at most `max_x Pr[Z_i = x]`. A union bound gives the claim. ∎

The content of Lemma 1 is entirely that **the whole of every component is inside one oracle
call**. Q-HLS satisfies this by construction: one `HKDF-Extract` over all of IKM. A design
that XOR-ed components before hashing would not — GHP show the XOR variant is insecure for
some PRFs, because linearity enables related-key attacks. This is the reason spec §8 hashes
rather than XORs, and the reason that choice must not be "optimised" later.

## 5. Theorem (combiner security)

**Theorem 1.** Let `n` be the profile's component count. Under A1–A4, for any adversary `A`
against the pseudorandomness of `PRK` in a single Q-HLS session making `q_H` random-oracle
queries, and for **any single index `i`** of the adversary's choosing:

* if `i` is a KEM component (`K_S`, `K_C` or `K_e`):

```
Adv^prk(A) ≤ 2 · ( Adv^cca_KEM(B) + q_H / 2^256 + δ )
```

* if `i` is an ECDH component (`Z_ecdh`, `Z_es` or `Z_se`):

```
Adv^prk(A) ≤ q_H · Adv^gap-CDH(B')
```

where `B`, `B'` run in time close to that of `A`. In words: **`PRK` is pseudorandom as soon
as one component is, whichever one that is, and whatever the adversary knows about the
other five.**

### Proof

*Game 0.* The real game: `PRK = H(TH2 ‖ Z_1 ‖ … ‖ Z_n)`.

*Game 1.* Identical, except `PRK` is drawn uniformly at random, and the oracle is patched to
return that value should `H` ever be queried at `TH2 ‖ Z_1 ‖ … ‖ Z_n`. Games 0 and 1 are
identical unless the adversary makes that query; call the event `Q`. So
`|Pr[G_0] − Pr[G_1]| ≤ Pr[Q]`, and `Pr[G_1] = 1/2`. It remains to bound `Pr[Q]`.

**Lemma 2 (bounding `Q` on a KEM component).** Suppose `i` indexes a KEM component with
ciphertext `ct_i`. Build `B` against IND-CCA: `B` receives `(pk*, ct*, K_b)` where `K_b` is
either the real encapsulated key or uniform. `B` runs `A`, playing the Q-HLS session with
`pk*` in place of the honest party's public key and `ct*` in place of `ct_i`, generating
every other component itself (so it knows `Z_j` for all `j ≠ i`). `B` watches `A`'s oracle
queries for one of the form `TH2 ‖ Z_1 ‖ … ‖ Z_n` whose `i`-th block equals `K_b`; since `B`
knows every other block and TH2, recognising such a query is a string comparison. If one
occurs, `B` outputs "real", else "random".

If `K_b` is real, `B` simulates Game 0 exactly and `Q` is precisely the event that `B`
outputs "real". If `K_b` is uniform and independent, `A` can produce it in a query only by
chance: at most `q_H / 2^256`. Decapsulation queries `A` makes on other ciphertexts are
answered with `B`'s own decapsulation oracle, which is legitimate as `ct* ` is excluded.
Correctness error contributes `δ`. Hence `Pr[Q] ≤ Adv^cca_KEM(B) + q_H/2^256 + δ`. The
factor 2 in the theorem accounts for the standard guessing step that reduces
distinguishing-with-advantage to the one-sided event. ∎

**Lemma 3 (bounding `Q` on an ECDH component).** Suppose `i` indexes an ECDH component, say
`Z_es = g^{xy}` with `g^x` the honest ephemeral and `g^y` the peer's static share. Build `B'`
against gap-CDH: on challenge `(g^x, g^y)`, `B'` embeds `g^x` as the honest share, runs `A`,
and inspects each oracle query's `i`-th block, testing with the DDH oracle whether it equals
`g^{xy}`. On success `B'` outputs that block. Each query is correct with the probability that
it is the right one, so `Pr[Q] ≤ q_H · Adv^gap-CDH(B')`.

The DDH oracle is what makes this work and is why A3 assumes *gap*-CDH rather than plain CDH:
when the adversary supplies the peer's share, `B'` cannot otherwise recognise a correct
candidate. Against a strictly passive adversary the DDH oracle is unnecessary and plain CDH
suffices, which is the weaker of the two assumptions. ∎

Combining Game 0 → Game 1 with Lemma 2 or Lemma 3 gives Theorem 1. ∎

**Corollary (key separation).** Each of `K_fin_S`, `K_fin_C`, `K_ded`, `AK_sess` and `K_exp`
is `HKDF-Expand(PRK, label, 32)` with a distinct label. Given `PRK` pseudorandom by Theorem 1
and HKDF-Expand a PRF, the five are jointly indistinguishable from independent uniform keys.
This is what spec §8's role separation (SP 800-227 RS9) buys and what the Tamarin models
assume when they treat the five as unrelated.

## 6. How this joins the symbolic results

The two halves compose as follows, and the paper should state it in exactly this order:

1. **Tamarin, per branch.** Authentication, agreement, G6, G7, forward secrecy and KCI are
   verified in a model where every secret of the *other* branch is public. By the soundness
   rule, each result transfers to the full protocol as a conditional: "holds if this branch
   is good".
2. **Theorem 1, computational.** The key schedule is a split-key PRF combiner: the derived
   keys are pseudorandom if *any* component is good, with the bounds above.
3. **Conclusion.** Q-HLS retains its properties as long as at least one of ML-KEM and P-256
   is unbroken — which is the entire point of a hybrid, now argued rather than assumed.

Note the division of labour, which must not be blurred: Theorem 1 says nothing about
authentication, KCI, confirmation or forward secrecy. Those are symbolic results. Theorem 1
is only about key indistinguishability.

## 7. Scope and what is not claimed

* **Classical ROM only.** A1 gives the adversary classical oracle access. No QROM claim is
  made. A quantum adversary with superposition access to the hash
  is out of scope; this matters for HNDL framing and should be stated in the paper's threat
  model, not buried.
* **Single session.** Theorem 1 is stated for one session. Multi-session follows by a hybrid
  argument over sessions at a factor of the session count; the stage-preserving structure
  needed for the HNDL setting follows Bindel et al. and is sketched, not proved, here.
* **No AKE theorem.** The full computational AKE argument follows the KEMTLS-PDK proof
  structure informally. The scope stands: no machine-checked proof.
* **Does not cover the spec §10.4 retry hint**, which is unauthenticated and belongs to M2.
* **Assumes honest provisioning**, as G6 does: every key encapsulated to is provisioned or
  self-generated (spec §7, corrected 17 Dec 2026).

## 8. Open items

Items 1 and 2 were raised as checks and have since been carried out; they are kept here so
the record shows what was in doubt and how it was settled. Items 3 and 4 are still open.

1. **Resolved, 17 Dec 2026 — the GHP citation.** The split-key PRF framing was confirmed
   against Giacon–Heuer–Poettering from the start, but the theorem and lemma numbers quoted
   in early notes were not. They are now checked against ePrint 2018/024: Lemma 1 here is
   their Lemma 6 with their Example 3, restated with our instantiation, as *Citation check
   completed* sets out below. The proof above is self-contained and does not depend on the
   numbering.
2. **Resolved, 17 Dec 2026 — the Bindel et al. citation** for the stage-preserving / HNDL
   claim in §7 (PQCrypto 2019, hybrid KEMs and AKE). The verified full tag is recorded
   below, with the caveat that the ePrint version is a major revision of the proceedings
   version and the two are not interchangeable.
3. Decide whether to state the multi-session hybrid properly or to keep the theorem
   scoped to one session, as it is here.
4. Consider adding the Millerjord–Stebila–Steckel standard-model split-key PRF construction
   as a comparison point; it would let a future version drop the ROM, at a cost in
   concreteness.

**Verified full tags (17 Dec 2026, checked against the IACR ePrint and Springer records):**

1. Nina Bindel, Jacqueline Brendel, Marc Fischlin, Brian Goncalves, Douglas Stebila.
   "Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange." PQCrypto 2019,
   LNCS 11505, pp. 206-226, Springer. DOI 10.1007/978-3-030-25510-7_12. ePrint 2018/903.
   **Caveat: the ePrint version is a MAJOR REVISION of the proceedings version (last revised
   2019-10-21). They are not interchangeable -- cite whichever version is actually checked,
   and check our section 4/5 claims against that same text.**

2. Federico Giacon, Felix Heuer, Bertram Poettering. "KEM Combiners." PKC 2018,
   LNCS 10769, pp. 190-218, Springer. DOI 10.1007/978-3-319-76578-5_7. ePrint 2018/024.

---

## Citation check completed, 17 Dec 2026

Both references were read against the primary sources in `IACR_eprint/`. They are no longer
"attributed, unverified".

**Lemma 1 is confirmed, and is not ours.** It is exactly Giacon-Heuer-Poettering Lemma 6
combined with their Example 3. Their Lemma 6: for a key-mixing function `g` that is
`eps`-almost uniform and a hash `H` modelled as a random oracle, `H o g` is a split-key PRF with
`Adv^pr_i(A) <= q_H * eps`. Their Example 3 is concatenation, `g(k_1..k_n) = k_1 || ... || k_n`,
which they show is `1/|K|`-almost uniform. Their definition of `eps`-almost uniform --
`Pr[g(k_1..k_n) = k] <= eps` over a uniform `k_i`, for every fixed choice of the others -- is
the same quantity this document wrote as `max_x Pr[Z_i = x]`. The bound matches. Section 4 is
therefore restated as a citation with our instantiation, not as an original lemma.

**The XOR claim was too strong, and is corrected.** GHP prove three separate things:
their Lemma 1, XOR retains CPA security; their Lemma 3, XOR-then-PRF does *not* retain CCA
security in the standard model, because the linearity of XOR permits a related-key attack on a
specifically constructed PRF; and -- in footnote 5, with Lemma 6 and Example 1 -- that if the
function is a random oracle, and so free of related-key structure, **the XOR core function does
yield a secure CCA combiner**. `g_XOR` is `1/|K|`-almost uniform just as concatenation is.

Under assumption A1 of this document, which models the hash as a random oracle, XOR-combining
would therefore be provably secure too. The honest justification for concatenation is not that
XOR is unsafe but that XOR's security rests entirely on the random-oracle assumption, while
concatenation carries no known standard-model counterexample. Corrected in the paper at
sections 2.6, 6.5 and 8.4; sections 7.8 and 5 below were already hedged correctly ("insecure
for some PRFs") and needed no change.

**Bindel et al. strengthens the construction rather than merely supporting it.** They record
that Bellare and Lysyanskaya (BL15) give a generic validation of the dual-PRF assumption for
HMAC, and therefore for HKDF. That is the right citation for this construction's placement of
the secret material in HMAC's *message* slot with the transcript hash as the key: a dual PRF
is a PRF when either argument is random, which is what the placement needs. This is a better
support for section 2 than the random-oracle argument alone, and should be added there.

They also show the naive `dPRF(k_1, k_2)` is insufficient without binding the ciphertexts,
because an adversary may re-encapsulate the same key under a different ciphertext. Q-HLS binds
every ciphertext (T0D, T0E, T0F, T10) through the TH2 salt, so the objection does not apply --
and their reasoning is the external support for assumption A4.

**Still open from section 8:** the multi-session statement and the standard-model treatment.
The two citation items are closed.
