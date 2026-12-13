# Gate 0 — pre-registration & the anti-vacuum ladder

**Status:** pre-registration, written *before* building more so the bar is fixed in advance and
cannot drift to fit a result. Nothing here is a validated claim. **Updated 2026-12-06 for v0.2:**
the status column reflects v0.2; the bar itself is unchanged.

The governing question, up front:

> **Are we testing this, or just winning in a vacuum we control?**

Our in-house v0.1 battery passed 11/11. That proved almost nothing on its own, because **we wrote
both the protocol and the attacks** — and three AI-assistant reviewers then found real holes in
it (`docs/TRIAGE-2026-12-06.md`). A passing test you authored proves the pipeline does what you
intended — not that the threat model is complete, not that the construction is secure, not that it
beats what already exists. Escaping that vacuum is the whole job. Here is how, rung by rung.

## The anti-vacuum ladder

Each rung removes one degree of freedom we currently control. We do not get to claim a property
until the rung that tests it has been climbed.

| Rung | What it removes | Mechanism | Status |
|---|---|---|---|
| **L0** | nothing — we chose protocol, attacks, and bar | hand-written cases (`test/smoke.mjs`, `test/adversarial.mjs`, `test/regressions.mjs`, `test/seal-test.mjs`) | ✅ v0.1 11/11 + 5/5; ✅ v0.2 re-done against the finding ids F01–F16 and R1–R22 (three N/A) (numbers in THESIS.md §6) — proves intent only |
| **L1** | we chose the *inputs* | seeded mutation + honest-flow fuzz (`test/fuzz.mjs`): random logs, mutations, cap-graphs, witness outages/restarts; invariants always hold / violations always caught | ✅ v0.2 (iterations and seed in THESIS.md §6); more seeds and longer runs welcome |
| **L2** | we chose the *attacks* | model-check the epoch / witness state machines (TLA+ / Alloy): let the machine search for an accepted-but-illegal trace we didn't imagine | ⏳ |
| **L3** | we're grading only ourselves | **differential** test against existing tools (sigstore/Rekor; biscuit/macaroon tokens; SPIFFE/SPIRE; a naive hybrid). Report what they miss that we catch — and, honestly, what they already catch | ◐ `test/differential.mjs` computes PCMC vs baseline *designs* re-implemented in-file (PCMC row computed, never asserted); NOT yet vs deployed tools — still decides novelty |
| **L4** | we chose the *adversary* | cross-AI replication + public break-it challenge (`challenge/`) | ◐ round 1 done on v0.1: two of three AI assistants reproduced it by executing code written from the text, the third (static, nothing executed) judged it reproducible from the text, AND all three found the holes (the best outcome a replication can have); round 2 (v0.2 + byte vectors) requested in THESIS.md, not completed; an in-house, AI-agent red team ran against the v0.2 implementation (THESIS.md §6); public challenge opened 2026-12-13; no scored results yet |
| **L5** | the "attacks we imagined" gap, for core properties | **formal proof** of the load-bearing invariants (epoch state machine §2.6, detector soundness §3.4, attenuation §4.4, tail coverage) — ship the proof, not the confidence | ⏳ |
| **L6** | synthetic materiality & viability | run on a **real multi-agent workload**: does it catch real misbehavior, and what is the PQC-anchor cost at realistic scale? | ⏳ |
| **L7** | our judgment entirely | external **cryptanalysis / standards** exposure (IETF, applied cryptographers) | ⏳ |

**What "surviving the challenge" does and does not prove.** It is *evidence*, not a proof. A
surviving comp shows resistance **to the people who tried, under the rules we set, at these
parameters** — nothing more. The RSA factoring challenges were evidence under stated key sizes, not
theorems. The failure mode to guard (**the more entrants, the likelier a
break lands on the harness**) is that with thousands of entrants, someone cracks the *harness* (a scorer
edge case) rather than the *protocol*. Mitigations are pre-registered below and in
`docs/V0.2-DESIGN.md` §6.

## Per-direction pre-registration

The program is 5 constructions. Each must pass its own Gate 0 (slack + threat + kill) before it
earns build effort. **Honest status after round 1: all three reviewers and we agree the PCMC
composite is an integration profile** (KERI pre-rotation and duplicity detection; C2SP/Agent Record
stateful witnesses; PQ-Agentic JCS-prefixed hybrid signatures; UCAN/biscuit attenuation; HPKE/X-Wing
combiners). #4 (verifiable inference) is the richer direction and is not built here.

### D1 — Crypto-agile anchored transparency log  *(built, = PCMC spine)*
- **Slack / best existing:** Certificate Transparency, sigstore/**Rekor**, KERI. Headroom = (a) PQC anchoring with pre-rotation, (b) the typed-authority + equivocation-attribution composition in one agent-coordination substrate.
- **Threat:** HNDL; stolen per-entry key; uncovered tail; rollback to an earlier anchor (R1, found by all three reviewers).
- **Falsifiable hypothesis:** cheap-per-entry + periodic PQC anchor gives PQC non-repudiation at ≤ ~1/10 the size of per-entry PQC **and** supports key rotation without re-signing history.
- **Metric / kill:** if Rekor (+ a PQC profile) or KERI already provides every property our battery tests, D1 is integration, not research — **downgrade to "profile + test battery," or drop.** L3 vs deployed tools decides this; the design-level answer is already "integration".

### D2 — Forward-secure run keys
- **Slack:** forward-secure signatures & key erasure are well studied; KERI pre-rotation is the direct ancestor of §2.6. Headroom thin.
- **Hypothesis:** per-epoch keys with a commitment pinned to the closing anchor bound a compromise so epoch e+1 cannot rewrite history at or before epoch e's closing anchor (v0.2 §2.6; the v0.2 draft's version of this claim was FALSE until the design review — D1).
- **Kill:** if cost > Nx with no gain over "fresh key per run + pinning," use the known technique, contribute only the integration.

### D3 — Committing hybrid signatures
- **Slack:** IETF/NIST hybrid-combiner drafts exist. Our contribution is likely the **adversarial test battery**, not a scheme.
- **Hypothesis:** binding algSet + both public keys in one signed committing object makes strip/downgrade/confusion all reject.
- **Kill:** if a standardized combiner covers it, ship the battery and say so.

### D4 — Verifiable inference / certified decisions  *(richer direction; scoped and set aside — not built here)*
- Certified inference bound to typed authority. Out of scope for this repository: not built and not claimed here.

### D5 — Accountable (witness-cosigned) coordination receipts  *(built, = PCMC anchors)*
- **Slack:** CT gossip/witnessing, C2SP tlog-witness, Byzantine accountability. Headroom = low-latency attribution for agent coordination.
- **Hypothesis:** k-of-n stateful witness cosigning with `2k > n` makes coordinator equivocation preventable against honest witnesses and attributable against compromised ones (v0.2 §3.5) without a quorum per op.
- **Kill:** if witness latency destroys throughput at realistic scale, or plain head-pinning covers the threat model.

## Challenge integrity (pre-registered, v0.2)

- **Pins are fixed.** The scorer reads public keys and legit records only from the digest-pinned
  `challenge/target.json` (`TARGET_SHA256` in `check-break.mjs`); a submission can never supply its
  own keys or records as "legit".
- **A break is `the verifier accepts what the signers did not sign`**, with no secret key; or an
  undetected / falsely attributed equivocation; or recovery of the sealed secret. Outcome classes and
  the exact scoring algorithm: `docs/V0.2-DESIGN.md` §6.3. Novelty is decided on stored
  `(type, bodyJson)` strings, never on parsed values. Attribution submissions may use only published
  honest records.
- **Harness vs protocol.** The scorer never throws (exceptions are `malformed`, which is neither a
  break nor a survival). `selftest-scorer.mjs` carries a positive and a negative control for every
  outcome, injecting deliberately broken verifiers where a positive is impossible with correct code.
  A scorer edge case is a harness bug, fixed and disclosed as an erratum; it counts as neither
  breaking PCMC nor PCMC surviving. Both are logged publicly.
- **Zero-key reachability is stated up front:** with `knownHead` pinned, only `forgery`,
  `equivocation`, `false-attribution` and `seal-recovery` are live; `rollback`, `downgrade`,
  `escalation`, `revocation` are standing verifier-soundness regressions kept so a future bug gets a
  name instead of a silent "none".
- **Handing over a signing key is theft, not a break.**

## Decision after Gate 0 (updated 2026-12-06)

Order: **L1 (done) → cross-AI round 2 on v0.2 (this handoff) → an insider red-team
with a sealed target and no keys → L3 vs deployed tools → L4 public challenge**. L3 against real
tools is still the make-or-break for any claim beyond "integration profile": if existing tools
already do all of this, the honest outcome is to narrow the claim to D4 (verifiable inference) +
the profile, and say so — not to ship a challenge for a problem already solved.

**Update 2026-12-13:** the public challenge was opened on 2026-12-13, ahead of the order above. Steps
of that order not completed at opening, and still outstanding: cross-AI round 2 on v0.2, the insider
red team against a sealed target, and L3 against deployed tools. This is a deviation from the
pre-registered order and is recorded as one. No claim changes: L3 against deployed tools still
decides anything beyond "integration profile", and the challenge has no scored results yet.

Also edited for publication on 2026-12-13, with no change to any bar: the D4 pre-registration detail was
removed (D4 is out of scope for this repository), the D5 kill criterion was reworded without changing its
meaning, and internal references were removed from the L5 and L4 rows.
