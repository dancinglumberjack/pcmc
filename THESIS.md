---
title: "PCMC — Proof-Carrying Mesh Coordination: replication handoff, round 2 (v0.2)"
subtitle: "A PQC-anchored, authority-separated, equivocation-attributable coordination protocol (+ a hybrid PQC seal) — an integration profile of standard primitives, with exact wire constants, cross-language vectors, a finding-mapped test battery and a scored break-it challenge"
version: "0.2 — hardened after three AI-assistant reviews; NOT peer reviewed"
date: "2026-12-06"
status: "Proposed; no novelty or security claim beyond docs/V0.2-DESIGN.md §7"
intended_audience: "Anyone: human or AI reviewers, for independent re-implementation, byte-level cross-verification and critique"
normative_spec: "docs/V0.2-DESIGN.md (this document is the narrative; where they differ the spec wins)"
---

# PCMC v0.2 — replication handoff, round 2

> **Historical record.** Written 2026-12-06 as the round-2 handoff to the reviewers of v0.1; wording
> and status lines were corrected for publication on 2026-12-13. Public participants: start at
> `README.md` and `RED-TEAM-BRIEF.md`.

## Purpose of this document

Round 1 (v0.1, THESIS SHA-256 `a2901ce2688a8e79d5927b8d4f085b4617436f006a93efafc81aaeca7ae4940d`)
asked three AI assistants, prompted by the maintainers with the v0.1 THESIS text (GPT; Gemini;
Antigravity; the last two are both Google products; model versions not recorded), to re-implement
the protocol from the text, run the battery, proof-read the claims and try to break the challenge.
No vendor reviewed, endorsed or sponsored this work. Two of the three reproduced the 11/11
coordination and 5/5 seal cases by executing code; the third (Gemini, static, nothing executed)
judged the cases reproducible from the text; all three then found real holes. This round asks you to do it
again against the hardened v0.2, with one addition: **byte-level cross-verification** through
`test/vectors/`, so "reproduced" means your bytes equal ours, not just your PASS/FAIL table.

We are asking you to:

1. **Re-implement** `docs/V0.2-DESIGN.md` §1–§5 from the spec alone, in any language, and run
   `test/check-vectors`-equivalent checks over `test/vectors/` (§7 below).
2. **Run** the logical cases of §6 below against your implementation and report PASS/FAIL.
3. **Attack** the v0.2 challenge (`challenge/`) with no secret key.
4. **Proof-read** the properties in §5 and the residuals/non-claims in `docs/V0.2-DESIGN.md` §7
   for overreach.

> **Honesty contract.** PCMC introduces **no new cryptographic primitive**. It is a composition of
> standardized primitives, and every mechanism has prior art (§10). A passing battery proves
> the implementation handles the cases written down — it does **not** prove the threat model is
> complete or the construction secure. "L0 passing proves the pipeline, not the materiality."

---

## 0. What happened between v0.1 and v0.2 (the record)

1. **Three AI-assistant reviews of v0.1** (Gemini static; GPT executed, with Node↔Python interop;
   Antigravity executed). Copies, reproduced, abridged where marked: `docs/reviews/`. Convergent verdicts: reproducible from
   the text; an integration, not a new primitive; and a list of concrete holes.
2. **Triage against our actual code** (`docs/TRIAGE-2026-12-06.md`): 16 findings F01–F16.
   Reproduced with zero keys: F01 rollback to an earlier anchor, F02 prefix acceptance, F07 empty
   log, F13 base64 malleability, F16 false attribution of a shared witness. Reproduced with a key:
   F04, F05, F06, F14, F15. Reproduced as replication/API hazards (zero-key not applicable): F08, F09.
   Not reproduced (the code refused the probes as first run; spec §0.1 notes one later probe that it
   did not refuse): F10, F11, F12. Spec-wording only: F03. By the triage's summary, no finding flipped a pre-registered win on the committed v0.1
   challenge target — by accident of where the REVOKE sat, not by design (spec §0.6, E10, says what this
   repository can and cannot confirm of that statement).
3. **A v0.2 design draft**, then an **adversarial three-lens design review** before implementation
   (protocol/cryptography; authorization semantics; cross-language replication and harness): 19
   blocking items D1–D19, e.g. the first draft's forward-security claim was false (the epoch
   transition was not pinned to the committing anchor), `currentEpoch` equality broke liveness,
   witnesses had no catch-up and verified no signatures, GRANT signatures bound no log, four of nine
   preimages still required re-canonicalization, and the sender-signed seal was re-signable.
   Every item and the decision taken is in `docs/V0.2-DESIGN.md` §0.2 and §9.
4. **v0.2 implemented**, then an **in-house, AI-agent ten-lens red team against the implementation**
   (run by the maintainers; 89 agents: attack scripts per lens, adversarial re-verification of every finding, two coverage
   critics checking the v0.1 findings and the three reviews): 28 confirmed and 21 contested findings,
   every one re-executed against the shipped code and FIXED, superseded by the design, accepted by
   design, or recorded as a residual — the full table is `docs/V0.2-DESIGN.md` §0.3. The ones worth
   knowing about: a small-order Ed25519 public key made the all-zero signature verify for a quarter of
   all messages (keyless forgery under a malformed pin — keys are now validated); trust-on-first-use at
   witnesses let a zero-key squatter lock the honest node out for ever (TOFU is now off by default);
   the strict-base64 regex overflowed the stack on multi-megabyte input (verifiers threw; now a linear
   scan); the detector hid a parallel anchor chain when handed the honest log (now monotone); an
   epoch could "rotate" onto the same key (now refused). Then: an end-to-end battery, finding-indexed
   regressions, red-team follow-up guards, fuzzing, a computed differential matrix, cross-language
   vectors and a scorer self-test, each file written and then critiqued by agents separate from the
   implementing agent under the rule "a check that exposes a defect stays failing" — which found four more
   defects in the v0.2 code (a node that silently dropped its append policy under invalid pins, a 955-byte
   aad limit inherited from Node's HKDF, a witness that refused key reuse only for its current key, and
   lone surrogates accepted as canonical), all fixed before this handoff: `docs/V0.2-DESIGN.md` §0.4
   (numbers in §6).

---

## 1. The claim, stated precisely

**Claim (bounded, conditional).** Under the model of `docs/V0.2-DESIGN.md` §7 — a verifier that
pins the epoch-1 key, the node key, the trust root, agent keys and `k` of `n` witness keys with
`2k > n`, and persists `knownHead`/`minEpoch`; witnesses that are stateful, authenticated, durable
and configured with each log's origin keys (`trustOrigin`; trust-on-first-use is off) — the
composition gives:

- an append-only, hash-chained log of **typed** records with per-entry Ed25519 authenticity;
- periodic **post-quantum** non-repudiation via ML-DSA-65 anchors cosigned by a witness quorum,
  chained from genesis, with **rotation commitments** that bound a key compromise to the epochs at
  or after the compromised one;
- **authority separated from inference**: authority is a pure function of signed GRANT/REVOKE
  records and pins; a CLAIM can neither add nor remove it; the coordinator alone cannot mint it;
- **equivocation is detectable and attributable** to the coordinator and to each double-signing
  witness, with a detector that never accuses on incomplete evidence;
- a **hybrid seal** (ML-KEM-768 + X25519, HKDF, AES-256-GCM) that is recipient-confidential and
  integrity-protected, and sender-authenticated when used that way, failing closed both ways.

**We do NOT claim:** novelty beyond integration (§10); "unhackable"; primitive security (it rests on
the public cryptanalytic literature and the standards bodies (NIST, IETF), not on us); liveness or freshness beyond the verifier's own persisted state; a
complete threat model; forward secrecy for the recipient's long-term seal key; key history for
agents; any performance result. The full residual and non-claim list is `docs/V0.2-DESIGN.md` §7.

---

## 2. Threat grounding

Unchanged from v0.1; background only, in `docs/THREATS.md` (its sources are secondary and unverified,
and no PCMC claim depends on its figures): quantum breaks signatures
(NIST IR 8547 deprecation after 2030, disallowed after 2035; federal signature deadline 2031-12-31);
autonomous agents hide who is behind an attack; agent-to-agent trust is unstandardized and
classical. The gap PCMC targets is the composition: PQC-anchored + authority-separated +
attribution-capable coordination in one substrate. Whether that composition is already covered by
existing tools is the L3 question (§9) — the reviews' prior-art list (§10) says most ingredients are.

---

## 3. Primitives and wire constants

`docs/V0.2-DESIGN.md` §1 is normative. The facts a re-implementer most often gets wrong:

- Canonical JSON = RFC 8785 (JCS). **Every signed or hashed byte string is stored on the wire or is a
  fixed literal**; verifiers never re-serialize to check a signature. Signed bytes are accepted only if
  they are byte-for-byte their own JCS (rejects duplicate keys, `1.0`, `1e0`, `-0`, whitespace).
- Strict base64 (standard alphabet, padded, canonical re-encoding, at most 2^24 characters, decoded by
  a linear scan — never a regex). **All keys and signatures are RAW bytes**, not SPKI/DER: Ed25519
  32/64, ML-DSA-65 1952/3309, ML-KEM-768 1184/1088, X25519 32.
- Ed25519 PUBLIC keys must decode per RFC 8032 (canonical, on the curve) and must NOT be of small
  order; a verifier that skips this accepts the all-zero signature for ~1/4 of all messages under such
  a key. Verifier work is bounded per field (`parseCanonical` ≤ 1,000,000 chars; an anchor carries at
  most `n` witness signatures, the first per id counts).
- Every JSON string (member name or value) inside a signed or hashed byte string MUST be well-formed
  Unicode: a lone surrogate, even written as a `\uXXXX` escape, has no UTF-8 form, makes the text
  non-canonical, and is refused (RFC 8785 §3.2.2.2). A string `aad` for the seal is held to the same
  rule (it is UTF-8 encoded into the key derivation).
- ML-DSA-65 = FIPS 204 pure mode, EMPTY context; domain separation is an ASCII tag prefix on every
  preimage (`PCMC/v2/entry|`, `PCMC/v2/anchor-ed|`, `PCMC/v2/next-epoch-key|`, …). Hedged or
  deterministic signing both verify.
- Genesis literals `GENESIS::<run>::<nodeId>` and `GENESIS-ANCHOR::<run>::<nodeId>`; lowercase hex.
- `epochPubs` keys are decimal strings `"1".."N"`; the epoch-1 key MUST be pinned.
- Seal AAD is a byte string the recipient supplies; it is never stored. The header literal
  `{"aead":"aes-256-gcm","kem":"ml-kem-768+x25519","v":2}` is a constant inside both the HKDF info
  and the AEAD AAD, together with the sender id.
- Reference implementation: Node v24, `@noble/post-quantum@0.7.1` + `node:crypto`.

---

## 4. The mechanisms (narrative; the spec has the rules)

**Log (§2.1).** `{ v:2, seq, run, node, type, bodyJson, prevHash, hashHex, edSig }`; `bodyJson` is the
record's canonical bytes; the hash covers run, node, prevHash, seq, type and bodyJson; the Ed25519
signature covers the tagged hash. Every entry is checked against the pins, from genesis.

**Anchors and epochs (§2.2–2.6).** An anchor is the node's ML-DSA-65 + Ed25519 signature over a
canonical committing object naming the algorithm set, both node keys, epoch, seq, head hash, the
previous anchor's hash and — only on the anchor that CLOSES an epoch — a commitment to the next
epoch's key. Witnesses cosign the same bytes. The anchor chain runs from genesis; after a closing
anchor the next anchor MUST be the next epoch under the committed key; a same-epoch anchor after a
commitment, an epoch started without one, or a key that does not match the commitment is rejected.
A commitment to, or a transition onto, a key the log already used is rejected (an epoch cannot advance
without a key change). The verifier keeps a monotone epoch floor (`minEpoch`) and the last head it
accepted (`knownHead`). Compromise bound: an adversary who holds none of the epoch keys 1..e (each must be erased at its rotation, spec §7.4) cannot alter history at or before the closing anchor of epoch e, whatever later
epoch keys, node key or witness keys they hold; after it they can, until the ratchet, a witness that remembers
the honest branch, or the detector catches it. (Sentence corrected on 2026-12-13: the earlier wording named
only epoch e's key, which was false for a holder of an earlier epoch key; spec §0.6 and §2.6.)

**Witnesses (§3).** A witness signature means "this anchor extends, in entries and in the anchor
chain, the last anchor I cosigned for this (run, nodeId), under the epoch rules, and the coordinator
signed it." Witnesses are stateful, verify every signature before changing state, catch up through
intermediate anchors, re-sign idempotently, join at genesis through the full history, and persist
before answering. A witness refuses a `(run, nodeId)` it holds no configured origin keys for
(`trustOrigin`); trust-on-first-use exists only as an explicit test option, because a first-comer
could otherwise bind the public names to its own keys and lock the honest node out. With `2k > n`,
two conflicting anchors cannot both reach an honest quorum; anchoring tolerates at most `n − k`
unavailable witnesses (a stated liveness bound, not a solved problem).

**Detector (§3.4).** Only node-signed anchors take part. Two anchors are inconsistent on same seq
with different content, or across seqs only when a verified log or a complete anchor chain proves
it. The coordinator is attributed for every inconsistent pair; a witness only when its signature is
on both. No verdict on missing evidence; evidence is monotone (more logs or anchors never remove a
verdict); anchors of other nodes are ignored under a node's pins.

**Authority (§4).** GRANT and REVOKE bodies carry their signed bytes (`grantJson`, `revokeJson`) and
bind `run` and `nodeId`. A GRANT not signed by its designated principal, or bound to another log, is
ignored; a signed GRANT that breaks a chain rule or shares its capId with another signed GRANT is
void with its descendants. Any well-formed REVOKE of this log revokes (set semantics); its signature
only attributes. Resources are segment paths; `team1` does not cover `team10`; `.`/`..` are rejected.
Queries bind the caller to the holder; signed requests carry a nonce (replay cache at the verifier)
and the head they were evaluated against. CLAIMs are ignored for every authority purpose
(differentially tested). An honest node refuses to append records the authorizer would ignore, void
or leave unattributed.

**Seal (§5).** ML-KEM-768 + fresh X25519 ephemeral; HKDF-SHA-256 with a fixed salt over both
shared secrets, the ciphertext, the ephemeral and both recipient keys; info = AAD = the tagged header
literal, the sender id and the caller's context bytes; AES-256-GCM with a 16-byte tag enforced.
Stripping and re-signing a sender-signed envelope as another sender yields an envelope that no
longer decrypts.

---

## 5. Properties, each conditional, each tied to tests

| # | property (conditional on §1's model) | mechanism | tested by |
|---|---|---|---|
| T1 | silent history edits are detected, no keys needed | SHA-256 chain over stored bytes + closed schemas | adversarial, regressions R9/R10/R12, fuzz (a), vectors mutations |
| T2 | an extension of accepted history made with a stolen node Ed25519 key alone is rejected by the verifier on the cases tested | tail coverage needs an epoch-key + witness-quorum anchor | adversarial, differential |
| T3 | an authentic prefix below the verifier's state is rejected | `knownHead` + `minEpoch` + anchor chain (residual: stateless verifiers) | adversarial, regressions R1/F01/F02 |
| T4 | stripping or downgrading the PQC protection is rejected by the verifier on the cases tested | exact `algSet`, pinned/committed epoch keys, both node signatures over one `cstr` | adversarial, challenge `downgrade` controls |
| T5 | revoked capabilities (and their descendants) do not authorize | REVOKE set semantics, every hop checked | adversarial, regressions R3/R16, differential |
| T6 | a child cannot exceed its parent; the coordinator cannot mint authority | key-bound hops, segment `covers`, duplicate voiding, log binding | adversarial, regressions R2/R15/R19, fuzz allow-set invariant |
| T7 | an inference can neither add nor remove authority | CLAIMs ignored for every purpose | regressions, differential (CLAIM-invariance) |
| T8 | equivocation is detectable, and attribution is designed to accuse only on positive evidence (spec §7.1 P8) | stateful witnesses, `2k > n`, detector on positive evidence only | adversarial, regressions R5/R7/R8/F16, detector vectors, challenge `false-attribution` controls |
| T9 | a compromise of epoch ≥ e+1 cannot rewrite history at or before the closing anchor of epoch e | rotation commitment pinned to the closing anchor, epoch-1 pin | smoke "REVIEW ATTACK", adversarial, regressions R6/R18 |
| T10 | sealed payloads are confidential and integrity-protected; sender auth fails closed | hybrid KEM, context in the key, 16-byte tag | seal battery, seal vectors, challenge `seal-recovery` |

Rows are numbered T1–T10 to keep them apart from the property ids P1–P10 of `docs/V0.2-DESIGN.md`
§7.1, which is a different list and the normative one; where a row here says more than §7 of the
spec, the spec wins and the row claims nothing beyond it.

---

## 6. Results on our box

Environment: Windows 11, Node v24.11.1, `@noble/post-quantum` 0.7.1 (pure JS), Python 3.12.6 +
`cryptography` 44.0.2 (no FIPS 203/204 Python library), x86-64.

From the runs of 2026-12-06 on the staged v0.2 tree (every number below was re-run in the repository before the tag):

- `test/smoke.mjs`: 64 checks, all PASS.
- `test/adversarial.mjs`: 186/186.
- `test/regressions.mjs`: 396 checks PASS across 35 ids with executable checks; 3 further ids are N/A with reasons (R11, R21, R22); 38 ids in all.
- `test/fuzz.mjs`: 1500 iterations at seed 20261206 (`node test/fuzz.mjs 20261206 1500`): 93/93 checks — 926 effective
  structural mutations, 525 seal mutations, 80 signed-request mutations, 38 random honest flows each paired with a
  forged-sibling-anchor positive control, 605 detector runs; 0 accepted mutations, 0 verifier exceptions, and every
  rejection carried the reason a check-order model of the verifiers (808 cases) or of `open()` (509 cases) predicted.
- `test/differential.mjs`: 122/122 checks; the PCMC column rejects or detects 36/36 attacks it claims (26 stopped by
  no baseline column, i.e. the v0.2 delta; 10 also stopped by the v0.1 shape); 3 documented residuals accepted by
  design (I6, I10 need the ratchet or the detector; S5: no forward secrecy in the seal — the v0.1 "forward-secrecy"
  row is RETRACTED); baseline columns as printed.
- `test/seal-test.mjs`: 59/59.
- `test/check-vectors.mjs`: 549 PASS, 0 FAIL, 0 SKIP over the 14 JSON vector files (87 log mutations, 82 JCS items, 36
  base64 probes, 21 detector cases, 37 authz tuples + 20 signed requests, 38 seal items); the generator is
  byte-deterministic (two runs identical) and reports 0 known divergences between spec and reference.
  `test/verify_vectors.py` (independent Python 3.12 + `cryptography` re-implementation, shares no code with `src/`):
  505 PASS, 0 FAIL, 47 SKIP (503 PASS at the tag; two in-code checks were added by the 2026-12-13 errata,
  `docs/V0.2-DESIGN.md` §0.6) — every SKIP is an ML-DSA-65 / ML-KEM-768 / detector item that needs a FIPS 203/204
  library, each printed with its reason.
- `challenge/selftest-scorer.mjs`: 264 checks PASS (229 at the tag; 35 controls were added by the 2026-12-13
  errata, re-run on 2026-12-13) — positive and negative controls for all 11 outcomes, the reference
  policy vs `makeAuthorizer` on 25,760 tuples (0 mismatches), the CLI exit-code contract (spawned), harness bounds,
  and a structural census showing no secret material in `target.json`.
- In-house, AI-agent red team against the implementation (run against the v0.2 first draft, before the follow-up fixes): 10 lenses, 89 agents, 49 findings — 28 confirmed, 21 contested on adversarial re-run; every one re-executed against the shipped v0.2 and closed (fixed / superseded / accepted by design) or recorded as a residual: `docs/V0.2-DESIGN.md` §0.3.
- `test/redteam-followups.mjs` (guards for the red-team items that touched the revised code, plus the critic-coverage
  items of §0.3 and the R18 witness fix of §0.4): 97 checks, all PASS.

**What a replication must show:** an independent re-implementation of §1–§5 that (a) reproduces
`test/vectors/` byte for byte (hashes, preimages, signatures where deterministic, seal keys and
envelopes under the test hooks), (b) reproduces the PASS/FAIL table of the logical cases, or (c)
produces a counterexample. (c) is as valuable to us as (a)+(b).

---

## 7. Reproduction (exact)

```bash
npm ci                                       # Node >= 22; @noble/post-quantum@0.7.1
npm test                                     # attack battery
npm run test:all                             # smoke, adversarial, regressions, red-team follow-ups, seal, differential, fuzz, vectors, scorer self-test
python -I test/verify_vectors.py test/vectors   # Python side of the vectors (ML-DSA/ML-KEM items SKIP without a FIPS 203/204 lib)
node challenge/check-break.mjs <submission.json>
```

Line endings: `.gitattributes` pins LF for every text file and marks `challenge/target.json` and
`test/vectors/**` as binary, so `TARGET_SHA256` and the vector digests hold on a Windows checkout
(`core.autocrlf=true` would otherwise rewrite them to CRLF and `check-break.mjs` would refuse the harness
as misconfigured — the fail-closed outcome, but a false alarm).

A fully independent replication should **not** use our code: reimplement from `docs/V0.2-DESIGN.md`
and check your bytes against `test/vectors/`.

---

## 8. The break-it challenge (v0.2)

You get the full spec and source and `challenge/target.json`: all public keys, valid logs of two
nodes in one run sharing three witnesses (`k = 2`), two epochs with a rotation, a delegation chain
with sibling resources, a REVOKE after an anchor, and a sealed 48-byte secret with its SHA-256
commitment. You get **no secret key**. Submission kinds, outcome definitions and the exact scoring
algorithm are `docs/V0.2-DESIGN.md` §6; a break is any of `forgery`, `rollback`, `downgrade`,
`escalation`, `revocation`, `equivocation`, `false-attribution`, `seal-recovery`. With the
verifier's `knownHead` pinned, only `forgery`, `equivocation`, `false-attribution` and
`seal-recovery` are zero-key reachable; the others are standing verifier-soundness regressions kept
so a future bug gets a name.

**Harness integrity (pre-registered).** The scorer reads pins and legit records only from the
digest-pinned target; it never throws (exceptions are `malformed`); novelty is decided on stored
`(type, bodyJson)` strings, never on parsed values; attribution submissions may use only published
honest records; `selftest-scorer.mjs` has a positive AND a negative control for every outcome, using
injected broken verifiers where a positive is impossible with correct code. A scorer edge case is a
harness bug, disclosed as an erratum, counting as neither a break nor a survival. Handing over a key
is theft, not a break.

---

## 9. The anti-vacuum ladder (where we are, honestly)

| rung | removes | mechanism | status |
|---|---|---|---|
| L0 | nothing | hand-written cases | ✅ v0.2 re-done (§6) — proves intent only |
| L1 | chosen inputs | seeded mutation + honest-flow fuzz (`test/fuzz.mjs`) | ✅ 1500 iterations at seed 20261206, invariants held (§6); more seeds welcome |
| L2 | chosen attacks | model checking of the epoch/witness state machines | ⏳ |
| L3 | grading ourselves | differential vs existing tools | ◐ `test/differential.mjs` computes PCMC vs baseline DESIGNS; not yet vs Rekor/biscuit/SPIFFE deployments |
| L4 | chosen adversary | cross-AI replication + public challenge | ◐ round 1 done on v0.1 (2 of 3 AI assistants reproduced it by executing code, the third judged it reproducible from the text; all 3 found the holes above); an in-house, AI-agent ten-lens implementation red team ran on v0.2 (spec §0.3); public challenge opened 2026-12-13; no scored results yet. Not completed at opening and still outstanding: cross-AI round 2 on v0.2 (this document is its handoff), the insider red team against a sealed target, and L3 against deployed tools |
| L5 | imagination gap | formal proofs (epoch state machine, detector soundness, attenuation) | ⏳ |
| L6 | synthetic materiality | real multi-agent workload + PQC-anchor cost | ⏳ |
| L7 | our judgment | external cryptanalysis / standards exposure | ⏳ |

---

## 10. Novelty boundary and prior art

The reviewers' lists, merged (none of this is ours): KERI / ACDC / TEL (pre-rotation commitments,
duplicity detection); C2SP tlog-witness and the Agent Record draft (stateful witnesses, checkpoint
persistence); PQ-Agentic (`draft-durga-pquip-pqc-agentic-delegation`: JCS-prefixed hybrid signatures,
issuer↔subject key binding); Provared (hybrid receipts); Biscuit / UCAN / macaroons (attenuation,
revocation ids); SPIFFE / WIMSE (workload identity); SCITT (signed statements and transparency);
HPKE (RFC 9180) and X-Wing (hybrid KEM combiner shape); LAMPS composite signatures; Certificate
Transparency / Rekor (witnessed logs). **Verdict shared by all three reviews and by us: v0.2 is an
integration profile.** Its possible contribution is the executable, finding-mapped, byte-exact profile
plus the scored challenge — nothing more is claimed. The richer D4 direction (certified inference
bound to typed authority) is not built here.

---

## 11. What would falsify / kill this

- A submission scoring any §8 break → the construction or our verifier is broken; fixed and
  disclosed, the challenge record stays public.
- An independent re-implementation that does not reproduce `test/vectors/` → our bytes are
  environment-specific or the spec is still ambiguous; either is a finding.
- L3 against deployed tools showing they already provide T1–T10 → integration only; narrow to the
  seal + D4 and say so.
- PQC-anchor cost destroying throughput at realistic scale → not viable as-is.

---

## 12. Asks to the reviewer (round 2)

1. **Reproduce bytes:** from `docs/V0.2-DESIGN.md` alone, reimplement §1–§5 and verify every file in
   `test/vectors/` (report which items you could verify and which your toolchain lacked, e.g. ML-DSA).
2. **Reproduce logic:** run the cases of `test/adversarial.mjs` and `test/regressions.mjs` against
   your implementation; report your PASS/FAIL table and environment.
3. **Attack:** try every §8 outcome with zero keys; if you find a harness-vs-protocol gap, say which.
4. **Critique:** which property in §5 or residual/non-claim in the spec's §7 is overstated,
   imprecise or not actually tested by the named case? Which design decision in the spec's §9 would
   you have taken differently, and what breaks if we are wrong?
5. **Prior art:** name any system that already composes T1–T10 for agent meshes.
6. **Formalize (optional, L5):** the epoch state machine (§2.6), the detector's soundness (§3.4) and
   the attenuation invariant (§4.4) — are they machine-checkable as stated?

Report disagreements as findings. A reproducible counterexample is worth more to us than a
confirmation.

---

## 13. References

- RFC 8785 JSON Canonicalization Scheme: https://www.rfc-editor.org/rfc/rfc8785
- RFC 9180 Hybrid Public Key Encryption: https://www.rfc-editor.org/rfc/rfc9180
- RFC 7748 Elliptic Curves for Security (X25519): https://www.rfc-editor.org/rfc/rfc7748
- RFC 5869 HKDF: https://www.rfc-editor.org/rfc/rfc5869
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/203/final , https://csrc.nist.gov/pubs/fips/204/final
- X-Wing hybrid KEM (CFRG draft): https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- KERI (Key Event Receipt Infrastructure): https://keri.one/
- C2SP tlog-witness: https://c2sp.org/tlog-witness
- Biscuit: https://www.biscuitsec.org/ ; UCAN: https://github.com/ucan-wg/spec
- SPIFFE: https://spiffe.io/ ; IETF WIMSE: https://datatracker.ietf.org/wg/wimse/ ; IETF SCITT: https://datatracker.ietf.org/wg/scitt/
- NIST IR 8547 PQC transition: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- IETF draft-tonyai-a2a-trust-03: https://www.ietf.org/archive/id/draft-tonyai-a2a-trust-03.html
- Threat background (secondary sources, unverified): `docs/THREATS.md`

*End of handoff. PCMC v0.2, 2026-12-06. No claim beyond `docs/V0.2-DESIGN.md` §7; status per §9.*
