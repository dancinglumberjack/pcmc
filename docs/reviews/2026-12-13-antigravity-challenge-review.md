# Antigravity (Google): opening-day review of the PCMC v0.2 challenge, 2026-12-13

Provenance: output of an AI assistant (Antigravity, a Google product; model version not recorded), run by a
maintainer against the opened v0.2 tree on 2026-12-13, the day the challenge opened. The tool ran locally on the
maintainer's machine at the maintainer's request. It is not an independent party: the maintainers chose the
tool, wrote the prompt and received the output. No vendor reviewed, endorsed or sponsored this work.

This file is NOT the reviewer's text. It is the maintainers' summary of the five items the report raised, in
our own words, followed by what we reproduced and what we did. The report's own figures (how many agents it
ran, its own test tallies) were not verified by us and are not repeated here. The reviewer's scripts and
submission files are not part of this repository.

How each item was handled: one AI agent reproduced the item against a copy of the opened tree; a second,
separate agent then tried to overturn that result in both directions (not a defect, or worse than reported) in
its own copy, and tested the smallest fix in a further copy. Nothing in the release tree was edited until both
passes were done. The dated list of changes is `docs/V0.2-DESIGN.md` §0.6.

Summary: no break. Two scorer errata fixed (H1, H3), one checker discrepancy fixed (C1), two spec clarifications
(S1), one documented scope (H2). The pinned target is unchanged (SHA-256
`8e484cbdcbdf265d8b1c14ad412dd2ca36dbdc7b2122d925fd4b8f810d3ec5bd`), and tag `v0.2` still names the tree as
opened.

Second part, added later on 2026-12-13: the same report raised four further items (P1 to P4) and came with
replication scripts. They were handled the same way and are recorded under "Second part" and "Replication
report" below. Summary of the second part: no break. One claim-wording correction (P2), two spec
clarifications (P1, P4), one item already covered (P3), one further item on the wording of §3.3 and §3.4, since resolved in
text. Text only: no code, scorer, vector or target change (one test comment was reworded).

Follow-up, added later still on 2026-12-13: the tool answered follow-up questions and sent an updated copy of
its scripts. What we measured with them is under "Follow-up to the replication report" below. No break, no new
item, and no change to any earlier verdict.

---

## H1: `anchors` submissions with a junk element in `logs` scored `none`

**Reported.** For kind `anchors`, the scorer checked that `logs` is an array but not that each element is an
array. Spec §6.3 says an element of `logs` that is not an array makes the submission `malformed`, and the
`attribution` kind already enforced that.

**Our verdict: reproduced. Scorer erratum, reachable on the pinned target.**

- On the pinned target, a pair of published anchors with `logs: [<published log>, X]` scored `none` for every
  junk `X` we tried (`null`, a string, a number, an object, an entry object, an array-like object), where the
  same logs under `attribution` scored `malformed`.
- It could not be turned into a break. Across 336 submissions on the pinned target, and 240 on a fresh
  key-held scenario, the outcome with the junk element was always the outcome without it: the detector skips
  non-array logs (§3.4), so junk never becomes evidence.
- Entries hidden inside a non-array element were not counted against the 100,000-entry harness bound. They
  were never processed either.

**Disposition: FIXED.** `scoreAnchors` in `challenge/scorer.mjs` now applies the same test as
`scoreAttribution`. For submissions built from the published records the verdict changes from `none` to
`malformed`; neither is a break. Shape is now checked before any verdict, so a real fork submitted with a junk
log element, which the as-opened scorer scored `equivocation`, now scores `malformed`; the same pair without
the junk element scores `equivocation` as before. We built such forks only with every key held; none is known
on the pinned target. This is the precedence the self-test already pinned for `logs` that is not an array at
all.

**Regression controls** (`challenge/selftest-scorer.mjs`, section "kind anchors"):

- `malformed: anchors logs with a non-array element (...)`, six element shapes
- `malformed: shape before verdict` on a real different-seq fork and on a real same-seq fork
- `malformed: entries hidden inside a non-array element (maxEntries + 1) are refused on shape`
- an injected detector that would accuse on any non-array log, asserted never called, with a control showing
  it is reached on well-formed logs
- `committed target: anchors kind with a non-array element in logs -> malformed`, with a well-formed control

Credit: this harness gap was found by the opening-day review.

## H3: entry novelty ignored position; reference policy uses `i + 1`

**Reported.** Three related points about `scoreLog` and the scorer's reference policy: (1) an entry appended
past the published head that repeats a published `(type, bodyJson)` pair is not seen as novel; (2) a key-held
forgery of that kind is reported by its anchor instead of by the entry; (3) the reference policy numbers GRANT
entries by array position, not by their claimed `seq`, and has a branch that cannot fire.

**Our verdict: partly. Scorer erratum, not reachable on the pinned target with the reference verifier.**

- (1) With the reference verifier and no keys, 912 replay submissions against the pinned target were all
  refused. A 13-entry log cannot pass tail coverage without a new anchor statement. Only under an injected
  verifier that drops the tail-coverage check did the 12 replays score `none`. So the gap was in what the
  scorer would NAME if the verifier regressed, which is the stated purpose of the standing classes (§6.3).
- (2) Reproduced as a detail-only issue: with every key held, the replay plus a new anchor already scored
  `forgery`, but the detail named the anchor, and a replay at 13 followed by a novel entry at 14 named entry 14.
- (3) True and harmless. On any log `verifyLog` accepts, position and claimed `seq` are equal, and the scorer
  only ever runs the policy over the published entries. The "parent not earlier" branch is unreachable by
  construction.
- The report described (2) as contradicting §6.3. It did not: the code followed the §6.3 sentence exactly.
  The weakness was in the rule itself, which treated the string pair as the entry's identity although the
  signed entry hash also binds `seq` and `prevHash`.

**Disposition: FIXED for (1) and (2); comment only for (3).** In `scoreLog`, an entry past the published head
is now novel by position; the message format is unchanged. §6.3 `log` states the rule. For (3) the code keeps
`i + 1`, so the reference stays independent of the claimed `seq`, and the unreachable branch is marked in a
comment. No outcome changes under the reference verifier.

**Regression controls** (`challenge/selftest-scorer.mjs`, section "kind log: none / forgery" and section
"kind authz"):

- `POSITIVE forgery: key-held replayed pair @13 + new anchor names the ENTRY first (not anchor #5)`
- `NEGATIVE: the same replayed log with only the published anchors, real verifier -> none (tail not anchored)`
- `POSITIVE forgery (injected verifyLog without tail coverage): the pair of @k replayed at @13 -> forgery`,
  for each of the 12 published entries, with a negative control on the published records
- `POSITIVE forgery: replayed pair @13 then a novel CLAIM @14 -> the FIRST novel record is @13`
- three checks pinning that claimed `seq` equals position on the published entries, that an array with a
  rewritten parent `seq` is refused by `verifyLog`, and that the reference policy never voids a grant as
  "parent not earlier"

Credit: this harness gap was found by the opening-day review.

## C1: Python checker raised the wrong error type for a lone-surrogate `aad`

**Reported.** `py_open` in `test/verify_vectors.py` raised Python's own `UnicodeEncodeError` for a string
`aad` containing a lone surrogate, where §5.2 and the Node reference give a `TypeError` with the message
`aad must be well-formed Unicode (no lone surrogates)`.

**Our verdict: reproduced. Checker discrepancy in error type and message only.**

- Both implementations refuse the input and neither returns a plaintext. We could not turn it into an
  accept/reject difference.
- No vector can carry the case (the strict JSON parser refuses a lone surrogate), and the scorer does not call
  the seal code or Python, so no submission is scored differently.
- The checker's docstring claimed the reference's refusal strings, which was false for this input.

**Disposition: FIXED.** `py_open` now raises the `TypeError` with the spec string.

**Regression checks** (`test/verify_vectors.py`, `sec_seal`): `seal in-code negative lone-high-surrogate aad`
and `seal in-code negative lone-low-surrogate aad`. The Node side was already covered in
`test/redteam-followups.mjs` and `test/fuzz.mjs`.

## S1: two specification observations

**Reported.** (1) §5.2 says `open()` refuses "in this order" and lists every `malformed envelope` cause before
`unsupported header field`, but the code checks the closed schema, then the header, then base64 and lengths.
(2) A witness state imported with an empty `cosigned` list is accepted, after which a retry of the last anchor
is refused.

**Our verdict: (1) reproduced, spec wording. (2) reproduced, hand-edit only, fail-closed.**

- (1) Node, the Python checker, the fuzz model and the code's own comment all agree on schema, header,
  lengths. The spec sentence was the outlier. Every case is a refusal before any key material is touched;
  only the error string differs. No published vector is bad in both header and length, so the vectors did not
  pin an order.
- (2) `exportState` cannot produce such a state (558 snapshots over 270 anchors, zero violations). It needs
  write access to the witness's persisted state. The refusal issues no signature. If the quorum of the
  un-retried anchor depends on that witness the log stays rejected until the operator calls `forget` and the
  witness re-signs at first sight from the full history, which we ran.
- Neither item reaches the scorer: it does not call `open()` or any witness function.

**Disposition: CLARIFIED.** §5.2 now states the order the code uses. §3.2 now states that `importState` does
not require `lastAnchorHash` to be in `cosigned`, what follows, and the recovery. No code change. An optional
import-time check was considered and left for a later version.

**Regression tests:** none added. Pinning the order in the vectors would mean regenerating `test/vectors/`,
which stays byte-identical while the challenge is open; `test/fuzz.mjs` already models the code's order.

## H2: a fork that needs a third anchor cannot be scored as `anchors`

**Reported.** If a coordinator forks through a sub-quorum intermediate anchor, `detectEquivocation` attributes
the fork when given all three anchors, but the `anchors` submission kind carries only two, so the pair scores
`none`.

**Our verdict: the mechanics reproduce; not a defect. Documented scope of the kind.**

- §6.3 fixes the detector input for this kind to `[a, b]` plus `logs`, and §3.4 says a missing chain link gives
  no verdict. An existing self-test control pins exactly this ("a missing link is no verdict").
- A party able to build such a fork holds the coordinator's keys and two witness keys. That party also holds
  the forked entries, and the same pair with the forked log supplied scores `equivocation`.
- With zero keys the case cannot be built against the pinned target: all 12 ordered pairs of the published
  coordinator anchors score `none`, with and without logs.

**Disposition: DOCUMENTED SCOPE.** One sentence added to §6.3 `anchors`. No code change. An optional third
member for chain context would change the published submission format during the challenge and is left for a
later version.

**Regression tests:** none needed; the existing negative control covers it.

---

# Second part: items P1 to P4 (text only)

The ids P1 to P4 are the report's own. They are not the property ids P1 to P10 of `docs/V0.2-DESIGN.md` §7.1;
where a §7.1 property is meant below it is written "claim P4", "claim P6" or "claim P8". All reproductions used
fresh keys built with the library's own functions, in copies of the opened tree. The reviewer's scripts were
not used to reproduce P1 to P4. Nothing here is reachable with zero keys on the pinned target, which pins both
epochs, with `minEpoch` 2 and `knownHead` at seq 12.

## P1: two anchors with the same parent give no verdict without the chain or the log

**Reported.** Two distinct, node-signed, quorum-complete anchors at different seqs that name the same
`prevAnchorHash` are not reported as a fork when the detector is given only those two anchors.

**Our verdict: reproduced. Specified and tested behaviour, not a defect.**

- With anchors at seq 10 and seq 13 that both chain from the same third anchor, `detectEquivocation` on the
  pair, and on the pair plus their common parent, returned no fork.
- Given the full chain to genesis, or the log behind the later anchor, it reported the coordinator and all
  three witnesses that had signed both.
- §3.4 defines the chain test as reaching the genesis literal and says a missing chain link gives no verdict.
  Claim P8 states soundness and "no verdict on incomplete evidence"; no completeness claim exists, and the
  detector vectors disclaim one. Existing controls already pin this shape (self-test "a missing link is no
  verdict", adversarial A16g, regressions R5).
- `verifyLog` refuses a pruned anchor set (`anchor bad: anchor chain break`), so a party that accepted either
  branch through `verifyLog` holds the chain and log that convict. Only a holder of two bare anchors gets no
  verdict.
- On the pinned target, every subset of each node's published anchors, with and without its log, gave 0 fork
  verdicts (32 combinations for the coordinator, 8 for the relay).

**Disposition: CLARIFIED.** One sentence added to §3.4 after the missing-link rule. No code change. A rule that
would convict on a common parent alone was considered and not adopted in v0.2: it depends on the dropped-anchor item
below, and it would change three pinned expectations and the vectors.

**Dropped anchors: item found while checking P1 (resolved in text).** §3.4 said "Honest multiple anchors per epoch, honest
rotations, partial anchor sets and junk logs never produce a fork." §3.3 lets a coordinator drop an anchor that
every witness explicitly refused. What we observed, following the steps of `test/smoke.mjs` with three stateful
witnesses configured with `trustOrigin`:

- After a closing rotation anchor, a same-epoch anchor is refused by every witness (0 signatures, `epoch 1 is
  closed by a rotation commitment`). It is dropped and an epoch-2 anchor is made at the same head. `verifyLog`
  accepts the resulting log.
- The dropped anchor and its replacement are two node-signed committing objects at one seq and head. That is
  also what the MUST NOT sentence of §3.3 describes.
- `detectEquivocation` on that pair gives no verdict under pins that hold only the epoch-1 key, and reports a
  coordinator fork (`same seq and head, different anchor content (chain / epoch / rotation commitment)`) once
  the epoch-2 key is pinned or the closing anchor is supplied.
- When one entry is appended between the drop and the epoch-2 anchor, the pair alone gives no verdict, with or
  without the epoch-2 pin and with the honest log; the full chain gives a coordinator fork (`anchor chain
  behind seq 3 does not include the attested anchor @2`).
- In every case only the coordinator is reported. No witness is accused. Claim P8 still holds literally: the
  coordinator's verified signatures are on both records.

Only this one refusal cause was exercised. The finding assumes some party kept the dropped, node-signed anchor.
**Disposition: CLARIFIED.** The allowance is kept and both sentences now say what happens. §3.3 states that a
dropped anchor remains a node-signed statement that any witness that received it can present, and that the
detector reports a coordinator fork between it and any later anchor that does not chain through it, so dropping
is safe only for an anchor that never left the coordinator. §3.4 qualifies "never produce a fork" accordingly.
The comment in `test/smoke.mjs` no longer calls that flow the honest chain. No rule, code or detector behaviour
changed. Removing the allowance, with a recovery path for an anchor no witness will sign, is left for a later
version.

## P2: the compromise bound named only sk(e)

**Reported.** An adversary who lacks sk(e) but holds an earlier epoch key can still get a rewritten history
accepted by a verifier that pins only the epoch-1 key, so "without sk(e)" claims too much.

**Our verdict: partly. Claim wording. Not a protocol break; the code follows §2.5 and §2.6.**

- Reproduced: with pins holding only the epoch-1 key, `minEpoch` 3 and no `knownHead`, a holder of the node
  Ed25519 key, sk(1) and two witness keys got `verifyLog` to accept a history rewritten from seq 1 through its
  own epoch-2 and epoch-3 keys. sk(3) was not needed. The copy of sk(1) was taken before the library erased it.
- The adversary that §2.6 enumerates (node key, every epoch key ≥ e+1, every witness key, none of the earlier
  epoch keys) was refused on every path tried.
- False as written: the `THESIS.md` §4 sentence "without epoch e's key, nobody can alter history at or before
  the closing anchor of epoch e, whatever other keys they hold". Over-broad: the §7.1 paraphrase of claim P4,
  which named only sk(e). Correct as written: `THESIS.md` §1 ("bound a key compromise to the epochs at or after
  the compromised one") and row T9.
- `knownHead` is only a partial cure. A verifier that had ratcheted at the closing anchor of epoch 1 accepted a
  re-signed closing anchor over the same head that committed to a different epoch-2 key, and with it a
  rewritten epoch 2: `knownHead` compares an entry hash, not the rotation commitment. A `knownHead` past the
  rewritten entries refused it (`fork: entry @5 differs from the head the verifier has seen`), and so did a
  pin on the epoch-2 key (`anchor bad: epoch 2 key does not match pin`).
- Witness keys are not strictly needed: with two witnesses that had lost their state and were re-joined (the
  §7.2 residual), the node Ed25519 key and sk(1) were enough.
- Honest stateful witnesses refused the re-signed closing anchor (`seq does not advance`). Given both chains
  and both logs the detector reported a fork with the coordinator accused. We did not assert programmatically
  that no witness entry appears for the witnesses whose keys the forger used on both branches.
- With pins shaped like the target's (both epochs pinned, `minEpoch` 2, `knownHead` set) the same adversary
  was refused. Key theft is out of scope for the challenge in any case.

**Disposition: CORRECTED (wording).** `THESIS.md` §4 now says "an adversary who holds none of the epoch keys
1..e". In `docs/V0.2-DESIGN.md`: §7.1 claim P4 says "none of sk(1)..sk(e)" and names its dependence on erasure
and on the verifier's pins and state; §2.6 says "none of sk(1)..sk(e)" and has a new paragraph on the scope of
the bound; the §7.2 residual on theft of the current epoch secret now says that "until the next rotation"
holds only for verifiers and witnesses that saw the rotation; §7.4 ties the erasure requirement to the bound.
`RED-TEAM-BRIEF.md` §5 carries the same widening in one clause. No code change. Persisting the accepted
rotation commitment in the ratchet, which would close the partial-cure case, is a design change left for a
later version.

**Regression tests:** none added (text only).

Credit: this claim-wording correction was found by the opening-day review.

## P3: witness state imported with an empty `cosigned` list

**Reported.** A witness restored from a state whose `cosigned` list is empty refuses a retry of its last
anchor.

**Our verdict: reproduced again. Hand-edit only, fail-closed.** This is item S1 (2) of the first part.
`exportState` always includes the last anchor hash in `cosigned`; the refused retry issues no signature and
leaves the state unchanged, and the next anchor is cosigned normally.

**Disposition: ALREADY COVERED** by the §3.2 `importState` note added in the first set. No further change.

## P4: which refusal a witness names first

**Reported.** A history anchor that lacks the closed anchor schema, sent together with a broken entry slice,
is refused `delta chain: …` and not `bad history anchor`, although §3.2 listed the schema refusal in step 4,
before the entry check of step 5.

**Our verdict: reproduced. Spec wording. Fail-closed, and the order was not normative.**

- The witness validates only the first history anchor's `cstr` before the entry slice; the per-anchor schema
  check runs inside the walk, after it. With good entries the same anchor is refused `bad history anchor`.
- Wider than reported: the same holds for a second history anchor, for a `null` history anchor (except in
  first position at first sight, where step 4 names `bad history anchor` before the entry slice is checked)
  and for a known node, and any step-5 reason is named first, not only a chain break.
- §3.2 is a numbered list without "in this order" wording, and §1.7 already allows a different first reason
  for an input that is wrong in two ways. No test, vector or challenge file contains `bad history anchor`.
- All 42 malformed requests we ran were refused. The exported state was byte-identical before and after each
  one, `persist` was never called, and the honest request then signed with state identical to a control
  witness.
- The old text also placed the closed-schema clause inside the first-sight paragraph, while the code applies
  it to a known node as well.
- The scorer calls no witness function and the target exposes no live witness.

**Disposition: CLARIFIED.** In §3.2 the closed-schema clause moved from step 4 to step 6, which applies at
first sight and for a known node alike, and one sentence after step 7 states that every refusal leaves the
state unchanged and that the reason named is the reference's first failing check. No code change. Moving the
schema check ahead of the entry slice in the code was tried in a scratch copy and is left for a later version.

**Regression tests:** none added (text only).

---

# Replication report

The report came with a Python verifier for `test/vectors/`, a Python battery of logical cases and a script
that enumerates epoch traces against `verifyLog`. This section states only what we measured, on copies of the
opened tree (Node v24.11.1, Python 3.12.6 run with `-I`, `cryptography` 44.0.2). The scripts are not included
in this repository.

- **Count.** The verifier reports PASS 500, FAIL 0, SKIP 0. That is 498 of the 549 checks of
  `test/check-vectors.mjs`, plus 2 extras (a lone-surrogate `aad` case and one pass over
  `challenge/target.json`). Not covered, or merged into fewer checks: grants (5 against 15), revokes (4
  against 8), the `n3` group (55 against 77), `verifyAnchor` (2 against 4), the log-vector chain/bind check
  (0 against 1), and seal (17 checks absent: the per-vector context bytes, envelope field lengths, HKDF key
  from the published secrets, and sender signature checks; 5 seeded Encaps checks are added in their place). The
  published seal intermediates are never compared and nothing is re-sealed under the test hooks; seal keys are
  confirmed only through a successful open.
- **Post-quantum items are really verified.** It checks the ML-DSA-65 and ML-KEM-768 items that
  `test/verify_vectors.py` skips. A flipped byte is caught: one byte in an ML-DSA node signature gave 43
  FAILs (`mldsa sig bad`), one byte in a detector artefact's ML-DSA signature failed a detector case, and one
  byte in an ML-KEM ciphertext failed the Encaps check. In the last case the script then stopped on an
  uncaught exception without a summary line.
- **Independence.** ML-KEM-768 is an independent pure-Python implementation. ML-DSA-65 is reached through
  Node's bundled OpenSSL, by spawning `node` and using `node:crypto`; that is independent of the reference's
  `@noble/post-quantum`, and it needs a Node build with ML-DSA support. Nothing is imported from `src/` or from
  the repository's checkers. Part of the classical layer is derived from this repository's own Python checker
  (by our measure, 337 of 1,029 non-trivial lines are identical after whitespace is removed, and 28 function
  names are shared), so it is not a clean-room replication of that layer.
- **Against the replication standard of `THESIS.md` §6.** Criterion (a), bytes: partly met, with the gaps
  listed under "Count". Criterion (b), the PASS/FAIL table of the logical cases: partly met. The battery has
  27 assertions, one for each adversarial family id except Z1, run against the reviewer's own Python implementation; it does
  not run the 186 checks of `test/adversarial.mjs` or any of the 38 ids of `test/regressions.mjs`.
- **Differential.** We ran 400 seeded mutations of the first log vector through the reference `verifyLog`
  and through the reviewer's Python verifier: 0 accept/reject disagreements. 393 cases agreed in full
  (39 accepted by both), 3 had the same verdict with a different error string (two for invalid pins, one a
  truncated entry message), and 4 were
  lost to an error in our own comparison script. Because part of the Python code is derived from our checker,
  this agreement says less about the spec than a clean-room result would.
- **Trace enumeration.** The script reports 2,592 traces with 0 mismatches against its own hand-written
  oracle, and 24 detector checks on honest subsets with 0 false positives; we re-ran it and got the same
  figures. It is a bounded differential enumeration, not a model check of the state machines, so the L2 rung
  in `docs/GATE-0.md` stays not done.
- **Not measured by us.** Other figures in the report (sweep counts, an interoperability table) had no script
  behind them in what we received and are not repeated here. FIPS 203 conformance of the pure-Python ML-KEM
  beyond this repository's vectors was not tested. Only one platform was used.

Conclusion: this is useful evidence that the published ML-DSA-65 and ML-KEM-768 vector items verify outside
the reference's own post-quantum library, and it found no accept/reject divergence. It is not the independent
re-implementation that `THESIS.md` asks for. The round-2 replication ask in `THESIS.md` (§6 and §12) therefore
remains open.

---

# Follow-up to the replication report (added later on 2026-12-13; text only)

After the sections above were published, the same tool answered questions the maintainers put to it about the
second part and sent an updated copy of its scripts, now with a script for the sweep figures. This section
records what we measured with that copy. It changes two statements of the replication report above, which are
left as written: "had no script behind them" (there is now a script) and "stopped on an uncaught exception
without a summary line" (fixed in the updated copy). The scripts are still not included in this repository.

How it was measured: each script was read in full before it was run. Runs were made in scratch copies of commit
`100de1a` (the tree the tool worked on) and of commit `99e8d0e`; `src/` and `test/vectors/` are identical in the
two. The vector verifier and the trace enumeration were run on both commits; the sweeps, the fuzz battery and
the second run of the logical battery on `99e8d0e` only (`challenge/scorer.mjs` differs between the two
commits). One agent ran each item and a second agent re-ran the scripts in its own copies; a figure that only
one agent measured is marked "measured once". Node v24.11.1 (OpenSSL 3.5.4), Python 3.12.6 run with `-I`,
`cryptography` 44.0.2, one machine.

- **Every count in the reply's command list was reproduced** by running the command; none was taken from the
  reply. Three of the reply's descriptions of those counts are corrected below (256, 524 and "0 accepted
  mutations"). The reply's per-section counts for this repository's own two checkers were not re-measured; only
  their totals were (549; PASS 505 and SKIP 47, or PASS 503 and SKIP 47 at `100de1a`).
- **Vector verifier.** PASS 500, FAIL 0, SKIP 0 on both commits. By section: jcs 82, b64 36, ids 54, keys 38,
  entry-hash 25, anchor-hash 14, log-vector-1 91, grant-sig 15, authz 62, detector 21, seal 46, `VECTORS.md` 15,
  `challenge/target.json` 1. So 499 checks are over `test/vectors/` (one of them a case the script makes itself,
  the lone-surrogate `aad`) and 1 is over the target, which agrees with "498 of the 549, plus 2 extras" above.
  The script never increments its SKIP counter, so "SKIP 0" carries no information.
- **Negative controls.** One byte flipped in an ML-DSA node signature of the first log vector: exit 1, PASS 456,
  FAIL 43, first failure `mldsa sig bad`. One byte flipped in the ML-KEM ciphertext of the first seal vector:
  exit 1, PASS 496, FAIL 3, and the script now ends with its summary line. Both were run on a copy of the
  vectors without the target file, where the clean count is 499.
- **Logical battery.** 27 of 27 pass. It reads no file of this repository: it builds its own logs with fresh
  keys and tests the reviewer's own Python implementation, so it says nothing about the code in `src/`.
- **Trace enumeration.** 2,592 evaluations, 0 mismatches, on both commits. The 2,592 are 1,296 anchor chains
  (six seq templates, 72 options per step, only prefixes that pass the epoch and key rules extended) under two
  pin configurations, with `knownHead` always absent and every signature valid. Only the accept/reject bit of
  `verifyLog` is compared, against an oracle written in the same file; the oracle accepts 30 of the 2,592, and
  `verifyLog` accepted 30 in a second agent's own enumeration. The script's exit code does not depend on the
  result. Our reading is unchanged: a bounded differential enumeration, so the
  L2 rung in `docs/GATE-0.md` stays not done.
- **Sweeps** (authz, attribution and mutations use the pinned target with zero keys; JCS and interoperability
  do not use the target, and interoperability uses fresh keys):
  - authz: 31,920 tuples (19 × 21 × 8 × 10), 0 outcomes other than `none`. It compares the reference authorizer
    with the scorer's reference policy over the published coordinator log; no request signature is exercised,
    and the only signatures verified are those of the published grants, the same in every tuple. 22,128 of the
    tuples are refused on input grammar and 70 are allowed (measured once).
  - attribution: 256 cases, 0 outcomes other than `none`. These are the 64 subsets of the six published anchors
    under four configurations (two pin sets, with and without the two published logs), honest records only.
  - JCS: 300 flat objects serialized by the reference and by the reviewer's Python, 0 differences. The "524" in
    the reply is the size of the number pool the objects draw from, not the number of values compared.
  - mutations: 2,500 mutated submissions scored, 0 break outcomes, 0 throws from the verifier functions called
    directly. `malformed` counts as a pass in this sweep.
  - interoperability: 2 of 2 directions, one honest case each and no negative case. A log, a signed request
    and a sealed envelope built by the reviewer's Python are accepted by the reference; a reference-sealed
    envelope is opened by the reviewer's Python.
- **This repository's own fuzz battery** with the reply's three seeds: seed 20261206 with 1,500 iterations,
  93 of 93 checks pass; seed 20261213 with 300, 63 of 63; seed 424242 with 500, 68 of 68. The reply's phrase
  "0 accepted mutations" is loose: the battery accepts protocol-identical forms by design (14, 1 and 1 in these
  runs, and 38, 9 and 15 accepted variants of the pins policy) and reports them.
- **Independence, measured again.** At run time neither Python script imports or calls anything in `src/`,
  the reference's post-quantum library or this repository's checkers; ML-DSA-65 is verified by a spawned `node`
  using only Node built-ins (`node:crypto`). At source level the verifier is not independent of
  `test/verify_vectors.py`: 290 of its 888 non-trivial lines are identical to a line of that file at `99e8d0e`
  (287 at `100de1a`) and 28 function names are shared. (The figure above, 337 of 1,029, used a different
  definition of a non-trivial line and the earlier copy of the script.) The verifier's own header says it
  shares no code with that file.
- **The reply's wording proposals** were written against the text as opened. The changes it proposes to §2.6 and
  to claim P4, and the note it proposes for §3.3, are already made in substance (second part above). One proposal is
  not adopted: adding to §2.6 "or, when epochs 1..N with N ≤ e are pinned, none of sk(N)..sk(e)". As worded it is
  false. With epochs 1 and 2 pinned, `minEpoch` 1 and no `knownHead`, a holder of the node Ed25519 key, all
  three witness keys and sk(1), but not sk(2) or sk(3), had `verifyLog` accept six chains that differ from the
  honest one at or before the closing anchor of epoch 2; each of the six ends in epoch 1. With `minEpoch` 2 or
  3 none of the 11 chains one agent tried was accepted (the six as stale; the other five were refused at every
  `minEpoch`), and none of 8 further chains a second agent tried. 19 attempts are not a proof. The missing
  condition, `minEpoch` ≥ N or a `knownHead` at or past the closing anchor, is what the scope paragraph of §2.6
  already states. The reply's reproductions of P2, of the dropped-anchor cases under P1, and of P4 were
  repeated with our scripts and fresh keys and agree with the second part above (P4 measured once).

Conclusion: unchanged. The figures are real and the post-quantum items are verified outside the reference's
library, but the classical layer is not a clean-room replication, the target sweeps test honest published records
or shallow mutations, and the JCS and interoperability sweeps cover flat objects and one honest case per
direction. The round-2 replication ask in `THESIS.md` (§6 and §12) remains open. No rule, code,
scorer, detector, test, vector or target changed.

---

## Measured after the changes (2026-12-13, Node v24.11.1, Python 3.12.6)

- `npm run test:all`: all nine batteries pass. `challenge/selftest-scorer.mjs`: 264 passed, 0 failed
  (229 at the tag).
- `python -I test/verify_vectors.py test/vectors`: PASS 505, FAIL 0, SKIP 47 (PASS 503 at the tag).
- `node challenge/check-break.mjs --digest`: `8e484cbdcbdf265d8b1c14ad412dd2ca36dbdc7b2122d925fd4b8f810d3ec5bd`.
- The new self-test controls for H1 and H3 were also run against the as-opened `scorer.mjs`: 27 of them fail
  there and all pass after the fix.
- `challenge/target.json` and `test/vectors/` are byte-identical to the tag. `docs/breaks.json` is unchanged.
- After the second part (text only), the same three commands were run again on 2026-12-13 with the same
  results: all nine batteries pass, self-test 264 passed and 0 failed, Python checker PASS 505, FAIL 0,
  SKIP 47, and the same target digest.
