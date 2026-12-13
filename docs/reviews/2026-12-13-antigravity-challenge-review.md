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

## Measured after the changes (2026-12-13, Node v24.11.1, Python 3.12.6)

- `npm run test:all`: all nine batteries pass. `challenge/selftest-scorer.mjs`: 264 passed, 0 failed
  (229 at the tag).
- `python -I test/verify_vectors.py test/vectors`: PASS 505, FAIL 0, SKIP 47 (PASS 503 at the tag).
- `node challenge/check-break.mjs --digest`: `8e484cbdcbdf265d8b1c14ad412dd2ca36dbdc7b2122d925fd4b8f810d3ec5bd`.
- The new self-test controls for H1 and H3 were also run against the as-opened `scorer.mjs`: 27 of them fail
  there and all pass after the fix.
- `challenge/target.json` and `test/vectors/` are byte-identical to the tag. `docs/breaks.json` is unchanged.
