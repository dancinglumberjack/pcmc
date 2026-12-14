# Building and correcting a cryptographic construction with AI agents, and opening it to a public break-it challenge: a first-day record of PCMC v0.2

**PCMC Authors**

13 December 2026

**Status: Draft technical report. Not peer reviewed.** Written by the project's maintainers about their own work, drafted and checked with AI agents, and reviewed by no one outside the project. Its account of events is their own.

---

## Abstract

PCMC v0.2 is a coordination protocol that composes standardized primitives (SHA-256, Ed25519, ML-DSA-65, ML-KEM-768, X25519, HKDF-SHA-256, AES-256-GCM) into five constructions of its own: a hash-chained log, witness-cosigned anchors signed with ML-DSA-65, key-bound delegation, an equivocation detector and a hybrid seal. The composition has no proof and no outside review. It was written with AI coding agents under the maintainers' direction, every reviewer the repository identifies was an AI system, and it opened to a public break-it challenge on 13 December 2026. Three AI-assistant reviews of v0.1 produced 16 triaged findings, 12 reproduced. A design review then raised 19 blocking items, an AI red team run by the maintainers 49 findings, and a spec-versus-code audit 21 mismatches. At head the nine Node test programs report 1,830 passing checks and no failures; a separate Python checker passes 505 and skips the 47 post-quantum and detector items it cannot verify. Within three hours of opening, a maintainer-run review led to three commits of published corrections (errata). They fixed two scorer defects, one reachable on the challenge target, and one discrepancy in the Python checker; corrected a claim that was false as written in the thesis and over-broad in the specification's claim list; and qualified a specification sentence about the detector that was false for a flow the specification permits. A fourth, about six hours after opening, corrected the repository's account of its own review history. No break has been reported to the maintainers, who alone adjudicate what counts as one. The challenge had been open for hours when this was written and no outside attempt is on record, so the absence of a reported break is not evidence of security.

## 1. Introduction

What does the record show when a small construction of standard cryptographic primitives is built, reviewed and corrected mostly by AI agents, with a public adversarial challenge as the outside check?

We do not answer whether the construction is secure, and add nothing to the claims of its specification's section 7. This report describes one project and tests no hypothesis. A related report, WeaveLayer (reference 1), describes in its abstract a framework one engineer builds by directing coding agents that write and review the code.

Terms. "The specification" is `docs/V0.2-DESIGN.md`, "the thesis" `THESIS.md`, "the register" the findings table R1–R22 in specification section 0.1, and "head" commit `ddbb2a7`. "Pre-registered" means written in `docs/GATE-0.md`, which describes itself as written before the work it governs. "Errata commits 1 to 4" (section 4.5) carry three errata sets: commits 1 and 2 are the first and second sets, commit 3 closes an item left open in the second, and commit 4 is the third set.

## 2. What PCMC is

PCMC stands for Proof-Carrying Mesh Coordination. The repository describes it as "A coordination protocol for agent/mesh networks that is tamper-evident, equivocation-detecting, attributable and compromise-bounded within a stated model — and a public break-it challenge to find out whether that is actually true." Those four adjectives are design goals; this report establishes none. "Proof-carrying" means records carry their own signatures and anchors, not that a formal proof exists.

The specification says PCMC "is NOT a new primitive and NOT 'unhackable'". The security of the primitives says nothing about the composition. Every mechanism has prior art, which the repository lists; it says it adds an executable integration profile and a scored challenge.

### 2.1 The constructions

The abstract names the constructions; specification sections 2 to 5 define them, over the encoding of section 1, which is based on RFC 8785 canonical JSON.

- **Anchors.** Statements about a log head, signed by the node with Ed25519 and ML-DSA-65 (FIPS 204) and cosigned by k of n witnesses, 2k > n. A node's ML-DSA key is valid for an epoch; the anchor closing an epoch commits to the hash of the next epoch's key. The verifier holds pins (trusted public keys and parameters) and persists `knownHead` and a monotone `minEpoch` floor.
- **Witnesses and detector.** Witnesses are stateful cosigners. For the detector the specification claims soundness of accusation only (P8 below), not completeness: a real fork gets no verdict when the chain or log proving it is not supplied.

The reference implementation is `src/pcmc.mjs` (840 physical lines) and `src/seal.mjs` (151). Its one declared dependency is `@noble/post-quantum` 0.7.1, whose README says it has not been independently audited, so the ML-DSA-65 and ML-KEM-768 (FIPS 203) operations here rest on that JavaScript implementation.

### 2.2 Claims

The normative list is specification section 7.1, headed "Properties (conditional, as stated)": ten properties, P1 to P10. Three are quoted here, changed only by removing the source's code formatting.

- **P4.** "Compromise bound: as in §2.6: an adversary holding none of sk(1)..sk(e) (it may hold every epoch key ≥ e+1, the node Ed25519 key and every witness key) cannot alter history at or before the closing anchor of epoch e; later history is theirs until ratchet, witness memory or the detector catches it. The bound depends on the erasure of sk(1)..sk(e) (§7.4) and on the verifier's pins and state (§2.6)."
- **P6.** "Equivocation: with 2k > n and honest stateful witnesses, two conflicting anchors cannot both reach quorum; with compromised witnesses they can, and §3.4 attributes the fork to the coordinator and to each double-signing witness."
- **P8.** "Attribution soundness: the detector accuses only principals whose verified signatures are on both records of a proven inconsistency, and gives no verdict on incomplete evidence."

P4 is the corrected wording of 13 December 2026 (section 5.2). The specification follows the list with: "A passing battery proves the pipeline exercises these rules on the cases written down — not that no other case exists."

### 2.3 Non-claims and residuals

Specification section 7.3 lists six non-claims, among them no liveness or freshness guarantee beyond the verifier's own persisted state, no physical key erasure, and no novelty beyond integration. Specification section 7.2 lists eleven residuals, to be read in place of this summary. Among them: a verifier with no persisted state accepts any authentic history, including a prefix, whose last anchor has an epoch at or above `minEpoch`; a stolen or unerased epoch secret stays usable after rotation, with the node Ed25519 key and a witness quorum (or witnesses that lost their state), against a verifier that has not pinned the next epoch's key; any Byzantine witness breaks the quorum intersection argument; and the seal has no forward secrecy for the recipient's long-term key.

The repository's own line: "No security claim is made beyond `docs/V0.2-DESIGN.md` §7."

## 3. Method

### 3.1 Division of labour

By the maintainers' own account, which the repository does not record, the work was written with AI coding agents under their direction, and they decided the disposition of every finding and approved every publication.

The repository states AI agents wrote the test suite, separate critic agents critiqued it, and the audit agent and the 89 red-team agents were separate from the implementing agent. It does not say which model wrote the design or implementation, or whether the "separate" agents were instances of one model; every public commit carries a "Co-Authored-By: Claude Fable 5.2" trailer. Here "separate" means a separate session, not a different model or an independent reviewer.

### 3.2 Review rounds before opening

1. **Three AI-assistant reviews** (GPT, Gemini, Antigravity), prompted by the maintainers with the v0.1 thesis text. Model versions were not recorded. No vendor reviewed, endorsed or sponsored the work. The repository's copy of the Gemini review omits the implementation it wrote but did not run.
2. **Triage.** One agent ran each finding as an executed script against the v0.1 source; a second re-ran and challenged it.
3. **Design review** of the v0.2 draft, before implementation.
4. **Red team** on the first v0.2 implementation.
5. **Spec-versus-code audit**, function by function, after the batteries were green.

{{fig:process}} shows the sequence, with the steps after opening described in section 3.6.

[[FIGURE process | The review and correction process in three lanes: before implementation, before opening, and after opening. The counts are those of section 4.1, and the steps are those of sections 3.2 and 3.6.]]

The project states two rules: make no claim beyond specification section 7, and turn every finding into a named test. Neither held without exception: one specification section 7 claim was over-broad at opening (section 5.2), and errata commits 2 and 3 added no tests (sections 5.2 and 5.3).

### 3.3 The pinned target and the tag

The challenge target is one frozen file, `challenge/target.json` (173,706 bytes), described in specification section 6.1: a log across two epochs with a key rotation, three witnesses at k = 2, a delegation chain and a sealed envelope. The repository states that every secret key for the target was discarded at generation; this cannot be proved from outside.

The scoring command, `challenge/check-break.mjs`, refuses to score unless the target file's SHA-256 equals

```
8e484cbdcbdf265d8b1c14ad412dd2ca36dbdc7b2122d925fd4b8f810d3ec5bd
```

The tag `v0.2` names the opening commit, `2f4214e`.

### 3.4 The scorer decides the outcome

An attacker submits a JSON file of one of five kinds, `anchors` among them. The scorer, run on the submitter's own machine, returns one of 11 outcomes defined in specification section 6.3: eight breaks (among them `equivocation`), one bug (`over-denial`), `none` and `malformed`. With the verifier's `knownHead` pinned, the repository states that only four break outcomes are reachable without a key. {{fig:scoring}} shows the path of a submission.

[[FIGURE scoring | How a challenge submission is scored: the five submission kinds, the digest check of section 3.3, and the 11 outcomes of specification section 6.3, grouped as in section 3.4.]]

The challenge therefore tests a narrow slice of the claims. Obtaining keys is out of scope, the target pins both epochs and the honest head, and the scorer calls no witness function. An unbroken challenge gives no evidence about the compromise bound (P4) or what honest stateful witnesses prevent (P6); the only evidence for those is the project's own tests.

The scorer alone decides what counts as a break, so a scorer error is a challenge error. Its self-test, `challenge/selftest-scorer.mjs`, shows the scorer classifies the listed cases on a fresh target whose keys it holds, not that the protocol is secure. The repository's rule as opened is that a scorer edge case is a harness bug, disclosed as an erratum, counting as neither a break nor a survival. The maintainers call this rule and the order of steps pre-registered, but the public history begins with the opening commit and the pre-registration document was edited for publication that day, so a reader cannot verify that any rule predates opening.

### 3.5 Test batteries and the second-language checker

The reference implementation produced the vectors in `test/vectors/`, so the Node check cannot alone show they are right. `test/verify_vectors.py` (1,244 physical lines) is a Python checker that loads no Node or reference code and reimplements the classical parts. It skips every item needing ML-DSA-65 or ML-KEM-768 and all detector vectors; for those the repository's only checker is the implementation that generated them.

### 3.6 Errata discipline after opening

After opening, the target, the pinned digest, the vectors and the tag may not change. The scorer and its self-test, the checkers, and the specification and thesis text may, with a dated entry in specification section 0.6 giving verdict and disposition, and a commit description stating what did and did not change.

The stated method per reported item: one AI agent reproduced it on a copy of the opened tree; a second, separate agent tried to overturn the result in both directions before anything was edited.

## 4. The record

Test counts were measured for this report on one machine (Windows 11, Node v24.11.1, Python 3.12.6, `cryptography` 44.0.2). Finding counts were read from `docs/TRIAGE-2026-12-06.md`, specification sections 0.1 to 0.6 and `docs/reviews/`.

### 4.1 Reviews before opening

{{tab:reviews}} lists the rounds, {{tab:triage}} the triage verdicts and {{tab:dispositions}} the dispositions.

[[TABLE reviews | Review rounds before opening and their findings as enumerated.]]

| Round | Reviewer | Findings as enumerated |
|---|---|---|
| v0.1 review | GPT; executed code | 2 counterexamples; 10-row property critique; 4 scorer findings |
| v0.1 review | Gemini; static, nothing executed | 5 counterexamples; 5 specification ambiguities; 10 property critiques; 6 harness-gaming vectors |
| v0.1 review | Antigravity; executed code on a maintainer's machine | 10 counterexample rows; 3 underspecifications |
| Design review | Three review topics; performer not stated in the repository | 19 blocking items (D1–D19) |
| Red team | 89 AI agents run by the maintainers; ten review topics | 49 findings: 28 confirmed, 21 contested |
| Test batteries | Test and critic AI agents | 4 defects in the v0.2 code, all fixed |
| Spec-versus-code audit | One separate AI agent | 21 mismatches, 9 ambiguities, 20 unspecified behaviours |

[[TABLE triage | Triage verdicts for the 16 findings from the v0.1 reviews.]]

| Triage verdict | Count | Ids | Meaning |
|---|---|---|---|
| REPRODUCED | 12 | F01, F02, F04, F05, F06, F07, F08, F09, F13, F14, F15, F16 | Accepted; defect in the v0.1 code |
| SPEC_ONLY | 1 | F03 | Text wrong, code right |
| NOT_REPRODUCED | 3 | F10, F11, F12 | Rejected as stated; see section 5.4 |

Of the 12 reproduced findings, 5 needed no key, 5 needed coordinator or witness keys, and 2 (F08, F09) were replication or interface hazards. The second agent agreed with 15 of 16 rows outright and, for F05, kept the verdict but lowered the severity from high to medium.

[[TABLE dispositions | Dispositions of the register, one reviewer suggestion and the audit mismatches.]]

| Item | Disposition |
|---|---|
| Register R1–R22 | 22 rows, each with a v0.2 answer; 14 correspond to a triage finding and 8 to none; F10 and F11 have no row |
| Reviewer suggestion to put the next-epoch key hash on every anchor | Not followed; the transition is pinned to the closing anchor instead |
| Audit mismatches, by kind | 8 specification wrong, 8 wording, 5 string mismatch |
| Audit outcome | 3 code changes; the remainder specification text |

The red-team status table (specification section 0.3) lists the findings in 32 rows: 25 marked fixed and 7 not fixed (1 superseded, 1 not in v0.2, 2 accepted by design, 2 documented residuals, 1 documented non-claim). {{fig:findings}} charts the triage, red-team and audit counts.

[[FIGURE findings | Findings before opening, by round and by verdict or kind: the triage of the v0.1 reviews, the red team and the spec-versus-code audit. The counts are those of the three tables in section 4.1.]]

### 4.2 Test batteries

Measured at head. No battery failed, and only the Python checker skipped anything. {{tab:batteries}} gives the counts and {{fig:batteries}} charts the nine Node batteries.

[[TABLE batteries | Passing checks per test battery at head.]]

| Battery | Pass | Notes |
|---|---|---|
| smoke | 64 | |
| adversarial | 186 | |
| regressions | 396 | 38 ids: 35 with executable checks, 3 N/A (R11, R21, R22) |
| red-team follow-ups | 97 | One check is informational and cannot fail |
| seal | 59 | |
| differential | 122 | Against in-file baseline designs only, not any deployed tool |
| fuzz | 93 | Seed 20261206, 1,500 iterations |
| vector check (Node) | 549 | 14 JSON vector files |
| scorer self-test | 264 | |
| **Total, `npm run test:all`** | **1,830** | Exit 0 |
| Python checker | 505 | 47 skipped |

[[FIGURE batteries | Passing checks per Node test battery at head, largest first. The values are those of the battery table in section 4.2; the Python checker is not drawn.]]

The 47 skips are 9 key derivations, 10 log items depending on ML-DSA signatures or quorum checks, all 21 detector cases, and 7 seal items needing ML-KEM.

### 4.3 After opening: findings

All items below except the last came from one review: on opening day a maintainer ran an AI assistant (Antigravity) against the opened tree. The repository states it is not an independent party. Its ids P1–P4 are written OD-P1 to OD-P4 here, distinct from the properties of section 2.2. The record credits the review for H1, H3 and OD-P2 only. {{tab:after-opening}} lists the items.

[[TABLE after-opening | Items handled after opening, with errata commit, verdict and change.]]

| Id | Errata commit | Verdict | Change |
|---|---|---|---|
| H1 | 1 | Reproduced; scorer erratum, reachable on the pinned target; not a break | Code |
| H3 | 1 | Partly; scorer erratum, not reachable on the pinned target with the reference verifier | Code (two of three points); a comment for the third |
| C1 | 1 | Reproduced; Python checker differed in error type and text only | Code, plus two negative checks |
| S1 | 1 | Reproduced; specification wording, and a hand-edit case that fails closed | Text |
| H2 | 1 | Mechanics reproduce; not a defect; documented scope | Text |
| OD-P1 | 2 | Reproduced; specified and tested behaviour, not a defect | Text |
| OD-P2 | 2 | Partly; claim wording; not a protocol break | Text |
| OD-P3 | 2 | Reproduced; same as S1, second point | None |
| OD-P4 | 2 | Reproduced; specification wording; fails closed | Text |
| Dropped anchors | 2, 3 | Maintainers' own finding while checking OD-P1; see section 5.3 | Text, and one smoke-test comment |

The record for the first and second errata sets states that no break was found; the commit closing the dropped-anchor item states only that no rule, code, detector, vector or target changed. Errata commit 4 corrects the review record (section 5.5). Every "not a break" verdict was reached by the maintainers and their own AI agents. `docs/breaks.json`, which lists only breaks the maintainers have verified, holds an empty list and is unchanged since the tag.

### 4.4 Checks at the tag and now

{{tab:tag-vs-head}} compares the tag and head.

[[TABLE tag-vs-head | Checks and files at the tag and at head.]]

| Item | At the tag (`2f4214e`) | At head (`ddbb2a7`) |
|---|---|---|
| Scorer self-test checks | 229 | 264 |
| Python checker PASS | 503, 47 skipped | 505, 47 skipped |
| `challenge/target.json` SHA-256 | `8e484cbd…c5bd` | Same; same git blob |
| `test/vectors/`, `test/check-vectors.mjs`, `src/`, `check-break.mjs`, `generate-target.mjs` | — | No difference from the tag |
| Files changed under `src/`, `test/`, `challenge/` | — | `challenge/scorer.mjs`, `challenge/selftest-scorer.mjs`, `test/verify_vectors.py`, `test/smoke.mjs` (one comment) |

The 35 added self-test checks come from 39 inserted lines. Of those 35 checks, 27 fail on the as-opened scorer (stated by the repository and re-measured here).

### 4.5 Commit timeline

All six commits are dated 13 December 2026 (-0800). Times are commit times; push times are not recorded. {{tab:timeline}} lists them and {{fig:timeline}} places them on the day.

[[TABLE timeline | Commits on opening day, with commit times and lines added and removed.]]

| Time | Commit | Content | Lines added / removed |
|---|---|---|---|
| 09:51:00 | `2f4214e` | Opening; tag `v0.2`; 60 files | 21,441 / 0 |
| 09:53:53 | `100de1a` | Challenge page wording, 1 file | 6 / 5 |
| 11:21:55 | `3e84a58` | Errata commit 1: scorer, self-test, Python checker, text; 8 files | 310 / 20 |
| 11:51:32 | `29f6f6c` | Errata commit 2: text only; 4 files | 273 / 13 |
| 12:05:51 | `b7eba2a` | Errata commit 3: text and one comment; 3 files | 28 / 15 |
| 15:57:22 | `ddbb2a7` | Errata commit 4: corrections to the review record; text only; 8 files | 142 / 43 |

[[FIGURE timeline | Commits on opening day, 13 December 2026, placed by commit time. The times and contents are those of the commit table in section 4.5; filled markers are commits that changed executable code.]]

The net difference from opening to head is 747 added and 84 removed across 14 files. Only errata commit 1 changed executable code: the scorer by 10 lines added and 6 removed, two of which change behaviour; the self-test by 39 added; the Python checker by 17 added and 1 removed.

## 5. What went wrong

### 5.1 Two scorer defects found after opening

**H1.** Specification section 6.3 said an `anchors` submission whose `logs` field contains a non-array element is `malformed`. The scorer as opened did not check this: it returned `none` for such a submission built from published records, and `equivocation` for a real fork submitted with a junk log element. After the one-line fix both return `malformed`.

One live scoring rule therefore changed about ninety minutes after opening. An `equivocation` result on such a submission, scored before the fix was pushed (commit time 11:21:55), would now be `malformed`. The repository states such forks were built only with every key held and none is known on the pinned target. Under the section 3.4 rule such a result is neither a break nor a survival. Anyone who scored an `anchors` submission with the as-opened scorer should re-score it at head and send it in if they believe it a break.

**H3.** An entry past the published head that repeated a published type and body was not treated as new. The repository states this was not reachable on the pinned target with the reference verifier and the fix changes no outcome. A note frozen inside `target.json` still describes the old rule.

The self-test passed its 229 checks at opening; it lacked cases that would catch either defect.

### 5.2 A claim-wording error in the thesis and specification

OD-P2 was an error in the wording of P4, which as paraphrased in specification section 7.1 at opening named only the key of epoch e. The record (specification section 0.6) shows that an adversary holding an earlier epoch key, the node Ed25519 key and two witness keys (or with two witnesses that had lost their state) rewrote the history from seq 1, and a verifier that pinned only the epoch-1 key accepted it. Persisted verifier state was only a partial cure: a verifier that had ratcheted its `knownHead` at the closing anchor of epoch 1 accepted a re-signed closing anchor committing to a different epoch-2 key, and with it a rewritten epoch 2, because `knownHead` compares an entry hash, not the rotation commitment. Only a `knownHead` past the rewritten entries, or a pin on the next epoch's key, refused the rewrite.

The record's verdict: the code followed specification sections 2.5 and 2.6, the specification section 7.1 paraphrase was over-broad, and one sentence in thesis section 4 was false as written. Persisting the accepted rotation commitment, which would close that case, was left for a later version. The repository states that pins shaped like the target's refused the same adversary, so the challenge cannot exercise this weakness. The correction is text only; no regression test was added.

This was the third time the property was found wrong. The design review found the first draft's forward-security claim false because the epoch transition was not pinned to the committing anchor (D1); the red team found it false again in the first implementation (L1-01); the opening-day review found the published wording false in the thesis and over-broad in the claim list. Separately, a v0.1 forward-secrecy row for the seal was retracted. Treat the property as unsettled until someone outside the project has analysed it.

### 5.3 A false sentence about the detector

At opening, specification section 3.4 said honest multiple anchors per epoch, honest rotations, partial anchor sets and junk logs never produce a fork. But specification section 3.3 lets a coordinator drop an anchor that every witness refused. Following the steps of the project's own smoke test (a flow its code comment at the time called the honest chain), the maintainers found that the detector reports a coordinator fork between the dropped anchor and its replacement. They judged this not a break: the coordinator's signatures are on both records, so P8 holds as literally worded. A reader may reasonably judge instead that a coordinator following the specification can be accused. The fix qualified the sentence and stated that dropping is safe only for an anchor that never left the coordinator. The allowance and the detector are unchanged in v0.2, and no test was added.

### 5.4 Reviewer findings that did not hold, and two that partly did

- **F03.** Two reviewers claimed revoking a parent grant leaves delegated children active. The v0.1 code already denied them; only the thesis text was wrong.
- **F12.** A claim of cross-protocol replay from missing domain separation. No replay was accepted; the hygiene gap was real and fixed with tags.
- **H2 and OD-P1** were judged not to be defects.
- **F10 and F11** (duplicate witness ids counted toward quorum; prototype-named identifiers) partly held. The probes as stated were refused, hence NOT_REPRODUCED, but the second pass recorded under F11 reports the v0.1 code counted one public witness signature twice when repeated under an array-valued id. The published text of that pass is cut off before its conclusion, and the two verdict lines were not changed. v0.2 refuses such an element.

### 5.5 Errors in our own record

As opened, the repository misstated its own review history. The third errata set (E1–E11, specification section 0.6) answered no report: the maintainers checked the repository's statements about the v0.1 reviews against the triage, review files and regression battery, and corrected them, without editing the triage or review files. What was wrong:

- The replies said fourteen findings were real in the v0.1 code, and three documents said the triage reproduces every finding; it ran sixteen and reproduced 12.
- The reply to Gemini said every finding was reproduced (ten of its twelve rows were); the reply to Antigravity said all nine counterexample items were (the review lists ten, and the table omitted one).
- The specification listed four not-reproduced items where the triage has three, credited v0.1 with own-property lookups it did not have, and left out the F11 second-pass probe.
- No register-to-triage mapping was published. The one added shows eight rows (R8, R9, R14, R18–R22) resting on no triage finding.
- Five places overstated the regression battery (35 of 38 ids have checks), and the thesis called F08 and F09 not applicable though the triage reproduced both.

Still undetermined: where "fourteen" came from; the conclusion of the F11 probe, and so whether the thesis sentence that no finding flipped a pre-registered v0.1 win holds for it; how the v0.1 cells of R9, R14, R19 and R20 were established; and whether the published Antigravity review of 6 December is complete, since a reply quotes a phrase not in it. The header comment of `test/regressions.mjs` still reads "one executable check per review finding", because the set changed no code.

### 5.6 The replication standard is not met

The thesis sets a replication standard: an independent re-implementation that reproduces the vectors byte for byte and the PASS/FAIL table of the logical cases, or produces a counterexample.

No independent replication exists. The scripts that arrived with the maintainer-run opening-day review are not one. By the review record, their Python verifier covers 498 of the 549 vector checks, but 337 of its 1,029 non-trivial lines are identical to the repository's checker, so its classical layer is not clean-room, and its 27 logical-case assertions run against the reviewer's own implementation. Of 400 seeded mutations run through both verifiers, 396 were compared (393 agreed in full, 3 gave the same verdict with a different error string) and 4 were lost to an error in the maintainers' comparison script; the repository says this agreement says less than a clean-room result would. The scripts are not in the repository, so a reader cannot check this account.

### 5.7 Opening out of order

The challenge was opened ahead of the pre-registered order. Three steps were outstanding at opening and still are: a second cross-AI round on v0.2 (which asks for the replication of section 5.6); an insider red team "with a sealed target and no keys"; and a comparison against deployed tools. The repository records this as a deviation.

## 6. Limitations

- **All identified reviewers were AI systems arranged by the maintainers**; the design review's performer is not stated. No human cryptographer has reviewed the work.
- **No property has a security proof.** There has been no model checking, formal proof or external cryptanalysis. The specification's assumption names for P1 (tamper evidence) and P2 (authenticity) are labels, not reductions. That the seal holds if either ML-KEM-768 or X25519 holds is asserted for the project's own key-derivation combiner, not proved.
- **Post-quantum protection is partial.** Entry, delegation-hop and seal sender signatures are Ed25519, so per-entry authenticity and the authority chain are classical.
- **No implementation-security review.** The specification does not address side channels or constant-time behaviour. Key erasure is best-effort in a garbage-collected runtime, and P4 depends on erasure the reference implementation cannot guarantee.
- **No complete threat model and no performance result is claimed**, as the thesis says.
- **One project, no controlled comparison.**
- **An unbroken challenge is weak evidence.** The challenge opened on the date of this report, with no scored result and no outside attempt recorded. The repository itself says a surviving challenge shows resistance to the people who tried, under the rules set, at these parameters, and nothing more.
- **Pre-registration cannot be verified from outside** (section 3.4).
- **AI reviewers may share blind spots with AI authors.** The claim-wording error in section 5.2 survived every pre-opening round that saw the v0.2 text (design review, red team, test batteries, audit).
- **No reviewer outside the project's own agents saw v0.2 before it opened.** The three AI-assistant reviews were of v0.1, from which v0.2 is a breaking change.
- **Much of the evidence cannot be re-run or checked.** The reviewers' code, the triage scripts and the v0.1 source are not in the repository; triage cells are truncated; the Gemini review copy is abridged, the GPT review's accompanying files are not included, and whether the Antigravity copy is complete is undetermined; the opening-day review is published only as the maintainers' summary (the challenge brief's promise of verbatim reports now covers only reports sent in, and none has been).
- **Test counts were measured on one machine**, the fuzz battery with one seed.

## 7. What we would do differently, and next steps

- **Review the scorer before opening**, clause by clause against specification section 6.3; that would have found H1.
- **Check claim paraphrases against the sections they summarize**, with an agent that has not seen the summary.
- **Complete the pre-registered order before opening.**
- **Keep counts by script**; several errors in section 5.5 were counting errors in prose.
- **Record model versions and keep reviewer artefacts**; neither was done for the v0.1 reviews.

Next steps, in order:

1. Independent replication to the thesis standard (section 5.6).
2. Review by a human cryptographer.
3. A v0.3 decision on dropped anchors (section 5.3): change the allowance or the detector.
4. The outstanding pre-registered steps (section 5.7).

## 8. Availability

### 8.1 Layout

`THESIS.md` is the narrative and replication guide; `RED-TEAM-BRIEF.md` the challenge rules. `docs/` holds the specification, triage, reviewer replies, `reviews/`, the pre-registration and `breaks.json`; `src/` the reference implementation; `test/` batteries, vectors and checkers; `challenge/` the target, scorer, scoring command and self-test.

### 8.2 License

MIT. Copyright (c) 2026 The PCMC Authors. The software carries no warranty.

### 8.3 Reproducing the numbers

This report was added to the repository in a commit after `ddbb2a7`; that commit adds the `paper/` folder and one README line and changes nothing the report measures.

Requirements: Node 22 or later; the Python checker needs Python 3.12 with `cryptography`. Do not run the target or vector generators; the target generator replaces the pinned target.

The target check, then section 4.2:

```bash
npm ci
node challenge/check-break.mjs --digest
npm run test:all
python -I test/verify_vectors.py test/vectors
```

`npm run test:all` runs the section 4.2 batteries in order with no grand total; smoke and red-team follow-ups print no total, so count their lines beginning with `PASS`.

The second command prints `{ target, bytes }`: `target` must equal the section 3.3 digest, `bytes` must be 173706 and the exit status 0.

Sections 4.4 and 4.5:

```bash
git log --stat
git diff --stat 2f4214e..ddbb2a7
git diff --stat v0.2 HEAD -- challenge/target.json test/vectors test/check-vectors.mjs challenge/check-break.mjs challenge/generate-target.mjs src
git diff -U0 v0.2 HEAD -- challenge/selftest-scorer.mjs
```

The third must print nothing. The tag-side figures in section 4.4 come from the self-test and the Python checker run on a `git archive v0.2` export.

To score a submission: `node challenge/check-break.mjs <your-submission.json>`.

## References

1. Weiliang Liu. "WeaveLayer: A General-Purpose Inference Framework Designed to Be Built by Coding Agents". arXiv:2612.03253.
2. PCMC v0.2 specification. `docs/V0.2-DESIGN.md` in the PCMC repository, tag `v0.2` and later errata.
3. FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM).
4. FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA).
5. RFC 8785, JSON Canonicalization Scheme (JCS).
6. RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA).
7. RFC 7748, Elliptic Curves for Security.
8. RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
