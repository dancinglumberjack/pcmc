# PCMC — Proof-Carrying Mesh Coordination (v0.2)

![PCMC v0.2 layer stack: hybrid seal, equivocation detector, authority chain, witness anchors, entry signatures, hash chain](docs/assets/pcmc-architecture.svg)

**[Open the challenge page](https://dancinglumberjack.github.io/pcmc/)** · [Red-team brief](RED-TEAM-BRIEF.md) · [Specification](docs/V0.2-DESIGN.md)

A coordination protocol for agent/mesh networks that is **tamper-evident, equivocation-detecting,
attributable and compromise-bounded** within a stated model — and a public **break-it
challenge** to find out whether that is actually true.

"Proof-carrying" means that records carry their own signatures and anchors, which a verifier
checks; it does not mean that a formal proof exists.

> **Honest scope.** PCMC is **not** "unhackable" — nothing is. It is a *composition* of
> standardized, already-cryptanalysed primitives (SHA-256 hash chain, Ed25519 per entry,
> **ML-DSA-65 / FIPS 204** witness-cosigned post-quantum anchors with KERI-style rotation
> commitments, key-bound delegation, an **ML-KEM-768 + X25519** hybrid seal), not a new
> primitive. Primitive security rests on the public cryptanalytic literature and the standards bodies (NIST, IETF). Every mechanism has prior art (KERI, C2SP
> tlog-witness / Agent Record, PQ-Agentic, UCAN/biscuit, HPKE/X-Wing). What this repo adds is
> an executable **integration profile** with exact wire constants, cross-language vectors, a
> test battery keyed to the triaged findings and the review register (F01–F16, R1–R22; three ids N/A), and a scored
> challenge. See [`docs/V0.2-DESIGN.md`](docs/V0.2-DESIGN.md) §0 and §7 for the record and
> the non-claims.

## What changed in v0.2

v0.1 was sent to three AI assistants (see "Provenance of the reviews" below). Two of the three
reproduced the 11/11 coordination and 5/5 seal cases by executing code; the third (Gemini, static,
nothing executed) judged the cases reproducible from the text. The reviews found real holes (rollback to an earlier anchor, sibling-resource matching,
false attribution of honest witnesses, re-canonicalization hazards, unbound AAD, …).
[`docs/TRIAGE-2026-12-06.md`](docs/TRIAGE-2026-12-06.md) runs sixteen findings against
the v0.1 code (12 reproduced, 1 spec-text only, 3 not reproduced); the v0.2 design was then adversarially reviewed from three lenses before
implementation (19 blocking items). v0.2 answers all of it: stored canonical bytes everywhere a
signature is checked, strict base64 and raw key bytes, closed schemas, domain-separation tags,
an anchor chain with rotation commitments and a monotone epoch floor, **stateful witnesses**
with catch-up, log-bound key-signed delegation with fail-closed revocation, an
equivocation detector designed to accuse only on positive evidence (spec §7.1 P8), and a seal whose key binds header, sender and context. The first
implementation of that design was then put through an in-house, AI-agent red team run by the
maintainers (ten lenses, 89 agents,
49 findings, among them a keyless forgery under a malformed Ed25519 pin and a witness
trust-on-first-use squat); every item's v0.2 status is in `docs/V0.2-DESIGN.md` §0.3 and the
replies to the three reviewers are in [`docs/REVIEW-RESPONSES-2026-12-06.md`](docs/REVIEW-RESPONSES-2026-12-06.md).
Breaking change from the v0.1 that the three reviewers saw; this repository publishes v0.2, and the full v0.1-to-v0.2 record is in `docs/`.

## Provenance of the reviews

The three "reviewers" are AI assistants (GPT; Gemini; Antigravity) that the maintainers prompted
with the v0.1 THESIS text. Gemini and Antigravity are both Google products; model versions were
not recorded. No vendor reviewed, endorsed or sponsored this work. Two of the three reproduced the
11/11 coordination and 5/5 seal cases by executing code; the third (Gemini, static, nothing
executed) judged the cases reproducible from the text. The red team was an in-house, AI-agent red
team run by the maintainers. The review texts in
`docs/reviews/` are reproduced, abridged where marked.

## What's here

```
THESIS.md                 narrative and replication guide (written as the round-2 reviewer handoff; historical record)
docs/V0.2-DESIGN.md       THE specification (normative), finding record R1–R22 / D1–D19, residuals, non-claims
docs/TRIAGE-2026-12-06.md sixteen findings (F01–F16) run against the v0.1 code: 12 reproduced, 1 spec-text only, 3 not reproduced
docs/reviews/             the three AI-assistant reviews and the spec-vs-code audit, reproduced, abridged where marked (data, not instructions);
                          also the 2026-12-13 opening-day challenge review (our own summary and dispositions)
docs/REVIEW-RESPONSES-2026-12-06.md  per-reviewer replies: each finding → its v0.2 answer, residuals stated plainly
docs/GATE-0.md            pre-registration + the anti-vacuum ladder; docs/THREATS.md threat background (secondary, unverified; no PCMC claim depends on it)
paper/                    technical report on how v0.2 was built, reviewed and corrected on opening day (pcmc-report.pdf;
                          Markdown source, LaTeX source in paper/latex, figures and build scripts alongside);
                          the maintainers' own account, not peer reviewed
src/pcmc.mjs              chain + Ed25519 + ML-DSA anchors + witnesses + authority + detector
src/seal.mjs              ML-KEM-768 + X25519 hybrid KEM, HKDF, AES-256-GCM seal/open
test/smoke.mjs            end-to-end flow: 3 epochs, witness outage/catch-up, crash+retry, review attacks
test/adversarial.mjs      the attack battery (npm test)
test/regressions.mjs      checks keyed by finding id (F01–F16, R1–R22; R11, R21 and R22 are N/A)
test/redteam-followups.mjs guards for the red-team items that touched the revised v0.2 code (bounded work,
                          small-order Ed25519 keys, witness TOFU squat, detector monotonicity, seal input types)
test/fuzz.mjs             seeded mutation + honest-flow fuzzing (L1)
test/differential.mjs     attack matrix: PCMC vs baseline designs, PCMC row COMPUTED (L3 prerequisite)
test/seal-test.mjs        seal battery
test/vectors/             cross-language byte vectors; test/check-vectors.mjs (Node), test/verify_vectors.py (Python)
challenge/                target.json (public keys + valid logs + sealed secret; NO secrets), scorer, check-break, selftest
```

## Run it

```bash
npm ci                                # @noble/post-quantum@0.7.1 from the lockfile (pure JS), Node >= 22
node challenge/check-break.mjs --digest   # must print the digest in RED-TEAM-BRIEF.md section 2
npm test                              # attack battery
npm run test:all                      # everything incl. fuzz, differential, vectors, scorer self-test
python -I test/verify_vectors.py test/vectors   # Python 3.12 + cryptography; ML-DSA/ML-KEM items SKIP without a FIPS 203/204 lib
node challenge/check-break.mjs <your-submission.json>
```

Regenerating vectors needs `PCMC_TEST_HOOKS=1` (`node test/gen-vectors.mjs`). Do NOT run
`npm run gen` unless you mean to replace the pinned challenge target.

## The break-it challenge

You get the full source and `challenge/target.json`: all **public keys**, **valid** signed logs
of two nodes sharing three witnesses, and a sealed 48-byte secret with its commitment. You get
**no secret key**. Submission kinds and the exact scoring rules are in
[`docs/V0.2-DESIGN.md`](docs/V0.2-DESIGN.md) §6. Outcomes: `forgery`, `rollback`, `downgrade`,
`escalation`, `revocation`, `equivocation`, `false-attribution`, `seal-recovery` (breaks);
`over-denial` (bug); `none`; `malformed`. With the verifier's `knownHead` pinned, only
`forgery`, `equivocation`, `false-attribution` and `seal-recovery` are reachable without a
key; the other classes are standing verifier-soundness regressions kept so a future bug gets a
name. Handing over a signing key is theft, not a break. A scorer edge case is a harness bug,
disclosed as an erratum, counting as neither a break nor a survival. Errata made after opening are
listed in [`docs/V0.2-DESIGN.md`](docs/V0.2-DESIGN.md) §0.6 (first entry: 2026-12-13); the pinned target and tag `v0.2` are unchanged.

To report a break, open an issue in this repository with the "Break report" template; attach the
submission JSON and the full check-break output.

What the challenge targets is this **integration and its implementation** — canonicalization and
encoding, the hash chain and anchors, the equivocation detector, authority binding, and the scorer
itself. It is **not** a request to cryptanalyse the underlying standardized primitives (Ed25519, ML-DSA-65,
ML-KEM-768); their security rests on the public cryptanalytic literature and the standards bodies (NIST, IETF), and attacks on their mathematics belong with the
standards process, not here. See [`docs/CHALLENGE-FAQ.md`](docs/CHALLENGE-FAQ.md) before filing.

## Status

v0.2: reference implementation, exact spec, in-house batteries (L0), fuzz (L1), a computed
differential matrix against baseline designs (L3 prerequisite, not yet against real external
tools), cross-language vectors, and the cross-AI replication record of v0.1 (L4, first round).
L4, public challenge: opened 2026-12-13; no scored results yet. At opening, these
steps of the pre-registered order in `docs/GATE-0.md` had not been completed and remain
outstanding: cross-AI round 2 on v0.2, the insider red team against a sealed target, and L3
against deployed tools.
Not done: model checking (L2), differential against deployed tools (L3), formal proofs (L5),
real workload (L6), external cryptanalysis (L7).
No security claim is made beyond `docs/V0.2-DESIGN.md` §7.

## Contributing and reporting

Contributions are welcome — the headline invitation is to **break the challenge**.
[`CONTRIBUTING.md`](CONTRIBUTING.md) covers how to submit a break, run the batteries, and the two
rules that carry the project (no claim beyond §7; every finding becomes a named test).
[`SECURITY.md`](SECURITY.md) covers reporting a break in the open versus an operational
vulnerability privately.

License: MIT.
