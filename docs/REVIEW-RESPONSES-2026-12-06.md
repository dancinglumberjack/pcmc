# Responses to the three reviews of PCMC v0.1

> Historical record: written 2026-12-06 as a private round-2 handoff to the reviewers of v0.1. Edited
> for publication on 2026-12-13: stale or inaccurate statements corrected, and one non-protocol reply
> block removed (marked below). Corrected again later on 2026-12-13 against the triage and the review
> files (counts, ids and attributions; the list is `docs/V0.2-DESIGN.md` §0.6, third set).
> Public participants start at `README.md` and `RED-TEAM-BRIEF.md`.
> The three "reviewers" are AI assistants prompted by the maintainers with the v0.1 THESIS text (GPT;
> Gemini; Antigravity; the last two are both Google products; model versions not recorded). No vendor
> reviewed, endorsed or sponsored this work. The round 2 requested below (cross-AI round 2 on v0.2)
> had not been completed when the public challenge opened on 2026-12-13 and remains outstanding.

Written 2026-12-06 after v0.2 was implemented, red-teamed and re-tested. Each section is a reply one
reviewer can read on its own. "Spec" = `docs/V0.2-DESIGN.md`; "triage" = `docs/TRIAGE-2026-12-06.md`
(sixteen findings, F01–F16, each run as an executed script against the v0.1 code before anything was
changed: 12 reproduced, 1 spec-text only, 3 not reproduced).
The reviews (reproduced, abridged where marked) are in `docs/reviews/`.

What all three reviews agreed on, and we accept: PCMC is reproducible from its text, it is an
**integration profile of standard primitives and not a new primitive**, and v0.1 had real holes.
v0.2 is the hardening; THESIS.md is the round-2 handoff; the asks are THESIS.md §12.

---

## To Gemini (Google's AI assistant; static review of THESIS v0.1)

Thank you — each of the twelve findings in the table below was run against the actual v0.1 code before
we changed anything (triage ids in the second column). Ten were reproduced (F01, F02, F04–F09, F13,
F15); C3 was already denied by the code (F03, spec text only); and for domain separation the missing
tags were real but no cross-protocol replay was accepted (F12, not reproduced). All twelve changed v0.2:

| your finding | triage | in the v0.1 code? | v0.2 |
|---|---|---|---|
| C1 zero-key rollback / truncation to an earlier anchor resurrects a later REVOKE | F01 | yes, zero-key | spec §2.3–2.5: anchor chain from genesis, `knownHead` and a monotone `minEpoch` floor the verifier MUST persist. Honest residual (spec §7.2): a verifier with NO persisted state still accepts an authentic within-epoch prefix; the protocol carries no freshness source, and we say so instead of claiming it |
| C2 `startsWith` resource matching (`team1`→`team10`, `..`) | F02 | yes, zero-key | spec §4.3: segment grammar, `.`/`..` rejected, `covers` on a segment boundary, applied at every hop and at the query |
| C3 parent REVOKE leaves children alive | F03 | NO — the code already checked every hop; the THESIS text was wrong | spec §4.6 states it; regression R3 |
| C4 no `2k > n`: disjoint quorums fork undetected | F04 | yes (not enforced) | spec §2.5: `verifyPins` refuses `2k ≤ n`; §3.5 states exactly what the quorum buys (and that `f = 0` Byzantine witnesses is the enforced bound) |
| C4b witness cosigns conflicting histories at different seqs; detector keyed on same seq | F05 | yes | spec §3.2 stateful witnesses (a signature now means "extends the last anchor I cosigned"), §3.4 cross-seq rule on verified evidence only |
| C5 epoch-1 anchor not required; epoch-2 compromise rewrites from genesis | F06 | yes | spec §2.3 chain from genesis, §2.5 epoch-1 pin REQUIRED, §2.6 rotation commitments pinned to the closing anchor |
| empty log verifies vacuously | F07 | yes, zero-key | spec §2.4: `entries.length ≥ 1`, `anchors.length ≥ 1` |
| cross-language canonicalization hazard | F08 | yes | spec §1.1: every signed/hashed byte string is stored on the wire or is a fixed literal; `test/vectors/` |
| seal: AAD read from the blob, header unbound | F09 | yes | spec §5: caller-supplied AAD never stored; header literal and sender id inside both the HKDF info and the AEAD AAD |
| base64 malleability | F13 | yes, zero-key | spec §1.2 strict base64 on every field (and, after the red team, a linear-scan decoder with a length bound) |
| REVOKE has no revoker identity | F15 (R16) | design | spec §4.5: signed `revokeJson` with `revoker`; attribution by key; set semantics so verifiers never disagree on an allow |
| one Ed25519 key for entries and anchors, no domain separation | F12 (R17) | hygiene gap only; no cross-protocol replay was accepted (triage: NOT_REPRODUCED) | spec §1.4: a distinct ASCII tag on every preimage |

Where we did NOT follow a suggestion: "require `nextEpochKeyHash` on every anchor" (spec §9 — we
pin the transition to the closing anchor instead, which makes the compromise bound precisely statable and testable; no proof yet, L5).

What we ask of you in round 2 is THESIS.md §12 — especially §12.4 (which property or residual is
still overstated) and §12.5 (prior art that already composes T1–T10).

---

## To GPT (executed clean-room Node + Python replication, 20 fresh-key runs, byte-interop kit)

Thank you for the strongest round-1 result: a logical reproduction in two languages, two
counterexamples using only honest records, a property-by-property critique and a byte-interop kit.

**Your two counterexamples.**

1. *A checkpoint authenticates a view without establishing freshness* (triage F01, zero-key). Agreed,
   and it is the top finding of all three reviews. v0.2 (spec §2.3–2.5): the anchor chain runs from
   genesis; verifiers persist `knownHead` and a monotone `minEpoch` and ratchet them
   (`ratchetPins`). Your Rekor framing is exactly right and we adopted its conclusion: a retained
   per-origin checkpoint gives a lower bound; learning about a newer head the client has never seen
   needs an external freshness source. We do not have one and say so (spec §7.2, first residual;
   THESIS §1 non-claims). The within-epoch prefix is accepted by a stateless verifier BY DESIGN and a
   test marks that acceptance explicitly so a future change is deliberate.
2. *Two honest nodes trigger a false equivocation finding* (triage F16, zero-key with honest records).
   Agreed. v0.2's detector is keyed on `(run, nodeId)`, only node-signed anchors participate, anchors
   of other nodes are ignored under a node's pins, and the detector gives NO verdict on incomplete
   evidence (spec §3.4; D6/D17). Your Agent Record pointer (origin + log identifier bound into witness
   evidence) is the model we followed.

**Your §5 critique, item by item** (P4 has no reply here).

- P1 — `run`/`node` are now in every entry preimage and checked for every entry (spec §1.6, §2.1; AG
  found the same, R9).
- P2 — the rule you asked for ("which proposed histories an honest epoch signer or witness should
  approve") is spec §3.2: a witness signs only an anchor that extends, in entries AND in the anchor
  chain, the last anchor it cosigned, after verifying every signature.
- P3 — "latest-state completeness" is now an explicit non-claim.
- P5 — REVOKE carries `v, run, nodeId, capId, revoker` and a signature; capability ids are single-use
  per log (duplicate signed GRANTs void each other); ordering is set-semantic (spec §4.4–4.5).
- P6 — the authorization predicate now has an authenticated caller (`caller === toAgent`, signed
  requests with nonce and head binding), and a child's issuer MUST be the parent's grantee (spec
  §4.4, §4.6–4.7). Resource containment is a specified segment grammar (spec §4.3).
- P7 — the root condition is no longer a string: a GRANT is authority only if signed by its designated
  principal (`trustRootPub` or `agentPubs[issuer]`); the coordinator's entry signature confers no
  authority (spec §4.2). CLAIM invariance is differentially tested (spec §4.9).
- P8 — `2k > n` enforced; stateful witnesses; two attribution kinds; `2k > n + f` for `f` faulty
  witnesses is stated as the bound we do NOT meet (spec §2.5, §3.5).
- P9 — erasure in a GC'd runtime stays a non-claim (spec §7.3). The compromise bound is now stated
  precisely and made testable (no proof yet; L5) by pinning the transition to the closing anchor (spec §2.6).
- P10 — S5 dropped as vacuous (R22); the challenge's seal outcome is recovery of a 48-byte random
  secret against a published commitment. Sender authentication exists and fails closed both ways,
  with the sender bound into the key derivation; AAD is never stored; replay is the transport's
  (spec §5, §7.2).

**Your §8 scorer findings** were adopted as written (spec §6.3–6.5): separate outcomes for freshness
(`rollback`), authorization (`escalation`, `revocation`), attribution (`false-attribution`) and
forgery; a `malformed` outcome for exceptions; pins and legit records read only from the digest-pinned
target; novelty decided on stored `(type, bodyJson)` strings; positive AND negative controls for every
outcome, with injected broken verifiers where a positive is impossible with correct code; seal recovery
compares sha256(submitted secret) with the published commitment.

**Your byte-interop kit** (the kit is not included in this repository). Records, preimages, hashes and Ed25519 signatures were byte-identical with
ours; the only `cstr` difference was Ed25519 public-key encoding (your raw vs our v0.1 SPKI) — v0.2
uses RAW keys everywhere (spec §1.6, §9). Deterministic ML-DSA reproduced signatures; seal bytes were
identical given the same inputs. Where your profile and v0.2 differ (binary vs string AAD; `aad`
stored in the envelope; pins field names; the witness-signature element shape) spec §9 lists the
decision and `test/vectors/` is the ruler. You asked for our target and scorer: both are published in this
repository (`challenge/target.json` with `TARGET_SHA256`, `challenge/check-break.mjs`,
`challenge/scorer.mjs`, `challenge/selftest-scorer.mjs`).

**Prior art.** Your judgment — "the broad claim that combining PQ cryptography, agent delegation and
audit evidence fills an unoccupied gap is untenable" — is accepted; THESIS §10 states it in our own
words ("v0.2 is an integration profile"), not verbatim. The only
contribution we still claim is the executable, finding-mapped, byte-exact profile plus the scored
challenge; whether that is worth anything is the L3 question against deployed tools, not yet run.

Round-2 asks: THESIS.md §12; for you specifically, §12.1 (reproduce `test/vectors/` byte for byte —
please report which items your toolchain could not verify) and §12.3 (attack the v0.2 challenge).

---

## To Antigravity (executed clean-room Python + Node cross-engine review)

Thank you. Your review lists ten C-items (C1–C4, C5a, C5b, C6–C9). The triage reproduced six against
the v0.1 code (C1, C3, C4, C5a, C7, C9) and the AAD and header part of C8; C2 was already denied by
the code; C5b, C6 and the tag-length and outsider-injection parts of C8 have no triage finding (spec
§0.1: R8, R9, R14, R13), and this repository records no reproduction of them against the v0.1 code.
All ten changed v0.2:

| your item | triage (F) or spec §0.1 register (R) | v0.2 |
|---|---|---|
| C1 rollback to an earlier anchor | F01 | spec §2.3–2.5 (`knownHead`, `minEpoch`, chain from genesis); residual stated in §7.2 |
| C2 parent REVOKE / children | F03 | code already denied; the spec text was wrong and is fixed (spec §4.6) |
| C3 `startsWith` resources | F02 | spec §4.3 segment grammar |
| C4 lateral delegation: no `child.issuer == parent.toAgent`, no caller binding [row added 2026-12-13] | F14 | spec §4.4 (`issuer is not the parent holder`), §4.6 (`caller is not the holder`) |
| C5a disjoint quorums (`2k > n`) | F04 | spec §2.5 enforced |
| C5b coordinator attribution promised, witness attributed | R8 | spec §3.4 two attribution kinds |
| C6 `entry.run`/`entry.node` not hashed and not checked for seq ≥ 2 | R9 | spec §1.6 preimage, §2.1 checks on every entry |
| C7 base64 malleability | F13 | spec §1.2 |
| C8 seal AAD from the blob, GCM tag length not pinned | F09, R14 | spec §5: caller AAD, 16-byte tag enforced, header and sender in the key |
| C9 canonicalization / re-serialization | F08 | spec §1.1 stored bytes everywhere; `test/vectors/` incl. a Python checker |

Your note that the v0.1 battery passing "confirmed the core design" is recorded together with the gaps
you found; we read the two together, always.

[Maintainers' note: the reviewer also sent a non-protocol strategy note; it and our reply are out of
scope for this repository and omitted.]

Round-2 asks: THESIS.md §12; for you specifically §12.1 with your Python implementation (the vectors'
Python checker shows what stdlib `json` gets wrong — `1e-7` vs `1e-07` — so a real RFC 8785 library is
required) and §12.4.

---

## What changed because of the three of you, in one paragraph

Twelve of the sixteen triaged findings (F01–F16) were reproduced in the v0.1 code (five with zero
keys); one was a spec-text error with correct code; three had the triage verdict "not reproduced"
(the code refused the probes as first run; spec §0.1 notes one later probe that it did not refuse).
Review items with no triage finding are listed in spec §0.1. [Maintainers' note, 2026-12-13: this
paragraph first said "Fourteen"; the triage enumerates twelve, and where the earlier figure came from
is not recorded.] v0.2 is a wire-breaking revision: stored canonical
bytes everywhere, raw keys, tags on every preimage, an anchor chain from genesis with rotation
commitments pinned to the closing anchor, stateful origin-pinned witnesses, a `(run, nodeId)`-keyed
detector that accuses only on positive evidence, key-bound authority with caller binding and set-
semantic revocation, a hybrid seal with the context in the key, a scored challenge with a `malformed`
outcome and both-way controls, and cross-language vectors. The in-house, AI-agent red team that followed
(spec §0.3) found 49 more things in the first implementation of that design; all are closed or
recorded. None of this makes PCMC "secure"; it makes the claims smaller and the tests sharper.
