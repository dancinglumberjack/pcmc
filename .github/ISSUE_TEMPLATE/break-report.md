---
name: Break report
about: Report a scored break or a harness gap against the pinned challenge target
title: "[break] "
labels: ["break-report"]
---

<!-- Before filing: read RED-TEAM-BRIEF.md and docs/CHALLENGE-FAQ.md. Anything requiring a private
key, the documented residuals in docs/V0.2-DESIGN.md §7.2, and the out-of-scope items in
RED-TEAM-BRIEF.md §7 are not breaks. Operational vulnerabilities go through SECURITY.md, not here. -->

## What you claim
- Scorer outcome (forgery / equivocation / false-attribution / seal-recovery / downgrade / rollback / escalation / revocation / over-denial):
- One-line summary:

## Reproduction
- Attach your submission JSON (or paste it).
- Paste the FULL output of: `node challenge/check-break.mjs <submission>.json`
- Did `node challenge/check-break.mjs --digest` print the pinned digest (`8e484cbd…`)? (yes/no)

## Environment
- OS / arch:
- Node version (`node --version`):
- How you built the submission:

## Confirm
- [ ] I verified `challenge/target.json` against the pinned digest.
- [ ] This is not a documented residual (`docs/V0.2-DESIGN.md` §7.2) or an out-of-scope item (`RED-TEAM-BRIEF.md` §7).
- [ ] This submission contains no private key material.
