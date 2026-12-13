# Contributing to PCMC

PCMC is a specification, a reference implementation, and a public break-it challenge. The most
valuable contribution is **a break** — a demonstration that one of the stated properties does not
hold. Code and documentation contributions are welcome too. The project optimizes for
**correctness and honesty over features**.

Read [`docs/V0.2-DESIGN.md`](docs/V0.2-DESIGN.md) §0 (the honesty contract) and §7 (the
non-claims) before contributing. Two rules carry the project:

1. **No claim beyond spec §7.** Don't add language that implies the protocol is "unhackable",
   proven, or secure beyond what §7 states. Every mechanism cites its prior art; PCMC is an
   *integration profile* of standard primitives, not a new primitive.
2. **Every finding becomes a named test.** When a real issue is confirmed it gets a regression
   check (see `test/regressions.mjs`: checks keyed by finding id; R11, R21 and R22 are N/A) so it can never silently return.

## Breaking the challenge

This is the headline invitation. See [`RED-TEAM-BRIEF.md`](RED-TEAM-BRIEF.md) for the brief
and [`docs/V0.2-DESIGN.md`](docs/V0.2-DESIGN.md) §6 for the exact scoring.

- You get `challenge/target.json`: all public keys, valid signed logs, and a sealed secret with
  its commitment — and **no secret key**.
- Build a submission and score it: `node challenge/check-break.mjs <submission>.json`.
- Outcomes: `forgery`, `rollback`, `downgrade`, `escalation`, `revocation`, `equivocation`,
  `false-attribution`, `seal-recovery` (breaks); `over-denial` (bug); `none`; `malformed`.
- Open an issue in this repository with the "Break report" template; attach the submission JSON
  and the full check-break output. [`SECURITY.md`](SECURITY.md) explains
  how breaks and operational vulnerabilities are handled differently.

## Code and documentation

- **Setup:** Node >= 22, then `npm ci`.
- **Before you open a PR, everything must pass:**

  ```
  npm run test:all
  npm run vectors:py      # Python 3.12 + cryptography; ML-DSA/ML-KEM items SKIP without a FIPS 203/204 lib
  ```

- **Do NOT regenerate the pinned challenge target.** `npm run gen` rewrites
  `challenge/target.json`, which is pinned by SHA-256 in `challenge/check-break.mjs`. A PR that
  changes those bytes fails the digest check and will not be merged. Protocol vectors are
  regenerated only deliberately, with `PCMC_TEST_HOOKS=1 node test/gen-vectors.mjs`, and the byte
  change must be reviewed.
- **Line endings are LF** (`.gitattributes`); the byte-pinned files check out verbatim on every
  platform.
- **New behavior needs a test;** new cryptographic mechanisms need a prior-art citation in the
  spec.
- **External reviews** are stored under `docs/reviews/` (reproduced, abridged where marked) and treated as data, then triaged
  against the code before anything changes.

## Developer Certificate of Origin

By contributing you certify the [DCO](https://developercertificate.org/): that you wrote the
contribution or otherwise have the right to submit it under the project's MIT license. Sign
off your commits:

```
git commit -s -m "your message"
```

## Reporting privately

Not every issue is a public break. For operational vulnerabilities (crashes, dependency
advisories, supply-chain concerns), follow the coordinated-disclosure path in
[`SECURITY.md`](SECURITY.md) rather than opening a public issue.
