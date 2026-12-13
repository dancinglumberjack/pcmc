# Security policy

PCMC is a cryptography **research artifact** — a protocol specification, a reference
implementation, and a scored break-it challenge. It is published so that people will try to break
it. It carries no warranty (MIT, "AS IS"), and it makes **no security claim beyond
[`docs/V0.2-DESIGN.md`](docs/V0.2-DESIGN.md) §7**.

There are two different things you might find, and they have different reporting paths.

## 1. A break of the protocol — report it in the open

If you can produce one of the challenge outcomes — `forgery`, `rollback`, `downgrade`,
`escalation`, `revocation`, `equivocation`, `false-attribution`, or `seal-recovery` — from the
public material and **no secret key**, that is a *result*, not a secret. Surfacing these in public
is the entire point of the project.

- Reproduce it against the pinned target: `node challenge/check-break.mjs <submission>.json`.
- Read the rules first: [`RED-TEAM-BRIEF.md`](RED-TEAM-BRIEF.md) and
  [`docs/V0.2-DESIGN.md`](docs/V0.2-DESIGN.md) §6 define what counts as a break, a bug, or
  `none` / `malformed`.
- Open an issue in this repository with the "Break report" template; attach the submission JSON
  and the full check-break output. A verified break is credited to
  you and folds back into the spec: the over-stated property moves to the §7 residual list, the
  claim shrinks, and a named regression test is added.

Handing over a signing key is theft, not a break. A scorer edge case is a harness bug, disclosed
as an erratum — counting as neither a break nor a survival.

## 2. An operational vulnerability — report it privately first

Some issues are not challenge outcomes: a crash or denial-of-service in the reference code, a
dependency advisory, a supply-chain problem in the tooling, or anything whose public disclosure
would put *users of the code* at risk before a fix exists. For these, use coordinated disclosure:

- Use the repository host's **private vulnerability report** ("Report a vulnerability", under the
  Security tab on GitHub).
- If no private channel is enabled yet, open a minimal public issue that says only that you have a
  security report and asks for a private channel — **do not put the details in the public issue**.
- We aim to acknowledge within a few days and to agree a disclosure timeline with you. Credit is
  given unless you ask otherwise.

## Supported versions

| Version | Status |
|---|---|
| v0.2 (current) | maintained; challenge target pinned by SHA-256 |
| v0.1 | superseded by v0.2; not published in this repository (its review record is in `docs/`) |

## Scope

In scope: the protocol in `src/`, the challenge harness in `challenge/`, the test batteries in
`test/`, and the specification in `docs/`. Out of scope: anything requiring a private signing key
(that is theft, not a break), scorer edge cases (errata), and the security of your own deployment
choices — PCMC is an integration profile, not a turn-key product.

Also out of scope: cryptanalysis of the underlying standardized primitives (Ed25519, ML-DSA-65, ML-KEM-768,
X25519, SHA-256, AES-256-GCM). Their security rests on the public cryptanalytic literature and the
standards bodies (NIST, IETF); PCMC claims nothing about them beyond that, and attacks on
their mathematics belong with the standards process, not this project.

## Good-faith testing and recognition

Good-faith testing against the published material is authorized and welcome. There is no hosted
system to attack: the target is a frozen file and the scorer runs entirely on your own machine, so
testing it exposes no one. Recognition for a verified break or harness gap is public credit and a
named regression test carrying your finding — there is no monetary bounty.

## If a break requires a protocol change

If a confirmed break forces a change to the wire format, the fix is made, the challenge target is
regenerated and re-pinned by a new SHA-256, and the challenge is re-versioned (for example `v0.2.1`
with a new digest). The original break is preserved verbatim in `docs/reviews/`; the record stays.
