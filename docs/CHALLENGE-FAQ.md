# Challenge FAQ — before you file

Read this and [`RED-TEAM-BRIEF.md`](../RED-TEAM-BRIEF.md) before opening a break report. Most
"breaks" that are not breaks fall into the documented classes below, and will be closed with a
pointer here.

## What counts as a break

A submission the pinned scorer classifies as `forgery`, `equivocation`, `false-attribution`,
`seal-recovery`, `downgrade`, `rollback`, `escalation`, or `revocation` from the public material and
**no private key**. Run `node challenge/check-break.mjs <submission>.json` and attach the full
output. `over-denial` is a verifier bug and also wanted. `none` and `malformed` are not breaks.

## Not a break (documented)

- Anything requiring a private signing key — that is theft, not a break.
- The documented residuals in [`docs/V0.2-DESIGN.md`](V0.2-DESIGN.md) §7.2: e.g. within-epoch
  rollback before the next rotation, theft of the current epoch key, seal replay by the transport, a
  witness that lost its state being re-joined, verifier work bounded per field. These are stated
  non-claims, not holes.
- Out-of-scope items in [`RED-TEAM-BRIEF.md`](../RED-TEAM-BRIEF.md) §7, including cryptanalysis of the
  underlying standardized primitives (Ed25519, ML-DSA-65, ML-KEM-768, X25519, SHA-256, AES-256-GCM).
- A gap between the scorer and the spec is a harness bug, disclosed as an erratum — worth reporting,
  but it counts as neither a break nor a survival.

## "It survived" proves little

A submission scoring `none` does not show the protocol is secure. The challenge can only ever produce
a break or a (weak) absence of one, and we say so. See [`THESIS.md`](../THESIS.md) §5 and
[`docs/V0.2-DESIGN.md`](V0.2-DESIGN.md) §7.

## How reports are handled

A scorer-verified break or a harness gap reported in a public issue is reproduced against the code,
saved verbatim in `docs/reviews/`, and answered. Reviews the maintainers ran themselves are kept there
too; each Markdown file there says at its top what it is (the reviewer's text, an abridged copy, our own
summary, or a note on an in-house audit whose structured output sits beside it as JSON). Reports that are `none` / `malformed` / a documented residual /
out-of-scope are closed with a pointer to the relevant section. Operational vulnerabilities go
through the private path in [`SECURITY.md`](../SECURITY.md), not a public issue.
