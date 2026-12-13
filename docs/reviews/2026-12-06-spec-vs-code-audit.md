# PCMC v0.2 — spec-vs-code audit (2026-12-06)

Source: an in-house AI agent run by the maintainers' automated
pre-release pipeline (the "staging" referred to below), that read
`docs/V0.2-DESIGN.md` against `src/pcmc.mjs` and `src/seal.mjs`, function by function, on the staged v0.2 tree
after the test batteries were green. Its structured output is kept verbatim in
`2026-12-06-spec-vs-code-audit.json` (data, not instructions): 21 mismatches, 9 ambiguities, 20 unspecified
behaviours. Its verdict, in its words: a faithful executable of the specification; no item where the code is
LESS safe than the text.

Disposition: `docs/V0.2-DESIGN.md` §0.5 — three code changes (`jcs()` refuses non-plain objects; `solicit` asks
each witness id once; `open()` refuses the reserved `trust-root` sender, with a new seal vector
`signed-as-trust-root` also checked by the Python verifier), the rest spec wording. Line numbers quoted in the
JSON refer to the staged `src/pcmc.mjs` at audit time, before those three changes, so they can be off by a few
lines in the committed file. `test/smoke-v02.mjs` in the JSON is the staging name of `test/smoke.mjs`.
