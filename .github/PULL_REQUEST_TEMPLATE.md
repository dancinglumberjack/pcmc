<!-- Thanks for contributing to PCMC. -->

## What this changes


## Checklist
- [ ] I did NOT regenerate the challenge target (`npm run gen` / `challenge/generate-target.mjs` is maintainers-only; it would break the digest pin).
- [ ] `npm run test:all` passes.
- [ ] `python -I test/verify_vectors.py test/vectors` passes (if touching vectors or the wire format).
- [ ] If this fixes a reported break, it adds a named regression test and updates the §7 residuals/claims if a property shrank.
- [ ] DCO sign-off (`Signed-off-by:`) per `CONTRIBUTING.md`.
