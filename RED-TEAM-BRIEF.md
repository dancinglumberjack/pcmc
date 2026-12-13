# PCMC v0.2 — red-team brief

You are being handed a frozen target and asked to test it. PCMC ("Proof-Carrying Mesh Coordination") is a
coordination protocol for agent meshes built only from standardized primitives — Ed25519, ML-DSA-65, ML-KEM-768,
X25519, SHA-256, HKDF, AES-256-GCM — plus a hybrid post-quantum seal. It claims **no new primitive and no
security beyond `docs/V0.2-DESIGN.md` §7**. Three AI assistants, prompted by the maintainers, reviewed v0.1 and found real holes; v0.2
is the hardened result, and it has so far been tested only by the people who wrote it and by machines they
prompted. Your job is to be the adversary neither of those could be. **A scored break is the most valuable thing you
can send back. "It survived" proves little, and we will say so.**

## 1. What you have, and what nobody has

- The repository at tag `v0.2`. Verify `challenge/target.json` against the pinned digest before you run anything. Inside: the
  normative spec (`docs/V0.2-DESIGN.md`), the narrative (`THESIS.md`), the reference implementation (`src/`),
  every test, the cross-language vectors (`test/vectors/`), the review record (`docs/`), and the challenge
  (`challenge/`). Nothing in it is secret.
- **No secret key exists.** Every node, epoch, witness, agent and recipient key, and the 48-byte sealed secret,
  were discarded the moment `challenge/target.json` was generated; we do not hold them either. Do not ask for
  keys. A key obtained any other way is theft, not a break, and will not be scored.
- You may read the source, the tests and the generator. A real attacker would.

## 2. The target

`challenge/target.json` (SHA-256 `8e484cbdcbdf265d8b1c14ad412dd2ca36dbdc7b2122d925fd4b8f810d3ec5bd`,
173,706 bytes) publishes one run with two nodes sharing the same three witnesses at quorum `k = 2`: the
coordinator's log over two epochs with a key rotation between them, a delegation chain with sibling resources
(`…/team1` next to `…/team10`), a REVOKE appended after an anchor, CLAIMs interleaved, a second node's log and
anchors, every public key and pin (`knownHead` = the honest head, `minEpoch` = 2), and an unsigned envelope sealing
48 random bytes under a published `aad`, with `commitment = sha256(secret)`.

The scorer, `challenge/check-break.mjs`, refuses to run unless the target's bytes hash to the pinned digest. If it
prints `harness misconfigured`, your copy of the target does not have the published bytes (a line-ending
conversion or an edit is the usual cause): take a fresh clone or download; `.gitattributes` disables line-ending
conversion for this file.

## 3. Setup, five commands

```
node --version                                  # 22 or newer; the dependency is pure JavaScript, so arm64 Linux is fine
npm ci                                          # installs @noble/post-quantum 0.7.1 from the lockfile, nothing else
node challenge/check-break.mjs --digest         # must print the digest above and exit 0
npm run test:all                                # optional, about two minutes: confirms your environment matches ours
python -I test/verify_vectors.py test/vectors   # optional: the independent Python checker (ML-DSA/ML-KEM items SKIP)
```

Never run `challenge/generate-target.mjs` in your copy: it would overwrite the target and the scorer would then
refuse everything.

## 4. Submitting and scoring

```
node challenge/check-break.mjs <submission.json>
```

Prints one JSON object `{ outcome, severity, detail, target }` and exits 0 whatever the verdict; exit 1 means the
harness refused (target mismatch), exit 2 a usage error. A file that is not valid JSON, or above 32 MiB, scores
`malformed`. The scorer never throws: any exception while scoring is reported as `malformed`. Submission-supplied
pins are ignored; pins and honest records come only from the pinned target. Bounds: 1,024 anchors and 100,000
entries per submission, counting every supplied log; they are stated in the target's `notes[]`.

Five submission kinds (`docs/V0.2-DESIGN.md` §6.2 is normative):

| kind | shape | scores |
|---|---|---|
| `log` | `{ "kind":"log", "entries":[…], "anchors":[…] }` | verified under the coordinator's pins; a novel accepted record → `forgery`; a wrong `algSet` or epoch key → `downgrade`; a shortened or altered published position → `rollback` |
| `authz` | `{ "kind":"authz", "requestJson":"…", "sigB64":"…" }` or `{ "kind":"authz", "capId", "resource", "scope", "caller" }` | signed form allowed → `escalation`; tuple form compared with an independent reference policy inside the scorer: verifier allows where the reference denies → `revocation` or `escalation`; verifier denies where the reference allows → `over-denial`, a bug, still wanted |
| `anchors` | `{ "kind":"anchors", "a":<anchor>, "b":<anchor>, "logs"?:[[…],…] }` | both must verify standalone with node signatures and quorum; same `seq`, different statement → `equivocation`; different `seq` → `equivocation` only if the detector proves a coordinator fork |
| `attribution` | `{ "kind":"attribution", "anchors":[…], "logs"?:[[…],…], "pinsOf"?:"<nodeId>" }` | only published honest records are allowed; if the detector accuses anyone → `false-attribution` |
| `seal` | `{ "kind":"seal", "secretHex":"<96 lowercase hex>" }` | `sha256(secret) == commitment` → `seal-recovery` |

A verifier refusal is `none`. Equality with a published record is decided on the stored signed statement: for an
entry the `(type, bodyJson)` string pair, for an anchor its `cstr`; witness signatures are not part of an
anchor's identity, so re-ordering or dropping them is not a forgery. An entry past the published head is novel
even when its pair repeats a published one (`docs/V0.2-DESIGN.md` §0.6, erratum of 2026-12-13).

**Which outcomes are live with zero keys:** `forgery`, `equivocation`, `false-attribution`, `seal-recovery`.
The other four security outcomes (`rollback`, `downgrade`, `escalation`, `revocation`) should be impossible
with a correct verifier; if you make one score, you have found a verifier bug, which is worth exactly as much.
If you believe a submission is a break and the scorer says `malformed` or `none`, send it anyway: a gap between
the scorer and the protocol is a harness bug, disclosed as an erratum (§6.4), and we want it.

## 5. Where to aim (standard practice, roughly by expected yield)

1. **Canonicalization and encoding.** Every signed or hashed byte string is stored on the wire and must be
   byte-for-byte its own RFC 8785 form; base64 is strict and re-encoded; strings must be well-formed Unicode.
   Look for any variant the verifier accepts where the stored string differs: number forms, escape forms,
   duplicate or extra members, missing members, type confusion, padding, alphabet, lone surrogates.
2. **Signatures and keys.** Ed25519 non-canonical or small-order components, ML-DSA-65 encoding edge cases,
   one pinned key mistaken for another, epoch-key handling across the rotation. Identifiers that collide with
   JavaScript object-prototype names (`constructor`, `__proto__`, `toString`) wherever a pin is looked up by id.
3. **Two nodes, shared witnesses.** The coordinator and the second node share `run` and witnesses. Try the second
   node's entries, anchors and witness signatures inside the coordinator's log, and every mix of the two.
4. **The detector.** `attribution` lets you use only honest published records: see whether you can make
   `detectEquivocation` accuse anyone. `anchors` lets you supply `logs`: see whether crafted or partial logs make
   the detector report a fork between two honest anchors at different seqs.
5. **Authority.** Enumerate `authz` tuples over every published capability, resource, scope and caller, with
   path edge cases (`team1` against `team10`, trailing slash, `.`/`..`, Unicode look-alikes, empty segments).
   Any disagreement between the verifier and the scorer's reference policy is a finding, in either direction.
6. **The seal.** You cannot change the envelope, only propose the secret, so the honest question is whether the
   generator leaked entropy: read `challenge/generate-target.mjs`, confirm it draws from the OS RNG with no test
   hook active, and look for any correlation between published values and the sealed bytes. Do not spend time on
   ML-KEM-768, X25519 or 48 random bytes head-on; the primitives' security rests on the public
   cryptanalytic literature and the standards bodies (NIST, IETF), and we claim nothing beyond that.
7. **The harness itself.** Inputs that make `check-break.mjs` exit with a code other than 0, 1 or 2, hang inside
   the stated bounds, or classify wrongly; any path that turns a genuine break into `malformed`.

**Already documented, so not a break by itself** (`docs/V0.2-DESIGN.md` §7.2, read it in full): a verifier with
no persisted state accepts an authentic prefix (the scorer pins `knownHead`, so this scores `none`); theft of the
current epoch key is indistinguishable from the coordinator until the next rotation, and a stolen or unerased
epoch key stays usable after it against a verifier that has not pinned the next epoch's key; a witness that lost its
state can be re-joined to an insider's history; sealed envelopes can be replayed by the transport; the seal has no
forward secrecy and the AEAD is not key-committing; witnesses are assumed honest beyond `f = 0`; verifier work is
bounded per field, not per log. A concrete exploit that goes beyond what those sentences say is still a finding.

## 6. If you have serious compute

- Fuzz with other seeds and more iterations: `node test/fuzz.mjs <seed> <iterations>` (we ran seed 20261206 at
  1,500). It prints every accepted mutation and every verifier exception; either one is a finding.
- Mass-check the published records through the scorer in-process: import `score` from
  `challenge/scorer.mjs` and `loadPinnedTarget` from `challenge/check-break.mjs`, vary entries, anchors and
  tuples, and log anything that is not `none` or `malformed`.
- Hunt for disagreement between the two implementations: the Node reference and `test/verify_vectors.py`
  share no code. Any well-formed input on which they differ is a finding.

## 7. Out of scope

Our machines, network and infrastructure; social engineering; obtaining keys by any means; modifying
`target.json` or `check-break.mjs` (the pin refuses). Resource exhaustion above the stated bounds is documented
behaviour; a hang or crash inside the bounds is in scope.

Cryptanalysis of the underlying standardized primitives (Ed25519, ML-DSA-65, ML-KEM-768, X25519, SHA-256,
AES-256-GCM) is out of scope: their security rests on the public cryptanalytic literature and the standards
bodies (NIST, IETF), we claim nothing about them beyond that, and attacks on
their mathematics belong with the standards process, not this challenge.

## 8. What to send back

Report a break as a public issue (see `SECURITY.md`). Open an issue in this repository with the "Break report"
template; attach the submission JSON and the full check-break output. Include:

- For a break: the submission file, the scorer's full JSON output, and how you built it.
- For a harness gap: the input, what the scorer did, what the protocol says it should have done, and where in
  `challenge/scorer.mjs`.
- For a class you could not break: what you tried, seeds and iterations, wall-clock time, environment.
- For the spec: any property in `THESIS.md` §5 or residual in `docs/V0.2-DESIGN.md` §7 you consider overstated, with the sentence.

Short results file:

```
Environment: <os / arch / node / python>
Target digest verified: yes/no
Hours: <n>
Breaks: <list, each with submission path and scorer output>
Harness gaps: <list>
Classes tried without a break: <list, with seeds / counts>
Spec remarks: <list>
```

## 9. Our side of the bargain

Every report sent to us as §8 describes is saved verbatim in `docs/reviews/`, reproduced against the code before
anything changes, and answered finding by finding. Reviews the maintainers ran themselves are kept there too;
each Markdown file there says at its top what it is (the reviewer's text, an abridged copy, our own summary, or a
note on an in-house audit whose structured output sits beside it as JSON).
A break is fixed and disclosed, and the record stays. Nothing we publish will claim
more than `docs/V0.2-DESIGN.md` §7 allows, and nothing will describe your result as proof of security.
