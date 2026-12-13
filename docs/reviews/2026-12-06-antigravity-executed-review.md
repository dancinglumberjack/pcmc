# Antigravity (Google) — executed clean-room review of PCMC v0.1, 2026-12-06

Provenance: output of an AI assistant (Antigravity, a Google product; model version not recorded), prompted
by the maintainers with the v0.1 THESIS text on 2026-12-06. The tool ran locally on the maintainer's machine
at the maintainer's request. No vendor reviewed, endorsed or sponsored this work.

Received via the maintainer. The reviewer implemented the spec in Python 3.12 (`pqcrypto` PQClean backend for
FIPS 203/204, `pyca/cryptography` for Ed25519/HKDF/AES-GCM) and cross-checked against Node v24's
native OpenSSL 3.5.4 ML-DSA/ML-KEM. The reviewer's files (`pcmc_impl.py` with a "spec-literal" and a
"hardened" mode, `test_replication.py`, `cross_lang_check.mjs`) are not part of this repository.
Reproduced below (reviewer's words; maintainer remarks are set apart and marked "[Maintainers' note: ...]").
Our executed triage of each claim against the real code is in
`docs/TRIAGE-2026-12-06.md`; note that C2 (ancestor revoke) reproduces only against the spec TEXT,
not our code, which already checked every hop.

---

## Executive Verdict

1. **L0 Baseline Reproduction (§6):** **Reproduced (`11/11 PASS` coordination, `5/5 PASS` seal)** in an independent clean-room Python 3.12 implementation using OpenSSL + PQClean C backends, matching every byte and Base64 length in §3/§6 and interoperating cleanly with Node.js v24's native OpenSSL 3.5.4 FIPS-203/204 engine.
2. **Protocol & Spec Counterexamples (§4 / §5 / §8):** Multiple reproducible counterexamples (`C1–C9`) break the literal §4 specification WITHOUT any coordinator secret key:
   - **Zero-key revocation bypasses (`C1`, `C2`):** whole-epoch prefix truncation resurrects revoked capabilities while satisfying tail coverage; revoking a parent `GRANT` leaves delegated child `GRANT`s active (spec-literal reading).
   - **Zero-key privilege escalation (`C3`, `C4`):** raw string prefix matching permits sibling-path escape (`/org/team1` → `/org/team10/...`) and `../` traversal; `child.issuer == parent.toAgent` and caller principal binding are absent.
   - **Coordinator equivocation blind spot & false framing (`C5a`, `C5b`):** without `2k > n`, disjoint witness quorums (`n=4, k=2`) let a coordinator sign two valid forks while `detectEquivocation` returns `[]`; conversely, 1 rogue witness frames an honest coordinator with zero coordinator keys.
   - **Cross-language verification failure (`C9`):** §4.1 protects `Anchor.committing` with stored bytes (`cstr`) while recomputing `JSON.stringify(body)` on `Record.body` — valid Python-signed logs fail `verifyLog` in Node.js v24 (and vice versa) due to ECMA-262 integer-key ordering (`{"z":1,"2":true}`) and float formatting (`1.0` vs `1`).
3. **Prior Art Verdict (§10):** PCMC is an integration/profile, not a new architectural result. KERI + ACDC + TEL (`draft-ssmith-keri`, `draft-ssmith-acdc`) with CESR ML-DSA suites already composes all of P1–P9 in a single ledgerless architecture (deployed for agents via KERIA), and IETF WIMSE (`draft-ietf-wimse-aims`) + Warrant/Biscuit delegation + IETF SCITT + COSE ML-DSA composes P1–P8 across active IETF drafts.

## Spec underspecifications found during clean-room coding

1. **Asymmetric canonicalization:** §4.1 mandates stored bytes (`cstr`) for `Anchor.committing` yet specifies recomputing `JSON.stringify(body)` from parsed objects for `Record.hashHex` (`C9`).
2. **Epoch pin distribution:** `verifyAnchor` checks `mldsaPub` against a "pinned epoch key" while "each epoch uses a fresh ML-DSA key." §4.1 never specifies how new epoch public keys enter `pins` without pre-generating all future secrets or an out-of-band channel.
3. **Unbound caller in `authorize(id, resource, scope)`:** `GRANT.body` records `issuer` and `toAgent`, yet `authorize` omits a caller parameter and omits `child.issuer == parent.toAgent`.

## Environment & verified sizes

Windows 11 (`10.0.26300`, AMD64). Python `3.12.6`, `pyca/cryptography 51.0.1`, `pqcrypto 1.0.0` (PQClean C). Cross-engine: Node.js `v24.11.1` built-in `node:crypto` (OpenSSL 3.5.4 native `ml-dsa-65` / `ml-kem-768`). Measured wire sizes (exact match to §3/§6): Ed25519 sig 64 B (88 b64); ML-DSA-65 pub 1952 B, sig 3309 B (4412 b64); ML-KEM-768 pub 1184 B, ct 1088 B, ss 32 B; GCM IV 12 B, tag 16 B.

## Baseline batteries: 11/11 and 5/5 PASS

| Case | Property / Target | Result | Observed |
|---|---|---|---|
| H1 | Honest multi-epoch log + witness PQC anchors | PASS | `verify_log(...) == True` |
| H2 | Honest root GRANT + attenuated child GRANT | PASS | `authorize(...) == True` |
| A1 | In-place record edit | PASS | `verify_log == False` |
| A2 | Stolen Ed25519 key appends entry + fake PQ anchor | PASS | `verify_log == False` |
| A3 | Validly signed tail past last anchor | PASS | `verify_log == False` (tail coverage) |
| A4 | Stripped `nodeMldsaSig` & `algSet:["ed25519"]` | PASS | `verify_anchor == False` |
| A5 | Leaf capability followed by anchored REVOKE | PASS | `authorize == False` |
| A6 | Child scope/resource broadening & non-trust-root origin | PASS | `authorize == False` |
| A7 | CLAIM carrying GRANT-shaped fields | PASS | `authorize == False` |
| A8 | Overlapping witness cosigning two heads at seq 1 | PASS | detector returns `{witnessId:"w2", seq:1, heads:[...]}` |
| A9 | Erased epoch-1 secret re-sign attempt & unpinned replacement key | PASS | zeroized buffer raises; replacement key rejected |
| S1–S5 | seal round trip / wrong key / 1-bit flips / AAD / substring | PASS | as expected |

## Constructive counterexamples beyond L0 (`C1–C9`)

| ID | Attack (coordinator keys used) | Spec-literal §4 | Hardened mode | Mechanism of failure |
|---|---|---|---|---|
| C1 | Whole-epoch rollback (0 keys) | VULNERABLE | BLOCKED | truncating `entries` + `anchors` to epoch 1 satisfies tail coverage and erases epoch-2 REVOKEs |
| C2 | Ancestor REVOKE bypass (0 keys) | VULNERABLE | BLOCKED | §4.1 text checks only whether `id` is REVOKEd |
| C3 | Prefix collision & `../` traversal (0 keys) | VULNERABLE | BLOCKED | raw string prefix |
| C4 | Lateral delegation hijack (0 keys) | VULNERABLE | BLOCKED | no `child.issuer == parent.toAgent`, no caller binding |
| C5a | Disjoint-quorum split-brain (n=4, k=2) | VULNERABLE | BLOCKED | `{w1,w2}` on fork A and `{w3,w4}` on fork B; detector returns `[]` |
| C5b | Rogue witness framing (0 coordinator keys) | VULNERABLE | BLOCKED | 1 compromised witness signs 2 `cstr`s; detector fires without verifying coordinator signatures |
| C6 | Record `run`/`node` forgery on seq ≥ 2 (0 keys) | VULNERABLE | BLOCKED | `hashHex` omits `entry.run`/`entry.node` |
| C7 | Base64 pad-bit & wrapper desync (0 keys) | VULNERABLE | BLOCKED | flipping unused bottom bits of the 86th b64 char (`...AQ==` → `...AR==`) passes `verify_log` |
| C8 | Outsider seal injection & header tamper (0 keys) | VULNERABLE | BLOCKED | anyone with `recipientKemPub` mints valid seals; `{v,kem,aead}` unbound; `open` reads untrusted `sealed.aad`; GCM tag length not pinned |
| C9 | Cross-language `Record.body` verification | FAILS | FIXED (JCS) | Python-signed `CLAIM {"z":1,"2":true}` recomputes differently under Node `JSON.stringify` (`{"2":true,"z":1}`) |

## Critique of §5 (property by property)

- **P1:** overstated — whole-epoch suffix deletion (C1) and `entry.run`/`entry.node` edits for seq ≥ 2 (C6) pass undetected.
- **P2:** overstated for live meshes — witnesses blindly cosign head hashes; `"trust-root"` has no separate key.
- **P3:** imprecise naming — tail coverage rejects an unanchored *included* tail, not a *withheld* one.
- **P4:** scoped to `cstr` only; relies on an assumed out-of-band `pins` oracle for every epoch key.
- **P5:** false as specified (C1, C2), under-tested by A5.
- **P6:** false on resources (C3) and principal delegation (C4).
- **P7:** syntactic tag check, not cryptographic authority separation — the same coordinator key signs CLAIM and GRANT.
- **P8:** mismatches §4.1 (C5a, C5b).
- **P9:** not actually tested by A9; unenforceable in pure JS (V8 GC copies buffers); witness keys static; pre-generating epoch keys exposes future epochs.
- **P10:** "authenticated" is a category error (C8); S5 is vacuous.

[Maintainers' note: on P2 above (the reviewer's numbering of the v0.1 THESIS), an Ed25519-only thief still cannot produce the epoch ML-DSA signature the anchor requires; see THESIS.md §5 row T2 for the precise statement.]

## Red-team notes on §8 (harness gaming)

Naive diff-based forgery scoring would be gamed by `run`/`node` metadata edits (C6), base64 pad bits (C7) or dropping a redundant witness signature; shadow-field desync if the anchor carried both `committing` and `cstr`; `algSet.includes` on strings; plain-object pin lookups without `Object.hasOwn`; `createDecipheriv('aes-256-gcm', …)` must pass `{ authTagLength: 16 }` to prevent tag-truncation forgery; if `target.json` embeds `H(plaintext)` the plaintext must have high min-entropy and `gen` must not be deterministically seeded.

## Prior art (§10): does an existing system already compose P1–P9?

**Yes, two ways.** (1) **KERI + ACDC + TEL with CESR ML-DSA suites**: KELs/TELs (P1), KAACE k-of-n witnesses with `2k > n` and Watcher duplicity proofs (P2, P3, P8), pre-rotation committing to the next key digest (P4, P9), chained ACDCs with edge rules and TEL revocation and per-agent AIDs instead of a `"trust-root"` string (P5, P6, P7). (2) **IETF WIMSE (AIMS) + attenuated warrants (Biscuit/UCAN/Tenuo) + SCITT + COSE ML-DSA** across active drafts.

**Conclusion on novelty:** PCMC is a compact pedagogical integration (~250 LoC) rather than a new security construction. To make a genuine research contribution, narrow to the D4 direction and fix C1–C9 using machine-checkable invariants: anti-rollback tail & freshness (`max seq = |E|` and `max epoch = pins.latestEpoch`); quorum intersection (`2k > n`) with coordinator equivocation attributed via verified node signatures at `(run, nodeId, seq)`; cascading segment-safe attenuation with `caller == leaf.toAgent`, root signed by trust-root, `seq(parent) < seq(child)`, `child.issuer == parent.toAgent` signed by that agent's key, scope subset, canonical-segment resource containment.
