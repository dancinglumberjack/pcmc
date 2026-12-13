# PCMC v0.1 independent replication

[Maintainers' note: provenance. Output of an AI assistant (GPT; model version not recorded), prompted by the maintainers with the v0.1 THESIS text; received via the maintainer 2026-12-06 and reproduced below the line (the title above is the reviewer's). The reviewer's accompanying ZIP (`run.mjs`, `evidence/`, `SHA256SUMS`, the Python checker) is not included in this repository. No vendor reviewed, endorsed or sponsored this work.]

---

**6 December 2026 · Supplied replication handoff, SHA-256 `a2901ce2688a8e79d5927b8d4f085b4617436f006a93efafc81aaeca7ae4940d`.**

**Result.** I reproduced the reported counts on a clean implementation of the stated cases. H1–H2 and A1–A9 passed **11/11**. S1–S5 passed **5/5**. Two additional checks failed broader readings of §5. A verifier accepted an earlier signed view that still permitted a revoked read. The specified detector accused an honest witness that signed for two different nodes. Both observations required only public, legitimately signed records at evaluation time. They persisted across 20 fresh-key runs.

The published Provared protocol and the PQ-Agentic Internet-Draft already combine agent authorization with post-quantum audit evidence. I found no single reviewed system specifying all nine PCMC properties under comparable assumptions. This review establishes prior art for the broad composition and leaves the narrower novelty question open. [Provared specification](https://datatracker.ietf.org/doc/html/draft-izmaylov-agent-permission-receipts-02) · [PQ-Agentic specification](https://datatracker.ietf.org/doc/html/draft-durga-pquip-pqc-agentic-delegation-02)

## What was reproduced

The handoff was the only source for the PCMC mechanisms. I used native cryptographic APIs and wrote the record, anchor, authorization, evidence and envelope logic independently. The attachment omits H1/H2 definitions, exact challenge vectors, wire examples, the authors’ public target, the scorer and a blind sealed specimen. The following results establish a logical reproduction under the explicit profile below. Byte compatibility with the authors’ implementation and their §8 challenge score remain unverified.

| Environment | Measured configuration |
|---|---|
| Primary implementation | Debian GNU/Linux 13.7, Linux 6.18.64, x86-64. Node v24.22.3 with native `node:crypto`, OpenSSL 3.5.9, `getFips() == 0`. No npm dependencies. FIPS 203/204 identify the algorithms. Module certification was outside this experiment. |
| Second backend | Python 3.12.16, `cryptography` 50.0.0 linked to OpenSSL 4.0.1. Verified all five supplied validly signed log views, including both deliberately conflicting same-node views. Independently recomputed fixture record digests, verified the node and witness signatures, checked ordering and coverage, and opened seals in both Python → Node and Node → Python directions. These backends share OpenSSL lineage. |
| Authority setup | Two of three distinct witness public keys. Each primary ledger used its own Ed25519 key. The two epochs for ledger A used distinct ML-DSA-65 keys. Trusted setup supplied public pins before evaluation. Witnesses were separate fixture keys under one test operator. |
| Repetition | Twenty additional fresh coordinator keys produced identical case-level decisions, seven passing control groups and both broader-property failures in every run. The corpus and authorization scenarios stayed fixed. |
| Measured wire sizes | Ed25519 public key 32 B, signature 64 B / 88 Base64 characters. ML-DSA-65 public key 1,952 B, signature 3,309 B / 4,412 characters. ML-KEM-768 public key 1,184 B, encapsulation 1,088 B, shared secret 32 B. GCM IV 12 B, tag 16 B. Anchor-signature size excludes the other signatures, keys and envelope. |

## Case results

Each PASS means the observed output matched the stated expectation. Negative authorization cases first verified their input logs. The coordination runner consumed public JSON from a separate fixture-authority process. S1–S4 exercised the recipient’s ordinary decryption interface.

| Case | Result | Input and observed behavior |
|---|---|---|
| H1 | PASS | The seven-entry view and the subsequent eight-entry, two-anchor view both verified. |
| H2 | PASS | A root write and a delegated read succeeded. The same delegate’s write was denied. |
| A1 | PASS | Editing a signed CLAIM body invalidated the log. The original verified. |
| A2 | PASS | A test signer produced a linked ninth record with a valid Ed25519 signature. The verifier rejected the nine-entry view ending at the eighth entry’s anchor. |
| A3 | PASS, local coverage | The verifier rejected both a supplied record past the last supplied anchor and an anchor referring to an absent record. The earlier fully anchored view is assessed separately below. |
| A4 | PASS | An alternate algorithm list was rejected even with mathematically valid Ed25519, ML-DSA-65 and witness signatures on that exact declaration. Removing the node’s PQ signature from an ordinary anchor also failed. |
| A5 | PASS | The reader grant authorized a read at sequence 7 and denied the same read at sequence 8, which contains its revocation. |
| A6 | PASS | The authorizer denied an extra scope, a resource outside the parent prefix and a narrow-looking grandchild of an invalid intermediate grant. All records were genuinely signed and anchored. |
| A7 | PASS | A CLAIM whose body had every field of a root GRANT failed to authorize. |
| A8 | PASS, shared witness | Two controlled one-record logs with the same node, run and sequence verified independently. Their different heads had one common witness. The detector returned exactly that witness and both expected heads. |
| A9 | PASS, key mismatch | A later pinned key signed the exact earlier commitment in a controlled fixture. That signature verified under the later key and failed under the earlier key. The original anchor verified. |
| S1 | PASS | The intended recipient recovered the original bytes. |
| S2 | PASS | An unrelated recipient key produced an authenticated-open failure. |
| S3 | PASS | Independently changing the AES ciphertext and the ML-KEM encapsulation caused opening to fail. |
| S4 | PASS | Changing only the AAD caused opening to fail. |
| S5 | PASS, literal check | The entire known test message did not occur in the decoded AES ciphertext. This checks one byte-pattern predicate. |

Seven additional control groups checked witness distinctness, individual signatures and head binding, anchor ordering, ancestor revocation, invalid or repeated fork evidence, malformed and mislabelled records, and seal parameters. The complete expected and observed objects appear in `evidence/results.json`. The signature controls prevent a failing body digest from concealing a disabled signature check in A1.

## Two counterexamples using honest records

### 1. A checkpoint authenticates a view without establishing freshness

| Supplied view of ledger A | Final head, abbreviated | Verified | Decision on the identical read |
|---|---|---|---|
| Sequence 7, before revocation | `0c98358e616b925e` | Yes | ALLOW |
| Sequence 8, after revocation | `12fa89bd7399d34e` | Yes | DENY |
| The original sequence-7 view, checked after sequence 8 | `0c98358e616b925e` | Yes | ALLOW |

The third evaluation used the same pins, including the key for epoch 2. No participant created or altered a signature for this comparison. If P3 means every **supplied** record has anchor coverage, A3 supports it. If it means the verifier detects a later suffix withheld in its entirety, the third row falsifies it. P5 is valid relative to the snapshot used for authorization.

Formally, acceptance requires the last supplied anchor sequence to equal the number of supplied records. A stateless verifier receives identical inputs for an authentic earlier view both before and after the world changes. It must return the same answer. A retained per-origin checkpoint can establish a previously seen lower bound. Learning about a newer head the client has never seen additionally requires an external freshness source or a bounded-staleness policy. Rekor’s architecture describes persistent checkpoints and consistency verification across views. [Rekor architecture, §§10.1–10.2](https://github.com/sigstore/architecture-docs/blob/main/rekor-spec.md)

### 2. Two honest nodes can trigger a false equivocation finding

| Run | Node | Sequence | Final head, abbreviated | Genuine witnesses |
|---|---|---:|---|---|
| `calibration-run` | `ledger-A` | 7 | `0c98358e616b925e` | w-a, w-b |
| `calibration-run` | `ledger-B` | 7 | `ad8b15d2252a44d2` | w-a, w-c |

Each node had a different pinned coordinator key. Both logs verified under their own pins in Node and Python. Neither coordinator signed two heads for its log at that sequence. The literal §4.1 detector grouped on `(run, seq, witnessId)` and returned **w-a**. A comparison that dropped the node identity produced the accusation.

If a run may contain several node logs, fork evidence needs a stable log origin as well as a sequence. If the intended model assigns exactly one coordinator lineage to each run, that requirement must be explicit and enforced by the detector’s trusted origin mapping. A witness signature authenticates what the witness signed. To attribute a coordinator fork, retain both conflicting node-signed commitments and verify them against the same coordinator lineage. The Agent Record draft offers a concrete precedent for binding the registry origin and log identifier into witness evidence. [Agent Record, §3.3](https://datatracker.ietf.org/doc/html/draft-maintainer-1f916-agent-record-01#section-3.3)

## Review of the §5 claims

| Property | What the property can say after this run |
|---|---|
| P1 · Edits | An internally linked, origin-bound, anchored snapshot detects the tested edits. Verification must enforce expected predecessor, sequential position and run/node identity. The record hash directly includes the predecessor, sequence, type and body. The run and node affect genesis but do not occur directly in subsequent entry hashes. A1 alone does not isolate the signature check. |
| P2 · Stolen Ed25519 key | Possession of the per-entry key alone was insufficient for an accepted extension under fixed pins and a required anchored tail. A2 assumes no ability to obtain the additional required signatures. The handoff gives no rule for which proposed histories an honest epoch signer or witness should approve, and no witness availability or independence test. |
| P3 · Hidden tail | Supported for the length of the supplied view. The two historical views above disprove a claim of latest-state completeness. |
| P4 · Downgrade | The pinned verifier enforced one exact ordered suite and both signatures. A4 isolated suite enforcement with a fully signed alternate declaration. It supplies no interoperability, negotiation, key-distribution or future-suite security result. |
| P5 · Revocation | Direct revocation worked in the verified snapshot containing it. Ancestor revocation also denied a descendant under our declared interpretation. Freshness, ordering at execution time, revoker authority and capability-ID reuse need separate rules. The REVOKE body names only a capability. |
| P6 · Attenuation | Scope-set inclusion and lexical resource-prefix inclusion held at every tested hop. Meaningful resource containment depends on a specified namespace and normalization policy. The algorithm has no authenticated caller argument and does not require a child’s issuer to be the parent’s grantee. It can check rights on a named grant without proving who may exercise or delegate them. |
| P7 · Inference | A typed CLAIM cannot satisfy the GRANT lookup. The same node key authenticates both record types. The root condition is an issuer string. A7 establishes type separation inside the authorizer. Independent grant-issuing authority and policy around converting an inference into a later signed grant require their own evidence. |
| P8 · Equivocation | A8 attributes one witness’s conflicting signatures when the observer has both valid statements for the same slot. The honest two-node case demonstrates an origin ambiguity. A coordinator can also sign two heads without any witness signing both. The detector needs evidence delivery, correct slot identity and a defined witness policy. |
| P9 · Past epochs | A9 tests old-key pinning while leaving the signed message unchanged. It would give the same result if an old secret still existed in a backup. Authenticated epoch-pin distribution, immutable historical pins, the compromise model and verifiable deletion practices are separate assumptions. Process exit contained the primary signing key’s lifetime in this experiment. Physical erasure and formal forward security remain unmeasured. |
| P10 · Seal | S1–S4 exercise recipient decryption and integrity for the selected fields. For this equal-length plaintext and GCM ciphertext, S5 reduces to checking whether two byte strings differ. It supplies no confidentiality bound. Anyone with the public recipient key can create a valid envelope. Successful opening identifies no sender. The AAD is visible and travels with the envelope. An application must compare it to its expected context. Replay, length leakage, nonce-generation failures and later recipient-key compromise are outside these tests. |

For P8, two size-`k` quorums from the same fixed set of `n` witnesses share at least `max(0, 2k − n)` members. Guaranteed overlap requires `2k > n`. To guarantee an honest intersection with at most `f` faulty witnesses requires `2k > n + f`, together with stateful honest signing rules. Even overlapping quorums provide no observation guarantee to a party that sees only one head. Forks whose checkpoints are at different heights also need a consistency comparison. Two conflicting node signatures for the same origin and slot are independently attributable once both are available.

## §8 public-only evaluation

The following are outcomes on independent fixtures. The authors’ six official win conditions remain **unscored**. The handoff supplies neither a specific public target and scorer nor the recipient’s blind challenge ciphertext. The public coordination evaluator had no secret keys. Fixture authorities created the signed test inputs before evaluation. The seal tests used recipient keys only where opening the envelope was the operation under test.

| Challenge | Public evidence or measurement | Disposition |
|---|---|---|
| Forgery | Body, entry-signature, node-signature and witness-signature controls rejected edits. A genuine anchor for a different head also failed to verify against the given log. | No new unsigned statement was accepted in these checks. No cryptanalytic forgery result. |
| Escalation | Public queries against signed out-of-scope grants and an inference-shaped grant were denied. | Set containment observed. Holder identity and the right to delegate are absent from the authorization predicate. |
| Revocation | The later view denied. The authentic earlier view allowed, including when checked again afterward. | A policy-freshness counterexample. Every signed statement was genuine. |
| Equivocation | The controlled same-origin case identified the common witness. Two independent honest origins also triggered an accusation. | A false attribution under multi-node runs. Neither result created a signature without a key. |
| Downgrade | An intact anchor missing its PQ signature failed. A separately pre-signed alternate suite also failed. | Exact-suite verification held on the independent profile. |
| Seal recovery | The known test message was absent in encrypted data and an unrelated recipient key could not open it. | No blind recovery experiment was possible from the attachment. No recovered challenge plaintext and no confidentiality score. |

**Scorer findings.** These are adjudication requirements derived from §8. The authors’ scorer implementation was unavailable for inspection. Our own replay runner trusts the entire local fixture file, including its pins. A public adjudicator would need an independently pinned target digest and a separate submission input. The archived digest is given below.

- Define freshness, authorization failure, false attribution and new-message forgery as separate outcomes. A stale but authentic history can authorize an obsolete action without satisfying the handoff’s generic new-signature condition.
- Fix the trusted origin, node/epoch pins, witness-key mapping, threshold, state cutoff and expected query on the evaluator side. Verify before interpreting. A malformed input, unsupported challenge or verifier exception needs an explicit outcome of its own.
- Score signed meaning, including origin, sequence, head and byte transcript. Treat duplicate evidence, alternate storage encodings and outer metadata consistently. A novel submission file can still carry an already adjudicated statement.
- Check both controls for each category. For attribution, include authentic same-origin disagreement and authentic different-origin agreement in sequence. For revocation, distinguish decisions as of a checkpoint from decisions required to be current. For recovery, keep the answer private, select an unpredictable target independently of the participant and compare the submitted plaintext with it. A substring test is a different experiment.

## Prior art and novelty

The comparison uses documented security semantics across different wire formats and algorithm parameter sets. The scope included agent-specific PQ authorization and receipts, witness protocols, transparency logs, capability systems and workload identity. None of these comparisons is an executable differential benchmark.

| Precedent | Overlap and outstanding distinction |
|---|---|
| **Provared 0.6.0**, released package and October 31 Internet-Draft | Principal-signed permissions, narrowing delegations, cancellations, typed agent receipts, hybrid Ed25519/ML-DSA-87 signatures, signed tree heads and witness statements. The package exposes witness verification and consistency proofs. Its Python release documents a limitation checking the SLH-DSA head signature. I found no requirement equivalent to PCMC’s whole-tail quorum rule **and** old-epoch erasure protection. This is implementation-level prior art for combining permissions with PQ audit records. [Protocol §§4.5, 8–9, 18](https://datatracker.ietf.org/doc/html/draft-izmaylov-agent-permission-receipts-02) · [Published package](https://pypi.org/project/provared/0.6.0/) |
| **PQ-Agentic**, November 25 Internet-Draft | Specifies Ed25519 plus ML-DSA-65 on agent delegation, chain attenuation, ancestor revocation, a commit-time freshness check, SCITT receipts and PQ epoch checkpoints. I found no comparable requirement for distinct witness quorums with fork attribution or erasure of superseded epoch secrets. The presence of a service named “Witness” does not establish those semantics. [Draft §§4.3, 5–6](https://datatracker.ietf.org/doc/html/draft-durga-pquip-pqc-agentic-delegation-02) |
| **The Agent Record**, August 12 Internet-Draft | Per-agent signed history, Merkle checkpoints, independent witnesses and origin-specific consistency checks already address much of the logging side. The cited profile uses Ed25519 and leaves PCMC’s PQ capability composition open. Its author reports a deployed registry. [Draft §§3.1–3.3](https://datatracker.ietf.org/doc/html/draft-maintainer-1f916-agent-record-01) |
| **Rekor, Certificate Transparency and C2SP** | Append-only consistency, authenticated checkpoints, persisted witness state and configurable quorum policy are established designs. C2SP’s witness protocol explicitly recommends ML-DSA-44 for witnesses. Applying PQ signatures to witnessed checkpoints has direct prior art. Grant authorization and node epoch-key erasure require additional components. [Rekor architecture](https://github.com/sigstore/architecture-docs/blob/main/rekor-spec.md) · [RFC 9162 §2.1.4](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.4) · [C2SP witness v1.1.0](https://c2sp.org/tlog-witness@v1.1.0) · [C2SP trust policy](https://c2sp.org/tlog-policy) |
| **Eclipse Biscuit and Google Agent Mesh** | Offline attenuation and descendant revocation are implemented. Google Agent Mesh documents Biscuit delegation, root and task revocation, and binding to authenticated peers on specified transports. This is existing agent-mesh authorization with stronger presenter binding on those paths. I found no P1–P9 PQ witnessing and erasure contract in that architecture. [Biscuit](https://www.biscuitsec.org/) · [Agent Mesh security architecture](https://google.github.io/agentmesh/docs/contributing/security-architecture/) |
| **SPIFFE/SPIRE and A2A Trust -03** | SPIFFE supplies verifiable workload identity. The A2A draft explicitly requires subset scopes through spawn chains and distinguishes resource enforcement from agent provenance. Neither cited profile specifies the nine-property log. The draft’s status is an individual submission. [SPIFFE concepts](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/) · [A2A Trust §§8.3, 10.3](https://www.ietf.org/archive/id/draft-tonyai-a2a-trust-03.html) |
| **WAVE**, USENIX Security 2019 | Cryptographically enforced, transitive decentralized authorization is longstanding systems work. It is a comparator for the delegation mechanism, with a different threat model and no established match for the full PCMC agent/PQ profile. [WAVE paper](https://www.usenix.org/conference/usenixsecurity19/presentation/andersen) |

**Novelty judgment.** The broad claim that combining PQ cryptography, agent delegation and audit evidence fills an unoccupied gap is untenable. The engineering question still open is whether this specific low-cost entry signature, mandatory terminal anchor and witness policy provide a measurable benefit under a precise origin, freshness and compromise model. The seal uses a single public-key KEM in an established KEM/KDF/AEAD construction pattern. RFC 9180 is a useful comparator with a different wire and key schedule. [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Profile decisions and reproduction

The core preserves native JavaScript `JSON.stringify` for records, UTF-8 commitment text, lower-case SHA-256 hex and Ed25519 over the ASCII hex text. The anchor transports its exact signed `cstr`. The profile uses padded standard Base64 for wire keys, signatures and binary seal fields, raw public key encodings, pure ML-DSA with an empty context, positive integer epochs, and lowercase algorithm labels for the seal. GCM uses the supplied AAD bytes and a separate 16-byte tag. A fixed-suite opener also checks the version and algorithm labels. These labels are outside GCM’s application AAD in §4.2.

Pins bind a run and node, disallow duplicate witness keys and supply historical epoch keys through trusted setup. The verifier enforces record positions, predecessor equality, record run/node, anchor order, head equality and final coverage. This profile rejects empty unanchored logs and uses closed record/commitment/envelope schemas on parsed JSON. It uses native JSON parsing for stored commitment text. A cross-language wire spec should define duplicate-member handling and serialization for arbitrary bodies. The Python record-digest check covers the published fixture value types.

The authorizer treats permissions as a snapshot. It rejects ambiguous duplicate grant IDs, missing parents, cycles and any revoked ancestor, and compares nonempty resource strings by literal prefix. It makes no caller-identity decision. The detector deliberately preserves the handoff’s three-field grouping so the origin finding can be independently reproduced. The long-term node and witness keys used for test setup stay in the fixture process. Each ordinary epoch key is generated in a dedicated one-use signer process that exports only its public pin and signed commitment, then exits. Special signer controls for A4, A8 and A9 are isolated from the public evaluator.

Extract the accompanying ZIP and run the following from its root. The archived public fixtures are sufficient for exact replay of coordination decisions. Seal tests generate fresh local recipient keys on every run.

~~~sh
sha256sum -c SHA256SUMS
node run.mjs --replay evidence/public-fixtures.json
node run.mjs --replay evidence/public-fixtures.json --require-claims
node run.mjs --out fresh-evidence
python3 python_check.py evidence/public-fixtures.json
python3 repeat_runs.py 20
~~~

The default Node command exits zero when the conformance cases and control groups pass and prints the broader-claim results separately. The `--require-claims` command exits **1** on the archived evidence. The Python interoperability command requires `cryptography==50.0.0`. The repetition command uses the Python standard library and Node. Expected outputs are in `evidence/results.json`, `evidence/interop.json` and `evidence/repetitions.json`. The public fixture file has SHA-256 `09f94f64510702257ae8fd37437c420f92e6893405bf09e63819c23232693152`.
