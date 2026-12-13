# Threat background (2026)

Every adversary case in `test/adversarial.mjs` maps to a publicly discussed 2026 concern.
Background only; sources are secondary and unverified, and no PCMC claim depends on these figures.
Case ids below (`A1`–`A9`) are the v0.1 battery's; the v0.2 battery keeps the same threat families under
new ids (186 checks, A1–A25 with sub-letters) — the v0.2 mapping from threat to property to test is
THESIS.md §5 (T1–T10) and `docs/V0.2-DESIGN.md` §7 and `docs/V0.2-DESIGN.md` §7.

## Quantum → signatures (not mining)
- Shor breaks ECDSA/secp256k1; exposure is **public keys already on-chain** (reused/dormant addresses). Hardware is far short today; published timeline estimates vary widely.
- **NIST** deprecates quantum-vulnerable public-key crypto after **2030**, disallows after **2035**; US federal quantum-resistant **digital-signature deadline Dec 31 2031** (NIST IR 8547; OMB M-26-15; NSM-10).
- Proposals exist to move blockchain signatures to **ML-DSA / FIPS-204**, the primitive PCMC anchors with.
- **Crypto-agility** (swap algorithms without re-engineering) is the named enabler; hybrid classical+PQC is explicitly allowed.
→ cases A2, A4, A9.

## Autonomous AI agents
- Carnegie Endowment (Jul 2026): thousands of agents acting for one actor can **hide who is behind an attack**; proposed fixes = **cryptographic agent identities + auditable action logs**.
- International AI Safety Report 2026. Agent identity + governance is unresolved.
→ cases A1, A8 (attribution), A7 (authority).

## Agent-to-agent trust (IETF Internet-Drafts, 2026 — work in progress, not standards)
- `draft-tonyai-a2a-trust` (Sept 2026): agents from CA-signed templates; **child agents must hold a subset of their parent's scopes** (blocks escalation); states **no current standard addresses agent provenance in multi-hop chains**. All classical PKI — **not post-quantum.**
- `draft-kiliram-agent-trust-auth-framework` (Mar 2026): per-interaction auth; same trust-domain ≠ mutual trust.
→ cases A5, A6.

## Sources
- https://arxiv.org/abs/2606.14484 — Quantum Horizon (Bitcoin/Ethereum quantum threat)
- https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf — NIST IR 8547, PQC transition
- https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf — OMB M-26-15
- https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/ — NIST PQC timeline summary
- https://carnegieendowment.org/research/2026/07/when-ai-agents-attack-autonomous-cyber-operations-and-europes-governance-gap — autonomous agent attribution
- https://arxiv.org/pdf/2602.21012 — International AI Safety Report 2026
- https://www.ietf.org/archive/id/draft-tonyai-a2a-trust-03.html — A2A trust (scope attenuation, provenance gap)
- https://www.ietf.org/archive/id/draft-kiliram-agent-trust-auth-framework-00.html — cross-domain agent auth
