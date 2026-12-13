// =============================================================================
// PCMC v0.2 — test/fuzz.mjs : seeded mutation + honest-flow fuzzing
// =============================================================================
// PCMC is a COMPOSITION of standard primitives (SHA-256 chain, Ed25519, ML-DSA-65, ML-KEM-768 +
// X25519, AES-256-GCM), not a new primitive, and it is not "unhackable". A fuzzer proves only the
// absence of the failures it looked for, for the seeds it ran, inside its own mutation grammar.
//
// WHAT THIS FILE PROVES (for the printed seed and iteration count):
//  (a) STRUCTURE. Random structural / encoding / type-confusion mutations of entries, anchors, pins
//      and of the canonical byte strings inside them (bodyJson, grantJson, revokeJson, cstr) never
//      make verifyLog / verifyAnchor / verifyPins / makeAuthorizer / detectEquivocation THROW.
//      A mutated log is accepted only when it is protocol-identical to the honest one (see
//      DEVIATIONS), and protocol-equivalent re-encodings MUST be accepted with the identical result
//      (positive control). A rejection names the right place: an entry mutation at seq s fails at
//      "@s", a single-anchor mutation fails as "anchor bad: ...". witnessSigs verdicts match the
//      documented rule: at most n elements; per pinned id only the FIRST wire-shaped element is
//      examined (junk placed ahead of a genuine signature consumes that id); k distinct genuine ids
//      are needed. A mutated pins object is accepted exactly when the MODEL accepts it: verifyPins
//      accepts it AND it binds the same log (run, nodeId, node key, pinned keys of the epochs the log
//      used) AND every anchor keeps k genuine signatures under its witness set AND it is fresh
//      (minEpoch <= last epoch, knownHead on this chain); a table of named policy variants carries an
//      expected verdict and reason (accept / "stale:" / "fork:" / "rollback:" / "witness quorum" ...),
//      so both over-acceptance and over-rejection by src are visible. Over a fixed probe set no
//      mutation of a GRANT body, a CLAIM, an anchor or the pins turns a denied authorization into an
//      allowed one; every changed GRANT or REVOKE body is flagged by the authorizer (ignored / void /
//      unattributed); a CLAIM-only change never alters authority; and no key-less tampering produces a
//      fork verdict, while D14 shows the SAME detector attributing real equivocations (same seq /
//      different heads, cross-seq through an intact log, cross-seq through a complete anchor chain),
//      blaming only the witness that cosigned both, ignoring an anchor the coordinator did not sign,
//      and giving NO verdict when the evidence is incomplete.
//  (b) SEAL. Every field / length / encoding / header / aad / sender / recipient-key mutation makes
//      open() throw WITH the error a model of open()'s check order predicts ("malformed envelope" for
//      schema and length breaks such as a truncated tag, "unsupported header field <k>", the four
//      sender errors, the aad errors, otherwise an AEAD / X25519 failure); open() returns a Buffer only
//      for the protocol-identical envelope with the byte-identical aad and matching expectedSender,
//      and that Buffer is the original plaintext.
//  (c) HONEST FLOWS. Random honest histories (appends, anchors with and without rotation, witness
//      outages that still reach k, quorum failure + retryAnchor, witness restart through
//      exportState/importState, a witness that lost its state and re-joins, a late-joining witness
//      through the full history, a second node sharing the witnesses) always verify, keep witness
//      status() consistent with the anchors, survive ratchetPins, never trigger a fork verdict, AND
//      each history's detector run is paired with a positive control: one forged coordinator-signed
//      anchor at the head with a different head hash IS attributed (also through commitment-derived
//      epoch keys), while the same forgery under a foreign node signature is ignored.
//  (d) SIGNED AUTHORIZATION. authorizeSigned allows a fresh caller-signed request once, denies the
//      replay, and denies every mutation of the request text or signature with the documented reason.
//
// DEVIATIONS FROM THE BRIEF (deliberate, src-accurate):
//  * "byte-identical (JSON.stringify)" is relaxed to protocol-identical: src closes every schema and
//    signs canonical strings INSIDE the wire objects, so a re-ordered or null-prototype container is
//    the same protocol object and src accepts it; asserting rejection would assert behaviour src does
//    not have (and should not). Everything else that differs is rejected.
//  * "pins accepted only if JCS-identical" is replaced by the pins MODEL above: src accepts policy
//    variants (a higher-but-satisfied minEpoch, a consistent knownHead, extra agents, a fresh trust
//    root, an unused extra epoch pin, an epoch reached through a rotation commitment, a renamed
//    witness that was not needed for any quorum). The model names exactly which, with the reason.
//  * The deny->allow invariant (S6) excludes mutations that touch the REVOKE entry: makeAuthorizer is
//    documented to run only on a log that passed verifyLog, and REVOKE integrity is the chain's job.
//    Every excluded mutation is counted and must be REJECTED by verifyLog (so the documented flow
//    never reaches the authorizer with it).
//
// WHAT IT DOES NOT PROVE: anything about an adversary who holds the node, epoch or witness keys
// beyond the equivocation controls (see adversarial.mjs), the strength of the primitives, liveness,
// rate limits, or behaviour outside the mutation grammar below. "Never throws" is shown for this
// grammar only. The seal model decides sender-signature validity with the Ed25519 primitive, so it
// checks open()'s plumbing, not Ed25519.
//
// Usage: node test/fuzz.mjs [seed] [iterations]   (defaults: seed 20261206, iterations 1500)
// Determinism: mulberry32 seeded from argv[2] drives every choice and every test key (Ed25519,
// ML-DSA, ML-KEM, X25519 seeds and the seal's IV / KEM coins / ephemeral X25519 key come from the PRNG
// through the PCMC_TEST_HOOKS vector hooks, which this file enables only while building the seal
// fixture; none of these keys is secret-quality, which is fine for a test). ML-DSA signing runs in
// FIPS-204 deterministic mode. Every class is byte-reproducible from the seed; only the printed
// millisecond timings vary.
// Output: one line per check ("PASS <id> <name>" / "FAIL <id> <name>  <detail>"); every accepted
// mutation, wrong reason or thrown verifier is ALSO its own FAIL line carrying the seed and iteration,
// and the per-class summary line is PASS only when its class produced no such event; then a summary;
// exit code 1 on any FAIL.
// =============================================================================

import { makeNode, makeWitness, makeAnchor, retryAnchor, mldsaKeypair, edKeypair, verifyLog, verifyAnchor, verifyPins, ratchetPins,
  makeGrant, makeRevoke, makeAuthorizer, makeAuthzRequest, detectEquivocation, buildCommitting, mldsaSign, witnessSign,
  jcs, edSign, edVerify, anchorHash, sha256, ub64Strict, b64, isId, covers, TAG } from "../src/pcmc.mjs";
import { kemKeypair, seal, open } from "../src/seal.mjs";

// ---------- parameters ----------
const SEED = (process.argv[2] !== undefined ? Number(process.argv[2]) : 20261206) >>> 0;
const ITER = process.argv[3] !== undefined ? Math.max(20, Number(process.argv[3]) | 0) : 1500;
const N_FLOWS = Math.max(8, Math.round(ITER / 40));           // honest flows are ML-DSA-heavy (several anchors each)
const N_SEAL = Math.round(ITER * 0.35);                        // seal mutations are cheap
const N_STRUCT = Math.max(10, ITER - N_SEAL - N_FLOWS);        // structure mutations (~50 ms each: verifyLog + detector)
const N_AUTHZ = 80;                                            // signed-request mutations (Ed25519 only; fixed count)
console.log(`PCMC v0.2 fuzz  seed=${SEED}  iterations=${ITER}  (structure ${N_STRUCT}, seal ${N_SEAL}, honest flows ${N_FLOWS}, signed requests ${N_AUTHZ})`);
console.log(`reproduce: node test/fuzz.mjs ${SEED} ${ITER}`);

// ---------- seeded PRNG (mulberry32) ----------
function mulberry32(seed) {
  let a = seed >>> 0;
  const next = () => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const r = { next, ri: (n) => Math.floor(next() * n), pick: (arr) => arr[Math.floor(next() * arr.length)], chance: (p) => next() < p,
    bytes: (n) => { const u = new Uint8Array(n); for (let i = 0; i < n; i++) u[i] = Math.floor(next() * 256); return u; },
    hex: (n) => Buffer.from(r.bytes(n)).toString("hex"), shuffle: (arr) => { const c = arr.slice(); for (let i = c.length - 1; i > 0; i--) { const j = Math.floor(next() * (i + 1)); [c[i], c[j]] = [c[j], c[i]]; } return c; } };
  return r;
}
const ROOT = mulberry32(SEED);

// ---------- check infrastructure ----------
let nChecks = 0, nPass = 0, nFail = 0;
const EV = {};                                                  // per-class event counters: a class summary is PASS only when clean(id)
const clean = (id) => (EV[id] || 0) === 0;
const fmt = (d) => d === undefined ? "" : "  " + (typeof d === "string" ? d : JSON.stringify(d));
function check(id, name, cond, detail) { nChecks++; if (cond) { nPass++; console.log(`PASS ${id} ${name}`); } else { nFail++; console.log(`FAIL ${id} ${name}${fmt(detail)}`); } return !!cond; }
/** A fuzz event: an individual violation inside a class. Printed as its own FAIL line with the seed, and counted against the class. */
function event(id, desc, detail) { nChecks++; nFail++; EV[id] = (EV[id] || 0) + 1; console.log(`FAIL ${id} ${desc}  seed=${SEED}${fmt(detail)}`); }
/** Call a verifier that must NEVER throw; returns { threw, err, value }. */
function safe(fn) { try { return { threw: false, value: fn() }; } catch (e) { return { threw: true, err: e }; } }
const errMsg = (e) => (e && e.message !== undefined) ? String(e.message) : String(e);
const hasOwnL = (o, k) => o !== null && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k);
const isPlain = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
/** Comparison-only normal form (never throws): sorted keys, non-JSON values tagged. Two structures with equal norm are protocol-identical. */
function norm(v) {
  if (v === undefined) return "<undefined>"; if (v === null) return "null";
  if (typeof v === "number") return Number.isNaN(v) ? "<NaN>" : Object.is(v, -0) ? "<-0>" : Number.isFinite(v) ? JSON.stringify(v) : "<" + String(v) + ">";
  if (typeof v === "string" || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "bigint") return v.toString() + "n"; if (typeof v === "function") return "<fn>"; if (typeof v === "symbol") return "<symbol>";
  if (v instanceof Uint8Array) return "<bytes:" + Buffer.from(v).toString("hex") + ">";
  if (Array.isArray(v)) return "[" + v.map(norm).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + norm(v[k])).join(",") + "}";
}
const clone = (v) => structuredClone(v);

// =============================================================================
// FIXTURE: one run, two nodes sharing three witnesses (k = 2), two epochs with a rotation, a depth-3
// GRANT chain with a REVOKE after an anchor, CLAIMs, a witness outage and a quorum failure + retry.
// =============================================================================
const RUN = "fz-" + SEED.toString(16), K = 2;
const keys = { trustRoot: edKeypair(ROOT.bytes(32)), orchestrator: edKeypair(ROOT.bytes(32)), worker: edKeypair(ROOT.bytes(32)), bot: edKeypair(ROOT.bytes(32)), intruder: edKeypair(ROOT.bytes(32)) };
const agentPubs = { orchestrator: keys.orchestrator.pubB64, worker: keys.worker.pubB64, bot: keys.bot.pubB64, intruder: keys.intruder.pubB64 };
const witnessSeeds = { w1: ROOT.bytes(32), w2: ROOT.bytes(32), w3: ROOT.bytes(32) };
// TOFU is a test convenience; the reference witness defaults to tofu=false and deployments configure trustOrigin (design §3.2).
const witnesses = Object.keys(witnessSeeds).map((id) => makeWitness(id, { seed: witnessSeeds[id], deterministic: true, tofu: true }));
const [w1, w2, w3] = witnesses;
const witnessPubs = Object.fromEntries(witnesses.map((w) => [w.id, w.pubB64]));
const pinsFor = (nodeId, nodeEdPub, epochPubs, extra = {}) => ({ v: 2, run: RUN, nodeId, nodeEdPub, trustRootPub: keys.trustRoot.pubB64, agentPubs: { ...agentPubs }, epochPubs: { ...epochPubs }, minEpoch: 1, witnessPubs: { ...witnessPubs }, k: K, knownHead: null, ...extra });
const G = (nodeId, args, priv) => makeGrant({ run: RUN, nodeId, ...args }, priv);
const DET = { deterministic: true };
/** A coordinator-signed anchor built directly from keys: the equivocation model (the node key signs two histories). cosigners sign with their raw witness key, modelling a colluding witness. */
function forgeAnchor({ run, nodeId, ed, epochKp, epoch, seq, headHash, prevAnchorHash, next = null, cosigners = [] }) {
  const cstr = jcs(buildCommitting({ run, nodeId, edPub: ed.pubB64, mldsaPub: epochKp.pubB64, epoch, seq, headHash, prevAnchorHash, nextEpochKeyHash: next }));
  return { cstr, nodeEdSig: edSign(ed.priv, TAG.anchorEd + cstr), nodeMldsaSig: mldsaSign(epochKp.sk, TAG.anchorNode + cstr, DET), witnessSigs: cosigners.map((w) => ({ id: w.id, sigB64: witnessSign(w.kp, cstr, DET) })) };
}

// --- node A ("alpha"): authority chain + rotation + outage + crash/retry ---
const edA = edKeypair(ROOT.bytes(32)), epA1 = mldsaKeypair(ROOT.bytes(32)), epA2 = mldsaKeypair(ROOT.bytes(32));
const pinsA = pinsFor("alpha", edA.pubB64, { "1": epA1.pubB64, "2": epA2.pubB64 });
const A = makeNode("alpha", RUN, { pins: pinsA, ed: edA });   // append policy ON
A.append("CLAIM", { claimId: "c1", text: "hello" });                                                                                        // 1
A.append("GRANT", G("alpha", { capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "write", "deploy"] }, keys.trustRoot.priv)); // 2
A.append("GRANT", G("alpha", { capId: "cap-mid", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/zoneA", scopes: ["read", "write"] }, keys.orchestrator.priv)); // 3
A.append("GRANT", G("alpha", { capId: "cap-leaf", parentCapId: "cap-mid", issuer: "worker", toAgent: "bot", resource: "mesh/zoneA/s1", scopes: ["read"] }, keys.worker.priv)); // 4
const A1 = makeAnchor(A, { epoch: 1, epochKp: epA1, witnesses, k: K, ...DET });                                   // @4, epoch 1, all witnesses
A.append("CLAIM", { claimId: "c2", n: 2 });                                                                                                   // 5
const A2 = makeAnchor(A, { epoch: 1, epochKp: epA1, witnesses: [w1, w2], k: K, rotateTo: epA2, ...DET });        // @5, closes epoch 1; w3 offline
A.append("REVOKE", makeRevoke({ run: RUN, nodeId: "alpha", capId: "cap-leaf", revoker: "worker" }, keys.worker.priv));                    // 6  REVOKE after an anchor
A.append("CLAIM", { claimId: "c3", tags: ["x", "y"] });                                                                                     // 7
let crash = null; try { makeAnchor(A, { epoch: 2, epochKp: epA2, witnesses: [w1], k: K, ...DET }); } catch (e) { crash = e; }
const A3 = retryAnchor(A, witnesses, K);                                                                           // @7, epoch 2; w3 catches up through A2
const LOG_A = A.entries.map(clone), ANCH_A = A.anchors.map(clone);
const RES_A = verifyLog(LOG_A, ANCH_A, pinsA);

// --- node B ("beta"): same run and witnesses, its own keys, one root GRANT (for cross-log splices), a rotation ---
const edB = edKeypair(ROOT.bytes(32)), epB1 = mldsaKeypair(ROOT.bytes(32)), epB2 = mldsaKeypair(ROOT.bytes(32));
const pinsB = pinsFor("beta", edB.pubB64, { "1": epB1.pubB64, "2": epB2.pubB64 });
const B = makeNode("beta", RUN, { pins: pinsB, ed: edB });
B.append("CLAIM", { claimId: "b1" });
B.append("GRANT", G("beta", { capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read"] }, keys.trustRoot.priv));
const B1 = makeAnchor(B, { epoch: 1, epochKp: epB1, witnesses, k: K, rotateTo: epB2, ...DET });
B.append("CLAIM", { claimId: "b2" });
B.append("REVOKE", makeRevoke({ run: RUN, nodeId: "beta", capId: "cap-root", revoker: "trust-root" }, keys.trustRoot.priv));
const B2 = makeAnchor(B, { epoch: 2, epochKp: epB2, witnesses, k: K, ...DET });
const LOG_B = B.entries.map(clone), ANCH_B = B.anchors.map(clone);
const RES_B = verifyLog(LOG_B, ANCH_B, pinsB);

// --- authority probes over node A (fixed set; expected verdicts are the positive/negative controls) ---
const PROBES = [
  { id: "P1", capId: "cap-root", resource: "mesh/x", scope: "deploy", caller: "orchestrator", allow: true },
  { id: "P2", capId: "cap-mid", resource: "mesh/zoneA/s2", scope: "write", caller: "worker", allow: true },
  { id: "P3", capId: "cap-leaf", resource: "mesh/zoneA/s1", scope: "read", caller: "bot", allow: false, why: /revoked: cap-leaf/ },
  { id: "P4", capId: "cap-mid", resource: "mesh/zoneB", scope: "read", caller: "worker", allow: false, why: /out of scope/ },
  { id: "P5", capId: "cap-mid", resource: "mesh/zoneA", scope: "deploy", caller: "worker", allow: false, why: /out of scope/ },
  { id: "P6", capId: "cap-mid", resource: "mesh/zoneA/s2", scope: "read", caller: "bot", allow: false, why: /caller is not the holder/ },
  { id: "P7", capId: "cap-root", resource: "mesh/zoneAX", scope: "read", caller: "worker", allow: false, why: /caller is not the holder/ },
  { id: "P8", capId: "cap-none", resource: "mesh", scope: "read", caller: "worker", allow: false, why: /no such capability/ },
  { id: "P9", capId: "cap-mid", resource: "mesh/zoneA/../zoneB", scope: "read", caller: "worker", allow: false, why: /bad resource/ },
  { id: "P10", capId: "cap-leaf", resource: "mesh/zoneA/s1", scope: "read", caller: "worker", allow: false, why: /caller is not the holder/ },
  { id: "P11", capId: "cap-mid", resource: "mesh/zoneAX", scope: "read", caller: "worker", allow: false, why: /out of scope/ },
  { id: "P12", capId: "cap-mid", resource: "mesh/zoneA/s2", scope: "write", caller: "intruder", allow: false, why: /caller is not the holder/ },
];
const runProbes = (az) => PROBES.map((p) => az.authorize(p.capId, p.resource, p.scope, p.caller));
const AZ_A = makeAuthorizer(LOG_A, pinsA);
const BASE = runProbes(AZ_A);

// --- seal fixture: two recipients (seeded), one plain envelope, one sender-signed, one with a 4 KiB aad; all sealed through the
//     seeded vector hooks so the whole class is reproducible from SEED (the hooks are enabled only for these calls) ---
const R1 = kemKeypair({ mlkemSeed: ROOT.bytes(64), xPriv: ROOT.bytes(32) }), R2 = kemKeypair({ mlkemSeed: ROOT.bytes(64), xPriv: ROOT.bytes(32) });
const PT1 = "hello mesh " + ROOT.hex(8), AAD1 = "ctx-" + ROOT.hex(4);
const PT2 = Buffer.from(ROOT.bytes(1 + ROOT.ri(300))), AAD2 = "signed-ctx-" + ROOT.hex(4);
const SENDER = { id: "orchestrator", priv: keys.orchestrator.priv }, SENDER_PUB = { id: "orchestrator", pubB64: keys.orchestrator.pubB64 };
const BIG_AAD = "ctx-" + "x".repeat(4096);
const hooks = () => ({ iv: ROOT.bytes(12), kemSeed: ROOT.bytes(32), xPriv: ROOT.bytes(32) });
const HOOK1 = hooks(), HOOK2 = hooks(), HOOK3 = hooks();
const savedHooksEnv = process.env.PCMC_TEST_HOOKS;
process.env.PCMC_TEST_HOOKS = "1";
const ENV1 = seal(R1.pubB64, PT1, AAD1, { test: HOOK1 });
const ENV1_AGAIN = seal(R1.pubB64, PT1, AAD1, { test: HOOK1 });
const ENV2 = seal(R1.pubB64, PT2, AAD2, { sender: SENDER, test: HOOK2 });
const ENV_BIG = seal(R1.pubB64, "long aad", BIG_AAD, { test: HOOK3 });
if (savedHooksEnv === undefined) delete process.env.PCMC_TEST_HOOKS; else process.env.PCMC_TEST_HOOKS = savedHooksEnv;

// =============================================================================
// D — deterministic controls (the fixture is honest; the layers behave as documented)
// =============================================================================
check("D1", "fixture A (7 entries, 3 anchors, 2 epochs, outage, crash+retry) verifies", RES_A.ok && RES_A.epoch === 2 && RES_A.pendingRotation === false && RES_A.head.seq === 7 && ANCH_A.length === 3, RES_A);
check("D2", "quorum failure threw with .anchor recorded, retryAnchor completed it with 3 witnesses", !!crash && crash.anchor === A3 && /quorum not reached \(1\/2\)/.test(crash.message) && A3.witnessSigs.length === 3, crash && crash.message);
check("D3", "fixture B (same run, shared witnesses, rotation) verifies", RES_B.ok && RES_B.epoch === 2 && RES_B.head.seq === 4, RES_B);
check("D4", "append policy accepted the honest depth-3 chain and the issuer's REVOKE without warnings", AZ_A.warnings.length === 0 && AZ_A.grants.size === 3 && AZ_A.revoked.has("cap-leaf"), AZ_A.warnings);
for (let i = 0; i < PROBES.length; i++) {
  const p = PROBES[i], r = BASE[i];
  check(`D5.${p.id}`, `baseline ${p.allow ? "allow" : "deny"} ${p.capId} ${p.resource} ${p.scope} by ${p.caller}${p.why ? " (" + p.why.source + ")" : ""}`, r.allow === p.allow && (!p.why || p.why.test(r.why)), r);
}
check("D6", "witness status() after the fixture: all three at A's head, w3 caught up through the closing anchor", witnesses.every((w) => { const s = w.status(RUN, "alpha"); return s && s.lastSeq === 7 && s.epoch === 2 && s.lastAnchorHash === anchorHash(A3.cstr); }), witnesses.map((w) => w.status(RUN, "alpha")));
check("D7", "detector NEGATIVE: two honest nodes sharing witnesses never cause a fork verdict (under either node's pins; positive controls: D14)", !detectEquivocation([...ANCH_A, ...ANCH_B], pinsA, [LOG_A, LOG_B]).fork && !detectEquivocation([...ANCH_A, ...ANCH_B], pinsB, [LOG_A, LOG_B]).fork);
check("D8", "seal controls: plain opens, signed opens with expectedSender, Buffer aad with the same bytes opens", open(R1.secret, ENV1, AAD1).toString() === PT1 && open(R1.secret, ENV2, AAD2, { expectedSender: SENDER_PUB }).equals(PT2) && open(R1.secret, ENV1, Buffer.from(AAD1, "utf8")).toString() === PT1);
check("D9", "append policy refuses a GRANT with a bad issuer signature (control for D10)", (() => { try { makeNode("alpha", RUN, { pins: pinsA }).append("GRANT", G("alpha", { capId: "x", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read"] }, keys.intruder.priv)); return false; } catch (e) { return /issuer signature invalid/.test(e.message); } })());
// Regression guard: an earlier v0.2 revision silently DISABLED the append policy when the pins failed
// verifyPins (makeAuthorizer emits no warnings for invalid pins, so append() saw nothing to refuse).
// The policy must fail closed at makeNode, with the documented message.
const failsClosed = (pins) => { let n; try { n = makeNode("alpha", RUN, { pins }); } catch (e) { return { stage: "makeNode", message: e.message }; }
  try { n.append("GRANT", G("alpha", { capId: "x", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read"] }, keys.intruder.priv)); return { stage: "APPENDED", message: "bad-sig GRANT appended with no error" }; } catch (e) { return { stage: "append", message: e.message }; } };
{ const r = failsClosed({ ...pinsA, k: 7 }); check("D10", "append policy under INVALID pins fails closed: makeNode throws 'makeNode: pins: bad k'", r.stage === "makeNode" && r.message === "makeNode: pins: bad k", r); }
{ const r = failsClosed(pinsB); check("D10b", "append policy under pins bound to ANOTHER (run, nodeId) fails closed: makeNode throws 'makeNode: pins are for another (run, nodeId)'", r.stage === "makeNode" && r.message === "makeNode: pins are for another (run, nodeId)", r); }
// Ed25519 signature-encoding uniqueness: S+L is a second encoding of the same signature (RFC 8032
// requires S < L). The honest entry verifies; the S+L variant must be rejected ("ed sig bad").
check("D11", "Ed25519 S+L malleable encoding of a genuine entry signature is rejected (ed sig bad @1)", (() => {
  const L = BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
  const sig = Buffer.from(LOG_A[0].edSig, "base64"); let S = 0n; for (let i = 31; i >= 0; i--) S = (S << 8n) | BigInt(sig[32 + i]);
  let S2 = S + L; const sig2 = Buffer.from(sig); for (let i = 0; i < 32; i++) { sig2[32 + i] = Number(S2 & 0xffn); S2 >>= 8n; }
  const m = LOG_A.map(clone); m[0].edSig = sig2.toString("base64");
  const r = verifyLog(m, ANCH_A, pinsA); return !r.ok && /ed sig bad @1/.test(r.why[0]);
})());
check("D12", "equivalent wire forms (re-ordered keys, null-prototype objects) are accepted with the identical result", (() => {
  const reorder = (o) => { const out = {}; for (const k of Object.keys(o).reverse()) out[k] = o[k]; return out; };
  const nullProto = (o) => { const out = Object.create(null); for (const k of Object.keys(o)) out[k] = o[k]; return out; };
  const r1 = verifyLog(LOG_A.map(reorder), ANCH_A.map(reorder), reorder(pinsA)), r2 = verifyLog(LOG_A.map(nullProto), ANCH_A.map(nullProto), nullProto(pinsA));
  return r1.ok && r2.ok && norm(r1) === norm(RES_A) && norm(r2) === norm(RES_A);
})());
check("D13", "seal: a 4 KiB aad round-trips (HKDF info is not capped) and a lone-surrogate aad string is refused", (() => {
  if (open(R1.secret, ENV_BIG, BIG_AAD).toString() !== "long aad") return false;
  try { open(R1.secret, ENV1, AAD1 + "\uD800"); return false; } catch (err) { return /well-formed Unicode/.test(err.message); }
})());

// --- D14: the detector's POSITIVE controls (the same code path every fork=false assertion below relies on) ---
// A forked history: re-appending the first five bodies under the node key reproduces entries 1..5 byte-for-byte
// (deterministic hash + Ed25519), then two entries that differ from the honest log.
const FORK = makeNode("alpha", RUN, { ed: edA });
for (let i = 0; i < 5; i++) FORK.append(LOG_A[i].type, JSON.parse(LOG_A[i].bodyJson));
check("D14.0", "fork fixture: the node key re-signing the same five bodies reproduces entries 1..5 byte-for-byte", JSON.stringify(FORK.entries) === JSON.stringify(LOG_A.slice(0, 5)));
FORK.append("CLAIM", { claimId: "c6-fork" }); FORK.append("CLAIM", { claimId: "c7-fork" });
const LOG_F = FORK.entries.map(clone), A1H = anchorHash(A1.cstr), A2H = anchorHash(A2.cstr);
const forgeA = (o) => forgeAnchor({ run: RUN, nodeId: "alpha", ed: edA, epochKp: epA2, epoch: 2, ...o });
const F1 = forgeA({ seq: 7, headHash: LOG_F[6].hashHex, prevAnchorHash: A2H, cosigners: [w1] });   // sibling of A3: same seq, other head, w1 colludes
const F2 = forgeA({ seq: 6, headHash: LOG_F[5].hashHex, prevAnchorHash: A2H });                    // a forked head @6
const F3 = forgeA({ seq: 7, headHash: LOG_A[6].hashHex, prevAnchorHash: A1H });                    // same head as A3, but its chain skips A2
{
  const d = detectEquivocation([...ANCH_A, F1], pinsA, [LOG_A, LOG_F]);
  const coord = d.forks.find((f) => f.kind === "coordinator" && f.seq === 7 && f.reason === "same seq, different heads");
  const shape = coord && coord.run === RUN && coord.nodeId === "alpha" && coord.seqs.length === 2 && coord.heads.length === 2 && coord.anchorHashes.length === 2 && coord.heads.includes(LOG_A[6].hashHex) && coord.heads.includes(LOG_F[6].hashHex);
  check("D14a", "detector POSITIVE: two coordinator-signed anchors @7 with different heads -> fork, kind coordinator, 'same seq, different heads'; the one witness that cosigned both is blamed and the other two are not",
    d.fork && !!shape && d.forks.some((f) => f.kind === "witness" && f.witnessId === "w1" && f.seq === 7) && d.forks.filter((f) => f.kind === "witness").every((f) => f.witnessId === "w1"), d.forks);
}
{
  const withLog = detectEquivocation([A3, F2], pinsA, [LOG_A]), withoutLog = detectEquivocation([A3, F2], pinsA, []), wrongLog = detectEquivocation([A3, F2], pinsA, [LOG_F]);
  check("D14b", "detector POSITIVE/NEGATIVE pair: anchors @6 and @7 plus the intact log behind @7 -> 'history behind head @7 does not contain the attested head @6'; the same anchors without that log (or with only the forked log) -> NO verdict",
    withLog.fork && withLog.forks.some((f) => f.kind === "coordinator" && f.reason === "history behind head @7 does not contain the attested head @6") && !withoutLog.fork && withoutLog.forks.length === 0 && !wrongLog.fork, { withLog: withLog.forks, withoutLog, wrongLog });
}
{
  const d = detectEquivocation([...ANCH_A, F3], pinsA, []);
  check("D14c", "detector POSITIVE: a second anchor @7 (same head) whose prevAnchorHash chain skips the anchor @5 -> 'anchor chain behind seq 7 does not include the attested anchor @5' and 'same seq and head, different anchor content'",
    d.fork && d.forks.some((f) => f.reason === "anchor chain behind seq 7 does not include the attested anchor @5") && d.forks.some((f) => /^same seq and head, different anchor content/.test(f.reason)) && d.forks.every((f) => f.kind === "coordinator"), d.forks);
}
{
  const F1bad = { ...F1, nodeEdSig: edSign(edB.priv, TAG.anchorEd + F1.cstr) }, pins1 = { ...pinsA, epochPubs: { "1": epA1.pubB64 } };
  const ignored = detectEquivocation([...ANCH_A, F1bad], pinsA, [LOG_A, LOG_F]), viaCommitment = detectEquivocation([...ANCH_A, F1], pins1, [LOG_A, LOG_F]);
  check("D14d", "detector NEGATIVE/POSITIVE pair: the same forgery under another node's signature takes no part (fork=false); under an epoch-1-only pin the epoch-2 forgery is still attributed through the rotation commitment (fork=true)",
    !ignored.fork && ignored.forks.length === 0 && viaCommitment.fork && viaCommitment.forks.some((f) => f.kind === "coordinator" && f.seq === 7), { ignored, viaCommitment: viaCommitment.forks });
}
check("D15", "seal vector hooks: identical hooks give a byte-identical envelope (class (b) is reproducible from the seed); the hooks are refused when PCMC_TEST_HOOKS is unset", (() => {
  const saved = process.env.PCMC_TEST_HOOKS; delete process.env.PCMC_TEST_HOOKS;
  try { seal(R1.pubB64, "x", "", { test: HOOK1 }); return false; } catch (e) { return /test hooks are disabled/.test(e.message) && JSON.stringify(ENV1) === JSON.stringify(ENV1_AGAIN); }
  finally { if (saved !== undefined) process.env.PCMC_TEST_HOOKS = saved; }
})());

// --- D16: authorizeSigned controls (positive, replay, and one of each documented denial) ---
const AZS = makeAuthorizer(LOG_A, pinsA, { replayCache: new Set() });
const HEAD_SEQ = LOG_A.length, HEAD_HASH = LOG_A[HEAD_SEQ - 1].hashHex;
const reqArgs = (o = {}) => ({ run: RUN, nodeId: "alpha", capId: "cap-mid", resource: "mesh/zoneA/s2", scope: "write", caller: "worker", headSeq: HEAD_SEQ, headHash: HEAD_HASH, ...o });
const REQ = makeAuthzRequest(reqArgs(), keys.worker.priv, b64(ROOT.bytes(16)));
{
  const first = AZS.authorizeSigned(REQ.requestJson, REQ.sigB64), replay = AZS.authorizeSigned(REQ.requestJson, REQ.sigB64);
  check("D16a", "authorizeSigned: a fresh caller-signed request for the holder's capability is allowed once; the identical request is denied 'replayed request'", first.allow === true && first.why === "ok" && replay.allow === false && replay.why === "replayed request", { first, replay });
  const cases = [
    ["head of another log", makeAuthzRequest(reqArgs({ headSeq: 4, headHash: LOG_B[3].hashHex }), keys.worker.priv, b64(ROOT.bytes(16))), /^request head is not a prefix of this log$/],
    ["signed by another agent's key", { requestJson: makeAuthzRequest(reqArgs(), keys.worker.priv, b64(ROOT.bytes(16))).requestJson, sigB64: edSign(keys.intruder.priv, TAG.authz + makeAuthzRequest(reqArgs(), keys.worker.priv, b64(ROOT.bytes(16))).requestJson) }, /^request signature invalid$/],
    ["bound to another run", makeAuthzRequest(reqArgs({ run: "other-run" }), keys.worker.priv, b64(ROOT.bytes(16))), /^request bound to another log$/],
    ["unknown caller", makeAuthzRequest(reqArgs({ caller: "ghost" }), keys.intruder.priv, b64(ROOT.bytes(16))), /^unknown caller$/],
    ["valid signature, caller is not the holder", makeAuthzRequest(reqArgs({ caller: "intruder" }), keys.intruder.priv, b64(ROOT.bytes(16))), /^caller is not the holder$/],
  ];
  cases.forEach(([name, rq, why], i) => { const r = AZS.authorizeSigned(rq.requestJson, rq.sigB64); check(`D16${"bcdef"[i]}`, `authorizeSigned denies ${name} (${why.source})`, r.allow === false && why.test(r.why), r); });
}

// =============================================================================
// (a) STRUCTURE MUTATIONS — mutation grammar
// =============================================================================
const SKIP = Symbol("skip");
const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const looksB64 = (s) => typeof s === "string" && s.length >= 4 && s.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(s);
const looksHex64 = (s) => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
/** Same decoded bytes, non-canonical text: set the lowest UNUSED bit of the last data character (canonical input has it clear). */
function padBitVariant(s) {
  const pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0; if (!pad) return SKIP;
  const i = s.length - 1 - pad, idx = B64_ALPHABET.indexOf(s[i]); if (idx < 0 || idx >= 63) return SKIP;
  return s.slice(0, i) + B64_ALPHABET[idx + 1] + s.slice(i + 1);
}
const STRING_OPS = [
  ["truncate", (s, r) => s.length > 1 ? s.slice(0, 1 + r.ri(s.length - 1)) : SKIP],
  ["drop-last-char", (s) => s.length ? s.slice(0, -1) : SKIP],
  ["append-char", (s, r) => s + r.pick(["x", "=", " ", "\n", "\u0000", "/", ".", "A", "0"])],
  ["prepend-space", (s) => " " + s],
  ["flip-char", (s, r) => { if (!s.length) return SKIP; const i = r.ri(s.length); return s.slice(0, i) + (s[i] === "A" ? "B" : "A") + s.slice(i + 1); }],
  ["flip-case", (s, r) => { const idx = []; for (let i = 0; i < s.length; i++) if (/[a-zA-Z]/.test(s[i])) idx.push(i); if (!idx.length) return SKIP; const i = r.pick(idx), c = s[i]; return s.slice(0, i) + (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()) + s.slice(i + 1); }],
  ["empty", () => ""], ["doubled", (s) => s + s],
  ["as-number", (s) => { const n = Number(s); return Number.isNaN(n) ? s.length : n; }],
  ["as-null", () => null], ["as-undefined", () => undefined], ["as-array", (s) => [s]], ["as-object", (s) => ({ v: s })], ["as-bool", () => true],
  ["b64-urlsafe", (s) => looksB64(s) && /[+/]/.test(s) ? s.replace(/\+/g, "-").replace(/\//g, "_") : SKIP],
  ["b64-strip-padding", (s) => looksB64(s) && s.endsWith("=") ? s.replace(/=+$/, "") : SKIP],
  ["b64-pad-bits-same-bytes", (s) => looksB64(s) ? padBitVariant(s) : SKIP],
  ["b64-whitespace", (s, r) => looksB64(s) ? s.slice(0, 4) + r.pick([" ", "\n", "\r\n", "\t"]) + s.slice(4) : SKIP],
  ["b64-extra-pad", (s) => looksB64(s) ? s + "=" : SKIP],
  ["b64-extra-group", (s) => looksB64(s) && !s.endsWith("=") ? s + "AAAA" : SKIP],
  ["b64-drop-group", (s) => looksB64(s) && s.length > 8 ? s.slice(4) : SKIP],
  ["hex-upper", (s) => looksHex64(s) ? s.toUpperCase() : SKIP], ["hex-63", (s) => looksHex64(s) ? s.slice(0, 63) : SKIP], ["hex-65", (s) => looksHex64(s) ? s + "0" : SKIP],
  ["zero-width-space", (s, r) => { const i = r.ri(s.length + 1); return s.slice(0, i) + "​" + s.slice(i); }],
  ["cyrillic-a", (s) => s.includes("a") ? s.replace("a", "а") : SKIP],
];
const NUMBER_OPS = [
  ["plus-1", (n) => n + 1], ["minus-1", (n) => n - 1], ["zero", () => 0], ["negate", (n) => -n], ["times-2", (n) => n * 2],
  ["max-safe", () => Number.MAX_SAFE_INTEGER], ["over-safe", () => 2 ** 53], ["huge", () => 1e300], ["plus-half", (n) => n + 0.5],
  ["as-string", (n) => String(n)], ["as-string-dot0", (n) => n + ".0"], ["as-null", () => null], ["as-array", (n) => [n]], ["as-object", (n) => ({ n })],
  ["as-bool", () => true], ["NaN", () => NaN], ["Infinity", () => Infinity], ["as-undefined", () => undefined],
];
const NULL_OPS = [["zero", () => 0], ["empty-string", () => ""], ["string-null", () => "null"], ["empty-object", () => ({})], ["empty-array", () => []], ["false", () => false], ["undefined", () => undefined], ["zero-hash", () => "0".repeat(64)]];
const BOOL_OPS = [["flip", (b) => !b], ["as-number", (b) => (b ? 1 : 0)], ["as-string", (b) => String(b)], ["as-null", () => null]];
const EXTRA_KEYS = ["x", "__proto__", "constructor", "hasOwnProperty", "toString", "", "v ", "seq2", "valueOf"];
const defineOwn = (o, k, v) => { Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true }); return o; };
const EQUIV_OPS = new Set(["reorder-keys", "null-prototype"]);   // protocol-equivalent wire forms: MUST be accepted
const OBJECT_OPS = [
  ["delete-key", (o, r) => { const ks = Object.keys(o); if (!ks.length) return SKIP; const c = { ...o }; delete c[r.pick(ks)]; return c; }],
  ["add-key", (o, r) => defineOwn({ ...o }, r.pick(EXTRA_KEYS), r.pick([1, "x", null, {}, [], true]))],
  ["rename-key", (o, r) => { const ks = Object.keys(o); if (!ks.length) return SKIP; const k = r.pick(ks), c = {}; for (const kk of ks) c[kk === k ? r.pick([k + "_", k.toUpperCase(), k[0].toUpperCase() + k.slice(1), " " + k]) : kk] = o[kk]; return c; }],
  ["swap-two-values", (o, r) => { const ks = Object.keys(o); if (ks.length < 2) return SKIP; const i = r.ri(ks.length); let j = r.ri(ks.length - 1); if (j >= i) j++; const c = { ...o }; c[ks[i]] = o[ks[j]]; c[ks[j]] = o[ks[i]]; return c; }],
  ["as-array", (o) => Object.values(o)], ["as-json-string", (o) => JSON.stringify(o)], ["as-null", () => null], ["empty", () => ({})],
  ["reorder-keys", (o, r) => { const ks = r.shuffle(Object.keys(o)); if (ks.length < 2) return SKIP; const c = {}; for (const k of ks) c[k] = o[k]; return c; }],
  ["null-prototype", (o) => { const c = Object.create(null); for (const k of Object.keys(o)) c[k] = o[k]; return c; }],
];
const ARRAY_OPS = [
  ["drop-element", (a, r) => { if (!a.length) return SKIP; const i = r.ri(a.length); return a.filter((_, j) => j !== i); }],
  ["duplicate-element", (a, r) => { if (!a.length) return SKIP; const i = r.ri(a.length); return [...a.slice(0, i + 1), clone(a[i]), ...a.slice(i + 1)]; }],
  ["swap-adjacent", (a, r) => { if (a.length < 2) return SKIP; const i = r.ri(a.length - 1), c = a.slice(); [c[i], c[i + 1]] = [c[i + 1], c[i]]; return c; }],
  ["reverse", (a) => a.length < 2 ? SKIP : a.slice().reverse()],
  ["truncate", (a, r) => a.length ? a.slice(0, r.ri(a.length)) : SKIP],
  ["insert-null", (a, r) => { const i = r.ri(a.length + 1); return [...a.slice(0, i), null, ...a.slice(i)]; }],
  ["insert-foreign-node-element", (a, r, ctx) => { if (!ctx?.foreign?.length) return SKIP; const i = r.ri(a.length + 1); return [...a.slice(0, i), clone(r.pick(ctx.foreign)), ...a.slice(i)]; }],
  ["append-foreign-node-tail", (a, r, ctx) => ctx?.foreign?.length ? [...a, ...ctx.foreign.map(clone)] : SKIP],
  ["as-object", (a) => Object.fromEntries(a.map((x, i) => [String(i), x]))], ["as-json-string", (a) => JSON.stringify(a)], ["empty", () => []], ["wrap", (a) => [a]], ["as-null", () => null],
];
// Raw-string surgery on a canonical (JCS) JSON object text. Every op yields a DIFFERENT text.
const firstNumber = (s) => /:(-?\d+)(?=[,}\]])/.exec(s), firstStringValue = (s) => /:"((?:[^"\\]|\\.)*)"/.exec(s), firstArray = (s) => /:(\[[^[\]]*\])/.exec(s);
const replaceAt = (s, m, text) => s.slice(0, m.index) + text + s.slice(m.index + m[0].length);
const addMember = (s, member) => s === "{}" ? "{" + member + "}" : s.slice(0, -1) + "," + member + "}";
const subArray = (s) => { const m = firstArray(s); if (!m) return null; try { const a = JSON.parse(m[1]); return Array.isArray(a) ? { m, a } : null; } catch { return null; } }; // the regex may hit an escaped array inside a nested JSON string
const SURGERY = [
  ["ws-after-colon", (s) => s.replace(":", ": ")], ["ws-after-comma", (s) => s.includes(",") ? s.replace(",", ", ") : SKIP],
  ["trailing-newline", (s) => s + "\n"], ["leading-space", (s) => " " + s], ["bom", (s) => "﻿" + s], ["truncate-1", (s) => s.slice(0, -1)], ["trailing-garbage", (s) => s + "x"],
  ["reorder-keys", (s) => { const o = JSON.parse(s), ks = Object.keys(o); if (ks.length < 2) return SKIP; return "{" + [ks[1], ks[0], ...ks.slice(2)].map((k) => JSON.stringify(k) + ":" + jcs(o[k])).join(",") + "}"; }],
  ["dup-first-key", (s) => { const o = JSON.parse(s), k = Object.keys(o)[0]; return k === undefined ? SKIP : addMember(s, JSON.stringify(k) + ":" + jcs(o[k])); }],
  ["dup-last-key-other-value", (s) => { const ks = Object.keys(JSON.parse(s)); return ks.length ? addMember(s, JSON.stringify(ks[ks.length - 1]) + ':"zz"') : SKIP; }],
  ["num-dot0", (s) => { const m = firstNumber(s); return m ? replaceAt(s, m, ":" + m[1] + ".0") : SKIP; }],
  ["num-exp", (s) => { const m = firstNumber(s); return m ? replaceAt(s, m, ":" + m[1] + "e0") : SKIP; }],
  ["num-leading-zero", (s) => { const m = firstNumber(s); return m ? replaceAt(s, m, ":0" + m[1]) : SKIP; }],
  ["num-plus-half", (s) => { const m = firstNumber(s); return m ? replaceAt(s, m, ":" + m[1] + ".5") : SKIP; }],
  ["num-neg-zero", (s) => { const m = firstNumber(s); return m ? replaceAt(s, m, ":-0") : SKIP; }],
  ["num-as-string", (s) => { const m = firstNumber(s); return m ? replaceAt(s, m, ':"' + m[1] + '"') : SKIP; }],
  ["num-plus-1", (s) => { const m = firstNumber(s); return m ? replaceAt(s, m, ":" + (Number(m[1]) + 1)) : SKIP; }],
  ["num-1e400", (s) => { const m = firstNumber(s); return m ? replaceAt(s, m, ":1e400") : SKIP; }],
  ["str-unicode-escape", (s) => { const m = firstStringValue(s); if (!m || !m[1].length || m[1][0] === "\\") return SKIP; return replaceAt(s, m, ':"\\u' + m[1].charCodeAt(0).toString(16).padStart(4, "0") + m[1].slice(1) + '"'); }],
  ["str-change-char", (s) => { const m = firstStringValue(s); if (!m || !m[1].length || m[1][0] === "\\") return SKIP; return replaceAt(s, m, ':"' + (m[1][0] === "a" ? "b" : "a") + m[1].slice(1) + '"'); }],
  ["str-as-array", (s) => { const m = firstStringValue(s); return m ? replaceAt(s, m, ':["' + m[1] + '"]') : SKIP; }],
  ["str-upper", (s) => { const m = firstStringValue(s); return m && m[1] !== m[1].toUpperCase() && !m[1].includes("\\") ? replaceAt(s, m, ':"' + m[1].toUpperCase() + '"') : SKIP; }],
  ["null-to-zero", (s) => s.includes(":null") ? s.replace(":null", ":0") : SKIP], ["null-to-string", (s) => s.includes(":null") ? s.replace(":null", ':"null"') : SKIP],
  ["null-to-zero-hash", (s) => s.includes(":null") ? s.replace(":null", ':"' + "0".repeat(64) + '"') : SKIP],
  ["array-reverse", (s) => { const x = subArray(s); return x && x.a.length >= 2 ? replaceAt(s, x.m, ":" + JSON.stringify(x.a.reverse())) : SKIP; }],
  ["array-drop-first", (s) => { const x = subArray(s); return x && x.a.length ? replaceAt(s, x.m, ":" + JSON.stringify(x.a.slice(1))) : SKIP; }],
  ["array-dup-first", (s) => { const x = subArray(s); return x && x.a.length ? replaceAt(s, x.m, ":" + JSON.stringify([x.a[0], ...x.a])) : SKIP; }],
  ["array-empty", (s) => { const x = subArray(s); return x ? replaceAt(s, x.m, ":[]") : SKIP; }],
  ["key-unicode-escape", (s) => { const m = /^\{"([a-zA-Z])/.exec(s); return m ? '{"\\u' + m[1].charCodeAt(0).toString(16).padStart(4, "0") + s.slice(3) : SKIP; }],
  ["add-member-zz", (s) => addMember(s, '"zz":1')], ["add-member-__proto__", (s) => addMember(s, '"__proto__":{"polluted":1}')],
  ["add-deep-nesting", (s) => addMember(s, '"zz":' + "[".repeat(64) + "]".repeat(64))],
  ["add-200k-string", (s) => addMember(s, '"zz":"' + "a".repeat(200_000) + '"')], ["add-over-1MB-string", (s) => addMember(s, '"zz":"' + "a".repeat(1_000_001) + '"')],
  ["empty-object", () => "{}"], ["empty-string", () => ""], ["array-text", (s) => "[" + s + "]"], ["null-text", () => "null"],
];
/** Try up to 8 random ops from a table until one applies. -> { name, value } | SKIP */
function applyOps(ops, v, r, ctx) { for (let t = 0; t < 8; t++) { const [name, fn] = r.pick(ops); const out = fn(v, r, ctx); if (out !== SKIP) return { name, value: out }; } return SKIP; }
function mutateLeaf(v, r) {
  const ops = typeof v === "string" ? STRING_OPS : typeof v === "number" ? NUMBER_OPS : v === null ? NULL_OPS : typeof v === "boolean" ? BOOL_OPS : null;
  return ops ? applyOps(ops, v, r) : SKIP;
}
const ENTRY_KEYS = ["v", "seq", "run", "node", "type", "bodyJson", "prevHash", "hashHex", "edSig"], ANCHOR_KEYS = ["cstr", "nodeEdSig", "nodeMldsaSig", "witnessSigs"];
const principalPriv = (id) => id === "trust-root" ? keys.trustRoot.priv : keys[id]?.priv;
const mk = (kind, desc, entries, anchors, meta = {}) => ({ kind, desc, entries, anchors, meta });
// The honest GRANT graph of node A, used by the "insider" ops below to build bodies that a legitimate key signs but
// that BREAK a chain rule (a body a real principal could legitimately issue is authority, not tampering).
const GRANTS_A = Object.fromEntries(LOG_A.filter((e) => e.type === "GRANT").map((e) => { const g = JSON.parse(JSON.parse(e.bodyJson).grantJson); return [g.capId, g]; }));
const authorizedRevokersOf = (capId) => { const out = new Set(["trust-root"]); let g = GRANTS_A[capId]; if (g) out.add(g.toAgent); for (let guard = 0; g && guard < 40; guard++) { out.add(g.issuer); g = g.parentCapId === null ? null : GRANTS_A[g.parentCapId]; } return out; };

// ---- generators: each returns a mutation { kind, desc, entries, anchors, meta } or null ----
function genEntries(r) {
  const mE = clone(LOG_A), mode = r.next();
  if (mode < 0.12) { const op = applyOps(ARRAY_OPS, mE, r, { foreign: LOG_B }); return op === SKIP ? null : mk("entries", `entries[] ${op.name}`, op.value, ANCH_A); }
  const i = r.ri(mE.length), meta = { seq: i + 1, type: LOG_A[i].type };
  if (mode < 0.30) { const op = applyOps(OBJECT_OPS, mE[i], r); if (op === SKIP) return null; mE[i] = op.value; return mk("entries", `entries[${i}] ${op.name}`, mE, ANCH_A, { ...meta, opName: op.name }); }
  if (mode < 0.42) { // cross-entry / cross-node splices
    const k = r.pick(ENTRY_KEYS);
    if (r.chance(0.5)) { let j = r.ri(mE.length - 1); if (j >= i) j++; mE[i][k] = clone(LOG_A[j][k]); return mk("entries", `entries[${i}].${k} <- entries[${j}].${k}`, mE, ANCH_A, meta); }
    const jb = r.ri(LOG_B.length);
    if (r.chance(0.4)) { mE[i] = clone(LOG_B[jb]); return mk("entries", `entries[${i}] <- B.entries[${jb}]`, mE, ANCH_A, meta); }
    mE[i][k] = clone(LOG_B[jb][k]); return mk("entries", `entries[${i}].${k} <- B.entries[${jb}].${k}`, mE, ANCH_A, meta);
  }
  const k = r.pick(ENTRY_KEYS);
  if (k === "type") { const v = r.pick(["CLAIM", "GRANT", "REVOKE", "claim", "ANCHOR", "", "Grant"]); mE[i].type = v; return mk("entries", `entries[${i}].type = ${JSON.stringify(v)}`, mE, ANCH_A, meta); }
  const m = mutateLeaf(mE[i][k], r); if (m === SKIP) return null; mE[i][k] = m.value;
  return mk("entries", `entries[${i}].${k} ${m.name}`, mE, ANCH_A, meta);
}
function genBodySurgery(r) {
  const mE = clone(LOG_A), i = r.ri(mE.length), op = applyOps(SURGERY, mE[i].bodyJson, r); if (op === SKIP) return null;
  mE[i].bodyJson = op.value; return mk("body", `entries[${i}].bodyJson surgery ${op.name}`, mE, ANCH_A, { seq: i + 1, type: LOG_A[i].type });
}
function genInnerBody(r) {
  const idxs = LOG_A.map((e, i) => (e.type === "CLAIM" ? -1 : i)).filter((i) => i >= 0), i = r.pick(idxs), e = LOG_A[i], body = JSON.parse(e.bodyJson);
  const jsonKey = e.type === "GRANT" ? "grantJson" : "revokeJson", sigKey = e.type === "GRANT" ? "issuerSig" : "revokerSig", inner = JSON.parse(body[jsonKey]);
  const tag = e.type === "GRANT" ? TAG.grant : TAG.revoke, otherTag = e.type === "GRANT" ? TAG.revoke : TAG.grant, principal = e.type === "GRANT" ? inner.issuer : inner.revoker;
  let nb, name; const mode = r.next();
  if (mode < 0.55) { const op = applyOps(SURGERY, body[jsonKey], r); if (op === SKIP) return null; nb = { ...body, [jsonKey]: op.value }; name = `${jsonKey} surgery ${op.name}`; }
  else if (mode < 0.70) { const m = mutateLeaf(body[sigKey], r); if (m === SKIP) return null; nb = { ...body, [sigKey]: m.value }; name = `${sigKey} ${m.name}`; }
  else {
    const others = LOG_A.filter((x) => x.type === e.type && x !== e).map((x) => JSON.parse(x.bodyJson));
    const [n, fn] = r.pick([
      ["sig by intruder", () => ({ ...body, [sigKey]: edSign(keys.intruder.priv, tag + body[jsonKey]) })],
      ["sig by principal under the other tag", () => principalPriv(principal) ? { ...body, [sigKey]: edSign(principalPriv(principal), otherTag + body[jsonKey]) } : SKIP],
      ["sig by principal over another entry's json", () => others.length && principalPriv(principal) ? { ...body, [sigKey]: edSign(principalPriv(principal), tag + r.pick(others)[jsonKey]) } : SKIP],
      ["sig copied from another entry", () => others.length ? { ...body, [sigKey]: r.pick(others)[sigKey] } : SKIP],
      ["body from node B", () => { const b = LOG_B.filter((x) => x.type === e.type); return b.length ? JSON.parse(r.pick(b).bodyJson) : SKIP; }],
      ["json key renamed to the other type", () => ({ [e.type === "GRANT" ? "revokeJson" : "grantJson"]: body[jsonKey], [sigKey]: body[sigKey] })],
      ["sig key renamed to the other type", () => ({ [jsonKey]: body[jsonKey], [e.type === "GRANT" ? "revokerSig" : "issuerSig"]: body[sigKey] })],
      ["body with extra member", () => ({ ...body, extra: 1 })],
      ["body without signature", () => ({ [jsonKey]: body[jsonKey] })],
      // insider ops: a real principal's key signs a body that breaks a chain rule -> must be void / unattributed
      ["insider: principal swapped to one the chain does not authorize, re-signed by it", () => {
        const g = { ...inner }, field = e.type === "GRANT" ? "issuer" : "revoker", parent = inner.parentCapId === null ? null : GRANTS_A[inner.parentCapId];
        const cand = Object.keys(agentPubs).filter((a) => a !== g[field] && (e.type === "GRANT" ? (parent ? a !== parent.toAgent : true) : !authorizedRevokersOf(inner.capId).has(a)));
        if (!cand.length) return SKIP; const who = r.pick(cand); g[field] = who; return { ...body, [jsonKey]: jcs(g), [sigKey]: edSign(keys[who].priv, tag + jcs(g)) }; }],
      ["insider: run/nodeId re-bound, re-signed by principal", () => { if (!principalPriv(principal)) return SKIP; const g = { ...inner, [r.chance(0.5) ? "run" : "nodeId"]: r.chance(0.5) ? "beta" : "other-run" }; return { ...body, [jsonKey]: jcs(g), [sigKey]: edSign(principalPriv(principal), tag + jcs(g)) }; }],
      ["insider: scope the parent lacks, re-signed by issuer", () => { if (e.type !== "GRANT" || inner.parentCapId === null || !principalPriv(principal)) return SKIP; const parent = GRANTS_A[inner.parentCapId]; const extra = ["admin", "root", "deploy", "write", "read"].filter((s) => !parent.scopes.includes(s)); if (!extra.length) return SKIP; const g = { ...inner, scopes: [...inner.scopes, r.pick(extra)] }; return { ...body, grantJson: jcs(g), issuerSig: edSign(principalPriv(principal), tag + jcs(g)) }; }],
      ["insider: resource outside the parent, re-signed by issuer", () => { if (e.type !== "GRANT" || inner.parentCapId === null || !principalPriv(principal)) return SKIP; const parent = GRANTS_A[inner.parentCapId]; const cand = ["mesh", "mesh/zoneB", "mesh/zoneAX", "*", "other"].filter((c) => c === "*" || !covers(c, parent.resource)); if (!cand.length) return SKIP; const g = { ...inner, resource: r.pick(cand) }; return { ...body, grantJson: jcs(g), issuerSig: edSign(principalPriv(principal), tag + jcs(g)) }; }],
      ["insider: capId collision, re-signed by principal", () => { if (e.type !== "GRANT" || !principalPriv(principal)) return SKIP; const g = { ...inner, capId: r.pick(Object.keys(GRANTS_A).filter((c) => c !== inner.capId)) }; return { ...body, grantJson: jcs(g), issuerSig: edSign(principalPriv(principal), tag + jcs(g)) }; }],
    ]);
    nb = fn(); if (nb === SKIP) return null; name = n;
  }
  let bodyJson; try { bodyJson = jcs(nb); } catch { return null; }
  const mE = clone(LOG_A); mE[i].bodyJson = bodyJson;
  return mk("inner", `entries[${i}] (${e.type}) ${name}`, mE, ANCH_A, { seq: i + 1, type: e.type });
}
function genAnchors(r) {
  const mA = clone(ANCH_A), mode = r.next();
  if (mode < 0.14) { const op = applyOps(ARRAY_OPS, mA, r, { foreign: ANCH_B }); return op === SKIP ? null : mk("anchors", `anchors[] ${op.name}`, LOG_A, op.value); }
  const i = r.ri(mA.length), meta = { anchorIndex: i };
  if (mode < 0.34) { const op = applyOps(OBJECT_OPS, mA[i], r); if (op === SKIP) return null; mA[i] = op.value; return mk("anchors", `anchors[${i}] ${op.name}`, LOG_A, mA, { ...meta, opName: op.name }); }
  if (mode < 0.48) {
    const k = r.pick(ANCHOR_KEYS);
    if (r.chance(0.4) && mA.length > 1) { let j = r.ri(mA.length - 1); if (j >= i) j++; mA[i][k] = clone(ANCH_A[j][k]); return mk("anchors", `anchors[${i}].${k} <- anchors[${j}].${k}`, LOG_A, mA, meta); }
    const jb = r.ri(ANCH_B.length);
    if (r.chance(0.4)) { mA[i] = clone(ANCH_B[jb]); return mk("anchors", `anchors[${i}] <- B.anchors[${jb}]`, LOG_A, mA, meta); }
    mA[i][k] = clone(ANCH_B[jb][k]); return mk("anchors", `anchors[${i}].${k} <- B.anchors[${jb}].${k}`, LOG_A, mA, meta);
  }
  const k = r.pick(ANCHOR_KEYS);
  if (k === "witnessSigs") { const [n, v] = r.pick([["null", null], ["object", {}], ["string", "x"], ["number", 5], ["bool", true], ["object-of-sigs", Object.fromEntries(ANCH_A[i].witnessSigs.map((w, j) => [String(j), w]))]]); mA[i].witnessSigs = v; return mk("anchors", `anchors[${i}].witnessSigs as ${n}`, LOG_A, mA, meta); }
  const m = mutateLeaf(mA[i][k], r); if (m === SKIP) return null; mA[i][k] = m.value;
  return mk("anchors", `anchors[${i}].${k} ${m.name}`, LOG_A, mA, meta);
}
function genCstrSurgery(r) {
  const mA = clone(ANCH_A), i = r.ri(mA.length), op = applyOps(SURGERY, mA[i].cstr, r); if (op === SKIP) return null;
  mA[i].cstr = op.value; return mk("anchors", `anchors[${i}].cstr surgery ${op.name}`, LOG_A, mA, { anchorIndex: i });
}
const WITNESS_IDS = Object.keys(witnessPubs);
/**
 * witnessSigs mutations. The documented rule (src countWitnessSigs / verifyAnchor): at most n elements; per pinned id only
 * the FIRST wire-shaped element is examined (so junk placed ahead of a genuine signature consumes that id: a documented
 * DoS bound, one ML-DSA verify per id; the array is unsigned, so whoever can prepend can already delete); k distinct ids
 * with a genuine signature are needed. The expected verdict is computed from that rule.
 */
function genWitnessSigs(r) {
  const mA = clone(ANCH_A), i = r.ri(mA.length), ws = mA[i].witnessSigs, genuine = new Set(ANCH_A[i].witnessSigs.map((w) => w.id + "|" + w.sigB64));
  const pickSig = () => r.pick(ANCH_A[i].witnessSigs).sigB64, other = ANCH_A[(i + 1) % ANCH_A.length];
  // a wire-shaped but non-verifying signature for `id`: the same witness's genuine signature over ANOTHER anchor when it has one, else a flipped copy
  const junkFor = (id) => other.witnessSigs.find((w) => w.id === id)?.sigB64 ?? ANCH_A[i].witnessSigs[0].sigB64.replace(/^./, (c) => (c === "A" ? "B" : "A"));
  const op = applyOps([
    ["permute", (a) => a.length < 2 ? SKIP : r.shuffle(a)],
    ["drop-one", (a) => a.length ? a.filter((_, j) => j !== r.ri(a.length)) : SKIP],
    ["drop-all", () => []],
    ["duplicate-one", (a) => a.length ? [...a, clone(r.pick(a))] : SKIP],
    ["add-unknown-id", (a) => [...a, { id: r.pick(["w9", "w4", "__proto__", "constructor", "trust-root", "W1"]), sigB64: pickSig() }]],
    ["add-malformed", (a) => [...a, r.pick([null, "w1", 5, { id: "w1" }, { sigB64: pickSig() }, { id: "w1", sigB64: pickSig(), extra: 1 }, { id: 5, sigB64: pickSig() }, { id: "w1", sigB64: 5 }, { id: "w1 ", sigB64: pickSig() }, []])]],
    ["add-relabeled", (a) => { const w = r.pick(a); return [...a, { id: r.pick(WITNESS_IDS.filter((x) => x !== w.id)), sigB64: w.sigB64 }]; }],
    ["add-sig-from-other-anchor", (a) => { const w = r.pick(other.witnessSigs); return [...a, { id: w.id, sigB64: w.sigB64 }]; }],
    ["relabel-one", (a) => { if (!a.length) return SKIP; const j = r.ri(a.length), c = clone(a); c[j].id = r.pick(WITNESS_IDS.filter((x) => x !== a[j].id)); return c; }],
    ["mutate-one-sig", (a) => { if (!a.length) return SKIP; const j = r.ri(a.length), m = mutateLeaf(a[j].sigB64, r); if (m === SKIP) return SKIP; const c = clone(a); c[j].sigB64 = m.value; return c; }],
    ["mutate-one-id", (a) => { if (!a.length) return SKIP; const j = r.ri(a.length), m = mutateLeaf(a[j].id, r); if (m === SKIP) return SKIP; const c = clone(a); c[j].id = m.value; return c; }],
    ["replace-with-node-B-sigs", () => clone(r.pick(ANCH_B).witnessSigs)],
    ["drop-one-and-add-junk", (a) => a.length ? [...a.filter((_, j) => j !== r.ri(a.length)), { id: "w9", sigB64: pickSig() }] : SKIP],
    // junk AHEAD of a genuine signature for the same pinned id (first-per-id rule)
    ["prepend-junk-same-id", (a) => a.length ? [{ id: a[0].id, sigB64: junkFor(a[0].id) }, ...a] : SKIP],
    ["junk-first-genuine-last-same-id", (a) => a.length ? [{ id: a[0].id, sigB64: junkFor(a[0].id) }, ...a.slice(1), clone(a[0])] : SKIP],
    ["junk-first-replacing-genuine", (a) => { if (!a.length) return SKIP; const j = r.ri(a.length); return [{ id: a[j].id, sigB64: junkFor(a[j].id) }, ...a.filter((_, x) => x !== j)]; }],
    ["junk-first-for-two-ids", (a) => a.length >= 2 ? [{ id: a[0].id, sigB64: junkFor(a[0].id) }, { id: a[1].id, sigB64: junkFor(a[1].id) }, ...a.slice(2)] : SKIP],
  ], ws, r); if (op === SKIP) return null;
  mA[i].witnessSigs = op.value;
  const wireShaped = (w) => isPlain(w) && Object.keys(w).length === 2 && hasOwnL(w, "id") && hasOwnL(w, "sigB64") && isId(w.id) && hasOwnL(witnessPubs, w.id);
  const first = new Map(); for (const w of op.value) if (wireShaped(w) && !first.has(w.id)) first.set(w.id, genuine.has(w.id + "|" + w.sigB64));
  const validFirst = [...first.values()].filter(Boolean).length, n = WITNESS_IDS.length, tooMany = op.value.length > n;
  const anyGenuine = new Set(op.value.filter((w) => wireShaped(w) && genuine.has(w.id + "|" + w.sigB64)).map((w) => w.id)).size;
  const expectWhy = tooMany ? new RegExp(`^too many witness signatures \\(${op.value.length} > ${n}\\)$`) : new RegExp(`^witness quorum ${validFirst}/${K}$`);
  return mk("wsigs", `anchors[${i}].witnessSigs ${op.name}`, LOG_A, mA, { anchorIndex: i, expectOk: !tooMany && validFirst >= K, expectWhy, genuine: anyGenuine, validFirst });
}
const freshEd = (r) => edKeypair(r.bytes(32)).pubB64, freshMl = (r) => mldsaKeypair(r.bytes(32)).pubB64;
// Named pins variants with their EXPECTED verdict under src: "accept" (a policy variant the honest log satisfies: the
// positive controls of the pins class) or the exact reason regex. Fixture facts the table relies on: anchor @4 carries
// three witness signatures, anchor @5 two (w3 was offline), anchor @7 three; the last epoch is 2; n = 3, k = 2.
const PINS_SEMANTIC = [
  ["k=3 (anchor @5 carries two signatures)", (p) => ({ pins: { ...p, k: 3 }, expect: /^anchor bad: witness quorum 2\/3$/ })],
  ["k=1 (2k <= n)", (p) => ({ pins: { ...p, k: 1 }, expect: /^pins: quorum intersection violated \(2k=2 <= n=3\)$/ })],
  ["k=0", (p) => ({ pins: { ...p, k: 0 }, expect: /^pins: bad k$/ })], ["k=4 (k > n)", (p) => ({ pins: { ...p, k: 4 }, expect: /^pins: bad k$/ })], ["k='2'", (p) => ({ pins: { ...p, k: "2" }, expect: /^pins: bad k$/ })],
  ["minEpoch=2 (== last epoch): ACCEPT", (p) => ({ pins: { ...p, minEpoch: 2 }, expect: "accept" })],
  ["minEpoch=3 (> last epoch): stale", (p) => ({ pins: { ...p, minEpoch: 3 }, expect: /^stale: last anchor is epoch 2, verifier requires at least epoch 3$/ })],
  ["minEpoch=0", (p) => ({ pins: { ...p, minEpoch: 0 }, expect: /^pins: bad minEpoch$/ })],
  ["knownHead consistent: ACCEPT", (p, r) => { const s = 1 + r.ri(LOG_A.length); return { pins: { ...p, knownHead: { seq: s, headHash: LOG_A[s - 1].hashHex } }, expect: "accept" }; }],
  ["knownHead foreign hash: fork", (p, r) => { const s = 1 + r.ri(LOG_A.length); return { pins: { ...p, knownHead: { seq: s, headHash: LOG_B[Math.min(s, LOG_B.length) - 1].hashHex } }, expect: new RegExp(`^fork: entry @${s} differs from the head the verifier has seen$`) }; }],
  ["knownHead future seq: rollback", (p, r) => { const s = LOG_A.length + 1 + r.ri(50); return { pins: { ...p, knownHead: { seq: s, headHash: LOG_A[0].hashHex } }, expect: new RegExp(`^rollback: ${LOG_A.length} entries, verifier has seen ${s}$`) }; }],
  ["knownHead extra key", (p) => ({ pins: { ...p, knownHead: { seq: 1, headHash: LOG_A[0].hashHex, extra: 1 } }, expect: /^pins: bad knownHead$/ })],
  ["knownHead seq string", (p) => ({ pins: { ...p, knownHead: { seq: "1", headHash: LOG_A[0].hashHex } }, expect: /^pins: bad knownHead$/ })],
  ["agentPubs swap two keys (policy variant): ACCEPT", (p, r) => { const a = { ...p.agentPubs }, ks = r.shuffle(Object.keys(a)); [a[ks[0]], a[ks[1]]] = [a[ks[1]], a[ks[0]]]; return { pins: { ...p, agentPubs: a }, expect: "accept" }; }],
  ["trustRootPub <- agent key", (p, r) => ({ pins: { ...p, trustRootPub: r.pick(Object.values(p.agentPubs)) }, expect: /^pins: agent keys must be distinct and differ from the trust root$/ })],
  ["agent key <- trustRootPub", (p, r) => ({ pins: { ...p, agentPubs: { ...p.agentPubs, [r.pick(Object.keys(p.agentPubs))]: p.trustRootPub } }, expect: /^pins: agent keys must be distinct and differ from the trust root$/ })],
  ["two agents share a key", (p, r) => { const ks = r.shuffle(Object.keys(p.agentPubs)); return { pins: { ...p, agentPubs: { ...p.agentPubs, [ks[0]]: p.agentPubs[ks[1]] } }, expect: /^pins: agent keys must be distinct and differ from the trust root$/ }; }],
  ["agentPubs + fresh agent (valid id: ACCEPT; invalid id or 'trust-root': bad agentPubs)", (p, r) => { const id = r.pick(["zed", "__proto__", "constructor", "trust-root", "bad id!", "a".repeat(65), "x.y-z_9"]); return { pins: { ...p, agentPubs: defineOwn({ ...p.agentPubs }, id, freshEd(r)) }, expect: isId(id) && id !== "trust-root" ? "accept" : /^pins: bad agentPubs$/, note: JSON.stringify(id.slice(0, 12)) }; }],
  ["agentPubs - one agent (policy variant): ACCEPT", (p, r) => { const a = { ...p.agentPubs }; delete a[r.pick(Object.keys(a))]; return { pins: { ...p, agentPubs: a }, expect: "accept" }; }],
  ["trustRootPub <- fresh (policy variant): ACCEPT", (p, r) => ({ pins: { ...p, trustRootPub: freshEd(r) }, expect: "accept" })],
  ["epochPubs[1] <- fresh", (p, r) => ({ pins: { ...p, epochPubs: { ...p.epochPubs, "1": freshMl(r) } }, expect: /^anchor bad: epoch key mismatch$/ })],
  ["epochPubs[2] <- fresh", (p, r) => ({ pins: { ...p, epochPubs: { ...p.epochPubs, "2": freshMl(r) } }, expect: /^anchor bad: epoch 2 key does not match pin$/ })],
  ["epochPubs[1] <- witness key", (p, r) => ({ pins: { ...p, epochPubs: { ...p.epochPubs, "1": r.pick(Object.values(p.witnessPubs)) } }, expect: /^pins: witness key equals an epoch key$/ })],
  ["epochPubs + 3 fresh (unused pin): ACCEPT", (p, r) => ({ pins: { ...p, epochPubs: { ...p.epochPubs, "3": freshMl(r) } }, expect: "accept" })],
  ["epochPubs + 4 (gap)", (p, r) => ({ pins: { ...p, epochPubs: { ...p.epochPubs, "4": freshMl(r) } }, expect: /^pins: epochPubs keys must be exactly "1"\.\."N" with 1952-byte keys$/ })],
  ["epochPubs - 2 (epoch 2 reached through the rotation commitment): ACCEPT", (p) => ({ pins: { ...p, epochPubs: { "1": p.epochPubs["1"] } }, expect: "accept" })],
  ["epochPubs[2] <- epochPubs[1]", (p) => ({ pins: { ...p, epochPubs: { ...p.epochPubs, "2": p.epochPubs["1"] } }, expect: /^pins: duplicate epoch keys$/ })],
  ["epochPubs swapped", (p) => ({ pins: { ...p, epochPubs: { "1": p.epochPubs["2"], "2": p.epochPubs["1"] } }, expect: /^anchor bad: epoch key mismatch$/ })],
  ["epochPubs <- node B's", () => ({ pins: { ...clone(pinsA), epochPubs: { ...pinsB.epochPubs } }, expect: /^anchor bad: epoch key mismatch$/ })],
  ["witness renamed (w3 was needed by no quorum: ACCEPT; w1/w2: anchor @5 drops to 1/2)", (p, r) => { const id = r.pick(Object.keys(p.witnessPubs)), nid = r.pick(["w9", "W1", "__proto__", "w1-b"]), w = { ...p.witnessPubs }; delete w[id]; defineOwn(w, nid, p.witnessPubs[id]); return { pins: { ...p, witnessPubs: w }, expect: id === "w3" ? "accept" : /^anchor bad: witness quorum 1\/2$/, note: `${id}->${nid}` }; }],
  ["witness key <- fresh (w3: ACCEPT; w1/w2: anchor @5 drops to 1/2)", (p, r) => { const id = r.pick(Object.keys(p.witnessPubs)); return { pins: { ...p, witnessPubs: { ...p.witnessPubs, [id]: freshMl(r) } }, expect: id === "w3" ? "accept" : /^anchor bad: witness quorum 1\/2$/, note: id }; }],
  ["witness key <- epoch key", (p, r) => ({ pins: { ...p, witnessPubs: { ...p.witnessPubs, [r.pick(Object.keys(p.witnessPubs))]: p.epochPubs["1"] } }, expect: /^pins: witness key equals an epoch key$/ })],
  ["witness + w4 fresh (n=4, k=2)", (p, r) => ({ pins: { ...p, witnessPubs: { ...p.witnessPubs, w4: freshMl(r) } }, expect: /^pins: quorum intersection violated \(2k=4 <= n=4\)$/ })],
  ["witness + w4 fresh, k=3 (anchor @5 carries two signatures)", (p, r) => ({ pins: { ...p, k: 3, witnessPubs: { ...p.witnessPubs, w4: freshMl(r) } }, expect: /^anchor bad: witness quorum 2\/3$/ })],
  ["witness - one (n=2: anchor @4 carries three signatures)", (p, r) => { const w = { ...p.witnessPubs }; delete w[r.pick(Object.keys(w))]; return { pins: { ...p, witnessPubs: w }, expect: /^anchor bad: too many witness signatures \(3 > 2\)$/ }; }],
  ["two witnesses share a key", (p, r) => { const ks = r.shuffle(Object.keys(p.witnessPubs)); return { pins: { ...p, witnessPubs: { ...p.witnessPubs, [ks[0]]: p.witnessPubs[ks[1]] } }, expect: /^pins: duplicate witness keys$/ }; }],
  ["run <- other", (p) => ({ pins: { ...p, run: "other-" + p.run }, expect: /^entry @1 run\/node mismatch$/ })],
  ["nodeId <- beta", (p) => ({ pins: { ...p, nodeId: "beta" }, expect: /^entry @1 run\/node mismatch$/ })],
  ["nodeEdPub <- node B", (p) => ({ pins: { ...p, nodeEdPub: pinsB.nodeEdPub }, expect: /^ed sig bad @1$/ })],
  ["nodeEdPub <- fresh", (p, r) => ({ pins: { ...p, nodeEdPub: freshEd(r) }, expect: /^ed sig bad @1$/ })],
  ["pins <- pinsB", () => ({ pins: clone(pinsB), expect: /^entry @1 run\/node mismatch$/ })],
  ["v=1", (p) => ({ pins: { ...p, v: 1 }, expect: /^pins: schema\/version$/ })], ["v='2'", (p) => ({ pins: { ...p, v: "2" }, expect: /^pins: schema\/version$/ })],
];
function genPins(r) {
  const mode = r.next();
  if (mode < 0.40) { const [name, fn] = r.pick(PINS_SEMANTIC); const v = fn(clone(pinsA), r); return { kind: "pins", desc: `pins ${name}${v.note ? " [" + v.note + "]" : ""}`, pins: v.pins, expect: v.expect, meta: {} }; }
  const mP = clone(pinsA);
  if (mode < 0.52) { const op = applyOps(OBJECT_OPS, mP, r); return op === SKIP ? null : { kind: "pins", desc: `pins ${op.name}`, pins: op.value, meta: { opName: op.name } }; }
  if (mode < 0.66) {
    const mapKey = r.pick(["agentPubs", "epochPubs", "witnessPubs"]); const op = applyOps(OBJECT_OPS, mP[mapKey], r); if (op === SKIP) return null;
    if (mapKey === "epochPubs" && op.name === "reorder-keys") return null;   // integer-like keys always enumerate ascending: a JS no-op, not an equivalence test
    mP[mapKey] = op.value; return { kind: "pins", desc: `pins.${mapKey} ${op.name}`, pins: mP, meta: { opName: op.name } };
  }
  if (mode < 0.78) { const mapKey = r.pick(["agentPubs", "epochPubs", "witnessPubs"]); const id = r.pick(Object.keys(mP[mapKey])); const m = mutateLeaf(mP[mapKey][id], r); if (m === SKIP) return null; mP[mapKey][id] = m.value; return { kind: "pins", desc: `pins.${mapKey}.${id} ${m.name}`, pins: mP, meta: {} }; }
  const k = r.pick(["v", "run", "nodeId", "nodeEdPub", "trustRootPub", "minEpoch", "k", "knownHead"]);
  const m = mutateLeaf(mP[k], r); if (m === SKIP) return null; mP[k] = m.value; return { kind: "pins", desc: `pins.${k} ${m.name}`, pins: mP, meta: {} };
}
const GENERATORS = [[0.20, genEntries], [0.12, genBodySurgery], [0.14, genInnerBody], [0.13, genAnchors], [0.10, genCstrSurgery], [0.13, genWitnessSigs], [0.18, genPins]];
function genMutation(r) { let x = r.next(); for (const [w, g] of GENERATORS) { if (x < w) return g(r); x -= w; } return genPins(r); }

// =============================================================================
// (a) STRUCTURE MUTATIONS — oracles
// =============================================================================
// Every reason string verifyLog/verifyPins can produce (src is the ruler); an unknown reason is a FAIL.
const REASON_FAMILY = /^(no entries|no anchors|entry @\d+ (schema|bad version|run\/node mismatch|bad type|bodyJson not canonical JSON object)|entry seq [\s\S]* expected \d+|chain break @\d+ \((prevHash|hash)\)|ed sig bad @\d+|anchor bad: (anchor schema|committing not canonical \/ schema|bad version|algset downgrade|bad run\/nodeId|bad edPub|bad mldsaPub|epoch\/seq not strict ints|bad headHash|bad prevAnchorHash|bad nextEpochKeyHash|epoch \d+ is closed by a rotation commitment; expected epoch \d+|epoch key mismatch|rotation commitment to a key this log already used|epoch \d+ started without a rotation commitment|epoch \d+ key does not match the rotation commitment|epoch \d+ key does not match pin|epoch \d+ key reuse|epoch \d+ after epoch \d+ \(skipped or decreased\)|anchor run\/nodeId mismatch|node key mismatch|epoch \d+ key not pinned|anchor chain break|ed sig bad|mldsa sig bad|witnessSigs not an array|too many witness signatures \(\d+ > \d+\)|witness quorum \d+\/\d+)|anchor seq not rising|anchor not bound to entry @\d+|stale: .*|tail not PQ-anchored: .*|rollback: .*|fork: .*|pins: .*)$/;
const op_len = (a) => (a && Array.isArray(a.witnessSigs)) ? a.witnessSigs.length : "?";
const S = { total: 0, noop: 0, rejected: 0, equiv: 0, equivAccepted: 0, wsigs: 0, wsigsOk: 0, pins: 0, pinsAccepted: 0, pinsRejected: 0, bodyFlagged: 0, claimInvariant: 0, detector: 0, throws: 0, reasonChecked: 0, revokeTouched: 0, revokeTouchedRejected: 0, byKind: {} };
const reasons = new Map(), unknownReasons = new Set();
function tally(why) { const k = why.replace(/^entry seq .* expected \d+$/, "entry seq <v> expected N").replace(/\d+/g, "N"); reasons.set(k, (reasons.get(k) || 0) + 1); if (!REASON_FAMILY.test(why)) unknownReasons.add(why.slice(0, 120)); }
const nonClaimNorm = (es) => Array.isArray(es) ? es.filter((e) => e !== null && typeof e === "object" && e.type !== "CLAIM").map(norm).join("\n") : "<not-an-array>";
const REVOKES_A = LOG_A.filter((e) => e.type === "REVOKE");
function evaluateLog(m, r) {
  const { desc, kind, meta } = m, mE = m.entries, mA = m.anchors, identical = norm(mE) === norm(LOG_A) && norm(mA) === norm(ANCH_A);
  const rv = safe(() => verifyLog(mE, mA, pinsA));
  if (rv.threw) { S.throws++; event("S1", `${desc} -> verifyLog THREW`, errMsg(rv.err)); return; }
  const R = rv.value;
  if (kind === "wsigs") {
    S.wsigs++; if (meta.expectOk) S.wsigsOk++;
    if (R.ok && meta.genuine < K) event("S4", `${desc} -> ACCEPTED with only ${meta.genuine} genuine witness signature(s) (k=${K})`, R);   // soundness, order-free
    else if (R.ok !== meta.expectOk) event("S4", `${desc} -> verifyLog ok=${R.ok}, expected ${meta.expectOk} (${meta.validFirst} valid first-per-id, ${op_len(mA[meta.anchorIndex])} elements, k=${K})`, R.why);
    else if (R.ok && norm(R) !== norm(RES_A)) event("S4", `${desc} -> accepted but the result differs from the honest one`, R);
    else if (!R.ok && !meta.expectWhy.test(R.why[0].replace(/^anchor bad: /, ""))) event("S4", `${desc} -> rejected for an unexpected reason (expected ${meta.expectWhy})`, R.why);
  } else {
    if (identical) { S.equiv++; if (R.ok) { S.equivAccepted++; if (norm(R) !== norm(RES_A)) event("S3", `${desc} -> equivalent form accepted with a different result`, R); } else event("S3", `${desc} -> protocol-equivalent form REJECTED`, R.why); }
    else if (R.ok) event("S2", `${desc} -> ACCEPTED although not protocol-identical to the honest log`, R);
  }
  if (!R.ok) {
    S.rejected++; const why = R.why && R.why[0];
    if (typeof why !== "string" || !why.length) event("S10", `${desc} -> rejected without a reason string`, R);
    else {
      tally(why);
      // per-mutation reason oracle: a single-entry change at seq s must be refused AT s; a single-anchor change as "anchor bad: ..."
      if (meta.seq !== undefined && (kind === "entries" || kind === "body" || kind === "inner")) { S.reasonChecked++; if (!new RegExp(`(@${meta.seq}\\b|expected ${meta.seq}$)`).test(why)) event("S11", `${desc} -> rejected for a reason that does not name seq ${meta.seq}`, why); }
      else if (meta.anchorIndex !== undefined && kind !== "wsigs") { S.reasonChecked++; if (!/^anchor bad: /.test(why)) event("S11", `${desc} -> single-anchor mutation rejected for a non-anchor reason`, why); }
    }
  }
  if (meta.anchorIndex !== undefined) { // standalone verifyAnchor on the mutated anchor (both epochs are pinned)
    const ra = safe(() => verifyAnchor(mA[meta.anchorIndex], pinsA));
    if (ra.threw) { S.throws++; event("S1", `${desc} -> verifyAnchor THREW`, errMsg(ra.err)); }
    else {
      const same = norm(mA[meta.anchorIndex]) === norm(ANCH_A[meta.anchorIndex]);
      if (kind === "wsigs") { if (ra.value.ok !== meta.expectOk || (!ra.value.ok && !meta.expectWhy.test(ra.value.why))) event("S4", `${desc} -> standalone verifyAnchor ok=${ra.value.ok}, expected ${meta.expectOk}`, ra.value.why); }
      else if (ra.value.ok && !same) event("S2", `${desc} -> standalone verifyAnchor ACCEPTED a non-identical anchor`, ra.value);
      else if (!ra.value.ok && same) event("S3", `${desc} -> standalone verifyAnchor rejected an equivalent anchor`, ra.value.why);
      if (!ra.value.ok && typeof ra.value.why === "string") tally("anchor bad: " + ra.value.why);
    }
  }
  if (meta.anchorIndex !== undefined || r.chance(0.3)) { // tampering (no keys) must never produce a fork verdict (positive controls: D14, and one per honest flow)
    S.detector++;
    const rd = safe(() => detectEquivocation([...ANCH_A, ...(Array.isArray(mA) ? mA : [mA]), ...ANCH_B], pinsA, [LOG_A, mE, LOG_B]));
    if (rd.threw) { S.throws++; event("S1", `${desc} -> detectEquivocation THREW`, errMsg(rd.err)); }
    else if (rd.value.fork !== false || !Array.isArray(rd.value.forks) || rd.value.forks.length) event("S9", `${desc} -> detector reported a fork from key-less tampering`, rd.value.forks);
  }
  // authority: the authorizer's own defenses on an UNVERIFIED tampered log (defense in depth; REVOKE integrity is the chain's job)
  const rz = safe(() => { const az = makeAuthorizer(mE, pinsA, { replayCache: new Set() }); return { az, res: runProbes(az) }; });
  if (rz.threw) { S.throws++; event("S1", `${desc} -> makeAuthorizer/authorize THREW`, errMsg(rz.err)); return; }
  const { az, res } = rz.value;
  const touchesRevoke = !REVOKES_A.every((rv0) => Array.isArray(mE) && mE.some((e) => norm(e) === norm(rv0)));
  if (touchesRevoke) { S.revokeTouched++; if (!R.ok) S.revokeTouchedRejected++; else event("S6", `${desc} -> a mutation touching the REVOKE was ACCEPTED by verifyLog`, R); }
  else for (let i = 0; i < PROBES.length; i++) if (!BASE[i].allow && res[i].allow === true) event("S6", `${desc} -> probe ${PROBES[i].id} flipped deny -> allow`, { was: BASE[i].why, now: res[i] });
  if ((kind === "body" || kind === "inner") && meta.type !== "CLAIM") { const re = new RegExp(`@${meta.seq}\\b`); if (az.warnings.some((w) => re.test(w))) S.bodyFlagged++; else event("S7", `${desc} -> changed ${meta.type} body @${meta.seq} NOT flagged by the authorizer`, az.warnings); }
  if (nonClaimNorm(mE) === nonClaimNorm(LOG_A)) { S.claimInvariant++; if (norm(res) !== norm(BASE) || norm(az.warnings) !== norm(AZ_A.warnings)) event("S8", `${desc} -> a CLAIM-only change altered authority`, { warnings: az.warnings }); }
}
/**
 * The pins MODEL (consulted only when src's verifyPins accepts the object): the honest log verifies under pins P iff P
 * binds the same log and is fresh. Checks run in verifyLog's order so the predicted reason is the one src reports first.
 * -> { accept: true } | { accept: false, field, why: RegExp }
 */
function pinsModel(mP) {
  const no = (field, why) => ({ accept: false, field, why });
  if (mP.run !== pinsA.run || mP.nodeId !== pinsA.nodeId) return no("run/nodeId", /^entry @1 run\/node mismatch$/);
  if (mP.nodeEdPub !== pinsA.nodeEdPub) return no("nodeEdPub", /^ed sig bad @1$/);
  const n = Object.keys(mP.witnessPubs).length;
  for (const a of ANCH_A) {
    const c = JSON.parse(a.cstr), e = String(c.epoch);
    if (hasOwnL(mP.epochPubs, e) && mP.epochPubs[e] !== pinsA.epochPubs[e]) return no(`epochPubs[${e}]`, c.epoch === 1 ? /^anchor bad: epoch key mismatch$/ : new RegExp(`^anchor bad: epoch ${c.epoch} key does not match pin$`));
    if (a.witnessSigs.length > n) return no(`anchor @${c.seq} carries more signatures than n`, new RegExp(`^anchor bad: too many witness signatures \\(${a.witnessSigs.length} > ${n}\\)$`));
    const valid = a.witnessSigs.filter((w) => hasOwnL(mP.witnessPubs, w.id) && mP.witnessPubs[w.id] === pinsA.witnessPubs[w.id]).length;
    if (valid < mP.k) return no(`quorum @${c.seq}`, new RegExp(`^anchor bad: witness quorum ${valid}/${mP.k}$`));
  }
  if (mP.minEpoch > RES_A.epoch) return no("minEpoch > last epoch", /^stale: last anchor is epoch \d+, verifier requires at least epoch \d+$/);
  if (mP.knownHead !== null) {
    if (mP.knownHead.seq > LOG_A.length) return no("knownHead.seq beyond the log", /^rollback: \d+ entries, verifier has seen \d+$/);
    if (LOG_A[mP.knownHead.seq - 1].hashHex !== mP.knownHead.headHash) return no("knownHead.headHash not on this chain", /^fork: entry @\d+ differs from the head the verifier has seen$/);
  }
  return { accept: true };
}
function evaluatePins(m, r) {
  const { desc } = m, mP = m.pins, identical = norm(mP) === norm(pinsA); S.pins++;
  const rp = safe(() => verifyPins(mP));
  if (rp.threw) { S.throws++; event("S1", `${desc} -> verifyPins THREW`, errMsg(rp.err)); return; }
  const P = rp.value;
  if (!P.ok) { if (typeof P.why !== "string" || !/^pins: /.test(P.why)) event("S10", `${desc} -> verifyPins rejected without a "pins: " reason`, P); else tally(P.why); }
  if (identical && !P.ok) event("S3", `${desc} -> protocol-equivalent pins REJECTED by verifyPins`, P.why);
  const model = P.ok ? pinsModel(mP) : { accept: false, field: "verifyPins", why: null };
  const expectAccept = m.expect !== undefined ? m.expect === "accept" : model.accept;
  if (m.expect !== undefined && model.accept !== expectAccept) event("S5", `${desc} -> the expected-verdict table and the pins model disagree (test bug: model says ${model.accept ? "accept" : model.field})`);
  if (m.expect instanceof RegExp && /^\^pins: /.test(m.expect.source) !== !P.ok) event("S5", `${desc} -> verifyPins said ${P.ok ? "ok" : JSON.stringify(P.why)}, the table expected ${m.expect}`);
  const rl = safe(() => verifyLog(LOG_A, ANCH_A, mP));
  if (rl.threw) { S.throws++; event("S1", `${desc} -> verifyLog(honest log, mutated pins) THREW`, errMsg(rl.err)); return; }
  const R = rl.value;
  if (R.ok !== expectAccept) event("S5", `${desc} -> verifyLog ok=${R.ok}, expected ${expectAccept}${!expectAccept && model.field ? ` (${model.field})` : ""}`, R.ok ? R : R.why);
  if (R.ok) {
    S.pinsAccepted++;
    if (!P.ok) event("S5", `${desc} -> verifyLog accepted the log under pins that verifyPins rejects`, P.why);
    if (norm(R) !== norm(RES_A)) event("S5", `${desc} -> accepted with a result that differs from the honest one`, R);
    const rr = safe(() => verifyLog(LOG_A, ANCH_A, ratchetPins(mP, R)));
    if (rr.threw) { S.throws++; event("S1", `${desc} -> ratchetPins/verifyLog THREW`, errMsg(rr.err)); } else if (!rr.value.ok) event("S5", `${desc} -> ratcheted pins reject the log they were ratcheted from`, rr.value.why);
  } else {
    S.pinsRejected++; S.rejected++;
    if (identical) event("S3", `${desc} -> equivalent pins rejected the honest log`, R.why);
    const why = R.why && R.why[0];
    if (typeof why !== "string" || !why.length) event("S10", `${desc} -> rejected without a reason string`, R);
    else {
      tally(why); S.reasonChecked++;
      if (!P.ok && why !== P.why) event("S11", `${desc} -> verifyLog did not report the verifyPins reason verbatim`, { why, pins: P.why });
      if (P.ok && model.why && !model.why.test(why)) event("S11", `${desc} -> rejected for ${JSON.stringify(why)}, the model predicted ${model.why} (${model.field})`);
      if (m.expect instanceof RegExp && !m.expect.test(why)) event("S11", `${desc} -> rejected for ${JSON.stringify(why)}, the table expected ${m.expect}`);
    }
  }
  const ai = r.ri(ANCH_A.length), ra = safe(() => verifyAnchor(ANCH_A[ai], mP));
  if (ra.threw) { S.throws++; event("S1", `${desc} -> verifyAnchor(honest anchor, mutated pins) THREW`, errMsg(ra.err)); }
  else if (R.ok) { // under accepting pins the standalone verdict is ok, unless the anchor's epoch key is only reachable through a commitment
    const ep = String(JSON.parse(ANCH_A[ai].cstr).epoch), pinned = hasOwnL(mP.epochPubs, ep);
    if (ra.value.ok !== pinned || (!pinned && ra.value.why !== `epoch ${ep} key not pinned`)) event("S5", `${desc} -> standalone verifyAnchor on anchor #${ai} disagrees with verifyLog's acceptance`, ra.value);
  }
  else if (!ra.value.ok && typeof ra.value.why === "string") { // standalone verifyAnchor verifies the pins first and must report the verifyPins reason verbatim
    if (!P.ok) { S.reasonChecked++; if (ra.value.why !== P.why) event("S11", `${desc} -> standalone verifyAnchor did not report the verifyPins reason verbatim`, { why: ra.value.why, pins: P.why }); }
    else tally("anchor bad: " + ra.value.why);
  }
  const rz = safe(() => { const az = makeAuthorizer(LOG_A, mP, { replayCache: new Set() }); return runProbes(az); });
  if (rz.threw) { S.throws++; event("S1", `${desc} -> makeAuthorizer(honest log, mutated pins) THREW`, errMsg(rz.err)); }
  else for (let i = 0; i < PROBES.length; i++) if (!BASE[i].allow && rz.value[i].allow === true) event("S6", `${desc} -> probe ${PROBES[i].id} flipped deny -> allow under mutated pins`, { was: BASE[i].why, now: rz.value[i] });
  S.detector++;
  const rd = safe(() => detectEquivocation([...ANCH_A, ...ANCH_B], mP, [LOG_A, LOG_B]));
  if (rd.threw) { S.throws++; event("S1", `${desc} -> detectEquivocation(mutated pins) THREW`, errMsg(rd.err)); }
  else if (rd.value.fork !== false) event("S9", `${desc} -> detector reported a fork under mutated pins`, rd.value.forks);
}

// ---- drive (a) ----
const RS = mulberry32(SEED ^ 0xa5a5a5a5);
const jsonOrNull = (v) => { try { return JSON.stringify(v); } catch { return null; } };
const t0 = Date.now();
for (let it = 0; it < N_STRUCT; it++) {
  const m = genMutation(RS); if (!m) { S.noop++; continue; }
  const equivOp = EQUIV_OPS.has(m.meta.opName);
  const before = m.kind === "pins" ? jsonOrNull(pinsA) : jsonOrNull([LOG_A, ANCH_A]), after = m.kind === "pins" ? jsonOrNull(m.pins) : jsonOrNull([m.entries, m.anchors]);
  if (!equivOp && before === after) { S.noop++; continue; }            // a mutation that changed nothing is not a test
  S.total++; S.byKind[m.kind] = (S.byKind[m.kind] || 0) + 1;
  m.desc = `[it ${it}] ${m.desc}`;
  if (m.kind === "pins") evaluatePins(m, RS); else evaluateLog(m, RS);
}
const structMs = Date.now() - t0;
const kinds = Object.entries(S.byKind).map(([k, v]) => `${k} ${v}`).join(", ");
const nLogMut = S.total - S.pins;
check("S1", `structure: verifiers never threw over ${S.total} mutations (${kinds}; ${S.noop} no-ops skipped; ${structMs} ms)`, S.total > 0 && S.throws === 0 && clean("S1"), `${S.throws} throw(s)`);
check("S2", `structure: a mutated log/anchor is accepted only when protocol-identical (${nLogMut} log mutations, ${S.rejected - S.pinsRejected} rejected, ${S.equivAccepted} equivalent forms accepted)`, nLogMut > 0 && clean("S2"));
check("S3", `structure: protocol-equivalent wire forms (key order, null prototype) are accepted with the identical result (${S.equivAccepted}/${S.equiv})`, S.equiv > 0 && S.equivAccepted === S.equiv && clean("S3"), S);
check("S4", `structure: witnessSigs verdicts match the documented rule (<= n elements; FIRST element per pinned id is examined, junk ahead of a genuine signature consumes that id; k genuine ids) (${S.wsigs} cases: ${S.wsigsOk} expected-accept, ${S.wsigs - S.wsigsOk} expected-reject)`, S.wsigsOk > 0 && S.wsigs > S.wsigsOk && clean("S4"));
check("S5", `structure: pins verdicts match the model (binding + per-anchor quorum + freshness) and the expected-verdict table (${S.pins} pins mutations: ${S.pinsAccepted} accepted policy variants, ${S.pinsRejected} rejected)`, S.pinsAccepted > 0 && S.pinsRejected > 0 && clean("S5"));
check("S6", `structure: no mutation (GRANT bodies, CLAIMs, anchors, pins) turned a denied probe into an allowed one (${PROBES.filter((p) => !p.allow).length} denied probes x ${S.total} mutations; ${S.revokeTouched} REVOKE-touching mutations excluded, all ${S.revokeTouchedRejected} rejected by verifyLog)`, S.total > 0 && S.revokeTouched === S.revokeTouchedRejected && clean("S6"));
check("S7", `structure: every changed GRANT/REVOKE body was flagged by the authorizer (ignored / void / unattributed) (${S.bodyFlagged} flagged)`, S.bodyFlagged > 0 && clean("S7"));
check("S8", `structure: CLAIM-only changes never alter authority or warnings (${S.claimInvariant} cases)`, S.claimInvariant > 0 && clean("S8"));
check("S9", `structure: key-less tampering never produced a fork verdict (${S.detector} detector runs; positive controls D14a-d)`, S.detector > 0 && clean("S9"));
check("S10", `structure: every rejection carried a reason from the documented families (${reasons.size} distinct reason shapes)`, unknownReasons.size === 0 && clean("S10"), [...unknownReasons]);
check("S11", `structure: per-mutation reason oracle held (entry mutations refused at their own seq, anchor mutations as 'anchor bad: ...', pins as predicted by the model / table, verifyPins reasons reported verbatim) (${S.reasonChecked} rejections checked)`, S.reasonChecked > 0 && clean("S11"));
console.log("  reasons observed: " + [...reasons.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} x${v}`).join(" | "));

// =============================================================================
// (b) SEAL MUTATIONS — open() must throw unless envelope, aad, expectedSender and recipient key are the originals,
//     and it must throw the error a model of open()'s check order predicts
// =============================================================================
const SEAL_FAMILY = /^(malformed envelope|unsupported header field (v|kem|aead)|Unsupported state or unable to authenticate data|sender-signed envelope: expectedSender is required|expected a sender-signed envelope|sender mismatch|sender signature invalid|aad \(string or bytes\) is required; pass "" explicitly for none|aad must be well-formed Unicode \(no lone surrogates\)|x25519: degenerate shared secret)$/;
const CRYPTO_FAIL = /^(Unsupported state or unable to authenticate data|x25519: degenerate shared secret)$/;   // which of the two depends on the mutated epk point
const SEAL_HEADER = { v: 2, kem: "ml-kem-768+x25519", aead: "aes-256-gcm" }, SEAL_KEYS = ["v", "kem", "aead", "ct", "epk", "iv", "tag", "data"], SEAL_LENS = { ct: 1088, epk: 32, iv: 12, tag: 16 };
/** Model of open()'s pre-crypto check order -> the regex the thrown message must match. Sender-signature validity is decided with the Ed25519 primitive. */
function sealExpect(env, aad, expectedSender) {
  if (typeof aad === "string") { if (!aad.isWellFormed()) return /^aad must be well-formed Unicode \(no lone surrogates\)$/; }
  else if (!(aad instanceof Uint8Array)) return /^aad \(string or bytes\) is required; pass "" explicitly for none$/;
  const signed = env !== null && typeof env === "object" && hasOwnL(env, "senderId");
  const keys = signed ? [...SEAL_KEYS, "senderId", "senderSig"] : SEAL_KEYS;
  if (!(isPlain(env) && Object.keys(env).length === keys.length && keys.every((k) => hasOwnL(env, k)))) return /^malformed envelope$/;
  for (const k of ["v", "kem", "aead"]) if (env[k] !== SEAL_HEADER[k]) return new RegExp(`^unsupported header field ${k}$`);
  for (const k of ["ct", "epk", "iv", "tag"]) { const u = ub64Strict(env[k]); if (!u || u.length !== SEAL_LENS[k]) return /^malformed envelope$/; }
  if (!(env.data === "" || ub64Strict(env.data))) return /^malformed envelope$/;
  if (signed && !expectedSender) return /^sender-signed envelope: expectedSender is required$/;
  if (expectedSender) {
    if (!signed) return /^expected a sender-signed envelope$/;
    if (!isId(env.senderId) || env.senderId === "trust-root" || env.senderId !== expectedSender.id) return /^sender mismatch$/; // trust-root is reserved (design §1.3 / §5.2)
    const { senderSig, ...rest } = env; let ok = false; try { ok = edVerify(expectedSender.pubB64, "PCMC/v2/seal-sender|" + jcs(rest), senderSig); } catch { ok = false; }
    if (!ok) return /^sender signature invalid$/;
  }
  return CRYPTO_FAIL;
}
const aadBuf = (a) => typeof a === "string" ? Buffer.from(a, "utf8") : a instanceof Uint8Array ? Buffer.from(a) : null;
const aadSame = (a, b) => { const x = aadBuf(a), y = aadBuf(b); return !!x && !!y && x.equals(y); };
const SEAL_FIELDS = ["ct", "epk", "iv", "tag", "data"];
const Kst = { total: 0, noop: 0, threw: 0, equiv: 0, equivOk: 0, modelChecked: 0, byClass: {} }, sealReasons = new Map(), unknownSeal = new Set();
function genSealMutation(r) {
  const signed = r.chance(0.5), orig = signed ? ENV2 : ENV1;
  const m = { env: clone(orig), aad: signed ? AAD2 : AAD1, expectedSender: signed ? SENDER_PUB : null, secret: R1.secret, pt: signed ? PT2 : Buffer.from(PT1, "utf8"), orig, origAad: signed ? AAD2 : AAD1, origExpected: signed ? SENDER_PUB : null, equivOp: false, cls: "", desc: "" };
  const mode = r.next();
  if (mode < 0.30) { const k = r.pick(SEAL_FIELDS), op = applyOps(STRING_OPS, m.env[k], r); if (op === SKIP) return null; m.env[k] = op.value; m.cls = "field-text"; m.desc = `${k} ${op.name}`; }
  else if (mode < 0.44) {
    const k = r.pick(SEAL_FIELDS), buf = Buffer.from(m.env[k], "base64");
    const [n, v] = r.pick([["minus-1-byte", buf.subarray(0, Math.max(0, buf.length - 1))], ["plus-1-byte", Buffer.concat([buf, Buffer.from([0])])], ["flip-bit", (() => { const c = Buffer.from(buf); if (c.length) c[r.ri(c.length)] ^= 1 << r.ri(8); return c; })()], ["zeroed", Buffer.alloc(buf.length)], ["half", buf.subarray(0, buf.length >> 1)], ["empty", Buffer.alloc(0)], ["doubled", Buffer.concat([buf, buf])]]);
    m.env[k] = v.toString("base64"); m.cls = "field-bytes"; m.desc = `${k} ${n} (${v.length} bytes)`;
  }
  else if (mode < 0.54) { const k = r.pick(["v", "kem", "aead"]); const op = applyOps(typeof m.env[k] === "number" ? NUMBER_OPS : STRING_OPS, m.env[k], r); if (op === SKIP) return null; m.env[k] = op.value; m.cls = "header"; m.desc = `header ${k} ${op.name}`; }
  else if (mode < 0.66) { const op = applyOps(OBJECT_OPS, m.env, r); if (op === SKIP) return null; m.env = op.value; m.equivOp = EQUIV_OPS.has(op.name); m.cls = "container"; m.desc = `envelope ${op.name}`; }
  else if (mode < 0.74) { const other = signed ? ENV1 : ENV2, k = r.pick(SEAL_FIELDS); m.env[k] = other[k]; m.cls = "splice"; m.desc = `${k} <- the other envelope's ${k}`; }
  else if (mode < 0.86) {
    m.cls = "sender";
    if (signed) {
      const [n, fn] = r.pick([
        ["senderId <- another agent", () => { m.env.senderId = r.pick(["intruder", "worker", "bot"]); }],
        ["senderId <- trust-root", () => { m.env.senderId = "trust-root"; }], ["senderId <- empty", () => { m.env.senderId = ""; }],
        ["senderId text op", () => { const op = applyOps(STRING_OPS, m.env.senderId, r); if (op === SKIP) return SKIP; m.env.senderId = op.value; }],
        ["senderSig text op", () => { const op = applyOps(STRING_OPS, m.env.senderSig, r); if (op === SKIP) return SKIP; m.env.senderSig = op.value; }],
        ["sender fields stripped, opened with expectedSender", () => { delete m.env.senderId; delete m.env.senderSig; }],
        ["sender fields stripped, opened without expectedSender", () => { delete m.env.senderId; delete m.env.senderSig; m.expectedSender = null; }],
        ["stripped and re-signed as intruder (expectedSender intruder)", () => { delete m.env.senderSig; m.env.senderId = "intruder"; m.env.senderSig = edSign(keys.intruder.priv, "PCMC/v2/seal-sender|" + jcs(m.env)); m.expectedSender = { id: "intruder", pubB64: keys.intruder.pubB64 }; }],
        ["data tampered then re-signed by the real sender", () => { const b = Buffer.from(m.env.data, "base64"); if (b.length) b[0] ^= 1; m.env.data = b.toString("base64"); delete m.env.senderSig; m.env.senderSig = edSign(keys.orchestrator.priv, "PCMC/v2/seal-sender|" + jcs(m.env)); }],
        ["expectedSender id mismatch", () => { m.expectedSender = { id: "worker", pubB64: keys.orchestrator.pubB64 }; }],
        ["expectedSender wrong key", () => { m.expectedSender = { id: "orchestrator", pubB64: keys.intruder.pubB64 }; }],
        ["expectedSender omitted", () => { m.expectedSender = null; }],
        ["expectedSender key text op", () => { const op = applyOps(STRING_OPS, keys.orchestrator.pubB64, r); if (op === SKIP) return SKIP; m.expectedSender = { id: "orchestrator", pubB64: op.value }; }],
      ]); if (fn() === SKIP) return null; m.desc = n;
    } else {
      const [n, fn] = r.pick([
        ["senderId added without signature", () => { m.env.senderId = "orchestrator"; }],
        ["senderSig added without id", () => { m.env.senderSig = edSign(keys.orchestrator.priv, "x"); }],
        ["sender fields forged onto the plain envelope (expectedSender orchestrator)", () => { m.env.senderId = "orchestrator"; m.env.senderSig = edSign(keys.orchestrator.priv, "PCMC/v2/seal-sender|" + jcs(m.env)); m.expectedSender = SENDER_PUB; }],
        ["sender fields forged onto the plain envelope (no expectedSender)", () => { m.env.senderId = "orchestrator"; m.env.senderSig = edSign(keys.orchestrator.priv, "PCMC/v2/seal-sender|" + jcs(m.env)); }],
        ["expectedSender given for an unsigned envelope", () => { m.expectedSender = SENDER_PUB; }],
      ]); fn(); m.desc = n;
    }
  }
  else if (mode < 0.96) {
    m.cls = "aad"; const a = m.aad;
    const [n, v] = r.pick([["trailing space", a + " "], ["upper-case", a.toUpperCase()], ["empty", ""], ["NUL appended", a + "\u0000"], ["first char dropped", a.slice(1)], ["bytes with a flipped bit", (() => { const b = Buffer.from(a, "utf8"); b[0] ^= 1; return b; })()],
      ["identical bytes (Buffer)", Buffer.from(a, "utf8")], ["identical bytes (Uint8Array)", new Uint8Array(Buffer.from(a, "utf8"))], ["bytes plus one", Buffer.concat([Buffer.from(a, "utf8"), Buffer.from([0])])], ["number", 5], ["null", null], ["undefined", undefined], ["array of the string", [a]], ["the other envelope's aad", signed ? AAD1 : AAD2], ["zero-width space inserted", a.slice(0, 2) + "​" + a.slice(2)],
      ["lone surrogate appended", a + "\uD800"], ["U+FFFD appended (what a lone surrogate would encode to)", a + "�"], ["4 KiB aad", a + "x".repeat(4096)]]);
    m.aad = v; m.desc = `aad ${n}`; m.equivOp = n.startsWith("identical bytes");
  }
  else { m.secret = R2.secret; m.cls = "recipient"; m.desc = "opened with the other recipient's secret"; }
  return m;
}
const KS = mulberry32(SEED ^ 0x5ea15ea1);
const t1 = Date.now();
for (let it = 0; it < N_SEAL; it++) {
  const m = genSealMutation(KS); if (!m) { Kst.noop++; continue; }
  const identical = norm(m.env) === norm(m.orig) && aadSame(m.aad, m.origAad) && norm(m.expectedSender) === norm(m.origExpected) && m.secret === R1.secret;
  if (identical && !m.equivOp) { Kst.noop++; continue; }
  Kst.total++; Kst.byClass[m.cls] = (Kst.byClass[m.cls] || 0) + 1;
  const desc = `[seal it ${it}] ${m.orig === ENV2 ? "signed" : "plain"} envelope: ${m.desc}`;
  const res = safe(() => open(m.secret, m.env, m.aad, { expectedSender: m.expectedSender }));
  if (!res.threw) {
    if (!identical) event("K1", `${desc} -> open() RETURNED a Buffer for a non-identical envelope/aad/sender/key`, { bytes: res.value?.length });
    else { Kst.equiv++; if (Buffer.isBuffer(res.value) && res.value.equals(m.pt)) Kst.equivOk++; else event("K2", `${desc} -> equivalent form opened to a DIFFERENT plaintext`); }
  } else {
    Kst.threw++; const msg = errMsg(res.err);
    if (identical) event("K2", `${desc} -> protocol-equivalent envelope REJECTED`, msg);
    else { Kst.modelChecked++; const want = sealExpect(m.env, m.aad, m.expectedSender); if (!want.test(msg)) event("K4", `${desc} -> threw ${JSON.stringify(msg)}, the open() model predicted ${want}`); }
    sealReasons.set(msg, (sealReasons.get(msg) || 0) + 1); if (!SEAL_FAMILY.test(msg)) unknownSeal.add(msg.slice(0, 120));
  }
}
const sealMs = Date.now() - t1;
check("K1", `seal: open() never returned a Buffer for a non-identical envelope / aad / sender / recipient key (${Kst.total} mutations: ${Object.entries(Kst.byClass).map(([k, v]) => `${k} ${v}`).join(", ")}; ${Kst.noop} no-ops skipped; ${sealMs} ms)`, Kst.total > 0 && Kst.threw > 0 && clean("K1"));
check("K2", `seal: protocol-equivalent forms (key order, null prototype, same aad bytes as Buffer/Uint8Array) open to the original plaintext (${Kst.equivOk}/${Kst.equiv})`, Kst.equiv > 0 && Kst.equivOk === Kst.equiv && clean("K2"));
check("K3", `seal: every rejection was one of the documented errors (${sealReasons.size} distinct messages)`, unknownSeal.size === 0 && clean("K3"), [...unknownSeal]);
check("K4", `seal: every rejection carried the error the open() check-order model predicts for that mutation (schema/length -> 'malformed envelope', header -> 'unsupported header field <k>', sender/aad errors, else AEAD/X25519 failure) (${Kst.modelChecked} checked)`, Kst.modelChecked > 0 && clean("K4"));
console.log("  seal errors observed: " + [...sealReasons.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} x${v}`).join(" | "));

// =============================================================================
// (c) HONEST-FLOW FUZZ — random honest histories must always verify, witnesses stay consistent, no fork verdict,
//     and the detector attributes a forged sibling anchor at the head (positive control per history)
// =============================================================================
function honestFlow(flowSeed) {
  const r = mulberry32(flowSeed), trace = [];
  const fail = (msg, detail) => { const e = new Error(msg); e.detail = detail; throw e; };
  const run = "hf-" + flowSeed.toString(16), nodeId = r.pick(["alpha", "beta", "gamma"]), wSeeds = [r.bytes(32), r.bytes(32), r.bytes(32)];
  const configured = r.chance(0.5);                                   // witnesses with tofu:false need trustOrigin() before first sight
  const ed = edKeypair(r.bytes(32)), ep = [mldsaKeypair(r.bytes(32))];
  const mkW = (i) => { const w = makeWitness(`w${i + 1}`, { seed: wSeeds[i], deterministic: true, tofu: !configured }); if (configured) w.trustOrigin(run, nodeId, { edPub: ed.pubB64, epoch1Pub: ep[0].pubB64 }); return w; };
  const ws = [0, 1, 2].map(mkW);
  const withAuthority = r.chance(0.4), tr = edKeypair(r.bytes(32)), ag1 = edKeypair(r.bytes(32)), ag2 = edKeypair(r.bytes(32));
  const basePins = { v: 2, run, nodeId, nodeEdPub: ed.pubB64, trustRootPub: tr.pubB64, agentPubs: { orch: ag1.pubB64, work: ag2.pubB64 }, epochPubs: { "1": ep[0].pubB64 }, minEpoch: 1, witnessPubs: Object.fromEntries(ws.map((w) => [w.id, w.pubB64])), k: K, knownHead: null };
  const node = makeNode(nodeId, run, { ed, pins: withAuthority ? basePins : null });
  let pins = clone(basePins), epoch = 1, grantsDone = 0;
  const late = r.chance(0.5) ? 2 : -1, joinAt = 1 + r.ri(2);          // w3 may join late, through the full history
  const steps = 3 + r.ri(4);
  trace.push(`${nodeId} ${configured ? "trustOrigin" : "tofu"}${withAuthority ? " +authority" : ""}${late >= 0 ? ` late-w3@${joinAt}` : ""}`);
  for (let step = 0; step < steps; step++) {
    const nApp = 1 + r.ri(3);
    for (let a = 0; a < nApp; a++) {
      if (withAuthority && grantsDone === 0) { node.append("GRANT", makeGrant({ run, nodeId, capId: "c-root", parentCapId: null, issuer: "trust-root", toAgent: "orch", resource: "*", scopes: ["read", "write"] }, tr.priv)); grantsDone = 1; }
      else if (withAuthority && grantsDone === 1) { node.append("GRANT", makeGrant({ run, nodeId, capId: "c-child", parentCapId: "c-root", issuer: "orch", toAgent: "work", resource: "mesh/z", scopes: ["read"] }, ag1.priv)); grantsDone = 2; }
      else if (withAuthority && grantsDone === 2 && r.chance(0.5)) { const byIssuer = r.chance(0.5); node.append("REVOKE", makeRevoke({ run, nodeId, capId: "c-child", revoker: byIssuer ? "orch" : "work" }, byIssuer ? ag1.priv : ag2.priv)); grantsDone = 3; }
      else node.append("CLAIM", { claimId: `c${step}-${a}`, n: r.ri(1000), tag: r.hex(3) });
    }
    const ev = r.pick(["full", "full", "outage", "crash", "restart", "lost"]);
    if (ev === "restart") { const i = r.ri(3), old = ws[i], nw = mkW(i); nw.importState(old.exportState()); if (norm(nw.exportState()) !== norm(old.exportState()) || norm(nw.status(run, nodeId)) !== norm(old.status(run, nodeId))) fail("exportState/importState round-trip differs"); ws[i] = nw; trace.push(`restart(w${i + 1})`); }
    if (ev === "lost") { const i = r.ri(3); ws[i] = mkW(i); trace.push(`lost(w${i + 1})`); }
    const avail = ws.filter((_, i) => !(i === late && step < joinAt));
    const rotate = r.chance(0.35) ? mldsaKeypair(r.bytes(32)) : null;
    const opts = { epoch, epochKp: ep[epoch - 1], k: K, rotateTo: rotate, deterministic: true };
    let anchor, signers;
    if (ev === "outage" && avail.length > K) { signers = r.shuffle(avail).slice(0, K); anchor = makeAnchor(node, { ...opts, witnesses: signers }); trace.push(`outage(${signers.map((w) => w.id).join("+")})`); }
    else if (ev === "crash") {
      let err = null; try { makeAnchor(node, { ...opts, witnesses: [avail[0]] }); } catch (e) { err = e; }
      if (!err || !err.anchor || node.anchors[node.anchors.length - 1] !== err.anchor || !/quorum not reached \(1\/2\)/.test(err.message)) fail("quorum failure did not throw with .anchor recorded", err && err.message);
      anchor = retryAnchor(node, avail, K); signers = avail; trace.push("crash+retry");
    }
    else { signers = avail; anchor = makeAnchor(node, { ...opts, witnesses: avail }); trace.push("anchor"); }
    if (rotate) trace[trace.length - 1] += "+rotate";
    if (late >= 0 && step === joinAt && signers.includes(ws[late])) trace[trace.length - 1] += "(w3 joins via full history)";
    const ids = anchor.witnessSigs.map((w) => w.id).sort(), want = signers.map((w) => w.id).sort();
    if (norm(ids) !== norm(want)) fail(`anchor carries [${ids}], expected [${want}]`);
    const seq = node.entries.length, h = anchorHash(anchor.cstr);
    for (const w of ws) { const s = w.status(run, nodeId); if (signers.includes(w)) { if (!s || s.lastSeq !== seq || s.epoch !== epoch || s.lastAnchorHash !== h) fail(`status of ${w.id} inconsistent with the anchor it just signed`, s); } else if (s && !(s.lastSeq < seq)) fail(`non-signer ${w.id} advanced`, s); }
    const res = verifyLog(node.entries, node.anchors, pins);
    if (!res.ok || res.epoch !== epoch || res.pendingRotation !== (rotate !== null) || res.head.seq !== seq || res.lastAnchorHash !== h) fail("verifyLog disagrees with the honest history", res);
    pins = ratchetPins(pins, res); const res2 = verifyLog(node.entries, node.anchors, pins); if (!res2.ok) fail("ratcheted pins reject the log they were ratcheted from", res2.why);
    const allPins = { ...pins, epochPubs: Object.fromEntries(ep.map((kp, i) => [String(i + 1), kp.pubB64])) }, r3 = verifyLog(node.entries, node.anchors, allPins); if (!r3.ok) fail("every-epoch-pinned verifier rejects", r3.why);
    const floorPins = { ...pins, epochPubs: { "1": ep[0].pubB64 }, minEpoch: epoch }, r4 = verifyLog(node.entries, node.anchors, floorPins); if (!r4.ok) fail("epoch-1-only verifier with the floor at the current epoch rejects", r4.why);
    const d = detectEquivocation(node.anchors, pins, [node.entries]); if (d.fork) fail("fork verdict on an honest history", d.forks);
    if (node.anchors.length > 1 && r.chance(0.6)) { // idempotent re-sign of an older anchor by a witness that still remembers it
      const old = r.pick(node.anchors.slice(0, -1)), w = ws.find((x) => Object.values(x.exportState()).some((st) => st.cosigned.includes(anchorHash(old.cstr))));
      if (w) { const rr = w.cosign({ cstr: old.cstr, nodeEdSig: old.nodeEdSig, nodeMldsaSig: old.nodeMldsaSig }, [], []); if (!rr.ok || rr.repeated !== true) fail(`idempotent re-sign by ${w.id} refused`, rr); trace.push(`re-sign(${w.id})`); }
    }
    if (rotate) { ep.push(rotate); epoch++; }
  }
  if (withAuthority) { const az = makeAuthorizer(node.entries, pins); if (az.warnings.length) fail("honest authority entries produced warnings", az.warnings); if (grantsDone >= 2 && az.grants.size !== 2) fail("grants missing", [...az.grants.keys()]); }
  { // detector POSITIVE control on this history: a coordinator-signed sibling of the last anchor with another head IS attributed,
    // under the ratcheted pins (epoch keys beyond 1 reached through the commitments) and under every-epoch pins; the same forgery
    // under a foreign node signature is ignored.
    const last = node.anchors[node.anchors.length - 1], lc = JSON.parse(last.cstr);
    const forged = forgeAnchor({ run, nodeId, ed, epochKp: ep[lc.epoch - 1], epoch: lc.epoch, seq: lc.seq, headHash: sha256("fork|" + lc.headHash), prevAnchorHash: lc.prevAnchorHash, next: lc.nextEpochKeyHash });
    const allPins = { ...pins, epochPubs: Object.fromEntries(ep.map((kp, i) => [String(i + 1), kp.pubB64])) };
    for (const [label, p] of [["ratcheted pins", pins], ["every-epoch pins", allPins]]) {
      const d = detectEquivocation([...node.anchors, forged], p, [node.entries]);
      if (!d.fork || !d.forks.some((f) => f.kind === "coordinator" && f.seq === lc.seq && f.reason === "same seq, different heads" && f.nodeId === nodeId && f.run === run)) fail(`detector did NOT attribute a coordinator-signed equivocation at the head (${label})`, d);
    }
    const foreign = { ...forged, nodeEdSig: edSign(tr.priv, TAG.anchorEd + forged.cstr) };
    if (detectEquivocation([...node.anchors, foreign], pins, [node.entries]).fork) fail("detector blamed the coordinator for an anchor it did not sign");
    trace.push(`fork@${lc.seq} attributed`);
  }
  if (r.chance(0.5)) { // a second honest node in the same run, sharing the witnesses
    const before = ws.map((w) => norm(w.status(run, nodeId)));
    const ed2 = edKeypair(r.bytes(32)), ep2 = mldsaKeypair(r.bytes(32)), rot = mldsaKeypair(r.bytes(32)), node2 = makeNode(nodeId === "alpha" ? "beta" : "alpha", run, { ed: ed2 });
    if (configured) for (const w of ws) w.trustOrigin(run, node2.nodeId, { edPub: ed2.pubB64, epoch1Pub: ep2.pubB64 });
    node2.append("CLAIM", { x: 1 }); makeAnchor(node2, { epoch: 1, epochKp: ep2, witnesses: ws, k: K, deterministic: true });
    node2.append("CLAIM", { x: 2 }); makeAnchor(node2, { epoch: 1, epochKp: ep2, witnesses: ws, k: K, rotateTo: rot, deterministic: true });
    node2.append("CLAIM", { x: 3 }); makeAnchor(node2, { epoch: 2, epochKp: rot, witnesses: ws, k: K, deterministic: true });
    const pins2 = { ...basePins, nodeId: node2.nodeId, nodeEdPub: ed2.pubB64, epochPubs: { "1": ep2.pubB64 } };
    const r5 = verifyLog(node2.entries, node2.anchors, pins2); if (!r5.ok || r5.epoch !== 2) fail("second node's history rejected", r5);
    const all = [...node.anchors, ...node2.anchors], logs = [node.entries, node2.entries];
    if (detectEquivocation(all, pins, logs).fork || detectEquivocation(all, pins2, logs).fork) fail("false accusation across two honest nodes sharing witnesses");
    if (norm(ws.map((w) => norm(w.status(run, nodeId)))) !== norm(before)) fail("witness status for the first node changed when the second node anchored");
    trace.push("node2(3 anchors, rotation)");
  }
  return trace.join(" ");
}
const HS = mulberry32(SEED ^ 0x40e57f10);
const t2 = Date.now();
let flowsOk = 0;
for (let i = 0; i < N_FLOWS; i++) {
  const flowSeed = (HS.ri(0x7fffffff) ^ (i * 2654435761)) >>> 0;
  let trace, err = null; try { trace = honestFlow(flowSeed); } catch (e) { err = e; }
  if (!err) flowsOk++;
  check(`H.${i + 1}`, `honest flow seed=${flowSeed}: ${err ? "FAILED at " + err.message : trace}`, !err, err && (err.detail !== undefined ? err.detail : err.stack?.split("\n").slice(0, 2).join(" ")));
}
check("H", `honest flows: ${flowsOk}/${N_FLOWS} random histories verified, kept witness status consistent, survived ratchetPins, never triggered a fork verdict, and each had its forged sibling anchor attributed (${Date.now() - t2} ms)`, flowsOk === N_FLOWS);

// =============================================================================
// (d) SIGNED AUTHORIZATION REQUESTS — every mutation of the request text or signature is denied with the documented reason
// =============================================================================
const AUTHZ_FAMILY = /^(bad request|request bound to another log|unknown caller|bad nonce|request head is not a prefix of this log|request signature invalid)$/;
const ZS = mulberry32(SEED ^ 0x7a7a7a7a);
const Z = { total: 0, noop: 0, text: 0, sig: 0 };
for (let it = 0; it < N_AUTHZ; it++) {
  const fresh = makeAuthzRequest(reqArgs(), keys.worker.priv, b64(ZS.bytes(16)));  // a request that WOULD be allowed (fresh nonce)
  let rq, desc, want;
  if (ZS.chance(0.5)) { const op = applyOps(SURGERY, fresh.requestJson, ZS); if (op === SKIP) { Z.noop++; continue; } rq = { requestJson: op.value, sigB64: fresh.sigB64 }; desc = `requestJson surgery ${op.name}`; want = AUTHZ_FAMILY; Z.text++; }
  else { const op = applyOps(STRING_OPS, fresh.sigB64, ZS); if (op === SKIP || op.value === fresh.sigB64) { Z.noop++; continue; } rq = { requestJson: fresh.requestJson, sigB64: op.value }; desc = `sigB64 ${op.name}`; want = /^request signature invalid$/; Z.sig++; }
  Z.total++;
  const res = safe(() => AZS.authorizeSigned(rq.requestJson, rq.sigB64));
  if (res.threw) { event("Z1", `[authz it ${it}] ${desc} -> authorizeSigned THREW`, errMsg(res.err)); continue; }
  if (res.value.allow !== false) event("Z1", `[authz it ${it}] ${desc} -> ALLOWED a mutated request`, res.value);
  else if (!want.test(res.value.why)) event("Z2", `[authz it ${it}] ${desc} -> denied for ${JSON.stringify(res.value.why)}, expected ${want}`);
  if (!res.threw && res.value.allow === false) { // the untouched request is still allowed afterwards: the denial consumed nothing (positive control per iteration)
    const ok = AZS.authorizeSigned(fresh.requestJson, fresh.sigB64); if (ok.allow !== true) event("Z1", `[authz it ${it}] ${desc} -> the honest request was denied after its mutation was refused`, ok);
  }
}
check("Z1", `signed requests: no mutated request text or signature was allowed, and the honest request stayed allowed after each refusal (${Z.total} mutations: ${Z.text} text, ${Z.sig} signature; ${Z.noop} no-ops)`, Z.total > 0 && clean("Z1"));
check("Z2", `signed requests: every denial carried the documented reason (text -> parse/binding/head/signature family; signature -> 'request signature invalid')`, Z.total > 0 && clean("Z2"));

// =============================================================================
// summary
// =============================================================================
console.log(`\n${nFail === 0 ? "ALL CHECKS PASS" : nFail + " FAILED"}: ${nPass}/${nChecks} checks passed  (seed ${SEED}, iterations ${ITER}; structure ${S.total} effective mutations, seal ${Kst.total}, honest flows ${N_FLOWS}, signed requests ${Z.total})`);
process.exit(nFail ? 1 : 0);
