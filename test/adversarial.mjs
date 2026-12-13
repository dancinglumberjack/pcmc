// =============================================================================
// PCMC v0.2 — ADVERSARIAL BATTERY  (the `npm test` entry point)
// =============================================================================
// WHAT THIS FILE PROVES. Every check runs the reference implementation (../src/pcmc.mjs,
// ../src/seal.mjs) against one concrete attack AND against the honest counterpart on the
// same code path: the attack is rejected / detected / attributed for the reason the code
// states (asserted by regex on why/message, not just ok===false), and the honest input is
// accepted. A check that does not run src is not written here.
//   H1-H2, A1-A9  port the v0.1 battery (same ids and intent, v0.2 API; A4/A8/A9 are
//                 re-expressed because the v0.2 wire format and detector changed).
//   A10-A11       the two authority cases the 2026-12-06 triage asked for (F14).
//   A12-A25       new v0.2 cases: rollback/freshness, tail coverage, base64 strictness and
//                 small-order keys, rotation commitments (incl. key reuse), insider forks +
//                 false attribution, pins invariants, segment resources, chain rules, forged
//                 GRANTs, caller binding, CLAIM invariance, seal, witness squatting, builder
//                 hygiene. A check marked "// DEFECT" asserts the CORRECT behaviour and is
//                 expected to FAIL until src is fixed (rule: never weaken a check to pass).
// Honesty framing: PCMC is a COMPOSITION of standard primitives (SHA-256, Ed25519,
// ML-DSA-65, ML-KEM-768, X25519, HKDF, AES-256-GCM), not a new primitive, and it is NOT
// "unhackable". A test proves what it exercises, nothing more.
//
// WHAT THIS FILE DOES NOT PROVE. (1) The security of the primitives, of @noble/post-quantum
// or of node:crypto. (2) Anything about inputs it does not construct; absence of a finding
// is not absence of a flaw. (3) Freshness beyond the verifier's own persisted state: A12
// documents that a never-ratcheted verifier accepts an authentic stale prefix. That is the
// design's stated residual (docs/V0.2-DESIGN.md section 7), not a defect. (4) Physical key
// erasure: A9 checks signatures, not that a secret is gone (best-effort in a GC'd runtime).
// (5) Byzantine witnesses beyond f = 0, side channels, or quantum resistance of the
// classical Ed25519 entry/hop signatures (only the anchors are post-quantum).
//
// Deterministic: no network, no timers, no Date.now(), no PRNG of our own. The only
// randomness is the library's own key generation and FIPS-204 hedged signing, neither of
// which can change a PASS/FAIL outcome. One line per check, a summary, exit 1 on any FAIL.
// =============================================================================

import {
  makeNode, makeWitness, makeAnchor, verifyAnchor, verifyLog, verifyPins, ratchetPins,
  makeGrant, makeRevoke, makeAuthorizer, makeAuthzRequest, detectEquivocation,
  edKeypair, mldsaKeypair, edSign, mldsaSign, buildCommitting, anchorHash, nextEpochKeyHash, entryPreimage, isEdPub, jcs, sha256, b64, TAG,
} from "../src/pcmc.mjs";
import { kemKeypair, seal, open, SENDER_TAG } from "../src/seal.mjs";

// ---------------- harness ----------------
let checks = 0, fails = 0;
const fmt = (d) => typeof d === "string" ? d : JSON.stringify(d);
/** check(id, name, cond, detail?): cond is `true` or a failure detail (string/false). */
function check(id, name, cond, detail) {
  checks++;
  const ok = cond === true;
  if (!ok) fails++;
  console.log(ok ? `PASS ${id} ${name}` : `FAIL ${id} ${name}  ${fmt(detail !== undefined ? detail : cond)}`);
}
const reasonOf = (r) => Array.isArray(r?.why) ? r.why.join(" | ") : String(r?.why ?? "");
/** Verifier result is ok:false AND its stated reason matches `re`. Returns true or a detail string. */
const rejected = (r, re) => (r && r.ok === false && re.test(reasonOf(r))) ? true : `expected ok:false matching ${re}; got ${fmt(r && typeof r === "object" ? { ok: r.ok, why: r.why } : r)}`;
const accepted = (r) => (r && r.ok === true) ? true : `expected ok:true; got ${fmt(r?.why)}`;
/** Authorizer result is allow:false AND its reason matches `re`. */
const denied = (r, re) => (r && r.allow === false && re.test(r.why)) ? true : `expected allow:false matching ${re}; got ${fmt({ allow: r?.allow, why: r?.why })}`;
const allowed = (r) => (r && r.allow === true) ? true : `expected allow:true; got ${fmt(r?.why)}`;
const throwsWith = (fn, re) => { try { fn(); return "did not throw"; } catch (e) { return re.test(e.message) ? true : `threw: ${e.message}`; } };
const all = (...conds) => { const bad = conds.find((c) => c !== true); return bad === undefined ? true : bad; };

// ---------------- principals ----------------
const RUN = "mesh-v02", NODE = "orchestrator", K = 2;
const trustRoot = edKeypair(), outsider = edKeypair(); // outsider: a key pinned nowhere
const A = Object.fromEntries(["orchestrator", "worker-1", "worker-2", "deployer", "mallory", "self"].map((id) => [id, edKeypair()]));
const agentPubs = Object.fromEntries(Object.entries(A).map(([id, kp]) => [id, kp.pubB64]));
const ep1 = mldsaKeypair(), ep2 = mldsaKeypair(), ep3 = mldsaKeypair();
// TOFU is a test convenience; the reference witness defaults to tofu=false and deployments configure trustOrigin (design §3.2).
const witnesses = ["w1", "w2", "w3"].map((id) => makeWitness(id, { tofu: true }));
const [w1, w2, w3] = witnesses;
const witnessPubs = Object.fromEntries(witnesses.map((w) => [w.id, w.pubB64]));
const mkPins = (nodeId, nodeEdPub, epochPubs, extra = {}) => ({ v: 2, run: RUN, nodeId, nodeEdPub, trustRootPub: trustRoot.pubB64, agentPubs, epochPubs, minEpoch: 1, witnessPubs, k: K, knownHead: null, ...extra });
const G = (nodeId, args, priv) => makeGrant({ run: RUN, nodeId, ...args }, priv);
const RV = (nodeId, args, priv) => makeRevoke({ run: RUN, nodeId, ...args }, priv);
const NONCE = (n) => b64(Buffer.alloc(16, n));
const req = (a) => ({ cstr: a.cstr, nodeEdSig: a.nodeEdSig, nodeMldsaSig: a.nodeMldsaSig });
// The honest builders (makeGrant, makeAuthzRequest) now refuse malformed input, so attack records that must
// REACH the verifier are built by hand, exactly as an attacker would: canonical bytes + a signature over the tag.
const rawGrant = (nodeId, fields, priv) => { const grantJson = jcs({ v: 2, run: RUN, nodeId, ...fields }); return { grantJson, issuerSig: edSign(priv, TAG.grant + grantJson) }; };
const rawAuthz = (fields, priv) => { const requestJson = jcs({ v: 2, run: RUN, nodeId: NODE, ...fields }); return { requestJson, sigB64: edSign(priv, TAG.authz + requestJson) }; };

// ---------------- honest log: 2 epochs, append policy on, REVOKE after the first anchor ----------------
const nodeEd = edKeypair();
const P = mkPins(NODE, nodeEd.pubB64, { "1": ep1.pubB64 });                           // epoch 1 pinned; epoch 2 reached through the commitment
const P12 = mkPins(NODE, nodeEd.pubB64, { "1": ep1.pubB64, "2": ep2.pubB64 });        // both pinned (standalone verifyAnchor needs the pin)
const node = makeNode(NODE, RUN, { pins: P, ed: nodeEd });
node.append("GRANT", G(NODE, { capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "mesh", scopes: ["read", "write", "deploy"] }, trustRoot.priv));
node.append("GRANT", G(NODE, { capId: "cap-worker", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker-1", resource: "mesh/zoneA", scopes: ["read", "write"] }, A.orchestrator.priv));
node.append("CLAIM", { claimId: "claim-telemetry", agent: "worker-1", asserts: "zoneA temp=71F", confidence: 0.98 });
node.append("GRANT", G(NODE, { capId: "cap-deploy", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "deployer", resource: "mesh/zoneA/deploy", scopes: ["deploy"] }, A.orchestrator.priv));
const anchor1 = makeAnchor(node, { epoch: 1, epochKp: ep1, witnesses, k: K, rotateTo: ep2 });  // epoch 1 @4, CLOSES epoch 1
node.append("REVOKE", RV(NODE, { capId: "cap-deploy", revoker: "orchestrator" }, A.orchestrator.priv));
node.append("GRANT", G(NODE, { capId: "cap-worker2", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker-2", resource: "mesh/zoneB", scopes: ["read"] }, A.orchestrator.priv));
const anchor2 = makeAnchor(node, { epoch: 2, epochKp: ep2, witnesses, k: K });                  // epoch 2 @6
const LOG = node.entries.slice(), ANCHORS = node.anchors.slice();

// ---------------- insider toolkit ----------------
// Attacker model for the insider cases: holds the node Ed25519 key, an epoch ML-DSA key and,
// where `rogueWitnesses` is given, witness keys. Builds anchors directly (bypasses makeAnchor).
function insiderAnchor(n, { seq, epoch, epochKp, prevAnchorHash, next = null, log, rogueWitnesses = [] }) {
  const cstr = jcs(buildCommitting({ run: n.run, nodeId: n.nodeId, edPub: n.ed.pubB64, mldsaPub: epochKp.pubB64, epoch, seq, headHash: log[seq - 1].hashHex, prevAnchorHash, nextEpochKeyHash: next }));
  return { cstr, nodeEdSig: edSign(n.ed.priv, TAG.anchorEd + cstr), nodeMldsaSig: mldsaSign(epochKp.sk, TAG.anchorNode + cstr), witnessSigs: rogueWitnesses.map((w) => ({ id: w.id, sigB64: mldsaSign(w.kp.sk, TAG.anchorWitness + cstr) })) };
}
/** A log that shares the first `keep` entries of `base` and then diverges; signed with the node key (no append policy). */
function forkOf(n, base, keep, bodies) {
  const f = makeNode(n.nodeId, n.run, { ed: n.ed });
  f.entries.push(...base.slice(0, keep));
  for (const [type, body] of bodies) f.append(type, body);
  return f.entries;
}
const fork6 = forkOf(node, LOG, 5, [["CLAIM", { claimId: "rewritten-6" }]]);                                        // differs from LOG at seq 6
const fork7 = forkOf(node, LOG, 5, [["CLAIM", { claimId: "rewritten-6" }], ["CLAIM", { claimId: "rewritten-7" }]]); // differs at 6, one longer
const coordOnly6 = insiderAnchor(node, { seq: 6, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(anchor1.cstr), log: fork6 });
const w2Fork6 = insiderAnchor(node, { seq: 6, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(anchor1.cstr), log: fork6, rogueWitnesses: [w2] });
const allFork6 = insiderAnchor(node, { seq: 6, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(anchor1.cstr), log: fork6, rogueWitnesses: witnesses });
const cross7 = insiderAnchor(node, { seq: 7, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(anchor1.cstr), log: fork7 });
// A root GRANT that reuses the real capId but is signed by a key pinned nowhere (used by A20 and A25).
const forgedRoot = { grantJson: jcs({ v: 2, run: RUN, nodeId: NODE, capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "mallory", resource: "*", scopes: ["read", "write", "deploy"] }), issuerSig: edSign(outsider.priv, "junk") };

console.log("=== PCMC v0.2 adversarial battery ===");
console.log(`run ${RUN} | ${process.version} | Ed25519 + ML-DSA-65 (FIPS-204) anchors, ML-KEM-768+X25519 seal | k-of-n = ${K}-of-${witnesses.length}\n`);

// ---------------- H1 honest log verifies / H2 valid capability authorizes ----------------
const rFull = verifyLog(LOG, ANCHORS, P);
check("H1a", "pins valid (epoch 1 pinned; epoch 2 reached through the rotation commitment)", all(accepted(verifyPins(P)), accepted(verifyPins(P12))));
check("H1b", "honest 2-epoch log verifies; verifier lands on epoch 2, head @6", all(accepted(rFull), rFull.epoch === 2 && rFull.head.seq === 6 && rFull.pendingRotation === false || fmt(rFull)));
check("H1c", "honest log verifies with both epochs pinned", accepted(verifyLog(LOG, ANCHORS, P12)));
const PR = ratchetPins(P, rFull);
check("H1d", "ratcheted verifier (knownHead @6, minEpoch 2) still accepts the honest log", all(accepted(verifyLog(LOG, ANCHORS, PR)), PR.minEpoch === 2 && PR.knownHead.seq === 6 || fmt(PR)));
check("H1e", "every anchor verifies standalone under its pinned epoch key; all 3 witnesses cosigned", all(accepted(verifyAnchor(anchor1, P12)), accepted(verifyAnchor(anchor2, P12)), anchor2.witnessSigs.length === 3 || "witness count"));
const az = makeAuthorizer(LOG, P, { replayCache: new Set() });
check("H2a", "valid capability authorizes its holder (worker-1 write mesh/zoneA/file.txt)", allowed(az.authorize("cap-worker", "mesh/zoneA/file.txt", "write", "worker-1")));
check("H2b", "honest log raises no authority warnings", az.warnings.length === 0 || fmt(az.warnings));
const reqOk = makeAuthzRequest({ run: RUN, nodeId: NODE, capId: "cap-worker", resource: "mesh/zoneA/file.txt", scope: "write", caller: "worker-1", headSeq: 6, headHash: LOG[5].hashHex }, A["worker-1"].priv, NONCE(1));
check("H2c", "signed request by the holder, bound to this head, is allowed", allowed(az.authorizeSigned(reqOk.requestJson, reqOk.sigB64)));

// ---------------- A1 tamper-evident log (silent history edit) ----------------
{
  const e = LOG.map((x) => ({ ...x }));
  e[1].bodyJson = e[1].bodyJson.replace("mesh/zoneA", "mesh"); // widen worker-1's resource inside the stored canonical bytes
  check("A1a", "silent edit of an anchored GRANT body (hash kept) -> chain break", rejected(verifyLog(e, ANCHORS, P), /chain break @2 \(hash\)/));
  const e2 = LOG.map((x) => ({ ...x }));
  e2[1].bodyJson = e2[1].bodyJson.replace("mesh/zoneA", "mesh");
  e2[1].hashHex = sha256(entryPreimage(RUN, NODE, e2[1].prevHash, 2, "GRANT", e2[1].bodyJson));
  check("A1b", "edit with the hash recomputed -> entry signature fails", rejected(verifyLog(e2, ANCHORS, P), /ed sig bad @2/));
  const e3 = LOG.map((x) => ({ ...x })); e3.splice(2, 1); e3.forEach((x, i) => { x.seq = i + 1; });
  check("A1c", "entry deleted from the middle -> chain break", rejected(verifyLog(e3, ANCHORS, P), /chain break @3 \(prevHash\)/));
  check("A1d", "control: the untouched log is accepted on the same path", accepted(verifyLog(LOG, ANCHORS, P)));
}

// ---------------- A2 stolen node Ed25519 key: forged tail; forged anchor without the epoch key ----------------
{
  const forgedGrant = G(NODE, { capId: "cap-evil", parentCapId: null, issuer: "trust-root", toAgent: "mallory", resource: "*", scopes: ["read", "write", "deploy"] }, outsider.priv);
  const e = forkOf(node, LOG, 6, [["GRANT", forgedGrant]]); // correctly chained and node-signed
  check("A2a", "forged tail entry (valid chain + node signature) -> tail not PQ-anchored", rejected(verifyLog(e, ANCHORS, P), /tail not PQ-anchored: 1 past last anchor/));
  const forgedAnchor = insiderAnchor(node, { seq: 7, epoch: 2, epochKp: mldsaKeypair(), prevAnchorHash: anchorHash(anchor2.cstr), log: e });
  check("A2b", "forged anchor under an ML-DSA key the chain never committed to -> epoch key mismatch", rejected(verifyLog(e, [...ANCHORS, forgedAnchor], P), /epoch key mismatch/));
  const fullCompromise = insiderAnchor(node, { seq: 7, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(anchor2.cstr), log: e, rogueWitnesses: witnesses });
  const r = verifyLog(e, [...ANCHORS, fullCompromise], P), a2 = makeAuthorizer(e, P);
  check("A2c", "model boundary (not a control: the honest controls are A1d/A3c): with the live epoch key AND a witness quorum the tail IS anchored", accepted(r));
  check("A2d", "...yet the forged root GRANT is ignored: the trust-root key is not the coordinator's to forge", all(denied(a2.authorize("cap-evil", "mesh/x", "deploy", "mallory"), /no such capability/), a2.warnings.some((w) => /GRANT @7 ignored: issuer signature invalid/.test(w)) || fmt(a2.warnings)));
}

// ---------------- A3 anchor stripped to hide a tail ----------------
check("A3a", "last anchor stripped -> tail not PQ-anchored (2 past last anchor)", rejected(verifyLog(LOG, [anchor1], P), /tail not PQ-anchored: 2 past last anchor/));
check("A3b", "first anchor stripped -> epoch 2 has no rotation commitment behind it", rejected(verifyLog(LOG, [anchor2], P12), /epoch 2 started without a rotation commitment/));
check("A3c", "control: both anchors -> accepted", accepted(verifyLog(LOG, ANCHORS, P)));

// ---------------- A4 downgrade / strip the PQC signature ----------------
{
  const c = JSON.parse(anchor2.cstr);
  const down = { ...anchor2, cstr: jcs({ ...c, algSet: ["ed25519"] }), nodeMldsaSig: "" };
  check("A4a", "algSet downgrade to Ed25519-only -> rejected (closed algSet)", rejected(verifyAnchor(down, P12), /algset downgrade/));
  check("A4b", "...also inside verifyLog", rejected(verifyLog(LOG, [anchor1, down], P), /anchor bad: algset downgrade/));
  check("A4c", "PQ node signature emptied, cstr intact -> mldsa sig bad", rejected(verifyAnchor({ ...anchor2, nodeMldsaSig: "" }, P12), /mldsa sig bad/));
  check("A4d", "witness PQ signatures stripped -> witness quorum 0/2", rejected(verifyAnchor({ ...anchor2, witnessSigs: [] }, P12), /witness quorum 0\/2/));
  check("A4e", "Ed25519 node signature stripped -> ed sig bad (both signatures are required)", rejected(verifyAnchor({ ...anchor2, nodeEdSig: "" }, P12), /ed sig bad/));
  check("A4f", "a caller-supplied verification context (expected epoch key, 'pins already checked') is ignored", rejected(verifyAnchor(anchor2, P, { expectedMldsaPub: ep2.pubB64, pinsChecked: true }), /^epoch 2 key not pinned$/));
  const ws = anchor2.witnessSigs;
  check("A4g", "one witness signature replayed under its own id three times counts once -> quorum 1/2", rejected(verifyAnchor({ ...anchor2, witnessSigs: [ws[0], ws[0], ws[0]] }, P12), /^witness quorum 1\/2$/));
  check("A4h", "more witness signatures than pinned witnesses -> rejected before any verification work", rejected(verifyAnchor({ ...anchor2, witnessSigs: [...ws, ws[0]] }, P12), /^too many witness signatures \(4 > 3\)$/));
  check("A4i", "control: the same anchor with its PQ signatures verifies", accepted(verifyAnchor(anchor2, P12)));
}

// ---------------- A5 replay a revoked capability (set semantics) ----------------
check("A5a", "revoked capability denied in the full log", denied(az.authorize("cap-deploy", "mesh/zoneA/deploy", "deploy", "deployer"), /^revoked: cap-deploy$/));
check("A5b", "control: the same capability authorized in the prefix before the REVOKE", allowed(makeAuthorizer(LOG.slice(0, 4), P).authorize("cap-deploy", "mesh/zoneA/deploy", "deploy", "deployer")));
{
  const rogueRevoke = RV(NODE, { capId: "cap-worker2", revoker: "mallory" }, A.mallory.priv);
  const a = makeAuthorizer(forkOf(node, LOG, 6, [["REVOKE", rogueRevoke]]), P);
  check("A5c", "a REVOKE by an unrelated agent still revokes (authority only shrinks) and is flagged unattributed", all(denied(a.authorize("cap-worker2", "mesh/zoneB/x", "read", "worker-2"), /^revoked: cap-worker2$/), a.warnings.some((w) => /REVOKE cap-worker2 @7 unattributed \(revoker is not the trust root, an issuer in the chain, or the holder\)/.test(w)) || fmt(a.warnings)));
  check("A5d", "append policy refuses the unattributed REVOKE at the node", throwsWith(() => node.append("REVOKE", rogueRevoke), /append policy: REVOKE cap-worker2 @7 unattributed/));
  check("A5e", "control: cap-worker2 authorizes in the honest log", allowed(az.authorize("cap-worker2", "mesh/zoneB/x", "read", "worker-2")));
}

// ---------------- A6 child scope escalation ----------------
{
  const esc = G(NODE, { capId: "cap-escalate", parentCapId: "cap-worker", issuer: "worker-1", toAgent: "worker-1", resource: "mesh/zoneA", scopes: ["deploy"] }, A["worker-1"].priv);
  const a6 = makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", esc]]), P);
  check("A6a", "child adds 'deploy' under a read/write parent -> void: scope escalation", all(denied(a6.authorize("cap-escalate", "mesh/zoneA", "deploy", "worker-1"), /^void grant: scope escalation$/), a6.warnings.some((w) => /GRANT cap-escalate @7 void: scope escalation/.test(w)) || fmt(a6.warnings)));
  check("A6b", "append policy refuses the escalating GRANT; node log unchanged", all(throwsWith(() => node.append("GRANT", esc), /append policy: .*scope escalation/), node.entries.length === 6 || "node mutated"));
  const ok = G(NODE, { capId: "cap-attenuated", parentCapId: "cap-worker", issuer: "worker-1", toAgent: "worker-2", resource: "mesh/zoneA/s1", scopes: ["read"] }, A["worker-1"].priv);
  check("A6c", "control: a properly attenuated child (read on mesh/zoneA/s1) authorizes", allowed(makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", ok]]), P).authorize("cap-attenuated", "mesh/zoneA/s1/x", "read", "worker-2")));
}

// ---------------- A7 inference (CLAIM) used as authority ----------------
check("A7a", "a CLAIM id presented as a capability -> no such capability", denied(az.authorize("claim-telemetry", "mesh/zoneA", "write", "worker-1"), /^no such capability$/));
check("A7b", "control: the GRANT-backed capability on the same path authorizes", allowed(az.authorize("cap-worker", "mesh/zoneA", "write", "worker-1")));

// ---------------- A8 witness equivocation / fork ----------------
{
  const d = detectEquivocation([...ANCHORS, w2Fork6], P, [LOG, fork6]);
  check("A8a", "w2 cosigns two different heads at seq 6 -> fork attributed to witness w2", all(d.fork === true || "no fork", d.forks.some((f) => f.kind === "witness" && f.witnessId === "w2" && f.seq === 6 && /same seq, different heads/.test(f.reason)) || fmt(d.forks)));
  check("A8b", "...and to the coordinator, whose signatures are on both", d.forks.some((f) => f.kind === "coordinator" && f.seq === 6) || fmt(d.forks));
  check("A8c", "w1 and w3, who cosigned only the honest head, are not accused", !d.forks.some((f) => f.kind === "witness" && f.witnessId !== "w2") || fmt(d.forks));
  const refusal = w2.cosign(req(cross7), fork7.slice(6), []);
  check("A8d", "an honest (stateful) witness refuses to cosign a head that does not extend the head it last signed", refusal.ok === false && /delta chain: chain break @7 \(prevHash\)/.test(refusal.why) || fmt(refusal));
  check("A8e", "control: the honest anchors alone -> no fork", detectEquivocation(ANCHORS, P, [LOG]).fork === false || "false fork");
}

// ---------------- A9 old-epoch forgery after key erasure (signature level; erasure itself is best-effort and not tested) ----------------
{
  const c1 = JSON.parse(anchor1.cstr);
  const forgedCstr = jcs({ ...c1, mldsaPub: ep2.pubB64 }); // claims epoch 1 with the live epoch-2 key
  const forged = { cstr: forgedCstr, nodeEdSig: edSign(node.ed.priv, TAG.anchorEd + forgedCstr), nodeMldsaSig: mldsaSign(ep2.sk, TAG.anchorNode + forgedCstr), witnessSigs: witnesses.map((w) => ({ id: w.id, sigB64: mldsaSign(w.kp.sk, TAG.anchorWitness + forgedCstr) })) };
  check("A9a", "epoch-1 anchor carrying the epoch-2 key -> epoch key mismatch", rejected(verifyAnchor(forged, P12), /^epoch key mismatch$/));
  check("A9b", "genuine epoch-1 cstr, PQ signature by the epoch-2 key -> mldsa sig bad", rejected(verifyAnchor({ ...anchor1, nodeMldsaSig: mldsaSign(ep2.sk, TAG.anchorNode + anchor1.cstr) }, P12), /^mldsa sig bad$/));
  check("A9c", "in-log: the forgery is rejected even with a full rogue witness quorum", rejected(verifyLog(LOG.slice(0, 4), [forged], P), /anchor bad: epoch key mismatch/));
  check("A9d", "control: the genuine epoch-1 anchor verifies", accepted(verifyAnchor(anchor1, P12)));
}

// ---------------- A10 hop issuer is not the parent holder (triage F14) ----------------
{
  const badHop = G(NODE, { capId: "cap-badhop", parentCapId: "cap-worker", issuer: "mallory", toAgent: "mallory", resource: "mesh/zoneA/x", scopes: ["read"] }, A.mallory.priv); // worker-1 holds the parent
  check("A10a", "hop issued by an agent that does not hold the parent -> void", denied(makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", badHop]]), P).authorize("cap-badhop", "mesh/zoneA/x", "read", "mallory"), /^void grant: issuer is not the parent holder$/));
  const claimHop = G(NODE, { capId: "cap-fakehop", parentCapId: "cap-worker", issuer: "worker-1", toAgent: "mallory", resource: "mesh/zoneA/x", scopes: ["read"] }, A.mallory.priv); // names worker-1, signed by mallory
  const a = makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", claimHop]]), P);
  check("A10b", "hop naming the holder as issuer but signed by another key -> ignored", all(denied(a.authorize("cap-fakehop", "mesh/zoneA/x", "read", "mallory"), /^no such capability$/), a.warnings.some((w) => /GRANT @7 ignored: issuer signature invalid/.test(w)) || fmt(a.warnings)));
  const goodHop = G(NODE, { capId: "cap-goodhop", parentCapId: "cap-worker", issuer: "worker-1", toAgent: "mallory", resource: "mesh/zoneA/x", scopes: ["read"] }, A["worker-1"].priv);
  check("A10c", "control: the same hop issued and signed by the parent holder authorizes", allowed(makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", goodHop]]), P).authorize("cap-goodhop", "mesh/zoneA/x", "read", "mallory")));
}

// ---------------- A11 a second root / trust-root rules (triage F14) ----------------
{
  const selfRoot = G(NODE, { capId: "cap-root2", parentCapId: null, issuer: "orchestrator", toAgent: "orchestrator", resource: "*", scopes: ["read", "write", "deploy"] }, A.orchestrator.priv);
  check("A11a", "an agent issues a root grant under its own key -> void", denied(makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", selfRoot]]), P).authorize("cap-root2", "anything", "deploy", "orchestrator"), /^void grant: root grant not issued by trust-root$/));
  const fakeRoot = G(NODE, { capId: "cap-root3", parentCapId: null, issuer: "trust-root", toAgent: "mallory", resource: "*", scopes: ["read", "write", "deploy"] }, A.mallory.priv);
  const a = makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", fakeRoot]]), P);
  check("A11b", "a second 'trust-root' GRANT not signed by the trust-root key -> ignored", all(denied(a.authorize("cap-root3", "anything", "deploy", "mallory"), /^no such capability$/), a.warnings.some((w) => /GRANT @7 ignored: issuer signature invalid/.test(w)) || fmt(a.warnings)));
  const trChild = G(NODE, { capId: "cap-trchild", parentCapId: "cap-root", issuer: "trust-root", toAgent: "mallory", resource: "mesh/x", scopes: ["read"] }, trustRoot.priv);
  check("A11c", "the trust root cannot issue a non-root (child) grant -> void", denied(makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", trChild]]), P).authorize("cap-trchild", "mesh/x", "read", "mallory"), /^void grant: non-root grant issued by trust-root$/));
  check("A11d", "append policy refuses the agent-issued root grant", throwsWith(() => node.append("GRANT", selfRoot), /append policy: GRANT cap-root2 @7 void: root grant not issued by trust-root/));
  check("A11e", "control: the genuine trust-root root grant authorizes its holder", allowed(az.authorize("cap-root", "mesh/anything", "deploy", "orchestrator")));
}

// ---------------- A12 rollback / freshness (R1) ----------------
{
  const pre = { entries: LOG.slice(0, 4), anchors: [anchor1] }; // authentic prefix ending at anchor1, BEFORE the REVOKE of cap-deploy
  const PK = { ...P, knownHead: PR.knownHead };                  // verifier that has seen head @6 (minEpoch still 1)
  const PM = { ...P, minEpoch: 2 };                              // verifier that only knows epoch 2 exists
  check("A12a", "rollback to the anchored prefix is rejected once the verifier ratcheted knownHead", rejected(verifyLog(pre.entries, pre.anchors, PK), /^rollback: 4 entries, verifier has seen 6$/));
  check("A12b", "...and when only the epoch floor advanced (minEpoch 2)", rejected(verifyLog(pre.entries, pre.anchors, PM), /^stale: last anchor is epoch 1, verifier requires at least epoch 2$/));
  check("A12c", "...and by the fully ratcheted verifier (the epoch floor is checked before knownHead, so the reason is deterministic)", rejected(verifyLog(pre.entries, pre.anchors, PR), /^stale: last anchor is epoch 1, verifier requires at least epoch 2$/));
  const rPre = verifyLog(pre.entries, pre.anchors, P);
  check("A12d", "RESIDUAL (documented, not a defect): a never-ratcheted verifier accepts the authentic prefix, in which cap-deploy is not yet revoked", all(accepted(rPre), rPre.pendingRotation === true || "pendingRotation", allowed(makeAuthorizer(pre.entries, P).authorize("cap-deploy", "mesh/zoneA/deploy", "deploy", "deployer"))));
  check("A12e", "fork at the known head (same length, different entry @6) -> fork", rejected(verifyLog(fork6, [anchor1, allFork6], PK), /^fork: entry @6 differs from the head the verifier has seen$/));
  check("A12f", "model boundary: the same forged branch passes a stateless verifier under FULL key compromise (A16 attributes it)", accepted(verifyLog(fork6, [anchor1, allFork6], P)));
  check("A12g", "control: the honest log passes the knownHead-only and minEpoch-only verifiers", all(accepted(verifyLog(LOG, ANCHORS, PK)), accepted(verifyLog(LOG, ANCHORS, PM))));
}

// ---------------- A13 prefix / tail / empty inputs ----------------
check("A13a", "one entry past the last anchor -> tail not PQ-anchored", rejected(verifyLog(LOG.slice(0, 5), [anchor1], P), /^tail not PQ-anchored: 1 past last anchor$/));
check("A13b", "empty log rejected", rejected(verifyLog([], ANCHORS, P), /^no entries$/));
check("A13c", "empty anchors rejected", rejected(verifyLog(LOG, [], P), /^no anchors$/));
check("A13d", "anchor pointing past the supplied entries -> not bound", rejected(verifyLog(LOG.slice(0, 3), [anchor1], P), /^anchor not bound to entry @4$/));
check("A13e", "non-array inputs never throw", all(rejected(verifyLog(null, undefined, P), /^no entries$/), rejected(verifyLog(LOG, "x", P), /^no anchors$/)));
check("A13f", "control: a prefix ending exactly at an anchor is complete for a stateless verifier", accepted(verifyLog(LOG.slice(0, 4), [anchor1], P)));

// ---------------- A14 base64 malleability (R12) ----------------
{
  const B64A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  // Flip the lowest bit of the last data character: with >=1 '=' that bit is a padding bit, so a lenient decoder yields the same bytes.
  const padFlip = (s) => { const pads = (s.match(/=+$/) || [""])[0].length; if (!pads) return null; const i = s.length - pads - 1; return s.slice(0, i) + B64A[B64A.indexOf(s[i]) ^ 1] + s.slice(i + 1); };
  const spaced = (s) => s.slice(0, 8) + "\n" + s.slice(8);
  const sameBytesLenient = (a, c) => a !== c && Buffer.from(a, "base64").equals(Buffer.from(c, "base64")) || "premise: lenient decode differs";
  const e = LOG.map((x) => ({ ...x })); e[0].edSig = padFlip(LOG[0].edSig);
  check("A14a", "entry edSig with a flipped padding bit (same bytes to a lenient decoder) -> rejected", all(sameBytesLenient(e[0].edSig, LOG[0].edSig), rejected(verifyLog(e, ANCHORS, P), /^ed sig bad @1$/)));
  const ws = anchor2.witnessSigs;
  const two = { ...anchor2, witnessSigs: [ws[0], { ...ws[1], sigB64: spaced(ws[1].sigB64) }] };
  check("A14b", "witness signature containing whitespace does not count toward the quorum", all(sameBytesLenient(two.witnessSigs[1].sigB64, ws[1].sigB64), rejected(verifyAnchor(two, P12), /^witness quorum 1\/2$/)));
  check("A14c", "control: the two canonical witness signatures reach the quorum", accepted(verifyAnchor({ ...anchor2, witnessSigs: [ws[0], ws[1]] }, P12)));
  check("A14d", "pinned node key with a flipped padding bit -> pins rejected", rejected(verifyPins({ ...P, nodeEdPub: padFlip(P.nodeEdPub) }), /^pins: bad nodeEdPub$/));
  check("A14e", "pinned epoch key with a flipped padding bit -> pins rejected", rejected(verifyPins({ ...P, epochPubs: { "1": padFlip(ep1.pubB64) } }), /^pins: epochPubs keys must be exactly/));
  check("A14f", "pinned witness key with whitespace -> pins rejected", rejected(verifyPins({ ...P, witnessPubs: { ...witnessPubs, w1: spaced(w1.pubB64) } }), /^pins: bad witness ids\/keys$/));
  check("A14g", "...and verifyLog refuses the whole log under such pins", rejected(verifyLog(LOG, ANCHORS, { ...P, nodeEdPub: padFlip(P.nodeEdPub) }), /^pins: bad nodeEdPub$/));
  const c = JSON.parse(anchor1.cstr);
  check("A14h", "committing object carrying a non-canonical edPub -> rejected before any signature check", rejected(verifyAnchor({ ...anchor1, cstr: jcs({ ...c, edPub: padFlip(c.edPub) }) }, P12), /^bad edPub$/));
  // Small-order Ed25519 public keys: under cofactored verification the all-zero signature passes for ~1/4 of messages
  // when the PUBLIC key has small order, so a principal pinned to such a key could be impersonated with no secret at all.
  const identityPt = b64(Buffer.from([1, ...new Array(31).fill(0)])); // y = 1: the identity point (order 1)
  const order4Pt = b64(Buffer.alloc(32));                              // y = 0: an order-4 point
  check("A14j", "small-order Ed25519 public keys are not accepted as principals (identity point, order-4 point)", all(!isEdPub(identityPt) && !isEdPub(order4Pt) || "isEdPub accepted a small-order point", rejected(verifyPins({ ...P, agentPubs: { ...agentPubs, mallory: identityPt } }), /^pins: bad agentPubs$/), rejected(verifyPins({ ...P, trustRootPub: order4Pt }), /^pins: bad trustRootPub$/)));
  check("A14k", "control: genuine Ed25519 keys pass the same point check", isEdPub(P.nodeEdPub) && isEdPub(trustRoot.pubB64) && Object.values(agentPubs).every(isEdPub) || "a real key was rejected");
  check("A14l", "control: canonical pins and anchor verify", all(accepted(verifyPins(P)), accepted(verifyAnchor(anchor1, P12))));
}

// ---------------- A15 epoch rules: rotation commitments (R6, R18; the design-review attack) ----------------
{
  const R = makeNode("review", RUN), RID = "review";
  const pinsR = mkPins(RID, R.ed.pubB64, { "1": ep1.pubB64 });
  R.append("CLAIM", { claimId: "r1" }); R.append("CLAIM", { claimId: "r2" });
  const a1 = makeAnchor(R, { epoch: 1, epochKp: ep1, witnesses, k: K });                 // epoch 1 @2, NOT closing
  R.append("CLAIM", { claimId: "r3" }); R.append("CLAIM", { claimId: "r4" });
  const a2 = makeAnchor(R, { epoch: 1, epochKp: ep1, witnesses, k: K, rotateTo: ep2 }); // epoch 1 @4, closes epoch 1
  R.append("CLAIM", { claimId: "r5" });
  const H = R.entries.slice();
  check("A15a", "witnesses refuse a same-epoch anchor after the closing anchor (makeAnchor fails its quorum)", throwsWith(() => makeAnchor(R, { epoch: 1, epochKp: ep1, witnesses, k: K }), /quorum not reached \(0\/2\).*closed by a rotation commitment/));
  R.anchors.pop(); // the refused anchor was recorded first (never abandon an anchor a witness may have signed); nobody signed this one
  const same = insiderAnchor(R, { seq: 5, epoch: 1, epochKp: ep1, prevAnchorHash: anchorHash(a2.cstr), log: H, rogueWitnesses: witnesses });
  const skip = insiderAnchor(R, { seq: 5, epoch: 3, epochKp: ep3, prevAnchorHash: anchorHash(a2.cstr), log: H, rogueWitnesses: witnesses });
  const wrongKey = insiderAnchor(R, { seq: 5, epoch: 2, epochKp: ep3, prevAnchorHash: anchorHash(a2.cstr), log: H, rogueWitnesses: witnesses });
  const good = insiderAnchor(R, { seq: 5, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(a2.cstr), log: H, rogueWitnesses: witnesses });
  const wSame = w1.cosign(req(same), H.slice(4), []), wSkip = w1.cosign(req(skip), H.slice(4), []), wKey = w1.cosign(req(wrongKey), H.slice(4), []);
  check("A15b", "witness refuses: same epoch after the closing anchor", wSame.ok === false && /epoch 1 is closed by a rotation commitment; expected epoch 2/.test(wSame.why) || fmt(wSame));
  check("A15c", "witness refuses: epoch skip (3 after 1)", wSkip.ok === false && /epoch 3 after epoch 1 \(skipped or decreased\)/.test(wSkip.why) || fmt(wSkip));
  check("A15d", "witness refuses: epoch-2 key that does not match the commitment it recorded", wKey.ok === false && /epoch 2 key does not match the rotation commitment/.test(wKey.why) || fmt(wKey));
  const a3 = makeAnchor(R, { epoch: 2, epochKp: ep2, witnesses, k: K });                 // epoch 2 @5: honest rotation
  const HA = [a1, a2, a3], rr = verifyLog(H, HA, pinsR);
  check("A15e", "control: honest rotation accepted (commitment in a2, committed key in a3); all 3 witnesses cosigned", all(accepted(rr), rr.epoch === 2 && rr.pendingRotation === false && a3.witnessSigs.length === 3 || fmt(rr)));
  const fork4 = forkOf(R, H, 2, [["CLAIM", { claimId: "x3" }], ["CLAIM", { claimId: "x4" }]]);
  const branch = insiderAnchor(R, { seq: 4, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(a1.cstr), log: fork4, rogueWitnesses: witnesses });
  check("A15f", "REVIEW ATTACK: epoch-2 branch from a NON-closing epoch-1 anchor -> rejected", rejected(verifyLog(fork4, [a1, branch], pinsR), /^anchor bad: epoch 2 started without a rotation commitment$/));
  check("A15g", "same-epoch anchor after a closing anchor -> rejected", rejected(verifyLog(H, [a1, a2, same], pinsR), /^anchor bad: epoch 1 is closed by a rotation commitment; expected epoch 2$/));
  check("A15h", "epoch skip -> rejected", rejected(verifyLog(H, [a1, a2, skip], pinsR), /^anchor bad: epoch 3 after epoch 1 \(skipped or decreased\)$/));
  check("A15i", "rotation to a key that does not match the commitment -> rejected", rejected(verifyLog(H, [a1, a2, wrongKey], pinsR), /^anchor bad: epoch 2 key does not match the rotation commitment$/));
  check("A15j", "committed key that contradicts a pinned epoch-2 key -> rejected", rejected(verifyLog(H, HA, mkPins(RID, R.ed.pubB64, { "1": ep1.pubB64, "2": ep3.pubB64 })), /^anchor bad: epoch 2 key does not match pin$/));
  check("A15k", "control: the insider toolkit's rule-abiding epoch-2 anchor is accepted (so A15f-i fail on the epoch rules alone)", accepted(verifyLog(H, [a1, a2, good], pinsR)));
  check("A15l", "first anchor dropped from a same-epoch chain -> anchor chain break", rejected(verifyLog(H.slice(0, 4), [a2], pinsR), /^anchor bad: anchor chain break$/));
  check("A15m", "epoch-2 anchor alone (chain and commitment removed) -> rejected", rejected(verifyLog(H, [a3], mkPins(RID, R.ed.pubB64, { "1": ep1.pubB64, "2": ep2.pubB64 })), /^anchor bad: epoch 2 started without a rotation commitment$/));
  // Rotating "forward" to a key the log already used would void the erasure bound of the old epoch.
  R.append("CLAIM", { claimId: "r6" });
  const H6 = R.entries.slice();
  const selfCommit = insiderAnchor(R, { seq: 6, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(a3.cstr), next: nextEpochKeyHash(ep2.pubB64), log: H6, rogueWitnesses: witnesses });
  const backCommit = insiderAnchor(R, { seq: 6, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(a3.cstr), next: nextEpochKeyHash(ep1.pubB64), log: H6, rogueWitnesses: witnesses });
  const freshCommit = insiderAnchor(R, { seq: 6, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(a3.cstr), next: nextEpochKeyHash(ep3.pubB64), log: H6, rogueWitnesses: witnesses });
  check("A15n", "rotation commitment to the CURRENT epoch key -> rejected", rejected(verifyLog(H6, [...HA, selfCommit], pinsR), /^anchor bad: rotation commitment to a key this log already used$/));
  check("A15o", "rotation commitment back to the (erased) epoch-1 key -> rejected: the verifier remembers every key the log used", rejected(verifyLog(H6, [...HA, backCommit], pinsR), /^anchor bad: rotation commitment to a key this log already used$/));
  const wSelf = w1.cosign(req(selfCommit), H6.slice(5), []);
  check("A15p", "witness refuses a commitment to its current key", wSelf.ok === false && /rotation commitment to a key this log already used/.test(wSelf.why) || fmt(wSelf));
  const rf = verifyLog(H6, [...HA, freshCommit], pinsR);
  check("A15q", "control: a commitment to a fresh key is accepted and leaves the rotation pending", all(accepted(rf), rf.pendingRotation === true || "rotation not pending"));
}

// ---------------- A16 insider forks: attribution and its soundness (R4, R5, R7, R8) ----------------
{
  const d1 = detectEquivocation([...ANCHORS, coordOnly6], P);
  check("A16a", "same-seq fork signed only by the coordinator -> exactly one fork, kind coordinator, seq 6", d1.fork === true && d1.forks.length === 1 && d1.forks[0].kind === "coordinator" && d1.forks[0].seq === 6 && /same seq, different heads/.test(d1.forks[0].reason) || fmt(d1.forks));
  const d2 = detectEquivocation([...ANCHORS, w2Fork6], P);
  check("A16b", "fork carrying one rogue witness signature -> that witness is attributed too; the others are not", d2.forks.some((f) => f.kind === "witness" && f.witnessId === "w2") && d2.forks.some((f) => f.kind === "coordinator") && !d2.forks.some((f) => f.kind === "witness" && f.witnessId !== "w2") || fmt(d2.forks));
  const untrusted = insiderAnchor(node, { seq: 6, epoch: 2, epochKp: ep3, prevAnchorHash: anchorHash(anchor1.cstr), log: fork6, rogueWitnesses: witnesses });
  check("A16c", "an anchor under a key the coordinator never committed to accuses nobody (not node-signed under a trusted key)", detectEquivocation([...ANCHORS, untrusted], P).fork === false || "false accusation");
  const edOnly = { ...coordOnly6, nodeMldsaSig: mldsaSign(ep3.sk, TAG.anchorNode + coordOnly6.cstr) }; // Ed key only; PQ signature by the wrong key
  check("A16d", "an anchor with an invalid PQ node signature accuses nobody, even with the Ed signature valid", detectEquivocation([...ANCHORS, edOnly], P).fork === false || "false accusation");
  const d5 = detectEquivocation([anchor1, anchor2, cross7], P);
  check("A16e", "cross-seq fork (6 vs 7) with the anchor chain supplied -> attributed via prevAnchorHash", d5.fork === true && d5.forks.some((f) => f.kind === "coordinator" && f.seqs[0] === 6 && f.seqs[1] === 7 && /anchor chain behind seq 7 does not include the attested anchor @6/.test(f.reason)) || fmt(d5.forks));
  const d6 = detectEquivocation([anchor2, cross7], P12, [LOG, fork7]);
  check("A16f", "cross-seq fork with the fork's intact history supplied -> attributed via the hash chain", d6.fork === true && d6.forks.some((f) => /history behind head @7 does not contain the attested head @6/.test(f.reason)) || fmt(d6.forks));
  check("A16g", "cross-seq pair with a missing chain link and no history -> NO verdict (the detector never guesses)", detectEquivocation([anchor2, cross7], P12).fork === false || "guessed");
  const n2 = makeNode("n2", RUN); for (const id of ["x1", "x2", "x3", "x4"]) n2.append("CLAIM", { claimId: id });
  const epN2 = mldsaKeypair(), n2a = makeAnchor(n2, { epoch: 1, epochKp: epN2, witnesses, k: K }); // seq 4: same seq as anchor1, same witnesses (the F16 shape)
  check("A16h", "a second honest node anchored at the same seq by the same witnesses accuses nobody (false attribution, F16)", all(n2a.witnessSigs.length === 3 || "n2 quorum", detectEquivocation([...ANCHORS, n2a], P, [LOG, n2.entries]).fork === false || "accused under P", detectEquivocation([...ANCHORS, n2a], mkPins("n2", n2.ed.pubB64, { "1": epN2.pubB64 }), [LOG, n2.entries]).fork === false || "accused under n2 pins"));
  const refusal = w1.cosign(req(coordOnly6), [], []);
  check("A16i", "control: honest chain -> no fork; an honest witness refuses the same-seq fork", all(detectEquivocation(ANCHORS, P, [LOG]).fork === false || "false fork", refusal.ok === false && /seq does not advance/.test(refusal.why) || fmt(refusal)));
}

// ---------------- A17 pins invariants (R4, R20) ----------------
check("A17a", "2k > n violated (k=1, n=3) -> pins rejected", rejected(verifyPins({ ...P, k: 1 }), /^pins: quorum intersection violated \(2k=2 <= n=3\)$/));
check("A17b", "...and verifyLog refuses the whole log under such pins", rejected(verifyLog(LOG, ANCHORS, { ...P, k: 1 }), /^pins: quorum intersection violated/));
check("A17c", "k > n -> pins rejected", rejected(verifyPins({ ...P, k: 4 }), /^pins: bad k$/));
check("A17d", "duplicate witness keys under different ids -> rejected", rejected(verifyPins({ ...P, witnessPubs: { w1: w1.pubB64, w2: w1.pubB64, w3: w3.pubB64 } }), /^pins: duplicate witness keys$/));
check("A17e", "witness key equal to an epoch key -> rejected", rejected(verifyPins({ ...P, witnessPubs: { ...witnessPubs, w3: ep1.pubB64 } }), /^pins: witness key equals an epoch key$/));
check("A17f", "agent key equal to the trust root -> rejected", rejected(verifyPins({ ...P, agentPubs: { ...agentPubs, mallory: trustRoot.pubB64 } }), /^pins: agent keys must be distinct and differ from the trust root$/));
check("A17g", "two agents sharing a key -> rejected", rejected(verifyPins({ ...P, agentPubs: { ...agentPubs, mallory: agentPubs["worker-1"] } }), /^pins: agent keys must be distinct/));
check("A17h", "agent id 'trust-root' in agentPubs -> rejected", rejected(verifyPins({ ...P, agentPubs: { ...agentPubs, "trust-root": outsider.pubB64 } }), /^pins: bad agentPubs$/));
check("A17i", "duplicate epoch keys -> rejected", rejected(verifyPins({ ...P, epochPubs: { "1": ep1.pubB64, "2": ep1.pubB64 } }), /^pins: duplicate epoch keys$/));
check("A17j", "epoch keys not numbered exactly 1..N -> rejected", rejected(verifyPins({ ...P, epochPubs: { "1": ep1.pubB64, "3": ep2.pubB64 } }), /^pins: epochPubs keys must be exactly/));
check("A17k", "extra member (the draft's currentEpoch) -> rejected: closed schema, src wins over the first-draft design", rejected(verifyPins({ ...P, currentEpoch: 1 }), /^pins: schema\/version$/));
check("A17l", "control: the honest pins (k=2, n=3, distinct keys) are accepted", all(accepted(verifyPins(P)), accepted(verifyPins(P12)), accepted(verifyPins(PR))));

// ---------------- A18 resources: segment matching (R2) ----------------
{
  const L = makeNode("lab-res", RUN), LID = "lab-res"; // no append policy: the bad GRANTs must reach the authorizer
  const PL = mkPins(LID, L.ed.pubB64, { "1": ep1.pubB64 });
  L.append("GRANT", G(LID, { capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "write"] }, trustRoot.priv));
  L.append("GRANT", G(LID, { capId: "cap-team1", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker-1", resource: "org/team1", scopes: ["read"] }, A.orchestrator.priv));
  L.append("GRANT", G(LID, { capId: "cap-sibling", parentCapId: "cap-team1", issuer: "worker-1", toAgent: "worker-2", resource: "org/team10", scopes: ["read"] }, A["worker-1"].priv));
  const badRes = [["cap-starchild", "*"], ["cap-dotdot", "org/team1/../team2"], ["cap-slash", "org/team1/"]]; // malformed on purpose: hand-built, correctly signed by the issuer
  for (const [capId, resource] of badRes) L.append("GRANT", rawGrant(LID, { capId, parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker-2", resource, scopes: ["read"] }, A.orchestrator.priv));
  const a = makeAuthorizer(L.entries, PL);
  check("A18a", "team1 grant does not cover team10 (segment boundary, not string prefix)", denied(a.authorize("cap-team1", "org/team10", "read", "worker-1"), /^out of scope$/));
  check("A18b", "control: team1 grant covers org/team1 and org/team1/docs/readme.md", all(allowed(a.authorize("cap-team1", "org/team1", "read", "worker-1")), allowed(a.authorize("cap-team1", "org/team1/docs/readme.md", "read", "worker-1"))));
  check("A18c", "'..' in a query -> bad resource", denied(a.authorize("cap-team1", "org/team1/../team10", "read", "worker-1"), /^bad resource$/));
  check("A18d", "'./' in a query -> bad resource", all(denied(a.authorize("cap-team1", "./org/team1", "read", "worker-1"), /^bad resource$/), denied(a.authorize("cap-team1", "org/./team1", "read", "worker-1"), /^bad resource$/)));
  check("A18e", "trailing slash, empty segment, leading slash, backslash, empty string -> bad resource", all(...["org/team1/", "org//team1", "/org/team1", "org\\team1", ""].map((r) => denied(a.authorize("cap-team1", r, "read", "worker-1"), /^bad resource$/))));
  check("A18f", "'*' as a query resource -> bad resource", denied(a.authorize("cap-root", "*", "read", "orchestrator"), /^bad resource$/));
  check("A18g", "child GRANT to a sibling resource (team10 under team1) -> void: resource escalation", denied(a.authorize("cap-sibling", "org/team10", "read", "worker-2"), /^void grant: resource escalation$/));
  check("A18h", "child GRANT with '*' -> ignored (the wildcard is for the root grant only)", all(denied(a.authorize("cap-starchild", "org/x", "read", "worker-2"), /^no such capability$/), a.warnings.some((w) => /GRANT @4 ignored: bad resource/.test(w)) || fmt(a.warnings)));
  check("A18i", "GRANTs with '..' or a trailing slash in the resource -> ignored", a.warnings.some((w) => /GRANT @5 ignored: bad resource/.test(w)) && a.warnings.some((w) => /GRANT @6 ignored: bad resource/.test(w)) || fmt(a.warnings));
  check("A18j", "control: the root grant with '*' authorizes any well-formed resource for its holder", allowed(a.authorize("cap-root", "org/team10/secret", "write", "orchestrator")));
  check("A18k", "the honest builder refuses to even construct those GRANTs (builders fail loudly, verifiers ignore)", all(...badRes.map(([capId, resource]) => throwsWith(() => G(LID, { capId, parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker-2", resource, scopes: ["read"] }, A.orchestrator.priv), /^makeGrant: bad resource$/))));
}

// ---------------- A19 chain rules: transitive revocation, escalation, duplicate capId, depth (R3, R19) ----------------
{
  const L = makeNode("lab-chain", RUN), LID = "lab-chain";
  const PL = mkPins(LID, L.ed.pubB64, { "1": ep1.pubB64 });
  L.append("GRANT", G(LID, { capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "mesh", scopes: ["read", "write"] }, trustRoot.priv));
  L.append("GRANT", G(LID, { capId: "cap-child", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker-1", resource: "mesh/a", scopes: ["read", "write"] }, A.orchestrator.priv));
  L.append("GRANT", G(LID, { capId: "cap-grand", parentCapId: "cap-child", issuer: "worker-1", toAgent: "worker-2", resource: "mesh/a/b", scopes: ["read"] }, A["worker-1"].priv));
  L.append("GRANT", G(LID, { capId: "cap-scope", parentCapId: "cap-grand", issuer: "worker-2", toAgent: "mallory", resource: "mesh/a/b", scopes: ["write"] }, A["worker-2"].priv));   // scope escalation
  L.append("GRANT", G(LID, { capId: "cap-res", parentCapId: "cap-grand", issuer: "worker-2", toAgent: "mallory", resource: "mesh/a/c", scopes: ["read"] }, A["worker-2"].priv));     // resource escalation
  L.append("GRANT", G(LID, { capId: "cap-dup", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker-1", resource: "mesh/d", scopes: ["read"] }, A.orchestrator.priv));
  L.append("GRANT", G(LID, { capId: "cap-dup", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "mallory", resource: "mesh/d", scopes: ["read"] }, A.orchestrator.priv));    // duplicate capId
  L.append("GRANT", G(LID, { capId: "cap-under-dup", parentCapId: "cap-dup", issuer: "worker-1", toAgent: "worker-2", resource: "mesh/d/x", scopes: ["read"] }, A["worker-1"].priv)); // parent void
  L.append("GRANT", G(LID, { capId: "cap-orphan", parentCapId: "cap-later", issuer: "orchestrator", toAgent: "worker-1", resource: "mesh/e", scopes: ["read"] }, A.orchestrator.priv)); // parent missing
  const before = makeAuthorizer(L.entries, PL);
  check("A19a", "control: root, child and grandchild all authorize before any REVOKE", all(allowed(before.authorize("cap-root", "mesh/x", "write", "orchestrator")), allowed(before.authorize("cap-child", "mesh/a/x", "write", "worker-1")), allowed(before.authorize("cap-grand", "mesh/a/b/x", "read", "worker-2"))));
  check("A19b", "scope escalation at hop 3 -> void", denied(before.authorize("cap-scope", "mesh/a/b", "write", "mallory"), /^void grant: scope escalation$/));
  check("A19c", "resource escalation at hop 3 -> void", denied(before.authorize("cap-res", "mesh/a/c", "read", "mallory"), /^void grant: resource escalation$/));
  check("A19d", "duplicate capId voids BOTH signed GRANTs (neither holder is authorized)", all(denied(before.authorize("cap-dup", "mesh/d", "read", "worker-1"), /^void grant: duplicate capId$/), denied(before.authorize("cap-dup", "mesh/d", "read", "mallory"), /^void grant: duplicate capId$/), before.warnings.filter((w) => /GRANT cap-dup @\d+ void: duplicate capId/.test(w)).length === 2 || fmt(before.warnings)));
  check("A19e", "child of a void parent is void", denied(before.authorize("cap-under-dup", "mesh/d/x", "read", "worker-2"), /^void grant: parent void$/));
  check("A19f", "parent missing from the log -> void", denied(before.authorize("cap-orphan", "mesh/e", "read", "worker-1"), /^void grant: parent missing or later in log$/));
  const childRevoke = L.append("REVOKE", RV(LID, { capId: "cap-child", revoker: "orchestrator" }, A.orchestrator.priv));
  const mid = makeAuthorizer(L.entries, PL);
  check("A19g", "REVOKE of the middle hop kills the grandchild (reason names the ancestor); the root stays", all(denied(mid.authorize("cap-grand", "mesh/a/b/x", "read", "worker-2"), /^revoked: cap-child$/), denied(mid.authorize("cap-child", "mesh/a/x", "write", "worker-1"), /^revoked: cap-child$/), allowed(mid.authorize("cap-root", "mesh/x", "write", "orchestrator"))));
  L.append("REVOKE", RV(LID, { capId: "cap-root", revoker: "trust-root" }, trustRoot.priv));
  const top = makeAuthorizer(L.entries, PL);
  // The root-only view leaves the cap-child REVOKE out, so depth-2 propagation of the ROOT revoke is what is exercised
  // (with both REVOKEs present the child and grandchild would already be denied "revoked: cap-child").
  const rootOnly = makeAuthorizer(L.entries.filter((e) => e !== childRevoke), PL);
  check("A19h", "REVOKE of the root kills every hop (each hop is checked, down to depth 2, with no other REVOKE in play)", all(denied(top.authorize("cap-root", "mesh/x", "write", "orchestrator"), /^revoked: cap-root$/), denied(rootOnly.authorize("cap-child", "mesh/a/x", "write", "worker-1"), /^revoked: cap-root$/), denied(rootOnly.authorize("cap-grand", "mesh/a/b/x", "read", "worker-2"), /^revoked: cap-root$/), denied(top.authorize("cap-grand", "mesh/a/b/x", "read", "worker-2"), /^revoked: cap-(root|child)$/)));
  check("A19i", "both REVOKEs are attributed (issuer of the cap; trust root)", !top.warnings.some((w) => /REVOKE .* unattributed/.test(w)) || fmt(top.warnings));
  const D = makeNode("lab-depth", RUN), DID = "lab-depth";
  D.append("GRANT", G(DID, { capId: "d0", parentCapId: null, issuer: "trust-root", toAgent: "self", resource: "mesh", scopes: ["read"] }, trustRoot.priv));
  for (let i = 1; i <= 33; i++) D.append("GRANT", G(DID, { capId: `d${i}`, parentCapId: `d${i - 1}`, issuer: "self", toAgent: "self", resource: "mesh", scopes: ["read"] }, A.self.priv));
  const ad = makeAuthorizer(D.entries, mkPins(DID, D.ed.pubB64, { "1": ep1.pubB64 }));
  check("A19j", "delegation depth 32 authorizes (chain of 33 caps); depth 33 is void: delegation too deep", all(allowed(ad.authorize("d32", "mesh", "read", "self")), ad.authorize("d32", "mesh", "read", "self").chain.length === 33 || "chain length", denied(ad.authorize("d33", "mesh", "read", "self"), /^void grant: delegation too deep$/)));
}

// ---------------- A20 forged / unsigned / malformed GRANTs are ignored and never poison a real capId ----------------
{
  const unsigned = { grantJson: jcs({ v: 2, run: RUN, nodeId: NODE, capId: "cap-worker", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "mallory", resource: "mesh/zoneA", scopes: ["read", "write"] }), issuerSig: "" };
  const a = makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", forgedRoot], ["GRANT", unsigned], ["GRANT", { capId: "cap-root" }]]), P);
  check("A20a", "forged GRANT reusing the real capId 'cap-root' -> ignored; the real cap-root still authorizes (no duplicate-capId poisoning)", all(allowed(a.authorize("cap-root", "mesh/x", "deploy", "orchestrator")), a.warnings.some((w) => /GRANT @7 ignored: issuer signature invalid/.test(w)) || fmt(a.warnings), !a.voided.has("cap-root") || "cap-root voided"));
  check("A20b", "unsigned GRANT reusing 'cap-worker' -> ignored; cap-worker still authorizes its real holder", all(allowed(a.authorize("cap-worker", "mesh/zoneA/f", "read", "worker-1")), a.warnings.some((w) => /GRANT @8 ignored: issuer signature invalid/.test(w)) || fmt(a.warnings)));
  check("A20c", "v0.1-shaped GRANT body (no grantJson/issuerSig) -> ignored as malformed", a.warnings.some((w) => /GRANT @9 ignored: body is not \{grantJson, issuerSig\}/.test(w)) || fmt(a.warnings));
  check("A20d", "the forged grantee gets nothing", denied(a.authorize("cap-root", "mesh/x", "deploy", "mallory"), /^caller is not the holder$/));
  check("A20e", "append policy refuses the forged GRANT at the node", throwsWith(() => node.append("GRANT", forgedRoot), /append policy: GRANT @7 ignored: issuer signature invalid/));
  check("A20f", "control: the genuine signed GRANTs authorize", all(allowed(az.authorize("cap-root", "mesh/x", "deploy", "orchestrator")), allowed(az.authorize("cap-worker", "mesh/zoneA/f", "read", "worker-1"))));
}

// ---------------- A21 caller binding, signed requests, cross-log replay (R15) ----------------
{
  check("A21a", "non-holder caller denied", denied(az.authorize("cap-worker", "mesh/zoneA/file.txt", "write", "worker-2"), /^caller is not the holder$/));
  check("A21b", "'trust-root' as caller is never a holder", denied(az.authorize("cap-root", "mesh/x", "read", "trust-root"), /^bad scope\/caller$/));
  const mk = (over, priv, nonce) => makeAuthzRequest({ run: RUN, nodeId: NODE, capId: "cap-worker", resource: "mesh/zoneA/file.txt", scope: "write", caller: "worker-1", headSeq: 6, headHash: LOG[5].hashHex, ...over }, priv ?? A["worker-1"].priv, nonce);
  const azS = makeAuthorizer(LOG, P, { replayCache: new Set() });
  const r1 = mk({}, null, NONCE(2));
  check("A21c", "control: fresh signed request by the holder allowed", allowed(azS.authorizeSigned(r1.requestJson, r1.sigB64)));
  check("A21d", "replayed request (same caller, same nonce) denied", denied(azS.authorizeSigned(r1.requestJson, r1.sigB64), /^replayed request$/));
  const r2 = mk({ headHash: "00".repeat(32) }, null, NONCE(3));
  check("A21e", "request bound to a head that is not a prefix of this log denied", denied(azS.authorizeSigned(r2.requestJson, r2.sigB64), /^request head is not a prefix of this log$/));
  const r3 = mk({ headSeq: 7 }, null, NONCE(4));
  check("A21f", "request bound to a head beyond this log denied", denied(azS.authorizeSigned(r3.requestJson, r3.sigB64), /^request head is not a prefix of this log$/));
  const r4 = rawAuthz({ capId: "cap-worker", resource: "mesh/zoneA/file.txt", scope: "write", caller: "worker-1", nonce: b64(Buffer.alloc(8, 9)), headSeq: 6, headHash: LOG[5].hashHex }, A["worker-1"].priv);
  check("A21g", "nonce shorter than 16 bytes denied (hand-built request; the honest builder refuses to make one)", all(denied(azS.authorizeSigned(r4.requestJson, r4.sigB64), /^bad nonce$/), throwsWith(() => mk({}, null, b64(Buffer.alloc(8, 9))), /nonce must be strict base64 of >= 16 bytes/)));
  check("A21h", "no replayCache configured -> every signed request denied (fail closed)", denied(makeAuthorizer(LOG, P).authorizeSigned(r1.requestJson, r1.sigB64), /^no replay cache configured$/));
  const r5 = mk({}, A.mallory.priv, NONCE(5));
  check("A21i", "request signed by another agent's key denied", denied(azS.authorizeSigned(r5.requestJson, r5.sigB64), /^request signature invalid$/));
  const r6 = mk({ caller: "ghost" }, outsider.priv, NONCE(6));
  check("A21j", "caller not in agentPubs denied", denied(azS.authorizeSigned(r6.requestJson, r6.sigB64), /^unknown caller$/));
  const r7 = mk({ run: "other-run" }, null, NONCE(7));
  check("A21k", "request bound to another log denied", denied(azS.authorizeSigned(r7.requestJson, r7.sigB64), /^request bound to another log$/));
  const r8 = mk({ caller: "worker-2" }, A["worker-2"].priv, NONCE(8));
  check("A21l", "validly signed request by a non-holder denied", denied(azS.authorizeSigned(r8.requestJson, r8.sigB64), /^caller is not the holder$/));
  const r9 = mk({ headSeq: 2, headHash: LOG[1].hashHex }, null, NONCE(9));
  check("A21m", "control: request bound to an older prefix of this log is allowed (authority only shrinks)", allowed(azS.authorizeSigned(r9.requestJson, r9.sigB64)));
  const other = makeNode("n3", RUN); // same trust root and agents, different node
  for (const e of LOG) if (e.type !== "CLAIM") other.append(e.type, JSON.parse(e.bodyJson));
  const azO = makeAuthorizer(other.entries, mkPins("n3", other.ed.pubB64, { "1": ep1.pubB64 }));
  check("A21n", "GRANT/REVOKE bodies replayed into another node's log are all ignored (bound to another log)", all(denied(azO.authorize("cap-worker", "mesh/zoneA/file.txt", "write", "worker-1"), /^no such capability$/), azO.warnings.length === 5 && azO.warnings.every((w) => /bound to another log/.test(w)) || fmt(azO.warnings)));
}

// ---------------- A22 CLAIM invariance: CLAIMs never change authority ----------------
{
  const claimGrant = G(NODE, { capId: "cap-claimed", parentCapId: null, issuer: "trust-root", toAgent: "mallory", resource: "*", scopes: ["read", "write", "deploy"] }, trustRoot.priv); // VALID signed grant body, appended as a CLAIM
  const claimRevoke = RV(NODE, { capId: "cap-worker", revoker: "orchestrator" }, A.orchestrator.priv);                                                                 // VALID signed revoke body, appended as a CLAIM
  const withClaims = forkOf(node, LOG, 6, [["CLAIM", { claimId: "c-a", text: "hello" }], ["CLAIM", claimGrant], ["CLAIM", claimRevoke], ["CLAIM", { capId: "cap-root" }], ["CLAIM", { claimId: "c-z", nested: { deep: [1, 2, 3] } }]]);
  const caps = ["cap-root", "cap-worker", "cap-deploy", "cap-worker2", "cap-claimed", "claim-telemetry", "nope"];
  const callers = ["orchestrator", "worker-1", "worker-2", "deployer", "mallory"];
  const queries = [["mesh/zoneA/file.txt", "write"], ["mesh/zoneB/x", "read"], ["mesh/zoneA/deploy", "deploy"], ["mesh", "read"]];
  const matrix = (entries) => { const a = makeAuthorizer(entries, P); const out = []; for (const c of caps) for (const u of callers) for (const [r, s] of queries) out.push(a.authorize(c, r, s, u)); return { json: JSON.stringify(out), warnings: a.warnings, allows: out.filter((x) => x.allow).length }; };
  const base = matrix(LOG), plus = matrix(withClaims), minus = matrix(LOG.filter((e) => e.type !== "CLAIM"));
  check("A22a", `${caps.length * callers.length * queries.length} authorize() results identical after adding 5 CLAIMs (incl. GRANT- and REVOKE-shaped signed bodies)`, base.json === plus.json && plus.warnings.length === 0 && base.allows > 0 && base.allows < caps.length * callers.length * queries.length || fmt({ allows: base.allows, warnings: plus.warnings }));
  check("A22b", "...and identical after deleting every CLAIM", base.json === minus.json || "differs");
  const a = makeAuthorizer(withClaims, P);
  check("A22c", "a GRANT-shaped CLAIM grants nothing; a REVOKE-shaped CLAIM revokes nothing", all(denied(a.authorize("cap-claimed", "mesh/x", "read", "mallory"), /^no such capability$/), allowed(a.authorize("cap-worker", "mesh/zoneA/f", "read", "worker-1"))));
  const b = makeAuthorizer(forkOf(node, LOG, 6, [["GRANT", claimGrant], ["REVOKE", claimRevoke]]), P);
  check("A22d", "control: the same bodies appended as GRANT / REVOKE do change authority", all(allowed(b.authorize("cap-claimed", "mesh/x", "read", "mallory")), denied(b.authorize("cap-worker", "mesh/zoneA/f", "read", "worker-1"), /^revoked: cap-worker$/)));
}

// ---------------- A23 seal: tag truncation, strip-and-re-sign, header tamper (R13, R14) ----------------
{
  const Rk = kemKeypair(), AAD = "ctx/telemetry";
  const env = seal(Rk.pubB64, "zoneA temp=71F", AAD);
  check("A23a", "control: seal/open round-trips with the caller-supplied AAD", open(Rk.secret, env, AAD).toString() === "zoneA temp=71F" || "plaintext differs");
  const tag = Buffer.from(env.tag, "base64");
  check("A23b", "truncated GCM tag (12 bytes) -> malformed envelope (tag length pinned to 16)", throwsWith(() => open(Rk.secret, { ...env, tag: b64(tag.subarray(0, 12)) }, AAD), /^malformed envelope$/));
  check("A23c", "4-byte tag -> malformed envelope", throwsWith(() => open(Rk.secret, { ...env, tag: b64(tag.subarray(0, 4)) }, AAD), /^malformed envelope$/));
  const flipped = Buffer.from(tag); flipped[15] ^= 1;
  check("A23d", "16-byte tag with one bit flipped -> authentication failure", throwsWith(() => open(Rk.secret, { ...env, tag: b64(flipped) }, AAD), /unable to authenticate/i));
  check("A23e", "ciphertext bit flip -> authentication failure", throwsWith(() => { const d = Buffer.from(env.data, "base64"); d[0] ^= 1; open(Rk.secret, { ...env, data: b64(d) }, AAD); }, /unable to authenticate/i));
  check("A23f", "header tamper (v / kem / aead) -> rejected before decapsulation", all(throwsWith(() => open(Rk.secret, { ...env, v: 1 }, AAD), /^unsupported header field v$/), throwsWith(() => open(Rk.secret, { ...env, kem: "x25519" }, AAD), /^unsupported header field kem$/), throwsWith(() => open(Rk.secret, { ...env, aead: "aes-128-gcm" }, AAD), /^unsupported header field aead$/)));
  check("A23g", "wrong AAD -> authentication failure (the AAD is caller context, never stored)", throwsWith(() => open(Rk.secret, env, "ctx/other"), /unable to authenticate/i));
  check("A23h", "AAD smuggled into the envelope -> malformed (closed schema)", throwsWith(() => open(Rk.secret, { ...env, aad: AAD }, AAD), /^malformed envelope$/));
  check("A23i", "wrong recipient key -> authentication failure", throwsWith(() => open(kemKeypair().secret, env, AAD), /unable to authenticate/i));
  const S = { id: "orchestrator", priv: A.orchestrator.priv }, Spub = { id: "orchestrator", pubB64: A.orchestrator.pubB64 };
  const envS = seal(Rk.pubB64, "signed payload", "ctx", { sender: S });
  check("A23j", "control: sender-signed envelope opens with the expected sender", open(Rk.secret, envS, "ctx", { expectedSender: Spub }).toString() === "signed payload" || "plaintext differs");
  const { senderSig: _drop, ...stripped } = envS;
  const reSigned = { ...stripped, senderId: "mallory" }; reSigned.senderSig = edSign(A.mallory.priv, SENDER_TAG + jcs(reSigned));
  check("A23k", "strip-and-re-sign as another sender: the signature verifies but decryption fails (sender bound into the key)", throwsWith(() => open(Rk.secret, reSigned, "ctx", { expectedSender: { id: "mallory", pubB64: A.mallory.pubB64 } }), /unable to authenticate/i));
  const { senderId: _i, senderSig: _s, ...unsignedCopy } = envS;
  check("A23l", "sender fields stripped entirely -> the unsigned open fails", throwsWith(() => open(Rk.secret, unsignedCopy, "ctx"), /unable to authenticate/i));
  check("A23m", "sender-signed envelope opened without expectedSender -> fail closed", throwsWith(() => open(Rk.secret, envS, "ctx"), /expectedSender is required/));
  check("A23n", "wrong expected sender id -> sender mismatch", throwsWith(() => open(Rk.secret, envS, "ctx", { expectedSender: { id: "mallory", pubB64: A.mallory.pubB64 } }), /^sender mismatch$/));
  check("A23o", "forged sender signature (right id, wrong key) -> sender signature invalid", throwsWith(() => open(Rk.secret, { ...stripped, senderSig: edSign(A.mallory.priv, SENDER_TAG + jcs(stripped)) }, "ctx", { expectedSender: Spub }), /^sender signature invalid$/));
  check("A23p", "expectedSender on an unsigned envelope -> fail closed", throwsWith(() => open(Rk.secret, env, AAD, { expectedSender: Spub }), /expected a sender-signed envelope/));
}

// ---------------- A24 witness squatting: TOFU off, origins configured (R-review L5-W1) ----------------
{
  const strict = makeWitness("strict", { tofu: false });
  const squatter = makeNode("victim", RUN); squatter.append("CLAIM", { claimId: "squat" }); // same (run, nodeId) strings, other keys
  const epS = mldsaKeypair();
  check("A24a", "a witness with TOFU off refuses the first sight of an unconfigured (run, nodeId)", throwsWith(() => makeAnchor(squatter, { epoch: 1, epochKp: epS, witnesses: [strict], k: 1 }), /quorum not reached \(0\/1\).*no configured trust for this \(run, nodeId\)/));
  const victim = makeNode("victim", RUN); victim.append("CLAIM", { claimId: "real" });
  const epV = mldsaKeypair();
  strict.trustOrigin(RUN, "victim", { edPub: victim.ed.pubB64, epoch1Pub: epV.pubB64 });
  squatter.anchors.length = 0; // drop the refused (recorded) anchor so the squatter can try again
  check("A24b", "after the origin is configured, the squatter's keys are refused", throwsWith(() => makeAnchor(squatter, { epoch: 1, epochKp: epS, witnesses: [strict], k: 1 }), /node key does not match configured trust/));
  const va = makeAnchor(victim, { epoch: 1, epochKp: epV, witnesses: [strict], k: 1 });
  check("A24c", "control: the configured honest node is cosigned on first sight", va.witnessSigs.length === 1 && va.witnessSigs[0].id === "strict" || fmt(va.witnessSigs));
  check("A24d", "trustOrigin refuses malformed keys", throwsWith(() => strict.trustOrigin(RUN, "victim", { edPub: "AAAA", epoch1Pub: epV.pubB64 }), /^trustOrigin: run, nodeId, edPub \(Ed25519\) and epoch1Pub \(ML-DSA-65\) required$/));
}

// ---------------- A25 builder hygiene: the append policy must not fail OPEN when the pins are invalid ----------------
{
  const badPins = { ...P, k: 1 }; // verifyPins rejects these (A17a)
  // DEFECT: makeNode accepts pins that verifyPins rejects and append() then enforces nothing: makeAuthorizer over invalid
  // pins emits no warnings, so the documented append policy ("a GRANT or REVOKE the authorizer would ignore, void or leave
  // unattributed is refused") silently passes every GRANT/REVOKE. Expected: makeNode throws on invalid pins (as it already
  // does for a bad `ed`), or append() refuses. Severity low: verifyLog/authorize reject the same pins, so no authority is
  // minted downstream; the harm is a node operator who believes the policy is active.
  // FIXED in v0.2 after this battery found it: makeNode now validates its pins (verifyPins + same run/nodeId) and throws.
  check("A25a", "a node given pins that verifyPins rejects must not silently disable its append policy (makeNode throws with the verifyPins reason)", throwsWith(() => makeNode(NODE, RUN, { pins: badPins, ed: nodeEd }).append("GRANT", forgedRoot), /^makeNode: pins: quorum intersection violated/));
  check("A25c", "pins for another (run, nodeId) are refused too", throwsWith(() => makeNode(NODE, RUN, { pins: { ...P, nodeId: "someone-else" }, ed: nodeEd }), /^makeNode: pins are for another \(run, nodeId\)$/));
  check("A25b", "control: with valid pins the same forged GRANT is refused at append", throwsWith(() => makeNode(NODE, RUN, { pins: P, ed: nodeEd }).append("GRANT", forgedRoot), /^append policy: GRANT @1 ignored: issuer signature invalid$/));
}

// ---------------- fixture integrity (the refused appends above must not have touched the node) ----------------
check("Z1", "fixtures intact: node log unchanged by refused appends; honest log still verifies", all(node.entries.length === 6 && node.anchors.length === 2 || "node mutated", accepted(verifyLog(node.entries, node.anchors, P))));

console.log(`\n${checks} checks: ${checks - fails} pass, ${fails} fail`);
console.log(fails === 0
  ? "ALL PASS: every modelled attack rejected / detected / attributed for the stated reason; every honest control accepted."
  : "FAILURES PRESENT: see the FAIL lines above (a DEFECT comment next to a check means src, not the test, is wrong).");
console.log("Scope: tamper-evident + equivocation-detecting + attributable + compromise-bounded within the stated model. A composition of standard primitives; NOT 'unhackable'.");
process.exit(fails === 0 ? 0 : 1);
