// Smoke battery for the revised v0.2 core (design-review fixes). Run from any cwd.
import { makeNode, makeWitness, makeAnchor, retryAnchor, mldsaKeypair, edKeypair, verifyLog, verifyPins, ratchetPins, makeGrant, makeRevoke, makeAuthorizer, makeAuthzRequest, detectEquivocation, buildCommitting, jcs, edSign, mldsaSign, anchorHash, nextEpochKeyHash, TAG, sha256 } from "../src/pcmc.mjs";
import { kemKeypair, seal, open } from "../src/seal.mjs";
let fails = 0;
const check = (name, cond, detail) => { console.log(`${cond ? "PASS" : "FAIL"} ${name}${detail !== undefined ? "  " + (typeof detail === "string" ? detail : JSON.stringify(detail)) : ""}`); if (!cond) fails++; };
const throwsWith = (fn, re) => { try { fn(); return false; } catch (e) { return re.test(e.message) ? true : "threw: " + e.message; } };

// ---------------- principals ----------------
const RUN = "run-7", NODE = "n1", K = 2;
const trustRoot = edKeypair(), orchestrator = edKeypair(), worker = edKeypair(), intruder = edKeypair();
const ep1 = mldsaKeypair(), ep2 = mldsaKeypair(), ep3 = mldsaKeypair(), ep4 = mldsaKeypair();
// TOFU is a test convenience; the reference witness defaults to tofu=false and deployments configure trustOrigin (design §3.2).
const witnesses = ["w1", "w2", "w3"].map((id) => makeWitness(id, { tofu: true }));
const [w1, w2, w3] = witnesses;
const nodeKeysPins = (node, epochPubs, minEpoch = 1, knownHead = null) => ({ v: 2, run: node.run, nodeId: node.nodeId, nodeEdPub: node.ed.pubB64, trustRootPub: trustRoot.pubB64, agentPubs: { orchestrator: orchestrator.pubB64, worker: worker.pubB64, intruder: intruder.pubB64 }, epochPubs, minEpoch, witnessPubs: Object.fromEntries(witnesses.map((w) => [w.id, w.pubB64])), k: K, knownHead });

// ---------------- honest log with append policy, 3 epochs, witness outage, retry ----------------
const node = makeNode(NODE, RUN);
const pins = nodeKeysPins(node, { "1": ep1.pubB64 });
check("pins valid", verifyPins(pins).ok, verifyPins(pins));
const nodeP = makeNode(NODE, RUN); // same ids; we need pins with THIS node's key for the append policy
const pinsP = nodeKeysPins(nodeP, { "1": ep1.pubB64 });
const N = makeNode(NODE, RUN, { pins: { ...pinsP } });
// makeNode with pins: pins must carry N's own ed key; rebuild pins for N
const PINS = nodeKeysPins(N, { "1": ep1.pubB64 });
N.pins = PINS; // (the policy object captured in makeNode is pinsP with another node's key -> fix by recreating)
const node2 = makeNode(NODE, RUN, { pins: null });
// Simplest: create the policy node by passing a pins object whose nodeEdPub we patch after creation is impossible;
// so create the node first, then build pins, then a policy-enabled node sharing keys is not possible -> policy nodes
// receive pins via a second construction step: makeNode(…,{pins}) only needs trustRootPub/agentPubs; nodeEdPub is unused
// by the authorizer. Verify that assumption explicitly:
const policyNode = makeNode(NODE, RUN, { pins: nodeKeysPins(node, { "1": ep1.pubB64 }) }); // pins.nodeEdPub belongs to `node`, irrelevant to append policy
const P = nodeKeysPins(policyNode, { "1": ep1.pubB64 }); // verifier pins for policyNode
const G = (args, priv) => makeGrant({ run: RUN, nodeId: NODE, ...args }, priv);
policyNode.append("CLAIM", { claimId: "c1", text: "hello" });
policyNode.append("GRANT", G({ capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read", "deploy"] }, trustRoot.priv));
policyNode.append("GRANT", G({ capId: "cap-worker", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/zoneA", scopes: ["read"] }, orchestrator.priv));
check("append policy refuses a GRANT with a bad issuer signature", throwsWith(() => policyNode.append("GRANT", G({ capId: "cap-evil", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "intruder", resource: "mesh", scopes: ["read"] }, intruder.priv)), /issuer signature invalid/));
check("append policy refuses a duplicate capId", throwsWith(() => policyNode.append("GRANT", G({ capId: "cap-worker", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/zoneB", scopes: ["read"] }, orchestrator.priv)), /duplicate capId/));
check("append policy refuses an escalating child", throwsWith(() => policyNode.append("GRANT", G({ capId: "cap-esc", parentCapId: "cap-worker", issuer: "worker", toAgent: "intruder", resource: "mesh/zoneA", scopes: ["deploy"] }, worker.priv)), /scope escalation/));
check("append policy refuses a REVOKE by an unrelated agent", throwsWith(() => policyNode.append("REVOKE", makeRevoke({ run: RUN, nodeId: NODE, capId: "cap-worker", revoker: "intruder" }, intruder.priv)), /unattributed/));
check("append policy refuses a GRANT bound to another log", throwsWith(() => policyNode.append("GRANT", makeGrant({ run: "other-run", nodeId: NODE, capId: "cap-x", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read"] }, trustRoot.priv)), /bound to another log/));
const A1 = makeAnchor(policyNode, { epoch: 1, epochKp: ep1, witnesses, k: K });                          // epoch 1, open
policyNode.append("CLAIM", { claimId: "c2" });
const A2 = makeAnchor(policyNode, { epoch: 1, epochKp: ep1, witnesses: [w1, w2], k: K, rotateTo: ep2 }); // closes epoch 1; w3 offline
policyNode.append("CLAIM", { claimId: "c3" });
check("same-epoch anchor after a closing anchor is refused by witnesses", throwsWith(() => makeAnchor(policyNode, { epoch: 1, epochKp: ep1, witnesses, k: K }), /closed by a rotation commitment/));
policyNode.anchors.pop(); // drop the refused (recorded) anchor so the chain continues; it stays a node-signed statement and the detector reports a coordinator fork if it is presented (spec 3.3)
const A3 = makeAnchor(policyNode, { epoch: 2, epochKp: ep2, witnesses, k: K });                          // w3 catches up (A2 supplied)
check("A3 carries all three witnesses after w3 catch-up", A3.witnessSigs.map((w) => w.id).sort().join() === "w1,w2,w3", A3.witnessSigs.map((w) => w.id));
policyNode.append("CLAIM", { claimId: "c4" });
let crashErr = null;
try { makeAnchor(policyNode, { epoch: 2, epochKp: ep2, witnesses: [w1], k: K, rotateTo: ep3 }); } catch (e) { crashErr = e; }
check("quorum failure throws but records the anchor", !!crashErr && !!crashErr.anchor && policyNode.anchors.at(-1) === crashErr.anchor, crashErr?.message);
const A4 = retryAnchor(policyNode, witnesses, K);
check("retryAnchor completes the quorum (idempotent re-sign by w1)", A4.witnessSigs.length === 3, A4.witnessSigs.map((w) => w.id));
policyNode.append("CLAIM", { claimId: "c5" });
const A5 = makeAnchor(policyNode, { epoch: 3, epochKp: ep3, witnesses, k: K });
const LOG = policyNode.entries.slice(), ANCHORS = policyNode.anchors.slice();
const r1 = verifyLog(LOG, ANCHORS, P);
check("H1 honest 3-epoch log verifies with only epoch-1 pinned", r1.ok && r1.epoch === 3, r1);
check("H1b verifies with all epochs pinned", verifyLog(LOG, ANCHORS, nodeKeysPins(policyNode, { "1": ep1.pubB64, "2": ep2.pubB64, "3": ep3.pubB64 })).ok);
check("H1c wrong pinned epoch-2 key is rejected", /does not match pin/.test(verifyLog(LOG, ANCHORS, nodeKeysPins(policyNode, { "1": ep1.pubB64, "2": ep4.pubB64 })).why[0]), verifyLog(LOG, ANCHORS, nodeKeysPins(policyNode, { "1": ep1.pubB64, "2": ep4.pubB64 })).why);
const P3 = ratchetPins(P, r1);
check("ratchetPins raises minEpoch to 3 and pins knownHead", P3.minEpoch === 3 && P3.knownHead.seq === LOG.length);
check("H1d ratcheted verifier still accepts the honest log", verifyLog(LOG, ANCHORS, P3).ok);
// minEpoch floor: a verifier that knows epoch 2 accepts the fresher epoch-3 log, rejects an epoch-1 prefix
const P2 = { ...P, minEpoch: 2 };
check("floor: verifier at minEpoch 2 accepts the epoch-3 log", verifyLog(LOG, ANCHORS, P2).ok);
const prefixE1 = { entries: LOG.slice(0, JSON.parse(A1.cstr).seq), anchors: [A1] };
check("floor: epoch-1 prefix is stale for minEpoch 2", /stale/.test(verifyLog(prefixE1.entries, prefixE1.anchors, P2).why[0]), verifyLog(prefixE1.entries, prefixE1.anchors, P2).why);
check("floor: epoch-1 prefix is accepted by a verifier with no state (documented residual)", verifyLog(prefixE1.entries, prefixE1.anchors, P).ok);

// ---------------- the design-review attack: sk2 + Ed key + witness keys, branch from a NON-closing epoch-1 anchor ----------------
function coordAnchor(n, { seq, epoch, epochKp, prevAnchorHash, next = null, log }) {
  const c = buildCommitting({ run: n.run, nodeId: n.nodeId, edPub: n.ed.pubB64, mldsaPub: epochKp.pubB64, epoch, seq, headHash: log[seq - 1].hashHex, prevAnchorHash, nextEpochKeyHash: next });
  const cstr = jcs(c);
  return { cstr, nodeEdSig: edSign(n.ed.priv, TAG.anchorEd + cstr), nodeMldsaSig: mldsaSign(epochKp.sk, TAG.anchorNode + cstr), witnessSigs: witnesses.map((w) => ({ id: w.id, sigB64: mldsaSign(w.kp.sk, TAG.anchorWitness + cstr) })) };
}
// The attacker holds the node's Ed25519 key: build forks by rewinding the real node (its append() signs with that key).
function forkFrom(n, seq, claims) { const saved = n.entries.slice(); n.entries.length = seq; for (const c of claims) n.append("CLAIM", { claimId: c }); const out = n.entries.slice(); n.entries.length = 0; for (const e of saved) n.entries.push(e); return out; }
const forkEntries = forkFrom(policyNode, JSON.parse(A1.cstr).seq, ["rewritten", "rewritten2"]);
const Bad = coordAnchor(policyNode, { seq: forkEntries.length, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A1.cstr), log: forkEntries });
const rb = verifyLog(forkEntries, [A1, Bad], P);
check("REVIEW ATTACK: epoch-2 branch from a non-closing epoch-1 anchor is rejected", !rb.ok && /without a rotation commitment/.test(rb.why[0]), rb.why);
const fork2Entries = forkFrom(policyNode, JSON.parse(A2.cstr).seq, ["rewritten"]);
const Bad2 = coordAnchor(policyNode, { seq: fork2Entries.length, epoch: 2, epochKp: ep2, prevAnchorHash: anchorHash(A2.cstr), log: fork2Entries });
const rb2 = verifyLog(fork2Entries, [A1, A2, Bad2], P);
check("branch from the CLOSING anchor with sk2 is epoch-2 history (accepted by a stateless verifier: inside the model)", rb2.ok, rb2.why);
check("...but a ratcheted verifier (minEpoch 3 / knownHead) rejects it", !verifyLog(fork2Entries, [A1, A2, Bad2], P3).ok, verifyLog(fork2Entries, [A1, A2, Bad2], P3).why);
check("...and it is attributed to the coordinator by the detector", (() => { const d = detectEquivocation([...ANCHORS, Bad2], P, [LOG, fork2Entries]); return d.fork && d.forks.some((f) => f.kind === "coordinator"); })());
const Bad3 = coordAnchor(policyNode, { seq: fork2Entries.length, epoch: 1, epochKp: ep1, prevAnchorHash: anchorHash(A2.cstr), log: fork2Entries });
check("epoch-1 anchor after the closing anchor is rejected", /closed by a rotation commitment/.test(verifyLog(fork2Entries, [A1, A2, Bad3], P).why[0]), verifyLog(fork2Entries, [A1, A2, Bad3], P).why);
check("log is intact after the fork experiments", verifyLog(LOG, ANCHORS, P).ok && policyNode.entries.length === LOG.length);

// ---------------- witnesses: restart, lost state, late joiner ----------------
const w1b = makeWitness("w1b", { tofu: true }); w1b.importState(w1.exportState());
policyNode.append("CLAIM", { claimId: "c6" });
const A6 = makeAnchor(policyNode, { epoch: 3, epochKp: ep3, witnesses: [w1b, w2, w3], k: K });
check("witness restored from exported state cosigns the next anchor", A6.witnessSigs.some((w) => w.id === "w1b"));
const lost = makeWitness("lost", { tofu: true });
const rl = lost.cosign({ cstr: A6.cstr, nodeEdSig: A6.nodeEdSig, nodeMldsaSig: A6.nodeMldsaSig }, policyNode.entries.slice(JSON.parse(A5.cstr).seq), [A5]);
check("witness without state refuses a delta-only request", !rl.ok && /full entry history/.test(rl.why), rl.why);
const late = makeWitness("late", { tofu: true });
const rlate = late.cosign({ cstr: A6.cstr, nodeEdSig: A6.nodeEdSig, nodeMldsaSig: A6.nodeMldsaSig }, policyNode.entries.slice(), policyNode.anchors.slice(0, -1));
check("late joiner cosigns after re-verifying the full history", rlate.ok === true, rlate.ok ? "ok" : rlate.why);
const strictDefault = makeWitness("strict-default"); // no options: the default is tofu OFF (design §3.2, §0.4)
check("a default-built witness refuses a first-sight request until trustOrigin() configures the node's keys", /configured trust/.test(strictDefault.cosign({ cstr: A6.cstr, nodeEdSig: A6.nodeEdSig, nodeMldsaSig: A6.nodeMldsaSig }, policyNode.entries.slice(), policyNode.anchors.slice(0, -1)).why));
const pinnedLate = makeWitness("pinned"); pinnedLate.trustOrigin(RUN, NODE, { edPub: edKeypair().pubB64, epoch1Pub: ep1.pubB64 });
check("trustOrigin with a different node key refuses", /configured trust/.test(pinnedLate.cosign({ cstr: A6.cstr, nodeEdSig: A6.nodeEdSig, nodeMldsaSig: A6.nodeMldsaSig }, policyNode.entries.slice(), policyNode.anchors.slice(0, -1)).why));
const bogusHistory = policyNode.anchors.slice(0, -1).map((a) => ({ ...a })); bogusHistory[1] = { ...bogusHistory[1], nodeMldsaSig: bogusHistory[0].nodeMldsaSig };
check("late joiner refuses a history whose intermediate anchor has a bad node signature", !makeWitness("late2", { tofu: true }).cosign({ cstr: A6.cstr, nodeEdSig: A6.nodeEdSig, nodeMldsaSig: A6.nodeMldsaSig }, policyNode.entries.slice(), bogusHistory).ok);
check("idempotent re-sign of an old anchor", w2.cosign({ cstr: A3.cstr, nodeEdSig: A3.nodeEdSig, nodeMldsaSig: A3.nodeMldsaSig }, [], []).ok === true);
const LOG2 = policyNode.entries.slice(), ANCHORS2 = policyNode.anchors.slice();
check("log with A6 verifies", verifyLog(LOG2, ANCHORS2, P).ok);

// ---------------- authority ----------------
const az = makeAuthorizer(LOG2, P, { replayCache: new Set() });
check("authorize worker read mesh/zoneA/s1", az.authorize("cap-worker", "mesh/zoneA/s1", "read", "worker").allow);
check("no warnings on the honest log", az.warnings.length === 0, az.warnings);
check("caller mismatch denied", /caller is not the holder/.test(az.authorize("cap-worker", "mesh/zoneA/s1", "read", "orchestrator").why));
check("sibling boundary denied", /out of scope/.test(az.authorize("cap-worker", "mesh/zoneAX", "read", "worker").why));
check("'..' resource denied", /bad resource/.test(az.authorize("cap-worker", "mesh/zoneA/../zoneB", "read", "worker").why));
const head = LOG2[LOG2.length - 1];
const req = makeAuthzRequest({ run: RUN, nodeId: NODE, capId: "cap-worker", resource: "mesh/zoneA/s1", scope: "read", caller: "worker", headSeq: head.seq, headHash: head.hashHex }, worker.priv);
check("authorizeSigned allows", az.authorizeSigned(req.requestJson, req.sigB64).allow);
check("replayed request denied", /replayed/.test(az.authorizeSigned(req.requestJson, req.sigB64).why));
check("no replay cache -> deny", /no replay cache/.test(makeAuthorizer(LOG2, P).authorizeSigned(req.requestJson, req.sigB64).why));
const reqOld = makeAuthzRequest({ run: RUN, nodeId: NODE, capId: "cap-worker", resource: "mesh/zoneA/s1", scope: "read", caller: "worker", headSeq: 2, headHash: LOG2[1].hashHex }, worker.priv);
check("request bound to an older prefix is still allowed (authority only shrinks)", az.authorizeSigned(reqOld.requestJson, reqOld.sigB64).allow);
const reqFork = makeAuthzRequest({ run: RUN, nodeId: NODE, capId: "cap-worker", resource: "mesh/zoneA/s1", scope: "read", caller: "worker", headSeq: 2, headHash: "00".repeat(32) }, worker.priv);
check("request bound to a foreign head denied", /not a prefix/.test(az.authorizeSigned(reqFork.requestJson, reqFork.sigB64).why));
// cross-log replay of the signed GRANT bodies into another node with the same trust root / agents
const other = makeNode("n2", RUN);
for (const e of LOG2) if (e.type === "GRANT") other.append("GRANT", JSON.parse(e.bodyJson));
const otherPins = nodeKeysPins(other, { "1": ep1.pubB64 });
const azO = makeAuthorizer(other.entries, otherPins);
check("REVIEW: GRANT bodies replayed into another log are ignored (bound to another log)", !azO.authorize("cap-worker", "mesh/zoneA/s1", "read", "worker").allow && azO.warnings.every((w) => /bound to another log/.test(w)), azO.warnings);
// CLAIM invariance
const noClaims = LOG2.filter((e) => e.type !== "CLAIM");
const azNC = makeAuthorizer(noClaims, P);
check("authority is invariant under deleting every CLAIM", JSON.stringify(az.authorize("cap-worker", "mesh/zoneA/s1", "read", "worker")) === JSON.stringify(azNC.authorize("cap-worker", "mesh/zoneA/s1", "read", "worker")));
// revocation by the issuer, then re-grant with the same id is void
policyNode.append("REVOKE", makeRevoke({ run: RUN, nodeId: NODE, capId: "cap-worker", revoker: "orchestrator" }, orchestrator.priv));
check("revoked by issuer -> denied", /revoked/.test(makeAuthorizer(policyNode.entries, P).authorize("cap-worker", "mesh/zoneA/s1", "read", "worker").why));
check("holder may revoke its own cap (attributed)", (() => { const n = makeNode(NODE, RUN, { pins: P }); for (const e of LOG2) if (e.type !== "CLAIM") n.append(e.type, JSON.parse(e.bodyJson)); n.append("REVOKE", makeRevoke({ run: RUN, nodeId: NODE, capId: "cap-worker", revoker: "worker" }, worker.priv)); return makeAuthorizer(n.entries, P).warnings.length === 0; })());
check("re-grant of a revoked capId is refused by the append policy", throwsWith(() => policyNode.append("GRANT", G({ capId: "cap-worker", parentCapId: "cap-root", issuer: "orchestrator", toAgent: "worker", resource: "mesh/zoneA", scopes: ["read"] }, orchestrator.priv)), /duplicate capId/));
// unsigned GRANT does not poison a legit capId (node without policy appends it)
const loose = makeNode(NODE, RUN); loose.ed = policyNode.ed; // same keys, no policy
for (const e of LOG2) if (e.type !== "CLAIM") loose.append(e.type, JSON.parse(e.bodyJson));
loose.append("GRANT", { grantJson: jcs({ v: 2, run: RUN, nodeId: NODE, capId: "cap-root", parentCapId: null, issuer: "trust-root", toAgent: "orchestrator", resource: "*", scopes: ["read"] }), issuerSig: edSign(intruder.priv, "junk") });
const azL = makeAuthorizer(loose.entries, P);
check("REVIEW: a GRANT with an invalid signature is ignored and does not void the real capId", azL.authorize("cap-worker", "mesh/zoneA/s1", "read", "worker").allow && azL.warnings.some((w) => /issuer signature invalid/.test(w)), azL.warnings);

// ---------------- detector: honest multi-node, no false attribution ----------------
const n2 = makeNode("n2", RUN); n2.append("CLAIM", { claimId: "x" }); n2.append("CLAIM", { claimId: "y" });
makeAnchor(n2, { epoch: 1, epochKp: mldsaKeypair(), witnesses, k: K });
check("detector: honest anchors of two nodes sharing witnesses -> no fork", detectEquivocation([...ANCHORS2, ...n2.anchors], P, [LOG2, n2.entries]).fork === false);
check("detector: honest single-node chain -> no fork", detectEquivocation(ANCHORS2, P, [LOG2]).fork === false);

// ---------------- seal v2 ----------------
const R = kemKeypair();
const S = { id: "orchestrator", priv: orchestrator.priv }, Spub = { id: "orchestrator", pubB64: orchestrator.pubB64 };
const env1 = seal(R.pubB64, "hello mesh", "ctx-1");
check("seal/open string aad", open(R.secret, env1, "ctx-1").toString() === "hello mesh");
check("fresh epk per seal", seal(R.pubB64, "a", "").epk !== seal(R.pubB64, "a", "").epk);
const bin = Buffer.from("50434d432f696e7465726f7000ff800a", "hex");
check("binary aad round-trips", open(R.secret, seal(R.pubB64, Buffer.from([0, 255, 128]), bin), bin).equals(Buffer.from([0, 255, 128])));
check("wrong aad fails", throwsWith(() => open(R.secret, env1, "ctx-2"), /auth/i));
check("missing aad arg fails", throwsWith(() => open(R.secret, env1), /aad/));
check("header tamper fails", throwsWith(() => open(R.secret, { ...env1, kem: "ml-kem-768" }, "ctx-1"), /unsupported header/));
check("extra envelope member -> malformed", throwsWith(() => open(R.secret, { ...env1, aad: "ctx-1" }, "ctx-1"), /malformed/));
check("truncated tag -> malformed", throwsWith(() => open(R.secret, { ...env1, tag: env1.tag.slice(0, 16) }, "ctx-1"), /malformed/));
check("test hooks disabled without env", throwsWith(() => seal(R.pubB64, "x", "", { test: { iv: Buffer.alloc(12) } }), /test hooks are disabled/));
const envS = seal(R.pubB64, "signed payload", "ctx", { sender: S });
check("sender-signed opens with expectedSender", open(R.secret, envS, "ctx", { expectedSender: Spub }).toString() === "signed payload");
check("sender-signed envelope without expectedSender fails closed", throwsWith(() => open(R.secret, envS, "ctx"), /expectedSender is required/));
check("expectedSender on an unsigned envelope fails closed", throwsWith(() => open(R.secret, env1, "ctx-1", { expectedSender: Spub }), /expected a sender-signed/));
const { senderSig: _s, ...stripped } = envS;
const reSigned = { ...stripped, senderId: "intruder" }; reSigned.senderSig = edSign(intruder.priv, "PCMC/v2/seal-sender|" + jcs(reSigned));
check("REVIEW: stripping and re-signing as another sender no longer decrypts", throwsWith(() => open(R.secret, reSigned, "ctx", { expectedSender: { id: "intruder", pubB64: intruder.pubB64 } }), /auth/i));
check("low-order epk rejected", throwsWith(() => open(R.secret, { ...env1, epk: Buffer.alloc(32).toString("base64") }, "ctx-1"), /derivation|degenerate/));
console.log(fails === 0 ? "\nALL SMOKE CHECKS PASS" : `\n${fails} FAILED`);
process.exit(fails ? 1 : 0);
